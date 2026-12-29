//! Refusals, folded: the first of a kind is written at once, its repeats are
//! counted and written when the hour that began with it ends.
//!
//! A kind is who was refused what. Each user, with their tokens, has at most
//! `ACTOR_KEYS` of them an hour and everybody who is not signed in shares
//! `ANONYMOUS_KEYS` per action, so the log grows by a bounded amount however
//! often and however variously somebody is refused. While the database is
//! short of room, those of nobody signed in are only counted.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use lodestore_format::audit::{Actor, ActorKind, Detail, Outcome};
use sqlx::Row;
use tokio::sync::{OwnedRwLockReadGuard, RwLock};
use tracing::Instrument;

use super::budget::{LOG_BUDGET, disk_is_low};
use super::{Entry, INTENT_LIMIT, Pending, SESSION_ENDED, log, user_object};
use crate::auth::limits::bucket;
use crate::db::now_ms;
use crate::state::AppState;

pub const WINDOW_MS: i64 = 3_600_000;
/// The kinds of refusal one user and their tokens have written apart.
pub const ACTOR_KEYS: usize = 64;
/// The same for one action of all who are not signed in.
pub const ANONYMOUS_KEYS: usize = 16;

/// A wrong password of a user that exists.
const WRONG_PASSWORD: &str = "wrong_password";
/// The addresses counted in one window, and how many are named.
const ADDRESSES_COUNTED: usize = 256;
const ADDRESSES_NAMED: usize = 10;

/// The refusals of the demo are one group, whatever was asked.
const DEMO: &str = "demo_mode";

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Key {
    /// Wrong passwords of one user. Counted apart from every limit, so that no
    /// flood of other refusals hides a guess.
    Password {
        user: String,
        action: String,
        /// The guess that ends a session is a kind of its own, so it is written.
        ended: bool,
    },
    Signed {
        /// The user, or the owner of the token.
        user: String,
        who: String,
        action: String,
        code: String,
        object: Option<(String, Option<String>)>,
    },
    /// Whatever else that user was refused.
    SignedRest { user: String },
    Anonymous {
        group: String,
        address: Option<String>,
        action: String,
        code: String,
    },
    /// Whatever else was refused in that group, from other addresses.
    AnonymousRest { group: String },
}

impl Key {
    fn of(entry: &Entry) -> Key {
        let code = entry.code.clone().unwrap_or_default();
        // An empty account refuses every action alike.
        let action = if code == LOG_BUDGET {
            String::new()
        } else {
            entry.action.clone()
        };
        if code == WRONG_PASSWORD
            && let Some(object) = &entry.object
            && let Some(user) = object.id.clone()
        {
            let ended = entry.details.contains_key(SESSION_ENDED);
            return Key::Password {
                user,
                action,
                ended,
            };
        }
        let actor = entry.actor.as_ref();
        let signed = actor.filter(|a| matches!(a.kind, ActorKind::User | ActorKind::Token));
        if let Some(actor) = signed
            && let Some(who) = actor.id.clone()
        {
            let owner = actor.owner.as_ref().map(|owner| owner.id.clone());
            return Key::Signed {
                user: owner.unwrap_or_else(|| who.clone()),
                who,
                action,
                code,
                object: entry
                    .object
                    .as_ref()
                    .map(|o| (o.kind.clone(), o.id.clone())),
            };
        }
        let address = entry.address.as_deref().map(|address| {
            address
                .parse()
                .map_or_else(|_| address.to_string(), |ip| bucket(ip).to_string())
        });
        let group = if code == DEMO || code == LOG_BUDGET {
            &code
        } else {
            &action
        };
        Key::Anonymous {
            group: group.to_string(),
            address,
            action,
            code,
        }
    }

    /// Whether `other` counts against the same limit.
    fn same_group(&self, other: &Key) -> bool {
        match (self, other) {
            (Key::Signed { user: a, .. }, Key::Signed { user: b, .. }) => a == b,
            (Key::Anonymous { group: a, .. }, Key::Anonymous { group: b, .. }) => a == b,
            _ => false,
        }
    }

    /// Whether the window lists where its repeats came from. An anonymous kind
    /// has its address in the key.
    fn names_addresses(&self) -> bool {
        matches!(
            self,
            Key::Password { .. } | Key::Signed { .. } | Key::SignedRest { .. }
        )
    }

    /// The limit of the key's group, and the key for what is past it.
    fn limit(&self) -> Option<(usize, Key)> {
        match self {
            Key::Signed { user, .. } => Some((ACTOR_KEYS, Key::SignedRest { user: user.clone() })),
            Key::Anonymous { group, .. } => {
                let group = group.clone();
                Some((ANONYMOUS_KEYS, Key::AnonymousRest { group }))
            }
            Key::Password { .. } | Key::SignedRest { .. } | Key::AnonymousRest { .. } => None,
        }
    }

    /// The record that stands for many kinds says so, and names no one thing.
    fn blur(&self, entry: &mut Entry) {
        let mark = match self {
            Key::SignedRest { .. } => "others",
            Key::AnonymousRest { .. } => {
                entry.address = None;
                "other_addresses"
            }
            Key::Password { .. } | Key::Signed { .. } | Key::Anonymous { .. } => return,
        };
        entry.object = None;
        entry.details.insert(mark.into(), true.into());
    }
}

struct Window {
    /// The first refusal, as written.
    entry: Entry,
    last: i64,
    count: u64,
    /// The number of the first refusal's event, once it is in the log.
    seq: Option<i64>,
    /// Where wrong passwords, or a signed-in caller, came from, in the order seen.
    addresses: Vec<String>,
    /// Nothing of it is in the log yet: the database was short of room.
    held: bool,
}

impl Window {
    /// Whether a repeat at `now` is counted here. A held window stays open
    /// while room is `low`.
    fn holds(&self, now: i64, low: bool) -> bool {
        now < self.entry.at + WINDOW_MS || (low && self.held)
    }

    fn saw(&mut self, address: Option<String>) {
        if let Some(address) = address
            && self.addresses.len() < ADDRESSES_COUNTED
            && !self.addresses.contains(&address)
        {
            self.addresses.push(address);
        }
    }
}

#[derive(Clone, Default)]
pub struct Folds {
    open: Arc<Mutex<HashMap<Key, Window>>>,
    /// Read by each record still being written; a server that stops takes it.
    writing: Arc<RwLock<()>>,
}

impl Folds {
    fn lock(&self) -> MutexGuard<'_, HashMap<Key, Window>> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Counts `entry` in its window. `Some` if it opens one that is to be
    /// written now; with it the ended window it replaces. `low` holds it back.
    fn count(&self, mut entry: Entry, low: bool) -> (Option<(Key, Entry)>, Option<Window>) {
        let now = entry.at;
        let mut open = self.lock();
        let mut key = Key::of(&entry);
        if !open.get(&key).is_some_and(|window| window.holds(now, low))
            && let Some((limit, rest)) = key.limit()
            && open
                .iter()
                .filter(|(k, window)| k.same_group(&key) && window.holds(now, low))
                .count()
                >= limit
        {
            key = rest;
        }
        if let Some(window) = open.get_mut(&key)
            && window.holds(now, low)
        {
            window.count += 1;
            window.last = window.last.max(now);
            if key.names_addresses() {
                window.saw(entry.address);
            }
            return (None, None);
        }
        key.blur(&mut entry);
        let mut window = Window {
            entry: entry.clone(),
            last: now,
            count: 1,
            seq: None,
            addresses: Vec::new(),
            held: low,
        };
        if key.names_addresses() {
            window.saw(entry.address.clone());
        }
        let ended = open.insert(key.clone(), window);
        ((!low).then_some((key, entry)), ended)
    }

    fn written(&self, key: &Key, at: i64, seq: i64) {
        if let Some(window) = self.lock().get_mut(key)
            && window.entry.at == at
        {
            window.seq = Some(seq);
        }
    }

    /// Takes the windows that `ended` says are over.
    fn take(&self, ended: impl Fn(&Window) -> bool) -> Vec<Window> {
        let mut open = self.lock();
        let keys: Vec<Key> = open
            .iter()
            .filter(|(_, window)| ended(window))
            .map(|(key, _)| key.clone())
            .collect();
        keys.iter().filter_map(|key| open.remove(key)).collect()
    }
}

/// Records the refusal `entry`, or counts it if one of its kind was written in
/// the past hour. An `at` of 0 means now.
pub async fn refused(state: &AppState, entry: Entry) {
    refused_holding(state, entry, None).await;
}

/// `refused` for a caller that already holds `writing`: to take it twice
/// deadlocks with a `flush_all` that waits in between.
async fn refused_holding(
    state: &AppState,
    mut entry: Entry,
    held: Option<OwnedRwLockReadGuard<()>>,
) {
    if entry.at == 0 {
        entry.at = now_ms();
    }
    let signed = |a: &Actor| matches!(a.kind, ActorKind::User | ActorKind::Token);
    let low = !entry.actor.as_ref().is_some_and(signed) && disk_is_low(state).await;
    let (first, ended) = state.audit.folds.count(entry, low);
    if let Some(ended) = ended {
        close(state, ended).await;
    }
    let Some((key, entry)) = first else { return };
    let writing = match held {
        Some(held) => held,
        None => state.audit.folds.writing.clone().read_owned().await,
    };
    let task_state = state.clone();
    // In a task of its own: a client that leaves does not take the record along.
    let write = tokio::spawn(
        async move {
            let _writing = writing;
            match log::write(&task_state, entry.clone()).await {
                Ok(seq) => task_state.audit.folds.written(&key, entry.at, seq),
                Err(error) => {
                    tracing::error!(%error, "writing a refusal to the audit log failed");
                    task_state.audit.keep(Pending {
                        event: 0,
                        expected: 0,
                        entry,
                    });
                }
            }
        }
        .in_current_span(),
    );
    if tokio::time::timeout(INTENT_LIMIT, write).await.is_err() {
        tracing::error!("the audit log did not take a refusal in time");
    }
}

/// Records a wrong password typed for `username`. Who has that name is looked
/// up, and the record written, after the caller has answered, so a name that
/// exists takes no longer than one that does not. An unknown name is not kept.
pub async fn wrong_password(state: &AppState, mut entry: Entry, username: String) {
    entry.at = now_ms();
    entry.outcome = Outcome::Failed;
    entry.code = Some(WRONG_PASSWORD.into());
    let writing = state.audit.folds.writing.clone().read_owned().await;
    let state = state.clone();
    tokio::spawn(
        async move {
            let user = sqlx::query("SELECT id, username FROM admin_users WHERE username = $1")
                .bind(username)
                .fetch_optional(&state.db.pool)
                .await
                .and_then(|row| {
                    let user = row.map(|row| {
                        let id: String = row.try_get("id")?;
                        let name: String = row.try_get("username")?;
                        Ok::<_, sqlx::Error>(user_object(&id, &name))
                    });
                    user.transpose()
                });
            match user {
                Ok(user) => entry.object = user,
                Err(error) => tracing::warn!(%error, "looking up who a password was for failed"),
            }
            refused_holding(&state, entry, Some(writing)).await;
        }
        .in_current_span(),
    );
}

/// Writes how often the refusal of an ended window came.
async fn close(state: &AppState, window: Window) {
    let Window {
        entry: mut first,
        last,
        count,
        seq,
        addresses,
        held,
    } = window;
    if count < 2 && !held {
        return;
    }
    let start = first.at;
    if count > 1 {
        first.at = last;
        first.first_at = Some(start);
        first.details.insert("last_at".into(), last.into());
    }
    if !addresses.is_empty() {
        let named = addresses.iter().take(ADDRESSES_NAMED);
        let list = Detail::List {
            items: named.map(|address| address.clone().into()).collect(),
            total: addresses.len() as u64,
            codes: false,
        };
        first.details.insert("addresses".into(), list);
    }
    let (event, entry) = match seq {
        Some(event) => {
            let outcome = Entry {
                at: last,
                outcome: first.outcome,
                code: first.code,
                needs: first.needs,
                count: Some(count),
                first_at: first.first_at,
                details: first.details,
                ..Entry::default()
            };
            (event, outcome)
        }
        // The first one waits to be written on its own; these are the others.
        // Or it was held back, and this is the only record of them all.
        None => {
            let others = if held { count } else { count - 1 };
            first.count = (others > 1 || !held).then_some(others);
            (0, first)
        }
    };
    let pending = Pending {
        event,
        expected: 0,
        entry,
    };
    pending.write_or_keep(state).await;
}

/// Writes the windows that have ended by `now`.
pub async fn flush_due(state: &AppState, now: i64) {
    let low = disk_is_low(state).await;
    for window in state.audit.folds.take(|window| !window.holds(now, low)) {
        close(state, window).await;
    }
}

/// Writes every window, for a server that stops.
pub async fn flush_all(state: &AppState) {
    // A server that stops does not wait for ever for a record stuck on the database.
    let _written = tokio::time::timeout(INTENT_LIMIT, state.audit.folds.writing.write()).await;
    for window in state.audit.folds.take(|_| true) {
        close(state, window).await;
    }
}
