//! Refusals, folded: the first of a kind is written at once, its repeats are
//! counted and written when the hour that began with it ends.
//!
//! A kind is who was refused what. Each user, with their tokens, has at most
//! `ACTOR_KEYS` of them an hour and everybody who is not signed in shares
//! `ANONYMOUS_KEYS` per action, so the log grows by a bounded amount however
//! often and however variously somebody is refused.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use lodestore_format::audit::ActorKind;
use tracing::Instrument;

use super::{Entry, INTENT_LIMIT, Pending, log};
use crate::auth::limits::bucket;
use crate::db::now_ms;
use crate::state::AppState;

pub const WINDOW_MS: i64 = 3_600_000;
/// The kinds of refusal one user and their tokens have written apart.
pub const ACTOR_KEYS: usize = 64;
/// The same for one action of all who are not signed in.
pub const ANONYMOUS_KEYS: usize = 16;

/// The refusals of the demo are one group, whatever was asked.
const DEMO: &str = "demo_mode";

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Key {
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
        let action = entry.action.clone();
        let code = entry.code.clone().unwrap_or_default();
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
        let group = if code == DEMO { DEMO } else { &action };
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

    /// The limit of the key's group, and the key for what is past it.
    fn limit(&self) -> Option<(usize, Key)> {
        match self {
            Key::Signed { user, .. } => Some((ACTOR_KEYS, Key::SignedRest { user: user.clone() })),
            Key::Anonymous { group, .. } => {
                let group = group.clone();
                Some((ANONYMOUS_KEYS, Key::AnonymousRest { group }))
            }
            Key::SignedRest { .. } | Key::AnonymousRest { .. } => None,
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
            Key::Signed { .. } | Key::Anonymous { .. } => return,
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
}

impl Window {
    fn holds(&self, now: i64) -> bool {
        now < self.entry.at + WINDOW_MS
    }
}

#[derive(Clone, Default)]
pub struct Folds(Arc<Mutex<HashMap<Key, Window>>>);

impl Folds {
    fn lock(&self) -> MutexGuard<'_, HashMap<Key, Window>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Counts `entry` in its window. `Some` if it opens one, and then it is to
    /// be written; with it the ended window it replaces.
    fn count(&self, mut entry: Entry) -> (Option<(Key, Entry)>, Option<Window>) {
        let now = entry.at;
        let mut open = self.lock();
        let mut key = Key::of(&entry);
        if !open.get(&key).is_some_and(|window| window.holds(now))
            && let Some((limit, rest)) = key.limit()
            && open
                .iter()
                .filter(|(k, window)| k.same_group(&key) && window.holds(now))
                .count()
                >= limit
        {
            key = rest;
        }
        if let Some(window) = open.get_mut(&key)
            && window.holds(now)
        {
            window.count += 1;
            window.last = window.last.max(now);
            return (None, None);
        }
        key.blur(&mut entry);
        let window = Window {
            entry: entry.clone(),
            last: now,
            count: 1,
            seq: None,
        };
        let ended = open.insert(key.clone(), window);
        (Some((key, entry)), ended)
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
pub async fn refused(state: &AppState, mut entry: Entry) {
    if entry.at == 0 {
        entry.at = now_ms();
    }
    let (first, ended) = state.audit.folds.count(entry);
    if let Some(ended) = ended {
        close(state, ended).await;
    }
    let Some((key, entry)) = first else { return };
    let task_state = state.clone();
    // In a task of its own: a client that leaves does not take the record along.
    let write = tokio::spawn(
        async move {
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

/// Writes how often the refusal of an ended window came.
async fn close(state: &AppState, window: Window) {
    let Window {
        entry: mut first,
        last,
        count,
        seq,
    } = window;
    if count < 2 {
        return;
    }
    let start = first.at;
    first.at = last;
    first.first_at = Some(start);
    first.details.insert("last_at".into(), last.into());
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
        None => {
            first.count = Some(count - 1);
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
    for window in state.audit.folds.take(|window| !window.holds(now)) {
        close(state, window).await;
    }
}

/// Writes every window, for a server that stops.
pub async fn flush_all(state: &AppState) {
    for window in state.audit.folds.take(|_| true) {
        close(state, window).await;
    }
}
