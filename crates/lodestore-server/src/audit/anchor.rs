//! Anchors: once an hour the end of the log is signed, by the name of an empty
//! object, into every repository the log uses.

use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use anyhow::Context;
use lodestore_format::audit::anchor::{Anchor, AnchorSet, put_anchor, stays};
use lodestore_format::audit::verify::{GRACE, Id, Report};
use lodestore_format::gc::sweep::{purge_object, sweep_object};
use lodestore_format::store::{BlobStore, NameView, Progress};
use sqlx::Row;
use tokio::sync::OwnedMutexGuard;
use tokio_util::sync::CancellationToken;

use super::integrity;
use super::stores::{self, OpenError};
use crate::db::now_ms;
use crate::state::AppState;

/// How often an anchor is put while the log grows, and how often the last one is
/// looked for.
pub const EVERY_MS: i64 = 60 * 60 * 1000;
pub(super) const WAIT: std::time::Duration = std::time::Duration::from_secs(30);
const AT_ONCE: usize = 4;
const TICK: std::time::Duration = std::time::Duration::from_secs(60);
const MINUTE_MS: i64 = 60 * 1000;

/// What this process knows of each repository's anchors. The times are of the
/// monotonic clock.
#[derive(Clone, Default)]
pub struct Anchors {
    slots: Arc<Mutex<HashMap<String, Slot>>>,
    /// Those this process put, to tell them from another's.
    put: Arc<Mutex<HashSet<Anchor>>>,
}

#[derive(Default)]
struct Slot {
    /// Held by the attempt under way, for as long as it takes.
    busy: Arc<tokio::sync::Mutex<()>>,
    alive: Option<i64>,
    /// An attempt of this process has ended, or was waited for in vain: the time
    /// the server was off is not silence of the repository.
    tried: bool,
    placed: Option<i64>,
    looked: Option<i64>,
    /// An attempt of this process has been answered.
    answered: bool,
    failures: u32,
    /// Every attempt that failed, ever.
    breaks: u64,
    retry: i64,
    error: Option<String>,
    /// The head no name could be made for: a new one ends the pause.
    unnamed: Option<Head>,
    /// The last anchor, if it was not there. No other is put until a check has
    /// read the whole repository without it.
    missing: Option<Anchor>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Head {
    log: String,
    seq: i64,
    hash: String,
}

/// The end of the log as one pass signs it.
#[derive(Clone)]
struct End {
    head: Head,
    /// None if the end of the log is not one that can be signed.
    anchor: Option<Anchor>,
}

/// What the anchors of one repository look like from this process.
pub struct Status {
    pub error: Option<String>,
    /// The repository has not answered for longer than a record may wait.
    pub behind: bool,
    /// How long ago it last answered; none before the first attempt of this
    /// process.
    pub quiet_ms: Option<i64>,
    /// If the last attempt was answered, how many have failed until then: the
    /// same number later says that none has failed in between.
    pub reached: Option<u64>,
}

impl Anchors {
    fn slots(&self) -> MutexGuard<'_, HashMap<String, Slot>> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Held by whoever reads or writes the anchors of a repository.
    pub(super) fn busy(&self, id: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.slots().entry(id.to_string()).or_default().busy.clone()
    }

    /// Forgets what this process knows of a repository an administrator has
    /// decided about: an anchor is due there at once.
    pub(super) fn reset(&self, id: &str) {
        if let Some(slot) = self.slots().get_mut(id) {
            (slot.placed, slot.looked, slot.alive, slot.missing) = (None, None, None, None);
            slot.answered = false;
            (slot.failures, slot.retry, slot.error, slot.unnamed) = (0, 0, None, None);
        }
    }

    /// The anchors this process has put.
    pub(super) fn puts(&self) -> Vec<Anchor> {
        let put = self.put.lock().unwrap_or_else(PoisonError::into_inner);
        put.iter().copied().collect()
    }

    pub(super) fn put_here(&self, anchor: &Anchor) -> bool {
        let put = self.put.lock().unwrap_or_else(PoisonError::into_inner);
        put.contains(anchor)
    }
}

pub fn status(state: &AppState, id: &str) -> Status {
    let mono = state.audit.monotonic_ms();
    let grace = i64::try_from(GRACE.as_millis()).unwrap_or(i64::MAX);
    let slots = state.audit.anchors.slots();
    let slot = slots.get(id);
    let alive = slot.filter(|s| s.tried).and_then(|s| s.alive);
    Status {
        error: slot.and_then(|s| s.error.clone()),
        behind: alive.is_some_and(|alive| mono.saturating_sub(alive) > grace),
        quiet_ms: alive.map(|alive| mono.saturating_sub(alive)),
        reached: slot
            .filter(|s| s.answered && s.failures == 0)
            .map(|s| s.breaks),
    }
}

async fn end(state: &AppState, now: i64) -> anyhow::Result<End> {
    let row = sqlx::query(
        "SELECT h.seq, h.hash, h.log_id, e.at FROM audit_head h \
         LEFT JOIN audit_events e ON e.seq = h.seq WHERE h.id = 1",
    )
    .fetch_one(&state.db.pool)
    .await
    .context("reading the head of the audit log")?;
    let head = Head {
        log: row.try_get("log_id")?,
        seq: row.try_get("seq")?,
        hash: row.try_get("hash")?,
    };
    // Never before the record it signs, whatever the clock says now.
    let at = row.try_get::<Option<i64>, _>("at").ok().flatten();
    let anchor = bytes(&head.log)
        .zip(bytes(&head.hash))
        .map(|(log, hash)| Anchor {
            log,
            seq: head.seq,
            created: now.max(at.unwrap_or(now)),
            hash,
        });
    Ok(End { head, anchor })
}

fn bytes<const N: usize>(hex: &str) -> Option<[u8; N]> {
    data_encoding::HEXLOWER
        .decode(hex.as_bytes())
        .ok()?
        .try_into()
        .ok()
}

/// One pass at `now`: puts an anchor where one is due, and looks for the last
/// one where it is not. Each repository is its own task, so that one that does
/// not answer holds back only itself.
pub async fn tick(state: &AppState, now: i64) -> anyhow::Result<()> {
    let listed = stores::list(state).await?;
    let end = end(state, now).await?;
    let memory = stores::current(state);
    let due: Vec<String> = listed
        .into_iter()
        .filter(|s| s.differs.is_none())
        .filter(|s| memory.stores.get(&s.id).is_some_and(|k| k.used))
        .map(|s| s.id)
        .collect();
    for chunk in due.chunks(AT_ONCE) {
        let tasks: Vec<_> = chunk
            .iter()
            .filter_map(|id| {
                let busy = state.audit.anchors.busy(id).try_lock_owned().ok()?;
                let task = one(state.clone(), id.clone(), end.clone(), now, busy);
                Some((id, tokio::spawn(task)))
            })
            .collect();
        let deadline = tokio::time::Instant::now() + state.audit.store_wait();
        for (id, task) in tasks {
            let _ = tokio::time::timeout_at(deadline, task).await;
            let mut slots = state.audit.anchors.slots();
            slots.entry(id.clone()).or_default().tried = true;
        }
    }
    stores::sync(state).await
}

/// What one pass does with one repository.
struct Plan {
    /// Look for this anchor, the last one put.
    look: Option<Anchor>,
    put: bool,
}

enum Done {
    /// The repository answered; the anchor was put if it was due.
    Answered,
    /// The last anchor is not there: a check must see that before another is put.
    Gone,
}

enum Failed {
    /// No name can be made of the end of the log.
    Unnamed(String),
    Store(String),
}

fn plan(state: &AppState, id: &str, end: &End, now: i64) -> Option<Plan> {
    let memory = stores::current(state);
    let known = memory.stores.get(id)?;
    let mono = state.audit.monotonic_ms();
    let past = |time: i64| mono.saturating_sub(now.saturating_sub(time).max(0));
    let mut slots = state.audit.anchors.slots();
    let slot = slots.entry(id.to_string()).or_default();
    // The memory's times serve once, to carry the ages over a restart.
    slot.alive.get_or_insert(past(known.alive_at));
    if slot.placed.is_none() {
        slot.placed = known.placed.map(|p| past(p.created));
        slot.looked = slot.looked.or(slot.placed);
    }
    let missing = slot.missing.filter(|m| known.placed == Some(*m));
    let recovering = missing.is_some_and(|m| integrity::absent(state, id, &m));
    let renamed = slot.unnamed.as_ref().is_some_and(|head| *head != end.head);
    if mono < slot.retry && !renamed {
        return None;
    }
    let changed = known.placed.is_none_or(|p| {
        end.anchor
            .is_none_or(|a| (p.log, p.seq, p.hash) != (a.log, a.seq, a.hash))
    });
    let older = |time: Option<i64>| time.is_none_or(|t| mono.saturating_sub(t) >= EVERY_MS);
    // One that is missing is looked for before another is put.
    let look_again = missing.is_none() || older(slot.looked);
    let due = changed && look_again && (known.placed.is_none() || older(slot.placed));
    let put = recovering || due;
    let look = known
        .placed
        .filter(|_| !recovering && (put || older(slot.looked)));
    (put || look.is_some()).then_some(Plan { look, put })
}

async fn one(state: AppState, id: String, end: End, now: i64, _busy: OwnedMutexGuard<()>) {
    let decisions = integrity::decisions(&state);
    let Some(plan) = plan(&state, &id, &end, now) else {
        return;
    };
    let (look, put) = (plan.look, plan.put);
    let first = stores::current(&state)
        .stores
        .get(&id)
        .is_some_and(|k| k.placed.is_none());
    let result = attempt(&state, &id, &end, plan).await;
    let mono = state.audit.monotonic_ms();
    let placed = end.anchor.filter(|_| put);
    if let (Ok(Done::Answered), Some(anchor)) = (&result, placed) {
        let put = &state.audit.anchors.put;
        put.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(anchor);
    }
    stores::update(&state, |memory| {
        // Compared under the lock of the memory, which a decision holds while it
        // counts: the repository may be at another place since.
        if integrity::decisions(&state) != decisions {
            return;
        }
        let mut slots = state.audit.anchors.slots();
        let slot = slots.entry(id.clone()).or_default();
        match &result {
            Ok(Done::Answered) => {
                // A check that did not see this repository is to be run again, and
                // the first anchor of a new one is to be checked.
                let away = slot.failures > 0 || slot.missing.is_some();
                let back = away && !integrity::confirmed(&state, &id);
                let first = put && first;
                if back || first {
                    state.audit.want_check();
                }
                (slot.alive, slot.looked) = (Some(mono), Some(mono));
                (slot.answered, slot.missing) = (true, None);
                if placed.is_some() {
                    slot.placed = Some(mono);
                }
                (slot.failures, slot.retry, slot.error, slot.unnamed) = (0, 0, None, None);
                if let Some(known) = memory.stores.get_mut(&id) {
                    known.alive_at = now;
                    known.placed = placed.or(known.placed);
                }
            }
            Ok(Done::Gone) => {
                (slot.missing, slot.looked) = (look, Some(mono));
                (slot.failures, slot.retry, slot.error) = (0, 0, None);
                state.audit.want_check();
            }
            Err(failed) => {
                slot.failures = slot.failures.saturating_add(1);
                slot.breaks = slot.breaks.saturating_add(1);
                let minutes = 5i64 << slot.failures.saturating_sub(1).min(4);
                slot.retry = mono.saturating_add(minutes.min(60) * MINUTE_MS);
                let (error, unnamed) = match failed {
                    Failed::Unnamed(error) => (error, Some(end.head.clone())),
                    Failed::Store(error) => (error, None),
                };
                tracing::warn!(repository = id, %error, "putting an anchor of the audit log");
                (slot.error, slot.unnamed) = (Some(error.clone()), unnamed);
            }
        }
    })
    .await;
}

async fn attempt(state: &AppState, id: &str, end: &End, plan: Plan) -> Result<Done, Failed> {
    let store = |error: &dyn std::fmt::Display| Failed::Store(error.to_string());
    let opened = stores::open(state, id).await.map_err(|error| match error {
        OpenError::Differs(change) => Failed::Store(format!("changed: {}", change.code())),
        OpenError::Failed(error) => Failed::Store(format!("{error:#}")),
    })?;
    let (k_srv, repo_id) = (opened.keys.k_srv(), opened.keys.repo_id());
    if let Some(last) = plan.look {
        let key = last.key(k_srv, repo_id).map_err(|e| store(&e))?;
        if opened
            .store
            .stat(&key)
            .await
            .map_err(|e| store(&e))?
            .is_none()
        {
            return Ok(Done::Gone);
        }
    }
    if plan.put {
        let unnamed = || Failed::Unnamed("the end of the audit log cannot be signed".into());
        let anchor = end.anchor.ok_or_else(unnamed)?;
        if anchor.key(k_srv, repo_id).is_err() {
            return Err(unnamed());
        }
        put_anchor(&opened.store, k_srv, repo_id, &anchor)
            .await
            .map_err(|e| store(&e))?;
    }
    Ok(Done::Answered)
}

/// Puts anchors, at start and then every minute, until `stop`.
pub async fn run(state: AppState, stop: CancellationToken) -> anyhow::Result<()> {
    let mut every = tokio::time::interval(TICK);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = stop.cancelled() => return Ok(()),
            _ = every.tick() => {}
        }
        if let Err(error) = tick(&state, now_ms()).await {
            tracing::warn!(%error, "putting the anchors of the audit log failed");
        }
    }
}

/// The most bad names one round collects, and how many it removes at once.
const ROUND: usize = 10_000;
const DELETES: usize = 16;
/// The most hidden anchors one pass purges.
const PURGED: usize = 1000;

/// What a check that confirmed the log read of one repository.
pub(super) struct Thin<'a> {
    pub set: &'a AnchorSet,
    pub report: &'a Report,
    pub log: Id,
}

/// Removes what a repository holds too much of: with `thin`, the anchors of this
/// log that [`stays`] says nothing needs, and with `litter` the names that fail
/// their MAC. The repository is opened as for an anchor, so a key that is not
/// the remembered one removes nothing, and neither does a list that is older
/// than the last decision. Counts in `removed` how many such names went.
pub(super) async fn tidy(
    state: &AppState,
    id: &str,
    thin: Option<Thin<'_>>,
    litter: bool,
    decisions: u64,
    now: i64,
    removed: &AtomicU64,
) {
    let _busy = state.audit.anchors.busy(id).lock_owned().await;
    let Ok(opened) = stores::open(state, id).await else {
        return;
    };
    let memory = stores::current(state);
    let known = memory.stores.get(id).filter(|known| known.used);
    if known.is_none() || integrity::decisions(state) != decisions {
        return;
    }
    let (keys, store) = (opened.keys, Arc::new(opened.store));
    let (k_srv, repo_id) = (keys.k_srv(), keys.repo_id());
    if let Some(Thin { set, report, log }) = thin {
        // The remembered ones stay, whatever the clock made of their day.
        let kept = |a: &Anchor| {
            known.is_some_and(|k| [k.placed, k.matched].contains(&Some(*a)) || k.former.contains(a))
        };
        let spare =
            |a: &&Anchor| a.log == log && !kept(a) && !stays(a, set, now) && report.confirms(a);
        for key in set
            .live
            .iter()
            .filter(spare)
            .filter_map(|a| a.key(k_srv, repo_id).ok())
        {
            for (key, error) in sweep_object(&*store, &key, 0).await.failed {
                tracing::warn!(repository = id, key, error, "removing an anchor");
            }
        }
        // Somebody hid these already: only their versions are left.
        let mut hidden: Vec<&Anchor> = set.hidden.iter().filter(spare).collect();
        hidden.sort_unstable_by_key(|a| (a.created, a.seq));
        for key in hidden
            .into_iter()
            .take(PURGED)
            .filter_map(|a| a.key(k_srv, repo_id).ok())
        {
            let purged = purge_object(&*store, &key, 0).await;
            if !purged.retained.is_empty() || !purged.failed.is_empty() {
                break;
            }
        }
    }
    if !litter {
        return;
    }
    let round = ROUND.min(state.audit.name_limit());
    let progress = Progress::default();
    loop {
        let mut bad = Vec::new();
        let listed = store.scan_audit_names(NameView::Current, usize::MAX, &progress, |name| {
            if Anchor::open(k_srv, repo_id, name.key).is_none() {
                bad.push(name.key.to_owned());
            }
            match bad.len() < round {
                true => ControlFlow::Continue(()),
                false => ControlFlow::Break(()),
            }
        });
        // What a list that failed has found is still to be removed.
        if let Err(error) = listed.await {
            tracing::warn!(repository = id, %error, "listing names to remove");
        }
        let mut names = bad.into_iter();
        let mut deletes = tokio::task::JoinSet::new();
        let mut went = 0;
        loop {
            while deletes.len() < DELETES
                && let Some(key) = names.next()
            {
                let store = store.clone();
                deletes.spawn(async move { sweep_object(&*store, &key, 0).await });
            }
            match deletes.join_next().await {
                Some(Ok(out)) if out.failed.is_empty() => {
                    went += 1;
                    removed.fetch_add(1, Ordering::Relaxed);
                }
                Some(_) => {}
                None => break,
            }
        }
        if went == 0 {
            return;
        }
    }
}
