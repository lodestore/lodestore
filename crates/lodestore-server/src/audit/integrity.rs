//! The check of the log against the anchors in its repositories, when it runs,
//! and what it says.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anyhow::Context;
use lodestore_format::audit::anchor::{Anchor, AnchorSet, Versions, read_anchors, stays};
use lodestore_format::audit::verify::{
    Acknowledgement, Id, Outcome, Problem, ProblemKind, Reason, Report, StoreView, Verifier,
    outcome, problem_id, store_state,
};
use lodestore_format::audit::{Envelope, Record, SealKey, is_sealed, is_service, record_hash};
use lodestore_format::store::{BlobStore, Progress, RepoLocation};
use serde::Serialize;
use sqlx::any::AnyRow;
use sqlx::{AnyConnection, Row};
use tokio_util::sync::CancellationToken;
use utoipa::ToSchema;

use super::stores::{self, Differs, Held, Known, Listed, Memory, OpenError, Place};
use super::{anchor, log, public_endpoint, retention, seal as seal_keys};
use crate::alerts::model::UNCONFIRMED_AFTER;
use crate::auth::random_token;
use crate::db::now_ms;
use crate::maintenance::gc::api::has_object_lock;
use crate::repos::checks::redact_signatures;
use crate::repos::db::find_repository;
use crate::state::AppState;

pub const FIRST_CHECK_AFTER_MS: i64 = 60 * 1000;
const CHECK_EVERY_MS: i64 = 24 * 60 * 60 * 1000;
const RETRY_EVERY_MS: i64 = 60 * 60 * 1000;
/// How long without a finished check until the last result no longer stands.
pub const STALLED_AFTER_MS: i64 = 26 * 60 * 60 * 1000;
pub(super) const READ_LIMIT: Duration = Duration::from_secs(10 * 60);
const BATCH_EVERY_MS: i64 = 10_000;
const AT_ONCE: usize = 4;
const CHASES: u32 = 6;
const PAGE: i64 = 500;

#[derive(Clone, Default)]
pub struct Integrity {
    /// Held by the check that is running.
    running: Arc<tokio::sync::Mutex<()>>,
    state: Arc<Mutex<Schedule>>,
}

struct Schedule {
    /// The monotonic clock when the server started.
    born: i64,
    last: Option<Arc<Checked>>,
    /// How many checks have ended.
    checks: u64,
    next: i64,
    /// Somebody pressed the button.
    asked: bool,
    busy: bool,
    /// How many checks in a row were run again at once for names removed.
    chased: u32,
    /// The repositories the last check did not confirm.
    unconfirmed: BTreeSet<String>,
    /// How many decisions an administrator has taken: a check that one of
    /// them overtook says nothing.
    decisions: u64,
    /// A decision was taken and no check has ended since.
    stale: bool,
    /// Which columns may be rewritten from the bodies.
    repair: Option<Repair>,
    /// The repositories that answer and that the checks do not confirm.
    ill: BTreeMap<String, Ill>,
    /// How many checks in a row could not be done.
    failures: u32,
}

/// Since when the checks have not confirmed a repository that answers for its
/// anchors: an outage of the repository itself is not counted.
#[derive(Clone, Copy)]
struct Ill {
    since: i64,
    /// [`anchor::Status::reached`] then.
    reached: u64,
    /// A check an hour or more later found the same.
    long: bool,
}

impl Default for Schedule {
    fn default() -> Self {
        Schedule {
            born: super::clock_ms(),
            last: None,
            checks: 0,
            next: 0,
            asked: false,
            busy: false,
            chased: 0,
            unconfirmed: BTreeSet::new(),
            decisions: 0,
            stale: false,
            repair: None,
            ill: BTreeMap::new(),
            failures: 0,
        }
    }
}

impl Integrity {
    /// Held while the log is checked, and while a batch of it is deleted.
    pub(super) async fn lock(&self) -> tokio::sync::OwnedMutexGuard<()> {
        self.running.clone().lock_owned().await
    }

    fn schedule(&self) -> MutexGuard<'_, Schedule> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The end of one check.
struct Checked {
    at: i64,
    mono: i64,
    /// It could not be done; `read` is then what the one before found wrong.
    failed: bool,
    read: Option<Arc<Read>>,
}

/// What a check found.
#[derive(Clone)]
pub(super) struct Read {
    pub(super) log: Id,
    /// Where the rows it read ended.
    pub(super) tail: Tail,
    /// The anchor that confirms the last confirmed record.
    confirmed: Option<Anchor>,
    pub(super) report: Report,
    stores: BTreeMap<String, StoreRead>,
    unanchored_since: Option<i64>,
    /// The points of anchors another process has put since this one started.
    others: HashSet<Id>,
    /// Which repository holds, or held, each point, and the record it signs.
    shown_by: HashMap<Id, (String, i64)>,
    /// Service records in force that lack the seal of a repository.
    unsigned: Vec<i64>,
    /// [`Memory::contrary`] and [`Memory::incomplete`] after this check.
    contrary: Vec<Held>,
    incomplete: bool,
}

/// What a check saw of one repository.
#[derive(Clone, Default)]
struct StoreRead {
    view: StoreView,
    can_accept: bool,
    detail: Option<String>,
    versions: Option<Versions>,
    hidden: u64,
    rejected: u64,
    /// Names under `locks/` that are not anchors.
    strangers: u64,
    /// The latest anchor of the log that is there.
    latest: Option<Anchor>,
    gone: Vec<Anchor>,
    /// The remembered anchors that a whole list does not have: those of `gone`,
    /// and those that a hidden or a later one accounts for.
    absent: Vec<Anchor>,
    /// What was listed, until it has been tidied.
    set: Option<AnchorSet>,
}

impl Read {
    /// The anchors the check matched, each with its repository.
    pub(super) fn matched(&self) -> impl Iterator<Item = (&str, Anchor)> {
        self.stores.iter().flat_map(|(id, store)| {
            let matched = store
                .view
                .anchors
                .iter()
                .filter(|a| self.report.confirms(a));
            matched.map(move |anchor| (id.as_str(), *anchor))
        })
    }
}

/// The end of the log as a check saw it.
#[derive(Clone)]
pub(super) struct Tail {
    /// The head and its hash.
    pub(super) head: i64,
    pub(super) hash: String,
    /// The last row up to the head, and the hash of its body.
    pub(super) end: Option<(i64, [u8; 32])>,
    /// How many rows there were beyond the head, and a digest of them.
    pub(super) beyond: (u64, blake3::Hash),
    /// The same of the rows whose columns say something else than their bodies.
    pub(super) columns: (u64, blake3::Hash),
}

/// The rows whose columns an administrator let the next check rewrite: those up
/// to a number, as long as these are the ones that differ.
type Repair = (i64, (u64, blake3::Hash));

/// Why the last check does not allow a deletion.
pub(super) enum Uncovered {
    Lost,
    Overflow,
    Mismatch,
    NotChecked,
    /// What is in the way, as sentences.
    Unconfirmed(String),
}

/// What the last check allows.
pub(super) struct Covered {
    pub confirmed_to: i64,
    /// The anchor that confirms that record.
    pub anchor: Option<Anchor>,
}

/// Whether the log up to record `seq` may be deleted: a check of this process,
/// at most a day old, found it to match its anchors at least that far, and no
/// repository has changed since.
pub(super) async fn covers(
    state: &AppState,
    seq: i64,
) -> anyhow::Result<Result<Covered, Uncovered>> {
    let memory = stores::current(state);
    if memory.lost {
        return Ok(Err(Uncovered::Lost));
    }
    let (checked, stale) = {
        let schedule = state.audit.integrity.schedule();
        (schedule.last.clone(), schedule.stale)
    };
    let Some(checked) = checked else {
        return Ok(Err(Uncovered::NotChecked));
    };
    if stale {
        return Ok(Err(Uncovered::Unconfirmed(
            "The log has not been checked since the last decision about it.".into(),
        )));
    }
    let Some(read) = checked.read.as_ref() else {
        return Ok(Err(Uncovered::Unconfirmed("The last check failed.".into())));
    };
    if read.report.overflow {
        return Ok(Err(Uncovered::Overflow));
    }
    if !read.report.problems.is_empty() {
        return Ok(Err(Uncovered::Mismatch));
    }
    if checked.failed {
        return Ok(Err(Uncovered::Unconfirmed("The last check failed.".into())));
    }
    if state.audit.monotonic_ms().saturating_sub(checked.mono) > CHECK_EVERY_MS {
        return Ok(Err(Uncovered::Unconfirmed(
            "The last check is more than a day old.".into(),
        )));
    }
    let in_the_way = |name: &str, reason: Option<Reason>| {
        let why = match reason {
            Some(Reason::Unreachable) => "it did not answer",
            Some(Reason::Partial) => "its anchors could not all be read",
            Some(Reason::Crowded) => "it has too many names under locks/",
            Some(Reason::Behind) => "no anchor could be written to it lately",
            Some(Reason::NewerVersion) => "its anchors were made by a newer version",
            Some(Reason::StoreChanged) => "it is not the one the log knows",
            _ => "it has no anchor of the log yet",
        };
        Uncovered::Unconfirmed(format!(
            "{name}: {why}. Fix it, connect another repository, or stop using this one for the \
             audit log."
        ))
    };
    let listed = stores::list_of(state, &memory).await?;
    let used = |id: &str| memory.stores.get(id).is_none_or(|known| known.used);
    if let Some(changed) = listed.iter().find(|s| s.differs.is_some() && used(&s.id)) {
        return Ok(Err(in_the_way(&changed.name, Some(Reason::StoreChanged))));
    }
    let views: Vec<StoreView> = read.stores.values().map(|s| s.view.clone()).collect();
    let (found, _) = outcome(&read.report, &views, checked.at);
    let confirmed_to = read.report.confirmed_to;
    if !matches!(found, Outcome::Ok | Outcome::Acknowledged) || seq > confirmed_to {
        let ill = read.stores.iter().find_map(|(id, store)| {
            let reason = store_state(&read.report, &store.view, checked.at)?;
            Some((id, reason))
        });
        let (id, reason) = match ill {
            Some((id, reason)) => (Some(id), Some(reason)),
            None => (None, None),
        };
        let name = listed.iter().find(|s| Some(&s.id) == id).map(|s| &s.name);
        return Ok(Err(in_the_way(
            name.map_or("The audit log", |name| name),
            reason,
        )));
    }
    Ok(Ok(Covered {
        confirmed_to,
        anchor: read.confirmed,
    }))
}

/// What the last check found and nobody had acknowledged.
pub fn problems(state: &AppState) -> Vec<Problem> {
    let last = state.audit.integrity.schedule().last.clone();
    let read = last.as_ref().and_then(|checked| checked.read.as_ref());
    read.map(|read| read.report.problems.clone())
        .unwrap_or_default()
}

/// What the last check read, for a decision about what it found.
pub(super) fn last_read(state: &AppState) -> Option<Arc<Read>> {
    let last = state.audit.integrity.schedule().last.clone();
    last.and_then(|checked| checked.read.clone())
}

/// Called before a decision is committed: a check that is under way no longer
/// counts.
pub(super) fn deciding(state: &AppState) {
    let mut schedule = state.audit.integrity.schedule();
    schedule.decisions += 1;
    schedule.stale = true;
}

/// Shows a decision at once, until the check asked for here has ended: the
/// problems of `closed` are gone, `taken` are acknowledged, and what was said
/// of the repository `store` is no longer true.
pub(super) fn decided(
    state: &AppState,
    store: Option<&str>,
    closed: &HashSet<Id>,
    taken: Vec<Acknowledgement>,
    repair: Option<Repair>,
) {
    {
        let mut schedule = state.audit.integrity.schedule();
        if let Some(last) = &schedule.last
            && let Some(read) = &last.read
        {
            let mut read = (**read).clone();
            read.report.problems.retain(|p| !closed.contains(&p.id));
            read.report.acknowledged.extend(taken);
            if let Some(id) = store {
                read.stores.remove(id);
            }
            let checked = Checked {
                read: Some(Arc::new(read)),
                ..**last
            };
            schedule.last = Some(Arc::new(checked));
        }
        schedule.repair = repair.or(schedule.repair);
        if let Some(id) = store {
            schedule.ill.remove(id);
        }
    }
    ask(state);
}

/// How many decisions there have been.
pub(super) fn decisions(state: &AppState) -> u64 {
    state.audit.integrity.schedule().decisions
}

/// How many checks have ended.
pub fn checks(state: &AppState) -> u64 {
    state.audit.integrity.schedule().checks
}

/// Whether the last check that could be done read the whole repository and
/// `anchor` was not there, and the memory does not lose it to the next one.
pub(super) fn absent(state: &AppState, id: &str, anchor: &Anchor) -> bool {
    let gone = &stores::current(state).gone;
    let room = gone.len() < state.audit.held_limit() || gone.iter().any(|h| h.anchor == *anchor);
    let read = last_read(state);
    room && read
        .and_then(|read| Some(read.stores.get(id)?.absent.contains(anchor)))
        .unwrap_or(false)
}

/// Whether the last check confirmed the log with this repository.
pub(super) fn confirmed(state: &AppState, id: &str) -> bool {
    let last = state.audit.integrity.schedule().last.clone();
    last.and_then(|checked| {
        let read = checked.read.as_ref()?;
        let store = read.stores.get(id)?;
        Some(!checked.failed && store_state(&read.report, &store.view, checked.at).is_none())
    })
    .unwrap_or(false)
}

/// Asks for a check now. One that is running is the one that was asked for.
pub fn ask(state: &AppState) {
    let mut schedule = state.audit.integrity.schedule();
    if !schedule.busy {
        schedule.asked = true;
    }
}

/// Runs the check if one is due at `now`, and says whether it did.
pub async fn step(state: &AppState, now: i64) -> bool {
    let mono = state.audit.monotonic_ms();
    {
        let mut schedule = state.audit.integrity.schedule();
        let wanted = state.audit.check_wanted.load(Ordering::SeqCst);
        let due = schedule.asked
            || match schedule.last {
                // The repositories get their first anchors in this minute.
                None => mono.saturating_sub(schedule.born) >= FIRST_CHECK_AFTER_MS,
                Some(_) => wanted || mono >= schedule.next,
            };
        if !due {
            return false;
        }
        schedule.asked = false;
    }
    check(state, now).await;
    true
}

/// Runs the checks, and after each the batches of retention, until `stop`.
pub async fn run(state: AppState, stop: CancellationToken) -> anyhow::Result<()> {
    let mut every = tokio::time::interval(Duration::from_secs(1));
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut next_batch = 0;
    loop {
        tokio::select! {
            _ = stop.cancelled() => return Ok(()),
            _ = every.tick() => {}
        }
        // A check that was asked for comes before the next batch.
        if step(&state, now_ms()).await {
            next_batch = 0;
            continue;
        }
        let mono = state.audit.monotonic_ms();
        if mono < next_batch {
            continue;
        }
        let more = retention::expire(&state, now_ms())
            .await
            .unwrap_or_else(|error| {
                tracing::warn!(%error, "deleting expired audit records failed");
                false
            });
        let wait = if more { BATCH_EVERY_MS } else { RETRY_EVERY_MS };
        next_batch = mono.saturating_add(wait);
    }
}

/// Checks the log now, one check at a time.
pub async fn check(state: &AppState, now: i64) {
    let _running = state.audit.integrity.lock().await;
    state.audit.check_wanted.store(false, Ordering::SeqCst);
    let (decisions, repair) = {
        let mut schedule = state.audit.integrity.schedule();
        schedule.busy = true;
        (schedule.decisions, schedule.repair.take())
    };
    if let Some(repair) = repair
        && let Err(error) = repair_columns(state, repair).await
    {
        // What is left is named again, and acknowledged again.
        tracing::warn!("repairing the columns of the audit log failed: {error:#}");
    }
    let mut result = match read(state, now).await {
        Ok(read) => publish(state, &read, decisions).await.map(|()| read),
        Err(error) => Err(error),
    };
    let sets = match &mut result {
        Ok(read) => {
            let sets = read.stores.iter_mut();
            sets.filter_map(|(id, store)| Some((id.clone(), store.set.take()?)))
                .collect()
        }
        Err(_) => BTreeMap::new(),
    };
    let Some(read) = conclude(state, result, decisions, now) else {
        return;
    };
    let removed = tidy(state, &read, sets, decisions, now).await;
    let mono = state.audit.monotonic_ms();
    let mut schedule = state.audit.integrity.schedule();
    // Names that are still going are worth another look at once, a few times.
    schedule.chased = if removed > 0 { schedule.chased + 1 } else { 0 };
    match schedule.chased {
        0 => {}
        1..=CHASES => schedule.next = mono,
        _ => schedule.next = mono.saturating_add(RETRY_EVERY_MS),
    }
    schedule.chased = schedule.chased.min(CHASES);
}

/// Shows what a check found, and returns it; none if it could not be done, or
/// an administrator has decided something since.
fn conclude(
    state: &AppState,
    result: anyhow::Result<Read>,
    decisions: u64,
    now: i64,
) -> Option<Arc<Read>> {
    if let Err(error) = &result {
        tracing::error!("the check of the audit log failed: {error:#}");
    }
    let mono = state.audit.monotonic_ms();
    // Before the schedule is locked: an anchor's pass takes the two in the
    // other order.
    let reached: BTreeMap<String, u64> = result
        .iter()
        .flat_map(|read| read.stores.keys())
        .filter_map(|id| Some((id.clone(), anchor::status(state, id).reached?)))
        .collect();
    let mut schedule = state.audit.integrity.schedule();
    if schedule.decisions != decisions {
        (schedule.busy, schedule.asked) = (false, true);
        return None;
    }
    let failed = result.is_err();
    schedule.stale &= failed;
    // What a pass of retention ran into is looked at again after a good check.
    if let Ok(read) = &result
        && !mismatched(&read.report)
    {
        state.audit.retention.clear();
    }
    let read = match result {
        Ok(read) => Some(Arc::new(read)),
        // What was found wrong is not taken back by a check that could not be done.
        Err(_) => schedule
            .last
            .as_ref()
            .and_then(|last| last.read.clone())
            .filter(|read| mismatched(&read.report)),
    };
    let unconfirmed: BTreeSet<String> = read
        .iter()
        .filter(|_| !failed)
        .flat_map(|read| {
            read.stores
                .iter()
                .filter(|(_, store)| store_state(&read.report, &store.view, now).is_some())
                .map(|(id, _)| id.clone())
        })
        .collect();
    let confirmed = !failed
        && read.as_ref().is_some_and(|read| {
            let views: Vec<StoreView> = read.stores.values().map(|s| s.view.clone()).collect();
            outcome(&read.report, &views, now).0 != Outcome::Unconfirmed
        });
    let anew = unconfirmed
        .difference(&schedule.unconfirmed)
        .next()
        .is_some();
    // A check that could not be done says nothing about any repository.
    schedule.failures = if failed {
        schedule.failures.saturating_add(1)
    } else {
        0
    };
    if let Some(read) = read.as_ref().filter(|_| !failed) {
        let before = std::mem::take(&mut schedule.ill);
        for (id, store) in &read.stores {
            let Some(&reached) = reached.get(id) else {
                continue;
            };
            match store_state(&read.report, &store.view, now) {
                None | Some(Reason::StoreChanged) => continue,
                // An anchor may match nothing because of what is wrong.
                Some(Reason::Behind | Reason::NoAnchors) if mismatched(&read.report) => continue,
                Some(_) => {}
            }
            let mut ill = before
                .get(id)
                .copied()
                .filter(|ill| ill.reached == reached)
                .unwrap_or(Ill {
                    since: mono,
                    reached,
                    long: false,
                });
            ill.long |= mono.saturating_sub(ill.since) >= RETRY_EVERY_MS;
            schedule.ill.insert(id.clone(), ill);
        }
    }
    let wait = if !confirmed || anew || schedule.ill.values().any(|ill| !ill.long) {
        RETRY_EVERY_MS
    } else {
        CHECK_EVERY_MS
    };
    schedule.next = mono.saturating_add(wait);
    schedule.unconfirmed = unconfirmed;
    schedule.last = Some(Arc::new(Checked {
        at: now,
        mono,
        failed,
        read: read.clone(),
    }));
    schedule.checks += 1;
    schedule.busy = false;
    read.filter(|_| !failed)
}

/// Removes from the repositories just read what nothing needs. Returns how
/// many names that are not anchors went.
async fn tidy(
    state: &AppState,
    read: &Read,
    mut sets: BTreeMap<String, AnchorSet>,
    decisions: u64,
    now: i64,
) -> u64 {
    let views: Vec<StoreView> = read.stores.values().map(|s| s.view.clone()).collect();
    let clean = matches!(
        outcome(&read.report, &views, now).0,
        Outcome::Ok | Outcome::Acknowledged
    );
    let removed = AtomicU64::new(0);
    for (id, store) in &read.stores {
        let set = sets.remove(id);
        let reason = store_state(&read.report, &store.view, now);
        // Only of a whole list can one anchor be said to stand for another.
        let thin = set
            .as_ref()
            .filter(|set| clean && reason.is_none() && !set.truncated)
            .map(|set| anchor::Thin {
                set,
                report: &read.report,
                log: read.log,
            });
        let litter =
            store.rejected > 0 || matches!(reason, Some(Reason::Partial | Reason::Crowded));
        if thin.is_some() || litter {
            let tidied = anchor::tidy(state, id, thin, litter, decisions, now, &removed);
            if tokio::time::timeout(state.audit.read_limit(), tidied)
                .await
                .is_err()
            {
                tracing::warn!(repository = id, "removing anchors did not end in time");
            }
        }
    }
    removed.into_inner()
}

fn mismatched(report: &Report) -> bool {
    report.overflow || !report.problems.is_empty()
}

pub(super) fn hex_bytes<const N: usize>(hex: &str) -> Option<[u8; N]> {
    data_encoding::HEXLOWER
        .decode(hex.as_bytes())
        .ok()?
        .try_into()
        .ok()
}

/// Reads the anchors, then the records, and holds the one against the other.
async fn read(state: &AppState, now: i64) -> anyhow::Result<Read> {
    // Taken before anything is listed: an anchor put meanwhile is not missed.
    let memory = stores::current(state);
    let listed = stores::list_of(state, &memory).await?;
    let log_id: String = sqlx::query_scalar("SELECT log_id FROM audit_head WHERE id = 1")
        .fetch_one(&state.db.pool)
        .await?;
    let log: Id = hex_bytes(&log_id).unwrap_or_default();
    let read_stores = read_stores(state, &memory, &listed, log, now).await?;
    state.audit.after_listing().await;

    let remembered = memory.points();
    let points: Vec<Anchor> = read_stores
        .values()
        .flat_map(|store| store.view.anchors.iter().copied())
        .chain(remembered)
        .chain(memory.gone.iter().map(|held| held.anchor))
        .collect();

    let mut conn = state.db.pool.acquire().await?;
    let keys = memory.keys();
    let mut unsigned = Vec::new();
    let verifier = Verifier::for_log(
        log,
        points.iter().copied(),
        keys.clone(),
        memory.acknowledged(),
    )
    .with_max_breaks(state.audit.break_limit());
    let (mut report, tail) = records(&mut conn, verifier, &keys, &mut unsigned).await?;
    let head = tail.head;
    let confirmed = points
        .iter()
        .find(|a| a.seq == report.confirmed_to && report.confirms(a))
        .copied();

    let forgiven = forgiven_points(&report);
    let new_gone = read_stores
        .iter()
        .flat_map(|(id, store)| store.gone.iter().map(move |anchor| (id, anchor)));
    let mut shown_by = HashMap::new();
    let listed_anchors = read_stores
        .iter()
        .flat_map(|(id, store)| store.view.anchors.iter().map(move |a| (id, a)));
    let held = memory.contrary.iter().chain(&memory.gone);
    let held = held.map(|held| (&held.store, held.anchor));
    let known = memory.stores.iter();
    let known = known.flat_map(|(id, known)| known.points().map(move |a| (id, a)));
    let listed_anchors = listed_anchors.map(|(id, a)| (id, *a));
    for (store, anchor) in listed_anchors.chain(held).chain(known) {
        shown_by
            .entry(anchor.point_id())
            .or_insert_with(|| (store.clone(), anchor.seq));
    }
    let limit = state.audit.held_limit();
    let (contrary, dropped) = contrary(&report, &points, &shown_by, &memory.contrary, limit);
    // What found no room is seen again only where every repository is read, and
    // not if its repository is no longer used.
    let unread = memory.incomplete && read_stores.values().any(|s| s.view.state.is_some());
    let unseen = unread || memory.incomplete && !dropped && !report.problems.is_empty();
    report.overflow |= unread;
    report.more |= unseen;
    let mut gone = HashSet::new();
    for (store, anchor) in memory
        .gone
        .iter()
        .map(|gone| (&gone.store, &gone.anchor))
        .chain(new_gone)
    {
        let point = anchor.point_id();
        if forgiven.contains(&point) || !gone.insert(point) {
            continue;
        }
        let mut problem = Problem::new(ProblemKind::AnchorGone, anchor.seq, anchor.seq);
        problem.id = problem_id(&log, ProblemKind::AnchorGone, &[point]);
        (problem.from_at, problem.to_at) = (Some(anchor.created), Some(anchor.created));
        problem.points = vec![point];
        report.problems.push(problem);
        shown_by.insert(point, (store.clone(), anchor.seq));
    }

    let started = state.started_at_ms;
    let others = read_stores
        .values()
        .flat_map(|store| &store.view.anchors)
        .chain(contrary.iter().map(|held| &held.anchor))
        .filter(|a| a.log == log && a.created >= started && !state.audit.anchors.put_here(a))
        .map(Anchor::point_id)
        .collect();
    let unanchored_since =
        sqlx::query_scalar::<_, Option<i64>>("SELECT MIN(at) FROM audit_events WHERE seq > $1")
            .bind(report.confirmed_to)
            .fetch_one(&mut *conn)
            .await
            .ok()
            .flatten();
    tracing::debug!(head, records = report.records, "the audit log checked");
    let read = Read {
        log,
        tail,
        confirmed,
        report,
        stores: read_stores,
        unanchored_since,
        others,
        shown_by,
        unsigned,
        contrary,
        incomplete: dropped || unseen,
    };
    Ok(read)
}

fn forgiven_points(report: &Report) -> HashSet<Id> {
    let gaps = report.acknowledged.iter().map(|ack| &ack.gap);
    gaps.flat_map(|gap| gap.points.iter().copied()).collect()
}

/// The anchors that contradict the log, to be met by every check from now on:
/// those of the problems in `report`, then those remembered `before` that the
/// log does not match and nobody acknowledged, which may lie where it has no
/// records now. At most `limit`; also says whether a problem lost one to that.
fn contrary(
    report: &Report,
    points: &[Anchor],
    shown_by: &HashMap<Id, (String, i64)>,
    before: &[Held],
    limit: usize,
) -> (Vec<Held>, bool) {
    let problems = &report.problems;
    let open: HashSet<Id> = problems.iter().flat_map(|p| p.points.clone()).collect();
    let mut logs: HashSet<Id> = problems.iter().flat_map(|p| p.logs.clone()).collect();
    let gaps = report.acknowledged.iter().map(|ack| &ack.gap);
    let forgiven_logs: HashSet<Id> = gaps.flat_map(|gap| gap.logs.iter().copied()).collect();
    let forgiven = forgiven_points(report);

    let mut held = Vec::new();
    let mut seen = HashSet::new();
    // The remembered ones first, so that one of another log stays the same.
    for anchor in before.iter().map(|held| &held.anchor).chain(points) {
        let point = anchor.point_id();
        if (open.contains(&point) || logs.remove(&anchor.log)) && seen.insert(point) {
            let store = shown_by.get(&point).map(|(store, _)| store.clone());
            held.push(Held {
                store: store.unwrap_or_default(),
                anchor: *anchor,
            });
        }
    }
    let dropped = held.len() > limit;
    let kept = before.iter().filter(|held| {
        let point = held.anchor.point_id();
        !seen.contains(&point)
            && !report.confirms(&held.anchor)
            && !forgiven.contains(&point)
            && !forgiven_logs.contains(&held.anchor.log)
    });
    held.extend(kept.cloned());
    held.truncate(limit);
    (held, dropped)
}

/// Reads every repository the log uses, a few at a time, and notes the others.
async fn read_stores(
    state: &AppState,
    memory: &Memory,
    listed: &[Listed],
    log: Id,
    now: i64,
) -> anyhow::Result<BTreeMap<String, StoreRead>> {
    let mut read = BTreeMap::new();
    let mut tasks = Vec::new();
    for store in listed {
        let known = memory.stores.get(&store.id);
        if known.is_some_and(|known| !known.used) {
            continue;
        }
        match (known, store.differs) {
            (Some(known), None) => tasks.push((store.id.clone(), known.clone())),
            _ => {
                let openable =
                    store.place.is_some() && stores::acceptable(state, &store.id).await.is_ok();
                let changed = StoreRead {
                    view: StoreView {
                        state: Some(Reason::StoreChanged),
                        ..StoreView::default()
                    },
                    can_accept: openable,
                    ..StoreRead::default()
                };
                read.insert(store.id.clone(), changed);
            }
        }
    }
    for chunk in tasks.chunks(AT_ONCE) {
        let running: Vec<_> = chunk
            .iter()
            .map(|(id, known)| {
                let task = read_store(state.clone(), id.clone(), known.clone(), log, now);
                (id, tokio::spawn(task))
            })
            .collect();
        for (id, task) in running {
            read.insert(id.clone(), task.await.context("reading a repository")?);
        }
    }
    Ok(read)
}

/// Why a repository was not read.
fn unread(reason: Reason, detail: String) -> StoreRead {
    StoreRead {
        view: StoreView {
            state: Some(reason),
            ..StoreView::default()
        },
        detail: Some(redact_signatures(&detail)),
        ..StoreRead::default()
    }
}

async fn read_store(state: AppState, id: String, known: Known, log: Id, now: i64) -> StoreRead {
    let progress = Arc::new(Progress {
        scanned: AtomicU64::new(0),
        other: AtomicU64::new(0),
    });
    let limit = state.audit.read_limit();
    let all = tokio::time::timeout(limit, list_anchors(&state, &id, &known, &progress)).await;
    let scanned = progress.scanned.load(Ordering::Relaxed);
    let strangers = progress.other.load(Ordering::Relaxed);
    let mut read = match all {
        Ok(Ok((set, gone, absent))) => StoreRead {
            absent,
            ..seen(set, gone, log, now)
        },
        Ok(Err(OpenError::Differs(_))) => unread(Reason::StoreChanged, String::new()),
        Ok(Err(OpenError::Failed(error))) => unread(Reason::Unreachable, format!("{error:#}")),
        Err(_) if scanned > 0 => unread(Reason::Partial, unfinished(scanned, strangers)),
        Err(_) => unread(Reason::Unreachable, "It did not answer in time.".into()),
    };
    read.strangers = strangers;
    read
}

fn unfinished(scanned: u64, strangers: u64) -> String {
    let read = format!("The list of locks/ did not finish in time: {scanned} objects were read");
    match strangers {
        0 => format!("{read}."),
        _ => format!(
            "{read}, {strangers} of them are not anchors. Remove the files that are not \
             anchors by hand."
        ),
    }
}

/// The anchors of a repository, those the server put there that are gone, and
/// all of those that are not there.
async fn list_anchors(
    state: &AppState,
    id: &str,
    known: &Known,
    progress: &Progress,
) -> Result<(AnchorSet, Vec<Anchor>, Vec<Anchor>), OpenError> {
    let failed = |error: lodestore_format::Error| OpenError::Failed(error.into());
    let _busy = state.audit.anchors.busy(id).lock_owned().await;
    let opened = stores::open(state, id).await?;
    let (k_srv, repo_id) = (opened.keys.k_srv(), opened.keys.repo_id());
    let limit = state.audit.name_limit();
    let set = read_anchors(&opened.store, k_srv, repo_id, limit, progress)
        .await
        .map_err(failed)?;
    let (mut gone, mut absent) = (Vec::new(), Vec::new());
    // Only a whole list can say that something is not in it.
    if !set.truncated && set.versions != Versions::Refused {
        let mut points: Vec<Anchor> = [known.placed, known.matched]
            .into_iter()
            .flatten()
            .collect();
        points.dedup();
        for point in points {
            let listed = set.live.iter().chain(&set.hidden);
            // A later one of the same log shows that the memory is the older.
            let accounted = listed.into_iter().any(|a| {
                *a == point || a.log == point.log && (a.created, a.seq) > (point.created, point.seq)
            });
            if accounted {
                if !set.live.contains(&point) {
                    absent.push(point);
                }
                continue;
            }
            let key = point.key(k_srv, repo_id).map_err(failed)?;
            let found = opened.store.stat(&key).await;
            if found
                .map_err(|error| OpenError::Failed(error.into()))?
                .is_none()
            {
                gone.push(point);
                absent.push(point);
            }
        }
    }
    Ok((set, gone, absent))
}

fn seen(set: AnchorSet, gone: Vec<Anchor>, log: Id, now: i64) -> StoreRead {
    let view = StoreView::from(&set);
    let hidden = set.hidden.iter().filter(|a| stays(a, &set, now)).count();
    let latest = set
        .live
        .iter()
        .filter(|a| a.log == log)
        .max_by_key(|a| (a.created, a.seq))
        .copied();
    StoreRead {
        detail: if set.truncated {
            Some("There are too many names under locks/audit-v1- to read them all.".into())
        } else if set.versions == Versions::Refused {
            Some("Versions could not be listed.".into())
        } else {
            None
        },
        view,
        versions: Some(set.versions),
        hidden: hidden as u64,
        rejected: set.rejected,
        latest,
        gone,
        set: Some(set),
        ..StoreRead::default()
    }
}

/// Holds every row against the anchors, the seals and its own columns. Returns
/// the report and the number the log ends at.
async fn records(
    conn: &mut AnyConnection,
    mut verifier: Verifier,
    keys: &[SealKey],
    unsigned: &mut Vec<i64>,
) -> anyhow::Result<(Report, Tail)> {
    let ends = sqlx::query(
        "SELECT h.seq, h.hash, (SELECT MIN(seq) FROM audit_events) AS first, \
         (SELECT MAX(seq) FROM audit_events) AS last, \
         (SELECT COUNT(*) FROM audit_events) AS rows_there, \
         (SELECT COUNT(seq) FROM audit_events) AS numbered FROM audit_head h WHERE h.id = 1",
    )
    .fetch_one(&mut *conn)
    .await?;
    let unnumbered = "audit_events has a row whose seq is not a whole number: remove it by hand \
                      (SELECT * FROM audit_events ORDER BY seq shows it first or last)";
    let number = |column: &str| ends.try_get::<Option<i64>, _>(column).context(unnumbered);
    let (first, last) = (number("first")?, number("last")?);
    let (rows, numbered): (i64, i64) = (ends.try_get("rows_there")?, ends.try_get("numbered")?);
    anyhow::ensure!(rows == numbered, unnumbered);
    let head: i64 = ends.try_get("seq")?;
    let head_hash: String = ends.try_get("hash").unwrap_or_default();

    let mut read = 0;
    let (mut row_at_end, mut beyond) = (None, (0, blake3::Hasher::new()));
    let mut columns = (0, blake3::Hasher::new());
    let to = last.map_or(head, |last| last.max(head));
    let mut from = first.unwrap_or(1);
    loop {
        let (page, outcomes) = log::page(&mut *conn, from, to, PAGE).await?;
        let Some(end) = page.last() else { break };
        let end: i64 = end.try_get("seq").context(unnumbered)?;
        for row in &page {
            let seq: i64 = row.try_get("seq").context(unnumbered)?;
            let digest = digest_of(row);
            if seq <= head {
                row_at_end = Some((seq, digest));
            } else {
                add_row(&mut beyond, seq, &digest);
            }
            let rows = outcomes.get(&seq).map_or(&[][..], Vec::as_slice);
            let found = inspect(&mut *conn, &mut verifier, keys, row, seq, rows).await?;
            if found.differs {
                verifier.mark_columns(seq, &digest);
                add_row(&mut columns, seq, &digest);
            }
            if found.unsigned {
                unsigned.push(seq);
            }
        }
        read += page.len();
        let Some(next) = end.checked_add(1) else {
            break;
        };
        from = next;
    }
    // Rows that no page returns have numbers that do not compare.
    anyhow::ensure!(
        usize::try_from(rows).is_ok_and(|rows| read >= rows),
        unnumbered
    );
    let report = verifier.finish(Some((head, &head_hash)));
    let tail = Tail {
        head,
        hash: head_hash,
        end: row_at_end,
        beyond: (beyond.0, beyond.1.finalize()),
        columns: (columns.0, columns.1.finalize()),
    };
    Ok((report, tail))
}

/// The hash of the body of a row; a value of the wrong type is an empty one.
pub(super) fn digest_of(row: &AnyRow) -> [u8; 32] {
    let body = row.try_get::<String, _>("body").unwrap_or_default();
    record_hash(body.as_bytes())
}

/// Takes a row into the count and the digest of a set of rows.
pub(super) fn add_row(rows: &mut (u64, blake3::Hasher), seq: i64, digest: &[u8; 32]) {
    rows.0 += 1;
    rows.1.update(&seq.to_be_bytes()).update(digest);
}

/// What the columns of a row should say, with the hash of its body. Of a body
/// that gives no record that is only the time, as only that one is checked.
type Fix = Result<(log::Expected, String), i64>;

/// The number of a row whose columns say something else than its body.
fn differing(row: &AnyRow, outcomes: &HashMap<i64, Vec<AnyRow>>) -> Option<(i64, Fix)> {
    let seq: i64 = row.try_get("seq").ok()?;
    let body = row.try_get::<String, _>("body").ok()?;
    let Ok(record) = Record::parse(&body) else {
        let at = Envelope::parse(&body).ok()?.at;
        return (row.try_get::<i64, _>("at").ok() != Some(at)).then_some((seq, Err(at)));
    };
    let rows = outcomes.get(&seq).map_or(&[][..], Vec::as_slice);
    let expected = log::Expected::of(&record, seq, rows);
    let hash = data_encoding::HEXLOWER.encode(&record_hash(body.as_bytes()));
    let held = row.try_get::<String, _>("hash").is_ok_and(|h| h == hash);
    (!held || !expected.held_by(row)).then_some((seq, Ok((expected, hash))))
}

/// [`Tail::columns`] as it is now.
pub(super) async fn columns(state: &AppState) -> anyhow::Result<(u64, blake3::Hash)> {
    let mut columns = (0, blake3::Hasher::new());
    let mut from = i64::MIN;
    loop {
        let mut conn = state.db.pool.acquire().await?;
        let (page, outcomes) = log::page(&mut conn, from, i64::MAX, PAGE).await?;
        drop(conn);
        for row in &page {
            if let Some((seq, _)) = differing(row, &outcomes) {
                add_row(&mut columns, seq, &digest_of(row));
            }
        }
        let next = match page.last() {
            Some(end) => end.try_get::<i64, _>("seq")?.checked_add(1),
            None => None,
        };
        let Some(next) = next else {
            return Ok((columns.0, columns.1.finalize()));
        };
        from = next;
    }
}

/// Rewrites from their bodies the columns that say something else, unless those
/// are no longer the rows that were acknowledged.
async fn repair_columns(state: &AppState, (upto, shown): Repair) -> anyhow::Result<()> {
    anyhow::ensure!(
        columns(state).await? == shown,
        "other rows differ than were acknowledged"
    );
    let mut from = i64::MIN;
    loop {
        let mut conn = state.db.pool.acquire().await?;
        let (page, outcomes) = log::page(&mut conn, from, upto, PAGE).await?;
        drop(conn);
        let Some(end) = page.last() else {
            return Ok(());
        };
        let end: i64 = end.try_get("seq")?;
        if page.iter().any(|row| differing(row, &outcomes).is_some()) {
            let mut tx = log::begin(state).await?;
            // The head first, so that no outcome is laid over a row meanwhile.
            sqlx::query("UPDATE audit_head SET seq = seq WHERE id = 1")
                .execute(&mut *tx)
                .await?;
            let (page, outcomes) = log::page(&mut tx, from, end, PAGE).await?;
            for (seq, fix) in page.iter().filter_map(|row| differing(row, &outcomes)) {
                match fix {
                    Ok((expected, hash)) => expected.write(&mut tx, seq, &hash).await?,
                    Err(at) => {
                        sqlx::query("UPDATE audit_events SET at = $1 WHERE seq = $2")
                            .bind(at)
                            .bind(seq)
                            .execute(&mut *tx)
                            .await?;
                    }
                }
            }
            tx.commit().await?;
        }
        let Some(next) = end.checked_add(1) else {
            return Ok(());
        };
        from = next;
    }
}

/// What the check found of one row.
#[derive(Default)]
struct Found {
    /// Its columns say something else than its body, see [`differing`].
    differs: bool,
    /// It is a record in force that lacks a seal.
    unsigned: bool,
}

async fn inspect(
    conn: &mut AnyConnection,
    verifier: &mut Verifier,
    keys: &[SealKey],
    row: &AnyRow,
    seq: i64,
    outcomes: &[AnyRow],
) -> anyhow::Result<Found> {
    // A value of the wrong type is an edit, not a failure.
    let text = |column: &str| row.try_get::<String, _>(column).unwrap_or_default();
    let (body, hash, seals) = (text("body"), text("hash"), seal_keys::parse(&text("seals")));
    verifier.push(seq, &hash, &body, &seals);
    let digest = record_hash(body.as_bytes());
    let hashed = hash == data_encoding::HEXLOWER.encode(&digest);
    let Ok(record) = Record::parse(&body) else {
        // Of such a body only the time may still be read, and only that column
        // is held against it: the others could never be repaired. A wrong hash
        // already breaks the link to the next record.
        let mut found = Found::default();
        if let Ok(envelope) = Envelope::parse(&body) {
            found.differs = row.try_get::<i64, _>("at").ok() != Some(envelope.at);
            verifier.mark_unsealed(seq, &digest);
        }
        return Ok(found);
    };
    let expected = log::Expected::of(&record, seq, outcomes);
    let mut found = Found {
        differs: !hashed || !expected.held_by(row),
        unsigned: false,
    };
    if !found.differs
        && row.try_get::<String, _>("search").ok().as_ref() != Some(&expected.columns.search)
    {
        // How a text is searched depends on the version of the server.
        sqlx::query("UPDATE audit_events SET search = $1 WHERE seq = $2")
            .bind(&expected.columns.search)
            .bind(seq)
            .execute(&mut *conn)
            .await?;
    }
    // Without any key no seal can be said to be lost.
    if keys.is_empty() || !is_service(&record) {
        return Ok(found);
    }
    if !is_sealed(keys, seq, &digest, &seals) {
        verifier.mark_unsealed(seq, &digest);
        return Ok(found);
    }
    found.unsigned = !seal_keys::missing(keys, &digest, &seals).is_empty();
    Ok(found)
}

/// Remembers what the check saw of each repository, and seals what a repository
/// connected later has not sealed yet.
async fn publish(state: &AppState, read: &Read, decisions: u64) -> anyhow::Result<()> {
    let confirmed = &read.report;
    let limit = state.audit.held_limit();
    let listed = stores::list(state).await?;
    stores::update(state, |memory| {
        // Under the lock of the memory, which a decision holds while it counts.
        if state.audit.integrity.schedule().decisions != decisions {
            return;
        }
        // The lost list is whole again once each repository has been decided on.
        if listed.iter().all(|s| memory.stores.contains_key(&s.id)) {
            memory.lost = false;
        }
        memory.contrary.clone_from(&read.contrary);
        memory.incomplete = read.incomplete;
        let forgiven = forgiven_points(confirmed);
        memory
            .gone
            .retain(|held| !forgiven.contains(&held.anchor.point_id()));
        for (id, store) in &read.stores {
            for anchor in &store.gone {
                if !forgiven.contains(&anchor.point_id())
                    && !memory.gone.iter().any(|held| held.anchor == *anchor)
                    && memory.gone.len() < limit
                {
                    memory.gone.push(Held {
                        store: id.clone(),
                        anchor: *anchor,
                    });
                }
            }
            let Some(known) = memory.stores.get_mut(id) else {
                continue;
            };
            let later = |than: Option<Anchor>, a: &Anchor| {
                than.is_none_or(|b| (a.created, a.seq) > (b.created, b.seq))
            };
            let matched = store
                .view
                .anchors
                .iter()
                .filter(|a| confirmed.confirms(a))
                .max_by_key(|a| (a.seq, a.created));
            if let Some(matched) = matched
                && known.matched.is_none_or(|old| matched.seq > old.seq)
            {
                known.matched = Some(*matched);
            }
            if let Some(latest) = store.latest
                && later(known.placed, &latest)
            {
                known.placed = Some(latest);
            }
        }
    })
    .await;
    stores::sync(state).await?;
    seal_keys::extend(state, &read.unsigned).await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityOutcome {
    Ok,
    /// Confirmed, with gaps somebody acknowledged.
    Acknowledged,
    /// Nothing wrong was seen, but the anchors do not confirm the log.
    Unconfirmed,
    Mismatch,
    /// No check has ended since the server started.
    NotChecked,
}

/// What the latest check of the audit log found, and how its repositories are now.
#[derive(Debug, Serialize, ToSchema)]
pub struct AuditIntegrity {
    pub outcome: IntegrityOutcome,
    /// Why it is `unconfirmed`: `no_repository`, `no_anchors`, `unreachable`, `partial`,
    /// `crowded`, `behind`, `newer_version`, `store_changed`, `check_stalled`, `check_failed`.
    pub reasons: Vec<String>,
    /// When the latest check ended.
    pub checked_at: Option<i64>,
    pub next_at: Option<i64>,
    pub running: bool,
    /// The records the latest check read.
    pub records: u64,
    /// The last record an anchor confirms; 0 if none does.
    pub confirmed_to: i64,
    /// The time of the oldest record no anchor confirms.
    pub unanchored_since: Option<i64>,
    pub problems: Vec<IntegrityProblem>,
    /// Not every break is listed.
    pub more: bool,
    /// More is wrong than the server can remember: acknowledging does not end it.
    pub overflow: bool,
    pub acknowledged: Vec<IntegrityAcknowledgement>,
    pub stores: Vec<IntegrityStore>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct IntegrityProblem {
    pub id: String,
    /// `missing`, `changed`, `other_log`, `columns` or `anchor_gone`.
    pub kind: String,
    /// The first and the last record number.
    pub from: i64,
    pub to: i64,
    pub from_at: Option<i64>,
    pub to_at: Option<i64>,
    pub count: Option<u64>,
    /// Of `columns`: the first record numbers.
    pub records: Vec<i64>,
    /// The repository whose anchor shows it, and the record that anchor signed.
    pub store: Option<String>,
    pub anchor: Option<i64>,
    /// Another copy of this server writes to the same repository.
    pub other_server: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct IntegrityAcknowledgement {
    pub problem: String,
    pub kind: String,
    pub from: i64,
    pub to: i64,
    pub count: Option<u64>,
    pub name: Option<String>,
    pub at: i64,
    pub reason: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct IntegrityStore {
    pub id: String,
    pub name: String,
    /// `confirmed`, `not_used`, `store_changed`, `unreachable`, `partial`, `crowded`,
    /// `behind`, `newer_version` or `no_anchors`; none before the first check.
    pub state: Option<String>,
    /// What changed of a `store_changed` one: `moved`, `contents`, `key`, `missing`,
    /// `unknown` or `lost`.
    pub change: Option<String>,
    /// The repository as it is now could be accepted in place of the old one.
    pub can_accept: bool,
    /// When it last answered for an anchor, if it does not confirm the log.
    pub since: Option<i64>,
    pub detail: Option<String>,
    /// The time and the record of the last anchor put there.
    pub anchor_at: Option<i64>,
    pub anchor_record: Option<i64>,
    /// `on`, `off` or `unknown`.
    pub object_lock: String,
    /// `read`, `unsupported` or `refused`.
    pub versions: Option<String>,
    /// Anchors somebody deleted, which earlier versions still show.
    pub hidden: u64,
    /// Anchor names that fail their check.
    pub rejected: u64,
    /// There are anchors of a later version.
    pub newer: bool,
    /// Files under `locks/` that are not anchors.
    pub strangers: u64,
    /// Where the log knows it, if it has moved or is no longer connected.
    pub old_address: Option<String>,
    /// Where the database has a `store_changed` one now.
    pub address: Option<String>,
    /// Stands for that place as a whole: a decision about the repository names it.
    pub place: Option<String>,
    /// The latest decision of an administrator about it.
    pub decision: Option<IntegrityDecision>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct IntegrityDecision {
    /// Accepted as it was then, or no longer used for the audit log.
    pub accepted: bool,
    pub name: String,
    pub at: i64,
    pub reason: String,
}

/// An address as the list of repositories shows it, and the endpoint without
/// what may carry a credential.
pub(super) fn shown(place: &Place) -> String {
    let options = serde_json::from_str(&place.address).unwrap_or_default();
    let mut location = RepoLocation {
        backend: place.backend.clone(),
        options,
    };
    // The address of SFTP begins with it.
    if location.backend == "sftp" {
        return location.display();
    }
    let endpoint = location.options.remove("endpoint");
    match endpoint.filter(|endpoint| !endpoint.is_empty()) {
        Some(endpoint) => {
            let url = match endpoint.contains("://") {
                true => endpoint,
                false => format!("https://{endpoint}"),
            };
            let endpoint = public_endpoint(&url);
            let endpoint = endpoint
                .as_deref()
                .unwrap_or("an endpoint that is not a URL");
            format!("{} at {endpoint}", location.display())
        }
        None => location.display(),
    }
}

/// Stands for all that the database says of where a repository that changed is
/// now, also what [`shown`] leaves out: a decision about it holds for no other.
/// Salted, as an address may hold a credential.
pub(super) fn place_id(store: &Listed) -> Option<String> {
    static SALT: LazyLock<String> = LazyLock::new(random_token);
    let place = store.differs.and(store.place.as_ref())?;
    let json = serde_json::to_vec(&(place, &store.host_key)).ok()?;
    let key = blake3::hash(SALT.as_bytes());
    Some(
        blake3::keyed_hash(key.as_bytes(), &json)
            .to_hex()
            .to_string(),
    )
}

/// What the alerts of the log are raised from.
#[derive(Debug)]
pub struct Watch {
    /// The latest result; its repositories have the names the log remembers.
    pub log: AuditIntegrity,
    /// Repositories that have not answered for an anchor for
    /// [`UNCONFIRMED_AFTER`].
    pub silent: BTreeSet<String>,
    /// Repositories that answer, and that checks an hour apart did not confirm.
    pub unconfirmed: BTreeSet<String>,
    /// Checks in a row that could not be done.
    pub failures: u32,
    /// The list of repositories was lost.
    pub lost: bool,
    /// Retention deletes no record of the log now.
    pub blocked: bool,
}

pub async fn watch(state: &AppState) -> anyhow::Result<Watch> {
    let mut log = current(state).await?;
    let memory = stores::current(state);
    let (ill, failures) = {
        let schedule = state.audit.integrity.schedule();
        (schedule.ill.clone(), schedule.failures)
    };
    let after = i64::try_from(UNCONFIRMED_AFTER.as_millis()).unwrap_or(i64::MAX);
    let (mut silent, mut unconfirmed) = (BTreeSet::new(), BTreeSet::new());
    for store in &mut log.stores {
        if let Some(known) = memory.stores.get(&store.id) {
            store.name.clone_from(&known.name);
        }
        let status = anchor::status(state, &store.id);
        if status.quiet_ms.is_some_and(|quiet| quiet > after) {
            silent.insert(store.id.clone());
        }
        let long = ill.get(&store.id).filter(|ill| ill.long);
        if long.is_some_and(|ill| status.reached == Some(ill.reached)) {
            unconfirmed.insert(store.id.clone());
        }
    }
    let blocked = covers(state, 0).await?.is_err();
    Ok(Watch {
        blocked,
        log,
        silent,
        unconfirmed,
        failures,
        lost: memory.lost,
    })
}

/// The latest result, with what has changed since laid over it.
pub async fn current(state: &AppState) -> anyhow::Result<AuditIntegrity> {
    let (checked, born, next, busy) = {
        let schedule = state.audit.integrity.schedule();
        (
            schedule.last.clone(),
            schedule.born,
            schedule.next,
            schedule.busy || schedule.asked,
        )
    };
    let mono = state.audit.monotonic_ms();
    let memory = stores::current(state);
    let mut listed = stores::list_of(state, &memory).await?;
    listed.sort_by(|a, b| (&a.name, &a.id).cmp(&(&b.name, &b.id)));
    let mut locks = HashMap::new();
    for store in &listed {
        let repo = match find_repository(state, &store.id).await {
            Err(error) if !stores::database_failed(&error) => None,
            found => found?,
        };
        let lock = match repo {
            Some(repo) if has_object_lock(&repo) => "on",
            Some(repo) if repo.checks_json.is_some() => "off",
            _ => "unknown",
        };
        locks.insert(store.id.clone(), lock);
    }

    let read = checked.as_ref().and_then(|checked| checked.read.as_ref());
    let at = checked.as_ref().map_or(0, |checked| checked.at);
    let mut views = Vec::new();
    let mut shown_stores = Vec::new();
    for store in listed {
        let known = memory.stores.get(&store.id);
        let used = known.is_none_or(|known| known.used);
        let seen = read.and_then(|read| read.stores.get(&store.id));
        let mut view = seen.map(|seen| seen.view.clone()).unwrap_or_default();
        // What the server learns between two checks shows at once.
        if store.differs.is_some() {
            view.state = Some(Reason::StoreChanged);
        } else if view.state.is_none() && anchor::status(state, &store.id).behind {
            view.state = Some(Reason::Behind);
        }
        let reason = view.state.or_else(|| {
            let read = read?;
            match seen {
                Some(_) => store_state(&read.report, &view, at),
                None => Some(Reason::NoAnchors),
            }
        });
        let shown_state = match reason {
            _ if !used => Some("not_used"),
            Some(reason) => Some(reason.code()),
            None => read.map(|_| "confirmed"),
        };
        if used {
            views.push(view);
        }
        let ill = used && reason.is_some();
        let last = seen
            .and_then(|seen| seen.latest)
            .or_else(|| known.and_then(|known| known.placed));
        let old = known.map(|known| &known.place);
        let moved = old
            .zip(store.place.as_ref())
            .filter(|(old, new)| (&old.backend, &old.address) != (&new.backend, &new.address));
        // One that is gone has no new address, only the one the log knows.
        let gone = old.filter(|_| store.differs == Some(Differs::Missing));
        shown_stores.push(IntegrityStore {
            state: shown_state.map(Into::into),
            change: store.differs.filter(|_| used).map(|d| d.code().into()),
            can_accept: seen.is_some_and(|seen| seen.can_accept),
            since: known.filter(|_| ill).map(|known| known.alive_at),
            detail: seen
                .and_then(|seen| seen.detail.clone())
                .filter(|detail| !detail.is_empty())
                .or_else(|| anchor::status(state, &store.id).error.filter(|_| ill))
                .map(|detail| redact_signatures(&detail)),
            anchor_at: last.map(|a| a.created),
            anchor_record: last.map(|a| a.seq),
            object_lock: locks.get(&store.id).copied().unwrap_or("unknown").into(),
            versions: seen.and_then(|seen| seen.versions).map(|versions| {
                match versions {
                    Versions::Read => "read",
                    Versions::Unsupported => "unsupported",
                    Versions::Refused => "refused",
                }
                .into()
            }),
            hidden: seen.map_or(0, |seen| seen.hidden),
            rejected: seen.map_or(0, |seen| seen.rejected),
            newer: seen.is_some_and(|seen| seen.view.newer),
            strangers: seen.map_or(0, |seen| seen.strangers),
            old_address: moved.map(|(old, _)| old).or(gone).map(shown),
            address: store.differs.and(store.place.as_ref()).map(shown),
            place: place_id(&store),
            decision: known
                .and_then(|known| known.decision.as_ref())
                .map(|decision| IntegrityDecision {
                    accepted: decision.accepted,
                    name: decision.name.clone(),
                    at: decision.at,
                    reason: decision.reason.clone(),
                }),
            name: store.name,
            id: store.id,
        });
    }

    let (mut outcome, mut reasons) = match read {
        Some(read) => {
            let (found, reasons) = outcome(&read.report, &views, at);
            let found = match found {
                Outcome::Ok => IntegrityOutcome::Ok,
                Outcome::Acknowledged => IntegrityOutcome::Acknowledged,
                Outcome::Unconfirmed => IntegrityOutcome::Unconfirmed,
                Outcome::Mismatch => IntegrityOutcome::Mismatch,
            };
            (found, reasons)
        }
        None if checked.is_some() => (IntegrityOutcome::Unconfirmed, Vec::new()),
        None => (IntegrityOutcome::NotChecked, Vec::new()),
    };
    let since = checked.as_ref().map_or(born, |checked| checked.mono);
    let stalled = mono.saturating_sub(since) > STALLED_AFTER_MS;
    let failed = checked.as_ref().is_some_and(|checked| checked.failed);
    // A mismatch stays one, however old it is and whatever failed since.
    for (applies, reason) in [
        (failed, Reason::CheckFailed),
        (stalled, Reason::CheckStalled),
    ] {
        if applies {
            reasons.push(reason);
            if outcome != IntegrityOutcome::Mismatch {
                outcome = IntegrityOutcome::Unconfirmed;
            }
        }
    }

    let mut answer = AuditIntegrity {
        outcome,
        reasons: reasons.iter().map(|reason| reason.code().into()).collect(),
        checked_at: checked.as_ref().map(|checked| checked.at),
        next_at: checked
            .as_ref()
            .map(|_| now_ms().saturating_add(next.saturating_sub(mono).max(0))),
        running: busy,
        records: 0,
        confirmed_to: 0,
        unanchored_since: None,
        problems: Vec::new(),
        more: false,
        overflow: false,
        acknowledged: Vec::new(),
        stores: shown_stores,
    };
    if let Some(read) = read {
        fill(&mut answer, read);
    }
    Ok(answer)
}

/// What the report itself says.
fn fill(answer: &mut AuditIntegrity, read: &Read) {
    let report = &read.report;
    let hex = |id: &Id| data_encoding::HEXLOWER.encode(id);
    answer.records = report.records;
    answer.confirmed_to = report.confirmed_to;
    answer.unanchored_since = read.unanchored_since;
    answer.more = report.more;
    answer.overflow = report.overflow;
    // Another log has no point: the repository that holds its anchors.
    let holds = |logs: &[Id]| {
        let held = read.stores.iter().find(|(_, store)| {
            let mut anchors = store.view.anchors.iter();
            anchors.any(|anchor| logs.contains(&anchor.log))
        });
        let kept = read.contrary.iter().find(|h| logs.contains(&h.anchor.log));
        held.map(|(id, _)| id)
            .or(kept.map(|held| &held.store))
            .cloned()
    };
    answer.problems = report
        .problems
        .iter()
        .map(|problem| {
            let shown = problem.points.iter().filter_map(|p| read.shown_by.get(p));
            let shown = shown.max_by_key(|(_, record)| *record);
            IntegrityProblem {
                id: hex(&problem.id),
                kind: problem.kind.name().into(),
                from: problem.from,
                to: problem.to,
                from_at: problem.from_at,
                to_at: problem.to_at,
                count: problem.count,
                records: problem.records.clone(),
                store: shown
                    .map(|(store, _)| store.clone())
                    .or_else(|| holds(&problem.logs)),
                anchor: shown.map(|(_, record)| *record),
                other_server: problem.points.iter().any(|p| read.others.contains(p)),
            }
        })
        .collect();
    // The records of one large gap are one acknowledgement.
    for ack in &report.acknowledged {
        let problem = hex(&ack.gap.problem);
        match answer
            .acknowledged
            .iter_mut()
            .find(|a| a.problem == problem)
        {
            Some(one) => {
                one.from = one.from.min(ack.gap.from);
                one.to = one.to.max(ack.gap.to);
            }
            None => answer.acknowledged.push(IntegrityAcknowledgement {
                problem,
                kind: ack.gap.kind.clone(),
                from: ack.gap.from,
                to: ack.gap.to,
                count: ack.gap.count,
                name: ack
                    .actor
                    .as_ref()
                    .and_then(|actor| Some(actor.name.as_ref()?.as_str().to_string())),
                at: ack.at,
                reason: ack.gap.reason.clone(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Place, shown, unfinished};

    #[test]
    fn an_unfinished_list_names_what_to_remove() {
        assert_eq!(
            unfinished(7, 0),
            "The list of locks/ did not finish in time: 7 objects were read."
        );
        assert!(unfinished(7, 3).ends_with(
            "7 objects were read, 3 of them are not anchors. Remove the files that are not \
             anchors by hand."
        ));
    }

    #[test]
    fn an_address_shows_the_endpoint_without_credentials() {
        let cases = [
            (
                "s3",
                "https://u:pw@s3.example:9000/x?sig=pw",
                "s3://b at https://s3.example:9000",
            ),
            ("s3", "minio:9000", "s3://b at https://minio:9000"),
            (
                "s3",
                "https://u:p/w@s3.example",
                "s3://b at an endpoint that is not a URL",
            ),
            ("s3", "", "s3://b"),
            (
                "azblob",
                "https://a.example/?sig=pw",
                "azblob://c at https://a.example",
            ),
            ("gcs", "http://g.example#pw", "gcs://b at http://g.example"),
            ("sftp", "h.example:22", "sftp://u@h.example:22"),
            (
                "other",
                "https://u:pw@o.example",
                "other:// at https://o.example",
            ),
        ];
        for (backend, endpoint, expected) in cases {
            let options = serde_json::json!({
                "bucket": "b", "container": "c", "user": "u", "endpoint": endpoint,
            });
            let place = Place {
                backend: backend.into(),
                address: options.to_string(),
                format_repo_id: [0; 16],
                config_hash: [0; 32],
            };
            assert_eq!(shown(&place), expected, "{backend} {endpoint}");
        }
    }
}
