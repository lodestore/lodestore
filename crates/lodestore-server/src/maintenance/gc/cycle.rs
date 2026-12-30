//! The steps of a cleanup cycle. The database is advice and the bucket is
//! the truth: every step can be repeated after a restart and reaches the
//! same result from the saved state, the published marker and a listing.

use std::collections::HashSet;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, bail};
use lodestore_format::attest::{consolidate_attestations, put_attestation};
use lodestore_format::audit::anchor::ANCHOR_PREFIX;
use lodestore_format::check::is_data_error;
use lodestore_format::crypto::{BlobId, Entropy};
use lodestore_format::gc::compact::{compact_plan, write_compacted};
use lodestore_format::gc::mark::{Quarantined, ShardSet};
use lodestore_format::gc::plan::{MAX_CANDIDATES, PlanOptions};
use lodestore_format::gc::repack::repack;
use lodestore_format::gc::sweep::{
    SweepOutcome, confirm_unreferenced, purge_object, sweep_object, sweep_packs, sweep_shards,
};
use lodestore_format::gc::verify::verify_with;
use lodestore_format::gc::{SurveyProgress, candidates, survey_with};
use lodestore_format::index::{hex32, index_object_key, parse_hex32, rebuild_index};
use lodestore_format::locks::{
    GcLock, LOCKS_PREFIX, WriterLock, close_writer_marker, gc_manifest_key, lock_id_hex,
    new_lock_id, publish_gc_manifest, read_gc_locks, read_writer_locks, writer_done_key,
};
use lodestore_format::pack::pack_object_key;
use lodestore_format::snapshot::snapshot_object_key;
use lodestore_format::store::{
    BlobDelete, BlobError, BlobPurge, BlobStore, PurgeOutcome, Store, put_named,
};
use lodestore_format::verify_snapshot::verify_shard;
use lodestore_policy::{format_duration, format_size};
use sqlx::Row;
use tokio::task::JoinSet;

use super::api::{GcFullReport, GcLockedItem, WriterMarkerDto};
use super::db::{self, CycleRow};
use super::preflight::{old_agents, own_gc_ids};
use super::{GcState, StoredProgress, backups_end, bucket_retention, build_report, held_until};
use crate::audit::pass;
use crate::catalog::{OpenRepository, open_repository};
use crate::db::now_ms;
use crate::grpc::registry::{CAP_GC, CAP_SHARD_LIMIT};
use crate::jobs::ACTIVE_STATES;
use crate::jobs::restore::RestoreRecord;
use crate::maintenance::attest::memo::forget_verified_packs;
use crate::maintenance::attest::verify::repo_locks;
use crate::maintenance::attest::{
    ensure_upgraded, load_all_distrusted, load_verified, record_verified, remove_rejected,
};
use crate::state::AppState;

const PACKS_PREFIX: &str = "packs/";
const PROGRESS_PERIOD: Duration = Duration::from_secs(1);
const CLOCK_TOLERANCE_MS: i64 = 5 * 60 * 1000;
const TMP_MIN_AGE_MS: i64 = 24 * 60 * 60 * 1000;
const INDEX_PREFIX: &str = "index/";
const SNAPSHOTS_PREFIX: &str = "snapshots/";
const SWEPT_PREFIXES: [&str; 4] = [PACKS_PREFIX, INDEX_PREFIX, SNAPSHOTS_PREFIX, LOCKS_PREFIX];
const FORGOTTEN_PAGE: i64 = 256;
const PURGES_IN_FLIGHT: usize = 16;
/// The records `f` of `forgotten_snapshots` that a cleanup may remove.
const PURGEABLE: &str = "NOT EXISTS (SELECT 1 FROM snapshots s \
     WHERE s.repository_id = f.repository_id AND s.id = f.id) \
     AND NOT EXISTS (SELECT 1 FROM snapshot_tombstones t \
     WHERE t.repository_id = f.repository_id AND t.id = f.id)";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepOutcome {
    /// The cycle moved to this state; the next step can run at once.
    Advanced(GcState),
    /// Nothing to do before `until_ms`.
    Waiting { until_ms: i64 },
    /// Something outside the cycle has to finish first; try again later.
    Postponed,
    /// The cycle is over, in this state.
    Finished(GcState),
}

type Seen = Arc<Mutex<StoredProgress>>;

fn record(seen: &Seen) -> impl Fn(u64, u64) + Sync + use<> {
    let seen = Arc::clone(seen);
    move |done, total| {
        let mut seen = seen.lock().unwrap_or_else(|p| p.into_inner());
        seen.done = done;
        seen.total = total;
    }
}

/// Runs `work` and writes the progress it reports to the cycle every second.
async fn tracked<T>(
    state: &AppState,
    cycle_id: &str,
    seen: &Seen,
    work: impl Future<Output = T>,
) -> anyhow::Result<T> {
    tokio::pin!(work);
    let mut tick = tokio::time::interval(PROGRESS_PERIOD);
    loop {
        tokio::select! {
            out = &mut work => return Ok(out),
            _ = tick.tick() => {
                let progress = seen.lock().unwrap_or_else(|p| p.into_inner()).clone();
                db::set_progress(state, cycle_id, &progress).await?;
            }
        }
    }
}

fn missing_marker(gc_id: &[u8; 16]) -> anyhow::Error {
    anyhow::anyhow!(
        "The cleanup marker {} is missing from the bucket. Nothing was deleted.",
        gc_manifest_key(gc_id)
    )
}

fn cycle_gc_id(cycle: &CycleRow) -> anyhow::Result<[u8; 16]> {
    let text = cycle.gc_id.as_deref().context("the cycle has no marker")?;
    let bytes = data_encoding::HEXLOWER.decode(text.as_bytes())?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("the stored marker id is not 16 bytes"))
}

async fn own_marker(source: &OpenRepository, gc_id: &[u8; 16]) -> anyhow::Result<Option<GcLock>> {
    let locks = read_gc_locks(&source.store, source.keys.k_idx(), source.keys.repo_id()).await?;
    if locks.denied {
        bail!("The locks folder can't be read, so nothing was deleted.");
    }
    let wanted = lock_id_hex(gc_id);
    Ok(locks
        .manifests
        .into_iter()
        .find(|m| lock_id_hex(&m.gc_id) == wanted))
}

/// Stops the cycle while another server's cleanup marker is in the bucket.
/// Two servers with their own catalogs can pass the preflight at the same
/// moment. Each looks again once its own marker is up, so at least one of
/// them sees the other and stops before anything is deleted.
async fn refuse_foreign_marker(
    state: &AppState,
    cycle: &CycleRow,
    source: &OpenRepository,
) -> anyhow::Result<()> {
    let locks = read_gc_locks(&source.store, source.keys.k_idx(), source.keys.repo_id()).await?;
    if locks.denied {
        bail!("The locks folder can't be read, so nothing was deleted.");
    }
    let ours = own_gc_ids(state, &cycle.repository_id).await?;
    if let Some(foreign) = locks
        .manifests
        .iter()
        .find(|m| !ours.contains(&lock_id_hex(&m.gc_id)))
    {
        bail!(
            "Another cleanup marker ({}) is in this bucket and this server did not publish it, \
             so this cleanup stopped before deleting anything. If another server is cleaning \
             this bucket, run this one again after it finishes.",
            gc_manifest_key(&foreign.gc_id)
        );
    }
    Ok(())
}

/// Open writer markers stored before the cleanup marker. Nothing ties a
/// marker to a time but the bucket's own clock, which listings report to the
/// second, so a marker in the same second as the cleanup marker and one
/// without a time count as early.
async fn blocking_writers(
    source: &OpenRepository,
    marker: &GcLock,
) -> anyhow::Result<Vec<WriterLock>> {
    let locks =
        read_writer_locks(&source.store, source.keys.k_idx(), source.keys.repo_id()).await?;
    Ok(locks
        .into_iter()
        .filter(|w| {
            !w.done
                && match (w.modified_ms, marker.modified_ms) {
                    (Some(written), Some(published)) => written <= published,
                    _ => true,
                }
        })
        .collect())
}

fn writer_dto(lock: &WriterLock) -> WriterMarkerDto {
    WriterMarkerDto {
        key: lock.key.clone(),
        host: lock
            .marker
            .as_ref()
            .map(|m| String::from_utf8_lossy(&m.hostname).into_owned()),
        started_at: lock.modified_ms,
    }
}

/// Closes the markers that hold a waiting cycle back; returns how many.
pub async fn unlock_writers(state: &AppState, cycle: &CycleRow) -> anyhow::Result<usize> {
    let gc_id = cycle_gc_id(cycle)?;
    let source = open_repository(state, &cycle.repository_id).await?;
    let marker = own_marker(&source, &gc_id)
        .await?
        .ok_or_else(|| missing_marker(&gc_id))?;
    let blocking = blocking_writers(&source, &marker).await?;
    for lock in &blocking {
        close_writer_marker(&source.store, &lock.id).await?;
    }
    Ok(blocking.len())
}

/// Whether the marker of a failed cycle is still in the bucket.
pub async fn marker_in_bucket(state: &AppState, cycle: &CycleRow) -> anyhow::Result<bool> {
    let Ok(gc_id) = cycle_gc_id(cycle) else {
        return Ok(false);
    };
    let source = open_repository(state, &cycle.repository_id).await?;
    Ok(own_marker(&source, &gc_id).await?.is_some())
}

async fn finished(state: &AppState, cycle_id: &str) -> anyhow::Result<StepOutcome> {
    let cycle = db::load_cycle(state, cycle_id)
        .await?
        .context("the cycle is missing")?;
    Ok(StepOutcome::Finished(cycle.state))
}

/// Runs one step of the cycle from the state it is in.
pub async fn step(state: &AppState, cycle_id: &str, now_ms: i64) -> anyhow::Result<StepOutcome> {
    let cycle = db::load_cycle(state, cycle_id)
        .await?
        .context("the cycle is missing")?;
    if !cycle.state.is_active() {
        return Ok(StepOutcome::Finished(cycle.state));
    }
    let result = match cycle.state {
        GcState::Marking | GcState::Repacking => mark_and_repack(state, &cycle, now_ms).await,
        GcState::Waiting => waiting(state, &cycle, now_ms).await,
        GcState::Verifying => verifying(state, &cycle).await,
        GcState::Sweeping => sweeping(state, &cycle, now_ms).await,
        GcState::Done | GcState::Failed | GcState::Aborted => unreachable!("checked above"),
    };
    match result {
        Ok(outcome) => Ok(outcome),
        Err(error) => {
            fail(state, &cycle, &format!("{error:#}")).await?;
            Ok(StepOutcome::Finished(GcState::Failed))
        }
    }
}

/// Before the first delete a failed cycle takes its marker down: nothing
/// was removed, so the marker protects nothing. After it, the marker stays
/// and the next run continues.
async fn fail(state: &AppState, cycle: &CycleRow, message: &str) -> anyhow::Result<()> {
    tracing::warn!(cycle_id = %cycle.id, error = %message, "cleanup cycle failed");
    take_down_marker(state, &cycle.id).await;
    db::fail_cycle(state, &cycle.id, message).await
}

/// Takes the cycle's marker out of the bucket if it is there.
async fn remove_marker(state: &AppState, cycle: &CycleRow) -> anyhow::Result<()> {
    let Ok(gc_id) = cycle_gc_id(cycle) else {
        return Ok(());
    };
    let source = open_repository(state, &cycle.repository_id).await?;
    if own_marker(&source, &gc_id).await?.is_none() {
        return Ok(());
    }
    check(&sweep_object(&source.store, &gc_manifest_key(&gc_id), 0).await)
}

/// Takes down the marker of a cycle that has deleted nothing, as stored now
/// rather than as a step loaded it: the step may have published the marker
/// since. A marker that stays is reported on the cycle with its key, since
/// writers keep avoiding its packs until it goes.
pub async fn take_down_marker(state: &AppState, cycle_id: &str) {
    let cycle = match db::load_cycle(state, cycle_id).await {
        Ok(Some(cycle)) if !cycle.sweep_started => cycle,
        Ok(_) => return,
        Err(error) => {
            tracing::warn!(cycle_id, %error, "reading the cycle to take its marker down failed");
            return;
        }
    };
    if let Err(error) = remove_marker(state, &cycle).await {
        let key =
            cycle_gc_id(&cycle).map_or_else(|_| "locks/gc-…".into(), |id| gc_manifest_key(&id));
        tracing::warn!(cycle_id, %error, key, "the cleanup marker could not be removed");
        event(
            state,
            cycle_id,
            "error",
            "marker_left",
            &format!(
                "The cleanup marker {key} could not be removed: {error:#}. Backups keep avoiding \
                 its packs until it is deleted; the next cleanup run removes it."
            ),
        )
        .await;
    }
}

/// Records an event; a failure to record one never fails the cycle.
pub(crate) async fn event(
    state: &AppState,
    cycle_id: &str,
    level: &str,
    kind: &str,
    message: &str,
) {
    if let Err(error) = db::append_event(state, cycle_id, level, kind, message).await {
        tracing::warn!(cycle_id, %error, kind, "recording a cleanup event failed");
    }
}

/// Steps until the cycle waits, is postponed or ends. A cycle already
/// driven here is left alone. The driver owns the marker while it runs: an
/// abort that comes meanwhile leaves the marker to it, and it takes the
/// marker down once its step has stopped, after any compaction it wrote.
pub async fn drive(state: AppState, cycle_id: String) {
    let Some(_guard) = state.gc.claim(&cycle_id) else {
        return;
    };
    loop {
        match step(&state, &cycle_id, now_ms()).await {
            Ok(StepOutcome::Advanced(_)) => {}
            Ok(_) => break,
            Err(error) => {
                tracing::warn!(%cycle_id, %error, "cleanup step failed");
                break;
            }
        }
    }
    if let Ok(Some(cycle)) = db::load_cycle(&state, &cycle_id).await
        && cycle.state == GcState::Aborted
    {
        take_down_marker(&state, &cycle_id).await;
    }
}

/// Fails the cycle before anything is deleted when an agent that does not
/// follow the cleanup protocol has joined the repository since it started:
/// such an agent neither reads the marker nor keeps to a time limit.
async fn refuse_old_agents(state: &AppState, repository_id: &str) -> anyhow::Result<()> {
    let old = old_agents(state, repository_id, CAP_GC).await?;
    if old.is_empty() {
        return Ok(());
    }
    let hosts: Vec<&str> = old.iter().map(|h| h.hostname.as_str()).collect();
    bail!(
        "Agents that don't support cleanup joined this repository ({}). Nothing was deleted. \
         Update or revoke them, then run cleanup again.",
        hosts.join(", ")
    )
}

/// Fails the cycle before any pack is deleted when a shard cleanup could not
/// read may name a candidate and an agent that reads shards without the size
/// limit is still in the repository: it reads such a shard whole and, once the
/// marker is gone, deduplicates into the deleted pack.
async fn refuse_old_shard_readers(
    state: &AppState,
    repository_id: &str,
    candidates: &HashSet<BlobId>,
    skipped: &[(String, String)],
) -> anyhow::Result<()> {
    if candidates.is_empty() || skipped.is_empty() {
        return Ok(());
    }
    let old = old_agents(state, repository_id, CAP_SHARD_LIMIT).await?;
    if old.is_empty() {
        return Ok(());
    }
    let hosts: Vec<&str> = old.iter().map(|h| h.hostname.as_str()).collect();
    bail!(
        "{} index shard(s) could not be read by cleanup (see the skipped shards in the report), \
         and agents that read shards without the size limit ({}) may still reuse the packs they \
         name. No pack was deleted. Update or revoke those agents, then run cleanup again.",
        skipped.len(),
        hosts.join(", ")
    )
}

/// Takes down the markers this server left behind from cycles that will
/// never continue: done, aborted, or failed before deleting anything.
async fn remove_stale_markers(
    state: &AppState,
    cycle: &CycleRow,
    source: &OpenRepository,
) -> anyhow::Result<()> {
    let locks = read_gc_locks(&source.store, source.keys.k_idx(), source.keys.repo_id()).await?;
    if locks.manifests.is_empty() {
        return Ok(());
    }
    let stale = db::stale_gc_ids(state, &cycle.repository_id).await?;
    for manifest in &locks.manifests {
        let id = lock_id_hex(&manifest.gc_id);
        if cycle.gc_id.as_deref() == Some(id.as_str()) || stale.contains(&id) {
            check(&sweep_object(&source.store, &manifest.key, 0).await)?;
        }
    }
    Ok(())
}

/// Signs the shards the rebuild wrote once every frame they name opens, so
/// the next rebuild counts their packs as indexed instead of writing them
/// again. A shard whose frames do not open stays unsigned.
async fn vouch_rebuilt(
    state: &AppState,
    repository_id: &str,
    source: &OpenRepository,
    written: &[BlobId],
) -> anyhow::Result<()> {
    let mut vouched = Vec::new();
    for id in written {
        match verify_shard(&source.store, &source.keys, id).await {
            Ok(Some(_)) => vouched.push(*id),
            Ok(None) => {}
            Err(error) if is_data_error(&error) => {
                tracing::warn!(shard = %hex32(id), %error, "a rebuilt index shard does not open");
            }
            Err(error) => return Err(error.into()),
        }
    }
    if vouched.is_empty() {
        return Ok(());
    }
    record_verified(state, repository_id, &vouched).await?;
    put_attestation(
        &source.store,
        &source.keys,
        &vouched,
        &[],
        Vec::new(),
        &mut Entropy::os(),
    )
    .await?;
    Ok(())
}

fn quarantine_error(quarantined: &[Quarantined]) -> Option<String> {
    let first = quarantined.first()?;
    Some(if let Some(bound) = quarantined.iter().find(|q| q.bound) {
        format!(
            "Snapshot {} belongs to a backup job and cannot be read: {}. Nothing was deleted. \
             Run a full check, then repair the repository or delete the snapshot.",
            bound.key, bound.reason
        )
    } else {
        format!(
            "{} snapshot(s) cannot be read and are quarantined (first: {}); nothing was deleted. \
             Review them under Free up space on the repository page.",
            quarantined.len(),
            first.key
        )
    })
}

async fn mark_and_repack(
    state: &AppState,
    cycle: &CycleRow,
    now_ms: i64,
) -> anyhow::Result<StepOutcome> {
    ensure_upgraded(state, &cycle.repository_id)
        .await
        .context("signing the repository's existing index before garbage collection")?;
    let source = Arc::new(
        open_repository(state, &cycle.repository_id)
            .await
            .context("opening the repository")?,
    );
    let seen: Seen = Arc::default();
    remove_stale_markers(state, cycle, &source)
        .await
        .context("removing old cleanup markers")?;

    let rebuilt = tracked(
        state,
        &cycle.id,
        &seen,
        rebuild_index(&source.store, &source.keys, &record(&seen)),
    )
    .await?
    .context("rebuilding the index")?;
    vouch_rebuilt(state, &cycle.repository_id, &source, &rebuilt.written)
        .await
        .context("signing the rebuilt index")?;

    let opts = PlanOptions {
        now_ms,
        min_age_ms: cycle.settings.pause_ms,
        repack_below_pct: cycle.settings.repack_below_pct,
        max_repack_bytes: cycle.settings.max_repack_bytes,
        max_candidates: MAX_CANDIDATES,
    };
    let progress = {
        let set = record(&seen);
        move |event: SurveyProgress| {
            let SurveyProgress::Snapshots { done, total } = event;
            set(done, total);
        }
    };
    let policy = db::load_mark_policy(state, &cycle.repository_id, &source).await?;
    let survey_started = crate::db::now_ms();
    let surveyed = tracked(
        state,
        &cycle.id,
        &seen,
        survey_with(
            &source.store,
            &source.keys,
            &source.config,
            &opts,
            &policy,
            &progress,
        ),
    )
    .await?
    .context("surveying the repository")?;
    let failing = db::failing_ids(&surveyed.quarantined, &surveyed.ignored);
    db::replace_quarantine(
        state,
        &cycle.repository_id,
        &surveyed.quarantined,
        &failing,
        now_ms,
        survey_started,
    )
    .await?;
    if let Some(error) = quarantine_error(&surveyed.quarantined) {
        event(state, &cycle.id, "warning", "quarantined", &error).await;
        bail!(error);
    }
    refuse_foreign_hidden_snapshots(state, cycle, &source).await?;

    let started = cycle.started_at.unwrap_or(now_ms);
    let report = build_report(cycle, &surveyed, now_ms, now_ms - started, None);
    let plan = &surveyed.plan;
    let oversized = surveyed.shards.oversized.len();
    if plan.delete.is_empty() && plan.repack.is_empty() && oversized == 0 {
        let older_than = now_ms.saturating_sub(cycle.settings.pause_ms);
        let swept = sweep_hidden(state, cycle, &source, older_than).await?;
        sweep_stale_tmp(state, &cycle.id, &source.store, older_than, now_ms).await?;
        let mut report = report;
        report.summary.bytes_freed = swept.bytes_freed;
        apply_locked(state, cycle, &mut report, &swept).await;
        let message = if swept.deleted == 0 && swept.retained.is_empty() {
            "Nothing to free.".to_string()
        } else {
            format!(
                "Cleanup finished: {} freed.",
                format_size(report.summary.bytes_freed)
            )
        };
        event(state, &cycle.id, "info", "finished", &message).await;
        db::finish_cycle(state, &cycle.id, &report).await?;
        return finished(state, &cycle.id).await;
    }

    if oversized > 0 {
        let message = format!(
            "{oversized} index shard(s) written before the size limit are split by this cleanup."
        );
        event(state, &cycle.id, "info", "splitting_shards", &message).await;
    }
    refuse_foreign_marker(state, cycle, &source).await?;
    db::transition(state, &cycle.id, GcState::Marking, GcState::Repacking).await?;
    let mut entropy = Entropy::os();
    let repacked = tracked(
        state,
        &cycle.id,
        &seen,
        repack(
            &source.store,
            &source.keys,
            &surveyed,
            &mut entropy,
            &record(&seen),
        ),
    )
    .await?
    .context("repacking sparse packs")?;
    if !repacked.skipped.is_empty() {
        let packs: Vec<String> = repacked
            .skipped
            .iter()
            .map(|(id, reason)| format!("{} ({reason})", pack_object_key(id)))
            .collect();
        let message = format!(
            "{} pack(s) could not be repacked and stay in place: {}. Run a full check of the \
             repository.",
            packs.len(),
            packs.join("; ")
        );
        event(state, &cycle.id, "warning", "repack_skipped", &message).await;
    }
    if !repacked.shards.is_empty() {
        record_verified(state, &cycle.repository_id, &repacked.shards)
            .await
            .context("recording the repacked shards as verified")?;
    }

    let marked = candidates(plan, &repacked);
    let gc_id = new_lock_id(&mut entropy);
    db::set_gc_id(state, &cycle.id, &lock_id_hex(&gc_id)).await?;
    publish_gc_manifest(
        &source.store,
        source.keys.k_idx(),
        source.keys.repo_id(),
        &gc_id,
        &marked,
        &mut entropy,
    )
    .await
    .context("publishing the cleanup marker")?;

    let progress = StoredProgress {
        marked_packs: marked.len() as u64,
        marked_bytes: plan.delete.iter().chain(&plan.repack).map(|p| p.size).sum(),
        repack_read: repacked.bytes_read,
        repack_written: repacked.bytes_written,
        ..StoredProgress::default()
    };
    let marker = own_marker(&source, &gc_id)
        .await?
        .ok_or_else(|| missing_marker(&gc_id))?;
    refuse_foreign_marker(state, cycle, &source).await?;
    let published_ms = published_at(now_ms, &marker);
    let delete_after = published_ms.saturating_add(cycle.settings.pause_ms).max(
        backups_end(state, &cycle.repository_id, published_ms)
            .await?
            .unwrap_or(0),
    );
    let published = db::publish_cycle(
        state,
        &cycle.id,
        &lock_id_hex(&gc_id),
        published_ms,
        delete_after,
        &progress,
        &report,
    )
    .await?;
    if !published {
        take_down_marker(state, &cycle.id).await;
        return finished(state, &cycle.id).await;
    }
    event(
        state,
        &cycle.id,
        "info",
        "marked",
        &format!(
            "Marked {} packs ({}) for deletion. Nothing is deleted before the pause is over.",
            progress.marked_packs,
            format_size(progress.marked_bytes)
        ),
    )
    .await;
    Ok(StepOutcome::Advanced(GcState::Waiting))
}

/// T0: when writers can first have seen the marker. The walk and the repack
/// before it take hours on a large bucket, so this is taken after the PUT,
/// and never before the bucket's own time for the object.
fn published_at(step_started_ms: i64, marker: &GcLock) -> i64 {
    step_started_ms
        .max(crate::db::now_ms())
        .max(marker.modified_ms.unwrap_or(i64::MIN))
}

/// The storage's own time, read from an object written for the purpose and
/// removed again; `None` for a local folder, whose clock is the server's.
async fn bucket_now(store: &Store) -> anyhow::Result<Option<i64>> {
    if matches!(store, Store::Local(_)) {
        return Ok(None);
    }
    let key = format!(
        "{LOCKS_PREFIX}clock-{}",
        lock_id_hex(&new_lock_id(&mut Entropy::os()))
    );
    put_named(store, &key, Vec::new()).await?;
    let at = store.modified_ms(&key).await;
    let removed = sweep_object(store, &key, 0).await;
    if let Some((_, reason)) = removed.failed.first() {
        tracing::warn!(key, reason, "removing a clock probe failed");
    }
    Ok(at?)
}

/// How much longer the pause has to run when the server's clock has run
/// ahead of the storage's since the marker was published: an NTP step or a
/// VM with the wrong time would otherwise cut the pause short without a
/// sign. The pause is then measured on the storage's clock.
async fn pause_short_by_bucket_clock(
    source: &OpenRepository,
    cycle: &CycleRow,
    marker: &GcLock,
) -> anyhow::Result<Option<i64>> {
    let (Some(published), Some(marked)) = (cycle.published_at, marker.modified_ms) else {
        return Ok(None);
    };
    let Some(bucket) = bucket_now(&source.store).await? else {
        return Ok(None);
    };
    let server_elapsed = crate::db::now_ms().saturating_sub(published);
    let bucket_elapsed = bucket.saturating_sub(marked);
    if server_elapsed.saturating_sub(bucket_elapsed) <= CLOCK_TOLERANCE_MS {
        return Ok(None);
    }
    tracing::warn!(
        cycle_id = %cycle.id,
        server_elapsed,
        bucket_elapsed,
        "the server's clock ran ahead of the storage's during the pause"
    );
    let short = cycle.settings.pause_ms.saturating_sub(bucket_elapsed);
    Ok((short > 0).then_some(short))
}

async fn waiting(state: &AppState, cycle: &CycleRow, now_ms: i64) -> anyhow::Result<StepOutcome> {
    let until_ms = cycle.delete_after.context("the cycle has no deadline")?;
    if now_ms < until_ms {
        return Ok(StepOutcome::Waiting { until_ms });
    }
    let published_ms = cycle
        .published_at
        .context("the cycle was never published")?;
    if let Some(end) = backups_end(state, &cycle.repository_id, published_ms).await?
        && now_ms < end
    {
        db::set_delete_after(state, &cycle.id, end).await?;
        return Ok(StepOutcome::Waiting { until_ms: end });
    }
    let gc_id = cycle_gc_id(cycle)?;
    let source = open_repository(state, &cycle.repository_id).await?;
    let marker = own_marker(&source, &gc_id)
        .await?
        .ok_or_else(|| missing_marker(&gc_id))?;
    let blocking = blocking_writers(&source, &marker).await?;
    let shown: Vec<WriterMarkerDto> = blocking.iter().map(writer_dto).collect();
    if shown != cycle.progress.blocked_by_writers {
        let mut progress = cycle.progress.clone();
        progress.blocked_by_writers = shown.clone();
        db::set_progress(state, &cycle.id, &progress).await?;
        if !shown.is_empty() {
            let message = format!(
                "Deletion is postponed: {} backup(s) that started before the marking are still open.",
                shown.len()
            );
            event(state, &cycle.id, "warning", "postponed", &message).await;
        }
    }
    if !blocking.is_empty() {
        return Ok(StepOutcome::Postponed);
    }
    refuse_old_agents(state, &cycle.repository_id).await?;
    if let Some(short) = pause_short_by_bucket_clock(&source, cycle, &marker).await? {
        let until_ms = now_ms.saturating_add(short);
        db::set_delete_after(state, &cycle.id, until_ms).await?;
        let message = format!(
            "The server's clock ran {} ahead of the storage's since the marking, so deletion \
             waits until the storage's clock has seen the whole pause.",
            format_duration(Duration::from_millis(short.unsigned_abs()))
        );
        event(state, &cycle.id, "warning", "clock", &message).await;
        return Ok(StepOutcome::Waiting { until_ms });
    }
    if !db::transition(state, &cycle.id, GcState::Waiting, GcState::Verifying).await? {
        return finished(state, &cycle.id).await;
    }
    Ok(StepOutcome::Advanced(GcState::Verifying))
}

async fn verifying(state: &AppState, cycle: &CycleRow) -> anyhow::Result<StepOutcome> {
    ensure_upgraded(state, &cycle.repository_id)
        .await
        .context("signing the repository's existing index before compacting it")?;
    let gc_id = cycle_gc_id(cycle)?;
    let source = open_repository(state, &cycle.repository_id).await?;
    let marker = own_marker(&source, &gc_id)
        .await?
        .ok_or_else(|| missing_marker(&gc_id))?;
    let marked: HashSet<BlobId> = marker.candidate_packs.iter().copied().collect();
    let seen: Seen = Arc::new(Mutex::new(cycle.progress.clone()));
    if hold_for_restores(state, cycle, &seen).await? {
        return Ok(StepOutcome::Postponed);
    }
    // Before the check: a log that can't be written must not repeat it every tick.
    if recorded(state, cycle, false).await.is_none() {
        return Ok(StepOutcome::Postponed);
    }

    let policy = db::load_mark_policy(state, &cycle.repository_id, &source).await?;
    let mut verified = tracked(
        state,
        &cycle.id,
        &seen,
        verify_with(
            &source.store,
            &source.keys,
            &source.config,
            &marked,
            &policy,
            &record(&seen),
        ),
    )
    .await?
    .context("checking the snapshots again")?;
    let current = db::load_cycle(state, &cycle.id).await?;
    if current.is_none_or(|c| c.state != GcState::Verifying) {
        return finished(state, &cycle.id).await;
    }
    refuse_foreign_hidden_snapshots(state, cycle, &source).await?;
    refuse_old_shard_readers(
        state,
        &cycle.repository_id,
        &verified.candidates,
        &verified.shards.skipped,
    )
    .await?;

    let locks = repo_locks(&cycle.repository_id);
    let attest = locks.attest.lock().await;
    let revoked: HashSet<BlobId> = load_all_distrusted(state, &cycle.repository_id)
        .await
        .context("loading the distrusted shards")?
        .into_iter()
        .collect();
    verified.shards.verified = load_verified(state, &cycle.repository_id).await?;
    // Vouched for, a revoked shard's records would be attested again under a new shard id.
    verified.shards.verified.retain(|id| !revoked.contains(id));
    verified.shards.attested.retain(|id| !revoked.contains(id));
    leave_unvouched_shards(&mut verified.shards, &verified.candidates);
    let plan = compact_plan(&verified.shards, &verified.candidates);
    let mut entropy = Entropy::os();
    let compacted = write_compacted(
        &source.store,
        &source.keys,
        &plan,
        &verified.live,
        &verified.candidates,
        &mut entropy,
    )
    .await
    .context("compacting the index and checking that every live blob can still be found")?;
    record_verified(state, &cycle.repository_id, &compacted.verified)
        .await
        .context("recording the compacted shards as verified")?;
    let consolidated =
        consolidate_attestations(&source.store, &source.keys, false, &revoked, &mut entropy)
            .await
            .context("consolidating the server attestations")?;
    let message = format!(
        "Attestations consolidated: {} read, {} written, {} deleted.",
        consolidated.read,
        consolidated.written.len(),
        consolidated.deleted
    );
    event(state, &cycle.id, "info", "attestations", &message).await;
    sqlx::query(
        "UPDATE repositories SET attest_consolidated_at = $1, attest_tick_paused_at = NULL \
         WHERE id = $2",
    )
    .bind(now_ms())
    .bind(&cycle.repository_id)
    .execute(&state.db.pool)
    .await
    .context("recording the consolidation")?;
    remove_rejected_attestations(state, cycle, &source).await?;
    drop(attest);

    refuse_old_agents(state, &cycle.repository_id).await?;
    refuse_foreign_marker(state, cycle, &source).await?;
    let resurrected: Vec<String> = verified.resurrected.iter().map(hex32).collect();
    let rewrite: Vec<String> = plan.rewrite.iter().map(hex32).collect();
    let admit = state.checks.admit.lock().await;
    if hold_for_restores(state, cycle, &seen).await? {
        return Ok(StepOutcome::Postponed);
    }
    if !db::begin_sweep(state, &cycle.id, &resurrected, &rewrite).await? {
        return finished(state, &cycle.id).await;
    }
    drop(admit);
    event(
        state,
        &cycle.id,
        "info",
        "sweeping",
        "Checks passed. Deleting the marked packs.",
    )
    .await;
    Ok(StepOutcome::Advanced(GcState::Sweeping))
}

/// Reports and deletes the `locks/attest-*` objects whose MAC does not verify
/// under the server key and that are older than the age margin: only a writer
/// key planted them, and every reader ignores them. A valid attestation
/// written meanwhile is never among them. A storage that refuses the delete
/// (Object Lock) keeps the object; it stays ignored and is reported again next
/// time. The caller holds the `attest` mutex of the repository.
async fn remove_rejected_attestations(
    state: &AppState,
    cycle: &CycleRow,
    source: &OpenRepository,
) -> anyhow::Result<()> {
    let outcome = remove_rejected(&source.store, &source.keys, now_ms()).await?;
    if outcome.rejected.is_empty() {
        return Ok(());
    }
    let mut message = format!(
        "{} attestation object(s) did not verify under the server key and were ignored; \
         removed: {}.",
        outcome.rejected.len(),
        if outcome.removed.is_empty() {
            "none".to_string()
        } else {
            outcome.removed.join(", ")
        }
    );
    if outcome.kept_young > 0 {
        message.push_str(&format!(
            " Kept for now: {} written in the last 10 minutes.",
            outcome.kept_young
        ));
    }
    event(
        state,
        &cycle.id,
        "warning",
        "attestations_rejected",
        &message,
    )
    .await;
    Ok(())
}

/// Leaves out of the compaction every shard the server neither verified nor
/// attested, unless it names a pack that is going. Such a shard may belong to
/// a backup whose verification has not run yet; rewritten, its records would
/// sit in a shard nobody vouches for and the verification would fail an
/// honest job. An honest shard only names the young packs its backup wrote,
/// which are never candidates.
fn leave_unvouched_shards(shards: &mut ShardSet, candidates: &HashSet<BlobId>) {
    let (verified, attested) = (&shards.verified, &shards.attested);
    shards.shards.retain(|(id, shard)| {
        verified.contains(id)
            || attested.contains(id)
            || shard.packs.is_empty()
            || shard.packs.iter().any(|p| {
                BlobId::try_from(p.pack_id.as_slice()).is_ok_and(|p| candidates.contains(&p))
            })
    });
}

/// Restore jobs reading this repository, downloads in flight and checks
/// running on it. A restore whose source can't be read counts as reading this
/// one. New restores, downloads and checks wait while the sweep runs.
pub(crate) async fn restores_active(state: &AppState, repository_id: &str) -> anyhow::Result<bool> {
    let jobs = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT restore_json FROM jobs WHERE kind = 'restore' AND state IN ({ACTIVE_STATES})"
    )))
    .fetch_all(&state.db.pool)
    .await?;
    for row in jobs {
        let json: Option<String> = row.try_get("restore_json")?;
        let source = json
            .and_then(|json| serde_json::from_str::<RestoreRecord>(&json).ok())
            .map(|record| record.source_repository_id);
        match source {
            Some(source) if source != repository_id => {}
            _ => return Ok(true),
        }
    }
    let downloads = sqlx::query(
        "SELECT COUNT(*) AS n FROM downloads WHERE repository_id = $1 AND state = 'running'",
    )
    .bind(repository_id)
    .fetch_one(&state.db.pool)
    .await?;
    if downloads.try_get::<i64, _>("n")? > 0 {
        return Ok(true);
    }
    let checks = sqlx::query(
        "SELECT COUNT(*) AS n FROM check_runs \
         WHERE repository_id = $1 AND state IN ('queued', 'running')",
    )
    .bind(repository_id)
    .fetch_one(&state.db.pool)
    .await?;
    Ok(checks.try_get::<i64, _>("n")? > 0)
}

/// Records whether deletion has to wait for restores and downloads.
async fn hold_for_restores(
    state: &AppState,
    cycle: &CycleRow,
    seen: &Seen,
) -> anyhow::Result<bool> {
    let busy = restores_active(state, &cycle.repository_id).await?;
    let progress = {
        let mut seen = seen.lock().unwrap_or_else(|p| p.into_inner());
        seen.waiting_for_restores = busy;
        seen.clone()
    };
    db::set_progress(state, &cycle.id, &progress).await?;
    Ok(busy)
}

fn check(out: &SweepOutcome) -> anyhow::Result<()> {
    let Some((key, reason)) = out.failed.first() else {
        return Ok(());
    };
    let more = out.failed.len() - 1;
    if more == 0 {
        bail!("Deleting {key} failed: {reason}");
    }
    bail!("Deleting {key} failed: {reason} ({more} more failed)");
}

async fn pack_sizes<S: BlobStore>(
    store: &S,
    wanted: &HashSet<BlobId>,
) -> anyhow::Result<Vec<(BlobId, u64)>> {
    let mut out = Vec::new();
    for entry in store.list(PACKS_PREFIX).await? {
        let id = entry.key.rsplit('/').next().and_then(parse_hex32);
        if let Some(id) = id.filter(|id| wanted.contains(id) && pack_object_key(id) == entry.key) {
            out.push((id, entry.size));
        }
    }
    Ok(out)
}

/// Whether the audit log has the record of what this cycle erases: `true` if it
/// was written now. Without it, `None`, nothing is erased, which the cycle says
/// once.
async fn recorded(state: &AppState, cycle: &CycleRow, hidden_only: bool) -> Option<bool> {
    const KIND: &str = "audit_unavailable";
    let error = match pass::sweep_intent(state, cycle, hidden_only).await {
        Ok(written) => return Some(written),
        Err(error) => error,
    };
    tracing::warn!(cycle_id = %cycle.id, error = %format!("{error:#}"), "the audit record of a cleanup can't be written");
    if db::count_events(state, &cycle.id, KIND)
        .await
        .is_ok_and(|said| said == 0)
    {
        let message = "The audit log can't be written, so nothing is deleted.";
        event(state, &cycle.id, "warning", KIND, message).await;
    }
    None
}

/// Removes the objects a versioned bucket only hides, once their delete
/// marker is older than the pause: all their versions, then the markers.
/// `None` when the audit log can't take the record of it.
async fn sweep_deleted(
    state: &AppState,
    cycle: &CycleRow,
    store: &Store,
    older_than: i64,
) -> anyhow::Result<Option<SweepOutcome>> {
    let mut swept = SweepOutcome::default();
    for prefix in SWEPT_PREFIXES {
        let mut keys = store.deleted_keys(prefix, older_than).await?;
        // A hidden anchor of the audit log is the trace of its removal: it stays.
        keys.retain(|key| !key.starts_with(ANCHOR_PREFIX));
        if !keys.is_empty() && recorded(state, cycle, true).await.is_none() {
            return Ok(None);
        }
        for key in keys {
            let out = purge_object(store, &key, 0).await;
            check(&out)?;
            swept.merge(out);
        }
    }
    Ok(Some(swept))
}

/// [`sweep_deleted`], unless the store's `sweeps_delete_markers()` is false:
/// on B2 an agent key can hide an object, and sweeping the marker would turn
/// that into a delete. There only [`purge_forgotten`] runs. The packs the
/// server itself decides to delete still go through `purge`, which removes
/// every version.
async fn sweep_hidden(
    state: &AppState,
    cycle: &CycleRow,
    source: &Arc<OpenRepository>,
    older_than: i64,
) -> anyhow::Result<SweepOutcome> {
    if source.store.sweeps_delete_markers() {
        let Some(swept) = sweep_deleted(state, cycle, &source.store, older_than).await? else {
            return Ok(SweepOutcome::default());
        };
        // only a store whose markers stay asks for the records
        let query = format!(
            "DELETE FROM forgotten_snapshots AS f WHERE f.repository_id = $1 \
             AND f.forgotten_at < $2 AND {PURGEABLE}"
        );
        sqlx::query(sqlx::AssertSqlSafe(query))
            .bind(&cycle.repository_id)
            .bind(older_than)
            .execute(&state.db.pool)
            .await?;
        return Ok(swept);
    }
    event(
        state,
        &cycle.id,
        "info",
        "hidden_not_swept",
        "Objects hidden by someone else are not removed on this storage: the server cannot tell \
         who hid them. It removes only the manifests of snapshots it forgot itself.",
    )
    .await;
    purge_forgotten(state, cycle, source, older_than).await
}

/// Removes what the server forgot on a store that only hid it: every version of
/// the manifest, its markers, then the record, which every check for foreign
/// markers would otherwise read for ever. Only for a record older than the
/// pause, of a snapshot neither in the catalog nor under a tombstone, whose
/// manifest has no current version. A locked version or an error keeps the
/// record for the next cycle, and this one goes on.
async fn purge_forgotten(
    state: &AppState,
    cycle: &CycleRow,
    source: &Arc<OpenRepository>,
    older_than: i64,
) -> anyhow::Result<SweepOutcome> {
    let query = format!(
        "SELECT f.id FROM forgotten_snapshots f WHERE f.repository_id = $1 \
         AND f.forgotten_at < $2 AND f.id > $3 AND {PURGEABLE} ORDER BY f.id LIMIT $4"
    );
    let mut swept = SweepOutcome::default();
    let mut failed = 0u64;
    let mut first_failure = None;
    let mut after = String::new();
    let mut unrecorded = false;
    loop {
        let ids: Vec<String> = sqlx::query(sqlx::AssertSqlSafe(query.clone()))
            .bind(&cycle.repository_id)
            .bind(older_than)
            .bind(&after)
            .bind(FORGOTTEN_PAGE)
            .fetch_all(&state.db.pool)
            .await?
            .iter()
            .map(|row| row.try_get("id"))
            .collect::<Result<_, _>>()?;
        let Some(last) = ids.last() else { break };
        if recorded(state, cycle, true).await.is_none() {
            unrecorded = true;
            break;
        }
        after.clone_from(last);
        let (page, failed_before) = (ids.len() as u64, failed);
        let mut ids = ids.into_iter();
        let mut purges = JoinSet::new();
        loop {
            while purges.len() < PURGES_IN_FLIGHT
                && let Some(hex) = ids.next()
            {
                let Some(id) = parse_hex32(&hex) else {
                    continue;
                };
                let source = Arc::clone(source);
                purges.spawn(async move {
                    let key = snapshot_object_key(&id);
                    let outcome = source.store.purge_hidden(&key).await;
                    (hex, key, outcome)
                });
            }
            let Some(done) = purges.join_next().await else {
                break;
            };
            let (hex, key, outcome) = done?;
            match outcome {
                // There is a current version: the object was put back, or its delete never happened.
                None => continue,
                Some(PurgeOutcome::Purged { versions, bytes }) => {
                    swept.deleted += u64::from(versions > 0);
                    swept.bytes_freed += bytes;
                }
                Some(PurgeOutcome::NotFound) => {}
                Some(PurgeOutcome::Retained {
                    purged_versions,
                    purged_bytes,
                    retained,
                }) => {
                    swept.deleted += u64::from(purged_versions > 0);
                    swept.bytes_freed += purged_bytes;
                    swept
                        .retained
                        .extend(retained.into_iter().map(|v| (key.clone(), v)));
                    continue;
                }
                Some(PurgeOutcome::Failed(error)) => {
                    failed += 1;
                    first_failure.get_or_insert_with(|| format!("{key}: {error}"));
                    continue;
                }
            }
            // A forget that started meanwhile has set a new time and keeps its record.
            sqlx::query(
                "DELETE FROM forgotten_snapshots WHERE repository_id = $1 AND id = $2 \
                 AND forgotten_at < $3",
            )
            .bind(&cycle.repository_id)
            .bind(&hex)
            .bind(older_than)
            .execute(&state.db.pool)
            .await?;
        }
        // A whole page failing is the storage or the key, not one object.
        if failed - failed_before == page {
            break;
        }
    }
    let message = first_failure
        .map(|first| {
            format!(
                "{failed} forgotten snapshot manifest(s) could not be removed; the next cleanup \
                 tries again. First: {first}"
            )
        })
        .or_else(|| {
            unrecorded.then(|| {
                "Forgotten snapshot manifests were left, as the audit log can't be written; the \
                 next cleanup tries again."
                    .into()
            })
        });
    if let Some(message) = message {
        // the outcome of the audit record rests on this event, so losing it fails the step
        db::append_event(state, &cycle.id, "warning", "forgotten_left", &message).await?;
    }
    Ok(swept)
}

async fn forgotten_ids(
    state: &AppState,
    repository_id: &str,
    only: &str,
) -> anyhow::Result<HashSet<String>> {
    let query =
        format!("SELECT f.id FROM forgotten_snapshots f WHERE f.repository_id = $1 AND {only}");
    Ok(sqlx::query(sqlx::AssertSqlSafe(query))
        .bind(repository_id)
        .fetch_all(&state.db.pool)
        .await?
        .iter()
        .map(|row| row.try_get("id"))
        .collect::<Result<_, _>>()?)
}

/// The keys of the snapshot manifests the server never forgot that have a hide marker or an older
/// version in their history; none on a store whose hide markers the server sweeps.
pub(crate) async fn foreign_hidden_snapshots(
    state: &AppState,
    repository_id: &str,
    source: &OpenRepository,
) -> anyhow::Result<Vec<String>> {
    if source.store.sweeps_delete_markers() {
        return Ok(Vec::new());
    }
    // A cleanup may purge an object and its record while the listing runs, so the records it may
    // take are read before it too. Not the others: one taken back for a live snapshot has to go.
    let mut forgotten = forgotten_ids(state, repository_id, PURGEABLE).await?;
    let hidden = source
        .store
        .rewritten_keys(SNAPSHOTS_PREFIX)
        .await
        .context("listing hidden snapshots")?;
    if hidden.is_empty() {
        return Ok(Vec::new());
    }
    // And all of them after it, for a forget that started during the listing.
    forgotten.extend(forgotten_ids(state, repository_id, "TRUE").await?);
    Ok(hidden
        .into_iter()
        .filter(|key| {
            key.strip_prefix(SNAPSHOTS_PREFIX)
                .is_none_or(|id| !forgotten.contains(id))
        })
        .collect())
}

/// Fails the cycle when, on a store whose hide markers are not swept, a
/// snapshot manifest the server never forgot has a hide marker or an older
/// version in its history. The survey and the check before the sweep read only
/// current versions, so a manifest hidden while they list looks forgotten and
/// the packs that only it uses would be deleted. Such a hide leaves a marker
/// that an agent key cannot remove, even when the manifest is put back before
/// this check reads the history, so running it after each listing of the
/// snapshots catches every hide that listing could have missed.
async fn refuse_foreign_hidden_snapshots(
    state: &AppState,
    cycle: &CycleRow,
    source: &OpenRepository,
) -> anyhow::Result<()> {
    let foreign = foreign_hidden_snapshots(state, &cycle.repository_id, source).await?;
    let Some(first) = foreign.first() else {
        return Ok(());
    };
    let message = format!(
        "The snapshot {}{} hidden or replaced by someone other than the server. Cleanup would delete the data \
         that only hidden snapshots still use, so nothing was deleted. Remove its delete markers and older \
         versions to keep the snapshot, or remove the object with all its versions to forget it, then run \
         cleanup again.",
        first,
        match foreign.len() - 1 {
            0 => " is".to_string(),
            more => format!(" and {more} more are"),
        },
    );
    event(
        state,
        &cycle.id,
        "error",
        "foreign_hidden_snapshot",
        &message,
    )
    .await;
    bail!(message)
}

/// Removes the leftovers of interrupted uploads from an SFTP store's `tmp/`.
/// Their times come from the SFTP server's clock, not ours, so only entries
/// older than the pause and than a day go: a live upload is never that old.
/// Only an SFTP clock behind ours by more than both makes a live upload look
/// old; that upload is then removed and its backup fails, while published
/// files are never touched.
async fn sweep_stale_tmp(
    state: &AppState,
    cycle_id: &str,
    store: &Store,
    pause_start_ms: i64,
    now_ms: i64,
) -> anyhow::Result<()> {
    let Store::Sftp(sftp) = store else {
        return Ok(());
    };
    let cutoff = pause_start_ms.min(now_ms.saturating_sub(TMP_MIN_AGE_MS));
    let mut removed = 0usize;
    for key in sftp.stale_tmp(cutoff).await? {
        match store.delete(&key).await {
            Ok(()) => removed += 1,
            Err(BlobError::NotFound) => {}
            Err(BlobError::Denied { message }) => bail!(
                "The storage refused to remove the abandoned upload {key}: {message}. \
                 The server's SFTP user must be allowed to delete files in tmp/."
            ),
            Err(error) => return Err(error).with_context(|| format!("removing {key}")),
        }
    }
    if removed > 0 {
        tracing::info!(removed, "removed abandoned uploads from tmp/");
        event(
            state,
            cycle_id,
            "info",
            "tmp_swept",
            &format!("Removed {removed} abandoned upload(s) from tmp/."),
        )
        .await;
    }
    Ok(())
}

async fn sweeping(state: &AppState, cycle: &CycleRow, now_ms: i64) -> anyhow::Result<StepOutcome> {
    // a cycle that was already sweeping when the server learnt to record has none yet
    let Some(unrecorded_until_now) = recorded(state, cycle, false).await else {
        return Ok(StepOutcome::Postponed);
    };
    // A run counts only what it removes itself. After an earlier one, or one of
    // a server that did not record, the counts are not those of the cycle.
    let again = unrecorded_until_now || db::count_events(state, &cycle.id, "sweep_run").await? > 0;
    let (kind, message) = if again {
        (
            "sweep_resumed",
            "Deleting continues after a stop. The report counts only what this run removes.",
        )
    } else {
        ("sweep_run", "Deleting started.")
    };
    db::append_event(state, &cycle.id, "info", kind, message).await?;
    let gc_id = cycle_gc_id(cycle)?;
    let source = Arc::new(open_repository(state, &cycle.repository_id).await?);
    let store = &source.store;
    let mut swept = SweepOutcome::default();
    let mut deleted_packs = None;

    let marker = own_marker(&source, &gc_id).await?;
    if let Some(marker) = &marker {
        let locks = repo_locks(&cycle.repository_id);
        let _verifications = locks.sweep.write().await;
        let resurrected: HashSet<String> = cycle.resurrected.iter().cloned().collect();
        let doomed: HashSet<BlobId> = marker
            .candidate_packs
            .iter()
            .copied()
            .filter(|id| !resurrected.contains(&hex32(id)))
            .collect();

        let listed: HashSet<String> = store
            .list(INDEX_PREFIX)
            .await?
            .into_iter()
            .map(|e| e.key)
            .collect();
        let old: Vec<BlobId> = cycle
            .rewrite
            .iter()
            .filter_map(|hex| parse_hex32(hex))
            .filter(|id| listed.contains(&index_object_key(id)))
            .collect();
        let out = sweep_shards(store, &old).await;
        check(&out)?;
        swept.merge(out);
        state.readers.invalidate(&cycle.repository_id);

        let unchecked = confirm_unreferenced(store, &source.keys, &doomed)
            .await
            .context("checking that no index names a pack that is going")?;
        refuse_old_shard_readers(state, &cycle.repository_id, &doomed, &unchecked).await?;
        forget_verified_packs(state, &cycle.repository_id, &doomed)
            .await
            .context("forgetting the verified packs that are going")?;
        let packs = pack_sizes(store, &doomed).await?;
        let out = sweep_packs(store, &packs).await;
        check(&out)?;
        deleted_packs = Some(doomed);
        swept.merge(out);
    }

    let older_than = now_ms.saturating_sub(cycle.settings.pause_ms);
    swept.merge(sweep_hidden(state, cycle, &source, older_than).await?);
    sweep_stale_tmp(state, &cycle.id, store, older_than, now_ms).await?;
    state.readers.invalidate(&cycle.repository_id);
    if let Some(published) = marker.as_ref().and_then(|m| m.modified_ms) {
        let locks = read_writer_locks(store, source.keys.k_idx(), source.keys.repo_id()).await?;
        for lock in locks
            .iter()
            .filter(|w| w.done && w.modified_ms.is_some_and(|written| written < published))
        {
            for key in [lock.key.clone(), writer_done_key(&lock.id)] {
                let out = sweep_object(store, &key, 0).await;
                check(&out)?;
                swept.merge(out);
            }
        }
    }
    if marker.is_some() {
        let out = sweep_object(store, &gc_manifest_key(&gc_id), 0).await;
        check(&out)?;
        swept.merge(out);
    }

    let report = final_report(state, cycle, now_ms, &swept, deleted_packs.as_ref()).await?;
    event(
        state,
        &cycle.id,
        "info",
        "finished",
        &format!(
            "Cleanup finished: {} freed.",
            format_size(report.summary.bytes_freed)
        ),
    )
    .await;
    db::finish_cycle(state, &cycle.id, &report).await?;
    finished(state, &cycle.id).await
}

/// `deleted_packs` is `None` when the marker was already gone, as on a run
/// that resumes after the marker was taken down: the packs deleted are then
/// those of the stored plan that were not brought back.
async fn final_report(
    state: &AppState,
    cycle: &CycleRow,
    now_ms: i64,
    swept: &SweepOutcome,
    deleted_packs: Option<&HashSet<BlobId>>,
) -> anyhow::Result<GcFullReport> {
    let mut report = db::load_plan_report(state, &cycle.id)
        .await?
        .context("the cleanup plan is missing")?;
    let gone: HashSet<String> = match deleted_packs {
        Some(packs) => packs.iter().map(hex32).collect(),
        None => report
            .delete
            .iter()
            .chain(&report.repack)
            .map(|p| p.id.clone())
            .filter(|id| !cycle.resurrected.contains(id))
            .collect(),
    };
    let count = |items: &[super::api::GcPackItem]| {
        items.iter().filter(|p| gone.contains(&p.id)).count() as u64
    };
    let summary = &mut report.summary;
    summary.finished_at = now_ms;
    summary.duration_ms = now_ms
        .saturating_sub(cycle.started_at.unwrap_or(now_ms))
        .max(0) as u64;
    summary.bytes_freed = swept.bytes_freed;
    summary.packs_deleted = count(&report.delete);
    summary.packs_repacked = count(&report.repack);
    summary.repack_transfer_bytes = cycle.progress.repack_read + cycle.progress.repack_written;
    apply_locked(state, cycle, &mut report, swept).await;
    Ok(report)
}

/// Lists the versions the storage refused to delete. A lock ends at the
/// version's time plus the bucket's `default_retention`; the refusal came
/// from the storage's own clock, so that is judged by the wall clock rather
/// than by the cycle's.
async fn apply_locked(
    state: &AppState,
    cycle: &CycleRow,
    report: &mut GcFullReport,
    swept: &SweepOutcome,
) {
    let retention = if swept.retained.is_empty() {
        None
    } else {
        bucket_retention(state, &cycle.repository_id).await
    };
    let now = now_ms();
    let mut seen = HashSet::new();
    report.locked = swept
        .retained
        .iter()
        .filter(|(key, version)| seen.insert((key.as_str(), version.version.as_str())))
        .map(|(key, version)| GcLockedItem {
            key: key.clone(),
            size: version.size,
            until: held_until(version.modified_ms, retention, now),
            modified_ms: version.modified_ms,
        })
        .collect();
    let summary = &mut report.summary;
    summary.locked_bytes = report.locked.iter().map(|l| l.size).sum();
    summary.locked_until = report.locked.iter().filter_map(|l| l.until).min();
    summary.locked_until_unknown = report.locked.iter().any(|l| l.until.is_none());
}
