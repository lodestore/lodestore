use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

use anyhow::Context;
use lodestore_format::attest::read_attestations_complete;
use lodestore_format::crypto::BlobId;
use lodestore_format::index::{hex32, parse_hex32};
use lodestore_format::pg_chain::BaseStateKind;
use lodestore_format::provenance::{ProvenanceSet, Signer};
use lodestore_format::snapshot::snapshot_object_key;
use lodestore_format::source::{SourceKey, SourceType};
use lodestore_format::store::{BlobDelete, BlobError, BlobStore};
use lodestore_policy::retention::{Candidate, Decision, Rule, evaluate, newest_first, timezone_of};
use lodestore_policy::{BackupPolicy, Retention};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use tokio::task::JoinSet;

use super::anomaly;
use super::wal_retention::{
    DELETE_CONCURRENCY, StreamRetention, WAL_PER_PASS, WalHold, WalUnknown, forget_batch,
    forget_wal, hold_with_unread_label, wal_holder, wal_plan,
};
use super::{OpenRepository, open_repository};
use crate::audit::pass;
use crate::db::now_ms;
use crate::find;
use crate::grpc::dispatch::messages::{LOG_LIMIT, LOG_LIMIT_MESSAGE, clip};
use crate::jobs::ACTIVE_STATES;
use crate::jobs::restore::RestoreRecord;
use crate::maintenance::attest::verify::repo_locks;
use crate::state::AppState;

pub(crate) const RUNNING: &str = r#"{"state":"running"}"#;
const SKIPPED: &str = r#"{"state":"skipped"}"#;

pub const WAL_HELD_BY_BASE: &str = "wal_held_by_base";
pub const WAL_HAS_HISTORY: &str = "wal_has_history";
pub const WAL_STATE_UNKNOWN: &str = "wal_state_unknown";
pub const SNAPSHOT_IN_USE: &str = "snapshot_in_use";
/// How long the record of a forget whose delete did not show stays against a manifest that is
/// still listed: a delete on its way lands well within it.
const FORGET_GRACE_MS: i64 = 3_600_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForgetOutcome {
    Deleted,
    Blocked {
        reason: String,
    },
    Failed {
        reason: String,
    },
    /// Nothing was written and the storage was not touched.
    Refused {
        code: &'static str,
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedSnapshot {
    pub id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairOutcome {
    pub forgot: u64,
    pub kept: u64,
    pub blocked: Vec<BlockedSnapshot>,
    pub postponed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlanItem {
    pub id: String,
    pub received_at_ms: i64,
    pub time_ms: i64,
    pub suspicious: bool,
    pub source_type: String,
    pub source_ref: String,
    pub source_label: Option<String>,
    pub keep: bool,
    pub reasons: Vec<Rule>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostPlan {
    pub host_id: String,
    pub hostname: String,
    pub items: Vec<PlanItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RetentionPlan {
    pub hosts: Vec<HostPlan>,
    /// The WAL of each PostgreSQL cluster of the hosts.
    pub wal: Vec<StreamRetention>,
}

/// What retention may do with a PostgreSQL base backup, from the recovery window of its stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PgBaseKeep {
    /// Restores; the rules decide.
    Restorable,
    /// The newest base that restores on a timeline of the window, or one
    /// [`super::pg_chain::WindowSummary::keep_bases`] names; never forgotten.
    NewestRestorable,
    /// Waits for WAL, is broken, has no facts yet, or its window or the history of a new timeline
    /// is unknown, or a snapshot of its stream is not read yet: kept, and it takes no place among
    /// the bases the rules count.
    NotRestorable,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Pool {
    Scheduled,
    Manual,
    Stdin(String),
}

struct PairRow {
    pool: Pool,
    host_id: String,
    hostname: String,
    time_ms: i64,
    exact: bool,
    source_type: String,
    source_ref: String,
    source_label: Option<String>,
    candidate: Candidate,
    pg_keep: Option<PgBaseKeep>,
}

const PAIRS_SQL: &str = "SELECT s.id, s.host_id, a.hostname, s.time_ms, s.received_at, \
     s.discovered_at, s.received_exact, s.suspicious, s.incomplete, s.origin, s.stdin_name, \
     s.source_type, s.source_ref, s.source_label FROM snapshots s \
     JOIN agents a ON a.id = s.host_id \
     WHERE s.policy_name = $1 AND s.repository_id = $2 AND s.job_id IS NOT NULL \
     AND s.verified_at IS NOT NULL";
const HOST_SQL: &str = "SELECT s.id, s.host_id, a.hostname, s.time_ms, s.received_at, \
     s.discovered_at, s.received_exact, s.suspicious, s.incomplete, s.origin, s.stdin_name, \
     s.source_type, s.source_ref, s.source_label FROM snapshots s \
     JOIN agents a ON a.id = s.host_id \
     WHERE s.policy_name = $1 AND s.repository_id = $2 AND s.host_id = $3 \
     AND s.job_id IS NOT NULL AND s.verified_at IS NOT NULL";

async fn repository_of(state: &AppState, policy: &BackupPolicy) -> anyhow::Result<String> {
    sqlx::query("SELECT id FROM repositories WHERE name = $1")
        .bind(&policy.spec.repository)
        .fetch_optional(&state.db.pool)
        .await?
        .with_context(|| format!("repository {} is missing", policy.spec.repository))?
        .try_get("id")
        .map_err(Into::into)
}

async fn load_pairs(
    state: &AppState,
    repository_id: &str,
    policy: &str,
    host_id: Option<&str>,
    include_stdin: bool,
) -> anyhow::Result<Vec<PairRow>> {
    let query = match host_id {
        Some(host) => sqlx::query(HOST_SQL)
            .bind(policy)
            .bind(repository_id)
            .bind(host),
        None => sqlx::query(PAIRS_SQL).bind(policy).bind(repository_id),
    };
    query
        .fetch_all(&state.db.pool)
        .await?
        .iter()
        .filter_map(|r| pair_row(r, include_stdin).transpose())
        .collect()
}

fn pair_row(r: &sqlx::any::AnyRow, include_stdin: bool) -> anyhow::Result<Option<PairRow>> {
    let origin: Option<String> = r.try_get("origin")?;
    let stdin_name: Option<String> = r.try_get("stdin_name")?;
    let is_stdin = origin.as_deref() == Some("stdin") || stdin_name.is_some();
    if is_stdin && !include_stdin {
        return Ok(None);
    }
    let pool = if is_stdin {
        Pool::Stdin(stdin_name.unwrap_or_default())
    } else if origin.as_deref() == Some("manual") {
        Pool::Manual
    } else {
        Pool::Scheduled
    };
    Ok(Some(PairRow {
        pool,
        host_id: r.try_get("host_id")?,
        hostname: r.try_get("hostname")?,
        time_ms: r.try_get("time_ms")?,
        exact: r.try_get::<i64, _>("received_exact")? != 0,
        source_type: r.try_get("source_type")?,
        source_ref: r.try_get("source_ref")?,
        source_label: r.try_get("source_label")?,
        candidate: Candidate {
            id: r.try_get("id")?,
            received_at_ms: r.try_get("received_at")?,
            discovered_at_ms: r.try_get("discovered_at")?,
            suspicious: r.try_get::<i64, _>("suspicious")? != 0,
            incomplete: r.try_get::<i64, _>("incomplete")? != 0,
        },
        pg_keep: None,
    }))
}

fn is_pg_base(row: &PairRow) -> bool {
    row.source_type == SourceType::PostgresCluster.as_str()
}

/// Whether every WAL batch that was there before the newest base backup began is checked. One
/// that is not has been waiting for long and may tell of a timeline. Later ones are waiting
/// nearly always when retention runs, those with the WAL of the base itself among them.
async fn none_stuck(state: &AppState, repository_id: &str, host_id: &str, sysid: u64) -> bool {
    let stuck = async {
        let batches = super::pg_chain::unchecked_batches(state, host_id, sysid).await?;
        let Some(oldest) = batches.oldest_ms else {
            return anyhow::Ok(false);
        };
        // `started_at` is by the clock of the agent
        let began: Option<i64> = sqlx::query(
            "SELECT MAX(COALESCE(j.assigned_at, s.received_at)) AS began FROM snapshots s \
             LEFT JOIN jobs j ON j.snapshot_id = s.id \
             WHERE s.repository_id = $1 AND s.host_id = $2 AND s.source_ref = $3",
        )
        .bind(repository_id)
        .bind(host_id)
        .bind(format!("postgres-cluster/{sysid}"))
        .fetch_one(&state.db.pool)
        .await?
        .try_get("began")?;
        Ok(began.is_none_or(|began| oldest <= began))
    };
    match stuck.await {
        Ok(false) => true,
        Ok(true) => {
            tracing::warn!(
                host_id,
                sysid,
                "a WAL batch from before the newest base backup is not checked yet; nothing of the cluster is forgotten"
            );
            false
        }
        Err(error) => {
            tracing::warn!(%error, host_id, sysid, "the unchecked WAL batches cannot be counted; nothing of the cluster is forgotten");
            false
        }
    }
}

/// `None` when the server has read every snapshot of the stream, so that what its window does
/// not need is not needed. A sync adds snapshots before it reads their facts, so it is asked for
/// first, and the window has to be read after this.
pub(super) async fn all_read(
    state: &AppState,
    repository_id: &str,
    host_id: &str,
    sysid: u64,
) -> Option<WalUnknown> {
    if state.catalog.in_flight(repository_id).is_some() {
        tracing::info!(
            host_id,
            sysid,
            "the catalog is being synchronised; nothing of the cluster is forgotten"
        );
        return Some(WalUnknown::CatalogSync);
    }
    match super::pg_chain::unread_snapshots(state, repository_id, host_id, sysid).await {
        Ok(0) => (!none_stuck(state, repository_id, host_id, sysid).await)
            .then_some(WalUnknown::WalUnchecked),
        Ok(unread) => {
            tracing::warn!(
                host_id,
                sysid,
                unread,
                "snapshots of the cluster are not read yet; nothing of it is forgotten"
            );
            Some(WalUnknown::SnapshotsUnread)
        }
        Err(error) => {
            tracing::warn!(%error, host_id, sysid, "the snapshots of the cluster cannot be counted; nothing of it is forgotten");
            Some(WalUnknown::SnapshotsUnread)
        }
    }
}

fn sysid_of(row: &PairRow) -> Option<u64> {
    SourceKey::parse(&row.source_ref)
        .ok()
        .as_ref()
        .and_then(super::pg_chain::stream_sysid)
}

/// The facts version of each stream with a base among `rows`; a stream it can't be read of has
/// none.
async fn stream_versions(
    state: &AppState,
    repository_id: &str,
    host_id: &str,
    rows: &[PairRow],
) -> BTreeMap<u64, i64> {
    let streams: BTreeSet<u64> = rows
        .iter()
        .filter(|r| is_pg_base(r))
        .filter_map(sysid_of)
        .collect();
    let mut versions = BTreeMap::new();
    for sysid in streams {
        let version = super::pg_chain::stream_version(state, repository_id, host_id, sysid).await;
        if let Ok(version) = version {
            versions.insert(sysid, version);
        }
    }
    versions
}

/// Sets `pg_keep` of every base backup row from the window of its stream. A stream whose window
/// cannot be had, or does not show all the server has, keeps all its bases.
async fn mark_pg_keep(state: &AppState, repository_id: &str, rows: &mut [PairRow]) {
    let mut streams: BTreeMap<(String, u64), Vec<usize>> = BTreeMap::new();
    for (at, row) in rows
        .iter_mut()
        .enumerate()
        .filter(|(_, row)| is_pg_base(row))
    {
        row.pg_keep = Some(PgBaseKeep::NotRestorable);
        if let Some(sysid) = sysid_of(row) {
            streams
                .entry((row.host_id.clone(), sysid))
                .or_default()
                .push(at);
        }
    }
    for ((host_id, sysid), members) in streams {
        if all_read(state, repository_id, &host_id, sysid)
            .await
            .is_some()
        {
            continue;
        }
        let summary = match super::pg_chain::window_summary(state, repository_id, &host_id, sysid)
            .await
        {
            Ok(summary) => summary,
            Err(error) => {
                tracing::warn!(%error, host_id, sysid, "the recovery window is unknown; no base backup of the cluster is forgotten");
                continue;
            }
        };
        let Some(keep) = &summary.keep_bases else {
            tracing::info!(
                host_id,
                sysid,
                "a timeline has no usable history yet; no base backup of the cluster is forgotten"
            );
            continue;
        };
        let on_window: BTreeSet<u32> = summary
            .window
            .timeline
            .into_iter()
            .chain(summary.window.leaves.iter().copied())
            .collect();
        let mut restorable: Vec<(usize, u32)> = Vec::new();
        for &at in &members {
            let position = summary
                .index
                .bases
                .iter()
                .position(|id| *id == rows[at].candidate.id);
            let base =
                position.and_then(|p| summary.window.bases.iter().find(|b| b.base as usize == p));
            if let Some(timeline) = base
                .filter(|b| b.state == BaseStateKind::Restorable)
                .and_then(|b| b.timeline)
                .filter(|t| on_window.contains(t))
            {
                rows[at].pg_keep = Some(PgBaseKeep::Restorable);
                restorable.push((at, timeline));
            }
        }
        for timeline in on_window {
            let newest = restorable
                .iter()
                .filter(|(_, t)| *t == timeline)
                .map(|(at, _)| *at)
                .max_by(|a, b| {
                    (rows[*a].time_ms, &rows[*a].candidate.id)
                        .cmp(&(rows[*b].time_ms, &rows[*b].candidate.id))
                });
            if let Some(at) = newest {
                rows[at].pg_keep = Some(PgBaseKeep::NewestRestorable);
            }
        }
        for id in keep
            .iter()
            .filter_map(|&base| summary.index.bases.get(base as usize))
        {
            if let Some((at, _)) = restorable
                .iter()
                .find(|(at, _)| rows[*at].candidate.id == *id)
            {
                rows[*at].pg_keep = Some(PgBaseKeep::NewestRestorable);
            }
        }
    }
}

fn is_wal(row: &PairRow) -> bool {
    row.source_type == SourceType::PostgresWal.as_str()
}

fn times_unconfirmed(rows: &[&PairRow]) -> bool {
    rows.iter().any(|r| !r.exact && !is_wal(r))
}

fn decide(policy: &BackupPolicy, rules: &Retention, rows: &[&PairRow]) -> Vec<Decision> {
    let timezone = timezone_of(&policy.spec);
    let mut instances: BTreeMap<&str, Vec<&PairRow>> = BTreeMap::new();
    for row in rows {
        instances
            .entry(row.source_ref.as_str())
            .or_default()
            .push(row);
    }
    let mut decisions: Vec<Decision> = Vec::new();
    let mut unconfirmed: Vec<Decision> = Vec::new();
    for instance in instances.values() {
        let kept = |r: &&PairRow| Decision {
            id: r.candidate.id.clone(),
            keep: true,
            reasons: Vec::new(),
        };
        if instance.iter().all(|r| is_wal(r)) || times_unconfirmed(instance) {
            unconfirmed.extend(instance.iter().map(kept));
            continue;
        }
        let (counted, aside): (Vec<&PairRow>, Vec<&PairRow>) = instance
            .iter()
            .partition(|r| r.pg_keep != Some(PgBaseKeep::NotRestorable));
        unconfirmed.extend(aside.iter().map(kept));
        let newest: BTreeSet<&str> = counted
            .iter()
            .filter(|r| r.pg_keep == Some(PgBaseKeep::NewestRestorable))
            .map(|r| r.candidate.id.as_str())
            .collect();
        let mut pools: BTreeMap<&Pool, Vec<Candidate>> = BTreeMap::new();
        for row in &counted {
            pools
                .entry(&row.pool)
                .or_default()
                .push(row.candidate.clone());
        }
        for candidates in pools.values() {
            decisions.extend(
                evaluate(rules, &timezone, candidates)
                    .into_iter()
                    .map(|mut d| {
                        d.keep |= newest.contains(d.id.as_str());
                        d
                    }),
            );
        }
    }
    let candidates: BTreeMap<&str, &Candidate> = rows
        .iter()
        .map(|r| (r.candidate.id.as_str(), &r.candidate))
        .collect();
    decisions.sort_by(|a, b| newest_first(candidates[a.id.as_str()], candidates[b.id.as_str()]));
    decisions.extend(unconfirmed);
    decisions
}

pub async fn plan_policy(
    state: &AppState,
    policy: &BackupPolicy,
    rules: &Retention,
) -> anyhow::Result<RetentionPlan> {
    let repository_id = repository_of(state, policy).await?;
    let mut rows = load_pairs(
        state,
        &repository_id,
        &policy.metadata.name,
        None,
        rules.include_stdin,
    )
    .await?;
    mark_pg_keep(state, &repository_id, &mut rows).await;
    let reads = pitr_reads(state, &repository_id).await?;
    let mut by_host: BTreeMap<(&str, &str), Vec<&PairRow>> = BTreeMap::new();
    for row in &rows {
        by_host
            .entry((row.hostname.as_str(), row.host_id.as_str()))
            .or_default()
            .push(row);
    }
    let mut plan = RetentionPlan {
        hosts: Vec::new(),
        wal: Vec::new(),
    };
    for ((hostname, host_id), rows) in by_host {
        let times: BTreeMap<&str, &PairRow> =
            rows.iter().map(|r| (r.candidate.id.as_str(), *r)).collect();
        let items = decide(policy, rules, &rows)
            .into_iter()
            .filter_map(|d| {
                let row = times.get(d.id.as_str())?;
                Some(PlanItem {
                    received_at_ms: row.candidate.received_at_ms,
                    time_ms: row.time_ms,
                    suspicious: row.candidate.suspicious,
                    source_type: row.source_type.clone(),
                    source_ref: row.source_ref.clone(),
                    source_label: row.source_label.clone(),
                    keep: d.keep,
                    reasons: d.reasons,
                    id: d.id,
                })
            })
            .collect();
        let host = HostPlan {
            host_id: host_id.to_string(),
            hostname: hostname.to_string(),
            items,
        };
        let name = &policy.metadata.name;
        let wal = wal_of_host(state, &repository_id, name, rules, &host, &rows, &reads).await?;
        plan.wal.extend(wal);
        plan.hosts.push(host);
    }
    Ok(plan)
}

/// What the pass after this plan would do with the WAL of each cluster of a host.
async fn wal_of_host(
    state: &AppState,
    repository_id: &str,
    policy: &str,
    rules: &Retention,
    host: &HostPlan,
    rows: &[&PairRow],
    reads: &[PitrRead],
) -> anyhow::Result<Vec<StreamRetention>> {
    let streams: BTreeSet<u64> = rows
        .iter()
        .filter(|r| is_pg_base(r) || is_wal(r))
        .filter_map(|r| sysid_of(r))
        .collect();
    // as `run_for_pair` and `forget_locked` leave them
    let postponed = times_unconfirmed(rows);
    let leaving: BTreeSet<String> = host
        .items
        .iter()
        .filter(|i| !i.keep && i.source_type == SourceType::PostgresCluster.as_str())
        .filter(|i| reading(reads, &i.id).is_none())
        .map(|i| i.id.clone())
        .collect();
    let mut wal = Vec::with_capacity(streams.len());
    for sysid in streams {
        let mut plan = wal_plan(state, repository_id, &host.host_id, sysid, &leaving).await?;
        // no pass runs for a policy without rules, or while one is postponed
        if rules.is_empty() || postponed {
            plan.keep += plan.forget.len() as u64;
            plan.forget.clear();
        }
        if postponed {
            plan.hold = WalHold::Unknown {
                why: WalUnknown::CatalogSync,
                snapshot: None,
            };
        }
        let restoring =
            matches!(&plan.hold, WalHold::From { base, .. } if reading(reads, base).is_some());
        let stream = (host.host_id.as_str(), sysid);
        let holder = wal_holder(state, repository_id, stream, &mut plan, policy, restoring).await?;
        let (unknown, unknown_snapshot) = match plan.hold {
            WalHold::Unknown { why, snapshot } => (Some(why), snapshot),
            WalHold::From { .. } | WalHold::NoBase => (None, None),
        };
        let forget = plan.forget.len() as u64;
        wal.push(StreamRetention {
            host_id: host.host_id.clone(),
            hostname: host.hostname.clone(),
            source_ref: format!("postgres-cluster/{sysid}"),
            source_label: rows
                .iter()
                .filter(|r| is_pg_base(r) && sysid_of(r) == Some(sysid))
                .max_by_key(|r| r.time_ms)
                .and_then(|r| r.source_label.clone()),
            keep: plan.keep,
            forget,
            next_pass: forget.min(WAL_PER_PASS as u64),
            holder,
            unknown,
            unknown_snapshot,
        });
    }
    Ok(wal)
}

/// An active restore: its job and the base backup of the repository it restores a cluster from,
/// `None` when its record can't be read, which counts as reading every base.
type PitrRead = (String, Option<String>);

async fn pitr_reads(state: &AppState, repository_id: &str) -> anyhow::Result<Vec<PitrRead>> {
    let jobs = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT id, restore_json FROM jobs WHERE kind = 'restore' AND state IN ({ACTIVE_STATES}) \
         ORDER BY queued_at, id"
    )))
    .fetch_all(&state.db.pool)
    .await?;
    let mut reads = Vec::new();
    for row in jobs {
        let record = row
            .try_get::<Option<String>, _>("restore_json")?
            .and_then(|json| serde_json::from_str::<RestoreRecord>(&json).ok());
        match record {
            Some(r) if r.pitr.is_none() || r.source_repository_id != repository_id => {}
            record => reads.push((row.try_get("id")?, record.map(|r| r.snapshot_id))),
        }
    }
    Ok(reads)
}

/// The job of a restore among `reads` that reads this base backup.
fn reading<'a>(reads: &'a [PitrRead], snapshot_hex: &str) -> Option<&'a str> {
    reads
        .iter()
        .find(|(_, base)| base.as_deref().is_none_or(|base| base == snapshot_hex))
        .map(|(job, _)| job.as_str())
}

/// The job of an active point-in-time restore of this base backup. A restore whose record can't
/// be read counts as using it.
async fn pitr_using(
    state: &AppState,
    repository_id: &str,
    snapshot_hex: &str,
) -> anyhow::Result<Option<String>> {
    let reads = pitr_reads(state, repository_id).await?;
    Ok(reading(&reads, snapshot_hex).map(str::to_owned))
}

pub async fn forget_snapshot(
    state: &AppState,
    repository_id: &str,
    snapshot_id: &str,
) -> anyhow::Result<ForgetOutcome> {
    let id = parse_hex32(snapshot_id).context("snapshot id must be 64 hex characters")?;
    let hex = hex32(&id);
    let row = sqlx::query(
        "SELECT source_type, source_ref, host_id, verified_at, job_id FROM snapshots \
         WHERE id = $1 AND repository_id = $2",
    )
    .bind(&hex)
    .bind(repository_id)
    .fetch_optional(&state.db.pool)
    .await?
    .with_context(|| format!("snapshot {hex} is not in the catalog"))?;
    let source_type: String = row.try_get("source_type")?;
    if source_type == SourceType::PostgresWal.as_str() {
        let host: Option<String> = row.try_get("host_id")?;
        let sysid = SourceKey::parse(&row.try_get::<String, _>("source_ref")?)
            .ok()
            .as_ref()
            .and_then(super::pg_chain::stream_sysid);
        return forget_batch(state, repository_id, host.as_deref().zip(sysid), &hex).await;
    }
    // Without a job or a signature the catalog calls every snapshot `files`.
    if row.try_get::<Option<i64>, _>("verified_at")?.is_none()
        && row.try_get::<Option<String>, _>("job_id")?.is_none()
        && let Some(refused) = unless_signed_as_wal(state, repository_id, &id).await?
    {
        return Ok(refused);
    }
    let locks = repo_locks(repository_id);
    let _base = if source_type == SourceType::PostgresCluster.as_str() {
        let choose = locks.choose.lock().await;
        Some((choose, locks.bases.read().await))
    } else {
        None
    };
    forget_locked(state, repository_id, hex).await
}

/// Keeps an unsigned snapshot that the bucket holds a signature of the server for, saying it is a
/// WAL batch: after a restore of the server such a batch looks unsigned until its host is bound.
async fn unless_signed_as_wal(
    state: &AppState,
    repository_id: &str,
    id: &BlobId,
) -> anyhow::Result<Option<ForgetOutcome>> {
    let source = open_repository(state, repository_id).await?;
    let attested = match read_attestations_complete(&source.store, &source.keys).await {
        Ok(attested) => attested,
        Err(error) => {
            return Ok(Some(ForgetOutcome::Failed {
                reason: format!("reading the signatures failed: {error}"),
            }));
        }
    };
    let signed = ProvenanceSet::from_attested(&attested, &source.keys);
    let wal = signed.signer(id) == Some(Signer::Server)
        && signed.source_of(id).kind() == SourceType::PostgresWal;
    Ok(wal.then(|| ForgetOutcome::Refused {
        code: WAL_STATE_UNKNOWN,
        reason: "The server has signed this snapshot as a WAL batch and does not know yet what \
                 needs it; nothing was deleted."
            .to_string(),
    }))
}

/// [`forget_snapshot`] under its locks: the caller holds `choose` and `bases` for a base backup.
async fn forget_locked(
    state: &AppState,
    repository_id: &str,
    hex: String,
) -> anyhow::Result<ForgetOutcome> {
    if let Some(job) = pitr_using(state, repository_id, &hex).await? {
        return Ok(ForgetOutcome::Refused {
            code: SNAPSHOT_IN_USE,
            reason: format!(
                "A point-in-time restore (job {job}) is using this base backup. Try again when \
                 it has finished."
            ),
        });
    }
    let source = Arc::new(open_repository(state, repository_id).await?);
    forget_ids(state, &source, repository_id, &[hex])
        .await?
        .pop()
        .map(|(_, outcome)| outcome)
        .context("a forgotten snapshot has no outcome")
}

/// Deletes the manifests of these snapshots and the rows of those the storage let go. Takes no
/// lock: the caller holds what keeps its choice true. Each id gets an outcome, in order.
pub(super) async fn forget_ids(
    state: &AppState,
    source: &Arc<OpenRepository>,
    repository_id: &str,
    ids: &[String],
) -> anyhow::Result<Vec<(String, ForgetOutcome)>> {
    // A caller that opened no pass gets one record for this call rather than none.
    let scope = pass::Scope::retention(repository_id);
    let forget = delete_manifests(state, source, repository_id, ids);
    pass::run(state, scope, Box::pin(forget)).await
}

async fn delete_manifests(
    state: &AppState,
    source: &Arc<OpenRepository>,
    repository_id: &str,
    ids: &[String],
) -> anyhow::Result<Vec<(String, ForgetOutcome)>> {
    pass::before_delete(state, repository_id, ids).await?;
    let mut keys = Vec::with_capacity(ids.len());
    for hex in ids {
        let id = parse_hex32(hex).context("snapshot id must be 64 hex characters")?;
        keys.push(snapshot_object_key(&id));
    }
    // Recorded before the delete: on a store that only hides objects, cleanup
    // tells the server's hide markers from anyone else's by this row. A retry
    // starts its hour of `drop_stale_forgets` again.
    for hex in ids {
        sqlx::query(
            "INSERT INTO forgotten_snapshots (id, repository_id, forgotten_at) \
             VALUES ($1, $2, $3) ON CONFLICT (repository_id, id) \
             DO UPDATE SET forgotten_at = excluded.forgotten_at",
        )
        .bind(hex)
        .bind(repository_id)
        .bind(now_ms())
        .execute(&state.db.pool)
        .await?;
    }
    let mut deletes = JoinSet::new();
    let mut deleted = Vec::with_capacity(ids.len());
    for (at, key) in keys.into_iter().enumerate() {
        if deletes.len() >= DELETE_CONCURRENCY
            && let Some(done) = deletes.join_next().await
        {
            deleted.push(done?);
        }
        let source = source.clone();
        deletes.spawn(async move { (at, source.store.delete(&key).await) });
    }
    while let Some(done) = deletes.join_next().await {
        deleted.push(done?);
    }
    deleted.sort_by_key(|(at, _)| *at);

    let gone = |result: &Result<(), BlobError>| matches!(result, Ok(()) | Err(BlobError::NotFound));
    let mut tx = state.db.pool.begin().await?;
    for (hex, (_, result)) in ids.iter().zip(&deleted) {
        if gone(result) {
            drop_row(&mut tx, repository_id, hex).await?;
        }
    }
    tx.commit().await?;
    // What the storage said; a denied delete did nothing, any other error may have.
    pass::settled(
        deleted.iter().filter(|(_, result)| gone(result)).count() as u64,
        deleted
            .iter()
            .filter(|(_, result)| matches!(result, Err(BlobError::Denied { .. })))
            .count() as u64,
    );

    let cache = find::cache::dir(&state.config.data_dir);
    let mut outcomes = Vec::with_capacity(ids.len());
    for (hex, (_, result)) in ids.iter().zip(deleted) {
        let outcome = match result {
            Ok(()) | Err(BlobError::NotFound) => {
                find::cache::remove(&cache, hex);
                ForgetOutcome::Deleted
            }
            Err(BlobError::Denied { message }) if !is_wal_snapshot(state, hex).await? => {
                bury(state, repository_id, hex, &message).await?;
                find::cache::remove(&cache, hex);
                ForgetOutcome::Blocked { reason: message }
            }
            // A WAL batch the storage keeps stays in the catalog: a tombstone is for a base.
            Err(error) => {
                // A denied delete did nothing. Any other error may have lost the answer of one
                // that was applied, and without the record its hide marker would be foreign.
                if matches!(error, BlobError::Denied { .. }) || shows_object(source, hex).await? {
                    // The snapshot is live: a later hide of it is nobody's forget.
                    sqlx::query(
                        "DELETE FROM forgotten_snapshots WHERE id = $1 AND repository_id = $2",
                    )
                    .bind(hex)
                    .bind(repository_id)
                    .execute(&state.db.pool)
                    .await?;
                }
                ForgetOutcome::Failed {
                    reason: error.to_string(),
                }
            }
        };
        outcomes.push((hex.clone(), outcome));
    }
    Ok(outcomes)
}

/// Whether the storage says the manifest is there; not when it does not answer.
async fn shows_object(source: &OpenRepository, hex: &str) -> anyhow::Result<bool> {
    let id = parse_hex32(hex).context("snapshot id must be 64 hex characters")?;
    let found = source.store.stat(&snapshot_object_key(&id)).await;
    Ok(matches!(found, Ok(Some(_))))
}

/// Takes back the record of a forget that did not happen or that a person undid: the manifest is
/// listed and no tombstone has the delete tried again. Left in place, a hide by someone else would
/// pass for the server's own.
pub(crate) async fn drop_stale_forgets(
    state: &AppState,
    repository_id: &str,
    listed: &HashSet<String>,
) -> anyhow::Result<()> {
    let cutoff = now_ms().saturating_sub(FORGET_GRACE_MS);
    let old = sqlx::query(
        "SELECT f.id FROM forgotten_snapshots f \
         WHERE f.repository_id = $1 AND f.forgotten_at < $2 AND NOT EXISTS \
         (SELECT 1 FROM snapshot_tombstones t WHERE t.id = f.id \
         AND t.repository_id = f.repository_id)",
    )
    .bind(repository_id)
    .bind(cutoff)
    .fetch_all(&state.db.pool)
    .await?;
    for row in old {
        let id: String = row.try_get("id")?;
        if !listed.contains(&id) {
            continue;
        }
        // asked again: a forget may have started since the rows were read
        sqlx::query(
            "DELETE FROM forgotten_snapshots WHERE id = $1 AND repository_id = $2 \
             AND forgotten_at < $3",
        )
        .bind(&id)
        .bind(repository_id)
        .bind(cutoff)
        .execute(&state.db.pool)
        .await?;
    }
    Ok(())
}

/// Takes a snapshot the storage refused to delete out of the catalog, under a tombstone that has
/// it tried again. Its manifest is still in the bucket, so a base backup goes on holding its WAL.
#[doc(hidden)]
pub async fn bury(
    state: &AppState,
    repository_id: &str,
    hex: &str,
    reason: &str,
) -> anyhow::Result<()> {
    let mut tx = state.db.pool.begin().await?;
    sqlx::query(
        "INSERT INTO snapshot_tombstones (id, repository_id, forgotten_at, reason) \
         VALUES ($1, $2, $3, $4) ON CONFLICT (id) DO NOTHING",
    )
    .bind(hex)
    .bind(repository_id)
    .bind(now_ms())
    .bind(clip(reason))
    .execute(&mut *tx)
    .await?;
    if !leave_holding(&mut tx, repository_id, hex).await? {
        drop_row(&mut tx, repository_id, hex).await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Takes a base backup out of the catalog and leaves its row of `pg_base_backups`, or makes one
/// with an unread label. False, and nothing done, for a snapshot that holds no WAL.
async fn leave_holding(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    repository_id: &str,
    hex: &str,
) -> anyhow::Result<bool> {
    let held =
        sqlx::query("SELECT 1 FROM pg_base_backups WHERE repository_id = $1 AND snapshot_id = $2")
            .bind(repository_id)
            .bind(hex)
            .fetch_optional(&mut **tx)
            .await?
            .is_some();
    if !held {
        let Some(row) = sqlx::query(
            "SELECT host_id, source_ref, time_ms FROM snapshots \
             WHERE id = $1 AND repository_id = $2",
        )
        .bind(hex)
        .bind(repository_id)
        .fetch_optional(&mut **tx)
        .await?
        else {
            return Ok(false);
        };
        let host: Option<String> = row.try_get("host_id")?;
        let sysid = row
            .try_get::<String, _>("source_ref")?
            .strip_prefix("postgres-cluster/")
            .and_then(|sysid| sysid.parse().ok());
        let (Some(host), Some(sysid)) = (host, sysid) else {
            return Ok(false);
        };
        hold_with_unread_label(
            tx,
            repository_id,
            &host,
            hex,
            sysid,
            row.try_get("time_ms")?,
        )
        .await?;
    }
    // after the holder is in, so that a stream it is new to moves too
    super::pg_chain::touch_streams(tx, repository_id, &[hex.to_owned()]).await?;
    for sql in [
        "DELETE FROM pg_facts WHERE repository_id = $1 AND snapshot_id = $2",
        "DELETE FROM snapshots WHERE repository_id = $1 AND id = $2",
    ] {
        sqlx::query(sql)
            .bind(repository_id)
            .bind(hex)
            .execute(&mut **tx)
            .await?;
    }
    Ok(true)
}

async fn is_wal_snapshot(state: &AppState, hex: &str) -> anyhow::Result<bool> {
    let row = sqlx::query("SELECT source_type FROM snapshots WHERE id = $1")
        .bind(hex)
        .fetch_optional(&state.db.pool)
        .await?;
    Ok(match row {
        Some(row) => row.try_get::<String, _>("source_type")? == SourceType::PostgresWal.as_str(),
        None => false,
    })
}

async fn drop_row(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    repository_id: &str,
    hex: &str,
) -> anyhow::Result<()> {
    sqlx::query("DELETE FROM snapshots WHERE id = $1 AND repository_id = $2")
        .bind(hex)
        .bind(repository_id)
        .execute(&mut **tx)
        .await?;
    super::pg_chain::drop_facts(tx, repository_id, hex).await?;
    super::vm::delete_vm_rows(tx, hex).await?;
    Ok(())
}

pub async fn append_event(
    state: &AppState,
    job_id: &str,
    level: &str,
    kind: &str,
    message: &str,
) -> anyhow::Result<()> {
    let mut tx = state.db.pool.begin().await?;
    let Some(row) = sqlx::query(
        "UPDATE jobs SET log_seq = log_seq + 1, log_lines = log_lines + 1 \
         WHERE id = $1 AND log_lines < $2 RETURNING log_seq, log_lines",
    )
    .bind(job_id)
    .bind(LOG_LIMIT)
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Ok(());
    };
    let (seq, lines): (i64, i64) = (row.try_get("log_seq")?, row.try_get("log_lines")?);
    let (level, kind, message) = if lines == LOG_LIMIT {
        ("warning", "log_limit", LOG_LIMIT_MESSAGE.to_string())
    } else {
        (level, kind, clip(message))
    };
    sqlx::query(
        "INSERT INTO job_events (job_id, seq, at, level, kind, message) \
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
    )
    .bind(job_id)
    .bind(seq)
    .bind(now_ms())
    .bind(level)
    .bind(kind)
    .bind(message)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

pub(super) async fn note(state: &AppState, job_id: &str, level: &str, kind: &str, message: &str) {
    if let Err(error) = append_event(state, job_id, level, kind, message).await {
        tracing::warn!(%error, job_id, "writing a retention log entry failed");
    }
}

async fn set_retention(state: &AppState, job_id: &str, json: &str) -> anyhow::Result<()> {
    sqlx::query("UPDATE jobs SET retention_json = $1 WHERE id = $2")
        .bind(json)
        .bind(job_id)
        .execute(&state.db.pool)
        .await?;
    Ok(())
}

pub async fn run_for_pair(
    state: &AppState,
    policy: &BackupPolicy,
    host_id: &str,
    job_id: &str,
) -> anyhow::Result<PairOutcome> {
    let repository_id = repository_of(state, policy).await?;
    let scope = pass::Scope {
        policy: Some(policy.metadata.name.clone()),
        host: Some(host_id.to_owned()),
        ..pass::Scope::retention(&repository_id)
    };
    let pair = retain_pair(state, policy, &repository_id, host_id, job_id);
    pass::run(state, scope, Box::pin(pair)).await
}

async fn retain_pair(
    state: &AppState,
    policy: &BackupPolicy,
    repository_id: &str,
    host_id: &str,
    job_id: &str,
) -> anyhow::Result<PairOutcome> {
    let rules = policy.spec.retention.clone().unwrap_or_default();
    let lock = state.catalog.pair_lock(&policy.metadata.name, host_id);
    let _pair = lock.lock().await;
    let mut rows = load_pairs(
        state,
        repository_id,
        &policy.metadata.name,
        Some(host_id),
        rules.include_stdin,
    )
    .await?;
    // read before the marks, so that a change between the two shows
    let mut versions = stream_versions(state, repository_id, host_id, &rows).await;
    mark_pg_keep(state, repository_id, &mut rows).await;
    let locks = repo_locks(repository_id);
    let refs: Vec<&PairRow> = rows.iter().collect();
    let mut outcome = PairOutcome::default();
    if times_unconfirmed(&refs) {
        note(
            state,
            job_id,
            "warning",
            "retention_postponed",
            "Retention postponed until snapshot times are confirmed by a catalog sync",
        )
        .await;
        outcome.postponed = true;
        return Ok(outcome);
    }
    let mut changed: BTreeSet<u64> = BTreeSet::new();
    let decisions = decide(policy, &rules, &refs);
    // The record of the pass is written before the first delete and names all of them.
    let going: Vec<String> = decisions
        .iter()
        .filter(|decision| !decision.keep)
        .map(|decision| decision.id.clone())
        .collect();
    pass::plan(&going, rows.iter().any(|r| is_pg_base(r) || is_wal(r)));
    for decision in decisions {
        if decision.keep {
            outcome.kept += u64::from(!decision.reasons.contains(&Rule::Suspicious));
            continue;
        }
        let id = &decision.id;
        let base_of = rows
            .iter()
            .find(|r| r.candidate.id == *id && is_pg_base(r))
            .and_then(sysid_of);
        let result = if let Some(sysid) = base_of {
            // held until the delete: no other base backup is chosen and no restore of this one
            // is queued in between
            let _choose = locks.choose.lock().await;
            let _bases = locks.bases.read().await;
            // a sync or a check may have told of a timeline that needs this base since
            let version =
                super::pg_chain::stream_version(state, repository_id, host_id, sysid).await;
            let same = version.is_ok_and(|v| versions.get(&sysid) == Some(&v));
            if !same
                || all_read(state, repository_id, host_id, sysid)
                    .await
                    .is_some()
            {
                versions = stream_versions(state, repository_id, host_id, &rows).await;
                mark_pg_keep(state, repository_id, &mut rows).await;
            }
            let free = |r: &PairRow| r.pg_keep == Some(PgBaseKeep::Restorable);
            if !rows.iter().any(|r| r.candidate.id == *id && free(r)) {
                tracing::info!(host_id, snapshot = %id, "a base backup is needed by now and is kept");
                outcome.kept += 1;
                continue;
            }
            let result = forget_locked(state, repository_id, id.clone()).await;
            // our own delete moves the version by one; anything else marks again
            if matches!(
                result,
                Ok(ForgetOutcome::Deleted | ForgetOutcome::Blocked { .. })
            ) && let Some(version) = versions.get_mut(&sysid)
            {
                *version += 1;
            }
            result
        } else {
            forget_snapshot(state, repository_id, id).await
        };
        match result {
            Ok(ForgetOutcome::Deleted) => {
                changed.extend(base_of);
                outcome.forgot += 1;
                note(
                    state,
                    job_id,
                    "info",
                    "snapshot_forgotten",
                    &format!("Forgot snapshot {id}: not kept by any rule"),
                )
                .await;
            }
            Ok(ForgetOutcome::Blocked { reason }) => {
                changed.extend(base_of);
                note(
                    state,
                    job_id,
                    "warning",
                    "forget_blocked",
                    &format!("Could not delete snapshot {id}: {reason}"),
                )
                .await;
                outcome.blocked.push(BlockedSnapshot {
                    id: id.clone(),
                    reason,
                });
            }
            Ok(ForgetOutcome::Failed { reason }) => {
                tracing::warn!(snapshot = %id, %reason, "deleting a snapshot failed, retrying on the next pass");
            }
            Ok(ForgetOutcome::Refused { code, reason }) => {
                note(
                    state,
                    job_id,
                    "warning",
                    code,
                    &format!("Kept snapshot {id}: {reason}"),
                )
                .await;
            }
            Err(error) => {
                tracing::warn!(snapshot = %id, %error, "forgetting a snapshot failed");
            }
        }
    }
    let streams: BTreeSet<u64> = rows
        .iter()
        .filter(|r| is_pg_base(r) || is_wal(r))
        .filter_map(sysid_of)
        .collect();
    for sysid in streams {
        match forget_wal(state, repository_id, host_id, sysid, Some(job_id)).await {
            Ok(pass) if !pass.forgot.is_empty() => {
                let gone: BTreeSet<&str> = pass.forgot.iter().map(String::as_str).collect();
                let counted = rows
                    .iter()
                    .filter(|r| is_wal(r) && gone.contains(r.candidate.id.as_str()))
                    .count();
                outcome.kept = outcome.kept.saturating_sub(counted as u64);
                outcome.forgot += pass.forgot.len() as u64;
                changed.insert(sysid);
            }
            Ok(_) => {}
            Err(error) => {
                tracing::warn!(error = %format!("{error:#}"), host_id, sysid, "WAL retention failed");
            }
        }
    }
    for sysid in changed {
        if let Err(error) =
            super::pg_chain::refresh_window(state, repository_id, host_id, sysid).await
        {
            tracing::warn!(%error, host_id, sysid, "the recovery window could not be refreshed after retention");
        }
    }
    let done = serde_json::json!({
        "state": "done",
        "forgot": outcome.forgot,
        "kept": outcome.kept,
        "blocked": outcome.blocked,
    });
    set_retention(state, job_id, &done.to_string()).await?;
    Ok(outcome)
}

pub async fn after_backup(state: &AppState, job_id: &str) -> anyhow::Result<()> {
    let claimed = sqlx::query(
        "UPDATE jobs SET retention_json = $1 WHERE id = $2 AND retention_json IS NULL \
         AND kind = 'backup' AND state IN ('succeeded', 'warnings') AND snapshot_id IS NOT NULL",
    )
    .bind(RUNNING)
    .bind(job_id)
    .execute(&state.db.pool)
    .await?
    .rows_affected();
    if claimed == 0 {
        return Ok(());
    }
    match apply(state, job_id).await {
        Ok(true) => Ok(()),
        Ok(false) => set_retention(state, job_id, SKIPPED).await,
        Err(error) => {
            sqlx::query(
                "UPDATE jobs SET retention_json = NULL WHERE id = $1 AND retention_json = $2",
            )
            .bind(job_id)
            .bind(RUNNING)
            .execute(&state.db.pool)
            .await?;
            Err(error)
        }
    }
}

async fn apply(state: &AppState, job_id: &str) -> anyhow::Result<bool> {
    let job =
        sqlx::query("SELECT policy_name, host_id, snapshot_id, source FROM jobs WHERE id = $1")
            .bind(job_id)
            .fetch_one(&state.db.pool)
            .await?;
    let Some(name) = job.try_get::<Option<String>, _>("policy_name")? else {
        return Ok(false);
    };
    let host_id: String = job.try_get("host_id")?;
    let snapshot_id: String = job.try_get("snapshot_id")?;
    let Some(policy) = sqlx::query("SELECT spec_json FROM policies WHERE name = $1")
        .bind(&name)
        .fetch_optional(&state.db.pool)
        .await?
    else {
        return Ok(false);
    };
    let policy: BackupPolicy = serde_json::from_str(&policy.try_get::<String, _>("spec_json")?)?;
    let Some(snapshot) = sqlx::query("SELECT incomplete FROM snapshots WHERE id = $1")
        .bind(&snapshot_id)
        .fetch_optional(&state.db.pool)
        .await?
    else {
        tracing::warn!(
            job_id,
            snapshot_id,
            "the snapshot of a finished backup is not in the catalog, retention waits for the next backup"
        );
        return Ok(false);
    };
    if snapshot.try_get::<i64, _>("incomplete")? != 0 {
        return Ok(false);
    }
    if let Some(reasons) = anomaly::evaluate(state, &snapshot_id).await?
        && let Some(first) = reasons.first()
    {
        let reason = first.describe();
        note(
            state,
            job_id,
            "warning",
            "suspicious_snapshot",
            &format!(
                "Snapshot looks unusual: {}. Retention will not count it",
                reason.trim_end_matches('.')
            ),
        )
        .await;
    }
    if policy
        .spec
        .retention
        .as_ref()
        .is_none_or(Retention::is_empty)
    {
        return Ok(false);
    }
    // A WAL batch starts no retention: the next base does, with a window that is fresh.
    if job.try_get::<String, _>("source")? == "wal" {
        return Ok(false);
    }
    let outcome = run_for_pair(state, &policy, &host_id, job_id).await?;
    Ok(!outcome.postponed)
}

#[cfg(test)]
mod differential;
