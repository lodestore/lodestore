//! Forgetting the WAL batches of a PostgreSQL cluster that no base backup of it needs. A base
//! replays from its `start_lsn`, so no WAL before that place is of use to it on any line.

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use anyhow::Context;
use lodestore_format::Error as FormatError;
use lodestore_format::index::parse_hex32;
use lodestore_format::pg_chain::BaseStateKind;
use lodestore_format::pg_physical::{Lsn, segno_of};
use lodestore_format::source::{SourceKey, SourceType};
use lodestore_format::store::BlobError;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use tokio::task::JoinSet;
use utoipa::ToSchema;

use super::actions::{WalHeldReason, WalHolder};
use super::pg_chain::{refresh_window, stored_window, stream_sysid, touch_streams};
use super::retention::{
    ForgetOutcome, WAL_HAS_HISTORY, WAL_HELD_BY_BASE, WAL_STATE_UNKNOWN, all_read, forget_ids, note,
};
use super::{
    OpenRepository, READ_CONCURRENCY, StreamKey, bind_host, open_repository, read_snapshot,
    snapshot_time_ms, sync_repository,
};
use crate::audit::pass;
use crate::db::now_ms;
use crate::jobs::RUNNING_STATES;
use crate::maintenance::attest::verify::repo_locks;
use crate::maintenance::gc::db::is_excluded;
use crate::maintenance::gc::job_end;
use crate::state::AppState;

/// The batches that go under one hold of the lock of the bases.
pub const WAL_CHUNK: usize = 50;
/// The batches one pass takes at most; the next pass takes the rest.
pub const WAL_PER_PASS: usize = 10_000;
pub(super) const DELETE_CONCURRENCY: usize = 8;
/// The manifests one catalog sync reads to find base backups the server never signed.
const CLAIMS_PER_SYNC: usize = 1000;
/// How long a stream that a pass is not done with waits for the next try.
const CONTINUE_AFTER_MS: i64 = 600_000;

/// Why the server cannot say what WAL a cluster needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum WalUnknown {
    CatalogSync,
    ManifestUnread,
    HiddenSnapshots,
    SnapshotsUnread,
    WalUnchecked,
    BaseRunning,
    LabelUnread,
    SegmentSizes,
}

impl WalUnknown {
    fn reason(self) -> &'static str {
        match self {
            WalUnknown::CatalogSync => "the catalog is not in step with the bucket yet",
            WalUnknown::ManifestUnread => "a snapshot manifest in the bucket could not be read",
            WalUnknown::HiddenSnapshots => {
                "a snapshot manifest was hidden by someone other than the server, or the server \
                 could not check"
            }
            WalUnknown::SnapshotsUnread => "snapshots of the cluster are not read yet",
            WalUnknown::WalUnchecked => {
                "a WAL batch from before the newest base backup is not checked yet"
            }
            WalUnknown::BaseRunning => "a base backup of the cluster is running or being checked",
            WalUnknown::LabelUnread => "the server has not read the backup_label of a base backup",
            WalUnknown::SegmentSizes => "the WAL batches have segments of different sizes",
        }
    }

    /// Ends without anyone doing anything.
    fn passes(self) -> bool {
        matches!(self, WalUnknown::CatalogSync | WalUnknown::BaseRunning)
    }
}

/// What holds the WAL of a cluster. A pass, a preview and a delete by hand decide in this one
/// order: a batch with a `.history` file always stays; then the reasons to know nothing
/// (the catalog and the bucket, unread snapshots and unchecked WAL, a running base backup, a
/// base without its label); then [`WalHold::NoBase`]; then segments of different sizes; only
/// then [`WalHold::From`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalHold {
    /// The cluster has no base backup: nothing is forgotten on its own.
    NoBase,
    /// The base backup that starts earliest: the WAL from its segment on stays.
    From { base: String, start_lsn: Lsn },
    /// Nothing may be forgotten.
    Unknown {
        why: WalUnknown,
        snapshot: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalBatch {
    pub id: String,
    pub last_segno: Option<u64>,
    /// False also for a batch the server has not read.
    pub all_numbered: bool,
    pub has_history: bool,
    /// Marked by a person: kept until the mark is cleared or a person deletes it.
    pub suspicious: bool,
}

/// Whether retention may forget the batch: no file of it is at or after segment `boundary`, and
/// it is not marked.
pub fn free_below(batch: &WalBatch, boundary: u64) -> bool {
    batch.all_numbered
        && !batch.has_history
        && !batch.suspicious
        && batch.last_segno.is_some_and(|last| last < boundary)
}

/// What a plan of retention says of the WAL of one cluster.
#[derive(Debug, Clone, Serialize)]
pub struct StreamRetention {
    pub host_id: String,
    pub hostname: String,
    pub source_ref: String,
    pub source_label: Option<String>,
    pub keep: u64,
    pub forget: u64,
    pub next_pass: u64,
    pub holder: Option<WalHolder>,
    pub unknown: Option<WalUnknown>,
    pub unknown_snapshot: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalPlan {
    pub hold: WalHold,
    /// The batches that stay.
    pub keep: u64,
    /// The batches that go, the oldest segments first.
    pub forget: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WalPass {
    pub forgot: Vec<String>,
    /// The batches the pass had no right to forget.
    pub kept: u64,
    /// The batches that may go and are still there.
    pub left: u64,
    pub stopped: Option<String>,
}

#[doc(hidden)]
#[derive(Debug)]
pub struct WalStop {
    pub reason: String,
    level: &'static str,
}

impl WalStop {
    fn warning(reason: impl Into<String>) -> WalStop {
        WalStop {
            reason: reason.into(),
            level: "warning",
        }
    }

    fn unknown(why: WalUnknown, snapshot: Option<&str>) -> WalStop {
        let mut reason = why.reason().to_owned();
        if let Some(id) = snapshot {
            reason.push_str(&format!(" (snapshot {id})"));
        }
        WalStop {
            reason,
            level: if why.passes() { "info" } else { "warning" },
        }
    }
}

#[doc(hidden)]
#[derive(Debug, Default)]
pub struct WalChunk {
    pub forgot: Vec<String>,
    pub stopped: Option<WalStop>,
}

/// What holds the WAL of the stream, without reading `pg_wal_files`: cheap enough to ask again
/// before every delete. `leaving` are base backups that are about to be forgotten. Every base
/// backup of the stream counts, whatever its policy and state.
pub async fn wal_hold(
    state: &AppState,
    repository_id: &str,
    host_id: &str,
    sysid: u64,
    leaving: &BTreeSet<String>,
) -> anyhow::Result<WalHold> {
    let unknown = |why, snapshot| Ok(WalHold::Unknown { why, snapshot });
    if let Some((why, snapshot)) = state.catalog.gap(repository_id) {
        return unknown(why, snapshot);
    }
    if let Some(why) = all_read(state, repository_id, host_id, sysid).await {
        return unknown(why, None);
    }
    let cluster = format!("postgres-cluster/{sysid}");
    // A queued job has not begun, so it begins after the WAL that is archived by now. The jobs
    // are read before the rows: one that ends in between is then seen in the rows.
    let jobs = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT state, verify_state, spec, COALESCE(started_at, assigned_at, queued_at) AS began \
         FROM jobs WHERE host_id = $1 AND kind = 'backup' AND source_ref = $2 \
         AND (state IN ({RUNNING_STATES}, 'interrupted') \
         OR verify_state IN ('pending', 'running'))"
    )))
    .bind(host_id)
    .bind(&cluster)
    .fetch_all(&state.db.pool)
    .await?;
    for job in jobs {
        let checking = matches!(
            job.try_get::<Option<String>, _>("verify_state")?.as_deref(),
            Some("pending" | "running")
        );
        // the agent of an interrupted job may still be running it, as cleanup assumes too
        let over = job.try_get::<String, _>("state")? == "interrupted"
            && !checking
            && job_end(&job.try_get::<Vec<u8>, _>("spec")?, job.try_get("began")?) <= now_ms();
        if !over {
            return unknown(WalUnknown::BaseRunning, None);
        }
    }
    let unlabelled = sqlx::query(
        "SELECT s.id FROM snapshots s WHERE s.repository_id = $1 AND s.host_id = $2 \
         AND s.source_ref = $3 AND NOT EXISTS (SELECT 1 FROM pg_base_backups b \
         WHERE b.repository_id = s.repository_id AND b.snapshot_id = s.id \
         AND b.host_id = s.host_id AND b.sysid = $4) ORDER BY s.id",
    )
    .bind(repository_id)
    .bind(host_id)
    .bind(&cluster)
    .bind(sysid.to_string())
    .fetch_all(&state.db.pool)
    .await?;
    for row in unlabelled {
        let id: String = row.try_get("id")?;
        if !leaving.contains(&id) {
            return unknown(WalUnknown::LabelUnread, Some(id));
        }
    }
    // A tombstoned base is still in the bucket.
    let holders = sqlx::query(
        "SELECT b.snapshot_id, b.start_lsn FROM pg_base_backups b \
         WHERE b.repository_id = $1 AND b.host_id = $2 AND b.sysid = $3 \
         AND (EXISTS (SELECT 1 FROM snapshots s WHERE s.id = b.snapshot_id \
         AND s.repository_id = b.repository_id) \
         OR EXISTS (SELECT 1 FROM snapshot_tombstones t WHERE t.id = b.snapshot_id \
         AND t.repository_id = b.repository_id)) \
         ORDER BY b.start_lsn, b.snapshot_id",
    )
    .bind(repository_id)
    .bind(host_id)
    .bind(sysid.to_string())
    .fetch_all(&state.db.pool)
    .await?;
    for row in holders {
        let base: String = row.try_get("snapshot_id")?;
        if leaving.contains(&base) {
            continue;
        }
        let start = u64::try_from(row.try_get::<i64, _>("start_lsn")?)?;
        // 0 is a base whose label is not read, and it sorts first
        return Ok(if start == 0 {
            WalHold::Unknown {
                why: WalUnknown::LabelUnread,
                snapshot: Some(base),
            }
        } else {
            WalHold::From {
                base,
                start_lsn: Lsn(start),
            }
        });
    }
    Ok(WalHold::NoBase)
}

/// The segment sizes of the batches of a stream, one row of each batch: `$1`, `$2`, `$3` are the
/// repository, the host and the source of its WAL.
pub const WAL_SIZES_SQL: &str = "SELECT DISTINCT (SELECT f.size FROM pg_wal_files f \
     WHERE f.repository_id = s.repository_id AND f.snapshot_id = s.id \
     AND f.kind IN ('segment', 'partial') LIMIT 1) AS size FROM snapshots s \
     WHERE s.repository_id = $1 AND s.host_id = $2 AND s.source_ref = $3";

/// [`wal_hold`] and, when a base holds the WAL, the size of its segments; 0 otherwise.
pub async fn settled_hold(
    state: &AppState,
    repository_id: &str,
    host_id: &str,
    sysid: u64,
    leaving: &BTreeSet<String>,
) -> anyhow::Result<(WalHold, u64)> {
    let hold = wal_hold(state, repository_id, host_id, sysid, leaving).await?;
    if !matches!(hold, WalHold::From { .. }) {
        return Ok((hold, 0));
    }
    let mut sizes = Vec::new();
    for row in sqlx::query(WAL_SIZES_SQL)
        .bind(repository_id)
        .bind(host_id)
        .bind(format!("postgres-wal/{sysid}"))
        .fetch_all(&state.db.pool)
        .await?
    {
        if let Some(size) = row.try_get::<Option<i64>, _>("size")? {
            sizes.push(u64::try_from(size)?);
        }
    }
    Ok(match sizes[..] {
        [] => (hold, 0),
        [size] => (hold, size),
        _ => (
            WalHold::Unknown {
                why: WalUnknown::SegmentSizes,
                snapshot: None,
            },
            0,
        ),
    })
}

/// The batches of a stream the server has read. `SUM` would be a `NUMERIC` on PostgreSQL, so the
/// histories are counted. Materialized so that the planner reads the stream by its index instead
/// of walking the primary key to skip the grouping.
pub const WAL_BATCHES_SQL: &str = "WITH f AS MATERIALIZED (SELECT snapshot_id, kind, segno \
     FROM pg_wal_files WHERE repository_id = $1 AND host_id = $2 AND sysid = $3) \
     SELECT snapshot_id, MAX(segno) AS last_segno, COUNT(*) AS files, COUNT(segno) AS numbered, \
     COUNT(CASE WHEN kind = 'history' THEN 1 END) AS histories FROM f GROUP BY snapshot_id";

fn batch_of(id: String, row: &sqlx::any::AnyRow) -> anyhow::Result<WalBatch> {
    Ok(WalBatch {
        id,
        last_segno: row
            .try_get::<Option<i64>, _>("last_segno")?
            .map(u64::try_from)
            .transpose()?,
        all_numbered: row.try_get::<i64, _>("files")? == row.try_get::<i64, _>("numbered")?,
        has_history: row.try_get::<i64, _>("histories")? != 0,
        suspicious: false,
    })
}

/// The WAL batches of a stream that are marked suspicious.
async fn marked_batches(
    state: &AppState,
    repository_id: &str,
    host_id: &str,
    sysid: u64,
) -> anyhow::Result<HashSet<String>> {
    let rows = sqlx::query(
        "SELECT id FROM snapshots WHERE repository_id = $1 AND host_id = $2 AND source_ref = $3 \
         AND suspicious = 1",
    )
    .bind(repository_id)
    .bind(host_id)
    .bind(format!("postgres-wal/{sysid}"))
    .fetch_all(&state.db.pool)
    .await?;
    rows.iter().map(|row| Ok(row.try_get("id")?)).collect()
}

/// One batch by its own rows; `None` when the server has read none of its files. The mark is not
/// read: this is for a delete a person asks for, which a mark does not stop.
pub async fn wal_batch(
    state: &AppState,
    repository_id: &str,
    snapshot_id: &str,
) -> anyhow::Result<Option<WalBatch>> {
    let row = sqlx::query(
        "SELECT MAX(segno) AS last_segno, COUNT(*) AS files, COUNT(segno) AS numbered, \
         COUNT(CASE WHEN kind = 'history' THEN 1 END) AS histories FROM pg_wal_files \
         WHERE repository_id = $1 AND snapshot_id = $2",
    )
    .bind(repository_id)
    .bind(snapshot_id)
    .fetch_one(&state.db.pool)
    .await?;
    if row.try_get::<i64, _>("files")? == 0 {
        return Ok(None);
    }
    Ok(Some(batch_of(snapshot_id.to_owned(), &row)?))
}

/// Every WAL batch of a stream, those the server has not read among them.
pub async fn wal_batches(
    state: &AppState,
    repository_id: &str,
    host_id: &str,
    sysid: u64,
) -> anyhow::Result<Vec<WalBatch>> {
    let mut batches = Vec::new();
    for row in sqlx::query(WAL_BATCHES_SQL)
        .bind(repository_id)
        .bind(host_id)
        .bind(sysid.to_string())
        .fetch_all(&state.db.pool)
        .await?
    {
        batches.push(batch_of(row.try_get("snapshot_id")?, &row)?);
    }
    let unread = sqlx::query(
        "SELECT s.id FROM snapshots s WHERE s.repository_id = $1 AND s.host_id = $2 \
         AND s.source_ref = $3 AND NOT EXISTS (SELECT 1 FROM pg_wal_files f \
         WHERE f.repository_id = s.repository_id AND f.snapshot_id = s.id)",
    )
    .bind(repository_id)
    .bind(host_id)
    .bind(format!("postgres-wal/{sysid}"))
    .fetch_all(&state.db.pool)
    .await?;
    for row in unread {
        batches.push(WalBatch {
            id: row.try_get("id")?,
            last_segno: None,
            all_numbered: false,
            has_history: false,
            suspicious: false,
        });
    }
    let marked = marked_batches(state, repository_id, host_id, sysid).await?;
    for batch in &mut batches {
        batch.suspicious = marked.contains(&batch.id);
    }
    Ok(batches)
}

/// What of the WAL of a stream stays and what goes once the base backups in `leaving` are gone.
pub async fn wal_plan(
    state: &AppState,
    repository_id: &str,
    host_id: &str,
    sysid: u64,
    leaving: &BTreeSet<String>,
) -> anyhow::Result<WalPlan> {
    let (hold, seg_size) = settled_hold(state, repository_id, host_id, sysid, leaving).await?;
    let mut batches = wal_batches(state, repository_id, host_id, sysid).await?;
    let total = batches.len();
    match &hold {
        WalHold::From { start_lsn, .. } => {
            let boundary = segno_of(*start_lsn, seg_size);
            batches.retain(|batch| free_below(batch, boundary));
        }
        _ => batches.clear(),
    }
    batches.sort_by(|a, b| (a.last_segno, &a.id).cmp(&(b.last_segno, &b.id)));
    Ok(WalPlan {
        hold,
        keep: u64::try_from(total - batches.len())?,
        forget: batches.into_iter().map(|batch| batch.id).collect(),
    })
}

/// The base backup that holds the WAL in `plan` of a cluster, `stream` (host and system
/// identifier), and why: the first of [`WalHeldReason`] that applies for the retention of
/// `policy`. `None` when no base holds it; also when the one of the plan left since the plan was
/// made, and then `plan` says that the catalog moved and forgets nothing.
#[doc(hidden)]
pub async fn wal_holder(
    state: &AppState,
    repository_id: &str,
    (host_id, sysid): (&str, u64),
    plan: &mut WalPlan,
    policy: &str,
    restoring: bool,
) -> anyhow::Result<Option<WalHolder>> {
    let WalHold::From { base, .. } = &plan.hold else {
        return Ok(None);
    };
    let base = base.clone();
    let row = sqlx::query(
        "SELECT b.time_ms AS base_time, s.time_ms AS time_ms, s.policy_name, s.suspicious, \
         s.verified_at, s.origin FROM pg_base_backups b LEFT JOIN snapshots s \
         ON s.id = b.snapshot_id AND s.repository_id = b.repository_id \
         WHERE b.repository_id = $1 AND b.snapshot_id = $2",
    )
    .bind(repository_id)
    .bind(&base)
    .fetch_optional(&state.db.pool)
    .await?;
    let Some(row) = row else {
        plan.hold = WalHold::Unknown {
            why: WalUnknown::CatalogSync,
            snapshot: None,
        };
        plan.keep += u64::try_from(plan.forget.len())?;
        plan.forget.clear();
        return Ok(None);
    };
    // only a tombstone is left of a base the storage did not delete
    let Some(time) = row.try_get::<Option<i64>, _>("time_ms")? else {
        return Ok(Some(WalHolder {
            id: base,
            time: row.try_get("base_time")?,
            reason: WalHeldReason::StorageRefused,
        }));
    };
    // without a window the base is named for what its row says
    let window = stored_window(state, repository_id, host_id, sysid)
        .await
        .unwrap_or_else(|error| {
            tracing::warn!(%error, host_id, sysid, "the recovery window could not be read");
            None
        });
    let unfit = window.and_then(|summary| {
        let at = summary.index.bases.iter().position(|id| *id == base)?;
        let known = summary
            .window
            .bases
            .iter()
            .find(|b| b.base as usize == at)?;
        match known.state {
            BaseStateKind::Broken => Some(WalHeldReason::Broken),
            BaseStateKind::WaitingWal => Some(WalHeldReason::WaitingWal),
            // `timeline` is the one of the window whenever the base restores on it
            BaseStateKind::Restorable => {
                (known.timeline != summary.window.timeline).then_some(WalHeldReason::OldTimeline)
            }
        }
    });
    let reason = if row
        .try_get::<Option<String>, _>("policy_name")?
        .is_some_and(|name| name != policy)
    {
        WalHeldReason::OtherPolicy
    } else if row.try_get::<i64, _>("suspicious")? != 0 {
        WalHeldReason::Suspicious
    } else if row.try_get::<Option<i64>, _>("verified_at")?.is_none() {
        WalHeldReason::Unverified
    } else if let Some(reason) = unfit {
        reason
    } else if restoring {
        WalHeldReason::Restoring
    } else if row.try_get::<Option<String>, _>("origin")?.as_deref() == Some("manual") {
        WalHeldReason::Manual
    } else {
        WalHeldReason::Rule
    };
    Ok(Some(WalHolder {
        id: base,
        time,
        reason,
    }))
}

/// Deletes one chunk of a plan whose boundary came from a base starting at `planned`. The hold is
/// read again under the lock that a queued point-in-time restore takes alone, so it waits for the
/// end of the chunk only.
#[doc(hidden)]
pub async fn forget_chunk(
    state: &AppState,
    source: &Arc<OpenRepository>,
    repository_id: &str,
    host_id: &str,
    sysid: u64,
    planned: Lsn,
    ids: &[String],
) -> anyhow::Result<WalChunk> {
    let locks = repo_locks(repository_id);
    let _bases = locks.bases.read().await;
    let stop = match wal_hold(state, repository_id, host_id, sysid, &BTreeSet::new()).await? {
        WalHold::From { start_lsn, .. } if start_lsn >= planned => None,
        WalHold::From { base, .. } => Some(WalStop::warning(format!(
            "a base backup that starts earlier appeared (snapshot {base})"
        ))),
        WalHold::NoBase => Some(WalStop::warning("the cluster has no base backup left")),
        WalHold::Unknown { why, snapshot } => Some(WalStop::unknown(why, snapshot.as_deref())),
    };
    let mut chunk = WalChunk {
        forgot: Vec::new(),
        stopped: stop,
    };
    if chunk.stopped.is_some() {
        return Ok(chunk);
    }
    // one may have been marked since the plan was made
    let marked = marked_batches(state, repository_id, host_id, sysid).await?;
    let ids: Vec<String> = ids
        .iter()
        .filter(|id| !marked.contains(*id))
        .cloned()
        .collect();
    for (id, outcome) in forget_ids(state, source, repository_id, &ids).await? {
        match outcome {
            ForgetOutcome::Deleted => chunk.forgot.push(id),
            ForgetOutcome::Blocked { reason }
            | ForgetOutcome::Failed { reason }
            | ForgetOutcome::Refused { reason, .. } => {
                chunk.stopped.get_or_insert_with(|| {
                    WalStop::warning(format!("the storage did not delete a batch: {reason}"))
                });
            }
        }
    }
    Ok(chunk)
}

/// Forgets the WAL batches of a stream that no base backup needs. `job_id` is the job whose log
/// gets the one line about the pass.
pub async fn forget_wal(
    state: &AppState,
    repository_id: &str,
    host_id: &str,
    sysid: u64,
    job_id: Option<&str>,
) -> anyhow::Result<WalPass> {
    forget_wal_up_to(state, repository_id, host_id, sysid, job_id, WAL_PER_PASS).await
}

#[doc(hidden)]
pub async fn forget_wal_up_to(
    state: &AppState,
    repository_id: &str,
    host_id: &str,
    sysid: u64,
    job_id: Option<&str>,
    limit: usize,
) -> anyhow::Result<WalPass> {
    let scope = pass::Scope {
        host: Some(host_id.to_owned()),
        ..pass::Scope::retention(repository_id)
    };
    let below = forget_below_bases(state, repository_id, host_id, sysid, job_id, limit);
    pass::run(state, scope, Box::pin(below)).await
}

async fn forget_below_bases(
    state: &AppState,
    repository_id: &str,
    host_id: &str,
    sysid: u64,
    job_id: Option<&str>,
    limit: usize,
) -> anyhow::Result<WalPass> {
    // One pass of a repository at a time: the sync of one would stop the chunks of another. No
    // policy name has a slash, so the key is nobody's pair.
    let lock = state
        .catalog
        .pair_lock(&format!("{repository_id}/postgres-wal"), "");
    let _pass = lock.lock().await;
    let none = BTreeSet::new();
    let mut plan = wal_plan(state, repository_id, host_id, sysid, &none).await?;
    if !plan.forget.is_empty() || matches!(plan.hold, WalHold::Unknown { .. }) {
        // A base the bucket holds and the catalog does not would lose its WAL.
        if let Err(error) = sync_repository(state, repository_id).await {
            tracing::warn!(repository = repository_id, error = %format!("{error:#}"), "the catalog could not be synchronised before WAL retention");
        }
        plan = wal_plan(state, repository_id, host_id, sysid, &none).await?;
    }
    let mut pass = WalPass {
        kept: plan.keep,
        ..WalPass::default()
    };
    let mut stop = None;
    let mut holder = "";
    match &plan.hold {
        WalHold::From { base, start_lsn } if !plan.forget.is_empty() => {
            holder = base;
            match open_repository(state, repository_id).await {
                Ok(source) => {
                    let source = Arc::new(source);
                    let due = &plan.forget[..plan.forget.len().min(limit)];
                    pass::plan(due, false);
                    for ids in due.chunks(WAL_CHUNK) {
                        let chunk = forget_chunk(
                            state,
                            &source,
                            repository_id,
                            host_id,
                            sysid,
                            *start_lsn,
                            ids,
                        )
                        .await;
                        // an error still leaves the line about the chunks before it
                        match chunk {
                            Ok(chunk) => {
                                pass.forgot.extend(chunk.forgot);
                                stop = chunk.stopped;
                            }
                            Err(error) => stop = Some(WalStop::warning(format!("{error:#}"))),
                        }
                        if stop.is_some() {
                            break;
                        }
                    }
                }
                Err(error) => stop = Some(WalStop::warning(format!("{error:#}"))),
            }
        }
        WalHold::Unknown { why, snapshot } if plan.keep > 0 => {
            stop = Some(WalStop::unknown(*why, snapshot.as_deref()));
        }
        _ => {}
    }
    pass.left = u64::try_from(plan.forget.len().saturating_sub(pass.forgot.len()))?;
    // nothing but the next base backup would start another pass
    let stream = (repository_id.to_owned(), host_id.to_owned(), sysid);
    match plan.hold {
        WalHold::Unknown { why, .. } if why.passes() => {
            state.catalog.wal_left().insert(stream, (now_ms(), limit));
        }
        // not known to be done: a stream that is remembered stays
        WalHold::Unknown { .. } => {}
        _ if pass.left > 0 => {
            state.catalog.wal_left().insert(stream, (now_ms(), limit));
        }
        _ => {
            state.catalog.wal_left().remove(&stream);
        }
    }
    report(state, job_id, &pass, holder, stop.as_ref()).await;
    pass.stopped = stop.map(|stop| stop.reason);
    Ok(pass)
}

/// Goes on, ten minutes after their last try, with the streams a pass is not done with. It runs
/// [`forget_wal`] and so decides as any pass does. Only this process remembers them: after a
/// restart the next base backup takes the rest. One at a time: a pass can outlast the interval,
/// and another one would only queue behind it.
#[doc(hidden)]
pub async fn continue_wal(state: &AppState, now_ms: i64) {
    let Ok(_one) = state.catalog.continuing.try_lock() else {
        return;
    };
    let due: Vec<(StreamKey, usize)> = state
        .catalog
        .wal_left()
        .iter_mut()
        .filter(|(_, (at, _))| now_ms.saturating_sub(*at) >= CONTINUE_AFTER_MS)
        .map(|(stream, (at, limit))| {
            *at = now_ms;
            (stream.clone(), *limit)
        })
        .collect();
    for ((repository_id, host_id, sysid), limit) in due {
        match forget_wal_up_to(state, &repository_id, &host_id, sysid, None, limit).await {
            Ok(pass) => {
                tracing::info!(
                    host_id,
                    sysid,
                    forgot = pass.forgot.len(),
                    left = pass.left,
                    "WAL retention went on"
                );
                if !pass.forgot.is_empty()
                    && let Err(error) = refresh_window(state, &repository_id, &host_id, sysid).await
                {
                    tracing::warn!(%error, host_id, sysid, "the recovery window could not be refreshed after retention");
                }
            }
            Err(error) => {
                tracing::warn!(error = %format!("{error:#}"), host_id, sysid, "WAL retention failed");
            }
        }
    }
}

/// Deletes one WAL batch a person asked for, if what holds the WAL of its cluster, `stream`
/// (host and system identifier), allows it in the order of [`WalHold`].
pub(super) async fn forget_batch(
    state: &AppState,
    repository_id: &str,
    stream: Option<(&str, u64)>,
    snapshot_id: &str,
) -> anyhow::Result<ForgetOutcome> {
    let refused = |code, reason| Ok(ForgetOutcome::Refused { code, reason });
    let unsure = |why: &str| {
        refused(
            WAL_STATE_UNKNOWN,
            format!(
                "The server is not sure what needs this WAL batch: {why}; nothing was deleted."
            ),
        )
    };
    let Some((host_id, sysid)) = stream else {
        return unsure("its cluster is unknown");
    };
    // A base the bucket holds and the catalog does not would lose its WAL; a sync that fails
    // leaves the gap that says so.
    if let Err(error) = sync_repository(state, repository_id).await {
        tracing::warn!(repository = repository_id, error = %format!("{error:#}"), "the catalog could not be synchronised before a WAL batch is deleted");
    }
    let none = BTreeSet::new();
    let (settled, seg_size) = settled_hold(state, repository_id, host_id, sysid, &none).await?;
    let locks = repo_locks(repository_id);
    let _bases = locks.bases.read().await;
    let Some(batch) = wal_batch(state, repository_id, snapshot_id).await? else {
        return unsure("it has not read the files of the batch");
    };
    if batch.has_history {
        return refused(
            WAL_HAS_HISTORY,
            "This WAL batch holds a timeline history file, which is never deleted.".to_string(),
        );
    }
    let hold = match wal_hold(state, repository_id, host_id, sysid, &none).await? {
        // the sizes were read before the lock; a doubt of then stands while a base holds
        WalHold::From { .. } if matches!(settled, WalHold::Unknown { .. }) => settled,
        hold => hold,
    };
    match hold {
        WalHold::Unknown { why, snapshot } => {
            return unsure(&WalStop::unknown(why, snapshot.as_deref()).reason);
        }
        WalHold::From { base, start_lsn } if !free_below(&batch, segno_of(start_lsn, seg_size)) => {
            return refused(
                WAL_HELD_BY_BASE,
                format!("Base backup {base} still needs this WAL batch; nothing was deleted."),
            );
        }
        WalHold::From { .. } | WalHold::NoBase => {}
    }
    let source = Arc::new(open_repository(state, repository_id).await?);
    forget_ids(state, &source, repository_id, &[snapshot_id.to_owned()])
        .await?
        .pop()
        .map(|(_, outcome)| outcome)
        .context("a forgotten snapshot has no outcome")
}

/// The host and system identifier of the cluster a base backup belongs to: read before it is
/// deleted, for [`after_base_deleted`].
pub(crate) async fn base_stream(
    state: &AppState,
    repository_id: &str,
    snapshot_id: &str,
) -> anyhow::Result<Option<(String, u64)>> {
    // an unsigned base has its cluster only in the row that holds its WAL
    let row = sqlx::query(
        "SELECT host_id, sysid FROM pg_base_backups WHERE repository_id = $1 AND snapshot_id = $2",
    )
    .bind(repository_id)
    .bind(snapshot_id)
    .fetch_optional(&state.db.pool)
    .await?;
    if let Some(row) = row {
        let sysid = row.try_get::<String, _>("sysid")?.parse()?;
        return Ok(Some((row.try_get("host_id")?, sysid)));
    }
    let Some(row) = sqlx::query(
        "SELECT host_id, source_ref FROM snapshots WHERE repository_id = $1 AND id = $2",
    )
    .bind(repository_id)
    .bind(snapshot_id)
    .fetch_optional(&state.db.pool)
    .await?
    else {
        return Ok(None);
    };
    let sysid = row
        .try_get::<String, _>("source_ref")?
        .strip_prefix("postgres-cluster/")
        .and_then(|sysid| sysid.parse().ok());
    Ok(row.try_get::<Option<String>, _>("host_id")?.zip(sysid))
}

/// The WAL pass after a person deleted a base backup: what only it held goes. A server that
/// stops in the middle leaves the rest to the next pass. `cause` is the record of the delete and
/// who asked for it: the WAL that goes has a record of its own, which names them.
pub async fn after_base_deleted(
    state: &AppState,
    repository_id: &str,
    host_id: &str,
    sysid: u64,
    cause: Option<(i64, String)>,
) {
    let scope = pass::Scope {
        host: Some(host_id.to_owned()),
        cause,
        ..pass::Scope::retention(repository_id)
    };
    let forget = forget_wal(state, repository_id, host_id, sysid, None);
    match pass::run(state, scope, Box::pin(forget)).await {
        Ok(pass) => {
            tracing::info!(
                host_id,
                sysid,
                forgot = pass.forgot.len(),
                "WAL retention after a base backup was deleted"
            );
        }
        Err(error) => {
            tracing::warn!(error = %format!("{error:#}"), host_id, sysid, "WAL retention failed")
        }
    }
    if let Err(error) = refresh_window(state, repository_id, host_id, sysid).await {
        tracing::warn!(%error, host_id, sysid, "the recovery window could not be refreshed after a base backup was deleted");
    }
}

/// The one line of a pass that forgot something or could not.
async fn report(
    state: &AppState,
    job_id: Option<&str>,
    pass: &WalPass,
    holder: &str,
    stop: Option<&WalStop>,
) {
    let (kind, mut message) = if !pass.forgot.is_empty() {
        let mut message = format!(
            "WAL batches forgotten: {}; kept: {}, from the base backup {holder} on",
            pass.forgot.len(),
            pass.kept
        );
        if pass.left > 0 {
            message.push_str(&format!("; {} more wait for the next pass", pass.left));
        }
        ("wal_forgotten", message)
    } else if stop.is_some() {
        let all = pass.kept + pass.left;
        (
            "wal_kept",
            format!("No WAL batch was forgotten, {all} stay"),
        )
    } else {
        return;
    };
    let level = stop.map_or("info", |stop| stop.level);
    if let Some(stop) = stop {
        message.push_str(&format!(". Stopped: {}", stop.reason));
    }
    match job_id {
        Some(job_id) => note(state, job_id, level, kind, &message).await,
        None if level == "warning" => tracing::warn!("{message}"),
        None => tracing::info!("{message}"),
    }
}

/// Holds the WAL of a cluster for a base backup whose label the server has not read: a row no
/// chain takes, as the snapshot has no facts.
pub async fn hold_with_unread_label(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    repository_id: &str,
    host_id: &str,
    snapshot_id: &str,
    sysid: u64,
    time_ms: i64,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO pg_base_backups (repository_id, snapshot_id, host_id, sysid, start_lsn, \
         start_tli, checkpoint_lsn, label_time_ms, time_ms, complete) \
         VALUES ($1, $2, $3, $4, 0, 0, 0, NULL, $5, 0) \
         ON CONFLICT (repository_id, snapshot_id) DO NOTHING",
    )
    .bind(repository_id)
    .bind(snapshot_id)
    .bind(host_id)
    .bind(sysid.to_string())
    .bind(time_ms)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Gives an unread holder to `host_id`, moving the version of the stream it leaves and of the one
/// it comes to.
async fn move_holder(
    state: &AppState,
    repository_id: &str,
    snapshot_id: &str,
    host_id: &str,
) -> anyhow::Result<()> {
    let ids = [snapshot_id.to_owned()];
    let mut tx = state.db.pool.begin().await?;
    touch_streams(&mut tx, repository_id, &ids).await?;
    sqlx::query(
        "UPDATE pg_base_backups SET host_id = $1 \
         WHERE repository_id = $2 AND snapshot_id = $3 AND start_lsn = 0",
    )
    .bind(host_id)
    .bind(repository_id)
    .bind(snapshot_id)
    .execute(&mut *tx)
    .await?;
    touch_streams(&mut tx, repository_id, &ids).await?;
    tx.commit().await?;
    Ok(())
}

/// Holds the WAL for every base backup the server has not signed, however it came into the
/// catalog: a row from before an upgrade, a host bound at enrollment, the base of a job that
/// ended without it or that another job was given, a tombstone. Only the claim of the manifest is
/// read, never its tree, and a claim can only hold: it moves nothing but the unread holder of a
/// tombstone, from a guessed host to the agent it names. Returns what could not be read, and the
/// manifests that read as corrupt.
pub(crate) async fn hold_unsigned_bases(
    state: &AppState,
    repository_id: &str,
    source: &Arc<OpenRepository>,
    listed: &HashSet<String>,
) -> anyhow::Result<(Option<(WalUnknown, Option<String>)>, Vec<String>)> {
    // without a stream there is no WAL to hold; a tombstone has no host of its own
    let rows = sqlx::query(
        "SELECT s.id, s.host_id, NULL AS held FROM snapshots s WHERE s.repository_id = $1 \
         AND s.verified_at IS NULL \
         AND s.host_id IN (SELECT p.host_id FROM pg_streams p WHERE p.repository_id = $1) \
         AND NOT EXISTS (SELECT 1 FROM pg_base_backups b \
         WHERE b.repository_id = s.repository_id AND b.snapshot_id = s.id \
         AND b.host_id = s.host_id) \
         UNION ALL SELECT t.id, NULL, b.host_id FROM snapshot_tombstones t \
         LEFT JOIN pg_base_backups b \
         ON b.repository_id = t.repository_id AND b.snapshot_id = t.id \
         WHERE t.repository_id = $1 AND (b.host_id IS NULL OR b.start_lsn = 0) \
         AND EXISTS (SELECT 1 FROM pg_streams p WHERE p.repository_id = $1) \
         ORDER BY 1",
    )
    .bind(repository_id)
    .fetch_all(&state.db.pool)
    .await?;
    let mut due = Vec::new();
    {
        let claims = state.catalog.claims();
        let read = claims.get(repository_id);
        for row in rows {
            let id: String = row.try_get("id")?;
            let host: Option<String> = row.try_get("host_id")?;
            let held: Option<String> = row.try_get("held")?;
            let settled = |read: &HashSet<String>| {
                read.contains(&id)
                    || held
                        .as_ref()
                        .is_some_and(|held| read.contains(&format!("{id}@{held}")))
            };
            if read.is_some_and(settled) || (host.is_none() && !listed.contains(&id)) {
                continue;
            }
            if let Some(raw) = parse_hex32(&id) {
                due.push((id, raw, host, held));
            }
        }
    }
    let read_before = state.catalog.corrupt_of(repository_id);
    let (again, mut due): (Vec<_>, Vec<_>) = due
        .into_iter()
        .partition(|(id, ..)| read_before.contains(id));
    let mut gap =
        (due.len() > CLAIMS_PER_SYNC).then_some((WalUnknown::ManifestUnread, None::<String>));
    due.truncate(CLAIMS_PER_SYNC);
    due.extend(again);
    let mut corrupt = Vec::new();

    let mut due = due.into_iter();
    let mut reads = JoinSet::new();
    loop {
        while reads.len() < READ_CONCURRENCY
            && let Some((id, raw, host, held)) = due.next()
        {
            let source = source.clone();
            reads.spawn(async move { (id, host, held, read_snapshot(&source, &raw).await) });
        }
        let Some(done) = reads.join_next().await else {
            break;
        };
        let (id, host, held, read) = done?;
        // The key is parsed apart from the meta: a manifest that names a cluster holds, whatever
        // else it says. A key this server does not know may name one, so it is a failed read.
        let read = read.and_then(|snapshot| {
            let key = snapshot.source.as_ref().map_or("", |source| &source.key);
            let key = SourceKey::parse(key)?;
            Ok((snapshot, key))
        });
        let (snapshot, key) = match read {
            Ok(read) => read,
            // The object may come back, as a hidden one does, so it is not remembered. One the
            // listing showed may be a base backup that only now is hidden: the listing is old.
            // shortcut: CLAIMS_PER_SYNC such rows would starve the rest and keep the WAL;
            // remember them until a listing names them again if that ever happens
            Err(FormatError::Store(BlobError::NotFound)) => {
                if listed.contains(&id) {
                    gap.get_or_insert((WalUnknown::CatalogSync, None));
                }
                continue;
            }
            // says nothing of what the object is: it is asked again, and the signatures know it
            Err(FormatError::Corrupt { .. }) => {
                state.catalog.remember_corrupt(repository_id, id.clone());
                corrupt.push(id);
                continue;
            }
            Err(error) => {
                tracing::warn!(snapshot = %id, %error, "reading the claim of a snapshot failed");
                if !is_excluded(state, repository_id, &id).await {
                    gap = Some((WalUnknown::ManifestUnread, Some(id)));
                }
                continue;
            }
        };
        let sysid = Some(&key)
            .filter(|key| key.kind() == SourceType::PostgresCluster)
            .and_then(stream_sysid);
        let Some(sysid) = sysid else {
            state.catalog.remember_claim(repository_id, id);
            continue;
        };
        let claim = std::str::from_utf8(&snapshot.agent_id)
            .ok()
            .filter(|claim| !claim.is_empty());
        if let Some(held) = held {
            // the claim never changes: a holder on the host it names stays there
            if claim.is_none_or(|claim| claim == held) {
                state
                    .catalog
                    .remember_claim(repository_id, format!("{id}@{held}"));
            // A host found by the hostname alone proves nothing. A claim that names an agent and
            // differs does: the server signs and links only a base whose claim is its host.
            } else if let Some(host) = bind_host(state, repository_id, &snapshot, claim).await?
                && claim == Some(host.as_str())
            {
                move_holder(state, repository_id, &id, &host).await?;
            }
            continue;
        }
        let host = match host {
            Some(host) => Some(host),
            None => bind_host(state, repository_id, &snapshot, claim).await?,
        };
        // no host yet: it is asked again, as an enrollment may bring it
        let Some(host) = host else { continue };
        let mut tx = state.db.pool.begin().await?;
        hold_with_unread_label(
            &mut tx,
            repository_id,
            &host,
            &id,
            sysid,
            snapshot_time_ms(&snapshot),
        )
        .await?;
        tx.commit().await?;
    }
    Ok((gap, corrupt))
}
