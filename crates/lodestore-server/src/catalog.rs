use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use anyhow::Context;
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use lodestore_format::attest::read_attestations_complete;
use lodestore_format::config::MAX_CONFIG_SIZE;
use lodestore_format::crypto::BlobId;
use lodestore_format::index::{hex32, parse_hex32};
use lodestore_format::keys::{MasterKey, ReadKeys};
use lodestore_format::pb;
use lodestore_format::provenance::{ProvenanceSet, Signer};
use lodestore_format::snapshot::{MAX_SNAPSHOT_SIZE, open_snapshot, snapshot_object_key};
use lodestore_format::source::{self, Meta, SourceKey, SourceType};
use lodestore_format::store::probe::is_probe_key;
use lodestore_format::store::{BlobDelete, BlobError, BlobStore, Store, read_bounded};
use lodestore_format::{Error as FormatError, Result as FormatResult};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::audit::pass;
use crate::auth::tokens::{CatalogWrite, ReposRead, Scoped, SnapshotsRead};
use crate::db::now_ms;
use crate::error::{ApiError, ErrorBody};
use crate::grpc::dispatch::messages::clip;
use crate::maintenance::gc::cycle::foreign_hidden_snapshots;
use crate::maintenance::gc::db::is_excluded;
use crate::repos::checks::open_store;
use crate::repos::db::{get_repository, list_repositories, server_access, set_open_error};
use crate::state::AppState;

pub mod actions;
pub mod anomaly;
pub mod db_api;
pub mod pg_chain;
pub mod retention;
pub mod vm;
pub mod vm_api;
pub mod wal_days;
pub mod wal_retention;

use self::actions::{SuspicionDto, suspicion_from_row};
use self::wal_days::WalDay;
use self::wal_retention::WalUnknown;
use lodestore_policy::jiff::tz::TimeZone;

const SYNC_INTERVAL: Duration = Duration::from_secs(300);
const SYNC_START_DELAY: Duration = Duration::from_secs(60);
const PAGE_SIZE: i64 = 50;
pub(crate) const SNAPSHOT_PREFIX: &str = "snapshots/";
const VANISH_GRACE_MS: i64 = 3_600_000;
const TOMBSTONE_RETRY_MS: i64 = 86_400_000;
const VANISH_GUARD_MIN: usize = 10;
const CONFIG_OBJECT: &str = "config";
const READ_CONCURRENCY: usize = 8;
pub(crate) const SNAPSHOT_COLUMNS: &str = "id, time_ms, hostname, paths_json, tags_json, \
     policy_name, stdin_name, job_id, parent_id, incomplete, errors_total, warnings_total, \
     stats_json, received_at, suspicious, suspicious_by, suspicious_reason, suspicious_at, \
     anomaly_json, unverified_reason, verified_by, source_type, source_ref, source_label, CAST(CASE WHEN policy_name IS NOT NULL AND NOT EXISTS \
     (SELECT 1 FROM policies p WHERE p.name = snapshots.policy_name) THEN 1 ELSE 0 END AS BIGINT) \
     AS policy_deleted, \
     CAST(CASE WHEN EXISTS (SELECT 1 FROM vm_snapshot_disks d WHERE d.snapshot_id = snapshots.id \
     AND d.unreliable = 1) OR EXISTS (SELECT 1 FROM vm_unreliable_marks m \
     WHERE m.snapshot_id = snapshots.id) THEN 1 ELSE 0 END AS BIGINT) AS vm_unreliable, \
     (SELECT v.role FROM vm_snapshots v WHERE v.snapshot_id = snapshots.id) AS vm_role, \
     (SELECT v.verification_result FROM vm_snapshots v WHERE v.snapshot_id = snapshots.id) \
     AS vm_result, \
     (SELECT CAST(COALESCE(SUM(d.checked), 0) AS BIGINT) FROM vm_snapshots v \
     JOIN vm_snapshot_disks d ON d.snapshot_id = v.verification_checked_by \
     WHERE v.snapshot_id = snapshots.id AND d.verification_snapshot = snapshots.id \
     AND d.verification <> 'inconclusive') AS vm_checked, \
     (SELECT CAST(COALESCE(SUM(d.total), 0) AS BIGINT) FROM vm_snapshots v \
     JOIN vm_snapshot_disks d ON d.snapshot_id = v.verification_checked_by \
     WHERE v.snapshot_id = snapshots.id AND d.verification_snapshot = snapshots.id \
     AND d.verification <> 'inconclusive') AS vm_total, \
     (SELECT CAST(COUNT(*) AS BIGINT) FROM vm_snapshot_disks d \
     WHERE d.snapshot_id = snapshots.id) AS vm_disks, \
     (SELECT CAST(COUNT(*) AS BIGINT) FROM vm_snapshot_disks d \
     WHERE d.snapshot_id = snapshots.id AND d.read_mode <> 'incremental') AS vm_full_disks, \
     (SELECT d.full_reason FROM vm_snapshot_disks d WHERE d.snapshot_id = snapshots.id \
     AND d.read_mode <> 'incremental' ORDER BY d.position LIMIT 1) AS vm_full_reason";

pub struct JobLink<'a> {
    pub job_id: &'a str,
    pub host_id: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncReport {
    pub added: u64,
    pub skipped: u64,
    pub total: u64,
}

#[derive(Debug, thiserror::Error)]
#[error("the repository does not match what this server recorded, so it is unavailable: {reason}")]
pub struct RepositoryUnavailable {
    pub reason: String,
}

pub struct OpenRepository {
    pub store: Store,
    pub keys: ReadKeys,
    pub config: pb::Config,
}

pub async fn open_repository(
    state: &AppState,
    repository_id: &str,
) -> anyhow::Result<OpenRepository> {
    open_with_access(
        state,
        repository_id,
        server_access(state, repository_id).await?,
    )
    .await
}

/// [`open_repository`] with access that the caller read, or is about to store.
pub async fn open_with_access(
    state: &AppState,
    repository_id: &str,
    access: crate::repos::db::ServerAccess,
) -> anyhow::Result<OpenRepository> {
    let master: [u8; 32] = access
        .master
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("master secret must be 32 bytes"))?;
    // A storage error, so that readers do not take a refused location or key for a missing snapshot.
    let store = open_store(&access.location, access.server_creds.as_ref())
        .map_err(|error| FormatError::Store(BlobError::backend(error.to_string())))?;
    let checked = match read_bounded(&store, CONFIG_OBJECT, None, MAX_CONFIG_SIZE, "config").await {
        Ok(config_bytes) => lodestore_format::config::check_recorded(
            &config_bytes,
            &access.config_hash,
            &access.format_repo_id,
        ),
        Err(error @ FormatError::Corrupt { .. }) => Err(error),
        Err(error) => return Err(error.into()),
    };
    let config = match checked {
        Ok(config) => {
            if access.open_error.is_some()
                && let Err(error) = set_open_error(state, repository_id, None).await
            {
                tracing::warn!(repository = repository_id, %error, "clearing the open error");
            }
            config
        }
        Err(error) => {
            let reason = error.to_string();
            if access.open_error.as_deref() != Some(reason.as_str())
                && let Err(error) = set_open_error(state, repository_id, Some(&reason)).await
            {
                tracing::warn!(repository = repository_id, %error, "recording the open error");
            }
            return Err(RepositoryUnavailable { reason }.into());
        }
    };
    Ok(OpenRepository {
        store,
        keys: ReadKeys::derive(MasterKey::from_bytes(master), access.format_repo_id),
        config,
    })
}

/// Opens every repository once so a mismatching one is marked unavailable
/// without anyone asking for it.
pub async fn probe_repositories(state: AppState) {
    let ids = match sqlx::query("SELECT id FROM repositories")
        .fetch_all(&state.db.pool)
        .await
    {
        Ok(rows) => rows
            .iter()
            .filter_map(|r| r.try_get::<String, _>("id").ok())
            .collect::<Vec<_>>(),
        Err(error) => {
            tracing::warn!(%error, "listing repositories to probe");
            return;
        }
    };
    for id in ids {
        if let Err(error) = open_repository(&state, &id).await {
            tracing::warn!(repository = %id, error = %format!("{error:#}"), "repository is not available");
        }
    }
}

async fn read_snapshot(source: &OpenRepository, id: &[u8; 32]) -> FormatResult<pb::Snapshot> {
    let bytes = read_bounded(
        &source.store,
        &snapshot_object_key(id),
        None,
        MAX_SNAPSHOT_SIZE,
        "snapshot",
    )
    .await?;
    open_snapshot(
        source.keys.hpke_private_key(),
        source.keys.repo_id(),
        id,
        &bytes,
    )
}

fn is_unreadable(error: &FormatError) -> bool {
    matches!(
        error,
        FormatError::Corrupt { .. } | FormatError::UnsupportedVersion { .. }
    )
}

fn clamp(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn tag_value<'a>(tags: &'a [String], key: &str) -> Option<&'a str> {
    tags.iter()
        .find_map(|t| t.strip_prefix(key)?.strip_prefix('='))
}

async fn bind_host(
    state: &AppState,
    repository_id: &str,
    snapshot: &pb::Snapshot,
    claim: Option<&str>,
) -> anyhow::Result<Option<String>> {
    if let Some(claim) = claim {
        let row = sqlx::query("SELECT id FROM agents WHERE id = $1 AND repository_id = $2")
            .bind(claim)
            .bind(repository_id)
            .fetch_optional(&state.db.pool)
            .await?;
        if let Some(row) = row {
            return Ok(Some(row.try_get("id")?));
        }
    }
    let rows = sqlx::query(
        "SELECT id FROM agents WHERE repository_id = $1 AND hostname = $2 AND status <> 'revoked' \
         LIMIT 2",
    )
    .bind(repository_id)
    .bind(text(&snapshot.hostname))
    .fetch_all(&state.db.pool)
    .await?;
    match rows.as_slice() {
        [only] => Ok(Some(only.try_get("id")?)),
        _ => Ok(None),
    }
}

struct JobBinding {
    policy_name: Option<String>,
    stdin_name: Option<String>,
    source: SourceKey,
    meta: Meta,
}

/// The source a job row names, as the catalog and the signed record carry it.
/// A key, JSON or meta that the format would not sign is [`LinkRefused::Source`].
pub(crate) fn job_source(
    job_id: &str,
    source_ref: &str,
    meta_json: Option<&str>,
) -> anyhow::Result<(SourceKey, Meta)> {
    let parsed = SourceKey::parse(source_ref)
        .map_err(anyhow::Error::from)
        .and_then(|key| {
            let meta = match meta_json {
                Some(json) => serde_json::from_str::<Meta>(json)?,
                None => Meta::new(),
            };
            source::encode(&key, &meta)?;
            Ok((key, meta))
        });
    parsed.map_err(|error| {
        tracing::warn!(job_id, error = %format!("{error:#}"), "the job names a malformed source");
        LinkRefused::Source.into()
    })
}

async fn job_binding(state: &AppState, job_id: &str) -> anyhow::Result<JobBinding> {
    let row = sqlx::query(
        "SELECT policy_name, stdin_name, source_ref, source_meta_json FROM jobs WHERE id = $1",
    )
    .bind(job_id)
    .fetch_optional(&state.db.pool)
    .await?;
    Ok(match row {
        Some(row) => {
            let (source, meta) = job_source(
                job_id,
                &row.try_get::<String, _>("source_ref")?,
                row.try_get::<Option<String>, _>("source_meta_json")?
                    .as_deref(),
            )?;
            JobBinding {
                policy_name: row.try_get("policy_name")?,
                stdin_name: row.try_get("stdin_name")?,
                source,
                meta,
            }
        }
        None => JobBinding {
            policy_name: None,
            stdin_name: None,
            source: SourceKey::files(),
            meta: Meta::new(),
        },
    })
}

impl JobBinding {
    fn source_columns(&self) -> (&'static str, &str, Option<String>) {
        (
            self.source.kind().as_str(),
            self.source.as_str(),
            source::label(&self.source, &self.meta),
        )
    }
}

fn check_policy_tags(tags: &[String], job: &JobBinding) -> Result<(), LinkRefused> {
    if let Some(stream) = &job.stdin_name
        && !tags
            .iter()
            .any(|t| t.strip_prefix("stdin=") == Some(stream.as_str()))
    {
        return Err(LinkRefused::Stream {
            job: stream.clone(),
        });
    }
    let mismatch = tags
        .iter()
        .filter_map(|t| t.strip_prefix("policy="))
        .find(|tagged| Some(*tagged) != job.policy_name.as_deref());
    match mismatch {
        Some(tagged) => Err(LinkRefused::Policy {
            tagged: tagged.to_string(),
            job: job.policy_name.clone(),
        }),
        None => Ok(()),
    }
}

fn snapshot_time_ms(snapshot: &pb::Snapshot) -> i64 {
    let time = snapshot.time.unwrap_or_default();
    time.seconds
        .saturating_mul(1000)
        .saturating_add(i64::from(time.nanos) / 1_000_000)
}

async fn insert_snapshot(
    state: &AppState,
    repository_id: &str,
    id: &[u8; 32],
    snapshot: &pb::Snapshot,
    link: Option<&JobLink<'_>>,
    binding: Option<&JobBinding>,
    received: Option<i64>,
) -> anyhow::Result<bool> {
    let discovered = now_ms();
    let claim = std::str::from_utf8(&snapshot.agent_id)
        .ok()
        .filter(|c| !c.is_empty());
    let host_id = match link {
        Some(link) => Some(link.host_id.to_string()),
        None => bind_host(state, repository_id, snapshot, claim).await?,
    };
    let paths: Vec<String> = snapshot.paths.iter().map(|p| text(p)).collect();
    let stats = SnapshotStatsDto::from(&snapshot.stats.unwrap_or_default());
    let parent = <[u8; 32]>::try_from(snapshot.parent.as_slice())
        .ok()
        .map(|p| hex32(&p));
    let (source_type, source_ref, source_label) = match binding {
        Some(binding) => binding.source_columns(),
        None => ("files", "", None),
    };
    let result = sqlx::query(
        "INSERT INTO snapshots (id, repository_id, host_id, hostname, time_ms, paths_json, \
         tags_json, policy_name, stdin_name, job_id, parent_id, incomplete, errors_total, \
         warnings_total, stats_json, agent_id_claim, discovered_at, received_at, received_exact, \
         source_type, source_ref, source_label, bytes_total, origin) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, \
         $18, $19, $20, $21, $22, $23, (SELECT CASE WHEN j.stdin_name IS NOT NULL OR j.source = 'cli' THEN 'stdin' ELSE j.origin END \
         FROM jobs j WHERE j.id = $10)) \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(hex32(id))
    .bind(repository_id)
    .bind(&host_id)
    .bind(text(&snapshot.hostname))
    .bind(snapshot_time_ms(snapshot))
    .bind(serde_json::to_string(&paths)?)
    .bind(serde_json::to_string(&snapshot.tags)?)
    .bind(match binding {
        Some(binding) => binding.policy_name.as_deref(),
        None => tag_value(&snapshot.tags, "policy"),
    })
    .bind(match binding {
        Some(binding) => binding.stdin_name.as_deref(),
        None => tag_value(&snapshot.tags, "stdin"),
    })
    .bind(link.map(|l| l.job_id))
    .bind(parent)
    .bind(i64::from(snapshot.incomplete))
    .bind(clamp(snapshot.errors_total))
    .bind(clamp(snapshot.warnings_total))
    .bind(serde_json::to_string(&stats)?)
    .bind(claim)
    .bind(discovered)
    .bind(received.unwrap_or(discovered))
    .bind(i64::from(received.is_some() || link.is_some()))
    .bind(source_type)
    .bind(source_ref)
    .bind(source_label)
    .bind(clamp(stats.bytes_total))
    .execute(&state.db.pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Whether the manifest names the source of its job. The link and the check of a backup both ask
/// this, so a link refuses nothing the check would take.
pub(crate) fn check_source(
    job_id: &str,
    snapshot: &pb::Snapshot,
    job: &SourceKey,
) -> Result<(), LinkRefused> {
    match source::decode(snapshot.source.as_ref()) {
        Ok((claimed, _)) if claimed == *job => return Ok(()),
        Ok((claimed, _)) => tracing::warn!(
            job_id,
            expected = %job,
            %claimed,
            "the snapshot claims another source than its job"
        ),
        Err(error) => tracing::warn!(
            job_id,
            expected = %job,
            %error,
            "the snapshot claims an invalid source"
        ),
    }
    Err(LinkRefused::OtherSource)
}

/// Adds a snapshot to the catalog, or gives the row there is to the job of `link`. A refused link
/// leaves the row as it was.
pub async fn ingest_snapshot(
    state: &AppState,
    repository_id: &str,
    snapshot_id: &str,
    link: Option<JobLink<'_>>,
) -> anyhow::Result<bool> {
    let id = parse_hex32(snapshot_id).context("snapshot id must be 64 hex characters")?;
    let known = sqlx::query(
        "SELECT tags_json, agent_id_claim, job_id FROM snapshots \
         WHERE id = $1 AND repository_id = $2",
    )
    .bind(hex32(&id))
    .bind(repository_id)
    .fetch_optional(&state.db.pool)
    .await?;
    if let Some(known) = known {
        if let Some(link) = &link {
            let claim: Option<String> = known.try_get("agent_id_claim")?;
            if claim.is_some_and(|claim| !claim.is_empty() && claim != link.host_id) {
                return Err(LinkRefused::Foreign.into());
            }
            let tags: Vec<String> =
                serde_json::from_str(&known.try_get::<String, _>("tags_json")?)?;
            let binding = job_binding(state, link.job_id).await?;
            check_policy_tags(&tags, &binding)?;
            // the row does not keep what the manifest names; a linked one was asked then
            if known.try_get::<Option<String>, _>("job_id")?.is_none() {
                let source = open_repository(state, repository_id).await?;
                let snapshot = read_snapshot(&source, &id).await?;
                check_source(link.job_id, &snapshot, &binding.source)?;
            }
            link_snapshot(state, repository_id, &id, link, &binding).await?;
        }
        return Ok(false);
    }
    let source = open_repository(state, repository_id).await?;
    let snapshot = read_snapshot(&source, &id).await?;
    let binding = match &link {
        Some(link) => Some(job_binding(state, link.job_id).await?),
        None => None,
    };
    if let Some(link) = &link
        && std::str::from_utf8(&snapshot.agent_id)
            .is_ok_and(|claim| !claim.is_empty() && claim != link.host_id)
    {
        return Err(LinkRefused::Foreign.into());
    }
    if let (Some(link), Some(binding)) = (&link, &binding) {
        check_policy_tags(&snapshot.tags, binding)?;
        check_source(link.job_id, &snapshot, &binding.source)?;
    }
    let received = source
        .store
        .modified_ms(&snapshot_object_key(&id))
        .await
        .unwrap_or_else(|error| {
            tracing::warn!(%error, "reading the snapshot object time failed");
            None
        });
    let inserted = insert_snapshot(
        state,
        repository_id,
        &id,
        &snapshot,
        link.as_ref(),
        binding.as_ref(),
        received,
    )
    .await?;
    if !inserted && let (Some(link), Some(binding)) = (&link, &binding) {
        link_snapshot(state, repository_id, &id, link, binding).await?;
    }
    Ok(inserted)
}

#[derive(Debug, thiserror::Error)]
pub enum LinkRefused {
    #[error("the snapshot belongs to another host or job")]
    Foreign,
    #[error(
        "the snapshot is tagged for policy \"{tagged}\", but its job has {}",
        policy_of(job)
    )]
    Policy { tagged: String, job: Option<String> },
    #[error("the snapshot is not a stream named \"{job}\", as its job is")]
    Stream { job: String },
    #[error("the job names a malformed source")]
    Source,
    #[error("the snapshot names another source than its job")]
    OtherSource,
}

fn policy_of(job: &Option<String>) -> String {
    match job {
        Some(job) => format!("policy \"{job}\""),
        None => "no policy".to_string(),
    }
}

async fn link_snapshot(
    state: &AppState,
    repository_id: &str,
    id: &[u8; 32],
    link: &JobLink<'_>,
    binding: &JobBinding,
) -> anyhow::Result<()> {
    let (source_type, source_ref, source_label) = binding.source_columns();
    let done = sqlx::query(
        "UPDATE snapshots SET job_id = $1, host_id = $2, policy_name = $5, stdin_name = $6, \
         source_type = $7, source_ref = $8, source_label = $9, \
         verified_at = CASE WHEN job_id IS NULL THEN NULL ELSE verified_at END, \
         verified_by = CASE WHEN job_id IS NULL THEN NULL ELSE verified_by END, \
         origin = (SELECT CASE WHEN j.stdin_name IS NOT NULL OR j.source = 'cli' THEN 'stdin' ELSE j.origin END \
         FROM jobs j WHERE j.id = $1) \
         WHERE id = $3 AND repository_id = $4 \
         AND (job_id IS NULL OR job_id = $1) AND (host_id IS NULL OR host_id = $2)",
    )
    .bind(link.job_id)
    .bind(link.host_id)
    .bind(hex32(id))
    .bind(repository_id)
    .bind(binding.policy_name.as_deref())
    .bind(binding.stdin_name.as_deref())
    .bind(source_type)
    .bind(source_ref)
    .bind(source_label)
    .execute(&state.db.pool)
    .await?;
    if done.rows_affected() == 0 {
        return Err(LinkRefused::Foreign.into());
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CatalogPhase {
    Idle,
    Listing,
    Reading,
    Done,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SkippedSnapshot {
    pub key: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CatalogStatus {
    pub repository_id: String,
    pub repository_name: String,
    pub phase: CatalogPhase,
    pub read: u64,
    pub total: Option<u64>,
    pub added: u64,
    pub skipped: Vec<SkippedSnapshot>,
    pub error: Option<String>,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub last_sync_at: Option<i64>,
    pub snapshots: u64,
}

impl CatalogStatus {
    fn new(repository_id: &str, phase: CatalogPhase) -> Self {
        CatalogStatus {
            repository_id: repository_id.to_string(),
            repository_name: String::new(),
            phase,
            read: 0,
            total: None,
            added: 0,
            skipped: Vec::new(),
            error: None,
            started_at: None,
            finished_at: None,
            last_sync_at: None,
            snapshots: 0,
        }
    }

    fn running(&self) -> bool {
        matches!(self.phase, CatalogPhase::Listing | CatalogPhase::Reading)
    }
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum RebuildError {
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    Storage(String),
    #[error("{0}")]
    Other(String),
}

impl RebuildError {
    fn of(error: &anyhow::Error) -> Self {
        if error.downcast_ref::<RepositoryUnavailable>().is_some() {
            return RebuildError::Unavailable(error.to_string());
        }
        let storage = error.downcast_ref::<FormatError>().is_some()
            || error.downcast_ref::<BlobError>().is_some();
        if storage {
            RebuildError::Storage(error.to_string())
        } else {
            RebuildError::Other(error.to_string())
        }
    }
}

type Outcome = Result<SyncReport, RebuildError>;

struct Job {
    status: CatalogStatus,
    outcome: watch::Receiver<Option<Outcome>>,
    /// A routine sync: the API keeps showing `shown`, the last rebuild an
    /// operator saw, instead of this run.
    quiet: bool,
    shown: Option<CatalogStatus>,
    /// The first thing this run could not learn about the bucket.
    gap: Option<(WalUnknown, Option<String>)>,
}

type PairLocks = HashMap<(String, String), Arc<tokio::sync::Mutex<()>>>;
/// A PostgreSQL stream: repository, host and system identifier.
pub(crate) type StreamKey = (String, String, u64);
/// When a WAL pass last tried, and the batches it takes at most.
pub(crate) type WalLeft = HashMap<StreamKey, (i64, usize)>;

#[derive(Clone, Default)]
pub struct CatalogJobs {
    inner: Arc<Mutex<HashMap<String, Job>>>,
    pairs: Arc<Mutex<PairLocks>>,
    /// Manifests whose claim this process has read and that hold no WAL, by repository; they are
    /// named by their content, so they never claim anything else. `id@host` is a tombstone whose
    /// holder is where its claim leaves it.
    claims: Arc<Mutex<HashMap<String, HashSet<String>>>>,
    /// Manifests this process has read as corrupt, by repository. That tells of one read only, so
    /// they are read again, outside the limit of claims.
    corrupt: Arc<Mutex<HashMap<String, HashSet<String>>>>,
    /// The streams whose recovery window could not be computed, with when.
    failed_windows: Arc<Mutex<HashMap<StreamKey, i64>>>,
    /// The streams a WAL pass is not done with; see `wal_retention`.
    wal_left: Arc<Mutex<WalLeft>>,
    /// Held by the one continuation of WAL passes that runs; see `wal_retention`.
    continuing: Arc<tokio::sync::Mutex<()>>,
}

impl CatalogJobs {
    pub(crate) fn pair_lock(&self, policy: &str, host_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.pairs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry((policy.to_string(), host_id.to_string()))
            .or_default()
            .clone()
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Job>> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn update(&self, repository_id: &str, change: impl FnOnce(&mut CatalogStatus)) {
        if let Some(job) = self.lock().get_mut(repository_id) {
            change(&mut job.status);
        }
    }

    fn status(&self, repository_id: &str) -> Option<CatalogStatus> {
        self.lock().get(repository_id).map(|j| j.status.clone())
    }

    /// What the API reports: a routine sync stays out of sight.
    fn shown(&self, repository_id: &str) -> Option<CatalogStatus> {
        self.lock().get(repository_id).and_then(|j| {
            if j.quiet {
                j.shown.clone()
            } else {
                Some(j.status.clone())
            }
        })
    }

    /// Starts a run unless one is going on. A rebuild asked for while a quiet
    /// sync runs joins it and makes it visible.
    fn start(
        &self,
        state: &AppState,
        repository_id: &str,
        quiet: bool,
    ) -> (CatalogStatus, watch::Receiver<Option<Outcome>>) {
        let mut jobs = self.lock();
        let mut shown = None;
        if let Some(job) = jobs.get_mut(repository_id) {
            if job.status.running() {
                job.quiet &= quiet;
                return (job.status.clone(), job.outcome.clone());
            }
            shown = if job.quiet {
                job.shown.take()
            } else {
                Some(job.status.clone())
            };
        }
        let (tx, rx) = watch::channel(None);
        let mut status = CatalogStatus::new(repository_id, CatalogPhase::Listing);
        status.started_at = Some(now_ms());
        jobs.insert(
            repository_id.to_string(),
            Job {
                status: status.clone(),
                outcome: rx.clone(),
                quiet,
                shown,
                gap: None,
            },
        );
        drop(jobs);
        spawn_job(state.clone(), repository_id.to_string(), tx);
        (status, rx)
    }

    fn in_flight(&self, repository_id: &str) -> Option<watch::Receiver<Option<Outcome>>> {
        let jobs = self.lock();
        let job = jobs.get(repository_id)?;
        job.status.running().then(|| job.outcome.clone())
    }

    /// Why the catalog may lack something the bucket holds: no run of this process ended well,
    /// one is going on, or the last one missed something.
    pub(crate) fn gap(&self, repository_id: &str) -> Option<(WalUnknown, Option<String>)> {
        match self.lock().get(repository_id) {
            Some(job) if job.status.phase == CatalogPhase::Done => job.gap.clone(),
            _ => Some((WalUnknown::CatalogSync, None)),
        }
    }

    /// Records what the run going on could not learn; the first one stays.
    fn miss(&self, repository_id: &str, gap: (WalUnknown, Option<String>)) {
        if let Some(job) = self.lock().get_mut(repository_id) {
            job.gap.get_or_insert(gap);
        }
    }

    pub(crate) fn failed_windows(&self) -> MutexGuard<'_, HashMap<StreamKey, i64>> {
        self.failed_windows
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn wal_left(&self) -> MutexGuard<'_, WalLeft> {
        self.wal_left.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn claims(&self) -> MutexGuard<'_, HashMap<String, HashSet<String>>> {
        self.claims.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn remember_claim(&self, repository_id: &str, snapshot_id: String) {
        self.claims()
            .entry(repository_id.to_owned())
            .or_default()
            .insert(snapshot_id);
    }

    /// Forgets what was read of the manifests the bucket no longer lists, so that neither set
    /// grows with every snapshot there ever was.
    fn drop_unlisted(&self, repository_id: &str, listed: &HashSet<String>) {
        for cache in [&self.claims, &self.corrupt] {
            let mut cache = cache.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(read) = cache.get_mut(repository_id) {
                read.retain(|entry| {
                    let id = entry.split_once('@').map_or(entry.as_str(), |(id, _)| id);
                    listed.contains(id)
                });
            }
        }
    }

    pub(crate) fn corrupt_of(&self, repository_id: &str) -> HashSet<String> {
        let corrupt = self.corrupt.lock().unwrap_or_else(|p| p.into_inner());
        corrupt.get(repository_id).cloned().unwrap_or_default()
    }

    pub(crate) fn remember_corrupt(&self, repository_id: &str, snapshot_id: String) {
        self.corrupt
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(repository_id.to_owned())
            .or_default()
            .insert(snapshot_id);
    }

    /// Registers a run that stays in flight until the returned guard is released.
    #[doc(hidden)]
    pub async fn hold(&self, repository_id: &str) -> HeldRun {
        loop {
            if let Some(mut going) = self.in_flight(repository_id) {
                let _ = going.wait_for(Option::is_some).await;
                continue;
            }
            let mut jobs = self.lock();
            if jobs.get(repository_id).is_some_and(|j| j.status.running()) {
                continue;
            }
            let (tx, rx) = watch::channel(None);
            jobs.insert(
                repository_id.to_string(),
                Job {
                    status: CatalogStatus::new(repository_id, CatalogPhase::Listing),
                    outcome: rx,
                    quiet: true,
                    shown: None,
                    gap: None,
                },
            );
            return HeldRun {
                jobs: self.clone(),
                repository_id: repository_id.to_string(),
                done: tx,
            };
        }
    }

    fn finish(&self, repository_id: &str, outcome: &Outcome) {
        self.update(repository_id, |status| {
            status.finished_at = Some(now_ms());
            match outcome {
                Ok(_) => status.phase = CatalogPhase::Done,
                Err(e) => {
                    status.phase = CatalogPhase::Failed;
                    status.error = Some(e.to_string());
                }
            }
        });
    }
}

#[doc(hidden)]
pub struct HeldRun {
    jobs: CatalogJobs,
    repository_id: String,
    done: watch::Sender<Option<Outcome>>,
}

impl HeldRun {
    pub fn release(self, added: u64) {
        let outcome = Ok(SyncReport {
            added,
            skipped: 0,
            total: 0,
        });
        self.jobs.finish(&self.repository_id, &outcome);
        self.done.send_replace(Some(outcome));
    }
}

fn spawn_job(state: AppState, repository_id: String, done: watch::Sender<Option<Outcome>>) {
    tokio::spawn(async move {
        let worker = tokio::spawn({
            let state = state.clone();
            let repository_id = repository_id.clone();
            async move { rebuild(&state, &repository_id).await }
        });
        let outcome = match worker.await {
            Ok(Ok(report)) => Ok(report),
            Ok(Err(error)) => {
                if let Err(e) =
                    record_state(&state, &repository_id, Some(&error.to_string()), &[]).await
                {
                    tracing::warn!(error = %e, "recording the catalog rebuild error failed");
                }
                Err(RebuildError::of(&error))
            }
            Err(e) => Err(RebuildError::Other(format!(
                "the catalog rebuild stopped unexpectedly: {e}"
            ))),
        };
        state.catalog.finish(&repository_id, &outcome);
        done.send_replace(Some(outcome));
    });
}

pub fn start_rebuild(state: &AppState, repository_id: &str) -> CatalogStatus {
    state.catalog.start(state, repository_id, false).0
}

pub async fn resume_unsynced(state: &AppState) {
    let rows = sqlx::query(
        "SELECT r.id FROM repositories r LEFT JOIN catalog_state c ON c.repository_id = r.id \
         WHERE c.last_sync_at IS NULL",
    )
    .fetch_all(&state.db.pool)
    .await;
    match rows {
        Ok(rows) => {
            for row in rows {
                if let Ok(id) = row.try_get::<String, _>("id") {
                    start_rebuild(state, &id);
                }
            }
        }
        Err(error) => tracing::warn!(%error, "listing unsynced repositories failed"),
    }
}

/// A manifest that could not be read is a gap, unless an administrator has excluded it from
/// cleanup: else one object would stop WAL retention for good.
async fn miss_unread(state: &AppState, repository_id: &str, snapshot_id: String) {
    if !is_excluded(state, repository_id, &snapshot_id).await {
        state.catalog.miss(
            repository_id,
            (WalUnknown::ManifestUnread, Some(snapshot_id)),
        );
    }
}

async fn read_one(
    state: &AppState,
    repository_id: &str,
    source: &OpenRepository,
    key: String,
    id: [u8; 32],
    received: Option<i64>,
) -> anyhow::Result<Option<String>> {
    let mut corrupt = None;
    match read_snapshot(source, &id).await {
        Ok(snapshot) => {
            let inserted =
                insert_snapshot(state, repository_id, &id, &snapshot, None, None, received).await?;
            state.catalog.update(repository_id, |s| {
                s.read += 1;
                s.added += u64::from(inserted);
            });
        }
        Err(e) => {
            if !is_unreadable(&e) {
                tracing::warn!(%key, error = %e, "reading a snapshot failed");
            }
            // Only what is wrong with the content says it is no snapshot of a base backup; a
            // newer version or a failed read does not.
            if matches!(e, FormatError::Corrupt { .. }) {
                corrupt = Some(hex32(&id));
            } else {
                miss_unread(state, repository_id, hex32(&id)).await;
            }
            state.catalog.update(repository_id, |s| {
                s.read += 1;
                s.skipped.push(SkippedSnapshot {
                    key,
                    reason: e.to_string(),
                });
            });
        }
    }
    Ok(corrupt)
}

struct KnownRow {
    received_at: i64,
    exact: bool,
    suspicious: bool,
}

async fn known_rows(
    state: &AppState,
    repository_id: &str,
) -> anyhow::Result<HashMap<String, KnownRow>> {
    sqlx::query(
        "SELECT id, received_at, received_exact, suspicious FROM snapshots \
         WHERE repository_id = $1",
    )
    .bind(repository_id)
    .fetch_all(&state.db.pool)
    .await?
    .iter()
    .map(|r| {
        Ok((
            r.try_get("id")?,
            KnownRow {
                received_at: r.try_get("received_at")?,
                exact: r.try_get::<i64, _>("received_exact")? != 0,
                suspicious: r.try_get::<i64, _>("suspicious")? != 0,
            },
        ))
    })
    .collect()
}

async fn tombstone_ids(state: &AppState, repository_id: &str) -> anyhow::Result<HashSet<String>> {
    Ok(
        sqlx::query("SELECT id FROM snapshot_tombstones WHERE repository_id = $1")
            .bind(repository_id)
            .fetch_all(&state.db.pool)
            .await?
            .iter()
            .map(|r| r.try_get("id"))
            .collect::<Result<_, _>>()?,
    )
}

async fn store_exact_times(
    state: &AppState,
    repository_id: &str,
    times: &[(String, i64)],
) -> anyhow::Result<()> {
    for (id, ms) in times {
        sqlx::query(
            "UPDATE snapshots SET received_at = $1, received_exact = 1 \
             WHERE id = $2 AND repository_id = $3 AND received_exact = 0",
        )
        .bind(ms)
        .bind(id)
        .bind(repository_id)
        .execute(&state.db.pool)
        .await?;
    }
    Ok(())
}

/// Removes the tombstone of an object that is gone, and with it what held WAL for it.
async fn drop_tombstone(state: &AppState, repository_id: &str, id: &str) -> anyhow::Result<()> {
    let mut tx = state.db.pool.begin().await?;
    sqlx::query("DELETE FROM snapshot_tombstones WHERE id = $1 AND repository_id = $2")
        .bind(id)
        .bind(repository_id)
        .execute(&mut *tx)
        .await?;
    pg_chain::drop_facts(&mut tx, repository_id, id).await?;
    tx.commit().await?;
    Ok(())
}

/// Whether the listing may only have missed a manifest that is or may be a base backup, as that
/// of any tombstone may be where there is WAL: it keeps holding WAL until the store itself says
/// there is no object. A listing that missed one may miss any, so the run then knows of a gap.
async fn missed_by_listing(
    state: &AppState,
    repository_id: &str,
    source: &OpenRepository,
    id: &str,
) -> anyhow::Result<bool> {
    let base = sqlx::query(
        "SELECT 1 FROM pg_base_backups WHERE repository_id = $1 AND snapshot_id = $2 \
         UNION ALL SELECT 1 FROM snapshots WHERE repository_id = $1 AND id = $2 \
         AND (source_ref LIKE 'postgres-cluster/%' OR (job_id IS NULL AND verified_at IS NULL \
         AND EXISTS (SELECT 1 FROM pg_streams p WHERE p.repository_id = $1))) \
         UNION ALL SELECT 1 FROM snapshot_tombstones t WHERE t.repository_id = $1 AND t.id = $2 \
         AND EXISTS (SELECT 1 FROM pg_streams p WHERE p.repository_id = $1) LIMIT 1",
    )
    .bind(repository_id)
    .bind(id)
    .fetch_optional(&state.db.pool)
    .await?;
    let (Some(_), Some(raw)) = (base, parse_hex32(id)) else {
        return Ok(false);
    };
    let missed = match source.store.stat(&snapshot_object_key(&raw)).await {
        Ok(found) => found.is_some(),
        Err(error) => {
            tracing::warn!(snapshot = %id, %error, "asking for a snapshot the listing misses failed");
            true
        }
    };
    if missed {
        state
            .catalog
            .miss(repository_id, (WalUnknown::CatalogSync, None));
    }
    Ok(missed)
}

async fn drop_stale_tombstones(
    state: &AppState,
    repository_id: &str,
    source: &OpenRepository,
    tombstones: &HashSet<String>,
    listed: &HashSet<String>,
) -> anyhow::Result<()> {
    for id in tombstones.difference(listed) {
        if !missed_by_listing(state, repository_id, source, id).await? {
            drop_tombstone(state, repository_id, id).await?;
        }
    }
    Ok(())
}

async fn retry_tombstones(
    state: &AppState,
    repository_id: &str,
    source: &OpenRepository,
    listed: &HashSet<String>,
) -> anyhow::Result<()> {
    let cutoff = now_ms().saturating_sub(TOMBSTONE_RETRY_MS);
    let due = sqlx::query(
        "SELECT id FROM snapshot_tombstones WHERE repository_id = $1 AND forgotten_at < $2",
    )
    .bind(repository_id)
    .bind(cutoff)
    .fetch_all(&state.db.pool)
    .await?;
    let mut ids = Vec::with_capacity(due.len());
    for row in due {
        let hex: String = row.try_get("id")?;
        if let Some(id) = parse_hex32(&hex).filter(|_| listed.contains(&hex)) {
            ids.push((hex, id));
        }
    }
    let scope = pass::Scope::retention(repository_id);
    let retry = delete_tombstoned(state, repository_id, source, ids);
    pass::run(state, scope, Box::pin(retry)).await
}

async fn delete_tombstoned(
    state: &AppState,
    repository_id: &str,
    source: &OpenRepository,
    ids: Vec<(String, BlobId)>,
) -> anyhow::Result<()> {
    let due: Vec<String> = ids.iter().map(|(hex, _)| hex.clone()).collect();
    pass::plan(&due, false);
    for (hex, id) in ids {
        let one = std::slice::from_ref(&hex);
        if let Err(error) = pass::before_delete(state, repository_id, one).await {
            // the sync goes on; the next one tries again
            tracing::warn!(repository = repository_id, error = %format!("{error:#}"), "a denied snapshot delete is not retried");
            return Ok(());
        }
        pass::retried();
        match source.store.delete(&snapshot_object_key(&id)).await {
            Ok(()) | Err(BlobError::NotFound) => {
                drop_tombstone(state, repository_id, &hex).await?;
                pass::settled(1, 0);
            }
            Err(BlobError::Denied { message }) => {
                sqlx::query(
                    "UPDATE snapshot_tombstones SET forgotten_at = $1, reason = $2 \
                     WHERE id = $3 AND repository_id = $4",
                )
                .bind(now_ms())
                .bind(clip(&message))
                .bind(&hex)
                .bind(repository_id)
                .execute(&state.db.pool)
                .await?;
                pass::settled(0, 1);
            }
            Err(error) => {
                tracing::warn!(snapshot = %hex, %error, "retrying a denied snapshot delete failed");
            }
        }
    }
    Ok(())
}

async fn remove_vanished(
    state: &AppState,
    repository_id: &str,
    source: &OpenRepository,
    known: &HashMap<String, KnownRow>,
    listed: &HashSet<String>,
) -> anyhow::Result<Option<String>> {
    let cutoff = now_ms().saturating_sub(VANISH_GRACE_MS);
    let gone: Vec<&String> = known
        .iter()
        .filter(|(id, row)| !listed.contains(*id) && row.received_at < cutoff && !row.suspicious)
        .map(|(id, _)| id)
        .collect();
    if listed.is_empty() && !known.is_empty() {
        return Ok(Some(
            "The bucket listing is empty. Nothing was removed from the catalog.".into(),
        ));
    }
    if gone.len() * 2 > known.len() && known.len() > VANISH_GUARD_MIN {
        return Ok(Some(format!(
            "The bucket listing is missing {} of {} snapshots. Nothing was removed from the catalog.",
            gone.len(),
            known.len()
        )));
    }
    for id in gone {
        if missed_by_listing(state, repository_id, source, id).await? {
            continue;
        }
        let mut tx = state.db.pool.begin().await?;
        sqlx::query("DELETE FROM snapshots WHERE id = $1 AND repository_id = $2")
            .bind(id)
            .bind(repository_id)
            .execute(&mut *tx)
            .await?;
        pg_chain::drop_facts(&mut tx, repository_id, id).await?;
        vm::delete_vm_rows(&mut tx, id).await?;
        tx.commit().await?;
        crate::find::cache::remove(&crate::find::cache::dir(&state.config.data_dir), id);
    }
    Ok(None)
}

/// Gives a row without a job or a signature to the agent its manifest claims, once there is such
/// an agent: until then its host was guessed from the hostname, or left empty.
async fn rebind_to_claims(state: &AppState, repository_id: &str) -> anyhow::Result<()> {
    let rows = sqlx::query(
        "SELECT s.id, s.agent_id_claim FROM snapshots s WHERE s.repository_id = $1 \
         AND s.job_id IS NULL AND s.verified_at IS NULL \
         AND (s.host_id IS NULL OR s.host_id <> s.agent_id_claim) \
         AND EXISTS (SELECT 1 FROM agents a WHERE a.id = s.agent_id_claim \
         AND a.repository_id = s.repository_id)",
    )
    .bind(repository_id)
    .fetch_all(&state.db.pool)
    .await?;
    for row in rows {
        let id: String = row.try_get("id")?;
        let claim: String = row.try_get("agent_id_claim")?;
        let mut tx = state.db.pool.begin().await?;
        let moved = sqlx::query(
            "UPDATE snapshots SET host_id = $1 WHERE id = $2 AND repository_id = $3 \
             AND job_id IS NULL AND verified_at IS NULL",
        )
        .bind(&claim)
        .bind(&id)
        .bind(repository_id)
        .execute(&mut *tx)
        .await?;
        // The former host's holder goes too: a base has one, which would else stay there.
        // Such a row has no other facts.
        if moved.rows_affected() == 1 {
            pg_chain::drop_facts(&mut tx, repository_id, &id).await?;
        }
        tx.commit().await?;
    }
    Ok(())
}

async fn rebuild(state: &AppState, repository_id: &str) -> anyhow::Result<SyncReport> {
    let source = Arc::new(open_repository(state, repository_id).await?);
    let listed = source.store.list(SNAPSHOT_PREFIX).await?;
    let known = known_rows(state, repository_id).await?;
    let tombstones = tombstone_ids(state, repository_id).await?;
    let mut listed_ids = HashSet::new();
    let mut unreadable = Vec::new();
    let mut candidates = Vec::new();
    let mut exact_times = Vec::new();
    for entry in listed {
        if is_probe_key(&entry.key) {
            continue;
        }
        match entry
            .key
            .strip_prefix(SNAPSHOT_PREFIX)
            .and_then(parse_hex32)
        {
            None => unreadable.push(SkippedSnapshot {
                key: entry.key,
                reason: "not a snapshot name".into(),
            }),
            Some(id) => {
                let hex = hex32(&id);
                listed_ids.insert(hex.clone());
                match known.get(&hex) {
                    _ if tombstones.contains(&hex) => {}
                    Some(row) => {
                        if !row.exact
                            && let Some(ms) = entry.modified_ms
                        {
                            exact_times.push((hex, ms));
                        }
                    }
                    None => candidates.push((entry.key, id, entry.modified_ms)),
                }
            }
        }
    }
    state.catalog.drop_unlisted(repository_id, &listed_ids);
    store_exact_times(state, repository_id, &exact_times).await?;
    retention::drop_stale_forgets(state, repository_id, &listed_ids).await?;
    drop_stale_tombstones(state, repository_id, &source, &tombstones, &listed_ids).await?;
    retry_tombstones(state, repository_id, &source, &listed_ids).await?;
    let vanish_note = remove_vanished(state, repository_id, &source, &known, &listed_ids).await?;
    if vanish_note.is_some() {
        state
            .catalog
            .miss(repository_id, (WalUnknown::CatalogSync, None));
    }
    state.catalog.update(repository_id, |s| {
        s.phase = CatalogPhase::Reading;
        s.total = Some(candidates.len() as u64);
        s.skipped = unreadable;
    });

    let permits = Arc::new(Semaphore::new(READ_CONCURRENCY));
    let mut tasks = JoinSet::new();
    let mut corrupt = Vec::new();
    for (key, id, received) in candidates {
        let permit = permits.clone().acquire_owned().await?;
        while let Some(done) = tasks.try_join_next() {
            corrupt.extend(done??);
        }
        let (state, source, repository_id) =
            (state.clone(), source.clone(), repository_id.to_string());
        tasks.spawn(async move {
            let _permit = permit;
            read_one(&state, &repository_id, &source, key, id, received).await
        });
    }
    while let Some(done) = tasks.join_next().await {
        corrupt.extend(done??);
    }

    state.catalog.update(repository_id, |s| {
        s.skipped.sort_by(|a, b| a.key.cmp(&b.key));
    });
    let status = state
        .catalog
        .status(repository_id)
        .context("the rebuild state vanished")?;
    record_state(state, repository_id, None, &status.skipped).await?;
    if let Some(note) = &vanish_note {
        sqlx::query("UPDATE catalog_state SET last_error = $1 WHERE repository_id = $2")
            .bind(note)
            .bind(repository_id)
            .execute(&state.db.pool)
            .await?;
    }
    let total: i64 = sqlx::query("SELECT COUNT(*) AS n FROM snapshots WHERE repository_id = $1")
        .bind(repository_id)
        .fetch_one(&state.db.pool)
        .await?
        .try_get("n")?;
    // before the signatures: a server's one counts only on the host it names
    rebind_to_claims(state, repository_id).await?;
    if let Err(error) = crate::maintenance::attest::reconcile_provenance(
        state,
        repository_id,
        &source.store,
        &source.keys,
    )
    .await
    {
        tracing::warn!(repository = repository_id, error = %format!("{error:#}"), "reconciling snapshot provenance failed");
    }
    if let Err(error) = pg_chain::backfill(state, repository_id).await {
        tracing::warn!(repository = repository_id, error = %format!("{error:#}"), "reading the PostgreSQL chain facts failed");
    }
    // after the facts: they name the streams whose WAL a base backup may hold
    match hidden_by_others(state, repository_id, &source).await {
        Ok(None) => {}
        Ok(hidden) => state
            .catalog
            .miss(repository_id, (WalUnknown::HiddenSnapshots, hidden)),
        Err(error) => {
            tracing::warn!(repository = repository_id, error = %format!("{error:#}"), "checking for hidden snapshots failed");
            state
                .catalog
                .miss(repository_id, (WalUnknown::HiddenSnapshots, None));
        }
    }
    match wal_retention::hold_unsigned_bases(state, repository_id, &source, &listed_ids).await {
        Ok((gap, unread)) => {
            if let Some(gap) = gap {
                state.catalog.miss(repository_id, gap);
            }
            corrupt.extend(unread);
        }
        Err(error) => {
            tracing::warn!(repository = repository_id, error = %format!("{error:#}"), "holding the WAL for unsigned base backups failed");
            state
                .catalog
                .miss(repository_id, (WalUnknown::ManifestUnread, None));
        }
    }
    miss_signed_bases(state, repository_id, &source, &corrupt).await?;
    Ok(SyncReport {
        added: status.added,
        skipped: status.skipped.len() as u64,
        total: total.max(0) as u64,
    })
}

async fn has_stream(state: &AppState, repository_id: &str) -> sqlx::Result<bool> {
    Ok(
        sqlx::query("SELECT 1 FROM pg_streams WHERE repository_id = $1 LIMIT 1")
            .bind(repository_id)
            .fetch_optional(&state.db.pool)
            .await?
            .is_some(),
    )
}

/// A corrupt manifest tells nothing of itself, so the signatures are asked. One the server signed
/// as a base backup is a gap, and so are signatures that cannot be read; one it did not sign is
/// junk, which anyone who may write can put there.
async fn miss_signed_bases(
    state: &AppState,
    repository_id: &str,
    source: &OpenRepository,
    corrupt: &[String],
) -> anyhow::Result<()> {
    if corrupt.is_empty() || !has_stream(state, repository_id).await? {
        return Ok(());
    }
    let signed = match read_attestations_complete(&source.store, &source.keys).await {
        Ok(attested) => Some(ProvenanceSet::from_attested(&attested, &source.keys)),
        Err(error) => {
            tracing::warn!(repository = repository_id, %error, "reading the signatures of a corrupt manifest failed");
            None
        }
    };
    for hex in corrupt {
        let base = signed.as_ref().is_none_or(|signed| {
            parse_hex32(hex).is_some_and(|id| {
                signed.signer(&id) == Some(Signer::Server)
                    && signed.source_of(&id).kind() == SourceType::PostgresCluster
            })
        });
        if base {
            miss_unread(state, repository_id, hex.clone()).await;
        }
    }
    Ok(())
}

/// A snapshot that someone other than the server hid, which the listing of this run therefore did
/// not show. Asked only where there is WAL to forget.
async fn hidden_by_others(
    state: &AppState,
    repository_id: &str,
    source: &OpenRepository,
) -> anyhow::Result<Option<String>> {
    if !has_stream(state, repository_id).await? {
        return Ok(None);
    }
    let hidden = foreign_hidden_snapshots(state, repository_id, source).await?;
    Ok(hidden
        .into_iter()
        .next()
        .map(|key| match key.strip_prefix(SNAPSHOT_PREFIX) {
            Some(id) => id.to_owned(),
            None => key,
        }))
}

async fn record_state(
    state: &AppState,
    repository_id: &str,
    error: Option<&str>,
    skipped: &[SkippedSnapshot],
) -> anyhow::Result<()> {
    let at = error.is_none().then(now_ms);
    let skipped_json = error
        .is_none()
        .then(|| serde_json::to_string(skipped))
        .transpose()?;
    sqlx::query(
        "INSERT INTO catalog_state (repository_id, last_sync_at, last_error, skipped_json) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (repository_id) DO UPDATE SET \
         last_sync_at = COALESCE(excluded.last_sync_at, catalog_state.last_sync_at), \
         last_error = excluded.last_error, \
         skipped_json = COALESCE(excluded.skipped_json, catalog_state.skipped_json)",
    )
    .bind(repository_id)
    .bind(at)
    .bind(error)
    .bind(skipped_json)
    .execute(&state.db.pool)
    .await?;
    Ok(())
}

pub async fn sync_repository(state: &AppState, repository_id: &str) -> anyhow::Result<SyncReport> {
    // A run already going may have listed the bucket before this call, so wait it out and join a later one.
    let mut earlier_added = 0;
    if let Some(mut going) = state.catalog.in_flight(repository_id)
        && let Ok(outcome) = going.wait_for(Option::is_some).await
        && let Some(Ok(report)) = outcome.as_ref()
    {
        earlier_added = report.added;
    }
    let (_, mut done) = state.catalog.start(state, repository_id, true);
    let outcome = done
        .wait_for(Option::is_some)
        .await
        .context("the catalog rebuild was dropped")?
        .clone()
        .context("the catalog rebuild has no outcome")?;
    let report = outcome?;
    Ok(SyncReport {
        added: report.added + earlier_added,
        ..report
    })
}

pub async fn sync_loop(state: AppState, stop: CancellationToken) -> anyhow::Result<()> {
    // The first pass waits: a server that just started may be having a repository connected.
    let first = tokio::time::Instant::now() + SYNC_START_DELAY;
    let mut tick = tokio::time::interval_at(first, SYNC_INTERVAL);
    loop {
        tokio::select! {
            _ = stop.cancelled() => return Ok(()),
            _ = tick.tick() => {}
        }
        let repositories = match list_repositories(&state).await {
            Ok(all) => all,
            Err(error) => {
                tracing::warn!(%error, "listing repositories for the catalog sync failed");
                continue;
            }
        };
        for repo in repositories {
            if let Err(error) = sync_repository(&state, &repo.id).await {
                tracing::warn!(repository = %repo.name, %error, "catalog sync failed");
            }
        }
    }
}
#[derive(Serialize, ToSchema)]
pub struct CatalogSyncResult {
    pub added: u64,
    pub skipped: u64,
    pub total: u64,
}

#[derive(Serialize, Deserialize, ToSchema)]
pub struct SnapshotStatsDto {
    pub files_new: u64,
    pub files_changed: u64,
    pub files_unchanged: u64,
    pub dirs: u64,
    pub bytes_total: u64,
    pub bytes_read: u64,
    pub bytes_added: u64,
}

impl From<&pb::SnapshotStats> for SnapshotStatsDto {
    fn from(s: &pb::SnapshotStats) -> Self {
        SnapshotStatsDto {
            files_new: s.files_new,
            files_changed: s.files_changed,
            files_unchanged: s.files_unchanged,
            dirs: s.dirs,
            bytes_total: s.bytes_total,
            bytes_read: s.bytes_read,
            bytes_added: s.bytes_added,
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct SnapshotItem {
    pub id: String,
    pub time: i64,
    pub hostname: String,
    pub paths: Vec<String>,
    pub tags: Vec<String>,
    pub policy_name: Option<String>,
    pub stdin_name: Option<String>,
    pub job_id: Option<String>,
    pub parent_id: Option<String>,
    pub incomplete: bool,
    pub errors_total: u64,
    pub warnings_total: u64,
    pub stats: SnapshotStatsDto,
    pub received_at: i64,
    pub suspicious: Option<SuspicionDto>,
    /// Why the server marked this snapshot unverified: its data failed the server's check after the backup, or the check could not complete within an hour. Null when the snapshot is not marked.
    pub unverified_reason: Option<String>,
    /// Who signed this snapshot's provenance: `server` (the server checked a backup job of the host named by its certificate) or `owner` (a `lode backup` run with the repository password). Null when nothing signed it; such a snapshot is never the latest, is not counted by retention and cannot be restored in place.
    pub verified_by: Option<String>,
    /// What the snapshot backs up: `files`, `proxmox-vm`, `proxmox-ct`, `postgres`, `postgres-cluster`, `postgres-wal`, `mysql` or `image`.
    pub source_type: String,
    /// The instance key of the source, like `postgres-wal/<sysid>`; null for `files`.
    pub source_ref: Option<String>,
    /// Human label of the source instance, taken from the signed source; null for `files`.
    pub source_label: Option<String>,
    pub policy_deleted: bool,
    /// A verification read found that a disk of this virtual machine snapshot may miss writes; `GET /api/v1/restore/snapshots/{id}/vm` names the safe snapshots.
    pub unreliable: bool,
    /// How the catalog recorded a `proxmox-vm` snapshot was read; null for other snapshots and for virtual machine snapshots the catalog has no rows for.
    pub vm: Option<SnapshotVmBrief>,
}

/// The reading of a virtual machine snapshot in one line, for the timeline.
#[derive(Serialize, ToSchema)]
pub struct SnapshotVmBrief {
    /// `backup` or `verification`.
    pub role: String,
    /// For a verification read: `matched`, `mismatch`, `partial` or `inconclusive`; null until an ordinary snapshot after it carries the result.
    pub verification_result: Option<String>,
    /// Chunks the verification compared; with `total`, the coverage of the result.
    pub checked: u64,
    /// Chunks of the compared disks.
    pub total: u64,
    /// Every disk was read for its changes only.
    pub all_incremental: bool,
    /// Why the first disk read in full was read in full, as in `/config/disks`.
    pub full_reason: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct SourceCount {
    pub source_type: String,
    pub count: u64,
}

#[derive(Serialize, ToSchema)]
pub struct SnapshotPage {
    pub items: Vec<SnapshotItem>,
    pub total: u64,
    pub page: u64,
    pub page_size: u64,
    /// Snapshot counts of the host by source type, in the order files, proxmox-vm, proxmox-ct, postgres, postgres-cluster, postgres-wal, mysql, image; only types the host has. Not narrowed by `source_type`.
    pub source_counts: Vec<SourceCount>,
    /// With `fold_wal`, the WAL batches whose day ends on this page, one row per cluster and calendar day in `tz`; empty otherwise.
    pub wal_days: Vec<WalDay>,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct PageQuery {
    /// One-based page number.
    pub page: Option<u64>,
    /// Only snapshots of this source type: files, proxmox-vm, proxmox-ct, postgres, postgres-cluster, postgres-wal, mysql or image.
    pub source_type: Option<String>,
    /// Fold the `postgres-wal` batches out of `items` and `total` into `wal_days`, one row per cluster and calendar day. Needs `tz`; ignored with `source_type`.
    pub fold_wal: Option<bool>,
    /// IANA time zone, like `Europe/Kyiv`, in which `fold_wal` cuts days.
    pub tz: Option<String>,
    /// Only snapshots of this source instance, like `postgres-wal/<sysid>`.
    pub source_ref: Option<String>,
    /// With `source_ref`, only snapshots taken at or after this time, in milliseconds.
    pub from: Option<i64>,
    /// With `source_ref`, only snapshots taken before this time, in milliseconds.
    pub to: Option<i64>,
}

pub(crate) fn parse_source_type(text: &str) -> Result<SourceType, ApiError> {
    SourceType::parse(text).map_err(|_| {
        ApiError::Validation(format!(
            "Unknown source type \"{text}\". Use files, proxmox-vm, proxmox-ct, postgres, postgres-cluster, postgres-wal, mysql or image."
        ))
    })
}

fn sync_error(error: anyhow::Error) -> ApiError {
    match error.downcast_ref::<RebuildError>() {
        Some(RebuildError::Unavailable(message)) => ApiError::Unavailable(message.clone()),
        Some(RebuildError::Storage(_)) => {
            ApiError::Backend(format!("the repository storage failed: {error}"))
        }
        _ => ApiError::Internal(error),
    }
}

#[utoipa::path(
    post,
    tag = "Snapshots",
    summary = "Read new snapshots from storage",
    security(("session" = ["catalog:write"], "csrf" = [])),
    path = "/api/v1/repositories/{id}/catalog/sync",
    params(("id" = String, Path, description = "Repository id")),
    responses(
        (status = 200, description = "Snapshots found in the bucket", body = CatalogSyncResult),
        (status = 404, description = "Unknown repository", body = ErrorBody),
        (status = 502, description = "The repository storage is unavailable", body = ErrorBody),
        (status = 503, description = "The repository does not match what this server recorded (repository_unavailable)", body = ErrorBody),
    )
)]
async fn sync_catalog(
    State(state): State<AppState>,
    _auth: Scoped<CatalogWrite>,
    Path(id): Path<String>,
) -> Result<Json<CatalogSyncResult>, ApiError> {
    get_repository(&state, &id)
        .await?
        .ok_or_else(|| ApiError::NotFound("repository not found".into()))?;
    let report = sync_repository(&state, &id).await.map_err(sync_error)?;
    Ok(Json(CatalogSyncResult {
        added: report.added,
        skipped: report.skipped,
        total: report.total,
    }))
}

fn vm_brief(row: &sqlx::any::AnyRow) -> Result<Option<SnapshotVmBrief>, ApiError> {
    let Some(role) = row.try_get::<Option<String>, _>("vm_role")? else {
        return Ok(None);
    };
    let count = |column: &str| row.try_get::<i64, _>(column).map(|n| n.max(0) as u64);
    Ok(Some(SnapshotVmBrief {
        role,
        verification_result: row.try_get("vm_result")?,
        checked: count("vm_checked")?,
        total: count("vm_total")?,
        all_incremental: count("vm_disks")? > 0 && count("vm_full_disks")? == 0,
        full_reason: row.try_get("vm_full_reason")?,
    }))
}

pub(crate) fn item_from_row(row: &sqlx::any::AnyRow) -> Result<SnapshotItem, ApiError> {
    let parse = |e: serde_json::Error| ApiError::Internal(e.into());
    Ok(SnapshotItem {
        id: row.try_get("id")?,
        time: row.try_get("time_ms")?,
        hostname: row.try_get("hostname")?,
        paths: serde_json::from_str(&row.try_get::<String, _>("paths_json")?).map_err(parse)?,
        tags: serde_json::from_str(&row.try_get::<String, _>("tags_json")?).map_err(parse)?,
        policy_name: row.try_get("policy_name")?,
        stdin_name: row.try_get("stdin_name")?,
        job_id: row.try_get("job_id")?,
        parent_id: row.try_get("parent_id")?,
        incomplete: row.try_get::<i64, _>("incomplete")? != 0,
        errors_total: row.try_get::<i64, _>("errors_total")?.max(0) as u64,
        warnings_total: row.try_get::<i64, _>("warnings_total")?.max(0) as u64,
        stats: serde_json::from_str(&row.try_get::<String, _>("stats_json")?).map_err(parse)?,
        received_at: row.try_get("received_at")?,
        suspicious: suspicion_from_row(row)?,
        unverified_reason: row.try_get("unverified_reason")?,
        verified_by: row.try_get("verified_by")?,
        source_type: row.try_get("source_type")?,
        source_ref: Some(row.try_get::<String, _>("source_ref")?).filter(|r| !r.is_empty()),
        source_label: row.try_get("source_label")?,
        policy_deleted: row.try_get::<i64, _>("policy_deleted")? != 0,
        unreliable: row.try_get::<i64, _>("vm_unreliable")? != 0,
        vm: vm_brief(row)?,
    })
}

enum FilterArg<'a> {
    Text(&'a str),
    Int(i64),
}

fn add_filter<'a>(
    filter: &mut String,
    args: &mut Vec<FilterArg<'a>>,
    sql: &str,
    arg: FilterArg<'a>,
) {
    args.push(arg);
    filter.push_str(&sql.replace('?', &format!("${}", args.len() + 1)));
}

fn bind_filter<'q>(
    mut query: sqlx::query::Query<'q, sqlx::Any, sqlx::any::AnyArguments>,
    args: &[FilterArg<'q>],
) -> sqlx::query::Query<'q, sqlx::Any, sqlx::any::AnyArguments> {
    for arg in args {
        query = match arg {
            FilterArg::Text(text) => query.bind(*text),
            FilterArg::Int(n) => query.bind(*n),
        };
    }
    query
}

#[utoipa::path(
    get,
    tag = "Snapshots",
    summary = "List snapshots of a host",
    security(("session" = []), ("bearer" = ["snapshots:read"])),
    path = "/api/v1/hosts/{id}/snapshots",
    params(("id" = String, Path, description = "Host id"), PageQuery),
    responses(
        (status = 200, description = "Snapshots of the host, newest first", body = SnapshotPage),
        (status = 404, description = "Unknown host", body = ErrorBody),
        (status = 422, description = "Unknown source type or time zone, fold_wal without tz, from after to, or from/to without source_ref", body = ErrorBody),
    )
)]
async fn list_host_snapshots(
    State(state): State<AppState>,
    _auth: Scoped<SnapshotsRead>,
    Path(id): Path<String>,
    Query(query): Query<PageQuery>,
) -> Result<Json<SnapshotPage>, ApiError> {
    sqlx::query("SELECT 1 FROM agents WHERE id = $1")
        .bind(&id)
        .fetch_optional(&state.db.pool)
        .await?
        .ok_or_else(|| ApiError::NotFound("host not found".into()))?;
    let page = query.page.unwrap_or(1).max(1);
    let source_type = query
        .source_type
        .as_deref()
        .map(parse_source_type)
        .transpose()?
        .map(SourceType::as_str);
    if (query.from.is_some() || query.to.is_some()) && query.source_ref.is_none() {
        return Err(ApiError::Validation("from and to need source_ref.".into()));
    }
    if query.from.zip(query.to).is_some_and(|(from, to)| from > to) {
        return Err(ApiError::Validation("from must not be after to.".into()));
    }
    let fold_tz = if query.fold_wal == Some(true) && source_type.is_none() {
        let name = query
            .tz
            .as_deref()
            .ok_or_else(|| ApiError::Validation("fold_wal needs tz.".into()))?;
        Some(
            TimeZone::get(name)
                .map_err(|_| ApiError::Validation(format!("Unknown time zone \"{name}\".")))?,
        )
    } else {
        None
    };
    let mut filter = String::new();
    if fold_tz.is_some() {
        filter.push_str(" AND source_type <> 'postgres-wal'");
    }
    let mut args = Vec::new();
    if let Some(kind) = source_type {
        add_filter(
            &mut filter,
            &mut args,
            " AND source_type = ?",
            FilterArg::Text(kind),
        );
    }
    if let Some(source_ref) = &query.source_ref {
        add_filter(
            &mut filter,
            &mut args,
            " AND source_ref = ?",
            FilterArg::Text(source_ref),
        );
    }
    if let Some(from) = query.from {
        add_filter(
            &mut filter,
            &mut args,
            " AND time_ms >= ?",
            FilterArg::Int(from),
        );
    }
    if let Some(to) = query.to {
        add_filter(
            &mut filter,
            &mut args,
            " AND time_ms < ?",
            FilterArg::Int(to),
        );
    }
    let count = bind_filter(
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(*) AS n FROM snapshots WHERE host_id = $1{filter}"
        )))
        .bind(&id),
        &args,
    );
    let (limit, offset) = (args.len() + 2, args.len() + 3);
    let select = bind_filter(
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {SNAPSHOT_COLUMNS} FROM snapshots WHERE host_id = $1{filter} \
             ORDER BY received_at DESC, id DESC LIMIT ${limit} OFFSET ${offset}"
        )))
        .bind(&id),
        &args,
    );
    let total: i64 = count.fetch_one(&state.db.pool).await?.try_get("n")?;
    let rows = select
        .bind(PAGE_SIZE)
        .bind(clamp(page - 1).saturating_mul(PAGE_SIZE))
        .fetch_all(&state.db.pool)
        .await?;
    let wal_days = match &fold_tz {
        Some(tz) => {
            let total = total.max(0) as u64;
            let size = PAGE_SIZE as u64;
            let past_last = page >= 2 && (page - 1).saturating_mul(size) >= total;
            // A day lands on the page whose half-open received_at window holds its last batch.
            let boundary = |position: u64| {
                let at = args.len() + 2;
                let query = sqlx::query(sqlx::AssertSqlSafe(format!(
                    "SELECT received_at FROM snapshots WHERE host_id = $1{filter} \
                     ORDER BY received_at DESC, id DESC LIMIT 1 OFFSET ${at}"
                )))
                .bind(&id);
                bind_filter(query, &args)
                    .bind(clamp(position))
                    .fetch_optional(&state.db.pool)
            };
            let upper = if page >= 2 && !past_last {
                boundary((page - 1) * size - 1).await?
            } else {
                None
            };
            let lower = if past_last || page.saturating_mul(size) >= total {
                None
            } else {
                boundary(page * size - 1).await?
            };
            let bound = |row: Option<sqlx::any::AnyRow>| {
                row.map(|r| r.try_get::<i64, _>("received_at")).transpose()
            };
            let (lower, upper) = (bound(lower)?, bound(upper)?);
            if past_last || (page >= 2 && upper.is_none()) {
                Vec::new()
            } else {
                wal_days::wal_days(&state.db.pool, &id, tz, lower, upper).await?
            }
        }
        None => Vec::new(),
    };
    let mut source_counts = sqlx::query(
        "SELECT source_type, COUNT(*) AS n FROM snapshots WHERE host_id = $1 GROUP BY source_type",
    )
    .bind(&id)
    .fetch_all(&state.db.pool)
    .await?
    .iter()
    .map(|row| {
        Ok(SourceCount {
            source_type: row.try_get("source_type")?,
            count: row.try_get::<i64, _>("n")?.max(0) as u64,
        })
    })
    .collect::<Result<Vec<_>, ApiError>>()?;
    source_counts.sort_by_key(|c| {
        SourceType::ALL
            .iter()
            .position(|t| t.as_str() == c.source_type)
            .unwrap_or(SourceType::ALL.len())
    });
    Ok(Json(SnapshotPage {
        items: rows
            .iter()
            .map(item_from_row)
            .collect::<Result<Vec<_>, _>>()?,
        total: total.max(0) as u64,
        page,
        page_size: PAGE_SIZE as u64,
        source_counts,
        wal_days,
    }))
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StoredSkip {
    Legacy(String),
    Full(SkippedSnapshot),
}

fn stored_skipped(json: Option<&str>) -> Vec<SkippedSnapshot> {
    let parsed: Vec<StoredSkip> = json
        .and_then(|j| serde_json::from_str(j).ok())
        .unwrap_or_default();
    parsed
        .into_iter()
        .map(|s| match s {
            StoredSkip::Legacy(key) => SkippedSnapshot {
                key,
                reason: String::new(),
            },
            StoredSkip::Full(full) => full,
        })
        .collect()
}

async fn statuses(state: &AppState) -> anyhow::Result<Vec<CatalogStatus>> {
    let repositories = list_repositories(state).await?;
    // Phases first: a run writes catalog_state before it reports done, so the
    // reads below can only be newer than the phase, never older.
    let mut shown: HashMap<String, Option<CatalogStatus>> = repositories
        .iter()
        .map(|repo| (repo.id.clone(), state.catalog.shown(&repo.id)))
        .collect();
    let mut stored = HashMap::new();
    for row in sqlx::query(
        "SELECT repository_id, last_sync_at, last_error, skipped_json FROM catalog_state",
    )
    .fetch_all(&state.db.pool)
    .await?
    {
        let id: String = row.try_get("repository_id")?;
        stored.insert(
            id,
            (
                row.try_get::<Option<i64>, _>("last_sync_at")?,
                row.try_get::<Option<String>, _>("last_error")?,
                row.try_get::<Option<String>, _>("skipped_json")?,
            ),
        );
    }
    let mut counts = HashMap::new();
    for row in
        sqlx::query("SELECT repository_id, COUNT(*) AS n FROM snapshots GROUP BY repository_id")
            .fetch_all(&state.db.pool)
            .await?
    {
        let id: String = row.try_get("repository_id")?;
        counts.insert(id, row.try_get::<i64, _>("n")?.max(0) as u64);
    }
    Ok(repositories
        .into_iter()
        .map(|repo| {
            let stored = stored.remove(&repo.id);
            let mut status = shown.remove(&repo.id).flatten().unwrap_or_else(|| {
                let mut idle = CatalogStatus::new(&repo.id, CatalogPhase::Idle);
                if let Some((_, error, skipped)) = &stored {
                    idle.error.clone_from(error);
                    idle.skipped = stored_skipped(skipped.as_deref());
                }
                idle
            });
            status.repository_name = repo.name;
            status.last_sync_at = stored.and_then(|(at, ..)| at);
            status.snapshots = counts.get(&repo.id).copied().unwrap_or(0);
            status
        })
        .collect())
}

#[utoipa::path(
    get,
    tag = "Snapshots",
    summary = "Catalog rebuild status of every repository",
    security(("session" = ["repos:read"])),
    path = "/api/v1/catalog",
    responses((status = 200, description = "Phase and progress per repository", body = Vec<CatalogStatus>))
)]
async fn list_catalog_status(
    State(state): State<AppState>,
    _auth: Scoped<ReposRead>,
) -> Result<Json<Vec<CatalogStatus>>, ApiError> {
    Ok(Json(statuses(&state).await?))
}

#[utoipa::path(
    post,
    tag = "Snapshots",
    summary = "Rebuild the catalog of a repository from storage",
    security(("session" = ["catalog:write"], "csrf" = [])),
    path = "/api/v1/repositories/{id}/catalog/rebuild",
    params(("id" = String, Path, description = "Repository id")),
    responses(
        (status = 202, description = "The rebuild runs in the background", body = CatalogStatus),
        (status = 404, description = "Unknown repository", body = ErrorBody),
    )
)]
async fn rebuild_catalog(
    State(state): State<AppState>,
    _auth: Scoped<CatalogWrite>,
    Path(id): Path<String>,
) -> Result<(StatusCode, Json<CatalogStatus>), ApiError> {
    get_repository(&state, &id)
        .await?
        .ok_or_else(|| ApiError::NotFound("repository not found".into()))?;
    start_rebuild(&state, &id);
    let status = statuses(&state)
        .await?
        .into_iter()
        .find(|s| s.repository_id == id)
        .ok_or_else(|| ApiError::NotFound("repository not found".into()))?;
    Ok((StatusCode::ACCEPTED, Json(status)))
}

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(sync_catalog))
        .routes(routes!(list_catalog_status))
        .routes(routes!(rebuild_catalog))
        .routes(routes!(list_host_snapshots))
        .routes(routes!(pg_chain::recovery_window))
        .merge(actions::routes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_is_listed_stays_remembered() {
        let jobs = CatalogJobs::default();
        for entry in ["a", "b", "a@h1", "b@h1"] {
            jobs.remember_claim("r", entry.into());
        }
        jobs.remember_claim("other", "b".into());
        jobs.remember_corrupt("r", "a".into());
        jobs.remember_corrupt("r", "b".into());

        jobs.drop_unlisted("r", &HashSet::from(["a".to_owned()]));

        let kept = HashSet::from(["a".to_owned(), "a@h1".to_owned()]);
        assert_eq!(jobs.claims().get("r"), Some(&kept));
        assert_eq!(jobs.claims().get("other").map(HashSet::len), Some(1));
        assert_eq!(jobs.corrupt_of("r"), HashSet::from(["a".to_owned()]));
    }
}
