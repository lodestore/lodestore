//! Hands an agent the chunk table of the snapshot its next increment is taken
//! against. The agent holds writer keys only and cannot read snapshots, so the
//! server reads the table and answers only when the rules of
//! `vm_binding::parent_verdict` hold over the rows of the catalog.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use lodestore_format::image::ChunkRef;
use lodestore_format::index::{hex32, parse_hex32};
use lodestore_format::reader::Reader;
use lodestore_format::source::{SourceKey, SourceType};
use lodestore_format::store::BlobError;
use lodestore_format::vm::{load_vm_disk, valid_disk_name};
use lodestore_format::vm_binding::{
    CatalogRow, ParentPurpose, ParentQuery, ParentVerdict, RowVerified, parent_verdict,
};
use lodestore_proto::agent::v1::parent_table_batch::Body;
use lodestore_proto::agent::v1::{
    ParentDisk, ParentTableBatch, ParentTableChunks, ParentTableHead, ParentTablePurpose,
    ParentTableRequest, ParentTableVerdict,
};
use sqlx::Row;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tonic::Status;

use crate::catalog::vm::{VM_ROLE_VERIFICATION, ingest_vm_snapshot, role_of_spec};
use crate::catalog::{self};
use crate::grpc::{internal, internal_or_unavailable};
use crate::maintenance::attest::verify::{Verdict, verify_now};
use crate::state::AppState;

type SendError = mpsc::error::SendError<Result<ParentTableBatch, Status>>;

pub const MAX_PARENT_BATCH: usize = 65_536;
pub const MAX_PARENT_DISKS: usize = 64;
pub const PARENT_VERIFY_DEADLINE: Duration = Duration::from_secs(600);
pub const PARENT_PERMIT_WAIT: Duration = Duration::from_secs(60);
pub const PARENT_TABLE_PERMITS: usize = 4;
pub const PARENT_SEND_TIMEOUT: Duration = Duration::from_secs(60);
pub const PARENT_VERIFY_WAITS: usize = 8;
const STREAM_DEPTH: usize = 2;
const CHUNK_SIZE: u64 = lodestore_format::image::IMAGE_CHUNK_SIZE;

/// Streams in flight, all agents together. A stream holds the tree of one disk.
pub static PARENT_TABLE_SLOTS: Semaphore = Semaphore::const_new(PARENT_TABLE_PERMITS);

/// Requests that wait for a parent to be verified, all agents together.
pub static PARENT_VERIFY_SLOTS: Semaphore = Semaphore::const_new(PARENT_VERIFY_WAITS);

/// One request per agent at a time, from the verification wait to the end of its stream, so
/// that one agent cannot hold every stream or every verification wait.
static AGENT_SLOTS: LazyLock<Mutex<HashMap<String, Arc<Semaphore>>>> =
    LazyLock::new(Mutex::default);

async fn agent_slot(agent_id: &str, wait: Duration) -> Result<OwnedSemaphorePermit, Status> {
    let slot = AGENT_SLOTS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry(agent_id.to_owned())
        .or_insert_with(|| Arc::new(Semaphore::new(1)))
        .clone();
    match tokio::time::timeout(wait, slot.acquire_owned()).await {
        Ok(Ok(permit)) => Ok(permit),
        Ok(Err(error)) => Err(internal(error)),
        Err(_) => Err(Status::unavailable(
            "this agent is already being sent a chunk table",
        )),
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub verify_deadline: Duration,
    pub permit_wait: Duration,
    /// How long one batch may wait for the agent to read; the stream is dropped after that.
    pub send_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            verify_deadline: PARENT_VERIFY_DEADLINE,
            permit_wait: PARENT_PERMIT_WAIT,
            send_timeout: PARENT_SEND_TIMEOUT,
        }
    }
}

pub type ParentStream = ReceiverStream<Result<ParentTableBatch, Status>>;

fn denied() -> Status {
    Status::permission_denied("this job is not a running backup of a virtual machine of this agent")
}

fn read_error(error: lodestore_format::Error) -> Status {
    use lodestore_format::Error;
    match error {
        Error::Corrupt { .. } | Error::Store(BlobError::NotFound) => {
            tracing::warn!(%error, "a parent table met damaged or missing data");
            Status::data_loss("the snapshot data is damaged or missing")
        }
        Error::WalkLimit { .. } => Status::resource_exhausted(error.to_string()),
        Error::Store(error) => {
            tracing::warn!(%error, "the store failed while a parent table was read");
            Status::unavailable("the repository could not be read")
        }
        error => internal(error),
    }
}

struct Job {
    repository_id: String,
    format_repo: [u8; 16],
    key: SourceKey,
    policy: String,
    scope: String,
}

async fn authorize(state: &AppState, agent_id: &str, job_id: &str) -> Result<Job, Status> {
    if state.registry.is_revoked(agent_id) {
        return Err(denied());
    }
    let row = sqlx::query(
        "SELECT j.source_ref, j.policy_name, a.repository_id, a.pve_scope, r.format_repo_id \
         FROM jobs j JOIN agents a ON a.id = j.host_id \
         JOIN repositories r ON r.id = a.repository_id \
         WHERE j.id = $1 AND j.host_id = $2 AND j.kind = 'backup' \
         AND j.state IN ('assigned', 'running')",
    )
    .bind(job_id)
    .bind(agent_id)
    .fetch_optional(&state.db.pool)
    .await
    .map_err(internal)?
    .ok_or_else(denied)?;
    let key = SourceKey::parse(&row.try_get::<String, _>("source_ref").map_err(internal)?)
        .ok()
        .filter(|key| key.kind() == SourceType::ProxmoxVm)
        .ok_or_else(denied)?;
    let policy: Option<String> = row.try_get("policy_name").map_err(internal)?;
    let scope: Option<String> = row.try_get("pve_scope").map_err(internal)?;
    let format_repo: Vec<u8> = row.try_get("format_repo_id").map_err(internal)?;
    Ok(Job {
        repository_id: row.try_get("repository_id").map_err(internal)?,
        format_repo: format_repo
            .try_into()
            .map_err(|_| internal("format_repo_id must be 16 bytes"))?,
        key,
        policy: policy.ok_or_else(denied)?,
        scope: scope.unwrap_or_default(),
    })
}

macro_rules! row_sql {
    ($tail:expr) => {
        concat!(
            "SELECT s.id, s.repository_id, r.format_repo_id, s.policy_name, s.source_ref, \
             s.received_at, s.time_ms, s.job_id, s.received_exact, s.verified_at, \
             s.unverified_reason, j.verify_state, j.spec, a.pve_scope \
             FROM snapshots s JOIN repositories r ON r.id = s.repository_id \
             LEFT JOIN jobs j ON j.id = s.job_id LEFT JOIN agents a ON a.id = s.host_id ",
            $tail
        )
    };
}

fn row_verified(
    verified_at: Option<i64>,
    reason: Option<&str>,
    state: Option<&str>,
) -> RowVerified {
    if verified_at.is_some() {
        RowVerified::Yes
    } else if reason.is_some() || matches!(state, None | Some("failed")) {
        RowVerified::Failed
    } else {
        RowVerified::Pending
    }
}

fn catalog_row(row: &sqlx::any::AnyRow) -> anyhow::Result<CatalogRow> {
    let format_repo: Vec<u8> = row.try_get("format_repo_id")?;
    let id: String = row.try_get("id")?;
    let source_ref: String = row.try_get("source_ref")?;
    let spec: Option<Vec<u8>> = row.try_get("spec")?;
    let job_id: Option<String> = row.try_get("job_id")?;
    let state: Option<String> = row.try_get("verify_state")?;
    let reason: Option<String> = row.try_get("unverified_reason")?;
    let scope: Option<String> = row.try_get("pve_scope")?;
    Ok(CatalogRow {
        snapshot: parse_hex32(&id).ok_or_else(|| anyhow::anyhow!("malformed snapshot id"))?,
        repository: format_repo
            .try_into()
            .map_err(|_| anyhow::anyhow!("format_repo_id must be 16 bytes"))?,
        policy: row
            .try_get::<Option<String>, _>("policy_name")?
            .unwrap_or_default(),
        key: SourceKey::parse(&source_ref).unwrap_or_else(|_| SourceKey::files()),
        host_scope: scope.unwrap_or_default(),
        received_order: u64::try_from(row.try_get::<i64, _>("received_at")?).unwrap_or(0),
        manifest_time_ms: row.try_get("time_ms")?,
        from_job: job_id.is_some(),
        received_exact: row.try_get::<i64, _>("received_exact")? != 0,
        verification_role: role_of_spec(spec.as_deref()) == VM_ROLE_VERIFICATION,
        verified: row_verified(
            row.try_get("verified_at")?,
            reason.as_deref(),
            state.as_deref(),
        ),
        unreliable_disks: Vec::new(),
        disks: Vec::new(),
    })
}

struct Loaded {
    rows: Vec<CatalogRow>,
    /// The job whose verification decides whether X may be trusted.
    x_job: Option<String>,
}

/// X and, from the same triple, every snapshot received after it.
async fn load_rows(
    state: &AppState,
    job: &Job,
    snapshot: &str,
    requested: &[String],
) -> anyhow::Result<Option<Loaded>> {
    let Some(x) = sqlx::query(row_sql!("WHERE s.id = $1"))
        .bind(snapshot)
        .fetch_optional(&state.db.pool)
        .await?
    else {
        return Ok(None);
    };
    let mut x_row = catalog_row(&x)?;
    let x_repository: String = x.try_get("repository_id")?;
    let x_job: Option<String> = x.try_get("job_id")?;
    let mut disks = vm_disks(state, snapshot).await?;
    if x_row.verified == RowVerified::Yes
        && disks.is_empty()
        && x_row.from_job
        && x_repository == job.repository_id
        && ingest_vm_snapshot(state, &x_repository, snapshot, x_job.as_deref())
            .await
            .unwrap_or_else(|error| {
                tracing::warn!(snapshot, error = %format!("{error:#}"), "recording the disks of a snapshot failed");
                false
            })
    {
        disks = vm_disks(state, snapshot).await?;
    }
    let marked = sqlx::query("SELECT disk FROM vm_unreliable_marks WHERE snapshot_id = $1")
        .bind(snapshot)
        .fetch_all(&state.db.pool)
        .await?
        .iter()
        .map(|row| row.try_get("disk"))
        .collect::<Result<Vec<String>, _>>()?;
    x_row.unreliable_disks = disks
        .iter()
        .filter(|d| d.unreliable)
        .map(|d| d.name.clone())
        .chain(marked)
        .collect();
    x_row.disks = disks.into_iter().map(|d| (d.name, d.size)).collect();
    if x_row.verified != RowVerified::Yes && x_row.disks.is_empty() {
        // The disks are read once the snapshot is verified; the verdict re-runs then.
        x_row.disks = requested.iter().map(|name| (name.clone(), 0)).collect();
    }
    let mut rows = vec![x_row.clone()];
    let newer = sqlx::query(row_sql!(
        "WHERE s.repository_id = $1 AND s.source_ref = $2 \
         AND s.policy_name = $3 AND s.job_id IS NOT NULL AND s.received_exact = 1 \
         AND s.received_at > $4 AND s.id <> $5"
    ))
    .bind(&job.repository_id)
    .bind(job.key.as_str())
    .bind(&job.policy)
    .bind(i64::try_from(x_row.received_order).unwrap_or(i64::MAX))
    .bind(snapshot)
    .fetch_all(&state.db.pool)
    .await?;
    for row in &newer {
        rows.push(catalog_row(row)?);
    }
    Ok(Some(Loaded { rows, x_job }))
}

struct DiskRow {
    name: String,
    size: u64,
    unreliable: bool,
}

async fn vm_disks(state: &AppState, snapshot: &str) -> anyhow::Result<Vec<DiskRow>> {
    sqlx::query(
        "SELECT disk, size_bytes, unreliable FROM vm_snapshot_disks WHERE snapshot_id = $1 \
         ORDER BY position",
    )
    .bind(snapshot)
    .fetch_all(&state.db.pool)
    .await?
    .iter()
    .map(|row| {
        Ok(DiskRow {
            name: row.try_get("disk")?,
            size: u64::try_from(row.try_get::<i64, _>("size_bytes")?)?,
            unreliable: row.try_get::<i64, _>("unreliable")? != 0,
        })
    })
    .collect()
}

fn head_only(verdict: ParentTableVerdict) -> ParentStream {
    let (tx, rx) = mpsc::channel(1);
    let head = ParentTableHead {
        verdict: verdict as i32,
        disks: Vec::new(),
    };
    let _ = tx.try_send(Ok(ParentTableBatch {
        body: Some(Body::Head(head)),
    }));
    ReceiverStream::new(rx)
}

fn wire_verdict(verdict: ParentVerdict) -> Result<ParentTableVerdict, Status> {
    Ok(match verdict {
        ParentVerdict::Ok => ParentTableVerdict::Ok,
        ParentVerdict::NotFound => ParentTableVerdict::NotFound,
        ParentVerdict::OtherSource => ParentTableVerdict::OtherSource,
        ParentVerdict::Unverified => ParentTableVerdict::Unverified,
        ParentVerdict::Unreliable => ParentTableVerdict::Unreliable,
        ParentVerdict::NotNewest => ParentTableVerdict::NotNewest,
        ParentVerdict::OtherCluster => return Err(denied()),
        ParentVerdict::NeedsVerification => {
            return Err(Status::unavailable(
                "the snapshot is still being verified; try again",
            ));
        }
    })
}

pub async fn parent_table(
    state: &AppState,
    agent_id: &str,
    request: ParentTableRequest,
) -> Result<ParentStream, Status> {
    parent_table_with(state, agent_id, request, Limits::default()).await
}

pub async fn parent_table_with(
    state: &AppState,
    agent_id: &str,
    request: ParentTableRequest,
    limits: Limits,
) -> Result<ParentStream, Status> {
    let purpose = match ParentTablePurpose::try_from(request.purpose) {
        Ok(ParentTablePurpose::Parent) => ParentPurpose::Parent,
        Ok(ParentTablePurpose::Verification) => ParentPurpose::Verification,
        _ => return Err(Status::invalid_argument("the purpose is not known")),
    };
    let snapshot = parse_hex32(&request.snapshot_id)
        .ok_or_else(|| Status::invalid_argument("the snapshot id is not 64 hex characters"))?;
    let disks = &request.disks;
    let unique: HashSet<&String> = disks.iter().collect();
    if disks.is_empty()
        || disks.len() > MAX_PARENT_DISKS
        || unique.len() != disks.len()
        || !disks.iter().all(|d| valid_disk_name(d))
    {
        return Err(Status::invalid_argument(
            "ask for 1 to 64 distinct disks by their canonical names",
        ));
    }
    let job = authorize(state, agent_id, &request.job_id).await?;
    let slot = agent_slot(agent_id, limits.permit_wait).await?;
    let hex = hex32(&snapshot);
    let mut verified_once = false;
    let (verdict, loaded) = loop {
        let Some(loaded) = load_rows(state, &job, &hex, disks)
            .await
            .map_err(internal_or_unavailable)?
        else {
            return Ok(head_only(ParentTableVerdict::NotFound));
        };
        let query = ParentQuery {
            snapshot,
            purpose,
            repository: &job.format_repo,
            policy: &job.policy,
            key: &job.key,
            requester_scope: &job.scope,
            disks,
        };
        let verdict = parent_verdict(&query, &loaded.rows);
        if verdict != ParentVerdict::NeedsVerification || verified_once {
            break (verdict, loaded);
        }
        let Some(x_job) = &loaded.x_job else {
            break (verdict, loaded);
        };
        verified_once = true;
        let Ok(_waiting) = PARENT_VERIFY_SLOTS.try_acquire() else {
            return Err(Status::unavailable(
                "too many parents are being verified; try again",
            ));
        };
        match verify_now(state, x_job, limits.verify_deadline).await {
            Verdict::Verified | Verdict::Failed(_) => {}
            Verdict::Retry(reason) => {
                tracing::info!(job_id = %request.job_id, %reason, "the parent is not verified yet");
                return Err(Status::unavailable(
                    "the snapshot could not be verified in time; try again",
                ));
            }
        }
    };
    let wire = wire_verdict(verdict)?;
    if wire != ParentTableVerdict::Ok {
        return Ok(head_only(wire));
    }
    let sizes: Vec<(String, u64)> = disks
        .iter()
        .filter_map(|name| {
            loaded.rows[0]
                .disks
                .iter()
                .find(|(n, _)| n == name)
                .cloned()
        })
        .collect();
    stream(state, &job, snapshot, sizes, (limits, slot)).await
}

async fn stream(
    state: &AppState,
    job: &Job,
    snapshot: lodestore_format::crypto::BlobId,
    disks: Vec<(String, u64)>,
    (limits, slot): (Limits, OwnedSemaphorePermit),
) -> Result<ParentStream, Status> {
    let permit = match tokio::time::timeout(limits.permit_wait, PARENT_TABLE_SLOTS.acquire()).await
    {
        Ok(Ok(permit)) => permit,
        Ok(Err(error)) => return Err(internal(error)),
        Err(_) => return Err(Status::unavailable("too many chunk tables are being sent")),
    };
    let source = catalog::open_repository(state, &job.repository_id)
        .await
        .map_err(internal_or_unavailable)?;
    let mut reader = Reader::open(source.store, source.keys, &source.config).map_err(read_error)?;
    let (tx, rx) = mpsc::channel(STREAM_DEPTH);
    let head = ParentTableHead {
        verdict: ParentTableVerdict::Ok as i32,
        disks: disks
            .iter()
            .map(|(name, size)| ParentDisk {
                name: name.clone(),
                size: *size,
                chunks: size.div_ceil(CHUNK_SIZE),
            })
            .collect(),
    };
    let _ = tx.try_send(Ok(ParentTableBatch {
        body: Some(Body::Head(head)),
    }));
    tokio::spawn(async move {
        let _permits = (permit, slot);
        let send = |batch| tokio::time::timeout(limits.send_timeout, tx.send(batch));
        if let Err(status) = send_disks(&mut reader, &snapshot, &disks, &send).await {
            let _ = send(Err(status)).await;
        }
    });
    Ok(ReceiverStream::new(rx))
}

/// One disk at a time: its table is built, sent in batches and dropped before the next.
/// A batch that the agent does not take within the send timeout ends the stream: the agent
/// sees a table shorter than its head and does not use it.
async fn send_disks<S, F, Sent>(
    reader: &mut Reader<S>,
    snapshot: &lodestore_format::crypto::BlobId,
    disks: &[(String, u64)],
    send: &F,
) -> Result<(), Status>
where
    S: lodestore_format::store::BlobStore,
    F: Fn(Result<ParentTableBatch, Status>) -> Sent,
    Sent: Future<Output = Result<Result<(), SendError>, tokio::time::error::Elapsed>>,
{
    for (name, size) in disks {
        let table = {
            let image = load_vm_disk(reader, snapshot, name)
                .await
                .map_err(read_error)?;
            image.layout.chunk_table().map_err(read_error)?
        };
        if table.len() as u64 != size.div_ceil(CHUNK_SIZE) {
            return Err(Status::data_loss("the table does not match the disk size"));
        }
        for (index, window) in table.chunks(MAX_PARENT_BATCH).enumerate() {
            let chunks = ParentTableChunks {
                disk: name.clone(),
                first: (index * MAX_PARENT_BATCH) as u64,
                ids: window
                    .iter()
                    .map(|entry| match entry {
                        ChunkRef::Zero => Vec::new(),
                        ChunkRef::Data(id) => id.to_vec(),
                    })
                    .collect(),
            };
            let batch = ParentTableBatch {
                body: Some(Body::Chunks(chunks)),
            };
            if !matches!(send(Ok(batch)).await, Ok(Ok(()))) {
                return Ok(());
            }
        }
    }
    Ok(())
}
