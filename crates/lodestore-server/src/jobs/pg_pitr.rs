//! Point-in-time restore of a PostgreSQL cluster into a new folder. The target is checked against
//! the facts the server read itself, before there is a job; the list of files an accepted one
//! restores from is kept beside the job. The client names a host, a cluster and a target, never
//! snapshots, files or settings.

use std::collections::HashMap;

use anyhow::Context;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use lodestore_format::index::parse_hex32;
use lodestore_format::pb;
use lodestore_format::pg_chain::{ChainFacts, Target, TargetPlan, TargetRefusal, plan_target};
use lodestore_format::pg_physical::Lsn;
use lodestore_format::source;
use lodestore_policy::jiff::Timestamp;
use lodestore_proto::agent::v1::restore_spec::Target as SpecTarget;
use lodestore_proto::agent::v1::{
    ConflictPolicy, PgPitrAction, PgPitrTarget, PgPitrTargetKind, RestoreSpec,
};
use prost::Message;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use tokio::sync::Semaphore;
use utoipa::ToSchema;

use super::api::RestoreCreated;
use super::db_restore::MAX_MANIFEST_BYTES;
use super::restore::{RestoreRecord, conflict_name, insert_restore_job_as};
use crate::auth::tokens::{RestoreDbWrite, Scope, Scoped};
use crate::browse::tree::{read_error, reader};
use crate::catalog::pg_chain::{
    ChainIndex, PgOtherHostDto, known_cluster, known_segments, load_chain, other_hosts,
    unread_snapshots,
};
use crate::error::{ApiError, ErrorBody};
use crate::state::AppState;

const PURPOSE: &str = "restore a PostgreSQL cluster";

/// The folder the server puts a cluster into when the request names none.
pub const PITR_ROOT: &str = "/var/lib/lodestore-pitr";

/// Facts of a stream and a plan of up to a million files are read and computed for every request.
static PLANNING: Semaphore = Semaphore::const_new(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum PgPitrKindDto {
    /// The end of the archived WAL.
    Latest,
    /// The end of the base backup.
    Immediate,
    /// A moment, in `time`.
    Time,
    /// A WAL position, in `lsn`.
    Lsn,
    /// A restore point made with `pg_create_restore_point`, in `name`.
    Name,
}

impl PgPitrKindDto {
    fn as_str(self) -> &'static str {
        match self {
            Self::Latest => "latest",
            Self::Immediate => "immediate",
            Self::Time => "time",
            Self::Lsn => "lsn",
            Self::Name => "name",
        }
    }

    fn proto(self) -> PgPitrTargetKind {
        match self {
            Self::Latest => PgPitrTargetKind::Latest,
            Self::Immediate => PgPitrTargetKind::Immediate,
            Self::Time => PgPitrTargetKind::Time,
            Self::Lsn => PgPitrTargetKind::Lsn,
            Self::Name => PgPitrTargetKind::Name,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum PgPitrActionDto {
    /// The cluster stays read-only at the target.
    Pause,
    /// The cluster opens for writes.
    Promote,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PgPitrTargetBody {
    pub kind: PgPitrKindDto,
    /// For `time`: RFC 3339 with an offset from UTC, to the microsecond at most.
    pub time: Option<String>,
    /// For `lsn`: as PostgreSQL writes it, like `0/3000060`.
    pub lsn: Option<String>,
    /// For `name`: the name of the restore point, at most 63 bytes.
    pub name: Option<String>,
    /// The line of WAL to follow; needed when the archive holds more than one.
    pub timeline: Option<u32>,
    /// For `latest` only: `gap.name` of a `pitr_latest_before_gap` refusal, to restore up to that
    /// hole although the archive goes on after it.
    pub accept_gap: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PgPitrBody {
    /// The host the cluster was backed up on.
    pub host_id: String,
    /// The system identifier of the cluster, decimal.
    pub sysid: String,
    pub target: PgPitrTargetBody,
    /// What the cluster does at the target; `pause` when absent. Not for `latest`.
    pub action: Option<PgPitrActionDto>,
    /// The host to restore onto; `host_id` when absent.
    pub target_host_id: Option<String>,
    /// A new folder on that host; a folder under `/var/lib/lodestore-pitr` when absent.
    pub directory: Option<String>,
    /// The port of the restored cluster; the agent picks a free one when absent.
    pub port: Option<u16>,
}

/// What a restore of a cluster was asked for and what was planned for it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PgPitrRecord {
    pub sysid: String,
    pub target_kind: String,
    /// The time, position or name of the target; absent for `latest` and `immediate`.
    pub target_value: Option<String>,
    pub timeline: u32,
    pub accepted_gap: Option<String>,
    pub action: String,
    pub stop_lsn: String,
    pub min_end_lsn: String,
    pub end_lsn: String,
    pub end_time_ms: i64,
    pub directory: String,
    pub port: u16,
    pub base_time_ms: i64,
    pub files: u64,
    pub wal_bytes: u64,
    pub other_hosts: Vec<PgOtherHostDto>,
}

/// The point-in-time restore a job runs.
#[derive(Serialize, ToSchema)]
pub struct PgPitrInfo {
    pub sysid: String,
    /// `latest`, `immediate`, `time`, `lsn` or `name`.
    pub target_kind: String,
    /// The time, position or name of the target; absent for `latest` and `immediate`.
    pub target_value: Option<String>,
    pub timeline: u32,
    /// The missing WAL file the user accepted to stop before.
    pub accepted_gap: Option<String>,
    /// `pause` or `promote`.
    pub action: String,
    /// Where the base backup ended.
    pub stop_lsn: String,
    /// A recovery that ends before this has not reached the target.
    pub min_end_lsn: String,
    /// Where the planned WAL ends.
    pub end_lsn: String,
    /// RFC 3339 UTC, approximate: when the planned WAL ends.
    pub end_time: String,
    pub directory: String,
    /// 0 when the agent picks a free port.
    pub port: u16,
    /// RFC 3339 UTC: the time of the base backup.
    pub base_time: String,
    /// WAL and history files the restore downloads.
    pub files: u64,
    pub wal_bytes: u64,
    /// Other hosts with WAL of this cluster in the repository when the restore was started.
    pub other_hosts: Vec<PgOtherHostDto>,
}

fn rfc3339(ms: i64) -> String {
    Timestamp::from_millisecond(ms)
        .map(|t| t.to_string())
        .unwrap_or_default()
}

impl From<PgPitrRecord> for PgPitrInfo {
    fn from(r: PgPitrRecord) -> Self {
        PgPitrInfo {
            sysid: r.sysid,
            target_kind: r.target_kind,
            target_value: r.target_value,
            timeline: r.timeline,
            accepted_gap: r.accepted_gap,
            action: r.action,
            stop_lsn: r.stop_lsn,
            min_end_lsn: r.min_end_lsn,
            end_lsn: r.end_lsn,
            end_time: rfc3339(r.end_time_ms),
            directory: r.directory,
            port: r.port,
            base_time: rfc3339(r.base_time_ms),
            files: r.files,
            wal_bytes: r.wal_bytes,
            other_hosts: r.other_hosts,
        }
    }
}

/// The files of one WAL batch a plan takes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredBatch {
    pub snapshot: String,
    pub files: Vec<String>,
}

/// The composition of a plan beyond its base, which the job itself names.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredPlan {
    /// The timelines of the line, from the oldest ancestor to the target's.
    pub path: Vec<u32>,
    /// In the order of the first WAL file each batch gives.
    pub wal: Vec<StoredBatch>,
}

pub async fn load_plan(state: &AppState, job_id: &str) -> anyhow::Result<Option<StoredPlan>> {
    sqlx::query("SELECT plan_json FROM pg_pitr_plans WHERE job_id = $1")
        .bind(job_id)
        .fetch_optional(&state.db.pool)
        .await?
        .map(|row| {
            serde_json::from_str(&row.try_get::<String, _>("plan_json")?)
                .context("a stored restore plan is not readable")
        })
        .transpose()
}

/// The last twelve hex digits of a job id, for the folder and the unit of its restore. Not the
/// first ones: those of a UUIDv7 are its time, the same for jobs made together.
pub fn short_id(job_id: &str) -> Option<&str> {
    job_id
        .get(job_id.len().checked_sub(12)?..)
        .filter(|tail| tail.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The target of a request as the model and the agent take it.
struct Asked {
    kind: PgPitrKindDto,
    target: Target,
    timeline: Option<u32>,
    time: String,
    lsn: String,
    name: String,
    action: PgPitrAction,
}

fn refused(code: &'static str, message: impl Into<String>) -> ApiError {
    ApiError::Unprocessable(code, message.into())
}

fn parse_asked(
    target: PgPitrTargetBody,
    action: Option<PgPitrActionDto>,
) -> Result<Asked, ApiError> {
    let invalid = || refused("pitr_target_invalid", "The target can't be read.");
    let kind = target.kind;
    let (mut time, mut lsn, mut name) = (String::new(), String::new(), String::new());
    let model = match kind {
        PgPitrKindDto::Latest => Target::Latest {
            accept_gap: target.accept_gap,
        },
        PgPitrKindDto::Immediate => Target::Immediate,
        PgPitrKindDto::Time => {
            let at: Timestamp = target
                .time
                .and_then(|text| text.parse().ok())
                .ok_or_else(invalid)?;
            time = at.strftime("%Y-%m-%d %H:%M:%S.%6f+00:00").to_string();
            Target::Time(at.as_millisecond())
        }
        PgPitrKindDto::Lsn => {
            let at = target
                .lsn
                .as_deref()
                .and_then(Lsn::parse)
                .ok_or_else(invalid)?;
            lsn = at.to_string();
            Target::Lsn(at)
        }
        PgPitrKindDto::Name => {
            name = target.name.ok_or_else(invalid)?;
            Target::Name
        }
    };
    let action = match action {
        Some(PgPitrActionDto::Promote) => PgPitrAction::Promote,
        None if kind == PgPitrKindDto::Latest => PgPitrAction::Promote,
        _ => PgPitrAction::Pause,
    };
    Ok(Asked {
        kind,
        target: model,
        timeline: target.timeline,
        time,
        lsn,
        name,
        action,
    })
}

/// The plan of the model, and the gap it was accepted over. `accept_gap` counts only while the
/// hole the user saw is still the first one; `plan_target` alone says whether a target is met.
fn plan_with_gap(
    facts: &ChainFacts,
    known: &[(u32, u64)],
    timeline: Option<u32>,
    target: &Target,
) -> Result<(TargetPlan, Option<String>), TargetRefusal> {
    let Target::Latest {
        accept_gap: Some(seen),
    } = target
    else {
        return plan_target(facts, known, timeline, target).map(|plan| (plan, None));
    };
    match plan_target(facts, known, timeline, &Target::Latest { accept_gap: None }) {
        Err(TargetRefusal::LatestBeforeGap(gap)) if gap.name == *seen => {
            plan_target(facts, known, timeline, target).map(|plan| (plan, Some(gap.name)))
        }
        other => other.map(|plan| (plan, None)),
    }
}

/// An accepted plan, with the snapshots its ids stand for.
struct Planned {
    plan: TargetPlan,
    accepted_gap: Option<String>,
    stored: String,
    base: String,
    base_time_ms: i64,
}

fn stored_plan(plan: &TargetPlan, batches: &[String]) -> anyhow::Result<StoredPlan> {
    let mut wal: Vec<StoredBatch> = Vec::new();
    let mut at: HashMap<u32, usize> = HashMap::new();
    for (name, batch) in plan.files.iter().chain(&plan.histories) {
        let n = match at.get(batch) {
            Some(&n) => n,
            None => {
                let snapshot = batches
                    .get(*batch as usize)
                    .context("a plan names a batch the stream does not have")?;
                wal.push(StoredBatch {
                    snapshot: snapshot.clone(),
                    files: Vec::new(),
                });
                at.insert(*batch, wal.len() - 1);
                wal.len() - 1
            }
        };
        wal.get_mut(n)
            .context("a plan batch is out of range")?
            .files
            .push(name.clone());
    }
    Ok(StoredPlan {
        path: plan.path.clone(),
        wal,
    })
}

fn compose(
    facts: &ChainFacts,
    index: &ChainIndex,
    known: &[(u32, u64)],
    timeline: Option<u32>,
    target: &Target,
) -> Result<Planned, ApiError> {
    let (plan, accepted_gap) = plan_with_gap(facts, known, timeline, target).map_err(|_| {
        refused(
            "pitr_target_outside_window",
            "The target is outside the recovery window of this cluster.",
        )
    })?;
    let stored =
        serde_json::to_string(&stored_plan(&plan, &index.batches).map_err(ApiError::Internal)?)
            .map_err(anyhow::Error::from)?;
    let at = plan.base as usize;
    let (base, fact) = index
        .bases
        .get(at)
        .zip(facts.bases.get(at))
        .context("a plan names a base the stream does not have")?;
    Ok(Planned {
        stored,
        base: base.clone(),
        base_time_ms: fact.time_ms,
        plan,
        accepted_gap,
    })
}

/// The major version the base was taken with, and the part of its manifest the agent checks.
async fn base_manifest(
    state: &AppState,
    repository_id: &str,
    snapshot: &str,
    sysid: u64,
) -> Result<(u32, Vec<u8>), ApiError> {
    let unreadable = || {
        refused(
            "pitr_base_not_restorable",
            "The manifest of the base backup can't be used. Choose a later target.",
        )
    };
    let id = parse_hex32(snapshot).ok_or_else(unreadable)?;
    let repository = reader(state, repository_id).await.map_err(read_error)?;
    let manifest = repository.snapshot(&id).await.map_err(read_error)?;
    let (key, meta) = source::decode(manifest.source.as_ref()).map_err(|_| unreadable())?;
    if key.as_str() != format!("postgres-cluster/{sysid}") {
        return Err(unreadable());
    }
    let major = meta
        .get("server_version")
        .and_then(|version| version.split('.').next()?.parse().ok())
        .ok_or_else(unreadable)?;
    let manifest = pb::Snapshot {
        paths: manifest.paths,
        source: manifest.source,
        ..Default::default()
    }
    .encode_to_vec();
    if manifest.len() > MAX_MANIFEST_BYTES {
        return Err(unreadable());
    }
    Ok((major, manifest))
}

#[utoipa::path(
    post,
    tag = "Restore",
    summary = "Restore a PostgreSQL cluster to a point in time",
    description = "Restores a base backup into a new folder and replays the archived WAL up to the target. The target is checked against the WAL and base backups the server read itself: a target it can't reach is refused and no job is created. The live cluster is not touched. A token needs `restore:db`.",
    security(("session" = []), ("bearer" = ["restore:db"])),
    path = "/api/v1/restores/postgres-pitr",
    request_body = PgPitrBody,
    responses(
        (status = 201, description = "Queued", body = RestoreCreated),
        (status = 403, description = "Missing or insufficient credentials, or CSRF check failed", body = ErrorBody),
        (status = 404, description = "Unknown host, or no data of that cluster on it", body = ErrorBody),
        (status = 422, description = "The target can't be restored", body = ErrorBody),
    )
)]
pub async fn create_pg_pitr(
    State(state): State<AppState>,
    auth: Scoped<RestoreDbWrite>,
    Json(body): Json<PgPitrBody>,
) -> Result<(StatusCode, Json<RestoreCreated>), ApiError> {
    auth.require_also(Scope::RestoreDb, PURPOSE)?;
    let asked = parse_asked(body.target, body.action)?;
    let unknown_host = || ApiError::NotFound("The host was not found.".into());

    // the source is only read, so a revoked or offline host restores too
    let source = sqlx::query("SELECT repository_id, hostname FROM agents WHERE id = $1")
        .bind(&body.host_id)
        .fetch_optional(&state.db.pool)
        .await?
        .ok_or_else(unknown_host)?;
    let repository_id: String = source.try_get("repository_id")?;
    let source_hostname: String = source.try_get("hostname")?;
    let target_host_id = body.target_host_id.as_deref().unwrap_or(&body.host_id);
    sqlx::query("SELECT 1 FROM agents WHERE id = $1 AND status <> 'revoked'")
        .bind(target_host_id)
        .fetch_optional(&state.db.pool)
        .await?
        .ok_or_else(unknown_host)?;
    let unknown_cluster =
        || ApiError::NotFound("No data of that cluster was found on the host.".into());
    let sysid: u64 = body.sysid.parse().map_err(|_| unknown_cluster())?;

    let permit = PLANNING.acquire().await.context("planning is closed")?;
    // read first: facts that arrive later are seen by the two reads below
    let unread = unread_snapshots(&state, &repository_id, &body.host_id, sysid).await?;
    if unread == 0 && !known_cluster(&state, &repository_id, &body.host_id, sysid).await? {
        return Err(unknown_cluster());
    }
    // a time or a position on a chosen line is met or not by what has been read; the end of the
    // archive, the only line and the first name are not known until all of it has
    let needs_all =
        asked.timeline.is_none() || !matches!(asked.kind, PgPitrKindDto::Time | PgPitrKindDto::Lsn);
    if needs_all && unread > 0 {
        let s = if unread == 1 { "" } else { "s" };
        return Err(refused(
            "pitr_archive_not_read",
            format!(
                "The server has not read {unread} snapshot{s} of this cluster yet, so it can't \
                 tell where the archive ends. Try again in a few minutes."
            ),
        ));
    }
    // before the facts: a batch that arrives between the two is in the facts, and one that stops
    // being usable is still in the list
    let known = known_segments(&state, &repository_id, &body.host_id, sysid).await?;
    let (facts, index) = load_chain(&state, &repository_id, &body.host_id, sysid).await?;
    let seg_size = facts.seg_size;
    let (timeline, target) = (asked.timeline, asked.target);
    let planned = tokio::task::spawn_blocking(move || {
        // held by the computation, which goes on when the client gives up
        let _permit = permit;
        compose(&facts, &index, &known, timeline, &target)
    })
    .await
    .context("planning a restore")??;

    let (major, manifest) = base_manifest(&state, &repository_id, &planned.base, sysid).await?;
    let id = uuid::Uuid::now_v7().to_string();
    let short = short_id(&id).context("a job id has no hex tail")?;
    let directory = format!("{PITR_ROOT}/{short}");
    let plan = planned.plan;
    let port = body.port.unwrap_or(0);
    let wal_bytes = (plan.files.len() as u64).saturating_mul(seg_size);
    let others = other_hosts(&state, &repository_id, &body.host_id, sysid).await?;

    let value = [&asked.time, &asked.lsn, &asked.name]
        .into_iter()
        .find(|v| !v.is_empty())
        .cloned();
    let record = RestoreRecord {
        snapshot_id: planned.base.clone(),
        source_repository_id: repository_id,
        source_host_id: Some(body.host_id.clone()),
        source_hostname,
        items_b64: Vec::new(),
        destination: String::new(),
        in_place: false,
        conflict: conflict_name(ConflictPolicy::Unspecified).to_string(),
        restore_owners: false,
        started_by: auth.actor(),
        image: None,
        guest: None,
        database: None,
        pitr: Some(PgPitrRecord {
            sysid: sysid.to_string(),
            target_kind: asked.kind.as_str().to_owned(),
            target_value: value,
            timeline: plan.timeline,
            accepted_gap: planned.accepted_gap,
            action: match asked.action {
                PgPitrAction::Promote => "promote",
                _ => "pause",
            }
            .to_owned(),
            stop_lsn: plan.stop_lsn.to_string(),
            min_end_lsn: plan.min_end_lsn.to_string(),
            end_lsn: plan.end_lsn.to_string(),
            end_time_ms: plan.end_time_ms,
            directory: directory.clone(),
            port,
            base_time_ms: planned.base_time_ms,
            files: (plan.files.len() + plan.histories.len()) as u64,
            wal_bytes,
            other_hosts: others,
        }),
    };
    // an agent that does not know the target sees no destination and no restore in place,
    // and refuses the job
    let spec = RestoreSpec {
        snapshot_id: planned.base,
        conflict: ConflictPolicy::Unspecified as i32,
        target: Some(SpecTarget::Postgres(PgPitrTarget {
            system_identifier: sysid.to_string(),
            major,
            timeline: plan.timeline,
            kind: asked.kind.proto() as i32,
            time: asked.time,
            lsn: asked.lsn,
            name: asked.name,
            action: asked.action as i32,
            stop_lsn: plan.stop_lsn.to_string(),
            min_end_lsn: plan.min_end_lsn.to_string(),
            directory,
            port: u32::from(port),
            manifest,
            wal_bytes,
        })),
        ..Default::default()
    };
    insert_restore_job_as(
        &state,
        &id,
        target_host_id,
        &spec,
        &record,
        Some(&planned.stored),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(RestoreCreated { job_id: id })))
}
