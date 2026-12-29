use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Path, State};
use lodestore_format::index::{hex32, parse_hex32};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use lodestore_format::source::SourceType;
use lodestore_policy::retention::Rule;
use lodestore_policy::{BackupPolicy, Retention, Schedule, validate};

use super::retention::{PlanItem, plan_policy};
use super::wal_retention::WalUnknown;
use super::{SNAPSHOT_COLUMNS, SnapshotItem, item_from_row};
use crate::audit;
use crate::auth::tokens::{PoliciesRead, Scoped, SnapshotsDelete};
use crate::db::now_ms;
use crate::error::{ApiError, ErrorBody};
use crate::state::AppState;

const AUTOMATIC_MARK: &str = "anomaly";
const REASON_MAX_CHARS: usize = 200;
const PREVIEW_LIMIT: usize = 200;
const ZONE_ONLY_CRON: &str = "0 0 * * *";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    FilesDrop,
    BytesDrop,
    ChangedSpike,
    AddedSpike,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AnomalyReasonDto {
    pub kind: AnomalyKind,
    pub pct: u32,
    pub from: u64,
    pub to: u64,
    pub factor: f64,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SuspicionDto {
    pub automatic: bool,
    pub reasons: Vec<AnomalyReasonDto>,
    pub note: Option<String>,
    pub marked_by: String,
    pub marked_at: i64,
}

pub(crate) fn suspicion_from_row(
    row: &sqlx::any::AnyRow,
) -> Result<Option<SuspicionDto>, ApiError> {
    if row.try_get::<i64, _>("suspicious")? == 0 {
        return Ok(None);
    }
    let marked_by = row
        .try_get::<Option<String>, _>("suspicious_by")?
        .unwrap_or_default();
    let reasons = row
        .try_get::<Option<String>, _>("anomaly_json")?
        .and_then(|json| serde_json::from_str(&json).ok())
        .unwrap_or_default();
    Ok(Some(SuspicionDto {
        automatic: marked_by == AUTOMATIC_MARK,
        reasons,
        note: row.try_get("suspicious_reason")?,
        marked_by,
        marked_at: row.try_get::<Option<i64>, _>("suspicious_at")?.unwrap_or(0),
    }))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct SetSuspiciousRequest {
    pub suspicious: bool,
    pub reason: String,
}

#[utoipa::path(
    put,
    tag = "Snapshots",
    summary = "Mark a snapshot as suspicious or clear the mark",
    security(("session" = [], "csrf" = []), ("bearer" = ["snapshots:delete"])),
    path = "/api/v1/snapshots/{id}/suspicious",
    params(("id" = String, Path, description = "Snapshot id")),
    request_body = SetSuspiciousRequest,
    responses(
        (status = 200, description = "The snapshot with its new mark", body = SnapshotItem),
        (status = 403, description = "The token needs the snapshots:delete scope; a session needs its password entered in the last 15 minutes (code step_up_required)", body = ErrorBody),
        (status = 404, description = "Unknown snapshot", body = ErrorBody),
        (status = 422, description = "The reason is empty or too long", body = ErrorBody),
    )
)]
pub async fn set_suspicious(
    State(state): State<AppState>,
    auth: Scoped<SnapshotsDelete>,
    Path(id): Path<String>,
    Json(req): Json<SetSuspiciousRequest>,
) -> Result<Json<SnapshotItem>, ApiError> {
    auth.require_step_up()?;
    let unknown = || ApiError::NotFound("snapshot not found".into());
    let reason = req.reason.trim();
    if reason.is_empty() || reason.chars().count() > REASON_MAX_CHARS {
        return Err(ApiError::Validation("Enter a reason.".into()));
    }
    let id = hex32(&parse_hex32(&id).ok_or_else(unknown)?);
    let sql = if req.suspicious {
        "UPDATE snapshots SET suspicious = 1, suspicious_by = $1, suspicious_reason = $2, \
         suspicious_at = $3 WHERE id = $4"
    } else {
        "UPDATE snapshots SET suspicious = 0, suspicious_cleared_by = $1, \
         suspicious_cleared_reason = $2, suspicious_cleared_at = $3 \
         WHERE id = $4 AND suspicious = 1"
    };
    let mut tx = state.db.begin_write().await?;
    let was: i64 = sqlx::query_scalar("SELECT suspicious FROM snapshots WHERE id = $1")
        .bind(&id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(unknown)?;
    sqlx::query(sql)
        .bind(auth.actor())
        .bind(reason)
        .bind(now_ms())
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    audit::change(
        "suspicious",
        Some((was != 0).into()),
        Some(req.suspicious.into()),
    );
    audit::commit(tx).await?;
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {SNAPSHOT_COLUMNS} FROM snapshots WHERE id = $1"
    )))
    .bind(&id)
    .fetch_optional(&state.db.pool)
    .await?
    .ok_or_else(unknown)?;
    Ok(Json(item_from_row(&row)?))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct RetentionPreviewRequest {
    pub retention: Retention,
    pub timezone: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PreviewSnapshot {
    pub id: String,
    pub time: i64,
    pub received_at: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct HostRetentionPreview {
    pub host_id: String,
    pub hostname: String,
    pub total: u64,
    pub forget: u64,
    pub snapshots: Vec<PreviewSnapshot>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct InstanceRetentionPreview {
    pub host_id: String,
    pub hostname: String,
    pub source_type: String,
    pub source_label: Option<String>,
    pub forget: u64,
    pub keep: u64,
    pub snapshots: Vec<PreviewSnapshot>,
}

/// Why a base backup holds the WAL of its cluster; the first that applies, in this order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum WalHeldReason {
    /// The storage refused to delete it.
    StorageRefused,
    /// Another policy made it.
    OtherPolicy,
    Suspicious,
    Unverified,
    /// It can't restore and stays until it is deleted.
    Broken,
    WaitingWal,
    /// It does not restore on the timeline of the recovery window and stays until it is deleted.
    OldTimeline,
    /// A point-in-time restore reads it.
    Restoring,
    /// It was run by hand.
    Manual,
    /// The rules keep it.
    Rule,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WalHolder {
    /// The snapshot id of the base backup.
    pub id: String,
    /// The time of the base backup, in Unix milliseconds.
    pub time: i64,
    pub reason: WalHeldReason,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct WalRetentionPreview {
    pub host_id: String,
    pub hostname: String,
    /// `postgres-cluster/<system identifier>`.
    pub source_ref: String,
    /// The label of the newest base backup of the cluster among the snapshots of the policy; `null` without one.
    pub source_label: Option<String>,
    /// WAL batches that stay.
    pub keep: u64,
    /// WAL batches no base backup needs once the snapshots the rules release are gone.
    pub forget: u64,
    /// How many of `forget` the next pass takes; later passes take the rest.
    pub next_pass: u64,
    /// The time of the base backup in `held_by`, in Unix milliseconds: the WAL from there on stays.
    pub since: Option<i64>,
    /// The base backup that holds the WAL. With `unknown` also `null`, the cluster has no base backup and nothing of it is forgotten on its own.
    pub held_by: Option<WalHolder>,
    /// Why the server is not sure what WAL the cluster needs; nothing of it is forgotten then.
    pub unknown: Option<WalUnknown>,
    /// The snapshot that makes the server not sure.
    pub unknown_snapshot: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RetentionPreview {
    /// Snapshots the rules look at; PostgreSQL WAL batches are counted in `wal` only, as in `forget`, `hosts`, `instances` and `multi_instance`.
    pub total: u64,
    pub forget: u64,
    /// Snapshots no rule keeps that stay only because the two newest complete
    /// snapshots of each host are never forgotten.
    pub floor: u64,
    pub suspicious: u64,
    pub truncated: u64,
    pub hosts: Vec<HostRetentionPreview>,
    /// Some host of the policy has more than one source instance.
    pub multi_instance: bool,
    /// Every source instance with something to forget, sorted by snapshots to forget, then by label.
    pub instances: Vec<InstanceRetentionPreview>,
    /// Snapshots left out of the instance lists, which share a limit of 200.
    pub instances_truncated: u64,
    /// The WAL of each PostgreSQL cluster of the hosts, as of the last catalog sync.
    pub wal: Vec<WalRetentionPreview>,
}

#[utoipa::path(
    post,
    tag = "Policies",
    summary = "Preview what retention rules would forget",
    security(("session" = [], "csrf" = []), ("bearer" = ["policies:read"])),
    path = "/api/v1/policies/{name}/retention-preview",
    params(("name" = String, Path, description = "Policy name")),
    request_body = RetentionPreviewRequest,
    responses(
        (status = 200, description = "Snapshots the rules would forget, per host", body = RetentionPreview),
        (status = 404, description = "Unknown policy", body = ErrorBody),
        (status = 422, description = "The rules are not valid", body = ErrorBody),
    )
)]
pub async fn retention_preview(
    State(state): State<AppState>,
    _auth: Scoped<PoliciesRead>,
    Path(name): Path<String>,
    Json(req): Json<RetentionPreviewRequest>,
) -> Result<Json<RetentionPreview>, ApiError> {
    let row = sqlx::query("SELECT spec_json FROM policies WHERE name = $1")
        .bind(&name)
        .fetch_optional(&state.db.pool)
        .await?
        .ok_or_else(|| ApiError::NotFound("policy not found".into()))?;
    let mut policy: BackupPolicy = serde_json::from_str(&row.try_get::<String, _>("spec_json")?)
        .map_err(|e| ApiError::Internal(e.into()))?;
    if let Some(timezone) = req.timezone {
        policy
            .spec
            .schedule
            .get_or_insert_with(|| Schedule {
                cron: ZONE_ONLY_CRON.into(),
                timezone: None,
                jitter: None,
                catch_up_window: None,
            })
            .timezone = Some(timezone);
    }
    policy.spec.retention = Some(req.retention);
    if let Some(problem) = validate(&policy).into_iter().next() {
        return Err(ApiError::Validation(problem.message));
    }
    let rules = policy.spec.retention.clone().unwrap_or_default();
    let plan = plan_policy(&state, &policy, &rules).await?;

    let mut preview = RetentionPreview {
        total: 0,
        forget: 0,
        floor: 0,
        suspicious: 0,
        truncated: 0,
        hosts: Vec::new(),
        multi_instance: false,
        instances: Vec::new(),
        instances_truncated: 0,
        wal: plan
            .wal
            .into_iter()
            .map(|s| WalRetentionPreview {
                host_id: s.host_id,
                hostname: s.hostname,
                source_ref: s.source_ref,
                source_label: s.source_label,
                keep: s.keep,
                forget: s.forget,
                next_pass: s.next_pass,
                since: s.holder.as_ref().map(|h| h.time),
                held_by: s.holder,
                unknown: s.unknown,
                unknown_snapshot: s.unknown_snapshot,
            })
            .collect(),
    };
    let mut room = PREVIEW_LIMIT;
    let mut grouped: Vec<(String, InstanceRetentionPreview)> = Vec::new();
    for mut host in plan.hosts {
        // the number of WAL batches would hide the share of base backups that go
        host.items
            .retain(|i| i.source_type != SourceType::PostgresWal.as_str());
        if host.items.is_empty() {
            continue;
        }
        let mut by_ref: BTreeMap<&str, Vec<&PlanItem>> = BTreeMap::new();
        for item in &host.items {
            by_ref
                .entry(item.source_ref.as_str())
                .or_default()
                .push(item);
        }
        preview.multi_instance |= by_ref.len() > 1;
        for (source_ref, items) in by_ref {
            let mut doomed: Vec<_> = items.iter().filter(|i| !i.keep).collect();
            if doomed.is_empty() {
                continue;
            }
            doomed.sort_by(|a, b| {
                b.received_at_ms
                    .cmp(&a.received_at_ms)
                    .then_with(|| a.id.cmp(&b.id))
            });
            grouped.push((
                source_ref.to_owned(),
                InstanceRetentionPreview {
                    host_id: host.host_id.clone(),
                    hostname: host.hostname.clone(),
                    source_type: items[0].source_type.clone(),
                    source_label: items[0].source_label.clone(),
                    forget: doomed.len() as u64,
                    keep: items.iter().filter(|i| i.keep).count() as u64,
                    snapshots: doomed
                        .into_iter()
                        .map(|i| PreviewSnapshot {
                            id: i.id.clone(),
                            time: i.time_ms,
                            received_at: i.received_at_ms,
                        })
                        .collect(),
                },
            ));
        }
        let mut doomed: Vec<_> = host.items.iter().filter(|i| !i.keep).collect();
        doomed.sort_by(|a, b| {
            b.received_at_ms
                .cmp(&a.received_at_ms)
                .then_with(|| a.id.cmp(&b.id))
        });
        let shown = doomed.len().min(room);
        room -= shown;
        preview.total += host.items.len() as u64;
        preview.forget += doomed.len() as u64;
        preview.truncated += (doomed.len() - shown) as u64;
        preview.floor += host
            .items
            .iter()
            .filter(|i| i.reasons == [Rule::Floor])
            .count() as u64;
        preview.suspicious += host.items.iter().filter(|i| i.suspicious).count() as u64;
        preview.hosts.push(HostRetentionPreview {
            host_id: host.host_id,
            hostname: host.hostname,
            total: host.items.len() as u64,
            forget: doomed.len() as u64,
            snapshots: doomed
                .into_iter()
                .take(shown)
                .map(|i| PreviewSnapshot {
                    id: i.id.clone(),
                    time: i.time_ms,
                    received_at: i.received_at_ms,
                })
                .collect(),
        });
    }
    grouped.sort_by(|(ra, a), (rb, b)| {
        let name = |i: &InstanceRetentionPreview| {
            i.source_label
                .clone()
                .unwrap_or_else(|| i.source_type.clone())
        };
        b.forget
            .cmp(&a.forget)
            .then_with(|| name(a).cmp(&name(b)))
            .then_with(|| ra.cmp(rb))
    });
    let mut instance_room = PREVIEW_LIMIT;
    for (_, mut instance) in grouped {
        let shown = instance.snapshots.len().min(instance_room);
        instance_room -= shown;
        preview.instances_truncated += (instance.snapshots.len() - shown) as u64;
        instance.snapshots.truncate(shown);
        preview.instances.push(instance);
    }
    Ok(Json(preview))
}

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(set_suspicious))
        .routes(routes!(retention_preview))
}
