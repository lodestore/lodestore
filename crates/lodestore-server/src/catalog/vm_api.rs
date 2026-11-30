//! What the snapshot page shows of a virtual machine snapshot: how each disk was read, what the
//! verification reads found, and the snapshots to restore when a disk may miss writes.

use axum::Json;
use axum::extract::{Path, State};
use lodestore_format::Error as FormatError;
use lodestore_format::guest_config::parse_property;
use lodestore_format::index::{hex32, parse_hex32};
use lodestore_format::source;
use lodestore_format::vm::VmSnapshot;
use serde::Serialize;
use sqlx::Row;
use utoipa::ToSchema;

use super::vm::{FULL, VM_ROLE_BACKUP, chain_of};
use crate::auth::tokens::{Scoped, SnapshotsRead};
use crate::browse::tree::{read_error, reader};
use crate::error::{ApiError, ErrorBody};
use crate::state::AppState;

/// A snapshot of the catalog, by id and time.
#[derive(Serialize, ToSchema)]
pub struct SnapshotRef {
    pub id: String,
    /// When the snapshot was taken, in milliseconds.
    pub time: i64,
}

/// The result of a verification read and how much of the disk it compared.
#[derive(Serialize, ToSchema)]
pub struct VmVerification {
    /// `matched`, `mismatch`, `partial` or `inconclusive`.
    pub result: String,
    /// Chunks the comparison covered.
    pub checked: u64,
    /// Chunks of the compared disks; `result` says nothing about the ones beyond `checked`.
    pub total: u64,
    /// The snapshot on the other side of the comparison: the ordinary snapshot that carried the
    /// result for a verification read, the verification read for an ordinary snapshot.
    pub against_id: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct VmDiskFacts {
    /// The device name, like `scsi0`.
    pub name: String,
    pub size_bytes: u64,
    /// The storage the configuration puts the disk on; null when it does not list the disk.
    pub storage: Option<String>,
    /// `incremental` or `full`.
    pub mode: String,
    /// The snapshot an incremental disk was read against: the ordinary snapshot before this one
    /// that the catalog still has. Null for a full read.
    pub parent_id: Option<String>,
    pub parent_time: Option<i64>,
    /// Why the disk was read in full, as the agent recorded it.
    pub full_reason: Option<String>,
    pub bytes_read: u64,
    pub bytes_new: u64,
    /// A verification read marked this disk of this snapshot as possibly missing writes.
    pub unreliable: bool,
    /// What this snapshot found when it compared the disk with a verification read.
    pub verification: Option<VmVerification>,
}

/// A disk that may miss writes, and the snapshots that do not.
#[derive(Serialize, ToSchema)]
pub struct VmUnreliable {
    pub disk: String,
    /// When the server marked the disk, in milliseconds.
    pub found_at: i64,
    /// The full read the marked chain of the disk starts after; null when retention forgot it.
    pub from_id: Option<String>,
    pub from_time: Option<i64>,
    /// How many snapshots of the disk the same verification read marked.
    pub marked: u64,
    /// The verification read and the full read the chain starts after, whichever the catalog
    /// still has, oldest first. Empty when retention forgot both.
    pub safe: Vec<SnapshotRef>,
}

#[derive(Serialize, ToSchema)]
pub struct VmFacts {
    pub vmid: Option<u32>,
    pub name: Option<String>,
    pub hostname: String,
    /// `snapshot` or `stop`.
    pub mode: String,
    /// `frozen`, `failed`, `disabled` (freeze switched off in the VM options), `no_agent` or `stopped` (a stop-mode backup, nothing to freeze).
    pub fs_freeze: String,
    /// `backup` or `verification`; null when the catalog has no rows for the snapshot.
    pub role: Option<String>,
    /// For a verification read: the result its comparison with the next ordinary snapshot gave.
    pub verification: Option<VmVerification>,
    /// The catalog has the disks of the snapshot. False for a snapshot older than the rows.
    pub recorded: bool,
    pub read_bytes: u64,
    pub size_bytes: u64,
    pub disks: Vec<VmDiskFacts>,
    /// The first disk marked as possibly missing writes.
    pub unreliable: Option<VmUnreliable>,
}

struct Position {
    repository_id: String,
    policy: String,
    source_ref: String,
    received_at: i64,
}

fn count(row: &sqlx::any::AnyRow, column: &str) -> Result<u64, sqlx::Error> {
    row.try_get::<i64, _>(column).map(|n| n.max(0) as u64)
}

/// The storage of a disk: the part of its volume id before the colon, from the configuration of
/// the guest outside any snapshot section.
fn storage_of(config: &str, disk: &str) -> Option<String> {
    let value = config
        .lines()
        .take_while(|line| !line.starts_with('['))
        .find_map(|line| line.strip_prefix(disk)?.strip_prefix(':'))?;
    let props = parse_property(value.trim(), Some("file"))?;
    let (storage, _) = props.get("file")?.split_once(':')?;
    Some(storage.to_owned())
}

async fn snapshot_time(state: &AppState, id: &str) -> Result<Option<i64>, ApiError> {
    Ok(sqlx::query("SELECT time_ms FROM snapshots WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db.pool)
        .await?
        .map(|row| row.try_get("time_ms"))
        .transpose()?)
}

/// The ordinary snapshot an increment of the source instance was read against.
async fn parent_of(state: &AppState, at: &Position) -> Result<Option<(String, i64)>, ApiError> {
    Ok(sqlx::query(
        "SELECT s.id, s.time_ms FROM snapshots s JOIN vm_snapshots v ON v.snapshot_id = s.id \
         WHERE v.role = $1 AND s.repository_id = $2 AND COALESCE(s.policy_name, '') = $3 \
         AND s.source_ref = $4 AND s.received_at < $5 \
         ORDER BY s.received_at DESC, s.id DESC LIMIT 1",
    )
    .bind(VM_ROLE_BACKUP)
    .bind(&at.repository_id)
    .bind(&at.policy)
    .bind(&at.source_ref)
    .bind(at.received_at)
    .fetch_optional(&state.db.pool)
    .await?
    .map(|row| Ok::<_, sqlx::Error>((row.try_get("id")?, row.try_get("time_ms")?)))
    .transpose()?)
}

/// The full read a disk's chain of increments before `at` starts after. The walk is the one
/// that marks the chain, so the base is never marked itself.
async fn chain_base(
    state: &AppState,
    at: &Position,
    disk: &str,
) -> Result<Option<SnapshotRef>, ApiError> {
    let mut conn = state.db.pool.acquire().await?;
    let instance = (
        at.repository_id.as_str(),
        at.policy.as_str(),
        at.source_ref.as_str(),
    );
    let chain = chain_of(&mut conn, instance, at.received_at, disk).await?;
    drop(conn);
    let Some(id) = chain.base else {
        return Ok(None);
    };
    Ok(snapshot_time(state, &id)
        .await?
        .map(|time| SnapshotRef { id, time }))
}

async fn unreliable_of(
    state: &AppState,
    at: &Position,
    snapshot_id: &str,
    row: &sqlx::any::AnyRow,
) -> Result<VmUnreliable, ApiError> {
    let disk: String = row.try_get("disk")?;
    let found_by: Option<String> = row.try_get("unreliable_verification_id")?;
    let base = chain_base(state, at, &disk).await?;
    let marked = match &found_by {
        Some(found_by) => count(
            &sqlx::query(
                "SELECT COUNT(DISTINCT m.snapshot_id) AS n FROM \
                 (SELECT snapshot_id FROM vm_snapshot_disks WHERE disk = $1 AND unreliable = 1 \
                  AND unreliable_verification_id = $2 UNION SELECT snapshot_id \
                  FROM vm_unreliable_marks WHERE disk = $1 AND verification_id = $2) m",
            )
            .bind(&disk)
            .bind(found_by)
            .fetch_one(&state.db.pool)
            .await?,
            "n",
        )?,
        None => 1,
    };
    let mut safe = Vec::new();
    for id in found_by.iter().chain(base.as_ref().map(|b| &b.id)) {
        if id != snapshot_id
            && !safe.iter().any(|s: &SnapshotRef| &s.id == id)
            && let Some(time) = snapshot_time(state, id).await?
        {
            safe.push(SnapshotRef {
                id: id.clone(),
                time,
            });
        }
    }
    safe.sort_by_key(|s| s.time);
    Ok(VmUnreliable {
        disk,
        found_at: row.try_get::<Option<i64>, _>("unreliable_at")?.unwrap_or(0),
        from_id: base.as_ref().map(|b| b.id.clone()),
        from_time: base.map(|b| b.time),
        marked,
        safe,
    })
}

#[utoipa::path(
    get,
    tag = "Restore",
    summary = "How the disks of a virtual machine snapshot were read",
    description = "The mode of each disk, why a disk was read in full, what the verification reads found and, for a disk that may miss writes, the snapshots that do not. The configuration of the virtual machine is not returned, only the storage of each disk.",
    security(("session" = []), ("bearer" = ["snapshots:read"])),
    path = "/api/v1/restore/snapshots/{id}/vm",
    params(("id" = String, Path, description = "Snapshot id")),
    responses(
        (status = 200, description = "The virtual machine snapshot and its disks", body = VmFacts),
        (status = 404, description = "Unknown snapshot, or gone from storage", body = ErrorBody),
        (status = 422, description = "`restore_snapshot_not_vm`: the snapshot is not of a virtual machine; `guest_config_unreadable`: the snapshot cannot be read", body = ErrorBody),
        (status = 502, description = "The repository storage is unavailable", body = ErrorBody),
    )
)]
pub async fn vm_facts(
    State(state): State<AppState>,
    _auth: Scoped<SnapshotsRead>,
    Path(id): Path<String>,
) -> Result<Json<VmFacts>, ApiError> {
    let unknown = || ApiError::NotFound("The snapshot was not found.".into());
    let raw = parse_hex32(&id).ok_or_else(unknown)?;
    let id = hex32(&raw);
    let row = sqlx::query(
        "SELECT s.repository_id, s.source_type, s.source_ref, s.received_at, \
         COALESCE(s.policy_name, '') AS policy, COALESCE(a.hostname, s.hostname) AS hostname \
         FROM snapshots s LEFT JOIN agents a ON a.id = s.host_id WHERE s.id = $1",
    )
    .bind(&id)
    .fetch_optional(&state.db.pool)
    .await?
    .ok_or_else(unknown)?;
    if row.try_get::<String, _>("source_type")? != "proxmox-vm" {
        return Err(ApiError::Unprocessable(
            "restore_snapshot_not_vm",
            "This snapshot is not of a Proxmox VE virtual machine.".into(),
        ));
    }
    let at = Position {
        repository_id: row.try_get("repository_id")?,
        policy: row.try_get("policy")?,
        source_ref: row.try_get("source_ref")?,
        received_at: row.try_get("received_at")?,
    };
    let hostname: String = row.try_get("hostname")?;

    let unreadable = |error: FormatError| match error {
        FormatError::Corrupt { .. } => ApiError::Unprocessable(
            "guest_config_unreadable",
            format!("The virtual machine snapshot cannot be read: {error}."),
        ),
        other => read_error(other),
    };
    let mut repository = reader(&state, &at.repository_id)
        .await
        .map_err(read_error)?;
    let vm = VmSnapshot::open(&mut repository, &raw)
        .await
        .map_err(unreadable)?;
    let manifest = repository.snapshot(&raw).await.map_err(read_error)?;
    let (_, meta) = source::decode(manifest.source.as_ref()).map_err(unreadable)?;

    let head = sqlx::query(
        "SELECT role, verification_result, verification_checked_by FROM vm_snapshots \
         WHERE snapshot_id = $1",
    )
    .bind(&id)
    .fetch_optional(&state.db.pool)
    .await?;
    let role: Option<String> = head.as_ref().map(|h| h.try_get("role")).transpose()?;
    let rows = sqlx::query(
        "SELECT disk, size_bytes, read_mode, full_reason, bytes_read, bytes_new, verification, \
         verification_snapshot, checked, total, unreliable, unreliable_at, \
         unreliable_verification_id FROM vm_snapshot_disks WHERE snapshot_id = $1 \
         ORDER BY position",
    )
    .bind(&id)
    .fetch_all(&state.db.pool)
    .await?;

    let verification = match &head {
        Some(head) => match head.try_get::<Option<String>, _>("verification_result")? {
            Some(result) => {
                let by: Option<String> = head.try_get("verification_checked_by")?;
                let covered = sqlx::query(
                    "SELECT CAST(COALESCE(SUM(checked), 0) AS BIGINT) AS checked, \
                     CAST(COALESCE(SUM(total), 0) AS BIGINT) AS total FROM vm_snapshot_disks \
                     WHERE snapshot_id = $1 AND verification_snapshot = $2 \
                     AND verification <> 'inconclusive'",
                )
                .bind(by.as_deref().unwrap_or_default())
                .bind(&id)
                .fetch_one(&state.db.pool)
                .await?;
                Some(VmVerification {
                    result,
                    checked: count(&covered, "checked")?,
                    total: count(&covered, "total")?,
                    against_id: by,
                })
            }
            None => None,
        },
        None => None,
    };

    let parent = if role.as_deref() == Some(VM_ROLE_BACKUP) {
        parent_of(&state, &at).await?
    } else {
        None
    };
    let mut disks = Vec::with_capacity(rows.len());
    let mut unreliable = None;
    for row in &rows {
        let name: String = row.try_get("disk")?;
        let mode: String = row.try_get("read_mode")?;
        let marked = row.try_get::<i64, _>("unreliable")? != 0;
        if marked && unreliable.is_none() {
            unreliable = Some(unreliable_of(&state, &at, &id, row).await?);
        }
        let own = row
            .try_get::<Option<String>, _>("verification")?
            .map(|result| {
                Ok::<_, sqlx::Error>(VmVerification {
                    result,
                    checked: row
                        .try_get::<Option<i64>, _>("checked")?
                        .map_or(0, |n| n.max(0) as u64),
                    total: row
                        .try_get::<Option<i64>, _>("total")?
                        .map_or(0, |n| n.max(0) as u64),
                    against_id: row.try_get("verification_snapshot")?,
                })
            })
            .transpose()?;
        let incremental = mode != FULL;
        disks.push(VmDiskFacts {
            storage: storage_of(&vm.config, &name),
            name,
            size_bytes: count(row, "size_bytes")?,
            parent_id: parent.as_ref().filter(|_| incremental).map(|p| p.0.clone()),
            parent_time: parent.as_ref().filter(|_| incremental).map(|p| p.1),
            mode,
            full_reason: row.try_get("full_reason")?,
            bytes_read: count(row, "bytes_read")?,
            bytes_new: count(row, "bytes_new")?,
            unreliable: marked,
            verification: own,
        });
    }
    if unreliable.is_none()
        && let Some(mark) = sqlx::query(
            "SELECT disk, verification_id AS unreliable_verification_id, \
             marked_at AS unreliable_at FROM vm_unreliable_marks WHERE snapshot_id = $1 \
             ORDER BY disk LIMIT 1",
        )
        .bind(&id)
        .fetch_optional(&state.db.pool)
        .await?
    {
        unreliable = Some(unreliable_of(&state, &at, &id, &mark).await?);
    }
    Ok(Json(VmFacts {
        vmid: meta.get("vmid").and_then(|v| v.parse().ok()),
        name: meta.get("name").cloned(),
        hostname,
        mode: vm.meta.mode.as_str().to_owned(),
        fs_freeze: vm.meta.fs_freeze.as_str().to_owned(),
        role,
        verification,
        recorded: !rows.is_empty(),
        read_bytes: disks.iter().map(|d| d.bytes_read).sum(),
        size_bytes: disks.iter().map(|d| d.size_bytes).sum(),
        disks,
        unreliable,
    }))
}

#[cfg(test)]
mod tests {
    use super::storage_of;

    #[test]
    fn storage_comes_from_the_volume_of_the_disk() {
        let config = "memory: 2048\nscsi0: local-lvm:vm-100-disk-0,size=10G\n\
                      virtio1: cephpool:vm-100-disk-1\nide2: none,media=cdrom\n\
                      sata0: /dev/sdb,size=1G\n\n[snap]\nscsi0: other:vm-100-disk-9\n";
        assert_eq!(storage_of(config, "scsi0").as_deref(), Some("local-lvm"));
        assert_eq!(storage_of(config, "virtio1").as_deref(), Some("cephpool"));
        assert_eq!(storage_of(config, "ide2"), None);
        assert_eq!(storage_of(config, "sata0"), None);
        assert_eq!(storage_of(config, "scsi1"), None);
        assert_eq!(storage_of(config, "scsi"), None);
    }
}
