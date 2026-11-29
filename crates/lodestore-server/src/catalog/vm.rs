//! What the catalog keeps about the snapshots of virtual machines: their
//! disks, as `/config/disks` of the snapshot lists them, and their role.

use anyhow::Context;
use lodestore_format::index::hex32;
use lodestore_format::index::parse_hex32;
use lodestore_format::reader::Reader;
use lodestore_format::vm::VmSnapshot;
use lodestore_proto::agent::v1::JobSpec;
use prost::Message;
use sqlx::Row;

use crate::catalog::open_repository;
use crate::state::AppState;

pub const VM_ROLE_BACKUP: &str = "backup";
pub const VM_ROLE_VERIFICATION: &str = "verification";

/// The role a job's spec gives the snapshot it writes. A spec that does not
/// decode is an ordinary backup: the role only ever narrows what a snapshot may be.
pub fn role_of_spec(spec: Option<&[u8]>) -> &'static str {
    match spec.map(JobSpec::decode) {
        Some(Ok(spec)) if spec.vm_verify => VM_ROLE_VERIFICATION,
        _ => VM_ROLE_BACKUP,
    }
}

async fn job_role(state: &AppState, job_id: Option<&str>) -> anyhow::Result<&'static str> {
    let Some(job_id) = job_id else {
        return Ok(VM_ROLE_BACKUP);
    };
    let spec: Option<Vec<u8>> = sqlx::query("SELECT spec FROM jobs WHERE id = $1")
        .bind(job_id)
        .fetch_optional(&state.db.pool)
        .await?
        .map(|row| row.try_get("spec"))
        .transpose()?;
    Ok(role_of_spec(spec.as_deref()))
}

/// Reads the snapshot with the keys of the server and records its disks.
/// `false` when it does not open as a virtual machine; no rows are written then.
/// Running it again refreshes the rows and keeps what later checks marked.
pub async fn ingest_vm_snapshot(
    state: &AppState,
    repository_id: &str,
    snapshot_id: &str,
    job_id: Option<&str>,
) -> anyhow::Result<bool> {
    let id = parse_hex32(snapshot_id).context("snapshot id must be 64 hex characters")?;
    let role = job_role(state, job_id).await?;
    let source = open_repository(state, repository_id).await?;
    let mut reader = Reader::open(source.store, source.keys, &source.config)?;
    let vm = match VmSnapshot::open(&mut reader, &id).await {
        Ok(vm) => vm,
        Err(error) => {
            tracing::warn!(snapshot = snapshot_id, %error, "the snapshot does not open as a virtual machine");
            return Ok(false);
        }
    };
    let snapshot = hex32(&id);
    let mut tx = state.db.pool.begin().await?;
    sqlx::query(
        "INSERT INTO vm_snapshots (snapshot_id, role, vm_mode, fs_freeze) \
         VALUES ($1, $2, $3, $4) ON CONFLICT (snapshot_id) DO UPDATE SET \
         role = excluded.role, vm_mode = excluded.vm_mode, fs_freeze = excluded.fs_freeze",
    )
    .bind(&snapshot)
    .bind(role)
    .bind(vm.meta.mode.as_str())
    .bind(vm.meta.fs_freeze.as_str())
    .execute(&mut *tx)
    .await?;
    let mut names = Vec::with_capacity(vm.disks.len());
    for (position, disk) in vm.disks.iter().enumerate() {
        names.push(disk.name.as_str());
        let verification = disk.verification.as_ref();
        sqlx::query(
            "INSERT INTO vm_snapshot_disks (snapshot_id, disk, position, size_bytes, read_mode, \
             full_reason, bytes_read, bytes_new, verification, verification_snapshot, checked, \
             total) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
             ON CONFLICT (snapshot_id, disk) DO UPDATE SET position = excluded.position, \
             size_bytes = excluded.size_bytes, read_mode = excluded.read_mode, \
             full_reason = excluded.full_reason, bytes_read = excluded.bytes_read, \
             bytes_new = excluded.bytes_new, verification = excluded.verification, \
             verification_snapshot = excluded.verification_snapshot, \
             checked = excluded.checked, total = excluded.total",
        )
        .bind(&snapshot)
        .bind(&disk.name)
        .bind(i64::try_from(position)?)
        .bind(i64::try_from(disk.size)?)
        .bind(disk.read_mode.as_str())
        .bind(disk.full_reason.map(|r| r.as_str()))
        .bind(i64::try_from(disk.bytes_read)?)
        .bind(i64::try_from(disk.bytes_new)?)
        .bind(verification.map(|v| v.result.as_str()))
        .bind(verification.map(|v| hex32(&v.snapshot)))
        .bind(verification.map(|v| i64::try_from(v.checked)).transpose()?)
        .bind(verification.map(|v| i64::try_from(v.total)).transpose()?)
        .execute(&mut *tx)
        .await?;
    }
    for row in sqlx::query("SELECT disk FROM vm_snapshot_disks WHERE snapshot_id = $1")
        .bind(&snapshot)
        .fetch_all(&mut *tx)
        .await?
    {
        let disk: String = row.try_get("disk")?;
        if !names.contains(&disk.as_str()) {
            sqlx::query("DELETE FROM vm_snapshot_disks WHERE snapshot_id = $1 AND disk = $2")
                .bind(&snapshot)
                .bind(&disk)
                .execute(&mut *tx)
                .await?;
        }
    }
    tx.commit().await?;
    Ok(true)
}

/// Drops the rows of a snapshot; callers run it in the transaction that deletes the snapshot.
pub async fn delete_vm_rows(
    tx: &mut sqlx::AnyConnection,
    snapshot_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM vm_snapshot_disks WHERE snapshot_id = $1")
        .bind(snapshot_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM vm_snapshots WHERE snapshot_id = $1")
        .bind(snapshot_id)
        .execute(&mut *tx)
        .await?;
    Ok(())
}
