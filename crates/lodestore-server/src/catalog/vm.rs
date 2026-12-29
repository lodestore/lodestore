//! What the catalog keeps about the snapshots of virtual machines: their
//! disks, as `/config/disks` of the snapshot lists them, their role, and what
//! the verification reads found.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;

use anyhow::Context;
use lodestore_format::check::is_data_error;
use lodestore_format::image::FullReason;
use lodestore_format::index::hex32;
use lodestore_format::index::parse_hex32;
use lodestore_format::reader::Reader;
use lodestore_format::vm::{VerificationResult, VmSnapshot};
use lodestore_proto::agent::v1::JobSpec;
use prost::Message;
use sqlx::Row;

use crate::catalog::open_repository;
use crate::db::now_ms;
use crate::grpc::dispatch::messages::clip;
use crate::jobs::ACTIVE_STATES;
use crate::state::AppState;

pub const VM_ROLE_BACKUP: &str = "backup";
pub const VM_ROLE_VERIFICATION: &str = "verification";

/// The most snapshots one mismatch walks back through.
pub const MAX_CHAIN_STEPS: usize = 10_000;

/// How long a snapshot whose disks could not be read waits before the next attempt.
pub const INGEST_RETRY: Duration = Duration::from_secs(60);
const INGEST_BATCH: i64 = 32;

pub(crate) const FULL: &str = "full";
const MATCHED: &str = "matched";
const MISMATCH: &str = "mismatch";
const PARTIAL: &str = "partial";
const INCONCLUSIVE: &str = "inconclusive";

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
#[cfg(feature = "test-hooks")]
static INGEST_IN_FLIGHT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(feature = "test-hooks")]
static INGEST_PEAK: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(feature = "test-hooks")]
struct IngestGuard;

#[cfg(feature = "test-hooks")]
impl IngestGuard {
    fn enter() -> Self {
        use std::sync::atomic::Ordering::SeqCst;
        let now = INGEST_IN_FLIGHT.fetch_add(1, SeqCst) + 1;
        INGEST_PEAK.fetch_max(now, SeqCst);
        IngestGuard
    }
}

#[cfg(feature = "test-hooks")]
impl Drop for IngestGuard {
    fn drop(&mut self) {
        INGEST_IN_FLIGHT.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub fn ingest_peak() -> usize {
    INGEST_PEAK.load(std::sync::atomic::Ordering::SeqCst)
}

pub async fn ingest_vm_snapshot(
    state: &AppState,
    repository_id: &str,
    snapshot_id: &str,
    job_id: Option<&str>,
) -> anyhow::Result<bool> {
    #[cfg(feature = "test-hooks")]
    let _in_flight = IngestGuard::enter();
    let id = parse_hex32(snapshot_id).context("snapshot id must be 64 hex characters")?;
    let snapshot = hex32(&id);
    let role = job_role(state, job_id).await?;
    let source = open_repository(state, repository_id).await?;
    let mut reader = Reader::open(source.store, source.keys, &source.config)?;
    let vm = match VmSnapshot::open(&mut reader, &id).await {
        Ok(vm) => vm,
        Err(error) if is_data_error(&error) => {
            tracing::warn!(snapshot = snapshot_id, %error, "the snapshot does not open as a virtual machine");
            sqlx::query("DELETE FROM vm_ingest_pending WHERE snapshot_id = $1")
                .bind(&snapshot)
                .execute(&state.db.pool)
                .await?;
            return Ok(false);
        }
        Err(error) => {
            return Err(anyhow::Error::new(error).context("reading the virtual machine snapshot"));
        }
    };
    let mut tx = state.db.begin_write().await?;
    let own = own_row(&mut tx, &snapshot).await?;
    let mut control: HashMap<String, bool> = HashMap::new();
    for check in vm.disks.iter().filter_map(|d| d.verification.as_ref()) {
        let verified = hex32(&check.snapshot);
        if control.contains_key(&verified) {
            continue;
        }
        let ok = match &own {
            Some(own) => is_control_of(&mut tx, own, &snapshot, &verified).await?,
            None => false,
        };
        if !ok {
            tracing::warn!(
                snapshot = snapshot.as_str(),
                verified = verified.as_str(),
                "a verification result names a snapshot that is not a verification read of the same source"
            );
        }
        control.insert(verified, ok);
    }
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
        let verification = disk
            .verification
            .as_ref()
            .filter(|v| control.get(&hex32(&v.snapshot)).copied().unwrap_or(false));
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
        if let Some(own) = &own {
            if let Some(v) = verification.filter(|v| {
                matches!(
                    v.result,
                    VerificationResult::Matched | VerificationResult::Mismatch
                )
            }) {
                let verified = hex32(&v.snapshot);
                let mismatch = v.result == VerificationResult::Mismatch;
                let sighting = (DECIDED, Some(verified.as_str()), mismatch);
                record_sighting(&mut tx, own, &snapshot, &disk.name, sighting).await?;
            }
            if disk.full_reason == Some(FullReason::ParentUnreliable) {
                record_sighting(&mut tx, own, &snapshot, &disk.name, (LOST, None, false)).await?;
            }
        }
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
    apply_verification(&mut tx, &snapshot).await?;
    if let Some(own) = own.filter(|_| role == VM_ROLE_BACKUP) {
        resolve_inconclusive(&mut tx, &own, &snapshot).await?;
    }
    settle_marks(&mut tx).await?;
    sqlx::query("DELETE FROM vm_ingest_pending WHERE snapshot_id = $1")
        .bind(&snapshot)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    if role == VM_ROLE_VERIFICATION
        && let Err(error) = queue_after_verification(state, &snapshot).await
    {
        tracing::warn!(snapshot = snapshot.as_str(), %error, "queueing the run after a verification read failed");
    }
    Ok(true)
}

/// Whether the next run of a source instance is a verification read: some disk has had
/// `verify_every` increments in a row since its last full read, and the newest snapshot of the
/// instance is not itself a verification read. A verification read is a full read of every disk,
/// so it starts the count again. A verification job that failed last is not repeated at once, so
/// that a host that cannot run it still backs up.
///
/// A `planned` run counts planned snapshots only. A verification read adds a second snapshot, so
/// manual runs that brought it closer would push planned snapshots out of `keepLast`.
pub async fn needs_verification(
    state: &AppState,
    repository_id: &str,
    policy: &str,
    source_ref: &str,
    verify_every: u32,
    planned: bool,
) -> anyhow::Result<bool> {
    let newest = sqlx::query(
        "SELECT j.spec FROM snapshots s JOIN jobs j ON j.id = s.job_id \
         WHERE s.repository_id = $1 AND COALESCE(s.policy_name, '') = $2 AND s.source_ref = $3 \
         ORDER BY s.received_at DESC, s.id DESC LIMIT 1",
    )
    .bind(repository_id)
    .bind(policy)
    .bind(source_ref)
    .fetch_optional(&state.db.pool)
    .await?;
    let Some(newest) = newest else {
        return Ok(false);
    };
    let spec: Option<Vec<u8>> = newest.try_get("spec")?;
    if role_of_spec(spec.as_deref()) == VM_ROLE_VERIFICATION {
        return Ok(false);
    }
    let window = i64::from(verify_every.max(1));
    let (counted, same_kind) = if planned {
        (
            "AND COALESCE(s.origin, '') <> 'manual'",
            "origin <> 'manual'",
        )
    } else {
        ("", "origin = 'manual'")
    };
    let newest = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT s.id, j.spec FROM snapshots s JOIN jobs j ON j.id = s.job_id \
         WHERE s.repository_id = $1 AND COALESCE(s.policy_name, '') = $2 AND s.source_ref = $3 \
         {counted} ORDER BY s.received_at DESC, s.id DESC LIMIT $4"
    )))
    .bind(repository_id)
    .bind(policy)
    .bind(source_ref)
    .bind(window)
    .fetch_all(&state.db.pool)
    .await?;
    let mut roles = Vec::with_capacity(newest.len());
    for row in &newest {
        let spec: Option<Vec<u8>> = row.try_get("spec")?;
        roles.push((
            row.try_get::<String, _>("id")?,
            role_of_spec(spec.as_deref()),
        ));
    }
    if roles.len() < verify_every as usize {
        return Ok(false);
    }
    let mut disks: BTreeMap<String, BTreeMap<String, bool>> = BTreeMap::new();
    for row in sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT snapshot_id, disk, read_mode FROM vm_snapshot_disks WHERE snapshot_id IN \
         (SELECT s.id FROM snapshots s JOIN jobs j ON j.id = s.job_id \
          WHERE s.repository_id = $1 AND COALESCE(s.policy_name, '') = $2 AND s.source_ref = $3 \
          {counted} ORDER BY s.received_at DESC, s.id DESC LIMIT $4)"
    )))
    .bind(repository_id)
    .bind(policy)
    .bind(source_ref)
    .bind(window)
    .fetch_all(&state.db.pool)
    .await?
    {
        disks
            .entry(row.try_get("snapshot_id")?)
            .or_default()
            .insert(
                row.try_get("disk")?,
                row.try_get::<String, _>("read_mode")? == FULL,
            );
    }
    // The disks of the newest snapshot the catalog has the disks of.
    let mut run: BTreeMap<&str, (u32, bool)> = roles
        .iter()
        .find_map(|(id, _)| disks.get(id))
        .map(|rows| {
            rows.keys()
                .map(|disk| (disk.as_str(), (0, false)))
                .collect()
        })
        .unwrap_or_default();
    for (id, role) in &roles {
        if *role != VM_ROLE_BACKUP {
            break;
        }
        // An ordinary snapshot whose disks are not recorded yet counts as an increment of each.
        let rows = disks.get(id);
        for (disk, (count, ended)) in &mut run {
            if *ended {
                continue;
            }
            match rows.map(|rows| rows.get(*disk)) {
                None | Some(Some(false)) => *count += 1,
                Some(_) => *ended = true,
            }
        }
    }
    if !run.values().any(|(count, _)| *count >= verify_every) {
        return Ok(false);
    }
    // Of planned and manual runs each looks at its own last job: a manual run in between must
    // not make a planned read that fails repeat, nor a cancelled manual read put it off.
    let last = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT state, spec FROM jobs WHERE source_ref = $1 AND COALESCE(policy_name, '') = $2 \
         AND {same_kind} AND state NOT IN ('queued', 'assigned', 'running') \
         ORDER BY queued_at DESC LIMIT 1"
    )))
    .bind(source_ref)
    .bind(policy)
    .fetch_optional(&state.db.pool)
    .await?;
    Ok(match last {
        Some(row) => {
            let spec: Option<Vec<u8>> = row.try_get("spec")?;
            let state: String = row.try_get("state")?;
            role_of_spec(spec.as_deref()) != VM_ROLE_VERIFICATION
                || matches!(state.as_str(), "succeeded" | "warnings")
        }
        None => true,
    })
}

/// Queues one ordinary run of the instance right after a verification read, so that the result
/// comes from the next backup and not from one a schedule away. Nothing is queued when the read
/// is not the newest snapshot of its instance or the instance has a job waiting or running.
/// The run after a manual read is manual too: its snapshot must not take a planned slot.
pub async fn queue_after_verification(state: &AppState, snapshot_id: &str) -> anyhow::Result<bool> {
    let Some(row) = sqlx::query(
        "SELECT s.repository_id, COALESCE(s.policy_name, '') AS policy, s.source_ref, s.job_id, \
         j.host_id, j.policy_id, j.policy_name, j.spec, j.source_meta_json, j.origin \
         FROM snapshots s JOIN jobs j ON j.id = s.job_id WHERE s.id = $1",
    )
    .bind(snapshot_id)
    .fetch_optional(&state.db.pool)
    .await?
    else {
        return Ok(false);
    };
    let (repository, policy, source_ref): (String, String, String) = (
        row.try_get("repository_id")?,
        row.try_get("policy")?,
        row.try_get("source_ref")?,
    );
    let host_id: String = row.try_get("host_id")?;
    let raw: Vec<u8> = row.try_get("spec")?;
    let Ok(mut spec) = JobSpec::decode(raw.as_slice()) else {
        return Ok(false);
    };
    if !spec.vm_verify || source_ref.is_empty() {
        return Ok(false);
    }
    let newer = sqlx::query(
        "SELECT 1 FROM snapshots n JOIN snapshots f ON f.id = $1 WHERE n.job_id IS NOT NULL \
         AND n.repository_id = $2 AND COALESCE(n.policy_name, '') = $3 AND n.source_ref = $4 \
         AND n.id <> f.id AND (n.received_at > f.received_at \
         OR (n.received_at = f.received_at AND n.id > f.id))",
    )
    .bind(snapshot_id)
    .bind(&repository)
    .bind(&policy)
    .bind(&source_ref)
    .fetch_optional(&state.db.pool)
    .await?
    .is_some();
    if newer {
        return Ok(false);
    }
    let busy = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT 1 FROM jobs WHERE host_id = $1 AND source_ref = $2 \
         AND COALESCE(policy_name, '') = $3 AND state IN ({ACTIVE_STATES})"
    )))
    .bind(&host_id)
    .bind(&source_ref)
    .bind(&policy)
    .fetch_optional(&state.db.pool)
    .await?
    .is_some();
    if busy {
        return Ok(false);
    }
    spec.vm_verify = false;
    spec.instance = None;
    let origin = match row.try_get::<String, _>("origin")?.as_str() {
        "manual" => "manual",
        _ => "schedule",
    };
    let queued = sqlx::query(
        "INSERT INTO jobs (id, host_id, policy_id, policy_name, source, state, spec, queued_at, \
         origin, source_ref, source_meta_json, follow_up) \
         VALUES ($1, $2, $3, $4, 'manual', 'queued', $5, $6, $7, $8, $9, 1) \
         ON CONFLICT DO NOTHING",
    )
    .bind(uuid::Uuid::now_v7().to_string())
    .bind(&host_id)
    .bind(row.try_get::<Option<String>, _>("policy_id")?)
    .bind(row.try_get::<Option<String>, _>("policy_name")?)
    .bind(spec.encode_to_vec())
    .bind(now_ms())
    .bind(origin)
    .bind(&source_ref)
    .bind(row.try_get::<Option<String>, _>("source_meta_json")?)
    .execute(&state.db.pool)
    .await?
    .rows_affected()
        == 1;
    Ok(queued)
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
    sqlx::query("DELETE FROM vm_unreliable_marks WHERE snapshot_id = $1")
        .bind(snapshot_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM vm_ingest_pending WHERE snapshot_id = $1")
        .bind(snapshot_id)
        .execute(&mut *tx)
        .await?;
    Ok(())
}

/// Records the disks of a verified snapshot, or leaves the snapshot to the maintenance loop when
/// the repository cannot be read now. Until its rows exist the result it carries is unknown, so
/// it is retried until it is read or turns out not to be a virtual machine.
pub async fn ingest_or_defer(
    state: &AppState,
    repository_id: &str,
    snapshot_id: &str,
    job_id: Option<&str>,
) -> anyhow::Result<()> {
    let snapshot = parse_hex32(snapshot_id)
        .map(|id| hex32(&id))
        .context("snapshot id must be 64 hex characters")?;
    sqlx::query(
        "INSERT INTO vm_ingest_pending (snapshot_id, repository_id, job_id, retry_at) \
         VALUES ($1, $2, $3, $4) ON CONFLICT (snapshot_id) DO NOTHING",
    )
    .bind(&snapshot)
    .bind(repository_id)
    .bind(job_id)
    .bind(now_ms())
    .execute(&state.db.pool)
    .await?;
    if let Err(error) = ingest_vm_snapshot(state, repository_id, &snapshot, job_id).await {
        defer(state, &snapshot, &error).await?;
    }
    Ok(())
}

async fn defer(state: &AppState, snapshot: &str, error: &anyhow::Error) -> anyhow::Result<()> {
    let error = format!("{error:#}");
    tracing::warn!(snapshot, %error, "recording the disks of a virtual machine failed; it is retried");
    let retry = i64::try_from(INGEST_RETRY.as_millis()).unwrap_or(i64::MAX);
    sqlx::query("UPDATE vm_ingest_pending SET retry_at = $1, error = $2 WHERE snapshot_id = $3")
        .bind(now_ms().saturating_add(retry))
        .bind(clip(&error))
        .bind(snapshot)
        .execute(&state.db.pool)
        .await?;
    Ok(())
}

/// Tries again the snapshots whose disks could not be read, those whose time has come.
pub async fn retry_deferred_ingests(state: &AppState) -> anyhow::Result<()> {
    let due = sqlx::query(
        "SELECT snapshot_id, repository_id, job_id FROM vm_ingest_pending WHERE retry_at <= $1 \
         ORDER BY retry_at, snapshot_id LIMIT $2",
    )
    .bind(now_ms())
    .bind(INGEST_BATCH)
    .fetch_all(&state.db.pool)
    .await?;
    for row in &due {
        let snapshot: String = row.try_get("snapshot_id")?;
        let repository: String = row.try_get("repository_id")?;
        let job: Option<String> = row.try_get("job_id")?;
        if let Err(error) = ingest_vm_snapshot(state, &repository, &snapshot, job.as_deref()).await
        {
            defer(state, &snapshot, &error).await?;
        }
    }
    let mut conn = state.db.pool.acquire().await?;
    settle_marks(&mut conn).await?;
    Ok(())
}

/// Where a snapshot sits: its source instance and when the server received it.
pub struct OwnRow {
    pub repository_id: String,
    pub policy: String,
    pub source_ref: String,
    pub received_at: i64,
    host_id: Option<String>,
    label: Option<String>,
    spec: Option<Vec<u8>>,
}

async fn own_row(
    tx: &mut sqlx::AnyConnection,
    snapshot: &str,
) -> Result<Option<OwnRow>, sqlx::Error> {
    sqlx::query(
        "SELECT s.repository_id, COALESCE(s.policy_name, '') AS policy, s.source_ref, \
         s.received_at, s.host_id, s.source_label, j.spec FROM snapshots s \
         LEFT JOIN jobs j ON j.id = s.job_id WHERE s.id = $1",
    )
    .bind(snapshot)
    .fetch_optional(&mut *tx)
    .await?
    .map(|row| {
        Ok::<_, sqlx::Error>(OwnRow {
            repository_id: row.try_get("repository_id")?,
            policy: row.try_get("policy")?,
            source_ref: row.try_get("source_ref")?,
            received_at: row.try_get("received_at")?,
            host_id: row.try_get("host_id")?,
            label: row.try_get("source_label")?,
            spec: row.try_get("spec")?,
        })
    })
    .transpose()
}

/// A result counts only for a verification read of the same repository, policy and source instance.
async fn is_control_of(
    tx: &mut sqlx::AnyConnection,
    own: &OwnRow,
    snapshot: &str,
    verified: &str,
) -> Result<bool, sqlx::Error> {
    if verified == snapshot {
        return Ok(false);
    }
    Ok(own_row(tx, verified).await?.is_some_and(|f| {
        f.repository_id == own.repository_id
            && f.policy == own.policy
            && f.source_ref == own.source_ref
            && role_of_spec(f.spec.as_deref()) == VM_ROLE_VERIFICATION
    }))
}

/// The result of a verification read, as the first ordinary snapshot after it carries it in its
/// disks: kept on the verification snapshot, and a mismatch marks the chain of that disk.
/// Nothing is deleted and retention does not see any of it.
pub async fn apply_verification(
    tx: &mut sqlx::AnyConnection,
    snapshot_id: &str,
) -> Result<(), sqlx::Error> {
    let rows = sqlx::query(
        "SELECT disk, verification, verification_snapshot FROM vm_snapshot_disks \
         WHERE snapshot_id = $1 AND verification IS NOT NULL ORDER BY position",
    )
    .bind(snapshot_id)
    .fetch_all(&mut *tx)
    .await?;
    let mut by_check: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for row in &rows {
        by_check
            .entry(row.try_get("verification_snapshot")?)
            .or_default()
            .push((row.try_get("disk")?, row.try_get("verification")?));
    }
    let now = now_ms();
    for (verified, results) in by_check {
        let outcome = outcome_of(results.iter().map(|(_, result)| result.as_str()));
        sqlx::query(
            "UPDATE vm_snapshots SET verification_result = $1, verification_checked_at = $2, \
             verification_checked_by = $3 WHERE snapshot_id = $4",
        )
        .bind(outcome)
        .bind(now)
        .bind(snapshot_id)
        .bind(&verified)
        .execute(&mut *tx)
        .await?;
        for (disk, _) in results.iter().filter(|(_, result)| result == MISMATCH) {
            apply_mismatch(tx, snapshot_id, &verified, disk).await?;
        }
    }
    Ok(())
}

/// One result for a verification read from the results of its disks.
fn outcome_of<'a>(results: impl Iterator<Item = &'a str>) -> &'static str {
    let compared: Vec<&str> = results.filter(|r| *r != INCONCLUSIVE).collect();
    if compared.contains(&MISMATCH) {
        MISMATCH
    } else if compared.is_empty() {
        INCONCLUSIVE
    } else if compared.iter().all(|r| *r == MATCHED) {
        MATCHED
    } else {
        PARTIAL
    }
}

/// The ordinary snapshots of a disk's chain of increments before a point of its source instance.
pub struct Chain {
    /// Newest first, with whether the catalog has the disks of each. One that it does not have
    /// yet is kept and the walk goes on past it: it may be an increment.
    pub links: Vec<(String, bool)>,
    /// The full read of the disk the chain starts after.
    pub base: Option<String>,
}

/// Walks the ordinary snapshots of the source instance received before `received_at`, newest
/// first, back to the last full read of `disk`. The parent of an increment is the newest
/// ordinary snapshot, so the chain is the ordinary snapshots in the order they were received;
/// verification reads are not part of it. A snapshot the catalog has no disks of yet takes its
/// role from its job.
pub async fn chain_of(
    conn: &mut sqlx::AnyConnection,
    (repository_id, policy, source_ref): (&str, &str, &str),
    received_at: i64,
    disk: &str,
) -> Result<Chain, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT s.id, d.read_mode, v.role, j.spec FROM snapshots s \
         LEFT JOIN vm_snapshot_disks d ON d.snapshot_id = s.id AND d.disk = $1 \
         LEFT JOIN vm_snapshots v ON v.snapshot_id = s.id \
         LEFT JOIN jobs j ON j.id = s.job_id \
         WHERE s.job_id IS NOT NULL AND s.repository_id = $2 \
         AND COALESCE(s.policy_name, '') = $3 AND s.source_ref = $4 AND s.received_at < $5 \
         ORDER BY s.received_at DESC, s.id DESC LIMIT $6",
    )
    .bind(disk)
    .bind(repository_id)
    .bind(policy)
    .bind(source_ref)
    .bind(received_at)
    .bind(i64::try_from(MAX_CHAIN_STEPS).unwrap_or(i64::MAX))
    .fetch_all(&mut *conn)
    .await?;
    if rows.len() >= MAX_CHAIN_STEPS {
        tracing::warn!(
            source_ref,
            disk,
            "a chain of increments is longer than the walk"
        );
    }
    let mut chain = Chain {
        links: Vec::new(),
        base: None,
    };
    for row in &rows {
        let recorded: Option<String> = row.try_get("role")?;
        let spec: Option<Vec<u8>> = row.try_get("spec")?;
        let role = recorded
            .as_deref()
            .unwrap_or_else(|| role_of_spec(spec.as_deref()));
        if role != VM_ROLE_BACKUP {
            continue;
        }
        let id: String = row.try_get("id")?;
        match row.try_get::<Option<String>, _>("read_mode")?.as_deref() {
            Some(FULL) => {
                chain.base = Some(id);
                break;
            }
            Some(_) => chain.links.push((id, true)),
            None if recorded.is_none() => chain.links.push((id, false)),
            None => {}
        }
    }
    Ok(chain)
}

/// Marks `disk` unreliable in `snapshot_id` and in every earlier ordinary snapshot of its source
/// instance back to the last full read of that disk, which the mismatch does not touch. A
/// snapshot of the chain whose disks are not recorded yet gets a mark that its rows take on
/// when they are written.
pub async fn apply_mismatch(
    tx: &mut sqlx::AnyConnection,
    snapshot_id: &str,
    verified: &str,
    disk: &str,
) -> Result<(), sqlx::Error> {
    let Some(own) = own_row(tx, snapshot_id).await? else {
        return Ok(());
    };
    let instance = (
        own.repository_id.as_str(),
        own.policy.as_str(),
        own.source_ref.as_str(),
    );
    let chain = chain_of(tx, instance, own.received_at, disk).await?;
    let now = now_ms();
    let own_link = (snapshot_id.to_owned(), true);
    for (id, recorded) in std::iter::once(own_link).chain(chain.links) {
        let sql = if recorded {
            "UPDATE vm_snapshot_disks SET unreliable = 1, \
             unreliable_at = COALESCE(unreliable_at, $1), unreliable_verification_id = $2 \
             WHERE snapshot_id = $3 AND disk = $4"
        } else {
            "INSERT INTO vm_unreliable_marks (marked_at, verification_id, snapshot_id, disk) \
             VALUES ($1, $2, $3, $4) ON CONFLICT (snapshot_id, disk) DO NOTHING"
        };
        sqlx::query(sql)
            .bind(now)
            .bind(verified)
            .bind(&id)
            .bind(disk)
            .execute(&mut *tx)
            .await?;
    }
    Ok(())
}

/// Moves the marks of snapshots whose disks are now recorded onto their rows. A disk read in full
/// is not part of any chain and keeps no mark.
pub async fn settle_marks(conn: &mut sqlx::AnyConnection) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE vm_snapshot_disks SET unreliable = 1, \
         unreliable_at = COALESCE(unreliable_at, (SELECT m.marked_at FROM vm_unreliable_marks m \
         WHERE m.snapshot_id = vm_snapshot_disks.snapshot_id AND m.disk = vm_snapshot_disks.disk)), \
         unreliable_verification_id = COALESCE(unreliable_verification_id, \
         (SELECT m.verification_id FROM vm_unreliable_marks m \
         WHERE m.snapshot_id = vm_snapshot_disks.snapshot_id AND m.disk = vm_snapshot_disks.disk)) \
         WHERE read_mode <> 'full' AND EXISTS (SELECT 1 FROM vm_unreliable_marks m \
         WHERE m.snapshot_id = vm_snapshot_disks.snapshot_id AND m.disk = vm_snapshot_disks.disk)",
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "DELETE FROM vm_unreliable_marks WHERE snapshot_id IN (SELECT snapshot_id FROM vm_snapshots)",
    )
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// A verification read that no result came for, once an ordinary snapshot newer than it is
/// recorded, will not get one: the comparison is over and its result is `inconclusive`.
pub async fn resolve_inconclusive(
    tx: &mut sqlx::AnyConnection,
    own: &OwnRow,
    snapshot_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE vm_snapshots SET verification_result = $1, verification_checked_at = $2, \
         verification_checked_by = $3 WHERE verification_result IS NULL AND role = $4 \
         AND snapshot_id <> $3 AND snapshot_id IN (SELECT id FROM snapshots \
         WHERE repository_id = $5 AND COALESCE(policy_name, '') = $6 AND source_ref = $7 \
         AND received_at < $8)",
    )
    .bind(INCONCLUSIVE)
    .bind(now_ms())
    .bind(snapshot_id)
    .bind(VM_ROLE_VERIFICATION)
    .bind(&own.repository_id)
    .bind(&own.policy)
    .bind(&own.source_ref)
    .bind(own.received_at)
    .execute(&mut *tx)
    .await?;
    Ok(())
}

/// The disks of one source instance whose increments are wrong, for the alert of the instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MismatchFinding {
    /// The host of the snapshot that showed the finding; it may be revoked by now.
    pub host_id: String,
    pub policy: String,
    pub source_ref: String,
    pub label: Option<String>,
    pub disks: Vec<String>,
    /// Snapshots marked unreliable by the verification reads behind the finding; absent when
    /// the server saw no mismatch.
    pub unreliable: Option<u64>,
}

/// Repository, policy and source key.
type Instance = (String, String, String);
type Disks = BTreeMap<(Instance, String), Sighting>;

/// The newest snapshot of a disk of one kind.
struct Sighting {
    received_at: i64,
    host_id: Option<String>,
    label: Option<String>,
    verified: Option<String>,
    mismatch: bool,
}

/// A verification decided the disk: `matched` or `mismatch`.
const DECIDED: &str = "decided";
/// The agent read the disk in full because its parent was unreliable.
const LOST: &str = "lost";

/// Keeps the newest snapshot of each disk of a source instance that a verification decided or
/// that was read in full for an unreliable parent. The alert follows these rows and not the
/// snapshots, so retention, which forgets the snapshots, never closes it.
async fn record_sighting(
    tx: &mut sqlx::AnyConnection,
    own: &OwnRow,
    snapshot: &str,
    disk: &str,
    (kind, verified, mismatch): (&str, Option<&str>, bool),
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO vm_disk_sightings (repository_id, policy, source_ref, disk, kind, \
         snapshot_id, received_at, host_id, label, verified, mismatch) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
         ON CONFLICT (repository_id, policy, source_ref, disk, kind) DO UPDATE SET \
         snapshot_id = excluded.snapshot_id, received_at = excluded.received_at, \
         host_id = excluded.host_id, label = excluded.label, verified = excluded.verified, \
         mismatch = excluded.mismatch \
         WHERE vm_disk_sightings.received_at < excluded.received_at \
         OR (vm_disk_sightings.received_at = excluded.received_at \
         AND vm_disk_sightings.snapshot_id <= excluded.snapshot_id)",
    )
    .bind(&own.repository_id)
    .bind(&own.policy)
    .bind(&own.source_ref)
    .bind(disk)
    .bind(kind)
    .bind(snapshot)
    .bind(own.received_at)
    .bind(&own.host_id)
    .bind(&own.label)
    .bind(verified)
    .bind(i64::from(mismatch))
    .execute(&mut *tx)
    .await?;
    Ok(())
}

async fn sightings(state: &AppState, kind: &str) -> anyhow::Result<Disks> {
    let rows = sqlx::query(
        "SELECT repository_id, policy, source_ref, disk, received_at, host_id, label, verified, \
         mismatch FROM vm_disk_sightings WHERE kind = $1",
    )
    .bind(kind)
    .fetch_all(&state.db.pool)
    .await?;
    let mut newest = Disks::new();
    for row in &rows {
        let instance = (
            row.try_get("repository_id")?,
            row.try_get("policy")?,
            row.try_get("source_ref")?,
        );
        newest.insert(
            (instance, row.try_get("disk")?),
            Sighting {
                received_at: row.try_get("received_at")?,
                host_id: row.try_get("host_id")?,
                label: row.try_get("label")?,
                verified: row.try_get("verified")?,
                mismatch: row.try_get::<i64, _>("mismatch")? != 0,
            },
        );
    }
    Ok(newest)
}

/// Disks that the agent read in full because their parent was unreliable, while the server saw
/// no mismatch for them: the result was lost on the way and only the agent knew. A disk counts
/// until a verification newer than that read decides it.
async fn unreliable_without_mismatch(state: &AppState, decided: &Disks) -> anyhow::Result<Disks> {
    let mut lost = sightings(state, LOST).await?;
    lost.retain(|key, read| {
        decided
            .get(key)
            .is_none_or(|d| !d.mismatch && d.received_at < read.received_at)
    });
    Ok(lost)
}

#[derive(Default)]
struct Group {
    disks: BTreeSet<String>,
    host_id: Option<String>,
    label: Option<String>,
    seen_at: i64,
    verified: BTreeSet<String>,
    mismatch: bool,
}

impl Group {
    fn add(&mut self, disk: &str, sighting: &Sighting) {
        self.disks.insert(disk.to_owned());
        if sighting.mismatch {
            self.verified.extend(sighting.verified.clone());
        }
        let newer = sighting.received_at >= self.seen_at;
        if (sighting.mismatch && !self.mismatch) || (sighting.mismatch == self.mismatch && newer) {
            self.host_id = sighting.host_id.clone();
            self.label = sighting.label.clone();
            self.seen_at = sighting.received_at;
            self.mismatch = sighting.mismatch;
        }
    }
}

/// What the alert `incremental_mismatch` follows: per policy and source key, whatever host or
/// repository the snapshots came from, the disks whose latest decided verification found a
/// mismatch, and those whose unreliable parent has no result. A `partial` or `inconclusive`
/// verification decides nothing, so it neither opens nor closes.
pub async fn mismatch_findings(state: &AppState) -> anyhow::Result<Vec<MismatchFinding>> {
    let decided = sightings(state, DECIDED).await?;
    let lost = unreliable_without_mismatch(state, &decided).await?;
    let marked: HashMap<String, u64> = sqlx::query(
        "SELECT m.verified, COUNT(DISTINCT m.snapshot_id) AS n FROM \
         (SELECT unreliable_verification_id AS verified, snapshot_id FROM vm_snapshot_disks \
          WHERE unreliable = 1 AND unreliable_verification_id IS NOT NULL \
          UNION SELECT verification_id AS verified, snapshot_id FROM vm_unreliable_marks) m \
         GROUP BY m.verified",
    )
    .fetch_all(&state.db.pool)
    .await?
    .iter()
    .map(|row| {
        Ok::<_, sqlx::Error>((
            row.try_get("verified")?,
            u64::try_from(row.try_get::<i64, _>("n")?).unwrap_or(0),
        ))
    })
    .collect::<Result<_, _>>()?;
    let mut groups: BTreeMap<(String, String), Group> = BTreeMap::new();
    for (((_, policy, source_ref), disk), sighting) in
        decided.iter().filter(|(_, s)| s.mismatch).chain(&lost)
    {
        groups
            .entry((policy.clone(), source_ref.clone()))
            .or_default()
            .add(disk, sighting);
    }
    Ok(groups
        .into_iter()
        .filter_map(|((policy, source_ref), group)| {
            Some(MismatchFinding {
                host_id: group.host_id?,
                policy,
                source_ref,
                label: group.label,
                disks: group.disks.into_iter().collect(),
                unreliable: group
                    .mismatch
                    .then(|| group.verified.iter().filter_map(|v| marked.get(v)).sum()),
            })
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outcome_follows_the_compared_disks() {
        let of = |results: &[&str]| outcome_of(results.iter().copied());
        assert_eq!(of(&["matched", "mismatch"]), MISMATCH);
        assert_eq!(of(&["matched", "inconclusive"]), MATCHED);
        assert_eq!(of(&["matched", "partial"]), PARTIAL);
        assert_eq!(of(&["inconclusive", "inconclusive"]), INCONCLUSIVE);
        assert_eq!(of(&[]), INCONCLUSIVE);
    }
}
