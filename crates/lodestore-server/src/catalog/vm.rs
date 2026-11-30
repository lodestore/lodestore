//! What the catalog keeps about the snapshots of virtual machines: their
//! disks, as `/config/disks` of the snapshot lists them, their role, and what
//! the verification reads found.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use anyhow::Context;
use lodestore_format::index::hex32;
use lodestore_format::index::parse_hex32;
use lodestore_format::reader::Reader;
use lodestore_format::vm::VmSnapshot;
use lodestore_proto::agent::v1::JobSpec;
use prost::Message;
use sqlx::Row;

use crate::catalog::open_repository;
use crate::db::now_ms;
use crate::jobs::ACTIVE_STATES;
use crate::state::AppState;

pub const VM_ROLE_BACKUP: &str = "backup";
pub const VM_ROLE_VERIFICATION: &str = "verification";

/// The most snapshots one mismatch walks back through.
pub const MAX_CHAIN_STEPS: usize = 10_000;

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
pub async fn needs_verification(
    state: &AppState,
    repository_id: &str,
    policy: &str,
    source_ref: &str,
    verify_every: u32,
) -> anyhow::Result<bool> {
    let window = i64::from(verify_every.max(1));
    let newest = sqlx::query(
        "SELECT s.id, j.spec FROM snapshots s JOIN jobs j ON j.id = s.job_id \
         WHERE s.repository_id = $1 AND COALESCE(s.policy_name, '') = $2 AND s.source_ref = $3 \
         ORDER BY s.received_at DESC, s.id DESC LIMIT $4",
    )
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
    if roles.len() < verify_every as usize
        || roles
            .first()
            .is_none_or(|(_, role)| *role == VM_ROLE_VERIFICATION)
    {
        return Ok(false);
    }
    let mut disks: BTreeMap<String, BTreeMap<String, bool>> = BTreeMap::new();
    for row in sqlx::query(
        "SELECT snapshot_id, disk, read_mode FROM vm_snapshot_disks WHERE snapshot_id IN \
         (SELECT s.id FROM snapshots s JOIN jobs j ON j.id = s.job_id \
          WHERE s.repository_id = $1 AND COALESCE(s.policy_name, '') = $2 AND s.source_ref = $3 \
          ORDER BY s.received_at DESC, s.id DESC LIMIT $4)",
    )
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
    let mut run: BTreeMap<&str, (u32, bool)> = BTreeMap::new();
    for (position, (id, role)) in roles.iter().enumerate() {
        let Some(rows) = disks.get(id).filter(|_| *role == VM_ROLE_BACKUP) else {
            break;
        };
        if position == 0 {
            run.extend(rows.keys().map(|disk| (disk.as_str(), (0, false))));
        }
        for (disk, (count, ended)) in &mut run {
            if *ended {
                continue;
            }
            match rows.get(*disk) {
                Some(false) => *count += 1,
                _ => *ended = true,
            }
        }
    }
    if !run.values().any(|(count, _)| *count >= verify_every) {
        return Ok(false);
    }
    let last = sqlx::query(
        "SELECT state, spec FROM jobs WHERE source_ref = $1 AND COALESCE(policy_name, '') = $2 \
         AND state NOT IN ('queued', 'assigned', 'running') ORDER BY queued_at DESC LIMIT 1",
    )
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
pub async fn queue_after_verification(state: &AppState, snapshot_id: &str) -> anyhow::Result<bool> {
    let Some(row) = sqlx::query(
        "SELECT s.repository_id, COALESCE(s.policy_name, '') AS policy, s.source_ref, s.job_id, \
         j.host_id, j.policy_id, j.policy_name, j.spec, j.source_meta_json \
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
    let queued = sqlx::query(
        "INSERT INTO jobs (id, host_id, policy_id, policy_name, source, state, spec, queued_at, \
         origin, source_ref, source_meta_json) \
         VALUES ($1, $2, $3, $4, 'manual', 'queued', $5, $6, 'schedule', $7, $8) \
         ON CONFLICT DO NOTHING",
    )
    .bind(uuid::Uuid::now_v7().to_string())
    .bind(&host_id)
    .bind(row.try_get::<Option<String>, _>("policy_id")?)
    .bind(row.try_get::<Option<String>, _>("policy_name")?)
    .bind(spec.encode_to_vec())
    .bind(now_ms())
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
    Ok(())
}

/// Where a snapshot sits: its source instance and when the server received it.
pub struct OwnRow {
    pub repository_id: String,
    pub policy: String,
    pub source_ref: String,
    pub received_at: i64,
    spec: Option<Vec<u8>>,
}

async fn own_row(
    tx: &mut sqlx::AnyConnection,
    snapshot: &str,
) -> Result<Option<OwnRow>, sqlx::Error> {
    sqlx::query(
        "SELECT s.repository_id, COALESCE(s.policy_name, '') AS policy, s.source_ref, \
         s.received_at, j.spec FROM snapshots s LEFT JOIN jobs j ON j.id = s.job_id \
         WHERE s.id = $1",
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

/// Marks `disk` unreliable in `snapshot_id` and in every earlier ordinary snapshot of its source
/// instance back to the last full read of that disk, which the mismatch does not touch. The
/// parent of an increment is the newest ordinary snapshot, so the chain is the ordinary
/// snapshots in the order they were received; verification reads are not part of it.
pub async fn apply_mismatch(
    tx: &mut sqlx::AnyConnection,
    snapshot_id: &str,
    verified: &str,
    disk: &str,
) -> Result<(), sqlx::Error> {
    let Some(own) = own_row(tx, snapshot_id).await? else {
        return Ok(());
    };
    let chain = sqlx::query(
        "SELECT d.snapshot_id, d.read_mode FROM vm_snapshot_disks d \
         JOIN vm_snapshots v ON v.snapshot_id = d.snapshot_id \
         JOIN snapshots s ON s.id = d.snapshot_id \
         WHERE d.disk = $1 AND v.role = $2 AND s.repository_id = $3 \
         AND COALESCE(s.policy_name, '') = $4 AND s.source_ref = $5 AND s.received_at < $6 \
         ORDER BY s.received_at DESC, s.id DESC LIMIT $7",
    )
    .bind(disk)
    .bind(VM_ROLE_BACKUP)
    .bind(&own.repository_id)
    .bind(&own.policy)
    .bind(&own.source_ref)
    .bind(own.received_at)
    .bind(i64::try_from(MAX_CHAIN_STEPS).unwrap_or(i64::MAX))
    .fetch_all(&mut *tx)
    .await?;
    let mut marked = vec![snapshot_id.to_owned()];
    for row in &chain {
        if row.try_get::<String, _>("read_mode")? == FULL {
            break;
        }
        marked.push(row.try_get("snapshot_id")?);
    }
    if chain.len() >= MAX_CHAIN_STEPS {
        tracing::warn!(
            snapshot = snapshot_id,
            disk,
            "a mismatch chain is longer than the walk"
        );
    }
    let now = now_ms();
    for id in marked {
        sqlx::query(
            "UPDATE vm_snapshot_disks SET unreliable = 1, \
             unreliable_at = COALESCE(unreliable_at, $1), unreliable_verification_id = $2 \
             WHERE snapshot_id = $3 AND disk = $4",
        )
        .bind(now)
        .bind(verified)
        .bind(&id)
        .bind(disk)
        .execute(&mut *tx)
        .await?;
    }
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

/// The newest snapshot of a disk that a query picked.
struct Sighting {
    received_at: i64,
    host_id: Option<String>,
    label: Option<String>,
    verified: Option<String>,
    mismatch: bool,
}

macro_rules! sighting_sql {
    ($filter:expr) => {
        concat!(
            "SELECT s.repository_id, COALESCE(s.policy_name, '') AS policy, s.source_ref, \
             s.source_label, s.host_id, s.received_at, d.disk, d.verification, \
             d.verification_snapshot FROM vm_snapshot_disks d \
             JOIN snapshots s ON s.id = d.snapshot_id WHERE ",
            $filter,
            " ORDER BY s.received_at, s.id"
        )
    };
}

const DECIDED: &str = sighting_sql!("d.verification IN ('matched', 'mismatch')");
const LOST: &str = sighting_sql!("d.full_reason = 'parent_unreliable'");

async fn sightings(state: &AppState, sql: &'static str) -> anyhow::Result<Disks> {
    let rows = sqlx::query(sql).fetch_all(&state.db.pool).await?;
    let mut newest = Disks::new();
    for row in &rows {
        let instance = (
            row.try_get("repository_id")?,
            row.try_get("policy")?,
            row.try_get("source_ref")?,
        );
        let result: Option<String> = row.try_get("verification")?;
        newest.insert(
            (instance, row.try_get("disk")?),
            Sighting {
                received_at: row.try_get("received_at")?,
                host_id: row.try_get("host_id")?,
                label: row.try_get("source_label")?,
                verified: row.try_get("verification_snapshot")?,
                mismatch: result.as_deref() == Some(MISMATCH),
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

/// What the alert `incremental_mismatch` follows: per source instance, the disks whose latest
/// decided verification found a mismatch, and those whose unreliable parent has no result. A
/// `partial` or `inconclusive` verification decides nothing, so it neither opens nor closes.
pub async fn mismatch_findings(state: &AppState) -> anyhow::Result<Vec<MismatchFinding>> {
    let decided = sightings(state, DECIDED).await?;
    let lost = unreliable_without_mismatch(state, &decided).await?;
    let marked: HashMap<String, u64> = sqlx::query(
        "SELECT unreliable_verification_id AS verified, COUNT(DISTINCT snapshot_id) AS n \
         FROM vm_snapshot_disks WHERE unreliable = 1 AND unreliable_verification_id IS NOT NULL \
         GROUP BY unreliable_verification_id",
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
    let mut groups: BTreeMap<Instance, Group> = BTreeMap::new();
    for ((instance, disk), sighting) in decided.iter().filter(|(_, s)| s.mismatch).chain(&lost) {
        groups
            .entry(instance.clone())
            .or_default()
            .add(disk, sighting);
    }
    Ok(groups
        .into_iter()
        .filter_map(|((_, policy, source_ref), group)| {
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
