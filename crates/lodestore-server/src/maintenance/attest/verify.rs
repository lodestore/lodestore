//! Opens the bytes of every new backup on the server. A snapshot counts as
//! verified only when it resolves through shards whose frames the server
//! opened itself; being attested never skips that (an upgrade signs whatever
//! sat in the bucket at the time).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use anyhow::Context;
use lodestore_format::attest::{put_attestation, read_attestations_complete, seal_provenance};
use lodestore_format::check::is_data_error;
use lodestore_format::crypto::{BlobId, Entropy};
use lodestore_format::index::{
    MAX_SHARD_SIZE, fetch_shard_bytes, hex32, index_object_key, open_shard, parse_hex32,
};
use lodestore_format::keys::ReadKeys;
use lodestore_format::pb;
use lodestore_format::snapshot::{MAX_SNAPSHOT_SIZE, open_snapshot, snapshot_object_key};
use lodestore_format::source::{self, Meta, SourceKey};
use lodestore_format::store::{
    BlobError, BlobStore, Metered, READ_BUDGET_REACHED, ReadBudget, read_bounded,
};
use lodestore_format::verify_snapshot::{snapshot_index_refs, verify_pass};
use lodestore_policy::format_size;
use sqlx::Row;
use tokio::sync::RwLock;

use super::memo::DbMemo;
use super::{ensure_provenance_backfilled, ensure_upgraded, record_distrusted};
use crate::catalog::retention::{after_backup, append_event};
use crate::catalog::{self, JobLink, open_repository, pg_chain};
use crate::db::now_ms;
use crate::grpc::dispatch::messages::clip;
use crate::state::AppState;

pub const VERIFICATION_FAILED: &str = "verification_failed";
pub const VERIFICATION_READ_LIMIT: &str = "verification_read_limit";
const UNCLAIMED: &str = "the snapshot does not name the host that reported it";
const SOURCE_MISMATCH: &str = "the snapshot names another source than its job";
pub const VERIFY_RETRY_WINDOW: Duration = Duration::from_secs(3600);
pub const VERIFY_BACKOFF_MIN: Duration = Duration::from_secs(15);
pub const VERIFY_BACKOFF_MAX: Duration = Duration::from_secs(600);

fn backoff_ms(pause: Duration) -> i64 {
    i64::try_from(pause.as_millis()).unwrap_or(i64::MAX)
}

#[derive(Default)]
pub struct RepoLocks {
    /// Held shared by a verification and exclusively by a cleanup while it deletes shards and
    /// packs of this repository. A verification resolves through the verified shards it loaded
    /// first; a sweep in between would remove shards whose replacements that set does not know
    /// yet. Entries are never removed: two holders of one repository must share one lock.
    pub sweep: RwLock<()>,
    /// Held by a consolidation of the attestations from loading the revoked shards until the
    /// objects it read are deleted, and by every write of a distrusted shard: a shard revoked
    /// in between would be written back into the summary. A holder never waits for `sweep`.
    pub attest: tokio::sync::Mutex<()>,
    /// A forget of a base backup holds it shared from its look at the restores to the end of the
    /// delete; queueing a point-in-time restore holds it alone, so a base is either seen as in
    /// use or already gone.
    pub bases: RwLock<()>,
}

static LOCKS: LazyLock<Mutex<HashMap<String, Arc<RepoLocks>>>> = LazyLock::new(Mutex::default);

pub fn repo_locks(repository_id: &str) -> Arc<RepoLocks> {
    LOCKS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry(repository_id.to_owned())
        .or_default()
        .clone()
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Verified,
    Failed(String),
    Retry(String),
}

struct Target {
    snapshot_id: String,
    host_id: String,
    repository_id: String,
    source_ref: String,
    source_meta_json: Option<String>,
}

fn classify(error: &lodestore_format::Error) -> Verdict {
    if is_data_error(error) {
        Verdict::Failed(error.to_string())
    } else {
        Verdict::Retry(error.to_string())
    }
}

pub async fn verify_then_retain(state: AppState, job_id: String) {
    if let Err(error) = run_one(&state, &job_id).await {
        tracing::warn!(%job_id, error = %format!("{error:#}"), "verifying a backup failed");
    }
}

/// Waits for or runs the verification of the snapshot of `job_id` and answers
/// with its outcome. A verification already running is waited for, not repeated.
/// `Retry` when the deadline passes first or the check has to be tried again. A check this
/// call started runs to its end after the deadline; dropping it would leave the job `running`.
pub async fn verify_now(state: &AppState, job_id: &str, deadline: Duration) -> Verdict {
    let end = tokio::time::Instant::now() + deadline;
    let mut ran = false;
    loop {
        let current = match verify_state_of(state, job_id).await {
            Ok(current) => current,
            Err(error) => return Verdict::Retry(format!("{error:#}")),
        };
        match current.as_deref() {
            Some("verified") => return Verdict::Verified,
            Some("failed") => return Verdict::Failed(VERIFICATION_FAILED.into()),
            Some("pending") if !ran => {
                ran = true;
                let handle = tokio::spawn({
                    let (state, job_id) = (state.clone(), job_id.to_owned());
                    async move { run_one(&state, &job_id).await }
                });
                match tokio::time::timeout_at(end, handle).await {
                    Ok(Ok(Ok(()))) => {}
                    Ok(Ok(Err(error))) => return Verdict::Retry(format!("{error:#}")),
                    Ok(Err(error)) => return Verdict::Retry(error.to_string()),
                    Err(_) => {
                        return Verdict::Retry("the verification did not finish in time".into());
                    }
                }
                continue;
            }
            Some("pending") => return Verdict::Retry("the verification will be retried".into()),
            Some("running") => {}
            _ => return Verdict::Retry("the backup has no verification to wait for".into()),
        }
        if tokio::time::Instant::now() >= end {
            return Verdict::Retry("the verification did not finish in time".into());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn verify_state_of(state: &AppState, job_id: &str) -> anyhow::Result<Option<String>> {
    Ok(sqlx::query("SELECT verify_state FROM jobs WHERE id = $1")
        .bind(job_id)
        .fetch_optional(&state.db.pool)
        .await?
        .map(|row| row.try_get("verify_state"))
        .transpose()?
        .flatten())
}

/// The disks of a verified virtual machine snapshot go into the catalog. When the repository
/// cannot be read now, the snapshot waits for the maintenance loop; the verdict stays as it is.
async fn record_vm_disks(state: &AppState, job_id: &str, target: &Target) -> anyhow::Result<()> {
    let is_vm = SourceKey::parse(&target.source_ref)
        .is_ok_and(|key| key.kind() == source::SourceType::ProxmoxVm);
    if !is_vm {
        return Ok(());
    }
    catalog::vm::ingest_or_defer(
        state,
        &target.repository_id,
        &target.snapshot_id,
        Some(job_id),
    )
    .await
}

async fn run_one(state: &AppState, job_id: &str) -> anyhow::Result<()> {
    let claimed = sqlx::query(
        "UPDATE jobs SET verify_state = 'running' WHERE id = $1 AND verify_state = 'pending'",
    )
    .bind(job_id)
    .execute(&state.db.pool)
    .await?
    .rows_affected();
    if claimed == 0 {
        let unchecked = sqlx::query("SELECT 1 FROM jobs WHERE id = $1 AND verify_state IS NULL")
            .bind(job_id)
            .fetch_optional(&state.db.pool)
            .await?
            .is_some();
        if unchecked {
            after_backup(state, job_id).await?;
        }
        return Ok(());
    }
    let Some(target) = load_target(state, job_id).await? else {
        set_verify_state(state, job_id, None).await?;
        return Ok(());
    };
    let budget = Arc::new(ReadBudget::new(state.config.verify.max_read_bytes));
    let (verdict, slot) = {
        let locks = repo_locks(&target.repository_id);
        let _sweep = locks.sweep.read().await;
        let slot = state
            .verify_slots
            .clone()
            .acquire_owned()
            .await
            .context("the verification slots are closed")?;
        (verify_job(state, job_id, &target, &budget).await, slot)
    };
    if budget.exceeded() && !matches!(verdict, Ok(Verdict::Failed(_))) {
        let message = format!(
            "The server stopped verifying this backup after reading {} of the {} that \
             verify.max_read_gb in server.yaml allows. Its snapshot is not verified and may \
             not restore. Raise verify.max_read_gb if a backup is that large, then run the \
             backup again.",
            format_size(budget.used()),
            format_size(budget.limit()),
        );
        return fail_with(
            state,
            job_id,
            &target.snapshot_id,
            VERIFICATION_READ_LIMIT,
            &message,
        )
        .await;
    }
    match verdict {
        Ok(Verdict::Verified) => {
            // The snapshot first: a job left `running` is checked again after a restart.
            mark_verified(
                state,
                &target.snapshot_id,
                &target.repository_id,
                now_ms(),
                "server",
            )
            .await?;
            record_vm_disks(state, job_id, &target).await?;
            set_verify_state(state, job_id, Some("verified")).await?;
            drop(slot);
            after_backup(state, job_id).await
        }
        Ok(Verdict::Failed(reason)) => {
            fail_verification(state, job_id, &target.snapshot_id, &reason).await
        }
        Ok(Verdict::Retry(error)) => retry_or_give_up(state, job_id, &target, &error).await,
        Err(error) => retry_or_give_up(state, job_id, &target, &format!("{error:#}")).await,
    }
}

async fn load_target(state: &AppState, job_id: &str) -> anyhow::Result<Option<Target>> {
    let Some(row) = sqlx::query(
        "SELECT j.snapshot_id, j.host_id, j.source_ref, j.source_meta_json, a.repository_id \
         FROM jobs j JOIN agents a ON a.id = j.host_id WHERE j.id = $1",
    )
    .bind(job_id)
    .fetch_optional(&state.db.pool)
    .await?
    else {
        return Ok(None);
    };
    let Some(snapshot_id) = row.try_get::<Option<String>, _>("snapshot_id")? else {
        return Ok(None);
    };
    Ok(Some(Target {
        snapshot_id,
        host_id: row.try_get("host_id")?,
        repository_id: row.try_get("repository_id")?,
        source_ref: row.try_get("source_ref")?,
        source_meta_json: row.try_get("source_meta_json")?,
    }))
}

pub async fn mark_verified(
    state: &AppState,
    snapshot_id: &str,
    repository_id: &str,
    at_ms: i64,
    by: &str,
) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE snapshots SET verified_at = $1, verified_by = $2 WHERE id = $3 AND repository_id = $4",
    )
    .bind(at_ms)
    .bind(by)
    .bind(snapshot_id)
    .bind(repository_id)
    .execute(&state.db.pool)
    .await?;
    Ok(())
}

pub(super) fn timestamp_ms(at_ms: i64) -> pb::Timestamp {
    pb::Timestamp {
        seconds: at_ms.div_euclid(1000),
        nanos: u32::try_from(at_ms.rem_euclid(1000) * 1_000_000).unwrap_or(0),
    }
}

/// Host and job come from the session's own rows; nothing is read from the manifest.
/// The source comes from the job row too; the manifest's claim is only checked.
async fn provenance_record(
    state: &AppState,
    job_id: &str,
    target: &Target,
    (key, meta): (&SourceKey, &Meta),
    snapshot: &BlobId,
    verified_at_ms: i64,
) -> anyhow::Result<pb::ProvenanceRecord> {
    let hostname: String = sqlx::query("SELECT hostname FROM agents WHERE id = $1")
        .bind(&target.host_id)
        .fetch_one(&state.db.pool)
        .await?
        .try_get("hostname")?;
    Ok(pb::ProvenanceRecord {
        snapshot_id: snapshot.to_vec(),
        host_id: target.host_id.clone(),
        hostname,
        job_id: job_id.to_string(),
        verified_at: Some(timestamp_ms(verified_at_ms)),
        source: source::encode(key, meta)?,
    })
}

async fn set_verify_state(
    state: &AppState,
    job_id: &str,
    value: Option<&str>,
) -> anyhow::Result<()> {
    sqlx::query("UPDATE jobs SET verify_state = $1 WHERE id = $2 AND verify_state = 'running'")
        .bind(value)
        .bind(job_id)
        .execute(&state.db.pool)
        .await?;
    Ok(())
}

async fn ensure_catalog_row(
    state: &AppState,
    job_id: &str,
    target: &Target,
) -> anyhow::Result<Option<Verdict>> {
    let link = JobLink {
        job_id,
        host_id: &target.host_id,
    };
    match catalog::ingest_snapshot(
        state,
        &target.repository_id,
        &target.snapshot_id,
        Some(link),
    )
    .await
    {
        Ok(_) => Ok(None),
        Err(error) if error.is::<catalog::LinkRefused>() => {
            Ok(Some(Verdict::Failed(error.to_string())))
        }
        Err(error) => match error.downcast_ref::<lodestore_format::Error>() {
            Some(inner) if is_data_error(inner) => Ok(Some(Verdict::Failed(inner.to_string()))),
            _ => Ok(Some(Verdict::Retry(format!("{error:#}")))),
        },
    }
}

async fn verify_job(
    state: &AppState,
    job_id: &str,
    target: &Target,
    budget: &Arc<ReadBudget>,
) -> anyhow::Result<Verdict> {
    if let Some(verdict) = ensure_catalog_row(state, job_id, target).await? {
        return Ok(verdict);
    }
    // The catalog link already parsed the same row and refused a malformed source.
    let (job_source, job_meta) = catalog::job_source(
        job_id,
        &target.source_ref,
        target.source_meta_json.as_deref(),
    )?;
    let repository = &target.repository_id;
    if let Err(error) = ensure_upgraded(state, repository).await {
        let error = format!("{error:#}");
        tracing::warn!(%job_id, %error, "the repository is not upgraded yet, verification waits");
        return Ok(Verdict::Retry(error));
    }
    if let Err(error) = ensure_provenance_backfilled(state, repository).await {
        let error = format!("{error:#}");
        tracing::warn!(%job_id, %error, "the provenance backfill is not done yet, verification waits");
        return Ok(Verdict::Retry(error));
    }
    let source = open_repository(state, repository)
        .await
        .context("opening the repository")?;
    let snapshot: BlobId = parse_hex32(&target.snapshot_id).context("malformed snapshot id")?;
    let metered = Metered::new(
        &source.store,
        budget.clone(),
        state.verify_memory.clone(),
        state.config.verify.memory_bytes,
    );
    let (store, keys) = (&metered, &source.keys);

    let key = snapshot_object_key(&snapshot);
    let manifest = match read_bounded(store, &key, None, MAX_SNAPSHOT_SIZE, "snapshot").await {
        Ok(bytes) => open_snapshot(keys.hpke_private_key(), keys.repo_id(), &snapshot, &bytes),
        Err(error) => Err(error),
    };
    match manifest {
        Ok(manifest) if manifest.agent_id == target.host_id.as_bytes() => {
            match source::decode(manifest.source.as_ref()) {
                Ok((claimed, _)) if claimed == job_source => {}
                Ok((claimed, _)) => {
                    tracing::warn!(
                        %job_id,
                        expected = %job_source,
                        %claimed,
                        "the snapshot claims another source than its job"
                    );
                    return Ok(Verdict::Failed(SOURCE_MISMATCH.into()));
                }
                Err(error) => {
                    tracing::warn!(
                        %job_id,
                        expected = %job_source,
                        %error,
                        "the snapshot claims an invalid source"
                    );
                    return Ok(Verdict::Failed(SOURCE_MISMATCH.into()));
                }
            }
        }
        Ok(_) => return Ok(Verdict::Failed(UNCLAIMED.into())),
        Err(error) => return Ok(classify(&error)),
    }

    // Objects planted in `locks/` are read in full before their MAC is checked; they spend this
    // ceiling, not the budget of the job, and only the bytes of honest attestations are charged.
    let attest_budget = Arc::new(ReadBudget::new(state.config.verify.max_read_bytes));
    let attest_store = Metered::new(
        &source.store,
        attest_budget.clone(),
        state.verify_memory.clone(),
        state.config.verify.memory_bytes,
    );
    let read = read_attestations_complete(&attest_store, keys).await;
    let rejected = read.as_ref().is_ok_and(|set| !set.rejected.is_empty());
    if rejected || attest_budget.exceeded() {
        mark_rejected(state, repository).await;
    }
    if attest_budget.exceeded() {
        return Ok(Verdict::Retry(
            "attestation objects in locks/ that do not verify under the server key exceed \
             verify.max_read_gb; the server removes them and tries again"
                .into(),
        ));
    }
    let attested = match read {
        Ok(set) => {
            for (key, reason) in &set.rejected {
                tracing::warn!(
                    repository,
                    key,
                    reason,
                    "ignoring an attestation that does not verify"
                );
            }
            budget.charge(set.accepted_bytes);
            set.shards
        }
        Err(error) => return Ok(classify(&error)),
    };
    let refs = match snapshot_index_refs(store, keys, &snapshot).await {
        Ok(refs) => refs,
        Err(error) => return Ok(classify(&error)),
    };
    let memo = DbMemo::new(state, repository);
    let pass = match verify_pass(store, keys, &snapshot, &refs, &memo, &attested).await {
        Ok(pass) => pass,
        Err(error) => return Ok(classify(&error)),
    };
    // Every lying shard of this pass is recorded, so a hint naming many costs one backup.
    if let Some((_, reason)) = pass.lies.first() {
        for (shard, reason) in &pass.lies {
            distrust(state, job_id, repository, shard, reason).await;
        }
        return Ok(Verdict::Failed(reason.clone()));
    }
    let check = pass.check.unwrap_or_default();
    for shard in &check.lying {
        distrust(
            state,
            job_id,
            repository,
            shard,
            "the frames of an attested shard did not open",
        )
        .await;
    }
    let verified = &pass.verified;

    let candidates: HashSet<BlobId> = refs
        .iter()
        .chain(&check.newly_verified)
        .filter(|id| verified.contains(*id) && !attested.contains(*id))
        .copied()
        .collect();
    // An attested shard's `supersedes` hides other shards from readers and
    // cleanup; opened frames say nothing about whether that list is honest.
    let mut ids = Vec::with_capacity(candidates.len());
    for id in candidates {
        match supersedes_nothing(store, keys, &id).await {
            Ok(true) => ids.push(id),
            Ok(false) => tracing::warn!(
                %job_id,
                shard = %hex32(&id),
                "not attesting a host's shard that supersedes others"
            ),
            Err(error) => return Ok(classify(&error)),
        }
    }
    let read = (store, keys, &source.config);
    let derived = match derive_pg_facts(state, target, read, (&snapshot, &job_source)).await? {
        Ok(derived) => derived,
        Err(verdict) => return Ok(verdict),
    };
    if budget.exceeded() {
        return Ok(Verdict::Retry(READ_BUDGET_REACHED.into()));
    }
    let mut entropy = Entropy::os();
    let verified_at = now_ms();
    let record = provenance_record(
        state,
        job_id,
        target,
        (&job_source, &job_meta),
        &snapshot,
        verified_at,
    )
    .await?;
    let sealed = match seal_provenance(keys, &record, &mut entropy) {
        Ok(sealed) => sealed,
        Err(error) => return Ok(Verdict::Retry(error.to_string())),
    };
    if let Err(error) = put_attestation(store, keys, &ids, &[], vec![sealed], &mut entropy).await {
        return Ok(Verdict::Retry(error.to_string()));
    }
    // Only a signed batch may reach the window: retention trusts what it holds.
    if let Some(derived) = &derived {
        pg_chain::store_facts(
            state,
            repository,
            &target.host_id,
            &target.snapshot_id,
            verified_at,
            derived,
        )
        .await?;
    }
    Ok(Verdict::Verified)
}

/// The facts of a PostgreSQL stream, read by the server from the tree it just verified. The
/// snapshot meta is not consulted. `Err` is the verdict when the layout is not what the source
/// says, or the bytes cannot be read.
async fn derive_pg_facts<S: BlobStore>(
    state: &AppState,
    target: &Target,
    (store, keys, config): (&S, &ReadKeys, &pb::Config),
    (snapshot, source): (&BlobId, &SourceKey),
) -> anyhow::Result<Result<Option<pg_chain::Derived>, Verdict>> {
    let (code, wal) = match source.kind() {
        source::SourceType::PostgresWal => (pg_chain::WAL_BATCH_MALFORMED, true),
        source::SourceType::PostgresCluster => (pg_chain::PG_BASE_MALFORMED, false),
        _ => return Ok(Ok(None)),
    };
    let Some(sysid) = pg_chain::stream_sysid(source) else {
        return Ok(Err(Verdict::Failed(code.into())));
    };
    let known = if wal {
        pg_chain::stream_known(state, &target.repository_id, &target.host_id, sysid).await?
    } else {
        pg_chain::StreamKnown::default()
    };
    match pg_chain::derive_facts(store, keys, config, snapshot, source, &known).await {
        Ok(derived) => Ok(Ok(Some(derived))),
        Err(pg_chain::DeriveError::Malformed(reason)) => {
            tracing::warn!(snapshot = %hex32(snapshot), reason, code, "the tree is not what its PostgreSQL source says");
            Ok(Err(Verdict::Failed(code.into())))
        }
        Err(pg_chain::DeriveError::Read(error)) => Ok(Err(classify(&error))),
    }
}

/// Best effort: the verdict stands when the database refuses the row; the next check marks again.
async fn mark_rejected(state: &AppState, repository: &str) {
    let marked = sqlx::query("UPDATE repositories SET attest_rejected_at = $1 WHERE id = $2")
        .bind(now_ms())
        .bind(repository)
        .execute(&state.db.pool)
        .await;
    if let Err(error) = marked {
        tracing::warn!(repository, %error, "marking a repository with rejected attestations failed");
    }
}

/// Best effort: the verdict stands even when the database refuses the row,
/// and the next failing job names the shard again.
async fn distrust(state: &AppState, job_id: &str, repository: &str, shard: &BlobId, reason: &str) {
    tracing::warn!(%job_id, shard = %hex32(shard), reason, "a shard lied about its blobs");
    if let Err(error) = record_distrusted(state, repository, shard, reason).await {
        tracing::warn!(%job_id, %error, "recording a distrusted shard failed");
    }
}

async fn supersedes_nothing<S: BlobStore>(
    store: &S,
    keys: &ReadKeys,
    id: &BlobId,
) -> lodestore_format::Result<bool> {
    let bytes = fetch_shard_bytes(store, &index_object_key(id), None, MAX_SHARD_SIZE)
        .await?
        .ok_or(BlobError::NotFound)?;
    Ok(open_shard(keys.k_idx(), keys.repo_id(), id, &bytes)?
        .supersedes
        .is_empty())
}

pub async fn fail_verification(
    state: &AppState,
    job_id: &str,
    snapshot_id: &str,
    reason: &str,
) -> anyhow::Result<()> {
    let message = format!(
        "The server could not verify the data of this backup: {}. Its snapshot may not \
         restore. Run the backup again; if it fails again, check the repository.",
        clip(reason)
    );
    fail_with(state, job_id, snapshot_id, VERIFICATION_FAILED, &message).await
}

pub async fn fail_with(
    state: &AppState,
    job_id: &str,
    snapshot_id: &str,
    code: &str,
    message: &str,
) -> anyhow::Result<()> {
    let mut tx = state.db.pool.begin().await?;
    sqlx::query(
        "UPDATE jobs SET state = 'failed', verify_state = 'failed', error_code = $1, \
         error_message = $2 WHERE id = $3",
    )
    .bind(code)
    .bind(message)
    .bind(job_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE snapshots SET unverified_reason = $1 WHERE id = $2 AND job_id = $3")
        .bind(message)
        .bind(snapshot_id)
        .bind(job_id)
        .execute(&mut *tx)
        .await?;
    let repository: Option<String> =
        sqlx::query("SELECT repository_id FROM snapshots WHERE id = $1")
            .bind(snapshot_id)
            .fetch_optional(&mut *tx)
            .await?
            .map(|row| row.try_get("repository_id"))
            .transpose()?;
    if let Some(repository) = repository {
        pg_chain::touch_streams(&mut tx, &repository, &[snapshot_id.to_owned()]).await?;
    }
    tx.commit().await?;
    tracing::error!(%job_id, %snapshot_id, code, message, "backup verification failed");
    if let Err(error) = append_event(state, job_id, "error", code, message).await {
        tracing::warn!(%error, job_id, "writing a verification log entry failed");
    }
    Ok(())
}

async fn retry_or_give_up(
    state: &AppState,
    job_id: &str,
    target: &Target,
    error: &str,
) -> anyhow::Result<()> {
    let window_ms = i64::try_from(VERIFY_RETRY_WINDOW.as_millis()).unwrap_or(i64::MAX);
    // The agent let go of the files of a WAL batch on the ack; failing it on time
    // alone would leave a hole in the archive for good.
    let wal = SourceKey::parse(&target.source_ref)
        .is_ok_and(|key| key.kind() == source::SourceType::PostgresWal);
    let mut first = first_retry_at(state, job_id).await?;
    if first.is_none() {
        let message = if wal {
            format!(
                "The server could not check this WAL batch yet and keeps trying until it can; \
                 the agent no longer holds its files: {error}"
            )
        } else {
            format!(
                "The server could not check this backup yet and will keep trying for 1 hour: {error}"
            )
        };
        if let Err(error) =
            append_event(state, job_id, "warning", "verification_retry", &message).await
        {
            tracing::warn!(%error, job_id, "writing a verification log entry failed");
        }
        first = first_retry_at(state, job_id).await?;
        if first.is_none() {
            // The log is full; the window still has to start on the server's clock.
            record_retry_past_log_limit(state, job_id, &message).await?;
            first = Some(now_ms());
        }
    }
    let started = first.unwrap_or_else(now_ms);
    if wal || now_ms() - started < window_ms {
        tracing::warn!(%job_id, %error, "verification will be retried");
        let now = now_ms();
        let pause = (now - started).clamp(
            backoff_ms(VERIFY_BACKOFF_MIN),
            backoff_ms(VERIFY_BACKOFF_MAX),
        );
        let next = if wal {
            now.saturating_add(pause)
        } else {
            now.saturating_add(pause)
                .min(started.saturating_add(window_ms))
        };
        sqlx::query(
            "UPDATE jobs SET verify_state = 'pending', verify_next_at = $1 \
             WHERE id = $2 AND verify_state = 'running'",
        )
        .bind(next)
        .bind(job_id)
        .execute(&state.db.pool)
        .await?;
        return Ok(());
    }
    let _ = ensure_catalog_row(state, job_id, target).await;
    fail_verification(
        state,
        job_id,
        &target.snapshot_id,
        &format!("the server could not check this backup within 1 hour: {error}"),
    )
    .await
}

async fn first_retry_at(state: &AppState, job_id: &str) -> anyhow::Result<Option<i64>> {
    let row = sqlx::query(
        "SELECT MIN(at) AS first_at FROM job_events WHERE job_id = $1 AND kind = 'verification_retry'",
    )
    .bind(job_id)
    .fetch_one(&state.db.pool)
    .await?;
    Ok(row.try_get("first_at")?)
}

async fn record_retry_past_log_limit(
    state: &AppState,
    job_id: &str,
    message: &str,
) -> anyhow::Result<()> {
    let mut tx = state.db.pool.begin().await?;
    let seq: i64 =
        sqlx::query("UPDATE jobs SET log_seq = log_seq + 1 WHERE id = $1 RETURNING log_seq")
            .bind(job_id)
            .fetch_one(&mut *tx)
            .await?
            .try_get("log_seq")?;
    sqlx::query(
        "INSERT INTO job_events (job_id, seq, at, level, kind, message) \
         VALUES ($1, $2, $3, 'warning', 'verification_retry', $4) ON CONFLICT DO NOTHING",
    )
    .bind(job_id)
    .bind(seq)
    .bind(now_ms())
    .bind(message)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}
