//! Signs the index of repositories written before attestations existed.
//! The bucket holds the truth (the completion marker); the database flag is
//! only a cache, so losing the database never makes the server trust shards
//! planted after the first upgrade.

pub mod memo;
pub mod verify;

use std::collections::HashSet;
use std::time::Duration;

use anyhow::Context;
use lodestore_format::attest::{
    ConsolidateOutcome, MAX_ATTEST_PROVENANCE, consolidate_attestations, kept_after_summary,
    put_attestation, read_attestations, seal_provenance,
};
use lodestore_format::crypto::{BlobId, Entropy};
use lodestore_format::gc::sweep::sweep_object;
use lodestore_format::index::{hex32, parse_hex32};
use lodestore_format::keys::ReadKeys;
use lodestore_format::locks::LOCKS_PREFIX;
use lodestore_format::pb;
use lodestore_format::provenance::{ProvenanceSet, Signer};
use lodestore_format::source::{self, SourceKey, SourceType};
use lodestore_format::store::{BlobDelete, BlobPurge, BlobStore};
use sqlx::Row;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use crate::catalog::open_repository;
use crate::catalog::retention::RUNNING;
use crate::db::now_ms;
use crate::state::AppState;

pub async fn ensure_upgraded(state: &AppState, repository_id: &str) -> anyhow::Result<()> {
    let flag: Option<i64> =
        match sqlx::query("SELECT attest_upgraded_at FROM repositories WHERE id = $1")
            .bind(repository_id)
            .fetch_optional(&state.db.pool)
            .await?
        {
            Some(row) => row.try_get("attest_upgraded_at")?,
            None => None,
        };
    if flag.is_some() {
        return Ok(());
    }
    let source = open_repository(state, repository_id).await?;
    let outcome =
        lodestore_format::attest::ensure_upgraded(&source.store, &source.keys, &mut Entropy::os())
            .await
            .map_err(|error| {
                tracing::error!(
                    repository = repository_id,
                    %error,
                    "refusing to sign the repository's existing index"
                );
                error
            })
            .context("signing the repository's existing index")?;
    sqlx::query("UPDATE repositories SET attest_upgraded_at = $1 WHERE id = $2")
        .bind(now_ms())
        .bind(repository_id)
        .execute(&state.db.pool)
        .await?;
    tracing::info!(
        repository = repository_id,
        already = outcome.already,
        attested = outcome.attested,
        "repository index attested"
    );
    Ok(())
}

/// Signs what a 0.1 catalog already tied to a host and a job, when the
/// manifest names that host: 0.1 linked rows without checking the claim. The snapshot
/// row is the tie: job rows are purged after 90 days, so a missing one does
/// not count against it. The database flag is a cache: the signatures are
/// additive, so a repeat after a crash only duplicates records, which
/// collapse by snapshot id. A repository created by 0.2 starts flagged.
pub async fn ensure_provenance_backfilled(
    state: &AppState,
    repository_id: &str,
) -> anyhow::Result<usize> {
    if backfilled(state, repository_id).await? {
        return Ok(0);
    }
    let _one = BACKFILL.lock().await;
    if backfilled(state, repository_id).await? {
        return Ok(0);
    }
    ensure_upgraded(state, repository_id).await?;
    let rows = sqlx::query(
        "SELECT s.id, s.host_id, s.job_id, a.hostname FROM snapshots s \
         LEFT JOIN jobs j ON j.id = s.job_id JOIN agents a ON a.id = s.host_id \
         WHERE s.repository_id = $1 AND s.host_id IS NOT NULL AND s.job_id IS NOT NULL \
         AND s.unverified_reason IS NULL AND s.verified_at IS NULL \
         AND s.agent_id_claim = s.host_id AND s.source_ref = '' \
         AND (j.id IS NULL OR (j.state IN ('succeeded', 'warnings') \
         AND (j.verify_state IS NULL OR j.verify_state = 'verified'))) ORDER BY s.id",
    )
    .bind(repository_id)
    .fetch_all(&state.db.pool)
    .await?;
    let source = open_repository(state, repository_id).await?;
    let at = now_ms();
    let mut entropy = Entropy::os();
    let mut sealed = Vec::with_capacity(rows.len());
    for row in &rows {
        let id: String = row.try_get("id")?;
        let Some(snapshot) = parse_hex32(&id) else {
            continue;
        };
        let record = pb::ProvenanceRecord {
            snapshot_id: snapshot.to_vec(),
            host_id: row.try_get("host_id")?,
            hostname: row.try_get("hostname")?,
            job_id: row.try_get("job_id")?,
            verified_at: Some(verify::timestamp_ms(at)),
            source: None,
        };
        sealed.push((id, seal_provenance(&source.keys, &record, &mut entropy)?));
    }
    let mut signed = 0;
    for part in parts(sealed, MAX_ATTEST_PROVENANCE, MAX_PART_BYTES) {
        let (ids, records): (Vec<String>, Vec<Vec<u8>>) = part.into_iter().unzip();
        put_attestation(&source.store, &source.keys, &[], &[], records, &mut entropy).await?;
        // A retry after a failed part signs only the rows still unmarked.
        for id in &ids {
            verify::mark_verified(state, id, repository_id, at, "server").await?;
        }
        signed += ids.len();
    }
    sqlx::query("UPDATE repositories SET provenance_backfilled_at = $1 WHERE id = $2")
        .bind(at)
        .bind(repository_id)
        .execute(&state.db.pool)
        .await?;
    tracing::info!(
        repository = repository_id,
        signed,
        "snapshot provenance backfilled"
    );
    Ok(signed)
}

/// Held by a backfill: a second one started meanwhile would sign the same rows again.
static BACKFILL: Mutex<()> = Mutex::const_new(());

/// The format's budget for the sealed records of one attestation.
const MAX_PART_BYTES: usize = 6 << 20;

async fn backfilled(state: &AppState, repository_id: &str) -> anyhow::Result<bool> {
    let row = sqlx::query("SELECT provenance_backfilled_at FROM repositories WHERE id = $1")
        .bind(repository_id)
        .fetch_optional(&state.db.pool)
        .await?;
    Ok(match row {
        Some(row) => row
            .try_get::<Option<i64>, _>("provenance_backfilled_at")?
            .is_some(),
        None => false,
    })
}

/// Cuts sealed records into parts of at most `max_records` records and
/// `max_bytes` bytes, counting a record's length prefix.
fn parts<T>(
    records: Vec<(T, Vec<u8>)>,
    max_records: usize,
    max_bytes: usize,
) -> Vec<Vec<(T, Vec<u8>)>> {
    let mut out: Vec<Vec<(T, Vec<u8>)>> = Vec::new();
    let mut bytes = 0usize;
    for record in records {
        let size = record.1.len().saturating_add(8);
        match out.last_mut() {
            Some(part) if part.len() < max_records && bytes.saturating_add(size) <= max_bytes => {
                bytes += size;
                part.push(record);
            }
            _ => {
                bytes = size;
                out.push(vec![record]);
            }
        }
    }
    out
}

/// Bucket to database only: the catalog gets the mark for every snapshot the
/// bucket's signatures cover, including those a rebuilt catalog lost. A
/// server record marks a row only when the row names the record's host: a
/// rebuilt row takes its host from the manifest, which the agent wrote.
pub async fn reconcile_provenance<S: BlobStore>(
    state: &AppState,
    repository_id: &str,
    store: &S,
    keys: &ReadKeys,
) -> anyhow::Result<usize> {
    let attested = read_attestations(store, keys).await?;
    if attested.incomplete {
        return Ok(0);
    }
    let set = ProvenanceSet::from_attested(&attested, keys);
    let rows = sqlx::query(
        "SELECT id, host_id, job_id, agent_id_claim, source_ref FROM snapshots \
         WHERE repository_id = $1 AND verified_at IS NULL AND unverified_reason IS NULL",
    )
    .bind(repository_id)
    .fetch_all(&state.db.pool)
    .await?;
    let mut marked = 0;
    let mut other_host = 0;
    let mut other_source = 0;
    for row in rows {
        let id: String = row.try_get("id")?;
        let Some(snapshot) = parse_hex32(&id) else {
            continue;
        };
        let (Some(record), Some(signer)) = (set.get(&snapshot), set.signer(&snapshot)) else {
            continue;
        };
        let at = record.verified_at.as_ref().map_or(0, |t| {
            t.seconds
                .saturating_mul(1000)
                .saturating_add(i64::from(t.nanos / 1_000_000))
        });
        match signer {
            Signer::Server => {
                let host: Option<String> = row.try_get("host_id")?;
                if host.as_deref() != Some(record.host_id.as_str()) {
                    other_host += 1;
                    continue;
                }
                let (key, meta) = match source::decode(record.source.as_ref()) {
                    Ok(source) => source,
                    Err(error) => {
                        tracing::warn!(repository = repository_id, %error, "a signed record names an invalid source");
                        continue;
                    }
                };
                let job: Option<String> = row.try_get("job_id")?;
                if job.is_some() && row.try_get::<String, _>("source_ref")? != key.as_str() {
                    other_source += 1;
                    continue;
                }
                let done = sqlx::query(
                    "UPDATE snapshots SET verified_at = $1, verified_by = 'server', \
                     source_type = $4, source_ref = $5, source_label = $6 \
                     WHERE id = $2 AND repository_id = $3 AND verified_at IS NULL \
                     AND (job_id IS NULL OR source_ref = $5)",
                )
                .bind(at)
                .bind(&id)
                .bind(repository_id)
                .bind(key.kind().as_str())
                .bind(key.as_str())
                .bind(source::label(&key, &meta))
                .execute(&state.db.pool)
                .await?;
                marked += usize::try_from(done.rows_affected()).unwrap_or(0);
            }
            Signer::Owner => {
                let Ok((key, meta)) = source::decode(record.source.as_ref()) else {
                    continue;
                };
                let job: Option<String> = row.try_get("job_id")?;
                if key.kind() == SourceType::Image {
                    if job.is_none()
                        && mark_owner_image(
                            state,
                            &id,
                            repository_id,
                            at,
                            &key,
                            source::label(&key, &meta),
                        )
                        .await?
                    {
                        marked += 1;
                    }
                    continue;
                }
                if !key.is_files() {
                    continue;
                }
                let claim: Option<String> = row.try_get("agent_id_claim")?;
                let host: Option<String> = row.try_get("host_id")?;
                // the job check never confirms a row whose claim is not its host, and a mark would put it in that job's pool
                if job.is_some() && (claim.is_none() || claim != host) {
                    continue;
                }
                if mark_owner_signed(state, &id, repository_id, at).await? {
                    marked += 1;
                }
            }
        }
    }
    if other_host > 0 {
        tracing::warn!(
            repository = repository_id,
            snapshots = other_host,
            "left snapshots unverified: the catalog names another host than their signature"
        );
    }
    if other_source > 0 {
        tracing::warn!(
            repository = repository_id,
            snapshots = other_source,
            "left snapshots unverified: their job names another source than their signature"
        );
    }
    Ok(marked)
}

// a sync reads rows before it marks them, and a job of another host may link one in between
pub async fn mark_owner_signed(
    state: &AppState,
    snapshot_id: &str,
    repository_id: &str,
    at_ms: i64,
) -> anyhow::Result<bool> {
    let done = sqlx::query(
        "UPDATE snapshots SET verified_at = $1, verified_by = 'owner' \
         WHERE id = $2 AND repository_id = $3 AND verified_at IS NULL \
         AND source_ref = '' AND (job_id IS NULL OR agent_id_claim = host_id)",
    )
    .bind(at_ms)
    .bind(snapshot_id)
    .bind(repository_id)
    .execute(&state.db.pool)
    .await?;
    Ok(done.rows_affected() == 1)
}

// job_id IS NULL: an agent never runs an image backup, so a job-linked row cannot be an image
pub async fn mark_owner_image(
    state: &AppState,
    snapshot_id: &str,
    repository_id: &str,
    at_ms: i64,
    key: &SourceKey,
    label: Option<String>,
) -> anyhow::Result<bool> {
    let done = sqlx::query(
        "UPDATE snapshots SET verified_at = $1, verified_by = 'owner', \
         source_type = $4, source_ref = $5, source_label = $6 \
         WHERE id = $2 AND repository_id = $3 AND verified_at IS NULL \
         AND source_ref = '' AND job_id IS NULL",
    )
    .bind(at_ms)
    .bind(snapshot_id)
    .bind(repository_id)
    .bind(key.kind().as_str())
    .bind(key.as_str())
    .bind(label)
    .execute(&state.db.pool)
    .await?;
    Ok(done.rows_affected() == 1)
}

pub async fn load_verified(
    state: &AppState,
    repository_id: &str,
) -> anyhow::Result<HashSet<BlobId>> {
    let rows = sqlx::query("SELECT shard_id FROM verified_shards WHERE repository_id = $1")
        .bind(repository_id)
        .fetch_all(&state.db.pool)
        .await?;
    let mut out = HashSet::with_capacity(rows.len());
    for row in rows {
        let hex: String = row.try_get("shard_id")?;
        match parse_hex32(&hex) {
            Some(id) => {
                out.insert(id);
            }
            None => tracing::warn!(
                repository = repository_id,
                shard = %hex,
                "skipping a malformed verified shard id"
            ),
        }
    }
    Ok(out)
}

pub async fn record_verified(
    state: &AppState,
    repository_id: &str,
    shard_ids: &[BlobId],
) -> anyhow::Result<()> {
    let at = now_ms();
    for id in shard_ids {
        sqlx::query(
            "INSERT INTO verified_shards (repository_id, shard_id, verified_at) \
             VALUES ($1, $2, $3) ON CONFLICT (repository_id, shard_id) DO NOTHING",
        )
        .bind(repository_id)
        .bind(hex32(id))
        .bind(at)
        .execute(&state.db.pool)
        .await?;
    }
    Ok(())
}

pub const MAX_DISTRUSTED_SENT: usize = 65_536;

/// Verified snapshots of a repository since its last consolidation that make the tick
/// consolidate again: each consolidation writes a full summary, locked for the retention
/// period on a bucket with Object Lock.
pub const CONSOLIDATE_AFTER_VERIFIED: i64 = 128;
pub const CONSOLIDATE_INTERVAL: Duration = Duration::from_secs(3600);

/// Merges the attestations of a repository outside a GC cycle, under the repository's `attest`
/// mutex: the revoked shards are loaded after it is taken, so a shard revoked earlier is left
/// out of the summary and one revoked meanwhile waits for the end. `None` when another
/// consolidation holds the mutex or the tick is paused for this repository after a store that
/// refuses deletes (only a consolidation of the GC cycle lifts that).
pub async fn consolidate_repository<S: BlobStore + BlobDelete + BlobPurge>(
    state: &AppState,
    repository_id: &str,
    store: &S,
    keys: &ReadKeys,
) -> anyhow::Result<Option<ConsolidateOutcome>> {
    let locks = verify::repo_locks(repository_id);
    let Ok(_attest) = locks.attest.try_lock() else {
        return Ok(None);
    };
    let paused: Option<i64> =
        sqlx::query("SELECT attest_tick_paused_at FROM repositories WHERE id = $1")
            .bind(repository_id)
            .fetch_optional(&state.db.pool)
            .await?
            .map(|row| row.try_get("attest_tick_paused_at"))
            .transpose()?
            .flatten();
    if paused.is_some() {
        return Ok(None);
    }
    let revoked: HashSet<BlobId> = load_all_distrusted(state, repository_id)
        .await
        .context("loading the distrusted shards")?
        .into_iter()
        .collect();
    match consolidate_attestations(store, keys, false, &revoked, &mut Entropy::os()).await {
        Ok(outcome) => Ok(Some(outcome)),
        Err(error) => {
            if kept_after_summary(&error) {
                sqlx::query("UPDATE repositories SET attest_tick_paused_at = $1 WHERE id = $2")
                    .bind(now_ms())
                    .bind(repository_id)
                    .execute(&state.db.pool)
                    .await?;
                tracing::warn!(
                    repository = repository_id,
                    %error,
                    "the store refused to delete consolidated attestations; \
                     the tick stops consolidating this repository until a GC cycle does"
                );
            }
            Err(anyhow::Error::new(error).context("consolidating the server attestations"))
        }
    }
}

/// An object that does not verify is removed only when it is older than this. A store that does
/// not publish atomically shows an attestation under its final name while it is still being
/// written; it does not verify yet, but its modification time is fresh. Longer than any write of
/// an object of at most 16 MiB, shorter than the retry window of a verification.
pub const REJECTED_MIN_AGE: Duration = Duration::from_secs(600);

#[derive(Debug, Default)]
pub struct RejectedOutcome {
    /// Every `locks/attest-*` object that did not verify, with the reason.
    pub rejected: Vec<(String, String)>,
    pub removed: Vec<String>,
    /// Rejected objects left alone: too young, or the store reports no modification time.
    pub kept_young: usize,
}

/// Deletes the `locks/attest-*` objects whose MAC does not verify under the server key and that
/// are older than [`REJECTED_MIN_AGE`]; only a writer key planted them and every reader ignores
/// them. Classification reads first, then only the classified objects are deleted. A store that
/// refuses the delete (Object Lock) keeps the object. Takes no lock: the caller holds the
/// repository's `attest` mutex.
pub async fn remove_rejected<S: BlobStore + BlobDelete + BlobPurge>(
    store: &S,
    keys: &ReadKeys,
    now_ms: i64,
) -> anyhow::Result<RejectedOutcome> {
    let set = read_attestations(store, keys)
        .await
        .context("reading the server attestations")?;
    let mut out = RejectedOutcome::default();
    if set.rejected.is_empty() {
        return Ok(out);
    }
    // Listed after the read: an object torn during the read has been touched since.
    let modified: std::collections::HashMap<String, Option<i64>> = store
        .list(LOCKS_PREFIX)
        .await
        .context("listing the locks")?
        .into_iter()
        .map(|entry| (entry.key, entry.modified_ms))
        .collect();
    let newest = now_ms.saturating_sub(i64::try_from(REJECTED_MIN_AGE.as_millis()).unwrap_or(0));
    for (key, reason) in &set.rejected {
        tracing::warn!(key, reason, "attestation does not verify");
        match modified.get(key) {
            Some(Some(at)) if *at <= newest => {}
            _ => {
                out.kept_young += 1;
                continue;
            }
        }
        let swept = sweep_object(store, key, 0).await;
        match swept.failed.first() {
            None => out.removed.push(key.clone()),
            Some((_, error)) => tracing::warn!(key, error, "removing a forged attestation failed"),
        }
    }
    out.rejected = set.rejected;
    Ok(out)
}

/// [`remove_rejected`] under the repository's `attest` mutex, so that it never runs next to a
/// consolidation of the tick or of GC. `None` when the store does not publish atomically (only
/// GC removes there, with the same age margin) or the mutex is taken.
pub async fn remove_rejected_repository<S: BlobStore + BlobDelete + BlobPurge>(
    _state: &AppState,
    repository_id: &str,
    store: &S,
    keys: &ReadKeys,
) -> anyhow::Result<Option<RejectedOutcome>> {
    if !store.publishes_atomically() {
        return Ok(None);
    }
    let locks = verify::repo_locks(repository_id);
    let Ok(_attest) = locks.attest.try_lock() else {
        return Ok(None);
    };
    remove_rejected(store, keys, now_ms()).await.map(Some)
}

/// Clears what a verification marked: removes the rejected attestations of every marked
/// repository. The mark goes only when nothing is left that is merely too young, and only when
/// no check marked the repository again meanwhile.
pub async fn remove_rejected_due(state: &AppState) -> anyhow::Result<()> {
    let rows = sqlx::query(
        "SELECT id, attest_rejected_at FROM repositories WHERE attest_rejected_at IS NOT NULL",
    )
    .fetch_all(&state.db.pool)
    .await?;
    for row in rows {
        let id: String = row.try_get("id")?;
        let marked: i64 = row.try_get("attest_rejected_at")?;
        let result = async {
            let source = open_repository(state, &id).await?;
            let atomic = source.store.publishes_atomically();
            let outcome =
                remove_rejected_repository(state, &id, &source.store, &source.keys).await?;
            anyhow::Ok((atomic, outcome))
        }
        .await;
        let clear = match result {
            Ok((_, Some(outcome))) => {
                tracing::info!(
                    repository = %id,
                    rejected = outcome.rejected.len(),
                    removed = outcome.removed.len(),
                    kept_young = outcome.kept_young,
                    "rejected attestations removed"
                );
                outcome.kept_young == 0
            }
            Ok((atomic, None)) => !atomic,
            Err(error) => {
                tracing::warn!(
                    repository = %id,
                    error = %format!("{error:#}"),
                    "removing the rejected attestations failed"
                );
                false
            }
        };
        if clear {
            sqlx::query(
                "UPDATE repositories SET attest_rejected_at = NULL \
                 WHERE id = $1 AND attest_rejected_at <= $2",
            )
            .bind(&id)
            .bind(marked)
            .execute(&state.db.pool)
            .await?;
        }
    }
    Ok(())
}

/// Consolidates every upgraded repository that has verified `min_verified` snapshots since its
/// last attempt, at most once per `min_interval_ms`. The decision reads only the database.
pub async fn consolidate_due(
    state: &AppState,
    now_ms: i64,
    min_verified: i64,
    min_interval_ms: i64,
) -> anyhow::Result<()> {
    let rows = sqlx::query(
        "SELECT r.id FROM repositories r WHERE r.attest_upgraded_at IS NOT NULL \
         AND r.attest_tick_paused_at IS NULL AND COALESCE(r.attest_consolidated_at, 0) <= $1 \
         AND (SELECT COUNT(*) FROM snapshots s WHERE s.repository_id = r.id \
              AND s.verified_at > COALESCE(r.attest_consolidated_at, 0)) >= $2",
    )
    .bind(now_ms.saturating_sub(min_interval_ms))
    .bind(min_verified)
    .fetch_all(&state.db.pool)
    .await?;
    for row in rows {
        let id: String = row.try_get("id")?;
        let result = async {
            let source = open_repository(state, &id).await?;
            consolidate_repository(state, &id, &source.store, &source.keys).await
        }
        .await;
        match result {
            Ok(None) => continue,
            Ok(Some(outcome)) => tracing::info!(
                repository = %id,
                read = outcome.read,
                written = outcome.written.len(),
                deleted = outcome.deleted,
                "attestations consolidated"
            ),
            Err(error) => tracing::warn!(
                repository = %id,
                error = %format!("{error:#}"),
                "consolidating the attestations failed"
            ),
        }
        sqlx::query("UPDATE repositories SET attest_consolidated_at = $1 WHERE id = $2")
            .bind(now_ms)
            .bind(&id)
            .execute(&state.db.pool)
            .await?;
    }
    Ok(())
}

pub async fn record_distrusted(
    state: &AppState,
    repository_id: &str,
    shard: &BlobId,
    reason: &str,
) -> anyhow::Result<()> {
    let locks = verify::repo_locks(repository_id);
    let _attest = locks.attest.lock().await;
    sqlx::query(
        "INSERT INTO distrusted_shards (repository_id, shard_id, at, reason) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (repository_id, shard_id) DO UPDATE SET at = excluded.at",
    )
    .bind(repository_id)
    .bind(hex32(shard))
    .bind(now_ms())
    .bind(reason)
    .execute(&state.db.pool)
    .await?;
    Ok(())
}

/// Newest first, at most [`MAX_DISTRUSTED_SENT`]: the list sent to agents.
pub async fn load_distrusted(state: &AppState, repository_id: &str) -> anyhow::Result<Vec<BlobId>> {
    load_distrusted_up_to(
        state,
        repository_id,
        i64::try_from(MAX_DISTRUSTED_SENT).unwrap_or(i64::MAX),
    )
    .await
}

/// Every distrusted shard of a repository, for cleanup.
pub async fn load_all_distrusted(
    state: &AppState,
    repository_id: &str,
) -> anyhow::Result<Vec<BlobId>> {
    load_distrusted_up_to(state, repository_id, i64::MAX).await
}

async fn load_distrusted_up_to(
    state: &AppState,
    repository_id: &str,
    limit: i64,
) -> anyhow::Result<Vec<BlobId>> {
    let rows = sqlx::query(
        "SELECT shard_id FROM distrusted_shards WHERE repository_id = $1 \
         ORDER BY at DESC, shard_id LIMIT $2",
    )
    .bind(repository_id)
    .bind(limit)
    .fetch_all(&state.db.pool)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let hex: String = row.try_get("shard_id")?;
        match parse_hex32(&hex) {
            Some(id) => out.push(id),
            None => tracing::warn!(
                repository = repository_id,
                shard = %hex,
                "skipping a malformed distrusted shard id"
            ),
        }
    }
    Ok(out)
}

pub async fn tick_once(state: &AppState) -> anyhow::Result<()> {
    let rows = sqlx::query("SELECT id FROM repositories WHERE attest_upgraded_at IS NULL")
        .fetch_all(&state.db.pool)
        .await?;
    for row in rows {
        let id: String = row.try_get("id")?;
        if let Err(error) = ensure_upgraded(state, &id).await {
            tracing::warn!(repository = %id, error = %format!("{error:#}"), "attestation upgrade failed");
        }
    }
    let rows = sqlx::query("SELECT id FROM repositories WHERE provenance_backfilled_at IS NULL")
        .fetch_all(&state.db.pool)
        .await?;
    for row in rows {
        let id: String = row.try_get("id")?;
        if let Err(error) = ensure_provenance_backfilled(state, &id).await {
            tracing::warn!(repository = %id, error = %format!("{error:#}"), "provenance backfill failed");
        }
    }
    let pending = sqlx::query(
        "SELECT id FROM jobs WHERE verify_state = 'pending' \
         AND (verify_next_at IS NULL OR verify_next_at <= $1) ORDER BY finished_at LIMIT 32",
    )
    .bind(now_ms())
    .fetch_all(&state.db.pool)
    .await?;
    for row in pending {
        tokio::spawn(verify::verify_then_retain(
            state.clone(),
            row.try_get("id")?,
        ));
    }
    tokio::spawn({
        let state = state.clone();
        async move {
            let interval = i64::try_from(CONSOLIDATE_INTERVAL.as_millis()).unwrap_or(i64::MAX);
            if let Err(error) =
                consolidate_due(&state, now_ms(), CONSOLIDATE_AFTER_VERIFIED, interval).await
            {
                tracing::warn!(error = %format!("{error:#}"), "attestation consolidation failed");
            }
            if let Err(error) = remove_rejected_due(&state).await {
                tracing::warn!(error = %format!("{error:#}"), "removing rejected attestations failed");
            }
        }
    });
    crate::catalog::vm::retry_deferred_ingests(state).await?;
    Ok(())
}

/// Runs at startup, before agents can finish jobs: a check started after
/// this would otherwise be reset and run a second time. A retention that the stop cut short
/// is not run again: it forgot the oldest first, and the next one takes the rest.
pub async fn resume_interrupted(state: &AppState) -> anyhow::Result<()> {
    sqlx::query("UPDATE jobs SET verify_state = 'pending' WHERE verify_state = 'running'")
        .execute(&state.db.pool)
        .await?;
    sqlx::query("UPDATE jobs SET retention_json = NULL WHERE retention_json = $1")
        .bind(RUNNING)
        .execute(&state.db.pool)
        .await?;
    Ok(())
}

pub async fn run(state: AppState, stop: CancellationToken) -> anyhow::Result<()> {
    let mut interval =
        tokio::time::interval(Duration::from_secs(state.config.schedule_tick_secs.max(1)));
    loop {
        tokio::select! {
            _ = stop.cancelled() => return Ok(()),
            _ = interval.tick() => {}
        }
        if let Err(error) = tick_once(&state).await {
            tracing::warn!(%error, "attestation tick failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parts;

    fn sizes(parts: &[Vec<(usize, Vec<u8>)>]) -> Vec<usize> {
        parts.iter().map(Vec::len).collect()
    }

    #[test]
    fn parts_respect_record_and_byte_limits() {
        let small: Vec<_> = (0..5).map(|n| (n, vec![0u8; 1])).collect();
        assert_eq!(sizes(&parts(small, 2, 1 << 20)), [2, 2, 1]);
        let big: Vec<_> = (0..5).map(|n| (n, vec![0u8; 92])).collect();
        assert_eq!(sizes(&parts(big, 100, 250)), [2, 2, 1]);
        let huge = vec![(0, vec![0u8; 500])];
        assert_eq!(sizes(&parts(huge, 100, 250)), [1]);
    }
}
