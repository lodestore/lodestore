//! What the server itself read from `postgres-wal` batches and `postgres-cluster` bases: names,
//! digests, segment headers, `.history` and `.backup` files and the `backup_label`. The agent's
//! claims in the snapshot meta are never consulted; the rows here are the only input of the
//! recovery window.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use anyhow::Context;
use axum::Json;
use axum::extract::{Path, State};
use lodestore_format::crypto::{BLOB_TYPE_DATA, BlobId};
use lodestore_format::index::{hex32, parse_hex32};
use lodestore_format::keys::ReadKeys;
use lodestore_format::pb;
use lodestore_format::pg_chain::{
    BackupEndFact, BaseFact, BaseState, BaseStateKind, BatchFact, ChainFacts, Gap, GapReason,
    HistoryFact, SegmentFact, Window,
};
use lodestore_format::pg_physical::{
    self, HistoryEntry, Lsn, MAX_BACKUP_FILE_SIZE, MAX_HISTORY_SIZE, MAX_LABEL_SIZE,
    MAX_TABLESPACE_MAP_SIZE, MAX_TIMELINES, WalName,
};
use lodestore_format::reader::Reader;
use lodestore_format::source::{SourceKey, SourceType};
use lodestore_format::store::{BlobStore, Metered, ReadBudget};
use lodestore_policy::jiff::Timestamp;
use lodestore_proto::agent::v1::PgArchiveFacts;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use tokio_stream::StreamExt;
use utoipa::ToSchema;

use crate::auth::tokens::{Scoped, SnapshotsRead};
use crate::db::now_ms;
use crate::error::{ApiError, ErrorBody};
use crate::grpc::dispatch::messages::clip;
use crate::jobs::pg_pitr::StoredPlan;
use crate::state::AppState;

pub const WAL_BATCH_MALFORMED: &str = "wal_batch_malformed";
pub const PG_BASE_MALFORMED: &str = "pg_base_malformed";

/// The most entries of one directory the server lists in a batch or a base: far above what an
/// honest tree holds, far below what a hostile one could make it hold.
const MAX_LISTED: u64 = 1024;
const MAX_HELD: u64 = 4096;
const MAX_SMALL_FILE_CHUNKS: usize = 1024;
const HEADER_CHUNKS: usize = 2;

#[derive(Debug, thiserror::Error)]
pub enum DeriveError {
    #[error("{0}")]
    Malformed(String),
    #[error(transparent)]
    Read(#[from] lodestore_format::Error),
}

fn malformed(reason: impl Into<String>) -> DeriveError {
    DeriveError::Malformed(reason.into())
}

/// A refusal of a layout check of `pg_physical`.
fn layout(error: lodestore_format::Error) -> DeriveError {
    DeriveError::Malformed(error.to_string())
}

/// A tree that does not walk the way its own root said is hostile, not unreadable.
fn read_error(error: lodestore_format::Error) -> DeriveError {
    use lodestore_format::Error;
    match error {
        Error::WalkLimit { .. } | Error::InvalidInput(_) => {
            DeriveError::Malformed(error.to_string())
        }
        other => DeriveError::Read(other),
    }
}

/// What the catalog already knows of the stream a batch joins.
#[derive(Debug, Clone, Default)]
pub struct StreamKnown {
    pub seg_size: Option<u64>,
    pub timelines: BTreeSet<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Segment,
    Partial,
    History,
    Backup,
}

impl FileKind {
    fn as_str(self) -> &'static str {
        match self {
            FileKind::Segment => "segment",
            FileKind::Partial => "partial",
            FileKind::History => "history",
            FileKind::Backup => "backup",
        }
    }
}

#[derive(Debug, Clone)]
pub struct WalFile {
    pub name: String,
    pub kind: FileKind,
    pub tli: u32,
    pub segno: Option<u64>,
    pub size: u64,
    /// As the node says.
    pub mtime_ms: Option<i64>,
    pub digest: [u8; 32],
    /// The timeline in the header of the first page, for segments and `.partial` files.
    pub page_tli: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct HistoryRow {
    pub tli: u32,
    pub digest: [u8; 32],
    pub entries: Vec<HistoryEntry>,
}

#[derive(Debug, Clone)]
pub struct BackupRow {
    pub name: String,
    pub digest: [u8; 32],
    pub start_lsn: Lsn,
    pub start_tli: u32,
    pub stop_lsn: Lsn,
    pub stop_tli: u32,
    pub stop_time_ms: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct WalFacts {
    pub sysid: u64,
    pub files: Vec<WalFile>,
    pub histories: Vec<HistoryRow>,
    pub backups: Vec<BackupRow>,
}

#[derive(Debug, Clone)]
pub struct BaseFacts {
    pub sysid: u64,
    pub start_lsn: Lsn,
    pub start_tli: u32,
    pub checkpoint_lsn: Lsn,
    pub label_time_ms: Option<i64>,
    pub complete: bool,
}

#[derive(Debug, Clone)]
pub enum Derived {
    Wal(WalFacts),
    Base(BaseFacts),
}

/// The system identifier a `postgres-wal` or `postgres-cluster` key names.
pub fn stream_sysid(source: &SourceKey) -> Option<u64> {
    match source.kind() {
        SourceType::PostgresWal | SourceType::PostgresCluster => {
            source.as_str().rsplit('/').next()?.parse().ok()
        }
        _ => None,
    }
}

fn fits_db(value: u64, what: &str) -> Result<(), DeriveError> {
    if i64::try_from(value).is_ok() {
        Ok(())
    } else {
        Err(malformed(format!("{what} does not fit a database column")))
    }
}

fn timestamp_ms(at: &pb::Timestamp) -> i64 {
    at.seconds
        .saturating_mul(1000)
        .saturating_add(i64::from(at.nanos / 1_000_000))
}

async fn read_chunk<S: BlobStore>(
    reader: &mut Reader<S>,
    raw: &[u8],
) -> Result<Vec<u8>, DeriveError> {
    let id = BlobId::try_from(raw).map_err(|_| malformed("a chunk id is not 32 bytes"))?;
    reader
        .read_blob(&id, BLOB_TYPE_DATA)
        .await
        .map_err(read_error)
}

/// The whole content of a small file, which has to be as long as its node says.
async fn read_small<S: BlobStore>(
    reader: &mut Reader<S>,
    node: &pb::Node,
    limit: usize,
) -> Result<Vec<u8>, DeriveError> {
    let size = usize::try_from(node.size)
        .ok()
        .filter(|size| *size <= limit)
        .ok_or_else(|| malformed("a file is larger than its limit"))?;
    if node.content.len() > MAX_SMALL_FILE_CHUNKS {
        return Err(malformed("a small file has too many chunks"));
    }
    let mut out = Vec::with_capacity(size);
    for raw in &node.content {
        let chunk = read_chunk(reader, raw).await?;
        if out.len().saturating_add(chunk.len()) > size {
            return Err(malformed("a file is longer than its node says"));
        }
        out.extend_from_slice(&chunk);
    }
    if out.len() != size {
        return Err(malformed("a file is shorter than its node says"));
    }
    Ok(out)
}

/// The first bytes of a segment: its first chunk, and the second when the first is short.
async fn read_header<S: BlobStore>(
    reader: &mut Reader<S>,
    node: &pb::Node,
) -> Result<Vec<u8>, DeriveError> {
    let mut out = Vec::new();
    for raw in node.content.iter().take(HEADER_CHUNKS) {
        out.extend_from_slice(&read_chunk(reader, raw).await?);
        if out.len() >= pg_physical::LONG_PAGE_HEADER_LEN {
            return Ok(out);
        }
    }
    Err(malformed("a segment has no first page to read"))
}

fn open_reader<'a, S: BlobStore>(
    store: &'a S,
    keys: &ReadKeys,
    config: &pb::Config,
) -> Result<Reader<&'a S>, DeriveError> {
    let mut reader = Reader::open(store, keys.duplicate(), config)?;
    reader.set_dir_limits(MAX_LISTED, MAX_HELD);
    Ok(reader)
}

/// Reads the facts of one snapshot out of the repository. Reads go through `store`, which is
/// the verification's metered store, so they spend its budget.
pub async fn derive_facts<S: BlobStore>(
    store: &S,
    keys: &ReadKeys,
    config: &pb::Config,
    snapshot: &BlobId,
    source: &SourceKey,
    known: &StreamKnown,
) -> Result<Derived, DeriveError> {
    let sysid =
        stream_sysid(source).ok_or_else(|| malformed("the source is not a PostgreSQL stream"))?;
    let mut reader = open_reader(store, keys, config)?;
    match source.kind() {
        SourceType::PostgresWal => derive_wal(&mut reader, snapshot, sysid, known)
            .await
            .map(Derived::Wal),
        _ => derive_base(&mut reader, snapshot, sysid)
            .await
            .map(Derived::Base),
    }
}

async fn derive_wal<S: BlobStore>(
    reader: &mut Reader<S>,
    snapshot: &BlobId,
    sysid: u64,
    known: &StreamKnown,
) -> Result<WalFacts, DeriveError> {
    let root = reader.list_dir(snapshot, b"/").await.map_err(read_error)?;
    pg_physical::check_wal_batch_root(&root).map_err(layout)?;
    let children = reader
        .list_dir(snapshot, b"/wal")
        .await
        .map_err(read_error)?;
    let batch = pg_physical::check_wal_batch(&children, known.seg_size).map_err(layout)?;

    let mut timelines = known.timelines.clone();
    timelines.extend(batch.files.iter().map(|(name, _)| name.tli()));
    if timelines.len() > MAX_TIMELINES {
        return Err(malformed(format!(
            "the stream would have more than {MAX_TIMELINES} timelines"
        )));
    }

    let mut facts = WalFacts {
        sysid,
        files: Vec::with_capacity(batch.files.len()),
        histories: Vec::new(),
        backups: Vec::new(),
    };
    for (name, node) in &batch.files {
        fits_db(node.size, "a file size")?;
        let file_name = String::from_utf8_lossy(&node.name).into_owned();
        let digest = pg_physical::wal_content_digest(node);
        let (kind, segno) = match *name {
            WalName::Segment { segno, .. } => (FileKind::Segment, Some(segno)),
            WalName::Partial { segno, .. } => (FileKind::Partial, Some(segno)),
            WalName::History { .. } => (FileKind::History, None),
            WalName::Backup { segno, .. } => (FileKind::Backup, Some(segno)),
        };
        if let Some(segno) = segno {
            fits_db(segno, "a segment number")?;
        }
        let mut page_tli = None;
        match *name {
            WalName::Segment { .. } | WalName::Partial { .. } => {
                let seg_size = batch
                    .seg_size
                    .ok_or_else(|| malformed("a segment without a segment size"))?;
                let head = read_header(reader, node).await?;
                let header = pg_physical::parse_long_page_header(&head)
                    .ok_or_else(|| malformed("the first page of a segment is too short"))?;
                pg_physical::check_segment_header(&header, name, sysid, seg_size).map_err(
                    |mismatch| malformed(format!("the header of {file_name}: {mismatch:?}")),
                )?;
                page_tli = Some(header.tli);
            }
            WalName::History { tli } => {
                let bytes = read_small(reader, node, MAX_HISTORY_SIZE).await?;
                let entries = pg_physical::parse_history(&bytes, tli).map_err(layout)?;
                for entry in &entries {
                    fits_db(entry.switch_lsn.0, "a switch position")?;
                }
                facts.histories.push(HistoryRow {
                    tli,
                    digest,
                    entries,
                });
            }
            WalName::Backup { .. } => {
                let seg_size = batch
                    .seg_size
                    .ok_or_else(|| malformed("a backup file without a segment size"))?;
                let bytes = read_small(reader, node, MAX_BACKUP_FILE_SIZE).await?;
                let file =
                    pg_physical::parse_backup_file(&bytes, Some(seg_size)).map_err(layout)?;
                let label = &file.label;
                if pg_physical::backup_file_name(label.start_tli, label.start_lsn, seg_size)
                    != file_name
                {
                    return Err(malformed(format!(
                        "{file_name} does not carry the start of its own backup"
                    )));
                }
                fits_db(label.start_lsn.0, "a start position")?;
                fits_db(file.stop_lsn.0, "a stop position")?;
                facts.backups.push(BackupRow {
                    name: file_name.clone(),
                    digest,
                    start_lsn: label.start_lsn,
                    start_tli: label.start_tli,
                    stop_lsn: file.stop_lsn,
                    stop_tli: file.stop_tli,
                    stop_time_ms: file.stop_time_ms,
                });
            }
        }
        facts.files.push(WalFile {
            name: file_name,
            kind,
            tli: name.tli(),
            segno,
            size: node.size,
            mtime_ms: node.mtime.as_ref().map(timestamp_ms),
            digest,
            page_tli,
        });
    }
    Ok(facts)
}

async fn derive_base<S: BlobStore>(
    reader: &mut Reader<S>,
    snapshot: &BlobId,
    sysid: u64,
) -> Result<BaseFacts, DeriveError> {
    let root = reader.list_dir(snapshot, b"/").await.map_err(read_error)?;
    let top = pg_physical::check_base_top(&root).map_err(layout)?;
    let data = reader
        .list_dir(snapshot, b"/data")
        .await
        .map_err(read_error)?;
    let label_node = pg_physical::find_backup_label(&data).map_err(layout)?;
    let label_bytes = read_small(reader, label_node, MAX_LABEL_SIZE).await?;
    let label = pg_physical::parse_backup_label(&label_bytes, None).map_err(layout)?;
    fits_db(label.start_lsn.0, "a start position")?;
    fits_db(label.checkpoint_lsn.0, "a checkpoint position")?;

    let mapped: BTreeSet<u32> = match top.tablespace_map {
        Some(node) => {
            let bytes = read_small(reader, node, MAX_TABLESPACE_MAP_SIZE).await?;
            pg_physical::parse_tablespace_map(&bytes)
                .map_err(layout)?
                .into_iter()
                .map(|(oid, _)| oid)
                .collect()
        }
        None => BTreeSet::new(),
    };
    let mut stored: BTreeSet<u32> = BTreeSet::new();
    if top.tablespaces.is_some() {
        let children = reader
            .list_dir(snapshot, b"/tablespaces")
            .await
            .map_err(read_error)?;
        stored.extend(
            pg_physical::check_tablespaces(&children)
                .map_err(layout)?
                .into_iter()
                .map(|(oid, _)| oid),
        );
    }
    if stored != mapped {
        return Err(malformed(
            "the tablespace map and the tablespaces of the base differ",
        ));
    }

    let manifest = reader.snapshot(snapshot).await.map_err(read_error)?;
    let complete = !manifest.incomplete && manifest.errors_total == 0 && manifest.errors.is_empty();
    Ok(BaseFacts {
        sysid,
        start_lsn: label.start_lsn,
        start_tli: label.start_tli,
        checkpoint_lsn: label.checkpoint_lsn,
        label_time_ms: label.start_time_ms,
        complete,
    })
}

fn db(value: u64) -> anyhow::Result<i64> {
    i64::try_from(value).context("a position or size does not fit a database column")
}

fn digest_of(bytes: Vec<u8>) -> anyhow::Result<[u8; 32]> {
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| anyhow::anyhow!("a stored digest is not 32 bytes"))
}

fn small(value: i64, what: &str) -> anyhow::Result<u32> {
    u32::try_from(value).with_context(|| format!("a stored {what} is out of range"))
}

fn unsigned(value: i64, what: &str) -> anyhow::Result<u64> {
    u64::try_from(value).with_context(|| format!("a stored {what} is out of range"))
}

/// Rows of `pg_wal_files` leave only through `drop_facts` and `store_facts`, which keep
/// `pg_wal_conflicts`; a migration that deletes them must recount or clear `pg_wal_conflicts`.
const FACT_TABLES: [&str; 4] = [
    "pg_wal_files",
    "pg_timelines",
    "pg_backup_ends",
    "pg_base_backups",
];

/// Writes the facts of a verified snapshot and moves the version of its stream; running it
/// again for the same snapshot replaces its rows. The window is not computed here: its next
/// reader computes it, so a batch costs what the batch is, not what the stream is.
pub async fn store_facts(
    state: &AppState,
    repository_id: &str,
    host_id: &str,
    snapshot_id: &str,
    verified_at_ms: i64,
    derived: &Derived,
) -> anyhow::Result<()> {
    let sysid = match derived {
        Derived::Wal(wal) => wal.sysid,
        Derived::Base(base) => base.sysid,
    }
    .to_string();
    let mut tx = state.db.pool.begin().await?;
    lock_cluster(&mut tx, host_id, &sysid).await?;
    let replaced: WalRemoved = sqlx::query(
        "DELETE FROM pg_wal_files WHERE repository_id = $1 AND snapshot_id = $2 \
         RETURNING name, digest",
    )
    .bind(repository_id)
    .bind(snapshot_id)
    .fetch_all(&mut *tx)
    .await?
    .iter()
    .map(|row| Ok((row.try_get("name")?, row.try_get("digest")?)))
    .collect::<sqlx::Result<_>>()?;
    if !replaced.is_empty() {
        wal_rows_deleted(&mut tx, host_id, &sysid, &replaced).await?;
    }
    for table in FACT_TABLES.iter().skip(1) {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM {table} WHERE repository_id = $1 AND snapshot_id = $2"
        )))
        .bind(repository_id)
        .bind(snapshot_id)
        .execute(&mut *tx)
        .await?;
    }
    match derived {
        Derived::Wal(wal) => {
            for file in &wal.files {
                sqlx::query(
                    "INSERT INTO pg_wal_files (repository_id, host_id, sysid, snapshot_id, name, \
                     kind, tli, segno, size, mtime_ms, digest, page_tli) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
                )
                .bind(repository_id)
                .bind(host_id)
                .bind(&sysid)
                .bind(snapshot_id)
                .bind(&file.name)
                .bind(file.kind.as_str())
                .bind(i64::from(file.tli))
                .bind(file.segno.map(db).transpose()?)
                .bind(db(file.size)?)
                // Stored as the file says: the model caps what it shows, and needs the time
                // itself to tell which base ended before a moment.
                .bind(file.mtime_ms.unwrap_or(i64::MAX))
                .bind(file.digest.to_vec())
                .bind(file.page_tli.map(i64::from))
                .execute(&mut *tx)
                .await?;
                let conflict = sqlx::query(CONFLICT_CHECK_SQL)
                    .bind(host_id)
                    .bind(&sysid)
                    .bind(&file.name)
                    .bind(file.digest.to_vec())
                    .fetch_optional(&mut *tx)
                    .await?;
                if conflict.is_some() {
                    sqlx::query(
                        "UPDATE pg_wal_conflicts SET name = CASE WHEN name IS NULL OR $3 < name \
                         THEN $3 ELSE name END, seq = seq + 1 WHERE host_id = $1 AND sysid = $2",
                    )
                    .bind(host_id)
                    .bind(&sysid)
                    .bind(&file.name)
                    .execute(&mut *tx)
                    .await?;
                }
            }
            for history in &wal.histories {
                sqlx::query(
                    "INSERT INTO pg_timelines (repository_id, host_id, sysid, snapshot_id, tli, \
                     digest, entries_json) VALUES ($1, $2, $3, $4, $5, $6, $7)",
                )
                .bind(repository_id)
                .bind(host_id)
                .bind(&sysid)
                .bind(snapshot_id)
                .bind(i64::from(history.tli))
                .bind(history.digest.to_vec())
                .bind(serde_json::to_string(&history.entries)?)
                .execute(&mut *tx)
                .await?;
            }
            for end in &wal.backups {
                sqlx::query(
                    "INSERT INTO pg_backup_ends (repository_id, host_id, sysid, snapshot_id, name, \
                     digest, start_lsn, start_tli, stop_lsn, stop_tli, stop_time_ms) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
                )
                .bind(repository_id)
                .bind(host_id)
                .bind(&sysid)
                .bind(snapshot_id)
                .bind(&end.name)
                .bind(end.digest.to_vec())
                .bind(db(end.start_lsn.0)?)
                .bind(i64::from(end.start_tli))
                .bind(db(end.stop_lsn.0)?)
                .bind(i64::from(end.stop_tli))
                .bind(end.stop_time_ms)
                .execute(&mut *tx)
                .await?;
            }
        }
        Derived::Base(base) => {
            let time = base
                .label_time_ms
                .map_or(verified_at_ms, |at| at.min(verified_at_ms));
            sqlx::query(
                "INSERT INTO pg_base_backups (repository_id, snapshot_id, host_id, sysid, \
                 start_lsn, start_tli, checkpoint_lsn, label_time_ms, time_ms, complete) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            )
            .bind(repository_id)
            .bind(snapshot_id)
            .bind(host_id)
            .bind(&sysid)
            .bind(db(base.start_lsn.0)?)
            .bind(i64::from(base.start_tli))
            .bind(db(base.checkpoint_lsn.0)?)
            .bind(base.label_time_ms)
            .bind(time)
            .bind(i64::from(base.complete))
            .execute(&mut *tx)
            .await?;
        }
    }
    sqlx::query(
        "INSERT INTO pg_facts (repository_id, snapshot_id, state, verified_at_ms) \
         VALUES ($1, $2, 'done', $3) ON CONFLICT (repository_id, snapshot_id) \
         DO UPDATE SET state = 'done', verified_at_ms = excluded.verified_at_ms",
    )
    .bind(repository_id)
    .bind(snapshot_id)
    .bind(verified_at_ms)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO pg_streams (repository_id, host_id, sysid, facts_version) \
         VALUES ($1, $2, $3, 1) ON CONFLICT (repository_id, host_id, sysid) \
         DO UPDATE SET facts_version = pg_streams.facts_version + 1",
    )
    .bind(repository_id)
    .bind(host_id)
    .bind(&sysid)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Records that a signed snapshot does not read as what its source says; the backfill does not
/// look at it again, and no fact of it enters a stream.
async fn mark_malformed(
    state: &AppState,
    repository_id: &str,
    snapshot_id: &str,
    verified_at_ms: i64,
) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO pg_facts (repository_id, snapshot_id, state, verified_at_ms) \
         VALUES ($1, $2, 'malformed', $3) ON CONFLICT (repository_id, snapshot_id) DO NOTHING",
    )
    .bind(repository_id)
    .bind(snapshot_id)
    .bind(verified_at_ms)
    .execute(&state.db.pool)
    .await?;
    Ok(())
}

/// Reads the facts of the snapshot by their primary keys: a lookup by the key of the stream walks
/// all of its rows.
#[doc(hidden)]
pub fn touch_streams_sql() -> String {
    let streams = FACT_TABLES
        .map(|table| {
            format!(
                "SELECT host_id, sysid FROM {table} WHERE repository_id = $1 AND snapshot_id = $2"
            )
        })
        .join(" UNION ALL ");
    format!(
        "UPDATE pg_streams SET facts_version = facts_version + 1 \
         WHERE repository_id = $1 AND (host_id, sysid) IN ({streams})"
    )
}

/// Moves the version of every stream that has facts of these snapshots: the summary of the
/// window is computed again when the version changes.
pub async fn touch_streams(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    repository_id: &str,
    snapshot_ids: &[String],
) -> sqlx::Result<()> {
    let sql = touch_streams_sql();
    for snapshot_id in snapshot_ids {
        sqlx::query(sqlx::AssertSqlSafe(sql.clone()))
            .bind(repository_id)
            .bind(snapshot_id)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

/// Removes every fact of a snapshot that leaves the catalog, in the transaction that removes it.
pub async fn drop_facts(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    repository_id: &str,
    snapshot_id: &str,
) -> sqlx::Result<()> {
    let clusters: Vec<(String, String)> = sqlx::query(SNAPSHOT_CLUSTERS_SQL)
        .bind(repository_id)
        .bind(snapshot_id)
        .fetch_all(&mut **tx)
        .await?
        .iter()
        .map(|row| Ok((row.try_get("host_id")?, row.try_get("sysid")?)))
        .collect::<sqlx::Result<_>>()?;
    drop_facts_locked(tx, repository_id, snapshot_id, clusters).await
}

/// `drop_facts` after its clusters were read and before they are locked. Public so a test can
/// pass the list a racing writer made stale; the deleted rows name every cluster they touched.
#[doc(hidden)]
pub async fn drop_facts_locked(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    repository_id: &str,
    snapshot_id: &str,
    mut clusters: Vec<(String, String)>,
) -> sqlx::Result<()> {
    for (host_id, sysid) in &clusters {
        lock_cluster(tx, host_id, sysid).await?;
    }
    touch_streams(tx, repository_id, &[snapshot_id.to_owned()]).await?;
    let mut deleted: BTreeMap<(String, String), WalRemoved> = BTreeMap::new();
    for row in sqlx::query(
        "DELETE FROM pg_wal_files WHERE repository_id = $1 AND snapshot_id = $2 \
         RETURNING host_id, sysid, name, digest",
    )
    .bind(repository_id)
    .bind(snapshot_id)
    .fetch_all(&mut **tx)
    .await?
    {
        deleted
            .entry((row.try_get("host_id")?, row.try_get("sysid")?))
            .or_default()
            .push((row.try_get("name")?, row.try_get("digest")?));
    }
    for table in FACT_TABLES.iter().skip(1).chain(&["pg_facts"]) {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM {table} WHERE repository_id = $1 AND snapshot_id = $2"
        )))
        .bind(repository_id)
        .bind(snapshot_id)
        .execute(&mut **tx)
        .await?;
    }
    // A writer may have committed rows of another cluster after the list was read (READ COMMITTED).
    for late in deleted.keys() {
        if !clusters.contains(late) {
            lock_cluster(tx, &late.0, &late.1).await?;
            clusters.push(late.clone());
        }
    }
    for cluster in &clusters {
        let removed = deleted.get(cluster).map_or(&[][..], Vec::as_slice);
        wal_rows_deleted(tx, &cluster.0, &cluster.1, removed).await?;
    }
    Ok(())
}

/// The clusters of a snapshot's WAL files, in lock order. Materialized so that the planner reads
/// the snapshot's rows by the primary key instead of walking the stream index to skip the sort.
pub const SNAPSHOT_CLUSTERS_SQL: &str = "WITH f AS MATERIALIZED (SELECT host_id, sysid \
     FROM pg_wal_files WHERE repository_id = $1 AND snapshot_id = $2) \
     SELECT DISTINCT host_id, sysid FROM f ORDER BY host_id, sysid";
/// Another file of the cluster with this name and other contents.
pub const CONFLICT_CHECK_SQL: &str = "SELECT 1 FROM pg_wal_files \
     WHERE host_id = $1 AND sysid = $2 AND name = $3 AND digest <> $4 LIMIT 1";
/// How many contents the cluster holds for one file name.
pub const CONFLICT_NAME_SQL: &str = "SELECT COUNT(DISTINCT digest) AS n FROM pg_wal_files \
     WHERE host_id = $1 AND sysid = $2 AND name = $3";
/// The least file name the cluster holds with two contents.
pub const CONFLICT_RECOUNT_SQL: &str = "SELECT name FROM pg_wal_files \
     WHERE host_id = $1 AND sysid = $2 GROUP BY name HAVING COUNT(DISTINCT digest) > 1 \
     ORDER BY name LIMIT 1";

/// Takes the row of the cluster in `pg_wal_conflicts` before any of its WAL files is read or
/// removed, so every writer of a cluster, in any repository, waits for the one before it. An
/// empty `DO UPDATE` and not `DO NOTHING`: only the update locks an existing row on PostgreSQL.
async fn lock_cluster(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    host_id: &str,
    sysid: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO pg_wal_conflicts (host_id, sysid, name, dirty, seq, checked_at) \
         VALUES ($1, $2, NULL, 0, 0, 0) ON CONFLICT (host_id, sysid) \
         DO UPDATE SET seq = pg_wal_conflicts.seq",
    )
    .bind(host_id)
    .bind(sysid)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// The name and digest of every WAL file a removal took.
type WalRemoved = Vec<(String, Vec<u8>)>;

/// After the files `removed` left a locked cluster. Removing files creates no
/// conflict, so only a stored conflict that no longer holds marks a clean cluster, and only the
/// removal of a copy of a name that still has other contents starts a recount over. That is enough
/// because facts leave one snapshot at a time, each followed by this check.
async fn wal_rows_deleted(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    host_id: &str,
    sysid: &str,
    removed: &[(String, Vec<u8>)],
) -> sqlx::Result<()> {
    let row =
        sqlx::query("SELECT name, dirty FROM pg_wal_conflicts WHERE host_id = $1 AND sysid = $2")
            .bind(host_id)
            .bind(sysid)
            .fetch_one(&mut **tx)
            .await?;
    let name: Option<String> = row.try_get("name")?;
    let dirty: i64 = row.try_get("dirty")?;
    let mut mark = false;
    if dirty != 0 {
        for (name, digest) in removed {
            mark = sqlx::query(CONFLICT_CHECK_SQL)
                .bind(host_id)
                .bind(sysid)
                .bind(name)
                .bind(digest)
                .fetch_optional(&mut **tx)
                .await?
                .is_some();
            if mark {
                break;
            }
        }
    } else if let Some(name) = name {
        let n: i64 = sqlx::query(CONFLICT_NAME_SQL)
            .bind(host_id)
            .bind(sysid)
            .bind(&name)
            .fetch_one(&mut **tx)
            .await?
            .try_get("n")?;
        mark = n < 2;
    }
    if mark {
        sqlx::query(
            "UPDATE pg_wal_conflicts SET dirty = 1, seq = seq + 1 \
             WHERE host_id = $1 AND sysid = $2",
        )
        .bind(host_id)
        .bind(sysid)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

/// A marked cluster, as the recount read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictCheck {
    pub host_id: String,
    pub sysid: String,
    pub seq: i64,
}

/// The marked clusters checked longest ago.
pub async fn conflicts_to_check(
    state: &AppState,
    limit: usize,
) -> anyhow::Result<Vec<ConflictCheck>> {
    sqlx::query(
        "SELECT host_id, sysid, seq FROM pg_wal_conflicts WHERE dirty = 1 \
         ORDER BY checked_at, host_id, sysid LIMIT $1",
    )
    .bind(i64::try_from(limit).unwrap_or(i64::MAX))
    .fetch_all(&state.db.pool)
    .await
    .context("reading the clusters whose WAL conflicts to recount")?
    .iter()
    .map(|row| {
        Ok(ConflictCheck {
            host_id: row.try_get("host_id")?,
            sysid: row.try_get("sysid")?,
            seq: row.try_get("seq")?,
        })
    })
    .collect()
}

/// The least conflicting file name of one cluster, from its WAL files.
pub async fn count_conflict(
    state: &AppState,
    check: &ConflictCheck,
) -> anyhow::Result<Option<String>> {
    sqlx::query(CONFLICT_RECOUNT_SQL)
        .bind(&check.host_id)
        .bind(&check.sysid)
        .fetch_optional(&state.db.pool)
        .await
        .context("recounting the WAL conflicts of a cluster")?
        .map(|row| row.try_get("name"))
        .transpose()
        .map_err(Into::into)
}

/// Stores a recount unless the cluster moved since it was read; false when it moved. Only a
/// recorded conflict, a removal that changes which names conflict or could, and a recount move
/// `seq`, so ordinary batches, written or removed, do not defeat a recount.
pub async fn store_conflict(
    state: &AppState,
    check: &ConflictCheck,
    name: Option<&str>,
    now_ms: i64,
) -> anyhow::Result<bool> {
    let stored = sqlx::query(
        "UPDATE pg_wal_conflicts SET name = $1, dirty = 0, seq = seq + 1, checked_at = $2 \
         WHERE host_id = $3 AND sysid = $4 AND seq = $5",
    )
    .bind(name)
    .bind(now_ms)
    .bind(&check.host_id)
    .bind(&check.sysid)
    .bind(check.seq)
    .execute(&state.db.pool)
    .await
    .context("storing the WAL conflict of a cluster")?;
    if stored.rows_affected() > 0 {
        return Ok(true);
    }
    checked(state, check, now_ms).await?;
    Ok(false)
}

async fn checked(state: &AppState, check: &ConflictCheck, now_ms: i64) -> anyhow::Result<()> {
    sqlx::query("UPDATE pg_wal_conflicts SET checked_at = $1 WHERE host_id = $2 AND sysid = $3")
        .bind(now_ms)
        .bind(&check.host_id)
        .bind(&check.sysid)
        .execute(&state.db.pool)
        .await
        .context("recording when a cluster was checked")?;
    Ok(())
}

/// Recounts up to `limit` marked clusters, those checked longest ago first.
pub async fn recount_conflicts(state: &AppState, limit: usize, now_ms: i64) -> anyhow::Result<()> {
    for check in conflicts_to_check(state, limit).await? {
        let result = match count_conflict(state, &check).await {
            Ok(name) => store_conflict(state, &check, name.as_deref(), now_ms).await,
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            tracing::warn!(
                error = format!("{error:#}"),
                host = check.host_id,
                sysid = check.sysid,
                "cannot recount the WAL conflicts of a cluster"
            );
            checked(state, &check, now_ms).await?;
        }
    }
    Ok(())
}

/// The stored least conflicting file name of every cluster that has one; reads no WAL file.
pub async fn digest_conflicts(
    state: &AppState,
) -> anyhow::Result<HashMap<(String, String), String>> {
    sqlx::query("SELECT host_id, sysid, name FROM pg_wal_conflicts WHERE name IS NOT NULL")
        .fetch_all(&state.db.pool)
        .await
        .context("reading the WAL conflicts of the clusters")?
        .iter()
        .map(|row| {
            Ok((
                (row.try_get("host_id")?, row.try_get("sysid")?),
                row.try_get("name")?,
            ))
        })
        .collect()
}

pub async fn stream_version(
    state: &AppState,
    repository_id: &str,
    host_id: &str,
    sysid: u64,
) -> anyhow::Result<i64> {
    let row = sqlx::query(
        "SELECT facts_version FROM pg_streams \
         WHERE repository_id = $1 AND host_id = $2 AND sysid = $3",
    )
    .bind(repository_id)
    .bind(host_id)
    .bind(sysid.to_string())
    .fetch_optional(&state.db.pool)
    .await?;
    Ok(row.map_or(Ok(0), |row| row.try_get("facts_version"))?)
}

/// The segment size of a stream: that of the batch verified first.
async fn stream_seg_size(
    state: &AppState,
    repository_id: &str,
    host_id: &str,
    sysid: &str,
) -> anyhow::Result<Option<u64>> {
    let row = sqlx::query(
        "SELECT f.size FROM pg_wal_files f JOIN pg_facts p \
         ON p.repository_id = f.repository_id AND p.snapshot_id = f.snapshot_id \
         WHERE f.repository_id = $1 AND f.host_id = $2 AND f.sysid = $3 \
         AND f.kind IN ('segment', 'partial') ORDER BY p.verified_at_ms, f.snapshot_id LIMIT 1",
    )
    .bind(repository_id)
    .bind(host_id)
    .bind(sysid)
    .fetch_optional(&state.db.pool)
    .await?;
    row.map(|row| unsigned(row.try_get("size")?, "segment size"))
        .transpose()
}

pub async fn stream_known(
    state: &AppState,
    repository_id: &str,
    host_id: &str,
    sysid: u64,
) -> anyhow::Result<StreamKnown> {
    let sysid = sysid.to_string();
    let seg_size = stream_seg_size(state, repository_id, host_id, &sysid).await?;
    let rows = sqlx::query(
        "SELECT DISTINCT tli FROM pg_wal_files \
         WHERE repository_id = $1 AND host_id = $2 AND sysid = $3",
    )
    .bind(repository_id)
    .bind(host_id)
    .bind(&sysid)
    .fetch_all(&state.db.pool)
    .await?;
    let mut timelines = BTreeSet::new();
    for row in rows {
        timelines.insert(small(row.try_get("tli")?, "timeline")?);
    }
    Ok(StreamKnown {
        seg_size,
        timelines,
    })
}

/// Which snapshot a base of the window is.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainIndex {
    /// `BaseFact.id` is the position in this list.
    pub bases: Vec<String>,
    /// `BatchFact.id` is the position in this list; a restore plan needs it, the window does not.
    #[serde(skip)]
    pub batches: Vec<String>,
}

/// The rows of a stream whose snapshot is in the catalog, was not found failing by its last
/// verification and is not held back by cleanup, together with the verified facts of the
/// snapshot; `$1`, `$2`, `$3` are the repository, the host and the system identifier.
fn live_rows(columns: &str, table: &str) -> String {
    format!(
        "SELECT {columns} FROM {table} f \
         JOIN snapshots s ON s.id = f.snapshot_id AND s.repository_id = f.repository_id \
         JOIN pg_facts pf ON pf.repository_id = f.repository_id \
         AND pf.snapshot_id = f.snapshot_id AND pf.state = 'done' \
         WHERE f.repository_id = $1 AND f.host_id = $2 AND f.sysid = $3 \
         AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.snapshot_id = f.snapshot_id \
         AND j.verify_state = 'failed') \
         AND NOT EXISTS (SELECT 1 FROM gc_quarantine q WHERE q.repository_id = f.repository_id \
         AND q.snapshot_id = f.snapshot_id)"
    )
}

/// The batches whose segments are not of the size of the stream's: a chain takes nothing from
/// them.
async fn odd_sized(
    state: &AppState,
    repository_id: &str,
    host_id: &str,
    sysid: &str,
    seg_size: u64,
) -> anyhow::Result<HashSet<String>> {
    if seg_size == 0 {
        return Ok(HashSet::new());
    }
    let sql = format!(
        "{} AND f.kind IN ('segment', 'partial') AND f.size <> $4",
        live_rows("DISTINCT f.snapshot_id", "pg_wal_files")
    );
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(repository_id)
        .bind(host_id)
        .bind(sysid)
        .bind(db(seg_size)?)
        .fetch_all(&state.db.pool)
        .await?
        .iter()
        .map(|row| Ok(row.try_get("snapshot_id")?))
        .collect()
}

/// What of a stored restore plan the server would not take today.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanLoss {
    Base,
    /// A WAL batch of the plan.
    Snapshot(String),
    /// A WAL file of the plan that now has two contents.
    Conflict(String),
}

/// Compares a stored plan with the facts of today: the base and every batch are still live, and
/// no segment of the plan and no history of its line has a second content. The choice of files is
/// not made again. A history off the line is in the plan only to keep its timeline number taken,
/// so it may differ.
pub async fn lost_from_plan(
    state: &AppState,
    repository_id: &str,
    host_id: &str,
    sysid: u64,
    base: &str,
    plan: &StoredPlan,
) -> anyhow::Result<Option<PlanLoss>> {
    let text = sysid.to_string();
    let sql = format!(
        "{} AND f.snapshot_id = $4",
        live_rows("f.start_tli", "pg_base_backups")
    );
    let live_base = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(repository_id)
        .bind(host_id)
        .bind(&text)
        .bind(base)
        .fetch_optional(&state.db.pool)
        .await?;
    let Some(live_base) = live_base else {
        return Ok(Some(PlanLoss::Base));
    };

    // as the planner: the timeline restored to and those the base and the segments are of
    let base_tli = u32::try_from(live_base.try_get::<i64, _>("start_tli")?)?;
    let files = plan.wal.iter().flat_map(|batch| &batch.files);
    let line: HashSet<String> = files
        .filter(|name| !name.ends_with(".history"))
        .filter_map(|name| name.get(..8).map(str::to_owned))
        .chain(plan.path.last().map(|tli| format!("{tli:08X}")))
        .chain([format!("{base_tli:08X}")])
        .map(|tli| format!("{tli}.history"))
        .collect();
    let mut contents: HashMap<&str, Option<Vec<u8>>> = plan
        .wal
        .iter()
        .flat_map(|batch| &batch.files)
        .filter(|name| !name.ends_with(".history") || line.contains(*name))
        .map(|name| (name.as_str(), None))
        .collect();
    let mut missing: BTreeSet<&str> = plan.wal.iter().map(|b| b.snapshot.as_str()).collect();

    let seg_size = stream_seg_size(state, repository_id, host_id, &text)
        .await?
        .unwrap_or(0);
    let odd_size = odd_sized(state, repository_id, host_id, &text, seg_size).await?;
    let sql = live_rows("f.snapshot_id, f.name, f.digest", "pg_wal_files");
    let mut rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(repository_id)
        .bind(host_id)
        .bind(&text)
        .fetch(&state.db.pool);
    let mut conflict = None;
    while let Some(row) = rows.next().await {
        let row = row?;
        let snapshot: String = row.try_get("snapshot_id")?;
        if odd_size.contains(&snapshot) {
            continue;
        }
        missing.remove(snapshot.as_str());
        let name: String = row.try_get("name")?;
        if let Some(seen) = contents.get_mut(name.as_str()) {
            let digest: Vec<u8> = row.try_get("digest")?;
            if *seen.get_or_insert_with(|| digest.clone()) != digest {
                conflict = Some(name);
            }
        }
    }
    Ok(match missing.first() {
        Some(snapshot) => Some(PlanLoss::Snapshot((*snapshot).to_owned())),
        None => conflict.map(PlanLoss::Conflict),
    })
}

/// The facts of one stream, only from live, not failed and not quarantined snapshots.
pub async fn load_chain(
    state: &AppState,
    repository_id: &str,
    host_id: &str,
    sysid: u64,
) -> anyhow::Result<(ChainFacts, ChainIndex)> {
    let text = sysid.to_string();
    let pool = &state.db.pool;
    let bind = |sql: String| {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(repository_id.to_owned())
            .bind(host_id.to_owned())
            .bind(text.clone())
    };
    let seg_size = stream_seg_size(state, repository_id, host_id, &text)
        .await?
        .unwrap_or(0);

    let odd_size = odd_sized(state, repository_id, host_id, &text, seg_size).await?;

    let sql = format!(
        "{} ORDER BY f.snapshot_id",
        live_rows("DISTINCT f.snapshot_id, pf.verified_at_ms", "pg_wal_files")
    );
    let mut index = ChainIndex::default();
    let mut batch_of: HashMap<String, u32> = HashMap::new();
    let mut facts = ChainFacts {
        seg_size,
        ..ChainFacts::default()
    };
    for row in bind(sql).fetch_all(pool).await? {
        let snapshot: String = row.try_get("snapshot_id")?;
        if odd_size.contains(&snapshot) {
            continue;
        }
        let id = u32::try_from(facts.batches.len())?;
        facts.batches.push(BatchFact {
            id,
            time_cap_ms: row.try_get("verified_at_ms")?,
        });
        batch_of.insert(snapshot.clone(), id);
        index.batches.push(snapshot);
    }

    let sql = format!(
        "{} AND f.kind = 'segment' ORDER BY f.snapshot_id, f.tli, f.segno",
        live_rows(
            "f.snapshot_id, f.tli, f.segno, f.digest, f.mtime_ms, f.page_tli",
            "pg_wal_files"
        )
    );
    for row in bind(sql).fetch_all(pool).await? {
        let snapshot: String = row.try_get("snapshot_id")?;
        let Some(&batch) = batch_of.get(&snapshot) else {
            continue;
        };
        let segno: Option<i64> = row.try_get("segno")?;
        let page_tli: Option<i64> = row.try_get("page_tli")?;
        facts.segments.push(SegmentFact {
            tli: small(row.try_get("tli")?, "timeline")?,
            segno: unsigned(
                segno.context("a stored segment has no number")?,
                "segment number",
            )?,
            // A row from before the column is unusable until it is read again.
            page_tli: page_tli
                .map(|t| small(t, "page timeline"))
                .transpose()?
                .unwrap_or(0),
            digest: digest_of(row.try_get("digest")?)?,
            mtime_ms: row.try_get("mtime_ms")?,
            batch,
        });
    }

    let sql = format!(
        "{} ORDER BY f.snapshot_id, f.tli",
        live_rows(
            "f.snapshot_id, f.tli, f.digest, f.entries_json",
            "pg_timelines"
        )
    );
    for row in bind(sql).fetch_all(pool).await? {
        let snapshot: String = row.try_get("snapshot_id")?;
        let Some(&batch) = batch_of.get(&snapshot) else {
            continue;
        };
        let json: String = row.try_get("entries_json")?;
        facts.histories.push(HistoryFact {
            tli: small(row.try_get("tli")?, "timeline")?,
            digest: digest_of(row.try_get("digest")?)?,
            entries: serde_json::from_str(&json).context("a stored history is not readable")?,
            batch,
        });
    }

    let sql = format!(
        "{} ORDER BY f.snapshot_id, f.name",
        live_rows(
            "f.snapshot_id, f.name, f.digest, f.start_lsn, f.start_tli, f.stop_lsn, f.stop_tli, \
             f.stop_time_ms",
            "pg_backup_ends"
        )
    );
    for row in bind(sql).fetch_all(pool).await? {
        let snapshot: String = row.try_get("snapshot_id")?;
        let Some(&batch) = batch_of.get(&snapshot) else {
            continue;
        };
        facts.backup_ends.push(BackupEndFact {
            name: row.try_get("name")?,
            digest: digest_of(row.try_get("digest")?)?,
            start_lsn: Lsn(unsigned(row.try_get("start_lsn")?, "position")?),
            start_tli: small(row.try_get("start_tli")?, "timeline")?,
            stop_lsn: Lsn(unsigned(row.try_get("stop_lsn")?, "position")?),
            stop_tli: small(row.try_get("stop_tli")?, "timeline")?,
            stop_time_ms: row.try_get("stop_time_ms")?,
            batch,
        });
    }

    let sql = format!(
        "{} ORDER BY f.snapshot_id",
        live_rows(
            "f.snapshot_id, f.start_lsn, f.start_tli, f.checkpoint_lsn, f.time_ms, f.complete",
            "pg_base_backups"
        )
    );
    for row in bind(sql).fetch_all(pool).await? {
        let id = u32::try_from(index.bases.len())?;
        facts.bases.push(BaseFact {
            id,
            start_lsn: Lsn(unsigned(row.try_get("start_lsn")?, "position")?),
            start_tli: small(row.try_get("start_tli")?, "timeline")?,
            checkpoint_lsn: Lsn(unsigned(row.try_get("checkpoint_lsn")?, "position")?),
            time_ms: row.try_get("time_ms")?,
            complete: row.try_get::<i64, _>("complete")? != 0,
        });
        index.bases.push(row.try_get("snapshot_id")?);
    }
    Ok((facts, index))
}

/// The `(timeline, segment)` of every segment of a stream the server has a row for, also of
/// snapshots [`load_chain`] leaves out: a restore must know the archive went further than what
/// it can use.
pub async fn known_segments(
    state: &AppState,
    repository_id: &str,
    host_id: &str,
    sysid: u64,
) -> anyhow::Result<Vec<(u32, u64)>> {
    sqlx::query(
        "SELECT DISTINCT tli, segno FROM pg_wal_files \
         WHERE repository_id = $1 AND host_id = $2 AND sysid = $3 AND kind = 'segment'",
    )
    .bind(repository_id)
    .bind(host_id)
    .bind(sysid.to_string())
    .fetch_all(&state.db.pool)
    .await?
    .iter()
    .map(|row| {
        let segno: Option<i64> = row.try_get("segno")?;
        Ok((
            small(row.try_get("tli")?, "timeline")?,
            unsigned(
                segno.context("a stored segment has no number")?,
                "segment number",
            )?,
        ))
    })
    .collect()
}

/// The signed PostgreSQL snapshots whose facts the server has not read; `s` is `snapshots`.
const UNREAD_SNAPSHOTS: &str = "s.source_type IN ('postgres-wal', 'postgres-cluster') \
     AND s.verified_by = 'server' AND s.verified_at IS NOT NULL AND s.host_id IS NOT NULL \
     AND NOT EXISTS (SELECT 1 FROM pg_facts f WHERE f.repository_id = s.repository_id \
     AND f.snapshot_id = s.id)";

/// How many snapshots of one stream [`backfill`] has yet to read, as after a rebuild of the
/// catalog. Until it has, the server does not know where the archive ends.
pub async fn unread_snapshots(
    state: &AppState,
    repository_id: &str,
    host_id: &str,
    sysid: u64,
) -> anyhow::Result<u64> {
    let sql = format!(
        "SELECT COUNT(*) AS n FROM snapshots s WHERE s.repository_id = $1 AND s.host_id = $2 \
         AND s.source_ref IN ($3, $4) AND {UNREAD_SNAPSHOTS}"
    );
    let n = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(repository_id)
        .bind(host_id)
        .bind(format!("postgres-wal/{sysid}"))
        .bind(format!("postgres-cluster/{sysid}"))
        .fetch_one(&state.db.pool)
        .await?
        .try_get("n")?;
    unsigned(n, "count of snapshots")
}

/// The uploaded WAL batches of a stream whose check has not ended.
pub struct UncheckedBatches {
    pub count: u64,
    /// When the server learned of the oldest one; the clock of the agent does not count.
    pub oldest_ms: Option<i64>,
}

pub async fn unchecked_batches(
    state: &AppState,
    host_id: &str,
    sysid: u64,
) -> anyhow::Result<UncheckedBatches> {
    let row = sqlx::query(
        "SELECT COUNT(*) AS n, MIN(COALESCE(s.received_at, j.queued_at)) AS oldest FROM jobs j \
         LEFT JOIN snapshots s ON s.id = j.snapshot_id WHERE j.host_id = $1 \
         AND j.source = 'wal' AND j.source_ref = $2 AND j.verify_state IN ('pending', 'running')",
    )
    .bind(host_id)
    .bind(format!("postgres-wal/{sysid}"))
    .fetch_one(&state.db.pool)
    .await?;
    Ok(UncheckedBatches {
        count: unsigned(row.try_get("n")?, "count of WAL batches")?,
        oldest_ms: row.try_get("oldest")?,
    })
}

/// Another host that archived WAL of the same cluster into the repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PgOtherHostDto {
    pub id: String,
    pub name: String,
}

pub async fn other_hosts(
    state: &AppState,
    repository_id: &str,
    host_id: &str,
    sysid: u64,
) -> anyhow::Result<Vec<PgOtherHostDto>> {
    sqlx::query(
        "SELECT p.host_id, COALESCE(a.hostname, p.host_id) AS name FROM pg_streams p \
         LEFT JOIN agents a ON a.id = p.host_id \
         WHERE p.repository_id = $1 AND p.host_id <> $2 AND p.sysid = $3 \
         AND EXISTS (SELECT 1 FROM pg_wal_files f WHERE f.repository_id = p.repository_id \
         AND f.host_id = p.host_id AND f.sysid = p.sysid) ORDER BY name, p.host_id",
    )
    .bind(repository_id)
    .bind(host_id)
    .bind(sysid.to_string())
    .fetch_all(&state.db.pool)
    .await?
    .iter()
    .map(|row| {
        Ok(PgOtherHostDto {
            id: row.try_get("host_id")?,
            name: row.try_get("name")?,
        })
    })
    .collect()
}

/// Whether the server has heard of the cluster on the host: a fact of it or a report of its agent.
pub async fn known_cluster(
    state: &AppState,
    repository_id: &str,
    host_id: &str,
    sysid: u64,
) -> anyhow::Result<bool> {
    Ok(sqlx::query(
        "SELECT 1 FROM pg_streams WHERE repository_id = $1 AND host_id = $2 AND sysid = $3 \
         UNION ALL SELECT 1 FROM pg_archive_status WHERE host_id = $2 AND sysid = $3",
    )
    .bind(repository_id)
    .bind(host_id)
    .bind(sysid.to_string())
    .fetch_optional(&state.db.pool)
    .await?
    .is_some())
}

/// Reads the facts of the signed `postgres-wal` and `postgres-cluster` snapshots of a repository
/// that have none, as after a rebuild of the catalog. The window caps the time of a segment by the
/// time the server signed, which the rebuilt row carries, as when the facts were first read.
/// Stops when the verification budget is spent; the rest waits for the next pass.
pub async fn backfill(state: &AppState, repository_id: &str) -> anyhow::Result<u64> {
    let sql = format!(
        "SELECT s.id, s.host_id, s.source_ref, s.verified_at FROM snapshots s \
         WHERE s.repository_id = $1 AND {UNREAD_SNAPSHOTS} ORDER BY s.verified_at, s.id"
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(repository_id)
        .fetch_all(&state.db.pool)
        .await?;
    if rows.is_empty() {
        return Ok(0);
    }
    let source = crate::catalog::open_repository(state, repository_id).await?;
    let budget = std::sync::Arc::new(ReadBudget::new(state.config.verify.max_read_bytes));
    let store = Metered::new(
        &source.store,
        budget.clone(),
        state.verify_memory.clone(),
        state.config.verify.memory_bytes,
    );
    let locks = crate::maintenance::attest::verify::repo_locks(repository_id);
    let mut stored = 0;
    for row in rows {
        let id: String = row.try_get("id")?;
        let host: String = row.try_get("host_id")?;
        let verified_at: i64 = row.try_get("verified_at")?;
        let key = SourceKey::parse(&row.try_get::<String, _>("source_ref")?);
        let (Some(snapshot), Some(key)) = (parse_hex32(&id), key.ok()) else {
            continue;
        };
        let Some(sysid) = stream_sysid(&key) else {
            continue;
        };
        if budget.exceeded() {
            break;
        }
        let known = stream_known(state, repository_id, &host, sysid).await?;
        let _sweep = locks.sweep.read().await;
        let _slot = state.verify_slots.clone().acquire_owned().await?;
        let derived = derive_facts(
            &store,
            &source.keys,
            &source.config,
            &snapshot,
            &key,
            &known,
        )
        .await;
        match derived {
            Ok(derived) => {
                store_facts(state, repository_id, &host, &id, verified_at, &derived).await?;
                stored += 1;
            }
            Err(DeriveError::Malformed(reason)) => {
                tracing::warn!(repository = repository_id, snapshot = %hex32(&snapshot), reason, "a signed PostgreSQL snapshot does not read as its source says");
                mark_malformed(state, repository_id, &id, verified_at).await?;
            }
            Err(DeriveError::Read(error)) => {
                tracing::warn!(repository = repository_id, snapshot = %hex32(&snapshot), %error, "the facts of a PostgreSQL snapshot could not be read; they are tried again later");
            }
        }
    }
    Ok(stored)
}

/// The time and the first position of a base backup, kept with the window so that a reader does
/// not load the chain to show them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseMeta {
    pub time_ms: i64,
    pub start_lsn: Lsn,
}

/// The window of a stream as of one version of its facts. `window.bases[i]`, `bases[i]` and
/// `index.bases[i]` describe the same base.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowSummary {
    pub window: Window,
    pub index: ChainIndex,
    pub bases: Vec<BaseMeta>,
    /// The first gap after the newest base that restores on the timeline the cluster writes now,
    /// which need not be the timeline of `window`. A summary stored without the field is computed again.
    #[serde(deserialize_with = "Option::deserialize")]
    pub chain_gap: Option<Gap>,
    /// The bases retention never forgets, see [`bases_to_keep`]; `None` keeps all of them.
    #[serde(deserialize_with = "Option::deserialize")]
    pub keep_bases: Option<Vec<u32>>,
    /// Since when the stream has snapshots the server has not read, see [`unread_snapshots`]: what
    /// the window misses may only not be read yet.
    #[serde(default)]
    pub unread_since: Option<i64>,
    #[serde(skip)]
    pub facts_version: i64,
    /// When `chain_gap` was first seen.
    #[serde(skip)]
    pub gap_seen_at: Option<i64>,
}

/// The model's window; a stream without any segment has no segment size, and its bases wait for
/// WAL instead of being broken.
fn window_of(facts: &ChainFacts) -> Window {
    if facts.seg_size > 0 {
        return lodestore_format::pg_chain::window(facts, None);
    }
    Window {
        timeline: None,
        ambiguous_timeline: false,
        leaves: Vec::new(),
        timelines: Vec::new(),
        intervals: Vec::new(),
        gaps: Vec::new(),
        bases: facts
            .bases
            .iter()
            .map(|base| BaseState {
                base: base.id,
                state: BaseStateKind::WaitingWal,
                stop_lsn: None,
                timeline: None,
            })
            .collect(),
        needed_bases: BTreeMap::new(),
        last_segment: None,
    }
}

/// The timeline of the segment closed last, among the timelines `counts` accepts.
fn written_last(facts: &ChainFacts, counts: impl Fn(u32) -> bool) -> Option<u32> {
    facts
        .segments
        .iter()
        .filter(|s| counts(s.tli))
        .max_by_key(|s| {
            let cap = facts
                .batches
                .get(s.batch as usize)
                .map_or(0, |b| b.time_cap_ms);
            (s.mtime_ms.min(cap), s.tli)
        })
        .map(|s| s.tli)
}

/// The bases needed on the leaves of the window, on the timeline written last and on the ones a
/// switch may just have started, of which no WAL is checked yet: that of the newest base and the
/// highest known. `None` when one of them has no usable history: which older bases it needs is
/// then unknown.
fn bases_to_keep(facts: &ChainFacts, window: &Window) -> Option<Vec<u32>> {
    let newest = facts.bases.iter().max_by_key(|b| b.time_ms);
    let timelines: BTreeSet<u32> = window
        .timeline
        .into_iter()
        .chain(window.leaves.iter().copied())
        .chain(written_last(facts, |_| true))
        .chain(newest.map(|b| b.start_tli))
        .chain(window.timelines.last().map(|t| t.tli))
        .collect();
    let usable = |tli: u32| window.timelines.iter().any(|t| t.tli == tli && t.usable);
    timelines.iter().all(|&tli| usable(tli)).then(|| {
        timelines
            .iter()
            .filter_map(|tli| window.needed_bases.get(tli))
            .flatten()
            .copied()
            .collect()
    })
}

/// The first gap after the newest base that restores on the timeline the cluster writes now: the
/// usable one of the segment closed last. Not the highest number, because a data directory put
/// back after a restore goes on with its old timeline, and not the one of `shown`, which follows
/// the data that reaches furthest. An interval names only the earliest base of its stretch of WAL,
/// so the gap is found by the position where the base ends.
fn chain_gap(facts: &ChainFacts, shown: &Window) -> Option<Gap> {
    let usable: BTreeSet<u32> = shown
        .timelines
        .iter()
        .filter(|t| t.usable)
        .map(|t| t.tli)
        .collect();
    let live = written_last(facts, |tli| usable.contains(&tli))?;
    let on_live;
    let window = if shown.timeline == Some(live) {
        shown
    } else {
        on_live = lodestore_format::pg_chain::window(facts, Some(live));
        &on_live
    };
    let stop = window
        .bases
        .iter()
        .filter(|base| base.state == BaseStateKind::Restorable && base.timeline == Some(live))
        .max_by_key(|base| facts.bases.get(base.base as usize).map(|b| b.time_ms))?
        .stop_lsn?;
    window
        .gaps
        .iter()
        .filter(|gap| gap.tli == live && gap.after_lsn >= stop)
        .min_by_key(|gap| gap.after_lsn)
        .cloned()
}

/// Computes the window of a stream from its facts and stores it with the version the facts had
/// when they were read. The write never replaces a newer version, so of two racing refreshes the
/// one that read newer facts stays; the same version is replaced, which repairs an unreadable row.
pub async fn refresh_window(
    state: &AppState,
    repository_id: &str,
    host_id: &str,
    sysid: u64,
) -> anyhow::Result<WindowSummary> {
    let version = stream_version(state, repository_id, host_id, sysid).await?;
    let unread = unread_snapshots(state, repository_id, host_id, sysid).await? > 0;
    let (facts, index) = load_chain(state, repository_id, host_id, sysid).await?;
    let window = window_of(&facts);
    let chain_gap = chain_gap(&facts, &window);
    let keep_bases = bases_to_keep(&facts, &window);
    let after = chain_gap
        .as_ref()
        .and_then(|gap| i64::try_from(gap.after_lsn.0).ok());
    let bases = facts
        .bases
        .iter()
        .map(|base| BaseMeta {
            time_ms: base.time_ms,
            start_lsn: base.start_lsn,
        })
        .collect();
    let text = sysid.to_string();
    let now = now_ms();
    let before = sqlx::query(
        "SELECT summary_json, gap_seen_at FROM pg_windows \
         WHERE repository_id = $1 AND host_id = $2 AND sysid = $3",
    )
    .bind(repository_id)
    .bind(host_id)
    .bind(&text)
    .fetch_optional(&state.db.pool)
    .await?;
    let (kept, unread_before) = match before {
        Some(row) => {
            let was: Option<WindowSummary> =
                serde_json::from_str(&row.try_get::<String, _>("summary_json")?).ok();
            let unread_before = was.as_ref().and_then(|was| was.unread_since);
            let kept = was
                .and_then(|was| was.chain_gap)
                .zip(row.try_get::<Option<i64>, _>("gap_seen_at")?);
            (kept, unread_before)
        }
        None => (None, None),
    };
    let gap_seen_at = chain_gap.as_ref().map(|gap| match kept {
        Some((was, at)) if (was.tli, was.after_lsn) == (gap.tli, gap.after_lsn) => at,
        _ => now,
    });
    let summary = WindowSummary {
        window,
        index,
        bases,
        chain_gap,
        keep_bases,
        unread_since: unread.then(|| unread_before.unwrap_or(now)),
        facts_version: version,
        gap_seen_at,
    };
    sqlx::query(
        "INSERT INTO pg_windows (repository_id, host_id, sysid, facts_version, summary_json, \
         computed_at, gap_after_lsn, gap_seen_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
         ON CONFLICT (repository_id, host_id, sysid) DO UPDATE SET \
         facts_version = excluded.facts_version, summary_json = excluded.summary_json, \
         computed_at = excluded.computed_at, gap_after_lsn = excluded.gap_after_lsn, \
         gap_seen_at = excluded.gap_seen_at WHERE pg_windows.facts_version <= excluded.facts_version",
    )
    .bind(repository_id)
    .bind(host_id)
    .bind(&text)
    .bind(version)
    .bind(serde_json::to_string(&summary)?)
    .bind(now)
    .bind(after)
    .bind(gap_seen_at)
    .execute(&state.db.pool)
    .await?;
    Ok(summary)
}

/// The window as it was stored, however far the facts moved since; `None` when there is none or
/// it does not read.
pub async fn stored_window(
    state: &AppState,
    repository_id: &str,
    host_id: &str,
    sysid: u64,
) -> anyhow::Result<Option<WindowSummary>> {
    let Some(row) = sqlx::query(
        "SELECT facts_version, summary_json, gap_seen_at FROM pg_windows \
         WHERE repository_id = $1 AND host_id = $2 AND sysid = $3",
    )
    .bind(repository_id)
    .bind(host_id)
    .bind(sysid.to_string())
    .fetch_optional(&state.db.pool)
    .await?
    else {
        return Ok(None);
    };
    let json: String = row.try_get("summary_json")?;
    let Ok(mut summary) = serde_json::from_str::<WindowSummary>(&json) else {
        return Ok(None);
    };
    summary.facts_version = row.try_get("facts_version")?;
    summary.gap_seen_at = row.try_get("gap_seen_at")?;
    Ok(Some(summary))
}

/// The stored window of a stream; computed again only when the facts of the stream moved on
/// since it was stored, and then by one caller at a time.
pub async fn window_summary(
    state: &AppState,
    repository_id: &str,
    host_id: &str,
    sysid: u64,
) -> anyhow::Result<WindowSummary> {
    let version = stream_version(state, repository_id, host_id, sysid).await?;
    let current = async || {
        anyhow::Ok(
            stored_window(state, repository_id, host_id, sysid)
                .await?
                .filter(|summary| summary.facts_version >= version),
        )
    };
    if let Some(summary) = current().await? {
        return Ok(summary);
    }
    let lock = state
        .catalog
        .pair_lock(&format!("{repository_id}/window/{sysid}"), host_id);
    let _computing = lock.lock().await;
    if let Some(summary) = current().await? {
        return Ok(summary);
    }
    refresh_window(state, repository_id, host_id, sysid).await
}

/// How many clusters of one host the server keeps archive facts for.
pub const MAX_ARCHIVE_CLUSTERS: usize = 16;
const MAX_ARCHIVE_JSON: usize = 8 * 1024;

/// What the agent measured of one cluster's archiving, as the server keeps it. Every field is a
/// claim of the agent, shown and never trusted for a decision.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ArchiveFacts {
    pub server_id: String,
    pub port: u32,
    pub data_dir: String,
    pub archive_mode_on: bool,
    pub archive_command_ours: bool,
    pub archive_library_empty: bool,
    pub expected_archive_command: String,
    pub archive_timeout_s: u32,
    pub restart_pending: bool,
    pub wal_level: String,
    pub standby: bool,
    pub unavailable_reason: String,
    pub oldest_ready_age_s: i64,
    pub ready_count: u32,
    pub last_archived_age_s: i64,
    pub last_archived_wal: String,
    pub last_failed_age_s: i64,
    pub failed_count: u64,
    pub pg_wal_bytes: u64,
    pub pg_wal_fs_free_bytes: u64,
    pub pg_wal_fs_total_bytes: u64,
    pub spool_same_fs: bool,
    pub spool_bytes: u64,
    pub spool_limit_bytes: u64,
    pub spool_oldest_pending_age_s: i64,
    pub conflicts_total: u64,
    pub last_conflict_name: String,
    pub refusals_total: u64,
    pub last_refusal_code: String,
    pub last_refusal_age_s: i64,
    pub last_accept_age_s: i64,
}

impl From<&PgArchiveFacts> for ArchiveFacts {
    fn from(f: &PgArchiveFacts) -> Self {
        ArchiveFacts {
            server_id: f.server_id.clone(),
            port: f.port,
            data_dir: clip(&f.data_dir),
            archive_mode_on: f.archive_mode_on,
            archive_command_ours: f.archive_command_ours,
            archive_library_empty: f.archive_library_empty,
            expected_archive_command: clip(&f.expected_archive_command),
            archive_timeout_s: f.archive_timeout_s,
            restart_pending: f.restart_pending,
            wal_level: clip(&f.wal_level),
            standby: f.standby,
            unavailable_reason: clip(&f.unavailable_reason),
            oldest_ready_age_s: f.oldest_ready_age_s,
            ready_count: f.ready_count,
            last_archived_age_s: f.last_archived_age_s,
            last_archived_wal: clip(&f.last_archived_wal),
            last_failed_age_s: f.last_failed_age_s,
            failed_count: f.failed_count,
            pg_wal_bytes: f.pg_wal_bytes,
            pg_wal_fs_free_bytes: f.pg_wal_fs_free_bytes,
            pg_wal_fs_total_bytes: f.pg_wal_fs_total_bytes,
            spool_same_fs: f.spool_same_fs,
            spool_bytes: f.spool_bytes,
            spool_limit_bytes: f.spool_limit_bytes,
            spool_oldest_pending_age_s: f.spool_oldest_pending_age_s,
            conflicts_total: f.conflicts_total,
            last_conflict_name: clip(&f.last_conflict_name),
            refusals_total: f.refusals_total,
            last_refusal_code: clip(&f.last_refusal_code),
            last_refusal_age_s: f.last_refusal_age_s,
            last_accept_age_s: f.last_accept_age_s,
        }
    }
}

/// The facts a heartbeat carries, to the tables: at most [`MAX_ARCHIVE_CLUSTERS`] clusters whose
/// identifier is a decimal `u64` and whose facts stay under 8 KiB. A cluster the heartbeat does
/// not name any more is deleted: the agent sends every cluster that archived through it.
pub async fn record_archive(
    state: &AppState,
    host_id: &str,
    facts: &[PgArchiveFacts],
) -> anyhow::Result<()> {
    let mut accepted: Vec<(String, String, ArchiveFacts)> = Vec::new();
    for fact in facts {
        if accepted.len() >= MAX_ARCHIVE_CLUSTERS {
            break;
        }
        let Ok(sysid) = fact.server_id.parse::<u64>() else {
            continue;
        };
        let sysid = sysid.to_string();
        let mut stored = ArchiveFacts::from(fact);
        stored.server_id.clone_from(&sysid);
        let json = serde_json::to_string(&stored)?;
        if json.len() > MAX_ARCHIVE_JSON || accepted.iter().any(|(id, _, _)| *id == sysid) {
            continue;
        }
        accepted.push((sysid, json, stored));
    }
    let now = now_ms();
    let mut tx = state.db.begin_write().await?;
    for (sysid, json, facts) in &accepted {
        let before = sqlx::query(
            "SELECT conflicts_total, conflicts_seen_at, unavailable_since FROM pg_archive_status \
             WHERE host_id = $1 AND sysid = $2",
        )
        .bind(host_id)
        .bind(sysid)
        .fetch_optional(&mut *tx)
        .await?;
        let conflicts = i64::try_from(facts.conflicts_total).unwrap_or(i64::MAX);
        let (was_total, was_seen, was_unavailable) = match &before {
            Some(row) => (
                row.try_get::<i64, _>("conflicts_total")?,
                row.try_get::<Option<i64>, _>("conflicts_seen_at")?,
                row.try_get::<Option<i64>, _>("unavailable_since")?,
            ),
            None => (conflicts, None, None),
        };
        let seen = if conflicts > was_total {
            Some(now)
        } else {
            was_seen
        };
        let unavailable =
            (!facts.unavailable_reason.is_empty()).then(|| was_unavailable.unwrap_or(now));
        sqlx::query(
            "INSERT INTO pg_archive_status (host_id, sysid, received_at, facts_json, \
             conflicts_total, conflicts_seen_at, unavailable_since) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (host_id, sysid) DO UPDATE SET \
             received_at = excluded.received_at, facts_json = excluded.facts_json, \
             conflicts_total = excluded.conflicts_total, \
             conflicts_seen_at = excluded.conflicts_seen_at, \
             unavailable_since = excluded.unavailable_since",
        )
        .bind(host_id)
        .bind(sysid)
        .bind(now)
        .bind(json)
        .bind(conflicts)
        .bind(seen)
        .bind(unavailable)
        .execute(&mut *tx)
        .await?;
    }
    let present: Vec<String> = (0..accepted.len()).map(|n| format!("${}", n + 2)).collect();
    let not_named = if present.is_empty() {
        String::new()
    } else {
        format!(" AND sysid NOT IN ({})", present.join(", "))
    };
    let mut delete = sqlx::query(sqlx::AssertSqlSafe(format!(
        "DELETE FROM pg_archive_status WHERE host_id = $1{not_named}"
    )))
    .bind(host_id);
    for (sysid, _, _) in &accepted {
        delete = delete.bind(sysid);
    }
    delete.execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

/// Remembers the last refusal of a WAL batch job of a cluster, for the alert that says why the
/// archive does not move. Only clusters the host already has a row for, or up to the limit of
/// clusters per host, get one: an agent cannot grow the table by naming clusters.
pub async fn note_wal_refusal(
    state: &AppState,
    host_id: &str,
    sysid: u64,
    code: &str,
) -> anyhow::Result<()> {
    let text = sysid.to_string();
    let now = now_ms();
    let updated = sqlx::query(
        "UPDATE pg_archive_status SET last_wal_refusal = $3, last_wal_refusal_at = $4 \
         WHERE host_id = $1 AND sysid = $2",
    )
    .bind(host_id)
    .bind(&text)
    .bind(code)
    .bind(now)
    .execute(&state.db.pool)
    .await?
    .rows_affected();
    if updated > 0 {
        return Ok(());
    }
    let known: i64 = sqlx::query("SELECT COUNT(*) AS n FROM pg_archive_status WHERE host_id = $1")
        .bind(host_id)
        .fetch_one(&state.db.pool)
        .await?
        .try_get("n")?;
    if usize::try_from(known).unwrap_or(usize::MAX) >= MAX_ARCHIVE_CLUSTERS {
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO pg_archive_status (host_id, sysid, received_at, facts_json, conflicts_total, \
         last_wal_refusal, last_wal_refusal_at) VALUES ($1, $2, 0, '', 0, $3, $4) \
         ON CONFLICT (host_id, sysid) DO UPDATE SET last_wal_refusal = excluded.last_wal_refusal, \
         last_wal_refusal_at = excluded.last_wal_refusal_at",
    )
    .bind(host_id)
    .bind(&text)
    .bind(code)
    .bind(now)
    .execute(&state.db.pool)
    .await?;
    Ok(())
}

/// Same as [`note_wal_refusal`] for the job a refusal is about, found by its stream key.
pub async fn note_wal_refusal_of_job(
    state: &AppState,
    host_id: &str,
    job_id: &str,
    code: &str,
) -> anyhow::Result<()> {
    let key: Option<String> =
        sqlx::query("SELECT source_ref FROM jobs WHERE id = $1 AND host_id = $2")
            .bind(job_id)
            .bind(host_id)
            .fetch_optional(&state.db.pool)
            .await?
            .map(|row| row.try_get("source_ref"))
            .transpose()?
            .flatten();
    if let Some(sysid) = key
        .and_then(|key| SourceKey::parse(&key).ok())
        .as_ref()
        .and_then(stream_sysid)
    {
        note_wal_refusal(state, host_id, sysid, code).await?;
    }
    Ok(())
}

fn rfc3339(ms: i64) -> Option<String> {
    Timestamp::from_millisecond(ms).ok().map(|t| t.to_string())
}

#[derive(Serialize, ToSchema)]
pub struct TimelineDto {
    pub tli: u32,
    pub parent: Option<u32>,
    /// Where the timeline split off its parent, like `0/5000000`.
    pub switch_lsn: Option<String>,
    /// False when its `.history` file is missing, does not read or has two contents.
    pub usable: bool,
}

/// A stretch of positions one base backup restores into.
#[derive(Serialize, ToSchema)]
pub struct IntervalDto {
    pub tli: u32,
    pub start_lsn: String,
    /// Where the archived WAL of the interval ends.
    pub end_lsn: String,
    /// The highest position the server promises as a target. Below `start_lsn` when the
    /// interval promises no position target.
    pub max_target_lsn: String,
    /// RFC 3339 UTC. Approximate: the time a segment was closed.
    pub start_time: String,
    /// RFC 3339 UTC. Approximate: the time a segment was closed.
    pub end_time: String,
    pub base_snapshot_id: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct GapDto {
    pub tli: u32,
    pub after_lsn: String,
    pub before_lsn: String,
    /// RFC 3339 UTC, approximate.
    pub from_time: String,
    /// RFC 3339 UTC, approximate.
    pub to_time: String,
    /// `missing_segment`, `conflict` or `timeline_mismatch` (the first page of the file names
    /// a timeline that cannot be there).
    pub reason: String,
    /// The WAL file that is missing, has two contents or names another timeline.
    pub name: String,
}

#[derive(Serialize, ToSchema)]
pub struct BaseDto {
    pub snapshot_id: String,
    /// RFC 3339 UTC.
    pub time: String,
    pub start_lsn: String,
    pub stop_lsn: Option<String>,
    pub timeline: Option<u32>,
    /// `restorable`, `waiting_wal` (the WAL it needs is not all here yet) or `broken`.
    pub state: String,
}

#[derive(Serialize, ToSchema)]
pub struct LastSegmentDto {
    pub name: String,
    /// RFC 3339 UTC, approximate.
    pub time: String,
}

/// What the agent measured of the archiving of the cluster. It does not change the window, the
/// gaps or the state of any base.
#[derive(Serialize, ToSchema)]
pub struct ArchiveDto {
    /// `archive_mode` is on. Absent when the agent could not ask the cluster.
    pub mode_ok: Option<bool>,
    /// `archive_command` is the one of this agent.
    pub command_ok: Option<bool>,
    /// `archive_library` is empty.
    pub library_ok: Option<bool>,
    pub restart_needed: Option<bool>,
    /// The statements that point the cluster at the agent, and a line about the restart; empty
    /// when the cluster is set up or could not be asked.
    pub alter_system_lines: Vec<String>,
    /// The spool and `pg_wal` are on one filesystem.
    pub spool_same_fs: bool,
    /// The last segment PostgreSQL archived: a figure, not a sign of failure.
    pub last_archived: Option<LastSegmentDto>,
    pub oldest_ready_age_s: Option<i64>,
    pub ready_count: u32,
    pub pg_wal_bytes: u64,
    pub pg_wal_free_pct: Option<f64>,
    pub spool_bytes: u64,
    pub spool_limit_bytes: u64,
    pub facts_age_s: i64,
    pub unavailable_reason: Option<String>,
    /// RFC 3339 UTC.
    pub unavailable_since: Option<String>,
    pub refusals_total: u64,
    pub last_refusal_code: Option<String>,
    /// The code of the last WAL batch job the server refused.
    pub last_wal_refusal: Option<String>,
    /// RFC 3339 UTC.
    pub last_wal_refusal_at: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct RecoveryWindowDto {
    pub sysid: String,
    /// The WAL segment size of the stream, in bytes; 0 until a segment arrived.
    pub seg_size: u64,
    /// The timeline the window is on.
    pub timeline: Option<u32>,
    /// Two timelines have WAL of their own after a fork; `leaves` lists both.
    pub ambiguous_timeline: bool,
    pub leaves: Vec<u32>,
    pub timelines: Vec<TimelineDto>,
    pub intervals: Vec<IntervalDto>,
    pub gaps: Vec<GapDto>,
    pub bases: Vec<BaseDto>,
    pub last_segment: Option<LastSegmentDto>,
    /// WAL batches of the stream the server has not finished checking.
    pub pending_verification: u32,
    /// Absent until the agent reported the cluster.
    pub archive: Option<ArchiveDto>,
    /// Other hosts with WAL of this cluster in the repository, as after a failover to another
    /// machine. The window is of this host's WAL only.
    pub other_hosts: Vec<PgOtherHostDto>,
}

fn alter_system_lines(facts: &ArchiveFacts) -> Vec<String> {
    let set_up = facts.archive_mode_on && facts.archive_command_ours && facts.archive_library_empty;
    if set_up || !facts.unavailable_reason.is_empty() || facts.expected_archive_command.is_empty() {
        return Vec::new();
    }
    vec![
        "ALTER SYSTEM SET archive_mode = 'on';".to_owned(),
        format!(
            "ALTER SYSTEM SET archive_command = '{}';",
            facts.expected_archive_command.replace('\'', "''")
        ),
        "ALTER SYSTEM SET archive_timeout = '60s';".to_owned(),
        "-- Restart PostgreSQL afterwards: archive_mode takes effect only after a restart."
            .to_owned(),
    ]
}

fn some_age(age: i64) -> Option<i64> {
    (age >= 0).then_some(age)
}

fn some_text(text: &str) -> Option<String> {
    (!text.is_empty()).then(|| text.to_owned())
}

async fn archive_of(
    state: &AppState,
    host_id: &str,
    sysid: &str,
) -> anyhow::Result<Option<ArchiveDto>> {
    let Some(row) = sqlx::query(
        "SELECT received_at, facts_json, unavailable_since, last_wal_refusal, \
         last_wal_refusal_at FROM pg_archive_status WHERE host_id = $1 AND sysid = $2",
    )
    .bind(host_id)
    .bind(sysid)
    .fetch_optional(&state.db.pool)
    .await?
    else {
        return Ok(None);
    };
    let json: String = row.try_get("facts_json")?;
    if json.is_empty() {
        return Ok(None);
    }
    let facts: ArchiveFacts = serde_json::from_str(&json).context("stored archive facts")?;
    let measured = facts.unavailable_reason.is_empty();
    let flag = |value: bool| measured.then_some(value);
    let free_pct = (facts.pg_wal_fs_total_bytes > 0).then(|| {
        let free = u128::from(facts.pg_wal_fs_free_bytes.min(facts.pg_wal_fs_total_bytes));
        let tenths = free * 1000 / u128::from(facts.pg_wal_fs_total_bytes);
        f64::from(u32::try_from(tenths).unwrap_or(1000)) / 10.0
    });
    Ok(Some(ArchiveDto {
        mode_ok: flag(facts.archive_mode_on),
        command_ok: flag(facts.archive_command_ours),
        library_ok: flag(facts.archive_library_empty),
        restart_needed: flag(facts.restart_pending),
        alter_system_lines: alter_system_lines(&facts),
        spool_same_fs: facts.spool_same_fs,
        last_archived: some_age(facts.last_archived_age_s)
            .filter(|_| !facts.last_archived_wal.is_empty())
            .and_then(|age| {
                Some(LastSegmentDto {
                    name: facts.last_archived_wal.clone(),
                    time: rfc3339(now_ms().saturating_sub(age.saturating_mul(1000)))?,
                })
            }),
        oldest_ready_age_s: some_age(facts.oldest_ready_age_s),
        ready_count: facts.ready_count,
        pg_wal_bytes: facts.pg_wal_bytes,
        pg_wal_free_pct: free_pct,
        spool_bytes: facts.spool_bytes,
        spool_limit_bytes: facts.spool_limit_bytes,
        facts_age_s: now_ms().saturating_sub(row.try_get("received_at")?) / 1000,
        unavailable_reason: some_text(&facts.unavailable_reason),
        unavailable_since: row
            .try_get::<Option<i64>, _>("unavailable_since")?
            .and_then(rfc3339),
        refusals_total: facts.refusals_total,
        last_refusal_code: some_text(&facts.last_refusal_code),
        last_wal_refusal: row.try_get("last_wal_refusal")?,
        last_wal_refusal_at: row
            .try_get::<Option<i64>, _>("last_wal_refusal_at")?
            .and_then(rfc3339),
    }))
}

fn dto_of(
    sysid: &str,
    seg_size: u64,
    summary: &WindowSummary,
    pending: u32,
    archive: Option<ArchiveDto>,
    other_hosts: Vec<PgOtherHostDto>,
) -> RecoveryWindowDto {
    let window = &summary.window;
    let snapshot = |base: u32| summary.index.bases.get(base as usize).cloned();
    let time = |ms: i64| rfc3339(ms).unwrap_or_default();
    RecoveryWindowDto {
        sysid: sysid.to_owned(),
        seg_size,
        timeline: window.timeline,
        ambiguous_timeline: window.ambiguous_timeline,
        leaves: window.leaves.clone(),
        timelines: window
            .timelines
            .iter()
            .map(|t| TimelineDto {
                tli: t.tli,
                parent: t.parent,
                switch_lsn: t.switch_lsn.map(|l| l.to_string()),
                usable: t.usable,
            })
            .collect(),
        intervals: window
            .intervals
            .iter()
            .map(|i| IntervalDto {
                tli: i.tli,
                start_lsn: i.start_lsn.to_string(),
                end_lsn: i.end_lsn.to_string(),
                max_target_lsn: i.max_target_lsn.to_string(),
                start_time: time(i.start_time_ms),
                end_time: time(i.end_time_ms),
                base_snapshot_id: snapshot(i.base),
            })
            .collect(),
        gaps: window
            .gaps
            .iter()
            .map(|g| GapDto {
                tli: g.tli,
                after_lsn: g.after_lsn.to_string(),
                before_lsn: g.before_lsn.to_string(),
                from_time: time(g.from_time_ms),
                to_time: time(g.to_time_ms),
                reason: match g.reason {
                    GapReason::MissingSegment => "missing_segment",
                    GapReason::Conflict => "conflict",
                    GapReason::TimelineMismatch => "timeline_mismatch",
                }
                .to_owned(),
                name: g.name.clone(),
            })
            .collect(),
        bases: window
            .bases
            .iter()
            .filter_map(|b| {
                let meta = summary.bases.get(b.base as usize)?;
                Some(BaseDto {
                    snapshot_id: snapshot(b.base)?,
                    time: time(meta.time_ms),
                    start_lsn: meta.start_lsn.to_string(),
                    stop_lsn: b.stop_lsn.map(|l| l.to_string()),
                    timeline: b.timeline,
                    state: match b.state {
                        BaseStateKind::Restorable => "restorable",
                        BaseStateKind::WaitingWal => "waiting_wal",
                        BaseStateKind::Broken => "broken",
                    }
                    .to_owned(),
                })
            })
            .collect(),
        last_segment: window
            .last_segment
            .as_ref()
            .map(|(name, ms)| LastSegmentDto {
                name: name.clone(),
                time: time(*ms),
            }),
        pending_verification: pending,
        archive,
        other_hosts,
    }
}

#[utoipa::path(
    get,
    tag = "Restore",
    summary = "The recovery window of a PostgreSQL cluster",
    description = "Which base backups of the cluster restore, up to which position, where the archived WAL has holes and what the agent measured of the archiving. The server computes the window from the WAL files and base backups it read itself; the times are approximate, the time a WAL segment was closed. The agent's own measurements (`archive`) do not change the window.",
    security(("session" = []), ("bearer" = ["snapshots:read"])),
    path = "/api/v1/hosts/{id}/postgres/{sysid}/recovery-window",
    params(
        ("id" = String, Path, description = "Host id"),
        ("sysid" = String, Path, description = "The system identifier of the cluster, decimal"),
    ),
    responses(
        (status = 200, description = "The window", body = RecoveryWindowDto),
        (status = 404, description = "Unknown host, or no data of that cluster on it", body = ErrorBody),
    )
)]
pub async fn recovery_window(
    State(state): State<AppState>,
    _auth: Scoped<SnapshotsRead>,
    Path((id, sysid_text)): Path<(String, String)>,
) -> Result<Json<RecoveryWindowDto>, ApiError> {
    let unknown = || ApiError::NotFound("No data of that cluster was found on the host.".into());
    let repository_id: String = sqlx::query("SELECT repository_id FROM agents WHERE id = $1")
        .bind(&id)
        .fetch_optional(&state.db.pool)
        .await?
        .ok_or_else(|| ApiError::NotFound("host not found".into()))?
        .try_get("repository_id")?;
    let sysid: u64 = sysid_text.parse().map_err(|_| unknown())?;
    let sysid_text = sysid.to_string();
    if !known_cluster(&state, &repository_id, &id, sysid)
        .await
        .map_err(ApiError::Internal)?
    {
        return Err(unknown());
    }
    let summary = window_summary(&state, &repository_id, &id, sysid)
        .await
        .map_err(ApiError::Internal)?;
    let seg_size = stream_seg_size(&state, &repository_id, &id, &sysid_text)
        .await
        .map_err(ApiError::Internal)?
        .unwrap_or(0);
    let pending = unchecked_batches(&state, &id, sysid)
        .await
        .map_err(ApiError::Internal)?
        .count;
    let archive = archive_of(&state, &id, &sysid_text)
        .await
        .map_err(ApiError::Internal)?;
    let others = other_hosts(&state, &repository_id, &id, sysid)
        .await
        .map_err(ApiError::Internal)?;
    Ok(Json(dto_of(
        &sysid_text,
        seg_size,
        &summary,
        u32::try_from(pending).unwrap_or(u32::MAX),
        archive,
        others,
    )))
}
