//! What the server itself read from `postgres-wal` batches and `postgres-cluster` bases: names,
//! digests, segment headers, `.history` and `.backup` files and the `backup_label`. The agent's
//! claims in the snapshot meta are never consulted; the rows here are the only input of the
//! recovery window.

use std::collections::{BTreeSet, HashMap, HashSet};

use anyhow::Context;
use lodestore_format::crypto::{BLOB_TYPE_DATA, BlobId};
use lodestore_format::index::{hex32, parse_hex32};
use lodestore_format::keys::ReadKeys;
use lodestore_format::pb;
use lodestore_format::pg_chain::{
    BackupEndFact, BaseFact, BatchFact, ChainFacts, HistoryFact, SegmentFact,
};
use lodestore_format::pg_physical::{
    self, HistoryEntry, Lsn, MAX_BACKUP_FILE_SIZE, MAX_HISTORY_SIZE, MAX_LABEL_SIZE,
    MAX_TABLESPACE_MAP_SIZE, MAX_TIMELINES, WalName,
};
use lodestore_format::reader::Reader;
use lodestore_format::source::{SourceKey, SourceType};
use lodestore_format::store::{BlobStore, Metered, ReadBudget};
use sqlx::Row;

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
    /// As the node says; capped by the verification time when stored.
    pub mtime_ms: Option<i64>,
    pub digest: [u8; 32],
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
    if top.tablespaces.is_some() {
        let children = reader
            .list_dir(snapshot, b"/tablespaces")
            .await
            .map_err(read_error)?;
        for (oid, _) in pg_physical::check_tablespaces(&children).map_err(layout)? {
            if !mapped.contains(&oid) {
                return Err(malformed("a tablespace is not in the tablespace map"));
            }
        }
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

const FACT_TABLES: [&str; 4] = [
    "pg_wal_files",
    "pg_timelines",
    "pg_backup_ends",
    "pg_base_backups",
];

/// Writes the facts of a verified snapshot and moves the version of its stream; running it
/// again for the same snapshot replaces its rows.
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
    for table in FACT_TABLES {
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
                let mtime = file
                    .mtime_ms
                    .map_or(verified_at_ms, |at| at.min(verified_at_ms));
                sqlx::query(
                    "INSERT INTO pg_wal_files (repository_id, host_id, sysid, snapshot_id, name, \
                     kind, tli, segno, size, mtime_ms, digest) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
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
                .bind(mtime)
                .bind(file.digest.to_vec())
                .execute(&mut *tx)
                .await?;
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
                .bind(end.stop_time_ms.map(|at| at.min(verified_at_ms)))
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

/// Moves the version of every stream that has facts of these snapshots: the summary of the
/// window is computed again when the version changes.
pub async fn touch_streams(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    repository_id: &str,
    snapshot_ids: &[String],
) -> sqlx::Result<()> {
    let present = FACT_TABLES
        .iter()
        .map(|table| {
            format!(
                "EXISTS (SELECT 1 FROM {table} t WHERE t.repository_id = pg_streams.repository_id \
                 AND t.host_id = pg_streams.host_id AND t.sysid = pg_streams.sysid \
                 AND t.snapshot_id = $2)"
            )
        })
        .collect::<Vec<_>>()
        .join(" OR ");
    let sql = format!(
        "UPDATE pg_streams SET facts_version = facts_version + 1 \
         WHERE repository_id = $1 AND ({present})"
    );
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
    touch_streams(tx, repository_id, &[snapshot_id.to_owned()]).await?;
    for table in FACT_TABLES.iter().chain(&["pg_facts"]) {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM {table} WHERE repository_id = $1 AND snapshot_id = $2"
        )))
        .bind(repository_id)
        .bind(snapshot_id)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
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

/// Which snapshot a batch or a base of the window is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChainIndex {
    /// `BatchFact.id` is the position in this list.
    pub batches: Vec<String>,
    /// `BaseFact.id` is the position in this list.
    pub bases: Vec<String>,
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

    let odd_size: HashSet<String> = if seg_size == 0 {
        HashSet::new()
    } else {
        let sql = format!(
            "{} AND f.kind IN ('segment', 'partial') AND f.size <> $4",
            live_rows("DISTINCT f.snapshot_id", "pg_wal_files")
        );
        bind(sql)
            .bind(db(seg_size)?)
            .fetch_all(pool)
            .await?
            .iter()
            .map(|row| row.try_get("snapshot_id"))
            .collect::<Result<_, _>>()?
    };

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
        let id = u32::try_from(index.batches.len())?;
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
            "f.snapshot_id, f.tli, f.segno, f.digest, f.mtime_ms",
            "pg_wal_files"
        )
    );
    for row in bind(sql).fetch_all(pool).await? {
        let snapshot: String = row.try_get("snapshot_id")?;
        let Some(&batch) = batch_of.get(&snapshot) else {
            continue;
        };
        let segno: Option<i64> = row.try_get("segno")?;
        facts.segments.push(SegmentFact {
            tli: small(row.try_get("tli")?, "timeline")?,
            segno: unsigned(
                segno.context("a stored segment has no number")?,
                "segment number",
            )?,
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

/// Reads the facts of the signed `postgres-wal` and `postgres-cluster` snapshots of a repository
/// that have none, as after a rebuild of the catalog. The time of a segment is capped by the
/// time the server signed, which the rebuilt row carries, as when the facts were first read.
/// Stops when the verification budget is spent; the rest waits for the next pass.
pub async fn backfill(state: &AppState, repository_id: &str) -> anyhow::Result<u64> {
    let rows = sqlx::query(
        "SELECT s.id, s.host_id, s.source_ref, s.verified_at FROM snapshots s \
         WHERE s.repository_id = $1 AND s.source_type IN ('postgres-wal', 'postgres-cluster') \
         AND s.verified_by = 'server' AND s.verified_at IS NOT NULL AND s.host_id IS NOT NULL \
         AND NOT EXISTS (SELECT 1 FROM pg_facts f WHERE f.repository_id = s.repository_id \
         AND f.snapshot_id = s.id) ORDER BY s.verified_at, s.id",
    )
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
