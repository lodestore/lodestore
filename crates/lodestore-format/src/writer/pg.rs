//! Backs up a batch of PostgreSQL WAL archive files as a snapshot whose root
//! is the directory `wal`; see [`crate::pg_physical`] for the layout. The
//! snapshot is written in a second step, so the caller can drop it when
//! something else about the batch is not right.

use std::fs::File;
use std::io::Read;

use super::{
    BackupOptions, BackupOutcome, BackupProgress, Deadline, MAX_CONTENT_IDS, Session, Writer,
    hostname, now,
};
use crate::chunker::Chunker;
use crate::crypto::{BLOB_TYPE_DATA, BlobId};
use crate::error::{Error, Result};
use crate::pb;
use crate::pg_physical::{
    MAX_BATCH_BYTES, MAX_BATCH_FILES, META_PG_LAYOUT, PG_LAYOUT_VERSION, WAL_DIR, check_wal_batch,
};
use crate::source::{self, Meta, SourceKey, SourceType};
use crate::store::BlobStore;

const WAL_PATH: &[u8] = b"/wal";
pub const META_WAL_FIRST: &str = "wal_first";
pub const META_WAL_LAST: &str = "wal_last";
pub const META_WAL_FILES: &str = "wal_files";

/// One archive file of a batch: an open descriptor, so the bytes that are
/// hashed and uploaded are the bytes of one inode whatever happens to the name.
#[derive(Debug)]
pub struct WalBatchFile {
    pub name: String,
    pub file: File,
    /// The size when the file was opened; the file must still have it.
    pub size: u64,
    pub mtime_ms: i64,
}

/// What a WAL batch backup records besides the files.
#[derive(Debug)]
pub struct PgWalBatch {
    /// A `postgres-wal` key.
    pub key: SourceKey,
    /// What the source claims besides the layout (`server_version`); shown
    /// only, nothing decides on it.
    pub meta: Meta,
    pub files: Vec<WalBatchFile>,
    /// The segment size of the cluster, when the agent knows it; a batch of
    /// `.history` and `.backup` files alone cannot be told from names without it.
    pub seg_size: Option<u64>,
}

/// An uploaded batch whose snapshot is not written yet. The snapshot is
/// written only by [`PendingPg::commit`]; dropping it writes none.
#[derive(Debug)]
pub struct PendingPg {
    snapshot: pb::Snapshot,
    deadline: Option<Deadline>,
    root_tree: BlobId,
    time: pb::Timestamp,
    stats: pb::SnapshotStats,
    digests: Vec<(String, [u8; 32])>,
}

impl PendingPg {
    pub fn stats(&self) -> &pb::SnapshotStats {
        &self.stats
    }

    /// The BLAKE3 of the bytes of each file, in name order: what the agent
    /// records before it lets go of its copy.
    pub fn digests(&self) -> Vec<(String, [u8; 32])> {
        self.digests.clone()
    }

    pub async fn commit<S: BlobStore>(self, writer: &mut Writer<S>) -> Result<BackupOutcome> {
        Deadline::check(self.deadline)?;
        let snapshot_id = writer.put_snapshot(&self.snapshot).await?;
        Ok(BackupOutcome {
            snapshot_id,
            root_tree: self.root_tree,
            time: self.time,
            stats: self.stats,
            incomplete: false,
            errors_total: 0,
            warnings_total: 0,
        })
    }
}

/// Hashes what passes through and refuses a file that is longer or shorter
/// than the size the batch promised.
struct Counted<R> {
    inner: R,
    hasher: blake3::Hasher,
    read: u64,
}

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        self.read = self.read.saturating_add(n as u64);
        Ok(n)
    }
}

fn timestamp(ms: i64) -> pb::Timestamp {
    pb::Timestamp {
        seconds: ms.div_euclid(1000),
        nanos: u32::try_from(ms.rem_euclid(1000) * 1_000_000).unwrap_or(0),
    }
}

impl<S: BlobStore> Writer<S> {
    /// Uploads the files of `batch` as the files of `wal/` and returns the
    /// snapshot to commit. A file that is not of its promised size, a batch
    /// the server would refuse, `options.cancel` and the deadline upload what
    /// was read, return the error and leave no snapshot.
    pub async fn backup_pg_wal_batch(
        &mut self,
        mut batch: PgWalBatch,
        mut options: BackupOptions<'_>,
        progress: &dyn Fn(&BackupProgress),
    ) -> Result<PendingPg> {
        if batch.key.kind() != SourceType::PostgresWal {
            return Err(Error::InvalidInput(
                "a WAL batch has a postgres-wal source key".into(),
            ));
        }
        if options.source.is_some() {
            return Err(Error::InvalidInput(
                "a WAL batch takes its source from PgWalBatch".into(),
            ));
        }
        if batch.files.is_empty() || batch.files.len() > MAX_BATCH_FILES {
            return Err(Error::InvalidInput(format!(
                "a WAL batch has from 1 to {MAX_BATCH_FILES} files"
            )));
        }
        batch.files.sort_by(|a, b| a.name.cmp(&b.name));
        let promised = batch
            .files
            .iter()
            .try_fold(0u64, |sum, f| sum.checked_add(f.size))
            .filter(|sum| *sum <= MAX_BATCH_BYTES)
            .ok_or_else(|| {
                Error::InvalidInput(format!("a WAL batch has at most {MAX_BATCH_BYTES} bytes"))
            })?;
        let mut meta = std::mem::take(&mut batch.meta);
        let segments: Vec<&str> = batch
            .files
            .iter()
            .map(|f| f.name.as_str())
            .filter(|n| n.len() == 24)
            .collect();
        let shown = [
            (META_PG_LAYOUT, Some(PG_LAYOUT_VERSION.to_owned())),
            (META_WAL_FILES, Some(batch.files.len().to_string())),
            (META_WAL_FIRST, segments.first().map(|n| (*n).to_owned())),
            (META_WAL_LAST, segments.last().map(|n| (*n).to_owned())),
        ];
        for (key, value) in shown {
            if let Some(value) = value
                && meta.insert(key.to_owned(), value).is_some()
            {
                return Err(Error::InvalidInput(format!(
                    "the source meta of a WAL batch may not set {key}"
                )));
            }
        }
        let recorded = source::encode(&batch.key, &meta)?;

        let started = options.time.unwrap_or_else(now);
        let parent_id = options.parent.as_ref().map(|p| p.id().to_vec());
        let uid = rustix::process::getuid().as_raw();
        let gid = rustix::process::getgid().as_raw();

        let mut run = Session::new(self, progress);
        run.apply(&mut options);
        let mut nodes = Vec::with_capacity(batch.files.len());
        let mut digests = Vec::with_capacity(batch.files.len());
        let mut total = 0u64;
        for item in batch.files {
            let path = [WAL_PATH, b"/", item.name.as_bytes()].concat();
            let mut counted = Counted {
                inner: item.file.take(item.size.saturating_add(1)),
                hasher: blake3::Hasher::new(),
                read: 0,
            };
            let mut content = Vec::new();
            let mut failure = None;
            for chunk in Chunker::new(&mut counted, &run.w.keys.k_id, run.w.keys.cdc_seed) {
                let chunk = match chunk {
                    Ok(chunk) => chunk,
                    Err(e) => {
                        failure = Some(e);
                        break;
                    }
                };
                if let Some(e) = run.stopped() {
                    failure = Some(e);
                    break;
                }
                run.add_blob(BLOB_TYPE_DATA, chunk.id, &chunk.data).await?;
                content.push(chunk.id.to_vec());
                if content.len() > MAX_CONTENT_IDS {
                    failure = Some(Error::InvalidInput(
                        "a WAL file has too many chunks for one tree entry".into(),
                    ));
                    break;
                }
                run.cur_read = run.cur_read.saturating_add(chunk.data.len() as u64);
                run.report(false, &path);
            }
            if failure.is_none() && counted.read != item.size {
                failure = Some(Error::InvalidInput(format!(
                    "{} changed while it was read: {} bytes were promised, {} found",
                    item.name,
                    item.size,
                    if counted.read > item.size {
                        "more".to_owned()
                    } else {
                        counted.read.to_string()
                    }
                )));
            }
            if let Some(e) = failure {
                run.wind_down().await?;
                return Err(e);
            }
            total = total.saturating_add(item.size);
            run.cur_read = 0;
            run.stats.files_new += 1;
            run.stats.bytes_read = total;
            run.stats.bytes_total = total;
            run.files_done += 1;
            run.report(false, &path);
            digests.push((item.name.clone(), *counted.hasher.finalize().as_bytes()));
            nodes.push(pb::Node {
                name: item.name.into_bytes(),
                r#type: pb::NodeType::File as i32,
                mode: 0o600,
                uid,
                gid,
                size: item.size,
                mtime: Some(timestamp(item.mtime_ms)),
                content,
                ..Default::default()
            });
        }
        debug_assert_eq!(total, promised);
        if let Err(e) = check_wal_batch(&nodes, batch.seg_size) {
            run.wind_down().await?;
            return Err(Error::InvalidInput(format!("not a valid WAL batch: {e}")));
        }

        let mut wal = super::ct::synthetic(WAL_DIR, pb::NodeType::Dir, 0o700, started);
        wal.uid = uid;
        wal.gid = gid;
        wal.subtrees = run.write_tree(nodes).await?;
        run.stats.dirs += 1;
        let root_tree = run.write_root(vec![wal]).await?;
        run.wind_down().await?;

        let stats = run.stats;
        let snapshot = pb::Snapshot {
            time: Some(started),
            hostname: options.hostname.unwrap_or_else(hostname),
            paths: vec![WAL_PATH.to_vec()],
            tags: options.tags,
            parent: parent_id.unwrap_or_default(),
            root_tree: root_tree.to_vec(),
            stats: Some(stats),
            index_refs: run.refs.iter().map(|r| r.to_vec()).collect(),
            agent_id: options.agent_id.unwrap_or_default(),
            source: recorded,
            program_version: format!("lodestore-format {}", env!("CARGO_PKG_VERSION")),
            ..Default::default()
        };
        Ok(PendingPg {
            snapshot,
            deadline: options.deadline,
            root_tree,
            time: started,
            stats,
            digests,
        })
    }
}
