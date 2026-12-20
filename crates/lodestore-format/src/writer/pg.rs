//! Backs up PostgreSQL for point-in-time recovery: a batch of WAL archive
//! files as a snapshot whose root is the directory `wal`, and a base backup of
//! a cluster as `data`, `tablespaces`, `config` and `tablespace_map`; see
//! [`crate::pg_physical`] for the layouts. A snapshot is written in a second
//! step, so the caller can drop it when something else about it is not right.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{FileType, Mode, OFlags, Stat, fstat};

use super::{
    BackupOptions, BackupOutcome, BackupProgress, Deadline, MAX_CONTENT_IDS, MAX_ISSUES, Session,
    Writer, hostname, now,
};
use crate::chunker::Chunker;
use crate::crypto::{BLOB_TYPE_DATA, BlobId};
use crate::error::{Error, Result};
use crate::fs::meta;
use crate::fs::walk::Walker;
use crate::pb;
use crate::pg_physical::{
    BACKUP_LABEL, CONFIG_DIR, DATA_DIR, MAX_BATCH_BYTES, MAX_BATCH_FILES, MAX_LABEL_SIZE,
    MAX_TABLESPACE_MAP_SIZE, META_PG_LAYOUT, PG_LAYOUT_VERSION, PgdataEntry, TABLESPACE_MAP,
    TABLESPACES_DIR, WAL_DIR, check_wal_batch, parse_backup_label, parse_tablespace_map,
    pgdata_entry,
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

const DATA_PATH: &[u8] = b"/data";
const TABLESPACES_PATH: &[u8] = b"/tablespaces";
const MAX_CONFIG_FILE_BYTES: u64 = 8 << 20;

/// What a base backup of one cluster is made of.
#[derive(Debug)]
pub struct PgBaseBackup {
    /// A `postgres-cluster` key.
    pub key: SourceKey,
    /// What the source claims before the walk (`server_version`, `start_lsn`,
    /// ...); the label step adds what is known only after the stop.
    pub meta: Meta,
    pub data_dir: PathBuf,
    /// `(oid, location)` of each tablespace, as the server lists them.
    pub tablespaces: Vec<(u32, PathBuf)>,
    /// Files outside PGDATA that the server reads (`postgresql.conf` of a
    /// packaged install), stored by their file name below `config/`.
    pub config_files: Vec<PathBuf>,
    /// The account of the cluster (not root). The base copies only what it
    /// can read: the data directory and every tablespace must be its own, a
    /// config file its own or readable by its group (`owner_gid`) or by all.
    pub owner_uid: u32,
    pub owner_gid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgBaseProblemKind {
    Unreadable,
    TooLarge,
    /// A symbolic link or a file that is not regular.
    UnsupportedType,
    /// A root or a config file the account of the cluster cannot read.
    NotOwned,
    Other,
}

impl fmt::Display for PgBaseProblemKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PgBaseProblemKind::Unreadable => "unreadable",
            PgBaseProblemKind::TooLarge => "too large",
            PgBaseProblemKind::UnsupportedType => "not a regular file or a directory",
            PgBaseProblemKind::NotOwned => "not readable by the account of the cluster",
            PgBaseProblemKind::Other => "not stored",
        })
    }
}

/// Something the walk found that makes the base incomplete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgBaseProblem {
    pub path: Vec<u8>,
    pub kind: PgBaseProblemKind,
}

impl fmt::Display for PgBaseProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", String::from_utf8_lossy(&self.path), self.kind)
    }
}

/// How the walk of a base backup differs from a file backup: the PostgreSQL
/// list of what to leave out, and a strict policy for what goes wrong.
pub(super) struct PgWalk {
    /// The path of the tree being walked, `/data` or `/tablespaces/<oid>`.
    root: Vec<u8>,
    problems: Vec<PgBaseProblem>,
}

impl PgWalk {
    fn new() -> PgWalk {
        PgWalk {
            root: Vec::new(),
            problems: Vec::new(),
        }
    }

    fn rel<'a>(&self, path: &'a [u8]) -> &'a [u8] {
        path.get(self.root.len() + 1..).unwrap_or_default()
    }

    pub(super) fn skips(&self, path: &[u8], is_dir: bool) -> bool {
        pgdata_entry(self.rel(path), is_dir) == PgdataEntry::Skip
    }

    pub(super) fn empty_dir(&self, path: &[u8], is_dir: bool) -> bool {
        pgdata_entry(self.rel(path), is_dir) == PgdataEntry::EmptyDir
    }

    /// A file that vanished, a file that changed under the read (WAL replay
    /// repairs its pages) and an attribute that was not saved are the only
    /// things a live cluster does that a base backup lives with; anything
    /// else leaves it incomplete.
    pub(super) fn note(&mut self, warning: bool, kind: pb::IssueKind, path: &[u8]) {
        let allowed = match kind {
            pb::IssueKind::Vanished | pb::IssueKind::ChangedDuringRead => true,
            pb::IssueKind::Unreadable => warning,
            _ => false,
        };
        if !allowed && self.problems.len() < MAX_ISSUES {
            self.problems.push(PgBaseProblem {
                path: path.to_vec(),
                kind: match kind {
                    pb::IssueKind::Unreadable => PgBaseProblemKind::Unreadable,
                    pb::IssueKind::TooLarge => PgBaseProblemKind::TooLarge,
                    pb::IssueKind::UnsupportedType => PgBaseProblemKind::UnsupportedType,
                    _ => PgBaseProblemKind::Other,
                },
            });
        }
    }

    fn not_owned(&mut self, path: &[u8]) {
        if self.problems.len() < MAX_ISSUES {
            self.problems.push(PgBaseProblem {
                path: path.to_vec(),
                kind: PgBaseProblemKind::NotOwned,
            });
        }
    }

    /// The base cannot come out whole any more, so the walk stops.
    pub(super) fn doomed(&self) -> bool {
        !self.problems.is_empty()
    }
}

/// The node of a directory that is stored empty. `pg_wal` may be a link
/// (`initdb --waldir`): what is stored is a plain directory in its place.
pub(super) fn empty_dir(name: &[u8], st: &Stat) -> pb::Node {
    let mut node = Walker::node_of(name, st, pb::NodeType::Dir, false);
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        node.mode = 0o700;
    }
    node
}

fn open_dir_path(path: &Path) -> Result<OwnedFd> {
    let at = |e: &dyn fmt::Display| Error::InvalidInput(format!("{}: {e}", path.display()));
    let real = std::fs::canonicalize(path).map_err(|e| at(&e))?;
    let mut fd = Walker::open_root().map_err(|e| at(&e))?;
    for part in real.components() {
        if let Component::Normal(name) = part {
            fd = Walker::open_dir(&fd, name.as_bytes()).map_err(|e| at(&e))?;
        }
    }
    Ok(fd)
}

/// Whether the account `uid`/`gid` may read a file of this owner and mode:
/// its own, readable by all, or readable by its group.
fn readable_by(owner: u32, group: u32, mode: u32, uid: u32, gid: u32) -> bool {
    owner == uid || mode & 0o004 != 0 || (group == gid && mode & 0o040 != 0)
}

/// The bytes of a config file, or `None` when the account of the cluster
/// could not read it. The check is on the descriptor that is read.
fn read_config(path: &Path, uid: u32, gid: u32) -> std::io::Result<Option<Vec<u8>>> {
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let st = fstat(&fd)?;
    let invalid = |text: &str| std::io::Error::new(std::io::ErrorKind::InvalidInput, text);
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(invalid("not a regular file"));
    }
    if !readable_by(st.st_uid, st.st_gid, crate::fs::conv(st.st_mode), uid, gid) {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    File::from(fd)
        .take(MAX_CONFIG_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CONFIG_FILE_BYTES {
        return Err(invalid("larger than 8 MiB"));
    }
    Ok(Some(bytes))
}

/// What the walk of a base leaves for the second step.
#[derive(Default)]
struct Walked {
    data: pb::Node,
    /// The entries of `data/`, without the label.
    data_children: Vec<pb::Node>,
    /// `(held, held_bytes)` below the entries of `data/`.
    held_data: (u64, u64),
    /// One directory per tablespace, complete.
    tablespaces: Vec<(u32, pb::Node)>,
    held_tablespaces: (u64, u64),
    config: Option<pb::Node>,
    held_config: (u64, u64),
}

/// A walked and uploaded base whose snapshot is not written yet. Everything
/// the walk read is in the repository; the label comes from the end of the
/// backup, so [`PendingPgBase::add_label`] and [`PendingPgBase::commit`] finish
/// it. Dropping it writes no snapshot.
pub struct PendingPgBase {
    problems: Vec<PgBaseProblem>,
    walked: Walked,
    label: Option<(Vec<u8>, Vec<u8>)>,
    key: SourceKey,
    meta: Meta,
    recorded: Option<pb::Source>,
    started: pb::Timestamp,
    hostname: Vec<u8>,
    tags: Vec<String>,
    parent: Vec<u8>,
    agent_id: Vec<u8>,
    deadline: Option<Deadline>,
    refs: BTreeSet<BlobId>,
    stats: pb::SnapshotStats,
    warnings: Vec<pb::SnapshotIssue>,
    warnings_total: u64,
}

impl fmt::Debug for PendingPgBase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingPgBase")
            .field("problems", &self.problems)
            .finish_non_exhaustive()
    }
}

impl PendingPgBase {
    /// What the walk found that makes the base incomplete, in walk order.
    /// Empty for a base that may be committed.
    pub fn problems(&self) -> &[PgBaseProblem] {
        &self.problems
    }

    pub fn stats(&self) -> &pb::SnapshotStats {
        &self.stats
    }

    /// Takes the label and the tablespace map `pg_backup_stop` returned (the
    /// map may be empty) and `meta`, what is known only after the stop. The
    /// tablespaces that were walked must be those of the map: one the map
    /// names and the walk missed is an error; one the walk found that the map
    /// lacks was created after the backup started and is left out.
    pub fn add_label(&mut self, label: &[u8], tablespace_map: &[u8], meta: Meta) -> Result<()> {
        if label.is_empty() || label.len() > MAX_LABEL_SIZE {
            return Err(Error::InvalidInput(
                "the backup label is empty or too large".into(),
            ));
        }
        parse_backup_label(label, None)?;
        if tablespace_map.len() > MAX_TABLESPACE_MAP_SIZE {
            return Err(Error::InvalidInput(
                "the tablespace map is too large".into(),
            ));
        }
        let mapped: BTreeSet<u32> = if tablespace_map.is_empty() {
            BTreeSet::new()
        } else {
            parse_tablespace_map(tablespace_map)?
                .into_iter()
                .map(|(oid, _)| oid)
                .collect()
        };
        if let Some(missing) = mapped
            .iter()
            .find(|oid| !self.walked.tablespaces.iter().any(|(o, _)| o == *oid))
        {
            return Err(Error::InvalidInput(format!(
                "tablespace {missing} is in the tablespace map but was not backed up"
            )));
        }
        let mut all = self.meta.clone();
        for (key, value) in meta {
            if all.insert(key.clone(), value).is_some() {
                return Err(Error::InvalidInput(format!(
                    "the source meta of a base backup may not set {key} twice"
                )));
            }
        }
        self.recorded = source::encode(&self.key, &all)?;
        self.walked
            .tablespaces
            .retain(|(oid, _)| mapped.contains(oid));
        self.label = Some((label.to_vec(), tablespace_map.to_vec()));
        Ok(())
    }

    /// Writes the label, the top of the tree and the snapshot. Refuses a base
    /// with problems or without a label, and writes nothing then.
    pub async fn commit<S: BlobStore>(mut self, writer: &mut Writer<S>) -> Result<BackupOutcome> {
        if let Some(first) = self.problems.first() {
            return Err(Error::InvalidInput(format!(
                "the base backup is incomplete ({} problems, first {first}); no snapshot is written",
                self.problems.len()
            )));
        }
        let Some((label, map)) = self.label.take() else {
            return Err(Error::InvalidInput(
                "the base backup has no backup label yet".into(),
            ));
        };
        Deadline::check(self.deadline)?;
        let started = self.started;
        let noop = |_: &BackupProgress| {};
        let mut run = Session::new(writer, &noop);
        run.refs = std::mem::take(&mut self.refs);
        run.stats = self.stats;
        let walked = std::mem::take(&mut self.walked);

        let mut data = walked.data;
        let mut label_node = run.config_file(BACKUP_LABEL, &label, started).await?;
        label_node.uid = data.uid;
        label_node.gid = data.gid;
        let mut children = walked.data_children;
        children.push(label_node);
        children.sort_by(|a, b| a.name.cmp(&b.name));
        (run.held, run.held_bytes) = walked.held_data;
        data.subtrees = run.write_tree(children).await?;
        run.stats.dirs += 1;
        let mut below = (
            std::mem::take(&mut run.held),
            std::mem::take(&mut run.held_bytes),
        );

        let mut root = vec![data];
        if !walked.tablespaces.is_empty() {
            let mut dir = super::ct::synthetic(TABLESPACES_DIR, pb::NodeType::Dir, 0o700, started);
            (run.held, run.held_bytes) = walked.held_tablespaces;
            let nodes = walked.tablespaces.into_iter().map(|(_, node)| node);
            dir.subtrees = run.write_tree(nodes.collect()).await?;
            run.stats.dirs += 1;
            below = (
                below.0.max(std::mem::take(&mut run.held)),
                below.1.max(std::mem::take(&mut run.held_bytes)),
            );
            root.push(dir);
        }
        if let Some(config) = walked.config {
            below = (
                below.0.max(walked.held_config.0),
                below.1.max(walked.held_config.1),
            );
            root.push(config);
        }
        if !map.is_empty() {
            root.push(run.config_file(TABLESPACE_MAP, &map, started).await?);
        }
        root.sort_by(|a, b| a.name.cmp(&b.name));
        (run.held, run.held_bytes) = below;
        let root_tree = run.write_root(root).await?;
        run.wind_down().await?;
        let stats = run.stats;
        let index_refs = run.refs.iter().map(|r| r.to_vec()).collect();

        let snapshot = pb::Snapshot {
            time: Some(started),
            hostname: std::mem::take(&mut self.hostname),
            paths: vec![DATA_PATH.to_vec()],
            tags: std::mem::take(&mut self.tags),
            parent: std::mem::take(&mut self.parent),
            root_tree: root_tree.to_vec(),
            stats: Some(stats),
            warnings: std::mem::take(&mut self.warnings),
            warnings_total: self.warnings_total,
            index_refs,
            agent_id: std::mem::take(&mut self.agent_id),
            source: self.recorded.take(),
            program_version: format!("lodestore-format {}", env!("CARGO_PKG_VERSION")),
            ..Default::default()
        };
        Deadline::check(self.deadline)?;
        let snapshot_id = writer.put_snapshot(&snapshot).await?;
        Ok(BackupOutcome {
            snapshot_id,
            root_tree,
            time: started,
            stats,
            incomplete: false,
            errors_total: 0,
            warnings_total: snapshot.warnings_total,
        })
    }
}

impl<S: BlobStore> Writer<S> {
    /// Walks PGDATA and every tablespace of a cluster whose backup has been
    /// started and uploads what is in them, the way PostgreSQL's own base
    /// backup does: its list of what to leave out, `pg_wal` and `pg_tblspc`
    /// stored empty, no link followed or stored. Every file is read again
    /// whatever a parent says. Anything that makes the base incomplete is in
    /// [`PendingPgBase::problems`]; `options.cancel` and the deadline upload
    /// what was read, return the error and leave no snapshot.
    pub async fn backup_pg_base(
        &mut self,
        base: PgBaseBackup,
        mut options: BackupOptions<'_>,
        progress: &dyn Fn(&BackupProgress),
    ) -> Result<PendingPgBase> {
        if base.key.kind() != SourceType::PostgresCluster {
            return Err(Error::InvalidInput(
                "a base backup has a postgres-cluster source key".into(),
            ));
        }
        if options.source.is_some() || options.walk.exclude.is_some() {
            return Err(Error::InvalidInput(
                "a base backup takes its source and its excludes from PgBaseBackup".into(),
            ));
        }
        if base.meta.contains_key(META_PG_LAYOUT) {
            return Err(Error::InvalidInput(format!(
                "the source meta of a base backup may not set {META_PG_LAYOUT}"
            )));
        }
        let mut oids = BTreeSet::new();
        if base
            .tablespaces
            .iter()
            .any(|(oid, _)| *oid == 0 || !oids.insert(*oid))
        {
            return Err(Error::InvalidInput(
                "a tablespace oid is zero or listed twice".into(),
            ));
        }
        let mut names = BTreeSet::new();
        for file in &base.config_files {
            if !file.file_name().is_some_and(|n| names.insert(n.to_owned())) {
                return Err(Error::InvalidInput(format!(
                    "{} has no file name, or another config file has the same",
                    file.display()
                )));
            }
        }
        if base.owner_uid == 0 {
            return Err(Error::InvalidInput(
                "the account of a cluster is not root".into(),
            ));
        }
        let mut meta = base.meta;
        meta.insert(META_PG_LAYOUT.to_owned(), PG_LAYOUT_VERSION.to_owned());

        let mut pg = PgWalk::new();
        let data_fd = open_dir_path(&base.data_dir)?;
        let data_st = fstat(&data_fd)?;
        if data_st.st_uid != base.owner_uid {
            pg.not_owned(DATA_PATH);
        }
        let mut tablespace_fds = Vec::with_capacity(base.tablespaces.len());
        for (oid, path) in &base.tablespaces {
            let fd = open_dir_path(path)?;
            if fstat(&fd)?.st_uid != base.owner_uid {
                pg.not_owned(&[TABLESPACES_PATH, b"/", oid.to_string().as_bytes()].concat());
            }
            tablespace_fds.push((*oid, fd));
        }
        let started = options.time.unwrap_or_else(now);
        let parent = options
            .parent
            .as_ref()
            .map(|p| p.id().to_vec())
            .unwrap_or_default();
        let hostname = options.hostname.take().unwrap_or_else(hostname);
        let (tags, agent_id) = (
            std::mem::take(&mut options.tags),
            options.agent_id.take().unwrap_or_default(),
        );

        let mut run = Session::new(self, progress);
        run.apply(&mut options);
        run.force_rescan = true;
        // A root the account of the cluster does not own is not walked at all.
        let doomed = pg.doomed();
        run.pg = Some(pg);
        let walked = if doomed {
            Err(Error::Interrupted)
        } else {
            run.walk_base(
                &data_fd,
                &data_st,
                &tablespace_fds,
                &base.config_files,
                (base.owner_uid, base.owner_gid),
                started,
            )
            .await
        };
        let walked = match walked {
            Ok(walked) => walked,
            Err(Error::Interrupted)
                if run.pg.as_ref().is_some_and(PgWalk::doomed)
                    && run.stopped_by_caller().is_none() =>
            {
                Walked::default()
            }
            Err(e @ (Error::Interrupted | Error::DeadlineExceeded { .. })) => {
                run.wind_down().await?;
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        run.wind_down().await?;
        let problems = run.pg.take().map(|pg| pg.problems).unwrap_or_default();
        Ok(PendingPgBase {
            problems,
            walked,
            label: None,
            recorded: source::encode(&base.key, &meta)?,
            key: base.key,
            meta,
            started,
            hostname,
            tags,
            parent,
            agent_id,
            deadline: options.deadline,
            refs: std::mem::take(&mut run.refs),
            stats: run.stats,
            warnings: std::mem::take(&mut run.warnings),
            warnings_total: run.warnings_total,
        })
    }
}

impl<S: BlobStore> Session<'_, '_, S> {
    /// The walk of PGDATA, of each tablespace and of the config files.
    async fn walk_base(
        &mut self,
        data_fd: &OwnedFd,
        data_st: &Stat,
        tablespaces: &[(u32, OwnedFd)],
        config_files: &[PathBuf],
        (uid, gid): (u32, u32),
        started: pb::Timestamp,
    ) -> Result<Walked> {
        let mut walked = Walked::default();
        self.pg_root(DATA_PATH);
        let children = self.backup_children(data_fd, DATA_PATH).await?;
        let mut data = Walker::node_of(DATA_DIR, data_st, pb::NodeType::Dir, false);
        match meta::capture_xattrs(data_fd) {
            Ok(x) => data.xattrs = x,
            Err(e) => self.xattr_issue(DATA_PATH, e),
        }
        walked.data = data;
        walked.data_children = children;
        walked.held_data = (
            std::mem::take(&mut self.held),
            std::mem::take(&mut self.held_bytes),
        );

        for (oid, fd) in tablespaces {
            let path = [TABLESPACES_PATH, b"/", oid.to_string().as_bytes()].concat();
            self.pg_root(&path);
            let children = self.backup_children(fd, &path).await?;
            let mut node = Walker::node_of(
                oid.to_string().as_bytes(),
                &fstat(fd)?,
                pb::NodeType::Dir,
                false,
            );
            node.subtrees = self.write_tree(children).await?;
            self.stats.dirs += 1;
            walked.held_tablespaces = (
                walked
                    .held_tablespaces
                    .0
                    .max(std::mem::take(&mut self.held)),
                walked
                    .held_tablespaces
                    .1
                    .max(std::mem::take(&mut self.held_bytes)),
            );
            walked.tablespaces.push((*oid, node));
        }

        let mut files = Vec::new();
        for path in config_files {
            let shown = path.as_os_str().as_bytes();
            match read_config(path, uid, gid) {
                Ok(Some(bytes)) => {
                    let name = path.file_name().map(OsStrExt::as_bytes).unwrap_or_default();
                    files.push(self.config_file(name, &bytes, started).await?);
                }
                Ok(None) => {
                    if let Some(pg) = self.pg.as_mut() {
                        pg.not_owned(shown);
                    }
                }
                Err(e) => self.issue(false, pb::IssueKind::Unreadable, shown, e.to_string()),
            }
        }
        if !files.is_empty() {
            files.sort_by(|a, b| a.name.cmp(&b.name));
            let mut dir = super::ct::synthetic(CONFIG_DIR, pb::NodeType::Dir, 0o700, started);
            dir.subtrees = self.write_tree(files).await?;
            self.stats.dirs += 1;
            walked.config = Some(dir);
            walked.held_config = (
                std::mem::take(&mut self.held),
                std::mem::take(&mut self.held_bytes),
            );
        }
        Ok(walked)
    }

    fn pg_root(&mut self, root: &[u8]) {
        if let Some(pg) = self.pg.as_mut() {
            pg.root = root.to_vec();
        }
    }

    /// Why the caller wants the run to stop, apart from a problem of the walk.
    fn stopped_by_caller(&self) -> Option<Error> {
        if self.cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return Some(Error::Interrupted);
        }
        Deadline::check(self.deadline).err()
    }
}

#[cfg(test)]
mod tests {
    use super::readable_by;

    #[test]
    fn a_config_file_is_read_only_when_the_account_of_the_cluster_could() {
        let (uid, gid) = (999, 998);
        assert!(readable_by(uid, 0, 0o600, uid, gid), "its own");
        assert!(!readable_by(0, 0, 0o600, uid, gid), "root only");
        assert!(!readable_by(0, 0, 0o640, uid, gid), "another group");
        assert!(readable_by(0, gid, 0o640, uid, gid), "its group");
        assert!(
            !readable_by(0, gid, 0o600, uid, gid),
            "its group, no read bit"
        );
        assert!(readable_by(0, 0, 0o644, uid, gid), "readable by all");
    }
}
