//! The spool: where WAL files wait, root-only, until the batcher puts them
//! into the repository. `<root>/<sysid>/<name>` holds a file, `.tmp/` the
//! file being written, `inflight/` the batch that is on its way to the
//! repository, `committed.idx` the recent names that are in the repository
//! already, `conflicts.log` the names that came twice with different bytes,
//! and `cluster.json` what the agent knows of the cluster.
//!
//! Everything in the spool is treated as untrusted input again each time it
//! is read: directories are entered from a descriptor with `O_NOFOLLOW`, and a
//! stranger among the files is a refusal, not something to write around.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use lodestore_format::pg_physical::{
    LONG_PAGE_HEADER_LEN, MAX_BACKUP_FILE_SIZE, MAX_HISTORY_SIZE, MAX_SEG_SIZE, MIN_SEG_SIZE,
    WalName, check_segment_header, parse_long_page_header, parse_wal_name, valid_seg_size,
};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, Timespec, Timestamps};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

use super::{PeerCluster, Rejection, code, rejection};

const CHUNK: usize = 256 << 10;
const JOURNAL_MAX_LINES: usize = 8192;
const JOURNAL_KEEP: usize = 4096;
const MAX_CLUSTERS: usize = 64;
const MAX_REFUSAL_CLUSTERS: usize = 256;
const MAX_DIR_ENTRIES: usize = 1 << 16;
const MAX_LOG_READ: u64 = 4 << 20;
const MAX_CONFLICTS_LOG: u64 = 64 << 10;
const FREE_FLOOR: u64 = 2 << 30;
const TMP: &str = ".tmp";
const INFLIGHT: &str = "inflight";
const MAX_INFLIGHT_RECORDS: usize = 16;
const JOURNAL: &str = "committed.idx";
const CONFLICTS: &str = "conflicts.log";
const META: &str = "cluster.json";
const RESERVED: [&str; 5] = [TMP, INFLIGHT, JOURNAL, CONFLICTS, META];

/// Free and total bytes of the filesystem a descriptor is on.
pub type FreeSpace = Arc<dyn Fn(BorrowedFd<'_>) -> io::Result<(u64, u64)> + Send + Sync>;

pub fn statvfs_free(fd: BorrowedFd<'_>) -> io::Result<(u64, u64)> {
    let s = rustix::fs::fstatvfs(fd)?;
    let unit = s.f_frsize;
    Ok((
        s.f_bavail.saturating_mul(unit),
        s.f_blocks.saturating_mul(unit),
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutOutcome {
    Stored,
    Duplicate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingFile {
    pub name: String,
    pub size: u64,
    pub mtime_ms: i64,
    pub spooled_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredCluster {
    pub sysid: u64,
    pub data_dir: PathBuf,
    pub seg_size: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RefusalStats {
    pub total: u64,
    pub last_code: Option<String>,
    pub last_refusal_ms: Option<i64>,
    pub last_accept_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpoolStats {
    pub bytes: u64,
    pub limit: u64,
    pub oldest_pending_age_s: Option<u64>,
}

/// The batch that is on its way to the repository: which files it holds and,
/// once they are uploaded, the BLAKE3 of each (hex), so a restart between the
/// upload and the acknowledgement loses neither.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inflight {
    pub job_id: String,
    pub names: Vec<String>,
    #[serde(default)]
    pub digests: Option<Vec<(String, String)>>,
}

impl Inflight {
    /// The digests as the journal takes them; `None` until they are recorded
    /// or when one of them is not a digest.
    pub fn parsed_digests(&self) -> Option<Vec<(String, [u8; 32])>> {
        self.digests
            .as_ref()?
            .iter()
            .map(|(name, hex)| Some((name.clone(), parse_hex32(hex)?)))
            .collect()
    }
}

/// The account and the data directory that the first accepted file of a
/// cluster came from; only they may write into its stream afterwards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    pub uid: u32,
    pub dev: u64,
    pub ino: u64,
}

impl Pin {
    /// Whether `other` is the same account and data directory. The device
    /// number changes when the filesystem is mounted again and the path when
    /// the directory is renamed, but not both at once: a clone made by a
    /// filesystem snapshot keeps the inode and changes both.
    pub fn holds(&self, other: &Pin, same_path: bool) -> bool {
        self.uid == other.uid && self.ino == other.ino && (self.dev == other.dev || same_path)
    }

    fn of(cluster: &PeerCluster) -> Pin {
        Pin {
            uid: cluster.owner_uid,
            dev: cluster.dev,
            ino: cluster.ino,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Meta {
    data_dir: String,
    seg_size: Option<u64>,
    archived: bool,
    #[serde(default)]
    pin: Option<Pin>,
}

struct Cluster {
    dir: Arc<OwnedFd>,
    tmp: Arc<OwnedFd>,
    meta: Meta,
    bytes: u64,
    committed: HashMap<String, [u8; 32]>,
    order: VecDeque<String>,
    journal_lines: usize,
    conflicts: u64,
    last_conflict: Option<String>,
}

impl Cluster {
    /// Whether nothing was ever accepted into this directory: no file was
    /// stored, none is waiting, none was committed and no batch is on record.
    fn abandoned(&self) -> bool {
        let no_batch = match open_dir_at(&*self.dir, INFLIGHT, false) {
            Ok(held) => read_names(&held).is_ok_and(|n| n.is_empty()),
            Err(e) => e.kind() == io::ErrorKind::NotFound,
        };
        !self.meta.archived
            && self.journal_lines == 0
            && self.conflicts == 0
            && no_batch
            && list_cluster(&self.dir, self.meta.seg_size).is_ok_and(|l| l.files.is_empty())
    }
}

#[derive(Default)]
struct State {
    clusters: HashMap<u64, Cluster>,
    reserved: u64,
    refusals: HashMap<u64, RefusalStats>,
}

struct Inner {
    root: Arc<OwnedFd>,
    root_path: PathBuf,
    max_bytes: u64,
    free: FreeSpace,
    state: Mutex<State>,
    fail_rewrite: AtomicBool,
}

pub struct Spool(Arc<Inner>);

/// Milliseconds of a `stat` time, whatever integer types the platform gives.
fn millis(sec: impl TryInto<i64>, nsec: impl TryInto<i64>) -> i64 {
    let sec = sec.try_into().unwrap_or(i64::MAX);
    let nsec = nsec.try_into().unwrap_or(0);
    sec.saturating_mul(1000).saturating_add(nsec / 1_000_000)
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn other(what: impl Into<String>) -> io::Error {
    io::Error::other(what.into())
}

fn mismatch() -> Rejection {
    rejection(
        code::CLUSTER_MISMATCH,
        "this system identifier is archived from another data directory or by another user",
    )
}

fn io_rejection(e: &io::Error) -> Rejection {
    rejection(code::IO, e.to_string())
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, Rejection> + Send + 'static,
) -> Result<T, Rejection> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| rejection(code::IO, format!("a spool task failed: {e}")))?
}

fn open_dir_at(parent: impl AsFd, name: &str, create: bool) -> io::Result<OwnedFd> {
    if create {
        match rustix::fs::mkdirat(&parent, name, Mode::from_raw_mode(0o700)) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(rustix::fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

fn read_names(dir: &OwnedFd) -> io::Result<Vec<Vec<u8>>> {
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        if names.len() >= MAX_DIR_ENTRIES {
            return Err(other("too many entries in a spool directory"));
        }
        names.push(name.to_vec());
    }
    Ok(names)
}

fn kind_of(dir: &OwnedFd, name: &[u8]) -> io::Result<(FileType, rustix::fs::Stat)> {
    let st = rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    Ok((FileType::from_raw_mode(st.st_mode), st))
}

/// The names that are WAL archive files, for a cluster of `seg_size` or, with
/// none pinned yet, of any size.
fn archive_name(name: &str, seg_size: Option<u64>) -> bool {
    match seg_size {
        Some(size) => parse_wal_name(name.as_bytes(), size).is_some(),
        None => (MIN_SEG_SIZE.trailing_zeros()..=MAX_SEG_SIZE.trailing_zeros())
            .any(|p| parse_wal_name(name.as_bytes(), 1u64 << p).is_some()),
    }
}

/// The names the journal holds, newest last, and how many lines the file has.
type Journal = (HashMap<String, [u8; 32]>, VecDeque<String>, usize);

struct Listing {
    files: Vec<(String, rustix::fs::Stat)>,
}

/// The files of a cluster directory; a stranger or a link among them is an
/// error.
fn list_cluster(dir: &OwnedFd, seg_size: Option<u64>) -> io::Result<Listing> {
    let mut files = Vec::new();
    for raw in read_names(dir)? {
        let strange = || {
            other(format!(
                "unexpected entry {:?} in the spool",
                String::from_utf8_lossy(&raw)
            ))
        };
        let name = std::str::from_utf8(&raw).map_err(|_| strange())?;
        let (kind, st) = kind_of(dir, &raw)?;
        if RESERVED.contains(&name) {
            let want_dir = name == TMP || name == INFLIGHT;
            if (want_dir && kind != FileType::Directory)
                || (!want_dir && kind != FileType::RegularFile)
            {
                return Err(strange());
            }
        } else if archive_name(name, seg_size) && kind == FileType::RegularFile {
            files.push((name.to_string(), st));
        } else {
            return Err(strange());
        }
    }
    Ok(Listing { files })
}

fn fsync_dir(dir: &OwnedFd) -> io::Result<()> {
    Ok(rustix::fs::fsync(dir)?)
}

fn tmp_name(base: &str) -> String {
    format!("{base}.{}", uuid::Uuid::now_v7().simple())
}

/// Writes `bytes` as `name` in `dir` so a crash leaves the old file or the new
/// one, never half of it. `tmp` is on the same filesystem.
fn write_atomic(
    tmp: &OwnedFd,
    dir: &OwnedFd,
    name: &str,
    bytes: &[u8],
    fail: bool,
) -> io::Result<()> {
    let temp = tmp_name(name);
    let fd = rustix::fs::openat(
        tmp,
        temp.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )?;
    let result = (|| {
        let mut file = std::fs::File::from(fd);
        file.write_all(bytes)?;
        file.sync_all()?;
        if fail {
            return Err(other("the journal rewrite was interrupted"));
        }
        rustix::fs::renameat(tmp, temp.as_str(), dir, name)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = rustix::fs::unlinkat(tmp, temp.as_str(), AtFlags::empty());
    }
    result?;
    fsync_dir(dir)
}

fn read_capped(dir: &OwnedFd, name: &str) -> io::Result<Option<Vec<u8>>> {
    let fd = match rustix::fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let file = std::fs::File::from(fd);
    if !file.metadata()?.is_file() {
        return Err(other(format!("{name} is not a regular file")));
    }
    let mut bytes = Vec::new();
    file.take(MAX_LOG_READ).read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

fn hash_file(dir: &OwnedFd, name: &str) -> io::Result<(u64, [u8; 32])> {
    let fd = rustix::fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let file = std::fs::File::from(fd);
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(other(format!("{name} is not a regular file")));
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update_reader(file)?;
    Ok((meta.len(), *hasher.finalize().as_bytes()))
}

fn hex32(hash: &[u8; 32]) -> String {
    data_encoding::HEXLOWER.encode(hash)
}

fn parse_hex32(text: &str) -> Option<[u8; 32]> {
    let bytes = data_encoding::HEXLOWER.decode(text.as_bytes()).ok()?;
    bytes.try_into().ok()
}

struct Tmp {
    dir: Arc<OwnedFd>,
    name: String,
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = rustix::fs::unlinkat(&*self.dir, self.name.as_str(), AtFlags::empty());
    }
}

/// Bytes promised to a put that has not finished.
struct Reservation {
    inner: Arc<Inner>,
    size: AtomicU64,
}

impl Reservation {
    fn take(&self) -> u64 {
        self.size.swap(0, Ordering::AcqRel)
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let size = self.take();
        let mut state = self.inner.lock();
        state.reserved = state.reserved.saturating_sub(size);
    }
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn load_cluster(&self, sysid: u64, create: Option<&PeerCluster>) -> io::Result<Cluster> {
        let dir = open_dir_at(&*self.root, &sysid.to_string(), create.is_some())?;
        let tmp = open_dir_at(&dir, TMP, true)?;
        for name in read_names(&tmp)? {
            let _ = rustix::fs::unlinkat(&tmp, name.as_slice(), AtFlags::empty());
        }
        let stored = read_capped(&dir, META)?
            .map(|bytes| serde_json::from_slice::<Meta>(&bytes))
            .transpose()
            .map_err(|e| other(format!("{META} is not valid: {e}")))?;
        let (meta, write) = match (stored, create) {
            (Some(meta), _) => (meta, false),
            (None, Some(cluster)) => (
                Meta {
                    data_dir: cluster.data_dir.to_string_lossy().into_owned(),
                    seg_size: None,
                    archived: false,
                    pin: Some(Pin::of(cluster)),
                },
                true,
            ),
            (None, None) => return Err(other(format!("{META} is missing"))),
        };
        if write {
            write_atomic(&tmp, &dir, META, &serde_json::to_vec(&meta)?, false)?;
        }
        let listing = list_cluster(&dir, meta.seg_size)?;
        let bytes = listing
            .files
            .iter()
            .map(|(_, st)| u64::try_from(st.st_size).unwrap_or(0))
            .sum();
        let (committed, order, journal_lines) = load_journal(&dir)?;
        let (conflicts, last_conflict) = load_conflicts(&dir)?;
        Ok(Cluster {
            dir: Arc::new(dir),
            tmp: Arc::new(tmp),
            meta,
            bytes,
            committed,
            order,
            journal_lines,
            conflicts,
            last_conflict,
        })
    }

    /// Removes the directory of a cluster that [`Cluster::abandoned`] found
    /// empty. Only the reserved entries are in it, and they hold nothing.
    fn remove_abandoned(&self, sysid: u64, cluster: Cluster) -> io::Result<()> {
        for raw in read_names(&cluster.dir)? {
            let flags = if raw == TMP.as_bytes() || raw == INFLIGHT.as_bytes() {
                AtFlags::REMOVEDIR
            } else {
                AtFlags::empty()
            };
            rustix::fs::unlinkat(&*cluster.dir, raw.as_slice(), flags)?;
        }
        rustix::fs::unlinkat(&*self.root, sysid.to_string().as_str(), AtFlags::REMOVEDIR)?;
        fsync_dir(&self.root)
    }

    /// The directories of the caller's cluster, created on first use, after
    /// the directory has been checked for strangers. A cluster pinned to
    /// another account or another data directory is refused before anything
    /// is written; one with no pin yet is pinned to the caller.
    fn enter(&self, cluster: &PeerCluster) -> Result<(Arc<OwnedFd>, Arc<OwnedFd>), Rejection> {
        let data_dir = cluster.data_dir.to_string_lossy().into_owned();
        let caller = Pin::of(cluster);
        let known = self.lock().clusters.contains_key(&cluster.sysid);
        if !known {
            if self.lock().clusters.len() >= MAX_CLUSTERS {
                return Err(rejection(
                    code::SPOOL_FULL,
                    "too many clusters in the spool",
                ));
            }
            let loaded = self
                .load_cluster(cluster.sysid, Some(cluster))
                .map_err(|e| io_rejection(&e))?;
            self.lock().clusters.entry(cluster.sysid).or_insert(loaded);
        }
        let (dir, tmp, seg_size, changed) = {
            let state = self.lock();
            let c = state
                .clusters
                .get(&cluster.sysid)
                .ok_or_else(|| rejection(code::IO, "the cluster left the spool"))?;
            if c.meta
                .pin
                .is_some_and(|pin| !pin.holds(&caller, c.meta.data_dir == data_dir))
            {
                return Err(mismatch());
            }
            (
                Arc::clone(&c.dir),
                Arc::clone(&c.tmp),
                c.meta.seg_size,
                c.meta.data_dir != data_dir || c.meta.pin != Some(caller),
            )
        };
        list_cluster(&dir, seg_size).map_err(|e| io_rejection(&e))?;
        if changed {
            self.update_meta(cluster.sysid, |m| {
                if m.pin
                    .is_none_or(|pin| pin.holds(&caller, m.data_dir == data_dir))
                {
                    m.pin = Some(caller);
                    m.data_dir.clone_from(&data_dir);
                }
            })
            .map_err(|e| io_rejection(&e))?;
        }
        // Another caller may have pinned the cluster since the check above.
        if self.lock().clusters.get(&cluster.sysid).is_none_or(|c| {
            c.meta
                .pin
                .is_none_or(|pin| !pin.holds(&caller, c.meta.data_dir == data_dir))
        }) {
            return Err(mismatch());
        }
        Ok((dir, tmp))
    }

    fn update_meta(&self, sysid: u64, change: impl FnOnce(&mut Meta)) -> io::Result<()> {
        let mut state = self.lock();
        let c = state
            .clusters
            .get_mut(&sysid)
            .ok_or_else(|| other("unknown cluster"))?;
        let mut meta = c.meta.clone();
        change(&mut meta);
        if meta != c.meta {
            write_atomic(&c.tmp, &c.dir, META, &serde_json::to_vec(&meta)?, false)?;
            c.meta = meta;
        }
        Ok(())
    }

    fn prepare(
        self: &Arc<Self>,
        cluster: &PeerCluster,
        size: u64,
    ) -> Result<(Arc<OwnedFd>, Arc<OwnedFd>, Reservation), Rejection> {
        let (dir, tmp) = self.enter(cluster)?;
        let (avail, total) = (self.free)(dir.as_fd()).map_err(|e| io_rejection(&e))?;
        let floor = (total / 10).max(FREE_FLOOR);
        if avail.saturating_sub(size) < floor {
            return Err(rejection(
                code::SPOOL_FULL,
                "the spool filesystem is nearly full",
            ));
        }
        let mut state = self.lock();
        let used = state
            .clusters
            .values()
            .map(|c| c.bytes)
            .sum::<u64>()
            .saturating_add(state.reserved);
        if used.saturating_add(size) > self.max_bytes {
            return Err(rejection(code::SPOOL_FULL, "the spool is full"));
        }
        state.reserved = state.reserved.saturating_add(size);
        drop(state);
        let reservation = Reservation {
            inner: Arc::clone(self),
            size: AtomicU64::new(size),
        };
        Ok((dir, tmp, reservation))
    }
}

fn load_journal(dir: &OwnedFd) -> io::Result<Journal> {
    let mut committed = HashMap::new();
    let mut order: VecDeque<String> = VecDeque::new();
    let mut lines = 0;
    let bytes = read_capped(dir, JOURNAL)?.unwrap_or_default();
    for line in String::from_utf8_lossy(&bytes).lines() {
        lines += 1;
        let Some((name, hash)) = line.split_once(' ') else {
            continue;
        };
        let Some(hash) = parse_hex32(hash) else {
            continue;
        };
        remember(&mut committed, &mut order, name.to_string(), hash);
    }
    Ok((committed, order, lines))
}

fn remember(
    committed: &mut HashMap<String, [u8; 32]>,
    order: &mut VecDeque<String>,
    name: String,
    hash: [u8; 32],
) {
    if committed.insert(name.clone(), hash).is_some() {
        order.retain(|n| *n != name);
    }
    order.push_back(name);
    while order.len() > JOURNAL_KEEP {
        if let Some(old) = order.pop_front() {
            committed.remove(&old);
        }
    }
}

fn load_conflicts(dir: &OwnedFd) -> io::Result<(u64, Option<String>)> {
    let bytes = read_capped(dir, CONFLICTS)?.unwrap_or_default();
    let text = String::from_utf8_lossy(&bytes);
    let mut lines = text.lines().filter(|l| !l.is_empty());
    let count = lines.clone().count() as u64;
    let last = lines
        .next_back()
        .and_then(|l| l.split_once(' '))
        .map(|(_, name)| name.to_string());
    Ok((count, last))
}

fn append_line(dir: &OwnedFd, name: &str, line: &str, sync: bool) -> io::Result<()> {
    let fd = rustix::fs::openat(
        dir,
        name,
        OFlags::WRONLY | OFlags::APPEND | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )?;
    let mut file = std::fs::File::from(fd);
    if !file.metadata()?.is_file() {
        return Err(other(format!("{name} is not a regular file")));
    }
    file.write_all(line.as_bytes())?;
    if sync {
        file.sync_all()?;
        fsync_dir(dir)?;
    }
    Ok(())
}

impl Spool {
    /// Opens the spool at `root` with the real filesystem check.
    pub fn open(root: &Path, max_bytes: u64) -> io::Result<Spool> {
        Spool::open_with(root, max_bytes, Arc::new(statvfs_free))
    }

    pub fn open_with(root: &Path, max_bytes: u64, free: FreeSpace) -> io::Result<Spool> {
        if let Some(parent) = root.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let parent_fd = rustix::fs::open(
            root.parent().unwrap_or_else(|| Path::new("/")),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let leaf = root
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| other("the spool path has no name"))?;
        let fd = open_dir_at(&parent_fd, leaf, true)?;
        if rustix::fs::fstat(&fd)?.st_uid != rustix::process::geteuid().as_raw() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the spool directory belongs to someone else",
            ));
        }
        rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o700))?;
        let inner = Arc::new(Inner {
            root: Arc::new(fd),
            root_path: root.to_path_buf(),
            max_bytes,
            free,
            state: Mutex::new(State::default()),
            fail_rewrite: AtomicBool::new(false),
        });
        for raw in read_names(&inner.root)? {
            let Some(sysid) = std::str::from_utf8(&raw)
                .ok()
                .and_then(|n| n.parse::<u64>().ok())
                .filter(|n| n.to_string().as_bytes() == raw.as_slice())
            else {
                continue;
            };
            match inner.load_cluster(sysid, None) {
                Ok(cluster) if cluster.abandoned() => {
                    if let Err(error) = inner.remove_abandoned(sysid, cluster) {
                        tracing::warn!(sysid, %error, "cannot remove an empty cluster directory of the WAL spool");
                    }
                }
                Ok(cluster) => {
                    inner.lock().clusters.insert(sysid, cluster);
                }
                Err(error) => {
                    tracing::warn!(sysid, %error, "ignoring a cluster directory of the WAL spool");
                }
            }
        }
        Ok(Spool(inner))
    }

    pub fn root(&self) -> &Path {
        &self.0.root_path
    }

    /// The account and data directory the cluster is pinned to.
    pub fn pin(&self, sysid: u64) -> Option<Pin> {
        self.0.lock().clusters.get(&sysid)?.meta.pin
    }

    /// The pin of the cluster and the data directory its last file came from.
    pub fn pinned(&self, sysid: u64) -> Option<(Pin, PathBuf)> {
        let state = self.0.lock();
        let meta = &state.clusters.get(&sysid)?.meta;
        Some((meta.pin?, PathBuf::from(&meta.data_dir)))
    }

    /// The segment size pinned by the first segment of the cluster.
    pub fn seg_size(&self, sysid: u64) -> Option<u64> {
        self.0.lock().clusters.get(&sysid)?.meta.seg_size
    }

    /// Stores the file that `body` yields (exactly `size` bytes) as `file`
    /// (the spelling of `name`) in the caller's cluster. Memory does not grow
    /// with `size`. `Ok` means the file is on disk and in its directory.
    pub async fn put<R: AsyncRead + Unpin>(
        &self,
        cluster: &PeerCluster,
        name: &WalName,
        file: &str,
        mut body: R,
        size: u64,
        mtime_ms: i64,
    ) -> Result<PutOutcome, Rejection> {
        let inner = Arc::clone(&self.0);
        let pinned = inner
            .lock()
            .clusters
            .get(&cluster.sysid)
            .and_then(|c| c.meta.seg_size);
        let (is_segment, limit) = match name {
            WalName::Segment { .. } | WalName::Partial { .. } => (true, None),
            WalName::History { .. } => (false, Some(MAX_HISTORY_SIZE as u64)),
            WalName::Backup { .. } => (false, Some(MAX_BACKUP_FILE_SIZE as u64)),
        };
        let seg_size = if is_segment {
            let ok = match pinned {
                Some(p) => size == p,
                None => valid_seg_size(size),
            };
            if !ok {
                return Err(rejection(
                    code::BAD_SIZE,
                    "the size is not the segment size of the cluster",
                ));
            }
            Some(size)
        } else {
            if size == 0 || limit.is_some_and(|l| size > l) {
                return Err(rejection(
                    code::BAD_SIZE,
                    "the size is out of range for this kind of file",
                ));
            }
            None
        };
        // The header of a segment is checked before anything is created, so
        // a refused file leaves no directory of a new cluster behind.
        let mut buf = vec![0u8; CHUNK];
        let head = if is_segment {
            body.read_exact(&mut buf[..LONG_PAGE_HEADER_LEN])
                .await
                .map_err(|e| rejection(code::IO, format!("the file ended early: {e}")))?;
            let header = parse_long_page_header(&buf[..LONG_PAGE_HEADER_LEN])
                .zip(seg_size)
                .ok_or_else(|| rejection(code::BAD_HEADER, "no segment header"))?;
            check_segment_header(&header.0, name, cluster.sysid, header.1).map_err(|m| {
                rejection(
                    code::BAD_HEADER,
                    format!("the segment header does not match: {m:?}"),
                )
            })?;
            LONG_PAGE_HEADER_LEN
        } else {
            0
        };
        let (dir, tmp_dir, reservation) = {
            let (inner, cluster) = (Arc::clone(&inner), cluster.clone());
            blocking(move || inner.prepare(&cluster, size)).await?
        };
        let reservation = Arc::new(reservation);
        let temp = tmp_name("wal");
        let std_file = {
            let (tmp_dir, temp) = (Arc::clone(&tmp_dir), temp.clone());
            blocking(move || {
                rustix::fs::openat(
                    &*tmp_dir,
                    temp.as_str(),
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    Mode::from_raw_mode(0o600),
                )
                .map(std::fs::File::from)
                .map_err(|e| io_rejection(&e.into()))
            })
            .await?
        };
        let guard = Tmp {
            dir: Arc::clone(&tmp_dir),
            name: temp.clone(),
        };
        let mut out = tokio::fs::File::from_std(std_file);
        let mut hasher = blake3::Hasher::new();
        hasher.update(&buf[..head]);
        out.write_all(&buf[..head])
            .await
            .map_err(|e| io_rejection(&e))?;
        let mut left = size - head as u64;
        while left > 0 {
            let want = usize::try_from(left).unwrap_or(CHUNK).min(CHUNK);
            let got = body
                .read(&mut buf[..want])
                .await
                .map_err(|e| rejection(code::IO, format!("the file ended early: {e}")))?;
            if got == 0 {
                return Err(rejection(
                    code::IO,
                    "the file is shorter than its size says",
                ));
            }
            hasher.update(&buf[..got]);
            out.write_all(&buf[..got])
                .await
                .map_err(|e| io_rejection(&e))?;
            left -= got as u64;
        }
        out.flush().await.map_err(|e| io_rejection(&e))?;
        let std_file = out.into_std().await;
        let hash = *hasher.finalize().as_bytes();
        let (file, sysid) = (file.to_string(), cluster.sysid);
        let outcome = blocking(move || {
            inner.finish(Finish {
                file: std_file,
                temp: &temp,
                dir: &dir,
                tmp_dir: &tmp_dir,
                reservation: &reservation,
                sysid,
                name: &file,
                is_segment,
                size,
                mtime_ms,
                hash,
            })
        })
        .await;
        drop(guard);
        outcome
    }
}

struct Finish<'a> {
    file: std::fs::File,
    temp: &'a str,
    dir: &'a OwnedFd,
    tmp_dir: &'a OwnedFd,
    reservation: &'a Reservation,
    sysid: u64,
    name: &'a str,
    is_segment: bool,
    size: u64,
    mtime_ms: i64,
    hash: [u8; 32],
}

impl Inner {
    fn finish(&self, f: Finish<'_>) -> Result<PutOutcome, Rejection> {
        let secs = f.mtime_ms.div_euclid(1000).max(0);
        let nanos = f.mtime_ms.rem_euclid(1000) * 1_000_000;
        let stamp = Timespec {
            tv_sec: secs,
            tv_nsec: if f.mtime_ms < 0 { 0 } else { nanos },
        };
        rustix::fs::futimens(
            &f.file,
            &Timestamps {
                last_access: stamp,
                last_modification: stamp,
            },
        )
        .map_err(|e| io_rejection(&e.into()))?;
        f.file.sync_all().map_err(|e| io_rejection(&e))?;
        drop(f.file);

        let committed = self
            .lock()
            .clusters
            .get(&f.sysid)
            .and_then(|c| c.committed.get(f.name).copied());
        if let Some(known) = committed {
            return if known == f.hash {
                Ok(PutOutcome::Duplicate)
            } else {
                Err(self.conflict(f.sysid, f.name))
            };
        }
        if f.is_segment {
            let mut pinned_other = false;
            self.update_meta(f.sysid, |m| match m.seg_size {
                None => {
                    m.seg_size = Some(f.size);
                    m.archived = true;
                }
                Some(p) if p == f.size => m.archived = true,
                Some(_) => pinned_other = true,
            })
            .map_err(|e| io_rejection(&e))?;
            if pinned_other {
                return Err(rejection(code::BAD_SIZE, "the segment size changed"));
            }
        } else {
            self.update_meta(f.sysid, |m| m.archived = true)
                .map_err(|e| io_rejection(&e))?;
        }
        match rustix::fs::linkat(f.tmp_dir, f.temp, f.dir, f.name, AtFlags::empty()) {
            Ok(()) => {
                fsync_dir(f.dir).map_err(|e| io_rejection(&e))?;
                let taken = f.reservation.take();
                let mut state = self.lock();
                state.reserved = state.reserved.saturating_sub(taken);
                if let Some(c) = state.clusters.get_mut(&f.sysid) {
                    c.bytes = c.bytes.saturating_add(f.size);
                }
                Ok(PutOutcome::Stored)
            }
            Err(rustix::io::Errno::EXIST) => {
                let (size, hash) = hash_file(f.dir, f.name).map_err(|e| io_rejection(&e))?;
                if size == f.size && hash == f.hash {
                    Ok(PutOutcome::Duplicate)
                } else {
                    Err(self.conflict(f.sysid, f.name))
                }
            }
            Err(e) => Err(io_rejection(&e.into())),
        }
    }

    fn conflict(&self, sysid: u64, name: &str) -> Rejection {
        let mut state = self.lock();
        if let Some(c) = state.clusters.get_mut(&sysid) {
            c.conflicts += 1;
            c.last_conflict = Some(name.to_string());
            let small = rustix::fs::statat(&*c.dir, CONFLICTS, AtFlags::SYMLINK_NOFOLLOW)
                .map_or(true, |st| {
                    u64::try_from(st.st_size).unwrap_or(0) < MAX_CONFLICTS_LOG
                });
            if small {
                let _ = append_line(&c.dir, CONFLICTS, &format!("{} {name}\n", now_ms()), false);
            }
        }
        rejection(
            code::CONFLICT,
            format!("{name} is in the spool or the repository with other contents"),
        )
    }
}

impl Spool {
    /// What the cluster has waiting, in name order.
    pub fn pending(&self, sysid: u64) -> Vec<PendingFile> {
        let (dir, seg) = {
            let state = self.0.lock();
            let Some(c) = state.clusters.get(&sysid) else {
                return Vec::new();
            };
            (Arc::clone(&c.dir), c.meta.seg_size)
        };
        let Ok(mut listing) = list_cluster(&dir, seg) else {
            return Vec::new();
        };
        listing.files.sort_by(|a, b| a.0.cmp(&b.0));
        listing
            .files
            .into_iter()
            .map(|(name, st)| PendingFile {
                name,
                size: u64::try_from(st.st_size).unwrap_or(0),
                mtime_ms: millis(st.st_mtime, st.st_mtime_nsec),
                spooled_ms: millis(st.st_ctime, st.st_ctime_nsec),
            })
            .collect()
    }

    pub fn open_pending(&self, sysid: u64, name: &str) -> io::Result<std::fs::File> {
        let (dir, seg) = {
            let state = self.0.lock();
            let c = state
                .clusters
                .get(&sysid)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown cluster"))?;
            (Arc::clone(&c.dir), c.meta.seg_size)
        };
        if !archive_name(name, seg) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not an archive name",
            ));
        }
        let fd = rustix::fs::openat(
            &*dir,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let file = std::fs::File::from(fd);
        if !file.metadata()?.is_file() {
            return Err(other("not a regular file"));
        }
        Ok(file)
    }

    /// Records that these files (with the BLAKE3 of their bytes) are in the
    /// repository, then drops them from the spool. The record comes first: a
    /// crash in between leaves a file that a later put recognises as a repeat.
    pub fn mark_committed(&self, sysid: u64, files: &[(String, [u8; 32])]) -> io::Result<()> {
        let inner = &self.0;
        let mut state = inner.lock();
        let c = state
            .clusters
            .get_mut(&sysid)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown cluster"))?;
        if let Some((bad, _)) = files
            .iter()
            .find(|(n, _)| !archive_name(n, c.meta.seg_size))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{bad:?} is not an archive name"),
            ));
        }
        let lines: String = files
            .iter()
            .map(|(name, hash)| format!("{name} {}\n", hex32(hash)))
            .collect();
        append_line(&c.dir, JOURNAL, &lines, true)?;
        c.journal_lines += files.len();
        for (name, hash) in files {
            remember(&mut c.committed, &mut c.order, name.clone(), *hash);
            if let Ok(st) = rustix::fs::statat(&*c.dir, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)
                && FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
                && rustix::fs::unlinkat(&*c.dir, name.as_str(), AtFlags::empty()).is_ok()
            {
                c.bytes = c
                    .bytes
                    .saturating_sub(u64::try_from(st.st_size).unwrap_or(0));
            }
        }
        let _ = fsync_dir(&c.dir);
        if c.journal_lines > JOURNAL_MAX_LINES {
            let text: String = c
                .order
                .iter()
                .filter_map(|n| Some(format!("{n} {}\n", hex32(c.committed.get(n)?))))
                .collect();
            let fail = inner.fail_rewrite.load(Ordering::Relaxed);
            match write_atomic(&c.tmp, &c.dir, JOURNAL, text.as_bytes(), fail) {
                Ok(()) => c.journal_lines = c.order.len(),
                Err(error) => {
                    tracing::warn!(%error, "cannot shorten the commit journal of the WAL spool")
                }
            }
        }
        Ok(())
    }

    /// Makes the next journal rewrite stop after the new file is written and
    /// before it replaces the old one, as a crash would.
    #[doc(hidden)]
    pub fn fail_next_journal_rewrites(&self, fail: bool) {
        self.0.fail_rewrite.store(fail, Ordering::Relaxed);
    }

    pub fn is_committed(&self, sysid: u64, name: &str) -> bool {
        self.0
            .lock()
            .clusters
            .get(&sysid)
            .is_some_and(|c| c.committed.contains_key(name))
    }

    #[doc(hidden)]
    pub fn committed_in_memory(&self, sysid: u64) -> usize {
        self.0
            .lock()
            .clusters
            .get(&sysid)
            .map_or(0, |c| c.committed.len())
    }

    /// The clusters that archived through this agent at least once.
    pub fn clusters(&self) -> Vec<RegisteredCluster> {
        let state = self.0.lock();
        let mut all: Vec<_> = state
            .clusters
            .iter()
            .filter(|(_, c)| c.meta.archived)
            .map(|(sysid, c)| RegisteredCluster {
                sysid: *sysid,
                data_dir: PathBuf::from(&c.meta.data_dir),
                seg_size: c.meta.seg_size,
            })
            .collect();
        all.sort_by_key(|c| c.sysid);
        all
    }

    /// Whether the spool is on the filesystem of the cluster's `pg_wal`
    /// (through a link, if it is one); `None` while either cannot be read.
    pub fn same_fs(&self, sysid: u64) -> Option<bool> {
        use std::os::unix::fs::MetadataExt;
        let data_dir = PathBuf::from(&self.0.lock().clusters.get(&sysid)?.meta.data_dir);
        let wal = std::fs::metadata(data_dir.join("pg_wal")).ok()?;
        let spool = std::fs::metadata(&self.0.root_path).ok()?;
        Some(wal.dev() == spool.dev())
    }

    pub fn conflicts(&self, sysid: u64) -> (u64, Option<String>) {
        self.0
            .lock()
            .clusters
            .get(&sysid)
            .map_or((0, None), |c| (c.conflicts, c.last_conflict.clone()))
    }

    pub fn refusals(&self, sysid: u64) -> RefusalStats {
        self.0
            .lock()
            .refusals
            .get(&sysid)
            .cloned()
            .unwrap_or_default()
    }

    pub fn note_refusal(&self, sysid: u64, code: &str) {
        let mut state = self.0.lock();
        if state.refusals.len() >= MAX_REFUSAL_CLUSTERS && !state.refusals.contains_key(&sysid) {
            return;
        }
        let stats = state.refusals.entry(sysid).or_default();
        stats.total += 1;
        stats.last_code = Some(code.to_string());
        stats.last_refusal_ms = Some(now_ms());
    }

    pub fn note_accept(&self, sysid: u64) {
        let mut state = self.0.lock();
        if state.refusals.len() >= MAX_REFUSAL_CLUSTERS && !state.refusals.contains_key(&sysid) {
            return;
        }
        state.refusals.entry(sysid).or_default().last_accept_ms = Some(now_ms());
    }

    pub fn stats(&self, sysid: u64) -> SpoolStats {
        let bytes = self.0.lock().clusters.get(&sysid).map_or(0, |c| c.bytes);
        let oldest = self
            .pending(sysid)
            .iter()
            .map(|p| p.spooled_ms)
            .min()
            .map(|ms| u64::try_from(now_ms().saturating_sub(ms) / 1000).unwrap_or(0));
        SpoolStats {
            bytes,
            limit: self.0.max_bytes,
            oldest_pending_age_s: oldest,
        }
    }
}

fn inflight_name(job_id: &str) -> String {
    format!("{job_id}.json")
}

fn valid_job_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl Inner {
    fn cluster_fds(&self, sysid: u64) -> io::Result<(Arc<OwnedFd>, Arc<OwnedFd>, Option<u64>)> {
        let state = self.lock();
        let c = state
            .clusters
            .get(&sysid)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown cluster"))?;
        Ok((Arc::clone(&c.dir), Arc::clone(&c.tmp), c.meta.seg_size))
    }
}

impl Spool {
    /// Records which files a batch holds, before the job that uploads them
    /// exists. Written whole or not at all, and synced.
    pub fn save_inflight(&self, sysid: u64, record: &Inflight) -> io::Result<()> {
        let (dir, tmp, seg) = self.0.cluster_fds(sysid)?;
        let bad = |what: &str| io::Error::new(io::ErrorKind::InvalidInput, what.to_string());
        if !valid_job_id(&record.job_id) {
            return Err(bad("not a job id"));
        }
        if record.names.iter().any(|n| !archive_name(n, seg)) {
            return Err(bad("not an archive name"));
        }
        let held = open_dir_at(&*dir, INFLIGHT, true)?;
        write_atomic(
            &tmp,
            &held,
            &inflight_name(&record.job_id),
            &serde_json::to_vec(record)?,
            false,
        )
    }

    /// The batches on record. A file that is not a record of this spool is
    /// not one.
    pub fn load_inflight(&self, sysid: u64) -> io::Result<Vec<Inflight>> {
        let (dir, _, seg) = self.0.cluster_fds(sysid)?;
        let held = match open_dir_at(&*dir, INFLIGHT, false) {
            Ok(held) => held,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut found = Vec::new();
        for raw in read_names(&held)?.into_iter().take(MAX_INFLIGHT_RECORDS) {
            let Ok(name) = std::str::from_utf8(&raw) else {
                continue;
            };
            let Some(job) = name.strip_suffix(".json") else {
                continue;
            };
            let record = read_capped(&held, name)
                .ok()
                .flatten()
                .and_then(|bytes| serde_json::from_slice::<Inflight>(&bytes).ok());
            let Some(record) = record else {
                continue;
            };
            let sound = record.job_id == job
                && valid_job_id(job)
                && record.names.len() <= lodestore_format::pg_physical::MAX_BATCH_FILES
                && record.names.iter().all(|n| archive_name(n, seg))
                && record.digests.as_ref().is_none_or(|d| {
                    d.iter()
                        .all(|(n, h)| record.names.contains(n) && parse_hex32(h).is_some())
                });
            if sound {
                found.push(record);
            }
        }
        found.sort_by(|a, b| a.job_id.cmp(&b.job_id));
        Ok(found)
    }

    pub fn remove_inflight(&self, sysid: u64, job_id: &str) {
        let Ok((dir, _, _)) = self.0.cluster_fds(sysid) else {
            return;
        };
        if !valid_job_id(job_id) {
            return;
        }
        if let Ok(held) = open_dir_at(&*dir, INFLIGHT, false) {
            let _ = rustix::fs::unlinkat(&held, inflight_name(job_id).as_str(), AtFlags::empty());
            let _ = fsync_dir(&held);
        }
    }

    /// Drops the files that the journal says are in the repository with just
    /// these bytes, whatever else is known. What the journal does not
    /// confirm stays. Returns how many went.
    pub fn reap_committed(&self, sysid: u64, names: &[String]) -> io::Result<usize> {
        let (dir, _, _) = self.0.cluster_fds(sysid)?;
        let wanted: Vec<(String, [u8; 32])> = {
            let state = self.0.lock();
            let c = state
                .clusters
                .get(&sysid)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown cluster"))?;
            names
                .iter()
                .filter_map(|n| Some((n.clone(), *c.committed.get(n)?)))
                .collect()
        };
        let mut confirmed = Vec::new();
        for (name, want) in wanted {
            if let Ok((len, got)) = hash_file(&dir, &name)
                && got == want
            {
                confirmed.push((name, len));
            }
        }
        let mut gone = 0;
        let mut state = self.0.lock();
        let Some(c) = state.clusters.get_mut(&sysid) else {
            return Ok(0);
        };
        for (name, len) in confirmed {
            if rustix::fs::unlinkat(&*c.dir, name.as_str(), AtFlags::empty()).is_ok() {
                c.bytes = c.bytes.saturating_sub(len);
                gone += 1;
            }
        }
        let _ = fsync_dir(&c.dir);
        Ok(gone)
    }
}
