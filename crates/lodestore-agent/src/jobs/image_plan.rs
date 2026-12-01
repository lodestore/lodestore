//! The disk of a VM restore on the agent (ADR 0009, D-20). The server streams
//! the plan of one disk as runs of chunk locations; the agent keeps it in a
//! file of fixed-size records, so memory does not depend on the disk size, and
//! serves the disk to the kernel's NBD client from that table and the packs of
//! the bucket. The server is not trusted with the agent's resources: every
//! batch is checked before it is written, and every chunk read back is
//! checked against its id with the repository key before a byte of it is used.

use std::collections::{BTreeSet, HashMap};
use std::fs::{File, OpenOptions};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use lodestore_format::crypto::{BLOB_TYPE_DATA, BlobId, RepoId};
use lodestore_format::image::{IMAGE_CHUNK_SIZE, MAX_IMAGE_SIZE};
use lodestore_format::reader::open_chunk;
use lodestore_format::restore_table::{
    ChunkEntry, MAX_IMAGE_RUN, PlanHead, RECORD_LEN, RunCheck, check_entry, check_head,
    chunk_count, chunk_len, decode_record, encode_record, table_bytes,
};
use lodestore_nbd::AsyncExport;
use lodestore_nbd::wire::EIO;
use lodestore_proto::agent::v1 as pb;
use lodestore_proto::agent::v1::agent_client::AgentClient;
use lodestore_proto::agent::v1::restore_image_plan_batch::Body;
use tokio::time::Instant;
use tonic::Streaming;
use zeroize::Zeroizing;

use super::fetch::{FetchError, PackAccess, PackFetcher, Span, coalesce};
use super::now_ms;
use super::restore::{MAX_PLAN_MESSAGE, PLAN_PAUSES, PlanError, plan_error, unless_cancelled};
use crate::shared_channel::SharedChannel;

pub const MAX_CACHED_PACKS: usize = 256;
pub const CHUNK_CACHE_BYTES: usize = 64 << 20;
pub const READAHEAD_BYTES: u64 = 32 << 20;
/// A new VM: a failed read ends the restore cleanly, nothing is lost.
pub const IMAGE_READ_DEADLINE: Duration = Duration::from_secs(25);
/// A replaced VM: Proxmox VE has freed the old volumes before it copies.
pub const REPLACE_READ_DEADLINE: Duration = Duration::from_secs(600);

const MAX_REFRESH: usize = 4096;
const WINDOW: u64 = READAHEAD_BYTES / IMAGE_CHUNK_SIZE;
const AHEAD_WAIT: Duration = Duration::from_secs(5);
const TRAILER_WAIT: Duration = Duration::from_secs(30);

pub const CODE_INVALID: &str = "restore_plan_invalid";
pub const CODE_FAILED: &str = "restore_failed";
pub const CODE_CANCELLED: &str = "cancelled";

#[derive(Debug)]
pub struct TableError {
    pub code: &'static str,
    pub message: String,
}

impl std::fmt::Display for TableError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for TableError {}

fn invalid(message: impl Into<String>) -> TableError {
    TableError {
        code: CODE_INVALID,
        message: message.into(),
    }
}

fn failed(message: impl Into<String>) -> TableError {
    TableError {
        code: CODE_FAILED,
        message: message.into(),
    }
}

fn cancelled() -> TableError {
    TableError {
        code: CODE_CANCELLED,
        message: "the restore was cancelled".into(),
    }
}

fn io(what: &str, e: &std::io::Error) -> TableError {
    failed(format!("{what}: {e}"))
}

/// Where the batches of a disk plan come from.
#[allow(async_fn_in_trait)]
pub trait ImagePlanSource {
    /// Starts the plan of `disk` at chunk `first_chunk`, dropping any earlier stream.
    async fn open(&mut self, disk: &str, first_chunk: u64) -> Result<(), PlanError>;

    async fn next(&mut self) -> Result<Option<pb::RestoreImagePlanBatch>, PlanError>;
}

pub struct GrpcImagePlan {
    channel: Arc<SharedChannel>,
    job_id: String,
    stream: Option<Streaming<pb::RestoreImagePlanBatch>>,
}

impl GrpcImagePlan {
    pub fn new(channel: Arc<SharedChannel>, job_id: &str) -> Self {
        GrpcImagePlan {
            channel,
            job_id: job_id.to_string(),
            stream: None,
        }
    }
}

impl ImagePlanSource for GrpcImagePlan {
    async fn open(&mut self, disk: &str, first_chunk: u64) -> Result<(), PlanError> {
        self.stream = None;
        let request = pb::RestoreImagePlanRequest {
            job_id: self.job_id.clone(),
            disk: disk.to_string(),
            first_chunk,
            max_chunks: 0,
        };
        let stream = self
            .channel
            .call(|channel| {
                let request = request.clone();
                async move {
                    AgentClient::new(channel)
                        .max_decoding_message_size(MAX_PLAN_MESSAGE)
                        .restore_image_plan(request)
                        .await
                }
            })
            .await
            .map_err(plan_error)?
            .into_inner();
        self.stream = Some(stream);
        Ok(())
    }

    async fn next(&mut self) -> Result<Option<pb::RestoreImagePlanBatch>, PlanError> {
        let Some(stream) = self.stream.as_mut() else {
            return Err(PlanError::Fatal("the plan is not open".into()));
        };
        let got = stream.message().await;
        if got.is_err() {
            self.stream = None;
        }
        got.map_err(plan_error)
    }
}

/// The table of one disk in a file, one record per chunk.
pub struct ImageTable {
    file: File,
    size: u64,
    chunks: u64,
}

impl ImageTable {
    pub fn open(path: &Path, size: u64) -> Result<Self, TableError> {
        let file = File::open(path).map_err(|e| io("cannot open the table", &e))?;
        Self::new(file, size)
    }

    fn new(file: File, size: u64) -> Result<Self, TableError> {
        if size > MAX_IMAGE_SIZE {
            return Err(invalid("the disk is larger than an image may be"));
        }
        let len = file
            .metadata()
            .map_err(|e| io("cannot measure the table", &e))?
            .len();
        if len != table_bytes(size) {
            return Err(failed("the table file is not the size of its disk"));
        }
        Ok(ImageTable {
            file,
            size,
            chunks: chunk_count(size),
        })
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn chunks(&self) -> u64 {
        self.chunks
    }

    pub fn entry(&self, index: u64) -> Result<ChunkEntry, TableError> {
        let at = index
            .checked_mul(RECORD_LEN as u64)
            .filter(|_| index < self.chunks)
            .ok_or_else(|| failed("a chunk lies past the end of the disk"))?;
        let mut record = [0u8; RECORD_LEN];
        self.file
            .read_exact_at(&mut record, at)
            .map_err(|e| io("cannot read the table", &e))?;
        let entry = decode_record(&record).map_err(|e| invalid(e.to_string()))?;
        check_entry(self.size, index, &entry).map_err(|e| invalid(e.to_string()))?;
        Ok(entry)
    }
}

enum Broken {
    /// The stream broke; opening it again may work.
    Transport(String),
    Table(TableError),
}

impl From<TableError> for Broken {
    fn from(e: TableError) -> Self {
        Broken::Table(e)
    }
}

fn broken(e: PlanError) -> Broken {
    match e {
        PlanError::Transport(why) => Broken::Transport(why),
        PlanError::Fatal(why) => {
            Broken::Table(invalid(format!("the server refused the plan: {why}")))
        }
    }
}

fn entry_of(size: u64, index: u64, loc: &pb::ChunkLoc) -> Result<ChunkEntry, TableError> {
    if loc.id.is_empty() {
        if chunk_len(size, index) != Some(loc.ulen) {
            return Err(invalid("a hole does not have the length of its chunk"));
        }
        // a hole with a location is refused by `check_entry`
        return Ok(ChunkEntry {
            pack: loc.pack,
            offset: loc.offset,
            enc_len: loc.enc_len,
            ulen: 0,
            id: None,
        });
    }
    let id =
        BlobId::try_from(loc.id.as_slice()).map_err(|_| invalid("a chunk id is not 32 bytes"))?;
    Ok(ChunkEntry {
        pack: loc.pack,
        offset: loc.offset,
        enc_len: loc.enc_len,
        ulen: loc.ulen,
        id: Some(id),
    })
}

fn append(
    file: &File,
    check: &mut RunCheck,
    size: u64,
    run: &pb::ImageChunkRun,
) -> Result<(), TableError> {
    if run.locs.len() > MAX_IMAGE_RUN {
        return Err(invalid("a run is longer than a run may be"));
    }
    let mut entries = Vec::with_capacity(run.locs.len());
    for (n, loc) in (0u64..).zip(&run.locs) {
        entries.push(entry_of(size, run.first.saturating_add(n), loc)?);
    }
    check
        .run(run.first, &entries)
        .map_err(|e| invalid(e.to_string()))?;
    let mut buf = Vec::with_capacity(entries.len() * RECORD_LEN);
    for entry in &entries {
        buf.extend_from_slice(&encode_record(entry));
    }
    let at = run
        .first
        .checked_mul(RECORD_LEN as u64)
        .ok_or_else(|| invalid("a run starts past the end of the disk"))?;
    file.write_all_at(&buf, at)
        .map_err(|e| io("cannot write the table", &e))
}

async fn attempt<P: ImagePlanSource>(
    plan: &mut P,
    disk: &str,
    size: u64,
    file: &File,
    written: &mut u64,
    cancel: &AtomicBool,
) -> Result<(), Broken> {
    match unless_cancelled(cancel, plan.open(disk, *written)).await {
        None => return Err(cancelled().into()),
        Some(Err(e)) => return Err(broken(e)),
        Some(Ok(())) => {}
    }
    let mut check = RunCheck::new(size, *written, u64::MAX);
    let mut headed = false;
    loop {
        let batch = match unless_cancelled(cancel, plan.next()).await {
            None => return Err(cancelled().into()),
            Some(Err(e)) => return Err(broken(e)),
            Some(Ok(None)) => return Err(Broken::Transport("the plan ended early".into())),
            Some(Ok(Some(batch))) => batch,
        };
        match &batch.body {
            Some(Body::Head(head)) => {
                if headed {
                    return Err(invalid("the plan has a second head").into());
                }
                let head = PlanHead {
                    disk: head.disk.clone(),
                    size: head.size,
                    chunks: head.chunks,
                    first_chunk: head.first_chunk,
                };
                check_head(&head, disk, size, *written).map_err(|e| invalid(e.to_string()))?;
                headed = true;
            }
            Some(Body::Run(run)) => {
                if !headed {
                    return Err(invalid("the plan has a run before its head").into());
                }
                append(file, &mut check, size, run)?;
                *written = check.next();
            }
            None => return Err(invalid("the plan has an empty batch").into()),
        }
        if batch.last {
            if !headed || !check.finished() {
                return Err(invalid("the plan ended before the end of the disk").into());
            }
            let more =
                tokio::time::timeout(TRAILER_WAIT, unless_cancelled(cancel, plan.next())).await;
            return match more {
                Ok(None) => Err(cancelled().into()),
                Ok(Some(Ok(Some(_)))) => {
                    Err(invalid("the plan sends data after its last batch").into())
                }
                _ => Ok(()),
            };
        }
    }
}

/// Receives the plan of `disk`, a disk of `size` bytes, into the new file
/// `path` (mode 0600) and returns the table. The file is never longer than
/// the table of `size` bytes; on any error it is removed.
pub async fn fetch_table<P: ImagePlanSource>(
    plan: &mut P,
    disk: &str,
    size: u64,
    path: &Path,
    cancel: &AtomicBool,
) -> Result<ImageTable, TableError> {
    fetch_table_with(plan, disk, size, path, cancel, &PLAN_PAUSES).await
}

/// [`fetch_table`] with the waits between the retries of a broken stream
/// given: one retry per entry, from the number of chunks already written.
pub async fn fetch_table_with<P: ImagePlanSource>(
    plan: &mut P,
    disk: &str,
    size: u64,
    path: &Path,
    cancel: &AtomicBool,
    pauses: &[Duration],
) -> Result<ImageTable, TableError> {
    if size > MAX_IMAGE_SIZE {
        return Err(invalid("the disk is larger than an image may be"));
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| io("cannot create the table", &e))?;
    let mut written = 0u64;
    let mut waits = pauses.iter();
    let outcome = loop {
        match attempt(plan, disk, size, &file, &mut written, cancel).await {
            Ok(()) => break Ok(()),
            Err(Broken::Table(e)) => break Err(e),
            Err(Broken::Transport(why)) => {
                let Some(&pause) = waits.next() else {
                    break Err(failed(format!(
                        "the plan stream broke too many times: {why}"
                    )));
                };
                if unless_cancelled(cancel, tokio::time::sleep(pause))
                    .await
                    .is_none()
                {
                    break Err(cancelled());
                }
            }
        }
    };
    match outcome.and_then(|()| ImageTable::new(file, size)) {
        Ok(table) => Ok(table),
        Err(e) => {
            let _ = std::fs::remove_file(path);
            Err(e)
        }
    }
}

struct Lru<V> {
    map: HashMap<u64, (V, u64)>,
    tick: u64,
    used: usize,
    cap: usize,
    cost: fn(&V) -> usize,
}

impl<V> Lru<V> {
    fn new(cap: usize, cost: fn(&V) -> usize) -> Self {
        Lru {
            map: HashMap::new(),
            tick: 0,
            used: 0,
            cap,
            cost,
        }
    }

    fn contains(&self, key: u64) -> bool {
        self.map.contains_key(&key)
    }

    fn peek(&self, key: u64) -> Option<&V> {
        self.map.get(&key).map(|(v, _)| v)
    }

    fn get(&mut self, key: u64) -> Option<&V> {
        self.tick += 1;
        let tick = self.tick;
        self.map.get_mut(&key).map(|(v, t)| {
            *t = tick;
            &*v
        })
    }

    fn insert(&mut self, key: u64, value: V) {
        if let Some((old, _)) = self.map.remove(&key) {
            self.used -= (self.cost)(&old);
        }
        self.tick += 1;
        self.used += (self.cost)(&value);
        self.map.insert(key, (value, self.tick));
        while self.used > self.cap {
            let oldest = self
                .map
                .iter()
                .filter(|(k, _)| **k != key)
                .min_by_key(|(_, (_, t))| *t)
                .map(|(k, _)| *k);
            let Some(oldest) = oldest else { break };
            if let Some((gone, _)) = self.map.remove(&oldest) {
                self.used -= (self.cost)(&gone);
            }
        }
    }
}

enum Fail {
    /// A temporary storage error; trying again inside the deadline may work.
    Retry(String),
    Fatal(String),
}

fn fatal(e: impl std::fmt::Display) -> Fail {
    Fail::Fatal(e.to_string())
}

fn read_fail(e: FetchError, what: &str) -> Fail {
    match e {
        FetchError::Failed(why) => Fail::Retry(why),
        FetchError::Forbidden => Fail::Fatal(format!("storage refused access to {what}")),
        FetchError::NotFound => Fail::Fatal(format!("{what} is missing from storage")),
    }
}

fn pause(attempt: usize) -> Duration {
    PLAN_PAUSES
        .get(attempt)
        .or(PLAN_PAUSES.last())
        .copied()
        .unwrap_or_default()
}

/// The disk as an NBD export: bytes by `(offset, len)` from the table and the
/// packs of the bucket. An error of any kind is `EIO`, never zeros for data.
pub struct ImageExport<'a, F: PackFetcher> {
    table: ImageTable,
    name: String,
    fetch: &'a F,
    repo_id: RepoId,
    k_id: Zeroizing<[u8; 32]>,
    packs: Lru<PackAccess>,
    chunks: Lru<Vec<u8>>,
    next_offset: u64,
    deadline: Duration,
}

impl<'a, F: PackFetcher> ImageExport<'a, F> {
    pub fn new(
        table: ImageTable,
        export_name: &str,
        fetch: &'a F,
        repo_id: RepoId,
        k_id: Zeroizing<[u8; 32]>,
    ) -> Self {
        ImageExport {
            table,
            name: export_name.to_string(),
            fetch,
            repo_id,
            k_id,
            packs: Lru::new(MAX_CACHED_PACKS, |_| 1),
            chunks: Lru::new(CHUNK_CACHE_BYTES, Vec::len),
            next_offset: 0,
            deadline: IMAGE_READ_DEADLINE,
        }
    }

    /// How long one read may take, retries included.
    #[must_use]
    pub fn with_read_deadline(mut self, deadline: Duration) -> Self {
        self.deadline = deadline;
        self
    }

    /// Pack links held now.
    pub fn cached_packs(&self) -> usize {
        self.packs.map.len()
    }

    /// Plain chunk bytes held now.
    pub fn cached_bytes(&self) -> usize {
        self.chunks.used
    }

    async fn refresh(&mut self, batch: &[u32]) -> Result<(), Fail> {
        let fresh = self
            .fetch
            .refresh(batch)
            .await
            .map_err(|e| read_fail(e, "a pack link"))?;
        let wanted: BTreeSet<u32> = batch.iter().copied().collect();
        let mut got = BTreeSet::new();
        for access in fresh {
            if wanted.contains(&access.pack) {
                got.insert(access.pack);
                self.packs.insert(u64::from(access.pack), access);
            }
        }
        if got.len() != wanted.len() {
            return Err(Fail::Fatal(
                "the server did not issue every pack asked for".into(),
            ));
        }
        Ok(())
    }

    async fn ensure_access(&mut self, packs: impl Iterator<Item = u32>) -> Result<(), Fail> {
        let now = now_ms();
        let need: BTreeSet<u32> = packs
            .filter(|&p| {
                self.packs
                    .peek(u64::from(p))
                    .is_none_or(|a| a.expiring(now))
            })
            .collect();
        let need: Vec<u32> = need.into_iter().collect();
        for batch in need.chunks(MAX_REFRESH) {
            self.refresh(batch).await?;
        }
        Ok(())
    }

    async fn read_span(&mut self, span: &Span) -> Result<Vec<u8>, Fail> {
        let fetch = self.fetch;
        let mut refreshed = false;
        loop {
            let Some(access) = self.packs.peek(u64::from(span.pack)) else {
                return Err(Fail::Fatal(format!("pack {} has no link", span.pack)));
            };
            match fetch.fetch(access, span.start, span.len).await {
                Ok(bytes) if bytes.len() as u64 == span.len => return Ok(bytes),
                Ok(bytes) => {
                    return Err(Fail::Fatal(format!(
                        "pack {} returned {} bytes, expected {}",
                        span.pack,
                        bytes.len(),
                        span.len
                    )));
                }
                Err(FetchError::Forbidden) if !refreshed => {
                    self.refresh(&[span.pack]).await?;
                    refreshed = true;
                }
                Err(e) => return Err(read_fail(e, &format!("pack {}", span.pack))),
            }
        }
    }

    /// Brings the plain bytes of the data chunks in `want` into the cache.
    async fn load(&mut self, want: &[u64]) -> Result<(), Fail> {
        let mut todo: Vec<(u64, ChunkEntry)> = Vec::new();
        for &index in want {
            if self.chunks.contains(index) {
                continue;
            }
            let entry = self.table.entry(index).map_err(fatal_table)?;
            if entry.id.is_some() {
                todo.push((index, entry));
            }
        }
        if todo.is_empty() {
            return Ok(());
        }
        self.ensure_access(todo.iter().map(|(_, e)| e.pack)).await?;
        let locs: Vec<pb::ChunkLoc> = todo
            .iter()
            .map(|(_, e)| pb::ChunkLoc {
                pack: e.pack,
                offset: e.offset,
                enc_len: e.enc_len,
                ulen: e.ulen,
                id: Vec::new(),
            })
            .collect();
        for span in coalesce(&locs) {
            let bytes = self.read_span(&span).await?;
            let key = self
                .packs
                .peek(u64::from(span.pack))
                .map(|a| a.key.clone())
                .ok_or_else(|| Fail::Fatal(format!("pack {} has no link", span.pack)))?;
            let part = todo
                .get(span.chunks.clone())
                .ok_or_else(|| Fail::Fatal("a span names chunks that are not there".into()))?;
            for (index, entry) in part {
                let id = entry
                    .id
                    .ok_or_else(|| Fail::Fatal("a hole was fetched".into()))?;
                let frame = u64::from(entry.offset)
                    .checked_sub(span.start)
                    .and_then(|from| Some((from, from.checked_add(u64::from(entry.enc_len))?)))
                    .and_then(|(from, to)| {
                        bytes.get(usize::try_from(from).ok()?..usize::try_from(to).ok()?)
                    })
                    .ok_or_else(|| Fail::Fatal("a chunk lies outside its range".into()))?;
                let plain = open_chunk(
                    &key,
                    &self.repo_id,
                    BLOB_TYPE_DATA,
                    &id,
                    frame,
                    entry.ulen,
                    &self.k_id,
                )
                .map_err(fatal)?;
                let want_len = chunk_len(self.table.size(), *index).map(u64::from);
                if want_len != Some(plain.len() as u64) {
                    return Err(Fail::Fatal(format!(
                        "chunk {index} has {} bytes, its place in the disk has {want_len:?}",
                        plain.len()
                    )));
                }
                self.chunks.insert(*index, plain);
            }
        }
        Ok(())
    }

    /// The bytes of chunk `index` that fall in `offset..end`, into `out`.
    fn copy(&mut self, index: u64, offset: u64, end: u64, out: &mut [u8]) -> Result<(), Fail> {
        let base = index
            .checked_mul(IMAGE_CHUNK_SIZE)
            .ok_or_else(|| Fail::Fatal("a chunk lies past the end of the disk".into()))?;
        let (from, to) = (
            offset.max(base),
            end.min(base.saturating_add(IMAGE_CHUNK_SIZE)),
        );
        if self.table.entry(index).map_err(fatal_table)?.id.is_none() {
            return Ok(());
        }
        let range = |a: u64, b: u64| usize::try_from(a).ok().zip(usize::try_from(b).ok());
        let (src, dst) = range(from - base, to - base)
            .zip(range(from - offset, to - offset))
            .ok_or_else(|| Fail::Fatal("a range is too large".into()))?;
        let plain = self
            .chunks
            .get(index)
            .ok_or_else(|| Fail::Fatal(format!("chunk {index} is not loaded")))?;
        let src = plain.get(src.0..src.1);
        let dst = out.get_mut(dst.0..dst.1);
        match (src, dst) {
            (Some(src), Some(dst)) if src.len() == dst.len() => {
                dst.copy_from_slice(src);
                Ok(())
            }
            _ => Err(Fail::Fatal(format!(
                "chunk {index} does not cover the read"
            ))),
        }
    }

    async fn read_range(
        &mut self,
        offset: u64,
        end: u64,
        started: Instant,
    ) -> Result<Vec<u8>, Fail> {
        let len = usize::try_from(end - offset)
            .map_err(|_| Fail::Fatal("the read is too long".into()))?;
        let sequential = offset == self.next_offset;
        let mut out = vec![0u8; len];
        let first = offset / IMAGE_CHUNK_SIZE;
        let last = (end - 1) / IMAGE_CHUNK_SIZE;
        let (mut cursor, mut waits, mut retried) = (first, 0usize, false);
        while cursor <= last {
            let to = last.min(cursor + WINDOW - 1);
            let want: Vec<u64> = (cursor..=to).collect();
            match self.load(&want).await {
                Ok(()) => {}
                Err(Fail::Retry(why)) => {
                    tracing::warn!(error = %why, "a read of the image failed; trying again");
                    retried = true;
                    tokio::time::sleep(pause(waits)).await;
                    waits += 1;
                    continue;
                }
                Err(fail) => return Err(fail),
            }
            for index in cursor..=to {
                self.copy(index, offset, end, &mut out)?;
            }
            cursor = to + 1;
        }
        self.next_offset = end;
        if sequential && !retried {
            self.read_ahead(last, started).await;
        }
        Ok(out)
    }

    /// Loads the chunks after `last` while the reads run in order. What goes
    /// wrong here is not an error of the read that is already answered.
    async fn read_ahead(&mut self, last: u64, started: Instant) {
        let Some(from) = last.checked_add(1).filter(|&f| f < self.table.chunks()) else {
            return;
        };
        let to = last
            .saturating_add(WINDOW)
            .min(self.table.chunks().saturating_sub(1));
        let left = self.deadline.saturating_sub(started.elapsed()) / 2;
        let want: Vec<u64> = (from..=to).collect();
        let _ = tokio::time::timeout(AHEAD_WAIT.min(left), self.load(&want)).await;
    }
}

fn fatal_table(e: TableError) -> Fail {
    Fail::Fatal(e.to_string())
}

impl<F: PackFetcher> AsyncExport for ImageExport<'_, F> {
    fn size(&self) -> u64 {
        self.table.size()
    }

    fn name(&self) -> &str {
        &self.name
    }

    async fn read(&mut self, offset: u64, len: u32) -> Result<Vec<u8>, u32> {
        let end = offset
            .checked_add(u64::from(len))
            .filter(|&end| end <= self.table.size())
            .ok_or(EIO)?;
        if len == 0 {
            return Ok(Vec::new());
        }
        let started = Instant::now();
        let run = tokio::time::timeout(self.deadline, self.read_range(offset, end, started)).await;
        match run {
            Ok(Ok(bytes)) => Ok(bytes),
            Ok(Err(Fail::Retry(why) | Fail::Fatal(why))) => {
                tracing::warn!(offset, len, error = %why, "a read of the image failed");
                Err(EIO)
            }
            Err(_) => {
                tracing::warn!(
                    offset,
                    len,
                    "a read of the image took longer than its deadline"
                );
                Err(EIO)
            }
        }
    }
}
