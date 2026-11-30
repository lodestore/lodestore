//! The chunk tables of the parent snapshot of a virtual machine, as the server
//! vouches for them. The agent holds writer keys only and cannot read a
//! snapshot, so it asks the server and checks what comes back against the
//! record it wrote itself: the shape of the stream, the disks and sizes, and
//! the digest of each table. A table goes to a file while it streams in, so
//! the memory of a job does not grow with the size of the disks (ADR 0009).

use std::collections::BTreeMap;
use std::fs::File;
use std::future::Future;
use std::io::{BufReader, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use lodestore_format::Error;
use lodestore_format::crypto::BlobId;
use lodestore_format::image::{ChunkRef, IMAGE_CHUNK_SIZE};
use lodestore_format::index::hex32;
use lodestore_format::vm::{ChunkTableRead, MAX_VM_DISKS, RecordDisk, TableDigest};
use lodestore_format::vm_binding::{ParentAnswer, ParentDisk, ParentPurpose};
use lodestore_proto::agent::v1 as pb;
use lodestore_proto::agent::v1::agent_client::AgentClient;
use lodestore_proto::agent::v1::parent_table_batch::Body;
use tokio_stream::{Stream, StreamExt};
use tonic::Status;

use crate::shared_channel::SharedChannel;

pub const PARENT_TABLE_DEADLINE: Duration = Duration::from_secs(600);
/// The most ids one batch of the server holds.
pub const MAX_PARENT_BATCH: usize = 65_536;
/// A table file holds one entry per chunk: a byte that tells a hole from a
/// chunk, and the 32 bytes of the id.
const ENTRY: usize = 33;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What the files of a parent hold, by canonical name of the disk, and what
/// the server said.
#[derive(Debug)]
pub struct FetchedParent {
    pub answer: ParentAnswer,
    pub files: BTreeMap<String, PathBuf>,
}

#[derive(Debug, thiserror::Error)]
pub enum ParentError {
    /// What came is not a table the rules allow; the server may be lying.
    #[error("{0}")]
    Malformed(String),
    /// Nothing usable came.
    #[error("{0}")]
    Unavailable(String),
}

pub trait ParentTables: Send + Sync {
    /// Streams the tables of `snapshot` for `disks`, as the record names them,
    /// into files of `dir`.
    fn fetch<'a>(
        &'a self,
        job_id: &'a str,
        snapshot: &'a BlobId,
        disks: &'a [RecordDisk],
        purpose: ParentPurpose,
        dir: &'a Path,
    ) -> BoxFuture<'a, Result<FetchedParent, ParentError>>;
}

/// Asks no one: every job reads in full. For hosts without a server channel.
pub struct NoParentTables;

impl ParentTables for NoParentTables {
    fn fetch<'a>(
        &'a self,
        _: &'a str,
        _: &'a BlobId,
        _: &'a [RecordDisk],
        _: ParentPurpose,
        _: &'a Path,
    ) -> BoxFuture<'a, Result<FetchedParent, ParentError>> {
        Box::pin(async { Err(ParentError::Unavailable("no server is asked".into())) })
    }
}

/// The `ParentTable` call of the server on the channel the jobs share.
pub struct GrpcParentTables {
    channel: Arc<SharedChannel>,
}

impl GrpcParentTables {
    pub fn new(channel: Arc<SharedChannel>) -> Self {
        GrpcParentTables { channel }
    }
}

impl ParentTables for GrpcParentTables {
    fn fetch<'a>(
        &'a self,
        job_id: &'a str,
        snapshot: &'a BlobId,
        disks: &'a [RecordDisk],
        purpose: ParentPurpose,
        dir: &'a Path,
    ) -> BoxFuture<'a, Result<FetchedParent, ParentError>> {
        Box::pin(async move {
            let request = pb::ParentTableRequest {
                job_id: job_id.to_owned(),
                snapshot_id: hex32(snapshot),
                disks: disks.iter().map(|d| d.name.clone()).collect(),
                purpose: match purpose {
                    ParentPurpose::Parent => pb::ParentTablePurpose::Parent,
                    ParentPurpose::Verification => pb::ParentTablePurpose::Verification,
                } as i32,
            };
            let stream = self
                .channel
                .call(|channel| {
                    let request = request.clone();
                    async move { AgentClient::new(channel).parent_table(request).await }
                })
                .await
                .map_err(|s| ParentError::Unavailable(s.message().to_owned()))?
                .into_inner();
            assemble(stream, disks, dir).await
        })
    }
}

fn malformed<T>(text: impl Into<String>) -> Result<T, ParentError> {
    Err(ParentError::Malformed(text.into()))
}

async fn next<S>(stream: &mut S) -> Result<Option<pb::ParentTableBatch>, ParentError>
where
    S: Stream<Item = Result<pb::ParentTableBatch, Status>> + Unpin,
{
    stream
        .next()
        .await
        .transpose()
        .map_err(|s| ParentError::Unavailable(s.message().to_owned()))
}

fn chunk_count(size: u64) -> u64 {
    size.div_ceil(IMAGE_CHUNK_SIZE)
}

/// Checks the stream the server sent against the disks of the record and
/// writes each table to `{dir}/{disk}.tbl`. The first batch is the head: it
/// names exactly the disks of the record with their sizes. Then come the ids
/// of each disk, in order of the head, one batch continuing the last, the
/// number of entries the size says and not one more. The digest of each table
/// is computed on the way; whether it is the one of the record is for the
/// decision to say.
pub async fn assemble<S>(
    mut stream: S,
    expected: &[RecordDisk],
    dir: &Path,
) -> Result<FetchedParent, ParentError>
where
    S: Stream<Item = Result<pb::ParentTableBatch, Status>> + Unpin,
{
    let head = match next(&mut stream).await?.and_then(|b| b.body) {
        Some(Body::Head(head)) => head,
        Some(Body::Chunks(_)) => return malformed("the stream does not begin with its head"),
        None => return Err(ParentError::Unavailable("the stream is empty".into())),
    };
    use pb::ParentTableVerdict as V;
    let answer = match V::try_from(head.verdict) {
        Ok(V::Ok) => None,
        Ok(V::Unverified) => Some(ParentAnswer::Unverified),
        Ok(V::Unreliable) => Some(ParentAnswer::Unreliable),
        Ok(V::NotNewest) => Some(ParentAnswer::NotNewest),
        Ok(V::NotFound) => Some(ParentAnswer::NotFound),
        Ok(V::OtherSource) => Some(ParentAnswer::OtherSource),
        Ok(V::Unspecified) | Err(_) => return malformed("the head has no verdict"),
    };
    if let Some(answer) = answer {
        if !head.disks.is_empty() {
            return malformed("a refusal carries disks");
        }
        return Ok(FetchedParent {
            answer,
            files: BTreeMap::new(),
        });
    }
    if head.disks.len() > MAX_VM_DISKS || head.disks.len() != expected.len() {
        return malformed("the head names other disks than the record");
    }
    let mut order: Vec<&RecordDisk> = Vec::with_capacity(head.disks.len());
    for disk in &head.disks {
        let known = expected
            .iter()
            .find(|d| d.name == disk.name && d.size == disk.size);
        match known {
            Some(known)
                if disk.chunks == chunk_count(known.size)
                    && !order.iter().any(|d| d.name == disk.name) =>
            {
                order.push(known);
            }
            _ => return malformed("the head names other disks or sizes than the record"),
        }
    }
    std::fs::create_dir_all(dir)
        .map_err(|e| ParentError::Unavailable(format!("cannot create {}: {e}", dir.display())))?;
    let mut files = BTreeMap::new();
    let mut disks = BTreeMap::new();
    for disk in order {
        let path = dir.join(format!("{}.tbl", disk.name));
        let digest = receive(&mut stream, disk, &path).await?;
        files.insert(disk.name.clone(), path);
        disks.insert(
            disk.name.clone(),
            ParentDisk {
                size: disk.size,
                digest,
            },
        );
    }
    if next(&mut stream).await?.is_some() {
        return malformed("the stream goes on after the last disk");
    }
    Ok(FetchedParent {
        answer: ParentAnswer::Ok { disks },
        files,
    })
}

async fn receive<S>(stream: &mut S, disk: &RecordDisk, path: &Path) -> Result<[u8; 32], ParentError>
where
    S: Stream<Item = Result<pb::ParentTableBatch, Status>> + Unpin,
{
    let io = |e: std::io::Error| {
        ParentError::Unavailable(format!("cannot write {}: {e}", path.display()))
    };
    let total = chunk_count(disk.size);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(io)?;
    let mut digest = TableDigest::new(disk.size);
    let mut accepted = 0u64;
    let mut buf = Vec::new();
    while accepted < total {
        let chunks = match next(stream).await?.and_then(|b| b.body) {
            Some(Body::Chunks(chunks)) => chunks,
            Some(Body::Head(_)) => return malformed("a second head came"),
            None => return malformed("the stream ends before the table does"),
        };
        let n = chunks.ids.len();
        if chunks.disk != disk.name
            || chunks.first != accepted
            || n == 0
            || n > MAX_PARENT_BATCH
            || n as u64 > total - accepted
        {
            return malformed(format!(
                "a batch of disk {} does not continue its table",
                disk.name
            ));
        }
        buf.clear();
        for id in &chunks.ids {
            let entry = match id.len() {
                0 => ChunkRef::Zero,
                32 => ChunkRef::Data(id.as_slice().try_into().map_err(|_| {
                    ParentError::Malformed("a chunk id is not 32 bytes".to_owned())
                })?),
                _ => return malformed("a chunk id is neither empty nor 32 bytes"),
            };
            digest.push(&entry);
            match entry {
                ChunkRef::Zero => buf.extend_from_slice(&[0; ENTRY]),
                ChunkRef::Data(id) => {
                    buf.push(1);
                    buf.extend_from_slice(&id);
                }
            }
        }
        file.write_all(&buf).map_err(io)?;
        accepted += n as u64;
    }
    file.sync_all().map_err(io)?;
    Ok(digest.finish())
}

/// A table file read one entry at a time.
pub struct FileTable {
    reader: BufReader<File>,
    len: u64,
    disk_size: Option<u64>,
}

impl FileTable {
    pub fn open(path: &Path) -> std::io::Result<Self> {
        let file = File::open(path)?;
        let bytes = file.metadata()?.len();
        if bytes % ENTRY as u64 != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the table file is cut",
            ));
        }
        Ok(FileTable {
            reader: BufReader::new(file),
            len: bytes / ENTRY as u64,
            disk_size: None,
        })
    }

    /// The table of a disk of `disk_size` bytes.
    #[must_use]
    pub fn with_disk_size(mut self, disk_size: u64) -> Self {
        self.disk_size = Some(disk_size);
        self
    }
}

impl ChunkTableRead for FileTable {
    fn len(&self) -> u64 {
        self.len
    }

    fn disk_size(&self) -> Option<u64> {
        self.disk_size
    }

    fn next_entry(&mut self) -> lodestore_format::Result<Option<ChunkRef>> {
        let mut entry = [0u8; ENTRY];
        match self.reader.read(&mut entry[..1])? {
            0 => return Ok(None),
            _ => self.reader.read_exact(&mut entry[1..])?,
        }
        match entry[0] {
            0 => Ok(Some(ChunkRef::Zero)),
            1 => {
                let mut id = [0u8; 32];
                id.copy_from_slice(&entry[1..]);
                Ok(Some(ChunkRef::Data(id)))
            }
            _ => Err(Error::corrupt("parent table file", "an unknown entry tag")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lodestore_format::vm::table_digest;

    fn disk(name: &str, size: u64) -> RecordDisk {
        RecordDisk {
            name: name.into(),
            size,
            table: [0; 32],
        }
    }

    fn head(disks: &[(&str, u64)]) -> pb::ParentTableBatch {
        pb::ParentTableBatch {
            body: Some(Body::Head(pb::ParentTableHead {
                verdict: pb::ParentTableVerdict::Ok as i32,
                disks: disks
                    .iter()
                    .map(|(name, size)| pb::ParentDisk {
                        name: (*name).into(),
                        size: *size,
                        chunks: chunk_count(*size),
                    })
                    .collect(),
            })),
        }
    }

    fn chunks(disk: &str, first: u64, ids: Vec<Vec<u8>>) -> pb::ParentTableBatch {
        pb::ParentTableBatch {
            body: Some(Body::Chunks(pb::ParentTableChunks {
                disk: disk.into(),
                first,
                ids,
            })),
        }
    }

    async fn run(
        batches: Vec<pb::ParentTableBatch>,
        expected: &[RecordDisk],
    ) -> (Result<FetchedParent, ParentError>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let stream = tokio_stream::iter(batches.into_iter().map(Ok));
        let got = assemble(stream, expected, &dir.path().join("t")).await;
        (got, dir)
    }

    const C: u64 = IMAGE_CHUNK_SIZE;

    #[tokio::test]
    async fn a_well_formed_stream_is_written_and_digested() {
        let ids = [vec![7; 32], vec![], vec![9; 32]];
        let expected = [disk("scsi0", 3 * C - 5)];
        let (got, _dir) = run(
            vec![
                head(&[("scsi0", 3 * C - 5)]),
                chunks("scsi0", 0, ids[..2].to_vec()),
                chunks("scsi0", 2, ids[2..].to_vec()),
            ],
            &expected,
        )
        .await;
        let got = got.unwrap();
        let table = [
            ChunkRef::Data([7; 32]),
            ChunkRef::Zero,
            ChunkRef::Data([9; 32]),
        ];
        let ParentAnswer::Ok { disks } = &got.answer else {
            panic!("{:?}", got.answer);
        };
        assert_eq!(disks["scsi0"].digest, table_digest(3 * C - 5, &table));
        let mut file = FileTable::open(&got.files["scsi0"]).unwrap();
        assert_eq!(file.len(), 3);
        for want in table {
            assert_eq!(file.next_entry().unwrap(), Some(want));
        }
        assert_eq!(file.next_entry().unwrap(), None);
    }

    #[tokio::test]
    async fn a_stream_that_breaks_the_rules_is_malformed() {
        let id = || vec![1; 32];
        let expected = [disk("scsi0", 2 * C), disk("scsi1", C)];
        let both = || head(&[("scsi0", 2 * C), ("scsi1", C)]);
        let cases: Vec<(&str, Vec<pb::ParentTableBatch>)> = vec![
            ("no head first", vec![chunks("scsi0", 0, vec![id()])]),
            (
                "a skipped batch",
                vec![both(), chunks("scsi0", 1, vec![id()])],
            ),
            (
                "a repeated batch",
                vec![
                    both(),
                    chunks("scsi0", 0, vec![id()]),
                    chunks("scsi0", 0, vec![id()]),
                ],
            ),
            (
                "a short id",
                vec![both(), chunks("scsi0", 0, vec![vec![1; 31], id()])],
            ),
            (
                "too many entries",
                vec![both(), chunks("scsi0", 0, vec![id(), id(), id()])],
            ),
            (
                "an empty batch",
                vec![both(), chunks("scsi0", 0, Vec::new())],
            ),
            (
                "the other disk first",
                vec![both(), chunks("scsi1", 0, vec![id()])],
            ),
            (
                "an early end",
                vec![both(), chunks("scsi0", 0, vec![id(), id()])],
            ),
            ("other names", vec![head(&[("scsi0", 2 * C), ("scsi2", C)])]),
            (
                "other sizes",
                vec![head(&[("scsi0", 2 * C), ("scsi1", 2 * C)])],
            ),
            ("a missing disk", vec![head(&[("scsi0", 2 * C)])]),
            (
                "a huge disk",
                vec![head(&[("scsi0", 16 << 40), ("scsi1", C)])],
            ),
            (
                "the same disk twice",
                vec![head(&[("scsi0", 2 * C), ("scsi0", 2 * C)])],
            ),
            (
                "trailing data",
                vec![
                    both(),
                    chunks("scsi0", 0, vec![id(), id()]),
                    chunks("scsi1", 0, vec![id()]),
                    chunks("scsi1", 1, vec![id()]),
                ],
            ),
        ];
        for (what, batches) in cases {
            let (got, _dir) = run(batches, &expected).await;
            assert!(
                matches!(got, Err(ParentError::Malformed(_))),
                "{what}: {got:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_refusal_carries_no_disks() {
        let expected = [disk("scsi0", C)];
        for (verdict, answer) in [
            (pb::ParentTableVerdict::Unverified, ParentAnswer::Unverified),
            (pb::ParentTableVerdict::Unreliable, ParentAnswer::Unreliable),
            (pb::ParentTableVerdict::NotNewest, ParentAnswer::NotNewest),
            (pb::ParentTableVerdict::NotFound, ParentAnswer::NotFound),
            (
                pb::ParentTableVerdict::OtherSource,
                ParentAnswer::OtherSource,
            ),
        ] {
            let refusal = pb::ParentTableBatch {
                body: Some(Body::Head(pb::ParentTableHead {
                    verdict: verdict as i32,
                    disks: Vec::new(),
                })),
            };
            let (got, _dir) = run(vec![refusal], &expected).await;
            assert_eq!(got.unwrap().answer, answer);
        }
        let (got, _dir) = run(Vec::new(), &expected).await;
        assert!(matches!(got, Err(ParentError::Unavailable(_))), "{got:?}");
    }
}
