use std::collections::HashMap;
use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lodestore_agent::jobs::fetch::{FetchError, PackAccess, PackFetcher};
use lodestore_agent::jobs::image_plan::{
    ImageExport, ImagePlanSource, ImageTable, fetch_table_with,
};
use lodestore_agent::jobs::restore::PlanError;
use lodestore_format::crypto::{BlobId, Entropy, RepoId};
use lodestore_format::image::{
    ChunkRef, FullReason, IMAGE_CHUNK_SIZE, ImageExtent, ImageSource, MAX_IMAGE_SIZE,
};
use lodestore_format::keys::KdfCost;
use lodestore_format::pack::{PACK_MAX_SIZE, pack_object_key};
use lodestore_format::pb;
use lodestore_format::reader::Reader;
use lodestore_format::repo::{InitOptions, PendingInit, Repository};
use lodestore_format::restore_table::{ChunkEntry, chunk_len, table_bytes};
use lodestore_format::source::{Meta, SourceKey};
use lodestore_format::store::LocalFsStore;
use lodestore_format::vm::{FsFreeze, VmMeta, VmMode, load_vm_disk};
use lodestore_format::writer::{BackupOptions, VmBackup, Writer};
use lodestore_nbd::{Client, Limits, serve_async};
use lodestore_proto::agent::v1 as agent;
use lodestore_proto::agent::v1::restore_image_plan_batch::Body;
use proptest::prelude::*;
use tokio::net::{UnixListener, UnixStream};
use zeroize::Zeroizing;

const C: u64 = IMAGE_CHUNK_SIZE;
const MIB: u64 = 1 << 20;
const GUEST: &str = "0b0e6b8e-6d4f-4c1a-9a43-3f6c4b8e2a11";
const CONFIG: &str = "boot: order=scsi0\nmemory: 2048\nscsi0: local-lvm:vm-100-disk-0,size=10G\n";
const NAME: &str = "scsi0";
const TINY: Duration = Duration::from_millis(1);
const KDF: KdfCost = KdfCost {
    memory_kib: 64,
    iterations: 1,
    parallelism: 1,
};

fn noise(len: u64, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect()
}

fn run<T>(paused: bool, work: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(paused)
        .build()
        .unwrap()
        .block_on(work)
}

struct Mem(Vec<u8>);

impl ImageSource for Mem {
    fn size(&self) -> u64 {
        self.0.len() as u64
    }

    async fn extents(
        &mut self,
        offset: u64,
        len: u64,
    ) -> Result<Vec<ImageExtent>, lodestore_format::Error> {
        let (mut out, mut pos, end) = (Vec::new(), offset, offset + len);
        while pos < end {
            let next = end.min((pos / MIB + 1) * MIB);
            let piece = &self.0[pos as usize..next as usize];
            out.push(ImageExtent {
                len: next - pos,
                zero: piece.iter().all(|&b| b == 0),
                dirty: false,
            });
            pos = next;
        }
        Ok(out)
    }

    async fn read(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, lodestore_format::Error> {
        Ok(self.0[offset as usize..offset as usize + len].to_vec())
    }
}

/// A disk written by the format into a repository, with the plan the server
/// would stream for it and the packs read into memory.
#[derive(Clone)]
struct Disk {
    size: u64,
    data: Vec<u8>,
    locs: Vec<agent::ChunkLoc>,
    packs: Arc<HashMap<u32, (BlobId, [u8; 32])>>,
    files: Arc<HashMap<BlobId, Vec<u8>>>,
    repo_id: RepoId,
    k_id: [u8; 32],
}

impl Disk {
    fn build(data: Vec<u8>) -> Disk {
        run(false, async {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().to_path_buf();
            let store = LocalFsStore::new(root.clone());
            let mut entropy = Entropy::os();
            PendingInit::generate(
                &mut entropy,
                InitOptions {
                    kdf: KDF,
                    ..Default::default()
                },
            )
            .unwrap()
            .commit(&store, b"pw", &mut entropy)
            .await
            .unwrap();
            let repo = Repository::open(&store, b"pw").await.unwrap();
            let keys = repo.read_keys().write_keys(repo.config_hash());
            let mut writer = Writer::new(&store, keys, repo.config()).await.unwrap();
            let disk = writer
                .vm_disk(
                    NAME,
                    &mut Mem(data.clone()),
                    None,
                    Some(FullReason::NoParent),
                    BackupOptions::default(),
                    &|_| {},
                )
                .await
                .unwrap();
            let backup = VmBackup {
                key: SourceKey::proxmox_vm("cluster", GUEST).unwrap(),
                meta: VmMeta {
                    mode: VmMode::Snapshot,
                    fs_freeze: FsFreeze::Frozen,
                    vm_uuid: Some(GUEST.to_owned()),
                    vmgenid: None,
                },
                source_meta: Meta::from([
                    ("name".to_owned(), "web".to_owned()),
                    ("vmid".to_owned(), "100".to_owned()),
                ]),
                config: CONFIG.to_owned(),
                firewall: None,
            };
            let pending = writer
                .backup_vm(backup, vec![disk], BackupOptions::default(), &|_| {})
                .await
                .unwrap();
            let id = pending.commit(&mut writer).await.unwrap().snapshot_id;

            let mut reader =
                Reader::open(&store, repo.read_keys().duplicate(), repo.config()).unwrap();
            let layout = load_vm_disk(&mut reader, &id, NAME).await.unwrap().layout;
            let mut table = Vec::new();
            for segment in 0..layout.segments.len() {
                table.extend(layout.segment_chunks(segment).unwrap());
            }
            let probe = pb::Node {
                content: table
                    .iter()
                    .filter_map(|c| match c {
                        ChunkRef::Data(id) => Some(id.to_vec()),
                        ChunkRef::Zero => None,
                    })
                    .collect(),
                ..Default::default()
            };
            let found = reader.chunk_locations(&probe).await.unwrap();
            let mut found = found.iter();
            let (mut numbers, mut packs, mut files) = (
                HashMap::<BlobId, u32>::new(),
                HashMap::new(),
                HashMap::new(),
            );
            let mut locs = Vec::new();
            for (index, chunk) in table.iter().enumerate() {
                let ChunkRef::Data(id) = chunk else {
                    let len = (layout.size - index as u64 * C).min(C);
                    locs.push(agent::ChunkLoc {
                        ulen: len as u32,
                        ..Default::default()
                    });
                    continue;
                };
                let at = found.next().unwrap();
                let next = numbers.len() as u32;
                let pack = *numbers.entry(at.pack_id).or_insert(next);
                if pack == next {
                    let key = reader.pack_key(&at.pack_id).await.unwrap();
                    packs.insert(pack, (at.pack_id, *key));
                    let path = root.join(pack_object_key(&at.pack_id));
                    files.insert(at.pack_id, std::fs::read(path).unwrap());
                }
                locs.push(agent::ChunkLoc {
                    pack,
                    offset: at.offset,
                    enc_len: at.enc_len,
                    ulen: at.ulen,
                    id: id.to_vec(),
                });
            }
            Disk {
                size: layout.size,
                data,
                locs,
                packs: Arc::new(packs),
                files: Arc::new(files),
                repo_id: *reader.keys().repo_id(),
                k_id: *reader.keys().k_id(),
            }
        })
    }

    fn chunks(&self) -> u64 {
        self.locs.len() as u64
    }

    /// What the server streams from chunk `first` on, in runs of `per_run`.
    fn batches(&self, first: u64, per_run: usize) -> Vec<agent::RestoreImagePlanBatch> {
        batches_of(NAME, self.size, &self.locs, first, per_run)
    }

    fn fetcher(&self) -> MemFetcher {
        MemFetcher {
            packs: self.packs.clone(),
            files: self.files.clone(),
            expires_at_ms: 0,
            knobs: Mutex::default(),
            ranges: Mutex::default(),
            refreshes: Mutex::default(),
        }
    }

    fn export<'a>(&self, table: ImageTable, fetch: &'a MemFetcher) -> ImageExport<'a, MemFetcher> {
        ImageExport::new(
            table,
            "disk",
            fetch,
            self.repo_id,
            Zeroizing::new(self.k_id),
        )
    }

    async fn table(&self, dir: &Path) -> ImageTable {
        let (size, locs) = (self.size, self.locs.clone());
        let mut plan = VecPlan::new(move |first| batches_of(NAME, size, &locs, first, 4096));
        fetch_table_with(
            &mut plan,
            NAME,
            self.size,
            &dir.join("table"),
            &AtomicBool::new(false),
            &[TINY; 3],
        )
        .await
        .unwrap()
    }
}

fn batches_of(
    disk: &str,
    size: u64,
    locs: &[agent::ChunkLoc],
    first: u64,
    per_run: usize,
) -> Vec<agent::RestoreImagePlanBatch> {
    let chunks = locs.len() as u64;
    let head = agent::ImagePlanHead {
        disk: disk.to_owned(),
        size,
        chunks,
        first_chunk: first,
    };
    let mut out = vec![agent::RestoreImagePlanBatch {
        body: Some(Body::Head(head)),
        last: first >= chunks,
    }];
    let mut at = usize::try_from(first).unwrap();
    while at < locs.len() {
        let to = (at + per_run).min(locs.len());
        out.push(agent::RestoreImagePlanBatch {
            body: Some(Body::Run(agent::ImageChunkRun {
                first: at as u64,
                locs: locs[at..to].to_vec(),
            })),
            last: to == locs.len(),
        });
        at = to;
    }
    out
}

type Build = Box<dyn Fn(u64) -> Vec<agent::RestoreImagePlanBatch>>;

/// A plan from memory. `cuts` breaks the stream of the n-th opening after that
/// many batches; `watch` checks that the table file stays within its bound.
struct VecPlan {
    build: Build,
    batches: Vec<agent::RestoreImagePlanBatch>,
    pos: usize,
    cuts: Vec<Option<usize>>,
    cut_always: Option<usize>,
    opened: Vec<u64>,
    watch: Option<(std::path::PathBuf, u64)>,
}

impl VecPlan {
    fn new(build: impl Fn(u64) -> Vec<agent::RestoreImagePlanBatch> + 'static) -> Self {
        VecPlan {
            build: Box::new(build),
            batches: Vec::new(),
            pos: 0,
            cuts: Vec::new(),
            cut_always: None,
            opened: Vec::new(),
            watch: None,
        }
    }

    fn cut_at(&self) -> Option<usize> {
        let n = self.opened.len().saturating_sub(1);
        self.cuts.get(n).copied().flatten().or(self.cut_always)
    }
}

impl ImagePlanSource for VecPlan {
    async fn open(&mut self, _: &str, first_chunk: u64) -> Result<(), PlanError> {
        self.opened.push(first_chunk);
        self.batches = (self.build)(first_chunk);
        self.pos = 0;
        Ok(())
    }

    async fn next(&mut self) -> Result<Option<agent::RestoreImagePlanBatch>, PlanError> {
        if let Some((path, size)) = &self.watch
            && let Ok(meta) = std::fs::metadata(path)
        {
            assert!(
                meta.len() <= table_bytes(*size),
                "the table file is too long"
            );
        }
        if self.cut_at() == Some(self.pos) {
            return Err(PlanError::Transport("cut".into()));
        }
        let batch = self.batches.get(self.pos).cloned();
        self.pos += 1;
        Ok(batch)
    }
}

#[derive(Default)]
struct Knobs {
    fail: usize,
    fail_always: bool,
    forbid: usize,
    not_found: bool,
    hang: bool,
    serve_from: Option<u64>,
    refresh_fail: usize,
}

/// The packs of a repository from memory, with faults on request.
struct MemFetcher {
    packs: Arc<HashMap<u32, (BlobId, [u8; 32])>>,
    files: Arc<HashMap<BlobId, Vec<u8>>>,
    expires_at_ms: i64,
    knobs: Mutex<Knobs>,
    ranges: Mutex<Vec<(u32, u64, u64)>>,
    refreshes: Mutex<Vec<Vec<u32>>>,
}

impl MemFetcher {
    fn knobs(&self) -> std::sync::MutexGuard<'_, Knobs> {
        self.knobs.lock().unwrap()
    }

    fn calls(&self) -> usize {
        self.ranges.lock().unwrap().len()
    }

    fn downloaded(&self) -> u64 {
        self.ranges.lock().unwrap().iter().map(|r| r.2).sum()
    }

    fn refresh_calls(&self) -> usize {
        self.refreshes.lock().unwrap().len()
    }
}

impl PackFetcher for MemFetcher {
    async fn fetch(
        &self,
        access: &PackAccess,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>, FetchError> {
        self.ranges.lock().unwrap().push((access.pack, offset, len));
        let (hang, serve_from) = {
            let mut k = self.knobs();
            if k.not_found {
                return Err(FetchError::NotFound);
            }
            if k.fail_always {
                return Err(FetchError::Failed("storage is down".into()));
            }
            if k.fail > 0 {
                k.fail -= 1;
                return Err(FetchError::Failed("storage hiccup".into()));
            }
            if k.forbid > 0 {
                k.forbid -= 1;
                return Err(FetchError::Forbidden);
            }
            (k.hang, k.serve_from)
        };
        if hang {
            std::future::pending::<()>().await;
        }
        let id = BlobId::try_from(access.pack_id.as_slice()).unwrap();
        let file = &self.files[&id];
        let from = serve_from.unwrap_or(offset);
        file.get(from as usize..(from + len) as usize)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| FetchError::Failed("past the end of the pack".into()))
    }

    async fn refresh(&self, packs: &[u32]) -> Result<Vec<PackAccess>, FetchError> {
        self.refreshes.lock().unwrap().push(packs.to_vec());
        {
            let mut k = self.knobs();
            if k.refresh_fail > 0 {
                k.refresh_fail -= 1;
                return Err(FetchError::Failed("no refresh now".into()));
            }
        }
        Ok(packs
            .iter()
            .filter_map(|n| {
                let (id, key) = self.packs.get(n)?;
                Some(PackAccess {
                    pack: *n,
                    pack_id: id.to_vec(),
                    key: Zeroizing::new(*key),
                    url: (self.expires_at_ms != 0).then(|| Zeroizing::new("http://pack".into())),
                    expires_at_ms: self.expires_at_ms,
                })
            })
            .collect())
    }
}

#[test]
fn vm_restore_image_reads_back() {
    let mut data = noise(4 * C + MIB, 1);
    data[3 * C as usize..4 * C as usize].fill(0);
    let disk = Disk::build(data.clone());
    assert_eq!(disk.chunks(), 5);
    assert!(disk.locs[3].id.is_empty());

    run(false, async {
        let tmp = tempfile::tempdir().unwrap();
        let table = disk.table(tmp.path()).await;
        let path = tmp.path().join("table");
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            table_bytes(disk.size)
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(table.chunks(), 5);

        let fetch = disk.fetcher();
        let mut export = disk.export(table, &fetch);
        let socket = tmp.path().join("nbd");
        let listener = UnixListener::bind(&socket).unwrap();
        let limits = Limits::default();
        let server = async {
            let (stream, _) = listener.accept().await.unwrap();
            serve_async(stream, &mut export, &limits).await.unwrap();
        };
        let client = async {
            let stream = UnixStream::connect(&socket).await.unwrap();
            let mut client = Client::handshake(stream, "disk", &[], limits)
                .await
                .unwrap();
            assert_eq!(client.size(), disk.size);
            let mut got = Vec::new();
            while (got.len() as u64) < disk.size {
                let len = (disk.size - got.len() as u64).min(MIB) as u32;
                got.extend(client.read(got.len() as u64, len).await.unwrap());
            }
            client.disconnect().await.unwrap();
            got
        };
        let ((), got) = tokio::join!(server, client);
        assert!(got == data, "the export differs from the disk");
    });
}

fn synth(chunks: u64, tail: u64) -> (u64, Vec<agent::ChunkLoc>) {
    let size = (chunks - 1) * C + tail;
    let locs = (0..chunks)
        .map(|i| {
            let ulen = chunk_len(size, i).unwrap();
            if i % 3 == 1 {
                return agent::ChunkLoc {
                    ulen,
                    ..Default::default()
                };
            }
            agent::ChunkLoc {
                pack: (i % 4) as u32,
                offset: (1 << 16) + (i as u32) * 5000,
                enc_len: 900 + i as u32,
                ulen,
                id: vec![i as u8 + 1; 32],
            }
        })
        .collect();
    (size, locs)
}

fn entries(table: &ImageTable) -> Vec<ChunkEntry> {
    (0..table.chunks())
        .map(|i| table.entry(i).unwrap())
        .collect()
}

#[test]
fn vm_restore_image_resume() {
    let (size, locs) = synth(8, 7);
    let build = move |first| batches_of(NAME, size, &locs, first, 2);
    run(false, async {
        let tmp = tempfile::tempdir().unwrap();
        let cancel = AtomicBool::new(false);
        let pauses = [TINY; 3];

        let mut whole = VecPlan::new(build.clone());
        let want = fetch_table_with(
            &mut whole,
            NAME,
            size,
            &tmp.path().join("a"),
            &cancel,
            &pauses,
        )
        .await
        .unwrap();
        assert_eq!(whole.opened, [0]);

        let mut cut = VecPlan::new(build.clone());
        cut.cuts = vec![Some(2), None];
        let got = fetch_table_with(
            &mut cut,
            NAME,
            size,
            &tmp.path().join("b"),
            &cancel,
            &pauses,
        )
        .await
        .unwrap();
        assert_eq!(
            cut.opened,
            [0, 2],
            "the second opening starts where the file ends"
        );
        assert_eq!(entries(&got), entries(&want));
        assert_eq!(
            std::fs::metadata(tmp.path().join("b")).unwrap().len(),
            table_bytes(size)
        );

        let (size, locs) = synth(8, 7);
        let mut always = VecPlan::new(move |first| batches_of(NAME, size, &locs, first, 1));
        always.cut_always = Some(2);
        let path = tmp.path().join("c");
        let err = fetch_table_with(&mut always, NAME, size, &path, &cancel, &pauses)
            .await
            .err()
            .unwrap();
        assert_eq!(err.code, "restore_failed", "{err}");
        assert_eq!(always.opened, [0, 1, 2, 3], "three pauses, then the error");
        assert!(!path.exists(), "a failed table is removed");
    });
}

fn head_of(b: &mut [agent::RestoreImagePlanBatch]) -> &mut agent::ImagePlanHead {
    match b.first_mut().and_then(|x| x.body.as_mut()) {
        Some(Body::Head(h)) => h,
        _ => unreachable!("the stream starts with its head"),
    }
}

fn run_of(b: &mut [agent::RestoreImagePlanBatch], n: usize) -> &mut agent::ImageChunkRun {
    match b.get_mut(n).and_then(|x| x.body.as_mut()) {
        Some(Body::Run(r)) => r,
        _ => unreachable!("a run"),
    }
}

const MUTATIONS: usize = 21;

/// Breaks a valid stream of one-chunk runs (chunk 0 is data, chunk 1 a hole).
fn mutate(kind: usize, b: &mut Vec<agent::RestoreImagePlanBatch>) {
    match kind {
        0 => run_of(b, 2).first += 1,
        1 => run_of(b, 2).first -= 1,
        2 => {
            let extra = run_of(b, 1).locs[0].clone();
            let at = b.len() - 1;
            run_of(b, at).locs.push(extra);
        }
        3 => head_of(b).chunks += 1,
        4 => head_of(b).size = MAX_IMAGE_SIZE + 1,
        5 => head_of(b).disk = "scsi1".into(),
        6 => head_of(b).size += 1,
        7 => run_of(b, 1).locs[0].ulen += 1,
        8 => run_of(b, 1).locs[0].enc_len = PACK_MAX_SIZE as u32,
        9 => run_of(b, 1).locs[0].offset = PACK_MAX_SIZE as u32,
        10 => run_of(b, 1).locs[0].id.truncate(31),
        11 => {
            let more = b[1].clone();
            b.push(agent::RestoreImagePlanBatch { last: true, ..more });
        }
        12 => {
            if let Some(last) = b.last_mut() {
                last.last = false;
            }
        }
        13 => {
            let head = b[0].clone();
            b.insert(1, head);
        }
        14 => b.swap(0, 1),
        15 => {
            let head = head_of(b);
            (head.chunks, head.size) = (u64::MAX, u64::MAX);
        }
        16 => b[1].body = None,
        17 => run_of(b, 2).locs[0].pack = 3,
        18 => run_of(b, 1).locs[0].enc_len = 0,
        19 => run_of(b, 2).locs[0].ulen = 0,
        _ => {
            let at = b.len() - 1;
            b.insert(
                at,
                agent::RestoreImagePlanBatch {
                    body: Some(Body::Run(agent::ImageChunkRun::default())),
                    last: false,
                },
            );
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn vm_restore_image_hostile(chunks in 3u64..=6, tail in 1u64..=C, kind in 0usize..MUTATIONS) {
        let (size, locs) = synth(chunks, tail);
        let mut stream = batches_of(NAME, size, &locs, 0, 1);
        mutate(kind, &mut stream);
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("table");
        let fetch = Disk {
            size,
            data: Vec::new(),
            locs: Vec::new(),
            packs: Arc::default(),
            files: Arc::default(),
            repo_id: [0; 16],
            k_id: [0; 32],
        }
        .fetcher();
        let outcome = run(false, async {
            let mut plan = VecPlan::new(move |_| stream.clone());
            plan.watch = Some((path.clone(), size));
            fetch_table_with(&mut plan, NAME, size, &path, &AtomicBool::new(false), &[TINY; 3]).await
        });
        let code = outcome.err().map(|e| e.code);
        prop_assert!(code.is_some(), "mutation {kind} was accepted");
        prop_assert!(
            matches!(code, Some("restore_plan_invalid" | "restore_failed")),
            "mutation {kind}: {code:?}"
        );
        prop_assert!(!tmp.path().join("table").exists());
        prop_assert_eq!(fetch.calls(), 0);
    }
}
