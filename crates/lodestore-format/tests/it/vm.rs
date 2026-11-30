use std::fs;
use std::path::{Path, PathBuf};

use data_encoding::HEXLOWER;
use lodestore_format::Error;
use lodestore_format::crypto::{BLOB_TYPE_DATA, BlobId};
use lodestore_format::image::{
    ChunkRef, FullReason, IMAGE_CHUNK_SIZE, ImageExtent, ImageSource, MAX_IMAGE_SIZE, ReadMode,
    SEGMENT_CHUNKS, segment_nodes,
};
use lodestore_format::pack::CODEC_RAW;
use lodestore_format::pb;
use lodestore_format::reader::Reader;
use lodestore_format::source::{self, Meta, SourceKey};
use lodestore_format::store::LocalFsStore;
use lodestore_format::tree::encode_tree;
use lodestore_format::vm::{
    self, ChunkTableRead, ConsumerRecord, DiskVerification, FsFreeze, PendingVerification,
    RecordDisk, SliceTable, VerificationResult, VmDiskInfo, VmMeta, VmMode, VmSnapshot,
    decode_disks, encode_disks, load_vm_disk, table_digest,
};
use lodestore_format::writer::{BackupOptions, VmBackup, VmDiskOutcome, VmDiskParent, Writer};
use proptest::prelude::*;
use prost::Message;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::{Rng, SeedableRng};
use serde_json::{Value, json};

use crate::ct::{init_repo, reader, writer};

const C: u64 = IMAGE_CHUNK_SIZE;
const MIB: u64 = 1 << 20;
const GUEST: &str = "0b0e6b8e-6d4f-4c1a-9a43-3f6c4b8e2a11";
const CONFIG: &str = "boot: order=scsi0\nmemory: 2048\nscsi0: local-lvm:vm-100-disk-0,size=10G\n";

#[test]
fn vm_mode_strings() {
    for mode in VmMode::ALL {
        assert_eq!(VmMode::parse(mode.as_str()), Some(mode));
    }
    assert_eq!(VmMode::parse("Stop"), None);
    assert_eq!(VmMode::parse("suspend"), None);
}

fn random_bytes(len: u64, seed: u8) -> Vec<u8> {
    let mut out = vec![0u8; usize::try_from(len).unwrap()];
    ChaCha20Rng::from_seed([seed; 32]).fill_bytes(&mut out);
    out
}

/// A disk in memory with a dirty bitmap: the ranges in `dirty` are reported
/// dirty, and every 1 MiB block of zero bytes is reported as a hole.
struct MemDisk {
    data: Vec<u8>,
    dirty: Vec<(u64, u64)>,
    has_dirty: bool,
    reads: u32,
}

impl MemDisk {
    fn full(data: Vec<u8>) -> Self {
        MemDisk {
            data,
            dirty: Vec::new(),
            has_dirty: false,
            reads: 0,
        }
    }

    fn incremental(data: Vec<u8>, dirty: Vec<(u64, u64)>) -> Self {
        MemDisk {
            data,
            dirty,
            has_dirty: true,
            reads: 0,
        }
    }
}

impl ImageSource for MemDisk {
    fn size(&self) -> u64 {
        self.data.len() as u64
    }

    async fn extents(&mut self, offset: u64, len: u64) -> Result<Vec<ImageExtent>, Error> {
        let end = offset + len;
        let mut out = Vec::new();
        let mut pos = offset;
        while pos < end {
            let mut next = end.min((pos / MIB + 1) * MIB);
            for &(s, l) in &self.dirty {
                for edge in [s, s + l] {
                    if edge > pos {
                        next = next.min(edge);
                    }
                }
            }
            let piece = &self.data[pos as usize..next as usize];
            out.push(ImageExtent {
                len: next - pos,
                zero: piece.iter().all(|&b| b == 0),
                dirty: self.dirty.iter().any(|&(s, l)| s <= pos && pos < s + l),
            });
            pos = next;
        }
        Ok(out)
    }

    async fn read(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, Error> {
        self.reads += 1;
        let start = usize::try_from(offset).unwrap();
        Ok(self.data[start..start + len].to_vec())
    }

    fn has_dirty(&self) -> bool {
        self.has_dirty
    }
}

fn key() -> SourceKey {
    SourceKey::proxmox_vm("cluster", GUEST).unwrap()
}

fn vm_meta() -> VmMeta {
    VmMeta {
        mode: VmMode::Snapshot,
        fs_freeze: FsFreeze::Frozen,
        vm_uuid: Some(GUEST.to_owned()),
        vmgenid: Some("5d8f5c0e-7b35-4c0d-9d5c-0d1f0e6f9a42".to_owned()),
    }
}

fn backup(config: &str, firewall: Option<&str>) -> VmBackup {
    VmBackup {
        key: key(),
        meta: vm_meta(),
        source_meta: Meta::from([
            ("name".to_owned(), "web".to_owned()),
            ("vmid".to_owned(), "100".to_owned()),
        ]),
        config: config.to_owned(),
        firewall: firewall.map(str::to_owned),
    }
}

type W<'a> = Writer<&'a LocalFsStore>;

async fn full_disk(w: &mut W<'_>, name: &str, data: &[u8]) -> VmDiskOutcome {
    w.vm_disk(
        name,
        &mut MemDisk::full(data.to_vec()),
        None,
        Some(FullReason::NoParent),
        BackupOptions::default(),
        &|_| {},
    )
    .await
    .unwrap()
}

async fn table_of(r: &mut Reader<&LocalFsStore>, id: &BlobId, name: &str) -> Vec<ChunkRef> {
    load_vm_disk(r, id, name)
        .await
        .unwrap()
        .layout
        .chunk_table()
        .unwrap()
}

async fn read_disk(r: &mut Reader<&LocalFsStore>, id: &BlobId, name: &str) -> Vec<u8> {
    let size = load_vm_disk(r, id, name).await.unwrap().layout.size;
    let mut out = Vec::new();
    for entry in table_of(r, id, name).await {
        match entry {
            ChunkRef::Zero => {
                let len = usize::try_from((size - out.len() as u64).min(C)).unwrap();
                out.resize(out.len() + len, 0);
            }
            ChunkRef::Data(blob) => out.extend(r.read_blob(&blob, BLOB_TYPE_DATA).await.unwrap()),
        }
    }
    out
}

#[tokio::test]
async fn vm_backup_one_disk_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir(&repo_dir).unwrap();
    let store = init_repo(&repo_dir).await;
    let mut w = writer(&store).await;
    let mut data = random_bytes(10 * MIB + 3, 1);
    data[C as usize..2 * C as usize].fill(0);

    let disk = full_disk(&mut w, "scsi0", &data).await;
    assert_eq!(disk.info.read_mode, ReadMode::Full);
    assert_eq!(disk.info.full_reason, Some(FullReason::NoParent));
    assert_eq!(disk.clean.count(), 0);
    let digest = disk.digest;
    let pending = w
        .backup_vm(
            backup(CONFIG, None),
            vec![disk],
            BackupOptions::default(),
            &|_| {},
        )
        .await
        .unwrap();
    let mut r = reader(&store).await;
    assert!(r.list_snapshots().await.unwrap().entries.is_empty());

    let id = pending.commit(&mut w).await.unwrap().snapshot_id;
    assert_eq!(r.list_snapshots().await.unwrap().entries.len(), 1);
    let snap = VmSnapshot::open(&mut r, &id).await.unwrap();
    assert_eq!(snap.config, CONFIG);
    assert_eq!(snap.firewall, None);
    assert_eq!(snap.meta, vm_meta());
    assert_eq!(snap.disks.len(), 1);
    let info = &snap.disks[0];
    assert_eq!(info.name, "scsi0");
    assert_eq!(info.size, data.len() as u64);
    assert_eq!(info.read_mode, ReadMode::Full);
    assert_eq!(info.full_reason, Some(FullReason::NoParent));
    assert_eq!(info.bytes_read, C + 2 * MIB + 3);

    let manifest = r.snapshot(&id).await.unwrap();
    assert_eq!(manifest.paths, vec![b"/disks".to_vec()]);
    assert!(manifest.parent.is_empty());
    assert!(!manifest.index_refs.is_empty());

    let table = table_of(&mut r, &id, "scsi0").await;
    assert_eq!(table[1], ChunkRef::Zero);
    assert_eq!(table_digest(data.len() as u64, &table), digest);
    assert!(
        read_disk(&mut r, &id, "scsi0").await == data,
        "the disk differs"
    );
}

#[tokio::test]
async fn vm_seal_names_the_committed_snapshot() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir(&repo_dir).unwrap();
    let store = init_repo(&repo_dir).await;
    let mut w = writer(&store).await;
    let disk = full_disk(&mut w, "scsi0", &random_bytes(MIB, 5)).await;
    let mut pending = w
        .backup_vm(
            backup(CONFIG, None),
            vec![disk],
            BackupOptions::default(),
            &|_| {},
        )
        .await
        .unwrap();
    let id = pending.seal(&mut w).unwrap();
    assert_eq!(pending.seal(&mut w).unwrap(), id);
    let r = reader(&store).await;
    assert!(r.list_snapshots().await.unwrap().entries.is_empty());
    assert_eq!(pending.commit(&mut w).await.unwrap().snapshot_id, id);
    let entries = r.list_snapshots().await.unwrap().entries;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].id, id);
}

async fn commit_all(w: &mut W<'_>, vm: VmBackup, disks: Vec<VmDiskOutcome>) -> BlobId {
    w.backup_vm(vm, disks, BackupOptions::default(), &|_| {})
        .await
        .unwrap()
        .commit(w)
        .await
        .unwrap()
        .snapshot_id
}

async fn backup_err(w: &mut W<'_>, vm: VmBackup, disks: Vec<VmDiskOutcome>) -> Error {
    w.backup_vm(vm, disks, BackupOptions::default(), &|_| {})
        .await
        .unwrap_err()
}

/// `size` bytes: every chunk a pattern of 4 KiB, or zeros when its bit of
/// `zero_mask` (chunk index modulo 8) is set.
fn pattern_disk(size: u64, zero_mask: u8, seed: u8) -> Vec<u8> {
    let mut out = vec![0u8; usize::try_from(size).unwrap()];
    for (i, chunk) in out.chunks_mut(C as usize).enumerate() {
        if (zero_mask >> (i % 8)) & 1 == 1 {
            continue;
        }
        let pattern = random_bytes(4096, seed.wrapping_add(i as u8));
        for (at, byte) in chunk.iter_mut().enumerate() {
            *byte = pattern[at % 4096];
        }
    }
    out
}

fn block_on<F: std::future::Future<Output = ()>>(f: F) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f);
}

const NAMES: [&str; 4] = ["scsi0", "scsi1", "virtio0", "sata3"];

async fn roundtrip_case(tmp: &Path, names: &[&str], specs: &[(u64, u8, u8)]) {
    let repo_dir = tmp.join("repo");
    std::fs::create_dir(&repo_dir).unwrap();
    let store = init_repo(&repo_dir).await;
    let mut w = writer(&store).await;
    let mut disks = Vec::new();
    let mut data = Vec::new();
    for (name, &(size, mask, seed)) in names.iter().zip(specs) {
        let bytes = pattern_disk(size, mask, seed);
        disks.push(full_disk(&mut w, name, &bytes).await);
        data.push(bytes);
    }
    let id = commit_all(
        &mut w,
        backup(CONFIG, Some("[OPTIONS]\nenable: 1\n")),
        disks,
    )
    .await;
    let mut r = reader(&store).await;
    let snap = VmSnapshot::open(&mut r, &id).await.unwrap();
    assert_eq!(snap.firewall.as_deref(), Some("[OPTIONS]\nenable: 1\n"));
    let listed: Vec<&str> = snap.disks.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(listed, names);
    for (name, bytes) in names.iter().zip(&data) {
        assert!(read_disk(&mut r, &id, name).await == *bytes, "{name}");
    }
}

fn spec() -> impl Strategy<Value = (u64, u8, u8)> {
    ((0u64..=4, 0..C), any::<u8>(), any::<u8>())
        .prop_map(|((n, tail), mask, seed)| (n * C + tail, mask, seed))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(6))]

    #[test]
    fn vm_roundtrip_props(
        names in prop::sample::subsequence(NAMES.to_vec(), 1..=3).prop_shuffle(),
        specs in prop::collection::vec(spec(), 3),
    ) {
        let tmp = tempfile::tempdir().unwrap();
        block_on(roundtrip_case(tmp.path(), &names, &specs));
    }

    #[test]
    fn vm_incremental_props(
        (size, mask, seed) in spec(),
        dirty in prop::collection::vec(any::<bool>(), 5),
        kinds in prop::collection::vec(0u8..3, 5),
    ) {
        let tmp = tempfile::tempdir().unwrap();
        block_on(incremental_case(tmp.path(), size, mask, seed, &dirty, &kinds));
    }
}

async fn incremental_case(tmp: &Path, size: u64, mask: u8, seed: u8, dirty: &[bool], kinds: &[u8]) {
    let repo_dir = tmp.join("repo");
    std::fs::create_dir(&repo_dir).unwrap();
    let store = init_repo(&repo_dir).await;
    let mut w = writer(&store).await;
    let base = pattern_disk(size, mask, seed);
    let first = full_disk(&mut w, "scsi0", &base).await;
    let first_id = commit_all(&mut w, backup(CONFIG, None), vec![first]).await;
    let mut r = reader(&store).await;
    let table = table_of(&mut r, &first_id, "scsi0").await;

    let chunks = usize::try_from(size.div_ceil(C)).unwrap();
    let mut data = base.clone();
    let mut ranges = Vec::new();
    for i in (0..chunks).filter(|i| dirty[i % 5]) {
        let (start, end) = (i as u64 * C, ((i as u64 + 1) * C).min(size));
        ranges.push((start, end - start));
        let piece = &mut data[start as usize..end as usize];
        match kinds[i % 5] {
            0 => piece.fill(0),
            1 => piece.copy_from_slice(&pattern_disk(end - start, 0, seed ^ 0x5a)),
            _ => {}
        }
    }
    let mut source = MemDisk::incremental(data.clone(), ranges);
    let mut parent_table = SliceTable::new(&table);
    let next = w
        .vm_disk(
            "scsi0",
            &mut source,
            Some(VmDiskParent {
                snapshot_id: first_id,
                table: &mut parent_table,
            }),
            None,
            BackupOptions::default(),
            &|_| {},
        )
        .await
        .unwrap();
    assert_eq!(next.info.read_mode, ReadMode::Incremental);
    assert_eq!(next.info.full_reason, None);
    assert_eq!(next.clean.len(), chunks);
    for i in 0..chunks {
        assert_eq!(next.clean.get(i), !dirty[i % 5], "chunk {i}");
    }
    let digest = next.digest;
    let second_id = commit_all(&mut w, backup(CONFIG, None), vec![next]).await;
    let manifest = r.snapshot(&second_id).await.unwrap();
    assert_eq!(manifest.parent, first_id.to_vec());
    let snap = VmSnapshot::open(&mut r, &second_id).await.unwrap();
    assert_eq!(snap.disks[0].read_mode, ReadMode::Incremental);
    assert!(read_disk(&mut r, &second_id, "scsi0").await == data);
    let table = table_of(&mut r, &second_id, "scsi0").await;
    assert_eq!(table_digest(size, &table), digest);
}

#[tokio::test]
async fn vm_partial_chunk_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir(&repo_dir).unwrap();
    let store = init_repo(&repo_dir).await;
    let mut w = writer(&store).await;
    let base = pattern_disk(2 * C, 0, 3);
    let first = full_disk(&mut w, "scsi0", &base).await;
    let first_id = commit_all(&mut w, backup(CONFIG, None), vec![first]).await;
    let mut r = reader(&store).await;
    let table = table_of(&mut r, &first_id, "scsi0").await;

    let mut source = MemDisk::incremental(base, vec![(C + MIB, MIB)]);
    let mut parent_table = SliceTable::new(&table);
    let err = w
        .vm_disk(
            "scsi0",
            &mut source,
            Some(VmDiskParent {
                snapshot_id: first_id,
                table: &mut parent_table,
            }),
            None,
            BackupOptions::default(),
            &|_| {},
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::PartialChunk { index: 1 }), "{err:?}");
    assert_eq!(source.reads, 0);
    assert_eq!(r.list_snapshots().await.unwrap().entries.len(), 1);
}

#[tokio::test]
async fn vm_parent_of_another_size_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir(&repo_dir).unwrap();
    let store = init_repo(&repo_dir).await;
    let mut w = writer(&store).await;
    let base = pattern_disk(2 * C, 0, 3);
    let first = full_disk(&mut w, "scsi0", &base).await;
    let first_id = commit_all(&mut w, backup(CONFIG, None), vec![first]).await;
    let mut r = reader(&store).await;
    let table = table_of(&mut r, &first_id, "scsi0").await;

    let mut shorter = base.clone();
    shorter.truncate(usize::try_from(2 * C).unwrap() - 512);
    let mut source = MemDisk::incremental(shorter, vec![(0, C)]);
    let mut parent_table = SliceTable::sized(&table, 2 * C);
    let err = w
        .vm_disk(
            "scsi0",
            &mut source,
            Some(VmDiskParent {
                snapshot_id: first_id,
                table: &mut parent_table,
            }),
            None,
            BackupOptions::default(),
            &|_| {},
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::InvalidInput(_)), "{err:?}");
    assert_eq!(source.reads, 0);
}

struct CountingTable<'a> {
    inner: SliceTable<'a>,
    calls: u64,
}

impl ChunkTableRead for CountingTable<'_> {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn next_entry(&mut self) -> Result<Option<ChunkRef>, Error> {
        self.calls += 1;
        self.inner.next_entry()
    }
}

#[tokio::test]
async fn vm_parent_table_streamed() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir(&repo_dir).unwrap();
    let store = init_repo(&repo_dir).await;
    let mut w = writer(&store).await;
    let base = pattern_disk(3 * C + 5, 0b10, 9);
    let first = full_disk(&mut w, "scsi0", &base).await;
    let first_id = commit_all(&mut w, backup(CONFIG, None), vec![first]).await;
    let mut r = reader(&store).await;
    let table = table_of(&mut r, &first_id, "scsi0").await;

    let mut counting = CountingTable {
        inner: SliceTable::new(&table),
        calls: 0,
    };
    let mut source = MemDisk::incremental(base.clone(), vec![(0, C)]);
    let next = w
        .vm_disk(
            "scsi0",
            &mut source,
            Some(VmDiskParent {
                snapshot_id: first_id,
                table: &mut counting,
            }),
            None,
            BackupOptions::default(),
            &|_| {},
        )
        .await
        .unwrap();
    assert_eq!(counting.calls, 4);
    let digest = next.digest;
    let id = commit_all(&mut w, backup(CONFIG, None), vec![next]).await;
    let written = table_of(&mut r, &id, "scsi0").await;
    assert_eq!(table_digest(base.len() as u64, &written), digest);
    assert_eq!(written, table);
}

#[tokio::test]
async fn vm_backup_refuses_bad_input() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir(&repo_dir).unwrap();
    let store = init_repo(&repo_dir).await;
    let mut w = writer(&store).await;
    let data = pattern_disk(C + 1, 0, 1);
    let invalid = |e: Error| assert!(matches!(e, Error::InvalidInput(_)), "{e:?}");

    for name in ["drive-scsi0", "scsi31", "sda", "scsi01", ""] {
        let err = w
            .vm_disk(
                name,
                &mut MemDisk::full(data.clone()),
                None,
                None,
                BackupOptions::default(),
                &|_| {},
            )
            .await
            .unwrap_err();
        invalid(err);
    }
    let twice = vec![
        full_disk(&mut w, "scsi0", &data).await,
        full_disk(&mut w, "scsi0", &data).await,
    ];
    invalid(backup_err(&mut w, backup(CONFIG, None), twice).await);
    let big = "x".repeat(vm::MAX_VM_CONFIG_BYTES + 1);
    let one = vec![full_disk(&mut w, "scsi0", &data).await];
    invalid(backup_err(&mut w, backup(&big, None), one).await);
    let one = vec![full_disk(&mut w, "scsi0", &data).await];
    invalid(backup_err(&mut w, backup(CONFIG, Some(&big)), one).await);
    let one = vec![full_disk(&mut w, "scsi0", &data).await];
    let mut wrong = backup(CONFIG, None);
    wrong.key = SourceKey::proxmox_ct("cluster", GUEST).unwrap();
    invalid(backup_err(&mut w, wrong, one).await);
    let one = vec![full_disk(&mut w, "scsi0", &data).await];
    let mut wrong = backup(CONFIG, None);
    wrong
        .source_meta
        .insert("vm_mode".to_owned(), "stop".to_owned());
    invalid(backup_err(&mut w, wrong, one).await);

    let both = vec![
        full_disk(&mut w, "scsi0", &data).await,
        full_disk(&mut w, "scsi1", &data).await,
    ];
    let first = commit_all(&mut w, backup(CONFIG, None), both).await;
    let alone = vec![full_disk(&mut w, "scsi0", &data).await];
    let second = commit_all(&mut w, backup(CONFIG, None), alone).await;
    let mut r = reader(&store).await;
    let table = table_of(&mut r, &first, "scsi0").await;
    let mut parented = Vec::new();
    for (parent, name) in [(first, "scsi0"), (second, "scsi1")] {
        let mut slice = SliceTable::new(&table);
        parented.push(
            w.vm_disk(
                name,
                &mut MemDisk::incremental(data.clone(), vec![(0, C + 1)]),
                Some(VmDiskParent {
                    snapshot_id: parent,
                    table: &mut slice,
                }),
                None,
                BackupOptions::default(),
                &|_| {},
            )
            .await
            .unwrap(),
        );
    }
    invalid(backup_err(&mut w, backup(CONFIG, None), parented).await);

    let pending = w
        .backup_vm(
            backup(CONFIG, None),
            Vec::new(),
            BackupOptions::default(),
            &|_| {},
        )
        .await
        .unwrap();
    assert!(pending.disks().is_empty());
    let before = r.list_snapshots().await.unwrap().entries.len();
    let id = pending.commit(&mut w).await.unwrap().snapshot_id;
    assert_eq!(r.list_snapshots().await.unwrap().entries.len(), before + 1);
    let empty = VmSnapshot::open(&mut r, &id).await.unwrap();
    assert!(empty.disks.is_empty());
    let one = vec![full_disk(&mut w, "scsi0", &data).await];
    let dropped = w
        .backup_vm(backup(CONFIG, None), one, BackupOptions::default(), &|_| {})
        .await
        .unwrap();
    drop(dropped);
    assert_eq!(r.list_snapshots().await.unwrap().entries.len(), before + 1);
}

fn row(name: &str, size: u64) -> pb::VmDisk {
    pb::VmDisk {
        name: name.to_owned(),
        size,
        read_mode: "full".to_owned(),
        full_reason: "no_parent".to_owned(),
        ..Default::default()
    }
}

/// An increment of two chunks that carries the result of a verification.
fn verified() -> pb::VmDisk {
    pb::VmDisk {
        read_mode: "incremental".to_owned(),
        full_reason: String::new(),
        verification: "matched".to_owned(),
        verification_snapshot: vec![7; 32],
        checked: 1,
        total: 2,
        ..row("scsi0", C + 1)
    }
}

fn changed(f: impl FnOnce(&mut pb::VmDisk)) -> Hostile {
    let mut r = row("scsi0", C + 1);
    f(&mut r);
    Hostile {
        rows: vec![r],
        ..Hostile::default()
    }
}

fn with_meta(key: &str, value: &str) -> Hostile {
    let mut h = Hostile::default();
    h.meta.insert(key.to_owned(), value.to_owned());
    h
}

/// A VM snapshot written with the raw hooks, so each part can be made
/// hostile on its own.
struct Hostile {
    meta: Meta,
    paths: Vec<Vec<u8>>,
    extra_top: bool,
    conf: Option<Vec<u8>>,
    /// Claimed size of qemu-server.conf; its length when absent.
    conf_size: Option<u64>,
    extra_config: bool,
    rows: Vec<pb::VmDisk>,
    /// Replaces the encoded `rows` as `/config/disks`.
    disks_file: Option<Vec<u8>>,
    no_disks_file: bool,
    /// The directories of `/disks` with the size of their image; one for
    /// every row when absent.
    dirs: Option<Vec<(Vec<u8>, u64)>>,
}

impl Default for Hostile {
    fn default() -> Self {
        Hostile {
            meta: vm_meta().to_meta().unwrap(),
            paths: vec![b"/disks".to_vec()],
            extra_top: false,
            conf: Some(CONFIG.as_bytes().to_vec()),
            conf_size: None,
            extra_config: false,
            rows: vec![row("scsi0", C + 1)],
            disks_file: None,
            no_disks_file: false,
            dirs: None,
        }
    }
}

fn raw_dir(name: &[u8], subtree: &BlobId) -> pb::Node {
    pb::Node {
        name: name.to_vec(),
        r#type: pb::NodeType::Dir as i32,
        mode: 0o755,
        subtrees: vec![subtree.to_vec()],
        ..Default::default()
    }
}

fn raw_file(w: &mut W<'_>, name: &[u8], bytes: &[u8], size: Option<u64>) -> pb::Node {
    let ids: Vec<Vec<u8>> = bytes
        .chunks(4 << 20)
        .map(|piece| {
            w.put_blob_raw(BLOB_TYPE_DATA, CODEC_RAW, piece, piece.len() as u32)
                .unwrap()
                .to_vec()
        })
        .collect();
    pb::Node {
        name: name.to_vec(),
        r#type: pb::NodeType::File as i32,
        mode: 0o600,
        size: size.unwrap_or(bytes.len() as u64),
        content: ids,
        ..Default::default()
    }
}

async fn hostile(store: &LocalFsStore, h: Hostile) -> BlobId {
    let mut w = writer(store).await;
    let empty = w.put_tree_raw(&encode_tree(Vec::new())).unwrap();
    let dirs = h.dirs.clone().unwrap_or_else(|| {
        h.rows
            .iter()
            .map(|r| (r.name.clone().into_bytes(), r.size))
            .collect()
    });
    let mut disk_nodes = Vec::new();
    for (name, size) in dirs {
        let table = vec![ChunkRef::Zero; usize::try_from(size.div_ceil(C)).unwrap()];
        let segments = segment_nodes(size, &table, SEGMENT_CHUNKS).unwrap();
        let tree = w.put_tree_raw(&encode_tree(segments)).unwrap();
        disk_nodes.push(raw_dir(&name, &tree));
    }
    disk_nodes.sort_by(|a, b| a.name.cmp(&b.name));
    let disks = w.put_tree_raw(&encode_tree(disk_nodes)).unwrap();

    let mut files = Vec::new();
    if !h.no_disks_file {
        let bytes = h.disks_file.clone().unwrap_or_else(|| {
            pb::VmDisks {
                disks: h.rows.clone(),
            }
            .encode_to_vec()
        });
        files.push(raw_file(&mut w, b"disks", &bytes, None));
    }
    if let Some(conf) = &h.conf {
        files.push(raw_file(&mut w, b"qemu-server.conf", conf, h.conf_size));
    }
    if h.extra_config {
        files.push(raw_file(&mut w, b"vzdump.log", b"", None));
    }
    let config = w.put_tree_raw(&encode_tree(files)).unwrap();
    let mut top = vec![raw_dir(b"config", &config), raw_dir(b"disks", &disks)];
    if h.extra_top {
        top.push(raw_dir(b"fs", &empty));
    }
    let root = w.put_tree_raw(&encode_tree(top)).unwrap();
    let claim = source::encode(&key(), &h.meta).unwrap();
    w.commit_snapshot_raw_with(root, h.paths, claim)
        .await
        .unwrap()
}

#[tokio::test]
async fn vm_hostile_snapshots_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let store = init_repo(tmp.path()).await;
    let mut r = reader(&store).await;
    let ok = hostile(&store, Hostile::default()).await;
    let snap = VmSnapshot::open(&mut r, &ok).await.unwrap();
    assert_eq!((snap.config.as_str(), snap.disks.len()), (CONFIG, 1));
    let ok = hostile(
        &store,
        Hostile {
            rows: vec![verified()],
            ..Hostile::default()
        },
    )
    .await;
    let snap = VmSnapshot::open(&mut r, &ok).await.unwrap();
    let result = snap.disks[0].verification.as_ref().unwrap();
    assert_eq!(
        (result.result, result.checked, result.total),
        (VerificationResult::Matched, 1, 2)
    );

    let two_rows = || Hostile {
        rows: vec![row("scsi0", C + 1), row("scsi0", C + 1)],
        dirs: Some(vec![(b"scsi0".to_vec(), C + 1)]),
        ..Hostile::default()
    };
    let valid = pb::VmDisks {
        disks: vec![row("scsi0", C + 1)],
    }
    .encode_to_vec();
    let cases = [
        ("layout 2", with_meta("vm_layout", "2")),
        ("layout 01", with_meta("vm_layout", "01")),
        ("mode paused", with_meta("vm_mode", "paused")),
        ("freeze maybe", with_meta("vm_fs_freeze", "maybe")),
        ("chunk size", with_meta("chunk_size", "1048576")),
        ("empty uuid", with_meta("vm_uuid", "")),
        ("control character in vmgenid", with_meta("vmgenid", "a\nb")),
        (
            "path /fs",
            Hostile {
                paths: vec![b"/fs".to_vec()],
                ..Hostile::default()
            },
        ),
        (
            "two paths",
            Hostile {
                paths: vec![b"/disks".to_vec(), b"/config".to_vec()],
                ..Hostile::default()
            },
        ),
        (
            "extra top directory",
            Hostile {
                extra_top: true,
                ..Hostile::default()
            },
        ),
        (
            "no qemu-server.conf",
            Hostile {
                conf: None,
                ..Hostile::default()
            },
        ),
        (
            "qemu-server.conf too large",
            Hostile {
                conf: Some(vec![b'a'; vm::MAX_VM_CONFIG_BYTES + 1]),
                ..Hostile::default()
            },
        ),
        (
            "qemu-server.conf larger than claimed",
            Hostile {
                conf: Some(vec![b'a'; vm::MAX_VM_CONFIG_BYTES + 1]),
                conf_size: Some(10),
                ..Hostile::default()
            },
        ),
        (
            "qemu-server.conf not UTF-8",
            Hostile {
                conf: Some(vec![0xff, 0xfe]),
                ..Hostile::default()
            },
        ),
        (
            "extra file in /config",
            Hostile {
                extra_config: true,
                ..Hostile::default()
            },
        ),
        (
            "no /config/disks",
            Hostile {
                no_disks_file: true,
                ..Hostile::default()
            },
        ),
        (
            "/config/disks too large",
            Hostile {
                disks_file: Some(vec![0; vm::MAX_VM_DISKS_FILE_BYTES + 1]),
                ..Hostile::default()
            },
        ),
        (
            "/config/disks not a message",
            Hostile {
                disks_file: Some(vec![0xff; 5]),
                ..Hostile::default()
            },
        ),
        (
            "/config/disks with an unknown field",
            Hostile {
                disks_file: Some([valid.clone(), vec![0x78, 0x01]].concat()),
                ..Hostile::default()
            },
        ),
        (
            "65 rows",
            Hostile {
                rows: vec![row("scsi0", C + 1); 65],
                dirs: Some(vec![(b"scsi0".to_vec(), C + 1)]),
                ..Hostile::default()
            },
        ),
        ("a name twice", two_rows()),
        (
            "disk without a row",
            Hostile {
                dirs: Some(vec![(b"scsi0".to_vec(), C + 1), (b"scsi1".to_vec(), C + 1)]),
                ..Hostile::default()
            },
        ),
        (
            "row without a disk",
            Hostile {
                dirs: Some(Vec::new()),
                ..Hostile::default()
            },
        ),
        (
            "device name of PVE",
            Hostile {
                rows: vec![row("drive-scsi0", C + 1)],
                ..Hostile::default()
            },
        ),
        (
            "increment with a reason",
            changed(|r| r.read_mode = "incremental".into()),
        ),
        (
            "unknown read mode",
            changed(|r| r.read_mode = "partial".into()),
        ),
        ("unknown reason", changed(|r| r.full_reason = "nope".into())),
        (
            "image larger than allowed",
            Hostile {
                rows: vec![row("scsi0", MAX_IMAGE_SIZE + 1)],
                dirs: Some(vec![(b"scsi0".to_vec(), C + 1)]),
                ..Hostile::default()
            },
        ),
        (
            "segments of another size",
            Hostile {
                dirs: Some(vec![(b"scsi0".to_vec(), 2 * C + 1)]),
                ..Hostile::default()
            },
        ),
        ("unknown verdict", {
            let mut v = verified();
            v.verification = "bogus".into();
            Hostile {
                rows: vec![v],
                ..Hostile::default()
            }
        }),
        ("matched on a full read", {
            let mut v = verified();
            v.read_mode = "full".into();
            Hostile {
                rows: vec![v],
                ..Hostile::default()
            }
        }),
        ("checked above total", {
            let mut v = verified();
            v.checked = 3;
            Hostile {
                rows: vec![v],
                ..Hostile::default()
            }
        }),
        ("total is not the chunk count", {
            let mut v = verified();
            v.total = 5;
            Hostile {
                rows: vec![v],
                ..Hostile::default()
            }
        }),
        ("verdict without a snapshot", {
            let mut v = verified();
            v.verification_snapshot.clear();
            Hostile {
                rows: vec![v],
                ..Hostile::default()
            }
        }),
        ("counts without a verdict", {
            let mut v = verified();
            v.verification.clear();
            Hostile {
                rows: vec![v],
                ..Hostile::default()
            }
        }),
    ];
    for (what, case) in cases {
        let id = hostile(&store, case).await;
        let mut r = reader(&store).await;
        let err = VmSnapshot::open(&mut r, &id).await.unwrap_err();
        assert!(
            matches!(err, Error::Corrupt { .. } | Error::InvalidInput(_)),
            "{what}: {err:?}"
        );
    }
}

const DISK_NAMES: [&str; 11] = [
    "scsi0",
    "scsi1",
    "scsi30",
    "virtio0",
    "virtio15",
    "sata0",
    "sata5",
    "ide0",
    "ide3",
    "efidisk0",
    "tpmstate0",
];

type DiskParams = (
    u64,
    bool,
    usize,
    bool,
    u64,
    u64,
    Option<(usize, [u8; 32], u64)>,
);

fn disk_params() -> impl Strategy<Value = DiskParams> {
    (
        0..=MAX_IMAGE_SIZE,
        any::<bool>(),
        0..FullReason::ALL.len(),
        any::<bool>(),
        any::<u64>(),
        any::<u64>(),
        prop::option::of((0..4usize, any::<[u8; 32]>(), 0..=100u64)),
    )
}

fn disk_list() -> impl Strategy<Value = Vec<VmDiskInfo>> {
    prop::sample::subsequence(DISK_NAMES.to_vec(), 0..=DISK_NAMES.len())
        .prop_shuffle()
        .prop_flat_map(|names| {
            let n = names.len();
            (Just(names), prop::collection::vec(disk_params(), n))
        })
        .prop_map(|(names, params)| {
            names
                .into_iter()
                .zip(params)
                .map(
                    |(name, (size, incremental, reason, has_reason, read, new, check))| {
                        let read_mode = if incremental {
                            ReadMode::Incremental
                        } else {
                            ReadMode::Full
                        };
                        let total = size.div_ceil(C);
                        VmDiskInfo {
                            name: name.to_owned(),
                            size,
                            read_mode,
                            full_reason: (!incremental && has_reason)
                                .then(|| FullReason::ALL[reason]),
                            bytes_read: read,
                            bytes_new: new,
                            verification: check.map(|(result, snapshot, percent)| {
                                DiskVerification {
                                    result: if incremental {
                                        VerificationResult::ALL[result]
                                    } else {
                                        VerificationResult::Inconclusive
                                    },
                                    snapshot,
                                    checked: total * percent / 100,
                                    total,
                                }
                            }),
                        }
                    },
                )
                .collect()
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn vm_disks_roundtrip(disks in disk_list()) {
        let bytes = encode_disks(&disks).unwrap();
        prop_assert_eq!(decode_disks(&bytes).unwrap(), disks);
    }

    #[test]
    fn vm_disks_decode_any(
        bytes in prop::collection::vec(any::<u8>(), 0..400),
        disks in disk_list(),
        at in any::<prop::sample::Index>(),
        byte in any::<u8>(),
    ) {
        let mut near = encode_disks(&disks).unwrap();
        if !near.is_empty() {
            let i = at.index(near.len());
            near[i] = byte;
        }
        for input in [bytes, near] {
            if let Ok(decoded) = decode_disks(&input) {
                prop_assert_eq!(encode_disks(&decoded).unwrap(), input);
            }
        }
    }
}

#[test]
fn vm_meta_roundtrip_and_rejects() {
    for mode in VmMode::ALL {
        for fs_freeze in FsFreeze::ALL {
            for ids in [
                (None, None),
                (Some("u"), None),
                (None, Some("g")),
                (Some("u"), Some("g")),
            ] {
                let meta = VmMeta {
                    mode,
                    fs_freeze,
                    vm_uuid: ids.0.map(str::to_owned),
                    vmgenid: ids.1.map(str::to_owned),
                };
                assert_eq!(VmMeta::from_meta(&meta.to_meta().unwrap()).unwrap(), meta);
            }
        }
    }
    let bad = |f: &dyn Fn(&mut VmMeta)| {
        let mut meta = vm_meta();
        f(&mut meta);
        meta.to_meta().unwrap_err()
    };
    for long in ["", &"x".repeat(65), "a\u{7f}"] {
        assert!(matches!(
            bad(&|m| m.vm_uuid = Some(long.to_owned())),
            Error::InvalidInput(_)
        ));
        assert!(matches!(
            bad(&|m| m.vmgenid = Some(long.to_owned())),
            Error::InvalidInput(_)
        ));
    }
    assert!(VmMeta::from_meta(&Meta::new()).is_err());
}

fn sample_key() -> SourceKey {
    SourceKey::proxmox_vm("cluster-a", "5f0c1d2e-0000-4000-8000-000000000001").unwrap()
}

fn sample_record() -> ConsumerRecord {
    let disk = |name: &str, size: u64, table: u8| RecordDisk {
        name: name.to_owned(),
        size,
        table: [table; 32],
    };
    ConsumerRecord {
        key: sample_key(),
        repository: [0xab; 16],
        policy: "nightly \"prod\"".to_owned(),
        storage: "lodestore".to_owned(),
        snapshot: [0xcd; 32],
        disks: vec![
            disk("scsi0", 3 * C + 1, 0xef),
            disk("efidisk0", 4 * MIB, 0xa1),
        ],
        pending: Some(PendingVerification {
            snapshot: [0xb2; 32],
            disks: vec![disk("scsi0", 3 * C + 1, 0xc3)],
        }),
        restart: Some(FullReason::ParentUnreliable),
    }
}

fn record_text(r: &ConsumerRecord) -> String {
    String::from_utf8(r.encode()).unwrap()
}

fn disk_strategy() -> impl Strategy<Value = Vec<RecordDisk>> {
    prop::sample::subsequence(DISK_NAMES.to_vec(), 0..=DISK_NAMES.len())
        .prop_shuffle()
        .prop_flat_map(|names| {
            let n = names.len();
            (
                Just(names),
                prop::collection::vec((0..=MAX_IMAGE_SIZE, any::<[u8; 32]>()), n),
            )
        })
        .prop_map(|(names, rest)| {
            names
                .into_iter()
                .zip(rest)
                .map(|(name, (size, table))| RecordDisk {
                    name: name.to_owned(),
                    size,
                    table,
                })
                .collect()
        })
}

fn record_strategy() -> impl Strategy<Value = ConsumerRecord> {
    (
        ("[a-z][a-z0-9-]{0,20}", any::<[u8; 16]>(), any::<[u8; 16]>()),
        ("\\PC{1,40}", "[a-z][a-z0-9._-]{0,63}", any::<[u8; 32]>()),
        disk_strategy(),
        prop::option::of((any::<[u8; 32]>(), disk_strategy())),
        prop::option::of(0..vm::RESTART_CODES.len()),
    )
        .prop_map(
            |(
                (cluster, uuid, repository),
                (policy, storage, snapshot),
                disks,
                pending,
                restart,
            )| {
                let uuid = HEXLOWER.encode(&uuid);
                let uuid = format!(
                    "{}-{}-{}-{}-{}",
                    &uuid[..8],
                    &uuid[8..12],
                    &uuid[12..16],
                    &uuid[16..20],
                    &uuid[20..]
                );
                ConsumerRecord {
                    key: SourceKey::proxmox_vm(&cluster, &uuid).unwrap(),
                    repository,
                    policy,
                    storage,
                    snapshot,
                    disks,
                    pending: pending
                        .map(|(snapshot, disks)| PendingVerification { snapshot, disks }),
                    restart: restart.map(|i| vm::RESTART_CODES[i]),
                }
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn vm_record_roundtrip_props(record in record_strategy()) {
        let bytes = record.encode();
        prop_assert!(bytes.len() <= vm::MAX_RECORD_BYTES);
        let parsed = ConsumerRecord::parse(&bytes).unwrap();
        prop_assert_eq!(&parsed, &record);
        prop_assert_eq!(parsed.encode(), bytes);
    }

    #[test]
    fn vm_record_parse_any(
        bytes in prop::collection::vec(any::<u8>(), 0..300),
        record in record_strategy(),
        at in any::<prop::sample::Index>(),
        byte in any::<u8>(),
    ) {
        let mut near = record.encode();
        let i = at.index(near.len());
        near[i] = byte;
        for input in [bytes, near] {
            if let Ok(parsed) = ConsumerRecord::parse(&input) {
                prop_assert_eq!(parsed.encode(), input);
            }
        }
    }
}

#[test]
fn vm_record_rejects() {
    let record = sample_record();
    let text = record_text(&record);
    assert_eq!(ConsumerRecord::parse(text.as_bytes()).unwrap(), record);
    assert!(text.starts_with(
        "{\"v\":1,\"key\":\"proxmox-vm/cluster-a/5f0c1d2e-0000-4000-8000-000000000001\",\"repository\":\"abab"
    ));
    assert!(text.ends_with("\"restart\":\"parent_unreliable\"}"));
    let without = ConsumerRecord {
        pending: None,
        restart: None,
        ..record.clone()
    };
    let plain = record_text(&without);
    assert!(!plain.contains("pending") && !plain.contains("restart"));
    assert_eq!(ConsumerRecord::parse(plain.as_bytes()).unwrap(), without);

    let disk = |name: &str| RecordDisk {
        name: name.to_owned(),
        ..record.disks[0].clone()
    };
    let with = |f: &dyn Fn(&mut ConsumerRecord)| {
        let mut r = record.clone();
        f(&mut r);
        record_text(&r)
    };
    let many = |count: usize| {
        let one = disks_text(&disk("scsi0"));
        text.replacen(
            &disks_text_all(&record.disks),
            &format!("[{}]", vec![one; count].join(",")),
            1,
        )
    };
    let cases: Vec<(&str, String)> = vec![
        ("version 2", text.replace("\"v\":1", "\"v\":2")),
        ("version 1.0", text.replace("\"v\":1", "\"v\":1.0")),
        ("version 0", text.replace("\"v\":1", "\"v\":0")),
        ("no version", text.replace("\"v\":1,", "")),
        ("65 disks", many(65)),
        ("64 disks of one name", many(64)),
        (
            "a name twice",
            with(&|r| r.disks = vec![disk("scsi0"), disk("scsi0")]),
        ),
        (
            "device name of PVE",
            with(&|r| r.disks = vec![disk("drive-scsi0")]),
        ),
        (
            "upper-case hex",
            text.replacen(&"ab".repeat(16), &"AB".repeat(16), 1),
        ),
        (
            "short hex",
            text.replacen(&"cd".repeat(32), &"cd".repeat(31), 1),
        ),
        (
            "long hex",
            text.replacen(&"cd".repeat(32), &"cd".repeat(33), 1),
        ),
        ("unknown restart", text.replace("parent_unreliable", "nope")),
        (
            "restart no run writes",
            text.replace("parent_unreliable", "no_parent"),
        ),
        (
            "restart in upper case",
            text.replace("parent_unreliable", "Parent_unreliable"),
        ),
        ("empty policy", with(&|r| r.policy.clear())),
        ("policy 257 bytes", with(&|r| r.policy = "p".repeat(257))),
        (
            "policy with a newline",
            with(&|r| r.policy = "a\nb".to_owned()),
        ),
        (
            "storage in upper case",
            with(&|r| r.storage = "Local".to_owned()),
        ),
        (
            "storage starts with a digit",
            with(&|r| r.storage = "9a".to_owned()),
        ),
        ("empty storage", with(&|r| r.storage.clear())),
        ("storage of 65 bytes", with(&|r| r.storage = "a".repeat(65))),
        (
            "size above the largest image",
            with(&|r| r.disks[0].size = MAX_IMAGE_SIZE + 1),
        ),
        (
            "key of a container",
            with(&|r| r.key = SourceKey::proxmox_ct("cluster-a", GUEST).unwrap()),
        ),
        (
            "unknown field at the end",
            format!("{},\"extra\":1}}", &text[..text.len() - 1]),
        ),
        (
            "unknown field inside",
            text.replacen("\"v\":1", "\"v\":1,\"extra\":1", 1),
        ),
        (
            "unknown field in a disk",
            text.replacen("\"size\"", "\"extra\":1,\"size\"", 1),
        ),
        ("white space", text.replacen(",\"key\"", ", \"key\"", 1)),
        ("a newline at the end", format!("{text}\n")),
        (
            "fields out of order",
            text.replacen("\"storage\":\"lodestore\",", "", 1).replacen(
                "\"policy\"",
                "\"storage\":\"lodestore\",\"policy\"",
                1,
            ),
        ),
        (
            "escaped letter",
            text.replacen("nightly", "nigh\\u0074ly", 1),
        ),
        ("not an object", "[]".to_owned()),
        ("null", "null".to_owned()),
        ("empty", String::new()),
        ("truncated", text[..text.len() - 1].to_owned()),
        (
            "padded past the limit",
            format!("{text}{}", " ".repeat(vm::MAX_RECORD_BYTES)),
        ),
    ];
    for (what, case) in cases {
        let err = ConsumerRecord::parse(case.as_bytes()).unwrap_err();
        assert!(matches!(err, Error::Corrupt { .. }), "{what}: {err:?}");
    }
}

fn disks_text(disk: &RecordDisk) -> String {
    disks_text_all(std::slice::from_ref(disk))
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned()
}

fn disks_text_all(disks: &[RecordDisk]) -> String {
    let text = record_text(&ConsumerRecord {
        pending: None,
        restart: None,
        disks: disks.to_vec(),
        ..sample_record()
    });
    let start = text.find("\"disks\":").unwrap() + "\"disks\":".len();
    text[start..text.len() - 1].to_owned()
}

fn vectors_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v1/vm-vectors.json")
}

fn disk_json(d: &VmDiskInfo) -> Value {
    json!({
        "name": d.name,
        "size": d.size,
        "read_mode": d.read_mode.as_str(),
        "full_reason": d.full_reason.map(FullReason::as_str),
        "bytes_read": d.bytes_read,
        "bytes_new": d.bytes_new,
        "verification": d.verification.as_ref().map(|v| json!({
            "result": v.result.as_str(),
            "snapshot": HEXLOWER.encode(&v.snapshot),
            "checked": v.checked,
            "total": v.total,
        })),
    })
}

fn record_disks_json(disks: &[RecordDisk]) -> Value {
    disks
        .iter()
        .map(|d| json!({ "name": d.name, "size": d.size, "table": HEXLOWER.encode(&d.table) }))
        .collect()
}

fn vm_vectors() -> Value {
    let mut meta = Meta::from([
        ("name".to_owned(), "web".to_owned()),
        ("vmid".to_owned(), "104".to_owned()),
    ]);
    meta.extend(vm_meta().to_meta().unwrap());
    let claimed = source::encode(&sample_key(), &meta).unwrap().unwrap();
    let disks = [
        VmDiskInfo {
            name: "scsi0".to_owned(),
            size: 3 * C + 1,
            read_mode: ReadMode::Incremental,
            full_reason: None,
            bytes_read: 9 * MIB,
            bytes_new: 5 * MIB,
            verification: Some(DiskVerification {
                result: VerificationResult::Matched,
                snapshot: [0xb2; 32],
                checked: 3,
                total: 4,
            }),
        },
        VmDiskInfo {
            name: "efidisk0".to_owned(),
            size: 4 * MIB,
            read_mode: ReadMode::Full,
            full_reason: Some(FullReason::NoParent),
            bytes_read: 4 * MIB,
            bytes_new: 4 * MIB,
            verification: None,
        },
    ];
    let record = sample_record();
    let pending = record.pending.as_ref().unwrap();
    json!({
        "meta": {
            "claimed": HEXLOWER.encode(&claimed.encode_to_vec()),
            "key": sample_key().as_str(),
            "values": meta,
        },
        "disks": {
            "encoded": HEXLOWER.encode(&encode_disks(&disks).unwrap()),
            "fields": disks.iter().map(disk_json).collect::<Vec<_>>(),
        },
        "record": {
            "bytes": HEXLOWER.encode(&record.encode()),
            "text": record_text(&record),
            "fields": {
                "v": vm::RECORD_VERSION,
                "key": record.key.as_str(),
                "repository": HEXLOWER.encode(&record.repository),
                "policy": record.policy,
                "storage": record.storage,
                "snapshot": HEXLOWER.encode(&record.snapshot),
                "disks": record_disks_json(&record.disks),
                "pending": {
                    "snapshot": HEXLOWER.encode(&pending.snapshot),
                    "disks": record_disks_json(&pending.disks),
                },
                "restart": record.restart.map(FullReason::as_str),
            },
        },
    })
}

#[test]
fn vm_vectors_match() {
    let committed: Value =
        serde_json::from_str(&fs::read_to_string(vectors_path()).unwrap()).unwrap();
    assert_eq!(vm_vectors(), committed);
    let bytes = |path: &[&str]| {
        let mut at = &committed;
        for step in path {
            at = &at[*step];
        }
        HEXLOWER.decode(at.as_str().unwrap().as_bytes()).unwrap()
    };
    assert_eq!(
        ConsumerRecord::parse(&bytes(&["record", "bytes"])).unwrap(),
        sample_record()
    );
    let disks = decode_disks(&bytes(&["disks", "encoded"])).unwrap();
    assert_eq!(disks.len(), 2);
    let claimed = pb::Source::decode(bytes(&["meta", "claimed"]).as_slice()).unwrap();
    let (key, meta) = source::decode(Some(&claimed)).unwrap();
    assert_eq!(key, sample_key());
    assert_eq!(VmMeta::from_meta(&meta).unwrap(), vm_meta());
}

#[test]
#[ignore = "generates frozen fixtures; run once via LODE_GENERATE_FIXTURES=1 cargo nextest run -p lodestore-format --run-ignored only vm_vectors_generate_v1"]
fn vm_vectors_generate_v1() {
    if std::env::var_os("LODE_GENERATE_FIXTURES").is_none() {
        eprintln!("skipped: set LODE_GENERATE_FIXTURES=1 to generate fixtures");
        return;
    }
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(vectors_path())
        .unwrap_or_else(|e| {
            panic!(
                "{}: {e}; the v1 vectors are frozen",
                vectors_path().display()
            )
        });
    let text = serde_json::to_string_pretty(&vm_vectors()).unwrap();
    std::io::Write::write_all(&mut out, format!("{text}\n").as_bytes()).unwrap();
}

/// The digests of `vm-binding-vectors.json` again, with the blake3 crate
/// called directly and the context read from the file, not from `TableDigest`.
#[test]
fn vm_table_digest_independent() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v1/vm-binding-vectors.json");
    let file: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    let digest = &file["table_digest"];
    let context = digest["context"].as_str().unwrap();
    assert_eq!(context, "lodestore 2026-11-27 vm chunk table v1");
    let cases = digest["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let mut hasher = blake3::Hasher::new_derive_key(context);
        hasher.update(&case["size"].as_u64().unwrap().to_le_bytes());
        for entry in case["table"].as_array().unwrap() {
            match entry.as_str().unwrap() {
                "zero" => hasher.update(&[0]),
                id => {
                    hasher.update(&[1]);
                    hasher.update(&HEXLOWER.decode(id.as_bytes()).unwrap())
                }
            };
        }
        assert_eq!(
            HEXLOWER.encode(hasher.finalize().as_bytes()),
            case["digest"].as_str().unwrap(),
            "{}",
            case["case"]
        );
    }
}
