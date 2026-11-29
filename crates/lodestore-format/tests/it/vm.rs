use lodestore_format::Error;
use lodestore_format::crypto::{BLOB_TYPE_DATA, BlobId};
use lodestore_format::image::{
    ChunkRef, FullReason, IMAGE_CHUNK_SIZE, ImageExtent, ImageSource, ReadMode,
};
use lodestore_format::reader::Reader;
use lodestore_format::source::{Meta, SourceKey};
use lodestore_format::store::LocalFsStore;
use lodestore_format::vm::{FsFreeze, VmMeta, VmMode, VmSnapshot, load_vm_disk, table_digest};
use lodestore_format::writer::{BackupOptions, VmBackup, VmDiskOutcome, Writer};
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::{Rng, SeedableRng};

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
