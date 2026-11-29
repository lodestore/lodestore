//! Proxmox VE virtual machine snapshots (ADR 0009): one disk image per disk
//! below `/disks`, the VM configuration below `/config`, the snapshot metadata
//! and the consumer record that binds the next increment to this snapshot.
//!
//! The layout is a one-way decision: `vm-binding-vectors.json` freezes it, and
//! a change needs a new ADR. Everything read from a snapshot is untrusted.

use crate::crypto::{BlobId, RepoId};
use crate::error::Result;
use crate::image::{ChunkRef, FullReason};
use crate::index::hex32;
use crate::source::SourceKey;

pub const VM_LAYOUT_VERSION: &str = "1";
pub const META_VM_LAYOUT: &str = "vm_layout";
pub const META_VM_MODE: &str = "vm_mode";
pub const META_VM_FS_FREEZE: &str = "vm_fs_freeze";
pub const META_VM_UUID: &str = "vm_uuid";
pub const META_VMGENID: &str = "vmgenid";

pub const DISKS_DIR: &[u8] = b"disks";
pub const CONFIG_DIR: &[u8] = b"config";
pub const CONFIG_FILE: &[u8] = b"qemu-server.conf";
pub const FIREWALL_FILE: &[u8] = b"qemu-server.fw";
pub const DISKS_FILE: &[u8] = b"disks";
/// The one entry of `Snapshot.paths` of a VM snapshot.
pub const VM_PATHS: [&[u8]; 1] = [b"/disks"];

/// The most disks a VM snapshot may hold.
pub const MAX_VM_DISKS: usize = 64;
/// The largest `qemu-server.conf` and `qemu-server.fw` a snapshot may hold.
pub const MAX_VM_CONFIG_BYTES: usize = 64 << 10;
/// The largest `/config/disks` a snapshot may hold.
pub const MAX_VM_DISKS_FILE_BYTES: usize = 64 << 10;

/// The mode vzdump applied to the virtual machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmMode {
    Snapshot,
    Stop,
}

impl VmMode {
    pub const ALL: [VmMode; 2] = [VmMode::Snapshot, VmMode::Stop];

    pub fn as_str(self) -> &'static str {
        match self {
            VmMode::Snapshot => "snapshot",
            VmMode::Stop => "stop",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        VmMode::ALL.into_iter().find(|m| m.as_str() == text)
    }
}

/// What came of the file system freeze of the guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsFreeze {
    Frozen,
    Failed,
    Disabled,
    NoAgent,
    Stopped,
}

impl FsFreeze {
    pub const ALL: [FsFreeze; 5] = [
        FsFreeze::Frozen,
        FsFreeze::Failed,
        FsFreeze::Disabled,
        FsFreeze::NoAgent,
        FsFreeze::Stopped,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            FsFreeze::Frozen => "frozen",
            FsFreeze::Failed => "failed",
            FsFreeze::Disabled => "disabled",
            FsFreeze::NoAgent => "no_agent",
            FsFreeze::Stopped => "stopped",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        FsFreeze::ALL.into_iter().find(|f| f.as_str() == text)
    }
}

/// The result of comparing a verification read with the increment after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationResult {
    Matched,
    Partial,
    Mismatch,
    Inconclusive,
}

impl VerificationResult {
    pub const ALL: [VerificationResult; 4] = [
        VerificationResult::Matched,
        VerificationResult::Partial,
        VerificationResult::Mismatch,
        VerificationResult::Inconclusive,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            VerificationResult::Matched => "matched",
            VerificationResult::Partial => "partial",
            VerificationResult::Mismatch => "mismatch",
            VerificationResult::Inconclusive => "inconclusive",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        VerificationResult::ALL
            .into_iter()
            .find(|r| r.as_str() == text)
    }
}

/// The directory of the consumer records, relative to the root of pmxcfs.
pub const RECORD_DIR: &str = "priv/lodestore/vm";
pub const RECORD_VERSION: u32 = 1;
/// The largest consumer record an agent reads.
pub const MAX_RECORD_BYTES: usize = 64 << 10;

/// The file of the consumer record of a VM, relative to the root of pmxcfs.
pub fn record_path(vmid: u32) -> String {
    format!("{RECORD_DIR}/{vmid}.json")
}

pub const MARKER_PREFIX: &str = "lodestore-consumer-";
pub const PENDING_MARKER_PREFIX: &str = "lodestore-pending-";

/// The disabled bitmap that marks the snapshot a record names as the consumer.
pub fn marker_name(snapshot: &BlobId) -> String {
    format!("{MARKER_PREFIX}{}", hex32(snapshot))
}

/// The disabled bitmap that marks a verification read as pending.
pub fn pending_marker_name(snapshot: &BlobId) -> String {
    format!("{PENDING_MARKER_PREFIX}{}", hex32(snapshot))
}

/// The buses of Proxmox VE and the highest index each one allows.
const BUSES: [(&str, u8); 4] = [("scsi", 30), ("virtio", 15), ("sata", 5), ("ide", 3)];

fn canonical_disk(name: &str) -> bool {
    if name == "efidisk0" || name == "tpmstate0" {
        return true;
    }
    BUSES.iter().any(|(bus, max)| {
        let Some(index) = name.strip_prefix(bus) else {
            return false;
        };
        let plain = !index.is_empty()
            && index.bytes().all(|b| b.is_ascii_digit())
            && (index.len() == 1 || !index.starts_with('0'));
        plain && index.parse::<u8>().is_ok_and(|n| n <= *max)
    })
}

/// The canonical disk name of a device name that Proxmox VE passes: `drive-scsi0`
/// is `scsi0`, `drive-tpmstate0-backup` is `tpmstate0`; anything else is `None`.
pub fn device_from_pve(device: &str) -> Option<String> {
    let name = device.strip_prefix("drive-")?;
    if name == "tpmstate0-backup" {
        return Some("tpmstate0".to_owned());
    }
    (name != "tpmstate0" && canonical_disk(name)).then(|| name.to_owned())
}

/// The inverse of [`device_from_pve`]: the name of the NBD export of a disk.
pub fn pve_device(name: &str) -> Option<String> {
    if name == "tpmstate0" {
        return Some("drive-tpmstate0-backup".to_owned());
    }
    (canonical_disk(name)).then(|| format!("drive-{name}"))
}

/// The disk of a consumer record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordDisk {
    /// The canonical name of the disk.
    pub name: String,
    pub size: u64,
    /// [`table_digest`] of the chunk table of the disk in the snapshot.
    pub table: [u8; 32],
}

/// A verification read whose comparison with the next increment is pending.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingVerification {
    pub snapshot: BlobId,
    pub disks: Vec<RecordDisk>,
}

/// The record in pmxcfs that names the consumer of the bitmaps of a VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumerRecord {
    pub key: SourceKey,
    pub repository: RepoId,
    pub policy: String,
    /// The id of the Proxmox VE storage the consumer was written through.
    pub storage: String,
    /// The snapshot that consumed the bitmaps.
    pub snapshot: BlobId,
    pub disks: Vec<RecordDisk>,
    pub pending: Option<PendingVerification>,
    /// The code the next run applies to every disk.
    pub restart: Option<FullReason>,
}

pub const TABLE_DIGEST_CONTEXT: &str = "lodestore 2026-11-27 vm chunk table v1";

/// The digest of a chunk table, fed one entry at a time so that the table is
/// never held in memory.
pub struct TableDigest {
    hasher: blake3::Hasher,
}

impl TableDigest {
    pub fn new(size: u64) -> Self {
        let mut hasher = blake3::Hasher::new_derive_key(TABLE_DIGEST_CONTEXT);
        hasher.update(&size.to_le_bytes());
        TableDigest { hasher }
    }

    pub fn push(&mut self, entry: &ChunkRef) {
        match entry {
            ChunkRef::Zero => {
                self.hasher.update(&[0]);
            }
            ChunkRef::Data(id) => {
                self.hasher.update(&[1]);
                self.hasher.update(id);
            }
        }
    }

    pub fn finish(self) -> [u8; 32] {
        *self.hasher.finalize().as_bytes()
    }
}

pub fn table_digest(size: u64, table: &[ChunkRef]) -> [u8; 32] {
    let mut digest = TableDigest::new(size);
    for entry in table {
        digest.push(entry);
    }
    digest.finish()
}

/// A set of chunk indices below a fixed length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanSet {
    len: usize,
    words: Vec<u64>,
}

impl CleanSet {
    pub fn new(len: usize) -> Self {
        CleanSet {
            len,
            words: vec![0; len.div_ceil(64)],
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// `false` when `index` is outside the set; nothing is recorded then.
    pub fn set(&mut self, index: usize) -> bool {
        match self.words.get_mut(index / 64) {
            Some(word) if index < self.len => {
                *word |= 1 << (index % 64);
                true
            }
            _ => false,
        }
    }

    pub fn get(&self, index: usize) -> bool {
        index < self.len
            && self
                .words
                .get(index / 64)
                .is_some_and(|word| word & (1 << (index % 64)) != 0)
    }

    pub fn count(&self) -> usize {
        self.words.iter().map(|w| w.count_ones() as usize).sum()
    }
}

/// A chunk table that is read one entry at a time.
pub trait ChunkTableRead {
    /// The number of entries the table holds.
    fn len(&self) -> u64;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The next entry, `None` after the last one.
    fn next_entry(&mut self) -> Result<Option<ChunkRef>>;
}

/// A [`ChunkTableRead`] over a table in memory.
pub struct SliceTable<'a> {
    table: &'a [ChunkRef],
    next: usize,
}

impl<'a> SliceTable<'a> {
    pub fn new(table: &'a [ChunkRef]) -> Self {
        SliceTable { table, next: 0 }
    }
}

impl ChunkTableRead for SliceTable<'_> {
    fn len(&self) -> u64 {
        self.table.len() as u64
    }

    fn next_entry(&mut self) -> Result<Option<ChunkRef>> {
        let entry = self.table.get(self.next).copied();
        if entry.is_some() {
            self.next += 1;
        }
        Ok(entry)
    }
}
