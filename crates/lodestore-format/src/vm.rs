//! Proxmox VE virtual machine snapshots (ADR 0009): one disk image per disk
//! below `/disks`, the VM configuration below `/config`, the snapshot metadata
//! and the consumer record that binds the next increment to this snapshot.
//!
//! The layout is a one-way decision: `vm-binding-vectors.json` freezes it, and
//! a change needs a new ADR. Everything read from a snapshot is untrusted.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::Write;

use data_encoding::HEXLOWER;
use prost::Message;
use serde_json::{Map, Value};

use crate::crypto::{BlobId, RepoId};
use crate::error::{Error, Result};
use crate::image::{
    ChunkRef, FullReason, IMAGE_CHUNK_SIZE, ImageLayout, LoadedImage, MAX_IMAGE_SIZE,
    META_CHUNK_SIZE, ReadMode, parse_layout,
};
use crate::index::hex32;
use crate::pb;
use crate::reader::Reader;
use crate::source::{self, Meta, SourceKey, SourceType};
use crate::store::BlobStore;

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

/// The codes a run writes into `restart` of the record; the record of any
/// other code does not parse.
pub const RESTART_CODES: [FullReason; 6] = [
    FullReason::ParentUnreliable,
    FullReason::StateUnreadable,
    FullReason::SizeChanged,
    FullReason::UnalignedDirty,
    FullReason::ParentUnverified,
    FullReason::BitmapRecreated,
];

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

/// Whether `name` is the canonical name of a disk of a VM: the only spelling
/// a snapshot holds.
pub fn valid_disk_name(name: &str) -> bool {
    canonical_disk(name)
}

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
pub trait ChunkTableRead: Send {
    /// The number of entries the table holds.
    fn len(&self) -> u64;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The next entry, `None` after the last one.
    fn next_entry(&mut self) -> Result<Option<ChunkRef>>;

    /// The size of the disk the table belongs to, where the source of the
    /// table knows it; a writer refuses it as the parent of a disk of another size.
    fn disk_size(&self) -> Option<u64> {
        None
    }
}

/// A [`ChunkTableRead`] over a table in memory.
pub struct SliceTable<'a> {
    table: &'a [ChunkRef],
    next: usize,
    disk_size: Option<u64>,
}

impl<'a> SliceTable<'a> {
    pub fn new(table: &'a [ChunkRef]) -> Self {
        SliceTable {
            table,
            next: 0,
            disk_size: None,
        }
    }

    /// The table of a disk of `disk_size` bytes.
    pub fn sized(table: &'a [ChunkRef], disk_size: u64) -> Self {
        SliceTable {
            disk_size: Some(disk_size),
            ..SliceTable::new(table)
        }
    }
}

impl ChunkTableRead for SliceTable<'_> {
    fn len(&self) -> u64 {
        self.table.len() as u64
    }

    fn disk_size(&self) -> Option<u64> {
        self.disk_size
    }

    fn next_entry(&mut self) -> Result<Option<ChunkRef>> {
        let entry = self.table.get(self.next).copied();
        if entry.is_some() {
            self.next += 1;
        }
        Ok(entry)
    }
}

fn bad(reason: impl Into<String>) -> Error {
    Error::corrupt("virtual machine snapshot", reason)
}

/// Canonical decimal: no sign, no leading zeros.
fn decimal(value: &str) -> Option<u64> {
    let canonical = !value.is_empty()
        && value.bytes().all(|b| b.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'));
    if canonical { value.parse().ok() } else { None }
}

/// The longest `vm_uuid` and `vmgenid` a snapshot holds.
const MAX_IDENT_LEN: usize = 64;

fn valid_ident(text: &str) -> bool {
    (1..=MAX_IDENT_LEN).contains(&text.len()) && !text.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// The metadata of a VM snapshot, ADR 0009 § Snapshot layout and metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmMeta {
    pub mode: VmMode,
    pub fs_freeze: FsFreeze,
    /// The SMBIOS uuid of the VM.
    pub vm_uuid: Option<String>,
    /// `vmgenid` as the configuration has it.
    pub vmgenid: Option<String>,
}

impl VmMeta {
    /// The keys of ADR 0009 § Names; fails for an id that a snapshot cannot hold.
    pub fn to_meta(&self) -> Result<Meta> {
        let mut meta = Meta::from([
            (META_VM_LAYOUT.to_owned(), VM_LAYOUT_VERSION.to_owned()),
            (META_CHUNK_SIZE.to_owned(), IMAGE_CHUNK_SIZE.to_string()),
            (META_VM_MODE.to_owned(), self.mode.as_str().to_owned()),
            (
                META_VM_FS_FREEZE.to_owned(),
                self.fs_freeze.as_str().to_owned(),
            ),
        ]);
        for (key, value) in [(META_VM_UUID, &self.vm_uuid), (META_VMGENID, &self.vmgenid)] {
            let Some(value) = value else { continue };
            if !valid_ident(value) {
                return Err(Error::InvalidInput(format!(
                    "{key} is 1 to {MAX_IDENT_LEN} bytes without control characters"
                )));
            }
            meta.insert(key.to_owned(), value.clone());
        }
        Ok(meta)
    }

    /// Fails closed on a layout this build does not read; keys it does not
    /// know are skipped.
    pub fn from_meta(meta: &Meta) -> Result<Self> {
        let get = |key: &str| meta.get(key).map(String::as_str);
        match get(META_VM_LAYOUT) {
            Some(VM_LAYOUT_VERSION) => {}
            Some(v) if matches!(decimal(v), Some(2..)) => {
                return Err(bad(format!("VM layout {v} is newer than this build reads")));
            }
            _ => return Err(bad("the VM layout version is missing or malformed")),
        }
        if get(META_CHUNK_SIZE) != Some(IMAGE_CHUNK_SIZE.to_string().as_str()) {
            return Err(bad("the VM chunk size is not the one this build reads"));
        }
        let mode = get(META_VM_MODE)
            .and_then(VmMode::parse)
            .ok_or_else(|| bad("the VM backup mode is missing or unknown"))?;
        let fs_freeze = get(META_VM_FS_FREEZE)
            .and_then(FsFreeze::parse)
            .ok_or_else(|| bad("the file system freeze result is missing or unknown"))?;
        let ident = |key: &str| match get(key) {
            None => Ok(None),
            Some(v) if valid_ident(v) => Ok(Some(v.to_owned())),
            Some(_) => Err(bad(format!("{key} is malformed"))),
        };
        Ok(VmMeta {
            mode,
            fs_freeze,
            vm_uuid: ident(META_VM_UUID)?,
            vmgenid: ident(META_VMGENID)?,
        })
    }
}

/// The number of chunks of a disk of `size` bytes.
fn chunk_total(size: u64) -> u64 {
    size.div_ceil(IMAGE_CHUNK_SIZE)
}

/// What the comparison of a verification read with this increment found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskVerification {
    pub result: VerificationResult,
    /// The verification snapshot that was compared.
    pub snapshot: BlobId,
    /// Chunks of the increment taken as clean that were compared.
    pub checked: u64,
    /// Chunks of the disk.
    pub total: u64,
}

/// A disk of a VM snapshot, an entry of `/config/disks`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmDiskInfo {
    pub name: String,
    pub size: u64,
    pub read_mode: ReadMode,
    pub full_reason: Option<FullReason>,
    pub bytes_read: u64,
    pub bytes_new: u64,
    pub verification: Option<DiskVerification>,
}

impl VmDiskInfo {
    fn check(&self) -> std::result::Result<(), &'static str> {
        if !canonical_disk(&self.name) {
            return Err("a disk name is not a canonical device name");
        }
        if self.size > MAX_IMAGE_SIZE {
            return Err("a disk is larger than an image may be");
        }
        if self.read_mode == ReadMode::Incremental && self.full_reason.is_some() {
            return Err("an incremental disk has a reason for a full read");
        }
        if let Some(v) = &self.verification {
            if v.total != chunk_total(self.size) {
                return Err("the verification total is not the number of chunks of the disk");
            }
            if v.checked > v.total {
                return Err("the verification checked more chunks than the disk has");
            }
            let compared = v.result != VerificationResult::Inconclusive;
            if compared && self.read_mode != ReadMode::Incremental {
                return Err("a full read of a disk has no verification result");
            }
        }
        Ok(())
    }

    fn to_pb(&self) -> pb::VmDisk {
        let v = self.verification.as_ref();
        pb::VmDisk {
            name: self.name.clone(),
            size: self.size,
            read_mode: self.read_mode.as_str().to_owned(),
            full_reason: self
                .full_reason
                .map(|r| r.as_str().to_owned())
                .unwrap_or_default(),
            bytes_read: self.bytes_read,
            bytes_new: self.bytes_new,
            verification: v.map(|v| v.result.as_str().to_owned()).unwrap_or_default(),
            verification_snapshot: v.map(|v| v.snapshot.to_vec()).unwrap_or_default(),
            checked: v.map_or(0, |v| v.checked),
            total: v.map_or(0, |v| v.total),
        }
    }

    fn from_pb(disk: &pb::VmDisk) -> Result<Self> {
        let read_mode = [ReadMode::Full, ReadMode::Incremental]
            .into_iter()
            .find(|m| m.as_str() == disk.read_mode)
            .ok_or_else(|| bad("a disk read mode is unknown"))?;
        let full_reason = match disk.full_reason.as_str() {
            "" => None,
            code => Some(
                FullReason::parse(code).ok_or_else(|| bad("a disk full read reason is unknown"))?,
            ),
        };
        let verification = if disk.verification.is_empty() {
            let stray =
                !disk.verification_snapshot.is_empty() || disk.checked != 0 || disk.total != 0;
            if stray {
                return Err(bad("a disk has a verification result without a verdict"));
            }
            None
        } else {
            Some(DiskVerification {
                result: VerificationResult::parse(&disk.verification)
                    .ok_or_else(|| bad("a disk verification result is unknown"))?,
                snapshot: BlobId::try_from(disk.verification_snapshot.as_slice())
                    .map_err(|_| bad("a verification result names no snapshot"))?,
                checked: disk.checked,
                total: disk.total,
            })
        };
        let info = VmDiskInfo {
            name: disk.name.clone(),
            size: disk.size,
            read_mode,
            full_reason,
            bytes_read: disk.bytes_read,
            bytes_new: disk.bytes_new,
            verification,
        };
        info.check().map_err(bad)?;
        Ok(info)
    }
}

fn unique_names(disks: &[VmDiskInfo]) -> bool {
    disks.iter().map(|d| &d.name).collect::<BTreeSet<_>>().len() == disks.len()
}

/// The bytes of `/config/disks` for `disks`, in the order given.
pub fn encode_disks(disks: &[VmDiskInfo]) -> Result<Vec<u8>> {
    if disks.len() > MAX_VM_DISKS {
        return Err(Error::InvalidInput(format!(
            "a VM has at most {MAX_VM_DISKS} disks"
        )));
    }
    if !unique_names(disks) {
        return Err(Error::InvalidInput("a disk name is used twice".into()));
    }
    for disk in disks {
        disk.check()
            .map_err(|e| Error::InvalidInput(format!("{}: {e}", disk.name)))?;
    }
    let bytes = pb::VmDisks {
        disks: disks.iter().map(VmDiskInfo::to_pb).collect(),
    }
    .encode_to_vec();
    if bytes.len() > MAX_VM_DISKS_FILE_BYTES {
        return Err(Error::InvalidInput("the disk list is too large".into()));
    }
    Ok(bytes)
}

/// The disks of `/config/disks`. Only the bytes [`encode_disks`] writes are
/// accepted: other spellings of the same message, unknown fields included, are
/// an error.
pub fn decode_disks(bytes: &[u8]) -> Result<Vec<VmDiskInfo>> {
    if bytes.len() > MAX_VM_DISKS_FILE_BYTES {
        return Err(bad("the disk list is larger than a snapshot may hold"));
    }
    let decoded = pb::VmDisks::decode(bytes).map_err(|_| bad("the disk list does not parse"))?;
    if decoded.disks.len() > MAX_VM_DISKS {
        return Err(bad(format!("a VM has more than {MAX_VM_DISKS} disks")));
    }
    let disks = decoded
        .disks
        .iter()
        .map(VmDiskInfo::from_pb)
        .collect::<Result<Vec<_>>>()?;
    if !unique_names(&disks) {
        return Err(bad("a disk name is used twice"));
    }
    if decoded.encode_to_vec() != bytes {
        return Err(bad("the disk list is not in canonical form"));
    }
    Ok(disks)
}

/// Checks the manifest of a VM snapshot: one path, `/disks`, a `proxmox-vm`
/// source and its metadata.
pub fn check_manifest(snapshot: &pb::Snapshot) -> Result<VmMeta> {
    if snapshot.paths.len() != 1
        || snapshot.paths.first().map(Vec::as_slice) != VM_PATHS.first().copied()
    {
        return Err(bad("a VM snapshot has the one path /disks"));
    }
    let (key, meta) = source::decode(snapshot.source.as_ref())?;
    if key.kind() != SourceType::ProxmoxVm {
        return Err(bad("the snapshot is not of a virtual machine"));
    }
    VmMeta::from_meta(&meta)
}

fn is_dir(node: &pb::Node) -> bool {
    node.r#type == pb::NodeType::Dir as i32
}

fn is_file(node: &pb::Node) -> bool {
    node.r#type == pb::NodeType::File as i32
}

/// The top of a VM snapshot is the directories `config` and `disks` and
/// nothing else.
pub fn check_top(nodes: &[pb::Node]) -> Result<()> {
    let names: Vec<&[u8]> = nodes
        .iter()
        .filter(|n| is_dir(n))
        .map(|n| n.name.as_slice())
        .collect();
    if nodes.len() != 2
        || names.len() != 2
        || !names.contains(&DISKS_DIR)
        || !names.contains(&CONFIG_DIR)
    {
        return Err(bad("the top of a VM snapshot is /config and /disks"));
    }
    Ok(())
}

/// The files of `/config`.
#[derive(Debug, Clone, Copy)]
pub struct ConfigNodes<'a> {
    pub conf: &'a pb::Node,
    pub firewall: Option<&'a pb::Node>,
    pub disks: &'a pb::Node,
}

/// `/config` holds the files `qemu-server.conf`, `disks` and possibly
/// `qemu-server.fw`, each within its limit, and nothing else.
pub fn check_config_dir(nodes: &[pb::Node]) -> Result<ConfigNodes<'_>> {
    let (mut conf, mut fw, mut disks) = (None, None, None);
    for node in nodes {
        let (slot, max) = match node.name.as_slice() {
            CONFIG_FILE => (&mut conf, MAX_VM_CONFIG_BYTES),
            FIREWALL_FILE => (&mut fw, MAX_VM_CONFIG_BYTES),
            DISKS_FILE => (&mut disks, MAX_VM_DISKS_FILE_BYTES),
            _ => {
                return Err(bad(
                    "/config holds something other than qemu-server.conf, qemu-server.fw and disks",
                ));
            }
        };
        if !is_file(node) || slot.is_some() {
            return Err(bad("the files of /config are single regular files"));
        }
        if node.size > max as u64 {
            return Err(bad(format!("a file of /config is larger than {max} bytes")));
        }
        *slot = Some(node);
    }
    Ok(ConfigNodes {
        conf: conf.ok_or_else(|| bad("the snapshot has no /config/qemu-server.conf"))?,
        firewall: fw,
        disks: disks.ok_or_else(|| bad("the snapshot has no /config/disks"))?,
    })
}

/// A writer that refuses to hold more than a file of `/config` can be.
struct Capped {
    out: Vec<u8>,
    max: usize,
}

impl Write for Capped {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.out.len().saturating_add(buf.len()) > self.max {
            return Err(std::io::Error::other("file is too large"));
        }
        self.out.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

async fn read_file<S: BlobStore>(
    reader: &mut Reader<S>,
    id: &BlobId,
    path: &[u8],
    node: &pb::Node,
    max: usize,
) -> Result<Vec<u8>> {
    let mut out = Capped {
        out: Vec::new(),
        max,
    };
    reader
        .dump_file(id, path, &mut out)
        .await
        .map_err(|e| match e {
            Error::Io(e) => bad(format!("{}: {e}", String::from_utf8_lossy(path))),
            e => e,
        })?;
    if out.out.len() as u64 != node.size {
        return Err(bad("a file of /config does not hold its recorded size"));
    }
    Ok(out.out)
}

async fn read_text<S: BlobStore>(
    reader: &mut Reader<S>,
    id: &BlobId,
    path: &[u8],
    node: &pb::Node,
) -> Result<String> {
    String::from_utf8(read_file(reader, id, path, node, MAX_VM_CONFIG_BYTES).await?)
        .map_err(|_| bad("a configuration file is not UTF-8"))
}

async fn read_disks<S: BlobStore>(
    reader: &mut Reader<S>,
    id: &BlobId,
    node: &pb::Node,
) -> Result<Vec<VmDiskInfo>> {
    let bytes = read_file(reader, id, b"/config/disks", node, MAX_VM_DISKS_FILE_BYTES).await?;
    decode_disks(&bytes)
}

/// The listing of `/config` of a snapshot whose top is checked.
async fn config_dir<S: BlobStore>(reader: &mut Reader<S>, id: &BlobId) -> Result<Vec<pb::Node>> {
    check_top(&reader.list_dir(id, b"/").await?)?;
    reader.list_dir(id, b"/config").await
}

/// The segments of `/disks/{name}`, checked.
async fn disk_layout<S: BlobStore>(
    reader: &mut Reader<S>,
    id: &BlobId,
    name: &str,
) -> Result<ImageLayout> {
    parse_layout(
        &reader
            .list_dir(id, format!("/disks/{name}").as_bytes())
            .await?,
    )
}

/// A VM snapshot, checked, with what the server shows and the agent restores
/// from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmSnapshot {
    pub meta: VmMeta,
    pub config: String,
    pub firewall: Option<String>,
    pub disks: Vec<VmDiskInfo>,
}

impl VmSnapshot {
    /// Checks the manifest, the top, `/config`, and that `/disks` holds
    /// exactly the disks `/config/disks` lists, each as many bytes as it says.
    pub async fn open<S: BlobStore>(reader: &mut Reader<S>, id: &BlobId) -> Result<Self> {
        let manifest = reader.snapshot(id).await?;
        let meta = check_manifest(&manifest)?;
        let entries = config_dir(reader, id).await?;
        let files = check_config_dir(&entries)?;
        let config = read_text(reader, id, b"/config/qemu-server.conf", files.conf).await?;
        let firewall = match files.firewall {
            Some(node) => Some(read_text(reader, id, b"/config/qemu-server.fw", node).await?),
            None => None,
        };
        let disks = read_disks(reader, id, files.disks).await?;
        let dirs = reader.list_dir(id, b"/disks").await?;
        let listed = dirs.len() == disks.len()
            && disks.iter().all(|d| {
                dirs.iter()
                    .any(|n| is_dir(n) && n.name == d.name.as_bytes())
            });
        if !listed {
            return Err(bad("/disks does not hold the disks /config/disks lists"));
        }
        for disk in &disks {
            let layout = disk_layout(reader, id, &disk.name).await?;
            if layout.size != disk.size {
                return Err(bad(format!(
                    "the segments of {} hold {} bytes; the snapshot says the disk has {}",
                    disk.name, layout.size, disk.size
                )));
            }
        }
        Ok(VmSnapshot {
            meta,
            config,
            firewall,
            disks,
        })
    }
}

/// The disk `name` of a VM snapshot, its segments checked against the size
/// `/config/disks` records.
pub async fn load_vm_disk<S: BlobStore>(
    reader: &mut Reader<S>,
    id: &BlobId,
    name: &str,
) -> Result<LoadedImage> {
    if !canonical_disk(name) {
        return Err(Error::InvalidInput(format!(
            "{name:?} is not the canonical name of a disk"
        )));
    }
    let entries = config_dir(reader, id).await?;
    let files = check_config_dir(&entries)?;
    let disks = read_disks(reader, id, files.disks).await?;
    let disk = disks
        .iter()
        .find(|d| d.name == name)
        .ok_or_else(|| bad(format!("the snapshot has no disk {name}")))?;
    let dirs = reader.list_dir(id, b"/disks").await?;
    if !dirs.iter().any(|n| is_dir(n) && n.name == name.as_bytes()) {
        return Err(bad(format!("/disks has no directory {name}")));
    }
    let layout = disk_layout(reader, id, name).await?;
    if layout.size != disk.size {
        return Err(bad(format!(
            "the segments hold {} bytes; the snapshot says the disk has {}",
            layout.size, disk.size
        )));
    }
    Ok(LoadedImage {
        name: name.as_bytes().to_vec(),
        layout,
    })
}

fn bad_record(reason: impl Into<String>) -> Error {
    Error::corrupt("consumer record", reason)
}

const MAX_POLICY_LEN: usize = 256;
const MAX_STORAGE_LEN: usize = 64;
const RECORD_FIELDS: [&str; 9] = [
    "v",
    "key",
    "repository",
    "policy",
    "storage",
    "snapshot",
    "disks",
    "pending",
    "restart",
];

fn valid_policy(policy: &str) -> bool {
    (1..=MAX_POLICY_LEN).contains(&policy.len()) && !policy.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// `[a-z][a-z0-9._-]{0,63}`, the ids of Proxmox VE storages.
fn valid_storage(storage: &str) -> bool {
    let bytes = storage.as_bytes();
    (1..=MAX_STORAGE_LEN).contains(&bytes.len())
        && bytes.first().is_some_and(u8::is_ascii_lowercase)
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

fn json_str(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_default()
}

fn disks_json(disks: &[RecordDisk]) -> String {
    let items: Vec<String> = disks
        .iter()
        .map(|d| {
            format!(
                "{{\"name\":{},\"size\":{},\"table\":\"{}\"}}",
                json_str(&d.name),
                d.size,
                HEXLOWER.encode(&d.table)
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

impl ConsumerRecord {
    /// The canonical JSON of ADR 0009 § Consumer record: the fields in the
    /// order of the ADR, no white space, hex in lower case, `pending` and
    /// `restart` left out when absent. [`ConsumerRecord::parse`] accepts
    /// nothing else.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = format!(
            "{{\"v\":{RECORD_VERSION},\"key\":{},\"repository\":\"{}\",\"policy\":{},\
             \"storage\":{},\"snapshot\":\"{}\",\"disks\":{}",
            json_str(self.key.as_str()),
            HEXLOWER.encode(&self.repository),
            json_str(&self.policy),
            json_str(&self.storage),
            HEXLOWER.encode(&self.snapshot),
            disks_json(&self.disks),
        );
        if let Some(pending) = &self.pending {
            let _ = write!(
                out,
                ",\"pending\":{{\"snapshot\":\"{}\",\"disks\":{}}}",
                HEXLOWER.encode(&pending.snapshot),
                disks_json(&pending.disks)
            );
        }
        if let Some(restart) = self.restart {
            let _ = write!(out, ",\"restart\":\"{}\"", restart.as_str());
        }
        out.push('}');
        out.into_bytes()
    }

    /// Fails on anything but the bytes [`ConsumerRecord::encode`] writes for
    /// a record within the limits: the caller reads the VM in full.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(bad_record(format!(
                "the record is larger than {MAX_RECORD_BYTES} bytes"
            )));
        }
        let value: Value =
            serde_json::from_slice(bytes).map_err(|_| bad_record("the record does not parse"))?;
        let map = value
            .as_object()
            .ok_or_else(|| bad_record("the record is not an object"))?;
        only(map, &RECORD_FIELDS)?;
        if field(map, "v")?.as_u64() != Some(u64::from(RECORD_VERSION)) {
            return Err(bad_record("the record version is not one this build reads"));
        }
        let key = SourceKey::parse(text(map, "key")?)
            .ok()
            .filter(|k| k.kind() == SourceType::ProxmoxVm)
            .ok_or_else(|| bad_record("the key is not a virtual machine instance"))?;
        let policy = text(map, "policy")?;
        let storage = text(map, "storage")?;
        if !valid_policy(policy) || !valid_storage(storage) {
            return Err(bad_record("the policy or the storage is malformed"));
        }
        let pending = match map.get("pending") {
            None => None,
            Some(value) => {
                let pending = value
                    .as_object()
                    .ok_or_else(|| bad_record("pending is not an object"))?;
                only(pending, &["snapshot", "disks"])?;
                Some(PendingVerification {
                    snapshot: hex_field(pending, "snapshot")?,
                    disks: parse_disks(field(pending, "disks")?)?,
                })
            }
        };
        let restart = match map.get("restart") {
            None => None,
            Some(value) => Some(
                value
                    .as_str()
                    .and_then(FullReason::parse)
                    .filter(|code| RESTART_CODES.contains(code))
                    .ok_or_else(|| bad_record("restart is not a code a run writes"))?,
            ),
        };
        let record = ConsumerRecord {
            key,
            repository: hex_field(map, "repository")?,
            policy: policy.to_owned(),
            storage: storage.to_owned(),
            snapshot: hex_field(map, "snapshot")?,
            disks: parse_disks(field(map, "disks")?)?,
            pending,
            restart,
        };
        if record.encode() != bytes {
            return Err(bad_record("the record is not in canonical form"));
        }
        Ok(record)
    }
}

fn only(map: &Map<String, Value>, allowed: &[&str]) -> Result<()> {
    match map.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(name) => Err(bad_record(format!("unknown field {name:?}"))),
        None => Ok(()),
    }
}

fn field<'a>(map: &'a Map<String, Value>, name: &str) -> Result<&'a Value> {
    map.get(name)
        .ok_or_else(|| bad_record(format!("{name} is missing")))
}

fn text<'a>(map: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    field(map, name)?
        .as_str()
        .ok_or_else(|| bad_record(format!("{name} is not a string")))
}

/// Exactly `2 * N` lower-case hex digits.
fn hex_field<const N: usize>(map: &Map<String, Value>, name: &str) -> Result<[u8; N]> {
    HEXLOWER
        .decode(text(map, name)?.as_bytes())
        .ok()
        .and_then(|bytes| <[u8; N]>::try_from(bytes).ok())
        .ok_or_else(|| bad_record(format!("{name} is not {} lower-case hex digits", 2 * N)))
}

fn parse_disks(value: &Value) -> Result<Vec<RecordDisk>> {
    let items = value
        .as_array()
        .ok_or_else(|| bad_record("disks is not a list"))?;
    if items.len() > MAX_VM_DISKS {
        return Err(bad_record(format!("more than {MAX_VM_DISKS} disks")));
    }
    let disks = items
        .iter()
        .map(|item| {
            let map = item
                .as_object()
                .ok_or_else(|| bad_record("a disk is not an object"))?;
            only(map, &["name", "size", "table"])?;
            let name = text(map, "name")?;
            if !canonical_disk(name) {
                return Err(bad_record("a disk name is not a canonical device name"));
            }
            let size = field(map, "size")?
                .as_u64()
                .filter(|&size| size <= MAX_IMAGE_SIZE)
                .ok_or_else(|| bad_record("a disk size is malformed or too large"))?;
            Ok(RecordDisk {
                name: name.to_owned(),
                size,
                table: hex_field(map, "table")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    if disks.iter().map(|d| &d.name).collect::<BTreeSet<_>>().len() != disks.len() {
        return Err(bad_record("a disk name is used twice"));
    }
    Ok(disks)
}
