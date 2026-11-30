//! Backs up a Proxmox VE virtual machine: one image per disk below `/disks`,
//! the configuration below `/config`; see [`crate::vm`] for the layout.
//!
//! A disk is uploaded by [`Writer::vm_disk`] on its own, so that a run holds
//! the chunk table of one disk at a time; [`Writer::backup_vm`] then writes the
//! configuration and the trees around the disks.

use std::collections::BTreeSet;

use super::ct::synthetic;
use super::image::{ParentRead, read_chunks};
use super::{
    BackupOptions, BackupOutcome, BackupProgress, Deadline, Session, Writer, hostname, now,
};
use crate::crypto::BlobId;
use crate::error::{Error, Result};
use crate::image::{FullReason, ImageSource, ReadMode, SEGMENT_CHUNKS, check_shape, segment_nodes};
use crate::pb;
use crate::snapshot::{seal_snapshot, snapshot_object_key};
use crate::source::{self, Meta, SourceKey, SourceType};
use crate::store::{BlobStore, put_named};
use crate::vm::{
    CONFIG_DIR, CONFIG_FILE, ChunkTableRead, CleanSet, DISKS_DIR, DISKS_FILE, FIREWALL_FILE,
    MAX_VM_CONFIG_BYTES, MAX_VM_DISKS, TableDigest, VM_PATHS, VmDiskInfo, VmMeta, encode_disks,
    valid_disk_name,
};

/// What a VM backup records besides the disks.
#[derive(Debug, Clone)]
pub struct VmBackup {
    /// A `proxmox-vm` key.
    pub key: SourceKey,
    pub meta: VmMeta,
    /// Meta of the source the caller adds (`vmid`, `name`); no `vm_` key.
    pub source_meta: Meta,
    /// `qemu-server.conf` as vzdump passed it.
    pub config: String,
    pub firewall: Option<String>,
}

/// The snapshot an incremental disk builds on. The table is read once, in
/// order; the data of its chunks is not at hand, so a chunk that is only partly
/// dirty is [`Error::PartialChunk`].
pub struct VmDiskParent<'a> {
    pub snapshot_id: BlobId,
    pub table: &'a mut dyn ChunkTableRead,
}

/// An uploaded disk whose snapshot is not written yet. It holds the digest of
/// the chunk table and the clean chunks, not the table.
#[derive(Debug)]
pub struct VmDiskOutcome {
    /// The caller sets `verification` here before [`Writer::backup_vm`].
    pub info: VmDiskInfo,
    /// [`TableDigest`] of the chunk table of the disk as written.
    pub digest: [u8; 32],
    /// Chunks taken from the table of the parent with no dirty byte in them.
    pub clean: CleanSet,
    parent: Option<BlobId>,
    node: pb::Node,
    refs: BTreeSet<BlobId>,
    stats: pb::SnapshotStats,
    held: u64,
    held_bytes: u64,
}

/// A VM whose data is uploaded and whose snapshot is not written yet. The
/// snapshot is written only by [`PendingVm::commit`]; dropping it writes none.
#[derive(Debug)]
pub struct PendingVm {
    snapshot: pb::Snapshot,
    deadline: Option<Deadline>,
    root_tree: BlobId,
    time: pb::Timestamp,
    stats: pb::SnapshotStats,
    disks: Vec<VmDiskInfo>,
    sealed: Option<(BlobId, Vec<u8>)>,
}

impl PendingVm {
    pub fn stats(&self) -> &pb::SnapshotStats {
        &self.stats
    }

    /// The disks as `/config/disks` will list them.
    pub fn disks(&self) -> &[VmDiskInfo] {
        &self.disks
    }

    /// Encrypts the snapshot now and returns the id [`PendingVm::commit`] will
    /// give it, so that a caller can name it in what it must write first.
    /// Nothing is stored; sealing twice returns the same id.
    pub fn seal<S: BlobStore>(&mut self, writer: &mut Writer<S>) -> Result<BlobId> {
        if let Some((id, _)) = &self.sealed {
            return Ok(*id);
        }
        let (id, bytes) = seal_snapshot(
            &self.snapshot,
            &writer.keys.hpke_public,
            &writer.keys.repo_id,
            &mut writer.entropy,
        )?;
        self.sealed = Some((id, bytes));
        Ok(id)
    }

    pub async fn commit<S: BlobStore>(mut self, writer: &mut Writer<S>) -> Result<BackupOutcome> {
        Deadline::check(self.deadline)?;
        let snapshot_id = match self.sealed.take() {
            Some((id, bytes)) => {
                put_named(&writer.store, &snapshot_object_key(&id), bytes).await?;
                id
            }
            None => writer.put_snapshot(&self.snapshot).await?,
        };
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

fn check_config(name: &str, text: &str) -> Result<()> {
    if text.len() > MAX_VM_CONFIG_BYTES {
        return Err(Error::InvalidInput(format!(
            "{name} is larger than {MAX_VM_CONFIG_BYTES} bytes"
        )));
    }
    Ok(())
}

fn add_stats(total: &mut pb::SnapshotStats, part: &pb::SnapshotStats) {
    total.files_new += part.files_new;
    total.files_changed += part.files_changed;
    total.files_unchanged += part.files_unchanged;
    total.dirs += part.dirs;
    total.bytes_total += part.bytes_total;
    total.bytes_read += part.bytes_read;
    total.bytes_added += part.bytes_added;
}

impl<S: BlobStore> Writer<S> {
    /// Uploads the disk `name` of a VM: the data, the segments of its image
    /// and the trees under them. A failing source, a partly dirty chunk with
    /// no data of the parent, or `options.cancel` uploads what was read, writes
    /// no snapshot and returns the error.
    pub async fn vm_disk<I: ImageSource>(
        &mut self,
        name: &str,
        source: &mut I,
        mut parent: Option<VmDiskParent<'_>>,
        full_reason: Option<FullReason>,
        mut options: BackupOptions<'_>,
        progress: &dyn Fn(&BackupProgress),
    ) -> Result<VmDiskOutcome> {
        if !valid_disk_name(name) {
            return Err(Error::InvalidInput(format!(
                "{name:?} is not the canonical name of a disk"
            )));
        }
        if options.parent.is_some() || options.source.is_some() {
            return Err(Error::InvalidInput(
                "a disk backup takes no parent snapshot and no source of its own".into(),
            ));
        }
        let size = source.size();
        let chunk_count = check_shape(size, SEGMENT_CHUNKS)?;
        if let Some(p) = &parent {
            if p.table.len() != chunk_count || p.table.disk_size().is_some_and(|s| s != size) {
                return Err(Error::InvalidInput(
                    "the parent chunk table does not match the size of the disk".into(),
                ));
            }
            if !source.has_dirty() {
                return Err(Error::InvalidInput(
                    "an incremental disk backup needs a source with dirty ranges".into(),
                ));
            }
        }
        let started = options.time.unwrap_or_else(now);
        let path = format!("/disks/{name}").into_bytes();

        let mut run = Session::new(self, progress);
        run.apply(&mut options);
        let parent_read = parent.as_mut().map(|p| ParentRead {
            table: &mut *p.table,
            chunks: None,
        });
        let read = read_chunks(&mut run, source, parent_read, size, chunk_count, &path).await;
        let read = match read.and_then(|read| source.finish().map(|()| read)) {
            Ok(read) => read,
            Err(e) => {
                run.wind_down().await?;
                return Err(e);
            }
        };

        let mut digest = TableDigest::new(size);
        for chunk in &read.chunks {
            digest.push(chunk);
        }
        let digest = digest.finish();
        let mut segments = segment_nodes(size, &read.chunks, SEGMENT_CHUNKS)?;
        drop(read.chunks);
        for segment in &mut segments {
            segment.mode = 0o600;
            segment.mtime = Some(started);
        }
        run.cur_read = 0;
        if parent.is_some() {
            run.stats.files_changed = 1;
        } else {
            run.stats.files_new = 1;
        }
        run.stats.bytes_total = size;
        run.files_done = 1;
        run.report(false, &path);
        let mut node = synthetic(name.as_bytes(), pb::NodeType::Dir, 0o700, started);
        node.subtrees = run.write_tree(segments).await?;
        run.wind_down().await?;

        let (read_mode, full_reason) = if parent.is_some() {
            (ReadMode::Incremental, None)
        } else {
            (ReadMode::Full, full_reason)
        };
        Ok(VmDiskOutcome {
            info: VmDiskInfo {
                name: name.to_owned(),
                size,
                read_mode,
                full_reason,
                bytes_read: run.stats.bytes_read,
                bytes_new: run.stats.bytes_added,
                verification: None,
            },
            digest,
            clean: read.clean,
            parent: parent.as_ref().map(|p| p.snapshot_id),
            node,
            refs: std::mem::take(&mut run.refs),
            stats: run.stats,
            held: run.held,
            held_bytes: run.held_bytes,
        })
    }

    /// Writes the configuration and the trees of a VM whose `disks` are
    /// uploaded, and prepares the snapshot. Every incremental disk must build
    /// on the same parent snapshot, which becomes the parent of the snapshot.
    pub async fn backup_vm(
        &mut self,
        vm: VmBackup,
        disks: Vec<VmDiskOutcome>,
        mut options: BackupOptions<'_>,
        progress: &dyn Fn(&BackupProgress),
    ) -> Result<PendingVm> {
        if vm.key.kind() != SourceType::ProxmoxVm {
            return Err(Error::InvalidInput(
                "a VM backup has a proxmox-vm source key".into(),
            ));
        }
        if options.source.is_some() || options.parent.is_some() {
            return Err(Error::InvalidInput(
                "a VM backup takes its source from VmBackup and no parent snapshot".into(),
            ));
        }
        check_config("qemu-server.conf", &vm.config)?;
        if let Some(fw) = &vm.firewall {
            check_config("qemu-server.fw", fw)?;
        }
        if disks.len() > MAX_VM_DISKS {
            return Err(Error::InvalidInput(format!(
                "a VM has at most {MAX_VM_DISKS} disks"
            )));
        }
        let mut parent_id: Option<BlobId> = None;
        for disk in &disks {
            if disk.parent.is_some() != (disk.info.read_mode == ReadMode::Incremental) {
                return Err(Error::InvalidInput(format!(
                    "the read mode of {} does not match its parent",
                    disk.info.name
                )));
            }
            match (parent_id, disk.parent) {
                (Some(known), Some(p)) if known != p => {
                    return Err(Error::InvalidInput(
                        "the incremental disks of a VM build on different snapshots".into(),
                    ));
                }
                (_, Some(p)) => parent_id = Some(p),
                _ => {}
            }
        }
        let infos: Vec<VmDiskInfo> = disks.iter().map(|d| d.info.clone()).collect();
        let disks_file = encode_disks(&infos)?;
        let mut meta = vm.source_meta.clone();
        for (key, value) in vm.meta.to_meta()? {
            if meta.insert(key.clone(), value).is_some() {
                return Err(Error::InvalidInput(format!(
                    "the source meta of a VM may not set {key}"
                )));
            }
        }
        let recorded = source::encode(&vm.key, &meta)?;
        let started = options.time.unwrap_or_else(now);

        let mut run = Session::new(self, progress);
        run.apply(&mut options);
        let (mut below, mut below_bytes) = (0, 0);
        for disk in &disks {
            run.refs.extend(disk.refs.iter().copied());
            add_stats(&mut run.stats, &disk.stats);
            below = u64::max(below, disk.held);
            below_bytes = u64::max(below_bytes, disk.held_bytes);
        }
        run.stats.dirs += 2 + disks.len() as u64;

        let mut files = vec![
            run.config_file(CONFIG_FILE, vm.config.as_bytes(), started)
                .await?,
            run.config_file(DISKS_FILE, &disks_file, started).await?,
        ];
        if let Some(fw) = &vm.firewall {
            files.push(
                run.config_file(FIREWALL_FILE, fw.as_bytes(), started)
                    .await?,
            );
        }
        files.sort_by(|a, b| a.name.cmp(&b.name));
        let mut config = synthetic(CONFIG_DIR, pb::NodeType::Dir, 0o700, started);
        config.subtrees = run.write_tree(files).await?;
        let config_held = std::mem::take(&mut run.held);
        let config_held_bytes = std::mem::take(&mut run.held_bytes);

        run.held = below;
        run.held_bytes = below_bytes;
        let mut nodes: Vec<pb::Node> = disks.into_iter().map(|d| d.node).collect();
        nodes.sort_by(|a, b| a.name.cmp(&b.name));
        let mut disk_dir = synthetic(DISKS_DIR, pb::NodeType::Dir, 0o700, started);
        disk_dir.subtrees = run.write_tree(nodes).await?;
        run.held = u64::max(run.held, config_held);
        run.held_bytes = u64::max(run.held_bytes, config_held_bytes);
        let root_tree = run.write_root(vec![config, disk_dir]).await?;
        run.wind_down().await?;

        let stats = run.stats;
        let snapshot = pb::Snapshot {
            time: Some(started),
            hostname: options.hostname.unwrap_or_else(hostname),
            paths: VM_PATHS.iter().map(|p| p.to_vec()).collect(),
            tags: options.tags,
            parent: parent_id.map(|p| p.to_vec()).unwrap_or_default(),
            root_tree: root_tree.to_vec(),
            stats: Some(stats),
            index_refs: run.refs.iter().map(|r| r.to_vec()).collect(),
            agent_id: options.agent_id.unwrap_or_default(),
            source: recorded,
            program_version: format!("lodestore-format {}", env!("CARGO_PKG_VERSION")),
            ..Default::default()
        };
        Ok(PendingVm {
            snapshot,
            deadline: options.deadline,
            root_tree,
            time: started,
            stats,
            disks: infos,
            sealed: None,
        })
    }
}
