//! The steps of one Proxmox VE virtual machine job as a state machine
//! without I/O (ADR 0009, "Commit point" and "Decision under the lock").
//!
//! The agent executes the [`VmAction`]s it returns and reports a failed one
//! with [`VmRun::failed`]; the differential model executes the same actions on
//! its own world. Neither has an order of steps of its own, so the order that
//! keeps a bitmap equal to the changes since the parent lives here only.

use std::collections::BTreeMap;

use crate::crypto::{BlobId, RepoId};
use crate::image::FullReason;
use crate::source::SourceKey;
use crate::vm::{self, ConsumerRecord, MAX_VM_DISKS, RecordDisk};
use crate::vm_binding::{
    BitmapState, CompareResult, JobBinding, ParentAnswer, PreDecision, PreInput, RecordRead,
    VmBitmapMode, VmReadPlan, decide_vm_post, decide_vm_pre, record_after_backup,
    record_after_failure, record_after_verification,
};

/// The PVE storage an ordinary job writes through.
pub const STORE_ORDINARY: &str = "lodestore";
/// The PVE storage of a verification read, with a bitmap of its own.
pub const STORE_VERIFY: &str = "lodestore-verify";

/// What the server asked the agent to run, owned for the length of the job.
#[derive(Debug, Clone)]
pub struct VmJob {
    pub id: String,
    pub key: SourceKey,
    pub repository: RepoId,
    pub policy: String,
    pub storage: String,
    pub verification: bool,
}

impl VmJob {
    pub fn binding(&self) -> JobBinding<'_> {
        JobBinding {
            key: &self.key,
            repository: &self.repository,
            policy: &self.policy,
            storage: &self.storage,
            verification: self.verification,
        }
    }
}

/// The chunk tables to request from the server before vzdump starts: the
/// consumer X and, when a verification read is pending, F, each with the disks
/// of the record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fetch {
    pub parent: Option<(BlobId, Vec<String>)>,
    pub verification: Option<(BlobId, Vec<String>)>,
}

/// What the agent saw of a disk before the backup access was set up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskFacts {
    pub shared: bool,
    pub bitmap: BitmapState,
}

#[derive(Debug, Clone)]
pub struct OpenInput {
    pub storeid: String,
    /// The PVE device name and `block-node-size` of each disk, in the order of PVE.
    pub devices: Vec<(String, u64)>,
    /// The bytes of the record read now, under the lock of vzdump.
    pub record_now: Option<Vec<u8>>,
    pub vm_running: bool,
    /// By canonical name; a disk without facts is read in full.
    pub disks: BTreeMap<String, DiskFacts>,
}

#[derive(Debug, Clone)]
pub struct VolumeInput {
    pub device: String,
    pub bitmap_mode: Option<VmBitmapMode>,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskDone {
    /// The digest of the chunk table of the disk the snapshot holds.
    pub digest: [u8; 32],
    pub incremental: bool,
    pub compare: Option<CompareResult>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskFailure {
    /// A chunk was dirty in part.
    PartialChunk,
    /// A chunk of the parent is outside its table.
    ParentChunkMissing,
    Read,
}

impl DiskFailure {
    fn restart(self) -> FullReason {
        match self {
            DiskFailure::PartialChunk => FullReason::UnalignedDirty,
            DiskFailure::ParentChunkMissing => FullReason::ParentUnverified,
            DiskFailure::Read => FullReason::StateUnreadable,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum VmAction {
    /// Make the snapshot visible in the repository.
    Commit,
    /// Add `lodestore-consumer-{snapshot}` to the node of every disk.
    AddMarkers {
        snapshot: BlobId,
    },
    /// Add `lodestore-pending-{snapshot}` to the node of every disk.
    AddPendingMarkers {
        snapshot: BlobId,
    },
    /// Write the record if the file still holds `expected`.
    WriteRecord {
        expected: Option<Vec<u8>>,
        record: ConsumerRecord,
    },
    /// Remove every consumer marker but `keep`, and every verification marker.
    DropMarkers {
        keep: BlobId,
    },
    ReplyOk,
    ReplyError,
    /// Drop what was written locally; nothing was committed.
    Discard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunRefusal {
    WrongStorage,
    BadVolume,
    BadRequest,
}

impl RunRefusal {
    pub fn code(self) -> &'static str {
        match self {
            RunRefusal::WrongStorage => "wrong_storage",
            RunRefusal::BadVolume => "bad_volume",
            RunRefusal::BadRequest => "bad_request",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobVerdict {
    Succeeded,
    Warnings(&'static str),
    Failed(&'static str),
}

/// What `/config/disks` holds for a disk of the snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskInfo {
    pub name: String,
    pub plan: VmReadPlan,
    pub verification: Option<CompareResult>,
    /// The verification read the result belongs to.
    pub verification_snapshot: Option<BlobId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Started,
    Parents,
    Opened,
    Data,
    Finishing,
    Done,
}

struct DiskRun {
    name: String,
    facts: DiskFacts,
    pre: PreDecision,
    plan: Option<VmReadPlan>,
    /// The mode of the bitmap PVE reported at `data`.
    mode: Option<VmBitmapMode>,
    volume_size: u64,
    done: Option<([u8; 32], Option<CompareResult>)>,
}

struct Finishing {
    expected: Option<Vec<u8>>,
    /// What the run writes; `None` when a verification read finds no record of its own.
    record: Option<ConsumerRecord>,
    /// What it writes when the markers could not be set.
    marker_failed: Option<ConsumerRecord>,
}

pub struct VmRun {
    job: VmJob,
    state: State,
    record_bytes: Option<Vec<u8>>,
    record: RecordRead,
    parent: ParentAnswer,
    verification: ParentAnswer,
    opened_bytes: Option<Vec<u8>>,
    record_changed: bool,
    disks: Vec<DiskRun>,
    committed: bool,
    finishing: Option<Finishing>,
}

fn names(disks: &[RecordDisk]) -> Vec<String> {
    disks.iter().map(|d| d.name.clone()).collect()
}

impl VmRun {
    /// Starts a job with the record as read before vzdump, and says which chunk
    /// tables to request. A record of another consumer, one with `restart` set
    /// and a verification job request nothing: they read in full anyway.
    pub fn start(job: VmJob, record_bytes: Option<Vec<u8>>, record: RecordRead) -> (VmRun, Fetch) {
        let fetch = match &record {
            RecordRead::Found(r)
                if !job.verification
                    && r.restart.is_none()
                    && r.key == job.key
                    && r.repository == job.repository
                    && r.policy == job.policy
                    && r.storage == job.storage =>
            {
                Fetch {
                    parent: Some((r.snapshot, names(&r.disks))),
                    verification: r.pending.as_ref().map(|p| (p.snapshot, names(&p.disks))),
                }
            }
            _ => Fetch::default(),
        };
        let run = VmRun {
            job,
            state: State::Started,
            record_bytes,
            record,
            parent: ParentAnswer::NotAsked,
            verification: ParentAnswer::NotAsked,
            opened_bytes: None,
            record_changed: false,
            disks: Vec::new(),
            committed: false,
            finishing: None,
        };
        (run, fetch)
    }

    fn storeid(&self) -> &'static str {
        if self.job.verification {
            STORE_VERIFY
        } else {
            STORE_ORDINARY
        }
    }

    /// Takes the answers of the server and returns the storage vzdump is given.
    pub fn parents(&mut self, parent: ParentAnswer, verification: ParentAnswer) -> &'static str {
        if self.state == State::Started {
            self.parent = parent;
            self.verification = verification;
            self.state = State::Parents;
        }
        self.storeid()
    }

    fn refuse(&mut self, refusal: RunRefusal) -> RunRefusal {
        self.state = State::Done;
        refusal
    }

    /// The record the run may build on: the one read before vzdump, unless the
    /// lock showed another.
    fn write_base(&self) -> RecordRead {
        if self.record_changed {
            RecordRead::Unreadable
        } else {
            self.record.clone()
        }
    }

    /// The decision per disk, by canonical name, as the answer to PVE:
    /// `use` or `new`; a disk without a bitmap and a verification job get none.
    pub fn open(&mut self, input: OpenInput) -> Result<BTreeMap<String, &'static str>, RunRefusal> {
        if !matches!(self.state, State::Started | State::Parents) {
            return Err(self.refuse(RunRefusal::BadRequest));
        }
        if input.storeid != self.storeid() {
            return Err(self.refuse(RunRefusal::WrongStorage));
        }
        if input.devices.len() > MAX_VM_DISKS {
            return Err(self.refuse(RunRefusal::BadVolume));
        }
        let mut sizes: Vec<(String, u64)> = Vec::new();
        for (device, size) in &input.devices {
            match vm::device_from_pve(device) {
                Some(name) if !sizes.iter().any(|(n, _)| *n == name) => sizes.push((name, *size)),
                _ => return Err(self.refuse(RunRefusal::BadVolume)),
            }
        }
        self.record_changed = input.record_now != self.record_bytes;
        let mut answers = BTreeMap::new();
        let mut disks = Vec::new();
        for (name, size) in sizes {
            let facts = input.disks.get(&name).copied().unwrap_or(DiskFacts {
                shared: true,
                bitmap: BitmapState::Unreadable,
            });
            let pre = decide_vm_pre(&PreInput {
                disk: &name,
                query_size: size,
                vm_running: input.vm_running,
                shared: facts.shared,
                bitmap: facts.bitmap,
                record_changed: self.record_changed,
                job: self.job.binding(),
                record: &self.record,
                parent: &self.parent,
            });
            if let Some(answer) = pre.answer(&name) {
                answers.insert(name.clone(), answer);
            }
            disks.push(DiskRun {
                name,
                facts,
                pre,
                plan: None,
                mode: None,
                volume_size: 0,
                done: None,
            });
        }
        self.opened_bytes = input.record_now;
        self.disks = disks;
        self.state = State::Opened;
        Ok(answers)
    }

    /// The plan of every disk, in the order of `open`, once PVE has answered
    /// with the mode of the bitmaps.
    pub fn data(
        &mut self,
        volumes: Vec<VolumeInput>,
        stop_mode: bool,
    ) -> Result<Vec<(String, VmReadPlan)>, RunRefusal> {
        if self.state != State::Opened {
            return Err(self.refuse(RunRefusal::BadRequest));
        }
        let mut given: BTreeMap<String, &VolumeInput> = BTreeMap::new();
        for volume in &volumes {
            let name = vm::device_from_pve(&volume.device);
            if name.is_none_or(|n| given.insert(n, volume).is_some()) {
                return Err(self.refuse(RunRefusal::BadVolume));
            }
        }
        if given.len() != self.disks.len()
            || self.disks.iter().any(|d| !given.contains_key(&d.name))
        {
            return Err(self.refuse(RunRefusal::BadVolume));
        }
        let mut plans = Vec::with_capacity(self.disks.len());
        for disk in &mut self.disks {
            let volume = given[&disk.name];
            let plan = decide_vm_post(&disk.pre, volume.bitmap_mode, volume.size, stop_mode);
            disk.plan = Some(plan);
            disk.mode = volume.bitmap_mode;
            disk.volume_size = volume.size;
            plans.push((disk.name.clone(), plan));
        }
        self.state = State::Data;
        Ok(plans)
    }

    /// The disks the provider answered `new` for, by canonical name. Proxmox VE
    /// drops their main bitmap and starts another one when the access is set
    /// up. A marker or record that vouched for the dropped bitmap must not
    /// outlive it, so the executor removes every marker of these disks' nodes
    /// after `open` and before the access is set up.
    pub fn recreated(&self) -> Vec<String> {
        self.disks
            .iter()
            .filter(|d| d.pre.answer(&d.name) == Some("new"))
            .map(|d| d.name.clone())
            .collect()
    }

    /// The disks the provider answered `use` for and PVE gave a new bitmap
    /// anyway (`missing-recreated`), known once `data` has the modes. The
    /// executor removes their markers before it reads, as for
    /// [`VmRun::recreated`], and a run that ends without a commit leaves
    /// `restart` in the record for them.
    pub fn recreated_anyway(&self) -> Vec<String> {
        self.disks
            .iter()
            .filter(|d| {
                matches!(d.pre, PreDecision::Use { .. }) && d.mode == Some(VmBitmapMode::New)
            })
            .map(|d| d.name.clone())
            .collect()
    }

    /// The `restart` of a run that ends without a commit because a bitmap may
    /// no longer hold the changes since the consumer: between `open` and
    /// `data` PVE may have replaced one the provider answered `use` for, and
    /// after `data` such a replacement is known.
    fn replaced_bitmaps(&self) -> Option<FullReason> {
        match self.state {
            State::Opened
                if self
                    .disks
                    .iter()
                    .any(|d| matches!(d.pre, PreDecision::Use { .. })) =>
            {
                Some(FullReason::StateUnreadable)
            }
            State::Data | State::Finishing if !self.recreated_anyway().is_empty() => {
                Some(FullReason::BitmapRecreated)
            }
            _ => None,
        }
    }

    /// The record of a run that ends without a commit: `restart` of a failed
    /// increment, else that of a replaced bitmap; nothing when neither applies
    /// or there is no record to carry it.
    fn restart_record(&self, restart: Option<FullReason>) -> Option<VmAction> {
        let restart = restart.or_else(|| self.replaced_bitmaps())?;
        let record = record_after_failure(&self.write_base(), restart)?;
        Some(VmAction::WriteRecord {
            expected: self.opened_bytes.clone(),
            record,
        })
    }

    fn disk(&self, name: &str) -> Option<&DiskRun> {
        self.disks.iter().find(|d| d.name == name)
    }

    /// The record names a verification read of this disk and this run is not
    /// working on a stale copy of it.
    fn pending_disk(&self, name: &str) -> Option<&RecordDisk> {
        match &self.record {
            RecordRead::Found(r) if !self.record_changed => {
                r.pending.as_ref()?.disks.iter().find(|d| d.name == name)
            }
            _ => None,
        }
    }

    /// Whether the executor should compare the verification read with the
    /// increment of this disk: the disk is an increment, the server vouched for
    /// the table of F the record names, and the marker of F is still on the node
    /// (a rollback to a saved state removes it, R2-02).
    pub fn compare_wanted(&self, name: &str) -> bool {
        let Some(disk) = self.disk(name) else {
            return false;
        };
        let Some(pending) = self.pending_disk(name) else {
            return false;
        };
        let vouched = matches!(
            &self.verification,
            ParentAnswer::Ok { disks }
                if disks.get(name).is_some_and(|d| d.digest == pending.table && d.size == pending.size)
        );
        vouched
            && matches!(disk.plan, Some(VmReadPlan::Incremental { .. }))
            && matches!(
                disk.facts.bitmap,
                BitmapState::Seen {
                    pending_marker: true,
                    ..
                }
            )
    }

    /// A disk is read. `None` when the run goes on; the actions of a failure
    /// when what the executor reports contradicts the plan.
    pub fn disk_done(&mut self, name: &str, done: DiskDone) -> Option<Vec<VmAction>> {
        let consistent = self.state == State::Data
            && self.disk(name).is_some_and(|d| {
                d.done.is_none()
                    && match d.plan {
                        Some(VmReadPlan::Incremental { .. }) => done.incremental,
                        Some(VmReadPlan::Full(_)) => !done.incremental,
                        _ => false,
                    }
            });
        if !consistent {
            return Some(self.disk_failed(name, DiskFailure::Read));
        }
        let verification = self.pending_disk(name).map(|_| {
            if self.compare_wanted(name) {
                done.compare.unwrap_or(CompareResult::Inconclusive)
            } else {
                CompareResult::Inconclusive
            }
        });
        if let Some(disk) = self.disks.iter_mut().find(|d| d.name == name) {
            disk.done = Some((done.digest, verification));
        }
        None
    }

    /// A disk could not be read. An increment, and a disk PVE reuses although
    /// it cannot be read in full, leave `restart` in the record so that the
    /// next run does not fail the same way (R11), and so does a bitmap PVE
    /// replaced; the run ends in an error.
    pub fn disk_failed(&mut self, name: &str, failure: DiskFailure) -> Vec<VmAction> {
        if matches!(self.state, State::Finishing | State::Done) {
            return Vec::new();
        }
        let restart = match self.disk(name).and_then(|d| d.plan) {
            Some(VmReadPlan::FailRestart(reason)) => Some(reason),
            Some(VmReadPlan::Incremental { .. }) => Some(failure.restart()),
            _ => None,
        };
        let mut actions: Vec<VmAction> = self.restart_record(restart).into_iter().collect();
        self.state = State::Done;
        actions.push(VmAction::ReplyError);
        actions
    }

    /// The job stops without the end of the provider, on a cancel or at the
    /// time limit: what a failure leaves in the record.
    pub fn abandon(&mut self) -> Vec<VmAction> {
        if matches!(self.state, State::Finishing | State::Done) {
            return Vec::new();
        }
        let actions = self.restart_record(None).into_iter().collect();
        self.state = State::Done;
        actions
    }

    fn mismatch(&self) -> bool {
        self.disks
            .iter()
            .any(|d| matches!(d.done, Some((_, Some(CompareResult::Mismatch { .. })))))
    }

    /// The end of the job on the side of the provider. On success the actions
    /// come in the order that is the commit point: `Commit`, the markers, the
    /// record, `DropMarkers`, and only then `ReplyOk`.
    pub fn finish(
        &mut self,
        success: bool,
        snapshot: Option<BlobId>,
        record_now: Option<Vec<u8>>,
    ) -> Vec<VmAction> {
        if self.state == State::Finishing {
            return Vec::new();
        }
        let ready = success
            && self.state == State::Data
            && record_now == self.opened_bytes
            && self.disks.iter().all(|d| d.done.is_some());
        let Some(snapshot) = snapshot.filter(|_| ready) else {
            let write = self.restart_record(None);
            self.state = State::Done;
            let reply = if success {
                VmAction::ReplyError
            } else {
                VmAction::ReplyOk
            };
            return [VmAction::Discard]
                .into_iter()
                .chain(write)
                .chain([reply])
                .collect();
        };
        let disks: Vec<RecordDisk> = self
            .disks
            .iter()
            .filter_map(|d| {
                d.done.as_ref().map(|(digest, _)| RecordDisk {
                    name: d.name.clone(),
                    size: d.volume_size,
                    table: *digest,
                })
            })
            .collect();
        let expected = self.opened_bytes.clone();
        let write = |record: &ConsumerRecord| VmAction::WriteRecord {
            expected: expected.clone(),
            record: record.clone(),
        };
        let mut actions = vec![VmAction::Commit];
        let finishing = if self.job.verification {
            actions.push(VmAction::AddPendingMarkers { snapshot });
            let record =
                record_after_verification(&self.write_base(), self.job.binding(), snapshot, disks);
            actions.extend(record.as_ref().map(write));
            Finishing {
                expected: expected.clone(),
                marker_failed: record.clone(),
                record,
            }
        } else {
            let mismatch = self.mismatch();
            let record = record_after_backup(self.job.binding(), snapshot, disks, mismatch);
            let mut marker_failed = record.clone();
            marker_failed.restart = Some(if mismatch {
                FullReason::ParentUnreliable
            } else {
                FullReason::StateUnreadable
            });
            actions.push(VmAction::AddMarkers { snapshot });
            actions.push(write(&record));
            actions.push(VmAction::DropMarkers { keep: snapshot });
            Finishing {
                expected: expected.clone(),
                record: Some(record),
                marker_failed: Some(marker_failed),
            }
        };
        actions.push(VmAction::ReplyOk);
        self.committed = true;
        self.finishing = Some(finishing);
        self.state = State::Finishing;
        actions
    }

    /// An action did not succeed. What this returns replaces the rest of the
    /// actions the executor still had.
    pub fn failed(&mut self, action: &VmAction) -> Vec<VmAction> {
        let write = |expected: &Option<Vec<u8>>, record: Option<&ConsumerRecord>| {
            record.map(|record| VmAction::WriteRecord {
                expected: expected.clone(),
                record: record.clone(),
            })
        };
        match action {
            VmAction::Commit => {
                self.committed = false;
                self.restart_record(None)
                    .into_iter()
                    .chain([VmAction::ReplyError])
                    .collect()
            }
            VmAction::AddMarkers { .. } => match &self.finishing {
                Some(f) => write(&f.expected, f.marker_failed.as_ref())
                    .into_iter()
                    .chain([VmAction::ReplyOk])
                    .collect(),
                None => vec![VmAction::ReplyError],
            },
            VmAction::AddPendingMarkers { .. } => match &self.finishing {
                Some(f) => write(&f.expected, f.record.as_ref())
                    .into_iter()
                    .chain([VmAction::ReplyOk])
                    .collect(),
                None => vec![VmAction::ReplyError],
            },
            VmAction::WriteRecord { .. } => vec![VmAction::ReplyError],
            VmAction::DropMarkers { .. } => vec![VmAction::ReplyOk],
            VmAction::ReplyOk | VmAction::ReplyError | VmAction::Discard => Vec::new(),
        }
    }

    /// The verdict of the job once vzdump has exited.
    pub fn exit(&self, vzdump_ok: bool) -> JobVerdict {
        match (self.committed, vzdump_ok) {
            (true, true) => JobVerdict::Succeeded,
            (true, false) => JobVerdict::Warnings("vm_vzdump_failed_after_commit"),
            (false, _) => JobVerdict::Failed("vm_not_committed"),
        }
    }

    /// The mode, reason and verification result of each disk, for `/config/disks`.
    pub fn disk_infos(&self) -> Vec<DiskInfo> {
        let pending = match &self.record {
            RecordRead::Found(r) if !self.record_changed => r.pending.as_ref().map(|p| p.snapshot),
            _ => None,
        };
        self.disks
            .iter()
            .filter_map(|d| {
                let verification = d.done.as_ref().and_then(|(_, v)| v.clone());
                Some(DiskInfo {
                    name: d.name.clone(),
                    plan: d.plan?,
                    verification_snapshot: pending.filter(|_| verification.is_some()),
                    verification,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm::RESTART_CODES;

    #[test]
    fn every_restart_a_run_writes_parses() {
        let failures = [
            DiskFailure::PartialChunk,
            DiskFailure::ParentChunkMissing,
            DiskFailure::Read,
        ];
        let others = [
            FullReason::StateUnreadable,
            FullReason::SizeChanged,
            FullReason::ParentUnreliable,
            FullReason::BitmapRecreated,
        ];
        for code in failures.map(DiskFailure::restart).into_iter().chain(others) {
            assert!(RESTART_CODES.contains(&code), "{code:?}");
        }
    }
}
