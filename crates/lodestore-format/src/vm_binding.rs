//! The decision between an incremental and a full read of a virtual machine
//! disk (ADR 0009), the rules of the server for handing out a parent table and
//! the fields of the consumer record a run writes. Nothing here reads a clock
//! or does I/O: the agent, the server and the differential model call it.

use std::collections::BTreeMap;

use crate::crypto::{BlobId, RepoId};
use crate::error::Result;
use crate::image::FullReason;
use crate::source::{SourceKey, SourceType};
use crate::vm::{
    ChunkTableRead, CleanSet, ConsumerRecord, PendingVerification, RecordDisk, VerificationResult,
};

/// What the Proxmox VE backup provider API reports for the bitmap of a disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmBitmapMode {
    None,
    New,
    Reuse,
}

impl VmBitmapMode {
    pub const ALL: [VmBitmapMode; 3] = [VmBitmapMode::None, VmBitmapMode::New, VmBitmapMode::Reuse];

    pub fn as_str(self) -> &'static str {
        match self {
            VmBitmapMode::None => "none",
            VmBitmapMode::New => "new",
            VmBitmapMode::Reuse => "reuse",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        VmBitmapMode::ALL.into_iter().find(|m| m.as_str() == text)
    }
}

/// What the agent read of the consumer record of the VM.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum RecordRead {
    Missing,
    Unreadable,
    Found(ConsumerRecord),
}

/// The disk of a snapshot the server vouched for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentDisk {
    pub size: u64,
    /// `vm::TableDigest` of the chunk table the receiver streamed.
    pub digest: [u8; 32],
}

/// What the server answered to a request for the chunk tables of a snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParentAnswer {
    NotAsked,
    Unavailable,
    Ok { disks: BTreeMap<String, ParentDisk> },
    Unverified,
    Unreliable,
    NotNewest,
    NotFound,
    OtherSource,
}

/// What the agent saw through QMP on the node of the main bitmap of a disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitmapState {
    Unreadable,
    Seen {
        /// The main bitmap of the provider target exists.
        main: bool,
        /// The main bitmap records writes and is not busy.
        recording: bool,
        /// The number of bitmaps named `lodestore-consumer-*`.
        consumer_markers: u32,
        /// The marker of the snapshot of the record is there.
        marker_for_record: bool,
        /// The marker `lodestore-pending-{F}` of the `pending` of the record is there.
        pending_marker: bool,
    },
}

/// What a job binds a run to.
#[derive(Debug, Clone, Copy)]
pub struct JobBinding<'a> {
    pub key: &'a SourceKey,
    pub repository: &'a RepoId,
    pub policy: &'a str,
    pub storage: &'a str,
    pub verification: bool,
}

pub struct PreInput<'a> {
    /// The canonical name, see `vm::device_from_pve`.
    pub disk: &'a str,
    pub query_size: u64,
    pub vm_running: bool,
    pub shared: bool,
    pub bitmap: BitmapState,
    /// The record under the lock of vzdump is not the one the tables were requested for.
    pub record_changed: bool,
    pub job: JobBinding<'a>,
    pub record: &'a RecordRead,
    pub parent: &'a ParentAnswer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreDecision {
    Use { parent: BlobId, size: u64 },
    Full(FullReason),
}

impl PreDecision {
    /// What the provider answers PVE for the disk: `use` or `new`; `None` for a
    /// disk without a bitmap (the TPM) and for a verification job.
    pub fn answer(&self, disk: &str) -> Option<&'static str> {
        if disk == "tpmstate0" {
            return None;
        }
        match self {
            PreDecision::Use { .. } => Some("use"),
            PreDecision::Full(FullReason::Verification | FullReason::TpmState) => None,
            PreDecision::Full(_) => Some("new"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmReadPlan {
    Incremental {
        parent: BlobId,
    },
    Full(FullReason),
    /// The disk cannot be read in full and the run fails with `restart` set.
    FailRestart(FullReason),
}

fn try_use(input: &PreInput<'_>) -> std::result::Result<(BlobId, u64), FullReason> {
    use FullReason as R;
    if input.disk == "tpmstate0" {
        return Err(R::TpmState);
    }
    if input.job.verification {
        return Err(R::Verification);
    }
    if !input.vm_running {
        return Err(R::VmStopped);
    }
    let record = match input.record {
        RecordRead::Missing => return Err(R::NoParent),
        RecordRead::Unreadable => return Err(R::StateUnreadable),
        RecordRead::Found(record) => record,
    };
    if input.record_changed {
        return Err(R::RecordChanged);
    }
    if let Some(restart) = record.restart {
        return Err(restart);
    }
    if record.key != *input.job.key {
        return Err(R::SourceChanged);
    }
    if record.repository != *input.job.repository
        || record.policy != input.job.policy
        || record.storage != input.job.storage
    {
        return Err(R::BitmapOtherConsumer);
    }
    let disk = record
        .disks
        .iter()
        .find(|d| d.name == input.disk)
        .ok_or(R::NoParent)?;
    if input.shared {
        return Err(R::DiskShared);
    }
    match input.bitmap {
        BitmapState::Unreadable => return Err(R::StateUnreadable),
        BitmapState::Seen { main: false, .. } => return Err(R::BitmapRecreated),
        BitmapState::Seen {
            recording: false, ..
        } => return Err(R::StateUnreadable),
        BitmapState::Seen {
            consumer_markers,
            marker_for_record,
            ..
        } if consumer_markers != 1 || !marker_for_record => return Err(R::VmStateLoaded),
        BitmapState::Seen { .. } => {}
    }
    let parent = match input.parent {
        ParentAnswer::Ok { disks } => disks.get(input.disk).ok_or(R::ParentUnverified)?,
        ParentAnswer::Unreliable => return Err(R::ParentUnreliable),
        ParentAnswer::NotNewest => return Err(R::ParentNotNewest),
        _ => return Err(R::ParentUnverified),
    };
    if parent.digest != disk.table {
        return Err(R::ParentUnverified);
    }
    if input.query_size != disk.size || input.query_size != parent.size {
        return Err(R::SizeChanged);
    }
    Ok((record.snapshot, input.query_size))
}

/// The decision before vzdump starts: the first reason that applies wins, and
/// an increment needs every fact to be exactly the recorded one (ADR 0009).
pub fn decide_vm_pre(input: &PreInput<'_>) -> PreDecision {
    match try_use(input) {
        Ok((parent, size)) => PreDecision::Use { parent, size },
        Err(reason) => PreDecision::Full(reason),
    }
}

/// The decision after PVE answered with the mode of the bitmap.
pub fn decide_vm_post(
    pre: &PreDecision,
    effective: Option<VmBitmapMode>,
    volume_size: u64,
    stop_mode: bool,
) -> VmReadPlan {
    if stop_mode {
        return VmReadPlan::Full(FullReason::VmStopped);
    }
    match (*pre, effective) {
        (PreDecision::Full(_), Some(VmBitmapMode::Reuse)) => {
            VmReadPlan::FailRestart(FullReason::StateUnreadable)
        }
        (PreDecision::Full(reason), _) => VmReadPlan::Full(reason),
        (PreDecision::Use { .. }, Some(VmBitmapMode::New)) => {
            VmReadPlan::Full(FullReason::BitmapRecreated)
        }
        (PreDecision::Use { .. }, None | Some(VmBitmapMode::None)) => {
            VmReadPlan::Full(FullReason::NoBitmap)
        }
        (PreDecision::Use { parent, size }, Some(VmBitmapMode::Reuse)) => {
            if volume_size == size {
                VmReadPlan::Incremental { parent }
            } else {
                VmReadPlan::FailRestart(FullReason::SizeChanged)
            }
        }
    }
}

/// The most indices a mismatch reports.
pub const MAX_MISMATCH_INDICES: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompareResult {
    Matched {
        checked: u64,
        total: u64,
    },
    Partial {
        checked: u64,
        total: u64,
    },
    Mismatch {
        first: Vec<u64>,
        count: u64,
        checked: u64,
        total: u64,
    },
    Inconclusive,
}

impl CompareResult {
    /// The value of `verification` in `/config/disks`.
    pub fn verification(&self) -> Option<&'static str> {
        Some(self.result().as_str())
    }

    pub fn result(&self) -> VerificationResult {
        match self {
            CompareResult::Matched { .. } => VerificationResult::Matched,
            CompareResult::Partial { .. } => VerificationResult::Partial,
            CompareResult::Mismatch { .. } => VerificationResult::Mismatch,
            CompareResult::Inconclusive => VerificationResult::Inconclusive,
        }
    }

    /// The `checked` and `total` of `/config/disks`.
    pub fn coverage(&self) -> (u64, u64) {
        match self {
            CompareResult::Matched { checked, total }
            | CompareResult::Partial { checked, total }
            | CompareResult::Mismatch { checked, total, .. } => (*checked, *total),
            CompareResult::Inconclusive => (0, 0),
        }
    }
}

/// Compares the verification read F with the consumer X on the chunks the
/// increment took from X as clean. Both tables are read once, in step.
pub fn compare_clean(
    verification: &mut dyn ChunkTableRead,
    parent: &mut dyn ChunkTableRead,
    clean: &CleanSet,
) -> Result<CompareResult> {
    let total = verification.len();
    if total != parent.len() || total != clean.len() as u64 {
        return Ok(CompareResult::Inconclusive);
    }
    let (mut checked, mut count) = (0u64, 0u64);
    let mut first = Vec::new();
    for index in 0..total {
        let (Some(f), Some(x)) = (verification.next_entry()?, parent.next_entry()?) else {
            return Ok(CompareResult::Inconclusive);
        };
        if !clean.get(index as usize) {
            continue;
        }
        checked += 1;
        if f != x {
            count += 1;
            if first.len() < MAX_MISMATCH_INDICES {
                first.push(index);
            }
        }
    }
    Ok(if count > 0 {
        CompareResult::Mismatch {
            first,
            count,
            checked,
            total,
        }
    } else if checked.saturating_mul(2) >= total {
        CompareResult::Matched { checked, total }
    } else {
        CompareResult::Partial { checked, total }
    })
}

/// The record after a run that committed `snapshot`: it is the consumer now,
/// and a mismatch of a verification read makes the next run read in full.
pub fn record_after_backup(
    job: JobBinding<'_>,
    snapshot: BlobId,
    disks: Vec<RecordDisk>,
    mismatch: bool,
) -> ConsumerRecord {
    ConsumerRecord {
        key: job.key.clone(),
        repository: *job.repository,
        policy: job.policy.to_owned(),
        storage: job.storage.to_owned(),
        snapshot,
        disks,
        pending: None,
        restart: mismatch.then_some(FullReason::ParentUnreliable),
    }
}

/// The record after a verification read `snapshot`: the consumer stays and
/// the read becomes `pending`. `None` when the record is not one of this
/// policy: a verification never takes over a record.
pub fn record_after_verification(
    current: &RecordRead,
    job: JobBinding<'_>,
    snapshot: BlobId,
    disks: Vec<RecordDisk>,
) -> Option<ConsumerRecord> {
    let RecordRead::Found(record) = current else {
        return None;
    };
    if record.key != *job.key || record.repository != *job.repository || record.policy != job.policy
    {
        return None;
    }
    Some(ConsumerRecord {
        pending: Some(PendingVerification { snapshot, disks }),
        ..record.clone()
    })
}

/// The record of a failed run of the incremental path: the next run reads in
/// full. `None` when there is no record to carry the code.
pub fn record_after_failure(current: &RecordRead, restart: FullReason) -> Option<ConsumerRecord> {
    let RecordRead::Found(record) = current else {
        return None;
    };
    Some(ConsumerRecord {
        restart: Some(restart),
        ..record.clone()
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowVerified {
    Yes,
    Pending,
    Failed,
}

/// A snapshot as the catalog of the server knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogRow {
    pub snapshot: BlobId,
    pub repository: RepoId,
    pub policy: String,
    pub key: SourceKey,
    /// The cluster the host of the snapshot is pinned to.
    pub host_scope: String,
    /// The order in which the server received the snapshots.
    pub received_order: u64,
    /// The time the manifest states. No rule reads it.
    pub manifest_time_ms: i64,
    /// A job of the server asked for this snapshot.
    pub from_job: bool,
    /// The server received the snapshot id from the agent, not from a catalog sync.
    pub received_exact: bool,
    pub verification_role: bool,
    pub verified: RowVerified,
    pub unreliable_disks: Vec<String>,
    pub disks: Vec<(String, u64)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParentPurpose {
    Parent,
    Verification,
}

pub struct ParentQuery<'a> {
    pub snapshot: BlobId,
    pub purpose: ParentPurpose,
    pub repository: &'a RepoId,
    pub policy: &'a str,
    pub key: &'a SourceKey,
    /// The cluster the host that asks is pinned to.
    pub requester_scope: &'a str,
    pub disks: &'a [String],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParentVerdict {
    Ok,
    NotFound,
    OtherSource,
    OtherCluster,
    NeedsVerification,
    Unverified,
    Unreliable,
    NotNewest,
}

/// Whether the server may hand out the chunk table of a snapshot. The manifest
/// time plays no part: only the order of receipt does.
pub fn parent_verdict(query: &ParentQuery<'_>, rows: &[CatalogRow]) -> ParentVerdict {
    let Some(row) = rows
        .iter()
        .find(|r| r.snapshot == query.snapshot && r.repository == *query.repository)
    else {
        return ParentVerdict::NotFound;
    };
    if row.key != *query.key || row.policy != query.policy {
        return ParentVerdict::OtherSource;
    }
    let key_scope = (row.key.kind() == SourceType::ProxmoxVm)
        .then(|| row.key.segment(1))
        .flatten();
    if query.requester_scope.is_empty()
        || row.host_scope != query.requester_scope
        || key_scope.as_deref() != Some(query.requester_scope)
    {
        return ParentVerdict::OtherCluster;
    }
    let role_ok = match query.purpose {
        ParentPurpose::Parent => !row.verification_role,
        ParentPurpose::Verification => row.verification_role,
    };
    let has_disks = query
        .disks
        .iter()
        .all(|name| row.disks.iter().any(|(n, _)| n == name));
    if !row.from_job || !row.received_exact || !role_ok || !has_disks {
        return ParentVerdict::NotFound;
    }
    match row.verified {
        RowVerified::Yes => {}
        RowVerified::Pending => return ParentVerdict::NeedsVerification,
        RowVerified::Failed => return ParentVerdict::Unverified,
    }
    if query
        .disks
        .iter()
        .any(|name| row.unreliable_disks.contains(name))
    {
        return ParentVerdict::Unreliable;
    }
    let newer = query.purpose == ParentPurpose::Parent
        && rows.iter().any(|r| {
            r.repository == row.repository
                && r.policy == row.policy
                && r.key == row.key
                && r.from_job
                && r.received_exact
                && !r.verification_role
                && r.received_order > row.received_order
        });
    if newer {
        return ParentVerdict::NotNewest;
    }
    ParentVerdict::Ok
}
