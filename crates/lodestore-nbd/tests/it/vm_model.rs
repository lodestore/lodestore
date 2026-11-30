//! A model of a Proxmox VE virtual machine for the differential property in
//! `vm_props`: the guest, the dirty bitmaps of the backup provider of
//! `pve-qemu` (patch `0042`), the markers in the vmstate, pmxcfs and the
//! catalog of the server. Every run executes the code of the product: the
//! step machine `VmRun`, the rules `parent_verdict`, the comparison
//! `compare_clean`, the NBD source against a strict PVE export, the writer
//! `Writer::vm_disk` and the record codec. The model supplies only the world.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::ops::Range;
use std::pin::Pin;
use std::rc::Rc;

use lodestore_format::Error;
use lodestore_format::crypto::{BLOB_TYPE_DATA, BlobId};
use lodestore_format::image::{ChunkRef, FullReason, ImageSource};
use lodestore_format::pb;
use lodestore_format::source::{Meta, SourceKey};
use lodestore_format::store::LocalFsStore;
use lodestore_format::vm::{
    self, ConsumerRecord, DiskVerification, FsFreeze, SliceTable, VmMeta, VmMode, VmSnapshot,
    load_vm_disk, marker_name, pending_marker_name, pve_device, table_digest,
};
use lodestore_format::vm_binding::{
    BitmapState, CatalogRow, CompareResult, ParentAnswer, ParentDisk, ParentPurpose, ParentQuery,
    ParentVerdict, RecordRead, RowVerified, VmBitmapMode, VmReadPlan, compare_clean,
    parent_verdict,
};
use lodestore_format::vm_run::{
    DiskDone, DiskFacts, DiskFailure, OpenInput, STORE_ORDINARY, STORE_VERIFY, VmAction, VmJob,
    VmRun, VolumeInput,
};
use lodestore_format::writer::{BackupOptions, VmBackup, VmDiskOutcome, VmDiskParent, Writer};
use lodestore_nbd::{Client, Limits, MemExport, NbdSource, serve};

use crate::image_model::{C, Env, initial_disk};

pub const CLUSTER: &str = "cl1";
pub const GUEST: &str = "0b0e6b8e-6d4f-4c1a-9a43-3f6c4b8e2a11";
const BITMAP: &str = "snapshot-access:lodestore";
const BASE_TIME: i64 = 1_700_000_000;
const DAY_MS: i64 = 86_400_000;
pub const MAX_CHUNKS: u64 = 5;
const STORES: [&str; 2] = [STORE_ORDINARY, STORE_VERIFY];

type W<'a> = Writer<&'a LocalFsStore>;
type Step<'a> = Pin<Box<dyn Future<Output = Result<(), String>> + 'a>>;

fn name_of(disk: usize) -> String {
    format!("scsi{disk}")
}

fn store_index(storeid: &str) -> usize {
    STORES.iter().position(|s| *s == storeid).unwrap_or(0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    A,
    B,
    Foreign,
}

impl Policy {
    fn name(self) -> &'static str {
        match self {
            Policy::A => "policy-a",
            Policy::B => "policy-b",
            Policy::Foreign => "policy-foreign",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Repo {
    R1,
    R2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    BeforeCommit,
    AfterCommit,
    AfterMarkers,
    AfterRecord,
    AfterOk,
}

impl Stage {
    pub const ALL: [Stage; 5] = [
        Stage::BeforeCommit,
        Stage::AfterCommit,
        Stage::AfterMarkers,
        Stage::AfterRecord,
        Stage::AfterOk,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::enum_variant_names)]
pub enum WriteStage {
    AfterSetup,
    AfterRead,
    AfterOk,
}

impl WriteStage {
    pub const ALL: [WriteStage; 3] = [
        WriteStage::AfterSetup,
        WriteStage::AfterRead,
        WriteStage::AfterOk,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionFail {
    AddMarkers,
    DropMarkers,
}

/// A change of up to a chunk: `delta` is added to the bytes, so the content always changes.
#[derive(Debug, Clone, Copy)]
pub struct WriteOp {
    pub disk: u8,
    pub chunk: u8,
    pub off: u32,
    pub len: u16,
    pub delta: u8,
}

#[derive(Debug, Clone)]
pub struct BackupSpec {
    pub policy: Policy,
    pub repo: Repo,
    pub fail_at: Option<Stage>,
    pub write_during: Option<(WriteStage, WriteOp)>,
    pub fail_action: Option<ActionFail>,
    /// PVE finds no bitmap to `use` at setup and starts a new one
    /// (`missing-recreated`), although the agent saw it at `open`.
    pub recreate_on_use: bool,
    /// The agent dies once the disks are read: nothing of the run is executed after.
    pub crash_after_read: bool,
}

impl BackupSpec {
    pub fn new(policy: Policy, repo: Repo) -> Self {
        BackupSpec {
            policy,
            repo,
            fail_at: None,
            write_during: None,
            fail_action: None,
            recreate_on_use: false,
            crash_after_read: false,
        }
    }
}

#[derive(Debug, Clone)]
pub enum Event {
    Write(WriteOp),
    BypassWrite(WriteOp),
    SharedWrite(WriteOp),
    Backup(BackupSpec),
    Verification { policy: Policy, repo: Repo },
    Restart,
    Stop,
    Start,
    Resize { disk: u8, units: u16 },
    Migrate,
    SnapshotWithState,
    RollbackWithState,
    Hibernate,
    Resume,
    ForeignAttach { skew_days: i64 },
    ServerLie,
    RecordRollback,
    Interleave { events: Vec<Event> },
}

/// A substitution in what the executor of the model gives `VmRun`, or in the
/// order it runs the actions; the property must catch each one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tamper {
    StaleRecordAtOpen,
    MarkerAlwaysPresent,
    SharedIgnored,
    SizeFromRecord,
    RecordOfOwnPolicy,
    OkBeforeCommit,
    TeardownWithoutMerge,
    PendingMarkerIgnored,
    /// The executor leaves the markers of a disk answered `new` where they are.
    KeepMarkersOnNew,
    /// The executor leaves the markers of a disk PVE gave a new bitmap after a `use`.
    KeepMarkersOnRecreate,
}

// ---------------------------------------------------------------------------
// The provider of pve-qemu 0042.

#[derive(Debug, Clone, Default)]
struct Bitmap {
    enabled: bool,
    bits: BTreeSet<u64>,
}

#[derive(Debug, Clone, Default)]
struct Node {
    mains: [Option<Bitmap>; 2],
    background: [Option<BTreeSet<u64>>; 2],
    markers: BTreeSet<String>,
}

/// The bitmaps of the disks of one QEMU process: the main bitmap of each
/// storage, the background bitmap of a running backup access, and the
/// disabled marker bitmaps of the node, which travel in the vmstate.
#[derive(Debug, Clone)]
struct Eager {
    nodes: Vec<Node>,
    no_merge: bool,
}

struct Setup {
    mode: Option<VmBitmapMode>,
    bits: Option<BTreeSet<u64>>,
}

impl Eager {
    fn new(disks: usize, no_merge: bool) -> Self {
        Eager {
            nodes: vec![Node::default(); disks],
            no_merge,
        }
    }

    /// Every enabled bitmap records the write, the background bitmap too.
    fn write(&mut self, disk: usize, chunk: u64) {
        let node = &mut self.nodes[disk];
        for main in node.mains.iter_mut().flatten() {
            if main.enabled {
                main.bits.insert(chunk);
            }
        }
        for bg in node.background.iter_mut().flatten() {
            bg.insert(chunk);
        }
    }

    /// `used` reuses the main bitmap, `missing-recreated` and `new` start an
    /// empty one, an absent answer drops the bitmap of the storage. The main
    /// bitmap is disabled and a background bitmap collects the writes. PVE
    /// marks every block of a new bitmap dirty (`0042`); the model starts it
    /// empty, which is stricter. `recreate` drops the bitmap before a `use`.
    fn setup(&mut self, disk: usize, store: usize, answer: Option<&str>, recreate: bool) -> Setup {
        let node = &mut self.nodes[disk];
        let existing = node.mains[store].take().filter(|_| !recreate);
        match answer {
            Some("use") => match existing {
                Some(main) => {
                    let bits = main.bits.clone();
                    node.mains[store] = Some(Bitmap {
                        enabled: false,
                        bits: main.bits,
                    });
                    node.background[store] = Some(BTreeSet::new());
                    Setup {
                        mode: Some(VmBitmapMode::Reuse),
                        bits: Some(bits),
                    }
                }
                None => Self::fresh(node, store),
            },
            Some(_) => Self::fresh(node, store),
            None => {
                node.background[store] = None;
                Setup {
                    mode: Some(VmBitmapMode::None),
                    bits: None,
                }
            }
        }
    }

    fn fresh(node: &mut Node, store: usize) -> Setup {
        node.mains[store] = Some(Bitmap::default());
        node.background[store] = Some(BTreeSet::new());
        Setup {
            mode: Some(VmBitmapMode::New),
            bits: None,
        }
    }

    /// A successful teardown clears the main bitmap; either way the writes of
    /// the background bitmap are merged back.
    fn teardown(&mut self, disk: usize, store: usize, success: bool) {
        let no_merge = self.no_merge;
        let node = &mut self.nodes[disk];
        let background = node.background[store].take();
        let Some(main) = node.mains[store].as_mut() else {
            return;
        };
        if success {
            main.bits.clear();
        }
        if let Some(bg) = background
            && !(success && no_merge)
        {
            main.bits.extend(bg);
        }
        main.enabled = true;
    }

    fn qemu_exit(&mut self) {
        for disk in 0..self.nodes.len() {
            for store in 0..STORES.len() {
                self.teardown(disk, store, false);
            }
        }
    }

    fn add_markers(&mut self, snapshot: &BlobId, pending: bool) {
        for node in &mut self.nodes {
            node.markers.insert(if pending {
                pending_marker_name(snapshot)
            } else {
                marker_name(snapshot)
            });
        }
    }

    fn drop_markers(&mut self, keep: &BlobId) {
        let keep = marker_name(keep);
        for node in &mut self.nodes {
            node.markers.retain(|m| {
                *m == keep
                    || !(m.starts_with(vm::MARKER_PREFIX)
                        || m.starts_with(vm::PENDING_MARKER_PREFIX))
            });
        }
    }

    fn bitmap_state(
        &self,
        disk: usize,
        record: &RecordRead,
        tamper: Option<Tamper>,
    ) -> BitmapState {
        let node = &self.nodes[disk];
        let main = &node.mains[0];
        let count = node
            .markers
            .iter()
            .filter(|m| m.starts_with(vm::MARKER_PREFIX))
            .count() as u32;
        let (mut consumer_markers, mut marker_for_record, mut pending_marker) =
            (count, false, false);
        if let RecordRead::Found(r) = record {
            marker_for_record = node.markers.contains(&marker_name(&r.snapshot));
            pending_marker = r
                .pending
                .as_ref()
                .is_some_and(|p| node.markers.contains(&pending_marker_name(&p.snapshot)));
        }
        if tamper == Some(Tamper::MarkerAlwaysPresent) {
            (consumer_markers, marker_for_record) = (1, true);
        }
        if tamper == Some(Tamper::PendingMarkerIgnored) {
            pending_marker = true;
        }
        BitmapState::Seen {
            main: main.is_some(),
            recording: main.as_ref().is_some_and(|m| m.enabled),
            consumer_markers,
            marker_for_record,
            pending_marker,
        }
    }
}

// ---------------------------------------------------------------------------
// The lab.

#[derive(Debug, Clone)]
pub struct DiskSpec {
    pub fills: Vec<Option<u8>>,
    pub tail: u64,
}

#[derive(Debug, Clone)]
pub struct LabSpec {
    pub disks: Vec<DiskSpec>,
    /// The last disk is shared with another VM.
    pub shared: bool,
}

struct Guest {
    data: Vec<u8>,
    shared: bool,
}

struct Saved {
    data: Vec<Option<Vec<u8>>>,
    state: Eager,
}

#[derive(Debug, Clone)]
pub struct DiskReport {
    pub name: String,
    pub plan: VmReadPlan,
    pub bytes_read: u64,
    pub dirty_chunks: u64,
    pub outside: u64,
    pub compare: Option<CompareResult>,
}

#[derive(Debug, Clone, Default)]
pub struct RunReport {
    pub verification: bool,
    pub disks: Vec<DiskReport>,
    pub snapshot: Option<BlobId>,
    /// The run ended with the OK of the provider.
    pub ok: bool,
    pub failed_at: Option<Stage>,
    pub wrote_at: Option<WriteStage>,
    pub action_failed: Option<ActionFail>,
    pub migrated: bool,
}

impl RunReport {
    pub fn incremental(&self) -> bool {
        self.disks
            .iter()
            .any(|d| matches!(d.plan, VmReadPlan::Incremental { .. }))
    }

    pub fn reasons(&self) -> Vec<FullReason> {
        self.disks
            .iter()
            .filter_map(|d| match d.plan {
                VmReadPlan::Full(r) | VmReadPlan::FailRestart(r) => Some(r),
                VmReadPlan::Incremental { .. } => None,
            })
            .collect()
    }
}

struct Exec {
    reply: Option<bool>,
    crashed: Option<Stage>,
    hook_failed: bool,
    record_written: bool,
    action_failed: Option<ActionFail>,
}

pub struct Lab {
    envs: Rc<[Env; 2]>,
    tamper: Option<Tamper>,
    key: SourceKey,
    guests: Vec<Guest>,
    pub running: bool,
    node: u8,
    qemu: Option<Eager>,
    saved: Option<Saved>,
    hibernated: Option<Eager>,
    pmxcfs: Option<Vec<u8>>,
    record_history: Vec<Option<Vec<u8>>>,
    rows: Vec<CatalogRow>,
    next_order: u64,
    clock: i64,
    skew_ms: i64,
    lie_next: bool,
    interleave: Vec<Event>,
    migrated: bool,
    tainted: Vec<bool>,
    pub reports: Vec<RunReport>,
}

fn read_record(bytes: &Option<Vec<u8>>) -> RecordRead {
    match bytes {
        None => RecordRead::Missing,
        Some(b) => ConsumerRecord::parse(b).map_or(RecordRead::Unreadable, RecordRead::Found),
    }
}

fn chunks_of(len: usize) -> u64 {
    (len as u64).div_ceil(C)
}

fn first_difference(a: &[u8], b: &[u8]) -> String {
    if a.len() != b.len() {
        return format!("sizes {} and {}", a.len(), b.len());
    }
    match a.iter().zip(b).position(|(x, y)| x != y) {
        Some(at) => format!("first difference at byte {at}, chunk {}", at as u64 / C),
        None => "equal".to_owned(),
    }
}

impl Lab {
    pub async fn new(spec: &LabSpec, tamper: Option<Tamper>, skew_days: i64) -> Lab {
        let disks = spec.disks.len();
        let guests = spec
            .disks
            .iter()
            .enumerate()
            .map(|(i, d)| Guest {
                data: initial_disk(&d.fills, d.tail),
                shared: spec.shared && i + 1 == disks,
            })
            .collect();
        let envs = [Env::new().await, Env::new().await];
        Lab {
            envs: Rc::new(envs),
            tamper,
            key: SourceKey::proxmox_vm(CLUSTER, GUEST).unwrap(),
            guests,
            running: true,
            node: 0,
            qemu: Some(Eager::new(
                disks,
                tamper == Some(Tamper::TeardownWithoutMerge),
            )),
            saved: None,
            hibernated: None,
            pmxcfs: None,
            record_history: Vec::new(),
            rows: Vec::new(),
            next_order: 1,
            clock: 0,
            skew_ms: skew_days * DAY_MS,
            lie_next: false,
            interleave: Vec::new(),
            migrated: false,
            tainted: vec![false; disks],
            reports: Vec::new(),
        }
    }

    fn fresh_qemu(&self) -> Eager {
        Eager::new(
            self.guests.len(),
            self.tamper == Some(Tamper::TeardownWithoutMerge),
        )
    }

    pub async fn run(&mut self, events: Vec<Event>) -> Result<(), String> {
        for event in events {
            self.exec(event).await?;
        }
        Ok(())
    }

    fn apply_write(&mut self, op: &WriteOp, mark: bool) -> bool {
        let disk = usize::from(op.disk) % self.guests.len();
        let len = self.guests[disk].data.len();
        let chunk = usize::from(op.chunk) % chunks_of(len) as usize;
        let start = chunk as u64 * C;
        let span = (len as u64 - start).min(C);
        let off = u64::from(op.off) % span;
        let n = u64::from(op.len).max(1).min(span - off);
        let add = 1 + op.delta % 250;
        let from = (start + off) as usize;
        for b in &mut self.guests[disk].data[from..from + n as usize] {
            *b = b.wrapping_add(add);
        }
        if mark && let Some(q) = self.qemu.as_mut() {
            q.write(disk, chunk as u64);
        }
        true
    }

    fn exec(&mut self, event: Event) -> Step<'_> {
        Box::pin(async move {
            match event {
                Event::Write(op) => {
                    if self.running {
                        self.apply_write(&op, true);
                    }
                }
                Event::BypassWrite(op) => {
                    self.apply_write(&op, false);
                    let disk = usize::from(op.disk) % self.guests.len();
                    self.tainted[disk] = true;
                }
                Event::SharedWrite(op) => {
                    let disk = usize::from(op.disk) % self.guests.len();
                    if self.guests[disk].shared {
                        self.apply_write(&op, false);
                    }
                }
                Event::Backup(spec) => self.backup(&spec, false, 0).await?,
                Event::Verification { policy, repo } => {
                    self.backup(&BackupSpec::new(policy, repo), true, 0).await?;
                }
                Event::ForeignAttach { skew_days } => {
                    let spec = BackupSpec::new(Policy::Foreign, Repo::R2);
                    self.backup(&spec, false, skew_days).await?;
                }
                Event::Restart => {
                    if let Some(q) = self.qemu.as_mut() {
                        q.qemu_exit();
                        self.qemu = Some(self.fresh_qemu());
                    }
                }
                Event::Stop => {
                    self.running = false;
                    self.qemu = None;
                }
                Event::Start => {
                    if !self.running {
                        self.running = true;
                        self.hibernated = None;
                        self.qemu = Some(self.fresh_qemu());
                    }
                }
                Event::Resize { disk, units } => {
                    let disk = usize::from(disk) % self.guests.len();
                    let add = usize::from(units).max(1) * 512;
                    let data = &mut self.guests[disk].data;
                    if (data.len() + add) as u64 <= MAX_CHUNKS * C {
                        data.resize(data.len() + add, 0);
                    }
                }
                Event::Migrate => {
                    self.node ^= 1;
                    self.migrated = true;
                }
                Event::SnapshotWithState => {
                    if let Some(q) = &self.qemu {
                        self.saved = Some(Saved {
                            data: self
                                .guests
                                .iter()
                                .map(|g| (!g.shared).then(|| g.data.clone()))
                                .collect(),
                            state: q.clone(),
                        });
                    }
                }
                Event::RollbackWithState => {
                    if let Some(saved) = &self.saved
                        && saved
                            .data
                            .iter()
                            .zip(&self.guests)
                            .all(|(d, g)| d.as_ref().is_none_or(|d| d.len() == g.data.len()))
                    {
                        for (guest, data) in self.guests.iter_mut().zip(&saved.data) {
                            if let Some(data) = data {
                                guest.data = data.clone();
                            }
                        }
                        self.running = true;
                        self.qemu = Some(saved.state.clone());
                    }
                }
                Event::Hibernate => {
                    if let Some(q) = self.qemu.take() {
                        self.hibernated = Some(q);
                        self.running = false;
                    }
                }
                Event::Resume => {
                    if !self.running {
                        self.running = true;
                        self.qemu =
                            Some(self.hibernated.take().unwrap_or_else(|| self.fresh_qemu()));
                    }
                }
                Event::ServerLie => self.lie_next = true,
                Event::RecordRollback => {
                    if let Some(previous) = self.record_history.pop() {
                        self.pmxcfs = previous;
                    }
                }
                Event::Interleave { events } => self.interleave = events,
            }
            Ok(())
        })
    }

    fn next_time(&mut self) -> pb::Timestamp {
        self.clock += 100;
        pb::Timestamp {
            seconds: BASE_TIME + self.clock,
            nanos: 0,
        }
    }

    /// The server's answer to a request for the chunk tables of a snapshot:
    /// the rules are `parent_verdict`, the digest is that of the table it streams.
    async fn serve(
        &mut self,
        repo: usize,
        snapshot: &BlobId,
        purpose: ParentPurpose,
        names: &[String],
        policy: &str,
    ) -> (ParentAnswer, BTreeMap<String, Vec<ChunkRef>>) {
        let envs = Rc::clone(&self.envs);
        let query = ParentQuery {
            snapshot: *snapshot,
            purpose,
            repository: &envs[repo].repo_id,
            policy,
            key: &self.key,
            requester_scope: CLUSTER,
            disks: names,
        };
        let answer = match parent_verdict(&query, &self.rows) {
            ParentVerdict::Ok => None,
            ParentVerdict::NotFound | ParentVerdict::OtherCluster => Some(ParentAnswer::NotFound),
            ParentVerdict::OtherSource => Some(ParentAnswer::OtherSource),
            ParentVerdict::NeedsVerification | ParentVerdict::Unverified => {
                Some(ParentAnswer::Unverified)
            }
            ParentVerdict::Unreliable => Some(ParentAnswer::Unreliable),
            ParentVerdict::NotNewest => Some(ParentAnswer::NotNewest),
        };
        if let Some(answer) = answer {
            return (answer, BTreeMap::new());
        }
        let lie = purpose == ParentPurpose::Parent && std::mem::take(&mut self.lie_next);
        let mut reader = envs[repo].reader().await;
        let (mut disks, mut tables) = (BTreeMap::new(), BTreeMap::new());
        for name in names {
            let Ok(loaded) = load_vm_disk(&mut reader, snapshot, name).await else {
                return (ParentAnswer::Unavailable, BTreeMap::new());
            };
            let Ok(mut table) = loaded.layout.chunk_table() else {
                return (ParentAnswer::Unavailable, BTreeMap::new());
            };
            if lie && let Some(first) = table.first_mut() {
                *first = match *first {
                    ChunkRef::Zero => ChunkRef::Data([7; 32]),
                    ChunkRef::Data(mut id) => {
                        id[0] ^= 1;
                        ChunkRef::Data(id)
                    }
                };
            }
            let size = loaded.layout.size;
            disks.insert(
                name.clone(),
                ParentDisk {
                    size,
                    digest: table_digest(size, &table),
                },
            );
            tables.insert(name.clone(), table);
        }
        (ParentAnswer::Ok { disks }, tables)
    }

    fn row_time_ms(&self, seconds: i64, order: u64, extra_days: i64) -> i64 {
        let sign = if order.is_multiple_of(2) { 1 } else { -1 };
        seconds * 1000 + sign * self.skew_ms + extra_days * DAY_MS
    }

    fn guest_write_during(&mut self, spec: &BackupSpec, stage: WriteStage, report: &mut RunReport) {
        if let Some((s, op)) = &spec.write_during
            && *s == stage
            && self.running
        {
            self.apply_write(op, true);
            report.wrote_at = Some(stage);
        }
    }

    /// One run as the agent makes it: `VmRun` decides and orders, the model
    /// supplies the world.
    #[allow(clippy::too_many_lines)]
    async fn backup(
        &mut self,
        spec: &BackupSpec,
        verification: bool,
        foreign_skew_days: i64,
    ) -> Result<(), String> {
        let envs = Rc::clone(&self.envs);
        let repo = spec.repo as usize;
        let env = &envs[repo];
        let storeid = if verification {
            STORE_VERIFY
        } else {
            STORE_ORDINARY
        };
        let job = VmJob {
            id: "job".to_owned(),
            key: self.key.clone(),
            repository: env.repo_id,
            policy: spec.policy.name().to_owned(),
            storage: storeid.to_owned(),
            verification,
        };
        let disks = self.guests.len();
        let names: Vec<String> = (0..disks).map(name_of).collect();
        let mut report = RunReport {
            verification,
            migrated: std::mem::take(&mut self.migrated),
            ..RunReport::default()
        };

        let start_bytes = self.pmxcfs.clone();
        let mut record = read_record(&start_bytes);
        if self.tamper == Some(Tamper::RecordOfOwnPolicy)
            && matches!(&record, RecordRead::Found(r) if r.policy != job.policy)
        {
            record = RecordRead::Missing;
        }
        let (mut run, fetch) = VmRun::start(job.clone(), start_bytes.clone(), record);
        let (parent, x_tables) = match &fetch.parent {
            Some((snapshot, disks)) => {
                self.serve(repo, snapshot, ParentPurpose::Parent, disks, &job.policy)
                    .await
            }
            None => (ParentAnswer::NotAsked, BTreeMap::new()),
        };
        let (pending, f_tables) = match &fetch.verification {
            Some((snapshot, disks)) => {
                self.serve(
                    repo,
                    snapshot,
                    ParentPurpose::Verification,
                    disks,
                    &job.policy,
                )
                .await
            }
            None => (ParentAnswer::NotAsked, BTreeMap::new()),
        };
        let x_sizes: BTreeMap<String, u64> = match &parent {
            ParentAnswer::Ok { disks } => disks.iter().map(|(n, d)| (n.clone(), d.size)).collect(),
            _ => BTreeMap::new(),
        };
        let store = run.parents(parent, pending);

        let between = std::mem::take(&mut self.interleave);
        for event in between {
            self.exec(event).await?;
        }
        let migrated_between = std::mem::take(&mut self.migrated);
        report.migrated |= migrated_between;

        let current = read_record(&self.pmxcfs);
        let record_now = if self.tamper == Some(Tamper::StaleRecordAtOpen) {
            start_bytes.clone()
        } else {
            self.pmxcfs.clone()
        };
        let devices = (0..disks)
            .map(|i| {
                let mut size = self.guests[i].data.len() as u64;
                if self.tamper == Some(Tamper::SizeFromRecord)
                    && let RecordRead::Found(r) = &current
                    && let Some(d) = r.disks.iter().find(|d| d.name == names[i])
                {
                    size = d.size;
                }
                (pve_device(&names[i]).unwrap_or_default(), size)
            })
            .collect();
        let mut facts = BTreeMap::new();
        if self.running
            && let Some(q) = &self.qemu
        {
            for (i, name) in names.iter().enumerate() {
                facts.insert(
                    name.clone(),
                    DiskFacts {
                        shared: self.guests[i].shared && self.tamper != Some(Tamper::SharedIgnored),
                        bitmap: q.bitmap_state(i, &current, self.tamper),
                    },
                );
            }
        }
        let answers = run
            .open(OpenInput {
                storeid: store.to_owned(),
                devices,
                record_now,
                vm_running: self.running,
                disks: facts,
            })
            .map_err(|r| format!("open refused: {}", r.code()))?;

        if self.tamper != Some(Tamper::KeepMarkersOnNew)
            && let Some(q) = self.qemu.as_mut().filter(|_| self.running)
        {
            for name in run.recreated() {
                if let Some(i) = names.iter().position(|n| *n == name) {
                    q.nodes[i].markers.clear();
                }
            }
        }
        let frozen: Vec<Vec<u8>> = self.guests.iter().map(|g| g.data.clone()).collect();
        let mut setups = Vec::with_capacity(disks);
        for (i, name) in names.iter().enumerate() {
            let answer = answers.get(name).copied();
            setups.push(match self.qemu.as_mut().filter(|_| self.running) {
                Some(q) => q.setup(i, store_index(store), answer, spec.recreate_on_use),
                None => Setup {
                    mode: None,
                    bits: None,
                },
            });
        }
        self.guest_write_during(spec, WriteStage::AfterSetup, &mut report);

        let volumes = (0..disks)
            .map(|i| VolumeInput {
                device: pve_device(&names[i]).unwrap_or_default(),
                bitmap_mode: setups[i].mode,
                size: frozen[i].len() as u64,
            })
            .collect();
        let plans = run
            .data(volumes, !self.running)
            .map_err(|r| format!("data refused: {}", r.code()))?;
        if self.tamper != Some(Tamper::KeepMarkersOnRecreate)
            && let Some(q) = self.qemu.as_mut().filter(|_| self.running)
        {
            for name in run.recreated_anyway() {
                if let Some(i) = names.iter().position(|n| *n == name) {
                    q.nodes[i].markers.clear();
                }
            }
        }

        let time = self.next_time();
        let options = |hostname: u8| BackupOptions {
            time: Some(time),
            hostname: Some(format!("node-{hostname}").into_bytes()),
            ..BackupOptions::default()
        };
        let mut writer = env.writer().await;
        let mut outcomes: Vec<VmDiskOutcome> = Vec::new();
        let mut failure: Option<Vec<VmAction>> = None;
        for (i, (name, plan)) in plans.iter().enumerate() {
            let mut disk_report = DiskReport {
                name: name.clone(),
                plan: *plan,
                bytes_read: 0,
                dirty_chunks: setups[i].bits.as_ref().map_or(0, |b| b.len() as u64),
                outside: 0,
                compare: None,
            };
            let (bits, parent, reason) = match *plan {
                VmReadPlan::Incremental { parent } => (setups[i].bits.as_ref(), Some(parent), None),
                VmReadPlan::Full(reason) => (None, None, Some(reason)),
                VmReadPlan::FailRestart(_) => {
                    failure = Some(run.disk_failed(name, DiskFailure::Read));
                    report.disks.push(disk_report);
                    break;
                }
            };
            let table = x_tables.get(name).map(Vec::as_slice);
            if parent.is_some() && (table.is_none() || bits.is_none()) {
                failure = Some(run.disk_failed(name, DiskFailure::Read));
                report.disks.push(disk_report);
                break;
            }
            let (result, stats) = upload(
                &mut writer,
                name,
                &frozen[i],
                bits,
                parent
                    .zip(table)
                    .map(|(p, t)| (p, t, x_sizes.get(name).copied().unwrap_or_default())),
                reason,
                options(self.node),
            )
            .await;
            disk_report.bytes_read = stats.0;
            disk_report.outside = stats.1;
            match result {
                Ok(outcome) => {
                    let mut compare = None;
                    if parent.is_some()
                        && run.compare_wanted(name)
                        && let (Some(f), Some(x)) = (f_tables.get(name), x_tables.get(name))
                    {
                        compare = Some(
                            compare_clean(
                                &mut SliceTable::new(f),
                                &mut SliceTable::new(x),
                                &outcome.clean,
                            )
                            .unwrap_or(CompareResult::Inconclusive),
                        );
                    }
                    let done = DiskDone {
                        digest: outcome.digest,
                        incremental: parent.is_some(),
                        compare,
                    };
                    outcomes.push(outcome);
                    if let Some(actions) = run.disk_done(name, done) {
                        failure = Some(actions);
                    }
                }
                Err(e) => {
                    let why = match e {
                        Error::PartialChunk { .. } => DiskFailure::PartialChunk,
                        _ => DiskFailure::Read,
                    };
                    failure = Some(run.disk_failed(name, why));
                }
            }
            report.disks.push(disk_report);
            if failure.is_some() {
                break;
            }
        }
        for (disk, info) in report.disks.iter_mut().zip(run.disk_infos()) {
            disk.compare = info.verification;
        }
        self.guest_write_during(spec, WriteStage::AfterRead, &mut report);
        if spec.crash_after_read {
            self.teardown(store_index(store), false);
            self.reports.push(report);
            return Ok(());
        }

        let unexpected = |why: &str| Err(format!("the run did not end with OK: {why}"));
        if let Some(actions) = failure {
            let mut exec = self.execute(&mut run, actions, &spec_fail(spec, false), false);
            self.finish_run(&mut exec, &mut report, false);
            self.teardown(store_index(store), false);
            self.reports.push(report);
            return unexpected("a disk could not be read");
        }

        // The infos of the verification result go into /config/disks.
        for (outcome, info) in outcomes.iter_mut().zip(run.disk_infos()) {
            let total = chunks_of(outcome.info.size as usize);
            outcome.info.verification =
                info.verification
                    .zip(info.verification_snapshot)
                    .map(|(result, snapshot)| DiskVerification {
                        result: result.result(),
                        snapshot,
                        checked: result.coverage().0,
                        total,
                    });
        }
        let backup = VmBackup {
            key: self.key.clone(),
            meta: VmMeta {
                mode: if self.running {
                    VmMode::Snapshot
                } else {
                    VmMode::Stop
                },
                fs_freeze: FsFreeze::Frozen,
                vm_uuid: Some(GUEST.to_owned()),
                vmgenid: None,
            },
            source_meta: Meta::from([
                ("name".to_owned(), "web".to_owned()),
                ("vmid".to_owned(), "100".to_owned()),
            ]),
            config: "boot: order=scsi0\nmemory: 2048\n".to_owned(),
            firewall: None,
        };
        let pending = writer
            .backup_vm(backup, outcomes, options(self.node), &|_| {})
            .await
            .map_err(|e| format!("backup_vm: {e}"))?;

        if spec.fail_at == Some(Stage::BeforeCommit) {
            report.failed_at = Some(Stage::BeforeCommit);
            let actions = run.finish(false, None, self.pmxcfs.clone());
            let mut exec = self.execute(&mut run, actions, &spec_fail(spec, false), false);
            let ok_before = self.tamper == Some(Tamper::OkBeforeCommit);
            self.finish_run(&mut exec, &mut report, false);
            self.teardown(store_index(store), ok_before);
            self.reports.push(report);
            return Ok(());
        }

        let outcome = pending
            .commit(&mut writer)
            .await
            .map_err(|e| format!("commit: {e}"))?;
        let id = outcome.snapshot_id;
        report.snapshot = Some(id);
        let order = self.next_order;
        self.next_order += 1;
        self.rows.push(CatalogRow {
            snapshot: id,
            repository: env.repo_id,
            policy: spec.policy.name().to_owned(),
            key: self.key.clone(),
            host_scope: CLUSTER.to_owned(),
            received_order: order,
            manifest_time_ms: self.row_time_ms(time.seconds, order, foreign_skew_days),
            from_job: true,
            received_exact: true,
            verification_role: verification,
            verified: RowVerified::Yes,
            unreliable_disks: Vec::new(),
            disks: plans
                .iter()
                .enumerate()
                .map(|(i, (n, _))| (n.clone(), frozen[i].len() as u64))
                .collect(),
        });

        let verdict = self.judge(repo, &id, &plans, &frozen).await;

        let actions = run.finish(true, Some(id), self.pmxcfs.clone());
        let ordinary = !verification;
        let mut exec = self.execute(&mut run, actions, &spec_fail(spec, true), ordinary);
        self.finish_run(&mut exec, &mut report, true);
        if exec.crashed.is_some()
            && let Some(row) = self.rows.iter_mut().find(|r| r.snapshot == id)
        {
            row.received_exact = false;
        }
        if exec.record_written && ordinary {
            for (i, (_, plan)) in plans.iter().enumerate() {
                if matches!(plan, VmReadPlan::Full(_)) {
                    self.tainted[i] = false;
                }
            }
        }
        for info in run.disk_infos() {
            if let (Some(CompareResult::Mismatch { .. }), VmReadPlan::Incremental { parent }) =
                (&info.verification, info.plan)
            {
                for row in &mut self.rows {
                    if row.snapshot == id || row.snapshot == parent {
                        row.unreliable_disks.push(info.name.clone());
                    }
                }
            }
        }
        self.guest_write_during_after_ok(spec, &exec, &mut report);
        let success = exec.reply == Some(true) && !exec.hook_failed && exec.crashed.is_none();
        self.teardown(store_index(store), success);
        report.ok = exec.reply == Some(true) && exec.crashed.is_none();
        let expected_ok = spec.fail_at.is_none() || report.failed_at.is_none();
        self.reports.push(report.clone());
        verdict?;
        if expected_ok && !report.ok {
            return unexpected("an action failed");
        }
        Ok(())
    }

    fn guest_write_during_after_ok(
        &mut self,
        spec: &BackupSpec,
        exec: &Exec,
        report: &mut RunReport,
    ) {
        if exec.crashed.is_none() {
            self.guest_write_during(spec, WriteStage::AfterOk, report);
        }
    }

    fn finish_run(&mut self, exec: &mut Exec, report: &mut RunReport, committed: bool) {
        if committed {
            report.failed_at = exec.crashed.or(exec.hook_failed.then_some(Stage::AfterOk));
        }
        report.action_failed = exec.action_failed;
    }

    /// The teardown of the backup access of the storage the run used, on every
    /// disk; the bitmaps of the other storage are not touched.
    fn teardown(&mut self, store: usize, success: bool) {
        if self.running
            && let Some(q) = self.qemu.as_mut()
        {
            for disk in 0..q.nodes.len() {
                q.teardown(disk, store, success);
            }
        }
    }

    /// Runs the actions of `VmRun` on the world, in order. A failing action
    /// is reported back with `failed` and what that returns replaces the rest.
    fn execute(
        &mut self,
        run: &mut VmRun,
        actions: Vec<VmAction>,
        fault: &Fault,
        ordinary: bool,
    ) -> Exec {
        let mut exec = Exec {
            reply: None,
            crashed: None,
            hook_failed: false,
            record_written: false,
            action_failed: None,
        };
        let mut queue: VecDeque<VmAction> = actions.into();
        while let Some(action) = queue.pop_front() {
            let mut failed = false;
            match &action {
                VmAction::Commit | VmAction::Discard => {}
                VmAction::AddMarkers { snapshot } => {
                    if fault.action == Some(ActionFail::AddMarkers) {
                        failed = true;
                        exec.action_failed = fault.action;
                    } else if let Some(q) = self.qemu.as_mut().filter(|_| self.running) {
                        q.add_markers(snapshot, false);
                    }
                }
                VmAction::AddPendingMarkers { snapshot } => {
                    if let Some(q) = self.qemu.as_mut().filter(|_| self.running) {
                        q.add_markers(snapshot, true);
                    }
                }
                VmAction::WriteRecord { expected, record } => {
                    if self.pmxcfs == *expected {
                        self.record_history.push(self.pmxcfs.take());
                        self.pmxcfs = Some(record.encode());
                        exec.record_written = true;
                    } else {
                        failed = true;
                    }
                }
                VmAction::DropMarkers { keep } => {
                    if fault.action == Some(ActionFail::DropMarkers) {
                        failed = true;
                        exec.action_failed = fault.action;
                    } else if let Some(q) = self.qemu.as_mut().filter(|_| self.running) {
                        q.drop_markers(keep);
                    }
                }
                VmAction::ReplyOk => exec.reply = Some(true),
                VmAction::ReplyError => exec.reply = Some(false),
            }
            if failed {
                queue = run.failed(&action).into();
                continue;
            }
            let stage = match &action {
                VmAction::Commit => Some(Stage::AfterCommit),
                VmAction::AddMarkers { .. } | VmAction::AddPendingMarkers { .. } => {
                    Some(Stage::AfterMarkers)
                }
                VmAction::WriteRecord { .. } => Some(Stage::AfterRecord),
                VmAction::ReplyOk => Some(Stage::AfterOk),
                _ => None,
            };
            if fault.stage.is_some() && stage == fault.stage {
                if stage == Some(Stage::AfterOk) {
                    exec.hook_failed = true;
                } else {
                    exec.crashed = stage;
                    exec.reply = None;
                    break;
                }
            }
        }
        let _ = ordinary;
        exec
    }

    async fn snapshot_disk(&self, repo: usize, id: &BlobId, name: &str) -> Result<Vec<u8>, String> {
        let mut reader = self.envs[repo].reader().await;
        let loaded = load_vm_disk(&mut reader, id, name)
            .await
            .map_err(|e| format!("load {name}: {e}"))?;
        let size = loaded.layout.size;
        let table = loaded.layout.chunk_table().map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for entry in table {
            match entry {
                ChunkRef::Zero => {
                    let len = (size - out.len() as u64).min(C) as usize;
                    out.resize(out.len() + len, 0);
                }
                ChunkRef::Data(blob) => out.extend(
                    reader
                        .read_blob(&blob, BLOB_TYPE_DATA)
                        .await
                        .map_err(|e| format!("read {name}: {e}"))?,
                ),
            }
        }
        Ok(out)
    }

    /// The snapshot is the disk as it was at setup, byte for byte, unless the
    /// disk is an increment over a write that bypassed QEMU.
    async fn judge(
        &self,
        repo: usize,
        id: &BlobId,
        plans: &[(String, VmReadPlan)],
        frozen: &[Vec<u8>],
    ) -> Result<(), String> {
        let mut reader = self.envs[repo].reader().await;
        VmSnapshot::open(&mut reader, id)
            .await
            .map_err(|e| format!("the snapshot does not open: {e}"))?;
        for (i, (name, plan)) in plans.iter().enumerate() {
            if matches!(plan, VmReadPlan::Incremental { .. }) && self.tainted[i] {
                continue;
            }
            let got = self.snapshot_disk(repo, id, name).await?;
            if got != frozen[i] {
                return Err(format!(
                    "{name} ({plan:?}) differs from the disk at setup: {}",
                    first_difference(&got, &frozen[i])
                ));
            }
        }
        Ok(())
    }
}

/// What the executor does to the run: stop after an action as if the agent
/// died, or fail an action and go on with `VmRun::failed`.
pub struct Fault {
    stage: Option<Stage>,
    action: Option<ActionFail>,
}

fn spec_fail(spec: &BackupSpec, committed: bool) -> Fault {
    Fault {
        stage: spec
            .fail_at
            .filter(|s| committed && *s != Stage::BeforeCommit),
        action: spec.fail_action.filter(|_| committed),
    }
}

/// Reads one disk from a model of the PVE export: strict and limited to the
/// dirty chunks for a reused bitmap, plain otherwise. Returns what the server
/// of the export saw: the bytes read and the reads outside the dirty parts.
async fn upload(
    writer: &mut W<'_>,
    name: &str,
    frozen: &[u8],
    bits: Option<&BTreeSet<u64>>,
    parent: Option<(BlobId, &[ChunkRef], u64)>,
    reason: Option<FullReason>,
    options: BackupOptions<'_>,
) -> (Result<VmDiskOutcome, Error>, (u64, u64)) {
    let len = frozen.len() as u64;
    let ranges: Option<Vec<Range<u64>>> =
        bits.map(|b| b.iter().map(|&c| c * C..((c + 1) * C).min(len)).collect());
    let mut export = MemExport::new(frozen.to_vec()).min_block(512);
    if let Some(r) = &ranges {
        export = export.with_bitmap(BITMAP, r.clone()).pve_strict(true);
    }
    let limits = Limits::default();
    let (client_side, server_side) = tokio::io::duplex(1 << 20);
    let server = tokio::spawn(async move {
        let mut export = export;
        let served = serve(server_side, &mut export, &limits).await;
        (served, export)
    });
    let mut table = parent.map(|(_, t, size)| SliceTable::sized(t, size));
    let parent = parent
        .zip(table.as_mut())
        .map(|((id, _, _), t)| VmDiskParent {
            snapshot_id: id,
            table: t,
        });
    let result = if ranges.is_some() {
        match Client::handshake_dirty_only(client_side, "", BITMAP, limits).await {
            Ok(client) => {
                let mut source = NbdSource::dirty_only(client);
                let r = read_disk(writer, name, &mut source, parent, reason, options).await;
                let _ = source.into_client().disconnect().await;
                r
            }
            Err(e) => Err(Error::InvalidInput(format!("handshake: {e}"))),
        }
    } else {
        match Client::handshake(client_side, "", &[], limits).await {
            Ok(client) => {
                let mut source = NbdSource::new(client);
                let r = read_disk(writer, name, &mut source, parent, reason, options).await;
                let _ = source.into_client().disconnect().await;
                r
            }
            Err(e) => Err(Error::InvalidInput(format!("handshake: {e}"))),
        }
    };
    let (_, export) = server.await.unwrap();
    let outside = if ranges.is_some() {
        export.reads_outside_dirty()
    } else {
        0
    };
    (result, (export.bytes_read(), outside))
}

async fn read_disk<I: ImageSource>(
    writer: &mut W<'_>,
    name: &str,
    source: &mut I,
    parent: Option<VmDiskParent<'_>>,
    reason: Option<FullReason>,
    options: BackupOptions<'_>,
) -> Result<VmDiskOutcome, Error> {
    writer
        .vm_disk(name, source, parent, reason, options, &|_| {})
        .await
}
