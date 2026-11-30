//! The differential property of incremental virtual machine backups: whatever
//! the guest, QEMU, the cluster and the server do, a snapshot of a disk equals
//! the disk as it was when the backup access was set up, unless a write
//! bypassed QEMU since the last full read of the disk. The runs execute the
//! code of the agent and the server (`vm_model`); only the world is modelled.

use std::cell::Cell;

use lodestore_format::image::{FullReason, IMAGE_CHUNK_SIZE};
use lodestore_format::vm::VerificationResult;
use lodestore_format::vm_binding::{CompareResult, VmReadPlan};
use proptest::prelude::*;
use proptest::strategy::Union;
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};

use crate::image_model::C;
use crate::vm_model::{
    ActionFail, BackupSpec, DiskSpec, Event, Lab, LabSpec, Policy, Repo, RunReport, Stage, Tamper,
    WriteOp, WriteStage,
};

const _: () = assert!(C == IMAGE_CHUNK_SIZE);

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn disk(chunks: usize) -> DiskSpec {
    DiskSpec {
        fills: (0..chunks).map(|i| Some(i as u8 + 1)).collect(),
        tail: 0,
    }
}

fn one_disk(chunks: usize) -> LabSpec {
    LabSpec {
        disks: vec![disk(chunks)],
        shared: false,
    }
}

fn write(disk: u8, chunk: u8) -> WriteOp {
    WriteOp {
        disk,
        chunk,
        off: 0,
        len: 4096,
        delta: 7,
    }
}

fn backup() -> Event {
    Event::Backup(BackupSpec::new(Policy::A, Repo::R1))
}

fn backup_failing(stage: Stage) -> Event {
    let mut spec = BackupSpec::new(Policy::A, Repo::R1);
    spec.fail_at = Some(stage);
    Event::Backup(spec)
}

fn verification() -> Event {
    Event::Verification {
        policy: Policy::A,
        repo: Repo::R1,
    }
}

fn plan_name(plan: &VmReadPlan) -> String {
    match plan {
        VmReadPlan::Incremental { .. } => "incremental".to_owned(),
        VmReadPlan::Full(r) => r.as_str().to_owned(),
        VmReadPlan::FailRestart(r) => format!("fail-{}", r.as_str()),
    }
}

fn plans(report: &RunReport) -> Vec<String> {
    report.disks.iter().map(|d| plan_name(&d.plan)).collect()
}

fn all_full(report: &RunReport, reason: FullReason) -> bool {
    !report.disks.is_empty()
        && report
            .disks
            .iter()
            .all(|d| matches!(d.plan, VmReadPlan::Full(r) if r == reason))
}

async fn run_events(
    spec: &LabSpec,
    tamper: Option<Tamper>,
    skew_days: i64,
    events: Vec<Event>,
) -> (Vec<RunReport>, Result<(), String>) {
    let mut lab = Lab::new(spec, tamper, skew_days).await;
    let result = lab.run(events).await;
    (lab.reports, result)
}

fn ok(spec: &LabSpec, events: Vec<Event>) -> Vec<RunReport> {
    let (reports, result) = rt().block_on(run_events(spec, None, 0, events));
    result.unwrap_or_else(|e| panic!("{e}"));
    reports
}

/// The scenario holds without the substitution and the property fails with it.
fn caught(spec: &LabSpec, tamper: Tamper, events: Vec<Event>) {
    ok(spec, events.clone());
    let (_, result) = rt().block_on(run_events(spec, Some(tamper), 0, events));
    match result {
        Ok(()) => panic!("{tamper:?} was not caught"),
        Err(found) => println!("{tamper:?} caught: {found}"),
    }
}

/// No result of the comparison of a verification read is a mismatch, and no
/// result checks more chunks than the disk has.
fn no_false_positive(reports: &[RunReport]) -> Result<(), String> {
    for (n, report) in reports.iter().enumerate() {
        for disk in &report.disks {
            let Some(compare) = &disk.compare else {
                continue;
            };
            let (checked, total) = compare.coverage();
            if checked > total {
                return Err(format!(
                    "run {n}: {} checked {checked} of {total}",
                    disk.name
                ));
            }
            if let CompareResult::Mismatch { first, .. } = compare {
                return Err(format!(
                    "run {n}: a mismatch of {} at {first:?} without a write around QEMU",
                    disk.name
                ));
            }
        }
    }
    Ok(())
}

/// An increment reads no more than its dirty chunks and never asks the strict
/// export for anything outside them.
fn bounded(reports: &[RunReport]) -> Result<(), String> {
    for (n, report) in reports.iter().enumerate() {
        for disk in &report.disks {
            if !matches!(disk.plan, VmReadPlan::Incremental { .. }) {
                continue;
            }
            if disk.outside != 0 {
                return Err(format!(
                    "run {n}: {} read outside the dirty parts",
                    disk.name
                ));
            }
            if disk.bytes_read > disk.dirty_chunks * C {
                return Err(format!(
                    "run {n}: {} read {} bytes for {} dirty chunks",
                    disk.name, disk.bytes_read, disk.dirty_chunks
                ));
            }
        }
    }
    Ok(())
}

#[test]
/// A write, a full backup, a write and an increment: both snapshots equal the
/// disk at setup and the increment reads exactly the dirty chunk.
fn vm_props_trace_write_backup_backup() {
    let reports = ok(
        &one_disk(3),
        vec![
            Event::Write(write(0, 1)),
            backup(),
            Event::Write(write(0, 0)),
            backup(),
        ],
    );
    let [first, second] = &reports[..] else {
        panic!("two runs expected");
    };
    assert!(matches!(first.disks[0].plan, VmReadPlan::Full(_)));
    assert!(
        matches!(second.disks[0].plan, VmReadPlan::Incremental { .. }),
        "the second run is not an increment: {:?}",
        second.disks[0].plan
    );
    assert_eq!(second.disks[0].bytes_read, C);
    assert_eq!(second.disks[0].outside, 0);
}

// ---------------------------------------------------------------------------
// Scenarios.

#[test]
/// R1: a rollback to a saved state loads an older bitmap and its marker.
fn vm_props_scenario_vmstate_rollback() {
    let reports = ok(
        &one_disk(3),
        vec![
            backup(),
            Event::SnapshotWithState,
            Event::Write(write(0, 0)),
            backup(),
            Event::RollbackWithState,
            backup(),
        ],
    );
    assert_eq!(plans(&reports[1]), ["incremental"]);
    assert!(all_full(&reports[2], FullReason::VmStateLoaded));
}

#[test]
/// R2: the record changes between the request for the table and the lock.
fn vm_props_scenario_interleaved_backup() {
    let reports = ok(
        &one_disk(3),
        vec![
            backup(),
            Event::Write(write(0, 0)),
            Event::Interleave {
                events: vec![Event::Migrate, backup(), Event::Migrate],
            },
            backup(),
        ],
    );
    assert!(all_full(&reports[2], FullReason::RecordChanged));
}

#[test]
fn vm_props_scenario_hibernate_resume() {
    let reports = ok(
        &one_disk(3),
        vec![
            backup(),
            Event::Write(write(0, 2)),
            Event::Hibernate,
            Event::Resume,
            Event::Write(write(0, 1)),
            backup(),
        ],
    );
    assert_eq!(plans(&reports[1]), ["incremental"]);
    assert_eq!(reports[1].disks[0].bytes_read, 2 * C);
}

#[test]
fn vm_props_scenario_server_lie_and_record_rollback() {
    let reports = ok(
        &one_disk(2),
        vec![
            backup(),
            Event::ServerLie,
            backup(),
            backup(),
            Event::RecordRollback,
            backup(),
        ],
    );
    assert!(all_full(&reports[1], FullReason::ParentUnverified));
    assert_eq!(plans(&reports[2]), ["incremental"]);
    assert!(matches!(
        reports[3].disks[0].plan,
        VmReadPlan::Full(
            FullReason::ParentNotNewest | FullReason::VmStateLoaded | FullReason::RecordChanged
        )
    ));
}

#[test]
/// R2-03: the markers of the old consumer stay when the action fails.
fn vm_props_scenario_failed_markers() {
    let mut drop_fails = BackupSpec::new(Policy::A, Repo::R1);
    drop_fails.fail_action = Some(ActionFail::DropMarkers);
    let reports = ok(
        &one_disk(3),
        vec![
            backup(),
            Event::Write(write(0, 0)),
            Event::Backup(drop_fails),
            Event::RecordRollback,
            backup(),
            Event::Write(write(0, 1)),
            backup(),
        ],
    );
    assert_eq!(reports[1].action_failed, Some(ActionFail::DropMarkers));
    assert!(all_full(&reports[2], FullReason::VmStateLoaded));
    assert_eq!(plans(&reports[3]), ["incremental"]);
}

#[test]
/// A run of another policy, repository or tool takes the bitmap over: ours reads in full.
fn vm_props_scenario_foreign_attach() {
    let reports = ok(
        &one_disk(3),
        vec![backup(), Event::ForeignAttach { skew_days: 30 }, backup()],
    );
    assert!(all_full(&reports[2], FullReason::BitmapOtherConsumer));
}

#[test]
/// A run that fails after PVE dropped the bitmap must not leave the previous
/// consumer's marker behind: its increment would miss everything before it.
fn vm_props_scenario_new_then_failure() {
    let mut failing = BackupSpec::new(Policy::B, Repo::R1);
    failing.fail_at = Some(Stage::BeforeCommit);
    let reports = ok(
        &one_disk(3),
        vec![
            backup(),
            Event::Write(write(0, 0)),
            Event::Backup(failing),
            backup(),
        ],
    );
    assert!(all_full(&reports[2], FullReason::VmStateLoaded));
}

/// A run after which the agent answered `use` and PVE started a new bitmap
/// anyway, failing after the disks were read.
fn recreated_then(fail: impl FnOnce(&mut BackupSpec)) -> Vec<Event> {
    let mut spec = BackupSpec::new(Policy::A, Repo::R1);
    spec.recreate_on_use = true;
    fail(&mut spec);
    vec![
        backup(),
        Event::Write(write(0, 0)),
        Event::Backup(spec),
        backup(),
    ]
}

#[test]
/// PVE replaced a bitmap the agent answered `use` for and the run failed:
/// the old record and marker must not vouch for the new bitmap.
fn vm_props_scenario_recreated_on_use_then_failure() {
    for events in [
        recreated_then(|s| s.fail_at = Some(Stage::BeforeCommit)),
        recreated_then(|s| s.crash_after_read = true),
    ] {
        let reports = ok(&one_disk(3), events);
        assert!(
            all_full(&reports[1], FullReason::BitmapRecreated),
            "{:?}",
            plans(&reports[1])
        );
        assert!(
            !reports[2].incremental(),
            "an increment over the new bitmap: {:?}",
            plans(&reports[2])
        );
    }
}

// ---------------------------------------------------------------------------
// Negative controls: each one changes an input of VmRun or the order of its
// actions and the property must find it.

#[test]
fn vm_props_keep_markers_on_recreate_is_caught() {
    caught(
        &one_disk(3),
        Tamper::KeepMarkersOnRecreate,
        recreated_then(|s| s.crash_after_read = true),
    );
}

#[test]
fn vm_props_size_from_record_is_caught() {
    caught(
        &one_disk(2),
        Tamper::SizeFromRecord,
        vec![backup(), Event::Resize { disk: 0, units: 8 }, backup()],
    );
}

#[test]
fn vm_props_ok_before_commit_is_caught() {
    caught(
        &one_disk(3),
        Tamper::OkBeforeCommit,
        vec![
            backup(),
            Event::Write(write(0, 0)),
            backup_failing(Stage::BeforeCommit),
            backup(),
        ],
    );
}

#[test]
fn vm_props_stale_record_at_open_is_caught() {
    caught(
        &one_disk(3),
        Tamper::StaleRecordAtOpen,
        vec![
            backup(),
            Event::Write(write(0, 0)),
            Event::Interleave {
                events: vec![Event::Migrate, backup(), Event::Migrate],
            },
            backup(),
        ],
    );
}

#[test]
fn vm_props_marker_always_present_is_caught() {
    caught(
        &one_disk(3),
        Tamper::MarkerAlwaysPresent,
        vec![
            backup(),
            Event::SnapshotWithState,
            Event::Write(write(0, 0)),
            backup(),
            Event::RollbackWithState,
            backup(),
        ],
    );
}

#[test]
fn vm_props_shared_ignored_is_caught() {
    let spec = LabSpec {
        disks: vec![disk(2), disk(2)],
        shared: true,
    };
    caught(
        &spec,
        Tamper::SharedIgnored,
        vec![backup(), Event::SharedWrite(write(1, 0)), backup()],
    );
}

#[test]
fn vm_props_teardown_without_merge_is_caught() {
    let mut writing = BackupSpec::new(Policy::A, Repo::R1);
    writing.write_during = Some((WriteStage::AfterSetup, write(0, 0)));
    caught(
        &one_disk(3),
        Tamper::TeardownWithoutMerge,
        vec![backup(), Event::Backup(writing), backup()],
    );
}

#[test]
fn vm_props_keep_markers_on_new_is_caught() {
    let mut failing = BackupSpec::new(Policy::B, Repo::R1);
    failing.fail_at = Some(Stage::BeforeCommit);
    caught(
        &one_disk(3),
        Tamper::KeepMarkersOnNew,
        vec![
            backup(),
            Event::Write(write(0, 0)),
            Event::Backup(failing),
            backup(),
        ],
    );
}

#[test]
/// Hiding the record of another consumer is not enough to break a run: the
/// disk is read in full, its markers go, and the server refuses the table of
/// another policy. The property keeps holding with the substitution.
fn vm_props_record_of_own_policy_is_harmless() {
    let mut failing = BackupSpec::new(Policy::B, Repo::R1);
    failing.fail_at = Some(Stage::BeforeCommit);
    let events = vec![
        backup(),
        Event::Write(write(0, 0)),
        Event::Backup(failing),
        backup(),
        Event::Backup(BackupSpec::new(Policy::B, Repo::R1)),
        backup(),
    ];
    let (_, result) = rt().block_on(run_events(
        &one_disk(3),
        Some(Tamper::RecordOfOwnPolicy),
        0,
        events,
    ));
    result.unwrap();
}

#[test]
/// R2-02: a rollback between the verification read and the increment.
fn vm_props_verification_rollback_inconclusive() {
    let reports = ok(&one_disk(3), rollback_scenario());
    let last = reports.last().unwrap();
    assert_eq!(plans(last), ["incremental"]);
    let compare = last.disks[0].compare.as_ref().expect("a pending read");
    assert_eq!(compare.result(), VerificationResult::Inconclusive);
    no_false_positive(&reports).unwrap();
}

fn rollback_scenario() -> Vec<Event> {
    vec![
        backup(),
        backup(),
        Event::SnapshotWithState,
        Event::Write(write(0, 1)),
        verification(),
        Event::RollbackWithState,
        backup(),
    ]
}

#[test]
fn vm_props_pending_marker_ignored_is_caught() {
    let spec = one_disk(3);
    let (reports, result) = rt().block_on(run_events(&spec, None, 0, rollback_scenario()));
    result.unwrap();
    no_false_positive(&reports).unwrap();
    let (reports, result) = rt().block_on(run_events(
        &spec,
        Some(Tamper::PendingMarkerIgnored),
        0,
        rollback_scenario(),
    ));
    result.unwrap();
    assert!(
        no_false_positive(&reports).is_err(),
        "a pending marker nobody checks gave no false mismatch"
    );
}

// ---------------------------------------------------------------------------
// Generators.

#[derive(Debug, Clone)]
struct Case {
    lab: LabSpec,
    events: Vec<Event>,
}

fn write_op() -> impl Strategy<Value = WriteOp> {
    (0u8..2, 0u8..8, any::<u32>(), 1u16..=8192, any::<u8>()).prop_map(
        |(disk, chunk, off, len, delta)| WriteOp {
            disk,
            chunk,
            off,
            len,
            delta,
        },
    )
}

fn policy() -> impl Strategy<Value = Policy> {
    prop_oneof![6 => Just(Policy::A), 2 => Just(Policy::B)]
}

fn repo() -> impl Strategy<Value = Repo> {
    prop_oneof![8 => Just(Repo::R1), 1 => Just(Repo::R2)]
}

fn backup_spec() -> impl Strategy<Value = BackupSpec> {
    (
        policy(),
        repo(),
        proptest::option::weighted(0.3, proptest::sample::select(Stage::ALL.to_vec())),
        proptest::option::weighted(
            0.35,
            (
                proptest::sample::select(WriteStage::ALL.to_vec()),
                write_op(),
            ),
        ),
        proptest::option::weighted(
            0.12,
            proptest::sample::select(vec![ActionFail::AddMarkers, ActionFail::DropMarkers]),
        ),
    )
        .prop_map(
            |(policy, repo, fail_at, write_during, fail_action)| BackupSpec {
                fail_at,
                write_during,
                fail_action,
                ..BackupSpec::new(policy, repo)
            },
        )
}

fn interleave() -> impl Strategy<Value = Event> {
    prop_oneof![
        3 => Just(vec![Event::Migrate, backup(), Event::Migrate]),
        1 => Just(vec![Event::Backup(BackupSpec::new(Policy::B, Repo::R1))]),
        1 => write_op().prop_map(|op| vec![Event::Write(op)]),
        1 => Just(vec![Event::Restart]),
    ]
    .prop_map(|events| Event::Interleave { events })
}

fn event(bypass: bool, verification_heavy: bool) -> impl Strategy<Value = Event> {
    let verified = if verification_heavy { 6 } else { 2 };
    let mut choices: Vec<(u32, BoxedStrategy<Event>)> = vec![
        (9, write_op().prop_map(Event::Write).boxed()),
        (2, write_op().prop_map(Event::SharedWrite).boxed()),
        (14, backup_spec().prop_map(Event::Backup).boxed()),
        (
            verified,
            (policy(), repo())
                .prop_map(|(policy, repo)| Event::Verification { policy, repo })
                .boxed(),
        ),
        (1, Just(Event::Restart).boxed()),
        (1, Just(Event::Stop).boxed()),
        (2, Just(Event::Start).boxed()),
        (
            2,
            (0u8..2, 1u16..=2048)
                .prop_map(|(disk, units)| Event::Resize { disk, units })
                .boxed(),
        ),
        (2, Just(Event::Migrate).boxed()),
        (3, Just(Event::SnapshotWithState).boxed()),
        (3, Just(Event::RollbackWithState).boxed()),
        (1, Just(Event::Hibernate).boxed()),
        (2, Just(Event::Resume).boxed()),
        (
            1,
            (-30i64..=30)
                .prop_map(|skew_days| Event::ForeignAttach { skew_days })
                .boxed(),
        ),
        (1, Just(Event::ServerLie).boxed()),
        (1, Just(Event::RecordRollback).boxed()),
        (2, interleave().boxed()),
    ];
    if bypass {
        choices.push((1, write_op().prop_map(Event::BypassWrite).boxed()));
    }
    Union::new_weighted(choices)
}

fn lab_spec() -> impl Strategy<Value = LabSpec> {
    let fills = proptest::collection::vec(
        prop_oneof![5 => any::<u8>().prop_map(Some), 1 => Just(None)],
        1..=3,
    );
    let tail = proptest::sample::select(vec![0u64, 512, 1 << 20]);
    let one = (fills, tail).prop_map(|(fills, tail)| DiskSpec { fills, tail });
    (
        proptest::collection::vec(one, 1..=2),
        proptest::bool::weighted(0.4),
    )
        .prop_map(|(disks, shared)| LabSpec { disks, shared })
}

/// A stretch of the life of a VM that has to hold together to reach a rule of
/// the decision: a chain, a resize, a rollback to a saved state, a run between
/// the request for the table and the lock, a shared disk, a hibernation, a
/// foreign consumer, a lying server, a verification read.
fn fragment(verification_heavy: bool) -> BoxedStrategy<Vec<Event>> {
    let w = write_op;
    let spec = backup_spec;
    let verified = if verification_heavy { 6 } else { 1 };
    let base = prop_oneof![
        4 => (w(), spec(), w(), spec()).prop_map(|(w1, s1, w2, s2)| vec![
            backup(), Event::Write(w1), Event::Backup(s1), Event::Write(w2), Event::Backup(s2),
        ]),
        3 => (w(), 0u8..2, 1u16..=2048).prop_map(|(w1, disk, units)| vec![
            backup(), Event::Write(w1), Event::Resize { disk, units }, backup(), backup(),
        ]),
        10 => (
            proptest::sample::select(Stage::ALL.to_vec()),
            proptest::sample::select(WriteStage::ALL.to_vec()),
            w(), w(), w(),
        ).prop_map(|(fail_at, stage, w1, w2, w3)| {
            let mut failing = BackupSpec::new(Policy::A, Repo::R1);
            failing.fail_at = Some(fail_at);
            failing.write_during = Some((stage, w2));
            vec![backup(), Event::Write(w1), Event::Backup(failing), Event::Write(w3), backup()]
        }),
        3 => (w(), w(), spec(), spec()).prop_map(|(w1, w2, s1, s2)| vec![
            backup(), Event::SnapshotWithState, Event::Write(w1), Event::Backup(s1),
            Event::RollbackWithState, Event::Write(w2), Event::Backup(s2),
        ]),
        2 => (w(), interleave(), spec()).prop_map(|(w1, i, s)| vec![
            backup(), Event::Write(w1), i, Event::Backup(s),
        ]),
        2 => (w(), w(), spec()).prop_map(|(w1, w2, s)| vec![
            backup(), Event::SharedWrite(w1), Event::Write(w2), Event::Backup(s),
        ]),
        2 => (w(), w(), spec()).prop_map(|(w1, w2, s)| vec![
            backup(), Event::Write(w1), Event::Hibernate, Event::Resume, Event::Write(w2),
            Event::Backup(s),
        ]),
        1 => (-30i64..=30, spec()).prop_map(|(skew_days, s)| vec![
            backup(), Event::ForeignAttach { skew_days }, Event::Backup(s),
        ]),
        3 => (w(), w()).prop_map(|(w1, w2)| vec![
            backup(), Event::Write(w1), Event::Migrate, Event::Write(w2), backup(),
        ]),
        verified => (w(), w(), w(), spec()).prop_map(|(w1, w2, w3, s)| vec![
            backup(), Event::Write(w1), verification(), Event::Write(w2), Event::Backup(s),
            Event::Write(w3), verification(), backup(),
        ]),
        verified => (w(), w(), spec()).prop_map(|(w1, w2, s)| vec![
            backup(), backup(), Event::SnapshotWithState, Event::Write(w1), verification(),
            Event::RollbackWithState, Event::Write(w2), Event::Backup(s),
        ]),
        1 => (w(), spec(), spec()).prop_map(|(w1, s1, s2)| vec![
            backup(), Event::ServerLie, Event::Backup(s1), Event::Write(w1),
            Event::RecordRollback, Event::Backup(s2),
        ]),
        1 => (w(), spec()).prop_map(|(w1, s)| vec![
            backup(), Event::Write(w1), Event::Restart, Event::Backup(s),
        ]),
        1 => (w(), spec()).prop_map(|(w1, s)| vec![
            backup(), Event::Stop, Event::Backup(s), Event::Start, Event::Write(w1), backup(),
        ]),
    ]
    .boxed();
    if verification_heavy {
        return base;
    }
    let recreated = (w(), spec(), any::<bool>(), w()).prop_map(|(w1, mut s, crash, w2)| {
        s.recreate_on_use = true;
        s.crash_after_read = crash;
        vec![
            backup(),
            Event::Write(w1),
            Event::Backup(s),
            Event::Write(w2),
            backup(),
        ]
    });
    prop_oneof![35 => base, 2 => recreated].boxed()
}

fn case(bypass: bool, verification_heavy: bool, loose: usize) -> impl Strategy<Value = Case> {
    (
        lab_spec(),
        proptest::collection::vec(event(bypass, verification_heavy), 0..=loose),
        (fragment(verification_heavy), fragment(verification_heavy)),
        proptest::collection::vec(event(bypass, verification_heavy), 0..=loose),
    )
        .prop_map(|(lab, before, (first, second), after)| {
            let mut events = before;
            events.extend(first);
            events.extend(second);
            events.extend(after);
            Case { lab, events }
        })
}

fn cases() -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(16)
}

fn new_runner(regressions: &'static str, cases: u32) -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            failure_persistence: Some(Box::new(FileFailurePersistence::Direct(regressions))),
            ..Config::with_cases(cases)
        },
        TestRng::deterministic_rng(RngAlgorithm::ChaCha),
    )
}

const REGRESSIONS: &str = "tests/proptest-regressions/vm_props.txt";

fn fail(message: String) -> TestCaseError {
    TestCaseError::fail(message)
}

#[derive(Default)]
struct Tally {
    runs: Cell<u64>,
    verifications: Cell<u64>,
    incrementals: Cell<u64>,
    recreated: Cell<u64>,
    other_consumer: Cell<u64>,
    size_changed: Cell<u64>,
    state_loaded: Cell<u64>,
    record_changed: Cell<u64>,
    shared: Cell<u64>,
    migrated_increment: Cell<u64>,
    failed_at: [Cell<u64>; 5],
    wrote_at: [Cell<u64>; 3],
    compared: Cell<u64>,
    mismatches: Cell<u64>,
    inconclusive: Cell<u64>,
}

impl Tally {
    fn add(&self, reports: &[RunReport]) {
        let bump = |cell: &Cell<u64>| cell.set(cell.get() + 1);
        for report in reports {
            bump(&self.runs);
            if report.verification {
                bump(&self.verifications);
            }
            if report.incremental() {
                bump(&self.incrementals);
                if report.migrated {
                    bump(&self.migrated_increment);
                }
            }
            let reasons = report.reasons();
            for (reason, cell) in [
                (FullReason::BitmapRecreated, &self.recreated),
                (FullReason::BitmapOtherConsumer, &self.other_consumer),
                (FullReason::SizeChanged, &self.size_changed),
                (FullReason::VmStateLoaded, &self.state_loaded),
                (FullReason::RecordChanged, &self.record_changed),
                (FullReason::DiskShared, &self.shared),
            ] {
                if reasons.contains(&reason) {
                    bump(cell);
                }
            }
            if let Some(stage) = report.failed_at {
                bump(&self.failed_at[Stage::ALL.iter().position(|s| *s == stage).unwrap()]);
            }
            if let Some(stage) = report.wrote_at {
                bump(&self.wrote_at[WriteStage::ALL.iter().position(|s| *s == stage).unwrap()]);
            }
            for disk in &report.disks {
                if let Some(compare) = &disk.compare {
                    match compare {
                        CompareResult::Inconclusive => bump(&self.inconclusive),
                        CompareResult::Mismatch { .. } => bump(&self.mismatches),
                        _ => bump(&self.compared),
                    }
                }
            }
        }
    }

    fn report(&self, name: &str) {
        println!(
            "{name}: runs={} verifications={} incrementals={} recreated={} other_consumer={} size_changed={} state_loaded={} record_changed={} shared={} migrated_increment={} failed_at={:?} wrote_at={:?} compared={} mismatches={} inconclusive={}",
            self.runs.get(),
            self.verifications.get(),
            self.incrementals.get(),
            self.recreated.get(),
            self.other_consumer.get(),
            self.size_changed.get(),
            self.state_loaded.get(),
            self.record_changed.get(),
            self.shared.get(),
            self.migrated_increment.get(),
            self.failed_at.iter().map(Cell::get).collect::<Vec<_>>(),
            self.wrote_at.iter().map(Cell::get).collect::<Vec<_>>(),
            self.compared.get(),
            self.mismatches.get(),
            self.inconclusive.get(),
        );
    }
}

fn run_props(
    name: &str,
    strategy: impl Strategy<Value = Case>,
    judge: impl Fn(&Case, &[RunReport]) -> Result<(), String>,
) -> Tally {
    let tally = Tally::default();
    let mut runner = new_runner(REGRESSIONS, cases());
    runner
        .run(&strategy, |case| {
            let (reports, result) =
                rt().block_on(run_events(&case.lab, None, 0, case.events.clone()));
            tally.add(&reports);
            result.map_err(fail)?;
            judge(&case, &reports).map_err(fail)
        })
        .unwrap_or_else(|e| panic!("{e}"));
    tally.report(name);
    tally
}

#[test]
/// A snapshot of every disk equals the disk at setup, whatever happens to the VM.
fn vm_props_incremental_equals_full_read() {
    let tally = run_props("vm_props", case(true, false, 2), |_, reports| {
        bounded(reports)
    });
    if cases() >= 16 {
        let at_least = |cell: &Cell<u64>, n: u64, what: &str| {
            assert!(cell.get() >= n, "too few cases: {what} = {}", cell.get());
        };
        at_least(&tally.incrementals, 4, "increments");
        at_least(&tally.recreated, 1, "bitmap_recreated");
        at_least(&tally.other_consumer, 1, "bitmap_other_consumer");
        at_least(&tally.size_changed, 1, "size_changed");
        at_least(&tally.state_loaded, 1, "vm_state_loaded");
        at_least(&tally.record_changed, 1, "record_changed");
        at_least(&tally.shared, 1, "disk_shared");
        at_least(&tally.migrated_increment, 1, "migrations with an increment");
        for (stage, cell) in Stage::ALL.iter().zip(&tally.failed_at) {
            at_least(cell, 1, &format!("failures at {stage:?}"));
        }
        for (stage, cell) in WriteStage::ALL.iter().zip(&tally.wrote_at) {
            at_least(cell, 1, &format!("writes at {stage:?}"));
        }
    }
}

#[test]
/// The reads of an increment stay inside its dirty chunks, for every run of every case.
fn vm_props_bounded_reads() {
    let tally = run_props("vm_props_bounded", case(true, true, 3), |_, reports| {
        bounded(reports)
    });
    if cases() >= 16 {
        assert!(
            tally.incrementals.get() >= 4,
            "too few cases with an increment"
        );
    }
}

#[test]
/// Without a write around QEMU the comparison of a verification read never
/// finds a mismatch, whatever rollbacks come between the read and the increment.
fn vm_props_verification_no_false_positive() {
    let tally = run_props(
        "vm_props_verification",
        case(false, true, 2),
        |_, reports| no_false_positive(reports),
    );
    if cases() >= 16 {
        assert!(
            tally.compared.get() >= 2,
            "too few cases compared a verification read"
        );
        assert!(
            tally.inconclusive.get() >= 1,
            "too few cases with an inconclusive comparison"
        );
    }
}

/// The decisions of a case, run by run; the clock plays no part in them.
fn decisions(reports: &[RunReport]) -> Vec<(Vec<String>, bool, Option<Stage>)> {
    reports
        .iter()
        .map(|r| (plans(r), r.ok, r.failed_at))
        .collect()
}

#[test]
/// D-02: the decision does not depend on the manifest times the server holds,
/// and a run of ours after a foreign consumer reads in full.
fn vm_props_foreign_attach_clock_skew() {
    let strategy = (case(true, false, 1), prop_oneof![Just(30i64), Just(-30i64)]).prop_map(
        |(mut case, skew)| {
            case.events
                .extend([backup(), Event::ForeignAttach { skew_days: skew }, backup()]);
            (case, skew)
        },
    );
    let mut runner = new_runner(REGRESSIONS, cases());
    runner
        .run(&strategy, |(case, skew)| {
            let plain: Vec<Event> = case
                .events
                .iter()
                .map(|e| match e {
                    Event::ForeignAttach { .. } => Event::ForeignAttach { skew_days: 0 },
                    other => other.clone(),
                })
                .collect();
            let (without, a) = rt().block_on(run_events(&case.lab, None, 0, plain));
            let (with, b) = rt().block_on(run_events(&case.lab, None, skew, case.events.clone()));
            a.map_err(fail)?;
            b.map_err(fail)?;
            if decisions(&without) != decisions(&with) {
                return Err(fail(format!(
                    "the decisions follow the clock: {:?} against {:?}",
                    decisions(&without),
                    decisions(&with)
                )));
            }
            let [.., foreign, ours] = &with[..] else {
                return Err(fail("too few runs".to_owned()));
            };
            let read_in_full = foreign.ok
                && !foreign
                    .disks
                    .iter()
                    .any(|d| matches!(d.plan, VmReadPlan::Full(FullReason::VmStopped)));
            if read_in_full && !all_full(ours, FullReason::BitmapOtherConsumer) {
                return Err(fail(format!(
                    "a run after a foreign consumer read {:?}",
                    plans(ours)
                )));
            }
            Ok(())
        })
        .unwrap_or_else(|e| panic!("{e}"));
}

#[test]
/// A write around QEMU into a chunk the guest does not touch before the next
/// run is a mismatch in that run, and the run after it reads in full.
fn vm_props_bypass_write_detected() {
    let strategy = (1usize..=3).prop_flat_map(|n| {
        (
            Just(n),
            0..n as u8,
            proptest::collection::vec(0u8..8, 0..=2),
            proptest::collection::vec(0u8..8, 0..=2),
        )
    });
    let mut runner = new_runner(REGRESSIONS, cases());
    runner
        .run(&strategy, |(n, hit, before, between)| {
            let other = |chunk: u8| {
                let chunk = chunk % n as u8;
                (chunk != hit).then(|| Event::Write(write(0, chunk)))
            };
            let mut events = vec![backup()];
            events.extend(before.into_iter().filter_map(other));
            events.push(Event::BypassWrite(write(0, hit)));
            events.push(verification());
            events.extend(between.into_iter().filter_map(other));
            events.extend([backup(), backup()]);
            let (reports, result) = rt().block_on(run_events(&one_disk(n), None, 0, events));
            result.map_err(fail)?;
            let [.., checked, next] = &reports[..] else {
                return Err(fail("too few runs".to_owned()));
            };
            match &checked.disks[0].compare {
                Some(CompareResult::Mismatch { first, .. }) if first.contains(&u64::from(hit)) => {}
                other => {
                    return Err(fail(format!(
                        "a write around QEMU into chunk {hit} was not found: {other:?}"
                    )));
                }
            }
            if !all_full(next, FullReason::ParentUnreliable) {
                return Err(fail(format!(
                    "the run after a mismatch read {:?}",
                    plans(next)
                )));
            }
            Ok(())
        })
        .unwrap_or_else(|e| panic!("{e}"));
}
