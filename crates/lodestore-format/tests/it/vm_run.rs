use std::collections::{BTreeMap, VecDeque};

use lodestore_format::image::FullReason;
use lodestore_format::source::SourceKey;
use lodestore_format::vm::{ConsumerRecord, PendingVerification, RecordDisk};
use lodestore_format::vm_binding::{
    BitmapState, CompareResult, ParentAnswer, ParentDisk, RecordRead, VmBitmapMode, VmReadPlan,
};
use lodestore_format::vm_run::{
    DiskDone, DiskFacts, DiskFailure, Fetch, JobVerdict, OpenInput, RunRefusal, VmAction, VmJob,
    VmRun, VolumeInput,
};
use proptest::prelude::*;

use crate::vm_binding::{SEEN, UUID, digest, record};

const MIB: u64 = 1 << 20;
const X: [u8; 32] = [0x11; 32];
const F: [u8; 32] = [0x33; 32];
const NEW: [u8; 32] = [0x44; 32];

fn job(verification: bool) -> VmJob {
    VmJob {
        id: "job-1".to_owned(),
        key: SourceKey::proxmox_vm("cluster-a", UUID).unwrap(),
        repository: [7; 16],
        policy: "daily".to_owned(),
        storage: "lodestore".to_owned(),
        verification,
    }
}

fn bytes() -> Option<Vec<u8>> {
    Some(b"record-bytes".to_vec())
}

fn with_pending() -> ConsumerRecord {
    let mut rec = record();
    rec.pending = Some(PendingVerification {
        snapshot: F,
        disks: vec![RecordDisk {
            name: "scsi0".to_owned(),
            size: 8 * MIB,
            table: digest(8 * MIB, 3),
        }],
    });
    rec
}

fn answer(seed: u8) -> ParentAnswer {
    ParentAnswer::Ok {
        disks: BTreeMap::from([(
            "scsi0".to_owned(),
            ParentDisk {
                size: 8 * MIB,
                digest: digest(8 * MIB, seed),
            },
        )]),
    }
}

fn seen(pending_marker: bool) -> BitmapState {
    BitmapState::Seen {
        main: true,
        recording: true,
        consumer_markers: 1,
        marker_for_record: true,
        pending_marker,
    }
}

fn open_input(storeid: &str, record_now: Option<Vec<u8>>, bitmap: BitmapState) -> OpenInput {
    OpenInput {
        storeid: storeid.to_owned(),
        devices: vec![("drive-scsi0".to_owned(), 8 * MIB)],
        record_now,
        vm_running: true,
        disks: BTreeMap::from([(
            "scsi0".to_owned(),
            DiskFacts {
                shared: false,
                bitmap,
            },
        )]),
    }
}

fn volume(mode: Option<VmBitmapMode>) -> VolumeInput {
    VolumeInput {
        device: "drive-scsi0".to_owned(),
        bitmap_mode: mode,
        size: 8 * MIB,
    }
}

fn done(incremental: bool, compare: Option<CompareResult>) -> DiskDone {
    DiskDone {
        digest: digest(8 * MIB, 9),
        incremental,
        compare,
    }
}

/// A run with `record` as consumer, opened and given `mode`; the disk is not read yet.
fn ready(
    verification: bool,
    record: Option<ConsumerRecord>,
    bitmap: BitmapState,
    mode: Option<VmBitmapMode>,
) -> (VmRun, Vec<(String, VmReadPlan)>) {
    let (read, record_bytes) = match record {
        Some(r) => (RecordRead::Found(r), bytes()),
        None => (RecordRead::Missing, None),
    };
    let (mut run, fetch) = VmRun::start(job(verification), record_bytes.clone(), read);
    let parent = if fetch.parent.is_some() {
        answer(1)
    } else {
        ParentAnswer::NotAsked
    };
    let f = if fetch.verification.is_some() {
        answer(3)
    } else {
        ParentAnswer::NotAsked
    };
    let store = run.parents(parent, f);
    run.open(open_input(store, record_bytes, bitmap)).unwrap();
    let plans = run.data(vec![volume(mode)], false).unwrap();
    (run, plans)
}

#[test]
fn vm_run_start_fetches_only_a_record_of_its_own() {
    let own = || RecordRead::Found(record());
    let (_, fetch) = VmRun::start(job(false), bytes(), own());
    assert_eq!(
        fetch,
        Fetch {
            parent: Some((X, vec!["scsi0".to_owned()])),
            verification: None
        }
    );
    let (_, fetch) = VmRun::start(job(false), bytes(), RecordRead::Found(with_pending()));
    assert_eq!(fetch.verification, Some((F, vec!["scsi0".to_owned()])));

    let mut restart = record();
    restart.restart = Some(FullReason::UnalignedDirty);
    let mut policy = record();
    policy.policy = "weekly".to_owned();
    let mut repo = record();
    repo.repository = [8; 16];
    let mut storage = record();
    storage.storage = "other".to_owned();
    let mut key = record();
    key.key = SourceKey::proxmox_vm("cluster-a", "5f0c1d2e-0000-4000-8000-000000000002").unwrap();
    for read in [
        RecordRead::Found(restart),
        RecordRead::Found(policy),
        RecordRead::Found(repo),
        RecordRead::Found(storage),
        RecordRead::Found(key),
        RecordRead::Missing,
        RecordRead::Unreadable,
    ] {
        let (_, fetch) = VmRun::start(job(false), bytes(), read);
        assert_eq!(fetch, Fetch::default());
    }
    let (_, fetch) = VmRun::start(job(true), bytes(), RecordRead::Found(with_pending()));
    assert_eq!(fetch, Fetch::default());
}

#[test]
fn vm_run_parents_name_the_storage() {
    let (mut run, _) = VmRun::start(job(false), bytes(), RecordRead::Missing);
    assert_eq!(
        run.parents(ParentAnswer::NotAsked, ParentAnswer::NotAsked),
        "lodestore"
    );
    let (mut run, _) = VmRun::start(job(true), bytes(), RecordRead::Missing);
    assert_eq!(
        run.parents(ParentAnswer::NotAsked, ParentAnswer::NotAsked),
        "lodestore-verify"
    );
}

#[test]
fn vm_run_open_refusals() {
    let fresh = || VmRun::start(job(false), bytes(), RecordRead::Found(record())).0;
    let refused = |input: OpenInput| fresh().open(input).unwrap_err();

    assert_eq!(
        refused(open_input("lodestore-verify", bytes(), SEEN)),
        RunRefusal::WrongStorage
    );
    assert_eq!(
        VmRun::start(job(true), bytes(), RecordRead::Missing)
            .0
            .open(open_input("lodestore", bytes(), SEEN))
            .unwrap_err(),
        RunRefusal::WrongStorage
    );
    for bad in [
        "scsi0",
        "drive-scsi31",
        "drive-tpmstate0",
        "drive-unused0",
        "",
    ] {
        let mut input = open_input("lodestore", bytes(), SEEN);
        input.devices = vec![(bad.to_owned(), MIB)];
        assert_eq!(refused(input), RunRefusal::BadVolume, "{bad:?}");
    }
    let mut twice = open_input("lodestore", bytes(), SEEN);
    twice.devices = vec![
        ("drive-scsi0".to_owned(), MIB),
        ("drive-scsi0".to_owned(), MIB),
    ];
    assert_eq!(refused(twice), RunRefusal::BadVolume);
    let mut many = open_input("lodestore", bytes(), SEEN);
    many.devices = (0..65)
        .map(|i| (format!("drive-scsi{}", i % 31), MIB))
        .collect();
    assert_eq!(refused(many), RunRefusal::BadVolume);

    let mut run = fresh();
    run.open(open_input("lodestore", bytes(), SEEN)).unwrap();
    assert_eq!(
        run.open(open_input("lodestore", bytes(), SEEN))
            .unwrap_err(),
        RunRefusal::BadRequest
    );
    assert_eq!(RunRefusal::BadRequest.code(), "bad_request");
    assert_eq!(RunRefusal::WrongStorage.code(), "wrong_storage");
    assert_eq!(RunRefusal::BadVolume.code(), "bad_volume");
}

#[test]
fn vm_run_open_answers_by_decision() {
    let (mut run, _) = VmRun::start(job(false), bytes(), RecordRead::Found(record()));
    run.parents(answer(1), ParentAnswer::NotAsked);
    let mut input = open_input("lodestore", bytes(), SEEN);
    input
        .devices
        .push(("drive-tpmstate0-backup".to_owned(), MIB));
    input.devices.push(("drive-efidisk0".to_owned(), MIB));
    let answers = run.open(input).unwrap();
    assert_eq!(
        answers,
        BTreeMap::from([("scsi0".to_owned(), "use"), ("efidisk0".to_owned(), "new")])
    );

    let (mut run, _) = VmRun::start(job(true), bytes(), RecordRead::Found(record()));
    run.parents(ParentAnswer::NotAsked, ParentAnswer::NotAsked);
    assert!(
        run.open(open_input("lodestore-verify", bytes(), SEEN))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn vm_run_recreated_lists_the_disks_answered_new() {
    let (mut run, _) = VmRun::start(job(false), bytes(), RecordRead::Found(record()));
    run.parents(answer(1), ParentAnswer::NotAsked);
    let mut input = open_input("lodestore", bytes(), SEEN);
    input
        .devices
        .push(("drive-tpmstate0-backup".to_owned(), MIB));
    input.devices.push(("drive-efidisk0".to_owned(), MIB));
    run.open(input).unwrap();
    assert_eq!(run.recreated(), vec!["efidisk0".to_owned()]);

    let (mut run, _) = VmRun::start(job(true), bytes(), RecordRead::Found(record()));
    run.parents(ParentAnswer::NotAsked, ParentAnswer::NotAsked);
    run.open(open_input("lodestore-verify", bytes(), SEEN))
        .unwrap();
    assert!(run.recreated().is_empty());
}

#[test]
fn vm_run_record_changed_reads_everything_in_full() {
    let (mut run, _) = VmRun::start(job(false), bytes(), RecordRead::Found(record()));
    run.parents(answer(1), ParentAnswer::NotAsked);
    let moved = Some(b"another".to_vec());
    let answers = run
        .open(open_input("lodestore", moved.clone(), SEEN))
        .unwrap();
    assert_eq!(answers, BTreeMap::from([("scsi0".to_owned(), "new")]));
    let plans = run
        .data(vec![volume(Some(VmBitmapMode::New))], false)
        .unwrap();
    assert_eq!(
        plans,
        vec![(
            "scsi0".to_owned(),
            VmReadPlan::Full(FullReason::RecordChanged)
        )]
    );
    assert!(run.disk_done("scsi0", done(false, None)).is_none());
    let actions = run.finish(true, Some(NEW), moved.clone());
    let VmAction::WriteRecord { expected, record } = &actions[2] else {
        panic!("{actions:?}");
    };
    assert_eq!(expected, &moved);
    assert_eq!(record.snapshot, NEW);
}

#[test]
fn vm_run_data_refusals() {
    let fresh = || {
        let (mut run, _) = VmRun::start(job(false), bytes(), RecordRead::Found(record()));
        run.parents(answer(1), ParentAnswer::NotAsked);
        run.open(open_input("lodestore", bytes(), SEEN)).unwrap();
        run
    };
    assert_eq!(
        fresh().data(vec![], false).unwrap_err(),
        RunRefusal::BadVolume
    );
    let other = VolumeInput {
        device: "drive-scsi1".to_owned(),
        ..volume(None)
    };
    assert_eq!(
        fresh().data(vec![other.clone()], false).unwrap_err(),
        RunRefusal::BadVolume
    );
    assert_eq!(
        fresh().data(vec![volume(None), other], false).unwrap_err(),
        RunRefusal::BadVolume
    );
    assert_eq!(
        fresh()
            .data(vec![volume(None), volume(None)], false)
            .unwrap_err(),
        RunRefusal::BadVolume
    );
    let (mut run, _) = VmRun::start(job(false), bytes(), RecordRead::Missing);
    assert_eq!(
        run.data(vec![volume(None)], false).unwrap_err(),
        RunRefusal::BadRequest
    );
}

#[test]
fn vm_run_incremental_finish_order() {
    let (mut run, plans) = ready(false, Some(record()), SEEN, Some(VmBitmapMode::Reuse));
    assert_eq!(
        plans,
        vec![("scsi0".to_owned(), VmReadPlan::Incremental { parent: X })]
    );
    assert!(run.disk_done("scsi0", done(true, None)).is_none());
    let actions = run.finish(true, Some(NEW), bytes());
    let VmAction::WriteRecord { expected, record } = actions[2].clone() else {
        panic!("{actions:?}");
    };
    assert_eq!(expected, bytes());
    assert_eq!(record.snapshot, NEW);
    assert_eq!(record.restart, None);
    assert_eq!(record.disks[0].table, digest(8 * MIB, 9));
    assert_eq!(
        actions,
        vec![
            VmAction::Commit,
            VmAction::AddMarkers { snapshot: NEW },
            VmAction::WriteRecord { expected, record },
            VmAction::DropMarkers { keep: NEW },
            VmAction::ReplyOk,
        ]
    );
    assert_eq!(run.exit(true), JobVerdict::Succeeded);
    assert!(matches!(run.exit(false), JobVerdict::Warnings(_)));
}

#[test]
fn vm_run_first_backup_writes_with_no_expected_bytes() {
    let (mut run, plans) = ready(
        false,
        None,
        BitmapState::Unreadable,
        Some(VmBitmapMode::New),
    );
    assert_eq!(plans[0].1, VmReadPlan::Full(FullReason::NoParent));
    assert!(run.disk_done("scsi0", done(false, None)).is_none());
    let actions = run.finish(true, Some(NEW), None);
    assert!(matches!(
        &actions[2],
        VmAction::WriteRecord { expected: None, .. }
    ));
    assert!(run.disk_done("scsi0", done(true, None)).is_some());
}

#[test]
fn vm_run_done_must_match_the_plan() {
    let (mut run, _) = ready(false, Some(record()), SEEN, Some(VmBitmapMode::Reuse));
    let actions = run.disk_done("scsi0", done(false, None)).unwrap();
    assert!(matches!(&actions[0], VmAction::WriteRecord { record, .. }
        if record.restart == Some(FullReason::StateUnreadable)));
    assert_eq!(actions.last(), Some(&VmAction::ReplyError));

    let (mut run, _) = ready(false, None, SEEN, Some(VmBitmapMode::New));
    assert_eq!(
        run.disk_done("scsi0", done(true, None)).unwrap(),
        vec![VmAction::ReplyError]
    );

    let (mut run, _) = ready(false, None, SEEN, Some(VmBitmapMode::New));
    assert!(run.disk_done("scsi0", done(false, None)).is_none());
    assert!(run.disk_done("scsi0", done(false, None)).is_some());
    let (mut run, _) = ready(false, None, SEEN, Some(VmBitmapMode::New));
    assert!(run.disk_done("scsi9", done(false, None)).is_some());
}

#[test]
fn vm_run_disk_failed_sets_restart_on_the_incremental_path() {
    for (failure, reason) in [
        (DiskFailure::PartialChunk, FullReason::UnalignedDirty),
        (
            DiskFailure::ParentChunkMissing,
            FullReason::ParentUnverified,
        ),
        (DiskFailure::Read, FullReason::StateUnreadable),
    ] {
        let (mut run, _) = ready(false, Some(record()), SEEN, Some(VmBitmapMode::Reuse));
        let actions = run.disk_failed("scsi0", failure);
        assert_eq!(actions.len(), 2);
        let VmAction::WriteRecord { expected, record } = &actions[0] else {
            panic!("{actions:?}");
        };
        assert_eq!((expected, record.restart), (&bytes(), Some(reason)));
        assert_eq!(record.snapshot, X);
        assert_eq!(actions[1], VmAction::ReplyError);
        assert_eq!(run.exit(false), JobVerdict::Failed("vm_not_committed"));
    }
    let (mut run, _) = ready(
        false,
        Some(record()),
        BitmapState::Unreadable,
        Some(VmBitmapMode::New),
    );
    assert_eq!(
        run.disk_failed("scsi0", DiskFailure::Read),
        vec![VmAction::ReplyError]
    );
    assert!(run.disk_failed("scsi0", DiskFailure::Read).is_empty());
}

#[test]
fn vm_run_fail_restart_writes_its_own_code() {
    let (mut run, _) = VmRun::start(job(false), bytes(), RecordRead::Found(record()));
    run.parents(answer(1), ParentAnswer::NotAsked);
    run.open(open_input("lodestore", bytes(), SEEN)).unwrap();
    let grown = VolumeInput {
        size: 12 * MIB,
        ..volume(Some(VmBitmapMode::Reuse))
    };
    let plans = run.data(vec![grown], false).unwrap();
    assert_eq!(plans[0].1, VmReadPlan::FailRestart(FullReason::SizeChanged));
    let actions = run.disk_failed("scsi0", DiskFailure::Read);
    assert!(matches!(&actions[0], VmAction::WriteRecord { record, .. }
        if record.restart == Some(FullReason::SizeChanged)));

    let mut stale = open_input("lodestore", Some(b"moved".to_vec()), SEEN);
    stale.vm_running = true;
    let (mut run, _) = VmRun::start(job(false), bytes(), RecordRead::Found(record()));
    run.parents(answer(1), ParentAnswer::NotAsked);
    run.open(stale).unwrap();
    let plans = run
        .data(vec![volume(Some(VmBitmapMode::Reuse))], false)
        .unwrap();
    assert_eq!(
        plans[0].1,
        VmReadPlan::FailRestart(FullReason::StateUnreadable)
    );
    assert_eq!(
        run.disk_failed("scsi0", DiskFailure::Read),
        vec![VmAction::ReplyError]
    );
}

#[test]
fn vm_run_finish_refuses_a_moved_record_or_missing_disks() {
    let (mut run, _) = ready(false, Some(record()), SEEN, Some(VmBitmapMode::Reuse));
    run.disk_done("scsi0", done(true, None));
    assert_eq!(
        run.finish(true, Some(NEW), Some(b"moved".to_vec())),
        vec![VmAction::Discard, VmAction::ReplyError]
    );
    assert_eq!(run.exit(true), JobVerdict::Failed("vm_not_committed"));

    let (mut run, _) = ready(false, Some(record()), SEEN, Some(VmBitmapMode::Reuse));
    assert_eq!(
        run.finish(true, Some(NEW), bytes()),
        vec![VmAction::Discard, VmAction::ReplyError]
    );
    let (mut run, _) = ready(false, Some(record()), SEEN, Some(VmBitmapMode::Reuse));
    run.disk_done("scsi0", done(true, None));
    assert_eq!(
        run.finish(true, None, bytes()),
        vec![VmAction::Discard, VmAction::ReplyError]
    );
}

#[test]
fn vm_run_finish_without_success_discards() {
    let (mut run, _) = ready(false, Some(record()), SEEN, Some(VmBitmapMode::Reuse));
    assert_eq!(
        run.finish(false, None, None),
        vec![VmAction::Discard, VmAction::ReplyOk]
    );
    assert_eq!(run.exit(false), JobVerdict::Failed("vm_not_committed"));
}

fn restart_of(actions: &[VmAction]) -> Option<Option<FullReason>> {
    actions.iter().find_map(|a| match a {
        VmAction::WriteRecord { expected, record } => {
            assert_eq!(expected, &bytes());
            assert_eq!(record.snapshot, X);
            Some(record.restart)
        }
        _ => None,
    })
}

/// The provider answered `use` and PVE started a new bitmap anyway: a run
/// that ends without a commit, however it ends, leaves `restart`.
#[test]
fn vm_run_bitmap_replaced_after_use_leaves_restart() {
    let replaced = || ready(false, Some(record()), SEEN, Some(VmBitmapMode::New));
    let (run, plans) = replaced();
    assert_eq!(plans[0].1, VmReadPlan::Full(FullReason::BitmapRecreated));
    assert!(run.recreated().is_empty());
    assert_eq!(run.recreated_anyway(), ["scsi0"]);
    let want = Some(Some(FullReason::BitmapRecreated));

    let (mut run, _) = replaced();
    let actions = run.finish(false, None, None);
    assert_eq!(restart_of(&actions), want);
    assert_eq!(actions.last(), Some(&VmAction::ReplyOk));

    let (mut run, _) = replaced();
    let actions = run.disk_failed("scsi0", DiskFailure::Read);
    assert_eq!(restart_of(&actions), want);
    assert_eq!(actions.last(), Some(&VmAction::ReplyError));

    let (mut run, _) = replaced();
    assert_eq!(restart_of(&run.abandon()), want);
    assert!(run.abandon().is_empty());

    let (mut run, _) = replaced();
    run.disk_done("scsi0", done(false, None));
    assert_eq!(restart_of(&run.finish(true, None, bytes())), want);

    let (mut run, _) = replaced();
    run.disk_done("scsi0", done(false, None));
    let actions = run.finish(true, Some(NEW), bytes());
    let after = run.failed(&actions[0]);
    assert_eq!(restart_of(&after), want);
    assert_eq!(after.last(), Some(&VmAction::ReplyError));

    let (mut run, _) = ready(false, Some(record()), SEEN, Some(VmBitmapMode::Reuse));
    assert!(run.recreated_anyway().is_empty());
    assert!(run.abandon().is_empty());
}

/// Between `open` and `data` the agent cannot know whether PVE kept a bitmap
/// it answered `use` for: a run that ends there leaves `restart`.
#[test]
fn vm_run_end_before_data_after_use_leaves_restart() {
    let opened = |bitmap: BitmapState| {
        let (mut run, _) = VmRun::start(job(false), bytes(), RecordRead::Found(record()));
        let store = run.parents(answer(1), ParentAnswer::NotAsked);
        let answers = run.open(open_input(store, bytes(), bitmap)).unwrap();
        (run, answers)
    };
    let (mut run, answers) = opened(SEEN);
    assert_eq!(answers["scsi0"], "use");
    assert_eq!(
        restart_of(&run.finish(false, None, None)),
        Some(Some(FullReason::StateUnreadable))
    );
    let (mut run, _) = opened(SEEN);
    assert_eq!(
        restart_of(&run.abandon()),
        Some(Some(FullReason::StateUnreadable))
    );

    let (mut run, answers) = opened(BitmapState::Unreadable);
    assert_eq!(answers["scsi0"], "new");
    assert_eq!(
        run.finish(false, None, None),
        vec![VmAction::Discard, VmAction::ReplyOk]
    );
}

#[test]
fn vm_run_failed_actions() {
    let (mut run, _) = ready(false, Some(record()), SEEN, Some(VmBitmapMode::Reuse));
    run.disk_done("scsi0", done(true, None));
    let actions = run.finish(true, Some(NEW), bytes());

    assert_eq!(run.failed(&actions[3]), vec![VmAction::ReplyOk]);
    assert_eq!(run.failed(&actions[2]), vec![VmAction::ReplyError]);
    let after_markers = run.failed(&actions[1]);
    assert_eq!(after_markers.len(), 2);
    let VmAction::WriteRecord { expected, record } = &after_markers[0] else {
        panic!("{after_markers:?}");
    };
    assert_eq!(expected, &bytes());
    assert_eq!(
        (record.snapshot, record.restart),
        (NEW, Some(FullReason::StateUnreadable))
    );
    assert_eq!(after_markers[1], VmAction::ReplyOk);
    assert_eq!(run.exit(true), JobVerdict::Succeeded);
    assert_eq!(run.failed(&actions[0]), vec![VmAction::ReplyError]);
    assert_eq!(run.exit(true), JobVerdict::Failed("vm_not_committed"));
    assert!(run.failed(&VmAction::ReplyOk).is_empty());
}

#[test]
fn vm_run_verification_job() {
    let (mut run, plans) = ready(true, Some(record()), SEEN, Some(VmBitmapMode::New));
    assert_eq!(plans[0].1, VmReadPlan::Full(FullReason::Verification));
    assert!(run.disk_done("scsi0", done(false, None)).is_none());
    let actions = run.finish(true, Some(F), bytes());
    let VmAction::WriteRecord {
        expected,
        record: written,
    } = actions[2].clone()
    else {
        panic!("{actions:?}");
    };
    assert_eq!(expected, bytes());
    assert_eq!(written.snapshot, X);
    assert_eq!(written.pending.as_ref().map(|p| p.snapshot), Some(F));
    assert_eq!(
        actions[..2],
        [
            VmAction::Commit,
            VmAction::AddPendingMarkers { snapshot: F }
        ]
    );
    assert_eq!(actions.len(), 4);
    assert_eq!(actions[3], VmAction::ReplyOk);

    let after = run.failed(&actions[1]);
    assert_eq!(after, vec![actions[2].clone(), VmAction::ReplyOk]);

    let (mut run, _) = ready(true, None, SEEN, Some(VmBitmapMode::New));
    run.disk_done("scsi0", done(false, None));
    assert_eq!(
        run.finish(true, Some(F), None),
        vec![
            VmAction::Commit,
            VmAction::AddPendingMarkers { snapshot: F },
            VmAction::ReplyOk
        ]
    );
    assert_eq!(
        run.failed(&VmAction::AddPendingMarkers { snapshot: F }),
        vec![VmAction::ReplyOk]
    );
}

fn compared(pending_marker: bool, compare: CompareResult) -> (VmRun, Vec<VmAction>) {
    let (mut run, plans) = ready(
        false,
        Some(with_pending()),
        seen(pending_marker),
        Some(VmBitmapMode::Reuse),
    );
    assert_eq!(plans[0].1, VmReadPlan::Incremental { parent: X });
    assert_eq!(run.compare_wanted("scsi0"), pending_marker);
    assert!(run.disk_done("scsi0", done(true, Some(compare))).is_none());
    let actions = run.finish(true, Some(NEW), bytes());
    (run, actions)
}

fn written(actions: &[VmAction]) -> &ConsumerRecord {
    actions
        .iter()
        .find_map(|a| match a {
            VmAction::WriteRecord { record, .. } => Some(record),
            _ => None,
        })
        .unwrap()
}

#[test]
fn vm_run_compare_needs_pending_marker() {
    let mismatch = CompareResult::Mismatch {
        first: vec![1],
        count: 1,
        checked: 3,
        total: 4,
    };
    let (run, actions) = compared(true, mismatch.clone());
    let infos = run.disk_infos();
    assert_eq!(infos[0].verification, Some(mismatch.clone()));
    assert_eq!(infos[0].verification_snapshot, Some(F));
    let record = written(&actions);
    assert_eq!(record.restart, Some(FullReason::ParentUnreliable));
    assert_eq!(record.pending, None);

    let (run, actions) = compared(false, mismatch);
    let infos = run.disk_infos();
    assert_eq!(infos[0].verification, Some(CompareResult::Inconclusive));
    let record = written(&actions);
    assert_eq!(record.restart, None);
    assert_eq!(record.pending, None);
    assert_eq!(record.snapshot, NEW);

    let matched = CompareResult::Matched {
        checked: 4,
        total: 4,
    };
    let (run, actions) = compared(true, matched.clone());
    assert_eq!(run.disk_infos()[0].verification, Some(matched));
    assert_eq!(written(&actions).restart, None);
}

#[test]
fn vm_run_compare_is_not_wanted_without_a_vouched_table() {
    let rec = with_pending();
    let (mut run, _) = VmRun::start(job(false), bytes(), RecordRead::Found(rec.clone()));
    run.parents(answer(1), answer(4));
    run.open(open_input("lodestore", bytes(), seen(true)))
        .unwrap();
    run.data(vec![volume(Some(VmBitmapMode::Reuse))], false)
        .unwrap();
    assert!(!run.compare_wanted("scsi0"));
    assert!(!run.compare_wanted("scsi7"));

    let (mut run, _) = VmRun::start(job(false), bytes(), RecordRead::Found(rec));
    run.parents(answer(1), ParentAnswer::Unavailable);
    run.open(open_input("lodestore", bytes(), seen(true)))
        .unwrap();
    run.data(vec![volume(Some(VmBitmapMode::Reuse))], false)
        .unwrap();
    assert!(!run.compare_wanted("scsi0"));

    let (mut run, _) = VmRun::start(job(false), bytes(), RecordRead::Found(with_pending()));
    run.parents(answer(1), answer(3));
    run.open(open_input("lodestore", bytes(), seen(true)))
        .unwrap();
    run.data(vec![volume(Some(VmBitmapMode::New))], false)
        .unwrap();
    assert!(!run.compare_wanted("scsi0"));
    run.disk_done("scsi0", done(false, Some(CompareResult::Inconclusive)));
    assert_eq!(
        run.disk_infos()[0].verification,
        Some(CompareResult::Inconclusive)
    );
}

#[test]
fn vm_run_no_verification_result_without_pending() {
    let (mut run, _) = ready(false, Some(record()), SEEN, Some(VmBitmapMode::Reuse));
    assert!(!run.compare_wanted("scsi0"));
    let stray = CompareResult::Mismatch {
        first: vec![],
        count: 1,
        checked: 1,
        total: 1,
    };
    run.disk_done("scsi0", done(true, Some(stray)));
    assert_eq!(run.disk_infos()[0].verification, None);
    let actions = run.finish(true, Some(NEW), bytes());
    assert_eq!(written(&actions).restart, None);
}

#[test]
fn vm_run_marker_failure_after_mismatch_keeps_the_mismatch() {
    let mismatch = CompareResult::Mismatch {
        first: vec![0],
        count: 1,
        checked: 2,
        total: 2,
    };
    let (mut run, actions) = compared(true, mismatch);
    let after = run.failed(&actions[1]);
    assert_eq!(written(&after).restart, Some(FullReason::ParentUnreliable));
}

#[derive(Debug)]
struct Scenario {
    verification: bool,
    own_record: bool,
    pending: bool,
    pending_marker: bool,
    change_at_open: bool,
    change_at_finish: bool,
    success: bool,
    has_snapshot: bool,
    mode: u8,
    read_failure: u8,
    compare: u8,
    mask: u8,
}

struct Trace {
    log: Vec<(VmAction, bool)>,
    opened: Option<Vec<u8>>,
    finish_true: Option<BlobIdOpt>,
    verification: bool,
    ok_commit: bool,
    exit_ok: JobVerdict,
}

type BlobIdOpt = Option<[u8; 32]>;

fn execute(run: &mut VmRun, actions: Vec<VmAction>, mask: u8, log: &mut Vec<(VmAction, bool)>) {
    let mut queue: VecDeque<VmAction> = actions.into();
    while let Some(action) = queue.pop_front() {
        let bit = match action {
            VmAction::Commit => 0,
            VmAction::AddMarkers { .. } => 1,
            VmAction::AddPendingMarkers { .. } => 2,
            VmAction::WriteRecord { .. } => 3,
            VmAction::DropMarkers { .. } => 4,
            _ => 8,
        };
        let fail = bit < 8 && mask & (1 << bit) != 0;
        log.push((action.clone(), !fail));
        if fail {
            queue = run.failed(&action).into();
        }
    }
}

fn play(s: &Scenario) -> Trace {
    let rec = if s.pending { with_pending() } else { record() };
    let (read, start_bytes) = if s.own_record {
        (RecordRead::Found(rec), bytes())
    } else {
        (RecordRead::Missing, None)
    };
    let (mut run, fetch) = VmRun::start(job(s.verification), start_bytes.clone(), read);
    let parent = fetch.parent.map_or(ParentAnswer::NotAsked, |_| answer(1));
    let f = fetch
        .verification
        .map_or(ParentAnswer::NotAsked, |_| answer(3));
    let store = run.parents(parent, f);
    let opened = if s.change_at_open {
        Some(b"other".to_vec())
    } else {
        start_bytes
    };
    run.open(open_input(store, opened.clone(), seen(s.pending_marker)))
        .unwrap();
    let mode =
        [VmBitmapMode::Reuse, VmBitmapMode::New, VmBitmapMode::None][usize::from(s.mode % 3)];
    let plans = run.data(vec![volume(Some(mode))], false).unwrap();
    let plan = plans[0].1;

    let mut log = Vec::new();
    let mut finish_true = None;
    let compare = match s.compare % 4 {
        0 => None,
        1 => Some(CompareResult::Matched {
            checked: 2,
            total: 2,
        }),
        2 => Some(CompareResult::Mismatch {
            first: vec![0],
            count: 1,
            checked: 2,
            total: 2,
        }),
        _ => Some(CompareResult::Partial {
            checked: 1,
            total: 4,
        }),
    };
    let failure = [
        None,
        Some(DiskFailure::PartialChunk),
        Some(DiskFailure::ParentChunkMissing),
        Some(DiskFailure::Read),
    ][usize::from(s.read_failure % 4)];
    let incremental = matches!(plan, VmReadPlan::Incremental { .. });
    let report = match failure {
        Some(f) => Some(run.disk_failed("scsi0", f)),
        None if matches!(plan, VmReadPlan::FailRestart(_)) => {
            Some(run.disk_failed("scsi0", DiskFailure::Read))
        }
        None => run.disk_done("scsi0", done(incremental, compare)),
    };
    if let Some(actions) = report {
        execute(&mut run, actions, s.mask, &mut log);
        let tail = run.finish(false, None, None);
        execute(&mut run, tail, s.mask, &mut log);
    } else if s.success {
        let snapshot = s.has_snapshot.then_some(NEW);
        let bytes_now = if s.change_at_finish {
            Some(b"third".to_vec())
        } else {
            opened.clone()
        };
        finish_true = Some(snapshot);
        let actions = run.finish(true, snapshot, bytes_now);
        execute(&mut run, actions, s.mask, &mut log);
    } else {
        let actions = run.finish(false, None, None);
        execute(&mut run, actions, s.mask, &mut log);
    }
    Trace {
        ok_commit: log.iter().any(|(a, ok)| *a == VmAction::Commit && *ok),
        exit_ok: run.exit(true),
        log,
        opened,
        finish_true,
        verification: s.verification,
    }
}

fn scenario() -> impl Strategy<Value = Scenario> {
    (any::<[bool; 8]>(), 0..3u8, 0..4u8, 0..4u8, any::<u8>()).prop_map(
        |(f, mode, read_failure, compare, mask)| Scenario {
            verification: f[0],
            own_record: f[1],
            pending: f[2],
            pending_marker: f[3],
            change_at_open: f[4],
            change_at_finish: f[5],
            success: f[6],
            has_snapshot: f[7],
            mode,
            read_failure,
            compare,
            mask,
        },
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    #[test]
    fn vm_run_ok_only_after_commit_and_record(s in scenario()) {
        let trace = play(&s);
        if let Some(Some(snapshot)) = trace.finish_true {
            for (k, (action, _)) in trace.log.iter().enumerate() {
                if *action != VmAction::ReplyOk {
                    continue;
                }
                let before = &trace.log[..k];
                prop_assert!(before.iter().any(|(a, ok)| *a == VmAction::Commit && *ok), "{:?}", trace.log);
                prop_assert!(
                    before.iter().all(|(a, ok)| !matches!(a, VmAction::WriteRecord { .. }) || *ok),
                    "{:?}", trace.log
                );
                let writes: Vec<&ConsumerRecord> = before
                    .iter()
                    .filter_map(|(a, _)| match a {
                        VmAction::WriteRecord { record, .. } => Some(record),
                        _ => None,
                    })
                    .collect();
                if !trace.verification {
                    prop_assert!(writes.len() == 1 && writes[0].snapshot == snapshot, "{:?}", trace.log);
                } else {
                    for record in writes {
                        prop_assert_eq!(record.pending.as_ref().map(|p| p.snapshot), Some(snapshot));
                    }
                }
            }
        }
        prop_assert_eq!(trace.exit_ok == JobVerdict::Succeeded, trace.ok_commit);
    }

    #[test]
    fn vm_run_never_writes_without_expected(s in scenario()) {
        let trace = play(&s);
        for (action, _) in &trace.log {
            if let VmAction::WriteRecord { expected, .. } = action {
                prop_assert_eq!(expected, &trace.opened);
            }
        }
    }

    #[test]
    fn vm_run_markers_only_after_a_commit(s in scenario()) {
        let trace = play(&s);
        let mut committed = false;
        for (action, ok) in &trace.log {
            match action {
                VmAction::Commit => committed = *ok,
                VmAction::AddMarkers { .. }
                | VmAction::AddPendingMarkers { .. }
                | VmAction::DropMarkers { .. } => prop_assert!(committed, "{:?}", trace.log),
                _ => {}
            }
        }
    }
}
