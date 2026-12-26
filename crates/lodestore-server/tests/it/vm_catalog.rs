use crate::common::backends;
use crate::common::fake_agent::{Fake, Host};
use crate::guest_restore::{node_facts, seed_facts};
use crate::vm_parent_table::{
    CLUSTER, Env, Made, MemDisk, POLICY, Snap, VM_A, VM_B, key_of, pattern, vm_backup,
};

use lodestore_format::crypto::BlobId;
use lodestore_format::image::{FullReason, ReadMode};
use lodestore_format::index::{hex32, parse_hex32};
use lodestore_format::pack::pack_object_key;
use lodestore_format::pb;
use lodestore_format::reader::Reader;
use lodestore_format::verify_snapshot::snapshot_index_refs;
use lodestore_format::vm::{DiskVerification, SliceTable, VerificationResult, VmSnapshot};
use lodestore_format::writer::{BackupOptions, VmDiskParent, Writer};
use lodestore_proto::agent::v1::server_message::Body as ServerBody;
use lodestore_proto::agent::v1::{GuestKind, JobSpec, ProxmoxGuest};
use lodestore_server::alerts;
use lodestore_server::catalog::open_repository;
use lodestore_server::catalog::retention::forget_snapshot;
use lodestore_server::catalog::vm::{needs_verification, queue_after_verification};
use lodestore_server::db::now_ms;
use lodestore_server::maintenance::attest::{record_verified, tick_once};
use prost::Message;
use sqlx::Row;

const MIB: usize = 1 << 20;

async fn open_vm(env: &Env, snapshot: &str) -> VmSnapshot {
    let source = open_repository(env.ts.state(), &env.repo).await.unwrap();
    let mut reader = Reader::open(source.store, source.keys, &source.config).unwrap();
    VmSnapshot::open(&mut reader, &parse_hex32(snapshot).unwrap())
        .await
        .unwrap()
}

async fn disk_rows(env: &Env, snapshot: &str) -> Vec<sqlx::any::AnyRow> {
    sqlx::query(
        "SELECT disk, position, size_bytes, read_mode, full_reason, bytes_read, bytes_new, \
         verification, verification_snapshot, checked, total, unreliable \
         FROM vm_snapshot_disks WHERE snapshot_id = $1 ORDER BY position",
    )
    .bind(snapshot)
    .fetch_all(env.pool())
    .await
    .unwrap()
}

async fn count(env: &Env, table: &str, snapshot: &str) -> i64 {
    let sql = match table {
        "heads" => "SELECT COUNT(*) AS n FROM vm_snapshots WHERE snapshot_id = $1",
        _ => "SELECT COUNT(*) AS n FROM vm_snapshot_disks WHERE snapshot_id = $1",
    };
    sqlx::query(sql)
        .bind(snapshot)
        .fetch_one(env.pool())
        .await
        .unwrap()
        .get("n")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_catalog_ingest_rows() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        let mut control = Snap::new(VM_A, 2);
        control.verify = true;
        let x = env.verified(&Snap::new(VM_A, 1)).await;
        let f = env.verified(&control).await;
        for (made, role) in [(&x, "backup"), (&f, "verification")] {
            let vm = open_vm(&env, &made.id).await;
            let head = sqlx::query(
                "SELECT role, vm_mode, fs_freeze, verification_result FROM vm_snapshots \
                 WHERE snapshot_id = $1",
            )
            .bind(&made.id)
            .fetch_one(env.pool())
            .await
            .unwrap();
            assert_eq!(head.get::<String, _>("role"), role);
            assert_eq!(head.get::<String, _>("vm_mode"), vm.meta.mode.as_str());
            assert_eq!(
                head.get::<String, _>("fs_freeze"),
                vm.meta.fs_freeze.as_str()
            );
            assert!(
                head.get::<Option<String>, _>("verification_result")
                    .is_none()
            );
            let rows = disk_rows(&env, &made.id).await;
            assert_eq!(rows.len(), vm.disks.len());
            for (position, (row, disk)) in rows.iter().zip(&vm.disks).enumerate() {
                assert_eq!(row.get::<String, _>("disk"), disk.name);
                assert_eq!(row.get::<i64, _>("position"), position as i64);
                assert_eq!(row.get::<i64, _>("size_bytes") as u64, disk.size);
                assert_eq!(row.get::<String, _>("read_mode"), disk.read_mode.as_str());
                assert_eq!(
                    row.get::<Option<String>, _>("full_reason").as_deref(),
                    disk.full_reason.map(|r| r.as_str())
                );
                assert_eq!(row.get::<i64, _>("bytes_read") as u64, disk.bytes_read);
                assert_eq!(row.get::<i64, _>("bytes_new") as u64, disk.bytes_new);
                assert!(row.get::<Option<String>, _>("verification").is_none());
                assert_eq!(row.get::<i64, _>("unreliable"), 0);
            }
        }
        let names: Vec<String> = disk_rows(&env, &x.id)
            .await
            .iter()
            .map(|r| r.get("disk"))
            .collect();
        assert_eq!(names, ["scsi0", "virtio0"]);
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_catalog_ingest_verification_fields() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        let x = env.verified(&Snap::new(VM_A, 1)).await;
        let mut control = Snap::new(VM_A, 2);
        control.verify = true;
        let f = env.verified(&control).await;
        let parent: BlobId = parse_hex32(&x.id).unwrap();
        let checked_against: BlobId = parse_hex32(&f.id).unwrap();
        let refs = env.chunk_refs(&x.id, "scsi0").await;
        let (store, keys) = env.writer_parts().await;
        let mut writer = Writer::connect(&store, keys).await.unwrap();
        let mut table = SliceTable::new(&refs);
        let mut incremental = writer
            .vm_disk(
                "scsi0",
                &mut MemDisk {
                    data: pattern(5 * MIB, 3),
                    incremental: true,
                },
                Some(VmDiskParent {
                    snapshot_id: parent,
                    table: &mut table,
                }),
                None,
                BackupOptions::default(),
                &|_| {},
            )
            .await
            .unwrap();
        assert_eq!(incremental.info.read_mode, ReadMode::Incremental);
        incremental.info.verification = Some(DiskVerification {
            result: VerificationResult::Mismatch,
            snapshot: checked_against,
            checked: 1,
            total: 2,
        });
        let mut full = writer
            .vm_disk(
                "virtio0",
                &mut MemDisk {
                    data: pattern(MIB, 9),
                    incremental: false,
                },
                None,
                Some(FullReason::Verification),
                BackupOptions::default(),
                &|_| {},
            )
            .await
            .unwrap();
        full.info.verification = Some(DiskVerification {
            result: VerificationResult::Inconclusive,
            snapshot: checked_against,
            checked: 0,
            total: 1,
        });
        let options = BackupOptions {
            agent_id: Some(env.host.id.as_bytes().to_vec()),
            ..BackupOptions::default()
        };
        let id = hex32(
            &writer
                .backup_vm(vm_backup(VM_A), vec![incremental, full], options, &|_| {})
                .await
                .unwrap()
                .commit(&mut writer)
                .await
                .unwrap()
                .snapshot_id,
        );
        let made = env.record(&env.host, &Snap::new(VM_A, 3), id).await;
        env.verify(&made).await;
        let rows = disk_rows(&env, &made.id).await;
        let expect = [
            ("scsi0", "mismatch", 1, 2),
            ("virtio0", "inconclusive", 0, 1),
        ];
        assert_eq!(rows.len(), 2);
        for (row, (disk, result, checked, total)) in rows.iter().zip(expect) {
            assert_eq!(row.get::<String, _>("disk"), disk);
            assert_eq!(row.get::<String, _>("verification"), result);
            assert_eq!(row.get::<String, _>("verification_snapshot"), f.id);
            assert_eq!(row.get::<i64, _>("checked"), checked);
            assert_eq!(row.get::<i64, _>("total"), total);
        }
        assert_eq!(rows[0].get::<String, _>("read_mode"), "incremental");
        assert_eq!(
            rows[1].get::<Option<String>, _>("full_reason").as_deref(),
            Some("verification")
        );
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_rows_deleted_with_snapshot() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        let kept = env.verified(&Snap::new(VM_A, 1)).await;
        let gone = env.verified(&Snap::new(VM_A, 2)).await;
        assert_eq!(count(&env, "heads", &gone.id).await, 1);
        assert_eq!(count(&env, "disks", &gone.id).await, 2);
        forget_snapshot(env.ts.state(), &env.repo, &gone.id)
            .await
            .unwrap();
        assert_eq!(count(&env, "heads", &gone.id).await, 0);
        assert_eq!(count(&env, "disks", &gone.id).await, 0);
        assert_eq!(count(&env, "heads", &kept.id).await, 1);
        assert_eq!(count(&env, "disks", &kept.id).await, 2);
        env.ts.stop().await;
    }
}

const SCSI0: usize = 5 * MIB;
const FIRST_SECOND: i64 = 1_800_000_000;

pub(crate) fn one_disk(uuid: &str, order: i64, verify: bool) -> Snap<'_> {
    let mut snap = Snap::new(uuid, order);
    snap.verify = verify;
    snap.disks = vec![("scsi0", pattern(SCSI0, 3))];
    snap.time = Some(pb::Timestamp {
        seconds: FIRST_SECOND + order,
        nanos: 0,
    });
    snap
}

pub(crate) struct Check<'a> {
    pub result: VerificationResult,
    pub against: &'a Made,
    pub checked: u64,
}

/// An increment of scsi0 from `parent` that carries the result of a verification read.
pub(crate) async fn increment(
    env: &Env,
    host: &Host,
    parent: &Made,
    snap: &Snap<'_>,
    check: Option<Check<'_>>,
) -> Made {
    let made = unverified_increment(env, host, parent, snap, check).await;
    env.verify(&made).await;
    made
}

/// [`increment`] with its job finished and its row in the catalog, not verified yet.
pub(crate) async fn unverified_increment(
    env: &Env,
    host: &Host,
    parent: &Made,
    snap: &Snap<'_>,
    check: Option<Check<'_>>,
) -> Made {
    let refs = env.chunk_refs(&parent.id, "scsi0").await;
    let (store, keys) = env.writer_parts().await;
    let mut writer = Writer::connect(&store, keys).await.unwrap();
    let mut table = SliceTable::new(&refs);
    let mut outcome = writer
        .vm_disk(
            "scsi0",
            &mut MemDisk {
                data: pattern(SCSI0, 3),
                incremental: true,
            },
            Some(VmDiskParent {
                snapshot_id: parse_hex32(&parent.id).unwrap(),
                table: &mut table,
            }),
            None,
            BackupOptions::default(),
            &|_| {},
        )
        .await
        .unwrap();
    assert_eq!(outcome.info.read_mode, ReadMode::Incremental);
    if let Some(check) = check {
        outcome.info.verification = Some(DiskVerification {
            result: check.result,
            snapshot: parse_hex32(&check.against.id).unwrap(),
            checked: check.checked,
            total: 2,
        });
    }
    let options = BackupOptions {
        agent_id: Some(host.id.as_bytes().to_vec()),
        time: snap.time,
        ..BackupOptions::default()
    };
    let id = hex32(
        &writer
            .backup_vm(vm_backup(snap.uuid), vec![outcome], options, &|_| {})
            .await
            .unwrap()
            .commit(&mut writer)
            .await
            .unwrap()
            .snapshot_id,
    );
    env.record(host, snap, id).await
}

/// A full read of scsi0 for the reason the agent gives.
pub(crate) async fn full_read(env: &Env, host: &Host, snap: &Snap<'_>, reason: FullReason) -> Made {
    let (store, keys) = env.writer_parts().await;
    let mut writer = Writer::connect(&store, keys).await.unwrap();
    let outcome = writer
        .vm_disk(
            "scsi0",
            &mut MemDisk {
                data: pattern(SCSI0, 3),
                incremental: false,
            },
            None,
            Some(reason),
            BackupOptions::default(),
            &|_| {},
        )
        .await
        .unwrap();
    let options = BackupOptions {
        agent_id: Some(host.id.as_bytes().to_vec()),
        time: snap.time,
        ..BackupOptions::default()
    };
    let id = hex32(
        &writer
            .backup_vm(vm_backup(snap.uuid), vec![outcome], options, &|_| {})
            .await
            .unwrap()
            .commit(&mut writer)
            .await
            .unwrap()
            .snapshot_id,
    );
    let made = env.record(host, snap, id).await;
    env.verify(&made).await;
    made
}

/// F0 (full) -> X1 -> X2 (increments) -> F (verification read), orders 1 to 4.
pub(crate) struct Chain {
    pub base: Made,
    pub first: Made,
    pub second: Made,
    pub control: Made,
}

pub(crate) async fn chain(env: &Env, uuid: &str) -> Chain {
    let host = &env.host;
    let base = full_read(env, host, &one_disk(uuid, 1, false), FullReason::NoParent).await;
    let first = increment(env, host, &base, &one_disk(uuid, 2, false), None).await;
    let second = increment(env, host, &first, &one_disk(uuid, 3, false), None).await;
    let control = full_read(
        env,
        host,
        &one_disk(uuid, 4, true),
        FullReason::Verification,
    )
    .await;
    Chain {
        base,
        first,
        second,
        control,
    }
}

/// The ordinary run after the verification read, with its result, orders 5.
pub(crate) async fn checked(
    env: &Env,
    chain: &Chain,
    uuid: &str,
    result: VerificationResult,
) -> Made {
    let check = Check {
        result,
        against: &chain.control,
        checked: 1,
    };
    increment(
        env,
        &env.host,
        &chain.second,
        &one_disk(uuid, 5, false),
        Some(check),
    )
    .await
}

pub(crate) async fn unreliable(env: &Env, snapshot: &str) -> bool {
    sqlx::query(
        "SELECT unreliable FROM vm_snapshot_disks WHERE snapshot_id = $1 AND disk = 'scsi0'",
    )
    .bind(snapshot)
    .fetch_one(env.pool())
    .await
    .unwrap()
    .get::<i64, _>("unreliable")
        != 0
}

async fn result_of(env: &Env, snapshot: &str) -> Option<String> {
    sqlx::query("SELECT verification_result FROM vm_snapshots WHERE snapshot_id = $1")
        .bind(snapshot)
        .fetch_one(env.pool())
        .await
        .unwrap()
        .get("verification_result")
}

async fn tick(env: &Env) {
    alerts::tick(env.ts.state(), now_ms()).await.unwrap();
}

/// Key, state and severity of the alerts `incremental_mismatch`.
async fn alerts_of(env: &Env) -> Vec<(String, String, String)> {
    sqlx::query(
        "SELECT key, state, severity FROM alerts WHERE type = 'incremental_mismatch' ORDER BY key",
    )
    .fetch_all(env.pool())
    .await
    .unwrap()
    .iter()
    .map(|r| (r.get("key"), r.get("state"), r.get("severity")))
    .collect()
}

fn key_of_vm(uuid: &str) -> String {
    format!("incremental_mismatch:{}:{}", POLICY, key_of(CLUSTER, uuid))
}

async fn snapshot_rows(env: &Env) -> Vec<(String, i64, Option<i64>)> {
    sqlx::query("SELECT id, suspicious, verified_at FROM snapshots ORDER BY id")
        .fetch_all(env.pool())
        .await
        .unwrap()
        .iter()
        .map(|r| (r.get("id"), r.get("suspicious"), r.get("verified_at")))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_catalog_mismatch_marks_chain_and_alerts() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        let c = chain(&env, VM_A).await;
        let before = snapshot_rows(&env).await;
        let found = checked(&env, &c, VM_A, VerificationResult::Mismatch).await;

        for (made, marked) in [
            (&c.base, false),
            (&c.first, true),
            (&c.second, true),
            (&c.control, false),
            (&found, true),
        ] {
            assert_eq!(unreliable(&env, &made.id).await, marked, "{}", made.id);
        }
        assert_eq!(
            result_of(&env, &c.control.id).await.as_deref(),
            Some("mismatch")
        );
        let by =
            sqlx::query("SELECT verification_checked_by FROM vm_snapshots WHERE snapshot_id = $1")
                .bind(&c.control.id)
                .fetch_one(env.pool())
                .await
                .unwrap();
        assert_eq!(
            by.get::<Option<String>, _>("verification_checked_by"),
            Some(found.id.clone())
        );

        let after = snapshot_rows(&env).await;
        assert_eq!(after.len(), before.len() + 1);
        assert_eq!(
            &after
                .iter()
                .filter(|r| r.0 != found.id)
                .cloned()
                .collect::<Vec<_>>(),
            &before
        );

        tick(&env).await;
        assert_eq!(
            alerts_of(&env).await,
            [(key_of_vm(VM_A), "firing".into(), "critical".into())],
            "[{}]",
            backend.name()
        );
        let alert =
            sqlx::query("SELECT title, detail FROM alerts WHERE type = 'incremental_mismatch'")
                .fetch_one(env.pool())
                .await
                .unwrap();
        assert!(
            alert
                .get::<String, _>("title")
                .ends_with("missed writes on scsi0")
        );
        assert!(
            alert
                .get::<String, _>("detail")
                .contains("3 snapshots are marked Unreliable")
        );

        let again = full_read(
            &env,
            &env.host,
            &one_disk(VM_A, 6, true),
            FullReason::Verification,
        )
        .await;
        let clean = increment(
            &env,
            &env.host,
            &found,
            &one_disk(VM_A, 7, false),
            Some(Check {
                result: VerificationResult::Matched,
                against: &again,
                checked: 2,
            }),
        )
        .await;
        assert_eq!(result_of(&env, &again.id).await.as_deref(), Some("matched"));
        assert!(
            unreliable(&env, &found.id).await,
            "the marks stay on old snapshots"
        );
        assert!(!unreliable(&env, &clean.id).await);
        tick(&env).await;
        assert_eq!(
            alerts_of(&env).await,
            [(key_of_vm(VM_A), "resolved".into(), "critical".into())]
        );
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_catalog_partial_keeps_alert() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        let c = chain(&env, VM_A).await;
        let found = checked(&env, &c, VM_A, VerificationResult::Mismatch).await;
        tick(&env).await;
        let again = full_read(
            &env,
            &env.host,
            &one_disk(VM_A, 6, true),
            FullReason::Verification,
        )
        .await;
        increment(
            &env,
            &env.host,
            &found,
            &one_disk(VM_A, 7, false),
            Some(Check {
                result: VerificationResult::Partial,
                against: &again,
                checked: 1,
            }),
        )
        .await;
        assert_eq!(result_of(&env, &again.id).await.as_deref(), Some("partial"));
        tick(&env).await;
        assert_eq!(
            alerts_of(&env).await,
            [(key_of_vm(VM_A), "firing".into(), "critical".into())],
            "[{}]",
            backend.name()
        );
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_catalog_inconclusive_resolution() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        let c = chain(&env, VM_A).await;
        let found = checked(&env, &c, VM_A, VerificationResult::Mismatch).await;
        tick(&env).await;
        let pending = full_read(
            &env,
            &env.host,
            &one_disk(VM_A, 6, true),
            FullReason::Verification,
        )
        .await;
        assert_eq!(result_of(&env, &pending.id).await, None);
        increment(&env, &env.host, &found, &one_disk(VM_A, 7, false), None).await;
        assert_eq!(
            result_of(&env, &pending.id).await.as_deref(),
            Some("inconclusive")
        );
        tick(&env).await;
        assert_eq!(
            alerts_of(&env).await,
            [(key_of_vm(VM_A), "firing".into(), "critical".into())]
        );
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_catalog_unreliable_without_mismatch_alerts() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        let host = &env.host;
        full_read(&env, host, &one_disk(VM_A, 1, false), FullReason::NoParent).await;
        let lost = full_read(
            &env,
            host,
            &one_disk(VM_A, 2, false),
            FullReason::ParentUnreliable,
        )
        .await;
        tick(&env).await;
        assert_eq!(
            alerts_of(&env).await,
            [(key_of_vm(VM_A), "firing".into(), "critical".into())],
            "[{}]",
            backend.name()
        );
        let detail = sqlx::query("SELECT detail FROM alerts WHERE type = 'incremental_mismatch'")
            .fetch_one(env.pool())
            .await
            .unwrap();
        assert!(
            detail
                .get::<String, _>("detail")
                .contains("no verification result")
        );

        let control = full_read(
            &env,
            host,
            &one_disk(VM_A, 3, true),
            FullReason::Verification,
        )
        .await;
        increment(
            &env,
            host,
            &lost,
            &one_disk(VM_A, 4, false),
            Some(Check {
                result: VerificationResult::Matched,
                against: &control,
                checked: 2,
            }),
        )
        .await;
        tick(&env).await;
        assert_eq!(
            alerts_of(&env).await,
            [(key_of_vm(VM_A), "resolved".into(), "critical".into())]
        );

        let c = chain(&env, VM_B).await;
        checked(&env, &c, VM_B, VerificationResult::Mismatch).await;
        full_read(
            &env,
            host,
            &one_disk(VM_B, 6, false),
            FullReason::ParentUnreliable,
        )
        .await;
        tick(&env).await;
        let open: Vec<_> = alerts_of(&env)
            .await
            .into_iter()
            .filter(|a| a.1 == "firing")
            .collect();
        assert_eq!(
            open,
            [(key_of_vm(VM_B), "firing".into(), "critical".into())],
            "a known mismatch makes no second alert"
        );
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_catalog_alert_closes_across_hosts() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        let c = chain(&env, VM_A).await;
        let found = checked(&env, &c, VM_A, VerificationResult::Mismatch).await;
        tick(&env).await;
        assert_eq!(alerts_of(&env).await.len(), 1);

        let other = env.second_host("pve2", CLUSTER).await;
        let again = full_read(
            &env,
            &other,
            &one_disk(VM_A, 6, true),
            FullReason::Verification,
        )
        .await;
        increment(
            &env,
            &other,
            &found,
            &one_disk(VM_A, 7, false),
            Some(Check {
                result: VerificationResult::Matched,
                against: &again,
                checked: 2,
            }),
        )
        .await;
        tick(&env).await;
        assert_eq!(
            alerts_of(&env).await,
            [(key_of_vm(VM_A), "resolved".into(), "critical".into())],
            "[{}]",
            backend.name()
        );
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_catalog_alert_silenced() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        sqlx::query(
            "INSERT INTO alert_silences (host_id, until_ms, created_by, created_at) \
             VALUES ($1, NULL, 'admin', 0)",
        )
        .bind(&env.host.id)
        .execute(env.pool())
        .await
        .unwrap();
        let c = chain(&env, VM_A).await;
        checked(&env, &c, VM_A, VerificationResult::Mismatch).await;
        tick(&env).await;
        assert_eq!(
            alerts_of(&env).await,
            [(key_of_vm(VM_A), "firing".into(), "critical".into())],
            "[{}]",
            backend.name()
        );
        let sent = sqlx::query("SELECT COUNT(*) AS n FROM alert_events")
            .fetch_one(env.pool())
            .await
            .unwrap();
        assert_eq!(
            sent.get::<i64, _>("n"),
            0,
            "a silenced host is not notified"
        );
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_catalog_foreign_verification_ignored() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        let c = chain(&env, VM_A).await;
        let other = chain(&env, VM_B).await;
        for (order, against) in [(5, &c.second), (6, &other.control)] {
            let made = increment(
                &env,
                &env.host,
                &c.second,
                &one_disk(VM_A, order, false),
                Some(Check {
                    result: VerificationResult::Mismatch,
                    against,
                    checked: 1,
                }),
            )
            .await;
            let row = sqlx::query(
                "SELECT verification FROM vm_snapshot_disks WHERE snapshot_id = $1 AND disk = 'scsi0'",
            )
            .bind(&made.id)
            .fetch_one(env.pool())
            .await
            .unwrap();
            assert_eq!(row.get::<Option<String>, _>("verification"), None);
            assert!(!unreliable(&env, &made.id).await);
        }
        for made in [&c.base, &c.first, &c.second, &c.control, &other.control] {
            assert!(!unreliable(&env, &made.id).await);
            assert_ne!(result_of(&env, &made.id).await.as_deref(), Some("mismatch"));
        }
        tick(&env).await;
        assert!(alerts_of(&env).await.is_empty(), "[{}]", backend.name());
        env.ts.stop().await;
    }
}

async fn needs(env: &Env, uuid: &str, every: u32) -> bool {
    needs_as(env, uuid, every, false).await
}

async fn needs_as(env: &Env, uuid: &str, every: u32, planned: bool) -> bool {
    needs_verification(
        env.ts.state(),
        &env.repo,
        POLICY,
        &key_of(CLUSTER, uuid),
        every,
        planned,
    )
    .await
    .unwrap()
}

/// Both disks of the VM in one snapshot; `incremental[i]` says whether disk `i` builds on `parent`.
async fn two_disks(
    env: &Env,
    parent: Option<&Made>,
    snap: &Snap<'_>,
    incremental: [bool; 2],
) -> Made {
    let (store, keys) = env.writer_parts().await;
    let mut writer = Writer::connect(&store, keys).await.unwrap();
    let mut outcomes = Vec::new();
    for ((name, data), incremental) in snap.disks.iter().zip(incremental) {
        let parent = match parent.filter(|_| incremental) {
            Some(parent) => Some((
                parse_hex32(&parent.id).unwrap(),
                env.chunk_refs(&parent.id, name).await,
            )),
            None => None,
        };
        let mut table = parent.as_ref().map(|(_, refs)| SliceTable::new(refs));
        outcomes.push(
            writer
                .vm_disk(
                    name,
                    &mut MemDisk {
                        data: data.clone(),
                        incremental,
                    },
                    parent
                        .as_ref()
                        .zip(table.as_mut())
                        .map(|((snapshot_id, _), table)| VmDiskParent {
                            snapshot_id: *snapshot_id,
                            table,
                        }),
                    Some(FullReason::NoParent),
                    BackupOptions::default(),
                    &|_| {},
                )
                .await
                .unwrap(),
        );
    }
    let options = BackupOptions {
        agent_id: Some(env.host.id.as_bytes().to_vec()),
        time: snap.time,
        ..BackupOptions::default()
    };
    let id = hex32(
        &writer
            .backup_vm(vm_backup(snap.uuid), outcomes, options, &|_| {})
            .await
            .unwrap()
            .commit(&mut writer)
            .await
            .unwrap()
            .snapshot_id,
    );
    let made = env.record(&env.host, snap, id).await;
    env.verify(&made).await;
    made
}

/// A full read followed by `count` increments of scsi0, orders 1 to `count + 1`.
async fn increments(env: &Env, uuid: &str, count: i64) -> Made {
    let mut last = full_read(
        env,
        &env.host,
        &one_disk(uuid, 1, false),
        FullReason::NoParent,
    )
    .await;
    for order in 2..=count + 1 {
        last = increment(env, &env.host, &last, &one_disk(uuid, order, false), None).await;
    }
    last
}

async fn queued_runs(env: &Env) -> Vec<(String, String, bool, String)> {
    sqlx::query(
        "SELECT host_id, source_ref, spec, origin FROM jobs WHERE state = 'queued' ORDER BY id",
    )
    .fetch_all(env.pool())
    .await
    .unwrap()
    .iter()
    .map(|r| {
        let spec = JobSpec::decode(r.get::<Vec<u8>, _>("spec").as_slice()).unwrap();
        (
            r.get("host_id"),
            r.get("source_ref"),
            spec.vm_verify,
            r.get("origin"),
        )
    })
    .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_catalog_schedules_verification() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        let last = increments(&env, VM_A, 2).await;
        assert!(!needs(&env, VM_A, 3).await, "two increments of three");
        assert!(needs(&env, VM_A, 2).await);
        increment(&env, &env.host, &last, &one_disk(VM_A, 4, false), None).await;
        assert!(needs(&env, VM_A, 3).await, "[{}]", backend.name());
        assert!(
            !needs(&env, VM_B, 3).await,
            "another instance has no snapshots"
        );

        let f = full_read(
            &env,
            &env.host,
            &one_disk(VM_A, 5, true),
            FullReason::Verification,
        )
        .await;
        assert!(
            !needs(&env, VM_A, 1).await,
            "a verification read is the newest"
        );
        increment(&env, &env.host, &f, &one_disk(VM_A, 6, false), None).await;
        assert!(
            !needs(&env, VM_A, 3).await,
            "the read starts the count again"
        );
        assert!(needs(&env, VM_A, 1).await);
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_catalog_queues_run_after_verification() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        let base = increments(&env, VM_A, 3).await;
        assert!(queued_runs(&env).await.is_empty());
        let f = full_read(
            &env,
            &env.host,
            &one_disk(VM_A, 5, true),
            FullReason::Verification,
        )
        .await;
        assert_eq!(
            queued_runs(&env).await,
            [(
                env.host.id.clone(),
                key_of(CLUSTER, VM_A),
                false,
                "manual".into()
            )],
            "a manual read, a manual run [{}]",
            backend.name()
        );
        assert!(
            !queue_after_verification(env.ts.state(), &f.id)
                .await
                .unwrap(),
            "one run waits already"
        );
        for origin in ["schedule", "catchup"] {
            for sql in [
                "DELETE FROM jobs WHERE state = 'queued'".to_string(),
                format!("UPDATE jobs SET origin = '{origin}'"),
            ] {
                sqlx::query(sqlx::AssertSqlSafe(sql))
                    .execute(env.pool())
                    .await
                    .unwrap();
            }
            assert!(
                queue_after_verification(env.ts.state(), &f.id)
                    .await
                    .unwrap()
            );
            assert_eq!(queued_runs(&env).await[0].3, "schedule", "{origin}");
        }
        sqlx::query("UPDATE jobs SET state = 'succeeded' WHERE state = 'queued'")
            .execute(env.pool())
            .await
            .unwrap();
        increment(&env, &env.host, &f, &one_disk(VM_A, 6, false), None).await;
        assert!(
            !queue_after_verification(env.ts.state(), &f.id)
                .await
                .unwrap(),
            "a newer snapshot exists"
        );
        assert!(
            !queue_after_verification(env.ts.state(), &base.id)
                .await
                .unwrap(),
            "an ordinary snapshot queues nothing"
        );
        assert!(queued_runs(&env).await.is_empty());
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_catalog_manual_runs_bring_no_planned_verification() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        let mut last = increments(&env, VM_A, 2).await;
        sqlx::query("UPDATE snapshots SET origin = 'schedule'")
            .execute(env.pool())
            .await
            .unwrap();
        for order in 4..7 {
            last = increment(&env, &env.host, &last, &one_disk(VM_A, order, false), None).await;
        }
        let name = backend.name();
        assert!(
            needs_as(&env, VM_A, 3, false).await,
            "[{name}] a manual run"
        );
        assert!(
            !needs_as(&env, VM_A, 3, true).await,
            "[{name}] two planned increments of three"
        );
        let planned = increment(&env, &env.host, &last, &one_disk(VM_A, 7, false), None).await;
        sqlx::query("UPDATE snapshots SET origin = 'schedule' WHERE id = $1")
            .bind(&planned.id)
            .execute(env.pool())
            .await
            .unwrap();
        assert!(needs_as(&env, VM_A, 3, true).await, "[{name}] the third");
        full_read(
            &env,
            &env.host,
            &one_disk(VM_A, 8, true),
            FullReason::Verification,
        )
        .await;
        assert!(
            !needs_as(&env, VM_A, 3, true).await,
            "[{name}] a manual verification read is the newest"
        );
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_catalog_no_two_verifications_in_row() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        increments(&env, VM_A, 3).await;
        assert!(needs(&env, VM_A, 3).await);
        full_read(
            &env,
            &env.host,
            &one_disk(VM_A, 5, true),
            FullReason::Verification,
        )
        .await;
        for every in [1, 2, 3] {
            assert!(
                !needs(&env, VM_A, every).await,
                "every {every} [{}]",
                backend.name()
            );
        }
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_catalog_full_read_resets_count() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        increments(&env, VM_A, 2).await;
        let full = full_read(
            &env,
            &env.host,
            &one_disk(VM_A, 4, false),
            FullReason::BitmapRecreated,
        )
        .await;
        assert!(!needs(&env, VM_A, 2).await, "[{}]", backend.name());
        let next = increment(&env, &env.host, &full, &one_disk(VM_A, 5, false), None).await;
        assert!(!needs(&env, VM_A, 2).await);
        increment(&env, &env.host, &next, &one_disk(VM_A, 6, false), None).await;
        assert!(needs(&env, VM_A, 2).await);
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_catalog_count_per_disk() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        let snap = |order| Snap::new(VM_A, order);
        let base = two_disks(&env, None, &snap(1), [false, false]).await;
        let a = two_disks(&env, Some(&base), &snap(2), [true, true]).await;
        let b = two_disks(&env, Some(&a), &snap(3), [true, false]).await;
        assert!(!needs(&env, VM_A, 3).await, "[{}]", backend.name());
        assert!(needs(&env, VM_A, 2).await, "scsi0 has two increments");
        let c = two_disks(&env, Some(&b), &snap(4), [true, false]).await;
        assert!(needs(&env, VM_A, 3).await, "scsi0 has three increments");
        assert!(!needs(&env, VM_A, 4).await, "virtio0 was read in full last");
        two_disks(&env, Some(&c), &snap(5), [true, true]).await;
        assert!(needs(&env, VM_A, 4).await, "scsi0 has four increments");
        assert!(!needs(&env, VM_A, 5).await);
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_catalog_failed_verification_is_not_repeated() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        increments(&env, VM_A, 3).await;
        assert!(needs(&env, VM_A, 3).await);
        let spec = JobSpec {
            policy_name: POLICY.to_string(),
            vm_verify: true,
            ..Default::default()
        };
        sqlx::query(
            "INSERT INTO jobs (id, host_id, policy_name, source, state, spec, queued_at, \
             source_ref) VALUES ('failed-verification', $1, $2, 'manual', 'failed', $3, $4, $5)",
        )
        .bind(&env.host.id)
        .bind(POLICY)
        .bind(spec.encode_to_vec())
        .bind(now_ms() + 1000)
        .bind(key_of(CLUSTER, VM_A))
        .execute(env.pool())
        .await
        .unwrap();
        assert!(
            !needs(&env, VM_A, 3).await,
            "an ordinary run follows a failed verification [{}]",
            backend.name()
        );
        for sql in [
            "UPDATE snapshots SET origin = 'schedule'",
            "UPDATE jobs SET origin = 'schedule' WHERE id <> 'failed-verification'",
        ] {
            sqlx::query(sql).execute(env.pool()).await.unwrap();
        }
        assert!(
            needs_as(&env, VM_A, 3, true).await,
            "a failed manual read puts no planned one off [{}]",
            backend.name()
        );
        for sql in [
            "UPDATE jobs SET origin = 'manual'",
            "UPDATE jobs SET origin = 'schedule' WHERE id = 'failed-verification'",
        ] {
            sqlx::query(sql).execute(env.pool()).await.unwrap();
        }
        assert!(
            !needs_as(&env, VM_A, 3, true).await,
            "manual runs do not repeat a planned read that failed [{}]",
            backend.name()
        );
        env.ts.stop().await;
    }
}

async fn seed_vm_policy(env: &Env, every: u32) {
    let yaml = format!(
        "apiVersion: lodestore.io/v1alpha2\nkind: BackupPolicy\nmetadata:\n  name: {POLICY}\n\
         spec:\n  repository: main\n  selector:\n    hosts: [{}]\n  source:\n    type: proxmox-vm\n\
         \x20   vmids: [100]\n    verify_every: {every}\n",
        env.host.id
    );
    let policy = lodestore_policy::parse_yaml(&yaml).unwrap();
    sqlx::query(
        "INSERT INTO policies (id, name, repository_id, yaml, spec_json, revision, \
         created_at, updated_at) VALUES ($1, $1, $2, $3, $4, 1, $5, $5)",
    )
    .bind(POLICY)
    .bind(&env.repo)
    .bind(&yaml)
    .bind(serde_json::to_string(&policy).unwrap())
    .bind(now_ms())
    .execute(env.pool())
    .await
    .unwrap();
}

/// Queues a run of the policy and lets the agent list its guests after it, so that the server
/// expands the run into the instance of VM 100.
async fn run_and_list(env: &Env, agent: &mut Fake, origin: &str) -> JobSpec {
    let run = env
        .api
        .post(
            &format!("/api/v1/policies/{POLICY}/run"),
            &serde_json::json!({}),
        )
        .await;
    assert_eq!(run.status(), 200);
    sqlx::query("UPDATE jobs SET origin = $1 WHERE state = 'queued'")
        .bind(origin)
        .execute(env.pool())
        .await
        .unwrap();
    let guest = ProxmoxGuest {
        kind: GuestKind::Vm as i32,
        vmid: 100,
        name: "web".into(),
        uuid: VM_A.into(),
        ..Default::default()
    };
    seed_facts(
        &env.ts,
        &env.host,
        node_facts(CLUSTER, "pve1", vec![guest]),
        0,
    )
    .await;
    agent
        .recv(|body| match body {
            ServerBody::JobAssign(a) => a.spec,
            _ => None,
        })
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_catalog_dispatch_marks_the_verification_run() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        seed_vm_policy(&env, 2).await;
        increments(&env, VM_A, 2).await;
        let mut agent = Fake::connect_with(&env.ts, &env.host, &["source:proxmox-vm"]).await;

        let spec = run_and_list(&env, &mut agent, "manual").await;
        let instance = spec.instance.expect("the run names the instance");
        assert_eq!(instance.key, key_of(CLUSTER, VM_A));
        assert!(spec.vm_verify, "[{}]", backend.name());
        let stored: Vec<u8> = sqlx::query("SELECT spec FROM jobs WHERE state = 'assigned'")
            .fetch_one(env.pool())
            .await
            .unwrap()
            .get("spec");
        assert!(
            JobSpec::decode(stored.as_slice()).unwrap().vm_verify,
            "the role of the snapshot is read from the stored spec"
        );
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_catalog_dispatch_counts_no_manual_runs_for_a_planned_one() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        seed_vm_policy(&env, 2).await;
        increments(&env, VM_A, 2).await;
        let mut agent = Fake::connect_with(&env.ts, &env.host, &["source:proxmox-vm"]).await;

        let spec = run_and_list(&env, &mut agent, "schedule").await;
        assert!(spec.instance.is_some());
        assert!(!spec.vm_verify, "[{}]", backend.name());
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_catalog_follow_ups_take_no_manual_run() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        seed_vm_policy(&env, 7).await;
        let operator = env.ts.user("op", "operator").await;
        let now = now_ms();
        let insert = async |n: i64, follow_up: i64| {
            sqlx::query(
                "INSERT INTO jobs (id, host_id, policy_id, policy_name, source, state, spec, \
                 queued_at, origin, follow_up) \
                 VALUES ($1, $2, $3, $3, 'manual', 'succeeded', $4, $5, 'manual', $6)",
            )
            .bind(format!("run-{n}"))
            .bind(&env.host.id)
            .bind(POLICY)
            .bind(JobSpec::default().encode_to_vec())
            .bind(now - n * 1000)
            .bind(follow_up)
            .execute(env.pool())
            .await
            .unwrap();
        };
        let run = format!("/api/v1/policies/{POLICY}/run");
        for n in 1..=10 {
            insert(n, 1).await;
        }
        let allowed = operator.post(&run, &serde_json::json!({})).await;
        assert_eq!(allowed.status(), 200, "[{}]", backend.name());
        for n in 11..=16 {
            insert(n, 0).await;
        }
        let limited = operator.post(&run, &serde_json::json!({})).await;
        assert_eq!(limited.status(), 429, "[{}]", backend.name());
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_catalog_dispatch_leaves_an_ordinary_run_alone() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        seed_vm_policy(&env, 3).await;
        increments(&env, VM_A, 2).await;
        let mut agent = Fake::connect_with(&env.ts, &env.host, &["source:proxmox-vm"]).await;

        let spec = run_and_list(&env, &mut agent, "manual").await;
        assert!(spec.instance.is_some());
        assert!(!spec.vm_verify, "[{}]", backend.name());
        env.ts.stop().await;
    }
}

/// The pack that holds `/config/disks` of a snapshot, in the local repository.
async fn config_pack(env: &Env, snapshot: &str) -> std::path::PathBuf {
    let source = open_repository(env.ts.state(), &env.repo).await.unwrap();
    let mut reader = Reader::open(source.store, source.keys, &source.config).unwrap();
    let id = parse_hex32(snapshot).unwrap();
    let nodes = reader.list_dir(&id, b"/config").await.unwrap();
    let node = nodes.iter().find(|n| n.name == b"disks").unwrap();
    let pack = reader.chunk_locations(node).await.unwrap()[0].pack_id;
    env.ts.local_repo_root("main").join(pack_object_key(&pack))
}

/// Marks the index shards of a snapshot verified, so that its verification reads no pack.
async fn shards_verified(env: &Env, snapshot: &str) {
    let source = open_repository(env.ts.state(), &env.repo).await.unwrap();
    let refs = snapshot_index_refs(&source.store, &source.keys, &parse_hex32(snapshot).unwrap())
        .await
        .unwrap();
    record_verified(env.ts.state(), &env.repo, &refs)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_catalog_ingest_retried_after_store_error() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        let c = chain(&env, VM_A).await;
        let check = Check {
            result: VerificationResult::Mismatch,
            against: &c.control,
            checked: 1,
        };
        let found = unverified_increment(
            &env,
            &env.host,
            &c.second,
            &one_disk(VM_A, 5, false),
            Some(check),
        )
        .await;
        shards_verified(&env, &found.id).await;
        let pack = config_pack(&env, &found.id).await;
        let aside = pack.with_extension("aside");
        std::fs::rename(&pack, &aside).unwrap();
        std::fs::create_dir(&pack).unwrap();

        env.verify(&found).await;
        assert_eq!(
            env.verify_state(&found.job).await.as_deref(),
            Some("verified"),
            "[{}]",
            backend.name()
        );
        assert_eq!(count(&env, "disks", &found.id).await, 0);
        assert!(!unreliable(&env, &c.first.id).await);

        std::fs::remove_dir(&pack).unwrap();
        std::fs::rename(&aside, &pack).unwrap();
        tick_once(env.ts.state()).await.unwrap();
        assert_eq!(
            count(&env, "disks", &found.id).await,
            0,
            "a failed read waits before the next attempt"
        );
        sqlx::query("UPDATE vm_ingest_pending SET retry_at = 0")
            .execute(env.pool())
            .await
            .unwrap();
        tick_once(env.ts.state()).await.unwrap();
        for (made, marked) in [
            (&c.base, false),
            (&c.first, true),
            (&c.second, true),
            (&found, true),
        ] {
            assert_eq!(unreliable(&env, &made.id).await, marked, "{}", made.id);
        }
        let left: i64 = sqlx::query("SELECT COUNT(*) AS n FROM vm_ingest_pending")
            .fetch_one(env.pool())
            .await
            .unwrap()
            .get("n");
        assert_eq!(left, 0);
        env.ts.stop().await;
    }
}

/// Drops the rows of a snapshot, as if its disks were never read.
pub(crate) async fn unrecord(env: &Env, snapshot: &str) {
    for sql in [
        "DELETE FROM vm_snapshot_disks WHERE snapshot_id = $1",
        "DELETE FROM vm_snapshots WHERE snapshot_id = $1",
    ] {
        sqlx::query(sql)
            .bind(snapshot)
            .execute(env.pool())
            .await
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_catalog_count_spans_unrecorded() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        let host = &env.host;
        let base = full_read(&env, host, &one_disk(VM_A, 1, false), FullReason::NoParent).await;
        let a = increment(&env, host, &base, &one_disk(VM_A, 2, false), None).await;
        let b = increment(&env, host, &a, &one_disk(VM_A, 3, false), None).await;
        increment(&env, host, &b, &one_disk(VM_A, 4, false), None).await;
        unrecord(&env, &b.id).await;
        assert!(needs(&env, VM_A, 3).await, "[{}]", backend.name());
        unrecord(&env, &a.id).await;
        assert!(needs(&env, VM_A, 3).await);
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_catalog_alert_survives_revoked_host() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        let c = chain(&env, VM_A).await;
        let found = checked(&env, &c, VM_A, VerificationResult::Mismatch).await;
        tick(&env).await;
        let firing = [(key_of_vm(VM_A), "firing".into(), "critical".into())];
        assert_eq!(alerts_of(&env).await, firing);

        sqlx::query("UPDATE agents SET status = 'revoked' WHERE id = $1")
            .bind(&env.host.id)
            .execute(env.pool())
            .await
            .unwrap();
        tick(&env).await;
        assert_eq!(
            alerts_of(&env).await,
            firing,
            "revoking the host closes nothing [{}]",
            backend.name()
        );

        let other = env.second_host("pve2", CLUSTER).await;
        let again = full_read(
            &env,
            &other,
            &one_disk(VM_A, 6, true),
            FullReason::Verification,
        )
        .await;
        increment(
            &env,
            &other,
            &found,
            &one_disk(VM_A, 7, false),
            Some(Check {
                result: VerificationResult::Matched,
                against: &again,
                checked: 2,
            }),
        )
        .await;
        tick(&env).await;
        assert_eq!(
            alerts_of(&env).await,
            [(key_of_vm(VM_A), "resolved".into(), "critical".into())]
        );
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_catalog_mismatch_on_another_node_keeps_one_alert() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        let c = chain(&env, VM_A).await;
        let found = checked(&env, &c, VM_A, VerificationResult::Mismatch).await;
        tick(&env).await;
        let other = env.second_host("pve2", CLUSTER).await;
        let again = full_read(
            &env,
            &other,
            &one_disk(VM_A, 6, true),
            FullReason::Verification,
        )
        .await;
        increment(
            &env,
            &other,
            &found,
            &one_disk(VM_A, 7, false),
            Some(Check {
                result: VerificationResult::Mismatch,
                against: &again,
                checked: 1,
            }),
        )
        .await;
        tick(&env).await;
        let rows: Vec<(String, String, Option<String>)> = sqlx::query(
            "SELECT key, state, host_id FROM alerts WHERE type = 'incremental_mismatch'",
        )
        .fetch_all(env.pool())
        .await
        .unwrap()
        .iter()
        .map(|r| (r.get("key"), r.get("state"), r.get("host_id")))
        .collect();
        assert_eq!(
            rows,
            [(key_of_vm(VM_A), "firing".into(), Some(env.host.id.clone()))],
            "[{}]",
            backend.name()
        );
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vm_catalog_alert_survives_retention() {
    for backend in backends() {
        let env = Env::new(&backend).await;
        let host = &env.host;
        let c = chain(&env, VM_A).await;
        let found = checked(&env, &c, VM_A, VerificationResult::Mismatch).await;
        let lost = full_read(
            &env,
            host,
            &one_disk(VM_A, 6, false),
            FullReason::ParentUnreliable,
        )
        .await;
        let next = increment(&env, host, &lost, &one_disk(VM_A, 7, false), None).await;
        let last = increment(&env, host, &next, &one_disk(VM_A, 8, false), None).await;
        tick(&env).await;
        let firing = [(key_of_vm(VM_A), "firing".into(), "critical".into())];
        assert_eq!(alerts_of(&env).await, firing);

        for gone in [&c.base, &c.first, &c.second, &c.control, &found, &lost] {
            forget_snapshot(env.ts.state(), &env.repo, &gone.id)
                .await
                .unwrap();
        }
        tick(&env).await;
        assert_eq!(
            alerts_of(&env).await,
            firing,
            "retention closes nothing [{}]",
            backend.name()
        );

        let again = full_read(
            &env,
            host,
            &one_disk(VM_A, 9, true),
            FullReason::Verification,
        )
        .await;
        increment(
            &env,
            host,
            &last,
            &one_disk(VM_A, 10, false),
            Some(Check {
                result: VerificationResult::Matched,
                against: &again,
                checked: 2,
            }),
        )
        .await;
        tick(&env).await;
        assert_eq!(
            alerts_of(&env).await,
            [(key_of_vm(VM_A), "resolved".into(), "critical".into())]
        );
        env.ts.stop().await;
    }
}
