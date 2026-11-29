use crate::common::backends;
use crate::vm_parent_table::{Env, MemDisk, Snap, VM_A, pattern, vm_backup};

use lodestore_format::crypto::BlobId;
use lodestore_format::image::{FullReason, ReadMode};
use lodestore_format::index::{hex32, parse_hex32};
use lodestore_format::reader::Reader;
use lodestore_format::vm::{DiskVerification, SliceTable, VerificationResult, VmSnapshot};
use lodestore_format::writer::{BackupOptions, VmDiskParent, Writer};
use lodestore_server::catalog::open_repository;
use lodestore_server::catalog::retention::forget_snapshot;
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
        let parent: BlobId = parse_hex32(&x.id).unwrap();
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
            snapshot: parent,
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
            snapshot: parent,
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
        let made = env.record(&env.host, &Snap::new(VM_A, 2), id).await;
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
            assert_eq!(row.get::<String, _>("verification_snapshot"), x.id);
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
