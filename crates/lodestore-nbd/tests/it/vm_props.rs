//! The differential property of incremental virtual machine backups: whatever
//! the guest, QEMU, the cluster and the server do, a snapshot of a disk equals
//! the disk as it was when the backup access was set up.

use lodestore_format::vm_binding::VmReadPlan;

use crate::image_model::C;
use crate::vm_model::{BackupSpec, DiskSpec, Event, Lab, LabSpec, Policy, Repo, WriteOp};

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn one_disk(chunks: usize) -> LabSpec {
    LabSpec {
        disks: vec![DiskSpec {
            fills: (0..chunks).map(|i| Some(i as u8 + 1)).collect(),
            tail: 0,
        }],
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

#[test]
/// A write, a full backup, a write and an increment: both snapshots equal the
/// disk at setup and the increment reads exactly the dirty chunk.
fn vm_props_trace_write_backup_backup() {
    rt().block_on(async {
        let mut lab = Lab::new(&one_disk(3), None, 0).await;
        lab.run(vec![
            Event::Write(write(0, 1)),
            backup(),
            Event::Write(write(0, 0)),
            backup(),
        ])
        .await
        .unwrap();
        let [first, second] = &lab.reports[..] else {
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
    });
}
