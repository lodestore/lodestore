use std::fs;
use std::path::{Path, PathBuf};

use data_encoding::HEXLOWER;
use lodestore_format::image::{self, ChunkRef, FullReason, ImageMeta, ReadMode};
use lodestore_format::source::SourceKey;
use lodestore_format::vm::{
    self, ChunkTableRead, CleanSet, FsFreeze, SliceTable, TableDigest, VerificationResult, VmMode,
};
use lodestore_format::vm_binding::VmBitmapMode;
use serde_json::{Value, json};

const MIB: u64 = 1 << 20;

fn hex(bytes: &[u8]) -> String {
    HEXLOWER.encode(bytes)
}

#[test]
fn vm_bitmap_mode_parse() {
    assert_eq!(VmBitmapMode::parse("none"), Some(VmBitmapMode::None));
    assert_eq!(VmBitmapMode::parse("new"), Some(VmBitmapMode::New));
    assert_eq!(VmBitmapMode::parse("reuse"), Some(VmBitmapMode::Reuse));
    for bad in ["New", "REUSE", " none", "reuse ", "", "use"] {
        assert_eq!(VmBitmapMode::parse(bad), None, "{bad:?}");
    }
}

const ACCEPTED_DEVICES: [(&str, &str); 8] = [
    ("drive-scsi0", "scsi0"),
    ("drive-scsi30", "scsi30"),
    ("drive-virtio15", "virtio15"),
    ("drive-sata5", "sata5"),
    ("drive-ide3", "ide3"),
    ("drive-efidisk0", "efidisk0"),
    ("drive-tpmstate0-backup", "tpmstate0"),
    ("drive-scsi10", "scsi10"),
];

const REJECTED_DEVICES: [&str; 20] = [
    "drive-scsi0x",
    "scsi0",
    "drive-tpmstate0",
    "drive-unused0",
    "drive-scsi31",
    "drive-virtio16",
    "drive-sata6",
    "drive-ide4",
    "drive-scsi00",
    "drive-scsi01",
    "drive-scsi",
    "drive-",
    "",
    "drive-efidisk1",
    "drive-scsi0-backup",
    "DRIVE-scsi0",
    "drive-scsi+1",
    "drive-scsi-1",
    "drive-scsi256",
    "drive-scsi0 ",
];

#[test]
fn vm_device_names() {
    for (pve, name) in ACCEPTED_DEVICES {
        assert_eq!(vm::device_from_pve(pve).as_deref(), Some(name), "{pve}");
        assert_eq!(vm::pve_device(name).as_deref(), Some(pve), "{name}");
    }
    for bad in REJECTED_DEVICES {
        assert_eq!(vm::device_from_pve(bad), None, "{bad:?}");
    }
    for bad in ["drive-scsi0", "tpmstate0-backup", "scsi31", "unused0", ""] {
        assert_eq!(vm::pve_device(bad), None, "{bad:?}");
    }
}

fn data(byte: u8) -> ChunkRef {
    ChunkRef::Data([byte; 32])
}

#[test]
fn vm_table_digest_streaming() {
    let table = [data(0x11), ChunkRef::Zero, data(0x22), ChunkRef::Zero];
    let mut streamed = TableDigest::new(3 * MIB + 1);
    for entry in &table {
        streamed.push(entry);
    }
    assert_eq!(streamed.finish(), vm::table_digest(3 * MIB + 1, &table));

    let base = vm::table_digest(4 * MIB, &[data(0x11)]);
    assert_ne!(base, vm::table_digest(4 * MIB + 1, &[data(0x11)]));
    assert_ne!(base, vm::table_digest(4 * MIB, &[data(0x12)]));
    assert_ne!(base, vm::table_digest(4 * MIB, &[ChunkRef::Zero]));
    assert_ne!(
        vm::table_digest(8 * MIB, &[data(0x11), ChunkRef::Zero]),
        vm::table_digest(8 * MIB, &[ChunkRef::Zero, data(0x11)])
    );

    let mut slice = SliceTable::new(&table);
    assert_eq!(slice.len(), 4);
    let mut read = Vec::new();
    while let Some(entry) = slice.next_entry().unwrap() {
        read.push(entry);
    }
    assert_eq!(read, table);
    assert_eq!(slice.next_entry().unwrap(), None);
    assert!(SliceTable::new(&[]).is_empty());
}

#[test]
fn vm_clean_set() {
    let mut set = CleanSet::new(130);
    assert_eq!(set.count(), 0);
    for index in [0, 63, 64, 129] {
        assert!(set.set(index));
        assert!(set.get(index));
    }
    assert!(set.set(63));
    assert_eq!(set.count(), 4);
    assert!(!set.get(1) && !set.get(65));
    assert!(!set.set(130));
    assert!(!set.get(130) && !set.get(usize::MAX));
    assert_eq!(set.count(), 4);
    assert!(CleanSet::new(0).is_empty());
    assert!(!CleanSet::new(0).set(0));
}

#[test]
fn image_meta_rejects_vm_reason() {
    for reason in FullReason::ALL {
        let meta = ImageMeta {
            read_mode: ReadMode::Full,
            disk_size: 4 * MIB,
        }
        .to_meta_bound("disk", None, Some(reason));
        let read = FullReason::from_meta(&meta, "disk");
        if FullReason::IMAGE.contains(&reason) {
            assert_eq!(read.unwrap(), Some(reason), "{}", reason.as_str());
        } else {
            assert!(read.is_err(), "{}", reason.as_str());
            assert_eq!(FullReason::parse_image(reason.as_str()), None);
            assert_eq!(FullReason::parse(reason.as_str()), Some(reason));
        }
    }
}

#[test]
fn vm_full_reason_order() {
    assert_eq!(FullReason::ALL.len(), 22);
    assert_eq!(FullReason::ALL[..11], FullReason::IMAGE);
    let mut codes: Vec<_> = FullReason::ALL.map(FullReason::as_str).into();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), 22);
}

fn vm_binding_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v1/vm-binding-vectors.json")
}

fn table_json(table: &[ChunkRef]) -> Vec<String> {
    table
        .iter()
        .map(|entry| match entry {
            ChunkRef::Zero => "zero".to_owned(),
            ChunkRef::Data(id) => hex(id),
        })
        .collect()
}

fn vm_binding_vectors() -> Value {
    let snapshot = [0x11u8; 32];
    let key = SourceKey::proxmox_vm("cluster-a", "5f0c1d2e-0000-4000-8000-000000000001").unwrap();
    let digest_cases: Vec<Value> = [
        ("an empty disk", 0, vec![]),
        ("a hole of one chunk", 4 * MIB, vec![ChunkRef::Zero]),
        ("a data chunk", 4 * MIB, vec![data(0x11)]),
        (
            "data around a hole, the last chunk partly",
            12 * MIB + 1,
            vec![data(0x11), ChunkRef::Zero, data(0x11)],
        ),
    ]
    .into_iter()
    .map(|(case, size, table)| {
        json!({
            "case": case,
            "size": size,
            "table": table_json(&table),
            "digest": hex(&vm::table_digest(size, &table)),
        })
    })
    .collect();
    let accepted: Vec<Value> = ACCEPTED_DEVICES
        .iter()
        .map(|(pve, name)| json!({ "pve": pve, "name": name }))
        .collect();

    json!({
        "full_reasons": FullReason::ALL.map(FullReason::as_str),
        "image_full_reasons_prefix": FullReason::IMAGE.map(FullReason::as_str),
        "vm_meta_keys": {
            "layout": vm::META_VM_LAYOUT,
            "layout_version": vm::VM_LAYOUT_VERSION,
            "mode": vm::META_VM_MODE,
            "fs_freeze": vm::META_VM_FS_FREEZE,
            "uuid": vm::META_VM_UUID,
            "vmgenid": vm::META_VMGENID,
            "chunk_size": image::META_CHUNK_SIZE,
        },
        "vm_modes": VmMode::ALL.map(VmMode::as_str),
        "vm_fs_freeze": FsFreeze::ALL.map(FsFreeze::as_str),
        "verification_results": VerificationResult::ALL.map(VerificationResult::as_str),
        "bitmap_modes": VmBitmapMode::ALL.map(VmBitmapMode::as_str),
        "device_names": { "accepted": accepted, "rejected": REJECTED_DEVICES },
        "marker": {
            "prefix": vm::MARKER_PREFIX,
            "pending_prefix": vm::PENDING_MARKER_PREFIX,
            "snapshot": hex(&snapshot),
            "example": vm::marker_name(&snapshot),
            "pending_example": vm::pending_marker_name(&snapshot),
        },
        "paths": {
            "disks_dir": String::from_utf8_lossy(vm::DISKS_DIR),
            "config_dir": String::from_utf8_lossy(vm::CONFIG_DIR),
            "config": String::from_utf8_lossy(vm::CONFIG_FILE),
            "firewall": String::from_utf8_lossy(vm::FIREWALL_FILE),
            "disks": String::from_utf8_lossy(vm::DISKS_FILE),
            "snapshot_paths": vm::VM_PATHS.map(|p| String::from_utf8_lossy(p).into_owned()),
        },
        "limits": {
            "max_disks": vm::MAX_VM_DISKS,
            "max_config_bytes": vm::MAX_VM_CONFIG_BYTES,
            "max_disks_file_bytes": vm::MAX_VM_DISKS_FILE_BYTES,
            "max_record_bytes": vm::MAX_RECORD_BYTES,
        },
        "record": {
            "dir": vm::RECORD_DIR,
            "example_path": vm::record_path(104),
            "version": vm::RECORD_VERSION,
            "fields": ["v", "key", "repository", "policy", "storage", "snapshot", "disks", "pending", "restart"],
            "disk_fields": ["name", "size", "table"],
            "pending_fields": ["snapshot", "disks"],
            "example_key": key.as_str(),
        },
        "table_digest": {
            "context": vm::TABLE_DIGEST_CONTEXT,
            "cases": digest_cases,
        },
    })
}

#[test]
fn vm_binding_vectors_match() {
    let committed: Value =
        serde_json::from_str(&fs::read_to_string(vm_binding_path()).unwrap()).unwrap();
    assert_eq!(vm_binding_vectors(), committed);
    assert_eq!(FullReason::ALL[..11], FullReason::IMAGE);
}

#[test]
#[ignore = "generates frozen fixtures; run once via LODE_GENERATE_FIXTURES=1 cargo nextest run -p lodestore-format --run-ignored only vm_binding_vectors_generate_v1"]
fn vm_binding_vectors_generate_v1() {
    if std::env::var_os("LODE_GENERATE_FIXTURES").is_none() {
        eprintln!("skipped: set LODE_GENERATE_FIXTURES=1 to generate fixtures");
        return;
    }
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(vm_binding_path())
        .unwrap_or_else(|e| {
            panic!(
                "{}: {e}; the v1 vectors are frozen",
                vm_binding_path().display()
            )
        });
    let text = serde_json::to_string_pretty(&vm_binding_vectors()).unwrap();
    std::io::Write::write_all(&mut out, format!("{text}\n").as_bytes()).unwrap();
}
