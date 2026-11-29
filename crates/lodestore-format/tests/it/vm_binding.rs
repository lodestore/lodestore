use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use data_encoding::HEXLOWER;
use lodestore_format::crypto::RepoId;
use lodestore_format::image::{self, ChunkRef, FullReason, ImageMeta, ReadMode};
use lodestore_format::source::SourceKey;
use lodestore_format::vm::{
    self, ChunkTableRead, CleanSet, FsFreeze, SliceTable, TableDigest, VerificationResult, VmMode,
};
use lodestore_format::vm::{ConsumerRecord, RecordDisk};
use lodestore_format::vm_binding::{
    BitmapState, JobBinding, ParentAnswer, ParentDisk, PreDecision, PreInput, RecordRead,
    VmBitmapMode, VmReadPlan, decide_vm_post, decide_vm_pre,
};
use proptest::prelude::*;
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

pub const UUID: &str = "5f0c1d2e-0000-4000-8000-000000000001";
pub const SEEN: BitmapState = BitmapState::Seen {
    main: true,
    recording: true,
    consumer_markers: 1,
    marker_for_record: true,
    pending_marker: false,
};

pub fn digest(size: u64, seed: u8) -> [u8; 32] {
    vm::table_digest(size, &[ChunkRef::Data([seed; 32]), ChunkRef::Zero])
}

pub fn record() -> ConsumerRecord {
    ConsumerRecord {
        key: SourceKey::proxmox_vm("cluster-a", UUID).unwrap(),
        repository: [7; 16],
        policy: "daily".to_owned(),
        storage: "lodestore".to_owned(),
        snapshot: [0x11; 32],
        disks: vec![RecordDisk {
            name: "scsi0".to_owned(),
            size: 8 * MIB,
            table: digest(8 * MIB, 1),
        }],
        pending: None,
        restart: None,
    }
}

#[derive(Clone)]
pub struct Case {
    pub disk: String,
    pub query_size: u64,
    pub vm_running: bool,
    pub shared: bool,
    pub bitmap: BitmapState,
    pub record_changed: bool,
    pub key: SourceKey,
    pub repository: RepoId,
    pub policy: String,
    pub storage: String,
    pub verification: bool,
    pub record: RecordRead,
    pub parent: ParentAnswer,
}

impl Case {
    pub fn base() -> Case {
        Case {
            disk: "scsi0".to_owned(),
            query_size: 8 * MIB,
            vm_running: true,
            shared: false,
            bitmap: SEEN,
            record_changed: false,
            key: SourceKey::proxmox_vm("cluster-a", UUID).unwrap(),
            repository: [7; 16],
            policy: "daily".to_owned(),
            storage: "lodestore".to_owned(),
            verification: false,
            record: RecordRead::Found(record()),
            parent: ParentAnswer::Ok {
                disks: BTreeMap::from([(
                    "scsi0".to_owned(),
                    ParentDisk {
                        size: 8 * MIB,
                        digest: digest(8 * MIB, 1),
                    },
                )]),
            },
        }
    }

    pub fn decide(&self) -> PreDecision {
        decide_vm_pre(&PreInput {
            disk: &self.disk,
            query_size: self.query_size,
            vm_running: self.vm_running,
            shared: self.shared,
            bitmap: self.bitmap,
            record_changed: self.record_changed,
            job: JobBinding {
                key: &self.key,
                repository: &self.repository,
                policy: &self.policy,
                storage: &self.storage,
                verification: self.verification,
            },
            record: &self.record,
            parent: &self.parent,
        })
    }

    pub fn found(&mut self) -> &mut ConsumerRecord {
        match &mut self.record {
            RecordRead::Found(r) => r,
            _ => panic!("no record"),
        }
    }

    fn edit(&mut self, f: impl FnOnce(&mut bool, &mut bool, &mut u32, &mut bool)) {
        if let BitmapState::Seen {
            main,
            recording,
            consumer_markers,
            marker_for_record,
            ..
        } = &mut self.bitmap
        {
            f(main, recording, consumer_markers, marker_for_record);
        }
    }
}

fn code(d: PreDecision) -> &'static str {
    match d {
        PreDecision::Use { .. } => "use",
        PreDecision::Full(r) => r.as_str(),
    }
}

#[test]
fn vm_decide_use_then_reuse_is_incremental() {
    let case = Case::base();
    let pre = case.decide();
    assert_eq!(
        pre,
        PreDecision::Use {
            parent: [0x11; 32],
            size: 8 * MIB
        }
    );
    assert_eq!(pre.answer("scsi0"), Some("use"));
    assert_eq!(
        decide_vm_post(&pre, Some(VmBitmapMode::Reuse), 8 * MIB, false),
        VmReadPlan::Incremental { parent: [0x11; 32] }
    );
}

type Mutation = (&'static str, fn(&mut Case));

const ORDERED: [Mutation; 13] = [
    ("tpm_state", |c| c.disk = "tpmstate0".to_owned()),
    ("verification", |c| c.verification = true),
    ("vm_stopped", |c| c.vm_running = false),
    ("no_parent", |c| c.record = RecordRead::Missing),
    ("record_changed", |c| c.record_changed = true),
    ("unaligned_dirty", |c| {
        if let RecordRead::Found(r) = &mut c.record {
            r.restart = Some(FullReason::UnalignedDirty);
        }
    }),
    ("source_changed", |c| {
        c.key = SourceKey::proxmox_vm("cluster-a", "5f0c1d2e-0000-4000-8000-000000000002").unwrap();
    }),
    ("bitmap_other_consumer", |c| c.policy = "weekly".to_owned()),
    ("no_parent", |c| {
        if let RecordRead::Found(r) = &mut c.record {
            r.disks.clear();
        }
    }),
    ("disk_shared", |c| c.shared = true),
    ("bitmap_recreated", |c| {
        c.edit(|main, _, _, _| *main = false)
    }),
    ("parent_unreliable", |c| c.parent = ParentAnswer::Unreliable),
    ("size_changed", |c| c.query_size += 4 * MIB),
];

#[test]
fn vm_decide_reasons() {
    let cases: Vec<(&str, &'static str, fn(&mut Case))> = vec![
        ("tpm", "tpm_state", |c| c.disk = "tpmstate0".to_owned()),
        ("verification", "verification", |c| c.verification = true),
        ("stopped", "vm_stopped", |c| c.vm_running = false),
        ("missing record", "no_parent", |c| {
            c.record = RecordRead::Missing;
        }),
        ("unreadable record", "state_unreadable", |c| {
            c.record = RecordRead::Unreadable;
        }),
        ("record changed", "record_changed", |c| {
            c.record_changed = true;
        }),
        ("restart unreliable", "parent_unreliable", |c| {
            c.found().restart = Some(FullReason::ParentUnreliable);
        }),
        ("restart unaligned", "unaligned_dirty", |c| {
            c.found().restart = Some(FullReason::UnalignedDirty);
        }),
        ("other key", "source_changed", |c| {
            c.found().key =
                SourceKey::proxmox_vm("cluster-a", "5f0c1d2e-0000-4000-8000-000000000009").unwrap();
        }),
        ("other repository", "bitmap_other_consumer", |c| {
            c.found().repository = [8; 16];
        }),
        ("other policy", "bitmap_other_consumer", |c| {
            c.found().policy = "weekly".to_owned();
        }),
        ("other storage", "bitmap_other_consumer", |c| {
            c.found().storage = "lodestore-b".to_owned();
        }),
        ("disk not in record", "no_parent", |c| {
            c.found().disks.clear()
        }),
        ("shared", "disk_shared", |c| c.shared = true),
        ("qmp unreadable", "state_unreadable", |c| {
            c.bitmap = BitmapState::Unreadable;
        }),
        ("not recording", "state_unreadable", |c| {
            c.edit(|_, recording, _, _| *recording = false);
        }),
        ("no main bitmap", "bitmap_recreated", |c| {
            c.edit(|main, _, _, _| *main = false);
        }),
        ("no marker for record", "vm_state_loaded", |c| {
            c.edit(|_, _, _, marker| *marker = false);
        }),
        ("two consumer markers", "vm_state_loaded", |c| {
            c.edit(|_, _, markers, _| *markers = 2);
        }),
        ("no consumer markers", "vm_state_loaded", |c| {
            c.edit(|_, _, markers, _| *markers = 0);
        }),
        ("not asked", "parent_unverified", |c| {
            c.parent = ParentAnswer::NotAsked;
        }),
        ("unavailable", "parent_unverified", |c| {
            c.parent = ParentAnswer::Unavailable;
        }),
        ("unverified", "parent_unverified", |c| {
            c.parent = ParentAnswer::Unverified;
        }),
        ("not found", "parent_unverified", |c| {
            c.parent = ParentAnswer::NotFound;
        }),
        ("other source", "parent_unverified", |c| {
            c.parent = ParentAnswer::OtherSource;
        }),
        ("disk not in answer", "parent_unverified", |c| {
            c.parent = ParentAnswer::Ok {
                disks: BTreeMap::new(),
            };
        }),
        ("unreliable", "parent_unreliable", |c| {
            c.parent = ParentAnswer::Unreliable;
        }),
        ("not newest", "parent_not_newest", |c| {
            c.parent = ParentAnswer::NotNewest;
        }),
        ("foreign digest", "parent_unverified", |c| {
            if let ParentAnswer::Ok { disks } = &mut c.parent {
                disks.get_mut("scsi0").unwrap().digest[0] ^= 1;
            }
        }),
        ("resized", "size_changed", |c| c.query_size = 12 * MIB),
    ];
    for (name, expected, mutate) in cases {
        let mut case = Case::base();
        mutate(&mut case);
        assert_eq!(code(case.decide()), expected, "{name}");
    }
    assert_eq!(code(Case::base().decide()), "use");
}

fn plan_code(plan: VmReadPlan) -> String {
    match plan {
        VmReadPlan::Incremental { .. } => "incremental".to_owned(),
        VmReadPlan::Full(r) => format!("full:{}", r.as_str()),
        VmReadPlan::FailRestart(r) => format!("fail:{}", r.as_str()),
    }
}

#[test]
fn vm_decide_post_reasons() {
    let size = 8 * MIB;
    let pre = Case::base().decide();
    let post = |mode, size, stop| plan_code(decide_vm_post(&pre, mode, size, stop));
    let reuse = Some(VmBitmapMode::Reuse);
    assert_eq!(post(reuse, size, false), "incremental");
    assert_eq!(
        post(Some(VmBitmapMode::New), size, false),
        "full:bitmap_recreated"
    );
    assert_eq!(
        post(Some(VmBitmapMode::None), size, false),
        "full:no_bitmap"
    );
    assert_eq!(post(None, size, false), "full:no_bitmap");
    assert_eq!(post(reuse, size + 1, false), "fail:size_changed");
    for mode in [
        None,
        Some(VmBitmapMode::None),
        Some(VmBitmapMode::New),
        reuse,
    ] {
        assert_eq!(post(mode, size, true), "full:vm_stopped");
    }
    let mut stopped = Case::base();
    stopped.vm_running = false;
    let pre = stopped.decide();
    let post = |mode| plan_code(decide_vm_post(&pre, mode, size, false));
    assert_eq!(post(Some(VmBitmapMode::New)), "full:vm_stopped");
    assert_eq!(post(None), "full:vm_stopped");
    assert_eq!(post(reuse), "fail:state_unreadable");
}

#[test]
fn vm_decide_answers() {
    let base = Case::base().decide();
    assert_eq!(base.answer("scsi0"), Some("use"));
    assert_eq!(base.answer("tpmstate0"), None);
    let mut c = Case::base();
    c.vm_running = false;
    assert_eq!(c.decide().answer("scsi0"), Some("new"));
    c.verification = true;
    assert_eq!(c.decide().answer("scsi0"), None);
    let mut c = Case::base();
    c.disk = "tpmstate0".to_owned();
    assert_eq!(c.decide().answer("tpmstate0"), None);
}

const SINGLE: usize = 24;

fn mutate_one(k: usize, b: u8, c: &mut Case) {
    let b = b.max(1);
    match k {
        0 => {
            c.key =
                SourceKey::proxmox_vm("cluster-a", "5f0c1d2e-0000-4000-8000-0000000000aa").unwrap();
        }
        1 => c.repository[usize::from(b) % 16] ^= 1,
        2 => c.policy.push('x'),
        3 => c.storage.push('x'),
        4 => c.query_size += u64::from(b),
        5 => {
            if let ParentAnswer::Ok { disks } = &mut c.parent {
                disks.get_mut("scsi0").unwrap().digest[usize::from(b) % 32] ^= b;
            }
        }
        6 => {
            if let ParentAnswer::Ok { disks } = &mut c.parent {
                disks.get_mut("scsi0").unwrap().size += u64::from(b);
            }
        }
        7 => c.parent = ParentAnswer::NotAsked,
        8 => c.parent = ParentAnswer::Unavailable,
        9 => c.parent = ParentAnswer::Unverified,
        10 => c.parent = ParentAnswer::Unreliable,
        11 => c.parent = ParentAnswer::NotNewest,
        12 => c.parent = ParentAnswer::NotFound,
        13 => c.parent = ParentAnswer::OtherSource,
        14 => {
            c.found().restart = Some(FullReason::ALL[usize::from(b) % FullReason::ALL.len()]);
        }
        15 => c.vm_running = false,
        16 => c.verification = true,
        17 => c.shared = true,
        18 => c.record_changed = true,
        19 => c.edit(|main, _, _, _| *main = false),
        20 => c.edit(|_, recording, _, _| *recording = false),
        21 => c.edit(|_, _, markers, _| {
            *markers = if b % 2 == 0 { 0 } else { 1 + u32::from(b) };
        }),
        22 => c.edit(|_, _, _, marker| *marker = false),
        _ => c.found().disks[0].table[usize::from(b) % 32] ^= b,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn vm_decide_single_change_is_full(k in 0..SINGLE, b in any::<u8>()) {
        let mut c = Case::base();
        mutate_one(k, b, &mut c);
        prop_assert!(matches!(c.decide(), PreDecision::Full(_)), "mutation {}", k);
    }

    #[test]
    fn vm_decide_pending_marker_is_ignored(on in any::<bool>()) {
        let mut c = Case::base();
        if let BitmapState::Seen { pending_marker, .. } = &mut c.bitmap {
            *pending_marker = on;
        }
        prop_assert_eq!(c.decide(), Case::base().decide());
    }

    #[test]
    fn vm_decide_first_reason_wins(i in 0..13usize, j in 0..13usize) {
        prop_assume!(i < j);
        let mut one = Case::base();
        (ORDERED[i].1)(&mut one);
        let mut both = one.clone();
        (ORDERED[j].1)(&mut both);
        prop_assert_eq!(code(one.decide()), ORDERED[i].0);
        prop_assert_eq!(code(both.decide()), ORDERED[i].0);
    }
}
