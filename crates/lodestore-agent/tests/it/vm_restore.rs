#![cfg(target_os = "linux")]

use crate::ct_restore::{Lab, MemPlan, NODE, finished, proxmox_dir, write};
use crate::vm_restore_image::{C, MIB, Mem, batches_of, noise};

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lodestore_agent::jobs::fetch::{FetchError, PackAccess, PackFetcher};
use lodestore_agent::jobs::image_plan::ImagePlanSource;
use lodestore_agent::jobs::parent_table::BoxFuture;
use lodestore_agent::jobs::restore::{PlanError, RestoreOptions};
use lodestore_agent::jobs::vm_restore::{self, ReadDeadlines, VmRestoreEnv};
use lodestore_agent::pve::nbd::{NbdAttach, NbdError};
use lodestore_format::crypto::BlobId;
use lodestore_format::fs::restore::SpaceReserve;
use lodestore_format::image::{ChunkRef, FullReason};
use lodestore_format::pack::pack_object_key;
use lodestore_format::pb::{Node, NodeType};
use lodestore_format::reader::Reader;
use lodestore_format::repo::Repository;
use lodestore_format::selection::Selection;
use lodestore_format::source::{Meta, SourceKey};
use lodestore_format::store::{BlobStore, LocalFsStore};
use lodestore_format::tree::{PlanStep, SelectionWalk};
use lodestore_format::vm::{FsFreeze, VmMeta, VmMode, load_vm_disk};
use lodestore_format::writer::{BackupOptions, VmBackup, Writer};
use lodestore_nbd::{Client, Limits};
use lodestore_proto::agent::v1 as pb;
use lodestore_proto::agent::v1::plan_item::Kind;
use lodestore_proto::agent::v1::restore_spec::Target;
use lodestore_proto::agent::v1::server_message::Body as ServerBody;
use lodestore_proto::agent::v1::{
    AgentMessage, ChunkLoc, ConfigLine, ExpectedGuest, GuestKind, GuestTarget, JobCancel,
    JobFinished, JobOutcome, OtherGuestConfirmation, PlanEnter, PlanEntry, PlanItem, PlanLeave,
    RestorePlanBatch, RestoreSpec, RestoreTotals,
};
use prost::Message;
use serde_json::json;
use zeroize::Zeroizing;

const VMID: u32 = 112;
const GUEST: &str = "0b0e6b8e-6d4f-4c1a-9a43-3f6c4b8e2a11";
const TARGET: u32 = 300;
const UID_TARGET: &str = "aaaaaaaaaaaaaaaaaaaa";
const UID_SNAPSHOT: &str = "bbbbbbbbbbbbbbbbbbbb";
const TARGET_MAC: &str = "DE:AD:BE:EF:00:01";
const TARGET_UUID: &str = "11111111-2222-3333-4444-555555555555";
const TARGET_DISK: &str = "local-lvm:vm-300-disk-0,size=9M";
/// KiB `pvesm` reports free unless a test says otherwise.
const PLENTY: u64 = 50_000_000;
const PAUSE: Duration = Duration::from_millis(10);
const WAIT: Duration = Duration::from_secs(120);
const CONFIG: &str = "boot: order=scsi0\nmemory: 2048\nname: web\nonboot: 1\nargs: -smbios type=1,serial=x\nnet0: virtio=AA:BB:CC:00:00:01,bridge=vmbr0\nscsi0: local-lvm:vm-100-disk-0,size=9M\n";
const STORAGES: &str = "dir: local\n\tpath /var/lib/vz\n\tcontent iso,vztmpl,backup\n\n\
    lvmthin: local-lvm\n\tthinpool data\n\tvgname pve\n\tcontent rootdir,images\n\n\
    zfspool: local-zfs\n\tpool rpool/data\n\tcontent rootdir,images\n";

/// A disk of 9 MiB: data, a hole of one chunk, data.
fn disk_data() -> Vec<u8> {
    let mut data = noise(C, 1);
    data.extend(vec![0u8; C as usize]);
    data.extend(noise(MIB, 2));
    data
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum NbdMode {
    /// `attach` reads the whole export into `{dir}/{export}.img` and keeps
    /// the connection until `detach`, as the kernel does.
    Read,
    /// As `Read`, after this many devices that were busy: each connected,
    /// shook hands and dropped the connection, as `qemu-nbd -c` does.
    Busy(u32),
    /// As `Read`, but the connection ends before the device is handed out.
    Detached,
    Fail,
    /// The attach fails after the device connected, and it will not detach.
    Stuck,
    Unavailable,
}

/// An `NbdAttach` that is the kernel's client for the test: it reads the
/// export the job serves.
struct TestNbd {
    dir: PathBuf,
    mode: Mutex<NbdMode>,
    calls: Mutex<Vec<String>>,
    next: AtomicU32,
    held: Mutex<Vec<Client<tokio::net::UnixStream>>>,
    /// Runs on each attach: the node changes under the restore.
    on_attach: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl TestNbd {
    fn mode(&self) -> NbdMode {
        *self.mode.lock().unwrap()
    }

    fn set_mode(&self, mode: NbdMode) {
        *self.mode.lock().unwrap() = mode;
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    fn image(&self, device: &str) -> Vec<u8> {
        fs::read(self.dir.join(format!("{device}.img"))).unwrap()
    }
}

impl NbdAttach for TestNbd {
    fn check(&self) -> Result<(), NbdError> {
        match self.mode() {
            NbdMode::Unavailable => Err(NbdError::Unavailable("the test has no nbd".into())),
            _ => Ok(()),
        }
    }

    fn attach<'a>(
        &'a self,
        socket: &'a Path,
        export: &'a str,
        size: u64,
        _record: &'a Path,
    ) -> BoxFuture<'a, Result<PathBuf, NbdError>> {
        Box::pin(async move {
            self.calls.lock().unwrap().push(format!("attach {export}"));
            if let Some(hook) = self.on_attach.lock().unwrap().as_ref() {
                hook();
            }
            let failed = |e: String| NbdError::Failed(e);
            let mode = self.mode();
            if matches!(mode, NbdMode::Fail | NbdMode::Unavailable) {
                return Err(failed("the test device does not attach".into()));
            }
            if mode == NbdMode::Stuck {
                return Err(NbdError::Stuck {
                    device: PathBuf::from("/dev/nbd9"),
                    message: "the test device is the wrong size and still connected".into(),
                });
            }
            let connect = || async {
                let stream = tokio::net::UnixStream::connect(socket)
                    .await
                    .map_err(|e| failed(e.to_string()))?;
                Client::handshake(stream, export, &[], Limits::default())
                    .await
                    .map_err(|e| failed(e.to_string()))
            };
            if let NbdMode::Busy(n) = mode {
                for _ in 0..n {
                    drop(connect().await?);
                }
            }
            let mut client = connect().await?;
            assert_eq!(client.size(), size);
            let mut got = Vec::new();
            while (got.len() as u64) < size {
                let len = (size - got.len() as u64).min(MIB) as u32;
                let piece = client
                    .read(got.len() as u64, len)
                    .await
                    .map_err(|e| failed(e.to_string()))?;
                got.extend(piece);
            }
            if mode == NbdMode::Detached {
                client
                    .disconnect()
                    .await
                    .map_err(|e| failed(e.to_string()))?;
                // The server sees the end before the device is handed out.
                tokio::time::sleep(Duration::from_millis(200)).await;
            } else {
                self.held.lock().unwrap().push(client);
            }
            fs::create_dir_all(&self.dir).unwrap();
            fs::write(self.dir.join(format!("{export}.img")), got).unwrap();
            let n = self.next.fetch_add(1, Ordering::Relaxed);
            Ok(PathBuf::from(format!("/dev/nbd{n}")))
        })
    }

    fn detach<'a>(
        &'a self,
        device: &'a Path,
        _record: &'a Path,
    ) -> BoxFuture<'a, Result<(), NbdError>> {
        Box::pin(async move {
            self.calls
                .lock()
                .unwrap()
                .push(format!("detach {}", device.display()));
            if self.mode() == NbdMode::Stuck {
                return Err(NbdError::Failed("still connected".into()));
            }
            self.held.lock().unwrap().clear();
            Ok(())
        })
    }
}

/// The packs of the repository, as the server's links would give them.
struct RepoFetch {
    store: LocalFsStore,
    packs: Arc<HashMap<u32, (BlobId, [u8; 32])>>,
    /// The first read of a pack after the plan was opened stalls this long.
    hang: Option<Duration>,
    armed: Arc<AtomicBool>,
}

impl PackFetcher for RepoFetch {
    async fn fetch(
        &self,
        access: &PackAccess,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>, FetchError> {
        if let Some(stall) = self.hang
            && self.armed.swap(false, Ordering::Relaxed)
        {
            tokio::time::sleep(stall).await;
        }
        let id = BlobId::try_from(access.pack_id.as_slice()).unwrap();
        self.store
            .get_range(&pack_object_key(&id), offset..offset + len)
            .await
            .map(|b| b.to_vec())
            .map_err(|e| FetchError::Failed(e.to_string()))
    }

    async fn refresh(&self, packs: &[u32]) -> Result<Vec<PackAccess>, FetchError> {
        Ok(packs
            .iter()
            .filter_map(|n| {
                let (id, key) = self.packs.get(n)?;
                Some(PackAccess {
                    pack: *n,
                    pack_id: id.to_vec(),
                    key: Zeroizing::new(*key),
                    url: None,
                    expires_at_ms: 0,
                })
            })
            .collect())
    }
}

/// The plans of the disks of a snapshot, as the server streams them.
struct VmImages {
    disks: HashMap<String, (u64, Vec<ChunkLoc>)>,
    asked: Arc<Mutex<Vec<String>>>,
    /// The disk whose plan lies about its size.
    hostile: Option<String>,
    batches: Vec<pb::RestoreImagePlanBatch>,
    pos: usize,
    /// Runs each time a plan is opened: the node changes under the restore.
    on_open: Option<Arc<dyn Fn() + Send + Sync>>,
    armed: Option<Arc<AtomicBool>>,
}

impl ImagePlanSource for VmImages {
    async fn open(&mut self, disk: &str, first_chunk: u64) -> Result<(), PlanError> {
        self.asked.lock().unwrap().push(disk.to_string());
        if let Some(hook) = &self.on_open {
            hook();
        }
        if let Some(armed) = &self.armed {
            armed.store(true, Ordering::Relaxed);
        }
        let (size, locs) = self
            .disks
            .get(disk)
            .ok_or_else(|| PlanError::Fatal(format!("no disk {disk}")))?;
        self.batches = batches_of(disk, *size, locs, first_chunk, 4096);
        if self.hostile.as_deref() == Some(disk)
            && let Some(pb::restore_image_plan_batch::Body::Head(head)) =
                self.batches.first_mut().and_then(|b| b.body.as_mut())
        {
            head.size += 512;
        }
        self.pos = 0;
        Ok(())
    }

    async fn next(&mut self) -> Result<Option<pb::RestoreImagePlanBatch>, PlanError> {
        self.pos += 1;
        Ok(self.batches.get(self.pos - 1).cloned())
    }
}

/// A VM snapshot in the agent's repository with what the server needs to
/// serve its restore.
struct VmSnap {
    repo_id: [u8; 16],
    k_id: [u8; 32],
    config_plan: Vec<RestorePlanBatch>,
    disks: HashMap<String, (u64, Vec<ChunkLoc>)>,
    packs: Arc<HashMap<u32, (BlobId, [u8; 32])>>,
    data: HashMap<String, Vec<u8>>,
}

#[derive(Default)]
struct Knobs {
    fail_after_volume: Option<&'static str>,
    pause_in_volume: Option<u64>,
    hostile: Option<&'static str>,
    reserve: Option<SpaceReserve>,
    on_table: Option<Arc<dyn Fn() + Send + Sync>>,
    hang: Option<Duration>,
}

/// What one restore left behind.
struct Ran {
    done: JobFinished,
    msgs: Vec<AgentMessage>,
    argv: Option<Vec<String>>,
    calls: Vec<String>,
    config: Option<String>,
    asked: Vec<String>,
}

struct VmLab {
    lab: Lab,
    nbd: Arc<TestNbd>,
    run_root: PathBuf,
    next: AtomicUsize,
}

impl VmLab {
    async fn new() -> VmLab {
        VmLab::build(true, ReadDeadlines::default()).await
    }

    async fn build(env: bool, read_deadlines: ReadDeadlines) -> VmLab {
        let lab = Lab::new().await;
        write(&lab.pve.join("storage.cfg"), STORAGES);
        fs::create_dir_all(lab.pve.join(format!("nodes/{NODE}/qemu-server"))).unwrap();
        let nbd = Arc::new(TestNbd {
            dir: lab.path("images"),
            mode: Mutex::new(NbdMode::Read),
            calls: Mutex::new(Vec::new()),
            next: AtomicU32::new(0),
            held: Mutex::new(Vec::new()),
            on_attach: Mutex::new(None),
        });
        let run_root = lab.path("run-restore");
        if env {
            lab.hub.set_vm_restore(VmRestoreEnv {
                qm: lab.path("bin/qm"),
                nbd: nbd.clone(),
                run_root: run_root.clone(),
                read_deadlines,
            });
        }
        let vm = VmLab {
            lab,
            nbd,
            run_root,
            next: AtomicUsize::new(0),
        };
        vm.qm_script();
        vm.pvesm(PLENTY);
        vm
    }

    fn qm_script(&self) {
        let proxmox = proxmox_dir();
        let body = format!(
            "LODESTORE_FAKE_QM='{scenario}' exec perl -t -I '{stubs}' -I '{lib}' '{fake}' \"$@\"\n",
            scenario = self.lab.path("qm.json").display(),
            stubs = proxmox.join("t/stubs").display(),
            lib = proxmox.display(),
            fake = proxmox.join("t/fake-qm.pl").display(),
        );
        let qm = self.lab.path("bin/qm");
        write(&qm, &format!("#!/bin/sh\n{body}"));
        fs::set_permissions(&qm, fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// `pvesm status --storage ID` as Proxmox VE prints it: `available` KiB
    /// free, and `inactive` while the file `pvesm-inactive` exists. Each call
    /// is logged in `pvesm-calls`.
    fn pvesm(&self, available: u64) {
        self.pvesm_as("lvmthin", available);
    }

    /// As `pvesm`, for a storage of type `kind`.
    fn pvesm_as(&self, kind: &str, available: u64) {
        self.pvesm_with(kind, "", available);
    }

    /// As `pvesm_as`, and `storage.cfg` gives `local-lvm` the type `kind`
    /// and the option lines `options`.
    fn pvesm_with(&self, kind: &str, options: &str, available: u64) {
        write(
            &self.lab.pve.join("storage.cfg"),
            &STORAGES.replace(
                "lvmthin: local-lvm\n",
                &format!("{kind}: local-lvm\n{options}"),
            ),
        );
        let body = format!(
            "#!/bin/sh\necho \"$*\" >> '{log}'\nstate=active\n[ -e '{flag}' ] && state=inactive\necho 'Name Type Status Total Used Available %'\necho \"$3 {kind} $state 104857600 1024 {available} 0.00%\"\n",
            log = self.lab.path("pvesm-calls").display(),
            flag = self.lab.path("pvesm-inactive").display(),
        );
        let pvesm = self.lab.path("bin/pvesm");
        write(&pvesm, &body);
        fs::set_permissions(&pvesm, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn pvesm_calls(&self) -> usize {
        fs::read_to_string(self.lab.path("pvesm-calls")).map_or(0, |t| t.lines().count())
    }

    fn pvesm_inactive(&self, inactive: bool) {
        let flag = self.lab.path("pvesm-inactive");
        if inactive {
            write(&flag, "");
        } else {
            let _ = fs::remove_file(flag);
        }
    }

    /// VM 300 on this node, stopped, with `disks` as its slot lines, in this
    /// order, and `extra` after them. Returns what the user confirmed.
    fn target(&self, disks: &[(&str, &str)], extra: &str) -> ExpectedGuest {
        let lines: String = disks.iter().map(|(k, v)| format!("{k}: {v}\n")).collect();
        write(
            &self
                .lab
                .pve
                .join(format!("nodes/{NODE}/qemu-server/{TARGET}.conf")),
            &format!(
                "memory: 1024\nname: old\nmeta: ctime=1700000000,uid={UID_TARGET},rtime=5\nnet0: virtio={TARGET_MAC},bridge=vmbr0\nsmbios1: uuid={TARGET_UUID}\n{lines}{extra}"
            ),
        );
        ExpectedGuest {
            vmid: TARGET,
            name: "old".into(),
            pve_uid: UID_TARGET.into(),
            pve_rtime: 5,
            instance_uuid: TARGET_UUID.into(),
            volumes: disks
                .iter()
                .map(|(k, v)| ConfigLine {
                    key: (*k).into(),
                    value: (*v).into(),
                })
                .collect(),
        }
    }

    /// A VM snapshot of `config` with `disks`, each written by the format.
    async fn snapshot(&self, config: &str, disks: &[(&str, Vec<u8>)]) -> VmSnap {
        let agent = &self.lab.agent;
        let store = LocalFsStore::new(agent.repo_root.clone());
        let repo = Repository::open(&store, agent.password.as_bytes())
            .await
            .unwrap();
        let keys = repo.read_keys().write_keys(repo.config_hash());
        let mut writer = Writer::new(&store, keys, repo.config()).await.unwrap();
        let mut outcomes = Vec::new();
        for (name, data) in disks {
            outcomes.push(
                writer
                    .vm_disk(
                        name,
                        &mut Mem(data.clone()),
                        None,
                        Some(FullReason::NoParent),
                        BackupOptions::default(),
                        &|_| {},
                    )
                    .await
                    .unwrap(),
            );
        }
        let backup = VmBackup {
            key: SourceKey::proxmox_vm("lab", GUEST).unwrap(),
            meta: VmMeta {
                mode: VmMode::Snapshot,
                fs_freeze: FsFreeze::Frozen,
                vm_uuid: Some(GUEST.to_owned()),
                vmgenid: None,
            },
            source_meta: Meta::from([
                ("name".to_owned(), "web".to_owned()),
                ("vmid".to_owned(), "100".to_owned()),
            ]),
            config: config.to_owned(),
            firewall: Some("[OPTIONS]\nenable: 1\n".to_owned()),
        };
        let pending = writer
            .backup_vm(backup, outcomes, BackupOptions::default(), &|_| {})
            .await
            .unwrap();
        let id = pending.commit(&mut writer).await.unwrap().snapshot_id;
        drop(writer);

        let mut reader = Reader::open(&store, repo.read_keys().duplicate(), repo.config()).unwrap();
        let ids = (*reader.keys().repo_id(), *reader.keys().k_id());
        let config_plan = config_plan(&mut reader, &id).await;

        let mut numbers: HashMap<BlobId, u32> = HashMap::new();
        let mut packs: HashMap<u32, (BlobId, [u8; 32])> = HashMap::new();
        let mut plans = HashMap::new();
        for (name, _) in disks {
            let layout = load_vm_disk(&mut reader, &id, name).await.unwrap().layout;
            let mut table = Vec::new();
            for segment in 0..layout.segments.len() {
                table.extend(layout.segment_chunks(segment).unwrap());
            }
            let probe = Node {
                content: table
                    .iter()
                    .filter_map(|c| match c {
                        ChunkRef::Data(id) => Some(id.to_vec()),
                        ChunkRef::Zero => None,
                    })
                    .collect(),
                ..Default::default()
            };
            let found = reader.chunk_locations(&probe).await.unwrap();
            let mut found = found.iter();
            let mut locs = Vec::new();
            for (index, chunk) in table.iter().enumerate() {
                let ChunkRef::Data(cid) = chunk else {
                    let len = (layout.size - index as u64 * C).min(C);
                    locs.push(ChunkLoc {
                        ulen: len as u32,
                        ..Default::default()
                    });
                    continue;
                };
                let at = found.next().unwrap();
                let next = numbers.len() as u32;
                let pack = *numbers.entry(at.pack_id).or_insert(next);
                if pack == next {
                    let key = reader.pack_key(&at.pack_id).await.unwrap();
                    packs.insert(pack, (at.pack_id, *key));
                }
                locs.push(ChunkLoc {
                    pack,
                    offset: at.offset,
                    enc_len: at.enc_len,
                    ulen: at.ulen,
                    id: cid.to_vec(),
                });
            }
            plans.insert((*name).to_string(), (layout.size, locs));
        }
        VmSnap {
            repo_id: ids.0,
            k_id: ids.1,
            config_plan,
            disks: plans,
            packs: Arc::new(packs),
            data: disks
                .iter()
                .map(|(n, d)| (format!("drive-{n}"), d.clone()))
                .collect(),
        }
    }

    async fn run(&self, snap: &VmSnap, guest: GuestTarget, knobs: Knobs) -> Ran {
        self.start(snap, guest, knobs).wait(self).await
    }

    fn start(&self, snap: &VmSnap, guest: GuestTarget, knobs: Knobs) -> Started {
        let lab = &self.lab;
        for f in ["argv", "calls", "volumes", "config.out"] {
            let _ = fs::remove_file(lab.path(f));
        }
        let _ = fs::remove_dir_all(lab.path("images"));
        write(
            &lab.path("qm.json"),
            &json!({
                "out_config": lab.path("config.out"),
                "out_argv": lab.path("argv"),
                "out_calls": lab.path("calls"),
                "out_volumes": lab.path("volumes"),
                "fail_after_volume": knobs.fail_after_volume,
                "pause_in_volume": knobs.pause_in_volume,
            })
            .to_string(),
        );
        self.nbd.calls.lock().unwrap().clear();
        let id = format!("vm-restore-{}", self.next.fetch_add(1, Ordering::Relaxed));
        let spec = RestoreSpec {
            snapshot_id: "vm-snapshot".into(),
            source_repo_id: snap.repo_id.to_vec(),
            k_id: snap.k_id.to_vec(),
            target: Some(Target::Guest(guest)),
            ..Default::default()
        };
        let asked = Arc::new(Mutex::new(Vec::new()));
        let armed = Arc::new(AtomicBool::new(false));
        let mut plan = MemPlan(snap.config_plan.clone(), 0);
        let mut images = VmImages {
            disks: snap.disks.clone(),
            asked: Arc::clone(&asked),
            hostile: knobs.hostile.map(str::to_string),
            batches: Vec::new(),
            pos: 0,
            on_open: knobs.on_table,
            armed: knobs.hang.map(|_| Arc::clone(&armed)),
        };
        let fetch = RepoFetch {
            store: LocalFsStore::new(lab.agent.repo_root.clone()),
            packs: Arc::clone(&snap.packs),
            hang: knobs.hang,
            armed,
        };
        let options = RestoreOptions {
            plan_pauses: vec![PAUSE; 3],
            space_reserve: knobs.reserve.unwrap_or(SpaceReserve {
                min_bytes: 0,
                percent: 0,
            }),
            ..Default::default()
        };
        lab.hub
            .start_restore_with(id.clone(), spec, move |ctx, spec| {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let Some(Target::Guest(guest)) = &spec.target else {
                    unreachable!("the test sends a guest target");
                };
                let done = rt.block_on(vm_restore::run(
                    &ctx,
                    &spec,
                    guest,
                    &mut plan,
                    &mut images,
                    &fetch,
                    &options,
                ));
                ctx.finish(done);
            });
        Started { id, asked }
    }

    async fn wait_for_job(&self, id: &str) -> Vec<AgentMessage> {
        let mut all = Vec::new();
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            all.extend(self.lab.hub.outbound());
            if finished(&all).is_some_and(|f| f.job_id == id) {
                return all;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "{id} did not finish"
            );
            tokio::select! {
                () = self.lab.hub.changed() => {}
                () = tokio::time::sleep(PAUSE) => {}
            }
        }
    }

    fn calls_file(&self) -> Vec<String> {
        fs::read(self.lab.path("calls"))
            .ok()
            .map(|b| serde_json::from_slice(&b).unwrap())
            .unwrap_or_default()
    }

    /// Nothing of the restore is left on the node: no staging folder, no run
    /// folder, no `qm`.
    fn clean(&self) -> bool {
        self.lab.staging_clean(&self.lab.staging_default())
            && fs::read_dir(&self.run_root).map_or(true, |mut d| d.next().is_none())
            && !qm_running(&self.lab.path("qm.json"))
    }
}

struct Started {
    id: String,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Started {
    async fn wait(self, lab: &VmLab) -> Ran {
        let msgs = lab.wait_for_job(&self.id).await;
        let done = finished(&msgs).unwrap().clone();
        let argv = fs::read(lab.lab.path("argv"))
            .ok()
            .map(|b| serde_json::from_slice(&b).unwrap());
        Ran {
            done,
            msgs,
            argv,
            calls: lab.calls_file(),
            config: fs::read_to_string(lab.lab.path("config.out")).ok(),
            asked: self.asked.lock().unwrap().clone(),
        }
    }
}

/// Whether a process of the fake `qm` with this scenario is alive.
fn qm_running(scenario: &Path) -> bool {
    let scenario = scenario.display().to_string();
    fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .any(|e| {
            let Ok(env) = fs::read(e.path().join("environ")) else {
                return false;
            };
            String::from_utf8_lossy(&env).contains(&scenario)
        })
}

/// The plan of `/config` of the snapshot, as the server sends it.
async fn config_plan<S: BlobStore>(reader: &mut Reader<S>, id: &BlobId) -> Vec<RestorePlanBatch> {
    let selection = Selection::from_paths([b"/config".to_vec()]).unwrap();
    let mut walk = SelectionWalk::start(reader, id, &selection).await.unwrap();
    let mut packs = Vec::new();
    let mut index: HashMap<BlobId, u32> = HashMap::new();
    let mut items = Vec::new();
    let (mut files, mut bytes) = (0u64, 0u64);
    let entry = |node: &Node, chunks: Vec<ChunkLoc>| PlanItem {
        kind: Some(Kind::Entry(PlanEntry {
            node: node.encode_to_vec(),
            chunks,
            more: false,
        })),
    };
    while let Some(step) = walk.next(reader).await.unwrap() {
        match step {
            PlanStep::Enter { mut node, ancestor } => {
                node.subtrees.clear();
                items.push(PlanItem {
                    kind: Some(Kind::Enter(PlanEnter {
                        node: node.encode_to_vec(),
                        ancestor,
                    })),
                });
            }
            PlanStep::Leave => items.push(PlanItem {
                kind: Some(Kind::Leave(PlanLeave {})),
            }),
            PlanStep::Entry(mut node) => {
                let mut locs = Vec::new();
                if node.r#type == NodeType::File as i32 {
                    files += 1;
                    bytes += node.size;
                    let found = reader.chunk_locations(&node).await.unwrap();
                    for (cid, loc) in node.content.iter().zip(&found) {
                        let pack = match index.get(&loc.pack_id) {
                            Some(p) => *p,
                            None => {
                                let pack = packs.len() as u32;
                                let key = reader.pack_key(&loc.pack_id).await.unwrap();
                                packs.push(pb::PackAccess {
                                    pack,
                                    pack_id: loc.pack_id.to_vec(),
                                    key: key.to_vec(),
                                    ..Default::default()
                                });
                                index.insert(loc.pack_id, pack);
                                pack
                            }
                        };
                        locs.push(ChunkLoc {
                            pack,
                            offset: loc.offset,
                            enc_len: loc.enc_len,
                            ulen: loc.ulen,
                            id: cid.clone(),
                        });
                    }
                }
                node.content.clear();
                node.subtrees.clear();
                items.push(entry(&node, locs));
            }
        }
    }
    vec![RestorePlanBatch {
        items,
        packs,
        totals: Some(RestoreTotals { files, bytes }),
        last: true,
    }]
}

fn new_vm() -> GuestTarget {
    GuestTarget {
        node: NODE.into(),
        vmid: VMID,
        kind: GuestKind::Vm as i32,
        ..Default::default()
    }
}

fn failed_with(ran: &Ran, code: &str) {
    assert_eq!(
        ran.done.outcome,
        JobOutcome::Failed as i32,
        "{:?}",
        ran.done
    );
    assert_eq!(ran.done.error_code, code, "{:?}", ran.done);
}

fn argv_shape(ran: &Ran) -> Vec<String> {
    let mut argv = ran.argv.clone().expect("qm ran");
    let volid = argv[3].clone();
    let id = volid
        .strip_prefix("lodestore:backup/restore/")
        .unwrap_or_else(|| panic!("{volid}"));
    assert!(
        id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "{id}"
    );
    argv[3] = String::new();
    argv
}

fn qm_argv(vmid: u32) -> Vec<String> {
    [
        "create",
        &vmid.to_string(),
        "--archive",
        "",
        "--start",
        "0",
        "--onboot",
        "0",
        "--unique",
        "1",
    ]
    .map(String::from)
    .to_vec()
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_restore_new_vm_to_qm() {
    let lab = VmLab::new().await;
    lab.nbd.set_mode(NbdMode::Fail);
    let snap = lab.snapshot(CONFIG, &[("scsi0", disk_data())]).await;
    let ran = lab.run(&snap, new_vm(), Knobs::default()).await;

    failed_with(&ran, "qm_restore_failed");
    assert!(
        ran.done.error_message.contains("drive-scsi0"),
        "{}",
        ran.done.error_message
    );
    let argv = argv_shape(&ran);
    assert_eq!(argv, qm_argv(VMID));
    for flag in ["--storage", "--force", "--ha-managed"] {
        assert!(!argv.iter().any(|a| a == flag), "{flag}");
    }
    assert_eq!(ran.asked, ["scsi0"]);
    assert_eq!(
        &ran.calls[..4],
        ["mechanism", "vm_init drive-scsi0", "config", "config"]
    );
    assert_eq!(ran.calls.last().unwrap(), "vm_cleanup");
    assert_eq!(lab.nbd.calls(), ["attach drive-scsi0"]);
    assert!(lab.clean(), "something of the restore is left");
}

fn succeeded(ran: &Ran) {
    let ok = [JobOutcome::Succeeded as i32, JobOutcome::Warnings as i32];
    assert!(ok.contains(&ran.done.outcome), "{:?}", ran.msgs);
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_restore_new_vm_roundtrip() {
    let lab = VmLab::new().await;
    let snap = lab.snapshot(CONFIG, &[("scsi0", disk_data())]).await;
    let ran = lab.run(&snap, new_vm(), Knobs::default()).await;

    succeeded(&ran);
    assert_eq!(argv_shape(&ran), qm_argv(VMID));
    assert!(
        lab.nbd.image("drive-scsi0") == snap.data["drive-scsi0"],
        "the restored disk differs from the disk of the snapshot"
    );
    assert_eq!(
        ran.calls,
        [
            "mechanism",
            "vm_init drive-scsi0",
            "config",
            "config",
            "volume_init drive-scsi0",
            "volume_cleanup drive-scsi0",
            "vm_cleanup"
        ]
    );
    assert_eq!(lab.nbd.calls(), ["attach drive-scsi0", "detach /dev/nbd0"]);
    let config = ran.config.as_deref().unwrap();
    assert!(config.contains("onboot: 0\n"), "{config}");
    assert!(!config.contains("args:"), "{config}");
    let guest = ran
        .done
        .restore
        .as_ref()
        .and_then(|r| r.guest.as_ref())
        .unwrap();
    assert_eq!(guest.vmid, VMID);
    assert_eq!(guest.node, NODE);
    assert!(!guest.replaced);
    assert_eq!(guest.storage, "local-lvm");
    assert_eq!(guest.name, "web");
    assert_eq!(guest.new_mac_nets, ["net0"]);
    assert!(
        guest.dropped.iter().any(|d| d.key == "args"),
        "{:?}",
        guest.dropped
    );
    assert!(
        guest
            .dropped
            .iter()
            .any(|d| d.key == "qemu-server.fw" && d.reason == "firewall"),
        "{:?}",
        guest.dropped
    );
    assert!(lab.clean(), "something of the restore is left");
}

const TWO_DISKS: &str = "boot: order=scsi0\nmemory: 2048\nname: web\nnet0: virtio=AA:BB:CC:00:00:01,bridge=vmbr0\nscsi0: local-lvm:vm-100-disk-0,size=9M\nefidisk0: local:100/vm-100-disk-1.raw,efitype=4m,size=1M\n";

fn line<'a>(config: &'a str, key: &str) -> &'a str {
    config
        .lines()
        .find(|l| l.starts_with(&format!("{key}:")))
        .unwrap_or_else(|| panic!("no {key} in {config}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_restore_two_disks_storages() {
    let lab = VmLab::new().await;
    let snap = lab
        .snapshot(
            TWO_DISKS,
            &[
                ("scsi0", disk_data()),
                ("efidisk0", noise(MIB, 3)),
                ("scsi5", noise(MIB, 4)),
            ],
        )
        .await;
    let guest = GuestTarget {
        fallback_storage: "local-zfs".into(),
        ..new_vm()
    };
    let ran = lab.run(&snap, guest, Knobs::default()).await;

    succeeded(&ran);
    let config = ran.config.as_deref().unwrap();
    assert!(line(config, "scsi0").contains("local-lvm:"), "{config}");
    assert!(line(config, "efidisk0").contains("local-zfs:"), "{config}");
    for device in ["drive-scsi0", "drive-efidisk0"] {
        assert!(
            lab.nbd.image(device) == snap.data[device],
            "{device} differs from the disk of the snapshot"
        );
    }
    assert_eq!(
        ran.calls,
        [
            "mechanism",
            "vm_init drive-efidisk0 drive-scsi0",
            "config",
            "config",
            "volume_init drive-scsi0",
            "volume_cleanup drive-scsi0",
            "volume_init drive-efidisk0",
            "volume_cleanup drive-efidisk0",
            "vm_cleanup"
        ]
    );
    assert_eq!(
        ran.asked,
        ["scsi0", "efidisk0"],
        "scsi5 has no row in the configuration"
    );
    let guest = ran
        .done
        .restore
        .as_ref()
        .and_then(|r| r.guest.as_ref())
        .unwrap();
    assert_eq!(guest.storage, "local-lvm, local-zfs");
    assert!(lab.clean(), "something of the restore is left");
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_restore_new_refusals() {
    let lab = VmLab::new().await;
    let snap = lab.snapshot(CONFIG, &[("scsi0", disk_data())]).await;
    let two = lab
        .snapshot(
            TWO_DISKS,
            &[("scsi0", disk_data()), ("efidisk0", noise(MIB, 3))],
        )
        .await;
    let odd = lab
        .snapshot(CONFIG, &[("scsi0", noise(MIB + 100, 5))])
        .await;
    let refused = |ran: &Ran, code: &str| {
        failed_with(ran, code);
        assert!(ran.argv.is_none(), "qm ran after {code}");
        assert!(ran.calls.is_empty());
        assert!(lab.nbd.calls().is_empty());
    };

    lab.lab.vmlist(&[VMID]);
    let ran = lab.run(&snap, new_vm(), Knobs::default()).await;
    refused(&ran, "restore_vmid_taken");
    lab.lab.vmlist(&[]);

    let local = GuestTarget {
        storage: "local".into(),
        ..new_vm()
    };
    let ran = lab.run(&snap, local, Knobs::default()).await;
    refused(&ran, "restore_storage_invalid");

    let ran = lab.run(&two, new_vm(), Knobs::default()).await;
    refused(&ran, "restore_storage_invalid");
    let text = &ran.done.error_message;
    assert!(
        text.contains("efidisk0") && !text.contains("scsi0"),
        "{text}"
    );

    let ran = lab.run(&odd, new_vm(), Knobs::default()).await;
    refused(&ran, "restore_config_invalid");
    let text = &ran.done.error_message;
    assert!(text.contains("scsi0") && text.contains("512"), "{text}");

    let tight = SpaceReserve {
        min_bytes: 1 << 60,
        percent: 0,
    };
    let ran = lab
        .run(
            &snap,
            new_vm(),
            Knobs {
                reserve: Some(tight),
                ..Knobs::default()
            },
        )
        .await;
    refused(&ran, "restore_no_space");

    lab.nbd.set_mode(NbdMode::Unavailable);
    let ran = lab.run(&snap, new_vm(), Knobs::default()).await;
    refused(&ran, "restore_nbd_unavailable");
    lab.nbd.set_mode(NbdMode::Read);

    let ct = lab
        .lab
        .snapshot(
            "arch: amd64\nhostname: ct200\nnet0: name=eth0,bridge=vmbr0,hwaddr=AA:BB:CC:00:00:01,type=veth\nrootfs: local-lvm:vm-200-disk-0,size=8G\n",
            None,
            |_| {},
            &[],
        )
        .await;
    let as_vm = VmSnap {
        repo_id: ct.repo_id,
        k_id: ct.k_id,
        config_plan: ct.batches,
        disks: HashMap::new(),
        packs: Arc::new(HashMap::new()),
        data: HashMap::new(),
    };
    let ran = lab.run(&as_vm, new_vm(), Knobs::default()).await;
    refused(&ran, "restore_snapshot_not_vm");

    let plugin = lab.lab.path("perl/PVE/BackupProvider/Plugin/Lodestore.pm");
    let original = fs::read(&plugin).unwrap();
    let mut changed = original.clone();
    changed.extend(b"# changed\n");
    fs::write(&plugin, changed).unwrap();
    let ran = lab.run(&snap, new_vm(), Knobs::default()).await;
    refused(&ran, "guest_plugin_missing");
    fs::write(&plugin, original).unwrap();

    assert!(lab.clean(), "something of the restore is left");
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_restore_without_env() {
    let lab = VmLab::build(false, ReadDeadlines::default()).await;
    let snap = lab.snapshot(CONFIG, &[("scsi0", disk_data())]).await;
    let ran = lab.run(&snap, new_vm(), Knobs::default()).await;
    failed_with(&ran, "restore_failed");
    assert!(ran.argv.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_restore_tables_before_qm() {
    let lab = VmLab::new().await;
    let snap = lab
        .snapshot(
            TWO_DISKS,
            &[("scsi0", disk_data()), ("efidisk0", noise(MIB, 3))],
        )
        .await;
    let guest = GuestTarget {
        fallback_storage: "local-zfs".into(),
        ..new_vm()
    };
    let ran = lab
        .run(
            &snap,
            guest,
            Knobs {
                hostile: Some("efidisk0"),
                ..Knobs::default()
            },
        )
        .await;
    failed_with(&ran, "restore_plan_invalid");
    assert_eq!(ran.asked, ["scsi0", "efidisk0"]);
    assert!(ran.argv.is_none(), "qm ran before every table was checked");
    assert!(lab.nbd.calls().is_empty());
    assert!(lab.clean(), "something of the restore is left");
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_restore_qm_fails() {
    let lab = VmLab::new().await;
    let snap = lab.snapshot(CONFIG, &[("scsi0", disk_data())]).await;
    let ran = lab
        .run(
            &snap,
            new_vm(),
            Knobs {
                fail_after_volume: Some("drive-scsi0"),
                ..Knobs::default()
            },
        )
        .await;
    failed_with(&ran, "qm_restore_failed");
    assert!(
        ran.done
            .error_message
            .contains("the copy of drive-scsi0 failed"),
        "{}",
        ran.done.error_message
    );
    assert_eq!(lab.nbd.calls(), ["attach drive-scsi0", "detach /dev/nbd0"]);
    assert!(lab.clean(), "something of the restore is left");
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_restore_cancel() {
    let lab = VmLab::new().await;
    let snap = lab.snapshot(CONFIG, &[("scsi0", disk_data())]).await;
    let started = lab.start(
        &snap,
        new_vm(),
        Knobs {
            pause_in_volume: Some(120),
            ..Knobs::default()
        },
    );
    let deadline = tokio::time::Instant::now() + WAIT;
    while !lab
        .calls_file()
        .iter()
        .any(|c| c == "volume_init drive-scsi0")
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the volume did not open"
        );
        tokio::time::sleep(PAUSE).await;
    }
    lab.lab.hub.handle(ServerBody::JobCancel(JobCancel {
        job_id: started.id.clone(),
    }));
    let ran = started.wait(&lab).await;

    assert_eq!(
        ran.done.outcome,
        JobOutcome::Cancelled as i32,
        "{:?}",
        ran.done
    );
    assert_eq!(
        &ran.calls[ran.calls.len() - 2..],
        ["volume_cleanup drive-scsi0", "vm_cleanup"],
        "qm did not get to clean up"
    );
    assert_eq!(lab.nbd.calls(), ["attach drive-scsi0", "detach /dev/nbd0"]);
    assert!(lab.clean(), "something of the restore is left");
}

fn snap_config(uid: &str, extra: &str) -> String {
    format!(
        "boot: order=scsi0\nmemory: 2048\nname: web\nmeta: ctime=1600000000,uid={uid},rtime=3\nnet0: virtio=AA:BB:CC:00:00:01,bridge=vmbr0\nsmbios1: uuid={GUEST}\nscsi0: local-lvm:vm-100-disk-0,size=9M\n{extra}"
    )
}

fn replace_vm(expected: ExpectedGuest) -> GuestTarget {
    GuestTarget {
        node: NODE.into(),
        vmid: TARGET,
        kind: GuestKind::Vm as i32,
        in_place: true,
        expected: Some(expected),
        ..Default::default()
    }
}

fn qm_replace_argv(extra: &[&str]) -> Vec<String> {
    let mut argv = qm_argv(TARGET);
    let at = argv.iter().position(|a| a == "--unique").unwrap();
    argv[at] = "--force".into();
    argv.extend(extra.iter().map(|a| (*a).to_string()));
    argv
}

fn guest_of(ran: &Ran) -> &pb::GuestRestoreResult {
    ran.done
        .restore
        .as_ref()
        .and_then(|r| r.guest.as_ref())
        .unwrap_or_else(|| panic!("no guest result: {:?}", ran.done))
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_restore_replace() {
    let lab = VmLab::new().await;
    lab.lab.allow_replace();
    let expected = lab.target(&[("scsi0", TARGET_DISK)], "");
    let same = lab
        .snapshot(&snap_config(UID_TARGET, ""), &[("scsi0", disk_data())])
        .await;
    let other = lab
        .snapshot(&snap_config(UID_SNAPSHOT, ""), &[("scsi0", disk_data())])
        .await;

    let ran = lab
        .run(&same, replace_vm(expected.clone()), Knobs::default())
        .await;
    succeeded(&ran);
    let argv = argv_shape(&ran);
    assert_eq!(argv, qm_replace_argv(&[]));
    assert!(!argv.iter().any(|a| a == "--unique"));
    let config = ran.config.as_deref().unwrap();
    assert!(line(config, "net0").contains(TARGET_MAC), "{config}");
    assert!(line(config, "smbios1").contains(TARGET_UUID), "{config}");
    assert!(
        lab.nbd.image("drive-scsi0") == same.data["drive-scsi0"],
        "the restored disk differs from the disk of the snapshot"
    );
    let guest = guest_of(&ran);
    assert!(guest.replaced);
    assert_eq!(guest.vmid, TARGET);
    assert!(guest.new_mac_nets.is_empty(), "{:?}", guest.new_mac_nets);
    assert_eq!(
        lab.pvesm_calls(),
        2,
        "the storage is read before and again before qm"
    );
    assert!(lab.clean(), "something of the restore is left");

    let ran = lab
        .run(&other, replace_vm(expected.clone()), Knobs::default())
        .await;
    failed_with(&ran, "guest_identity_mismatch");
    assert!(ran.argv.is_none(), "qm ran for another VM");
    assert!(ran.asked.is_empty());

    let confirmed = GuestTarget {
        confirm_other_guest: Some(OtherGuestConfirmation {
            snapshot_pve_uid: UID_SNAPSHOT.into(),
            target_pve_uid: UID_TARGET.into(),
        }),
        ..replace_vm(expected.clone())
    };
    let ran = lab.run(&other, confirmed, Knobs::default()).await;
    succeeded(&ran);
    assert_eq!(
        argv_shape(&ran),
        qm_replace_argv(&["--allow-identity-mismatch", "1"])
    );

    let wrong_pair = GuestTarget {
        confirm_other_guest: Some(OtherGuestConfirmation {
            snapshot_pve_uid: UID_SNAPSHOT.into(),
            target_pve_uid: UID_SNAPSHOT.into(),
        }),
        ..replace_vm(expected)
    };
    let ran = lab.run(&other, wrong_pair, Knobs::default()).await;
    failed_with(&ran, "guest_identity_mismatch");
    assert!(ran.argv.is_none());
    assert!(lab.clean(), "something of the restore is left");
}

/// A replace that refused: `qm` never ran, no table was asked for and no
/// device was touched.
fn refused_replace(lab: &VmLab, ran: &Ran, code: &str) {
    failed_with(ran, code);
    assert!(ran.argv.is_none(), "qm ran after {code}");
    assert!(ran.asked.is_empty(), "a table was asked for after {code}");
    assert!(ran.calls.is_empty());
    assert!(lab.nbd.calls().is_empty());
}

/// A replace that refused after the tables were built: `qm` never ran and
/// no device was touched.
fn refused_after_tables(lab: &VmLab, ran: &Ran, code: &str) {
    failed_with(ran, code);
    assert!(ran.argv.is_none(), "qm ran after {code}");
    assert!(ran.calls.is_empty());
    assert!(lab.nbd.calls().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_restore_replace_refusals() {
    let lab = VmLab::new().await;
    let snap = lab
        .snapshot(&snap_config(UID_TARGET, ""), &[("scsi0", disk_data())])
        .await;
    let disks = [("scsi0", TARGET_DISK)];
    let expected = lab.target(&disks, "");
    let refused = |ran: &Ran, code: &str| refused_replace(&lab, ran, code);
    let message = |ran: &Ran| ran.done.error_message.clone();

    let ran = lab
        .run(&snap, replace_vm(expected.clone()), Knobs::default())
        .await;
    refused(&ran, "guest_in_place_disabled");
    lab.lab.allow_replace();

    let pid = lab.lab.path("run/300.pid");
    write(&pid, &std::process::id().to_string());
    let ran = lab
        .run(&snap, replace_vm(expected.clone()), Knobs::default())
        .await;
    refused(&ran, "guest_running");
    assert_eq!(
        message(&ran),
        "VM 300 · old is running. Stop it in Proxmox, then try again."
    );
    fs::remove_file(&pid).unwrap();

    let ha = lab.lab.pve.join("ha/resources.cfg");
    write(&ha, "vm: 300\n\tstate started\n");
    let ran = lab
        .run(&snap, replace_vm(expected.clone()), Knobs::default())
        .await;
    refused(&ran, "guest_ha_managed");
    assert_eq!(
        message(&ran),
        "VM 300 · old is managed by HA. Remove it from HA in Proxmox, then try again."
    );
    fs::remove_file(&ha).unwrap();

    lab.target(&disks, "\n[snap1]\nname: old\n");
    let ran = lab
        .run(&snap, replace_vm(expected.clone()), Knobs::default())
        .await;
    refused(&ran, "guest_target_has_snapshots");

    for lock in ["backup", "clone", "migrate", "suspended", "x"] {
        lab.target(&disks, &format!("lock: {lock}\n"));
        let ran = lab
            .run(&snap, replace_vm(expected.clone()), Knobs::default())
            .await;
        refused(&ran, "guest_target_locked");
        assert_eq!(
            message(&ran),
            format!(
                "VM 300 · old is locked ({lock}) in Proxmox. Wait for the task that holds the lock to finish, then try again."
            )
        );
    }
    lab.target(&disks, "lock: create\n");
    let ran = lab
        .run(&snap, replace_vm(expected.clone()), Knobs::default())
        .await;
    refused(&ran, "guest_target_locked");
    assert_eq!(
        message(&ran),
        "VM 300 · old is locked (create) in Proxmox. A restore into it did not finish: check the VM, run qm unlock 300, then try again."
    );

    lab.target(&disks, "template: 1\n");
    let ran = lab
        .run(&snap, replace_vm(expected.clone()), Knobs::default())
        .await;
    refused(&ran, "guest_target_template");
    assert_eq!(
        message(&ran),
        "VM 300 · old is a template. Linked clones may use its disks, so it cannot be replaced."
    );

    let conf = lab
        .lab
        .pve
        .join(format!("nodes/{NODE}/qemu-server/{TARGET}.conf"));
    lab.target(&disks, "");
    fs::remove_file(&conf).unwrap();
    let ran = lab
        .run(&snap, replace_vm(expected.clone()), Knobs::default())
        .await;
    refused(&ran, "guest_not_found");

    lab.target(&disks, "");
    let changes: [(&str, ExpectedGuest); 5] = [
        (
            "name",
            ExpectedGuest {
                name: "other".into(),
                ..expected.clone()
            },
        ),
        (
            "instance",
            ExpectedGuest {
                instance_uuid: GUEST.into(),
                ..expected.clone()
            },
        ),
        (
            "meta uid",
            ExpectedGuest {
                pve_uid: UID_SNAPSHOT.into(),
                ..expected.clone()
            },
        ),
        (
            "vmid",
            ExpectedGuest {
                vmid: 301,
                ..expected.clone()
            },
        ),
        (
            "volumes",
            ExpectedGuest {
                volumes: vec![ConfigLine {
                    key: "scsi0".into(),
                    value: "local-lvm:vm-300-disk-9,size=9M".into(),
                }],
                ..expected.clone()
            },
        ),
    ];
    for (what, expected) in changes {
        let ran = lab.run(&snap, replace_vm(expected), Knobs::default()).await;
        refused(&ran, "guest_target_changed");
        assert!(message(&ran).contains(what), "{what}: {}", message(&ran));
    }
    let unnamed = GuestTarget {
        expected: None,
        ..replace_vm(expected)
    };
    let ran = lab.run(&snap, unnamed, Knobs::default()).await;
    refused(&ran, "guest_target_changed");
    assert_eq!(
        lab.pvesm_calls(),
        0,
        "a storage was read before the target was confirmed"
    );
    assert!(lab.clean(), "something of the restore is left");
}

const CLOUDINIT_DISK: &str = "local-lvm:vm-100-cloudinit,media=cdrom";

#[tokio::test(flavor = "multi_thread")]
async fn vm_restore_replace_cloudinit_slot() {
    let lab = VmLab::new().await;
    lab.lab.allow_replace();
    lab.pvesm_as("lvm", 1024);
    let expected = lab.target(
        &[
            ("scsi0", TARGET_DISK),
            ("ide0", "local-lvm:vm-300-disk-2,size=10G"),
        ],
        "",
    );
    let in_ide0 = lab
        .snapshot(
            &snap_config(UID_TARGET, &format!("ide0: {CLOUDINIT_DISK}\n")),
            &[("scsi0", disk_data())],
        )
        .await;
    let in_ide2 = lab
        .snapshot(
            &snap_config(UID_TARGET, &format!("ide2: {CLOUDINIT_DISK}\n")),
            &[("scsi0", disk_data())],
        )
        .await;

    let ran = lab
        .run(&in_ide0, replace_vm(expected.clone()), Knobs::default())
        .await;
    succeeded(&ran);
    let config = ran.config.as_deref().unwrap();
    assert!(
        line(config, "ide0").starts_with("ide0: local-lvm:vm-300-cloudinit"),
        "{config}"
    );

    let ran = lab
        .run(&in_ide2, replace_vm(expected), Knobs::default())
        .await;
    refused_after_tables(&lab, &ran, "restore_storage_invalid");
    assert!(
        ran.done.error_message.contains("GiB"),
        "{}",
        ran.done.error_message
    );
    assert!(lab.clean(), "something of the restore is left");
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_restore_replace_storage_refusals() {
    let lab = VmLab::new().await;
    lab.lab.allow_replace();
    let in_ide0 = lab
        .snapshot(
            &snap_config(UID_TARGET, &format!("ide0: {CLOUDINIT_DISK}\n")),
            &[("scsi0", disk_data())],
        )
        .await;
    let in_ide2 = lab
        .snapshot(
            &snap_config(UID_TARGET, &format!("ide2: {CLOUDINIT_DISK}\n")),
            &[("scsi0", disk_data())],
        )
        .await;
    let plain = lab
        .snapshot(&snap_config(UID_TARGET, ""), &[("scsi0", disk_data())])
        .await;

    for volume in [
        "ide2: local-lvm:vm-300-cloudinit,media=cdrom",
        "ide2: local-lvm:300/vm-300-cloudinit.raw,media=cdrom",
        "unused0: local-lvm:vm-300-cloudinit",
    ] {
        let (key, value) = volume.split_once(": ").unwrap();
        let expected = lab.target(&[("scsi0", TARGET_DISK), (key, value)], "");
        let ran = lab
            .run(&in_ide0, replace_vm(expected.clone()), Knobs::default())
            .await;
        refused_after_tables(&lab, &ran, "restore_storage_invalid");
        assert!(
            ran.done.error_message.contains("vm-300-cloudinit"),
            "{volume}: {}",
            ran.done.error_message
        );
        if key == "ide2" {
            let ran = lab
                .run(&in_ide2, replace_vm(expected), Knobs::default())
                .await;
            succeeded(&ran);
        }
    }

    let expected = lab.target(&[("scsi0", TARGET_DISK)], "");
    lab.pvesm_inactive(true);
    let ran = lab
        .run(&plain, replace_vm(expected), Knobs::default())
        .await;
    refused_after_tables(&lab, &ran, "restore_storage_invalid");
    let text = &ran.done.error_message;
    assert!(
        text.contains("local-lvm") && text.contains("not active"),
        "{text}"
    );
    lab.pvesm_inactive(false);

    lab.pvesm(1024);
    let expected = lab.target(&[("scsi0", "local-lvm:vm-300-disk-0,size=1M")], "");
    let ran = lab
        .run(&plain, replace_vm(expected), Knobs::default())
        .await;
    refused_after_tables(&lab, &ran, "restore_storage_invalid");
    let text = &ran.done.error_message;
    assert!(
        text.contains("local-lvm") && text.contains("GiB free"),
        "{text}"
    );
    assert!(lab.clean(), "something of the restore is left");
}

/// On a thin storage the size of a replaced disk is not room that comes
/// back: the new disks need room for their data, whatever is replaced.
#[tokio::test(flavor = "multi_thread")]
async fn vm_restore_replace_thin_storage_needs_the_data() {
    let lab = VmLab::new().await;
    lab.lab.allow_replace();
    let snap = lab
        .snapshot(&snap_config(UID_TARGET, ""), &[("scsi0", disk_data())])
        .await;
    let big = "local-lvm:vm-300-disk-0,size=10G";
    let expected = lab.target(&[("scsi0", big)], "");

    for (kind, options) in [
        ("lvmthin", ""),
        ("rbd", ""),
        ("zfspool", "\tsparse 1\n"),
        ("dir", ""),
        ("nfs", "\tpreallocation metadata\n"),
    ] {
        lab.pvesm_with(kind, options, 4096);
        let ran = lab
            .run(&snap, replace_vm(expected.clone()), Knobs::default())
            .await;
        refused_after_tables(&lab, &ran, "restore_storage_invalid");
        let text = &ran.done.error_message;
        assert!(
            text.contains(&format!("local-lvm is {kind}")) && text.contains("not counted"),
            "{text}"
        );
    }

    lab.pvesm_as("lvmthin", 6144);
    let ran = lab
        .run(&snap, replace_vm(expected.clone()), Knobs::default())
        .await;
    succeeded(&ran);
    assert!(
        lab.nbd.image("drive-scsi0") == snap.data["drive-scsi0"],
        "5 MiB of data fit in 6 MiB, the hole of the 9 MiB disk needs no room"
    );

    lab.pvesm_as("lvm", 4096);
    let ran = lab.run(&snap, replace_vm(expected), Knobs::default()).await;
    succeeded(&ran);
    assert!(lab.clean(), "something of the restore is left");
}

/// A ZFS pool without `sparse` and a file storage with `preallocation full`
/// or `falloc` allocate the whole disk: 5 MiB of data in a 9 MiB disk do not
/// fit in 6 MiB beside a replaced disk of 1 MiB, though they would on a thin
/// storage.
#[tokio::test(flavor = "multi_thread")]
async fn vm_restore_replace_thick_storage_needs_the_whole_disk() {
    let lab = VmLab::new().await;
    lab.lab.allow_replace();
    let snap = lab
        .snapshot(&snap_config(UID_TARGET, ""), &[("scsi0", disk_data())])
        .await;
    let small = lab.target(&[("scsi0", "local-lvm:vm-300-disk-0,size=1M")], "");

    for (kind, options) in [
        ("zfspool", ""),
        ("zfspool", "\tsparse 0\n"),
        ("zfs", ""),
        ("dir", "\tpreallocation full\n"),
        ("nfs", "\tpreallocation falloc\n"),
        ("btrfs", "\tpreallocation full\n"),
        ("lvm", ""),
    ] {
        lab.pvesm_with(kind, options, 6144);
        let ran = lab
            .run(&snap, replace_vm(small.clone()), Knobs::default())
            .await;
        refused_after_tables(&lab, &ran, "restore_storage_invalid");
        let text = &ran.done.error_message;
        assert!(
            text.contains("local-lvm") && text.contains("of new disks minus"),
            "{kind} {options:?}: {text}"
        );
    }

    let big = lab.target(&[("scsi0", "local-lvm:vm-300-disk-0,size=10G")], "");
    lab.pvesm_with("zfspool", "", 4096);
    let ran = lab.run(&snap, replace_vm(big), Knobs::default()).await;
    succeeded(&ran);
    assert!(lab.clean(), "something of the restore is left");
}

/// A replace attaches every disk before `qm`, so a device that cannot be
/// attached leaves the target as it was.
#[tokio::test(flavor = "multi_thread")]
async fn vm_restore_replace_attaches_before_qm() {
    let lab = VmLab::new().await;
    lab.lab.allow_replace();
    let expected = lab.target(&[("scsi0", TARGET_DISK)], "");
    let snap = lab
        .snapshot(&snap_config(UID_TARGET, ""), &[("scsi0", disk_data())])
        .await;
    lab.nbd.set_mode(NbdMode::Fail);
    let ran = lab
        .run(&snap, replace_vm(expected.clone()), Knobs::default())
        .await;
    failed_with(&ran, "restore_nbd_failed");
    assert!(ran.argv.is_none(), "qm ran though no device attaches");
    assert!(ran.calls.is_empty());
    assert_eq!(lab.nbd.calls(), ["attach drive-scsi0"]);
    assert!(lab.clean(), "something of the restore is left");

    lab.nbd.set_mode(NbdMode::Detached);
    let ran = lab
        .run(&snap, replace_vm(expected.clone()), Knobs::default())
        .await;
    failed_with(&ran, "restore_failed");
    assert!(
        ran.done.error_message.contains("not serving"),
        "{}",
        ran.done.error_message
    );
    assert!(ran.argv.is_none(), "qm ran though the device has no server");
    assert_eq!(lab.nbd.calls(), ["attach drive-scsi0", "detach /dev/nbd0"]);
    assert!(lab.clean(), "something of the restore is left");

    lab.nbd.set_mode(NbdMode::Stuck);
    let ran = lab.run(&snap, replace_vm(expected), Knobs::default()).await;
    lab.nbd.set_mode(NbdMode::Read);
    failed_with(&ran, "restore_nbd_failed");
    assert!(
        ran.argv.is_none(),
        "qm ran though a device would not detach"
    );
    assert_eq!(
        lab.nbd.calls(),
        ["attach drive-scsi0", "detach /dev/nbd9", "detach /dev/nbd9"],
        "the device is tried again"
    );
    assert_eq!(
        fs::read_dir(&lab.run_root).unwrap().count(),
        1,
        "the folder of the record is kept for the start of the agent"
    );
}

/// `qemu-nbd -c` connects once for each device it tries; a busy one drops
/// its connection, and the next try must still find the server.
#[tokio::test(flavor = "multi_thread")]
async fn vm_restore_busy_devices_move_on() {
    let lab = VmLab::new().await;
    let snap = lab.snapshot(CONFIG, &[("scsi0", disk_data())]).await;
    lab.nbd.set_mode(NbdMode::Busy(2));
    let ran = lab.run(&snap, new_vm(), Knobs::default()).await;
    succeeded(&ran);
    assert!(
        lab.nbd.image("drive-scsi0") == snap.data["drive-scsi0"],
        "the restored disk differs from the disk of the snapshot"
    );
    assert!(lab.clean(), "something of the restore is left");

    lab.nbd.set_mode(NbdMode::Detached);
    let ran = lab.run(&snap, new_vm(), Knobs::default()).await;
    failed_with(&ran, "qm_restore_failed");
    assert!(
        ran.done.error_message.contains("not serving"),
        "{}",
        ran.done.error_message
    );
    assert!(lab.clean(), "something of the restore is left");
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_restore_recheck_before_qm() {
    let lab = VmLab::new().await;
    lab.lab.allow_replace();
    let expected = lab.target(&[("scsi0", TARGET_DISK)], "");
    let snap = lab
        .snapshot(&snap_config(UID_TARGET, ""), &[("scsi0", disk_data())])
        .await;
    let conf = lab
        .lab
        .pve
        .join(format!("nodes/{NODE}/qemu-server/{TARGET}.conf"));
    let renamed = Arc::new(move || {
        let text = fs::read_to_string(&conf).unwrap();
        fs::write(&conf, text.replace("name: old", "name: renamed")).unwrap();
    });
    let ran = lab
        .run(
            &snap,
            replace_vm(expected.clone()),
            Knobs {
                on_table: Some(renamed),
                ..Knobs::default()
            },
        )
        .await;
    failed_with(&ran, "guest_target_changed");
    assert_eq!(ran.asked, ["scsi0"], "the tables were built first");
    assert!(ran.argv.is_none(), "qm ran for a changed target");
    assert!(ran.calls.is_empty());
    assert_eq!(
        lab.nbd.calls(),
        ["attach drive-scsi0", "detach /dev/nbd0"],
        "the test attach comes before the last check"
    );
    assert!(lab.clean(), "something of the restore is left");

    lab.target(&[("scsi0", TARGET_DISK)], "");
    let _ = fs::remove_file(lab.lab.path("pvesm-calls"));
    let flag = lab.lab.path("pvesm-inactive");
    *lab.nbd.on_attach.lock().unwrap() = Some(Arc::new(move || write(&flag, "")));
    let ran = lab
        .run(&snap, replace_vm(expected.clone()), Knobs::default())
        .await;
    *lab.nbd.on_attach.lock().unwrap() = None;
    lab.pvesm_inactive(false);
    failed_with(&ran, "restore_storage_invalid");
    assert_eq!(ran.asked, ["scsi0"]);
    assert_eq!(lab.pvesm_calls(), 2, "the storage is read again before qm");
    assert!(ran.argv.is_none(), "qm ran on a storage that went down");
    assert!(ran.calls.is_empty());
    assert!(lab.clean(), "something of the restore is left");

    for cfg in [None, Some("dir: local\n\tpath /var/lib/vz\n")] {
        let path = lab.lab.pve.join("storage.cfg");
        *lab.nbd.on_attach.lock().unwrap() = Some(Arc::new(move || match cfg {
            None => {
                let _ = fs::remove_file(&path);
            }
            Some(text) => write(&path, text),
        }));
        let ran = lab
            .run(&snap, replace_vm(expected.clone()), Knobs::default())
            .await;
        *lab.nbd.on_attach.lock().unwrap() = None;
        lab.pvesm(PLENTY);
        failed_with(&ran, "restore_storage_invalid");
        assert!(
            ran.done.error_message.contains("storage.cfg"),
            "{}",
            ran.done.error_message
        );
        assert!(ran.argv.is_none(), "qm ran without the type of the storage");
        assert!(lab.clean(), "something of the restore is left");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_restore_replace_read_budget() {
    let lab = VmLab::build(
        true,
        ReadDeadlines {
            new_vm: Duration::from_secs(1),
            replace: Duration::from_secs(5),
        },
    )
    .await;
    lab.lab.allow_replace();
    let expected = lab.target(&[("scsi0", TARGET_DISK)], "");
    let snap = lab
        .snapshot(&snap_config(UID_TARGET, ""), &[("scsi0", disk_data())])
        .await;
    let stall = || Knobs {
        hang: Some(Duration::from_millis(1500)),
        ..Knobs::default()
    };

    let ran = lab.run(&snap, replace_vm(expected), stall()).await;
    succeeded(&ran);
    assert!(
        lab.nbd.image("drive-scsi0") == snap.data["drive-scsi0"],
        "the replaced disk differs from the disk of the snapshot"
    );

    let ran = lab.run(&snap, new_vm(), stall()).await;
    failed_with(&ran, "qm_restore_failed");
    assert!(lab.clean(), "something of the restore is left");
}

#[test]
fn vm_restore_capability_advertised() {
    use lodestore_agent::session::CAPABILITIES;
    assert!(CAPABILITIES.contains(&"guest_restore_vm_v1"));
    assert!(CAPABILITIES.contains(&"guest_restore_ct_v1"));
    // The server takes at most 16 (MAX_CAPABILITIES); the agent adds update_v1.
    assert!(CAPABILITIES.len() < 16, "{}", CAPABILITIES.len());
}

const TARGET_STATE: &str = "Proxmox VE may already have freed the replaced disks of VM 300. Its other disks are still on their storages. Check the VM in Proxmox before you use it (qm config 300; qm rescan --vmid 300 adds the disks it no longer references as unused disks).";

#[tokio::test(flavor = "multi_thread")]
async fn vm_restore_replace_qm_fails() {
    let lab = VmLab::new().await;
    lab.lab.allow_replace();
    let expected = lab.target(&[("scsi0", TARGET_DISK)], "");
    let snap = lab
        .snapshot(&snap_config(UID_TARGET, ""), &[("scsi0", disk_data())])
        .await;
    let ran = lab
        .run(
            &snap,
            replace_vm(expected.clone()),
            Knobs {
                fail_after_volume: Some("drive-scsi0"),
                ..Knobs::default()
            },
        )
        .await;
    failed_with(&ran, "qm_restore_failed");
    let text = &ran.done.error_message;
    assert!(text.contains("the copy of drive-scsi0 failed"), "{text}");
    assert!(text.ends_with(TARGET_STATE), "{text}");
    assert_eq!(
        lab.nbd.calls(),
        [
            "attach drive-scsi0",
            "detach /dev/nbd0",
            "attach drive-scsi0",
            "detach /dev/nbd1"
        ]
    );
    let probes: Vec<String> = ran
        .msgs
        .iter()
        .filter_map(|m| match &m.body {
            Some(pb::agent_message::Body::JobEvents(e)) => Some(e.events.iter()),
            _ => None,
        })
        .flatten()
        .filter(|e| e.kind == "restore_nbd_probe")
        .map(|e| e.message.clone())
        .collect();
    assert_eq!(probes, ["drive-scsi0: test attach on /dev/nbd0 before qm"]);
    assert!(lab.clean(), "something of the restore is left");

    let started = lab.start(
        &snap,
        replace_vm(expected),
        Knobs {
            pause_in_volume: Some(120),
            ..Knobs::default()
        },
    );
    let deadline = tokio::time::Instant::now() + WAIT;
    while !lab
        .calls_file()
        .iter()
        .any(|c| c == "volume_init drive-scsi0")
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the volume did not open"
        );
        tokio::time::sleep(PAUSE).await;
    }
    lab.lab.hub.handle(ServerBody::JobCancel(JobCancel {
        job_id: started.id.clone(),
    }));
    let ran = started.wait(&lab).await;
    assert_eq!(
        ran.done.outcome,
        JobOutcome::Cancelled as i32,
        "{:?}",
        ran.done
    );
    assert!(
        ran.done.error_message.ends_with(TARGET_STATE),
        "{}",
        ran.done.error_message
    );
    assert_eq!(
        &ran.calls[ran.calls.len() - 2..],
        ["volume_cleanup drive-scsi0", "vm_cleanup"],
        "qm did not get to clean up"
    );
    assert!(lab.clean(), "something of the restore is left");
}
