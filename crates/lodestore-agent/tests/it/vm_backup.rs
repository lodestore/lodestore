#![cfg(target_os = "linux")]
#![allow(clippy::single_range_in_vec_init)]

use crate::common::fake_qmp::{FakeQmp, Hostile, MAIN_BITMAP};
use crate::common::{TestAgent, local_agent, short_socket_dir};

use std::ops::Range;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use data_encoding::HEXLOWER;
use lodestore_agent::jobs::JobHub;
use lodestore_agent::jobs::ct_backup::{PveCommands, PveJobs};
use lodestore_agent::jobs::parent_table::{
    BoxFuture, FetchedParent, ParentError, ParentTables, assemble,
};
use lodestore_agent::jobs::vm_backup::{bitmap_facts, read_record};
use lodestore_agent::pve::install::embedded_plugin_hash;
use lodestore_agent::pve::qmp::Qmp;
use lodestore_agent::pve::socket::PveSessions;
use lodestore_agent::session::CAPABILITIES;
use lodestore_agent::socket;
use lodestore_format::crypto::{BLOB_TYPE_DATA, BlobId};
use lodestore_format::image::{ChunkRef, FullReason, ReadMode};
use lodestore_format::index::parse_hex32;
use lodestore_format::reader::Reader;
use lodestore_format::repo::Repository;
use lodestore_format::source::{SourceKey, decode};
use lodestore_format::store::LocalFsStore;
use lodestore_format::vm::{
    self, ConsumerRecord, DiskVerification, FsFreeze, RecordDisk, VerificationResult, VmMode,
    VmSnapshot, load_vm_disk,
};
use lodestore_format::vm_binding::{BitmapState, ParentPurpose, RecordRead};
use lodestore_nbd::{Limits, MemExport, serve};
use lodestore_proto::agent::v1 as pb;
use lodestore_proto::agent::v1::agent_message::Body as AgentBody;
use lodestore_proto::agent::v1::parent_table_batch::Body as BatchBody;
use lodestore_proto::agent::v1::server_message::Body as ServerBody;
use lodestore_proto::agent::v1::{
    AgentMessage, JobAssign, JobEvent, JobEventLevel, JobFinished, JobOutcome, JobSpec,
    SourceInstance, SourceSelector,
};
use serde_json::{Value, json};
use tokio::net::UnixListener;
use tokio_util::sync::CancellationToken;

const WAIT: Duration = Duration::from_secs(120);
const UUID: &str = "0192f0c4-7d3a-7000-8000-000000000104";
const NODE: &str = "pve1";
const VMID: u32 = 104;
const GENID: &str = "5d8f5c0e-7b35-4c0d-9d5c-0d1f0e6f9a42";
const MIB: usize = 1 << 20;
const KIB: usize = 1 << 10;

const STORAGE_CFG: &str = "dir: local\n\tpath /var/lib/vz\n\tcontent iso,backup\n\nlvmthin: local-lvm\n\tthinpool data\n\tvgname pve\n\tcontent images,rootdir\n\nlvmthin: fast\n\tthinpool fast\n\tvgname ssd\n\tcontent images\n\ndir: plain\n\tpath /srv\n\tcontent backup\n\nlodestore: lodestore\n\tcontent backup\n\nlodestore: lodestore-verify\n\tcontent backup\n";

fn proxmox_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/proxmox")
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| {
            if (i / (4 * MIB)) % 3 == 1 {
                0
            } else {
                (i as u8)
                    .wrapping_mul(31)
                    .wrapping_add(seed ^ (i >> 12) as u8)
            }
        })
        .collect()
}

fn conf(lines: &[&str]) -> String {
    let mut text = format!("agent: 1\nname: vm104\nsmbios1: uuid={UUID}\nvmgenid: {GENID}\n");
    for line in lines {
        text.push_str(line);
        text.push('\n');
    }
    text
}

fn default_conf() -> String {
    conf(&[
        "scsi0: local-lvm:vm-104-disk-0,size=1G",
        "scsi1: local-lvm:vm-104-disk-1,size=1G",
    ])
}

/// What the export of a disk serves from now on; each connection takes a copy.
struct Spec {
    data: Vec<u8>,
    /// Dirty ranges of the reused export of Proxmox VE, which is strict.
    bitmap: Option<Vec<Range<u64>>>,
    fail_after: Option<u64>,
}

#[derive(Default)]
struct Reads {
    bytes: AtomicU64,
    outside: AtomicU64,
    closed: AtomicUsize,
}

struct Export {
    pve: String,
    nbd: String,
    spec: Arc<Mutex<Spec>>,
    reads: Arc<Reads>,
}

impl Export {
    fn data(&self) -> Vec<u8> {
        self.spec.lock().unwrap().data.clone()
    }

    fn len(&self) -> usize {
        self.spec.lock().unwrap().data.len()
    }
}

/// The tables of the parent as the server would stream them, with faults a
/// lying or broken server shows.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Fault {
    None,
    Lie,
    Verdict(pb::ParentTableVerdict),
    Down,
    SkippedBatch,
    RepeatedBatch,
    ShortId,
    ExtraEntry,
    OtherName,
    OtherSize,
    HugeHead,
}

struct TestParents {
    repo_root: PathBuf,
    password: String,
    fault: Mutex<Fault>,
    asked: AtomicUsize,
    hook: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
}

impl TestParents {
    async fn tables(
        &self,
        snapshot: &BlobId,
        disks: &[RecordDisk],
    ) -> Vec<(String, u64, Vec<Vec<u8>>)> {
        let store = LocalFsStore::new(self.repo_root.clone());
        let repo = Repository::open(&store, self.password.as_bytes())
            .await
            .unwrap();
        let mut reader = Reader::open(&store, repo.read_keys().duplicate(), repo.config()).unwrap();
        let mut out = Vec::new();
        for disk in disks {
            let image = load_vm_disk(&mut reader, snapshot, &disk.name)
                .await
                .unwrap();
            let ids = image
                .layout
                .chunk_table()
                .unwrap()
                .into_iter()
                .map(|entry| match entry {
                    ChunkRef::Zero => Vec::new(),
                    ChunkRef::Data(id) => id.to_vec(),
                })
                .collect();
            out.push((disk.name.clone(), disk.size, ids));
        }
        out
    }
}

fn head(verdict: pb::ParentTableVerdict, disks: &[(String, u64)]) -> pb::ParentTableBatch {
    pb::ParentTableBatch {
        body: Some(BatchBody::Head(pb::ParentTableHead {
            verdict: verdict as i32,
            disks: disks
                .iter()
                .map(|(name, size)| pb::ParentDisk {
                    name: name.clone(),
                    size: *size,
                    chunks: size.div_ceil(4 << 20),
                })
                .collect(),
        })),
    }
}

fn ids_batch(disk: &str, first: u64, ids: Vec<Vec<u8>>) -> pb::ParentTableBatch {
    pb::ParentTableBatch {
        body: Some(BatchBody::Chunks(pb::ParentTableChunks {
            disk: disk.into(),
            first,
            ids,
        })),
    }
}

impl ParentTables for TestParents {
    fn fetch<'a>(
        &'a self,
        _job_id: &'a str,
        snapshot: &'a BlobId,
        disks: &'a [RecordDisk],
        _purpose: ParentPurpose,
        dir: &'a Path,
    ) -> BoxFuture<'a, Result<FetchedParent, ParentError>> {
        Box::pin(async move {
            self.asked.fetch_add(1, Ordering::SeqCst);
            if let Some(hook) = self.hook.lock().unwrap().as_ref() {
                hook();
            }
            let fault = *self.fault.lock().unwrap();
            if fault == Fault::Down {
                return Err(ParentError::Unavailable("the server is down".into()));
            }
            let mut tables = self.tables(snapshot, disks).await;
            let mut named: Vec<(String, u64)> =
                tables.iter().map(|(n, s, _)| (n.clone(), *s)).collect();
            let ok = pb::ParentTableVerdict::Ok;
            let mut batches = Vec::new();
            match fault {
                Fault::Verdict(verdict) => batches.push(head(verdict, &[])),
                _ => {
                    match fault {
                        Fault::Lie => {
                            for (_, _, ids) in &mut tables {
                                if let Some(id) = ids.iter_mut().find(|id| !id.is_empty()) {
                                    *id = vec![0xee; 32];
                                }
                            }
                        }
                        Fault::ShortId => tables[0].2[0] = vec![1; 31],
                        Fault::ExtraEntry => tables[0].2.push(vec![2; 32]),
                        Fault::OtherName => named[1].0 = "scsi9".into(),
                        Fault::OtherSize => named[0].1 += 4 << 20,
                        Fault::HugeHead => {
                            named = (0..64).map(|n| (format!("scsi{n}"), 16 << 40)).collect();
                        }
                        _ => {}
                    }
                    batches.push(head(ok, &named));
                    let part = if matches!(fault, Fault::SkippedBatch | Fault::RepeatedBatch) {
                        1
                    } else {
                        usize::MAX
                    };
                    for (name, _, ids) in &tables {
                        let mut parts: Vec<(u64, Vec<Vec<u8>>)> = Vec::new();
                        let mut first = 0;
                        for chunk in ids.chunks(part.min(ids.len().max(1))) {
                            parts.push((first, chunk.to_vec()));
                            first += chunk.len() as u64;
                        }
                        match fault {
                            Fault::SkippedBatch if parts.len() > 1 => {
                                parts.remove(1);
                            }
                            Fault::RepeatedBatch => parts.insert(0, parts[0].clone()),
                            _ => {}
                        }
                        for (first, ids) in parts {
                            batches.push(ids_batch(name, first, ids));
                        }
                    }
                }
            }
            assemble(tokio_stream::iter(batches.into_iter().map(Ok)), disks, dir).await
        })
    }
}

/// A Proxmox VE node in temporary directories: `/etc/pve` with VM 104 on
/// this node, the installed plugin, a monitor, the NBD exports of its disks
/// and a vzdump that runs `fake-vzdump.pl` against the agent's own socket.
struct Lab {
    tmp: tempfile::TempDir,
    agent: TestAgent,
    hub: Arc<JobHub>,
    pve: PathBuf,
    run: tempfile::TempDir,
    qmp: FakeQmp,
    exports: Vec<Export>,
    servers: Vec<tokio::task::JoinHandle<()>>,
    seen: Mutex<Vec<AgentMessage>>,
    jobs: AtomicUsize,
    parents: Arc<TestParents>,
    policy: Mutex<String>,
    verify: AtomicBool,
    distrusted: Mutex<Vec<Vec<u8>>>,
    shutdown: CancellationToken,
    _socket_dir: tempfile::TempDir,
}

impl Drop for Lab {
    fn drop(&mut self) {
        self.shutdown.cancel();
        for server in &self.servers {
            server.abort();
        }
    }
}

impl Lab {
    async fn new() -> Lab {
        Lab::with(true).await
    }

    async fn with(running: bool) -> Lab {
        Lab::build(running, 5 * MIB + 17, 3 * MIB).await
    }

    /// Disks of 12 and 3 MiB: three chunks of the first one, the middle one a hole.
    async fn incremental() -> Lab {
        Lab::build(true, 12 * MIB, 3 * MIB).await
    }

    async fn build(running: bool, first: usize, second: usize) -> Lab {
        let tmp = tempfile::tempdir().unwrap();
        let agent = local_agent(&tmp.path().join("agent")).await;
        let (pve, perl) = (tmp.path().join("pve"), tmp.path().join("perl"));
        write(
            &pve.join(".members"),
            &json!({"nodename": NODE, "cluster": {"name": "lab"}, "nodelist": {NODE: {"online": 1}}})
                .to_string(),
        );
        write(
            &pve.join(format!("nodes/{NODE}/qemu-server/{VMID}.conf")),
            &default_conf(),
        );
        write(&pve.join("storage.cfg"), STORAGE_CFG);
        for file in [
            "PVE/Storage/Custom/LodestorePlugin.pm",
            "PVE/BackupProvider/Plugin/Lodestore.pm",
        ] {
            std::fs::create_dir_all(perl.join(file).parent().unwrap()).unwrap();
            std::fs::copy(proxmox_dir().join(file), perl.join(file)).unwrap();
        }
        write(
            &pve.join(format!("lodestore/plugin/{NODE}")),
            &format!("0.0.0 2 {} 9.3.1\n", embedded_plugin_hash()),
        );

        let run = short_socket_dir();
        if running {
            write(
                &run.path().join(format!("{VMID}.pid")),
                &format!("{}\n", std::process::id()),
            );
        }
        let qmp = FakeQmp::start(run.path(), VMID);

        let proxmox = proxmox_dir();
        let bin = tmp.path().join("bin");
        let script = |name: &str, body: String| {
            let path = bin.join(name);
            write(&path, &body);
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path
        };
        let vzdump = script(
            "vzdump",
            format!(
                "#!/bin/sh\nLODESTORE_FAKE_VZDUMP='{scenario}' exec perl -T -I '{stubs}' -I '{lib}' '{fake}' \"$@\"\n",
                scenario = tmp.path().join("scenario.json").display(),
                stubs = proxmox.join("t/stubs").display(),
                lib = proxmox.display(),
                fake = proxmox.join("t/fake-vzdump.pl").display(),
            ),
        );
        let pvesm = script(
            "pvesm",
            format!(
                "#!/bin/sh\nread total used avail < '{space}'\nprintf 'Name Type Status Total Used Available %%\\n'\nprintf '%s dir active %s %s %s 1.00%%\\n' \"$3\" \"$total\" \"$used\" \"$avail\"\n",
                space = tmp.path().join("space").display(),
            ),
        );
        let lvs = script(
            "lvs",
            format!(
                "#!/bin/sh\ncat '{out}'\n",
                out = tmp.path().join("lvs.out").display()
            ),
        );
        write(&tmp.path().join("space"), "1000000000 1000000 999000000\n");
        write(&tmp.path().join("lvs.out"), "  12.00\n");

        let parents = Arc::new(TestParents {
            repo_root: agent.repo_root.clone(),
            password: agent.password.clone(),
            fault: Mutex::new(Fault::None),
            asked: AtomicUsize::new(0),
            hook: Mutex::new(None),
        });
        let hub = JobHub::open(&agent.paths, &agent.agent_id).unwrap();
        let socket_dir = short_socket_dir();
        let socket_path = socket_dir.path().join("a.sock");
        let sessions = Arc::new(
            PveSessions::new(rustix::process::getuid().as_raw()).with_run_root(run.path()),
        );
        hub.set_pve(PveJobs {
            sessions: Arc::clone(&sessions),
            commands: PveCommands {
                vzdump,
                pvesm,
                lvs,
                ..PveCommands::default()
            },
            pve_root: pve.clone(),
            perl_root: perl,
            sys_root: tmp.path().join("sys"),
            socket: socket_path.clone(),
            run_root: run.path().to_path_buf(),
            parent_tables: Arc::clone(&parents) as Arc<dyn ParentTables>,
        });
        let shutdown = CancellationToken::new();
        tokio::spawn(socket::serve_with(
            Arc::clone(&hub),
            sessions,
            socket_path,
            shutdown.clone(),
        ));
        let mut lab = Lab {
            tmp,
            agent,
            hub,
            pve,
            run,
            qmp,
            exports: Vec::new(),
            servers: Vec::new(),
            seen: Mutex::new(Vec::new()),
            jobs: AtomicUsize::new(0),
            parents,
            policy: Mutex::new("vm".into()),
            verify: AtomicBool::new(false),
            distrusted: Mutex::new(Vec::new()),
            shutdown,
            _socket_dir: socket_dir,
        };
        lab.disk("scsi0", pattern(first, 1));
        lab.disk("scsi1", pattern(second, 2));
        lab.scenario(json!({}));
        lab
    }

    /// A disk with its monitor node and its export, which `drive-{name}` is
    /// the name of; the TPM state is exported as `drive-tpmstate0-backup`.
    fn disk(&mut self, name: &str, data: Vec<u8>) {
        let pve = if name == "tpmstate0" {
            "drive-tpmstate0-backup".to_owned()
        } else {
            self.qmp.add_disk(name, true);
            format!("drive-{name}")
        };
        let pid = 1000 + self.exports.len();
        let dir = self.run.path().join(format!("{VMID}.backup-access.{pid}"));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join(format!("{VMID}-nbd.backup-access"));
        let listener = UnixListener::bind(&socket).unwrap();
        let spec = Arc::new(Mutex::new(Spec {
            data,
            bitmap: None,
            fail_after: None,
        }));
        let reads = Arc::new(Reads::default());
        let (served, seen, export_name) = (Arc::clone(&spec), Arc::clone(&reads), pve.clone());
        self.servers.push(tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (served, seen, name) =
                    (Arc::clone(&served), Arc::clone(&seen), export_name.clone());
                tokio::spawn(async move {
                    let (data, bitmap, fail_after) = {
                        let spec = served.lock().unwrap();
                        (spec.data.clone(), spec.bitmap.clone(), spec.fail_after)
                    };
                    let mut export = MemExport::new(data).with_name(&name);
                    if let Some(ranges) = bitmap {
                        export = export.with_bitmap(MAIN_BITMAP, ranges).pve_strict(true);
                    }
                    if let Some(after) = fail_after {
                        export = export.fail_reads_after(after);
                    }
                    let _ = serve(stream, &mut export, &Limits::default()).await;
                    seen.bytes.fetch_add(export.bytes_read(), Ordering::SeqCst);
                    seen.outside
                        .fetch_add(export.reads_outside_dirty(), Ordering::SeqCst);
                    seen.closed.fetch_add(1, Ordering::SeqCst);
                });
            }
        }));
        self.exports.push(Export {
            pve,
            nbd: format!(
                "{}/{VMID}.backup-access.{pid}//{VMID}-nbd.backup-access",
                self.run.path().display()
            ),
            spec,
            reads,
        });
    }

    /// The next job reads these ranges of disk `i` as dirty, from a strict
    /// export of Proxmox VE, and finds the bytes changed.
    fn dirty(&self, i: usize, ranges: &[Range<usize>]) {
        let mut spec = self.exports[i].spec.lock().unwrap();
        for range in ranges {
            for byte in &mut spec.data[range.clone()] {
                *byte ^= 0x5a;
            }
        }
        spec.bitmap = Some(
            ranges
                .iter()
                .map(|r| r.start as u64..r.end as u64)
                .collect(),
        );
    }

    fn clean_exports(&self) {
        for export in &self.exports {
            let mut spec = export.spec.lock().unwrap();
            spec.bitmap = None;
            spec.fail_after = None;
        }
    }

    fn resize(&self, i: usize, len: usize) {
        self.exports[i].spec.lock().unwrap().data.resize(len, 7);
    }

    /// The bytes and the reads outside the dirty parts the exports served
    /// since the last call, once `connections` of them have closed.
    async fn take_reads(&self, connections: usize) -> (u64, u64) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let closed: usize = self
                .exports
                .iter()
                .map(|e| e.reads.closed.load(Ordering::SeqCst))
                .sum();
            if closed >= connections || tokio::time::Instant::now() > deadline {
                assert_eq!(closed, connections, "connections to the exports");
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        self.exports.iter().fold((0, 0), |(bytes, outside), e| {
            e.reads.closed.store(0, Ordering::SeqCst);
            (
                bytes + e.reads.bytes.swap(0, Ordering::SeqCst),
                outside + e.reads.outside.swap(0, Ordering::SeqCst),
            )
        })
    }

    fn conf(&self, text: &str) {
        write(
            &self
                .pve
                .join(format!("nodes/{NODE}/qemu-server/{VMID}.conf")),
            text,
        );
    }

    fn agent_yaml(&self, text: &str) {
        let path = self.agent.paths.agent_yaml();
        write(&path, text);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn space(&self, line: &str) {
        write(&self.tmp.path().join("space"), line);
    }

    fn lvs(&self, text: &str) {
        write(&self.tmp.path().join("lvs.out"), text);
    }

    fn record_path(&self) -> PathBuf {
        self.pve.join(vm::record_path(VMID))
    }

    fn scenario(&self, extra: Value) {
        let devices: serde_json::Map<String, Value> = self
            .exports
            .iter()
            .map(|e| (e.pve.clone(), json!({"size": e.len()})))
            .collect();
        let volumes: serde_json::Map<String, Value> = self
            .exports
            .iter()
            .map(|e| (e.pve.clone(), json!({"size": e.len(), "nbd-path": e.nbd})))
            .collect();
        let config = std::fs::read_to_string(
            self.pve
                .join(format!("nodes/{NODE}/qemu-server/{VMID}.conf")),
        )
        .unwrap();
        let mut scenario = json!({
            "mode": "snapshot",
            "config": config,
            "argv_log": self.tmp.path().join("argv"),
            "qemu": {
                "devices": devices,
                "volumes": volumes,
                "firewall": "[OPTIONS]\nenable: 0\n",
                "log_lines": [
                    "INFO: issuing guest-agent 'fs-freeze' command",
                    "INFO: issuing guest-agent 'fs-thaw' command"
                ],
            },
        });
        merge(&mut scenario, &extra);
        write(
            &self.tmp.path().join("scenario.json"),
            &scenario.to_string(),
        );
    }

    fn argv(&self) -> Option<Vec<String>> {
        let text = std::fs::read_to_string(self.tmp.path().join("argv")).ok()?;
        Some(text.lines().map(str::to_string).collect())
    }

    /// vzdump never gets another mode than `snapshot`.
    fn assert_snapshot_only(&self) {
        let argv = self.argv().expect("vzdump ran");
        let modes: Vec<&String> = argv
            .iter()
            .enumerate()
            .filter(|(_, a)| *a == "--mode")
            .filter_map(|(i, _)| argv.get(i + 1))
            .collect();
        assert_eq!(modes, ["snapshot"], "{argv:?}");
    }

    fn key() -> String {
        SourceKey::proxmox_vm("lab", UUID).unwrap().to_string()
    }

    fn assign(&self) {
        self.seen.lock().unwrap().clear();
        let _ = std::fs::remove_file(self.tmp.path().join("argv"));
        self.hub.handle(ServerBody::JobAssign(JobAssign {
            job_id: format!("job-vm-{}", self.jobs.fetch_add(1, Ordering::Relaxed)),
            spec: Some(JobSpec {
                policy_name: self.policy.lock().unwrap().clone(),
                distrusted_shards: self.distrusted.lock().unwrap().clone(),
                source: Some(SourceSelector {
                    r#type: "proxmox-vm".into(),
                    vmids: vec![VMID],
                    ..Default::default()
                }),
                instance: Some(SourceInstance {
                    key: Lab::key(),
                    vmid: VMID,
                }),
                vm_verify: self.verify.load(Ordering::Relaxed),
                ..Default::default()
            }),
            restore: None,
        }));
    }

    fn collect(&self) {
        let mut seen = self.seen.lock().unwrap();
        seen.extend(self.hub.outbound());
    }

    async fn until(&self, what: &str, mut done: impl FnMut(&[AgentMessage]) -> bool) {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            self.collect();
            if done(&self.seen.lock().unwrap()) {
                return;
            }
            assert!(tokio::time::Instant::now() < deadline, "no {what}");
            tokio::select! {
                () = self.hub.changed() => {}
                () = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
        }
    }

    async fn output(&self, needle: &str) {
        self.until(needle, |msgs| {
            events(msgs).iter().any(|e| e.message.contains(needle))
        })
        .await;
    }

    async fn finished(&self) -> JobFinished {
        self.until("the end of the job", |msgs| finished(msgs).is_some())
            .await;
        finished(&self.seen.lock().unwrap()).unwrap().clone()
    }

    async fn run(&self) -> JobFinished {
        self.assign();
        self.finished().await
    }

    fn events(&self, kind: &str) -> Vec<JobEvent> {
        self.collect();
        events(&self.seen.lock().unwrap())
            .into_iter()
            .filter(|e| e.kind == kind)
            .collect()
    }

    async fn snapshot_count(&self) -> usize {
        crate::common::snapshots(&self.agent).await.len()
    }

    async fn reader(&self) -> (LocalFsStore, Repository) {
        let store = LocalFsStore::new(self.agent.repo_root.clone());
        let repo = Repository::open(&store, self.agent.password.as_bytes())
            .await
            .unwrap();
        (store, repo)
    }

    /// The one snapshot of the repository and what it holds.
    async fn snapshot(&self) -> (BlobId, VmSnapshot, lodestore_format::pb::Snapshot) {
        let (store, repo) = self.reader().await;
        let mut reader = Reader::open(&store, repo.read_keys().duplicate(), repo.config()).unwrap();
        let entries = reader.list_snapshots().await.unwrap().entries;
        assert_eq!(entries.len(), 1);
        let id = entries[0].id;
        let snap = VmSnapshot::open(&mut reader, &id).await.unwrap();
        (id, snap, entries[0].snapshot.clone())
    }

    /// What the snapshot `id` holds, among the several the repository may have.
    async fn snapshot_of(&self, id: &BlobId) -> VmSnapshot {
        let (store, repo) = self.reader().await;
        let mut reader = Reader::open(&store, repo.read_keys().duplicate(), repo.config()).unwrap();
        VmSnapshot::open(&mut reader, id).await.unwrap()
    }

    /// How each disk of snapshot `id` was read and why in full.
    async fn modes(&self, id: &BlobId) -> Vec<(String, ReadMode, Option<FullReason>)> {
        self.snapshot_of(id)
            .await
            .disks
            .iter()
            .map(|d| (d.name.clone(), d.read_mode, d.full_reason))
            .collect()
    }

    async fn assert_full(&self, id: &BlobId, reason: FullReason) {
        for (name, mode, why) in self.modes(id).await {
            assert_eq!((mode, why), (ReadMode::Full, Some(reason)), "{name}");
        }
    }

    /// Both disks of snapshot `id` hold what the exports hold now.
    async fn assert_bytes(&self, id: &BlobId) {
        for (name, i) in [("scsi0", 0), ("scsi1", 1)] {
            assert!(
                self.disk_bytes(id, name).await == self.exports[i].data(),
                "the disk {name} differs"
            );
        }
    }

    /// A job that succeeds, and the snapshot it wrote.
    async fn succeed(&self) -> (JobFinished, BlobId) {
        let done = self.run().await;
        assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
        let id = blob(&done.snapshot_id);
        (done, id)
    }

    /// The first backup of the VM: it leaves a record and a marker.
    async fn first(&self) -> BlobId {
        let (_, id) = self.succeed().await;
        self.qmp.teardown_access();
        self.take_reads(2).await;
        id
    }

    /// A verification read of the VM, which leaves `lodestore-pending-{F}` next to the marker of
    /// the consumer.
    async fn verification(&self) -> BlobId {
        self.verify.store(true, Ordering::Relaxed);
        let (_, f) = self.succeed().await;
        self.verify.store(false, Ordering::Relaxed);
        self.qmp.teardown_access();
        self.take_reads(2).await;
        f
    }

    /// A change of disk `i` that no dirty bitmap shows.
    fn silent_write(&self, i: usize, at: usize) {
        self.exports[i].spec.lock().unwrap().data[at] ^= 0xa5;
    }

    fn pending_markers(&self, node: &str) -> Vec<String> {
        self.qmp
            .bitmap_names(node)
            .into_iter()
            .filter(|n| n.starts_with(vm::PENDING_MARKER_PREFIX))
            .collect()
    }

    /// The result of the comparison each disk of snapshot `id` carries.
    async fn checks(&self, id: &BlobId) -> Vec<(String, Option<DiskVerification>)> {
        self.snapshot_of(id)
            .await
            .disks
            .into_iter()
            .map(|d| (d.name, d.verification))
            .collect()
    }

    /// The directories of parent tables still under the state directory.
    fn parent_dirs(&self) -> Vec<PathBuf> {
        std::fs::read_dir(self.agent.paths.state_dir.join("vm-parent"))
            .map(|d| d.flatten().map(|e| e.path()).collect())
            .unwrap_or_default()
    }

    fn consumer_markers(&self) -> Vec<(String, Vec<String>)> {
        ["fmt-scsi0", "fmt-scsi1"]
            .into_iter()
            .map(|n| (n.to_owned(), self.node_markers(n)))
            .collect()
    }

    fn fault(&self, fault: Fault) {
        *self.parents.fault.lock().unwrap() = fault;
    }

    /// The VM moves to node `pve2`: its configuration, the plugin of the
    /// node and the name of the node, while the record and the monitor stay.
    fn migrate(&self) {
        std::fs::rename(self.pve.join("nodes/pve1"), self.pve.join("nodes/pve2")).unwrap();
        std::fs::copy(
            self.pve.join("lodestore/plugin/pve1"),
            self.pve.join("lodestore/plugin/pve2"),
        )
        .unwrap();
        write(
            &self.pve.join(".members"),
            &json!({"nodename": "pve2", "cluster": {"name": "lab"}, "nodelist": {"pve2": {"online": 1}}})
                .to_string(),
        );
    }

    async fn disk_bytes(&self, id: &BlobId, name: &str) -> Vec<u8> {
        let (store, repo) = self.reader().await;
        let mut reader = Reader::open(&store, repo.read_keys().duplicate(), repo.config()).unwrap();
        let image = load_vm_disk(&mut reader, id, name).await.unwrap();
        let size = image.layout.size;
        let mut out = Vec::new();
        for entry in image.layout.chunk_table().unwrap() {
            match entry {
                ChunkRef::Zero => {
                    let len = usize::try_from((size - out.len() as u64).min(4 << 20)).unwrap();
                    out.resize(out.len() + len, 0);
                }
                ChunkRef::Data(blob) => {
                    out.extend(reader.read_blob(&blob, BLOB_TYPE_DATA).await.unwrap());
                }
            }
        }
        out
    }

    fn record(&self) -> ConsumerRecord {
        match read_record(&self.pve, VMID).1 {
            RecordRead::Found(record) => record,
            other => panic!("the record is {other:?}"),
        }
    }

    fn node_markers(&self, node: &str) -> Vec<String> {
        self.qmp
            .bitmap_names(node)
            .into_iter()
            .filter(|n| n.starts_with(vm::MARKER_PREFIX))
            .collect()
    }
}

fn merge(into: &mut Value, from: &Value) {
    match (into, from) {
        (Value::Object(a), Value::Object(b)) => {
            for (k, v) in b {
                merge(a.entry(k.clone()).or_insert(Value::Null), v);
            }
        }
        (a, b) => *a = b.clone(),
    }
}

fn events(msgs: &[AgentMessage]) -> Vec<JobEvent> {
    msgs.iter()
        .filter_map(|m| match &m.body {
            Some(AgentBody::JobEvents(e)) => Some(e.events.clone()),
            _ => None,
        })
        .flatten()
        .collect()
}

fn finished(msgs: &[AgentMessage]) -> Option<&JobFinished> {
    msgs.iter().find_map(|m| match &m.body {
        Some(AgentBody::JobFinished(f)) => Some(f),
        _ => None,
    })
}

fn blob(hex: &str) -> BlobId {
    HEXLOWER.decode(hex.as_bytes()).unwrap().try_into().unwrap()
}

/// Fails with `code`, writes no snapshot, and says whether vzdump ran.
async fn refused(lab: &Lab, code: &str) -> (JobFinished, bool) {
    let done = lab.run().await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(done.error_code, code, "{done:?}");
    assert_eq!(lab.snapshot_count().await, 0);
    (done, lab.argv().is_some())
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_backup_writes_vm_snapshot() {
    let lab = Lab::new().await;
    let done = lab.run().await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    assert!(!done.snapshot_id.is_empty());

    let (id, snap, manifest) = lab.snapshot().await;
    assert_eq!(hex(&id), done.snapshot_id);
    let names: Vec<&str> = snap.disks.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(names, ["scsi0", "scsi1"]);
    for (info, export) in snap.disks.iter().zip(&lab.exports) {
        assert_eq!(info.read_mode, ReadMode::Full);
        assert_eq!(info.full_reason, Some(FullReason::NoParent));
        assert_eq!(info.size, export.len() as u64);
        let name = if info.name == "scsi0" {
            "scsi0"
        } else {
            "scsi1"
        };
        assert!(
            lab.disk_bytes(&id, name).await == export.data(),
            "the disk {name} differs"
        );
    }
    assert_eq!(snap.config, default_conf());
    assert_eq!(snap.firewall.as_deref(), Some("[OPTIONS]\nenable: 0\n"));
    assert_eq!(snap.meta.mode, VmMode::Snapshot);
    assert_eq!(snap.meta.fs_freeze, FsFreeze::Frozen);
    assert_eq!(snap.meta.vm_uuid.as_deref(), Some(UUID));
    assert_eq!(snap.meta.vmgenid.as_deref(), Some(GENID));
    let (key, meta) = decode(manifest.source.as_ref()).unwrap();
    assert_eq!(key.as_str(), Lab::key());
    assert_eq!(meta["vmid"], "104");
    assert_eq!(meta["name"], "vm104");

    let record = lab.record();
    assert_eq!(record.snapshot, id);
    assert_eq!(record.key.as_str(), Lab::key());
    assert_eq!(record.disks.len(), 2);
    assert_eq!(record.restart, None);
    let marker = vm::marker_name(&id);
    for node in ["fmt-scsi0", "fmt-scsi1"] {
        assert_eq!(
            lab.node_markers(node),
            std::slice::from_ref(&marker),
            "{node}"
        );
    }
    lab.assert_snapshot_only();
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_backup_capability() {
    assert!(CAPABILITIES.contains(&"source:proxmox-vm"));
    let lab = Lab::new().await;
    let done = lab.run().await;
    assert_ne!(done.error_code, "source_agent_outdated", "{done:?}");
    assert_eq!(lab.snapshot_count().await, 1);
}

fn hex(id: &BlobId) -> String {
    HEXLOWER.encode(id)
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_backup_fleecing_shared_storage() {
    let lab = Lab::new().await;
    let done = lab.run().await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    let argv = lab.argv().unwrap();
    let at = argv.iter().position(|a| a == "--fleecing").unwrap();
    assert_eq!(argv[at + 1], "enabled=1,storage=local-lvm");
    assert_eq!(
        argv,
        [
            "104",
            "--storage",
            "lodestore",
            "--mode",
            "snapshot",
            "--fleecing",
            "enabled=1,storage=local-lvm",
            "--remove",
            "0",
            "--protected",
            "0"
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_backup_fleecing_two_storages_refused() {
    let lab = Lab::new().await;
    lab.conf(&conf(&[
        "scsi0: local-lvm:vm-104-disk-0,size=1G",
        "scsi1: fast:vm-104-disk-1,size=1G",
    ]));
    let (done, ran) = refused(&lab, "vm_fleecing_storage").await;
    assert!(!ran, "vzdump must not start");
    assert!(done.error_message.contains("pve.fleecing_storage"));
    assert!(
        done.error_message
            .contains("lodestore-agent pve install --fleecing-storage")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_backup_fleecing_key_names_the_storage() {
    let lab = Lab::new().await;
    lab.conf(&conf(&[
        "scsi0: local-lvm:vm-104-disk-0,size=1G",
        "scsi1: fast:vm-104-disk-1,size=1G",
    ]));
    lab.agent_yaml("pve:\n  fleecing_storage: fast\n");
    let done = lab.run().await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    let argv = lab.argv().unwrap();
    assert!(
        argv.windows(2)
            .any(|w| w[0] == "--fleecing" && w[1] == "enabled=1,storage=fast"),
        "{argv:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_backup_fleecing_key_without_images_or_storage() {
    for key in ["plain", "nowhere"] {
        let lab = Lab::new().await;
        lab.agent_yaml(&format!("pve:\n  fleecing_storage: {key}\n"));
        let (done, ran) = refused(&lab, "vm_fleecing_storage").await;
        assert!(!ran, "{key}");
        assert!(done.error_message.contains(key), "{done:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_backup_fleecing_common_storage_without_images() {
    let lab = Lab::new().await;
    lab.conf(&conf(&[
        "scsi0: plain:vm-104-disk-0,size=1G",
        "scsi1: plain:vm-104-disk-1,size=1G",
    ]));
    let (_, ran) = refused(&lab, "vm_fleecing_storage").await;
    assert!(!ran);
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_backup_fleecing_no_space() {
    let lab = Lab::new().await;
    lab.conf(&conf(&[
        "scsi0: local-lvm:vm-104-disk-0,size=300G",
        "scsi1: local-lvm:vm-104-disk-1,size=200G",
    ]));
    lab.space("2000000000 1000000000 400000000\n");
    let (done, ran) = refused(&lab, "vm_fleecing_no_space").await;
    assert!(!ran);
    assert!(done.error_message.contains("local-lvm"), "{done:?}");
    assert!(
        done.error_message.contains("pve.fleecing_storage"),
        "{done:?}"
    );

    lab.space("1000000000 1000000 999000000\n");
    lab.lvs("  95.00\n");
    let (done, ran) = refused(&lab, "vm_fleecing_no_space").await;
    assert!(!ran);
    assert!(done.error_message.contains("metadata"), "{done:?}");

    lab.lvs("  89.99\n");
    lab.space("1000000000 1000000 999000000\n");
    let done = lab.run().await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_backup_fail_after_data() {
    let lab = Lab::new().await;
    lab.scenario(json!({"qemu": {"fail_after_data": true}}));
    let done = lab.run().await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(lab.snapshot_count().await, 0);
    assert!(!lab.record_path().exists());
    for node in ["fmt-scsi0", "fmt-scsi1"] {
        assert!(lab.node_markers(node).is_empty(), "{node}");
    }
    lab.assert_snapshot_only();
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_backup_record_write_failure() {
    let lab = Lab::new().await;
    write(&lab.pve.join("priv/lodestore/vm"), "not a directory");
    let done = lab.run().await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(done.error_code, "vm_consumer_record_failed", "{done:?}");
    assert_eq!(
        std::fs::read_to_string(lab.pve.join("priv/lodestore/vm")).unwrap(),
        "not a directory"
    );
    let events = lab.events("vm_consumer_record_failed");
    assert!(
        events.iter().any(
            |e| e.level == JobEventLevel::Error as i32 && e.message.starts_with("cannot write")
        ),
        "{events:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_backup_record_changed_under_lock() {
    let lab = Lab::new().await;
    lab.scenario(json!({"pause": 4}));
    lab.assign();
    lab.output("modes:").await;
    write(&lab.record_path(), "{\"somebody\":\"else\"}");
    let done = lab.finished().await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(lab.snapshot_count().await, 0);
    assert_eq!(
        std::fs::read_to_string(lab.record_path()).unwrap(),
        "{\"somebody\":\"else\"}"
    );
    for node in ["fmt-scsi0", "fmt-scsi1"] {
        assert!(lab.node_markers(node).is_empty(), "{node}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_backup_marker_failure() {
    let lab = Lab::new().await;
    lab.qmp.fail_command("block-dirty-bitmap-add");
    let done = lab.run().await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    assert_eq!(lab.snapshot_count().await, 1);
    let events = lab.events("vm_marker_failed");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].level, JobEventLevel::Warning as i32);
    let record = lab.record();
    assert_eq!(record.restart, Some(FullReason::StateUnreadable));
    assert_eq!(hex(&record.snapshot), done.snapshot_id);
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_backup_marker_on_bitmap_node() {
    let lab = Lab::new().await;
    lab.qmp.cbw_on_setup();
    let done = lab.run().await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    lab.qmp.teardown_access();
    let marker = vm::marker_name(&blob(&done.snapshot_id));
    for node in ["fmt-scsi0", "fmt-scsi1"] {
        assert_eq!(
            lab.node_markers(node),
            std::slice::from_ref(&marker),
            "{node}"
        );
    }
    let on_filter = lab.qmp.log().into_iter().any(|(name, args)| {
        name == "block-dirty-bitmap-add"
            && args["node"].as_str().is_some_and(|n| n.starts_with('#'))
    });
    assert!(!on_filter, "a marker was added to the filter node");

    let mut qmp = Qmp::connect(
        lab.run.path(),
        VMID,
        Instant::now() + Duration::from_secs(5),
    )
    .await
    .unwrap();
    let nodes = qmp.bitmap_state("drive-scsi0", MAIN_BITMAP).await.unwrap();
    assert_eq!(nodes.node, "fmt-scsi0");
    assert_eq!(
        bitmap_facts(&nodes, &RecordRead::Found(lab.record())),
        BitmapState::Seen {
            main: true,
            recording: true,
            consumer_markers: 1,
            marker_for_record: true,
            pending_marker: false,
        }
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_backup_ok_after_commit_and_record() {
    let lab = Lab::new().await;
    let fifo = lab.tmp.path().join("hold");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    lab.scenario(json!({"pause_after_cleanup": fifo}));
    lab.assign();
    lab.output("cleanup returned ok").await;

    assert_eq!(lab.snapshot_count().await, 1);
    let (id, _, _) = lab.snapshot().await;
    assert_eq!(lab.record().snapshot, id);
    assert_eq!(
        lab.node_markers("fmt-scsi0"),
        [vm::marker_name(&id)],
        "the markers are set before the provider says OK"
    );

    let release = fifo.clone();
    tokio::task::spawn_blocking(move || {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(release)
            .unwrap();
        f.write_all(b"go\n").unwrap();
    })
    .await
    .unwrap();
    let done = lab.finished().await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_backup_argv_snapshot_only() {
    let running = Lab::new().await;
    assert_eq!(running.run().await.outcome, JobOutcome::Succeeded as i32);
    running.assert_snapshot_only();

    let stopped = Lab::with(false).await;
    stopped.scenario(json!({"mode": "stop"}));
    assert_eq!(stopped.run().await.outcome, JobOutcome::Succeeded as i32);
    stopped.assert_snapshot_only();

    let failing = Lab::new().await;
    failing.scenario(json!({"qemu": {"fail_after_data": true}}));
    assert_eq!(failing.run().await.outcome, JobOutcome::Failed as i32);
    failing.assert_snapshot_only();
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_backup_stopped_vm() {
    let lab = Lab::with(false).await;
    lab.scenario(json!({"mode": "stop"}));
    let done = lab.run().await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    let (_, snap, _) = lab.snapshot().await;
    assert_eq!(snap.meta.mode, VmMode::Stop);
    assert_eq!(snap.meta.fs_freeze, FsFreeze::Stopped);
    for disk in &snap.disks {
        assert_eq!(disk.read_mode, ReadMode::Full);
        assert_eq!(
            disk.full_reason,
            Some(FullReason::VmStopped),
            "{}",
            disk.name
        );
    }
    assert!(lab.qmp.commands().is_empty(), "a stopped VM has no monitor");
    assert!(
        lab.events("vzdump_output")
            .iter()
            .any(|e| e.message.contains("modes: drive-scsi0=new drive-scsi1=new")),
        "every disk of a stopped VM is read anew"
    );
    lab.assert_snapshot_only();
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_backup_unknown_mode_writes_nothing() {
    let lab = Lab::new().await;
    lab.scenario(json!({"mode": "suspend"}));
    let (done, ran) = refused(&lab, "vm_mode_unknown").await;
    assert!(ran, "{done:?}");
    assert!(!lab.record_path().exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_backup_without_guest_agent() {
    let lab = Lab::new().await;
    lab.conf(
        &conf(&[
            "scsi0: local-lvm:vm-104-disk-0,size=1G",
            "scsi1: local-lvm:vm-104-disk-1,size=1G",
        ])
        .replace("agent: 1\n", ""),
    );
    lab.scenario(json!({"qemu": {"log_lines": []}}));
    let done = lab.run().await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    let (_, snap, _) = lab.snapshot().await;
    assert_eq!(snap.meta.fs_freeze, FsFreeze::NoAgent);
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_backup_fs_freeze_failed_warns() {
    let lab = Lab::new().await;
    lab.scenario(json!({"qemu": {"log_lines": [
        "INFO: issuing guest-agent 'fs-freeze' command",
        "ERROR: unable to freeze guest fs - got timeout"
    ]}}));
    let done = lab.run().await;
    assert_eq!(done.outcome, JobOutcome::Warnings as i32, "{done:?}");
    assert_eq!(lab.events("vm_fs_freeze_failed").len(), 1);
    let (_, snap, _) = lab.snapshot().await;
    assert_eq!(snap.meta.fs_freeze, FsFreeze::Failed);
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_backup_tpm_full() {
    let mut lab = Lab::new().await;
    lab.conf(&conf(&[
        "scsi0: local-lvm:vm-104-disk-0,size=1G",
        "scsi1: local-lvm:vm-104-disk-1,size=1G",
        "tpmstate0: local-lvm:vm-104-disk-2,size=4M,version=v2.0",
    ]));
    lab.disk("tpmstate0", pattern(MIB, 3));
    lab.scenario(json!({}));
    let done = lab.run().await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    let (id, snap, _) = lab.snapshot().await;
    let names: Vec<&str> = snap.disks.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(names, ["scsi0", "scsi1", "tpmstate0"]);
    let tpm = &snap.disks[2];
    assert_eq!(tpm.read_mode, ReadMode::Full);
    assert_eq!(tpm.full_reason, Some(FullReason::TpmState));
    assert!(lab.disk_bytes(&id, "tpmstate0").await == lab.exports[2].data());
    assert!(
        lab.events("vzdump_output").iter().any(|e| e
            .message
            .ends_with("modes: drive-scsi0=new drive-scsi1=new")),
        "the TPM state gets no bitmap"
    );
    for node in ["fmt-scsi0", "fmt-scsi1"] {
        assert_eq!(lab.node_markers(node), [vm::marker_name(&id)], "{node}");
    }
    assert!(
        lab.qmp
            .log()
            .iter()
            .all(|(_, args)| !args.to_string().contains("tpmstate0")),
        "the monitor was asked about the TPM state"
    );
}

// The increment of a machine from the parent the server vouches for (ADR 0009).

#[tokio::test(flavor = "multi_thread")]
async fn vm_incremental_reads_only_dirty() {
    let lab = Lab::incremental().await;
    lab.qmp.cbw_on_setup();
    let x = lab.first().await;

    lab.dirty(0, &[0..4 * MIB, 8 * MIB..12 * MIB]);
    lab.dirty(1, &[]);
    let (done, y) = lab.succeed().await;
    assert_eq!(done.parent_id, hex(&x), "{done:?}");
    let snap = lab.snapshot_of(&y).await;
    for disk in &snap.disks {
        assert_eq!(disk.read_mode, ReadMode::Incremental, "{}", disk.name);
        assert_eq!(disk.full_reason, None, "{}", disk.name);
    }
    assert_eq!(snap.disks[0].bytes_read, 8 * MIB as u64);
    assert_eq!(snap.disks[1].bytes_read, 0);
    lab.assert_bytes(&y).await;
    assert_eq!(lab.take_reads(2).await, (8 * MIB as u64, 0));
    assert!(lab.parent_dirs().is_empty(), "{:?}", lab.parent_dirs());
    assert_eq!(lab.record().snapshot, y);
    lab.qmp.teardown_access();
    for (node, markers) in lab.consumer_markers() {
        assert_eq!(markers, [vm::marker_name(&y)], "{node}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_incremental_server_lie() {
    let lab = Lab::incremental().await;
    let x = lab.first().await;
    lab.fault(Fault::Lie);
    let (_, y) = lab.succeed().await;
    lab.assert_full(&y, FullReason::ParentUnverified).await;
    lab.assert_bytes(&y).await;
    let events = lab.events("parent_table_digest_mismatch");
    assert_eq!(events.len(), 2, "{events:?}");
    for event in &events {
        assert_eq!(event.level, JobEventLevel::Error as i32);
        assert!(event.message.contains(&hex(&x)), "{event:?}");
        assert!(!event.message.contains(&HEXLOWER.encode(&[0xee; 32])));
    }
    assert!(lab.events("parent_table_malformed").is_empty());
    assert!(lab.parent_dirs().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_incremental_verdicts() {
    use pb::ParentTableVerdict as V;
    let lab = Lab::new().await;
    lab.first().await;
    for (fault, reason) in [
        (Fault::Verdict(V::Unverified), FullReason::ParentUnverified),
        (Fault::Verdict(V::Unreliable), FullReason::ParentUnreliable),
        (Fault::Verdict(V::NotNewest), FullReason::ParentNotNewest),
        (Fault::Verdict(V::NotFound), FullReason::ParentUnverified),
        (Fault::Verdict(V::OtherSource), FullReason::ParentUnverified),
        (Fault::Down, FullReason::ParentUnverified),
    ] {
        lab.fault(fault);
        let (_, id) = lab.succeed().await;
        lab.take_reads(2).await;
        lab.assert_full(&id, reason).await;
        lab.assert_bytes(&id).await;
    }
    assert_eq!(lab.parents.asked.load(Ordering::SeqCst), 6);
}

/// Each fault in turn makes the server's stream unusable; the job writes a
/// full snapshot, says so as an error and leaves no table file behind.
async fn malformed(lab: &Lab, faults: &[Fault]) {
    let mut parent = lab.first().await;
    for fault in faults {
        lab.fault(*fault);
        let (_, id) = lab.succeed().await;
        lab.take_reads(2).await;
        lab.assert_full(&id, FullReason::ParentUnverified).await;
        lab.assert_bytes(&id).await;
        let events = lab.events("parent_table_malformed");
        assert_eq!(events.len(), 1, "{fault:?}: {events:?}");
        assert_eq!(events[0].level, JobEventLevel::Error as i32);
        assert!(events[0].message.contains(&hex(&parent)), "{events:?}");
        assert!(lab.events("parent_table_digest_mismatch").is_empty());
        assert!(lab.parent_dirs().is_empty(), "{fault:?}");
        parent = id;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_incremental_malformed_stream() {
    let lab = Lab::incremental().await;
    malformed(
        &lab,
        &[
            Fault::SkippedBatch,
            Fault::RepeatedBatch,
            Fault::ShortId,
            Fault::ExtraEntry,
        ],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_incremental_head_mismatch() {
    let lab = Lab::incremental().await;
    malformed(&lab, &[Fault::OtherName, Fault::OtherSize, Fault::HugeHead]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_incremental_bitmap_recreated() {
    let lab = Lab::incremental().await;
    let x = lab.first().await;
    lab.scenario(json!({"qemu": {"volumes": {"drive-scsi0": {"bitmap-mode": "new"}}}}));
    lab.dirty(1, &[]);
    let (done, y) = lab.succeed().await;
    assert_eq!(done.parent_id, hex(&x));
    let modes = lab.modes(&y).await;
    assert_eq!(
        modes[0],
        (
            "scsi0".into(),
            ReadMode::Full,
            Some(FullReason::BitmapRecreated)
        )
    );
    assert_eq!(modes[1], ("scsi1".into(), ReadMode::Incremental, None));
    lab.assert_bytes(&y).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_incremental_no_bitmap() {
    let lab = Lab::incremental().await;
    lab.first().await;
    lab.scenario(json!({"qemu": {"volumes": {"drive-scsi0": {"bitmap-mode": "none"}}}}));
    lab.dirty(1, &[]);
    let (_, y) = lab.succeed().await;
    let modes = lab.modes(&y).await;
    assert_eq!(
        modes[0],
        ("scsi0".into(), ReadMode::Full, Some(FullReason::NoBitmap))
    );
    assert_eq!(modes[1], ("scsi1".into(), ReadMode::Incremental, None));
    lab.assert_bytes(&y).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_incremental_resized() {
    let lab = Lab::incremental().await;
    lab.first().await;
    lab.resize(0, 16 * MIB);
    lab.scenario(json!({}));
    lab.dirty(1, &[]);
    let (_, y) = lab.succeed().await;
    let modes = lab.modes(&y).await;
    assert_eq!(
        modes[0],
        (
            "scsi0".into(),
            ReadMode::Full,
            Some(FullReason::SizeChanged)
        )
    );
    assert_eq!(modes[1], ("scsi1".into(), ReadMode::Incremental, None));
    lab.assert_bytes(&y).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_incremental_resized_after_reuse() {
    let lab = Lab::incremental().await;
    let x = lab.first().await;
    lab.dirty(0, &[]);
    lab.dirty(1, &[]);
    lab.scenario(json!({"qemu": {"volumes": {"drive-scsi0": {"size": 16 * MIB}}}}));
    let done = lab.run().await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(done.error_code, "vm_incremental_failed", "{done:?}");
    assert_eq!(lab.snapshot_count().await, 1);
    let record = lab.record();
    assert_eq!(record.snapshot, x);
    assert_eq!(record.restart, Some(FullReason::SizeChanged));

    lab.clean_exports();
    lab.scenario(json!({}));
    let (_, y) = lab.succeed().await;
    lab.assert_full(&y, FullReason::SizeChanged).await;
    assert_eq!(lab.record().restart, None);
    assert_eq!(lab.record().snapshot, y);
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_incremental_other_policy() {
    let lab = Lab::incremental().await;
    lab.first().await;
    *lab.policy.lock().unwrap() = "other".into();
    let (_, y) = lab.succeed().await;
    lab.assert_full(&y, FullReason::BitmapOtherConsumer).await;
    assert_eq!(lab.parents.asked.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_incremental_after_migration() {
    let lab = Lab::incremental().await;
    let x = lab.first().await;
    lab.migrate();
    lab.dirty(0, &[4 * MIB..8 * MIB]);
    lab.dirty(1, &[0..3 * MIB]);
    let (done, y) = lab.succeed().await;
    assert_eq!(done.parent_id, hex(&x), "{done:?}");
    for (name, mode, why) in lab.modes(&y).await {
        assert_eq!((mode, why), (ReadMode::Incremental, None), "{name}");
    }
    lab.assert_bytes(&y).await;
    assert_eq!(lab.take_reads(2).await, (7 * MIB as u64, 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_incremental_state_loaded() {
    let other = vm::marker_name(&[9; 32]);

    // A rollback to a snapshot with its RAM brings its bitmap and its marker.
    let lab = Lab::incremental().await;
    let x = lab.first().await;
    for node in ["fmt-scsi0", "fmt-scsi1"] {
        lab.qmp.remove_bitmap(node, &vm::marker_name(&x));
        lab.qmp.add_bitmap(node, &other, false, false);
    }
    let (_, y) = lab.succeed().await;
    lab.assert_full(&y, FullReason::VmStateLoaded).await;
    lab.assert_bytes(&y).await;
    for (node, markers) in lab.consumer_markers() {
        assert_eq!(markers, [vm::marker_name(&y)], "{node}");
    }

    // A marker left behind by a failed cleanup next to the one of the record.
    let lab = Lab::incremental().await;
    lab.first().await;
    for node in ["fmt-scsi0", "fmt-scsi1"] {
        lab.qmp.add_bitmap(node, &other, false, false);
    }
    let (_, y) = lab.succeed().await;
    lab.assert_full(&y, FullReason::VmStateLoaded).await;
    for (node, markers) in lab.consumer_markers() {
        assert_eq!(markers, [vm::marker_name(&y)], "{node}");
    }

    // The main bitmap is gone.
    let lab = Lab::incremental().await;
    lab.first().await;
    for node in ["fmt-scsi0", "fmt-scsi1"] {
        lab.qmp.remove_bitmap(node, MAIN_BITMAP);
    }
    let (_, y) = lab.succeed().await;
    lab.assert_full(&y, FullReason::BitmapRecreated).await;
    lab.assert_bytes(&y).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_incremental_monitor_down() {
    let lab = Lab::incremental().await;
    let x = lab.first().await;
    lab.qmp.set_hostile(Hostile::ErrorReply);
    let done = lab.run().await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(done.error_code, "vm_marker_failed", "{done:?}");
    assert_eq!(lab.snapshot_count().await, 1);
    assert_eq!(lab.record().snapshot, x);

    lab.qmp.set_hostile(Hostile::None);
    lab.dirty(0, &[]);
    lab.dirty(1, &[]);
    let (done, y) = lab.succeed().await;
    assert_eq!(done.parent_id, hex(&x), "{done:?}");
    assert_eq!(lab.modes(&y).await[0].1, ReadMode::Incremental);
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_incremental_record_changed_before_open() {
    let lab = Lab::incremental().await;
    lab.first().await;
    let mut elsewhere = lab.record();
    elsewhere.snapshot = [7; 32];
    let (path, bytes) = (lab.record_path(), elsewhere.encode());
    *lab.parents.hook.lock().unwrap() = Some(Box::new(move || {
        std::fs::write(&path, &bytes).unwrap();
    }));
    let (_, y) = lab.succeed().await;
    lab.qmp.teardown_access();
    lab.assert_full(&y, FullReason::RecordChanged).await;
    lab.assert_bytes(&y).await;
    assert_eq!(lab.record().snapshot, y);
    for (node, markers) in lab.consumer_markers() {
        assert_eq!(markers, [vm::marker_name(&y)], "{node}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_incremental_partial_chunk() {
    let lab = Lab::incremental().await;
    let x = lab.first().await;
    lab.dirty(0, &[0..64 * KIB]);
    lab.dirty(1, &[]);
    let done = lab.run().await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(done.error_code, "vm_partial_chunk", "{done:?}");
    assert_eq!(lab.snapshot_count().await, 1);
    let record = lab.record();
    assert_eq!(record.snapshot, x);
    assert_eq!(record.restart, Some(FullReason::UnalignedDirty));

    lab.clean_exports();
    let (_, y) = lab.succeed().await;
    lab.assert_full(&y, FullReason::UnalignedDirty).await;
    lab.assert_bytes(&y).await;
    assert_eq!(lab.record().restart, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_incremental_parent_chunk_distrusted() {
    let lab = Lab::incremental().await;
    lab.first().await;
    let shards: Vec<Vec<u8>> = std::fs::read_dir(lab.agent.repo_root.join("index"))
        .unwrap()
        .flatten()
        .filter_map(|e| parse_hex32(e.file_name().to_str()?))
        .map(|id| id.to_vec())
        .collect();
    assert!(!shards.is_empty());
    *lab.distrusted.lock().unwrap() = shards;
    lab.dirty(0, &[0..4 * MIB]);
    lab.dirty(1, &[]);
    let done = lab.run().await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(done.error_code, "vm_incremental_failed", "{done:?}");
    assert_eq!(lab.record().restart, Some(FullReason::ParentUnverified));

    lab.distrusted.lock().unwrap().clear();
    lab.clean_exports();
    let (_, y) = lab.succeed().await;
    lab.assert_full(&y, FullReason::ParentUnverified).await;
    lab.assert_bytes(&y).await;
    assert_eq!(lab.record().restart, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_incremental_read_error_restarts() {
    let lab = Lab::incremental().await;
    lab.first().await;
    lab.dirty(0, &[0..4 * MIB]);
    lab.dirty(1, &[]);
    lab.exports[0].spec.lock().unwrap().fail_after = Some(0);
    let done = lab.run().await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(done.error_code, "vm_incremental_failed", "{done:?}");
    assert_eq!(lab.record().restart, Some(FullReason::StateUnreadable));

    lab.clean_exports();
    let (_, y) = lab.succeed().await;
    lab.assert_full(&y, FullReason::StateUnreadable).await;
    assert_eq!(lab.record().restart, None);
}

/// A disk the provider answered `new` loses its markers before Proxmox VE
/// replaces its bitmap, so that a failed run cannot leave a record and a
/// marker that vouch for a bitmap without the changes since the parent.
#[tokio::test(flavor = "multi_thread")]
async fn vm_incremental_new_answer_drops_markers() {
    let lab = Lab::incremental().await;
    let x = lab.first().await;
    *lab.policy.lock().unwrap() = "other".into();
    lab.scenario(json!({"qemu": {"fail_after_data": true}}));
    let done = lab.run().await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(lab.record().snapshot, x);
    for (node, markers) in lab.consumer_markers() {
        assert!(markers.is_empty(), "{node}: {markers:?}");
    }

    *lab.policy.lock().unwrap() = "vm".into();
    lab.scenario(json!({}));
    let (_, z) = lab.succeed().await;
    lab.assert_full(&z, FullReason::VmStateLoaded).await;
    lab.assert_bytes(&z).await;
}

/// The provider answered `use`, Proxmox VE found no bitmap at setup and started a new one
/// (`missing-recreated`), and the run failed after the data: neither the marker nor the record of
/// the old consumer may vouch for the new bitmap.
#[tokio::test(flavor = "multi_thread")]
async fn vm_incremental_recreated_on_use_then_failure() {
    let lab = Lab::incremental().await;
    let x = lab.first().await;
    lab.scenario(json!({"qemu": {
        "volumes": {"drive-scsi0": {"bitmap-mode": "new"}},
        "fail_after_data": true,
    }}));
    lab.dirty(1, &[]);
    let done = lab.run().await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    let record = lab.record();
    assert_eq!(
        (record.snapshot, record.restart),
        (x, Some(FullReason::BitmapRecreated))
    );
    assert!(lab.node_markers("fmt-scsi0").is_empty());

    lab.scenario(json!({}));
    lab.clean_exports();
    let (_, z) = lab.succeed().await;
    lab.assert_full(&z, FullReason::BitmapRecreated).await;
    lab.assert_bytes(&z).await;
}

/// The VM was stopped when the job was checked and runs again when the provider asks for the
/// modes (it was resumed while the parent tables were fetched): its markers are removed with the
/// bitmaps PVE replaces, so a failed run leaves nothing that vouches for them.
#[tokio::test(flavor = "multi_thread")]
async fn vm_incremental_started_during_fetch() {
    let lab = Lab::incremental().await;
    let x = lab.first().await;
    let pid = lab.run.path().join(format!("{VMID}.pid"));
    let content = std::fs::read(&pid).unwrap();
    std::fs::remove_file(&pid).unwrap();
    let path = pid.clone();
    *lab.parents.hook.lock().unwrap() = Some(Box::new(move || {
        std::fs::write(&path, &content).unwrap();
    }));
    lab.scenario(json!({"qemu": {"fail_after_data": true}}));
    let done = lab.run().await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(lab.record().snapshot, x);
    for (node, markers) in lab.consumer_markers() {
        assert!(markers.is_empty(), "{node}: {markers:?}");
    }

    *lab.parents.hook.lock().unwrap() = None;
    lab.scenario(json!({}));
    lab.clean_exports();
    let (_, z) = lab.succeed().await;
    lab.assert_full(&z, FullReason::VmStateLoaded).await;
    lab.assert_bytes(&z).await;
}

/// A main bitmap QEMU reports as inconsistent or read-only is never reused.
#[tokio::test(flavor = "multi_thread")]
async fn vm_incremental_unusable_bitmap() {
    for flag in ["inconsistent", "readonly"] {
        let lab = Lab::incremental().await;
        lab.first().await;
        lab.qmp.flag_bitmap("fmt-scsi0", MAIN_BITMAP, flag);
        lab.dirty(1, &[]);
        let (_, y) = lab.succeed().await;
        let modes = lab.modes(&y).await;
        assert_eq!(
            modes[0],
            (
                "scsi0".into(),
                ReadMode::Full,
                Some(FullReason::StateUnreadable)
            ),
            "{flag}"
        );
        assert_eq!(modes[1].1, ReadMode::Incremental, "{flag}");
        lab.assert_bytes(&y).await;
    }
}

// The verification read and its comparison with the next increment (ADR 0009).

async fn go(fifo: &Path) {
    let fifo = fifo.to_path_buf();
    tokio::task::spawn_blocking(move || {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().write(true).open(fifo).unwrap();
        f.write_all(b"go\n").unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_verify_compare_matched() {
    let lab = Lab::incremental().await;
    lab.qmp.cbw_on_setup();
    let x = lab.first().await;

    let f = lab.verification().await;
    let argv = lab.argv().expect("vzdump ran");
    assert!(
        argv.windows(2)
            .any(|w| w == ["--storage", "lodestore-verify"]),
        "{argv:?}"
    );
    lab.assert_full(&f, FullReason::Verification).await;
    lab.assert_bytes(&f).await;
    let record = lab.record();
    assert_eq!(record.snapshot, x);
    assert_eq!(record.restart, None);
    assert_eq!(record.pending.as_ref().map(|p| p.snapshot), Some(f));
    assert_eq!(lab.parents.asked.load(Ordering::SeqCst), 0);
    for node in ["fmt-scsi0", "fmt-scsi1"] {
        assert_eq!(lab.node_markers(node), [vm::marker_name(&x)], "{node}");
        assert_eq!(
            lab.pending_markers(node),
            [vm::pending_marker_name(&f)],
            "{node}"
        );
        assert!(lab.qmp.bitmap_names(node).contains(&MAIN_BITMAP.to_owned()));
    }

    lab.dirty(0, &[]);
    lab.dirty(1, &[]);
    let (done, y) = lab.succeed().await;
    assert_eq!(done.parent_id, hex(&x), "{done:?}");
    assert_eq!(lab.parents.asked.load(Ordering::SeqCst), 2);
    for (name, check) in lab.checks(&y).await {
        let check = check.unwrap_or_else(|| panic!("{name} carries no check"));
        assert_eq!(check.result, VerificationResult::Matched, "{name}");
        assert_eq!(check.snapshot, f, "{name}");
        assert_eq!(check.checked, check.total, "{name}");
        assert_eq!(check.total, if name == "scsi0" { 3 } else { 1 }, "{name}");
    }
    let record = lab.record();
    assert_eq!(
        (record.snapshot, record.pending, record.restart),
        (y, None, None)
    );
    lab.qmp.teardown_access();
    for node in ["fmt-scsi0", "fmt-scsi1"] {
        assert_eq!(lab.node_markers(node), [vm::marker_name(&y)], "{node}");
        assert!(lab.pending_markers(node).is_empty(), "{node}");
    }
    assert!(lab.parent_dirs().is_empty());
    assert!(lab.events("vm_verification_mismatch").is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_verify_compare_mismatch() {
    let lab = Lab::incremental().await;
    lab.first().await;
    lab.silent_write(0, 100);
    let f = lab.verification().await;

    lab.dirty(0, &[8 * MIB..12 * MIB]);
    lab.dirty(1, &[]);
    let (_, y) = lab.succeed().await;
    let checks = lab.checks(&y).await;
    let scsi0 = checks[0].1.as_ref().expect("scsi0 was compared");
    assert_eq!(scsi0.result, VerificationResult::Mismatch);
    assert_eq!(scsi0.snapshot, f);
    assert_eq!((scsi0.total, scsi0.checked > 0), (3, true));
    assert_eq!(
        checks[1].1.as_ref().map(|c| c.result),
        Some(VerificationResult::Matched)
    );
    let events = lab.events("vm_verification_mismatch");
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].level, JobEventLevel::Error as i32);
    assert!(events[0].message.contains("scsi0"), "{events:?}");
    let record = lab.record();
    assert_eq!(record.restart, Some(FullReason::ParentUnreliable));
    assert_eq!((record.snapshot, record.pending), (y, None));

    lab.clean_exports();
    let (_, z) = lab.succeed().await;
    lab.assert_full(&z, FullReason::ParentUnreliable).await;
    lab.assert_bytes(&z).await;
    assert_eq!(lab.record().restart, None);
}

/// The result is in the signed snapshot, so that a job that never reports its end still
/// leaves the mismatch where the server reads it from.
#[tokio::test(flavor = "multi_thread")]
async fn vm_verify_mismatch_survives_lost_finish() {
    let lab = Lab::incremental().await;
    let x = lab.first().await;
    lab.silent_write(0, 100);
    let f = lab.verification().await;

    lab.dirty(0, &[8 * MIB..12 * MIB]);
    lab.dirty(1, &[]);
    let fifo = lab.tmp.path().join("hold");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    lab.scenario(json!({"pause_after_cleanup": fifo}));
    lab.assign();
    lab.output("cleanup returned ok").await;
    assert!(finished(&lab.seen.lock().unwrap()).is_none());

    let (store, repo) = lab.reader().await;
    let reader = Reader::open(&store, repo.read_keys().duplicate(), repo.config()).unwrap();
    let ids: Vec<BlobId> = reader
        .list_snapshots()
        .await
        .unwrap()
        .entries
        .iter()
        .map(|e| e.id)
        .collect();
    let y = *ids.iter().find(|id| **id != x && **id != f).expect("x'");
    let checks = lab.checks(&y).await;
    let scsi0 = checks[0].1.as_ref().expect("scsi0 was compared");
    assert_eq!(scsi0.result, VerificationResult::Mismatch);
    assert_eq!(scsi0.snapshot, f);
    assert_eq!(lab.record().restart, Some(FullReason::ParentUnreliable));

    go(&fifo).await;
    let done = lab.finished().await;
    assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_verify_partial() {
    let lab = Lab::incremental().await;
    lab.first().await;
    let f = lab.verification().await;

    lab.dirty(0, &[0..4 * MIB, 4 * MIB..8 * MIB]);
    lab.dirty(1, &[]);
    let (_, y) = lab.succeed().await;
    let checks = lab.checks(&y).await;
    let scsi0 = checks[0].1.as_ref().expect("scsi0 was compared");
    assert_eq!(scsi0.result, VerificationResult::Partial);
    assert_eq!(scsi0.snapshot, f);
    assert!(scsi0.checked * 2 < scsi0.total, "{scsi0:?}");
    assert_eq!(
        checks[1].1.as_ref().map(|c| c.result),
        Some(VerificationResult::Matched)
    );
    let events = lab.events("vm_verification_partial");
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].level, JobEventLevel::Info as i32);
    assert!(lab.events("vm_verification_mismatch").is_empty());
    assert_eq!(lab.record().restart, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_verify_inconclusive_after_restart() {
    let lab = Lab::incremental().await;
    lab.first().await;
    let f = lab.verification().await;

    lab.scenario(json!({"qemu": {"volumes": {"drive-scsi0": {"bitmap-mode": "new"}}}}));
    lab.dirty(1, &[]);
    let (_, y) = lab.succeed().await;
    let modes = lab.modes(&y).await;
    assert_eq!(
        (modes[0].1, modes[0].2),
        (ReadMode::Full, Some(FullReason::BitmapRecreated))
    );
    let checks = lab.checks(&y).await;
    let scsi0 = checks[0].1.as_ref().expect("scsi0 carries a check");
    assert_eq!(scsi0.result, VerificationResult::Inconclusive);
    assert_eq!((scsi0.snapshot, scsi0.checked, scsi0.total), (f, 0, 3));
    assert_eq!(
        checks[1].1.as_ref().map(|c| c.result),
        Some(VerificationResult::Matched)
    );
    assert!(lab.events("vm_verification_mismatch").is_empty());
    let record = lab.record();
    assert_eq!(
        (record.snapshot, record.pending, record.restart),
        (y, None, None)
    );
}

/// A rollback to a saved state removes the marker of the verification read: whatever the
/// export holds, nothing is compared (R2-02).
#[tokio::test(flavor = "multi_thread")]
async fn vm_verify_inconclusive_without_pending_marker() {
    let lab = Lab::incremental().await;
    lab.first().await;
    lab.silent_write(0, 100);
    let f = lab.verification().await;
    lab.qmp
        .remove_bitmap("fmt-scsi0", &vm::pending_marker_name(&f));

    lab.dirty(0, &[8 * MIB..12 * MIB]);
    lab.dirty(1, &[]);
    let (_, y) = lab.succeed().await;
    let modes = lab.modes(&y).await;
    assert_eq!(modes[0].1, ReadMode::Incremental);
    let checks = lab.checks(&y).await;
    let scsi0 = checks[0].1.as_ref().expect("scsi0 carries a check");
    assert_eq!(scsi0.result, VerificationResult::Inconclusive);
    assert_eq!((scsi0.snapshot, scsi0.checked, scsi0.total), (f, 0, 3));
    assert_eq!(
        checks[1].1.as_ref().map(|c| c.result),
        Some(VerificationResult::Matched)
    );
    assert!(lab.events("vm_verification_mismatch").is_empty());
    let record = lab.record();
    assert_eq!(
        (record.snapshot, record.pending, record.restart),
        (y, None, None)
    );
    lab.qmp.teardown_access();
    for node in ["fmt-scsi0", "fmt-scsi1"] {
        assert!(lab.pending_markers(node).is_empty(), "{node}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_verify_other_policy() {
    let lab = Lab::incremental().await;
    lab.first().await;
    let before = std::fs::read(lab.record_path()).unwrap();
    *lab.policy.lock().unwrap() = "other".into();
    lab.verification().await;
    assert_eq!(std::fs::read(lab.record_path()).unwrap(), before);

    let (_, y) = lab.succeed().await;
    lab.assert_full(&y, FullReason::BitmapOtherConsumer).await;
    assert!(
        lab.checks(&y)
            .await
            .iter()
            .all(|(_, check)| check.is_none())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_verify_storage_missing() {
    let lab = Lab::incremental().await;
    write(
        &lab.pve.join("storage.cfg"),
        "dir: local\n\tpath /var/lib/vz\n\tcontent iso,backup\n\nlvmthin: local-lvm\n\tthinpool data\n\tvgname pve\n\tcontent images,rootdir\n\nlodestore: lodestore\n\tcontent backup\n",
    );
    lab.verify.store(true, Ordering::Relaxed);
    let done = lab.run().await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(done.error_code, "vm_verify_storage_missing", "{done:?}");
    assert!(
        done.error_message.contains("lodestore-agent pve install"),
        "{done:?}"
    );
    assert!(lab.argv().is_none(), "vzdump ran");
    assert_eq!(lab.snapshot_count().await, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_verify_wrong_storage() {
    let lab = Lab::incremental().await;
    let path = lab.tmp.path().join("bin/vzdump");
    let text = std::fs::read_to_string(&path).unwrap();
    let text = text.replacen(
        '\n',
        "\nfor a in \"$@\"; do shift; [ \"$a\" = lodestore-verify ] && a=lodestore; set -- \"$@\" \"$a\"; done\n",
        1,
    );
    write(&path, &text);
    lab.verify.store(true, Ordering::Relaxed);
    let done = lab.run().await;
    assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
    assert_eq!(done.error_code, "vm_refused", "{done:?}");
    assert!(done.error_message.contains("wrong_storage"), "{done:?}");
    assert_eq!(lab.snapshot_count().await, 0);
}

// A disk another guest or the host can write is read in full whatever its bitmap says.

#[tokio::test(flavor = "multi_thread")]
async fn vm_shared_disk_read_in_full() {
    let lab = Lab::incremental().await;
    let x = lab.first().await;
    write(
        &lab.pve.join(format!("nodes/{NODE}/qemu-server/105.conf")),
        "name: other\nscsi0: local-lvm:vm-104-disk-1,size=3M\n",
    );
    lab.dirty(0, &[]);
    let (done, y) = lab.succeed().await;
    assert_eq!(done.parent_id, hex(&x), "{done:?}");
    let modes = lab.modes(&y).await;
    assert_eq!(modes[0], ("scsi0".into(), ReadMode::Incremental, None));
    assert_eq!(
        modes[1],
        ("scsi1".into(), ReadMode::Full, Some(FullReason::DiskShared))
    );
    lab.assert_bytes(&y).await;
    lab.take_reads(2).await;
    for (node, markers) in lab.consumer_markers() {
        assert_eq!(markers, [vm::marker_name(&y)], "{node}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn vm_shared_passthrough_and_foreign_volume() {
    let lab = Lab::incremental().await;
    lab.conf(&conf(&[
        "scsi0: local-lvm:vm-104-disk-0,size=12M",
        "scsi1: local-lvm:vm-105-disk-1,size=3M",
    ]));
    lab.first().await;
    lab.dirty(0, &[]);
    let (_, y) = lab.succeed().await;
    let modes = lab.modes(&y).await;
    assert_eq!(modes[0].1, ReadMode::Incremental);
    assert_eq!(
        (modes[1].1, modes[1].2),
        (ReadMode::Full, Some(FullReason::DiskShared))
    );
}
