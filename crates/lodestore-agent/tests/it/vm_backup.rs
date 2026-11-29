#![cfg(target_os = "linux")]

use crate::common::fake_qmp::{FakeQmp, MAIN_BITMAP};
use crate::common::{TestAgent, local_agent, short_socket_dir};

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use data_encoding::HEXLOWER;
use lodestore_agent::jobs::JobHub;
use lodestore_agent::jobs::ct_backup::{PveCommands, PveJobs};
use lodestore_agent::jobs::vm_backup::{bitmap_facts, read_record};
use lodestore_agent::pve::install::embedded_plugin_hash;
use lodestore_agent::pve::qmp::Qmp;
use lodestore_agent::pve::socket::PveSessions;
use lodestore_agent::session::CAPABILITIES;
use lodestore_agent::socket;
use lodestore_format::crypto::{BLOB_TYPE_DATA, BlobId};
use lodestore_format::image::{ChunkRef, FullReason, ReadMode};
use lodestore_format::reader::Reader;
use lodestore_format::repo::Repository;
use lodestore_format::source::{SourceKey, decode};
use lodestore_format::store::LocalFsStore;
use lodestore_format::vm::{self, ConsumerRecord, FsFreeze, VmMode, VmSnapshot, load_vm_disk};
use lodestore_format::vm_binding::{BitmapState, RecordRead};
use lodestore_nbd::{Limits, MemExport, serve};
use lodestore_proto::agent::v1::agent_message::Body as AgentBody;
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

const STORAGE_CFG: &str = "dir: local\n\tpath /var/lib/vz\n\tcontent iso,backup\n\nlvmthin: local-lvm\n\tthinpool data\n\tvgname pve\n\tcontent images,rootdir\n\nlvmthin: fast\n\tthinpool fast\n\tvgname ssd\n\tcontent images\n\ndir: plain\n\tpath /srv\n\tcontent backup\n";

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

struct Export {
    pve: String,
    nbd: String,
    data: Vec<u8>,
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
            shutdown,
            _socket_dir: socket_dir,
        };
        lab.disk("scsi0", pattern(5 * MIB + 17, 1));
        lab.disk("scsi1", pattern(3 * MIB, 2));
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
        let (served, export_name) = (data.clone(), pve.clone());
        self.servers.push(tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (data, name) = (served.clone(), export_name.clone());
                tokio::spawn(async move {
                    let mut export = MemExport::new(data).with_name(&name);
                    let _ = serve(stream, &mut export, &Limits::default()).await;
                });
            }
        }));
        self.exports.push(Export {
            pve,
            nbd: format!(
                "{}/{VMID}.backup-access.{pid}//{VMID}-nbd.backup-access",
                self.run.path().display()
            ),
            data,
        });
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
            .map(|e| (e.pve.clone(), json!({"size": e.data.len()})))
            .collect();
        let volumes: serde_json::Map<String, Value> = self
            .exports
            .iter()
            .map(|e| {
                (
                    e.pve.clone(),
                    json!({"size": e.data.len(), "nbd-path": e.nbd}),
                )
            })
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
                policy_name: "vm".into(),
                source: Some(SourceSelector {
                    r#type: "proxmox-vm".into(),
                    vmids: vec![VMID],
                    ..Default::default()
                }),
                instance: Some(SourceInstance {
                    key: Lab::key(),
                    vmid: VMID,
                }),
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
        assert_eq!(info.size, export.data.len() as u64);
        let name = if info.name == "scsi0" {
            "scsi0"
        } else {
            "scsi1"
        };
        assert!(
            lab.disk_bytes(&id, name).await == export.data,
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
    assert!(lab.disk_bytes(&id, "tpmstate0").await == lab.exports[2].data);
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
