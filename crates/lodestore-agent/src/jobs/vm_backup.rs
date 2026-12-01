//! A backup of one Proxmox VE virtual machine (ADR 0009). The agent starts
//! vzdump with a job token, the Lodestore provider hands the disks over the
//! agent socket as NBD exports of the backup access, and the agent reads each
//! disk into an image of the snapshot. The steps around the commit are those
//! of the state machine [`VmRun`]; this module only executes its actions.

use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Read};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use lodestore_format::Error;
use lodestore_format::crypto::{BlobId, RepoId};
use lodestore_format::guest_config::{parse_boolean, parse_property};
use lodestore_format::image::IMAGE_CHUNK_SIZE;
use lodestore_format::index::hex32;
use lodestore_format::source::{MAX_META_VALUE_LEN, Meta, SourceKey, SourceType};
use lodestore_format::vm::{
    self, ConsumerRecord, DiskVerification, FsFreeze, MARKER_PREFIX, RECORD_DIR, RecordDisk,
    VmMeta, VmMode,
};
use lodestore_format::vm_binding::{
    BitmapState, CompareResult, ParentAnswer, ParentPurpose, RecordRead, VmBitmapMode, VmReadPlan,
    compare_clean,
};
use lodestore_format::vm_run::{
    DiskDone, DiskFacts, DiskFailure, JobVerdict, OpenInput, STORE_ORDINARY, STORE_VERIFY,
    VmAction, VmJob, VmRun, VolumeInput,
};
use lodestore_format::writer::{
    BackupOptions, BackupOutcome, BackupProgress, Deadline, PendingVm, VmBackup, VmDiskOutcome,
    VmDiskParent, Writer,
};
use lodestore_nbd::{Client, Limits, NbdSource, NbdUri};
use lodestore_proto::agent::v1::{JobEventLevel, JobFinished, JobOutcome, JobSpec};
use tokio::net::UnixStream;
use tokio::process::{Child, Command};
use tokio::sync::oneshot;

use super::ct_backup::{
    Output, PveJobs, Refused, SOCKET_ENV, VMIDS, parse_backup_mode, refuse, terminate,
};
use super::parent_table::{FetchedParent, FileTable, PARENT_TABLE_DEADLINE, ParentError};
use super::runner::{
    backup_error, gc_locks_gate, interrupted, open_writer_with, read_write_keys, record_progress,
    time_limit, written,
};
use super::throttle::Throttled;
use super::{JobCtx, distrusted, failed};
use crate::config::AgentSettings;
use crate::discovery::proxmox::{
    lookup_vm, node_storages, parse_guest_conf, parse_members, vm_disk_facts, vm_running,
};
use crate::discovery::{MAX_PVE_FILE_BYTES, open_nofollow, read_bounded};
use crate::pve::install::{marker_protocol, plugin_health};
use crate::pve::qmp::{NodeBitmaps, Qmp};
use crate::pve::socket::{BackupEvent, BackupSession, VmDevice, VmVolume};
use crate::pve::{MIN_VM_PROVIDER_PROTOCOL, TOKEN_ENV};
use lodestore_format::store::Store;

const POLL: Duration = Duration::from_millis(50);
const QMP_WAIT: Duration = Duration::from_secs(10);
const OUTPUT_SETTLE: Duration = Duration::from_millis(100);

/// The mode of a `backup mode: {mode}` line of vzdump's output; vzdump
/// reports `suspend` for containers only, so it is not a mode of a machine.
pub fn parse_vm_backup_mode(line: &str) -> Option<VmMode> {
    parse_backup_mode(line).and_then(|mode| VmMode::parse(mode.as_str()))
}

/// What the lines about the file system freeze say. A line this does not
/// know, and a configured guest agent that left no line, count as a failure:
/// the snapshot is then not claimed to be consistent.
pub fn parse_fs_freeze<S: AsRef<str>>(lines: &[S], agent_configured: bool) -> FsFreeze {
    let (mut issued, mut disabled, mut frozen, mut failure) = (false, false, false, false);
    for line in lines.iter().map(AsRef::as_ref) {
        if line.contains("unable to freeze guest fs") {
            failure = true;
        } else if line.contains("issuing guest-agent 'fs-freeze' command") {
            issued = true;
        } else if line.contains("skipping guest filesystem freeze - disabled in VM options") {
            disabled = true;
        } else if line.contains("skipping guest filesystem freeze - already frozen") {
            frozen = true;
        } else {
            failure = true;
        }
    }
    if failure {
        FsFreeze::Failed
    } else if issued || frozen {
        FsFreeze::Frozen
    } else if disabled {
        FsFreeze::Disabled
    } else if agent_configured {
        FsFreeze::Failed
    } else {
        FsFreeze::NoAgent
    }
}

/// A disk of the configuration of the VM, as far as fleecing and the order of
/// the disks need it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ConfDisk {
    name: String,
    /// The storage of the volume; none for a device of the host.
    storage: Option<String>,
    size: u64,
}

fn parse_size(text: &str) -> Option<u64> {
    let (digits, shift) = match text.as_bytes().last()? {
        b'K' => (&text[..text.len() - 1], 10),
        b'M' => (&text[..text.len() - 1], 20),
        b'G' => (&text[..text.len() - 1], 30),
        b'T' => (&text[..text.len() - 1], 40),
        _ => (text, 0),
    };
    digits.parse::<u64>().ok()?.checked_mul(1 << shift)
}

/// The disks vzdump backs up, in the order of the configuration, `efidisk0`
/// and `tpmstate0` last; the sections of snapshots are not the VM.
fn conf_disks(conf: &str) -> Vec<ConfDisk> {
    let mut disks: Vec<ConfDisk> = conf
        .lines()
        .take_while(|line| !line.starts_with('['))
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            if !vm::valid_disk_name(key) {
                return None;
            }
            let props = parse_property(value.trim(), Some("file"))?;
            let skipped = props.get("media").is_some_and(|m| m == "cdrom")
                || props.get("backup").and_then(|b| parse_boolean(b)) == Some(false);
            let file = props.get("file").filter(|f| *f != "none")?;
            (!skipped).then(|| ConfDisk {
                name: key.to_owned(),
                storage: file
                    .split_once(':')
                    .filter(|(s, _)| !s.is_empty() && !s.contains('/'))
                    .map(|(s, _)| s.to_owned()),
                size: props.get("size").and_then(|s| parse_size(s)).unwrap_or(0),
            })
        })
        .collect();
    disks.sort_by_key(|d| u8::from(d.name == "efidisk0") + 2 * u8::from(d.name == "tpmstate0"));
    disks
}

fn agent_configured(conf: &str) -> bool {
    conf.lines()
        .filter_map(|line| line.strip_prefix("agent:"))
        .next()
        .and_then(|value| parse_property(value.trim(), Some("enabled")))
        .and_then(|props| props.get("enabled").and_then(|v| parse_boolean(v)))
        .unwrap_or(false)
}

fn conf_value<'a>(conf: &'a str, key: &str) -> Option<&'a str> {
    conf.lines()
        .find_map(|line| line.strip_prefix(key)?.strip_prefix(':'))
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

fn fleecing_storage(
    configured: Option<&str>,
    disks: &[ConfDisk],
    storages: &[lodestore_proto::agent::v1::ProxmoxStorage],
) -> Result<String, Refused> {
    let hint = "Set pve.fleecing_storage in agent.yaml, for example with lodestore-agent pve install --fleecing-storage <storage>.";
    let usable = |id: &str| {
        storages
            .iter()
            .any(|s| s.id == id && s.content.iter().any(|c| c == "images"))
    };
    if let Some(id) = configured {
        return if usable(id) {
            Ok(id.to_owned())
        } else {
            Err(refuse(
                "vm_fleecing_storage",
                &format!(
                    "pve.fleecing_storage names {id}, which is not a storage of this node with the content type images. {hint}"
                ),
            ))
        };
    }
    let mut shared = disks.iter().map(|d| d.storage.as_deref());
    match shared.next() {
        Some(Some(first)) if shared.all(|s| s == Some(first)) && usable(first) => {
            Ok(first.to_owned())
        }
        _ => Err(refuse(
            "vm_fleecing_storage",
            &format!(
                "The disks of this VM are not all on one storage with the content type images, so there is no storage for fleecing. {hint}"
            ),
        )),
    }
}

struct Target {
    vmid: u32,
    key: SourceKey,
    conf: String,
    running: bool,
    fleecing: String,
    storages: Vec<lodestore_proto::agent::v1::ProxmoxStorage>,
    disks: Vec<ConfDisk>,
    uuid: String,
}

fn identity_changed(vmid: u32) -> Refused {
    refuse(
        "guest_identity_changed",
        &format!(
            "Virtual machine {vmid} is not the instance this job backs up: it was replaced or restored as another machine. No snapshot was written; the next scan records it as a new instance."
        ),
    )
}

/// The checks before vzdump starts: the job names a VM instance, the VM is on
/// this node, it is the instance the job names, the plugin of this node
/// speaks the protocol of machines and there is a storage for fleecing.
fn target(ctx: &JobCtx, pve: &PveJobs, spec: &JobSpec) -> Result<Target, Refused> {
    let invalid = |text: &str| refuse("source_invalid", text);
    let instance = spec
        .instance
        .as_ref()
        .ok_or_else(|| invalid("the job names no virtual machine instance"))?;
    let key = SourceKey::parse(&instance.key)
        .ok()
        .filter(|k| k.kind() == SourceType::ProxmoxVm)
        .ok_or_else(|| invalid("the job's instance key is not a proxmox-vm key"))?;
    let vmid = instance.vmid;
    if !VMIDS.contains(&vmid) {
        return Err(invalid("the job's VMID is not valid"));
    }
    let not_local = |text: String| refuse("guest_not_local", &text);
    let members = read_bounded(&pve.pve_root.join(".members"), MAX_PVE_FILE_BYTES)
        .map_err(|e| not_local(format!("this host is not a Proxmox VE node: .members: {e}")))?;
    let node = parse_members(&members).map_err(|e| not_local(e.0))?.node;
    let roots = pve.roots();
    let found = lookup_vm(&roots, &node, vmid)
        .map_err(|e| refuse("backup_failed", &e.0))?
        .ok_or_else(|| {
            not_local(format!(
                "Virtual machine {vmid} is not on this node ({node})."
            ))
        })?;
    let uuid = key
        .as_str()
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_owned();
    if found.uuid.as_deref() != Some(uuid.as_str()) {
        return Err(identity_changed(vmid));
    }
    if !plugin_health(&pve.pve_root, &pve.perl_root, &node).usable() {
        return Err(refuse(
            "guest_plugin_missing",
            &format!(
                "The Lodestore plugin on node {node} is missing or its files were changed: run lodestore-agent pve install on {node}."
            ),
        ));
    }
    if marker_protocol(&pve.pve_root, &node).is_none_or(|p| p < MIN_VM_PROVIDER_PROTOCOL) {
        return Err(refuse(
            "guest_plugin_outdated",
            &format!(
                "The Lodestore plugin on node {node} is too old to back up virtual machines: run lodestore-agent pve install on {node}."
            ),
        ));
    }
    let storages = node_storages(&roots, &node).map_err(|e| refuse("backup_failed", &e.0))?;
    if spec.vm_verify
        && !storages
            .iter()
            .any(|s| s.id == STORE_VERIFY && s.r#type == "lodestore")
    {
        return Err(refuse(
            "vm_verify_storage_missing",
            &format!(
                "The storage {STORE_VERIFY} is missing from the storage configuration of node {node}, so the verification read of virtual machine {vmid} cannot run: run lodestore-agent pve install on {node}."
            ),
        ));
    }
    let disks = conf_disks(&found.text);
    let settings = AgentSettings::load(ctx.paths());
    let fleecing = fleecing_storage(settings.pve.fleecing_storage.as_deref(), &disks, &storages)?;
    Ok(Target {
        vmid,
        key,
        running: vm_running(&pve.run_root, vmid),
        conf: found.text,
        fleecing,
        storages,
        disks,
        uuid,
    })
}

const COMMAND_WAIT: Duration = Duration::from_secs(30);
const METADATA_LIMIT: f64 = 90.0;

/// Runs `program` without a shell and returns what it prints.
pub(super) async fn command_output(program: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    let output = tokio::time::timeout(COMMAND_WAIT, output)
        .await
        .map_err(|_| format!("{} did not answer in time", program.display()))?
        .map_err(|e| format!("{}: {e}", program.display()))?;
    if !output.status.success() {
        return Err(format!("{} failed ({})", program.display(), output.status));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// The type, `total` and `available` KiB `pvesm status` shows for an active storage.
pub(super) fn parse_pvesm_status<'t>(text: &'t str, storage: &str) -> Option<(&'t str, u64, u64)> {
    text.lines().find_map(|line| {
        let cols: Vec<&str> = line.split_whitespace().collect();
        (cols.len() >= 6 && cols[0] == storage && cols[2] == "active")
            .then(|| Some((cols[1], cols[3].parse().ok()?, cols[5].parse().ok()?)))
            .flatten()
    })
}

/// The `vgname` and `thinpool` of the `lvmthin` section `id` of `storage.cfg`.
fn lvmthin_pool(text: &str, id: &str) -> Option<(String, String)> {
    let mut section = false;
    let (mut vg, mut pool) = (None, None);
    for line in text.lines() {
        if line.starts_with([' ', '\t']) {
            if section {
                let line = line.trim();
                match line.split_once(char::is_whitespace) {
                    Some(("vgname", v)) => vg = Some(v.trim().to_owned()),
                    Some(("thinpool", v)) => pool = Some(v.trim().to_owned()),
                    _ => {}
                }
            }
        } else if !line.trim().is_empty() && !line.starts_with('#') {
            section = line
                .split_once(':')
                .is_some_and(|(kind, name)| kind.trim() == "lvmthin" && name.trim() == id);
        }
    }
    Some((vg?, pool?))
}

fn gib(kib: u64) -> String {
    format!("{} GiB", kib >> 20)
}

/// The room fleecing has on its storage: at least the larger of 10 % of the
/// storage and the size of the disks must be free, and the metadata of a thin
/// pool must not be nearly full. Checked before vzdump starts, so that a
/// backup never fills a pool the other guests of the node live on.
async fn fleecing_space(pve: &PveJobs, target: &Target) -> Result<(), Refused> {
    let storage = target.fleecing.as_str();
    let hint = "Free space on it or name another storage with pve.fleecing_storage in agent.yaml (lodestore-agent pve install --fleecing-storage <storage>).";
    let unreadable = |why: String| {
        refuse(
            "vm_fleecing_storage",
            &format!("Cannot read the state of the fleecing storage {storage}: {why}"),
        )
    };
    let status = command_output(&pve.commands.pvesm, &["status", "--storage", storage])
        .await
        .map_err(unreadable)?;
    let (_, total, available) = parse_pvesm_status(&status, storage).ok_or_else(|| {
        unreadable("the storage is not active or its status cannot be read".into())
    })?;
    let disks: u64 = target.disks.iter().map(|d| d.size).sum();
    let needed = (total / 10).max(disks >> 10);
    if available < needed {
        return Err(refuse(
            "vm_fleecing_no_space",
            &format!(
                "The fleecing storage {storage} has {} free, and a backup of VM {} needs {}: the larger of 10 % of the storage and the size of the disks. {hint}",
                gib(available),
                target.vmid,
                gib(needed),
            ),
        ));
    }
    let kind = target
        .storages
        .iter()
        .find(|s| s.id == storage)
        .map(|s| s.r#type.as_str());
    if kind == Some("lvmthin") {
        let cfg = read_bounded(&pve.pve_root.join("storage.cfg"), MAX_PVE_FILE_BYTES)
            .map_err(|e| unreadable(e.to_string()))?;
        let (vg, pool) = lvmthin_pool(&String::from_utf8_lossy(&cfg), storage)
            .ok_or_else(|| unreadable("storage.cfg names no volume group or thin pool".into()))?;
        let lv = format!("{vg}/{pool}");
        let out = command_output(
            &pve.commands.lvs,
            &["--noheadings", "-o", "metadata_percent", &lv],
        )
        .await
        .map_err(unreadable)?;
        let used: f64 = out
            .trim()
            .parse()
            .map_err(|_| unreadable("the metadata usage of the thin pool cannot be read".into()))?;
        if used > METADATA_LIMIT {
            return Err(refuse(
                "vm_fleecing_no_space",
                &format!(
                    "The metadata of the thin pool {lv} of the fleecing storage {storage} is {used:.0} % used. {hint}"
                ),
            ));
        }
    }
    Ok(())
}

/// What `record_path` of a machine holds and whether it could be read.
pub fn read_record(pve_root: &Path, vmid: u32) -> (Option<Vec<u8>>, RecordRead) {
    let path = pve_root.join(vm::record_path(vmid));
    let mut bytes = Vec::new();
    let read = open_nofollow(&path).and_then(|f| {
        f.take(vm::MAX_RECORD_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
    });
    match read {
        Ok(_) => match ConsumerRecord::parse(&bytes) {
            Ok(record) => (Some(bytes), RecordRead::Found(record)),
            Err(_) => (Some(bytes), RecordRead::Unreadable),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => (None, RecordRead::Missing),
        Err(_) => (None, RecordRead::Unreadable),
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RecordWriteError {
    #[error("the record changed since the job read it")]
    Changed,
    #[error("cannot write the record: {0}")]
    Io(#[source] io::Error),
}

/// Writes the record unless the file no longer holds `expected`; the lock of
/// vzdump on the VM keeps another job from writing it between the check and
/// the rename. The file is written aside and renamed, as pmxcfs wants it.
pub fn write_record(
    pve_root: &Path,
    vmid: u32,
    expected: Option<&[u8]>,
    record: &ConsumerRecord,
) -> Result<(), RecordWriteError> {
    if read_record(pve_root, vmid).0.as_deref() != expected {
        return Err(RecordWriteError::Changed);
    }
    let dir = pve_root.join(RECORD_DIR);
    std::fs::create_dir_all(&dir).map_err(RecordWriteError::Io)?;
    let (path, tmp) = (
        dir.join(format!("{vmid}.json")),
        dir.join(format!(".{vmid}.json.tmp")),
    );
    std::fs::write(&tmp, record.encode()).map_err(RecordWriteError::Io)?;
    std::fs::rename(&tmp, &path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        RecordWriteError::Io(e)
    })
}

/// What the monitor showed on the node of the main bitmap of a disk, in the
/// terms of the decision.
pub fn bitmap_facts(nodes: &NodeBitmaps, record: &RecordRead) -> BitmapState {
    let has = |name: &str| nodes.markers.iter().any(|m| m == name);
    let (marker_for_record, pending_marker) = match record {
        RecordRead::Found(r) => (
            has(&vm::marker_name(&r.snapshot)),
            r.pending
                .as_ref()
                .is_some_and(|p| has(&vm::pending_marker_name(&p.snapshot))),
        ),
        _ => (false, false),
    };
    BitmapState::Seen {
        main: nodes.main.is_some(),
        recording: nodes
            .main
            .is_some_and(|m| m.recording && !m.busy && !m.unusable),
        consumer_markers: nodes
            .markers
            .iter()
            .filter(|m| m.starts_with(MARKER_PREFIX))
            .count() as u32,
        marker_for_record,
        pending_marker,
    }
}

pub(super) async fn run(ctx: &JobCtx, spec: &JobSpec, deadline: Deadline) -> JobFinished {
    let Some(pve) = ctx.pve() else {
        return failed(
            "source_invalid",
            "this agent is not set up for Proxmox VE virtual machines",
        );
    };
    let checked = match target(ctx, pve, spec) {
        Ok(target) => fleecing_space(pve, &target).await.map(|()| target),
        Err(refused) => Err(refused),
    };
    let mut finished = match checked {
        Ok(target) => backup(ctx, pve, spec, target, deadline).await,
        Err(refused) => *refused,
    };
    if !finished.error_code.is_empty()
        && let Some(instance) = &spec.instance
    {
        finished
            .error_detail
            .insert("vmid".into(), instance.vmid.to_string());
    }
    finished
}

async fn backup(
    ctx: &JobCtx,
    pve: &PveJobs,
    spec: &JobSpec,
    target: Target,
    deadline: Deadline,
) -> JobFinished {
    let keys = match read_write_keys(ctx.paths()) {
        Ok(keys) => keys,
        Err(e) => return failed("repository_unavailable", &e),
    };
    let repository: RepoId = keys.repo_id;
    distrusted::record_or_warn(ctx.paths(), &spec.distrusted_shards);
    let rate = spec.limits.as_ref().map(|l| l.upload_rate_bps);
    ctx.progress_cell()
        .upload_limit
        .store(rate.unwrap_or(0), Ordering::Relaxed);
    let uploaded = std::sync::Arc::clone(&ctx.progress_cell().bytes_stored);
    let writer = match open_writer_with(ctx.paths(), keys, rate, uploaded).await {
        Ok(writer) => writer,
        Err(e) => return failed("repository_unavailable", &e),
    };
    if let Some(refused) = gc_locks_gate(writer.gc_locks_denied(), spec.gc_locks_required) {
        return refused;
    }

    let (record_bytes, record) = read_record(&pve.pve_root, target.vmid);
    let job = VmJob {
        id: ctx.job_id().to_owned(),
        key: target.key.clone(),
        repository,
        policy: spec.policy_name.clone(),
        storage: STORE_ORDINARY.to_owned(),
        verification: spec.vm_verify,
    };
    let (mut run, fetch) = VmRun::start(job, record_bytes, record.clone());
    let dir = ParentDir::new(ctx.paths(), ctx.job_id());
    let not_asked = || FetchedParent {
        answer: ParentAnswer::NotAsked,
        files: BTreeMap::new(),
    };
    let fetched = match (&fetch.parent, &record) {
        (Some((snapshot, _)), RecordRead::Found(r)) => {
            let at = (snapshot, ParentPurpose::Parent);
            match fetch_parent(ctx, pve, (&dir.0, &r.disks), at, deadline).await {
                Ok(fetched) => fetched,
                Err(stopped) => return *stopped,
            }
        }
        _ => not_asked(),
    };
    let verified = match (&fetch.verification, &record) {
        (Some((snapshot, _)), RecordRead::Found(r)) => {
            let at = (snapshot, ParentPurpose::Verification);
            let disks = r.pending.iter().flat_map(|p| p.disks.iter());
            let disks: Vec<RecordDisk> = disks.cloned().collect();
            match fetch_parent(ctx, pve, (&dir.verification(), &disks), at, deadline).await {
                Ok(fetched) => fetched,
                Err(stopped) => return *stopped,
            }
        }
        _ => not_asked(),
    };
    let storeid = run.parents(fetched.answer, verified.answer);

    let (token, session) = pve.sessions.register_backup(target.vmid);
    let mut command = Command::new(&pve.commands.vzdump);
    command
        .arg(target.vmid.to_string())
        .args(["--storage", storeid, "--mode", "snapshot"])
        .arg("--fleecing")
        .arg(format!("enabled=1,storage={}", target.fleecing))
        .args(["--remove", "0", "--protected", "0"])
        .env(TOKEN_ENV, token.expose())
        .env(SOCKET_ENV, &pve.socket)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) => {
            return failed(
                "vzdump_failed",
                &format!("cannot start {}: {e}", pve.commands.vzdump.display()),
            );
        }
    };
    let Some(pid) = child.id() else {
        return failed("vzdump_failed", "vzdump exited at once");
    };
    pve.sessions.set_spawned_pid(&token, pid);
    let output = Output::watch(ctx, &mut child, &token, "vzdump_output");
    Job {
        ctx,
        spec,
        pve,
        target,
        deadline,
        writer,
        session,
        child,
        pid,
        output,
        run,
        record,
        parents: fetched.files,
        verification_files: verified.files,
        main_name: format!("snapshot-access:{STORE_ORDINARY}"),
        nodes: BTreeMap::new(),
        running_at_open: false,
        marked: Vec::new(),
        payload: None,
        order: Vec::new(),
        disks: Vec::new(),
        pending: None,
        outcome: None,
        size: 0,
        fs_freeze: FsFreeze::NoAgent,
        refused: None,
    }
    .drive()
    .await
}

/// The directory of the parent tables of one job; it goes with the job.
struct ParentDir(PathBuf);

impl ParentDir {
    const STALE: Duration = Duration::from_secs(24 * 3600);

    fn new(paths: &crate::Paths, job_id: &str) -> ParentDir {
        let root = paths.state_dir.join("vm-parent");
        let dir = root.join(job_id);
        let _ = std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&root);
        if let Ok(entries) = std::fs::read_dir(&root) {
            for entry in entries.flatten() {
                let old = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age > Self::STALE);
                if old || entry.path() == dir {
                    let _ = std::fs::remove_dir_all(entry.path());
                }
            }
        }
        let _ = std::fs::DirBuilder::new().mode(0o700).create(&dir);
        ParentDir(dir)
    }

    fn verification(&self) -> PathBuf {
        self.0.join("verification")
    }
}

impl Drop for ParentDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Asks the server for the tables of the parent the record names. Anything
/// but tables the record vouches for is an answer that sends every disk to a
/// full read; a server that breaks the rules of the stream is reported as an
/// error. `Err` is a stop of the job while it waited.
async fn fetch_parent(
    ctx: &JobCtx,
    pve: &PveJobs,
    (dir, expected): (&Path, &[RecordDisk]),
    (snapshot, purpose): (&BlobId, ParentPurpose),
    deadline: Deadline,
) -> Result<FetchedParent, Box<JobFinished>> {
    let flag = ctx.cancel_flag();
    let work = tokio::time::timeout(
        PARENT_TABLE_DEADLINE,
        pve.parent_tables
            .fetch(ctx.job_id(), snapshot, expected, purpose, dir),
    );
    let stopped = async {
        while !flag.load(Ordering::Relaxed) && !deadline.expired() {
            tokio::time::sleep(POLL).await;
        }
    };
    let result = tokio::select! {
        result = work => result,
        () = stopped => {
            return Err(Box::new(if flag.load(Ordering::Relaxed) {
                interrupted(ctx)
            } else {
                time_limit(deadline.limit().as_secs())
            }));
        }
    };
    let unusable = |level: JobEventLevel, kind: &str, text: &str| {
        ctx.event(level, kind, b"", "", text);
        FetchedParent {
            answer: ParentAnswer::Unavailable,
            files: BTreeMap::new(),
        }
    };
    Ok(match result {
        Ok(Ok(fetched)) => {
            if let ParentAnswer::Ok { disks } = &fetched.answer {
                for (name, got) in disks {
                    if expected
                        .iter()
                        .any(|d| d.name == *name && d.table != got.digest)
                    {
                        ctx.event(
                            JobEventLevel::Error,
                            "parent_table_digest_mismatch",
                            b"",
                            "",
                            &format!(
                                "disk {name}: the table the server sent for snapshot {} is not the one this agent recorded; the disk is not trusted",
                                hex32(snapshot)
                            ),
                        );
                    }
                }
            }
            fetched
        }
        Ok(Err(ParentError::Malformed(text))) => unusable(
            JobEventLevel::Error,
            "parent_table_malformed",
            &format!(
                "the parent tables of snapshot {} are refused: {text}",
                hex32(snapshot)
            ),
        ),
        Ok(Err(ParentError::Unavailable(text))) => unusable(
            JobEventLevel::Warning,
            "parent_table_unavailable",
            &format!(
                "the parent tables of snapshot {} are not available: {text}",
                hex32(snapshot)
            ),
        ),
        Err(_) => unusable(
            JobEventLevel::Warning,
            "parent_table_unavailable",
            "the server did not send the parent tables in time",
        ),
    })
}

enum Wake {
    Event(Option<BackupEvent>),
    Exited(io::Result<ExitStatus>),
    Stop,
}

/// What the provider handed over with `backup_vm`.
struct Payload {
    config: String,
    firewall: Option<String>,
}

/// Where the answer to the provider goes.
enum Reply {
    Data(Option<oneshot::Sender<Result<(), String>>>),
    Finish(Option<oneshot::Sender<Result<u64, String>>>, u64),
}

impl Reply {
    fn ok(&mut self) {
        match self {
            Reply::Data(tx) => drop(tx.take().map(|tx| tx.send(Ok(())))),
            Reply::Finish(tx, size) => drop(tx.take().map(|tx| tx.send(Ok(*size)))),
        }
    }

    fn error(&mut self, text: &str) {
        match self {
            Reply::Data(tx) => drop(tx.take().map(|tx| tx.send(Err(text.to_owned())))),
            Reply::Finish(tx, _) => drop(tx.take().map(|tx| tx.send(Err(text.to_owned())))),
        }
    }
}

struct Job<'a> {
    ctx: &'a JobCtx,
    spec: &'a JobSpec,
    pve: &'a PveJobs,
    target: Target,
    deadline: Deadline,
    writer: Writer<Throttled<Store>>,
    session: BackupSession,
    child: Child,
    pid: u32,
    output: Output,
    run: VmRun,
    record: RecordRead,
    /// The files of the chunk tables of the parent, by canonical disk name.
    parents: BTreeMap<String, PathBuf>,
    /// The same for the verification read the record names.
    verification_files: BTreeMap<String, PathBuf>,
    /// `snapshot-access:lodestore`, the bitmap PVE keeps for the ordinary storage; a verification
    /// read looks for the nodes of it too, because the markers it sets belong there.
    main_name: String,
    /// The monitor node that holds the main bitmap of each disk, as seen
    /// before backup access put a filter above it.
    nodes: BTreeMap<String, String>,
    /// QEMU ran when the provider asked for the modes, under the lock of
    /// vzdump; the VM may have started since the checks before vzdump.
    running_at_open: bool,
    /// The disks with a bitmap and the node of it, `None` where the monitor
    /// could not say.
    marked: Vec<(String, Option<String>)>,
    payload: Option<Payload>,
    /// The disks in the order of the configuration.
    order: Vec<String>,
    disks: Vec<(String, VmDiskOutcome)>,
    pending: Option<PendingVm>,
    outcome: Option<BackupOutcome>,
    size: u64,
    fs_freeze: FsFreeze,
    refused: Option<JobFinished>,
}

impl Job<'_> {
    fn stop_requested(&self) -> bool {
        self.ctx.cancel_flag().load(Ordering::Relaxed) || self.deadline.expired()
    }

    async fn next(&mut self, events_open: bool) -> Wake {
        let flag = self.ctx.cancel_flag();
        let deadline = self.deadline;
        tokio::select! {
            event = self.session.events.recv(), if events_open => Wake::Event(event),
            status = self.child.wait() => Wake::Exited(status),
            () = async {
                while !flag.load(Ordering::Relaxed) && !deadline.expired() {
                    tokio::time::sleep(POLL).await;
                }
            } => Wake::Stop,
        }
    }

    fn refuse(&mut self, f: JobFinished) {
        self.refused.get_or_insert(f);
    }

    async fn drive(mut self) -> JobFinished {
        let mut events_open = true;
        let status = loop {
            match self.next(events_open).await {
                Wake::Event(Some(BackupEvent::VmOpen {
                    storeid,
                    devices,
                    reply,
                    ..
                })) => match self.open(&storeid, &devices).await {
                    Ok(answers) => drop(reply.send(Ok(answers))),
                    Err(f) => {
                        let _ = reply.send(Err(f.error_message.clone()));
                        self.refuse(*f);
                    }
                },
                Wake::Event(Some(BackupEvent::VmData {
                    config,
                    firewall,
                    volumes,
                    reply,
                })) => {
                    self.data(config, firewall, volumes, reply).await;
                    if self.stop_requested() {
                        return self.stop().await;
                    }
                }
                Wake::Event(Some(BackupEvent::Finish {
                    success,
                    error,
                    reply,
                })) => self.finish(success, error, reply).await,
                Wake::Event(Some(BackupEvent::Open { reply, .. })) => {
                    let f = refuse(
                        "vzdump_failed",
                        "a container call came to a virtual machine",
                    );
                    let _ = reply.send(Err(f.error_message.clone()));
                    self.refuse(*f);
                }
                Wake::Event(Some(BackupEvent::Data { reply, .. })) => {
                    let f = refuse(
                        "vzdump_failed",
                        "a container call came to a virtual machine",
                    );
                    let _ = reply.send(Err(f.error_message.clone()));
                    self.refuse(*f);
                }
                Wake::Event(Some(BackupEvent::Aborted)) => {
                    self.pending = None;
                    self.disks.clear();
                }
                Wake::Event(None) => events_open = false,
                Wake::Exited(status) => break status,
                Wake::Stop => return self.stop().await,
            }
        };
        let tail = self.output.finish().await;
        if let Some(refused) = self.refused.take() {
            return refused;
        }
        let vzdump_ok = status.as_ref().is_ok_and(ExitStatus::success);
        match (self.run.exit(vzdump_ok), self.outcome.take()) {
            (JobVerdict::Succeeded, Some(outcome)) => self.finished(&outcome, None),
            (JobVerdict::Warnings(code), Some(outcome)) => self.finished(&outcome, Some(code)),
            (JobVerdict::Warnings(code) | JobVerdict::Failed(code), _) => match status {
                Ok(status) => failed(
                    "vzdump_failed",
                    &format!("vzdump failed ({status}), no snapshot was written ({code}): {tail}"),
                ),
                Err(e) => failed("vzdump_failed", &format!("waiting for vzdump: {e}")),
            },
            (JobVerdict::Succeeded, None) => failed("vm_not_committed", "no snapshot was written"),
        }
    }

    /// The result of a job that wrote its snapshot; `late` is the warning of
    /// vzdump failing after the commit.
    fn finished(&self, outcome: &BackupOutcome, late: Option<&str>) -> JobFinished {
        let mut finished = written(self.ctx, outcome);
        if let Some(parent) = self.run.disk_infos().iter().find_map(|d| match d.plan {
            VmReadPlan::Incremental { parent } => Some(parent),
            _ => None,
        }) {
            finished.parent_id = hex32(&parent);
        }
        let mut warn = |kind: &str, text: &str| {
            self.ctx.event(JobEventLevel::Warning, kind, b"", "", text);
            finished.warnings_total += 1;
            finished.outcome = JobOutcome::Warnings as i32;
        };
        if let Some(code) = late {
            warn(
                code,
                "vzdump reported a failure after the snapshot was written; the snapshot is complete",
            );
        }
        if self.fs_freeze == FsFreeze::Failed {
            warn(
                "vm_fs_freeze_failed",
                "The guest file systems could not be frozen; the snapshot is crash-consistent.",
            );
        }
        finished
    }

    async fn stop(mut self) -> JobFinished {
        let actions = self.run.abandon();
        self.exec(actions, &mut Reply::Data(None)).await;
        terminate(&mut self.child, self.pid).await;
        self.output.finish().await;
        if !self.ctx.cancel_flag().load(Ordering::Relaxed) && self.deadline.expired() {
            time_limit(self.deadline.limit().as_secs())
        } else {
            interrupted(self.ctx)
        }
    }

    async fn qmp(&self) -> Result<Qmp, String> {
        Qmp::connect(
            &self.pve.run_root,
            self.target.vmid,
            Instant::now() + QMP_WAIT,
        )
        .await
        .map_err(|e| e.to_string())
    }

    /// `backup_vm_query_incremental`: what the monitor and the record say of
    /// each disk, and the answer of the decision. The connection to the
    /// monitor is closed before the answer, as PVE sets up backup access
    /// right after it.
    async fn open(
        &mut self,
        storeid: &str,
        devices: &[VmDevice],
    ) -> Result<BTreeMap<String, String>, Refused> {
        let mut facts: BTreeMap<String, DiskFacts> = BTreeMap::new();
        let mut qmp = None;
        self.running_at_open = vm_running(&self.pve.run_root, self.target.vmid);
        if self.running_at_open {
            let roots = self.pve.roots();
            let (vmid, conf) = (self.target.vmid, self.target.conf.clone());
            let shares = tokio::task::spawn_blocking(move || vm_disk_facts(&roots, vmid, &conf))
                .await
                .unwrap_or_default();
            qmp = self.qmp().await.ok();
            for device in devices {
                let bitmap = match qmp.as_mut() {
                    Some(qmp) => match qmp.bitmap_state(&device.pve, &self.main_name).await {
                        Ok(nodes) => {
                            self.nodes.insert(device.device.clone(), nodes.node.clone());
                            bitmap_facts(&nodes, &self.record)
                        }
                        Err(_) => BitmapState::Unreadable,
                    },
                    None => BitmapState::Unreadable,
                };
                facts.insert(
                    device.device.clone(),
                    DiskFacts {
                        shared: shares.get(&device.device).is_none_or(|s| s.shared),
                        bitmap,
                    },
                );
            }
        }
        let record_now = read_record(&self.pve.pve_root, self.target.vmid).0;
        let input = OpenInput {
            storeid: storeid.to_owned(),
            devices: devices.iter().map(|d| (d.pve.clone(), d.size)).collect(),
            record_now,
            vm_running: self.target.running && self.running_at_open,
            disks: facts,
        };
        let answers = self.run.open(input).map_err(|refusal| {
            refuse(
                "vm_refused",
                &format!("the provider's request was refused ({})", refusal.code()),
            )
        })?;
        self.forget_markers(&mut qmp, self.run.recreated()).await?;
        drop(qmp);
        Ok(answers
            .into_iter()
            .map(|(disk, answer)| (disk, answer.to_owned()))
            .collect())
    }

    /// Proxmox VE drops the main bitmap of a disk it is told `new` for, or
    /// finds none to `use`, and starts another one. No marker may outlive the
    /// bitmap it vouched for, so every marker of `disks` goes: those answered
    /// `new` before PVE sets the access up, those PVE replaced on its own
    /// before they are read. The next run of such a disk reads in full until
    /// some run commits. Where the markers of a recorded disk cannot be
    /// removed the job stops, because a record and a marker would vouch for a
    /// bitmap that no longer holds the changes since the parent.
    async fn forget_markers(
        &self,
        qmp: &mut Option<Qmp>,
        disks: Vec<String>,
    ) -> Result<(), Refused> {
        if !self.running_at_open {
            return Ok(());
        }
        let recorded: Vec<&str> = match &self.record {
            RecordRead::Found(r) => r.disks.iter().map(|d| d.name.as_str()).collect(),
            _ => Vec::new(),
        };
        let stop = |disk: &str, why: &str| {
            refuse(
                "vm_marker_failed",
                &format!(
                    "The markers of disk {disk} could not be removed before Proxmox VE starts a new bitmap ({why}). No snapshot was written."
                ),
            )
        };
        for disk in disks {
            match (self.nodes.get(&disk), qmp.as_mut()) {
                (Some(node), Some(qmp)) => qmp
                    .drop_markers(node, &[])
                    .await
                    .map_err(|e| stop(&disk, &e.to_string()))?,
                _ if recorded.contains(&disk.as_str()) => {
                    return Err(stop(&disk, "the monitor did not show its bitmap node"));
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// `backup_vm`: reads every disk through its export and answers when the
    /// last one is uploaded.
    async fn data(
        &mut self,
        config: Vec<u8>,
        firewall: Option<Vec<u8>>,
        volumes: Vec<VmVolume>,
        reply: oneshot::Sender<Result<(), String>>,
    ) {
        let mut reply = Reply::Data(Some(reply));
        let text = |bytes: Vec<u8>| String::from_utf8(bytes).ok();
        let Some(config) = text(config) else {
            reply.error("the configuration is not UTF-8");
            self.refuse(failed(
                "source_invalid",
                "the VM configuration is not UTF-8",
            ));
            return;
        };
        let firewall = match firewall.map(text) {
            Some(None) => {
                reply.error("the firewall configuration is not UTF-8");
                self.refuse(failed(
                    "source_invalid",
                    "the VM firewall configuration is not UTF-8",
                ));
                return;
            }
            Some(Some(fw)) => Some(fw),
            None => None,
        };
        let stop_mode = self
            .output
            .mode()
            .await
            .and_then(|m| VmMode::parse(m.as_str()))
            == Some(VmMode::Stop);
        let inputs = volumes
            .iter()
            .map(|v| VolumeInput {
                device: v.pve.clone(),
                bitmap_mode: Some(v.bitmap_mode),
                size: v.size,
            })
            .collect();
        let mut plans = match self.run.data(inputs, stop_mode) {
            Ok(plans) => plans,
            Err(refusal) => {
                reply.error(refusal.code());
                self.refuse(failed(
                    "vm_refused",
                    &format!("the provider's request was refused ({})", refusal.code()),
                ));
                return;
            }
        };
        let replaced = self.run.recreated_anyway();
        if let Some(first) = replaced.first().cloned() {
            let mut qmp = self.qmp().await.ok();
            if let Err(stopped) = self.forget_markers(&mut qmp, replaced).await {
                self.refuse(*stopped);
                let actions = self.run.disk_failed(&first, DiskFailure::Read);
                self.exec(actions, &mut reply).await;
                return;
            }
        }
        let order: Vec<String> = conf_disks(&config).into_iter().map(|d| d.name).collect();
        let position = |name: &str| order.iter().position(|n| n == name).unwrap_or(usize::MAX);
        plans.sort_by_key(|(name, _)| {
            (
                u8::from(name == "efidisk0") + 2 * u8::from(name == "tpmstate0"),
                position(name),
            )
        });
        self.order = plans.iter().map(|(name, _)| name.clone()).collect();
        let verification = self.spec.vm_verify;
        self.marked = volumes
            .iter()
            .filter(|v| {
                if verification {
                    v.device != "tpmstate0"
                } else {
                    v.bitmap_mode != VmBitmapMode::None
                }
            })
            .map(|v| (v.pve.clone(), self.nodes.get(&v.device).cloned()))
            .collect();
        if let Some((name, VmReadPlan::FailRestart(reason))) = plans
            .iter()
            .find(|(_, plan)| matches!(plan, VmReadPlan::FailRestart(_)))
        {
            self.refuse(failed(
                "vm_incremental_failed",
                &format!(
                    "disk {name}: Proxmox VE reuses a bitmap this backup cannot read an increment from ({}); the next backup reads the disk in full",
                    reason.as_str()
                ),
            ));
            let actions = self.run.disk_failed(name, DiskFailure::Read);
            self.exec(actions, &mut reply).await;
            return;
        }
        for (name, plan) in plans {
            let Some(volume) = volumes.iter().find(|v| v.device == name) else {
                continue;
            };
            match self.read_disk(&name, volume, plan).await {
                Ok(outcome) => {
                    let compare = self.compare(&name, &outcome);
                    let done = DiskDone {
                        digest: outcome.digest,
                        incremental: matches!(plan, VmReadPlan::Incremental { .. }),
                        compare,
                    };
                    self.disks.push((name.clone(), outcome));
                    if let Some(actions) = self.run.disk_done(&name, done) {
                        self.exec(actions, &mut reply).await;
                        return;
                    }
                }
                Err(failure) => {
                    let (failure, finished) = *failure;
                    self.refuse(finished);
                    let actions = self.run.disk_failed(&name, failure);
                    self.exec(actions, &mut reply).await;
                    self.disks.clear();
                    return;
                }
            }
        }
        self.payload = Some(Payload { config, firewall });
        reply.ok();
    }

    /// Compares the verification read the record names with the chunks this increment took from
    /// the consumer as unchanged. `None` where there is nothing to compare or the tables cannot be
    /// read: the state machine then records the disk as inconclusive.
    fn compare(&self, name: &str, outcome: &VmDiskOutcome) -> Option<CompareResult> {
        if !self.run.compare_wanted(name) {
            return None;
        }
        let (verification, parent) = (self.verification_files.get(name)?, self.parents.get(name)?);
        let result = FileTable::open(verification)
            .and_then(|f| Ok((f, FileTable::open(parent)?)))
            .map_err(|e| e.to_string())
            .and_then(|(mut f, mut x)| {
                compare_clean(&mut f, &mut x, &outcome.clean).map_err(|e| e.to_string())
            });
        match &result {
            Ok(CompareResult::Mismatch {
                first,
                count,
                checked,
                ..
            }) => self.ctx.event(
                JobEventLevel::Error,
                "vm_verification_mismatch",
                b"",
                "",
                &format!(
                    "disk {name}: {count} of the {checked} chunks the increment took as unchanged differ from the full read; writes went around the dirty bitmap. First chunks: {first:?}"
                ),
            ),
            Ok(CompareResult::Partial { checked, total }) => self.ctx.event(
                JobEventLevel::Info,
                "vm_verification_partial",
                b"",
                "",
                &format!(
                    "disk {name}: only {checked} of {total} chunks were unchanged since the consumer and could be compared with the full read"
                ),
            ),
            Err(e) => self.ctx.event(
                JobEventLevel::Warning,
                "vm_verification_unreadable",
                b"",
                "",
                &format!("disk {name}: the verification read could not be compared: {e}"),
            ),
            Ok(_) => {}
        }
        result.ok()
    }

    /// Reads one disk through its export: in full, or only the dirty parts of
    /// a reused one on top of the table of the parent. An increment that
    /// fails leaves a reason in the record through the state machine, so that
    /// the next run does not fail the same way.
    async fn read_disk(
        &mut self,
        name: &str,
        volume: &VmVolume,
        plan: VmReadPlan,
    ) -> Result<VmDiskOutcome, Box<(DiskFailure, JobFinished)>> {
        let incremental = matches!(plan, VmReadPlan::Incremental { .. });
        let broken = |what: String| {
            let code = if incremental {
                "vm_incremental_failed"
            } else {
                "backup_failed"
            };
            Box::new((
                DiskFailure::Read,
                failed(code, &format!("disk {name}: {what}")),
            ))
        };
        let (parent, reason, mut table) = match plan {
            VmReadPlan::Full(reason) => (None, Some(reason), None),
            VmReadPlan::Incremental { parent } => {
                let path = self
                    .parents
                    .get(name)
                    .ok_or_else(|| broken("the table of the parent is missing".into()))?;
                let size = match &self.record {
                    RecordRead::Found(r) => r.disks.iter().find(|d| d.name == name),
                    _ => None,
                }
                .map(|d| d.size)
                .ok_or_else(|| broken("the record names no size of the disk".into()))?;
                let table = FileTable::open(path)
                    .map_err(|e| broken(e.to_string()))?
                    .with_disk_size(size);
                (Some(parent), None, Some(table))
            }
            VmReadPlan::FailRestart(_) => {
                return Err(broken("the disk cannot be read as the plan says".into()));
            }
        };
        let mut source = if incremental {
            let bitmap = volume
                .bitmap_name
                .as_deref()
                .ok_or_else(|| broken("the export names no bitmap".into()))?;
            let stream = tokio::time::timeout(QMP_WAIT, UnixStream::connect(&volume.nbd_path))
                .await
                .map_err(|_| broken("the export did not answer in time".into()))?
                .map_err(|e| broken(e.to_string()))?;
            let client =
                Client::handshake_dirty_only(stream, &volume.pve, bitmap, Limits::default())
                    .await
                    .map_err(|e| broken(e.to_string()))?;
            NbdSource::dirty_only(client)
        } else {
            let uri = NbdUri {
                socket: volume.nbd_path.clone(),
                export: volume.pve.clone(),
            };
            let client = Client::connect(&uri, &[], Limits::default())
                .await
                .map_err(|e| broken(e.to_string()))?;
            NbdSource::new(client)
        }
        .trim_after_read(true);
        let ctx = self.ctx;
        let cell = ctx.progress_cell();
        let progress = move |p: &BackupProgress| record_progress(&cell, p);
        let options = BackupOptions {
            agent_id: Some(ctx.agent_id().as_bytes().to_vec()),
            cancel: ctx.cancel_flag(),
            deadline: Some(self.deadline),
            ..Default::default()
        };
        let parent = parent
            .zip(table.as_mut())
            .map(|(snapshot_id, table)| VmDiskParent { snapshot_id, table });
        let outcome = self
            .writer
            .vm_disk(name, &mut source, parent, reason, options, &progress)
            .await;
        let _ = source.into_client().disconnect().await;
        outcome.map_err(|e| {
            let (failure, code) = match &e {
                Error::PartialChunk { .. } => (DiskFailure::PartialChunk, "vm_partial_chunk"),
                Error::InvalidInput(_) if incremental => {
                    (DiskFailure::ParentChunkMissing, "vm_incremental_failed")
                }
                _ if incremental => (DiskFailure::Read, "vm_incremental_failed"),
                _ => (DiskFailure::Read, "backup_failed"),
            };
            let finished = match e {
                Error::Interrupted | Error::DeadlineExceeded { .. } => backup_error(ctx, e),
                e => failed(code, &format!("disk {name}: {e}")),
            };
            Box::new((failure, finished))
        })
    }

    /// The snapshot of the machine, prepared and sealed so that its id can be
    /// named by what is written around the commit.
    async fn seal(&mut self) -> Option<BlobId> {
        let payload = self.payload.take()?;
        let mut disks: Vec<VmDiskOutcome> = Vec::new();
        for name in std::mem::take(&mut self.order) {
            let at = self.disks.iter().position(|(n, _)| *n == name)?;
            disks.push(self.disks.swap_remove(at).1);
        }
        self.disks.clear();
        let infos = self.run.disk_infos();
        for disk in &mut disks {
            let Some((result, snapshot)) = infos
                .iter()
                .find(|i| i.name == disk.info.name)
                .and_then(|i| Some((i.verification.as_ref()?, i.verification_snapshot?)))
            else {
                continue;
            };
            let total = disk.info.size.div_ceil(IMAGE_CHUNK_SIZE);
            let (checked, total) = match result {
                CompareResult::Inconclusive => (0, total),
                compared => compared.coverage(),
            };
            disk.info.verification = Some(DiskVerification {
                result: result.result(),
                snapshot,
                checked,
                total,
            });
        }
        self.output_settle().await;
        let freeze = self.output.freeze_lines();
        let mode = self
            .output
            .mode()
            .await
            .and_then(|m| VmMode::parse(m.as_str()));
        let Some(mode) = mode else {
            self.refuse(failed(
                "vm_mode_unknown",
                "vzdump did not report a backup mode of snapshot or stop. No snapshot was written.",
            ));
            return None;
        };
        self.fs_freeze = if mode == VmMode::Stop {
            FsFreeze::Stopped
        } else {
            parse_fs_freeze(&freeze, agent_configured(&self.target.conf))
        };
        let meta = VmMeta {
            mode,
            fs_freeze: self.fs_freeze,
            vm_uuid: Some(self.target.uuid.clone()),
            vmgenid: conf_value(&self.target.conf, "vmgenid")
                .filter(|v| v.len() <= 64)
                .map(str::to_owned),
        };
        let mut source_meta = Meta::from([("vmid".to_owned(), self.target.vmid.to_string())]);
        if let Some(name) = parse_guest_conf(&payload.config)
            .name
            .filter(|n| n.len() <= MAX_META_VALUE_LEN)
        {
            source_meta.insert("name".into(), name);
        }
        let ctx = self.ctx;
        let cell = ctx.progress_cell();
        let progress = move |p: &BackupProgress| record_progress(&cell, p);
        let options = BackupOptions {
            tags: self.spec.tags.clone(),
            agent_id: Some(ctx.agent_id().as_bytes().to_vec()),
            cancel: ctx.cancel_flag(),
            deadline: Some(self.deadline),
            ..Default::default()
        };
        let vm = VmBackup {
            key: self.target.key.clone(),
            meta,
            source_meta,
            config: payload.config,
            firewall: payload.firewall,
        };
        let sealed = async {
            let mut pending = self.writer.backup_vm(vm, disks, options, &progress).await?;
            let id = pending.seal(&mut self.writer)?;
            Ok::<_, lodestore_format::Error>((pending, id))
        }
        .await;
        match sealed {
            Ok((pending, id)) => {
                self.size = pending.stats().bytes_total;
                self.pending = Some(pending);
                Some(id)
            }
            Err(e) => {
                let finished = backup_error(self.ctx, e);
                self.refuse(finished);
                None
            }
        }
    }

    /// vzdump prints the freeze lines before it calls the provider, but the
    /// reader of its output may still be a moment behind.
    async fn output_settle(&self) {
        tokio::time::sleep(OUTPUT_SETTLE).await;
    }

    async fn finish(
        &mut self,
        success: bool,
        error: Option<String>,
        reply: oneshot::Sender<Result<u64, String>>,
    ) {
        if !success {
            let text = error.unwrap_or_else(|| "the backup failed".into());
            self.refuse(failed("vzdump_failed", &format!("vzdump: {text}")));
            let actions = self.run.finish(false, None, None);
            let mut reply = Reply::Finish(Some(reply), 0);
            self.exec(actions, &mut reply).await;
            return;
        }
        let snapshot = self.seal().await;
        let record_now = read_record(&self.pve.pve_root, self.target.vmid).0;
        let actions = self.run.finish(true, snapshot, record_now);
        let mut reply = Reply::Finish(Some(reply), self.size);
        self.exec(actions, &mut reply).await;
    }

    /// Executes the actions in order. A failed one is reported to the
    /// machine, which says what replaces the rest.
    async fn exec(&mut self, actions: Vec<VmAction>, reply: &mut Reply) {
        let mut queue: VecDeque<VmAction> = actions.into();
        while let Some(action) = queue.pop_front() {
            if let Err(text) = self.step(&action, reply).await {
                self.report_failure(&action, &text);
                queue = self.run.failed(&action).into();
            }
        }
    }

    fn report_failure(&mut self, action: &VmAction, text: &str) {
        let (level, kind) = match action {
            VmAction::AddMarkers { .. }
            | VmAction::AddPendingMarkers { .. }
            | VmAction::DropMarkers { .. } => (JobEventLevel::Warning, "vm_marker_failed"),
            VmAction::WriteRecord { .. } => (JobEventLevel::Error, "vm_consumer_record_failed"),
            _ => (JobEventLevel::Error, "vm_commit_failed"),
        };
        self.ctx.event(level, kind, b"", "", text);
        if matches!(action, VmAction::WriteRecord { .. }) && self.pending.is_none() {
            self.refuse(failed(
                "vm_consumer_record_failed",
                &format!("The snapshot was written but the consumer record was not: {text}"),
            ));
        }
    }

    async fn step(&mut self, action: &VmAction, reply: &mut Reply) -> Result<(), String> {
        match action {
            VmAction::Commit => {
                let pending = self
                    .pending
                    .take()
                    .ok_or("there is no snapshot to commit")?;
                match pending.commit(&mut self.writer).await {
                    Ok(outcome) => {
                        self.outcome = Some(outcome);
                        Ok(())
                    }
                    Err(e) => {
                        let text = e.to_string();
                        let finished = backup_error(self.ctx, e);
                        self.refuse(finished);
                        Err(text)
                    }
                }
            }
            VmAction::AddMarkers { snapshot } => self.add_markers(&vm::marker_name(snapshot)).await,
            VmAction::AddPendingMarkers { snapshot } => {
                self.add_markers(&vm::pending_marker_name(snapshot)).await
            }
            VmAction::WriteRecord { expected, record } => write_record(
                &self.pve.pve_root,
                self.target.vmid,
                expected.as_deref(),
                record,
            )
            .map_err(|e| e.to_string()),
            VmAction::DropMarkers { keep } => {
                let keep = vm::marker_name(keep);
                let nodes = self.marker_nodes()?;
                if nodes.is_empty() {
                    return Ok(());
                }
                let mut qmp = self.qmp().await?;
                for node in nodes {
                    qmp.drop_markers(&node, &[&keep])
                        .await
                        .map_err(|e| e.to_string())?;
                }
                Ok(())
            }
            VmAction::ReplyOk => {
                reply.ok();
                Ok(())
            }
            VmAction::ReplyError => {
                reply.error("the backup was not committed");
                Ok(())
            }
            VmAction::Discard => {
                self.pending = None;
                self.disks.clear();
                Ok(())
            }
        }
    }

    /// The nodes that hold the main bitmaps; a machine that was not running
    /// has none, and a disk whose node is unknown makes the marker fail.
    fn marker_nodes(&self) -> Result<Vec<String>, String> {
        if !self.target.running {
            return Ok(Vec::new());
        }
        self.marked
            .iter()
            .map(|(disk, node)| {
                node.clone()
                    .ok_or_else(|| format!("the monitor did not show the bitmap node of {disk}"))
            })
            .collect()
    }

    async fn add_markers(&mut self, marker: &str) -> Result<(), String> {
        let nodes = self.marker_nodes()?;
        if nodes.is_empty() {
            return Ok(());
        }
        let mut qmp = self.qmp().await?;
        for node in nodes {
            qmp.add_marker(&node, &self.main_name, marker)
                .await
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_mode_lines() {
        assert_eq!(
            parse_vm_backup_mode("INFO: backup mode: snapshot"),
            Some(VmMode::Snapshot)
        );
        assert_eq!(
            parse_vm_backup_mode("INFO: backup mode: stop\n"),
            Some(VmMode::Stop)
        );
        assert_eq!(parse_vm_backup_mode("INFO: backup mode: suspend"), None);
        assert_eq!(parse_vm_backup_mode("INFO: backup mode: snapshotx"), None);
        assert_eq!(parse_vm_backup_mode("backup mode: stop"), None);
    }

    #[test]
    fn fs_freeze_lines() {
        let issued = "INFO: issuing guest-agent 'fs-freeze' command";
        let failure = "ERROR: unable to freeze guest fs - got timeout";
        let disabled = "INFO: skipping guest filesystem freeze - disabled in VM options";
        let not_running =
            "INFO: skipping guest filesystem freeze - agent configured but not running?";
        let frozen = "INFO: skipping guest filesystem freeze - already frozen";
        for (lines, agent, want) in [
            (vec![issued], true, FsFreeze::Frozen),
            (vec![issued, failure], true, FsFreeze::Failed),
            (vec![disabled], true, FsFreeze::Disabled),
            (vec![not_running], true, FsFreeze::Failed),
            (vec![frozen], true, FsFreeze::Frozen),
            (vec![], false, FsFreeze::NoAgent),
            (vec![], true, FsFreeze::Failed),
            (vec!["INFO: freeze the world"], true, FsFreeze::Failed),
            (vec!["INFO: freeze the world"], false, FsFreeze::Failed),
        ] {
            assert_eq!(parse_fs_freeze(&lines, agent), want, "{lines:?} {agent}");
        }
    }

    #[test]
    fn disks_of_the_configuration() {
        let conf = "agent: 1\nscsi1: local-lvm:vm-1-disk-1,size=2G\nefidisk0: local-lvm:vm-1-disk-0,size=4M\nscsi0: local-lvm:vm-1-disk-2,size=32G\nide2: local:iso/x.iso,media=cdrom\nsata0: local-lvm:vm-1-disk-3,backup=0,size=1G\ntpmstate0: local-lvm:vm-1-disk-4,size=4M\nvirtio0: /dev/sdb\n#scsi9: x:y\n";
        let disks = conf_disks(conf);
        let names: Vec<&str> = disks.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(
            names,
            ["scsi1", "scsi0", "virtio0", "efidisk0", "tpmstate0"]
        );
        assert_eq!(disks[1].size, 32 << 30);
        assert_eq!(disks[1].storage.as_deref(), Some("local-lvm"));
        assert_eq!(disks[2].storage, None);
        assert!(agent_configured(conf));
        assert!(!agent_configured("agent: enabled=0\n"));
        assert!(agent_configured("agent: enabled=1,fstrim_cloned_disks=1\n"));
        assert!(!agent_configured("name: x\n"));
    }

    #[test]
    fn disks_of_snapshots_are_not_the_vm() {
        let conf = "scsi0: local-lvm:vm-1-disk-0,size=8G\n\n[before]\nscsi0: other:vm-1-disk-0,size=8G\nscsi1: nfs:vm-1-disk-1,size=1G\n";
        let disks = conf_disks(conf);
        assert_eq!(
            disks,
            [ConfDisk {
                name: "scsi0".into(),
                storage: Some("local-lvm".into()),
                size: 8 << 30,
            }]
        );
    }
}
