//! A restore of a Proxmox VE virtual machine as a new VM (ADR 0009). The agent
//! checks the target, restores the snapshot's `/config` into a restore folder,
//! filters the configuration, receives the table of every disk, and only then
//! starts `qm create --archive`. The Lodestore provider hands Proxmox VE the
//! filtered configuration and, for each disk, a `/dev/nbdN` the agent serves
//! from the bucket; the agent attaches and detaches that device itself.
//! The agent never starts the VM, sets it to start on boot or adds it to HA.
//!
//! A replace (`GuestTarget.in_place`) is `qm create --force` on a VM the user
//! confirmed, only where the agent's own `restore.allow_guest_in_place` is set.
//! Proxmox VE frees the replaced slots of the target before it copies a byte,
//! so every refusal, the checks of the storages included, comes before `qm`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::io::{self, Read};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use lodestore_format::crypto::RepoId;
use lodestore_format::ct::config_lines;
use lodestore_format::guest_config::{
    FilterVmInput, NodeStorage, VmFiltered, VmStorage, filter_vm, parse_boolean, parse_mountpoint,
};
use lodestore_format::restore_table::{RECORD_LEN, chunk_count, decode_record, table_bytes};
use lodestore_format::vm::{
    CONFIG_FILE, DISKS_FILE, FIREWALL_FILE, MAX_VM_CONFIG_BYTES, MAX_VM_DISKS_FILE_BYTES,
    decode_disks,
};
use lodestore_nbd::{Limits, serve_async};
use lodestore_proto::agent::v1::{
    ConfigLine, DroppedConfigKey, GuestRestoreResult, GuestTarget, JobEventLevel, JobFinished,
    JobOutcome, ProxmoxStorage, RestoreSpec,
};
use rustix::fs::{FileType, Mode, OFlags, openat};
use tokio::net::{UnixListener, UnixStream};
use tokio::process::{Child, Command};
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::JobCtx;
use super::ct_backup::{Output, PveJobs, Refused, SOCKET_ENV, TERM_WAIT, VMIDS, refuse};
use super::ct_restore::{Guest, Staging, differences, identity_flag, staging_base, target_changed};
use super::fetch::PackFetcher;
use super::image_plan::{
    IMAGE_READ_DEADLINE, ImageExport, ImagePlanSource, ImageTable, REPLACE_READ_DEADLINE,
    TableError, fetch_table_with,
};
use super::restore::{PlanSource, Prepared, RestoreOptions, execute_prepared, repo_keys, stopped};
use super::vm_backup::{command_output, parse_pvesm_status};
use crate::config::AgentSettings;
use crate::discovery::proxmox::{
    ScanRoots, VmTargetFacts, bridges, node_storages, parse_members, vm_target_facts, vmid_used,
};
use crate::discovery::{MAX_PVE_FILE_BYTES, read_bounded};
use crate::pve::install::{PluginHealth, marker_protocol, plugin_health};
use crate::pve::nbd::{NbdAttach, NbdError, RECORD_FILE, SOCKET_FILE};
use crate::pve::socket::{VmRestoreEvent, VmRestoreSession};
use crate::pve::{MIN_VM_RESTORE_PROVIDER_PROTOCOL, STORAGE_ID, TOKEN_ENV};

const TABLES_DIR: &str = "tables";
const SECTOR: u64 = 512;
const POLL: Duration = Duration::from_millis(50);
/// Proxmox VE allocates a cloud-init disk of this size.
const CLOUDINIT_BYTES: u64 = 4 << 20;

/// How long one read of a volume may take. A replace has Proxmox VE free the
/// replaced disks before it copies, so it waits out a storage that stalls;
/// a new VM loses nothing and fails soon.
#[derive(Debug, Clone, Copy)]
pub struct ReadDeadlines {
    pub new_vm: Duration,
    pub replace: Duration,
}

impl Default for ReadDeadlines {
    fn default() -> Self {
        ReadDeadlines {
            new_vm: IMAGE_READ_DEADLINE,
            replace: REPLACE_READ_DEADLINE,
        }
    }
}

/// What a virtual machine restore needs besides what container jobs need.
pub struct VmRestoreEnv {
    /// `qm`.
    pub qm: PathBuf,
    /// Connects a served disk to a `/dev/nbdN`.
    pub nbd: Arc<dyn NbdAttach>,
    /// The folder with one subfolder per restore job: its socket and the
    /// record of its device.
    pub run_root: PathBuf,
    pub read_deadlines: ReadDeadlines,
}

pub async fn run<P: PlanSource, I: ImagePlanSource, F: PackFetcher>(
    ctx: &JobCtx,
    spec: &RestoreSpec,
    guest: &GuestTarget,
    plan: &mut P,
    images: &mut I,
    fetch: &F,
    options: &RestoreOptions,
) -> JobFinished {
    let mut finished = match (ctx.pve(), ctx.vm_restore()) {
        (Some(pve), Some(env)) => {
            match restore(ctx, pve, env, spec, guest, plan, images, fetch, options).await {
                Ok(done) | Err(done) => *done,
            }
        }
        _ => *refuse(
            "restore_failed",
            "this agent is not set up for Proxmox VE virtual machines",
        ),
    };
    if !finished.error_code.is_empty() {
        finished
            .error_detail
            .insert("vmid".into(), guest.vmid.to_string());
    }
    finished
}

struct Checked {
    node: String,
    roots: ScanRoots,
    storages: Vec<ProxmoxStorage>,
    /// The VM a replace overwrites, as the agent read it in `check`.
    target: Option<VmTargetFacts>,
}

#[allow(clippy::too_many_arguments)]
async fn restore<P: PlanSource, I: ImagePlanSource, F: PackFetcher>(
    ctx: &JobCtx,
    pve: &PveJobs,
    env: &VmRestoreEnv,
    spec: &RestoreSpec,
    guest: &GuestTarget,
    plan: &mut P,
    images: &mut I,
    fetch: &F,
    options: &RestoreOptions,
) -> Result<Box<JobFinished>, Refused> {
    let settings = AgentSettings::load(ctx.paths()).restore;
    let checked = check(ctx, pve, env, spec, guest, settings.allow_guest_in_place)?;
    let base = staging_base(&settings.guest_staging_dir(ctx.paths()), &pve.pve_root)
        .map_err(|why| refuse("restore_staging_invalid", &why))?;
    let staging = Staging::create(&base).map_err(|e| {
        refuse(
            "restore_staging_invalid",
            &format!("cannot create a restore folder in {}: {e}", base.display()),
        )
    })?;
    let prepared = Prepared::staging(spec, staging.data.clone(), options.space_reserve)
        .map_err(|a| refuse(a.code, &a.message))?;
    let mut finished = execute_prepared(ctx, &prepared, plan, fetch, options).await;
    let ok = [JobOutcome::Succeeded, JobOutcome::Warnings]
        .iter()
        .any(|o| *o as i32 == finished.outcome);
    if !ok {
        return Err(Box::new(finished));
    }
    if finished.errors_total > 0 {
        let mut refused = refuse(
            "restore_incomplete",
            &format!(
                "{} entries of the snapshot could not be restored into the restore folder. VM {} was not restored.",
                finished.errors_total, guest.vmid
            ),
        );
        refused.errors_total = finished.errors_total;
        refused.warnings_total = finished.warnings_total;
        refused.restore = finished.restore.take();
        return Err(refused);
    }

    let filtered = filter(guest, &checked, &staging.data)?;
    let mismatch = match &checked.target {
        Some(facts) => identity_flag(guest, &filtered.text, &facts.into())?,
        None => false,
    };
    let tables = tables(ctx, &staging, &filtered, images, options).await?;
    let data = match &checked.target {
        Some(facts) => {
            let data = data_bytes(&tables)?;
            allocation(pve, &checked.node, facts, &filtered, &data).await?;
            data
        }
        None => BTreeMap::new(),
    };
    let report = hand_over(
        ctx, pve, env, spec, guest, &checked, &staging, &filtered, mismatch, tables, &data, fetch,
    )
    .await?;
    finished.restore.get_or_insert_with(Default::default).guest = Some(report);
    Ok(Box::new(finished))
}

/// The checks before anything is written: the target is on this node, the
/// VMID is free (or the VM to replace may be replaced), the plugin of this
/// node speaks the restore protocol and a device can be attached.
fn check(
    ctx: &JobCtx,
    pve: &PveJobs,
    env: &VmRestoreEnv,
    spec: &RestoreSpec,
    guest: &GuestTarget,
    allow_replace: bool,
) -> Result<Checked, Refused> {
    if !spec.destination.is_empty() || spec.in_place {
        return Err(refuse(
            "restore_failed",
            "the restore spec is invalid: a virtual machine restore has no destination",
        ));
    }
    if guest.in_place && !allow_replace {
        return Err(refuse(
            "guest_in_place_disabled",
            "Replacing virtual machines is turned off on this node; set restore.allow_guest_in_place: true in agent.yaml.",
        ));
    }
    let vmid = guest.vmid;
    if !VMIDS.contains(&vmid) {
        return Err(refuse(
            "restore_failed",
            "the restore spec is invalid: the VMID is out of range",
        ));
    }
    let not_local = |text: String| refuse("guest_not_local", &text);
    let members = read_bounded(&pve.pve_root.join(".members"), MAX_PVE_FILE_BYTES)
        .map_err(|e| not_local(format!("this host is not a Proxmox VE node: .members: {e}")))?;
    let node = parse_members(&members).map_err(|e| not_local(e.0))?.node;
    if guest.node != node {
        return Err(not_local(format!(
            "The restore is for node {}, this is node {node}.",
            guest.node
        )));
    }
    if !plugin_health(&pve.pve_root, &pve.perl_root, &node).usable() {
        return Err(refuse(
            "guest_plugin_missing",
            &format!(
                "The Lodestore plugin on node {node} is missing or its files were changed: run lodestore-agent pve install on {node}."
            ),
        ));
    }
    let current = plugin_health(&pve.pve_root, &pve.perl_root, &node) == PluginHealth::Ok;
    if !current
        && marker_protocol(&pve.pve_root, &node)
            .is_none_or(|p| p < MIN_VM_RESTORE_PROVIDER_PROTOCOL)
    {
        return Err(refuse(
            "guest_plugin_outdated",
            &format!(
                "The Lodestore plugin on node {node} is too old to restore virtual machines: run lodestore-agent pve install on {node}."
            ),
        ));
    }
    let roots = pve.roots();
    let scan_failed = |e: crate::discovery::ScanFailed| refuse("restore_failed", &e.0);
    let conf = pve
        .pve_root
        .join("nodes")
        .join(&node)
        .join("qemu-server")
        .join(format!("{vmid}.conf"));
    let target = if guest.in_place {
        let facts = vm_target_facts(&roots, &ctx.paths().source_ids(), vmid)
            .map_err(scan_failed)?
            .ok_or_else(|| {
                refuse(
                    "guest_not_found",
                    &format!("VM {vmid} is not on node {node}."),
                )
            })?;
        confirmed(guest, &facts)?;
        Some(facts)
    } else if vmid_used(&roots, vmid).map_err(scan_failed)? || conf.exists() {
        return Err(refuse(
            "restore_vmid_taken",
            &format!("VMID {vmid} is taken."),
        ));
    } else {
        None
    };
    env.nbd
        .check()
        .map_err(|e| refuse(e.code(), &e.to_string()))?;
    let storages = node_storages(&roots, &node).map_err(scan_failed)?;
    Ok(Checked {
        node,
        roots,
        storages,
        target,
    })
}

/// The VM to replace is the one the user confirmed, and it may be replaced:
/// the agent does not stop it, HA would start it right after the restore, and
/// a snapshot or a template has disks the confirmation does not show.
fn confirmed(guest: &GuestTarget, facts: &VmTargetFacts) -> Result<(), Refused> {
    let vmid = facts.vmid;
    let expected = guest
        .expected
        .as_ref()
        .ok_or_else(|| target_changed(Guest::Vm, vmid, "the restore names no expected VM"))?;
    let changed = differences(&facts.into(), expected);
    if !changed.is_empty() {
        return Err(target_changed(
            Guest::Vm,
            vmid,
            &format!("changed: {}", changed.join(", ")),
        ));
    }
    let name = &facts.name;
    if facts.has_snapshots {
        return Err(refuse(
            "guest_target_has_snapshots",
            &format!(
                "VM {vmid} · {name} has snapshots, and replacing it would delete them. Remove its snapshots in Proxmox or restore as a new VM."
            ),
        ));
    }
    if config_lines(&facts.config).any(|(k, v)| k == "template" && parse_boolean(v) == Some(true)) {
        return Err(refuse(
            "guest_target_template",
            &format!(
                "VM {vmid} · {name} is a template. Linked clones may use its disks, so it cannot be replaced."
            ),
        ));
    }
    if let Some((_, lock)) = config_lines(&facts.config).find(|(k, _)| *k == "lock") {
        let then = if lock.trim() == "create" {
            format!(
                "A restore into it did not finish: check the VM, run qm unlock {vmid}, then try again."
            )
        } else {
            "Wait for the task that holds the lock to finish, then try again.".to_string()
        };
        return Err(refuse(
            "guest_target_locked",
            &format!("VM {vmid} · {name} is locked ({lock}) in Proxmox. {then}"),
        ));
    }
    if facts.running {
        return Err(refuse(
            "guest_running",
            &format!("VM {vmid} · {name} is running. Stop it in Proxmox, then try again."),
        ));
    }
    if facts.ha_managed {
        return Err(refuse(
            "guest_ha_managed",
            &format!(
                "VM {vmid} · {name} is managed by HA. Remove it from HA in Proxmox, then try again."
            ),
        ));
    }
    Ok(())
}

fn bytes_gib(bytes: u64) -> String {
    format!("{:.1} GiB", bytes as f64 / f64::from(1u32 << 30))
}

/// The storage of a volume id `{storage}:{name}`, and the name.
fn volume_parts(volume: &str) -> Option<(&str, &str)> {
    volume
        .split_once(':')
        .filter(|(storage, _)| !storage.is_empty())
}

/// What Proxmox VE does after `qm create --force` freed the replaced slots of
/// the target: it allocates the volumes of the snapshot. When that is bound to
/// fail the slots are already gone, so the agent refuses before `qm`:
/// the volume `vm-{vmid}-cloudinit` the target keeps outside a replaced slot
/// (Proxmox VE gives the new cloud-init disk that fixed name), a storage that
/// is not active, and a storage with less room than the new volumes need.
///
/// A thick storage (`thin_storage`) allocates the whole size of a disk and
/// gets back the whole size of the replaced ones (the disks of the filter and
/// its cloud-init slot, the set Proxmox VE frees, `$virtdev_hash`). On a thin
/// one the copy writes the data of the snapshot (its chunks that are not
/// holes), and the size of a replaced disk says nothing about the room it
/// frees, so none is counted. What is not known beforehand stays a risk the
/// confirmation names: `saferemove` that returns room late, a storage that
/// fills during the copy.
async fn allocation(
    pve: &PveJobs,
    node: &str,
    facts: &VmTargetFacts,
    filtered: &VmFiltered,
    data: &BTreeMap<String, u64>,
) -> Result<(), Refused> {
    let vmid = facts.vmid;
    let invalid = |text: String| refuse("restore_storage_invalid", &text);
    let replaced: BTreeSet<&str> = filtered
        .disks
        .iter()
        .map(|d| d.name.as_str())
        .chain(filtered.cloudinit.iter().map(|(slot, _)| slot.as_str()))
        .collect();
    // The whole size and the data of the new volumes on each storage.
    let mut need: BTreeMap<&str, (u64, u64)> = BTreeMap::new();
    for d in &filtered.disks {
        let n = need.entry(d.storage.as_str()).or_default();
        n.0 += d.size;
        n.1 += data.get(&d.device).copied().unwrap_or(d.size);
    }
    if let Some((_, text)) = &filtered.cloudinit
        && let Some((storage, _)) = volume_parts(text)
    {
        let n = need.entry(storage).or_default();
        n.0 += CLOUDINIT_BYTES;
        n.1 += CLOUDINIT_BYTES;
        let fixed = format!("vm-{vmid}-cloudinit");
        let own_folder = format!("{vmid}/");
        for (key, value) in &facts.volumes {
            if replaced.contains(key.as_str()) {
                continue;
            }
            let Some(mount) = parse_mountpoint(key, value) else {
                continue;
            };
            let Some((s, name)) = volume_parts(&mount.volume) else {
                continue;
            };
            let name = name.strip_prefix(&own_folder).unwrap_or(name);
            if s == storage && (name == fixed || name.starts_with(&format!("{fixed}."))) {
                return Err(invalid(format!(
                    "Storage {storage} already holds {fixed} for VM {vmid} in {key}, and Proxmox VE would name the new cloud-init disk the same. Remove that disk in Proxmox, then try again."
                )));
            }
        }
    }
    let mut freed: BTreeMap<String, u64> = BTreeMap::new();
    for (key, value) in &facts.volumes {
        if !replaced.contains(key.as_str()) {
            continue;
        }
        if let Some(mount) = parse_mountpoint(key, value)
            && let Some((storage, _)) = volume_parts(&mount.volume)
        {
            *freed.entry(storage.to_owned()).or_default() += mount.size_bytes.unwrap_or(0);
        }
    }
    let cfg = read_bounded(&pve.pve_root.join("storage.cfg"), MAX_PVE_FILE_BYTES)
        .map_err(|e| invalid(format!("Cannot read storage.cfg on node {node}: {e}")))?;
    let cfg = String::from_utf8_lossy(&cfg);
    for (storage, (whole, written)) in need {
        let thin = thin_storage(&cfg, storage).ok_or_else(|| {
            invalid(format!(
                "Storage {storage} is not in storage.cfg on node {node}."
            ))
        })?;
        let status = command_output(&pve.commands.pvesm, &["status", "--storage", storage])
            .await
            .map_err(|why| {
                invalid(format!(
                    "Cannot read the state of storage {storage} on node {node}: {why}"
                ))
            })?;
        let Some((kind, _, available)) = parse_pvesm_status(&status, storage) else {
            return Err(invalid(format!(
                "Storage {storage} is not active on node {node}. Make it active in Proxmox, then try again."
            )));
        };
        let free = available.saturating_mul(1024);
        if !thin {
            let freed = freed.get(storage).copied().unwrap_or(0);
            let left = whole.saturating_sub(freed);
            if free < left {
                return Err(invalid(format!(
                    "Storage {storage} has {} free, and restoring VM {vmid} needs {} there ({} of new disks minus {} that Proxmox VE frees from the replaced ones). Free space on it or choose another storage.",
                    bytes_gib(free),
                    bytes_gib(left),
                    bytes_gib(whole),
                    bytes_gib(freed),
                )));
            }
        } else if free < written {
            return Err(invalid(format!(
                "Storage {storage} has {} free, and restoring VM {vmid} needs {} there for the data of the new disks. Storage {storage} is {kind}, where the size of a replaced disk says nothing about the room it frees, so the replaced disks are not counted. Free space on it or choose another storage.",
                bytes_gib(free),
                bytes_gib(written),
            )));
        }
    }
    Ok(())
}

/// Whether a new volume on storage `id` takes only the room of its data, by
/// its sections of `storage.cfg` (all of them must say so); `None` without
/// one. A ZFS volume is thin only with `sparse`; a file storage only without
/// `preallocation falloc` or `full` (the filter writes raw or qcow2, where
/// `metadata` allocates no data). Any other type is taken as thick.
fn thin_storage(cfg: &str, id: &str) -> Option<bool> {
    struct Section<'a> {
        kind: &'a str,
        sparse: bool,
        preallocation: Option<&'a str>,
    }
    fn thin(s: &Section) -> bool {
        match s.kind {
            "lvmthin" | "rbd" => true,
            "zfspool" | "zfs" => s.sparse,
            "dir" | "nfs" | "cifs" | "btrfs" | "glusterfs" => s
                .preallocation
                .is_none_or(|p| matches!(p, "off" | "metadata")),
            _ => false,
        }
    }
    let mut verdict = None;
    let mut open: Option<Section> = None;
    let mut close = |s: Option<Section>| {
        if let Some(s) = s {
            verdict = Some(verdict.unwrap_or(true) && thin(&s));
        }
    };
    for line in cfg.lines() {
        if line.starts_with([' ', '\t']) {
            if let Some(s) = open.as_mut() {
                let line = line.trim();
                let (key, value) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
                let value = value.trim();
                match key {
                    // A boolean without a value is true in a section config.
                    "sparse" => s.sparse = value.is_empty() || parse_boolean(value) == Some(true),
                    "preallocation" => s.preallocation = Some(value),
                    _ => {}
                }
            }
        } else if !line.trim().is_empty() && !line.starts_with('#') {
            close(open.take());
            open = line
                .split_once(':')
                .filter(|(_, name)| name.trim() == id)
                .map(|(kind, _)| Section {
                    kind: kind.trim(),
                    sparse: false,
                    preallocation: None,
                });
        }
    }
    close(open);
    verdict
}

/// The bytes of each disk that are not holes, by its device name: what the
/// copy writes to a thin storage.
fn data_bytes(tables: &BTreeMap<String, (PathBuf, u64)>) -> Result<BTreeMap<String, u64>, Refused> {
    let mut out = BTreeMap::new();
    for (device, (path, size)) in tables {
        let unreadable = |e: &dyn std::fmt::Display| {
            refuse(
                "restore_failed",
                &format!("cannot read the table of {device}: {e}"),
            )
        };
        let mut file = io::BufReader::new(std::fs::File::open(path).map_err(|e| unreadable(&e))?);
        let mut record = [0u8; RECORD_LEN];
        let mut bytes = 0u64;
        for _ in 0..chunk_count(*size) {
            file.read_exact(&mut record).map_err(|e| unreadable(&e))?;
            let entry = decode_record(&record).map_err(|e| unreadable(&e))?;
            if entry.id.is_some() {
                bytes += u64::from(entry.ulen);
            }
        }
        out.insert(device.clone(), bytes);
    }
    Ok(out)
}

/// Right before `qm` starts: the VM to replace is still the one the user
/// confirmed, with the configuration the filter read, still stopped and
/// outside HA, and the storages are still able to take its new volumes.
async fn recheck_target(
    ctx: &JobCtx,
    pve: &PveJobs,
    guest: &GuestTarget,
    checked: &Checked,
    filtered: &VmFiltered,
    data: &BTreeMap<String, u64>,
) -> Result<(), Refused> {
    let Some(before) = &checked.target else {
        return Ok(());
    };
    let vmid = guest.vmid;
    let now = vm_target_facts(&checked.roots, &ctx.paths().source_ids(), vmid)
        .map_err(|e| refuse("restore_failed", &e.0))?
        .ok_or_else(|| target_changed(Guest::Vm, vmid, "it is gone"))?;
    confirmed(guest, &now)?;
    if now.config != before.config {
        return Err(target_changed(Guest::Vm, vmid, "its configuration changed"));
    }
    allocation(pve, &checked.node, &now, filtered, data).await
}

/// `config/qemu-server.conf`, `config/qemu-server.fw` and `config/disks` of the restored snapshot, none
/// of them reached through a symlink, then the filter of D-13.
fn filter(guest: &GuestTarget, checked: &Checked, data: &Path) -> Result<VmFiltered, Refused> {
    let (config, firewall, disks) = staged_config(data)?;
    let disks = decode_disks(&disks).map_err(|e| {
        refuse(
            "restore_config_invalid",
            &format!("the disk list of the snapshot: {e}"),
        )
    })?;
    let mut cut = false;
    let bridges: BTreeSet<String> = bridges(&checked.roots, &mut cut).into_iter().collect();
    let nodes: Vec<NodeStorage> = checked
        .storages
        .iter()
        .map(|s| NodeStorage {
            id: &s.id,
            images: s.content.iter().any(|c| c == "images"),
            iso: s.content.iter().any(|c| c == "iso"),
        })
        .collect();
    let storage = if guest.storage.is_empty() {
        VmStorage::Original {
            fallback: Some(guest.fallback_storage.as_str()).filter(|f| !f.is_empty()),
        }
    } else {
        VmStorage::All(&guest.storage)
    };
    let mut mac_seed = [0u8; 32];
    getrandom::fill(&mut mac_seed)
        .map_err(|e| refuse("restore_failed", &format!("cannot get random bytes: {e}")))?;
    let filtered = filter_vm(&FilterVmInput {
        config: &config,
        firewall: firewall.as_deref(),
        disks: &disks,
        vmid: guest.vmid,
        target: checked.target.as_ref().map(|t| t.config.as_bytes()),
        bridges: Some(&bridges),
        storages: Some(&nodes),
        storage,
        mac_seed,
    })
    .map_err(|e| {
        refuse(
            "restore_config_invalid",
            &format!("the virtual machine configuration of the snapshot: {e}"),
        )
    })?;
    if !filtered.unplaced.is_empty() {
        return Err(refuse(
            "restore_storage_invalid",
            &format!(
                "No storage on node {} that holds VM disk images can take {}. Choose a storage that does.",
                checked.node,
                filtered.unplaced.join(", ")
            ),
        ));
    }
    if let Some(odd) = filtered.disks.iter().find(|d| d.size % SECTOR != 0) {
        return Err(refuse(
            "restore_config_invalid",
            &format!(
                "Disk {} of the snapshot is {} bytes, not a multiple of {SECTOR} bytes; Proxmox VE cannot restore it.",
                odd.name, odd.size
            ),
        ));
    }
    Ok(filtered)
}

type Staged = (Vec<u8>, Option<Vec<u8>>, Vec<u8>);

fn staged_config(dir: &Path) -> Result<Staged, Refused> {
    let not_vm = |what: String| {
        refuse(
            "restore_snapshot_not_vm",
            &format!("the snapshot is not of a virtual machine: {what}"),
        )
    };
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let root = rustix::fs::open(dir, flags | OFlags::DIRECTORY, Mode::empty()).map_err(|e| {
        refuse(
            "restore_failed",
            &format!("cannot open the restore folder: {e}"),
        )
    })?;
    let config_dir = openat(&root, "config", flags | OFlags::DIRECTORY, Mode::empty())
        .map_err(|e| not_vm(format!("/config is not a folder: {e}")))?;
    let read = |name: &[u8], max: usize| -> io::Result<Vec<u8>> {
        let name = std::str::from_utf8(name).map_err(io::Error::other)?;
        // Non-blocking, so a FIFO cannot hold the open; it is refused below.
        let fd = openat(&config_dir, name, flags | OFlags::NONBLOCK, Mode::empty())?;
        if FileType::from_raw_mode(rustix::fs::fstat(&fd)?.st_mode) != FileType::RegularFile {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{name} is not a regular file"),
            ));
        }
        let mut bytes = Vec::new();
        std::fs::File::from(fd)
            .take(max as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > max {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                format!("{name} is larger than {max} bytes"),
            ));
        }
        Ok(bytes)
    };
    let get = |name: &[u8], max: usize| {
        read(name, max).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => not_vm(format!(
                "it has no /config/{}",
                String::from_utf8_lossy(name)
            )),
            _ => refuse(
                "restore_config_invalid",
                &format!(
                    "cannot read /config/{} of the snapshot: {e}",
                    String::from_utf8_lossy(name)
                ),
            ),
        })
    };
    let config = get(CONFIG_FILE, MAX_VM_CONFIG_BYTES)?;
    let firewall = match read(FIREWALL_FILE, MAX_VM_CONFIG_BYTES) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(refuse(
                "restore_config_invalid",
                &format!("cannot read /config/qemu-server.fw of the snapshot: {e}"),
            ));
        }
    };
    let disks = get(DISKS_FILE, MAX_VM_DISKS_FILE_BYTES)?;
    Ok((config, firewall, disks))
}

/// The chunk table of every disk to restore, in the restore folder. Nothing
/// is started before every one of them is checked and written.
async fn tables<I: ImagePlanSource>(
    ctx: &JobCtx,
    staging: &Staging,
    filtered: &VmFiltered,
    images: &mut I,
    options: &RestoreOptions,
) -> Result<BTreeMap<String, (PathBuf, u64)>, Refused> {
    let folder = staging.dir.join(TABLES_DIR);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&folder)
        .map_err(|e| {
            refuse(
                "restore_staging_invalid",
                &format!("cannot create {}: {e}", folder.display()),
            )
        })?;
    let need = filtered
        .disks
        .iter()
        .try_fold(0u64, |sum, d| sum.checked_add(table_bytes(d.size)))
        .ok_or_else(|| {
            refuse(
                "restore_config_invalid",
                "the disks of the snapshot are too large",
            )
        })?;
    let dir = std::fs::File::open(&staging.dir).map_err(|e| {
        refuse(
            "restore_failed",
            &format!("cannot open {}: {e}", staging.dir.display()),
        )
    })?;
    match options.space_reserve.check(&dir, need) {
        Ok(()) => {}
        Err(lodestore_format::Error::NoSpace { free, reserve }) => {
            return Err(refuse(
                "restore_no_space",
                &format!(
                    "not enough free space on {}: {free} bytes free, {need} bytes needed for the disk tables and {reserve} bytes must stay free",
                    staging.dir.display()
                ),
            ));
        }
        Err(e) => {
            return Err(refuse(
                "restore_failed",
                &format!("cannot measure {}: {e}", staging.dir.display()),
            ));
        }
    }
    let flag = ctx.cancel_flag();
    let mut out = BTreeMap::new();
    for disk in &filtered.disks {
        let path = folder.join(format!("{}.table", disk.name));
        fetch_table_with(
            images,
            &disk.name,
            disk.size,
            &path,
            &flag,
            &options.plan_pauses,
        )
        .await
        .map_err(|e| table_refusal(ctx, e))?;
        out.insert(disk.device.clone(), (path, disk.size));
    }
    Ok(out)
}

fn table_refusal(ctx: &JobCtx, e: TableError) -> Refused {
    if e.code == super::image_plan::CODE_CANCELLED {
        return Box::new(stopped(ctx, JobFinished::default()));
    }
    refuse(e.code, &e.message)
}

/// `qm create`, and the volumes it asks for, until it exits.
#[allow(clippy::too_many_arguments)]
async fn hand_over<F: PackFetcher>(
    ctx: &JobCtx,
    pve: &PveJobs,
    env: &VmRestoreEnv,
    spec: &RestoreSpec,
    guest: &GuestTarget,
    checked: &Checked,
    staging: &Staging,
    filtered: &VmFiltered,
    mismatch: bool,
    tables: BTreeMap<String, (PathBuf, u64)>,
    data: &BTreeMap<String, u64>,
    fetch: &F,
) -> Result<GuestRestoreResult, Refused> {
    let (repo_id, k_id) = repo_keys(spec).map_err(|a| refuse(a.code, &a.message))?;
    let run_dir = RunDir::create(&env.run_root, &staging.id).map_err(|e| {
        refuse(
            "restore_staging_invalid",
            &format!("cannot create a folder in {}: {e}", env.run_root.display()),
        )
    })?;
    let replace = guest.in_place;
    let mut volumes = Volumes {
        ctx,
        env,
        fetch,
        repo_id,
        k_id,
        dir: run_dir.path.clone(),
        disks: tables
            .iter()
            .map(|(device, table)| (device.clone(), table.clone()))
            .collect(),
        open: None,
        read_deadline: if replace {
            env.read_deadlines.replace
        } else {
            env.read_deadlines.new_vm
        },
    };
    if replace && let Err(refused) = volumes.probe().await {
        if volumes.open.is_some() {
            // The record of the device that would not detach is what the start of the agent reads.
            std::mem::forget(run_dir);
        }
        return Err(refused);
    }
    recheck_target(ctx, pve, guest, checked, filtered, data).await?;
    let (token, mut session) = pve.sessions.register_vm_restore(
        &staging.id,
        filtered.text.clone().into_bytes(),
        tables
            .iter()
            .map(|(device, (_, size))| (device.clone(), *size))
            .collect(),
    );
    let mut args: Vec<String> = [
        "create",
        &guest.vmid.to_string(),
        "--archive",
        &format!("{STORAGE_ID}:backup/restore/{}", staging.id),
        "--start",
        "0",
        "--onboot",
        "0",
        if replace { "--force" } else { "--unique" },
        "1",
    ]
    .map(String::from)
    .to_vec();
    if mismatch {
        args.extend(["--allow-identity-mismatch", "1"].map(String::from));
    }
    let mut command = Command::new(&env.qm);
    command
        .args(&args)
        .env(TOKEN_ENV, token.expose())
        .env(SOCKET_ENV, &pve.socket)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);
    let mut child = command.spawn().map_err(|e| {
        refuse(
            "qm_restore_failed",
            &format!("cannot start {}: {e}", env.qm.display()),
        )
    })?;
    let pid = child
        .id()
        .ok_or_else(|| refuse("qm_restore_failed", "qm exited at once"))?;
    pve.sessions.set_spawned_pid(&token, pid);
    let mut output = Output::watch(ctx, &mut child, &token, "qm_output");
    let (status, cancelled) = drive(ctx, &mut child, pid, &mut session, &mut volumes).await;
    while let Ok(event) = session.events.try_recv() {
        volumes.refuse_or_ack(event);
    }
    volumes.close().await;
    let tail = output.finish().await;
    drop(session);
    if volumes.open.is_some() {
        // The record of the device that would not detach is what the start of the agent reads.
        std::mem::forget(run_dir);
    }
    // Proxmox VE frees the replaced disks before it copies, so a replace that
    // does not end well says what state the target may be in.
    let target_state = |text: String| {
        if replace {
            format!("{text} {}", replaced_state(guest.vmid))
        } else {
            text
        }
    };
    if cancelled {
        let mut done = stopped(ctx, JobFinished::default());
        done.error_message = target_state(done.error_message);
        return Err(Box::new(done));
    }
    match status {
        Ok(status) if status.success() => {}
        Ok(status) => {
            return Err(refuse(
                "qm_restore_failed",
                &target_state(format!("qm create failed ({status}): {tail}")),
            ));
        }
        Err(e) => {
            return Err(refuse(
                "qm_restore_failed",
                &target_state(format!("waiting for qm: {e}")),
            ));
        }
    }
    Ok(result(guest, checked, filtered))
}

fn replaced_state(vmid: u32) -> String {
    format!(
        "Proxmox VE may already have freed the replaced disks of VM {vmid}. Its other disks are still on their storages. Check the VM in Proxmox before you use it (qm config {vmid}; qm rescan --vmid {vmid} adds the disks it no longer references as unused disks)."
    )
}

fn result(guest: &GuestTarget, checked: &Checked, filtered: &VmFiltered) -> GuestRestoreResult {
    let storages: BTreeSet<&str> = filtered.disks.iter().map(|d| d.storage.as_str()).collect();
    GuestRestoreResult {
        vmid: guest.vmid,
        node: checked.node.clone(),
        storage: storages.into_iter().collect::<Vec<_>>().join(", "),
        replaced: guest.in_place,
        dropped: filtered
            .dropped
            .iter()
            .map(|d| DroppedConfigKey {
                key: d.key.clone(),
                value: d.value.clone(),
                reason: d.reason.as_str().to_string(),
            })
            .collect(),
        new_mac_nets: filtered.new_mac_nets.clone(),
        unprivileged: false,
        root_host_uid: 0,
        name: filtered
            .text
            .lines()
            .find_map(|l| l.strip_prefix("name: "))
            .unwrap_or_default()
            .to_string(),
        network: filtered
            .network
            .iter()
            .map(|(key, value)| ConfigLine {
                key: key.clone(),
                value: value.clone(),
            })
            .collect(),
    }
}

async fn raised(flag: &AtomicBool) {
    while !flag.load(Ordering::Relaxed) {
        tokio::time::sleep(POLL).await;
    }
}

fn signal_group(pid: u32, signal: rustix::process::Signal) {
    if let Some(group) = i32::try_from(pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
    {
        let _ = rustix::process::kill_process_group(group, signal);
    }
}

/// Serves what `qm` asks for until it exits. A cancel sends `qm` SIGTERM and
/// keeps answering the provider, so `qm` runs its own cleanup and removes the
/// volumes it made; only a `qm` that does not leave in time gets SIGKILL.
async fn drive<F: PackFetcher>(
    ctx: &JobCtx,
    child: &mut Child,
    pid: u32,
    session: &mut VmRestoreSession,
    volumes: &mut Volumes<'_, F>,
) -> (io::Result<ExitStatus>, bool) {
    use rustix::process::Signal;
    let flag = ctx.cancel_flag();
    let mut cancelled_at: Option<Instant> = None;
    let mut killed = false;
    let status = loop {
        let kill_at = cancelled_at.map_or_else(Instant::now, |t| t + TERM_WAIT);
        tokio::select! {
            status = child.wait() => break status,
            Some(event) = session.events.recv() => {
                volumes.answer(event, cancelled_at.is_some()).await;
            }
            result = volumes.served() => volumes.ended(result),
            () = raised(&flag), if cancelled_at.is_none() => {
                signal_group(pid, Signal::TERM);
                cancelled_at = Some(Instant::now());
            }
            () = tokio::time::sleep_until(kill_at), if cancelled_at.is_some() && !killed => {
                signal_group(pid, Signal::KILL);
                killed = true;
            }
        }
    };
    (status, cancelled_at.is_some())
}

/// `{run_root}/{id}`, 0700, removed when the restore ends however it ends.
struct RunDir {
    path: PathBuf,
}

impl RunDir {
    fn create(root: &Path, id: &str) -> io::Result<RunDir> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(root)?;
        let path = root.join(id);
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(RunDir { path })
    }
}

impl Drop for RunDir {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.path)
            && e.kind() != io::ErrorKind::NotFound
        {
            tracing::warn!(dir = %self.path.display(), "cannot remove the restore run folder: {e}");
        }
    }
}

type Serving<'a> = Pin<Box<dyn Future<Output = Result<(), String>> + 'a>>;

/// The volume `qm` has open: the NBD server of its disk and the device the
/// kernel's client got.
struct Open<'a> {
    device: String,
    attached: PathBuf,
    record: PathBuf,
    socket: PathBuf,
    serve: Option<Serving<'a>>,
}

struct Volumes<'a, F: PackFetcher> {
    ctx: &'a JobCtx,
    env: &'a VmRestoreEnv,
    fetch: &'a F,
    repo_id: RepoId,
    k_id: Zeroizing<[u8; 32]>,
    dir: PathBuf,
    /// The table file and size of each disk by the name `qm` uses.
    disks: HashMap<String, (PathBuf, u64)>,
    open: Option<Open<'a>>,
    read_deadline: Duration,
}

type Refusal = (String, String);

impl<'a, F: PackFetcher> Volumes<'a, F> {
    async fn answer(&mut self, event: VmRestoreEvent, terminating: bool) {
        match event {
            VmRestoreEvent::VolumeInit { device, reply } => {
                let result = if terminating {
                    Err((
                        "restore_failed".to_string(),
                        format!("{device}: the restore is being cancelled"),
                    ))
                } else {
                    self.init(&device).await
                };
                let _ = reply.send(result);
            }
            VmRestoreEvent::VolumeCleanup { reply, .. } | VmRestoreEvent::Cleanup { reply } => {
                self.close().await;
                let _ = reply.send(());
            }
        }
    }

    /// What is left of an event after `qm` is gone.
    fn refuse_or_ack(&self, event: VmRestoreEvent) {
        match event {
            VmRestoreEvent::VolumeInit { device, reply } => {
                let _ = reply.send(Err((
                    "restore_failed".to_string(),
                    format!("{device}: qm has ended"),
                )));
            }
            VmRestoreEvent::VolumeCleanup { reply, .. } | VmRestoreEvent::Cleanup { reply } => {
                let _ = reply.send(());
            }
        }
    }

    /// Resolves when the NBD connection of the open volume ends.
    async fn served(&mut self) -> Result<(), String> {
        match self.open.as_mut().and_then(|o| o.serve.as_mut()) {
            Some(serve) => serve.await,
            None => std::future::pending().await,
        }
    }

    fn ended(&mut self, result: Result<(), String>) {
        if let Some(open) = self.open.as_mut() {
            open.serve = None;
            if let Err(why) = result {
                self.ctx.event(
                    JobEventLevel::Warning,
                    "restore_nbd_ended",
                    b"",
                    "",
                    &format!("the NBD connection of {} ended: {why}", open.device),
                );
            }
        }
    }

    /// A replace attaches every disk once, one at a time, before `qm`:
    /// Proxmox VE frees the replaced disks before it asks for a device, so a
    /// device that cannot be attached, or is not the size of its disk, must
    /// show before that.
    async fn probe(&mut self) -> Result<(), Refused> {
        let mut devices: Vec<String> = self.disks.keys().cloned().collect();
        devices.sort();
        for device in devices {
            let attached = self.init(&device).await;
            self.close().await;
            let path = attached.map_err(|(code, text)| refuse(&code, &text))?;
            self.ctx.event(
                JobEventLevel::Info,
                "restore_nbd_probe",
                b"",
                "",
                &format!("{device}: test attach on {} before qm", path.display()),
            );
            if let Some(open) = &self.open {
                return Err(refuse(
                    "restore_nbd_failed",
                    &format!(
                        "{device}: cannot detach {} after the test attach",
                        open.attached.display()
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Serves `device` and attaches it, both at once: `qemu-nbd -c` returns
    /// only after the handshake the server answers. Each device `qemu-nbd`
    /// tries connects anew and a busy one drops its connection, so the server
    /// takes one connection after another until the attach ends; the device
    /// is handed out only with the connection of its attach still served.
    async fn init(&mut self, device: &str) -> Result<PathBuf, Refusal> {
        let refusal = |what: String| ("restore_failed".to_string(), format!("{device}: {what}"));
        self.close().await;
        if self.open.is_some() {
            return Err(refusal("the previous volume is still attached".into()));
        }
        let Some((table, size)) = self.disks.get(device) else {
            return Err(refusal("it is not a disk of this restore".into()));
        };
        let (table, size) = (table.clone(), *size);
        ImageTable::open(&table, size).map_err(|e| refusal(e.to_string()))?;
        let socket = self.dir.join(SOCKET_FILE);
        let record = self.dir.join(RECORD_FILE);
        let _ = std::fs::remove_file(&socket);
        let mut listener = Some(
            UnixListener::bind(&socket)
                .map_err(|e| refusal(format!("cannot listen on the NBD socket: {e}")))?,
        );
        let (fetch, repo_id, k_id, deadline) = (
            self.fetch,
            self.repo_id,
            self.k_id.clone(),
            self.read_deadline,
        );
        let name = device.to_string();
        let serve_one = |stream: UnixStream| -> Serving<'a> {
            let (table, name, k_id) = (table.clone(), name.clone(), k_id.clone());
            Box::pin(async move {
                let table = ImageTable::open(&table, size).map_err(|e| e.to_string())?;
                let mut export = ImageExport::new(table, &name, fetch, repo_id, k_id)
                    .with_read_deadline(deadline);
                serve_async(stream, &mut export, &Limits::default())
                    .await
                    .map_err(|e| e.to_string())
            })
        };
        let env = self.env;
        let mut attach = env.nbd.attach(&socket, device, size, &record);
        let mut serve: Option<Serving<'a>> = None;
        let mut served: Option<Result<(), String>> = None;
        let attached = loop {
            tokio::select! {
                done = &mut attach => break done,
                accepted = async { listener.as_ref().expect("guarded").accept().await },
                    if serve.is_none() && listener.is_some() => match accepted {
                    Ok((stream, _)) => serve = Some(serve_one(stream)),
                    Err(e) => {
                        // Refused connections make `qemu-nbd` fail instead of wait.
                        listener = None;
                        served = Some(Err(format!("accept: {e}")));
                    }
                },
                done = async { serve.as_mut().expect("guarded").await }, if serve.is_some() => {
                    serve = None;
                    served = Some(done);
                }
            }
        };
        drop(attach);
        drop(listener);
        match (attached, serve) {
            (
                Err(NbdError::Stuck {
                    device: path,
                    message,
                }),
                _,
            ) => {
                let text = format!("{device}: {message}");
                // Detached like any open volume, and kept on record if it will not go.
                self.open = Some(Open {
                    device: device.to_string(),
                    attached: path,
                    record,
                    socket,
                    serve: None,
                });
                self.close().await;
                Err(("restore_nbd_failed".to_string(), text))
            }
            (Err(e), _) => {
                let _ = std::fs::remove_file(&socket);
                Err((e.code().to_string(), format!("{device}: {e}")))
            }
            (Ok(path), Some(serve)) => {
                self.open = Some(Open {
                    device: device.to_string(),
                    attached: path.clone(),
                    record,
                    socket,
                    serve: Some(serve),
                });
                Ok(path)
            }
            (Ok(path), None) => {
                let why = match served {
                    Some(Err(why)) => why,
                    Some(Ok(())) => "its connection ended".into(),
                    None => "nothing connected to it".into(),
                };
                let text = format!(
                    "{} was attached, but the NBD server is not serving it: {why}",
                    path.display()
                );
                // Detached like any open volume, and kept on record if it will not go.
                self.open = Some(Open {
                    device: device.to_string(),
                    attached: path,
                    record,
                    socket,
                    serve: None,
                });
                self.close().await;
                Err(refusal(text))
            }
        }
    }

    /// Ends the open volume: the NBD server first, then the device. A device
    /// that cannot be detached stays on record, to be tried again.
    async fn close(&mut self) {
        let Some(mut open) = self.open.take() else {
            return;
        };
        open.serve = None;
        match self.env.nbd.detach(&open.attached, &open.record).await {
            Ok(()) => {
                let _ = std::fs::remove_file(&open.socket);
            }
            Err(e) => {
                self.ctx.event(
                    JobEventLevel::Warning,
                    "restore_detach_failed",
                    b"",
                    "",
                    &format!("cannot detach {}: {e}", open.attached.display()),
                );
                self.open = Some(open);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::thin_storage;

    #[test]
    fn thin_storage_by_type_and_options() {
        let cases = [
            ("lvmthin: s\n\tthinpool data\n", Some(true)),
            ("rbd: s\n\tpool rbd\n", Some(true)),
            ("zfspool: s\n\tpool rpool/data\n\tsparse 1\n", Some(true)),
            ("zfspool: s\n\tpool rpool/data\n\tsparse\n", Some(true)),
            ("zfs: s\n\tsparse 1\n", Some(true)),
            ("zfspool: s\n\tpool rpool/data\n", Some(false)),
            ("zfspool: s\n\tsparse 0\n", Some(false)),
            ("zfs: s\n\tportal 10.0.0.1\n", Some(false)),
            ("dir: s\n\tpath /x\n", Some(true)),
            ("nfs: s\n\tpreallocation off\n", Some(true)),
            ("cifs: s\n\tpreallocation metadata\n", Some(true)),
            ("dir: s\n\tpreallocation full\n", Some(false)),
            ("btrfs: s\n\tpreallocation falloc\n", Some(false)),
            ("glusterfs: s\n\tpreallocation full\n", Some(false)),
            ("lvm: s\n\tvgname pve\n", Some(false)),
            ("iscsi: s\n\tportal 10.0.0.1\n", Some(false)),
            ("lvmthin: other\n\tthinpool data\n", None),
            ("", None),
            ("lvmthin: s\n\nzfspool: s\n", Some(false)),
        ];
        for (cfg, thin) in cases {
            let cfg = format!("dir: local\n\tpath /var/lib/vz\n\n{cfg}\nlvm: after\n\tsparse 1\n");
            assert_eq!(thin_storage(&cfg, "s"), thin, "{cfg}");
        }
    }
}
