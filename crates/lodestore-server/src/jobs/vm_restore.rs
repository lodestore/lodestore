//! The virtual machine branches of the guest restore API (ADR 0008 § Restore).
//! The server shows what the filter of the agent will do with the snapshot and
//! refuses early; the agent filters the configuration and checks the target
//! again before it runs `qm`.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use lodestore_format::Error as FormatError;
use lodestore_format::guest_config::{
    FilterVmInput, NodeStorage, VmFiltered, VmStorage, filter_vm, guest_identity, parse_mountpoint,
    parse_property,
};
use lodestore_format::index::parse_hex32;
use lodestore_format::source::{self, Meta};
use lodestore_format::vm::VmSnapshot;
use serde::Serialize;
use std::collections::BTreeSet;
use utoipa::ToSchema;

use super::api::RestoreCreated;
use super::guest_restore::{
    AgentHost, DroppedKey, GuestConfigLine, GuestRestoreBody, GuestRow, MAX_DROPPED_REPORTED,
    MAX_NAME, MAX_NETWORK_VALUE, MAX_REPORTED_VALUE, MIN_VMID, PreviewQuery, Queued, TargetVolume,
    clip, confirmation, load_guest_row, queue_guest_restore, replace_target, require_free_vmid,
};
use super::restore::GuestRestoreKind;
use crate::auth::tokens::{RestoreGuestWrite, Scoped};
use crate::browse::tree::{read_error, reader};
use crate::error::{ApiError, ErrorBody};
use crate::grpc::registry::CAP_GUEST_RESTORE_VM;
use crate::sources::{self, Guest, ProxmoxNode, VolumeLine};
use crate::state::AppState;

/// A virtual machine snapshot read from the repository, with the source meta.
pub(crate) struct OpenedVm {
    pub vm: VmSnapshot,
    pub meta: Meta,
}

impl OpenedVm {
    /// The configuration through the filter the agent applies. The target
    /// configuration is not known here, so MAC addresses are not compared.
    pub fn filter(
        &self,
        vmid: u32,
        bridges: Option<&BTreeSet<String>>,
        storages: Option<&[NodeStorage]>,
        storage: VmStorage,
    ) -> Result<VmFiltered, ApiError> {
        filter_vm(&FilterVmInput {
            config: self.vm.config.as_bytes(),
            firewall: self.vm.firewall.as_deref().map(str::as_bytes),
            disks: &self.vm.disks,
            vmid,
            target: None,
            bridges,
            storages,
            storage,
            mac_seed: [0; 32],
        })
        .map_err(|error| {
            ApiError::Unprocessable(
                "guest_config_unreadable",
                format!("The virtual machine configuration cannot be filtered: {error}."),
            )
        })
    }
}

pub(crate) async fn open_vm(state: &AppState, row: &GuestRow) -> Result<OpenedVm, ApiError> {
    let id = parse_hex32(&row.id)
        .ok_or_else(|| ApiError::NotFound("The snapshot was not found.".into()))?;
    let mut reader = reader(state, &row.repository_id)
        .await
        .map_err(read_error)?;
    let unreadable = |error: FormatError| match error {
        FormatError::Corrupt { .. } => ApiError::Unprocessable(
            "guest_config_unreadable",
            format!("The virtual machine snapshot cannot be read: {error}."),
        ),
        other => read_error(other),
    };
    let vm = VmSnapshot::open(&mut reader, &id)
        .await
        .map_err(unreadable)?;
    let manifest = reader.snapshot(&id).await.map_err(read_error)?;
    let (_, meta) = source::decode(manifest.source.as_ref()).map_err(unreadable)?;
    Ok(OpenedVm { vm, meta })
}

/// The storages of a node as the filter takes them.
pub(crate) fn node_storages(facts: &ProxmoxNode) -> Vec<NodeStorage<'_>> {
    facts
        .storages
        .iter()
        .map(|s| NodeStorage {
            id: &s.id,
            images: s.content.iter().any(|c| c == "images"),
            iso: s.content.iter().any(|c| c == "iso"),
        })
        .collect()
}

/// Whether a volume of the target is a base volume of its own VM: a template.
fn is_base_volume(value: &str, vmid: u32) -> bool {
    let volume = value.split(',').next().unwrap_or_default();
    let name = volume.split_once(':').map_or(volume, |(_, name)| name);
    let name = name.strip_prefix(&format!("{vmid}/")).unwrap_or(name);
    name.starts_with(&format!("base-{vmid}-")) && !name.contains("/vm-")
}

/// What stops a replace of this virtual machine, from the facts of its node.
pub(crate) fn refuse_vm_target(host: &AgentHost, guest: &Guest) -> Result<(), ApiError> {
    let vmid = guest.vmid;
    let label = match guest.name.as_deref().filter(|name| !name.is_empty()) {
        Some(name) => format!("VM {vmid} · {name}"),
        None => format!("VM {vmid}"),
    };
    if guest.volumes_truncated {
        return Err(ApiError::Unprocessable(
            "guest_target_unverifiable",
            format!(
                "The host {} did not list every disk of {label}, so the replace cannot be checked.",
                host.hostname
            ),
        ));
    }
    if guest.ha_managed {
        return Err(ApiError::Unprocessable(
            "guest_ha_managed",
            format!("{label} is managed by HA. Remove it from HA in Proxmox, then try again."),
        ));
    }
    if guest.running {
        return Err(ApiError::ConflictCode(
            "guest_running",
            format!("{label} is running. Stop it in Proxmox, then try again."),
        ));
    }
    if guest.has_snapshots {
        return Err(ApiError::ConflictCode(
            "guest_target_has_snapshots",
            format!("VM {vmid} has Proxmox snapshots. Remove them in Proxmox, then try again."),
        ));
    }
    if guest.volumes.iter().any(|v| is_base_volume(&v.value, vmid)) {
        return Err(ApiError::Unprocessable(
            "guest_target_template",
            format!(
                "{label} is a template. Linked clones may use its disks, so it cannot be replaced."
            ),
        ));
    }
    Ok(())
}

pub(crate) async fn create_vm_restore(
    state: &AppState,
    started_by: String,
    started_by_id: String,
    body: GuestRestoreBody,
    (vmid, replace): (u32, bool),
    row: GuestRow,
    (hosts, target): (&[AgentHost], &AgentHost),
) -> Result<(StatusCode, Json<RestoreCreated>), ApiError> {
    if !target
        .capabilities
        .iter()
        .any(|c| c == CAP_GUEST_RESTORE_VM)
    {
        return Err(ApiError::Unprocessable(
            "restore_agent_outdated",
            format!(
                "The agent on {} cannot restore virtual machines yet. Update the agent.",
                target.hostname
            ),
        ));
    }
    let facts = target
        .proxmox()
        .filter(|p| p.plugin_installed && p.plugin_current)
        .ok_or_else(|| {
            ApiError::Unprocessable(
                "guest_plugin_missing",
                format!(
                    "The Lodestore plugin is not installed or not current on {}. Run \
                     lodestore-agent pve install on the node.",
                    target.hostname
                ),
            )
        })?;
    let nodes = node_storages(facts);
    for id in body.storage.iter().chain(&body.fallback_storage) {
        if !nodes.iter().any(|s| s.id == id && s.images) {
            return Err(ApiError::Unprocessable(
                "restore_storage_invalid",
                format!(
                    "The host {} has no storage {id} for disk images.",
                    target.hostname
                ),
            ));
        }
    }
    let choice = match &body.storage {
        Some(storage) => VmStorage::All(storage),
        None => VmStorage::Original {
            fallback: body.fallback_storage.as_deref(),
        },
    };
    let expected = if replace {
        Some(replace_target(target, facts, vmid, GuestRestoreKind::Vm)?)
    } else {
        require_free_vmid(hosts, facts, vmid)?;
        None
    };
    let opened = open_vm(state, &row).await?;
    let filtered = opened.filter(vmid, None, Some(&nodes), choice)?;
    if !filtered.unplaced.is_empty() {
        return Err(ApiError::Unprocessable(
            "restore_storage_invalid",
            format!(
                "The host {} cannot place {} on a storage: its own storage is not on the node or does \
                 not hold disk images. Choose a storage, or a fallback storage, that does.",
                target.hostname,
                filtered.unplaced.join(", ")
            ),
        ));
    }
    let confirm = match &expected {
        Some(expected) => confirmation(
            ("VM", vmid),
            guest_identity(filtered.text.as_bytes()).map(|id| id.uid),
            expected,
            body.confirm_other_guest,
        )?,
        None => None,
    };
    let queued = Queued {
        kind: GuestRestoreKind::Vm,
        row,
        node: target.node(),
        vmid,
        replace,
        storage: body.storage.unwrap_or_default(),
        fallback_storage: body.fallback_storage.unwrap_or_default(),
        expected,
        confirm,
    };
    queue_guest_restore(state, &target.id, started_by, started_by_id, queued).await
}

impl OpenedVm {
    pub fn vmid(&self) -> Option<u32> {
        self.meta.get("vmid").and_then(|v| v.parse().ok())
    }

    pub fn name(&self) -> Option<String> {
        self.meta.get("name").cloned()
    }
}

/// What a restore of the snapshot writes, independent of the node's storages.
pub(crate) struct VmPlan {
    /// The `meta uid` Proxmox VE reads from the snapshot.
    pub uid: Option<String>,
    /// The slots the restore fills: the disks the filter prints and the
    /// cloud-init drive. Proxmox VE frees each of these slots on a replace,
    /// and `parse_backup_hints` counts the cloud-init slot among them.
    pub slots: BTreeSet<String>,
}

pub(crate) fn vm_plan(opened: &OpenedVm) -> Result<VmPlan, ApiError> {
    let filtered = opened.filter(
        opened.vmid().unwrap_or(MIN_VMID),
        None,
        None,
        VmStorage::All("local"),
    )?;
    Ok(VmPlan {
        uid: guest_identity(filtered.text.as_bytes()).map(|id| id.uid),
        slots: filtered
            .disks
            .into_iter()
            .map(|d| d.name)
            .chain(filtered.cloudinit.map(|(slot, _)| slot))
            .collect(),
    })
}

/// The disks of a target a restore of the snapshot leaves or replaces. A
/// cdrom is not listed, but the cloud-init drive is: it is a cdrom to
/// Proxmox VE and a disk to the restore, and its slot is freed like the rest.
pub(crate) fn vm_target_volumes(
    lines: &[VolumeLine],
    slots: &BTreeSet<String>,
) -> Vec<TargetVolume> {
    lines
        .iter()
        .filter_map(|line| {
            let props = parse_property(&line.value, Some("volume"))?;
            let volume = props.get("volume").map_or("", String::as_str);
            let name = volume.rsplit(['/', ':']).next().unwrap_or_default();
            let name = name
                .strip_suffix(".qcow2")
                .or_else(|| name.strip_suffix(".raw"))
                .unwrap_or(name);
            let cloudinit = name.ends_with("-cloudinit");
            if props.get("media").is_some_and(|m| m == "cdrom") && !cloudinit {
                return None;
            }
            Some(TargetVolume {
                key: line.key.clone(),
                value: line.value.clone(),
                size_bytes: parse_mountpoint(&line.key, &line.value).and_then(|m| m.size_bytes),
                destroyed_without_copy: false,
                kept_unused: !slots.contains(&line.key),
            })
        })
        .collect()
}

/// A virtual machine snapshot and its configuration through the filter the
/// agent applies. A preview: the agent filters the configuration itself and
/// reports what it dropped in the job.
#[derive(Serialize, ToSchema)]
pub struct VmConfigPreview {
    pub vmid: Option<u32>,
    pub name: Option<String>,
    /// The network interfaces that stay.
    pub network: Vec<GuestConfigLine>,
    /// The bridges were checked against the node of `host_id`.
    pub bridges_checked: bool,
    /// Lines of the configuration that stay.
    pub kept_count: u64,
    pub dropped: Vec<DroppedKey>,
    /// The `netN` that get a new MAC address.
    pub new_mac_nets: Vec<String>,
}

#[utoipa::path(
    get,
    tag = "Restore",
    summary = "Preview a virtual machine snapshot and the config keys a restore drops",
    description = "The configuration through the filter of the agent: the keys it drops with the reason, the network interfaces that stay and those that get a new MAC address. Values are cut to 256 bytes; the configuration itself is not returned.",
    security(("session" = []), ("bearer" = ["restore:guest"]), ("bearer" = ["restore:guest-in-place"])),
    path = "/api/v1/restore/snapshots/{id}/vm-config",
    params(("id" = String, Path, description = "Snapshot id"), PreviewQuery),
    responses(
        (status = 200, description = "The virtual machine and its configuration through the filter of the agent", body = VmConfigPreview),
        (status = 403, description = "The token holds neither `restore:guest` nor `restore:guest-in-place`", body = ErrorBody),
        (status = 404, description = "Unknown snapshot, or gone from storage", body = ErrorBody),
        (status = 422, description = "`restore_snapshot_not_vm`: the snapshot is not of a virtual machine; `guest_config_unreadable`: the snapshot cannot be read", body = ErrorBody),
        (status = 502, description = "The repository storage is unavailable", body = ErrorBody),
    )
)]
pub async fn vm_config_preview(
    State(state): State<AppState>,
    _auth: Scoped<RestoreGuestWrite>,
    Path(id): Path<String>,
    Query(query): Query<PreviewQuery>,
) -> Result<Json<VmConfigPreview>, ApiError> {
    let row = match load_guest_row(&state, &id).await {
        Ok((row, GuestRestoreKind::Vm)) => row,
        Ok(_) | Err(ApiError::Unprocessable("restore_snapshot_not_ct", _)) => {
            return Err(ApiError::Unprocessable(
                "restore_snapshot_not_vm",
                "This snapshot is not of a Proxmox VE virtual machine.".into(),
            ));
        }
        Err(error) => return Err(error),
    };
    let opened = open_vm(&state, &row).await?;
    let node = match &query.host_id {
        Some(host_id) => sources::load(&state, host_id)
            .await?
            .filter(|stored| sources::is_fresh(stored.collected_at, crate::db::now_ms()))
            .and_then(|stored| stored.discovery.proxmox),
        None => None,
    };
    let bridges = node
        .as_ref()
        .map(|p| p.bridges.iter().cloned().collect::<BTreeSet<_>>());
    let storages = node.as_ref().map(node_storages);
    // Where the disks go does not change what is dropped; any storage that can take them will do.
    let placement = storages
        .iter()
        .flatten()
        .find(|s| s.images)
        .map_or("local", |s| s.id);
    let filtered = opened.filter(
        opened.vmid().unwrap_or(MIN_VMID),
        bridges.as_ref(),
        storages.as_deref(),
        VmStorage::All(placement),
    )?;
    Ok(Json(VmConfigPreview {
        vmid: opened.vmid(),
        name: opened.name(),
        network: filtered
            .network
            .iter()
            .map(|(key, value)| GuestConfigLine {
                key: clip(key, MAX_NAME),
                value: clip(value, MAX_NETWORK_VALUE),
            })
            .collect(),
        bridges_checked: bridges.is_some(),
        kept_count: filtered
            .text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .count() as u64,
        dropped: filtered
            .dropped
            .iter()
            .take(MAX_DROPPED_REPORTED)
            .map(|d| DroppedKey {
                key: clip(&d.key, MAX_REPORTED_VALUE),
                value: clip(&d.value, MAX_REPORTED_VALUE),
                reason: d.reason.as_str().to_string(),
            })
            .collect(),
        new_mac_nets: filtered.new_mac_nets,
    }))
}
