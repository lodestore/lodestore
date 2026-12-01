//! The virtual machine branches of the guest restore API (ADR 0008 § Restore).
//! The server shows what the filter of the agent will do with the snapshot and
//! refuses early; the agent filters the configuration and checks the target
//! again before it runs `qm`.

use axum::Json;
use axum::http::StatusCode;
use lodestore_format::Error as FormatError;
use lodestore_format::guest_config::{
    FilterVmInput, NodeStorage, VmFiltered, VmStorage, filter_vm, guest_identity,
};
use lodestore_format::index::parse_hex32;
use lodestore_format::source::{self, Meta};
use lodestore_format::vm::VmSnapshot;
use std::collections::BTreeSet;

use super::api::RestoreCreated;
use super::guest_restore::{
    AgentHost, GuestRestoreBody, GuestRow, Queued, confirmation, queue_guest_restore,
    replace_target, require_free_vmid,
};
use super::restore::GuestRestoreKind;
use crate::browse::tree::{read_error, reader};
use crate::error::ApiError;
use crate::grpc::registry::CAP_GUEST_RESTORE_VM;
use crate::sources::{Guest, ProxmoxNode};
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
            disks: &self.vm.disks,
            vmid,
            target: None,
            bridges,
            storages,
            storage,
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
                "{} did not list every disk of {label}, so the replace cannot be checked.",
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
                format!("{} has no storage {id} for disk images.", target.hostname),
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
                "{} cannot place {} on a storage: its own storage is not on the node or does \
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
    queue_guest_restore(state, &target.id, started_by, queued).await
}
