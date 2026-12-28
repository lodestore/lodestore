//! Restore of a Proxmox VE container or virtual machine as a guest (ADR 0008
//! § Restore). The server only queues the job and shows what the filter of the
//! agent will drop; the agent filters the snapshot configuration itself. The
//! virtual machine branches live in `vm_restore`.

use std::collections::{BTreeMap, BTreeSet};

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use lodestore_format::Error as FormatError;
use lodestore_format::ct::{CtSnapshot, IdKind};
use lodestore_format::guest_config::{
    FilterInput, Filtered, filter_ct, guest_identity, parse_mountpoint, same_guest,
};
use lodestore_format::index::parse_hex32;
use lodestore_format::source::{self, Meta};
use lodestore_proto::agent::v1::restore_spec::Target;
use lodestore_proto::agent::v1::{
    ConfigLine, ConflictPolicy, ExpectedGuest, GuestKind, GuestRestoreResult, GuestTarget,
    OtherGuestConfirmation, RestoreSpec,
};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use utoipa::{IntoParams, ToSchema};

use super::api::RestoreCreated;
use super::restore::{
    ExpectedTarget, GuestRestoreKind, GuestRestoreRecord, RestoreRecord, conflict_name,
    insert_restore_job,
};
use super::vm_restore::{open_vm, vm_plan, vm_target_volumes};
use crate::auth::tokens::{RestoreGuestPreview, RestoreGuestWrite, Scope, Scoped};
use crate::browse::tree::{read_error, reader};
use crate::error::{ApiError, ErrorBody};
use crate::grpc::registry::{CAP_GUEST_RESTORE_CT, CAP_GUEST_RESTORE_VM};
use crate::sources::{self, ProxmoxNode, Stored};
use crate::state::AppState;

/// The agent's report keeps at most this many dropped keys.
pub const MAX_DROPPED_REPORTED: usize = 256;
/// A replace is handed to the agent only this long after it was confirmed.
pub const REPLACE_TTL_MS: i64 = 15 * 60 * 1000;
/// The reasons the filter gives (`DropReason::as_str`); anything else the agent reports is `unknown`.
pub const DROP_REASONS: [&str; 17] = [
    "hookscript",
    "lxc",
    "bind_mount",
    "device",
    "privileged",
    "features",
    "args",
    "network",
    "firewall",
    "unknown",
    "section",
    "hostpci",
    "usb",
    "snippet",
    "iso_missing",
    "not_in_snapshot",
    "root_only",
];
pub(crate) const MAX_REPORTED_VALUE: usize = 256;
const MAX_NETWORK_REPORTED: usize = 32;
pub(crate) const MAX_NETWORK_VALUE: usize = 512;
pub(crate) const MAX_NAME: usize = 64;
pub(crate) const MIN_VMID: u32 = 100;
const MAX_VMID: u32 = 999_999_999;
const CT_ITEMS: [&[u8]; 2] = [b"/fs", b"/config"];
const VM_ITEMS: [&[u8]; 1] = [b"/config"];

const NEW_PURPOSE: &str = "restore a container to a new VMID";
const REPLACE_PURPOSE: &str = "replace an existing container";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DroppedKey {
    pub key: String,
    pub value: String,
    /// One of hookscript, lxc, bind_mount, device, privileged, features, args, network, firewall, unknown, section, hostpci, usb, snippet, iso_missing, not_in_snapshot, root_only.
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct GuestConfigLine {
    pub key: String,
    pub value: String,
}

/// The guest a restore job creates or replaces.
#[derive(Serialize, ToSchema)]
pub struct GuestRestoreInfo {
    /// `ct` or `vm`.
    pub kind: String,
    pub node: String,
    pub vmid: u32,
    pub storage: String,
    pub replace: bool,
}

/// What the agent reports about the guest it restored. It is the agent's
/// claim, clipped: at most 256 dropped keys with values of at most 256 bytes.
#[derive(Debug, Default, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct GuestResultDto {
    pub vmid: u32,
    pub name: String,
    pub node: String,
    pub storage: String,
    pub replaced: bool,
    pub dropped: Vec<DroppedKey>,
    /// How many keys the agent dropped; more than `dropped` holds when the list was cut.
    pub dropped_total: u64,
    /// The network interfaces that stay, as `netN` and its value.
    pub network: Vec<GuestConfigLine>,
    /// The `netN` that got a new MAC address.
    pub new_mac_nets: Vec<String>,
    pub unprivileged: bool,
    /// The uid of root of the container on the node.
    pub root_host_uid: u32,
}

pub(crate) fn clip(text: &str, max: usize) -> String {
    text[..text.floor_char_boundary(max)].to_owned()
}

/// The agent's report of a guest restore, bounded before it is stored.
pub fn guest_result(report: &GuestRestoreResult) -> GuestResultDto {
    GuestResultDto {
        vmid: report.vmid,
        name: clip(&report.name, MAX_NAME),
        node: clip(&report.node, MAX_NAME),
        storage: clip(&report.storage, MAX_NAME),
        replaced: report.replaced,
        dropped: report
            .dropped
            .iter()
            .take(MAX_DROPPED_REPORTED)
            .map(|d| DroppedKey {
                key: clip(&d.key, MAX_REPORTED_VALUE),
                value: clip(&d.value, MAX_REPORTED_VALUE),
                reason: DROP_REASONS
                    .iter()
                    .find(|r| **r == d.reason)
                    .unwrap_or(&"unknown")
                    .to_string(),
            })
            .collect(),
        dropped_total: report.dropped.len() as u64,
        network: report
            .network
            .iter()
            .take(MAX_NETWORK_REPORTED)
            .map(|line| GuestConfigLine {
                key: clip(&line.key, MAX_NAME),
                value: clip(&line.value, MAX_NETWORK_VALUE),
            })
            .collect(),
        new_mac_nets: report
            .new_mac_nets
            .iter()
            .take(MAX_NETWORK_REPORTED)
            .map(|net| clip(net, MAX_NAME))
            .collect(),
        unprivileged: report.unprivileged,
        root_host_uid: report.root_host_uid,
    }
}

/// A snapshot of a container or a virtual machine as the catalog lists it.
pub(crate) struct GuestRow {
    pub id: String,
    pub repository_id: String,
    pub host_id: Option<String>,
    pub hostname: String,
    pub verified: bool,
    pub source_ref: String,
}

impl GuestRow {
    /// The scope of the key: the cluster, or the node outside a cluster.
    pub fn cluster(&self) -> &str {
        self.source_ref.split('/').nth(1).unwrap_or_default()
    }
}

pub(crate) async fn load_guest_row(
    state: &AppState,
    snapshot_id: &str,
) -> Result<(GuestRow, GuestRestoreKind), ApiError> {
    let unknown = || ApiError::NotFound("The snapshot was not found.".into());
    parse_hex32(snapshot_id).ok_or_else(unknown)?;
    let row = sqlx::query(
        "SELECT s.repository_id, s.host_id, s.verified_at, s.source_type, s.source_ref, \
         COALESCE(a.hostname, s.hostname) AS hostname \
         FROM snapshots s LEFT JOIN agents a ON a.id = s.host_id WHERE s.id = $1",
    )
    .bind(snapshot_id)
    .fetch_optional(&state.db.pool)
    .await?
    .ok_or_else(unknown)?;
    let kind = match row.try_get::<String, _>("source_type")?.as_str() {
        "proxmox-ct" => GuestRestoreKind::Ct,
        "proxmox-vm" => GuestRestoreKind::Vm,
        _ => {
            return Err(ApiError::Unprocessable(
                "restore_snapshot_not_ct",
                "This snapshot is not of a Proxmox VE container or virtual machine.".into(),
            ));
        }
    };
    let guest = GuestRow {
        id: snapshot_id.to_string(),
        repository_id: row.try_get("repository_id")?,
        host_id: row.try_get("host_id")?,
        hostname: row.try_get("hostname")?,
        verified: row.try_get::<Option<i64>, _>("verified_at")?.is_some(),
        source_ref: row.try_get("source_ref")?,
    };
    Ok((guest, kind))
}

pub(crate) async fn load_ct_row(state: &AppState, snapshot_id: &str) -> Result<GuestRow, ApiError> {
    match load_guest_row(state, snapshot_id).await? {
        (row, GuestRestoreKind::Ct) => Ok(row),
        _ => Err(ApiError::Unprocessable(
            "restore_snapshot_not_ct",
            "This snapshot is not of a Proxmox VE container.".into(),
        )),
    }
}

/// A container snapshot read from the repository, with the source meta.
pub(crate) struct OpenedCt {
    pub ct: CtSnapshot,
    pub meta: Meta,
}

impl OpenedCt {
    pub fn vmid(&self) -> Option<u32> {
        self.meta.get("vmid").and_then(|v| v.parse().ok())
    }

    pub fn name(&self) -> Option<String> {
        self.meta.get("name").cloned()
    }

    /// The configuration through the filter the agent applies.
    pub fn filter(&self, bridges: Option<&BTreeSet<String>>) -> Result<Filtered, ApiError> {
        filter_ct(&FilterInput {
            config: self.ct.config.as_bytes(),
            firewall: self.ct.firewall.as_deref().map(str::as_bytes),
            target: None,
            bridges,
        })
        .map_err(|error| {
            ApiError::Unprocessable(
                "guest_config_unreadable",
                format!("The container configuration cannot be filtered: {error}."),
            )
        })
    }

    /// The `meta uid` Proxmox VE reads from the snapshot: that of the filtered configuration.
    pub fn uid(&self) -> Result<Option<String>, ApiError> {
        Ok(guest_identity(self.filter(None)?.text.as_bytes()).map(|id| id.uid))
    }
}

pub(crate) async fn open_ct(state: &AppState, row: &GuestRow) -> Result<OpenedCt, ApiError> {
    let id = parse_hex32(&row.id)
        .ok_or_else(|| ApiError::NotFound("The snapshot was not found.".into()))?;
    let mut reader = reader(state, &row.repository_id)
        .await
        .map_err(read_error)?;
    let unreadable = |error: FormatError| match error {
        FormatError::Corrupt { .. } => ApiError::Unprocessable(
            "guest_config_unreadable",
            format!("The container snapshot cannot be read: {error}."),
        ),
        other => read_error(other),
    };
    let ct = CtSnapshot::open(&mut reader, &id)
        .await
        .map_err(unreadable)?;
    let manifest = reader.snapshot(&id).await.map_err(read_error)?;
    let (_, meta) = source::decode(manifest.source.as_ref()).map_err(unreadable)?;
    Ok(OpenedCt { ct, meta })
}

/// An agent that is not revoked, with what it last reported.
pub(crate) struct AgentHost {
    pub id: String,
    pub hostname: String,
    pub capabilities: Vec<String>,
    pub stored: Option<Stored>,
}

impl AgentHost {
    pub fn proxmox(&self) -> Option<&ProxmoxNode> {
        self.stored.as_ref()?.discovery.proxmox.as_ref()
    }

    /// The node name Proxmox VE uses; the hostname when the agent did not say.
    pub fn node(&self) -> String {
        self.proxmox()
            .map(|p| p.node.clone())
            .filter(|node| !node.is_empty())
            .unwrap_or_else(|| self.hostname.clone())
    }
}

pub(crate) async fn load_hosts(state: &AppState) -> Result<Vec<AgentHost>, ApiError> {
    let rows = sqlx::query(
        "SELECT id, hostname, capabilities_json, sources_json, sources_collected_at \
         FROM agents WHERE status <> 'revoked' ORDER BY hostname, id",
    )
    .fetch_all(&state.db.pool)
    .await?;
    rows.iter()
        .map(|row| {
            let capabilities: Option<String> = row.try_get("capabilities_json")?;
            let json: Option<String> = row.try_get("sources_json")?;
            Ok(AgentHost {
                id: row.try_get("id")?,
                hostname: row.try_get("hostname")?,
                capabilities: sources::parse_capabilities(capabilities.as_deref()),
                stored: sources::parse_stored(
                    json.as_deref(),
                    row.try_get("sources_collected_at")?,
                ),
            })
        })
        .collect()
}

impl ExpectedTarget {
    fn to_proto(&self) -> ExpectedGuest {
        ExpectedGuest {
            vmid: self.vmid,
            name: self.name.clone(),
            pve_uid: self.pve_uid.clone(),
            pve_rtime: self.pve_rtime,
            instance_uuid: self.instance_uuid.clone(),
            volumes: self
                .volumes
                .iter()
                .map(|v| ConfigLine {
                    key: v.key.clone(),
                    value: v.value.clone(),
                })
                .collect(),
        }
    }
}

/// The guest a replace writes over, as fresh facts of its node show it
/// at the moment the user confirms: the agent refuses when it differs right
/// before the restore.
pub(crate) fn replace_target(
    host: &AgentHost,
    facts: &ProxmoxNode,
    vmid: u32,
    kind: GuestRestoreKind,
) -> Result<ExpectedTarget, ApiError> {
    let (noun, plural, guest_type) = match kind {
        GuestRestoreKind::Ct => ("CT", "containers", sources::GuestType::Ct),
        GuestRestoreKind::Vm => ("VM", "virtual machines", sources::GuestType::Vm),
    };
    let fresh = host
        .stored
        .as_ref()
        .is_some_and(|s| sources::is_fresh(s.collected_at, crate::db::now_ms()));
    if !fresh {
        return Err(ApiError::ConflictCode(
            "guest_facts_stale",
            format!(
                "The host {} has not listed its {plural} in the last 15 minutes. Check that the agent \
                 is connected and try again.",
                host.hostname
            ),
        ));
    }
    if !facts.guest_in_place_allowed {
        return Err(ApiError::BadRequest(
            "guest_in_place_disabled",
            format!(
                "The host {} does not allow replacing a guest. Run lodestore-agent pve install \
                 --allow-guest-in-place on the node, or set restore.allow_guest_in_place: true \
                 in its agent.yaml.",
                host.hostname
            ),
        ));
    }
    let guest = facts
        .guests
        .iter()
        .find(|g| g.kind == guest_type && g.vmid == vmid)
        .ok_or_else(|| ApiError::NotFound(format!("{noun} {vmid} is not on {}.", host.hostname)))?;
    match kind {
        GuestRestoreKind::Ct => refuse_ct_target(host, guest)?,
        GuestRestoreKind::Vm => super::vm_restore::refuse_vm_target(host, guest)?,
    }
    Ok(ExpectedTarget {
        vmid,
        name: guest.name.clone().unwrap_or_default(),
        pve_uid: guest.pve_uid.clone(),
        pve_rtime: guest.pve_rtime,
        instance_uuid: guest.key.rsplit('/').next().unwrap_or_default().to_string(),
        volumes: guest.volumes.clone(),
    })
}

fn refuse_ct_target(host: &AgentHost, guest: &sources::Guest) -> Result<(), ApiError> {
    let vmid = guest.vmid;
    if guest.volumes_truncated {
        return Err(ApiError::Unprocessable(
            "guest_target_unverifiable",
            format!(
                "The host {} did not list every volume of CT {vmid}, so the replace cannot be checked.",
                host.hostname
            ),
        ));
    }
    if guest.ha_managed {
        return Err(ApiError::Unprocessable(
            "guest_ha_managed",
            format!(
                "CT {vmid} is an HA resource, and HA would start it right after the restore. \
                 Remove it from HA first."
            ),
        ));
    }
    if guest.running {
        return Err(ApiError::ConflictCode(
            "guest_running",
            format!("CT {vmid} is running. Stop it in Proxmox, then try again."),
        ));
    }
    Ok(())
}

/// Whether two reports name the same scope: one cluster, or one node outside a cluster.
pub(crate) fn same_scope(a: &ProxmoxNode, b: &ProxmoxNode) -> bool {
    a.scope == b.scope && a.name == b.name
}

/// Refuses a VMID that a guest of the cluster already has.
pub(crate) fn require_free_vmid(
    hosts: &[AgentHost],
    facts: &ProxmoxNode,
    vmid: u32,
) -> Result<(), ApiError> {
    let taken = hosts
        .iter()
        .filter_map(AgentHost::proxmox)
        .filter(|p| same_scope(p, facts))
        .flat_map(|p| &p.guests)
        .any(|g| g.vmid == vmid);
    if taken {
        return Err(ApiError::ConflictCode(
            "restore_vmid_taken",
            format!("VMID {vmid} is taken in {}.", facts.name),
        ));
    }
    Ok(())
}

/// The uids a replace with a snapshot of another guest needs the user to confirm.
pub(crate) fn confirmation(
    (noun, vmid): (&str, u32),
    snapshot_uid: Option<String>,
    expected: &ExpectedTarget,
    confirmed: bool,
) -> Result<Option<(String, String)>, ApiError> {
    let target_uid = Some(expected.pve_uid.as_str()).filter(|uid| !uid.is_empty());
    if same_guest(snapshot_uid.as_deref(), target_uid) {
        Ok(None)
    } else if confirmed {
        Ok(Some((
            snapshot_uid.unwrap_or_default(),
            expected.pve_uid.clone(),
        )))
    } else {
        Err(ApiError::BadRequest(
            "restore_other_guest_not_confirmed",
            format!(
                "The snapshot may be of another guest than {noun} {vmid}, or one of them has \
                 no uid. Confirm replacing {noun} {vmid} with it."
            ),
        ))
    }
}

#[derive(Deserialize, ToSchema)]
pub struct GuestRestoreBody {
    pub snapshot_id: String,
    /// The host of the Proxmox VE node to restore on.
    pub target_host_id: String,
    /// The storage of the node for the volumes. A container needs it, and the storage must hold `rootdir`. A virtual machine may leave it out for «Original»: each disk stays on its own storage when the node has it and it holds `images`, and the others go to `fallback_storage`. With it, every disk goes to this storage, which must hold `images`.
    pub storage: Option<String>,
    /// Virtual machine only, and only without `storage`: the storage, holding `images`, for the disks whose own storage the node lacks or cannot use for them.
    pub fallback_storage: Option<String>,
    /// The VMID of a new guest. Give either `vmid` or `replace_vmid`.
    pub vmid: Option<u32>,
    /// The VMID of the guest to replace on the node.
    pub replace_vmid: Option<u32>,
    /// Must be true to replace a guest with a snapshot of another guest, or when either has no `meta uid`.
    #[serde(default)]
    pub confirm_other_guest: bool,
    /// Must be true to restore a snapshot that nothing signed as a new guest; such a snapshot cannot replace one.
    #[serde(default)]
    pub accept_unverified: bool,
}

/// A guest restore ready to queue.
pub(crate) struct Queued {
    pub kind: GuestRestoreKind,
    pub row: GuestRow,
    pub node: String,
    pub vmid: u32,
    pub replace: bool,
    pub storage: String,
    pub fallback_storage: String,
    pub expected: Option<ExpectedTarget>,
    pub confirm: Option<(String, String)>,
}

pub(crate) async fn queue_guest_restore(
    state: &AppState,
    host_id: &str,
    started_by: String,
    started_by_id: String,
    queued: Queued,
) -> Result<(StatusCode, Json<RestoreCreated>), ApiError> {
    let Queued {
        kind,
        row,
        node,
        vmid,
        replace,
        storage,
        fallback_storage,
        expected,
        confirm,
    } = queued;
    let vm = kind == GuestRestoreKind::Vm;
    let spec = RestoreSpec {
        snapshot_id: row.id.clone(),
        conflict: ConflictPolicy::Unspecified as i32,
        target: Some(Target::Guest(GuestTarget {
            node: node.clone(),
            vmid,
            in_place: replace,
            storage: storage.clone(),
            expected: expected.as_ref().map(ExpectedTarget::to_proto),
            confirm_other_guest: confirm.as_ref().map(|(snapshot, target)| {
                OtherGuestConfirmation {
                    snapshot_pve_uid: snapshot.clone(),
                    target_pve_uid: target.clone(),
                }
            }),
            kind: if vm { GuestKind::Vm as i32 } else { 0 },
            fallback_storage,
        })),
        guest_snapshot: !vm,
        ..Default::default()
    };
    let guest = GuestRestoreRecord {
        kind,
        node,
        vmid,
        storage,
        replace,
        expected,
        confirm_other_guest: confirm,
    };
    let items: &[&[u8]] = if vm { &VM_ITEMS } else { &CT_ITEMS };
    let record = RestoreRecord {
        snapshot_id: row.id,
        source_repository_id: row.repository_id,
        source_host_id: row.host_id,
        source_hostname: row.hostname,
        items_b64: items
            .iter()
            .map(|item| data_encoding::BASE64URL_NOPAD.encode(item))
            .collect(),
        destination: String::new(),
        in_place: replace,
        conflict: conflict_name(ConflictPolicy::Unspecified).to_string(),
        restore_owners: false,
        started_by,
        started_by_id: Some(started_by_id),
        image: None,
        guest: Some(guest),
        database: None,
        pitr: None,
    };
    let job_id = insert_restore_job(state, host_id, &spec, &record).await?;
    Ok((StatusCode::CREATED, Json(RestoreCreated { job_id })))
}

#[utoipa::path(
    post,
    tag = "Restore",
    summary = "Restore a container or virtual machine snapshot as a Proxmox VE guest",
    security(("session" = [], "csrf" = []), ("bearer" = ["restore:guest"]), ("bearer" = ["restore:guest-in-place"])),
    path = "/api/v1/restores/guest",
    request_body = GuestRestoreBody,
    responses(
        (status = 201, description = "The restore job is queued", body = RestoreCreated),
        (status = 400, description = "`restore_unverified_in_place`: nothing signed the snapshot, so it cannot replace a guest; `restore_unverified_not_confirmed`: nothing signed the snapshot and `accept_unverified` is not set; `restore_other_guest_not_confirmed`: the snapshot is of another guest than the target, or one of them has no uid, and `confirm_other_guest` is not set; `guest_in_place_disabled`: the agent does not allow replacing a guest; `validation`: a container without `storage`, `fallback_storage` for a container or together with `storage`, neither or both of `vmid` and `replace_vmid`, or a VMID out of range", body = ErrorBody),
        (status = 403, description = "The token lacks `restore:guest` for a new guest or `restore:guest-in-place` to replace one; or `step_up_required`: a session replaces a guest and the password was not entered in the last 15 minutes", body = ErrorBody),
        (status = 404, description = "Unknown snapshot or host, or the guest to replace is not on the node", body = ErrorBody),
        (status = 409, description = "`restore_vmid_taken`: a guest of the cluster has the VMID; `guest_running`: the guest to replace is running; `guest_target_has_snapshots`: the virtual machine to replace has Proxmox snapshots; `guest_facts_stale`: the node has not listed its guests in the last 15 minutes", body = ErrorBody),
        (status = 422, description = "`restore_snapshot_not_ct`: the snapshot is not of a container or a virtual machine; `guest_config_unreadable`: the snapshot cannot be read; `restore_agent_outdated`: the agent cannot restore this kind of guest; `guest_plugin_missing`: the Lodestore plugin is not installed on the node, or for a virtual machine not current; `restore_storage_invalid`: the node has no such storage for the guest, or, for a virtual machine restored to its original storages, a disk has no storage on the node that holds `images` and no usable `fallback_storage`; `guest_ha_managed`: the guest to replace is an HA resource; `guest_target_unverifiable`: the node did not list every volume of the guest to replace; `guest_target_template`: the virtual machine to replace is a template", body = ErrorBody),
        (status = 502, description = "The repository storage is unavailable", body = ErrorBody),
    )
)]
pub async fn create_guest_restore(
    State(state): State<AppState>,
    auth: Scoped<RestoreGuestWrite>,
    Json(mut body): Json<GuestRestoreBody>,
) -> Result<(StatusCode, Json<RestoreCreated>), ApiError> {
    let (vmid, replace) = match (body.vmid, body.replace_vmid) {
        (Some(vmid), None) => (vmid, false),
        (None, Some(vmid)) => (vmid, true),
        _ => {
            return Err(ApiError::Validation(
                "Give vmid for a new guest or replace_vmid to replace one.".into(),
            ));
        }
    };
    if replace {
        auth.require_also(Scope::RestoreGuestInPlace, REPLACE_PURPOSE)?;
        auth.require_step_up()?;
    } else {
        auth.require_also(Scope::RestoreGuest, NEW_PURPOSE)?;
    }
    if !(MIN_VMID..=MAX_VMID).contains(&vmid) {
        return Err(ApiError::Validation(format!(
            "A VMID is between {MIN_VMID} and {MAX_VMID}."
        )));
    }
    let (row, kind) = load_guest_row(&state, &body.snapshot_id).await?;
    body.storage = body.storage.take().filter(|s| !s.is_empty());
    body.fallback_storage = body.fallback_storage.take().filter(|s| !s.is_empty());
    match kind {
        GuestRestoreKind::Ct if body.storage.is_none() => {
            return Err(ApiError::BadRequest(
                "validation",
                "Give storage, the storage of the node for the volumes of the container.".into(),
            ));
        }
        GuestRestoreKind::Ct if body.fallback_storage.is_some() => {
            return Err(ApiError::BadRequest(
                "validation",
                "fallback_storage applies only to a virtual machine.".into(),
            ));
        }
        GuestRestoreKind::Vm if body.storage.is_some() && body.fallback_storage.is_some() => {
            return Err(ApiError::BadRequest(
                "validation",
                "fallback_storage applies only when storage is not given.".into(),
            ));
        }
        _ => {}
    }
    let noun = match kind {
        GuestRestoreKind::Ct => "container",
        GuestRestoreKind::Vm => "virtual machine",
    };
    if !row.verified && replace {
        return Err(ApiError::BadRequest(
            "restore_unverified_in_place",
            format!(
                "Nothing signed this snapshot, so it may not come from the guest it names. \
                 Restore it as a new {noun}."
            ),
        ));
    }
    if !row.verified && !body.accept_unverified {
        return Err(ApiError::BadRequest(
            "restore_unverified_not_confirmed",
            format!(
                "Nothing signed this snapshot. Confirm the restore to restore it as a new {noun}."
            ),
        ));
    }
    let hosts = load_hosts(&state).await?;
    let target = hosts
        .iter()
        .find(|h| h.id == body.target_host_id)
        .ok_or_else(|| ApiError::NotFound("The host was not found.".into()))?;
    if kind == GuestRestoreKind::Vm {
        return super::vm_restore::create_vm_restore(
            &state,
            auth.actor(),
            auth.user_id().to_owned(),
            body,
            (vmid, replace),
            row,
            (hosts.as_slice(), target),
        )
        .await;
    }
    if !target
        .capabilities
        .iter()
        .any(|c| c == CAP_GUEST_RESTORE_CT)
    {
        return Err(ApiError::Unprocessable(
            "restore_agent_outdated",
            format!(
                "The agent on {} cannot restore containers yet. Update the agent.",
                target.hostname
            ),
        ));
    }
    let facts = target
        .proxmox()
        .filter(|p| p.plugin_installed)
        .ok_or_else(|| {
            ApiError::Unprocessable(
                "guest_plugin_missing",
                format!(
                    "The Lodestore plugin is not installed on {}. Run lodestore-agent pve install \
                 on the node.",
                    target.hostname
                ),
            )
        })?;
    let storage = body.storage.unwrap_or_default();
    if !facts
        .storages
        .iter()
        .any(|s| s.id == storage && s.content.iter().any(|c| c == "rootdir"))
    {
        return Err(ApiError::Unprocessable(
            "restore_storage_invalid",
            format!(
                "The host {} has no storage {storage} for containers.",
                target.hostname
            ),
        ));
    }
    let (expected, confirm) = if replace {
        let expected = replace_target(target, facts, vmid, kind)?;
        let opened = open_ct(&state, &row).await?;
        let confirm = confirmation(
            ("CT", vmid),
            opened.uid()?,
            &expected,
            body.confirm_other_guest,
        )?;
        (Some(expected), confirm)
    } else {
        require_free_vmid(&hosts, facts, vmid)?;
        open_ct(&state, &row).await?;
        (None, None)
    };
    let queued = Queued {
        kind,
        row,
        node: target.node(),
        vmid,
        replace,
        storage,
        fallback_storage: String::new(),
        expected,
        confirm,
    };
    let author = auth.user_id().to_owned();
    queue_guest_restore(&state, &target.id, auth.actor(), author, queued).await
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct PreviewQuery {
    /// The host whose node's bridges the network interfaces are checked against; without it they are not checked.
    pub host_id: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct ContainerVolume {
    pub key: String,
    /// The path inside the container, `/` for `rootfs`.
    pub mp: String,
    pub size_bytes: u64,
}

/// A container snapshot and its configuration through the filter the agent
/// applies. A preview: the agent filters the configuration itself and reports
/// what it dropped in the job.
#[derive(Serialize, ToSchema)]
pub struct ContainerFacts {
    pub vmid: Option<u32>,
    pub name: Option<String>,
    /// `snapshot`, `suspend` or `stop`.
    pub mode: String,
    pub unprivileged: bool,
    /// The canonical id map, `u:{ct}:{host}:{count},…`.
    pub idmap: Option<String>,
    /// The uid of root of the container on the node: 0 for a privileged container.
    pub root_host_uid: Option<u32>,
    /// The volumes `pct restore` allocates.
    pub volumes: Vec<ContainerVolume>,
    /// The network interfaces that stay.
    pub network: Vec<GuestConfigLine>,
    /// The bridges were checked against the node of `host_id`.
    pub bridges_checked: bool,
    /// Lines of the configuration that stay.
    pub kept_count: u64,
    pub dropped: Vec<DroppedKey>,
}

fn dropped_keys(filtered: &Filtered) -> Vec<DroppedKey> {
    filtered
        .dropped
        .iter()
        .map(|d| DroppedKey {
            key: d.key.clone(),
            value: d.value.clone(),
            reason: d.reason.as_str().to_string(),
        })
        .collect()
}

/// The lines of the filtered configuration that stay.
pub fn kept_count(filtered: &Filtered) -> u64 {
    filtered
        .text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .count() as u64
}

#[utoipa::path(
    get,
    tag = "Restore",
    summary = "Preview a container snapshot and the config keys a restore drops",
    security(("session" = ["restore:preview"]), ("bearer" = ["restore:guest"]), ("bearer" = ["restore:guest-in-place"])),
    path = "/api/v1/restore/snapshots/{id}/container",
    params(("id" = String, Path, description = "Snapshot id"), PreviewQuery),
    responses(
        (status = 200, description = "The container and its configuration through the filter of the agent", body = ContainerFacts),
        (status = 403, description = "The token holds neither `restore:guest` nor `restore:guest-in-place`", body = ErrorBody),
        (status = 404, description = "Unknown snapshot, or gone from storage", body = ErrorBody),
        (status = 422, description = "`restore_snapshot_not_ct`: the snapshot is not of a container; `guest_config_unreadable`: the container snapshot cannot be read", body = ErrorBody),
        (status = 502, description = "The repository storage is unavailable", body = ErrorBody),
    )
)]
pub async fn container_preview(
    State(state): State<AppState>,
    _auth: Scoped<RestoreGuestPreview>,
    Path(id): Path<String>,
    Query(query): Query<PreviewQuery>,
) -> Result<Json<ContainerFacts>, ApiError> {
    let row = load_ct_row(&state, &id).await?;
    let opened = open_ct(&state, &row).await?;
    let bridges = match &query.host_id {
        Some(host_id) => sources::load(&state, host_id)
            .await?
            .filter(|stored| sources::is_fresh(stored.collected_at, crate::db::now_ms()))
            .and_then(|stored| stored.discovery.proxmox)
            .map(|p| p.bridges.into_iter().collect::<BTreeSet<_>>()),
        None => None,
    };
    let filtered = opened.filter(bridges.as_ref())?;
    let meta = &opened.ct.meta;
    Ok(Json(ContainerFacts {
        vmid: opened.vmid(),
        name: opened.name(),
        mode: meta.mode.as_str().to_string(),
        unprivileged: meta.unprivileged,
        idmap: meta.idmap.as_ref().and_then(|m| m.canonical().ok()),
        root_host_uid: match &meta.idmap {
            Some(map) => map.to_host(IdKind::User, 0),
            None => Some(0),
        },
        volumes: filtered
            .volumes
            .iter()
            .map(|v| ContainerVolume {
                key: v.key.clone(),
                mp: v.mp.clone(),
                size_bytes: v.size_bytes,
            })
            .collect(),
        network: filtered
            .network
            .iter()
            .map(|(key, value)| GuestConfigLine {
                key: key.clone(),
                value: value.clone(),
            })
            .collect(),
        bridges_checked: bridges.is_some(),
        kept_count: kept_count(&filtered),
        dropped: dropped_keys(&filtered),
    }))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct TargetsQuery {
    pub snapshot_id: String,
}

#[derive(Serialize, ToSchema)]
pub struct TargetNode {
    /// The host of the node's agent; absent for a node of the cluster without an agent.
    pub host_id: Option<String>,
    pub name: String,
    /// The agent is connected; for a node without an agent, the node is up in the cluster.
    pub online: bool,
    /// The node has an agent that can restore this kind of guest.
    pub agent: bool,
    pub plugin_installed: bool,
    /// The agent allows replacing a guest (`restore.allow_guest_in_place`).
    pub in_place_allowed: bool,
    /// The next free VMID of the cluster, as the node reported it.
    pub next_vmid: Option<u32>,
}

#[derive(Serialize, ToSchema)]
pub struct TargetStorage {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub shared: bool,
}

#[derive(Serialize, ToSchema)]
pub struct TargetVolume {
    /// `rootfs`, `mpN` or `unusedN` of a container; the slot of a disk of a virtual machine.
    pub key: String,
    pub value: String,
    pub size_bytes: Option<u64>,
    /// A replace destroys this volume and the snapshot holds no copy of it. Container only.
    pub destroyed_without_copy: bool,
    /// Virtual machine only: the restore does not write this slot, so Proxmox VE keeps the disk as `unusedN`. A slot the snapshot fills, its cloud-init drive included, is freed. Always false for a container.
    pub kept_unused: bool,
}

#[derive(Serialize, ToSchema)]
pub struct ReplaceTarget {
    pub host_id: String,
    pub node: String,
    pub vmid: u32,
    pub name: Option<String>,
    pub running: bool,
    pub ha_managed: bool,
    /// The `meta uid` of the guest; absent when it has none.
    pub pve_uid: Option<String>,
    /// The snapshot is of another guest, or either has no uid: a replace needs `confirm_other_guest`.
    pub other_guest: bool,
    pub volumes: Vec<TargetVolume>,
    /// The node did not list every volume; such a guest cannot be replaced.
    pub volumes_truncated: bool,
    /// The guest has Proxmox snapshots; a virtual machine with them cannot be replaced.
    pub has_snapshots: bool,
}

#[derive(Serialize, ToSchema)]
pub struct SnapshotGuest {
    pub vmid: Option<u32>,
    pub name: Option<String>,
    pub uid: Option<String>,
}

/// Where a container snapshot can be restored, from what the agents of the
/// cluster reported. These are claims of the agents; the agent checks the
/// target again before it restores.
#[derive(Serialize, ToSchema)]
pub struct GuestTargets {
    /// The cluster of the snapshot, or its node outside a cluster.
    pub cluster: String,
    /// The node the snapshot was taken on, when its host has an agent.
    pub source_node: Option<String>,
    pub nodes: Vec<TargetNode>,
    /// Storages by host id: for containers those with `rootdir`, for virtual machines those with `images`.
    pub storages: BTreeMap<String, Vec<TargetStorage>>,
    /// Guests of the snapshot's kind on nodes that allow replacing a guest.
    pub replace: Vec<ReplaceTarget>,
    pub snapshot_guest: SnapshotGuest,
}

/// Whether `--force` destroys the volume of the target without a copy in the
/// snapshot: every `unusedN`, every `mpN` without `backup=1`, and every volume
/// whose mount point the snapshot does not have.
fn destroyed_without_copy(key: &str, value: &str, snapshot_mps: &BTreeSet<String>) -> bool {
    let parsed = parse_mountpoint(key, value);
    key.starts_with("unused")
        || (key.starts_with("mp") && parsed.as_ref().and_then(|m| m.backup) != Some(true))
        || !parsed
            .and_then(|m| m.mp)
            .is_some_and(|mp| snapshot_mps.contains(mp.as_str()))
}

fn target_volumes(
    lines: &[sources::VolumeLine],
    snapshot_mps: &BTreeSet<String>,
) -> Vec<TargetVolume> {
    lines
        .iter()
        .map(|line| TargetVolume {
            key: line.key.clone(),
            value: line.value.clone(),
            size_bytes: parse_mountpoint(&line.key, &line.value).and_then(|m| m.size_bytes),
            destroyed_without_copy: destroyed_without_copy(&line.key, &line.value, snapshot_mps),
            kept_unused: false,
        })
        .collect()
}

#[utoipa::path(
    get,
    tag = "Restore",
    summary = "List where a container or virtual machine snapshot can be restored",
    security(("session" = ["restore:preview"]), ("bearer" = ["restore:guest"]), ("bearer" = ["restore:guest-in-place"])),
    path = "/api/v1/restore/guest-targets",
    params(TargetsQuery),
    responses(
        (status = 200, description = "Nodes, storages and guests of the snapshot's cluster", body = GuestTargets),
        (status = 403, description = "The token holds neither `restore:guest` nor `restore:guest-in-place`", body = ErrorBody),
        (status = 404, description = "Unknown snapshot, or gone from storage", body = ErrorBody),
        (status = 422, description = "`restore_snapshot_not_ct`: the snapshot is not of a container or a virtual machine; `guest_config_unreadable`: the snapshot cannot be read", body = ErrorBody),
        (status = 502, description = "The repository storage is unavailable", body = ErrorBody),
    )
)]
pub async fn guest_targets(
    State(state): State<AppState>,
    _auth: Scoped<RestoreGuestPreview>,
    Query(query): Query<TargetsQuery>,
) -> Result<Json<GuestTargets>, ApiError> {
    let (row, kind) = load_guest_row(&state, &query.snapshot_id).await?;
    let (vmid, name, snapshot_uid, snapshot_slots) = match kind {
        GuestRestoreKind::Ct => {
            let opened = open_ct(&state, &row).await?;
            let filtered = opened.filter(None)?;
            let mps = filtered.volumes.iter().map(|v| v.mp.clone()).collect();
            let uid = guest_identity(filtered.text.as_bytes()).map(|id| id.uid);
            (opened.vmid(), opened.name(), uid, mps)
        }
        GuestRestoreKind::Vm => {
            let opened = open_vm(&state, &row).await?;
            let plan = vm_plan(&opened)?;
            (opened.vmid(), opened.name(), plan.uid, plan.slots)
        }
    };
    let (capability, content, guest_type) = match kind {
        GuestRestoreKind::Ct => (CAP_GUEST_RESTORE_CT, "rootdir", sources::GuestType::Ct),
        GuestRestoreKind::Vm => (CAP_GUEST_RESTORE_VM, "images", sources::GuestType::Vm),
    };
    let cluster = row.cluster().to_string();
    let hosts = load_hosts(&state).await?;
    let proxmox = || hosts.iter().filter_map(|h| h.proxmox().map(|p| (h, p)));
    // The source node tells a cluster from a lone node of the same name; without it, the name decides.
    let anchor = proxmox()
        .find(|(h, p)| row.host_id.as_ref() == Some(&h.id) && p.name == cluster)
        .map(|(_, p)| p);
    let members: Vec<(&AgentHost, &ProxmoxNode)> = proxmox()
        .filter(|(_, p)| match anchor {
            Some(anchor) => same_scope(p, anchor),
            None => p.name == cluster,
        })
        .collect();

    let mut nodes: Vec<TargetNode> = members
        .iter()
        .map(|(host, p)| TargetNode {
            host_id: Some(host.id.clone()),
            name: host.node(),
            online: state.registry.is_online(&host.id),
            agent: host.capabilities.iter().any(|c| c == capability),
            plugin_installed: p.plugin_installed,
            in_place_allowed: p.guest_in_place_allowed,
            next_vmid: p.next_vmid,
        })
        .collect();
    for (_, p) in &members {
        for member in &p.nodes {
            if !nodes.iter().any(|n| n.name == member.name) {
                nodes.push(TargetNode {
                    host_id: None,
                    name: member.name.clone(),
                    online: member.online,
                    agent: false,
                    plugin_installed: !member.plugin_marker.is_empty(),
                    in_place_allowed: false,
                    next_vmid: None,
                });
            }
        }
    }
    nodes.sort_by(|a, b| a.name.cmp(&b.name));

    let storages = members
        .iter()
        .map(|(host, p)| {
            let list = p
                .storages
                .iter()
                .filter(|s| s.content.iter().any(|c| c == content))
                .map(|s| TargetStorage {
                    id: s.id.clone(),
                    kind: s.kind.clone(),
                    shared: s.shared,
                })
                .collect();
            (host.id.clone(), list)
        })
        .collect();

    let replace = members
        .iter()
        .filter(|(_, p)| p.guest_in_place_allowed)
        .flat_map(|(host, p)| {
            p.guests
                .iter()
                .filter(|g| g.kind == guest_type)
                .map(|g| {
                    let uid = Some(g.pve_uid.clone()).filter(|u| !u.is_empty());
                    ReplaceTarget {
                        host_id: host.id.clone(),
                        node: host.node(),
                        vmid: g.vmid,
                        name: g.name.clone(),
                        running: g.running,
                        ha_managed: g.ha_managed,
                        other_guest: !same_guest(snapshot_uid.as_deref(), uid.as_deref()),
                        pve_uid: uid,
                        volumes: match kind {
                            GuestRestoreKind::Ct => target_volumes(&g.volumes, &snapshot_slots),
                            GuestRestoreKind::Vm => vm_target_volumes(&g.volumes, &snapshot_slots),
                        },
                        volumes_truncated: g.volumes_truncated,
                        has_snapshots: g.has_snapshots,
                    }
                })
                .collect::<Vec<_>>()
        })
        .collect();

    Ok(Json(GuestTargets {
        source_node: row
            .host_id
            .as_ref()
            .and_then(|id| hosts.iter().find(|h| &h.id == id))
            .map(AgentHost::node),
        cluster,
        nodes,
        storages,
        replace,
        snapshot_guest: SnapshotGuest {
            vmid,
            name,
            uid: snapshot_uid,
        },
    }))
}

#[cfg(test)]
mod tests {
    use lodestore_format::guest_config::DropReason;

    use super::*;

    #[test]
    fn drop_reasons_are_the_filter_reasons() {
        let all = [
            DropReason::Hookscript,
            DropReason::Lxc,
            DropReason::BindMount,
            DropReason::Device,
            DropReason::Privileged,
            DropReason::Features,
            DropReason::Args,
            DropReason::Network,
            DropReason::Firewall,
            DropReason::Unknown,
            DropReason::Section,
            DropReason::Hostpci,
            DropReason::Usb,
            DropReason::Snippet,
            DropReason::IsoMissing,
            DropReason::NotInSnapshot,
            DropReason::RootOnly,
        ];
        assert_eq!(all.map(DropReason::as_str), DROP_REASONS);
    }
}
