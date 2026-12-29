use lodestore_format::audit::Object;
use lodestore_format::crypto::BlobId;
use lodestore_format::ct::{self, IdMap};
use lodestore_format::image::{ImageMeta, load_image};
use lodestore_format::index::parse_hex32;
use lodestore_format::reader::Reader;
use lodestore_format::selection::Selection;
use lodestore_format::source::{self, Meta, SourceKey, SourceType};
use lodestore_format::store::Store;
use lodestore_proto::agent::v1::{ConflictPolicy, RestoreSpec};
use prost::Message;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use tokio::sync::Semaphore;

use crate::audit;
use crate::auth::access::{Right, Role, UserRole};
use crate::auth::tokens::{Principal, Scope};
use crate::browse::tree::{read_error, reader, require_items_exist};
use crate::db::now_ms;
use crate::error::ApiError;
use crate::grpc::registry::CAP_RESTORE_ROOTS;
use crate::grpc::restore::{MAX_IMAGE_ENTRY, check_image_entry};
use crate::state::AppState;

pub const MAX_ITEMS: usize = 10_000;
pub const IMAGE_ENQUEUE_LIMIT: usize = 2;
/// Bounds the image layouts the server holds at once, in enqueue checks and in plans.
pub static IMAGE_ENQUEUE: Semaphore = Semaphore::const_new(IMAGE_ENQUEUE_LIMIT);

#[derive(Debug, Clone)]
pub struct RestoreRequest {
    pub snapshot_id: String,
    pub items: Vec<Vec<u8>>,
    pub target_host_id: String,
    pub destination: String,
    pub in_place: bool,
    pub conflict: ConflictPolicy,
    pub restore_owners: bool,
    pub accept_unverified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreRecord {
    pub snapshot_id: String,
    pub source_repository_id: String,
    pub source_host_id: Option<String>,
    pub source_hostname: String,
    pub items_b64: Vec<String>,
    pub destination: String,
    pub in_place: bool,
    pub conflict: String,
    pub restore_owners: bool,
    pub started_by: String,
    /// The user who asked for it, or who owns the token that did. Absent in a restore queued
    /// by an earlier version.
    #[serde(default)]
    pub started_by_id: Option<String>,
    /// The disk to restore whole as `NAME.img`; absent for a restore of files.
    #[serde(default)]
    pub image: Option<String>,
    /// The guest to create or replace; absent for a restore of files.
    #[serde(default)]
    pub guest: Option<GuestRestoreRecord>,
    /// The database to restore; absent for a restore of files or a guest.
    #[serde(default)]
    pub database: Option<super::db_restore::DbRestoreRecord>,
    /// The point-in-time restore of a PostgreSQL cluster.
    #[serde(default)]
    pub pitr: Option<super::pg_pitr::PgPitrRecord>,
}

/// What a guest restore creates; a record without the field is a container.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GuestRestoreKind {
    #[default]
    Ct,
    Vm,
}

impl GuestRestoreKind {
    pub fn as_str(self) -> &'static str {
        match self {
            GuestRestoreKind::Ct => "ct",
            GuestRestoreKind::Vm => "vm",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestRestoreRecord {
    #[serde(default)]
    pub kind: GuestRestoreKind,
    pub node: String,
    pub vmid: u32,
    pub storage: String,
    pub replace: bool,
    /// The target of a replace as the user confirmed it.
    pub expected: Option<ExpectedTarget>,
    /// (uid of the snapshot, uid of the target), empty for none.
    pub confirm_other_guest: Option<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExpectedTarget {
    pub vmid: u32,
    pub name: String,
    pub pve_uid: String,
    pub pve_rtime: u64,
    pub instance_uuid: String,
    pub volumes: Vec<crate::sources::VolumeLine>,
}

impl RestoreRecord {
    /// Whether `role` may still start this restore: the scopes its handler asks for.
    pub fn allowed_to(&self, role: UserRole) -> bool {
        let allows = |scope| Role::from(role).allows(Right::Token(scope));
        if self.pitr.is_some() {
            allows(Scope::RestoreDb)
        } else if let Some(database) = &self.database {
            allows(if database.replace {
                Scope::RestoreDbInPlace
            } else {
                Scope::RestoreDb
            })
        } else if let Some(guest) = &self.guest {
            allows(if guest.replace {
                Scope::RestoreGuestInPlace
            } else {
                Scope::RestoreGuest
            })
        } else if self.in_place {
            allows(Scope::RestoreInPlace)
        } else {
            let overwrites = self.restore_owners
                || self.conflict == conflict_name(ConflictPolicy::OverwriteChanged);
            allows(Scope::RestoreHost) && (!overwrites || allows(Scope::RestoreInPlace))
        }
    }

    pub fn items(&self) -> Option<Vec<Vec<u8>>> {
        self.items_b64
            .iter()
            .map(|item| data_encoding::BASE64URL_NOPAD.decode(item.as_bytes()).ok())
            .collect()
    }
}

pub fn conflict_name(policy: ConflictPolicy) -> &'static str {
    match policy {
        ConflictPolicy::SkipExisting => "skip_existing",
        ConflictPolicy::StopIfNotEmpty => "stop_if_not_empty",
        ConflictPolicy::OverwriteChanged | ConflictPolicy::Unspecified => "overwrite_changed",
    }
}

/// The role of the author of a queued restore; `None` when they are gone or disabled.
async fn author_role(pool: &sqlx::AnyPool, user_id: &str) -> sqlx::Result<Option<UserRole>> {
    let row = sqlx::query("SELECT role FROM admin_users WHERE id = $1 AND disabled_at IS NULL")
        .bind(user_id)
        .fetch_optional(pool)
        .await?;
    let role: Option<String> = row.map(|row| row.try_get("role")).transpose()?;
    Ok(role.as_deref().and_then(UserRole::parse))
}

/// What the author of a queued restore may do now.
pub(crate) enum Author {
    /// Queued by an earlier version, which did not record them.
    Unrecorded,
    May(UserRole),
    LostRight,
}

pub(crate) async fn author_of(
    pool: &sqlx::AnyPool,
    record: Option<&RestoreRecord>,
) -> sqlx::Result<Author> {
    let Some((record, id)) = record.and_then(|r| Some((r, r.started_by_id.as_deref()?))) else {
        return Ok(Author::Unrecorded);
    };
    Ok(match author_role(pool, id).await? {
        Some(role) if record.allowed_to(role) => Author::May(role),
        _ => Author::LostRight,
    })
}

/// Cancels a restore that has not started. One an agent may have received already gets a cancel
/// request, which also ends it when it goes back to the queue. It takes the pool, not a
/// transaction: a statement that holds no other row while it waits cannot deadlock with those
/// that change many jobs.
pub(crate) async fn cancel_lost_restore(pool: &sqlx::AnyPool, job_id: &str) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE jobs SET state = 'cancelled', finished_at = $1, error_code = 'author_lost_access', \
         error_message = $2 WHERE id = $3 AND state = 'queued'",
    )
    .bind(now_ms())
    .bind("The restore did not start: the user who asked for it no longer has the right to it.")
    .bind(job_id)
    .execute(pool)
    .await?;
    sqlx::query("UPDATE jobs SET cancel_requested = 1 WHERE id = $1 AND state = 'assigned'")
        .bind(job_id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Cancels the restores of `user_id` that have not started and that they have no right to now.
pub(crate) async fn cancel_queued_restores(
    pool: &sqlx::AnyPool,
    user_id: &str,
) -> sqlx::Result<()> {
    let rows = sqlx::query(
        "SELECT id, restore_json FROM jobs \
         WHERE state IN ('queued', 'assigned') AND kind = 'restore'",
    )
    .fetch_all(pool)
    .await?;
    for row in rows {
        let record = row
            .try_get::<Option<String>, _>("restore_json")?
            .and_then(|json| serde_json::from_str::<RestoreRecord>(&json).ok())
            .filter(|record| record.started_by_id.as_deref() == Some(user_id));
        if matches!(author_of(pool, record.as_ref()).await?, Author::LostRight) {
            cancel_lost_restore(pool, &row.try_get::<String, _>("id")?).await?;
        }
    }
    Ok(())
}

fn invalid(message: &str) -> ApiError {
    ApiError::Validation(message.to_string())
}

/// Checks the destination and returns it without empty and `.` components.
fn check_destination(req: &RestoreRequest) -> Result<String, ApiError> {
    let destination = &req.destination;
    if !destination.starts_with('/') || destination.contains('\0') {
        return Err(invalid("The destination must be an absolute path."));
    }
    let parts: Vec<&str> = destination
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    if parts.contains(&"..") {
        return Err(invalid("The destination must not contain \"..\"."));
    }
    let normalized = format!("/{}", parts.join("/"));
    if req.in_place {
        if normalized != "/" {
            return Err(invalid("A restore in place needs the destination \"/\"."));
        }
        if req.conflict == ConflictPolicy::StopIfNotEmpty {
            return Err(ApiError::BadRequest(
                "restore_in_place_not_empty",
                "\"Stop if the target is not empty\" cannot be used with a restore in place: \
                 the original location is never empty."
                    .into(),
            ));
        }
    } else if normalized == "/" {
        return Err(ApiError::BadRequest(
            "restore_destination_root",
            "Choose a folder other than \"/\"; use a restore in place to write to the \
             original paths."
                .into(),
        ));
    }
    Ok(normalized)
}

/// An early hint from what the agent reported. The agent checks its own roots
/// again when the job runs; unknown or unreadable facts let the request through.
fn check_agent_roots(
    req: &RestoreRequest,
    destination: &str,
    hostname: &str,
    facts_json: Option<&str>,
) -> Result<(), ApiError> {
    let Some(restore) = facts_json
        .and_then(|json| serde_json::from_str::<serde_json::Value>(json).ok())
        .and_then(|facts| facts.get("restore").cloned())
    else {
        return Ok(());
    };
    if req.in_place {
        if restore["allow_in_place"] == serde_json::Value::Bool(false) {
            return Err(ApiError::BadRequest(
                "restore_in_place_disabled",
                format!(
                    "The host {hostname} does not allow restores in place. Set restore.allow_in_place: \
                     true in the agent's agent.yaml, or install with install.sh \
                     --allow-in-place-restore."
                ),
            ));
        }
        return Ok(());
    }
    let Some(roots) = restore["roots"].as_array() else {
        return Ok(());
    };
    let roots: Vec<&str> = roots.iter().filter_map(|root| root.as_str()).collect();
    let target = std::path::Path::new(destination);
    if roots.iter().any(|root| target.starts_with(root)) {
        return Ok(());
    }
    let listed = if roots.is_empty() {
        "none".to_string()
    } else {
        roots.join(", ")
    };
    Err(ApiError::BadRequest(
        "restore_outside_roots",
        format!(
            "{destination} is outside the folders {hostname} restores into: {listed}. Add the \
             folder to restore.allowed_restore_roots in the agent's agent.yaml."
        ),
    ))
}

pub(crate) const ROOTS_OUTDATED: &str =
    "Update the agent on this host to restore to it with an API token.";

pub(crate) const ROOTS_OUTDATED_SESSION: &str = "Update the agent on this host to restore to it. Only an \
     administrator can restore to an agent this old.";

/// Whether the host can take a token's restore. An agent that has not declared
/// `restore_roots_v1` writes wherever a job says. An unknown host passes and is
/// left to `enqueue_restore` to report.
pub(crate) async fn agent_declares_roots(state: &AppState, host_id: &str) -> sqlx::Result<bool> {
    let Some(row) = sqlx::query("SELECT capabilities_json FROM agents WHERE id = $1")
        .bind(host_id)
        .fetch_optional(&state.db.pool)
        .await?
    else {
        return Ok(true);
    };
    let capabilities: Vec<String> = row
        .try_get::<Option<String>, _>("capabilities_json")?
        .and_then(|json| serde_json::from_str(&json).ok())
        .unwrap_or_default();
    Ok(capabilities.iter().any(|c| c == CAP_RESTORE_ROOTS))
}

/// An API token, and a session that may not overwrite, must not queue a restore on an
/// agent that does not declare `restore_roots_v1`.
pub(crate) async fn require_roots_capability(
    state: &AppState,
    host_id: &str,
    principal: &Principal,
) -> Result<(), ApiError> {
    if agent_declares_roots(state, host_id).await? {
        return Ok(());
    }
    let message = match principal {
        Principal::Token { .. } => ROOTS_OUTDATED,
        Principal::Session(_) => ROOTS_OUTDATED_SESSION,
    };
    Err(ApiError::BadRequest(
        "restore_agent_outdated",
        message.into(),
    ))
}

/// Whether the restore could replace an existing file with the whole image;
/// a session is then asked for its password.
fn replaces_a_disk_image(source_type: &str, req: &RestoreRequest) -> bool {
    source_type == "image"
        && req.items == [b"/".to_vec()]
        && matches!(
            req.conflict,
            ConflictPolicy::OverwriteChanged | ConflictPolicy::Unspecified
        )
}

pub async fn enqueue_restore(
    state: &AppState,
    req: RestoreRequest,
    started_by: &str,
) -> Result<String, ApiError> {
    enqueue_restore_checked(state, req, started_by, None, || Ok(())).await
}

/// [`enqueue_restore`] that calls `on_image_replace` when the restore could
/// replace an existing file with a whole disk image, decided from the same
/// snapshot row the restore is queued from.
pub async fn enqueue_restore_checked(
    state: &AppState,
    req: RestoreRequest,
    started_by: &str,
    started_by_id: Option<&str>,
    on_image_replace: impl FnOnce() -> Result<(), ApiError>,
) -> Result<String, ApiError> {
    let destination = check_destination(&req)?;
    if req.items.is_empty() {
        return Err(invalid("Select at least one file or folder."));
    }
    if req.items.len() > MAX_ITEMS {
        return Err(invalid("Too many items are selected."));
    }
    Selection::from_paths(req.items.iter().cloned())
        .map_err(|e| ApiError::Validation(e.to_string()))?;

    let snapshot = sqlx::query(crate::browse::SNAPSHOT_HOST)
        .bind(&req.snapshot_id)
        .fetch_optional(&state.db.pool)
        .await?
        .ok_or_else(|| ApiError::NotFound("The snapshot was not found.".into()))?;
    let source_type: String = snapshot.try_get("source_type")?;
    let container = source_type == "proxmox-ct";
    let database = matches!(source_type.as_str(), "postgres" | "mysql");
    let mut image = None;
    if source_type == "image" && req.in_place {
        return Err(invalid(
            "A disk image cannot be restored in place; restore it into a folder.",
        ));
    }
    if container && req.in_place {
        return Err(invalid(
            "A container snapshot cannot be restored in place; restore it as a container or \
             into a folder.",
        ));
    }
    if database && req.in_place {
        return Err(invalid(
            "A database snapshot cannot be restored in place as files; restore it into a folder \
             or use Restore database.",
        ));
    }
    if replaces_a_disk_image(&source_type, &req) {
        on_image_replace()?;
    }
    if source_type == "image" && req.items == [b"/".to_vec()] {
        image = Some(signed_image(state, &req.snapshot_id).await?);
    } else if source_type != "files" && source_type != "image" && !container && !database {
        return Err(ApiError::Validation(format!(
            "This snapshot is a {source_type} backup and cannot be restored as files."
        )));
    }
    if snapshot.try_get::<Option<i64>, _>("verified_at")?.is_none() {
        if req.in_place {
            return Err(ApiError::BadRequest(
                "restore_unverified_in_place",
                "Nothing signed this snapshot, so it may not come from the host it names. \
                 Restore it into another folder or download it."
                    .into(),
            ));
        }
        if !req.accept_unverified {
            return Err(ApiError::BadRequest(
                "restore_unverified_not_confirmed",
                "Nothing signed this snapshot. Confirm the restore to restore it into \
                 another folder."
                    .into(),
            ));
        }
    }
    let target = sqlx::query("SELECT status, hostname, facts_json FROM agents WHERE id = $1")
        .bind(&req.target_host_id)
        .fetch_optional(&state.db.pool)
        .await?
        .ok_or_else(|| ApiError::NotFound("The host was not found.".into()))?;
    if target.try_get::<String, _>("status")? == "revoked" {
        return Err(invalid("The host was revoked and cannot restore."));
    }
    check_agent_roots(
        &req,
        &destination,
        &target.try_get::<String, _>("hostname")?,
        target
            .try_get::<Option<String>, _>("facts_json")?
            .as_deref(),
    )?;
    let source_repository_id: String = snapshot.try_get("repository_id")?;
    let snapshot_id = parse_hex32(&req.snapshot_id)
        .ok_or_else(|| ApiError::NotFound("The snapshot was not found.".into()))?;
    let mut source = reader(state, &source_repository_id)
        .await
        .map_err(read_error)?;
    match &image {
        Some((key, name)) => check_image(&mut source, &snapshot_id, key, name).await?,
        None => require_items_exist(&mut source, &snapshot_id, &req.items).await?,
    }
    let image = image.map(|(_, name)| name);
    let ct_idmap = if container && req.restore_owners {
        let manifest = source.snapshot(&snapshot_id).await.map_err(read_error)?;
        let meta = ct::check_manifest(&manifest)
            .map_err(|error| ApiError::Validation(error.to_string()))?;
        owner_shift(meta.idmap.as_ref())?
    } else {
        String::new()
    };

    let record = RestoreRecord {
        snapshot_id: req.snapshot_id.clone(),
        source_repository_id,
        source_host_id: snapshot.try_get("host_id")?,
        source_hostname: snapshot.try_get("hostname")?,
        items_b64: req
            .items
            .iter()
            .map(|item| data_encoding::BASE64URL_NOPAD.encode(item))
            .collect(),
        destination: destination.clone(),
        in_place: req.in_place,
        conflict: conflict_name(req.conflict).to_string(),
        restore_owners: req.restore_owners,
        started_by: started_by.to_string(),
        started_by_id: started_by_id.map(str::to_owned),
        image,
        guest: None,
        database: None,
        pitr: None,
    };
    let spec = RestoreSpec {
        snapshot_id: req.snapshot_id,
        source_repo_id: Vec::new(),
        k_id: Vec::new(),
        destination,
        in_place: req.in_place,
        conflict: req.conflict as i32,
        restore_owners: req.restore_owners,
        target: None,
        ct_idmap,
        guest_snapshot: container,
    };
    insert_restore_job(state, &req.target_host_id, &spec, &record).await
}

/// The id map the agent shifts the owners of a container's files by. A map
/// that gives any id of the container to root of the node is refused: the
/// agent would not apply it, and the files would silently keep the ids of the
/// container's view.
fn owner_shift(map: Option<&IdMap>) -> Result<String, ApiError> {
    let Some(map) = map else {
        return Ok(String::new());
    };
    if map.ranges().iter().any(|range| range.host == 0) {
        return Err(ApiError::Unprocessable(
            "ct_idmap_unsupported",
            "The id map of this container gives an id to root of the node, so its owners \
             cannot be restored. Restore it without owners."
                .into(),
        ));
    }
    map.canonical()
        .map_err(|e| ApiError::Unprocessable("ct_idmap_unsupported", e.to_string()))
}

pub(crate) async fn insert_restore_job(
    state: &AppState,
    host_id: &str,
    spec: &RestoreSpec,
    record: &RestoreRecord,
) -> Result<String, ApiError> {
    let id = uuid::Uuid::now_v7().to_string();
    insert_restore_job_as(state, &id, host_id, spec, record, None).await?;
    Ok(id)
}

/// [`insert_restore_job`] with an id the caller chose, and the plan of a point-in-time restore
/// stored with the job: neither exists without the other.
pub(crate) async fn insert_restore_job_as(
    state: &AppState,
    id: &str,
    host_id: &str,
    spec: &RestoreSpec,
    record: &RestoreRecord,
    plan: Option<&str>,
) -> Result<(), ApiError> {
    let mut tx = state.db.begin_write().await?;
    let hostname: Option<String> = sqlx::query_scalar("SELECT hostname FROM agents WHERE id = $1")
        .bind(host_id)
        .fetch_optional(&mut *tx)
        .await?;
    let taken_at: Option<i64> = sqlx::query_scalar("SELECT time_ms FROM snapshots WHERE id = $1")
        .bind(&record.snapshot_id)
        .fetch_optional(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO jobs (id, host_id, source, state, spec, queued_at, kind, restore_json) \
         VALUES ($1, $2, 'manual', 'queued', $3, $4, 'restore', $5)",
    )
    .bind(id)
    .bind(host_id)
    .bind(spec.encode_to_vec())
    .bind(now_ms())
    .bind(serde_json::to_string(record).map_err(anyhow::Error::from)?)
    .execute(&mut *tx)
    .await?;
    if let Some(plan) = plan {
        sqlx::query("INSERT INTO pg_pitr_plans (job_id, plan_json) VALUES ($1, $2)")
            .bind(id)
            .bind(plan)
            .execute(&mut *tx)
            .await?;
    }
    let target = Object {
        kind: "host".into(),
        id: Some(host_id.into()),
        name: hostname.map(Into::into),
    };
    // The job and what the log says of it appear together.
    audit::restore(record, &target);
    if let Some(taken_at) = taken_at {
        audit::fact("snapshot_at", taken_at);
    }
    audit::follow("job", id);
    audit::commit(tx).await?;
    Ok(())
}

/// The key the catalog row was signed with, and the disk it names.
async fn signed_image(
    state: &AppState,
    snapshot_id: &str,
) -> Result<(SourceKey, String), ApiError> {
    let row = sqlx::query("SELECT source_ref FROM snapshots WHERE id = $1")
        .bind(snapshot_id)
        .fetch_one(&state.db.pool)
        .await?;
    let key = SourceKey::parse(&row.try_get::<String, _>("source_ref")?)
        .ok()
        .filter(|key| key.kind() == SourceType::Image);
    let name = key
        .as_ref()
        .and_then(|key| source::label(key, &Meta::new()));
    match (key, name) {
        (Some(key), Some(name)) => Ok((key, name)),
        _ => Err(invalid("The snapshot does not name a disk image.")),
    }
}

/// Refuses an image the planner would not read, before the agent gets a job.
async fn check_image(
    reader: &mut Reader<Store>,
    snapshot: &BlobId,
    key: &SourceKey,
    name: &str,
) -> Result<(), ApiError> {
    let manifest = reader.snapshot(snapshot).await.map_err(read_error)?;
    let (claimed, meta) = source::decode(manifest.source.as_ref())
        .map_err(|error| ApiError::Validation(error.to_string()))?;
    if claimed.as_str() != key.as_str() {
        return Err(invalid(
            "The snapshot manifest does not match its signature.",
        ));
    }
    ImageMeta::from_meta(&meta, name).map_err(|error| ApiError::Validation(error.to_string()))?;
    // the layout of a 16 TiB image holds hundreds of MB of ids while it is checked
    let _permit = IMAGE_ENQUEUE
        .acquire()
        .await
        .map_err(|error| ApiError::Internal(error.into()))?;
    let image = load_image(reader, snapshot, name)
        .await
        .map_err(read_error)?;
    let head = image.head().map_err(read_error)?;
    check_image_entry(&head, MAX_IMAGE_ENTRY).map_err(|_| {
        invalid(
            "This disk image has too many holes to restore through the server; \
             restore it with lode restore.",
        )
    })
}

#[cfg(test)]
mod tests {
    use lodestore_format::ct::{IdKind, IdRange};

    use super::*;

    #[test]
    fn owner_shift_never_maps_to_root_of_the_node() {
        let range = |kind, host| IdRange {
            kind,
            ct: 0,
            host,
            count: 65536,
        };
        assert_eq!(
            owner_shift(Some(&IdMap::default_unprivileged())).unwrap(),
            "u:0:100000:65536,g:0:100000:65536"
        );
        let to_root =
            IdMap::new(vec![range(IdKind::User, 100000), range(IdKind::Group, 0)]).unwrap();
        assert!(matches!(
            owner_shift(Some(&to_root)),
            Err(ApiError::Unprocessable("ct_idmap_unsupported", _))
        ));
        assert_eq!(owner_shift(None).unwrap(), "");
    }
}
