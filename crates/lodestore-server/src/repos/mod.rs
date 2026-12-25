pub mod agent_key;
pub mod checks;
pub mod db;
pub mod gcs_lifecycle;
pub mod object_lock;
pub mod wizard;

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

use axum::Json;
use axum::extract::{Path, State};
use lodestore_format::repo::{PendingInit, Repository};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::auth::tokens::{ReposRead, Scoped};
use crate::db::now_ms;
use crate::error::{ApiError, ErrorBody};
use crate::maintenance::check::ChecksSummary;
use crate::maintenance::check::db::repo_checks_summary;
use crate::maintenance::gc::api::{CleanupSummary, cleanup_summary_or_unknown};
use crate::repos::db::{AccessKey, RepoFull};
use crate::state::AppState;

pub(crate) const WIZARD_TTL_MS: i64 = 30 * 60 * 1000;

pub(crate) struct WizardEntry {
    pub pending: PendingInit,
    pub draft: RepositoryDraft,
    pub checks: CheckResult,
    pub expires_at: i64,
    /// Whether the check at start measured the repository with a server-signed SAS.
    pub sas_vending: bool,
}

#[derive(Default)]
pub(crate) struct Inner {
    pub wizards: HashMap<String, WizardEntry>,
    pub unlocked: HashMap<String, bool>,
    pub access: HashMap<String, Arc<tokio::sync::Mutex<()>>>,
}

impl Inner {
    pub(crate) fn purge_expired(&mut self) {
        let now = now_ms();
        self.wizards.retain(|_, w| w.expires_at > now);
    }
}

#[derive(Clone, Default)]
pub struct ReposState {
    inner: Arc<Mutex<Inner>>,
}

impl ReposState {
    pub(crate) fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Serialises a change of a repository's storage access with what a starting agent session reads and sends.
    /// Held from the database write to the last send; under it only the database and the sealer are read,
    /// never the storage.
    pub fn access_lock(&self, repository_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.lock()
            .access
            .entry(repository_id.to_string())
            .or_default()
            .clone()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LocationDto {
    pub backend: String,
    #[serde(default)]
    pub options: BTreeMap<String, String>,
}

#[derive(Clone, Deserialize, ToSchema)]
pub struct Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials").finish_non_exhaustive()
    }
}

impl From<Credentials> for AccessKey {
    fn from(c: Credentials) -> Self {
        AccessKey {
            access_key_id: c.access_key_id,
            secret_access_key: c.secret_access_key,
        }
    }
}

#[derive(Clone, Deserialize, ToSchema)]
pub struct RepositoryDraft {
    #[serde(default)]
    pub name: String,
    pub location: LocationDto,
    pub server_credentials: Option<Credentials>,
    pub agent_credentials: Option<Credentials>,
    /// Secret options of the agents' own access to the storage: `sas_token`
    /// for azblob, `credential` for gcs, `user` and `key` for sftp. Sealed on
    /// their own and never returned.
    #[serde(default)]
    #[schema(write_only)]
    pub agent_options: Option<BTreeMap<String, String>>,
    /// Create the repository even when the storage does not stop a host from
    /// changing or deleting backups, or when the check could not measure it.
    #[serde(default)]
    pub accept_weaker_guarantee: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CheckDto {
    pub id: String,
    pub status: String,
    pub error: Option<String>,
}

/// The host key an SFTP server presented on first contact.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OfferedHostKeyDto {
    /// One OpenSSH public key line.
    pub key: String,
    /// The SHA256 fingerprint of the key, as `ssh-keygen -l` prints it.
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct CheckResult {
    pub existing_repository: bool,
    pub blocking: bool,
    pub agent_key_state: String,
    /// What a host can do with this storage: `create_only_enforced`,
    /// `overwrite_keeps_old_version`, `host_can_overwrite_or_delete` or `unchecked`.
    pub guarantee_level: String,
    /// Why the level is not the strongest one, as weakness codes.
    pub guarantee_notes: Vec<String>,
    pub checks: Vec<CheckDto>,
    /// The SFTP server's host key, when the draft had none: confirm it and send it back as the `host_key` option.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_key: Option<OfferedHostKeyDto>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RepositoryBase {
    pub id: String,
    pub name: String,
    pub backend: String,
    pub location_display: String,
    pub hosts_count: i64,
    pub agent_key_state: String,
    pub checked_at: Option<i64>,
    /// The level the last check measured.
    pub guarantee_level: String,
    /// The level the user agreed to when creating or connecting the repository.
    pub guarantee_accepted: String,
    pub guarantee_checked_at: Option<i64>,
    pub unlocked: Option<bool>,
    /// Why the server refuses to open the repository, set when its config
    /// does not match what was recorded.
    pub unavailable_reason: Option<String>,
    pub cleanup: CleanupSummary,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RepositorySummary {
    #[serde(flatten)]
    pub base: RepositoryBase,
    /// The worst result of the integrity checks, from the catalog.
    pub checks: ChecksSummary,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RepositoryDetail {
    #[serde(flatten)]
    pub base: RepositoryBase,
    pub location: LocationDto,
    /// What the storage checks of the connection found.
    pub checks: Vec<CheckDto>,
    /// Why the measured level is not the strongest one, as weakness codes.
    pub guarantee_notes: Vec<String>,
}

pub(crate) fn base_of(
    row: &RepoFull,
    hosts_count: i64,
    unlocked: Option<bool>,
    cleanup: CleanupSummary,
) -> RepositoryBase {
    let location = lodestore_format::store::RepoLocation {
        backend: row.backend.clone(),
        options: row.options.clone(),
    };
    RepositoryBase {
        id: row.id.clone(),
        name: row.name.clone(),
        backend: row.backend.clone(),
        location_display: location.display(),
        hosts_count,
        agent_key_state: row.agent_key_state.clone(),
        checked_at: row.checked_at,
        guarantee_level: row.guarantee_level.clone(),
        guarantee_accepted: row.guarantee_accepted.clone(),
        guarantee_checked_at: row.guarantee_checked_at,
        unlocked,
        unavailable_reason: row.open_error.clone(),
        cleanup,
    }
}

pub(crate) async fn unlock_with_server_slot(access: &db::ServerAccess) -> anyhow::Result<()> {
    let secret = access
        .server_slot_secret
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("the repository has no server key slot"))?;
    let store = checks::open_store(&access.location, access.server_creds.as_ref())?;
    let repo = Repository::open(&store, secret).await?;
    anyhow::ensure!(
        repo.config_hash() == access.config_hash,
        "the repository config differs from the registered one"
    );
    anyhow::ensure!(
        repo.read_keys().master().as_bytes() == access.master.as_slice(),
        "the repository master key differs from the registered one"
    );
    Ok(())
}

#[utoipa::path(
    get,
    tag = "Repositories",
    summary = "List repositories",
    security(("session" = ["repos:read"])),
    path = "/api/v1/repositories",
    responses((status = 200, description = "All repositories", body = Vec<RepositorySummary>))
)]
async fn list_repositories(
    State(state): State<AppState>,
    _auth: Scoped<ReposRead>,
) -> Result<Json<Vec<RepositorySummary>>, ApiError> {
    let rows = db::list_repositories(&state).await?;
    let hosts = db::active_hosts(&state).await?;
    let cache = state.repos.lock().unlocked.clone();
    let mut out = Vec::with_capacity(rows.len());
    for r in &rows {
        out.push(RepositorySummary {
            base: base_of(
                r,
                hosts.get(&r.id).copied().unwrap_or(0),
                cache.get(&r.id).copied(),
                cleanup_summary_or_unknown(&state, &r.id).await,
            ),
            checks: repo_checks_summary(&state, &r.id).await?,
        });
    }
    Ok(Json(out))
}

#[utoipa::path(
    get,
    tag = "Repositories",
    summary = "Get a repository",
    security(("session" = ["repos:read"])),
    path = "/api/v1/repositories/{id}",
    params(("id" = String, Path, description = "Repository id")),
    responses(
        (status = 200, description = "Repository details", body = RepositoryDetail),
        (status = 404, description = "Unknown repository", body = ErrorBody),
    )
)]
async fn get_repository(
    State(state): State<AppState>,
    _auth: Scoped<ReposRead>,
    Path(id): Path<String>,
) -> Result<Json<RepositoryDetail>, ApiError> {
    let row = db::find_repository(&state, &id)
        .await?
        .ok_or_else(|| ApiError::NotFound("repository not found".into()))?;
    let unlocked = state.repos.lock().unlocked.get(&id).copied();
    let hosts = db::active_hosts(&state).await?;
    let checks = row
        .checks_json
        .as_deref()
        .map(serde_json::from_str)
        .transpose()
        .map_err(|e| ApiError::Internal(e.into()))?
        .unwrap_or_default();
    let guarantee_notes = serde_json::from_str(&row.guarantee_notes_json)
        .map_err(|e| ApiError::Internal(e.into()))?;
    Ok(Json(RepositoryDetail {
        base: base_of(
            &row,
            hosts.get(&id).copied().unwrap_or(0),
            unlocked,
            cleanup_summary_or_unknown(&state, &id).await,
        ),
        location: LocationDto {
            backend: row.backend.clone(),
            options: row.options.clone(),
        },
        checks,
        guarantee_notes,
    }))
}

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_repositories))
        .routes(routes!(get_repository))
        .merge(wizard::routes())
        .merge(agent_key::routes())
}
