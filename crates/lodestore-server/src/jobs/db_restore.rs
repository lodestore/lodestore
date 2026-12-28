//! Restore of a PostgreSQL, MySQL or MariaDB database snapshot into a new database, or over the
//! live one. The server narrows the choices and refuses early with the facts the agents last
//! reported; the agent checks the flag, the oid and the name again when the job runs, so nothing
//! an agent claims grants a right.

use std::collections::HashMap;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use lodestore_format::db::{self, DbEngine, DbMeta};
use lodestore_format::index::{hex32, parse_hex32};
use lodestore_format::pb;
use lodestore_format::source::SourceKey;
use lodestore_proto::agent::v1::restore_spec::Target;
use lodestore_proto::agent::v1::{
    ConflictPolicy, DatabaseKind, DatabaseRestoreResult, DatabaseTarget, RestoreSpec,
};
use prost::Message;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use utoipa::ToSchema;

use super::api::RestoreCreated;
use super::guest_restore::{AgentHost, MAX_REPORTED_VALUE, clip, load_hosts};
use super::restore::{RestoreRecord, conflict_name, insert_restore_job};
use crate::auth::tokens::{RestoreDbWrite, Scope, Scoped, SnapshotsRead};
use crate::browse::tree::{read_error, reader};
use crate::catalog::db_api::unreadable;
use crate::error::{ApiError, ErrorBody};
use crate::grpc::registry::CAP_DB_RESTORE;
use crate::sources::{self, Db, DbServer};
use crate::state::AppState;

const NEW_PURPOSE: &str = "restore a database into a new database";
const REPLACE_PURPOSE: &str = "replace an existing database";
/// `_before_restore_`, the date `YYYY_MM_DD` and `_N`: what the agent appends to the name of the database it replaces.
const DERIVED_SUFFIX: usize = 28;
pub(super) const MAX_MANIFEST_BYTES: usize = 64 << 10;
/// The agent's report keeps at most this many roles and properties.
const MAX_REPORTED_LIST: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum DbRestoreMode {
    /// Restore into a database that does not exist yet.
    New,
    /// Replace the live database the snapshot was taken from.
    Replace,
}

#[derive(Deserialize, ToSchema)]
pub struct DbRestoreBody {
    pub snapshot_id: String,
    /// The host of the database server to restore on.
    pub target_host_id: String,
    /// The server on that host, as `server_id` of the targets of the snapshot.
    pub server_id: String,
    pub mode: DbRestoreMode,
    /// The name of the new database; required for `new`, not allowed for `replace`.
    pub name: Option<String>,
    /// Must be true to restore a snapshot that nothing signed into a new database; such a snapshot cannot replace one.
    #[serde(default)]
    pub accept_unverified: bool,
    /// PostgreSQL replace only: the oid of the database the user confirmed, from `replace_database.oid` of the targets.
    #[serde(default)]
    pub expected_oid: Option<u32>,
}

/// The database a restore job creates or replaces.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DbRestoreRecord {
    pub engine: String,
    pub server_id: String,
    pub port: u16,
    pub source_database: String,
    pub database: String,
    pub replace: bool,
    /// The snapshot was taken on another host than the one that restores it: the SQL of the dump runs there.
    pub cross_host: bool,
}

#[derive(Serialize, ToSchema)]
pub struct DbRestoreInfo {
    /// `postgres`, `mysql` or `mariadb`.
    pub engine: String,
    pub server_id: String,
    pub port: u16,
    /// The database the snapshot holds.
    pub source_database: String,
    /// The database the restore creates or replaces.
    pub database: String,
    pub replace: bool,
    pub source_hostname: String,
    /// The snapshot comes from another host than the one that restores it.
    pub cross_host: bool,
}

impl DbRestoreInfo {
    pub(crate) fn of(record: DbRestoreRecord, source_hostname: &str) -> Self {
        DbRestoreInfo {
            engine: record.engine,
            server_id: record.server_id,
            port: record.port,
            source_database: record.source_database,
            database: record.database,
            replace: record.replace,
            source_hostname: source_hostname.to_owned(),
            cross_host: record.cross_host,
        }
    }
}

/// What the agent reports about the database it restored. It is the agent's claim, clipped:
/// strings of at most 256 bytes, at most 64 roles and 64 properties.
#[derive(Debug, Default, Serialize, Deserialize, ToSchema)]
#[serde(default)]
pub struct DbResultDto {
    pub database: String,
    pub replaced: bool,
    /// The name the replaced database was renamed to.
    pub before_name: String,
    pub roles_created: Vec<String>,
    pub roles_created_total: u32,
    /// The path of the restore journal on the host.
    pub journal: String,
    /// MySQL and MariaDB events restored in the disabled state.
    pub events_disabled: u32,
    /// Properties of the database not applied to a new database: acl, settings, comment, connlimit.
    pub props_not_applied: Vec<String>,
}

pub fn db_result(report: &DatabaseRestoreResult) -> DbResultDto {
    let list = |items: &[String]| {
        items
            .iter()
            .take(MAX_REPORTED_LIST)
            .map(|item| clip(item, MAX_REPORTED_VALUE))
            .collect()
    };
    DbResultDto {
        database: clip(&report.database, MAX_REPORTED_VALUE),
        replaced: report.replaced,
        before_name: clip(&report.before_name, MAX_REPORTED_VALUE),
        roles_created: list(&report.roles_created),
        roles_created_total: report.roles_created_total,
        journal: clip(&report.journal, MAX_REPORTED_VALUE),
        events_disabled: report.events_disabled,
        props_not_applied: list(&report.props_not_applied),
    }
}

/// A valid name for a new database: 1 to 63 bytes for PostgreSQL, 1 to 64 characters without a
/// space at the end for MySQL and MariaDB, and no NUL.
pub(crate) fn valid_db_name(engine: DbEngine, name: &str) -> bool {
    if name.is_empty() || name.contains('\0') {
        return false;
    }
    match engine {
        DbEngine::Postgres => name.len() <= 63,
        DbEngine::Mysql | DbEngine::Mariadb => name.chars().count() <= 64 && !name.ends_with(' '),
    }
}

/// Whether the names the agent derives from `db` when it replaces it fit the engine.
pub(crate) fn derived_fits(engine: DbEngine, db: &str) -> bool {
    match engine {
        DbEngine::Postgres => db.len() + DERIVED_SUFFIX <= 63,
        DbEngine::Mysql | DbEngine::Mariadb => db.chars().count() + DERIVED_SUFFIX <= 64,
    }
}

/// `(major, minor)` of a server version such as `16.4`, `8.0.36` or `11.4.2-MariaDB`.
fn version_of(text: &str) -> Option<(u32, u32)> {
    let head = text
        .trim()
        .split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .next()?;
    let mut numbers = head.split('.').map(str::parse::<u32>);
    let major = numbers.next()?.ok()?;
    let minor = numbers.next().and_then(Result::ok).unwrap_or(0);
    Some((major, minor))
}

#[derive(Debug, PartialEq, Eq)]
enum Fit {
    Fits,
    Older,
    /// The server did not say its version, or not in a form that can be read.
    Unknown,
}

/// A server restores a dump of its own version or an older one: the major version for
/// PostgreSQL, major and minor for MySQL and MariaDB.
fn fit(engine: DbEngine, server_version: Option<&str>, dump_version: &str) -> Fit {
    let Some(server) = server_version.and_then(version_of) else {
        return Fit::Unknown;
    };
    let Some(dump) = version_of(dump_version) else {
        return Fit::Fits;
    };
    let fits = match engine {
        DbEngine::Postgres => server.0 >= dump.0,
        DbEngine::Mysql | DbEngine::Mariadb => server >= dump,
    };
    if fits { Fit::Fits } else { Fit::Older }
}

/// A snapshot of a database as the catalog lists it.
struct DbRow {
    id: String,
    raw: lodestore_format::crypto::BlobId,
    repository_id: String,
    host_id: Option<String>,
    hostname: String,
    verified: bool,
    source_type: String,
    source_ref: String,
}

async fn load_db_row(state: &AppState, snapshot_id: &str) -> Result<DbRow, ApiError> {
    let unknown = || ApiError::NotFound("The snapshot was not found.".into());
    let raw = parse_hex32(snapshot_id).ok_or_else(unknown)?;
    let id = hex32(&raw);
    let row = sqlx::query(
        "SELECT s.repository_id, s.host_id, s.verified_at, s.source_type, s.source_ref, \
         COALESCE(a.hostname, s.hostname) AS hostname \
         FROM snapshots s LEFT JOIN agents a ON a.id = s.host_id WHERE s.id = $1",
    )
    .bind(&id)
    .fetch_optional(&state.db.pool)
    .await?
    .ok_or_else(unknown)?;
    let source_type: String = row.try_get("source_type")?;
    if !matches!(source_type.as_str(), "postgres" | "mysql") {
        return Err(ApiError::Unprocessable(
            "restore_snapshot_not_db",
            "This snapshot is not of a PostgreSQL, MySQL or MariaDB database.".into(),
        ));
    }
    Ok(DbRow {
        id,
        raw,
        repository_id: row.try_get("repository_id")?,
        host_id: row.try_get("host_id")?,
        hostname: row.try_get("hostname")?,
        verified: row.try_get::<Option<i64>, _>("verified_at")?.is_some(),
        source_type,
        source_ref: row.try_get("source_ref")?,
    })
}

/// The manifest of a database snapshot, checked, with what the restore needs of it.
struct Opened {
    row: DbRow,
    key: SourceKey,
    meta: DbMeta,
    /// The part of the manifest the agent checks again itself.
    manifest: Vec<u8>,
}

impl Opened {
    /// The system identifier or server uuid of the key.
    fn server(&self) -> &str {
        self.key.as_str().split('/').nth(1).unwrap_or_default()
    }

    /// The oid of the database in the key; PostgreSQL only.
    fn key_oid(&self) -> Option<u32> {
        (self.meta.engine == DbEngine::Postgres)
            .then(|| self.key.as_str().split('/').nth(2)?.parse().ok())
            .flatten()
    }
}

async fn open_db(state: &AppState, row: DbRow) -> Result<Opened, ApiError> {
    let repository = reader(state, &row.repository_id)
        .await
        .map_err(read_error)?;
    let manifest = repository.snapshot(&row.raw).await.map_err(read_error)?;
    let (key, meta) = db::check_manifest(&manifest).map_err(|e| unreadable(&e))?;
    if meta.engine.source_type().as_str() != row.source_type || key.as_str() != row.source_ref {
        return Err(ApiError::Unprocessable(
            "db_snapshot_unreadable",
            "The manifest of the database snapshot does not match what the catalog has signed."
                .into(),
        ));
    }
    let manifest = pb::Snapshot {
        paths: manifest.paths,
        source: manifest.source,
        ..Default::default()
    }
    .encode_to_vec();
    if manifest.len() > MAX_MANIFEST_BYTES {
        return Err(ApiError::Unprocessable(
            "db_snapshot_unreadable",
            "The manifest of the database snapshot is too large.".into(),
        ));
    }
    Ok(Opened {
        row,
        key,
        meta,
        manifest,
    })
}

fn fresh(host: &AgentHost) -> bool {
    host.stored
        .as_ref()
        .is_some_and(|s| sources::is_fresh(s.collected_at, crate::db::now_ms()))
}

fn can_restore(host: &AgentHost) -> bool {
    host.capabilities.iter().any(|c| c == CAP_DB_RESTORE)
}

/// The database of the snapshot as it is named now on `server`.
fn current<'a>(server: &'a DbServer, meta: &DbMeta) -> Option<&'a Db> {
    server
        .databases
        .as_ref()?
        .iter()
        .find(|d| d.name == meta.database)
}

#[derive(Serialize, ToSchema)]
pub struct DbSourceRef {
    pub host_id: Option<String>,
    pub hostname: String,
    pub server_id: String,
    /// The database the snapshot holds.
    pub database: String,
}

/// The database a replace would write over: the one that carries the name of the snapshot now.
#[derive(Serialize, ToSchema)]
pub struct DbReplaceTarget {
    pub name: String,
    /// PostgreSQL only.
    pub oid: Option<u32>,
}

#[derive(Serialize, ToSchema)]
pub struct DbTargetServer {
    pub host_id: String,
    pub hostname: String,
    /// Empty for a server that could not be reached.
    pub server_id: String,
    pub port: u16,
    pub version: Option<String>,
    /// `postgres`, `mysql` or `mariadb`.
    pub engine: String,
    pub compatible: bool,
    /// One of `older_than_dump`, `unreachable`, `agent_outdated`.
    pub reason: Option<String>,
    /// The server the snapshot was taken from, on the same host.
    pub is_source: bool,
    pub replace_allowed: bool,
    /// One of `not_source`, `agent_outdated`, `unreachable`, `older_than_dump`, `disabled`, `missing`.
    pub replace_reason: Option<String>,
    /// Set on the source server when it has a database with the name of the snapshot.
    pub replace_database: Option<DbReplaceTarget>,
    /// PostgreSQL only: the database that carries the name now is not the one the snapshot was taken from, so the database was replaced after the snapshot.
    pub replaced_since: bool,
    /// The databases of the server, for the check that a new name is free.
    pub databases: Vec<String>,
}

#[derive(Serialize, ToSchema)]
pub struct DbRestoreTargets {
    /// `postgres`, `mysql` or `mariadb`.
    pub engine: String,
    pub source: DbSourceRef,
    pub targets: Vec<DbTargetServer>,
}

fn targets_of(opened: &Opened, hosts: &[AgentHost]) -> Vec<DbTargetServer> {
    let meta = &opened.meta;
    let mut targets = Vec::new();
    for host in hosts {
        let Some(stored) = &host.stored else { continue };
        let is_fresh = fresh(host);
        let outdated = !can_restore(host);
        for server in stored
            .discovery
            .servers
            .iter()
            .filter(|s| s.engine.as_str() == meta.engine.as_str())
        {
            let version = fit(meta.engine, server.version.as_deref(), &meta.server_version);
            let reason = if !is_fresh
                || server.unreachable
                || server.databases.is_none()
                || version == Fit::Unknown
            {
                Some("unreachable")
            } else if outdated {
                Some("agent_outdated")
            } else if version == Fit::Older {
                Some("older_than_dump")
            } else {
                None
            };
            let is_source = opened.row.host_id.as_deref() == Some(host.id.as_str())
                && !server.server_id.is_empty()
                && server.server_id == opened.server();
            let replace_database = is_source
                .then(|| current(server, meta))
                .flatten()
                .map(|db| DbReplaceTarget {
                    name: db.name.clone(),
                    oid: db.oid,
                });
            let replaced_since = replace_database
                .as_ref()
                .is_some_and(|r| r.oid.is_some() && r.oid != opened.key_oid());
            let replace_reason = if !is_source {
                Some("not_source")
            } else if reason.is_some() {
                reason
            } else if !stored.discovery.db_in_place_allowed {
                Some("disabled")
            } else if replace_database.is_none() {
                Some("missing")
            } else {
                None
            };
            targets.push(DbTargetServer {
                host_id: host.id.clone(),
                hostname: host.hostname.clone(),
                server_id: server.server_id.clone(),
                port: server.port,
                version: server.version.clone(),
                engine: server.engine.as_str().to_owned(),
                compatible: reason.is_none(),
                reason: reason.map(str::to_owned),
                is_source,
                replace_allowed: replace_reason.is_none(),
                replace_reason: replace_reason.map(str::to_owned),
                replace_database,
                replaced_since,
                databases: if is_fresh {
                    server
                        .databases
                        .iter()
                        .flatten()
                        .map(|d| d.name.clone())
                        .collect()
                } else {
                    Vec::new()
                },
            });
        }
    }
    targets.sort_by(|a, b| {
        (!a.is_source, &a.hostname, a.port).cmp(&(!b.is_source, &b.hostname, b.port))
    });
    targets
}

#[utoipa::path(
    get,
    tag = "Restore",
    summary = "List where a database snapshot can be restored",
    description = "The database servers of the hosts, with whether each can take the snapshot and why not, the server the snapshot was taken from, whether the database can be replaced there and which database a replace would write over, and the names of the databases of each server. All of it is what the agents last reported; the agent checks again when the job runs.",
    security(("session" = []), ("bearer" = ["snapshots:read"])),
    path = "/api/v1/restore/snapshots/{id}/database/targets",
    params(("id" = String, Path, description = "Snapshot id")),
    responses(
        (status = 200, description = "The database servers the snapshot can be restored on", body = DbRestoreTargets),
        (status = 403, description = "The token lacks `snapshots:read`", body = ErrorBody),
        (status = 404, description = "Unknown snapshot, or gone from storage", body = ErrorBody),
        (status = 422, description = "`restore_snapshot_not_db`: the snapshot is not of a database; `db_snapshot_unreadable`: the snapshot does not have the layout of a database snapshot", body = ErrorBody),
        (status = 502, description = "The repository storage is unavailable", body = ErrorBody),
    )
)]
pub async fn db_restore_targets(
    State(state): State<AppState>,
    _auth: Scoped<SnapshotsRead>,
    Path(id): Path<String>,
) -> Result<Json<DbRestoreTargets>, ApiError> {
    let row = load_db_row(&state, &id).await?;
    let opened = open_db(&state, row).await?;
    let hosts = load_hosts(&state).await?;
    let targets = targets_of(&opened, &hosts);
    Ok(Json(DbRestoreTargets {
        engine: opened.meta.engine.as_str().to_owned(),
        source: DbSourceRef {
            host_id: opened.row.host_id.clone(),
            hostname: opened.row.hostname.clone(),
            server_id: opened.server().to_owned(),
            database: opened.meta.database.clone(),
        },
        targets,
    }))
}

fn kind_of(engine: DbEngine) -> DatabaseKind {
    match engine {
        DbEngine::Postgres => DatabaseKind::Postgres,
        DbEngine::Mysql | DbEngine::Mariadb => DatabaseKind::Mysql,
    }
}

#[utoipa::path(
    post,
    tag = "Restore",
    summary = "Restore a database snapshot into a new database or over the live one",
    description = "`mode: new` restores into a database that does not exist yet and needs `restore:db`. `mode: replace` replaces the live database that carries the name of the snapshot on the server the snapshot was taken from, and needs `restore:db-in-place` and, for a session, the password entered in the last 15 minutes. The SQL of the dump runs on the target host with the rights of the agent's database login, whichever host took the snapshot.",
    security(("session" = [], "csrf" = []), ("bearer" = ["restore:db"]), ("bearer" = ["restore:db-in-place"])),
    path = "/api/v1/restores/database",
    request_body = DbRestoreBody,
    responses(
        (status = 201, description = "The restore job is queued", body = RestoreCreated),
        (status = 400, description = "`validation`: `name` is missing for `new`, given for `replace`, or not a valid database name; `expected_oid` is missing for a PostgreSQL `replace` or given for anything else; `restore_unverified_in_place`: nothing signed the snapshot, so it cannot replace a database; `restore_unverified_not_confirmed`: nothing signed the snapshot and `accept_unverified` is not set; `db_in_place_disabled`: the host does not allow replacing a database", body = ErrorBody),
        (status = 403, description = "The token lacks `restore:db` for a new database or `restore:db-in-place` to replace one; or `step_up_required`: a session replaces a database and the password was not entered in the last 15 minutes", body = ErrorBody),
        (status = 404, description = "Unknown snapshot, host or server; `db_not_found`: the database of the snapshot is not on the server now", body = ErrorBody),
        (status = 409, description = "`db_exists`: the server has a database with this name; `db_target_changed`: the database to replace is not the one with `expected_oid` now; `db_facts_stale`: the host has not listed its databases in the last 15 minutes; `db_server_unreachable`: the agent could not reach the server", body = ErrorBody),
        (status = 422, description = "`restore_snapshot_not_db`: the snapshot is not of a database; `db_snapshot_unreadable`: the snapshot cannot be read; `restore_agent_outdated`: the agent cannot restore databases; `db_target_incompatible`: the server is of another engine, or older than the one that took the dump; `db_replace_other_server`: a replace targets another server than the snapshot was taken from; `db_name_too_long`: the names derived from the database do not fit the engine", body = ErrorBody),
        (status = 502, description = "The repository storage is unavailable", body = ErrorBody),
    )
)]
pub async fn create_db_restore(
    State(state): State<AppState>,
    auth: Scoped<RestoreDbWrite>,
    Json(body): Json<DbRestoreBody>,
) -> Result<(StatusCode, Json<RestoreCreated>), ApiError> {
    let replace = body.mode == DbRestoreMode::Replace;
    if replace {
        auth.require_also(Scope::RestoreDbInPlace, REPLACE_PURPOSE)?;
        auth.require_step_up()?;
    } else {
        auth.require_also(Scope::RestoreDb, NEW_PURPOSE)?;
    }
    let row = load_db_row(&state, &body.snapshot_id).await?;
    let invalid = |text: &str| ApiError::BadRequest("validation", text.to_owned());
    match (&body.name, replace) {
        (None, false) => return Err(invalid("Give name, the name of the new database.")),
        (Some(_), true) => return Err(invalid("A replace keeps the name; leave name out.")),
        (Some(name), false) => {
            let engine = if row.source_type == "postgres" {
                DbEngine::Postgres
            } else {
                DbEngine::Mysql
            };
            if !valid_db_name(engine, name) {
                return Err(invalid(
                    "A database name is 1 to 63 bytes for PostgreSQL and 1 to 64 characters \
                     without a space at the end for MySQL and MariaDB, and has no NUL.",
                ));
            }
        }
        (None, true) => {}
    }
    match (replace && row.source_type == "postgres", body.expected_oid) {
        (true, None) => {
            return Err(invalid(
                "Give expected_oid, the oid of the database to replace, from the targets.",
            ));
        }
        (false, Some(_)) => {
            return Err(invalid(
                "expected_oid is for replacing a PostgreSQL database; leave it out.",
            ));
        }
        _ => {}
    }
    if !row.verified && replace {
        return Err(ApiError::BadRequest(
            "restore_unverified_in_place",
            "Nothing signed this snapshot, so it may not come from the database it names. \
             Restore it as a new database."
                .into(),
        ));
    }
    if !row.verified && !body.accept_unverified {
        return Err(ApiError::BadRequest(
            "restore_unverified_not_confirmed",
            "Nothing signed this snapshot. Confirm the restore to restore it as a new database."
                .into(),
        ));
    }

    let hosts = load_hosts(&state).await?;
    let target = hosts
        .iter()
        .find(|h| h.id == body.target_host_id)
        .ok_or_else(|| ApiError::NotFound("The host was not found.".into()))?;
    let hostname = &target.hostname;
    if !can_restore(target) {
        return Err(ApiError::Unprocessable(
            "restore_agent_outdated",
            format!("The agent on {hostname} cannot restore databases yet. Update the agent."),
        ));
    }
    let stored = target.stored.as_ref().filter(|_| fresh(target)).ok_or_else(|| {
        ApiError::ConflictCode(
            "db_facts_stale",
            format!(
                "The host {hostname} has not listed its databases in the last 15 minutes. Check that the \
                 agent is connected and try again."
            ),
        )
    })?;
    let server = stored
        .discovery
        .servers
        .iter()
        .find(|s| !s.server_id.is_empty() && s.server_id == body.server_id)
        .ok_or_else(|| {
            ApiError::NotFound(format!(
                "The host {hostname} has no database server {}.",
                body.server_id
            ))
        })?;
    if server.unreachable || server.databases.is_none() {
        return Err(ApiError::ConflictCode(
            "db_server_unreachable",
            format!(
                "The agent on {hostname} could not reach the database server on port {}. \
                 Check its login in agent.yaml and try again.",
                server.port
            ),
        ));
    }

    let opened = open_db(&state, row).await?;
    let meta = &opened.meta;
    if server.engine.as_str() != meta.engine.as_str() {
        return Err(ApiError::Unprocessable(
            "db_target_incompatible",
            format!(
                "The snapshot is of a {} database and the server on {hostname} is {}.",
                meta.engine.as_str(),
                server.engine.as_str()
            ),
        ));
    }
    if fit(meta.engine, server.version.as_deref(), &meta.server_version) != Fit::Fits {
        return Err(ApiError::Unprocessable(
            "db_target_incompatible",
            format!(
                "The server on {hostname} is {} and the dump was made by {}. A server restores \
                 dumps of its own version or an older one.",
                server.version.as_deref().unwrap_or("of an unknown version"),
                meta.server_version
            ),
        ));
    }

    let (database, expected_oid) = if replace {
        let is_source = opened.row.host_id.as_deref() == Some(target.id.as_str())
            && server.server_id == opened.server();
        if !is_source {
            return Err(ApiError::Unprocessable(
                "db_replace_other_server",
                format!(
                    "A database is replaced only on the server the snapshot was taken from, \
                     and that is not the server on {hostname}. Restore it as a new database."
                ),
            ));
        }
        let live = current(server, meta).ok_or_else(|| {
            ApiError::NotFoundCode(
                "db_not_found",
                format!(
                    "The database {} is not on {hostname} now. Restore the snapshot as a new database instead.",
                    meta.database
                ),
            )
        })?;
        if !stored.discovery.db_in_place_allowed {
            return Err(ApiError::BadRequest(
                "db_in_place_disabled",
                format!(
                    "Replacing databases is turned off on {hostname}. Set \
                     restore.allow_db_in_place: true in /etc/lodestore/agent.yaml on the host, \
                     then restore again."
                ),
            ));
        }
        if !derived_fits(meta.engine, &meta.database) {
            return Err(ApiError::Unprocessable(
                "db_name_too_long",
                format!(
                    "The names a replace derives from {} do not fit in the limit of {}.",
                    meta.database,
                    if meta.engine == DbEngine::Postgres {
                        "63 bytes"
                    } else {
                        "64 characters"
                    }
                ),
            ));
        }
        if body.expected_oid.is_some_and(|oid| live.oid != Some(oid)) {
            return Err(ApiError::ConflictCode(
                "db_target_changed",
                format!(
                    "The database {} on {hostname} is not the database that was confirmed; look at the \
                     targets again.",
                    meta.database
                ),
            ));
        }
        (meta.database.clone(), body.expected_oid.unwrap_or(0))
    } else {
        let name = body.name.unwrap_or_default();
        if server
            .databases
            .iter()
            .flatten()
            .any(|database| database.name == name)
        {
            return Err(ApiError::ConflictCode(
                "db_exists",
                format!(
                    "The database {name} already exists on the server on {hostname}. Choose another name."
                ),
            ));
        }
        (name, 0)
    };

    let spec = RestoreSpec {
        snapshot_id: opened.row.id.clone(),
        conflict: ConflictPolicy::Unspecified as i32,
        target: Some(Target::Database(DatabaseTarget {
            database: database.clone(),
            in_place: replace,
            kind: kind_of(meta.engine) as i32,
            server_id: server.server_id.clone(),
            port: u32::from(server.port),
            expected_oid,
            source_engine: meta.engine.as_str().to_owned(),
            dump_client_version: meta.client_version.clone(),
            create: meta
                .create
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect::<HashMap<_, _>>(),
            source_size: meta.db_size,
            manifest: opened.manifest.clone(),
        })),
        ..Default::default()
    };
    let record = RestoreRecord {
        snapshot_id: opened.row.id.clone(),
        source_repository_id: opened.row.repository_id.clone(),
        source_host_id: opened.row.host_id.clone(),
        source_hostname: opened.row.hostname.clone(),
        items_b64: [meta.engine.dump_file(), meta.engine.side_file()]
            .iter()
            .map(|name| data_encoding::BASE64URL_NOPAD.encode(&[b"/", *name].concat()))
            .collect(),
        destination: String::new(),
        in_place: replace,
        conflict: conflict_name(ConflictPolicy::Unspecified).to_string(),
        restore_owners: false,
        started_by: auth.actor(),
        started_by_id: Some(auth.user_id().to_owned()),
        image: None,
        guest: None,
        database: Some(DbRestoreRecord {
            engine: meta.engine.as_str().to_owned(),
            server_id: server.server_id.clone(),
            port: server.port,
            source_database: meta.database.clone(),
            database,
            replace,
            cross_host: opened.row.host_id.as_deref() != Some(target.id.as_str()),
        }),
        pitr: None,
    };
    let job_id = insert_restore_job(&state, &target.id, &spec, &record).await?;
    Ok((StatusCode::CREATED, Json(RestoreCreated { job_id })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_follow_the_engine() {
        assert!(valid_db_name(DbEngine::Postgres, &"a".repeat(63)));
        assert!(!valid_db_name(DbEngine::Postgres, &"a".repeat(64)));
        assert!(valid_db_name(DbEngine::Mysql, &"é".repeat(64)));
        assert!(!valid_db_name(DbEngine::Mysql, &"é".repeat(65)));
        assert!(!valid_db_name(DbEngine::Mariadb, "shop "));
        assert!(valid_db_name(DbEngine::Postgres, "shop "));
        for engine in DbEngine::ALL {
            assert!(!valid_db_name(engine, ""));
            assert!(!valid_db_name(engine, "sh\0op"));
        }
    }

    #[test]
    fn derived_names_fit_like_the_agents() {
        assert!(derived_fits(DbEngine::Postgres, &"a".repeat(35)));
        assert!(!derived_fits(DbEngine::Postgres, &"a".repeat(36)));
        assert!(derived_fits(DbEngine::Mysql, &"é".repeat(36)));
        assert!(!derived_fits(DbEngine::Mysql, &"é".repeat(37)));
    }

    #[test]
    fn versions_compare_by_engine() {
        assert_eq!(version_of("11.4.2-MariaDB"), Some((11, 4)));
        assert_eq!(version_of("17beta1"), Some((17, 0)));
        assert_eq!(version_of("PostgreSQL 16"), None);
        assert_eq!(fit(DbEngine::Postgres, Some("16.1"), "16.4"), Fit::Fits);
        assert_eq!(fit(DbEngine::Postgres, Some("15.9"), "16.0"), Fit::Older);
        assert_eq!(fit(DbEngine::Mysql, Some("8.0.36"), "8.4.0"), Fit::Older);
        assert_eq!(fit(DbEngine::Mariadb, Some("11.4.2"), "10.11.6"), Fit::Fits);
        assert_eq!(fit(DbEngine::Mysql, None, "8.0"), Fit::Unknown);
        assert_eq!(fit(DbEngine::Mysql, Some("8.0"), ""), Fit::Fits);
    }
}
