//! Who can sign in, managed by an administrator. Nobody but the user ever knows
//! a password: an invitation is a single-use link with which they set their own.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use lodestore_format::audit::Scalar;
use serde::{Deserialize, Serialize};
use sqlx::any::AnyRow;
use sqlx::{AnyConnection, Row};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use super::access::{Right, SessionScope, UserRole};
use super::links::{LINK_PREFIX, LIVE};
use super::tokens::{Scoped, UsersRead, UsersWrite};
use super::{begin_access_change, check_username, random_token};
use crate::audit;
use crate::config::Config;
use crate::db::now_ms;
use crate::error::{ApiError, ErrorBody};
use crate::hosts::tokens::hash_secret;
use crate::jobs::restore::cancel_queued_restores;
use crate::state::AppState;

const INVITE_TTL_MS: i64 = 72 * 3_600_000;
const RESET_TTL_MS: i64 = 24 * 3_600_000;
const BAD_USERNAME: &str =
    "A username can't start or end with a space or contain invisible characters.";
const RESERVED_USERNAME: &str = "Lodestore uses this name itself. Choose another one.";
const WRITE: [Right; 1] = [Right::Session(SessionScope::UsersWrite)];

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum UserState {
    Active,
    /// Has not set a first password yet.
    Invited,
    /// The password was reset and no new one is set yet.
    ResetPending,
    Disabled,
}

#[derive(Serialize, ToSchema)]
pub struct UserItem {
    pub id: String,
    pub username: String,
    /// `null` when the stored role is not one this version knows.
    pub role: Option<UserRole>,
    pub state: UserState,
    /// When the unused link stops working; `null` when no link of this user works.
    pub link_expires_at: Option<i64>,
    pub last_sign_in_at: Option<i64>,
    /// How many of the user's API tokens are neither revoked nor expired.
    pub api_tokens: i64,
}

#[derive(Deserialize, ToSchema)]
pub struct RoleChange {
    pub role: UserRole,
}

#[derive(Deserialize, ToSchema)]
pub struct NewUser {
    /// The name they sign in with. It cannot be changed later.
    pub username: String,
    pub role: UserRole,
}

#[derive(Serialize, ToSchema)]
pub struct UserLink {
    /// Shown only in this response. Anyone who has it can take the account.
    pub url: String,
    pub expires_at: i64,
}

#[derive(Serialize, ToSchema)]
pub struct UserCreated {
    pub user: UserItem,
    pub link: UserLink,
}

/// A new link and what the database keeps of it. The secret is in the fragment,
/// which a browser never sends to a server or a proxy log.
fn new_link(config: &Config, ttl_ms: i64) -> (UserLink, Vec<u8>) {
    let secret = format!("{LINK_PREFIX}{}", random_token());
    let link = UserLink {
        url: format!("{}/join#{secret}", config.public_url.trim_end_matches('/')),
        expires_at: now_ms() + ttl_ms,
    };
    (link, hash_secret(secret.as_bytes()))
}

fn invisible(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}')
}

/// Names that mean something else where the server records who did a thing.
fn reserved(name: &str) -> bool {
    let name = name.to_lowercase();
    name.starts_with("token:") || matches!(name.as_str(), "anomaly" | "schedule" | "server")
}

/// Stricter than the sign-in check: a name is never renamed, and existing names
/// are left as they are.
pub(super) fn check_new_username(name: &str) -> Result<(), &'static str> {
    check_username(name)?;
    if name.starts_with(char::is_whitespace)
        || name.ends_with(char::is_whitespace)
        || name.contains(invisible)
    {
        return Err(BAD_USERNAME);
    }
    if reserved(name) {
        return Err(RESERVED_USERNAME);
    }
    Ok(())
}

/// Whether a user has this name or one that differs only in case. Compared here, because
/// SQLite lowers ASCII letters only.
async fn name_is_taken(conn: &mut AnyConnection, name: &str) -> Result<bool, sqlx::Error> {
    let wanted = name.to_lowercase();
    for row in sqlx::query("SELECT username FROM admin_users")
        .fetch_all(conn)
        .await?
    {
        if row.try_get::<String, _>("username")?.to_lowercase() == wanted {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Withdraws every unused link that `user_id` created.
pub(crate) async fn drop_links_created_by(
    conn: &mut AnyConnection,
    user_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE admin_users SET link_hash = NULL, link_expires_at = NULL, link_created_by = NULL \
         WHERE link_created_by = $1",
    )
    .bind(user_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// Refuses a change that would leave nobody who can sign in as an administrator.
/// Only sound on a transaction that holds `users_lock`.
async fn ensure_an_admin_remains(conn: &mut AnyConnection) -> Result<(), ApiError> {
    let left: i64 = sqlx::query(
        "SELECT COUNT(*) AS n FROM admin_users \
         WHERE role = 'admin' AND disabled_at IS NULL AND password_hash <> ''",
    )
    .fetch_one(conn)
    .await?
    .try_get("n")?;
    if left == 0 {
        return Err(ApiError::ConflictCode(
            "last_admin",
            "You are the only administrator. Make someone else an administrator first.".into(),
        ));
    }
    Ok(())
}

/// Whether the user of `id`, who is not disabled, has already set a first password.
async fn has_joined(conn: &mut AnyConnection, id: &str) -> Result<bool, ApiError> {
    let row = sqlx::query("SELECT joined_at, disabled_at FROM admin_users WHERE id = $1")
        .bind(id)
        .fetch_optional(conn)
        .await?
        .ok_or_else(unknown_user)?;
    if row.try_get::<Option<i64>, _>("disabled_at")?.is_some() {
        return Err(ApiError::ConflictCode(
            "user_disabled",
            "This user is disabled. Enable them first.".into(),
        ));
    }
    Ok(row.try_get::<Option<i64>, _>("joined_at")?.is_some())
}

fn item_from_row(row: &AnyRow) -> Result<UserItem, sqlx::Error> {
    let state = if row.try_get::<Option<i64>, _>("disabled_at")?.is_some() {
        UserState::Disabled
    } else if row.try_get::<Option<i64>, _>("joined_at")?.is_none() {
        UserState::Invited
    } else if row.try_get::<String, _>("password_hash")?.is_empty() {
        UserState::ResetPending
    } else {
        UserState::Active
    };
    Ok(UserItem {
        id: row.try_get("id")?,
        username: row.try_get("username")?,
        role: UserRole::parse(&row.try_get::<String, _>("role")?),
        state,
        link_expires_at: row.try_get("live_until")?,
        last_sign_in_at: row.try_get("last_sign_in_at")?,
        api_tokens: row.try_get("api_tokens")?,
    })
}

#[utoipa::path(
    get,
    tag = "Users",
    operation_id = "list_users",
    summary = "List users",
    security(("session" = ["users:read"], "csrf" = [])),
    path = "/api/v1/users",
    responses(
        (status = 200, description = "Every user, by name", body = Vec<UserItem>),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "The role does not include `users:read`; an API token cannot hold it", body = ErrorBody),
    )
)]
async fn list_users(
    State(state): State<AppState>,
    _: Scoped<UsersRead>,
) -> Result<Json<Vec<UserItem>>, ApiError> {
    let users = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT id, username, role, password_hash, disabled_at, joined_at, last_sign_in_at, \
         CASE WHEN {LIVE} THEN link_expires_at END AS live_until, \
         COALESCE(held.n, 0) AS api_tokens \
         FROM admin_users LEFT JOIN ( \
             SELECT owner_user_id, COUNT(*) AS n FROM api_tokens \
             WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > $1) \
             GROUP BY owner_user_id \
         ) AS held ON held.owner_user_id = admin_users.id \
         ORDER BY username"
    )))
    .bind(now_ms())
    .fetch_all(&state.db.pool)
    .await?
    .iter()
    .map(item_from_row)
    .collect::<Result<_, _>>()?;
    Ok(Json(users))
}

#[utoipa::path(
    post,
    tag = "Users",
    operation_id = "create_user",
    summary = "Invite a user",
    description = "Answers with a link that works once, for 72 hours. The server sends no email: \
        pass the link to the person privately.",
    security(("session" = ["users:write"], "csrf" = [])),
    path = "/api/v1/users",
    request_body = NewUser,
    responses(
        (status = 201, description = "The user is created; the link is shown only in this response", body = UserCreated),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`forbidden`: the role does not include `users:write`. `step_up_required`: the password was not entered in the last 15 minutes", body = ErrorBody),
        (status = 409, description = "`username_taken`: a user has this name, or one that differs only in case", body = ErrorBody),
        (status = 422, description = "Invalid name or role", body = ErrorBody),
    )
)]
async fn create_user(
    State(state): State<AppState>,
    auth: Scoped<UsersWrite>,
    Json(input): Json<NewUser>,
) -> Result<(StatusCode, Json<UserCreated>), ApiError> {
    auth.require_step_up()?;
    let session = auth.session()?;
    check_new_username(&input.username).map_err(|m| ApiError::Validation(m.into()))?;
    let (link, hash) = new_link(&state.config, INVITE_TTL_MS);
    let id = uuid::Uuid::now_v7().to_string();
    let mut tx = begin_access_change(&state, session, &WRITE).await?;
    if name_is_taken(&mut tx, &input.username).await? {
        return Err(ApiError::ConflictCode(
            "username_taken",
            "This name is already taken.".into(),
        ));
    }
    sqlx::query(
        "INSERT INTO admin_users (id, username, password_hash, role, auth_source, created_at, \
         link_hash, link_expires_at, link_created_by) \
         VALUES ($1, $2, '', $3, 'local', $4, $5, $6, $7)",
    )
    .bind(&id)
    .bind(&input.username)
    .bind(input.role.as_str())
    .bind(now_ms())
    .bind(hash)
    .bind(link.expires_at)
    .bind(&session.user_id)
    .execute(&mut *tx)
    .await?;
    audit::set_object(audit::user_object(&id, &input.username));
    audit::change("role", None, Some(input.role.as_str().into()));
    audit::commit(tx).await?;
    tracing::info!(user_id = %id, by = %session.username, "user invited");
    let user = UserItem {
        id,
        username: input.username,
        role: Some(input.role),
        state: UserState::Invited,
        link_expires_at: Some(link.expires_at),
        last_sign_in_at: None,
        api_tokens: 0,
    };
    Ok((StatusCode::CREATED, Json(UserCreated { user, link })))
}

#[utoipa::path(
    post,
    tag = "Users",
    operation_id = "renew_invite",
    summary = "Create a new invitation link",
    description = "For a user who has not joined yet. The earlier link stops working.",
    security(("session" = ["users:write"], "csrf" = [])),
    path = "/api/v1/users/{id}/invite",
    params(("id" = String, Path, description = "User id")),
    responses(
        (status = 200, description = "The new link, shown only in this response; it works once, for 72 hours", body = UserLink),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`forbidden`: the role does not include `users:write`. `step_up_required`: the password was not entered in the last 15 minutes", body = ErrorBody),
        (status = 404, description = "Unknown user", body = ErrorBody),
        (status = 409, description = "`already_joined` or `user_disabled`", body = ErrorBody),
    )
)]
async fn renew_invite(
    State(state): State<AppState>,
    auth: Scoped<UsersWrite>,
    Path(id): Path<String>,
) -> Result<Json<UserLink>, ApiError> {
    auth.require_step_up()?;
    let session = auth.session()?;
    let (link, hash) = new_link(&state.config, INVITE_TTL_MS);
    let mut tx = begin_access_change(&state, session, &WRITE).await?;
    has_joined(&mut tx, &id).await?;
    // Accepting a link does not take `users_lock`, so the statement that writes
    // the link decides whether the user has joined.
    let written = sqlx::query(
        "UPDATE admin_users SET link_hash = $1, link_expires_at = $2, link_created_by = $3 \
         WHERE id = $4 AND joined_at IS NULL AND password_hash = '' AND disabled_at IS NULL",
    )
    .bind(hash)
    .bind(link.expires_at)
    .bind(&session.user_id)
    .bind(&id)
    .execute(&mut *tx)
    .await?;
    if written.rows_affected() == 0 {
        return Err(ApiError::ConflictCode(
            "already_joined",
            "This user has already joined. Reset their password instead.".into(),
        ));
    }
    audit::secret_changed("link");
    audit::commit(tx).await?;
    tracing::info!(user_id = %id, by = %session.username, "invitation renewed");
    Ok(Json(link))
}

#[utoipa::path(
    post,
    tag = "Users",
    operation_id = "reset_password",
    summary = "Reset a user's password",
    description = "The password stops working at once, the user's sessions end, and the links \
        the user created are withdrawn. Their API tokens keep working. With the new link the user \
        sets a new password; an earlier link stops working. Change your own password in Account.",
    security(("session" = ["users:write"], "csrf" = [])),
    path = "/api/v1/users/{id}/password-reset",
    params(("id" = String, Path, description = "User id")),
    responses(
        (status = 200, description = "The reset link, shown only in this response; it works once, for 24 hours", body = UserLink),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`forbidden`: the role does not include `users:write`. `step_up_required`: the password was not entered in the last 15 minutes", body = ErrorBody),
        (status = 404, description = "Unknown user", body = ErrorBody),
        (status = 409, description = "`own_account`, `not_joined`, `user_disabled` or `last_admin`", body = ErrorBody),
    )
)]
async fn reset_password(
    State(state): State<AppState>,
    auth: Scoped<UsersWrite>,
    Path(id): Path<String>,
) -> Result<Json<UserLink>, ApiError> {
    auth.require_step_up()?;
    let session = auth.session()?;
    if id == session.user_id {
        return Err(ApiError::ConflictCode(
            "own_account",
            "Change your own password in Account.".into(),
        ));
    }
    let (link, hash) = new_link(&state.config, RESET_TTL_MS);
    let mut tx = begin_access_change(&state, session, &WRITE).await?;
    if !has_joined(&mut tx, &id).await? {
        return Err(ApiError::ConflictCode(
            "not_joined",
            "This user hasn't joined yet. Create a new invite link instead.".into(),
        ));
    }
    // Before the sessions: a sign-in in progress holds this row until its session
    // is written, so the DELETE below sees it.
    sqlx::query(
        "UPDATE admin_users SET password_hash = '', link_hash = $1, link_expires_at = $2, \
         link_created_by = $3 WHERE id = $4",
    )
    .bind(hash)
    .bind(link.expires_at)
    .bind(&session.user_id)
    .bind(&id)
    .execute(&mut *tx)
    .await?;
    end_sessions(&mut tx, &id).await?;
    drop_links_created_by(&mut tx, &id).await?;
    ensure_an_admin_remains(&mut tx).await?;
    audit::secret_changed("password");
    audit::commit(tx).await?;
    tracing::info!(user_id = %id, by = %session.username, "password reset");
    Ok(Json(link))
}

fn unknown_user() -> ApiError {
    ApiError::NotFound("user not found".into())
}

/// Takes the API tokens of `user_id` away for good and expires their unused join tokens.
pub(super) async fn revoke_own_tokens(
    conn: &mut AnyConnection,
    user_id: &str,
    now: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE api_tokens SET revoked_at = $1 WHERE revoked_at IS NULL AND owner_user_id = $2",
    )
    .bind(now)
    .bind(user_id)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE join_tokens SET expires_at = $1 \
         WHERE used_at IS NULL AND expires_at > $1 AND owner_user_id = $2",
    )
    .bind(now)
    .bind(user_id)
    .execute(conn)
    .await?;
    Ok(())
}

async fn end_sessions(conn: &mut AnyConnection, user_id: &str) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM sessions WHERE user_id = $1")
        .bind(user_id)
        .execute(conn)
        .await?;
    Ok(())
}

/// Ends the queued restores a committed change took the right to. The access is gone already,
/// so a failure is not the caller's: the dispatcher checks the author again, and so does
/// `end_lost_restores` before the user can get the right back.
async fn end_restores(state: &AppState, user_id: &str) {
    if let Err(error) = cancel_queued_restores(&state.db.pool, user_id).await {
        tracing::warn!(%error, user_id = %user_id, "cancelling queued restores failed");
    }
}

/// Ends the queued restores the user has no right to now. It runs before a change that may
/// give the right back: a restore that `end_restores` missed, because it failed or the job
/// was still being written, would start then.
async fn end_lost_restores(state: &AppState, user_id: &str) -> Result<(), sqlx::Error> {
    cancel_queued_restores(&state.db.pool, user_id).await
}

#[utoipa::path(
    put,
    tag = "Users",
    operation_id = "change_role",
    summary = "Change a user's role",
    description = "Takes effect on the next request of the user's sessions and API tokens. An \
        unused invitation or password reset link of the user is withdrawn, and so are the links \
        a user created who is no longer an administrator. Restores of the user that have not \
        started and that the new role does not allow are cancelled.",
    security(("session" = ["users:write"], "csrf" = [])),
    path = "/api/v1/users/{id}/role",
    params(("id" = String, Path, description = "User id")),
    request_body = RoleChange,
    responses(
        (status = 204, description = "The user has the role; the role they already had changes nothing"),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`forbidden`: the role does not include `users:write`. `step_up_required`: the password was not entered in the last 15 minutes", body = ErrorBody),
        (status = 404, description = "Unknown user", body = ErrorBody),
        (status = 409, description = "`last_admin`", body = ErrorBody),
        (status = 422, description = "Invalid role", body = ErrorBody),
    )
)]
async fn change_role(
    State(state): State<AppState>,
    auth: Scoped<UsersWrite>,
    Path(id): Path<String>,
    Json(input): Json<RoleChange>,
) -> Result<StatusCode, ApiError> {
    auth.require_step_up()?;
    let session = auth.session()?;
    end_lost_restores(&state, &id).await?;
    let mut tx = begin_access_change(&state, session, &WRITE).await?;
    // Under `users_lock`, so it is the role the update below replaces.
    let previous: Option<String> = sqlx::query_scalar("SELECT role FROM admin_users WHERE id = $1")
        .bind(&id)
        .fetch_optional(&mut *tx)
        .await?;
    // The link goes with the role it was to give: whoever sends one now answers for it.
    let changed = sqlx::query(
        "UPDATE admin_users SET role = $1, link_hash = NULL, link_expires_at = NULL, \
         link_created_by = NULL WHERE id = $2 AND role <> $1 RETURNING username",
    )
    .bind(input.role.as_str())
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(changed) = changed else {
        sqlx::query("SELECT 1 FROM admin_users WHERE id = $1")
            .bind(&id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(unknown_user)?;
        return Ok(StatusCode::NO_CONTENT);
    };
    let username: String = changed.try_get("username")?;
    if input.role != UserRole::Admin {
        drop_links_created_by(&mut tx, &id).await?;
    }
    ensure_an_admin_remains(&mut tx).await?;
    audit::change(
        "role",
        previous.map(Scalar::from),
        Some(input.role.as_str().into()),
    );
    audit::commit(tx).await?;
    tracing::info!(user_id = %id, %username, role = input.role.as_str(), by = %session.username, "role changed");
    end_restores(&state, &id).await;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    post,
    tag = "Users",
    operation_id = "disable_user",
    summary = "Disable a user",
    description = "The user's sessions end and their API and join tokens stop working until the \
        user is enabled again. Their unused link and the links they created are withdrawn, and \
        their restores that have not started are cancelled.",
    security(("session" = ["users:write"], "csrf" = [])),
    path = "/api/v1/users/{id}/disable",
    params(("id" = String, Path, description = "User id")),
    responses(
        (status = 204, description = "The user is disabled; disabling them again changes nothing"),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`forbidden`: the role does not include `users:write`. `step_up_required`: the password was not entered in the last 15 minutes", body = ErrorBody),
        (status = 404, description = "Unknown user", body = ErrorBody),
        (status = 409, description = "`not_joined` or `last_admin`", body = ErrorBody),
    )
)]
async fn disable_user(
    State(state): State<AppState>,
    auth: Scoped<UsersWrite>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    auth.require_step_up()?;
    let session = auth.session()?;
    let mut tx = begin_access_change(&state, session, &WRITE).await?;
    // Under `users_lock`, so it is what the update below replaces.
    let was: Option<i64> = sqlx::query_scalar("SELECT disabled_at FROM admin_users WHERE id = $1")
        .bind(&id)
        .fetch_optional(&mut *tx)
        .await?
        .flatten();
    // Before the sessions, as in a reset.
    let disabled = sqlx::query(
        "UPDATE admin_users SET disabled_at = COALESCE(disabled_at, $1), link_hash = NULL, \
         link_expires_at = NULL, link_created_by = NULL \
         WHERE id = $2 AND joined_at IS NOT NULL RETURNING username",
    )
    .bind(now_ms())
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(disabled) = disabled else {
        sqlx::query("SELECT 1 FROM admin_users WHERE id = $1")
            .bind(&id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(unknown_user)?;
        return Err(ApiError::ConflictCode(
            "not_joined",
            "This user hasn't joined yet. Delete them to withdraw the invitation.".into(),
        ));
    };
    let username: String = disabled.try_get("username")?;
    drop_links_created_by(&mut tx, &id).await?;
    end_sessions(&mut tx, &id).await?;
    ensure_an_admin_remains(&mut tx).await?;
    audit::change("disabled", Some(was.is_some().into()), Some(true.into()));
    audit::commit(tx).await?;
    tracing::info!(user_id = %id, %username, by = %session.username, "user disabled");
    end_restores(&state, &id).await;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    post,
    tag = "Users",
    operation_id = "enable_user",
    summary = "Enable a user",
    description = "The user can sign in again and their API and join tokens work again. Ended \
        sessions, withdrawn links and cancelled restores do not come back; a user disabled \
        during a password reset needs a new reset link.",
    security(("session" = ["users:write"], "csrf" = [])),
    path = "/api/v1/users/{id}/enable",
    params(("id" = String, Path, description = "User id")),
    responses(
        (status = 204, description = "The user is enabled; enabling an enabled user changes nothing"),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`forbidden`: the role does not include `users:write`. `step_up_required`: the password was not entered in the last 15 minutes", body = ErrorBody),
        (status = 404, description = "Unknown user", body = ErrorBody),
    )
)]
async fn enable_user(
    State(state): State<AppState>,
    auth: Scoped<UsersWrite>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    auth.require_step_up()?;
    let session = auth.session()?;
    end_lost_restores(&state, &id).await?;
    let mut tx = begin_access_change(&state, session, &WRITE).await?;
    let was: Option<i64> = sqlx::query_scalar("SELECT disabled_at FROM admin_users WHERE id = $1")
        .bind(&id)
        .fetch_optional(&mut *tx)
        .await?
        .flatten();
    let enabled =
        sqlx::query("UPDATE admin_users SET disabled_at = NULL WHERE id = $1 RETURNING username")
            .bind(&id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(unknown_user)?;
    let username: String = enabled.try_get("username")?;
    audit::change("disabled", Some(was.is_some().into()), Some(false.into()));
    audit::commit(tx).await?;
    tracing::info!(user_id = %id, %username, by = %session.username, "user enabled");
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    delete,
    tag = "Users",
    operation_id = "delete_user",
    summary = "Delete a user",
    description = "Revokes the user's API tokens, expires their unused join tokens, ends their \
        sessions, withdraws the links they created and cancels their restores that have not \
        started. Deleting a user who has not joined withdraws the invitation. Policies, jobs and \
        snapshots stay, and the name can be used again.",
    security(("session" = ["users:write"], "csrf" = [])),
    path = "/api/v1/users/{id}",
    params(("id" = String, Path, description = "User id")),
    responses(
        (status = 204, description = "The user is deleted"),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`forbidden`: the role does not include `users:write`. `step_up_required`: the password was not entered in the last 15 minutes", body = ErrorBody),
        (status = 404, description = "Unknown user", body = ErrorBody),
        (status = 409, description = "`last_admin`", body = ErrorBody),
    )
)]
async fn delete_user(
    State(state): State<AppState>,
    auth: Scoped<UsersWrite>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    auth.require_step_up()?;
    let session = auth.session()?;
    let now = now_ms();
    let mut tx = begin_access_change(&state, session, &WRITE).await?;
    // Holds the row first, so a sign-in in progress is seen by the DELETE of the sessions.
    let deleted = sqlx::query(
        "UPDATE admin_users SET disabled_at = COALESCE(disabled_at, $1) WHERE id = $2 \
         RETURNING username, role",
    )
    .bind(now)
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(unknown_user)?;
    let username: String = deleted.try_get("username")?;
    let role: String = deleted.try_get("role")?;
    revoke_own_tokens(&mut tx, &id, now).await?;
    drop_links_created_by(&mut tx, &id).await?;
    end_sessions(&mut tx, &id).await?;
    sqlx::query("DELETE FROM admin_users WHERE id = $1")
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    ensure_an_admin_remains(&mut tx).await?;
    audit::change("role", Some(role.into()), None);
    audit::commit(tx).await?;
    tracing::info!(user_id = %id, %username, by = %session.username, "user deleted");
    end_restores(&state, &id).await;
    Ok(StatusCode::NO_CONTENT)
}

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_users, create_user))
        .routes(routes!(renew_invite))
        .routes(routes!(reset_password))
        .routes(routes!(change_role))
        .routes(routes!(disable_user))
        .routes(routes!(enable_user))
        .routes(routes!(delete_user))
}
