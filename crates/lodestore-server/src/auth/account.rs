//! The signed-in user's own account: the email that alerts go to by default
//! and the password. Session only: an API token never reaches these routes.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use axum_extra::extract::cookie::CookieJar;
use lodestore_format::audit::{Actor, Outcome};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use super::access::Role;
use super::limits::{GuardError, client_ip};
use super::users::{drop_links_created_by, revoke_own_tokens};
use super::{
    AnySession, AuthUser, MAX_SUBMITTED_PASSWORD_BYTES, SESSION_COOKIE, SESSION_LIFETIME,
    check_password, hash_password, insert_session_row, lock_users, session_cookie, session_hash,
    session_password_failed, verify_password,
};
use crate::audit::{self, budget};
use crate::db::now_ms;
use crate::error::{ApiError, ErrorBody, ErrorCode};
use crate::maintenance::gc::api::FieldError;
use crate::state::AppState;

const INVALID_EMAIL: &str = "Enter an address such as admin@example.com.";
const WRONG_PASSWORD: &str = "Current password is wrong.";

#[derive(Debug, Serialize, ToSchema)]
pub struct Account {
    pub username: String,
    pub email: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct AccountInput {
    /// Empty or left out clears the address.
    pub email: Option<String>,
}

#[derive(Deserialize, ToSchema)]
pub struct PasswordChange {
    pub current_password: String,
    pub new_password: String,
    /// Also revokes your API tokens and expires your unused join tokens.
    /// Those of other users are not touched.
    #[serde(default)]
    pub revoke_tokens: bool,
}

#[derive(Deserialize, ToSchema)]
pub struct StepUp {
    pub password: String,
}

#[derive(Serialize, ToSchema)]
pub struct AccountErrors {
    pub errors: Vec<FieldError>,
}

pub enum AccountFailure {
    Guard(GuardError),
    Email,
    Rejected(&'static str, &'static str),
}

impl<E: Into<GuardError>> From<E> for AccountFailure {
    fn from(error: E) -> Self {
        AccountFailure::Guard(error.into())
    }
}

impl IntoResponse for AccountFailure {
    fn into_response(self) -> Response {
        match self {
            AccountFailure::Guard(error) => error.into_response(),
            AccountFailure::Email => (
                StatusCode::UNPROCESSABLE_ENTITY,
                Extension(ErrorCode("validation")),
                Json(AccountErrors {
                    errors: vec![FieldError {
                        path: "email".into(),
                        message: INVALID_EMAIL.into(),
                    }],
                }),
            )
                .into_response(),
            AccountFailure::Rejected(code, message) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                Extension(ErrorCode(code)),
                Json(ErrorBody {
                    code: code.into(),
                    message: message.into(),
                    action: None,
                }),
            )
                .into_response(),
        }
    }
}

/// The address of the oldest administrator who can sign in and has set one.
pub async fn admin_email(state: &AppState) -> anyhow::Result<Option<String>> {
    let row = sqlx::query(
        "SELECT email FROM admin_users \
         WHERE role = 'admin' AND disabled_at IS NULL AND email IS NOT NULL AND email <> '' \
         ORDER BY created_at, id LIMIT 1",
    )
    .fetch_optional(&state.db.pool)
    .await?;
    Ok(row
        .map(|row| row.try_get::<Option<String>, _>("email"))
        .transpose()?
        .flatten())
}

async fn account_of(state: &AppState, user: &AuthUser) -> Result<Account, ApiError> {
    let row = sqlx::query("SELECT email FROM admin_users WHERE id = $1")
        .bind(&user.user_id)
        .fetch_one(&state.db.pool)
        .await?;
    Ok(Account {
        username: user.username.clone(),
        email: row.try_get("email")?,
    })
}

#[utoipa::path(
    get,
    tag = "Account",
    operation_id = "get_account",
    summary = "Get your account",
    security(("session" = [])),
    path = "/api/v1/account",
    responses(
        (status = 200, description = "The signed-in user", body = Account),
        (status = 401, description = "Not signed in", body = ErrorBody),
    )
)]
async fn get_account(
    State(state): State<AppState>,
    AnySession(user): AnySession,
) -> Result<Json<Account>, ApiError> {
    Ok(Json(account_of(&state, &user).await?))
}

#[utoipa::path(
    put,
    tag = "Account",
    operation_id = "update_account",
    summary = "Change your email",
    description = "An email channel without recipients sends alerts to the address of the oldest \
        enabled administrator who has one.",
    security(("session" = [], "csrf" = [])),
    path = "/api/v1/account",
    request_body = AccountInput,
    responses(
        (status = 200, description = "Saved", body = Account),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 422, description = "The address is not valid", body = AccountErrors),
    )
)]
async fn update_account(
    State(state): State<AppState>,
    AnySession(user): AnySession,
    Json(input): Json<AccountInput>,
) -> Result<Json<Account>, AccountFailure> {
    let email = input
        .email
        .as_deref()
        .map(str::trim)
        .filter(|email| !email.is_empty());
    if let Some(email) = email
        && email.parse::<lettre::Address>().is_err()
    {
        return Err(AccountFailure::Email);
    }
    let mut tx = state.db.begin_write().await.map_err(ApiError::from)?;
    let was: Option<String> = sqlx::query_scalar("SELECT email FROM admin_users WHERE id = $1")
        .bind(&user.user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ApiError::from)?
        .flatten();
    sqlx::query("UPDATE admin_users SET email = $1 WHERE id = $2")
        .bind(email)
        .bind(&user.user_id)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::from)?;
    // The address is personal data and the log is kept for long: only that it changed.
    if was.as_deref() != email {
        audit::secret_changed("email");
    }
    audit::commit(tx).await?;
    Ok(Json(account_of(&state, &user).await?))
}

const CHANGE_PASSWORD: &str = "account.change_password";

fn actor_of(user: &AuthUser) -> Actor {
    audit::person(&user.user_id, &user.username, user.role.as_str())
}

#[utoipa::path(
    post,
    tag = "Account",
    operation_id = "change_password",
    summary = "Change your password",
    description = "Every session is closed, the answer sets a new session cookie, and the CSRF \
        token changes; read it again from `GET /auth/session`. Invitation and password reset \
        links you created stop working. With `revoke_tokens`, your API tokens are revoked and \
        your unused join tokens expire. A wrong current password answers 422, not 401, so the \
        interface does not take it for an expired session.",
    security(("session" = [], "csrf" = [])),
    path = "/api/v1/account/password",
    request_body = PasswordChange,
    responses(
        (status = 204, description = "The password is changed; a new session cookie is set"),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 422, description = "`wrong_password` or `weak_password`", body = ErrorBody),
        (status = 429, description = "Too many attempts", body = ErrorBody),
        (status = 503, description = "`busy`: too many password checks at once; retry after the `Retry-After` seconds", body = ErrorBody),
    )
)]
async fn change_password(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    AnySession(user): AnySession,
    jar: CookieJar,
    Json(input): Json<PasswordChange>,
) -> Result<(CookieJar, StatusCode), AccountFailure> {
    if let Err(message) = check_password(&input.new_password) {
        return Err(AccountFailure::Rejected("weak_password", message));
    }
    if input.current_password.len() > MAX_SUBMITTED_PASSWORD_BYTES {
        return Err(AccountFailure::Rejected("wrong_password", WRONG_PASSWORD));
    }
    let client = client_ip(&state.config, peer, &headers);
    state.auth.limits.check_login(client, &user.username)?;

    let row = sqlx::query("SELECT password_hash FROM admin_users WHERE id = $1")
        .bind(&user.user_id)
        .fetch_one(&state.db.pool)
        .await
        .map_err(ApiError::from)?;
    let current_hash: String = row.try_get("password_hash").map_err(ApiError::from)?;
    let current = input.current_password;
    let checked = current_hash.clone();
    let correct = match state
        .auth
        .argon
        .run(move || verify_password(&current, &checked))
        .await
    {
        Ok(correct) => correct,
        Err(busy) => {
            state.auth.limits.login_released(client, &user.username);
            return Err(busy.into());
        }
    };
    let session = jar
        .get(SESSION_COOKIE)
        .map(|cookie| session_hash(cookie.value()))
        .unwrap_or_default();
    if !correct {
        let ended = session_password_failed(&state, &session)
            .await
            .map_err(ApiError::from)?;
        let mut entry = audit::handled(CHANGE_PASSWORD, actor_of(&user));
        if ended {
            entry
                .details
                .insert(audit::SESSION_ENDED.into(), true.into());
        }
        audit::refusals::wrong_password(&state, entry, user.username).await;
        return Err(AccountFailure::Rejected("wrong_password", WRONG_PASSWORD));
    }
    state.auth.limits.login_succeeded(client, &user.username);
    state.auth.limits.step_up_succeeded(&session);
    if user.role != Role::Admin {
        state.auth.limits.check_password_use(&user.user_id)?;
    }

    let new = input.new_password;
    let new_hash = state.auth.argon.run(move || hash_password(&new)).await??;
    let mut tx = state.db.begin_write().await.map_err(ApiError::from)?;
    // The lock every creation of access takes, so a request of a session closed here
    // cannot add a token afterwards. The links below are other users' rows.
    lock_users(&mut tx).await?;
    // A reset or a change that committed since the check above wins.
    let changed = sqlx::query(
        "UPDATE admin_users SET password_hash = $1 \
         WHERE id = $2 AND password_hash = $3 AND disabled_at IS NULL",
    )
    .bind(new_hash)
    .bind(&user.user_id)
    .bind(current_hash)
    .execute(&mut *tx)
    .await
    .map_err(ApiError::from)?;
    if changed.rows_affected() == 0 {
        return Err(AccountFailure::Rejected("wrong_password", WRONG_PASSWORD));
    }
    // This session too: a stolen copy of its cookie is the same session.
    sqlx::query("DELETE FROM sessions WHERE user_id = $1")
        .bind(&user.user_id)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::from)?;
    let now = now_ms();
    if input.revoke_tokens {
        revoke_own_tokens(&mut tx, &user.user_id, now)
            .await
            .map_err(ApiError::from)?;
    }
    // Whoever changes a password after a break-in must also close the invitations
    // the intruder could have created, with or without a token to revoke.
    drop_links_created_by(&mut tx, &user.user_id)
        .await
        .map_err(ApiError::from)?;
    let cookie =
        insert_session_row(&mut tx, &user.user_id, SESSION_LIFETIME, Some(now), false).await?;
    let mut entry = audit::handled(CHANGE_PASSWORD, actor_of(&user));
    entry.outcome = Outcome::Done;
    let revoked = input.revoke_tokens.into();
    entry.details.insert("revoke_tokens".into(), revoked);
    let record = audit::record(&mut tx, CHANGE_PASSWORD, entry).await?;
    tx.commit().await.map_err(ApiError::from)?;
    let written = budget::bytes_of(&state, record).await;
    budget::charge(&state, &user.user_id, written);
    let jar = jar.add(session_cookie(&state, cookie, SESSION_LIFETIME));
    Ok((jar, StatusCode::NO_CONTENT))
}

#[utoipa::path(
    post,
    tag = "Auth",
    operation_id = "step_up",
    summary = "Enter the password again",
    description = "A signed-in session must have entered its password within the last 15 \
        minutes to create an API token or a join token; to invite a user, create a new \
        invitation link, reset a password, change a role, or disable, enable or delete a user; \
        to start a restore that writes in \
        place, restores owners or targets an agent without `restore_roots_v1`; to create, \
        update or apply policies so that hooks or retention change, or the schedule \
        (cron, time zone, jitter or catch-up window), or what or where a policy with \
        retention backs up, changes; to \
        delete a policy with retention, directly or by an apply prune; to change host \
        labels so that a policy with hooks reaches the host; to \
        delete a snapshot, mark it suspicious or clear the mark; to start a cleanup, close \
        its backup markers, exclude a quarantined snapshot or save the cleanup settings; \
        to start or resume an agent update; and to create or connect a repository, check or \
        replace the agent key, replace the SFTP host key or the agents' options and accept \
        the measured guarantee level. Otherwise those requests answer `403` \
        `step_up_required`. A cleanup dry run or abort, and pausing, cancelling or \
        dismissing an agent update, do not need it. This opens that window. Five wrong \
        passwords in a row end the session.",
    security(("session" = [], "csrf" = [])),
    path = "/api/v1/auth/step-up",
    request_body = StepUp,
    responses(
        (status = 204, description = "The password was entered; the window is open"),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "Missing or wrong CSRF token", body = ErrorBody),
        (status = 422, description = "`wrong_password`", body = ErrorBody),
        (status = 429, description = "Too many attempts", body = ErrorBody),
        (status = 503, description = "`busy`: too many password checks at once; retry after the `Retry-After` seconds", body = ErrorBody),
    )
)]
async fn step_up(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    AnySession(user): AnySession,
    jar: CookieJar,
    Json(input): Json<StepUp>,
) -> Result<StatusCode, AccountFailure> {
    if input.password.len() > MAX_SUBMITTED_PASSWORD_BYTES {
        return Err(AccountFailure::Rejected("wrong_password", WRONG_PASSWORD));
    }
    let session = jar
        .get(SESSION_COOKIE)
        .map(|cookie| session_hash(cookie.value()))
        .unwrap_or_default();
    let client = client_ip(&state.config, peer, &headers);
    state.auth.limits.check_login(client, &user.username)?;
    let row = sqlx::query("SELECT password_hash FROM admin_users WHERE id = $1")
        .bind(&user.user_id)
        .fetch_one(&state.db.pool)
        .await
        .map_err(ApiError::from)?;
    let hash: String = row.try_get("password_hash").map_err(ApiError::from)?;
    let password = input.password;
    let correct = match state
        .auth
        .argon
        .run(move || verify_password(&password, &hash))
        .await
    {
        Ok(correct) => correct,
        Err(busy) => {
            state.auth.limits.login_released(client, &user.username);
            return Err(busy.into());
        }
    };
    if !correct {
        if session_password_failed(&state, &session)
            .await
            .map_err(ApiError::from)?
        {
            audit::session_ended();
        }
        return Err(AccountFailure::Rejected("wrong_password", WRONG_PASSWORD));
    }
    state.auth.limits.login_succeeded(client, &user.username);
    state.auth.limits.step_up_succeeded(&session);
    sqlx::query("UPDATE sessions SET authenticated_at = $1 WHERE id_hash = $2")
        .bind(now_ms())
        .bind(&session)
        .execute(&state.db.pool)
        .await
        .map_err(ApiError::from)?;
    Ok(StatusCode::NO_CONTENT)
}

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_account, update_account))
        .routes(routes!(change_password))
        .routes(routes!(step_up))
}
