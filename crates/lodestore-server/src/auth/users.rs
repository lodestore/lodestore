//! Who can sign in, managed by an administrator. Nobody but the user ever knows
//! a password: an invitation is a single-use link with which they set their own.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use super::access::{Right, SessionScope, UserRole};
use super::links::LINK_PREFIX;
use super::tokens::{Scoped, UsersWrite};
use super::{begin_access_change, check_username, random_token};
use crate::config::Config;
use crate::db::now_ms;
use crate::error::{ApiError, ErrorBody};
use crate::hosts::tokens::hash_secret;
use crate::state::AppState;

const INVITE_TTL_MS: i64 = 72 * 3_600_000;
const BAD_USERNAME: &str =
    "A username can't start or end with a space or contain invisible characters.";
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
        || matches!(c, '\u{ad}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}' | '\u{feff}')
}

/// Stricter than the sign-in check: a name is never renamed, and existing names
/// are left as they are.
fn check_new_username(name: &str) -> Result<(), &'static str> {
    check_username(name)?;
    if name.starts_with(char::is_whitespace)
        || name.ends_with(char::is_whitespace)
        || name.contains(invisible)
    {
        return Err(BAD_USERNAME);
    }
    Ok(())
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
        (status = 409, description = "`username_taken`", body = ErrorBody),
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
    let inserted = sqlx::query(
        "INSERT INTO admin_users (id, username, password_hash, role, auth_source, created_at, \
         link_hash, link_expires_at, link_created_by) \
         VALUES ($1, $2, '', $3, 'local', $4, $5, $6, $7) ON CONFLICT (username) DO NOTHING",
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
    if inserted.rows_affected() == 0 {
        return Err(ApiError::ConflictCode(
            "username_taken",
            "This name is already taken.".into(),
        ));
    }
    tx.commit().await?;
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

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(create_user))
}
