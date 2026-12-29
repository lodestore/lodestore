//! The page behind an invitation or password reset link. Only `accept` uses the
//! link up, so a chat preview that opens the page cannot.

use std::net::{IpAddr, SocketAddr};

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum_extra::extract::cookie::CookieJar;
use lodestore_format::audit::Outcome;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use super::access::UserRole;
use super::limits::{GuardError, client_ip};
use super::{
    SESSION_LIFETIME, SIGN_IN, check_password, hash_password, open_session, session_cookie,
};
use crate::audit::{self, budget};
use crate::db::now_ms;
use crate::error::{ApiError, ErrorBody};
use crate::hosts::tokens::hash_secret;
use crate::state::AppState;

pub const LINK_PREFIX: &str = "lsi_";
const MAX_LINK_BYTES: usize = 128;
const UNUSABLE: &str = "This link doesn't work: it was already used, has expired or was withdrawn.";

/// Whether the link stored in a row of `admin_users` works at the time `$1`.
/// The empty password is what keeps a link from replacing one that signs in.
pub(super) const LIVE: &str = "admin_users.link_expires_at > $1 \
    AND admin_users.disabled_at IS NULL AND admin_users.password_hash = '' \
    AND EXISTS (SELECT 1 FROM admin_users AS creator \
        WHERE creator.id = admin_users.link_created_by \
        AND creator.role = 'admin' AND creator.disabled_at IS NULL)";

#[derive(Deserialize, ToSchema)]
pub struct LinkToken {
    /// The part of the link after `#`.
    pub token: String,
}

#[derive(Deserialize, ToSchema)]
pub struct LinkPassword {
    /// The part of the link after `#`.
    pub token: String,
    pub password: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    Invite,
    PasswordReset,
}

#[derive(Serialize, ToSchema)]
pub struct LinkInfo {
    pub kind: LinkKind,
    pub username: String,
    pub role: UserRole,
    /// Who created the link.
    pub invited_by: String,
    pub expires_at: i64,
}

fn unusable() -> ApiError {
    ApiError::NotFound(UNUSABLE.into())
}

/// The working link behind `token` and its stored hash. Only a link that does
/// not work counts against the address.
async fn find(
    state: &AppState,
    client: IpAddr,
    token: &str,
) -> Result<(LinkInfo, Vec<u8>), GuardError> {
    state.auth.limits.check_link(client)?;
    if token.len() > MAX_LINK_BYTES || !token.starts_with(LINK_PREFIX) {
        return Err(unusable().into());
    }
    let hash = hash_secret(token.as_bytes());
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT username, role, joined_at, link_expires_at, \
         (SELECT inviter.username FROM admin_users AS inviter \
          WHERE inviter.id = admin_users.link_created_by) AS invited_by \
         FROM admin_users WHERE link_hash = $2 AND {LIVE}"
    )))
    .bind(now_ms())
    .bind(hash.clone())
    .fetch_optional(&state.db.pool)
    .await?
    .ok_or_else(unusable)?;
    let link = LinkInfo {
        kind: match row.try_get::<Option<i64>, _>("joined_at")? {
            None => LinkKind::Invite,
            Some(_) => LinkKind::PasswordReset,
        },
        username: row.try_get("username")?,
        role: UserRole::parse(&row.try_get::<String, _>("role")?).ok_or_else(unusable)?,
        invited_by: row.try_get("invited_by")?,
        expires_at: row.try_get("link_expires_at")?,
    };
    state.auth.limits.link_released(client);
    Ok((link, hash))
}

#[utoipa::path(
    post,
    tag = "Auth",
    operation_id = "verify_link",
    summary = "Check an invitation or password reset link",
    description = "Does not use the link up.",
    security(()),
    path = "/api/v1/auth/link/verify",
    request_body = LinkToken,
    responses(
        (status = 200, description = "The link works", body = LinkInfo),
        (status = 404, description = "The link was used, has expired, was withdrawn or never existed", body = ErrorBody),
        (status = 429, description = "Too many links that do not work", body = ErrorBody),
    )
)]
async fn verify(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<LinkToken>,
) -> Result<Json<LinkInfo>, GuardError> {
    let client = client_ip(&state.config, peer, &headers);
    let (link, _) = find(&state, client, &req.token).await?;
    Ok(Json(link))
}

const ACCEPT_LINK: &str = "auth.accept_link";

#[utoipa::path(
    post,
    tag = "Auth",
    operation_id = "accept_link",
    summary = "Set a password with a link and sign in",
    description = "The link works once.",
    security(()),
    path = "/api/v1/auth/link/accept",
    request_body = LinkPassword,
    responses(
        (status = 204, description = "The password is set; the session cookie is set"),
        (status = 404, description = "The link was used, has expired, was withdrawn or never existed", body = ErrorBody),
        (status = 422, description = "The password is too short or too long; the link still works", body = ErrorBody),
        (status = 429, description = "Too many links that do not work", body = ErrorBody),
        (status = 503, description = "`busy`: too many password checks at once; retry after the `Retry-After` seconds", body = ErrorBody),
    )
)]
async fn accept(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
    Json(req): Json<LinkPassword>,
) -> Result<(CookieJar, StatusCode), GuardError> {
    let client = client_ip(&state.config, peer, &headers);
    let (link, link_hash) = match find(&state, client, &req.token).await {
        Ok(found) => found,
        Err(error) => {
            if matches!(error, GuardError::Api(ApiError::NotFound(_))) {
                let mut entry = audit::handled(ACCEPT_LINK, audit::nobody());
                entry.outcome = Outcome::Failed;
                entry.code = Some("link_invalid".into());
                audit::refusals::refused(&state, entry).await;
            }
            return Err(error);
        }
    };
    check_password(&req.password).map_err(|m| ApiError::Validation(m.into()))?;
    let password = req.password;
    let hash = state
        .auth
        .argon
        .run(move || hash_password(&password))
        .await??;
    let mut tx = state.db.begin_write().await?;
    // One statement decides and uses the link: of two requests with it, one finds no row.
    let user = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE admin_users SET password_hash = $2, joined_at = COALESCE(joined_at, $1), \
         link_hash = NULL, link_expires_at = NULL, link_created_by = NULL \
         WHERE link_hash = $3 AND {LIVE} RETURNING id"
    )))
    .bind(now_ms())
    .bind(&hash)
    .bind(link_hash)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(unusable)?;
    let user_id: String = user.try_get("id")?;
    let now = Some(now_ms());
    let (cookie, signed_in) = open_session(&mut tx, &user_id, &hash, SESSION_LIFETIME, now, false)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    let actor = signed_in.actor.clone().unwrap_or_default();
    let role = actor.role.clone();
    let mut accepted = audit::handled(ACCEPT_LINK, actor);
    accepted.outcome = Outcome::Done;
    let kind = match link.kind {
        LinkKind::Invite => "invite",
        LinkKind::PasswordReset => "password_reset",
    };
    accepted.details.insert("link".into(), kind.into());
    let accepted = audit::record(&mut tx, ACCEPT_LINK, accepted).await?;
    let signed_in = audit::record(&mut tx, SIGN_IN, signed_in).await?;
    tx.commit().await?;
    if role.as_deref() != Some(crate::auth::access::Role::Admin.as_str()) {
        for record in [accepted, signed_in] {
            budget::charge(&state, &user_id, record).await;
        }
    }
    state.auth.limits.remember(client, &user_id);
    let jar = jar.add(session_cookie(&state, cookie, SESSION_LIFETIME));
    Ok((jar, StatusCode::NO_CONTENT))
}

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(verify))
        .routes(routes!(accept))
}
