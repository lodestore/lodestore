use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum_extra::extract::cookie::CookieJar;
use lodestore_format::audit::Outcome;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use super::limits::{GuardError, client_ip};
use super::users::check_new_username;
use super::{
    SESSION_LIFETIME, SIGN_IN, add_first_admin, admin_count, check_password, hash_password,
    open_session, random_token, session_cookie, setup_record,
};
use crate::audit::{self, budget};
use crate::db::now_ms;
use crate::error::{ApiError, ErrorBody};
use crate::state::AppState;

#[derive(Clone, Default)]
pub struct SetupState {
    token_hash: Arc<Mutex<Option<[u8; 32]>>>,
}

fn hash_token(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl SetupState {
    fn arm(&self, token: &str) {
        *self.token_hash.lock().expect("setup token lock") = Some(hash_token(token));
    }

    fn matches(&self, candidate: &str) -> bool {
        let guard = self.token_hash.lock().expect("setup token lock");
        guard.is_some_and(|stored| ct_eq(&stored, &hash_token(candidate)))
    }

    fn disarm(&self) {
        *self.token_hash.lock().expect("setup token lock") = None;
    }
}

fn admin_exists() -> ApiError {
    ApiError::Conflict("an administrator already exists".into())
}

pub fn announce(state: &AppState) {
    let token = random_token();
    state.auth.setup.arm(&token);
    tracing::info!(
        "open {}/setup?token={token} to create the administrator",
        state.config.public_url.trim_end_matches('/')
    );
}

#[derive(Deserialize, ToSchema)]
pub struct VerifyRequest {
    pub token: String,
}

#[derive(Deserialize, ToSchema)]
pub struct SetupRequest {
    pub token: String,
    pub username: String,
    pub password: String,
}

#[utoipa::path(
    post,
    tag = "Setup",
    summary = "Check a one-time setup link",
    security(()),
    path = "/api/v1/setup/verify",
    request_body = VerifyRequest,
    responses(
        (status = 204, description = "The setup link is valid"),
        (status = 404, description = "The setup link is invalid or already used", body = ErrorBody),
        (status = 429, description = "Too many attempts", body = ErrorBody),
    )
)]
async fn verify(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<VerifyRequest>,
) -> Result<StatusCode, GuardError> {
    let client = client_ip(&state.config, peer, &headers);
    state.auth.limits.check_setup(client)?;
    if state.auth.setup.matches(&req.token) {
        state.auth.limits.setup_succeeded(client);
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::NotFound("the setup link is invalid or already used".into()).into())
    }
}

#[utoipa::path(
    post,
    tag = "Setup",
    summary = "Create the administrator",
    security(()),
    path = "/api/v1/setup",
    request_body = SetupRequest,
    responses(
        (status = 204, description = "The administrator is created and signed in"),
        (status = 404, description = "The setup link is invalid or already used", body = ErrorBody),
        (status = 409, description = "An administrator already exists", body = ErrorBody),
        (status = 422, description = "Invalid username or password", body = ErrorBody),
        (status = 429, description = "Too many attempts", body = ErrorBody),
        (status = 503, description = "`busy`: too many password checks at once; retry after the `Retry-After` seconds", body = ErrorBody),
    )
)]
async fn create_admin(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
    Json(req): Json<SetupRequest>,
) -> Result<(CookieJar, StatusCode), GuardError> {
    let client = client_ip(&state.config, peer, &headers);
    state.auth.limits.check_setup(client)?;
    if admin_count(&state).await? > 0 {
        return Err(admin_exists().into());
    }
    if !state.auth.setup.matches(&req.token) {
        let mut entry = audit::handled("auth.setup", audit::nobody());
        entry.outcome = Outcome::Failed;
        entry.code = Some("link_invalid".into());
        audit::refusals::refused(&state, entry).await;
        return Err(ApiError::NotFound("the setup link is invalid or already used".into()).into());
    }
    check_new_username(&req.username).map_err(|m| ApiError::Validation(m.into()))?;
    check_password(&req.password).map_err(|m| ApiError::Validation(m.into()))?;

    let password = req.password;
    let hash = match state.auth.argon.run(move || hash_password(&password)).await {
        Ok(hash) => hash?,
        Err(busy) => {
            state.auth.limits.setup_released(client);
            return Err(busy);
        }
    };
    // The link stays usable until an administrator exists, also when this request is dropped.
    let mut tx = state.db.begin_write().await?;
    let user_id = add_first_admin(&mut tx, &req.username, &hash)
        .await?
        .ok_or_else(admin_exists)?;
    let now = Some(now_ms());
    let (cookie, signed_in) = open_session(&mut tx, &user_id, &hash, SESSION_LIFETIME, now, false)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    let made = setup_record(audit::nobody(), &user_id, &req.username);
    let made = audit::record(&mut tx, "auth.setup", made).await?;
    let signed_in = audit::record(&mut tx, SIGN_IN, signed_in).await?;
    tx.commit().await?;
    for record in [made, signed_in] {
        budget::charge(&state, &user_id, budget::bytes_of(&state, record).await);
    }
    state.auth.setup.disarm();
    tracing::info!(username = %req.username, "admin account created");
    state.auth.limits.setup_succeeded(client);
    state.auth.limits.remember(client, &user_id);
    let jar = jar.add(session_cookie(&state, cookie, SESSION_LIFETIME));
    Ok((jar, StatusCode::NO_CONTENT))
}

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(verify))
        .routes(routes!(create_admin))
}
