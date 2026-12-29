use std::net::SocketAddr;
use std::time::Duration;

use axum::Json;
use axum::extract::{ConnectInfo, MatchedPath, Request, State};
use axum::http::header::CACHE_CONTROL;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum_extra::extract::cookie::CookieJar;
use lodestore_format::audit::Actor;
use sqlx::Row;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::audit::{self, budget, classify};
use crate::auth::access::Role;
use crate::auth::limits::{self, GuardError};
use crate::auth::{SIGN_IN, bearer_secret, start_session_for};
use crate::error::{ApiError, ErrorBody};
use crate::state::AppState;

pub const SESSION_LIFETIME: Duration = Duration::from_secs(3600);

const SETTING: &str = "demo_mode";
const CHANNELS: &str = "/api/v1/notifications/channels";

pub const ALLOWED: &[(&str, &str)] = &[
    ("POST", "/api/v1/auth/demo"),
    ("POST", "/api/v1/auth/logout"),
    ("POST", "/api/v1/snapshots/{id}/summary"),
    ("POST", "/api/v1/find"),
    ("POST", "/api/v1/downloads"),
    ("POST", "/api/v1/policies/validate"),
    ("POST", "/api/v1/policies/{name}/retention-preview"),
    ("DELETE", "/api/v1/find/{id}"),
    ("GET", "/api/v1/auth/session"),
    ("GET", "/api/v1/server/status"),
    ("GET", "/api/v1/server/info"),
    ("GET", "/api/v1/account"),
    ("GET", "/api/v1/tokens"),
    ("GET", "/api/v1/agent-policy"),
    ("GET", "/api/v1/storage-presets"),
    ("GET", "/api/v1/fleet"),
    ("GET", "/api/v1/fleet/hosts/{id}"),
    ("GET", "/api/v1/hosts"),
    ("GET", "/api/v1/hosts/{id}"),
    ("GET", "/api/v1/hosts/{id}/snapshots"),
    ("GET", "/api/v1/hosts/{id}/policies"),
    ("GET", "/api/v1/catalog"),
    ("GET", "/api/v1/snapshots/{id}"),
    ("GET", "/api/v1/snapshots/{id}/entries"),
    ("GET", "/api/v1/snapshots/{id}/search"),
    ("GET", "/api/v1/restore/hosts"),
    ("GET", "/api/v1/restore/snapshots"),
    ("GET", "/api/v1/restore/snapshots/{id}/container"),
    ("GET", "/api/v1/restore/guest-targets"),
    ("GET", "/api/v1/find/{id}"),
    ("GET", "/api/v1/find/{id}/groups/{index}"),
    ("GET", "/api/v1/downloads/{id}/archive"),
    ("GET", "/api/v1/jobs"),
    ("GET", "/api/v1/jobs/{id}"),
    ("GET", "/api/v1/jobs/{id}/events"),
    ("GET", "/api/v1/alerts"),
    ("GET", "/api/v1/alerts/count"),
    ("GET", "/api/v1/policies"),
    ("GET", "/api/v1/policies/{name}"),
    ("GET", "/api/v1/repositories"),
    ("GET", "/api/v1/repositories/{id}"),
    ("GET", "/api/v1/repositories/{id}/gc"),
    (
        "GET",
        "/api/v1/repositories/{id}/gc/cycles/{cycle_id}/report",
    ),
    ("GET", "/api/v1/repositories/{id}/checks"),
    ("GET", "/api/v1/repositories/{id}/checks/runs/{run_id}"),
    (
        "GET",
        "/api/v1/repositories/{id}/checks/runs/{run_id}/report",
    ),
    ("GET", "/api/v1/agent-updates"),
    ("GET", CHANNELS),
    ("GET", "/api/v1/notifications/thresholds"),
];

/// Routes outside the OpenAPI document, served in the demo as anywhere else.
const OUTSIDE_API: &[&str] = &[
    "/healthz",
    "/install.sh",
    "/install/agent/{name}",
    "/api/docs",
    "/api/docs/scalar-1.74.0.js",
    "/api/docs/init.js",
    "/api/v1/openapi.json",
];

/// An answer of [`guard`] itself, which no inner layer marks.
fn answer(response: impl IntoResponse) -> Response {
    ([(CACHE_CONTROL, "no-store")], response).into_response()
}

/// Default-deny by (method, route template): anything in neither [`ALLOWED`]
/// nor [`OUTSIDE_API`] is refused, including HEAD, OPTIONS and wrong methods.
pub async fn guard(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let template = request.extensions().get::<MatchedPath>().cloned();
    let Some(template) = template.as_ref().map(MatchedPath::as_str) else {
        return refuse(state, request).await;
    };
    if OUTSIDE_API.contains(&template) {
        return next.run(request).await;
    }
    let method = request.method();
    if bearer_secret(request.headers()).is_some()
        || !ALLOWED
            .iter()
            .any(|(m, path)| *m == method.as_str() && *path == template)
    {
        return refuse(state, request).await;
    }
    if method == Method::GET && template == CHANNELS {
        return answer(Json(Vec::<()>::new()));
    }
    next.run(request).await
}

/// Refuses, and records it: who it was is not looked up.
async fn refuse(state: AppState, request: Request) -> Response {
    let (parts, _) = request.into_parts();
    let path = parts.extensions.get::<MatchedPath>();
    let class = path.and_then(|path| classify::listed(&parts.method, path.as_str()));
    audit::refuse(state, parts, class, false, "demo_mode", Vec::new()).await;
    answer(ApiError::DemoMode)
}

/// Sessions of one mode must not outlive a restart in the other. `session_of`
/// already refuses a visitor's cookie outside the demo; this also removes such
/// sessions, and an administrator's, from the database.
pub async fn reset_sessions_on_mode_change(state: &AppState) -> Result<(), sqlx::Error> {
    let current = if state.config.demo_mode { "1" } else { "0" };
    let stored: Option<String> = sqlx::query("SELECT value FROM settings WHERE key = $1")
        .bind(SETTING)
        .fetch_optional(&state.db.pool)
        .await?
        .map(|row| row.try_get("value"))
        .transpose()?;
    if stored.as_deref().unwrap_or("0") == current {
        return Ok(());
    }
    let mut tx = state.db.pool.begin().await?;
    let removed = sqlx::query("DELETE FROM sessions")
        .execute(&mut *tx)
        .await?
        .rows_affected();
    sqlx::query(
        "INSERT INTO settings (key, value) VALUES ($1, $2) \
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
    )
    .bind(SETTING)
    .bind(current)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    tracing::info!(
        removed,
        demo_mode = state.config.demo_mode,
        "demo_mode changed; all sessions ended"
    );
    Ok(())
}

#[utoipa::path(
    post,
    tag = "Auth",
    summary = "Sign in to the public demo",
    description = "Only exists on a server started with `demo_mode`; elsewhere it answers 404. \
        Opens a visitor's read-only session for one hour, without a password.",
    security(()),
    path = "/api/v1/auth/demo",
    responses(
        (status = 204, description = "Signed in; the session cookie is set"),
        (status = 404, description = "This server is not a demo", body = ErrorBody),
        (status = 409, description = "No administrator exists yet", body = ErrorBody),
        (status = 429, description = "Too many sign-ins", body = ErrorBody),
    )
)]
async fn auth_demo(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Result<(CookieJar, StatusCode), GuardError> {
    if !state.config.demo_mode {
        return Err(ApiError::NotFound("not found".into()).into());
    }
    let client = limits::client_ip(&state.config, peer, &headers);
    state.auth.limits.check_demo(client)?;
    // The limit per address does not bound all addresses together.
    let visitor = Actor {
        role: Some(Role::Demo.as_str().into()),
        ..audit::nobody()
    };
    let asked = audit::handled(SIGN_IN, visitor);
    let mut permit = budget::admit(&state, SIGN_IN, None, None, asked).await?;
    let admin = sqlx::query(
        "SELECT id, password_hash FROM admin_users \
         WHERE role = 'admin' AND disabled_at IS NULL AND password_hash <> '' \
         ORDER BY created_at, id LIMIT 1",
    )
    .fetch_optional(&state.db.pool)
    .await?
    .ok_or(ApiError::SetupRequired)?;
    permit.started();
    let (jar, record) = start_session_for(
        &state,
        jar,
        &admin.try_get::<String, _>("id")?,
        &admin.try_get::<String, _>("password_hash")?,
        SESSION_LIFETIME,
        None,
        true,
    )
    .await?;
    permit.settle(&state, record).await;
    Ok((jar, StatusCode::NO_CONTENT))
}

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(auth_demo))
}
