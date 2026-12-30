use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::extract::Request;
use axum::http::header::{
    CACHE_CONTROL, CONTENT_LENGTH, CONTENT_SECURITY_POLICY, CONTENT_TYPE, REFERRER_POLICY,
    X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;
use utoipa::OpenApi;
use utoipa_axum::router::OpenApiRouter;

use crate::auth::access;
use crate::error::ErrorBody;
use crate::state::AppState;
use crate::{
    agent_update, alerts, assets, audit, auth, browse, catalog, demo, download, find, fleet, hosts,
    install, jobs, maintenance, metrics, notify, policies, repos, sources, system,
};

pub(crate) mod docs;

pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(OpenApi)]
#[openapi(
    info(title = "Lodestore", description = include_str!("description.md")),
    modifiers(&Security),
    components(schemas(audit::api::AuditAction)),
    security(("session" = [])),
    tags(
        (name = "Auth", description = "Sign in and out, read the session and its CSRF token."),
        (name = "Account", description = "Your own email and password."),
        (name = "Users", description = "Who can sign in: invitations, roles and password resets."),
        (name = "Hosts", description = "Enrolled hosts, their labels, join tokens and manual backups."),
        (name = "Tokens", description = "API tokens for CI and the CLI, limited to the scopes they are issued with."),
        (name = "Policies", description = "Backup policies: which hosts, which paths, which repository."),
        (name = "Jobs", description = "Backup jobs: history, live progress, log, cancel and rerun."),
        (name = "Snapshots", description = "Snapshots recorded in the server catalog."),
        (name = "Restore", description = "Hosts and snapshots to restore from, newest first."),
        (name = "Repositories", description = "Storage repositories and the credentials agents write with."),
        (name = "Cleanup", description = "Free up space: dry runs, cleanup cycles and their settings."),
        (name = "Checks", description = "Integrity checks of repositories: structure, pack reading and test restores."),
        (name = "Alerts", description = "Active alerts, their history and per-host silences."),
        (name = "Notifications", description = "Alert channels, test messages and alert thresholds."),
        (name = "Overview", description = "Fleet health at a glance: host states, last backups and storage use."),
        (name = "Server", description = "Server version and health."),
        (name = "Setup", description = "First start: create the administrator from the setup link."),
        (name = "Audit", description = "The audit log: who did what, to what, from where and how it ended."),
    )
)]
struct ApiDoc;

struct Security;

impl utoipa::Modify for Security {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        use utoipa::openapi::security::{
            ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityScheme,
        };
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "session",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::with_description(
                auth::SESSION_COOKIE,
                "Session cookie set by `POST /api/v1/auth/login`.",
            ))),
        );
        components.add_security_scheme(
            "csrf",
            SecurityScheme::ApiKey(ApiKey::Header(ApiKeyValue::with_description(
                auth::CSRF_HEADER,
                "Required on every request that changes data. \
                 Read the token from `GET /api/v1/auth/session`.",
            ))),
        );
        components.add_security_scheme(
            "bearer",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .description(Some(
                        "API token from Settings → API tokens. Scopes limit what the token can do.",
                    ))
                    .build(),
            ),
        );
    }
}

fn api_router() -> OpenApiRouter<AppState> {
    OpenApiRouter::with_openapi(ApiDoc::openapi())
        .merge(auth::routes())
        .merge(demo::routes())
        .merge(system::routes())
        .merge(hosts::routes())
        .merge(sources::api::routes())
        .merge(repos::routes())
        .merge(catalog::routes())
        .merge(browse::routes())
        .merge(find::api::routes())
        .merge(download::routes())
        .merge(policies::routes())
        .merge(jobs::api::routes())
        .merge(maintenance::gc::api::routes())
        .merge(maintenance::check::api::routes())
        .merge(agent_update::api::routes())
        .merge(fleet::routes())
        .merge(alerts::api::routes())
        .merge(notify::api::routes())
        .merge(audit::api::routes())
}

pub fn openapi() -> utoipa::openapi::OpenApi {
    let mut spec = api_router().split_for_parts().1;
    add_record_answers(&mut spec);
    spec
}

/// Every recorded route can also answer that its action could not be written
/// down, or that too much was.
fn add_record_answers(spec: &mut utoipa::openapi::OpenApi) {
    use utoipa::openapi::{Content, Ref, RefOr, ResponseBuilder};
    const ANSWERS: [(&str, &str); 2] = [
        (
            "429",
            "`rate_limited`, with `Retry-After`: too many recorded actions in a short time",
        ),
        (
            "503",
            "`audit_unavailable`: the action could not be written to the audit log, \
             so it did not start",
        ),
    ];
    for (path, item) in &mut spec.paths.paths {
        for (method, operation) in [
            (Method::GET, &mut item.get),
            (Method::POST, &mut item.post),
            (Method::PUT, &mut item.put),
            (Method::DELETE, &mut item.delete),
            (Method::PATCH, &mut item.patch),
        ] {
            let Some(operation) = operation else { continue };
            if matches!(
                audit::classify(&method, path),
                audit::Class::NotRecorded { .. }
            ) {
                continue;
            }
            let responses = &mut operation.responses.responses;
            for (status, text) in ANSWERS {
                match responses.get_mut(status) {
                    Some(RefOr::T(response)) => {
                        response.description = format!("{}. {text}", response.description);
                    }
                    Some(RefOr::Ref(_)) => {}
                    None => {
                        let body = Content::new(Some(Ref::from_schema_name("ErrorBody")));
                        let response = ResponseBuilder::new()
                            .description(text)
                            .content("application/json", body);
                        responses.insert(status.into(), response.build().into());
                    }
                }
            }
        }
    }
}

macro_rules! csp {
    ($frame_ancestors:literal) => {
        concat!(
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; ",
            "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors ",
            $frame_ancestors
        )
    };
}

const CSP: &str = csp!("'none'");
/// For responses the app itself loads in a hidden frame; other sites still cannot frame them.
pub(crate) const CSP_SAME_ORIGIN_FRAME: &str = csp!("'self'");

fn header(
    name: axum::http::HeaderName,
    value: &'static str,
) -> SetResponseHeaderLayer<HeaderValue> {
    SetResponseHeaderLayer::if_not_present(name, HeaderValue::from_static(value))
}

async fn json_errors(request: Request, next: Next) -> Response {
    let api = request.uri().path().starts_with("/api/");
    let response = next.run(request).await;
    let content_type = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    let plain = content_type.is_none_or(|v| v.starts_with("text/plain"));
    if !api || !response.status().is_client_error() || !plain {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    let message = axum::body::to_bytes(body, 64 * 1024)
        .await
        .map(|b| String::from_utf8_lossy(&b).trim().to_owned())
        .unwrap_or_default();
    let status = parts.status;
    let code = match status {
        StatusCode::UNSUPPORTED_MEDIA_TYPE => "unsupported_media_type",
        StatusCode::PAYLOAD_TOO_LARGE => "payload_too_large",
        StatusCode::REQUEST_TIMEOUT => "timeout",
        StatusCode::UNPROCESSABLE_ENTITY => "validation",
        StatusCode::METHOD_NOT_ALLOWED => "method_not_allowed",
        StatusCode::NOT_FOUND => "not_found",
        _ => "bad_request",
    };
    let message = if message.is_empty() {
        status
            .canonical_reason()
            .unwrap_or("request failed")
            .to_owned()
    } else {
        message
    };
    parts.headers.remove(CONTENT_TYPE);
    parts.headers.remove(CONTENT_LENGTH);
    let body = ErrorBody {
        code: code.into(),
        message,
        action: None,
    };
    (parts, Json(body)).into_response()
}

pub fn router(state: AppState) -> Router {
    let demo_guard = state.config.demo_mode;
    build(state, demo_guard)
}

/// The demo server's router without `demo::guard`, so a test sees what the
/// role alone refuses.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub fn router_without_demo_guard(state: AppState) -> Router {
    build(state, false)
}

fn build(state: AppState, demo_guard: bool) -> Router {
    let (router, spec) = api_router().split_for_parts();
    let router = router
        .merge(docs::routes())
        .layer(header(CACHE_CONTROL, "no-store"))
        .route("/healthz", get(|| async { "ok" }))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
        .merge(install::router());
    let router = if state.config.demo_mode {
        router
    } else {
        router.merge(metrics::routes())
    };
    // Every `merge` and `route` goes above this line: a route added below is unguarded.
    let router = router.route_layer(axum::middleware::from_fn_with_state(
        access::Ctx::new(state.clone(), &spec),
        access::guard,
    ));
    let router = if demo_guard {
        router.route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            demo::guard,
        ))
    } else {
        router
    };
    router
        .route_layer(axum::middleware::from_fn(download::same_origin_frame))
        .fallback(assets::fallback)
        .layer(header(CONTENT_SECURITY_POLICY, CSP))
        .layer(header(X_CONTENT_TYPE_OPTIONS, "nosniff"))
        .layer(header(X_FRAME_OPTIONS, "DENY"))
        .layer(header(REFERRER_POLICY, "no-referrer"))
        .layer(CatchPanicLayer::new())
        .layer(RequestBodyLimitLayer::new(1024 * 1024))
        .layer(axum::middleware::from_fn(json_errors))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
