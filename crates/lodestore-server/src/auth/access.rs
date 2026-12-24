//! Who may call which REST route. Each operation declares its rights in its
//! OpenAPI `security`, and one layer over the whole router enforces them.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;

use axum::extract::{MatchedPath, Request, State};
use axum::http::header::CACHE_CONTROL;
use axum::http::request::Parts;
use axum::http::{HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::Value;

use super::tokens::{self, Principal, Scope};
use super::{bearer_secret, session_of};
use crate::api::REQUEST_TIMEOUT;
use crate::config::Config;
use crate::error::ApiError;
use crate::state::AppState;

pub const UNDECLARED: &str = "This request is not available.";

/// Rights only a signed-in session can hold. Deliberately neither serde nor
/// `ToSchema`, so no token can be issued or stored with one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionScope {
    ReposRead,
    ReposWrite,
    SettingsRead,
    SettingsWrite,
    CatalogWrite,
    TokensRead,
    TokensWrite,
    HostsEnroll,
    RestorePreview,
}

impl SessionScope {
    pub const ALL: [SessionScope; 9] = [
        SessionScope::ReposRead,
        SessionScope::ReposWrite,
        SessionScope::SettingsRead,
        SessionScope::SettingsWrite,
        SessionScope::CatalogWrite,
        SessionScope::TokensRead,
        SessionScope::TokensWrite,
        SessionScope::HostsEnroll,
        SessionScope::RestorePreview,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            SessionScope::ReposRead => "repos:read",
            SessionScope::ReposWrite => "repos:write",
            SessionScope::SettingsRead => "settings:read",
            SessionScope::SettingsWrite => "settings:write",
            SessionScope::CatalogWrite => "catalog:write",
            SessionScope::TokensRead => "tokens:read",
            SessionScope::TokensWrite => "tokens:write",
            SessionScope::HostsEnroll => "hosts:enroll",
            SessionScope::RestorePreview => "restore:preview",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Right {
    Token(Scope),
    Session(SessionScope),
}

impl Right {
    pub const fn as_str(self) -> &'static str {
        match self {
            Right::Token(scope) => scope.as_str(),
            Right::Session(scope) => scope.as_str(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Admin,
    Demo,
}

impl Role {
    pub fn of(config: &Config) -> Role {
        if config.demo_mode {
            Role::Demo
        } else {
            Role::Admin
        }
    }

    pub fn allows(self, right: Right) -> bool {
        match self {
            Role::Admin => true,
            Role::Demo => match right {
                Right::Token(scope) => match scope {
                    Scope::HostsRead
                    | Scope::PoliciesRead
                    | Scope::JobsRead
                    | Scope::SnapshotsRead
                    | Scope::RestoreDownload => true,
                    Scope::HostsWrite
                    | Scope::AlertsWrite
                    | Scope::AgentsUpdate
                    | Scope::PoliciesWrite
                    | Scope::HooksWrite
                    | Scope::JobsRun
                    | Scope::MetricsRead
                    | Scope::SnapshotsDelete
                    | Scope::RestoreHost
                    | Scope::RestoreInPlace
                    | Scope::RestoreGuest
                    | Scope::RestoreGuestInPlace
                    | Scope::RestoreDb
                    | Scope::RestoreDbInPlace => false,
                },
                Right::Session(scope) => match scope {
                    SessionScope::ReposRead
                    | SessionScope::SettingsRead
                    | SessionScope::TokensRead
                    | SessionScope::RestorePreview => true,
                    SessionScope::ReposWrite
                    | SessionScope::SettingsWrite
                    | SessionScope::CatalogWrite
                    | SessionScope::TokensWrite
                    | SessionScope::HostsEnroll => false,
                },
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Access {
    Public,
    AnySession,
    OwnAccount,
    /// Any one of these rights.
    Needs(Vec<Right>),
}

impl Access {
    /// Whether the rights `holds` reports are enough. An empty `Needs` opens
    /// for nobody.
    pub fn permits(&self, holds: impl Fn(Right) -> bool) -> bool {
        match self {
            Access::Needs(rights) => rights.iter().any(|&right| holds(right)),
            Access::Public | Access::AnySession | Access::OwnAccount => true,
        }
    }

    pub fn check(&self, principal: &Principal) -> Result<(), ApiError> {
        let refusal = match (self, principal) {
            (Access::Public, _) | (Access::AnySession, Principal::Session(_)) => return Ok(()),
            (Access::OwnAccount, Principal::Session(user)) => match user.role {
                Role::Admin => return Ok(()),
                Role::Demo => "Your role cannot change this account.".into(),
            },
            (Access::AnySession | Access::OwnAccount, Principal::Token { .. }) => {
                "An API token cannot be used here. Sign in to do this.".into()
            }
            (Access::Needs(rights), _) => {
                if self.permits(|right| principal.allows(right)) {
                    return Ok(());
                }
                missing(rights, principal)
            }
        };
        Err(ApiError::Forbidden(refusal))
    }
}

fn missing(rights: &[Right], principal: &Principal) -> String {
    let names = |shown: fn(&Right) -> bool| {
        let names: Vec<&str> = rights
            .iter()
            .filter(|right| shown(right))
            .map(|right| right.as_str())
            .collect();
        names.join(" or ")
    };
    let all = names(|_| true);
    if all.is_empty() {
        return UNDECLARED.into();
    }
    match principal {
        Principal::Session(_) => format!("Your role does not include the {all} scope."),
        Principal::Token { .. } => {
            let issuable = names(|right| matches!(right, Right::Token(_)));
            if issuable.is_empty() {
                format!("An API token cannot hold the {all} scope. Sign in to do this.")
            } else {
                format!("The token needs the {issuable} scope.")
            }
        }
    }
}

/// Routes whose access is not read from their operation.
fn exempt() -> Vec<(Method, &'static str, Access)> {
    vec![(
        Method::GET,
        "/metrics",
        Access::Needs(vec![Right::Token(Scope::MetricsRead)]),
    )]
}

#[derive(Debug, Default)]
pub struct Table {
    routes: BTreeMap<String, Vec<(Method, Access)>>,
    undeclared: Vec<(Method, String)>,
}

impl Table {
    pub fn from_spec(spec: &utoipa::openapi::OpenApi) -> Table {
        let doc = serde_json::to_value(spec).expect("the OpenAPI document serialises");
        Table::build(&doc, exempt())
    }

    fn build(doc: &Value, exempt: Vec<(Method, &str, Access)>) -> Table {
        let mut table = Table::default();
        for (path, item) in doc["paths"].as_object().into_iter().flatten() {
            for (name, method) in [
                ("get", Method::GET),
                ("post", Method::POST),
                ("put", Method::PUT),
                ("delete", Method::DELETE),
                ("patch", Method::PATCH),
            ] {
                let Some(operation) = item.get(name) else {
                    continue;
                };
                if exempt.iter().any(|(m, p, _)| *m == method && p == path) {
                    continue;
                }
                match declared(operation) {
                    Some(rights) => table.insert(path, method, Access::Needs(rights)),
                    None => table.undeclared.push((method, path.clone())),
                }
            }
        }
        for (method, path, access) in exempt {
            table.insert(path, method, access);
        }
        table
    }

    fn insert(&mut self, path: &str, method: Method, access: Access) {
        self.routes
            .entry(path.to_string())
            .or_default()
            .push((method, access));
    }

    pub fn entries(&self) -> impl Iterator<Item = (&Method, &str, &Access)> {
        self.routes.iter().flat_map(|(path, methods)| {
            methods
                .iter()
                .map(move |(method, access)| (method, path.as_str(), access))
        })
    }

    /// Operations of the document that declare nothing.
    pub fn undeclared(&self) -> &[(Method, String)] {
        &self.undeclared
    }

    pub fn lookup(&self, method: &Method, path: Option<&MatchedPath>) -> Option<&Access> {
        self.find(method, path?.as_str())
    }

    fn find(&self, method: &Method, path: &str) -> Option<&Access> {
        // axum answers HEAD with the GET handler.
        let method = if method == Method::HEAD {
            &Method::GET
        } else {
            method
        };
        self.routes
            .get(path)?
            .iter()
            .find(|(m, _)| m == method)
            .map(|(_, access)| access)
    }
}

/// The rights an operation declares under `security`, any one of which opens
/// it. `None` if any part cannot be read that way.
fn declared(operation: &Value) -> Option<Vec<Right>> {
    let mut rights = Vec::new();
    for requirement in operation.get("security")?.as_array()? {
        let mut way = None;
        for (scheme, names) in requirement.as_object()? {
            let names = names.as_array()?;
            match scheme.as_str() {
                "csrf" if names.is_empty() => {}
                "session" | "bearer" if way.is_none() => way = Some((scheme.as_str(), names)),
                _ => return None,
            }
        }
        // Two names in one scheme mean "both" in OpenAPI, so they match no arm.
        let (scheme, names) = way?;
        match (scheme, names.as_slice()) {
            ("session", []) => {}
            ("session", [name]) => rights.push(Right::Session(
                SessionScope::ALL
                    .into_iter()
                    .find(|scope| name == scope.as_str())?,
            )),
            ("bearer", [name]) => rights.push(Right::Token(
                Scope::ALL
                    .into_iter()
                    .find(|scope| name == scope.as_str())?,
            )),
            _ => return None,
        }
    }
    (!rights.is_empty()).then_some(rights)
}

#[derive(Clone)]
pub struct Ctx {
    state: AppState,
    table: Arc<Table>,
}

impl Ctx {
    pub fn new(state: AppState, spec: &utoipa::openapi::OpenApi) -> Ctx {
        Ctx {
            state,
            table: Arc::new(Table::from_spec(spec)),
        }
    }
}

pub async fn guard(State(ctx): State<Ctx>, request: Request, next: Next) -> Response {
    let mut refused = match in_time(admit(&ctx, request)).await {
        Ok(Ok(request)) => return next.run(request).await,
        Ok(Err(error)) => error.into_response(),
        Err(timed_out) => timed_out.into_response(),
    };
    refused
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    refused
}

/// The request with its `Principal`, if the route's declaration admits it.
async fn admit(ctx: &Ctx, request: Request) -> Result<Request, ApiError> {
    let path = request.extensions().get::<MatchedPath>();
    let Some(access) = ctx.table.lookup(request.method(), path) else {
        // Handlers of undeclared routes check the session themselves.
        return Ok(request);
    };
    if *access == Access::Public {
        return Ok(request);
    }
    // The body is not `Sync`: no `&Request` may live across an await.
    let (mut parts, body) = request.into_parts();
    let principal = authenticate(&ctx.state, &parts, access).await?;
    parts.extensions.insert(principal);
    Ok(Request::from_parts(parts, body))
}

/// The layer sits outside the request timeout, so it bounds its own queries.
async fn in_time<T>(work: impl Future<Output = T>) -> Result<T, StatusCode> {
    tokio::time::timeout(REQUEST_TIMEOUT, work)
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)
}

/// A request with a bearer secret is judged by the token alone.
async fn authenticate(
    state: &AppState,
    parts: &Parts,
    access: &Access,
) -> Result<Principal, ApiError> {
    if let Some(secret) = bearer_secret(&parts.headers) {
        return tokens::verify_token(state, secret, access).await;
    }
    let principal = Principal::Session(session_of(parts, state).await?);
    access.check(&principal)?;
    Ok(principal)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn auth_that_hangs_times_out() {
        let hung = in_time(std::future::pending::<()>()).await;
        assert_eq!(hung, Err(StatusCode::REQUEST_TIMEOUT));
        assert_eq!(in_time(async { Ok::<_, ()>(1) }).await, Ok(Ok(1)));
        assert_eq!(in_time(async { Err::<(), _>(2) }).await, Ok(Err(2)));
    }
}
