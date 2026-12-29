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
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use utoipa::ToSchema;

use super::tokens::{self, Denied, Principal, Scope};
use super::{bearer_secret, session_of};
use crate::api::{REQUEST_TIMEOUT, docs};
use crate::audit;
use crate::error::{ApiError, ErrorCode};
use crate::state::AppState;

pub const UNDECLARED: &str = "This request is not available.";
pub const TOKEN_REFUSED: &str = "An API token cannot be used here. Sign in to do this.";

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
    UsersRead,
    UsersWrite,
}

impl SessionScope {
    pub const ALL: [SessionScope; 11] = [
        SessionScope::ReposRead,
        SessionScope::ReposWrite,
        SessionScope::SettingsRead,
        SessionScope::SettingsWrite,
        SessionScope::CatalogWrite,
        SessionScope::TokensRead,
        SessionScope::TokensWrite,
        SessionScope::HostsEnroll,
        SessionScope::RestorePreview,
        SessionScope::UsersRead,
        SessionScope::UsersWrite,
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
            SessionScope::UsersRead => "users:read",
            SessionScope::UsersWrite => "users:write",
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

/// The roles a user can be given. `demo` is not one of them, so no row in the
/// database and no request can assign it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum UserRole {
    Admin,
    Operator,
    Viewer,
}

impl UserRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            UserRole::Admin => "admin",
            UserRole::Operator => "operator",
            UserRole::Viewer => "viewer",
        }
    }

    pub fn parse(stored: &str) -> Option<UserRole> {
        [UserRole::Admin, UserRole::Operator, UserRole::Viewer]
            .into_iter()
            .find(|role| role.as_str() == stored)
    }
}

/// What a session acts with: its user's role, or a demo visitor's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Admin,
    Operator,
    Viewer,
    Demo,
}

impl From<UserRole> for Role {
    fn from(role: UserRole) -> Role {
        match role {
            UserRole::Admin => Role::Admin,
            UserRole::Operator => Role::Operator,
            UserRole::Viewer => Role::Viewer,
        }
    }
}

impl Role {
    pub const fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Operator => "operator",
            Role::Viewer => "viewer",
            Role::Demo => "demo",
        }
    }
}

/// Every right there is.
pub fn every_right() -> impl Iterator<Item = Right> {
    let token = Scope::ALL.into_iter().map(Right::Token);
    token.chain(SessionScope::ALL.into_iter().map(Right::Session))
}

impl Role {
    pub fn allows(self, right: Right) -> bool {
        match self {
            Role::Admin => true,
            Role::Operator => match right {
                Right::Token(scope) => match scope {
                    Scope::HostsRead
                    | Scope::AlertsWrite
                    | Scope::PoliciesRead
                    | Scope::PoliciesWrite
                    | Scope::JobsRead
                    | Scope::JobsRun
                    | Scope::MetricsRead
                    | Scope::SnapshotsRead
                    | Scope::RestoreDownload
                    | Scope::RestoreHost
                    | Scope::RestoreGuest
                    | Scope::RestoreDb => true,
                    Scope::HostsWrite
                    | Scope::AgentsUpdate
                    | Scope::HooksWrite
                    | Scope::SnapshotsDelete
                    | Scope::RestoreInPlace
                    | Scope::RestoreGuestInPlace
                    | Scope::RestoreDbInPlace
                    | Scope::AuditRead => false,
                },
                Right::Session(scope) => match scope {
                    SessionScope::ReposRead
                    | SessionScope::TokensRead
                    | SessionScope::TokensWrite
                    | SessionScope::RestorePreview => true,
                    SessionScope::ReposWrite
                    | SessionScope::SettingsRead
                    | SessionScope::SettingsWrite
                    | SessionScope::CatalogWrite
                    | SessionScope::HostsEnroll
                    | SessionScope::UsersRead
                    | SessionScope::UsersWrite => false,
                },
            },
            Role::Viewer => match right {
                Right::Token(scope) => match scope {
                    Scope::HostsRead
                    | Scope::PoliciesRead
                    | Scope::JobsRead
                    | Scope::MetricsRead
                    | Scope::SnapshotsRead => true,
                    Scope::HostsWrite
                    | Scope::AlertsWrite
                    | Scope::AgentsUpdate
                    | Scope::PoliciesWrite
                    | Scope::HooksWrite
                    | Scope::JobsRun
                    | Scope::SnapshotsDelete
                    | Scope::RestoreDownload
                    | Scope::RestoreHost
                    | Scope::RestoreInPlace
                    | Scope::RestoreGuest
                    | Scope::RestoreGuestInPlace
                    | Scope::RestoreDb
                    | Scope::RestoreDbInPlace
                    | Scope::AuditRead => false,
                },
                Right::Session(scope) => match scope {
                    SessionScope::ReposRead
                    | SessionScope::TokensRead
                    | SessionScope::TokensWrite => true,
                    SessionScope::ReposWrite
                    | SessionScope::SettingsRead
                    | SessionScope::SettingsWrite
                    | SessionScope::CatalogWrite
                    | SessionScope::HostsEnroll
                    | SessionScope::RestorePreview
                    | SessionScope::UsersRead
                    | SessionScope::UsersWrite => false,
                },
            },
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
                    | Scope::RestoreDbInPlace
                    | Scope::AuditRead => false,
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
                    | SessionScope::HostsEnroll
                    | SessionScope::UsersRead
                    | SessionScope::UsersWrite => false,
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
                Role::Admin | Role::Operator | Role::Viewer => return Ok(()),
                Role::Demo => "Your role cannot change this account.".into(),
            },
            (Access::AnySession | Access::OwnAccount, Principal::Token { .. }) => {
                TOKEN_REFUSED.into()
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
    let names = |shown: &dyn Fn(&Right) -> bool| {
        let names: Vec<&str> = rights
            .iter()
            .filter(|right| shown(right))
            .map(|right| right.as_str())
            .collect();
        names.join(" or ")
    };
    let all = names(&|_| true);
    if all.is_empty() {
        return UNDECLARED.into();
    }
    match principal {
        Principal::Session(_) => format!("Your role does not include the {all} scope."),
        Principal::Token { scopes, .. } => {
            // Issued and still refused: only the owner's role can be the reason.
            let withheld =
                names(&|right| matches!(right, Right::Token(scope) if scopes.contains(scope)));
            if !withheld.is_empty() {
                return format!(
                    "The role of the token's owner does not include the {withheld} scope."
                );
            }
            let issuable = names(&|right| matches!(right, Right::Token(_)));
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
    use Access::{AnySession, OwnAccount, Public};
    let metrics = Access::Needs(vec![Right::Token(Scope::MetricsRead)]);
    vec![
        (Method::POST, "/api/v1/auth/login", Public),
        (Method::POST, "/api/v1/auth/demo", Public),
        (Method::GET, "/api/v1/server/status", Public),
        (Method::POST, "/api/v1/setup", Public),
        (Method::POST, "/api/v1/setup/verify", Public),
        (Method::POST, "/api/v1/auth/link/verify", Public),
        (Method::POST, "/api/v1/auth/link/accept", Public),
        (Method::GET, "/healthz", Public),
        (Method::GET, "/install.sh", Public),
        (Method::GET, "/install/agent/{name}", Public),
        (Method::GET, "/api/v1/auth/session", AnySession),
        (Method::POST, "/api/v1/auth/logout", AnySession),
        (Method::GET, "/api/v1/account", AnySession),
        (Method::GET, "/api/v1/server/info", AnySession),
        (Method::GET, docs::PAGE_PATH, AnySession),
        (Method::GET, docs::BUNDLE_PATH, AnySession),
        (Method::GET, docs::INIT_PATH, AnySession),
        (Method::GET, docs::SPEC_PATH, AnySession),
        (Method::PUT, "/api/v1/account", OwnAccount),
        (Method::POST, "/api/v1/account/password", OwnAccount),
        (Method::POST, "/api/v1/auth/step-up", OwnAccount),
        (Method::GET, "/metrics", metrics),
    ]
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

    fn build(doc: &Value, mut exempt: Vec<(Method, &str, Access)>) -> Table {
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
                let listed = exempt
                    .iter()
                    .position(|(m, p, _)| *m == method && p == path)
                    .map(|at| exempt.swap_remove(at).2);
                let access = match listed {
                    Some(access) => agrees(&access, operation).then_some(access),
                    None => declared(operation).map(Access::Needs),
                };
                match access {
                    Some(access) => table.insert(path, method, access),
                    None => table.undeclared.push((method, path.clone())),
                }
            }
        }
        // What is left has no operation in the document.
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

/// Whether an exemption is compatible with what the operation says about
/// itself: a public one is marked anonymous, any other names no scope.
fn agrees(access: &Access, operation: &Value) -> bool {
    let security = &operation["security"];
    match access {
        Access::Public => *security == json!([{}]),
        _ => security
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
            .flat_map(|requirement| requirement.values())
            .all(|names| names.as_array().is_some_and(Vec::is_empty)),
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
        let table = Table::from_spec(spec);
        // Not a startup error: the route is closed, and a stopped server makes no backups.
        for (method, path) in table.undeclared() {
            tracing::error!(%method, %path, "route is closed: it declares no access");
        }
        Ctx {
            state,
            table: Arc::new(table),
        }
    }
}

pub async fn guard(State(ctx): State<Ctx>, request: Request, next: Next) -> Response {
    // The body is not `Sync`: no `&Request` may live across an await.
    let (mut parts, body) = request.into_parts();
    let mut refused = match in_time(admit(&ctx, &mut parts)).await {
        Ok(Ok(())) => return run(&ctx, Request::from_parts(parts, body), next).await,
        Ok(Err(denied)) => deny(&ctx, parts, denied).await,
        Err(timed_out) => timed_out.into_response(),
    };
    refused
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    refused
}

/// Runs the handler of an admitted request, around it the record if its route is recorded.
async fn run(ctx: &Ctx, request: Request, next: Next) -> Response {
    let path = request.extensions().get::<MatchedPath>();
    match path.map(|path| audit::classify(request.method(), path.as_str())) {
        Some(class @ audit::Class::Recorded { .. }) => {
            audit::around(ctx.state.clone(), class, request, next).await
        }
        class => audit::unrecorded(ctx.state.clone(), class, request, next).await,
    }
}

/// The answer to a request that was not admitted; a 403 is recorded.
async fn deny(ctx: &Ctx, mut parts: Parts, denied: Denied) -> Response {
    let response = denied.error.into_response();
    if response.status() != StatusCode::FORBIDDEN {
        return response;
    }
    let code = response.extensions().get::<ErrorCode>().map(|code| code.0);
    let code = code.unwrap_or("forbidden");
    let path = parts.extensions.get::<MatchedPath>();
    let access = ctx.table.lookup(&parts.method, path);
    let class = path
        .filter(|_| access.is_some())
        .map(|path| audit::classify(&parts.method, path.as_str()));
    // A CSRF check or a fresh password is missing, not a right.
    let needs = match access {
        Some(Access::Needs(rights)) if code == "forbidden" => {
            rights.iter().map(|right| right.as_str().into()).collect()
        }
        _ => Vec::new(),
    };
    if let Some(principal) = denied.principal {
        parts.extensions.insert(*principal);
    }
    audit::refuse(ctx.state.clone(), parts, class, true, code, needs).await;
    response
}

/// Puts the `Principal` in the request, if the route's declaration admits it.
async fn admit(ctx: &Ctx, parts: &mut Parts) -> Result<(), Denied> {
    let path = parts.extensions.get::<MatchedPath>();
    let Some(access) = ctx.table.lookup(&parts.method, path) else {
        // Anyone can send such a request, so it must not fill the server log.
        tracing::debug!(
            method = %parts.method,
            path = path.map(MatchedPath::as_str),
            "no access is declared for this request"
        );
        return Err(ApiError::Forbidden(UNDECLARED.into()).into());
    };
    if *access == Access::Public {
        return Ok(());
    }
    let principal = authenticate(&ctx.state, parts, access).await?;
    parts.extensions.insert(principal);
    Ok(())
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
) -> Result<Principal, Denied> {
    if let Some(secret) = bearer_secret(&parts.headers) {
        return tokens::verify_token(state, secret, access).await;
    }
    let principal = Principal::Session(session_of(parts, state).await?);
    match access.check(&principal) {
        Ok(()) => Ok(principal),
        Err(error) => Err(Denied {
            error,
            principal: Some(Box::new(principal)),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthUser;

    fn one_route(security: Value, exempt: Option<Access>) -> Table {
        let mut operation = json!({ "security": security });
        if operation["security"].is_null() {
            operation = json!({});
        }
        let exempt = exempt.map(|access| (Method::GET, "/x", access));
        Table::build(
            &json!({ "paths": { "/x": { "get": operation } } }),
            exempt.into_iter().collect(),
        )
    }

    fn assert_closed(security: Value, exempt: Option<Access>) {
        let table = one_route(security.clone(), exempt);
        assert_eq!(table.find(&Method::GET, "/x"), None, "{security}");
        assert_eq!(
            table.undeclared(),
            [(Method::GET, "/x".to_string())],
            "{security}"
        );
    }

    #[test]
    fn an_unreadable_declaration_declares_nothing() {
        let hosts = json!({ "bearer": ["hosts:read"] });
        for security in [
            Value::Null,
            json!([]),
            json!([{}]),
            json!([{ "session": [] }]),
            json!([{ "session": [], "csrf": [] }]),
            json!([{ "csrf": [] }]),
            json!([{ "session": ["repos:nope"] }]),
            json!([{ "session": ["hosts:read"] }]),
            json!([{ "bearer": ["repos:write"] }]),
            json!([{ "bearer": [] }]),
            json!([{ "bearer": ["hosts:read", "jobs:read"] }]),
            json!([{ "session": ["repos:read", "repos:write"] }]),
            json!([{ "session": ["repos:read"], "bearer": ["hosts:read"] }]),
            json!([{ "basic": ["hosts:read"] }]),
            json!([{ "session": ["repos:read"], "csrf": ["repos:read"] }]),
            json!([hosts, { "bearer": ["nope"] }]),
            json!([hosts, {}]),
        ] {
            assert_closed(security, None);
        }
    }

    #[test]
    fn an_exemption_the_document_contradicts_declares_nothing() {
        let scoped = json!([{ "session": ["repos:read"] }]);
        for access in [Access::AnySession, Access::OwnAccount, Access::Public] {
            assert_closed(scoped.clone(), Some(access));
        }
        for security in [Value::Null, json!([{ "session": [] }]), json!([{}, {}])] {
            assert_closed(security, Some(Access::Public));
        }
        for (security, access) in [
            (json!([{}]), Access::Public),
            (json!([{ "session": [], "csrf": [] }]), Access::AnySession),
            (Value::Null, Access::OwnAccount),
        ] {
            let table = one_route(security, Some(access.clone()));
            assert_eq!(table.find(&Method::GET, "/x"), Some(&access));
            assert!(table.undeclared().is_empty());
        }
    }

    #[test]
    fn declared_names_become_rights() {
        let table = one_route(
            json!([{ "session": [] }, { "bearer": ["hosts:read"] }]),
            None,
        );
        assert_eq!(
            table.find(&Method::GET, "/x"),
            Some(&Access::Needs(vec![Right::Token(Scope::HostsRead)]))
        );
        let table = one_route(
            json!([
                { "session": ["restore:preview"], "csrf": [] },
                { "bearer": ["restore:guest"] },
                { "bearer": ["restore:guest-in-place"] },
            ]),
            None,
        );
        assert_eq!(
            table.find(&Method::GET, "/x"),
            Some(&Access::Needs(vec![
                Right::Session(SessionScope::RestorePreview),
                Right::Token(Scope::RestoreGuest),
                Right::Token(Scope::RestoreGuestInPlace),
            ]))
        );
    }

    #[test]
    fn lookup_reads_head_as_get_and_nothing_else_as_declared() {
        let table = one_route(json!([{ "bearer": ["hosts:read"] }]), None);
        assert!(table.find(&Method::GET, "/x").is_some());
        assert_eq!(
            table.find(&Method::HEAD, "/x"),
            table.find(&Method::GET, "/x")
        );
        for method in ["OPTIONS", "PATCH", "POST", "FOO"] {
            let method = Method::from_bytes(method.as_bytes()).unwrap();
            assert_eq!(table.find(&method, "/x"), None, "{method}");
        }
        assert_eq!(table.find(&Method::GET, "/y"), None);
        assert_eq!(table.lookup(&Method::GET, None), None);
    }

    #[test]
    fn every_operation_is_declared_and_the_exemptions_are_listed() {
        let table = Table::from_spec(&crate::api::openapi());
        assert_eq!(table.undeclared(), []);
        let count = |wanted: Access| {
            let listed = table.entries().filter(|(_, _, access)| **access == wanted);
            listed.count()
        };
        assert_eq!(count(Access::Public), 10);
        assert_eq!(count(Access::AnySession), 8);
        let own: Vec<(&str, &str)> = table
            .entries()
            .filter(|(_, _, access)| **access == Access::OwnAccount)
            .map(|(method, path, _)| (method.as_str(), path))
            .collect();
        assert_eq!(
            own,
            [
                ("PUT", "/api/v1/account"),
                ("POST", "/api/v1/account/password"),
                ("POST", "/api/v1/auth/step-up"),
            ]
        );
        assert_eq!(table.entries().count(), 146);
    }

    #[test]
    fn no_rights_open_nothing() {
        assert!(!Access::Needs(Vec::new()).permits(|_| true));
    }

    fn allowed(role: Role) -> Vec<&'static str> {
        every_right()
            .filter(|&right| role.allows(right))
            .map(Right::as_str)
            .collect()
    }

    #[test]
    fn the_operator_role_restores_to_new_places_and_deletes_nothing() {
        assert_eq!(
            allowed(Role::Operator),
            [
                "hosts:read",
                "alerts:write",
                "policies:read",
                "policies:write",
                "jobs:read",
                "jobs:run",
                "metrics:read",
                "snapshots:read",
                "restore:download",
                "restore:host",
                "restore:guest",
                "restore:db",
                "repos:read",
                "tokens:read",
                "tokens:write",
                "restore:preview",
            ]
        );
    }

    #[test]
    fn the_viewer_role_sees_everything_but_content() {
        assert_eq!(
            allowed(Role::Viewer),
            [
                "hosts:read",
                "policies:read",
                "jobs:read",
                "metrics:read",
                "snapshots:read",
                "repos:read",
                "tokens:read",
                "tokens:write",
            ]
        );
    }

    #[test]
    fn only_the_three_user_roles_are_read_from_a_row() {
        for role in [UserRole::Admin, UserRole::Operator, UserRole::Viewer] {
            assert_eq!(UserRole::parse(role.as_str()), Some(role));
        }
        for stored in ["", "demo", "Admin", "root"] {
            assert_eq!(UserRole::parse(stored), None, "{stored:?}");
        }
    }

    #[test]
    fn the_demo_role_reads_and_downloads_only() {
        assert_eq!(
            allowed(Role::Demo),
            [
                "hosts:read",
                "policies:read",
                "jobs:read",
                "snapshots:read",
                "restore:download",
                "repos:read",
                "settings:read",
                "tokens:read",
                "restore:preview",
            ]
        );
        assert!(every_right().all(|right| Role::Admin.allows(right)));
    }

    #[test]
    fn a_refusal_names_what_is_missing() {
        let session = |role| {
            Principal::Session(AuthUser {
                id_hash: Vec::new(),
                user_id: "u".into(),
                username: "admin".into(),
                csrf_token: "c".into(),
                role,
                authenticated_at: None,
            })
        };
        let token = Principal::Token {
            id: "t".into(),
            name: "ci".into(),
            scopes: Scope::ALL.to_vec(),
            owner_id: "u".into(),
            owner_name: "owner".into(),
            owner_role: UserRole::Admin,
        };
        let refusal = |access: Access, principal: &Principal| match access.check(principal) {
            Err(ApiError::Forbidden(message)) => message,
            other => panic!("not refused: {other:?}"),
        };
        let write = || Access::Needs(vec![Right::Session(SessionScope::ReposWrite)]);
        assert!(write().check(&session(Role::Admin)).is_ok());
        assert_eq!(
            refusal(write(), &session(Role::Demo)),
            "Your role does not include the repos:write scope."
        );
        assert!(Access::AnySession.check(&session(Role::Demo)).is_ok());
        for role in [Role::Admin, Role::Operator, Role::Viewer] {
            assert!(Access::OwnAccount.check(&session(role)).is_ok());
        }
        assert_eq!(
            refusal(Access::OwnAccount, &session(Role::Demo)),
            "Your role cannot change this account."
        );
        for access in [Access::AnySession, Access::OwnAccount] {
            assert_eq!(
                refusal(access, &token),
                "An API token cannot be used here. Sign in to do this."
            );
        }
        assert_eq!(
            refusal(Access::Needs(Vec::new()), &session(Role::Admin)),
            UNDECLARED
        );
    }

    #[tokio::test(start_paused = true)]
    async fn auth_that_hangs_times_out() {
        let hung = in_time(std::future::pending::<()>()).await;
        assert_eq!(hung, Err(StatusCode::REQUEST_TIMEOUT));
        assert_eq!(in_time(async { Ok::<_, ()>(1) }).await, Ok(Ok(1)));
        assert_eq!(in_time(async { Err::<(), _>(2) }).await, Ok(Err(2)));
    }
}
