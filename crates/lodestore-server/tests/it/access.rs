use crate::common;

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use axum::Router;
use axum::http::Method;
use axum::routing::{any, get};
use common::{Api, Backend, Reply, TestServer, Visitor, bearer_client, concrete};
use lodestore_server::auth::AuthUser;
use lodestore_server::auth::access::{Access, Right, Role, Table, UserRole};
use lodestore_server::auth::tokens::{Principal, Scope};
use lodestore_server::demo::ALLOWED;
use proptest::prelude::*;
use proptest::sample::{select, subsequence};
use proptest::test_runner::{Config, TestRunner};
use reqwest::Client;
use serde_json::{Value, json};
use tokio::net::TcpListener;

/// Routes of a server that is not a demo.
const ROUTES: usize = 146;

fn table() -> Table {
    Table::from_spec(&lodestore_server::api::openapi())
}

async fn server(demo_mode: bool) -> TestServer {
    TestServer::start_with(&Backend::Sqlite, |c| {
        c.demo_mode = demo_mode;
        c.schedule_tick_secs = 0;
    })
    .await
}

/// (method, path template) of every route in `router`. axum has no API that
/// lists them, so this reads its `Debug` output and panics on anything it does
/// not understand: a route this cannot read must not pass as absent.
fn mounted(router: &Router) -> BTreeSet<(String, String)> {
    const UNREADABLE: &str = "cannot tell the routes apart: did axum change its Debug output?";
    let debug = format!("{router:?}");
    let (path_router, _) = debug
        .strip_prefix("Router { path_router: PathRouter { routes: {")
        .and_then(|rest| rest.split_once(", fallback_router: "))
        .expect(UNREADABLE);
    let (routes, paths) = path_router
        .split_once("}, node: Node { paths: {")
        .expect(UNREADABLE);
    let by_id = |list| {
        str::split(list, "RouteId(")
            .skip(1)
            .map(|entry| entry.split_once("): ").expect(UNREADABLE))
    };
    let paths: BTreeMap<&str, &str> = by_id(paths)
        .map(|(id, path)| (id, path.split('"').nth(1).expect(UNREADABLE)))
        .collect();
    let mut found = BTreeSet::new();
    let mut read = 0;
    for (id, endpoint) in by_id(routes) {
        let path = *paths.get(id).expect(UNREADABLE);
        // `any` sends no `Allow` header and `nest_service` has no method
        // router: neither says which methods it answers.
        let methods = endpoint
            .starts_with("MethodRouter(")
            .then(|| endpoint.split_once("allow_header: Bytes(b\""))
            .flatten()
            .and_then(|(_, rest)| rest.split_once('"'))
            .unwrap_or_else(|| panic!("cannot tell which methods {path} answers: {UNREADABLE}"))
            .0;
        let methods: Vec<&str> = methods.split(',').collect();
        for &method in &methods {
            // axum adds HEAD to every GET.
            if method != "HEAD" || !methods.contains(&"GET") {
                found.insert((method.to_string(), path.to_string()));
            }
        }
        read += 1;
    }
    assert_eq!(read, paths.len(), "{UNREADABLE}");
    found
}

#[derive(Debug, Default, PartialEq)]
struct Difference {
    /// Served, and the table says nothing about it.
    undeclared: Vec<(String, String)>,
    /// In the table, and not served.
    stale: Vec<(String, String)>,
}

fn difference(router: &Router, table: &Table) -> Difference {
    let served = mounted(router);
    let listed: BTreeSet<(String, String)> = table
        .entries()
        .map(|(method, path, _)| (method.to_string(), path.to_string()))
        .collect();
    Difference {
        undeclared: served.difference(&listed).cloned().collect(),
        stale: listed.difference(&served).cloned().collect(),
    }
}

fn pair(method: &str, path: &str) -> (String, String) {
    (method.to_string(), path.to_string())
}

/// Compares the router of the REST listener. The one router left out on purpose
/// is `metrics::open_router`: it serves `/metrics` without a sign-in on the
/// separate `metrics_listen` address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_mounted_route_is_declared() {
    let table = table();
    assert_eq!(table.undeclared(), []);
    let spec = serde_json::to_value(lodestore_server::api::openapi()).unwrap();
    for (method, path, access) in table.entries() {
        let operation = &spec["paths"][path][method.as_str().to_ascii_lowercase()];
        if !operation.is_null() {
            let anonymous = operation["security"] == json!([{}]);
            assert_eq!(anonymous, *access == Access::Public, "{method} {path}");
        }
    }

    let ts = server(false).await;
    assert_eq!(difference(&ts.router(), &table), Difference::default());
    assert_eq!(mounted(&ts.router()).len(), ROUTES);
    ts.stop().await;

    let demo = server(true).await;
    let expected = Difference {
        undeclared: Vec::new(),
        stale: vec![pair("GET", "/metrics")],
    };
    assert_eq!(difference(&demo.router(), &table), expected);
    assert_eq!(mounted(&demo.router()).len(), ROUTES - 1);
    demo.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forgotten_route_is_noticed() {
    let ts = server(false).await;
    let forgotten = ts.router().route("/forgotten", get(|| async {}));
    let expected = Difference {
        undeclared: vec![pair("GET", "/forgotten")],
        stale: Vec::new(),
    };
    assert_eq!(difference(&forgotten, &table()), expected);

    for (how, router) in [
        ("any", ts.router().route("/forgotten", any(|| async {}))),
        (
            "nest_service",
            ts.router().nest_service("/forgotten", get(|| async {})),
        ),
    ] {
        let read = std::panic::AssertUnwindSafe(|| mounted(&router));
        let panic = std::panic::catch_unwind(read).expect_err(how);
        let message = panic.downcast_ref::<String>().expect(how);
        assert!(
            message.starts_with("cannot tell which methods /forgotten"),
            "{how}: {message}"
        );
    }
    ts.stop().await;

    let small: Router = Router::new()
        .route("/a", get(|| async {}).post(|| async {}))
        .route("/b/{id}", axum::routing::delete(|| async {}))
        .fallback(|| async {});
    let expected = [("DELETE", "/b/{id}"), ("GET", "/a"), ("POST", "/a")];
    assert_eq!(
        mounted(&small),
        expected.map(|(m, p)| pair(m, p)).into_iter().collect()
    );
}

struct Route {
    method: Method,
    path: String,
    access: Access,
}

impl Route {
    fn name(&self) -> String {
        format!("{} {}", self.method, self.path)
    }

    fn rights(&self) -> &[Right] {
        match &self.access {
            Access::Needs(rights) => rights,
            _ => &[],
        }
    }

    /// The rights of this route that a token can be issued with.
    fn scopes(&self) -> Vec<Scope> {
        let scopes = self.rights().iter().filter_map(|right| match right {
            Right::Token(scope) => Some(*scope),
            Right::Session(_) => None,
        });
        scopes.collect()
    }

    /// Whether a session of `role` is meant to get past the access layer.
    fn open_to(&self, role: Role) -> bool {
        match self.access {
            Access::OwnAccount => role != Role::Demo,
            _ => self.access.permits(|right| role.allows(right)),
        }
    }

    fn body(&self) -> Option<Value> {
        (self.method != Method::GET).then(|| json!({}))
    }
}

/// Every route of the table, sign-out last: it ends the session that walks them.
fn routes() -> Vec<Route> {
    let table = table();
    let mut routes: Vec<Route> = table
        .entries()
        .map(|(method, path, access)| Route {
            method: method.clone(),
            path: path.to_string(),
            access: access.clone(),
        })
        .collect();
    routes.sort_by_key(|route| route.path == "/api/v1/auth/logout");
    let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
    for route in &routes {
        let kind = match &route.access {
            Access::Public => "public",
            Access::AnySession => "any session",
            Access::OwnAccount => "own account",
            Access::Needs(_) if route.scopes().is_empty() => "session scope",
            Access::Needs(_) => "token scope",
        };
        *kinds.entry(kind).or_default() += 1;
    }
    assert_eq!(kinds.len(), 5, "{kinds:?}");
    assert_eq!(kinds.values().sum::<usize>(), ROUTES, "{kinds:?}");
    routes
}

fn names<'a>(names: impl IntoIterator<Item = &'a str>) -> String {
    names.into_iter().collect::<Vec<_>>().join(" or ")
}

fn passed(status: u16) -> bool {
    !matches!(status, 401 | 403 | 408 | 429) && status < 500
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Who {
    Anonymous,
    UnknownToken,
    OtherScopes,
    OwnScope,
    EveryScope,
    Administrator,
    Operator,
    Viewer,
    DemotedToken,
    Demo,
}

enum Expect {
    Pass,
    Unauthorized,
    Forbidden(String),
}

/// A route that answers `who` otherwise than its access says, for a reason.
struct Exception {
    method: Method,
    path: &'static str,
    who: Who,
    status: u16,
    why: &'static str,
}

const EXCEPTIONS: &[Exception] = &[Exception {
    method: Method::GET,
    path: "/metrics",
    who: Who::Demo,
    status: 404,
    why: "the demo does not mount /metrics, so there is nothing to refuse",
}];

/// One principal's way through the routes.
struct Walk {
    who: Who,
    checked: usize,
    excepted: BTreeSet<(String, String)>,
}

impl Walk {
    fn new(who: Who) -> Walk {
        Walk {
            who,
            checked: 0,
            excepted: BTreeSet::new(),
        }
    }

    fn check(&mut self, route: &Route, reply: &Reply, expect: Expect) {
        self.checked += 1;
        let context = format!(
            "{} as {:?}: {} {}",
            route.name(),
            self.who,
            reply.status,
            reply.text
        );
        // The demo's second barrier must never answer for the access layer.
        assert_ne!(reply.code().as_deref(), Some("demo_mode"), "{context}");
        let exception = EXCEPTIONS.iter().find(|row| {
            row.who == self.who && row.method == route.method && row.path == route.path
        });
        if let Some(row) = exception {
            assert_eq!(reply.status, row.status, "{context} ({})", row.why);
            self.excepted
                .insert((route.method.to_string(), route.path.clone()));
            return;
        }
        match expect {
            Expect::Pass => assert!(passed(reply.status), "{context}"),
            Expect::Unauthorized => {
                assert_eq!(reply.status, 401, "{context}");
                assert_eq!(reply.code().as_deref(), Some("unauthorized"), "{context}");
            }
            Expect::Forbidden(message) => {
                assert_eq!(reply.status, 403, "{context}");
                assert_eq!(reply.code().as_deref(), Some("forbidden"), "{context}");
                assert_eq!(reply.json()["message"], message, "{context}");
            }
        }
    }

    fn end(self) {
        assert!(self.checked > 0, "{:?} walked no route", self.who);
        for row in EXCEPTIONS.iter().filter(|row| row.who == self.who) {
            assert!(
                self.excepted
                    .contains(&(row.method.to_string(), row.path.to_string())),
                "unused exception {} {} ({})",
                row.method,
                row.path,
                row.why
            );
        }
    }
}

async fn send(client: &Client, base: &str, route: &Route) -> Reply {
    let url = format!("{base}{}", concrete(&route.path));
    let mut request = client.request(route.method.clone(), url);
    if let Some(body) = route.body() {
        request = request.json(&body);
    }
    Reply::of(request.send().await.unwrap()).await
}

/// Tokens issued from one session, one for each set of scopes.
struct Tokens {
    api: Api,
    issued: BTreeMap<Vec<&'static str>, Client>,
}

impl Tokens {
    async fn new(ts: &TestServer) -> Tokens {
        Tokens {
            api: ts.api().await,
            issued: BTreeMap::new(),
        }
    }

    async fn with(&mut self, scopes: &[Scope]) -> Client {
        let scopes: Vec<&str> = scopes.iter().map(|scope| scope.as_str()).collect();
        if let Some(client) = self.issued.get(&scopes) {
            return client.clone();
        }
        let body = json!({ "name": "matrix", "scopes": scopes, "expires_in_days": null });
        let response = self.api.post("/api/v1/tokens", &body).await;
        assert_eq!(response.status(), 201, "issuing {scopes:?}");
        let token: Value = response.json().await.unwrap();
        let client = bearer_client(token["token"].as_str().unwrap());
        self.issued.insert(scopes, client.clone());
        client
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_route_refuses_whoever_lacks_its_scope() {
    let ts = server(false).await;
    let base = ts.rest_url();
    let routes = routes();

    for (who, client) in [
        (Who::Anonymous, Client::new()),
        (Who::UnknownToken, bearer_client("lsk_unknown")),
    ] {
        let mut walk = Walk::new(who);
        for route in &routes {
            let expect = match route.access {
                Access::Public => Expect::Pass,
                _ => Expect::Unauthorized,
            };
            walk.check(route, &send(&client, &base, route).await, expect);
        }
        walk.end();
    }

    let mut tokens = Tokens::new(&ts).await;
    let mut walk = Walk::new(Who::OtherScopes);
    for route in &routes {
        let needed = route.scopes();
        if needed.is_empty() {
            continue;
        }
        let others: Vec<Scope> = Scope::ALL
            .into_iter()
            .filter(|scope| !needed.contains(scope))
            .collect();
        let client = tokens.with(&others).await;
        let needed = names(needed.iter().map(|scope| scope.as_str()));
        let expect = Expect::Forbidden(format!("The token needs the {needed} scope."));
        walk.check(route, &send(&client, &base, route).await, expect);
    }
    walk.end();
    ts.stop().await;
}

/// Also what catches a handler that asks for more than its route declares.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_route_accepts_its_own_scope() {
    let ts = server(false).await;
    let base = ts.rest_url();
    let mut tokens = Tokens::new(&ts).await;
    let mut walk = Walk::new(Who::OwnScope);
    for route in &routes() {
        for scope in route.scopes() {
            let client = tokens.with(&[scope]).await;
            walk.check(route, &send(&client, &base, route).await, Expect::Pass);
        }
    }
    walk.end();
    ts.stop().await;
}

/// What a token is told on a route no token can be issued for.
fn no_token_for(route: &Route) -> String {
    match route.access {
        Access::Needs(_) => {
            let needed = names(route.rights().iter().map(|right| right.as_str()));
            format!("An API token cannot hold the {needed} scope. Sign in to do this.")
        }
        _ => "An API token cannot be used here. Sign in to do this.".to_string(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_only_routes_refuse_every_token() {
    let ts = server(false).await;
    let base = ts.rest_url();
    let client = Tokens::new(&ts).await.with(&Scope::ALL).await;
    let mut walk = Walk::new(Who::EveryScope);
    for route in &routes() {
        if route.access == Access::Public || !route.scopes().is_empty() {
            continue;
        }
        let reply = send(&client, &base, route).await;
        walk.check(route, &reply, Expect::Forbidden(no_token_for(route)));
    }
    walk.end();
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_administrator_is_never_refused() {
    let ts = server(false).await;
    let admin = Visitor::password(&ts).await;
    let mut walk = Walk::new(Who::Administrator);
    for route in &routes() {
        let url = concrete(&route.path);
        let reply = admin.call(route.method.clone(), &url, route.body()).await;
        walk.check(route, &reply, Expect::Pass);
    }
    walk.end();
    ts.stop().await;
}

/// The routes with a scope an operator may call. Written by hand from what the
/// role is for, never from `Role::allows`, the access table or the OpenAPI
/// document: widening the role has to be done here too.
const OPERATOR: &[&str] = &[
    // What a viewer reads.
    "GET /api/v1/agent-policy",
    "GET /api/v1/agent-updates",
    "GET /api/v1/alerts",
    "GET /api/v1/alerts/count",
    "GET /api/v1/catalog",
    "GET /api/v1/find/{id}",
    "DELETE /api/v1/find/{id}",
    "GET /api/v1/find/{id}/groups/{index}",
    "POST /api/v1/find",
    "GET /api/v1/fleet",
    "GET /api/v1/fleet/hosts/{id}",
    "GET /api/v1/hosts",
    "GET /api/v1/hosts/{id}",
    "GET /api/v1/hosts/{id}/policies",
    "GET /api/v1/hosts/{id}/postgres/{sysid}/recovery-window",
    "GET /api/v1/hosts/{id}/snapshots",
    "GET /api/v1/hosts/{id}/sources",
    "GET /api/v1/jobs",
    "GET /api/v1/jobs/{id}",
    "GET /api/v1/jobs/{id}/events",
    "GET /api/v1/policies",
    "GET /api/v1/policies/{name}",
    "POST /api/v1/policies/{name}/retention-preview",
    "POST /api/v1/policies/source-options",
    "POST /api/v1/policies/validate",
    "GET /api/v1/repositories",
    "GET /api/v1/repositories/{id}",
    "GET /api/v1/repositories/{id}/checks",
    "GET /api/v1/repositories/{id}/checks/runs/{run_id}",
    "GET /api/v1/repositories/{id}/checks/runs/{run_id}/report",
    "POST /api/v1/repositories/{id}/checks/settings/validate",
    "GET /api/v1/repositories/{id}/gc",
    "GET /api/v1/repositories/{id}/gc/cycles/{cycle_id}/report",
    "POST /api/v1/repositories/{id}/gc/settings/validate",
    "GET /api/v1/repositories/{id}/storage-access",
    "GET /api/v1/restore/hosts",
    "GET /api/v1/restore/snapshots",
    "GET /api/v1/restore/snapshots/{id}/database",
    "GET /api/v1/restore/snapshots/{id}/database/targets",
    "GET /api/v1/restore/snapshots/{id}/vm",
    "GET /api/v1/snapshots/{id}",
    "GET /api/v1/snapshots/{id}/entries",
    "GET /api/v1/snapshots/{id}/search",
    "POST /api/v1/snapshots/{id}/summary",
    "GET /api/v1/storage-presets",
    "GET /metrics",
    // Their own API tokens.
    "GET /api/v1/tokens",
    "POST /api/v1/tokens",
    "POST /api/v1/tokens/{id}/revoke",
    // Policies and check schedules, without retention rights.
    "POST /api/v1/policies",
    "POST /api/v1/policies/apply",
    "PUT /api/v1/policies/{name}",
    "DELETE /api/v1/policies/{name}",
    "PUT /api/v1/repositories/{id}/checks/settings",
    // Runs and cancels. A dry run deletes nothing, an abort only delays deletion.
    "POST /api/v1/policies/{name}/run",
    "POST /api/v1/hosts/{id}/run",
    "POST /api/v1/jobs/{id}/cancel",
    "POST /api/v1/jobs/{id}/rerun",
    "POST /api/v1/repositories/{id}/checks/{level}/run",
    "POST /api/v1/repositories/{id}/checks/runs/{run_id}/cancel",
    "POST /api/v1/repositories/{id}/gc/abort",
    "POST /api/v1/repositories/{id}/gc/dry-run",
    // Silences.
    "PUT /api/v1/hosts/{id}/silence",
    "DELETE /api/v1/hosts/{id}/silence",
    // Downloads and restores that write something new.
    "POST /api/v1/downloads",
    "GET /api/v1/downloads/{id}/archive",
    "POST /api/v1/restores",
    "POST /api/v1/restores/database",
    "POST /api/v1/restores/guest",
    "POST /api/v1/restores/postgres-pitr",
    "GET /api/v1/restore/guest-targets",
    "GET /api/v1/restore/snapshots/{id}/container",
    "GET /api/v1/restore/snapshots/{id}/vm-config",
];

/// The routes with a scope a viewer may call: everything but content and
/// anything that starts or changes something, except their own API tokens.
const VIEWER: &[&str] = &[
    "GET /api/v1/agent-policy",
    "GET /api/v1/agent-updates",
    "GET /api/v1/alerts",
    "GET /api/v1/alerts/count",
    "GET /api/v1/catalog",
    "GET /api/v1/find/{id}",
    "DELETE /api/v1/find/{id}",
    "GET /api/v1/find/{id}/groups/{index}",
    "POST /api/v1/find",
    "GET /api/v1/fleet",
    "GET /api/v1/fleet/hosts/{id}",
    "GET /api/v1/hosts",
    "GET /api/v1/hosts/{id}",
    "GET /api/v1/hosts/{id}/policies",
    "GET /api/v1/hosts/{id}/postgres/{sysid}/recovery-window",
    "GET /api/v1/hosts/{id}/snapshots",
    "GET /api/v1/hosts/{id}/sources",
    "GET /api/v1/jobs",
    "GET /api/v1/jobs/{id}",
    "GET /api/v1/jobs/{id}/events",
    "GET /api/v1/policies",
    "GET /api/v1/policies/{name}",
    "POST /api/v1/policies/{name}/retention-preview",
    "POST /api/v1/policies/source-options",
    "POST /api/v1/policies/validate",
    "GET /api/v1/repositories",
    "GET /api/v1/repositories/{id}",
    "GET /api/v1/repositories/{id}/checks",
    "GET /api/v1/repositories/{id}/checks/runs/{run_id}",
    "GET /api/v1/repositories/{id}/checks/runs/{run_id}/report",
    "POST /api/v1/repositories/{id}/checks/settings/validate",
    "GET /api/v1/repositories/{id}/gc",
    "GET /api/v1/repositories/{id}/gc/cycles/{cycle_id}/report",
    "POST /api/v1/repositories/{id}/gc/settings/validate",
    "GET /api/v1/repositories/{id}/storage-access",
    "GET /api/v1/restore/hosts",
    "GET /api/v1/restore/snapshots",
    "GET /api/v1/restore/snapshots/{id}/database",
    "GET /api/v1/restore/snapshots/{id}/database/targets",
    "GET /api/v1/restore/snapshots/{id}/vm",
    "GET /api/v1/snapshots/{id}",
    "GET /api/v1/snapshots/{id}/entries",
    "GET /api/v1/snapshots/{id}/search",
    "POST /api/v1/snapshots/{id}/summary",
    "GET /api/v1/storage-presets",
    "GET /metrics",
    "GET /api/v1/tokens",
    "POST /api/v1/tokens",
    "POST /api/v1/tokens/{id}/revoke",
];

/// `list` as a set: each entry names a route that asks for a scope, once.
fn listed(routes: &[Route], list: &[&str]) -> BTreeSet<String> {
    let scoped: BTreeSet<String> = routes
        .iter()
        .filter(|route| !route.rights().is_empty())
        .map(Route::name)
        .collect();
    let mut found = BTreeSet::new();
    for &name in list {
        assert!(
            scoped.contains(name),
            "{name} is listed and is no route with a scope"
        );
        assert!(found.insert(name.to_string()), "{name} is listed twice");
    }
    found
}

/// A signed-in user with `role`, whose password was just entered, on every
/// route: 403 then means the scope and nothing else.
async fn walk_as_user(who: Who, role: &str, list: &[&str]) {
    let ts = server(false).await;
    let api = ts.user("someone", role).await;
    let mut user = Visitor::with_cookie(&ts.rest_url(), api.cookie());
    user.csrf = api.csrf.clone();
    let routes = routes();
    let allowed = listed(&routes, list);
    let mut walk = Walk::new(who);
    for route in &routes {
        let expect = if route.rights().is_empty() || allowed.contains(&route.name()) {
            Expect::Pass
        } else {
            let needed = names(route.rights().iter().map(|right| right.as_str()));
            Expect::Forbidden(format!("Your role does not include the {needed} scope."))
        };
        let url = concrete(&route.path);
        let reply = user.call(route.method.clone(), &url, route.body()).await;
        walk.check(route, &reply, expect);
    }
    walk.end();
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operator_reaches_only_its_routes() {
    walk_as_user(Who::Operator, "operator", OPERATOR).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_viewer_reaches_only_its_routes() {
    walk_as_user(Who::Viewer, "viewer", VIEWER).await;
}

/// One token with every scope, issued while its owner was an administrator,
/// gets what a session of the role the owner has now gets.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_demoted_token_equals_its_owners_session() {
    let ts = server(false).await;
    let base = ts.rest_url();
    let client = Tokens::new(&ts).await.with(&Scope::ALL).await;
    let routes = routes();
    for (role, list) in [("operator", OPERATOR), ("viewer", VIEWER)] {
        ts.set_role("admin", role).await;
        let allowed = listed(&routes, list);
        let mut walk = Walk::new(Who::DemotedToken);
        for route in &routes {
            let scopes = names(route.scopes().iter().map(|scope| scope.as_str()));
            let expect = if route.access == Access::Public {
                Expect::Pass
            } else if scopes.is_empty() {
                Expect::Forbidden(no_token_for(route))
            } else if allowed.contains(&route.name()) {
                Expect::Pass
            } else {
                Expect::Forbidden(format!(
                    "The role of the token's owner does not include the {scopes} scope."
                ))
            };
            walk.check(route, &send(&client, &base, route).await, expect);
        }
        walk.end();
    }
    ts.stop().await;
}

/// A token is let through exactly where one of the route's rights was both
/// issued to it and is its owner's, and never where the owner's session is not.
/// The HTTP walks above show that the served router asks this same function.
#[test]
fn effective_rights_stay_within_the_role() {
    let routes = routes();
    let roles = vec![UserRole::Admin, UserRole::Operator, UserRole::Viewer];
    let issued = subsequence(Scope::ALL.to_vec(), 0..=Scope::ALL.len());
    let mut runner = TestRunner::new(Config {
        failure_persistence: None,
        ..Config::default()
    });
    let held = runner.run(&(issued, select(roles)), |(issued, role)| {
        let token = Principal::Token {
            id: "token".into(),
            name: "token".into(),
            scopes: issued.clone(),
            owner_id: "user".into(),
            owner_name: "user".into(),
            owner_role: role,
        };
        let session = Principal::Session(AuthUser {
            id_hash: Vec::new(),
            user_id: "user".into(),
            username: "user".into(),
            csrf_token: String::new(),
            role: role.into(),
            authenticated_at: None,
        });
        for route in &routes {
            let within = match &route.access {
                Access::Public => true,
                Access::AnySession | Access::OwnAccount => false,
                Access::Needs(rights) => rights.iter().any(|&right| {
                    matches!(right, Right::Token(scope) if issued.contains(&scope))
                        && Role::from(role).allows(right)
                }),
            };
            let passed = route.access.check(&token).is_ok();
            prop_assert_eq!(passed, within, "{}", route.name());
            if passed {
                prop_assert!(route.access.check(&session).is_ok(), "{}", route.name());
            }
        }
        Ok(())
    });
    held.unwrap();
}

/// `demo::guard` answers before the role is asked, so the same demo session
/// walks a second listener that does not have it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn demo_role_is_refused_without_the_guard() {
    let ts = server(true).await;
    let mut visitor = Visitor::demo(&ts).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    visitor.base = format!("http://{}", listener.local_addr().unwrap());
    let router = lodestore_server::api::router_without_demo_guard(ts.state().clone());
    let service = router.into_make_service_with_connect_info::<SocketAddr>();
    let unguarded = tokio::spawn(async move { axum::serve(listener, service).await });

    let mut walk = Walk::new(Who::Demo);
    for route in &routes() {
        let expect = if route.open_to(Role::Demo) {
            Expect::Pass
        } else if route.access == Access::OwnAccount {
            Expect::Forbidden("Your role cannot change this account.".into())
        } else {
            let needed = names(route.rights().iter().map(|right| right.as_str()));
            Expect::Forbidden(format!("Your role does not include the {needed} scope."))
        };
        let url = concrete(&route.path);
        let reply = visitor.call(route.method.clone(), &url, route.body()).await;
        walk.check(route, &reply, expect);
    }
    walk.end();
    unguarded.abort();
    ts.stop().await;
}

/// The two barriers of the demo: what `demo::guard` lets through, the role
/// allows too, and where the role is wider is written down here.
#[test]
fn demo_allowlist_is_within_the_demo_role() {
    let routes = routes();
    for &(method, path) in ALLOWED {
        let route = routes
            .iter()
            .find(|route| route.method.as_str() == method && route.path == path)
            .unwrap_or_else(|| panic!("{method} {path} is allowed and is no route"));
        assert!(route.open_to(Role::Demo), "{method} {path}");
    }
    let wider: BTreeSet<String> = routes
        .iter()
        .filter(|route| !route.rights().is_empty() && route.open_to(Role::Demo))
        .filter(|route| {
            let listed = |&(m, p): &(&str, &str)| route.method.as_str() == m && route.path == p;
            !ALLOWED.iter().any(listed)
        })
        .map(Route::name)
        .collect();
    let expected = [
        "GET /api/v1/hosts/{id}/postgres/{sysid}/recovery-window",
        "GET /api/v1/hosts/{id}/sources",
        "GET /api/v1/notifications/channels/{id}",
        "GET /api/v1/repositories/{id}/storage-access",
        "GET /api/v1/restore/snapshots/{id}/database",
        "GET /api/v1/restore/snapshots/{id}/database/targets",
        "GET /api/v1/restore/snapshots/{id}/vm",
        "POST /api/v1/policies/source-options",
        "POST /api/v1/repositories/{id}/checks/settings/validate",
        "POST /api/v1/repositories/{id}/gc/settings/validate",
    ];
    assert_eq!(wider, expected.map(String::from).into_iter().collect());
}

/// A principal that holds every right but the ones a route lists gets nothing,
/// and any one of the listed is enough.
#[test]
fn rights_are_needed_not_implied() {
    let mut checked = 0;
    for route in &routes() {
        let Access::Needs(rights) = &route.access else {
            continue;
        };
        let name = route.name();
        assert!(
            !route.access.permits(|held| !rights.contains(&held)),
            "{name}"
        );
        for &right in rights {
            assert!(route.access.permits(|held| held == right), "{name}");
        }
        checked += 1;
    }
    assert!(checked > 0);
}
