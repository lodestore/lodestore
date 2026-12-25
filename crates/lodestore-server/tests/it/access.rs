use crate::common;

use std::collections::{BTreeMap, BTreeSet};

use axum::Router;
use axum::routing::{any, get};
use common::{Backend, TestServer};
use lodestore_server::auth::access::{Access, Table};
use serde_json::json;

/// Routes of a server that is not a demo.
const ROUTES: usize = 128;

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
