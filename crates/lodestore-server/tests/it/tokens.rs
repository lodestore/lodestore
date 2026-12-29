use crate::common;

use std::collections::{BTreeMap, BTreeSet};

use common::{ADMIN_PASSWORD, Api, TestServer, backends, bearer_client};
use data_encoding::BASE64URL_NOPAD;
use lodestore_agent::{EnrollArgs, NetOptions};
use lodestore_format::index::hex32;
use lodestore_format::repo::Repository;
use lodestore_format::store::LocalFsStore;
use lodestore_format::writer::{BackupOptions, Writer};
use lodestore_server::auth::access::{Access, SessionScope, Table};
use lodestore_server::auth::tokens::Scope;
use lodestore_server::catalog::ingest_snapshot;
use reqwest::{Client, Method, Response};
use serde_json::{Value, json};
use sqlx::Row;
use utoipa::openapi::security::SecurityRequirement;

async fn send(client: &Client, base: &str, method: &str, path: &str) -> Response {
    client
        .request(
            Method::from_bytes(method.as_bytes()).unwrap(),
            format!("{base}{path}"),
        )
        .json(&json!({}))
        .send()
        .await
        .expect("request")
}

async fn create(api: &Api, name: &str, scopes: &[&str], days: Value) -> Value {
    let response = api
        .post(
            "/api/v1/tokens",
            &json!({ "name": name, "scopes": scopes, "expires_in_days": days }),
        )
        .await;
    assert_eq!(response.status(), 201);
    response.json().await.unwrap()
}

async fn list(api: &Api, query: &str) -> Vec<Value> {
    let response = api.get(&format!("/api/v1/tokens{query}")).await;
    assert_eq!(response.status(), 200);
    response.json().await.unwrap()
}

async fn error_of(response: Response) -> (String, String) {
    let body: Value = response.json().await.unwrap();
    (
        body["code"].as_str().unwrap().to_string(),
        body["message"].as_str().unwrap().to_string(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokens_lifecycle() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let created = create(&api, "ci", &["policies:read"], Value::Null).await;
        let client = bearer_client(created["token"].as_str().unwrap());
        let base = ts.rest_url();

        let read = send(&client, &base, "GET", "/api/v1/policies").await;
        assert_eq!(read.status(), 200, "[{}]", backend.name());

        let write = send(&client, &base, "POST", "/api/v1/policies").await;
        assert_eq!(write.status(), 403);
        let (code, message) = error_of(write).await;
        assert_eq!(code, "forbidden");
        assert_eq!(message, "The token needs the policies:write scope.");

        let used = list(&api, "").await;
        assert!(used[0]["last_used_at"].is_i64());

        let id = created["item"]["id"].as_str().unwrap();
        let revoke = api
            .post(&format!("/api/v1/tokens/{id}/revoke"), &json!({}))
            .await;
        assert_eq!(revoke.status(), 204);
        let after = send(&client, &base, "GET", "/api/v1/policies").await;
        assert_eq!(after.status(), 401);
        assert_eq!(error_of(after).await.0, "unauthorized");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokens_shown_once() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let created = create(&api, "ci", &["jobs:run", "hosts:read"], json!(90)).await;
        let token = created["token"].as_str().unwrap();
        assert!(token.starts_with("lsk_"));
        assert_eq!(created["item"]["prefix"], token[..10]);
        assert_eq!(created["item"]["scopes"], json!(["hosts:read", "jobs:run"]));
        assert!(created["item"]["expires_at"].is_i64());

        let text = api.get("/api/v1/tokens").await.text().await.unwrap();
        assert!(!text.contains(token));
        assert!(text.contains(&token[..10]));

        let stored: Vec<u8> = sqlx::query_scalar("SELECT token_hash FROM api_tokens")
            .fetch_one(&ts.state().db.pool)
            .await
            .unwrap();
        assert_eq!(stored.len(), 32);

        let revoked = create(&api, "old", &["hosts:read"], Value::Null).await;
        let id = revoked["item"]["id"].as_str().unwrap();
        api.post(&format!("/api/v1/tokens/{id}/revoke"), &json!({}))
            .await;
        assert_eq!(list(&api, "?state=active").await.len(), 1);
        let gone = list(&api, "?state=revoked").await;
        assert_eq!(gone.len(), 1);
        assert_eq!(gone[0]["name"], "old");
        assert_eq!(list(&api, "").await.len(), 2);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokens_validation() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let cases = [
            (
                json!(""),
                json!(["hosts:read"]),
                json!(null),
                "Enter a name for the token.",
            ),
            (
                json!("x".repeat(65)),
                json!(["hosts:read"]),
                json!(null),
                "Enter a name for the token.",
            ),
            (
                json!("ci"),
                json!([]),
                json!(null),
                "Choose at least one permission.",
            ),
            (
                json!("ci"),
                json!(["hosts:read"]),
                json!(7),
                "Choose 30 days, 90 days, 1 year or no expiry.",
            ),
        ];
        for (name, scopes, days, message) in cases {
            let response = api
                .post(
                    "/api/v1/tokens",
                    &json!({ "name": name, "scopes": scopes, "expires_in_days": days }),
                )
                .await;
            assert_eq!(response.status(), 422, "[{}]", backend.name());
            assert_eq!(error_of(response).await.1, message);
        }
        let unknown = api
            .post(
                "/api/v1/tokens",
                &json!({ "name": "ci", "scopes": ["root"], "expires_in_days": null }),
            )
            .await;
        assert_eq!(unknown.status(), 422);
        assert!(list(&api, "").await.is_empty());
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokens_expired_is_401() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let created = create(&api, "ci", &["policies:read"], json!(30)).await;
        let client = bearer_client(created["token"].as_str().unwrap());
        let base = ts.rest_url();
        assert_eq!(
            send(&client, &base, "GET", "/api/v1/policies")
                .await
                .status(),
            200
        );

        sqlx::query("UPDATE api_tokens SET expires_at = $1")
            .bind(1_i64)
            .execute(&ts.state().db.pool)
            .await
            .unwrap();
        let expired = send(&client, &base, "GET", "/api/v1/policies").await;
        assert_eq!(expired.status(), 401, "[{}]", backend.name());
        assert_eq!(error_of(expired).await.0, "unauthorized");

        let unknown = bearer_client("lsk_unknown");
        let response = send(&unknown, &base, "GET", "/api/v1/policies").await;
        assert_eq!(response.status(), 401);
        let foreign = bearer_client("lodestore-api-token");
        let response = send(&foreign, &base, "GET", "/api/v1/policies").await;
        assert_eq!(response.status(), 401);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokens_idempotent_revoke_and_duplicate_names() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let first = create(&api, "ci", &["hosts:read"], Value::Null).await;
        let second = create(&api, "ci", &["hosts:read"], Value::Null).await;
        assert_ne!(first["token"], second["token"]);
        assert_ne!(first["item"]["id"], second["item"]["id"]);

        let path = format!(
            "/api/v1/tokens/{}/revoke",
            first["item"]["id"].as_str().unwrap()
        );
        assert_eq!(api.post(&path, &json!({})).await.status(), 204);
        let stamp = list(&api, "?state=revoked").await[0]["revoked_at"].clone();
        assert!(stamp.is_i64());
        assert_eq!(api.post(&path, &json!({})).await.status(), 204);
        assert_eq!(list(&api, "?state=revoked").await[0]["revoked_at"], stamp);

        let missing = api.post("/api/v1/tokens/nope/revoke", &json!({})).await;
        assert_eq!(missing.status(), 404);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokens_bearer_wins_over_cookie() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let token = ts.issue_token(&["hosts:read"]).await;
        let response = Client::new()
            .get(format!("{}/api/v1/policies", ts.rest_url()))
            .header("cookie", api.cookie())
            .header("authorization", format!("Bearer {token}"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 403, "[{}]", backend.name());
        assert_eq!(error_of(response).await.0, "forbidden");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokens_scheme_is_case_insensitive() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let token = ts.issue_token(&["hosts:read"]).await;
        for scheme in ["bearer", "BEARER"] {
            let response = Client::new()
                .get(format!("{}/api/v1/hosts", ts.rest_url()))
                .header("authorization", format!("{scheme} {token}"))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 200, "{scheme} [{}]", backend.name());
        }
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokens_schema() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let pool = &ts.state().db.pool;
        let insert = |id: &'static str| async move {
            sqlx::query(
                "INSERT INTO api_tokens (id, name, prefix, token_hash, scopes_json, created_by, \
                 created_at) VALUES ($1, 'n', 'lsk_x', $2, '[]', 'admin', 0)",
            )
            .bind(id)
            .bind(vec![1u8; 32])
            .execute(pool)
            .await
        };
        insert("a").await.unwrap();
        insert("b").await.expect_err("the token hash is unique");
        ts.stop().await;
    }
}

/// The rights of every route that asks for a scope, written down by hand so that
/// an annotation cannot change one on its own. Several names: any one is enough.
const MATRIX: &[(&str, &str, &str)] = &[
    ("GET", "/api/v1/policies", "policies:read"),
    ("GET", "/api/v1/policies/{name}", "policies:read"),
    ("POST", "/api/v1/policies/validate", "policies:read"),
    ("GET", "/api/v1/hosts/{id}/policies", "policies:read"),
    ("POST", "/api/v1/policies", "policies:write"),
    ("POST", "/api/v1/policies/apply", "policies:write"),
    (
        "POST",
        "/api/v1/policies/{name}/retention-preview",
        "policies:read",
    ),
    ("PUT", "/api/v1/policies/{name}", "policies:write"),
    ("DELETE", "/api/v1/policies/{name}", "policies:write"),
    ("POST", "/api/v1/policies/{name}/run", "jobs:run"),
    ("POST", "/api/v1/hosts/{id}/run", "jobs:run"),
    ("GET", "/api/v1/jobs", "jobs:read"),
    ("GET", "/api/v1/jobs/{id}", "jobs:read"),
    ("GET", "/api/v1/jobs/{id}/events", "jobs:read"),
    ("POST", "/api/v1/jobs/{id}/cancel", "jobs:run"),
    ("POST", "/api/v1/jobs/{id}/rerun", "jobs:run"),
    ("GET", "/api/v1/hosts", "hosts:read"),
    ("GET", "/api/v1/agent-updates", "hosts:read"),
    ("POST", "/api/v1/agent-updates", "agents:update"),
    ("POST", "/api/v1/agent-updates/{id}/pause", "agents:update"),
    ("POST", "/api/v1/agent-updates/{id}/resume", "agents:update"),
    ("POST", "/api/v1/agent-updates/{id}/cancel", "agents:update"),
    (
        "POST",
        "/api/v1/agent-updates/{id}/dismiss",
        "agents:update",
    ),
    ("GET", "/api/v1/hosts/{id}", "hosts:read"),
    ("GET", "/api/v1/hosts/{id}/sources", "hosts:read"),
    ("PUT", "/api/v1/hosts/{id}/labels", "hosts:write"),
    ("POST", "/api/v1/hosts/{id}/revoke", "hosts:write"),
    ("PUT", "/api/v1/hosts/{id}/silence", "alerts:write"),
    ("DELETE", "/api/v1/hosts/{id}/silence", "alerts:write"),
    ("GET", "/api/v1/restore/hosts", "snapshots:read"),
    ("GET", "/api/v1/restore/snapshots", "snapshots:read"),
    ("GET", "/api/v1/snapshots/{id}", "snapshots:read"),
    ("GET", "/api/v1/snapshots/{id}/entries", "snapshots:read"),
    ("GET", "/api/v1/snapshots/{id}/search", "snapshots:read"),
    ("POST", "/api/v1/snapshots/{id}/summary", "snapshots:read"),
    ("DELETE", "/api/v1/snapshots/{id}", "snapshots:delete"),
    (
        "PUT",
        "/api/v1/snapshots/{id}/suspicious",
        "snapshots:delete",
    ),
    ("GET", "/api/v1/hosts/{id}/snapshots", "snapshots:read"),
    ("POST", "/api/v1/downloads", "restore:download"),
    ("GET", "/api/v1/downloads/{id}/archive", "restore:download"),
    ("GET", "/metrics", "metrics:read"),
    ("GET", "/api/v1/alerts", "hosts:read"),
    ("GET", "/api/v1/alerts/count", "hosts:read"),
    ("GET", "/api/v1/fleet", "hosts:read"),
    ("GET", "/api/v1/fleet/hosts/{id}", "hosts:read"),
    ("POST", "/api/v1/find", "snapshots:read"),
    ("GET", "/api/v1/find/{id}", "snapshots:read"),
    ("DELETE", "/api/v1/find/{id}", "snapshots:read"),
    ("GET", "/api/v1/find/{id}/groups/{index}", "snapshots:read"),
    (
        "GET",
        "/api/v1/hosts/{id}/postgres/{sysid}/recovery-window",
        "snapshots:read",
    ),
    ("POST", "/api/v1/policies/source-options", "policies:read"),
    ("GET", "/api/v1/repositories/{id}/checks", "jobs:read"),
    (
        "GET",
        "/api/v1/repositories/{id}/checks/runs/{run_id}",
        "jobs:read",
    ),
    (
        "GET",
        "/api/v1/repositories/{id}/checks/runs/{run_id}/report",
        "jobs:read",
    ),
    (
        "POST",
        "/api/v1/repositories/{id}/checks/runs/{run_id}/cancel",
        "jobs:run",
    ),
    (
        "POST",
        "/api/v1/repositories/{id}/checks/{level}/run",
        "jobs:run",
    ),
    (
        "PUT",
        "/api/v1/repositories/{id}/checks/settings",
        "policies:write",
    ),
    (
        "POST",
        "/api/v1/repositories/{id}/checks/settings/validate",
        "jobs:read",
    ),
    ("GET", "/api/v1/repositories/{id}/gc", "jobs:read"),
    (
        "GET",
        "/api/v1/repositories/{id}/gc/cycles/{cycle_id}/report",
        "jobs:read",
    ),
    ("POST", "/api/v1/repositories/{id}/gc/abort", "jobs:run"),
    ("POST", "/api/v1/repositories/{id}/gc/dry-run", "jobs:run"),
    (
        "POST",
        "/api/v1/repositories/{id}/gc/run",
        "snapshots:delete",
    ),
    (
        "POST",
        "/api/v1/repositories/{id}/gc/unlock",
        "snapshots:delete",
    ),
    (
        "POST",
        "/api/v1/repositories/{id}/gc/quarantine/{snapshot_id}/exclude",
        "snapshots:delete",
    ),
    (
        "PUT",
        "/api/v1/repositories/{id}/gc/settings",
        "snapshots:delete",
    ),
    (
        "POST",
        "/api/v1/repositories/{id}/gc/settings/validate",
        "jobs:read",
    ),
    (
        "GET",
        "/api/v1/restore/snapshots/{id}/database",
        "snapshots:read",
    ),
    (
        "GET",
        "/api/v1/restore/snapshots/{id}/database/targets",
        "snapshots:read",
    ),
    ("GET", "/api/v1/restore/snapshots/{id}/vm", "snapshots:read"),
    (
        "GET",
        "/api/v1/restore/snapshots/{id}/vm-config",
        "restore:guest restore:guest-in-place",
    ),
    ("POST", "/api/v1/restores", "restore:host restore:in-place"),
    (
        "POST",
        "/api/v1/restores/database",
        "restore:db restore:db-in-place",
    ),
    (
        "POST",
        "/api/v1/restores/guest",
        "restore:guest restore:guest-in-place",
    ),
    ("POST", "/api/v1/restores/postgres-pitr", "restore:db"),
    // The demo reads these through `restore:preview`, which no token can hold.
    (
        "GET",
        "/api/v1/restore/guest-targets",
        "restore:preview restore:guest restore:guest-in-place",
    ),
    (
        "GET",
        "/api/v1/restore/snapshots/{id}/container",
        "restore:preview restore:guest restore:guest-in-place",
    ),
    // Session only.
    ("GET", "/api/v1/agent-policy", "repos:read"),
    ("GET", "/api/v1/catalog", "repos:read"),
    ("GET", "/api/v1/repositories", "repos:read"),
    ("GET", "/api/v1/repositories/{id}", "repos:read"),
    (
        "GET",
        "/api/v1/repositories/{id}/storage-access",
        "repos:read",
    ),
    ("GET", "/api/v1/storage-presets", "repos:read"),
    ("POST", "/api/v1/repositories/check", "repos:write"),
    ("POST", "/api/v1/repositories/connect", "repos:write"),
    ("POST", "/api/v1/repositories/wizard", "repos:write"),
    (
        "POST",
        "/api/v1/repositories/wizard/{id}/commit",
        "repos:write",
    ),
    ("PUT", "/api/v1/repositories/{id}/agent-key", "repos:write"),
    (
        "POST",
        "/api/v1/repositories/{id}/agent-key/verify",
        "repos:write",
    ),
    (
        "PUT",
        "/api/v1/repositories/{id}/agent-options",
        "repos:write",
    ),
    ("POST", "/api/v1/repositories/{id}/check", "repos:write"),
    (
        "POST",
        "/api/v1/repositories/{id}/guarantee/accept",
        "repos:write",
    ),
    ("PUT", "/api/v1/repositories/{id}/host-key", "repos:write"),
    (
        "POST",
        "/api/v1/repositories/{id}/host-key/check",
        "repos:write",
    ),
    (
        "POST",
        "/api/v1/repositories/{id}/catalog/sync",
        "catalog:write",
    ),
    (
        "POST",
        "/api/v1/repositories/{id}/catalog/rebuild",
        "catalog:write",
    ),
    ("GET", "/api/v1/notifications/channels", "settings:read"),
    (
        "GET",
        "/api/v1/notifications/channels/{id}",
        "settings:read",
    ),
    ("GET", "/api/v1/notifications/thresholds", "settings:read"),
    ("POST", "/api/v1/notifications/channels", "settings:write"),
    (
        "POST",
        "/api/v1/notifications/channels/test",
        "settings:write",
    ),
    (
        "PUT",
        "/api/v1/notifications/channels/{id}",
        "settings:write",
    ),
    (
        "DELETE",
        "/api/v1/notifications/channels/{id}",
        "settings:write",
    ),
    ("PUT", "/api/v1/notifications/thresholds", "settings:write"),
    ("GET", "/api/v1/audit/records", "audit:read"),
    ("GET", "/api/v1/audit/actors", "audit:read"),
    ("GET", "/api/v1/audit/export", "audit:read"),
    ("GET", "/api/v1/audit/integrity", "audit:read"),
    (
        "POST",
        "/api/v1/audit/integrity/acknowledge",
        "settings:write",
    ),
    ("POST", "/api/v1/audit/integrity/check", "settings:write"),
    ("POST", "/api/v1/audit/integrity/stores", "settings:write"),
    ("GET", "/api/v1/audit/retention", "audit:read"),
    ("PUT", "/api/v1/audit/retention", "settings:write"),
    ("GET", "/api/v1/audit/retention/preview", "audit:read"),
    ("GET", "/api/v1/users", "users:read"),
    ("POST", "/api/v1/users", "users:write"),
    ("POST", "/api/v1/users/{id}/invite", "users:write"),
    ("POST", "/api/v1/users/{id}/password-reset", "users:write"),
    ("PUT", "/api/v1/users/{id}/role", "users:write"),
    ("POST", "/api/v1/users/{id}/disable", "users:write"),
    ("POST", "/api/v1/users/{id}/enable", "users:write"),
    ("DELETE", "/api/v1/users/{id}", "users:write"),
    ("GET", "/api/v1/tokens", "tokens:read"),
    ("POST", "/api/v1/tokens", "tokens:write"),
    ("POST", "/api/v1/tokens/{id}/revoke", "tokens:write"),
    ("POST", "/api/v1/join-tokens", "hosts:enroll"),
    ("GET", "/api/v1/join-tokens/{id}", "hosts:enroll"),
];

/// Where `table` asks for other rights than `expected` writes down.
fn differences(expected: &[(&str, &str, &str)], table: &Table) -> Vec<String> {
    let mut found = Vec::new();
    let mut listed = BTreeMap::new();
    for &(method, path, rights) in expected {
        let rights: BTreeSet<&str> = rights.split(' ').collect();
        if listed.insert(format!("{method} {path}"), rights).is_some() {
            found.push(format!("{method} {path} is listed twice"));
        }
    }
    for (method, path, access) in table.entries() {
        let Access::Needs(rights) = access else {
            continue;
        };
        let name = format!("{method} {path}");
        let asked: BTreeSet<&str> = rights.iter().map(|right| right.as_str()).collect();
        match listed.remove(&name) {
            Some(expected) if expected == asked => {}
            expected => found.push(format!("{name} asks for {asked:?}, expected {expected:?}")),
        }
    }
    let gone = listed.into_keys();
    found.extend(gone.map(|name| format!("{name} is listed and asks for no scope")));
    found
}

fn post_security<'a>(
    doc: &'a mut utoipa::openapi::OpenApi,
    path: &str,
) -> &'a mut Option<Vec<SecurityRequirement>> {
    let item = doc.paths.paths.get_mut(path).unwrap();
    &mut item.post.as_mut().unwrap().security
}

#[test]
fn route_rights_match_the_expected_list() {
    let spec = lodestore_server::api::openapi();
    assert_eq!(
        differences(MATRIX, &Table::from_spec(&spec)),
        Vec::<String>::new()
    );

    // It must notice two routes that trade declarations.
    let sync = "/api/v1/repositories/{id}/catalog/sync";
    let recheck = "/api/v1/repositories/{id}/check";
    let mut doc = spec;
    let of_sync = post_security(&mut doc, sync).take();
    let of_recheck = std::mem::replace(post_security(&mut doc, recheck), of_sync);
    *post_security(&mut doc, sync) = of_recheck;
    let swapped = Table::from_spec(&doc);
    let found = differences(MATRIX, &swapped);
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(found[0].starts_with(&format!("POST {sync} asks for {{\"repos:write\"}}")));
    assert!(found[1].starts_with(&format!("POST {recheck} asks for {{\"catalog:write\"}}")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokens_unknown_stored_scope_is_skipped() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let base = ts.rest_url();
        let secret = ts.issue_token(&["hosts:read"]).await;
        sqlx::query("UPDATE api_tokens SET scopes_json = $1")
            .bind(r#"["hosts:read","future:scope"]"#)
            .execute(&ts.state().db.pool)
            .await
            .unwrap();
        let client = bearer_client(&secret);
        let allowed = send(&client, &base, "GET", "/api/v1/hosts").await;
        assert_eq!(allowed.status(), 200, "[{}]", backend.name());
        let denied = send(&client, &base, "GET", "/api/v1/policies").await;
        assert_eq!(denied.status(), 403, "[{}]", backend.name());
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokens_session_scopes_cannot_be_issued() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        for scope in SessionScope::ALL.map(SessionScope::as_str) {
            let response = api
                .post(
                    "/api/v1/tokens",
                    &json!({ "name": "ci", "scopes": [scope], "expires_in_days": null }),
                )
                .await;
            assert_eq!(response.status(), 422, "[{name}] {scope}");
            assert_eq!(error_of(response).await.0, "validation", "[{name}] {scope}");
        }
        assert_eq!(token_rows(&ts).await, 0, "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokens_stored_session_scope_grants_nothing() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let base = ts.rest_url();
        let client = bearer_client(&ts.issue_token(&["jobs:read"]).await);
        sqlx::query("UPDATE api_tokens SET scopes_json = $1")
            .bind(r#"["jobs:read","repos:write","tokens:read"]"#)
            .execute(&ts.state().db.pool)
            .await
            .unwrap();
        let jobs = send(&client, &base, "GET", "/api/v1/jobs").await;
        assert_eq!(jobs.status(), 200, "[{name}]");
        let tokens = send(&client, &base, "GET", "/api/v1/tokens").await;
        assert_eq!(tokens.status(), 403, "[{name}]");
        let listed = list(&ts.api().await, "").await;
        assert_eq!(listed[0]["scopes"], json!(["jobs:read"]), "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_scope_route_refuses_every_token() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let base = ts.rest_url();
        assert_eq!(
            api.get("/api/v1/tokens").await.status(),
            200,
            "[{name}] admin"
        );

        let every: Vec<&str> = Scope::ALL.iter().map(|s| s.as_str()).collect();
        let created = create(&api, "all", &every, Value::Null).await;
        let token = bearer_client(created["token"].as_str().unwrap());
        let refused = send(&token, &base, "GET", "/api/v1/tokens").await;
        assert_eq!(refused.status(), 403, "[{name}] token");
        assert_eq!(refused.headers()["cache-control"], "no-store", "[{name}]");
        assert_eq!(
            error_of(refused).await,
            (
                "forbidden".to_string(),
                "An API token cannot hold the tokens:read scope. Sign in to do this.".to_string()
            ),
            "[{name}]"
        );
        assert!(
            list(&api, "").await[0]["last_used_at"].is_null(),
            "[{name}] a refusal is not a use"
        );

        let anonymous = send(&Client::new(), &base, "GET", "/api/v1/tokens").await;
        assert_eq!(anonymous.status(), 401, "[{name}] anonymous");
        let unknown = send(
            &bearer_client("lsk_unknown"),
            &base,
            "GET",
            "/api/v1/tokens",
        )
        .await;
        assert_eq!(unknown.status(), 401, "[{name}] unknown token");
        let id = created["item"]["id"].as_str().unwrap();
        api.post(&format!("/api/v1/tokens/{id}/revoke"), &json!({}))
            .await;
        let revoked = send(&token, &base, "GET", "/api/v1/tokens").await;
        assert_eq!(revoked.status(), 401, "[{name}] revoked token");

        let head = Client::new()
            .head(format!("{base}/api/v1/tokens"))
            .header("cookie", api.cookie())
            .send()
            .await
            .unwrap();
        assert_eq!(head.status(), 200, "[{name}] HEAD");

        let targets = "/api/v1/restore/guest-targets?snapshot_id=x";
        let others: Vec<&str> = every
            .iter()
            .copied()
            .filter(|s| !s.starts_with("restore:guest"))
            .collect();
        let without = bearer_client(&ts.issue_token(&others).await);
        let refused = send(&without, &base, "GET", targets).await;
        assert_eq!(refused.status(), 403, "[{name}] {targets}");
        assert_eq!(
            error_of(refused).await.1,
            "The token needs the restore:guest or restore:guest-in-place scope.",
            "[{name}]"
        );
        let with = bearer_client(&ts.issue_token(&["restore:guest"]).await);
        let found = send(&with, &base, "GET", targets).await;
        assert_eq!(found.status(), 404, "[{name}] past the scope check");
        ts.stop().await;
    }
}

fn b64(bytes: &[u8]) -> String {
    BASE64URL_NOPAD.encode(bytes)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokens_actor_recorded() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let join = api.join_token(&repo, json!([])).await;
        lodestore_agent::enroll(EnrollArgs {
            token: join,
            paths: ts.agent_paths("host-a"),
            hostname: Some("host-a".to_string()),
            net: NetOptions::default(),
        })
        .await
        .expect("enroll");
        let host = api.hosts().await[0]["id"].as_str().unwrap().to_string();
        sqlx::query("UPDATE agents SET capabilities_json = $1 WHERE id = $2")
            .bind(r#"["restore_v1","restore_roots_v1"]"#)
            .bind(&host)
            .execute(&ts.state().db.pool)
            .await
            .unwrap();

        let store = LocalFsStore::new(ts.local_repo_root("main"));
        let opened = Repository::open(&store, b"test-password").await.unwrap();
        let keys = opened.read_keys().write_keys(opened.config_hash());
        let mut writer = Writer::new(&store, keys, opened.config()).await.unwrap();
        let data = ts.dir.path().join("tree");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("b.txt"), b"bravo").unwrap();
        let outcome = writer
            .backup(
                std::slice::from_ref(&data),
                BackupOptions::default(),
                &|_| {},
            )
            .await
            .expect("backup");
        let snapshot = hex32(&outcome.snapshot_id);
        ingest_snapshot(ts.state(), &repo, &snapshot, None)
            .await
            .expect("ingest");
        let item = b64(format!("{}/b.txt", data.canonicalize().unwrap().display()).as_bytes());

        let created = create(
            &api,
            "ci",
            &["restore:host", "restore:download"],
            Value::Null,
        )
        .await;
        let client = bearer_client(created["token"].as_str().unwrap());
        let base = ts.rest_url();

        let restore = client
            .post(format!("{base}/api/v1/restores"))
            .json(&json!({
                "snapshot_id": snapshot,
                "items": [item],
                "target_host_id": host,
                "destination": "/srv/out",
                "in_place": false,
                "conflict": "skip_existing",
                "restore_owners": false,
                "accept_unverified": true,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(restore.status(), 201, "[{}]", backend.name());
        let created_job: Value = restore.json().await.unwrap();
        let detail: Value = api
            .get(&format!(
                "/api/v1/jobs/{}",
                created_job["job_id"].as_str().unwrap()
            ))
            .await
            .json()
            .await
            .unwrap();
        assert_eq!(detail["restore"]["started_by"], "token:ci");

        let download = client
            .post(format!("{base}/api/v1/downloads"))
            .json(&json!({ "snapshot_id": snapshot, "items": [item], "format": "zip" }))
            .send()
            .await
            .unwrap();
        assert_eq!(download.status(), 201, "[{}]", backend.name());
        let started_by: String = sqlx::query("SELECT started_by FROM downloads")
            .fetch_one(&ts.state().db.pool)
            .await
            .unwrap()
            .try_get("started_by")
            .unwrap();
        assert_eq!(started_by, "token:ci");
        ts.stop().await;
    }
}

async fn age_sessions(ts: &TestServer, minutes: i64) {
    sqlx::query("UPDATE sessions SET authenticated_at = $1")
        .bind(lodestore_server::db::now_ms() - minutes * 60_000)
        .execute(&ts.state().db.pool)
        .await
        .unwrap();
}

async fn token_rows(ts: &TestServer) -> i64 {
    sqlx::query("SELECT COUNT(*) AS n FROM api_tokens")
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap()
        .try_get("n")
        .unwrap()
}

fn new_token_body() -> Value {
    json!({ "name": "ci", "scopes": ["hosts:read"], "expires_in_days": null })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_up_required_for_token_after_window() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        assert_eq!(
            api.post("/api/v1/tokens", &new_token_body()).await.status(),
            201
        );
        age_sessions(&ts, 16).await;
        let before = token_rows(&ts).await;
        let refused = api.post("/api/v1/tokens", &new_token_body()).await;
        assert_eq!(refused.status(), 403, "[{}]", backend.name());
        let body: Value = refused.json().await.unwrap();
        assert_eq!(body["code"], "step_up_required");
        assert_eq!(token_rows(&ts).await, before);
        sqlx::query("UPDATE sessions SET authenticated_at = NULL")
            .execute(&ts.state().db.pool)
            .await
            .unwrap();
        let never = api.post("/api/v1/tokens", &new_token_body()).await;
        assert_eq!(never.status(), 403, "[{}]", backend.name());
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_up_refreshes_the_window() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        age_sessions(&ts, 16).await;
        let step = api
            .post(
                "/api/v1/auth/step-up",
                &json!({ "password": common::ADMIN_PASSWORD }),
            )
            .await;
        assert_eq!(step.status(), 204, "[{}]", backend.name());
        assert_eq!(
            api.post("/api/v1/tokens", &new_token_body()).await.status(),
            201
        );
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_up_rejects_wrong_password_and_needs_csrf() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let base = ts.rest_url();
        let api = ts.api().await;
        age_sessions(&ts, 16).await;
        let wrong = api
            .post(
                "/api/v1/auth/step-up",
                &json!({ "password": "not-the-one-123" }),
            )
            .await;
        assert_eq!(wrong.status(), 422, "[{}]", backend.name());
        let body: Value = wrong.json().await.unwrap();
        assert_eq!(body["code"], "wrong_password");
        let huge = api
            .post(
                "/api/v1/auth/step-up",
                &json!({ "password": "a".repeat(4097) }),
            )
            .await;
        assert_eq!(huge.status(), 422, "[{}]", backend.name());
        let no_csrf = Client::new()
            .post(format!("{base}/api/v1/auth/step-up"))
            .header("cookie", api.cookie())
            .json(&json!({ "password": common::ADMIN_PASSWORD }))
            .send()
            .await
            .unwrap();
        assert_eq!(no_csrf.status(), 403, "[{}]", backend.name());
        let body: Value = no_csrf.json().await.unwrap();
        assert_eq!(body["code"], "csrf");
        let token = bearer_client(&ts.issue_token(&Scope::ALL.map(Scope::as_str)).await);
        let by_token = token
            .post(format!("{base}/api/v1/auth/step-up"))
            .json(&json!({ "password": common::ADMIN_PASSWORD }))
            .send()
            .await
            .unwrap();
        assert_eq!(by_token.status(), 403, "[{}]", backend.name());
        assert_eq!(
            error_of(by_token).await,
            (
                "forbidden".to_string(),
                "An API token cannot be used here. Sign in to do this.".to_string()
            ),
            "[{}]",
            backend.name()
        );
        assert_eq!(
            api.post("/api/v1/tokens", &new_token_body()).await.status(),
            403
        );
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn five_wrong_step_ups_end_the_session() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        for attempt in 1..=5 {
            let wrong = api
                .post(
                    "/api/v1/auth/step-up",
                    &json!({ "password": "not-the-one-123" }),
                )
                .await;
            assert_eq!(
                wrong.status(),
                422,
                "attempt {attempt} [{}]",
                backend.name()
            );
        }
        let after = api.get("/api/v1/auth/session").await;
        assert_eq!(after.status(), 401, "[{}]", backend.name());
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokens_accept_restore_scopes_by_source_type() {
    let scopes = [
        "restore:guest",
        "restore:guest-in-place",
        "restore:db",
        "restore:db-in-place",
    ];
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        create(&api, "by-source", &scopes, Value::Null).await;
        let listed = list(&api, "").await;
        let got: Vec<&str> = listed[0]["scopes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap())
            .collect();
        for scope in scopes {
            assert!(got.contains(&scope), "{scope} missing [{}]", backend.name());
        }
        assert_eq!(got.len(), 4);
        ts.stop().await;
    }
}

async fn issue_with(api: &Api, scopes: &[&str]) -> Client {
    let created = create(api, "ci", scopes, Value::Null).await;
    bearer_client(created["token"].as_str().unwrap())
}

async fn refused(client: &Client, base: &str, method: &str, path: &str) -> String {
    let response = send(client, base, method, path).await;
    assert_eq!(response.status(), 403, "{method} {path}");
    error_of(response).await.1
}

async fn run_sql(ts: &TestServer, sql: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_string()))
        .execute(&ts.state().db.pool)
        .await
        .unwrap();
}

async fn used_tokens(ts: &TestServer) -> i64 {
    sqlx::query("SELECT COUNT(*) AS n FROM api_tokens WHERE last_used_at IS NOT NULL")
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap()
        .try_get("n")
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokens_never_exceed_the_role_of_their_owner() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let base = ts.rest_url();
        let api = ts.api().await;
        let every: Vec<&str> = Scope::ALL.iter().map(|s| s.as_str()).collect();
        let all = issue_with(&api, &every).await;
        let narrow = issue_with(&api, &["hosts:read"]).await;
        assert_eq!(
            refused(&narrow, &base, "GET", "/api/v1/policies").await,
            "The token needs the policies:read scope.",
            "[{name}]"
        );

        ts.set_role("admin", "viewer").await;
        assert_eq!(
            refused(&all, &base, "POST", "/api/v1/downloads").await,
            "The role of the token's owner does not include the restore:download scope.",
            "[{name}]"
        );
        assert_eq!(used_tokens(&ts).await, 0, "[{name}] a refusal is not a use");
        let hosts = send(&all, &base, "GET", "/api/v1/hosts").await;
        assert_eq!(hosts.status(), 200, "[{name}]");

        ts.set_role("admin", "operator").await;
        let download = send(&all, &base, "POST", "/api/v1/downloads").await;
        assert_eq!(download.status(), 422, "[{name}] past the scope check");
        assert_eq!(
            refused(&all, &base, "DELETE", "/api/v1/snapshots/x").await,
            "The role of the token's owner does not include the snapshots:delete scope.",
            "[{name}]"
        );
        assert_eq!(
            refused(&narrow, &base, "DELETE", "/api/v1/snapshots/x").await,
            "The token needs the snapshots:delete scope.",
            "[{name}]"
        );

        ts.set_role("admin", "admin").await;
        assert_eq!(
            refused(&narrow, &base, "GET", "/api/v1/policies").await,
            "The token needs the policies:read scope.",
            "[{name}] a promotion adds nothing"
        );
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokens_of_a_disabled_owner_stop_and_resume() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let base = ts.rest_url();
        let client = issue_with(&ts.api().await, &["hosts:read"]).await;
        let status = async || {
            let response = send(&client, &base, "GET", "/api/v1/hosts").await;
            response.status().as_u16()
        };

        run_sql(&ts, "UPDATE admin_users SET disabled_at = 1").await;
        assert_eq!(status().await, 401, "[{name}] disabled");
        assert_eq!(used_tokens(&ts).await, 0, "[{name}] a 401 is not a use");
        run_sql(&ts, "UPDATE admin_users SET disabled_at = NULL").await;
        assert_eq!(status().await, 200, "[{name}] enabled again");

        run_sql(&ts, "UPDATE admin_users SET password_hash = ''").await;
        assert_eq!(status().await, 200, "[{name}] awaiting a password reset");

        run_sql(&ts, "UPDATE admin_users SET role = 'root'").await;
        assert_eq!(status().await, 401, "[{name}] unknown role");
        run_sql(&ts, "UPDATE admin_users SET role = 'admin'").await;

        run_sql(&ts, "UPDATE api_tokens SET owner_user_id = 'gone'").await;
        assert_eq!(status().await, 401, "[{name}] no such owner");
        run_sql(&ts, "UPDATE api_tokens SET owner_user_id = NULL").await;
        assert_eq!(status().await, 401, "[{name}] no owner");
        ts.stop().await;
    }
}

fn one_scope(scope: &str) -> Value {
    json!({ "name": "ci", "scopes": [scope], "expires_in_days": null })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokens_beyond_the_role_cannot_be_issued() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let viewer = ts.user("vic", "viewer").await;
        age_sessions(&ts, 16).await;

        let beyond = viewer
            .post("/api/v1/tokens", &one_scope("restore:download"))
            .await;
        assert_eq!(beyond.status(), 403, "[{name}]");
        assert_eq!(
            error_of(beyond).await,
            (
                "forbidden".to_string(),
                "Your role does not include the restore:download scope, needed to issue a token with it."
                    .to_string()
            ),
            "[{name}]"
        );
        assert_eq!(token_rows(&ts).await, 0, "[{name}]");

        let stale = viewer
            .post("/api/v1/tokens", &one_scope("hosts:read"))
            .await;
        assert_eq!(stale.status(), 403, "[{name}]");
        assert_eq!(error_of(stale).await.0, "step_up_required", "[{name}]");
        let entered = viewer
            .post(
                "/api/v1/auth/step-up",
                &json!({ "password": ADMIN_PASSWORD }),
            )
            .await;
        assert_eq!(entered.status(), 204, "[{name}]");
        let created = create(&viewer, "ci", &["hosts:read"], Value::Null).await;
        assert_eq!(created["item"]["owner"]["username"], "vic", "[{name}]");
        assert_eq!(created["item"]["effective_scopes"], json!(["hosts:read"]));
        ts.stop().await;
    }
}

async fn revoke(api: &Api, id: &str) -> (u16, String) {
    let response = api
        .post(&format!("/api/v1/tokens/{id}/revoke"), &json!({}))
        .await;
    let status = response.status().as_u16();
    (status, response.text().await.unwrap())
}

fn names(tokens: &[Value]) -> BTreeSet<&str> {
    tokens.iter().map(|t| t["name"].as_str().unwrap()).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokens_are_listed_and_revoked_by_their_owner() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let base = ts.rest_url();
        let admin = ts.api().await;
        let operator = ts.user("olga", "operator").await;
        let viewer = ts.user("vic", "viewer").await;
        create(&admin, "of-admin", &["hosts:read"], Value::Null).await;
        create(
            &operator,
            "of-operator",
            &["hosts:read", "jobs:run"],
            Value::Null,
        )
        .await;
        let theirs = create(&viewer, "of-viewer", &["hosts:read"], Value::Null).await;
        let token = bearer_client(theirs["token"].as_str().unwrap());
        let id = theirs["item"]["id"].as_str().unwrap();

        for (api, own) in [
            (&admin, "of-admin"),
            (&operator, "of-operator"),
            (&viewer, "of-viewer"),
        ] {
            assert_eq!(names(&list(api, "").await), [own].into(), "[{name}]");
        }
        let all = list(&admin, "?owner=all&state=active").await;
        assert_eq!(
            names(&all),
            ["of-admin", "of-operator", "of-viewer"].into(),
            "[{name}]"
        );
        let of_viewer = all.iter().find(|t| t["name"] == "of-viewer").unwrap();
        assert_eq!(
            of_viewer["owner"],
            json!({ "id": "user-vic", "username": "vic", "role": "viewer", "disabled": false }),
            "[{name}]"
        );
        let refused = operator.get("/api/v1/tokens?owner=all").await;
        assert_eq!(refused.status(), 403, "[{name}]");
        assert_eq!(
            error_of(refused).await.1,
            "Your role does not include the users:read scope, needed to list the tokens of other users.",
            "[{name}]"
        );
        let unknown_filter = admin.get("/api/v1/tokens?owner=vic").await;
        assert_eq!(unknown_filter.status(), 400, "[{name}]");

        let foreign = revoke(&operator, id).await;
        assert_eq!(foreign.0, 404, "[{name}]");
        assert_eq!(
            foreign,
            revoke(&operator, "no-such-token").await,
            "[{name}]"
        );
        let hosts = send(&token, &base, "GET", "/api/v1/hosts").await;
        assert_eq!(hosts.status(), 200, "[{name}]");
        assert_eq!(revoke(&admin, id).await.0, 204, "[{name}]");
        let hosts = send(&token, &base, "GET", "/api/v1/hosts").await;
        assert_eq!(hosts.status(), 401, "[{name}]");
        assert_eq!(revoke(&viewer, id).await.0, 204, "[{name}] own, again");

        ts.set_role("olga", "viewer").await;
        let narrowed = list(&operator, "").await;
        assert_eq!(narrowed[0]["scopes"], json!(["hosts:read", "jobs:run"]));
        assert_eq!(narrowed[0]["effective_scopes"], json!(["hosts:read"]));
        run_sql(
            &ts,
            "UPDATE admin_users SET disabled_at = 1 WHERE username = 'olga'",
        )
        .await;
        let of_disabled = list(&admin, "?owner=all").await;
        let of_disabled = of_disabled
            .iter()
            .find(|t| t["name"] == "of-operator")
            .unwrap();
        assert_eq!(of_disabled["owner"]["disabled"], true, "[{name}]");
        assert_eq!(of_disabled["effective_scopes"], json!([]), "[{name}]");

        run_sql(&ts, "DELETE FROM sessions WHERE user_id = 'user-vic'").await;
        run_sql(&ts, "DELETE FROM admin_users WHERE username = 'vic'").await;
        let orphaned = list(&admin, "?owner=all&state=revoked").await;
        assert_eq!(names(&orphaned), ["of-viewer"].into(), "[{name}]");
        assert!(orphaned[0]["owner"].is_null(), "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokens_malformed_row_is_listed_without_scopes() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let base = ts.rest_url();
        let api = ts.api().await;
        let created = create(&api, "ci", &["hosts:read"], Value::Null).await;
        let client = bearer_client(created["token"].as_str().unwrap());

        for stored in ["{", "", "null", r#""hosts:read""#, r#"{"a":1}"#, "[1]"] {
            sqlx::query("UPDATE api_tokens SET scopes_json = $1")
                .bind(stored)
                .execute(&ts.state().db.pool)
                .await
                .unwrap();
            let listed = list(&api, "").await;
            assert_eq!(listed[0]["scopes"], json!([]), "[{name}] {stored:?}");
            let status = send(&client, &base, "GET", "/api/v1/hosts")
                .await
                .status()
                .as_u16();
            assert!([401, 403].contains(&status), "[{name}] {stored:?} {status}");
        }
        let id = created["item"]["id"].as_str().unwrap();
        assert_eq!(revoke(&api, id).await.0, 204, "[{name}]");
        ts.stop().await;
    }
}
