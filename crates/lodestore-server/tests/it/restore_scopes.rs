use crate::common;

use common::{Api, TestServer, backends, bearer_client};
use serde_json::{Value, json};
use sqlx::Row;

const NEEDS_WRITE: &str = "The token needs the restore:host or restore:in-place scope.";
const NEEDS_IN_PLACE: &str = "The token needs the restore:in-place scope to restore in place.";
const NEEDS_HOST: &str =
    "The token needs the restore:host scope to restore into a folder on the host.";
const NEEDS_OWNERS: &str = "The token needs the restore:in-place scope to restore file owners, setuid/setgid bits or file capabilities.";
const NEEDS_DOWNLOAD: &str = "The token needs the restore:download scope.";

async fn token(api: &Api, scopes: &[&str]) -> reqwest::Client {
    let response = api
        .post(
            "/api/v1/tokens",
            &json!({ "name": "t", "scopes": scopes, "expires_in_days": null }),
        )
        .await;
    assert_eq!(response.status(), 201);
    let body: Value = response.json().await.unwrap();
    bearer_client(body["token"].as_str().unwrap())
}

fn restore_body(in_place: bool, restore_owners: bool) -> Value {
    json!({
        "snapshot_id": "0".repeat(64),
        "items": ["Lw"],
        "target_host_id": "host",
        "destination": if in_place { "/" } else { "/srv/out" },
        "in_place": in_place,
        "conflict": "skip_existing",
        "restore_owners": restore_owners,
    })
}

async fn post(client: &reqwest::Client, ts: &TestServer, path: &str, body: Value) -> (u16, String) {
    let response = client
        .post(format!("{}{path}", ts.rest_url()))
        .json(&body)
        .send()
        .await
        .expect("request");
    let status = response.status().as_u16();
    let body: Value = response.json().await.unwrap_or(Value::Null);
    (status, body["message"].as_str().unwrap_or("").to_string())
}

fn assert_refused(got: (u16, String), message: &str, what: &str) {
    assert_eq!(got.0, 403, "{what}");
    assert_eq!(got.1, message, "{what}");
}

fn assert_passes_gate(got: (u16, String), what: &str) {
    assert!(got.0 != 401 && got.0 != 403, "{what}: got {got:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_scopes_download_only_cannot_restore() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let download = token(&api, &["restore:download"]).await;
        for in_place in [false, true] {
            let got = post(
                &download,
                &ts,
                "/api/v1/restores",
                restore_body(in_place, false),
            )
            .await;
            assert_refused(
                got,
                NEEDS_WRITE,
                &format!("in_place={in_place} [{}]", backend.name()),
            );
        }
        let got = post(&download, &ts, "/api/v1/downloads", json!({})).await;
        assert_passes_gate(got, "download with restore:download");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_scopes_host_cannot_in_place() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let host = token(&ts.api().await, &["restore:host"]).await;
        let got = post(&host, &ts, "/api/v1/restores", restore_body(true, false)).await;
        assert_refused(got, NEEDS_IN_PLACE, &format!("[{}]", backend.name()));
        let got = post(&host, &ts, "/api/v1/restores", restore_body(false, false)).await;
        assert_passes_gate(got, "new folder with restore:host");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_scopes_in_place_cannot_new_folder() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let in_place = token(&ts.api().await, &["restore:in-place"]).await;
        let got = post(
            &in_place,
            &ts,
            "/api/v1/restores",
            restore_body(false, false),
        )
        .await;
        assert_refused(got, NEEDS_HOST, &format!("[{}]", backend.name()));
        let got = post(
            &in_place,
            &ts,
            "/api/v1/restores",
            restore_body(true, false),
        )
        .await;
        assert_passes_gate(got, "in place with restore:in-place");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_scopes_host_cannot_download() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        for scopes in [&["restore:host"][..], &["restore:in-place"][..]] {
            let client = token(&api, scopes).await;
            let got = post(&client, &ts, "/api/v1/downloads", json!({})).await;
            assert_refused(
                got,
                NEEDS_DOWNLOAD,
                &format!("{scopes:?} [{}]", backend.name()),
            );
        }
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_scopes_host_cannot_restore_owners() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let host = token(&api, &["restore:host"]).await;
        let got = post(&host, &ts, "/api/v1/restores", restore_body(false, true)).await;
        assert_refused(got, NEEDS_OWNERS, &format!("[{}]", backend.name()));
        let got = post(&host, &ts, "/api/v1/restores", restore_body(false, false)).await;
        assert_passes_gate(got, "restore:host without owners");

        let both = token(&api, &["restore:host", "restore:in-place"]).await;
        let got = post(&both, &ts, "/api/v1/restores", restore_body(false, true)).await;
        assert_passes_gate(got, "restore:host + restore:in-place with owners");

        let got = post_session(&api, restore_body(false, true)).await;
        assert!(got != 401 && got != 403, "session with owners: got {got}");
        ts.stop().await;
    }
}

async fn post_session(api: &Api, body: Value) -> u16 {
    api.post("/api/v1/restores", &body).await.status().as_u16()
}

const OUTDATED: &str = "Update the agent on this host to restore to it with an API token.";
const CAPS_V01: &str = r#"["restore_v1","limits_v1","gc_v1"]"#;
const CAPS_ROOTS: &str = r#"["restore_v1","limits_v1","gc_v1","restore_roots_v1"]"#;

async fn enrolled_host(ts: &TestServer, api: &Api, capabilities: &str) -> String {
    let repo = ts.create_local_repository("main").await;
    lodestore_agent::enroll(lodestore_agent::EnrollArgs {
        token: api.join_token(&repo, json!([])).await,
        paths: ts.agent_paths("host-a"),
        hostname: Some("host-a".to_string()),
        net: lodestore_agent::NetOptions::default(),
    })
    .await
    .expect("enroll");
    let host = api.hosts().await[0]["id"].as_str().unwrap().to_string();
    set_capabilities(ts, &host, capabilities).await;
    host
}

async fn set_capabilities(ts: &TestServer, host: &str, capabilities: &str) {
    sqlx::query("UPDATE agents SET capabilities_json = $1 WHERE id = $2")
        .bind(capabilities)
        .bind(host)
        .execute(&ts.state().db.pool)
        .await
        .unwrap();
}

/// A verified snapshot of the host's repository; its id is `id` repeated.
async fn insert_snapshot(
    ts: &TestServer,
    host: &str,
    id: char,
    source_type: &str,
    source_ref: &str,
) -> String {
    const STATS: &str = r#"{"files_new":0,"files_changed":0,"files_unchanged":0,"dirs":0,"bytes_total":0,"bytes_read":0,"bytes_added":0}"#;
    let snapshot = id.to_string().repeat(64);
    sqlx::query(
        "INSERT INTO snapshots (id, repository_id, host_id, hostname, time_ms, \
         paths_json, tags_json, incomplete, errors_total, warnings_total, stats_json, \
         discovered_at, received_at, received_exact, verified_at, verified_by, \
         source_type, source_ref) \
         SELECT $1, repository_id, id, 'inserted', 1, '[]', '[]', 0, 0, 0, $2, 1, 1, 1, 1, \
         'server', $3, $4 FROM agents WHERE id = $5",
    )
    .bind(&snapshot)
    .bind(STATS)
    .bind(source_type)
    .bind(source_ref)
    .bind(host)
    .execute(&ts.state().db.pool)
    .await
    .unwrap();
    snapshot
}

async fn age_sessions(ts: &TestServer) {
    sqlx::query("UPDATE sessions SET authenticated_at = $1")
        .bind(lodestore_server::db::now_ms() - 16 * 60_000)
        .execute(&ts.state().db.pool)
        .await
        .unwrap();
}

async fn code_and_message(
    client: Option<&reqwest::Client>,
    ts: &TestServer,
    api: &Api,
    body: Value,
) -> (u16, String, String) {
    let response = match client {
        Some(client) => client
            .post(format!("{}/api/v1/restores", ts.rest_url()))
            .json(&body)
            .send()
            .await
            .expect("request"),
        None => api.post("/api/v1/restores", &body).await,
    };
    let status = response.status().as_u16();
    let body: Value = response.json().await.unwrap_or(Value::Null);
    (
        status,
        body["code"].as_str().unwrap_or("").to_string(),
        body["message"].as_str().unwrap_or("").to_string(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_scopes_token_needs_new_agent() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let host = enrolled_host(&ts, &api, CAPS_V01).await;
        let client = token(&api, &["restore:host"]).await;
        let mut body = restore_body(false, false);
        body["target_host_id"] = json!(host);

        let (status, code, message) =
            code_and_message(Some(&client), &ts, &api, body.clone()).await;
        assert_eq!(status, 400, "[{}]", backend.name());
        assert_eq!(code, "restore_agent_outdated");
        assert_eq!(message, OUTDATED);

        set_capabilities(&ts, &host, CAPS_ROOTS).await;
        let (status, code, _) = code_and_message(Some(&client), &ts, &api, body).await;
        assert_ne!(code, "restore_agent_outdated", "[{}]", backend.name());
        assert_ne!(status, 400, "[{}]", backend.name());
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_scopes_session_ignores_capability() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let host = enrolled_host(&ts, &api, CAPS_V01).await;
        let mut body = restore_body(false, false);
        body["target_host_id"] = json!(host);
        let (_, code, _) = code_and_message(None, &ts, &api, body).await;
        assert_ne!(code, "restore_agent_outdated", "[{}]", backend.name());
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_up_required_for_join_token_and_in_place_restore() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let host = enrolled_host(&ts, &api, CAPS_V01).await;
        let repo = ts.create_local_repository("second").await;
        let in_place_token = token(&api, &["restore:in-place"]).await;

        sqlx::query("UPDATE sessions SET authenticated_at = $1")
            .bind(lodestore_server::db::now_ms() - 16 * 60_000)
            .execute(&ts.state().db.pool)
            .await
            .unwrap();

        let join = api
            .post(
                "/api/v1/join-tokens",
                &json!({ "repository_id": repo, "labels": [] }),
            )
            .await;
        assert_eq!(join.status(), 403, "[{name}]");
        let body: Value = join.json().await.unwrap();
        assert_eq!(body["code"], "step_up_required");
        let issued: i64 = sqlx::query("SELECT COUNT(*) AS n FROM join_tokens")
            .fetch_one(&ts.state().db.pool)
            .await
            .unwrap()
            .get("n");
        assert_eq!(issued, 1, "[{name}] only the enrolment token exists");

        let jobs_before = job_rows(&ts).await;
        let mut old_agent = restore_body(false, false);
        old_agent["target_host_id"] = json!(host);
        let unknown_host = restore_body(false, false);
        let mut in_place = restore_body(true, false);
        in_place["target_host_id"] = json!(host);
        for (what, body) in [
            ("in place", in_place.clone()),
            ("owners", restore_body(false, true)),
            ("agent without restore roots", old_agent.clone()),
        ] {
            let (status, code, _) = code_and_message(None, &ts, &api, body).await;
            assert_eq!(status, 403, "{what} [{name}]");
            assert_eq!(code, "step_up_required", "{what} [{name}]");
        }
        assert_eq!(job_rows(&ts).await, jobs_before, "[{name}]");
        let (status, code, _) = code_and_message(None, &ts, &api, unknown_host.clone()).await;
        assert_ne!(code, "step_up_required", "new folder [{name}]");
        assert_ne!(status, 403, "new folder [{name}]");

        set_capabilities(&ts, &host, CAPS_ROOTS).await;
        let (_, code, _) = code_and_message(None, &ts, &api, old_agent.clone()).await;
        assert_ne!(
            code, "step_up_required",
            "agent with restore roots [{name}]"
        );

        let (status, _, _) =
            code_and_message(Some(&in_place_token), &ts, &api, in_place.clone()).await;
        assert!(
            status != 401 && status != 403,
            "token in place: {status} [{name}]"
        );

        let step = api
            .post(
                "/api/v1/auth/step-up",
                &json!({ "password": common::ADMIN_PASSWORD }),
            )
            .await;
        assert_eq!(step.status(), 204, "[{name}]");
        let join = api
            .post(
                "/api/v1/join-tokens",
                &json!({ "repository_id": repo, "labels": [] }),
            )
            .await;
        assert_eq!(join.status(), 201, "[{name}]");
        for (what, body) in [
            ("in place", in_place),
            ("owners", restore_body(false, true)),
        ] {
            let (status, code, _) = code_and_message(None, &ts, &api, body).await;
            assert_ne!(code, "step_up_required", "{what} [{name}]");
            assert_ne!(status, 403, "{what} [{name}]");
        }
        ts.stop().await;
    }
}

const OUTDATED_SESSION: &str = "Update the agent on this host to restore to it. Only an \
     administrator can restore to an agent this old.";

async fn session_post(api: &Api, path: &str, body: &Value) -> (u16, String, String) {
    let response = api.post(path, body).await;
    let status = response.status().as_u16();
    let body: Value = response.json().await.unwrap_or(Value::Null);
    (
        status,
        body["code"].as_str().unwrap_or("").to_string(),
        body["message"].as_str().unwrap_or("").to_string(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_scopes_operator_needs_new_agent() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let host = enrolled_host(&ts, &api, CAPS_V01).await;
        let operator = ts.user("op", "operator").await;
        let mut body = restore_body(false, false);
        body["target_host_id"] = json!(host);

        for password in ["fresh", "stale"] {
            if password == "stale" {
                age_sessions(&ts).await;
            }
            let (status, code, message) = session_post(&operator, "/api/v1/restores", &body).await;
            assert_eq!(status, 400, "{password} [{name}]");
            assert_eq!(code, "restore_agent_outdated", "{password} [{name}]");
            assert_eq!(message, OUTDATED_SESSION, "{password} [{name}]");
        }
        set_capabilities(&ts, &host, CAPS_ROOTS).await;
        let (status, code, _) = session_post(&operator, "/api/v1/restores", &body).await;
        assert_ne!(code, "restore_agent_outdated", "[{name}]");
        assert!(status != 400 && status != 403, "[{name}] {status} {code}");
        assert_eq!(job_rows(&ts).await, 0, "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_scopes_come_before_the_password() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let host = enrolled_host(&ts, &api, CAPS_ROOTS).await;
        let files = insert_snapshot(&ts, &host, '2', "files", "").await;
        let image = insert_snapshot(&ts, &host, '3', "image", "").await;
        let operator = ts.user("op", "operator").await;
        let viewer = ts.user("look", "viewer").await;

        let fake = "0".repeat(64);
        let in_place = [
            (
                "/api/v1/restores",
                restore_body(true, false),
                "restore:in-place",
            ),
            (
                "/api/v1/restores",
                restore_body(false, true),
                "restore:in-place",
            ),
            (
                "/api/v1/restores/database",
                json!({ "snapshot_id": fake, "target_host_id": host, "server_id": "s",
                        "mode": "replace" }),
                "restore:db-in-place",
            ),
            (
                "/api/v1/restores/guest",
                json!({ "snapshot_id": fake, "target_host_id": host, "replace_vmid": 100 }),
                "restore:guest-in-place",
            ),
        ];
        let overwrite = |snapshot: &str| {
            let mut body = restore_body(false, false);
            body["target_host_id"] = json!(host);
            body["snapshot_id"] = json!(snapshot);
            body["conflict"] = json!("overwrite_changed");
            body
        };

        let refused = async |path: &str, body: &Value, scope: &str, what: &str| {
            let (status, code, message) = session_post(&operator, path, body).await;
            assert_eq!((status, code.as_str()), (403, "forbidden"), "{what}");
            assert!(
                message.contains(&format!("the {scope} scope")),
                "{what}: {message}"
            );
        };
        for password in ["fresh", "stale"] {
            if password == "stale" {
                age_sessions(&ts).await;
            }
            for (path, body, scope) in &in_place {
                refused(
                    path,
                    body,
                    scope,
                    &format!("{path} {body} {password} [{name}]"),
                )
                .await;
            }
            for snapshot in [&files, &image] {
                refused(
                    "/api/v1/restores",
                    &overwrite(snapshot),
                    "restore:in-place",
                    &format!("overwrite {password} [{name}]"),
                )
                .await;
            }
        }
        assert_eq!(job_rows(&ts).await, 0, "[{name}]");

        for (path, body, _) in &in_place {
            let (status, code, _) = session_post(&api, path, body).await;
            assert_eq!(
                (status, code.as_str()),
                (403, "step_up_required"),
                "admin {path} [{name}]"
            );
            let (status, code, _) = session_post(&viewer, path, body).await;
            assert_eq!(
                (status, code.as_str()),
                (403, "forbidden"),
                "viewer {path} [{name}]"
            );
        }
        let (status, code, _) = session_post(&api, "/api/v1/restores", &overwrite(&image)).await;
        assert_eq!(
            (status, code.as_str()),
            (403, "step_up_required"),
            "admin replaces an image [{name}]"
        );
        assert_eq!(job_rows(&ts).await, 0, "[{name}]");
        let (status, code, message) =
            session_post(&api, "/api/v1/restores", &overwrite(&files)).await;
        assert_eq!(
            status, 201,
            "admin overwrites files [{name}]: {code} {message}"
        );
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_scopes_overwrite_needs_in_place() {
    const REFUSED: &str = "The token needs the restore:in-place scope to replace existing files.";
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let host = enrolled_host(&ts, &api, CAPS_ROOTS).await;
        let files = insert_snapshot(&ts, &host, '2', "files", "").await;
        let operator = ts.user("op", "operator").await;
        let body = |conflict: &str| {
            let mut body = restore_body(false, false);
            body["target_host_id"] = json!(host);
            body["snapshot_id"] = json!(files);
            body["conflict"] = json!(conflict);
            body
        };
        let host_only = token(&api, &["restore:host"]).await;
        let both = token(&api, &["restore:host", "restore:in-place"]).await;
        let in_place_only = token(&api, &["restore:in-place"]).await;
        let overwrite = body("overwrite_changed");

        let got = post(&host_only, &ts, "/api/v1/restores", overwrite.clone()).await;
        assert_refused(got, REFUSED, name);
        let got = post(&in_place_only, &ts, "/api/v1/restores", overwrite.clone()).await;
        assert_refused(got, NEEDS_HOST, name);
        let (status, code, message) = session_post(&operator, "/api/v1/restores", &overwrite).await;
        assert_eq!((status, code.as_str()), (403, "forbidden"), "[{name}]");
        assert_eq!(
            message,
            "Your role does not include the restore:in-place scope, needed to replace existing \
             files.",
            "[{name}]"
        );
        assert_eq!(job_rows(&ts).await, 0, "[{name}]");

        for conflict in ["skip_existing", "stop_if_not_empty"] {
            let got = post(&host_only, &ts, "/api/v1/restores", body(conflict)).await;
            assert_eq!(got.0, 201, "token {conflict} [{name}]: {got:?}");
            let got = session_post(&operator, "/api/v1/restores", &body(conflict)).await;
            assert_eq!(got.0, 201, "operator {conflict} [{name}]: {got:?}");
        }
        let got = post(&both, &ts, "/api/v1/restores", overwrite).await;
        assert_eq!(got.0, 201, "[{name}] {got:?}");
        ts.stop().await;
    }
}

async fn job_rows(ts: &TestServer) -> i64 {
    sqlx::query("SELECT COUNT(*) AS n FROM jobs")
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap()
        .get("n")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_scopes_guest_and_db_tokens_cannot_restore_files() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        for scope in [
            "restore:guest",
            "restore:guest-in-place",
            "restore:db",
            "restore:db-in-place",
        ] {
            let client = token(&api, &[scope]).await;
            for in_place in [false, true] {
                let got = post(
                    &client,
                    &ts,
                    "/api/v1/restores",
                    restore_body(in_place, false),
                )
                .await;
                assert_refused(
                    got,
                    NEEDS_WRITE,
                    &format!("{scope} in_place={in_place} [{}]", backend.name()),
                );
            }
        }
        let jobs = job_rows(&ts).await;
        assert_eq!(jobs, 0, "[{}]", backend.name());
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_scopes_files_restore_refuses_other_sources() {
    const REFUSED: &str = "This snapshot is a proxmox-vm backup and cannot be restored as files.";
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let host = enrolled_host(&ts, &api, CAPS_ROOTS).await;
        insert_snapshot(
            &ts,
            &host,
            '1',
            "proxmox-vm",
            "proxmox-vm/pve1/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        )
        .await;
        insert_snapshot(&ts, &host, '2', "files", "").await;
        let client = token(&api, &["restore:host"]).await;
        let mut body = restore_body(false, false);
        body["target_host_id"] = json!(host);

        body["snapshot_id"] = json!("1".repeat(64));
        let (status, _, message) = code_and_message(Some(&client), &ts, &api, body.clone()).await;
        assert_eq!((status, message.as_str()), (422, REFUSED), "token [{name}]");
        let (status, _, message) = code_and_message(None, &ts, &api, body.clone()).await;
        assert_eq!(
            (status, message.as_str()),
            (422, REFUSED),
            "session [{name}]"
        );
        assert_eq!(job_rows(&ts).await, 0, "[{name}]");

        body["snapshot_id"] = json!("2".repeat(64));
        let (status, _, message) = code_and_message(Some(&client), &ts, &api, body).await;
        assert!(
            status != 403 && !message.contains("cannot be restored as files"),
            "files snapshot [{name}]: {status} {message}"
        );
        ts.stop().await;
    }
}
