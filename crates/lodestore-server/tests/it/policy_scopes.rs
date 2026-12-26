use crate::common;

use common::{Api, TestServer, backends, bearer_client};
use lodestore_agent::{EnrollArgs, NetOptions};
use lodestore_server::hosts::labels::Label;
use lodestore_server::hosts::replace_labels;
use serde_json::{Value, json};
use sqlx::Row;

const DUMP: &str = "  hooks:\n    before:\n      - script: dump-db\n";
const DUMP_ARGS: &str =
    "  hooks:\n    before:\n      - script: dump-db\n        args: [\"--all\"]\n";
const AFTER_ONLY: &str = "  hooks:\n    after:\n      - script: notify\n";

fn needs(names: &str) -> String {
    format!(
        "The token needs the hooks:write scope to change hooks or the hosts they run on (policies: {names})."
    )
}

fn yaml(name: &str, repo: &str, label: &str, extra: &str) -> String {
    format!(
        "apiVersion: lodestore.io/v1alpha1\nkind: BackupPolicy\nmetadata:\n  name: {name}\n\
         spec:\n  repository: {repo}\n  selector:\n    matchLabels:\n      role: {label}\n  \
         paths:\n    - /etc\n{extra}"
    )
}

struct Session<'a> {
    api: Api,
    ts: &'a TestServer,
}

impl Session<'_> {
    async fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&Value>,
    ) -> (u16, Value) {
        let mut request = reqwest::Client::new()
            .request(method, format!("{}{path}", self.ts.rest_url()))
            .header("cookie", self.api.cookie())
            .header("x-csrf-token", &self.api.csrf);
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await.unwrap();
        (
            response.status().as_u16(),
            response.json().await.unwrap_or(Value::Null),
        )
    }

    async fn post(&self, path: &str, body: &Value) -> (u16, Value) {
        self.send(reqwest::Method::POST, path, Some(body)).await
    }

    async fn put(&self, path: &str, body: &Value) -> (u16, Value) {
        self.send(reqwest::Method::PUT, path, Some(body)).await
    }

    async fn create(&self, yaml: String) -> Value {
        let (status, body) = self
            .post("/api/v1/policies", &json!({ "yaml": yaml }))
            .await;
        assert_eq!(status, 201, "{body}");
        body
    }

    async fn enroll(&self, repo: &str, hostname: &str, role: &str) -> String {
        let labels = if role.is_empty() {
            json!([])
        } else {
            json!([{ "key": "role", "value": role }])
        };
        let token = self.api.join_token(repo, labels).await;
        lodestore_agent::enroll(EnrollArgs {
            token,
            paths: self.ts.agent_paths(hostname),
            hostname: Some(hostname.to_string()),
            net: NetOptions::default(),
        })
        .await
        .expect("enroll")
        .agent_id
    }
}

struct Token {
    client: reqwest::Client,
    base: String,
}

impl Token {
    async fn new(ts: &TestServer, scopes: &[&str]) -> Token {
        Token {
            client: bearer_client(&ts.issue_token(scopes).await),
            base: ts.rest_url(),
        }
    }

    async fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&Value>,
    ) -> (u16, Value) {
        let mut request = self.client.request(method, format!("{}{path}", self.base));
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await.unwrap();
        (
            response.status().as_u16(),
            response.json().await.unwrap_or(Value::Null),
        )
    }

    async fn post(&self, path: &str, body: &Value) -> (u16, Value) {
        self.send(reqwest::Method::POST, path, Some(body)).await
    }

    async fn put(&self, path: &str, body: &Value) -> (u16, Value) {
        self.send(reqwest::Method::PUT, path, Some(body)).await
    }
}

fn assert_refused(got: &(u16, Value), names: &str, what: &str) {
    assert_eq!(got.0, 403, "{what}: {}", got.1);
    assert_eq!(got.1["code"], "forbidden", "{what}");
    assert_eq!(got.1["message"], needs(names), "{what}");
}

fn update(yaml: String, revision: i64) -> Value {
    json!({ "yaml": yaml, "base_revision": revision })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_scopes_create_with_hooks_needs_hooks_write() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        ts.create_local_repository("main").await;
        let plain = Token::new(&ts, &["policies:read", "policies:write"]).await;
        let with = Token::new(&ts, &["policies:write", "hooks:write"]).await;
        let body = json!({ "yaml": yaml("db", "main", "db", DUMP) });
        let got = plain.post("/api/v1/policies", &body).await;
        assert_refused(&got, "db", backend.name());
        let got = with.post("/api/v1/policies", &body).await;
        assert_eq!(got.0, 201, "[{}] {}", backend.name(), got.1);
        let got = plain
            .post(
                "/api/v1/policies",
                &json!({ "yaml": yaml("plain", "main", "db", "") }),
            )
            .await;
        assert_eq!(got.0, 201, "a policy without hooks needs no scope");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_scopes_change_or_remove_hooks_needs_hooks_write() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        ts.create_local_repository("main").await;
        let session = Session {
            api: ts.api().await,
            ts: &ts,
        };
        session.create(yaml("db", "main", "db", DUMP)).await;
        let plain = Token::new(&ts, &["policies:read", "policies:write"]).await;
        let what = backend.name();

        for extra in [DUMP_ARGS, "", AFTER_ONLY] {
            let got = plain
                .put(
                    "/api/v1/policies/db",
                    &update(yaml("db", "main", "db", extra), 1),
                )
                .await;
            assert_refused(&got, "db", what);
        }

        let moved = yaml("db", "main", "db", DUMP).replace("- /etc", "- /srv");
        let got = plain.put("/api/v1/policies/db", &update(moved, 1)).await;
        assert_eq!(got.0, 200, "[{what}] unchanged hooks: {}", got.1);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_scopes_session_unrestricted() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        ts.create_local_repository("main").await;
        let session = Session {
            api: ts.api().await,
            ts: &ts,
        };
        session.create(yaml("db", "main", "db", DUMP)).await;
        let (status, body) = session
            .put(
                "/api/v1/policies/db",
                &update(yaml("db", "main", "db", DUMP_ARGS), 1),
            )
            .await;
        assert_eq!(status, 200, "[{}] {body}", backend.name());
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_scopes_selector_widening_needs_hooks_write() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let repo = ts.create_local_repository("main").await;
        let session = Session {
            api: ts.api().await,
            ts: &ts,
        };
        session.enroll(&repo, "db-1", "db").await;
        session.enroll(&repo, "web-1", "web").await;
        session.create(yaml("db", "main", "db", DUMP)).await;
        let plain = Token::new(&ts, &["policies:read", "policies:write"]).await;
        let what = backend.name();

        let got = plain
            .put(
                "/api/v1/policies/db",
                &update(yaml("db", "main", "web", DUMP), 1),
            )
            .await;
        assert_refused(&got, "db", what);

        let narrowed =
            yaml("db", "main", "db", DUMP).replace("role: db\n", "role: db\n      tier: prod\n");
        let got = plain.put("/api/v1/policies/db", &update(narrowed, 1)).await;
        assert_eq!(got.0, 200, "[{what}] narrowing: {}", got.1);
        ts.stop().await;
    }
}

fn with_selector(yaml: String, selector: &str) -> String {
    yaml.replace(
        "  selector:\n    matchLabels:\n      role: db\n",
        &format!("  selector:{selector}\n"),
    )
}

const HOSTS_A: &str = "\n    hosts: [host-a]";
const HOSTS_AB: &str = "\n    hosts: [host-a, host-b]";
const NO_HOSTS: &str = " {}";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_scopes_widening_counts_without_current_hosts() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        ts.create_local_repository("main").await;
        let session = Session {
            api: ts.api().await,
            ts: &ts,
        };
        let plain = Token::new(&ts, &["policies:read", "policies:write"]).await;
        let what = backend.name();
        let base = || yaml("db", "main", "db", DUMP);

        session.create(base()).await;
        let got = plain
            .put(
                "/api/v1/policies/db",
                &update(with_selector(base(), NO_HOSTS), 1),
            )
            .await;
        assert_refused(&got, "db", &format!("empty selector [{what}]"));
        let got = plain
            .put(
                "/api/v1/policies/db",
                &update(with_selector(base(), HOSTS_A), 1),
            )
            .await;
        assert_refused(&got, "db", &format!("labels to host list [{what}]"));
        let relabelled = base().replace("role: db\n", "role: web\n");
        let got = plain
            .put("/api/v1/policies/db", &update(relabelled, 1))
            .await;
        assert_refused(&got, "db", &format!("changed label [{what}]"));
        let dropped = base().replace("role: db\n", "tier: prod\n");
        let got = plain.put("/api/v1/policies/db", &update(dropped, 1)).await;
        assert_refused(&got, "db", &format!("removed label [{what}]"));

        let (_, stored) = session
            .send(reqwest::Method::GET, "/api/v1/policies/db", None)
            .await;
        assert_eq!(stored["revision"], 1, "[{what}] nothing was written");

        let narrowed = base().replace("role: db\n", "role: db\n      tier: prod\n");
        let got = plain.put("/api/v1/policies/db", &update(narrowed, 1)).await;
        assert_eq!(got.0, 200, "[{what}] added label: {}", got.1);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_scopes_host_list_changes() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        ts.create_local_repository("main").await;
        let session = Session {
            api: ts.api().await,
            ts: &ts,
        };
        let plain = Token::new(&ts, &["policies:read", "policies:write"]).await;
        let what = backend.name();
        let listed = |hosts: &str| with_selector(yaml("db", "main", "db", DUMP), hosts);

        session.create(listed(HOSTS_AB)).await;
        let got = plain
            .put("/api/v1/policies/db", &update(listed(NO_HOSTS), 1))
            .await;
        assert_refused(&got, "db", &format!("list to everything [{what}]"));
        let got = plain
            .put(
                "/api/v1/policies/db",
                &update(listed("\n    hosts: [host-a, host-b, host-c]"), 1),
            )
            .await;
        assert_refused(&got, "db", &format!("unenrolled host id [{what}]"));
        let got = plain
            .put("/api/v1/policies/db", &update(listed(HOSTS_A), 1))
            .await;
        assert_eq!(got.0, 200, "[{what}] fewer hosts: {}", got.1);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_scopes_move_to_empty_repository_needs_hooks_write() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        ts.create_local_repository("main").await;
        ts.create_local_repository("empty").await;
        let session = Session {
            api: ts.api().await,
            ts: &ts,
        };
        session.create(yaml("db", "main", "db", DUMP)).await;
        let plain = Token::new(&ts, &["policies:read", "policies:write"]).await;

        let got = plain
            .put(
                "/api/v1/policies/db",
                &update(yaml("db", "empty", "db", DUMP), 1),
            )
            .await;
        assert_refused(&got, "db", backend.name());
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_scopes_apply_widening_without_current_hosts() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        ts.create_local_repository("main").await;
        let session = Session {
            api: ts.api().await,
            ts: &ts,
        };
        session.create(yaml("db", "main", "db", DUMP)).await;
        let plain = Token::new(&ts, &["policies:read", "policies:write"]).await;
        let widened = with_selector(yaml("db", "main", "db", DUMP), NO_HOSTS);
        for dry_run in [true, false] {
            let got = plain
                .post(
                    "/api/v1/policies/apply",
                    &json!({
                        "documents": [{ "source": "p.yaml", "yaml": widened }],
                        "adopt": true,
                        "dry_run": dry_run,
                    }),
                )
                .await;
            assert_refused(
                &got,
                "db",
                &format!("dry_run={dry_run} [{}]", backend.name()),
            );
        }
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_scopes_stale_revision_conflicts_before_gates() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        ts.create_local_repository("main").await;
        let session = Session {
            api: ts.api().await,
            ts: &ts,
        };
        session.create(yaml("db", "main", "db", DUMP)).await;
        let (status, _) = session
            .put(
                "/api/v1/policies/db",
                &update(
                    yaml("db", "main", "db", DUMP).replace("- /etc", "- /srv"),
                    1,
                ),
            )
            .await;
        assert_eq!(status, 200);
        let plain = Token::new(&ts, &["policies:read", "policies:write"]).await;

        let got = plain
            .put(
                "/api/v1/policies/db",
                &update(with_selector(yaml("db", "main", "db", DUMP), NO_HOSTS), 1),
            )
            .await;
        assert_eq!(got.0, 409, "[{}] {}", backend.name(), got.1);
        assert_eq!(got.1["code"], "policy_conflict");
        let (_, stored) = session
            .send(reqwest::Method::GET, "/api/v1/policies/db", None)
            .await;
        assert_eq!(stored["revision"], 2);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_scopes_repository_change_needs_hooks_write() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let main = ts.create_local_repository("main").await;
        ts.create_local_repository("other").await;
        let session = Session {
            api: ts.api().await,
            ts: &ts,
        };
        session.enroll(&main, "db-1", "db").await;
        session.create(yaml("db", "other", "db", DUMP)).await;
        let plain = Token::new(&ts, &["policies:read", "policies:write"]).await;

        let got = plain
            .put(
                "/api/v1/policies/db",
                &update(yaml("db", "main", "db", DUMP), 1),
            )
            .await;
        assert_refused(&got, "db", backend.name());
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_scopes_apply_dry_run_names_policies() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        ts.create_local_repository("main").await;
        let session = Session {
            api: ts.api().await,
            ts: &ts,
        };
        for name in ["b", "a", "c"] {
            session.create(yaml(name, "main", "db", DUMP)).await;
        }
        let plain = Token::new(&ts, &["policies:read", "policies:write"]).await;
        let docs = [
            yaml("a", "main", "db", DUMP_ARGS),
            yaml("b", "main", "db", ""),
            yaml("c", "main", "db", DUMP),
        ]
        .join("---\n");
        let body = |dry_run: bool| {
            json!({
                "documents": [{ "source": "p.yaml", "yaml": docs }],
                "adopt": true,
                "dry_run": dry_run,
            })
        };
        for dry_run in [true, false] {
            let got = plain.post("/api/v1/policies/apply", &body(dry_run)).await;
            assert_refused(
                &got,
                "a, b",
                &format!("dry_run={dry_run} [{}]", backend.name()),
            );
        }
        let (_, stored) = session
            .send(reqwest::Method::GET, "/api/v1/policies/a", None)
            .await;
        assert_eq!(
            stored["policy"]["spec"]["hooks"]["before"][0].get("args"),
            None
        );
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_scopes_delete_policy_with_hooks_allowed() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        ts.create_local_repository("main").await;
        let session = Session {
            api: ts.api().await,
            ts: &ts,
        };
        session.create(yaml("db", "main", "db", DUMP)).await;
        session.create(yaml("web", "main", "web", "")).await;
        let plain = Token::new(&ts, &["policies:read", "policies:write"]).await;
        let what = backend.name();

        let (status, body) = plain
            .send(reqwest::Method::DELETE, "/api/v1/policies/db", None)
            .await;
        assert_eq!(status, 204, "[{what}] {body}");

        let hooked = Token::new(&ts, &["policies:read", "policies:write", "hooks:write"]).await;
        let apply = json!({
            "documents": [{ "source": "p.yaml", "yaml": yaml("kept", "main", "db", DUMP) }],
        });
        let got = hooked.post("/api/v1/policies/apply", &apply).await;
        assert_eq!(got.0, 200, "[{what}] {}", got.1);
        let prune = json!({
            "documents": [{ "source": "p.yaml", "yaml": yaml("other", "main", "db", "") }],
            "prune": true,
        });
        let got = plain.post("/api/v1/policies/apply", &prune).await;
        assert_eq!(got.0, 200, "[{what}] prune a hooked policy: {}", got.1);
        let removed = got.1["changes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["action"] == "delete" && c["name"] == "kept");
        assert!(removed, "{}", got.1);
        ts.stop().await;
    }
}

fn role(value: &str) -> Value {
    json!({ "labels": [{ "key": "role", "value": value }] })
}

async fn labels_of(session: &Session<'_>, id: &str) -> Value {
    let (_, host) = session
        .send(reqwest::Method::GET, &format!("/api/v1/hosts/{id}"), None)
        .await;
    host["labels"].clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_scopes_labels_widening_needs_hooks_write() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let repo = ts.create_local_repository("main").await;
        let session = Session {
            api: ts.api().await,
            ts: &ts,
        };
        let id = session.enroll(&repo, "web-1", "web").await;
        session.create(yaml("db", "main", "db", DUMP)).await;
        let path = format!("/api/v1/hosts/{id}/labels");
        let what = backend.name();

        let plain = Token::new(&ts, &["hosts:read", "hosts:write"]).await;
        let got = plain.put(&path, &role("db")).await;
        assert_refused(&got, "db", what);
        assert_eq!(labels_of(&session, &id).await, role("web")["labels"]);

        let with = Token::new(&ts, &["hosts:read", "hosts:write", "hooks:write"]).await;
        let got = with.put(&path, &role("db")).await;
        assert_eq!(got.0, 200, "[{what}] {}", got.1);

        let (status, body) = session.put(&path, &role("web")).await;
        assert_eq!(status, 200, "[{what}] session: {body}");
        let (status, body) = session.put(&path, &role("db")).await;
        assert_eq!(status, 200, "[{what}] session: {body}");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_scopes_labels_write_is_compare_and_set() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let repo = ts.create_local_repository("main").await;
        let session = Session {
            api: ts.api().await,
            ts: &ts,
        };
        let id = session.enroll(&repo, "web-1", "web").await;
        let what = backend.name();
        let label = |value: &str| {
            vec![Label {
                key: "role".into(),
                value: value.into(),
            }]
        };
        let stored = |value: &str| serde_json::to_string(&label(value)).unwrap();

        let stale = replace_labels(ts.state(), &id, &stored("old"), &label("db")).await;
        assert!(!stale.unwrap(), "[{what}] a stale write must not land");
        assert_eq!(labels_of(&session, &id).await, role("web")["labels"]);

        let fresh = replace_labels(ts.state(), &id, &stored("web"), &label("db")).await;
        assert!(fresh.unwrap(), "[{what}]");
        assert_eq!(labels_of(&session, &id).await, role("db")["labels"]);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_scopes_labels_not_widening_allowed() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let repo = ts.create_local_repository("main").await;
        let session = Session {
            api: ts.api().await,
            ts: &ts,
        };
        let id = session.enroll(&repo, "db-1", "db").await;
        session.create(yaml("db", "main", "db", DUMP)).await;
        session.create(yaml("web", "main", "web", "")).await;
        let path = format!("/api/v1/hosts/{id}/labels");
        let plain = Token::new(&ts, &["hosts:read", "hosts:write"]).await;
        let what = backend.name();

        let got = plain.put(&path, &role("web")).await;
        assert_eq!(got.0, 200, "[{what}] to a policy without hooks: {}", got.1);
        let got = plain.put(&path, &json!({ "labels": [] })).await;
        assert_eq!(got.0, 200, "[{what}] dropping labels: {}", got.1);
        ts.stop().await;
    }
}

const KEEP_THREE: &str = "  retention:\n    keepLast: 3\n";

async fn age_sessions(ts: &TestServer) {
    sqlx::query("UPDATE sessions SET authenticated_at = $1")
        .bind(lodestore_server::db::now_ms() - 16 * 60_000)
        .execute(&ts.state().db.pool)
        .await
        .unwrap();
}

async fn step_up(session: &Session<'_>) {
    let (status, body) = session
        .post(
            "/api/v1/auth/step-up",
            &json!({ "password": common::ADMIN_PASSWORD }),
        )
        .await;
    assert_eq!(status, 204, "{body}");
}

fn assert_step_up(got: &(u16, Value), what: &str) {
    assert_eq!(got.0, 403, "{what}: {}", got.1);
    assert_eq!(got.1["code"], "step_up_required", "{what}");
}

async fn policy_rows(ts: &TestServer) -> i64 {
    sqlx::query("SELECT COUNT(*) AS n FROM policies")
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap()
        .get("n")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_up_policies_hooks_retention_and_apply() {
    for backend in backends() {
        let what = backend.name();
        let ts = TestServer::start(&backend).await;
        ts.create_local_repository("main").await;
        let session = Session {
            api: ts.api().await,
            ts: &ts,
        };
        session.create(yaml("plain", "main", "db", "")).await;
        let strong = Token::new(
            &ts,
            &[
                "policies:read",
                "policies:write",
                "hooks:write",
                "snapshots:delete",
            ],
        )
        .await;
        age_sessions(&ts).await;
        let rows = policy_rows(&ts).await;

        let hooked = json!({ "yaml": yaml("db", "main", "db", DUMP) });
        let got = session.post("/api/v1/policies", &hooked).await;
        assert_step_up(&got, &format!("create with hooks [{what}]"));
        let kept = json!({ "yaml": yaml("kept", "main", "db", KEEP_THREE) });
        let got = session.post("/api/v1/policies", &kept).await;
        assert_step_up(&got, &format!("create with retention [{what}]"));
        let got = session
            .put(
                "/api/v1/policies/plain",
                &update(yaml("plain", "main", "db", KEEP_THREE), 1),
            )
            .await;
        assert_step_up(&got, &format!("update retention [{what}]"));
        let got = session
            .put(
                "/api/v1/policies/plain",
                &update(yaml("plain", "main", "db", DUMP), 1),
            )
            .await;
        assert_step_up(&got, &format!("update hooks [{what}]"));
        for dry_run in [true, false] {
            let got = session
                .post(
                    "/api/v1/policies/apply",
                    &json!({
                        "documents": [{ "source": "p.yaml", "yaml": yaml("db", "main", "db", DUMP) }],
                        "adopt": true,
                        "dry_run": dry_run,
                    }),
                )
                .await;
            assert_step_up(&got, &format!("apply dry_run={dry_run} [{what}]"));
        }
        assert_eq!(policy_rows(&ts).await, rows, "[{what}] nothing changed");
        let (_, current) = session
            .send(reqwest::Method::GET, "/api/v1/policies/plain", None)
            .await;
        assert_eq!(current["revision"], 1, "[{what}]");

        let moved = yaml("plain", "main", "db", "").replace("- /etc", "- /srv");
        let got = session
            .put("/api/v1/policies/plain", &update(moved, 1))
            .await;
        assert_eq!(got.0, 200, "[{what}] no hooks or retention: {}", got.1);
        let got = session
            .post(
                "/api/v1/policies",
                &json!({ "yaml": yaml("other", "main", "db", "") }),
            )
            .await;
        assert_eq!(got.0, 201, "[{what}] {}", got.1);

        let got = strong.post("/api/v1/policies", &hooked).await;
        assert_eq!(got.0, 201, "[{what}] token needs no step-up: {}", got.1);
        let got = strong
            .put(
                "/api/v1/policies/other",
                &update(yaml("other", "main", "db", KEEP_THREE), 1),
            )
            .await;
        assert_eq!(got.0, 200, "[{what}] token: {}", got.1);

        step_up(&session).await;
        let got = session.post("/api/v1/policies", &kept).await;
        assert_eq!(got.0, 201, "[{what}] after step-up: {}", got.1);
        let hooked_plain = yaml("plain", "main", "db", DUMP).replace("- /etc", "- /srv");
        let got = session
            .put("/api/v1/policies/plain", &update(hooked_plain, 2))
            .await;
        assert_eq!(got.0, 200, "[{what}] after step-up: {}", got.1);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_up_content_and_delete_of_a_retention_policy() {
    for backend in backends() {
        let what = backend.name();
        let ts = TestServer::start(&backend).await;
        ts.create_local_repository("main").await;
        ts.create_local_repository("other").await;
        let session = Session {
            api: ts.api().await,
            ts: &ts,
        };
        session.create(yaml("kept", "main", "db", KEEP_THREE)).await;
        let managed = |prune: bool, dry_run: bool, docs: &[String]| {
            json!({
                "documents": docs
                    .iter()
                    .map(|y| json!({ "source": "p.yaml", "yaml": y }))
                    .collect::<Vec<_>>(),
                "prune": prune,
                "dry_run": dry_run,
            })
        };
        let ps = yaml("ps", "main", "db", "");
        let got = session
            .post(
                "/api/v1/policies/apply",
                &managed(
                    false,
                    false,
                    &[yaml("pk", "main", "db", KEEP_THREE), ps.clone()],
                ),
            )
            .await;
        assert_eq!(got.0, 200, "[{what}] {}", got.1);
        age_sessions(&ts).await;
        let rows = policy_rows(&ts).await;

        let moved = yaml("kept", "main", "db", KEEP_THREE).replace("- /etc", "- /srv");
        let got = session
            .put("/api/v1/policies/kept", &update(moved.clone(), 1))
            .await;
        assert_step_up(&got, &format!("update paths [{what}]"));
        let got = session
            .put(
                "/api/v1/policies/kept",
                &update(yaml("kept", "other", "db", KEEP_THREE), 1),
            )
            .await;
        assert_step_up(&got, &format!("update repository [{what}]"));
        let got = session
            .post(
                "/api/v1/policies/apply",
                &json!({
                    "documents": [{ "source": "p.yaml", "yaml": moved }],
                    "adopt": true,
                    "dry_run": true,
                }),
            )
            .await;
        assert_step_up(&got, &format!("apply paths dry run [{what}]"));
        let got = session
            .send(reqwest::Method::DELETE, "/api/v1/policies/kept", None)
            .await;
        assert_step_up(&got, &format!("delete [{what}]"));
        let got = session
            .post(
                "/api/v1/policies/apply",
                &managed(true, true, std::slice::from_ref(&ps)),
            )
            .await;
        assert_step_up(&got, &format!("prune dry run [{what}]"));
        assert_eq!(policy_rows(&ts).await, rows, "[{what}] nothing changed");
        let (_, current) = session
            .send(reqwest::Method::GET, "/api/v1/policies/kept", None)
            .await;
        assert_eq!(current["revision"], 1, "[{what}]");

        step_up(&session).await;
        let got = session
            .put("/api/v1/policies/kept", &update(moved, 1))
            .await;
        assert_eq!(got.0, 200, "[{what}] after step-up: {}", got.1);
        let got = session
            .send(reqwest::Method::DELETE, "/api/v1/policies/kept", None)
            .await;
        assert_eq!(got.0, 204, "[{what}] after step-up: {}", got.1);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step_up_labels_that_gain_hooks() {
    for backend in backends() {
        let what = backend.name();
        let ts = TestServer::start(&backend).await;
        let repo = ts.create_local_repository("main").await;
        let session = Session {
            api: ts.api().await,
            ts: &ts,
        };
        let id = session.enroll(&repo, "web-1", "web").await;
        session.create(yaml("db", "main", "db", DUMP)).await;
        let path = format!("/api/v1/hosts/{id}/labels");
        let strong = Token::new(&ts, &["hosts:read", "hosts:write", "hooks:write"]).await;
        age_sessions(&ts).await;

        let got = session.put(&path, &role("db")).await;
        assert_step_up(&got, what);
        assert_eq!(labels_of(&session, &id).await, role("web")["labels"]);
        let (status, body) = session.put(&path, &role("cache")).await;
        assert_eq!(status, 200, "[{what}] no hooks gained: {body}");

        let got = strong.put(&path, &role("db")).await;
        assert_eq!(got.0, 200, "[{what}] token: {}", got.1);
        let got = strong.put(&path, &role("web")).await;
        assert_eq!(got.0, 200, "[{what}] token: {}", got.1);

        step_up(&session).await;
        let (status, body) = session.put(&path, &role("db")).await;
        assert_eq!(status, 200, "[{what}] after step-up: {body}");
        ts.stop().await;
    }
}

const CONTENT_REFUSED: &str = "The token needs the snapshots:delete scope to change what or where a policy with retention backs up.";
const VM_SOURCE: &str = "  source:\n    type: proxmox-vm\n    vmids: [101]\n";
const VM_102_SOURCE: &str = "  source:\n    type: proxmox-vm\n    vmids: [102]\n";

fn sourced(name: &str, extra: &str) -> String {
    format!(
        "apiVersion: lodestore.io/v1alpha2\nkind: BackupPolicy\nmetadata:\n  name: {name}\n\
         spec:\n  repository: main\n  selector:\n    matchLabels:\n      role: db\n{extra}"
    )
}

fn apply_body(yaml: &str, dry_run: bool) -> Value {
    json!({
        "documents": [{ "source": "p.yaml", "yaml": yaml }],
        "adopt": true,
        "dry_run": dry_run,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_scopes_non_files_source_keeps_the_retention_gate() {
    for backend in backends() {
        let what = backend.name();
        let ts = TestServer::start(&backend).await;
        ts.create_local_repository("main").await;
        let session = Session {
            api: ts.api().await,
            ts: &ts,
        };
        let plain = Token::new(&ts, &["policies:read", "policies:write"]).await;
        let strong = Token::new(
            &ts,
            &["policies:read", "policies:write", "snapshots:delete"],
        )
        .await;
        let first = sourced("vm", &format!("{VM_SOURCE}{KEEP_THREE}"));
        let got = plain
            .post("/api/v1/policies", &json!({ "yaml": first }))
            .await;
        assert_eq!(got.0, 403, "[{what}] retention needs the scope: {}", got.1);
        let (status, body) = session
            .post("/api/v1/policies", &json!({ "yaml": first }))
            .await;
        assert_eq!(status, 201, "[{what}] create: {body}");

        let moved = sourced("vm", &format!("{VM_102_SOURCE}{KEEP_THREE}"));
        let got = plain
            .put("/api/v1/policies/vm", &update(moved.clone(), 1))
            .await;
        assert_eq!(got.0, 403, "[{what}] {}", got.1);
        assert_eq!(got.1["message"], CONTENT_REFUSED, "[{what}]");
        let (_, current) = session
            .send(reqwest::Method::GET, "/api/v1/policies/vm", None)
            .await;
        assert_eq!(current["revision"], 1, "[{what}] unchanged");

        let got = strong.put("/api/v1/policies/vm", &update(moved, 1)).await;
        assert_eq!(got.0, 200, "[{what}] {}", got.1);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_scopes_source_change_needs_snapshots_delete() {
    for backend in backends() {
        let what = backend.name();
        let ts = TestServer::start(&backend).await;
        ts.create_local_repository("main").await;
        let session = Session {
            api: ts.api().await,
            ts: &ts,
        };
        session.create(yaml("kept", "main", "db", KEEP_THREE)).await;
        let plain = Token::new(&ts, &["policies:read", "policies:write"]).await;
        let strong = Token::new(
            &ts,
            &["policies:read", "policies:write", "snapshots:delete"],
        )
        .await;
        let refused = |got: &(u16, Value), what: &str| {
            assert_eq!(got.0, 403, "{what}: {}", got.1);
            assert_eq!(got.1["message"], CONTENT_REFUSED, "{what}");
        };
        let sourced_vm = sourced("kept", &format!("{VM_SOURCE}{KEEP_THREE}"));

        let got = plain
            .put("/api/v1/policies/kept", &update(sourced_vm.clone(), 1))
            .await;
        refused(&got, &format!("update [{what}]"));
        for dry_run in [true, false] {
            let got = plain
                .post("/api/v1/policies/apply", &apply_body(&sourced_vm, dry_run))
                .await;
            refused(&got, &format!("apply dry_run={dry_run} [{what}]"));
        }
        let (_, current) = session
            .send(reqwest::Method::GET, "/api/v1/policies/kept", None)
            .await;
        assert_eq!(current["revision"], 1, "[{what}] unchanged");

        let files = yaml("kept", "main", "db", KEEP_THREE)
            .replace("v1alpha1", "v1alpha2")
            .replace("  retention:", "  source:\n    type: files\n  retention:");
        let got = plain.put("/api/v1/policies/kept", &update(files, 1)).await;
        assert_eq!(got.0, 200, "[{what}] files is no change: {}", got.1);

        let got = strong
            .put("/api/v1/policies/kept", &update(sourced_vm.clone(), 2))
            .await;
        assert_eq!(got.0, 200, "[{what}] {}", got.1);
        ts.stop().await;
    }
}

const DAILY_CRON: &str = "  schedule:\n    cron: \"0 3 * * *\"\n";

/// Every policy and its revision, and how many jobs exist.
async fn state_of(ts: &TestServer) -> (Vec<(String, i64)>, i64) {
    let policies = sqlx::query("SELECT name, revision FROM policies ORDER BY name")
        .fetch_all(&ts.state().db.pool)
        .await
        .unwrap()
        .iter()
        .map(|row| (row.get("name"), row.get("revision")))
        .collect();
    let jobs = sqlx::query("SELECT COUNT(*) AS n FROM jobs")
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap()
        .get("n");
    (policies, jobs)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operator_meets_every_second_check() {
    const DELETE: &str = "snapshots:delete";
    const HOOKS: &str = "hooks:write";
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        ts.create_local_repository("main").await;
        ts.create_local_repository("other").await;
        let admin = Session {
            api: ts.api().await,
            ts: &ts,
        };
        let operator = Session {
            api: ts.user("op", "operator").await,
            ts: &ts,
        };

        let retained = format!("{DAILY_CRON}{KEEP_THREE}");
        let kept = |extra: &str| yaml("kept", "main", "db", extra);
        admin.create(kept(&retained)).await;
        admin.create(yaml("plain", "main", "db", "")).await;
        admin.create(yaml("hooked", "main", "db", DUMP)).await;
        let apply = |documents: &[String], prune: bool, dry_run: bool| {
            json!({
                "documents": documents
                    .iter()
                    .map(|y| json!({ "source": "p.yaml", "yaml": y }))
                    .collect::<Vec<_>>(),
                "adopt": true,
                "prune": prune,
                "dry_run": dry_run,
            })
        };
        let managed_plain = yaml("ps", "main", "db", "");
        let managed = [yaml("pk", "main", "db", KEEP_THREE), managed_plain.clone()];
        let (status, body) = admin
            .post("/api/v1/policies/apply", &apply(&managed, false, false))
            .await;
        assert_eq!(status, 200, "{body}");

        let five = format!("{DAILY_CRON}  retention:\n    keepLast: 5\n");
        let edits = [
            ("plain", yaml("plain", "main", "db", KEEP_THREE), DELETE),
            ("kept", kept(&five), DELETE),
            ("kept", kept(DAILY_CRON), DELETE),
            ("kept", kept(&retained.replace("0 3", "30 4")), DELETE),
            (
                "kept",
                kept(&format!(
                    "{DAILY_CRON}    timezone: Europe/Kyiv\n{KEEP_THREE}"
                )),
                DELETE,
            ),
            (
                "kept",
                kept(&format!("{DAILY_CRON}    jitter: 1h\n{KEEP_THREE}")),
                DELETE,
            ),
            ("kept", kept(&retained).replace("- /etc", "- /srv"), DELETE),
            (
                "kept",
                kept(&format!("  exclude: [\"*.log\"]\n{retained}")),
                DELETE,
            ),
            ("kept", yaml("kept", "other", "db", &retained), DELETE),
            ("plain", yaml("plain", "main", "db", DUMP), HOOKS),
            ("hooked", yaml("hooked", "main", "db", DUMP_ARGS), HOOKS),
            ("hooked", yaml("hooked", "main", "web", DUMP), HOOKS),
        ];
        let creates = [
            (yaml("fresh", "main", "db", KEEP_THREE), DELETE),
            (yaml("fresh", "main", "db", DUMP), HOOKS),
        ];

        let post = reqwest::Method::POST;
        let mut rows = Vec::new();
        for (policy, document, scope) in &edits {
            rows.push((
                reqwest::Method::PUT,
                format!("/api/v1/policies/{policy}"),
                Some(update(document.clone(), 1)),
                *scope,
            ));
        }
        for (document, scope) in &creates {
            rows.push((
                post.clone(),
                "/api/v1/policies".to_string(),
                Some(json!({ "yaml": document })),
                *scope,
            ));
        }
        for dry_run in [true, false] {
            let documents = edits
                .iter()
                .map(|(_, document, scope)| (document, *scope))
                .chain(creates.iter().map(|(document, scope)| (document, *scope)));
            for (document, scope) in documents {
                rows.push((
                    post.clone(),
                    "/api/v1/policies/apply".to_string(),
                    Some(apply(std::slice::from_ref(document), false, dry_run)),
                    scope,
                ));
            }
            rows.push((
                post.clone(),
                "/api/v1/policies/apply".to_string(),
                Some(apply(std::slice::from_ref(&managed_plain), true, dry_run)),
                DELETE,
            ));
        }
        rows.push((
            reqwest::Method::DELETE,
            "/api/v1/policies/kept".to_string(),
            None,
            DELETE,
        ));

        let before = state_of(&ts).await;
        for password in ["fresh", "stale"] {
            if password == "stale" {
                age_sessions(&ts).await;
            }
            for (method, path, body, scope) in &rows {
                let what = format!("{method} {path} {body:?} {password} [{name}]");
                let (status, answer) = operator.send(method.clone(), path, body.as_ref()).await;
                assert_eq!(status, 403, "{what}: {answer}");
                assert_eq!(answer["code"], "forbidden", "{what}: {answer}");
                let message = answer["message"].as_str().unwrap();
                assert!(
                    message.contains(&format!("the {scope} scope")),
                    "{what}: {message}"
                );
                assert_eq!(state_of(&ts).await, before, "{what}");
            }
        }

        step_up(&operator).await;
        let own = yaml("own", "main", "db", "");
        operator.create(own.clone()).await;
        let got = operator
            .put(
                "/api/v1/policies/own",
                &update(own.replace("- /etc", "- /srv"), 1),
            )
            .await;
        assert_eq!(got.0, 200, "[{name}] {}", got.1);
        let got = operator
            .send(reqwest::Method::DELETE, "/api/v1/policies/own", None)
            .await;
        assert_eq!(got.0, 204, "[{name}] {}", got.1);
        ts.stop().await;
    }
}
