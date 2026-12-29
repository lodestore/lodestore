//! The audit log over real HTTP.

use std::collections::BTreeSet;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use axum::http::StatusCode;
use data_encoding::HEXLOWER;
use lodestore_format::audit::{Actor, ActorKind, Envelope, GENESIS, Object, Outcome, record_hash};
use lodestore_server::audit::{self, Class, Entry, budget, log, refusals, worker};
use lodestore_server::auth::access::{Right, Table};
use lodestore_server::auth::tokens::Scope;
use lodestore_server::config::Config;
use lodestore_server::db::{Db, Dialect, now_ms};
use reqwest::Method;
use serde_json::{Value, json};
use sqlx::Row;
use tokio::io::AsyncWriteExt;
use tokio_util::sync::CancellationToken;

use crate::common::{
    ADMIN_PASSWORD, Api, TestServer, Visitor, backends, bearer_client, capture_logs, seed_agent,
    seed_backup_job, setup_lines, setup_token, wait_until,
};

const RECORDS: &str = "/api/v1/audit/records";

async fn records(api: &Api) -> Value {
    let response = api.get(RECORDS).await;
    assert_eq!(response.status(), 200);
    response.json().await.expect("a page of records")
}

async fn admin_id(ts: &TestServer) -> String {
    sqlx::query_scalar("SELECT id FROM admin_users WHERE username = 'admin'")
        .fetch_one(&ts.state().db.pool)
        .await
        .expect("the administrator")
}

/// The newest record of `action`.
async fn newest(api: &Api, action: &str) -> Value {
    let page = records(api).await;
    let items = page["items"].as_array().unwrap().iter();
    let found = items.into_iter().find(|item| item["action"] == action);
    found.cloned().unwrap_or(Value::Null)
}

/// `bob`, an operator, and the request that makes him a viewer.
async fn change_bob(api: &Api) -> reqwest::Response {
    api.put("/api/v1/users/user-bob/role", &json!({ "role": "viewer" }))
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_change_is_recorded() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        ts.user("bob", "operator").await;
        // The sign-ins and the first administrator are recorded already.
        let base = count_records(&ts).await;
        assert_eq!(change_bob(&api).await.status(), 204, "[{name}]");

        let page = records(&api).await;
        assert_eq!(page["total"], base + 1, "[{name}] {page}");
        assert!(page["started_at"].as_i64().unwrap() > 0, "[{name}]");
        let item = &page["items"][0];
        assert_eq!(item["action"], "user.change_role", "[{name}]");
        assert_eq!(
            item["actor"],
            json!({
                "kind": "user", "id": admin_id(&ts).await, "name": "admin",
                "role": "admin", "owner": null, "exists": true,
            }),
            "[{name}]"
        );
        let bob = json!({ "kind": "user", "id": "user-bob", "name": "bob", "exists": true });
        assert_eq!(item["object"], bob, "[{name}]");
        assert_eq!(
            item["changes"],
            json!([{ "field": "role", "was": "operator", "now": "viewer" }]),
            "[{name}]"
        );
        assert_eq!(item["outcome"], "done", "[{name}]");
        assert_eq!(item["address"], "127.0.0.1", "[{name}]");
        assert_chain(&ts, base as usize + 2).await;

        let rows = sqlx::query(
            "SELECT seq, kind, of_seq, outcome, outcome_seq FROM audit_events WHERE seq > $1 \
             ORDER BY seq",
        )
        .bind(base)
        .fetch_all(&ts.state().db.pool)
        .await
        .unwrap();
        let rows: Vec<(i64, String, i64, String, i64)> = rows
            .iter()
            .map(|row| {
                (
                    row.get("seq"),
                    row.get("kind"),
                    row.get("of_seq"),
                    row.get("outcome"),
                    row.get("outcome_seq"),
                )
            })
            .collect();
        assert_eq!(
            rows,
            [
                (base + 1, "event".into(), 0, "done".into(), base + 2),
                (base + 2, "outcome".into(), base + 1, "done".into(), 0),
            ],
            "[{name}]"
        );

        // The record keeps the name of a user who is gone.
        let deleted = api.delete("/api/v1/users/user-bob").await;
        assert_eq!(deleted.status(), 204, "[{name}]");
        let item = newest(&api, "user.change_role").await;
        assert_eq!(item["object"]["name"], "bob", "[{name}]");
        assert_eq!(item["object"]["exists"], false, "[{name}]");
        ts.stop().await;
    }
}

async fn read_with(ts: &TestServer, token: &str) -> u16 {
    let url = format!("{}{RECORDS}", ts.rest_url());
    let response = bearer_client(token).get(url).send().await.unwrap();
    response.status().as_u16()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn records_need_audit_read() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        assert_eq!(ts.api().await.get(RECORDS).await.status(), 200, "[{name}]");
        for role in ["operator", "viewer"] {
            let user = ts.user(role, role).await;
            assert_eq!(user.get(RECORDS).await.status(), 403, "[{name}] {role}");
        }
        let token = ts.issue_token(&["hosts:read"]).await;
        assert_eq!(read_with(&ts, &token).await, 403, "[{name}]");
        let anonymous = reqwest::get(format!("{}{RECORDS}", ts.rest_url()))
            .await
            .unwrap();
        assert_eq!(anonymous.status(), 401, "[{name}]");
        ts.stop().await;

        let demo = TestServer::start_with(&backend, |config| config.demo_mode = true).await;
        let visitor = Visitor::demo(&demo).await;
        assert_eq!(visitor.get(RECORDS).await.status, 403, "[{name}]");
        demo.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_token_with_audit_read_reads_records() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let request = json!({ "name": "siem", "scopes": ["audit:read"], "expires_in_days": null });
        let carol = ts.user("carol", "admin").await;
        let issued = carol.post("/api/v1/tokens", &request).await;
        assert_eq!(issued.status(), 201, "[{name}]");
        let issued: Value = issued.json().await.unwrap();
        let token = issued["token"].as_str().unwrap();
        assert_eq!(read_with(&ts, token).await, 200, "[{name}]");

        let operator = ts.user("oscar", "operator").await;
        let refused = operator.post("/api/v1/tokens", &request).await;
        assert_eq!(refused.status(), 403, "[{name}]");

        // The role of the owner is read at every request.
        ts.set_role("carol", "operator").await;
        assert_eq!(read_with(&ts, token).await, 403, "[{name}]");

        // A token issued before the scope existed holds every other one.
        let old = ts.issue_token(&["hosts:read"]).await;
        let others: Vec<&str> = Scope::ALL
            .iter()
            .filter(|&&scope| scope != Scope::AuditRead)
            .map(|scope| scope.as_str())
            .collect();
        sqlx::query("UPDATE api_tokens SET scopes_json = $1 WHERE name = 'test'")
            .bind(serde_json::to_string(&others).unwrap())
            .execute(&ts.state().db.pool)
            .await
            .unwrap();
        assert_eq!(read_with(&ts, &old).await, 403, "[{name}]");
        ts.stop().await;
    }
}

/// Every record names the hash of the one before it, with no gap, up to the head.
async fn assert_chain(ts: &TestServer, records: usize) {
    let pool = &ts.state().db.pool;
    let rows = sqlx::query("SELECT seq, hash, body FROM audit_events ORDER BY seq")
        .fetch_all(pool)
        .await
        .unwrap();
    assert_eq!(rows.len(), records);
    let mut prev = GENESIS.to_string();
    for (seq, row) in (1..).zip(&rows) {
        let body: String = row.get("body");
        let envelope = Envelope::parse(&body).unwrap();
        assert_eq!((row.get::<i64, _>("seq"), envelope.seq), (seq as i64, seq));
        assert_eq!(envelope.prev, prev, "record {seq}");
        prev = HEXLOWER.encode(&record_hash(body.as_bytes()));
        assert_eq!(row.get::<String, _>("hash"), prev, "record {seq}");
    }
    let head = sqlx::query("SELECT seq, hash FROM audit_head")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(head.get::<i64, _>("seq"), records as i64);
    assert_eq!(head.get::<String, _>("hash"), prev);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_writes_keep_the_chain() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        // Two pools on one database, as two server processes have.
        let mut other = ts.state().clone();
        other.db = Db::connect(ts.config.database_url.expose()).await.unwrap();
        let base = count_records(&ts).await;
        let writes: Vec<_> = (0..64)
            .map(|n| {
                let state = if n % 2 == 0 {
                    ts.state().clone()
                } else {
                    other.clone()
                };
                tokio::spawn(async move {
                    let entry = Entry {
                        action: "test.write".into(),
                        ..Entry::default()
                    };
                    log::write(&state, entry).await
                })
            })
            .collect();
        let mut numbers = Vec::new();
        for write in writes {
            numbers.push(
                write
                    .await
                    .unwrap()
                    .unwrap_or_else(|e| panic!("[{name}] {e}")),
            );
        }
        numbers.sort_unstable();
        let expected: Vec<i64> = (base + 1..=base + 64).collect();
        assert_eq!(numbers, expected, "[{name}]");
        assert_chain(&ts, base as usize + 64).await;
        other.db.pool.close().await;
        ts.stop().await;
    }
}

/// Everything about `bob` that a role change could touch.
async fn bob(ts: &TestServer) -> (String, String, String) {
    let row =
        sqlx::query("SELECT username, role, password_hash FROM admin_users WHERE id = 'user-bob'")
            .fetch_one(&ts.state().db.pool)
            .await
            .expect("bob");
    (row.get(0), row.get(1), row.get(2))
}

/// The status of an error answer, and its body.
async fn refusal(response: reqwest::Response) -> (u16, Value) {
    let status = response.status().as_u16();
    (status, response.json().await.expect("an error body"))
}

/// The answer of a role change that did not start.
fn unavailable(message: &str) -> (u16, Value) {
    let body = json!({
        "code": "audit_unavailable",
        "message": message,
        "action": "user.change_role",
    });
    (503, body)
}

const CHECK_THE_LOG: &str = "The server could not write this action to the audit log. \
    Check the server log, then try again. Scheduled backups continue.";

async fn count_records(ts: &TestServer) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
        .fetch_one(&ts.state().db.pool)
        .await
        .expect("counting records")
}

fn role_changed() -> Value {
    json!([{ "field": "role", "was": "operator", "now": "viewer" }])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_starts_without_a_record() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        ts.user("bob", "operator").await;
        let before = bob(&ts).await;

        ts.break_audit_log().await;
        let answer = refusal(change_bob(&api).await).await;
        assert_eq!(answer, unavailable(CHECK_THE_LOG), "[{name}]");
        assert_eq!(bob(&ts).await, before, "[{name}]");
        // Reading needs no record.
        assert_eq!(api.get("/api/v1/users").await.status(), 200, "[{name}]");
        ts.mend_audit_log().await;

        // SQLite's own "disk is full" cannot be provoked here; see `request`'s unit test.
        if ts.state().db.dialect == Dialect::Postgres {
            ts.refuse_audit_records("true", "53100").await;
            let full = "The server could not write this action to the audit log: the database \
                disk is full. Free up space, then try again.";
            let answer = refusal(change_bob(&api).await).await;
            assert_eq!(answer, unavailable(full), "[{name}]");
            assert_eq!(bob(&ts).await, before, "[{name}]");
            ts.accept_audit_records().await;
        }

        assert_eq!(change_bob(&api).await.status(), 204, "[{name}]");
        assert_eq!(bob(&ts).await.1, "viewer", "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_leaves_changes_nothing() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        ts.user("bob", "operator").await;

        let mut holder = ts.state().db.begin_write().await.unwrap();
        sqlx::query("UPDATE settings SET value = value WHERE key = 'users_lock'")
            .execute(&mut *holder)
            .await
            .unwrap();
        let body = json!({ "role": "viewer" }).to_string();
        let request = format!(
            "PUT /api/v1/users/user-bob/role HTTP/1.1\r\nhost: {}\r\ncookie: {}\r\n\
             x-csrf-token: {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            ts.config.listen,
            api.cookie(),
            api.csrf(),
            body.len(),
        );
        let mut client = tokio::net::TcpStream::connect(ts.config.listen)
            .await
            .unwrap();
        client.write_all(request.as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        let gone = client_gone(&ts);
        assert!(!gone.is_cancelled(), "[{name}]");
        drop(client);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(gone.is_cancelled(), "[{name}] the handler is not told");
        assert_eq!(bob(&ts).await.1, "operator", "[{name}]");
        holder.commit().await.unwrap();

        let done = wait_until(Duration::from_secs(20), || async {
            newest(&api, "user.change_role").await["outcome"] == "done"
        })
        .await;
        assert!(done, "[{name}] {}", records(&api).await);
        assert_eq!(bob(&ts).await.1, "viewer", "[{name}]");
        let item = newest(&api, "user.change_role").await;
        assert_eq!(item["changes"], role_changed(), "[{name}]");
        // An answered client has not left, whatever its response still streams.
        assert_eq!(change_bob(&api).await.status(), 204, "[{name}]");
        assert!(!client_gone(&ts).is_cancelled(), "[{name}]");
        ts.stop().await;
    }
}

/// The `ClientGone` of the latest recorded request.
fn client_gone(ts: &TestServer) -> CancellationToken {
    let last = ts.state().audit.hooks.last_gone.lock().unwrap();
    last.clone().expect("a recorded request")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crash_keeps_the_details() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        ts.user("bob", "operator").await;
        ts.state().audit.hooks.skip_finish.store(true, SeqCst);
        assert_eq!(change_bob(&api).await.status(), 204, "[{name}]");
        assert_eq!(ts.state().audit.waiting(), 0, "[{name}]");
        let item = &records(&api).await["items"][0];
        assert_eq!(item["outcome"], "done", "[{name}]");
        assert_eq!(item["changes"], role_changed(), "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_outcome_is_written_once() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        // Fails in the handler, so only the request layer writes the outcome.
        let change_nobody = || async {
            let body = json!({ "role": "viewer" });
            let response = api.put("/api/v1/users/nobody/role", &body).await;
            assert_eq!(response.status(), 404, "[{name}]");
        };

        let base = count_records(&ts).await;
        ts.refuse_audit_records("NEW.kind = 'outcome'", "P0001")
            .await;
        change_nobody().await;
        assert_eq!(ts.state().audit.waiting(), 1, "[{name}]");
        assert_eq!(count_records(&ts).await, base + 1, "[{name}]");
        worker::flush(ts.state()).await;
        assert_eq!(ts.state().audit.waiting(), 1, "[{name}]");
        ts.accept_audit_records().await;
        worker::flush(ts.state()).await;
        worker::flush(ts.state()).await;
        assert_eq!(ts.state().audit.waiting(), 0, "[{name}]");
        assert_eq!(count_records(&ts).await, base + 2, "[{name}]");
        let item = &records(&api).await["items"][0];
        assert_eq!(item["outcome"], "failed", "[{name}]");
        assert_eq!(item["code"], "not_found", "[{name}]");

        // Written, but the server does not learn that it was.
        let lost = &ts.state().audit.hooks.lose_outcome_answer;
        lost.store(true, SeqCst);
        change_nobody().await;
        assert_eq!(ts.state().audit.waiting(), 1, "[{name}]");
        lost.store(false, SeqCst);
        worker::flush(ts.state()).await;
        assert_eq!(ts.state().audit.waiting(), 0, "[{name}]");
        assert_eq!(count_records(&ts).await, base + 4, "[{name}]");
        assert_chain(&ts, base as usize + 4).await;
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_intent_is_closed() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        ts.user("bob", "operator").await;
        let hooks = &ts.state().audit.hooks;
        hooks.intent_limit_ms.store(300, SeqCst);

        let base = count_records(&ts).await;
        // The log does not take the intent in time: nothing is left of it.
        let mut holder = ts.state().db.begin_write().await.unwrap();
        sqlx::query("UPDATE audit_head SET seq = seq")
            .execute(&mut *holder)
            .await
            .unwrap();
        let answer = refusal(change_bob(&api).await).await;
        assert_eq!(answer, unavailable(CHECK_THE_LOG), "[{name}]");
        holder.commit().await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(count_records(&ts).await, base, "[{name}]");
        assert_eq!(bob(&ts).await.1, "operator", "[{name}]");

        // The intent is committed, but its number comes too late.
        hooks.handover_delay_ms.store(1000, SeqCst);
        let answer = refusal(change_bob(&api).await).await;
        assert_eq!(answer, unavailable(CHECK_THE_LOG), "[{name}]");
        let closed = wait_until(Duration::from_secs(20), || async {
            records(&api).await["items"][0]["outcome"] == "failed"
        })
        .await;
        assert!(closed, "[{name}] {}", records(&api).await);
        let item = &records(&api).await["items"][0];
        assert_eq!(item["code"], "audit_unavailable", "[{name}]");
        assert_eq!(bob(&ts).await.1, "operator", "[{name}]");
        let later = now_ms() + 7_200_000;
        assert_eq!(
            worker::close_lost(ts.state(), later).await.unwrap(),
            0,
            "[{name}]"
        );

        // The number arrives just before the request stops listening.
        hooks.handover_delay_ms.store(600, SeqCst);
        hooks.close_delay_ms.store(1500, SeqCst);
        assert_eq!(change_bob(&api).await.status(), 204, "[{name}]");
        assert_eq!(bob(&ts).await.1, "viewer", "[{name}]");
        assert_eq!(records(&api).await["items"][0]["outcome"], "done");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unfinished_event_becomes_unknown() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let state = ts.state();
        let begin = || audit::begin(state, "user.change_role", Entry::default());
        let old = begin().await.unwrap();
        audit::within(old, async {
            audit::fact("sessions", "ended");
            audit::before(state).await.unwrap();
        })
        .await;
        begin().await.unwrap();
        sqlx::query(
            "UPDATE audit_events SET at = at - 3601000 WHERE seq = (SELECT MIN(seq) \
             FROM audit_events WHERE action = 'user.change_role')",
        )
        .execute(&state.db.pool)
        .await
        .unwrap();

        assert_eq!(worker::close_lost(state, now_ms()).await.unwrap(), 1);
        assert_eq!(worker::close_lost(state, now_ms()).await.unwrap(), 0);
        let page = records(&api).await;
        let (young, old) = (&page["items"][0], &page["items"][1]);
        assert_eq!(young["outcome"], "started", "[{name}] {page}");
        assert_eq!(old["outcome"], "unknown", "[{name}] {page}");
        assert_eq!(old["code"], "interrupted", "[{name}]");
        assert_eq!(old["details"], json!({ "sessions": "ended" }), "[{name}]");
        ts.stop().await;
    }
}

/// `sql` asked of every connection a new pool on `url` can open.
async fn on_every_connection(url: &str, sql: &'static str) -> Vec<String> {
    let db = Db::connect(url).await.unwrap();
    let mut held = Vec::new();
    for _ in 0..db.pool.options().get_max_connections() {
        held.push(db.pool.acquire().await.unwrap());
    }
    let mut answers = Vec::new();
    for connection in &mut held {
        let row = sqlx::query(sql).fetch_one(&mut **connection).await.unwrap();
        answers.push(match db.dialect {
            Dialect::Sqlite => row.get::<i64, _>(0).to_string(),
            Dialect::Postgres => row.get(0),
        });
    }
    drop(held);
    db.pool.close().await;
    answers
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_connection_syncs_its_commits() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let url = ts.config.database_url.expose();
        if ts.state().db.dialect == Dialect::Sqlite {
            let full = on_every_connection(url, "PRAGMA synchronous").await;
            assert_eq!(full, vec!["2"; 4]);
        } else {
            let (_, database) = url.rsplit_once('/').unwrap();
            for (set, seen) in [("off", "on"), ("remote_apply", "remote_apply")] {
                let alter = format!("ALTER DATABASE {database} SET synchronous_commit = {set}");
                sqlx::raw_sql(sqlx::AssertSqlSafe(alter))
                    .execute(&ts.state().db.pool)
                    .await
                    .unwrap();
                let answers = on_every_connection(url, "SHOW synchronous_commit").await;
                assert_eq!(answers, vec![seen; 10], "{set}");
            }
        }
        ts.stop().await;
    }
}

#[test]
fn every_route_is_classified() {
    let table = Table::from_spec(&lodestore_server::api::openapi());
    let routes: BTreeSet<(String, String)> = table
        .entries()
        .map(|(method, path, _)| (method.to_string(), path.to_string()))
        .collect();
    let classed: BTreeSet<(String, String)> = audit::classes()
        .iter()
        .map(|(method, path, _)| (method.to_string(), path.to_string()))
        .collect();
    assert_eq!(
        classed.len(),
        audit::classes().len(),
        "a route listed twice"
    );
    let missing: Vec<_> = routes.difference(&classed).collect();
    assert!(missing.is_empty(), "routes without a class: {missing:?}");
    let stale: Vec<_> = classed.difference(&routes).collect();
    assert!(stale.is_empty(), "classes without a route: {stale:?}");

    let word =
        |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
    for (method, path, class) in audit::classes() {
        match class {
            Class::NotRecorded { why } => {
                assert!(*method == "GET" || !why.is_empty(), "{method} {path}");
            }
            Class::Recorded { action, .. } | Class::ByHandler { action } => {
                let (area, verb) = action.split_once('.').expect(action);
                assert!(word(area) && word(verb), "{action}");
                let listed = audit::ACTIONS.iter().find(|(code, _)| code == action);
                let (_, group) = listed.unwrap_or_else(|| panic!("{action} is not in ACTIONS"));
                assert!(!group.is_empty(), "{action}");
            }
        }
    }
    let codes: BTreeSet<_> = audit::ACTIONS.iter().map(|(code, _)| code).collect();
    assert_eq!(codes.len(), audit::ACTIONS.len(), "an action listed twice");
}

#[test]
fn an_unclassified_change_is_still_recorded() {
    let unknown = "/api/v1/not-listed-yet/{id}";
    for method in [Method::POST, Method::PUT, Method::DELETE, Method::PATCH] {
        let expected = Class::Recorded {
            action: "unclassified",
            object: None,
        };
        assert_eq!(audit::classify(&method, unknown), expected, "{method}");
    }
    for method in [Method::GET, Method::HEAD] {
        let class = audit::classify(&method, unknown);
        assert!(matches!(class, Class::NotRecorded { .. }), "{method}");
    }
    let archive = "/api/v1/downloads/{id}/archive";
    let class = audit::classify(&Method::HEAD, archive);
    assert_eq!(class, audit::classify(&Method::GET, archive));
    assert!(matches!(class, Class::Recorded { .. }));
}

async fn sql(ts: &TestServer, sql: String) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.clone()))
        .execute(&ts.state().db.pool)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
}

const SNAPSHOT: &str = "1111111111111111111111111111111111111111111111111111111111111111";

/// A host `web-01` with a snapshot, a prepared download of it, and one of every
/// other thing a path can name.
async fn seed_objects(ts: &TestServer) -> String {
    let repo = ts.create_local_repository("main").await;
    seed_agent(ts, &repo, "web-01", "[]").await;
    seed_backup_job(ts, "web-01", now_ms(), 60).await;
    sql(
        ts,
        format!(
            "INSERT INTO snapshots (id, repository_id, host_id, hostname, time_ms, paths_json, \
             tags_json, policy_name, incomplete, errors_total, warnings_total, stats_json, \
             discovered_at) VALUES ('{SNAPSHOT}', '{repo}', 'web-01', 'web-01', 7000, '[]', '[]', \
             'nightly', 0, 0, 0, '{{}}', 0)"
        ),
    )
    .await;
    // `/etc/hosts`.
    sql(
        ts,
        format!(
            "INSERT INTO downloads (id, repository_id, host_id, hostname, snapshot_id, items_json, \
             format, started_by, state, created_at) VALUES ('d-1', '{repo}', 'web-01', 'web-01', \
             '{SNAPSHOT}', '[\"L2V0Yy9ob3N0cw\"]', 'tar_gz', 'olena', 'pending', 0)"
        ),
    )
    .await;
    sql(
        ts,
        format!(
            "INSERT INTO policies (id, name, repository_id, yaml, spec_json, revision, \
             created_at, updated_at) VALUES ('p-1', 'nightly', '{repo}', '', '{{}}', 1, 0, 0)"
        ),
    )
    .await;
    sql(
        ts,
        "INSERT INTO notification_channels (id, name, kind, source, enabled, types_json, \
         config_json, created_at, updated_at) VALUES ('c-1', 'ops', 'slack', 'ui', 1, '[]', '{}', \
         0, 0)"
            .into(),
    )
    .await;
    sql(
        ts,
        "INSERT INTO agent_rollouts (id, target_version, state, canary, wave_size, pause_after, \
         created_by, created_at) VALUES ('r-1', '9.9.9', 'done', 1, 1, 1, 'admin', 0)"
            .into(),
    )
    .await;
    repo
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_object_in_a_path_is_named() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start_with(&backend, |c| c.schedule_tick_secs = 0).await;
        let api = ts.api().await;
        let repo = seed_objects(&ts).await;
        ts.issue_token(&["hosts:read"]).await;
        let token: String = sqlx::query_scalar("SELECT id FROM api_tokens")
            .fetch_one(&ts.state().db.pool)
            .await
            .unwrap();
        let admin = admin_id(&ts).await;

        for (kind, id, named, recorded_as, recorded_id) in [
            ("user", admin.as_str(), "admin", "user", admin.as_str()),
            ("token", &token, "test", "token", &token),
            ("host", "web-01", "web-01", "host", "web-01"),
            ("repository", &repo, "main", "repository", &repo),
            ("channel", "c-1", "ops", "channel", "c-1"),
            ("job", "web-01", "web-01", "job", "web-01"),
            ("policy", "nightly", "nightly", "policy", "p-1"),
            ("rollout", "r-1", "9.9.9", "rollout", "r-1"),
            ("snapshot", SNAPSHOT, "web-01", "host", "web-01"),
            ("download", "d-1", "web-01", "host", "web-01"),
        ] {
            let found = audit::object::find(ts.state(), kind, id).await;
            let found = found.unwrap_or_else(|| panic!("[{name}] no {kind}"));
            assert_eq!(found.name, named, "[{name}] {kind}");
            assert_eq!(found.kind, recorded_as, "[{name}] {kind}");
            assert_eq!(found.id.as_deref(), Some(recorded_id), "[{name}] {kind}");
            let none = audit::object::find(ts.state(), kind, "nothing").await;
            assert!(none.is_none(), "[{name}] {kind}");
        }

        let snapshot = audit::object::find(ts.state(), "snapshot", SNAPSHOT)
            .await
            .unwrap();
        let facts = serde_json::to_value(&snapshot.facts).unwrap();
        let expected = json!({ "snapshot": SNAPSHOT, "snapshot_at": 7000, "policy": "nightly" });
        assert_eq!(facts, expected, "[{name}]");
        let download = audit::object::find(ts.state(), "download", "d-1")
            .await
            .unwrap();
        let facts = serde_json::to_value(&download.facts).unwrap();
        let expected = json!({
            "snapshot": SNAPSHOT, "snapshot_at": 7000, "policy": "nightly", "format": "tar_gz",
            "paths": { "items": ["/etc/hosts"], "total": 1 }, "started_by": "olena",
        });
        assert_eq!(facts, expected, "[{name}]");

        // Over HTTP the name is in the intent, even when the handler then fails.
        api.delete(&format!("/api/v1/snapshots/{SNAPSHOT}")).await;
        let item = &records(&api).await["items"][0];
        assert_eq!(item["action"], "snapshot.delete", "[{name}]");
        let host = json!({ "kind": "host", "id": "web-01", "name": "web-01", "exists": true });
        assert_eq!(item["object"], host, "[{name}] {item}");
        assert_eq!(item["details"]["snapshot"], SNAPSHOT, "[{name}] {item}");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_secret_in_the_path_is_not_recorded() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start_with(&backend, |c| c.schedule_tick_secs = 0).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let join = api.join_token(&repo, json!([])).await;
        let token = format!("lsk_{}", "Qz7xV".repeat(9));
        let mut sent = 0;
        for secret in [&token, &join] {
            for &(method, template, class) in audit::classes() {
                let Class::Recorded { action, object } = class else {
                    continue;
                };
                if !template.contains('{') {
                    continue;
                }
                let path: Vec<&str> = template
                    .split('/')
                    .map(|part| if part.starts_with('{') { secret } else { part })
                    .collect();
                let method = Method::from_bytes(method.as_bytes()).unwrap();
                let response = api.request(method, &path.join("/"), Some(&json!({}))).await;
                let status = response.status().as_u16();
                assert!(
                    status != 401 && status != 403,
                    "[{name}] {template} {status}"
                );
                sent += 1;

                let row = sqlx::query(
                    "SELECT action, object_kind, object_id, object_name FROM audit_events \
                     WHERE kind = 'event' ORDER BY seq DESC LIMIT 1",
                )
                .fetch_one(&ts.state().db.pool)
                .await
                .unwrap();
                let kind = object.expect("a path parameter has an object").kind;
                assert_eq!(row.get::<String, _>(0), action, "[{name}] {template}");
                assert_eq!(row.get::<String, _>(1), kind, "[{name}] {template}");
                assert_eq!(row.get::<String, _>(2), "", "[{name}] {template}");
                assert_eq!(row.get::<String, _>(3), "", "[{name}] {template}");
            }
        }
        assert!(sent > 60, "[{name}] only {sent} routes were tried");

        let rows = sqlx::query("SELECT body, search FROM audit_events")
            .fetch_all(&ts.state().db.pool)
            .await
            .unwrap();
        for row in &rows {
            let written = format!("{}{}", row.get::<String, _>(0), row.get::<String, _>(1));
            for secret in [&token, &join] {
                for part in [secret.as_str(), &secret[..12]] {
                    assert!(!written.contains(part), "[{name}] {written}");
                    assert!(
                        !written.contains(&part.to_lowercase()),
                        "[{name}] {written}"
                    );
                }
            }
        }
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn thresholds_show_was_and_now() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let path = "/api/v1/notifications/thresholds";
        let was: Value = api.get(path).await.json().await.unwrap();
        let days = json!({ "cert_days": was["cert_days"], "offline_after": "2h" });
        assert_eq!(api.put(path, &days).await.status(), 200, "[{name}]");
        let item = &records(&api).await["items"][0];
        assert_eq!(item["action"], "alert.change_thresholds", "[{name}]");
        assert_eq!(item["outcome"], "done", "[{name}]");
        assert_eq!(
            item["changes"],
            json!([{ "field": "offline_after", "was": was["offline_after"], "now": "2h" }]),
            "[{name}]"
        );
        assert_eq!(api.put(path, &days).await.status(), 200, "[{name}]");
        assert_eq!(records(&api).await["items"][0]["changes"], json!([]));
        ts.stop().await;
    }
}

/// The newest record.
async fn latest(api: &Api) -> Value {
    records(api).await["items"][0].clone()
}

/// The events of `action` as (outcome, code, how often), oldest first.
async fn counted(ts: &TestServer, action: &str) -> Vec<(String, i64)> {
    let rows = sqlx::query(
        "SELECT outcome, count FROM audit_events WHERE kind = 'event' AND action = $1 \
         ORDER BY seq",
    )
    .bind(action)
    .fetch_all(&ts.state().db.pool)
    .await
    .unwrap();
    rows.iter()
        .map(|row| (row.get(0), row.get::<i64, _>(1).max(1)))
        .collect()
}

async fn forget_password(ts: &TestServer, user: &str) {
    sql(
        ts,
        format!("UPDATE sessions SET authenticated_at = 0 WHERE user_id = '{user}'"),
    )
    .await;
}

async fn assert_no_record_holds(ts: &TestServer, marker: &str) {
    let rows = sqlx::query("SELECT body, search FROM audit_events")
        .fetch_all(&ts.state().db.pool)
        .await
        .unwrap();
    for row in &rows {
        let written = format!("{}{}", row.get::<String, _>(0), row.get::<String, _>(1));
        assert!(!written.to_lowercase().contains(marker), "{written}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_refusal_is_recorded() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start_with(&backend, |c| c.schedule_tick_secs = 0).await;
        let api = ts.api().await;
        let repo = seed_objects(&ts).await;
        let admin = admin_id(&ts).await;
        let snapshot = format!("/api/v1/snapshots/{SNAPSHOT}");

        // A token without the right.
        let token = ts.issue_token(&["snapshots:read", "restore:host"]).await;
        let client = bearer_client(&token);
        let url = |path: &str| format!("{}{path}", ts.rest_url());
        let response = client.delete(url(&snapshot)).send().await.unwrap();
        assert_eq!(response.status(), 403, "[{name}]");
        let item = latest(&api).await;
        assert_eq!(item["action"], "snapshot.delete", "[{name}] {item}");
        assert_eq!(item["outcome"], "refused", "[{name}]");
        assert_eq!(item["code"], "forbidden", "[{name}]");
        assert_eq!(item["needs"], json!(["snapshots:delete"]), "[{name}]");
        assert_eq!(item["actor"]["kind"], "token", "[{name}]");
        assert_eq!(item["actor"]["name"], "test", "[{name}]");
        assert_eq!(item["actor"]["owner"]["name"], "admin", "[{name}]");
        assert_eq!(item["address"], "127.0.0.1", "[{name}]");
        assert_eq!(item["object"]["name"], "web-01", "[{name}]");

        // The handler asks for more than the route does.
        let restore = json!({
            "snapshot_id": SNAPSHOT, "items": [], "target_host_id": "web-01",
            "destination": "/", "in_place": true, "conflict": "skip_existing",
            "restore_owners": false,
        });
        let response = client
            .post(url("/api/v1/restores"))
            .json(&restore)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 403, "[{name}]");
        let item = latest(&api).await;
        assert_eq!(item["action"], "restore.start", "[{name}] {item}");
        assert_eq!(item["outcome"], "refused", "[{name}]");
        assert_eq!(item["needs"], json!(["restore:in-place"]), "[{name}]");

        // A route that reads is not recorded, its refusal is.
        let viewer = ts.user("vic", "viewer").await;
        assert_eq!(viewer.get("/api/v1/users").await.status(), 403, "[{name}]");
        let item = latest(&api).await;
        assert_eq!(item["action"], "request.read", "[{name}] {item}");
        assert_eq!(item["details"]["route"], "/api/v1/users", "[{name}]");
        assert_eq!(item["needs"], json!(["users:read"]), "[{name}]");
        assert_eq!(item["actor"]["name"], "vic", "[{name}]");

        // Without the CSRF token.
        let response = reqwest::Client::new()
            .post(url("/api/v1/auth/logout"))
            .header("cookie", viewer.cookie())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 403, "[{name}]");
        let item = latest(&api).await;
        assert_eq!(item["action"], "auth.sign_out", "[{name}] {item}");
        assert_eq!(item["code"], "csrf", "[{name}]");
        assert_eq!(item["needs"], json!([]), "[{name}]");
        assert_eq!(item["actor"]["name"], "vic", "[{name}]");

        // Without a fresh password, on a recorded route and on one that only checks.
        let operator = ts.user("op", "operator").await;
        forget_password(&ts, "user-op").await;
        let body = json!({ "name": "t", "scopes": [], "expires_in_days": null });
        let response = operator.post("/api/v1/tokens", &body).await;
        assert_eq!(response.status(), 403, "[{name}]");
        let item = latest(&api).await;
        assert_eq!(item["action"], "token.create", "[{name}] {item}");
        assert_eq!(item["outcome"], "refused", "[{name}]");
        assert_eq!(item["code"], "step_up_required", "[{name}]");

        forget_password(&ts, &admin).await;
        let path = format!("/api/v1/repositories/{repo}/agent-key/verify");
        let key = json!({ "access_key_id": "a", "secret_access_key": "b" });
        assert_eq!(api.post(&path, &key).await.status(), 403, "[{name}]");
        let item = latest(&api).await;
        assert_eq!(item["action"], "request.read", "[{name}] {item}");
        assert_eq!(item["code"], "step_up_required", "[{name}]");
        assert_eq!(item["needs"], json!(["repos:write"]), "[{name}]");
        let route = "/api/v1/repositories/{id}/agent-key/verify";
        assert_eq!(item["details"]["route"], route, "[{name}]");

        // Nobody, asking for what no route declares.
        let response = reqwest::Client::new()
            .patch(url(
                "/api/v1/snapshots/marker-in-the-path?q=marker-in-the-path",
            ))
            .body("marker-in-the-path")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 403, "[{name}]");
        let item = latest(&api).await;
        assert_eq!(item["action"], "request.unknown", "[{name}] {item}");
        assert_eq!(item["actor"]["kind"], "unknown", "[{name}]");
        assert_eq!(item["actor"]["name"], Value::Null, "[{name}]");
        assert_eq!(item["object"], Value::Null, "[{name}]");
        assert_eq!(item["details"], json!({ "method": "PATCH" }), "[{name}]");
        assert_no_record_holds(&ts, "marker-in-the-path").await;
        ts.stop().await;

        let demo = TestServer::start_with(&backend, |config| config.demo_mode = true).await;
        let visitor = Visitor::demo(&demo).await;
        let reply = visitor.call(Method::DELETE, &snapshot, None).await;
        assert_eq!(reply.status, 403, "[{name}]");
        let row = sqlx::query(
            "SELECT action, outcome, actor_kind, actor_id, actor_name, address, body \
             FROM audit_events WHERE action = 'snapshot.delete'",
        )
        .fetch_one(&demo.state().db.pool)
        .await
        .unwrap();
        assert_eq!(row.get::<String, _>(1), "refused", "[{name}]");
        assert_eq!(row.get::<String, _>(2), "unknown", "[{name}]");
        assert_eq!(row.get::<String, _>(3), "", "[{name}]");
        assert_eq!(row.get::<String, _>(4), "", "[{name}]");
        assert_eq!(row.get::<String, _>(5), "127.0.0.1", "[{name}]");
        let body: String = row.get(6);
        assert!(body.contains("demo_mode"), "[{name}] {body}");
        demo.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_after_a_change_is_unknown() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let state = ts.state();
        let api = ts.api().await;
        for (crosses, status, code, outcome) in [
            ("nothing", 403, "forbidden", "refused"),
            ("nothing", 409, "conflict", "failed"),
            ("before", 403, "forbidden", "unknown"),
            ("commit", 409, "conflict", "unknown"),
        ] {
            let draft = audit::begin(state, "user.change_role", Entry::default())
                .await
                .unwrap();
            audit::within(draft.clone(), async {
                audit::needs(Right::Token(Scope::HooksWrite));
                match crosses {
                    "before" => audit::before(state).await.unwrap(),
                    "commit" => {
                        let tx = state.db.begin_write().await.unwrap();
                        audit::commit(tx).await.unwrap();
                    }
                    _ => {}
                }
            })
            .await;
            let status = StatusCode::from_u16(status).unwrap();
            audit::finish(state, &draft, Some(status), Some(code)).await;
            let item = latest(&api).await;
            assert_eq!(item["outcome"], outcome, "[{name}] {crosses} {item}");
            assert_eq!(item["code"], code, "[{name}] {crosses}");
            if outcome != "failed" {
                assert_eq!(item["needs"], json!(["hooks:write"]), "[{name}] {crosses}");
            }
        }
        ts.stop().await;
    }
}

/// A refusal of `actor` as the access layer hands it over.
fn refused_entry(at: i64, object: &str) -> Entry {
    Entry {
        at,
        actor: Some(Actor {
            kind: ActorKind::User,
            id: Some("u-1".into()),
            name: Some("ann".into()),
            ..Actor::default()
        }),
        action: "snapshot.delete".into(),
        object: Some(Object {
            kind: "host".into(),
            id: Some(object.into()),
            name: None,
        }),
        outcome: Outcome::Refused,
        code: Some("forbidden".into()),
        ..Entry::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_refusals_fold() {
    for backend in backends() {
        let name = backend.name();
        let mut ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let viewer = ts.user("vic", "viewer").await;
        let base = count_records(&ts).await;
        for _ in 0..14 {
            assert_eq!(viewer.get("/api/v1/users").await.status(), 403, "[{name}]");
        }
        assert_eq!(count_records(&ts).await, base + 1, "[{name}]");
        refusals::flush_due(ts.state(), now_ms()).await;
        assert_eq!(
            latest(&api).await["count"],
            Value::Null,
            "[{name}] not ended"
        );
        refusals::flush_due(ts.state(), now_ms() + refusals::WINDOW_MS).await;
        let item = latest(&api).await;
        assert_eq!(item["count"], 14, "[{name}] {item}");
        assert_eq!(item["outcome"], "refused", "[{name}]");
        let first = item["first_at"].as_i64().unwrap();
        assert_eq!(first, item["at"].as_i64().unwrap(), "[{name}]");
        assert!(item["details"]["last_at"].as_i64().unwrap() >= first);
        // The first refusal and the count of the others.
        assert_eq!(count_records(&ts).await, base + 2, "[{name}]");

        // The hour is counted from the first; another object is another kind.
        let start = now_ms();
        let end = start + refusals::WINDOW_MS;
        for (at, object) in [(start, "a"), (end - 1, "a"), (start, "b"), (end, "a")] {
            refusals::refused(ts.state(), refused_entry(at, object)).await;
        }
        let twice = ("refused".into(), 2);
        let once = ("refused".into(), 1);
        assert_eq!(
            counted(&ts, "snapshot.delete").await,
            [twice, once.clone(), once.clone()],
            "[{name}]"
        );

        // A log that does not take it: still a 403, and nothing is lost.
        ts.break_audit_log().await;
        let path = "/api/v1/notifications/thresholds";
        for _ in 0..3 {
            assert_eq!(viewer.get(path).await.status(), 403, "[{name}]");
        }
        ts.mend_audit_log().await;
        worker::flush(ts.state()).await;
        assert_eq!(counted(&ts, "request.read").await.len(), 2, "[{name}]");

        // A server that stops writes what it counted.
        ts.halt().await;
        assert_eq!(
            counted(&ts, "request.read").await[1..],
            [once, ("refused".into(), 2)],
            "[{name}]"
        );
    }
}

/// A request that no route declares, as if from `address`.
async fn knock(ts: &TestServer, client: &reqwest::Client, address: &str) {
    let url = format!("{}/api/v1/users", ts.rest_url());
    let request = client.patch(url).header("x-forwarded-for", address);
    assert_eq!(request.send().await.unwrap().status(), 403);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_without_sign_in_stays_small() {
    for backend in backends() {
        let name = backend.name();
        let trusting = |c: &mut Config| c.trusted_proxies = vec!["127.0.0.0/8".to_string()];
        let mut ts = TestServer::start_with(&backend, trusting).await;
        let client = reqwest::Client::new();
        // Two addresses of one /56 are one kind.
        knock(&ts, &client, "2001:db8:0:1::1").await;
        knock(&ts, &client, "2001:db8:0:2::1").await;
        for n in 0..498 {
            knock(&ts, &client, &format!("203.0.113.{}", n % 99 + 1)).await;
        }
        // Another kind has its own limit.
        let mut other = refused_entry(0, "a");
        other.actor = None;
        other.action = "auth.accept_link".into();
        refusals::refused(ts.state(), other).await;
        assert_eq!(counted(&ts, "auth.accept_link").await.len(), 1, "[{name}]");

        ts.halt().await;
        let events = counted(&ts, "request.unknown").await;
        assert_eq!(events.len(), refusals::ANONYMOUS_KEYS + 1, "[{name}]");
        let total: i64 = events.iter().map(|(_, count)| count).sum();
        assert_eq!(total, 500, "[{name}]");
        let rest: String = sqlx::query_scalar(
            "SELECT body FROM audit_events WHERE kind = 'event' AND address = '' \
             AND action = 'request.unknown'",
        )
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap();
        assert!(rest.contains("other_addresses"), "[{name}] {rest}");
    }
}

const PASSWORD: &str = "another long passphrase";

fn trusting_proxy(config: &mut Config) {
    config.trusted_proxies = vec!["127.0.0.0/8".to_string()];
}

/// The status of a request without a session, as if from `address`.
async fn anonymous(ts: &TestServer, path: &str, body: Value, address: &str) -> u16 {
    let request = reqwest::Client::new()
        .post(format!("{}{path}", ts.rest_url()))
        .header("x-forwarded-for", address)
        .json(&body);
    request.send().await.unwrap().status().as_u16()
}

async fn try_password(ts: &TestServer, username: &str, password: &str, address: &str) -> u16 {
    let body = json!({ "username": username, "password": password });
    anonymous(ts, "/api/v1/auth/login", body, address).await
}

async fn number(ts: &TestServer, query: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(query.to_string()))
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap_or_else(|e| panic!("{query}: {e}"))
}

/// Waits for the records written after their answer.
async fn wait_events(ts: &TestServer, action: &str, events: usize) {
    let reached = wait_until(Duration::from_secs(10), || async {
        counted(ts, action).await.len() >= events
    })
    .await;
    assert!(reached, "{action}: {:?}", counted(ts, action).await);
}

/// The path and body that accept the invitation or reset link `path` makes.
async fn link_from(api: &Api, path: &str, body: Value) -> Value {
    let response = api.post(path, &body).await;
    assert!(response.status().is_success(), "{}", response.status());
    let made: Value = response.json().await.unwrap();
    let url = made["link"]["url"]
        .as_str()
        .or_else(|| made["url"].as_str());
    let token = url.expect("a link").split_once('#').unwrap().1;
    json!({ "token": token, "password": PASSWORD })
}

const ACCEPT: &str = "/api/v1/auth/link/accept";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signing_in_and_out_is_recorded() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let auditor = ts.api().await;
        let admin = admin_id(&ts).await;
        let system = "SELECT COUNT(*) FROM audit_events \
                      WHERE action = 'auth.setup' AND actor_kind = 'system'";
        assert_eq!(number(&ts, system).await, 1, "[{name}]");

        let item = latest(&auditor).await;
        assert_eq!(item["action"], "auth.sign_in", "[{name}] {item}");
        assert_eq!(item["outcome"], "done", "[{name}]");
        assert_eq!(item["actor"]["name"], "admin", "[{name}]");
        assert_eq!(item["actor"]["id"], admin.as_str(), "[{name}]");
        assert_eq!(item["actor"]["role"], "admin", "[{name}]");
        assert_eq!(item["address"], "127.0.0.1", "[{name}]");

        let status = try_password(&ts, "admin", "wrong password here", "127.0.0.1").await;
        assert_eq!(status, 401, "[{name}]");
        wait_events(&ts, "auth.sign_in", 2).await;
        let item = latest(&auditor).await;
        assert_eq!(item["outcome"], "failed", "[{name}] {item}");
        assert_eq!(item["code"], "wrong_password", "[{name}]");
        assert_eq!(item["object"]["id"], admin.as_str(), "[{name}]");
        assert_eq!(item["object"]["name"], "admin", "[{name}]");
        assert_eq!(item["actor"]["kind"], "unknown", "[{name}]");

        let user = ts.api().await;
        let step_up = "/api/v1/auth/step-up";
        let response = user
            .post(step_up, &json!({ "password": ADMIN_PASSWORD }))
            .await;
        assert_eq!(response.status(), 204, "[{name}]");
        let item = latest(&auditor).await;
        assert_eq!(item["action"], "auth.step_up", "[{name}] {item}");
        assert_eq!(item["outcome"], "done", "[{name}]");
        let response = user
            .post(step_up, &json!({ "password": "wrong one" }))
            .await;
        assert_eq!(response.status(), 422, "[{name}]");
        let item = latest(&auditor).await;
        assert_eq!(item["outcome"], "failed", "[{name}] {item}");
        assert_eq!(item["code"], "wrong_password", "[{name}]");

        let response = user.post("/api/v1/auth/logout", &json!({})).await;
        assert_eq!(response.status(), 204, "[{name}]");
        let item = latest(&auditor).await;
        assert_eq!(item["action"], "auth.sign_out", "[{name}] {item}");
        assert_eq!(item["outcome"], "done", "[{name}]");
        assert_eq!(item["actor"]["name"], "admin", "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unknown_name_is_not_recorded() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let status = try_password(&ts, "hunter2-canary", "hunter2-canary", "127.0.0.1").await;
        assert_eq!(status, 401, "[{name}]");
        wait_events(&ts, "auth.sign_in", 2).await;
        let item = latest(&api).await;
        assert_eq!(item["outcome"], "failed", "[{name}] {item}");
        assert_eq!(item["object"], Value::Null, "[{name}]");
        assert_eq!(item["actor"]["name"], Value::Null, "[{name}]");
        assert_no_record_holds(&ts, "hunter2-canary").await;
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn guessing_a_password_stays_visible() {
    for backend in backends() {
        let name = backend.name();
        let mut ts = TestServer::start_with(&backend, trusting_proxy).await;
        ts.user("dora", "operator").await;
        sql(
            &ts,
            "UPDATE admin_users SET disabled_at = 1 WHERE id = 'user-dora'".into(),
        )
        .await;
        let admin = admin_id(&ts).await;
        let guess = async |who: &str| {
            for n in 0..40 {
                let address = format!("203.0.113.{}", n % 20 + 1);
                let status = try_password(&ts, who, "not the password!", &address).await;
                assert_eq!(status, 401, "[{name}] {who} {n}");
            }
        };
        guess("admin").await;
        for n in 0..300 {
            let address = format!("198.51.100.{}", n % 100 + 1);
            let status = try_password(&ts, &format!("nobody-{n}"), "x", &address).await;
            assert_eq!(status, 401, "[{name}] {n}");
        }
        // Whoever comes after the flood is seen too, a disabled user included.
        guess("dora").await;

        ts.halt().await;
        for user in [admin.as_str(), "user-dora"] {
            let row = sqlx::query(
                "SELECT seq, count, outcome_seq FROM audit_events \
                 WHERE kind = 'event' AND action = 'auth.sign_in' AND object_id = $1",
            )
            .bind(user)
            .fetch_all(&ts.state().db.pool)
            .await
            .unwrap();
            assert_eq!(row.len(), 1, "[{name}] {user}");
            assert_eq!(row[0].get::<i64, _>("count"), 40, "[{name}] {user}");
            let outcome: String =
                sqlx::query_scalar("SELECT body FROM audit_events WHERE seq = $1")
                    .bind(row[0].get::<i64, _>("outcome_seq"))
                    .fetch_one(&ts.state().db.pool)
                    .await
                    .unwrap();
            let outcome: Value = serde_json::from_str(&outcome).unwrap();
            let addresses = &outcome["details"]["addresses"];
            assert_eq!(addresses["total"], 20, "[{name}] {outcome}");
            assert_eq!(addresses["items"][0], "203.0.113.1", "[{name}]");
            assert_eq!(addresses["items"].as_array().unwrap().len(), 10);
            assert!(outcome["first_at"].as_i64() < outcome["at"].as_i64());
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_session_without_a_record() {
    let logs = capture_logs();
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let body = json!({ "username": "ivy", "role": "viewer" });
        let link = link_from(&api, "/api/v1/users", body).await;
        ts.issue_token(&["hosts:read"]).await;
        let sessions = number(&ts, "SELECT COUNT(*) FROM sessions").await;
        let hash = "SELECT COUNT(*) FROM admin_users WHERE username = 'admin' AND password_hash \
                    IN (SELECT password_hash FROM sessions_hash)";
        sql(
            &ts,
            "CREATE TABLE sessions_hash AS SELECT password_hash FROM admin_users \
             WHERE username = 'admin'"
                .into(),
        )
        .await;

        ts.break_audit_log().await;
        let status = try_password(&ts, "admin", ADMIN_PASSWORD, "127.0.0.1").await;
        assert_eq!(status, 503, "[{name}]");
        assert_eq!(anonymous(&ts, ACCEPT, link.clone(), "127.0.0.1").await, 503);
        let change = json!({
            "current_password": ADMIN_PASSWORD, "new_password": PASSWORD, "revoke_tokens": true,
        });
        let response = api.post("/api/v1/account/password", &change).await;
        let (status, error) = refusal(response).await;
        assert_eq!((status, &error["code"]), (503, &json!("audit_unavailable")));
        ts.mend_audit_log().await;

        let count = number(&ts, "SELECT COUNT(*) FROM sessions").await;
        assert_eq!(count, sessions, "[{name}] a session without a record");
        assert_eq!(number(&ts, hash).await, 1, "[{name}] the password changed");
        let waiting = "SELECT COUNT(*) FROM admin_users \
                       WHERE username = 'ivy' AND link_hash IS NOT NULL AND password_hash = ''";
        assert_eq!(
            number(&ts, waiting).await,
            1,
            "[{name}] the link is used up"
        );
        let live = "SELECT COUNT(*) FROM api_tokens WHERE revoked_at IS NULL";
        assert_eq!(number(&ts, live).await, 1, "[{name}]");
        assert_eq!(anonymous(&ts, ACCEPT, link, "127.0.0.1").await, 204);
        ts.stop().await;

        // The first administrator, over the setup link.
        logs.take();
        let ts = TestServer::start_with(&backend, |c| c.admin_password = None).await;
        let token = setup_token(setup_lines(&logs.take())[0]);
        let setup = json!({ "token": token, "username": "root", "password": PASSWORD });
        ts.break_audit_log().await;
        let status = anonymous(&ts, "/api/v1/setup", setup.clone(), "127.0.0.1").await;
        assert_eq!(status, 503, "[{name}]");
        ts.mend_audit_log().await;
        assert_eq!(number(&ts, "SELECT COUNT(*) FROM admin_users").await, 0);
        let status = anonymous(&ts, "/api/v1/setup", setup, "127.0.0.1").await;
        assert_eq!(status, 204, "[{name}]");
        let made = "SELECT COUNT(*) FROM audit_events WHERE action = 'auth.setup' \
                    AND actor_kind = 'unknown' AND address = '127.0.0.1' AND object_name = 'root'";
        assert_eq!(number(&ts, made).await, 1, "[{name}]");
        let signed = "SELECT COUNT(*) FROM audit_events WHERE action = 'auth.sign_in' \
                      AND actor_name = 'root' AND outcome = 'done'";
        assert_eq!(number(&ts, signed).await, 1, "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn accepting_a_link_is_recorded() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let body = json!({ "username": "ivy", "role": "viewer" });
        let invite = link_from(&api, "/api/v1/users", body).await;

        let (first, second) = tokio::join!(
            anonymous(&ts, ACCEPT, invite.clone(), "127.0.0.1"),
            anonymous(&ts, ACCEPT, invite, "127.0.0.1"),
        );
        let mut statuses = [first, second];
        statuses.sort_unstable();
        assert_eq!(statuses, [204, 404], "[{name}]");
        let accepted = "SELECT COUNT(*) FROM audit_events \
                        WHERE action = 'auth.accept_link' AND outcome = 'done'";
        assert_eq!(number(&ts, accepted).await, 1, "[{name}]");

        let ivy: String = sqlx::query_scalar("SELECT id FROM admin_users WHERE username = 'ivy'")
            .fetch_one(&ts.state().db.pool)
            .await
            .unwrap();
        let path = format!("/api/v1/users/{ivy}/password-reset");
        let reset = link_from(&api, &path, json!({})).await;
        assert_eq!(anonymous(&ts, ACCEPT, reset, "127.0.0.1").await, 204);

        let items = records(&api).await["items"].clone();
        let of = |action: &str| -> Vec<&Value> {
            let items = items.as_array().unwrap().iter();
            items
                .filter(|item| item["action"] == action && item["outcome"] == "done")
                .collect()
        };
        let links = of("auth.accept_link");
        assert_eq!(links[0]["details"]["link"], "password_reset", "[{name}]");
        assert_eq!(links[1]["details"]["link"], "invite", "[{name}]");
        assert_eq!(links[1]["actor"]["name"], "ivy", "[{name}]");
        // The sign-in of the same transaction follows each.
        for link in links {
            let next = link["seq"].as_i64().unwrap() + 1;
            let signed = of("auth.sign_in");
            let signed = signed.iter().find(|item| item["seq"] == next);
            assert_eq!(signed.expect("a sign-in")["actor"]["name"], "ivy");
        }

        // A link that is not ours.
        let wrong = json!({ "token": "lsi_marker-of-a-link", "password": PASSWORD });
        assert_eq!(anonymous(&ts, ACCEPT, wrong, "127.0.0.1").await, 404);
        let item = latest(&api).await;
        assert_eq!(item["action"], "auth.accept_link", "[{name}] {item}");
        assert_eq!(item["code"], "link_invalid", "[{name}]");
        assert_eq!(item["actor"]["kind"], "unknown", "[{name}]");
        assert_no_record_holds(&ts, "marker-of-a-link").await;
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn changing_the_password_is_recorded() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let auditor = ts.api().await;
        let path = "/api/v1/account/password";
        let change = |current: &str, new: &str| json!({ "current_password": current, "new_password": new, "revoke_tokens": true });

        let user = ts.user("uma", "viewer").await;
        let response = user.post(path, &change(ADMIN_PASSWORD, PASSWORD)).await;
        assert_eq!(response.status(), 204, "[{name}]");
        let item = latest(&auditor).await;
        assert_eq!(item["action"], "account.change_password", "[{name}] {item}");
        assert_eq!(item["outcome"], "done", "[{name}]");
        assert_eq!(item["actor"]["name"], "uma", "[{name}]");
        assert_eq!(item["details"]["revoke_tokens"], true, "[{name}]");
        assert_eq!(counted(&ts, "account.change_password").await.len(), 1);

        let guesser = ts.user("gil", "viewer").await;
        for n in 0..5 {
            let response = guesser.post(path, &change("not it at all", PASSWORD)).await;
            assert_eq!(response.status(), 422, "[{name}] {n}");
        }
        let session = guesser.get("/api/v1/auth/session").await;
        assert_eq!(session.status(), 401, "[{name}] the session lives on");
        // The success above, the first wrong guess, and the one that ended the session.
        wait_events(&ts, "account.change_password", 3).await;
        let item = latest(&auditor).await;
        assert_eq!(item["code"], "wrong_password", "[{name}] {item}");
        assert_eq!(item["object"]["name"], "gil", "[{name}]");
        assert_eq!(item["actor"]["name"], "gil", "[{name}]");
        assert_eq!(item["details"]["session_ended"], true, "[{name}] {item}");
        assert_eq!(counted(&ts, "account.change_password").await.len(), 3);

        let weak = ts.user("wen", "viewer").await;
        let before = count_records(&ts).await;
        for n in 0..200 {
            let response = weak.post(path, &change(ADMIN_PASSWORD, "short")).await;
            assert_eq!(response.status(), 422, "[{name}] {n}");
        }
        // Signing `wen` in was not recorded: the helper writes the session itself.
        assert_eq!(count_records(&ts).await, before, "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_demo_is_recorded_and_bounded() {
    for backend in backends() {
        let name = backend.name();
        let mut ts = TestServer::start_with(&backend, |c| c.schedule_tick_secs = 0).await;
        seed_objects(&ts).await;
        ts.config.demo_mode = true;
        ts.restart().await;
        let before = number(&ts, "SELECT MAX(seq) FROM audit_events").await;

        let visitor = Visitor::demo(&ts).await;
        let archive = "/api/v1/downloads/d-1/archive";
        assert_ne!(visitor.get(archive).await.status, 403, "[{name}]");
        let reply = visitor
            .call(Method::POST, "/api/v1/auth/logout", None)
            .await;
        assert_eq!(reply.status, 204, "[{name}]");
        let rows = sqlx::query(
            "SELECT action, actor_kind, actor_id, actor_name, address, body FROM audit_events \
             WHERE seq > $1 AND kind = 'event' ORDER BY seq",
        )
        .bind(before)
        .fetch_all(&ts.state().db.pool)
        .await
        .unwrap();
        let actions: Vec<String> = rows.iter().map(|row| row.get(0)).collect();
        assert_eq!(
            actions,
            ["auth.sign_in", "download.archive", "auth.sign_out"],
            "[{name}]"
        );
        let admin = admin_id(&ts).await;
        for row in &rows {
            assert_eq!(row.get::<String, _>(1), "unknown", "[{name}]");
            assert_eq!(row.get::<String, _>(2), "", "[{name}]");
            assert_eq!(row.get::<String, _>(3), "", "[{name}]");
            assert_eq!(row.get::<String, _>(4), "127.0.0.1", "[{name}]");
            let body: Value = serde_json::from_str(&row.get::<String, _>(5)).unwrap();
            assert_eq!(body["actor"], json!({ "kind": "unknown", "role": "demo" }));
            assert!(!body.to_string().contains(&admin), "[{name}] {body}");
        }

        let visitor = Visitor::demo(&ts).await;
        let before = number(&ts, "SELECT COUNT(*) FROM audit_events").await;
        for n in 0..300 {
            let path = ["/api/v1/users", "/api/v1/tokens", "/api/v1/policies"][n % 3];
            let reply = visitor.call(Method::DELETE, path, None).await;
            assert_eq!(reply.status, 403, "[{name}] {n}");
        }
        let written = number(&ts, "SELECT COUNT(*) FROM audit_events").await - before;
        assert!(
            written <= refusals::ANONYMOUS_KEYS as i64 + 1,
            "[{name}] {written}"
        );
        assert_eq!(visitor.get(RECORDS).await.status, 403, "[{name}]");
        ts.stop().await;
    }
}

const KIB: i64 = 1024;
const CANCEL: &str = "/api/v1/jobs/nope/cancel";

fn small_accounts(ts: &TestServer, bytes: i64) {
    ts.state().audit.hooks.account_bytes.store(bytes, SeqCst);
}

fn new_token() -> Value {
    json!({ "name": "ci", "scopes": ["hosts:read"], "expires_in_days": null })
}

/// The id and secret of a token `api` makes.
async fn make_token(api: &Api, scopes: &[&str]) -> (String, String) {
    let body = json!({ "name": "ci", "scopes": scopes, "expires_in_days": null });
    let response = api.post("/api/v1/tokens", &body).await;
    let status = response.status();
    let made: Value = response.json().await.unwrap();
    assert_eq!(status, 201, "{made}");
    let text = |value: &Value| value.as_str().unwrap().to_string();
    (text(&made["item"]["id"]), text(&made["token"]))
}

async fn revoke(api: &Api, id: &str) -> u16 {
    let path = format!("/api/v1/tokens/{id}/revoke");
    api.post(&path, &json!({})).await.status().as_u16()
}

/// Posts until the account is empty; what was answered before that.
async fn flood(api: &Api, path: &str, body: &Value) -> Vec<u16> {
    let mut before = Vec::new();
    for _ in 0..500 {
        let response = api.post(path, body).await;
        if response.status() != 429 {
            before.push(response.status().as_u16());
            continue;
        }
        assert!(response.headers().contains_key("retry-after"));
        let error: Value = response.json().await.unwrap();
        assert_eq!(error["code"], "rate_limited", "{error}");
        let message = error["message"].as_str().unwrap();
        assert!(message.starts_with("Too many actions"), "{message}");
        return before;
    }
    panic!("no limit at {path}: {before:?}");
}

async fn token_flood(client: &reqwest::Client, ts: &TestServer, token: &str) -> (usize, u16) {
    for sent in 0..500 {
        let response = client
            .post(format!("{}{CANCEL}", ts.rest_url()))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        if status == 429 {
            return (sent, status);
        }
        assert_eq!(status, 404);
    }
    panic!("no limit");
}

/// The bytes of the records, outcomes included, of the events `of` picks.
async fn bytes_where(ts: &TestServer, of: &str) -> i64 {
    let query = format!(
        "SELECT CAST(COALESCE(SUM(octet_length(body)), 0) AS BIGINT) FROM audit_events \
         WHERE ({of}) OR of_seq IN (SELECT seq FROM audit_events WHERE {of})"
    );
    number(ts, &query).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_signed_in_flood_is_bounded() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let operator = ts.user("ola", "operator").await;
        for n in 0..200 {
            let response = operator.post("/api/v1/tokens", &new_token()).await;
            assert_eq!(response.status(), 201, "[{name}] ordinary work, {n}");
        }

        small_accounts(&ts, 32 * KIB);
        let stale = async |who: &str| {
            let user = ts.user(who, "viewer").await;
            let update = "UPDATE sessions SET authenticated_at = 0 WHERE user_id";
            sql(&ts, format!("{update} = 'user-{who}'")).await;
            user
        };
        let floods = [
            (
                stale("vic").await,
                "vic",
                "/api/v1/tokens",
                new_token(),
                403,
            ),
            (
                ts.user("val", "viewer").await,
                "val",
                "/api/v1/tokens/nope/revoke",
                json!({}),
                404,
            ),
            (
                ts.user("vet", "viewer").await,
                "vet",
                "/api/v1/tokens",
                json!({ "name": "ci", "scopes": ["root"], "expires_in_days": null }),
                422,
            ),
        ];
        for (user, who, path, body, status) in floods {
            let before = flood(&user, path, &body).await;
            assert!(!before.is_empty(), "[{name}] {who}");
            assert!(before.iter().all(|s| *s == status), "[{name}] {who}");
            let rows = count_records(&ts).await;
            for _ in 0..100 {
                assert_eq!(user.post(path, &body).await.status(), 429, "[{name}]");
            }
            assert_eq!(count_records(&ts).await, rows, "[{name}] {who}");
            let of = format!("actor_id = 'user-{who}'");
            let written = bytes_where(&ts, &of).await;
            assert!(
                written <= 32 * KIB + budget::HOLD_BYTES,
                "[{name}] {written}"
            );

            let path = format!("/api/v1/users/user-{who}/disable");
            let response = api.post(&path, &json!({})).await;
            assert!(response.status().is_success(), "[{name}]");
            assert_eq!(latest(&api).await["action"], "user.disable", "[{name}]");
        }
        refusals::flush_due(ts.state(), now_ms() + refusals::WINDOW_MS).await;
        let limited = "SELECT CAST(SUM(count) AS BIGINT) FROM audit_events \
                       WHERE kind = 'event' AND actor_id = 'user-vic' AND search LIKE '%log_budget%'";
        let limited = sqlx::query_scalar::<_, Option<i64>>(limited)
            .fetch_one(&ts.state().db.pool)
            .await
            .unwrap();
        assert_eq!(limited, Some(101), "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_token_does_not_stop_the_others() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let owner = ts.user("ola", "operator").await;
        let (first_id, first) = make_token(&owner, &["jobs:run"]).await;
        let mut tokens = Vec::new();
        for _ in 0..11 {
            tokens.push(make_token(&owner, &["jobs:run"]).await.1);
        }
        small_accounts(&ts, 64 * KIB);
        let client = reqwest::Client::new();

        let (sent, _) = token_flood(&client, &ts, &first).await;
        assert!(sent > 3, "[{name}] {sent}");
        // Half of the owner's account is left for the others.
        let (second, _) = token_flood(&client, &ts, &tokens[0]).await;
        assert!(second > 3, "[{name}] {second}");
        // Two halves reserve all but the last share; a third takes what is left.
        token_flood(&client, &ts, &tokens[1]).await;
        for token in &tokens[2..] {
            let (sent, _) = token_flood(&client, &ts, token).await;
            assert!(sent <= 1, "[{name}] a new token adds nothing: {sent}");
        }
        let written = bytes_where(&ts, "actor_kind = 'token'").await;
        assert!(
            written <= 64 * KIB + budget::HOLD_BYTES,
            "[{name}] {written}"
        );

        let response = owner.post("/api/v1/auth/logout", &json!({})).await;
        assert_eq!(response.status(), 204, "[{name}]");
        let owner = Api::login(&ts.rest_url(), "ola", ADMIN_PASSWORD).await;
        assert_eq!(revoke(&owner, &first_id).await, 204, "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_demo_address_takes_half_at_most() {
    for backend in backends() {
        let name = backend.name();
        let mut ts = TestServer::start_with(&backend, |c| {
            trusting_proxy(c);
            c.schedule_tick_secs = 0;
        })
        .await;
        seed_objects(&ts).await;
        ts.config.demo_mode = true;
        ts.restart().await;
        small_accounts(&ts, 24 * KIB);
        let client = reqwest::Client::new();
        let base = ts.rest_url();
        let sign_in = async |address: &str| {
            let request = client.post(format!("{base}/api/v1/auth/demo"));
            let response = request.header("x-forwarded-for", address).send();
            let response = response.await.unwrap();
            let status = response.status().as_u16();
            let cookie = response.headers().get("set-cookie").cloned();
            let retry = response.headers().contains_key("retry-after");
            (status, cookie, retry)
        };
        let download = async |cookie: &str, address: &str| {
            let request = client.get(format!("{base}/api/v1/downloads/d-1/archive"));
            let request = request.header("x-forwarded-for", address);
            let response = request.header("cookie", cookie).send().await.unwrap();
            response.status().as_u16()
        };

        let mut cookie = None;
        let mut signed = 0;
        let refused = loop {
            let (status, set, retry) = sign_in("203.0.113.1").await;
            if status != 204 {
                break (status, retry);
            }
            cookie = set;
            signed += 1;
            assert!(signed < 29, "[{name}] the address has no share of its own");
        };
        assert_eq!(refused, (429, true), "[{name}] after {signed}");
        let sessions = number(&ts, "SELECT COUNT(*) FROM sessions").await;
        assert_eq!(sign_in("203.0.113.1").await.0, 429, "[{name}]");
        let now = number(&ts, "SELECT COUNT(*) FROM sessions").await;
        assert_eq!(now, sessions, "[{name}] a session past the limit");

        let cookie = cookie.expect("a cookie").to_str().unwrap().to_string();
        let cookie = cookie.split(';').next().unwrap();
        // The visitor of that address is stopped, one from elsewhere is not.
        assert_eq!(download(cookie, "203.0.113.1").await, 429, "[{name}]");
        let (status, other, _) = sign_in("198.51.100.7").await;
        assert_eq!(status, 204, "[{name}]");
        let other = other.expect("a cookie").to_str().unwrap().to_string();
        let other = other.split(';').next().unwrap();
        let status = download(other, "198.51.100.7").await;
        assert!(status != 429 && status != 403, "[{name}] {status}");

        // The demo's whole account empties, and no new address gets past it.
        let mut n = 0;
        while sign_in(&format!("192.0.2.{n}")).await.0 == 204 {
            n += 1;
            assert!(n < 200, "[{name}] the demo has no account");
        }
        assert_eq!(download(other, "198.51.100.7").await, 429, "[{name}]");
        refusals::flush_due(ts.state(), now_ms() + refusals::WINDOW_MS).await;
        let folded = "SELECT COUNT(*) FROM audit_events WHERE kind = 'event' \
                      AND search LIKE '%log_budget%'";
        let folded = number(&ts, folded).await;
        assert!((1..=17).contains(&folded), "[{name}] {folded}");

        if ts.state().db.dialect == Dialect::Sqlite {
            low_disk(&ts);
            assert_eq!(download(other, "198.51.100.7").await, 503, "[{name}]");
        }
        ts.stop().await;
    }
}

fn low_disk(ts: &TestServer) {
    let free = budget::RESERVE_BYTES - 1024 * 1024;
    ts.state().audit.hooks.free_disk_bytes.store(free, SeqCst);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stolen_session_does_not_lock_the_owner_out() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start_with(&backend, trusting_proxy).await;
        let admin = ts.api().await;
        // Sign-ins of vic that count against the hour: this one.
        let stolen = ts.user("vic", "viewer").await;
        let mut used = 1;
        let (mine, _) = make_token(&stolen, &["hosts:read"]).await;
        let (spare, _) = make_token(&stolen, &["hosts:read"]).await;
        let (theirs, _) = make_token(&admin, &["hosts:read"]).await;
        small_accounts(&ts, 32 * KIB);
        flood(&stolen, "/api/v1/tokens/nope/revoke", &json!({})).await;

        let owner = Api::login(&ts.rest_url(), "vic", ADMIN_PASSWORD).await;
        used += 1;
        assert_eq!(revoke(&owner, &mine).await, 204, "[{name}]");
        assert_eq!(latest(&admin).await["action"], "token.revoke", "[{name}]");
        // Once per token, and only one's own.
        assert_eq!(revoke(&owner, &mine).await, 429, "[{name}]");
        assert_eq!(revoke(&owner, &theirs).await, 429, "[{name}]");

        let url = format!("{}/api/v1/tokens/{spare}/revoke", ts.rest_url());
        let client = reqwest::Client::new();
        let parallel: Vec<_> = (0..20)
            .map(|_| {
                let request = client.post(&url).header("cookie", owner.cookie());
                tokio::spawn(request.header("x-csrf-token", owner.csrf()).send())
            })
            .collect();
        let mut statuses = Vec::new();
        for request in parallel {
            statuses.push(request.await.unwrap().unwrap().status().as_u16());
        }
        statuses.sort_unstable();
        assert_eq!(statuses[0], 204, "[{name}] {statuses:?}");
        assert!(
            statuses[1..].iter().all(|s| *s == 429),
            "[{name}] {statuses:?}"
        );

        let change = json!({
            "current_password": ADMIN_PASSWORD, "new_password": PASSWORD, "revoke_tokens": true,
        });
        let response = owner.post("/api/v1/account/password", &change).await;
        assert_eq!(response.status(), 204, "[{name}]");
        used += 1;
        assert_eq!(
            latest(&admin).await["action"],
            "account.change_password",
            "[{name}]"
        );
        let owner = Api::login(&ts.rest_url(), "vic", PASSWORD).await;
        used += 1;
        let response = owner.post("/api/v1/auth/logout", &json!({})).await;
        assert_eq!(response.status(), 204, "[{name}]");
        assert_eq!(latest(&admin).await["action"], "auth.sign_out", "[{name}]");

        // Wrong passwords have limits of their own.
        for _ in 0..3 {
            let status = try_password(&ts, "vic", "not it at all!", "203.0.113.9").await;
            assert_eq!(status, 401, "[{name}]");
        }
        let owner = Api::login(&ts.rest_url(), "vic", PASSWORD).await;
        used += 1;
        while try_password(&ts, "vic", PASSWORD, "127.0.0.1").await == 204 {
            used += 1;
            assert!(used <= 60, "[{name}] no limit on correct passwords");
        }
        assert_eq!(used, 60, "[{name}]");
        wait_events(&ts, "auth.sign_in", 1).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let rows = count_records(&ts).await;
        let status = try_password(&ts, "vic", PASSWORD, "127.0.0.1").await;
        assert_eq!(status, 429, "[{name}]");
        let change = json!({
            "current_password": PASSWORD, "new_password": ADMIN_PASSWORD, "revoke_tokens": false,
        });
        let response = owner.post("/api/v1/account/password", &change).await;
        assert_eq!(response.status(), 429, "[{name}]");
        assert_eq!(count_records(&ts).await, rows, "[{name}]");

        for n in 0..61 {
            let status = try_password(&ts, "admin", ADMIN_PASSWORD, "127.0.0.1").await;
            assert_eq!(status, 204, "[{name}] the administrator, {n}");
        }
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_disk_stops_users_before_admins() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        // The server does not see the disk of PostgreSQL.
        if ts.state().db.dialect != Dialect::Sqlite {
            ts.stop().await;
            continue;
        }
        let operator = ts.user("ola", "operator").await;
        ts.user("bob", "operator").await;
        low_disk(&ts);

        let rows = count_records(&ts).await;
        let response = operator.post("/api/v1/tokens", &new_token()).await;
        let (status, error) = refusal(response).await;
        assert_eq!(status, 503, "[{name}] {error}");
        assert_eq!(error["code"], "audit_unavailable", "[{name}]");
        assert!(
            error["message"].as_str().unwrap().contains("disk is full"),
            "[{name}] {error}"
        );
        assert_eq!(count_records(&ts).await, rows, "[{name}]");
        // Refusals of nobody signed in are counted, not written.
        for _ in 0..3 {
            let status = try_password(&ts, "ola", "not it at all!", "127.0.0.1").await;
            assert_eq!(status, 401, "[{name}]");
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        refusals::flush_due(ts.state(), now_ms() + refusals::WINDOW_MS).await;
        assert_eq!(count_records(&ts).await, rows, "[{name}]");

        let admin = ts.api().await;
        assert_eq!(change_bob(&admin).await.status(), 204, "[{name}]");
        assert_eq!(count_records(&ts).await, rows + 3, "[{name}]");
        let signed = Api::login(&ts.rest_url(), "ola", ADMIN_PASSWORD).await;
        let response = signed.post("/api/v1/tokens", &new_token()).await;
        assert_eq!(response.status(), 503, "[{name}]");

        // Pages freed inside the database are room too.
        let fill = "CREATE TABLE filler AS SELECT zeroblob(4194304) AS b";
        sql(&ts, fill.into()).await;
        sql(&ts, "DROP TABLE filler".into()).await;
        let response = signed.post("/api/v1/tokens", &new_token()).await;
        assert_eq!(response.status(), 201, "[{name}]");

        refusals::flush_due(ts.state(), now_ms() + refusals::WINDOW_MS).await;
        let held = "SELECT COUNT(*) FROM audit_events WHERE kind = 'event' \
                    AND action = 'auth.sign_in' AND object_name = 'ola' AND count = 3";
        assert_eq!(number(&ts, held).await, 1, "[{name}]");
        ts.stop().await;
    }
}

#[test]
fn every_recorded_route_names_its_refusals() {
    let spec = serde_json::to_value(lodestore_server::api::openapi()).unwrap();
    let mut recorded = 0;
    for (path, item) in spec["paths"].as_object().unwrap() {
        for (method, operation) in item.as_object().unwrap() {
            let Ok(method) = method.to_uppercase().parse::<Method>() else {
                continue;
            };
            if matches!(audit::classify(&method, path), Class::NotRecorded { .. }) {
                continue;
            }
            recorded += 1;
            for status in ["429", "503"] {
                let answer = &operation["responses"][status];
                assert_eq!(
                    answer["content"]["application/json"]["schema"]["$ref"],
                    "#/components/schemas/ErrorBody",
                    "{method} {path} {status}"
                );
            }
        }
    }
    assert!(recorded > 50, "{recorded}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_edits_record_what_each_replaced() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let repo = ts.create_local_repository("main").await;
        seed_agent(&ts, &repo, "web-01", "[]").await;
        let api = ts.api().await;
        let webhook = |called: &str| {
            json!({ "type": "webhook", "name": called, "enabled": true,
                    "settings": { "url": "https://example.test/hook" }, "secret": null })
        };
        let channels = "/api/v1/notifications/channels";
        let made: Value = api
            .post(channels, &webhook("a"))
            .await
            .json()
            .await
            .unwrap();
        let channel = format!("{channels}/{}", made["id"].as_str().expect("an id"));
        let gc = |cron: &str| {
            json!({ "enabled": false, "cron": cron, "timezone": "UTC", "pause": "24h",
                    "repack_below_pct": 50, "max_repack": "10GiB" })
        };
        let checks = |cron: &str| {
            let level = |cron: &str| json!({ "enabled": true, "cron": cron, "timezone": "UTC" });
            json!({ "structure": level(cron), "packs": level("0 4 * * 3"),
                    "restore": level("0 5 2 * *") })
        };
        let revoke = "/api/v1/hosts/web-01/revoke".to_string();
        let gc_path = format!("/api/v1/repositories/{repo}/gc/settings");
        let checks_path = format!("/api/v1/repositories/{repo}/checks/settings");
        let cases = [
            (Method::PUT, channel, webhook("b"), webhook("c"), "name", 2),
            (Method::POST, revoke, json!({}), json!({}), "status", 1),
            (
                Method::PUT,
                gc_path,
                gc("0 3 * * 1"),
                gc("0 3 * * 2"),
                "cron",
                2,
            ),
            (
                Method::PUT,
                checks_path,
                checks("0 2 * * 1"),
                checks("0 2 * * 2"),
                "cron",
                2,
            ),
        ];
        for (method, path, first, second, field, changes) in cases {
            let before = number(&ts, "SELECT MAX(seq) FROM audit_events").await;
            ts.state().audit.hooks.handover_delay_ms.store(500, SeqCst);
            // Holds every record back until both requests have run into it.
            let hold = async {
                tokio::time::sleep(Duration::from_millis(200)).await;
                let mut tx = ts.state().db.begin_write().await.unwrap();
                sqlx::query("UPDATE audit_head SET seq = seq")
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(1000)).await;
                tx.commit().await.unwrap();
            };
            let (a, b, ()) = tokio::join!(
                api.request(method.clone(), &path, Some(&first)),
                api.request(method.clone(), &path, Some(&second)),
                hold,
            );
            ts.state().audit.hooks.handover_delay_ms.store(0, SeqCst);
            assert!(a.status().is_success(), "[{name}] {path} {}", a.status());
            assert!(b.status().is_success(), "[{name}] {path} {}", b.status());
            let items = records(&api).await;
            let was: Vec<Value> = (items["items"].as_array().unwrap().iter())
                .filter(|item| item["seq"].as_i64().unwrap() > before)
                .flat_map(|item| item["changes"].as_array().unwrap().clone())
                .filter(|change| change["field"].as_str().unwrap().ends_with(field))
                .map(|change| change["was"].clone())
                .collect();
            assert_eq!(was.len(), changes, "[{name}] {path} {was:?}");
            if changes == 2 {
                assert_ne!(was[0], was[1], "[{name}] {path}");
            }
        }
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_does_not_wait_for_itself_behind_a_wrong_password() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let state = ts.state().clone();
        // With no connection free, the look-up of who the password was for waits.
        let mut held = Vec::new();
        while let Ok(Ok(connection)) =
            tokio::time::timeout(Duration::from_millis(500), state.db.pool.acquire()).await
        {
            held.push(connection);
        }
        refusals::wrong_password(&state, Entry::default(), "admin".into()).await;
        let stopping = tokio::spawn({
            let state = state.clone();
            async move { refusals::flush_all(&state).await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(held);
        let stopped = tokio::time::timeout(Duration::from_secs(5), stopping).await;
        assert!(stopped.is_ok(), "[{name}] the two wait for each other");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_folded_refusal_names_every_address() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        for address in ["203.0.113.1", "203.0.113.1", "198.51.100.7"] {
            let mut entry = refused_entry(0, "a");
            entry.address = Some(address.into());
            refusals::refused(ts.state(), entry).await;
        }
        refusals::flush_due(ts.state(), now_ms() + refusals::WINDOW_MS).await;
        let item = newest(&api, "snapshot.delete").await;
        assert_eq!(item["count"], 3, "[{name}] {item}");
        let addresses = &item["details"]["addresses"];
        assert_eq!(addresses["total"], 2, "[{name}] {item}");
        assert_eq!(addresses["items"][1], "198.51.100.7", "[{name}] {item}");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_ended_by_wrong_passwords_is_recorded() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start_with(&backend, trusting_proxy).await;
        let api = ts.api().await;
        let cases = [
            ("vic", "/api/v1/auth/step-up", "auth.step_up", 422),
            ("val", "/api/v1/auth/login", "auth.sign_in", 401),
        ];
        for (who, path, action, status) in cases {
            let user = ts.user(who, "viewer").await;
            let body = json!({ "username": who, "password": "not it at all!" });
            for n in 0..5 {
                let answer = user.post(path, &body).await.status();
                assert_eq!(answer, status, "[{name}] {who} {n}");
            }
            assert_eq!(user.get("/api/v1/hosts").await.status(), 401, "[{name}]");
            let seen = wait_until(Duration::from_secs(5), || async {
                let ended = "SELECT COUNT(*) FROM audit_events WHERE \
                             body LIKE '%session_ended%' AND action = ";
                number(&ts, &format!("{ended}'{action}'")).await > 0
            })
            .await;
            assert!(seen, "[{name}] {action}: no record of the ended session");
            let item = newest(&api, action).await;
            assert_eq!(item["details"]["session_ended"], true, "[{name}] {item}");
            assert_eq!(item["outcome"], "failed", "[{name}] {item}");
        }
        ts.stop().await;
    }
}

/// Guesses under way when the session ends do not end it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_session_ends_once() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start_with(&backend, trusting_proxy).await;
        let user = ts.user("vic", "viewer").await;
        let url = format!("{}/api/v1/account/password", ts.rest_url());
        let client = reqwest::Client::new();
        let body = json!({ "current_password": "not it at all!", "new_password": PASSWORD });
        let guesses: Vec<_> = (1..=16)
            .map(|n| {
                let request = client.post(&url).header("cookie", user.cookie());
                let request = request.header("x-csrf-token", user.csrf()).json(&body);
                tokio::spawn(
                    request
                        .header("x-forwarded-for", format!("203.0.{n}.1"))
                        .send(),
                )
            })
            .collect();
        for guess in guesses {
            guess.await.unwrap().unwrap();
        }
        wait_events(&ts, "account.change_password", 2).await;
        refusals::flush_due(ts.state(), now_ms() + 7_200_000).await;
        let ended = "SELECT COUNT(*) FROM audit_events WHERE body LIKE '%session_ended%'";
        assert_eq!(number(&ts, ended).await, 1, "[{name}]");
        ts.stop().await;
    }
}

fn policies(prefix: &str, count: usize) -> Value {
    let docs: Vec<String> = (0..count)
        .map(|n| {
            format!(
                "apiVersion: lodestore.io/v1alpha1\nkind: BackupPolicy\nmetadata:\n  \
                 name: {prefix}-{n}\nspec:\n  repository: main\n  selector:\n    \
                 matchLabels:\n      env: prod\n  paths:\n    - /etc\n"
            )
        })
        .collect();
    json!({ "documents": [{ "source": "a.yaml", "yaml": docs.join("---\n") }] })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn records_written_with_a_change_stay_within_the_account() {
    const APPLY: &str = "/api/v1/policies/apply";
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        ts.create_local_repository("main").await;
        let ola = ts.user("ola", "operator").await;
        let val = ts.user("val", "operator").await;
        small_accounts(&ts, 64 * KIB);
        let count = "SELECT COUNT(*) FROM policies";

        // More than the whole account holds.
        let response = val.post(APPLY, &policies("all", 400)).await;
        assert_eq!(response.status(), 429, "[{name}]");
        assert!(response.headers().contains_key("retry-after"), "[{name}]");
        let error: Value = response.json().await.unwrap();
        assert_eq!(error["code"], "rate_limited", "[{name}]");
        assert!(
            error["message"].as_str().unwrap().contains("smaller parts"),
            "[{name}] {error}"
        );
        assert_eq!(number(&ts, count).await, 0, "[{name}]");
        let failed = "SELECT COUNT(*) FROM audit_events WHERE kind = 'event' \
                      AND action = 'policy.apply' AND actor_id = 'user-val' AND outcome = 'failed'";
        assert_eq!(number(&ts, failed).await, 1, "[{name}]");

        let bodies: Vec<Value> = (0..6).map(|b| policies(&format!("b{b}"), 100)).collect();
        let answers = tokio::join!(
            ola.post(APPLY, &bodies[0]),
            ola.post(APPLY, &bodies[1]),
            ola.post(APPLY, &bodies[2]),
            ola.post(APPLY, &bodies[3]),
            ola.post(APPLY, &bodies[4]),
            ola.post(APPLY, &bodies[5]),
        );
        let answers = [
            answers.0, answers.1, answers.2, answers.3, answers.4, answers.5,
        ];
        let statuses: Vec<u16> = answers.iter().map(|a| a.status().as_u16()).collect();
        let mut done = statuses.iter().filter(|s| **s == 200).count();
        assert!(
            statuses.iter().all(|s| *s == 200 || *s == 429),
            "{statuses:?}"
        );
        // Their holds can leave none of them room; the holds come back with them.
        if done == 0 {
            assert_eq!(ola.post(APPLY, &bodies[0]).await.status(), 200, "[{name}]");
            done = 1;
        }
        assert_eq!(number(&ts, count).await, 100 * done as i64, "[{name}]");
        let written = bytes_where(&ts, "actor_id = 'user-ola'").await;
        assert!(
            written <= 64 * KIB + budget::HOLD_BYTES,
            "[{name}] {written} {statuses:?}"
        );
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrator_spends_nothing() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        small_accounts(&ts, 32 * KIB);
        let ada = ts.user("ada", "admin").await;
        for n in 0..100 {
            let response = ada.post("/api/v1/tokens", &new_token()).await;
            assert_eq!(response.status(), 201, "[{name}] {n}");
        }
        let demote = "UPDATE admin_users SET role = 'operator' WHERE id = 'user-ada'";
        sql(&ts, demote.into()).await;
        let response = ada.post("/api/v1/tokens", &new_token()).await;
        assert_eq!(response.status(), 201, "[{name}] after the demotion");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_size_that_cannot_be_read_still_costs_the_hold() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        small_accounts(&ts, budget::HOLD_BYTES);
        let take = || budget::take(ts.state(), None, None, now_ms());
        let permit = take().expect("a full account");
        ts.break_audit_log().await;
        permit.settle(ts.state(), 1).await;
        ts.mend_audit_log().await;
        assert!(take().is_err(), "[{name}] nothing was charged");
        ts.stop().await;
    }
}
