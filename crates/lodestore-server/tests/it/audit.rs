//! The audit log over real HTTP.

use std::collections::BTreeSet;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use data_encoding::HEXLOWER;
use lodestore_format::audit::{Envelope, GENESIS, record_hash};
use lodestore_server::audit::{self, Class, Entry, log, worker};
use lodestore_server::auth::access::Table;
use lodestore_server::auth::tokens::Scope;
use lodestore_server::db::{Db, Dialect, now_ms};
use reqwest::Method;
use serde_json::{Value, json};
use sqlx::Row;
use tokio::io::AsyncWriteExt;
use tokio_util::sync::CancellationToken;

use crate::common::{
    Api, TestServer, Visitor, backends, bearer_client, seed_agent, seed_backup_job, wait_until,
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
        assert_eq!(change_bob(&api).await.status(), 204, "[{name}]");

        let page = records(&api).await;
        assert_eq!(page["total"], 1, "[{name}] {page}");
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
        assert_chain(&ts, 2).await;

        let rows = sqlx::query(
            "SELECT seq, kind, of_seq, outcome, outcome_seq FROM audit_events ORDER BY seq",
        )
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
                (1, "event".into(), 0, "done".into(), 2),
                (2, "outcome".into(), 1, "done".into(), 0),
            ],
            "[{name}]"
        );

        // The record keeps the name of a user who is gone.
        let deleted = api.delete("/api/v1/users/user-bob").await;
        assert_eq!(deleted.status(), 204, "[{name}]");
        let item = &records(&api).await["items"][0];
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
        assert_eq!(numbers, (1..=64).collect::<Vec<i64>>(), "[{name}]");
        assert_chain(&ts, 64).await;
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
            records(&api).await["items"][0]["outcome"] == "done"
        })
        .await;
        assert!(done, "[{name}] {}", records(&api).await);
        assert_eq!(bob(&ts).await.1, "viewer", "[{name}]");
        let item = &records(&api).await["items"][0];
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

        ts.refuse_audit_records("NEW.kind = 'outcome'", "P0001")
            .await;
        change_nobody().await;
        assert_eq!(ts.state().audit.waiting(), 1, "[{name}]");
        assert_eq!(count_records(&ts).await, 1, "[{name}]");
        worker::flush(ts.state()).await;
        assert_eq!(ts.state().audit.waiting(), 1, "[{name}]");
        ts.accept_audit_records().await;
        worker::flush(ts.state()).await;
        worker::flush(ts.state()).await;
        assert_eq!(ts.state().audit.waiting(), 0, "[{name}]");
        assert_eq!(count_records(&ts).await, 2, "[{name}]");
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
        assert_eq!(count_records(&ts).await, 4, "[{name}]");
        assert_chain(&ts, 4).await;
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
        assert_eq!(count_records(&ts).await, 0, "[{name}]");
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
        sqlx::query("UPDATE audit_events SET at = at - 3601000 WHERE seq = 1")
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
