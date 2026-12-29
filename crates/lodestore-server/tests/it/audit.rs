//! The audit log over real HTTP.

use data_encoding::HEXLOWER;
use lodestore_format::audit::{Envelope, GENESIS, record_hash};
use lodestore_server::audit::{Entry, log};
use lodestore_server::auth::tokens::Scope;
use lodestore_server::db::Db;
use serde_json::{Value, json};
use sqlx::Row;

use crate::common::{Api, TestServer, Visitor, backends, bearer_client};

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
