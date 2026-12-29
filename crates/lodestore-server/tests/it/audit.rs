//! The audit log over real HTTP.

use serde_json::{Value, json};
use sqlx::Row;

use crate::common::{Api, TestServer, backends, bearer_client};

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
        let response = bearer_client(&token)
            .get(format!("{}{RECORDS}", ts.rest_url()))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 403, "[{name}]");
        ts.stop().await;
    }
}
