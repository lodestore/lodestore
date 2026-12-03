use crate::common;
use crate::db_facts::db_snapshot;
use crate::db_jobs::{MARIA_SERVER, maria_backup, pg_backup, server};
use crate::guest_restore::{enroll, set_capabilities};

use std::time::Duration;

use common::fake_agent::{Fake, Host, finished, is_ack, report};
use common::{Api, TestServer, backends, wait_until};
use lodestore_format::db::check_manifest;
use lodestore_proto::agent::v1::agent_message::Body as AgentBody;
use lodestore_proto::agent::v1::restore_spec::Target;
use lodestore_proto::agent::v1::server_message::Body as ServerBody;
use lodestore_proto::agent::v1::{
    Database, DatabaseKind, DatabaseRestoreResult, DatabaseServer, DatabaseTarget, JobAccepted,
    JobOutcome, JobReportState, RestoreSpec, RestoreStats, SourceFacts,
};
use lodestore_server::db::now_ms;
use prost::Message;
use serde_json::{Value, json};
use sqlx::Row;
use tokio::sync::mpsc;

const SYSID: u64 = 7_300_000_000_000_000_001;
const OTHER_SYSID: u64 = 7_300_000_000_000_000_002;
const CAPS: &str = r#"["restore_v1","restore_roots_v1","db_restore_v1"]"#;
const AGENT_CAPS: [&str; 3] = ["restore_v1", "restore_roots_v1", "db_restore_v1"];
const MYSQL_SERVER: &str = "33333333-3333-4333-8333-333333333333";

fn pg(id: u64, port: u32, version: &str, databases: &[(&str, u32)]) -> DatabaseServer {
    DatabaseServer {
        kind: DatabaseKind::Postgres as i32,
        port,
        version: version.to_string(),
        unreachable: false,
        server_id: id.to_string(),
        databases: databases
            .iter()
            .map(|(name, oid)| Database {
                name: (*name).to_string(),
                oid: *oid,
            })
            .collect(),
        mariadb: false,
    }
}

fn maria(names: &[&str]) -> DatabaseServer {
    server(
        DatabaseKind::Mysql,
        (MARIA_SERVER, 3306, "11.4.2"),
        true,
        names,
    )
}

async fn seed(ts: &TestServer, host: &Host, servers: Vec<DatabaseServer>, allow: bool) {
    let facts = SourceFacts {
        databases: servers,
        db_in_place_allowed: allow,
        ..Default::default()
    };
    lodestore_server::sources::record(ts.state(), &host.id, &facts, &mut None, now_ms())
        .await
        .unwrap();
}

struct Env {
    ts: TestServer,
    api: Api,
    repo: String,
    host: Host,
    snapshot: String,
}

/// Host `db1` with PostgreSQL `app` (oid 16384) and a signed snapshot of it.
async fn setup(backend: &common::Backend, allow: bool) -> Env {
    let ts = TestServer::start(backend).await;
    let api = ts.api().await;
    let repo = ts.create_local_repository("main").await;
    let host = enroll(&ts, &api, &repo, "db1").await;
    set_capabilities(&ts, &host, CAPS).await;
    seed(
        &ts,
        &host,
        vec![pg(SYSID, 5432, "16.4", &[("app", 16384)])],
        allow,
    )
    .await;
    let snapshot = db_snapshot(&ts, &repo, &host, ("postgres", pg_backup(SYSID, 16384))).await;
    Env {
        ts,
        api,
        repo,
        host,
        snapshot,
    }
}

impl Env {
    fn new_body(&self, name: &str) -> Value {
        json!({
            "snapshot_id": self.snapshot,
            "target_host_id": self.host.id,
            "server_id": SYSID.to_string(),
            "mode": "new",
            "name": name,
        })
    }

    fn replace_body(&self) -> Value {
        json!({
            "snapshot_id": self.snapshot,
            "target_host_id": self.host.id,
            "server_id": SYSID.to_string(),
            "mode": "replace",
            "expected_oid": 16384,
        })
    }

    async fn jobs(&self) -> i64 {
        sqlx::query("SELECT COUNT(*) AS n FROM jobs WHERE kind = 'restore'")
            .fetch_one(&self.ts.state().db.pool)
            .await
            .unwrap()
            .get("n")
    }

    async fn targets(&self, snapshot: &str) -> Value {
        let response = self
            .api
            .get(&format!(
                "/api/v1/restore/snapshots/{snapshot}/database/targets"
            ))
            .await;
        assert_eq!(response.status(), 200);
        response.json().await.unwrap()
    }

    async fn job(&self, id: &str) -> Value {
        self.api
            .get(&format!("/api/v1/jobs/{id}"))
            .await
            .json()
            .await
            .unwrap()
    }
}

async fn post(api: &Api, body: &Value) -> (u16, Value) {
    let response = api.post("/api/v1/restores/database", body).await;
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(Value::Null))
}

async fn post_as(ts: &TestServer, client: &reqwest::Client, body: &Value) -> (u16, Value) {
    let response = client
        .post(format!("{}/api/v1/restores/database", ts.rest_url()))
        .json(body)
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(Value::Null))
}

async fn queued_spec(ts: &TestServer, job_id: &str) -> RestoreSpec {
    let raw: Vec<u8> = sqlx::query("SELECT spec FROM jobs WHERE id = $1")
        .bind(job_id)
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap()
        .get("spec");
    RestoreSpec::decode(raw.as_slice()).unwrap()
}

fn database_target(spec: &RestoreSpec) -> DatabaseTarget {
    match &spec.target {
        Some(Target::Database(target)) => target.clone(),
        other => panic!("not a database target: {other:?}"),
    }
}

fn assigned_restore(body: ServerBody) -> Option<(String, RestoreSpec)> {
    match body {
        ServerBody::JobAssign(a) => a.restore.map(|r| (a.job_id, r)),
        _ => None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_restore_new_queues_job() {
    for backend in backends() {
        let name = backend.name();
        let env = setup(&backend, false).await;
        let other = enroll(&env.ts, &env.api, &env.repo, "db2").await;
        set_capabilities(&env.ts, &other, CAPS).await;
        seed(
            &env.ts,
            &other,
            vec![pg(OTHER_SYSID, 5432, "15.4", &[("billing", 16384)])],
            false,
        )
        .await;

        let targets = env.targets(&env.snapshot).await;
        assert_eq!(targets["engine"], "postgres", "[{name}]");
        assert_eq!(targets["source"]["hostname"], "db1", "[{name}]");
        assert_eq!(targets["source"]["host_id"], env.host.id, "[{name}]");
        assert_eq!(targets["source"]["server_id"], SYSID.to_string());
        assert_eq!(targets["source"]["database"], "app", "[{name}]");
        let list = targets["targets"].as_array().unwrap();
        assert_eq!(list.len(), 2, "[{name}] {targets}");
        assert_eq!(
            list[0]["hostname"], "db1",
            "[{name}] the source comes first"
        );
        assert_eq!(list[0]["compatible"], true, "[{name}]");
        assert_eq!(list[0]["is_source"], true, "[{name}]");
        assert_eq!(list[0]["databases"], json!(["app"]), "[{name}]");
        assert_eq!(list[0]["replace_reason"], "disabled", "[{name}]");
        assert_eq!(list[1]["compatible"], false, "[{name}]");
        assert_eq!(list[1]["reason"], "older_than_dump", "[{name}]");
        assert_eq!(list[1]["replace_reason"], "not_source", "[{name}]");

        let (status, body) = post(&env.api, &env.new_body("app_restored_2026_12_02")).await;
        assert_eq!(status, 201, "[{name}] {body}");
        let job_id = body["job_id"].as_str().unwrap().to_string();

        let spec = queued_spec(&env.ts, &job_id).await;
        let target = database_target(&spec);
        assert_eq!(spec.snapshot_id, env.snapshot, "[{name}]");
        assert!(spec.destination.is_empty() && !spec.in_place, "[{name}]");
        assert_eq!(target.database, "app_restored_2026_12_02", "[{name}]");
        assert!(!target.in_place, "[{name}]");
        assert_eq!(target.kind, DatabaseKind::Postgres as i32, "[{name}]");
        assert_eq!(target.server_id, SYSID.to_string(), "[{name}]");
        assert_eq!(target.port, 5432, "[{name}]");
        assert_eq!(target.expected_oid, 0, "[{name}]");
        assert_eq!(target.source_engine, "postgres", "[{name}]");
        assert_eq!(target.dump_client_version, "16.4", "[{name}]");
        assert_eq!(
            target.create.get("encoding").map(String::as_str),
            Some("UTF8")
        );
        assert_eq!(target.source_size, 123_456_789, "[{name}]");

        let mut agent = Fake::connect_with(&env.ts, &env.host, &AGENT_CAPS).await;
        let (assigned, sent) = agent.recv(assigned_restore).await;
        assert_eq!(assigned, job_id, "[{name}]");
        let sent = database_target(&sent);
        assert!(
            !sent.manifest.is_empty(),
            "[{name}] the job carries no manifest"
        );
        let manifest = lodestore_format::pb::Snapshot::decode(sent.manifest.as_slice()).unwrap();
        let (key, meta) = check_manifest(&manifest).unwrap();
        assert_eq!(key.as_str(), format!("postgres/{SYSID}/16384"), "[{name}]");
        assert_eq!(meta.database, "app", "[{name}]");
        drop(agent);

        let record: Value = serde_json::from_str(
            &sqlx::query("SELECT restore_json FROM jobs WHERE id = $1")
                .bind(&job_id)
                .fetch_one(&env.ts.state().db.pool)
                .await
                .unwrap()
                .get::<String, _>("restore_json"),
        )
        .unwrap();
        assert_eq!(
            record["items_b64"],
            json!(["L2RhdGFiYXNlLmR1bXA", "L2dsb2JhbHMuc3Fs"]),
            "[{name}]"
        );

        let job = env.job(&job_id).await;
        let database = &job["restore"]["database"];
        assert_eq!(database["engine"], "postgres", "[{name}] {job}");
        assert_eq!(database["source_hostname"], "db1", "[{name}]");
        assert_eq!(database["source_database"], "app", "[{name}]");
        assert_eq!(database["database"], "app_restored_2026_12_02", "[{name}]");
        assert_eq!(database["replace"], false, "[{name}]");
        assert_eq!(database["cross_host"], false, "[{name}]");
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_restore_replace_requires_scope_and_step_up() {
    for backend in backends() {
        let name = backend.name();
        let env = setup(&backend, true).await;
        let ts = &env.ts;
        let body = env.replace_body();

        let db = common::bearer_client(&ts.issue_token(&["restore:db"]).await);
        let (status, got) = post_as(ts, &db, &body).await;
        assert_eq!(status, 403, "[{name}] {got}");
        let (status, got) = post_as(ts, &db, &env.new_body("app_a")).await;
        assert_eq!(status, 201, "[{name}] {got}");
        let in_place = common::bearer_client(&ts.issue_token(&["restore:db-in-place"]).await);
        let (status, got) = post_as(ts, &in_place, &env.new_body("app_b")).await;
        assert_eq!(status, 403, "[{name}] new with restore:db-in-place: {got}");
        let files =
            common::bearer_client(&ts.issue_token(&["restore:host", "restore:in-place"]).await);
        for body in [&body, &env.new_body("app_c")] {
            let (status, _) = post_as(ts, &files, body).await;
            assert_eq!(status, 403, "[{name}] file scopes");
        }
        assert_eq!(env.jobs().await, 1, "[{name}]");

        let (status, got) = post_as(ts, &in_place, &body).await;
        assert_eq!(status, 201, "[{name}] {got}");
        let target = database_target(&queued_spec(ts, got["job_id"].as_str().unwrap()).await);
        assert!(target.in_place, "[{name}]");
        assert_eq!(target.database, "app", "[{name}]");
        assert_eq!(target.expected_oid, 16384, "[{name}]");

        let no_csrf = reqwest::Client::new()
            .post(format!("{}/api/v1/restores/database", ts.rest_url()))
            .header("cookie", env.api.cookie())
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(no_csrf.status(), 403, "[{name}] without CSRF");

        sqlx::query("UPDATE sessions SET authenticated_at = $1")
            .bind(now_ms() - 16 * 60_000)
            .execute(&ts.state().db.pool)
            .await
            .unwrap();
        let before = env.jobs().await;
        let (status, got) = post(&env.api, &body).await;
        assert_eq!(status, 403, "[{name}] {got}");
        assert_eq!(got["code"], "step_up_required", "[{name}]");
        assert_eq!(env.jobs().await, before, "[{name}]");
        let (status, got) = post(&env.api, &env.new_body("app_d")).await;
        assert_eq!(
            status, 201,
            "[{name}] a new database needs no step-up: {got}"
        );
        let step = env
            .api
            .post(
                "/api/v1/auth/step-up",
                &json!({ "password": common::ADMIN_PASSWORD }),
            )
            .await;
        assert_eq!(step.status(), 204, "[{name}]");
        let (status, got) = post(&env.api, &body).await;
        assert_eq!(status, 201, "[{name}] {got}");

        sqlx::query("UPDATE api_tokens SET revoked_at = $1")
            .bind(now_ms())
            .execute(&ts.state().db.pool)
            .await
            .unwrap();
        let (status, _) = post_as(ts, &in_place, &body).await;
        assert_eq!(status, 401, "[{name}] revoked token");
        let expiring = common::bearer_client(&ts.issue_token(&["restore:db-in-place"]).await);
        sqlx::query("UPDATE api_tokens SET expires_at = $1 WHERE revoked_at IS NULL")
            .bind(now_ms() - 1000)
            .execute(&ts.state().db.pool)
            .await
            .unwrap();
        let (status, _) = post_as(ts, &expiring, &body).await;
        assert_eq!(status, 401, "[{name}] expired token");
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_restore_agent_claims_no_rights() {
    for backend in backends() {
        let name = backend.name();
        let env = setup(&backend, true).await;
        let token = common::bearer_client(&env.ts.issue_token(&["restore:db"]).await);
        let (status, got) = post_as(&env.ts, &token, &env.replace_body()).await;
        assert_eq!(
            status, 403,
            "[{name}] the agent's flag grants nothing: {got}"
        );
        assert_eq!(env.jobs().await, 0, "[{name}]");
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_restore_replace_flag_off() {
    for backend in backends() {
        let name = backend.name();
        let env = setup(&backend, false).await;
        let (status, got) = post(&env.api, &env.replace_body()).await;
        assert_eq!(status, 400, "[{name}] {got}");
        assert_eq!(got["code"], "db_in_place_disabled", "[{name}]");
        assert!(
            got["message"].as_str().unwrap().contains("db1"),
            "[{name}] {got}"
        );
        assert_eq!(env.jobs().await, 0, "[{name}]");
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_restore_replace_other_server() {
    for backend in backends() {
        let name = backend.name();
        let env = setup(&backend, true).await;
        seed(
            &env.ts,
            &env.host,
            vec![
                pg(SYSID, 5432, "16.4", &[("app", 16384)]),
                pg(OTHER_SYSID, 5433, "16.4", &[("app", 16384)]),
            ],
            true,
        )
        .await;
        let mut body = env.replace_body();
        body["server_id"] = json!(OTHER_SYSID.to_string());
        let (status, got) = post(&env.api, &body).await;
        assert_eq!(status, 422, "[{name}] other server of the host: {got}");
        assert_eq!(got["code"], "db_replace_other_server", "[{name}]");

        let other = enroll(&env.ts, &env.api, &env.repo, "db2").await;
        set_capabilities(&env.ts, &other, CAPS).await;
        seed(
            &env.ts,
            &other,
            vec![pg(SYSID, 5432, "16.4", &[("app", 16384)])],
            true,
        )
        .await;
        let mut body = env.replace_body();
        body["target_host_id"] = json!(other.id);
        let (status, got) = post(&env.api, &body).await;
        assert_eq!(status, 422, "[{name}] other host: {got}");
        assert_eq!(got["code"], "db_replace_other_server", "[{name}]");
        assert_eq!(env.jobs().await, 0, "[{name}]");

        let targets = env.targets(&env.snapshot).await;
        let sources = targets["targets"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|t| t["is_source"] == true)
            .count();
        assert_eq!(sources, 1, "[{name}] {targets}");
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_restore_replace_missing_database() {
    for backend in backends() {
        let name = backend.name();
        let env = setup(&backend, true).await;
        seed(
            &env.ts,
            &env.host,
            vec![pg(SYSID, 5432, "16.4", &[("other", 16384)])],
            true,
        )
        .await;
        let (status, got) = post(&env.api, &env.replace_body()).await;
        assert_eq!(status, 404, "[{name}] {got}");
        assert_eq!(got["code"], "db_not_found", "[{name}]");
        assert_eq!(env.jobs().await, 0, "[{name}]");
        let targets = env.targets(&env.snapshot).await;
        assert_eq!(
            targets["targets"][0]["replace_reason"], "missing",
            "[{name}]"
        );
        assert!(targets["targets"][0]["replace_database"].is_null());
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_restore_replace_after_replace() {
    for backend in backends() {
        let name = backend.name();
        let env = setup(&backend, true).await;
        let old = db_snapshot(
            &env.ts,
            &env.repo,
            &env.host,
            ("postgres", pg_backup(SYSID, 100)),
        )
        .await;
        seed(
            &env.ts,
            &env.host,
            vec![pg(
                SYSID,
                5432,
                "16.4",
                &[("app_before_restore_2026_12_02", 100), ("app", 200)],
            )],
            true,
        )
        .await;
        let targets = env.targets(&old).await;
        let source = &targets["targets"][0];
        assert_eq!(
            source["replace_database"],
            json!({"name": "app", "oid": 200}),
            "[{name}] {targets}"
        );
        assert_eq!(source["replaced_since"], true, "[{name}]");
        assert_eq!(source["replace_allowed"], true, "[{name}]");

        let mut body = env.replace_body();
        body["snapshot_id"] = json!(old);
        body["expected_oid"] = json!(200);
        let (status, got) = post(&env.api, &body).await;
        assert_eq!(status, 201, "[{name}] {got}");
        let spec = queued_spec(&env.ts, got["job_id"].as_str().unwrap()).await;
        let target = database_target(&spec);
        assert_eq!(target.database, "app", "[{name}]");
        assert_eq!(target.expected_oid, 200, "[{name}]");
        assert!(
            !format!("{target:?}").contains("_before_restore_"),
            "[{name}] {target:?}"
        );
        let job = env.job(got["job_id"].as_str().unwrap()).await;
        assert_eq!(job["restore"]["database"]["database"], "app", "[{name}]");

        let fresh = env.targets(&env.snapshot).await;
        assert_eq!(fresh["targets"][0]["replaced_since"], true, "[{name}]");
        seed(
            &env.ts,
            &env.host,
            vec![pg(SYSID, 5432, "16.4", &[("app", 16384)])],
            true,
        )
        .await;
        let plain = env.targets(&env.snapshot).await;
        assert_eq!(plain["targets"][0]["replaced_since"], false, "[{name}]");
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_restore_replace_expected_oid() {
    for backend in backends() {
        let name = backend.name();
        let env = setup(&backend, true).await;

        let mut body = env.replace_body();
        body.as_object_mut().unwrap().remove("expected_oid");
        let (status, got) = post(&env.api, &body).await;
        assert_eq!(status, 400, "[{name}] missing oid: {got}");
        assert_eq!(got["code"], "validation", "[{name}]");

        let (status, got) = post(&env.api, &{
            let mut body = env.new_body("app_x");
            body["expected_oid"] = json!(16384);
            body
        })
        .await;
        assert_eq!(status, 400, "[{name}] oid on a new database: {got}");
        assert_eq!(got["code"], "validation", "[{name}]");

        let mut body = env.replace_body();
        body["expected_oid"] = json!(999);
        let (status, got) = post(&env.api, &body).await;
        assert_eq!(status, 409, "[{name}] other oid: {got}");
        assert_eq!(got["code"], "db_target_changed", "[{name}]");
        assert!(
            got["message"]
                .as_str()
                .unwrap()
                .starts_with("The database app on "),
            "[{name}] the name stays in the case it was written: {got}"
        );
        assert_eq!(env.jobs().await, 0, "[{name}]");

        let (status, got) = post(&env.api, &env.replace_body()).await;
        assert_eq!(status, 201, "[{name}] {got}");
        let spec = queued_spec(&env.ts, got["job_id"].as_str().unwrap()).await;
        assert_eq!(database_target(&spec).expected_oid, 16384, "[{name}]");

        seed(
            &env.ts,
            &env.host,
            vec![pg(SYSID, 5432, "16.4", &[("app", 16385)])],
            true,
        )
        .await;
        let (status, got) = post(&env.api, &env.replace_body()).await;
        assert_eq!(status, 409, "[{name}] oid changed since the listing: {got}");
        assert_eq!(got["code"], "db_target_changed", "[{name}]");
        assert_eq!(env.jobs().await, 1, "[{name}]");

        let maria_snapshot = db_snapshot(
            &env.ts,
            &env.repo,
            &env.host,
            ("mysql", maria_backup(MARIA_SERVER)),
        )
        .await;
        seed(
            &env.ts,
            &env.host,
            vec![pg(SYSID, 5432, "16.4", &[("app", 16384)]), maria(&["shop"])],
            true,
        )
        .await;
        let maria_body = json!({
            "snapshot_id": maria_snapshot,
            "target_host_id": env.host.id,
            "server_id": MARIA_SERVER,
            "mode": "replace",
            "expected_oid": 1,
        });
        let (status, got) = post(&env.api, &maria_body).await;
        assert_eq!(status, 400, "[{name}] oid on MariaDB: {got}");
        assert_eq!(got["code"], "validation", "[{name}]");
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_restore_replace_unverified() {
    for backend in backends() {
        let name = backend.name();
        let env = setup(&backend, true).await;
        sqlx::query("UPDATE snapshots SET verified_at = NULL, verified_by = NULL")
            .execute(&env.ts.state().db.pool)
            .await
            .unwrap();
        let (status, got) = post(&env.api, &env.replace_body()).await;
        assert_eq!(status, 400, "[{name}] {got}");
        assert_eq!(got["code"], "restore_unverified_in_place", "[{name}]");
        let (status, got) = post(&env.api, &env.new_body("app_x")).await;
        assert_eq!(status, 400, "[{name}] {got}");
        assert_eq!(got["code"], "restore_unverified_not_confirmed", "[{name}]");
        assert_eq!(env.jobs().await, 0, "[{name}]");
        let mut body = env.new_body("app_x");
        body["accept_unverified"] = json!(true);
        let (status, got) = post(&env.api, &body).await;
        assert_eq!(status, 201, "[{name}] {got}");
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_restore_names() {
    for backend in backends() {
        let name = backend.name();
        let env = setup(&backend, true).await;
        let maria_snapshot = db_snapshot(
            &env.ts,
            &env.repo,
            &env.host,
            ("mysql", maria_backup(MARIA_SERVER)),
        )
        .await;
        let mut long = pg_backup(SYSID, 16385);
        long.meta.database = "d".repeat(45);
        let long_snapshot = db_snapshot(&env.ts, &env.repo, &env.host, ("postgres", long)).await;
        seed(
            &env.ts,
            &env.host,
            vec![
                pg(
                    SYSID,
                    5432,
                    "16.4",
                    &[("app", 16384), (&"d".repeat(45), 16385)],
                ),
                maria(&["shop"]),
            ],
            true,
        )
        .await;
        let pg_body = |name: &str| env.new_body(name);
        let maria_body = |name: &str| {
            json!({
                "snapshot_id": maria_snapshot,
                "target_host_id": env.host.id,
                "server_id": MARIA_SERVER,
                "mode": "new",
                "name": name,
            })
        };
        for (body, bad) in [
            (pg_body(""), "empty"),
            (pg_body(&"a".repeat(64)), "64 bytes of PostgreSQL"),
            (pg_body("a\u{0}b"), "NUL"),
            (maria_body(&"a".repeat(65)), "65 characters of MySQL"),
            (maria_body("shop2 "), "a space at the end"),
            (maria_body("a\u{0}b"), "NUL of MySQL"),
        ] {
            let (status, got) = post(&env.api, &body).await;
            assert_eq!(status, 400, "[{name}] {bad}: {got}");
            assert_eq!(got["code"], "validation", "[{name}] {bad}");
        }
        let mut nameless = pg_body("x");
        nameless.as_object_mut().unwrap().remove("name");
        let (status, got) = post(&env.api, &nameless).await;
        assert_eq!((status, got["code"].as_str()), (400, Some("validation")));
        assert_eq!(env.jobs().await, 0, "[{name}]");

        let (status, got) = post(&env.api, &pg_body("app")).await;
        assert_eq!(status, 409, "[{name}] {got}");
        assert_eq!(got["code"], "db_exists", "[{name}]");
        let (status, got) = post(&env.api, &maria_body("shop")).await;
        assert_eq!(status, 409, "[{name}] {got}");
        assert_eq!(got["code"], "db_exists", "[{name}]");
        let (status, got) = post(&env.api, &pg_body(&"a".repeat(63))).await;
        assert_eq!(status, 201, "[{name}] 63 bytes fit PostgreSQL: {got}");
        let (status, got) = post(&env.api, &maria_body(&"é".repeat(64))).await;
        assert_eq!(status, 201, "[{name}] 64 characters fit MySQL: {got}");

        let mut body = env.replace_body();
        body["snapshot_id"] = json!(long_snapshot);
        let (status, got) = post(&env.api, &body).await;
        assert_eq!(status, 422, "[{name}] {got}");
        assert_eq!(got["code"], "db_name_too_long", "[{name}]");
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_restore_engine_mismatch() {
    for backend in backends() {
        let name = backend.name();
        let env = setup(&backend, true).await;
        let maria_snapshot = db_snapshot(
            &env.ts,
            &env.repo,
            &env.host,
            ("mysql", maria_backup(MARIA_SERVER)),
        )
        .await;
        seed(
            &env.ts,
            &env.host,
            vec![server(
                DatabaseKind::Mysql,
                (MYSQL_SERVER, 3306, "11.4.2"),
                false,
                &["shop"],
            )],
            true,
        )
        .await;
        let targets = env.targets(&maria_snapshot).await;
        assert_eq!(targets["engine"], "mariadb", "[{name}]");
        assert_eq!(targets["targets"], json!([]), "[{name}] {targets}");
        let (status, got) = post(
            &env.api,
            &json!({
                "snapshot_id": maria_snapshot,
                "target_host_id": env.host.id,
                "server_id": MYSQL_SERVER,
                "mode": "new",
                "name": "shop2",
            }),
        )
        .await;
        assert_eq!(status, 422, "[{name}] {got}");
        assert_eq!(got["code"], "db_target_incompatible", "[{name}]");
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_restore_refuses_early() {
    for backend in backends() {
        let name = backend.name();
        let env = setup(&backend, true).await;
        let other = enroll(&env.ts, &env.api, &env.repo, "db2").await;
        let body = |host: &Host, server: &str| {
            let mut body = env.new_body("app_new");
            body["target_host_id"] = json!(host.id);
            body["server_id"] = json!(server);
            body
        };

        set_capabilities(&env.ts, &other, r#"["restore_v1","restore_roots_v1"]"#).await;
        seed(
            &env.ts,
            &other,
            vec![pg(OTHER_SYSID, 5432, "16.4", &[])],
            false,
        )
        .await;
        let (status, got) = post(&env.api, &body(&other, &OTHER_SYSID.to_string())).await;
        assert_eq!(status, 422, "[{name}] {got}");
        assert_eq!(got["code"], "restore_agent_outdated", "[{name}]");
        let targets = env.targets(&env.snapshot).await;
        let outdated = targets["targets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["hostname"] == "db2")
            .unwrap();
        assert_eq!(outdated["reason"], "agent_outdated", "[{name}]");

        set_capabilities(&env.ts, &other, CAPS).await;
        let mut unreachable = pg(OTHER_SYSID, 5432, "", &[]);
        unreachable.unreachable = true;
        unreachable.server_id = String::new();
        seed(&env.ts, &other, vec![unreachable], false).await;
        let targets = env.targets(&env.snapshot).await;
        let down = targets["targets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["hostname"] == "db2")
            .unwrap();
        assert_eq!(down["reason"], "unreachable", "[{name}] {targets}");
        assert_eq!(down["compatible"], false, "[{name}]");

        seed(
            &env.ts,
            &other,
            vec![pg(OTHER_SYSID, 5432, "16.4", &[])],
            false,
        )
        .await;
        sqlx::query("UPDATE agents SET sources_collected_at = $1 WHERE id = $2")
            .bind(now_ms() - 16 * 60_000)
            .bind(&other.id)
            .execute(&env.ts.state().db.pool)
            .await
            .unwrap();
        let (status, got) = post(&env.api, &body(&other, &OTHER_SYSID.to_string())).await;
        assert_eq!(status, 409, "[{name}] {got}");
        assert_eq!(got["code"], "db_facts_stale", "[{name}]");
        let (status, got) = post(&env.api, &body(&env.host, "999")).await;
        assert_eq!(status, 404, "[{name}] {got}");
        assert_eq!(env.jobs().await, 0, "[{name}]");
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_restore_cross_host_recorded() {
    for backend in backends() {
        let name = backend.name();
        let env = setup(&backend, false).await;
        let other = enroll(&env.ts, &env.api, &env.repo, "db2").await;
        set_capabilities(&env.ts, &other, CAPS).await;
        seed(
            &env.ts,
            &other,
            vec![pg(OTHER_SYSID, 5432, "17.0", &[("billing", 16384)])],
            false,
        )
        .await;
        let mut body = env.new_body("app_copy");
        body["target_host_id"] = json!(other.id);
        body["server_id"] = json!(OTHER_SYSID.to_string());
        let (status, got) = post(&env.api, &body).await;
        assert_eq!(status, 201, "[{name}] {got}");
        let job = env.job(got["job_id"].as_str().unwrap()).await;
        let database = &job["restore"]["database"];
        assert_eq!(database["cross_host"], true, "[{name}] {job}");
        assert_eq!(database["source_hostname"], "db1", "[{name}]");
        assert_eq!(job["restore"]["source_hostname"], "db1", "[{name}]");
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_restore_dispatch_agent_outdated() {
    for backend in backends() {
        let name = backend.name();
        let env = setup(&backend, false).await;
        let (status, got) = post(&env.api, &env.new_body("app_new")).await;
        assert_eq!(status, 201, "[{name}] {got}");
        let job_id = got["job_id"].as_str().unwrap().to_string();

        let mut agent =
            Fake::connect_with(&env.ts, &env.host, &["restore_v1", "restore_roots_v1"]).await;
        let sent = agent.drain(Duration::from_secs(3)).await;
        assert!(
            sent.into_iter().all(|m| assigned_restore(m).is_none()),
            "[{name}] the job reached an agent that cannot restore databases"
        );
        let job = env.job(&job_id).await;
        assert_eq!(job["state"], "failed", "[{name}] {job}");
        assert_eq!(job["error_code"], "restore_agent_outdated", "[{name}]");
        drop(agent);
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_restore_dispatch_replace_expired() {
    for backend in backends() {
        let name = backend.name();
        let env = setup(&backend, true).await;
        let (status, got) = post(&env.api, &env.replace_body()).await;
        assert_eq!(status, 201, "[{name}] {got}");
        let replace = got["job_id"].as_str().unwrap().to_string();
        let (status, got) = post(&env.api, &env.new_body("app_new")).await;
        assert_eq!(status, 201, "[{name}] {got}");
        let new = got["job_id"].as_str().unwrap().to_string();
        sqlx::query("UPDATE jobs SET queued_at = queued_at - $1")
            .bind(15 * 60_000 + 1000)
            .execute(&env.ts.state().db.pool)
            .await
            .unwrap();

        let mut agent = Fake::connect_with(&env.ts, &env.host, &AGENT_CAPS).await;
        let (assigned, _) = agent.recv(assigned_restore).await;
        assert_eq!(assigned, new, "[{name}] a new database does not expire");
        let job = env.job(&replace).await;
        assert_eq!(job["state"], "failed", "[{name}] {job}");
        assert_eq!(job["error_code"], "restore_expired", "[{name}]");
        drop(agent);
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_restore_result_shown() {
    for backend in backends() {
        let name = backend.name();
        let env = setup(&backend, true).await;
        let (status, got) = post(&env.api, &env.replace_body()).await;
        assert_eq!(status, 201, "[{name}] {got}");
        let job_id = got["job_id"].as_str().unwrap().to_string();

        let mut agent = Fake::connect_with(&env.ts, &env.host, &AGENT_CAPS).await;
        let (assigned, _) = agent.recv(assigned_restore).await;
        assert_eq!(assigned, job_id, "[{name}]");
        agent
            .send(AgentBody::JobAccepted(JobAccepted {
                job_id: job_id.clone(),
                started_at_ms: now_ms(),
            }))
            .await;
        let mut done = finished(&job_id, JobOutcome::Succeeded, "");
        done.stats = None;
        done.restore = Some(RestoreStats {
            files: 2,
            database: Some(DatabaseRestoreResult {
                database: "app".into(),
                replaced: true,
                before_name: "app_before_restore_2026_12_02".into(),
                roles_created: (0..100).map(|n| format!("role_{n}")).collect(),
                roles_created_total: 100,
                journal: "j".repeat(1000),
                events_disabled: 2,
                props_not_applied: (0..100).map(|n| format!("prop_{n}")).collect(),
            }),
            ..Default::default()
        });
        agent.send(AgentBody::JobFinished(done)).await;
        assert_eq!(agent.recv(is_ack).await, job_id, "[{name}]");

        let job = env.job(&job_id).await;
        assert_eq!(job["state"], "succeeded", "[{name}] {job}");
        let result = &job["restore_result"]["database"];
        assert_eq!(result["database"], "app", "[{name}] {job}");
        assert_eq!(result["replaced"], true, "[{name}]");
        assert_eq!(result["before_name"], "app_before_restore_2026_12_02");
        assert_eq!(result["roles_created"].as_array().unwrap().len(), 64);
        assert_eq!(result["roles_created_total"], 100, "[{name}]");
        assert_eq!(result["journal"].as_str().unwrap().len(), 256, "[{name}]");
        assert_eq!(result["events_disabled"], 2, "[{name}]");
        assert_eq!(result["props_not_applied"].as_array().unwrap().len(), 64);
        drop(agent);
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_restore_agent_restart_report() {
    for backend in backends() {
        let name = backend.name();
        for (code, step) in [
            ("db_replace_incomplete", "renamed"),
            ("db_replace_interrupted", "closed"),
            ("db_restore_interrupted", "restoring"),
        ] {
            let env = setup(&backend, true).await;
            let (status, got) = post(&env.api, &env.replace_body()).await;
            assert_eq!(status, 201, "[{name}] {got}");
            let job_id = got["job_id"].as_str().unwrap().to_string();

            let mut agent = Fake::connect_with(&env.ts, &env.host, &AGENT_CAPS).await;
            agent.recv(assigned_restore).await;
            agent
                .send(AgentBody::JobAccepted(JobAccepted {
                    job_id: job_id.clone(),
                    started_at_ms: now_ms(),
                }))
                .await;
            let running = wait_until(Duration::from_secs(10), || async {
                env.job(&job_id).await["state"] == "running"
            })
            .await;
            assert!(running, "[{name}] the job did not start");
            drop(agent);

            let mut done = finished(&job_id, JobOutcome::Failed, "");
            done.stats = None;
            done.error_code = code.into();
            done.error_message = "The agent stopped in the middle of the replace.".into();
            done.error_detail = [
                (
                    "record".to_owned(),
                    "/var/lib/lodestore/db-restore/app.json".to_owned(),
                ),
                (
                    "journal".to_owned(),
                    "/var/lib/lodestore/db-restore/app.journal".to_owned(),
                ),
                ("step".to_owned(), step.to_owned()),
            ]
            .into();
            done.restore = Some(RestoreStats {
                database: Some(DatabaseRestoreResult {
                    database: "app".into(),
                    journal: "/var/lib/lodestore/db-restore/app.journal".into(),
                    ..Default::default()
                }),
                ..Default::default()
            });
            let mut reported = report(&job_id, JobReportState::Finished);
            reported.finished = Some(done);
            let (tx, rx) = mpsc::channel(64);
            let agent =
                Fake::open_with(&env.ts, &env.host, tx, rx, vec![reported], &AGENT_CAPS).await;

            let settled = wait_until(Duration::from_secs(10), || async {
                env.job(&job_id).await["state"] == "failed"
            })
            .await;
            assert!(
                settled,
                "[{name}] {code}: the report did not finish the job"
            );
            let job = env.job(&job_id).await;
            assert_eq!(job["error_code"], code, "[{name}] {job}");
            assert_eq!(job["error_detail"]["step"], step, "[{name}] {job}");
            assert_eq!(
                job["error_detail"]["journal"], "/var/lib/lodestore/db-restore/app.journal",
                "[{name}]"
            );
            assert_eq!(
                job["error_detail"]["record"], "/var/lib/lodestore/db-restore/app.json",
                "[{name}]"
            );
            assert_eq!(
                job["restore_result"]["database"]["journal"],
                "/var/lib/lodestore/db-restore/app.journal",
                "[{name}]"
            );
            drop(agent);
            env.ts.stop().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_restore_targets_scope_and_kind() {
    for backend in backends() {
        let name = backend.name();
        let env = setup(&backend, false).await;
        let path = |id: &str| format!("/api/v1/restore/snapshots/{id}/database/targets");
        let other = common::bearer_client(&env.ts.issue_token(&["hosts:read"]).await);
        let denied = other
            .get(format!("{}{}", env.ts.rest_url(), path(&env.snapshot)))
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), 403, "[{name}]");
        let reader = common::bearer_client(&env.ts.issue_token(&["snapshots:read"]).await);
        let allowed = reader
            .get(format!("{}{}", env.ts.rest_url(), path(&env.snapshot)))
            .send()
            .await
            .unwrap();
        assert_eq!(allowed.status(), 200, "[{name}]");
        assert_eq!(env.api.get(&path(&"0".repeat(64))).await.status(), 404);
        let files = crate::guest_restore::files_snapshot(&env.ts, &env.repo).await;
        let response = env.api.get(&path(&files)).await;
        assert_eq!(response.status(), 422, "[{name}]");
        let got: Value = response.json().await.unwrap();
        assert_eq!(got["code"], "restore_snapshot_not_db", "[{name}]");
        env.ts.stop().await;
    }
}
