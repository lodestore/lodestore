use crate::common::fake_agent::Host;
use crate::common::{TestServer, backends, bearer_client};
use crate::db_jobs::{MARIA_SERVER, maria_backup, pg_backup, write_db_snapshot};
use crate::guest_restore::{enroll, files_snapshot, set_capabilities};

use data_encoding::BASE64URL_NOPAD;
use lodestore_format::writer::DbBackup;
use lodestore_server::catalog::ingest_snapshot;
use lodestore_server::db::now_ms;
use serde_json::{Value, json};

const DUMP: &[u8] = b"-- a dump\n";
const PG_SYSTEM_ID: u64 = 7_300_000_000_000_000_001;

fn facts_path(snapshot: &str) -> String {
    format!("/api/v1/restore/snapshots/{snapshot}/database")
}

/// A database snapshot as the catalog knows it after its job linked it.
pub(crate) async fn db_snapshot(
    ts: &TestServer,
    repo: &str,
    host: &Host,
    (source_type, backup): (&str, DbBackup),
) -> String {
    let key = backup.key.as_str().to_owned();
    let id = write_db_snapshot(ts, host, backup, DUMP).await;
    ingest_snapshot(ts.state(), repo, &id, None).await.unwrap();
    sqlx::query(
        "UPDATE snapshots SET verified_at = $1, verified_by = 'owner', source_type = $2, \
         source_ref = $3 WHERE id = $4",
    )
    .bind(now_ms())
    .bind(source_type)
    .bind(key)
    .bind(&id)
    .execute(&ts.state().db.pool)
    .await
    .unwrap();
    id
}

async fn retype(ts: &TestServer, snapshot: &str, source_type: &str) {
    sqlx::query("UPDATE snapshots SET source_type = $1 WHERE id = $2")
        .bind(source_type)
        .bind(snapshot)
        .execute(&ts.state().db.pool)
        .await
        .unwrap();
}

async fn get(api: &crate::common::Api, path: &str) -> (u16, Value) {
    let response = api.get(path).await;
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(Value::Null))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_facts_reads_the_snapshot() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let host = enroll(&ts, &api, &repo, "db1").await;
        let pg = db_snapshot(
            &ts,
            &repo,
            &host,
            ("postgres", pg_backup(PG_SYSTEM_ID, 16384)),
        )
        .await;
        let maria = db_snapshot(&ts, &repo, &host, ("mysql", maria_backup(MARIA_SERVER))).await;

        let (status, facts) = get(&api, &facts_path(&pg)).await;
        assert_eq!(status, 200, "[{name}] {facts}");
        assert_eq!(facts["engine"], "postgres");
        assert_eq!(facts["database"], "app");
        assert_eq!(facts["server_version"], "16.4");
        assert_eq!(facts["port"], 5432);
        assert_eq!(
            facts["client"],
            json!({"tool": "pg_dump", "version": "16.4"})
        );
        assert_eq!(facts["dump_size"], DUMP.len());
        assert_eq!(facts["layout"], 1);
        assert_eq!(
            facts["files"],
            json!([
                {"name": "database.dump", "role": "dump", "size": DUMP.len()},
                {"name": "globals.sql", "role": "globals", "size": 23},
            ]),
            "[{name}]"
        );
        assert!(facts["binlog"].is_null() && facts["non_transactional"].is_null());

        let (status, facts) = get(&api, &facts_path(&maria)).await;
        assert_eq!(status, 200, "[{name}] {facts}");
        assert_eq!(facts["engine"], "mariadb");
        assert_eq!(facts["database"], "shop");
        assert_eq!(facts["server_version"], "11.4.2");
        assert_eq!(facts["client"]["tool"], "mariadb-dump");
        assert_eq!(
            facts["files"],
            json!([
                {"name": "database.sql", "role": "dump", "size": DUMP.len()},
                {"name": "grants.sql", "role": "grants", "size": 21},
            ]),
            "[{name}]"
        );
        assert_eq!(
            facts["binlog"],
            json!({
                "state": "on",
                "file": "mysql-bin.000012",
                "pos": 4711,
                "gtid": "0-1-77",
                "gtid_in_dump": true,
            }),
            "[{name}]"
        );
        assert_eq!(facts["non_transactional"]["mode"], "warn");
        assert_eq!(facts["non_transactional"]["total"], 12);
        let tables = facts["non_transactional"]["tables"].as_array().unwrap();
        assert_eq!(tables.len(), 10, "[{name}] at most ten names");
        assert_eq!(tables[0], json!({"name": "t0", "engine": "MyISAM"}));
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_facts_not_a_database() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let files = files_snapshot(&ts, &repo).await;

        let (status, body) = get(&api, &facts_path(&files)).await;
        assert_eq!(status, 422, "[{name}] {body}");
        assert_eq!(body["code"], "restore_snapshot_not_db");
        retype(&ts, &files, "proxmox-vm").await;
        let (status, body) = get(&api, &facts_path(&files)).await;
        assert_eq!(status, 422, "[{name}] {body}");
        assert_eq!(body["code"], "restore_snapshot_not_db");
        let (status, _) = get(&api, &facts_path(&"0".repeat(64))).await;
        assert_eq!(status, 404, "[{name}]");
        let (status, _) = get(&api, &facts_path("not-an-id")).await;
        assert_eq!(status, 404, "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_facts_hostile_tree() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let host = enroll(&ts, &api, &repo, "db1").await;

        let files = files_snapshot(&ts, &repo).await;
        retype(&ts, &files, "postgres").await;
        let (status, body) = get(&api, &facts_path(&files)).await;
        assert_eq!(status, 422, "[{name}] {body}");
        assert_eq!(body["code"], "db_snapshot_unreadable");

        let pg = db_snapshot(
            &ts,
            &repo,
            &host,
            ("postgres", pg_backup(PG_SYSTEM_ID, 16384)),
        )
        .await;
        retype(&ts, &pg, "mysql").await;
        let (status, body) = get(&api, &facts_path(&pg)).await;
        assert_eq!(status, 422, "[{name}] {body}");
        assert_eq!(body["code"], "db_snapshot_unreadable");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_facts_scope() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let host = enroll(&ts, &api, &repo, "db1").await;
        let pg = db_snapshot(
            &ts,
            &repo,
            &host,
            ("postgres", pg_backup(PG_SYSTEM_ID, 16384)),
        )
        .await;

        let url = format!("{}{}", ts.rest_url(), facts_path(&pg));
        let reader = bearer_client(&ts.issue_token(&["snapshots:read"]).await);
        let other = bearer_client(&ts.issue_token(&["hosts:read"]).await);
        for (client, want) in [
            (&reader, 200),
            (&other, 403),
            (&reqwest::Client::new(), 401),
        ] {
            let status = client.get(&url).send().await.unwrap().status();
            assert_eq!(status, want, "[{name}]");
        }
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_files_restore_into_folder() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let host = enroll(&ts, &api, &repo, "db1").await;
        set_capabilities(&ts, &host, r#"["restore_v1","restore_roots_v1"]"#).await;
        let pg = db_snapshot(
            &ts,
            &repo,
            &host,
            ("postgres", pg_backup(PG_SYSTEM_ID, 16384)),
        )
        .await;
        let maria = db_snapshot(&ts, &repo, &host, ("mysql", maria_backup(MARIA_SERVER))).await;
        let restore = |snapshot: &str, file: &[u8], in_place: bool| {
            json!({
                "snapshot_id": snapshot,
                "items": [BASE64URL_NOPAD.encode(file)],
                "target_host_id": host.id,
                "destination": if in_place { "/" } else { "/srv/out" },
                "in_place": in_place,
                "conflict": "skip_existing",
                "restore_owners": false,
                "accept_unverified": false,
            })
        };

        let host_token = bearer_client(&ts.issue_token(&["restore:host"]).await);
        for (snapshot, file) in [
            (&pg, &b"/database.dump"[..]),
            (&maria, &b"/database.sql"[..]),
        ] {
            let response = host_token
                .post(format!("{}/api/v1/restores", ts.rest_url()))
                .json(&restore(snapshot, file, false))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 201, "[{name}] {file:?}");
        }

        let response = api
            .post("/api/v1/restores", &restore(&pg, b"/database.dump", true))
            .await;
        assert_eq!(response.status(), 422, "[{name}]");
        let error: Value = response.json().await.unwrap();
        assert_eq!(
            error["message"],
            "A database snapshot cannot be restored in place as files; restore it into a folder \
             or use Restore database.",
            "[{name}]"
        );

        let files = files_snapshot(&ts, &repo).await;
        retype(&ts, &files, "proxmox-vm").await;
        let response = api
            .post("/api/v1/restores", &restore(&files, b"/a.txt", false))
            .await;
        assert_eq!(response.status(), 422, "[{name}]");
        let error: Value = response.json().await.unwrap();
        assert_eq!(
            error["message"],
            "This snapshot is a proxmox-vm backup and cannot be restored as files.",
            "[{name}] the message for other types is unchanged"
        );
        ts.stop().await;
    }
}
