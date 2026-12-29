use crate::common;
use crate::guest_restore::enroll;
use crate::pg_window::{Pg, SYSID, T0, base_facts, snapshot_row, start_in, wal_facts};
use crate::retention::{audited, keep_rows, lose_the_answer, outcome_of};
use crate::wal_retention::put_manifest;

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;

use common::{AgentEnv, Api, TestServer, backends, bearer_client, seed_agent};
use lodestore_format::attest::{put_attestation, seal_provenance};
use lodestore_format::crypto::Entropy;
use lodestore_format::index::parse_hex32;
use lodestore_format::keys::KdfCost;
use lodestore_format::pb;
use lodestore_format::repo::{InitOptions, PendingInit};
use lodestore_format::source::{self, SourceKey};
use lodestore_format::store::{BlobStore, LocalFsStore, RepoLocation, StaticCredentials, Store};
use lodestore_server::catalog::retention::{bury, plan_policy, run_for_pair};
use lodestore_server::catalog::{open_repository, sync_repository};
use lodestore_server::repos::db::{AccessKey, NewRepository, RepoLocation as DbLocation};
use lodestore_testkit::minio::MinioServer;
use reqwest::Method;
use serde_json::{Value, json};
use sqlx::Row;

const STATS: &str = r#"{"files_new":0,"files_changed":0,"files_unchanged":0,"dirs":0,"bytes_total":0,"bytes_read":0,"bytes_added":0}"#;

fn snapshot_id(n: u64) -> String {
    format!("{n:064x}")
}

pub(crate) async fn insert_snapshot(
    ts: &TestServer,
    n: u64,
    host: Option<&str>,
    hostname: &str,
    policy: Option<&str>,
    received: i64,
) -> String {
    let id = snapshot_id(n);
    sqlx::query(
        "INSERT INTO snapshots (id, repository_id, host_id, hostname, time_ms, paths_json, \
         tags_json, policy_name, job_id, incomplete, errors_total, warnings_total, stats_json, \
         discovered_at, received_at, received_exact, verified_at, verified_by) \
         SELECT $1, id, $2, $3, $4, '[]', '[]', $5, 'seeded', 0, 0, 0, $6, $4, $4, 1, $4, 'server' \
         FROM repositories WHERE name = 'main'",
    )
    .bind(&id)
    .bind(host)
    .bind(hostname)
    .bind(received)
    .bind(policy)
    .bind(STATS)
    .execute(&ts.state().db.pool)
    .await
    .unwrap();
    id
}

async fn session(
    ts: &TestServer,
    api: &Api,
    method: Method,
    path: &str,
    body: Option<&Value>,
) -> reqwest::Response {
    let mut request = reqwest::Client::new()
        .request(method, format!("{}{path}", ts.rest_url()))
        .header("cookie", api.cookie())
        .header("x-csrf-token", &api.csrf);
    if let Some(body) = body {
        request = request.json(body);
    }
    request.send().await.unwrap()
}

async fn restore_items(api: &Api, host: &str) -> Vec<Value> {
    let response = api
        .get(&format!("/api/v1/restore/snapshots?host={host}"))
        .await;
    assert_eq!(response.status(), 200);
    let body: Value = response.json().await.unwrap();
    body["items"].as_array().unwrap().clone()
}

async fn simple_server(backend: &common::Backend) -> TestServer {
    let ts = TestServer::start(backend).await;
    ts.create_local_repository("main").await;
    ts
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snapshot_actions_mark_and_clear() {
    for backend in backends() {
        let ts = simple_server(&backend).await;
        let api = ts.api().await;
        let id = insert_snapshot(&ts, 1, None, "h", None, 1_000).await;
        let path = format!("/api/v1/snapshots/{id}/suspicious");

        let response = session(
            &ts,
            &api,
            Method::PUT,
            &path,
            Some(&json!({ "suspicious": true, "reason": "  Looks wrong  " })),
        )
        .await;
        assert_eq!(response.status(), 200, "{}", backend.name());
        let marked: Value = response.json().await.unwrap();
        assert_eq!(marked["suspicious"]["note"], "Looks wrong");

        let listed = restore_items(&api, "agentless:h").await;
        let suspicious = &listed[0]["suspicious"];
        assert_eq!(suspicious["note"], "Looks wrong");
        assert_eq!(suspicious["marked_by"], "admin");
        assert_eq!(suspicious["automatic"], false);
        assert_eq!(suspicious["reasons"], json!([]));
        assert!(suspicious["marked_at"].as_i64().unwrap() > 0);

        let response = session(
            &ts,
            &api,
            Method::PUT,
            &path,
            Some(&json!({ "suspicious": false, "reason": "Verified by hand" })),
        )
        .await;
        assert_eq!(response.status(), 200);
        let cleared: Value = response.json().await.unwrap();
        assert_eq!(cleared["suspicious"], Value::Null);
        assert_eq!(
            restore_items(&api, "agentless:h").await[0]["suspicious"],
            Value::Null
        );
        let row = sqlx::query(
            "SELECT suspicious, suspicious_cleared_by, suspicious_cleared_reason, \
             suspicious_cleared_at FROM snapshots WHERE id = $1",
        )
        .bind(&id)
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap();
        assert_eq!(row.try_get::<i64, _>("suspicious").unwrap(), 0);
        assert_eq!(
            row.try_get::<Option<String>, _>("suspicious_cleared_reason")
                .unwrap()
                .as_deref(),
            Some("Verified by hand")
        );
        assert_eq!(
            row.try_get::<Option<String>, _>("suspicious_cleared_by")
                .unwrap()
                .as_deref(),
            Some("admin")
        );
        assert!(
            row.try_get::<Option<i64>, _>("suspicious_cleared_at")
                .unwrap()
                .is_some()
        );

        let unknown = session(
            &ts,
            &api,
            Method::PUT,
            &format!("/api/v1/snapshots/{}/suspicious", snapshot_id(99)),
            Some(&json!({ "suspicious": true, "reason": "x" })),
        )
        .await;
        assert_eq!(unknown.status(), 404);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snapshot_actions_need_delete_scope() {
    for backend in backends() {
        let ts = simple_server(&backend).await;
        let id = insert_snapshot(&ts, 1, None, "h", None, 1_000).await;
        let url = format!("{}/api/v1/snapshots/{id}/suspicious", ts.rest_url());
        let body = json!({ "suspicious": true, "reason": "Odd" });

        let reader = bearer_client(&ts.issue_token(&["snapshots:read"]).await);
        let denied = reader.put(&url).json(&body).send().await.unwrap();
        assert_eq!(denied.status(), 403, "{}", backend.name());
        let denied: Value = denied.json().await.unwrap();
        assert_eq!(
            denied["message"],
            "The token needs the snapshots:delete scope."
        );

        let deleter = bearer_client(&ts.issue_token(&["snapshots:delete"]).await);
        let allowed = deleter.put(&url).json(&body).send().await.unwrap();
        assert_eq!(allowed.status(), 200);
        let allowed: Value = allowed.json().await.unwrap();
        assert_eq!(allowed["suspicious"]["marked_by"], "token:test");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snapshot_actions_need_a_recent_password_for_sessions() {
    for backend in backends() {
        let what = backend.name();
        let ts = simple_server(&backend).await;
        let api = ts.api().await;
        let id = insert_snapshot(&ts, 1, None, "h", None, 1_000).await;
        let marked = format!("/api/v1/snapshots/{id}/suspicious");
        let deleted = format!("/api/v1/snapshots/{id}");
        let body = json!({ "suspicious": true, "reason": "Odd" });
        let deleter = bearer_client(&ts.issue_token(&["snapshots:delete"]).await);
        sqlx::query("UPDATE sessions SET authenticated_at = $1")
            .bind(lodestore_server::db::now_ms() - 16 * 60_000)
            .execute(&ts.state().db.pool)
            .await
            .unwrap();

        for (method, path) in [(Method::PUT, &marked), (Method::DELETE, &deleted)] {
            let refused = session(&ts, &api, method, path, Some(&body)).await;
            assert_eq!(refused.status(), 403, "{path} [{what}]");
            let refused: Value = refused.json().await.unwrap();
            assert_eq!(refused["code"], "step_up_required", "{path} [{what}]");
        }
        let rows: i64 = sqlx::query("SELECT COUNT(*) AS n FROM snapshots WHERE suspicious = 0")
            .fetch_one(&ts.state().db.pool)
            .await
            .unwrap()
            .get("n");
        assert_eq!(rows, 1, "[{what}] the snapshot is untouched");

        let by_token = deleter
            .put(format!("{}{marked}", ts.rest_url()))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(by_token.status(), 200, "[{what}]");

        let step = api
            .post(
                "/api/v1/auth/step-up",
                &json!({ "password": common::ADMIN_PASSWORD }),
            )
            .await;
        assert_eq!(step.status(), 204, "[{what}]");
        let cleared = json!({ "suspicious": false, "reason": "Fine" });
        let ok = session(&ts, &api, Method::PUT, &marked, Some(&cleared)).await;
        assert_eq!(ok.status(), 200, "[{what}]");
        let gone = session(&ts, &api, Method::DELETE, &deleted, None).await;
        assert_ne!(gone.status(), 403, "[{what}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snapshot_actions_reason_required() {
    for backend in backends() {
        let ts = simple_server(&backend).await;
        let api = ts.api().await;
        let id = insert_snapshot(&ts, 1, None, "h", None, 1_000).await;
        let path = format!("/api/v1/snapshots/{id}/suspicious");
        let long = "x".repeat(201);
        for reason in ["", "   ", long.as_str()] {
            for suspicious in [true, false] {
                let response = session(
                    &ts,
                    &api,
                    Method::PUT,
                    &path,
                    Some(&json!({ "suspicious": suspicious, "reason": reason })),
                )
                .await;
                assert_eq!(response.status(), 422, "{}", backend.name());
                let body: Value = response.json().await.unwrap();
                assert_eq!(body["message"], "Enter a reason.");
            }
        }
        let ok = session(
            &ts,
            &api,
            Method::PUT,
            &path,
            Some(&json!({ "suspicious": true, "reason": "x".repeat(200) })),
        )
        .await;
        assert_eq!(ok.status(), 200);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snapshot_policy_deleted_flag() {
    for backend in backends() {
        let ts = simple_server(&backend).await;
        let api = ts.api().await;
        let yaml = "apiVersion: lodestore.io/v1alpha1\nkind: BackupPolicy\nmetadata:\n  name: live\n\
                    spec:\n  repository: main\n  paths:\n    - /srv\n";
        let created = api.post("/api/v1/policies", &json!({ "yaml": yaml })).await;
        assert_eq!(created.status(), 201);
        insert_snapshot(&ts, 1, None, "h", Some("live"), 3_000).await;
        insert_snapshot(&ts, 2, None, "h", Some("gone"), 2_000).await;
        insert_snapshot(&ts, 3, None, "h", None, 1_000).await;

        let items = restore_items(&api, "agentless:h").await;
        let flags: Vec<(String, bool)> = items
            .iter()
            .map(|i| {
                (
                    i["policy_name"].as_str().unwrap_or("-").to_string(),
                    i["policy_deleted"].as_bool().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            flags,
            vec![
                ("live".to_string(), false),
                ("gone".to_string(), true),
                ("-".to_string(), false),
            ],
            "{}",
            backend.name()
        );
        assert_eq!(items[0]["received_at"], 3_000);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snapshot_list_host_with_token() {
    for backend in backends() {
        let env = AgentEnv::start(&backend).await;
        let ts = env.ts();
        insert_snapshot(ts, 1, Some(&env.host), &env.hostname, None, 1_000).await;
        let url = format!("{}/api/v1/hosts/{}/snapshots", ts.rest_url(), env.host);

        let reader = bearer_client(&ts.issue_token(&["snapshots:read"]).await);
        let listed = reader.get(&url).send().await.unwrap();
        assert_eq!(listed.status(), 200, "{}", backend.name());
        let page: Value = listed.json().await.unwrap();
        assert_eq!(page["total"], 1);
        assert_eq!(page["items"][0]["received_at"], 1_000);
        assert_eq!(page["items"][0]["policy_deleted"], false);

        let other = bearer_client(&ts.issue_token(&["policies:read"]).await);
        assert_eq!(other.get(&url).send().await.unwrap().status(), 403);
        let path = format!("/api/v1/hosts/{}/snapshots", env.host);
        assert_eq!(env.api.get(&path).await.status(), 200);
        env.stop().await;
    }
}

const BUCKET: &str = "repo";

async fn add_policy(env: &AgentEnv, name: &str) {
    let yaml = format!(
        "apiVersion: lodestore.io/v1alpha1\nkind: BackupPolicy\nmetadata:\n  name: {name}\n\
         spec:\n  repository: main\n  selector:\n    matchLabels:\n      env: e2e\n  \
         paths:\n    - /srv\n"
    );
    let response = env
        .api
        .post("/api/v1/policies", &json!({ "yaml": yaml }))
        .await;
    assert_eq!(response.status(), 201);
}

async fn preview(env: &AgentEnv, policy: &str, body: &Value) -> reqwest::Response {
    env.api
        .post(
            &format!("/api/v1/policies/{policy}/retention-preview"),
            body,
        )
        .await
}

fn manifest_exists(env: &AgentEnv, id: &str) -> bool {
    env.ts()
        .local_repo_root("main")
        .join("snapshots")
        .join(id)
        .exists()
}

async fn row_count(ts: &TestServer, table: &'static str, id: &str) -> i64 {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT COUNT(*) AS n FROM {table} WHERE id = $1"
    )))
    .bind(id)
    .fetch_one(&ts.state().db.pool)
    .await
    .unwrap()
    .try_get("n")
    .unwrap()
}

async fn fill(env: &AgentEnv, host: &str, hostname: &str, first: u64, count: u64, base: i64) {
    for n in first..first + count {
        let received = base + (n - first) as i64;
        insert_snapshot(env.ts(), n, Some(host), hostname, Some("p"), received).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snapshot_actions_delete_removes_manifest() {
    for backend in backends() {
        let env = AgentEnv::start(&backend).await;
        let data = env.work.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("file"), b"to be deleted").unwrap();
        let id = env.backup(&[&data]).await;
        assert!(manifest_exists(&env, &id));
        let path = format!("/api/v1/snapshots/{id}");

        let response = session(env.ts(), &env.api, Method::DELETE, &path, None).await;

        assert_eq!(response.status(), 200, "{}", backend.name());
        let body: Value = response.json().await.unwrap();
        assert_eq!(
            body,
            json!({ "id": id, "storage_kept": false, "reason": null })
        );
        assert!(!manifest_exists(&env, &id));
        assert_eq!(row_count(env.ts(), "snapshots", &id).await, 0);
        lodestore_server::catalog::sync_repository(env.ts().state(), &env.repo)
            .await
            .unwrap();
        assert_eq!(row_count(env.ts(), "snapshots", &id).await, 0);
        let again = session(env.ts(), &env.api, Method::DELETE, &path, None).await;
        assert_eq!(again.status(), 404);
        env.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snapshot_actions_delete_needs_scope() {
    for backend in backends() {
        let ts = simple_server(&backend).await;
        let id = insert_snapshot(&ts, 1, None, "h", None, 1_000).await;
        let url = format!("{}/api/v1/snapshots/{id}", ts.rest_url());

        let reader = bearer_client(&ts.issue_token(&["snapshots:read"]).await);
        let denied = reader.delete(&url).send().await.unwrap();
        assert_eq!(denied.status(), 403, "{}", backend.name());
        assert_eq!(row_count(&ts, "snapshots", &id).await, 1);

        let deleter = bearer_client(&ts.issue_token(&["snapshots:delete"]).await);
        let allowed = deleter.delete(&url).send().await.unwrap();
        assert_eq!(allowed.status(), 200);
        assert_eq!(row_count(&ts, "snapshots", &id).await, 0);
        ts.stop().await;
    }
}

fn no_delete_policy() -> Value {
    let arn = |path: &str| format!("arn:aws:s3:::{BUCKET}{path}");
    json!({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
             "Resource": [arn("/*")]},
            {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
             "Resource": [arn("")]},
        ],
    })
}

/// A server with the repository `main` in MinIO, whose server key has `policy`.
pub(crate) async fn s3_repository(minio: &MinioServer, policy: &Value) -> (TestServer, Store) {
    minio.create_bucket(BUCKET).await;
    let key = minio
        .create_user_with_policy(BUCKET, &policy.to_string())
        .await;
    let options = BTreeMap::from([
        ("bucket".to_string(), BUCKET.to_string()),
        ("endpoint".to_string(), minio.endpoint().to_string()),
        ("path_style".to_string(), "true".to_string()),
    ]);
    let store = RepoLocation {
        backend: "s3".to_string(),
        options: options.clone(),
    }
    .open(Some(StaticCredentials {
        access_key_id: key.0.clone(),
        secret_access_key: key.1.clone(),
    }))
    .unwrap();
    let mut entropy = Entropy::os();
    let pending = PendingInit::generate(
        &mut entropy,
        InitOptions {
            kdf: KdfCost {
                memory_kib: 64,
                iterations: 1,
                parallelism: 1,
            },
            ..InitOptions::default()
        },
    )
    .unwrap();
    let keys = pending.read_keys();
    let master = keys.master().clone();
    let format_repo_id = *keys.repo_id();
    let config_hash = lodestore_format::config::config_hash(pending.config_bytes());
    pending
        .commit(&store, b"test-password", &mut entropy)
        .await
        .unwrap();
    let ts = TestServer::start(&backends().remove(0)).await;
    lodestore_server::repos::db::create_repository(
        ts.state(),
        NewRepository {
            name: "main".to_string(),
            location: DbLocation {
                backend: "s3".to_string(),
                options,
            },
            format_repo_id,
            config_hash,
            master,
            server_slot_secret: None,
            server_creds: Some(AccessKey {
                access_key_id: key.0,
                secret_access_key: key.1,
            }),
            agent_creds: None,
        },
    )
    .await
    .unwrap();
    (ts, store)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snapshot_actions_delete_denied_keeps_out() {
    let minio = MinioServer::start().await;
    let (ts, store) = s3_repository(&minio, &no_delete_policy()).await;
    let api = ts.api().await;
    let id = insert_snapshot(&ts, 1, None, "h", None, 1_000).await;
    insert_snapshot(&ts, 2, None, "h", None, 2_000).await;
    store
        .put_if_absent(&format!("snapshots/{id}"), b"manifest".to_vec().into())
        .await
        .unwrap();

    let response = session(
        &ts,
        &api,
        Method::DELETE,
        &format!("/api/v1/snapshots/{id}"),
        None,
    )
    .await;

    assert_eq!(response.status(), 200);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["storage_kept"], true, "{body}");
    assert!(!body["reason"].as_str().unwrap().is_empty());
    assert_eq!(row_count(&ts, "snapshots", &id).await, 0);
    assert_eq!(row_count(&ts, "snapshot_tombstones", &id).await, 1);
    let left = restore_items(&api, "agentless:h").await;
    assert_eq!(left.len(), 1);
    assert_eq!(left[0]["id"], snapshot_id(2));
    assert!(store.get(&format!("snapshots/{id}")).await.is_ok());
    ts.stop().await;
}

/// The base backup the storage keeps goes on holding its WAL; what was only below it goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snapshot_actions_delete_denied_base_keeps_its_wal() {
    let [below, base, held, newer] = [1, 3, 4, 9].map(snapshot_id);
    let arn = |path: &str| format!("arn:aws:s3:::{BUCKET}{path}");
    let policy = json!({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:*"], "Resource": [arn(""), arn("/*")]},
            {"Effect": "Deny", "Action": ["s3:DeleteObject"],
             "Resource": [arn(&format!("/snapshots/{base}"))]},
        ],
    });
    let minio = MinioServer::start().await;
    let (ts, store) = s3_repository(&minio, &policy).await;
    let repo: String = sqlx::query("SELECT id FROM repositories WHERE name = 'main'")
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap()
        .get("id");
    common::seed_agent(&ts, &repo, "db1", "[]").await;
    for id in [&below, &base, &held, &newer] {
        store
            .put_if_absent(&format!("snapshots/{id}"), b"manifest".to_vec().into())
            .await
            .unwrap();
    }
    let cluster = format!("postgres-cluster/{SYSID}");
    for (id, segno) in [(&base, 3), (&newer, 9)] {
        snapshot_row(&ts, &repo, "db1", id, &cluster, T0).await;
        base_facts(&ts, &repo, "db1", (SYSID, id), (start_in(segno), 1, true)).await;
    }
    for (id, segno) in [(&below, 1), (&held, 3)] {
        snapshot_row(&ts, &repo, "db1", id, &format!("postgres-wal/{SYSID}"), T0).await;
        wal_facts(&ts, &repo, "db1", (SYSID, id), 1, &[segno], &[]).await;
    }
    let deleter = bearer_client(&ts.issue_token(&["snapshots:delete"]).await);

    let response = deleter
        .delete(format!("{}/api/v1/snapshots/{base}", ts.rest_url()))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 200);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["storage_kept"], true, "{body}");
    let gone = common::wait_until(std::time::Duration::from_secs(30), || async {
        row_count(&ts, "snapshots", &below).await == 0
    })
    .await;
    assert!(gone);
    assert_eq!(row_count(&ts, "snapshots", &held).await, 1);
    assert!(store.get(&format!("snapshots/{held}")).await.is_ok());
    ts.stop().await;
}

/// After a restore of the server a WAL batch looks unsigned until its host is bound: the
/// signature in the bucket still says what it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snapshot_actions_delete_reads_the_signature_of_an_unsigned_snapshot() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let repo = ts.create_local_repository("main").await;
        let store = LocalFsStore::new(ts.local_repo_root("main"));
        let archive = format!("postgres-wal/{SYSID}");
        let batch = put_manifest(&store, "not-enrolled-yet", &archive).await;
        let files = put_manifest(&store, "not-enrolled-yet", "").await;
        let never_signed = put_manifest(&store, "not-enrolled-yet", &archive).await;
        let source = open_repository(ts.state(), &repo).await.unwrap();
        let mut entropy = Entropy::os();
        let signed = [
            (&batch, SourceKey::parse(&archive).unwrap()),
            (&files, SourceKey::files()),
        ];
        let sealed = signed.map(|(id, key)| {
            let record = pb::ProvenanceRecord {
                snapshot_id: parse_hex32(id).unwrap().to_vec(),
                host_id: "host-1".into(),
                hostname: "host-1".into(),
                job_id: "job-1".into(),
                verified_at: None,
                source: source::encode(&key, &Default::default()).unwrap(),
            };
            seal_provenance(&source.keys, &record, &mut entropy).unwrap()
        });
        put_attestation(
            &source.store,
            &source.keys,
            &[],
            &[],
            sealed.to_vec(),
            &mut entropy,
        )
        .await
        .unwrap();
        sync_repository(ts.state(), &repo).await.unwrap();
        let deleter = bearer_client(&ts.issue_token(&["snapshots:delete"]).await);
        let url = |id: &str| format!("{}/api/v1/snapshots/{id}", ts.rest_url());

        let refused = deleter.delete(url(&batch)).send().await.unwrap();
        assert_eq!(refused.status(), 409, "[{name}]");
        let refused: Value = refused.json().await.unwrap();
        assert_eq!(refused["code"], "wal_state_unknown", "[{name}] {refused}");
        for id in [&files, &never_signed] {
            let allowed = deleter.delete(url(id)).send().await.unwrap();
            assert_eq!(allowed.status(), 200, "[{name}]");
        }

        let locks = ts.local_repo_root("main").join("locks");
        std::fs::set_permissions(&locks, std::fs::Permissions::from_mode(0o000)).unwrap();
        let failed = deleter.delete(url(&batch)).send().await.unwrap();
        std::fs::set_permissions(&locks, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(failed.status(), 502, "[{name}]");
        assert_eq!(row_count(&ts, "snapshots", &batch).await, 1, "[{name}]");
        assert!(store.get(&format!("snapshots/{batch}")).await.is_ok());
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_preview_lists_forget() {
    for backend in backends() {
        let env = AgentEnv::start(&backend).await;
        let other = AgentEnv::start_on(env.ts(), &env.repo, "main", "host-two").await;
        add_policy(&env, "p").await;
        fill(&env, &env.host, &env.hostname, 0, 5, 1_000).await;
        fill(&env, &other.host, "host-two", 10, 5, 1_000).await;

        let response = preview(&env, "p", &json!({ "retention": { "keepLast": 1 } })).await;

        assert_eq!(response.status(), 200, "{}", backend.name());
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["total"], 10);
        assert_eq!(body["forget"], 6);
        assert_eq!(body["floor"], 2);
        assert_eq!(body["suspicious"], 0);
        assert_eq!(body["truncated"], 0);
        let hosts = body["hosts"].as_array().unwrap();
        assert_eq!(hosts.len(), 2);
        for host in hosts {
            assert_eq!(host["total"], 5);
            assert_eq!(host["forget"], 3);
            assert_eq!(host["snapshots"].as_array().unwrap().len(), 3);
        }
        let mine = hosts
            .iter()
            .find(|h| h["host_id"] == env.host.as_str())
            .unwrap();
        let ids: Vec<&str> = mine["snapshots"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, [snapshot_id(2), snapshot_id(1), snapshot_id(0)]);
        assert_eq!(mine["snapshots"][0]["received_at"], 1_002);

        let row = sqlx::query("SELECT spec_json FROM policies WHERE name = 'p'")
            .fetch_one(&env.ts().state().db.pool)
            .await
            .unwrap();
        let mut policy: lodestore_policy::BackupPolicy =
            serde_json::from_str(&row.try_get::<String, _>("spec_json").unwrap()).unwrap();
        let rules = lodestore_policy::Retention {
            keep_last: Some(1),
            ..Default::default()
        };
        policy.spec.retention = Some(rules.clone());
        let plan = plan_policy(env.ts().state(), &policy, &rules)
            .await
            .unwrap();
        let planned: usize = plan
            .hosts
            .iter()
            .map(|h| h.items.iter().filter(|i| !i.keep).count())
            .sum();
        assert_eq!(planned as u64, body["forget"]);
        other.stop().await;
        env.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_preview_counts_suspicious() {
    for backend in backends() {
        let env = AgentEnv::start(&backend).await;
        add_policy(&env, "p").await;
        fill(&env, &env.host, &env.hostname, 0, 5, 1_000).await;
        sqlx::query("UPDATE snapshots SET suspicious = 1, suspicious_by = 'anomaly' WHERE id = $1")
            .bind(snapshot_id(0))
            .execute(&env.ts().state().db.pool)
            .await
            .unwrap();

        let response = preview(&env, "p", &json!({ "retention": { "keepLast": 1 } })).await;

        let body: Value = response.json().await.unwrap();
        assert_eq!(body["suspicious"], 1, "{}", backend.name());
        assert_eq!(body["total"], 5);
        assert_eq!(body["forget"], 2);
        let listed: Vec<&str> = body["hosts"][0]["snapshots"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["id"].as_str().unwrap())
            .collect();
        assert_eq!(listed, [snapshot_id(2), snapshot_id(1)]);
        env.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_preview_caps_list() {
    for backend in backends() {
        let env = AgentEnv::start(&backend).await;
        add_policy(&env, "p").await;
        fill(&env, &env.host, &env.hostname, 0, 302, 1_000).await;

        let response = preview(&env, "p", &json!({ "retention": { "keepLast": 1 } })).await;

        let body: Value = response.json().await.unwrap();
        assert_eq!(body["total"], 302, "{}", backend.name());
        assert_eq!(body["forget"], 300);
        assert_eq!(body["truncated"], 100);
        assert_eq!(body["hosts"][0]["forget"], 300);
        assert_eq!(body["hosts"][0]["snapshots"].as_array().unwrap().len(), 200);
        env.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_preview_validates_rules() {
    for backend in backends() {
        let ts = simple_server(&backend).await;
        let api = ts.api().await;
        let yaml = "apiVersion: lodestore.io/v1alpha1\nkind: BackupPolicy\nmetadata:\n  name: p\n\
                    spec:\n  repository: main\n  paths:\n    - /srv\n";
        let created = api.post("/api/v1/policies", &json!({ "yaml": yaml })).await;
        assert_eq!(created.status(), 201);
        let path = "/api/v1/policies/p/retention-preview";

        let zero = api
            .post(path, &json!({ "retention": { "keepLast": 0 } }))
            .await;
        assert_eq!(zero.status(), 422, "{}", backend.name());
        let zero: Value = zero.json().await.unwrap();
        assert_eq!(zero["message"], "Enter a whole number of 1 or more.");

        let zone = json!({ "retention": { "keepDaily": 7 }, "timezone": "Europe/Kyiv" });
        assert_eq!(api.post(path, &zone).await.status(), 200);
        let bad = json!({ "retention": { "keepDaily": 7 }, "timezone": "Nowhere/Land" });
        assert_eq!(api.post(path, &bad).await.status(), 422);

        let missing = api
            .post(
                "/api/v1/policies/nope/retention-preview",
                &json!({ "retention": { "keepLast": 1 } }),
            )
            .await;
        assert_eq!(missing.status(), 404);

        let reader = bearer_client(&ts.issue_token(&["snapshots:read"]).await);
        let denied = reader
            .post(format!("{}{path}", ts.rest_url()))
            .json(&json!({ "retention": { "keepLast": 1 } }))
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), 403);
        ts.stop().await;
    }
}

async fn set_source(
    env: &AgentEnv,
    first: u64,
    count: u64,
    kind: &str,
    source_ref: &str,
    label: &str,
) {
    for n in first..first + count {
        sqlx::query(
            "UPDATE snapshots SET source_type = $1, source_ref = $2, source_label = $3 \
             WHERE id = $4",
        )
        .bind(kind)
        .bind(source_ref)
        .bind(label)
        .bind(snapshot_id(n))
        .execute(&env.ts().state().db.pool)
        .await
        .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_preview_lists_instances_sorted() {
    for backend in backends() {
        let env = AgentEnv::start(&backend).await;
        let other = AgentEnv::start_on(env.ts(), &env.repo, "main", "host-two").await;
        add_policy(&env, "p").await;
        fill(&env, &env.host, &env.hostname, 0, 5, 1_000).await;
        fill(&env, &env.host, &env.hostname, 10, 3, 2_000).await;
        fill(&env, &other.host, "host-two", 20, 4, 1_000).await;
        set_source(&env, 0, 5, "proxmox-vm", "proxmox-vm/pve1/g1", "guest-one").await;
        set_source(&env, 10, 3, "proxmox-vm", "proxmox-vm/pve1/g2", "guest-two").await;

        let response = preview(&env, "p", &json!({ "retention": { "keepLast": 1 } })).await;

        assert_eq!(response.status(), 200, "{}", backend.name());
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["multi_instance"], true);
        assert_eq!(body["instances_truncated"], 0);
        let instances = body["instances"].as_array().unwrap();
        let shape: Vec<(&str, &str, u64, u64)> = instances
            .iter()
            .map(|i| {
                (
                    i["source_label"].as_str().unwrap_or(""),
                    i["source_type"].as_str().unwrap(),
                    i["forget"].as_u64().unwrap(),
                    i["keep"].as_u64().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            shape,
            [
                ("guest-one", "proxmox-vm", 3, 2),
                ("", "files", 2, 2),
                ("guest-two", "proxmox-vm", 1, 2),
            ],
            "{}",
            backend.name()
        );
        assert_eq!(instances[1]["host_id"], other.host.as_str());
        assert_eq!(instances[1]["hostname"], "host-two");
        assert_eq!(instances[0]["host_id"], env.host.as_str());
        let ids: Vec<&str> = instances[0]["snapshots"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, [snapshot_id(2), snapshot_id(1), snapshot_id(0)]);
        assert_eq!(body["hosts"].as_array().unwrap().len(), 2);
        other.stop().await;
        env.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_preview_single_instance_is_not_multi() {
    for backend in backends() {
        let env = AgentEnv::start(&backend).await;
        add_policy(&env, "p").await;
        fill(&env, &env.host, &env.hostname, 0, 5, 1_000).await;

        let response = preview(&env, "p", &json!({ "retention": { "keepLast": 1 } })).await;

        let body: Value = response.json().await.unwrap();
        assert_eq!(body["multi_instance"], false, "{}", backend.name());
        let instances = body["instances"].as_array().unwrap();
        assert_eq!(instances.len(), 1);
        assert_eq!(instances[0]["source_type"], "files");
        assert_eq!(instances[0]["forget"], 3);
        env.stop().await;
    }
}

/// The policy that `snapshot_row` names.
async fn add_stream_policy(api: &Api) {
    let yaml = "apiVersion: lodestore.io/v1alpha1\nkind: BackupPolicy\nmetadata:\n  name: inst\n\
                spec:\n  repository: main\n  paths:\n    - /srv\n";
    let created = api.post("/api/v1/policies", &json!({ "yaml": yaml })).await;
    assert_eq!(created.status(), 201);
}

/// A stream whose catalog is in step with its empty bucket, under the policy `inst`.
async fn previewed(backend: &common::Backend) -> (Pg, Api) {
    let pg = Pg::start(backend).await;
    let api = pg.ts.api().await;
    add_stream_policy(&api).await;
    sync_repository(pg.ts.state(), &pg.repo).await.unwrap();
    (pg, api)
}

async fn preview_of(api: &Api, retention: Value) -> Value {
    let body = json!({ "retention": retention });
    let response = api
        .post("/api/v1/policies/inst/retention-preview", &body)
        .await;
    assert_eq!(response.status(), 200);
    response.json().await.unwrap()
}

/// The bases of the cluster in the segments `bases`, one hour apart, and its WAL of the segments
/// 2 to 11, one a batch, with the `.backup` file of each base.
async fn stream(pg: &mut Pg, bases: &[u64]) -> Vec<String> {
    let mut ids = Vec::new();
    for (at, &segno) in (0..).zip(bases) {
        ids.push(pg.base(segno, 1, T0 + at * 3_600_000).await);
    }
    for segno in 2..=11 {
        let ends: Vec<(u64, u64)> = bases
            .iter()
            .filter(|&&base| base == segno)
            .map(|&base| (start_in(base), start_in(base) + 0x200))
            .collect();
        pg.wal(1, &[segno], &ends).await;
    }
    ids
}

async fn wal_left(pg: &Pg) -> u64 {
    let row = sqlx::query("SELECT COUNT(*) AS n FROM snapshots WHERE source_ref = $1")
        .bind(format!("postgres-wal/{SYSID}"))
        .fetch_one(&pg.ts.state().db.pool)
        .await
        .unwrap();
    u64::try_from(row.get::<i64, _>("n")).unwrap()
}

/// Runs the pass the preview spoke of, and returns how many WAL batches it took.
async fn pass_of(pg: &Pg, keep_last: u32) -> u64 {
    let yaml = format!(
        "apiVersion: lodestore.io/v1alpha1\nkind: BackupPolicy\nmetadata:\n  name: inst\n\
         spec:\n  repository: main\n  paths:\n    - /srv\n  retention:\n    keepLast: {keep_last}\n"
    );
    let policy = lodestore_policy::parse_yaml(&yaml).unwrap();
    common::store_rows(&pg.ts).await;
    let before = wal_left(pg).await;
    run_for_pair(pg.ts.state(), &policy, &pg.host.id, "no-such-job")
        .await
        .unwrap();
    before - wal_left(pg).await
}

async fn update(pg: &Pg, statement: &str, id: &str) {
    sqlx::query(sqlx::AssertSqlSafe(statement.to_owned()))
        .bind(id)
        .execute(&pg.ts.state().db.pool)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_preview_says_which_base_holds_the_wal() {
    for backend in backends() {
        let name = backend.name();
        let (mut pg, api) = previewed(&backend).await;
        let bases = stream(&mut pg, &[3, 6, 9, 10]).await;
        let cluster = SourceKey::postgres_cluster(SYSID).unwrap();
        let meta = [("server_version".to_owned(), "16.4".to_owned())];
        let label = source::label(&cluster, &meta.into()).unwrap();
        for base in &bases {
            sqlx::query("UPDATE snapshots SET source_label = $1 WHERE id = $2")
                .bind(&label)
                .bind(base)
                .execute(&pg.ts.state().db.pool)
                .await
                .unwrap();
        }

        let body = preview_of(&api, json!({ "keepLast": 1 })).await;

        let held = T0 + 2 * 3_600_000;
        assert_eq!(
            body["wal"],
            json!([{
                "host_id": pg.host.id,
                "hostname": "db1",
                "source_ref": format!("postgres-cluster/{SYSID}"),
                "source_label": "PostgreSQL 16 cluster",
                "keep": 3,
                "forget": 7,
                "next_pass": 7,
                "since": held,
                "held_by": { "id": bases[2], "time": held, "reason": "rule" },
                "unknown": null,
                "unknown_snapshot": null,
            }]),
            "[{name}]"
        );
        // WAL batches are no snapshots the rules count
        assert_eq!(body["total"], 4, "[{name}]");
        assert_eq!(body["forget"], 2, "[{name}]");
        assert_eq!(body["hosts"][0]["total"], 4, "[{name}]");
        assert_eq!(body["multi_instance"], false, "[{name}]");
        assert_eq!(body["instances"].as_array().unwrap().len(), 1, "[{name}]");
        assert_eq!(pass_of(&pg, 1).await, 7, "[{name}]");
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_preview_says_why_the_base_holds() {
    const OTHER_POLICY: &str = "UPDATE snapshots SET policy_name = 'other' WHERE id = $1";
    const SUSPICIOUS: &str = "UPDATE snapshots SET suspicious = 1 WHERE id = $1";
    const UNVERIFIED: &str = "UPDATE snapshots SET verified_at = NULL WHERE id = $1";
    const MANUAL: &str = "UPDATE snapshots SET origin = 'manual' WHERE id = $1";
    let cases: [(&str, &[&str]); 9] = [
        ("rule", &[]),
        ("manual", &[MANUAL]),
        ("unverified", &[UNVERIFIED, MANUAL]),
        ("suspicious", &[SUSPICIOUS, UNVERIFIED]),
        ("other_policy", &[OTHER_POLICY, SUSPICIOUS, MANUAL]),
        ("storage_refused", &[OTHER_POLICY]),
        ("broken", &[MANUAL]),
        ("waiting_wal", &[]),
        ("old_timeline", &[]),
    ];
    for backend in backends() {
        for (reason, statements) in cases {
            let case = format!("[{}] {reason}", backend.name());
            let (mut pg, api) = previewed(&backend).await;
            let holder = match reason {
                "broken" => {
                    let base = pg.base(3, 1, T0).await;
                    update(
                        &pg,
                        "UPDATE pg_base_backups SET complete = 0 WHERE snapshot_id = $1",
                        &base,
                    )
                    .await;
                    pg.wal(1, &[3, 4], &[(start_in(3), start_in(3) + 0x200)])
                        .await;
                    base
                }
                "waiting_wal" => {
                    let base = pg.base(3, 1, T0).await;
                    pg.wal(1, &[2], &[]).await;
                    base
                }
                "old_timeline" => {
                    // timeline 2 leaves in segment 7; the oldest base stayed on timeline 1
                    let base = pg.base(8, 1, T0).await;
                    let segs: Vec<u64> = (3..=10).collect();
                    pg.wal(1, &segs, &[(start_in(8), start_in(8) + 0x200)])
                        .await;
                    pg.history(2, (1, start_in(7) + 0x300)).await;
                    pg.base(9, 2, T0 + 1).await;
                    let segs: Vec<u64> = (7..=12).collect();
                    pg.wal(2, &segs, &[(start_in(9), start_in(9) + 0x200)])
                        .await;
                    base
                }
                _ => stream(&mut pg, &[3, 9]).await.remove(0),
            };
            for statement in statements {
                update(&pg, statement, &holder).await;
            }
            if reason == "storage_refused" {
                bury(pg.ts.state(), &pg.repo, &holder, "object lock")
                    .await
                    .unwrap();
            }

            let body = preview_of(&api, json!({ "keepLast": 100 })).await;

            let wal = &body["wal"][0];
            assert_eq!(wal["held_by"]["id"], holder.as_str(), "{case}: {wal}");
            assert_eq!(wal["held_by"]["reason"], reason, "{case}: {wal}");
            assert_eq!(wal["since"], T0, "{case}: {wal}");
            pg.ts.stop().await;
        }
    }
}

/// A restore of the oldest base backup keeps it and the WAL from it on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_preview_keeps_the_wal_of_a_base_a_restore_reads() {
    for backend in backends() {
        let name = backend.name();
        let (mut pg, api) = previewed(&backend).await;
        let bases = stream(&mut pg, &[3, 6, 9]).await;
        let record = json!({
            "snapshot_id": bases[0], "source_repository_id": pg.repo, "source_host_id": null,
            "source_hostname": "db1", "items_b64": [], "destination": "/restore",
            "in_place": false, "conflict": "skip_existing", "restore_owners": false,
            "started_by": "test",
            "pitr": {
                "sysid": SYSID.to_string(), "target_kind": "latest", "target_value": null,
                "timeline": 1, "accepted_gap": null, "action": "promote", "stop_lsn": "0/0",
                "min_end_lsn": "0/0", "end_lsn": "0/0", "end_time_ms": 0, "directory": "/restore",
                "port": 5433, "base_time_ms": 0, "files": 0, "wal_bytes": 0, "other_hosts": [],
            },
        });
        sqlx::query(
            "INSERT INTO jobs (id, host_id, source, state, spec, queued_at, kind, restore_json) \
             VALUES ('restore-1', $1, 'manual', 'queued', $2, 0, 'restore', $3)",
        )
        .bind(&pg.host.id)
        .bind(Vec::<u8>::new())
        .bind(record.to_string())
        .execute(&pg.ts.state().db.pool)
        .await
        .unwrap();

        let body = preview_of(&api, json!({ "keepLast": 1 })).await;

        let wal = &body["wal"][0];
        assert_eq!(wal["held_by"]["id"], bases[0].as_str(), "[{name}] {wal}");
        assert_eq!(wal["held_by"]["reason"], "restoring", "[{name}]");
        assert_eq!(wal["forget"], 1, "[{name}]");
        assert_eq!(pass_of(&pg, 1).await, 1, "[{name}]");
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_preview_forgets_no_wal_when_the_pass_would_not() {
    for backend in backends() {
        for case in [
            "label_unread",
            "manifest_unread",
            "catalog_sync",
            "no rules",
        ] {
            let what = format!("[{}] {case}", backend.name());
            let (mut pg, api) = previewed(&backend).await;
            let bases = stream(&mut pg, &[3, 9]).await;
            let before = preview_of(&api, json!({ "keepLast": 100 })).await;
            assert_eq!(before["wal"][0]["forget"], 1, "{what}");
            let mut culprit = Value::Null;
            match case {
                "label_unread" => {
                    let statement =
                        "UPDATE pg_base_backups SET start_lsn = 0 WHERE snapshot_id = $1";
                    update(&pg, statement, &bases[0]).await;
                    culprit = json!(bases[0]);
                }
                "manifest_unread" => {
                    // the listing is no longer empty: rows without objects would be taken for gone
                    let now = lodestore_server::db::now_ms();
                    sqlx::query("UPDATE snapshots SET received_at = $1")
                        .bind(now)
                        .execute(&pg.ts.state().db.pool)
                        .await
                        .unwrap();
                    let root = pg.ts.local_repo_root("main");
                    let id = put_manifest(&LocalFsStore::new(root.clone()), "elsewhere", "").await;
                    let manifest = root.join("snapshots").join(&id);
                    std::fs::set_permissions(manifest, std::fs::Permissions::from_mode(0o000))
                        .unwrap();
                    sync_repository(pg.ts.state(), &pg.repo).await.unwrap();
                    culprit = json!(id);
                }
                "catalog_sync" => {
                    let statement = "UPDATE snapshots SET received_exact = 0 WHERE id = $1";
                    update(&pg, statement, &bases[1]).await;
                }
                _ => {}
            }
            let rules = if case == "no rules" {
                json!({})
            } else {
                json!({ "keepLast": 100 })
            };

            let body = preview_of(&api, rules).await;

            let wal = &body["wal"][0];
            assert_eq!(wal["forget"], 0, "{what}: {wal}");
            assert_eq!(wal["keep"], 10, "{what}");
            if case == "no rules" {
                assert_eq!(wal["held_by"]["id"], bases[0].as_str(), "{what}");
            } else {
                assert_eq!(wal["unknown"], case, "{what}: {wal}");
                assert_eq!(wal["unknown_snapshot"], culprit, "{what}");
                assert_eq!(wal["held_by"], Value::Null, "{what}");
                assert_eq!(wal["since"], Value::Null, "{what}");
                assert_eq!(pass_of(&pg, 100).await, 0, "{what}");
            }
            pg.ts.stop().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_preview_lists_each_cluster_of_each_host() {
    for backend in backends() {
        let name = backend.name();
        let (mut pg, api) = previewed(&backend).await;
        pg.wal(1, &[2], &[]).await;
        let second = enroll(&pg.ts, &api, &pg.repo, "db2").await;
        let (ts, repo, host) = (&pg.ts, &pg.repo, &second.id);
        let base = snapshot_id(1);
        snapshot_row(
            ts,
            repo,
            host,
            &base,
            &format!("postgres-cluster/{SYSID}"),
            T0,
        )
        .await;
        base_facts(ts, repo, host, (SYSID, &base), (start_in(3), 1, true)).await;

        let body = preview_of(&api, json!({ "keepLast": 1 })).await;

        let wal = body["wal"].as_array().unwrap();
        assert_eq!(wal.len(), 2, "[{name}] {wal:?}");
        // no base backup: nothing goes on its own, and nothing is unknown
        assert_eq!(wal[0]["hostname"], "db1", "[{name}]");
        assert_eq!(wal[0]["keep"], 1, "[{name}]");
        assert_eq!(wal[0]["forget"], 0, "[{name}]");
        assert_eq!(wal[0]["held_by"], Value::Null, "[{name}]");
        assert_eq!(wal[0]["unknown"], Value::Null, "[{name}]");
        assert_eq!(wal[0]["source_label"], Value::Null, "[{name}]");
        assert_eq!(wal[1]["hostname"], "db2", "[{name}]");
        assert_eq!(wal[1]["held_by"]["id"], base.as_str(), "[{name}]");
        assert_eq!(pass_of(&pg, 1).await, 0, "[{name}]");
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delete_that_may_have_happened_is_not_failed() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let repo = ts.create_local_repository("main").await;
        seed_agent(&ts, &repo, "h1", "[]").await;
        let api = ts.api().await;
        let manifests = ts.local_repo_root("main").join("snapshots");
        std::fs::create_dir_all(&manifests).unwrap();
        let mut ids = Vec::new();
        for n in 1..=3 {
            let id = insert_snapshot(&ts, n, Some("h1"), "h1", Some("inst"), 1_000).await;
            std::fs::write(manifests.join(&id), b"manifest").unwrap();
            ids.push(id);
        }
        let delete = async |id: &str| {
            let path = format!("/api/v1/snapshots/{id}");
            let response = api.delete(&path).await;
            let status = response.status().as_u16();
            let record = audited(&api, "snapshot.delete").await.pop().unwrap();
            (status, record)
        };

        keep_rows(&ts).await;
        let (status, record) = delete(&ids[0]).await;
        assert_eq!(status, 500, "[{name}]");
        assert!(!manifests.join(&ids[0]).exists(), "[{name}]");
        assert_eq!(record["outcome"], "unknown", "[{name}] {record}");
        assert_eq!(record["object"]["kind"], "host", "[{name}]");
        assert_eq!(record["object"]["id"], "h1", "[{name}]");
        assert_eq!(record["details"]["snapshot"], ids[0].as_str(), "[{name}]");
        assert_eq!(record["details"]["snapshot_at"], 1_000, "[{name}]");
        assert_eq!(record["details"]["policy"], "inst", "[{name}]");

        lose_the_answer(&manifests.join(&ids[1]));
        let (status, record) = delete(&ids[1]).await;
        assert_eq!(status, 502, "[{name}]");
        assert_eq!(record["outcome"], "unknown", "[{name}] {record}");
        assert!(record["code"].is_string(), "[{name}] {record}");

        // a WAL batch whose cluster nobody knows is never deleted
        sqlx::query(
            "UPDATE snapshots SET source_type = 'postgres-wal', source_ref = 'x' WHERE id = $1",
        )
        .bind(&ids[2])
        .execute(&ts.state().db.pool)
        .await
        .unwrap();
        let (status, record) = delete(&ids[2]).await;
        assert_eq!(status, 409, "[{name}]");
        assert_eq!(
            outcome_of(&record),
            ("failed", Some("wal_state_unknown")),
            "[{name}]"
        );
        assert!(manifests.join(&ids[2]).exists(), "[{name}]");
        assert_eq!(
            audited(&api, "retention.deleted").await,
            Vec::<Value>::new(),
            "[{name}] the request's record says it all"
        );
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_snapshot_is_not_done() {
    let minio = MinioServer::start().await;
    let (ts, store) = s3_repository(&minio, &no_delete_policy()).await;
    let api = ts.api().await;
    let id = insert_snapshot(&ts, 1, None, "h", None, 1_000).await;
    store
        .put_if_absent(&format!("snapshots/{id}"), b"manifest".to_vec().into())
        .await
        .unwrap();

    let response = api.delete(&format!("/api/v1/snapshots/{id}")).await;

    assert_eq!(response.status(), 200);
    let record = &audited(&api, "snapshot.delete").await[0];
    assert_eq!(
        outcome_of(record),
        ("unknown", Some("storage_kept")),
        "{record}"
    );
    assert_eq!(record["details"]["storage_kept"], true, "{record}");
    // a long reason is kept cut, so this looks at the text of whatever holds it
    let reason = record["details"]["reason"].to_string();
    assert!(reason.contains("PermissionDenied"), "{record}");
    ts.stop().await;
}
