use crate::common;
use crate::pg_window::{self, SYSID, T0, start_in};

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use common::{AgentEnv, TestServer, WAIT, backends};
use lodestore_format::crypto::Entropy;
use lodestore_format::keys::KdfCost;
use lodestore_format::pg_physical::Lsn;
use lodestore_format::repo::{InitOptions, PendingInit};
use lodestore_format::store::{BlobStore, RepoLocation, StaticCredentials, Store};
use lodestore_policy::{BackupPolicy, parse_yaml};
use lodestore_server::catalog::retention::{
    ForgetOutcome, forget_snapshot, plan_policy, run_for_pair,
};
use lodestore_server::catalog::wal_retention::{
    WalHold, WalUnknown, forget_chunk, forget_wal, wal_plan,
};
use lodestore_server::catalog::{open_repository, sync_repository};
use lodestore_server::repos::db::{AccessKey, NewRepository, RepoLocation as DbLocation};
use lodestore_testkit::fault_proxy::{FaultAction, FaultPlan, FaultProxy, FaultRule};
use lodestore_testkit::minio::MinioServer;
use serde_json::{Value, json};
use sqlx::Row;

const PASSWORD: &[u8] = b"test-password";
const BUCKET: &str = "repo";

struct Cloud {
    minio: MinioServer,
    agent_key: (String, String),
    server_key: (String, String),
    server_store: Store,
    options: BTreeMap<String, String>,
    format_repo_id: [u8; 16],
    config_hash: [u8; 32],
    master: lodestore_format::keys::MasterKey,
}

impl Cloud {
    async fn start(locked: bool, server_can_delete: bool) -> Cloud {
        let minio = MinioServer::start().await;
        if locked {
            minio.create_locked_bucket(BUCKET).await;
        } else {
            minio.create_bucket(BUCKET).await;
        }
        let agent_key = minio
            .create_user_with_policy(
                BUCKET,
                &lodestore_format::store::policy::agent_minio_policy_json(BUCKET, ""),
            )
            .await;
        let server_key = if server_can_delete {
            minio.root_credentials()
        } else {
            minio
                .create_user_with_policy(BUCKET, &no_delete_policy().to_string())
                .await
        };
        let options = BTreeMap::from([
            ("bucket".to_string(), BUCKET.to_string()),
            ("endpoint".to_string(), minio.endpoint().to_string()),
            ("path_style".to_string(), "true".to_string()),
        ]);
        let server_store = open(&options, &server_key);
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
            .commit(&server_store, PASSWORD, &mut entropy)
            .await
            .unwrap();
        Cloud {
            minio,
            agent_key,
            server_key,
            server_store,
            options,
            format_repo_id,
            config_hash,
            master,
        }
    }

    async fn register(&self, ts: &TestServer) -> String {
        let repo = lodestore_server::repos::db::create_repository(
            ts.state(),
            NewRepository {
                name: "cloud".to_string(),
                location: DbLocation {
                    backend: "s3".to_string(),
                    options: self.options.clone(),
                },
                format_repo_id: self.format_repo_id,
                config_hash: self.config_hash,
                master: self.master.clone(),
                server_slot_secret: None,
                server_creds: Some(AccessKey {
                    access_key_id: self.server_key.0.clone(),
                    secret_access_key: self.server_key.1.clone(),
                }),
                agent_creds: Some(AccessKey {
                    access_key_id: self.agent_key.0.clone(),
                    secret_access_key: self.agent_key.1.clone(),
                }),
            },
        )
        .await
        .unwrap();
        sync_repository(ts.state(), &repo).await.unwrap();
        repo
    }

    async fn manifests(&self) -> Vec<String> {
        self.server_store
            .list("snapshots/")
            .await
            .unwrap()
            .into_iter()
            .map(|e| e.key)
            .collect()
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

fn open(options: &BTreeMap<String, String>, key: &(String, String)) -> Store {
    RepoLocation {
        backend: "s3".to_string(),
        options: options.clone(),
    }
    .open(Some(StaticCredentials {
        access_key_id: key.0.clone(),
        secret_access_key: key.1.clone(),
    }))
    .unwrap()
}

impl AgentEnv {
    async fn s3_policy(&self, name: &str, path: &std::path::Path) {
        let yaml = format!(
            "apiVersion: lodestore.io/v1alpha1\nkind: BackupPolicy\nmetadata:\n  name: {name}\n\
             spec:\n  repository: cloud\n  selector:\n    matchLabels:\n      agent: {}\n  \
             paths:\n    - {}\n  retention:\n    keepLast: 1\n",
            self.hostname,
            path.display()
        );
        let response = self
            .api
            .post("/api/v1/policies", &json!({ "yaml": yaml }))
            .await;
        let status = response.status();
        let body: Value = response.json().await.unwrap();
        assert_eq!(status, 201, "{body}");
    }

    async fn s3_run(&self, ts: &TestServer, policy: &str) -> Value {
        let response = self
            .api
            .post(&format!("/api/v1/policies/{policy}/run"), &json!({}))
            .await;
        assert_eq!(response.status(), 200);
        let body: Value = response.json().await.unwrap();
        let id = body["jobs"][0]["id"].as_str().unwrap().to_string();
        let job = self.wait_job(&id).await;
        let deadline = std::time::Instant::now() + WAIT;
        loop {
            let row = sqlx::query("SELECT retention_json FROM jobs WHERE id = $1")
                .bind(&id)
                .fetch_one(&ts.state().db.pool)
                .await
                .unwrap();
            if let Some(text) = row.try_get::<Option<String>, _>("retention_json").unwrap() {
                let retention: Value = serde_json::from_str(&text).unwrap();
                if retention["state"] != "running" {
                    return json!({ "job": job, "retention": retention });
                }
            }
            assert!(std::time::Instant::now() < deadline, "retention stuck");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn s3_rows(&self, ts: &TestServer, table: &'static str) -> Vec<String> {
        sqlx::query(table)
            .fetch_all(&ts.state().db.pool)
            .await
            .unwrap()
            .iter()
            .map(|r| r.try_get("id").unwrap())
            .collect()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_s3_denied_delete_tombstones() {
    let cloud = Cloud::start(false, false).await;
    let backend = backends().remove(0);
    let ts = TestServer::start(&backend).await;
    let repo = cloud.register(&ts).await;
    let env = AgentEnv::start_on(&ts, &repo, "cloud", "host-s3").await;
    let src = env.work.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("file"), b"retention over s3").unwrap();
    env.s3_policy("p", &src.canonicalize().unwrap()).await;

    let first = env.s3_run(&ts, "p").await;
    env.s3_run(&ts, "p").await;
    let third = env.s3_run(&ts, "p").await;

    let oldest = first["job"]["snapshot_id"].as_str().unwrap().to_string();
    assert_eq!(third["job"]["state"], "succeeded", "{third}");
    assert_eq!(third["retention"]["forgot"], 0, "{third}");
    assert_eq!(third["retention"]["blocked"][0]["id"], oldest, "{third}");
    let job_id = third["job"]["id"].as_str().unwrap();
    let blocked = env
        .events(job_id, "")
        .await
        .into_iter()
        .find(|e| e["kind"] == "forget_blocked")
        .expect("a forget_blocked entry");
    assert_eq!(blocked["level"], "warning");
    assert!(
        blocked["message"]
            .as_str()
            .unwrap()
            .starts_with(&format!("Could not delete snapshot {oldest}: ")),
        "{blocked}"
    );
    assert_eq!(
        env.s3_rows(&ts, "SELECT id FROM snapshot_tombstones").await,
        vec![oldest.clone()]
    );
    assert_eq!(env.s3_rows(&ts, "SELECT id FROM snapshots").await.len(), 2);
    assert!(
        cloud
            .manifests()
            .await
            .contains(&format!("snapshots/{oldest}"))
    );

    sync_repository(ts.state(), &repo).await.unwrap();

    assert!(
        !env.s3_rows(&ts, "SELECT id FROM snapshots")
            .await
            .contains(&oldest)
    );
    assert_eq!(
        env.s3_rows(&ts, "SELECT id FROM snapshot_tombstones")
            .await
            .len(),
        1
    );
    env.stop().await;
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_s3_object_lock_delete_marker() {
    let cloud = Cloud::start(true, true).await;
    let backend = backends().remove(0);
    let ts = TestServer::start(&backend).await;
    let repo = cloud.register(&ts).await;
    let env = AgentEnv::start_on(&ts, &repo, "cloud", "host-s3").await;
    let src = env.work.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("file"), b"retention over a locked bucket").unwrap();
    env.s3_policy("p", &src.canonicalize().unwrap()).await;

    let first = env.s3_run(&ts, "p").await;
    env.s3_run(&ts, "p").await;
    let third = env.s3_run(&ts, "p").await;

    let oldest = first["job"]["snapshot_id"].as_str().unwrap().to_string();
    assert_eq!(third["retention"]["forgot"], 1, "{third}");
    assert_eq!(third["retention"]["blocked"], json!([]), "{third}");
    assert!(
        env.s3_rows(&ts, "SELECT id FROM snapshot_tombstones")
            .await
            .is_empty()
    );
    assert_eq!(env.s3_rows(&ts, "SELECT id FROM snapshots").await.len(), 2);
    let manifests = cloud.manifests().await;
    assert_eq!(manifests.len(), 2, "{manifests:?}");
    assert!(!manifests.contains(&format!("snapshots/{oldest}")));
    let versions = cloud
        .minio
        .object_versions(BUCKET, &format!("snapshots/{oldest}"))
        .await;
    assert!(!versions.is_empty(), "the locked version is gone");
    env.stop().await;
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_s3_a_wal_batch_the_storage_keeps_stays_in_the_catalog() {
    let cloud = Cloud::start(false, false).await;
    let backend = backends().remove(0);
    let ts = TestServer::start(&backend).await;
    let repo = cloud.register(&ts).await;
    common::seed_agent(&ts, &repo, "h1", "[]").await;
    let (batch, base) = (format!("{:064x}", 1), format!("{:064x}", 2));
    let wal = format!("postgres-wal/{SYSID}");
    pg_window::snapshot_row(&ts, &repo, "h1", &batch, &wal, T0).await;
    pg_window::wal_facts(&ts, &repo, "h1", (SYSID, &batch), 1, &[3], &[]).await;
    let cluster = format!("postgres-cluster/{SYSID}");
    pg_window::snapshot_row(&ts, &repo, "h1", &base, &cluster, T0).await;
    pg_window::base_facts(&ts, &repo, "h1", (SYSID, &base), (start_in(8), 1, true)).await;
    let source = Arc::new(open_repository(ts.state(), &repo).await.unwrap());

    let chunk = forget_chunk(
        ts.state(),
        &source,
        &repo,
        "h1",
        SYSID,
        Lsn(start_in(8)),
        std::slice::from_ref(&batch),
    )
    .await
    .unwrap();

    assert!(chunk.forgot.is_empty(), "{chunk:?}");
    let reason = chunk.stopped.expect("the pass stops").reason;
    assert!(
        reason.starts_with("the storage did not delete a batch: access denied"),
        "{reason}"
    );
    for (table, n) in [
        ("snapshots", 1),
        ("forgotten_snapshots", 0),
        ("snapshot_tombstones", 0),
    ] {
        let rows: i64 = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(*) FROM {table} WHERE id = $1"
        )))
        .bind(&batch)
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap()
        .get(0);
        assert_eq!(rows, n, "{table}");
    }
    ts.stop().await;
}

/// Two people delete the two newer base backups while retention forgets the oldest one: the
/// choice of what retention deletes waits for their deletes, and it keeps what is left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_s3_waits_for_a_base_backup_being_deleted_before_it_chooses() {
    let mut cloud = Cloud::start(false, true).await;
    let proxy = FaultProxy::start(cloud.minio.endpoint(), FaultPlan::none()).await;
    cloud.options.insert("endpoint".into(), proxy.endpoint());
    let backend = backends().remove(0);
    let ts = TestServer::start(&backend).await;
    let repo = cloud.register(&ts).await;
    common::seed_agent(&ts, &repo, "h1", "[]").await;
    let ids: Vec<String> = (1..=4).map(|n| format!("{n:064x}")).collect();
    for id in &ids {
        let key = format!("snapshots/{id}");
        cloud
            .server_store
            .put_if_absent(&key, "seeded".into())
            .await
            .unwrap();
    }
    let cluster = format!("postgres-cluster/{SYSID}");
    for (n, (id, segno)) in ids.iter().zip([3, 5, 7]).enumerate() {
        let at = T0 + 60_000 * n as i64;
        pg_window::snapshot_row(&ts, &repo, "h1", id, &cluster, at).await;
        let facts = (start_in(segno), 1, true);
        pg_window::base_facts(&ts, &repo, "h1", (SYSID, id), facts).await;
    }
    let [oldest, middle, newest, batch] = [&ids[0], &ids[1], &ids[2], &ids[3]];
    let wal = format!("postgres-wal/{SYSID}");
    pg_window::snapshot_row(&ts, &repo, "h1", batch, &wal, T0).await;
    let segments: Vec<u64> = (3..=10).collect();
    let ends = [3, 5, 7].map(|segno| (start_in(segno), start_in(segno) + 0x200));
    pg_window::wal_facts(&ts, &repo, "h1", (SYSID, batch), 1, &segments, &ends).await;
    let policy: BackupPolicy = parse_yaml(
        "apiVersion: lodestore.io/v1alpha1\nkind: BackupPolicy\nmetadata:\n  name: inst\n\
         spec:\n  repository: cloud\n  selector:\n    matchLabels:\n      env: test\n  \
         paths:\n    - /data\n  retention:\n    keepLast: 1\n",
    )
    .unwrap();
    let rules = policy.spec.retention.clone().unwrap();
    let plan = plan_policy(ts.state(), &policy, &rules).await.unwrap();
    let due: Vec<&str> = plan.hosts[0]
        .items
        .iter()
        .filter(|i| !i.keep)
        .map(|i| i.id.as_str())
        .collect();
    assert_eq!(due, [oldest.as_str()]);

    let delete = |id: &str| {
        let (state, repo, id) = (ts.state().clone(), repo.clone(), id.to_owned());
        tokio::spawn(async move { forget_snapshot(&state, &repo, &id).await.unwrap() })
    };
    let (arrived, release) = proxy.hold("DELETE", &[]);
    let first = delete(newest);
    arrived.await.unwrap();
    let (arrived, release_second) = proxy.hold("DELETE", &[]);
    let second = delete(middle);
    // in the storage too, or waiting for the first one
    let _ = tokio::time::timeout(Duration::from_secs(1), arrived).await;
    let state = ts.state().clone();
    let mut retention = tokio::spawn(async move {
        run_for_pair(&state, &policy, "h1", "ret-job")
            .await
            .unwrap()
    });
    let early = tokio::time::timeout(Duration::from_secs(2), &mut retention).await;
    drop(release);
    drop(release_second);
    assert_eq!(first.await.unwrap(), ForgetOutcome::Deleted);
    assert_eq!(second.await.unwrap(), ForgetOutcome::Deleted);
    let waited = early.is_err();
    let outcome = match early {
        Ok(done) => done.unwrap(),
        Err(_) => retention.await.unwrap(),
    };

    assert_eq!(
        cloud.manifests().await,
        [oldest, batch].map(|id| format!("snapshots/{id}")),
        "the oldest base backup is the only one left"
    );
    assert_eq!(outcome.forgot, 0);
    assert!(waited);
    ts.stop().await;
}

/// A manifest the listing shows and the storage then does not give, as a hide between the two
/// leaves it, may be a base backup.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_s3_a_listed_manifest_that_is_not_found_keeps_the_wal() {
    let mut cloud = Cloud::start(false, true).await;
    let [batch, base, gone] = [1, 2, 3].map(|n| format!("{n:064x}"));
    let not_found = FaultRule {
        method: "GET",
        key_prefix: format!("snapshots/{gone}"),
        action: FaultAction::Respond {
            status: 404,
            body: "<Error><Code>NoSuchKey</Code></Error>",
        },
        times: u32::MAX,
    };
    let proxy = FaultProxy::start(cloud.minio.endpoint(), FaultPlan::none().with(not_found)).await;
    cloud.options.insert("endpoint".into(), proxy.endpoint());
    let backend = backends().remove(0);
    let ts = TestServer::start(&backend).await;
    let repo = cloud.register(&ts).await;
    common::seed_agent(&ts, &repo, "h1", "[]").await;
    for id in [&batch, &base, &gone] {
        let key = format!("snapshots/{id}");
        cloud
            .server_store
            .put_if_absent(&key, "seeded".into())
            .await
            .unwrap();
    }
    let wal = format!("postgres-wal/{SYSID}");
    pg_window::snapshot_row(&ts, &repo, "h1", &batch, &wal, T0).await;
    pg_window::wal_facts(&ts, &repo, "h1", (SYSID, &batch), 1, &[3], &[]).await;
    let cluster = format!("postgres-cluster/{SYSID}");
    pg_window::snapshot_row(&ts, &repo, "h1", &base, &cluster, T0).await;
    pg_window::base_facts(&ts, &repo, "h1", (SYSID, &base), (start_in(8), 1, true)).await;
    // the row a sync leaves of a manifest without a job or a signature
    sqlx::query(
        "INSERT INTO snapshots (id, repository_id, host_id, hostname, time_ms, paths_json, \
         tags_json, incomplete, errors_total, warnings_total, stats_json, discovered_at, \
         received_at, received_exact, source_type, source_ref) \
         VALUES ($1, $2, 'h1', 'h1', 0, '[]', '[]', 0, 0, 0, '{}', $3, $3, 1, 'files', '')",
    )
    .bind(&gone)
    .bind(&repo)
    .bind(T0)
    .execute(&ts.state().db.pool)
    .await
    .unwrap();

    let pass = forget_wal(ts.state(), &repo, "h1", SYSID, None)
        .await
        .unwrap();

    assert_eq!(pass.forgot, Vec::<String>::new(), "{pass:?}");
    let plan = wal_plan(ts.state(), &repo, "h1", SYSID, &BTreeSet::new())
        .await
        .unwrap();
    assert_eq!(
        plan.hold,
        WalHold::Unknown {
            why: WalUnknown::CatalogSync,
            snapshot: None
        }
    );
    ts.stop().await;
}
