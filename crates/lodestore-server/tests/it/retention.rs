use crate::common;
use crate::snapshot_actions::{insert_snapshot, s3_repository};
use crate::wal_retention::put_manifest;

use std::collections::BTreeSet;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use common::{AgentEnv, Api, Backend, TestServer, WAIT, backends, seed_agent};
use lodestore_format::store::{BlobStore, LocalFsStore};
use lodestore_policy::{BackupPolicy, Retention, parse_yaml};
use lodestore_server::audit::{pass, worker};
use lodestore_server::catalog::retention::{
    after_backup, forget_snapshot, plan_policy, run_for_pair,
};
use lodestore_server::catalog::sync_repository;
use lodestore_server::db::{Dialect, now_ms};
use lodestore_testkit::minio::MinioServer;
use serde_json::{Value, json};
use sqlx::Row;

impl AgentEnv {
    fn retention_data(&self, name: &str) -> PathBuf {
        let dir = self.work.path().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let old = SystemTime::now() - Duration::from_secs(3600);
        for i in 0..4 {
            let path = dir.join(format!("file-{i}"));
            std::fs::write(&path, format!("file {i} {}", "x".repeat(i * 300))).unwrap();
            File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
        dir
    }

    async fn retention_policy(&self, name: &str, path: &Path, retention: &str) {
        let yaml = format!(
            "apiVersion: lodestore.io/v1alpha1\nkind: BackupPolicy\nmetadata:\n  name: {name}\n\
             spec:\n  repository: main\n  selector:\n    matchLabels:\n      env: e2e\n  \
             paths:\n    - {}\n{retention}",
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

    async fn retention_run(&self, policy: &str) -> Value {
        let response = self
            .api
            .post(&format!("/api/v1/policies/{policy}/run"), &json!({}))
            .await;
        assert_eq!(response.status(), 200);
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["jobs"][0]["created"], true, "{body}");
        let job = self.wait_job(body["jobs"][0]["id"].as_str().unwrap()).await;
        assert!(
            job["state"] == "succeeded" || job["state"] == "warnings",
            "{job}"
        );
        job
    }

    async fn retention_of(&self, job_id: &str) -> Option<Value> {
        let row = sqlx::query("SELECT retention_json FROM jobs WHERE id = $1")
            .bind(job_id)
            .fetch_one(&self.ts().state().db.pool)
            .await
            .unwrap();
        row.try_get::<Option<String>, _>("retention_json")
            .unwrap()
            .map(|json| serde_json::from_str(&json).unwrap())
    }

    async fn wait_retention(&self, job_id: &str) -> Value {
        let deadline = std::time::Instant::now() + WAIT;
        loop {
            let current = self.retention_of(job_id).await;
            if let Some(done) = current.filter(|r| r["state"] != "running") {
                return done;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "retention of {job_id} stuck"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn retention_runs(&self, policy: &str, count: usize) -> Vec<Value> {
        let mut jobs = Vec::new();
        for _ in 0..count {
            let job = self.retention_run(policy).await;
            self.wait_retention(job["id"].as_str().unwrap()).await;
            jobs.push(job);
        }
        jobs
    }

    async fn catalog_ids(&self) -> Vec<String> {
        sqlx::query("SELECT id FROM snapshots ORDER BY received_at, id")
            .fetch_all(&self.ts().state().db.pool)
            .await
            .unwrap()
            .iter()
            .map(|r| r.try_get("id").unwrap())
            .collect()
    }

    async fn stored_policy(&self, name: &str, keep_last: i64) -> BackupPolicy {
        let row = sqlx::query("SELECT spec_json FROM policies WHERE name = $1")
            .bind(name)
            .fetch_one(&self.ts().state().db.pool)
            .await
            .unwrap();
        let mut policy: BackupPolicy =
            serde_json::from_str(&row.try_get::<String, _>("spec_json").unwrap()).unwrap();
        policy.spec.retention = Some(Retention {
            keep_last: Some(keep_last),
            ..Retention::default()
        });
        policy
    }

    async fn insert_row(&self, id: &str, host: Option<&str>, policy: Option<&str>, received: i64) {
        self.insert_row_as(id, host, policy, received, Some("seeded"))
            .await;
    }

    async fn insert_row_as(
        &self,
        id: &str,
        host: Option<&str>,
        policy: Option<&str>,
        received: i64,
        job: Option<&str>,
    ) {
        sqlx::query(
            "INSERT INTO snapshots (id, repository_id, host_id, hostname, time_ms, paths_json, \
             tags_json, policy_name, job_id, incomplete, errors_total, warnings_total, \
             stats_json, discovered_at, received_at, received_exact, verified_at, verified_by) \
             SELECT $1, id, $2, 'inserted', $3, '[]', '[]', $4, $5, 0, 0, 0, '{}', $3, $3, 1, \
             $3, 'server' \
             FROM repositories WHERE name = 'main'",
        )
        .bind(id)
        .bind(host)
        .bind(received)
        .bind(policy)
        .bind(job)
        .execute(&self.ts().state().db.pool)
        .await
        .unwrap();
    }

    async fn count(&self, sql: &'static str, args: &[&str]) -> i64 {
        let mut query = sqlx::query(sql);
        for arg in args {
            query = query.bind(*arg);
        }
        query
            .fetch_one(&self.ts().state().db.pool)
            .await
            .unwrap()
            .try_get("n")
            .unwrap()
    }

    async fn run_sql(&self, sql: &'static str, args: &[&str]) {
        let mut query = sqlx::query(sql);
        for arg in args {
            query = query.bind(*arg);
        }
        query.execute(&self.ts().state().db.pool).await.unwrap();
    }

    fn bucket_snapshot_files(&self) -> usize {
        std::fs::read_dir(self.ts().local_repo_root("main").join("snapshots"))
            .unwrap()
            .count()
    }

    async fn event_kinds(&self, job_id: &str) -> Vec<String> {
        self.events(job_id, "")
            .await
            .iter()
            .map(|e| e["kind"].as_str().unwrap().to_string())
            .collect()
    }
}

fn snapshot_of(job: &Value) -> String {
    job["snapshot_id"].as_str().unwrap().to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_forgets_after_backup() {
    for backend in backends() {
        let env = AgentEnv::start(&backend).await;
        let data = env.retention_data("data");
        env.retention_policy("keep-two", &data, "  retention:\n    keepLast: 2\n")
            .await;
        let jobs = env.retention_runs("keep-two", 4).await;
        let ids: Vec<String> = jobs.iter().map(snapshot_of).collect();

        let mut remaining = env.catalog_ids().await;
        remaining.sort();
        let mut expected = ids[2..].to_vec();
        expected.sort();
        assert_eq!(remaining, expected, "{}", backend.name());
        assert_eq!(env.bucket_snapshot_files(), 2, "{}", backend.name());

        for (n, job) in jobs.iter().enumerate() {
            let job_id = job["id"].as_str().unwrap();
            let retention = env.retention_of(job_id).await.unwrap();
            let forgot = u64::from(n >= 2);
            assert_eq!(retention["state"], "done", "{retention}");
            assert_eq!(retention["forgot"], forgot, "job {n}: {retention}");
            assert_eq!(retention["blocked"], json!([]), "job {n}: {retention}");
            let forgotten = env
                .event_kinds(job_id)
                .await
                .iter()
                .filter(|k| *k == "snapshot_forgotten")
                .count() as u64;
            assert_eq!(forgotten, forgot, "job {n}");
        }
        let events = env.events(jobs[2]["id"].as_str().unwrap(), "").await;
        let entry = events
            .iter()
            .find(|e| e["kind"] == "snapshot_forgotten")
            .unwrap();
        assert_eq!(
            entry["message"],
            format!("Forgot snapshot {}: not kept by any rule", ids[0])
        );
        assert_eq!(entry["level"], "info");
        env.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_schema() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let repo = ts.create_local_repository("main").await;
        let pool = &ts.state().db.pool;
        sqlx::query(
            "INSERT INTO snapshots (id, repository_id, hostname, time_ms, paths_json, tags_json, \
             incomplete, errors_total, warnings_total, stats_json, discovered_at) \
             VALUES ('s1', $1, 'h', 0, '[]', '[]', 0, 0, 0, '{}', 0)",
        )
        .bind(&repo)
        .execute(pool)
        .await
        .unwrap();
        let row = sqlx::query(
            "SELECT suspicious, suspicious_by, suspicious_reason, anomaly_json, suspicious_at, \
             suspicious_cleared_by, suspicious_cleared_reason, suspicious_cleared_at \
             FROM snapshots WHERE id = 's1'",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(row.try_get::<i64, _>("suspicious").unwrap(), 0);
        for column in ["suspicious_by", "suspicious_reason", "anomaly_json"] {
            assert_eq!(row.try_get::<Option<String>, _>(column).unwrap(), None);
        }
        for column in ["suspicious_at", "suspicious_cleared_at"] {
            assert_eq!(row.try_get::<Option<i64>, _>(column).unwrap(), None);
        }
        sqlx::query("SELECT retention_json FROM jobs")
            .fetch_all(pool)
            .await
            .unwrap();
        ts.stop().await;
    }
}

const PAIR_COUNT: &str =
    "SELECT COUNT(*) AS n FROM snapshots WHERE policy_name = $1 AND host_id = $2";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_ignores_other_pairs_and_manual() {
    for backend in backends() {
        let env = AgentEnv::start(&backend).await;
        let other = AgentEnv::start_on(env.ts(), &env.repo, "main", "host-two").await;
        let data = env.retention_data("data");
        env.retention_policy("a", &data, "  retention:\n    keepLast: 1\n")
            .await;
        env.retention_policy("b", &data, "").await;
        let base = now_ms() - 600_000;
        env.insert_row(&"1".repeat(64), Some(&env.host), None, base)
            .await;
        for (n, id) in ["2", "3", "4"].iter().enumerate() {
            env.insert_row(
                &id.repeat(64),
                Some(&other.host),
                Some("a"),
                base + n as i64,
            )
            .await;
        }

        let a_jobs = env.retention_runs("a", 3).await;
        let b_jobs = env.retention_runs("b", 2).await;

        let name = backend.name();
        assert_eq!(env.count(PAIR_COUNT, &["a", &env.host]).await, 2, "{name}");
        assert_eq!(env.count(PAIR_COUNT, &["b", &env.host]).await, 2, "{name}");
        assert_eq!(
            env.count(PAIR_COUNT, &["a", &other.host]).await,
            3,
            "{name}"
        );
        let manual = "SELECT COUNT(*) AS n FROM snapshots WHERE policy_name IS NULL";
        assert_eq!(env.count(manual, &[]).await, 1, "{name}");
        let last = env.retention_of(a_jobs[2]["id"].as_str().unwrap()).await;
        assert_eq!(last.unwrap()["forgot"], 1);
        for job in &b_jobs {
            let skipped = env.retention_of(job["id"].as_str().unwrap()).await;
            assert_eq!(skipped, Some(json!({ "state": "skipped" })));
        }
        other.stop().await;
        env.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_suspicious_not_counted() {
    for backend in backends() {
        let env = AgentEnv::start(&backend).await;
        let data = env.retention_data("data");
        env.retention_policy("p", &data, "").await;
        let jobs = env.retention_runs("p", 4).await;
        let ids: Vec<String> = jobs.iter().map(snapshot_of).collect();
        env.run_sql(
            "UPDATE snapshots SET suspicious = 1, suspicious_by = 'anomaly' WHERE id = $1",
            &[&ids[3]],
        )
        .await;

        let policy = env.stored_policy("p", 1).await;
        let job_id = jobs[3]["id"].as_str().unwrap();
        let outcome = run_for_pair(env.ts().state(), &policy, &env.host, job_id)
            .await
            .unwrap();

        assert_eq!((outcome.forgot, outcome.kept), (1, 2), "{}", backend.name());
        let mut remaining = env.catalog_ids().await;
        remaining.sort();
        let mut expected = ids[1..].to_vec();
        expected.sort();
        assert_eq!(remaining, expected, "{}", backend.name());
        let stored = env.retention_of(job_id).await.unwrap();
        assert_eq!(stored["forgot"], 1);
        assert_eq!(stored["kept"], 2);
        env.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_deleted_policy_snapshots_stay() {
    for backend in backends() {
        let env = AgentEnv::start(&backend).await;
        let data = env.retention_data("data");
        env.retention_policy("gone", &data, "").await;
        env.retention_policy("live", &data, "  retention:\n    keepLast: 1\n")
            .await;
        let gone_jobs = env.retention_runs("gone", 3).await;
        env.run_sql("DELETE FROM policies WHERE name = $1", &["gone"])
            .await;
        let gone_job = gone_jobs[2]["id"].as_str().unwrap();
        env.run_sql(
            "UPDATE jobs SET retention_json = NULL WHERE id = $1",
            &[gone_job],
        )
        .await;
        env.retention_runs("live", 3).await;

        after_backup(env.ts().state(), gone_job).await.unwrap();

        assert_eq!(
            env.retention_of(gone_job).await,
            Some(json!({ "state": "skipped" }))
        );
        assert_eq!(env.count(PAIR_COUNT, &["gone", &env.host]).await, 3);
        assert_eq!(env.count(PAIR_COUNT, &["live", &env.host]).await, 2);
        env.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_runs_once_per_job() {
    for backend in backends() {
        let env = AgentEnv::start(&backend).await;
        let data = env.retention_data("data");
        env.retention_policy("p", &data, "  retention:\n    keepLast: 2\n")
            .await;
        let jobs = env.retention_runs("p", 3).await;
        let job_id = jobs[2]["id"].as_str().unwrap();
        let before = env.retention_of(job_id).await;
        let events = env.events(job_id, "").await.len();
        let straggler = "b".repeat(64);
        env.insert_row(&straggler, Some(&env.host), Some("p"), now_ms() - 600_000)
            .await;

        after_backup(env.ts().state(), job_id).await.unwrap();

        assert_eq!(env.retention_of(job_id).await, before);
        assert_eq!(env.events(job_id, "").await.len(), events);
        let by_id = "SELECT COUNT(*) AS n FROM snapshots WHERE id = $1";
        assert_eq!(
            env.count(by_id, &[&straggler]).await,
            1,
            "{}",
            backend.name()
        );
        env.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_serialized_per_pair() {
    for backend in backends() {
        let env = AgentEnv::start(&backend).await;
        let data = env.retention_data("data");
        env.retention_policy("p", &data, "").await;
        let jobs = env.retention_runs("p", 4).await;
        let ids: Vec<String> = jobs.iter().map(snapshot_of).collect();
        let policy = env.stored_policy("p", 2).await;
        let job_id = jobs[3]["id"].as_str().unwrap();
        let state = env.ts().state();

        let (first, second) = tokio::join!(
            run_for_pair(state, &policy, &env.host, job_id),
            run_for_pair(state, &policy, &env.host, job_id)
        );

        let (first, second) = (first.unwrap(), second.unwrap());
        assert_eq!(first.forgot + second.forgot, 2, "{}", backend.name());
        let mut remaining = env.catalog_ids().await;
        remaining.sort();
        let mut expected = ids[2..].to_vec();
        expected.sort();
        assert_eq!(remaining, expected, "{}", backend.name());
        assert_eq!(env.bucket_snapshot_files(), 2);
        env.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_skips_failed_and_incomplete() {
    const FAILED: &str = "UPDATE jobs SET state = 'failed', retention_json = NULL WHERE id = $1";
    const DONE: &str = "UPDATE jobs SET state = 'succeeded', retention_json = NULL WHERE id = $1";
    for backend in backends() {
        let env = AgentEnv::start(&backend).await;
        let data = env.retention_data("data");
        env.retention_policy("p", &data, "").await;
        let jobs = env.retention_runs("p", 3).await;
        let job_id = jobs[2]["id"].as_str().unwrap();
        let snapshot = snapshot_of(&jobs[2]);
        let policy = env.stored_policy("p", 1).await;
        env.run_sql(
            "UPDATE policies SET spec_json = $1 WHERE name = 'p'",
            &[&serde_json::to_string(&policy).unwrap()],
        )
        .await;
        let state = env.ts().state();
        let skipped = Some(json!({ "state": "skipped" }));

        env.run_sql(FAILED, &[job_id]).await;
        after_backup(state, job_id).await.unwrap();
        assert_eq!(env.retention_of(job_id).await, None);

        env.run_sql(DONE, &[job_id]).await;
        env.run_sql(
            "UPDATE snapshots SET incomplete = 1 WHERE id = $1",
            &[&snapshot],
        )
        .await;
        after_backup(state, job_id).await.unwrap();
        assert_eq!(env.retention_of(job_id).await, skipped);

        env.run_sql(DONE, &[job_id]).await;
        env.run_sql("DELETE FROM snapshots WHERE id = $1", &[&snapshot])
            .await;
        after_backup(state, job_id).await.unwrap();
        assert_eq!(env.retention_of(job_id).await, skipped);
        assert_eq!(env.count(PAIR_COUNT, &["p", &env.host]).await, 2);
        env.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_plan_matches_execution() {
    for backend in backends() {
        let env = AgentEnv::start(&backend).await;
        let data = env.retention_data("data");
        env.retention_policy("p", &data, "").await;
        let jobs = env.retention_runs("p", 4).await;
        let policy = env.stored_policy("p", 2).await;
        let rules = policy.spec.retention.clone().unwrap();
        let state = env.ts().state();

        let plan = plan_policy(state, &policy, &rules).await.unwrap();

        assert_eq!(plan.hosts.len(), 1);
        assert_eq!(plan.hosts[0].host_id, env.host);
        assert_eq!(plan.hosts[0].hostname, env.hostname);
        assert_eq!(plan.hosts[0].items.len(), 4);
        let mut doomed: Vec<String> = plan.hosts[0]
            .items
            .iter()
            .filter(|i| !i.keep)
            .map(|i| i.id.clone())
            .collect();
        doomed.sort();
        assert_eq!(doomed.len(), 2, "{}", backend.name());

        let before = env.catalog_ids().await;
        run_for_pair(state, &policy, &env.host, jobs[3]["id"].as_str().unwrap())
            .await
            .unwrap();
        let after = env.catalog_ids().await;
        let mut forgotten: Vec<String> = before
            .into_iter()
            .filter(|id| !after.contains(id))
            .collect();
        forgotten.sort();
        assert_eq!(forgotten, doomed, "{}", backend.name());
        env.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_ignores_snapshots_not_linked_to_a_job() {
    for backend in backends() {
        let env = AgentEnv::start(&backend).await;
        let data = env.retention_data("data");
        env.retention_policy("p", &data, "  retention:\n    keepLast: 1\n")
            .await;
        let future = now_ms() + 3_600_000;
        for (n, id) in ["e", "f"].iter().enumerate() {
            env.insert_row_as(
                &id.repeat(64),
                Some(&env.host),
                Some("p"),
                future + n as i64,
                None,
            )
            .await;
        }

        let jobs = env.retention_runs("p", 3).await;

        let name = backend.name();
        let ids: Vec<String> = jobs.iter().map(snapshot_of).collect();
        let linked = "SELECT COUNT(*) AS n FROM snapshots WHERE job_id IS NOT NULL";
        assert_eq!(env.count(linked, &[]).await, 2, "{name}");
        let mut remaining = env.catalog_ids().await;
        remaining.retain(|id| id.as_str() != "e".repeat(64) && id.as_str() != "f".repeat(64));
        remaining.sort();
        let mut expected = ids[1..].to_vec();
        expected.sort();
        assert_eq!(remaining, expected, "{name}");
        assert_eq!(env.count(PAIR_COUNT, &["p", &env.host]).await, 4, "{name}");

        let policy = env.stored_policy("p", 1).await;
        let rules = policy.spec.retention.clone().unwrap();
        let plan = plan_policy(env.ts().state(), &policy, &rules)
            .await
            .unwrap();
        assert_eq!(plan.hosts[0].items.len(), 2, "{name}");
        env.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_never_forgets_unverified() {
    for backend in backends() {
        let env = AgentEnv::start(&backend).await;
        let data = env.retention_data("data");
        env.retention_policy("p", &data, "").await;
        let jobs = env.retention_runs("p", 4).await;
        let ids: Vec<String> = jobs.iter().map(snapshot_of).collect();
        env.run_sql(
            "UPDATE snapshots SET verified_at = NULL, verified_by = NULL, \
             unverified_reason = 'verification_failed' WHERE id = $1",
            &[&ids[0]],
        )
        .await;

        let policy = env.stored_policy("p", 1).await;
        let job_id = jobs[3]["id"].as_str().unwrap();
        let outcome = run_for_pair(env.ts().state(), &policy, &env.host, job_id)
            .await
            .unwrap();

        assert_eq!((outcome.forgot, outcome.kept), (1, 2), "{}", backend.name());
        let mut remaining = env.catalog_ids().await;
        remaining.sort();
        let mut expected = vec![ids[0].clone(), ids[2].clone(), ids[3].clone()];
        expected.sort();
        assert_eq!(remaining, expected, "{}", backend.name());
        env.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_postponed_while_times_unconfirmed() {
    for backend in backends() {
        let env = AgentEnv::start(&backend).await;
        let data = env.retention_data("data");
        env.retention_policy("p", &data, "").await;
        let jobs = env.retention_runs("p", 3).await;
        let job_id = jobs[2]["id"].as_str().unwrap();
        let policy = env.stored_policy("p", 1).await;
        env.run_sql(
            "UPDATE policies SET spec_json = $1 WHERE name = 'p'",
            &[&serde_json::to_string(&policy).unwrap()],
        )
        .await;
        env.run_sql(
            "UPDATE snapshots SET received_exact = 0 WHERE id = $1",
            &[&snapshot_of(&jobs[0])],
        )
        .await;
        env.run_sql(
            "UPDATE jobs SET retention_json = NULL WHERE id = $1",
            &[job_id],
        )
        .await;
        let state = env.ts().state();

        after_backup(state, job_id).await.unwrap();

        let name = backend.name();
        assert_eq!(
            env.retention_of(job_id).await,
            Some(json!({ "state": "skipped" })),
            "{name}"
        );
        assert_eq!(env.catalog_ids().await.len(), 3, "{name}");
        assert!(
            env.event_kinds(job_id)
                .await
                .contains(&"retention_postponed".to_string()),
            "{name}"
        );
        let job = env.wait_job(job_id).await;
        assert_eq!(job["state"], "succeeded", "{name}");

        env.run_sql(
            "UPDATE snapshots SET received_exact = 1 WHERE received_exact = 0",
            &[],
        )
        .await;
        env.run_sql(
            "UPDATE jobs SET retention_json = NULL WHERE id = $1",
            &[job_id],
        )
        .await;
        after_backup(state, job_id).await.unwrap();
        assert_eq!(env.catalog_ids().await.len(), 2, "{name}");
        env.stop().await;
    }
}

/// The records of `action`, oldest first, each with what its outcomes added.
pub(crate) async fn audited(api: &Api, action: &str) -> Vec<Value> {
    let response = api.get("/api/v1/audit/records").await;
    assert_eq!(response.status(), 200);
    let page: Value = response.json().await.unwrap();
    let items = page["items"].as_array().unwrap().iter().rev();
    items
        .filter(|item| item["action"] == action)
        .cloned()
        .collect()
}

pub(crate) fn outcome_of(record: &Value) -> (&str, Option<&str>) {
    (record["outcome"].as_str().unwrap(), record["code"].as_str())
}

fn keep_last_one() -> BackupPolicy {
    parse_yaml(
        "apiVersion: lodestore.io/v1alpha1\nkind: BackupPolicy\nmetadata:\n  name: inst\n\
         spec:\n  repository: main\n  selector:\n    matchLabels:\n      env: test\n  \
         paths:\n    - /data\n  retention:\n    keepLast: 1\n",
    )
    .unwrap()
}

/// Five snapshots of host `h1` by policy `inst`, oldest first, with their manifests in the
/// directory of the repository.
async fn five_snapshots(backend: &Backend) -> (TestServer, Api, Vec<String>) {
    let ts = TestServer::start_with(backend, |c| c.schedule_tick_secs = 0).await;
    let repo = ts.create_local_repository("main").await;
    seed_agent(&ts, &repo, "h1", "[]").await;
    let api = ts.api().await;
    let mut ids = Vec::new();
    let manifests = ts.local_repo_root("main").join("snapshots");
    std::fs::create_dir_all(&manifests).unwrap();
    for n in 1..=5u32 {
        let received = i64::from(n) * 1000;
        let id = insert_snapshot(&ts, n.into(), Some("h1"), "h1", Some("inst"), received).await;
        std::fs::write(manifests.join(&id), b"manifest").unwrap();
        ids.push(id);
    }
    (ts, api, ids)
}

async fn forget_old(ts: &TestServer) -> u64 {
    run_for_pair(ts.state(), &keep_last_one(), "h1", "no-such-job")
        .await
        .unwrap()
        .forgot
}

async fn execute(ts: &TestServer, sql: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned()))
        .execute(&ts.state().db.pool)
        .await
        .unwrap_or_else(|error| panic!("{sql}: {error}"));
}

/// Makes the catalog refuse to drop the row of a snapshot.
pub(crate) async fn keep_rows(ts: &TestServer) {
    match ts.state().db.dialect {
        Dialect::Sqlite => {
            execute(
                ts,
                "CREATE TRIGGER keep_rows BEFORE DELETE ON snapshots \
                 BEGIN SELECT RAISE(ABORT, 'refused by the test'); END",
            )
            .await;
        }
        Dialect::Postgres => {
            execute(
                ts,
                "CREATE FUNCTION keep_rows() RETURNS trigger LANGUAGE plpgsql AS \
                 $$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$; \
                 CREATE TRIGGER keep_rows BEFORE DELETE ON snapshots \
                 FOR EACH ROW EXECUTE FUNCTION keep_rows()",
            )
            .await;
        }
    }
}

/// A manifest whose delete answers with an error that does not say what happened.
pub(crate) fn lose_the_answer(manifest: &Path) {
    std::fs::remove_file(manifest).unwrap();
    std::fs::create_dir(manifest).unwrap();
    std::fs::write(manifest.join("x"), b"x").unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_leaves_one_record() {
    for backend in backends() {
        let name = backend.name();
        let (ts, api, ids) = five_snapshots(&backend).await;

        assert_eq!(forget_old(&ts).await, 3, "[{name}]");
        assert_eq!(forget_old(&ts).await, 0, "[{name}]");

        let records = audited(&api, "retention.deleted").await;
        assert_eq!(records.len(), 1, "[{name}] {records:?}");
        let record = &records[0];
        assert_eq!(record["actor"]["kind"], "system", "[{name}]");
        assert_eq!(record["object"]["kind"], "repository", "[{name}]");
        assert_eq!(record["object"]["name"], "main", "[{name}]");
        assert_eq!(outcome_of(record), ("done", None), "[{name}]");
        let details = &record["details"];
        assert_eq!(details["policy"], "inst", "[{name}]");
        assert_eq!(
            (&details["host"], &details["host_id"]),
            (&json!("h1"), &json!("h1"))
        );
        assert_eq!(details["deleted"], 3, "[{name}] {details}");
        assert_eq!(details["kept_by_storage"], 0, "[{name}]");
        assert_eq!(details["uncertain"], 0, "[{name}]");
        assert_eq!(details["snapshots"]["total"], 3, "[{name}]");
        let named: BTreeSet<&str> = details["snapshots"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|id| id.as_str().unwrap())
            .collect();
        assert_eq!(
            named,
            ids[..3].iter().map(String::as_str).collect(),
            "[{name}]"
        );
        // What was recorded before the first delete already says all of it.
        let body: String = sqlx::query_scalar(
            "SELECT body FROM audit_events WHERE kind = 'event' AND action = 'retention.deleted'",
        )
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap();
        let intent: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            intent["details"]["snapshots"]["total"], 3,
            "[{name}] {intent}"
        );
        let planned = intent["details"]["snapshots"]["items"].as_array().unwrap();
        assert_eq!(planned.len(), 3, "[{name}] {intent}");
        ts.stop().await;

        // one delete answers with an error
        let (ts, api, ids) = five_snapshots(&backend).await;
        lose_the_answer(&ts.local_repo_root("main").join("snapshots").join(&ids[1]));
        forget_old(&ts).await;
        let record = &audited(&api, "retention.deleted").await[0];
        assert_eq!(
            outcome_of(record),
            ("unknown", Some("delete_uncertain")),
            "[{name}]"
        );
        assert_eq!(record["details"]["deleted"], 2, "[{name}] {record}");
        assert_eq!(record["details"]["uncertain"], 1, "[{name}]");
        ts.stop().await;

        // the manifests go and the catalog keeps the rows
        let (ts, api, _) = five_snapshots(&backend).await;
        keep_rows(&ts).await;
        forget_old(&ts).await;
        let record = &audited(&api, "retention.deleted").await[0];
        assert_eq!(
            outcome_of(record),
            ("unknown", Some("delete_uncertain")),
            "[{name}]"
        );
        assert_eq!(record["details"]["deleted"], 0, "[{name}] {record}");
        assert_eq!(record["details"]["uncertain"], 3, "[{name}]");

        // a pass of over an hour, closed as lost meanwhile, still tells its numbers
        let state = ts.state();
        let repo = record["object"]["id"].as_str().unwrap().to_owned();
        let scope = pass::Scope {
            action: "retention.deleted",
            repository: repo.clone(),
            policy: None,
            host: None,
            cause: None,
        };
        pass::run(state, scope, async {
            pass::before_delete(state, &repo, &["long".to_owned()]).await?;
            assert_eq!(
                worker::close_lost(state, now_ms() + 2 * 3_600_000).await?,
                1
            );
            pass::settled(1, 0);
            Ok(())
        })
        .await
        .unwrap();
        let record = audited(&api, "retention.deleted").await.pop().unwrap();
        assert_eq!(outcome_of(&record), ("done", None), "[{name}] {record}");
        assert_eq!(record["details"]["deleted"], 1, "[{name}]");
        ts.stop().await;
    }
}

/// Deletes of one snapshot are refused by the policy of the server's key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_counts_what_the_storage_kept() {
    let arn = |path: &str| format!("arn:aws:s3:::repo{path}");
    let kept = format!("{:064x}", 2);
    let policy = json!({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
             "Resource": [arn("/*")]},
            {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
             "Resource": [arn("")]},
            {"Effect": "Deny", "Action": ["s3:DeleteObject"],
             "Resource": [arn(&format!("/snapshots/{kept}"))]},
        ],
    });
    let minio = MinioServer::start().await;
    let (ts, store) = s3_repository(&minio, &policy).await;
    let api = ts.api().await;
    let repo: String = sqlx::query_scalar("SELECT id FROM repositories WHERE name = 'main'")
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap();
    seed_agent(&ts, &repo, "h1", "[]").await;
    for n in 1..=5u32 {
        let received = i64::from(n) * 1000;
        let id = insert_snapshot(&ts, n.into(), Some("h1"), "h1", Some("inst"), received).await;
        store
            .put_if_absent(&format!("snapshots/{id}"), b"manifest".to_vec().into())
            .await
            .unwrap();
    }

    forget_old(&ts).await;

    let record = &audited(&api, "retention.deleted").await[0];
    assert_eq!(
        outcome_of(record),
        ("unknown", Some("storage_kept")),
        "{record}"
    );
    assert_eq!(record["details"]["deleted"], 2, "{record}");
    assert_eq!(record["details"]["kept_by_storage"], 1, "{record}");
    assert_eq!(record["details"]["uncertain"], 0, "{record}");
    assert!(store.get(&format!("snapshots/{kept}")).await.is_ok());
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_retried_delete_is_recorded() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start_with(&backend, |c| c.schedule_tick_secs = 0).await;
        let repo = ts.create_local_repository("main").await;
        let api = ts.api().await;
        let store = LocalFsStore::new(ts.local_repo_root("main"));
        sync_repository(ts.state(), &repo).await.unwrap();
        let refused_before = async |id: &str| {
            sqlx::query(
                "INSERT INTO snapshot_tombstones (id, repository_id, forgotten_at, reason) \
                 VALUES ($1, $2, 1000, 'denied')",
            )
            .bind(id)
            .bind(&repo)
            .execute(&ts.state().db.pool)
            .await
            .unwrap();
        };
        let listed = async || store.list("snapshots/").await.unwrap().len();

        let first = put_manifest(&store, "h1", "").await;
        refused_before(&first).await;
        ts.break_audit_log().await;
        sync_repository(ts.state(), &repo).await.unwrap();
        assert_eq!(listed().await, 1, "[{name}] nothing is retried");
        ts.mend_audit_log().await;

        sync_repository(ts.state(), &repo).await.unwrap();
        assert_eq!(listed().await, 0, "[{name}]");
        let record = &audited(&api, "retention.deleted").await[0];
        assert_eq!(outcome_of(record), ("done", None), "[{name}] {record}");
        assert_eq!(record["details"]["retried"], true, "[{name}]");
        assert_eq!(record["details"]["deleted"], 1, "[{name}]");

        assert_eq!(
            record["details"]["snapshots"]["items"],
            json!([first]),
            "[{name}]"
        );
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_forgotten_without_a_record() {
    for backend in backends() {
        let name = backend.name();
        let env = AgentEnv::start(&backend).await;
        let data = env.retention_data("data");
        env.retention_policy("p", &data, "").await;
        let jobs = env.retention_runs("p", 3).await;
        let job_id = jobs[2]["id"].as_str().unwrap();
        let mut policy = env.stored_policy("p", 1).await;
        policy.spec.retention = Some(Retention {
            keep_last: Some(1),
            ..Retention::default()
        });
        env.run_sql(
            "UPDATE policies SET spec_json = $1 WHERE name = 'p'",
            &[&serde_json::to_string(&policy).unwrap()],
        )
        .await;
        let store = LocalFsStore::new(env.ts().local_repo_root("main"));
        let manifests = async || store.list("snapshots/").await.unwrap().len();
        let again = async || {
            env.run_sql(
                "UPDATE jobs SET retention_json = NULL WHERE id = $1",
                &[job_id],
            )
            .await;
            after_backup(env.ts().state(), job_id).await.unwrap();
        };

        env.ts().break_audit_log().await;
        again().await;

        assert_eq!(manifests().await, 3, "[{name}]");
        assert_eq!(env.catalog_ids().await.len(), 3, "[{name}]");
        let forgotten: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM forgotten_snapshots")
            .fetch_one(&env.ts().state().db.pool)
            .await
            .unwrap();
        assert_eq!(forgotten, 0, "[{name}]");
        let state: String = sqlx::query_scalar("SELECT state FROM jobs WHERE id = $1")
            .bind(job_id)
            .fetch_one(&env.ts().state().db.pool)
            .await
            .unwrap();
        assert_eq!(state, "succeeded", "[{name}]");

        env.ts().mend_audit_log().await;
        again().await;

        // the two newest always stay
        assert_eq!(manifests().await, 2, "[{name}]");
        let records = audited(&env.api, "retention.deleted").await;
        assert_eq!(records.len(), 1, "[{name}] {records:?}");
        assert_eq!(records[0]["details"]["deleted"], 1, "[{name}]");
        env.stop().await;
    }
}

/// A head of the log that nobody lets go of.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_does_not_wait_for_a_stuck_log() {
    for backend in backends() {
        let name = backend.name();
        let (ts, _, ids) = five_snapshots(&backend).await;
        ts.state()
            .audit
            .hooks
            .intent_limit_ms
            .store(300, std::sync::atomic::Ordering::SeqCst);
        let repo: String = sqlx::query_scalar("SELECT id FROM repositories")
            .fetch_one(&ts.state().db.pool)
            .await
            .unwrap();
        let mut stuck = ts.state().db.begin_write().await.unwrap();
        sqlx::query("UPDATE audit_head SET seq = seq WHERE id = 1")
            .execute(&mut *stuck)
            .await
            .unwrap();
        let forget = forget_snapshot(ts.state(), &repo, &ids[0]);
        let answer = tokio::time::timeout(std::time::Duration::from_secs(3), forget).await;
        assert!(matches!(answer, Ok(Err(_))), "[{name}] {answer:?}");
        let manifest = ts.local_repo_root("main").join("snapshots").join(&ids[0]);
        assert!(manifest.exists(), "[{name}]");

        // Nor do the passes after it keep a connection each.
        for _ in 0..12 {
            let forget = forget_snapshot(ts.state(), &repo, &ids[0]);
            let _ = tokio::time::timeout(std::time::Duration::from_secs(1), forget).await;
        }
        let pool = &ts.state().db.pool;
        let read = sqlx::query("SELECT 1").fetch_one(pool);
        let read = tokio::time::timeout(std::time::Duration::from_secs(2), read).await;
        assert!(matches!(read, Ok(Ok(_))), "[{name}] no connection is left");
        stuck.rollback().await.unwrap();
        ts.stop().await;
    }
}
