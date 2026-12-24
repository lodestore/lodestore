//! The WAL batch jobs an agent makes by itself: what the server takes, what
//! it refuses and with which code, and when it lets the agent drop its files.

use crate::common;
use crate::db_jobs::seed_policy;
use crate::db_jobs::{PASSWORD, PG_CAPABILITY, PHYSICAL_CAPABILITY, facts, postgres, seed_facts};
use crate::guest_restore::enroll;

use std::fs::File;
use std::time::Duration;

use common::fake_agent::{Fake, Host, finished, insert_job, report};
use common::{TestServer, backends, wait_until};
use lodestore_format::index::hex32;
use lodestore_format::pg_physical::walfile_name;
use lodestore_format::repo::Repository;
use lodestore_format::source::{Meta, SourceKey};
use lodestore_format::store::LocalFsStore;
use lodestore_format::writer::{BackupOptions, PgWalBatch, WalBatchFile, Writer};
use lodestore_proto::agent::v1::agent_message::Body as AgentBody;
use lodestore_proto::agent::v1::server_message::Body as ServerBody;
use lodestore_proto::agent::v1::{
    JobCreated, JobOutcome, JobReportState, JobSpec, SourceInstance, SourceSelector,
};
use lodestore_server::db::now_ms;
use sqlx::{AnyPool, Row};

const PHYSICAL: &str = "    type: postgres\n    mode: physical\n";
const PHYSICAL_SCHEDULED: &str =
    "    type: postgres\n    mode: physical\n  schedule:\n    cron: \"0 3 * * *\"\n";
const SEG: u64 = 1 << 20;

fn created(job: &str, key: &str) -> JobCreated {
    JobCreated {
        job_id: job.to_string(),
        spec: Some(JobSpec {
            policy_name: "whatever-the-agent-says".to_string(),
            instance: Some(SourceInstance {
                key: key.to_string(),
                vmid: 0,
            }),
            source: Some(SourceSelector {
                r#type: "postgres".into(),
                mode: "physical".into(),
                ..Default::default()
            }),
            gc_locks_required: true,
            ..Default::default()
        }),
        caller_uid: 0,
        caller_gid: 0,
        created_at_ms: now_ms(),
    }
}

pub(crate) async fn send_created(agent: &Fake, job: &str, key: &str) {
    agent.send(AgentBody::JobCreated(created(job, key))).await;
}

pub(crate) async fn send_finished(agent: &Fake, job: &str, outcome: JobOutcome, snapshot: &str) {
    agent
        .send(AgentBody::JobFinished(finished(job, outcome, snapshot)))
        .await;
}

/// What the server tells the agent about a finished job: `("ack", "")` or
/// `("forget", reason)`.
pub(crate) async fn verdict(agent: &mut Fake, job: &str) -> (&'static str, String) {
    let job = job.to_string();
    agent
        .recv(move |body| match body {
            ServerBody::JobFinishedAck(a) if a.job_id == job => Some(("ack", String::new())),
            ServerBody::JobForget(f) if f.job_id == job => Some(("forget", f.reason)),
            _ => None,
        })
        .await
}

async fn forget_reason(agent: &mut Fake, job: &str) -> String {
    let (kind, reason) = verdict(agent, job).await;
    assert_eq!(kind, "forget", "the job was not refused");
    reason
}

async fn rows(pool: &AnyPool, job: &str) -> i64 {
    sqlx::query("SELECT COUNT(*) FROM jobs WHERE id = $1")
        .bind(job)
        .fetch_one(pool)
        .await
        .unwrap()
        .try_get(0)
        .unwrap()
}

/// The last WAL refusal the server kept for a cluster of the host, and when.
async fn last_refusal(pool: &AnyPool, host: &str, sysid: &str) -> Option<(String, i64)> {
    sqlx::query(
        "SELECT last_wal_refusal, last_wal_refusal_at FROM pg_archive_status \
         WHERE host_id = $1 AND sysid = $2",
    )
    .bind(host)
    .bind(sysid)
    .fetch_optional(pool)
    .await
    .unwrap()
    .and_then(|row| {
        Some((
            row.try_get::<Option<String>, _>(0).unwrap()?,
            row.try_get::<Option<i64>, _>(1).unwrap()?,
        ))
    })
}

async fn job_exists(pool: &AnyPool, job: &str) -> bool {
    wait_until(Duration::from_secs(10), || async {
        rows(pool, job).await == 1
    })
    .await
}

async fn text(pool: &AnyPool, sql: &'static str, id: &str) -> Option<String> {
    sqlx::query(sql)
        .bind(id)
        .fetch_optional(pool)
        .await
        .unwrap()
        .and_then(|row| row.try_get(0).unwrap())
}

/// A batch of two segments in the host's repository, the way an agent writes it.
async fn upload_batch(
    ts: &TestServer,
    claim: &str,
    sysid: u64,
    first: u64,
    tags: Vec<String>,
) -> String {
    let store = LocalFsStore::new(ts.local_repo_root("main"));
    let repository = Repository::open(&store, PASSWORD).await.unwrap();
    let keys = repository.read_keys().write_keys(repository.config_hash());
    let mut writer = Writer::new(&store, keys, repository.config())
        .await
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let files = (first..first + 2)
        .map(|segno| {
            let name = walfile_name(1, segno, SEG);
            let path = dir.path().join(&name);
            std::fs::write(&path, crate::attest_verify::seg_bytes(1, segno, sysid)).unwrap();
            WalBatchFile {
                name,
                file: File::open(&path).unwrap(),
                size: SEG,
                mtime_ms: 1_700_000_000_000,
            }
        })
        .collect();
    let pending = writer
        .backup_pg_wal_batch(
            PgWalBatch {
                key: SourceKey::postgres_wal(sysid).unwrap(),
                meta: Meta::from([("server_version".to_string(), "16.4".to_string())]),
                files,
                seg_size: None,
            },
            BackupOptions {
                agent_id: Some(claim.as_bytes().to_vec()),
                hostname: Some(b"db1".to_vec()),
                tags,
                ..Default::default()
            },
            &|_| {},
        )
        .await
        .unwrap();
    hex32(&pending.commit(&mut writer).await.unwrap().snapshot_id)
}

struct Env {
    ts: TestServer,
    host: Host,
    repo: String,
}

async fn env(backend: &common::Backend, policy: Option<&str>, sysid: Option<&str>) -> Env {
    let ts = TestServer::start(backend).await;
    let api = ts.api().await;
    let repo = ts.create_local_repository("main").await;
    let host = enroll(&ts, &api, &repo, "db1").await;
    if let Some(spec) = policy {
        seed_policy(&ts, &repo, "pgp", &host, spec).await;
    }
    if let Some(id) = sysid {
        seed_facts(&ts, &host, &facts(vec![postgres(id, 5432, &["app"])])).await;
    }
    Env { ts, host, repo }
}

async fn connect(env: &Env) -> Fake {
    Fake::connect_with(&env.ts, &env.host, &[PG_CAPABILITY, PHYSICAL_CAPABILITY]).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn accepts_a_batch_of_the_physical_policy() {
    for backend in backends() {
        let env = env(&backend, Some(PHYSICAL_SCHEDULED), Some("7")).await;
        let pool = &env.ts.state().db.pool;
        let mut agent = connect(&env).await;

        send_created(&agent, "wal-1", "postgres-wal/7").await;
        assert!(job_exists(pool, "wal-1").await, "[{}]", backend.name());
        let row = sqlx::query(
            "SELECT source, source_ref, policy_id, policy_name, stdin_name, kind, state \
             FROM jobs WHERE id = 'wal-1'",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(row.get::<String, _>("source"), "wal");
        assert_eq!(row.get::<String, _>("source_ref"), "postgres-wal/7");
        assert_eq!(
            row.get::<Option<String>, _>("policy_id").as_deref(),
            Some("pgp")
        );
        assert_eq!(
            row.get::<Option<String>, _>("policy_name").as_deref(),
            Some("pgp")
        );
        assert_eq!(row.get::<Option<String>, _>("stdin_name"), None);
        assert_eq!(row.get::<String, _>("kind"), "backup");
        assert_eq!(row.get::<String, _>("state"), "running");

        let snapshot = upload_batch(&env.ts, &env.host.id, 7, 1, Vec::new()).await;
        send_finished(&agent, "wal-1", JobOutcome::Succeeded, &snapshot).await;
        assert_eq!(verdict(&mut agent, "wal-1").await, ("ack", String::new()));

        let linked = sqlx::query(
            "SELECT job_id, host_id, source_type, source_ref, tags_json, policy_name, stdin_name \
             FROM snapshots WHERE id = $1",
        )
        .bind(&snapshot)
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(
            linked.get::<Option<String>, _>("job_id").as_deref(),
            Some("wal-1")
        );
        assert_eq!(
            linked.get::<Option<String>, _>("host_id").as_deref(),
            Some(env.host.id.as_str())
        );
        assert_eq!(linked.get::<String, _>("source_type"), "postgres-wal");
        assert_eq!(linked.get::<String, _>("source_ref"), "postgres-wal/7");
        assert_eq!(linked.get::<String, _>("tags_json"), "[]");
        assert_eq!(linked.get::<Option<String>, _>("stdin_name"), None);

        let api = env.ts.api().await;
        let detail: serde_json::Value = api.get("/api/v1/jobs/wal-1").await.json().await.unwrap();
        assert_eq!(detail["source"], "wal", "{detail}");
        assert_eq!(detail["state"], "succeeded", "{detail}");
        drop(agent);
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refuses_with_a_code_and_writes_no_row() {
    for backend in backends() {
        let env = env(&backend, None, Some("7")).await;
        let pool = &env.ts.state().db.pool;
        let mut agent = connect(&env).await;

        send_created(&agent, "no-policy", "postgres-wal/7").await;
        assert_eq!(
            forget_reason(&mut agent, "no-policy").await,
            "wal_no_physical_policy"
        );
        let (code, at) = last_refusal(pool, &env.host.id, "7")
            .await
            .expect("recorded");
        assert_eq!(code, "wal_no_physical_policy", "[{}]", backend.name());
        assert!(at > 0);

        seed_policy(&env.ts, &env.repo, "pgp", &env.host, PHYSICAL_SCHEDULED).await;
        seed_policy(&env.ts, &env.repo, "pg-old", &env.host, PHYSICAL).await;
        send_created(&agent, "two-policies", "postgres-wal/7").await;
        assert_eq!(
            forget_reason(&mut agent, "two-policies").await,
            "wal_policy_conflict"
        );
        assert_eq!(
            last_refusal(pool, &env.host.id, "7").await.unwrap().0,
            "wal_policy_conflict"
        );
        sqlx::query("DELETE FROM policies WHERE id = 'pg-old'")
            .execute(pool)
            .await
            .unwrap();

        send_created(&agent, "stranger", "postgres-wal/99").await;
        assert_eq!(
            forget_reason(&mut agent, "stranger").await,
            "wal_unknown_cluster"
        );
        assert_eq!(
            last_refusal(pool, &env.host.id, "99").await.unwrap().0,
            "wal_unknown_cluster"
        );

        for (job, key) in [
            ("junk-1", "postgres-wal/abc"),
            ("junk-2", "postgres-wal/007"),
            ("junk-3", "postgres-wal"),
            ("junk-4", "postgres-wal/7/8"),
        ] {
            send_created(&agent, job, key).await;
            assert_eq!(forget_reason(&mut agent, job).await, "wal_bad_key", "{key}");
        }
        for job in [
            "no-policy",
            "two-policies",
            "stranger",
            "junk-1",
            "junk-2",
            "junk-3",
            "junk-4",
        ] {
            assert_eq!(rows(pool, job).await, 0, "{job} left a row");
        }

        send_created(&agent, "open-1", "postgres-wal/7").await;
        send_created(&agent, "open-2", "postgres-wal/7").await;
        assert!(job_exists(pool, "open-1").await);
        assert!(job_exists(pool, "open-2").await);
        send_created(&agent, "open-3", "postgres-wal/7").await;
        assert_eq!(
            forget_reason(&mut agent, "open-3").await,
            "wal_too_many_open"
        );
        assert_eq!(rows(pool, "open-3").await, 0);

        sqlx::query("UPDATE jobs SET state = 'succeeded', finished_at = $1 WHERE source = 'wal'")
            .bind(now_ms())
            .execute(pool)
            .await
            .unwrap();
        for n in 0..238 {
            insert_job(
                pool,
                &format!("old-{n}"),
                &env.host.id,
                "wal",
                "succeeded",
                now_ms(),
            )
            .await;
            sqlx::query("UPDATE jobs SET source_ref = 'postgres-wal/7' WHERE id = $1")
                .bind(format!("old-{n}"))
                .execute(pool)
                .await
                .unwrap();
        }
        send_created(&agent, "rate-1", "postgres-wal/7").await;
        assert_eq!(
            forget_reason(&mut agent, "rate-1").await,
            "wal_rate_limited"
        );
        assert_eq!(
            last_refusal(pool, &env.host.id, "7").await.unwrap().0,
            "wal_rate_limited"
        );
        assert_eq!(rows(pool, "rate-1").await, 0);
        drop(agent);
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_disabled_policy_and_a_cluster_known_by_the_catalog_are_enough() {
    for backend in backends() {
        let env = env(&backend, Some(PHYSICAL), None).await;
        let pool = &env.ts.state().db.pool;
        let mut agent = connect(&env).await;

        send_created(&agent, "before", "postgres-wal/9").await;
        assert_eq!(
            forget_reason(&mut agent, "before").await,
            "wal_unknown_cluster"
        );

        seed_facts(
            &env.ts,
            &env.host,
            &facts(vec![postgres("9", 5432, &["app"])]),
        )
        .await;
        send_created(&agent, "first", "postgres-wal/9").await;
        assert!(job_exists(pool, "first").await, "[{}]", backend.name());
        assert_eq!(
            text(pool, "SELECT policy_name FROM jobs WHERE id = $1", "first")
                .await
                .as_deref(),
            Some("pgp"),
            "the policy has no schedule and still takes the archive"
        );
        let snapshot = upload_batch(&env.ts, &env.host.id, 9, 1, Vec::new()).await;
        send_finished(&agent, "first", JobOutcome::Succeeded, &snapshot).await;
        assert_eq!(verdict(&mut agent, "first").await.0, "ack");

        sqlx::query("UPDATE agents SET sources_json = NULL WHERE id = $1")
            .bind(&env.host.id)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM discovered_sources")
            .execute(pool)
            .await
            .unwrap();
        send_created(&agent, "after", "postgres-wal/9").await;
        assert!(job_exists(pool, "after").await, "[{}]", backend.name());
        send_created(&agent, "other", "postgres-wal/10").await;
        assert_eq!(
            forget_reason(&mut agent, "other").await,
            "wal_unknown_cluster"
        );
        drop(agent);
        env.ts.stop().await;
    }
}

async fn open_cli_jobs(pool: &AnyPool) -> i64 {
    sqlx::query(
        "SELECT COUNT(*) FROM jobs WHERE source = 'cli' AND state IN ('queued', 'assigned', 'running')",
    )
    .fetch_one(pool)
    .await
    .unwrap()
    .try_get(0)
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cli_jobs_and_wal_jobs_do_not_count_against_each_other() {
    for backend in backends() {
        let env = env(&backend, Some(PHYSICAL_SCHEDULED), Some("7")).await;
        let pool = &env.ts.state().db.pool;
        let agent = connect(&env).await;
        let api = env.ts.api().await;
        let online = wait_until(Duration::from_secs(10), || async {
            api.hosts().await.iter().any(|h| h["status"] == "online")
        })
        .await;
        assert!(online);
        tokio::time::sleep(Duration::from_millis(500)).await;

        for n in 0..8 {
            insert_job(
                pool,
                &format!("cli-{n}"),
                &env.host.id,
                "cli",
                "running",
                now_ms(),
            )
            .await;
        }
        assert_eq!(open_cli_jobs(pool).await, 8);
        send_created(&agent, "wal-1", "postgres-wal/7").await;
        send_created(&agent, "wal-2", "postgres-wal/7").await;
        assert!(job_exists(pool, "wal-1").await, "[{}]", backend.name());
        assert!(job_exists(pool, "wal-2").await);

        sqlx::query("UPDATE jobs SET state = 'succeeded' WHERE source = 'cli'")
            .execute(pool)
            .await
            .unwrap();
        agent
            .send(AgentBody::JobCreated(JobCreated {
                job_id: "cli-new".into(),
                spec: Some(JobSpec {
                    stdin_name: "app.dump".into(),
                    ..Default::default()
                }),
                created_at_ms: now_ms(),
                ..Default::default()
            }))
            .await;
        assert!(
            job_exists(pool, "cli-new").await,
            "two open WAL jobs do not count"
        );
        drop(agent);
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn finished_wal_jobs_on_reconnect_are_taken_and_not_counted_open() {
    for backend in backends() {
        let env = env(&backend, Some(PHYSICAL_SCHEDULED), Some("7")).await;
        let pool = &env.ts.state().db.pool;
        let jobs = ["done-1", "done-2", "done-3"];
        let reports = jobs
            .iter()
            .map(|job| {
                let mut r = report(job, JobReportState::Finished);
                r.created = Some(created(job, "postgres-wal/7"));
                r.finished = Some(finished(job, JobOutcome::Failed, ""));
                r
            })
            .collect();
        let agent = Fake::connect(&env.ts, &env.host, reports).await;
        for job in jobs {
            assert!(job_exists(pool, job).await, "{job} [{}]", backend.name());
            assert_eq!(
                text(pool, "SELECT source FROM jobs WHERE id = $1", job)
                    .await
                    .as_deref(),
                Some("wal")
            );
        }
        drop(agent);
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn renaming_or_deleting_the_policy_in_flight_keeps_the_link() {
    for backend in backends() {
        let env = env(&backend, Some(PHYSICAL_SCHEDULED), Some("7")).await;
        let pool = &env.ts.state().db.pool;
        let mut agent = connect(&env).await;

        send_created(&agent, "wal-1", "postgres-wal/7").await;
        assert!(job_exists(pool, "wal-1").await);
        sqlx::query("UPDATE policies SET name = 'renamed' WHERE id = 'pgp'")
            .execute(pool)
            .await
            .unwrap();
        let first = upload_batch(&env.ts, &env.host.id, 7, 1, Vec::new()).await;
        send_finished(&agent, "wal-1", JobOutcome::Succeeded, &first).await;
        assert_eq!(verdict(&mut agent, "wal-1").await, ("ack", String::new()));
        assert_eq!(
            text(pool, "SELECT job_id FROM snapshots WHERE id = $1", &first)
                .await
                .as_deref(),
            Some("wal-1")
        );

        send_created(&agent, "wal-2", "postgres-wal/7").await;
        assert!(job_exists(pool, "wal-2").await);
        sqlx::query("DELETE FROM policies WHERE id = 'pgp'")
            .execute(pool)
            .await
            .unwrap();
        let second = upload_batch(&env.ts, &env.host.id, 7, 3, Vec::new()).await;
        send_finished(&agent, "wal-2", JobOutcome::Succeeded, &second).await;
        assert_eq!(
            verdict(&mut agent, "wal-2").await,
            ("ack", String::new()),
            "[{}]",
            backend.name()
        );
        assert_eq!(
            text(pool, "SELECT state FROM jobs WHERE id = $1", "wal-2")
                .await
                .as_deref(),
            Some("succeeded")
        );
        assert_eq!(
            text(pool, "SELECT job_id FROM snapshots WHERE id = $1", &second)
                .await
                .as_deref(),
            Some("wal-2")
        );
        drop(agent);
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_the_catalog_did_not_link_is_forgotten_not_acked() {
    for backend in backends() {
        let env = env(&backend, Some(PHYSICAL_SCHEDULED), Some("7")).await;
        let pool = &env.ts.state().db.pool;
        let mut agent = connect(&env).await;

        send_created(&agent, "wal-1", "postgres-wal/7").await;
        assert!(job_exists(pool, "wal-1").await);
        let tagged = upload_batch(&env.ts, &env.host.id, 7, 1, vec!["policy=other".into()]).await;
        send_finished(&agent, "wal-1", JobOutcome::Succeeded, &tagged).await;
        assert_eq!(
            verdict(&mut agent, "wal-1").await,
            ("forget", "wal_not_linked".to_string()),
            "[{}]",
            backend.name()
        );
        assert_eq!(
            last_refusal(pool, &env.host.id, "7").await.unwrap().0,
            "wal_not_linked",
            "[{}] a batch the catalog did not link is the last refusal",
            backend.name()
        );
        assert_eq!(
            text(pool, "SELECT state FROM jobs WHERE id = $1", "wal-1")
                .await
                .as_deref(),
            Some("failed")
        );
        assert_eq!(
            text(pool, "SELECT job_id FROM snapshots WHERE id = $1", &tagged).await,
            None
        );
        send_finished(&agent, "wal-1", JobOutcome::Succeeded, &tagged).await;
        assert_eq!(verdict(&mut agent, "wal-1").await.1, "wal_not_linked");

        send_created(&agent, "wal-2", "postgres-wal/7").await;
        assert!(job_exists(pool, "wal-2").await);
        let foreign = upload_batch(&env.ts, "another-host", 7, 3, Vec::new()).await;
        send_finished(&agent, "wal-2", JobOutcome::Succeeded, &foreign).await;
        assert_eq!(verdict(&mut agent, "wal-2").await.1, "wal_not_linked");

        send_created(&agent, "wal-3", "postgres-wal/7").await;
        assert!(job_exists(pool, "wal-3").await);
        send_finished(&agent, "wal-3", JobOutcome::Succeeded, &"ab".repeat(32)).await;
        assert_eq!(verdict(&mut agent, "wal-3").await.1, "wal_not_linked");

        send_created(&agent, "wal-4", "postgres-wal/7").await;
        assert!(job_exists(pool, "wal-4").await);
        send_finished(&agent, "wal-4", JobOutcome::Failed, "").await;
        assert_eq!(verdict(&mut agent, "wal-4").await.1, "wal_not_linked");
        drop(agent);
        env.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_finished_job_without_a_row_is_forgotten_not_acked() {
    for backend in backends() {
        let env = env(&backend, Some(PHYSICAL_SCHEDULED), Some("7")).await;
        let pool = &env.ts.state().db.pool;
        let mut agent = connect(&env).await;

        let snapshot = upload_batch(&env.ts, &env.host.id, 7, 1, Vec::new()).await;
        send_finished(&agent, "wal-orphan", JobOutcome::Succeeded, &snapshot).await;
        assert_eq!(
            forget_reason(&mut agent, "wal-orphan").await,
            "wal_not_linked",
            "[{}] a job without a row must not let the agent drop its files",
            backend.name()
        );

        let other = enroll(&env.ts, &env.ts.api().await, &env.repo, "db2").await;
        insert_job(pool, "wal-foreign", &other.id, "wal", "running", now_ms()).await;
        send_finished(&agent, "wal-foreign", JobOutcome::Succeeded, &snapshot).await;
        assert_eq!(
            forget_reason(&mut agent, "wal-foreign").await,
            "wal_not_linked",
            "[{}] a row of another host is no row of this one",
            backend.name()
        );

        send_created(&agent, "wal-1", "postgres-wal/7").await;
        assert!(job_exists(pool, "wal-1").await);
        let linked = upload_batch(&env.ts, &env.host.id, 7, 3, Vec::new()).await;
        send_finished(&agent, "wal-1", JobOutcome::Succeeded, &linked).await;
        assert_eq!(verdict(&mut agent, "wal-1").await, ("ack", String::new()));
        drop(agent);
        env.ts.stop().await;
    }
}
