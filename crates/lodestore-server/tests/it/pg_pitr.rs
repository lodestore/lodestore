//! A point-in-time restore of a PostgreSQL cluster as the API takes it: the target is checked
//! against the facts the server read, and only an accepted one leaves a job and the list of files
//! it restores from.

use crate::common::fake_agent::{Fake, finished, insert_job, is_assign};
use crate::common::{Api, Backend, backends, bearer_client, wait_until};
use crate::guest_restore::{enroll, set_capabilities};
use crate::pg_window::{
    Pg, SEG, SYSID, T0, base_facts, snapshot_row, start_in, wal_facts, wal_file,
};

use lodestore_format::pg_physical::{HistoryEntry, Lsn, backup_file_name, walfile_name};
use lodestore_format::repo::Repository;
use lodestore_format::snapshot::snapshot_object_key;
use lodestore_format::store::LocalFsStore;
use lodestore_format::writer::Writer;
use lodestore_format::{index::hex32, index::parse_hex32, pb};
use lodestore_policy::{BackupPolicy, parse_yaml};
use lodestore_proto::agent::v1::agent_message::Body as AgentBody;
use lodestore_proto::agent::v1::restore_spec::Target;
use lodestore_proto::agent::v1::{
    JobAccepted, JobFinished, JobOutcome, JobPhase, JobPhaseKind, JobRejected, PgPitrAction,
    PgPitrResult, PgPitrState, PgPitrTarget, PgPitrTargetKind, RestoreSpec, RestoreStats,
};
use lodestore_server::catalog::pg_chain::{
    self, BackupRow, BaseFacts, Derived, HistoryRow, WalFacts, WalFile,
};
use lodestore_server::catalog::retention::{ForgetOutcome, forget_snapshot, run_for_pair};
use lodestore_server::db::now_ms;
use lodestore_server::grpc::dispatch::janitor_once;
use lodestore_server::grpc::dispatch::messages::interrupt;
use lodestore_server::maintenance::attest::verify::repo_locks;
use prost::Message;
use serde_json::{Value, json};
use sqlx::Row;
use std::time::Duration;

const PASSWORD: &[u8] = b"test-password";
const URL: &str = "/api/v1/restores/postgres-pitr";
const CAPS: &str = r#"["restore_v1","restore_roots_v1","pg_pitr_v1"]"#;
const ROOT: &str = "/var/lib/lodestore-pitr";
/// The `.backup` file of the base of [`stream`].
const END: (u64, u64) = (3 * SEG + 0x28, 3 * SEG + 0x228);
/// What a refusal says to do when the archive is not read for long.
const WAY_OUT: &str = "name the timeline (target.timeline in the API) and ask for a WAL position or \
                       a time";

/// The manifest of a base backup, in the repository `main`; returns its snapshot id.
async fn cluster_manifest(pg: &Pg) -> String {
    let store = LocalFsStore::new(pg.ts.local_repo_root("main"));
    let repo = Repository::open(&store, PASSWORD).await.unwrap();
    let keys = repo.read_keys().write_keys(repo.config_hash());
    let mut writer = Writer::new(&store, keys, repo.config()).await.unwrap();
    let source = pb::Source {
        key: format!("postgres-cluster/{SYSID}"),
        meta: vec![pb::SourceMeta {
            key: "server_version".into(),
            value: "16.4".into(),
        }],
    };
    let id = writer
        .commit_snapshot_raw_with([7u8; 32], vec![b"/".to_vec()], Some(source))
        .await
        .unwrap();
    hex32(&id)
}

/// A base of `db1` that starts in segment `segno`, with a manifest the server can open.
pub(crate) async fn cluster_base(pg: &Pg, segno: u64, tli: u32) -> String {
    let id = cluster_manifest(pg).await;
    let source = format!("postgres-cluster/{SYSID}");
    snapshot_row(&pg.ts, &pg.repo, &pg.host.id, &id, &source, T0).await;
    base_facts(
        &pg.ts,
        &pg.repo,
        &pg.host.id,
        (SYSID, &id),
        (start_in(segno), tli, true),
    )
    .await;
    id
}

async fn set_pitr_roots(pg: &Pg, host: &str, roots: Value) {
    sqlx::query("UPDATE agents SET facts_json = $1 WHERE id = $2")
        .bind(json!({ "restore": { "pitr_roots": roots } }).to_string())
        .bind(host)
        .execute(&pg.ts.state().db.pool)
        .await
        .unwrap();
}

struct Env {
    pg: Pg,
    api: Api,
}

/// Host `db1` that can restore clusters.
async fn env(backend: &Backend) -> Env {
    let pg = Pg::start(backend).await;
    let api = pg.ts.api().await;
    set_capabilities(&pg.ts, &pg.host, CAPS).await;
    set_pitr_roots(&pg, &pg.host.id, json!([ROOT])).await;
    Env { pg, api }
}

/// The base at segment 3 and the WAL of segments 3 to 10 in three batches, the newest first so
/// that the order of the snapshot ids is not the order of the WAL.
struct Stream {
    base: String,
    last: String,
    middle: String,
    first: String,
}

async fn stream(env: &mut Env) -> Stream {
    let base = cluster_base(&env.pg, 3, 1).await;
    let last = env.pg.wal(1, &[9, 10], &[]).await;
    let middle = env.pg.wal(1, &[6, 7, 8], &[]).await;
    let first = env.pg.wal(1, &[3, 4, 5], &[END]).await;
    Stream {
        base,
        last,
        middle,
        first,
    }
}

impl Env {
    fn body(&self, target: Value) -> Value {
        json!({
            "host_id": self.pg.host.id,
            "sysid": SYSID.to_string(),
            "target": target,
        })
    }

    async fn post(&self, body: &Value) -> (u16, Value) {
        let response = self.api.post(URL, body).await;
        let status = response.status().as_u16();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    /// The refusal of `body`, which leaves no job and no plan.
    async fn refused(&self, body: &Value, status: u16, code: &str) -> Value {
        let before = self.rows().await;
        let (got, response) = self.post(body).await;
        assert_eq!(got, status, "{body} {response}");
        assert_eq!(response["code"], code, "{body} {response}");
        assert_eq!(self.rows().await, before, "{body}");
        response
    }

    /// The message of the refusal of `target`.
    async fn message(&self, target: Value, code: &str) -> String {
        let response = self.refused(&self.body(target), 422, code).await;
        response["message"].as_str().unwrap().to_owned()
    }

    async fn target(&self, job: &str) -> PgPitrTarget {
        match self.spec(job).await.target {
            Some(Target::Postgres(target)) => target,
            other => panic!("not a cluster target: {other:?}"),
        }
    }

    /// A verification of the snapshot that found it failing.
    async fn fail_check(&self, snapshot: &str) {
        sqlx::query(
            "INSERT INTO jobs (id, host_id, source, state, spec, queued_at, kind, snapshot_id, \
             verify_state) VALUES ($1, $2, 'wal', 'succeeded', $3, 0, 'backup', $4, 'failed')",
        )
        .bind(format!("check-{snapshot}"))
        .bind(&self.pg.host.id)
        .bind(Vec::<u8>::new())
        .bind(snapshot)
        .execute(&self.pg.ts.state().db.pool)
        .await
        .unwrap();
    }

    async fn pass_check(&self, snapshot: &str) {
        sqlx::query("DELETE FROM jobs WHERE id = $1")
            .bind(format!("check-{snapshot}"))
            .execute(&self.pg.ts.state().db.pool)
            .await
            .unwrap();
    }

    async fn quarantine(&self, snapshot: &str) {
        sqlx::query(
            "INSERT INTO gc_quarantine (repository_id, snapshot_id, object_key, reason, \
             confirmable, detected_at) VALUES ($1, $2, 'k', 'test', 0, 0)",
        )
        .bind(&self.pg.repo)
        .bind(snapshot)
        .execute(&self.pg.ts.state().db.pool)
        .await
        .unwrap();
    }

    async fn accepted(&self, target: Value) -> String {
        let (status, body) = self.post(&self.body(target)).await;
        assert_eq!(status, 201, "{body}");
        body["job_id"].as_str().unwrap().to_owned()
    }

    /// `(jobs, plans)` in the catalog.
    async fn rows(&self) -> (i64, i64) {
        let count = async |sql: &'static str| -> i64 {
            sqlx::query(sql)
                .fetch_one(&self.pg.ts.state().db.pool)
                .await
                .unwrap()
                .get("n")
        };
        (
            count("SELECT COUNT(*) AS n FROM jobs WHERE kind = 'restore'").await,
            count("SELECT COUNT(*) AS n FROM pg_pitr_plans").await,
        )
    }

    async fn spec(&self, job: &str) -> RestoreSpec {
        let raw: Vec<u8> = sqlx::query("SELECT spec FROM jobs WHERE id = $1")
            .bind(job)
            .fetch_one(&self.pg.ts.state().db.pool)
            .await
            .unwrap()
            .get("spec");
        RestoreSpec::decode(raw.as_slice()).unwrap()
    }

    async fn plan(&self, job: &str) -> Value {
        let json: String = sqlx::query("SELECT plan_json FROM pg_pitr_plans WHERE job_id = $1")
            .bind(job)
            .fetch_one(&self.pg.ts.state().db.pool)
            .await
            .unwrap()
            .get("plan_json");
        serde_json::from_str(&json).unwrap()
    }

    /// `restore.pitr` of the job.
    async fn info(&self, job: &str) -> Value {
        let detail: Value = self
            .api
            .get(&format!("/api/v1/jobs/{job}"))
            .await
            .json()
            .await
            .unwrap();
        detail["restore"]["pitr"].clone()
    }

    async fn drop_facts(&self, snapshot: &str) {
        let mut tx = self.pg.ts.state().db.pool.begin().await.unwrap();
        pg_chain::drop_facts(&mut tx, &self.pg.repo, snapshot)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
}

fn names(tli: u32, segs: &[u64]) -> Vec<String> {
    segs.iter().map(|&s| walfile_name(tli, s, SEG)).collect()
}

fn lsn(value: u64) -> String {
    Lsn(value).to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_an_lsn_target_queues_a_job_with_its_plan() {
    for backend in backends() {
        let name = backend.name();
        let mut env = env(&backend).await;
        let s = stream(&mut env).await;
        let target = lsn(7 * SEG + 0x100);

        let job = env.accepted(json!({ "kind": "lsn", "lsn": target })).await;

        assert_eq!(env.rows().await, (1, 1), "[{name}]");
        let row = sqlx::query("SELECT state, kind, host_id FROM jobs WHERE id = $1")
            .bind(&job)
            .fetch_one(&env.pg.ts.state().db.pool)
            .await
            .unwrap();
        assert_eq!(row.get::<String, _>("state"), "queued", "[{name}]");
        assert_eq!(row.get::<String, _>("kind"), "restore", "[{name}]");
        assert_eq!(row.get::<String, _>("host_id"), env.pg.host.id);

        let directory = format!("{ROOT}/{}", &job[job.len() - 12..]);
        let spec = env.spec(&job).await;
        assert_eq!(spec.snapshot_id, s.base, "[{name}]");
        assert!(spec.destination.is_empty() && !spec.in_place, "[{name}]");
        let Some(Target::Postgres(pitr)) = spec.target else {
            panic!("[{name}] not a cluster target: {:?}", spec.target);
        };
        assert_eq!(pitr.system_identifier, SYSID.to_string());
        assert_eq!(pitr.major, 16, "[{name}]");
        assert_eq!(pitr.timeline, 1, "[{name}]");
        assert_eq!(pitr.kind, PgPitrTargetKind::Lsn as i32, "[{name}]");
        assert_eq!(pitr.lsn, target, "[{name}]");
        assert!(pitr.time.is_empty() && pitr.name.is_empty(), "[{name}]");
        assert_eq!(pitr.stop_lsn, lsn(END.1), "[{name}]");
        assert_eq!(pitr.min_end_lsn, target, "[{name}]");
        assert_eq!(pitr.action, PgPitrAction::Pause as i32, "[{name}]");
        assert_eq!(pitr.directory, directory, "[{name}]");
        assert_eq!(pitr.port, 0, "[{name}]");
        assert_eq!(pitr.wal_bytes, 8 * SEG, "[{name}]");
        let manifest = pb::Snapshot::decode(pitr.manifest.as_slice()).unwrap();
        assert_eq!(
            manifest.source.unwrap().key,
            format!("postgres-cluster/{SYSID}"),
            "[{name}]"
        );
        assert!(manifest.root_tree.is_empty(), "[{name}]");

        assert_eq!(
            env.plan(&job).await,
            json!({
                "path": [1],
                "wal": [
                    { "snapshot": s.first, "files": names(1, &[3, 4, 5]) },
                    { "snapshot": s.middle, "files": names(1, &[6, 7, 8]) },
                    { "snapshot": s.last, "files": names(1, &[9, 10]) },
                ],
            }),
            "[{name}]"
        );

        let info = env.info(&job).await;
        assert_eq!(info["sysid"], SYSID.to_string(), "[{name}] {info}");
        assert_eq!(info["target_kind"], "lsn");
        assert_eq!(info["target_value"], target);
        assert_eq!(info["timeline"], 1);
        assert_eq!(info["action"], "pause");
        assert_eq!(info["directory"], directory);
        assert_eq!(info["port"], 0);
        assert_eq!(info["end_lsn"], lsn(11 * SEG), "[{name}]");
        assert_eq!(info["end_time"], "2026-06-01T12:10:00Z", "[{name}]");
        assert_eq!(info["base_time"], "2026-06-01T12:00:00Z", "[{name}]");
        assert_eq!(info["files"], 8);
        assert_eq!(info["wal_bytes"], 8 * SEG);
        assert_eq!(info["accepted_gap"], Value::Null);
        assert_eq!(info["other_hosts"], json!([]));
        assert_eq!(info["source_port"], Value::Null);

        // two requests at once are two jobs with folders of their own
        let target = env.body(json!({ "kind": "lsn", "lsn": lsn(7 * SEG) }));
        let (a, b) = tokio::join!(env.post(&target), env.post(&target));
        assert_eq!((a.0, b.0), (201, 201), "[{name}] {} {}", a.1, b.1);
        let folder = async |response: &Value| {
            let spec = env.spec(response["job_id"].as_str().unwrap()).await;
            match spec.target {
                Some(Target::Postgres(pitr)) => pitr.directory,
                other => panic!("[{name}] {other:?}"),
            }
        };
        assert_ne!(folder(&a.1).await, folder(&b.1).await, "[{name}]");

        env.pg.window().await;
        let summary: String = sqlx::query("SELECT summary_json FROM pg_windows")
            .fetch_one(&env.pg.ts.state().db.pool)
            .await
            .unwrap()
            .get("summary_json");
        assert!(!summary.contains("batches"), "[{name}] {summary}");

        sqlx::query("DELETE FROM jobs WHERE id = $1")
            .bind(&job)
            .execute(&env.pg.ts.state().db.pool)
            .await
            .unwrap();
        assert_eq!(
            env.rows().await,
            (2, 2),
            "[{name}] the plan goes with the job"
        );
        env.pg.ts.stop().await;
    }
}

/// Bases at segments 3 and 7 of a source whose clock is ahead of the server's: the second backup
/// ended at minute 7 of its clock, and the batch with its end was verified at 5:30 of the server's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_a_base_that_ended_after_the_moment_is_not_taken() {
    for backend in backends() {
        let name = backend.name();
        let env = env(&backend).await;
        let first = cluster_base(&env.pg, 3, 1).await;
        let second = cluster_base(&env.pg, 7, 1).await;
        let minute = |n: u64| T0 + i64::try_from(n).unwrap() * 60_000;
        for (id, segs, verified_at) in [
            ("c1".repeat(32), 3..=8, T0 + 330_000),
            ("c2".repeat(32), 9..=10, T0 + 86_400_000),
        ] {
            let source = format!("postgres-wal/{SYSID}");
            snapshot_row(&env.pg.ts, &env.pg.repo, &env.pg.host.id, &id, &source, T0).await;
            let backups = [3, 7]
                .into_iter()
                .filter(|segno| segs.contains(segno))
                .map(|segno| BackupRow {
                    name: backup_file_name(1, Lsn(start_in(segno)), SEG),
                    digest: [segno as u8; 32],
                    start_lsn: Lsn(start_in(segno)),
                    start_tli: 1,
                    stop_lsn: Lsn(start_in(segno) + 0x200),
                    stop_tli: 1,
                    stop_time_ms: Some(minute(segno)),
                })
                .collect();
            let files = segs
                .map(|segno| WalFile {
                    mtime_ms: Some(minute(segno)),
                    ..wal_file(&walfile_name(1, segno, SEG), [segno as u8; 32])
                })
                .collect();
            let derived = Derived::Wal(WalFacts {
                sysid: SYSID,
                files,
                histories: Vec::new(),
                backups,
            });
            let state = env.pg.ts.state();
            pg_chain::store_facts(
                state,
                &env.pg.repo,
                &env.pg.host.id,
                &id,
                verified_at,
                &derived,
            )
            .await
            .unwrap();
        }

        for (time, base) in [
            ("2026-06-01T12:06:40Z", &first),
            ("2026-06-01T12:07:01Z", &second),
        ] {
            let job = env.accepted(json!({ "kind": "time", "time": time })).await;
            assert_eq!(env.spec(&job).await.snapshot_id, *base, "[{name}] {time}");
        }
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_unread_snapshots_refuse_what_needs_the_end_of_the_archive() {
    for backend in backends() {
        let name = backend.name();
        let mut env = env(&backend).await;
        let s = stream(&mut env).await;
        let inside = lsn(5 * SEG);
        let time = "2026-06-01T12:05:00Z";
        let need_the_end = [
            json!({ "kind": "latest" }),
            json!({ "kind": "immediate" }),
            json!({ "kind": "name", "name": "before_upgrade" }),
            json!({ "kind": "latest", "timeline": 1 }),
            json!({ "kind": "immediate", "timeline": 1 }),
            json!({ "kind": "name", "name": "before_upgrade", "timeline": 1 }),
            json!({ "kind": "lsn", "lsn": inside }),
            json!({ "kind": "time", "time": time }),
        ];
        let refused = async |env: &Env, targets: &[Value], count: &str| {
            let before = env.rows().await;
            for target in targets {
                let (status, body) = env.post(&env.body(target.clone())).await;
                assert_eq!(status, 422, "[{name}] {target} {body}");
                assert_eq!(body["code"], "pitr_archive_not_read", "[{name}] {target}");
                let message = body["message"].as_str().unwrap();
                assert!(message.contains(count), "[{name}] {message}");
                assert!(message.contains(WAY_OUT), "[{name}] {message}");
            }
            assert_eq!(env.rows().await, before, "[{name}]");
        };

        env.drop_facts(&s.last).await;
        refused(&env, &need_the_end, "read 1 snapshot ").await;
        env.accepted(json!({ "kind": "lsn", "lsn": inside, "timeline": 1 }))
            .await;
        env.accepted(json!({ "kind": "time", "time": time, "timeline": 1 }))
            .await;
        let (repo, host) = (env.pg.repo.clone(), env.pg.host.id.clone());
        wal_facts(&env.pg.ts, &repo, &host, (SYSID, &s.last), 1, &[9, 10], &[]).await;
        let job = env.accepted(json!({ "kind": "latest" })).await;
        assert_eq!(env.info(&job).await["end_lsn"], lsn(11 * SEG), "[{name}]");

        // nothing of another host or cluster, and nothing unsigned, holds a restore back
        let other = enroll(&env.pg.ts, &env.api, &repo, "db2").await;
        let wal = format!("postgres-wal/{SYSID}");
        for (n, host, source) in [
            (1, &other.id, wal.as_str()),
            (2, &host, "postgres-wal/8"),
            (3, &host, wal.as_str()),
        ] {
            let id = format!("{n:064x}");
            snapshot_row(&env.pg.ts, &repo, host, &id, source, T0).await;
        }
        sqlx::query("UPDATE snapshots SET verified_at = NULL, verified_by = NULL WHERE id = $1")
            .bind(format!("{:064x}", 3))
            .execute(&env.pg.ts.state().db.pool)
            .await
            .unwrap();
        env.accepted(json!({ "kind": "latest" })).await;

        // only the newest base is unread
        let newer = cluster_base(&env.pg, 7, 1).await;
        env.drop_facts(&newer).await;
        refused(&env, &need_the_end[..1], "read 1 snapshot ").await;
        base_facts(
            &env.pg.ts,
            &repo,
            &host,
            (SYSID, &newer),
            (start_in(7), 1, true),
        )
        .await;

        // the whole of a timeline is unread
        let history = env.pg.history(2, (1, 10 * SEG + 0x100)).await;
        let a = env.pg.wal(2, &[10, 11], &[]).await;
        let b = env.pg.wal(2, &[12], &[]).await;
        for id in [&history, &a, &b] {
            env.drop_facts(id).await;
        }
        refused(&env, &need_the_end[..1], "read 3 snapshots ").await;
        env.accepted(json!({ "kind": "lsn", "lsn": inside, "timeline": 1 }))
            .await;
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_batches_long_in_the_check_refuse_what_needs_the_end_of_the_archive() {
    for backend in backends() {
        let name = backend.name();
        let mut env = env(&backend).await;
        stream(&mut env).await;
        let (repo, host) = (env.pg.repo.clone(), env.pg.host.id.clone());
        let pool = env.pg.ts.state().db.pool.clone();
        let wal = format!("postgres-wal/{SYSID}");
        // the agent's clock is an hour ahead: only the time of the server counts
        let batch = async |n: u32, source: &str, minutes: i64, state: &str, listed: bool| {
            let id = format!("{n:064x}");
            let at = now_ms() - minutes * 60_000;
            if listed {
                snapshot_row(&env.pg.ts, &repo, &host, &id, source, T0).await;
                sqlx::query(
                    "UPDATE snapshots SET received_at = $1, verified_at = NULL, \
                     verified_by = NULL WHERE id = $2",
                )
                .bind(at)
                .bind(&id)
                .execute(&pool)
                .await
                .unwrap();
            }
            sqlx::query(
                "INSERT INTO jobs (id, host_id, source, source_ref, state, spec, queued_at, \
                 finished_at, kind, snapshot_id, verify_state, verify_next_at) \
                 VALUES ($1, $2, 'wal', $3, 'succeeded', $4, $5, $6, 'backup', $7, $8, $6)",
            )
            .bind(format!("batch-{n}"))
            .bind(&host)
            .bind(source)
            .bind(Vec::<u8>::new())
            .bind(at)
            .bind(now_ms() + 3_600_000)
            .bind(&id)
            .bind(state)
            .execute(&pool)
            .await
            .unwrap();
        };
        let verified = async |n: u32| {
            sqlx::query("UPDATE jobs SET verify_state = 'verified' WHERE id = $1")
                .bind(format!("batch-{n}"))
                .execute(&pool)
                .await
                .unwrap();
        };
        let latest = json!({ "kind": "latest" });

        batch(1, &wal, 9, "pending", true).await;
        batch(2, "postgres-wal/8", 60, "pending", true).await;
        batch(3, &wal, 60, "verified", true).await;
        env.accepted(latest.clone()).await;

        for (n, state, listed, minutes, waited) in [
            (4, "running", true, 11, "for 11 minutes"),
            (5, "pending", false, 3 * 24 * 60 + 5, "for 3 days"),
        ] {
            batch(n, &wal, minutes, state, listed).await;
            for target in [
                latest.clone(),
                json!({ "kind": "latest", "timeline": 1 }),
                json!({ "kind": "immediate" }),
                json!({ "kind": "name", "name": "before_upgrade", "timeline": 1 }),
                json!({ "kind": "time", "time": "2026-06-01T12:05:00Z" }),
            ] {
                let message = env.message(target, "pitr_archive_not_read").await;
                for part in ["2 WAL batches", waited, WAY_OUT] {
                    assert!(message.contains(part), "[{name}] {part}: {message}");
                }
            }
            for target in [
                json!({ "kind": "lsn", "lsn": lsn(5 * SEG), "timeline": 1 }),
                json!({ "kind": "time", "time": "2026-06-01T12:05:00Z", "timeline": 1 }),
                json!({ "kind": "immediate", "timeline": 1 }),
            ] {
                env.accepted(target).await;
            }
            verified(n).await;
            env.accepted(latest.clone()).await;
        }
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_names_the_other_hosts_of_the_cluster() {
    for backend in backends() {
        let name = backend.name();
        let mut env = env(&backend).await;
        stream(&mut env).await;
        let repo = env.pg.repo.clone();
        let twin = enroll(&env.pg.ts, &env.api, &repo, "db2").await;
        let apart = enroll(&env.pg.ts, &env.api, &repo, "db3").await;
        let second = env.pg.ts.create_local_repository("second").await;
        let far = enroll(&env.pg.ts, &env.api, &second, "db4").await;
        let id = |n: u32| format!("{n:064x}");
        wal_facts(&env.pg.ts, &repo, &apart.id, (8, &id(1)), 1, &[3], &[]).await;
        wal_facts(&env.pg.ts, &second, &far.id, (SYSID, &id(2)), 1, &[3], &[]).await;
        assert_eq!(env.pg.window().await["other_hosts"], json!([]), "[{name}]");

        wal_facts(&env.pg.ts, &repo, &twin.id, (SYSID, &id(3)), 1, &[3], &[]).await;

        let others = json!([{ "id": twin.id, "name": "db2" }]);
        assert_eq!(env.pg.window().await["other_hosts"], others, "[{name}]");
        let job = env.accepted(json!({ "kind": "latest" })).await;
        assert_eq!(env.info(&job).await["other_hosts"], others, "[{name}]");
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_a_revoked_source_restores_onto_another_host() {
    for backend in backends() {
        let name = backend.name();
        let mut env = env(&backend).await;
        stream(&mut env).await;
        let spare = enroll(&env.pg.ts, &env.api, &env.pg.repo, "spare").await;
        set_capabilities(&env.pg.ts, &spare, CAPS).await;
        set_pitr_roots(&env.pg, &spare.id, json!([ROOT])).await;
        let listed = json!({ "truncated": false, "proxmox": null, "servers": [{
            "kind": "postgres", "server_id": SYSID.to_string(), "port": 5433,
            "version": "16", "unreachable": false, "databases": null,
        }] });
        sqlx::query("UPDATE agents SET sources_json = $1 WHERE id = $2")
            .bind(listed.to_string())
            .bind(&env.pg.host.id)
            .execute(&env.pg.ts.state().db.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE agents SET status = 'revoked', capabilities_json = NULL WHERE id = $1")
            .bind(&env.pg.host.id)
            .execute(&env.pg.ts.state().db.pool)
            .await
            .unwrap();

        let mut body = env.body(json!({ "kind": "latest" }));
        let (status, refused) = env.post(&body).await;
        assert_eq!(status, 404, "[{name}] {refused}");
        assert_eq!(env.rows().await, (0, 0), "[{name}]");

        body["target_host_id"] = json!(spare.id);
        let (status, accepted) = env.post(&body).await;
        assert_eq!(status, 201, "[{name}] {accepted}");
        let host: String = sqlx::query("SELECT host_id FROM jobs WHERE id = $1")
            .bind(accepted["job_id"].as_str().unwrap())
            .fetch_one(&env.pg.ts.state().db.pool)
            .await
            .unwrap()
            .get("host_id");
        assert_eq!(host, spare.id, "[{name}]");
        let job = accepted["job_id"].as_str().unwrap();
        assert_eq!(env.info(job).await["source_port"], 5433, "[{name}]");
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_reads_each_kind_of_target() {
    for backend in backends() {
        let name = backend.name();
        let mut env = env(&backend).await;
        stream(&mut env).await;

        for (time, utc) in [
            (
                "2026-06-01T14:05:00+02:00",
                "2026-06-01 12:05:00.000000+00:00",
            ),
            (
                "2026-06-01T12:05:00.123456Z",
                "2026-06-01 12:05:00.123456+00:00",
            ),
        ] {
            let job = env.accepted(json!({ "kind": "time", "time": time })).await;
            let target = env.target(&job).await;
            assert_eq!(target.kind, PgPitrTargetKind::Time as i32, "[{name}]");
            assert_eq!(target.time, utc, "[{name}]");
            assert_eq!(target.min_end_lsn, lsn(END.1), "[{name}]");
            assert_eq!(target.action, PgPitrAction::Pause as i32, "[{name}]");
            assert_eq!(env.info(&job).await["target_value"], utc, "[{name}]");
        }

        let job = env.accepted(json!({ "kind": "latest" })).await;
        let target = env.target(&job).await;
        assert_eq!(target.kind, PgPitrTargetKind::Latest as i32, "[{name}]");
        assert_eq!(target.action, PgPitrAction::Promote as i32, "[{name}]");
        assert_eq!(target.min_end_lsn, lsn(10 * SEG + 1), "[{name}]");
        assert_eq!(env.info(&job).await["target_value"], Value::Null);
        for action in ["promote", "pause"] {
            let mut body = env.body(json!({ "kind": "latest" }));
            body["action"] = json!(action);
            env.refused(&body, 422, "pitr_action_not_applicable").await;
        }

        let job = env.accepted(json!({ "kind": "immediate" })).await;
        let target = env.target(&job).await;
        assert_eq!(target.kind, PgPitrTargetKind::Immediate as i32, "[{name}]");
        assert_eq!(target.min_end_lsn, lsn(END.1), "[{name}]");
        assert_eq!(env.info(&job).await["end_lsn"], lsn(END.1), "[{name}]");

        let mut body = env.body(json!({ "kind": "name", "name": "n".repeat(63) }));
        body["action"] = json!("promote");
        let (status, response) = env.post(&body).await;
        assert_eq!(status, 201, "[{name}] {response}");
        let target = env.target(response["job_id"].as_str().unwrap()).await;
        assert_eq!(target.kind, PgPitrTargetKind::Name as i32, "[{name}]");
        assert_eq!(target.name, "n".repeat(63), "[{name}]");
        assert_eq!(target.action, PgPitrAction::Promote as i32, "[{name}]");

        let unreadable = [
            json!({ "kind": "lsn", "lsn": "zz" }),
            json!({ "kind": "lsn" }),
            json!({ "kind": "time" }),
            json!({ "kind": "time", "time": "yesterday" }),
            json!({ "kind": "time", "time": "2026-06-01T12:05:00.1234567Z" }),
            json!({ "kind": "name" }),
            json!({ "kind": "name", "name": "" }),
            json!({ "kind": "name", "name": "n".repeat(64) }),
            json!({ "kind": "name", "name": "a\nb" }),
        ];
        for target in unreadable {
            env.message(target, "pitr_target_invalid").await;
        }
        env.message(
            json!({ "kind": "time", "time": "2026-06-01T12:05:00" }),
            "pitr_time_without_offset",
        )
        .await;
        let gap = walfile_name(1, 12, SEG);
        for target in [
            json!({ "kind": "time", "time": "2026-06-01T12:05:00Z", "lsn": "0/3000000" }),
            json!({ "kind": "lsn", "lsn": "0/3000000", "name": "x" }),
            json!({ "kind": "latest", "time": "2026-06-01T12:05:00Z" }),
            json!({ "kind": "immediate", "accept_gap": gap }),
            json!({ "kind": "latest", "accept_gap": "soon" }),
            json!({ "kind": "latest", "accept_gap": gap.to_lowercase() + "x" }),
        ] {
            env.refused(&env.body(target), 400, "validation").await;
        }
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_latest_stops_before_a_hole_only_when_that_hole_is_accepted() {
    for backend in backends() {
        let name = backend.name();
        let mut env = env(&backend).await;
        cluster_base(&env.pg, 3, 1).await;
        env.pg.wal(1, &[3, 4, 5, 6, 7], &[END]).await;
        let middle = env.pg.wal(1, &[8, 9, 10, 11], &[]).await;
        env.pg.wal(1, &[13], &[]).await;
        let latest = json!({ "kind": "latest" });
        let file = walfile_name(1, 12, SEG);

        let refusal = env
            .refused(&env.body(latest), 422, "pitr_latest_before_gap")
            .await;
        let message = refusal["message"].as_str().unwrap();
        assert!(message.contains(&file), "[{name}] {message}");
        assert!(message.contains("2026-06-01T12:11:00Z"), "{message}");
        assert_eq!(
            refusal["gap"],
            json!({ "name": file, "after_lsn": lsn(12 * SEG), "from_time": "2026-06-01T12:11:00Z" }),
            "[{name}]"
        );
        assert_eq!(refusal["timelines"], Value::Null, "[{name}]");

        let accept = json!({ "kind": "latest", "accept_gap": file });
        let job = env.accepted(accept.clone()).await;
        let info = env.info(&job).await;
        assert_eq!(info["end_lsn"], lsn(12 * SEG), "[{name}]");
        assert_eq!(info["accepted_gap"], file, "[{name}]");

        // an earlier batch failed while the user was looking at the later hole
        env.fail_check(&middle).await;
        let refusal = env
            .refused(&env.body(accept.clone()), 422, "pitr_latest_before_gap")
            .await;
        assert_eq!(refusal["gap"]["name"], walfile_name(1, 8, SEG), "[{name}]");

        env.pass_check(&middle).await;
        env.pg.wal(1, &[12], &[]).await;
        let job = env.accepted(accept).await;
        let info = env.info(&job).await;
        assert_eq!(info["end_lsn"], lsn(14 * SEG), "[{name}]");
        assert_eq!(info["accepted_gap"], Value::Null, "[{name}]");
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_wal_that_cannot_be_used_still_counts_as_newer_wal() {
    for backend in backends() {
        for why in ["failed", "quarantined", "odd size"] {
            let name = backend.name();
            let mut env = env(&backend).await;
            cluster_base(&env.pg, 3, 1).await;
            env.pg.wal(1, &[3, 4, 5, 6, 7], &[END]).await;
            if why == "odd size" {
                let files = [8, 9, 10].map(|segno| {
                    let mut file = wal_file(&walfile_name(1, segno, SEG), [segno as u8; 32]);
                    file.size = SEG - 1;
                    file
                });
                env.pg.wal_files(files.to_vec()).await;
            } else {
                let last = env.pg.wal(1, &[8, 9, 10], &[]).await;
                if why == "failed" {
                    env.fail_check(&last).await;
                } else {
                    env.quarantine(&last).await;
                }
            }
            // a batch that waits for its check has no file names yet and refuses nothing
            let id = format!("{:064x}", 1);
            let source = format!("postgres-wal/{SYSID}");
            snapshot_row(&env.pg.ts, &env.pg.repo, &env.pg.host.id, &id, &source, T0).await;
            sqlx::query(
                "UPDATE snapshots SET verified_at = NULL, verified_by = NULL WHERE id = $1",
            )
            .bind(&id)
            .execute(&env.pg.ts.state().db.pool)
            .await
            .unwrap();

            let refusal = env
                .refused(
                    &env.body(json!({ "kind": "latest" })),
                    422,
                    "pitr_latest_before_gap",
                )
                .await;
            assert_eq!(
                refusal["gap"]["name"],
                walfile_name(1, 8, SEG),
                "[{name}] {why}"
            );
            env.accepted(json!({ "kind": "time", "time": "2026-06-01T12:05:00Z" }))
                .await;
            env.pg.ts.stop().await;
        }
    }
}

/// Every target without a timeline is refused as ambiguous, with `timelines` to choose from;
/// returns the message.
async fn ambiguous(env: &Env, timelines: &[u32]) -> String {
    let mut message = String::new();
    for target in [
        json!({ "kind": "immediate" }),
        json!({ "kind": "time", "time": "2026-06-01T12:05:00Z" }),
        json!({ "kind": "lsn", "lsn": lsn(5 * SEG) }),
        json!({ "kind": "name", "name": "before_upgrade" }),
        json!({ "kind": "latest" }),
    ] {
        let refusal = env
            .refused(&env.body(target), 422, "pitr_timeline_ambiguous")
            .await;
        assert_eq!(refusal["timelines"], json!(timelines), "{refusal}");
        assert_eq!(refusal["gap"], Value::Null, "{refusal}");
        message = refusal["message"].as_str().unwrap().to_owned();
    }
    message
}

fn on(tli: u32) -> Value {
    json!({ "kind": "lsn", "lsn": lsn(5 * SEG), "timeline": tli })
}

/// The base and segments 3 to 9 of timeline 1; timeline 2 forks inside segment 10.
async fn forked(env: &mut Env) {
    cluster_base(&env.pg, 3, 1).await;
    env.pg.wal(1, &[3, 4, 5, 6, 7, 8, 9], &[END]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_needs_a_timeline_when_the_archive_holds_more_than_one_line() {
    for backend in backends() {
        let name = backend.name();
        let switch = (1, 10 * SEG + 0x100);

        // both lines have only the segment of the fork
        let mut two = env(&backend).await;
        forked(&mut two).await;
        two.pg.wal(1, &[10], &[]).await;
        two.pg.history(2, switch).await;
        two.pg.wal(2, &[10], &[]).await;
        let message = ambiguous(&two, &[1, 2]).await;
        assert!(message.contains("timeline 1"), "[{name}] {message}");
        assert!(message.contains("timeline 2"), "[{name}] {message}");
        two.accepted(on(1)).await;
        two.accepted(on(2)).await;
        two.message(
            json!({ "kind": "latest", "timeline": 7 }),
            "pitr_unknown_timeline",
        )
        .await;
        two.pg.ts.stop().await;

        // the parent went on only in a snapshot held back by cleanup
        let mut held = env(&backend).await;
        forked(&mut held).await;
        held.pg.history(2, switch).await;
        held.pg.wal(2, &[10, 11], &[]).await;
        held.accepted(json!({ "kind": "latest" })).await;
        let late = held.pg.wal(1, &[11], &[]).await;
        held.quarantine(&late).await;
        ambiguous(&held, &[1, 2]).await;
        held.pg.ts.stop().await;

        // timeline 2 has WAL and no history
        let mut lost = env(&backend).await;
        forked(&mut lost).await;
        lost.pg.wal(1, &[10], &[]).await;
        lost.pg.wal(2, &[10, 11], &[]).await;
        let message = ambiguous(&lost, &[1]).await;
        for part in [
            "follow timeline 1 and leave out timeline 2",
            "00000002.history",
            "timeline 2 can't be chosen",
            "may take the same timeline number",
            "Choose the timeline to restore.",
        ] {
            assert!(message.contains(part), "[{name}] {part}: {message}");
        }
        lost.accepted(on(1)).await;
        lost.pg.ts.stop().await;

        // every batch of timeline 2 failed a later check
        let mut failed = env(&backend).await;
        forked(&mut failed).await;
        failed.pg.wal(1, &[10], &[]).await;
        let history = failed.pg.history(2, switch).await;
        let wal = failed.pg.wal(2, &[10, 11], &[]).await;
        failed.fail_check(&history).await;
        failed.fail_check(&wal).await;
        let message = ambiguous(&failed, &[1]).await;
        assert!(message.contains("00000002.history"), "[{name}] {message}");
        failed.accepted(on(1)).await;
        failed.pg.ts.stop().await;

        // the chosen line has WAL from before it branched off
        let mut early = env(&backend).await;
        forked(&mut early).await;
        early.pg.history(2, switch).await;
        early.pg.wal(2, &[5, 10, 11], &[]).await;
        let message = ambiguous(&early, &[2]).await;
        let own = "Timeline 2 also has WAL from before it branched off";
        assert!(message.contains(own), "[{name}] {message}");
        assert!(!message.contains("leave out timeline"), "{message}");
        early.pg.wal(1, &[11], &[]).await;
        let message = ambiguous(&early, &[1, 2]).await;
        assert!(message.contains(own), "[{name}] {message}");
        assert!(
            message.contains("follow timeline 2 and leave out timeline 1."),
            "[{name}] {message}"
        );
        early.pg.ts.stop().await;

        // timeline 2 is announced by its history alone; of the segment of the fork timeline 1
        // has a .partial after a failover, and the whole one when it went on
        let mut announced = env(&backend).await;
        forked(&mut announced).await;
        let partial = format!("{}.partial", walfile_name(1, 10, SEG));
        announced
            .pg
            .wal_files(vec![wal_file(&partial, [1; 32])])
            .await;
        announced.pg.history(2, switch).await;
        announced.accepted(json!({ "kind": "latest" })).await;
        announced.pg.wal(1, &[10], &[]).await;
        let message = ambiguous(&announced, &[1, 2]).await;
        assert!(
            message.contains("follow timeline 1 and leave out timeline 2."),
            "[{name}] {message}"
        );
        announced.accepted(on(1)).await;
        announced.pg.ts.stop().await;

        // an ordinary failover: the parent has the full segment of the fork
        let mut failover = env(&backend).await;
        forked(&mut failover).await;
        failover.pg.wal(1, &[10], &[]).await;
        failover.pg.history(2, switch).await;
        failover.pg.wal(2, &[10, 11], &[]).await;
        let job = failover.accepted(json!({ "kind": "latest" })).await;
        assert_eq!(failover.info(&job).await["timeline"], 2, "[{name}]");
        assert_eq!(failover.plan(&job).await["path"], json!([1, 2]), "[{name}]");
        failover.pg.ts.stop().await;
    }
}

/// Number 2 was given out twice, and timelines 3 and 4 follow the first life of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_a_reused_timeline_number_stops_only_what_needs_its_wal() {
    for backend in backends() {
        let name = backend.name();
        let mut env = env(&backend).await;
        forked(&mut env).await;
        let forks = [(1, 10), (2, 12), (3, 14)].map(|(parent_tli, segno)| HistoryEntry {
            parent_tli,
            switch_lsn: Lsn(segno * SEG + 0x100),
            reason: "no recovery target specified".into(),
        });
        for (n, tli, entries) in [
            (1u8, 2, forks[..1].to_vec()),
            (
                2,
                2,
                vec![HistoryEntry {
                    switch_lsn: Lsn(10 * SEG + 0x900),
                    ..forks[0].clone()
                }],
            ),
            (3, 3, forks[..2].to_vec()),
            (4, 4, forks.to_vec()),
        ] {
            let id = format!("{n:064x}");
            let source = format!("postgres-wal/{SYSID}");
            snapshot_row(&env.pg.ts, &env.pg.repo, &env.pg.host.id, &id, &source, T0).await;
            let derived = Derived::Wal(WalFacts {
                sysid: SYSID,
                files: vec![wal_file(&format!("{tli:08X}.history"), [n; 32])],
                histories: vec![HistoryRow {
                    tli,
                    digest: [n; 32],
                    entries,
                }],
                backups: Vec::new(),
            });
            let state = env.pg.ts.state();
            pg_chain::store_facts(state, &env.pg.repo, &env.pg.host.id, &id, T0, &derived)
                .await
                .unwrap();
        }
        env.pg.wal(2, &[10, 11], &[]).await;
        env.pg.wal(3, &[12, 13], &[]).await;
        env.pg.wal(4, &[14, 15], &[]).await;
        let latest = json!({ "kind": "latest", "timeline": 4 });
        let message = env.message(latest.clone(), "pitr_history_in_doubt").await;
        for part in ["00000002.history", "a base backup taken after"] {
            assert!(message.contains(part), "[{name}] {part}: {message}");
        }

        let fresh = cluster_base(&env.pg, 16, 4).await;
        let end = (start_in(16), start_in(16) + 0x200);
        env.pg.wal(4, &[16, 17], &[end]).await;
        let job = env.accepted(latest).await;
        assert_eq!(env.spec(&job).await.snapshot_id, fresh, "[{name}]");
        let window = env.pg.window().await;
        let usable: Vec<_> = window["timelines"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["usable"].as_bool().unwrap())
            .collect();
        assert_eq!(usable, [true, false, true, true], "[{name}] {window}");
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_names_why_a_target_is_not_reached() {
    for backend in backends() {
        let name = backend.name();
        let mut two = env(&backend).await;
        cluster_base(&two.pg, 3, 1).await;
        two.pg.wal(1, &[3, 4, 5, 6, 7], &[END]).await;
        cluster_base(&two.pg, 9, 1).await;
        let end = (start_in(9), start_in(9) + 0x200);
        two.pg.wal(1, &[9, 10, 11, 12], &[end]).await;

        let message = two
            .message(
                json!({ "kind": "lsn", "lsn": lsn(8 * SEG) }),
                "pitr_target_in_gap",
            )
            .await;
        for part in [
            walfile_name(1, 8, SEG),
            "2026-06-01T12:07:00Z".into(),
            "2026-06-01T12:09:00Z".into(),
        ] {
            assert!(message.contains(&part), "[{name}] {part}: {message}");
        }
        for target in [
            json!({ "kind": "lsn", "lsn": lsn(100 * SEG) }),
            json!({ "kind": "lsn", "lsn": lsn(SEG) }),
            json!({ "kind": "time", "time": "2026-06-01T11:00:00Z" }),
        ] {
            two.message(target, "pitr_target_outside_window").await;
        }
        two.pg.ts.stop().await;

        let mut open = env(&backend).await;
        cluster_base(&open.pg, 3, 1).await;
        open.pg.wal(1, &[3, 4, 5], &[]).await;
        open.message(json!({ "kind": "latest" }), "pitr_base_not_restorable")
            .await;
        open.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_checks_the_folder_and_the_port() {
    for backend in backends() {
        let name = backend.name();
        let mut env = env(&backend).await;
        stream(&mut env).await;
        set_pitr_roots(&env.pg, &env.pg.host.id, json!(["/srv/r", "/data"])).await;
        let body = |env: &Env, directory: &str| {
            let mut body = env.body(json!({ "kind": "latest" }));
            body["directory"] = json!(directory);
            body
        };

        let long = format!("/srv/r/{}", "a".repeat(82));
        for directory in [
            "srv/r/x",
            "/srv/r/a b",
            "/srv/r/../etc",
            "/srv/r/./x",
            "/srv/r",
            "/srv/r/",
            "/srv//r/x",
            "/srv/r/x/",
            "/srv/rx/y",
            "/etc/x",
            &long,
        ] {
            let refusal = env
                .refused(&body(&env, directory), 422, "pitr_directory_not_allowed")
                .await;
            let message = refusal["message"].as_str().unwrap();
            assert!(message.contains("/srv/r, /data"), "[{name}] {message}");
        }
        for roots in [json!(["/srv/r"]), json!([])] {
            set_pitr_roots(&env.pg, &env.pg.host.id, roots).await;
            env.refused(
                &env.body(json!({ "kind": "latest" })),
                422,
                "pitr_directory_required",
            )
            .await;
            env.refused(&body(&env, ""), 422, "pitr_directory_required")
                .await;
        }

        set_pitr_roots(&env.pg, &env.pg.host.id, json!(["/srv/r"])).await;
        let mut accepted = body(&env, &long[..88]);
        accepted["port"] = json!(1024);
        let (status, response) = env.post(&accepted).await;
        assert_eq!(status, 201, "[{name}] {response}");
        let job = response["job_id"].as_str().unwrap();
        let target = env.target(job).await;
        assert_eq!(target.directory, long[..88], "[{name}]");
        assert_eq!(target.port, 1024, "[{name}]");
        assert_eq!(env.info(job).await["port"], 1024, "[{name}]");

        for port in [0, 80, 1023, 65_536] {
            let mut refused = body(&env, "/srv/r/x");
            refused["port"] = json!(port);
            env.refused(&refused, 400, "validation").await;
        }
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_checks_the_host_to_restore_onto() {
    for backend in backends() {
        let mut env = env(&backend).await;
        stream(&mut env).await;
        let repo = env.pg.repo.clone();
        let second = env.pg.ts.create_local_repository("second").await;
        let elsewhere = enroll(&env.pg.ts, &env.api, &second, "far").await;
        let arm = enroll(&env.pg.ts, &env.api, &repo, "arm").await;
        let old = enroll(&env.pg.ts, &env.api, &repo, "old").await;
        set_capabilities(&env.pg.ts, &arm, CAPS).await;
        set_capabilities(&env.pg.ts, &old, r#"["restore_v1","restore_roots_v1"]"#).await;
        sqlx::query("UPDATE agents SET arch = 'riscv64' WHERE id = $1")
            .bind(&arm.id)
            .execute(&env.pg.ts.state().db.pool)
            .await
            .unwrap();
        for (host, code) in [
            (&elsewhere.id, "pitr_other_repository"),
            (&arm.id, "pitr_arch_mismatch"),
            (&old.id, "restore_agent_outdated"),
        ] {
            let mut body = env.body(json!({ "kind": "latest" }));
            body["target_host_id"] = json!(host);
            env.refused(&body, 422, code).await;
        }
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_is_for_whoever_may_restore_databases() {
    for backend in backends() {
        let name = backend.name();
        let mut env = env(&backend).await;
        stream(&mut env).await;
        let url = format!("{}{URL}", env.pg.ts.rest_url());
        let body = env.body(json!({ "kind": "latest" }));

        for scopes in [
            &["restore:host"][..],
            &["restore:db-in-place"][..],
            &["snapshots:read"][..],
        ] {
            let client = bearer_client(&env.pg.ts.issue_token(scopes).await);
            let response = client.post(&url).json(&body).send().await.unwrap();
            assert_eq!(response.status(), 403, "[{name}] {scopes:?}");
        }
        let response = reqwest::Client::new()
            .post(&url)
            .header("cookie", env.api.cookie())
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 403, "[{name}] without CSRF");
        for (field, value) in [
            ("host_id", "nobody"),
            ("target_host_id", "nobody"),
            ("sysid", "8"),
            ("sysid", "x"),
        ] {
            let mut unknown = body.clone();
            unknown[field] = json!(value);
            env.refused(&unknown, 404, "not_found").await;
        }
        for (field, value) in [("snapshot_id", json!("a")), ("files", json!([]))] {
            let mut extra = body.clone();
            extra[field] = value;
            assert_eq!(env.post(&extra).await.0, 422, "[{name}] {field}");
        }
        assert_eq!(env.rows().await, (0, 0), "[{name}]");

        let client = bearer_client(&env.pg.ts.issue_token(&["restore:db"]).await);
        let response = client.post(&url).json(&body).send().await.unwrap();
        assert_eq!(response.status(), 201, "[{name}]");
        env.pg.ts.stop().await;
    }
}

#[test]
fn pg_pitr_every_refusal_is_documented() {
    let spec = include_str!("../../../../web/openapi.json");
    for code in [
        "pitr_timeline_ambiguous",
        "pitr_latest_before_gap",
        "pitr_unknown_timeline",
        "pitr_history_in_doubt",
        "pitr_target_in_gap",
        "pitr_target_outside_window",
        "pitr_base_not_restorable",
        "pitr_target_invalid",
        "pitr_time_without_offset",
        "pitr_action_not_applicable",
        "pitr_directory_not_allowed",
        "pitr_directory_required",
        "pitr_other_repository",
        "pitr_arch_mismatch",
        "pitr_plan_too_large",
        "pitr_archive_not_read",
        "restore_agent_outdated",
    ] {
        let at = spec.find("/api/v1/restores/postgres-pitr").unwrap();
        let path = &spec[at..];
        let path = &path[..path[1..]
            .find("\"/api/v1/")
            .map_or(path.len(), |end| end + 1)];
        assert!(path.contains(code), "{code}");
    }
}

const AGENT_CAPS: [&str; 3] = ["restore_v1", "restore_roots_v1", "pg_pitr_v1"];

impl Env {
    async fn agent(&self) -> Fake {
        Fake::connect_with(&self.pg.ts, &self.pg.host, &AGENT_CAPS).await
    }

    async fn job(&self, id: &str) -> Value {
        self.api
            .get(&format!("/api/v1/jobs/{id}"))
            .await
            .json()
            .await
            .unwrap()
    }

    /// `GET /jobs/{id}` once it says `want` in `field`.
    async fn wait_job(&self, id: &str, field: &str, want: &str) -> Value {
        let reached = wait_until(Duration::from_secs(10), || async {
            self.job(id).await[field] == want
        })
        .await;
        let job = self.job(id).await;
        assert!(reached, "{field} is not {want}: {job}");
        job
    }

    /// A restore to the latest position, taken and started by `agent`.
    async fn started(&self, agent: &mut Fake) -> String {
        let job = self.accepted(json!({ "kind": "latest" })).await;
        assert_eq!(agent.recv(is_assign).await, job);
        agent.send(accept(&job)).await;
        job
    }
}

fn accept(job: &str) -> AgentBody {
    AgentBody::JobAccepted(JobAccepted {
        job_id: job.to_owned(),
        started_at_ms: now_ms(),
    })
}

fn ended(job: &str, outcome: JobOutcome, pitr: PgPitrResult) -> AgentBody {
    AgentBody::JobFinished(JobFinished {
        restore: Some(RestoreStats {
            pitr: Some(pitr),
            ..Default::default()
        }),
        ..finished(job, outcome, "")
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_an_agent_rolled_back_after_the_request_gets_no_target() {
    for backend in backends() {
        let name = backend.name();
        let mut env = env(&backend).await;
        stream(&mut env).await;
        let job = env.accepted(json!({ "kind": "latest" })).await;

        let old = &AGENT_CAPS[..2];
        let mut agent = Fake::connect_with(&env.pg.ts, &env.pg.host, old).await;

        let failed = env.wait_job(&job, "state", "failed").await;
        assert_eq!(failed["error_code"], "restore_agent_outdated", "[{name}]");
        assert_eq!(
            failed["error_message"],
            "Update the agent on this host to restore a PostgreSQL cluster to it.",
            "[{name}]"
        );
        let sent = agent.drain(Duration::from_millis(1500)).await;
        assert!(sent.into_iter().all(|b| is_assign(b).is_none()), "[{name}]");
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_reports_the_copy_with_the_commands_of_the_server() {
    for backend in backends() {
        let name = backend.name();
        let mut env = env(&backend).await;
        stream(&mut env).await;
        let mut agent = env.agent().await;

        for (n, (state, outcome, shown, runs)) in [
            (PgPitrState::Paused, JobOutcome::Succeeded, "paused", true),
            (
                PgPitrState::Promoted,
                JobOutcome::Succeeded,
                "promoted",
                true,
            ),
            (PgPitrState::Stopped, JobOutcome::Failed, "stopped", false),
            (
                PgPitrState::NotStarted,
                JobOutcome::Failed,
                "not_started",
                false,
            ),
            (PgPitrState::Running, JobOutcome::Failed, "running", true),
            // a state the server can't read may be a copy that runs
            (
                PgPitrState::Unspecified,
                JobOutcome::Failed,
                "running",
                true,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let job = env.started(&mut agent).await;
            if n == 0 {
                agent
                    .send(AgentBody::JobPhase(JobPhase {
                        job_id: job.clone(),
                        phase: JobPhaseKind::PgReplay as i32,
                        ..Default::default()
                    }))
                    .await;
                env.wait_job(&job, "phase", "pg_replay").await;
            }
            let directory = env.target(&job).await.directory;
            let report = PgPitrResult {
                directory: directory.clone(),
                port: 15432,
                reached_lsn: lsn(7 * SEG),
                timeline: 1,
                state: state as i32,
                reached_time: "2026-06-01T14:05:00.123456+02:00".to_owned(),
                log_tail: "LOG:  recovery stopping\nLOG:  pausing\n".to_owned(),
            };
            agent.send(ended(&job, outcome, report)).await;

            let want = if outcome == JobOutcome::Succeeded {
                "succeeded"
            } else {
                "failed"
            };
            let done = env.wait_job(&job, "state", want).await;
            let unit = format!("lodestore-pitr-{}", &job[job.len() - 12..]);
            let stop = runs.then(|| format!("systemctl stop {unit}"));
            assert_eq!(
                done["restore_result"]["pitr"],
                json!({
                    "directory": directory,
                    "port": 15432,
                    "reached_lsn": lsn(7 * SEG),
                    "reached_time": "2026-06-01T12:05:00.123456Z",
                    "timeline": 1,
                    "state": shown,
                    "stop_command": stop,
                    "remove_command": format!("rm -rf {directory}"),
                    "log_tail": "LOG:  recovery stopping\nLOG:  pausing",
                }),
                "[{name}] {shown} {done}"
            );
        }
        env.pg.ts.stop().await;
    }
}

/// Characters that reorder or hide the text around them.
const HIDDEN: &str = "\u{61c}\u{200e}\u{200f}\u{202a}\u{202b}\u{202c}\u{202d}\u{202e}\
                      \u{2066}\u{2067}\u{2068}\u{2069}";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_text_of_the_agent_can_not_be_reordered() {
    for backend in backends() {
        let name = backend.name();
        let mut env = env(&backend).await;
        stream(&mut env).await;
        let mut agent = env.agent().await;
        let job = env.started(&mut agent).await;
        let report = PgPitrResult {
            state: PgPitrState::Stopped as i32,
            log_tail: format!("LOG:  a{HIDDEN}b\n\tc"),
            ..Default::default()
        };
        let AgentBody::JobFinished(mut finished) = ended(&job, JobOutcome::Failed, report) else {
            unreachable!()
        };
        finished.error_code = "pitr_start_failed".to_owned();
        finished.error_message = format!("a{HIDDEN}\u{1b}b\nc");
        agent.send(AgentBody::JobFinished(finished)).await;

        let done = env.wait_job(&job, "state", "failed").await;
        assert_eq!(done["error_message"], "ab\nc", "[{name}]");
        assert_eq!(done["restore_result"]["pitr"]["log_tail"], "LOG:  ab\n\tc");
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_a_late_report_of_an_interrupted_restore_names_the_copy() {
    for backend in backends() {
        let name = backend.name();
        let mut env = env(&backend).await;
        stream(&mut env).await;
        let mut agent = env.agent().await;
        let job = env.started(&mut agent).await;
        env.wait_job(&job, "state", "running").await;
        interrupt(env.pg.ts.state(), &env.pg.host.id, &job)
            .await
            .unwrap();
        let lost = env.wait_job(&job, "state", "interrupted").await;
        assert_eq!(lost["restore_result"], Value::Null, "[{name}]");

        let report = |state: PgPitrState| PgPitrResult {
            port: 15432,
            state: state as i32,
            ..Default::default()
        };
        let late = report(PgPitrState::Paused);
        agent.send(ended(&job, JobOutcome::Succeeded, late)).await;
        let known = wait_until(Duration::from_secs(10), || async {
            env.job(&job).await["restore_result"] != Value::Null
        })
        .await;
        let done = env.job(&job).await;
        assert!(known, "[{name}] {done}");
        let pitr = &done["restore_result"]["pitr"];
        let unit = format!("lodestore-pitr-{}", &job[job.len() - 12..]);
        assert_eq!(pitr["state"], "paused", "[{name}]");
        assert_eq!(pitr["stop_command"], format!("systemctl stop {unit}"));
        for field in ["state", "error_code", "error_message", "finished_at"] {
            assert_eq!(done[field], lost[field], "[{name}] {field}");
        }

        // a second report changes nothing, nor does one of a job that has ended
        let again = report(PgPitrState::Stopped);
        agent.send(ended(&job, JobOutcome::Succeeded, again)).await;
        let next = env.started(&mut agent).await;
        env.wait_job(&next, "state", "running").await;
        assert_eq!(env.job(&job).await, done, "[{name}]");
        env.set_state(&next, "cancelled").await;
        let after = report(PgPitrState::Paused);
        agent.send(ended(&next, JobOutcome::Succeeded, after)).await;
        let last = env.started(&mut agent).await;
        env.wait_job(&last, "state", "running").await;
        assert_eq!(env.job(&next).await["restore_result"], Value::Null);
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_a_hostile_report_is_bounded_and_runs_nothing() {
    for backend in backends() {
        let name = backend.name();
        let mut env = env(&backend).await;
        stream(&mut env).await;
        let mut agent = env.agent().await;

        let long: String = format!("é\u{1b}[2J\0\r{}\n", "é".repeat(500)).repeat(2000);
        let short: String = (0..10_000).map(|n| format!("line {n}\u{1b}\n")).collect();
        let last_fifty: Vec<String> = (9950..10_000).map(|n| format!("line {n}")).collect();
        for log_tail in [format!("{long}\tlast line\n"), short] {
            let job = env.started(&mut agent).await;
            let directory = env.target(&job).await.directory;
            let report = PgPitrResult {
                directory: "/".to_owned(),
                port: 70_000,
                reached_lsn: "F".repeat(1 << 20),
                timeline: 1,
                state: 99,
                reached_time: "2026-06-01T12:00:00Z\nrm -rf /".to_owned(),
                log_tail,
            };
            agent.send(ended(&job, JobOutcome::Failed, report)).await;

            let done = env.wait_job(&job, "state", "failed").await;
            let pitr = &done["restore_result"]["pitr"];
            let unit = format!("lodestore-pitr-{}", &job[job.len() - 12..]);
            assert_eq!(pitr["directory"], directory, "[{name}]");
            assert_eq!(pitr["port"], 0, "[{name}]");
            assert_eq!(pitr["reached_lsn"], "", "[{name}]");
            assert_eq!(pitr["reached_time"], Value::Null, "[{name}]");
            assert_eq!(pitr["state"], "running", "[{name}]");
            assert_eq!(pitr["stop_command"], format!("systemctl stop {unit}"));
            assert_eq!(pitr["remove_command"], format!("rm -rf {directory}"));
            let tail = pitr["log_tail"].as_str().unwrap();
            assert!(tail.len() <= 16 << 10, "[{name}] {} bytes", tail.len());
            assert!(tail.lines().count() <= 50, "[{name}]");
            assert!(
                tail.chars()
                    .all(|c| !c.is_control() || c == '\n' || c == '\t'),
                "[{name}]"
            );
            if tail.starts_with("line ") {
                assert_eq!(tail, last_fifty.join("\n"), "[{name}]");
            } else {
                assert!(tail.len() > 15 << 10, "[{name}] {} bytes", tail.len());
                assert!(tail.ends_with("é\n\tlast line"), "[{name}]");
            }
        }
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_a_backup_refused_as_busy_runs_after_the_restore() {
    for backend in backends() {
        let name = backend.name();
        let mut env = env(&backend).await;
        stream(&mut env).await;
        let mut agent = env.agent().await;
        let pool = &env.pg.ts.state().db.pool;
        // a due backup was on its way when the restore was asked for
        let later = now_ms() + 60_000;
        insert_job(pool, "backup", &env.pg.host.id, "manual", "assigned", later).await;
        let restore = env.accepted(json!({ "kind": "latest" })).await;

        agent
            .send(AgentBody::JobRejected(JobRejected {
                job_id: "backup".to_owned(),
                code: "busy".to_owned(),
                message: "another backup or restore is running".to_owned(),
            }))
            .await;
        env.wait_job("backup", "state", "queued").await;
        assert_eq!(agent.recv(is_assign).await, restore, "[{name}]");
        agent.send(accept(&restore)).await;
        env.wait_job(&restore, "state", "running").await;

        // the server keeps the backup in the queue while the restore runs
        let sent = agent.drain(Duration::from_millis(1500)).await;
        assert!(sent.into_iter().all(|b| is_assign(b).is_none()), "[{name}]");
        env.wait_job("backup", "state", "queued").await;

        let report = PgPitrResult {
            state: PgPitrState::Promoted as i32,
            ..Default::default()
        };
        agent
            .send(ended(&restore, JobOutcome::Succeeded, report))
            .await;

        assert_eq!(agent.recv(is_assign).await, "backup", "[{name}]");
        agent.send(accept("backup")).await;
        agent
            .send(AgentBody::JobFinished(finished(
                "backup",
                JobOutcome::Succeeded,
                "",
            )))
            .await;
        env.wait_job("backup", "state", "succeeded").await;
        let backups: i64 = sqlx::query("SELECT COUNT(*) AS n FROM jobs WHERE kind = 'backup'")
            .fetch_one(pool)
            .await
            .unwrap()
            .get("n");
        assert_eq!(backups, 1, "[{name}] no new run of the schedule was needed");
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_the_plan_of_a_job_goes_when_the_job_ends() {
    for backend in backends() {
        let name = backend.name();
        let mut env = env(&backend).await;
        stream(&mut env).await;
        let pool = &env.pg.ts.state().db.pool;
        // a host that was never seen would have its running job interrupted
        sqlx::query("UPDATE agents SET last_seen_at = $1")
            .bind(now_ms())
            .execute(pool)
            .await
            .unwrap();
        for state in [
            "queued",
            "assigned",
            "running",
            "failed",
            "cancelled",
            "succeeded",
            "interrupted",
        ] {
            let job = env.accepted(json!({ "kind": "latest" })).await;
            let set = async |state: &str| {
                sqlx::query("UPDATE jobs SET state = $1 WHERE id = $2")
                    .bind(state.to_owned())
                    .bind(&job)
                    .execute(pool)
                    .await
                    .unwrap();
            };
            set(state).await;

            janitor_once(env.pg.ts.state(), now_ms()).await.unwrap();

            let kept: i64 =
                sqlx::query("SELECT COUNT(*) AS n FROM pg_pitr_plans WHERE job_id = $1")
                    .bind(&job)
                    .fetch_one(pool)
                    .await
                    .unwrap()
                    .get("n");
            let active = ["queued", "assigned", "running"].contains(&state);
            assert_eq!(kept, i64::from(active), "[{name}] {state}");
            assert_eq!(env.info(&job).await["target_kind"], "latest", "[{name}]");
            // one dispatched job per host: leave room for the next
            set("succeeded").await;
        }
        env.pg.ts.stop().await;
    }
}

impl Env {
    async fn forget(&self, snapshot: &str) -> ForgetOutcome {
        forget_snapshot(self.pg.ts.state(), &self.pg.repo, snapshot)
            .await
            .unwrap()
    }

    /// Whether the manifest of the snapshot is in the storage.
    fn stored(&self, snapshot: &str) -> bool {
        let key = snapshot_object_key(&parse_hex32(snapshot).unwrap());
        self.pg.ts.local_repo_root("main").join(key).exists()
    }

    async fn count(&self, table: &str, snapshot: &str) -> i64 {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(*) AS n FROM {table} WHERE id = $1"
        )))
        .bind(snapshot)
        .fetch_one(&self.pg.ts.state().db.pool)
        .await
        .unwrap()
        .get("n")
    }

    async fn set_state(&self, job: &str, state: &str) {
        sqlx::query("UPDATE jobs SET state = $1 WHERE id = $2")
            .bind(state)
            .bind(job)
            .execute(&self.pg.ts.state().db.pool)
            .await
            .unwrap();
    }

    /// The refusal of a forget: its code and its words.
    async fn kept(&self, snapshot: &str) -> (&'static str, String) {
        match self.forget(snapshot).await {
            ForgetOutcome::Refused { code, reason } => (code, reason),
            other => panic!("{snapshot} was not kept: {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_the_base_of_an_active_restore_is_not_forgotten() {
    for backend in backends() {
        let name = backend.name();
        let mut env = env(&backend).await;
        let s = stream(&mut env).await;
        let job = env.accepted(json!({ "kind": "latest" })).await;
        assert!(env.stored(&s.base), "[{name}]");

        for state in ["queued", "assigned", "running"] {
            env.set_state(&job, state).await;
            let (code, reason) = env.kept(&s.base).await;
            assert_eq!(code, "snapshot_in_use", "[{name}] {state}");
            assert!(reason.contains(&job), "[{name}] {state}: {reason}");
            assert_eq!(env.count("snapshots", &s.base).await, 1, "[{name}]");
            assert_eq!(env.count("forgotten_snapshots", &s.base).await, 0);
            assert!(env.stored(&s.base), "[{name}] {state}");
        }

        let deleter = env.pg.token(&["snapshots:delete"]).await;
        let url = format!("{}/api/v1/snapshots/{}", env.pg.ts.rest_url(), s.base);
        let response = deleter.delete(&url).send().await.unwrap();
        assert_eq!(response.status(), 409, "[{name}]");
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["code"], "snapshot_in_use", "[{name}]");
        assert!(body["message"].as_str().unwrap().contains(&job), "{body}");

        // another base of the cluster is nobody's business
        let other = cluster_base(&env.pg, 7, 1).await;
        assert_eq!(env.forget(&other).await, ForgetOutcome::Deleted, "[{name}]");

        // cleanup waits for a restore that reads this repository
        let record: String = sqlx::query("SELECT restore_json FROM jobs WHERE id = $1")
            .bind(&job)
            .fetch_one(&env.pg.ts.state().db.pool)
            .await
            .unwrap()
            .get("restore_json");
        let record: Value = serde_json::from_str(&record).unwrap();
        assert_eq!(record["source_repository_id"], env.pg.repo, "[{name}]");

        env.set_state(&job, "succeeded").await;
        assert_eq!(
            env.forget(&s.base).await,
            ForgetOutcome::Deleted,
            "[{name}]"
        );
        assert!(!env.stored(&s.base), "[{name}]");
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_retention_keeps_the_base_a_restore_needs_and_forgets_the_others() {
    let policy: BackupPolicy = parse_yaml(
        "apiVersion: lodestore.io/v1alpha1\nkind: BackupPolicy\nmetadata:\n  name: inst\n\
         spec:\n  repository: main\n  selector:\n    matchLabels:\n      env: test\n  \
         paths:\n    - /data\n  retention:\n      keepLast: 1\n",
    )
    .unwrap();
    for backend in backends() {
        let name = backend.name();
        let mut env = env(&backend).await;
        // the two newest bases are the floor of the policy; no rule keeps the two older ones
        let needed = cluster_base(&env.pg, 4, 1).await;
        // taken before the others: of equal label times the highest snapshot id is the newest
        env.drop_facts(&needed).await;
        let facts = Derived::Base(BaseFacts {
            sysid: SYSID,
            start_lsn: Lsn(start_in(4)),
            start_tli: 1,
            checkpoint_lsn: Lsn(start_in(4) + 0x38),
            label_time_ms: Some(T0 - 60_000),
            complete: true,
        });
        let (ts, repo, host) = (&env.pg.ts, &env.pg.repo, &env.pg.host.id);
        pg_chain::store_facts(ts.state(), repo, host, &needed, T0 + 86_400_000, &facts)
            .await
            .unwrap();
        let middle = env.pg.base(6, 1, T0 + 1_800_000).await;
        env.pg.base(8, 1, T0 + 3_600_000).await;
        env.pg.base(9, 1, T0 + 5_400_000).await;
        let ends = [4, 6, 8, 9].map(|segno| (start_in(segno), start_in(segno) + 0x200));
        env.pg.wal(1, &[3, 4, 5, 6, 7, 8, 9, 10], &ends).await;
        let target = json!({ "kind": "lsn", "lsn": lsn(5 * SEG) });
        let job = env.accepted(target).await;
        assert_eq!(env.spec(&job).await.snapshot_id, needed, "[{name}]");

        let host = env.pg.host.id.clone();
        let pool = &env.pg.ts.state().db.pool;
        insert_job(pool, "backup-1", &host, "manual", "succeeded", now_ms()).await;
        // received now: the sync before WAL retention lists the manifests of the bases, and would
        // else take the rows without an object for snapshots that vanished long ago
        sqlx::query("UPDATE snapshots SET received_at = $1")
            .bind(now_ms())
            .execute(pool)
            .await
            .unwrap();
        let run = async || {
            run_for_pair(env.pg.ts.state(), &policy, &host, "backup-1")
                .await
                .unwrap()
        };

        assert_eq!(run().await.forgot, 1, "[{name}]");
        assert_eq!(env.count("snapshots", &needed).await, 1, "[{name}]");
        assert_eq!(env.count("snapshots", &middle).await, 0, "[{name}]");
        let note: String = sqlx::query(
            "SELECT message FROM job_events WHERE job_id = 'backup-1' AND kind = 'snapshot_in_use'",
        )
        .fetch_one(pool)
        .await
        .unwrap()
        .get("message");
        assert!(
            note.starts_with(&format!("Kept snapshot {needed}: ")),
            "[{name}] {note}"
        );
        assert!(note.contains(&job), "[{name}] {note}");

        env.set_state(&job, "failed").await;
        assert_eq!(run().await.forgot, 1, "[{name}]");
        assert_eq!(env.count("snapshots", &needed).await, 0, "[{name}]");
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_a_restore_that_cannot_be_read_holds_every_base() {
    for backend in backends() {
        let name = backend.name();
        let mut env = env(&backend).await;
        let s = stream(&mut env).await;
        let job = env.accepted(json!({ "kind": "latest" })).await;
        sqlx::query("UPDATE jobs SET restore_json = '{}' WHERE id = $1")
            .bind(&job)
            .execute(&env.pg.ts.state().db.pool)
            .await
            .unwrap();

        let (code, reason) = env.kept(&s.base).await;
        assert_eq!(code, "snapshot_in_use", "[{name}]");
        assert!(reason.contains(&job), "[{name}] {reason}");
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_a_delete_delays_only_restores_of_its_own_repository() {
    for backend in backends() {
        let name = backend.name();
        let mut env = env(&backend).await;
        env.pg.wal(1, &[3, 4, 5], &[END]).await;
        let base = cluster_base(&env.pg, 3, 1).await;
        let kept = cluster_base(&env.pg, 3, 1).await;
        let files = format!("{:064x}", 1);
        let (repo, host) = (env.pg.repo.clone(), env.pg.host.id.clone());
        snapshot_row(&env.pg.ts, &repo, &host, &files, "files", T0).await;
        let body = env.body(json!({ "kind": "lsn", "lsn": lsn(4 * SEG), "timeline": 1 }));
        let soon = Duration::from_secs(5);

        // a base of another repository is being deleted
        let other = repo_locks("another-repository");
        let deleting = other.bases.read().await;
        let (status, response) = tokio::time::timeout(soon, env.post(&body))
            .await
            .unwrap_or_else(|_| panic!("[{name}] waits for another repository"));
        assert_eq!(status, 201, "[{name}] {response}");
        drop(deleting);
        env.set_state(response["job_id"].as_str().unwrap(), "succeeded")
            .await;

        // a restore of this one is being queued
        let own = repo_locks(&repo);
        let queueing = own.bases.write().await;
        let forgotten = tokio::time::timeout(soon, env.forget(&files)).await;
        assert_eq!(forgotten, Ok(ForgetOutcome::Deleted), "[{name}]");
        let mut waiting = Box::pin(env.forget(&base));
        tokio::time::timeout(Duration::from_millis(300), &mut waiting)
            .await
            .expect_err("a base waits for the restore");
        drop(queueing);
        assert_eq!(waiting.await, ForgetOutcome::Deleted, "[{name}]");
        assert!(env.stored(&kept), "[{name}]");
        env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_pitr_a_base_forgotten_while_a_restore_is_asked_for_leaves_no_job() {
    for backend in backends() {
        let name = backend.name();
        let mut env = env(&backend).await;
        env.pg.wal(1, &[3, 4, 5], &[END]).await;
        // the delay moves the forget across the planning of the request
        for delay in 0..16 {
            let base = cluster_base(&env.pg, 3, 1).await;
            let body = env.body(json!({ "kind": "lsn", "lsn": lsn(4 * SEG), "timeline": 1 }));
            let forget = async {
                tokio::time::sleep(Duration::from_millis(delay * 2)).await;
                env.forget(&base).await
            };
            let ((status, response), outcome) = tokio::join!(env.post(&body), forget);

            if status == 201 {
                let job = response["job_id"].as_str().unwrap().to_owned();
                assert_eq!(env.spec(&job).await.snapshot_id, base, "[{name}]");
                assert!(
                    matches!(outcome, ForgetOutcome::Refused { .. }),
                    "[{name}] after {delay}: a queued restore lost its base: {outcome:?}"
                );
                assert!(env.stored(&base), "[{name}]");
                env.set_state(&job, "succeeded").await;
                assert_eq!(env.forget(&base).await, ForgetOutcome::Deleted);
            } else {
                assert_eq!(outcome, ForgetOutcome::Deleted, "[{name}] {response}");
            }
        }
        env.pg.ts.stop().await;
    }
}
