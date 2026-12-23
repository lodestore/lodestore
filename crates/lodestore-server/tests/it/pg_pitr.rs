//! A point-in-time restore of a PostgreSQL cluster as the API takes it: the target is checked
//! against the facts the server read, and only an accepted one leaves a job and the list of files
//! it restores from.

use crate::common::{Api, Backend, backends};
use crate::guest_restore::{enroll, set_capabilities};
use crate::pg_window::{Pg, SEG, SYSID, T0, base_facts, snapshot_row, start_in, wal_facts};

use lodestore_format::pg_physical::{Lsn, walfile_name};
use lodestore_format::repo::Repository;
use lodestore_format::store::LocalFsStore;
use lodestore_format::writer::Writer;
use lodestore_format::{index::hex32, pb};
use lodestore_proto::agent::v1::restore_spec::Target;
use lodestore_proto::agent::v1::{PgPitrAction, PgPitrTargetKind, RestoreSpec};
use lodestore_server::catalog::pg_chain;
use prost::Message;
use serde_json::{Value, json};
use sqlx::Row;

const PASSWORD: &[u8] = b"test-password";
const URL: &str = "/api/v1/restores/postgres-pitr";
const CAPS: &str = r#"["restore_v1","restore_roots_v1","pg_pitr_v1"]"#;
const ROOT: &str = "/var/lib/lodestore-pitr";
/// The `.backup` file of the base of [`stream`].
const END: (u64, u64) = (3 * SEG + 0x28, 3 * SEG + 0x228);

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
async fn cluster_base(pg: &Pg, segno: u64, tli: u32) -> String {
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
        env.pg.ts.stop().await;
    }
}
