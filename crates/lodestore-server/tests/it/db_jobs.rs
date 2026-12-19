use crate::common;
use crate::guest_restore::enroll;

use std::io::Cursor;
use std::time::Duration;

use common::fake_agent::{Fake, Host, finished, is_ack};
use common::{Api, TestServer, backends, wait_until};
use lodestore_format::db::{BinlogState, DbEngine, DbExtra, DbMeta, GlobalsMode, NonTx, NonTxMode};
use lodestore_format::index::hex32;
use lodestore_format::repo::Repository;
use lodestore_format::source::SourceKey;
use lodestore_format::store::LocalFsStore;
use lodestore_format::writer::{BackupOptions, DbBackup, Writer};
use lodestore_proto::agent::v1::agent_message::Body as AgentBody;
use lodestore_proto::agent::v1::server_message::Body as ServerBody;
use lodestore_proto::agent::v1::{
    Database, DatabaseKind, DatabaseServer, JobAccepted, JobOutcome, SourceFacts, SourceInstance,
};
use lodestore_server::db::now_ms;
use sqlx::{AnyPool, Row};

pub(crate) const PASSWORD: &[u8] = b"test-password";
pub(crate) const PG_CAPABILITY: &str = "source:postgres";
pub(crate) const PHYSICAL_CAPABILITY: &str = "pg_physical_v1";
pub(crate) const MYSQL_CAPABILITY: &str = "source:mysql";
pub(crate) const MYSQL_SERVER: &str = "33333333-3333-4333-8333-333333333333";
pub(crate) const MARIA_SERVER: &str = "0b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d";

pub(crate) fn server(
    kind: DatabaseKind,
    (id, port, version): (&str, u32, &str),
    mariadb: bool,
    names: &[&str],
) -> DatabaseServer {
    DatabaseServer {
        kind: kind as i32,
        port,
        version: version.to_string(),
        unreachable: false,
        server_id: id.to_string(),
        databases: names
            .iter()
            .zip(16384u32..)
            .map(|(name, oid)| Database {
                name: (*name).to_string(),
                oid,
            })
            .collect(),
        mariadb,
    }
}

pub(crate) fn postgres(id: &str, port: u32, names: &[&str]) -> DatabaseServer {
    server(DatabaseKind::Postgres, (id, port, "16.4"), false, names)
}

pub(crate) fn facts(servers: Vec<DatabaseServer>) -> SourceFacts {
    SourceFacts {
        databases: servers,
        ..Default::default()
    }
}

pub(crate) async fn seed_facts(ts: &TestServer, host: &Host, facts: &SourceFacts) {
    lodestore_server::sources::record(ts.state(), &host.id, facts, &mut None, now_ms())
        .await
        .unwrap();
}

pub(crate) async fn seed_policy(ts: &TestServer, repo: &str, name: &str, host: &Host, spec: &str) {
    let yaml = format!(
        "apiVersion: lodestore.io/v1alpha2\nkind: BackupPolicy\nmetadata:\n  name: {name}\n\
         spec:\n  repository: main\n  selector:\n    hosts: [{}]\n  source:\n{spec}",
        host.id
    );
    let policy = lodestore_policy::parse_yaml(&yaml).unwrap();
    sqlx::query(
        "INSERT INTO policies (id, name, repository_id, yaml, spec_json, revision, \
         created_at, updated_at) VALUES ($1, $1, $2, $3, $4, 1, $5, $5)",
    )
    .bind(name)
    .bind(repo)
    .bind(&yaml)
    .bind(serde_json::to_string(&policy).unwrap())
    .bind(now_ms())
    .execute(&ts.state().db.pool)
    .await
    .unwrap();
}

pub(crate) async fn run_now(api: &Api, name: &str) -> String {
    let run = api
        .post(
            &format!("/api/v1/policies/{name}/run"),
            &serde_json::json!({}),
        )
        .await;
    assert_eq!(run.status(), 200);
    let body: serde_json::Value = run.json().await.unwrap();
    body["jobs"][0]["id"].as_str().unwrap().to_string()
}

fn assigned(body: ServerBody) -> Option<(String, Option<SourceInstance>)> {
    match body {
        ServerBody::JobAssign(a) => Some((a.job_id, a.spec.and_then(|s| s.instance))),
        _ => None,
    }
}

pub(crate) async fn instance_job(agent: &mut Fake) -> (String, SourceInstance) {
    let (job, instance) = agent.recv(assigned).await;
    (job, instance.expect("the job names no instance"))
}

pub(crate) async fn start(agent: &Fake, job: &str) {
    agent
        .send(AgentBody::JobAccepted(JobAccepted {
            job_id: job.to_string(),
            started_at_ms: now_ms(),
        }))
        .await;
}

pub(crate) async fn succeed(agent: &mut Fake, job: &str, snapshot: &str) {
    start(agent, job).await;
    agent
        .send(AgentBody::JobFinished(finished(
            job,
            JobOutcome::Succeeded,
            snapshot,
        )))
        .await;
    assert_eq!(agent.recv(is_ack).await, job);
}

async fn column(pool: &AnyPool, sql: &'static str, id: &str) -> Option<String> {
    sqlx::query(sql)
        .bind(id)
        .fetch_optional(pool)
        .await
        .unwrap()
        .and_then(|row| row.try_get::<Option<String>, _>(0).unwrap())
}

async fn wait_state(pool: &AnyPool, id: &str, want: &str) {
    let reached = wait_until(Duration::from_secs(10), || async {
        column(pool, "SELECT state FROM jobs WHERE id = $1", id)
            .await
            .as_deref()
            == Some(want)
    })
    .await;
    assert!(reached, "job {id} did not reach '{want}'");
}

/// `(source_ref, source_meta_json)` of the jobs of a policy, by key.
async fn jobs_of(pool: &AnyPool, policy: &str) -> Vec<(String, String)> {
    sqlx::query(
        "SELECT source_ref, source_meta_json FROM jobs WHERE policy_id = $1 ORDER BY source_ref",
    )
    .bind(policy)
    .fetch_all(pool)
    .await
    .unwrap()
    .iter()
    .map(|r| {
        (
            r.get("source_ref"),
            r.get::<Option<String>, _>("source_meta_json")
                .unwrap_or_default(),
        )
    })
    .collect()
}

pub(crate) fn pg_meta() -> DbMeta {
    DbMeta {
        engine: DbEngine::Postgres,
        database: "app".into(),
        server_version: "16.4".into(),
        port: 5432,
        client_tool: "pg_dump".into(),
        client_version: "16.4".into(),
        db_size: 123_456_789,
        create: [
            ("encoding".to_owned(), "UTF8".to_owned()),
            ("locale_provider".to_owned(), "libc".to_owned()),
        ]
        .into(),
        globals: Some(GlobalsMode::NoPasswords),
        binlog: None,
        nontx: None,
        owner: Some("app_owner".into()),
        public_privs: Some("CT".into()),
        db_extra: vec![DbExtra::Acl, DbExtra::Comment],
    }
}

pub(crate) fn maria_meta() -> DbMeta {
    DbMeta {
        engine: DbEngine::Mariadb,
        database: "shop".into(),
        server_version: "11.4.2".into(),
        port: 3306,
        client_tool: "mariadb-dump".into(),
        client_version: "11.4.2".into(),
        db_size: 42,
        create: [
            ("charset".to_owned(), "utf8mb4".to_owned()),
            ("collation".to_owned(), "utf8mb4_general_ci".to_owned()),
        ]
        .into(),
        globals: None,
        binlog: Some(BinlogState::On {
            file: "mysql-bin.000012".into(),
            pos: 4711,
            gtid: Some("0-1-77".into()),
            gtid_in_dump: true,
        }),
        nontx: Some(NonTx {
            mode: NonTxMode::Warn,
            total: 12,
            tables: (0..11).map(|n| format!("t{n}(MyISAM)")).collect(),
        }),
        owner: None,
        public_privs: None,
        db_extra: Vec::new(),
    }
}

/// Writes a database snapshot of `backup` into the repository `main` and returns its id.
pub(crate) async fn write_db_snapshot(
    ts: &TestServer,
    host: &Host,
    backup: DbBackup,
    dump: &[u8],
) -> String {
    let store = LocalFsStore::new(ts.local_repo_root("main"));
    let repo = Repository::open(&store, PASSWORD).await.unwrap();
    let keys = repo.read_keys().write_keys(repo.config_hash());
    let mut writer = Writer::new(&store, keys, repo.config()).await.unwrap();
    let options = BackupOptions {
        hostname: Some(b"db1".to_vec()),
        agent_id: Some(host.id.as_bytes().to_vec()),
        ..BackupOptions::default()
    };
    let pending = writer
        .backup_db(backup, &mut Cursor::new(dump.to_vec()), options, &|_| {})
        .await
        .expect("database backup");
    let outcome = pending.commit(&mut writer).await.unwrap();
    hex32(&outcome.snapshot_id)
}

pub(crate) fn maria_backup(server_uuid: &str) -> DbBackup {
    DbBackup {
        key: SourceKey::mysql(server_uuid, "shop").unwrap(),
        meta: maria_meta(),
        side: b"CREATE USER 'a'@'%';\n".to_vec(),
    }
}

pub(crate) fn pg_backup(system_id: u64, oid: u32) -> DbBackup {
    DbBackup {
        key: SourceKey::postgres(system_id, oid).unwrap(),
        meta: pg_meta(),
        side: b"CREATE ROLE app_owner;\n".to_vec(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_jobs_one_job_per_database() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let host = enroll(&ts, &api, &repo, "db1").await;
        seed_policy(&ts, &repo, "pgs", &host, "    type: postgres\n").await;
        run_now(&api, "pgs").await;
        seed_facts(
            &ts,
            &host,
            &facts(vec![
                postgres("7", 5432, &["orders", "shop"]),
                postgres("8", 5433, &["orders"]),
            ]),
        )
        .await;

        let mut agent = Fake::connect_with(&ts, &host, &[PG_CAPABILITY]).await;
        let mut keys = Vec::new();
        for _ in 0..3 {
            let (job, instance) = instance_job(&mut agent).await;
            assert_eq!(instance.vmid, 0);
            succeed(&mut agent, &job, "").await;
            keys.push(instance.key);
        }
        keys.sort();
        assert_eq!(
            keys,
            ["postgres/7/16384", "postgres/7/16385", "postgres/8/16384"],
            "[{}]",
            backend.name()
        );
        let version = r#""engine":"postgres","server_version":"16.4"}"#;
        assert_eq!(
            jobs_of(&ts.state().db.pool, "pgs").await,
            [
                (
                    "postgres/7/16384".to_string(),
                    format!(r#"{{"database":"orders",{version}"#)
                ),
                (
                    "postgres/7/16385".to_string(),
                    format!(r#"{{"database":"shop",{version}"#)
                ),
                (
                    "postgres/8/16384".to_string(),
                    format!(r#"{{"database":"orders",{version}"#)
                ),
            ],
            "[{}]",
            backend.name()
        );
        assert!(
            agent
                .drain(Duration::from_millis(300))
                .await
                .into_iter()
                .all(|m| assigned(m).is_none()),
            "[{}] a fourth job",
            backend.name()
        );
        drop(agent);
        ts.stop().await;
    }
}

const PHYSICAL: &str = "    type: postgres\n    mode: physical\n";
const PHYSICAL_SCHEDULED: &str =
    "    type: postgres\n    mode: physical\n  schedule:\n    cron: \"0 3 * * *\"\n";

async fn error_of(pool: &AnyPool, job: &str) -> (Option<String>, Option<String>) {
    (
        column(pool, "SELECT error_code FROM jobs WHERE id = $1", job).await,
        column(pool, "SELECT error_message FROM jobs WHERE id = $1", job).await,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_jobs_physical_one_job_per_cluster() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let host = enroll(&ts, &api, &repo, "db1").await;
        seed_policy(&ts, &repo, "pgp", &host, PHYSICAL).await;
        run_now(&api, "pgp").await;
        seed_facts(
            &ts,
            &host,
            &facts(vec![
                postgres("7", 5432, &["orders", "shop"]),
                postgres("8", 5433, &["orders"]),
            ]),
        )
        .await;

        let mut agent = Fake::connect_with(&ts, &host, &[PG_CAPABILITY, PHYSICAL_CAPABILITY]).await;
        let mut keys = Vec::new();
        for _ in 0..2 {
            let (job, mode, instance) = agent
                .recv(|body| match body {
                    ServerBody::JobAssign(a) => {
                        let spec = a.spec?;
                        Some((a.job_id, spec.source?.mode, spec.instance?))
                    }
                    _ => None,
                })
                .await;
            assert_eq!(mode, "physical");
            succeed(&mut agent, &job, "").await;
            keys.push(instance.key);
        }
        keys.sort();
        assert_eq!(
            keys,
            ["postgres-cluster/7", "postgres-cluster/8"],
            "[{}]",
            backend.name()
        );
        assert_eq!(
            jobs_of(&ts.state().db.pool, "pgp").await,
            [
                (
                    "postgres-cluster/7".to_string(),
                    r#"{"port":"5432","server_version":"16.4"}"#.to_string()
                ),
                (
                    "postgres-cluster/8".to_string(),
                    r#"{"port":"5433","server_version":"16.4"}"#.to_string()
                ),
            ],
            "[{}]",
            backend.name()
        );
        drop(agent);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_jobs_physical_unreachable_cluster_leaves_the_run_partial() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let host = enroll(&ts, &api, &repo, "db1").await;
        seed_policy(&ts, &repo, "pgp", &host, PHYSICAL).await;
        let selector = run_now(&api, "pgp").await;
        let mut down = postgres("", 5433, &[]);
        down.unreachable = true;
        seed_facts(
            &ts,
            &host,
            &facts(vec![postgres("7", 5432, &["orders"]), down]),
        )
        .await;

        let mut agent = Fake::connect_with(&ts, &host, &[PG_CAPABILITY, PHYSICAL_CAPABILITY]).await;
        let (job, instance) = instance_job(&mut agent).await;
        assert_eq!(instance.key, "postgres-cluster/7");
        succeed(&mut agent, &job, "").await;
        let pool = &ts.state().db.pool;
        wait_state(pool, &selector, "failed").await;
        assert_eq!(
            error_of(pool, &selector).await.0.as_deref(),
            Some("source_unknown"),
            "[{}]",
            backend.name()
        );
        drop(agent);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_jobs_physical_agent_outdated() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let host = enroll(&ts, &api, &repo, "db1").await;
        seed_policy(&ts, &repo, "pgp", &host, PHYSICAL).await;
        let job = run_now(&api, "pgp").await;
        seed_facts(&ts, &host, &facts(vec![postgres("7", 5432, &["orders"])])).await;

        let mut agent = Fake::connect_with(&ts, &host, &[PG_CAPABILITY]).await;
        let pool = &ts.state().db.pool;
        wait_state(pool, &job, "failed").await;
        assert_eq!(
            error_of(pool, &job).await,
            (
                Some("source_agent_outdated".to_string()),
                Some(
                    "The agent on this host does not back up PostgreSQL clusters yet. Update the agent."
                        .to_string()
                )
            ),
            "[{}]",
            backend.name()
        );
        assert!(
            agent
                .drain(Duration::from_millis(300))
                .await
                .into_iter()
                .all(|m| assigned(m).is_none()),
            "[{}] the agent got the job",
            backend.name()
        );
        drop(agent);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_jobs_two_physical_policies_conflict() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let host = enroll(&ts, &api, &repo, "db1").await;
        seed_policy(&ts, &repo, "pg-main", &host, PHYSICAL_SCHEDULED).await;
        seed_policy(&ts, &repo, "pg-old", &host, PHYSICAL).await;
        let pool = &ts.state().db.pool;

        let both = lodestore_server::sources::physical::physical_policies(ts.state(), &host.id)
            .await
            .unwrap();
        let mut flags: Vec<(String, bool)> =
            both.into_iter().map(|p| (p.name, p.enabled)).collect();
        flags.sort();
        assert_eq!(
            flags,
            [("pg-main".to_string(), true), ("pg-old".to_string(), false)]
        );

        let job = run_now(&api, "pg-main").await;
        seed_facts(&ts, &host, &facts(vec![postgres("7", 5432, &["orders"])])).await;
        let mut agent = Fake::connect_with(&ts, &host, &[PG_CAPABILITY, PHYSICAL_CAPABILITY]).await;
        wait_state(pool, &job, "failed").await;
        let (code, message) = error_of(pool, &job).await;
        assert_eq!(
            code.as_deref(),
            Some("pg_physical_policy_conflict"),
            "[{}]",
            backend.name()
        );
        let message = message.unwrap();
        assert!(
            message.contains("pg-main") && message.contains("pg-old"),
            "{message}"
        );

        sqlx::query("DELETE FROM policies WHERE id = 'pg-old'")
            .execute(pool)
            .await
            .unwrap();
        run_now(&api, "pg-main").await;
        seed_facts(&ts, &host, &facts(vec![postgres("7", 5432, &["orders"])])).await;
        let (_, instance) = instance_job(&mut agent).await;
        assert_eq!(instance.key, "postgres-cluster/7");
        drop(agent);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_jobs_busy_instance_coalesced() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let host = enroll(&ts, &api, &repo, "db1").await;
        seed_policy(&ts, &repo, "pgs", &host, "    type: postgres\n").await;
        run_now(&api, "pgs").await;
        let pool = &ts.state().db.pool;
        let servers = facts(vec![postgres("7", 5432, &["orders", "shop"])]);
        seed_facts(&ts, &host, &servers).await;

        let mut agent = Fake::connect_with(&ts, &host, &[PG_CAPABILITY]).await;
        let (done, first) = instance_job(&mut agent).await;
        succeed(&mut agent, &done, "").await;
        let (running, second) = instance_job(&mut agent).await;
        start(&agent, &running).await;
        wait_state(pool, &running, "running").await;

        let again = run_now(&api, "pgs").await;
        seed_facts(&ts, &host, &servers).await;
        let expanded = wait_until(Duration::from_secs(10), || async {
            column(pool, "SELECT source_ref FROM jobs WHERE id = $1", &again)
                .await
                .is_some_and(|r| !r.is_empty())
        })
        .await;
        assert!(
            expanded,
            "[{}] the second run stayed unexpanded",
            backend.name()
        );
        assert_eq!(
            column(pool, "SELECT source_ref FROM jobs WHERE id = $1", &again)
                .await
                .as_deref(),
            Some(first.key.as_str()),
            "the database that is running is left alone"
        );
        let on_running: i64 =
            sqlx::query("SELECT COUNT(*) FROM jobs WHERE policy_id = 'pgs' AND source_ref = $1")
                .bind(&second.key)
                .fetch_one(pool)
                .await
                .unwrap()
                .get(0);
        assert_eq!(on_running, 1, "[{}]", backend.name());
        drop(agent);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_jobs_all_busy_is_coalesced() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let host = enroll(&ts, &api, &repo, "db1").await;
        seed_policy(&ts, &repo, "pgs", &host, "    type: postgres\n").await;
        run_now(&api, "pgs").await;
        let pool = &ts.state().db.pool;
        let servers = facts(vec![postgres("7", 5432, &["orders"])]);
        seed_facts(&ts, &host, &servers).await;

        let mut agent = Fake::connect_with(&ts, &host, &[PG_CAPABILITY]).await;
        let (running, _) = instance_job(&mut agent).await;
        start(&agent, &running).await;
        wait_state(pool, &running, "running").await;

        let again = run_now(&api, "pgs").await;
        seed_facts(&ts, &host, &servers).await;
        wait_state(pool, &again, "cancelled").await;
        assert_eq!(
            column(pool, "SELECT error_code FROM jobs WHERE id = $1", &again)
                .await
                .as_deref(),
            Some("coalesced")
        );
        assert_eq!(
            column(pool, "SELECT error_message FROM jobs WHERE id = $1", &again)
                .await
                .as_deref(),
            Some("Every selected database already has a job in progress.")
        );
        drop(agent);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_jobs_exclude_and_two_servers() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let host = enroll(&ts, &api, &repo, "db1").await;
        seed_policy(
            &ts,
            &repo,
            "mys",
            &host,
            "    type: mysql\n    excludeDatabases: [shop]\n",
        )
        .await;
        run_now(&api, "mys").await;
        seed_facts(
            &ts,
            &host,
            &facts(vec![
                server(
                    DatabaseKind::Mysql,
                    (MYSQL_SERVER, 3306, "8.4.1"),
                    false,
                    &["shop", "blog"],
                ),
                server(
                    DatabaseKind::Mysql,
                    (MARIA_SERVER, 3307, "11.4.2-MariaDB"),
                    true,
                    &["shop", "crm"],
                ),
            ]),
        )
        .await;

        let mut agent = Fake::connect_with(&ts, &host, &[MYSQL_CAPABILITY]).await;
        for _ in 0..2 {
            let (job, _) = instance_job(&mut agent).await;
            succeed(&mut agent, &job, "").await;
        }
        assert!(
            agent
                .drain(Duration::from_millis(300))
                .await
                .into_iter()
                .all(|m| assigned(m).is_none()),
            "[{}] a job for an excluded database",
            backend.name()
        );
        assert_eq!(
            jobs_of(&ts.state().db.pool, "mys").await,
            [
                (
                    format!("mysql/{MARIA_SERVER}/crm"),
                    r#"{"database":"crm","engine":"mariadb","server_version":"11.4.2-MariaDB"}"#
                        .to_string()
                ),
                (
                    format!("mysql/{MYSQL_SERVER}/blog"),
                    r#"{"database":"blog","engine":"mysql","server_version":"8.4.1"}"#.to_string()
                ),
            ],
            "[{}]",
            backend.name()
        );
        drop(agent);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_jobs_mysql_agent_outdated() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let host = enroll(&ts, &api, &repo, "db1").await;
        seed_policy(&ts, &repo, "mys", &host, "    type: mysql\n").await;
        let job = run_now(&api, "mys").await;
        seed_facts(
            &ts,
            &host,
            &facts(vec![server(
                DatabaseKind::Mysql,
                (MYSQL_SERVER, 3306, "8.4.1"),
                false,
                &["shop"],
            )]),
        )
        .await;

        let mut agent = Fake::connect_with(&ts, &host, &[PG_CAPABILITY]).await;
        let pool = &ts.state().db.pool;
        wait_state(pool, &job, "failed").await;
        assert_eq!(
            column(pool, "SELECT error_code FROM jobs WHERE id = $1", &job)
                .await
                .as_deref(),
            Some("source_agent_outdated")
        );
        let shown: serde_json::Value = api
            .get(&format!("/api/v1/jobs/{job}"))
            .await
            .json()
            .await
            .unwrap();
        assert_eq!(shown["error_detail"]["source_type"], "mysql");
        assert!(
            agent
                .drain(Duration::from_millis(300))
                .await
                .into_iter()
                .all(|m| assigned(m).is_none()),
            "[{}] the agent got the job",
            backend.name()
        );
        drop(agent);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_jobs_snapshot_label_comes_from_the_list() {
    for backend in backends() {
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let host = enroll(&ts, &api, &repo, "db1").await;
        seed_policy(&ts, &repo, "mys", &host, "    type: mysql\n").await;
        run_now(&api, "mys").await;
        seed_facts(
            &ts,
            &host,
            &facts(vec![server(
                DatabaseKind::Mysql,
                (MARIA_SERVER, 3306, "11.4.2"),
                true,
                &["shop"],
            )]),
        )
        .await;

        let mut agent = Fake::connect_with(&ts, &host, &[MYSQL_CAPABILITY]).await;
        let (job, instance) = instance_job(&mut agent).await;
        assert_eq!(instance.key, format!("mysql/{MARIA_SERVER}/shop"));
        let snapshot =
            write_db_snapshot(&ts, &host, maria_backup(MARIA_SERVER), b"-- dump\n").await;
        succeed(&mut agent, &job, &snapshot).await;

        let row = sqlx::query(
            "SELECT source_type, source_ref, source_label FROM snapshots WHERE id = $1",
        )
        .bind(&snapshot)
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap();
        assert_eq!(row.get::<String, _>("source_type"), "mysql");
        assert_eq!(
            row.get::<String, _>("source_ref"),
            format!("mysql/{MARIA_SERVER}/shop")
        );
        assert_eq!(
            row.get::<Option<String>, _>("source_label").as_deref(),
            Some("shop · MariaDB 11"),
            "[{}]",
            backend.name()
        );
        drop(agent);
        ts.stop().await;
    }
}

async fn finish_assigned(agent: &mut Fake, jobs: usize) {
    for _ in 0..jobs {
        let (job, _) = instance_job(agent).await;
        succeed(agent, &job, "").await;
    }
}

fn unlisted(port: u32) -> DatabaseServer {
    DatabaseServer {
        unreachable: true,
        server_id: String::new(),
        ..postgres("", port, &[])
    }
}

/// `(state, error_code, error_message)` of a job.
async fn outcome(pool: &AnyPool, id: &str) -> (String, String, String) {
    let row = sqlx::query("SELECT state, error_code, error_message FROM jobs WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap();
    let text = |column: &str| {
        row.try_get::<Option<String>, _>(column)
            .unwrap()
            .unwrap_or_default()
    };
    (row.get("state"), text("error_code"), text("error_message"))
}

async fn instances_of(pool: &AnyPool, policy: &str) -> Vec<String> {
    sqlx::query(
        "SELECT source_ref FROM jobs WHERE policy_id = $1 AND source_ref <> '' ORDER BY source_ref",
    )
    .bind(policy)
    .fetch_all(pool)
    .await
    .unwrap()
    .iter()
    .map(|r| r.get("source_ref"))
    .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_jobs_unlisted_server_fails_the_run() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let host = enroll(&ts, &api, &repo, "db1").await;
        let pool = &ts.state().db.pool;
        let mut agent = Fake::connect_with(&ts, &host, &[PG_CAPABILITY]).await;
        let listed = || postgres("7", 5432, &["orders", "shop"]);
        let both = ["postgres/7/16384", "postgres/7/16385"];

        seed_policy(&ts, &repo, "unlisted", &host, "    type: postgres\n").await;
        let run = run_now(&api, "unlisted").await;
        seed_facts(&ts, &host, &facts(vec![listed(), unlisted(5433)])).await;
        wait_state(pool, &run, "failed").await;
        finish_assigned(&mut agent, 2).await;
        let (_, code, message) = outcome(pool, &run).await;
        assert_eq!(code, "source_unknown", "[{name}]");
        for part in [
            "5433",
            "credentials file",
            "agent.yaml",
            "databases in the policy",
        ] {
            assert!(message.contains(part), "[{name}] {part}: {message}");
        }
        assert_eq!(instances_of(pool, "unlisted").await, both, "[{name}]");

        seed_policy(&ts, &repo, "cut", &host, "    type: postgres\n").await;
        let run = run_now(&api, "cut").await;
        let mut cut = facts(vec![listed()]);
        cut.databases_truncated = true;
        seed_facts(&ts, &host, &cut).await;
        wait_state(pool, &run, "failed").await;
        finish_assigned(&mut agent, 2).await;
        assert_eq!(outcome(pool, &run).await.1, "source_unknown", "[{name}]");
        assert_eq!(instances_of(pool, "cut").await, both, "[{name}]");

        seed_policy(&ts, &repo, "guests", &host, "    type: postgres\n").await;
        let run = run_now(&api, "guests").await;
        let mut guests = facts(vec![listed()]);
        guests.truncated = true;
        seed_facts(&ts, &host, &guests).await;
        let reached = wait_until(Duration::from_secs(10), || async {
            instances_of(pool, "guests").await == both
        })
        .await;
        assert!(reached, "[{name}] the jobs of the run");
        assert_ne!(
            outcome(pool, &run).await.0,
            "failed",
            "[{name}] a cut of guests"
        );
        drop(agent);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_jobs_named_database_missing_fails_the_run() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let host = enroll(&ts, &api, &repo, "db1").await;
        let pool = &ts.state().db.pool;
        let mut agent = Fake::connect_with(&ts, &host, &[PG_CAPABILITY]).await;
        seed_policy(
            &ts,
            &repo,
            "named",
            &host,
            "    type: postgres\n    databases: [orders, billing]\n",
        )
        .await;
        let run = run_now(&api, "named").await;
        seed_facts(&ts, &host, &facts(vec![postgres("7", 5432, &["orders"])])).await;
        wait_state(pool, &run, "failed").await;
        finish_assigned(&mut agent, 1).await;
        let (_, code, message) = outcome(pool, &run).await;
        assert_eq!(code, "source_not_found", "[{name}]");
        assert!(message.contains("billing"), "[{name}] {message}");
        assert!(!message.contains("orders"), "[{name}] {message}");
        assert_eq!(
            instances_of(pool, "named").await,
            ["postgres/7/16384"],
            "[{name}]"
        );

        seed_policy(
            &ts,
            &repo,
            "named-cut",
            &host,
            "    type: postgres\n    databases: [orders, billing]\n",
        )
        .await;
        let run = run_now(&api, "named-cut").await;
        let mut cut = facts(vec![postgres("7", 5432, &["orders"]), unlisted(5433)]);
        cut.databases_truncated = true;
        seed_facts(&ts, &host, &cut).await;
        wait_state(pool, &run, "failed").await;
        let (_, code, message) = outcome(pool, &run).await;
        assert_eq!(code, "source_unknown", "[{name}]");
        assert!(
            message.contains("billing") && message.contains("5433"),
            "[{name}] {message}"
        );
        drop(agent);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_jobs_named_databases_ignore_an_unlisted_server() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let host = enroll(&ts, &api, &repo, "db1").await;
        let pool = &ts.state().db.pool;
        let agent = Fake::connect_with(&ts, &host, &[PG_CAPABILITY]).await;
        seed_policy(
            &ts,
            &repo,
            "named",
            &host,
            "    type: postgres\n    databases: [orders]\n",
        )
        .await;
        let run = run_now(&api, "named").await;
        seed_facts(
            &ts,
            &host,
            &facts(vec![postgres("7", 5432, &["orders"]), unlisted(5433)]),
        )
        .await;
        let reached = wait_until(Duration::from_secs(10), || async {
            !instances_of(pool, "named").await.is_empty()
        })
        .await;
        assert!(reached, "[{name}] no job for orders");
        assert_eq!(
            instances_of(pool, "named").await,
            ["postgres/7/16384"],
            "[{name}]"
        );
        assert_ne!(outcome(pool, &run).await.0, "failed", "[{name}]");
        drop(agent);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_jobs_gap_path_needs_a_queued_selector() {
    use lodestore_server::grpc::dispatch::fail_selector_with_jobs;
    use lodestore_server::sources::Discovery;

    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let repo = ts.create_local_repository("main").await;
        let host = enroll(&ts, &api, &repo, "db1").await;
        let pool = &ts.state().db.pool;
        let found = Discovery::from_proto(&facts(vec![postgres("7", 5432, &["orders", "shop"])]));
        let keys = found.keys();
        let fail = |run: String| {
            let (state, found, keys) = (ts.state().clone(), found.clone(), keys.clone());
            async move {
                fail_selector_with_jobs(
                    &state,
                    &run,
                    ("postgres", "source_unknown", "gap"),
                    (&found, &keys),
                )
                .await
                .unwrap();
            }
        };

        seed_policy(&ts, &repo, "gone", &host, "    type: postgres\n").await;
        let run = run_now(&api, "gone").await;
        sqlx::query("UPDATE jobs SET state = 'cancelled' WHERE id = $1")
            .bind(&run)
            .execute(pool)
            .await
            .unwrap();
        fail(run.clone()).await;
        assert!(instances_of(pool, "gone").await.is_empty(), "[{name}]");
        assert_eq!(outcome(pool, &run).await.0, "cancelled", "[{name}]");

        seed_policy(&ts, &repo, "live", &host, "    type: postgres\n").await;
        let run = run_now(&api, "live").await;
        fail(run.clone()).await;
        assert_eq!(outcome(pool, &run).await.0, "failed", "[{name}]");
        assert_eq!(instances_of(pool, "live").await.len(), 2, "[{name}]");
        fail(run.clone()).await;
        assert_eq!(instances_of(pool, "live").await.len(), 2, "[{name}]");
        ts.stop().await;
    }
}
