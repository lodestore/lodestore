//! Retention of the WAL of a PostgreSQL cluster: what leaves below the oldest base backup, and
//! what never does.

use crate::common::{Backend, TestServer, backends};
use crate::gc_support::PASSWORD;
use crate::gc_support::{after_pause, age_packs, enable, pack_listing, start_cycle, steps};
use crate::guest_restore::set_capabilities;
use crate::pg_pitr_plan::{Env, backup_file_of, batch, env, history, segments};
use crate::pg_window::{Pg, SEG, SYSID, T0, start_in};

use std::collections::BTreeSet;

use lodestore_format::index::parse_hex32;
use lodestore_format::pg_physical::Lsn;
use lodestore_format::reader::{Reader, RestoreOptions};
use lodestore_format::repo::Repository;
use lodestore_format::store::{BlobStore, LocalFsStore};
use lodestore_policy::{BackupPolicy, parse_yaml};
use lodestore_server::catalog::retention::run_for_pair;
use lodestore_server::catalog::sync_repository;
use lodestore_server::catalog::wal_retention::{
    WAL_BATCHES_SQL, WAL_SIZES_SQL, forget_wal, forget_wal_up_to,
};
use lodestore_server::db::now_ms;
use lodestore_server::maintenance::gc::GcState;
use lodestore_server::maintenance::gc::cycle::StepOutcome;
use serde_json::{Value, json};
use sqlx::Row;

const JOB: &str = "ret-job";
/// What the host of the stand needs to restore and to let cleanup run.
const CAPS: &str = r#"["restore_v1","restore_roots_v1","pg_pitr_v1","gc_v1","shard_limit_v1"]"#;

fn policy(keep_last: u32) -> BackupPolicy {
    let yaml = format!(
        "apiVersion: lodestore.io/v1alpha1\nkind: BackupPolicy\nmetadata:\n  name: inst\n\
         spec:\n  repository: main\n  selector:\n    matchLabels:\n      env: test\n  \
         paths:\n    - /data\n  retention:\n    keepLast: {keep_last}\n"
    );
    parse_yaml(&yaml).unwrap()
}

/// A finished job that retention writes its log to.
async fn log_job(ts: &TestServer, host: &str, id: &str) {
    sqlx::query(
        "INSERT INTO jobs (id, host_id, source, state, spec, queued_at, kind) \
         VALUES ($1, $2, 'files', 'succeeded', $3, 0, 'backup')",
    )
    .bind(id)
    .bind(host)
    .bind(Vec::<u8>::new())
    .execute(&ts.state().db.pool)
    .await
    .unwrap();
}

/// The `(level, kind, message)` of every line about WAL in the log of a job.
async fn wal_lines(ts: &TestServer, job: &str) -> Vec<(String, String, String)> {
    sqlx::query(
        "SELECT level, kind, message FROM job_events WHERE job_id = $1 AND kind LIKE 'wal_%' \
         ORDER BY seq",
    )
    .bind(job)
    .fetch_all(&ts.state().db.pool)
    .await
    .unwrap()
    .iter()
    .map(|row| {
        (
            row.try_get("level").unwrap(),
            row.try_get("kind").unwrap(),
            row.try_get("message").unwrap(),
        )
    })
    .collect()
}

async fn count(ts: &TestServer, table: &str, column: &str, id: &str) -> i64 {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT COUNT(*) AS n FROM {table} WHERE {column} = $1"
    )))
    .bind(id)
    .fetch_one(&ts.state().db.pool)
    .await
    .unwrap()
    .try_get("n")
    .unwrap()
}

async fn in_bucket(store: &LocalFsStore) -> BTreeSet<String> {
    store
        .list("snapshots/")
        .await
        .unwrap()
        .into_iter()
        .map(|entry| entry.key.trim_start_matches("snapshots/").to_owned())
        .collect()
}

/// Reads every file of a snapshot out of the storage.
async fn read_all(store: &LocalFsStore, id: &str) {
    let repo = Repository::open(store, PASSWORD).await.unwrap();
    let mut reader = Reader::open(store, repo.read_keys().duplicate(), repo.config()).unwrap();
    let target = tempfile::tempdir().unwrap();
    let report = reader
        .restore(
            &parse_hex32(id).unwrap(),
            target.path(),
            &RestoreOptions::default(),
            &|_| {},
        )
        .await
        .unwrap_or_else(|error| panic!("{id}: {error}"));
    assert!(report.errors.is_empty(), "{id}: {:?}", report.errors);
}

/// Queues a restore, reads its plan to the end and every snapshot the plan names; returns the
/// base it restores from.
async fn restores_to(env: &Env, target: Value) -> String {
    let job = env.job(target).await;
    let got = env.read(&job).await;
    assert_eq!(got.error, None);
    assert!(got.last);
    let record: String = sqlx::query("SELECT restore_json FROM jobs WHERE id = $1")
        .bind(&job)
        .fetch_one(&env.pg.ts.state().db.pool)
        .await
        .unwrap()
        .try_get("restore_json")
        .unwrap();
    let record: Value = serde_json::from_str(&record).unwrap();
    let base = record["snapshot_id"].as_str().unwrap().to_owned();
    read_all(&env.store, &base).await;
    for batch in env.plan(&job).await.wal {
        read_all(&env.store, &batch.snapshot).await;
    }
    env.set_state(&job, "succeeded").await;
    base
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_a_kept_base_restores_after_retention_and_cleanup() {
    for backend in backends() {
        let name = backend.name();
        let env = env(&backend).await;
        let (ts, repo, host) = (&env.pg.ts, &env.pg.repo, &env.pg.host.id);
        let mut bases = Vec::new();
        for (age, segno) in [(4, 3), (3, 6), (2, 9), (1, 12)] {
            let id = env.base_in(segno).await;
            // retention and the window pick the newest by these
            sqlx::query("UPDATE pg_base_backups SET time_ms = $1 WHERE snapshot_id = $2")
                .bind(T0 - age * 60_000)
                .bind(&id)
                .execute(&ts.state().db.pool)
                .await
                .unwrap();
            sqlx::query("UPDATE snapshots SET received_at = $1, time_ms = $2 WHERE id = $3")
                .bind(now_ms() - age * 1000)
                .bind(T0 - age * 60_000)
                .bind(&id)
                .execute(&ts.state().db.pool)
                .await
                .unwrap();
            bases.push(id);
        }
        // one writer each, so that what only a forgotten batch holds is in packs of its own
        let mut batches = Vec::new();
        for (segs, base) in [
            (&[1, 2][..], None),
            (&[3, 4], Some(3)),
            (&[5, 6], Some(6)),
            (&[7, 8], None),
            (&[9, 10, 11], Some(9)),
            (&[12, 13], Some(12)),
        ] {
            let mut files = segments(1, segs);
            files.extend(base.map(|segno| backup_file_of(start_in(segno))));
            batches.extend(env.wal(vec![batch(files)]).await);
        }
        let fork = history(2, 1, 14 * SEG + 0x100, "no recovery target specified");
        let history = env.wal(vec![batch(vec![fork])]).await.remove(0);
        log_job(ts, host, JOB).await;

        let outcome = run_for_pair(ts.state(), &policy(1), host, JOB)
            .await
            .unwrap();

        assert_eq!(outcome.forgot, 6, "[{name}] two bases and four batches");
        assert_eq!(outcome.kept, 5, "[{name}] two bases and three batches");
        let kept = [&bases[2], &bases[3], &batches[4], &batches[5], &history];
        assert_eq!(
            in_bucket(&env.store).await,
            kept.into_iter().cloned().collect(),
            "[{name}]"
        );
        for id in bases[..2].iter().chain(&batches[..4]) {
            for (table, column) in [
                ("snapshots", "id"),
                ("pg_wal_files", "snapshot_id"),
                ("pg_facts", "snapshot_id"),
            ] {
                assert_eq!(
                    count(ts, table, column, id).await,
                    0,
                    "[{name}] {table} {id}"
                );
            }
        }
        let lines = wal_lines(ts, JOB).await;
        assert_eq!(lines.len(), 1, "[{name}] {lines:?}");
        let (level, kind, message) = &lines[0];
        assert_eq!((level.as_str(), kind.as_str()), ("info", "wal_forgotten"));
        assert!(message.contains("forgotten: 4"), "[{name}] {message}");
        assert!(message.contains("kept: 3"), "[{name}] {message}");
        assert!(message.contains(&bases[2]), "[{name}] {message}");

        let again = run_for_pair(ts.state(), &policy(1), host, JOB)
            .await
            .unwrap();
        assert_eq!(again.forgot, 0, "[{name}]");
        assert_eq!(wal_lines(ts, JOB).await.len(), 1, "[{name}]");

        let packs = pack_listing(&env.store).await;
        age_packs(&ts.local_repo_root("main"));
        set_capabilities(ts, &env.pg.host, CAPS).await;
        enable(ts, &env.api, repo).await;
        let cycle = start_cycle(&env.api, repo).await;
        let later = after_pause(ts, &cycle).await;
        assert_eq!(
            steps(ts, &cycle, later).await,
            StepOutcome::Finished(GcState::Done),
            "[{name}]"
        );
        assert!(
            pack_listing(&env.store).await.len() < packs.len(),
            "[{name}]"
        );

        assert_eq!(
            restores_to(&env, json!({ "kind": "immediate" })).await,
            bases[3],
            "[{name}]"
        );
        let before_newest = json!({ "kind": "lsn", "lsn": Lsn(10 * SEG + 0x100).to_string() });
        assert_eq!(
            restores_to(&env, before_newest).await,
            bases[2],
            "[{name}] the oldest base that is left"
        );
        for id in kept {
            read_all(&env.store, id).await;
        }
        env.pg.ts.stop().await;
    }
}

/// A stream in the database only, whose catalog is in step with its empty bucket.
async fn synced(backend: &Backend) -> Pg {
    let pg = Pg::start(backend).await;
    sync_repository(pg.ts.state(), &pg.repo).await.unwrap();
    log_job(&pg.ts, &pg.host.id, JOB).await;
    pg
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_a_pass_takes_the_oldest_up_to_its_limit() {
    for backend in backends() {
        let mut pg = synced(&backend).await;
        let name = backend.name();
        pg.base(10, 1, T0).await;
        let mut below = Vec::new();
        for segno in 3..8 {
            below.push(pg.wal(1, &[segno], &[]).await);
        }
        pg.wal(1, &[10, 11], &[]).await;
        let (state, repo, host) = (pg.ts.state(), &pg.repo, &pg.host.id);

        let pass = forget_wal_up_to(state, repo, host, SYSID, Some(JOB), 3)
            .await
            .unwrap();

        assert_eq!(pass.forgot, below[..3], "[{name}]");
        assert_eq!(
            (pass.kept, pass.left, &pass.stopped),
            (1, 2, &None),
            "[{name}]"
        );
        let lines = wal_lines(&pg.ts, JOB).await;
        assert_eq!(lines.len(), 1, "[{name}] {lines:?}");
        assert!(
            lines[0].2.contains("2 more wait for the next pass"),
            "[{name}] {lines:?}"
        );

        let next = forget_wal(state, repo, host, SYSID, None).await.unwrap();

        assert_eq!(next.forgot, below[3..], "[{name}]");
        assert_eq!((next.kept, next.left), (1, 0), "[{name}]");
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_its_queries_search_by_index() {
    let pg = Pg::start(&Backend::Sqlite).await;
    for (sql, searched) in [
        (WAL_BATCHES_SQL, "pg_wal_files_stream_idx"),
        (WAL_SIZES_SQL, "snapshot_id=?"),
    ] {
        let plan: Vec<String> =
            sqlx::query(sqlx::AssertSqlSafe(format!("EXPLAIN QUERY PLAN {sql}")))
                .bind("x")
                .bind("x")
                .bind("x")
                .fetch_all(&pg.ts.state().db.pool)
                .await
                .unwrap()
                .iter()
                .map(|row| row.try_get("detail").unwrap())
                .collect();
        assert!(
            plan.iter()
                .any(|d| d.starts_with("SEARCH") && d.contains(searched)),
            "{sql}: {plan:?}"
        );
        assert!(
            !plan.iter().any(|d| d.starts_with("SCAN pg_wal_files")),
            "{sql}: {plan:?}"
        );
    }
    pg.ts.stop().await;
}
