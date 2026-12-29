//! Retention of the WAL of a PostgreSQL cluster: what leaves below the oldest base backup, and
//! what never does.

use crate::common::{self, Backend, TestServer, backends, capture_logs, wait_until};
use crate::gc_support::PASSWORD;
use crate::gc_support::{after_pause, age_packs, enable, pack_listing, start_cycle, steps};
use crate::guest_restore::set_capabilities;
use crate::pg_pitr_plan::{Env, backup_file_of, batch, env, history, segments};
use crate::pg_window::{Pg, SEG, SYSID, T0, base_facts, snapshot_row, start_in, wal_file};
use crate::retention::{audited, outcome_of};

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use lodestore_format::crypto::Entropy;
use lodestore_format::index::{hex32, parse_hex32};
use lodestore_format::locks::RUNTIME_MARGIN;
use lodestore_format::pb;
use lodestore_format::pg_chain::BaseStateKind;
use lodestore_format::pg_physical::{Lsn, walfile_name};
use lodestore_format::reader::{Reader, RestoreOptions};
use lodestore_format::repo::Repository;
use lodestore_format::snapshot::{seal_snapshot, snapshot_object_key};
use lodestore_format::store::{BlobStore, LocalFsStore, put_named};
use lodestore_policy::{BackupPolicy, parse_yaml};
use lodestore_proto::agent::v1::JobSpec;
use lodestore_server::alerts;
use lodestore_server::catalog::anomaly;
use lodestore_server::catalog::pg_chain::{self, PlanLoss};
use lodestore_server::catalog::retention::{
    ForgetOutcome, forget_snapshot, plan_policy, run_for_pair,
};
use lodestore_server::catalog::wal_retention::{
    WAL_BATCHES_SQL, WAL_SIZES_SQL, WalBatch, WalHold, WalPlan, WalUnknown, continue_wal,
    forget_chunk, forget_wal, forget_wal_up_to, free_below, hold_with_unread_label, wal_holder,
    wal_plan,
};
use lodestore_server::catalog::{open_repository, sync_repository};
use lodestore_server::db::now_ms;
use lodestore_server::maintenance::attest::verify::repo_locks;
use lodestore_server::maintenance::gc::cycle::StepOutcome;
use lodestore_server::maintenance::gc::{self, GcState};
use prost::Message;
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

/// One tick of the loop of the server, as ten minutes from now.
async fn tick_in_ten_minutes(ts: &TestServer) {
    gc::tick_once(ts.state(), now_ms() + 11 * 60_000)
        .await
        .unwrap();
}

/// Waits until the WAL batches of the stand are as `done` wants them.
async fn wal_until(pg: &Pg, done: impl Fn(usize) -> bool, tick: bool) -> usize {
    for _ in 0..100 {
        if tick {
            tick_in_ten_minutes(&pg.ts).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let left = wal_ids(pg).await.len();
        if done(left) {
            return left;
        }
    }
    panic!("{} WAL batches are still there", wal_ids(pg).await.len());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_what_a_pass_leaves_goes_ten_minutes_later() {
    for backend in backends() {
        let (pg, _) = many(&backend, 9).await;
        let name = backend.name();
        let (state, repo, host) = (pg.ts.state(), &pg.repo, &pg.host.id);
        let pass = forget_wal_up_to(state, repo, host, SYSID, None, 3)
            .await
            .unwrap();
        assert_eq!((pass.forgot.len(), pass.left), (3, 6), "[{name}]");

        gc::tick_once(state, now_ms()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(wal_ids(&pg).await.len(), 6, "[{name}] too early");

        tick_in_ten_minutes(&pg.ts).await;
        // one tick goes on once, with the limit of the pass
        assert_eq!(wal_until(&pg, |left| left < 6, false).await, 3, "[{name}]");
        wal_until(&pg, |left| left == 0, true).await;
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_a_pass_the_sync_stopped_goes_on() {
    for backend in backends() {
        let stand = stored(&backend).await;
        let env = &stand.env;
        let name = backend.name();
        let (state, repo, host) = (env.pg.ts.state(), &env.pg.repo, &env.pg.host.id);
        let listing = env.pg.ts.local_repo_root("main").join("snapshots");
        chmod(&listing, 0o000);
        assert!(sync_repository(state, repo).await.is_err(), "[{name}]");
        let pass = forget_wal(state, repo, host, SYSID, None).await.unwrap();
        chmod(&listing, 0o755);
        assert!(pass.forgot.is_empty(), "[{name}] {pass:?}");

        wal_until(&env.pg, |left| left == 2, true).await;
        stand.env.pg.ts.stop().await;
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

#[test]
fn wal_retention_only_a_batch_wholly_below_the_boundary_is_free() {
    let batch = |last_segno, all_numbered, has_history| WalBatch {
        id: String::new(),
        last_segno,
        all_numbered,
        has_history,
        suspicious: false,
    };
    assert!(free_below(&batch(Some(8), true, false), 9));
    assert!(!free_below(&batch(Some(9), true, false), 9));
    assert!(!free_below(&batch(Some(8), false, false), 9));
    assert!(!free_below(&batch(None, false, false), 9));
    for boundary in [0, 9, u64::MAX] {
        assert!(!free_below(&batch(Some(1), true, true), boundary));
    }
}

/// Base backups in segments 3 and 9 and the WAL of segments 2 to 11, one segment a batch.
struct Two {
    pg: Pg,
    oldest: String,
    newer: String,
    /// The batch of segment 2 is the first.
    batches: Vec<String>,
}

/// `ends` are the segments of the bases whose `.backup` file is archived.
async fn two_bases(backend: &Backend, newer_tli: u32, ends: &[u64]) -> Two {
    let mut pg = synced(backend).await;
    let oldest = pg.base(3, 1, T0).await;
    let newer = pg.base(9, newer_tli, T0 + 1).await;
    let mut batches = Vec::new();
    for segno in 2..=11 {
        let end: Vec<(u64, u64)> = ends
            .iter()
            .filter(|&&s| s == segno)
            .map(|&s| (start_in(s), start_in(s) + 0x200))
            .collect();
        batches.push(pg.wal(1, &[segno], &end).await);
    }
    Two {
        pg,
        oldest,
        newer,
        batches,
    }
}

async fn sql(ts: &TestServer, statement: &str, binds: &[&str]) {
    let mut query = sqlx::query(sqlx::AssertSqlSafe(statement.to_owned()));
    for value in binds {
        query = query.bind(value.to_string());
    }
    query.execute(&ts.state().db.pool).await.unwrap();
}

/// A backup job of `source` of the cluster, as the dispatcher and the check leave one.
async fn job_of(ts: &TestServer, host: &str, source: &str, state: &str, verify: &str, id: &str) {
    let kind = if source == "wal" {
        "postgres-wal"
    } else {
        "postgres-cluster"
    };
    sqlx::query(
        "INSERT INTO jobs (id, host_id, source, source_ref, state, verify_state, spec, \
         queued_at, kind, snapshot_id) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'backup', $9)",
    )
    .bind(format!("{source}-{state}-{verify}"))
    .bind(host)
    .bind(source)
    .bind(format!("{kind}/{SYSID}"))
    .bind(state)
    .bind(verify)
    .bind(Vec::<u8>::new())
    .bind(T0 - 1)
    .bind((!id.is_empty()).then_some(id))
    .execute(&ts.state().db.pool)
    .await
    .unwrap();
}

async fn plan_of(pg: &Pg) -> WalPlan {
    wal_plan(
        pg.ts.state(),
        &pg.repo,
        &pg.host.id,
        SYSID,
        &BTreeSet::new(),
    )
    .await
    .unwrap()
}

async fn wal_ids(pg: &Pg) -> BTreeSet<String> {
    sqlx::query("SELECT id FROM snapshots WHERE host_id = $1 AND source_ref = $2")
        .bind(&pg.host.id)
        .bind(format!("postgres-wal/{SYSID}"))
        .fetch_all(&pg.ts.state().db.pool)
        .await
        .unwrap()
        .iter()
        .map(|row| row.try_get("id").unwrap())
        .collect()
}

/// Retention whose rules keep every base: only the WAL can go.
async fn retain(pg: &Pg) -> u64 {
    run_for_pair(pg.ts.state(), &policy(100), &pg.host.id, JOB)
        .await
        .unwrap()
        .forgot
}

/// Only the batch of segment 2 goes, and `base` in segment 3 is what holds the rest.
async fn holds_from_segment_3(two: &Two, case: &str) {
    let pg = &two.pg;
    let plan = plan_of(pg).await;
    let held = WalHold::From {
        base: two.oldest.clone(),
        start_lsn: Lsn(start_in(3)),
    };
    assert_eq!(plan.hold, held, "{case}");
    assert_eq!(plan.forget, two.batches[..1], "{case}");
    let mut left = wal_ids(pg).await;
    assert_eq!(retain(pg).await, 1, "{case}");
    left.remove(&two.batches[0]);
    assert_eq!(wal_ids(pg).await, left, "{case}");
}

async fn state_of(pg: &Pg, base: &str) -> Option<BaseStateKind> {
    let summary = pg_chain::window_summary(pg.ts.state(), &pg.repo, &pg.host.id, SYSID)
        .await
        .unwrap();
    let at = summary.index.bases.iter().position(|id| id == base)?;
    let state = summary
        .window
        .bases
        .iter()
        .find(|b| b.base as usize == at)?;
    Some(state.state)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_the_oldest_base_holds_the_wal_whatever_its_state() {
    for case in [
        "of another policy",
        "of a deleted policy",
        "manual",
        "suspicious",
        "failed a later check",
        "quarantined",
        "broken",
        "spoiled by a conflicting segment",
        "waiting for WAL",
        "on the old timeline",
    ] {
        for backend in backends() {
            let newer_tli = if case == "on the old timeline" { 2 } else { 1 };
            let ends: &[u64] = match case {
                "waiting for WAL" => &[9],
                "on the old timeline" => &[3],
                _ => &[3, 9],
            };
            let mut two = two_bases(&backend, newer_tli, ends).await;
            let case = format!("[{}] {case}", backend.name());
            let (oldest, newer) = (two.oldest.clone(), two.newer.clone());
            let ts = &two.pg.ts;
            let host = two.pg.host.id.clone();
            let update = |set: &'static str| format!("UPDATE snapshots SET {set} WHERE id = $1");
            match case.split("] ").nth(1).unwrap() {
                "of another policy" => {
                    sql(ts, &update("policy_name = 'other'"), &[&oldest]).await;
                }
                "of a deleted policy" => {
                    sql(ts, &update("policy_name = NULL"), &[&oldest]).await;
                }
                "manual" => sql(ts, &update("origin = 'manual'"), &[&oldest]).await,
                "suspicious" => sql(ts, &update("suspicious = 1"), &[&oldest]).await,
                "failed a later check" => {
                    job_of(ts, &host, "files", "succeeded", "failed", &oldest).await;
                }
                "quarantined" => {
                    sql(
                        ts,
                        "INSERT INTO gc_quarantine (repository_id, snapshot_id, object_key, \
                         reason, confirmable, detected_at) VALUES ($1, $2, 'k', 'r', 0, 0)",
                        &[&two.pg.repo, &oldest],
                    )
                    .await;
                }
                "broken" => {
                    let update = "UPDATE pg_base_backups SET complete = 0 WHERE snapshot_id = $1";
                    sql(ts, update, &[&oldest]).await;
                    assert_eq!(
                        state_of(&two.pg, &oldest).await,
                        Some(BaseStateKind::Broken),
                        "{case}"
                    );
                }
                "spoiled by a conflicting segment" => {
                    let name = walfile_name(1, 3, SEG);
                    let other = two.pg.wal_files(vec![wal_file(&name, [9; 32])]).await;
                    assert_ne!(
                        state_of(&two.pg, &oldest).await,
                        Some(BaseStateKind::Restorable),
                        "{case}"
                    );
                    // both contents of the name stay
                    holds_from_segment_3(&two, &case).await;
                    assert!(wal_ids(&two.pg).await.contains(&other), "{case}");
                    two.pg.ts.stop().await;
                    continue;
                }
                "waiting for WAL" => {
                    assert_eq!(
                        state_of(&two.pg, &oldest).await,
                        Some(BaseStateKind::WaitingWal),
                        "{case}"
                    );
                }
                "on the old timeline" => {
                    two.pg.history(2, (1, start_in(5) + 0x100)).await;
                    let segs: Vec<u64> = (5..=11).collect();
                    let end = (start_in(9), start_in(9) + 0x200);
                    two.pg.wal(2, &segs, &[end]).await;
                    assert_eq!(
                        state_of(&two.pg, &newer).await,
                        Some(BaseStateKind::Restorable),
                        "{case}"
                    );
                }
                other => panic!("{other}"),
            }
            holds_from_segment_3(&two, &case).await;
            two.pg.ts.stop().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_nothing_goes_while_something_is_unknown() {
    for case in [
        "a base without facts",
        "a malformed base",
        "a base that failed its first check",
        "a base held with an unread label",
        "a base being made",
        "a base being checked",
        "a stuck WAL check",
        "two segment sizes",
    ] {
        for backend in backends() {
            let mut two = two_bases(&backend, 1, &[3, 9]).await;
            let case = format!("[{}] {case}", backend.name());
            let ts = &two.pg.ts;
            let (repo, host) = (two.pg.repo.clone(), two.pg.host.id.clone());
            let bad = format!("{:064x}", 0xbad);
            let cluster = format!("postgres-cluster/{SYSID}");
            let row = || snapshot_row(ts, &repo, &host, &bad, &cluster, T0);
            let unsigned = "UPDATE snapshots SET verified_at = NULL, verified_by = NULL \
                            WHERE id = $1";
            let label = (WalUnknown::LabelUnread, Some(bad.clone()));
            let (why, snapshot) = match case.split("] ").nth(1).unwrap() {
                "a base without facts" => {
                    row().await;
                    (WalUnknown::SnapshotsUnread, None)
                }
                "a malformed base" => {
                    row().await;
                    sql(
                        ts,
                        "INSERT INTO pg_facts (repository_id, snapshot_id, state, \
                         verified_at_ms) VALUES ($1, $2, 'malformed', 1)",
                        &[&repo, &bad],
                    )
                    .await;
                    label
                }
                "a base that failed its first check" => {
                    row().await;
                    sql(ts, unsigned, &[&bad]).await;
                    job_of(ts, &host, "files", "succeeded", "failed", &bad).await;
                    label
                }
                "a base held with an unread label" => {
                    row().await;
                    sql(ts, unsigned, &[&bad]).await;
                    let mut tx = ts.state().db.pool.begin().await.unwrap();
                    hold_with_unread_label(&mut tx, &repo, &host, &bad, SYSID, T0)
                        .await
                        .unwrap();
                    tx.commit().await.unwrap();
                    label
                }
                "a base being made" => {
                    job_of(ts, &host, "files", "running", "", "").await;
                    (WalUnknown::BaseRunning, None)
                }
                "a base being checked" => {
                    job_of(ts, &host, "files", "succeeded", "pending", "").await;
                    (WalUnknown::BaseRunning, None)
                }
                "a stuck WAL check" => {
                    job_of(ts, &host, "wal", "succeeded", "pending", "").await;
                    (WalUnknown::WalUnchecked, None)
                }
                "two segment sizes" => {
                    let mut file = wal_file(&walfile_name(1, 20, SEG), [7; 32]);
                    file.size = 2 * SEG;
                    two.pg.wal_files(vec![file]).await;
                    (WalUnknown::SegmentSizes, None)
                }
                other => panic!("{other}"),
            };
            common::store_rows(&two.pg.ts).await;
            let pg = &two.pg;

            let plan = plan_of(pg).await;
            let unknown = WalHold::Unknown {
                why,
                snapshot: snapshot.clone(),
            };
            assert_eq!(plan.hold, unknown, "{case}");
            assert!(plan.forget.is_empty(), "{case}");
            let before = wal_ids(pg).await;
            assert_eq!(retain(pg).await, 0, "{case}");
            assert_eq!(wal_ids(pg).await, before, "{case}");

            let lines = wal_lines(&pg.ts, JOB).await;
            assert_eq!(lines.len(), 1, "{case}: {lines:?}");
            let (level, kind, message) = &lines[0];
            let passes = matches!(why, WalUnknown::BaseRunning);
            let expected = if passes { "info" } else { "warning" };
            assert_eq!(
                (level.as_str(), kind.as_str()),
                (expected, "wal_kept"),
                "{case}"
            );
            if let Some(id) = snapshot {
                assert!(message.contains(&id), "{case}: {message}");
            }
            two.pg.ts.stop().await;
        }
    }
}

/// The agent of an interrupted job may still be running it, for as long as cleanup waits for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_an_interrupted_base_backup_holds_the_wal_until_its_time_is_up() {
    for backend in backends() {
        let two = two_bases(&backend, 1, &[3, 9]).await;
        let case = format!("[{}]", backend.name());
        let (pg, ts) = (&two.pg, &two.pg.ts);
        job_of(ts, &pg.host.id, "files", "interrupted", "", "").await;
        let limit = Duration::from_secs(3600);
        let spec = JobSpec {
            max_runtime_s: limit.as_secs(),
            ..Default::default()
        };
        let began = async |ago: Duration| {
            sqlx::query("UPDATE jobs SET started_at = $1, spec = $2 WHERE state = 'interrupted'")
                .bind(now_ms() - i64::try_from(ago.as_millis()).unwrap())
                .bind(spec.encode_to_vec())
                .execute(&ts.state().db.pool)
                .await
                .unwrap();
        };

        began(limit).await;
        let running = WalHold::Unknown {
            why: WalUnknown::BaseRunning,
            snapshot: None,
        };
        assert_eq!(plan_of(pg).await.hold, running, "{case}");
        let before = wal_ids(pg).await;
        assert_eq!(retain(pg).await, 0, "{case}");
        assert_eq!(wal_ids(pg).await, before, "{case}");

        began(limit + RUNTIME_MARGIN + Duration::from_secs(60)).await;
        holds_from_segment_3(&two, &case).await;
        two.pg.ts.stop().await;
    }
}

/// A preview reads the holder after the plan: a base deleted in between is no failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_a_holder_deleted_since_the_plan_is_a_catalog_that_moved() {
    for backend in backends() {
        let two = two_bases(&backend, 1, &[3, 9]).await;
        let (pg, case) = (&two.pg, format!("[{}]", backend.name()));
        let mut plan = plan_of(pg).await;
        sql(
            &pg.ts,
            "DELETE FROM snapshots WHERE id = $1",
            &[&two.oldest],
        )
        .await;
        let gone = "DELETE FROM pg_base_backups WHERE snapshot_id = $1";
        sql(&pg.ts, gone, &[&two.oldest]).await;

        let stream = (pg.host.id.as_str(), SYSID);
        let holder = wal_holder(pg.ts.state(), &pg.repo, stream, &mut plan, "inst", false)
            .await
            .unwrap();

        assert!(holder.is_none(), "{case}: {holder:?}");
        let moved = WalHold::Unknown {
            why: WalUnknown::CatalogSync,
            snapshot: None,
        };
        assert_eq!((plan.hold, plan.keep), (moved, 10), "{case}");
        assert!(plan.forget.is_empty(), "{case}");
        two.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_a_cluster_without_a_base_keeps_all_its_wal() {
    for backend in backends() {
        let mut two = two_bases(&backend, 1, &[3, 9]).await;
        let name = backend.name();
        let mut tx = two.pg.ts.state().db.pool.begin().await.unwrap();
        for id in [&two.oldest, &two.newer] {
            sqlx::query("DELETE FROM snapshots WHERE id = $1")
                .bind(id)
                .execute(&mut *tx)
                .await
                .unwrap();
            pg_chain::drop_facts(&mut tx, &two.pg.repo, id)
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();
        for sizes in [1, 2] {
            if sizes == 2 {
                let mut file = wal_file(&walfile_name(1, 20, SEG), [7; 32]);
                file.size = 2 * SEG;
                two.pg.wal_files(vec![file]).await;
            }
            let plan = plan_of(&two.pg).await;
            assert_eq!(plan.hold, WalHold::NoBase, "[{name}] {sizes}");
            assert!(plan.forget.is_empty(), "[{name}] {sizes}");
            let before = wal_ids(&two.pg).await;
            assert_eq!(retain(&two.pg).await, 0, "[{name}] {sizes}");
            assert_eq!(wal_ids(&two.pg).await, before, "[{name}] {sizes}");
        }
        assert!(wal_lines(&two.pg.ts, JOB).await.is_empty(), "[{name}]");
        two.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_a_cluster_without_wal_has_no_line() {
    for backend in backends() {
        let mut pg = synced(&backend).await;
        pg.base(3, 1, T0).await;
        job_of(&pg.ts, &pg.host.id, "files", "running", "", "").await;

        assert_eq!(retain(&pg).await, 0, "[{}]", backend.name());

        assert!(
            wal_lines(&pg.ts, JOB).await.is_empty(),
            "[{}]",
            backend.name()
        );
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_other_streams_and_unread_batches_do_not_move_the_boundary() {
    for backend in backends() {
        let two = two_bases(&backend, 1, &[3, 9]).await;
        let case = format!("[{}]", backend.name());
        let (ts, repo, host) = (&two.pg.ts, &two.pg.repo, &two.pg.host.id);
        common::seed_agent(ts, repo, "h2", "[]").await;
        for (n, at, sysid) in [(1, "h2", SYSID), (2, host.as_str(), SYSID + 1)] {
            let id = format!("{:064x}", 0xbad + n);
            let source = format!("postgres-cluster/{sysid}");
            snapshot_row(ts, repo, at, &id, &source, T0).await;
            base_facts(ts, repo, at, (sysid, &id), (start_in(1), 1, true)).await;
        }
        // one the server did not sign, and one it signed and could not parse
        let wal = format!("postgres-wal/{SYSID}");
        let (unsigned, malformed) = (format!("{:064x}", 0xc1), format!("{:064x}", 0xc2));
        for id in [&unsigned, &malformed] {
            snapshot_row(ts, repo, host, id, &wal, T0).await;
        }
        sql(
            ts,
            "UPDATE snapshots SET verified_at = NULL, verified_by = NULL WHERE id = $1",
            &[&unsigned],
        )
        .await;
        sql(
            ts,
            "INSERT INTO pg_facts (repository_id, snapshot_id, state, verified_at_ms) \
             VALUES ($1, $2, 'malformed', 1)",
            &[repo, &malformed],
        )
        .await;

        common::store_rows(&two.pg.ts).await;
        holds_from_segment_3(&two, &case).await;

        let left = wal_ids(&two.pg).await;
        assert!(
            left.contains(&unsigned) && left.contains(&malformed),
            "{case}"
        );
        two.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_a_hold_with_an_unread_label_is_no_base_of_the_chain() {
    for backend in backends() {
        let env = env(&backend).await;
        let name = backend.name();
        let (ts, repo, host) = (&env.pg.ts, &env.pg.repo, &env.pg.host.id);
        let base = env.base().await;
        let mut files = segments(1, &[3, 4, 5]);
        files.push(backup_file_of(start_in(3)));
        env.wal(vec![batch(files)]).await;
        let held = format!("{:064x}", 0xbad);
        let cluster = format!("postgres-cluster/{SYSID}");
        snapshot_row(ts, repo, host, &held, &cluster, T0).await;
        sql(
            ts,
            "UPDATE snapshots SET verified_at = NULL, verified_by = NULL WHERE id = $1",
            &[&held],
        )
        .await;
        let seen = || async {
            (
                pg_chain::load_chain(ts.state(), repo, host, SYSID)
                    .await
                    .unwrap(),
                pg_chain::unread_snapshots(ts.state(), repo, host, SYSID)
                    .await
                    .unwrap(),
                env.pg.window().await,
            )
        };
        let before = seen().await;

        let mut tx = ts.state().db.pool.begin().await.unwrap();
        for _twice in 0..2 {
            hold_with_unread_label(&mut tx, repo, host, &held, SYSID, T0)
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();

        assert_eq!(seen().await, before, "[{name}]");
        let summary = pg_chain::window_summary(ts.state(), repo, host, SYSID)
            .await
            .unwrap();
        assert_eq!(summary.index.bases, std::slice::from_ref(&base), "[{name}]");
        alerts::tick(ts.state(), now_ms()).await.unwrap();
        let alerts: i64 = sqlx::query("SELECT COUNT(*) AS n FROM alerts WHERE type = $1")
            .bind("wal_chain_gap")
            .fetch_one(&ts.state().db.pool)
            .await
            .unwrap()
            .try_get("n")
            .unwrap();
        assert_eq!(alerts, 0, "[{name}]");

        let job = env.job(json!({ "kind": "immediate" })).await;
        let record: String = sqlx::query("SELECT restore_json FROM jobs WHERE id = $1")
            .bind(&job)
            .fetch_one(&ts.state().db.pool)
            .await
            .unwrap()
            .try_get("restore_json")
            .unwrap();
        let record: Value = serde_json::from_str(&record).unwrap();
        assert_eq!(record["snapshot_id"], base, "[{name}]");
        let plan = env.plan(&job).await;
        let loss = pg_chain::lost_from_plan(ts.state(), repo, host, SYSID, &held, &plan)
            .await
            .unwrap();
        assert_eq!(loss, Some(PlanLoss::Base), "[{name}]");
        env.pg.ts.stop().await;
    }
}

fn chmod(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Base backups in segments 3 and 9 and three batches below the second, all with their objects.
struct Stored {
    env: Env,
    oldest: String,
    /// Segments 1, 2 and 3.
    batches: Vec<String>,
}

async fn stored(backend: &Backend) -> Stored {
    let env = env(backend).await;
    let oldest = env.base().await;
    env.base_in(9).await;
    let mut batches = Vec::new();
    for segs in [&[1][..], &[2], &[3], &[9]] {
        let mut files = segments(1, segs);
        if matches!(segs[0], 3 | 9) {
            files.push(backup_file_of(start_in(segs[0])));
        }
        batches.extend(env.wal(vec![batch(files)]).await);
    }
    batches.truncate(3);
    sync_repository(env.pg.ts.state(), &env.pg.repo)
        .await
        .unwrap();
    log_job(&env.pg.ts, &env.pg.host.id, JOB).await;
    Stored {
        env,
        oldest,
        batches,
    }
}

/// Writes `bytes` under the name a snapshot of them has; returns the name.
fn plant(root: &Path, bytes: &[u8]) -> String {
    let id = hex32(blake3::hash(bytes).as_bytes());
    std::fs::write(root.join("snapshots").join(&id), bytes).unwrap();
    id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_a_manifest_that_cannot_be_read_stops_the_pass() {
    for backend in backends() {
        let stand = stored(&backend).await;
        let (env, oldest) = (&stand.env, &stand.oldest);
        let name = backend.name();
        let (ts, repo, host) = (&env.pg.ts, &env.pg.repo, &env.pg.host.id);
        // the catalog lost the oldest base and the storage does not give it now
        sql(ts, "DELETE FROM snapshots WHERE id = $1", &[oldest]).await;
        let manifest = ts.local_repo_root("main").join("snapshots").join(oldest);
        chmod(&manifest, 0o000);
        sync_repository(ts.state(), repo).await.unwrap();
        let before = in_bucket(&env.store).await;

        run_for_pair(ts.state(), &policy(100), host, JOB)
            .await
            .unwrap();

        assert_eq!(in_bucket(&env.store).await, before, "[{name}]");
        let unread = WalHold::Unknown {
            why: WalUnknown::ManifestUnread,
            snapshot: Some(oldest.clone()),
        };
        assert_eq!(plan_of(&env.pg).await.hold, unread, "[{name}]");
        let lines = wal_lines(ts, JOB).await;
        assert_eq!(lines.len(), 1, "[{name}] {lines:?}");
        assert_eq!(lines[0].0, "warning", "[{name}]");
        assert!(lines[0].2.contains(oldest), "[{name}] {lines:?}");

        chmod(&manifest, 0o644);
        let outcome = run_for_pair(ts.state(), &policy(100), host, JOB)
            .await
            .unwrap();

        assert_eq!(outcome.forgot, 2, "[{name}]");
        let held = WalHold::From {
            base: oldest.clone(),
            start_lsn: Lsn(start_in(3)),
        };
        assert_eq!(plan_of(&env.pg).await.hold, held, "[{name}]");
        assert!(
            in_bucket(&env.store).await.contains(&stand.batches[2]),
            "[{name}]"
        );
        stand.env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_only_a_manifest_of_a_newer_version_among_bad_objects_stops_the_pass() {
    for backend in backends() {
        let stand = stored(&backend).await;
        let env = &stand.env;
        let name = backend.name();
        let (state, repo, host) = (env.pg.ts.state(), &env.pg.repo, &env.pg.host.id);
        let root = env.pg.ts.local_repo_root("main");
        plant(&root, b"not a snapshot");
        std::fs::write(root.join("snapshots/hello"), b"nor this").unwrap();
        sync_repository(state, repo).await.unwrap();

        let pass = forget_wal_up_to(state, repo, host, SYSID, None, 1)
            .await
            .unwrap();
        assert_eq!(pass.forgot, stand.batches[..1], "[{name}]");

        let newer = pb::SnapshotEnvelope {
            version: 99,
            ..Default::default()
        };
        let id = plant(&root, &newer.encode_to_vec());
        let pass = forget_wal(state, repo, host, SYSID, None).await.unwrap();

        assert!(pass.forgot.is_empty(), "[{name}] {pass:?}");
        let unread = WalHold::Unknown {
            why: WalUnknown::ManifestUnread,
            snapshot: Some(id),
        };
        assert_eq!(plan_of(&env.pg).await.hold, unread, "[{name}]");
        stand.env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_a_failed_sync_stops_the_pass() {
    for backend in backends() {
        let stand = stored(&backend).await;
        let env = &stand.env;
        let name = backend.name();
        let (state, repo, host) = (env.pg.ts.state(), &env.pg.repo, &env.pg.host.id);
        let listing = env.pg.ts.local_repo_root("main").join("snapshots");
        chmod(&listing, 0o000);
        assert!(sync_repository(state, repo).await.is_err(), "[{name}]");

        let pass = forget_wal(state, repo, host, SYSID, Some(JOB))
            .await
            .unwrap();

        chmod(&listing, 0o755);
        assert!(pass.forgot.is_empty(), "[{name}] {pass:?}");
        let lines = wal_lines(&env.pg.ts, JOB).await;
        assert_eq!(lines.len(), 1, "[{name}] {lines:?}");
        assert_eq!(
            (lines[0].0.as_str(), lines[0].1.as_str()),
            ("info", "wal_kept"),
            "[{name}]"
        );
        let pass = forget_wal(state, repo, host, SYSID, None).await.unwrap();
        assert_eq!(pass.forgot, stand.batches[..2], "[{name}]");
        stand.env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_a_server_just_started_syncs_before_it_deletes() {
    for backend in backends() {
        let mut pg = Pg::start(&backend).await;
        let name = backend.name();
        pg.base(3, 1, T0).await;
        pg.wal(1, &[2], &[]).await;
        let unsynced = WalHold::Unknown {
            why: WalUnknown::CatalogSync,
            snapshot: None,
        };
        assert_eq!(plan_of(&pg).await.hold, unsynced, "[{name}]");

        assert_eq!(retain(&pg).await, 1, "[{name}]");

        pg.ts.stop().await;
    }
}

/// A base in segment 200 and the WAL of segments 1 to `batches`, one segment a batch.
async fn many(backend: &Backend, batches: u64) -> (Pg, Vec<String>) {
    let mut pg = synced(backend).await;
    pg.base(200, 1, T0).await;
    let mut ids = Vec::new();
    for segno in 1..=batches {
        ids.push(pg.wal(1, &[segno], &[]).await);
    }
    (pg, ids)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_a_chunk_is_checked_again_before_it_goes() {
    for backend in backends() {
        let (mut pg, ids) = many(&backend, 6).await;
        let name = backend.name();
        let state = pg.ts.state().clone();
        let (repo, host) = (pg.repo.clone(), pg.host.id.clone());
        let source = Arc::new(open_repository(&state, &repo).await.unwrap());
        let planned = Lsn(start_in(200));
        let chunk = |ids: &[String]| {
            let (state, source, repo, host) = (&state, &source, &repo, &host);
            let ids = ids.to_vec();
            async move {
                forget_chunk(state, source, repo, host, SYSID, planned, &ids)
                    .await
                    .unwrap()
            }
        };
        let first = chunk(&ids[..2]).await;
        assert_eq!(first.forgot, ids[..2], "[{name}]");
        assert!(first.stopped.is_none(), "[{name}]");
        let stops_with = |got: lodestore_server::catalog::wal_retention::WalChunk, why: &str| {
            assert!(got.forgot.is_empty(), "[{name}] {why}");
            let reason = got.stopped.expect("a reason").reason;
            assert!(reason.contains(why), "[{name}] {reason}");
        };

        let sync = state.catalog.hold(&repo).await;
        stops_with(chunk(&ids[2..4]).await, "not in step");
        sync.release(0);

        job_of(&pg.ts, &host, "files", "running", "", "").await;
        stops_with(chunk(&ids[2..4]).await, "running");
        sql(&pg.ts, "DELETE FROM jobs WHERE state = 'running'", &[]).await;

        let earlier = pg.base(4, 1, T0).await;
        stops_with(chunk(&ids[2..4]).await, &earlier);

        assert_eq!(wal_ids(&pg).await, ids[2..].iter().cloned().collect());
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_the_lock_of_the_bases_is_free_between_chunks() {
    for interfere in [false, true] {
        for backend in backends() {
            let (pg, ids) = many(&backend, 120).await;
            let case = format!("[{}] {interfere}", backend.name());
            let state = pg.ts.state().clone();
            let (repo, host) = (pg.repo.clone(), pg.host.id.clone());
            let synced_at = || async {
                sqlx::query("SELECT last_sync_at FROM catalog_state")
                    .fetch_one(&state.db.pool)
                    .await
                    .unwrap()
                    .try_get::<i64, _>("last_sync_at")
                    .unwrap()
            };
            sql(&pg.ts, "UPDATE catalog_state SET last_sync_at = 1", &[]).await;
            let locks = repo_locks(&repo);
            let held = locks.bases.write().await;
            let pass = tokio::spawn({
                let (state, repo, host) = (state.clone(), repo.clone(), host.clone());
                async move { forget_wal(&state, &repo, &host, SYSID, Some(JOB)).await }
            });
            assert!(
                common::wait_until(Duration::from_secs(30), async || synced_at().await > 1).await
            );
            tokio::time::sleep(Duration::from_secs(1)).await;

            // the first chunk is in the queue of the lock and goes before this asks again
            drop(held);
            let held = locks.bases.write().await;

            assert_eq!(wal_ids(&pg).await.len(), 70, "{case}");
            assert!(!pass.is_finished(), "{case}");
            if interfere {
                job_of(&pg.ts, &host, "files", "running", "", "").await;
            }
            drop(held);
            let pass = pass.await.unwrap().unwrap();

            let gone = if interfere { 50 } else { 120 };
            assert_eq!(pass.forgot, ids[..gone], "{case}");
            assert_eq!(pass.left, 120 - gone as u64, "{case}");
            assert_eq!(pass.stopped.is_some(), interfere, "{case}");
            let lines = wal_lines(&pg.ts, JOB).await;
            assert_eq!(lines.len(), 1, "{case}: {lines:?}");
            assert_eq!(
                (lines[0].0.as_str(), lines[0].1.as_str()),
                ("info", "wal_forgotten"),
                "{case}"
            );
            assert!(
                lines[0].2.contains(&format!("forgotten: {gone}")),
                "{case}: {lines:?}"
            );
            pg.ts.stop().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_a_pass_with_nothing_to_delete_leaves_the_bucket_alone() {
    for backend in backends() {
        let mut pg = synced(&backend).await;
        let name = backend.name();
        pg.base(3, 1, T0).await;
        pg.wal(1, &[3], &[]).await;
        sql(&pg.ts, "UPDATE catalog_state SET last_sync_at = 1", &[]).await;

        assert_eq!(retain(&pg).await, 0, "[{name}]");

        let at: i64 = sqlx::query("SELECT last_sync_at FROM catalog_state")
            .fetch_one(&pg.ts.state().db.pool)
            .await
            .unwrap()
            .try_get("last_sync_at")
            .unwrap();
        assert_eq!(at, 1, "[{name}]");
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_a_pass_finishes_what_a_stopped_server_began() {
    for backend in backends() {
        let stand = stored(&backend).await;
        let env = &stand.env;
        let name = backend.name();
        let (state, repo, host) = (env.pg.ts.state(), &env.pg.repo, &env.pg.host.id);
        let id = &stand.batches[0];
        sql(
            &env.pg.ts,
            "INSERT INTO forgotten_snapshots (id, repository_id, forgotten_at) VALUES ($1, $2, 1)",
            &[id, repo],
        )
        .await;
        std::fs::remove_file(env.pg.ts.local_repo_root("main").join("snapshots").join(id)).unwrap();

        let pass = forget_wal(state, repo, host, SYSID, None).await.unwrap();

        assert_eq!(pass.forgot, stand.batches[..2], "[{name}]");
        assert_eq!(
            count(&env.pg.ts, "snapshots", "id", id).await,
            0,
            "[{name}]"
        );
        stand.env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_a_batch_the_storage_keeps_stays_in_the_catalog() {
    for backend in backends() {
        let stand = stored(&backend).await;
        let env = &stand.env;
        let name = backend.name();
        let (ts, repo, host) = (&env.pg.ts, &env.pg.repo, &env.pg.host.id);
        let first = forget_wal_up_to(ts.state(), repo, host, SYSID, None, 1)
            .await
            .unwrap();
        assert_eq!(first.forgot, stand.batches[..1], "[{name}]");
        let listing = ts.local_repo_root("main").join("snapshots");
        chmod(&listing, 0o500);

        let pass = forget_wal(ts.state(), repo, host, SYSID, Some(JOB)).await;

        chmod(&listing, 0o755);
        let pass = pass.unwrap();
        assert!(pass.forgot.is_empty(), "[{name}] {pass:?}");
        assert_eq!((pass.kept, pass.left), (2, 1), "[{name}]");
        assert!(pass.stopped.is_some(), "[{name}]");
        let kept = &stand.batches[1];
        for (table, column, n) in [
            ("snapshots", "id", 1),
            ("forgotten_snapshots", "id", 0),
            ("snapshot_tombstones", "id", 0),
        ] {
            assert_eq!(count(ts, table, column, kept).await, n, "[{name}] {table}");
        }
        assert!(
            count(ts, "pg_wal_files", "snapshot_id", kept).await > 0,
            "[{name}]"
        );
        let lines = wal_lines(ts, JOB).await;
        assert_eq!(lines.len(), 1, "[{name}] {lines:?}");
        assert_eq!(
            (lines[0].0.as_str(), lines[0].1.as_str()),
            ("warning", "wal_kept"),
            "[{name}]"
        );
        assert!(lines[0].2.contains("3 stay"), "[{name}] {lines:?}");
        assert!(
            lines[0].2.contains("the storage did not delete"),
            "[{name}]"
        );
        stand.env.pg.ts.stop().await;
    }
}

/// A manifest in the bucket that claims the host `agent` and the source `source`; nothing signs
/// it and its tree does not exist. Returns its id.
pub async fn put_manifest<S: BlobStore>(store: &S, agent: &str, source: &str) -> String {
    let repo = Repository::open(store, PASSWORD).await.unwrap();
    let keys = repo.read_keys();
    let snapshot = pb::Snapshot {
        hostname: b"elsewhere".to_vec(),
        agent_id: agent.as_bytes().to_vec(),
        paths: vec![b"/".to_vec()],
        root_tree: vec![1; 32],
        source: (!source.is_empty()).then(|| pb::Source {
            key: source.to_owned(),
            meta: Vec::new(),
        }),
        ..Default::default()
    };
    let (id, bytes) = seal_snapshot(
        &snapshot,
        keys.hpke_public_key(),
        keys.repo_id(),
        &mut Entropy::os(),
    )
    .unwrap();
    put_named(store, &snapshot_object_key(&id), bytes)
        .await
        .unwrap();
    hex32(&id)
}

/// The row a sync of an older server left of a manifest without a job or a signature.
async fn old_row(ts: &TestServer, repo: &str, host: &str, id: &str) {
    sqlx::query(
        "INSERT INTO snapshots (id, repository_id, host_id, hostname, time_ms, paths_json, \
         tags_json, incomplete, errors_total, warnings_total, stats_json, discovered_at, \
         received_at, received_exact, source_type, source_ref) \
         VALUES ($1, $2, $3, 'elsewhere', 0, '[]', '[]', 0, 0, 0, '{}', $4, $4, 1, 'files', '')",
    )
    .bind(id)
    .bind(repo)
    .bind(host)
    .bind(now_ms())
    .execute(&ts.state().db.pool)
    .await
    .unwrap();
}

fn cluster() -> String {
    format!("postgres-cluster/{SYSID}")
}

fn label_unread(id: &str) -> WalHold {
    WalHold::Unknown {
        why: WalUnknown::LabelUnread,
        snapshot: Some(id.to_owned()),
    }
}

fn from_segment_3(stand: &Stored) -> WalHold {
    WalHold::From {
        base: stand.oldest.clone(),
        start_lsn: Lsn(start_in(3)),
    }
}

/// How an unsigned base backup of the cluster came into the catalog.
#[derive(Debug, Clone, Copy)]
enum Came {
    FoundBySync,
    RowBeforeUpgrade,
    HostBoundAtEnrollment,
    Tombstone,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_an_unsigned_base_holds_the_wal_however_it_came() {
    for backend in backends() {
        for came in [
            Came::FoundBySync,
            Came::RowBeforeUpgrade,
            Came::HostBoundAtEnrollment,
            Came::Tombstone,
        ] {
            let stand = stored(&backend).await;
            let env = &stand.env;
            let case = format!("[{}] {came:?}", backend.name());
            let (ts, repo, host) = (&env.pg.ts, &env.pg.repo, &env.pg.host.id);
            let agent = match came {
                Came::HostBoundAtEnrollment => "not-enrolled-yet",
                _ => host,
            };
            let id = put_manifest(&env.store, agent, &cluster()).await;
            match came {
                Came::FoundBySync => {}
                Came::RowBeforeUpgrade => old_row(ts, repo, host, &id).await,
                Came::HostBoundAtEnrollment => {
                    sync_repository(ts.state(), repo).await.unwrap();
                    assert_eq!(
                        plan_of(&env.pg).await.hold,
                        from_segment_3(&stand),
                        "{case}"
                    );
                    // what an enrollment with the previous id does
                    sql(
                        ts,
                        "UPDATE snapshots SET host_id = $1 WHERE id = $2",
                        &[host, &id],
                    )
                    .await;
                }
                Came::Tombstone => {
                    sql(
                        ts,
                        "INSERT INTO snapshot_tombstones (id, repository_id, forgotten_at, \
                         reason) VALUES ($1, $2, 9999999999999, 'denied')",
                        &[&id, repo],
                    )
                    .await;
                }
            }
            sync_repository(ts.state(), repo).await.unwrap();
            let before = in_bucket(&env.store).await;

            assert_eq!(plan_of(&env.pg).await.hold, label_unread(&id), "{case}");
            assert_eq!(retain(&env.pg).await, 0, "{case}");
            assert_eq!(in_bucket(&env.store).await, before, "{case}");

            if matches!(came, Came::Tombstone) {
                stand.env.pg.ts.stop().await;
                continue;
            }
            let outcome = forget_snapshot(ts.state(), repo, &id).await.unwrap();
            assert!(matches!(outcome, ForgetOutcome::Deleted), "{case}");
            assert_eq!(
                plan_of(&env.pg).await.hold,
                from_segment_3(&stand),
                "{case}"
            );
            assert_eq!(retain(&env.pg).await, 2, "{case}");
            stand.env.pg.ts.stop().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_a_signed_base_holds_from_its_label_not_from_the_claim() {
    for backend in backends() {
        let stand = stored(&backend).await;
        let env = &stand.env;
        let name = backend.name();
        let (ts, repo, host) = (&env.pg.ts, &env.pg.repo, &env.pg.host.id);
        let id = put_manifest(&env.store, host, &cluster()).await;
        sync_repository(ts.state(), repo).await.unwrap();
        assert_eq!(plan_of(&env.pg).await.hold, label_unread(&id), "[{name}]");

        sql(
            ts,
            "UPDATE snapshots SET verified_at = 1, verified_by = 'server', \
             source_type = 'postgres-cluster', source_ref = $1 WHERE id = $2",
            &[&cluster(), &id],
        )
        .await;
        base_facts(ts, repo, host, (SYSID, &id), (start_in(2), 1, true)).await;

        let held = WalHold::From {
            base: id,
            start_lsn: Lsn(start_in(2)),
        };
        assert_eq!(plan_of(&env.pg).await.hold, held, "[{name}]");
        assert_eq!(
            plan_of(&env.pg).await.forget,
            stand.batches[..1],
            "[{name}]"
        );
        stand.env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_a_base_of_an_interrupted_job_holds_before_the_pass_deletes() {
    for backend in backends() {
        let stand = stored(&backend).await;
        let env = &stand.env;
        let name = backend.name();
        let (ts, repo, host) = (&env.pg.ts, &env.pg.repo, &env.pg.host.id);
        // the agent wrote the manifest and was lost before it reported: no row, no sync since
        job_of(ts, host, "manual", "interrupted", "", "").await;
        let id = put_manifest(&env.store, host, &cluster()).await;
        let before = in_bucket(&env.store).await;

        let pass = forget_wal(ts.state(), repo, host, SYSID, None)
            .await
            .unwrap();

        assert!(pass.forgot.is_empty(), "[{name}] {pass:?}");
        assert_eq!(in_bucket(&env.store).await, before, "[{name}]");
        assert_eq!(plan_of(&env.pg).await.hold, label_unread(&id), "[{name}]");
        stand.env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_what_is_no_unsigned_base_holds_nothing() {
    for backend in backends() {
        let stand = stored(&backend).await;
        let env = &stand.env;
        let name = backend.name();
        let (ts, repo, host) = (&env.pg.ts, &env.pg.repo, &env.pg.host.id);
        for source in [
            format!("postgres-wal/{SYSID}"),
            format!("postgres/{SYSID}/5"),
            String::new(),
        ] {
            put_manifest(&env.store, host, &source).await;
        }
        let root = ts.local_repo_root("main");
        old_row(ts, repo, host, &plant(&root, b"not a snapshot")).await;
        old_row(ts, repo, host, &"e".repeat(64)).await;
        sync_repository(ts.state(), repo).await.unwrap();

        assert_eq!(
            plan_of(&env.pg).await.hold,
            from_segment_3(&stand),
            "[{name}]"
        );
        let held: i64 = sqlx::query("SELECT COUNT(*) AS n FROM pg_base_backups")
            .fetch_one(&ts.state().db.pool)
            .await
            .unwrap()
            .try_get("n")
            .unwrap();
        assert_eq!(held, 2, "[{name}]");
        let pass = forget_wal(ts.state(), repo, host, SYSID, None)
            .await
            .unwrap();
        assert_eq!(pass.forgot, stand.batches[..2], "[{name}]");
        stand.env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_a_claim_that_cannot_be_read_holds_until_it_is_read_once() {
    for backend in backends() {
        let stand = stored(&backend).await;
        let env = &stand.env;
        let name = backend.name();
        let (ts, repo, host) = (&env.pg.ts, &env.pg.repo, &env.pg.host.id);
        let id = put_manifest(&env.store, host, "").await;
        old_row(ts, repo, host, &id).await;
        let manifest = ts.local_repo_root("main").join("snapshots").join(&id);
        chmod(&manifest, 0o000);
        sync_repository(ts.state(), repo).await.unwrap();
        let unread = WalHold::Unknown {
            why: WalUnknown::ManifestUnread,
            snapshot: Some(id),
        };
        assert_eq!(plan_of(&env.pg).await.hold, unread, "[{name}]");

        chmod(&manifest, 0o644);
        sync_repository(ts.state(), repo).await.unwrap();
        assert_eq!(
            plan_of(&env.pg).await.hold,
            from_segment_3(&stand),
            "[{name}]"
        );

        // the next sync does not read it again, or it would stop on it
        chmod(&manifest, 0o000);
        sync_repository(ts.state(), repo).await.unwrap();
        assert_eq!(
            plan_of(&env.pg).await.hold,
            from_segment_3(&stand),
            "[{name}]"
        );
        chmod(&manifest, 0o644);
        stand.env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_one_sync_reads_a_limit_of_claims() {
    for backend in backends() {
        let mut stand = stored(&backend).await;
        // a background sync would read some of the claims first, and leave fewer than the limit
        stand.env.pg.ts.halt().await;
        let env = &stand.env;
        let name = backend.name();
        let (ts, repo, host) = (&env.pg.ts, &env.pg.repo, &env.pg.host.id);
        let root = ts.local_repo_root("main");
        for n in 0..1001 {
            old_row(
                ts,
                repo,
                host,
                &plant(&root, format!("junk {n}").as_bytes()),
            )
            .await;
        }
        sync_repository(ts.state(), repo).await.unwrap();
        let more = WalHold::Unknown {
            why: WalUnknown::ManifestUnread,
            snapshot: None,
        };
        assert_eq!(plan_of(&env.pg).await.hold, more, "[{name}]");

        sync_repository(ts.state(), repo).await.unwrap();

        assert_eq!(
            plan_of(&env.pg).await.hold,
            from_segment_3(&stand),
            "[{name}]"
        );
        stand.env.pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_a_repository_without_a_stream_reads_no_claim() {
    for backend in backends() {
        let pg = Pg::start(&backend).await;
        let name = backend.name();
        let (ts, repo, host) = (&pg.ts, &pg.repo, &pg.host.id);
        let store = LocalFsStore::new(ts.local_repo_root("main"));
        let id = put_manifest(&store, host, &cluster()).await;
        old_row(ts, repo, host, &id).await;
        let manifest = ts.local_repo_root("main").join("snapshots").join(&id);
        chmod(&manifest, 0o000);

        sync_repository(ts.state(), repo).await.unwrap();

        assert_eq!(plan_of(&pg).await.hold, WalHold::NoBase, "[{name}]");
        chmod(&manifest, 0o644);
        pg.ts.stop().await;
    }
}

/// Bases in segments 3 and 9 are in the catalog only for as long as the store holds their
/// manifests: a listing that misses one takes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_a_base_the_listing_misses_stays_until_the_store_says_it_is_gone() {
    for backend in backends() {
        let stand = stored(&backend).await;
        let env = &stand.env;
        let name = backend.name();
        let (ts, repo) = (&env.pg.ts, &env.pg.repo);
        let root = ts.local_repo_root("main");
        let manifest = root.join("snapshots").join(&stand.oldest);
        let aside = root.join("aside");
        let batch = &stand.batches[1];
        std::fs::remove_file(root.join("snapshots").join(batch)).unwrap();
        sql(ts, "UPDATE snapshots SET received_at = 1000", &[]).await;

        let incomplete = WalHold::Unknown {
            why: WalUnknown::CatalogSync,
            snapshot: None,
        };

        // a listing of the local store leaves links out, and a look at the key follows them
        std::fs::rename(&manifest, &aside).unwrap();
        std::os::unix::fs::symlink(&aside, &manifest).unwrap();
        sync_repository(ts.state(), repo).await.unwrap();
        assert_eq!(
            count(ts, "snapshots", "id", &stand.oldest).await,
            1,
            "[{name}]"
        );
        assert_eq!(count(ts, "snapshots", "id", batch).await, 0, "[{name}]");
        assert_eq!(plan_of(&env.pg).await.hold, incomplete, "[{name}]");

        std::fs::remove_file(&manifest).unwrap();
        std::os::unix::fs::symlink(&manifest, &manifest).unwrap();
        sync_repository(ts.state(), repo).await.unwrap();
        assert_eq!(
            count(ts, "snapshots", "id", &stand.oldest).await,
            1,
            "[{name}]"
        );
        assert_eq!(plan_of(&env.pg).await.hold, incomplete, "[{name}]");

        std::fs::remove_file(&manifest).unwrap();
        sync_repository(ts.state(), repo).await.unwrap();
        for table in ["snapshots", "pg_base_backups"] {
            let column = if table == "snapshots" {
                "id"
            } else {
                "snapshot_id"
            };
            assert_eq!(count(ts, table, column, &stand.oldest).await, 0, "[{name}]");
        }
        assert!(
            matches!(&plan_of(&env.pg).await.hold, WalHold::From { start_lsn, .. } if start_lsn.0 == start_in(9)),
            "[{name}]"
        );
        stand.env.pg.ts.stop().await;
    }
}

#[derive(Debug, Clone, Copy)]
enum Retry {
    Deletes,
    ObjectGone,
    RefusedAgain,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_a_tombstone_holds_until_its_object_is_gone() {
    for backend in backends() {
        for retry in [Retry::Deletes, Retry::ObjectGone, Retry::RefusedAgain] {
            let stand = stored(&backend).await;
            let env = &stand.env;
            let case = format!("[{}] {retry:?}", backend.name());
            let (ts, repo, host) = (&env.pg.ts, &env.pg.repo, &env.pg.host.id);
            let oldest = &stand.oldest;
            // the storage refused to delete the base, long enough ago to try again
            sql(ts, "DELETE FROM snapshots WHERE id = $1", &[oldest]).await;
            sql(
                ts,
                "INSERT INTO snapshot_tombstones (id, repository_id, forgotten_at, reason) \
                 VALUES ($1, $2, 1000, 'denied')",
                &[oldest, repo],
            )
            .await;
            let listing = ts.local_repo_root("main").join("snapshots");
            match retry {
                Retry::Deletes => {}
                Retry::ObjectGone => std::fs::remove_file(listing.join(oldest)).unwrap(),
                Retry::RefusedAgain => chmod(&listing, 0o500),
            }

            sync_repository(ts.state(), repo).await.unwrap();

            let held = i64::from(matches!(retry, Retry::RefusedAgain));
            assert_eq!(
                count(ts, "snapshot_tombstones", "id", oldest).await,
                held,
                "{case}"
            );
            assert_eq!(
                count(ts, "pg_base_backups", "snapshot_id", oldest).await,
                held,
                "{case}"
            );
            if matches!(retry, Retry::RefusedAgain) {
                chmod(&listing, 0o755);
                assert_eq!(
                    plan_of(&env.pg).await.hold,
                    from_segment_3(&stand),
                    "{case}"
                );
            } else {
                let pass = forget_wal(ts.state(), repo, host, SYSID, None)
                    .await
                    .unwrap();
                assert_eq!(pass.forgot, stand.batches, "{case}");
            }
            stand.env.pg.ts.stop().await;
        }
    }
}

/// The archive belongs to the cluster, not to a policy: a batch goes whichever policy wrote it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_a_batch_goes_whichever_policy_wrote_it() {
    for backend in backends() {
        let mut pg = synced(&backend).await;
        let name = backend.name();
        pg.base(10, 1, T0).await;
        let other = pg.wal(1, &[3], &[]).await;
        let none = pg.wal(1, &[4], &[]).await;
        let needed = pg.wal(1, &[10, 11], &[]).await;
        for (id, policy) in [(&other, "'deleted'"), (&none, "NULL"), (&needed, "NULL")] {
            let update = format!("UPDATE snapshots SET policy_name = {policy} WHERE id = $1");
            sql(&pg.ts, &update, &[id]).await;
        }

        let outcome = run_for_pair(pg.ts.state(), &policy(100), &pg.host.id, JOB)
            .await
            .unwrap();

        assert_eq!(outcome.forgot, 2, "[{name}]");
        let left = wal_ids(&pg).await;
        assert!(left.contains(&needed), "[{name}]");
        assert!(!left.contains(&other) && !left.contains(&none), "[{name}]");
        pg.ts.stop().await;
    }
}

/// The anomaly detector leaves WAL batches alone, however small one is. A batch a person marked is
/// not one the pass may forget. A person still may.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_a_marked_batch_stays_until_a_person_deletes_it() {
    for backend in backends() {
        let mut pg = synced(&backend).await;
        let name = backend.name();
        pg.base(10, 1, T0).await;
        let mut below = Vec::new();
        for segno in 3..7 {
            below.push(pg.wal(1, &[segno], &[]).await);
        }
        pg.wal(1, &[10, 11], &[]).await;
        let marked = below.pop().unwrap();
        for (n, id) in below.iter().chain([&marked]).enumerate() {
            let (files, bytes) = if *id == marked { (1, 1) } else { (4, 4) };
            let stats = json!({ "files_new": files, "bytes_total": bytes << 24 }).to_string();
            sqlx::query("UPDATE snapshots SET received_at = $1, stats_json = $2 WHERE id = $3")
                .bind(T0 + i64::try_from(n).unwrap())
                .bind(stats)
                .bind(id)
                .execute(&pg.ts.state().db.pool)
                .await
                .unwrap();
        }
        let (state, repo, host) = (pg.ts.state(), &pg.repo, &pg.host.id);
        let reasons = anomaly::evaluate(state, &marked).await.unwrap();
        assert!(reasons.is_none(), "[{name}]");
        assert_eq!(plan_of(&pg).await.forget.len(), 4, "[{name}]");
        let mark = "UPDATE snapshots SET suspicious = 1, suspicious_by = 'admin' WHERE id = $1";
        sql(&pg.ts, mark, &[&marked]).await;

        let plan = plan_of(&pg).await;
        assert_eq!((&plan.forget, plan.keep), (&below, 2), "[{name}]");
        let preview = policy(100);
        let rules = preview.spec.retention.clone().unwrap();
        sql(
            &pg.ts,
            "UPDATE snapshots SET policy_name = 'inst' WHERE source_ref LIKE 'postgres-%'",
            &[],
        )
        .await;
        let wal = plan_policy(state, &preview, &rules).await.unwrap().wal;
        assert_eq!((wal[0].forget, wal[0].keep), (3, 2), "[{name}]");
        // marked after the plan of a pass was made
        let source = Arc::new(open_repository(state, repo).await.unwrap());
        let planned = Lsn(start_in(10));
        let late = std::slice::from_ref(&marked);
        let chunk = forget_chunk(state, &source, repo, host, SYSID, planned, late)
            .await
            .unwrap();
        assert!(
            chunk.forgot.is_empty() && chunk.stopped.is_none(),
            "[{name}]"
        );

        let outcome = run_for_pair(state, &policy(100), host, JOB).await.unwrap();

        assert_eq!(outcome.forgot, 3, "[{name}]");
        let lines = wal_lines(&pg.ts, JOB).await;
        assert!(lines[0].2.contains("kept: 2"), "[{name}] {lines:?}");
        let again = forget_wal(state, repo, host, SYSID, None).await.unwrap();
        assert_eq!((again.forgot.len(), again.left), (0, 0), "[{name}]");
        assert!(wal_ids(&pg).await.contains(&marked), "[{name}]");

        let by_hand = forget_snapshot(state, repo, &marked).await.unwrap();

        assert_eq!(by_hand, ForgetOutcome::Deleted, "[{name}]");
        pg.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_retention_one_continuation_runs_at_a_time() {
    let (pg, _) = many(&backends().remove(0), 9).await;
    let (state, repo, host) = (pg.ts.state(), &pg.repo, &pg.host.id);
    forget_wal_up_to(state, repo, host, SYSID, None, 3)
        .await
        .unwrap();
    let sync = state.catalog.hold(repo).await;
    let later = now_ms() + 11 * 60_000;
    let waiting = state.clone();
    let first = tokio::spawn(async move { continue_wal(&waiting, later).await });
    tokio::time::sleep(Duration::from_millis(500)).await;

    let second = continue_wal(state, later + 11 * 60_000);
    let second = tokio::time::timeout(Duration::from_secs(5), second).await;

    assert!(second.is_ok(), "the second one waits for the sync too");
    assert!(!first.is_finished());
    sync.release(0);
    first.await.unwrap();
    assert_eq!(wal_ids(&pg).await.len(), 3);
    pg.ts.stop().await;
}

/// Two base backups of a cluster and three WAL batches that only the older one needs.
async fn wal_over_two_bases(backend: &Backend) -> (Pg, String, Vec<String>) {
    let mut pg = synced(backend).await;
    let old = pg.base(2, 1, T0 - 60_000).await;
    let mut wal = Vec::new();
    for segno in 3..6 {
        wal.push(pg.wal(1, &[segno], &[]).await);
    }
    pg.base(10, 1, T0).await;
    (pg, old, wal)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lost_wal_names_who_deleted_the_base() {
    let logs = capture_logs();
    for backend in backends() {
        let name = backend.name();
        let (pg, old, wal) = wal_over_two_bases(&backend).await;
        let api = pg.ts.api().await;

        let response = api.delete(&format!("/api/v1/snapshots/{old}")).await;
        assert_eq!(response.status(), 200, "[{name}]");
        // the rows go before the pass says how it ended
        let ended = wait_until(common::WAIT, || async {
            let lost = audited(&api, "retention.deleted").await;
            lost.first()
                .is_some_and(|lost| lost["outcome"] != "started")
        })
        .await;
        assert!(ended, "[{name}]");
        assert!(wal_ids(&pg).await.is_empty(), "[{name}]");

        let by_hand = &audited(&api, "snapshot.delete").await[0];
        let lost = audited(&api, "retention.deleted").await;
        assert_eq!(lost.len(), 1, "[{name}] {lost:?}");
        let lost = &lost[0];
        assert_eq!(lost["actor"]["kind"], "system", "[{name}]");
        assert_eq!(
            lost["details"]["caused_by"], by_hand["seq"],
            "[{name}] {lost}"
        );
        assert_eq!(lost["details"]["caused_by_name"], "admin", "[{name}]");
        assert_eq!(lost["details"]["host_id"], pg.host.id.as_str(), "[{name}]");
        assert_eq!(lost["details"]["policy"], Value::Null, "[{name}]");
        assert_eq!(lost["details"]["snapshots"]["total"], wal.len(), "[{name}]");
        assert_eq!(lost["details"]["deleted"], wal.len(), "[{name}]");
        assert_eq!(outcome_of(lost), ("done", None), "[{name}]");
        assert!(by_hand["seq"].as_i64() < lost["seq"].as_i64(), "[{name}]");
        pg.ts.stop().await;

        // the log takes the delete and nothing of what follows from it
        let (pg, old, wal) = wal_over_two_bases(&backend).await;
        let api = pg.ts.api().await;
        pg.ts
            .refuse_audit_records("NEW.action = 'retention.deleted'", "XX000")
            .await;
        logs.take();
        let response = api.delete(&format!("/api/v1/snapshots/{old}")).await;
        assert_eq!(response.status(), 200, "[{name}]");
        // each `take` drains, so the line of the pass is in exactly one of them
        let passed = wait_until(common::WAIT, || async {
            logs.take().contains("WAL retention after a base backup")
        })
        .await;
        assert!(passed, "[{name}]");
        assert_eq!(
            wal_ids(&pg).await.len(),
            wal.len(),
            "[{name}] the WAL stays"
        );

        pg.ts.accept_audit_records().await;
        continue_wal(pg.ts.state(), now_ms() + 11 * 60_000).await;

        assert!(wal_ids(&pg).await.is_empty(), "[{name}]");
        let later = audited(&api, "retention.deleted").await;
        assert_eq!(later.len(), 1, "[{name}] {later:?}");
        assert_eq!(later[0]["details"]["caused_by"], Value::Null, "[{name}]");
        assert_eq!(later[0]["details"]["deleted"], wal.len(), "[{name}]");
        pg.ts.stop().await;
    }
}
