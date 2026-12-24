use crate::common;
use crate::pg_pitr_plan::{Env, backup_file_of, batch, env, history, segments};
use crate::pg_window::{self, SEG, SYSID, start_in};
use crate::wal_retention::put_manifest;

use std::collections::BTreeMap;
use std::time::Duration;

use common::{Backend, TestServer, backends, bearer_client, wait_until};
use lodestore_format::pg_physical::Lsn;
use lodestore_policy::retention::Rule;
use lodestore_policy::{BackupPolicy, parse_yaml};
use lodestore_server::catalog::pg_chain;
use lodestore_server::catalog::retention::{
    PairOutcome, after_backup, bury, plan_policy, run_for_pair,
};
use lodestore_server::catalog::sync_repository;
use lodestore_server::catalog::wal_retention::{
    WalHold, WalUnknown, hold_with_unread_label, wal_batches, wal_plan,
};
use lodestore_server::db::now_ms;
use lodestore_server::maintenance::attest::verify::repo_locks;
use serde_json::Value;
use sqlx::Row;

const DAY_MS: i64 = 24 * 3600 * 1000;
const STATS: &str = r#"{"files_new":0,"files_changed":0,"files_unchanged":0,"dirs":0,"bytes_total":0,"bytes_read":0,"bytes_added":0}"#;

const HOUR_MS: i64 = 3600 * 1000;
const T0: i64 = 1_780_315_200_000;

type Planned = (String, String, bool, Vec<Rule>);

struct Seed<'a> {
    host: &'a str,
    source_ref: &'a str,
    received: i64,
    origin: Option<&'a str>,
    stdin: Option<&'a str>,
}

struct Instances {
    ts: TestServer,
    repo: String,
    next: u64,
}

fn guest(n: usize) -> String {
    format!("proxmox-vm/pve1/00000000-0000-4000-8000-{n:012}")
}

fn source_type(source_ref: &str) -> &str {
    source_ref
        .split('/')
        .next()
        .filter(|t| !t.is_empty())
        .unwrap_or("files")
}

fn policy(retention: &str) -> BackupPolicy {
    let yaml = format!(
        "apiVersion: lodestore.io/v1alpha1\nkind: BackupPolicy\nmetadata:\n  name: inst\n\
         spec:\n  repository: main\n  selector:\n    matchLabels:\n      env: test\n  \
         paths:\n    - /data\n  retention:\n{retention}"
    );
    parse_yaml(&yaml).unwrap()
}

impl Instances {
    async fn start(backend: &Backend, hosts: &[&str]) -> Instances {
        Instances::on(TestServer::start(backend).await, hosts).await
    }

    async fn on(ts: TestServer, hosts: &[&str]) -> Instances {
        let repo = ts.create_local_repository("main").await;
        for host in hosts {
            common::seed_agent(&ts, &repo, host, "[]").await;
        }
        // while the first sync runs, no base backup is forgotten
        sync_repository(ts.state(), &repo).await.unwrap();
        Instances { ts, repo, next: 0 }
    }

    async fn seed(&mut self, row: Seed<'_>) -> String {
        self.next += 1;
        let id = format!("{:064x}", self.next);
        let label = (!row.source_ref.is_empty()).then_some("VM 101 \u{b7} web");
        sqlx::query(
            "INSERT INTO snapshots (id, repository_id, host_id, hostname, time_ms, paths_json, \
             tags_json, policy_name, stdin_name, job_id, incomplete, errors_total, warnings_total, \
             stats_json, discovered_at, received_at, received_exact, verified_at, verified_by, \
             origin, source_type, source_ref, source_label) \
             VALUES ($1, $2, $3, 'inserted', $4, '[]', '[]', 'inst', $5, 'seeded', 0, 0, 0, $6, \
             $4, $4, 1, $4, 'server', $7, $8, $9, $10)",
        )
        .bind(&id)
        .bind(&self.repo)
        .bind(row.host)
        .bind(row.received)
        .bind(row.stdin)
        .bind(STATS)
        .bind(row.origin)
        .bind(source_type(row.source_ref))
        .bind(row.source_ref)
        .bind(label)
        .execute(&self.ts.state().db.pool)
        .await
        .unwrap();
        id
    }

    async fn run(&self, policy: &BackupPolicy, host: &str) -> PairOutcome {
        common::store_rows(&self.ts).await;
        run_for_pair(self.ts.state(), policy, host, "no-such-job")
            .await
            .unwrap()
    }

    async fn plan(&self, policy: &BackupPolicy) -> BTreeMap<String, Vec<Planned>> {
        let rules = policy.spec.retention.clone().unwrap();
        let plan = plan_policy(self.ts.state(), policy, &rules).await.unwrap();
        plan.hosts
            .into_iter()
            .map(|h| {
                let items = h
                    .items
                    .into_iter()
                    .map(|i| (i.id, i.source_ref, i.keep, i.reasons))
                    .collect();
                (h.host_id, items)
            })
            .collect()
    }

    async fn stdin_left(&self, host: &str, name: &str) -> Vec<i64> {
        sqlx::query(
            "SELECT received_at FROM snapshots WHERE host_id = $1 AND stdin_name = $2 \
             ORDER BY received_at DESC",
        )
        .bind(host)
        .bind(name)
        .fetch_all(&self.ts.state().db.pool)
        .await
        .unwrap()
        .iter()
        .map(|r| r.try_get("received_at").unwrap())
        .collect()
    }

    async fn left(&self, host: &str) -> BTreeMap<String, Vec<i64>> {
        let rows = sqlx::query(
            "SELECT source_ref, received_at FROM snapshots WHERE host_id = $1 \
             ORDER BY received_at DESC",
        )
        .bind(host)
        .fetch_all(&self.ts.state().db.pool)
        .await
        .unwrap();
        let mut by_ref: BTreeMap<String, Vec<i64>> = BTreeMap::new();
        for r in rows {
            by_ref
                .entry(r.try_get("source_ref").unwrap())
                .or_default()
                .push(r.try_get("received_at").unwrap());
        }
        by_ref
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_40_guests_keep_their_own_history() {
    for backend in backends() {
        let mut inst = Instances::start(&backend, &["h1"]).await;
        let base = now_ms() - 200 * DAY_MS;
        let mut seeded: BTreeMap<String, Vec<i64>> = BTreeMap::new();
        for n in 0..40 {
            let key = guest(n);
            let count = if n == 7 { 13 } else { 3 };
            for k in 0..count {
                let received = base + k * DAY_MS + n as i64 * 1000;
                inst.seed(Seed {
                    host: "h1",
                    source_ref: &key,
                    received,
                    origin: Some("schedule"),
                    stdin: None,
                })
                .await;
                seeded.entry(key.clone()).or_default().push(received);
            }
        }

        inst.run(&policy("    keepLast: 2\n"), "h1").await;

        let left = inst.left("h1").await;
        let name = backend.name();
        assert_eq!(left.values().map(Vec::len).sum::<usize>(), 80, "{name}");
        for (key, mut times) in seeded {
            times.sort_by(|a, b| b.cmp(a));
            times.truncate(2);
            assert_eq!(left[&key], times, "{name} {key}");
        }
        inst.ts.stop().await;
    }
}

impl Instances {
    async fn put(&mut self, host: &str, source_ref: &str, received: i64) {
        self.seed(Seed {
            host,
            source_ref,
            received,
            origin: Some("schedule"),
            stdin: None,
        })
        .await;
    }

    async fn put_days(&mut self, host: &str, source_ref: &str, count: i64) {
        for k in 0..count {
            self.put(host, source_ref, T0 + k * DAY_MS).await;
        }
    }

    async fn put_stream(&mut self, name: &str, received: i64) {
        self.seed(Seed {
            host: "h1",
            source_ref: "",
            received,
            origin: Some("stdin"),
            stdin: Some(name),
        })
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_files_instance_is_the_host() {
    for backend in backends() {
        let mut inst = Instances::start(&backend, &["host-a", "host-b"]).await;
        inst.put_days("host-a", "", 5).await;
        inst.put_days("host-b", "", 5).await;
        let policy = policy("    keepLast: 2\n");
        let name = backend.name();

        let both = inst.plan(&policy).await;
        for host in ["host-a", "host-b"] {
            assert_eq!(both[host].len(), 5, "{name} {host}");
            assert_eq!(
                both[host].iter().filter(|i| i.2).count(),
                2,
                "{name} {host}"
            );
        }
        sqlx::query("DELETE FROM snapshots WHERE host_id = 'host-b'")
            .execute(&inst.ts.state().db.pool)
            .await
            .unwrap();
        let alone = inst.plan(&policy).await;
        assert_eq!(both["host-a"], alone["host-a"], "{name}");

        inst.put_days("host-b", "", 5).await;
        inst.run(&policy, "host-a").await;
        assert_eq!(inst.left("host-a").await[""].len(), 2, "{name}");
        assert_eq!(inst.left("host-b").await[""].len(), 5, "{name}");
        inst.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_reused_vmid_is_a_new_instance() {
    for backend in backends() {
        let mut inst = Instances::start(&backend, &["h1"]).await;
        let old = "proxmox-vm/pve1/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        let new = "proxmox-vm/pve1/bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        inst.put_days("h1", old, 4).await;
        inst.put_days("h1", new, 4).await;

        inst.run(&policy("    keepLast: 1\n"), "h1").await;

        let left = inst.left("h1").await;
        let name = backend.name();
        assert_eq!(left.values().map(Vec::len).sum::<usize>(), 4, "{name}");
        assert_eq!(left[old], [T0 + 3 * DAY_MS, T0 + 2 * DAY_MS], "{name}");
        assert_eq!(left[new], [T0 + 3 * DAY_MS, T0 + 2 * DAY_MS], "{name}");
        inst.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_image_instances_keep_their_own_history() {
    for backend in backends() {
        let mut inst = Instances::start(&backend, &["h1"]).await;
        let refs = ["image/disk", "image/other", ""];
        for key in refs {
            inst.put_days("h1", key, 4).await;
        }
        let policy = policy("    keepLast: 1\n");
        let name = backend.name();

        let plan = inst.plan(&policy).await;
        for key in refs {
            let items: Vec<&Planned> = plan["h1"].iter().filter(|i| i.1 == key).collect();
            assert_eq!(items.len(), 4, "{name} {key}");
            assert_eq!(items.iter().filter(|i| i.2).count(), 2, "{name} {key}");
        }

        inst.run(&policy, "h1").await;
        let both = [T0 + 3 * DAY_MS, T0 + 2 * DAY_MS];
        let left = inst.left("h1").await;
        for key in refs {
            assert_eq!(left[key], both, "{name} {key}");
        }

        inst.put("h1", "image/disk", T0 + 9 * DAY_MS).await;
        inst.run(&policy, "h1").await;
        let left = inst.left("h1").await;
        assert_eq!(
            left["image/disk"],
            [T0 + 9 * DAY_MS, T0 + 3 * DAY_MS],
            "{name}"
        );
        assert_eq!(left["image/other"], both, "{name}");
        assert_eq!(left[""], both, "{name}");
        inst.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_recreated_database_is_a_new_instance() {
    for backend in backends() {
        let mut inst = Instances::start(&backend, &["h1"]).await;
        let old = "postgres/7300000000000000001/16384";
        let new = "postgres/7300000000000000001/16999";
        inst.put_days("h1", old, 4).await;
        inst.put_days("h1", new, 4).await;

        inst.run(&policy("    keepLast: 1\n"), "h1").await;

        let left = inst.left("h1").await;
        let name = backend.name();
        assert_eq!(left.values().map(Vec::len).sum::<usize>(), 4, "{name}");
        assert_eq!(left[old], [T0 + 3 * DAY_MS, T0 + 2 * DAY_MS], "{name}");
        assert_eq!(left[new], [T0 + 3 * DAY_MS, T0 + 2 * DAY_MS], "{name}");
        inst.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_gone_instance_keeps_the_floor() {
    for backend in backends() {
        let mut inst = Instances::start(&backend, &["h1"]).await;
        let (gone, active) = (guest(1), guest(2));
        for k in 0..5 {
            inst.put("h1", &gone, T0 + k * HOUR_MS).await;
        }
        let policy = policy("    keepLast: 1\n");

        for n in 0..12 {
            inst.put("h1", &active, T0 + 7 * DAY_MS + n * HOUR_MS).await;
            inst.run(&policy, "h1").await;
        }

        let left = inst.left("h1").await;
        let name = backend.name();
        assert_eq!(left[&gone], [T0 + 4 * HOUR_MS, T0 + 3 * HOUR_MS], "{name}");
        assert_eq!(left[&active].len(), 2, "{name}");
        let plan = inst.plan(&policy).await;
        let items: Vec<&Planned> = plan["h1"].iter().filter(|i| i.1 == gone).collect();
        assert_eq!(items.len(), 2, "{name}");
        for item in items {
            assert!(item.2 && item.3.contains(&Rule::Floor), "{name} {item:?}");
        }
        inst.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_stdin_streams_have_their_own_pools() {
    for backend in backends() {
        let mut inst = Instances::start(&backend, &["h1"]).await;
        let weekly = |k: i64| T0 - 30 * 60_000 - k * 7 * DAY_MS;
        let hourly = |h: i64| T0 - h * HOUR_MS;
        for k in 0..4 {
            inst.put_stream("etcd.snap", weekly(k)).await;
        }
        for h in 0..72 {
            inst.put_stream("pg.dump", hourly(h)).await;
        }

        let rules = "    keepDaily: 2\n    includeStdin: true\n";
        inst.run(&policy(rules), "h1").await;

        let name = backend.name();
        let etcd = inst.stdin_left("h1", "etcd.snap").await;
        assert_eq!(etcd, [weekly(0), weekly(1)], "{name}");
        let dump = inst.stdin_left("h1", "pg.dump").await;
        assert_eq!(dump, [hourly(0), hourly(1), hourly(13)], "{name}");
        inst.ts.stop().await;
    }
}

const WAL: &str = "postgres-wal/7";
const CLUSTER: &str = "postgres-cluster/7";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_wal_below_the_oldest_base_is_forgotten() {
    for backend in backends() {
        let mut inst = Instances::start(&backend, &["h1"]).await;
        let name = backend.name();
        let mut below = Vec::new();
        for segno in 3..8 {
            below.push(inst.pg_wal("h1", 1, &[segno], &[]).await);
        }
        let mut stay = vec![inst.pg_wal("h1", 1, &[7, 8, 9, 10], &[8]).await];
        for k in 0..94 {
            stay.push(inst.seed_row("h1", WAL, T0 + k * HOUR_MS).await);
        }
        sqlx::query("UPDATE snapshots SET received_exact = 0 WHERE id = $1")
            .bind(&stay[1])
            .execute(&inst.ts.state().db.pool)
            .await
            .unwrap();
        inst.unsigned(WAL).await;
        for k in 0..4 {
            inst.pg_base("h1", T0 + k * DAY_MS, 8, 1, true).await;
        }
        let rules = policy("    keepLast: 1\n");

        let plan = inst.plan(&rules).await;
        let wal_items: Vec<_> = plan["h1"].iter().filter(|i| i.1 == WAL).collect();
        assert_eq!(wal_items.len(), 100, "[{name}]");
        assert!(wal_items.iter().all(|i| i.2), "[{name}]");

        let outcome = inst.run(&rules, "h1").await;

        let left: Vec<String> =
            sqlx::query("SELECT id FROM snapshots WHERE source_ref = $1 ORDER BY id")
                .bind(WAL)
                .fetch_all(&inst.ts.state().db.pool)
                .await
                .unwrap()
                .iter()
                .map(|r| r.try_get("id").unwrap())
                .collect();
        stay.sort();
        assert_eq!(left, stay, "[{name}] {below:?}");
        assert_eq!(inst.cluster_ids("h1").await.len(), 2, "[{name}]");
        assert_eq!(outcome.forgot, 7, "[{name}]");
        assert_eq!(outcome.kept, 97, "[{name}]");
        assert!(!outcome.postponed, "[{name}]");
        inst.ts.stop().await;
    }
}

/// The client of a token that may delete snapshots.
async fn deleter(env: &Env) -> reqwest::Client {
    bearer_client(&env.pg.ts.issue_token(&["snapshots:delete"]).await)
}

async fn delete_by(env: &Env, client: &reqwest::Client, id: &str) -> (u16, Value) {
    let url = format!("{}/api/v1/snapshots/{id}", env.pg.ts.rest_url());
    let response = client.delete(url).send().await.unwrap();
    let status = response.status().as_u16();
    (status, response.json().await.unwrap())
}

/// The status is 409 with `code`, and `part` is in the message.
fn assert_refused((status, body): &(u16, Value), code: &str, part: &str, case: &str) {
    assert_eq!(*status, 409, "{case}: {body}");
    assert_eq!(body["code"], code, "{case}: {body}");
    let message = body["message"].as_str().unwrap();
    assert!(message.contains(part), "{case}: {body}");
}

/// The manifest is in the bucket and the row is in the catalog, or neither.
async fn present(env: &Env, id: &str) -> bool {
    let manifest = env.pg.ts.local_repo_root("main").join("snapshots").join(id);
    let rows: i64 = sqlx::query("SELECT COUNT(*) AS n FROM snapshots WHERE id = $1")
        .bind(id)
        .fetch_one(&env.pg.ts.state().db.pool)
        .await
        .unwrap()
        .try_get("n")
        .unwrap();
    assert_eq!(manifest.exists(), rows == 1, "{id}");
    rows == 1
}

async fn execute(env: &Env, statement: &str, binds: &[&str]) {
    let mut query = sqlx::query(sqlx::AssertSqlSafe(statement.to_owned()));
    for value in binds {
        query = query.bind(value.to_string());
    }
    query.execute(&env.pg.ts.state().db.pool).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_a_wal_batch_goes_only_when_no_base_needs_it() {
    for backend in backends() {
        let env = env(&backend).await;
        let name = backend.name();
        let oldest = env.base().await;
        let newer = env.base_in(9).await;
        let fork = history(2, 1, start_in(9) + 0x300, "forked");
        let mut wal = Vec::new();
        for files in [
            segments(1, &[1]),
            segments(1, &[2]),
            [segments(1, &[3]), vec![backup_file_of(start_in(3))]].concat(),
            [segments(1, &[9]), vec![backup_file_of(start_in(9))]].concat(),
            vec![fork],
        ] {
            wal.extend(env.wal(vec![batch(files)]).await);
        }
        let [first, second, held, last, timeline] = &wal[..] else {
            panic!("{wal:?}")
        };
        let deleter = deleter(&env).await;

        let reader = bearer_client(&env.pg.ts.issue_token(&["snapshots:read"]).await);
        assert_eq!(delete_by(&env, &reader, first).await.0, 403, "[{name}]");
        execute(&env, "UPDATE sessions SET authenticated_at = 0", &[]).await;
        let by_session = reqwest::Client::new()
            .delete(format!("{}/api/v1/snapshots/{first}", env.pg.ts.rest_url()))
            .header("cookie", env.api.cookie())
            .header("x-csrf-token", &env.api.csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(by_session.status(), 403, "[{name}]");
        let by_session: Value = by_session.json().await.unwrap();
        assert_eq!(by_session["code"], "step_up_required", "[{name}]");
        assert!(present(&env, first).await, "[{name}]");

        let (status, body) = delete_by(&env, &deleter, first).await;
        assert_eq!(status, 200, "[{name}] {body}");
        assert_eq!(body["storage_kept"], false, "[{name}]");
        assert!(!present(&env, first).await, "[{name}]");

        let refused = delete_by(&env, &deleter, held).await;
        assert_refused(&refused, "wal_held_by_base", &oldest, name);
        assert!(present(&env, held).await, "[{name}]");
        let refused = delete_by(&env, &deleter, timeline).await;
        assert_refused(&refused, "wal_has_history", "history", name);

        // no job, no policy and no request follows the delete of the base
        assert_eq!(delete_by(&env, &deleter, &oldest).await.0, 200, "[{name}]");
        let gone = wait_until(Duration::from_secs(30), || async {
            !present_row(&env, second).await && !present_row(&env, held).await
        })
        .await;
        assert!(gone, "[{name}]");
        assert!(present(&env, last).await, "[{name}]");
        assert!(present(&env, timeline).await, "[{name}]");

        assert_eq!(delete_by(&env, &deleter, &newer).await.0, 200, "[{name}]");
        let refused = delete_by(&env, &deleter, timeline).await;
        assert_refused(&refused, "wal_has_history", "history", name);
        let (status, body) = delete_by(&env, &deleter, last).await;
        assert_eq!(status, 200, "[{name}] {body}");
        assert!(!present(&env, last).await, "[{name}]");
        env.pg.ts.stop().await;
    }
}

async fn present_row(env: &Env, id: &str) -> bool {
    sqlx::query("SELECT 1 FROM snapshots WHERE id = $1")
        .bind(id)
        .fetch_optional(&env.pg.ts.state().db.pool)
        .await
        .unwrap()
        .is_some()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_a_wal_batch_stays_while_the_server_is_not_sure() {
    for backend in backends() {
        let env = env(&backend).await;
        let name = backend.name();
        let (ts, repo, host) = (&env.pg.ts, &env.pg.repo, &env.pg.host.id);
        let oldest = env.base().await;
        let newer = env.base_in(9).await;
        let first = env.wal(vec![batch(segments(1, &[1]))]).await.remove(0);
        let second = env.wal(vec![batch(segments(1, &[2]))]).await.remove(0);
        let deleter = deleter(&env).await;
        let root = ts.local_repo_root("main");
        let listing = root.join("snapshots");

        chmod(&listing, 0o500);
        let (status, body) = delete_by(&env, &deleter, &first).await;
        chmod(&listing, 0o755);
        assert_eq!(status, 502, "[{name}] {body}");
        assert!(present(&env, &first).await, "[{name}]");

        execute(
            &env,
            "DELETE FROM pg_wal_files WHERE snapshot_id = $1",
            &[&second],
        )
        .await;
        execute(
            &env,
            "UPDATE pg_facts SET state = 'malformed' WHERE snapshot_id = $1",
            &[&second],
        )
        .await;
        let refused = delete_by(&env, &deleter, &second).await;
        assert_refused(
            &refused,
            "wal_state_unknown",
            "has not read the files",
            name,
        );

        sqlx::query(
            "INSERT INTO jobs (id, host_id, source, source_ref, state, spec, queued_at, kind) \
             VALUES ('running-base', $1, 'database', $2, 'running', $3, 0, 'backup')",
        )
        .bind(host)
        .bind(format!("postgres-cluster/{SYSID}"))
        .bind(Vec::<u8>::new())
        .execute(&ts.state().db.pool)
        .await
        .unwrap();
        let refused = delete_by(&env, &deleter, &first).await;
        assert_refused(&refused, "wal_state_unknown", "is running", name);
        execute(&env, "DELETE FROM jobs WHERE id = 'running-base'", &[]).await;

        chmod(&listing, 0o000);
        let refused = delete_by(&env, &deleter, &first).await;
        chmod(&listing, 0o755);
        assert_refused(
            &refused,
            "wal_state_unknown",
            "not in step with the bucket",
            name,
        );

        // the catalog lost a base and the storage does not give it now
        execute(&env, "DELETE FROM snapshots WHERE id = $1", &[&newer]).await;
        chmod(&listing.join(&newer), 0o000);
        let refused = delete_by(&env, &deleter, &first).await;
        chmod(&listing.join(&newer), 0o644);
        assert_refused(&refused, "wal_state_unknown", &newer, name);
        assert!(present_row(&env, &first).await, "[{name}]");

        // a base the last sync did not see
        sync_repository(ts.state(), repo).await.unwrap();
        let unsigned = put_manifest(&env.store, host, &format!("postgres-cluster/{SYSID}")).await;
        let refused = delete_by(&env, &deleter, &first).await;
        assert_refused(&refused, "wal_state_unknown", &unsigned, name);
        assert!(present(&env, &first).await, "[{name}]");

        // the unsigned base goes by hand, and its stream gets a pass
        assert_eq!(
            delete_by(&env, &deleter, &unsigned).await.0,
            200,
            "[{name}]"
        );
        let gone = wait_until(Duration::from_secs(30), || async {
            !present_row(&env, &first).await
        })
        .await;
        assert!(gone, "[{name}]");

        let third = env.wal(vec![batch(segments(1, &[4]))]).await.remove(0);
        let fourth = env.wal(vec![batch(segments(1, &[5]))]).await.remove(0);
        execute(
            &env,
            "UPDATE pg_wal_files SET size = 8388608 WHERE snapshot_id = $1",
            &[&fourth],
        )
        .await;
        let refused = delete_by(&env, &deleter, &third).await;
        assert_refused(&refused, "wal_state_unknown", "different sizes", name);

        for base in [&oldest, &newer] {
            execute(&env, "DELETE FROM snapshots WHERE id = $1", &[base]).await;
            execute(
                &env,
                "DELETE FROM pg_base_backups WHERE snapshot_id = $1",
                &[base],
            )
            .await;
            std::fs::remove_file(listing.join(base)).unwrap();
        }
        let refused = delete_by(&env, &deleter, &second).await;
        assert_refused(
            &refused,
            "wal_state_unknown",
            "has not read the files",
            name,
        );
        let (status, body) = delete_by(&env, &deleter, &third).await;
        assert_eq!(status, 200, "[{name}] {body}");
        assert!(!present(&env, &third).await, "[{name}]");
        env.pg.ts.stop().await;
    }
}

/// Deleting one batch reads its own rows, not the archive of its cluster.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_deleting_a_wal_batch_does_not_read_the_archive() {
    let log = tempfile::NamedTempFile::new().unwrap();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .with_writer(std::sync::Arc::new(log.reopen().unwrap()))
        .finish();
    tracing::subscriber::set_global_default(subscriber).expect("the only test that logs");
    let env = env(&backends().remove(0)).await;
    env.base().await;
    let first = env.wal(vec![batch(segments(1, &[1]))]).await.remove(0);
    let deleter = deleter(&env).await;
    let read_all = |from: usize| {
        let logged = std::fs::read_to_string(log.path()).unwrap();
        logged[from..].contains("AS histories FROM f GROUP BY snapshot_id")
    };
    // the check sees the query when it does run
    let (state, repo, host) = (env.pg.ts.state(), &env.pg.repo, &env.pg.host.id);
    wal_batches(state, repo, host, SYSID).await.unwrap();
    assert!(read_all(0));
    let from = std::fs::read_to_string(log.path()).unwrap().len();

    let (status, body) = delete_by(&env, &deleter, &first).await;

    assert_eq!(status, 200, "{body}");
    assert!(!read_all(from));
    env.pg.ts.stop().await;
}

fn chmod(path: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

impl Instances {
    async fn seed_row(&mut self, host: &str, source_ref: &str, received: i64) -> String {
        self.seed(Seed {
            host,
            source_ref,
            received,
            origin: Some("schedule"),
            stdin: None,
        })
        .await
    }
}

const SYS: u64 = 7;

impl Instances {
    /// A base backup row of cluster 7 that starts in segment `segno`, with the facts the server
    /// would have read; `complete` is false for a base that skipped something.
    async fn pg_base(
        &mut self,
        host: &str,
        received: i64,
        segno: u64,
        tli: u32,
        complete: bool,
    ) -> String {
        let id = self.seed_row(host, CLUSTER, received).await;
        pg_window::base_facts(
            &self.ts,
            &self.repo,
            host,
            (SYS, &id),
            (start_in(segno), tli, complete),
        )
        .await;
        sqlx::query("UPDATE pg_base_backups SET time_ms = $1 WHERE snapshot_id = $2")
            .bind(received)
            .bind(&id)
            .execute(&self.ts.state().db.pool)
            .await
            .unwrap();
        id
    }

    /// A WAL batch of cluster 7 with `segs`, and the `.backup` files of the bases that start in
    /// the segments `bases`.
    async fn pg_wal(&mut self, host: &str, tli: u32, segs: &[u64], bases: &[u64]) -> String {
        let id = self.seed_row(host, WAL, T0).await;
        let ends: Vec<(u64, u64)> = bases
            .iter()
            .map(|&segno| (start_in(segno), start_in(segno) + 0x200))
            .collect();
        pg_window::wal_facts(&self.ts, &self.repo, host, (SYS, &id), tli, segs, &ends).await;
        id
    }

    async fn cluster_ids(&self, host: &str) -> Vec<String> {
        sqlx::query("SELECT id FROM snapshots WHERE host_id = $1 AND source_ref = $2 ORDER BY id")
            .bind(host)
            .bind(CLUSTER)
            .fetch_all(&self.ts.state().db.pool)
            .await
            .unwrap()
            .iter()
            .map(|r| r.try_get("id").unwrap())
            .collect()
    }

    /// Takes the signature of the server off the snapshots of `source_ref` without facts.
    async fn unsigned(&self, source_ref: &str) {
        sqlx::query(
            "UPDATE snapshots SET verified_by = NULL WHERE source_ref = $1 \
             AND id NOT IN (SELECT snapshot_id FROM pg_facts)",
        )
        .bind(source_ref)
        .execute(&self.ts.state().db.pool)
        .await
        .unwrap();
    }

    /// Timeline 2 leaves timeline 1 in segment 7: its history and its first segments, in two
    /// batches; returns the ids of their rows.
    async fn timeline_2(&mut self) -> [String; 2] {
        let ids = [
            self.seed_row("h1", WAL, T0).await,
            self.seed_row("h1", WAL, T0).await,
        ];
        self.timeline_2_facts(&ids).await;
        ids
    }

    async fn timeline_2_facts(&self, [history, wal]: &[String; 2]) {
        let fork = (1, start_in(7) + 0x300);
        pg_window::history_facts(&self.ts, &self.repo, "h1", (SYS, history), 2, fork).await;
        pg_window::wal_facts(&self.ts, &self.repo, "h1", (SYS, wal), 2, &[7, 8, 9], &[]).await;
    }

    async fn drop_facts(&self, ids: &[String]) {
        let mut tx = self.ts.state().db.pool.begin().await.unwrap();
        for id in ids {
            pg_chain::drop_facts(&mut tx, &self.repo, id).await.unwrap();
        }
        tx.commit().await.unwrap();
    }

    /// Timeline 1 with base backups in segments 3 and 4 before the fork of [`Self::timeline_2`]
    /// and in 9, 10 and 11 after it; returns their ids.
    async fn five_bases(&mut self) -> Vec<String> {
        self.bases_at(&[3, 4, 9, 10, 11]).await
    }

    /// Timeline 1 up to segment 12 with a base backup in each of `starts`, a day apart.
    async fn bases_at(&mut self, starts: &[u64]) -> Vec<String> {
        self.pg_wal("h1", 1, &(3..=12).collect::<Vec<_>>(), starts)
            .await;
        let mut bases = Vec::new();
        for (day, &segno) in starts.iter().enumerate() {
            let at = T0 + i64::try_from(day).unwrap() * DAY_MS;
            bases.push(self.pg_base("h1", at, segno, 1, true).await);
        }
        bases
    }

    /// Returns once a retention has read the window of the stream.
    async fn window_read(&self) {
        let pool = &self.ts.state().db.pool;
        let read = common::wait_until(Duration::from_secs(30), async || {
            sqlx::query("SELECT 1 FROM pg_windows")
                .fetch_optional(pool)
                .await
                .unwrap()
                .is_some()
        });
        assert!(read.await, "retention did not read the window");
    }

    async fn kept(&self, plan: &BTreeMap<String, Vec<Planned>>, host: &str, id: &str) -> bool {
        plan[host].iter().find(|i| i.0 == id).unwrap().2
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_a_base_waiting_for_wal_does_not_push_out_the_restorable_one() {
    for backend in backends() {
        let mut inst = Instances::start(&backend, &["h1"]).await;
        inst.pg_wal("h1", 1, &(3..=10).collect::<Vec<_>>(), &[3])
            .await;
        let b1 = inst.pg_base("h1", T0, 3, 1, true).await;
        let b2 = inst.pg_base("h1", T0 + DAY_MS, 30, 1, true).await;
        let rules = policy("    keepLast: 1\n");
        let name = backend.name();

        let plan = inst.plan(&rules).await;
        assert!(
            inst.kept(&plan, "h1", &b1).await,
            "[{name}] the restorable base"
        );
        assert!(
            inst.kept(&plan, "h1", &b2).await,
            "[{name}] the one still waiting"
        );
        let outcome = inst.run(&rules, "h1").await;

        assert_eq!(outcome.forgot, 0, "[{name}]");
        assert_eq!(inst.cluster_ids("h1").await.len(), 2, "[{name}]");
        inst.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_bases_that_cannot_restore_take_no_slot() {
    for backend in backends() {
        let mut inst = Instances::start(&backend, &["h1"]).await;
        inst.pg_wal("h1", 1, &(3..=10).collect::<Vec<_>>(), &[3])
            .await;
        let b1 = inst.pg_base("h1", T0, 3, 1, true).await;
        let broken = inst.pg_base("h1", T0 + DAY_MS, 3, 1, false).await;
        let unchecked = inst.seed_row("h1", CLUSTER, T0 + 2 * DAY_MS).await;
        inst.unsigned(CLUSTER).await;
        let b3 = inst.pg_base("h1", T0 + 3 * DAY_MS, 3, 1, true).await;
        let b4 = inst.pg_base("h1", T0 + 4 * DAY_MS, 3, 1, true).await;
        let rules = policy("    keepLast: 1\n");
        let name = backend.name();

        let plan = inst.plan(&rules).await;
        assert!(
            !inst.kept(&plan, "h1", &b1).await,
            "[{name}] the oldest counted base goes"
        );
        for kept in [&broken, &unchecked, &b3, &b4] {
            assert!(inst.kept(&plan, "h1", kept).await, "[{name}] {kept}");
        }
        let outcome = inst.run(&rules, "h1").await;

        assert_eq!(outcome.forgot, 1, "[{name}]");
        let left = inst.cluster_ids("h1").await;
        assert!(!left.contains(&b1), "[{name}]");
        assert_eq!(left.len(), 4, "[{name}]");
        inst.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_the_newest_restorable_base_outlives_a_short_keep_within() {
    for backend in backends() {
        let mut inst = Instances::start(&backend, &["h1"]).await;
        inst.pg_wal("h1", 1, &(3..=10).collect::<Vec<_>>(), &[3])
            .await;
        let b1 = inst.pg_base("h1", T0, 3, 1, true).await;
        let rules = policy("    keepWithin: 1d\n");
        let name = backend.name();

        let plan = inst.plan(&rules).await;
        assert!(inst.kept(&plan, "h1", &b1).await, "[{name}]");
        let outcome = inst.run(&rules, "h1").await;

        assert_eq!(outcome.forgot, 0, "[{name}]");
        assert_eq!(inst.cluster_ids("h1").await, [b1], "[{name}]");
        inst.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_every_leaf_of_a_fork_keeps_its_newest_restorable_base() {
    for backend in backends() {
        let mut inst = Instances::start(&backend, &["h1"]).await;
        let fork = 6 * SEG + 0x100;
        inst.pg_wal("h1", 1, &(3..=10).collect::<Vec<_>>(), &[3, 8])
            .await;
        let timeline_2 = inst.seed_row("h1", WAL, T0).await;
        pg_window::history_facts(&inst.ts, &inst.repo, "h1", (SYS, &timeline_2), 2, (1, fork))
            .await;
        let second = inst.seed_row("h1", WAL, T0).await;
        pg_window::wal_facts(
            &inst.ts,
            &inst.repo,
            "h1",
            (SYS, &second),
            2,
            &(6..=12).collect::<Vec<_>>(),
            &[(start_in(9), start_in(9) + 0x200)],
        )
        .await;
        let only_on_1 = inst.pg_base("h1", T0, 8, 1, true).await;
        let a = inst.pg_base("h1", T0 + DAY_MS, 3, 1, true).await;
        let c = inst.pg_base("h1", T0 + 2 * DAY_MS, 9, 2, true).await;
        let summary = lodestore_server::catalog::pg_chain::window_summary(
            inst.ts.state(),
            &inst.repo,
            "h1",
            SYS,
        )
        .await
        .unwrap();
        let name = backend.name();
        assert!(
            summary.window.ambiguous_timeline,
            "[{name}] {:?}",
            summary.window
        );
        let rules = policy("    keepLast: 1\n");

        let plan = inst.plan(&rules).await;
        assert!(inst.kept(&plan, "h1", &c).await, "[{name}]");
        assert!(
            inst.kept(&plan, "h1", &only_on_1).await,
            "[{name}] the newest base that restores on the other leaf stays"
        );
        let outcome = inst.run(&rules, "h1").await;

        assert_eq!(outcome.forgot, 0, "[{name}]");
        assert_eq!(inst.cluster_ids("h1").await.len(), 3, "[{name}] {a} {c}");
        inst.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_the_only_base_of_a_new_timeline_outlives_the_old_ones() {
    // Timeline 2 leaves timeline 1 in segment `fork`. The abandoned timeline 1 reaches further and has
    // two newer bases, which fill the floor of two.
    let after = Some(3 * DAY_MS);
    for (case, fork, history, on_2, base_on_2) in [
        ("a leaf", 7, true, vec![7, 8, 9], after),
        ("only the segment of the fork", 7, true, vec![7], after),
        ("a base and the history", 7, true, vec![], after),
        ("only the history", 7, true, vec![], None),
        (
            "the history is not checked yet",
            7,
            false,
            vec![7, 8],
            after,
        ),
        ("nothing but a base", 7, false, vec![], after),
        ("a base with a clock behind", 7, true, vec![], Some(-DAY_MS)),
        (
            "the segment of the fork is missing",
            4,
            true,
            vec![5],
            after,
        ),
    ] {
        for backend in backends() {
            let mut inst = Instances::start(&backend, &["h1"]).await;
            let case = format!("[{}] {case}", backend.name());
            inst.pg_wal("h1", 1, &(3..=12).collect::<Vec<_>>(), &[4, 9, 11])
                .await;
            if history {
                let id = inst.seed_row("h1", WAL, T0).await;
                let fork = (1, start_in(fork) + 0x300);
                pg_window::history_facts(&inst.ts, &inst.repo, "h1", (SYS, &id), 2, fork).await;
            }
            if !on_2.is_empty() {
                inst.pg_wal("h1", 2, &on_2, &[]).await;
            }
            let shared = inst.pg_base("h1", T0, 4, 1, true).await;
            inst.pg_base("h1", T0 + DAY_MS, 9, 1, true).await;
            inst.pg_base("h1", T0 + 2 * DAY_MS, 11, 1, true).await;
            if let Some(age) = base_on_2 {
                inst.pg_base("h1", T0 + age, 20, 2, true).await;
            }
            let rules = policy("    keepLast: 1\n");

            let plan = inst.plan(&rules).await;
            assert!(
                inst.kept(&plan, "h1", &shared).await,
                "{case}: the only base that restores on timeline 2"
            );
            inst.run(&rules, "h1").await;
            let left = inst.cluster_ids("h1").await;
            assert!(left.contains(&shared), "{case}: {left:?}");
            inst.ts.stop().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_a_base_on_the_new_timeline_frees_the_ones_before_the_switch() {
    for backend in backends() {
        let mut inst = Instances::start(&backend, &["h1"]).await;
        let name = backend.name();
        inst.pg_wal("h1", 1, &(3..=7).collect::<Vec<_>>(), &[3, 4, 5])
            .await;
        let id = inst.seed_row("h1", WAL, T0).await;
        let fork = (1, start_in(7) + 0x100);
        pg_window::history_facts(&inst.ts, &inst.repo, "h1", (SYS, &id), 2, fork).await;
        inst.pg_wal("h1", 2, &(7..=12).collect::<Vec<_>>(), &[9])
            .await;
        inst.pg_base("h1", T0, 3, 1, true).await;
        inst.pg_base("h1", T0 + DAY_MS, 4, 1, true).await;
        let floor = inst.pg_base("h1", T0 + 2 * DAY_MS, 5, 1, true).await;
        let new = inst.pg_base("h1", T0 + 3 * DAY_MS, 9, 2, true).await;

        let outcome = inst.run(&policy("    keepLast: 1\n"), "h1").await;

        assert_eq!(outcome.forgot, 2, "[{name}]");
        let mut left = vec![floor, new];
        left.sort();
        assert_eq!(inst.cluster_ids("h1").await, left, "[{name}]");
        inst.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_unread_snapshots_mean_no_base_is_forgotten() {
    for backend in backends() {
        let mut inst = Instances::start(&backend, &["h1"]).await;
        let name = backend.name();
        let bases = inst.five_bases().await;
        let new = inst.timeline_2().await;
        let rules = policy("    keepLast: 1\n");

        // the server does not know of timeline 2 until it reads its batches again
        for unread in [&new[..], &new[..1], &new[1..], &bases[4..]] {
            inst.drop_facts(unread).await;
            let plan = inst.plan(&rules).await;
            for id in &bases {
                assert!(inst.kept(&plan, "h1", id).await, "[{name}] {unread:?}");
            }
            let outcome = inst.run(&rules, "h1").await;
            assert_eq!(outcome.forgot, 0, "[{name}] {unread:?}");
            assert_eq!(inst.cluster_ids("h1").await, bases, "[{name}] {unread:?}");
            if unread == &bases[4..] {
                let at = (start_in(11), 1, true);
                pg_window::base_facts(&inst.ts, &inst.repo, "h1", (SYS, &bases[4]), at).await;
            } else {
                inst.timeline_2_facts(&new).await;
            }
        }

        // unread snapshots of another cluster or host hold nothing back
        inst.seed_row("h1", "postgres-wal/8", T0).await;
        common::seed_agent(&inst.ts, &inst.repo, "h2", "[]").await;
        inst.seed_row("h2", WAL, T0).await;
        inst.run(&rules, "h1").await;
        let left = inst.cluster_ids("h1").await;
        assert!(!left.contains(&bases[0]), "[{name}] {left:?}");
        assert!(left.contains(&bases[1]), "[{name}] the base of timeline 2");
        inst.ts.stop().await;
    }
}

/// The check of the batches of timeline 2 is stuck, so nothing tells of it yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_a_stuck_wal_check_means_no_base_is_forgotten() {
    for backend in backends() {
        let mut inst = Instances::start(&backend, &["h1"]).await;
        let name = backend.name();
        let bases = inst.five_bases().await;
        let rules = policy("    keepLast: 1\n");
        let pool = inst.ts.state().db.pool.clone();
        let newest = T0 + 4 * DAY_MS;
        sqlx::query(
            "INSERT INTO jobs (id, host_id, policy_name, source, source_ref, state, spec, \
             queued_at, verify_state) VALUES ('wal-job', 'h1', 'inst', 'wal', $1, 'succeeded', \
             $2, $3, 'pending')",
        )
        .bind(WAL)
        .bind(Vec::<u8>::new())
        .bind(newest - 1)
        .execute(&pool)
        .await
        .unwrap();
        for state in ["pending", "running"] {
            sqlx::query("UPDATE jobs SET verify_state = $1 WHERE id = 'wal-job'")
                .bind(state)
                .execute(&pool)
                .await
                .unwrap();
            assert_eq!(inst.run(&rules, "h1").await.forgot, 0, "[{name}] {state}");
            assert_eq!(inst.cluster_ids("h1").await, bases, "[{name}] {state}");
        }

        // the clock of the agent, hours behind here, does not count
        sqlx::query(
            "INSERT INTO jobs (id, host_id, policy_name, source, source_ref, state, spec, \
             queued_at, assigned_at, started_at, snapshot_id) VALUES ('base-job', 'h1', 'inst', \
             'schedule', $1, 'succeeded', $2, $3, $3, $4, $5)",
        )
        .bind(CLUSTER)
        .bind(Vec::<u8>::new())
        .bind(newest)
        .bind(newest - DAY_MS / 2)
        .bind(&bases[4])
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(inst.run(&rules, "h1").await.forgot, 0, "[{name}] clock");

        // one that came after the newest base backup began waits nearly always
        sqlx::query("UPDATE jobs SET queued_at = $1 WHERE id = 'wal-job'")
            .bind(newest + 1)
            .execute(&pool)
            .await
            .unwrap();
        assert!(inst.run(&rules, "h1").await.forgot > 0, "[{name}]");
        inst.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_no_base_is_forgotten_while_the_catalog_syncs() {
    for backend in backends() {
        let mut inst = Instances::start(&backend, &["h1"]).await;
        let name = backend.name();
        let bases = inst.five_bases().await;
        let rules = policy("    keepLast: 1\n");

        let sync = inst.ts.state().catalog.hold(&inst.repo).await;
        let plan = inst.plan(&rules).await;
        for id in &bases {
            assert!(inst.kept(&plan, "h1", id).await, "[{name}]");
        }
        // the run forgets no base, and its WAL pass waits for the sync before it ends
        let state = inst.ts.state().clone();
        let policy = rules.clone();
        let mut run =
            tokio::spawn(async move { run_for_pair(&state, &policy, "h1", "no-such-job").await });
        let early = tokio::time::timeout(Duration::from_secs(2), &mut run).await;
        assert!(early.is_err(), "[{name}] the run did not wait for the sync");
        assert_eq!(inst.cluster_ids("h1").await, bases, "[{name}]");
        sync.release(0);
        assert_eq!(run.await.unwrap().unwrap().forgot, 0, "[{name}]");
        assert_eq!(inst.run(&rules, "h1").await.forgot, 3, "[{name}]");
        inst.ts.stop().await;
    }
}

/// A sync that started after retention had read the window told of timeline 2 before the only base
/// of it was forgotten.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_a_base_is_checked_again_right_before_it_goes() {
    for backend in backends() {
        let mut inst = Instances::start(&backend, &["h1"]).await;
        let name = backend.name();
        // two are the floor, and of the two that go the one timeline 2 needs goes first
        let bases = inst.bases_at(&[3, 4, 9, 10]).await;
        let rules = policy("    keepLast: 1\n");
        let state = inst.ts.state().clone();

        let locks = repo_locks(&inst.repo);
        let held = locks.bases.write().await;
        let run = tokio::spawn(async move {
            run_for_pair(&state, &rules, "h1", "no-such-job")
                .await
                .unwrap()
        });
        inst.window_read().await;
        inst.timeline_2().await;
        drop(held);

        assert_eq!(run.await.unwrap().forgot, 1, "[{name}]");
        let left = inst.cluster_ids("h1").await;
        assert_eq!(left, bases[1..], "[{name}]");
        inst.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_a_timeline_between_two_deletes_is_seen() {
    for backend in backends() {
        let mut inst = Instances::start(&backend, &["h1"]).await;
        let name = backend.name();
        // they go in the order 9, 4, 3
        let bases = inst.five_bases().await;
        let rules = policy("    keepLast: 1\n");
        let state = inst.ts.state().clone();

        let locks = repo_locks(&inst.repo);
        let held = locks.bases.write().await;
        let run = tokio::spawn(async move {
            run_for_pair(&state, &rules, "h1", "no-such-job")
                .await
                .unwrap()
        });
        inst.window_read().await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        // the lock is fair: queued behind the first delete and before the second
        let mut second = Box::pin(locks.bases.write());
        tokio::time::timeout(Duration::from_millis(100), &mut second)
            .await
            .expect_err("the lock is held");
        drop(held);
        let between = second.await;
        assert_eq!(inst.cluster_ids("h1").await.len(), 4, "[{name}]");
        inst.timeline_2().await;
        drop(between);

        run.await.unwrap();
        let left = inst.cluster_ids("h1").await;
        assert_eq!(left, [&bases[1..2], &bases[3..]].concat(), "[{name}]");
        inst.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_what_moves_no_version_is_seen_under_the_lock() {
    for backend in backends() {
        for unread in [true, false] {
            let mut inst = Instances::start(&backend, &["h1"]).await;
            let case = format!("[{}] unread: {unread}", backend.name());
            let bases = inst.bases_at(&[3, 4, 9, 10]).await;
            let rules = policy("    keepLast: 1\n");
            let state = inst.ts.state().clone();

            let locks = repo_locks(&inst.repo);
            let held = locks.bases.write().await;
            let mut run = tokio::spawn(async move {
                run_for_pair(&state, &rules, "h1", "no-such-job")
                    .await
                    .unwrap()
            });
            inst.window_read().await;
            let sync = if unread {
                inst.seed_row("h1", WAL, T0).await;
                None
            } else {
                Some(inst.ts.state().catalog.hold(&inst.repo).await)
            };
            drop(held);
            if let Some(sync) = sync {
                // the WAL pass at the end of the run waits for the sync
                let early = tokio::time::timeout(Duration::from_secs(2), &mut run).await;
                assert!(early.is_err(), "{case}: the run did not wait for the sync");
                assert_eq!(inst.cluster_ids("h1").await, bases, "{case}");
                sync.release(0);
            }

            assert_eq!(run.await.unwrap().forgot, 0, "{case}");
            assert_eq!(inst.cluster_ids("h1").await, bases, "{case}");
            inst.ts.stop().await;
        }
    }
}

/// Every computation of a window writes its row, so triggers count them.
async fn count_window_writes(backend: &Backend, inst: &Instances) {
    let statements: &[&str] = match backend {
        Backend::Sqlite => &[
            "CREATE TABLE window_writes (n INTEGER)",
            "CREATE TRIGGER window_inserted AFTER INSERT ON pg_windows \
             BEGIN INSERT INTO window_writes VALUES (1); END",
            "CREATE TRIGGER window_updated AFTER UPDATE ON pg_windows \
             BEGIN INSERT INTO window_writes VALUES (1); END",
        ],
        Backend::Postgres(_) => &[
            "CREATE TABLE window_writes (n INTEGER)",
            "CREATE FUNCTION count_window() RETURNS trigger LANGUAGE plpgsql \
             AS 'BEGIN INSERT INTO window_writes VALUES (1); RETURN NEW; END'",
            "CREATE TRIGGER window_written AFTER INSERT OR UPDATE ON pg_windows \
             FOR EACH ROW EXECUTE FUNCTION count_window()",
        ],
    };
    for &statement in statements {
        sqlx::query(statement)
            .execute(&inst.ts.state().db.pool)
            .await
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_the_window_is_computed_again_only_when_the_facts_move() {
    for backend in backends() {
        // the alerts compute windows on their tick
        let ts = TestServer::start_with(&backend, |c| c.schedule_tick_secs = 0).await;
        let mut inst = Instances::on(ts, &["h1"]).await;
        let name = backend.name();
        inst.pg_wal("h1", 1, &(3..=10).collect::<Vec<_>>(), &[3])
            .await;
        for day in 0..7 {
            inst.pg_base("h1", T0 + day * DAY_MS, 3, 1, true).await;
        }
        count_window_writes(&backend, &inst).await;

        let outcome = inst.run(&policy("    keepLast: 1\n"), "h1").await;

        assert_eq!(outcome.forgot, 5, "[{name}]");
        let computed: i64 = sqlx::query("SELECT COUNT(*) AS n FROM window_writes")
            .fetch_one(&inst.ts.state().db.pool)
            .await
            .unwrap()
            .get("n");
        // one for the marks, one to refresh the window after the deletes
        assert_eq!(computed, 2, "[{name}]");
        inst.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_no_window_means_no_base_is_forgotten() {
    for backend in backends() {
        let mut inst = Instances::start(&backend, &["h1"]).await;
        inst.pg_wal("h1", 1, &(3..=10).collect::<Vec<_>>(), &[3])
            .await;
        for k in 0..4 {
            inst.pg_base("h1", T0 + k * DAY_MS, 3, 1, true).await;
        }
        let rules = policy("    keepLast: 1\n");
        let name = backend.name();
        let pool = &inst.ts.state().db.pool;
        sqlx::query("ALTER TABLE pg_windows RENAME TO pg_windows_away")
            .execute(pool)
            .await
            .unwrap();

        let plan = inst.plan(&rules).await;
        let outcome = inst.run(&rules, "h1").await;

        assert!(
            plan["h1"].iter().filter(|i| i.1 == CLUSTER).all(|i| i.2),
            "[{name}]"
        );
        assert_eq!(outcome.forgot, 0, "[{name}]");
        assert_eq!(inst.cluster_ids("h1").await.len(), 4, "[{name}]");
        assert_eq!(
            inst.left("h1").await[WAL].len(),
            1,
            "[{name}] the WAL stays"
        );

        sqlx::query("ALTER TABLE pg_windows_away RENAME TO pg_windows")
            .execute(pool)
            .await
            .unwrap();
        assert_eq!(
            inst.run(&rules, "h1").await.forgot,
            2,
            "[{name}] it works again"
        );
        inst.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_forgetting_a_base_refreshes_the_window() {
    for backend in backends() {
        let mut inst = Instances::start(&backend, &["h1"]).await;
        inst.pg_wal("h1", 1, &(3..=10).collect::<Vec<_>>(), &[3])
            .await;
        for k in 0..4 {
            inst.pg_base("h1", T0 + k * DAY_MS, 3, 1, true).await;
        }
        let rules = policy("    keepLast: 1\n");
        let name = backend.name();
        let state = inst.ts.state();
        let before =
            lodestore_server::catalog::pg_chain::window_summary(state, &inst.repo, "h1", SYS)
                .await
                .unwrap();
        assert_eq!(before.window.bases.len(), 4, "[{name}]");

        assert_eq!(inst.run(&rules, "h1").await.forgot, 2, "[{name}]");

        let version =
            lodestore_server::catalog::pg_chain::stream_version(state, &inst.repo, "h1", SYS)
                .await
                .unwrap();
        let stored: i64 = sqlx::query("SELECT facts_version FROM pg_windows WHERE host_id = 'h1'")
            .fetch_one(&state.db.pool)
            .await
            .unwrap()
            .try_get("facts_version")
            .unwrap();
        assert!(version > before.facts_version, "[{name}]");
        assert_eq!(stored, version, "[{name}] the summary was refreshed");
        let after =
            lodestore_server::catalog::pg_chain::window_summary(state, &inst.repo, "h1", SYS)
                .await
                .unwrap();
        assert_eq!(after.window.bases.len(), 2, "[{name}]");
        inst.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_a_wal_batch_runs_no_retention() {
    for backend in backends() {
        let mut inst = Instances::start(&backend, &["h1"]).await;
        let name = backend.name();
        let rules = policy("    keepLast: 1\n");
        let pool = inst.ts.state().db.pool.clone();
        sqlx::query(
            "INSERT INTO policies (id, name, repository_id, yaml, spec_json, revision, \
             created_at, updated_at) VALUES ('inst', 'inst', $1, '', $2, 1, 0, 0)",
        )
        .bind(&inst.repo)
        .bind(serde_json::to_string(&rules).unwrap())
        .execute(&pool)
        .await
        .unwrap();
        inst.put_days("h1", "", 3).await;
        let wal = inst
            .pg_wal("h1", 1, &(3..=10).collect::<Vec<_>>(), &[3])
            .await;
        let base = inst.pg_base("h1", T0, 3, 1, true).await;
        for (job, source, snapshot) in [("j-wal", "wal", &wal), ("j-base", "files", &base)] {
            sqlx::query(
                "INSERT INTO jobs (id, host_id, source, state, spec, queued_at, kind, \
                 policy_name, snapshot_id) \
                 VALUES ($1, 'h1', $2, 'succeeded', $3, 0, 'backup', 'inst', $4)",
            )
            .bind(job)
            .bind(source)
            .bind(Vec::<u8>::new())
            .bind(snapshot)
            .execute(&pool)
            .await
            .unwrap();
        }
        let retention = |job: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, String>("SELECT retention_json FROM jobs WHERE id = $1")
                    .bind(job)
                    .fetch_one(&pool)
                    .await
                    .unwrap()
            }
        };

        after_backup(inst.ts.state(), "j-wal").await.unwrap();

        assert_eq!(
            retention("j-wal").await,
            r#"{"state":"skipped"}"#,
            "[{name}]"
        );
        assert_eq!(inst.left("h1").await[""].len(), 3, "[{name}]");

        after_backup(inst.ts.state(), "j-base").await.unwrap();

        assert!(retention("j-base").await.contains("done"), "[{name}]");
        assert_eq!(
            inst.left("h1").await[""].len(),
            2,
            "[{name}] the base ran retention down to the floor"
        );
        inst.ts.stop().await;
    }
}

/// What holds the WAL of cluster 7 on `host`.
async fn hold_of(inst: &Instances, host: &str) -> WalHold {
    wal_plan(inst.ts.state(), &inst.repo, host, SYS, &Default::default())
        .await
        .unwrap()
        .hold
}

async fn rows_of(inst: &Instances, table: &str, column: &str, id: &str) -> i64 {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT COUNT(*) FROM {table} WHERE {column} = $1"
    )))
    .bind(id)
    .fetch_one(&inst.ts.state().db.pool)
    .await
    .unwrap()
    .get(0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_a_base_the_storage_keeps_goes_on_holding_its_wal() {
    for backend in backends() {
        let mut inst = Instances::start(&backend, &["h1"]).await;
        let name = backend.name();
        inst.pg_wal("h1", 1, &(3..=10).collect::<Vec<_>>(), &[3, 8])
            .await;
        let oldest = inst.pg_base("h1", T0, 3, 1, true).await;
        let newer = inst.pg_base("h1", T0 + DAY_MS, 8, 1, true).await;
        let state = inst.ts.state();
        let before = pg_chain::window_summary(state, &inst.repo, "h1", SYS)
            .await
            .unwrap();
        assert_eq!(before.index.bases.len(), 2, "[{name}]");

        bury(state, &inst.repo, &oldest, "object lock")
            .await
            .unwrap();

        assert_eq!(
            inst.cluster_ids("h1").await,
            std::slice::from_ref(&newer),
            "[{name}]"
        );
        for (table, column, n) in [
            ("snapshot_tombstones", "id", 1),
            ("pg_facts", "snapshot_id", 0),
            ("pg_base_backups", "snapshot_id", 1),
        ] {
            assert_eq!(
                rows_of(&inst, table, column, &oldest).await,
                n,
                "[{name}] {table}"
            );
        }
        let version = pg_chain::stream_version(state, &inst.repo, "h1", SYS)
            .await
            .unwrap();
        assert!(version > before.facts_version, "[{name}]");
        let after = pg_chain::window_summary(state, &inst.repo, "h1", SYS)
            .await
            .unwrap();
        assert_eq!(after.index.bases, [newer], "[{name}]");
        assert_eq!(
            hold_of(&inst, "h1").await,
            WalHold::From {
                base: oldest,
                start_lsn: Lsn(start_in(3)),
            },
            "[{name}]"
        );
        inst.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_an_unread_base_the_storage_keeps_goes_on_holding_its_wal() {
    for backend in backends() {
        let mut inst = Instances::start(&backend, &["h1", "h2", "h3"]).await;
        let name = backend.name();
        let by_key = inst.seed_row("h1", CLUSTER, T0).await;
        // unsigned: files to the catalog, a base of the cluster to its holder
        let unsigned = inst.seed_row("h2", "", T0).await;
        let mut tx = inst.ts.state().db.pool.begin().await.unwrap();
        hold_with_unread_label(&mut tx, &inst.repo, "h2", &unsigned, SYS, T0)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let files = inst.seed_row("h3", "", T0).await;

        for id in [&by_key, &unsigned, &files] {
            bury(inst.ts.state(), &inst.repo, id, "object lock")
                .await
                .unwrap();
            assert_eq!(rows_of(&inst, "snapshots", "id", id).await, 0, "[{name}]");
        }

        for (host, id) in [("h1", by_key), ("h2", unsigned)] {
            assert_eq!(
                hold_of(&inst, host).await,
                WalHold::Unknown {
                    why: WalUnknown::LabelUnread,
                    snapshot: Some(id),
                },
                "[{name}] {host}"
            );
        }
        assert_eq!(
            rows_of(&inst, "pg_base_backups", "snapshot_id", &files).await,
            0,
            "[{name}]"
        );
        inst.ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_instances_a_restart_ends_the_retention_it_interrupted() {
    for backend in backends() {
        let mut inst = Instances::start(&backend, &["h1"]).await;
        let name = backend.name();
        let jobs = [
            (
                "done",
                r#"{"state":"done","forgot":1,"kept":2,"blocked":[]}"#,
            ),
            ("running", r#"{"state":"running"}"#),
            ("skipped", r#"{"state":"skipped"}"#),
        ];
        for (id, json) in jobs {
            sqlx::query(
                "INSERT INTO jobs (id, host_id, source, state, spec, queued_at, kind, \
                 retention_json) VALUES ($1, 'h1', 'files', 'succeeded', $2, 0, 'backup', $3)",
            )
            .bind(id)
            .bind(Vec::<u8>::new())
            .bind(json)
            .execute(&inst.ts.state().db.pool)
            .await
            .unwrap();
        }

        inst.ts.restart().await;

        let left: Vec<(String, Option<String>)> =
            sqlx::query("SELECT id, retention_json FROM jobs ORDER BY id")
                .fetch_all(&inst.ts.state().db.pool)
                .await
                .unwrap()
                .iter()
                .map(|r| (r.get("id"), r.get("retention_json")))
                .collect();
        let expected: Vec<(String, Option<String>)> = jobs
            .iter()
            .map(|(id, json)| (id.to_string(), (*id != "running").then(|| json.to_string())))
            .collect();
        assert_eq!(left, expected, "[{name}]");
        inst.ts.stop().await;
    }
}
