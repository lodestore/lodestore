//! The anchors of the audit log, what the server remembers of the repositories
//! that hold them, and what it does with the log because of both.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::SeqCst;

use lodestore_format::audit::{Record, is_sealed};
use lodestore_format::crypto::Entropy;
use lodestore_format::repo::{InitOptions, PendingInit};
use lodestore_format::store::s3::StaticCredentials;
use lodestore_server::audit::stores::{self, Differs};
use lodestore_server::audit::{anchor, log, seal as seal_keys};
use lodestore_server::db::now_ms;
use lodestore_server::repos::db::{AccessKey, NewRepository, RepoLocation, create_repository};
use lodestore_testkit::fault_proxy::{FaultPlan, FaultProxy};
use lodestore_testkit::minio::MinioServer;
use serde_json::{Value, json};
use sqlx::Row;

use crate::common::audit::{HOUR, at, event, period_entry, reset_log, sealed, sql, text, write};
use crate::common::{Api, Backend, LOW_KDF, TestServer, backends};

const RETENTION: &str = "/api/v1/audit/retention";
const MINUTE: i64 = 60_000;

/// A server whose tasks leave the anchors to the test.
async fn quiet(backend: &Backend) -> TestServer {
    TestServer::start_with(backend, |c| c.schedule_tick_secs = 0).await
}

async fn one_record(ts: &TestServer) -> i64 {
    write(ts, event(now_ms(), "user.create")).await
}

async fn tick(ts: &TestServer, now: i64) {
    at(ts, now);
    anchor::tick(ts.state(), now).await.unwrap();
}

/// The names of the anchors in a repository on disk, without their MACs.
fn anchors(ts: &TestServer, name: &str) -> Vec<String> {
    let locks = ts.local_repo_root(name).join("locks");
    let mut names: Vec<String> = std::fs::read_dir(locks)
        .map(|dir| {
            dir.map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .filter_map(|file| {
                    let anchor = file.strip_prefix("audit-")?;
                    Some(anchor.rsplit_once('-')?.0.to_string())
                })
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

async fn differs(ts: &TestServer) -> BTreeMap<String, Option<Differs>> {
    stores::list(ts.state())
        .await
        .unwrap()
        .into_iter()
        .map(|store| (store.id, store.differs))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn anchors_follow_new_records() {
    for backend in backends() {
        let name = backend.name();
        let mut ts = quiet(&backend).await;
        ts.create_local_repository("a").await;
        ts.create_local_repository("b").await;
        one_record(&ts).await;
        let start = now_ms();
        tick(&ts, start).await;
        let first = anchors(&ts, "a");
        assert_eq!(first.len(), 1, "[{name}] {first:?}");
        // The same record, hash and time in both.
        assert_eq!(anchors(&ts, "b"), first, "[{name}]");

        one_record(&ts).await;
        tick(&ts, start + 59 * MINUTE).await;
        assert_eq!(anchors(&ts, "a"), first, "[{name}]");
        tick(&ts, start + HOUR + 1_000).await;
        assert_eq!(anchors(&ts, "a").len(), 2, "[{name}]");
        assert_eq!(anchors(&ts, "b"), anchors(&ts, "a"), "[{name}]");

        for hour in 2..26 {
            tick(&ts, start + hour * HOUR + 5_000).await;
        }
        assert_eq!(anchors(&ts, "a").len(), 2, "[{name}]");

        one_record(&ts).await;
        let placed = start + 27 * HOUR;
        tick(&ts, placed).await;
        assert_eq!(anchors(&ts, "a").len(), 3, "[{name}]");
        one_record(&ts).await;
        ts.restart().await;
        tick(&ts, placed + MINUTE).await;
        assert_eq!(anchors(&ts, "a").len(), 3, "[{name}]");
        tick(&ts, placed + HOUR + MINUTE).await;
        assert_eq!(anchors(&ts, "a").len(), 4, "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreachable_repository_catches_up() {
    let ts = quiet(&Backend::Sqlite).await;
    ts.create_local_repository("a").await;
    let b = ts.create_local_repository("b").await;
    let (root, away) = (ts.local_repo_root("b"), ts.local_repo_root("away"));
    std::fs::rename(&root, &away).unwrap();
    one_record(&ts).await;
    let start = now_ms();
    tick(&ts, start).await;
    assert_eq!(anchors(&ts, "a").len(), 1);
    assert!(anchor::status(ts.state(), &b).error.is_some());

    // The pauses grow from 5 minutes to an hour, and stay there.
    let mut failed_at = start;
    for pause in [5, 10, 20, 40, 60] {
        failed_at += pause * MINUTE + 1_000;
        tick(&ts, failed_at).await;
    }
    std::fs::rename(&away, &root).unwrap();
    one_record(&ts).await;
    tick(&ts, failed_at + 59 * MINUTE).await;
    assert_eq!(anchors(&ts, "b"), Vec::<String>::new());
    tick(&ts, failed_at + 60 * MINUTE + 1_000).await;
    let got = anchors(&ts, "b");
    assert_eq!(got.len(), 1);
    // The record the log ends at now, as in the other one.
    let record = |name: &String| name.split('-').nth(2).unwrap().to_string();
    assert_eq!(record(&got[0]), record(anchors(&ts, "a").last().unwrap()));
    assert!(anchor::status(ts.state(), &b).error.is_none());
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_store_that_cannot_be_written_is_behind() {
    use std::os::unix::fs::PermissionsExt;

    // What cannot be signed or written: a read-only folder, a time that does not
    // fit a name, a head below 1.
    for case in ["read only", "time", "head"] {
        let ts = quiet(&Backend::Sqlite).await;
        let a = ts.create_local_repository("a").await;
        one_record(&ts).await;
        one_record(&ts).await;
        let start = now_ms();
        tick(&ts, start).await;
        assert_eq!(anchors(&ts, "a").len(), 1, "[{case}]");

        let locks = ts.local_repo_root("a").join("locks");
        let mode =
            |mode| std::fs::set_permissions(&locks, PermissionsExt::from_mode(mode)).unwrap();
        match case {
            "read only" => {
                mode(0o555);
                sql(&ts, "DELETE FROM audit_events").await;
                sql(&ts, "UPDATE audit_head SET seq = 0").await;
                one_record(&ts).await;
            }
            "time" => {
                one_record(&ts).await;
                let late = 1i64 << 50;
                sql(&ts, format!("UPDATE audit_events SET at = {late}")).await;
            }
            _ => {
                sql(&ts, "DELETE FROM audit_events").await;
                sql(&ts, "UPDATE audit_head SET seq = -1").await;
            }
        }
        tick(&ts, start + HOUR + 1_000).await;
        assert!(!anchor::status(ts.state(), &a).behind, "[{case}]");
        tick(&ts, start + 2 * HOUR + 2_000).await;
        let status = anchor::status(ts.state(), &a);
        assert!(status.behind && status.error.is_some(), "[{case}]");
        assert_eq!(anchors(&ts, "a").len(), 1, "[{case}]");

        // A new head ends the pause of what could not be signed.
        match case {
            "read only" => mode(0o755),
            "time" => {
                one_record(&ts).await;
            }
            _ => {
                sql(&ts, "UPDATE audit_head SET seq = 0").await;
                one_record(&ts).await;
            }
        }
        // The read-only folder waits its pause out; the others do not.
        let wait = if case == "read only" { HOUR } else { MINUTE };
        tick(&ts, start + 2 * HOUR + 2_000 + wait).await;
        assert_eq!(anchors(&ts, "a").len(), 2, "[{case}]");
        assert!(!anchor::status(ts.state(), &a).behind, "[{case}]");
        ts.stop().await;
    }
}

/// What the memory says of each repository, to compare two of it.
fn summary(ts: &TestServer) -> Vec<(String, i64, Option<i64>, bool)> {
    let memory = stores::current(ts.state());
    memory
        .stores
        .iter()
        .map(|(id, known)| {
            let placed = known.placed.map(|p| p.created);
            (id.clone(), known.alive_at, placed, known.witness.is_some())
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_memory_survives_a_restart() {
    for backend in backends() {
        let name = backend.name();
        let mut ts = quiet(&backend).await;
        ts.create_local_repository("a").await;
        ts.create_local_repository("b").await;
        one_record(&ts).await;
        tick(&ts, now_ms()).await;
        let before = summary(&ts);
        assert!(before.iter().all(|s| s.2.is_some()), "[{name}] {before:?}");
        ts.restart().await;
        assert_eq!(summary(&ts), before, "[{name}]");

        // Rewritten or removed while the server runs: it puts its own back.
        for statement in [
            "UPDATE audit_memory SET nonce = ciphertext",
            "DELETE FROM audit_memory",
        ] {
            sql(&ts, statement).await;
            anchor::tick(ts.state(), now_ms()).await.unwrap();
            ts.restart().await;
            assert_eq!(summary(&ts), before, "[{name}] {statement}");
            assert!(!stores::current(ts.state()).lost, "[{name}] {statement}");
        }

        // Removed or spoilt while it does not: every repository is to decide on.
        for statement in [
            "UPDATE audit_memory SET nonce = ciphertext",
            "DELETE FROM audit_memory",
        ] {
            sql(&ts, statement).await;
            for _ in 0..2 {
                ts.restart().await;
                assert!(stores::current(ts.state()).lost, "[{name}] {statement}");
                let found = differs(&ts).await;
                assert_eq!(found.len(), 2, "[{name}]");
                assert!(
                    found.values().all(|d| *d == Some(Differs::Lost)),
                    "[{name}] {statement} {found:?}"
                );
            }
        }
        ts.stop().await;

        // With no repository there is nothing to lose.
        let mut ts = quiet(&backend).await;
        assert!(!stores::current(ts.state()).lost, "[{name}]");
        one_record(&ts).await;
        sql(&ts, "DELETE FROM audit_memory").await;
        ts.restart().await;
        assert!(!stores::current(ts.state()).lost, "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_memory_is_not_a_secret() {
    let mut ts = quiet(&Backend::Sqlite).await;
    ts.create_local_repository("a").await;
    one_record(&ts).await;
    sql(
        &ts,
        "INSERT INTO secrets (id, kind, format, nonce, ciphertext, created_at) \
         SELECT '1', 'audit memory', 2, nonce, ciphertext, 0 FROM audit_memory",
    )
    .await;
    assert!(ts.state().sealer.get_secret("1").await.is_err());

    sql(
        &ts,
        "UPDATE audit_memory SET \
         nonce = (SELECT nonce FROM secrets WHERE kind = 'repo-master'), \
         ciphertext = (SELECT ciphertext FROM secrets WHERE kind = 'repo-master')",
    )
    .await;
    ts.restart().await;
    assert!(stores::current(ts.state()).lost);
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_future_alive_time_is_replaced() {
    let mut ts = quiet(&Backend::Sqlite).await;
    let a = ts.create_local_repository("a").await;
    one_record(&ts).await;
    let year = 365 * 24 * HOUR;
    tick(&ts, now_ms() + year).await;
    let alive = |ts: &TestServer| stores::current(ts.state()).stores[&a].alive_at;
    assert!(alive(&ts) > now_ms() + year - HOUR);
    ts.restart().await;
    let replaced = alive(&ts);
    assert!(replaced <= now_ms(), "{replaced}");
    ts.restart().await;
    assert_eq!(alive(&ts), replaced);
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_moved_or_missing_store_is_named() {
    let master = "UPDATE repositories SET master_secret_id = \
                  (SELECT other.master_secret_id FROM repositories other WHERE other.name = 'b') \
                  WHERE name = 'a'";
    let slot = "UPDATE repositories SET master_secret_id = server_slot_secret_id WHERE name = 'a'";
    let cases: [(&str, &[&str], Option<Differs>); 9] = [
        (
            "location",
            &[
                "UPDATE repositories SET location_json = '{\"path\":\"/elsewhere\"}' \
               WHERE name = 'a'",
            ],
            Some(Differs::Moved),
        ),
        (
            "backend",
            &["UPDATE repositories SET backend = 's3' WHERE name = 'a'"],
            Some(Differs::Moved),
        ),
        (
            "config",
            &["UPDATE repositories SET config_hash = zeroblob(32), \
               format_repo_id = zeroblob(16) WHERE name = 'a'"],
            Some(Differs::Contents),
        ),
        ("master of another", &[master], Some(Differs::Key)),
        ("server slot", &[slot], Some(Differs::Key)),
        (
            "row",
            &["DELETE FROM repositories WHERE name = 'a'"],
            Some(Differs::Missing),
        ),
        (
            "all rows",
            &["DELETE FROM repositories"],
            Some(Differs::Missing),
        ),
        (
            "host key",
            &["UPDATE repositories SET location_json = \
               json_set(location_json, '$.host_key', 'ssh-ed25519 AAAA') WHERE name = 'a'"],
            None,
        ),
        ("nothing", &[], None),
    ];
    for (case, edits, expected) in cases {
        let ts = quiet(&Backend::Sqlite).await;
        let a = ts.create_local_repository("a").await;
        ts.create_local_repository("b").await;
        let secret = ts
            .state()
            .sealer
            .put_secret("repo-server-slot", &[1; 32])
            .await;
        let secret = secret.unwrap();
        sql(
            &ts,
            format!("UPDATE repositories SET server_slot_secret_id = '{secret}' WHERE id = '{a}'"),
        )
        .await;
        one_record(&ts).await;
        let start = now_ms();
        tick(&ts, start).await;
        for edit in edits {
            sql(&ts, *edit).await;
        }
        assert_eq!(differs(&ts).await[&a], expected, "[{case}]");

        one_record(&ts).await;
        tick(&ts, start + HOUR + 1_000).await;
        let put = if expected.is_none() { 2 } else { 1 };
        assert_eq!(anchors(&ts, "a").len(), put, "[{case}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unknown_store_never_joins_by_itself() {
    let mut ts = quiet(&Backend::Sqlite).await;
    one_record(&ts).await;
    let head = one_record(&ts).await;
    let a = ts.create_local_repository("a").await;
    assert_eq!(differs(&ts).await, BTreeMap::from([(a.clone(), None)]));
    let since: Vec<i64> = seal_keys::keys(ts.state())
        .iter()
        .map(|k| k.since)
        .collect();
    assert_eq!(since, [head]);

    // A creation that could not be saved leaves neither a row nor a memory.
    sql(
        &ts,
        "CREATE TRIGGER no_memory BEFORE UPDATE ON audit_memory \
         BEGIN SELECT RAISE(ABORT, 'no'); END",
    )
    .await;
    let new = NewRepository {
        name: "rolled back".into(),
        location: RepoLocation {
            backend: "local".into(),
            options: BTreeMap::from([("path".into(), "/nowhere".into())]),
        },
        format_repo_id: [3; 16],
        config_hash: [4; 32],
        master: lodestore_format::keys::MasterKey::from_bytes([5; 32]),
        server_slot_secret: None,
        server_creds: None,
        agent_creds: None,
    };
    assert!(create_repository(ts.state(), new).await.is_err());
    sql(&ts, "DROP TRIGGER no_memory").await;
    assert_eq!(stores::current(ts.state()).stores.len(), 1);
    assert_eq!(differs(&ts).await.len(), 1);

    // A row written past the server, while it runs and before a restart.
    for statement in [
        "CREATE TABLE copy AS SELECT * FROM repositories",
        "UPDATE copy SET id = 'planted', name = 'planted'",
        "INSERT INTO repositories SELECT * FROM copy",
        "DROP TABLE copy",
    ] {
        sql(&ts, statement).await;
    }
    for _ in 0..2 {
        anchor::tick(ts.state(), now_ms()).await.unwrap();
        assert_eq!(differs(&ts).await["planted"], Some(Differs::Unknown));
        assert!(!stores::current(ts.state()).stores.contains_key("planted"));
        ts.restart().await;
    }

    ts.stop().await;

    // A version without the journal: every repository there is, from the start.
    let ts = quiet(&Backend::Sqlite).await;
    one_record(&ts).await;
    let a = ts.create_local_repository("a").await;
    let b = ts.create_local_repository("b").await;
    reset_log(&ts).await;
    assert_eq!(
        differs(&ts).await,
        BTreeMap::from([(a.clone(), None), (b.clone(), None)])
    );
    let since: Vec<i64> = seal_keys::keys(ts.state())
        .iter()
        .map(|k| k.since)
        .collect();
    assert_eq!(since, [0, 0]);
    // One whose key does not open comes in without a witness.
    sql(
        &ts,
        format!(
            "UPDATE secrets SET ciphertext = x'00' \
             WHERE id = (SELECT master_secret_id FROM repositories WHERE id = '{b}')"
        ),
    )
    .await;
    reset_log(&ts).await;
    assert_eq!(
        differs(&ts).await,
        BTreeMap::from([(a, None), (b, Some(Differs::Key))])
    );
    assert_eq!(seal_keys::keys(ts.state()).len(), 1);
    ts.stop().await;
}

async fn days(api: &Api) -> Value {
    let response = api.get(RETENTION).await;
    assert_eq!(response.status(), 200);
    response.json().await.unwrap()
}

async fn set_days(api: &Api, days: i64) -> u16 {
    let response = api.put(RETENTION, &json!({ "days": days })).await;
    response.status().as_u16()
}

async fn seals_of(ts: &TestServer, seq: i64) -> usize {
    seal_keys::parse(&text(ts, "seals", seq).await).len()
}

async fn head(ts: &TestServer) -> i64 {
    sqlx::query_scalar("SELECT seq FROM audit_head")
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gone_store_still_seals() {
    for (case, edit) in [
        ("deleted", "DELETE FROM repositories WHERE name = 'a'"),
        (
            "moved",
            "UPDATE repositories SET location_json = '{\"path\":\"/elsewhere\"}' \
             WHERE name = 'a'",
        ),
    ] {
        let ts = quiet(&Backend::Sqlite).await;
        let api = ts.api().await;
        ts.create_local_repository("a").await;
        ts.create_local_repository("b").await;
        assert_eq!(set_days(&api, 90).await, 204, "[{case}]");
        sql(&ts, edit).await;
        assert_eq!(days(&api).await["days"], 90, "[{case}]");
        assert_eq!(set_days(&api, 100).await, 204, "[{case}]");
        assert_eq!(seals_of(&ts, head(&ts).await).await, 2, "[{case}]");
        // One connected afterwards spoils no record before it.
        ts.create_local_repository("c").await;
        assert_eq!(days(&api).await["days"], 100, "[{case}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_period_needs_every_seal() {
    let ts = quiet(&Backend::Sqlite).await;
    let api = ts.api().await;
    ts.create_local_repository("a").await;
    ts.create_local_repository("b").await;
    for only in [0, 1] {
        let mut keys = seal_keys::keys(ts.state());
        assert_eq!(keys.len(), 2);
        keys.swap(0, only);
        keys.truncate(1);
        let mut tx = ts.state().db.begin_write().await.unwrap();
        log::append_sealed(&mut tx, period_entry(90), &keys)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let got = days(&api).await;
        assert_eq!(got["days"], Value::Null, "[{only}] {got}");
    }
    sealed(&ts, period_entry(90)).await;
    assert_eq!(days(&api).await["days"], 90);
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_store_and_a_sealed_record_race() {
    for backend in backends() {
        let name = backend.name();
        let ts = quiet(&backend).await;
        let api = ts.api().await;
        ts.create_local_repository("first").await;
        for n in 0..50 {
            let repo = format!("r{n}");
            let (_, status) =
                tokio::join!(ts.create_local_repository(&repo), set_days(&api, 100 + n));
            assert_eq!(status, 204, "[{name}] {n}");
        }
        let keys = seal_keys::keys(ts.state());
        assert_eq!(keys.len(), 51, "[{name}]");
        let rows = sqlx::query(
            "SELECT seq, hash, body, seals FROM audit_events \
             WHERE action = 'audit.change_retention'",
        )
        .fetch_all(&ts.state().db.pool)
        .await
        .unwrap();
        assert_eq!(rows.len(), 50, "[{name}]");
        for row in rows {
            let seq: i64 = row.get("seq");
            let body: String = row.get("body");
            assert!(Record::parse(&body).is_ok(), "[{name}] {seq}");
            let hash = lodestore_format::audit::record_hash(body.as_bytes());
            let seals = seal_keys::parse(&row.get::<String, _>("seals"));
            assert!(is_sealed(&keys, seq, &hash, &seals), "[{name}] {seq}");
        }
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wrong_clock_does_not_stop_anchors() {
    let mut ts = quiet(&Backend::Sqlite).await;
    ts.create_local_repository("a").await;
    one_record(&ts).await;
    let now = now_ms();
    // The wall clock alone is a year ahead.
    anchor::tick(ts.state(), now + 365 * 24 * HOUR)
        .await
        .unwrap();
    assert_eq!(anchors(&ts, "a").len(), 1);

    ts.restart().await;
    one_record(&ts).await;
    tick(&ts, now).await;
    assert_eq!(anchors(&ts, "a").len(), 1);
    tick(&ts, now + HOUR + 1_000).await;
    assert_eq!(anchors(&ts, "a").len(), 2);
    one_record(&ts).await;
    tick(&ts, now + 2 * HOUR + 2_000).await;
    assert_eq!(anchors(&ts, "a").len(), 3);
    ts.stop().await;
}

/// A repository in a MinIO bucket, reached at `endpoint`.
async fn cloud_repository(ts: &TestServer, minio: &MinioServer, endpoint: &str) -> String {
    let (key, secret) = minio.root_credentials();
    let options = BTreeMap::from([
        ("bucket".to_string(), "audit".to_string()),
        ("endpoint".to_string(), endpoint.to_string()),
        ("path_style".to_string(), "true".to_string()),
    ]);
    let location = lodestore_format::store::RepoLocation {
        backend: "s3".into(),
        options: options.clone(),
    };
    let store = location
        .open(Some(StaticCredentials {
            access_key_id: key.clone(),
            secret_access_key: secret.clone(),
        }))
        .unwrap();
    let mut entropy = Entropy::os();
    let options = InitOptions {
        kdf: LOW_KDF,
        ..InitOptions::default()
    };
    let pending = PendingInit::generate(&mut entropy, options).unwrap();
    let keys = pending.read_keys();
    let new = NewRepository {
        name: "cloud".into(),
        location: RepoLocation {
            backend: location.backend,
            options: location.options,
        },
        format_repo_id: *keys.repo_id(),
        config_hash: lodestore_format::config::config_hash(pending.config_bytes()),
        master: keys.master().clone(),
        server_slot_secret: None,
        server_creds: Some(AccessKey {
            access_key_id: key,
            secret_access_key: secret,
        }),
        agent_creds: None,
    };
    pending
        .commit(&store, b"test-password", &mut entropy)
        .await
        .unwrap();
    create_repository(ts.state(), new).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hung_store_holds_one_task() {
    let minio = MinioServer::start().await;
    minio.create_bucket("audit").await;
    let proxy = FaultProxy::start(minio.endpoint(), FaultPlan::none()).await;
    let ts = quiet(&Backend::Sqlite).await;
    let cloud = cloud_repository(&ts, &minio, &proxy.endpoint()).await;
    ts.create_local_repository("local").await;
    ts.state().audit.hooks.store_wait_ms.store(100, SeqCst);
    let puts = || {
        let requests = proxy.requests();
        requests
            .iter()
            .filter(|r| r.method == "PUT" && r.path.contains("locks/audit-"))
            .count()
    };
    one_record(&ts).await;
    let (arrived, release) = proxy.hold("PUT", &[]);
    let start = now_ms();
    for n in 0..50 {
        tick(&ts, start + n * MINUTE).await;
    }
    arrived.await.unwrap();
    assert_eq!(puts(), 1);
    assert_eq!(anchors(&ts, "local").len(), 1);
    one_record(&ts).await;
    tick(&ts, start + 2 * HOUR).await;
    assert_eq!(anchors(&ts, "local").len(), 2);
    assert_eq!(puts(), 1);

    release.send(()).unwrap();
    let placed = crate::common::wait_until(std::time::Duration::from_secs(10), || async {
        stores::current(ts.state()).stores[&cloud].placed.is_some()
    })
    .await;
    assert!(placed);
    ts.stop().await;
}
