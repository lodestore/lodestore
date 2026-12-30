//! The anchors of the audit log, what the server remembers of the repositories
//! that hold them, and what it does with the log because of both.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::SeqCst;

use lodestore_format::audit::anchor::{Anchor, put_anchor, read_anchors};
use lodestore_format::audit::{Detail, Record, is_sealed, record_hash};
use lodestore_format::crypto::Entropy;
use lodestore_format::repo::{InitOptions, PendingInit};
use lodestore_format::store::BlobStore;
use lodestore_format::store::s3::StaticCredentials;
use lodestore_server::alerts;
use lodestore_server::audit::stores::{self, Differs};
use lodestore_server::audit::{anchor, integrity, log, seal as seal_keys};
use lodestore_server::db::now_ms;
use lodestore_server::repos::db::{AccessKey, NewRepository, RepoLocation, create_repository};
use lodestore_testkit::fault_proxy::{FaultPlan, FaultProxy};
use lodestore_testkit::minio::MinioServer;
use serde_json::{Value, json};
use sqlx::Row;

use crate::common::audit::{
    DAY, HOUR, acknowledge_all, aged, at, confirm, days_of_passes, event, expired, int, numbers,
    pass, period_entry, reset_log, sealed, sql, text, write,
};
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
    let cases: [(&str, &[&str], Option<Differs>); 11] = [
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
        (
            "location and contents",
            &[
                "UPDATE repositories SET location_json = '{\"path\":\"/elsewhere\"}', \
               config_hash = format_repo_id WHERE name = 'a'",
            ],
            Some(Differs::Contents),
        ),
        (
            "location and master",
            &[
                "UPDATE repositories SET location_json = '{\"path\":\"/elsewhere\"}' \
               WHERE name = 'a'",
                master,
            ],
            Some(Differs::Key),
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
        ("stopped using", "UPDATE repositories SET name = name"),
        ("deleted", "DELETE FROM repositories WHERE name = 'a'"),
        (
            "moved",
            "UPDATE repositories SET location_json = '{\"path\":\"/elsewhere\"}' \
             WHERE name = 'a'",
        ),
    ] {
        let ts = quiet(&Backend::Sqlite).await;
        let api = ts.api().await;
        let a = ts.create_local_repository("a").await;
        ts.create_local_repository("b").await;
        assert_eq!(set_days(&api, 90).await, 204, "[{case}]");
        sql(&ts, edit).await;
        if case == "stopped using" {
            assert_eq!(decide(&api, &a, false, &Value::Null).await.status(), 200);
        }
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
    let seq = sealed(&ts, period_entry(90)).await;
    assert_eq!(days(&api).await["days"], 90);
    // A check adds the seal of one connected afterwards to the record in force.
    ts.create_local_repository("c").await;
    assert_eq!(seals_of(&ts, seq).await, 2);
    integrity::check(ts.state(), now_ms()).await;
    assert_eq!(seals_of(&ts, seq).await, 3);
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
            let hash = record_hash(body.as_bytes());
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
pub(crate) async fn cloud_repository(
    ts: &TestServer,
    minio: &MinioServer,
    endpoint: &str,
) -> String {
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
async fn a_repository_being_connected_is_not_one_added_outside() {
    for backend in backends() {
        let ts = quiet(&backend).await;
        let foreign = |listed: Vec<stores::Listed>| {
            let changed = listed.into_iter().find(|s| s.differs.is_some());
            changed.map(|s| (s.name, s.differs))
        };

        // Connected between the look at the memory and the look at the rows.
        let before = stores::current(ts.state());
        ts.create_local_repository("late").await;
        let listed = stores::list_of(ts.state(), &before).await.unwrap();
        assert_eq!(foreign(listed), None, "[{}]", backend.name());

        // And at any moment of the change itself.
        let state = ts.state().clone();
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let watched = done.clone();
        let watcher = tokio::spawn(async move {
            while !watched.load(SeqCst) {
                let listed = stores::list(&state).await.unwrap();
                if let Some(changed) = listed.into_iter().find(|s| s.differs.is_some()) {
                    return Some((changed.name, changed.differs));
                }
            }
            None
        });
        for i in 0..10 {
            ts.create_local_repository(&format!("r{i}")).await;
        }
        done.store(true, SeqCst);
        assert_eq!(watcher.await.unwrap(), None, "[{}]", backend.name());
        ts.stop().await;
    }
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

const INTEGRITY: &str = "/api/v1/audit/integrity";
const CHECK: &str = "/api/v1/audit/integrity/check";

async fn view(api: &Api) -> Value {
    let response = api.get(INTEGRITY).await;
    assert_eq!(response.status(), 200);
    response.json().await.unwrap()
}

/// Checks the log at `now` and returns what the server then says.
async fn check(ts: &TestServer, api: &Api, now: i64) -> Value {
    at(ts, now);
    integrity::check(ts.state(), now).await;
    view(api).await
}

fn kinds(view: &Value) -> Vec<&str> {
    let problems = view["problems"].as_array().unwrap();
    problems
        .iter()
        .map(|p| p["kind"].as_str().unwrap())
        .collect()
}

fn store<'a>(view: &'a Value, id: &str) -> &'a Value {
    let stores = view["stores"].as_array().unwrap();
    stores.iter().find(|s| s["id"] == id).unwrap()
}

/// A log in one repository, anchored at its end. Its last records are an event
/// with its outcome, a sealed record and three of `user.create`.
async fn anchored(backend: &Backend) -> (TestServer, Api, String) {
    let ts = quiet(backend).await;
    let api = ts.api().await;
    let a = ts.create_local_repository("a").await;
    assert_eq!(api.post(CHECK, &json!({})).await.status(), 202);
    sealed(&ts, period_entry(90)).await;
    for _ in 0..3 {
        one_record(&ts).await;
    }
    tick(&ts, now_ms()).await;
    (ts, api, a)
}

/// Changes record `from` and makes every record after it, and the head, follow
/// from it, as somebody who has the database can.
pub(crate) async fn rewrite(ts: &TestServer, from: i64) {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT seq, hash, body FROM audit_events WHERE seq >= {from} ORDER BY seq"
    )))
    .fetch_all(&ts.state().db.pool)
    .await
    .unwrap();
    let mut before: Option<(String, String)> = None;
    for row in rows {
        let (seq, old, body): (i64, String, String) =
            (row.get("seq"), row.get("hash"), row.get("body"));
        let body = match &before {
            Some((was, is)) => body.replace(was, is),
            None => body.replace("\"user.create\"", "\"user.delete\""),
        };
        let new = data_encoding::HEXLOWER.encode(&record_hash(body.as_bytes()));
        sqlx::query("UPDATE audit_events SET body = $1, hash = $2 WHERE seq = $3")
            .bind(body)
            .bind(&new)
            .bind(seq)
            .execute(&ts.state().db.pool)
            .await
            .unwrap();
        before = Some((old, new));
    }
    let (_, last) = before.unwrap();
    sql(ts, format!("UPDATE audit_head SET hash = '{last}'")).await;
    sql(
        ts,
        format!("UPDATE audit_events SET action = 'user.delete' WHERE seq = {from}"),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn edits_in_the_database_are_found() {
    let body = "UPDATE audit_events SET body = REPLACE(body, 'user.create', 'user.delete') \
                WHERE seq = {N}";
    let tail: [&str; 2] = [
        "DELETE FROM audit_events WHERE seq > {N}",
        "UPDATE audit_head SET seq = {N}, \
         hash = (SELECT hash FROM audit_events WHERE seq = {N})",
    ];
    let copy = "INSERT INTO audit_events SELECT {AT}, hash, body, seals, at, kind, of_seq, \
                actor_kind, actor_id, actor_name, owner_id, address, action, object_kind, \
                object_id, object_name, outcome, outcome_seq, follow_kind, follow_id, count, \
                search FROM audit_events WHERE seq = {N}";
    let below = copy.replace("{AT}", "-5");
    let beyond = copy.replace("{AT}", "{H} + 1000");
    let cases: Vec<(&str, Vec<&str>, &str)> = vec![
        ("body", vec![body], "columns"),
        (
            "actor",
            vec!["UPDATE audit_events SET actor_name = 'x' WHERE seq = {N}"],
            "columns",
        ),
        (
            "action",
            vec!["UPDATE audit_events SET action = 'x' WHERE seq = {N}"],
            "columns",
        ),
        (
            "at",
            vec!["UPDATE audit_events SET at = at + 1 WHERE seq = {N}"],
            "columns",
        ),
        (
            "seals",
            vec!["UPDATE audit_events SET seals = '[]' WHERE action = 'audit.change_retention'"],
            "columns",
        ),
        (
            "outcome of an event",
            vec![
                "UPDATE audit_events SET outcome = 'failed' \
                 WHERE action = 'audit.check' AND kind = 'event'",
            ],
            "columns",
        ),
        (
            "row",
            vec!["DELETE FROM audit_events WHERE seq = {N}"],
            "missing",
        ),
        ("tail", tail.to_vec(), "missing"),
        (
            "head",
            vec![
                "UPDATE audit_head SET hash = \
                 '1111111111111111111111111111111111111111111111111111111111111111'",
            ],
            "changed",
        ),
        (
            "log",
            vec!["UPDATE audit_head SET log_id = '22222222222222222222222222222222'"],
            "other_log",
        ),
        ("a row below", vec![below.as_str()], "changed"),
        ("a row beyond", vec![beyond.as_str()], "changed"),
        (
            "a field name",
            vec![
                "UPDATE audit_events SET body = REPLACE(body, '\"kind\":', '\"kinx\":') \
                 WHERE seq = {N}",
            ],
            "columns",
        ),
    ];
    let sqlite_only: [(&str, Vec<&str>, &str); 3] = [
        (
            "blob body",
            vec!["UPDATE audit_events SET body = x'00' WHERE seq = {N}"],
            "changed",
        ),
        (
            "number hash",
            vec!["UPDATE audit_events SET hash = x'07' WHERE seq = {N}"],
            "columns",
        ),
        (
            "text time",
            vec!["UPDATE audit_events SET at = 'abc' WHERE seq = {N}"],
            "columns",
        ),
    ];
    for backend in backends() {
        let name = backend.name();
        let extra: &[_] = match backend {
            Backend::Sqlite => &sqlite_only,
            Backend::Postgres(_) => &[],
        };
        for (case, edits, kind) in cases.iter().chain(extra) {
            let (ts, api, _) = anchored(&backend).await;
            let end = head(&ts).await;
            for edit in edits {
                let edit = edit.replace("{N}", &(end - 1).to_string());
                sql(&ts, edit.replace("{H}", &end.to_string())).await;
            }
            let got = check(&ts, &api, now_ms()).await;
            assert_eq!(got["outcome"], "mismatch", "[{name} {case}] {got}");
            assert!(kinds(&got).contains(kind), "[{name} {case}] {got}");
            ts.stop().await;
        }

        let (ts, api, _) = anchored(&backend).await;
        rewrite(&ts, head(&ts).await - 1).await;
        let got = check(&ts, &api, now_ms()).await;
        assert_eq!(got["outcome"], "mismatch", "[{name} rewritten] {got}");
        assert!(kinds(&got).contains(&"changed"), "[{name} rewritten] {got}");
        ts.stop().await;

        // A record of a form this server does not know, chained on correctly.
        let (ts, api, _) = anchored(&backend).await;
        let end = head(&ts).await;
        let last = text(&ts, "body", end).await;
        let mut envelope: Value = serde_json::from_str(&last).unwrap();
        let fields = envelope.as_object_mut().unwrap();
        fields.retain(|field, _| matches!(field.as_str(), "v" | "log" | "at"));
        fields.insert("seq".into(), (end + 1).into());
        fields.insert("prev".into(), text(&ts, "hash", end).await.into());
        let added = envelope.to_string();
        let hash = data_encoding::HEXLOWER.encode(&record_hash(added.as_bytes()));
        sql(
            &ts,
            copy.replace("{AT}", "{H}")
                .replace("{H}", &(end + 1).to_string())
                .replace("{N}", &end.to_string()),
        )
        .await;
        sqlx::query("UPDATE audit_events SET body = $1, hash = $2 WHERE seq = $3")
            .bind(added)
            .bind(&hash)
            .bind(end + 1)
            .execute(&ts.state().db.pool)
            .await
            .unwrap();
        sql(
            &ts,
            format!("UPDATE audit_head SET seq = {}, hash = '{hash}'", end + 1),
        )
        .await;
        let got = check(&ts, &api, now_ms()).await;
        assert_eq!(got["outcome"], "mismatch", "[{name} envelope] {got}");
        ts.stop().await;
    }

    // A row without a number cannot be placed at all.
    for number in ["NULL", "'x'"] {
        let (ts, api, _) = anchored(&Backend::Sqlite).await;
        let end = head(&ts).await;
        sql(
            &ts,
            format!("UPDATE audit_events SET seq = {number} WHERE seq = {end}"),
        )
        .await;
        let got = check(&ts, &api, now_ms()).await;
        assert_eq!(got["outcome"], "unconfirmed", "[{number}] {got}");
        assert_eq!(got["reasons"], json!(["check_failed"]), "[{number}] {got}");
        assert!(got["checked_at"].is_i64(), "[{number}] {got}");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mass_edit_is_one_problem() {
    let (ts, api, _) = anchored(&Backend::Sqlite).await;
    let first = head(&ts).await + 1;
    aged(&ts, 0, 2501).await;
    tick(&ts, now_ms() + 2 * HOUR).await;
    let edit = |to: i64| {
        format!("UPDATE audit_events SET address = 'x' WHERE seq >= {first} AND seq < {to}")
    };
    sql(&ts, edit(first + 2500)).await;
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(kinds(&got), ["columns"], "{got}");
    let problem = &got["problems"][0];
    assert_eq!(problem["count"], 2500);
    assert_eq!(problem["records"].as_array().unwrap().len(), 1000);
    let id = problem["id"].clone();
    sql(&ts, edit(first + 2501)).await;
    let got = check(&ts, &api, now_ms()).await;
    assert_ne!(got["problems"][0]["id"], id);
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_honest_log_has_no_problems() {
    for backend in backends() {
        let name = backend.name();
        let ts = quiet(&backend).await;
        let api = ts.api().await;
        ts.create_local_repository("a").await;
        reset_log(&ts).await;
        aged(&ts, 100, 10).await;
        assert_eq!(set_days(&api, 90).await, 204, "[{name}]");
        days_of_passes(&ts, now_ms()).await;
        at(&ts, now_ms());
        assert_eq!(expired(&ts).await.len(), 1, "[{name}]");
        assert_eq!(set_days(&api, 400).await, 204, "[{name}]");
        sql(&ts, "UPDATE sessions SET authenticated_at = 0").await;
        assert_eq!(set_days(&api, 200).await, 403, "[{name}]");
        let api = ts.api().await;
        let token = json!({ "name": "t", "scopes": ["audit:read"], "expires_in_days": null });
        let made = api.post("/api/v1/tokens", &token).await;
        assert_eq!(made.status(), 201, "[{name}]");
        let operator = ts.user("op", "operator").await;
        for _ in 0..30 {
            assert_eq!(set_days(&operator, 100).await, 403, "[{name}]");
        }
        tick(&ts, now_ms()).await;
        check(&ts, &api, now_ms()).await;
        let response = acknowledge(&api, &[], "r").await;
        assert_eq!(refused(response).await, (409, "integrity_changed".into()));

        // An outcome written while a check is under way.
        let gate = ts.state().audit.hooks.check_gate.clone().lock_owned().await;
        let listed = ts.state().audit.hooks.listed.load(SeqCst);
        let (state, now) = (ts.state().clone(), now_ms());
        let running = tokio::spawn(async move { integrity::check(&state, now).await });
        listed_past(&ts, listed).await;
        assert_eq!(api.post(CHECK, &json!({})).await.status(), 202);
        drop(gate);
        running.await.unwrap();
        for got in [view(&api).await, check(&ts, &api, now_ms()).await] {
            assert_eq!(got["outcome"], "ok", "[{name}] {got}");
            assert_eq!(got["reasons"], json!([]), "[{name}]");
        }
        ts.stop().await;
    }
}

/// Waits for a check to have listed the anchors since `before`.
async fn listed_past(ts: &TestServer, before: u64) {
    let listed = || async { ts.state().audit.hooks.listed.load(SeqCst) > before };
    assert!(crate::common::wait_until(std::time::Duration::from_secs(10), listed).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_seal_of_a_new_store_proves_nothing() {
    for action in [
        "audit.expired",
        "audit.change_retention",
        "audit.acknowledge_gap",
    ] {
        let (ts, api, _) = anchored(&Backend::Sqlite).await;
        let through = head(&ts).await;
        ts.create_local_repository("m").await;
        one_record(&ts).await;
        tick(&ts, now_ms() + 2 * HOUR).await;
        let hash = text(&ts, "hash", through).await;
        sql(
            &ts,
            format!("DELETE FROM audit_events WHERE seq <= {through}"),
        )
        .await;
        let mut entry = event(now_ms(), action);
        entry.details.insert("through_seq".into(), through.into());
        entry.details.insert("through_hash".into(), hash.into());
        entry.details.insert("days".into(), 90.into());
        let keys = seal_keys::keys(ts.state());
        let mut tx = ts.state().db.begin_write().await.unwrap();
        log::append_sealed(&mut tx, entry, &keys[1..].to_vec())
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let got = check(&ts, &api, now_ms()).await;
        assert_eq!(got["outcome"], "mismatch", "[{action}] {got}");
        if action != "audit.acknowledge_gap" {
            assert_eq!(days(&api).await["days"], Value::Null, "[{action}]");
        }
        ts.stop().await;
    }
}

/// The files under `locks/` of a repository on disk, sorted.
fn lock_files(ts: &TestServer, name: &str) -> Vec<std::path::PathBuf> {
    let locks = ts.local_repo_root(name).join("locks");
    let mut files: Vec<_> = std::fs::read_dir(locks)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    files.sort();
    files
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_confirmed_is_not_ok() {
    use std::os::unix::fs::PermissionsExt;

    let ts = quiet(&Backend::Sqlite).await;
    let api = ts.api().await;
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(got["outcome"], "unconfirmed", "{got}");
    assert_eq!(got["reasons"], json!(["no_repository"]));

    let a = ts.create_local_repository("a").await;
    let got = view(&api).await;
    assert_eq!(store(&got, &a)["state"], "no_anchors", "{got}");
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(got["reasons"], json!(["no_anchors"]), "{got}");
    tick(&ts, now_ms()).await;
    assert_eq!(check(&ts, &api, now_ms()).await["outcome"], "ok");

    ts.state().audit.hooks.name_limit.store(1, SeqCst);
    one_record(&ts).await;
    tick(&ts, now_ms() + 2 * HOUR).await;
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(got["reasons"], json!(["crowded"]), "{got}");
    assert_eq!(kinds(&got), Vec::<&str>::new(), "{got}");
    ts.state().audit.hooks.name_limit.store(0, SeqCst);

    // Records nothing can be put for, for three hours.
    let locks = ts.local_repo_root("a").join("locks");
    let mode = |mode| std::fs::set_permissions(&locks, PermissionsExt::from_mode(mode)).unwrap();
    mode(0o555);
    one_record(&ts).await;
    let start = now_ms() + 4 * HOUR;
    for hour in 0..3 {
        tick(&ts, start + hour * HOUR + 1_000 * hour).await;
    }
    let got = check(&ts, &api, start + 3 * HOUR).await;
    assert_eq!(got["outcome"], "unconfirmed", "{got}");
    assert_eq!(got["reasons"], json!(["behind"]), "{got}");
    mode(0o755);

    // One that answers is enough; the other says what is wrong with it.
    let b = ts.create_local_repository("b").await;
    tick(&ts, start + 6 * HOUR).await;
    let root = ts.local_repo_root("b");
    std::fs::rename(&root, ts.local_repo_root("away")).unwrap();
    let got = check(&ts, &api, start + 6 * HOUR).await;
    assert_eq!(got["outcome"], "ok", "{got}");
    assert_eq!(store(&got, &a)["state"], "confirmed", "{got}");
    assert_eq!(store(&got, &b)["state"], "unreachable", "{got}");
    assert!(store(&got, &b)["detail"].is_string(), "{got}");
    assert!(store(&got, &b)["since"].is_i64(), "{got}");
    std::fs::rename(ts.local_repo_root("a"), ts.local_repo_root("gone")).unwrap();
    let got = check(&ts, &api, start + 7 * HOUR).await;
    assert_eq!(got["outcome"], "unconfirmed", "{got}");
    assert_eq!(got["reasons"], json!(["unreachable"]), "{got}");
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_check_that_never_ends_is_reported() {
    let ts = quiet(&Backend::Sqlite).await;
    let api = ts.api().await;
    ts.create_local_repository("a").await;
    one_record(&ts).await;
    let gate = ts.state().audit.hooks.check_gate.clone().lock_owned().await;
    let (state, now) = (ts.state().clone(), now_ms());
    let running = tokio::spawn(async move { integrity::check(&state, now).await });
    listed_past(&ts, 0).await;
    at(&ts, now_ms() + 25 * HOUR);
    let got = view(&api).await;
    assert_eq!(got["outcome"], "not_checked", "{got}");
    assert_eq!(got["running"], true);
    at(&ts, now_ms() + 27 * HOUR);
    let got = view(&api).await;
    assert_eq!(got["outcome"], "unconfirmed", "{got}");
    assert_eq!(got["reasons"], json!(["check_stalled"]), "{got}");
    drop(gate);
    running.await.unwrap();

    // And one that ended long ago no longer stands.
    tick(&ts, now_ms()).await;
    assert_eq!(check(&ts, &api, now_ms()).await["outcome"], "ok");
    at(&ts, now_ms() + 27 * HOUR);
    let got = view(&api).await;
    assert_eq!(got["outcome"], "unconfirmed", "{got}");
    let reasons = got["reasons"].as_array().unwrap();
    assert!(reasons.contains(&json!("check_stalled")), "{got}");
    ts.stop().await;
}

/// Copies a repository without its anchors to `to`, and points the row at it.
async fn redirect(ts: &TestServer, from: &str, to: &str) {
    let (source, copy) = (ts.local_repo_root(from), ts.local_repo_root(to));
    std::fs::create_dir_all(&copy).unwrap();
    std::fs::copy(source.join("config"), copy.join("config")).unwrap();
    let location = json!({ "path": copy.to_str().unwrap() }).to_string();
    sql(
        ts,
        format!("UPDATE repositories SET location_json = '{location}' WHERE name = '{from}'"),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_redirected_store_never_confirms() {
    for case in ["moved", "one row", "every row", "anchored again"] {
        let (ts, api, a) = anchored(&Backend::Sqlite).await;
        let b = ts.create_local_repository("b").await;
        tick(&ts, now_ms()).await;
        assert_eq!(
            check(&ts, &api, now_ms()).await["outcome"],
            "ok",
            "[{case}]"
        );
        match case {
            "moved" => redirect(&ts, "a", "x").await,
            "one row" => sql(&ts, "DELETE FROM repositories WHERE name = 'a'").await,
            "every row" => sql(&ts, "DELETE FROM repositories").await,
            _ => {}
        }
        rewrite(&ts, head(&ts).await - 1).await;
        if case == "anchored again" {
            one_record(&ts).await;
            tick(&ts, now_ms() + 2 * HOUR).await;
        }
        let got = check(&ts, &api, now_ms()).await;
        assert_eq!(got["outcome"], "mismatch", "[{case}] {got}");
        if case != "anchored again" {
            assert_eq!(store(&got, &a)["state"], "store_changed", "[{case}] {got}");
        }
        if case == "every row" {
            assert_eq!(store(&got, &b)["state"], "store_changed", "[{case}] {got}");
            assert_eq!(store(&got, &b)["change"], "missing", "[{case}] {got}");
            let was = &store(&got, &b)["old_address"];
            assert!(was.as_str().unwrap().ends_with("repo-b"), "[{case}] {got}");
        }
        if case == "moved" {
            assert_eq!(store(&got, &a)["change"], "moved", "{got}");
            assert!(
                store(&got, &a)["address"]
                    .as_str()
                    .unwrap()
                    .ends_with("repo-x")
            );
            assert!(
                store(&got, &a)["old_address"]
                    .as_str()
                    .unwrap()
                    .ends_with("repo-a")
            );
        }
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_anchor_is_noticed() {
    for edited in [false, true] {
        let (ts, api, a) = anchored(&Backend::Sqlite).await;
        one_record(&ts).await;
        let second = head(&ts).await;
        tick(&ts, now_ms() + 2 * HOUR).await;
        let files = lock_files(&ts, "a");
        assert_eq!(files.len(), 2);
        assert_eq!(check(&ts, &api, now_ms()).await["outcome"], "ok");
        std::fs::remove_file(&files[1]).unwrap();
        if edited {
            rewrite(&ts, second - 2).await;
        }
        for round in 0..2 {
            let got = check(&ts, &api, now_ms()).await;
            assert_eq!(got["outcome"], "mismatch", "[{edited} {round}] {got}");
            let problems = got["problems"].as_array().unwrap();
            let gone = problems.iter().find(|p| p["kind"] == "anchor_gone");
            let gone = gone.unwrap_or_else(|| panic!("[{edited} {round}] {got}"));
            assert_eq!(gone["store"], a.as_str(), "{got}");
            assert_eq!(gone["anchor"], second, "{got}");
            assert_eq!(kinds(&got).contains(&"changed"), edited, "{got}");
            one_record(&ts).await;
            tick(&ts, now_ms() + (round + 2) * 2 * HOUR).await;
        }
        ts.stop().await;
    }

    // A memory older than the list, which has a later anchor, says nothing.
    let mut ts = quiet(&Backend::Sqlite).await;
    ts.create_local_repository("a").await;
    one_record(&ts).await;
    tick(&ts, now_ms()).await;
    sql(&ts, "CREATE TABLE kept AS SELECT * FROM audit_memory").await;
    one_record(&ts).await;
    tick(&ts, now_ms() + 2 * HOUR).await;
    sql(&ts, "DELETE FROM audit_memory").await;
    sql(&ts, "INSERT INTO audit_memory SELECT * FROM kept").await;
    ts.restart().await;
    std::fs::remove_file(&lock_files(&ts, "a")[0]).unwrap();
    let api = ts.api().await;
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(got["outcome"], "ok", "{got}");
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_anchor_placed_during_a_check_is_not_missing() {
    let (ts, api, a) = anchored(&Backend::Sqlite).await;
    let before = stores::current(ts.state()).stores[&a].placed.unwrap();
    let gate = ts.state().audit.hooks.check_gate.clone().lock_owned().await;
    let (state, now) = (ts.state().clone(), now_ms());
    let running = tokio::spawn(async move { integrity::check(&state, now).await });
    listed_past(&ts, 0).await;
    one_record(&ts).await;
    tick(&ts, now_ms() + 2 * HOUR).await;
    drop(gate);
    running.await.unwrap();
    let got = view(&api).await;
    assert_eq!(got["outcome"], "ok", "{got}");
    let placed = stores::current(ts.state()).stores[&a].placed.unwrap();
    assert!(placed.seq > before.seq);
    ts.stop().await;
}

/// Puts an anchor as another process with this database would.
async fn put_as_another(ts: &TestServer, id: &str, ahead: i64) {
    let opened = stores::open(ts.state(), id).await.ok().unwrap();
    let log: String = sqlx::query_scalar("SELECT log_id FROM audit_head")
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap();
    let log = data_encoding::HEXLOWER.decode(log.as_bytes()).unwrap();
    let anchor = Anchor {
        log: log.try_into().unwrap(),
        seq: head(ts).await + ahead,
        created: now_ms(),
        hash: [9; 32],
    };
    let (k_srv, repo_id) = (opened.keys.k_srv(), opened.keys.repo_id());
    put_anchor(&opened.store, k_srv, repo_id, &anchor)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_copy_is_named() {
    for (ahead, kind) in [(0, "changed"), (5, "missing")] {
        let (ts, api, a) = anchored(&Backend::Sqlite).await;
        put_as_another(&ts, &a, ahead).await;
        let got = check(&ts, &api, now_ms()).await;
        assert_eq!(got["outcome"], "mismatch", "[{kind}] {got}");
        assert_eq!(kinds(&got), [kind], "{got}");
        assert_eq!(got["problems"][0]["other_server"], true, "{got}");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_database_is_noticed() {
    let mut ts = quiet(&Backend::Sqlite).await;
    let a = ts.create_local_repository("a").await;
    one_record(&ts).await;
    tick(&ts, now_ms()).await;
    let copy = ts.dir.path().join("copy.db");
    sql(&ts, format!("VACUUM INTO '{}'", copy.display())).await;
    for _ in 0..5 {
        one_record(&ts).await;
    }
    let ended = head(&ts).await;
    // The wall clock of the anchor stays before the restart below.
    at(&ts, now_ms() + 2 * HOUR);
    anchor::tick(ts.state(), now_ms()).await.unwrap();
    let anchored_at = stores::current(ts.state()).stores[&a]
        .placed
        .unwrap()
        .created;

    let url = format!("sqlite://{}?mode=rw", copy.display());
    ts.config.database_url = lodestore_server::config::Secret::new(url);
    ts.restart().await;
    let api = ts.api().await;
    assert_eq!(set_days(&api, 90).await, 204);
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(got["outcome"], "mismatch", "{got}");
    let problem = got["problems"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["to"] == ended)
        .unwrap_or_else(|| panic!("{got}"));
    assert!(problem["count"].as_u64().unwrap() > 0, "{got}");
    assert_eq!(problem["to_at"], anchored_at, "{got}");
    assert_eq!(problem["store"], a.as_str(), "{got}");
    assert_eq!(problem["anchor"], ended, "{got}");
    assert_eq!(problem["other_server"], false, "{got}");
    assert_eq!(set_days(&api, 100).await, 204);
    assert!(head(&ts).await > 0);
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_log_in_an_old_bucket_asks_once() {
    let ts = quiet(&Backend::Sqlite).await;
    ts.create_local_repository("a").await;
    one_record(&ts).await;
    let old = one_record(&ts).await;
    tick(&ts, now_ms()).await;
    reset_log(&ts).await;
    sql(
        &ts,
        "UPDATE audit_head SET log_id = '33333333333333333333333333333333'",
    )
    .await;
    let api = ts.api().await;
    at(&ts, now_ms() + 2 * MINUTE);
    assert!(integrity::step(ts.state(), now_ms()).await);
    let got = view(&api).await;
    assert_eq!(got["outcome"], "mismatch", "{got}");
    assert_eq!(kinds(&got), ["other_log"], "{got}");
    assert_eq!(got["problems"][0]["to"], old, "{got}");
    accept_gap(&api, &got).await;
    one_record(&ts).await;
    tick(&ts, now_ms() + 2 * HOUR).await;
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(got["problems"], json!([]), "{got}");
    assert_eq!(got["outcome"], "acknowledged", "{got}");

    let a = store(&got, got["stores"][0]["id"].as_str().unwrap())["id"].clone();
    let opened = stores::open(ts.state(), a.as_str().unwrap()).await;
    let opened = opened.ok().unwrap();
    let third = Anchor {
        log: [4; 16],
        seq: 1,
        created: now_ms(),
        hash: [9; 32],
    };
    let (k_srv, repo_id) = (opened.keys.k_srv(), opened.keys.repo_id());
    put_anchor(&opened.store, k_srv, repo_id, &third)
        .await
        .unwrap();
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(kinds(&got), ["other_log"], "{got}");
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_check_comes_a_minute_after_start() {
    let ts = quiet(&Backend::Sqlite).await;
    let step = async |later: i64| {
        at(&ts, now_ms() + later);
        integrity::step(ts.state(), now_ms() + later).await
    };
    assert!(!step(50_000).await);
    assert!(step(MINUTE).await);
    assert!(!step(MINUTE + 1_000).await);
    // A new repository gets its first anchor, and that is checked.
    ts.create_local_repository("a").await;
    one_record(&ts).await;
    tick(&ts, now_ms() + 2 * MINUTE).await;
    assert!(step(2 * MINUTE).await);
    assert!(!step(3 * MINUTE).await);
    // Confirmed: in a day. With nothing to confirm it: in an hour.
    assert!(!step(23 * HOUR).await);
    assert!(step(25 * HOUR).await);
    std::fs::rename(ts.local_repo_root("a"), ts.local_repo_root("away")).unwrap();
    assert!(step(50 * HOUR).await);
    assert!(!step(50 * HOUR + 59 * MINUTE).await);
    assert!(step(52 * HOUR).await);
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_returned_store_is_checked_at_once() {
    let (ts, api, a) = anchored(&Backend::Sqlite).await;
    let (root, away) = (ts.local_repo_root("a"), ts.local_repo_root("away"));
    std::fs::rename(&root, &away).unwrap();
    one_record(&ts).await;
    let start = now_ms() + 2 * HOUR;
    tick(&ts, start).await;
    at(&ts, start);
    assert!(integrity::step(ts.state(), start).await);
    assert_eq!(store(&view(&api).await, &a)["state"], "unreachable");
    let later = start + 3 * HOUR;
    tick(&ts, later).await;
    assert!(integrity::step(ts.state(), later).await);
    assert!(!integrity::step(ts.state(), later).await);

    // The next check is an hour away, and the pause after the failure is not.
    std::fs::rename(&away, &root).unwrap();
    let back = later + 11 * MINUTE;
    tick(&ts, back).await;
    if !integrity::step(ts.state(), back).await {
        panic!("{}", view(&api).await);
    }
    let got = view(&api).await;
    assert_eq!(got["outcome"], "ok", "{got}");
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_check_can_be_asked_for() {
    let ts = quiet(&Backend::Sqlite).await;
    let api = ts.api().await;
    ts.create_local_repository("a").await;
    one_record(&ts).await;
    tick(&ts, now_ms()).await;
    let records = |action: &str| {
        let query = format!("SELECT COUNT(*) FROM audit_events WHERE action = '{action}'");
        let pool = ts.state().db.pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(query))
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    let operator = ts.user("op", "operator").await;
    assert_eq!(operator.post(CHECK, &json!({})).await.status(), 403);
    let token = json!({ "name": "t", "scopes": ["audit:read"], "expires_in_days": null });
    let made: Value = api
        .post("/api/v1/tokens", &token)
        .await
        .json()
        .await
        .unwrap();
    let bearer = reqwest::Client::new()
        .post(format!("{}{CHECK}", ts.rest_url()))
        .bearer_auth(made["token"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(bearer.status(), 403);

    let gate = ts.state().audit.hooks.check_gate.clone().lock_owned().await;
    assert_eq!(api.post(CHECK, &json!({})).await.status(), 202);
    let (state, now) = (ts.state().clone(), now_ms());
    let running = tokio::spawn(async move { integrity::step(&state, now).await });
    listed_past(&ts, 0).await;
    assert_eq!(view(&api).await["running"], true);
    assert_eq!(api.post(CHECK, &json!({})).await.status(), 202);
    drop(gate);
    assert!(running.await.unwrap());
    // The one that was running is the one that was asked for again.
    assert!(!integrity::step(ts.state(), now_ms()).await);
    assert_eq!(view(&api).await["running"], false);

    let asked = records("audit.check").await;
    assert!(asked > 0);
    let all = head(&ts).await;
    check(&ts, &api, now_ms()).await;
    assert_eq!(head(&ts).await, all);
    ts.stop().await;
}

#[test]
fn every_action_is_in_the_schema() {
    let spec = serde_json::to_value(lodestore_server::api::openapi()).unwrap();
    let schemas = &spec["components"]["schemas"];
    let codes: Vec<&str> = lodestore_server::audit::ACTIONS
        .iter()
        .map(|(code, _)| *code)
        .collect();
    assert_eq!(schemas["AuditAction"]["type"], "string");
    assert_eq!(schemas["AuditAction"]["enum"], json!(codes));
    assert_eq!(
        schemas["AuditItem"]["properties"]["action"]["type"],
        "string"
    );
}

/// A server with one repository behind a proxy, anchored at its end.
async fn in_the_cloud() -> (MinioServer, TestServer, Api, String, FaultProxy) {
    let minio = MinioServer::start().await;
    minio.create_bucket("audit").await;
    let proxy = FaultProxy::start(minio.endpoint(), FaultPlan::none()).await;
    let ts = quiet(&Backend::Sqlite).await;
    let api = ts.api().await;
    let cloud = cloud_repository(&ts, &minio, &proxy.endpoint()).await;
    one_record(&ts).await;
    tick(&ts, now_ms()).await;
    (minio, ts, api, cloud, proxy)
}

pub(crate) const DENIED: &str =
    "<Error><Code>AccessDenied</Code><Message>Access Denied.</Message></Error>";
pub(crate) const NOT_IMPLEMENTED: &str =
    "<Error><Code>NotImplemented</Code><Message>Not implemented.</Message></Error>";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_store_is_judged_by_what_its_lists_say() {
    let nothing = "<ListBucketResult><Name>audit</Name><IsTruncated>false</IsTruncated>\
                   </ListBucketResult>";
    let no_versions = "<ListVersionsResult><Name>audit</Name><IsTruncated>false</IsTruncated>\
                       </ListVersionsResult>";
    let cases = [
        // A store without versions confirms; one that refuses to list them does not.
        ("versions", 501, NOT_IMPLEMENTED, "confirmed", "unsupported"),
        ("versions", 403, DENIED, "partial", "refused"),
        // Listing forbidden.
        ("list-type", 403, DENIED, "unreachable", ""),
    ];
    for (query, status, body, state, versions) in cases {
        let (_minio, ts, api, cloud, proxy) = in_the_cloud().await;
        proxy.answer_query("GET", query, status, body);
        let got = check(&ts, &api, now_ms()).await;
        let shown = store(&got, &cloud);
        assert_eq!(shown["state"], state, "[{status}] {got}");
        assert_eq!(shown["versions"].as_str().unwrap_or(""), versions, "{got}");
        let outcome = if state == "confirmed" {
            "ok"
        } else {
            "unconfirmed"
        };
        assert_eq!(got["outcome"], outcome, "[{status}] {got}");
        ts.stop().await;
    }

    // Lists that leave the anchors out, while each of them can still be read.
    let (_minio, ts, api, cloud, proxy) = in_the_cloud().await;
    proxy.answer_query("GET", "list-type", 200, nothing);
    proxy.answer_query("GET", "versions", 200, no_versions);
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(kinds(&got), Vec::<&str>::new(), "{got}");
    assert_eq!(got["outcome"], "unconfirmed", "{got}");
    assert!(store(&got, &cloud)["anchor_record"].is_i64(), "{got}");
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unfinished_list_is_partial() {
    let (_minio, ts, api, cloud, proxy) = in_the_cloud().await;
    ts.state().audit.hooks.read_limit_ms.store(3_000, SeqCst);
    let (_arrived, _release) = proxy.hold("GET", &["versions"]);
    let got = check(&ts, &api, now_ms()).await;
    let shown = store(&got, &cloud);
    assert_eq!(shown["state"], "partial", "{got}");
    assert_eq!(got["reasons"], json!(["partial"]), "{got}");
    let detail = shown["detail"].as_str().unwrap();
    assert!(
        detail.contains("locks/") && detail.contains("1 objects"),
        "{detail}"
    );
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(got["outcome"], "ok", "{got}");
    ts.stop().await;
}

/// A folder is listed whole, unlike a bucket, so anything can be in the way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strangers_in_locks_are_counted_and_left() {
    let (ts, api, a) = anchored(&Backend::Sqlite).await;
    let foreign = ts.local_repo_root("a").join("locks/x-not-an-anchor");
    std::fs::write(&foreign, b"").unwrap();
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(store(&got, &a)["strangers"], 1, "{got}");
    assert_eq!(got["outcome"], "ok", "{got}");
    assert!(foreign.exists());
    ts.stop().await;
}

/// Records `days` old, four to a day, oldest first, and an anchor of each in
/// every one of `ids`, a second after it.
async fn history(ts: &TestServer, ids: &[&str], days: std::ops::RangeInclusive<i64>) {
    let today = now_ms() / DAY * DAY;
    for day in days.rev() {
        for hour in 0..4 {
            let at = today - day * DAY + hour * HOUR;
            let seq = write(ts, event(at, "user.create")).await;
            for id in ids {
                put_for(ts, id, seq, at + 1_000).await;
            }
        }
    }
}

async fn log_of(ts: &TestServer) -> [u8; 16] {
    let log: String = sqlx::query_scalar("SELECT log_id FROM audit_head")
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap();
    let log = data_encoding::HEXLOWER.decode(log.as_bytes()).unwrap();
    log.try_into().unwrap()
}

/// Puts the anchor of record `seq` as made at `created`.
async fn put_for(ts: &TestServer, id: &str, seq: i64, created: i64) {
    let opened = stores::open(ts.state(), id).await.ok().unwrap();
    let hash = text(ts, "hash", seq).await;
    let hash = data_encoding::HEXLOWER.decode(hash.as_bytes()).unwrap();
    let anchor = Anchor {
        log: log_of(ts).await,
        seq,
        created,
        hash: hash.try_into().unwrap(),
    };
    let (k_srv, repo_id) = (opened.keys.k_srv(), opened.keys.repo_id());
    put_anchor(&opened.store, k_srv, repo_id, &anchor)
        .await
        .unwrap();
}

/// How many anchors each UTC day of `ago` days back still has, on disk.
async fn per_day(ts: &TestServer, id: &str, name: &str) -> BTreeMap<i64, usize> {
    let opened = stores::open(ts.state(), id).await.ok().unwrap();
    let (k_srv, repo_id) = (opened.keys.k_srv(), opened.keys.repo_id());
    let today = now_ms() / DAY;
    let mut days = BTreeMap::new();
    for file in lock_files(ts, name) {
        let key = format!("locks/{}", file.file_name().unwrap().to_str().unwrap());
        if let Some(anchor) = Anchor::open(k_srv, repo_id, &key) {
            *days.entry(today - anchor.created / DAY).or_default() += 1;
        }
    }
    days
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn extra_anchors_are_removed_after_a_check() {
    let ts = quiet(&Backend::Sqlite).await;
    let api = ts.api().await;
    let a = ts.create_local_repository("a").await;
    reset_log(&ts).await;
    history(&ts, &[&a], 1..=40).await;
    let all = lock_files(&ts, "a");
    assert_eq!(all.len(), 160);

    // Nothing is removed while the log does not match, or is not confirmed.
    let seq = head(&ts).await;
    let was = text(&ts, "address", seq).await;
    sql(
        &ts,
        format!("UPDATE audit_events SET address = 'x' WHERE seq = {seq}"),
    )
    .await;
    assert_eq!(check(&ts, &api, now_ms()).await["outcome"], "mismatch");
    assert_eq!(lock_files(&ts, "a"), all);
    sql(
        &ts,
        format!("UPDATE audit_events SET address = '{was}' WHERE seq = {seq}"),
    )
    .await;
    ts.state().audit.hooks.name_limit.store(100, SeqCst);
    assert_eq!(check(&ts, &api, now_ms()).await["outcome"], "unconfirmed");
    assert_eq!(lock_files(&ts, "a"), all);
    ts.state().audit.hooks.name_limit.store(0, SeqCst);

    assert_eq!(check(&ts, &api, now_ms()).await["outcome"], "ok");
    let days = per_day(&ts, &a, "a").await;
    for day in 1..=40 {
        let kept = days[&day];
        match day {
            1..=29 => assert_eq!(kept, 4, "day {day}"),
            31.. => assert_eq!(kept, 1, "day {day}"),
            _ => {}
        }
    }
    assert_eq!(check(&ts, &api, now_ms()).await["outcome"], "ok");
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn extra_anchors_leave_their_locked_versions() {
    let minio = MinioServer::start().await;
    minio.create_locked_bucket("audit").await;
    let ts = quiet(&Backend::Sqlite).await;
    let api = ts.api().await;
    let cloud = cloud_repository(&ts, &minio, minio.endpoint()).await;
    reset_log(&ts).await;
    history(&ts, &[&cloud], 40..=41).await;
    let opened = stores::open(ts.state(), &cloud).await.ok().unwrap();
    let listed = async || {
        let progress = Default::default();
        let limit = usize::MAX;
        let (k_srv, repo_id) = (opened.keys.k_srv(), opened.keys.repo_id());
        let set = read_anchors(&opened.store, k_srv, repo_id, limit, &progress);
        let set = set.await.unwrap();
        (set.live.len(), set.hidden.len())
    };
    assert_eq!(listed().await, (8, 0));
    assert_eq!(check(&ts, &api, now_ms()).await["outcome"], "ok");
    assert_eq!(listed().await, (2, 6));
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(got["outcome"], "ok", "{got}");
    assert_eq!(store(&got, &cloud)["hidden"], 0, "{got}");
    assert_eq!(listed().await, (2, 6));
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cleanup_keeps_the_remembered_anchors() {
    let ts = quiet(&Backend::Sqlite).await;
    let api = ts.api().await;
    let a = ts.create_local_repository("a").await;
    reset_log(&ts).await;
    let then = (now_ms() / DAY - 40) * DAY;
    // The clock stepped back: the later record was signed "before".
    let first = write(&ts, event(then, "user.create")).await;
    put_for(&ts, &a, first, then + 2 * HOUR).await;
    let second = write(&ts, event(then, "user.create")).await;
    put_for(&ts, &a, second, then + HOUR).await;
    let both = lock_files(&ts, "a");
    for later in [0, 40 * DAY] {
        let got = check(&ts, &api, now_ms() + later).await;
        assert_eq!(got["outcome"], "ok", "{got}");
        assert_eq!(lock_files(&ts, "a"), both);
    }
    let known = &stores::current(ts.state()).stores[&a];
    assert_eq!(known.matched.unwrap().seq, second);
    assert_eq!(known.placed.unwrap().seq, first);
    ts.stop().await;
}

/// Files whose names look like anchors and fail their check.
fn plant(ts: &TestServer, name: &str, from: usize, count: usize) {
    let locks = ts.local_repo_root(name).join("locks");
    for n in from..from + count {
        std::fs::write(locks.join(format!("audit-v1-!{n:05}")), b"").unwrap();
    }
}

fn planted(ts: &TestServer, name: &str) -> usize {
    let files = lock_files(ts, name);
    let names = files.iter().filter_map(|f| f.file_name()?.to_str());
    names.filter(|n| n.starts_with("audit-v1-!")).count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn anchors_of_another_log_are_never_removed() {
    let ts = quiet(&Backend::Sqlite).await;
    let api = ts.api().await;
    let a = ts.create_local_repository("a").await;
    reset_log(&ts).await;
    history(&ts, &[&a], 40..=41).await;
    let opened = stores::open(ts.state(), &a).await.ok().unwrap();
    for seq in [1, 2] {
        let other = Anchor {
            log: [7; 16],
            seq,
            created: now_ms() - 400 * DAY + seq,
            hash: [9; 32],
        };
        let (k_srv, repo_id) = (opened.keys.k_srv(), opened.keys.repo_id());
        put_anchor(&opened.store, k_srv, repo_id, &other)
            .await
            .unwrap();
    }
    let locks = ts.local_repo_root("a").join("locks");
    for name in ["audit-v2-later", "x-not-an-anchor"] {
        std::fs::write(locks.join(name), b"").unwrap();
    }
    let kept = lock_files(&ts, "a");
    plant(&ts, "a", 0, 300);
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(got["outcome"], "mismatch", "{got}");
    assert_eq!(lock_files(&ts, "a"), kept);
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_swapped_key_erases_nothing() {
    let master = "UPDATE repositories SET master_secret_id = \
                  (SELECT other.master_secret_id FROM repositories other WHERE other.name = 'b') \
                  WHERE name = 'a'";
    let slot = "UPDATE repositories SET master_secret_id = server_slot_secret_id WHERE name = 'a'";
    for swap in [master, slot] {
        let ts = quiet(&Backend::Sqlite).await;
        let api = ts.api().await;
        let a = ts.create_local_repository("a").await;
        let b = ts.create_local_repository("b").await;
        let sealer = &ts.state().sealer;
        let secret = sealer.put_secret("repo-server-slot", &[1; 32]).await;
        let secret = secret.unwrap();
        sql(
            &ts,
            format!("UPDATE repositories SET server_slot_secret_id = '{secret}' WHERE id = '{a}'"),
        )
        .await;
        reset_log(&ts).await;
        history(&ts, &[&a, &b], 40..=44).await;
        let all = lock_files(&ts, "a");
        assert_eq!(all.len(), 20);
        let own: String =
            sqlx::query_scalar("SELECT master_secret_id FROM repositories WHERE name = 'a'")
                .fetch_one(&ts.state().db.pool)
                .await
                .unwrap();
        sql(&ts, swap).await;
        one_record(&ts).await;
        tick(&ts, now_ms()).await;
        for _ in 0..2 {
            let got = check(&ts, &api, now_ms()).await;
            assert_eq!(store(&got, &a)["state"], "store_changed", "{got}");
            assert_eq!(store(&got, &a)["change"], "key", "{got}");
            assert_eq!(lock_files(&ts, "a"), all);
        }
        sql(
            &ts,
            format!("UPDATE repositories SET master_secret_id = '{own}' WHERE name = 'a'"),
        )
        .await;
        let got = check(&ts, &api, now_ms()).await;
        assert_eq!(store(&got, &a)["state"], "confirmed", "{got}");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn planted_names_do_not_stick() {
    let ts = quiet(&Backend::Sqlite).await;
    let api = ts.api().await;
    let a = ts.create_local_repository("a").await;
    one_record(&ts).await;
    tick(&ts, now_ms()).await;
    ts.state().audit.hooks.name_limit.store(10, SeqCst);
    plant(&ts, "a", 0, 30);
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(store(&got, &a)["state"], "crowded", "{got}");
    assert_eq!(planted(&ts, "a"), 0);
    assert!(integrity::step(ts.state(), now_ms()).await);
    let got = view(&api).await;
    assert_eq!(got["outcome"], "ok", "{got}");

    // Names that keep coming are followed at once only so often.
    let mut checks = 0;
    let now = now_ms() + 30 * HOUR;
    at(&ts, now);
    loop {
        plant(&ts, "a", 100 + checks * 20, 20);
        if !integrity::step(ts.state(), now).await {
            break;
        }
        checks += 1;
        assert!(checks < 20);
    }
    assert_eq!(checks, 7);
    at(&ts, now + HOUR + 1_000);
    assert!(integrity::step(ts.state(), now + HOUR).await);
    assert!(!integrity::step(ts.state(), now + HOUR).await);
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn planted_names_under_object_lock_stay_and_are_named() {
    let minio = MinioServer::start().await;
    minio.create_locked_bucket("audit").await;
    let ts = quiet(&Backend::Sqlite).await;
    let api = ts.api().await;
    let cloud = cloud_repository(&ts, &minio, minio.endpoint()).await;
    let local = ts.create_local_repository("local").await;
    one_record(&ts).await;
    tick(&ts, now_ms()).await;
    let opened = stores::open(ts.state(), &cloud).await.ok().unwrap();
    for n in 0..12 {
        let name = format!("locks/audit-v1-!{n:05}");
        opened
            .store
            .put_if_absent(&name, Default::default())
            .await
            .unwrap();
    }
    ts.state().audit.hooks.name_limit.store(10, SeqCst);
    for _ in 0..2 {
        let got = check(&ts, &api, now_ms()).await;
        assert_eq!(got["outcome"], "ok", "{got}");
        assert_eq!(store(&got, &local)["state"], "confirmed", "{got}");
        let shown = store(&got, &cloud);
        assert_eq!(shown["state"], "crowded", "{got}");
        let detail = shown["detail"].as_str().unwrap();
        assert!(detail.contains("locks/audit-v1-"), "{detail}");
    }
    ts.stop().await;
}

/// A log of `old` expired records and a young one in one repository, a day after
/// its first pass: the next pass at the returned time deletes.
async fn due(backend: &Backend, old: usize) -> (TestServer, Api, i64) {
    let ts = quiet(backend).await;
    let api = ts.api().await;
    ts.create_local_repository("a").await;
    reset_log(&ts).await;
    aged(&ts, 400, old).await;
    aged(&ts, 1, 1).await;
    let now = now_ms();
    assert!(!pass(&ts, now).await);
    (ts, api, now + DAY + 1_000)
}

/// An anchor and a check at `now`, on both clocks.
async fn checked(ts: &TestServer, now: i64) {
    at(ts, now);
    confirm(ts, now).await;
}

async fn expire(ts: &TestServer, now: i64) -> bool {
    at(ts, now);
    lodestore_server::audit::retention::expire(ts.state(), now)
        .await
        .unwrap()
}

async fn problem(api: &Api) -> String {
    days(api).await["problem"]
        .as_str()
        .unwrap_or_default()
        .into()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expiry_waits_for_a_check() {
    // The chain written anew, and its tail cut with the record of the period.
    for case in ["rewritten", "cut"] {
        let (ts, api, due) = due(&Backend::Sqlite, 5).await;
        sealed(&ts, period_entry(90)).await;
        checked(&ts, due).await;
        if case == "rewritten" {
            rewrite(&ts, 3).await;
        } else {
            sql(&ts, "DELETE FROM audit_events WHERE seq > 4").await;
            sql(
                &ts,
                "UPDATE audit_head SET seq = 4, \
                 hash = (SELECT hash FROM audit_events WHERE seq = 4)",
            )
            .await;
        }
        let stay = numbers(&ts).await;
        checked(&ts, due).await;
        assert!(!expire(&ts, due).await, "[{case}]");
        assert_eq!(numbers(&ts).await, stay, "[{case}]");
        let problem = problem(&api).await;
        assert!(problem.contains("match its anchors"), "[{case}] {problem}");
        ts.stop().await;
    }

    // Records the last anchor does not reach, and a check of yesterday.
    let (ts, api, due) = due(&Backend::Sqlite, 5).await;
    let stay = {
        aged(&ts, 400, 2).await;
        at(&ts, due);
        integrity::check(ts.state(), due).await;
        numbers(&ts).await
    };
    assert!(!expire(&ts, due).await);
    assert_eq!(numbers(&ts).await, stay);
    let got = problem(&api).await;
    assert!(got.contains("a: no anchor could be written"), "{got}");
    checked(&ts, due + 2 * HOUR).await;
    assert!(!expire(&ts, due + DAY + 3 * HOUR).await);
    assert_eq!(numbers(&ts).await, stay);
    let got = problem(&api).await;
    assert!(got.contains("more than a day old"), "{got}");

    // The only repository does not answer for three days.
    let (root, away) = (ts.local_repo_root("a"), ts.local_repo_root("away"));
    std::fs::rename(&root, &away).unwrap();
    aged(&ts, 400, 1).await;
    let stay = numbers(&ts).await;
    let later = due + 4 * DAY;
    assert!(!pass(&ts, later).await);
    assert_eq!(numbers(&ts).await, stay);
    let got = problem(&api).await;
    assert!(got.contains("a: "), "{got}");
    assert!(got.contains("stop using this one"), "{got}");
    // Another one, once it holds an anchor, is enough.
    ts.create_local_repository("b").await;
    pass(&ts, later + 2 * HOUR).await;
    assert!(numbers(&ts).await[0] > 5, "{got}");
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn edits_between_check_and_deletion_delete_nothing() {
    let change = "UPDATE audit_events SET body = REPLACE(body, 'user.create', 'user.delete') \
                  WHERE seq = 3";
    for backend in backends() {
        for case in [
            "young records dated back",
            "a body",
            "a body and the tail",
            "the action of the period",
            "an expiry nobody sealed",
        ] {
            for between in [false, true] {
                // A batch reads only what was appended since the walk.
                if between
                    && !matches!(case, "young records dated back" | "an expiry nobody sealed")
                {
                    continue;
                }
                let name = format!("[{}] {case}, between batches: {between}", backend.name());
                let (ts, _, due) = due(&backend, 25).await;
                ts.state().audit.hooks.batch_rows.store(10, SeqCst);
                let period = sealed(&ts, period_entry(365)).await;
                checked(&ts, due).await;
                if between {
                    assert!(expire(&ts, due).await, "{name}");
                }
                let last = head(&ts).await;
                match case {
                    "young records dated back" => {
                        sql(&ts, "UPDATE audit_events SET at = 0 WHERE seq > 25").await;
                        let noted = due - 2 * DAY;
                        sql(
                            &ts,
                            format!(
                                "UPDATE audit_head SET expire_seq = {last}, \
                                 expire_noted_at = {noted}"
                            ),
                        )
                        .await;
                    }
                    "a body" => sql(&ts, change.replace("= 3", "= 23")).await,
                    "a body and the tail" => {
                        sql(&ts, change.replace("= 3", "= 23")).await;
                        sql(&ts, format!("DELETE FROM audit_events WHERE seq = {last}")).await;
                        sql(
                            &ts,
                            format!(
                                "UPDATE audit_head SET seq = {0}, hash = \
                                 (SELECT hash FROM audit_events WHERE seq = {0})",
                                last - 1
                            ),
                        )
                        .await;
                    }
                    "the action of the period" => {
                        let edit = format!(
                            "UPDATE audit_events SET action = 'user.create' WHERE seq = {period}"
                        );
                        sql(&ts, edit).await;
                    }
                    _ => {
                        let mut entry = event(due, "audit.expired");
                        entry.details.insert("days".into(), 90.into());
                        write(&ts, entry).await;
                    }
                }
                let stay = numbers(&ts).await;
                assert!(!expire(&ts, due).await, "{name}");
                assert_eq!(numbers(&ts).await, stay, "{name}");
                assert!(integrity::step(ts.state(), due).await, "{name}");
                ts.stop().await;
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_period_set_after_the_check_is_obeyed() {
    for between in [false, true] {
        let (ts, api, due) = due(&Backend::Sqlite, 25).await;
        ts.state().audit.hooks.batch_rows.store(10, SeqCst);
        sealed(&ts, period_entry(90)).await;
        checked(&ts, due).await;
        if between {
            assert!(expire(&ts, due).await);
        }
        assert_eq!(set_days(&api, 3650).await, 204);
        let stay = numbers(&ts).await;
        assert!(!expire(&ts, due).await, "{between}");
        assert!(!expire(&ts, due).await, "{between}");
        assert_eq!(numbers(&ts).await, stay, "{between}");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_row_outside_the_log_does_not_silence_expiry() {
    for number in ["-5", "1000"] {
        let (ts, api, due) = due(&Backend::Sqlite, 5).await;
        let insert = format!(
            "INSERT INTO audit_events SELECT {number}, hash, body, seals, at, kind, of_seq, \
             actor_kind, actor_id, actor_name, owner_id, address, action, object_kind, \
             object_id, object_name, outcome, outcome_seq, follow_kind, follow_id, count, \
             search FROM audit_events WHERE seq = 2"
        );
        sql(&ts, insert).await;
        checked(&ts, due).await;
        assert!(!expire(&ts, due).await, "[{number}]");
        let got = problem(&api).await;
        assert!(got.contains("match its anchors"), "[{number}] {got}");
        // Acknowledging raises the head to a row beyond it.
        if number == "1000" {
            sql(
                &ts,
                "UPDATE audit_head SET seq = 1000, \
                 hash = (SELECT hash FROM audit_events WHERE seq = 1000)",
            )
            .await;
            checked(&ts, due).await;
        }

        acknowledge_all(&ts, due).await;
        checked(&ts, due).await;
        expire(&ts, due).await;
        let left = numbers(&ts).await;
        assert!(!left.contains(&5), "[{number}] {left:?}");
        let through = int(&expired(&ts).await[0], "through_seq");
        assert!(through >= 1, "[{number}] {through}");
        checked(&ts, due).await;
        let got = view(&api).await;
        assert_eq!(got["problems"], json!([]), "[{number}] {got}");
        assert_eq!(days(&api).await["problem"], Value::Null, "[{number}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_log_with_too_many_breaks_keeps_everything() {
    let (ts, api, due) = due(&Backend::Sqlite, 20).await;
    ts.state().audit.hooks.break_limit.store(2, SeqCst);
    for seq in [3, 6, 9, 12, 15] {
        sql(
            &ts,
            format!("UPDATE audit_events SET body = 'x' || body WHERE seq = {seq}"),
        )
        .await;
    }
    let stay = numbers(&ts).await;
    checked(&ts, due).await;
    acknowledge_all(&ts, due).await;
    checked(&ts, due).await;
    assert!(!expire(&ts, due).await);
    assert!(numbers(&ts).await.starts_with(&stay));
    let got = problem(&api).await;
    assert!(got.starts_with("More was found wrong than"), "{got}");
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_run_of_damaged_records_expires_whole() {
    // The last expired record is 60; 61 is young.
    for (run, kept_from) in [(16..=45, 61), (1..=30, 61), (31..=60, 30)] {
        let (ts, api, due) = due(&Backend::Sqlite, 60).await;
        ts.state().audit.hooks.batch_rows.store(10, SeqCst);
        let mut hashes = BTreeMap::new();
        for seq in 1..=60 {
            hashes.insert(seq, text(&ts, "hash", seq).await);
        }
        let (first, last) = (*run.start(), *run.end());
        sql(
            &ts,
            format!(
                "UPDATE audit_events SET body = 'damaged' WHERE seq BETWEEN {first} AND {last}"
            ),
        )
        .await;
        checked(&ts, due).await;
        acknowledge_all(&ts, due).await;
        checked(&ts, due).await;
        while expire(&ts, due).await {}
        let left = numbers(&ts).await;
        assert_eq!(left[0], kept_from, "{run:?} {left:?}");
        for record in expired(&ts).await {
            let through = int(&record, "through_seq");
            assert!(!run.contains(&(through + 1)), "{run:?} {through}");
            let hash = Detail::Text(hashes[&through].as_str().into());
            assert_eq!(record.details["through_hash"], hash, "{run:?} {through}");
        }
        checked(&ts, due).await;
        let got = view(&api).await;
        assert_eq!(got["problems"], json!([]), "{run:?} {got}");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_acknowledgement_outlives_its_record() {
    let (mut ts, api, due) = due(&Backend::Sqlite, 5).await;
    sql(
        &ts,
        "UPDATE audit_events SET body = 'x' || body WHERE seq = 3",
    )
    .await;
    checked(&ts, due).await;
    acknowledge_all(&ts, due).await;
    let ack = head(&ts).await;
    checked(&ts, due).await;
    // A year on the acknowledgement has expired too.
    let later = due + 400 * DAY;
    assert!(!pass(&ts, later).await);
    let later = later + DAY + 1_000;
    checked(&ts, later).await;

    let stay = numbers(&ts).await;
    // Nowhere to keep it: the batch ends before it.
    ts.state().audit.hooks.kept_limit.store(10, SeqCst);
    while expire(&ts, later).await {}
    assert!(numbers(&ts).await.contains(&ack), "{stay:?}");
    let got = problem(&api).await;
    assert!(got.contains("no room left"), "{got}");
    ts.state().audit.hooks.kept_limit.store(0, SeqCst);
    ts.state().audit.retention.clear();

    // The memory cannot be written: the batch is not deleted.
    checked(&ts, later).await;
    let stay = numbers(&ts).await;
    let refuse = "CREATE TRIGGER refuse BEFORE UPDATE ON audit_memory \
                  BEGIN SELECT RAISE(ABORT, 'no'); END";
    sql(&ts, refuse).await;
    at(&ts, later);
    let result = lodestore_server::audit::retention::expire(ts.state(), later).await;
    result.unwrap_err();
    assert_eq!(numbers(&ts).await, stay);
    sql(&ts, "DROP TRIGGER refuse").await;

    checked(&ts, later).await;
    let before = sqlx::query("SELECT nonce, ciphertext FROM audit_memory")
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap();
    let before: (Vec<u8>, Vec<u8>) = (before.get("nonce"), before.get("ciphertext"));
    while expire(&ts, later).await {}
    assert!(!numbers(&ts).await.contains(&ack));

    let acknowledged = async |api: &Api| {
        let got = view(api).await;
        assert_eq!(got["outcome"], "acknowledged", "{got}");
        let gap = &got["acknowledged"][0];
        assert_eq!(gap["name"], "admin", "{got}");
        assert_eq!(gap["reason"], "restored by hand", "{got}");
        assert_eq!(gap["at"], due, "{got}");
    };
    checked(&ts, later).await;
    acknowledged(&api).await;
    // The row of the memory removed, or put back as it was before.
    let (mut api, mut later) = (api, later);
    for case in ["removed", "as before"] {
        sql(&ts, "DELETE FROM audit_memory").await;
        if case == "as before" {
            sqlx::query("INSERT INTO audit_memory (id, nonce, ciphertext) VALUES (1, $1, $2)")
                .bind(before.0.clone())
                .bind(before.1.clone())
                .execute(&ts.state().db.pool)
                .await
                .unwrap();
        }
        later += 2 * HOUR;
        checked(&ts, later).await;
        acknowledged(&api).await;
        ts.restart().await;
        api = ts.api().await;
        later += 2 * HOUR;
        checked(&ts, later).await;
        acknowledged(&api).await;
    }
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_expiry_seal_does_not_stop_retention() {
    let (ts, api, due) = due(&Backend::Sqlite, 5).await;
    checked(&ts, due).await;
    expire(&ts, due).await;
    assert_eq!(expired(&ts).await.len(), 1);
    sql(
        &ts,
        "UPDATE audit_events SET seals = '' WHERE action = 'audit.expired'",
    )
    .await;
    checked(&ts, due).await;
    let got = problem(&api).await;
    assert!(got.contains("match its anchors"), "{got}");
    accept_gap(&api, &view(&api).await).await;
    checked(&ts, due).await;
    let got = problem(&api).await;
    assert!(got.starts_with("The record that sets the period"), "{got}");
    assert_eq!(set_days(&api, 365).await, 204);

    let stay = numbers(&ts).await;
    days_of_passes(&ts, due + 400 * DAY).await;
    let left = numbers(&ts).await;
    assert!(left[0] > stay[0], "{stay:?} {left:?}");
    let got = view(&api).await;
    assert_eq!(got["problems"], json!([]), "{got}");
    assert_eq!(days(&api).await["problem"], Value::Null);
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gone_repository_that_is_not_waited_for_lets_retention_on() {
    let (ts, api, due) = due(&Backend::Sqlite, 5).await;
    let b = ts.create_local_repository("b").await;
    checked(&ts, due).await;
    sql(&ts, format!("DELETE FROM repositories WHERE id = '{b}'")).await;
    checked(&ts, due).await;
    assert!(!expire(&ts, due).await);
    assert!(numbers(&ts).await.contains(&5));
    decided(&api, &view(&api).await, &b, false).await;
    checked(&ts, due).await;
    expire(&ts, due).await;
    assert!(!numbers(&ts).await.contains(&5));
    assert_eq!(days(&api).await["problem"], Value::Null);
    ts.stop().await;
}

/// A check that waits on a repository holds nothing that others wait for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_check_delays_nobody() {
    let (ts, api, a) = anchored(&Backend::Sqlite).await;
    let c = ts.create_local_repository("c").await;
    let gate = ts.state().audit.hooks.check_gate.clone().lock_owned().await;
    let (state, now) = (ts.state().clone(), now_ms());
    let running = tokio::spawn(async move { integrity::check(&state, now).await });
    listed_past(&ts, 0).await;

    assert_eq!(set_days(&api, 100).await, 204);
    let before = anchors(&ts, "a").len();
    tick(&ts, now_ms() + 2 * HOUR).await;
    assert_eq!(anchors(&ts, "a").len(), before + 1);
    redirect(&ts, "c", "x").await;
    let got = view(&api).await;
    assert_eq!(got["running"], true, "{got}");
    assert_eq!(store(&got, &c)["state"], "store_changed", "{got}");
    assert_ne!(store(&got, &a)["state"], "store_changed", "{got}");
    drop(gate);
    running.await.unwrap();
    ts.stop().await;
}

/// The check before has confirmed the log, so nothing but the one under way
/// keeps retention from deleting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expiry_waits_for_the_end_of_a_check() {
    for backend in backends() {
        let name = backend.name();
        let (ts, _, due) = due(&backend, 5).await;
        checked(&ts, due).await;
        let stay = numbers(&ts).await;
        assert_eq!(stay[0], 1, "[{name}]");

        let gate = ts.state().audit.hooks.check_gate.clone().lock_owned().await;
        let before = ts.state().audit.hooks.listed.load(SeqCst);
        let state = ts.state().clone();
        let running = tokio::spawn(async move { integrity::check(&state, due).await });
        listed_past(&ts, before).await;
        let state = ts.state().clone();
        let expiring =
            tokio::spawn(
                async move { lodestore_server::audit::retention::expire(&state, due).await },
            );
        let ended = || async { expiring.is_finished() };
        let limit = std::time::Duration::from_secs(2);
        assert!(
            !crate::common::wait_until(limit, ended).await,
            "[{name}] retention ran during a check"
        );
        assert_eq!(numbers(&ts).await, stay, "[{name}]");

        drop(gate);
        running.await.unwrap();
        assert!(!expiring.await.unwrap().unwrap(), "[{name}]");
        assert_eq!(numbers(&ts).await[0], 6, "[{name}]");
        ts.stop().await;
    }
}

const ACKNOWLEDGE: &str = "/api/v1/audit/integrity/acknowledge";
const STORES: &str = "/api/v1/audit/integrity/stores";
/// A row at a number of its own, copied from row `{N}`.
const COPY: &str = "INSERT INTO audit_events SELECT {AT}, hash, body, seals, at, kind, of_seq, \
                    actor_kind, actor_id, actor_name, owner_id, address, action, object_kind, \
                    object_id, object_name, outcome, outcome_seq, follow_kind, follow_id, \
                    count, search FROM audit_events WHERE seq = {N}";

fn ids(view: &Value) -> Vec<String> {
    let problems = view["problems"].as_array().unwrap();
    problems
        .iter()
        .map(|p| p["id"].as_str().unwrap().into())
        .collect()
}

/// The status of a refusal and its code.
async fn refused(response: reqwest::Response) -> (u16, String) {
    let status = response.status().as_u16();
    let body: Value = response.json().await.unwrap_or_default();
    (status, body["code"].as_str().unwrap_or_default().into())
}

async fn acknowledge(api: &Api, ids: &[String], reason: &str) -> reqwest::Response {
    api.post(ACKNOWLEDGE, &json!({ "problems": ids, "reason": reason }))
        .await
}

/// Acknowledges everything `got` shows, and returns the result that follows.
async fn accept_gap(api: &Api, got: &Value) -> Value {
    let response = acknowledge(api, &ids(got), "restored by hand").await;
    let status = response.status();
    let body: Value = response.json().await.unwrap();
    assert_eq!(status, 200, "{body}");
    body
}

/// Decides about the repository `id` as `shown` in a result.
async fn decide(api: &Api, id: &str, accept: bool, shown: &Value) -> reqwest::Response {
    let place = &shown["place"];
    let body = json!({ "store": id, "use": accept, "reason": "moved it", "place": place });
    api.post(STORES, &body).await
}

/// Decides about the repository as `got` shows it, and returns the new result.
async fn decided(api: &Api, got: &Value, id: &str, accept: bool) -> Value {
    let response = decide(api, id, accept, store(got, id)).await;
    let status = response.status();
    let body: Value = response.json().await.unwrap();
    assert_eq!(status, 200, "{body}");
    body
}

async fn count(ts: &TestServer, condition: &str) -> i64 {
    let query = format!("SELECT COUNT(*) FROM audit_events WHERE {condition}");
    sqlx::query_scalar(sqlx::AssertSqlSafe(query))
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap()
}

const DONE: &str = "action = 'audit.acknowledge_gap' AND outcome = 'done'";

/// What the records of acknowledgements say, one map for each.
async fn gaps(ts: &TestServer) -> Vec<BTreeMap<String, Detail>> {
    let query = format!("SELECT body FROM audit_events WHERE {DONE} ORDER BY seq");
    let bodies: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(query))
        .fetch_all(&ts.state().db.pool)
        .await
        .unwrap();
    bodies
        .iter()
        .map(|body| Record::parse(body).unwrap().details)
        .collect()
}

/// Appends a record with nothing but what places it in the chain.
async fn append_bare(ts: &TestServer) {
    let end = head(ts).await;
    let last = text(ts, "body", end).await;
    let mut envelope: Value = serde_json::from_str(&last).unwrap();
    let fields = envelope.as_object_mut().unwrap();
    fields.retain(|field, _| matches!(field.as_str(), "v" | "log" | "at"));
    fields.insert("seq".into(), (end + 1).into());
    fields.insert("prev".into(), text(ts, "hash", end).await.into());
    let added = envelope.to_string();
    let hash = data_encoding::HEXLOWER.encode(&record_hash(added.as_bytes()));
    let copy = COPY.replace("{AT}", &(end + 1).to_string());
    sql(ts, copy.replace("{N}", &end.to_string())).await;
    sqlx::query("UPDATE audit_events SET body = $1, hash = $2 WHERE seq = $3")
        .bind(added)
        .bind(&hash)
        .bind(end + 1)
        .execute(&ts.state().db.pool)
        .await
        .unwrap();
    let head = format!("UPDATE audit_head SET seq = {}, hash = '{hash}'", end + 1);
    sql(ts, head).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acknowledging_needs_a_password_and_the_same_gap() {
    for backend in backends() {
        let name = backend.name();
        let (ts, api, a) = anchored(&backend).await;
        let end = head(&ts).await;
        sql(
            &ts,
            format!("DELETE FROM audit_events WHERE seq = {}", end - 4),
        )
        .await;
        let got = check(&ts, &api, now_ms()).await;
        assert_eq!(got["outcome"], "mismatch", "[{name}] {got}");
        let shown = ids(&got);

        sql(&ts, "UPDATE sessions SET authenticated_at = 0").await;
        let response = acknowledge(&api, &shown, "r").await;
        assert_eq!(refused(response).await, (403, "step_up_required".into()));
        let seals: String = sqlx::query_scalar(
            "SELECT seals FROM audit_events WHERE action = 'audit.acknowledge_gap' \
             AND outcome = 'refused'",
        )
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap();
        assert!(seal_keys::parse(&seals).is_empty(), "[{name}]");

        let api = ts.api().await;
        for reason in ["", "  ", &"я".repeat(501)] {
            let response = acknowledge(&api, &shown, reason).await;
            assert_eq!(response.status(), 422, "[{name}] {reason}");
        }
        let body = json!({ "problems": shown, "reason": "r" });
        let token = ts.issue_token(&["audit:read"]).await;
        let response = reqwest::Client::new()
            .post(format!("{}{ACKNOWLEDGE}", ts.rest_url()))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 403, "[{name}]");
        let operator = ts.user("op", "operator").await;
        assert_eq!(operator.post(ACKNOWLEDGE, &body).await.status(), 403);

        // Not exactly what is shown. A check is asked for.
        integrity::step(ts.state(), now_ms()).await;
        assert!(!integrity::step(ts.state(), now_ms()).await, "[{name}]");
        let mut more = shown.clone();
        more.push("00".repeat(32));
        for wrong in [Vec::new(), more] {
            let response = acknowledge(&api, &wrong, "r").await;
            assert_eq!(refused(response).await, (409, "integrity_changed".into()));
        }
        assert!(integrity::step(ts.state(), now_ms()).await, "[{name}]");
        assert_eq!(count(&ts, DONE).await, 0, "[{name}]");

        // A log that cannot be written.
        let shown = ids(&view(&api).await);
        let refuse: &[&str] = match backend {
            Backend::Sqlite => &["CREATE TRIGGER refuse BEFORE INSERT ON audit_events \
                                  BEGIN SELECT RAISE(ABORT, 'no'); END"],
            Backend::Postgres(_) => &[
                "CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS \
                 $$ BEGIN RAISE EXCEPTION 'no'; END $$",
                "CREATE TRIGGER refuse BEFORE INSERT ON audit_events \
                 FOR EACH ROW EXECUTE FUNCTION refuse()",
            ],
        };
        for statement in refuse {
            sql(&ts, *statement).await;
        }
        let response = acknowledge(&api, &shown, "r").await;
        assert_eq!(refused(response).await, (503, "audit_unavailable".into()));
        let drop = match backend {
            Backend::Sqlite => "DROP TRIGGER refuse",
            Backend::Postgres(_) => "DROP TRIGGER refuse ON audit_events",
        };
        sql(&ts, drop).await;
        assert_eq!(count(&ts, DONE).await, 0, "[{name}]");

        // Changed after the check: the record it ended at, or a row beyond.
        for _ in 0..3 {
            one_record(&ts).await;
        }
        let got = check(&ts, &api, now_ms()).await;
        let last = head(&ts).await;
        let edit = "UPDATE audit_events SET body = REPLACE(body, 'user.create', 'user.delete')";
        sql(&ts, format!("{edit} WHERE seq = {last}")).await;
        let response = acknowledge(&api, &ids(&got), "r").await;
        assert_eq!(refused(response).await, (409, "integrity_changed".into()));
        for _ in 0..3 {
            one_record(&ts).await;
        }
        let got = check(&ts, &api, now_ms()).await;
        rewrite(&ts, head(&ts).await - 2).await;
        let response = acknowledge(&api, &ids(&got), "r").await;
        assert_eq!(refused(response).await, (409, "integrity_changed".into()));
        let end = head(&ts).await;
        let copy = COPY.replace("{AT}", &(end + 1000).to_string());
        sql(&ts, copy.replace("{N}", &end.to_string())).await;
        let got = check(&ts, &api, now_ms()).await;
        sql(
            &ts,
            format!(
                "UPDATE audit_events SET body = 'x' WHERE seq = {}",
                end + 1000
            ),
        )
        .await;
        let response = acknowledge(&api, &ids(&got), "r").await;
        assert_eq!(refused(response).await, (409, "integrity_changed".into()));
        assert_eq!(count(&ts, DONE).await, 0, "[{name}]");

        // Records appended since the check are no change.
        let got = check(&ts, &api, now_ms()).await;
        one_record(&ts).await;
        accept_gap(&api, &got).await;

        // Nothing to seal with: the repository is gone and was never one.
        let got = check(&ts, &api, now_ms()).await;
        sql(&ts, "DELETE FROM audit_memory").await;
        sql(&ts, format!("DELETE FROM repositories WHERE id = '{a}'")).await;
        reset_log(&ts).await;
        let response = acknowledge(&api, &ids(&got), "r").await;
        assert_eq!(refused(response).await, (409, "repository_required".into()));
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_problem_can_be_closed() {
    let insert_below = COPY.replace("{AT}", "-5");
    let insert_beyond = COPY.replace("{AT}", "{H} + 1000");
    let cases: Vec<(&str, Vec<&str>)> = vec![
        ("row", vec!["DELETE FROM audit_events WHERE seq = {N}"]),
        (
            "body",
            vec![
                "UPDATE audit_events SET body = REPLACE(body, 'user.create', 'user.delete') \
                 WHERE seq = {N}",
            ],
        ),
        (
            "head",
            vec![
                "UPDATE audit_head SET hash = \
                 '1111111111111111111111111111111111111111111111111111111111111111'",
            ],
        ),
        (
            "head moved back",
            vec![
                "UPDATE audit_head SET seq = {N} - 1, \
                 hash = (SELECT hash FROM audit_events WHERE seq = {N} - 1)",
            ],
        ),
        (
            "log",
            vec!["UPDATE audit_head SET log_id = '22222222222222222222222222222222'"],
        ),
        (
            "column",
            vec!["UPDATE audit_events SET actor_name = 'x' WHERE seq = {N}"],
        ),
        (
            "seals",
            vec!["UPDATE audit_events SET seals = '[]' WHERE action = 'audit.change_retention'"],
        ),
        ("a row below", vec![insert_below.as_str()]),
        ("a row beyond", vec![insert_beyond.as_str()]),
        (
            "the time of a record nobody reads",
            vec![
                "UPDATE audit_events SET body = REPLACE(body, '\"kind\":', '\"kinx\":'), \
                 at = at + 1 WHERE seq = {N}",
            ],
        ),
        (
            "a field name",
            vec![
                "UPDATE audit_events SET body = REPLACE(body, '\"kind\":', '\"kinx\":') \
                 WHERE seq = {N}",
            ],
        ),
    ];
    for backend in backends() {
        let name = backend.name();
        let special = ["anchor gone", "bare record"].map(|case| (case, Vec::new()));
        for (case, edits) in cases.iter().cloned().chain(special) {
            let (ts, api, _) = anchored(&backend).await;
            let end = head(&ts).await;
            if case == "anchor gone" {
                assert_eq!(check(&ts, &api, now_ms()).await["outcome"], "ok");
                for file in lock_files(&ts, "a") {
                    std::fs::remove_file(file).unwrap();
                }
            }
            if case == "bare record" {
                append_bare(&ts).await;
            }
            for edit in edits {
                let edit = edit.replace("{N}", &(end - 1).to_string());
                sql(&ts, edit.replace("{H}", &end.to_string())).await;
            }
            let got = check(&ts, &api, now_ms()).await;
            assert_eq!(got["outcome"], "mismatch", "[{name} {case}] {got}");
            if matches!(case, "a row beyond" | "a field name" | "bare record") {
                for _ in 0..3 {
                    one_record(&ts).await;
                }
            }
            let now = accept_gap(&api, &got).await;
            assert_eq!(now["problems"], json!([]), "[{name} {case}] {now}");

            let written = gaps(&ts).await;
            for problem in got["problems"].as_array().unwrap() {
                let id = Detail::Text(problem["id"].as_str().unwrap().into());
                let said = written.iter().find(|gap| gap["problem"] == id);
                let said = said.unwrap_or_else(|| panic!("[{name} {case}] {problem}"));
                let kind = problem["kind"].as_str().unwrap();
                assert_eq!(said["kind"], Detail::Text(kind.into()), "[{name} {case}]");
                for field in ["from", "to", "count"] {
                    let want = problem[field].as_i64().map(Detail::Int);
                    assert_eq!(said.get(field), want.as_ref(), "[{name} {case}] {field}");
                }
            }

            // An anchor that was gone is put anew only after a check.
            for hours in [2, 4] {
                one_record(&ts).await;
                tick(&ts, now_ms() + hours * HOUR).await;
                check(&ts, &api, now_ms()).await;
            }
            for _ in 0..2 {
                let got = check(&ts, &api, now_ms()).await;
                assert_eq!(got["problems"], json!([]), "[{name} {case}] {got}");
                assert_eq!(got["outcome"], "acknowledged", "[{name} {case}] {got}");
            }
            ts.stop().await;
        }

        // The seals of the records the server itself writes.
        let (ts, api, due) = due(&backend, 5).await;
        checked(&ts, due).await;
        expire(&ts, due).await;
        for action in ["audit.expired", "audit.acknowledge_gap"] {
            sql(
                &ts,
                format!("UPDATE audit_events SET seals = '' WHERE action = '{action}'"),
            )
            .await;
            checked(&ts, due).await;
            let got = view(&api).await;
            assert_eq!(got["outcome"], "mismatch", "[{name} {action}] {got}");
            accept_gap(&api, &got).await;
            checked(&ts, due).await;
            let got = view(&api).await;
            assert_eq!(got["problems"], json!([]), "[{name} {action}] {got}");
        }
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_row_at_the_end_of_numbers_is_refused() {
    for backend in backends() {
        let name = backend.name();
        let (ts, api, _) = anchored(&backend).await;
        let end = head(&ts).await;
        let far = ((1_i64 << 62) + 1).to_string();
        let copy = COPY.replace("{AT}", &far);
        sql(&ts, copy.replace("{N}", &end.to_string())).await;
        let got = check(&ts, &api, now_ms()).await;
        assert_eq!(got["outcome"], "mismatch", "[{name}] {got}");

        let response = acknowledge(&api, &ids(&got), "r").await;
        assert_eq!(response.status(), 422, "[{name}]");
        let body = response.text().await.unwrap();
        assert!(body.contains(&far), "[{name}] {body}");
        assert_eq!(head(&ts).await, end, "[{name}]");
        assert_eq!(count(&ts, DONE).await, 0, "[{name}]");
        assert_eq!(one_record(&ts).await, end + 1, "[{name}]");

        sql(&ts, format!("DELETE FROM audit_events WHERE seq = {far}")).await;
        let got = check(&ts, &api, now_ms()).await;
        assert_eq!(got["problems"], json!([]), "[{name}] {got}");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mass_column_edit_closes_at_once() {
    let (mut ts, api, _) = anchored(&Backend::Sqlite).await;
    let first = head(&ts).await + 1;
    aged(&ts, 0, 2500).await;
    tick(&ts, now_ms() + 2 * HOUR).await;
    let edit = format!("UPDATE audit_events SET address = 'x' WHERE seq >= {first}");
    let edited = format!("address = 'x' AND seq >= {first}");
    sql(&ts, &edit).await;
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(kinds(&got), ["columns"], "{got}");
    accept_gap(&api, &got).await;
    // A restart between the two loses the permission to repair.
    ts.restart().await;
    let api = ts.api().await;
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(kinds(&got), ["columns"], "{got}");
    assert_eq!(count(&ts, &edited).await, 2500);
    accept_gap(&api, &got).await;
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(got["problems"], json!([]), "{got}");
    assert_eq!(got["outcome"], "acknowledged", "{got}");
    assert_eq!(count(&ts, &edited).await, 0);
    ts.stop().await;

    // Retention waits for the check that follows the decision.
    let (ts, api, due) = due(&Backend::Sqlite, 5).await;
    sql(&ts, "UPDATE audit_events SET address = 'x' WHERE seq <= 3").await;
    checked(&ts, due).await;
    accept_gap(&api, &view(&api).await).await;
    let stay = numbers(&ts).await;
    assert!(!expire(&ts, due).await);
    assert!(numbers(&ts).await.starts_with(&stay));
    checked(&ts, due).await;
    expire(&ts, due).await;
    assert!(!numbers(&ts).await.contains(&5));
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn more_than_shown_closes_in_rounds() {
    let (ts, api, _) = anchored(&Backend::Sqlite).await;
    let first = head(&ts).await + 1;
    aged(&ts, 0, 5001).await;
    tick(&ts, now_ms() + 2 * HOUR).await;
    sql(
        &ts,
        format!(
            "DELETE FROM audit_events WHERE seq >= {first} AND (seq - {first}) % 2 = 1 \
             AND seq < {first} + 5000"
        ),
    )
    .await;
    let mut got = check(&ts, &api, now_ms()).await;
    let mut rounds = 0;
    while got["outcome"] == "mismatch" {
        assert_eq!(got["more"], rounds < 2, "{rounds}");
        accept_gap(&api, &got).await;
        got = check(&ts, &api, now_ms()).await;
        rounds += 1;
        assert!(rounds <= 3, "{got}");
    }
    assert_eq!(rounds, 3);
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_witness_newer_than_the_log_is_lowered() {
    let ts = quiet(&Backend::Sqlite).await;
    let api = ts.api().await;
    ts.create_local_repository("a").await;
    aged(&ts, 0, 500).await;
    ts.create_local_repository("b").await;
    tick(&ts, now_ms()).await;
    sql(&ts, "DELETE FROM audit_events WHERE seq > 100").await;
    sql(
        &ts,
        "UPDATE audit_head SET seq = 100, \
         hash = (SELECT hash FROM audit_events WHERE seq = 100)",
    )
    .await;
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(got["outcome"], "mismatch", "{got}");
    accept_gap(&api, &got).await;
    assert_eq!(set_days(&api, 100).await, 204);
    assert_eq!(days(&api).await["days"], 100);

    // Since the wipe the key of the newer repository is needed too.
    let mut keys = seal_keys::keys(ts.state());
    assert_eq!(keys.len(), 2);
    keys.truncate(1);
    let mut tx = ts.state().db.begin_write().await.unwrap();
    log::append_sealed(&mut tx, period_entry(90), &keys)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(days(&api).await["days"], Value::Null);
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_seal_stays_lost() {
    let (ts, api, _) = anchored(&Backend::Sqlite).await;
    assert_eq!(set_days(&api, 90).await, 204);
    let period = head(&ts).await;
    let lose = |seq: i64| format!("UPDATE audit_events SET seals = '' WHERE seq = {seq}");
    sql(&ts, lose(period)).await;
    let got = check(&ts, &api, now_ms()).await;
    accept_gap(&api, &got).await;
    let ack = head(&ts).await;
    assert_eq!(days(&api).await["days"], Value::Null);
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(got["outcome"], "acknowledged", "{got}");
    assert_eq!(seals_of(&ts, period).await, 0);
    assert_eq!(set_days(&api, 100).await, 204);
    assert_eq!(days(&api).await["days"], 100);

    // Without its seal the acknowledgement forgives nothing.
    sql(&ts, lose(ack)).await;
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(got["outcome"], "mismatch", "{got}");
    let shown = got["problems"].as_array().unwrap();
    let numbers: Vec<i64> = shown.iter().map(|p| p["from"].as_i64().unwrap()).collect();
    assert!(numbers.contains(&period), "{got}");
    accept_gap(&api, &got).await;
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(got["problems"], json!([]), "{got}");

    // Nobody sealed this one, so a repository connected later does not either.
    let forged = write(&ts, period_entry(3000)).await;
    let got = check(&ts, &api, now_ms()).await;
    accept_gap(&api, &got).await;
    ts.create_local_repository("c").await;
    check(&ts, &api, now_ms()).await;
    assert_eq!(seals_of(&ts, forged).await, 0);
    assert_eq!(seals_of(&ts, period).await, 0);
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_acknowledged_gap_stays() {
    let (mut ts, api, _) = anchored(&Backend::Sqlite).await;
    let gone = head(&ts).await - 1;
    sql(&ts, format!("DELETE FROM audit_events WHERE seq = {gone}")).await;
    let got = check(&ts, &api, now_ms()).await;

    // A check that is under way when the gap is acknowledged says nothing.
    let gate = ts.state().audit.hooks.check_gate.clone().lock_owned().await;
    let listed = ts.state().audit.hooks.listed.load(SeqCst);
    let (state, now) = (ts.state().clone(), now_ms());
    let running = tokio::spawn(async move { integrity::check(&state, now).await });
    listed_past(&ts, listed).await;
    let response = accept_gap(&api, &got).await;
    let shows = |got: &Value| {
        assert_eq!(got["problems"], json!([]), "{got}");
        let gap = &got["acknowledged"][0];
        assert_eq!(gap["name"], "admin", "{got}");
        assert_eq!(gap["reason"], "restored by hand", "{got}");
        assert_eq!(gap["from"], gone, "{got}");
        assert_eq!(gap["count"], 1, "{got}");
        assert!(gap["at"].as_i64().unwrap() > 0, "{got}");
    };
    shows(&response);
    drop(gate);
    running.await.unwrap();
    shows(&view(&api).await);
    assert!(integrity::step(ts.state(), now_ms()).await);

    tick(&ts, now_ms() + 2 * HOUR).await;
    shows(&check(&ts, &api, now_ms()).await);
    ts.restart().await;
    let api = ts.api().await;
    shows(&check(&ts, &api, now_ms()).await);
    let response = api.get("/api/v1/audit/records").await;
    let feed = response.text().await.unwrap();
    assert!(feed.contains("audit.acknowledge_gap"), "{feed}");

    let end = one_record(&ts).await;
    one_record(&ts).await;
    tick(&ts, now_ms() + 4 * HOUR).await;
    sql(&ts, format!("DELETE FROM audit_events WHERE seq = {end}")).await;
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(got["outcome"], "mismatch", "{got}");
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_damaged_record_can_be_acknowledged() {
    let (ts, api, due) = due(&Backend::Sqlite, 5).await;
    sql(
        &ts,
        "UPDATE audit_events SET body = 'x' || body WHERE seq = 3",
    )
    .await;
    checked(&ts, due).await;
    assert!(!expire(&ts, due).await);
    assert!(numbers(&ts).await.contains(&3));
    accept_gap(&api, &view(&api).await).await;
    checked(&ts, due).await;
    expire(&ts, due).await;
    assert!(!numbers(&ts).await.contains(&3));

    // An event with its outcome: the columns come back from both.
    assert_eq!(api.post(CHECK, &json!({})).await.status(), 202);
    let seq: i64 = sqlx::query_scalar(
        "SELECT MAX(seq) FROM audit_events WHERE action = 'audit.check' AND kind = 'event'",
    )
    .fetch_one(&ts.state().db.pool)
    .await
    .unwrap();
    let columns = async || {
        let mut got = Vec::new();
        for column in ["hash", "outcome", "object_name", "address", "action"] {
            got.push(text(&ts, column, seq).await);
        }
        got.push(
            count(&ts, &format!("seq = {seq} AND count IS NULL"))
                .await
                .to_string(),
        );
        got
    };
    let before = columns().await;
    assert_eq!(before[1], "done");
    checked(&ts, due).await;
    sql(
        &ts,
        format!(
            "UPDATE audit_events SET hash = 'x', outcome = 'failed', object_name = 'y', \
             address = 'z', count = 7 WHERE seq = {seq}"
        ),
    )
    .await;
    checked(&ts, due).await;
    let got = view(&api).await;
    assert_eq!(got["outcome"], "mismatch", "{got}");
    accept_gap(&api, &got).await;
    checked(&ts, due).await;
    assert_eq!(columns().await, before);
    let got = view(&api).await;
    assert_eq!(got["problems"], json!([]), "{got}");
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_admin_decides_about_a_store() {
    let (ts, api, a) = anchored(&Backend::Sqlite).await;
    let b = ts.create_local_repository("b").await;
    tick(&ts, now_ms() + 2 * HOUR).await;
    redirect(&ts, "a", "moved").await;
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(store(&got, &a)["state"], "store_changed", "{got}");
    let shown = store(&got, &a).clone();
    assert!(shown["address"].is_string(), "{got}");

    let body = json!({ "store": a, "use": true, "reason": "r", "place": shown["place"] });
    let mut empty = body.clone();
    empty["reason"] = json!("");
    assert_eq!(api.post(STORES, &empty).await.status(), 422);
    let token = ts.issue_token(&["audit:read"]).await;
    let response = reqwest::Client::new()
        .post(format!("{}{STORES}", ts.rest_url()))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 403);
    let operator = ts.user("op", "operator").await;
    assert_eq!(operator.post(STORES, &body).await.status(), 403);
    sql(&ts, "UPDATE sessions SET authenticated_at = 0").await;
    let response = api.post(STORES, &body).await;
    assert_eq!(refused(response).await, (403, "step_up_required".into()));
    let api = ts.api().await;
    let done = "action = 'audit.change_store' AND outcome = 'done'";
    assert_eq!(count(&ts, done).await, 0);

    // It moved once more since the address was shown.
    redirect(&ts, "a", "moved-again").await;
    let response = decide(&api, &a, true, &shown).await;
    assert_eq!(refused(response).await, (409, "integrity_changed".into()));
    let got = view(&api).await;
    let now = decided(&api, &got, &a, true).await;
    assert_eq!(store(&now, &a)["decision"]["accepted"], true, "{now}");
    assert_eq!(store(&now, &a)["decision"]["name"], "admin", "{now}");
    assert_eq!(store(&now, &a)["decision"]["reason"], "moved it", "{now}");
    assert_ne!(store(&now, &a)["state"], "store_changed", "{now}");
    let record: String = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT body FROM audit_events WHERE {done}"
    )))
    .fetch_one(&ts.state().db.pool)
    .await
    .unwrap();
    let details = Record::parse(&record).unwrap().details;
    assert_ne!(details["old_address"], details["address"], "{record}");
    assert_eq!(anchors(&ts, "moved-again").len(), 1);
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(store(&got, &a)["state"], "confirmed", "{got}");
    assert_eq!(got["outcome"], "ok", "{got}");

    // Stop using it, and use it again.
    let old = anchors(&ts, "moved-again");
    let now = decided(&api, &got, &a, false).await;
    assert_eq!(store(&now, &a)["state"], "not_used", "{now}");
    one_record(&ts).await;
    tick(&ts, now_ms() + 4 * HOUR).await;
    assert_eq!(anchors(&ts, "moved-again"), old);
    let now = decided(&api, &now, &a, true).await;
    assert_ne!(store(&now, &a)["state"], "not_used", "{now}");
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(store(&got, &a)["state"], "confirmed", "{got}");

    // One that is gone is not waited for.
    sql(&ts, format!("DELETE FROM repositories WHERE id = '{b}'")).await;
    let got = check(&ts, &api, now_ms()).await;
    assert_ne!(got["outcome"], "ok", "{got}");
    decided(&api, &got, &b, false).await;
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(got["outcome"], "ok", "{got}");

    // One that appeared outside the server.
    for statement in [
        "CREATE TABLE copied AS SELECT * FROM repositories",
        "UPDATE copied SET id = 'outside', name = 'c'",
        "INSERT INTO repositories SELECT * FROM copied",
        "DROP TABLE copied",
    ] {
        sql(&ts, statement).await;
    }
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(store(&got, "outside")["state"], "store_changed", "{got}");
    let keys = seal_keys::keys(ts.state()).len();
    let now = decided(&api, &got, "outside", true).await;
    assert_ne!(store(&now, "outside")["state"], "store_changed", "{now}");
    let now = seal_keys::keys(ts.state());
    assert_eq!(now.len(), keys + 1);
    assert!(now.iter().any(|key| key.since > 0));

    // One whose key is not the server's.
    let slot = "UPDATE repositories SET master_secret_id = server_slot_secret_id";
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
    sql(&ts, format!("{slot} WHERE id = '{a}'")).await;
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(store(&got, &a)["state"], "store_changed", "{got}");
    let response = decide(&api, &a, true, store(&got, &a)).await;
    assert_eq!(
        refused(response).await,
        (422, "repository_unavailable".into())
    );
    decided(&api, &got, &a, false).await;
    ts.stop().await;
}

/// What makes a repository of the server another one, with another key.
async fn becomes(ts: &TestServer, id: &str, table: &str) {
    for column in [
        "backend",
        "location_json",
        "format_repo_id",
        "config_hash",
        "master_secret_id",
        "server_slot_secret_id",
    ] {
        sql(
            ts,
            format!(
                "UPDATE repositories SET {column} = (SELECT {column} FROM {table}) \
                 WHERE id = '{id}'"
            ),
        )
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_returned_key_is_the_old_witness() {
    let (ts, api, a) = anchored(&Backend::Sqlite).await;
    ts.create_local_repository("b").await;
    for (table, name) in [("first", "a"), ("second", "b")] {
        let copy = format!("CREATE TABLE {table} AS SELECT * FROM repositories");
        sql(&ts, format!("{copy} WHERE name = '{name}'")).await;
    }
    assert_eq!(seal_keys::keys(ts.state()).len(), 2);
    for (table, witnesses, days_set) in [("second", 3, 100), ("first", 3, 200)] {
        becomes(&ts, &a, table).await;
        let got = check(&ts, &api, now_ms()).await;
        assert_eq!(store(&got, &a)["state"], "store_changed", "[{table}] {got}");
        decided(&api, &got, &a, true).await;
        assert_eq!(seal_keys::keys(ts.state()).len(), witnesses, "[{table}]");
        assert_eq!(set_days(&api, days_set).await, 204, "[{table}]");
        tick(&ts, now_ms() + 2 * HOUR).await;
        let got = check(&ts, &api, now_ms()).await;
        assert_eq!(got["problems"], json!([]), "[{table}] {got}");
        assert_eq!(store(&got, &a)["state"], "confirmed", "[{table}] {got}");
        assert_eq!(days(&api).await["days"], days_set, "[{table}]");
    }
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_memory_needs_every_decision() {
    for case in ["accepted", "not used", "deleted"] {
        let (mut ts, api, a) = anchored(&Backend::Sqlite).await;
        let b = ts.create_local_repository("b").await;
        assert_eq!(set_days(&api, 90).await, 204);
        tick(&ts, now_ms() + 2 * HOUR).await;
        sql(&ts, "UPDATE audit_memory SET ciphertext = nonce").await;
        ts.restart().await;
        let api = ts.api().await;
        let got = check(&ts, &api, now_ms()).await;
        for id in [&a, &b] {
            assert_eq!(store(&got, id)["state"], "store_changed", "[{case}] {got}");
        }
        let blocked = async |api: &Api| {
            let response = acknowledge(api, &ids(&view(api).await), "r").await;
            assert_eq!(refused(response).await, (409, "repository_required".into()));
            let response = api.put(RETENTION, &json!({ "days": 100 })).await;
            assert_eq!(refused(response).await, (409, "repository_required".into()));
        };
        decided(&api, &got, &a, true).await;
        blocked(&api).await;
        ts.restart().await;
        let api = ts.api().await;
        check(&ts, &api, now_ms()).await;
        blocked(&api).await;
        ts.create_local_repository("c").await;
        let got = check(&ts, &api, now_ms()).await;
        blocked(&api).await;

        match case {
            "accepted" => {
                decided(&api, &got, &b, true).await;
            }
            "not used" => {
                decided(&api, &got, &b, false).await;
            }
            _ => {
                // What the start of a server has left refers to the row.
                let mut conn = ts.state().db.pool.acquire().await.unwrap();
                for statement in [
                    "PRAGMA foreign_keys = OFF".to_string(),
                    format!("DELETE FROM repositories WHERE id = '{b}'"),
                    "PRAGMA foreign_keys = ON".to_string(),
                ] {
                    sqlx::query(sqlx::AssertSqlSafe(statement))
                        .execute(&mut *conn)
                        .await
                        .unwrap();
                }
            }
        }
        let got = check(&ts, &api, now_ms()).await;
        if !ids(&got).is_empty() {
            accept_gap(&api, &got).await;
        }
        assert_eq!(set_days(&api, 100).await, 204, "[{case}]");
        let witnesses = seal_keys::keys(ts.state()).len();
        assert_eq!(seals_of(&ts, head(&ts).await).await, witnesses, "[{case}]");
        assert_eq!(days(&api).await["days"], 100, "[{case}]");
        tick(&ts, now_ms() + 4 * HOUR).await;
        let got = check(&ts, &api, now_ms()).await;
        assert_eq!(got["problems"], json!([]), "[{case}] {got}");
        ts.stop().await;
    }
}

/// One pass of everything that runs on its own, at `now`.
async fn a_pass(ts: &TestServer, now: i64) {
    tick(ts, now).await;
    integrity::step(ts.state(), now).await;
    raise(ts, now).await;
}

async fn raise(ts: &TestServer, now: i64) {
    at(ts, now);
    alerts::tick(ts.state(), now).await.unwrap();
}

/// The alerts of the audit log in `state`, the newest first.
async fn told(api: &Api, state: &str) -> Vec<Value> {
    let response = api.get(&format!("/api/v1/alerts?state={state}")).await;
    assert_eq!(response.status(), 200);
    let body: Value = response.json().await.unwrap();
    let mut alerts = body["alerts"].as_array().unwrap().clone();
    alerts.retain(|a| a["type"].as_str().unwrap().starts_with("audit_log_"));
    alerts.sort_by(|a, b| b["id"].as_str().cmp(&a["id"].as_str()));
    alerts
}

/// The only alert of the audit log there is.
async fn the_alert(api: &Api) -> Value {
    let mut alerts = told(api, "active").await;
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    alerts.remove(0)
}

async fn events_of(ts: &TestServer, alert: &Value) -> Vec<String> {
    let id = alert["id"].as_str().unwrap();
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT kind FROM alert_events WHERE alert_id = '{id}' ORDER BY at, id"
    )))
    .fetch_all(&ts.state().db.pool)
    .await
    .unwrap()
}

fn says(alert: &Value, parts: &[&str]) {
    let detail = alert["detail"].as_str().unwrap();
    for part in parts {
        assert!(detail.contains(part), "{part:?} is not in {detail:?}");
    }
}

const BLOCKED: &str = "Nothing is deleted from the audit log until this is fixed.";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_database_raises_the_alert() {
    let mut ts = quiet(&Backend::Sqlite).await;
    ts.create_local_repository("a").await;
    one_record(&ts).await;
    tick(&ts, now_ms()).await;
    let copy = ts.dir.path().join("copy.db");
    sql(&ts, format!("VACUUM INTO '{}'", copy.display())).await;
    for _ in 0..5 {
        one_record(&ts).await;
    }
    let ended = head(&ts).await;
    at(&ts, now_ms() + 2 * HOUR);
    anchor::tick(ts.state(), now_ms()).await.unwrap();

    let url = format!("sqlite://{}?mode=rw", copy.display());
    ts.config.database_url = lodestore_server::config::Secret::new(url);
    ts.restart().await;
    let api = ts.api().await;
    raise(&ts, now_ms()).await;
    assert!(told(&api, "active").await.is_empty());

    a_pass(&ts, now_ms() + 2 * MINUTE).await;
    let alert = the_alert(&api).await;
    assert_eq!(alert["type"], "audit_log_mismatch");
    assert_eq!(alert["severity"], "critical");
    assert_eq!(alert["title"], "The audit log does not match its anchors");
    says(
        &alert,
        &[
            "records are missing.",
            "written to a at",
            &format!("covers record {ended}."),
            "restored the server database from a backup",
            "someone with access to the database removed records",
        ],
    );
    a_pass(&ts, now_ms() + 3 * MINUTE).await;
    assert_eq!(events_of(&ts, &the_alert(&api).await).await, ["firing"]);

    let got = check(&ts, &api, now_ms()).await;
    accept_gap(&api, &got).await;
    a_pass(&ts, now_ms() + 4 * MINUTE).await;
    assert!(told(&api, "active").await.is_empty());
    let closed = told(&api, "resolved").await.remove(0);
    says(
        &closed,
        &["Acknowledged by admin. Reason: restored by hand"],
    );
    assert_eq!(events_of(&ts, &closed).await, ["firing", "resolved"]);

    // What goes wrong afterwards is told anew.
    let last = one_record(&ts).await;
    one_record(&ts).await;
    sql(&ts, format!("DELETE FROM audit_events WHERE seq = {last}")).await;
    check(&ts, &api, now_ms()).await;
    raise(&ts, now_ms()).await;
    let again = the_alert(&api).await;
    assert_ne!(again["id"], closed["id"]);

    // Neither a check that fails nor one that never comes closes it.
    let end = head(&ts).await;
    sql(
        &ts,
        format!("UPDATE audit_events SET seq = 'x' WHERE seq = {end}"),
    )
    .await;
    let got = check(&ts, &api, now_ms()).await;
    assert!(
        got["reasons"]
            .as_array()
            .unwrap()
            .contains(&json!("check_failed"))
    );
    raise(&ts, now_ms()).await;
    let shown = told(&api, "active").await;
    assert_eq!(shown.len(), 1, "one failure is not told: {shown:?}");
    check(&ts, &api, now_ms()).await;
    raise(&ts, now_ms()).await;
    let shown = told(&api, "active").await;
    assert_eq!(shown.len(), 2, "{shown:?}");
    says(&shown[0], &["could not finish twice in a row", BLOCKED]);
    assert_eq!(shown[1]["id"], again["id"]);

    ts.restart().await;
    let api = ts.api().await;
    raise(&ts, now_ms()).await;
    raise(&ts, now_ms() + 27 * HOUR).await;
    let shown = told(&api, "active").await;
    let mismatch = shown.iter().find(|a| a["id"] == again["id"]);
    assert!(mismatch.is_some(), "{shown:?}");
    assert_eq!(events_of(&ts, &again).await, ["firing"]);
    ts.stop().await;
}

/// A record every hour and every pass every minute, for two days, with one
/// repository away for three hours over the daily check and its retries.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_healthy_server_stays_quiet() {
    let ts = quiet(&Backend::Sqlite).await;
    let api = ts.api().await;
    ts.create_local_repository("a").await;
    ts.create_local_repository("b").await;
    let (root, away) = (ts.local_repo_root("a"), ts.local_repo_root("away"));
    let start = now_ms();
    let mut checks_without_a = 0;
    for minute in 0..48 * 60 {
        let now = start + minute * MINUTE;
        if minute % 60 == 0 {
            write(&ts, event(now, "user.create")).await;
        }
        if minute == 23 * 60 + 30 {
            std::fs::rename(&root, &away).unwrap();
        }
        if minute == 26 * 60 + 30 {
            std::fs::rename(&away, &root).unwrap();
        }
        let before = integrity::checks(ts.state());
        a_pass(&ts, now).await;
        if (23 * 60 + 30..26 * 60 + 30).contains(&minute) {
            checks_without_a += integrity::checks(ts.state()) - before;
        }
    }
    assert!(checks_without_a >= 2, "{checks_without_a}");
    assert_eq!(view(&api).await["outcome"], "ok");
    assert!(told(&api, "active").await.is_empty());
    assert!(told(&api, "resolved").await.is_empty());
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_store_is_told_after_half_a_day() {
    let ts = quiet(&Backend::Sqlite).await;
    let api = ts.api().await;
    let a = ts.create_local_repository("a").await;
    let b = ts.create_local_repository("b").await;
    one_record(&ts).await;
    let start = now_ms();
    a_pass(&ts, start).await;
    let away = |name: &str| {
        std::fs::rename(ts.local_repo_root(name), ts.local_repo_root("away-a")).unwrap();
    };
    away("a");
    let ten = 10 * MINUTE;
    // At 12 hours to the millisecond either answer is right.
    for step in 1..12 * 6 {
        a_pass(&ts, start + step * ten).await;
        assert!(told(&api, "active").await.is_empty(), "at step {step}");
    }
    for step in 12 * 6..=13 * 6 {
        a_pass(&ts, start + step * ten).await;
    }
    let first = the_alert(&api).await;
    assert_eq!(first["type"], "audit_log_unconfirmed");
    assert_eq!(first["severity"], "warning");
    assert_eq!(first["title"], "The audit log is not confirmed: a");
    assert_eq!(first["repository"]["id"], a.as_str());
    says(&first, &["a has not taken or shown an anchor"]);
    // The other repository still confirms the log, so retention goes on.
    assert!(!first["detail"].as_str().unwrap().contains(BLOCKED));

    // The next one is told on its own.
    std::fs::rename(ts.local_repo_root("b"), ts.local_repo_root("away-b")).unwrap();
    let later = start + 30 * HOUR;
    a_pass(&ts, later).await;
    let both = told(&api, "active").await;
    assert_eq!(both.len(), 2, "{both:?}");
    assert_eq!(both[0]["repository"]["id"], b.as_str());
    assert_eq!(events_of(&ts, &both[0]).await, ["firing"]);
    says(&both[0], &[BLOCKED]);

    std::fs::rename(ts.local_repo_root("away-a"), ts.local_repo_root("a")).unwrap();
    std::fs::rename(ts.local_repo_root("away-b"), ts.local_repo_root("b")).unwrap();
    // Past the pause after a failure, then the check it asks for.
    a_pass(&ts, later + 2 * HOUR).await;
    a_pass(&ts, later + 2 * HOUR + MINUTE).await;
    assert_eq!(view(&api).await["outcome"], "ok");
    assert!(told(&api, "active").await.is_empty());
    assert_eq!(events_of(&ts, &first).await, ["firing", "resolved"]);
    ts.stop().await;
}

/// A repository that takes its anchors and does not let them be read back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_store_that_only_takes_anchors_is_told_in_a_day() {
    let cases = [
        ("list-type", "could not be read"),
        ("versions", "did not return every anchor"),
    ];
    for (query, said) in cases {
        let (_minio, ts, api, cloud, proxy) = in_the_cloud().await;
        let start = now_ms();
        a_pass(&ts, start + 2 * MINUTE).await;
        assert!(told(&api, "active").await.is_empty());
        proxy.answer_query("GET", query, 403, DENIED);
        // The daily check is the first to see it, and the next is an hour on.
        a_pass(&ts, start + DAY + 3 * MINUTE).await;
        assert!(told(&api, "active").await.is_empty());
        a_pass(&ts, start + DAY + HOUR + 4 * MINUTE).await;
        let alert = the_alert(&api).await;
        assert_eq!(alert["repository"]["id"], cloud.as_str(), "{query}");
        says(&alert, &[said, BLOCKED]);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crowded_store_is_told_after_an_hour() {
    let ts = quiet(&Backend::Sqlite).await;
    let api = ts.api().await;
    ts.create_local_repository("a").await;
    one_record(&ts).await;
    tick(&ts, now_ms()).await;
    ts.state().audit.hooks.name_limit.store(10, SeqCst);
    let now = now_ms();
    for (n, later) in [(0, 0), (1, HOUR + MINUTE)] {
        plant(&ts, "a", n * 100, 30);
        assert!(told(&api, "active").await.is_empty());
        check(&ts, &api, now + later).await;
        raise(&ts, now + later).await;
    }
    says(
        &the_alert(&api).await,
        &["locks/audit-v1-", "another repository"],
    );
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_store_is_told_at_once() {
    let cases = [
        (
            "UPDATE repositories SET location_json = '{\"path\":\"/elsewhere\"}' WHERE name = 'a'",
            "a moved to another address",
            true,
        ),
        (
            "DELETE FROM repositories WHERE name = 'a'",
            "a is no longer connected.",
            false,
        ),
    ];
    for (edit, said, accept) in cases {
        let (ts, api, a) = anchored(&Backend::Sqlite).await;
        check(&ts, &api, now_ms()).await;
        sql(&ts, edit).await;
        raise(&ts, now_ms() + MINUTE).await;
        let alert = the_alert(&api).await;
        says(
            &alert,
            &[said, "Find out who did this", "Stop using it", BLOCKED],
        );
        assert_eq!(
            alert["repository"].is_null(),
            !accept,
            "a repository without a row cannot be linked"
        );
        if accept {
            says(&alert, &["/elsewhere", "Accept this address"]);
        }

        let got = view(&api).await;
        decided(&api, &got, &a, false).await;
        raise(&ts, now_ms() + 2 * MINUTE).await;
        assert!(told(&api, "active").await.is_empty());
        let closed = told(&api, "resolved").await.remove(0);
        says(
            &closed,
            &["admin stopped using it for the audit log. Reason: moved it"],
        );
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_list_of_stores_is_told() {
    let mut ts = quiet(&Backend::Sqlite).await;
    ts.create_local_repository("a").await;
    one_record(&ts).await;
    sql(&ts, "UPDATE audit_memory SET ciphertext = nonce").await;
    ts.restart().await;
    let api = ts.api().await;
    raise(&ts, now_ms()).await;
    let shown = told(&api, "active").await;
    let server = shown.iter().find(|a| a["repository"].is_null()).unwrap();
    says(server, &["The server lost its list of repositories."]);
    assert_eq!(shown.len(), 1, "{shown:?}");
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_check_that_never_ends_raises_the_alert() {
    // With no repository there is nothing to say.
    let ts = quiet(&Backend::Sqlite).await;
    let api = ts.api().await;
    one_record(&ts).await;
    raise(&ts, now_ms() + 27 * HOUR).await;
    assert!(told(&api, "active").await.is_empty());

    let a = ts.create_local_repository("a").await;
    raise(&ts, now_ms() + 25 * HOUR).await;
    assert!(told(&api, "active").await.is_empty());
    raise(&ts, now_ms() + 27 * HOUR).await;
    let alert = the_alert(&api).await;
    assert_eq!(alert["title"], "The audit log is not confirmed");
    says(
        &alert,
        &[
            "No check of the audit log has finished since the server started.",
            BLOCKED,
        ],
    );

    // Nor once the only repository was given up.
    sql(&ts, "DELETE FROM repositories").await;
    at(&ts, now_ms());
    let got = view(&api).await;
    decided(&api, &got, &a, false).await;
    raise(&ts, now_ms() + 28 * HOUR).await;
    assert!(told(&api, "active").await.is_empty());
    ts.stop().await;
}

/// Restarts keep the age of a repository that does not answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restarts_do_not_hide_a_silent_store() {
    let (mut ts, _, _) = anchored(&Backend::Sqlite).await;
    // A clock that ran ahead must not keep the repository young for years.
    one_record(&ts).await;
    tick(&ts, now_ms() + 100 * HOUR).await;
    std::fs::rename(ts.local_repo_root("a"), ts.local_repo_root("away")).unwrap();

    ts.restart().await;
    let mut alert = None;
    for restart in 1..=4 {
        let api = ts.api().await;
        let now = now_ms() + restart * 6 * HOUR + 5 * MINUTE;
        a_pass(&ts, now).await;
        let shown = told(&api, "active").await;
        assert_eq!(shown.is_empty(), restart < 2, "[{restart}] {shown:?}");
        if restart == 2 {
            alert = Some(shown[0]["id"].clone());
        }
        ts.restart().await;
        // Before the first pass nothing is closed or told again.
        let api = ts.api().await;
        raise(&ts, now_ms()).await;
        let shown = told(&api, "active").await;
        assert_eq!(shown.len(), usize::from(restart >= 2), "{shown:?}");
    }
    let api = ts.api().await;
    let last = the_alert(&api).await;
    assert_eq!(Some(last["id"].clone()), alert);
    assert_eq!(events_of(&ts, &last).await, ["firing"]);
    ts.stop().await;
}

/// Whatever keeps the checks from reading the repository, the anchor that is
/// gone is not forgotten and no other takes its place.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_anchor_waits_for_a_check_that_reads_its_store() {
    for edited in [false, true] {
        for how in ["unreachable", "crowded", "failed"] {
            let (mut ts, mut api, a) = anchored(&Backend::Sqlite).await;
            for hours in [2, 4] {
                one_record(&ts).await;
                tick(&ts, now_ms() + hours * HOUR).await;
            }
            assert_eq!(check(&ts, &api, now_ms()).await["outcome"], "ok");
            let lost = head(&ts).await;
            std::fs::remove_file(&lock_files(&ts, "a")[2]).unwrap();
            if edited {
                rewrite(&ts, lost).await;
            }
            let (root, away) = (ts.local_repo_root("a"), ts.local_repo_root("away"));
            let start = now_ms() + 6 * HOUR;
            for round in 0..4 {
                let now = start + round * 2 * HOUR;
                one_record(&ts).await;
                tick(&ts, now).await;
                let end = head(&ts).await;
                match how {
                    "unreachable" => std::fs::rename(&root, &away).unwrap(),
                    "crowded" => ts.state().audit.hooks.name_limit.store(1, SeqCst),
                    _ => {
                        let edit = "UPDATE audit_events SET seq = 'x' WHERE seq =";
                        sql(&ts, format!("{edit} {end}")).await;
                    }
                }
                let got = check(&ts, &api, now).await;
                assert_ne!(got["outcome"], "ok", "[{edited} {how} {round}] {got}");
                match how {
                    "unreachable" => std::fs::rename(&away, &root).unwrap(),
                    "crowded" => ts.state().audit.hooks.name_limit.store(0, SeqCst),
                    _ => {
                        let edit = format!("UPDATE audit_events SET seq = {end}");
                        sql(&ts, format!("{edit} WHERE seq = 'x'")).await;
                    }
                }
                tick(&ts, now + MINUTE).await;
                let files = lock_files(&ts, "a").len();
                assert_eq!(files, 2, "[{edited} {how} {round}]");
                if round == 1 {
                    ts.restart().await;
                    api = ts.api().await;
                }
            }
            assert!(anchor::status(ts.state(), &a).behind, "[{edited} {how}]");

            let mut now = start + 9 * HOUR;
            let mut got = Value::Null;
            for round in 0..3 {
                got = check(&ts, &api, now).await;
                assert_eq!(got["outcome"], "mismatch", "[{edited} {how} {round}] {got}");
                assert!(kinds(&got).contains(&"anchor_gone"), "{got}");
                assert_eq!(kinds(&got).contains(&"changed"), edited, "{got}");
                now += 2 * HOUR;
                one_record(&ts).await;
                tick(&ts, now).await;
                tick(&ts, now + MINUTE).await;
            }
            // Known to a check, the loss no longer keeps new anchors away.
            assert!(lock_files(&ts, "a").len() > 2, "[{edited} {how}]");
            accept_gap(&api, &got).await;
            tick(&ts, now + 2 * HOUR).await;
            let got = check(&ts, &api, now + 2 * HOUR).await;
            assert_eq!(got["outcome"], "acknowledged", "[{edited} {how}] {got}");
            ts.stop().await;
        }
    }
}

/// An anchor that only looked to be gone, for as long as the repository was
/// not all there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_store_back_from_an_outage_recovers_by_itself() {
    let (ts, api, a) = anchored(&Backend::Sqlite).await;
    let start = now_ms();
    a_pass(&ts, start + 2 * MINUTE).await;
    let locks = ts.local_repo_root("a").join("locks");
    let hidden = ts.local_repo_root("a").join("hidden");
    let (root, away) = (ts.local_repo_root("a"), ts.local_repo_root("away"));
    std::fs::rename(&locks, &hidden).unwrap();
    std::fs::create_dir(&locks).unwrap();
    one_record(&ts).await;
    tick(&ts, start + 2 * HOUR).await;
    std::fs::rename(&root, &away).unwrap();
    integrity::step(ts.state(), start + 2 * HOUR).await;
    assert_eq!(store(&view(&api).await, &a)["state"], "unreachable");
    raise(&ts, start + 2 * HOUR).await;
    std::fs::rename(&away, &root).unwrap();
    std::fs::remove_dir(&locks).unwrap();
    std::fs::rename(&hidden, &locks).unwrap();

    for minute in 1..=70 {
        a_pass(&ts, start + 2 * HOUR + minute * MINUTE).await;
    }
    let got = view(&api).await;
    assert_eq!(got["outcome"], "ok", "{got}");
    assert_eq!(store(&got, &a)["state"], "confirmed", "{got}");
    assert_eq!(lock_files(&ts, "a").len(), 2);
    for state in ["active", "resolved"] {
        assert!(told(&api, state).await.is_empty(), "{state}");
    }
    ts.stop().await;
}

/// The versions of a bucket still show it, so nothing is lost with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hidden_last_anchor_does_not_stop_the_next() {
    let minio = MinioServer::start().await;
    minio.create_locked_bucket("audit").await;
    let ts = quiet(&Backend::Sqlite).await;
    let api = ts.api().await;
    let cloud = cloud_repository(&ts, &minio, minio.endpoint()).await;
    one_record(&ts).await;
    let start = now_ms();
    tick(&ts, start).await;
    let opened = stores::open(ts.state(), &cloud).await.ok().unwrap();
    let placed = |ts: &TestServer| stores::current(ts.state()).stores[&cloud].placed.unwrap();
    let first = placed(&ts);
    let key = first.key(opened.keys.k_srv(), opened.keys.repo_id());
    let swept = lodestore_format::gc::sweep::sweep_object(&opened.store, &key.unwrap(), 0).await;
    assert!(swept.failed.is_empty(), "{:?}", swept.failed);
    one_record(&ts).await;
    let later = start + 2 * HOUR;
    tick(&ts, later).await;
    assert_eq!(placed(&ts), first);
    let got = check(&ts, &api, later).await;
    assert_eq!(got["problems"], json!([]), "{got}");
    assert_eq!(store(&got, &cloud)["hidden"], 1, "{got}");
    tick(&ts, later + MINUTE).await;
    assert_ne!(placed(&ts), first);
    let got = check(&ts, &api, later + MINUTE).await;
    assert_eq!(got["outcome"], "ok", "{got}");
    ts.stop().await;
}

/// A file whose reader waits for as long as this lives, as on a dead mount.
struct Dead(std::path::PathBuf);

impl Dead {
    fn config(ts: &TestServer, name: &str) -> Dead {
        let path = ts.local_repo_root(name).join("config");
        std::fs::remove_file(&path).unwrap();
        let made = std::process::Command::new("mkfifo").arg(&path).status();
        assert!(made.unwrap().success());
        Dead(path)
    }
}

impl Drop for Dead {
    fn drop(&mut self) {
        let mut both = std::fs::OpenOptions::new();
        let both = both.read(true).write(true).open(&self.0).unwrap();
        // Until whoever waits to open it has done so.
        std::thread::sleep(std::time::Duration::from_millis(200));
        drop(both);
    }
}

const SOON: std::time::Duration = std::time::Duration::from_secs(10);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dead_store_does_not_hold_the_check() {
    let (ts, api, a) = anchored(&Backend::Sqlite).await;
    let b = ts.create_local_repository("b").await;
    tick(&ts, now_ms()).await;
    redirect(&ts, "b", "x").await;
    let dead = Dead::config(&ts, "x");
    ts.state().audit.hooks.store_wait_ms.store(300, SeqCst);
    let ended = tokio::time::timeout(SOON, integrity::check(ts.state(), now_ms())).await;
    assert!(ended.is_ok(), "the check waits for a dead repository");
    let got = view(&api).await;
    assert_eq!(store(&got, &a)["state"], "confirmed", "{got}");
    assert_eq!(store(&got, &b)["state"], "store_changed", "{got}");
    assert_eq!(store(&got, &b)["can_accept"], false, "{got}");
    drop(dead);
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_store_that_dies_before_the_cleanup_does_not_hold_the_result() {
    let (ts, api, _) = anchored(&Backend::Sqlite).await;
    plant(&ts, "a", 0, 3);
    let gate = ts.state().audit.hooks.check_gate.clone().lock_owned().await;
    let before = integrity::checks(ts.state());
    let (state, now) = (ts.state().clone(), now_ms());
    let running = tokio::spawn(async move { integrity::check(&state, now).await });
    listed_past(&ts, 0).await;
    let dead = Dead::config(&ts, "a");
    ts.state().audit.hooks.read_limit_ms.store(3_000, SeqCst);
    drop(gate);
    let published = || async { integrity::checks(ts.state()) > before };
    assert!(
        crate::common::wait_until(SOON, published).await,
        "the result waits for the cleanup"
    );
    assert!(!running.is_finished());
    let got = view(&api).await;
    assert_eq!(got["outcome"], "ok", "{got}");
    let ended = tokio::time::timeout(SOON, running).await;
    assert!(ended.is_ok(), "the cleanup waits for a dead repository");
    assert_eq!(planted(&ts, "a"), 3);
    drop(dead);
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_decision_during_a_check_calls_off_the_cleanup() {
    let ts = quiet(&Backend::Sqlite).await;
    let api = ts.api().await;
    let a = ts.create_local_repository("a").await;
    reset_log(&ts).await;
    history(&ts, &[&a], 40..=41).await;
    plant(&ts, "a", 0, 3);
    let all = lock_files(&ts, "a");
    let gate = ts.state().audit.hooks.check_gate.clone().lock_owned().await;
    let (state, now) = (ts.state().clone(), now_ms());
    let running = tokio::spawn(async move { integrity::check(&state, now).await });
    listed_past(&ts, 0).await;
    decided(&api, &view(&api).await, &a, false).await;
    drop(gate);
    running.await.unwrap();
    assert_eq!(lock_files(&ts, "a"), all);
    check(&ts, &api, now_ms()).await;
    assert_eq!(lock_files(&ts, "a"), all);
    ts.stop().await;
}

/// The same bucket under another endpoint is another place.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_swapped_endpoint_is_shown_and_decided_on() {
    let (minio, ts, api, cloud, first) = in_the_cloud().await;
    let second = FaultProxy::start(minio.endpoint(), FaultPlan::none()).await;
    let third = FaultProxy::start(minio.endpoint(), FaultPlan::none()).await;
    let point_at = |proxy: &FaultProxy| {
        let location = json!({
            "bucket": "audit", "endpoint": proxy.endpoint(), "path_style": "true",
        });
        format!("UPDATE repositories SET location_json = '{location}'")
    };
    sql(&ts, point_at(&second)).await;
    let got = check(&ts, &api, now_ms()).await;
    let shown = store(&got, &cloud).clone();
    assert_eq!(shown["change"], "moved", "{got}");
    for (field, proxy) in [("old_address", &first), ("address", &second)] {
        let address = shown[field].as_str().unwrap();
        assert!(address.contains(&proxy.endpoint()), "{field}: {got}");
        assert!(address.starts_with("s3://audit"), "{field}: {got}");
    }

    sql(&ts, point_at(&third)).await;
    let response = decide(&api, &cloud, true, &shown).await;
    assert_eq!(refused(response).await, (409, "integrity_changed".into()));
    let puts = |proxy: &FaultProxy| {
        proxy
            .requests()
            .iter()
            .filter(|r| r.method == "PUT")
            .count()
    };
    assert_eq!(puts(&third), 0);
    let got = view(&api).await;
    decided(&api, &got, &cloud, true).await;
    assert_eq!(puts(&third), 1);

    // Nothing the address leaves out changes unseen either.
    sql(&ts, point_at(&second)).await;
    let shown = store(&view(&api).await, &cloud).clone();
    let region = point_at(&second).replace("\"bucket\"", "\"region\":\"eu-1\",\"bucket\"");
    sql(&ts, region).await;
    let now = store(&view(&api).await, &cloud).clone();
    assert_eq!(now["address"], shown["address"]);
    let response = decide(&api, &cloud, true, &shown).await;
    assert_eq!(refused(response).await, (409, "integrity_changed".into()));
    ts.stop().await;
}

/// Only the rows the administrator was shown are rewritten.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn columns_changed_since_the_check_are_not_repaired() {
    for backend in backends() {
        let name = backend.name();
        let (ts, api, _) = anchored(&backend).await;
        let end = head(&ts).await;
        let edit = |seq: i64| format!("UPDATE audit_events SET address = 'x' WHERE seq = {seq}");
        let edited = "address = 'x'";
        sql(&ts, edit(end)).await;
        let got = check(&ts, &api, now_ms()).await;
        assert_eq!(kinds(&got), ["columns"], "[{name}] {got}");

        // One more before the decision.
        sql(&ts, edit(end - 1)).await;
        let response = acknowledge(&api, &ids(&got), "r").await;
        assert_eq!(
            refused(response).await,
            (409, "integrity_changed".into()),
            "[{name}]"
        );
        let got = check(&ts, &api, now_ms()).await;
        assert_eq!(count(&ts, edited).await, 2, "[{name}]");
        assert_eq!(got["problems"][0]["count"], 2, "[{name}] {got}");

        // And one between the decision and the repair.
        accept_gap(&api, &got).await;
        sql(&ts, edit(end - 2)).await;
        let got = check(&ts, &api, now_ms()).await;
        assert_eq!(count(&ts, edited).await, 3, "[{name}]");
        assert_eq!(got["problems"][0]["count"], 3, "[{name}] {got}");
        accept_gap(&api, &got).await;
        let got = check(&ts, &api, now_ms()).await;
        assert_eq!(count(&ts, edited).await, 0, "[{name}]");
        assert_eq!(got["outcome"], "acknowledged", "[{name}] {got}");
        ts.stop().await;
    }
}

/// A server that was off for half a day has not seen a silent repository yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_time_the_server_was_off_is_not_silence() {
    let (_minio, mut ts, _, _, proxy) = in_the_cloud().await;
    ts.restart().await;
    let api = ts.api().await;
    let now = now_ms() + 13 * HOUR;
    at(&ts, now);
    let (arrived, release) = proxy.hold("GET", &[]);
    let state = ts.state().clone();
    let first = tokio::spawn(async move { anchor::tick(&state, now).await });
    arrived.await.unwrap();
    raise(&ts, now).await;
    let shown = told(&api, "active").await;
    assert!(shown.is_empty(), "{shown:?}");
    release.send(()).unwrap();
    first.await.unwrap().unwrap();
    raise(&ts, now).await;
    assert!(told(&api, "active").await.is_empty());

    // One that never ends is silence all the same.
    ts.restart().await;
    let api = ts.api().await;
    ts.state().audit.hooks.store_wait_ms.store(200, SeqCst);
    let (arrived, release) = proxy.hold("GET", &[]);
    tick(&ts, now + 13 * HOUR).await;
    arrived.await.unwrap();
    raise(&ts, now + 13 * HOUR).await;
    says(
        &the_alert(&api).await,
        &["has not taken or shown an anchor"],
    );
    drop(release);
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_acknowledged_mismatch_closes_without_a_store() {
    let (ts, api, a) = anchored(&Backend::Sqlite).await;
    let end = head(&ts).await;
    sql(
        &ts,
        format!("DELETE FROM audit_events WHERE seq = {}", end - 1),
    )
    .await;
    let got = check(&ts, &api, now_ms()).await;
    raise(&ts, now_ms()).await;
    assert_eq!(the_alert(&api).await["type"], "audit_log_mismatch");
    decided(&api, &got, &a, false).await;
    let got = check(&ts, &api, now_ms()).await;
    raise(&ts, now_ms()).await;
    assert_eq!(the_alert(&api).await["type"], "audit_log_mismatch");
    accept_gap(&api, &got).await;
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(got["reasons"], json!(["no_repository"]), "{got}");
    raise(&ts, now_ms()).await;
    assert!(told(&api, "active").await.is_empty());
    ts.stop().await;
}

/// A value nobody can read concerns the repository it belongs to, and no other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_value_spoils_only_its_store() {
    let not_json = "location_json = 'not json'";
    let wrong = [
        ("location_json = x'00ff'", true),
        ("location_json = CAST(x'ff' AS TEXT)", true),
        ("backend = x'00ff'", true),
        ("config_hash = 'text'", true),
        ("format_repo_id = 7.5", true),
        ("open_error = x'00ff'", true),
        ("access_generation = 'x'", true),
        ("id = x'00ff'", true),
        ("id = CAST(x'ff' AS TEXT)", true),
        // What the log does not go by.
        ("name = x'00ff'", false),
        ("guarantee_level = x'00ff'", false),
        ("checks_json = x'00ff'", false),
    ];
    for backend in backends() {
        // PostgreSQL keeps the types itself.
        let typed = wrong.iter().filter(|_| matches!(backend, Backend::Sqlite));
        for (edit, told_of) in std::iter::once(&(not_json, true)).chain(typed) {
            let case = format!("{} {edit}", backend.name());
            let (ts, api, a) = anchored(&backend).await;
            let b = ts.create_local_repository("b").await;
            tick(&ts, now_ms()).await;
            check(&ts, &api, now_ms()).await;
            let before = anchors(&ts, "b").len();
            sql(
                &ts,
                format!("UPDATE repositories SET {edit} WHERE id = '{a}'"),
            )
            .await;
            one_record(&ts).await;
            let now = now_ms() + 2 * HOUR;
            tick(&ts, now).await;
            assert_eq!(anchors(&ts, "b").len(), before + 1, "[{case}]");
            let got = check(&ts, &api, now).await;
            assert_eq!(store(&got, &b)["state"], "confirmed", "[{case}] {got}");
            let state = if *told_of {
                "store_changed"
            } else {
                "confirmed"
            };
            assert_eq!(store(&got, &a)["state"], state, "[{case}] {got}");
            raise(&ts, now).await;
            let alerts = told(&api, "active").await;
            let named = alerts
                .iter()
                .any(|alert| alert["title"] == "The audit log is not confirmed: a");
            assert_eq!(named, *told_of, "[{case}] {alerts:?}");

            // Not one that nobody could close.
            let changed = got["stores"].as_array().unwrap().iter();
            for store in changed.filter(|s| s["state"] == "store_changed") {
                decided(&api, &got, store["id"].as_str().unwrap(), false).await;
            }
            raise(&ts, now).await;
            let left = told(&api, "active").await;
            assert!(left.is_empty(), "[{case}] {left:?}");
            ts.stop().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_state_that_cannot_be_read_is_told() {
    for backend in backends() {
        let name = backend.name();
        let (ts, api, _) = anchored(&backend).await;
        check(&ts, &api, now_ms()).await;
        let rename =
            |from: &str, to: &str| format!("ALTER TABLE repositories RENAME COLUMN {from} TO {to}");
        sql(&ts, rename("master_secret_id", "away")).await;
        raise(&ts, now_ms()).await;
        assert!(told(&api, "active").await.is_empty(), "[{name}]");
        raise(&ts, now_ms()).await;
        let alert = the_alert(&api).await;
        assert_eq!(alert["title"], "The audit log is not confirmed", "[{name}]");
        says(&alert, &["could not be read twice in a row", "server log"]);
        sql(&ts, rename("away", "master_secret_id")).await;
        raise(&ts, now_ms()).await;
        assert!(told(&api, "active").await.is_empty(), "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deciding_about_the_log_needs_the_csrf_token() {
    let (ts, api, a) = anchored(&Backend::Sqlite).await;
    let checks = integrity::checks(ts.state());
    let bodies = [
        (CHECK, json!({})),
        (ACKNOWLEDGE, json!({ "problems": ["00"], "reason": "r" })),
        (STORES, json!({ "store": a, "use": false, "reason": "r" })),
    ];
    for (path, body) in bodies {
        for token in [None, Some("wrong")] {
            let mut request = reqwest::Client::new()
                .post(format!("{}{path}", ts.rest_url()))
                .header("cookie", api.cookie())
                .json(&body);
            if let Some(token) = token {
                request = request.header("x-csrf-token", token);
            }
            let response = request.send().await.unwrap();
            assert_eq!(refused(response).await, (403, "csrf".into()), "{path}");
        }
    }
    assert!(stores::current(ts.state()).stores[&a].used);
    assert_eq!(integrity::checks(ts.state()), checks);
    ts.stop().await;
}

fn mismatch_alert(alerts: &[Value]) -> bool {
    alerts.iter().any(|a| a["type"] == "audit_log_mismatch")
}

/// Puts an anchor of record `seq` of `log` that the server knows nothing of.
async fn put_foreign(ts: &TestServer, id: &str, log: [u8; 16], seq: i64) {
    let opened = stores::open(ts.state(), id).await.ok().unwrap();
    let anchor = Anchor {
        log,
        seq,
        created: now_ms() - MINUTE,
        hash: [9; 32],
    };
    let (k_srv, repo_id) = (opened.keys.k_srv(), opened.keys.repo_id());
    put_anchor(&opened.store, k_srv, repo_id, &anchor)
        .await
        .unwrap();
}

fn id_of(view: &Value, name: &str) -> String {
    let stores = view["stores"].as_array().unwrap();
    let store = stores.iter().find(|s| s["name"] == name).unwrap();
    store["id"].as_str().unwrap().into()
}

/// Only `a` shows what is wrong, and then nothing shows it any more: that ends
/// no mismatch, and an acknowledgement does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mismatch_outlives_the_store_that_shows_it() {
    for kind in ["changed", "missing", "other_log", "anchor_gone"] {
        for how in [
            "outage",
            "crowded",
            "deleted",
            "not used",
            "removed",
            "accepted elsewhere",
            "restart",
        ] {
            let case = format!("{kind}, {how}");
            let (mut ts, mut api, due) = due(&Backend::Sqlite, 5).await;
            let a = id_of(&view(&api).await, "a");
            match kind {
                "changed" => rewrite(&ts, 3).await,
                "missing" => put_foreign(&ts, &a, log_of(&ts).await, 400).await,
                "other_log" => put_foreign(&ts, &a, [4; 16], 7).await,
                _ => std::fs::remove_file(&lock_files(&ts, "a")[0]).unwrap(),
            }
            ts.create_local_repository("b").await;
            one_record(&ts).await;
            tick(&ts, due).await;
            let first = check(&ts, &api, due).await;
            assert_eq!(kinds(&first), [kind], "[{case}] {first}");
            assert_eq!(first["problems"][0]["store"], a.as_str(), "[{case}]");
            raise(&ts, due).await;
            assert!(mismatch_alert(&told(&api, "active").await), "[{case}]");

            let (root, away) = (ts.local_repo_root("a"), ts.local_repo_root("away"));
            match how {
                "outage" => std::fs::rename(&root, &away).unwrap(),
                "crowded" => ts.state().audit.hooks.name_limit.store(1, SeqCst),
                "deleted" => {
                    for file in lock_files(&ts, "a") {
                        std::fs::remove_file(file).unwrap();
                    }
                }
                "not used" => {
                    decided(&api, &first, &a, false).await;
                }
                "removed" => {
                    sql(&ts, "DELETE FROM repo_usage").await;
                    sql(&ts, "UPDATE alerts SET repository_id = NULL").await;
                    sql(&ts, format!("DELETE FROM repositories WHERE id = '{a}'")).await;
                }
                "accepted elsewhere" => {
                    redirect(&ts, "a", "x").await;
                    let got = view(&api).await;
                    decided(&api, &got, &a, true).await;
                }
                _ => {
                    std::fs::rename(&root, &away).unwrap();
                    ts.restart().await;
                    api = ts.api().await;
                }
            }
            let mut got = Value::Null;
            for round in 1..=3 {
                let now = due + round * 2 * HOUR;
                one_record(&ts).await;
                tick(&ts, now).await;
                got = check(&ts, &api, now).await;
                assert_eq!(got["outcome"], "mismatch", "[{case} {round}] {got}");
                assert!(ids(&got).contains(&ids(&first)[0]), "[{case}] {got}");
                raise(&ts, now).await;
                let alerts = told(&api, "active").await;
                assert!(mismatch_alert(&alerts), "[{case} {round}] {alerts:?}");
                assert!(!expire(&ts, now).await, "[{case} {round}]");
                assert_eq!(numbers(&ts).await[0], 1, "[{case} {round}]");
            }

            let end = due + 8 * HOUR;
            at(&ts, end);
            accept_gap(&api, &got).await;
            tick(&ts, end).await;
            let got = check(&ts, &api, end).await;
            assert_eq!(got["problems"], json!([]), "[{case}] {got}");
            assert_eq!(got["overflow"], false, "[{case}] {got}");
            raise(&ts, end).await;
            if !matches!(how, "crowded" | "removed") {
                assert_eq!(got["outcome"], "acknowledged", "[{case}] {got}");
                let alerts = told(&api, "active").await;
                assert!(!mismatch_alert(&alerts), "[{case}] {alerts:?}");
            }
            // What was acknowledged is not told again once it shows up.
            if away.exists() {
                std::fs::rename(&away, &root).unwrap();
                let got = check(&ts, &api, end).await;
                assert_eq!(got["outcome"], "acknowledged", "[{case}] {got}");
            }
            ts.stop().await;
        }
    }
}

/// The records put back from a copy end the mismatch without anybody, also
/// while the repository that showed it is away.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repaired_log_matches_again_by_itself() {
    for backend in backends() {
        let name = backend.name();
        let (ts, api, due) = due(&backend, 5).await;
        ts.create_local_repository("b").await;
        one_record(&ts).await;
        tick(&ts, due).await;
        assert_eq!(check(&ts, &api, due).await["outcome"], "ok", "[{name}]");
        for copy in [
            "CREATE TABLE kept_events AS SELECT * FROM audit_events",
            "CREATE TABLE kept_head AS SELECT * FROM audit_head",
        ] {
            sql(&ts, copy).await;
        }
        rewrite(&ts, 3).await;
        let got = check(&ts, &api, due).await;
        assert_eq!(kinds(&got), ["changed"], "[{name}] {got}");
        raise(&ts, due).await;
        std::fs::rename(ts.local_repo_root("a"), ts.local_repo_root("away")).unwrap();
        let got = check(&ts, &api, due).await;
        assert_eq!(kinds(&got), ["changed"], "[{name}] {got}");
        assert!(!stores::current(ts.state()).contrary.is_empty(), "[{name}]");

        for back in [
            "DELETE FROM audit_events",
            "INSERT INTO audit_events SELECT * FROM kept_events",
            "UPDATE audit_head SET hash = (SELECT hash FROM kept_head)",
        ] {
            sql(&ts, back).await;
        }
        let got = check(&ts, &api, due).await;
        assert_eq!(got["outcome"], "ok", "[{name}] {got}");
        assert!(stores::current(ts.state()).contrary.is_empty(), "[{name}]");
        raise(&ts, due).await;
        let alerts = told(&api, "active").await;
        assert!(!mismatch_alert(&alerts), "[{name}] {alerts:?}");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn more_evidence_than_is_remembered_stays_a_mismatch() {
    let (ts, api, a) = anchored(&Backend::Sqlite).await;
    ts.state().audit.hooks.held_limit.store(1, SeqCst);
    let log = log_of(&ts).await;
    for seq in [400, 401] {
        put_foreign(&ts, &a, log, seq).await;
    }
    ts.create_local_repository("b").await;
    tick(&ts, now_ms() + 2 * HOUR).await;
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(got["overflow"], false, "{got}");
    assert_eq!(kinds(&got), ["missing"], "{got}");
    let (root, away) = (ts.local_repo_root("a"), ts.local_repo_root("away"));
    std::fs::rename(&root, &away).unwrap();
    // Neither acknowledging what is still known nor another check ends it.
    for round in 0..3 {
        let got = check(&ts, &api, now_ms()).await;
        assert_eq!(got["outcome"], "mismatch", "[{round}] {got}");
        assert_eq!(got["overflow"], true, "[{round}] {got}");
        if round == 0 {
            accept_gap(&api, &got).await;
        }
    }
    std::fs::rename(&away, &root).unwrap();
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(kinds(&got), ["missing"], "{got}");
    assert_eq!(got["overflow"], false, "{got}");
    accept_gap(&api, &got).await;
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(got["outcome"], "acknowledged", "{got}");
    ts.stop().await;

    // Out of use its repository is not read again: the result says that there
    // is more, and an acknowledgement ends it.
    let (ts, api, a) = anchored(&Backend::Sqlite).await;
    ts.state().audit.hooks.held_limit.store(1, SeqCst);
    let log = log_of(&ts).await;
    for seq in [400, 401] {
        put_foreign(&ts, &a, log, seq).await;
    }
    ts.create_local_repository("b").await;
    tick(&ts, now_ms() + 2 * HOUR).await;
    let got = check(&ts, &api, now_ms()).await;
    decided(&api, &got, &a, false).await;
    for _ in 0..2 {
        let got = check(&ts, &api, now_ms()).await;
        assert_eq!(kinds(&got), ["missing"], "{got}");
        assert_eq!(
            (&got["more"], &got["overflow"]),
            (&json!(true), &json!(false))
        );
    }
    accept_gap(&api, &view(&api).await).await;
    let got = check(&ts, &api, now_ms()).await;
    assert_eq!(got["outcome"], "acknowledged", "{got}");
    assert_eq!(got["more"], false, "{got}");
    ts.stop().await;

    // An anchor that is gone and has no room is not replaced by another.
    let (ts, api, a) = anchored(&Backend::Sqlite).await;
    ts.state().audit.hooks.held_limit.store(1, SeqCst);
    let mut lost = Vec::new();
    for hours in [2, 4, 6, 8] {
        for file in lock_files(&ts, "a") {
            std::fs::remove_file(file).unwrap();
        }
        lost.push(stores::current(ts.state()).stores[&a].placed.unwrap().seq);
        one_record(&ts).await;
        tick(&ts, now_ms() + hours * HOUR).await;
        check(&ts, &api, now_ms() + hours * HOUR).await;
        tick(&ts, now_ms() + hours * HOUR + MINUTE).await;
    }
    lost.dedup();
    assert_eq!(lost.len(), 2);
    let got = view(&api).await;
    let shown: Vec<i64> = got["problems"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["anchor"].as_i64().unwrap())
        .collect();
    assert_eq!(shown, lost, "{got}");
    accept_gap(&api, &got).await;
    one_record(&ts).await;
    let end = now_ms() + 12 * HOUR;
    checked(&ts, end).await;
    checked(&ts, end + HOUR).await;
    let got = check(&ts, &api, end + HOUR).await;
    assert_eq!(got["outcome"], "acknowledged", "{got}");
    ts.stop().await;
}

/// A memory written before it kept the evidence of open problems.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_memory_without_evidence_still_reads() {
    let ts = quiet(&Backend::Sqlite).await;
    ts.create_local_repository("a").await;
    let memory = stores::current(ts.state());
    let mut json = serde_json::to_value(&*memory).unwrap();
    let fields = json.as_object_mut().unwrap();
    assert!(fields.remove("contrary").is_some());
    assert!(fields.remove("incomplete").is_some());
    let old: stores::Memory = serde_json::from_value(json).unwrap();
    assert!(old.contrary.is_empty() && !old.incomplete);
    assert_eq!(old.stores.len(), 1);
    ts.stop().await;
}

/// An anchor whose write ends after the repository was accepted elsewhere is
/// not one of the new place.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_anchor_is_not_one_of_the_new_place() {
    let (_minio, ts, api, cloud, proxy) = in_the_cloud().await;
    let opened = stores::open(ts.state(), &cloud).await.ok().unwrap();
    let config = opened.store.get("config").await.unwrap();
    let root = ts.local_repo_root("new");
    std::fs::create_dir_all(root.join("locks")).unwrap();
    std::fs::write(root.join("config"), &config).unwrap();

    ts.state().audit.hooks.store_wait_ms.store(300, SeqCst);
    let start = now_ms() + 2 * HOUR;
    one_record(&ts).await;
    let (arrived, release) = proxy.hold("PUT", &[]);
    tick(&ts, start).await;
    arrived.await.unwrap();
    let location = json!({ "path": root.to_str().unwrap() });
    sql(
        &ts,
        format!("UPDATE repositories SET backend = 'local', location_json = '{location}'"),
    )
    .await;
    decided(&api, &view(&api).await, &cloud, true).await;
    release.send(()).unwrap();
    // The attempt holds the repository until it has noted how it ended.
    let anchored = || async {
        tick(&ts, start).await;
        lock_files(&ts, "new").len() == 1
    };
    assert!(crate::common::wait_until(SOON, anchored).await);

    for hours in [2, 4, 6] {
        let now = start + hours * HOUR + MINUTE;
        one_record(&ts).await;
        tick(&ts, now).await;
        tick(&ts, now + MINUTE).await;
        let got = check(&ts, &api, now + MINUTE).await;
        assert_eq!(got["problems"], json!([]), "[{hours}] {got}");
        assert_eq!(got["outcome"], "ok", "[{hours}] {got}");
    }
    ts.stop().await;
}

/// The pinned host key is not a move, but it is part of where a moved one is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_swapped_host_key_is_another_place() {
    let (ts, api, a) = anchored(&Backend::Sqlite).await;
    redirect(&ts, "a", "x").await;
    let shown = store(&view(&api).await, &a).clone();
    assert_eq!(shown["change"], "moved");
    let pin = "UPDATE repositories SET location_json = \
               json_set(location_json, '$.host_key', 'ssh-ed25519 AAAA')";
    sql(&ts, pin).await;
    let now = store(&view(&api).await, &a).clone();
    assert_eq!(now["address"], shown["address"]);
    assert_ne!(now["place"], shown["place"]);
    let response = decide(&api, &a, false, &shown).await;
    assert_eq!(refused(response).await, (409, "integrity_changed".into()));
    decided(&api, &view(&api).await, &a, false).await;
    ts.stop().await;
}
