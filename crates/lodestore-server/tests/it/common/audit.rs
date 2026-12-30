//! Helpers of the tests of the audit log.

use std::sync::atomic::Ordering::SeqCst;

use lodestore_format::audit::verify::Gap;
use lodestore_format::audit::{
    ACKNOWLEDGE_GAP, Actor, ActorKind, Detail, GENESIS, Outcome, Record,
};
use lodestore_server::audit::{
    Entry, anchor, integrity, log, retention, seal as seal_keys, stores,
};
use lodestore_server::db::now_ms;

use super::TestServer;

pub const DAY: i64 = 86_400_000;
pub const HOUR: i64 = 3_600_000;

pub async fn sql(ts: &TestServer, statement: impl Into<String>) {
    sqlx::query(sqlx::AssertSqlSafe(statement.into()))
        .execute(&ts.state().db.pool)
        .await
        .unwrap();
}

/// An empty log, as on a server nothing has happened on. Sessions stay.
pub async fn reset_log(ts: &TestServer) {
    for statement in [
        "DELETE FROM audit_events".to_string(),
        format!(
            "UPDATE audit_head SET seq = 0, hash = '{GENESIS}', expire_seq = NULL, \
             expire_noted_at = NULL"
        ),
        "DELETE FROM audit_memory".to_string(),
    ] {
        sql(ts, statement).await;
    }
    // As at a start: the repositories there are, trusted from the beginning.
    stores::init(ts.state()).await.unwrap();
}

pub fn event(at: i64, action: &str) -> Entry {
    Entry {
        at,
        action: action.into(),
        outcome: Outcome::Done,
        ..Entry::default()
    }
}

pub async fn write(ts: &TestServer, entry: Entry) -> i64 {
    log::write(ts.state(), entry).await.unwrap()
}

/// Writes `count` records that are `days` old.
pub async fn aged(ts: &TestServer, days: i64, count: usize) {
    let mut tx = ts.state().db.begin_write().await.unwrap();
    for _ in 0..count {
        let entry = event(now_ms() - days * DAY, "user.create");
        log::append(&mut tx, entry).await.unwrap();
    }
    tx.commit().await.unwrap();
}

/// A record of the service, sealed as the server seals it.
pub async fn sealed(ts: &TestServer, entry: Entry) -> i64 {
    let keys = seal_keys::keys(ts.state());
    let mut tx = ts.state().db.begin_write().await.unwrap();
    let seq = log::append_sealed(&mut tx, entry, &keys).await.unwrap();
    tx.commit().await.unwrap();
    seq
}

pub fn period_entry(days: i64) -> Entry {
    let mut entry = event(now_ms(), "audit.change_retention");
    entry.details.insert("days".into(), days.into());
    entry
}

pub async fn numbers(ts: &TestServer) -> Vec<i64> {
    sqlx::query_scalar("SELECT seq FROM audit_events ORDER BY seq")
        .fetch_all(&ts.state().db.pool)
        .await
        .unwrap()
}

pub async fn text(ts: &TestServer, column: &str, seq: i64) -> String {
    let query = format!("SELECT {column} FROM audit_events WHERE seq = {seq}");
    sqlx::query_scalar(sqlx::AssertSqlSafe(query))
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap()
}

/// The records that tell of a deletion, oldest first.
pub async fn expired(ts: &TestServer) -> Vec<Record> {
    let bodies: Vec<String> = sqlx::query_scalar(
        "SELECT body FROM audit_events WHERE action = 'audit.expired' ORDER BY seq",
    )
    .fetch_all(&ts.state().db.pool)
    .await
    .unwrap();
    bodies
        .iter()
        .map(|body| Record::parse(body).unwrap())
        .collect()
}

pub fn int(record: &Record, name: &str) -> i64 {
    match record.details.get(name) {
        Some(Detail::Int(value)) => *value,
        other => panic!("{name}: {other:?}"),
    }
}

/// Moves the monotonic clock as far as the wall clock that says `now`.
pub fn at(ts: &TestServer, now: i64) {
    ts.state()
        .audit
        .hooks
        .slept_ms
        .store(now - now_ms(), SeqCst);
}

/// Anchors the log and checks it, as the server does before it deletes.
pub async fn confirm(ts: &TestServer, now: i64) {
    anchor::tick(ts.state(), now).await.unwrap();
    integrity::check(ts.state(), now).await;
}

/// A pass of retention at `now`, after a check.
pub async fn pass(ts: &TestServer, now: i64) -> bool {
    at(ts, now);
    confirm(ts, now).await;
    retention::expire(ts.state(), now).await.unwrap()
}

/// Every batch that is ready at `now`.
pub async fn drain(ts: &TestServer, now: i64) {
    while pass(ts, now).await {}
}

/// Three days of passes from `now`.
pub async fn days_of_passes(ts: &TestServer, now: i64) {
    for day in 0..4 {
        drain(ts, now + day * (DAY + 1_000)).await;
    }
}

/// Writes what acknowledging every problem of the last check would, at `at`.
pub async fn acknowledge_all(ts: &TestServer, at: i64) {
    for problem in integrity::problems(ts.state()) {
        for gap in Gap::of(&problem, "restored by hand") {
            let mut entry = event(at, ACKNOWLEDGE_GAP);
            entry.actor = Some(Actor {
                kind: ActorKind::User,
                name: Some("admin".into()),
                ..Actor::default()
            });
            entry.details = gap.details();
            sealed(ts, entry).await;
        }
    }
}
