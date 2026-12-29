//! Filtering the audit log, exporting it, and keeping it for a set time.

use std::time::Duration;

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use lodestore_format::audit::{
    Actor, ActorKind, Change, Detail, Envelope, ExportHeader, GENESIS, Object, Outcome, Owner,
    Record, record_hash, seal,
};
use lodestore_server::audit::{Entry, log, outcomes};
use lodestore_server::db::now_ms;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestCaseError, TestRunner};
use serde_json::{Value, json};
use sqlx::Row;

use crate::common::{AgentEnv, Api, Backend, TestServer, backends, bearer_client, wait_until};

const RECORDS: &str = "/api/v1/audit/records";
const EXPORT: &str = "/api/v1/audit/export";

/// An empty log, as on a server nothing has happened on. Sessions stay.
async fn reset_log(ts: &TestServer) {
    for statement in [
        "DELETE FROM audit_events".to_string(),
        format!(
            "UPDATE audit_head SET seq = 0, hash = '{GENESIS}', expire_seq = NULL, \
             expire_noted_at = NULL"
        ),
    ] {
        sql(ts, statement).await;
    }
}

async fn sql(ts: &TestServer, statement: impl Into<String>) {
    sqlx::query(sqlx::AssertSqlSafe(statement.into()))
        .execute(&ts.state().db.pool)
        .await
        .unwrap();
}

fn event(at: i64, action: &str) -> Entry {
    Entry {
        at,
        action: action.into(),
        outcome: Outcome::Done,
        ..Entry::default()
    }
}

async fn write(ts: &TestServer, entry: Entry) -> i64 {
    log::write(ts.state(), entry).await.unwrap()
}

fn user(id: &str, name: &str) -> Option<Actor> {
    Some(Actor {
        kind: ActorKind::User,
        id: Some(id.into()),
        name: Some(name.into()),
        role: Some("admin".into()),
        owner: None,
    })
}

fn thing(kind: &str, id: &str, name: &str) -> Option<Object> {
    Some(Object {
        kind: kind.into(),
        id: Some(id.into()),
        name: Some(name.into()),
    })
}

async fn page(api: &Api, query: &[(&str, &str)]) -> Value {
    let response = api.get(&with(RECORDS, query)).await;
    assert_eq!(response.status(), 200, "{query:?}");
    response.json().await.unwrap()
}

fn with(path: &str, query: &[(&str, &str)]) -> String {
    let mut url = reqwest::Url::parse("http://localhost").unwrap();
    url.set_path(path);
    url.query_pairs_mut().extend_pairs(query);
    format!("{}?{}", url.path(), url.query().unwrap_or_default())
}

async fn export(api: &Api, query: &[(&str, &str)]) -> String {
    let response = api.get(&with(EXPORT, query)).await;
    assert_eq!(response.status(), 200, "{query:?}");
    response.text().await.unwrap()
}

// A reader of a full export, written from the rules of the ADR alone.

#[derive(Debug, Clone)]
struct Line {
    seq: u64,
    prev: String,
    at: i64,
    hash: String,
    body: String,
    text: String,
}

fn read_line(text: &str) -> Result<Line, String> {
    let shape = || format!("not a line of an export: {text}");
    let rest = text.strip_prefix(r#"{"hash":""#).ok_or_else(shape)?;
    let (hash, rest) = rest.split_at_checked(64).ok_or_else(shape)?;
    let rest = rest.strip_prefix(r#"","#).ok_or_else(shape)?;
    let rest = match rest.strip_prefix(r#""seals":["#) {
        Some(seals) => {
            let end = seals.find(r#"],"record":"#).ok_or_else(shape)?;
            &seals[end + 2..]
        }
        None => rest,
    };
    let body = rest
        .strip_prefix(r#""record":"#)
        .and_then(|rest| rest.strip_suffix('}'))
        .ok_or_else(shape)?;
    if HEXLOWER.encode(&record_hash(body.as_bytes())) != hash {
        return Err(format!("the record does not have the hash {hash}"));
    }
    let envelope = Envelope::parse(body).map_err(|error| error.to_string())?;
    Ok(Line {
        seq: envelope.seq,
        prev: envelope.prev,
        at: envelope.at,
        hash: hash.into(),
        body: body.into(),
        text: text.into(),
    })
}

fn starts_the_log(header: &ExportHeader, first: &Line) -> bool {
    if first.seq == 1 {
        return first.prev == GENESIS;
    }
    header.service.iter().any(|service| {
        let Ok(line) = read_line(service) else {
            return false;
        };
        let record = Record::parse(&line.body).unwrap();
        record.action == "audit.expired"
            && record.details.get("through_seq") == Some(&Detail::Int(first.seq as i64 - 1))
            && record.details.get("through_hash") == Some(&Detail::from(first.prev.as_str()))
    })
}

/// The header and lines of a complete file, or why it is not one.
fn read(file: &str) -> Result<(ExportHeader, Vec<Line>), String> {
    let text = file.strip_suffix('\n').ok_or("the last line is cut")?;
    let mut lines = text.split('\n');
    let header =
        ExportHeader::parse(lines.next().ok_or("no header")?).map_err(|error| error.to_string())?;
    let lines: Vec<Line> = lines.map(read_line).collect::<Result<_, _>>()?;
    let (Some(first), Some(last)) = (lines.first(), lines.last()) else {
        return Err("no records".into());
    };
    for line in &lines {
        if Envelope::parse(&line.body).unwrap().log != header.log {
            return Err(format!("record {} is of another log", line.seq));
        }
    }
    for pair in lines.windows(2) {
        if pair[1].seq != pair[0].seq + 1 || pair[1].prev != pair[0].hash {
            return Err(format!("a gap after record {}", pair[0].seq));
        }
    }
    if last.seq != header.through {
        return Err("the file does not end where its header says".into());
    }
    let expected = match header.after {
        None => {
            let to = header.to.ok_or("the period has no end")?;
            let from = header.from;
            let inside: Vec<u64> = lines
                .iter()
                .filter(|line| from.is_none_or(|from| line.at >= from) && line.at < to)
                .map(|line| line.seq)
                .collect();
            if !(from.is_some_and(|from| first.at < from) || starts_the_log(&header, first)) {
                return Err("the start of the period is missing".into());
            }
            if last.at < to {
                return Err("the end of the period is missing".into());
            }
            (inside.iter().min().copied(), inside.iter().max().copied())
        }
        Some(after) => {
            if header.from.is_some() || header.to.is_some() {
                return Err("a period and a number".into());
            }
            let start = if first.seq == after {
                after + 1
            } else if after < first.seq && starts_the_log(&header, first) {
                first.seq
            } else {
                return Err(format!("the file does not start after record {after}"));
            };
            match start < header.through {
                true => (Some(start), Some(header.through - 1)),
                false => (None, None),
            }
        }
    };
    if (header.first, header.last) != expected {
        return Err(format!(
            "first and last are {:?}, not {expected:?}",
            (header.first, header.last)
        ));
    }
    Ok((header, lines))
}

/// `lines` with a header that fits them, as somebody who cut the file would
/// write it.
fn rewritten(header: &ExportHeader, lines: &[Line]) -> String {
    let mut header = header.clone();
    let inside: Vec<u64> = lines
        .iter()
        .filter(|line| {
            header.from.is_none_or(|from| line.at >= from)
                && header.to.is_none_or(|to| line.at < to)
        })
        .map(|line| line.seq)
        .collect();
    header.first = inside.iter().min().copied();
    header.last = inside.iter().max().copied();
    header.through = lines.last().map_or(header.through, |line| line.seq);
    let mut file = header.line().unwrap() + "\n";
    for line in lines {
        file.push_str(&line.text);
        file.push('\n');
    }
    file
}

/// Deletes records up to `through` and says so, as retention does.
async fn expire_by_hand(ts: &TestServer, through: i64) {
    let hash: String = sqlx::query_scalar("SELECT hash FROM audit_events WHERE seq = $1")
        .bind(through)
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap();
    sql(
        ts,
        format!("DELETE FROM audit_events WHERE seq <= {through}"),
    )
    .await;
    let mut entry = event(now_ms() - 1_000, "audit.expired");
    entry.details.insert("through_seq".into(), through.into());
    entry.details.insert("through_hash".into(), hash.into());
    write(ts, entry).await;
}

fn seqs(page: &Value) -> Vec<i64> {
    let mut seqs: Vec<i64> = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["seq"].as_i64().unwrap())
        .collect();
    seqs.sort_unstable();
    seqs
}

/// A query of the list and the events it finds.
type Found<'a> = (&'a [(&'a str, &'a str)], &'a [i64]);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn filters_combine() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        reset_log(&ts).await;
        let at = now_ms() - 10_000_000;

        let anna = Entry {
            actor: user("u-anna", "Анна Петрова"),
            address: Some("10.0.0.1".into()),
            object: thing("user", "u-bob", "bob"),
            ..event(at, "user.create")
        };
        let anna = write(&ts, anna).await;
        let token = Entry {
            actor: Some(Actor {
                kind: ActorKind::Token,
                id: Some("t-ci".into()),
                name: Some("ci".into()),
                role: Some("operator".into()),
                owner: Some(Owner {
                    id: "u-anna".into(),
                    name: "anna".into(),
                }),
            }),
            address: Some("192.0.2.9".into()),
            object: thing("host", "h-web", "web-01"),
            outcome: Outcome::Started,
            ..event(at + 1_000, "restore.start")
        };
        let restore = write(&ts, token).await;
        // What a restore takes is only in its outcome.
        let mut tx = ts.state().db.begin_write().await.unwrap();
        let mut outcome = Entry {
            outcome: Outcome::Running,
            ..Entry::default()
        };
        outcome
            .details
            .insert("snapshot".into(), "snap-abc123".into());
        outcome
            .details
            .insert("path".into(), "/var/lib/Data_100%".into());
        log::outcome(&mut tx, restore, 0, outcome).await.unwrap();
        tx.commit().await.unwrap();
        let gone = Entry {
            actor: user("u-gone", "deleted-guy"),
            object: thing("policy", "p1", "nightly"),
            outcome: Outcome::Refused,
            ..event(at + 2_000, "policy.delete")
        };
        let gone = write(&ts, gone).await;

        let times = [at, at + 1_000, at + 2_000].map(|at| at.to_string());
        let table: &[Found<'_>] = &[
            (&[], &[anna, restore, gone]),
            (&[("q", "анна")], &[anna]),
            (&[("q", "АННА ПЕТ")], &[anna]),
            (&[("q", "10.0.0.1")], &[anna]),
            (&[("q", "WEB-01")], &[restore]),
            (&[("q", "snap-abc")], &[restore]),
            (&[("q", "data_100%")], &[restore]),
            (&[("q", "%")], &[restore]),
            (&[("q", "w_b")], &[]),
            (&[("q", "nightly")], &[gone]),
            (&[("actor", "u-gone")], &[gone]),
            (&[("actor", "u-gon")], &[]),
            (&[("group", "restores")], &[restore]),
            (&[("group", "users")], &[anna]),
            (&[("outcome", "running")], &[restore]),
            (
                &[("object_kind", "host"), ("object_id", "h-web")],
                &[restore],
            ),
            (&[("object_id", "p1")], &[gone]),
            (&[("from", &times[1])], &[restore, gone]),
            (&[("to", &times[1])], &[anna]),
            (&[("from", &times[1]), ("to", &times[2])], &[restore]),
            (&[("group", "users"), ("q", "анна")], &[anna]),
            (&[("group", "users"), ("q", "web")], &[]),
            (&[("outcome", "refused"), ("actor", "u-gone")], &[gone]),
            (&[("q", "anna"), ("outcome", "running")], &[restore]),
            (&[("q", ""), ("group", "")], &[anna, restore, gone]),
        ];
        for (query, expected) in table {
            let got = page(&api, query).await;
            assert_eq!(seqs(&got), *expected, "[{name}] {query:?}");
            assert_eq!(got["total"], expected.len(), "[{name}] {query:?}");
        }
        // Every record of the period, whatever else is filtered: the outcome is one.
        let all = page(&api, &[("q", "nightly")]).await;
        assert_eq!(all["period_records"], 4, "[{name}]");
        let since = page(&api, &[("from", &times[1])]).await;
        // The restore, its outcome and the deletion.
        assert_eq!(since["period_records"], 3, "[{name}] {since}");

        for query in [("outcome", "nope"), ("group", "nope")] {
            let response = api.get(&with(RECORDS, &[query])).await;
            assert_eq!(response.status(), 422, "[{name}] {query:?}");
        }
        let backwards = [("from", times[2].as_str()), ("to", times[0].as_str())];
        let response = api.get(&with(RECORDS, &backwards)).await;
        assert_eq!(response.status(), 422, "[{name}]");

        let actors: Value = api.get("/api/v1/audit/actors").await.json().await.unwrap();
        assert_eq!(
            actors["items"],
            json!([
                { "kind": "token", "id": "t-ci", "name": "ci" },
                { "kind": "user", "id": "u-gone", "name": "deleted-guy" },
                { "kind": "user", "id": "u-anna", "name": "Анна Петрова" },
            ]),
            "[{name}]"
        );
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn neighbouring_periods_share_nothing() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        reset_log(&ts).await;
        let t = now_ms() - 10_000_000;
        for at in [t - 1, t, t + 1] {
            write(&ts, event(at, "user.create")).await;
        }
        let [a, t_text, b] = [t - 100, t, t + 100].map(|at| at.to_string());
        let mut seen = Vec::new();
        for period in [(&a, &t_text), (&t_text, &b)] {
            let file = export(&api, &[("from", period.0), ("to", period.1)]).await;
            let (header, _) = read(&file).unwrap_or_else(|why| panic!("[{name}] {why}\n{file}"));
            seen.extend(header.first.unwrap()..=header.last.unwrap());
        }
        assert_eq!(seen, [1, 2, 3], "[{name}]");

        // Nothing happened here: the two neighbouring records and no others.
        let [from, to] = [t + 10, t + 20].map(|at| at.to_string());
        let file = export(&api, &[("from", &from), ("to", &to)]).await;
        let (header, lines) = read(&file).unwrap();
        assert_eq!((header.first, header.last), (None, None), "[{name}]");
        let numbers: Vec<u64> = lines.iter().map(|line| line.seq).collect();
        assert_eq!(numbers, [3, 4], "[{name}]");
        let csv = [
            ("scope", "filtered"),
            ("format", "csv"),
            ("from", &from),
            ("to", &to),
        ];
        let file = export(&api, &csv).await;
        assert_eq!(parse_csv(&file).len(), 1, "[{name}] {file}");
        assert!(file.starts_with(r#""seq","time","actor_kind""#), "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_record_is_exported_byte_for_byte() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        reset_log(&ts).await;
        let t = now_ms() - 10_000_000;
        let hostile = Entry {
            actor: user("u1", "a\"b\n}],\"record\":\u{0}"),
            object: thing("host", "h1", "<=\\>"),
            changes: vec![Change::Secret {
                field: "password".into(),
                secret: true,
            }],
            ..event(t, "user.create")
        };
        write(&ts, hostile).await;
        let sealed = write(&ts, event(t + 1_000, "audit.change_retention")).await;
        let hash: String = sqlx::query_scalar("SELECT hash FROM audit_events WHERE seq = $1")
            .bind(sealed)
            .fetch_one(&ts.state().db.pool)
            .await
            .unwrap();
        let hash: [u8; 32] = HEXLOWER
            .decode(hash.as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let seals = serde_json::to_string(&[seal(&[1; 32], &[2; 16], &hash)]).unwrap();
        sql(
            &ts,
            format!("UPDATE audit_events SET seals = '{seals}' WHERE seq = {sealed}"),
        )
        .await;
        // The clock went back: the record lies inside the stretch of numbers.
        write(&ts, event(t - 500_000, "user.create")).await;
        write(&ts, event(t + 2_000, "user.create")).await;

        let [from, to] = [t, t + 5_000].map(|at| at.to_string());
        let file = export(&api, &[("from", &from), ("to", &to)]).await;
        let (header, lines) = read(&file).unwrap_or_else(|why| panic!("[{name}] {why}\n{file}"));
        assert_eq!((header.first, header.last), (Some(1), Some(4)), "[{name}]");
        assert_eq!(header.through, 5, "[{name}]");
        let rows = sqlx::query("SELECT seq, hash, seals, body FROM audit_events ORDER BY seq")
            .fetch_all(&ts.state().db.pool)
            .await
            .unwrap();
        assert_eq!(lines.len(), 5, "[{name}]");
        for (line, row) in lines.iter().zip(&rows) {
            let seq: i64 = row.get("seq");
            let seals: String = row.get("seals");
            let seals = match seals.as_str() {
                "" => String::new(),
                seals => format!(r#""seals":{seals},"#),
            };
            let expected = format!(
                r#"{{"hash":"{}",{seals}"record":{}}}"#,
                row.get::<String, _>("hash"),
                row.get::<String, _>("body")
            );
            assert_eq!(line.text.as_bytes(), expected.as_bytes(), "[{name}] {seq}");
            assert_eq!(
                line.text.contains(r#""seals":"#),
                seq == sealed,
                "[{name}] {seq}"
            );
        }
        ts.stop().await;
    }
}

/// When each record was written, as minutes after the one before it.
fn clock(forward_only: bool) -> impl Strategy<Value = Vec<i64>> {
    let step = match forward_only {
        true => (0..3i64).boxed(),
        // 100 000 minutes are far in the future from where the log starts.
        false => prop_oneof![8 => -5..6i64, 1 => Just(100_000i64), 1 => Just(-100_000i64)].boxed(),
    };
    prop::collection::vec(step, 1..10)
}

#[derive(Debug, Clone)]
struct Case {
    forward_only: bool,
    steps: Vec<i64>,
    /// A record to place an edge of the period at, and how far from it in ms.
    from: Option<(prop::sample::Index, i64)>,
    to: Option<(prop::sample::Index, i64)>,
    start: prop::sample::Index,
    length: prop::sample::Index,
}

fn case() -> impl Strategy<Value = Case> {
    let edge = || proptest::option::of((any::<prop::sample::Index>(), -1..2i64));
    any::<bool>().prop_flat_map(move |forward_only| {
        (
            clock(forward_only),
            edge(),
            edge(),
            any::<prop::sample::Index>(),
            any::<prop::sample::Index>(),
        )
            .prop_map(move |(steps, from, to, start, length)| Case {
                forward_only,
                steps,
                from,
                to,
                start,
                length,
            })
    })
}

/// Writes the records of `case`, exports its period and cuts the file.
async fn cut(ts: &TestServer, api: &Api, case: Case) -> Result<(), TestCaseError> {
    reset_log(ts).await;
    let mut at = now_ms() - 1_000_000_000;
    let mut times = Vec::new();
    for step in &case.steps {
        at += step * 60_000;
        times.push(at);
        write(ts, event(at, "user.create")).await;
    }
    let edge = |edge: &Option<(prop::sample::Index, i64)>| {
        edge.as_ref()
            .map(|(index, offset)| times[index.index(times.len())] + offset)
    };
    let (mut from, mut to) = (edge(&case.from), edge(&case.to));
    if from.zip(to).is_some_and(|(from, to)| from > to) {
        std::mem::swap(&mut from, &mut to);
    }
    let mut query = Vec::new();
    let texts = [("from", from), ("to", to)]
        .map(|(name, value)| value.map(|value| (name, value.to_string())));
    for (name, value) in texts.iter().flatten() {
        query.push((*name, value.as_str()));
    }
    let file = export(api, &query).await;
    let (header, lines) = read(&file).map_err(|why| TestCaseError::fail(why + "\n" + &file))?;

    let len = lines.len();
    if len < 2 {
        prop_assert!(read(&rewritten(&header, &[])).is_err());
        return Ok(());
    }
    // From the start.
    let n = 1 + case.length.index(len - 1);
    let kept = &lines[n..];
    if read(&rewritten(&header, kept)).is_ok() {
        prop_assert!(!case.forward_only, "a cut start is accepted: {file}");
        prop_assert!(header.from.is_some_and(|from| kept[0].at < from), "{file}");
    }
    // From the end.
    let kept = &lines[..len - n];
    if read(&rewritten(&header, kept)).is_ok() {
        prop_assert!(!case.forward_only, "a cut end is accepted: {file}");
        let last = kept.last().unwrap();
        prop_assert!(header.to.is_some_and(|to| last.at >= to), "{file}");
    }
    // From the middle: the chain breaks whatever the clock did.
    if len > 2 {
        let start = 1 + case.start.index(len - 2);
        let end = start + 1 + case.length.index(len - 1 - start);
        let kept: Vec<Line> = lines[..start]
            .iter()
            .chain(&lines[end..])
            .cloned()
            .collect();
        prop_assert!(read(&rewritten(&header, &kept)).is_err(), "{file}");
    }
    Ok(())
}

#[test]
fn a_cut_file_is_seen() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let (ts, api) = runtime.block_on(async {
        let ts = TestServer::start(&Backend::Sqlite).await;
        let api = ts.api().await;
        (ts, api)
    });
    let mut runner = TestRunner::new(Config {
        cases: 64,
        failure_persistence: None,
        ..Config::default()
    });
    runner
        .run(&case(), |case| runtime.block_on(cut(&ts, &api, case)))
        .unwrap();
    runtime.block_on(async {
        let t = now_ms() - 10_000_000;
        let five = async || {
            reset_log(&ts).await;
            for n in 0..5 {
                write(&ts, event(t + n * 1_000, "user.create")).await;
            }
        };
        let fails = |header: &ExportHeader, lines: &[Line]| {
            read(&rewritten(header, lines)).expect_err("a cut file")
        };

        // A period that begins before the log does.
        five().await;
        let from = (t - 100).to_string();
        let file = export(&api, &[("from", &from)]).await;
        let (header, lines) = read(&file).unwrap();
        assert_eq!(header.first, Some(1));
        fails(&header, &lines[1..]);

        // A log whose start was deleted: its header says where it begins.
        five().await;
        expire_by_hand(&ts, 2).await;
        let file = export(&api, &[]).await;
        let (header, _) = read(&file).unwrap_or_else(|why| panic!("{why}\n{file}"));
        assert_eq!(header.first, Some(3));
        assert_eq!(header.service.len(), 1);
        let bare = file.replacen(&serde_json::to_string(&header.service).unwrap(), "[]", 1);
        read(&bare).expect_err("a start nothing accounts for");

        // Nothing but the record of the export itself.
        reset_log(&ts).await;
        let file = export(&api, &[]).await;
        let (header, lines) = read(&file).unwrap();
        assert_eq!((header.first, header.last, lines.len()), (None, None, 1));

        // An end in the future is the moment of the export.
        five().await;
        let to = (now_ms() + 1_000_000_000).to_string();
        let file = export(&api, &[("to", &to)]).await;
        let (header, lines) = read(&file).unwrap();
        assert!(header.to.unwrap() <= now_ms());
        assert_eq!(header.to, lines.last().map(|line| line.at));
        fails(&header, &lines[..lines.len() - 1]);
        ts.stop().await;
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fetch_by_number_misses_nothing() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        reset_log(&ts).await;
        let mut at = now_ms() - 10_000_000;
        let mut after = 0;
        let mut got = Vec::new();
        for _ in 0..3 {
            for _ in 0..3 {
                write(&ts, event(at, "user.create")).await;
                at += 1;
            }
            // The clock goes back between the fetches.
            at -= 1_000_000;
            let file = export(&api, &[("after", &after.to_string())]).await;
            let (header, _) = read(&file).unwrap_or_else(|why| panic!("[{name}] {why}\n{file}"));
            got.extend(header.first.unwrap()..=header.last.unwrap());
            after = header.last.unwrap();
        }
        // Each fetch wrote two records of its own, which the next one took.
        assert_eq!(got, (1..=13).collect::<Vec<u64>>(), "[{name}]");

        // Nothing new: only the record of the export.
        let head: i64 = sqlx::query_scalar("SELECT seq FROM audit_head")
            .fetch_one(&ts.state().db.pool)
            .await
            .unwrap();
        let file = export(&api, &[("after", &head.to_string())]).await;
        let (header, lines) = read(&file).unwrap();
        assert_eq!((header.first, header.last, lines.len()), (None, None, 2));

        for query in [
            &[("after", "1"), ("from", "0")] as &[(&str, &str)],
            &[("after", "1"), ("to", "0")],
            &[("after", "1"), ("q", "x")],
            &[("after", "1"), ("scope", "filtered")],
            &[("after", "100000")],
        ] {
            let response = api.get(&with(EXPORT, query)).await;
            assert_eq!(response.status(), 422, "[{name}] {query:?}");
        }

        expire_by_hand(&ts, 5).await;
        for after in ["0", "2", "5"] {
            let file = export(&api, &[("after", after)]).await;
            let (header, lines) = read(&file).unwrap_or_else(|why| panic!("[{name}] {why}"));
            assert_eq!(header.first, Some(6), "[{name}] after {after}");
            assert_eq!(lines[0].seq, 6, "[{name}] after {after}");
            assert_eq!(header.service.len(), 1, "[{name}] after {after}");
        }
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_filtered_export_is_not_checkable() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        reset_log(&ts).await;
        let t = now_ms() - 10_000_000;
        for n in 0..1_100 {
            // More than one page of the export.
            let entry = Entry {
                actor: user("u1", "anna"),
                ..event(t + n, "user.create")
            };
            if n == 0 {
                write(&ts, entry).await;
                continue;
            }
            let mut tx = ts.state().db.begin_write().await.unwrap();
            log::append(&mut tx, entry).await.unwrap();
            tx.commit().await.unwrap();
        }
        let file = export(&api, &[("scope", "filtered"), ("actor", "u1")]).await;
        let lines: Vec<Value> = file
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines.len(), 1_100, "[{name}]");
        for (seq, line) in (1..).zip(&lines) {
            assert_eq!(line["seq"], seq, "[{name}]");
            assert!(line.get("hash").is_none() && line.get("record").is_none());
        }
        assert!(!file.contains("lodestore_audit"), "[{name}]");
        assert!(read(&file).is_err(), "[{name}]");
        // Every record: the chain is one, across pages.
        let file = export(&api, &[]).await;
        let (_, lines) = read(&file).unwrap_or_else(|why| panic!("[{name}] {why}"));
        // With the event and the outcome of the first export, and this one.
        assert_eq!(lines.len(), 1_103, "[{name}]");

        for query in [
            &[("q", "x")] as &[(&str, &str)],
            &[("actor", "u1")],
            &[("group", "users")],
            &[("outcome", "done")],
            &[("object_kind", "host")],
            &[("object_id", "h")],
            &[("format", "csv")],
        ] {
            let response = api.get(&with(EXPORT, query)).await;
            assert_eq!(response.status(), 422, "[{name}] {query:?}");
        }
        ts.stop().await;
    }
}

/// The rows of a CSV file, read as RFC 4180 says.
fn parse_csv(file: &str) -> Vec<Vec<String>> {
    let mut rows = vec![Vec::new()];
    let mut chars = file.chars().peekable();
    while chars.peek().is_some() {
        assert_eq!(chars.next(), Some('"'), "every cell is quoted");
        let mut cell = String::new();
        loop {
            match chars.next().expect("the cell is closed") {
                '"' if chars.peek() == Some(&'"') => {
                    chars.next();
                    cell.push('"');
                }
                '"' => break,
                c => cell.push(c),
            }
        }
        rows.last_mut().unwrap().push(cell);
        match chars.next() {
            Some(',') => {}
            Some('\r') => {
                assert_eq!(chars.next(), Some('\n'));
                rows.push(Vec::new());
            }
            other => panic!("after a cell: {other:?}"),
        }
    }
    assert_eq!(rows.pop(), Some(Vec::new()), "the file ends with CRLF");
    rows
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_formula_is_not_run() {
    let ts = TestServer::start(&Backend::Sqlite).await;
    let api = ts.api().await;
    reset_log(&ts).await;
    let t = now_ms() - 10_000_000;
    let formula = "=HYPERLINK(\"http://evil.example\",\"a,b\")\r\nnext";
    let names = [formula, "+1", "-1", "@cmd", "\ttab", "\rcr"];
    for name in names {
        let entry = Entry {
            actor: user("u1", name),
            address: Some(name.into()),
            object: thing("host", name, name),
            ..event(t, "host.revoke")
        };
        write(&ts, entry).await;
    }
    let file = export(
        &api,
        &[("scope", "filtered"), ("format", "csv"), ("actor", "u1")],
    )
    .await;
    let rows = parse_csv(&file);
    assert_eq!(rows.len(), names.len() + 1);
    let column = |name: &str| rows[0].iter().position(|column| column == name).unwrap();
    for (row, name) in rows[1..].iter().zip(names) {
        for of in ["actor", "address", "object", "object_id"] {
            assert_eq!(row[column(of)], format!("'{name}"), "{of}");
        }
    }
    for row in &rows {
        assert_eq!(row.len(), 17, "{row:?}");
        for cell in row {
            assert!(
                !cell.starts_with(['=', '+', '-', '@', '\t', '\r']),
                "{cell}"
            );
        }
    }
    ts.stop().await;
}

async fn newest(api: &Api, action: &str) -> Value {
    let got = page(api, &[]).await;
    let items = got["items"].as_array().unwrap().iter();
    let found = items.into_iter().find(|item| item["action"] == action);
    found.cloned().unwrap_or(Value::Null)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_export_is_recorded() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let [from, to] = [now_ms() - 100_000, now_ms() + 100_000].map(|at| at.to_string());
        let response = api
            .get(&with(EXPORT, &[("from", &from), ("to", &to)]))
            .await;
        assert_eq!(response.status(), 200, "[{name}]");
        let headers = response.headers().clone();
        assert_eq!(headers["content-type"], "application/x-ndjson", "[{name}]");
        assert_eq!(headers["cache-control"], "no-store", "[{name}]");
        let disposition = headers["content-disposition"].to_str().unwrap();
        assert!(
            disposition.starts_with("attachment; filename=\"lodestore-audit-20")
                && disposition.ends_with(".jsonl\""),
            "[{name}] {disposition}"
        );
        let file = response.text().await.unwrap();
        let lines = file.lines().count() - 1;
        let item = newest(&api, "audit.export").await;
        assert_eq!(item["actor"]["name"], "admin", "[{name}] {item}");
        assert_eq!(item["outcome"], "done", "[{name}] {item}");
        assert_eq!(
            item["details"],
            json!({
                "from": from.parse::<i64>().unwrap(), "to": to.parse::<i64>().unwrap(),
                "scope": "all", "format": "jsonl", "records": lines,
            }),
            "[{name}]"
        );

        export(&api, &[("scope", "filtered"), ("format", "csv")]).await;
        let item = newest(&api, "audit.export").await;
        assert_eq!(item["details"]["scope"], "filtered", "[{name}] {item}");
        assert_eq!(item["details"]["format"], "csv", "[{name}] {item}");

        ts.user("vera", "viewer").await;
        let vera = Api::login(&ts.rest_url(), "vera", crate::common::ADMIN_PASSWORD).await;
        let response = vera.get(EXPORT).await;
        assert_eq!(response.status(), 403, "[{name}]");
        let item = newest(&api, "audit.export").await;
        assert_eq!(item["outcome"], "refused", "[{name}] {item}");
        assert_eq!(item["actor"]["name"], "vera", "[{name}] {item}");

        let token = ts.issue_token(&["audit:read"]).await;
        let response = bearer_client(&token)
            .get(format!("{}{EXPORT}", ts.rest_url()))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "[{name}]");
        read(&response.text().await.unwrap()).unwrap();
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_finished_job_reaches_the_record() {
    for backend in backends() {
        let name = backend.name();
        let env = AgentEnv::start(&backend).await;
        let dir = env.work.path().join("src");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), b"data").unwrap();
        let snapshot = env.backup(&[&dir]).await;
        let root = BASE64URL_NOPAD.encode(b"/");

        let body = json!({
            "snapshot_id": snapshot, "items": [root], "target_host_id": env.host,
            "destination": env.work.path().join("out"), "in_place": false,
            "conflict": "skip_existing", "restore_owners": false, "accept_unverified": true,
        });
        let response = env.api.post("/api/v1/restores", &body).await;
        assert_eq!(response.status(), 201, "[{name}]");
        let job: Value = response.json().await.unwrap();
        env.wait_job(job["job_id"].as_str().unwrap()).await;

        let body = json!({ "snapshot_id": snapshot, "items": [root], "format": "zip" });
        let response = env.api.post("/api/v1/downloads", &body).await;
        assert_eq!(response.status(), 201, "[{name}]");
        let made: Value = response.json().await.unwrap();
        let link = format!("/api/v1/downloads/{}/archive", made["id"].as_str().unwrap());
        let response = env.api.get(&link).await;
        assert_eq!(response.status(), 200, "[{name}]");
        response.bytes().await.unwrap();

        // The row of a download settles after its last byte left.
        for action in ["restore.start", "download.archive"] {
            let done = wait_until(Duration::from_secs(30), || async {
                outcomes::tick(env.ts().state()).await.unwrap();
                newest(&env.api, action).await["outcome"] == "done"
            })
            .await;
            let item = newest(&env.api, action).await;
            assert!(done, "[{name}] {item}");
        }
        env.stop().await;
    }
}
