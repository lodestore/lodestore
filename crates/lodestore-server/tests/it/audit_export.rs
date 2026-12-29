//! Filtering the audit log, exporting it, and keeping it for a set time.

use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use lodestore_format::audit::anchor::{Anchor, put_anchor, read_anchors};
use lodestore_format::audit::verify::{
    Checked, FileError, Gap, Outcome as Verdict, StoreView, outcome, verify_export,
};
use lodestore_format::audit::{
    Actor, ActorKind, Change, Detail, Envelope, ExportHeader, GENESIS, MAX_HEADER, Object, Outcome,
    Owner, Record, export_line, is_sealed, record_hash, seal,
};
use lodestore_server::audit::export::{Export, Wanted};
use lodestore_server::audit::{
    Entry, integrity, log, outcomes, retention, seal as seal_keys, stores,
};
use lodestore_server::db::now_ms;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestCaseError, TestRunner};
use serde_json::{Value, json};
use sqlx::Row;

use crate::common::audit::{
    DAY, aged, confirm, days_of_passes, drain, event, expired, int, numbers, pass, period_entry,
    reset_log, sealed, sql, text, write,
};
use crate::common::{AgentEnv, Api, Backend, TestServer, backends, bearer_client, wait_until};

const RECORDS: &str = "/api/v1/audit/records";
const EXPORT: &str = "/api/v1/audit/export";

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
pub(crate) struct Line {
    pub(crate) seq: u64,
    pub(crate) prev: String,
    pub(crate) at: i64,
    pub(crate) hash: String,
    pub(crate) body: String,
    /// The line's seals, as JSON; empty without any.
    pub(crate) seals: String,
    pub(crate) text: String,
}

pub(crate) fn read_line(text: &str) -> Result<Line, String> {
    let shape = || format!("not a line of an export: {text}");
    let rest = text.strip_prefix(r#"{"hash":""#).ok_or_else(shape)?;
    let (hash, rest) = rest.split_at_checked(64).ok_or_else(shape)?;
    let rest = rest.strip_prefix(r#"","#).ok_or_else(shape)?;
    let (seals, rest) = match rest.strip_prefix(r#""seals":"#) {
        Some(found) => {
            let end = found.find(r#"],"record":"#).ok_or_else(shape)?;
            (&found[..=end], &found[end + 2..])
        }
        None => ("", rest),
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
        seals: seals.into(),
        text: text.into(),
    })
}

/// Whether `first` starts the log, or why a reader with `keys` can't say so.
fn starts_the_log(
    header: &ExportHeader,
    first: &Line,
    keys: &seal_keys::Keys,
) -> Result<(), &'static str> {
    if first.seq == 1 {
        return match first.prev == GENESIS {
            true => Ok(()),
            false => Err("record 1 names one before it"),
        };
    }
    // `read_line` has checked the hash of the line.
    let named = header.service.iter().filter_map(|service| {
        let line = read_line(service).ok()?;
        let record = Record::parse(&line.body).ok()?;
        (record.log == header.log
            && record.action == "audit.expired"
            && record.details.get("through_seq") == Some(&Detail::Int(first.seq as i64 - 1))
            && record.details.get("through_hash") == Some(&Detail::from(first.prev.as_str())))
        .then_some(line)
    });
    let mut unproven = "no service line accounts for the start";
    for line in named {
        let hash: [u8; 32] = HEXLOWER
            .decode(line.hash.as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        if is_sealed(keys, line.seq as i64, &hash, &seal_keys::parse(&line.seals)) {
            return Ok(());
        }
        unproven = "start not proven";
    }
    Err(unproven)
}

/// `read_with` of a reader that has no key of a repository.
fn read(file: &str) -> Result<(ExportHeader, Vec<Line>), String> {
    read_with(file, &seal_keys::Keys::new())
}

/// The header and lines of a complete file, or why it is not one.
fn read_with(file: &str, keys: &seal_keys::Keys) -> Result<(ExportHeader, Vec<Line>), String> {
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
            if !from.is_some_and(|from| first.at < from) {
                starts_the_log(&header, first, keys)
                    .map_err(|why| format!("the start of the period is missing: {why}"))?;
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
            } else if after < first.seq {
                starts_the_log(&header, first, keys)?;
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
pub(crate) fn rewritten(header: &ExportHeader, lines: &[Line]) -> String {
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
    sealed(ts, entry).await;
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
        for query in [
            ("q", "a\0b"),
            ("actor", "u\0"),
            ("object_kind", "\0"),
            ("object_id", "\0"),
        ] {
            for path in [RECORDS, EXPORT] {
                let mut query = vec![query];
                if path == EXPORT {
                    query.push(("scope", "filtered"));
                }
                let response = api.get(&with(path, &query)).await;
                assert_eq!(response.status(), 422, "[{name}] {path} {query:?}");
            }
        }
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
        // whose key seals the record of a deletion
        ts.create_local_repository("main").await;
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
        let keys = seal_keys::keys(ts.state());
        let (header, lines) = read_with(&file, &keys).unwrap_or_else(|why| panic!("{why}\n{file}"));
        assert_eq!(header.first, Some(3));
        assert_eq!(header.service.len(), 1);
        let unsealed = read(&file).unwrap_err();
        assert!(unsealed.contains("start not proven"), "{unsealed}");
        let fails = |header: &ExportHeader, lines: &[Line]| {
            read_with(&rewritten(header, lines), &keys).expect_err("a cut file")
        };
        // The service line without its seals.
        let line = read_line(&header.service[0]).unwrap();
        let mut stripped = header.clone();
        stripped.service = vec![export_line(&line.hash, &[], &line.body)];
        fails(&stripped, &lines);
        let bare = file.replacen(&serde_json::to_string(&header.service).unwrap(), "[]", 1);
        read_with(&bare, &keys).expect_err("a start nothing accounts for");

        // One more line cut, and a service line made up to name it.
        let mut made = event(now_ms(), "audit.expired");
        made.v = 1;
        made.log = header.log.clone();
        made.seq = 1;
        made.prev = GENESIS.into();
        made.details
            .insert("through_seq".into(), (lines[1].seq as i64 - 1).into());
        made.details
            .insert("through_hash".into(), lines[1].prev.as_str().into());
        let made = made.encode().unwrap();
        let mut forged = header.clone();
        forged.service = vec![export_line(&HEXLOWER.encode(&made.hash), &[], &made.body)];
        fails(&forged, &lines[1..]);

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
        let (ts, api) = sealing_server(&backend).await;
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
            let keys = seal_keys::keys(ts.state());
            let (header, lines) =
                read_with(&file, &keys).unwrap_or_else(|why| panic!("[{name}] {why}"));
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

const RETENTION: &str = "/api/v1/audit/retention";
const PREVIEW: &str = "/api/v1/audit/retention/preview";

/// A server with a repository, whose key seals, and an empty log.
pub(crate) async fn sealing_server(backend: &Backend) -> (TestServer, Api) {
    // The tasks that check and delete are left to the test.
    let ts = TestServer::start_with(backend, |c| c.schedule_tick_secs = 0).await;
    let api = ts.api().await;
    ts.create_local_repository("main").await;
    reset_log(&ts).await;
    (ts, api)
}

/// An empty log, without the anchors of the one thrown away.
pub(crate) async fn fresh_log(ts: &TestServer) {
    for entry in std::fs::read_dir(ts.local_repo_root("main").join("locks")).unwrap() {
        let path = entry.unwrap().path();
        if path.to_string_lossy().contains("audit-v1-") {
            std::fs::remove_file(path).unwrap();
        }
    }
    reset_log(ts).await;
}

/// Every batch of a pass while the wall clock alone says `now`.
async fn wrong_clock(ts: &TestServer, now: i64) {
    confirm(ts, now).await;
    while retention::expire(ts.state(), now).await.unwrap() {}
}

fn mismatched(retention: &Value) -> bool {
    let problem = retention["problem"].as_str().unwrap_or_default();
    problem.starts_with("The audit log doesn't match its anchors")
}

async fn kept(api: &Api) -> Value {
    let response = api.get(RETENTION).await;
    assert_eq!(response.status(), 200);
    response.json().await.unwrap()
}

async fn set_days(api: &Api, days: i64) -> (u16, String) {
    let response = api.put(RETENTION, &json!({ "days": days })).await;
    let status = response.status().as_u16();
    let body: Value = response.json().await.unwrap_or_default();
    let code = body["code"].as_str().unwrap_or_default().into();
    (status, code)
}

async fn old_password(ts: &TestServer) {
    sql(ts, "UPDATE sessions SET authenticated_at = 0").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_has_a_floor() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        let api = ts.api().await;
        let (status, code) = set_days(&api, 90).await;
        assert_eq!(
            (status, code.as_str()),
            (409, "repository_required"),
            "[{name}]"
        );
        let got = kept(&api).await;
        assert!(
            got["problem"]
                .as_str()
                .unwrap_or_default()
                .contains("No repository"),
            "[{name}] {got}"
        );
        ts.create_local_repository("main").await;
        ts.create_local_repository("second").await;
        confirm(&ts, now_ms()).await;

        let got = kept(&api).await;
        assert_eq!(got["days"], 365, "[{name}] {got}");
        assert_eq!(got["problem"], Value::Null, "[{name}] {got}");
        assert!(got["records"].as_u64().unwrap() > 0, "[{name}] {got}");
        assert!(got["oldest_at"].as_i64().unwrap() >= got["started_at"].as_i64().unwrap());

        for (days, status) in [(89, 422), (90, 204), (3650, 204), (3651, 422)] {
            assert_eq!(set_days(&api, days).await.0, status, "[{name}] {days}");
        }
        assert_eq!(kept(&api).await["days"], 3650, "[{name}]");
        let item = newest(&api, "audit.change_retention").await;
        assert_eq!(item["outcome"], "done", "[{name}] {item}");
        assert_eq!(item["actor"]["name"], "admin", "[{name}] {item}");
        assert_eq!(item["details"], json!({ "days": 3650 }), "[{name}]");
        assert_eq!(item["changes"][0]["field"], "days", "[{name}] {item}");
        assert_eq!(item["changes"][0]["was"], 90, "[{name}] {item}");
        assert_eq!(item["changes"][0]["now"], 3650, "[{name}] {item}");
        let seq = item["seq"].as_i64().unwrap();
        let seals: Vec<Value> = serde_json::from_str(&text(&ts, "seals", seq).await).unwrap();
        assert_eq!(seals.len(), 2, "[{name}] one for each repository");

        let token = ts.issue_token(&["audit:read"]).await;
        let client = bearer_client(&token);
        for path in [RETENTION.to_string(), format!("{PREVIEW}?days=90")] {
            let url = format!("{}{path}", ts.rest_url());
            let response = client.get(url).send().await.unwrap();
            assert_eq!(response.status(), 200, "[{name}] {path}");
        }
        let url = format!("{}{RETENTION}", ts.rest_url());
        let response = client.put(url).json(&json!({ "days": 400 })).send();
        assert_eq!(response.await.unwrap().status(), 403, "[{name}]");
        assert_eq!(kept(&api).await["days"], 3650, "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shortening_needs_the_password() {
    let (ts, api) = sealing_server(&Backend::Sqlite).await;
    old_password(&ts).await;
    let refused = (403, "step_up_required".to_string());
    assert_eq!(set_days(&api, 90).await, refused);
    assert_eq!(set_days(&api, 3000).await.0, 204);
    assert_eq!(set_days(&api, 90).await, refused);
    assert_eq!(set_days(&api, 3000).await.0, 204, "no shorter");
    assert_eq!(kept(&api).await["days"], 3000);

    // Nobody knows what the period is: any value could be shorter.
    write(&ts, period_entry(90)).await;
    assert_eq!(kept(&api).await["days"], Value::Null);
    assert_eq!(set_days(&api, 3650).await, refused);
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_preview_counts_what_would_go() {
    let (ts, api) = sealing_server(&Backend::Sqlite).await;
    for days in [200, 100, 95, 10] {
        aged(&ts, days, 1).await;
    }
    for (days, records) in [(90, 3), (99, 2), (365, 0)] {
        let response = api.get(&format!("{PREVIEW}?days={days}")).await;
        assert_eq!(response.status(), 200);
        let got: Value = response.json().await.unwrap();
        let before = (now_ms() / DAY - days) * DAY;
        assert_eq!(
            got,
            json!({ "records": records, "before": before }),
            "{days}"
        );
    }
    for days in [89, 3651] {
        let response = api.get(&format!("{PREVIEW}?days={days}")).await;
        assert_eq!(response.status(), 422, "{days}");
    }
    assert_eq!(numbers(&ts).await.len(), 4);
    ts.stop().await;
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Forgery {
    SettingsRow,
    NoSeal,
    ForeignSeal,
    OtherSeal,
    ThirtyDays,
    ExpiredNoSeal,
    ActionColumn,
    SealsColumn,
    ForeignRecord,
}

/// Writes what somebody with the database would, and returns the numbers that
/// must stay.
async fn forge(ts: &TestServer, forgery: Forgery) -> Vec<i64> {
    match forgery {
        Forgery::SettingsRow => {
            sql(
                ts,
                "INSERT INTO settings (key, value) VALUES ('audit.retention_days', '90')",
            )
            .await;
            // The real period is 365 days: records older than that may go.
            return numbers(ts).await[2..].to_vec();
        }
        Forgery::NoSeal => {
            write(ts, period_entry(90)).await;
        }
        Forgery::ForeignSeal => {
            let seq = write(ts, period_entry(90)).await;
            let hash = HEXLOWER.decode(text(ts, "hash", seq).await.as_bytes());
            let hash: [u8; 32] = hash.unwrap().try_into().unwrap();
            let repo = seal_keys::keys(ts.state())[0].repo_id;
            let seals = serde_json::to_string(&[seal(&[9; 32], &repo, &hash)]).unwrap();
            let update = format!("UPDATE audit_events SET seals = '{seals}' WHERE seq = {seq}");
            sql(ts, update).await;
        }
        Forgery::OtherSeal => {
            let genuine = sealed(ts, period_entry(3650)).await;
            let seals = text(ts, "seals", genuine).await;
            let seq = write(ts, period_entry(90)).await;
            let update = format!("UPDATE audit_events SET seals = '{seals}' WHERE seq = {seq}");
            sql(ts, update).await;
        }
        Forgery::ThirtyDays => {
            sealed(ts, period_entry(30)).await;
        }
        Forgery::ExpiredNoSeal => {
            let mut entry = event(now_ms(), "audit.expired");
            entry.details.insert("days".into(), 90.into());
            write(ts, entry).await;
        }
        Forgery::ActionColumn => {
            let seq = sealed(ts, period_entry(3650)).await;
            let update =
                format!("UPDATE audit_events SET action = 'user.create' WHERE seq = {seq}");
            sql(ts, update).await;
        }
        Forgery::SealsColumn => {
            let seq = sealed(ts, period_entry(3650)).await;
            let update = format!("UPDATE audit_events SET seals = '' WHERE seq = {seq}");
            sql(ts, update).await;
        }
        Forgery::ForeignRecord => {
            let mut entry = period_entry(90);
            entry.action = "user.create".into();
            let seq = sealed(ts, entry).await;
            let update = format!(
                "UPDATE audit_events SET action = 'audit.change_retention' WHERE seq = {seq}"
            );
            sql(ts, update).await;
        }
    }
    numbers(ts).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_period_comes_from_a_sealed_record() {
    use Forgery::*;
    for forgery in [
        SettingsRow,
        NoSeal,
        ForeignSeal,
        OtherSeal,
        ThirtyDays,
        ExpiredNoSeal,
        ActionColumn,
        SealsColumn,
        ForeignRecord,
    ] {
        let (ts, api) = sealing_server(&Backend::Sqlite).await;
        aged(&ts, 400, 2).await;
        aged(&ts, 200, 2).await;
        let stay = forge(&ts, forgery).await;
        let now = now_ms();
        days_of_passes(&ts, now).await;
        let left = numbers(&ts).await;
        assert!(
            stay.iter().all(|seq| left.contains(seq)),
            "{forgery:?}: {left:?} of {stay:?}"
        );
        let got = kept(&api).await;
        if forgery == SettingsRow {
            assert_eq!(got["days"], 365, "{got}");
            assert_eq!(got["problem"], Value::Null, "{got}");
            assert!(!left.contains(&1), "the period of 365 days works");
            ts.stop().await;
            continue;
        }
        assert!(got["problem"].is_string(), "{forgery:?}: {got}");

        assert_eq!(set_days(&api, 365).await.0, 204, "{forgery:?}");
        days_of_passes(&ts, now + 10 * DAY).await;
        let got = kept(&api).await;
        let left = numbers(&ts).await;
        match forgery {
            // A new period takes the place of the refused one.
            ThirtyDays => {
                assert_eq!(got["problem"], Value::Null, "{got}");
                assert!(!left.contains(&1), "{left:?}");
                assert!(left.contains(&3), "{left:?}");
            }
            SettingsRow => unreachable!(),
            // The log does not match itself until somebody acknowledges it.
            _ => {
                assert!(mismatched(&got), "{forgery:?}: {got}");
                assert!(left.contains(&1), "{forgery:?}: {left:?}");
            }
        }
        ts.stop().await;
    }

    // A start cut off, with a record of the deletion that nobody sealed.
    let (ts, api) = sealing_server(&Backend::Sqlite).await;
    aged(&ts, 400, 4).await;
    expire_by_hand(&ts, 2).await;
    sql(
        &ts,
        "UPDATE audit_events SET seals = '' WHERE action = 'audit.expired'",
    )
    .await;
    assert_eq!(set_days(&api, 365).await.0, 204);
    let stay = numbers(&ts).await;
    days_of_passes(&ts, now_ms()).await;
    assert_eq!(numbers(&ts).await, stay);
    let got = kept(&api).await;
    assert!(mismatched(&got), "{got}");
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_walk_ends_at_the_head() {
    for statement in [
        "UPDATE audit_head SET seq = 4, hash = (SELECT hash FROM audit_events WHERE seq = 4)",
        "DELETE FROM audit_events WHERE seq = 5",
        "UPDATE audit_head SET hash = 'ff'",
    ] {
        let (ts, api) = sealing_server(&Backend::Sqlite).await;
        aged(&ts, 400, 3).await;
        aged(&ts, 200, 2).await;
        sql(&ts, statement).await;
        let stay = numbers(&ts).await;
        days_of_passes(&ts, now_ms()).await;
        assert_eq!(numbers(&ts).await, stay, "{statement}");
        let got = kept(&api).await;
        assert!(got["problem"].is_string(), "{statement}: {got}");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backdated_record_is_not_expired() {
    let rewrites = [
        (
            0,
            format!(
                "UPDATE audit_events SET at = {} WHERE seq < 3",
                now_ms() - 400 * DAY
            ),
        ),
        (
            400,
            "UPDATE audit_events SET body = REPLACE(body, 'user.create', 'user.delete') \
               WHERE seq = 2"
                .to_string(),
        ),
    ];
    for (days, statement) in rewrites {
        let (ts, api) = sealing_server(&Backend::Sqlite).await;
        aged(&ts, days, 3).await;
        sql(&ts, statement.clone()).await;
        let stay = numbers(&ts).await;
        days_of_passes(&ts, now_ms()).await;
        assert_eq!(numbers(&ts).await, stay, "{statement}");
        let got = kept(&api).await;
        assert!(got["problem"].is_string(), "{statement}: {got}");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expiry_keeps_the_chain() {
    for backend in backends() {
        let name = backend.name();
        let (ts, api) = sealing_server(&backend).await;
        aged(&ts, 200, 3).await;
        aged(&ts, 10, 1).await;
        assert_eq!(set_days(&api, 90).await.0, 204, "[{name}]");
        let third = text(&ts, "hash", 3).await;
        let now = now_ms();
        assert!(!pass(&ts, now).await);
        assert_eq!(numbers(&ts).await, [1, 2, 3, 4, 5], "[{name}]");
        drain(&ts, now + DAY + 1_000).await;
        assert_eq!(numbers(&ts).await, [4, 5, 6], "[{name}]");
        let records = expired(&ts).await;
        let record = &records[0];
        assert_eq!(int(record, "through_seq"), 3, "[{name}]");
        assert_eq!(int(record, "count"), 3, "[{name}]");
        assert_eq!(int(record, "days"), 90, "[{name}]");
        assert_eq!(
            int(record, "cutoff"),
            ((now + DAY + 1_000) / DAY - 90) * DAY
        );
        assert_eq!(
            record.details.get("through_hash"),
            Some(&third.as_str().into())
        );
        assert_eq!(record.details.get("days_set_by"), Some(&"admin".into()));
        let body = text(&ts, "body", 4).await;
        assert_eq!(Record::parse(&body).unwrap().prev, third, "[{name}]");
        assert!(text(&ts, "seals", 6).await.contains("mac"), "[{name}]");
        let file = export(&api, &[]).await;
        let keys = seal_keys::keys(ts.state());
        read_with(&file, &keys).unwrap_or_else(|why| panic!("[{name}] {why}\n{file}"));

        // Later, everything is older than the period, the change that set it too.
        let later = now + 200 * DAY;
        drain(&ts, later).await;
        drain(&ts, later + DAY + 1_000).await;
        let left = numbers(&ts).await;
        assert_eq!(left.len(), 1, "[{name}] {left:?}");
        let got = kept(&api).await;
        assert_eq!(got["days"], 90, "[{name}] {got}");
        assert_eq!(got["problem"], Value::Null, "[{name}] {got}");
        assert_eq!(
            expired(&ts).await[0].details.get("days_set_by"),
            Some(&"admin".into())
        );
        let last = text(&ts, "hash", left[0]).await;
        let next = write(&ts, event(now_ms(), "user.create")).await;
        assert_eq!(next, left[0] + 1, "[{name}]");
        let body = text(&ts, "body", next).await;
        assert_eq!(Record::parse(&body).unwrap().prev, last, "[{name}]");
        let file = export(&api, &[]).await;
        read_with(&file, &keys).unwrap_or_else(|why| panic!("[{name}] {why}\n{file}"));
        ts.stop().await;
    }
}

/// The counts of the batches deleted so far, after checking that what is left is
/// one chain.
async fn batches(ts: &TestServer, api: &Api) -> Vec<i64> {
    let counts = expired(ts).await;
    let counts = counts.iter().map(|record| int(record, "count")).collect();
    let file = export(api, &[]).await;
    let keys = seal_keys::keys(ts.state());
    read_with(&file, &keys).unwrap_or_else(|why| panic!("{why}\n{file}"));
    counts
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_backlog_goes_in_batches() {
    for backend in backends() {
        let name = backend.name();
        let (mut ts, api) = sealing_server(&backend).await;
        let small = |ts: &TestServer| ts.state().audit.hooks.batch_rows.store(10, SeqCst);
        small(&ts);
        aged(&ts, 400, 25).await;
        aged(&ts, 10, 1).await;
        let now = now_ms();
        assert!(!pass(&ts, now).await);
        let due = now + DAY + 1_000;
        assert!(pass(&ts, due).await, "[{name}]");
        assert_eq!(batches(&ts, &api).await, [10], "[{name}]");
        // Others write between batches.
        ts.user("vera", "viewer").await;
        ts.set_role("vera", "operator").await;
        assert!(pass(&ts, due).await, "[{name}]");
        assert_eq!(batches(&ts, &api).await, [10, 10], "[{name}]");
        // A crash loses what the walk found, and the next run walks again.
        ts.restart().await;
        small(&ts);
        assert!(!pass(&ts, due + 2 * 3_600_000).await, "[{name}]");
        let api = ts.api().await;
        assert_eq!(batches(&ts, &api).await, [10, 10, 5], "[{name}]");

        // Records written while the batches run end up in the chain that stays.
        fresh_log(&ts).await;
        aged(&ts, 400, 25).await;
        let now = now_ms();
        assert!(!pass(&ts, now).await);
        // Stamped by the clock of the passes: an older one would look left
        // without an anchor for a day.
        let writes = async {
            for _ in 0..20 {
                write(&ts, event(now + DAY + 1_000, "user.create")).await;
            }
        };
        tokio::join!(drain(&ts, now + DAY + 1_000), writes);
        assert_eq!(batches(&ts, &api).await, [10, 10, 5], "[{name}]");

        // A period set between batches is obeyed from the next one, whatever
        // happens to its column.
        for spoil_column in [false, true] {
            fresh_log(&ts).await;
            aged(&ts, 400, 25).await;
            let now = now_ms();
            assert!(!pass(&ts, now).await);
            assert!(pass(&ts, now + DAY + 1_000).await, "[{name}]");
            assert_eq!(set_days(&api, 3650).await.0, 204, "[{name}]");
            let stay = numbers(&ts).await;
            if spoil_column {
                sql(
                    &ts,
                    "UPDATE audit_events SET action = 'user.create' \
                     WHERE action = 'audit.change_retention'",
                )
                .await;
            }
            days_of_passes(&ts, now + DAY + 2_000).await;
            assert_eq!(numbers(&ts).await, stay, "[{name}] {spoil_column}");
            assert_eq!(kept(&api).await["problem"].is_string(), spoil_column);
            ts.state().audit.retention.clear();
        }

        // Large bodies bound a batch by their bytes.
        fresh_log(&ts).await;
        ts.state().audit.hooks.batch_rows.store(0, SeqCst);
        aged(&ts, 400, 5).await;
        let size = text(&ts, "body", 1).await.len() as i64;
        let limit = 2 * size + 10;
        ts.state().audit.hooks.batch_bytes.store(limit, SeqCst);
        let now = now_ms();
        assert!(!pass(&ts, now).await);
        drain(&ts, now + DAY + 1_000).await;
        let counts: Vec<i64> = expired(&ts)
            .await
            .iter()
            .map(|record| int(record, "count"))
            .collect();
        assert_eq!(counts, [2, 2, 1], "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wrong_clock_deletes_nothing() {
    const YEAR: i64 = 365 * DAY;
    let (ts, _) = sealing_server(&Backend::Sqlite).await;
    let log = async |days: &[i64]| {
        fresh_log(&ts).await;
        for days in days {
            aged(&ts, *days, 1).await;
        }
        now_ms()
    };

    // A year forward and back within a day: what a day alone would delete.
    let now = log(&[400, 400, 300, 300, 1]).await;
    assert!(!pass(&ts, now).await);
    wrong_clock(&ts, now + 3_600_000 + YEAR).await;
    drain(&ts, now + 7_200_000).await;
    assert_eq!(numbers(&ts).await, [1, 2, 3, 4, 5]);
    drain(&ts, now + DAY - 1_000).await;
    assert_eq!(numbers(&ts).await, [1, 2, 3, 4, 5]);
    drain(&ts, now + DAY + 7_201_000).await;
    assert_eq!(numbers(&ts).await, [3, 4, 5, 6]);

    // The wrong clock first: coming back forgets what it noted.
    let now = log(&[400, 400, 300, 300, 1]).await;
    wrong_clock(&ts, now + YEAR).await;
    drain(&ts, now).await;
    assert_eq!(numbers(&ts).await, [1, 2, 3, 4, 5]);
    drain(&ts, now + DAY + 1_000).await;
    assert_eq!(numbers(&ts).await, [3, 4, 5, 6]);

    // A first start with a wrong clock deletes nothing.
    let now = log(&[400, 1]).await;
    wrong_clock(&ts, now + 10 * YEAR).await;
    assert_eq!(numbers(&ts).await, [1, 2]);

    // A record from 2037 at the start of the log does not stop the clean-up.
    let now = log(&[-4_000, 400, 400, 1]).await;
    assert!(!pass(&ts, now).await);
    drain(&ts, now + DAY + 1_000).await;
    assert_eq!(numbers(&ts).await, [4, 5]);

    // At the end it stays.
    let now = log(&[400, 400, -4_000]).await;
    assert!(!pass(&ts, now).await);
    drain(&ts, now + DAY + 1_000).await;
    assert_eq!(numbers(&ts).await, [3, 4]);
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_export_never_has_a_hole() {
    let (ts, _) = sealing_server(&Backend::Sqlite).await;
    // More than one page of the export, all of it expired but the last record.
    aged(&ts, 400, 600).await;
    aged(&ts, 1, 1).await;
    let now = now_ms();
    assert!(!pass(&ts, now).await);
    let mut file = Export::all(ts.state(), Wanted::After(0), 601)
        .await
        .unwrap();
    assert!(file.next_chunk().await.unwrap().is_some());
    // Two passes at once delete once.
    let due = now + DAY + 1_000;
    let _ = tokio::join!(pass(&ts, due), pass(&ts, due));
    assert_eq!(expired(&ts).await.len(), 1);
    let error = file.next_chunk().await.unwrap_err();
    assert!(error.to_string().contains("left the audit log"), "{error}");
    ts.stop().await;
}

/// A second step comes before a real day has passed since the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_steps_of_the_clock_delete_nothing() {
    let (ts, _) = sealing_server(&Backend::Sqlite).await;
    for days in [200, 100, 1] {
        aged(&ts, days, 1).await;
    }
    let now = now_ms();
    confirm(&ts, now).await;
    for step in [0, 300 * DAY, 301 * DAY + 1_000] {
        retention::expire(ts.state(), now + step).await.unwrap();
    }
    assert_eq!(numbers(&ts).await, [1, 2, 3]);
    ts.stop().await;
}

/// A step of the clock is not forgotten when it cannot be noted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_step_that_was_not_noted_still_counts() {
    let (ts, _) = sealing_server(&Backend::Sqlite).await;
    for days in [200, 100, 1] {
        aged(&ts, days, 1).await;
    }
    let now = now_ms();
    confirm(&ts, now).await;
    for step in [0, 300 * DAY] {
        retention::expire(ts.state(), now + step).await.unwrap();
    }
    let refuse = "CREATE TRIGGER refuse BEFORE UPDATE OF expire_seq ON audit_head \
                  BEGIN SELECT RAISE(ABORT, 'no'); END";
    sql(&ts, refuse).await;
    let second = now + 301 * DAY + 1_000;
    retention::expire(ts.state(), second).await.unwrap_err();
    sql(&ts, "DROP TRIGGER refuse").await;
    wrong_clock(&ts, second + 1_000).await;
    assert_eq!(numbers(&ts).await, [1, 2, 3]);
    ts.stop().await;
}

/// SQLite takes a value of any type into any column.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_value_of_the_wrong_type_stops_the_deletion() {
    let (ts, api) = sealing_server(&Backend::Sqlite).await;
    aged(&ts, 400, 2).await;
    let seq = sealed(&ts, period_entry(90)).await;
    for column in ["hash", "body", "seals"] {
        let was = text(&ts, column, seq).await;
        sql(
            &ts,
            format!("UPDATE audit_events SET {column} = x'00' WHERE seq = {seq}"),
        )
        .await;
        days_of_passes(&ts, now_ms()).await;
        assert_eq!(numbers(&ts).await, [1, 2, 3], "{column}");
        let got = kept(&api).await;
        assert!(got["problem"].is_string(), "{column}: {got}");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE audit_events SET {column} = $1 WHERE seq = {seq}"
        )))
        .bind(was)
        .execute(&ts.state().db.pool)
        .await
        .unwrap();
    }
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_pass_is_reported() {
    let (ts, api) = sealing_server(&Backend::Sqlite).await;
    aged(&ts, 400, 2).await;
    confirm(&ts, now_ms()).await;
    sql(&ts, "UPDATE audit_head SET expire_seq = 'x'").await;
    retention::expire(ts.state(), now_ms()).await.unwrap_err();
    let got = kept(&api).await;
    assert!(got["problem"].is_string(), "{got}");
    sql(&ts, "UPDATE audit_head SET expire_seq = NULL").await;
    retention::expire(ts.state(), now_ms()).await.unwrap();
    assert_eq!(kept(&api).await["problem"], Value::Null);
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_outcome_column_holds_what_its_body_holds() {
    for backend in backends() {
        let name = backend.name();
        let ts = TestServer::start(&backend).await;
        reset_log(&ts).await;
        let seq = write(&ts, event(now_ms(), "user.create")).await;
        let long = "n".repeat(2_000);
        let entry = Entry {
            object: thing("user", "u1", &long),
            outcome: Outcome::Done,
            ..Entry::default()
        };
        let mut tx = ts.state().db.begin_write().await.unwrap();
        let outcome = log::outcome(&mut tx, seq, 0, entry).await.unwrap().unwrap();
        tx.commit().await.unwrap();
        let stored = text(&ts, "object_name", outcome).await;
        assert!(stored.len() < long.len(), "[{name}]");
        assert_eq!(text(&ts, "object_name", seq).await, stored, "[{name}]");
        ts.stop().await;
    }
}

const INTEGRITY: &str = "/api/v1/audit/integrity";

/// Every anchor in the repositories there are, and their keys as a reader of a
/// file has them: nothing says when each was connected.
async fn reader(ts: &TestServer) -> (Vec<Anchor>, seal_keys::Keys) {
    let mut anchors = Vec::new();
    for store in stores::list(ts.state()).await.unwrap() {
        let opened = stores::open(ts.state(), &store.id).await.ok().unwrap();
        let (k_srv, repo_id) = (opened.keys.k_srv(), opened.keys.repo_id());
        let progress = Default::default();
        let set = read_anchors(&opened.store, k_srv, repo_id, usize::MAX, &progress);
        anchors.extend(set.await.unwrap().live);
    }
    let mut keys = seal_keys::keys(ts.state());
    for key in &mut keys {
        key.since = 0;
    }
    (anchors, keys)
}

/// What a reader without the server says of `file`.
fn verified(file: &str, anchors: &[Anchor], keys: seal_keys::Keys) -> (Verdict, Checked) {
    let checked = verify_export(file.as_bytes(), anchors.to_vec(), keys).unwrap();
    let view = StoreView {
        anchors: anchors.to_vec(),
        ..StoreView::default()
    };
    let (verdict, _) = outcome(&checked.report, &[view], checked.now(now_ms()));
    (verdict, checked)
}

async fn acknowledge(api: &Api) {
    let got: Value = api.get(INTEGRITY).await.json().await.unwrap();
    let problems = got["problems"].as_array().unwrap();
    let ids: Vec<&Value> = problems.iter().map(|p| &p["id"]).collect();
    let body = json!({ "problems": ids, "reason": "restored by hand" });
    let response = api.post("/api/v1/audit/integrity/acknowledge", &body).await;
    let status = response.status();
    assert_eq!(status, 200, "{}", response.text().await.unwrap());
}

/// Writes a record at each of `times`.
async fn written(ts: &TestServer, times: &[i64]) {
    for at in times {
        write(ts, event(*at, "user.create")).await;
    }
}

fn numbers_of(file: &str) -> Vec<u64> {
    let lines = file.lines().skip(1);
    lines.map(|line| read_line(line).unwrap().seq).collect()
}

pub(crate) fn header_of(file: &str) -> ExportHeader {
    ExportHeader::parse(file.lines().next().unwrap()).unwrap()
}

/// The service lines that hold an acknowledgement.
fn acknowledgements_of(header: &ExportHeader) -> Vec<Line> {
    let lines = header.service.iter().map(|line| read_line(line).unwrap());
    lines
        .filter(|line| Record::parse(&line.body).unwrap().action == "audit.acknowledge_gap")
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_acknowledged_log_exports_whole() {
    for backend in backends() {
        let name = backend.name();
        let (ts, api) = sealing_server(&backend).await;
        let t = now_ms() - 10_000_000;
        written(
            &ts,
            &[t, t + 1_000, t + 2_000, t + 3_000, t + 4_000, t + 5_000],
        )
        .await;
        confirm(&ts, now_ms()).await;
        sql(&ts, "DELETE FROM audit_events WHERE seq = 3").await;
        confirm(&ts, now_ms()).await;
        // The answer breaks off, before or after its head was sent.
        let request = reqwest::Client::new()
            .get(format!("{}{EXPORT}", ts.rest_url()))
            .header("cookie", api.cookie());
        let whole = match request.send().await {
            Ok(response) => response.text().await,
            Err(error) => Err(error),
        };
        whole.expect_err("a file across a gap");

        acknowledge(&api).await;
        confirm(&ts, now_ms()).await;
        let file = export(&api, &[]).await;
        assert!(!numbers_of(&file).contains(&3), "[{name}] {file}");
        let (anchors, keys) = reader(&ts).await;
        let (verdict, _) = verified(&file, &anchors, keys);
        assert_eq!(verdict, Verdict::Acknowledged, "[{name}] {file}");

        // A period before the acknowledgement takes it along.
        let to = (t + 4_000).to_string();
        let file = export(&api, &[("to", &to)]).await;
        assert_eq!(acknowledgements_of(&header_of(&file)).len(), 1, "[{name}]");
        let (anchors, keys) = reader(&ts).await;
        let (verdict, _) = verified(&file, &anchors, keys);
        assert_eq!(verdict, Verdict::Acknowledged, "[{name}] {file}");

        // A repository connected since gets its seal onto it.
        let second = ts.create_local_repository("second").await;
        confirm(&ts, now_ms()).await;
        let file = export(&api, &[("to", &to)]).await;
        let (anchors, keys) = reader(&ts).await;
        let opened = stores::open(ts.state(), &second).await.ok().unwrap();
        let own: seal_keys::Keys = keys
            .into_iter()
            .filter(|key| &key.repo_id == opened.keys.repo_id())
            .collect();
        assert_eq!(own.len(), 1, "[{name}]");
        let (verdict, _) = verified(&file, &anchors, own);
        assert_eq!(verdict, Verdict::Acknowledged, "[{name}] {file}");

        // A year on the records are deleted, the acknowledgement with them.
        let ack = sqlx::query_scalar::<_, i64>(
            "SELECT seq FROM audit_events WHERE action = 'audit.acknowledge_gap'",
        )
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap();
        let later = now_ms() + 400 * DAY;
        assert!(!pass(&ts, later).await);
        drain(&ts, later + DAY + 1_000).await;
        assert!(!numbers(&ts).await.contains(&ack), "[{name}]");
        let file = export(&api, &[]).await;
        let header = header_of(&file);
        let kept = acknowledgements_of(&header);
        assert_eq!(kept.len(), 1, "[{name}] {file}");
        assert_eq!(kept[0].seq, ack as u64, "[{name}]");
        assert_eq!(seal_keys::parse(&kept[0].seals).len(), 2, "[{name}]");
        let actions = header.service.iter().map(|line| read_line(line).unwrap());
        assert!(
            actions
                .map(|line| Record::parse(&line.body).unwrap().action)
                .any(|action| action == "audit.expired"),
            "[{name}] {file}"
        );
        let (anchors, keys) = reader(&ts).await;
        let (verdict, checked) = verified(&file, &anchors, keys);
        assert!(verdict != Verdict::Mismatch, "[{name}] {file}");
        assert!(checked.report.acknowledged.len() == 1, "[{name}]");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rows_outside_the_log_stay_out_of_a_file() {
    for backend in backends() {
        let name = backend.name();
        let (ts, api) = sealing_server(&backend).await;
        let t = now_ms() - 10_000_000;
        written(&ts, &[t, t + 1_000, t + 2_000]).await;
        let copy = "INSERT INTO audit_events SELECT {AT}, hash, body, seals, at, kind, of_seq, \
                    actor_kind, actor_id, actor_name, owner_id, address, action, object_kind, \
                    object_id, object_name, outcome, outcome_seq, follow_kind, follow_id, \
                    count, search FROM audit_events WHERE seq = 2";
        for number in ["-5", "0", "1000"] {
            sql(&ts, copy.replace("{AT}", number)).await;
        }
        // A copy of record 2 says so in its body.
        let copies = |file: &str| numbers_of(file).iter().filter(|n| **n == 2).count();
        let file = export(&api, &[]).await;
        assert_eq!(numbers_of(&file), [1, 2, 3, 4], "[{name}] {file}");
        assert_eq!(header_of(&file).first, Some(1), "[{name}]");

        confirm(&ts, now_ms()).await;
        acknowledge(&api).await;
        confirm(&ts, now_ms()).await;
        // Only the row the head was raised to has joined.
        let file = export(&api, &[]).await;
        assert_eq!(copies(&file), 2, "[{name}] {file}");
        assert_eq!(numbers_of(&file)[0], 1, "[{name}] {file}");
        let header = header_of(&file);
        for number in [header.first, header.last, Some(header.through)] {
            assert!(number.is_some_and(|n| n > 0), "[{name}] {file}");
        }

        // A head moved back: the rows beyond it are the log again.
        fresh_log(&ts).await;
        written(&ts, &[t, t + 1_000, t + 2_000]).await;
        confirm(&ts, now_ms()).await;
        sql(
            &ts,
            "UPDATE audit_head SET seq = 2, \
             hash = (SELECT hash FROM audit_events WHERE seq = 2)",
        )
        .await;
        confirm(&ts, now_ms()).await;
        acknowledge(&api).await;
        confirm(&ts, now_ms()).await;
        let file = export(&api, &[]).await;
        assert!(
            numbers_of(&file).starts_with(&[1, 2, 3, 4]),
            "[{name}] {file}"
        );
        let (anchors, keys) = reader(&ts).await;
        let (verdict, _) = verified(&file, &anchors, keys);
        assert_eq!(verdict, Verdict::Acknowledged, "[{name}] {file}");
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acknowledgements_that_do_not_fit_are_dropped() {
    let (ts, api) = sealing_server(&Backend::Sqlite).await;
    let t = now_ms() - 10_000_000;
    written(&ts, &[t, t + 1_000, t + 2_000, t + 3_000, t + 4_000]).await;
    confirm(&ts, now_ms()).await;
    sql(&ts, "DELETE FROM audit_events WHERE seq = 2").await;
    confirm(&ts, now_ms()).await;
    acknowledge(&api).await;
    // More than a header holds, all later than the one that matters.
    let filler = Gap {
        kind: "changed".into(),
        reason: "filler".into(),
        breaks: (0..600_u16).map(|n| [n as u8; 16]).collect(),
        ..Gap::default()
    };
    for _ in 0..50 {
        let mut entry = event(now_ms(), "audit.acknowledge_gap");
        entry.details = filler.details();
        sealed(&ts, entry).await;
    }
    confirm(&ts, now_ms()).await;

    let to = (t + 3_000).to_string();
    let file = export(&api, &[("to", &to)]).await;
    let header = header_of(&file);
    assert!(file.lines().next().unwrap().len() <= MAX_HEADER);
    let taken = acknowledgements_of(&header).len();
    assert!((1..50).contains(&taken), "{taken}");
    let (anchors, keys) = reader(&ts).await;
    let (verdict, _) = verified(&file, &anchors, keys);
    assert_eq!(verdict, Verdict::Mismatch);

    let file = export(&api, &[]).await;
    let (anchors, keys) = reader(&ts).await;
    let (verdict, _) = verified(&file, &anchors, keys);
    assert_eq!(verdict, Verdict::Acknowledged);
    ts.stop().await;
}

/// Puts an anchor of record `seq`, made at `created`, and lets a check see it.
async fn anchor_at(ts: &TestServer, seq: i64, created: i64) {
    let store = &stores::list(ts.state()).await.unwrap()[0].id;
    let opened = stores::open(ts.state(), store).await.ok().unwrap();
    let log: String = sqlx::query_scalar("SELECT log_id FROM audit_head")
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap();
    let digest = |hex: String| HEXLOWER.decode(hex.as_bytes()).unwrap();
    let anchor = Anchor {
        log: digest(log).try_into().unwrap(),
        seq,
        created,
        hash: digest(text(ts, "hash", seq).await).try_into().unwrap(),
    };
    let (k_srv, repo_id) = (opened.keys.k_srv(), opened.keys.repo_id());
    put_anchor(&opened.store, k_srv, repo_id, &anchor)
        .await
        .unwrap();
    integrity::check(ts.state(), now_ms()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_period_file_agrees() {
    for backend in backends() {
        let name = backend.name();
        let (ts, api) = sealing_server(&backend).await;
        let t = now_ms() - 10_000_000;
        let (from, to) = ((t + 500).to_string(), (t + 2_000).to_string());
        let period = async |case: &str| {
            let file = export(&api, &[("from", &from), ("to", &to)]).await;
            let header = header_of(&file);
            assert_eq!(header.lodestore_audit, 1, "[{name} {case}]");
            read(&file).unwrap_or_else(|why| panic!("[{name} {case}] {why}\n{file}"));
            let (anchors, keys) = reader(&ts).await;
            (header.through, verified(&file, &anchors, keys).0)
        };
        let fresh = async || {
            fresh_log(&ts).await;
            // What this server remembers of the log thrown away goes with it.
            integrity::check(ts.state(), now_ms()).await;
        };
        let honest = |got: (u64, Verdict), through: u64, case: &str| {
            assert_eq!(got.0, through, "[{name} {case}]");
            assert!(got.1 != Verdict::Mismatch, "[{name} {case}] {got:?}");
        };

        // No anchor: the first record after the period.
        fresh().await;
        written(&ts, &[t, t + 1_000, t + 2_000, t + 3_000, t + 4_000]).await;
        assert_eq!(period("bare").await.0, 3, "[{name}]");
        // Lengthened to the nearest anchor at or after it.
        anchor_at(&ts, 4, now_ms()).await;
        anchor_at(&ts, 5, now_ms()).await;
        honest(period("nearest").await, 4, "nearest");

        // The clock went back past the start of the period: the record of the
        // nearest anchor is older than its end.
        fresh().await;
        written(&ts, &[t, t + 1_000, t + 3_000, t]).await;
        anchor_at(&ts, 4, now_ms()).await;
        honest(period("kept edge").await, 3, "kept edge");
        written(&ts, &[t + 5_000]).await;
        anchor_at(&ts, 5, now_ms()).await;
        honest(period("next anchor").await, 5, "next anchor");

        // An anchor past the edge was made before the end of the period, so the
        // edge has to reach beyond it.
        fresh().await;
        written(&ts, &[t, t + 1_000, t + 3_000, t]).await;
        anchor_at(&ts, 3, now_ms()).await;
        anchor_at(&ts, 4, t + 1_500).await;
        written(&ts, &[t + 5_000]).await;
        // Without an anchor that far the file cannot be told from a cut one.
        assert_eq!(
            period("uncovered").await,
            (3, Verdict::Mismatch),
            "[{name}]"
        );
        anchor_at(&ts, 5, now_ms()).await;
        honest(period("covered").await, 5, "covered");
        ts.stop().await;
    }
}

/// The record a caller asks to go on from may be gone by then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fetch_after_a_record_that_is_gone_checks_out() {
    for backend in backends() {
        let name = backend.name();
        // Which records are lost, whether retention took the ones before, and
        // the numbers a caller asks to go on from.
        let cases: [(&str, i64, &[&str]); 3] = [
            ("seq IN (3, 4)", 0, &["2", "3", "4", "5"]),
            ("seq = 1", 0, &["0", "1", "2"]),
            ("seq IN (3, 4)", 2, &["1", "2", "3", "4"]),
        ];
        for (lost, expired, asked) in cases {
            let (ts, api) = sealing_server(&backend).await;
            let t = now_ms() - 10_000_000;
            written(
                &ts,
                &[t, t + 1_000, t + 2_000, t + 3_000, t + 4_000, t + 5_000],
            )
            .await;
            confirm(&ts, now_ms()).await;
            if expired > 0 {
                expire_by_hand(&ts, expired).await;
                confirm(&ts, now_ms()).await;
            }
            sql(&ts, format!("DELETE FROM audit_events WHERE {lost}")).await;
            confirm(&ts, now_ms()).await;
            acknowledge(&api).await;
            confirm(&ts, now_ms()).await;
            for after in asked {
                let file = export(&api, &[("after", after)]).await;
                let (anchors, keys) = reader(&ts).await;
                let (verdict, checked) = verified(&file, &anchors, keys);
                assert_eq!(
                    verdict,
                    Verdict::Acknowledged,
                    "[{name}] {lost}, {expired} expired, after {after}: {:?}\n{file}",
                    checked.report.problems
                );
                // Nothing the caller asked for is left out.
                let asked: u64 = after.parse().unwrap();
                assert!(header_of(&file).after.unwrap() <= asked, "[{name}] {file}");
            }
            ts.stop().await;
        }

        // Retention alone: the file starts with what is left.
        let (ts, api) = sealing_server(&backend).await;
        let t = now_ms() - 10_000_000;
        written(&ts, &[t, t + 1_000, t + 2_000, t + 3_000]).await;
        confirm(&ts, now_ms()).await;
        expire_by_hand(&ts, 3).await;
        confirm(&ts, now_ms()).await;
        for after in ["1", "3"] {
            let file = export(&api, &[("after", after)]).await;
            let (anchors, keys) = reader(&ts).await;
            let (verdict, _) = verified(&file, &anchors, keys);
            assert_eq!(verdict, Verdict::Ok, "[{name}] after {after}: {file}");
        }
        ts.stop().await;

        // A record lost and not acknowledged gives no file that passes.
        for (lost, after) in [("seq = 3", "3"), ("seq = 1", "1")] {
            let (ts, api) = sealing_server(&backend).await;
            let t = now_ms() - 10_000_000;
            written(&ts, &[t, t + 1_000, t + 2_000, t + 3_000]).await;
            confirm(&ts, now_ms()).await;
            sql(&ts, format!("DELETE FROM audit_events WHERE {lost}")).await;
            confirm(&ts, now_ms()).await;
            let request = reqwest::Client::new()
                .get(format!("{}{EXPORT}?after={after}", ts.rest_url()))
                .header("cookie", api.cookie());
            let whole = match request.send().await {
                Ok(response) => response.text().await,
                Err(error) => Err(error),
            };
            if let Ok(file) = whole {
                let (anchors, keys) = reader(&ts).await;
                let (verdict, _) = verified(&file, &anchors, keys);
                assert_eq!(verdict, Verdict::Mismatch, "[{name}] {lost}: {file}");
            }
            ts.stop().await;
        }
    }
}

/// A stored body that is not JSON goes into the file as it is, and the file then
/// gives no answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_acknowledged_body_that_is_not_json_gives_no_answer() {
    for backend in backends() {
        let name = backend.name();
        let (ts, api) = sealing_server(&backend).await;
        let t = now_ms() - 10_000_000;
        written(&ts, &[t, t + 1_000, t + 2_000]).await;
        confirm(&ts, now_ms()).await;
        sql(&ts, "UPDATE audit_events SET body = 'x' WHERE seq = 2").await;
        confirm(&ts, now_ms()).await;
        acknowledge(&api).await;
        confirm(&ts, now_ms()).await;
        let file = export(&api, &[]).await;
        let (anchors, keys) = reader(&ts).await;
        let answer = verify_export(file.as_bytes(), anchors, keys);
        assert!(
            matches!(answer, Err(FileError::Malformed { .. })),
            "[{name}] {answer:?}\n{file}"
        );
        ts.stop().await;
    }
}
