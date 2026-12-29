//! What the server says of its audit log and what a reader of an export says of
//! it, against the anchors and with the key of one repository.
//!
//! The two differ by design in five ways, and in no other:
//!
//! 1. The file holds neither the columns of the database nor rows outside its
//!    numbers, and of a body it reads no more than the chain needs: a `columns`
//!    problem, such a row and a body that is no record are seen by the server.
//! 2. An anchor that left the storage without a trace is remembered by the
//!    server alone.
//! 3. A log that ended before the first line of a file is an earlier log to its
//!    reader and another log to the server.
//! 4. The server wants the seals of every repository it knows; a reader holds
//!    one key.
//! 5. A header has no room for every acknowledgement; the database has.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use data_encoding::HEXLOWER;
use lodestore_format::audit::anchor::{Anchor, put_anchor, read_anchors};
use lodestore_format::audit::verify::{
    Gap, Outcome as Verdict, Reason, StoreView, outcome, verify_export,
};
use lodestore_format::audit::{MAX_HEADER, Seal, SealKey, export_line, record_hash};
use lodestore_format::crypto::Key32;
use lodestore_server::audit::{integrity, stores};
use lodestore_server::db::now_ms;
use proptest::prelude::*;
use proptest::sample::Index;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::audit_export::{Line, fresh_log, header_of, read_line, rewritten, sealing_server};
use crate::audit_integrity::{DENIED, NOT_IMPLEMENTED, cloud_repository, rewrite};
use crate::common::audit::{
    DAY, HOUR, at, confirm, event, numbers, period_entry, reset_log, sealed, sql, text, write,
};
use crate::common::{Api, Backend, TestServer};

const OTHER_LOG: [u8; 16] = [9; 16];
const ONES: &str = "1111111111111111111111111111111111111111111111111111111111111111";

#[derive(Debug, PartialEq, Eq)]
struct Said {
    outcome: String,
    reasons: BTreeSet<String>,
    /// The id of each problem and its kind.
    problems: BTreeMap<String, String>,
    confirmed_to: i64,
    acknowledged: BTreeSet<String>,
    /// The logs a reader of a file names as earlier ones.
    earlier: Vec<[u8; 16]>,
}

async fn server_said(ts: &TestServer, api: &Api) -> Said {
    integrity::check(ts.state(), now_ms()).await;
    let response = api.get("/api/v1/audit/integrity").await;
    assert_eq!(response.status(), 200);
    let got: Value = response.json().await.unwrap();
    let text = |value: &Value| value.as_str().unwrap().to_string();
    let list = |name: &str| got[name].as_array().unwrap().clone();
    Said {
        outcome: text(&got["outcome"]),
        reasons: list("reasons").iter().map(text).collect(),
        problems: list("problems")
            .iter()
            .map(|p| (text(&p["id"]), text(&p["kind"])))
            .collect(),
        confirmed_to: got["confirmed_to"].as_i64().unwrap(),
        acknowledged: list("acknowledged")
            .iter()
            .map(|a| text(&a["problem"]))
            .collect(),
        earlier: Vec::new(),
    }
}

/// What a reader takes from one repository: its anchors and its key.
struct Listing {
    view: StoreView,
    k_srv: [u8; 32],
    repo_id: [u8; 16],
}

async fn listing(ts: &TestServer, store: &str, limit: usize) -> Listing {
    let opened = stores::open(ts.state(), store).await.ok().unwrap();
    let (k_srv, repo_id) = (*opened.keys.k_srv(), *opened.keys.repo_id());
    let progress = Default::default();
    let view = match read_anchors(&opened.store, &k_srv, &repo_id, limit, &progress).await {
        Ok(set) => StoreView::from(&set),
        Err(_) => StoreView {
            state: Some(Reason::Unreachable),
            ..StoreView::default()
        },
    };
    Listing {
        view,
        k_srv,
        repo_id,
    }
}

async fn stores_of(ts: &TestServer) -> Vec<String> {
    let listed = stores::list(ts.state()).await.unwrap();
    listed.into_iter().map(|s| s.id).collect()
}

async fn only_store(ts: &TestServer) -> Listing {
    listing(ts, &stores_of(ts).await[0], usize::MAX).await
}

/// What a reader says of `file`; an error where the file gives no answer.
fn file_said(file: &str, listing: &Listing, extra: &[Anchor]) -> Result<Said, String> {
    let mut anchors = listing.view.anchors.clone();
    anchors.extend_from_slice(extra);
    let key = SealKey {
        repo_id: listing.repo_id,
        k_srv: Key32::from(Zeroizing::new(listing.k_srv)),
        since: 0,
    };
    let checked =
        verify_export(file.as_bytes(), anchors, vec![key]).map_err(|why| why.to_string())?;
    let views = std::slice::from_ref(&listing.view);
    let (verdict, reasons) = outcome(&checked.report, views, checked.now(now_ms()));
    let verdict = match verdict {
        Verdict::Ok => "ok",
        Verdict::Acknowledged => "acknowledged",
        Verdict::Unconfirmed => "unconfirmed",
        Verdict::Mismatch => "mismatch",
    };
    let report = checked.report;
    Ok(Said {
        outcome: verdict.to_string(),
        reasons: reasons.iter().map(|r| r.code().to_string()).collect(),
        problems: report
            .problems
            .iter()
            .map(|p| (HEXLOWER.encode(&p.id), p.kind.name().to_string()))
            .collect(),
        confirmed_to: report.confirmed_to,
        acknowledged: report
            .acknowledged
            .iter()
            .map(|a| HEXLOWER.encode(&a.gap.problem))
            .collect(),
        earlier: report.earlier_logs.iter().map(|e| e.log).collect(),
    })
}

/// An export; `None` if the server broke it off, before its headers or after.
async fn export(ts: &TestServer, api: &Api, query: &str) -> Option<String> {
    let url = format!("{}/api/v1/audit/export{query}", ts.rest_url());
    let request = reqwest::Client::new().get(url);
    let response = request.header("cookie", api.cookie()).send().await.ok()?;
    assert_eq!(response.status(), 200, "{query}");
    response.text().await.ok()
}

async fn head(ts: &TestServer) -> i64 {
    *numbers(ts).await.last().unwrap()
}

/// An anchor of the last record, as the hourly pass would leave it.
async fn anchor_the_head(ts: &TestServer) {
    let anchor = anchor_of(ts, head(ts).await, now_ms()).await;
    for store in stores_of(ts).await {
        put(ts, &store, &anchor).await;
    }
}

/// Holds the two answers against each other, but for the differences 1 to 3.
/// `erased` are anchors the storage lost and the server still remembers.
fn same(
    mut server: Said,
    file: &str,
    listing: &Listing,
    erased: &[Anchor],
    case: &str,
) -> Result<(), TestCaseError> {
    let mut read = match file_said(file, listing, &[]) {
        Ok(read) => read,
        // A file that gives no answer is never taken for a good one.
        Err(why) => {
            prop_assert_eq!(&server.outcome, "mismatch", "{}: {}", case, why);
            return Ok(());
        }
    };
    let found = server.problems.len();
    // 1
    server.problems.retain(|_, kind| kind != "columns");
    // 2
    if !erased.is_empty() {
        server
            .problems
            .retain(|id, kind| kind != "anchor_gone" || read.problems.contains_key(id));
    }
    let differs = |server: &Said, read: &Said| {
        !server.problems.keys().eq(read.problems.keys()) || server.confirmed_to != read.confirmed_to
    };
    if !erased.is_empty() && differs(&server, &read) {
        read = file_said(file, listing, erased).map_err(TestCaseError::fail)?;
    }
    // 3
    server.problems.retain(|id, kind| {
        kind != "other_log" || read.problems.contains_key(id) || !read.earlier.contains(&OTHER_LOG)
    });
    prop_assert_eq!(&server.problems, &read.problems, "{}", case);
    prop_assert_eq!(&server.acknowledged, &read.acknowledged, "{}", case);
    prop_assert_eq!(server.confirmed_to, read.confirmed_to, "{}", case);
    if server.problems.len() < found && server.problems.is_empty() {
        prop_assert_ne!(&read.outcome, "mismatch", "{}", case);
    } else {
        prop_assert_eq!(&server.outcome, &read.outcome, "{}", case);
        prop_assert_eq!(&server.reasons, &read.reasons, "{}", case);
    }
    Ok(())
}

/// Exports, checks on the server and compares. Returns what the server said.
async fn agree(
    ts: &TestServer,
    api: &Api,
    erased: &[Anchor],
    case: &str,
) -> Result<String, TestCaseError> {
    let file = export(ts, api, "").await;
    let server = server_said(ts, api).await;
    let said = server.outcome.clone();
    match file {
        // The server gives no file over numbers that are missing, and says
        // itself that the log does not match.
        None => {
            let rows = numbers(ts).await;
            let whole = rows.windows(2).all(|pair| pair[1] == pair[0] + 1);
            prop_assert!(!whole && said == "mismatch", "{}: {:?}", case, server);
        }
        Some(file) => same(server, &file, &only_store(ts).await, erased, case)?,
    }
    Ok(said)
}

/// Acknowledges every problem the server names, if it names any.
async fn acknowledge(ts: &TestServer, api: &Api) {
    let server = server_said(ts, api).await;
    let ids: Vec<&String> = server.problems.keys().collect();
    if ids.is_empty() {
        return;
    }
    let body = json!({ "problems": ids, "reason": "restored by hand" });
    let response = api.post("/api/v1/audit/integrity/acknowledge", &body).await;
    let status = response.status();
    assert_eq!(status, 200, "{}", response.text().await.unwrap());
}

async fn log_of(ts: &TestServer) -> [u8; 16] {
    let log: String = sqlx::query_scalar("SELECT log_id FROM audit_head")
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap();
    let bytes = HEXLOWER.decode(log.as_bytes()).unwrap();
    bytes.try_into().unwrap()
}

async fn anchor_of(ts: &TestServer, seq: i64, created: i64) -> Anchor {
    let hash = HEXLOWER.decode(text(ts, "hash", seq).await.as_bytes());
    Anchor {
        log: log_of(ts).await,
        seq,
        created,
        hash: hash.unwrap().try_into().unwrap(),
    }
}

async fn put(ts: &TestServer, store: &str, anchor: &Anchor) {
    let opened = stores::open(ts.state(), store).await.ok().unwrap();
    let (k_srv, repo_id) = (opened.keys.k_srv(), opened.keys.repo_id());
    put_anchor(&opened.store, k_srv, repo_id, anchor)
        .await
        .unwrap();
}

/// The files of the anchors in the folder of `main`.
fn anchor_files(ts: &TestServer) -> BTreeSet<PathBuf> {
    let locks = ts.local_repo_root("main").join("locks");
    let entries = std::fs::read_dir(locks).into_iter().flatten();
    entries
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.to_string_lossy().contains("audit-v1-"))
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Edit {
    Row,
    Tail,
    Rewrite,
    Head,
    Log,
    Body,
    FieldName,
    HashColumn,
    Actor,
    At,
    Erase,
}

const EDITS: [Edit; 11] = [
    Edit::Row,
    Edit::Tail,
    Edit::Rewrite,
    Edit::Head,
    Edit::Log,
    Edit::Body,
    Edit::FieldName,
    Edit::HashColumn,
    Edit::Actor,
    Edit::At,
    Edit::Erase,
];

#[derive(Debug, Clone)]
struct History {
    records: usize,
    /// Which records have an anchor, by bit.
    anchors: u16,
    other_log: Option<bool>,
    edits: Vec<(Edit, Index)>,
    second_after: bool,
}

fn history() -> impl Strategy<Value = History> {
    let anchors = prop_oneof![1 => Just(0_u16), 5 => any::<u16>()];
    let edit = (proptest::sample::select(EDITS.to_vec()), any::<Index>());
    (
        4..9_usize,
        anchors,
        proptest::option::of(any::<bool>()),
        proptest::collection::vec(edit, 0..=2),
        any::<bool>(),
    )
        .prop_map(
            |(records, anchors, other_log, edits, second_after)| History {
                records,
                anchors,
                other_log,
                edits,
                second_after,
            },
        )
}

/// The anchors put into the folder of `main` and where each one is.
type Put = Vec<(Anchor, PathBuf)>;

/// Makes `edit`, if the log still has something it can be made on.
async fn apply(
    ts: &TestServer,
    edit: Edit,
    at: Index,
    put: &mut Put,
    erased: &mut Vec<Anchor>,
) -> bool {
    let rows = numbers(ts).await;
    let mut plain = Vec::new();
    for &seq in &rows {
        if text(ts, "body", seq).await.contains("\"user.create\"") {
            plain.push(seq);
        }
    }
    let any = (!rows.is_empty()).then(|| *at.get(&rows));
    let plain = (!plain.is_empty()).then(|| *at.get(&plain));
    let row = |column: &str, value: &str, seq: i64| {
        format!("UPDATE audit_events SET {column} = {value} WHERE seq = {seq}")
    };
    let statement = match (edit, any, plain) {
        (Edit::Row, Some(seq), _) => format!("DELETE FROM audit_events WHERE seq = {seq}"),
        (Edit::Tail, Some(seq), _) => {
            sql(ts, format!("DELETE FROM audit_events WHERE seq > {seq}")).await;
            format!(
                "UPDATE audit_head SET seq = {seq}, \
                 hash = (SELECT hash FROM audit_events WHERE seq = {seq})"
            )
        }
        (Edit::Rewrite, _, Some(seq)) => {
            rewrite(ts, seq).await;
            return true;
        }
        (Edit::Head, ..) => format!("UPDATE audit_head SET hash = '{ONES}'"),
        (Edit::Log, ..) => format!(
            "UPDATE audit_head SET log_id = '{}'",
            HEXLOWER.encode(&[2; 16])
        ),
        (Edit::Body, _, Some(seq)) => {
            let value = "REPLACE(body, 'user.create', 'user.delete')";
            row("body", value, seq)
        }
        (Edit::FieldName, Some(seq), _) => {
            let value = "REPLACE(body, '\"kind\":', '\"kinx\":')";
            row("body", value, seq)
        }
        (Edit::HashColumn, Some(seq), _) => row("hash", &format!("'{ONES}'"), seq),
        (Edit::Actor, Some(seq), _) => row("actor_name", "'x'", seq),
        (Edit::At, Some(seq), _) => row("at", "at + 1", seq),
        // The latest anchor, which the server remembers, without a trace.
        (Edit::Erase, ..) => {
            let Some((anchor, path)) = put.pop() else {
                return false;
            };
            std::fs::remove_file(path).unwrap();
            erased.push(anchor);
            return true;
        }
        _ => return false,
    };
    sql(ts, statement).await;
    true
}

#[derive(Default)]
struct Seen {
    edits: BTreeMap<Edit, u32>,
    /// Files that end before the acknowledgement.
    short: u32,
    outcomes: BTreeMap<String, u32>,
}

impl Seen {
    fn outcome(&mut self, said: String) {
        *self.outcomes.entry(said).or_default() += 1;
    }
}

async fn one_history(
    ts: &TestServer,
    api: &Api,
    log: &str,
    case: History,
    seen: &RefCell<Seen>,
) -> Result<(), TestCaseError> {
    sql(ts, format!("UPDATE audit_head SET log_id = '{log}'")).await;
    fresh_log(ts).await;
    integrity::check(ts.state(), now_ms()).await;
    let t = now_ms() - 10_000_000;
    sealed(ts, period_entry(90)).await;
    for n in 1..case.records {
        write(ts, event(t + n as i64 * 1_000, "user.create")).await;
    }
    let store = stores_of(ts).await.remove(0);
    let mut anchors: Put = Vec::new();
    for seq in 1..=case.records as i64 {
        if case.anchors & (1 << seq) == 0 {
            continue;
        }
        let before = anchor_files(ts);
        let anchor = anchor_of(ts, seq, now_ms()).await;
        put(ts, &store, &anchor).await;
        let path = anchor_files(ts).difference(&before).next().cloned();
        anchors.push((anchor, path.unwrap()));
    }
    if let Some(later) = case.other_log {
        let created = if later { now_ms() } else { t - DAY };
        let other = Anchor {
            log: OTHER_LOG,
            seq: 3,
            created,
            hash: [1; 32],
        };
        put(ts, &store, &other).await;
    }

    let mut erased = Vec::new();
    let shown = format!("{case:?}");
    let compare = async |erased: &[Anchor], step: &str| -> Result<(), TestCaseError> {
        let said = agree(ts, api, erased, &format!("{step} of {shown}")).await?;
        seen.borrow_mut().outcome(said);
        Ok(())
    };
    let mut edits = case.edits.iter();
    let mut make = async |erased: &mut Vec<Anchor>| {
        let Some(&(edit, at)) = edits.next() else {
            return false;
        };
        if apply(ts, edit, at, &mut anchors, erased).await {
            *seen.borrow_mut().edits.entry(edit).or_default() += 1;
        }
        true
    };
    compare(&erased, "honest").await?;
    if make(&mut erased).await {
        compare(&erased, "first edit").await?;
    }
    if !case.second_after && make(&mut erased).await {
        compare(&erased, "second edit").await?;
    }
    acknowledge(ts, api).await;
    compare(&erased, "acknowledged").await?;
    // A file that ends before the acknowledgement carries it in its header.
    let server = server_said(ts, api).await;
    let query = format!("?to={}", t + 600_000);
    if server.outcome == "acknowledged"
        && let Some(file) = export(ts, api, &query).await
    {
        let read = file_said(&file, &only_store(ts).await, &[]).map_err(TestCaseError::fail)?;
        prop_assert_ne!(&read.outcome, "mismatch", "{}: {:?}", shown, read);
        prop_assert_eq!(&read.acknowledged, &server.acknowledged, "{}", shown);
        seen.borrow_mut().short += 1;
    }
    if make(&mut erased).await {
        compare(&erased, "edit after").await?;
    }
    Ok(())
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
}

/// The same histories on every run, so the counts below hold.
fn runner(cases: u32) -> TestRunner {
    let config = Config {
        cases,
        failure_persistence: None,
        ..Config::default()
    };
    TestRunner::new_with_rng(config, TestRng::deterministic_rng(RngAlgorithm::ChaCha))
}

#[test]
fn server_and_file_agree() {
    let runtime = runtime();
    let (ts, api) = runtime.block_on(sealing_server(&Backend::Sqlite));
    let log = runtime.block_on(async { HEXLOWER.encode(&log_of(&ts).await) });
    let seen = RefCell::new(Seen::default());
    runner(128)
        .run(&history(), |case| {
            runtime.block_on(one_history(&ts, &api, &log, case, &seen))
        })
        .unwrap();
    let seen = seen.into_inner();
    for edit in EDITS {
        assert!(
            seen.edits.get(&edit) >= Some(&5),
            "{edit:?}: {:?}",
            seen.edits
        );
    }
    assert!(seen.short >= 5, "{}", seen.short);
    for said in ["ok", "acknowledged", "unconfirmed", "mismatch"] {
        assert!(
            seen.outcomes.get(said) >= Some(&5),
            "{said}: {:?}",
            seen.outcomes
        );
    }
    runtime.block_on(ts.stop());
}

/// A log of `records` records in `main` with an anchor of the last one, which
/// the server has checked.
async fn anchored(records: i64) -> (TestServer, Api, String) {
    let (ts, api) = sealing_server(&Backend::Sqlite).await;
    let t = now_ms() - 10_000_000;
    for n in 0..records {
        write(&ts, event(t + n * 1_000, "user.create")).await;
    }
    let store = stores_of(&ts).await.remove(0);
    let anchor = anchor_of(&ts, records, now_ms()).await;
    put(&ts, &store, &anchor).await;
    integrity::check(ts.state(), now_ms()).await;
    (ts, api, store)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_the_file_cannot_hold_is_a_named_difference() {
    let copy = "INSERT INTO audit_events SELECT {AT}, hash, body, seals, at, kind, of_seq, \
                actor_kind, actor_id, actor_name, owner_id, address, action, object_kind, \
                object_id, object_name, outcome, outcome_seq, follow_kind, follow_id, count, \
                search FROM audit_events WHERE seq = 4";
    for case in ["a row below", "a row beyond", "a body that is no record"] {
        let (ts, api, _) = anchored(4).await;
        match case {
            "a row below" => sql(&ts, copy.replace("{AT}", "-5")).await,
            // Chained on correctly, far past the head.
            "a row beyond" => add_row(&ts, copy, 1004, false).await,
            // The fields every record has and no others.
            _ => {
                add_row(&ts, copy, 5, true).await;
                let hash = text(&ts, "hash", 5).await;
                sql(
                    &ts,
                    format!("UPDATE audit_head SET seq = 5, hash = '{hash}'"),
                )
                .await;
            }
        }
        let server = server_said(&ts, &api).await;
        assert_eq!(server.outcome, "mismatch", "[{case}]");
        assert!(!server.problems.is_empty(), "[{case}]");
        let file = export(&ts, &api, "").await.unwrap();
        let read = file_said(&file, &only_store(&ts).await, &[]).unwrap();
        for id in server.problems.keys() {
            assert!(!read.problems.contains_key(id), "[{case}] {read:?}");
        }

        acknowledge(&ts, &api).await;
        anchor_the_head(&ts).await;
        let server = server_said(&ts, &api).await;
        let file = export(&ts, &api, "").await.unwrap();
        let read = file_said(&file, &only_store(&ts).await, &[]).unwrap();
        assert_eq!(server.outcome, "acknowledged", "[{case}] {server:?}");
        assert_eq!(read.outcome, "acknowledged", "[{case}] {read:?}");
        ts.stop().await;
    }

    // A row whose body says another number than the row: acknowledged, it stays
    // in the file, which then gives no answer rather than a good one.
    let (ts, api, _) = anchored(4).await;
    sql(&ts, copy.replace("{AT}", "1004")).await;
    acknowledge(&ts, &api).await;
    anchor_the_head(&ts).await;
    assert_eq!(server_said(&ts, &api).await.outcome, "acknowledged");
    let file = export(&ts, &api, "").await.unwrap();
    let why = file_said(&file, &only_store(&ts).await, &[]).unwrap_err();
    assert!(why.starts_with("the file is damaged"), "{why}");
    ts.stop().await;
}

/// Adds row `seq` after record 4: its columns those of record 4, its body
/// chained on, with no more than the fields every record has if `bare`.
async fn add_row(ts: &TestServer, copy: &str, seq: i64, bare: bool) {
    let last: Value = serde_json::from_str(&text(ts, "body", 4).await).unwrap();
    let mut added = last.clone();
    if bare {
        added = json!({ "v": last["v"], "log": last["log"], "at": last["at"] });
    }
    added["seq"] = seq.into();
    added["prev"] = text(ts, "hash", 4).await.into();
    let added = added.to_string();
    let hash = HEXLOWER.encode(&lodestore_format::audit::record_hash(added.as_bytes()));
    sql(ts, copy.replace("{AT}", &seq.to_string())).await;
    sql(
        ts,
        format!("UPDATE audit_events SET body = '{added}', hash = '{hash}' WHERE seq = {seq}"),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_export_over_missing_numbers_waits_for_the_acknowledgement() {
    let (ts, api, _) = anchored(4).await;
    sql(&ts, "DELETE FROM audit_events WHERE seq = 2").await;
    assert_eq!(export(&ts, &api, "").await, None);
    let server = server_said(&ts, &api).await;
    assert!(server.problems.values().any(|kind| kind == "missing"));
    acknowledge(&ts, &api).await;
    anchor_the_head(&ts).await;
    let file = export(&ts, &api, "").await.unwrap();
    let server = server_said(&ts, &api).await;
    let read = file_said(&file, &only_store(&ts).await, &[]).unwrap();
    assert_eq!(server.outcome, "acknowledged", "{server:?}");
    assert_eq!(read.outcome, "acknowledged", "{read:?}");
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_remembered_point_is_a_named_difference() {
    let (ts, api) = sealing_server(&Backend::Sqlite).await;
    let t = now_ms() - 10_000_000;
    let records = async |from: i64, count: i64| {
        for n in from..from + count {
            write(&ts, event(t + n * 1_000, "user.create")).await;
        }
    };
    records(0, 4).await;
    let before = anchor_files(&ts);
    confirm(&ts, now_ms()).await;
    let latest: Vec<PathBuf> = anchor_files(&ts).difference(&before).cloned().collect();
    assert_eq!(latest.len(), 1);
    std::fs::remove_file(&latest[0]).unwrap();
    rewrite(&ts, 4).await;
    integrity::check(ts.state(), now_ms()).await;
    records(4, 1).await;
    // Hourly passes: the next anchor comes once a check has seen the last one gone.
    for hours in [2, 4] {
        let later = now_ms() + hours * HOUR;
        at(&ts, later);
        confirm(&ts, later).await;
    }
    at(&ts, now_ms());

    let server = server_said(&ts, &api).await;
    let file = export(&ts, &api, "").await.unwrap();
    let read = file_said(&file, &only_store(&ts).await, &[]).unwrap();
    assert_eq!(server.outcome, "mismatch", "{server:?}");
    assert_eq!(read.outcome, "ok", "{read:?}");
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropped_acknowledgements_are_a_named_difference() {
    let (ts, api, _) = anchored(5).await;
    let t = now_ms() - 10_000_000;
    sql(&ts, "DELETE FROM audit_events WHERE seq = 2").await;
    acknowledge(&ts, &api).await;
    let first = server_said(&ts, &api).await.acknowledged;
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
    // A file of the records before these.
    write(&ts, event(t + 60_000, "user.create")).await;
    anchor_the_head(&ts).await;
    let server = server_said(&ts, &api).await;
    let file = export(&ts, &api, &format!("?to={}", t + 3_000))
        .await
        .unwrap();
    assert!(file.lines().next().unwrap().len() <= MAX_HEADER);
    let taken = header_of(&file).service;
    assert!((1..50).contains(&taken.len()), "{}", taken.len());
    for line in &taken {
        assert!(line.contains("filler"), "an old one was kept: {line}");
    }
    let read = file_said(&file, &only_store(&ts).await, &[]).unwrap();
    assert_eq!(server.outcome, "acknowledged", "{server:?}");
    assert!(server.acknowledged.is_superset(&first));
    assert_eq!(read.outcome, "mismatch", "{read:?}");
    ts.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_missing_seal_is_a_named_difference() {
    // Whether the second repository is there when the gap is acknowledged.
    for together in [true, false] {
        let (ts, api) = sealing_server(&Backend::Sqlite).await;
        if together {
            ts.create_local_repository("second").await;
            reset_log(&ts).await;
        }
        let t = now_ms() - 10_000_000;
        for n in 0..5 {
            write(&ts, event(t + n * 1_000, "user.create")).await;
        }
        confirm(&ts, now_ms()).await;
        // Changed rather than deleted: the server still exports it afterwards.
        rewrite(&ts, 3).await;
        integrity::check(ts.state(), now_ms()).await;
        acknowledge(&ts, &api).await;
        if !together {
            ts.create_local_repository("second").await;
            write(&ts, event(t + 60_000, "user.create")).await;
        }
        confirm(&ts, now_ms()).await;
        anchor_the_head(&ts).await;
        confirm(&ts, now_ms()).await;

        let ids = stores_of(&ts).await;
        assert_eq!(ids.len(), 2);
        let both = async |ts: &TestServer| {
            let file = export(ts, &api, "").await.unwrap();
            let server = server_said(ts, &api).await;
            let mut read = Vec::new();
            for id in &ids {
                let listing = listing(ts, id, usize::MAX).await;
                let said = file_said(&file, &listing, &[]).unwrap();
                read.push((listing.repo_id, said));
            }
            (server, read)
        };
        let (server, read) = both(&ts).await;
        assert_eq!(server.outcome, "acknowledged", "[{together}] {server:?}");
        for (_, said) in &read {
            assert_eq!(said.outcome, "acknowledged", "[{together}] {said:?}");
        }

        // One that came later owes no seal to what was there before it.
        if !together {
            ts.stop().await;
            continue;
        }
        // The acknowledgement keeps the seal of one repository only.
        let row: i64 = sqlx::query_scalar(
            "SELECT seq FROM audit_events WHERE action = 'audit.acknowledge_gap'",
        )
        .fetch_one(&ts.state().db.pool)
        .await
        .unwrap();
        let mut seals: Vec<Seal> = serde_json::from_str(&text(&ts, "seals", row).await).unwrap();
        assert_eq!(seals.len(), 2, "[{together}]");
        let kept = seals.remove(0);
        let left = serde_json::to_string(std::slice::from_ref(&kept)).unwrap();
        sql(
            &ts,
            format!("UPDATE audit_events SET seals = '{left}' WHERE seq = {row}"),
        )
        .await;
        let (server, read) = both(&ts).await;
        assert_eq!(server.outcome, "mismatch", "[{together}] {server:?}");
        for (repo, said) in &read {
            let holds = HEXLOWER.encode(repo) == kept.repo;
            let expected = if holds { "acknowledged" } else { "mismatch" };
            assert_eq!(said.outcome, expected, "[{holds}] {said:?}");
        }
        ts.stop().await;
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum State {
    Confirms,
    NoAnchors,
    Unreachable,
    Denied,
    NotImplemented,
    Crowded,
    EarlierLog,
    AdjacentLog,
    LaterLog,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stores_agree() {
    use State::*;
    for state in [
        Confirms,
        NoAnchors,
        Unreachable,
        Denied,
        NotImplemented,
        Crowded,
        EarlierLog,
        AdjacentLog,
        LaterLog,
    ] {
        let minio = lodestore_testkit::minio::MinioServer::start().await;
        minio.create_bucket("audit").await;
        let plan = lodestore_testkit::fault_proxy::FaultPlan::none();
        let proxy = lodestore_testkit::fault_proxy::FaultProxy::start(minio.endpoint(), plan).await;
        let ts = TestServer::start_with(&Backend::Sqlite, |c| c.schedule_tick_secs = 0).await;
        let api = ts.api().await;
        let cloud = cloud_repository(&ts, &minio, &proxy.endpoint()).await;
        reset_log(&ts).await;
        let limit = if state == Crowded {
            ts.state()
                .audit
                .hooks
                .name_limit
                .store(1, std::sync::atomic::Ordering::SeqCst);
            1
        } else {
            usize::MAX
        };
        match state {
            Unreachable => proxy.answer_query("GET", "list-type", 403, DENIED),
            Denied => proxy.answer_query("GET", "versions", 403, DENIED),
            NotImplemented => proxy.answer_query("GET", "versions", 501, NOT_IMPLEMENTED),
            _ => {}
        }
        let t = now_ms() - 10_000_000;
        for n in 0..2 {
            write(&ts, event(t + n * 1_000, "user.create")).await;
        }
        // A log is earlier only to a file that starts after its first record.
        let query = match state {
            EarlierLog | AdjacentLog | LaterLog => "?after=2",
            _ => "",
        };
        // The log grows: five histories of the same repository.
        for round in 1..6_i64 {
            for n in 0..2 + round % 3 {
                let at = t + (round * 10 + n) * 1_000;
                write(&ts, event(at, "user.create")).await;
            }
            let end = head(&ts).await;
            if state != NoAnchors {
                for seq in [end - 1, end] {
                    put(&ts, &cloud, &anchor_of(&ts, seq, now_ms()).await).await;
                }
            }
            let other = match state {
                EarlierLog => Some(t - DAY),
                AdjacentLog => Some(t + 1_500),
                LaterLog => Some(now_ms() + 1_000),
                _ => None,
            };
            if let Some(created) = other {
                let other = Anchor {
                    log: OTHER_LOG,
                    seq: round,
                    created,
                    hash: [1; 32],
                };
                put(&ts, &cloud, &other).await;
            }
            let file = export(&ts, &api, query).await.unwrap();
            let server = server_said(&ts, &api).await;
            let listing = listing(&ts, &cloud, limit).await;
            let read = file_said(&file, &listing, &[]).unwrap();
            let case = format!("{state:?} {round}: {server:?} {read:?}");
            if matches!(state, NoAnchors | Unreachable | Denied | Crowded) {
                assert_ne!(read.outcome, "ok", "{case}");
            } else if matches!(state, Confirms | NotImplemented | EarlierLog) {
                assert_eq!(read.outcome, "ok", "{case}");
            }
            same(server, &file, &listing, &[], &case).unwrap();
        }
        ts.stop().await;
    }
}

#[derive(Debug, Clone)]
struct Period {
    /// The time of each record, in seconds: the clock goes back too.
    times: Vec<i64>,
    anchors: u16,
    from: i64,
    length: i64,
    cut: Index,
    edit: Index,
}

fn period() -> impl Strategy<Value = Period> {
    let steps = proptest::collection::vec(prop_oneof![4 => 1..4_i64, 1 => -5..0_i64], 4..10);
    (
        steps,
        any::<u16>(),
        0..12_i64,
        1..10_i64,
        any::<Index>(),
        any::<Index>(),
    )
        .prop_map(|(steps, anchors, from, length, cut, edit)| Period {
            times: steps
                .iter()
                .scan(5, |at, step| {
                    *at += step;
                    Some(*at)
                })
                .collect(),
            anchors,
            from,
            length,
            cut,
            edit,
        })
}

#[derive(Default)]
struct Cuts {
    left: u32,
    right: u32,
    edits: u32,
}

async fn one_period(
    ts: &TestServer,
    api: &Api,
    case: Period,
    seen: &RefCell<Cuts>,
) -> Result<(), TestCaseError> {
    fresh_log(ts).await;
    integrity::check(ts.state(), now_ms()).await;
    let t = now_ms() - 10_000_000;
    for at in &case.times {
        write(ts, event(t + at * 1_000, "user.create")).await;
    }
    let store = stores_of(ts).await.remove(0);
    let mut latest = 0;
    for (n, at) in case.times.iter().enumerate() {
        latest = latest.max(*at);
        if case.anchors & (1 << n) != 0 {
            let anchor = anchor_of(ts, n as i64 + 1, t + latest * 1_000 + 1).await;
            put(ts, &store, &anchor).await;
        }
    }
    let records = case.times.len() as i64;
    // Something happens after the period, and its anchor covers the end.
    write(ts, event(now_ms() - 5_000, "user.create")).await;
    let anchor = anchor_of(ts, records + 1, now_ms()).await;
    put(ts, &store, &anchor).await;
    integrity::check(ts.state(), now_ms()).await;

    let from = t + case.from * 1_000 + 500;
    let to = from + case.length * 1_000;
    let query = format!("?from={from}&to={to}");
    let file = export(ts, api, &query).await.unwrap();
    let shown = format!("{case:?}\n{file}");
    let listing = only_store(ts).await;
    let read = file_said(&file, &listing, &[]);
    prop_assert!(
        matches!(&read, Ok(read) if read.outcome == "ok"),
        "{:?} {}",
        read,
        shown
    );

    let header = header_of(&file);
    let lines: Vec<Line> = file
        .lines()
        .skip(1)
        .map(|l| read_line(l).unwrap())
        .collect();
    let inside = |line: &Line| line.at >= from && line.at < to;
    // Cut from either edge, the header made to agree.
    let n = 1 + case.cut.index(lines.len().max(2) - 1);
    for (left, cut) in [(true, &lines[n..]), (false, &lines[..lines.len() - n])] {
        let gone = if left {
            &lines[..n]
        } else {
            &lines[lines.len() - n..]
        };
        // The limit of finding an edge by time: a file cut right before a
        // record whose clock had jumped before the start of the period, or
        // right after one that had jumped past its end, is accepted.
        let edge = if left { cut.first() } else { cut.last() };
        let jumped = edge.is_none_or(|edge| if left { edge.at < from } else { edge.at >= to });
        if jumped || !gone.iter().any(inside) {
            continue;
        }
        let mut seen = seen.borrow_mut();
        *if left {
            &mut seen.left
        } else {
            &mut seen.right
        } += 1;
        let read = file_said(&rewritten(&header, cut), &listing, &[]);
        prop_assert!(
            !matches!(&read, Ok(read) if read.outcome == "ok"),
            "left {} n {}: {}",
            left,
            n,
            shown
        );
    }

    let found: Vec<u64> = lines.iter().filter(|l| inside(l)).map(|l| l.seq).collect();
    // The records after these are not of the history.
    let found: Vec<u64> = found.into_iter().filter(|&s| s <= records as u64).collect();
    if found.is_empty() {
        return Ok(());
    }
    seen.borrow_mut().edits += 1;
    let seq = *case.edit.get(&found);
    sql(
        ts,
        format!(
            "UPDATE audit_events SET body = REPLACE(body, 'user.create', 'user.delete') \
             WHERE seq = {seq}"
        ),
    )
    .await;
    let file = export(ts, api, &query).await.unwrap();
    let server = server_said(ts, api).await;
    let read = file_said(&file, &listing, &[]);
    prop_assert_eq!(&server.outcome, "mismatch", "{}", shown);
    prop_assert!(
        !matches!(&read, Ok(read) if read.outcome != "mismatch"),
        "{:?} {}",
        read,
        shown
    );
    Ok(())
}

#[test]
fn a_period_file_agrees() {
    let runtime = runtime();
    let (ts, api) = runtime.block_on(sealing_server(&Backend::Sqlite));
    let seen = RefCell::new(Cuts::default());
    runner(96)
        .run(&period(), |case| {
            runtime.block_on(one_period(&ts, &api, case, &seen))
        })
        .unwrap();
    let seen = seen.into_inner();
    assert!(seen.left >= 5 && seen.right >= 5 && seen.edits >= 5);
    runtime.block_on(ts.stop());
}

#[derive(Debug, Clone)]
struct Forgery {
    records: usize,
    /// Which records have an anchor, by bit; the last one always has.
    anchors: u16,
    acknowledged: bool,
    after: Option<Index>,
    end: Index,
    from: Index,
}

fn forgery() -> impl Strategy<Value = Forgery> {
    (
        3..9_usize,
        any::<u16>(),
        any::<bool>(),
        proptest::option::of(any::<Index>()),
        any::<Index>(),
        any::<Index>(),
    )
        .prop_map(
            |(records, anchors, acknowledged, after, end, from)| Forgery {
                records,
                anchors,
                acknowledged,
                after,
                end,
                from,
            },
        )
}

/// `lines` with the one at `from` changed and all after it made to follow.
fn forged(lines: &[Line], from: usize) -> Vec<Line> {
    let mut before: Option<(&str, String)> = None;
    let mut out = Vec::new();
    for (n, line) in lines.iter().enumerate() {
        if n < from {
            out.push(read_line(&line.text).unwrap());
            continue;
        }
        let body = match &before {
            Some((was, is)) => line.body.replace(was, is),
            None => line.body.replace("\"user.create\"", "\"user.delete\""),
        };
        let hash = HEXLOWER.encode(&record_hash(body.as_bytes()));
        out.push(read_line(&export_line(&hash, &[], &body)).unwrap());
        before = Some((&line.hash, hash));
    }
    out
}

async fn one_forgery(
    ts: &TestServer,
    api: &Api,
    case: Forgery,
    seen: &RefCell<BTreeMap<String, u32>>,
) -> Result<(), TestCaseError> {
    fresh_log(ts).await;
    integrity::check(ts.state(), now_ms()).await;
    let t = now_ms() - 10_000_000;
    if case.acknowledged {
        let gap = Gap {
            kind: "changed".into(),
            reason: "an earlier one".into(),
            breaks: vec![[1; 16]],
            ..Gap::default()
        };
        let mut entry = event(t - 1_000, "audit.acknowledge_gap");
        entry.details = gap.details();
        sealed(ts, entry).await;
    }
    for n in 0..case.records as i64 {
        write(ts, event(t + n * 1_000, "user.create")).await;
    }
    let store = stores_of(ts).await.remove(0);
    let last = head(ts).await;
    for seq in 1..=last {
        if seq == last || case.anchors & (1 << seq) != 0 {
            put(ts, &store, &anchor_of(ts, seq, now_ms()).await).await;
        }
    }

    let first_plain = 1 + usize::from(case.acknowledged);
    let query = case.after.map_or(String::new(), |after| {
        format!("?after={}", first_plain + after.index(case.records))
    });
    let file = export(ts, api, &query).await.unwrap();
    let shown = format!("{case:?}\n{file}");
    let listing = only_store(ts).await;
    let honest = file_said(&file, &listing, &[]).map_err(TestCaseError::fail)?;
    prop_assert!(
        ["ok", "acknowledged"].contains(&honest.outcome.as_str()),
        "{:?} {}",
        honest,
        shown
    );

    // Up to any record of the history, the end made up from any one on.
    let lines: Vec<Line> = file
        .lines()
        .skip(1)
        .map(|l| read_line(l).unwrap())
        .filter(|l| l.seq <= last as u64)
        .collect();
    let plain: Vec<usize> = (0..lines.len())
        .filter(|&n| lines[n].body.contains("\"user.create\""))
        .collect();
    let end = case.end.index(plain.len());
    let from = plain[case.from.index(end + 1)];
    let kept = forged(&lines[..=plain[end]], from);
    let mut header = header_of(&file);
    let through = kept.last().unwrap();
    let file = match header.after {
        None => {
            header.to = Some(through.at);
            rewritten(&header, &kept)
        }
        Some(after) => {
            header.through = through.seq;
            let some = after + 1 < through.seq;
            header.first = some.then_some(after + 1);
            header.last = some.then_some(through.seq - 1);
            let lines: Vec<&str> = kept.iter().map(|l| l.text.as_str()).collect();
            format!("{}\n{}\n", header.line().unwrap(), lines.join("\n"))
        }
    };
    let read = file_said(&file, &listing, &[]).map_err(TestCaseError::fail)?;
    prop_assert!(
        ["unconfirmed", "mismatch"].contains(&read.outcome.as_str()),
        "{:?} {}\n{}",
        read,
        shown,
        file
    );
    *seen.borrow_mut().entry(read.outcome).or_default() += 1;
    Ok(())
}

#[test]
fn a_file_with_a_forged_end_is_never_confirmed() {
    let runtime = runtime();
    let (ts, api) = runtime.block_on(sealing_server(&Backend::Sqlite));
    let seen = RefCell::new(BTreeMap::new());
    runner(96)
        .run(&forgery(), |case| {
            runtime.block_on(one_forgery(&ts, &api, case, &seen))
        })
        .unwrap();
    let seen = seen.into_inner();
    for said in ["unconfirmed", "mismatch"] {
        assert!(seen.get(said) >= Some(&5), "{said}: {seen:?}");
    }
    runtime.block_on(ts.stop());
}
