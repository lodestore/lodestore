//! The check of an audit log against its anchors: honest logs pass, anything
//! changed below the last anchor is found, and nothing unconfirmed is called
//! sound.
//!
//! The expected answers come from what the test did to its own log, never from
//! the verifier.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{BufReader, Cursor, Read};

use data_encoding::HEXLOWER;
use lodestore_format::audit::anchor::{Anchor, AnchorSet, stays};
use lodestore_format::audit::verify::{
    Acknowledgement, Checked, FileError, Gap, Outcome, Problem, ProblemKind, Reason, Report,
    StoreView, Verifier, break_id, outcome, problem_id, unsealed_id, verify_export,
};
use lodestore_format::audit::{
    ACKNOWLEDGE_GAP, CHANGE_RETENTION, Detail, EXPIRED, ExportHeader, GENESIS, Outcome as Done,
    Record, RecordKind, Seal, SealKey, export_line, is_sealed, record_hash, seal,
};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::audit_anchor::{LOG, committed};

const HOUR: i64 = 60 * 60 * 1000;
const START: i64 = 1_700_000_000_000;

fn key(n: u8, since: i64) -> SealKey {
    SealKey {
        repo_id: [n; 16],
        k_srv: Zeroizing::new([n.wrapping_add(100); 32]),
        since,
    }
}

fn sealed_by(keys: &[SealKey], hash: &[u8; 32]) -> Vec<Seal> {
    keys.iter()
        .map(|k| seal(&k.k_srv, &k.repo_id, hash))
        .collect()
}

#[derive(Clone)]
struct Row {
    seq: i64,
    hash: String,
    body: String,
    seals: Vec<Seal>,
}

impl Row {
    fn digest(&self) -> [u8; 32] {
        record_hash(self.body.as_bytes())
    }

    fn record(&self) -> Record {
        Record::parse(&self.body).unwrap()
    }
}

/// The log as the server keeps it, with the anchors it wrote.
#[derive(Clone)]
struct World {
    log: [u8; 16],
    rows: Vec<Row>,
    head: (i64, String),
    anchors: Vec<Anchor>,
    keys: Vec<SealKey>,
    /// Acknowledgements whose records retention has deleted.
    accepted: Vec<Acknowledgement>,
    now: i64,
}

fn event(action: &str) -> Record {
    Record {
        v: 1,
        kind: RecordKind::Event,
        action: action.into(),
        outcome: Done::Done,
        ..Record::default()
    }
}

impl World {
    fn new() -> World {
        World {
            log: LOG,
            rows: Vec::new(),
            head: (0, GENESIS.into()),
            anchors: Vec::new(),
            keys: vec![key(1, 0)],
            accepted: Vec::new(),
            now: START,
        }
    }

    fn with(records: usize) -> World {
        let mut world = World::new();
        world.append_many(records);
        world
    }

    /// Writes `record` at the head, sealed if it is a service record.
    fn write(&mut self, mut record: Record, seals: impl FnOnce(&[u8; 32]) -> Vec<Seal>) {
        self.now += 1000;
        record.log = HEXLOWER.encode(&self.log);
        record.seq = u64::try_from(self.head.0 + 1).unwrap();
        record.prev.clone_from(&self.head.1);
        record.at = self.now;
        let encoded = record.encode_whole().unwrap();
        let service = matches!(
            record.action.as_str(),
            CHANGE_RETENTION | EXPIRED | ACKNOWLEDGE_GAP
        ) && record.outcome == Done::Done;
        let seals = if service {
            seals(&encoded.hash)
        } else {
            Vec::new()
        };
        self.head = (self.head.0 + 1, HEXLOWER.encode(&encoded.hash));
        self.rows.push(Row {
            seq: self.head.0,
            hash: self.head.1.clone(),
            body: encoded.body,
            seals,
        });
    }

    fn append(&mut self, record: Record) {
        let keys = self.keys.clone();
        let next = self.head.0 + 1;
        self.write(record, |hash| {
            let needed: Vec<SealKey> = keys.into_iter().filter(|k| k.since < next).collect();
            sealed_by(&needed, hash)
        });
    }

    fn append_many(&mut self, records: usize) {
        for _ in 0..records {
            self.append(event("user.create"));
        }
    }

    fn anchor(&mut self) {
        if self.head.0 == 0 {
            return;
        }
        let row = self.rows.iter().find(|r| r.seq == self.head.0);
        let at = row.map_or(self.now, |r| r.record().at);
        self.anchors.push(Anchor {
            log: self.log,
            seq: self.head.0,
            created: self.now.max(at),
            hash: parse(&self.head.1),
        });
    }

    /// The record that accounts for deleting the first `n` rows.
    fn expired(&self, n: usize) -> Record {
        let last = &self.rows[n - 1];
        let mut record = event(EXPIRED);
        record.details = BTreeMap::from([
            ("through_seq".into(), last.seq.into()),
            (
                "through_hash".into(),
                HEXLOWER.encode(&last.digest()).into(),
            ),
        ]);
        record
    }

    /// Deletes the first `n` rows the way retention does.
    fn expire(&mut self, n: usize) {
        let n = n.min(self.rows.len().saturating_sub(1));
        if n == 0 {
            return;
        }
        let record = self.expired(n);
        for row in self.rows.drain(..n) {
            let record = Record::parse(&row.body).unwrap();
            self.accepted.extend(Acknowledgement::from_record(&record));
        }
        self.append(record);
    }

    fn thin(&mut self) {
        let set = AnchorSet {
            live: self.anchors.clone(),
            ..AnchorSet::default()
        };
        let now = self.now;
        self.anchors.retain(|a| stays(a, &set, now));
    }

    fn verifier(&self) -> Verifier {
        Verifier::for_log(
            self.log,
            self.anchors.clone(),
            self.keys.clone(),
            self.accepted.clone(),
        )
    }

    fn check(&self, mut verifier: Verifier) -> Report {
        for row in &self.rows {
            verifier.push(row.seq, &row.hash, &row.body, &row.seals);
        }
        verifier.finish(Some((self.head.0, &self.head.1)))
    }

    fn report(&self) -> Report {
        self.check(self.verifier())
    }

    fn view(&self) -> StoreView {
        StoreView {
            anchors: self.anchors.clone(),
            ..StoreView::default()
        }
    }

    fn outcome(&self) -> Outcome {
        outcome(&self.report(), &[self.view()], self.now).0
    }

    /// Writes the records that acknowledge `problems`.
    fn acknowledge(&mut self, problems: &[Problem]) {
        for gap in problems.iter().flat_map(|p| Gap::of(p, "seen")) {
            let mut record = event(ACKNOWLEDGE_GAP);
            record.details = gap.details();
            self.append(record);
        }
    }

    /// Recomputes the chain from the row `from`, as somebody without a key can.
    fn rechain(&mut self, from: usize) {
        let mut prev = match from.checked_sub(1) {
            Some(before) => (self.rows[before].seq, self.rows[before].hash.clone()),
            None => (self.rows[0].seq - 1, self.rows[0].record().prev.clone()),
        };
        for row in &mut self.rows[from..] {
            let mut record = row.record();
            record.log = HEXLOWER.encode(&self.log);
            record.seq = u64::try_from(prev.0 + 1).unwrap();
            record.prev.clone_from(&prev.1);
            let encoded = record.encode_whole().unwrap();
            row.seq = prev.0 + 1;
            row.body = encoded.body;
            row.hash = HEXLOWER.encode(&encoded.hash);
            prev = (row.seq, row.hash.clone());
        }
        self.head = prev;
    }

    fn cut_head(&mut self) {
        let last = self.rows.last().unwrap();
        self.head = (last.seq, last.hash.clone());
    }
}

fn parse(hash: &str) -> [u8; 32] {
    HEXLOWER
        .decode(hash.as_bytes())
        .unwrap()
        .try_into()
        .unwrap()
}

#[derive(Debug, Clone)]
enum Step {
    Append(usize),
    Anchor,
    Expire(usize),
    Thin,
    Keep,
    Restore,
    Clock(i64),
}

fn steps() -> impl Strategy<Value = Vec<Step>> {
    let step = prop_oneof![
        4 => (1..5usize).prop_map(Step::Append),
        3 => Just(Step::Anchor),
        2 => (1..6usize).prop_map(Step::Expire),
        1 => Just(Step::Thin),
        1 => Just(Step::Keep),
        1 => Just(Step::Restore),
        // Back by minutes, or ahead by days.
        1 => prop_oneof![-5 * 60_000i64..0, 40 * 24 * HOUR..60 * 24 * HOUR].prop_map(Step::Clock),
    ];
    prop::collection::vec(step, 1..30)
}

/// Runs the steps the way an honest server does: a restored copy is
/// acknowledged before anything else.
fn honest(steps: &[Step]) -> World {
    let mut world = World::with(3);
    world.anchor();
    let mut copy = None;
    for step in steps {
        match step {
            Step::Append(n) => world.append_many(*n),
            Step::Anchor => world.anchor(),
            Step::Expire(n) => world.expire(*n),
            Step::Thin => world.thin(),
            Step::Keep => copy = Some((world.rows.clone(), world.head.clone())),
            Step::Restore => {
                if let Some((rows, head)) = copy.clone() {
                    (world.rows, world.head) = (rows, head);
                    world.append_many(2);
                    let problems = world.report().problems;
                    world.acknowledge(&problems);
                    world.anchor();
                }
            }
            Step::Clock(by) => world.now += by,
        }
    }
    world.anchor();
    world
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn honest_logs_pass(steps in steps()) {
        let world = honest(&steps);
        let report = world.report();
        prop_assert_eq!(&report.problems, &vec![]);
        prop_assert_eq!(report.confirmed_to, world.head.0);
        let (answer, reasons) = outcome(&report, &[world.view()], world.now);
        prop_assert!(
            matches!(answer, Outcome::Ok | Outcome::Acknowledged),
            "{answer:?} {reasons:?}"
        );
    }
}

/// One change somebody with the database and no key makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Edit {
    Body,
    Hash,
    DropMiddle,
    DropTail,
    Reorder,
    Insert,
    RewriteTail,
    ExpiredWithoutSeal,
    ExpiredWithForeignSeal,
    AcknowledgedWithoutSeal,
    OldAcknowledgement,
    SealedByALaterStoreOnly,
    NewLog,
}

const EDITS: [Edit; 13] = [
    Edit::Body,
    Edit::Hash,
    Edit::DropMiddle,
    Edit::DropTail,
    Edit::Reorder,
    Edit::Insert,
    Edit::RewriteTail,
    Edit::ExpiredWithoutSeal,
    Edit::ExpiredWithForeignSeal,
    Edit::AcknowledgedWithoutSeal,
    Edit::OldAcknowledgement,
    Edit::SealedByALaterStoreOnly,
    Edit::NewLog,
];

/// Every row is below the last anchor, so every edit must be found.
fn tamper(world: &mut World, edit: Edit, at: prop::sample::Index) {
    let len = world.rows.len();
    assert!(len >= 4);
    // A row with another one on each side.
    let middle = 1 + at.index(len - 2);
    match edit {
        Edit::Body => world.rows[at.index(len)].body.push(' '),
        Edit::Hash => world.rows[at.index(len)].hash = "0f".repeat(32),
        Edit::DropMiddle => {
            world.rows.remove(middle);
        }
        Edit::DropTail => {
            world.rows.truncate(1 + at.index(len - 1));
            world.cut_head();
        }
        Edit::Reorder => {
            let i = at.index(len - 1);
            let (a, b) = world.rows.split_at_mut(i + 1);
            std::mem::swap(&mut a[i].body, &mut b[0].body);
            std::mem::swap(&mut a[i].hash, &mut b[0].hash);
        }
        Edit::Insert => {
            let mut made = world.rows[middle].clone();
            made.seals.clear();
            world.rows.insert(middle, made);
            world.rechain(middle);
        }
        Edit::RewriteTail => {
            let i = at.index(len);
            let mut record = world.rows[i].record();
            record.action = "user.delete".into();
            world.rows[i].body = record.encode_whole().unwrap().body;
            world.rechain(i);
        }
        Edit::ExpiredWithoutSeal | Edit::ExpiredWithForeignSeal => {
            let n = 1 + at.index(len - 1);
            let record = world.expired(n);
            world.rows.drain(..n);
            world.write(record, |hash| match edit {
                Edit::ExpiredWithoutSeal => Vec::new(),
                _ => sealed_by(&[key(9, 0)], hash),
            });
        }
        Edit::AcknowledgedWithoutSeal => {
            world.rows.remove(middle);
            let problems = world.report().problems;
            for gap in problems.iter().flat_map(|p| Gap::of(p, "seen")) {
                let mut record = event(ACKNOWLEDGE_GAP);
                record.details = gap.details();
                world.write(record, |_| Vec::new());
            }
        }
        Edit::OldAcknowledgement => {
            // An honest restore, acknowledged; then another row goes.
            let head = world.rows[len - 2].clone();
            world.rows.pop();
            world.head = (head.seq, head.hash);
            let problems = world.report().problems;
            world.acknowledge(&problems);
            world.anchor();
            assert_eq!(world.report().problems, []);
            world.rows.remove(middle);
        }
        Edit::SealedByALaterStoreOnly => {
            let later = key(2, world.head.0);
            world.keys.push(later.clone());
            let n = 1 + at.index(len - 1);
            let record = world.expired(n);
            world.rows.drain(..n);
            world.write(record, |hash| sealed_by(&[later], hash));
        }
        Edit::NewLog => {
            world.log = [0xab; 16];
            world.rechain(0);
        }
    }
}

#[test]
fn tampering_below_an_anchor_is_found() {
    let seen = RefCell::new(BTreeMap::new());
    let mut runner = TestRunner::new(Config {
        cases: 48,
        failure_persistence: None,
        ..Config::default()
    });
    runner
        .run(&(steps(), any::<prop::sample::Index>()), |(steps, at)| {
            let mut base = honest(&steps);
            base.append_many(4);
            base.anchor();
            for edit in EDITS {
                let mut world = base.clone();
                tamper(&mut world, edit, at);
                let report = world.report();
                let answer = outcome(&report, &[world.view()], world.now).0;
                prop_assert_eq!(
                    answer,
                    Outcome::Mismatch,
                    "{:?} at {} of {}",
                    edit,
                    at.index(base.rows.len()),
                    base.rows.len()
                );
                *seen.borrow_mut().entry(edit).or_insert(0) += 1;
            }
            Ok(())
        })
        .unwrap();
    let seen = seen.into_inner();
    assert_eq!(seen.len(), EDITS.len());
    assert!(seen.values().all(|&n| n >= 10), "{seen:?}");
}

/// A copy from `lost` records ago, with `added` records and an anchor.
fn restored(lost: usize, added: usize) -> World {
    let mut world = World::new();
    for _ in 0..6 {
        world.append_many(2);
        world.anchor();
    }
    world.rows.truncate(world.rows.len() - lost);
    world.cut_head();
    world.append_many(added);
    world.anchor();
    world
}

proptest! {
    #[test]
    fn an_acknowledgement_covers_only_what_was_seen(
        lost in 2..8usize,
        added in 1..10usize,
        at in any::<prop::sample::Index>(),
        rewrite in any::<bool>(),
        first in any::<bool>(),
    ) {
        let mut world = restored(lost, added);
        let seen = world.report().problems;
        prop_assert_eq!(seen.len(), 1);
        if first {
            world.acknowledge(&seen);
            world.anchor();
            prop_assert_eq!(world.outcome(), Outcome::Acknowledged);
        }
        // A second change, anywhere below the last anchor.
        let i = at.index(world.rows.len());
        if rewrite {
            let mut record = world.rows[i].record();
            record.address = Some("made up".into());
            world.rows[i].body = record.encode_whole().unwrap().body;
            world.rechain(i);
        } else {
            world.rows[i].body.push(' ');
        }
        if !first {
            world.acknowledge(&seen);
        }
        let now = world.report();
        prop_assert_eq!(world.outcome(), Outcome::Mismatch);
        // What changed has a name of its own. An acknowledgement rewritten
        // with the tail loses its seal, so the first one may be back beside it.
        prop_assert!(now.problems.iter().any(|p| p.id != seen[0].id));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Store {
    Complete,
    /// Its anchors end before records older than the grace period.
    Old,
    Empty,
    NewerOnly,
    Unreachable,
    Partial,
    Refused,
    Crowded,
    Behind,
    Changed,
    /// Read in part, with an anchor that does not match.
    Accusing,
}

const STORES: [Store; 11] = [
    Store::Complete,
    Store::Old,
    Store::Empty,
    Store::NewerOnly,
    Store::Unreachable,
    Store::Partial,
    Store::Refused,
    Store::Crowded,
    Store::Behind,
    Store::Changed,
    Store::Accusing,
];

#[test]
fn nothing_confirmed_is_never_ok() {
    let mut world = World::with(3);
    world.anchor();
    let early = world.anchors.clone();
    world.now += 24 * HOUR;
    world.append_many(2);
    world.anchor();
    let now = world.now + 3 * HOUR;
    let all = world.anchors.clone();
    let wrong = Anchor {
        hash: [1; 32],
        ..all[0]
    };
    let view = |store: Store| {
        let (anchors, newer, state) = match store {
            Store::Complete => (all.clone(), false, None),
            Store::Old => (early.clone(), false, None),
            Store::Empty => (Vec::new(), false, None),
            Store::NewerOnly => (Vec::new(), true, None),
            Store::Unreachable => (Vec::new(), false, Some(Reason::Unreachable)),
            Store::Partial => (all.clone(), false, Some(Reason::Partial)),
            Store::Refused => {
                let set = AnchorSet {
                    live: all.clone(),
                    versions: lodestore_format::audit::anchor::Versions::Refused,
                    ..AnchorSet::default()
                };
                return StoreView::from(&set);
            }
            Store::Crowded => {
                let set = AnchorSet {
                    live: all.clone(),
                    truncated: true,
                    ..AnchorSet::default()
                };
                return StoreView::from(&set);
            }
            Store::Behind => (all.clone(), false, Some(Reason::Behind)),
            Store::Changed => (all.clone(), false, Some(Reason::StoreChanged)),
            Store::Accusing => (vec![wrong], false, Some(Reason::Partial)),
        };
        StoreView {
            anchors,
            newer,
            state,
        }
    };
    let reason = |store: Store| match store {
        Store::Complete => None,
        Store::Old | Store::Behind => Some(Reason::Behind),
        Store::Empty => Some(Reason::NoAnchors),
        Store::NewerOnly => Some(Reason::NewerVersion),
        Store::Unreachable => Some(Reason::Unreachable),
        Store::Partial | Store::Refused | Store::Accusing => Some(Reason::Partial),
        Store::Crowded => Some(Reason::Crowded),
        Store::Changed => Some(Reason::StoreChanged),
    };

    let mut sets: Vec<Vec<Store>> = vec![Vec::new()];
    for a in STORES {
        sets.push(vec![a]);
        for b in STORES {
            sets.push(vec![a, b]);
        }
    }
    let mut seen: Vec<(Reason, usize)> = Vec::new();
    for set in sets {
        let views: Vec<StoreView> = set.iter().map(|&s| view(s)).collect();
        let mut verifier = Verifier::for_log(
            world.log,
            views.iter().flat_map(|v| v.anchors.clone()),
            world.keys.clone(),
            Vec::new(),
        );
        for row in &world.rows {
            verifier.push(row.seq, &row.hash, &row.body, &row.seals);
        }
        let report = verifier.finish(Some((world.head.0, &world.head.1)));
        let (answer, reasons) = outcome(&report, &views, now);

        let mut expected: Vec<Reason> = set.iter().filter_map(|&s| reason(s)).collect();
        if set.is_empty() {
            expected.push(Reason::NoRepository);
        }
        expected.dedup();
        if set.contains(&Store::Accusing) {
            assert_eq!(answer, Outcome::Mismatch, "{set:?}");
        } else if set.contains(&Store::Complete) && !set.contains(&Store::Changed) {
            assert_eq!((answer, reasons), (Outcome::Ok, Vec::new()), "{set:?}");
        } else {
            assert_eq!(answer, Outcome::Unconfirmed, "{set:?}");
            assert_eq!(reasons, expected, "{set:?}");
            for r in reasons {
                match seen.iter_mut().find(|(s, _)| *s == r) {
                    Some((_, n)) => *n += 1,
                    None => seen.push((r, 1)),
                }
            }
        }
    }
    // Every reason an outsider can be given; the other two are the server's own.
    assert_eq!(seen.len(), 8, "{seen:?}");
    assert!(
        seen.iter()
            .all(|&(r, n)| n >= 10 || r == Reason::NoRepository),
        "{seen:?}"
    );

    // Without versions a repository still confirms.
    let set = AnchorSet {
        live: all.clone(),
        ..AnchorSet::default()
    };
    assert_eq!(
        outcome(&world.report(), &[StoreView::from(&set)], now).0,
        Outcome::Ok
    );
    // Records within the grace period need no anchor yet; ones dated far
    // ahead do.
    world.append_many(1);
    assert_eq!(world.outcome(), Outcome::Ok);
    let behind = (Outcome::Unconfirmed, vec![Reason::Behind]);
    let report = world.report();
    assert_eq!(
        outcome(&report, &[world.view()], world.now + 3 * HOUR),
        behind
    );
    assert_eq!(
        outcome(&report, &[world.view()], world.now - 3 * HOUR),
        behind
    );
    // An empty log is confirmed by nothing.
    let empty = World::new();
    assert_eq!(
        outcome(&empty.report(), &[empty.view()], now),
        (Outcome::Unconfirmed, vec![Reason::NoAnchors])
    );
    // With an anchor, an empty log has lost its records.
    let mut lost = world.clone();
    lost.rows.clear();
    lost.head = (0, GENESIS.into());
    assert_eq!(lost.report().problems[0].kind, ProblemKind::Missing);
}

proptest! {
    #[test]
    fn tampering_above_the_last_anchor_is_named_as_a_limit(
        above in 1..8usize,
        keep in 0..8usize,
    ) {
        let mut world = World::with(5);
        world.anchor();
        world.append_many(above);
        // The tail is written again with other content.
        world.rows.truncate(5 + keep.min(above - 1));
        world.cut_head();
        world.append(event("user.delete"));
        let report = world.report();
        prop_assert_eq!(&report.problems, &vec![]);
        prop_assert_eq!(report.confirmed_to, 5);
        prop_assert!(report.confirmed_to < report.last.unwrap());
        prop_assert_eq!(world.outcome(), Outcome::Ok);
    }
}

fn one(report: &Report) -> &Problem {
    assert_eq!(report.problems.len(), 1, "{:?}", report.problems);
    &report.problems[0]
}

fn span(p: &Problem) -> (ProblemKind, i64, i64, Option<u64>) {
    (p.kind, p.from, p.to, p.count)
}

#[test]
fn a_restored_copy_is_named_by_what_is_missing() {
    let mut world = World::new();
    for _ in 0..182 {
        world.append_many(100);
        world.anchor();
    }
    world.append_many(4);
    world.anchor();
    assert_eq!(world.head.0, 18_204);
    let last_kept = world.rows[17_949].record().at;
    let last_anchor = world.now;

    world.rows.truncate(17_950);
    world.cut_head();
    world.append_many(10);
    world.anchor();
    let report = world.report();
    let problem = one(&report);
    assert_eq!(
        span(problem),
        (ProblemKind::Missing, 17_951, 18_204, Some(254))
    );
    assert_eq!(
        (problem.from_at, problem.to_at),
        (Some(last_kept), Some(last_anchor))
    );
    assert_eq!(report.confirmed_to, 17_960);

    let mut record = world.rows[17_954].record();
    record.address = Some("made up".into());
    world.rows[17_954].body = record.encode_whole().unwrap().body;
    world.rechain(17_954);
    let report = world.report();
    assert_eq!(report.problems.len(), 2, "{:?}", report.problems);
    let mut spans: Vec<_> = report.problems.iter().map(span).collect();
    spans.sort_by_key(|s| s.1);
    // The edit is after the last anchor that still matches, at 17 900.
    assert_eq!(
        spans,
        [
            (ProblemKind::Changed, 17_901, 17_960, Some(60)),
            (ProblemKind::Missing, 17_951, 18_204, Some(254)),
        ]
    );
}

#[test]
fn damaged_records_are_named() {
    let base = {
        let mut world = World::with(30);
        world.anchor();
        world
    };
    let damaged = |rows: &[usize]| {
        let mut world = base.clone();
        for &i in rows {
            world.rows[i - 1].body.push(' ');
        }
        world.report().problems.iter().map(span).collect::<Vec<_>>()
    };
    let changed =
        |from: i64, to: i64| (ProblemKind::Changed, from, to, Some((to - from + 1) as u64));
    assert_eq!(damaged(&[7]), [changed(7, 7)]);
    assert_eq!(damaged(&[7, 8, 9, 10, 11]), [changed(7, 11)]);
    assert_eq!(
        damaged(&[7, 9, 11, 13, 15]),
        [7, 9, 11, 13, 15].map(|n| changed(n, n))
    );
    // A row that no longer opens breaks the chain on both sides of it.
    let mut world = base.clone();
    world.rows[6].body = "{".into();
    assert_eq!(span(one(&world.report())), changed(7, 7));
    // A row taken out, and the last one.
    let mut world = base.clone();
    world.rows.remove(6);
    assert_eq!(
        span(one(&world.report())),
        (ProblemKind::Missing, 7, 7, Some(1))
    );
    let mut world = base.clone();
    world.rows.truncate(28);
    assert_eq!(
        span(one(&world.report())),
        (ProblemKind::Missing, 29, 30, Some(2))
    );
}

#[test]
fn many_damaged_records_are_closed_report_by_report() {
    let mut world = World::with(5_002);
    world.anchor();
    for row in &mut world.rows[1..5_001] {
        row.body.push(' ');
    }
    let mut rounds = 0;
    loop {
        let report = world.report();
        if report.problems.is_empty() {
            break;
        }
        let problem = one(&report);
        assert_eq!(problem.breaks.len(), (5_000 - rounds * 1_000).min(1_000));
        assert_eq!(report.more, rounds < 4);
        world.acknowledge(&report.problems);
        rounds += 1;
        assert!(rounds <= 5);
    }
    assert_eq!(rounds, 5);
    world.anchor();
    assert_eq!(world.outcome(), Outcome::Acknowledged);
}

#[test]
fn too_many_breaks_never_close() {
    let damaged = |n: usize| {
        let mut world = World::with(2 * n + 2);
        world.anchor();
        for i in 0..n {
            world.rows[2 * i + 1].body.push(' ');
        }
        world
    };
    let limited = |world: &World| world.check(world.verifier().with_max_breaks(10));

    let mut world = damaged(15);
    let report = limited(&world);
    assert!(report.more && report.overflow);
    assert_eq!(report.problems.len(), 10);
    world.accepted = acknowledging(&world, &report.problems);
    let report = limited(&world);
    assert_eq!(report.problems, []);
    assert!(report.more && report.overflow);
    assert_eq!(
        outcome(&report, &[world.view()], world.now).0,
        Outcome::Mismatch
    );

    let mut world = damaged(10);
    let report = limited(&world);
    assert!(!report.more && !report.overflow);
    world.accepted = acknowledging(&world, &report.problems);
    let report = limited(&world);
    assert_eq!(
        outcome(&report, &[world.view()], world.now).0,
        Outcome::Acknowledged
    );

    // Records without a seal share the limit.
    let mut world = World::with(20);
    world.anchor();
    let marked = |world: &World, n: usize| {
        let mut verifier = world.verifier().with_max_breaks(10);
        for row in &world.rows {
            verifier.push(row.seq, &row.hash, &row.body, &row.seals);
            if row.seq <= n as i64 {
                verifier.mark_unsealed(row.seq, &row.digest());
            }
        }
        verifier.finish(Some((world.head.0, &world.head.1)))
    };
    let report = marked(&world, 15);
    assert!(report.overflow);
    world.accepted = acknowledging(&world, &report.problems);
    let report = marked(&world, 15);
    assert_eq!(report.problems, []);
    assert_eq!(
        outcome(&report, &[world.view()], world.now).0,
        Outcome::Mismatch
    );
    let report = marked(&world, 10);
    assert!(!report.overflow);
    assert_eq!(
        outcome(&report, &[world.view()], world.now).0,
        Outcome::Acknowledged
    );
}

/// The acknowledgements of `problems` as ones taken before.
fn acknowledging(world: &World, problems: &[Problem]) -> Vec<Acknowledgement> {
    problems
        .iter()
        .flat_map(|p| Gap::of(p, "seen"))
        .map(|gap| Acknowledgement {
            seq: 1,
            at: START,
            actor: None,
            log: HEXLOWER.encode(&world.log),
            gap,
        })
        .collect()
}

#[test]
fn rows_outside_the_log_are_breaks() {
    let below = |world: &mut World| {
        let mut row = world.rows[0].clone();
        row.seq = -5;
        world.rows.insert(0, row);
    };
    let mut plain = World::with(5);
    plain.anchor();
    let mut cut = World::with(505);
    cut.anchor();
    cut.expire(500);
    cut.anchor();
    assert_eq!(cut.report().problems, []);
    for mut world in [plain, cut] {
        let first = world.rows[0].seq;
        below(&mut world);
        let report = world.report();
        assert_eq!(report.first, Some(-5), "from {first}");
        assert_eq!(span(one(&report)), (ProblemKind::Changed, -5, -5, Some(1)));
        let problems = report.problems.clone();
        world.acknowledge(&problems);
        assert_eq!(world.report().problems, [], "from {first}");
    }

    for right_prev in [true, false] {
        let mut world = World::with(5);
        world.anchor();
        let head = world.head.clone();
        world.head.0 = 5 + 999;
        world.append_many(1);
        if !right_prev {
            world.head.1 = "0e".repeat(32);
            world.rows.pop();
            world.head.0 = 5 + 999;
            world.append_many(1);
        }
        world.head = head;
        let report = world.report();
        assert_eq!(report.last, Some(1_005));
        assert_eq!(
            span(one(&report)),
            (ProblemKind::Changed, 1_005, 1_005, Some(1))
        );
        // The acknowledgement is written where the log ends, and the row past
        // it stays in place.
        world.accepted = acknowledging(&world, &report.problems);
        assert_eq!(world.report().problems, []);
    }

    // A head moved back: the rows past it are outside the log.
    let mut world = World::with(8);
    world.anchor();
    world.head = (5, world.rows[4].hash.clone());
    assert_eq!(
        span(one(&world.report())),
        (ProblemKind::Changed, 6, 8, Some(3))
    );
}

#[test]
fn a_cut_start_needs_its_record_or_an_acknowledgement() {
    let mut world = World::with(10);
    world.anchor();
    world.rows.drain(..4);
    let report = world.report();
    assert_eq!(span(one(&report)), (ProblemKind::Missing, 1, 4, Some(4)));
    world.acknowledge(&report.problems);
    assert_eq!(world.report().problems, []);
    // A retention that runs later accounts for the new start.
    world.expire(3);
    world.anchor();
    assert_eq!(world.report().problems, []);
    assert_eq!(world.outcome(), Outcome::Acknowledged);
}

#[test]
fn a_new_store_cannot_seal_the_past() {
    let (a, m) = (key(1, 0), key(2, 100));
    let keys = [a.clone(), m.clone()];
    let hash = [5; 32];
    let by = |seq: i64, sealers: &[&SealKey]| {
        let seals: Vec<Seal> = sealers
            .iter()
            .map(|k| seal(&k.k_srv, &k.repo_id, &hash))
            .collect();
        is_sealed(&keys, seq, &hash, &seals)
    };
    assert!(by(101, &[&a, &m]));
    assert!(!by(101, &[&a]) && !by(101, &[&m]) && !by(101, &[]));
    assert!(by(99, &[&a]) && !by(99, &[&m]));
    assert!(by(100, &[&a]), "the record at `since` was there before M");
    assert!(!is_sealed(&[], 5, &hash, &sealed_by(&keys, &hash)));
    assert!(!by(0, &[&a, &m]), "no key is older than record 0");

    // The same through the check, for each service record.
    let mut base = World::with(100);
    base.anchor();
    base.keys = keys.to_vec();
    let mut lost = base.clone();
    lost.rows.remove(50);
    let gap = Gap::of(one(&lost.report()), "seen").remove(0);
    for sealers in [vec![&a], vec![&m], vec![&a, &m]] {
        let valid = sealers.len() == 2;
        let seals = |hash: &[u8; 32]| {
            sealers
                .iter()
                .map(|k| seal(&k.k_srv, &k.repo_id, hash))
                .collect()
        };
        let mut world = base.clone();
        let record = world.expired(40);
        world.rows.drain(..40);
        world.write(record, seals);
        assert_eq!(world.report().problems.is_empty(), valid);

        let mut world = lost.clone();
        let mut record = event(ACKNOWLEDGE_GAP);
        record.details = gap.details();
        world.write(record, seals);
        let report = world.report();
        assert_eq!(report.problems.is_empty(), valid);
        assert_eq!(report.acknowledged.len(), usize::from(valid));

        // The period is a service record too: the server asks the same rule.
        let mut record = event(CHANGE_RETENTION);
        record.details = BTreeMap::from([("days".into(), 90i64.into())]);
        let mut world = base.clone();
        world.write(record, seals);
        let row = world.rows.last().unwrap();
        assert_eq!(
            is_sealed(&world.keys, row.seq, &row.digest(), &row.seals),
            valid
        );
    }
}

#[test]
fn refusals_need_no_seal() {
    let mut world = World::with(6);
    world.anchor();
    for action in [CHANGE_RETENTION, ACKNOWLEDGE_GAP] {
        let mut record = event(action);
        record.outcome = Done::Refused;
        world.append(record);
    }
    world.anchor();
    assert_eq!(world.report().problems, []);

    // Even with a seal a refusal forgives nothing and proves no start.
    let mut lost = World::with(6);
    lost.anchor();
    lost.rows.remove(2);
    let gap = Gap::of(one(&lost.report()), "seen").remove(0);
    let mut record = event(ACKNOWLEDGE_GAP);
    record.outcome = Done::Refused;
    record.details = gap.details();
    let keys = lost.keys.clone();
    lost.write(record, |_| Vec::new());
    let row = lost.rows.last_mut().unwrap();
    row.seals = sealed_by(&keys, &row.digest());
    let report = lost.report();
    assert_eq!(report.problems.len(), 1);
    assert_eq!(report.acknowledged, []);
}

#[test]
fn an_acknowledgement_belongs_to_one_log() {
    let mut world = World::with(6);
    world.anchor();
    world.rows.remove(2);
    let gap = Gap::of(one(&world.report()), "seen").remove(0);
    let other = Acknowledgement {
        seq: 9,
        at: START,
        actor: None,
        log: HEXLOWER.encode(&[0xab; 16]),
        gap: gap.clone(),
    };
    world.accepted = vec![other.clone()];
    let mut record = event(ACKNOWLEDGE_GAP);
    record.details = gap.details();
    let mut there = world.clone();
    there.log = [0xab; 16];
    there.head = world.head.clone();
    there.append(record);
    let row = there.rows.pop().unwrap();
    world.head = (row.seq, row.hash.clone());
    world.rows.push(row);
    let mut report = world.report();
    assert_eq!(report.acknowledged, []);
    assert!(report.problems.iter().any(|p| p.breaks == gap.breaks));
    let before = report.problems.clone();
    report.acknowledge(other);
    assert_eq!(report.problems, before);
}

#[test]
fn another_log_is_a_problem_until_it_is_acknowledged() {
    let mut world = World::with(6);
    world.anchor();
    let other = |seq: i64, created: i64| Anchor {
        log: [0xcd; 16],
        seq,
        created,
        hash: [3; 32],
    };
    world.anchors.push(other(4, START - HOUR));
    world.anchors.push(other(9, START - HOUR + 1));
    let report = world.report();
    let problem = one(&report);
    assert_eq!(problem.kind, ProblemKind::OtherLog);
    assert_eq!((problem.to, problem.count), (9, None));
    assert_eq!(problem.logs, [[0xcd; 16]]);
    world.acknowledge(&report.problems);
    world.anchors.push(other(12, world.now));
    world.anchor();
    assert_eq!(world.report().problems, []);
    assert_eq!(world.outcome(), Outcome::Acknowledged);
}

#[test]
fn a_large_gap_takes_several_records() {
    let mut problem = Problem::new(ProblemKind::Missing, 1, 2_000);
    problem.id = [8; 16];
    problem.points = (0..2_000u128).map(u128::to_be_bytes).collect();
    let gaps = Gap::of(&problem, &"x".repeat(500));
    assert!(gaps.len() > 1);
    let mut points = Vec::new();
    for gap in &gaps {
        assert_eq!(gap.problem, problem.id);
        let mut record = event(ACKNOWLEDGE_GAP);
        record.details = gap.details();
        let body = record.encode_whole().unwrap().body;
        let read = Gap::parse(&Record::parse(&body).unwrap().details).unwrap();
        assert_eq!(&read, gap);
        points.extend(read.points);
    }
    assert_eq!(points, problem.points);

    let mut report = World::new().report();
    let mut larger = problem.clone();
    larger.points.push([0xff; 16]);
    report.problems = vec![problem, larger];
    for gap in gaps {
        report.acknowledge(Acknowledgement {
            seq: 1,
            at: START,
            actor: None,
            log: HEXLOWER.encode(&LOG),
            gap,
        });
    }
    assert_eq!(report.problems.len(), 1);
    assert_eq!(report.problems[0].points, [[0xff; 16]]);
}

fn made(seq: i64, prev: &[u8; 32], log: &[u8; 16], at: i64) -> String {
    format!(
        r#"{{"v":1,"log":"{}","seq":{seq},"prev":"{}","at":{at},"kind":"event","action":"user.create","outcome":"done"}}"#,
        HEXLOWER.encode(log),
        HEXLOWER.encode(prev),
    )
}

/// The input of a break digest, put together by the table.
fn break_input(left: i64, left_hash: &[u8; 32], right: i64, right_hash: &[u8; 32]) -> Vec<u8> {
    [
        &LOG[..],
        &left.to_be_bytes(),
        left_hash,
        &right.to_be_bytes(),
        right_hash,
    ]
    .concat()
}

struct Case {
    name: &'static str,
    context: &'static str,
    input: Vec<u8>,
    /// What the crate says the digest is.
    found: [u8; 16],
}

/// Rows of bodies with their numbers, and the head, checked as a log.
fn bodies(rows: &[(i64, &str)], head: (i64, [u8; 32])) -> Report {
    let mut verifier = Verifier::for_log(LOG, Vec::new(), Vec::new(), Vec::new());
    for (seq, body) in rows {
        let hash = HEXLOWER.encode(&record_hash(body.as_bytes()));
        verifier.push(*seq, &hash, body, &[]);
    }
    verifier.finish(Some((head.0, &HEXLOWER.encode(&head.1))))
}

fn digest_cases() -> Vec<Case> {
    const BREAK: &str = "lodestore v1 audit break";
    const UNSEALED: &str = "lodestore v1 audit unsealed";
    const PROBLEM: &str = "lodestore v1 audit problem";
    let zero = [0; 32];
    let other = [0x55; 32];
    let h = |body: &str| record_hash(body.as_bytes());
    let one = made(1, &zero, &LOG, START);
    let two = made(2, &h(&one), &LOG, START + 1);
    let three = made(3, &h(&two), &LOG, START + 2);
    let mut cases = Vec::new();
    // The break of `report` that stands between these two sides.
    let mut broken = |name, report: Report, left: (i64, [u8; 32]), right: (i64, [u8; 32])| {
        let found = break_id(&LOG, left.0, &left.1, right.0, &right.1);
        assert!(
            report.problems.iter().any(|p| p.breaks.contains(&found)),
            "{name}: {:?}",
            report.problems
        );
        cases.push(Case {
            name,
            context: BREAK,
            input: break_input(left.0, &left.1, right.0, &right.1),
            found,
        });
    };

    let wrong = made(2, &other, &LOG, START + 1);
    broken(
        "middle",
        bodies(&[(1, &one), (2, &wrong)], (2, h(&wrong))),
        (1, h(&one)),
        (2, other),
    );
    let cut = made(501, &other, &LOG, START);
    broken(
        "cut start",
        bodies(&[(501, &cut)], (501, h(&cut))),
        (0, zero),
        (501, other),
    );
    broken(
        "first row below 1",
        bodies(&[(-5, &one), (1, &one)], (1, h(&one))),
        (0, zero),
        (-5, zero),
    );
    let far = made(9, &h(&two), &LOG, START + 3);
    broken(
        "row beyond head",
        bodies(&[(1, &one), (2, &two), (9, &far)], (2, h(&two))),
        (2, h(&two)),
        (9, h(&two)),
    );
    let foreign = made(1, &other, &LOG, START);
    broken(
        "record 1 with a foreign prev",
        bodies(&[(1, &foreign)], (1, h(&foreign))),
        (0, zero),
        (1, other),
    );
    broken(
        "end against the head",
        bodies(&[(1, &one)], (3, other)),
        (1, h(&one)),
        (4, other),
    );
    let cut_short = &two[..20];
    broken(
        "right record cut short",
        bodies(&[(1, &one), (2, cut_short)], (2, h(cut_short))),
        (1, h(&one)),
        (2, zero),
    );
    let short = two.replace(&HEXLOWER.encode(&h(&one)), "00");
    broken(
        "prev that is no hash",
        bodies(&[(1, &one), (2, &short)], (2, h(&short))),
        (1, h(&one)),
        (2, zero),
    );
    let renumbered = made(7, &h(&one), &LOG, START + 1);
    broken(
        "foreign number in the body",
        bodies(&[(1, &one), (2, &renumbered)], (2, h(&renumbered))),
        (1, h(&one)),
        (2, h(&one)),
    );
    let moved = made(2, &h(&one), &[0xab; 16], START + 1);
    broken(
        "foreign log in the body",
        bodies(&[(1, &one), (2, &moved)], (2, h(&moved))),
        (1, h(&one)),
        (2, h(&one)),
    );
    // A body that is not text is taken as empty.
    broken(
        "body that is not text",
        bodies(&[(1, &one), (2, "")], (2, h(""))),
        (1, h(&one)),
        (2, zero),
    );

    let mut verifier = Verifier::for_log(LOG, Vec::new(), Vec::new(), Vec::new());
    for (seq, body) in [(1, &one), (2, &two), (3, &three)] {
        verifier.push(seq, &HEXLOWER.encode(&h(body)), body, &[]);
    }
    let report_of = |verifier: &Verifier| verifier.finish(Some((3, &HEXLOWER.encode(&h(&three)))));
    verifier.mark_unsealed(3, &h(&three));
    let found = unsealed_id(&LOG, 3, &h(&three));
    let report = report_of(&verifier);
    assert_eq!(report.problems[0].unsealed, [found]);
    cases.push(Case {
        name: "record without a seal",
        context: UNSEALED,
        input: [&LOG[..], &3i64.to_be_bytes(), &h(&three)].concat(),
        found,
    });

    let parts: [[u8; 16]; 2] = [[2; 16], [1; 16]];
    for (name, kind) in [
        ("problem missing", ProblemKind::Missing),
        ("problem changed", ProblemKind::Changed),
        ("problem other_log", ProblemKind::OtherLog),
        ("problem anchor_gone", ProblemKind::AnchorGone),
    ] {
        cases.push(Case {
            name,
            context: PROBLEM,
            input: [&LOG[..], &[kind as u8], &parts[1], &parts[0]].concat(),
            found: problem_id(&LOG, kind, &parts),
        });
    }

    // By record number, whatever order their hashes come in.
    let hashes = [h(&one), h(&two), h(&three)];
    assert!(!hashes.is_sorted(), "the case needs hashes out of order");
    let mut verifier = Verifier::for_log(LOG, Vec::new(), Vec::new(), Vec::new());
    for (seq, body) in [(1, &one), (2, &two), (3, &three)] {
        verifier.push(seq, &HEXLOWER.encode(&h(body)), body, &[]);
        verifier.mark_columns(seq, &h(body));
    }
    verifier.mark_unsealed(2, &h(&two));
    let report = report_of(&verifier);
    let columns = &report.problems[0];
    assert_eq!(columns.kind, ProblemKind::Columns);
    assert_eq!(
        (columns.count, columns.columns, &columns.records),
        (Some(3), 3, &vec![1, 2, 3])
    );
    let mut input = [&LOG[..], &[4]].concat();
    for hash in &hashes {
        input.extend_from_slice(&hash[..16]);
    }
    input.extend_from_slice(&unsealed_id(&LOG, 2, &h(&two)));
    cases.push(Case {
        name: "problem columns",
        context: PROBLEM,
        input,
        found: columns.id,
    });
    cases
}

pub(crate) fn digest_vectors() -> Value {
    digest_cases()
        .iter()
        .map(|case| {
            json!({
                "name": case.name,
                "context": case.context,
                "input_hex": HEXLOWER.encode(&case.input),
                "digest": HEXLOWER.encode(&blake3::derive_key(case.context, &case.input)[..16]),
            })
        })
        .collect()
}

#[test]
fn digest_vectors_match() {
    let committed = committed();
    assert_eq!(committed["digests"], digest_vectors());
    for (case, vector) in digest_cases()
        .iter()
        .zip(committed["digests"].as_array().unwrap())
    {
        assert_eq!(
            vector["digest"],
            HEXLOWER.encode(&case.found),
            "{}",
            case.name
        );
    }
}

/// One acknowledgement of each kind, with fixed numbers.
fn gaps() -> Vec<Gap> {
    [
        ProblemKind::Missing,
        ProblemKind::Changed,
        ProblemKind::OtherLog,
        ProblemKind::Columns,
        ProblemKind::AnchorGone,
    ]
    .into_iter()
    .map(|kind| {
        let mut problem = Problem::new(kind, 17_951, 18_204);
        problem.id = [kind as u8; 16];
        match kind {
            ProblemKind::Missing => {
                problem.points = vec![[0x11; 16]];
                problem.from_at = Some(START);
                problem.to_at = Some(START + HOUR);
            }
            ProblemKind::Changed => {
                problem.breaks = vec![[0x22; 16]];
                problem.unsealed = vec![[0x23; 16]];
            }
            ProblemKind::OtherLog => {
                problem.logs = vec![[0x33; 16]];
                problem.count = None;
            }
            ProblemKind::Columns => problem.columns = 254,
            ProblemKind::AnchorGone => problem.points = vec![[0x55; 16]],
        }
        Gap::of(&problem, "Restored the database").remove(0)
    })
    .collect()
}

pub(crate) fn gap_vectors() -> Value {
    gaps()
        .iter()
        .map(|gap| json!({ "kind": gap.kind, "details": serde_json::to_string(&gap.details()).unwrap() }))
        .collect()
}

#[test]
fn an_acknowledgement_names_its_kind() {
    let committed = committed();
    assert_eq!(committed["gaps"], gap_vectors());
    for (gap, vector) in gaps().iter().zip(committed["gaps"].as_array().unwrap()) {
        let text = vector["details"].as_str().unwrap();
        let details: BTreeMap<String, Detail> = serde_json::from_str(text).unwrap();
        assert_eq!(Gap::parse(&details).as_ref(), Some(gap));
    }
    let columns = &gaps()[3];
    assert_eq!(
        (columns.from, columns.to, columns.count),
        (17_951, 18_204, Some(254))
    );
    let details = columns.details();
    for list in ["points", "breaks", "unsealed", "logs"] {
        assert!(matches!(&details[list], Detail::List { items, total: 0, .. } if items.is_empty()));
    }
    assert!(!details.contains_key("from_at") && !details.contains_key("to_at"));

    // A kind of a later version forgives by its lists all the same.
    let mut world = World::with(6);
    world.anchor();
    world.rows.remove(2);
    let mut gap = Gap::of(one(&world.report()), "seen").remove(0);
    gap.kind = "eaten".into();
    let mut record = event(ACKNOWLEDGE_GAP);
    record.details = gap.details();
    world.append(record);
    let report = world.report();
    assert_eq!(report.problems, []);
    assert_eq!(report.acknowledged[0].gap.kind, "eaten");
}

/// The line of an export that holds `row`.
fn line(row: &Row) -> String {
    export_line(&row.hash, &row.seals, &row.body)
}

/// What the server writes for a period or for the records after a number: the
/// last row of `world` is the record of the export itself.
fn export(
    world: &World,
    from: Option<i64>,
    to: Option<i64>,
    after: Option<u64>,
) -> (ExportHeader, Vec<Row>) {
    let rows = &world.rows;
    let upto = rows.last().unwrap();
    let log_first = rows[0].seq;
    let at = |row: &Row| row.record().at;
    let mut header = ExportHeader {
        lodestore_audit: 1,
        log: HEXLOWER.encode(&world.log),
        ..ExportHeader::default()
    };
    let (start, through) = match after {
        Some(after) => {
            header.after = Some(after);
            (i64::try_from(after).unwrap().max(log_first), upto.seq)
        }
        None => {
            let to = to.map_or(at(upto), |to| to.min(at(upto)));
            (header.from, header.to) = (from, Some(to));
            let inside: Vec<i64> = rows
                .iter()
                .filter(|r| from.is_none_or(|from| at(r) >= from) && at(r) < to)
                .map(|r| r.seq)
                .collect();
            let first_inside = inside.first().copied().unwrap_or(upto.seq + 1);
            let before = from.and_then(|from| {
                rows.iter()
                    .filter(|r| r.seq < first_inside && at(r) < from)
                    .map(|r| r.seq)
                    .max()
            });
            let start = before.unwrap_or(log_first);
            let last_inside = inside.last().copied().unwrap_or(0);
            let end = rows
                .iter()
                .find(|r| at(r) >= to && r.seq >= start && r.seq > last_inside);
            (start, end.map_or(upto.seq, |r| r.seq))
        }
    };
    if log_first > 1 {
        let expired = rows.iter().rev().find(|r| r.record().action == EXPIRED);
        header.service.extend(expired.map(line));
    }
    let acks = rows.iter().filter(|r| r.record().action == ACKNOWLEDGE_GAP);
    header.service.extend(acks.map(line));
    let lines: Vec<Row> = rows
        .iter()
        .filter(|r| r.seq >= start && r.seq <= through)
        .cloned()
        .collect();
    (with_bounds(header, &lines), lines)
}

/// `header` with the fields that say what `lines` hold.
fn with_bounds(mut header: ExportHeader, lines: &[Row]) -> ExportHeader {
    let number = |seq: i64| u64::try_from(seq).unwrap();
    header.through = lines.last().map_or(header.through, |r| number(r.seq));
    (header.first, header.last) = match header.after {
        None => {
            let inside: Vec<u64> = lines
                .iter()
                .filter(|r| {
                    let at = r.record().at;
                    header.from.is_none_or(|from| at >= from) && header.to.is_none_or(|to| at < to)
                })
                .map(|r| number(r.seq))
                .collect();
            (inside.iter().min().copied(), inside.iter().max().copied())
        }
        Some(after) => {
            let first = lines.first().map_or(0, |r| number(r.seq));
            let start = if first == after { after + 1 } else { first };
            match start < header.through {
                true => (Some(start), Some(header.through - 1)),
                false => (None, None),
            }
        }
    };
    header
}

fn text(header: &ExportHeader, lines: &[Row]) -> String {
    let mut file = header.line().unwrap() + "\n";
    for row in lines {
        file.push_str(&line(row));
        file.push('\n');
    }
    file
}

fn read(world: &World, file: &str) -> Result<Checked, FileError> {
    verify_export(file.as_bytes(), world.anchors.clone(), world.keys.clone())
}

/// What `lode` answers for `file`, with the anchors of `world` and a clock far
/// ahead.
fn answer(world: &World, file: &str) -> Result<(Outcome, Report), FileError> {
    let checked = read(world, file)?;
    let now = checked.now(i64::MAX);
    let (answer, _) = outcome(&checked.report, &[world.view()], now);
    Ok((answer, checked.report))
}

/// The answer for `lines` under a header that was rewritten to fit them.
fn answer_for(world: &World, header: &ExportHeader, lines: &[Row]) -> Option<Outcome> {
    let file = text(&with_bounds(header.clone(), lines), lines);
    answer(world, &file).ok().map(|(answer, _)| answer)
}

#[derive(Debug, Clone)]
struct Cuts {
    forward_only: bool,
    /// The minutes between records, and whether an anchor follows.
    steps: Vec<(i64, bool)>,
    from: Option<(prop::sample::Index, i64)>,
    to: Option<(prop::sample::Index, i64)>,
    length: prop::sample::Index,
    start: prop::sample::Index,
}

fn cuts() -> impl Strategy<Value = Cuts> {
    let edge = || proptest::option::of((any::<prop::sample::Index>(), -1..2i64));
    any::<bool>().prop_flat_map(move |forward_only| {
        let step = if forward_only { 1..10i64 } else { -5..10i64 };
        (
            prop::collection::vec((step, any::<bool>()), 1..12),
            edge(),
            edge(),
            any::<prop::sample::Index>(),
            any::<prop::sample::Index>(),
        )
            .prop_map(move |(steps, from, to, length, start)| Cuts {
                forward_only,
                steps,
                from,
                to,
                length,
                start,
            })
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn a_cut_file_is_not_complete(case in cuts()) {
        let mut world = World::new();
        let mut times = Vec::new();
        for &(step, anchor) in &case.steps {
            world.now += step * 60_000;
            world.append_many(1);
            times.push(world.now);
            if anchor {
                world.anchor();
            }
        }
        world.now += 60_000;
        world.append(event("audit.export"));
        let edge = |edge: &Option<(prop::sample::Index, i64)>| {
            edge.as_ref()
                .map(|(index, offset)| times[index.index(times.len())] + offset)
        };
        let (mut from, mut to) = (edge(&case.from), edge(&case.to));
        if from.zip(to).is_some_and(|(from, to)| from > to) {
            std::mem::swap(&mut from, &mut to);
        }
        let (header, lines) = export(&world, from, to, None);
        let file = text(&header, &lines);
        let (whole, report) = answer(&world, &file).unwrap();
        // A clock that went back can date an anchor of records past the file
        // before the end of the period: it is then read as naming lost ones.
        let past = lines.last().unwrap().seq;
        let dated_back = world
            .anchors
            .iter()
            .any(|a| a.seq > past && header.to.is_some_and(|to| a.created < to));
        if dated_back {
            prop_assert!(!case.forward_only, "{file}");
            prop_assert_eq!(whole, Outcome::Mismatch, "{}", file);
        } else {
            prop_assert_eq!(&report.problems, &vec![], "{}", file);
            prop_assert!(matches!(whole, Outcome::Ok | Outcome::Unconfirmed));
        }

        let len = lines.len();
        if len >= 2 {
            let n = 1 + case.length.index(len - 1);
            // From the start.
            let kept = &lines[n..];
            if matches!(answer_for(&world, &header, kept), Some(Outcome::Ok)) {
                prop_assert!(!case.forward_only, "a cut start is accepted: {file}");
                let at = kept[0].record().at;
                prop_assert!(header.from.is_some_and(|from| at < from), "{file}");
            }
            // From the end.
            let kept = &lines[..len - n];
            let got = answer_for(&world, &header, kept);
            let last = kept.last().unwrap();
            if matches!(got, Some(Outcome::Ok)) {
                prop_assert!(!case.forward_only, "a cut end is accepted: {file}");
                prop_assert!(header.to.is_some_and(|to| last.record().at >= to));
            }
            // An anchor made before the end of the period names what was cut.
            let named = world
                .anchors
                .iter()
                .any(|a| a.seq > last.seq && header.to.is_some_and(|to| a.created < to));
            if named && got.is_some() {
                prop_assert_eq!(got, Some(Outcome::Mismatch), "{}", file);
            }
        }
        // From the middle: the chain breaks whatever the clock did.
        if len > 2 {
            let start = 1 + case.start.index(len - 2);
            let end = start + 1 + case.length.index(len - 1 - start);
            let kept: Vec<Row> = lines[..start].iter().chain(&lines[end..]).cloned().collect();
            prop_assert_eq!(answer_for(&world, &header, &kept), Some(Outcome::Mismatch));
        }

        // By number, whole and with its start cut.
        let after = 1 + case.start.index(world.rows.len() - 1) as u64;
        let (header, lines) = export(&world, None, None, Some(after));
        let (_, report) = answer(&world, &text(&header, &lines)).unwrap();
        prop_assert_eq!(&report.problems, &vec![]);
        if lines.len() >= 2 {
            let n = 1 + case.length.index(lines.len() - 1);
            prop_assert_eq!(
                answer_for(&world, &header, &lines[n..]),
                Some(Outcome::Mismatch)
            );
        }
    }
}

#[test]
fn a_file_that_does_not_hold_what_it_says_is_refused() {
    let mut world = World::with(6);
    world.anchor();
    world.append(event("audit.export"));
    let (header, lines) = export(&world, None, None, None);
    let good = text(&header, &lines);
    let of = |file: &str| read(&world, file).map(|_| ()).unwrap_err();
    assert_eq!(answer(&world, &good).unwrap().0, Outcome::Ok);

    let third = line(&lines[2]);
    for changed in [
        format!(" {third}"),
        third.replacen(r#"{"hash""#, r#"{ "hash""#, 1),
        third.replacen(r#""record":"#, r#""more":1,"record":"#, 1),
        "not a line".into(),
    ] {
        let file = good.replacen(&third, &changed, 1);
        assert!(
            matches!(of(&file), FileError::Malformed { line: 4, .. }),
            "{changed}"
        );
    }
    // A line that does not have the hash of its body is for the check.
    let mut other = lines.clone();
    other[2].hash = "0f".repeat(32);
    assert_eq!(
        answer(&world, &text(&header, &other)).unwrap().0,
        Outcome::Mismatch
    );

    let extra = format!("{good}{}\n", line(&lines[0]));
    assert!(matches!(of(&extra), FileError::Malformed { .. }), "{extra}");
    let mut short = header.clone();
    short.through -= 1;
    assert!(matches!(
        of(&text(&short, &lines)),
        FileError::Malformed { line: 8, .. }
    ));
    let cut = text(&header, &lines[..lines.len() - 1]);
    assert!(matches!(of(&cut), FileError::Incomplete { line: 7, .. }));
    assert!(matches!(
        of(&good[..good.len() - 3]),
        FileError::Incomplete { line: 8, .. }
    ));
    assert!(matches!(
        of(&text(&header, &[])),
        FileError::Incomplete { line: 1, .. }
    ));
    let mut wrong = header.clone();
    wrong.first = Some(2);
    assert!(matches!(
        of(&text(&wrong, &lines)),
        FileError::Incomplete { line: 1, .. }
    ));
    let mut open = header.clone();
    open.to = None;
    assert!(matches!(
        of(&text(&open, &lines)),
        FileError::Malformed { line: 1, .. }
    ));

    let body = &lines[0].body;
    for file in [
        "".to_string(),
        "time,actor,action\n".to_string(),
        "{\"some\":\"json\"}\n".to_string(),
        // A filtered selection: records and no header.
        format!("{body}\n{body}\n"),
    ] {
        assert!(matches!(of(&file), FileError::NotCheckable), "{file}");
    }
    let newer_header = good.replacen(r#""lodestore_audit":1"#, r#""lodestore_audit":2"#, 1);
    assert!(matches!(of(&newer_header), FileError::NewerVersion));
    let newer_record = good.replacen(&third, &third.replacen(r#""v":1"#, r#""v":2"#, 1), 1);
    assert!(matches!(of(&newer_record), FileError::NewerVersion));

    // A line without an end costs no more than its limit.
    let endless = |start: &str| {
        let reader = BufReader::new(Cursor::new(start.to_string()).chain(std::io::repeat(b'a')));
        verify_export(reader, Vec::new(), Vec::new()).map(|_| ())
    };
    assert!(matches!(
        endless(&good[..good.len() - 1]),
        Err(FileError::Malformed { line: 8, .. })
    ));
    assert!(matches!(
        endless(r#"{"lodestore_audit":1,"log":""#),
        Err(FileError::Malformed { line: 1, .. })
    ));
    assert!(matches!(endless(""), Err(FileError::NotCheckable)));

    // A service line that does not read, or does not have its hash.
    let mut service = header.clone();
    service.service = vec!["{}".into()];
    assert!(matches!(
        of(&text(&service, &lines)),
        FileError::Malformed { line: 1, .. }
    ));
    let mut row = lines[0].clone();
    row.hash = "0f".repeat(32);
    service.service = vec![line(&row)];
    assert!(matches!(
        of(&text(&service, &lines)),
        FileError::Malformed { line: 1, .. }
    ));
}

/// A whole export of a log with an acknowledged gap, and what reads it.
fn acknowledged() -> (World, ExportHeader, Vec<Row>) {
    let mut world = World::with(8);
    world.anchor();
    world.rows.drain(3..5);
    let problems = world.report().problems;
    world.acknowledge(&problems);
    world.anchor();
    world.append(event("audit.export"));
    let (header, lines) = export(&world, None, None, None);
    (world, header, lines)
}

pub(crate) fn file_vector() -> Value {
    let (world, header, lines) = acknowledged();
    let key = &world.keys[0];
    let anchors: Vec<String> = world
        .anchors
        .iter()
        .map(|a| a.key(&key.k_srv, &key.repo_id).unwrap())
        .collect();
    json!({
        "repo_id": HEXLOWER.encode(&key.repo_id),
        "k_srv": HEXLOWER.encode(&*key.k_srv),
        "anchors": anchors,
        "file": HEXLOWER.encode(text(&header, &lines).as_bytes()),
        "outcome": "acknowledged",
    })
}

#[test]
fn an_acknowledged_file_is_not_complete() {
    let vector = committed()["acknowledged_file"].clone();
    assert_eq!(vector, file_vector());
    let (world, header, lines) = acknowledged();
    let file = HEXLOWER
        .decode(vector["file"].as_str().unwrap().as_bytes())
        .unwrap();
    let file = String::from_utf8(file).unwrap();
    let (got, report) = answer(&world, &file).unwrap();
    assert_eq!(got, Outcome::Acknowledged);
    assert_eq!(report.acknowledged.len(), 1);
    assert_eq!(report.problems, []);

    // The same numbers are missing without the acknowledgement: also from the
    // lines, where its record is one of them.
    let without: Vec<Row> = lines
        .iter()
        .filter(|r| r.record().action != ACKNOWLEDGE_GAP)
        .cloned()
        .collect();
    let mut bare = header.clone();
    bare.service = Vec::new();
    let ack_row = lines
        .iter()
        .position(|r| r.record().action == ACKNOWLEDGE_GAP);
    let mut past = lines.clone();
    past.remove(ack_row.unwrap());
    for file in [
        text(&with_bounds(bare.clone(), &without), &without),
        text(&with_bounds(bare.clone(), &past), &past),
    ] {
        assert_eq!(answer(&world, &file).unwrap().0, Outcome::Mismatch);
    }

    // A service line of an action this version does not know changes nothing.
    let mut extended = header.clone();
    let mut strange = world.clone();
    strange.append(event("audit.something_new"));
    extended.service.push(line(strange.rows.last().unwrap()));
    assert_eq!(
        answer(&world, &text(&extended, &lines)).unwrap().0,
        Outcome::Acknowledged
    );

    // An acknowledgement written into another log forgives nothing here.
    let mut foreign = World::new();
    foreign.log = [0xab; 16];
    let mut record = event(ACKNOWLEDGE_GAP);
    record.details = report.acknowledged[0].gap.details();
    foreign.append(record);
    bare.service = vec![line(&foreign.rows[0])];
    let (got, report) = answer(&world, &text(&with_bounds(bare, &past), &past)).unwrap();
    assert_eq!((got, report.acknowledged.len()), (Outcome::Mismatch, 0));
}

#[test]
fn a_file_tells_of_other_logs_and_of_what_came_after() {
    let mut world = World::new();
    let mut times = Vec::new();
    for _ in 0..8 {
        world.now += 24 * HOUR;
        world.append_many(1);
        times.push(world.now);
        world.anchor();
    }
    world.now += 24 * HOUR;
    world.append(event("audit.export"));
    let old = Anchor {
        log: [0xcd; 16],
        seq: 40,
        created: times[0],
        hash: [3; 32],
    };
    world.anchors.push(old);

    // From record 1: the other log concerns the file.
    let (header, lines) = export(&world, None, None, None);
    let (got, report) = answer(&world, &text(&header, &lines)).unwrap();
    assert_eq!(got, Outcome::Mismatch);
    assert_eq!(one(&report).kind, ProblemKind::OtherLog);
    // A later period: the other log ended before it.
    let (header, lines) = export(&world, Some(times[3]), Some(times[5]), None);
    let (got, report) = answer(&world, &text(&header, &lines)).unwrap();
    assert_eq!(got, Outcome::Ok);
    assert_eq!(report.earlier_logs.len(), 1);
    assert_eq!(report.earlier_logs[0].last, 40);
    // Anchors beyond the end of the file are only told of.
    assert_eq!(report.later.map(|a| a.seq), Some(8));

    // A period taken further than its first neighbour, up to an anchor.
    world.anchors.retain(|a| a.log == LOG && a.seq >= 7);
    let longer: Vec<Row> = world
        .rows
        .iter()
        .filter(|r| r.seq >= lines[0].seq && r.seq <= 7)
        .cloned()
        .collect();
    let file = text(&with_bounds(header.clone(), &longer), &longer);
    let (got, report) = answer(&world, &file).unwrap();
    assert_eq!((got, report.confirmed_to), (Outcome::Ok, 7));
    // Without it no anchor reaches the records of the period.
    let (got, _) = answer(&world, &text(&header, &lines)).unwrap();
    assert_eq!(got, Outcome::Unconfirmed);
}

/// The last `forged` of the first `kept` rows of `world` made up and chained on
/// again, everything after them dropped.
fn forged(world: &World, kept: usize, forged: usize) -> Vec<Row> {
    let mut liar = world.clone();
    liar.rows.truncate(kept);
    let from = kept - forged;
    let mut record = liar.rows[from].record();
    record.address = Some("made up".into());
    liar.rows[from].body = record.encode_whole().unwrap().body;
    liar.rechain(from);
    liar.rows
}

#[test]
fn a_forged_tail_before_the_next_anchor_is_not_confirmed() {
    for acknowledged in [false, true] {
        let mut world = World::new();
        if acknowledged {
            world.acknowledge(&[Problem::new(ProblemKind::Changed, 1, 1)]);
        }
        for upto in [10, 20, 25] {
            world.append_many(upto - world.rows.len());
            world.anchor();
        }
        world.append(event("audit.export"));
        let good = match acknowledged {
            true => Outcome::Acknowledged,
            false => Outcome::Ok,
        };
        let behind = (Outcome::Unconfirmed, vec![Reason::Behind]);
        let said = |world: &World, header: &ExportHeader, lines: &[Row]| {
            let file = text(&with_bounds(header.clone(), lines), lines);
            let checked = read(world, &file).unwrap();
            assert_eq!(checked.report.problems, []);
            outcome(&checked.report, &[world.view()], checked.now(i64::MAX))
        };

        // By number, from the record after an anchor on.
        let (mut number, lines) = export(&world, None, None, Some(11));
        number.service = export(&world, None, None, None).0.service;
        let kept = forged(&world, 15, 5);
        assert_eq!(said(&world, &number, &kept[10..]), behind);
        if !acknowledged {
            assert_eq!(said(&world, &number, &lines), (good, vec![]));
        }
        // A period with no start.
        let (whole, lines) = export(&world, None, None, None);
        let mut period = whole.clone();
        period.to = Some(world.rows[14].record().at);
        assert_eq!(said(&world, &period, &kept), behind);

        // Honest files: a whole one, and a period taken on to an anchor.
        assert_eq!(said(&world, &whole, &lines), (good, vec![]));
        assert_eq!(said(&world, &period, &world.rows[..20]), (good, vec![]));
        // The same whole file once the log has gone on past it.
        world.append_many(3);
        world.anchor();
        assert_eq!(said(&world, &whole, &lines), behind);
    }
}

#[test]
fn an_acknowledged_anchor_is_not_beyond_a_file_by_number() {
    // Restored to record 20 while an anchor at 60 is there.
    let mut world = World::with(20);
    world.anchor();
    world.append_many(40);
    world.anchor();
    let lost = *world.anchors.last().unwrap();
    world.rows.truncate(20);
    world.cut_head();
    world.append_many(2);
    world.acknowledge(&world.report().problems);
    world.anchor();
    world.append(event("audit.export"));
    let said = |world: &World, header: &ExportHeader, lines: &[Row]| {
        let (got, report) =
            answer(world, &text(&with_bounds(header.clone(), lines), lines)).unwrap();
        assert_eq!(report.problems, []);
        (got, report.later.map(|a| a.seq))
    };

    let (number, lines) = export(&world, None, None, Some(18));
    assert_eq!(said(&world, &number, &lines), (Outcome::Acknowledged, None));
    // A made-up end is told once the log has an anchor after it, and never `Ok`.
    let made_up = &forged(&world, 24, 1)[17..];
    assert_eq!(
        said(&world, &number, made_up),
        (Outcome::Acknowledged, None)
    );
    let mut later = world.clone();
    later.append_many(3);
    later.anchor();
    for lines in [&lines[..], made_up] {
        let behind = (Outcome::Unconfirmed, Some(27));
        assert_eq!(said(&later, &number, lines), behind);
    }

    // A period ended before or after the acknowledged anchor was made.
    world.anchors.retain(|a| a.created <= lost.created);
    let (mut period, lines) = export(&world, None, None, None);
    assert_eq!(said(&world, &period, &lines), (Outcome::Acknowledged, None));
    let twenty = world.rows[19].record().at;
    period.to = Some(twenty + 1);
    let behind = (Outcome::Unconfirmed, Some(60));
    assert_eq!(said(&world, &period, &lines[..21]), behind);
    period.to = Some(twenty);
    let whole = (Outcome::Ok, Some(60));
    assert_eq!(said(&world, &period, &lines[..20]), whole);
}

#[test]
fn an_anchor_of_another_repository_beyond_the_file_counts() {
    let mut world = World::with(20);
    world.anchor();
    world.append_many(5);
    let lines = world.rows[..22].to_vec();
    world.anchor();
    let mut header = export(&world, None, None, None).0;
    header.to = Some(lines[21].record().at);
    let file = text(&with_bounds(header, &lines), &lines);
    let [first, second] = [0, 1].map(|n| StoreView {
        anchors: vec![world.anchors[n]],
        ..StoreView::default()
    });
    for (views, expected) in [
        // Nothing in the first one tells that the log went on.
        (vec![first.clone()], Outcome::Ok),
        (vec![second.clone()], Outcome::Unconfirmed),
        (vec![first, second], Outcome::Unconfirmed),
    ] {
        let anchors = views.iter().flat_map(|v| v.anchors.clone()).collect();
        let checked = verify_export(file.as_bytes(), anchors, world.keys.clone()).unwrap();
        let (got, _) = outcome(&checked.report, &views, checked.now(i64::MAX));
        assert_eq!(got, expected, "{} repositories", views.len());
    }
}

#[test]
fn an_acknowledgement_without_its_seal_is_not_forgotten() {
    // A gap, its acknowledgement as record 9, and a file that begins after the
    // gap and holds the record.
    let mut world = World::with(6);
    world.anchor();
    world.rows.drain(2..4);
    let problems = world.report().problems;
    world.append_many(2);
    world.acknowledge(&problems);
    world.anchor();
    world.append(event("audit.export"));
    let (mut header, mut lines) = export(&world, None, None, Some(7));
    let said = |header: &ExportHeader, lines: &[Row], keys: &[SealKey]| {
        let file = text(header, lines);
        let checked = verify_export(file.as_bytes(), world.anchors.clone(), keys.to_vec()).unwrap();
        let (got, _) = outcome(&checked.report, &[world.view()], checked.now(i64::MAX));
        (
            got,
            checked.report.problems.len(),
            checked.report.unsealed_acknowledgements,
        )
    };
    let sealed = (Outcome::Acknowledged, 0, vec![]);
    let unsealed = (Outcome::Acknowledged, 0, vec![9]);
    assert_eq!(said(&header, &lines, &world.keys), sealed);
    // A repository connected later that has not sealed it yet.
    assert_eq!(said(&header, &lines, &[key(2, 0)]), unsealed);
    lines[2].seals.clear();
    assert_eq!(said(&header, &lines, &world.keys), unsealed);
    header.service.clear();
    assert_eq!(said(&header, &lines, &world.keys), unsealed);

    // An attempt that acknowledged nothing is an ordinary record.
    let mut world = World::with(3);
    for (kind, outcome) in [
        (RecordKind::Event, Done::Refused),
        (RecordKind::Event, Done::Started),
        (RecordKind::Outcome, Done::Failed),
        (RecordKind::Outcome, Done::Unknown),
    ] {
        let record = event(ACKNOWLEDGE_GAP);
        world.write(
            Record {
                kind,
                outcome,
                ..record
            },
            |_| Vec::new(),
        );
    }
    world.anchor();
    world.append(event("audit.export"));
    let (header, lines) = export(&world, None, None, None);
    let (got, report) = answer(&world, &text(&header, &lines)).unwrap();
    assert_eq!(got, Outcome::Ok);
    assert!(report.unsealed_acknowledgements.is_empty());
}

#[test]
fn an_acknowledged_log_that_ended_before_a_file_does_not_concern_it() {
    let mut world = World::with(2);
    let old = Anchor {
        log: [0xcd; 16],
        seq: 40,
        created: world.now,
        hash: [3; 32],
    };
    world.anchor();
    world.anchors.push(old);
    let problems = world.report().problems;
    world.acknowledge(&problems);
    world.now += 24 * HOUR;
    world.append_many(6);
    world.anchor();
    world.append(event("audit.export"));

    let (header, lines) = export(&world, None, None, None);
    let (got, report) = answer(&world, &text(&header, &lines)).unwrap();
    assert_eq!((got, report.earlier_logs.len()), (Outcome::Acknowledged, 0));

    let from = world.rows[4].record().at;
    let (header, lines) = export(&world, Some(from), None, None);
    let (got, report) = answer(&world, &text(&header, &lines)).unwrap();
    assert_eq!((got, report.earlier_logs.len()), (Outcome::Ok, 1));
}
