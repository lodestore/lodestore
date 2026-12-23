//! The recovery window and the plan of a recovery of a PostgreSQL stream
//! against an independent simulation of how PostgreSQL finds its files and
//! checks its timelines, on hostile chains. The subjects are
//! `pg_chain::window` and `pg_chain::plan_target`; the oracle is
//! `pg_chain::oracle`, which shares with them only names and position
//! arithmetic. An accepted target is reached from the files of its plan alone,
//! and a refused position is not reached from the whole archive, or lies in
//! the zone the model keeps back.
//!
//! The comparison is at the level of segments: a record longer than a segment
//! is not modelled, and the times of a window are the closing times of
//! segments, not of commits. For a target by time the generator gives the
//! source a clock, commits before and after the redo point of every base, wrong
//! zones in `STOP TIME` and a server clock that is behind, and no commit inside
//! the base of an accepted plan is later than the target. The clock of the
//! source is taken not to go back during a base backup. The oracle does not
//! know the names of restore points, so for a target by name only the
//! consistency of the base and the completeness of the files are checked.
//! What a real PostgreSQL does is checked by the tests of the agent and the
//! end-to-end tests.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use lodestore_format::pg_chain::oracle::{
    Hostile, Reached, SegFlags, bend_lines, chain_from_seed, commits_in_base, files_of,
    histories_of, keep_time, reaches_consistency, reaches_lsn, replay_end,
};
use lodestore_format::pg_chain::{
    BackupEndFact, BaseFact, BaseStateKind, BatchFact, ChainFacts, Gap, GapReason, HistoryFact,
    MAX_PLAN_FILES, SegmentFact, Target, TargetPlan, TargetRefusal, Window, plan_target, window,
};
use lodestore_format::pg_physical::{
    HistoryEntry, Lsn, MAX_TIMELINES, WalName, backup_file_name, end_segment, parse_wal_name,
    seg_start, segno_of, walfile_name,
};
use proptest::prelude::*;
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};

enum EndLookup<'a> {
    Missing,
    Conflict,
    One(&'a BackupEndFact),
}

fn end_of<'a>(facts: &'a ChainFacts, base: &BaseFact) -> EndLookup<'a> {
    let found: Vec<&BackupEndFact> = facts
        .backup_ends
        .iter()
        .filter(|e| e.start_lsn == base.start_lsn && e.start_tli == base.start_tli)
        .collect();
    match found.first() {
        None => EndLookup::Missing,
        Some(first)
            if found.iter().all(|e| {
                e.digest == first.digest
                    && e.stop_lsn == first.stop_lsn
                    && e.stop_tli == first.stop_tli
            }) =>
        {
            EndLookup::One(first)
        }
        Some(_) => EndLookup::Conflict,
    }
}

#[derive(Default)]
struct Tally {
    cases: AtomicUsize,
    restorable: AtomicUsize,
    waiting: AtomicUsize,
    broken: AtomicUsize,
    incomplete: AtomicUsize,
    gap_missing: AtomicUsize,
    gap_conflict: AtomicUsize,
    page_tli_inherited: AtomicUsize,
    page_tli_refused: AtomicUsize,
    unusable_tli: AtomicUsize,
    multi_tli: AtomicUsize,
    ambiguous: AtomicUsize,
    zone_probes: AtomicUsize,
    zone_reached: AtomicUsize,
    future_labels: AtomicUsize,
    hollow: AtomicUsize,
    target_probes: AtomicUsize,
    gap_probes: AtomicUsize,
    no_end: AtomicUsize,
}

fn bump(counter: &AtomicUsize) {
    counter.fetch_add(1, Ordering::Relaxed);
}

fn get(counter: &AtomicUsize) -> usize {
    counter.load(Ordering::Relaxed)
}

impl Tally {
    fn line(&self) -> String {
        format!(
            "pg_chain_props counters: cases={} restorable={} waiting={} broken={} incomplete={} \
             gap_missing={} gap_conflict={} page_tli_inherited={} page_tli_refused={} \
             unusable_tli={} multi_tli={} ambiguous={} \
             zone_probes={} zone_reached={} future_labels={} hollow={} target_probes={} \
             gap_probes={} no_end={}",
            get(&self.cases),
            get(&self.restorable),
            get(&self.waiting),
            get(&self.broken),
            get(&self.incomplete),
            get(&self.gap_missing),
            get(&self.gap_conflict),
            get(&self.page_tli_inherited),
            get(&self.page_tli_refused),
            get(&self.unusable_tli),
            get(&self.multi_tli),
            get(&self.ambiguous),
            get(&self.zone_probes),
            get(&self.zone_reached),
            get(&self.future_labels),
            get(&self.hollow),
            get(&self.target_probes),
            get(&self.gap_probes),
            get(&self.no_end),
        )
    }
}

fn all_tlis(facts: &ChainFacts) -> BTreeSet<u32> {
    let mut set: BTreeSet<u32> = BTreeSet::from([1]);
    set.extend(facts.segments.iter().map(|s| s.tli));
    set.extend(facts.histories.iter().map(|h| h.tli));
    set.extend(facts.bases.iter().map(|b| b.start_tli));
    set
}

/// The timeline whose file serves `segno` on the way to `target`.
fn serving(subject: &Subject<'_>, target: u32, segno: u64) -> Option<u32> {
    let seg = subject.h.facts.seg_size;
    let entries: &[HistoryEntry] = if target == 1 {
        &[]
    } else {
        &subject.histories.iter().find(|(t, _)| *t == target)?.1
    };
    let mut found = None;
    let mut begin = Lsn(0);
    for e in entries {
        if segno_of(begin, seg) <= segno {
            found = Some(e.parent_tli);
        }
        begin = e.switch_lsn;
    }
    if segno_of(begin, seg) <= segno {
        found = Some(target);
    }
    found
}

fn max_end(w: &Window) -> Option<Lsn> {
    w.intervals.iter().map(|i| i.end_lsn).max()
}

struct Subject<'a> {
    h: &'a Hostile,
    files: Vec<lodestore_format::pg_chain::oracle::OracleFile>,
    histories: Vec<(u32, Vec<HistoryEntry>)>,
}

impl Subject<'_> {
    fn consistency(&self, base: &BaseFact, end: &BackupEndFact, tli: u32) -> Reached {
        reaches_consistency(
            self.h.facts.seg_size,
            &self.files,
            &self.histories,
            base,
            end,
            tli,
        )
    }

    fn lsn(&self, base: &BaseFact, end: &BackupEndFact, tli: u32, lsn: Lsn) -> Reached {
        reaches_lsn(
            self.h.facts.seg_size,
            &self.files,
            &self.histories,
            base,
            end,
            tli,
            lsn,
        )
    }

    fn base(&self, id: u32) -> &BaseFact {
        self.h
            .facts
            .bases
            .iter()
            .find(|b| b.id == id)
            .expect("an interval names a base of the facts")
    }
}

fn check_window_shape(ctx: &str, w: &Window, max_cap: i64) {
    let mut last_end: Option<(u32, Lsn)> = None;
    for iv in &w.intervals {
        assert!(iv.start_lsn <= iv.end_lsn, "{ctx}: start after end {iv:?}");
        assert!(iv.max_target_lsn < iv.end_lsn, "{ctx}: max target {iv:?}");
        assert!(iv.start_time_ms <= iv.end_time_ms, "{ctx}: time {iv:?}");
        assert!(
            iv.end_time_ms <= max_cap,
            "{ctx}: a time beyond every verification: {iv:?}"
        );
        if let Some((tli, end)) = last_end
            && tli == iv.tli
        {
            assert!(end <= iv.start_lsn, "{ctx}: intervals overlap");
        }
        last_end = Some((iv.tli, iv.end_lsn));
    }
    for g in &w.gaps {
        assert!(g.after_lsn < g.before_lsn, "{ctx}: gap {g:?}");
        assert!(g.from_time_ms <= g.to_time_ms, "{ctx}: gap time {g:?}");
    }
    let json = serde_json::to_string(w).expect("a window serializes");
    let back: Window = serde_json::from_str(&json).expect("a window parses back");
    assert_eq!(&back, w, "{ctx}: serde round trip");
}

fn check_seed(seed: u64, tally: &Tally) {
    let ctx = format!("seed {seed}");
    let h = chain_from_seed(seed);
    let facts = &h.facts;
    let subject = Subject {
        files: files_of(&h),
        histories: histories_of(&h),
        h: &h,
    };
    let max_cap = facts
        .batches
        .iter()
        .map(|b| b.time_cap_ms)
        .max()
        .unwrap_or(0);
    bump(&tally.cases);
    for s in &facts.segments {
        let cap = facts
            .batches
            .iter()
            .find(|b| b.id == s.batch)
            .map_or(0, |b| b.time_cap_ms);
        if s.mtime_ms > cap {
            bump(&tally.future_labels);
        }
    }

    let tlis = all_tlis(facts);
    let none = window(facts, None);
    let by_tli: Vec<(u32, Window)> = tlis.iter().map(|&t| (t, window(facts, Some(t)))).collect();
    check_window_shape(&ctx, &none, max_cap);
    for (t, w) in &by_tli {
        check_window_shape(&format!("{ctx}, timeline {t}"), w, max_cap);
        assert_eq!(w.timeline, Some(*t), "{ctx}");
    }
    if none.timelines.len() >= 2 {
        bump(&tally.multi_tli);
    }
    for t in &none.timelines {
        assert_eq!(t.usable, path_of(facts, t.tli).is_some(), "{ctx}: {t:?}");
        if !t.usable {
            bump(&tally.unusable_tli);
        }
    }
    if none.ambiguous_timeline {
        bump(&tally.ambiguous);
    }

    // Assertions (1) and (2): what the model calls restorable, the oracle
    // reaches on the timeline named, and what it does not, the oracle reaches
    // on no timeline, however many files the stream has.
    assert_eq!(none.bases.len(), facts.bases.len(), "{ctx}");
    for state in &none.bases {
        let base = subject.base(state.base);
        let end = end_of(facts, base);
        match state.state {
            BaseStateKind::Restorable => {
                bump(&tally.restorable);
                let EndLookup::One(end) = end else {
                    panic!("{ctx}: restorable without a single .backup");
                };
                let tli = state.timeline.expect("restorable names a timeline");
                assert_eq!(
                    subject.consistency(base, end, tli),
                    Reached::Yes,
                    "{ctx}: base {} is restorable on {tli} but the oracle does not reach consistency",
                    base.id
                );
            }
            kind => {
                if kind == BaseStateKind::WaitingWal {
                    bump(&tally.waiting);
                } else {
                    bump(&tally.broken);
                    if !base.complete {
                        bump(&tally.incomplete);
                    }
                }
                match end {
                    EndLookup::One(end) if base.complete => {
                        for &t in &tlis {
                            assert_eq!(
                                subject.consistency(base, end, t),
                                Reached::No,
                                "{ctx}: base {} is {kind:?} but the oracle reaches consistency on {t}",
                                base.id
                            );
                        }
                    }
                    EndLookup::Missing => bump(&tally.no_end),
                    _ => {}
                }
            }
        }
    }

    // Assertions (3) and (4), on the window of every timeline and on the
    // one `None` picks.
    let windows = by_tli.iter().map(|(_, w)| w).chain(std::iter::once(&none));
    for w in windows {
        for g in &w.gaps {
            match g.reason {
                GapReason::MissingSegment => bump(&tally.gap_missing),
                GapReason::Conflict => bump(&tally.gap_conflict),
                GapReason::TimelineMismatch => bump(&tally.page_tli_refused),
            }
            let before = w
                .intervals
                .iter()
                .find(|iv| iv.tli == g.tli && iv.end_lsn == g.after_lsn)
                .unwrap_or_else(|| panic!("{ctx}: a gap with no interval before it: {g:?}"));
            let base = subject.base(before.base);
            let EndLookup::One(end) = end_of(facts, base) else {
                panic!("{ctx}: an interval of a base without one .backup");
            };
            let seg = facts.seg_size;
            for x in [
                g.after_lsn,
                Lsn(g.after_lsn.0 + 8),
                Lsn(g.after_lsn.0 + seg - 8),
                Lsn(g.after_lsn.0 + seg),
                Lsn(g.after_lsn.0 + 3 * seg + 40),
            ] {
                bump(&tally.gap_probes);
                assert_eq!(
                    subject.lsn(base, end, g.tli, x),
                    Reached::No,
                    "{ctx}: {x} is in or after the missing {} but the oracle reaches it",
                    g.name
                );
            }
        }
        for iv in &w.intervals {
            let base = subject.base(iv.base);
            let EndLookup::One(end) = end_of(facts, base) else {
                panic!("{ctx}: an interval of a base without one .backup");
            };
            assert_eq!(
                subject.consistency(base, end, iv.tli),
                Reached::Yes,
                "{ctx}: {iv:?}"
            );
            let seg = facts.seg_size;
            for segno in segno_of(base.start_lsn, seg)..segno_of(iv.end_lsn, seg) {
                let Some(t) = serving(&subject, iv.tli, segno) else {
                    continue;
                };
                if facts
                    .segments
                    .iter()
                    .any(|s| s.tli == t && s.segno == segno && s.page_tli < t)
                {
                    bump(&tally.page_tli_inherited);
                }
            }
            if iv.max_target_lsn < iv.start_lsn {
                // With no segment after the stop nothing after it is
                // archived; a stop on the start of the last segment may be
                // followed by a record that crosses into the missing next one.
                if iv.end_lsn == iv.start_lsn {
                    bump(&tally.hollow);
                    assert_eq!(
                        subject.lsn(base, end, iv.tli, iv.start_lsn),
                        Reached::No,
                        "{ctx}: a hollow interval {iv:?}"
                    );
                } else {
                    bump(&tally.zone_probes);
                    if subject.lsn(base, end, iv.tli, iv.start_lsn) == Reached::Yes {
                        bump(&tally.zone_reached);
                    }
                }
                continue;
            }
            let span = iv.max_target_lsn.0 - iv.start_lsn.0;
            for x in [
                iv.start_lsn.0,
                iv.start_lsn.0 + span / 4,
                iv.start_lsn.0 + span / 2,
                iv.start_lsn.0 + span / 4 * 3,
                iv.max_target_lsn.0,
            ] {
                bump(&tally.target_probes);
                assert_eq!(
                    subject.lsn(base, end, iv.tli, Lsn(x)),
                    Reached::Yes,
                    "{ctx}: {x:#x} is promised by {iv:?} but the oracle does not reach it"
                );
            }
            let zone = iv.end_lsn.0 - iv.max_target_lsn.0;
            for x in [
                iv.max_target_lsn.0 + 8,
                iv.max_target_lsn.0 + zone / 2,
                iv.end_lsn.0 - 8,
            ] {
                if x > iv.max_target_lsn.0 && x < iv.end_lsn.0 {
                    bump(&tally.zone_probes);
                    if subject.lsn(base, end, iv.tli, Lsn(x)) == Reached::Yes {
                        bump(&tally.zone_reached);
                    }
                }
            }
        }
    }

    // Assertion (5): without a timeline the window is the one that reaches
    // furthest, or says it cannot tell.
    let best = by_tli.iter().filter_map(|(_, w)| max_end(w)).max();
    assert_eq!(
        max_end(&none),
        best,
        "{ctx}: window(None) did not reach furthest"
    );
    if none.ambiguous_timeline {
        assert!(none.leaves.len() >= 2, "{ctx}");
        let mut expected = Vec::new();
        for leaf in &none.leaves {
            let w = by_tli.iter().find(|(t, _)| t == leaf).map(|(_, w)| w);
            expected.extend(
                w.expect("a leaf is a timeline of the facts")
                    .intervals
                    .clone(),
            );
        }
        assert_eq!(none.intervals, expected, "{ctx}: leaves");
    } else {
        assert!(none.leaves.len() <= 1, "{ctx}");
        if let Some(t) = none.timeline {
            let on = by_tli.iter().find(|(x, _)| *x == t).map(|(_, w)| w);
            assert_eq!(
                Some(&none.intervals),
                on.map(|w| &w.intervals),
                "{ctx}: the picked timeline"
            );
        }
    }
}

fn runner(cases: u32) -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            failure_persistence: Some(Box::new(FileFailurePersistence::Direct(
                "tests/proptest-regressions/pg_chain_props.txt",
            ))),
            ..Config::with_cases(cases)
        },
        TestRng::deterministic_rng(RngAlgorithm::ChaCha),
    )
}

#[test]
/// The window of a hostile chain against the oracle: a restorable base
/// reaches consistency, an unrestorable one does not on any timeline, every
/// position promised is reached from the base of its interval, nothing in or
/// after a hole is, and without a timeline the one that reaches furthest is
/// picked or the window says it is ambiguous.
fn pg_chain_window_agrees_with_recovery_oracle() {
    let tally = Tally::default();
    runner(256)
        .run(&any::<u64>(), |seed| {
            check_seed(seed, &tally);
            Ok(())
        })
        .unwrap_or_else(|e| panic!("{e}"));
    println!("{}", tally.line());
    let floors = [
        ("restorable", &tally.restorable, 200),
        ("waiting", &tally.waiting, 20),
        ("broken", &tally.broken, 20),
        ("incomplete", &tally.incomplete, 5),
        ("gap_missing", &tally.gap_missing, 50),
        ("gap_conflict", &tally.gap_conflict, 20),
        ("page_tli_inherited", &tally.page_tli_inherited, 20),
        ("page_tli_refused", &tally.page_tli_refused, 10),
        ("unusable_tli", &tally.unusable_tli, 10),
        ("multi_tli", &tally.multi_tli, 50),
        ("ambiguous", &tally.ambiguous, 10),
        ("zone_probes", &tally.zone_probes, 100),
        ("future_labels", &tally.future_labels, 20),
        ("hollow", &tally.hollow, 5),
        ("target_probes", &tally.target_probes, 500),
        ("gap_probes", &tally.gap_probes, 250),
    ];
    for (name, counter, floor) in floors {
        assert!(
            get(counter) >= floor,
            "the generator stopped producing `{name}`: {}",
            tally.line()
        );
    }
    assert!(
        get(&tally.zone_reached) > 0 && get(&tally.zone_reached) < get(&tally.zone_probes),
        "the conservative zone must hold both outcomes: {}",
        tally.line()
    );
}

// ---------------------------------------------------------------------------
// The plan of a target

#[derive(Default)]
struct PlanTally {
    accepted_lsn: AtomicUsize,
    accepted_latest: AtomicUsize,
    accepted_immediate: AtomicUsize,
    accepted_time: AtomicUsize,
    accepted_name: AtomicUsize,
    refused: AtomicUsize,
    zone: AtomicUsize,
    before_gap: AtomicUsize,
    mutations: AtomicUsize,
    // What made the only reason to refuse a stream the window calls clear.
    line_higher: AtomicUsize,
    line_lower: AtomicUsize,
    line_tail: AtomicUsize,
    line_no_history: AtomicUsize,
    line_known_only: AtomicUsize,
    line_announced: AtomicUsize,
    one_line: AtomicUsize,
    failover: AtomicUsize,
    in_doubt: AtomicUsize,
    /// A plan on a line with an ancestor in doubt that it does not depend on.
    above_doubt: AtomicUsize,
}

impl PlanTally {
    fn counters(&self) -> [(&'static str, &AtomicUsize, usize); 19] {
        [
            ("accepted_lsn", &self.accepted_lsn, 1),
            ("accepted_latest", &self.accepted_latest, 1),
            ("accepted_immediate", &self.accepted_immediate, 1),
            ("accepted_time", &self.accepted_time, 1),
            ("accepted_name", &self.accepted_name, 1),
            ("refused", &self.refused, 1),
            ("zone", &self.zone, 1),
            ("latest_before_gap", &self.before_gap, 1),
            ("mutations", &self.mutations, 1),
            ("line_higher", &self.line_higher, 10),
            ("line_lower", &self.line_lower, 10),
            ("line_tail", &self.line_tail, 10),
            ("line_no_history", &self.line_no_history, 10),
            ("line_known_only", &self.line_known_only, 10),
            ("line_announced", &self.line_announced, 10),
            ("one_line", &self.one_line, 10),
            ("failover", &self.failover, 10),
            ("in_doubt", &self.in_doubt, 10),
            ("above_doubt", &self.above_doubt, 10),
        ]
    }

    fn line(&self) -> String {
        let counters: Vec<String> = self
            .counters()
            .iter()
            .map(|(name, counter, _)| format!("{name}={}", get(counter)))
            .collect();
        format!("pg_chain_props plan counters: {}", counters.join(" "))
    }
}

/// The `(timeline, first segment)` of the line of `tli`, from the `.history`
/// facts alone. `None` when the history is missing, given twice with two
/// contents or not one PostgreSQL writes. What the files of its ancestors say
/// is not looked at, see [`doubted`].
fn path_of(facts: &ChainFacts, tli: u32) -> Option<Vec<(u32, u64)>> {
    if tli == 1 {
        return Some(vec![(1, 0)]);
    }
    let copies: Vec<&HistoryFact> = facts.histories.iter().filter(|h| h.tli == tli).collect();
    let first = copies.first()?;
    if copies
        .iter()
        .any(|h| h.digest != first.digest || h.entries != first.entries)
        || first.entries.is_empty()
    {
        return None;
    }
    let mut path = Vec::new();
    let (mut parent, mut switch) = (0, Lsn(0));
    for e in &first.entries {
        if e.parent_tli <= parent || e.parent_tli >= tli || e.switch_lsn < switch {
            return None;
        }
        path.push((e.parent_tli, segno_of(switch, facts.seg_size)));
        (parent, switch) = (e.parent_tli, e.switch_lsn);
    }
    path.push((tli, segno_of(switch, facts.seg_size)));
    Some(path)
}

/// The ancestors of `tli` a recovery from `base` over the WAL up to segment
/// `last` depends on although their past is in doubt: one of the timeline of
/// the base or of a file read, with a copy of its `.history` that is not what
/// the history of `tli` begins with or not the same as another copy.
fn doubted(facts: &ChainFacts, tli: u32, base: &BaseFact, last: u64) -> BTreeSet<u32> {
    let path = path_of(facts, tli).expect("a recovery is on a timeline with a line");
    let mut used = BTreeSet::from([base.start_tli]);
    used.extend(
        (segno_of(base.start_lsn, facts.seg_size)..=last)
            .filter_map(|n| path.iter().rev().find(|p| p.1 <= n).map(|p| p.0)),
    );
    used.remove(&tli);
    let own = facts.histories.iter().find(|h| h.tli == tli);
    used.retain(|&t| {
        let past: Vec<_> = own
            .iter()
            .flat_map(|h| &h.entries)
            .take_while(|e| e.parent_tli < t)
            .collect();
        let copies = || facts.histories.iter().filter(|h| h.tli == t && t >= 2);
        copies().any(|h| !h.entries.iter().eq(past.iter().copied()))
            || copies().any(|h| Some(h.digest) != copies().next().map(|c| c.digest))
    });
    used
}

/// The segments of `facts` and `known` that are not on the line of `tli`, or
/// all of them when it has none.
fn off_line(facts: &ChainFacts, known: &[(u32, u64)], tli: Option<u32>) -> BTreeSet<(u32, u64)> {
    let path = tli.and_then(|t| path_of(facts, t)).unwrap_or_default();
    let held = |t: u32, segno: u64| {
        path.iter().enumerate().any(|(i, &(own, begin))| {
            own == t && segno >= begin && path.get(i + 1).is_none_or(|&(_, next)| segno <= next)
        })
    };
    facts
        .segments
        .iter()
        .map(|s| (s.tli, s.segno))
        .chain(known.iter().copied())
        .filter(|&(t, segno)| !held(t, segno))
        .collect()
}

/// The timelines above `selected` that left its line before the end of its
/// last segment, from the facts alone: what a `.history` says, or a base backup on a
/// timeline no `.history` places.
fn left_line(facts: &ChainFacts, known: &[(u32, u64)], selected: u32) -> BTreeSet<u32> {
    let off = off_line(facts, known, Some(selected));
    let last = facts
        .segments
        .iter()
        .map(|s| (s.tli, s.segno))
        .chain(known.iter().copied())
        .filter(|s| !off.contains(s))
        .map(|s| s.1)
        .max();
    let Some(last) = last else {
        return BTreeSet::new();
    };
    let line = path_of(facts, selected).expect("the line picked has a history");
    let mut placed = BTreeSet::new();
    let mut left = BTreeSet::new();
    for h in facts.histories.iter().filter(|h| h.tli > selected) {
        let alone = ChainFacts {
            seg_size: facts.seg_size,
            histories: vec![h.clone()],
            ..ChainFacts::default()
        };
        let Some(other) = path_of(&alone, h.tli) else {
            continue;
        };
        placed.insert(h.tli);
        // The lines split where the first of the two begins its next timeline.
        let at = (0..).find(|&i| line.get(i).map(|e| e.0) != other.get(i).map(|e| e.0));
        let at = at.expect("two timelines have two lines");
        let split = [line.get(at), other.get(at)]
            .into_iter()
            .flatten()
            .map(|e| e.1)
            .min();
        // A whole last segment of the line goes on past a fork inside it. One
        // of the timeline before is only the first part of the segment.
        let exits = facts.histories.iter().filter(|o| o.tli == selected);
        let inside = at > 0
            && exits
                .chain([h])
                .flat_map(|o| &o.entries)
                .filter(|e| e.parent_tli == line[at - 1].0)
                .map(|e| e.switch_lsn)
                .min()
                .is_some_and(|fork| fork.0 % facts.seg_size != 0);
        let serves = line.iter().rev().find(|e| e.1 <= last).map(|e| e.0);
        let whole = facts
            .segments
            .iter()
            .map(|s| (s.tli, s.segno))
            .chain(known.iter().copied())
            .any(|s| Some(s) == serves.map(|t| (t, last)));
        let past = |split| last > split || (last == split && inside && whole);
        if at == 0 || split.is_some_and(past) {
            left.insert(h.tli);
        }
    }
    let based = facts.bases.iter().map(|b| b.start_tli);
    left.extend(
        based
            .chain(facts.backup_ends.iter().map(|e| e.start_tli))
            .filter(|t| *t > selected && !placed.contains(t)),
    );
    left
}

/// Positions, moments and the other targets around everything the window of a
/// timeline says.
fn targets_of(facts: &ChainFacts, w: &Window) -> Vec<Target> {
    let seg = facts.seg_size;
    let mut lsns: BTreeSet<u64> = BTreeSet::from([0, u64::MAX]);
    let mut times: BTreeSet<i64> = BTreeSet::new();
    let mut around = |x: u64| lsns.extend([x.saturating_sub(1), x, x + 1]);
    for iv in &w.intervals {
        let (start, max, end) = (iv.start_lsn.0, iv.max_target_lsn.0, iv.end_lsn.0);
        for x in [start, max, end, start + max.saturating_sub(start) / 2] {
            around(x);
        }
        for segno in (segno_of(iv.start_lsn, seg)..=segno_of(iv.end_lsn, seg)).take(6) {
            around(segno * seg);
        }
        let (from, to) = (iv.start_time_ms, iv.end_time_ms);
        times.extend([from, from + 999, from + 1000, from + 1001, to, to + 1]);
        times.insert(from + (to - from) / 2);
    }
    for g in &w.gaps {
        around(g.after_lsn.0);
        around(g.before_lsn.0);
    }
    let mut targets = vec![latest(), Target::Immediate, Target::Name];
    targets.extend(lsns.into_iter().map(|x| Target::Lsn(Lsn(x))));
    targets.extend(times.into_iter().map(Target::Time));
    targets
}

/// The names, batches and ends of an accepted plan.
fn check_plan_shape(ctx: &str, h: &Hostile, plan: &TargetPlan, target: &Target) {
    let facts = &h.facts;
    let seg = facts.seg_size;
    let base = facts
        .bases
        .iter()
        .find(|b| b.id == plan.base)
        .expect("a plan names a base of the facts");
    let path = path_of(facts, plan.timeline).expect("a planned timeline has a line");
    assert_eq!(
        plan.path,
        path.iter().map(|p| p.0).collect::<Vec<_>>(),
        "{ctx}"
    );
    let mut expected = segno_of(base.start_lsn, seg);
    for (name, batch) in &plan.files {
        let Some(WalName::Segment { tli, segno }) = parse_wal_name(name.as_bytes(), seg) else {
            panic!("{ctx}: {name} is no segment");
        };
        assert_eq!(segno, expected, "{ctx}: files in WAL order without a hole");
        expected += 1;
        // The newest timeline that has begun: no file of a parent from the
        // segment of a fork on.
        let serving = path.iter().rev().find(|p| p.1 <= segno).map(|p| p.0);
        assert_eq!(Some(tli), serving, "{ctx}: {name}");
        assert!(
            facts
                .segments
                .iter()
                .any(|s| s.tli == tli && s.segno == segno && s.batch == *batch),
            "{ctx}: {name} is not in batch {batch}"
        );
    }
    if *target == Target::Immediate {
        assert_eq!(end_segment(plan.stop_lsn, seg), Some(expected - 1), "{ctx}");
    }
    let numbers: BTreeSet<u32> = facts
        .histories
        .iter()
        .map(|f| f.tli)
        .filter(|&t| t >= 2)
        .collect();
    let named: Vec<String> = numbers
        .iter()
        .map(|&tli| WalName::History { tli }.file_name(seg))
        .collect();
    assert_eq!(
        plan.histories
            .iter()
            .map(|h| h.0.clone())
            .collect::<Vec<_>>(),
        named,
        "{ctx}: every .history once"
    );
    assert!(
        plan.files.len() + plan.histories.len() <= MAX_PLAN_FILES,
        "{ctx}"
    );
}

/// Nothing an accepted plan depends on is of a timeline whose past is in
/// doubt.
fn check_plan_past(ctx: &str, facts: &ChainFacts, plan: &TargetPlan, tally: &PlanTally) {
    let base = facts.bases.iter().find(|b| b.id == plan.base).unwrap();
    let last = segno_of(base.start_lsn, facts.seg_size) + plan.files.len() as u64 - 1;
    assert_eq!(
        doubted(facts, plan.timeline, base, last),
        BTreeSet::new(),
        "{ctx}: {plan:?}"
    );
    let lowest = BaseFact {
        start_lsn: Lsn(0),
        start_tli: plan.path[0],
        ..base.clone()
    };
    if !doubted(facts, plan.timeline, &lowest, last).is_empty() {
        bump(&tally.above_doubt);
    }
}

/// Every base the target could have been restored from depends on a timeline
/// whose past is in doubt; for the end of a backup, the newest one does.
fn check_doubt(ctx: &str, subject: &Subject<'_>, on: u32, target: &Target, named: u32) {
    let facts = &subject.h.facts;
    let seg = facts.seg_size;
    let mut found: Vec<(u64, Lsn, &BaseFact)> = Vec::new();
    for base in facts.bases.iter().filter(|b| b.complete) {
        let EndLookup::One(end) = end_of(facts, base) else {
            continue;
        };
        let end_of_wal = replay_end(seg, &subject.files, &subject.histories, base, end, on);
        let Some(end_of_wal) = end_of_wal else {
            continue;
        };
        if let Target::Lsn(x) = target
            && subject.lsn(base, end, on, *x) == Reached::No
        {
            continue;
        }
        found.push((segno_of(Lsn(end_of_wal.0 - 1), seg), end.stop_lsn, base));
    }
    let reach = found.iter().map(|f| f.0).max();
    match target {
        Target::Lsn(_) => {}
        Target::Immediate => {
            found.retain(|f| Some(f.0) == reach);
            let newest = found.iter().map(|f| f.1).max();
            found.retain(|f| Some(f.1) == newest);
            for f in &mut found {
                f.0 = end_segment(f.1, seg).expect("a base that restores has an end");
            }
        }
        Target::Time(_) => return,
        Target::Latest { .. } | Target::Name => found.retain(|f| Some(f.0) == reach),
    }
    assert!(!found.is_empty(), "{ctx}: nothing to refuse");
    let past: Vec<BTreeSet<u32>> = found
        .iter()
        .map(|&(last, _, base)| doubted(facts, on, base, last))
        .collect();
    assert!(
        past.iter().all(|p| !p.is_empty()) && past.iter().any(|p| p.contains(&named)),
        "{ctx}: refused for {named}, in doubt are {past:?}"
    );
}

/// The oracle on the files of an accepted plan alone.
fn check_plan_reached(
    ctx: &str,
    h: &Hostile,
    plan: &TargetPlan,
    target: &Target,
    tally: &PlanTally,
) {
    let seg = h.facts.seg_size;
    let only = planned_only(h, plan);
    let files = files_of(&only);
    let histories = histories_of(&only);
    let base = h.facts.bases.iter().find(|b| b.id == plan.base).unwrap();
    let EndLookup::One(end) = end_of(&h.facts, base) else {
        panic!("{ctx}: a base without one .backup");
    };
    assert_eq!(
        reaches_consistency(seg, &files, &histories, base, end, plan.timeline),
        Reached::Yes,
        "{ctx}: the plan does not reach consistency"
    );
    match target {
        Target::Lsn(x) => {
            bump(&tally.accepted_lsn);
            assert_eq!(plan.min_end_lsn, *x, "{ctx}");
            assert_eq!(
                reaches_lsn(seg, &files, &histories, base, end, plan.timeline, *x),
                Reached::Yes,
                "{ctx}: the plan does not reach the position"
            );
        }
        Target::Latest { .. } => {
            bump(&tally.accepted_latest);
            let replayed = |files: &[_]| {
                replay_end(seg, files, &histories, base, end, plan.timeline)
                    .is_some_and(|e| e >= plan.min_end_lsn)
            };
            assert!(replayed(&files), "{ctx}: the plan ends short of {plan:?}");
            // Without any one of its files it falls short.
            let n = plan.files.len();
            let gone: BTreeSet<usize> = if n <= 4 {
                (0..n).collect()
            } else {
                BTreeSet::from([0, n / 2, n - 1])
            };
            for i in gone {
                bump(&tally.mutations);
                let mut short = files.clone();
                short.retain(|f| f.name != plan.files[i].0);
                assert!(
                    !replayed(&short),
                    "{ctx}: {} can go and the recovery still counts as complete",
                    plan.files[i].0
                );
            }
        }
        Target::Immediate => bump(&tally.accepted_immediate),
        Target::Time(_) => bump(&tally.accepted_time),
        Target::Name => bump(&tally.accepted_name),
    }
}

/// Counts what alone made a refusal the window has no name for.
fn count_line(facts: &ChainFacts, known: &[(u32, u64)], selected: u32, tally: &PlanTally) {
    let off = off_line(facts, known, Some(selected));
    let line: Vec<u32> = path_of(facts, selected)
        .into_iter()
        .flatten()
        .map(|p| p.0)
        .collect();
    let all = |wanted: &dyn Fn(u32) -> bool| off.iter().all(|&(t, _)| wanted(t));
    if all(&|t| t > selected) {
        bump(&tally.line_higher);
    }
    if all(&|t| t < selected && !line.contains(&t)) {
        bump(&tally.line_lower);
    }
    if all(&|t| t != selected && line.contains(&t)) {
        bump(&tally.line_tail);
    }
    if all(&|t| path_of(facts, t).is_none()) {
        bump(&tally.line_no_history);
    }
    if off_line(facts, &[], Some(selected)).is_empty() {
        bump(&tally.line_known_only);
    }
}

fn check_plan_seed(seed: u64, tally: &PlanTally) {
    let mut h = chain_from_seed(seed);
    let known = bend_lines(&mut h, seed);
    let facts = &h.facts;
    let subject = Subject {
        files: files_of(&h),
        histories: histories_of(&h),
        h: &h,
    };
    let none = window(facts, None);
    let mut tlis = all_tlis(facts);
    tlis.extend(known.iter().map(|k| k.0));
    let by_tli: BTreeMap<u32, Window> = tlis.iter().map(|&t| (t, window(facts, Some(t)))).collect();

    for timeline in std::iter::once(None).chain(tlis.iter().copied().map(Some)) {
        let w = timeline.map_or(&none, |t| &by_tli[&t]);
        let mut targets = targets_of(facts, w);
        let mut i = 0;
        while let Some(target) = targets.get(i).cloned() {
            i += 1;
            let ctx = format!("seed {seed}, timeline {timeline:?}, {target:?}");
            let result = plan_target(facts, &known, timeline, &target);
            if timeline.is_none() && w.ambiguous_timeline {
                assert!(
                    matches!(result, Err(TargetRefusal::TimelineAmbiguous { .. })),
                    "{ctx}: the window is ambiguous, the plan is {result:?}"
                );
            }
            // The timeline the target was judged on.
            let on = timeline.or(none.timeline);
            match result {
                Ok(plan) => {
                    assert_eq!(Some(plan.timeline), on, "{ctx}");
                    if timeline.is_none() {
                        assert_eq!(
                            off_line(facts, &known, on),
                            BTreeSet::new(),
                            "{ctx}: a segment off the line of an accepted plan"
                        );
                        assert_eq!(
                            left_line(facts, &known, plan.timeline),
                            BTreeSet::new(),
                            "{ctx}: a newer timeline left the line of an accepted plan"
                        );
                        if target == latest() {
                            bump(if plan.path.len() == 1 {
                                &tally.one_line
                            } else {
                                &tally.failover
                            });
                        }
                    }
                    check_plan_shape(&ctx, &h, &plan, &target);
                    check_plan_past(&ctx, facts, &plan, tally);
                    check_plan_reached(&ctx, &h, &plan, &target, tally);
                }
                Err(TargetRefusal::TimelineAmbiguous {
                    selected,
                    others,
                    no_history,
                }) => {
                    bump(&tally.refused);
                    assert_eq!(timeline, None, "{ctx}: a timeline was asked for");
                    assert_eq!(selected, none.timeline, "{ctx}");
                    let off = off_line(facts, &known, selected);
                    let left = selected.map_or_else(BTreeSet::new, |t| left_line(facts, &known, t));
                    assert!(
                        !off.is_empty() || !left.is_empty() || none.ambiguous_timeline,
                        "{ctx}: refused with one line"
                    );
                    let mut expected: BTreeSet<u32> = off.iter().map(|o| o.0).collect();
                    expected.extend(&left);
                    if none.ambiguous_timeline {
                        expected.extend(none.leaves.iter().filter(|&&t| Some(t) != selected));
                    }
                    assert_eq!(others, Vec::from_iter(expected), "{ctx}");
                    let lost: Vec<u32> = others
                        .iter()
                        .copied()
                        .filter(|&t| path_of(facts, t).is_none())
                        .collect();
                    assert_eq!(no_history, lost, "{ctx}");
                    if target == latest() && !none.ambiguous_timeline && off.is_empty() {
                        bump(&tally.line_announced);
                    } else if target == latest()
                        && !none.ambiguous_timeline
                        && let Some(selected) = selected
                    {
                        count_line(facts, &known, selected, tally);
                    }
                }
                Err(TargetRefusal::HistoryInDoubt { tli }) => {
                    bump(&tally.in_doubt);
                    let on = on.expect("a line in doubt is the line of a timeline");
                    check_doubt(&ctx, &subject, on, &target, tli);
                }
                Err(TargetRefusal::LatestBeforeGap(gap)) => {
                    bump(&tally.before_gap);
                    let beyond = segno_of(gap.after_lsn, facts.seg_size);
                    let on = on.expect("a gap is on a timeline");
                    let off = off_line(facts, &known, Some(on));
                    assert!(
                        facts
                            .segments
                            .iter()
                            .map(|s| (s.tli, s.segno))
                            .chain(known.iter().copied())
                            .any(|s| s.1 >= beyond && !off.contains(&s)),
                        "{ctx}: nothing of the line beyond {gap:?}"
                    );
                    // Consent to this gap settles it.
                    let consent = Target::Latest {
                        accept_gap: Some(gap.name.clone()),
                    };
                    assert_eq!(target, latest(), "{ctx}: consent to the gap was not taken");
                    let agreed = plan_target(facts, &known, timeline, &consent);
                    assert!(
                        matches!(agreed, Ok(_) | Err(TargetRefusal::HistoryInDoubt { .. })),
                        "{ctx}: with consent {agreed:?}"
                    );
                    targets.push(consent);
                }
                Err(refusal) => {
                    bump(&tally.refused);
                    let tried: Vec<u32> =
                        on.map_or_else(|| tlis.iter().copied().collect(), |t| vec![t]);
                    let complete = facts.bases.iter().filter(|b| b.complete);
                    for base in complete {
                        let EndLookup::One(end) = end_of(facts, base) else {
                            continue;
                        };
                        for &t in &tried {
                            match target {
                                Target::Lsn(x) => {
                                    if subject.lsn(base, end, t, x) == Reached::Yes {
                                        let kept_back = by_tli[&t]
                                            .intervals
                                            .iter()
                                            .any(|iv| iv.max_target_lsn < x && x <= iv.end_lsn);
                                        assert!(
                                            kept_back,
                                            "{ctx}: {refusal:?}, but base {} reaches it on {t}",
                                            base.id
                                        );
                                        bump(&tally.zone);
                                    }
                                }
                                Target::Latest { .. } | Target::Immediate if timeline.is_some() => {
                                    assert_eq!(
                                        subject.consistency(base, end, t),
                                        Reached::No,
                                        "{ctx}: {refusal:?}, but base {} restores",
                                        base.id
                                    );
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
/// The plan of every kind of target on hostile chains against the oracle: an
/// accepted one is reached from the files of the plan alone and no file of a
/// plan of the latest position can be left out, a refused position is not
/// reached from the whole archive or lies in the zone the model keeps back,
/// and without a timeline a plan is made only on the single line of the
/// stream.
fn pg_chain_plan_agrees_with_recovery_oracle() {
    let tally = PlanTally::default();
    // The streams with more than one line are a small part of the seeds.
    runner(1024)
        .run(&any::<u64>(), |seed| {
            check_plan_seed(seed, &tally);
            Ok(())
        })
        .unwrap_or_else(|e| panic!("{e}"));
    println!("{}", tally.line());
    for (name, counter, floor) in tally.counters() {
        assert!(
            get(counter) >= floor,
            "the generator stopped producing `{name}`: {}",
            tally.line()
        );
    }
}

#[derive(Default)]
struct TimeTally {
    accepted: AtomicUsize,
    /// A newer base that ended before the target by the capped `STOP TIME`
    /// holds a later commit.
    dodged: AtomicUsize,
    /// The latest commit in the base taken is from before its redo point.
    before_redo: AtomicUsize,
}

fn check_time_seed(seed: u64, tally: &TimeTally) {
    let mut h = chain_from_seed(seed);
    let known = bend_lines(&mut h, seed);
    let commits = keep_time(&mut h, seed, false);
    let facts = &h.facts;
    let histories = histories_of(&h);
    let cap = |batch: u32| {
        let of = facts.batches.iter().find(|b| b.id == batch);
        of.map_or(0, |b| b.time_cap_ms)
    };

    let mut times: BTreeSet<i64> = BTreeSet::new();
    let mut around = |t: i64| times.extend([t - 1, t, t + 1]);
    commits.iter().for_each(|c| around(c.time_ms));
    for e in &facts.backup_ends {
        for stop in e.stop_time_ms.into_iter() {
            around(stop + 1000);
            around(stop.min(cap(e.batch)) + 1000);
        }
    }
    for s in facts.segments.iter().filter(|s| s.mtime_ms < i64::MAX) {
        around(s.mtime_ms);
    }

    for timeline in std::iter::once(None).chain(all_tlis(facts).into_iter().map(Some)) {
        for &t in &times {
            let Ok(plan) = plan_target(facts, &known, timeline, &Target::Time(t)) else {
                continue;
            };
            let ctx = format!("seed {seed}, timeline {timeline:?}, time {t}");
            bump(&tally.accepted);
            let inside = |base: &BaseFact| match end_of(facts, base) {
                EndLookup::One(end) => commits_in_base(&histories, &commits, end, plan.timeline),
                _ => Vec::new(),
            };
            let base = facts.bases.iter().find(|b| b.id == plan.base).unwrap();
            let held = inside(base);
            if let Some(late) = held.iter().find(|c| c.time_ms > t) {
                panic!("{ctx}: base {} already holds {late:?}", base.id);
            }
            if held
                .iter()
                .max_by_key(|c| c.time_ms)
                .is_some_and(|c| c.lsn < base.checkpoint_lsn)
            {
                bump(&tally.before_redo);
            }
            let tempting = facts.bases.iter().any(|b| {
                let EndLookup::One(end) = end_of(facts, b) else {
                    return false;
                };
                let shown = end.stop_time_ms.unwrap_or(b.time_ms).min(cap(end.batch));
                b.start_tli == base.start_tli
                    && end.stop_lsn > plan.stop_lsn
                    && shown + 1000 <= t
                    && inside(b).iter().any(|c| c.time_ms > t)
            });
            if tempting {
                bump(&tally.dodged);
            }
        }
    }
}

#[test]
/// A restore to a moment starts from a base without a single commit after the
/// moment, whatever the clocks of the source and the server and the zone of
/// `STOP TIME` are: PostgreSQL cannot take such a commit back and would stop at
/// the next one as if nothing was wrong.
fn pg_chain_time_plan_holds_no_later_commit() {
    let tally = TimeTally::default();
    runner(512)
        .run(&any::<u64>(), |seed| {
            check_time_seed(seed, &tally);
            Ok(())
        })
        .unwrap_or_else(|e| panic!("{e}"));
    let counters = [
        ("accepted", &tally.accepted, 1000),
        ("dodged", &tally.dodged, 50),
        ("before_redo", &tally.before_redo, 50),
    ];
    for (name, counter, floor) in counters {
        println!("pg_chain_props time counters: {name}={}", get(counter));
        assert!(
            get(counter) >= floor,
            "the generator stopped producing `{name}`: {}",
            get(counter)
        );
    }
}

#[derive(Default)]
struct HonestTally {
    planned: AtomicUsize,
    /// An older base would have been a restore of the same moment.
    several: AtomicUsize,
    in_doubt: AtomicUsize,
}

fn check_honest_seed(seed: u64, tally: &HonestTally) {
    let mut h = chain_from_seed(seed);
    let known = bend_lines(&mut h, seed);
    keep_time(&mut h, seed, true);
    let facts = &h.facts;
    let subject = Subject {
        files: files_of(&h),
        histories: histories_of(&h),
        h: &h,
    };
    let seg = facts.seg_size;

    for tli in all_tlis(facts) {
        let Some(path) = path_of(facts, tli) else {
            continue;
        };
        let closed = |segno: u64| {
            let on = path.iter().rev().find(|p| p.1 <= segno)?.0;
            let mut files = facts.segments.iter();
            let file = files.find(|s| s.tli == on && s.segno == segno)?;
            Some(file.mtime_ms)
        };
        // Every base that restores on the line, with the moments it is good
        // for: from its end, past the millisecond and the second its times are
        // cut to, to the close of the last file of its replay.
        let bases: Vec<_> = facts
            .bases
            .iter()
            .filter(|b| b.complete)
            .filter_map(|b| {
                let EndLookup::One(end) = end_of(facts, b) else {
                    return None;
                };
                let (files, histories) = (&subject.files, &subject.histories);
                let to = replay_end(seg, files, histories, b, end, tli)?;
                let last = segno_of(Lsn(to.0 - 1), seg);
                let ended = closed(segno_of(Lsn(end.stop_lsn.0 - 1), seg))?;
                let from = (ended + 1).max(end.stop_time_ms? + 1000);
                Some((b, end.stop_lsn, from, closed(last)?, last))
            })
            .collect();
        let times: BTreeSet<i64> = bases
            .iter()
            .flat_map(|b| [b.2, b.2 + 1, b.3 - 1, b.3])
            .collect();
        for t in times {
            let good = || bases.iter().filter(|b| b.2 <= t && t <= b.3);
            let Some(newest) = good().map(|b| b.1).max() else {
                continue;
            };
            let ctx = format!("seed {seed}, timeline {tli}, time {t}");
            match plan_target(facts, &known, Some(tli), &Target::Time(t)) {
                Ok(plan) => {
                    bump(&tally.planned);
                    // A newer one is as good: that it holds no later commit is
                    // what the test above checks.
                    assert!(plan.stop_lsn >= newest, "{ctx}: an older base: {plan:?}");
                    if good().any(|b| b.1 < newest) {
                        bump(&tally.several);
                    }
                }
                Err(TargetRefusal::HistoryInDoubt { .. }) => {
                    bump(&tally.in_doubt);
                    for (base, _, _, _, last) in good() {
                        let past = doubted(facts, tli, base, *last);
                        assert!(!past.is_empty(), "{ctx}: base {} is sound", base.id);
                    }
                }
                Err(why) => panic!("{ctx}: refused as {why:?}"),
            }
        }
    }
}

#[test]
/// When every clock is right, a moment the archive covers is not refused, and
/// its restore starts from the newest base that had ended by then.
fn pg_chain_time_plan_takes_the_newest_base_of_honest_clocks() {
    let tally = HonestTally::default();
    runner(4096)
        .run(&any::<u64>(), |seed| {
            check_honest_seed(seed, &tally);
            Ok(())
        })
        .unwrap_or_else(|e| panic!("{e}"));
    let counters = [
        ("planned", &tally.planned, 4000),
        ("several", &tally.several, 1000),
        ("in_doubt", &tally.in_doubt, 5),
    ];
    for (name, counter, floor) in counters {
        println!("pg_chain_props honest counters: {name}={}", get(counter));
        assert!(
            get(counter) >= floor,
            "the generator stopped producing `{name}`: {}",
            get(counter)
        );
    }
}

// ---------------------------------------------------------------------------
// Fixed cases

const SEG: u64 = 16 << 20;

fn at(segno: u64, offset: u64) -> Lsn {
    Lsn(seg_start(segno, SEG).expect("small").0 + offset)
}

fn digest(tli: u32, segno: u64, version: u8) -> [u8; 32] {
    let mut d = [0u8; 32];
    d[..4].copy_from_slice(&tli.to_le_bytes());
    d[4..12].copy_from_slice(&segno.to_le_bytes());
    d[12] = version;
    d
}

#[derive(Clone)]
struct Fx {
    h: Hostile,
}

impl Fx {
    fn new() -> Fx {
        Fx {
            h: Hostile {
                facts: ChainFacts {
                    seg_size: SEG,
                    batches: vec![
                        BatchFact {
                            id: 0,
                            time_cap_ms: 1_000_000,
                        },
                        BatchFact {
                            id: 1,
                            time_cap_ms: 2_000_000,
                        },
                    ],
                    ..ChainFacts::default()
                },
                flags: Default::default(),
            },
        }
    }

    fn seg(&mut self, tli: u32, segno: u64, version: u8, batch: u32, mtime_ms: i64) -> &mut Fx {
        self.h.facts.segments.push(SegmentFact {
            tli,
            segno,
            page_tli: tli,
            digest: digest(tli, segno, version),
            mtime_ms,
            batch,
        });
        self
    }

    /// Sets the timeline of the first page of every copy of a segment.
    fn page(&mut self, tli: u32, segno: u64, page_tli: u32) -> &mut Fx {
        for s in &mut self.h.facts.segments {
            if s.tli == tli && s.segno == segno {
                s.page_tli = page_tli;
            }
        }
        self
    }

    fn segs(&mut self, tli: u32, range: std::ops::RangeInclusive<u64>) -> &mut Fx {
        for segno in range {
            self.seg(tli, segno, 0, 0, i64::try_from(segno).unwrap_or(0) * 1000);
        }
        self
    }

    fn hist(&mut self, tli: u32, parents: &[(u32, Lsn)], version: u8) -> &mut Fx {
        let entries = parents
            .iter()
            .map(|&(parent_tli, switch_lsn)| HistoryEntry {
                parent_tli,
                switch_lsn,
                reason: "no recovery target specified".into(),
            })
            .collect();
        self.h.facts.histories.push(HistoryFact {
            tli,
            digest: digest(tli, 0, version),
            entries,
            batch: 0,
        });
        self
    }

    fn flag(&mut self, tli: u32, segno: u64, flags: SegFlags) -> &mut Fx {
        self.h.flags.insert((tli, segno), flags);
        self
    }

    fn base(&mut self, id: u32, tli: u32, start: Lsn, stop: Lsn) -> &mut Fx {
        self.h.facts.bases.push(BaseFact {
            id,
            start_lsn: start,
            start_tli: tli,
            checkpoint_lsn: start,
            time_ms: 10,
            complete: true,
        });
        self.backup(tli, start, stop, 0)
    }

    fn backup(&mut self, tli: u32, start: Lsn, stop: Lsn, version: u8) -> &mut Fx {
        self.h.facts.backup_ends.push(BackupEndFact {
            name: backup_file_name(tli, start, SEG),
            digest: digest(tli, start.0, 100 + version),
            start_lsn: start,
            start_tli: tli,
            stop_lsn: stop,
            stop_tli: tli,
            stop_time_ms: None,
            batch: 0,
        });
        self
    }

    fn window(&self, tli: Option<u32>) -> Window {
        window(&self.h.facts, tli)
    }

    fn plan(
        &self,
        known: &[(u32, u64)],
        tli: Option<u32>,
        target: Target,
    ) -> Result<TargetPlan, TargetRefusal> {
        plan_target(&self.h.facts, known, tli, &target)
    }

    /// Runs the oracle on the files of the plan alone.
    fn planned(&self, plan: &TargetPlan, lsn: Option<Lsn>) -> Reached {
        let only = Fx {
            h: planned_only(&self.h, plan),
        };
        only.oracle(plan.base, plan.timeline, lsn)
    }

    fn oracle(&self, base: u32, tli: u32, lsn: Option<Lsn>) -> Reached {
        let files = files_of(&self.h);
        let histories = histories_of(&self.h);
        let b = self.h.facts.bases.iter().find(|b| b.id == base).unwrap();
        let EndLookup::One(end) = end_of(&self.h.facts, b) else {
            panic!("no single .backup");
        };
        match lsn {
            None => reaches_consistency(SEG, &files, &histories, b, end, tli),
            Some(x) => reaches_lsn(SEG, &files, &histories, b, end, tli, x),
        }
    }
}

/// `h` with only the files the plan names, each from the batch it names.
fn planned_only(h: &Hostile, plan: &TargetPlan) -> Hostile {
    let seg_size = h.facts.seg_size;
    let files: BTreeSet<(&str, u32)> = plan.files.iter().map(|(n, b)| (n.as_str(), *b)).collect();
    let histories: BTreeSet<(&str, u32)> = plan
        .histories
        .iter()
        .map(|(n, b)| (n.as_str(), *b))
        .collect();
    let mut only = h.clone();
    only.facts
        .segments
        .retain(|s| files.contains(&(walfile_name(s.tli, s.segno, seg_size).as_str(), s.batch)));
    only.facts.histories.retain(|f| {
        let name = WalName::History { tli: f.tli }.file_name(seg_size);
        histories.contains(&(name.as_str(), f.batch))
    });
    only
}

/// The segment names of `tli` in `range`, all from batch 0.
fn names(tli: u32, range: std::ops::RangeInclusive<u64>) -> Vec<(String, u32)> {
    range.map(|n| (walfile_name(tli, n, SEG), 0)).collect()
}

fn state(w: &Window, base: u32) -> (BaseStateKind, Option<u32>) {
    let s = w.bases.iter().find(|s| s.base == base).unwrap();
    (s.state, s.timeline)
}

#[test]
fn pg_chain_fixed_cases() {
    // 1. One timeline, no hole: the interval runs from the stop of the base to
    // the end of the last segment and promises positions up to the start of
    // the segment before it: the first record after a position may start in
    // the last segment and cross into the next one.
    let mut fx = Fx::new();
    fx.segs(1, 10..=20).base(0, 1, at(10, 100), at(11, 200));
    let w = fx.window(None);
    assert_eq!(w.timeline, Some(1));
    assert!(!w.ambiguous_timeline);
    assert_eq!(w.leaves, vec![1]);
    assert_eq!(state(&w, 0), (BaseStateKind::Restorable, Some(1)));
    assert_eq!(w.intervals.len(), 1);
    let iv = &w.intervals[0];
    assert_eq!(
        (iv.start_lsn, iv.end_lsn, iv.max_target_lsn, iv.base),
        (at(11, 200), at(21, 0), at(19, 0), 0)
    );
    assert!(w.gaps.is_empty());
    assert_eq!(
        w.last_segment.as_ref().map(|l| l.0.clone()),
        Some(walfile_name(1, 20, SEG))
    );
    assert_eq!(fx.oracle(0, 1, None), Reached::Yes);
    assert_eq!(fx.oracle(0, 1, Some(at(19, 0))), Reached::Yes);

    // 2. A segment missing in the middle: the interval ends before it, a gap
    // names it, and the oracle stops there.
    let mut fx = Fx::new();
    fx.segs(1, 10..=14)
        .segs(1, 16..=20)
        .base(0, 1, at(10, 100), at(11, 200));
    let w = fx.window(None);
    let iv = &w.intervals[0];
    assert_eq!((iv.end_lsn, iv.max_target_lsn), (at(15, 0), at(13, 0)));
    assert_eq!(w.gaps.len(), 1);
    let g = &w.gaps[0];
    assert_eq!(g.reason, GapReason::MissingSegment);
    assert_eq!(g.name, walfile_name(1, 15, SEG));
    assert_eq!((g.after_lsn, g.before_lsn), (at(15, 0), at(16, 0)));
    assert_eq!(fx.oracle(0, 1, Some(at(13, 0))), Reached::Yes);
    assert_eq!(fx.oracle(0, 1, Some(at(14, 0))), Reached::Yes);
    assert_eq!(fx.oracle(0, 1, Some(at(15, 0))), Reached::No);
    assert_eq!(fx.oracle(0, 1, Some(at(18, 0))), Reached::No);

    // 3. The first segment of the base missing: waiting, no window.
    let mut fx = Fx::new();
    fx.segs(1, 11..=20).base(0, 1, at(10, 100), at(11, 200));
    let w = fx.window(None);
    assert_eq!(state(&w, 0), (BaseStateKind::WaitingWal, Some(1)));
    assert!(w.intervals.is_empty());
    assert_eq!(fx.oracle(0, 1, None), Reached::No);

    // 4. A `.backup` given twice with two digests: broken. An incomplete
    // base: broken. No `.backup` yet: waiting.
    let mut fx = Fx::new();
    fx.segs(1, 10..=20)
        .base(0, 1, at(10, 100), at(11, 200))
        .backup(1, at(10, 100), at(11, 200), 1)
        .base(1, 1, at(10, 300), at(11, 400));
    fx.h.facts.bases[1].complete = false;
    fx.h.facts.bases.push(BaseFact {
        id: 2,
        start_lsn: at(10, 500),
        start_tli: 1,
        checkpoint_lsn: at(10, 500),
        time_ms: 10,
        complete: true,
    });
    let w = fx.window(None);
    assert_eq!(state(&w, 0).0, BaseStateKind::Broken);
    assert_eq!(state(&w, 1).0, BaseStateKind::Broken);
    assert_eq!(state(&w, 2).0, BaseStateKind::WaitingWal);
    assert_eq!(w.bases[2].stop_lsn, None);
    assert!(w.intervals.is_empty());

    // 5. A stop exactly on a segment boundary: the last segment is the one
    // before it. With no segment after it the interval promises no position
    // and the oracle agrees. With only the next segment it still promises
    // none: the first record after the stop starts after the page header of
    // that segment and may cross into the one after it. With both, it
    // promises the stop.
    assert_eq!(end_segment(at(12, 0), SEG), Some(11));
    let mut fx = Fx::new();
    fx.segs(1, 10..=11).base(0, 1, at(10, 100), at(12, 0));
    let w = fx.window(None);
    assert_eq!(state(&w, 0), (BaseStateKind::Restorable, Some(1)));
    let iv = &w.intervals[0];
    assert_eq!((iv.start_lsn, iv.end_lsn), (at(12, 0), at(12, 0)));
    assert!(iv.max_target_lsn < iv.start_lsn);
    assert_eq!(fx.oracle(0, 1, None), Reached::Yes);
    assert_eq!(fx.oracle(0, 1, Some(at(12, 0))), Reached::No);
    fx.segs(1, 12..=12).flag(
        1,
        12,
        SegFlags {
            ends_mid_record_at: Some(40),
            switch_tail_at: None,
        },
    );
    let w = fx.window(None);
    let iv = &w.intervals[0];
    assert_eq!((iv.start_lsn, iv.end_lsn), (at(12, 0), at(13, 0)));
    assert!(iv.max_target_lsn < iv.start_lsn);
    assert_eq!(fx.oracle(0, 1, Some(at(12, 0))), Reached::No);
    fx.segs(1, 13..=13);
    let w = fx.window(None);
    let iv = &w.intervals[0];
    assert_eq!(iv.max_target_lsn, at(12, 0));
    assert_eq!(fx.oracle(0, 1, Some(at(12, 0))), Reached::Yes);

    // 6. A phantom newest timeline: its history is archived, none of its
    // files are, and the line that continues is picked.
    let fork = at(15, 512);
    let mut fx = Fx::new();
    fx.segs(1, 10..=20)
        .hist(2, &[(1, fork)], 0)
        .base(0, 1, at(10, 100), at(11, 200));
    let w = fx.window(None);
    assert_eq!(w.timeline, Some(1));
    assert!(!w.ambiguous_timeline);
    assert_eq!(w.leaves, vec![1]);
    assert!(w.timelines.iter().any(|t| t.tli == 2 && t.usable));
    assert_eq!(w.intervals[0].end_lsn, at(21, 0));

    // 7. The child's first segment missing is a hole even when the parent has
    // that file: PostgreSQL would take the parent's, which has diverged.
    let w2 = fx.window(Some(2));
    assert_eq!(w2.timeline, Some(2));
    assert_eq!(w2.intervals[0].end_lsn, at(15, 0));
    assert_eq!(w2.gaps.len(), 0, "no data after the hole, so no gap yet");
    fx.segs(2, 16..=18);
    let w2 = fx.window(Some(2));
    assert_eq!(w2.gaps.len(), 1);
    assert_eq!(w2.gaps[0].name, walfile_name(2, 15, SEG));
    assert_eq!(w2.gaps[0].reason, GapReason::MissingSegment);
    assert_eq!(fx.oracle(0, 2, Some(at(15, 0))), Reached::No);
    assert_eq!(fx.oracle(0, 2, Some(at(14, 0))), Reached::Yes);

    // 8. Two lines with files of their own after the fork: ambiguous, both
    // intervals.
    let mut fx = Fx::new();
    fx.segs(1, 10..=20)
        .segs(2, 15..=20)
        .hist(2, &[(1, fork)], 0)
        .base(0, 1, at(10, 100), at(11, 200));
    let w = fx.window(None);
    assert!(w.ambiguous_timeline);
    assert_eq!(w.leaves, vec![1, 2]);
    let tlis: BTreeSet<u32> = w.intervals.iter().map(|i| i.tli).collect();
    assert_eq!(tlis, BTreeSet::from([1, 2]));
    assert_eq!(state(&w, 0).0, BaseStateKind::Restorable);

    // 9. The child has only the copy of the segment of the fork: not
    // ambiguous, and the line that reaches further is picked.
    let mut fx = Fx::new();
    fx.segs(1, 10..=20)
        .segs(2, 15..=15)
        .hist(2, &[(1, fork)], 0)
        .base(0, 1, at(10, 100), at(11, 200));
    let w = fx.window(None);
    assert!(!w.ambiguous_timeline);
    assert_eq!(w.timeline, Some(1));

    // 10. A stop at the fork is accepted on the child, a stop eight bytes
    // later is not, and the base is then restored on the parent.
    let fork = at(15, 4096);
    let mut fx = Fx::new();
    fx.segs(1, 10..=15)
        .segs(2, 15..=18)
        .hist(2, &[(1, fork)], 0)
        .base(0, 1, at(12, 0), fork)
        .base(1, 1, at(12, 64), Lsn(fork.0 + 8));
    let w = fx.window(Some(2));
    assert_eq!(state(&w, 0), (BaseStateKind::Restorable, Some(2)));
    assert_eq!(state(&w, 1), (BaseStateKind::Restorable, Some(1)));
    assert_eq!(fx.oracle(0, 2, None), Reached::Yes);
    assert_eq!(fx.oracle(1, 2, None), Reached::No);
    assert_eq!(fx.oracle(1, 1, None), Reached::Yes);
    assert!(w.intervals.iter().all(|i| i.base != 1));

    // 11. A history given twice with two digests, a malformed one and a
    // missing one make the timeline unusable; its bases are broken.
    let mut fx = Fx::new();
    fx.segs(1, 10..=12)
        .segs(2, 12..=14)
        .segs(3, 12..=14)
        .segs(4, 12..=14)
        .hist(2, &[(1, at(12, 0))], 0)
        .hist(2, &[(1, at(12, 0))], 1)
        .hist(3, &[(3, at(12, 0))], 0)
        .base(0, 2, at(12, 100), at(12, 200));
    let w = fx.window(None);
    let usable = |t: u32| w.timelines.iter().find(|i| i.tli == t).unwrap().usable;
    assert!(usable(1));
    assert!(!usable(2) && !usable(3) && !usable(4));
    assert_eq!(state(&w, 0).0, BaseStateKind::Broken);
    assert!(fx.window(Some(2)).intervals.is_empty());

    // 12. A segment in two batches with one digest is one file; with two
    // digests it is no file, and the hole says why.
    let mut fx = Fx::new();
    fx.segs(1, 10..=20)
        .seg(1, 12, 0, 1, 12_000)
        .seg(1, 15, 1, 1, 15_000)
        .base(0, 1, at(10, 100), at(11, 200));
    let w = fx.window(None);
    assert_eq!(w.intervals[0].end_lsn, at(15, 0));
    assert_eq!(w.gaps[0].reason, GapReason::Conflict);
    assert_eq!(w.gaps[0].name, walfile_name(1, 15, SEG));
    assert_eq!(fx.oracle(0, 1, Some(at(15, 0))), Reached::No);

    // 13. The promised end of the window is the start of the segment before
    // the last: a position in the zero tail after a segment switch, or past
    // the start of a record that crosses into the next segment, is reached
    // only with that segment.
    let mut fx = Fx::new();
    fx.segs(1, 10..=20)
        .base(0, 1, at(10, 100), at(11, 200))
        .flag(
            1,
            20,
            SegFlags {
                ends_mid_record_at: None,
                switch_tail_at: Some(1000),
            },
        );
    let w = fx.window(None);
    assert_eq!(w.intervals[0].max_target_lsn, at(19, 0));
    assert_eq!(fx.oracle(0, 1, Some(at(19, 0))), Reached::Yes);
    assert_eq!(fx.oracle(0, 1, Some(at(20, 0))), Reached::Yes);
    assert_eq!(fx.oracle(0, 1, Some(at(20, 1000))), Reached::Yes);
    assert_eq!(fx.oracle(0, 1, Some(at(20, 1008))), Reached::No);
    fx.h.flags.clear();
    fx.flag(
        1,
        20,
        SegFlags {
            ends_mid_record_at: Some(2000),
            switch_tail_at: None,
        },
    );
    assert_eq!(fx.oracle(0, 1, Some(at(20, 1999))), Reached::Yes);
    assert_eq!(fx.oracle(0, 1, Some(at(20, 2000))), Reached::No);
    fx.segs(1, 21..=21);
    let w = fx.window(None);
    assert_eq!(w.intervals[0].max_target_lsn, at(20, 0));
    assert_eq!(fx.oracle(0, 1, Some(at(20, 0))), Reached::Yes);
    assert_eq!(fx.oracle(0, 1, Some(at(20, 2000))), Reached::Yes);

    // 13a. The first record of the last segment starts right after its page
    // header and crosses into the next one, which is missing: the start of
    // the last segment is not reached, the start of the one before it is.
    let mut fx = Fx::new();
    fx.segs(1, 10..=14)
        .base(0, 1, at(10, 100), at(11, 200))
        .flag(
            1,
            14,
            SegFlags {
                ends_mid_record_at: Some(40),
                switch_tail_at: None,
            },
        );
    let w = fx.window(None);
    assert_eq!(w.intervals[0].max_target_lsn, at(13, 0));
    assert_eq!(fx.oracle(0, 1, Some(at(14, 0))), Reached::No);
    assert_eq!(fx.oracle(0, 1, Some(at(13, 0))), Reached::Yes);

    // 13b. A stop in the last segment or the one before it is promised.
    let mut fx = Fx::new();
    fx.segs(1, 10..=14).base(0, 1, at(10, 100), at(14, 200));
    assert_eq!(fx.window(None).intervals[0].max_target_lsn, at(14, 200));
    assert_eq!(fx.oracle(0, 1, Some(at(14, 200))), Reached::Yes);
    let mut fx = Fx::new();
    fx.segs(1, 10..=14).base(0, 1, at(10, 100), at(13, 200));
    assert_eq!(fx.window(None).intervals[0].max_target_lsn, at(13, 200));
    assert_eq!(fx.oracle(0, 1, Some(at(13, 200))), Reached::Yes);

    // 13c. The first page of a segment names its timeline. The first segment
    // of a child may keep the timeline of its parent, which PostgreSQL wrote
    // there before the fork; any other segment may not.
    let fork = at(15, 512);
    let mut fx = Fx::new();
    fx.segs(1, 10..=15)
        .segs(2, 15..=18)
        .hist(2, &[(1, fork)], 0)
        .base(0, 1, at(10, 100), at(11, 200))
        .page(2, 15, 1);
    let w = fx.window(Some(2));
    assert_eq!(state(&w, 0), (BaseStateKind::Restorable, Some(2)));
    assert_eq!(w.intervals[0].end_lsn, at(19, 0));
    assert!(w.gaps.is_empty());
    assert_eq!(fx.oracle(0, 2, Some(at(17, 0))), Reached::Yes);
    fx.page(2, 16, 1);
    let w = fx.window(Some(2));
    assert_eq!(w.intervals[0].end_lsn, at(16, 0));
    assert_eq!(w.gaps.len(), 1);
    assert_eq!(w.gaps[0].reason, GapReason::TimelineMismatch);
    assert_eq!(w.gaps[0].name, walfile_name(2, 16, SEG));
    assert_eq!(fx.oracle(0, 2, Some(at(16, 0))), Reached::No);
    fx.page(2, 16, 0);
    let w = fx.window(Some(2));
    assert_eq!(w.gaps[0].reason, GapReason::TimelineMismatch);
    assert_eq!(fx.oracle(0, 2, Some(at(16, 0))), Reached::No);

    // 13d. Timeline 4 forks from 2, which forked from 1; 3 is a sibling. On
    // the first segment of 4 the page may name 4 or 2, the timeline serving
    // the segment before; not 3, which is not in its history, nor 1, which is
    // below the timeline serving the segment before.
    let (f1, f2) = (at(12, 512), at(14, 512));
    for (page_tli, usable) in [(4, true), (2, true), (3, false), (1, false), (0, false)] {
        let mut fx = Fx::new();
        fx.segs(1, 10..=12)
            .segs(2, 12..=14)
            .segs(3, 12..=13)
            .segs(4, 14..=17)
            .hist(2, &[(1, f1)], 0)
            .hist(3, &[(1, f1)], 0)
            .hist(4, &[(1, f1), (2, f2)], 0)
            .base(0, 1, at(10, 100), at(11, 200))
            .page(4, 14, page_tli);
        let w = fx.window(Some(4));
        let ctx = format!("page timeline {page_tli}");
        assert_eq!(state(&w, 0).0, BaseStateKind::Restorable, "{ctx}");
        if usable {
            assert_eq!(w.intervals[0].end_lsn, at(18, 0), "{ctx}");
            assert!(w.gaps.is_empty(), "{ctx}");
            assert_eq!(fx.oracle(0, 4, Some(at(16, 0))), Reached::Yes, "{ctx}");
        } else {
            assert_eq!(w.intervals[0].end_lsn, at(14, 0), "{ctx}");
            assert_eq!(w.gaps[0].reason, GapReason::TimelineMismatch, "{ctx}");
            assert_eq!(w.gaps[0].name, walfile_name(4, 14, SEG), "{ctx}");
            assert_eq!(fx.oracle(0, 4, Some(at(14, 0))), Reached::No, "{ctx}");
        }
    }

    // 14. Times are marks: a modification time after the verification of its
    // batch is cut to it, and the mark of a segment never goes back.
    let mut fx = Fx::new();
    fx.seg(1, 10, 0, 0, 500)
        .seg(1, 11, 0, 0, 900)
        .seg(1, 12, 0, 0, 5_000_000)
        .seg(1, 13, 0, 0, 100)
        .base(0, 1, at(10, 100), at(11, 200));
    let w = fx.window(None);
    let iv = &w.intervals[0];
    assert_eq!((iv.start_time_ms, iv.end_time_ms), (10, 1_000_000));
    assert_eq!(w.last_segment, Some((walfile_name(1, 13, SEG), 1_000_000)));

    // 15. A base whose checkpoint is not on the timeline its label names is
    // broken.
    let fork = at(12, 0);
    let mut fx = Fx::new();
    fx.segs(1, 10..=12)
        .segs(2, 12..=14)
        .hist(2, &[(1, fork)], 0)
        .base(0, 2, at(10, 100), at(12, 200));
    let w = fx.window(None);
    assert_eq!(state(&w, 0).0, BaseStateKind::Broken);
    for t in [1, 2] {
        assert_eq!(fx.oracle(0, t, None), Reached::No);
    }

    // 16. A timeline that does not exist, an empty stream and a segment size
    // that is none give empty windows, not panics.
    let fx = Fx::new();
    let w = fx.window(Some(9));
    assert_eq!(w.timeline, Some(9));
    assert!(w.intervals.is_empty() && w.gaps.is_empty());
    assert!(window(&ChainFacts::default(), None).intervals.is_empty());
}

#[test]
fn pg_chain_plan_fixed_cases() {
    // A position between two bases: the newest base that ends before it, and
    // every segment from its first one to the end of the series.
    let mut fx = Fx::new();
    fx.segs(1, 10..=20)
        .base(0, 1, at(10, 100), at(11, 200))
        .base(1, 1, at(13, 100), at(13, 200));
    let plan = fx.plan(&[], None, Target::Lsn(at(15, 0))).unwrap();
    assert_eq!((plan.base, plan.timeline), (1, 1));
    assert_eq!(plan.files, names(1, 13..=20));
    assert!(plan.histories.is_empty());
    assert_eq!(plan.path, vec![1]);
    assert_eq!(
        (plan.stop_lsn, plan.min_end_lsn, plan.end_lsn),
        (at(13, 200), at(15, 0), at(21, 0))
    );
    assert_eq!(fx.planned(&plan, Some(at(15, 0))), Reached::Yes);
    let plan = fx.plan(&[], None, Target::Lsn(at(12, 0))).unwrap();
    assert_eq!(plan.base, 0);
    assert_eq!(plan.files, names(1, 10..=20));
    assert_eq!(fx.planned(&plan, Some(at(12, 0))), Reached::Yes);

    // LSN in the last segment: the last promised position is accepted, the
    // next byte is not.
    let max = fx.window(None).intervals[0].max_target_lsn;
    let plan = fx.plan(&[], None, Target::Lsn(max)).unwrap();
    assert_eq!(fx.planned(&plan, Some(max)), Reached::Yes);
    assert_eq!(
        fx.plan(&[], None, Target::Lsn(Lsn(max.0 + 1))),
        Err(TargetRefusal::OutsideWindow)
    );
    assert_eq!(
        fx.plan(&[], None, Target::Lsn(at(11, 100))),
        Err(TargetRefusal::OutsideWindow)
    );

    // LSN before a gap and inside it: the gap names the missing segment.
    let mut fx = Fx::new();
    fx.segs(1, 10..=14)
        .segs(1, 16..=20)
        .base(0, 1, at(10, 100), at(11, 200))
        .base(1, 1, at(16, 100), at(17, 200));
    let plan = fx.plan(&[], None, Target::Lsn(at(13, 0))).unwrap();
    assert_eq!(plan.files, names(1, 10..=14));
    let Err(TargetRefusal::InGap(gap)) = fx.plan(&[], None, Target::Lsn(at(15, 0))) else {
        panic!("LSN before a gap: a position in the hole is refused with the gap");
    };
    assert_eq!(gap.name, walfile_name(1, 15, SEG));

    // A segment of another timeline with no history, known to the caller
    // only: the line is not the only one.
    let mut fx = Fx::new();
    fx.segs(1, 10..=20).base(0, 1, at(10, 100), at(11, 200));
    let target = Target::Lsn(at(15, 0));
    let plan = fx.plan(&[], None, target.clone()).unwrap();
    assert_eq!(
        fx.plan(&[(2, 14)], None, target.clone()),
        Err(TargetRefusal::TimelineAmbiguous {
            selected: Some(1),
            others: vec![2],
            no_history: vec![2],
        })
    );
    assert_eq!(fx.plan(&[(2, 14)], Some(1), target), Ok(plan));

    plan_latest_cases();
    plan_time_immediate_and_name_cases();
    plan_refused_line_cases();
    plan_accepted_line_cases();
    plan_announced_line_cases();
    plan_explicit_timeline_cases();
}

fn latest() -> Target {
    Target::Latest { accept_gap: None }
}

fn latest_past(segment: (u32, u64)) -> Target {
    Target::Latest {
        accept_gap: Some(walfile_name(segment.0, segment.1, SEG)),
    }
}

fn gap_of(result: Result<TargetPlan, TargetRefusal>, ctx: &str) -> Gap {
    match result {
        Err(TargetRefusal::LatestBeforeGap(gap)) => gap,
        other => panic!("{ctx}: expected a refusal before the gap, got {other:?}"),
    }
}

fn plan_latest_cases() {
    // Latest: the newest base of the last series, and the last segment has to
    // be entered for the target to count.
    let mut fx = Fx::new();
    fx.segs(1, 10..=20)
        .base(0, 1, at(10, 100), at(11, 200))
        .base(1, 1, at(13, 100), at(13, 200));
    let plan = fx.plan(&[], None, latest()).unwrap();
    assert_eq!((plan.base, plan.files.clone()), (1, names(1, 13..=20)));
    assert_eq!(
        plan.min_end_lsn,
        at(20, 1),
        "Latest ends inside the last segment"
    );
    assert_eq!((plan.end_lsn, plan.end_time_ms), (at(21, 0), 20_000));
    assert_eq!(fx.planned(&plan, None), Reached::Yes);
    // Consent to a gap that is no longer there gives the plan to the real end.
    assert_eq!(fx.plan(&[], None, latest_past((1, 15))), Ok(plan));
    // A backup that ended further than that is the bound.
    let mut fx = Fx::new();
    fx.segs(1, 10..=14).base(0, 1, at(10, 100), at(14, 200));
    assert_eq!(
        fx.plan(&[], None, latest()).unwrap().min_end_lsn,
        at(14, 200)
    );
    // No interval at all.
    let mut fx = Fx::new();
    fx.segs(1, 11..=14).base(0, 1, at(10, 100), at(11, 200));
    for target in [
        latest(),
        Target::Immediate,
        Target::Time(100_000),
        Target::Lsn(at(12, 0)),
        Target::Name,
    ] {
        assert_eq!(
            fx.plan(&[], None, target),
            Err(TargetRefusal::BaseNotRestorable)
        );
    }

    // Latest before a gap: a hole with ordinary WAL after it, the next
    // segment twice with two contents and nothing else, the next segment with
    // a foreign first page and nothing else.
    type Beyond = fn(&mut Fx);
    let hole: Beyond = |fx| {
        fx.segs(1, 16..=18);
    };
    let conflict: Beyond = |fx| {
        fx.seg(1, 15, 0, 0, 0).seg(1, 15, 1, 1, 0);
    };
    let foreign: Beyond = |fx| {
        fx.seg(1, 15, 0, 0, 0).page(1, 15, 7);
    };
    let cases = [
        (hole, GapReason::MissingSegment, 16),
        (conflict, GapReason::Conflict, 16),
        (foreign, GapReason::TimelineMismatch, 16),
    ];
    for (beyond, reason, before) in cases {
        let ctx = format!("Latest before a gap, {reason:?}");
        let mut fx = Fx::new();
        fx.segs(1, 10..=14).base(0, 1, at(10, 100), at(11, 200));
        beyond(&mut fx);
        let gap = gap_of(fx.plan(&[], None, latest()), &ctx);
        assert_eq!((gap.tli, gap.reason), (1, reason), "{ctx}");
        assert_eq!(gap.name, walfile_name(1, 15, SEG), "{ctx}");
        assert_eq!(
            (gap.after_lsn, gap.before_lsn, gap.from_time_ms),
            (at(15, 0), at(before, 0), 14_000),
            "{ctx}"
        );
        let plan = fx.plan(&[], None, latest_past((1, 15))).unwrap();
        assert_eq!(plan.files, names(1, 10..=14), "{ctx}");
        assert_eq!(plan.min_end_lsn, at(14, 1), "{ctx}");
        assert_eq!(fx.planned(&plan, None), Reached::Yes, "{ctx}");
    }

    // Consent is to one gap: an earlier one that appeared since is refused
    // again.
    let mut fx = Fx::new();
    fx.segs(1, 5..=7)
        .segs(1, 9..=11)
        .segs(1, 13..=20)
        .base(0, 1, at(5, 100), at(6, 200));
    let gap = gap_of(
        fx.plan(&[], None, latest_past((1, 12))),
        "Latest before a gap, consent to another one",
    );
    assert_eq!(gap.name, walfile_name(1, 8, SEG));
    assert_eq!(
        fx.plan(&[], None, latest_past((1, 8))).unwrap().files,
        names(1, 5..=7)
    );

    // A segment the facts leave out still lies beyond the end.
    let mut fx = Fx::new();
    fx.segs(1, 10..=14).base(0, 1, at(10, 100), at(11, 200));
    let gap = gap_of(
        fx.plan(&[(1, 18)], None, latest()),
        "Latest before a gap, known to the caller only",
    );
    assert_eq!(gap.name, walfile_name(1, 15, SEG));
    assert_eq!(gap.before_lsn, at(19, 0));
    let plan = fx.plan(&[(1, 18)], None, Target::Time(12_000)).unwrap();
    assert_eq!(plan.files, names(1, 10..=14));
}

fn plan_time_immediate_and_name_cases() {
    // The first second of the window is not reachable: the stop time of a
    // backup is cut to the second.
    let mut fx = Fx::new();
    fx.segs(1, 10..=20)
        .base(0, 1, at(10, 100), at(11, 200))
        .base(1, 1, at(13, 100), at(13, 200));
    fx.h.facts.backup_ends[0].stop_time_ms = Some(11_000);
    fx.h.facts.backup_ends[1].stop_time_ms = Some(13_000);
    for t in [11_000, 11_999] {
        assert_eq!(
            fx.plan(&[], None, Target::Time(t)),
            Err(TargetRefusal::OutsideWindow),
            "first second of the window: {t}"
        );
    }
    let plan = fx.plan(&[], None, Target::Time(12_000)).unwrap();
    assert_eq!(plan.base, 0, "first second of the window");
    assert_eq!(plan.files, names(1, 10..=20));
    assert_eq!(plan.min_end_lsn, at(11, 200));
    // The newest base that ended a second before the moment.
    assert_eq!(fx.plan(&[], None, Target::Time(13_999)).unwrap().base, 0);
    let plan = fx.plan(&[], None, Target::Time(14_000)).unwrap();
    assert_eq!((plan.base, plan.min_end_lsn), (1, at(13, 200)));
    assert_eq!(fx.planned(&plan, None), Reached::Yes);
    assert_eq!(
        fx.plan(&[], None, Target::Time(20_001)),
        Err(TargetRefusal::OutsideWindow)
    );

    // Immediate: the newest base, up to the segment its backup ended in.
    let plan = fx.plan(&[], None, Target::Immediate).unwrap();
    assert_eq!((plan.base, plan.files.clone()), (1, names(1, 13..=13)));
    assert_eq!((plan.min_end_lsn, plan.end_lsn), (at(13, 200), at(13, 200)));
    assert_eq!(plan.end_time_ms, 13_000);
    assert_eq!(fx.planned(&plan, None), Reached::Yes);

    // Name: the earliest base of the last series, though there is a newer one,
    // and a time between two series is in the gap.
    let mut fx = Fx::new();
    fx.segs(1, 10..=14)
        .segs(1, 16..=20)
        .base(0, 1, at(10, 100), at(11, 200))
        .base(1, 1, at(16, 100), at(16, 200))
        .base(2, 1, at(18, 100), at(18, 200));
    fx.h.facts.bases[1].time_ms = 16_000;
    fx.h.facts.bases[2].time_ms = 18_000;
    let plan = fx.plan(&[], None, Target::Name).unwrap();
    assert_eq!((plan.base, plan.files.clone()), (1, names(1, 16..=20)));
    assert_eq!(plan.min_end_lsn, at(16, 200));
    for t in [15_000, 16_999] {
        let Err(TargetRefusal::InGap(gap)) = fx.plan(&[], None, Target::Time(t)) else {
            panic!("a time between two series is in the gap: {t}");
        };
        assert_eq!(gap.name, walfile_name(1, 15, SEG));
    }
    assert_eq!(fx.plan(&[], None, Target::Time(17_000)).unwrap().base, 1);
}

/// Two bases on one line; the second backup ended at 1600 s, its segment was
/// closed then too. The batch with both was verified at 1060 s, the later WAL
/// at 1500 s: the clock of the source is ahead.
fn clock_ahead() -> Fx {
    let mut fx = Fx::new();
    fx.h.facts.batches[0].time_cap_ms = 1_060_000;
    fx.h.facts.batches[1].time_cap_ms = 1_500_000;
    for segno in 10..=15 {
        let closed = if segno <= 11 { 500_000 } else { 1_600_000 };
        fx.seg(1, segno, 0, 0, closed);
    }
    for segno in 16..=20 {
        fx.seg(1, segno, 0, 1, 1_700_000);
    }
    fx.base(0, 1, at(10, 100), at(11, 200))
        .base(1, 1, at(15, 100), at(15, 200));
    fx.h.facts.backup_ends[0].stop_time_ms = Some(500_000);
    fx.h.facts.backup_ends[1].stop_time_ms = Some(1_600_000);
    fx
}

#[test]
fn a_base_that_ended_after_the_moment_is_not_taken() {
    let taken = |fx: &Fx, t: i64| fx.plan(&[], None, Target::Time(t)).map(|plan| plan.base);
    // The cap makes the second base look 540 s older than it is.
    let fx = clock_ahead();
    let w = fx.window(None);
    assert_eq!(
        (w.intervals[0].start_time_ms, w.intervals[0].end_time_ms),
        (500_000, 1_500_000),
        "the shown times stay capped"
    );
    assert_eq!(taken(&fx, 1_360_000), Ok(0), "a source clock ahead");

    // `STOP TIME` in a zone that reads three hours early.
    let mut fx = clock_ahead();
    for batch in &mut fx.h.facts.batches {
        batch.time_cap_ms = 100_000_000;
    }
    fx.h.facts.backup_ends[1].stop_time_ms = Some(1_600_000 - 3 * 3_600_000);
    assert_eq!(taken(&fx, 1_360_000), Ok(0), "a misread zone");
    assert_eq!(
        taken(&fx, 1_600_000),
        Ok(0),
        "the moment the segment closed"
    );
    assert_eq!(taken(&fx, 1_600_001), Ok(1), "after the segment closed");
    fx.h.facts.backup_ends[1].stop_time_ms = None;
    fx.h.facts.bases[1].time_ms = 900_000;
    assert_eq!(taken(&fx, 1_360_000), Ok(0), "no STOP TIME");

    // The only base: a refusal, and the window starts where a target does.
    fx.h.facts.bases.remove(0);
    assert_eq!(taken(&fx, 1_360_000), Err(TargetRefusal::OutsideWindow));
    assert_eq!(fx.window(None).intervals[0].start_time_ms, 1_599_001);

    // The segment closes just before the time is taken, which is then cut to
    // the second: the first second after the backup is all that is lost.
    let mut fx = clock_ahead();
    for batch in &mut fx.h.facts.batches {
        batch.time_cap_ms = 100_000_000;
    }
    for s in &mut fx.h.facts.segments {
        if s.segno == 15 {
            s.mtime_ms = 1_600_998;
        }
    }
    assert_eq!(taken(&fx, 1_600_999), Ok(0));
    assert_eq!(taken(&fx, 1_601_000), Ok(1), "right after an honest backup");

    // Copies that differ in time, and a file that says no time.
    for time in [1_650_000, i64::MAX] {
        let mut fx = fx.clone();
        fx.seg(1, 15, 0, 1, time);
        assert_eq!(taken(&fx, 1_640_000), Ok(0), "a later copy: {time}");
    }
}

/// The segment every fork of the line cases is in.
const FORK_SEG: u64 = 12;

fn fork(offset: u64) -> Lsn {
    at(FORK_SEG, offset)
}

/// Timeline 1 from segment 5 up to `last`, one base at its start.
fn line(last: u64) -> Fx {
    let mut fx = Fx::new();
    fx.segs(1, 5..=last).base(0, 1, at(5, 100), at(6, 200));
    fx
}

fn every_target() -> [Target; 5] {
    [
        latest(),
        Target::Immediate,
        Target::Time(8000),
        Target::Lsn(at(7, 0)),
        Target::Name,
    ]
}

/// Every target without a timeline is refused the same way. The window of the
/// same facts is what it was before there were plans: `selected`, and
/// ambiguous only where `leaves` names more than it.
fn refused(ctx: &str, fx: &Fx, known: &[(u32, u64)], selected: u32, others: &[u32], lost: &[u32]) {
    for target in every_target() {
        assert_eq!(
            fx.plan(known, None, target.clone()),
            Err(TargetRefusal::TimelineAmbiguous {
                selected: Some(selected),
                others: others.to_vec(),
                no_history: lost.to_vec(),
            }),
            "{ctx}: {target:?}"
        );
    }
    let w = fx.window(None);
    assert_eq!(w.timeline, Some(selected), "{ctx}: the window");
    assert_eq!(
        w.ambiguous_timeline,
        w.leaves.len() > 1,
        "{ctx}: the window"
    );
}

/// A2-B1 (a): the child lost, doubled or spoilt its first segment.
fn lost_fork_segment() -> [Fx; 3] {
    [0, 1, 2].map(|how| {
        let mut fx = line(12);
        fx.segs(2, 13..=20).hist(2, &[(1, fork(512))], 0);
        match how {
            1 => {
                fx.seg(2, 12, 0, 0, 0).seg(2, 12, 1, 1, 0);
            }
            2 => {
                fx.seg(2, 12, 0, 0, 0).page(2, 12, 7);
            }
            _ => {}
        }
        fx
    })
}

/// A2-B1 (b): the only base ended on the parent after the fork.
fn base_past_the_fork() -> Fx {
    let mut fx = Fx::new();
    fx.segs(1, 5..=12)
        .segs(2, 12..=20)
        .hist(2, &[(1, fork(512))], 0)
        .base(0, 1, at(5, 100), fork(1000));
    fx
}

/// A2-B1 (c): the child has its copy of the segment of the fork only.
fn child_of_one_segment() -> Fx {
    let mut fx = line(12);
    fx.segs(2, 12..=12).hist(2, &[(1, fork(512))], 0);
    fx
}

/// C-B1 L3: the parent lost the segment of the fork, a side line has only it.
fn side_line_over_a_lost_parent() -> Fx {
    let mut fx = line(11);
    fx.segs(1, 13..=20)
        .segs(2, 12..=12)
        .hist(2, &[(1, fork(512))], 0);
    fx
}

fn plan_refused_line_cases() {
    for (i, fx) in lost_fork_segment().iter().enumerate() {
        refused(&format!("(a) variant {i}"), fx, &[], 1, &[2], &[]);
    }
    refused("(b)", &base_past_the_fork(), &[], 1, &[2], &[]);
    refused("(c)", &child_of_one_segment(), &[], 1, &[2], &[]);

    let mut fx = line(12);
    fx.segs(2, 12..=20)
        .segs(3, 12..=12)
        .hist(2, &[(1, fork(512))], 0)
        .hist(3, &[(1, fork(1024))], 0);
    refused("(d)", &fx, &[], 2, &[3], &[]);
    let plan = fx.plan(&[], Some(2), latest()).unwrap();
    assert_eq!(
        plan.histories,
        vec![
            ("00000002.history".to_owned(), 0),
            ("00000003.history".to_owned(), 0)
        ],
        "a .history off the path is in the plan"
    );
    assert_eq!(plan.path, vec![1, 2]);

    let mut fx = line(11);
    fx.segs(2, 13..=20)
        .segs(3, 12..=12)
        .hist(2, &[(1, fork(512))], 0)
        .hist(3, &[(1, fork(512))], 0);
    refused("L1", &fx, &[], 3, &[2], &[]);

    let mut fx = Fx::new();
    fx.segs(1, 5..=11)
        .segs(2, 12..=20)
        .segs(3, 12..=12)
        .hist(2, &[(1, fork(512))], 0)
        .hist(3, &[(1, fork(4096))], 0)
        .base(0, 1, at(5, 100), fork(1024));
    refused("L2", &fx, &[], 3, &[2], &[]);

    refused("L3", &side_line_over_a_lost_parent(), &[], 2, &[1], &[]);

    // History: a timeline with segments and no usable `.history`.
    let mut fx = line(12);
    fx.segs(2, 13..=20);
    refused("history missing", &fx, &[], 1, &[2], &[2]);
    fx.hist(2, &[(1, fork(512))], 0)
        .hist(2, &[(1, fork(1024))], 1);
    refused("history given twice", &fx, &[], 1, &[2], &[2]);
    assert_eq!(
        fx.plan(&[], Some(2), latest()),
        Err(TargetRefusal::UnknownTimeline)
    );

    // Ancestor tail: the parent went on after the segment of the fork.
    let child = |fx: &mut Fx| {
        fx.segs(2, 12..=20).hist(2, &[(1, fork(512))], 0);
    };
    let mut fx = line(13);
    child(&mut fx);
    assert!(fx.window(None).ambiguous_timeline, "ancestor tail");
    refused("ancestor tail", &fx, &[], 2, &[1], &[]);
    fx.seg(1, 13, 1, 1, 0);
    assert!(
        !fx.window(None).ambiguous_timeline,
        "ancestor tail, conflicting"
    );
    refused("ancestor tail, conflicting", &fx, &[], 2, &[1], &[]);
    let mut fx = line(12);
    child(&mut fx);
    refused("ancestor tail, known only", &fx, &[(1, 13)], 2, &[1], &[]);

    // A child has no files of its own before its fork.
    let mut fx = line(12);
    fx.segs(2, 8..=20).hist(2, &[(1, fork(512))], 0);
    refused("a child before its fork", &fx, &[], 2, &[2], &[]);

    // Two histories that contradict each other: 3 went through 2, and 4 says
    // that 3 did not. Each is judged alone until a plan needs files of both.
    let mut fx = line(11);
    fx.segs(3, 12..=14)
        .segs(4, 15..=17)
        .hist(3, &[(1, fork(512)), (2, fork(1024))], 0)
        .hist(4, &[(1, fork(512)), (3, at(15, 512))], 0);
    refused("contradicting histories", &fx, &[], 4, &[3], &[]);
    assert_eq!(
        fx.plan(&[], Some(4), latest()),
        Err(TargetRefusal::HistoryInDoubt { tli: 3 })
    );
    assert!(fx.plan(&[], Some(3), latest()).is_ok());
}

/// Timelines 1 to 4 on one line, the second forked where `second` says, with
/// a base backup on timeline 1.
fn four_timelines(second: &[(u32, Lsn)]) -> Fx {
    let mut fx = line(11);
    fx.segs(2, 12..=13)
        .segs(3, 14..=15)
        .segs(4, 16..=25)
        .hist(2, second, 0)
        .hist(3, &[(1, fork(512)), (2, at(14, 512))], 0)
        .hist(4, &[(1, fork(512)), (2, at(14, 512)), (3, at(16, 512))], 0);
    fx
}

/// The past of timeline 2 is in doubt: its number was given out twice.
fn reused_number() -> [(&'static str, Fx); 3] {
    let mut twice = four_timelines(&[(1, fork(512))]);
    let mut reason = twice.clone();
    reason.h.facts.histories[0].entries[0].reason = "before 2026-01-01".into();
    twice.hist(2, &[(1, fork(1024))], 1);
    [
        ("another fork", four_timelines(&[(1, fork(1024))])),
        ("another reason", reason),
        ("two contents", twice),
    ]
}

#[test]
fn a_plan_needs_no_timeline_whose_past_is_in_doubt() {
    let sound = four_timelines(&[(1, fork(512))]);
    assert!(sound.plan(&[], Some(4), latest()).is_ok());
    let doubt = Err(TargetRefusal::HistoryInDoubt { tli: 2 });
    for (what, mut fx) in reused_number() {
        // Files of timeline 2 are needed. The end of the backup lies before.
        for tli in [3, 4] {
            assert_eq!(fx.plan(&[], Some(tli), latest()), doubt, "{what}: {tli}");
            assert_eq!(fx.plan(&[], Some(tli), Target::Name), doubt, "{what}");
            let plan = fx.plan(&[], Some(tli), Target::Immediate).unwrap();
            assert_eq!(plan.files, names(1, 5..=6), "{what}: {tli}");
        }
        // The window and what is kept judge a timeline by its own history.
        let w = fx.window(Some(4));
        assert_eq!(w.intervals.len(), 1, "{what}: {w:?}");
        for t in &w.timelines {
            let own = t.tli != 2 || what != "two contents";
            assert_eq!(t.usable, own, "{what}: {t:?}");
        }

        // A base on timeline 2 may be of either life of the number.
        let mut on_2 = fx.clone();
        on_2.base(1, 2, at(12, 4096), at(12, 8192));
        for target in [latest(), Target::Immediate, Target::Lsn(at(13, 0))] {
            assert_eq!(
                on_2.plan(&[], Some(4), target.clone()),
                doubt,
                "{what}: {target:?}"
            );
        }

        // A base above it restores, and is taken where the target allows it.
        fx.base(1, 4, at(18, 100), at(18, 200))
            .base(2, 4, at(20, 100), at(20, 200));
        for (target, base) in [
            (latest(), 2),
            (Target::Immediate, 2),
            (Target::Lsn(at(19, 0)), 1),
            (Target::Lsn(at(23, 0)), 2),
            (Target::Name, 1),
        ] {
            let plan = fx.plan(&[], Some(4), target.clone());
            let plan = plan.unwrap_or_else(|e| panic!("{what}: {target:?}: {e:?}"));
            assert_eq!(plan.base, base, "{what}: {target:?}");
            assert_eq!(fx.planned(&plan, None), Reached::Yes, "{what}: {target:?}");
        }
        assert_eq!(
            fx.plan(&[], Some(4), Target::Lsn(at(8, 0))),
            doubt,
            "{what}"
        );
        let w = fx.window(None);
        for base in [1, 2] {
            assert_eq!(
                state(&w, base),
                (BaseStateKind::Restorable, Some(4)),
                "{what}"
            );
        }
        assert_eq!(w.needed_bases[&4], [2], "{what}");
    }

    // A timeline without a file of its own in the plan is not needed: 3 has
    // the segment in which 2 began and ended.
    let mut fx = line(11);
    fx.segs(3, 12..=20).hist(2, &[(1, fork(256))], 0).hist(
        3,
        &[(1, fork(512)), (2, fork(1024))],
        0,
    );
    assert!(fx.plan(&[], Some(3), latest()).is_ok());
}

/// Every target without a timeline is planned on `tli`.
fn accepted(ctx: &str, fx: &Fx, tli: u32) {
    for target in every_target() {
        let plan = fx
            .plan(&[], None, target.clone())
            .unwrap_or_else(|e| panic!("{ctx}: {target:?} is refused with {e:?}"));
        assert_eq!(plan.timeline, tli, "{ctx}: {target:?}");
        assert_eq!(fx.planned(&plan, None), Reached::Yes, "{ctx}: {target:?}");
    }
}

fn plan_accepted_line_cases() {
    accepted("one line accepted", &line(20), 1);

    let mut fx = line(14);
    fx.segs(1, 16..=20);
    let plan = fx.plan(&[], None, Target::Time(8000)).unwrap();
    assert_eq!(plan.files, names(1, 5..=14), "one line with a hole");

    let mut fx = line(11);
    fx.segs(2, 12..=20).hist(2, &[(1, fork(512))], 0);
    accepted("ordinary failover accepted", &fx, 2);
    fx.segs(1, 12..=12);
    accepted("failover accepted, full fork segment on the parent", &fx, 2);

    let mut fx = line(11);
    let (a, b, c) = (fork(512), at(14, 512), at(16, 512));
    fx.segs(2, 12..=13)
        .segs(3, 14..=15)
        .segs(4, 16..=20)
        .hist(2, &[(1, a)], 0)
        .hist(3, &[(1, a), (2, b)], 0)
        .hist(4, &[(1, a), (2, b), (3, c)], 0);
    accepted("three failovers accepted", &fx, 4);

    let mut fx = line(11);
    fx.segs(2, 12..=12)
        .segs(3, 12..=20)
        .hist(2, &[(1, fork(512))], 0)
        .hist(3, &[(1, fork(512)), (2, fork(1024))], 0);
    accepted("two forks in one segment", &fx, 3);

    let mut fx = line(11);
    fx.segs(2, 12..=20).hist(2, &[(1, fork(0))], 0);
    accepted("fork on a segment boundary", &fx, 2);
    // The whole segment on the parent is past the fork, and cannot be told
    // from an ordinary failover: at most one segment of the parent is left.
    fx.segs(1, 12..=12);
    accepted("fork on a boundary, one segment past it", &fx, 2);

    // An ancestor of the path needs no `.history` of its own.
    let mut fx = line(11);
    fx.segs(2, 12..=13)
        .segs(3, 14..=20)
        .hist(3, &[(1, fork(512)), (2, at(14, 512))], 0);
    accepted("ancestor without history", &fx, 3);

    // A newer timeline is announced, and the line ends before the segment it
    // forked in, of which an ordinary failover leaves a `.partial` alone, or
    // with that segment when the fork is on its start.
    let mut fx = line(11);
    fx.hist(2, &[(1, fork(512))], 0);
    accepted("announced, nothing past the fork", &fx, 1);
    let mut fx = line(12);
    fx.hist(2, &[(1, fork(0))], 0);
    accepted("announced on a segment boundary", &fx, 1);

    // A lower number than the line picked was given out before it: the user
    // went on from there.
    let mut fx = line(12);
    fx.segs(3, 12..=20)
        .hist(2, &[(1, at(10, 512))], 0)
        .hist(3, &[(1, fork(512))], 0);
    accepted("an older timeline without WAL", &fx, 3);
}

/// A timeline without a segment in the catalog yet, newer than a line that
/// went on past the fork: the user left that line.
fn plan_announced_line_cases() {
    type Announce = fn(&mut Fx);
    let history: Announce = |fx| {
        fx.hist(2, &[(1, fork(512))], 0);
    };
    let twice: Announce = |fx| {
        fx.hist(2, &[(1, fork(512))], 0)
            .hist(2, &[(1, fork(1024))], 1);
    };
    let base: Announce = |fx| {
        fx.base(1, 2, fork(4096), fork(8192));
        fx.h.facts.backup_ends.pop();
    };
    let backup: Announce = |fx| {
        fx.backup(2, fork(4096), fork(8192), 0);
    };
    for (what, announce, lost) in [
        ("its history", history, &[][..]),
        ("two histories", twice, &[2]),
        ("a base on it", base, &[2]),
        ("a .backup of it", backup, &[2]),
    ] {
        let mut fx = line(20);
        let plan = fx.plan(&[], None, latest()).unwrap();
        announce(&mut fx);
        refused(&format!("announced by {what}"), &fx, &[], 1, &[2], lost);
        // Asked for, the old line is what it was.
        let asked = fx.plan(&[], Some(1), latest()).unwrap();
        assert_eq!(asked.files, plan.files, "announced by {what}");
    }
    // Asked for before it has a segment, the new line ends before the fork.
    let mut fx = line(20);
    history(&mut fx);
    let gap = gap_of(fx.plan(&[], Some(2), latest()), "a line without files");
    assert_eq!(gap.name, walfile_name(2, 12, SEG));
    for target in [Target::Lsn(at(7, 0)), latest_past((2, 12))] {
        let plan = fx.plan(&[], Some(2), target).unwrap();
        assert_eq!(plan.files, names(1, 5..=11));
    }
    // The line has the whole segment of the fork, and with it what was
    // written after the fork.
    let mut fx = line(12);
    history(&mut fx);
    refused(
        "announced, the fork segment is whole",
        &fx,
        &[],
        1,
        &[2],
        &[],
    );
    let mut fx = line(11);
    fx.segs(2, 12..=14).hist(2, &[(1, fork(512))], 0).hist(
        3,
        &[(1, fork(512)), (2, at(14, 512))],
        0,
    );
    refused("announced from the second timeline", &fx, &[], 2, &[3], &[]);
    // The line is known to go on, though its segment cannot be used.
    let mut fx = line(11);
    history(&mut fx);
    for segno in [12, 13] {
        let known = [(1, segno)];
        refused("announced, known only", &fx, &known, 1, &[2], &[]);
    }

    // A sibling of the line picked, forked later from the same parent.
    let mut fx = line(12);
    fx.segs(2, 12..=20)
        .hist(2, &[(1, fork(512))], 0)
        .hist(3, &[(1, fork(1024))], 0);
    refused("an announced sibling", &fx, &[], 2, &[3], &[]);
}

fn plan_explicit_timeline_cases() {
    let (lost, past, one) = (
        lost_fork_segment(),
        base_past_the_fork(),
        child_of_one_segment(),
    );
    for fx in lost.iter().chain([&past, &one]) {
        let plan = fx.plan(&[], Some(1), latest()).unwrap();
        assert_eq!(plan.files, names(1, 5..=12), "timeline 1 asked for");
    }
    for fx in &lost {
        let gap = gap_of(fx.plan(&[], Some(2), latest()), "(a) on timeline 2");
        assert_eq!(gap.name, walfile_name(2, 12, SEG));
    }
    assert_eq!(
        past.plan(&[], Some(2), latest()),
        Err(TargetRefusal::BaseNotRestorable),
        "(b) on timeline 2"
    );
    let plan = one.plan(&[], Some(2), latest()).unwrap();
    let mut files = names(1, 5..=11);
    files.extend(names(2, 12..=12));
    assert_eq!(plan.files, files, "(c) on timeline 2");
    let gap = gap_of(
        side_line_over_a_lost_parent().plan(&[], Some(1), latest()),
        "L3 on timeline 1",
    );
    assert_eq!(gap.name, walfile_name(1, 12, SEG));

    // Data on both leaves: the plan has the path asked for alone.
    let mut fx = line(20);
    fx.segs(2, 12..=18).hist(2, &[(1, fork(512))], 0);
    let plan = fx.plan(&[], Some(2), latest()).unwrap();
    let mut files = names(1, 5..=11);
    files.extend(names(2, 12..=18));
    assert_eq!(plan.files, files);
    assert_eq!((plan.timeline, plan.path.clone()), (2, vec![1, 2]));
    assert_eq!(fx.planned(&plan, None), Reached::Yes);
    assert_eq!(
        fx.plan(&[], Some(9), latest()),
        Err(TargetRefusal::UnknownTimeline)
    );
    assert_eq!(
        fx.plan(&[], Some(0), latest()),
        Err(TargetRefusal::UnknownTimeline)
    );

    // stop == switch: the base restores on the child; eight bytes later: not.
    let mut fx = Fx::new();
    fx.segs(1, 10..=12)
        .segs(2, 12..=18)
        .hist(2, &[(1, fork(4096))], 0)
        .base(0, 1, at(10, 0), fork(4096))
        .base(1, 1, at(10, 64), fork(4104));
    let plan = fx.plan(&[], Some(2), latest()).unwrap();
    assert_eq!(plan.base, 0, "stop == switch");
    assert_eq!(fx.planned(&plan, None), Reached::Yes, "stop == switch");
    fx.h.facts.bases.remove(0);
    assert_eq!(
        fx.plan(&[], Some(2), latest()),
        Err(TargetRefusal::BaseNotRestorable),
        "stop == switch + 1"
    );
    assert_eq!(fx.oracle(1, 2, None), Reached::No);
}

#[test]
fn window_survives_hostile_facts() {
    let mut fx = Fx::new();
    fx.h.facts.segments.push(SegmentFact {
        tli: 1,
        segno: u64::MAX,
        page_tli: 7,
        digest: [0; 32],
        mtime_ms: i64::MIN,
        batch: 77,
    });
    fx.h.facts.segments.push(SegmentFact {
        tli: 0,
        segno: 0,
        page_tli: 0,
        digest: [1; 32],
        mtime_ms: i64::MAX,
        batch: 0,
    });
    fx.h.facts.histories.push(HistoryFact {
        tli: 2,
        digest: [0; 32],
        entries: Vec::new(),
        batch: 0,
    });
    fx.h.facts.bases.push(BaseFact {
        id: 0,
        start_lsn: Lsn(u64::MAX),
        start_tli: u32::MAX,
        checkpoint_lsn: Lsn(0),
        time_ms: i64::MAX,
        complete: true,
    });
    fx.h.facts.backup_ends.push(BackupEndFact {
        name: String::new(),
        digest: [0; 32],
        start_lsn: Lsn(u64::MAX),
        start_tli: u32::MAX,
        stop_lsn: Lsn(0),
        stop_tli: 0,
        stop_time_ms: Some(i64::MIN),
        batch: 9,
    });
    for size in [0, 1, SEG, u64::MAX] {
        fx.h.facts.seg_size = size;
        let _ = window(&fx.h.facts, None);
        let _ = window(&fx.h.facts, Some(u32::MAX));
    }

    let mut many = Fx::new();
    for tli in 1..=u32::try_from(MAX_TIMELINES + 100).unwrap() {
        many.seg(tli, 5, 0, 0, 0);
    }
    let w = many.window(None);
    assert!(w.timelines.len() <= MAX_TIMELINES);
}

fn junk_facts() -> impl Strategy<Value = ChainFacts> {
    let lsn = prop_oneof![Just(0u64), any::<u64>(), 0u64..(64 << 20)].prop_map(Lsn);
    let tli = prop_oneof![Just(0u32), 1u32..5, any::<u32>()];
    let segno = prop_oneof![0u64..40, any::<u64>()];
    let segment = (tli.clone(), segno, 0u32..6, 0u8..3, 0u32..3, any::<i64>()).prop_map(
        |(tli, segno, page_tli, d, batch, mtime_ms)| SegmentFact {
            tli,
            segno,
            page_tli,
            digest: digest(tli, segno, d),
            mtime_ms,
            batch,
        },
    );
    let entry = (0u32..6, lsn.clone()).prop_map(|(parent_tli, switch_lsn)| HistoryEntry {
        parent_tli,
        switch_lsn,
        reason: String::new(),
    });
    let history = (
        tli.clone(),
        0u8..2,
        prop::collection::vec(entry, 0..4),
        0u32..3,
    )
        .prop_map(|(tli, d, entries, batch)| HistoryFact {
            tli,
            digest: digest(tli, 0, d),
            entries,
            batch,
        });
    let end = (tli.clone(), lsn.clone(), lsn.clone(), tli.clone(), 0u8..2).prop_map(
        |(start_tli, start_lsn, stop_lsn, stop_tli, d)| BackupEndFact {
            name: String::new(),
            digest: digest(start_tli, start_lsn.0, d),
            start_lsn,
            start_tli,
            stop_lsn,
            stop_tli,
            stop_time_ms: Some(0),
            batch: 0,
        },
    );
    let base = (0u32..4, tli, lsn.clone(), lsn, any::<bool>()).prop_map(
        |(id, start_tli, start_lsn, checkpoint_lsn, complete)| BaseFact {
            id,
            start_lsn,
            start_tli,
            checkpoint_lsn,
            time_ms: 0,
            complete,
        },
    );
    (
        prop_oneof![Just(SEG), Just(1u64 << 20), Just(0u64), any::<u64>()],
        prop::collection::vec(segment, 0..40),
        prop::collection::vec(history, 0..6),
        prop::collection::vec(end, 0..6),
        prop::collection::vec(base, 0..6),
    )
        .prop_map(
            |(seg_size, segments, histories, backup_ends, bases)| ChainFacts {
                seg_size,
                batches: vec![BatchFact {
                    id: 0,
                    time_cap_ms: 1000,
                }],
                segments,
                histories,
                backup_ends,
                bases,
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn window_never_panics_on_arbitrary_facts(facts in junk_facts(), tli in prop::option::of(0u32..6)) {
        let w = window(&facts, tli);
        prop_assert_eq!(w.bases.len(), facts.bases.len());
        let json = serde_json::to_string(&w).unwrap();
        prop_assert_eq!(serde_json::from_str::<Window>(&json).unwrap(), w);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn plan_never_panics_on_arbitrary_facts(
        facts in junk_facts(),
        known in prop::collection::vec((0u32..6, prop_oneof![0u64..40, any::<u64>()]), 0..8),
        tli in prop::option::of(prop_oneof![0u32..6, any::<u32>()]),
        lsn in prop_oneof![any::<u64>(), 0u64..(64 << 20)],
        time in any::<i64>(),
        accept_gap in prop::option::of(".{0,24}"),
    ) {
        for target in [
            Target::Latest { accept_gap },
            Target::Immediate,
            Target::Time(time),
            Target::Lsn(Lsn(lsn)),
            Target::Name,
        ] {
            if let Ok(plan) = plan_target(&facts, &known, tli, &target) {
                prop_assert!(plan.files.len() + plan.histories.len() <= MAX_PLAN_FILES);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Resource bound

fn million(count: u64) -> (ChainFacts, Lsn) {
    let fork_a = count * 2 / 5;
    let fork_b = count * 7 / 10;
    let mut facts = ChainFacts {
        seg_size: SEG,
        batches: vec![BatchFact {
            id: 0,
            time_cap_ms: i64::MAX / 2,
        }],
        ..ChainFacts::default()
    };
    let seg = |tli: u32, segno: u64| SegmentFact {
        tli,
        segno,
        page_tli: tli,
        digest: digest(tli, segno, 0),
        mtime_ms: i64::try_from(segno).unwrap_or(0),
        batch: 0,
    };
    facts.segments.extend((0..fork_a).map(|n| seg(1, n)));
    facts.segments.extend((fork_a..fork_b).map(|n| seg(2, n)));
    facts.segments.extend((fork_b..count).map(|n| seg(3, n)));
    let entry = |parent_tli: u32, segno: u64| HistoryEntry {
        parent_tli,
        switch_lsn: at(segno, 0),
        reason: String::new(),
    };
    for (tli, entries) in [
        (2u32, vec![entry(1, fork_a)]),
        (3, vec![entry(1, fork_a), entry(2, fork_b)]),
    ] {
        facts.histories.push(HistoryFact {
            tli,
            digest: digest(tli, 0, 9),
            entries,
            batch: 0,
        });
    }
    for id in 0..1000u32 {
        let segno = u64::from(id) * fork_a / 1000;
        let start = at(segno, 64);
        let stop = at(segno, 4096);
        facts.bases.push(BaseFact {
            id,
            start_lsn: start,
            start_tli: 1,
            checkpoint_lsn: start,
            time_ms: 1,
            complete: true,
        });
        facts.backup_ends.push(BackupEndFact {
            name: backup_file_name(1, start, SEG),
            digest: digest(1, start.0, 100),
            start_lsn: start,
            start_tli: 1,
            stop_lsn: stop,
            stop_tli: 1,
            stop_time_ms: None,
            batch: 0,
        });
    }
    (facts, at(count, 0))
}

/// The best of three runs: what else the machine does must not count.
fn timed(count: u64) -> Duration {
    let (facts, end) = million(count);
    let run = || {
        let started = Instant::now();
        let w = window(&facts, None);
        (started.elapsed(), w)
    };
    let (first, w) = run();
    let took = first.min(run().0).min(run().0);
    assert_eq!(w.timeline, Some(3));
    assert!(!w.ambiguous_timeline);
    assert_eq!(w.intervals.len(), 1);
    assert_eq!(w.intervals[0].end_lsn, end);
    assert!(w.gaps.is_empty());
    assert!(w.bases.iter().all(|b| b.state == BaseStateKind::Restorable));
    took
}

#[test]
fn window_scales_to_a_million_segments() {
    let half = timed(500_000);
    let full = timed(1_000_000);
    println!("pg_chain_props scale: 500k={half:?} 1M={full:?}");
    assert!(
        full <= Duration::from_secs(10),
        "a million segments took {full:?}"
    );
    assert!(
        full <= half * 3 + Duration::from_millis(300),
        "doubling the input took {full:?} against {half:?}"
    );
}

#[test]
fn plan_scales_to_a_million_segments() {
    let (mut facts, end) = million(1_000_000);
    for target in [latest(), Target::Immediate, Target::Lsn(at(500_000, 0))] {
        let started = Instant::now();
        let plan = plan_target(&facts, &[], None, &target).unwrap();
        let took = started.elapsed();
        println!("pg_chain_props plan scale: {target:?} {took:?}");
        assert!(took <= Duration::from_secs(10), "{target:?} took {took:?}");
        assert_eq!(plan.timeline, 3);
        if target == latest() {
            assert_eq!(plan.end_lsn, end);
            assert!(plan.files.len() > 500_000);
        }
    }

    // A plan longer than the bound is refused before it is built.
    let count = MAX_PLAN_FILES as u64 + 10;
    (facts, _) = million(count);
    facts.bases.truncate(1);
    assert_eq!(
        plan_target(&facts, &[], None, &latest()),
        Err(TargetRefusal::TooLarge { files: count + 2 })
    );
}
