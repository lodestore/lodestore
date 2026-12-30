//! The one check of an audit log against its anchors, for the server and for
//! `lode`, and the one answer both give.
//!
//! The rows are pushed one at a time and are not kept: only the hash of the row
//! before, the places where the chain breaks and the anchors that are still to
//! be met. There is no clock, no database and no network in here.
//!
//! A break, a record without a seal and a problem are named by digests of what
//! was seen, so an acknowledgement forgives exactly that and nothing that
//! happens later.

use std::collections::{BTreeMap, HashSet};
use std::io::{BufRead, Read};
use std::time::Duration;

use data_encoding::HEXLOWER;
use serde::Deserialize;
use serde_json::value::RawValue;

use super::anchor::{Anchor, AnchorSet, Versions};
use super::{
    ACKNOWLEDGE_GAP, Actor, Detail, EXPIRED, Envelope, ExportHeader, MAX_HEADER, MAX_LINE, Record,
    SERVICE_ACTIONS, Seal, SealKey, Text, export_line, is_sealed, is_service, record_hash,
};
use crate::crypto::{
    CTX_AUDIT_BREAK, CTX_AUDIT_PROBLEM, CTX_AUDIT_UNSEALED, audit_digest, finish_audit_digest,
};
use crate::error::Error;

/// The most breaks and records without a seal that are remembered together.
/// With more, the answer is always a mismatch: what was not remembered was not
/// seen by anybody and cannot be acknowledged.
pub const MAX_BREAKS: usize = 100_000;
/// How long a record may wait for an anchor.
pub const GRACE: Duration = Duration::from_secs(2 * 60 * 60);
/// The most breaks, and the most records without a seal, a report names. The
/// rest come with the reports that follow their acknowledgement.
const SHOWN: usize = 1000;
/// The digests of one `audit.acknowledge_gap` record, well within `MAX_BODY`.
const PER_RECORD: usize = 600;

/// A digest that names a point, a break, a record without a seal, a problem or
/// a log.
pub type Id = [u8; 16];

const NO_HASH: [u8; 32] = [0; 32];

fn grace_ms() -> i64 {
    i64::try_from(GRACE.as_millis()).unwrap_or(i64::MAX)
}

/// 64 lower case hex characters.
fn parse_hash(text: &str) -> Option<[u8; 32]> {
    let mut hash = [0; 32];
    if text.len() != 64 {
        return None;
    }
    (HEXLOWER.decode_mut(text.as_bytes(), &mut hash).ok()? == 32).then_some(hash)
}

fn parse_id(text: &str) -> Option<Id> {
    let mut id = [0; 16];
    if text.len() != 32 {
        return None;
    }
    (HEXLOWER.decode_mut(text.as_bytes(), &mut id).ok()? == 16).then_some(id)
}

/// The place where the chain breaks between two records. Before the first
/// record of a log the left side is number 0 with a hash of zeros; after the
/// last one the right side is what the head says the next record would name.
pub fn break_id(
    log: &Id,
    left: i64,
    left_hash: &[u8; 32],
    right: i64,
    right_hash: &[u8; 32],
) -> Id {
    audit_digest(
        CTX_AUDIT_BREAK,
        &[
            log,
            &left.to_be_bytes(),
            left_hash,
            &right.to_be_bytes(),
            right_hash,
        ],
    )
}

/// A record whose seal is lost or whose body gives no record.
pub fn unsealed_id(log: &Id, seq: i64, body_hash: &[u8; 32]) -> Id {
    audit_digest(CTX_AUDIT_UNSEALED, &[log, &seq.to_be_bytes(), body_hash])
}

fn problem_hasher(log: &Id, kind: ProblemKind) -> blake3::Hasher {
    let mut hasher = blake3::Hasher::new_derive_key(CTX_AUDIT_PROBLEM);
    hasher.update(log);
    hasher.update(&[kind as u8]);
    hasher
}

/// The name of a problem made of `parts`, in any order. `Columns` is named in
/// the order of its records instead.
pub fn problem_id(log: &Id, kind: ProblemKind, parts: &[Id]) -> Id {
    let mut parts = parts.to_vec();
    parts.sort_unstable();
    parts.dedup();
    let mut hasher = problem_hasher(log, kind);
    for part in &parts {
        hasher.update(part);
    }
    finish_audit_digest(&hasher)
}

/// The byte of each kind is part of its problem ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProblemKind {
    Missing = 1,
    Changed = 2,
    OtherLog = 3,
    /// Set by the server, whose columns can disagree with the bodies.
    Columns = 4,
    /// Set by the server, which remembers the anchors it wrote.
    AnchorGone = 5,
}

impl ProblemKind {
    pub fn name(self) -> &'static str {
        match self {
            ProblemKind::Missing => "missing",
            ProblemKind::Changed => "changed",
            ProblemKind::OtherLog => "other_log",
            ProblemKind::Columns => "columns",
            ProblemKind::AnchorGone => "anchor_gone",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub id: Id,
    pub kind: ProblemKind,
    /// The first and the last record number.
    pub from: i64,
    pub to: i64,
    pub from_at: Option<i64>,
    pub to_at: Option<i64>,
    /// How many records are missing, changed or differ from their columns.
    pub count: Option<u64>,
    pub points: Vec<Id>,
    pub breaks: Vec<Id>,
    pub unsealed: Vec<Id>,
    /// The other logs.
    pub logs: Vec<Id>,
    /// Of `Columns`: the first record numbers.
    pub records: Vec<i64>,
    /// Of `Columns`: how many records differ from their columns. Those are
    /// repaired, not acknowledged.
    pub columns: u64,
}

impl Problem {
    pub fn new(kind: ProblemKind, from: i64, to: i64) -> Problem {
        Problem {
            id: [0; 16],
            kind,
            from,
            to,
            from_at: None,
            to_at: None,
            count: to
                .checked_sub(from)
                .and_then(|more| u64::try_from(more).ok())
                .map(|more| more.saturating_add(1)),
            points: Vec::new(),
            breaks: Vec::new(),
            unsealed: Vec::new(),
            logs: Vec::new(),
            records: Vec::new(),
            columns: 0,
        }
    }

    /// Sets `id` from the kind and the parts.
    fn named(mut self, log: &Id) -> Problem {
        let parts = [&self.points, &self.breaks, &self.unsealed, &self.logs]
            .into_iter()
            .flatten()
            .copied()
            .collect::<Vec<_>>();
        self.id = problem_id(log, self.kind, &parts);
        self
    }
}

/// What an `audit.acknowledge_gap` record says. Only the four lists forgive;
/// the rest is for showing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Gap {
    /// A [`ProblemKind::name`], or that of a later version.
    pub kind: String,
    /// The problem id: the parts of a large problem share it.
    pub problem: Id,
    pub reason: String,
    pub from: i64,
    pub to: i64,
    pub from_at: Option<i64>,
    pub to_at: Option<i64>,
    pub count: Option<u64>,
    pub points: Vec<Id>,
    pub breaks: Vec<Id>,
    pub unsealed: Vec<Id>,
    pub logs: Vec<Id>,
}

impl Gap {
    /// The records that acknowledge `problem`: one, or several with the same
    /// `problem` where the digests do not fit into one.
    pub fn of(problem: &Problem, reason: &str) -> Vec<Gap> {
        let empty = Gap {
            kind: problem.kind.name().into(),
            problem: problem.id,
            reason: reason.into(),
            from: problem.from,
            to: problem.to,
            from_at: problem.from_at,
            to_at: problem.to_at,
            count: problem.count,
            ..Gap::default()
        };
        let mut gaps = vec![empty.clone()];
        let lists = [
            (&problem.points, 0),
            (&problem.breaks, 1),
            (&problem.unsealed, 2),
            (&problem.logs, 3),
        ];
        let mut used = 0;
        for (ids, list) in lists {
            for id in ids {
                if used == PER_RECORD {
                    gaps.push(empty.clone());
                    used = 0;
                }
                if let Some(gap) = gaps.last_mut() {
                    let target = match list {
                        0 => &mut gap.points,
                        1 => &mut gap.breaks,
                        2 => &mut gap.unsealed,
                        _ => &mut gap.logs,
                    };
                    target.push(*id);
                    used += 1;
                }
            }
        }
        gaps
    }

    /// The `details` of the record; written with nothing cut.
    pub fn details(&self) -> BTreeMap<String, Detail> {
        let mut details: Vec<(&str, Detail)> = vec![
            ("kind", self.kind.as_str().into()),
            ("problem", HEXLOWER.encode(&self.problem).into()),
            ("reason", self.reason.as_str().into()),
            ("from", self.from.into()),
            ("to", self.to.into()),
        ];
        let count = self.count.and_then(|count| i64::try_from(count).ok());
        for (name, value) in [
            ("from_at", self.from_at),
            ("to_at", self.to_at),
            ("count", count),
        ] {
            details.extend(value.map(|value| (name, value.into())));
        }
        for (name, ids) in [
            ("points", &self.points),
            ("breaks", &self.breaks),
            ("unsealed", &self.unsealed),
            ("logs", &self.logs),
        ] {
            let items = ids.iter().map(|id| Text::from(HEXLOWER.encode(id)));
            let list = Detail::List {
                items: items.collect(),
                total: ids.len() as u64,
                codes: true,
            };
            details.push((name, list));
        }
        details
            .into_iter()
            .map(|(name, value)| (name.into(), value))
            .collect()
    }

    pub fn parse(details: &BTreeMap<String, Detail>) -> Option<Gap> {
        let text = |name| match details.get(name) {
            Some(Detail::Text(text)) => Some(text.as_str()),
            _ => None,
        };
        let number = |name| match details.get(name) {
            Some(Detail::Int(number)) => Some(*number),
            _ => None,
        };
        let list = |name| match details.get(name) {
            None => Some(Vec::new()),
            Some(Detail::List { items, .. }) => {
                items.iter().map(|item| parse_id(item.as_str())).collect()
            }
            Some(_) => None,
        };
        Some(Gap {
            kind: text("kind")?.into(),
            problem: parse_id(text("problem")?)?,
            reason: text("reason")?.into(),
            from: number("from")?,
            to: number("to")?,
            from_at: number("from_at"),
            to_at: number("to_at"),
            count: number("count").and_then(|count| u64::try_from(count).ok()),
            points: list("points")?,
            breaks: list("breaks")?,
            unsealed: list("unsealed")?,
            logs: list("logs")?,
        })
    }
}

/// A gap somebody acknowledged, with who and when. It stays in every report of
/// the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acknowledgement {
    pub seq: u64,
    pub at: i64,
    pub actor: Option<Actor>,
    /// The log it was written into; it forgives in no other.
    pub log: String,
    pub gap: Gap,
}

impl Acknowledgement {
    /// `None` unless `record` is an acknowledgement. Its seals are not checked
    /// here.
    pub fn from_record(record: &Record) -> Option<Acknowledgement> {
        (is_service(record) && record.action == ACKNOWLEDGE_GAP).then_some(())?;
        Some(Acknowledgement {
            seq: record.seq,
            at: record.at,
            actor: record.actor.clone(),
            log: record.log.clone(),
            gap: Gap::parse(&record.details)?,
        })
    }
}

/// A log that held anchors before the file begins. It changes nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EarlierLog {
    pub log: Id,
    pub last: i64,
    /// When its latest anchor was made.
    pub at: i64,
}

#[derive(Debug, Clone)]
pub struct Report {
    /// The numbers of the first and the last row, and how many rows there were.
    pub first: Option<i64>,
    pub last: Option<i64>,
    pub records: u64,
    /// The highest number an anchor confirms; 0 if none does.
    pub confirmed_to: i64,
    /// What is wrong and not acknowledged.
    pub problems: Vec<Problem>,
    pub acknowledged: Vec<Acknowledgement>,
    /// There are more breaks or records without a seal than the problems name.
    pub more: bool,
    /// More than [`MAX_BREAKS`]: always a mismatch.
    pub overflow: bool,
    pub earlier_logs: Vec<EarlierLog>,
    /// Of a file: the newest anchor of the log beyond its end.
    pub later: Option<Anchor>,
    /// Of a file: the first records that acknowledge a problem and whose seals do
    /// not verify. They forgive nothing and keep the answer from being `Ok`.
    pub unsealed_acknowledgements: Vec<i64>,
    log: Id,
    /// Something was acknowledged, or an acknowledgement is part of the log.
    closed: bool,
    confirmed: HashSet<Anchor>,
    /// The earliest and latest time of the rows up to each confirmed number,
    /// counted from the one before it, and of the rows after the last one.
    spans: Vec<(i64, Option<(i64, i64)>)>,
    open: Option<(i64, i64)>,
}

impl Report {
    /// Whether `anchor` matches the log.
    pub fn confirms(&self, anchor: &Anchor) -> bool {
        self.confirmed.contains(anchor)
    }

    /// Applies an acknowledgement written after [`Verifier::finish`]: what it
    /// names leaves the problems.
    pub fn acknowledge(&mut self, ack: Acknowledgement) {
        if parse_id(&ack.log) != Some(self.log) {
            return;
        }
        let gap = &ack.gap;
        self.problems.retain_mut(|problem| {
            problem.points.retain(|id| !gap.points.contains(id));
            problem.breaks.retain(|id| !gap.breaks.contains(id));
            problem.unsealed.retain(|id| !gap.unsealed.contains(id));
            problem.logs.retain(|id| !gap.logs.contains(id));
            problem.columns > 0
                || !(problem.points.is_empty()
                    && problem.breaks.is_empty()
                    && problem.unsealed.is_empty()
                    && problem.logs.is_empty())
        });
        self.closed = true;
        self.acknowledged.push(ack);
    }
}

#[derive(Clone, Copy)]
struct FileRules {
    from: Option<i64>,
    to: Option<i64>,
    after: Option<u64>,
}

struct Point {
    anchor: Anchor,
    matched: bool,
    /// The time of the row with the anchor's number.
    row_at: Option<i64>,
    /// The first row up to that number that is later than the anchor, with the
    /// time of the row before it.
    later: Option<(i64, Option<i64>)>,
    /// The first number of the gap the anchor's number is in, with the time of
    /// the row before it.
    gap: Option<(i64, Option<i64>)>,
}

#[derive(Clone, Copy)]
struct Row {
    seq: i64,
    hash: [u8; 32],
    /// The hash stored beside the body.
    column: Option<[u8; 32]>,
    at: Option<i64>,
}

#[derive(Clone, Copy)]
struct Break {
    id: Id,
    /// Which boundary: before the row of this index, or after the last one.
    boundary: u64,
    left: Option<(i64, Option<i64>)>,
    right: Option<(i64, Option<i64>)>,
    /// The row on the right is wrong by itself.
    right_bad: bool,
}

/// The first row with a number of 1 or more.
#[derive(Clone, Copy)]
struct Start {
    seq: i64,
    prev: Option<[u8; 32]>,
    at: Option<i64>,
    own: bool,
}

struct Columns {
    hasher: blake3::Hasher,
    count: u64,
    records: Vec<i64>,
    from: Option<(i64, Option<i64>)>,
    to: Option<(i64, Option<i64>)>,
}

#[derive(Clone, Copy)]
struct OtherAnchors {
    last: i64,
    first_at: i64,
    last_at: i64,
}

pub struct Verifier {
    log: Id,
    log_hex: String,
    keys: Vec<SealKey>,
    max_breaks: usize,
    file: Option<FileRules>,
    /// The anchors of this log by number, and their order by time.
    points: Vec<Point>,
    by_time: Vec<usize>,
    next_point: usize,
    next_time: usize,
    others: BTreeMap<Id, OtherAnchors>,
    records: u64,
    first: Option<(i64, Option<[u8; 32]>, Option<i64>)>,
    prev: Option<Row>,
    start: Option<Start>,
    /// The start of the log is accounted for.
    proven: bool,
    /// The break before the first row.
    head_break: Option<Break>,
    breaks: Vec<Break>,
    unsealed: Vec<(i64, Id, Option<i64>)>,
    overflow: bool,
    columns: Columns,
    acks: Vec<Acknowledgement>,
    unsealed_acks: Vec<i64>,
    closed: bool,
    spans: Vec<(i64, Option<(i64, i64)>)>,
    open: Option<(i64, i64)>,
}

fn widen(range: &mut Option<(i64, i64)>, low: i64, high: i64) {
    let (a, b) = range.unwrap_or((low, high));
    *range = Some((a.min(low), b.max(high)));
}

impl Verifier {
    fn new(
        log: Id,
        anchors: impl IntoIterator<Item = Anchor>,
        keys: Vec<SealKey>,
        file: Option<FileRules>,
    ) -> Verifier {
        let mut points = Vec::new();
        let mut others: BTreeMap<Id, OtherAnchors> = BTreeMap::new();
        for anchor in anchors {
            if anchor.log == log {
                points.push(anchor);
                continue;
            }
            let other = others.entry(anchor.log).or_insert(OtherAnchors {
                last: anchor.seq,
                first_at: anchor.created,
                last_at: anchor.created,
            });
            other.last = other.last.max(anchor.seq);
            other.first_at = other.first_at.min(anchor.created);
            other.last_at = other.last_at.max(anchor.created);
        }
        points.sort_unstable_by_key(|a| (a.seq, a.created, a.hash));
        points.dedup();
        let points: Vec<Point> = points
            .into_iter()
            .map(|anchor| Point {
                anchor,
                matched: false,
                row_at: None,
                later: None,
                gap: None,
            })
            .collect();
        let mut by_time: Vec<usize> = (0..points.len()).collect();
        by_time.sort_by_key(|&i| points.get(i).map(|p| p.anchor.created));
        Verifier {
            log,
            log_hex: HEXLOWER.encode(&log),
            keys,
            max_breaks: MAX_BREAKS,
            file,
            points,
            by_time,
            next_point: 0,
            next_time: 0,
            others,
            records: 0,
            first: None,
            prev: None,
            start: None,
            proven: false,
            head_break: None,
            breaks: Vec::new(),
            unsealed: Vec::new(),
            overflow: false,
            columns: Columns {
                hasher: problem_hasher(&log, ProblemKind::Columns),
                count: 0,
                records: Vec::new(),
                from: None,
                to: None,
            },
            acks: Vec::new(),
            unsealed_acks: Vec::new(),
            closed: false,
            spans: Vec::new(),
            open: None,
        }
    }

    /// Checks the log `log` against `anchors` of any log. `keys` are those of
    /// the repositories in the order they were connected. `accepted` are
    /// acknowledgements taken before, whose records are gone.
    pub fn for_log(
        log: Id,
        anchors: impl IntoIterator<Item = Anchor>,
        keys: Vec<SealKey>,
        accepted: Vec<Acknowledgement>,
    ) -> Verifier {
        let mut verifier = Verifier::new(log, anchors, keys, None);
        let hex = verifier.log_hex.clone();
        verifier.acks = accepted.into_iter().filter(|a| a.log == hex).collect();
        verifier.closed = !verifier.acks.is_empty();
        verifier
    }

    /// Checks the lines of an export; `None` if the header names no log. The
    /// lines of the file are pushed first, then those of `service`.
    pub fn for_file(
        header: &ExportHeader,
        anchors: impl IntoIterator<Item = Anchor>,
        keys: Vec<SealKey>,
    ) -> Option<Verifier> {
        let rules = FileRules {
            from: header.from,
            to: header.to,
            after: header.after,
        };
        Some(Verifier::new(
            parse_id(&header.log)?,
            anchors,
            keys,
            Some(rules),
        ))
    }

    /// Fewer breaks than [`MAX_BREAKS`], for tests.
    pub fn with_max_breaks(mut self, max: usize) -> Verifier {
        self.max_breaks = max;
        self
    }

    fn full(&self) -> bool {
        self.breaks.len() + self.unsealed.len() + usize::from(self.head_break.is_some())
            >= self.max_breaks
    }

    /// The next row: its number, the hash stored with it, the exact body and
    /// its seals. Rows come by number.
    pub fn push(&mut self, seq: i64, hash: &str, body: &str, seals: &[Seal]) {
        let digest = record_hash(body.as_bytes());
        let envelope = Envelope::parse(body).ok();
        let at = envelope.as_ref().map(|e| e.at);
        let named = envelope.as_ref().and_then(|e| parse_hash(&e.prev));
        // The body says the number and the log of its row.
        let own = named.is_some()
            && envelope
                .as_ref()
                .is_some_and(|e| u64::try_from(seq) == Ok(e.seq) && e.log == self.log_hex);
        self.boundary(seq, named, own, at);
        if self.first.is_none() {
            self.first = Some((seq, named, at));
        }
        if seq >= 1 && self.start.is_none() {
            self.start = Some(Start {
                seq,
                prev: named,
                at,
                own,
            });
            let by_file = self.file.is_some_and(|file| {
                file.from.zip(at).is_some_and(|(from, at)| at < from)
                    || file
                        .after
                        .is_some_and(|after| u64::try_from(seq) == Ok(after))
            });
            self.proven = own && ((seq == 1 && named == Some(NO_HASH)) || by_file);
        }
        self.meet(seq, &digest, at);
        self.records = self.records.saturating_add(1);
        self.prev = Some(Row {
            seq,
            hash: digest,
            column: parse_hash(hash),
            at,
        });
        if own && let Some((record, sealed)) = self.service_record(seq, &digest, body, seals) {
            let acknowledges = record.action == ACKNOWLEDGE_GAP;
            if sealed {
                self.closed |= acknowledges;
                self.apply(&record);
            } else if acknowledges && self.file.is_some() {
                // The hash does not cover the seals: they may have been taken off.
                self.closed = true;
                if self.unsealed_acks.len() < SHOWN {
                    self.unsealed_acks.push(seq);
                }
            }
        }
    }

    fn boundary(&mut self, seq: i64, named: Option<[u8; 32]>, own: bool, at: Option<i64>) {
        let right_hash = named.unwrap_or(NO_HASH);
        let right_bad = !own || seq < 1;
        let Some(left) = self.prev else {
            if !(seq == 1 && named == Some(NO_HASH) && own) {
                self.head_break = Some(Break {
                    id: break_id(&self.log, 0, &NO_HASH, seq, &right_hash),
                    boundary: 0,
                    left: None,
                    right: Some((seq, at)),
                    right_bad,
                });
            }
            return;
        };
        let holds = left.seq.checked_add(1) == Some(seq)
            && !right_bad
            && named == Some(left.hash)
            && left.column == Some(left.hash);
        if holds {
            return;
        }
        if self.full() {
            self.overflow = true;
            return;
        }
        self.breaks.push(Break {
            id: break_id(&self.log, left.seq, &left.hash, seq, &right_hash),
            boundary: self.records,
            left: Some((left.seq, left.at)),
            right: Some((seq, at)),
            right_bad,
        });
    }

    /// Compares the anchors up to the row `seq` with it.
    fn meet(&mut self, seq: i64, digest: &[u8; 32], at: Option<i64>) {
        let before = self.prev;
        while let Some(point) = self.points.get_mut(self.next_point)
            && point.anchor.seq < seq
        {
            if let Some(row) = before
                && point.anchor.seq > row.seq
            {
                point.gap = Some((row.seq.saturating_add(1), row.at));
            }
            self.next_point += 1;
        }
        let mut confirmed = false;
        while let Some(point) = self.points.get_mut(self.next_point)
            && point.anchor.seq == seq
        {
            point.matched = point.anchor.hash == *digest;
            point.row_at = at;
            confirmed |= point.matched;
            self.next_point += 1;
        }
        if let Some(at) = at {
            while let Some(&index) = self.by_time.get(self.next_time)
                && let Some(point) = self.points.get_mut(index)
                && point.anchor.created < at
            {
                if seq >= 1 && point.anchor.seq >= seq {
                    point.later = Some((seq, before.and_then(|row| row.at)));
                }
                self.next_time += 1;
            }
            widen(&mut self.open, at, at);
        }
        if confirmed {
            self.spans.push((seq, self.open.take()));
        }
    }

    /// A service line of an export: it is no part of the chain of the file.
    pub fn service(&mut self, body: &str, seals: &[Seal]) {
        let Ok(envelope) = Envelope::parse(body) else {
            return;
        };
        let Ok(seq) = i64::try_from(envelope.seq) else {
            return;
        };
        let digest = record_hash(body.as_bytes());
        if envelope.log == self.log_hex
            && let Some((record, true)) = self.service_record(seq, &digest, body, seals)
        {
            self.apply(&record);
        }
    }

    /// The service record in `body`, and whether its seals give it force.
    fn service_record(
        &self,
        seq: i64,
        digest: &[u8; 32],
        body: &str,
        seals: &[Seal],
    ) -> Option<(Record, bool)> {
        #[derive(Deserialize)]
        struct Action {
            action: String,
        }
        let action = serde_json::from_str::<Action>(body).ok()?.action;
        SERVICE_ACTIONS.contains(&action.as_str()).then_some(())?;
        let record = Record::parse(body).ok()?;
        let sealed = is_sealed(&self.keys, seq, digest, seals);
        is_service(&record).then_some((record, sealed))
    }

    fn apply(&mut self, record: &Record) {
        if record.action == EXPIRED
            && let Some(start) = self.start
            && start.own
            && let Some(prev) = start.prev
            && record.details.get("through_seq") == Some(&Detail::Int(start.seq - 1))
            && record.details.get("through_hash") == Some(&HEXLOWER.encode(&prev).into())
        {
            self.proven = true;
        }
        self.acks.extend(Acknowledgement::from_record(record));
    }

    /// The server's columns of the row `seq` differ from its body.
    pub fn mark_columns(&mut self, seq: i64, body_hash: &[u8; 32]) {
        let columns = &mut self.columns;
        columns.hasher.update(&body_hash[..16]);
        columns.count = columns.count.saturating_add(1);
        if columns.records.len() < SHOWN {
            columns.records.push(seq);
        }
        let at = self
            .prev
            .filter(|row| row.seq == seq)
            .and_then(|row| row.at);
        columns.from.get_or_insert((seq, at));
        columns.to = Some((seq, at));
    }

    /// The row `seq` is a service record without force: its seal is lost or its
    /// body gives no record.
    pub fn mark_unsealed(&mut self, seq: i64, body_hash: &[u8; 32]) {
        if self.full() {
            self.overflow = true;
            return;
        }
        let at = self
            .prev
            .filter(|row| row.seq == seq)
            .and_then(|row| row.at);
        let id = unsealed_id(&self.log, seq, body_hash);
        self.unsealed.push((seq, id, at));
    }

    /// What is wrong with the rows pushed so far, given the number and the hash
    /// the log ends at; without `head` it ends at the last row, as a file does.
    /// Nothing changes: more rows may follow.
    pub fn finish(&self, head: Option<(i64, &str)>) -> Report {
        let last = self.prev.map_or(0, |row| row.seq);
        let (head_seq, head_hash) = match head {
            Some((seq, hash)) => (seq, parse_hash(hash).unwrap_or(NO_HASH)),
            None => (
                last,
                self.prev.and_then(|row| row.column).unwrap_or(NO_HASH),
            ),
        };
        let mut overflow = self.overflow;
        let mut breaks = self.all_breaks(head_seq, head_hash, &mut overflow);

        let mut closed = self.closed;
        let mut acks: Vec<Acknowledgement> = Vec::new();
        for ack in &self.acks {
            if !acks.contains(ack) {
                acks.push(ack.clone());
            }
        }
        let listed = |list: fn(&Gap) -> &Vec<Id>| -> HashSet<Id> {
            acks.iter()
                .flat_map(|a| list(&a.gap).iter().copied())
                .collect()
        };
        let forgiven_points = listed(|g| &g.points);
        let forgiven_breaks = listed(|g| &g.breaks);
        let forgiven_unsealed = listed(|g| &g.unsealed);
        let forgiven_logs = listed(|g| &g.logs);

        breaks.retain(|b| {
            let keep = !forgiven_breaks.contains(&b.id);
            closed |= !keep;
            keep
        });
        let mut more = breaks.len() > SHOWN;
        breaks.truncate(SHOWN);

        // The anchors against the rows, and what each mismatch starts at.
        let mut confirmed = HashSet::new();
        let mut confirmed_to = 0;
        let mut later: Option<Anchor> = None;
        let mut compared: Vec<Compared> = Vec::new();
        let mut last_matched: Option<(i64, Option<i64>)> = None;
        for point in &self.points {
            let anchor = point.anchor;
            let beyond = anchor.seq > last;
            if let Some(file) = self.file
                && beyond
                && !file.to.is_some_and(|to| anchor.created < to)
            {
                // After a restore the log may stay below an acknowledged anchor
                // for long, and a file by number says no time to tell them apart.
                if file.to.is_none() && forgiven_points.contains(&anchor.point_id()) {
                    closed = true;
                    continue;
                }
                if later.is_none_or(|l| (l.created, l.seq) < (anchor.created, anchor.seq)) {
                    later = Some(anchor);
                }
                continue;
            }
            let matched = match self.start {
                Some(start) if anchor.seq < start.seq => {
                    // Older records are accounted for by the start of the log;
                    // only the last of them is named by the first row.
                    if !(self.proven && anchor.seq == start.seq - 1) {
                        continue;
                    }
                    start.prev == Some(anchor.hash)
                }
                _ => point.matched,
            };
            if matched {
                confirmed.insert(anchor);
                confirmed_to = confirmed_to.max(anchor.seq);
                last_matched = Some((anchor.seq, point.row_at));
                compared.push(Compared {
                    anchor,
                    wrong: None,
                });
                continue;
            }
            let id = anchor.point_id();
            if forgiven_points.contains(&id) {
                closed = true;
                continue;
            }
            let previous = || match (last_matched, self.start) {
                (Some((seq, at)), _) => (seq.saturating_add(1), at),
                (None, Some(start)) => (start.seq, start.at),
                (None, None) => (1, None),
            };
            let (from, missing) = if let Some(later) = point.later {
                (later, true)
            } else if beyond {
                let at = self.prev.and_then(|row| row.at);
                ((last.max(0).saturating_add(1), at), true)
            } else if let Some(gap) = point.gap {
                (gap, true)
            } else {
                (previous(), false)
            };
            compared.push(Compared {
                anchor,
                wrong: Some(Wrong {
                    id,
                    from,
                    missing,
                    row_at: point.row_at,
                }),
            });
        }

        // Anchors in the order they were made; a matched one or a number that
        // goes back ends a problem.
        compared.sort_by_key(|c| (c.anchor.created, c.anchor.seq));
        let mut segments: Vec<Vec<(Anchor, Wrong)>> = Vec::new();
        let mut open = false;
        for c in compared {
            let Some(wrong) = c.wrong else {
                open = false;
                continue;
            };
            let goes_back = segments
                .last()
                .and_then(|s| s.last())
                .is_some_and(|(before, _)| c.anchor.seq < before.seq);
            if !open || goes_back {
                segments.push(Vec::new());
                open = true;
            }
            if let Some(segment) = segments.last_mut() {
                segment.push((c.anchor, wrong));
            }
        }
        let mut problems: Vec<Problem> = segments
            .into_iter()
            .filter_map(|segment| self.of_points(&segment, &mut breaks, head_seq))
            .collect();
        problems.extend(self.of_breaks(breaks, head_seq));

        // The other logs.
        let mut earlier_logs = Vec::new();
        for (log, other) in &self.others {
            let of_file = self.file.is_none()
                || self
                    .first
                    .is_none_or(|(seq, _, at)| seq == 1 || at.is_none_or(|at| other.last_at >= at));
            if !of_file {
                earlier_logs.push(EarlierLog {
                    log: *log,
                    last: other.last,
                    at: other.last_at,
                });
                continue;
            }
            if forgiven_logs.contains(log) {
                closed = true;
                continue;
            }
            let mut problem = Problem::new(ProblemKind::OtherLog, 1, other.last);
            problem.count = None;
            problem.from_at = Some(other.first_at);
            problem.to_at = Some(other.last_at);
            problem.logs = vec![*log];
            problems.push(problem.named(&self.log));
        }

        // The columns and the records without a seal.
        let unsealed: Vec<_> = self
            .unsealed
            .iter()
            .filter(|(_, id, _)| {
                let keep = !forgiven_unsealed.contains(id);
                closed |= !keep;
                keep
            })
            .collect();
        more |= unsealed.len() > SHOWN;
        problems.extend(self.of_columns(&unsealed));
        problems.sort_by_key(|p| (p.from, p.kind, p.to));

        Report {
            first: self.first.map(|(seq, _, _)| seq),
            last: self.prev.map(|row| row.seq),
            records: self.records,
            confirmed_to,
            problems,
            acknowledged: acks,
            more: more || overflow,
            overflow,
            earlier_logs,
            later,
            unsealed_acknowledgements: self.unsealed_acks.clone(),
            log: self.log,
            closed,
            confirmed,
            spans: self.spans.clone(),
            open: self.open,
        }
    }

    /// The breaks between the rows, with the one before them and the one after.
    fn all_breaks(&self, head_seq: i64, head_hash: [u8; 32], overflow: &mut bool) -> Vec<Break> {
        let accounted = |b: &Break| self.proven && b.right.is_some_and(|(seq, _)| seq >= 1);
        let mut breaks: Vec<Break> = self
            .head_break
            .filter(|b| !accounted(b))
            .into_iter()
            .chain(self.breaks.iter().copied())
            .collect();
        let mut add = |breaks: &mut Vec<Break>, at: usize, new: Break| {
            if breaks.len() + self.unsealed.len() >= self.max_breaks {
                *overflow = true;
            } else {
                breaks.insert(at, new);
            }
        };

        // Rows beyond the head are rows of the chain: the log breaks before the
        // first of them.
        if let (Some(last), Some((first, first_prev, first_at))) = (self.prev, self.first)
            && head_seq < last.seq
        {
            let parts_there = |b: &Break| {
                b.left.is_none_or(|(seq, _)| seq <= head_seq)
                    && b.right.is_some_and(|(seq, _)| seq > head_seq)
            };
            if !breaks.iter().any(parts_there) {
                let new = if head_seq < first {
                    Break {
                        id: break_id(
                            &self.log,
                            0,
                            &NO_HASH,
                            first,
                            &first_prev.unwrap_or(NO_HASH),
                        ),
                        boundary: 0,
                        left: None,
                        right: Some((first, first_at)),
                        right_bad: false,
                    }
                } else {
                    // The chain holds here, so the row after the head names the
                    // row at the head, as the head does.
                    let next = head_seq.saturating_add(1);
                    let past = u64::try_from(last.seq.saturating_sub(head_seq)).unwrap_or(0);
                    Break {
                        id: break_id(&self.log, head_seq, &head_hash, next, &head_hash),
                        boundary: self.records.saturating_sub(past),
                        left: Some((head_seq, None)),
                        right: Some((next, None)),
                        right_bad: false,
                    }
                };
                let at = breaks.partition_point(|b| b.boundary < new.boundary);
                add(&mut breaks, at, new);
            }
        }

        let ends_well = match self.prev {
            Some(row) => {
                head_seq == row.seq && head_hash == row.hash && row.column == Some(row.hash)
            }
            None => head_seq == 0 && head_hash == NO_HASH,
        };
        if !ends_well {
            let (left, left_hash) = self.prev.map_or((0, NO_HASH), |row| (row.seq, row.hash));
            let new = Break {
                id: break_id(
                    &self.log,
                    left,
                    &left_hash,
                    head_seq.saturating_add(1),
                    &head_hash,
                ),
                boundary: self.records,
                left: self.prev.map(|row| (row.seq, row.at)),
                right: None,
                right_bad: false,
            };
            let at = breaks.len();
            add(&mut breaks, at, new);
        }
        breaks
    }

    /// The problem of anchors that do not match, with the breaks inside it.
    fn of_points(
        &self,
        segment: &[(Anchor, Wrong)],
        breaks: &mut Vec<Break>,
        head_seq: i64,
    ) -> Option<Problem> {
        let (end, end_wrong) = segment.iter().max_by_key(|(a, _)| (a.seq, a.created))?;
        let missing = segment.iter().any(|(_, w)| w.missing);
        let (mut from, from_at) = segment
            .iter()
            .filter(|(_, w)| w.missing == missing)
            .map(|(_, w)| w.from)
            .min_by_key(|(seq, _)| *seq)?;
        let mut to = end.seq;
        from = from.min(to);
        let inside: Vec<Break> = breaks
            .extract_if(.., |b| {
                let range = from..=to;
                let left = b.left.map_or(0, |(seq, _)| seq);
                let right = b.right.map_or(head_seq.saturating_add(1), |(seq, _)| seq);
                b.left.is_some() && range.contains(&left)
                    || b.right.is_some() && range.contains(&right)
                    || left < from && right > to
            })
            .collect();
        for (low, high) in inside.iter().filter_map(|b| gap_of(b, head_seq)) {
            from = from.min(low);
            to = to.max(high);
        }
        let kind = if missing {
            ProblemKind::Missing
        } else {
            ProblemKind::Changed
        };
        let mut problem = Problem::new(kind, from, to);
        problem.from_at = from_at;
        problem.to_at = if missing {
            Some(end.created)
        } else {
            end_wrong.row_at
        };
        problem.points = segment.iter().map(|(_, w)| w.id).collect();
        problem.breaks = inside.iter().map(|b| b.id).collect();
        Some(problem.named(&self.log))
    }

    /// The problems of the breaks no anchor accounts for.
    fn of_breaks(&self, breaks: Vec<Break>, head_seq: i64) -> Vec<Problem> {
        let beyond = self.prev.is_some_and(|row| head_seq < row.seq);
        let mut below = Vec::new();
        let mut past = Vec::new();
        let mut runs: Vec<Vec<Break>> = Vec::new();
        for b in breaks {
            let under = |side: Option<(i64, Option<i64>)>| side.is_some_and(|(seq, _)| seq < 1);
            // A row below 1 in front of a log that lost its start does not
            // hide what is lost.
            let lost = !self.proven && gap_of(&b, head_seq).is_some();
            if under(b.right) || under(b.left) && !lost {
                below.push(b);
            } else if beyond && b.right.is_none_or(|(seq, _)| seq > head_seq) {
                past.push(b);
            } else {
                match runs.last_mut() {
                    Some(run) if run.last().is_some_and(|l| l.boundary + 1 == b.boundary) => {
                        run.push(b)
                    }
                    _ => runs.push(vec![b]),
                }
            }
        }
        let mut problems: Vec<Problem> =
            runs.iter().map(|run| self.of_run(run, head_seq)).collect();
        problems.extend(self.of_outside(&below, |seq| seq < 1));
        problems.extend(self.of_outside(&past, |seq| seq > head_seq));
        problems
    }

    /// Rows that have no place in the log.
    fn of_outside(&self, breaks: &[Break], outside: impl Fn(i64) -> bool) -> Option<Problem> {
        let sides = || {
            breaks
                .iter()
                .flat_map(|b| [b.left, b.right])
                .flatten()
                .filter(|&(seq, _)| outside(seq))
        };
        // A side made up for the boundary after the head has no time.
        let (from, from_at) = sides().min_by_key(|&(seq, at)| (seq, at.is_none()))?;
        let (to, to_at) = sides().max_by_key(|&(seq, at)| (seq, at.is_some()))?;
        let mut problem = Problem::new(ProblemKind::Changed, from, to);
        problem.from_at = from_at;
        problem.to_at = to_at;
        problem.breaks = breaks.iter().map(|b| b.id).collect();
        Some(problem.named(&self.log))
    }

    /// Breaks on boundaries next to each other: no record between them holds.
    /// Each names one record, the one that is wrong by itself, else the one the
    /// next no longer names.
    fn of_run(&self, run: &[Break], head_seq: i64) -> Problem {
        let named = |b: &Break| {
            if b.right_bad || b.left.is_none() {
                b.right.or(b.left)
            } else {
                b.left.or(b.right)
            }
        };
        let gap = run.first().and_then(|b| gap_of(b, head_seq));
        let mut problem = if let [only] = run
            && let Some((low, high)) = gap
        {
            let mut problem = Problem::new(ProblemKind::Missing, low, high);
            problem.from_at = only.left.and_then(|(_, at)| at);
            problem.to_at = only.right.and_then(|(_, at)| at);
            problem
        } else {
            let gaps = run.iter().filter_map(|b| gap_of(b, head_seq));
            let sides = run
                .iter()
                .filter_map(named)
                .chain(gaps.flat_map(|(low, high)| [(low, None), (high, None)]));
            // With no row on either side the log and its head disagree alone.
            let from = sides.clone().min_by_key(|(seq, _)| *seq);
            let (from, from_at) = from.unwrap_or((0, None));
            let (to, to_at) = sides.max_by_key(|(seq, _)| *seq).unwrap_or((0, None));
            let mut problem = Problem::new(ProblemKind::Changed, from, to);
            problem.from_at = from_at;
            problem.to_at = to_at;
            problem
        };
        problem.breaks = run.iter().map(|b| b.id).collect();
        problem.named(&self.log)
    }

    fn of_columns(&self, unsealed: &[&(i64, Id, Option<i64>)]) -> Option<Problem> {
        let columns = &self.columns;
        let shown = unsealed.get(..SHOWN).unwrap_or(unsealed);
        if columns.count == 0 && shown.is_empty() {
            return None;
        }
        let sides = [columns.from, columns.to]
            .into_iter()
            .flatten()
            .chain(unsealed.iter().map(|&&(seq, _, at)| (seq, at)));
        let (from, from_at) = sides.clone().min_by_key(|(seq, _)| *seq)?;
        let (to, to_at) = sides.max_by_key(|(seq, _)| *seq)?;
        let mut hasher = columns.hasher.clone();
        for &&(_, id, _) in shown {
            hasher.update(&id);
        }
        let marked: HashSet<i64> = columns.records.iter().copied().collect();
        let only_unsealed = unsealed.iter().filter(|u| !marked.contains(&u.0)).count();
        let mut problem = Problem::new(ProblemKind::Columns, from, to);
        problem.id = finish_audit_digest(&hasher);
        problem.from_at = from_at;
        problem.to_at = to_at;
        problem.count = Some(columns.count.saturating_add(only_unsealed as u64));
        problem.columns = columns.count;
        problem.unsealed = shown.iter().map(|u| u.1).collect();
        problem.records = columns.records.clone();
        problem.records.extend(shown.iter().map(|u| u.0));
        problem.records.sort_unstable();
        problem.records.dedup();
        problem.records.truncate(SHOWN);
        Some(problem)
    }
}

struct Compared {
    anchor: Anchor,
    wrong: Option<Wrong>,
}

#[derive(Clone, Copy)]
struct Wrong {
    id: Id,
    /// The first number this mismatch covers, with a time.
    from: (i64, Option<i64>),
    missing: bool,
    row_at: Option<i64>,
}

/// The numbers from 1 that are not there between the two sides of a break.
fn gap_of(b: &Break, head_seq: i64) -> Option<(i64, i64)> {
    let left = b.left.map_or(0, |(seq, _)| seq);
    let right = b.right.map_or(head_seq.saturating_add(1), |(seq, _)| seq);
    let low = left.saturating_add(1).max(1);
    let high = right.saturating_sub(1);
    (low <= high).then_some((low, high))
}

/// The one answer about a log. Later variants of this list win over earlier
/// ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Outcome {
    Ok,
    /// Confirmed, with gaps somebody acknowledged.
    Acknowledged,
    /// Nothing is wrong that was seen, but the anchors do not confirm the log.
    Unconfirmed,
    Mismatch,
}

/// Why a log is not confirmed, and what the state of one repository is called.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    NoRepository,
    NoAnchors,
    Unreachable,
    Partial,
    Crowded,
    Behind,
    NewerVersion,
    StoreChanged,
    CheckStalled,
    CheckFailed,
}

impl Reason {
    pub fn code(self) -> &'static str {
        match self {
            Reason::NoRepository => "no_repository",
            Reason::NoAnchors => "no_anchors",
            Reason::Unreachable => "unreachable",
            Reason::Partial => "partial",
            Reason::Crowded => "crowded",
            Reason::Behind => "behind",
            Reason::NewerVersion => "newer_version",
            Reason::StoreChanged => "store_changed",
            Reason::CheckStalled => "check_stalled",
            Reason::CheckFailed => "check_failed",
        }
    }
}

/// What one repository showed. An incomplete read may accuse, through the
/// anchors it did return, but it never confirms.
#[derive(Debug, Clone, Default)]
pub struct StoreView {
    /// Live and hidden.
    pub anchors: Vec<Anchor>,
    /// There are anchors of a later version.
    pub newer: bool,
    /// Why this read confirms nothing; `None` for a complete one.
    pub state: Option<Reason>,
}

impl From<&AnchorSet> for StoreView {
    fn from(set: &AnchorSet) -> StoreView {
        let state = if set.truncated {
            Some(Reason::Crowded)
        } else {
            (set.versions == Versions::Refused).then_some(Reason::Partial)
        };
        StoreView {
            anchors: set.live.iter().chain(&set.hidden).copied().collect(),
            newer: set.newer,
            state,
        }
    }
}

/// Why `store` does not confirm the log; `None` if it does: its anchors reach
/// every record but those written within [`GRACE`] of `now`. A file that the log
/// is known to go on after has to be confirmed to its end: its young records are
/// young only by its own account.
pub fn store_state(report: &Report, store: &StoreView, now: i64) -> Option<Reason> {
    if store.state.is_some() {
        return store.state;
    }
    let reached = store
        .anchors
        .iter()
        .filter(|a| report.confirmed.contains(a))
        .map(|a| a.seq)
        .max();
    let Some(reached) = reached else {
        return Some(if store.anchors.iter().any(|a| a.log == report.log) {
            Reason::Behind
        } else if store.newer {
            Reason::NewerVersion
        } else {
            Reason::NoAnchors
        });
    };
    if report.later.is_some() && report.last.is_some_and(|last| reached < last) {
        return Some(Reason::Behind);
    }
    let mut after = report.open;
    for &(seq, range) in &report.spans {
        if seq > reached
            && let Some((low, high)) = range
        {
            widen(&mut after, low, high);
        }
    }
    // A time far ahead of the clock does not make a record young.
    after
        .is_some_and(|(low, high)| {
            low <= now.saturating_sub(grace_ms()) || high > now.saturating_add(grace_ms())
        })
        .then_some(Reason::Behind)
}

/// The answer for `report` given what the repositories showed, with the reasons
/// of an unconfirmed one. `now` is the clock of who asks.
pub fn outcome(report: &Report, stores: &[StoreView], now: i64) -> (Outcome, Vec<Reason>) {
    if report.overflow || !report.problems.is_empty() {
        return (Outcome::Mismatch, Vec::new());
    }
    let mut reasons = Vec::new();
    let mut confirmed = false;
    for store in stores {
        match store_state(report, store, now) {
            None => confirmed = true,
            Some(reason) if !reasons.contains(&reason) => reasons.push(reason),
            Some(_) => {}
        }
    }
    if stores.is_empty() {
        reasons.push(Reason::NoRepository);
    }
    if reasons.contains(&Reason::StoreChanged) {
        return (Outcome::Unconfirmed, reasons);
    }
    match (confirmed, report.closed) {
        (false, _) => (Outcome::Unconfirmed, reasons),
        (true, true) => (Outcome::Acknowledged, Vec::new()),
        (true, false) => (Outcome::Ok, Vec::new()),
    }
}

/// Why a file gives no answer about a log. Lines are counted from the header.
#[derive(Debug, thiserror::Error)]
pub enum FileError {
    /// Not an export of all records: a filtered selection has no header and no
    /// hashes.
    #[error("not an export of all records, so it cannot be checked")]
    NotCheckable,
    #[error("the file is not complete, line {line}: {why}")]
    Incomplete { line: u64, why: &'static str },
    #[error("the file is damaged, line {line}: {why}")]
    Malformed { line: u64, why: &'static str },
    #[error("the file was made by a newer version")]
    NewerVersion,
    #[error("cannot read the file: {0}")]
    Read(#[from] std::io::Error),
}

/// What a whole file says.
#[derive(Debug, Clone)]
pub struct Checked {
    pub header: ExportHeader,
    pub report: Report,
    /// The end of the period, else the time of the last line.
    pub at: i64,
    /// The time of the first line.
    pub first_at: i64,
}

impl Checked {
    /// The time to ask [`outcome`] with, on a machine whose clock says
    /// `machine`.
    pub fn now(&self, machine: i64) -> i64 {
        self.at.min(machine)
    }
}

/// The next line without its line feed, never more than `max` bytes of it in
/// memory; `false` at the end of the file.
fn next_line(
    reader: &mut impl BufRead,
    buffer: &mut Vec<u8>,
    max: usize,
    line: u64,
) -> Result<bool, FileError> {
    buffer.clear();
    Read::take(reader, max as u64 + 1).read_until(b'\n', buffer)?;
    if buffer.is_empty() {
        return Ok(false);
    }
    if buffer.last() == Some(&b'\n') {
        buffer.pop();
        return Ok(true);
    }
    Err(if buffer.len() > max {
        FileError::Malformed {
            line,
            why: "the line is too long",
        }
    } else {
        FileError::Incomplete {
            line,
            why: "the last line is cut",
        }
    })
}

#[derive(Deserialize)]
struct FileLine<'a> {
    hash: String,
    #[serde(default)]
    seals: Vec<Seal>,
    #[serde(borrow)]
    record: &'a RawValue,
}

/// A line of an export, byte for byte as [`export_line`] writes it.
fn file_line(text: &[u8], line: u64) -> Result<(FileLine<'_>, Envelope), FileError> {
    let malformed = |why| FileError::Malformed { line, why };
    let text = std::str::from_utf8(text).map_err(|_| malformed("not text"))?;
    if text.len() > MAX_LINE {
        return Err(malformed("the line is too long"));
    }
    let parsed: FileLine =
        serde_json::from_str(text).map_err(|_| malformed("not a line of an export"))?;
    let body = parsed.record.get();
    if export_line(&parsed.hash, &parsed.seals, body) != text {
        return Err(malformed("not written by an export"));
    }
    match Envelope::parse(body) {
        Ok(envelope) => Ok((parsed, envelope)),
        Err(Error::UnsupportedVersion { .. }) => Err(FileError::NewerVersion),
        Err(_) => Err(malformed("not a record")),
    }
}

/// Reads an export of all records and checks it against `anchors` of any log,
/// with the keys of the repositories. A start that nothing accounts for and a
/// broken chain are problems of the report; a file that does not hold what its
/// header says is an error.
pub fn verify_export(
    mut reader: impl BufRead,
    anchors: Vec<Anchor>,
    keys: Vec<SealKey>,
) -> Result<Checked, FileError> {
    const HEADER: &[u8] = br#"{"lodestore_audit":"#;
    let mut buffer = Vec::new();
    let read = next_line(&mut reader, &mut buffer, MAX_HEADER, 1);
    match read {
        Ok(true) => {}
        Err(FileError::Read(error)) => return Err(error.into()),
        Err(error) if buffer.starts_with(HEADER) => return Err(error),
        Ok(false) | Err(_) => return Err(FileError::NotCheckable),
    }
    let text = std::str::from_utf8(&buffer).map_err(|_| FileError::NotCheckable)?;
    let header = ExportHeader::parse(text).map_err(|error| match error {
        Error::UnsupportedVersion { .. } => FileError::NewerVersion,
        _ => FileError::NotCheckable,
    })?;

    let malformed = |line, why| FileError::Malformed { line, why };
    let incomplete = |line, why| FileError::Incomplete { line, why };
    match header.after {
        Some(_) if header.from.is_some() || header.to.is_some() => {
            return Err(malformed(1, "both a period and a number"));
        }
        None if header.to.is_none() => return Err(malformed(1, "the period has no end")),
        _ => {}
    }
    let mut verifier =
        Verifier::for_file(&header, anchors, keys).ok_or(malformed(1, "no log is named"))?;

    let mut line = 1;
    // The numbers of the first and the last line, the time of the last one and
    // the numbers inside the period.
    let mut first = None;
    let mut first_at = 0;
    let mut last: Option<(u64, i64)> = None;
    let mut inside: Option<(u64, u64)> = None;
    while next_line(&mut reader, &mut buffer, MAX_LINE, line + 1)? {
        line += 1;
        let (parsed, envelope) = file_line(&buffer, line)?;
        let (seq, at) = (envelope.seq, envelope.at);
        if last.is_some_and(|(before, _)| seq <= before) {
            return Err(malformed(line, "the numbers do not grow"));
        }
        if seq > header.through {
            return Err(malformed(line, "a line after the one the file ends at"));
        }
        let number = i64::try_from(seq).map_err(|_| malformed(line, "not a record number"))?;
        verifier.push(number, &parsed.hash, parsed.record.get(), &parsed.seals);
        if first.is_none() {
            (first, first_at) = (Some(seq), at);
        }
        last = Some((seq, at));
        if header.after.is_none()
            && header.from.is_none_or(|from| at >= from)
            && header.to.is_some_and(|to| at < to)
        {
            let (low, high) = inside.unwrap_or((seq, seq));
            inside = Some((low.min(seq), high.max(seq)));
        }
    }
    let (Some(first), Some((last, last_at))) = (first, last) else {
        return Err(incomplete(line, "no records"));
    };
    if last != header.through {
        return Err(incomplete(line, "the file ends before its header says"));
    }
    let expected = match header.after {
        None => {
            if header.to.is_some_and(|to| last_at < to) {
                return Err(incomplete(line, "the end of the period is missing"));
            }
            (inside.map(|i| i.0), inside.map(|i| i.1))
        }
        Some(after) => {
            if after > first {
                return Err(incomplete(2, "the file starts before the number asked for"));
            }
            let start = if first == after {
                after.saturating_add(1)
            } else {
                first
            };
            match start < header.through {
                true => (Some(start), Some(header.through - 1)),
                false => (None, None),
            }
        }
    };
    if (header.first, header.last) != expected {
        return Err(incomplete(
            1,
            "the lines do not hold the records the header names",
        ));
    }
    for service in &header.service {
        let (parsed, _) = file_line(service.as_bytes(), 1)?;
        let body = parsed.record.get();
        if parse_hash(&parsed.hash) != Some(record_hash(body.as_bytes())) {
            return Err(malformed(1, "a service line does not have its hash"));
        }
        verifier.service(body, &parsed.seals);
    }
    Ok(Checked {
        report: verifier.finish(None),
        at: header.to.unwrap_or(last_at),
        first_at,
        header,
    })
}
