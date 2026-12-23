//! The recovery window of a PostgreSQL WAL stream: from the facts a server
//! read out of the bucket, which base backups can be restored, up to which
//! position, and where the archive has holes. [`plan_target`] turns a target
//! into the files that reach it, or into the reason there are none.
//!
//! Both functions are pure. Their input is only what the server derived itself
//! (names, digests, `.history` and `.backup` contents, base start positions)
//! plus the time at which a batch was verified. Nothing an agent claims about
//! a file can widen the window: the time of a segment is capped by the
//! verification time of its batch, and the shape of the chain comes from
//! names and positions only. A base is chosen for a moment by the times as
//! they were written, without the cap: a cap would make a base with a clock
//! ahead of the server's look older than the commits it holds.
//!
//! The model is deliberately conservative. A segment `s` on target timeline
//! `T` needs the file with the exact name on the newest timeline of the path
//! to `T` whose first segment is not after `s`; PostgreSQL would also fall
//! back to an older timeline, the model does not. One name with two digests
//! is no file. The first page of a segment must name its own timeline, or
//! on the first segment of a timeline one of its history not below the one
//! serving the segment before; PostgreSQL accepts any timeline of the
//! history that does not go back. The first record after a position may
//! cross into the next segment, so the last segment of a run promises no
//! target but a stop inside it. The test in `tests/it/pg_chain_props.rs`
//! compares the model with [`oracle`], a separate simulation of how
//! PostgreSQL finds its files and checks its history.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::pg_physical::{
    HistoryEntry, Lsn, MAX_HISTORY_ENTRIES, MAX_TIMELINES, WalName, end_segment, seg_start,
    segno_of, valid_seg_size, walfile_name,
};

/// A batch of archive files and the time at which the server verified it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchFact {
    pub id: u32,
    pub time_cap_ms: i64,
}

/// A segment file of a batch. `page_tli` is the timeline in the header of
/// its first page, which the server read itself; 0 when it is not known.
/// `mtime_ms` is what the file says, not capped, and `i64::MAX` when it says
/// nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentFact {
    pub tli: u32,
    pub segno: u64,
    pub page_tli: u32,
    pub digest: [u8; 32],
    pub mtime_ms: i64,
    pub batch: u32,
}

/// A `.history` file of a batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryFact {
    pub tli: u32,
    pub digest: [u8; 32],
    pub entries: Vec<HistoryEntry>,
    pub batch: u32,
}

/// A `.backup` file of a batch. `stop_time_ms` is what the file says, not
/// capped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupEndFact {
    pub name: String,
    pub digest: [u8; 32],
    pub start_lsn: Lsn,
    pub start_tli: u32,
    pub stop_lsn: Lsn,
    pub stop_tli: u32,
    pub stop_time_ms: Option<i64>,
    pub batch: u32,
}

/// A base backup. `complete` is false when the walk of the data directory
/// had to skip something it could not read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseFact {
    pub id: u32,
    pub start_lsn: Lsn,
    pub start_tli: u32,
    pub checkpoint_lsn: Lsn,
    pub time_ms: i64,
    pub complete: bool,
}

/// Everything the window is computed from.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainFacts {
    pub seg_size: u64,
    pub batches: Vec<BatchFact>,
    pub segments: Vec<SegmentFact>,
    pub histories: Vec<HistoryFact>,
    pub backup_ends: Vec<BackupEndFact>,
    pub bases: Vec<BaseFact>,
}

/// A timeline the facts mention. `usable` is false when its `.history` is
/// missing, malformed, given twice with different digests or the stream has
/// more than [`MAX_TIMELINES`] timelines. The files of its ancestors do not
/// count: PostgreSQL reads only that of the target. [`plan_target`] looks at
/// those a plan depends on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineInfo {
    pub tli: u32,
    pub parent: Option<u32>,
    pub switch_lsn: Option<Lsn>,
    pub usable: bool,
}

/// A stretch of positions a base backup restores into. A target in
/// `[start_lsn, max_target_lsn]` is promised; `end_lsn` is where the data
/// ends. `max_target_lsn` is the stop of the backup when it lies in the last
/// segment of the interval or the one before, else the start of the segment
/// before the last: the first record after a position can start in the last
/// segment and cross into the next, which is missing. It is below
/// `start_lsn` when the interval promises no position target: the backup
/// stopped on a segment boundary and the segment after it, or the one after
/// that, is not in the archive.
///
/// The times are capped by the verification times. With a source clock ahead
/// of the server's, a moment soon after `start_time_ms` is not accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interval {
    pub tli: u32,
    pub start_lsn: Lsn,
    pub end_lsn: Lsn,
    pub max_target_lsn: Lsn,
    pub start_time_ms: i64,
    pub end_time_ms: i64,
    pub base: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapReason {
    MissingSegment,
    Conflict,
    /// The first page of the file names a timeline that cannot be there.
    TimelineMismatch,
}

/// Data exists after `before_lsn`, but the file `name` is not usable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gap {
    pub tli: u32,
    pub after_lsn: Lsn,
    pub before_lsn: Lsn,
    pub from_time_ms: i64,
    pub to_time_ms: i64,
    pub reason: GapReason,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BaseStateKind {
    Restorable,
    WaitingWal,
    Broken,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseState {
    pub base: u32,
    pub state: BaseStateKind,
    pub stop_lsn: Option<Lsn>,
    pub timeline: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Window {
    pub timeline: Option<u32>,
    pub ambiguous_timeline: bool,
    pub leaves: Vec<u32>,
    pub timelines: Vec<TimelineInfo>,
    pub intervals: Vec<Interval>,
    pub gaps: Vec<Gap>,
    pub bases: Vec<BaseState>,
    /// By timeline, the newest base that restores on it and the newer ones that still wait for WAL
    /// there: `bases` names only one timeline of a base from before a fork, though it can restore
    /// on both. The highest timeline is here also while only its history is known.
    pub needed_bases: BTreeMap<u32, Vec<u32>>,
    pub last_segment: Option<(String, i64)>,
}

impl Window {
    fn empty(timeline: Option<u32>) -> Window {
        Window {
            timeline,
            ambiguous_timeline: false,
            leaves: Vec::new(),
            timelines: Vec::new(),
            intervals: Vec::new(),
            gaps: Vec::new(),
            bases: Vec::new(),
            needed_bases: BTreeMap::new(),
            last_segment: None,
        }
    }
}

/// The most file names, segments and `.history` together, a plan may hold.
pub const MAX_PLAN_FILES: usize = 1_000_000;

/// Where a restore is asked to stop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// The end of the archive. When the archive goes on after a hole,
    /// `accept_gap` has to name the missing file the caller has seen.
    Latest {
        accept_gap: Option<String>,
    },
    /// The end of the base backup.
    Immediate,
    /// A moment, in milliseconds UTC.
    Time(i64),
    Lsn(Lsn),
    /// A restore point. Its name is not part of the model.
    Name,
}

/// What a restore to an accepted target needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetPlan {
    /// [`BaseFact::id`].
    pub base: u32,
    pub timeline: u32,
    /// Segment names with the [`BatchFact::id`] to take each from, in WAL order.
    pub files: Vec<(String, u32)>,
    /// Every `.history` the stream has, not only those of the path: PostgreSQL
    /// gives a promoted copy the first number that has none.
    pub histories: Vec<(String, u32)>,
    /// The timelines of the line, from the oldest ancestor to `timeline`.
    pub path: Vec<u32>,
    /// Where the base backup ended.
    pub stop_lsn: Lsn,
    /// A recovery that replayed less than this has not reached the target.
    pub min_end_lsn: Lsn,
    /// Where the data of the planned series ends, and when; the end of the
    /// base backup for [`Target::Immediate`].
    pub end_lsn: Lsn,
    pub end_time_ms: i64,
}

/// Why a target is not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetRefusal {
    /// No timeline was asked for and the stream has more than one line: the
    /// files of `others` are not all on the line of `selected`, the timeline
    /// that would have been taken, or that line went on after a newer timeline
    /// among them left it. Those in `no_history` cannot be asked for.
    TimelineAmbiguous {
        selected: Option<u32>,
        others: Vec<u32>,
        no_history: Vec<u32>,
    },
    /// The archive goes on after a hole, and a restore to the latest position
    /// would end before it.
    LatestBeforeGap(Gap),
    /// The timeline asked for has no usable `.history`.
    UnknownTimeline,
    InGap(Gap),
    OutsideWindow,
    BaseNotRestorable,
    /// The base backup or a file of the line is of timeline `tli`, whose own
    /// `.history` exists with two contents or tells another past than that of
    /// the timeline restored to: its number was given out twice, and which of
    /// the two the WAL is from cannot be told.
    HistoryInDoubt {
        tli: u32,
    },
    TooLarge {
        files: u64,
    },
}

struct Seg {
    segno: u64,
    label: i64,
    /// The latest time a copy of the file gives, not capped.
    closed_ms: i64,
    conflict: bool,
    /// 0 when copies with one digest disagree on it.
    page_tli: u32,
}

enum Hist {
    Entries(Vec<HistoryEntry>),
    Bad,
}

#[derive(Clone)]
struct EndInfo {
    stop: Lsn,
    stop_tli: u32,
    stop_time_ms: Option<i64>,
    /// The latest a copy of `.backup` gives, not capped.
    raw_stop_time_ms: Option<i64>,
    conflict: bool,
}

struct BaseInfo {
    id: u32,
    start: Lsn,
    checkpoint: Lsn,
    start_tli: u32,
    time_ms: i64,
    end: Option<EndInfo>,
    broken: bool,
}

/// One timeline of the path to a target: it serves the segments from
/// `begin_seg` to the begin of the next element, and the positions from
/// `begin` to `exit`.
struct PathElem {
    tli: u32,
    begin: Lsn,
    begin_seg: u64,
    exit: Option<Lsn>,
}

/// When a base backup ended.
struct Ended {
    /// To show, to the second and capped by the verification times.
    shown_ms: i64,
    /// The first moment no commit inside the base can be later than.
    from_ms: i64,
}

struct Run {
    first: u64,
    last: u64,
    first_label: i64,
    last_label: i64,
}

#[derive(Clone, Copy)]
enum Applic {
    No,
    Waiting,
    Restorable(usize),
}

/// What is kept of every timeline to pick one: nothing that grows with its
/// segments, which all timelines may share.
struct Eval {
    tli: u32,
    path: Vec<PathElem>,
    end_lsn: Option<Lsn>,
    seg_count: usize,
    /// A run is its position in [`Detail::runs`].
    applic: Vec<Applic>,
}

/// The rest of an evaluation, for the timelines that were picked.
struct Detail {
    intervals: Vec<Interval>,
    gaps: Vec<Gap>,
    runs: Vec<Run>,
    /// The run of each of `intervals`.
    series: Vec<usize>,
    last_segment: Option<(String, i64)>,
}

impl Eval {
    /// Larger is better: the data reaches further, then there is more of it,
    /// and the lower number wins a tie. The number is never the first key.
    fn rank(&self) -> (Option<Lsn>, usize, Reverse<u32>) {
        (self.end_lsn, self.seg_count, Reverse(self.tli))
    }
}

struct Index {
    seg_size: u64,
    known: BTreeSet<u32>,
    segs: BTreeMap<u32, Vec<Seg>>,
    hist: BTreeMap<u32, Hist>,
    bases: Vec<BaseInfo>,
}

/// A `.history` PostgreSQL would accept for timeline `tli` and this archive
/// stores: at least one and at most [`MAX_HISTORY_ENTRIES`] lines, parents
/// above zero, below `tli` and rising, switch points never going back.
fn valid_history(tli: u32, entries: &[HistoryEntry]) -> bool {
    if entries.is_empty() || entries.len() > MAX_HISTORY_ENTRIES {
        return false;
    }
    let mut last: Option<&HistoryEntry> = None;
    for e in entries {
        if e.parent_tli == 0 || e.parent_tli >= tli {
            return false;
        }
        if let Some(prev) = last
            && (e.parent_tli <= prev.parent_tli || e.switch_lsn < prev.switch_lsn)
        {
            return false;
        }
        last = Some(e);
    }
    true
}

fn segno_fits(segno: u64, seg_size: u64) -> bool {
    segno
        .checked_add(1)
        .and_then(|n| n.checked_mul(seg_size))
        .is_some()
}

/// The timeline serving segment `segno`: the newest of the path whose first
/// segment is not after it.
fn tli_for(path: &[PathElem], segno: u64) -> u32 {
    let i = path.partition_point(|p| p.begin_seg <= segno);
    path[i.saturating_sub(1)].tli
}

/// Whether the first page of segment `segno`, served by element `i` of
/// `path`, may name `page_tli`: its own timeline, or on the first segment of
/// the timeline one of its history not below the timeline serving the
/// segment before. PostgreSQL copies the parent's segment there and keeps
/// its header; it would accept more (any timeline of the history that does
/// not go back from page to page), the model does not.
fn page_fits(path: &[PathElem], i: usize, segno: u64, page_tli: u32) -> bool {
    let Some(el) = path.get(i) else {
        return false;
    };
    if page_tli == el.tli {
        return true;
    }
    let before = path.get(..i).unwrap_or_default();
    if page_tli > el.tli || segno != el.begin_seg || !before.iter().any(|p| p.tli == page_tli) {
        return false;
    }
    segno
        .checked_sub(1)
        .is_none_or(|prev| page_tli >= tli_for(before, prev))
}

/// The element of `path` serving segment `segno`, see [`tli_for`].
fn elem_for(path: &[PathElem], segno: u64) -> usize {
    path.partition_point(|p| p.begin_seg <= segno)
        .saturating_sub(1)
}

/// Where two paths split: the element they share last and the first switch out
/// of it. `None` when they share none, or one is the other.
fn fork_of(a: &[PathElem], b: &[PathElem]) -> Option<(usize, Lsn)> {
    let shared = a.iter().zip(b).take_while(|(x, y)| x.tli == y.tli).count();
    let j = shared.checked_sub(1)?;
    Some((j, a[j].exit.into_iter().chain(b[j].exit).min()?))
}

/// The path to `tli` by the `entries` of its `.history`.
fn path_by(tli: u32, entries: &[HistoryEntry], seg_size: u64) -> Vec<PathElem> {
    let mut path = Vec::with_capacity(entries.len() + 1);
    let mut begin = Lsn(0);
    let exits = entries.iter().map(|e| (e.parent_tli, Some(e.switch_lsn)));
    for (tli, exit) in exits.chain([(tli, None)]) {
        path.push(PathElem {
            tli,
            begin,
            begin_seg: segno_of(begin, seg_size),
            exit,
        });
        begin = exit.unwrap_or(begin);
    }
    path
}

impl Index {
    fn build(facts: &ChainFacts) -> Option<Index> {
        let seg_size = facts.seg_size;
        if !valid_seg_size(seg_size) {
            return None;
        }
        let mut caps: BTreeMap<u32, i64> = BTreeMap::new();
        for b in &facts.batches {
            let slot = caps.entry(b.id).or_insert(b.time_cap_ms);
            *slot = (*slot).min(b.time_cap_ms);
        }
        let cap = |batch: u32| caps.get(&batch).copied().unwrap_or(0);

        let mut known: BTreeSet<u32> = BTreeSet::new();
        known.extend(
            facts
                .segments
                .iter()
                .filter(|s| segno_fits(s.segno, seg_size))
                .map(|s| s.tli),
        );
        known.extend(facts.histories.iter().map(|h| h.tli));
        known.extend(facts.bases.iter().map(|b| b.start_tli));
        known.extend(facts.backup_ends.iter().map(|e| e.start_tli));
        known.remove(&0);
        let known: BTreeSet<u32> = known.into_iter().take(MAX_TIMELINES).collect();

        let mut raw: Vec<(u32, u64, [u8; 32], i64, u32, i64)> = facts
            .segments
            .iter()
            .filter(|s| known.contains(&s.tli) && segno_fits(s.segno, seg_size))
            .map(|s| {
                let label = s.mtime_ms.min(cap(s.batch));
                (s.tli, s.segno, s.digest, label, s.page_tli, s.mtime_ms)
            })
            .collect();
        raw.sort_unstable();
        let mut segs: BTreeMap<u32, Vec<Seg>> = BTreeMap::new();
        for (i, &(tli, segno, digest, label, page_tli, mtime_ms)) in raw.iter().enumerate() {
            let list = segs.entry(tli).or_default();
            match list.last_mut() {
                Some(last) if last.segno == segno => {
                    // Sorted, so copies that differ sit next to each other.
                    last.conflict |= raw[i - 1].2 != digest;
                    last.label = last.label.min(label);
                    last.closed_ms = last.closed_ms.max(mtime_ms);
                    if last.page_tli != page_tli {
                        last.page_tli = 0;
                    }
                }
                _ => list.push(Seg {
                    segno,
                    label,
                    closed_ms: mtime_ms,
                    conflict: false,
                    page_tli,
                }),
            }
        }

        let mut hist: BTreeMap<u32, Hist> = BTreeMap::new();
        let mut hs: Vec<&HistoryFact> = facts
            .histories
            .iter()
            .filter(|h| h.tli >= 2 && known.contains(&h.tli))
            .collect();
        hs.sort_by_key(|h| h.tli);
        for group in hs.chunk_by(|a, b| a.tli == b.tli) {
            let first = group[0];
            let same = group
                .iter()
                .all(|h| h.digest == first.digest && h.entries == first.entries);
            let state = if same && valid_history(first.tli, &first.entries) {
                Hist::Entries(first.entries.clone())
            } else {
                Hist::Bad
            };
            hist.insert(first.tli, state);
        }

        let mut ends: BTreeMap<(Lsn, u32), (EndInfo, [u8; 32])> = BTreeMap::new();
        for e in facts
            .backup_ends
            .iter()
            .filter(|e| known.contains(&e.start_tli))
        {
            let stop_time_ms = e.stop_time_ms.map(|t| t.min(cap(e.batch)));
            match ends.get_mut(&(e.start_lsn, e.start_tli)) {
                None => {
                    ends.insert(
                        (e.start_lsn, e.start_tli),
                        (
                            EndInfo {
                                stop: e.stop_lsn,
                                stop_tli: e.stop_tli,
                                stop_time_ms,
                                raw_stop_time_ms: e.stop_time_ms,
                                conflict: false,
                            },
                            e.digest,
                        ),
                    );
                }
                Some((info, digest)) => {
                    if *digest != e.digest || info.stop != e.stop_lsn || info.stop_tli != e.stop_tli
                    {
                        info.conflict = true;
                    }
                    info.stop_time_ms = match (info.stop_time_ms, stop_time_ms) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (a, b) => a.or(b),
                    };
                    info.raw_stop_time_ms = info.raw_stop_time_ms.max(e.stop_time_ms);
                }
            }
        }

        let bases = facts
            .bases
            .iter()
            .map(|b| {
                let end = known
                    .contains(&b.start_tli)
                    .then(|| ends.get(&(b.start_lsn, b.start_tli)))
                    .flatten()
                    .map(|(info, _)| info.clone());
                let unusable_end = end.as_ref().is_some_and(|e| {
                    e.conflict
                        || e.stop_tli != b.start_tli
                        || e.stop <= b.start_lsn
                        || end_segment(e.stop, seg_size).is_none()
                });
                BaseInfo {
                    id: b.id,
                    start: b.start_lsn,
                    checkpoint: b.checkpoint_lsn,
                    start_tli: b.start_tli,
                    time_ms: b.time_ms,
                    end,
                    broken: !b.complete
                        || !known.contains(&b.start_tli)
                        || !segno_fits(segno_of(b.start_lsn, seg_size), seg_size)
                        || unusable_end,
                }
            })
            .collect();
        Some(Index {
            seg_size,
            known,
            segs,
            hist,
            bases,
        })
    }

    fn path(&self, tli: u32) -> Option<Vec<PathElem>> {
        let entries: &[HistoryEntry] = match (tli, self.hist.get(&tli)) {
            (0, _) => return None,
            (1, _) => &[],
            (_, Some(Hist::Entries(entries))) => entries,
            _ => return None,
        };
        Some(path_by(tli, entries, self.seg_size))
    }

    /// The positions in `path` of the timelines whose own `.history` exists
    /// with two contents or is not what that of the last one begins with.
    /// PostgreSQL begins the file of a timeline with a copy of its parent's,
    /// so such a number was given out twice.
    fn in_doubt(&self, path: &[PathElem]) -> Vec<usize> {
        let line = match path.last().and_then(|p| self.hist.get(&p.tli)) {
            Some(Hist::Entries(line)) => line.as_slice(),
            _ => &[],
        };
        let ancestors = path.iter().take(line.len()).enumerate();
        ancestors
            .filter(|(i, p)| match self.hist.get(&p.tli) {
                Some(Hist::Entries(own)) => line.get(..*i) != Some(own.as_slice()),
                Some(Hist::Bad) => true,
                None => false,
            })
            .map(|(i, _)| i)
            .collect()
    }

    fn timeline_infos(&self) -> Vec<TimelineInfo> {
        self.known
            .iter()
            .map(|&tli| {
                let last = match self.hist.get(&tli) {
                    Some(Hist::Entries(e)) => e.last(),
                    _ => None,
                };
                TimelineInfo {
                    tli,
                    parent: last.map(|e| e.parent_tli),
                    switch_lsn: last.map(|e| e.switch_lsn),
                    usable: tli == 1 || matches!(self.hist.get(&tli), Some(Hist::Entries(_))),
                }
            })
            .collect()
    }

    fn has_own(&self, tli: u32, lo: u64, hi: u64) -> bool {
        let Some(list) = self.segs.get(&tli) else {
            return false;
        };
        let a = list.partition_point(|s| s.segno < lo);
        let b = list.partition_point(|s| s.segno < hi);
        list.get(a..b)
            .is_some_and(|slice| slice.iter().any(|s| !s.conflict))
    }

    fn has_segments(&self, tli: u32) -> bool {
        self.has_own(tli, 0, u64::MAX)
    }

    /// Whether the line of `path`, after the position `fseg` where it left
    /// the line it shares with another path (at element `j`), has files of
    /// its own.
    fn own_after(&self, path: &[PathElem], j: usize, fseg: u64) -> bool {
        let Some(shared) = path.get(j) else {
            return false;
        };
        let lo = fseg.saturating_add(1);
        let hi = path.get(j + 1).map_or(u64::MAX, |n| n.begin_seg);
        if self.has_own(shared.tli, lo, hi) {
            return true;
        }
        path.iter().enumerate().skip(j + 1).any(|(m, el)| {
            let next = path.get(m + 1).map_or(u64::MAX, |n| n.begin_seg);
            self.has_own(el.tli, el.begin_seg.max(lo), next)
        })
    }

    fn seg(&self, tli: u32, segno: u64) -> Option<&Seg> {
        let list = self.segs.get(&tli)?;
        let i = list.binary_search_by_key(&segno, |s| s.segno).ok()?;
        list.get(i)
    }

    /// When the backup of `b` ended, on the line of `path`. PostgreSQL closes
    /// the segment with the end of a backup before it writes the time into
    /// `.backup`, cut down to the second, so the two agree. The time of the
    /// file has no zone; the text in `.backup` has one that can be misread.
    /// The later of the two counts.
    fn ended(&self, b: &BaseInfo, path: &[PathElem]) -> Option<Ended> {
        let end = b.end.as_ref()?;
        let last = end_segment(end.stop, self.seg_size)?;
        let seg = self
            .seg(b.start_tli, last)
            .or_else(|| self.seg(tli_for(path, last), last))?;
        let raw = end.raw_stop_time_ms.unwrap_or(b.time_ms);
        let shown = end.stop_time_ms.unwrap_or(b.time_ms);
        Some(Ended {
            shown_ms: shown.max(seg.label.saturating_sub(999)),
            from_ms: raw
                .saturating_add(1000)
                .max(seg.closed_ms.saturating_add(1)),
        })
    }

    fn missing_name(&self, path: &[PathElem], segno: u64) -> (GapReason, String) {
        let at = elem_for(path, segno);
        let tli = tli_for(path, segno);
        let reason = match self.seg(tli, segno) {
            Some(s) if s.conflict => GapReason::Conflict,
            Some(s) if !page_fits(path, at, segno, s.page_tli) => GapReason::TimelineMismatch,
            _ => GapReason::MissingSegment,
        };
        (reason, walfile_name(tli, segno, self.seg_size))
    }

    fn applic(&self, b: &BaseInfo, path: &[PathElem], runs: &[Run]) -> Applic {
        if b.broken {
            return Applic::No;
        }
        let Some(el) = path.iter().find(|p| p.tli == b.start_tli) else {
            return Applic::No;
        };
        if b.checkpoint < el.begin || el.exit.is_some_and(|x| b.checkpoint >= x) {
            return Applic::No;
        }
        let Some(end) = &b.end else {
            return Applic::Waiting;
        };
        if end.stop <= el.begin || el.exit.is_some_and(|x| end.stop > x) {
            return Applic::No;
        }
        let first = segno_of(b.start, self.seg_size);
        let Some(last) = end_segment(end.stop, self.seg_size) else {
            return Applic::No;
        };
        let at = runs.partition_point(|r| r.last < first);
        match runs.get(at) {
            Some(r) if r.first <= first && last <= r.last => Applic::Restorable(at),
            _ => Applic::Waiting,
        }
    }

    fn detail(&self, tli: u32) -> Option<Detail> {
        Some(self.eval(tli, self.path(tli)?).1)
    }

    fn eval(&self, tli: u32, path: Vec<PathElem>) -> (Eval, Detail) {
        let mut needed: Vec<(u64, i64)> = Vec::new();
        for (i, el) in path.iter().enumerate() {
            let lo = el.begin_seg;
            let hi = path.get(i + 1).map_or(u64::MAX, |n| n.begin_seg);
            if lo >= hi {
                continue;
            }
            if let Some(list) = self.segs.get(&el.tli) {
                let a = list.partition_point(|s| s.segno < lo);
                let b = list.partition_point(|s| s.segno < hi);
                if let Some(slice) = list.get(a..b) {
                    needed.extend(
                        slice
                            .iter()
                            .filter(|s| !s.conflict && page_fits(&path, i, s.segno, s.page_tli))
                            .map(|s| (s.segno, s.label)),
                    );
                }
            }
        }
        let seg_count = needed.len();
        let mut runs: Vec<Run> = Vec::new();
        for &(segno, label) in &needed {
            match runs.last_mut() {
                Some(r) if r.last.checked_add(1) == Some(segno) => {
                    r.last = segno;
                    r.last_label = r.last_label.max(label);
                }
                _ => runs.push(Run {
                    first: segno,
                    last: segno,
                    first_label: label,
                    last_label: label,
                }),
            }
        }
        drop(needed);

        let applic: Vec<Applic> = self
            .bases
            .iter()
            .map(|b| self.applic(b, &path, &runs))
            .collect();
        let mut starts: BTreeMap<usize, (Lsn, u32, usize)> = BTreeMap::new();
        for (i, a) in applic.iter().enumerate() {
            if let (Applic::Restorable(run), Some(end)) = (a, &self.bases[i].end) {
                let key = (end.stop, self.bases[i].id, i);
                let slot = starts.entry(*run).or_insert(key);
                if (key.0, key.1) < (slot.0, slot.1) {
                    *slot = key;
                }
            }
        }

        let mut intervals = Vec::new();
        let mut series = Vec::new();
        let mut gaps = Vec::new();
        for (&at, &(stop, id, bi)) in &starts {
            let run = &runs[at];
            let end_lsn = seg_start(run.last + 1, self.seg_size).unwrap_or(Lsn(u64::MAX));
            let last_start = seg_start(run.last, self.seg_size).unwrap_or(Lsn(u64::MAX));
            // The first record after a target may start in the segment of the
            // target and cross into the next: a target in the last segment is
            // safe only at a stop inside it, where the switch record follows.
            let max_target_lsn = if segno_of(stop, self.seg_size) > run.last || stop == last_start {
                Lsn(stop.0.saturating_sub(1))
            } else {
                let before_last = seg_start(run.last.saturating_sub(1), self.seg_size);
                stop.max(before_last.unwrap_or(stop))
            };
            let base = &self.bases[bi];
            let start_time_ms = self
                .ended(base, &path)
                .map_or(base.time_ms, |ended| ended.shown_ms);
            series.push(at);
            let end_time_ms = start_time_ms.max(run.last_label);
            intervals.push(Interval {
                tli,
                start_lsn: stop,
                end_lsn,
                max_target_lsn,
                start_time_ms,
                end_time_ms,
                base: id,
            });
            if let Some(next) = runs.get(at + 1) {
                let (reason, name) = self.missing_name(&path, run.last + 1);
                gaps.push(Gap {
                    tli,
                    after_lsn: end_lsn,
                    before_lsn: seg_start(next.first, self.seg_size).unwrap_or(Lsn(u64::MAX)),
                    from_time_ms: end_time_ms,
                    to_time_ms: next.first_label.max(end_time_ms),
                    reason,
                    name,
                });
            }
        }
        let last_segment = runs.last().map(|r| {
            (
                walfile_name(tli_for(&path, r.last), r.last, self.seg_size),
                r.last_label,
            )
        });
        let eval = Eval {
            tli,
            path,
            end_lsn: intervals.iter().map(|i| i.end_lsn).max(),
            seg_count,
            applic,
        };
        let detail = Detail {
            intervals,
            gaps,
            runs,
            series,
            last_segment,
        };
        (eval, detail)
    }
}

/// The timelines a window or a plan can be on.
struct Choice {
    evals: BTreeMap<u32, Eval>,
    /// The timelines that could be picked, the best first.
    ranked: Vec<u32>,
    selected: Option<u32>,
    /// `selected`, and when `ambiguous` every other line with files of its own.
    leaves: Vec<u32>,
    ambiguous: bool,
}

/// Evaluates the timelines of `ix` and picks one, see [`window`].
fn choose(ix: &Index, timeline: Option<u32>) -> Choice {
    let own: BTreeSet<u32> = ix
        .known
        .iter()
        .copied()
        .filter(|&t| ix.has_segments(t) && ix.path(t).is_some())
        .collect();
    let mut candidates = own.clone();
    candidates.extend(
        ix.bases
            .iter()
            .filter(|b| ix.path(b.start_tli).is_some())
            .map(|b| b.start_tli),
    );
    let mut evals: BTreeMap<u32, Eval> = BTreeMap::new();
    let highest = ix.known.last();
    for &t in candidates.iter().chain(timeline.iter()).chain(highest) {
        if let std::collections::btree_map::Entry::Vacant(slot) = evals.entry(t)
            && let Some(path) = ix.path(t)
        {
            slot.insert(ix.eval(t, path).0);
        }
    }

    let mut ranked: Vec<u32> = candidates.iter().copied().collect();
    ranked.retain(|t| evals.contains_key(t));
    ranked.sort_by_key(|t| Reverse(evals[t].rank()));
    let selected = timeline.or_else(|| ranked.first().copied());

    let mut leaves: Vec<u32> = selected.into_iter().collect();
    let mut ambiguous = false;
    if timeline.is_none()
        && let Some(top) = selected.and_then(|t| evals.get(&t))
    {
        for &other in own.iter().filter(|&&t| Some(t) != selected) {
            let Some(b) = evals.get(&other) else { continue };
            let Some((j, fork)) = fork_of(&top.path, &b.path) else {
                continue;
            };
            let fseg = segno_of(fork, ix.seg_size);
            if ix.own_after(&top.path, j, fseg) && ix.own_after(&b.path, j, fseg) {
                ambiguous = true;
                leaves.push(other);
            }
        }
        leaves.sort_unstable();
    }

    Choice {
        evals,
        ranked,
        selected,
        leaves,
        ambiguous,
    }
}

/// The recovery window of the stream in `facts`.
///
/// With `timeline` given, the window is computed on exactly that timeline.
/// Without, the timeline is the one whose restorable data reaches the
/// furthest, never the one with the highest number. When another timeline
/// also has files of its own after the point where the two lines split, the
/// answer is `ambiguous_timeline` and the intervals of every such leaf.
pub fn window(facts: &ChainFacts, timeline: Option<u32>) -> Window {
    let Some(ix) = Index::build(facts) else {
        let mut w = Window::empty(timeline);
        w.bases = facts
            .bases
            .iter()
            .map(|b| BaseState {
                base: b.id,
                state: BaseStateKind::Broken,
                stop_lsn: None,
                timeline: None,
            })
            .collect();
        return w;
    };

    let Choice {
        evals,
        ranked,
        selected,
        leaves,
        ambiguous,
    } = choose(&ix, timeline);

    let mut intervals: Vec<Interval> = Vec::new();
    let mut gaps: Vec<Gap> = Vec::new();
    let mut last_segment = None;
    // Without a doubt about the line, `leaves` is `selected` alone.
    for &leaf in &leaves {
        let Some(detail) = ix.detail(leaf) else {
            continue;
        };
        intervals.extend(detail.intervals);
        gaps.extend(detail.gaps);
        if Some(leaf) == selected {
            last_segment = detail.last_segment;
        }
    }

    let mut order: Vec<u32> = selected.into_iter().collect();
    order.extend(ranked.iter().copied().filter(|t| Some(*t) != selected));
    let bases = ix
        .bases
        .iter()
        .enumerate()
        .map(|(i, b)| {
            let found = |want: fn(&Applic) -> bool| {
                order
                    .iter()
                    .find(|t| evals.get(t).is_some_and(|e| want(&e.applic[i])))
            };
            let (state, tli) = if let Some(t) = found(|a| matches!(a, Applic::Restorable(_))) {
                (BaseStateKind::Restorable, Some(*t))
            } else if let Some(t) = found(|a| matches!(a, Applic::Waiting)) {
                (BaseStateKind::WaitingWal, Some(*t))
            } else {
                (BaseStateKind::Broken, None)
            };
            BaseState {
                base: b.id,
                state,
                stop_lsn: b.end.as_ref().map(|e| e.stop),
                timeline: tli,
            }
        })
        .collect();

    let needed_bases = evals
        .iter()
        .map(|(&tli, e)| {
            let age = |b: &BaseInfo| (b.time_ms, b.id);
            let on_it = || ix.bases.iter().zip(&e.applic);
            let newest = on_it()
                .filter(|(_, a)| matches!(a, Applic::Restorable(_)))
                .map(|(b, _)| age(b))
                .max();
            let needed = on_it()
                .filter(|(b, a)| !matches!(a, Applic::No) && Some(age(b)) >= newest)
                .map(|(b, _)| b.id)
                .collect();
            (tli, needed)
        })
        .collect();

    Window {
        timeline: selected,
        ambiguous_timeline: ambiguous,
        leaves,
        timelines: ix.timeline_infos(),
        intervals,
        gaps,
        bases,
        needed_bases,
        last_segment,
    }
}

/// The files a restore of the stream in `facts` to `target` needs, or why the
/// target is not accepted. `known` are the `(timeline, segment)` of every
/// segment of the stream the caller knows of, also those `facts` leaves out;
/// repeats are fine.
pub fn plan_target(
    facts: &ChainFacts,
    known: &[(u32, u64)],
    timeline: Option<u32>,
    target: &Target,
) -> Result<TargetPlan, TargetRefusal> {
    let ix = Index::build(facts).ok_or(TargetRefusal::BaseNotRestorable)?;
    let choice = choose(&ix, timeline);
    if timeline.is_none() {
        one_line(&ix, &choice, facts, known)?;
    }
    let Some(eval) = choice.selected.and_then(|t| choice.evals.get(&t)) else {
        return Err(match timeline {
            Some(_) => TargetRefusal::UnknownTimeline,
            None => TargetRefusal::BaseNotRestorable,
        });
    };
    let detail = ix
        .detail(eval.tli)
        .ok_or(TargetRefusal::BaseNotRestorable)?;
    if detail.intervals.is_empty() {
        return Err(TargetRefusal::BaseNotRestorable);
    }
    let ended = |b: &BaseInfo| ix.ended(b, &eval.path);
    // Whether the base of a series holds no commit after `t`.
    let ended_by = |b: &BaseInfo, t: i64| ended(b).is_some_and(|e| e.from_ms <= t);
    // The interval, and so the series, the target lies in.
    let k = match *target {
        Target::Lsn(x) => {
            let k = detail
                .intervals
                .iter()
                .rposition(|i| i.start_lsn <= x)
                .ok_or(TargetRefusal::OutsideWindow)?;
            if detail.intervals.get(k).is_none_or(|i| x > i.max_target_lsn) {
                return Err(beyond(&detail, k));
            }
            k
        }
        Target::Time(t) => {
            let began: BTreeSet<usize> = ix
                .bases
                .iter()
                .zip(&eval.applic)
                .filter_map(|(b, a)| match *a {
                    Applic::Restorable(run) if ended_by(b, t) => Some(run),
                    _ => None,
                })
                .collect();
            let begun = |k: usize| detail.series.get(k).is_some_and(|run| began.contains(run));
            let last = |wanted: &dyn Fn(usize, &Interval) -> bool| {
                let mut found = detail.intervals.iter().enumerate();
                found.rfind(|&(k, i)| wanted(k, i)).map(|(k, _)| k)
            };
            match last(&|k, i| begun(k) && t <= i.end_time_ms) {
                Some(k) => k,
                None => {
                    let k = last(&|k, _| begun(k));
                    return Err(beyond(&detail, k.ok_or(TargetRefusal::OutsideWindow)?));
                }
            }
        }
        Target::Latest { .. } | Target::Immediate | Target::Name => {
            detail.intervals.len().saturating_sub(1)
        }
    };
    let (Some(interval), Some(&at)) = (detail.intervals.get(k), detail.series.get(k)) else {
        return Err(TargetRefusal::BaseNotRestorable);
    };
    let run = detail
        .runs
        .get(at)
        .ok_or(TargetRefusal::BaseNotRestorable)?;
    if let Target::Latest { accept_gap } = target
        && let Some(gap) = gap_after(&ix, eval, &detail, interval, run, facts, known)
        && accept_gap.as_deref() != Some(gap.name.as_str())
    {
        return Err(TargetRefusal::LatestBeforeGap(gap));
    }

    let in_doubt = ix.in_doubt(&eval.path);
    // The first timeline in doubt that gives `b` or a file of its recovery.
    let doubt = |b: &BaseInfo, stop: Lsn| {
        let end = match target {
            Target::Immediate => end_segment(stop, ix.seg_size).unwrap_or(run.last),
            _ => run.last,
        };
        in_doubt.iter().find_map(|&i| {
            let p = eval.path.get(i)?;
            let next = eval.path.get(i + 1)?.begin_seg;
            let read =
                p.begin_seg < next && next > segno_of(b.start, ix.seg_size) && p.begin_seg <= end;
            (read || p.tli == b.start_tli).then_some(p.tli)
        })
    };
    let restorable = ix
        .bases
        .iter()
        .zip(&eval.applic)
        .filter(|(_, a)| matches!(a, Applic::Restorable(r) if *r == at))
        .filter_map(|(b, _)| b.end.as_ref().map(|e| (b, e.stop)));
    let newest = |&(b, stop): &(&BaseInfo, Lsn)| (stop, b.id);
    let base = match *target {
        Target::Lsn(x) => restorable.filter(|&(_, stop)| stop <= x).max_by_key(newest),
        Target::Time(t) => restorable
            .filter(|(b, _)| ended_by(b, t))
            .max_by_key(newest),
        // The oldest, and one that is refused only when there is no other.
        Target::Name => restorable.min_by_key(|c| (doubt(c.0, c.1).is_some(), newest(c))),
        Target::Latest { .. } | Target::Immediate => restorable.max_by_key(newest),
    };
    // The newest base depends on the fewest timelines of all.
    let (base, stop_lsn) = base.ok_or(TargetRefusal::BaseNotRestorable)?;
    if let Some(tli) = doubt(base, stop_lsn) {
        return Err(TargetRefusal::HistoryInDoubt { tli });
    }

    let (last, end_lsn, end_time_ms) = match target {
        Target::Immediate => (
            end_segment(stop_lsn, ix.seg_size).ok_or(TargetRefusal::BaseNotRestorable)?,
            stop_lsn,
            ended(base).map_or(base.time_ms, |e| e.shown_ms),
        ),
        _ => (run.last, interval.end_lsn, interval.end_time_ms),
    };
    let min_end_lsn = match *target {
        // The last segment has to be entered. How far its records reach is
        // known only to who reads the file.
        Target::Latest { .. } => seg_start(last, ix.seg_size)
            .map_or(Lsn(u64::MAX), |l| Lsn(l.0.saturating_add(1)))
            .max(stop_lsn),
        Target::Lsn(x) => x,
        Target::Immediate | Target::Time(_) | Target::Name => stop_lsn,
    };
    let first = segno_of(base.start, ix.seg_size);
    let (files, histories) = plan_files(facts, &eval.path, ix.seg_size, first, last)?;
    Ok(TargetPlan {
        base: base.id,
        timeline: eval.tli,
        files,
        histories,
        path: eval.path.iter().map(|p| p.tli).collect(),
        stop_lsn,
        min_end_lsn,
        end_lsn,
        end_time_ms,
    })
}

/// The hole after series `run`: a segment of the line beyond its end, usable
/// or not and whoever knows of it, makes one. A window reports a hole only
/// when a series follows.
fn gap_after(
    ix: &Index,
    eval: &Eval,
    detail: &Detail,
    interval: &Interval,
    run: &Run,
    facts: &ChainFacts,
    known: &[(u32, u64)],
) -> Option<Gap> {
    let listed = facts.segments.iter().map(|s| (s.tli, s.segno));
    let farthest = listed
        .chain(known.iter().copied())
        .filter(|&(tli, segno)| segno > run.last && on_line(&eval.path, tli, segno))
        .map(|(_, segno)| segno)
        .max()?;
    let next = detail.runs.iter().find(|r| r.first > run.last);
    let resumes = next.map_or(farthest.saturating_add(1), |r| r.first);
    let (reason, name) = ix.missing_name(&eval.path, run.last.saturating_add(1));
    Some(Gap {
        tli: eval.tli,
        after_lsn: interval.end_lsn,
        before_lsn: seg_start(resumes, ix.seg_size).unwrap_or(Lsn(u64::MAX)),
        from_time_ms: interval.end_time_ms,
        to_time_ms: next.map_or(interval.end_time_ms, |r| {
            r.first_label.max(interval.end_time_ms)
        }),
        reason,
        name,
    })
}

/// Whether segment `segno` of `tli` lies on the line of `path`: an ancestor
/// holds it up to the segment of its switch point, that one included.
fn on_line(path: &[PathElem], tli: u32, segno: u64) -> bool {
    path.binary_search_by_key(&tli, |p| p.tli)
        .ok()
        .is_some_and(|i| {
            path.get(i).is_some_and(|p| segno >= p.begin_seg)
                && path.get(i + 1).is_none_or(|n| segno <= n.begin_seg)
        })
}

/// The timelines above `selected` that are known to have left `path`, its
/// line, before its end: by a `.history`, one of several too, or, when there
/// is none to say where, by a base backup on them. The files of such a
/// timeline may not be here yet, and the line picked then ends with what was
/// undone by leaving it. The line ends with the segment `farthest`, and `whole`
/// is the last one of the timeline that serves it: when the fork is inside
/// that one, the rest of it is past the fork. A failover leaves only a
/// `.partial` of it, which is not listed.
fn left_behind(
    ix: &Index,
    facts: &ChainFacts,
    (selected, path): (u32, &[PathElem]),
    farthest: u64,
    whole: Option<u64>,
) -> BTreeSet<u32> {
    let past = |fork: Lsn| {
        let segno = segno_of(fork, ix.seg_size);
        let inside = seg_start(segno, ix.seg_size).is_some_and(|start| fork > start);
        farthest > segno || (inside && whole == Some(segno))
    };
    let mut left = BTreeSet::new();
    let mut placed = BTreeSet::new();
    let histories = facts.histories.iter().filter(|h| h.tli > selected);
    for h in histories.filter(|h| valid_history(h.tli, &h.entries)) {
        placed.insert(h.tli);
        let line = path_by(h.tli, &h.entries, ix.seg_size);
        if fork_of(path, &line).is_none_or(|(_, fork)| past(fork)) {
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

/// Refuses to pick a line when there is more than one: every segment the
/// stream has, usable or not, has to lie on the line of the timeline picked,
/// and no newer timeline may have left that line before its end.
fn one_line(
    ix: &Index,
    choice: &Choice,
    facts: &ChainFacts,
    known: &[(u32, u64)],
) -> Result<(), TargetRefusal> {
    let path = choice
        .selected
        .and_then(|t| choice.evals.get(&t))
        .map_or(&[][..], |e| &e.path);
    // The lowest and the highest segment of a timeline tell for all of them.
    let mut spans: BTreeMap<u32, (u64, u64)> = BTreeMap::new();
    let (mut farthest, mut whole) = (None, None);
    let listed = facts.segments.iter().map(|s| (s.tli, s.segno));
    for (tli, segno) in listed.chain(known.iter().copied()) {
        let span = spans.entry(tli).or_insert((segno, segno));
        *span = (span.0.min(segno), span.1.max(segno));
        if on_line(path, tli, segno) {
            farthest = farthest.max(Some(segno));
            if tli_for(path, segno) == tli {
                whole = whole.max(Some(segno));
            }
        }
    }
    let mut others: BTreeSet<u32> = spans
        .into_iter()
        .filter(|&(t, (lo, hi))| !on_line(path, t, lo) || !on_line(path, t, hi))
        .map(|(t, _)| t)
        .collect();
    if let (Some(selected), Some(farthest)) = (choice.selected, farthest) {
        others.extend(left_behind(ix, facts, (selected, path), farthest, whole));
    }
    if others.is_empty() && !choice.ambiguous {
        return Ok(());
    }
    if choice.ambiguous {
        others.extend(
            choice
                .leaves
                .iter()
                .copied()
                .filter(|&t| Some(t) != choice.selected),
        );
    }
    Err(TargetRefusal::TimelineAmbiguous {
        selected: choice.selected,
        no_history: others
            .iter()
            .copied()
            .filter(|&t| ix.path(t).is_none())
            .collect(),
        others: others.into_iter().collect(),
    })
}

/// The refusal of a target after what interval `k` of `detail` promises.
fn beyond(detail: &Detail, k: usize) -> TargetRefusal {
    // The gap after an interval that is not the last one has its index.
    match detail.gaps.get(k) {
        Some(gap) if k + 1 < detail.intervals.len() => TargetRefusal::InGap(gap.clone()),
        _ => TargetRefusal::OutsideWindow,
    }
}

/// Named files of a plan, each with its batch.
type PlanFiles = Vec<(String, u32)>;

/// The segments `first..=last` of the line of `path` and every `.history`,
/// each from the lowest batch that has a fitting copy. A `.history` given
/// twice is not read on any line of a plan; it only keeps its number taken.
fn plan_files(
    facts: &ChainFacts,
    path: &[PathElem],
    seg_size: u64,
    first: u64,
    last: u64,
) -> Result<(PlanFiles, PlanFiles), TargetRefusal> {
    let mut histories: BTreeMap<u32, u32> = BTreeMap::new();
    for h in facts.histories.iter().filter(|h| h.tli >= 2) {
        let batch = histories.entry(h.tli).or_insert(h.batch);
        *batch = (*batch).min(h.batch);
    }
    let span = last.saturating_sub(first);
    let count = span
        .saturating_add(1)
        .saturating_add(histories.len() as u64);
    if count > MAX_PLAN_FILES as u64 {
        return Err(TargetRefusal::TooLarge { files: count });
    }
    let mut batches: Vec<Option<u32>> = vec![None; (span + 1) as usize];
    for s in &facts.segments {
        let Some(n) = s.segno.checked_sub(first).filter(|&n| n <= span) else {
            continue;
        };
        if s.tli != tli_for(path, s.segno)
            || !page_fits(path, elem_for(path, s.segno), s.segno, s.page_tli)
        {
            continue;
        }
        if let Some(slot) = batches.get_mut(n as usize) {
            *slot = Some(slot.map_or(s.batch, |b| b.min(s.batch)));
        }
    }
    let files = (first..=last)
        .zip(batches)
        .map(|(segno, batch)| {
            let name = walfile_name(tli_for(path, segno), segno, seg_size);
            batch
                .map(|b| (name, b))
                .ok_or(TargetRefusal::BaseNotRestorable)
        })
        .collect::<Result<_, _>>()?;
    let histories = histories
        .into_iter()
        .map(|(tli, batch)| (WalName::History { tli }.file_name(seg_size), batch))
        .collect();
    Ok((files, histories))
}

/// A separate simulation of how PostgreSQL finds the files of a recovery and
/// checks its timelines, and the generator of hostile chains the model is
/// compared with. It shares with [`window`] only the names and the position
/// arithmetic of `pg_physical`, not the search for segments or the check of
/// a fork.
#[cfg(feature = "test-hooks")]
pub mod oracle {
    use std::collections::BTreeMap;

    use super::{BackupEndFact, BaseFact, BatchFact, ChainFacts, HistoryFact, SegmentFact};
    use crate::pg_physical::{
        HistoryEntry, LONG_PAGE_HEADER_LEN, Lsn, MAX_HISTORY_ENTRIES, backup_file_name, seg_start,
        segno_of, walfile_name,
    };

    /// A file of the archive as the simulation sees it. Where in the segment
    /// the last record starts and crosses into the next segment, or an
    /// `XLOG_SWITCH` record starts and the rest of the segment is zero. The
    /// first record of a segment starts no earlier than byte 40, after the
    /// long page header.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct OracleFile {
        pub name: String,
        pub digest: [u8; 32],
        pub page_tli: u32,
        pub ends_mid_record_at: Option<u32>,
        pub switch_tail_at: Option<u32>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Reached {
        Yes,
        No,
    }

    impl From<bool> for Reached {
        fn from(yes: bool) -> Reached {
            if yes { Reached::Yes } else { Reached::No }
        }
    }

    /// One timeline entry as PostgreSQL keeps it, newest first.
    struct Tle {
        tli: u32,
        begin: Option<Lsn>,
        end: Option<Lsn>,
    }

    /// `readTimeLineHistory` for `target`, and `existsTimeLineHistory`: a
    /// target above 1 with no history file does not exist. The archive also
    /// refuses an empty file, which PostgreSQL would read as no parents.
    /// Source: `readTimeLineHistory`, `timeline.c`, REL_15_STABLE:76,
    /// REL_18_STABLE:76.
    fn expected_tles(histories: &[(u32, Vec<HistoryEntry>)], target: u32) -> Option<Vec<Tle>> {
        if target == 0 {
            return None;
        }
        if target == 1 {
            return Some(vec![Tle {
                tli: 1,
                begin: None,
                end: None,
            }]);
        }
        let entries = &histories.iter().find(|(t, _)| *t == target)?.1;
        if entries.is_empty() || entries.len() > MAX_HISTORY_ENTRIES {
            return None;
        }
        let mut tles = Vec::new();
        let mut prev_tli = 0u32;
        let mut prev_end: Option<Lsn> = None;
        for e in entries {
            if e.parent_tli == 0 || e.parent_tli >= target || e.parent_tli <= prev_tli {
                return None;
            }
            if prev_end.is_some_and(|p| e.switch_lsn < p) {
                return None;
            }
            tles.push(Tle {
                tli: e.parent_tli,
                begin: prev_end,
                end: Some(e.switch_lsn),
            });
            prev_tli = e.parent_tli;
            prev_end = Some(e.switch_lsn);
        }
        tles.push(Tle {
            tli: target,
            begin: prev_end,
            end: None,
        });
        tles.reverse();
        Some(tles)
    }

    /// Source: `tliOfPointInHistory`, `timeline.c`, REL_15_STABLE:544,
    /// REL_18_STABLE:544.
    fn tli_of_point(tles: &[Tle], ptr: Lsn) -> Option<u32> {
        tles.iter()
            .find(|t| t.begin.is_none_or(|b| b <= ptr) && t.end.is_none_or(|e| ptr < e))
            .map(|t| t.tli)
    }

    struct Archive<'a> {
        seg_size: u64,
        by_name: BTreeMap<&'a str, Option<&'a OracleFile>>,
        tles: Vec<Tle>,
    }

    impl<'a> Archive<'a> {
        fn new(seg_size: u64, files: &'a [OracleFile], tles: Vec<Tle>) -> Archive<'a> {
            let mut by_name: BTreeMap<&str, Option<&OracleFile>> = BTreeMap::new();
            for f in files {
                by_name
                    .entry(f.name.as_str())
                    .and_modify(|slot| {
                        if slot.is_some_and(|s| s.digest != f.digest) {
                            *slot = None;
                        }
                    })
                    .or_insert(Some(f));
            }
            Archive {
                seg_size,
                by_name,
                tles,
            }
        }

        fn begin_seg(&self, tle: &Tle) -> u64 {
            tle.begin.map_or(0, |b| segno_of(b, self.seg_size))
        }

        /// `XLogFileReadAnyTLI`: from the newest timeline, skipping those
        /// that begin after the segment. A file found on an older timeline
        /// than the first one that fits belongs to the parent after the
        /// fork, which is not what the child wrote: refused. Also returns
        /// the entry of `tles` the file was found on.
        /// Source: `XLogFileReadAnyTLI`, `xlogrecovery.c`,
        /// REL_15_STABLE:4281, REL_18_STABLE:4339.
        fn read(&self, segno: u64) -> Option<(&'a OracleFile, usize)> {
            let mut first = true;
            for (at, tle) in self.tles.iter().enumerate() {
                if segno < self.begin_seg(tle) {
                    continue;
                }
                let name = walfile_name(tle.tli, segno, self.seg_size);
                match self.by_name.get(name.as_str()) {
                    Some(Some(file)) => return first.then_some((*file, at)),
                    _ => first = false,
                }
            }
            None
        }

        /// The archive's own rule on top of PostgreSQL: a page timeline
        /// below the name only on the first segment of a timeline, one of
        /// its history, and not below the timeline serving the segment
        /// before.
        fn page_fits(&self, at: usize, segno: u64, page_tli: u32) -> bool {
            let Some(tle) = self.tles.get(at) else {
                return false;
            };
            if page_tli == tle.tli {
                return true;
            }
            let older = self.tles.get(at + 1..).unwrap_or_default();
            if page_tli > tle.tli
                || segno != self.begin_seg(tle)
                || !older.iter().any(|t| t.tli == page_tli)
            {
                return false;
            }
            let Some(prev) = segno.checked_sub(1) else {
                return true;
            };
            older
                .iter()
                .find(|t| self.begin_seg(t) <= prev)
                .is_none_or(|t| page_tli >= t.tli)
        }

        /// Reads the segments `first..=last` in order, as a recovery does,
        /// and returns the last. PostgreSQL refuses a page whose timeline is
        /// not in the history of the target or is below the one of the page
        /// read before (`latestPageTLI` in `xlogreader.c`).
        /// Source: `XLogReaderValidatePageHeader`, `xlogreader.c`,
        /// REL_15_STABLE:1351, REL_18_STABLE:1353; `checkTimeLineSwitch`,
        /// `xlogrecovery.c`, REL_15_STABLE:2320, REL_18_STABLE:2414.
        fn read_through(&self, first: u64, last: u64) -> Option<&'a OracleFile> {
            let mut latest = 0u32;
            let mut file = None;
            for segno in first..=last {
                let (f, at) = self.read(segno)?;
                if !self.tles.iter().any(|t| t.tli == f.page_tli)
                    || f.page_tli < latest
                    || !self.page_fits(at, segno, f.page_tli)
                {
                    return None;
                }
                latest = f.page_tli;
                file = Some(f);
            }
            file
        }
    }

    /// Opens the archive for one recovery and checks the base against the
    /// history of the target: the checkpoint is on the timeline the label
    /// names, and the end of the backup record is too.
    /// Source: `tliSwitchPoint`, `timeline.c`, REL_15_STABLE:572,
    /// REL_18_STABLE:572.
    fn open<'a>(
        seg_size: u64,
        files: &'a [OracleFile],
        histories: &[(u32, Vec<HistoryEntry>)],
        base: &BaseFact,
        end: &BackupEndFact,
        target_tli: u32,
    ) -> Option<Archive<'a>> {
        let tles = expected_tles(histories, target_tli)?;
        if tli_of_point(&tles, base.checkpoint_lsn) != Some(base.start_tli) {
            return None;
        }
        if end.start_lsn != base.start_lsn
            || end.start_tli != base.start_tli
            || end.stop_tli != base.start_tli
            || end.stop_lsn <= base.start_lsn
        {
            return None;
        }
        if tli_of_point(&tles, Lsn(end.stop_lsn.0.checked_sub(1)?)) != Some(base.start_tli) {
            return None;
        }
        Some(Archive::new(seg_size, files, tles))
    }

    /// Source: `CheckRecoveryConsistency`, `xlogrecovery.c`,
    /// REL_15_STABLE:2120, REL_18_STABLE:2211.
    fn replay_to_end(archive: &Archive<'_>, base: &BaseFact, end: &BackupEndFact) -> Option<()> {
        let first = segno_of(base.start_lsn, archive.seg_size);
        let last = segno_of(Lsn(end.stop_lsn.0.checked_sub(1)?), archive.seg_size);
        archive.read_through(first, last).map(|_| ())
    }

    /// Whether a recovery from `base` reaches the end of the backup, which
    /// is where the data directory becomes consistent, on `target_tli`.
    pub fn reaches_consistency(
        seg_size: u64,
        files: &[OracleFile],
        histories: &[(u32, Vec<HistoryEntry>)],
        base: &BaseFact,
        end: &BackupEndFact,
        target_tli: u32,
    ) -> Reached {
        open(seg_size, files, histories, base, end, target_tli)
            .and_then(|a| replay_to_end(&a, base, end))
            .is_some()
            .into()
    }

    /// Whether a recovery to `recovery_target_lsn = lsn` stops: it needs the
    /// first record that starts at or after `lsn`, read whole. No record
    /// starts inside the long page header of a segment.
    /// Source: `recoveryStopsBefore` and `recoveryStopsAfter`,
    /// `xlogrecovery.c`, REL_15_STABLE:2516 and 2669, REL_18_STABLE:2615
    /// and 2768.
    pub fn reaches_lsn(
        seg_size: u64,
        files: &[OracleFile],
        histories: &[(u32, Vec<HistoryEntry>)],
        base: &BaseFact,
        end: &BackupEndFact,
        target_tli: u32,
        lsn: Lsn,
    ) -> Reached {
        let reached = || -> Option<()> {
            let archive = open(seg_size, files, histories, base, end, target_tli)?;
            replay_to_end(&archive, base, end)?;
            if lsn < end.stop_lsn {
                return None;
            }
            let at = segno_of(lsn, seg_size);
            let first = segno_of(base.start_lsn, seg_size);
            let file = archive.read_through(first, at)?;
            let offset = u32::try_from(lsn.0 - seg_start(at, seg_size)?.0)
                .ok()?
                .max(LONG_PAGE_HEADER_LEN as u32);
            let crosses = file.ends_mid_record_at.is_some_and(|k| offset >= k)
                || file.switch_tail_at.is_some_and(|k| offset > k);
            if crosses {
                archive.read_through(first, at.checked_add(1)?)?;
            }
            Some(())
        };
        reached().is_some().into()
    }

    /// Where a recovery from `base` without a target ends: after the last
    /// record it reads whole, and at the start of the next segment after an
    /// `XLOG_SWITCH`. `None` when it does not reach consistency. A file that
    /// is not there ends the WAL.
    /// Source: `RestoreArchivedFile`, `xlogarchive.c`, REL_15_STABLE:269,
    /// REL_18_STABLE:267.
    pub fn replay_end(
        seg_size: u64,
        files: &[OracleFile],
        histories: &[(u32, Vec<HistoryEntry>)],
        base: &BaseFact,
        end: &BackupEndFact,
        target_tli: u32,
    ) -> Option<Lsn> {
        let archive = open(seg_size, files, histories, base, end, target_tli)?;
        replay_to_end(&archive, base, end)?;
        let first = segno_of(base.start_lsn, seg_size);
        let mut last = segno_of(Lsn(end.stop_lsn.0.checked_sub(1)?), seg_size);
        let mut file = archive.read_through(first, last)?;
        while let Some(next) = last.checked_add(1)
            && let Some(read) = archive.read_through(first, next)
        {
            (last, file) = (next, read);
        }
        match file.ends_mid_record_at {
            Some(k) => seg_start(last, seg_size)?
                .0
                .checked_add(u64::from(k))
                .map(Lsn),
            None => seg_start(last.checked_add(1)?, seg_size),
        }
    }

    /// Flags of a segment file, see [`OracleFile`].
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct SegFlags {
        pub ends_mid_record_at: Option<u32>,
        pub switch_tail_at: Option<u32>,
    }

    /// Facts of a generated chain and what the oracle needs besides them.
    #[derive(Debug, Clone)]
    pub struct Hostile {
        pub facts: ChainFacts,
        pub flags: BTreeMap<(u32, u64), SegFlags>,
    }

    /// The segment files of a chain as the oracle sees them.
    pub fn files_of(h: &Hostile) -> Vec<OracleFile> {
        h.facts
            .segments
            .iter()
            .map(|s| {
                let f = h.flags.get(&(s.tli, s.segno)).copied().unwrap_or_default();
                OracleFile {
                    name: walfile_name(s.tli, s.segno, h.facts.seg_size),
                    digest: s.digest,
                    page_tli: s.page_tli,
                    ends_mid_record_at: f.ends_mid_record_at,
                    switch_tail_at: f.switch_tail_at,
                }
            })
            .collect()
    }

    /// The `.history` files of a chain that exist as one file: a name given
    /// twice with two digests is no file. PostgreSQL reads that of the target
    /// alone, so they are not compared with each other.
    pub fn histories_of(h: &Hostile) -> Vec<(u32, Vec<HistoryEntry>)> {
        let mut by_tli: BTreeMap<u32, Vec<&HistoryFact>> = BTreeMap::new();
        for f in &h.facts.histories {
            by_tli.entry(f.tli).or_default().push(f);
        }
        by_tli
            .into_iter()
            .filter(|(_, v)| v.iter().all(|f| f.digest == v[0].digest))
            .map(|(tli, v)| (tli, v[0].entries.clone()))
            .collect()
    }

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next().checked_rem(n).unwrap_or(0)
        }

        fn chance(&mut self, percent: u64) -> bool {
            self.below(100) < percent
        }
    }

    fn digest_of(a: u64, b: u64, version: u64) -> [u8; 32] {
        let mut r = Rng(a ^ b.rotate_left(21) ^ version.rotate_left(42) ^ 0xD1B5_4A32_D192_ED03);
        let mut out = [0u8; 32];
        for chunk in out.chunks_mut(8) {
            chunk.copy_from_slice(&r.next().to_le_bytes());
        }
        out
    }

    struct Tl {
        tli: u32,
        begin_lsn: Lsn,
        begin_seg: u64,
        len: u64,
        phantom: bool,
        ancestors: Vec<(u32, Lsn)>,
        children: Vec<Lsn>,
        first_page: u32,
    }

    /// A hostile chain from a seed: several timelines with forks inside
    /// segments and on their edges, holes, one name with two digests, copies
    /// in several batches, phantom timelines with a history and no files,
    /// histories that are missing, given twice or malformed, bases that stop
    /// on a segment boundary, on a fork or past it, `.backup` files that are
    /// missing, twice or for another start, incomplete bases, first pages
    /// that keep the timeline of the parent on the first segment of a child
    /// and pages with a foreign or lower timeline anywhere, modification
    /// times in the future and going back, and segments that end in the
    /// middle of a record (often one that starts right after the page
    /// header) or in the zero tail of a segment switch.
    pub fn chain_from_seed(seed: u64) -> Hostile {
        let mut r = Rng(seed);
        let seg_size: u64 = [1 << 20, 1 << 24, 1 << 24, 1 << 26][r.below(4) as usize];
        let slots = seg_size / 8;
        let t0: i64 = 1_700_000_000_000;
        let n_batches = 2 + r.below(4) as u32;
        let batches: Vec<BatchFact> = (0..n_batches)
            .map(|id| BatchFact {
                id,
                time_cap_ms: t0 + (i64::from(id) + 1) * 3_600_000,
            })
            .collect();
        let cap = |batch: u32| t0 + (i64::from(batch) + 1) * 3_600_000;
        let start_of = |segno: u64| seg_start(segno, seg_size).unwrap_or(Lsn(0));

        let root_seg = r.below(4);
        let mut tls = vec![Tl {
            tli: 1,
            begin_lsn: start_of(root_seg),
            begin_seg: root_seg,
            len: 3 + r.below(10),
            phantom: false,
            ancestors: Vec::new(),
            children: Vec::new(),
            first_page: 1,
        }];
        let n_tli = match r.below(100) {
            0..30 => 1,
            30..60 => 2,
            60..82 => 3,
            _ => 4,
        };
        for _ in 1..n_tli {
            let parent = r.below(tls.len() as u64) as usize;
            let (p_tli, p_begin, p_seg, p_len, p_first_page) = {
                let p = &tls[parent];
                (p.tli, p.begin_lsn, p.begin_seg, p.len, p.first_page)
            };
            let sw_seg = p_seg + r.below(p_len + 1);
            let offset = if r.chance(10) { 0 } else { 8 * r.below(slots) };
            let switch = Lsn(start_of(sw_seg).0 + offset).max(p_begin);
            let mut ancestors = tls[parent].ancestors.clone();
            ancestors.push((p_tli, switch));
            tls[parent].children.push(switch);
            let tli = tls.last().map_or(1, |t| t.tli) + 1 + u32::from(r.chance(30));
            let begin_seg = segno_of(switch, seg_size);
            tls.push(Tl {
                tli,
                begin_lsn: switch,
                begin_seg,
                len: r.below(7),
                phantom: r.chance(15),
                ancestors,
                children: Vec::new(),
                first_page: if begin_seg == p_seg {
                    p_first_page
                } else {
                    p_tli
                },
            });
        }

        // Page timelines come from their own stream, so the rest of a chain
        // stays what the seed gave before they existed.
        let mut pr = Rng(seed ^ 0x5DEE_CE66_D1CE_4E5B);
        let mut segments: Vec<SegmentFact> = Vec::new();
        let mut present: Vec<(u32, u64)> = Vec::new();
        for tl in tls.iter().filter(|t| !t.phantom) {
            for segno in tl.begin_seg..=tl.begin_seg + tl.len {
                if r.chance(12) {
                    continue;
                }
                present.push((tl.tli, segno));
                let page_tli = if tl.tli > 1 && pr.chance(8) {
                    1 + pr.below(u64::from(tl.tli - 1)) as u32
                } else if segno == tl.begin_seg && !tl.ancestors.is_empty() && !pr.chance(15) {
                    tl.first_page
                } else {
                    tl.tli
                };
                let mut copies = vec![0u64];
                if r.chance(20) {
                    copies.push(0);
                }
                if r.chance(5) {
                    copies.push(1);
                }
                for version in copies {
                    let batch = r.below(u64::from(n_batches)) as u32;
                    let mtime_ms = match r.below(100) {
                        0..12 => cap(batch) + 1 + r.below(10_000_000) as i64,
                        12..22 => cap(batch) - 100_000_000 - r.below(1_000_000) as i64,
                        _ => cap(batch) - 600_000 - r.below(600_000) as i64,
                    };
                    segments.push(SegmentFact {
                        tli: tl.tli,
                        segno,
                        page_tli,
                        digest: digest_of(u64::from(tl.tli), segno, version),
                        mtime_ms,
                        batch,
                    });
                }
            }
        }

        let mut bases: Vec<BaseFact> = Vec::new();
        let mut backup_ends: Vec<BackupEndFact> = Vec::new();
        let mut ends: Vec<(Lsn, Lsn)> = Vec::new();
        let n_bases = 1 + r.below(4) as u32;
        for id in 0..n_bases {
            let tl = &tls[r.below(tls.len() as u64) as usize];
            let (start, stop) = if !tl.children.is_empty() && r.chance(35) {
                let fork = tl.children[r.below(tl.children.len() as u64) as usize];
                let back = 8 * (1 + r.below(64));
                let start = Lsn(fork.0.saturating_sub(back)).max(tl.begin_lsn);
                let stop = match r.below(3) {
                    0 => fork,
                    1 => Lsn(fork.0 + 8),
                    _ => Lsn(start.0 + 8 * (1 + r.below(slots / 2))),
                };
                (start, stop)
            } else {
                let segno = tl.begin_seg + r.below(tl.len + 1);
                let start = Lsn(start_of(segno).0 + 8 * r.below(slots)).max(tl.begin_lsn);
                let stop = if r.chance(12) {
                    start_of(segno_of(start, seg_size) + 1 + r.below(2))
                } else {
                    Lsn(start.0 + 8 * (1 + r.below(slots + slots / 2)))
                };
                (start, stop)
            };
            let stop = if stop > start { stop } else { Lsn(start.0 + 8) };
            let checkpoint = Lsn(start.0 + 8 * r.below(((stop.0 - start.0) / 8).max(1)));
            let start_tli = if r.chance(4) { 77 } else { tl.tli };
            bases.push(BaseFact {
                id,
                start_lsn: start,
                start_tli,
                checkpoint_lsn: checkpoint,
                time_ms: t0 + i64::from(id) * 1000,
                complete: !r.chance(10),
            });
            ends.push((start, stop));
            let name = backup_file_name(start_tli, start, seg_size);
            let stop_tli = if r.chance(3) {
                start_tli + 1
            } else {
                start_tli
            };
            let make = |digest_version: u64, batch: u32| BackupEndFact {
                name: name.clone(),
                digest: digest_of(u64::from(start_tli), start.0, 7 + digest_version),
                start_lsn: start,
                start_tli,
                stop_lsn: stop,
                stop_tli,
                stop_time_ms: r_time(t0, id, batch, digest_version),
                batch,
            };
            if !r.chance(15) {
                let batch = r.below(u64::from(n_batches)) as u32;
                backup_ends.push(make(0, batch));
                if r.chance(6) {
                    let other = r.below(u64::from(n_batches)) as u32;
                    backup_ends.push(make(1, other));
                }
            }
        }
        if r.chance(10) {
            let start = Lsn(start_of(root_seg).0 + 8 * (1 + r.below(slots)));
            let stop = Lsn(start.0 + 8 * (1 + r.below(slots)));
            backup_ends.push(BackupEndFact {
                name: backup_file_name(1, start, seg_size),
                digest: digest_of(1, start.0, 99),
                start_lsn: start,
                start_tli: 1,
                stop_lsn: stop,
                stop_tli: 1,
                stop_time_ms: None,
                batch: 0,
            });
        }

        let mut flags: BTreeMap<(u32, u64), SegFlags> = BTreeMap::new();
        for &(tli, segno) in &present {
            let k = if r.chance(30) {
                LONG_PAGE_HEADER_LEN as u64
            } else {
                8 * (5 + r.below(slots - 13))
            };
            let k = u32::try_from(k).unwrap_or(64);
            let f = match r.below(100) {
                0..10 => SegFlags {
                    ends_mid_record_at: Some(k),
                    switch_tail_at: None,
                },
                10..18 => SegFlags {
                    ends_mid_record_at: None,
                    switch_tail_at: Some(k),
                },
                _ => SegFlags::default(),
            };
            let stop_offset = ends
                .iter()
                .filter(|(_, stop)| stop.0 > 0 && segno_of(Lsn(stop.0 - 1), seg_size) == segno)
                .map(|(_, stop)| stop.0 - start_of(segno).0)
                .max();
            let before_stop = |at: Option<u32>| {
                at.is_some_and(|k| stop_offset.is_some_and(|off| u64::from(k) <= off))
            };
            let f = if before_stop(f.ends_mid_record_at) || before_stop(f.switch_tail_at) {
                SegFlags::default()
            } else {
                f
            };
            if f != SegFlags::default() {
                flags.insert((tli, segno), f);
            }
        }

        let mut histories: Vec<HistoryFact> = Vec::new();
        for tl in tls.iter().skip(1) {
            let mut entries: Vec<HistoryEntry> = tl
                .ancestors
                .iter()
                .map(|&(parent_tli, switch_lsn)| HistoryEntry {
                    parent_tli,
                    switch_lsn,
                    reason: "no recovery target specified".into(),
                })
                .collect();
            let batch = r.below(u64::from(n_batches)) as u32;
            let make = |entries: Vec<HistoryEntry>, batch: u32| HistoryFact {
                tli: tl.tli,
                digest: digest_of(
                    u64::from(tl.tli),
                    entries
                        .iter()
                        .map(|e| e.switch_lsn.0 ^ u64::from(e.parent_tli))
                        .sum(),
                    3,
                ),
                entries,
                batch,
            };
            match r.below(100) {
                0..7 => continue,
                7..13 => {
                    let mut twin = entries.clone();
                    if let Some(last) = twin.last_mut() {
                        last.switch_lsn = Lsn(last.switch_lsn.0 + 8 * r.below(3));
                    }
                    let mut twin_fact = make(twin, batch);
                    twin_fact.digest[0] ^= 0xFF;
                    histories.push(make(entries, batch));
                    histories.push(twin_fact);
                }
                13..18 => {
                    if let Some(first) = entries.first_mut() {
                        first.parent_tli = tl.tli;
                    }
                    histories.push(make(entries, batch));
                }
                18..23 => {
                    let parent_tli = tl.tli - 1;
                    if let Some(last) = entries.last_mut()
                        && last.parent_tli < parent_tli
                    {
                        last.parent_tli = parent_tli;
                    }
                    histories.push(make(entries, batch));
                }
                _ => {
                    histories.push(make(entries.clone(), batch));
                    if r.chance(15) {
                        histories.push(make(entries, (batch + 1) % n_batches));
                    }
                }
            }
        }

        Hostile {
            facts: ChainFacts {
                seg_size,
                batches,
                segments,
                histories,
                backup_ends,
                bases,
            },
            flags,
        }
    }

    /// Adds a timeline that forks from `parent` inside segment `segno` and
    /// has `len` segments from there on. Its number is returned.
    fn fork_off(h: &mut Hostile, r: &mut Rng, parent: u32, segno: u64, len: u64) -> u32 {
        let seg_size = h.facts.seg_size;
        let tli = 1 + h
            .facts
            .segments
            .iter()
            .map(|s| s.tli)
            .chain(h.facts.histories.iter().map(|f| f.tli))
            .max()
            .unwrap_or(1);
        let mut entries = h
            .facts
            .histories
            .iter()
            .find(|f| f.tli == parent)
            .map_or_else(Vec::new, |f| f.entries.clone());
        let past = entries.last().map_or(Lsn(0), |e| e.switch_lsn);
        let start = seg_start(segno, seg_size).unwrap_or(Lsn(0));
        let switch_lsn = Lsn(start.0 + 8 * r.below(seg_size / 8)).max(past);
        entries.push(HistoryEntry {
            parent_tli: parent,
            switch_lsn,
            reason: "no recovery target specified".into(),
        });
        let first = segno_of(switch_lsn, seg_size);
        for n in first..first + len {
            h.facts.segments.push(SegmentFact {
                tli,
                segno: n,
                page_tli: if n == first { parent } else { tli },
                digest: digest_of(u64::from(tli), n, 0),
                mtime_ms: 1_700_000_000_000 + i64::try_from(n).unwrap_or(0),
                batch: 0,
            });
        }
        h.facts.histories.push(HistoryFact {
            tli,
            digest: digest_of(u64::from(tli), switch_lsn.0, 3),
            entries,
            batch: 0,
        });
        tli
    }

    /// Bends the lines of a part of the chains, so that there are more of
    /// those a plan has to tell apart: a side line of one segment at a fork,
    /// below or above the newest line; a line that lost the segment of its
    /// fork; a clean failover, also with a segment of the parent past the
    /// fork that the window does not see; and a child with segments before its
    /// fork. Every fourth chain also loses one batch from its facts. It draws
    /// from a stream of its own, so a seed keeps its chain for the window, and
    /// returns the segments only the caller then knows of.
    pub fn bend_lines(h: &mut Hostile, seed: u64) -> Vec<(u32, u64)> {
        let mut r = Rng(seed ^ 0x9E6C_63D0_876A_9A47);
        let seg_size = h.facts.seg_size;
        let mut known = Vec::new();

        // The line with history that has the most segments.
        let mut counts: BTreeMap<u32, u64> = BTreeMap::new();
        for s in &h.facts.segments {
            *counts.entry(s.tli).or_default() += 1;
        }
        let longest = h
            .facts
            .histories
            .iter()
            .filter(|f| counts.contains_key(&f.tli))
            .max_by_key(|f| counts[&f.tli])
            .map(|f| (f.tli, f.entries.clone()));
        let kind = r.below(100);
        if kind < 25 && !h.facts.segments.is_empty() {
            let from = &h.facts.segments[r.below(h.facts.segments.len() as u64) as usize];
            let (parent, segno) = (from.tli, from.segno);
            fork_off(h, &mut r, parent, segno, 1);
            // A newer line from the end of another one leaves the side line
            // below it.
            let top = h
                .facts
                .segments
                .iter()
                .filter(|s| s.tli == parent)
                .map(|s| s.segno)
                .max();
            if kind < 12
                && let Some(top) = top
            {
                let len = 2 + r.below(8);
                fork_off(h, &mut r, parent, top, len);
            }
        } else if let Some((tli, entries)) = longest {
            let fork = entries
                .last()
                .map_or(0, |e| segno_of(e.switch_lsn, seg_size));
            if kind < 35 {
                h.facts.segments.retain(|s| s.tli != tli || s.segno != fork);
            } else if kind < 60 {
                let keep_fork = r.chance(50);
                h.facts.segments.retain(|s| {
                    s.tli == tli
                        || entries.iter().any(|e| {
                            let switch = segno_of(e.switch_lsn, seg_size);
                            e.parent_tli == s.tli
                                && (s.segno < switch || (keep_fork && s.segno == switch))
                        })
                });
                if let Some(parent) = entries.last().map(|e| e.parent_tli)
                    && kind < 48
                {
                    let segno = fork + 1 + r.below(2);
                    if r.chance(50) {
                        known.push((parent, segno));
                    } else {
                        for version in 0..2 {
                            h.facts.segments.push(SegmentFact {
                                tli: parent,
                                segno,
                                page_tli: parent,
                                digest: digest_of(u64::from(parent), segno, version),
                                mtime_ms: 0,
                                batch: 0,
                            });
                        }
                    }
                }
            } else if kind < 70
                && let Some(own) = h.facts.segments.iter().find(|s| s.tli == tli).cloned()
            {
                for segno in fork.saturating_sub(1 + r.below(3))..fork {
                    h.facts.segments.push(SegmentFact {
                        segno,
                        page_tli: tli,
                        digest: digest_of(u64::from(tli), segno, 0),
                        ..own.clone()
                    });
                }
            }
        }

        if r.chance(25) {
            let batch = r.below(h.facts.batches.len() as u64) as u32;
            h.facts.segments.retain(|s| {
                let out = s.batch == batch;
                if out {
                    known.push((s.tli, s.segno));
                }
                !out
            });
        }
        known
    }

    /// A commit record of the source, at the clock of the source.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Commit {
        pub tli: u32,
        pub lsn: Lsn,
        pub time_ms: i64,
    }

    /// Gives a chain the times one source would have written and returns its
    /// commits. The clock of the source goes forward along every line. A
    /// segment is closed at its end or by the last backup that stops in it,
    /// and its file says so; a few copies say later or nothing. `STOP TIME` is
    /// cut to the second and often read in a wrong zone or not at all. The
    /// server verified the batches by a clock of its own, often far behind.
    /// With `honest`, every time is there and right.
    pub fn keep_time(h: &mut Hostile, seed: u64, honest: bool) -> Vec<Commit> {
        const HOUR: i64 = 3_600_000;
        let mut r = Rng(seed ^ 0x3C6E_F372_FE94_F82B);
        let seg_size = h.facts.seg_size;
        let clock = |tli: u32, lsn: Lsn| {
            let ms = u128::from(lsn.0) * 60_000 / u128::from(seg_size);
            1_700_000_000_000 + i64::try_from(ms).unwrap_or(0) + i64::from(tli) * 5_000
        };
        let mut closed: BTreeMap<(u32, u64), Lsn> = BTreeMap::new();
        for e in &h.facts.backup_ends {
            let last = segno_of(Lsn(e.stop_lsn.0.saturating_sub(1)), seg_size);
            let slot = closed.entry((e.start_tli, last)).or_insert(e.stop_lsn);
            *slot = (*slot).max(e.stop_lsn);
        }
        let closed_at = |tli: u32, segno: u64| {
            let end = seg_start(segno + 1, seg_size).unwrap_or(Lsn(0));
            closed.get(&(tli, segno)).copied().unwrap_or(end)
        };

        let mut commits = Vec::new();
        let mut commit = |tli: u32, lsn: Lsn| {
            commits.push(Commit {
                tli,
                lsn,
                time_ms: clock(tli, lsn),
            });
        };
        let mut top = 0;
        for s in &mut h.facts.segments {
            let start = seg_start(s.segno, seg_size).unwrap_or(Lsn(0));
            let end = closed_at(s.tli, s.segno);
            top = top.max(clock(s.tli, end));
            for _ in 0..r.below(3) {
                commit(s.tli, Lsn(start.0 + r.below(end.0.saturating_sub(start.0))));
            }
            s.mtime_ms = match r.below(100) {
                _ if honest => clock(s.tli, end),
                0..5 => clock(s.tli, end) + r.below(HOUR as u64) as i64,
                5..8 => i64::MAX,
                _ => clock(s.tli, end),
            };
        }
        for b in &mut h.facts.batches {
            b.time_cap_ms = if honest || r.chance(50) {
                top + r.below(60_000) as i64
            } else {
                clock(1, Lsn(0)) + r.below(top.abs_diff(clock(1, Lsn(0)))) as i64
            };
        }
        for e in &mut h.facts.backup_ends {
            if r.chance(70) {
                commit(e.start_tli, Lsn(e.stop_lsn.0.saturating_sub(8)));
            }
            if r.chance(50) {
                commit(e.start_tli, Lsn(e.start_lsn.0.saturating_sub(8)));
            }
            let stop = clock(e.start_tli, e.stop_lsn);
            let stop = stop - stop.rem_euclid(1000);
            let zone = HOUR * (1 + r.below(3) as i64);
            e.stop_time_ms = match r.below(100) {
                _ if honest => Some(stop),
                0..15 => Some(stop - zone),
                15..25 => Some(stop + zone),
                25..35 => None,
                _ => Some(stop),
            };
        }
        for b in &mut h.facts.bases {
            b.time_ms = clock(b.start_tli, b.start_lsn);
        }
        commits
    }

    /// The commits whose changes are in the files of `base` when a recovery
    /// begins, or before the redo point: those on the line of `target_tli`
    /// before the end of the backup.
    pub fn commits_in_base<'a>(
        histories: &[(u32, Vec<HistoryEntry>)],
        commits: &'a [Commit],
        end: &BackupEndFact,
        target_tli: u32,
    ) -> Vec<&'a Commit> {
        let tles = expected_tles(histories, target_tli).unwrap_or_default();
        commits
            .iter()
            .filter(|c| c.lsn < end.stop_lsn && tli_of_point(&tles, c.lsn) == Some(c.tli))
            .collect()
    }

    fn r_time(t0: i64, id: u32, batch: u32, version: u64) -> Option<i64> {
        match (u64::from(id) + u64::from(batch) + version) % 3 {
            0 => None,
            1 => Some(t0 + i64::from(id) * 1000 + 500),
            _ => Some(t0 + 5_000_000_000),
        }
    }
}
