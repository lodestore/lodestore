//! The memory of the recovery window and of a plan on a stream made to need
//! much of it. This file is its own test binary because it replaces the
//! global allocator.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use lodestore_format::pg_chain::{
    BackupEndFact, BaseFact, BatchFact, ChainFacts, HistoryFact, SegmentFact, Target, plan_target,
    window,
};
use lodestore_format::pg_physical::{HistoryEntry, Lsn, MAX_TIMELINES, backup_file_name};

struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn grow(by: usize) {
    let now = CURRENT.fetch_add(by, Relaxed) + by;
    PEAK.fetch_max(now, Relaxed);
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            grow(layout.size());
        }
        p
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() {
            grow(layout.size());
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        CURRENT.fetch_sub(layout.size(), Relaxed);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            CURRENT.fetch_sub(layout.size(), Relaxed);
            grow(new_size);
        }
        p
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

const SEG: u64 = 16 << 20;
const ISOLATED: u64 = 20_000;
/// Far above what the facts themselves take when they are indexed, far below
/// one copy of the series for every timeline.
const LIMIT: usize = 64 << 20;

/// Timeline 1 with every second segment, a base on it, and every other
/// timeline the archive takes: each forks after the last of these segments and
/// has one of its own.
fn shared_by_every_timeline() -> ChainFacts {
    let seg = |tli: u32, segno: u64| SegmentFact {
        tli,
        segno,
        page_tli: tli,
        digest: [tli as u8; 32],
        mtime_ms: 0,
        batch: 0,
    };
    let fork = 2 * ISOLATED + 10;
    let children = 2..=u32::try_from(MAX_TIMELINES).unwrap();
    let start_lsn = Lsn(64);
    ChainFacts {
        seg_size: SEG,
        batches: vec![BatchFact {
            id: 0,
            time_cap_ms: 1_000,
        }],
        segments: (0..ISOLATED)
            .map(|n| seg(1, 2 * n))
            .chain(children.clone().map(|tli| seg(tli, fork)))
            .collect(),
        histories: children
            .map(|tli| HistoryFact {
                tli,
                digest: [tli as u8; 32],
                entries: vec![HistoryEntry {
                    parent_tli: 1,
                    switch_lsn: Lsn(fork * SEG),
                    reason: String::new(),
                }],
                batch: 0,
            })
            .collect(),
        backup_ends: vec![BackupEndFact {
            name: backup_file_name(1, start_lsn, SEG),
            digest: [0; 32],
            start_lsn,
            start_tli: 1,
            stop_lsn: Lsn(4096),
            stop_tli: 1,
            stop_time_ms: Some(0),
            batch: 0,
        }],
        bases: vec![BaseFact {
            id: 0,
            start_lsn,
            start_tli: 1,
            checkpoint_lsn: start_lsn,
            time_ms: 0,
            complete: true,
        }],
    }
}

/// What `work` holds at its worst, beyond what was held before it.
fn peak<T>(work: impl FnOnce() -> T) -> (usize, T) {
    let before = CURRENT.load(Relaxed);
    PEAK.store(before, Relaxed);
    let out = work();
    (PEAK.load(Relaxed) - before, out)
}

#[test]
fn series_are_not_kept_for_every_timeline() {
    let facts = shared_by_every_timeline();
    let (held, w) = peak(|| window(&facts, None));
    assert_eq!(w.timelines.len(), MAX_TIMELINES);
    assert!(held < LIMIT, "the window took {held} bytes");

    let (held, plan) = peak(|| plan_target(&facts, &[], Some(1), &Target::Immediate));
    assert_eq!(plan.unwrap().base, 0);
    assert!(held < LIMIT, "the plan took {held} bytes");
}
