//! The memory of the agent while it receives the plan of a disk. This file is
//! its own test binary because it replaces the global allocator.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::time::Duration;

use lodestore_agent::jobs::image_plan::{ImagePlanSource, fetch_table_with};
use lodestore_agent::jobs::restore::PlanError;
use lodestore_format::image::{IMAGE_CHUNK_SIZE, MAX_IMAGE_SIZE};
use lodestore_format::restore_table::{MAX_IMAGE_RUN, chunk_count, chunk_len, table_bytes};
use lodestore_proto::agent::v1 as agent;
use lodestore_proto::agent::v1::restore_image_plan_batch::Body;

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

const LIMIT: usize = 8 << 20;
const DISK: &str = "scsi0";

/// A plan made as it is asked for: holes and data take turns. After
/// `runs_before_cut` runs the stream ends without its last batch.
struct Generated {
    size: u64,
    next: u64,
    headed: bool,
    runs: u64,
    runs_before_cut: u64,
}

impl Generated {
    fn new(size: u64, runs_before_cut: u64) -> Self {
        Generated {
            size,
            next: 0,
            headed: false,
            runs: 0,
            runs_before_cut,
        }
    }
}

impl ImagePlanSource for Generated {
    async fn open(&mut self, _: &str, first_chunk: u64) -> Result<(), PlanError> {
        (self.next, self.headed) = (first_chunk, false);
        Ok(())
    }

    async fn next(&mut self) -> Result<Option<agent::RestoreImagePlanBatch>, PlanError> {
        let chunks = chunk_count(self.size);
        if !self.headed {
            self.headed = true;
            return Ok(Some(agent::RestoreImagePlanBatch {
                body: Some(Body::Head(agent::ImagePlanHead {
                    disk: DISK.into(),
                    size: self.size,
                    chunks,
                    first_chunk: self.next,
                })),
                last: self.next >= chunks,
            }));
        }
        if self.runs >= self.runs_before_cut || self.next >= chunks {
            return Ok(None);
        }
        let first = self.next;
        let to = chunks.min(first + MAX_IMAGE_RUN as u64);
        let locs = (first..to)
            .map(|i| {
                let ulen = chunk_len(self.size, i).unwrap_or(0);
                if i % 2 == 1 {
                    return agent::ChunkLoc {
                        ulen,
                        ..Default::default()
                    };
                }
                agent::ChunkLoc {
                    pack: (i % 5000) as u32,
                    offset: 4096 + (i % 1000) as u32 * 1000,
                    enc_len: 900,
                    ulen,
                    id: vec![(i & 0xff) as u8 + 1; 32],
                }
            })
            .collect();
        self.next = to;
        self.runs += 1;
        Ok(Some(agent::RestoreImagePlanBatch {
            body: Some(Body::Run(agent::ImageChunkRun { first, locs })),
            last: to >= chunks,
        }))
    }
}

fn peak_of(size: u64, runs_before_cut: u64) -> (usize, Result<(), String>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("table");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let start = CURRENT.load(Relaxed);
    PEAK.store(start, Relaxed);
    let outcome = runtime.block_on(async {
        let mut plan = Generated::new(size, runs_before_cut);
        fetch_table_with(
            &mut plan,
            DISK,
            size,
            &path,
            &AtomicBool::new(false),
            &[Duration::ZERO],
        )
        .await
    });
    let grown = PEAK.load(Relaxed).saturating_sub(start);
    let result = match outcome {
        Ok(table) => {
            assert_eq!(table.chunks(), chunk_count(size));
            assert_eq!(std::fs::metadata(&path).unwrap().len(), table_bytes(size));
            Ok(())
        }
        Err(e) => Err(e.to_string()),
    };
    drop(runtime);
    (grown, result)
}

#[test]
fn image_plan_memory_does_not_follow_the_disk() {
    let small = 1024 * IMAGE_CHUNK_SIZE;
    let huge = 1_048_576 * IMAGE_CHUNK_SIZE;
    // the first run pays for what is allocated once
    let _ = peak_of(small, u64::MAX);

    let (small_peak, small_result) = peak_of(small, u64::MAX);
    assert_eq!(small_result, Ok(()));
    let (huge_peak, huge_result) = peak_of(huge, u64::MAX);
    assert_eq!(huge_result, Ok(()), "4 TiB of plan");
    assert!(
        huge_peak.abs_diff(small_peak) < LIMIT,
        "{huge_peak} bytes for 1 Mi chunks, {small_peak} for 1 Ki"
    );

    let (hostile_peak, hostile_result) = peak_of(MAX_IMAGE_SIZE, 1);
    assert!(
        hostile_result.is_err_and(|e| e.starts_with("restore_failed:")),
        "a stream that ends early fails"
    );
    assert!(
        hostile_peak < small_peak + LIMIT,
        "{hostile_peak} bytes for a 16 TiB head and a short stream, {small_peak} for 1 Ki chunks"
    );
}
