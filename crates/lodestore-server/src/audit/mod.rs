//! The audit log: every change is recorded before it starts and after it ends,
//! in a chain where each record holds the hash of the one before it.

mod acknowledge;
pub mod anchor;
pub mod api;
pub mod budget;
pub mod classify;
pub mod export;
pub mod fields;
pub mod integrity;
pub mod log;
pub mod object;
pub mod outcomes;
pub mod pass;
pub mod refusals;
pub mod request;
pub mod retention;
pub mod seal;
pub mod stores;
pub mod worker;

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

pub use classify::{ACTIONS, Class, ObjectRef, classes, classify};
pub use fields::*;
pub use request::*;
pub(crate) use request::{
    SESSION_ENDED, handled, nobody, person, record, session_ended, unavailable, user_object,
};

use crate::state::AppState;

/// What `log::append` takes: a record without its place in the chain, which
/// `append` fills in. An `at` of 0 means now.
pub type Entry = lodestore_format::audit::Record;

/// How long an action waits for its intent; one that takes longer does not start.
const INTENT_LIMIT: Duration = Duration::from_secs(10);
/// How long a response waits for its outcome; after that it is written later.
const OUTCOME_LIMIT: Duration = Duration::from_secs(10);
const PENDING_MAX: usize = 10_000;

#[derive(Clone, Default)]
pub struct AuditState {
    /// Outcomes that could not be written, oldest first.
    pending: Arc<Mutex<VecDeque<Pending>>>,
    folds: refusals::Folds,
    budget: budget::Budget,
    pub retention: retention::Retention,
    pub stores: stores::Stores,
    pub anchors: anchor::Anchors,
    pub integrity: integrity::Integrity,
    /// Somebody asked for a check of the log.
    check_wanted: Arc<AtomicBool>,
    /// How many passes of the alerts in a row could not read the state of the log.
    pub unread: Arc<AtomicU32>,
    #[cfg(feature = "test-hooks")]
    pub hooks: Arc<Hooks>,
}

/// Faults for tests. 0 and `false` change nothing.
#[cfg(feature = "test-hooks")]
#[derive(Default)]
pub struct Hooks {
    pub intent_limit_ms: std::sync::atomic::AtomicU64,
    /// Between the intent's COMMIT and the handover of its number.
    pub handover_delay_ms: std::sync::atomic::AtomicU64,
    /// Between the end of the wait for the intent and the end of listening for it.
    pub close_delay_ms: std::sync::atomic::AtomicU64,
    /// As a process that dies once its handler is done.
    pub skip_finish: std::sync::atomic::AtomicBool,
    /// An outcome is written and the answer to its COMMIT is lost.
    pub lose_outcome_answer: std::sync::atomic::AtomicBool,
    /// The size of an account.
    pub account_bytes: std::sync::atomic::AtomicI64,
    /// Stands for the free space of the database's disk.
    pub free_disk_bytes: std::sync::atomic::AtomicU64,
    /// The size of a batch of retention, in records and in bytes of bodies.
    pub batch_rows: std::sync::atomic::AtomicI64,
    pub batch_bytes: std::sync::atomic::AtomicI64,
    /// Added to the monotonic clock, to move the time.
    pub slept_ms: std::sync::atomic::AtomicI64,
    /// How long a pass of anchors waits for one repository.
    pub store_wait_ms: std::sync::atomic::AtomicU64,
    /// How long a check reads one repository, and how many names it reads.
    pub read_limit_ms: std::sync::atomic::AtomicU64,
    pub name_limit: std::sync::atomic::AtomicU64,
    /// How many breaks a check remembers, and how many bytes of acknowledged
    /// records the server keeps.
    pub break_limit: std::sync::atomic::AtomicU64,
    pub kept_limit: std::sync::atomic::AtomicU64,
    /// How many anchors of open problems the server remembers.
    pub held_limit: std::sync::atomic::AtomicU64,
    /// Holds a check once it has listed the anchors, and counts those that have.
    pub check_gate: std::sync::Arc<tokio::sync::Mutex<()>>,
    pub listed: std::sync::atomic::AtomicU64,
    /// The `ClientGone` of the latest recorded request.
    pub last_gone: Mutex<Option<tokio_util::sync::CancellationToken>>,
}

#[cfg(feature = "test-hooks")]
impl AuditState {
    fn intent_limit(&self) -> Duration {
        match self
            .hooks
            .intent_limit_ms
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            0 => INTENT_LIMIT,
            ms => Duration::from_millis(ms),
        }
    }

    async fn before_handover(&self) {
        sleep_ms(&self.hooks.handover_delay_ms).await;
    }

    async fn before_close(&self) {
        sleep_ms(&self.hooks.close_delay_ms).await;
    }

    fn skips_finish(&self) -> bool {
        self.hooks
            .skip_finish
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    fn loses_the_answer(&self) -> bool {
        self.hooks
            .lose_outcome_answer
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    fn account_bytes(&self) -> i64 {
        match self
            .hooks
            .account_bytes
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            0 => budget::ACCOUNT_BYTES,
            bytes => bytes,
        }
    }

    fn free_disk_bytes(&self) -> Option<u64> {
        let free = self
            .hooks
            .free_disk_bytes
            .load(std::sync::atomic::Ordering::SeqCst);
        (free != 0).then_some(free)
    }

    fn batch_limits(&self) -> (i64, i64) {
        let or = |hook: &std::sync::atomic::AtomicI64, limit: i64| match hook
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            0 => limit,
            set => set,
        };
        (
            or(&self.hooks.batch_rows, retention::BATCH_ROWS),
            or(&self.hooks.batch_bytes, retention::BATCH_BYTES),
        )
    }

    fn slept_ms(&self) -> i64 {
        self.hooks
            .slept_ms
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    fn store_wait(&self) -> Duration {
        match self
            .hooks
            .store_wait_ms
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            0 => anchor::WAIT,
            ms => Duration::from_millis(ms),
        }
    }

    async fn after_listing(&self) {
        self.hooks
            .listed
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        drop(self.hooks.check_gate.lock().await);
    }

    fn read_limit(&self) -> Duration {
        match self
            .hooks
            .read_limit_ms
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            0 => integrity::READ_LIMIT,
            ms => Duration::from_millis(ms),
        }
    }

    fn name_limit(&self) -> usize {
        match self
            .hooks
            .name_limit
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            0 => lodestore_format::audit::anchor::MAX_NAMES,
            limit => usize::try_from(limit).unwrap_or(usize::MAX),
        }
    }

    fn break_limit(&self) -> usize {
        match self
            .hooks
            .break_limit
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            0 => lodestore_format::audit::verify::MAX_BREAKS,
            limit => usize::try_from(limit).unwrap_or(usize::MAX),
        }
    }

    fn kept_limit(&self) -> usize {
        match self
            .hooks
            .kept_limit
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            0 => KEPT_LIMIT,
            limit => usize::try_from(limit).unwrap_or(usize::MAX),
        }
    }

    fn held_limit(&self) -> usize {
        match self
            .hooks
            .held_limit
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            0 => stores::MAX_HELD,
            limit => usize::try_from(limit).unwrap_or(usize::MAX),
        }
    }

    fn saw_gone(&self, gone: &tokio_util::sync::CancellationToken) {
        let last = self.hooks.last_gone.lock();
        *last.unwrap_or_else(PoisonError::into_inner) = Some(gone.clone());
    }
}

#[cfg(feature = "test-hooks")]
async fn sleep_ms(ms: &std::sync::atomic::AtomicU64) {
    let ms = ms.load(std::sync::atomic::Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(ms)).await;
}

#[cfg(not(feature = "test-hooks"))]
impl AuditState {
    fn intent_limit(&self) -> Duration {
        INTENT_LIMIT
    }

    async fn before_handover(&self) {}

    async fn before_close(&self) {}

    fn skips_finish(&self) -> bool {
        false
    }

    fn loses_the_answer(&self) -> bool {
        false
    }

    fn account_bytes(&self) -> i64 {
        budget::ACCOUNT_BYTES
    }

    fn free_disk_bytes(&self) -> Option<u64> {
        None
    }

    fn batch_limits(&self) -> (i64, i64) {
        (retention::BATCH_ROWS, retention::BATCH_BYTES)
    }

    fn slept_ms(&self) -> i64 {
        0
    }

    fn store_wait(&self) -> Duration {
        anchor::WAIT
    }

    async fn after_listing(&self) {}

    fn read_limit(&self) -> Duration {
        integrity::READ_LIMIT
    }

    fn name_limit(&self) -> usize {
        lodestore_format::audit::anchor::MAX_NAMES
    }

    fn break_limit(&self) -> usize {
        lodestore_format::audit::verify::MAX_BREAKS
    }

    fn kept_limit(&self) -> usize {
        KEPT_LIMIT
    }

    fn held_limit(&self) -> usize {
        stores::MAX_HELD
    }

    fn saw_gone(&self, _: &tokio_util::sync::CancellationToken) {}
}

/// The most bytes of deleted acknowledgements the server keeps.
const KEPT_LIMIT: usize = 4 * 1024 * 1024;

fn clock_ms() -> i64 {
    static START: LazyLock<Instant> = LazyLock::new(Instant::now);
    i64::try_from(START.elapsed().as_millis()).unwrap_or(i64::MAX)
}

impl AuditState {
    /// Milliseconds on a clock that nobody sets. It may stand still while the
    /// machine sleeps, which only makes things happen later: an expired record
    /// stays for good on a machine that sleeps more than an hour every day.
    pub fn monotonic_ms(&self) -> i64 {
        clock_ms().saturating_add(self.slept_ms())
    }

    /// Asks for a check of the log as soon as one can run.
    pub(crate) fn want_check(&self) {
        self.check_wanted.store(true, Ordering::SeqCst);
    }

    fn queue(&self) -> MutexGuard<'_, VecDeque<Pending>> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn keep(&self, pending: Pending) {
        let mut queue = self.queue();
        if queue.len() < PENDING_MAX {
            queue.push_back(pending);
        } else {
            // `close_lost` will close the event as interrupted.
            tracing::error!(
                event = pending.event,
                "too many audit outcomes wait to be written; this one is dropped"
            );
        }
    }

    fn take(&self) -> Option<Pending> {
        self.queue().pop_front()
    }

    fn put_back(&self, pending: Pending) {
        self.queue().push_front(pending);
    }

    /// How many outcomes wait to be written.
    pub fn waiting(&self) -> usize {
        self.queue().len()
    }
}

/// A record to write later: an outcome of `event`, while its latest is still
/// record `expected` so that writing it twice is harmless, or an event of its
/// own if `event` is 0.
struct Pending {
    event: i64,
    expected: i64,
    entry: Entry,
}

impl Pending {
    /// Whether the log now has an answer for it.
    async fn write(&self, state: &AppState) -> bool {
        let (event, entry) = (self.event, self.entry.clone());
        let write = async {
            if event == 0 {
                log::write(state, entry).await.map(Some)
            } else {
                write_outcome(state, event, self.expected, entry).await
            }
        };
        match tokio::time::timeout(OUTCOME_LIMIT, write).await {
            Ok(Ok(_)) => !state.audit.loses_the_answer(),
            Ok(Err(error)) => {
                tracing::error!(%error, event, "writing the outcome to the audit log failed");
                false
            }
            Err(_) => {
                tracing::error!(event, "the audit log did not take the outcome in time");
                false
            }
        }
    }

    async fn write_or_keep(self, state: &AppState) {
        if !self.write(state).await {
            state.audit.keep(self);
        }
    }
}

/// `log::outcome` in a transaction of its own.
async fn write_outcome(
    state: &AppState,
    event: i64,
    expected: i64,
    entry: Entry,
) -> sqlx::Result<Option<i64>> {
    let mut tx = log::begin(state).await?;
    let seq = log::outcome(&mut tx, event, expected, entry).await?;
    tx.commit().await?;
    Ok(seq)
}
