//! A store wrapper that bounds what one verification job reads: bytes and
//! metadata requests count against a per-job [`ReadBudget`], and the bytes in
//! flight across jobs are limited by a shared semaphore sized in bytes.
//!
//! The verification path must not hold a buffer from this wrapper while it
//! waits for its next request: a permit lives as long as its buffer, so a job
//! that holds one and waits for another could starve the pool.

use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError};

use super::{BlobError, BlobStore, ListEntry, ObjectMeta};

pub const READ_BUDGET_REACHED: &str = "the verification read budget is reached";

/// What one metadata request costs against the budget, in bytes.
pub const METADATA_COST: u64 = 4096;
/// What each entry a listing returns costs against the budget, in bytes.
pub const LIST_ENTRY_COST: u64 = 256;
/// A read longer than this learns the object's size first, so the pool
/// reservation follows the object and not the (often maximal) range asked for.
pub const STAT_FIRST_ABOVE: u64 = 1 << 20;

/// The bytes a verification job may read. The limit is checked before each
/// request and the cost added after it, so a job ends at most one request
/// past it.
#[derive(Debug)]
pub struct ReadBudget {
    limit: u64,
    used: AtomicU64,
    exceeded: AtomicBool,
}

impl ReadBudget {
    pub fn new(limit: u64) -> Self {
        Self {
            limit,
            used: AtomicU64::new(0),
            exceeded: AtomicBool::new(false),
        }
    }

    pub fn used(&self) -> u64 {
        self.used.load(Ordering::Relaxed)
    }

    pub fn limit(&self) -> u64 {
        self.limit
    }

    /// Whether a request was refused because the limit was reached.
    pub fn exceeded(&self) -> bool {
        self.exceeded.load(Ordering::Relaxed)
    }

    /// Counts bytes the job read outside this wrapper.
    pub fn charge(&self, bytes: u64) {
        let mut seen = self.used.load(Ordering::Relaxed);
        while let Err(now) = self.used.compare_exchange_weak(
            seen,
            seen.saturating_add(bytes),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            seen = now;
        }
    }

    fn gate(&self) -> Result<(), BlobError> {
        if self.used() >= self.limit {
            self.exceeded.store(true, Ordering::Relaxed);
            // Not `Corrupt`: running out of budget says nothing about the data.
            return Err(BlobError::backend(READ_BUDGET_REACHED));
        }
        Ok(())
    }
}

/// A buffer and the pool permits it occupies; the permits go back when the
/// last clone of the `Bytes` is dropped.
struct Held {
    bytes: Bytes,
    _permit: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for Held {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

fn permits(n: u64) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

pub struct Metered<S> {
    inner: S,
    budget: Arc<ReadBudget>,
    pool: Arc<Semaphore>,
    pool_bytes: u64,
    last_stat: Mutex<Option<(String, Option<u64>)>>,
}

impl<S: BlobStore> Metered<S> {
    /// `pool` holds `pool_bytes` permits, one per byte, shared by every job.
    pub fn new(inner: S, budget: Arc<ReadBudget>, pool: Arc<Semaphore>, pool_bytes: u64) -> Self {
        Self {
            inner,
            budget,
            pool,
            pool_bytes,
            last_stat: Mutex::new(None),
        }
    }

    fn remember(&self, key: &str, size: Option<u64>) {
        if let Ok(mut last) = self.last_stat.lock() {
            *last = Some((key.to_owned(), size));
        }
    }

    fn remembered(&self, key: &str) -> Option<Option<u64>> {
        let last = self.last_stat.lock().ok()?;
        match last.as_ref() {
            Some((k, size)) if k == key => Some(*size),
            _ => None,
        }
    }
}

impl<S: BlobStore> BlobStore for Metered<S> {
    async fn put_if_absent(&self, key: &str, data: Bytes) -> Result<(), BlobError> {
        self.inner.put_if_absent(key, data).await
    }

    async fn get(&self, _key: &str) -> Result<Bytes, BlobError> {
        Err(BlobError::backend(
            "an unbounded read is refused during verification",
        ))
    }

    async fn get_range(&self, key: &str, range: Range<u64>) -> Result<Bytes, BlobError> {
        let want = range.end.saturating_sub(range.start);
        self.budget.gate()?;

        let size = match self.remembered(key) {
            Some(size) => size,
            None if want > STAT_FIRST_ABOVE => {
                let meta = self.stat(key).await?.ok_or(BlobError::NotFound)?;
                self.budget.gate()?;
                Some(meta.size)
            }
            None => None,
        };
        let fitted = size.map_or(want, |s| {
            want.min(s.saturating_sub(range.start).saturating_add(1))
        });
        let reserve = fitted.min(self.pool_bytes).min(u64::from(u32::MAX));
        let clamped = reserve < fitted;

        let mut permit = self
            .pool
            .clone()
            .acquire_many_owned(permits(reserve))
            .await
            .map_err(|e| BlobError::backend(e.to_string()))?;
        let bytes = self.inner.get_range(key, range).await?;
        let len = bytes.len() as u64;
        self.budget.charge(len);

        if len <= reserve {
            // `len <= reserve` fits the permit count, so the split cannot fail.
            if let Some(kept) = permit.split(len as usize) {
                permit = kept;
            }
        } else if !clamped {
            let extra = permits(len - reserve);
            match self.pool.clone().try_acquire_many_owned(extra) {
                Ok(more) => permit.merge(more),
                Err(TryAcquireError::NoPermits | TryAcquireError::Closed) => {
                    return Err(BlobError::Backend {
                        message: "the object changed while the verification read it".into(),
                        temporary: true,
                    });
                }
            }
        }
        Ok(Bytes::from_owner(Held {
            bytes,
            _permit: permit,
        }))
    }

    async fn list(&self, prefix: &str) -> Result<Vec<ListEntry>, BlobError> {
        self.budget.gate()?;
        let entries = self.inner.list(prefix).await?;
        let cost = (entries.len() as u64)
            .saturating_mul(LIST_ENTRY_COST)
            .saturating_add(METADATA_COST);
        self.budget.charge(cost);
        Ok(entries)
    }

    async fn ensure_prefixes(&self, prefixes: &[&str]) -> Result<(), BlobError> {
        self.inner.ensure_prefixes(prefixes).await
    }

    async fn object_size(&self, key: &str) -> Result<Option<u64>, BlobError> {
        self.inner.object_size(key).await
    }

    async fn stat(&self, key: &str) -> Result<Option<ObjectMeta>, BlobError> {
        self.budget.gate()?;
        self.budget.charge(METADATA_COST);
        let meta = self.inner.stat(key).await?;
        self.remember(key, meta.as_ref().map(|m| m.size));
        Ok(meta)
    }

    fn publishes_atomically(&self) -> bool {
        self.inner.publishes_atomically()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    use tokio::sync::Barrier;
    use tokio::time::timeout;

    use super::*;
    use crate::check::is_data_error;
    use crate::error::Error;
    use crate::index::MAX_SHARD_SIZE;
    use crate::pack::PACK_MAX_SIZE;

    #[derive(Default)]
    struct Calls {
        gets: AtomicUsize,
        stats: AtomicUsize,
        lists: AtomicUsize,
    }

    #[derive(Clone, Default)]
    struct Mock {
        objects: Arc<HashMap<String, Vec<u8>>>,
        reported: Option<u64>,
        calls: Arc<Calls>,
    }

    impl Mock {
        fn with(objects: &[(&str, usize)]) -> Self {
            let objects = objects
                .iter()
                .map(|(k, n)| ((*k).to_owned(), vec![7u8; *n]))
                .collect();
            Self {
                objects: Arc::new(objects),
                ..Self::default()
            }
        }

        fn gets(&self) -> usize {
            self.calls.gets.load(Ordering::SeqCst)
        }

        fn stats(&self) -> usize {
            self.calls.stats.load(Ordering::SeqCst)
        }

        fn lists(&self) -> usize {
            self.calls.lists.load(Ordering::SeqCst)
        }
    }

    impl BlobStore for Mock {
        async fn put_if_absent(&self, _: &str, _: Bytes) -> Result<(), BlobError> {
            Ok(())
        }

        async fn get(&self, key: &str) -> Result<Bytes, BlobError> {
            self.objects
                .get(key)
                .map(|o| Bytes::copy_from_slice(o))
                .ok_or(BlobError::NotFound)
        }

        async fn get_range(&self, key: &str, range: Range<u64>) -> Result<Bytes, BlobError> {
            self.calls.gets.fetch_add(1, Ordering::SeqCst);
            let o = self.objects.get(key).ok_or(BlobError::NotFound)?;
            let end = (range.end as usize).min(o.len());
            let start = (range.start as usize).min(end);
            Ok(Bytes::copy_from_slice(&o[start..end]))
        }

        async fn list(&self, prefix: &str) -> Result<Vec<ListEntry>, BlobError> {
            self.calls.lists.fetch_add(1, Ordering::SeqCst);
            Ok(self
                .objects
                .iter()
                .filter(|(k, _)| k.starts_with(prefix))
                .map(|(k, o)| ListEntry {
                    key: k.clone(),
                    size: o.len() as u64,
                    modified_ms: None,
                })
                .collect())
        }

        async fn stat(&self, key: &str) -> Result<Option<ObjectMeta>, BlobError> {
            self.calls.stats.fetch_add(1, Ordering::SeqCst);
            Ok(self.objects.get(key).map(|o| ObjectMeta {
                size: self.reported.unwrap_or(o.len() as u64),
                modified_ms: None,
                etag: None,
            }))
        }

        fn publishes_atomically(&self) -> bool {
            true
        }
    }

    const BIG_POOL: u64 = 1 << 30;

    fn metered(mock: &Mock, limit: u64, pool: &Arc<Semaphore>, pool_bytes: u64) -> Metered<Mock> {
        Metered::new(
            mock.clone(),
            Arc::new(ReadBudget::new(limit)),
            pool.clone(),
            pool_bytes,
        )
    }

    fn pool(bytes: u64) -> Arc<Semaphore> {
        Arc::new(Semaphore::new(bytes as usize))
    }

    #[tokio::test]
    async fn budget_stops_the_read_after_it_is_reached() {
        let mock = Mock::with(&[("a", 60)]);
        let m = metered(&mock, 100, &pool(BIG_POOL), BIG_POOL);
        m.get_range("a", 0..60).await.unwrap();
        assert_eq!(m.budget.used(), 60);
        m.get_range("a", 0..60).await.unwrap();
        assert_eq!(m.budget.used(), 120);
        let err = m.get_range("a", 0..60).await.unwrap_err();
        assert!(
            matches!(&err, BlobError::Backend { message, temporary: false } if message == READ_BUDGET_REACHED)
        );
        assert_eq!(mock.gets(), 2);
        assert!(m.budget.exceeded());
    }

    #[tokio::test]
    async fn budget_error_is_not_a_data_error() {
        let mock = Mock::with(&[("a", 60)]);
        let m = metered(&mock, 0, &pool(BIG_POOL), BIG_POOL);
        let err = m.get_range("a", 0..60).await.unwrap_err();
        assert!(!is_data_error(&Error::from(err)));
    }

    #[tokio::test]
    async fn stat_and_list_cost_and_stop_at_the_limit() {
        let objects: Vec<(String, usize)> = (0..10).map(|i| (format!("p/{i}"), 1)).collect();
        let refs: Vec<(&str, usize)> = objects.iter().map(|(k, n)| (k.as_str(), *n)).collect();
        let mock = Mock::with(&refs);
        let m = metered(&mock, BIG_POOL, &pool(BIG_POOL), BIG_POOL);
        m.stat("p/1").await.unwrap();
        assert_eq!(m.budget.used(), METADATA_COST);
        m.list("p/").await.unwrap();
        assert_eq!(m.budget.used(), 2 * METADATA_COST + 10 * LIST_ENTRY_COST);

        let spent = metered(&mock, 1, &pool(BIG_POOL), BIG_POOL);
        spent.stat("p/1").await.unwrap();
        assert!(spent.stat("p/1").await.is_err());
        assert!(spent.list("p/").await.is_err());
        assert_eq!((mock.stats(), mock.lists()), (2, 1));
        assert!(spent.budget.exceeded());
    }

    #[tokio::test]
    async fn charge_counts_reads_outside_the_wrapper() {
        let budget = ReadBudget::new(100);
        budget.charge(7);
        assert_eq!(budget.used(), 7);
        assert_eq!(budget.limit(), 100);
        budget.charge(u64::MAX);
        assert_eq!(budget.used(), u64::MAX);
    }

    #[tokio::test]
    async fn unbounded_get_is_refused_and_the_rest_passes_through() {
        let mock = Mock::with(&[("a", 3)]);
        let m = metered(&mock, 100, &pool(BIG_POOL), BIG_POOL);
        assert!(matches!(m.get("a").await, Err(BlobError::Backend { .. })));
        assert_eq!(m.budget.used(), 0);
        assert!(m.publishes_atomically());
        m.put_if_absent("b", Bytes::new()).await.unwrap();
        m.ensure_prefixes(&["x"]).await.unwrap();
        assert_eq!(m.budget.used(), 0);
    }

    #[tokio::test]
    async fn buffer_holds_its_permits_until_the_last_clone_is_dropped() {
        let mock = Mock::with(&[("a", 600), ("b", 100)]);
        let p = pool(1000);
        let m = metered(&mock, BIG_POOL, &p, 1000);
        let buf = m.get_range("a", 0..600).await.unwrap();
        assert_eq!(p.available_permits(), 400);
        let clone = buf.clone();
        drop(buf);
        assert_eq!(p.available_permits(), 400);
        drop(clone);
        assert_eq!(p.available_permits(), 1000);

        let buf = m.get_range("b", 0..900).await.unwrap();
        assert_eq!(buf.len(), 100);
        assert_eq!(p.available_permits(), 900);
    }

    #[tokio::test]
    async fn request_larger_than_the_pool_does_not_wait_forever() {
        let mock = Mock::with(&[("a", 50)]);
        let p = pool(100);
        let m = metered(&mock, BIG_POOL, &p, 100);
        let buf = timeout(Duration::from_secs(1), m.get_range("a", 0..1_000_000))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(p.available_permits(), 50);
        drop(buf);
        assert_eq!(p.available_permits(), 100);
    }

    #[tokio::test]
    async fn large_read_of_a_small_object_reserves_by_its_size() {
        let mock = Mock::with(&[("shard", 1024)]);
        let p = pool(65 << 20);
        let m = metered(&mock, BIG_POOL, &p, 65 << 20);
        let buf = m.get_range("shard", 0..MAX_SHARD_SIZE + 1).await.unwrap();
        assert_eq!((mock.stats(), mock.gets()), (1, 1));
        assert_eq!(p.available_permits() as u64, (65 << 20) - 1024);
        drop(buf);

        let again = metered(&mock, BIG_POOL, &p, 65 << 20);
        again.stat("shard").await.unwrap();
        again
            .get_range("shard", 0..MAX_SHARD_SIZE + 1)
            .await
            .unwrap();
        assert_eq!(mock.stats(), 2);
    }

    #[tokio::test]
    async fn large_read_of_a_missing_object_is_not_found_without_a_get() {
        let mock = Mock::with(&[]);
        let m = metered(&mock, BIG_POOL, &pool(BIG_POOL), BIG_POOL);
        let err = m
            .get_range("none", 0..MAX_SHARD_SIZE + 1)
            .await
            .unwrap_err();
        assert!(matches!(err, BlobError::NotFound));
        assert_eq!(mock.gets(), 0);
    }

    #[tokio::test]
    async fn object_grown_after_stat_is_retried_and_returns_its_permits() {
        let mut mock = Mock::with(&[("a", 5000)]);
        mock.reported = Some(100);
        let p = pool(200);
        let m = metered(&mock, BIG_POOL, &p, 200);
        let err = m.get_range("a", 0..2 << 20).await.unwrap_err();
        assert!(matches!(
            &err,
            BlobError::Backend {
                temporary: true,
                ..
            }
        ));
        assert!(!is_data_error(&Error::from(err)));
        assert_eq!(p.available_permits(), 200);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn minimal_pool_serves_many_jobs_without_deadlock() {
        let mock = Mock::with(&[("a", 1 << 20), ("b", 1 << 20), ("c", 1 << 20)]);
        let bytes = PACK_MAX_SIZE as u64 + 1;
        let p = pool(bytes);
        let jobs: Vec<_> = (0..8)
            .map(|_| {
                let m = metered(&mock, BIG_POOL, &p, bytes);
                tokio::spawn(async move {
                    for k in ["a", "b", "c"] {
                        m.get_range(k, 0..1 << 20).await.unwrap();
                    }
                })
            })
            .collect();
        timeout(Duration::from_secs(10), async {
            for j in jobs {
                j.await.unwrap();
            }
        })
        .await
        .unwrap();
        assert_eq!(p.available_permits() as u64, bytes);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn small_shards_are_in_flight_together() {
        let mock = Mock::with(&[("shard", 1024)]);
        let p = pool(65 << 20);
        let barrier = Arc::new(Barrier::new(8));
        let jobs: Vec<_> = (0..8)
            .map(|_| {
                let m = metered(&mock, BIG_POOL, &p, 65 << 20);
                let barrier = barrier.clone();
                tokio::spawn(async move {
                    let buf = m.get_range("shard", 0..MAX_SHARD_SIZE + 1).await.unwrap();
                    barrier.wait().await;
                    drop(buf);
                })
            })
            .collect();
        timeout(Duration::from_secs(2), async {
            for j in jobs {
                j.await.unwrap();
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_reader_waits_for_the_pool_and_goes_on_when_it_is_freed() {
        let mock = Mock::with(&[("a", 10), ("b", 5)]);
        let p = pool(10);
        let first = metered(&mock, BIG_POOL, &p, 10);
        let held = first.get_range("a", 0..10).await.unwrap();
        let second = metered(&mock, BIG_POOL, &p, 10);
        let mut waiting = tokio::spawn(async move { second.get_range("b", 0..5).await.unwrap() });
        assert!(
            timeout(Duration::from_millis(200), &mut waiting)
                .await
                .is_err()
        );
        drop(held);
        let got = timeout(Duration::from_secs(2), waiting)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.len(), 5);
    }

    #[tokio::test]
    async fn budgets_of_two_jobs_are_independent() {
        let mock = Mock::with(&[("a", 60)]);
        let p = pool(BIG_POOL);
        let spent = metered(&mock, 10, &p, BIG_POOL);
        let fresh = metered(&mock, 1000, &p, BIG_POOL);
        spent.get_range("a", 0..60).await.unwrap();
        assert!(spent.get_range("a", 0..60).await.is_err());
        assert_eq!(fresh.get_range("a", 0..60).await.unwrap().len(), 60);
        assert!(!fresh.budget.exceeded());
    }
}
