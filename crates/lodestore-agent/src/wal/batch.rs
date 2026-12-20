//! The batcher: files the helper put into the spool leave it as WAL jobs, one
//! batch per cluster at a time. The agent makes the job itself, uploads the
//! batch as a snapshot of `postgres-wal/<sysid>` and lets go of a file only
//! when the server says the snapshot is linked to the job in its catalog.
//! Anything else leaves the files in the spool, and a full spool is what
//! makes PostgreSQL keep its WAL.

use std::collections::HashMap;
use std::fs::File;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use lodestore_format::Error;
use lodestore_format::pg_physical::{MAX_BATCH_BYTES, MAX_BATCH_FILES};
use lodestore_format::source::{Meta, SourceKey};
use lodestore_format::writer::{BackupOptions, BackupProgress, PgWalBatch, WalBatchFile};
use lodestore_proto::agent::v1::{
    JobEventLevel, JobFinished, JobPhaseKind, JobSpec, SourceInstance, SourceSelector,
};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use super::spool::{Inflight, PendingFile, Pin, Spool, now_ms};
use crate::db::recovery::JobState;
use crate::jobs::db_backup::StopFlag;
use crate::jobs::runner::{
    gc_locks_gate, interrupted, job_deadline, open_writer, time_limit, written,
};
use crate::jobs::{JobCtx, JobHub, KIND_WAL, failed, own_shards};

/// Pending bytes at which a batch is made at once.
pub const BATCH_BYTES: u64 = 64 << 20;
/// How long the oldest file may wait before a batch is made of what there is.
pub const BATCH_AGE: Duration = Duration::from_secs(60);
/// The least time between two batches of one cluster (3600 s / 240): under
/// load the batches grow, they do not come more often.
pub const MIN_BATCH_INTERVAL: Duration = Duration::from_secs(15);
/// The first wait after a refusal that is not about how often.
pub const FORGET_BACKOFF: Duration = Duration::from_secs(30);
const BACKOFF_STEPS: u32 = 20;
const TICK: Duration = Duration::from_secs(1);
const WAIT_POLL: Duration = Duration::from_secs(1);
/// Refusals of the server that say "too often", not "not this".
const RATE_CODES: [&str; 2] = ["wal_rate_limited", "wal_too_many_open"];

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum WaitError {
    #[error("the files were not archived before the deadline")]
    Deadline,
    #[error("the job was stopped")]
    Stopped,
}

#[derive(Default)]
struct Stream {
    inflight: Option<Inflight>,
    last_created: Option<Instant>,
    not_before: Option<Instant>,
    backoff: Option<Duration>,
    flush: bool,
}

pub struct WalBatcher {
    hub: Weak<JobHub>,
    spool: Arc<Spool>,
    streams: Mutex<HashMap<u64, Stream>>,
    wake: Notify,
}

struct Timing {
    age: Duration,
    interval: Duration,
    backoff: Duration,
}

impl Timing {
    fn of(hub: &JobHub) -> Timing {
        let hooks = &hub.db().hooks;
        Timing {
            age: hooks.wal_batch_age.unwrap_or(BATCH_AGE),
            interval: hooks.wal_min_interval.unwrap_or(MIN_BATCH_INTERVAL),
            backoff: hooks.wal_backoff.unwrap_or(FORGET_BACKOFF),
        }
    }
}

impl WalBatcher {
    /// Starts the batcher and tells the hub, which hands it the end of every
    /// WAL job. Batches that were on their way when the agent stopped are
    /// picked up again.
    pub fn spawn(
        hub: Arc<JobHub>,
        spool: Arc<Spool>,
        shutdown: CancellationToken,
    ) -> Arc<WalBatcher> {
        let batcher = Arc::new(WalBatcher {
            hub: Arc::downgrade(&hub),
            spool,
            streams: Mutex::new(HashMap::new()),
            wake: Notify::new(),
        });
        batcher.recover(&hub);
        hub.set_wal_batcher(Arc::clone(&batcher));
        tokio::spawn(run(Arc::clone(&batcher), shutdown));
        batcher
    }

    fn streams(&self) -> MutexGuard<'_, HashMap<u64, Stream>> {
        self.streams.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A batch whose job the hub still knows is waiting for its answer; one
    /// whose job is gone has been answered, and what the journal confirms of
    /// it is dropped now (a crash between the journal and the unlink).
    fn recover(&self, hub: &JobHub) {
        for cluster in self.spool.clusters() {
            let sysid = cluster.sysid;
            let records = match self.spool.load_inflight(sysid) {
                Ok(records) => records,
                Err(error) => {
                    tracing::warn!(sysid, %error, "cannot read the batches on their way");
                    continue;
                }
            };
            for record in records {
                if hub.job_state(&record.job_id) != JobState::Gone {
                    self.streams()
                        .entry(sysid)
                        .or_default()
                        .inflight
                        .get_or_insert(record);
                    continue;
                }
                if record.digests.is_some()
                    && let Err(error) = self.spool.reap_committed(sysid, &record.names)
                {
                    tracing::warn!(sysid, %error, "cannot drop the files of an answered batch");
                }
                self.spool.remove_inflight(sysid, &record.job_id);
            }
        }
    }

    /// Asks for a batch of what waits for `sysid` now (the minimum interval
    /// between batches still holds). The base backup uses it so the segments
    /// it needs reach the repository without waiting for the age trigger.
    pub fn flush_now(&self, sysid: u64) {
        self.streams().entry(sysid).or_default().flush = true;
        self.wake.notify_one();
    }

    /// Whether the spool is on the filesystem of the cluster's `pg_wal`.
    pub fn same_fs(&self, sysid: u64) -> Option<bool> {
        self.spool.same_fs(sysid)
    }

    /// The account and data directory the WAL of `sysid` is pinned to.
    pub fn pin(&self, sysid: u64) -> Option<Pin> {
        self.spool.pin(sysid)
    }

    /// The pin of the cluster and the data directory its last file came from.
    pub fn pinned(&self, sysid: u64) -> Option<(Pin, std::path::PathBuf)> {
        self.spool.pinned(sysid)
    }

    /// Waits until each of `names` is in the repository, as the journal
    /// of the spool says.
    pub async fn wait_committed(
        &self,
        sysid: u64,
        names: &[String],
        deadline: Instant,
        stop: &StopFlag,
    ) -> Result<(), WaitError> {
        loop {
            if names.iter().all(|n| self.spool.is_committed(sysid, n)) {
                return Ok(());
            }
            if stop.flag().load(Ordering::Acquire) {
                return Err(WaitError::Stopped);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(WaitError::Deadline);
            }
            tokio::time::sleep(WAIT_POLL.min(deadline - now)).await;
        }
    }

    /// The wait that follows the last refusal that was not about how often;
    /// `None` after a batch went through.
    pub fn backoff(&self, sysid: u64) -> Option<Duration> {
        self.streams().get(&sysid)?.backoff
    }

    fn find(&self, job_id: &str) -> Option<(u64, Inflight)> {
        self.streams().iter().find_map(|(sysid, s)| {
            let record = s.inflight.as_ref().filter(|r| r.job_id == job_id)?;
            Some((*sysid, record.clone()))
        })
    }

    /// The server answered a WAL job with `JobFinishedAck`. The files go
    /// only when the job succeeded and the journal took their digests;
    /// `false` when that failed, so the answer is taken again.
    pub(crate) fn acknowledged(&self, job_id: &str, succeeded: bool) -> bool {
        let Some((sysid, record)) = self.find(job_id) else {
            return true;
        };
        if !succeeded {
            self.forgotten(job_id, "");
            return true;
        }
        let Some(digests) = record.parsed_digests().filter(|d| {
            let mut have: Vec<&String> = d.iter().map(|(n, _)| n).collect();
            have.sort();
            let mut want: Vec<&String> = record.names.iter().collect();
            want.sort();
            have == want
        }) else {
            tracing::warn!(
                sysid,
                job_id,
                "an acknowledged WAL batch has no digests; keeping its files"
            );
            self.forgotten(job_id, "");
            return true;
        };
        if let Err(error) = self.spool.mark_committed(sysid, &digests) {
            tracing::warn!(sysid, job_id, %error, "cannot record an archived WAL batch; keeping its files");
            return false;
        }
        self.spool.remove_inflight(sysid, job_id);
        if let Some(stream) = self.streams().get_mut(&sysid) {
            stream.inflight = None;
            stream.backoff = None;
            stream.not_before = None;
        }
        self.wake.notify_one();
        true
    }

    /// The server (or the job itself) gave the batch up: the files stay, and
    /// the next batch waits. A refusal about how often waits one interval; any
    /// other one doubles the wait from 30 s to 10 min.
    pub(crate) fn forgotten(&self, job_id: &str, reason: &str) {
        let Some((sysid, _)) = self.find(job_id) else {
            return;
        };
        let timing = self.hub.upgrade().map_or_else(
            || Timing {
                age: BATCH_AGE,
                interval: MIN_BATCH_INTERVAL,
                backoff: FORGET_BACKOFF,
            },
            |h| Timing::of(&h),
        );
        let now = Instant::now();
        {
            let mut streams = self.streams();
            if let Some(stream) = streams.get_mut(&sysid) {
                stream.inflight = None;
                if RATE_CODES.contains(&reason) {
                    stream.not_before = Some(now + timing.interval);
                } else {
                    let next = stream
                        .backoff
                        .map_or(timing.backoff, |b| b.saturating_mul(2))
                        .min(timing.backoff.saturating_mul(BACKOFF_STEPS));
                    stream.backoff = Some(next);
                    stream.not_before = Some(now + next);
                }
            }
        }
        self.spool.remove_inflight(sysid, job_id);
        tracing::warn!(
            sysid,
            job_id,
            reason,
            "a WAL batch was not taken; its files stay in the spool"
        );
    }

    async fn tick(self: &Arc<Self>) {
        let Some(hub) = self.hub.upgrade() else {
            return;
        };
        let timing = Timing::of(&hub);
        for cluster in self.spool.clusters() {
            self.consider(&hub, cluster.sysid, &timing).await;
        }
    }

    async fn consider(self: &Arc<Self>, hub: &Arc<JobHub>, sysid: u64, timing: &Timing) {
        let flush = {
            let mut streams = self.streams();
            let stream = streams.entry(sysid).or_default();
            if stream.inflight.is_some() || stream.not_before.is_some_and(|t| Instant::now() < t) {
                return;
            }
            stream.flush
        };
        let spool = Arc::clone(&self.spool);
        let pending = tokio::task::spawn_blocking(move || spool.pending(sysid))
            .await
            .unwrap_or_default();
        if pending.is_empty() {
            self.streams().entry(sysid).or_default().flush = false;
            return;
        }
        let bytes: u64 = pending.iter().map(|p| p.size).sum();
        let oldest = pending.iter().map(|p| p.spooled_ms).min().unwrap_or(0);
        let waited =
            Duration::from_millis(u64::try_from(now_ms().saturating_sub(oldest)).unwrap_or(0));
        if !(flush || bytes >= BATCH_BYTES || waited >= timing.age) {
            return;
        }
        let names = pick(&pending, self.spool.seg_size(sysid).is_some());
        if names.is_empty() {
            return;
        }
        let job_id = uuid::Uuid::now_v7().to_string();
        let record = Inflight {
            job_id: job_id.clone(),
            names: names.clone(),
            digests: None,
        };
        {
            let mut streams = self.streams();
            let stream = streams.entry(sysid).or_default();
            let now = Instant::now();
            if stream.inflight.is_some()
                || stream.not_before.is_some_and(|t| now < t)
                || stream
                    .last_created
                    .is_some_and(|t| now.duration_since(t) < timing.interval)
            {
                return;
            }
            stream.inflight = Some(record.clone());
            stream.last_created = Some(now);
            stream.flush = false;
        }
        let saved = {
            let spool = Arc::clone(&self.spool);
            let record = record.clone();
            tokio::task::spawn_blocking(move || spool.save_inflight(sysid, &record)).await
        }
        .unwrap_or_else(|e| Err(std::io::Error::other(e)));
        if let Err(error) = saved {
            tracing::warn!(sysid, %error, "cannot record a WAL batch; trying again later");
            self.streams().entry(sysid).or_default().inflight = None;
            return;
        }
        let spec = JobSpec {
            instance: Some(SourceInstance {
                key: format!("postgres-wal/{sysid}"),
                vmid: 0,
            }),
            source: Some(SourceSelector {
                r#type: "postgres".into(),
                mode: "physical".into(),
                ..Default::default()
            }),
            gc_locks_required: true,
            ..Default::default()
        };
        let batcher = Arc::clone(self);
        let started = hub.start_created_job(job_id.clone(), KIND_WAL, spec.clone(), move |ctx| {
            run_batch(&ctx, &batcher, sysid, &names, &spec);
        });
        if !started {
            self.streams().entry(sysid).or_default().inflight = None;
            self.spool.remove_inflight(sysid, &job_id);
        }
    }

    /// Notes the digests of the uploaded files before the job reports its
    /// end, so a restart in between still has them. `Err` when the batch was
    /// given up meanwhile.
    fn record_digests(
        &self,
        sysid: u64,
        job_id: &str,
        digests: &[(String, [u8; 32])],
    ) -> Result<(), String> {
        let record = {
            let mut streams = self.streams();
            let record = streams
                .get_mut(&sysid)
                .and_then(|s| s.inflight.as_mut())
                .filter(|r| r.job_id == job_id)
                .ok_or("the batch was given up")?;
            record.digests = Some(
                digests
                    .iter()
                    .map(|(n, h)| (n.clone(), data_encoding::HEXLOWER.encode(h)))
                    .collect(),
            );
            record.clone()
        };
        self.spool
            .save_inflight(sysid, &record)
            .map_err(|e| e.to_string())
    }
}

async fn run(batcher: Arc<WalBatcher>, shutdown: CancellationToken) {
    loop {
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = tokio::time::sleep(TICK) => {}
            () = batcher.wake.notified() => {}
        }
        batcher.tick().await;
    }
}

/// The files of the next batch: in name order, at most the files and bytes
/// one batch may hold. A batch of `.history` and `.backup` files alone cannot
/// be checked without a segment size, so it waits for a segment.
fn pick(pending: &[PendingFile], size_known: bool) -> Vec<String> {
    let mut names = Vec::new();
    let mut bytes = 0u64;
    for file in pending {
        if names.len() >= MAX_BATCH_FILES || bytes.saturating_add(file.size) > MAX_BATCH_BYTES {
            break;
        }
        bytes += file.size;
        names.push(file.name.clone());
    }
    let has_segment = names
        .iter()
        .any(|n| n.len() == 24 || n.ends_with(".partial"));
    if size_known || has_segment {
        names
    } else {
        Vec::new()
    }
}

fn run_batch(
    ctx: &JobCtx,
    batcher: &Arc<WalBatcher>,
    sysid: u64,
    names: &[String],
    spec: &JobSpec,
) {
    ctx.phase(JobPhaseKind::Backup, "");
    ctx.event(
        JobEventLevel::Info,
        "started",
        b"",
        "",
        &format!("archiving {} WAL files of cluster {sysid}", names.len()),
    );
    let finished = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt.block_on(upload(ctx, batcher, sysid, names, spec)),
        Err(e) => failed("backup_failed", &format!("cannot start the backup: {e}")),
    };
    ctx.finish(finished);
}

fn open_files(spool: &Spool, sysid: u64, names: &[String]) -> Result<Vec<WalBatchFile>, String> {
    names
        .iter()
        .map(|name| {
            let file: File = spool
                .open_pending(sysid, name)
                .map_err(|e| format!("{name}: {e}"))?;
            let meta = file.metadata().map_err(|e| format!("{name}: {e}"))?;
            let mtime_ms = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
            Ok(WalBatchFile {
                name: name.clone(),
                file,
                size: meta.len(),
                mtime_ms,
            })
        })
        .collect()
}

/// What the display says of the server: the version the last discovery found.
fn batch_meta(ctx: &JobCtx, sysid: u64) -> Meta {
    let id = sysid.to_string();
    ctx.sources()
        .and_then(|facts| {
            facts
                .databases
                .into_iter()
                .find(|s| s.server_id == id && !s.version.is_empty())
        })
        .map(|s| Meta::from([("server_version".to_string(), s.version)]))
        .unwrap_or_default()
}

fn ended(ctx: &JobCtx, error: &Error) -> JobFinished {
    match error {
        Error::DeadlineExceeded { limit_secs } => {
            let finished = time_limit(*limit_secs);
            ctx.event(
                JobEventLevel::Error,
                &finished.error_code,
                b"",
                "",
                &finished.error_message,
            );
            finished
        }
        _ if matches!(error, Error::Interrupted) || ctx.cancel_flag().load(Ordering::Relaxed) => {
            interrupted(ctx)
        }
        _ => {
            let text = error.to_string();
            ctx.event(JobEventLevel::Error, "backup_failed", b"", "", &text);
            failed("backup_failed", &text)
        }
    }
}

async fn upload(
    ctx: &JobCtx,
    batcher: &Arc<WalBatcher>,
    sysid: u64,
    names: &[String],
    spec: &JobSpec,
) -> JobFinished {
    let deadline = job_deadline(spec);
    let mut writer =
        match open_writer(ctx.paths(), Arc::clone(&ctx.progress_cell().bytes_stored)).await {
            Ok(writer) => writer,
            Err(e) => {
                ctx.event(JobEventLevel::Error, "repository_unavailable", b"", "", &e);
                return failed("repository_unavailable", &e);
            }
        };
    if let Some(refused) = gc_locks_gate(writer.gc_locks_denied(), spec.gc_locks_required) {
        ctx.event(
            JobEventLevel::Error,
            &refused.error_code,
            b"",
            "",
            &refused.error_message,
        );
        return refused;
    }
    let files = match open_files(&batcher.spool, sysid, names) {
        Ok(files) => files,
        Err(e) => {
            ctx.event(JobEventLevel::Error, "wal_file_unreadable", b"", "", &e);
            return failed("wal_file_unreadable", &e);
        }
    };
    let key = match SourceKey::postgres_wal(sysid) {
        Ok(key) => key,
        Err(e) => return failed("backup_failed", &e.to_string()),
    };
    let cell = ctx.progress_cell();
    let progress = |p: &BackupProgress| {
        cell.files_done.store(p.files_done, Ordering::Relaxed);
        cell.bytes_processed
            .store(p.bytes_processed, Ordering::Relaxed);
        cell.bytes_added.store(p.bytes_added, Ordering::Relaxed);
    };
    let result = writer
        .backup_pg_wal_batch(
            PgWalBatch {
                key,
                meta: batch_meta(ctx, sysid),
                files,
                seg_size: batcher.spool.seg_size(sysid),
            },
            BackupOptions {
                agent_id: Some(ctx.agent_id().as_bytes().to_vec()),
                cancel: ctx.cancel_flag(),
                deadline: Some(deadline),
                ..Default::default()
            },
            &progress,
        )
        .await;
    own_shards::record_written(ctx.paths(), &writer);
    let pending = match result {
        Ok(pending) => pending,
        Err(e) => return ended(ctx, &e),
    };
    if let Err(e) = batcher.record_digests(sysid, ctx.job_id(), &pending.digests()) {
        ctx.event(JobEventLevel::Error, "backup_failed", b"", "", &e);
        return failed("backup_failed", &e);
    }
    match pending.commit(&mut writer).await {
        Ok(outcome) => written(ctx, &outcome),
        Err(e) => ended(ctx, &e),
    }
}
