//! Agent side of backup jobs: the hub that talks to the session, the job
//! store on disk and the runner that does the work on a thread of its own.
//! A job lives on disk from before `JobAccepted` until the server confirms
//! its result, so neither a dropped stream nor an agent restart loses it.

use std::collections::{HashMap, VecDeque};
use std::os::unix::net::UnixStream;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use lodestore_proto::agent::v1::agent_message::Body as AgentBody;
use lodestore_proto::agent::v1::restore_spec;
use lodestore_proto::agent::v1::server_message::Body as ServerBody;
use lodestore_proto::agent::v1::{
    AgentMessage, JobAccepted, JobCreated, JobEvent, JobEventLevel, JobEvents, JobFinished,
    JobOutcome, JobPhase, JobPhaseKind, JobProgress, JobRejected, JobReport, JobReportState,
    JobSpec, RestoreSpec, SourceFacts,
};
use tokio::sync::Notify;

use crate::db::DbJobs;
use crate::db::recovery::{self, JobState, Records};
use crate::discovery::Discovery;
use crate::jobs::pg_pitr::record::{PitrRecords, Unfinished};
use crate::shared_channel::SharedChannel;
use crate::socket::StdinHeader;
use crate::{AgentError, NetOptions, Paths};

pub mod ct_backup;
pub mod ct_restore;
pub(crate) mod db_backup;
pub(crate) mod db_restore;
pub(crate) mod distrusted;
pub mod fetch;
pub mod image_plan;
pub(crate) mod own_shards;
pub mod parent_table;
pub mod pg_pitr;
pub mod priority;
pub mod restore;
pub mod runner;
pub(crate) mod store;
pub(crate) mod stream;
pub mod throttle;
pub mod vm_backup;
pub mod vm_restore;

pub use db_backup::StopFlag;
use store::{ACCEPTED, FINISHED, JobRecord, JobStore, RUNNING};

pub const EVENT_CAP: u64 = 5000;
const EVENT_BATCH: usize = 256;
const SPEED_WINDOW: usize = 10;
const ETA_WINDOW: usize = 60;
const SAMPLE_TICK: Duration = Duration::from_secs(1);
const KIND_FILE: &str = "file";
const KIND_STDIN: &str = "stdin";
const KIND_RESTORE: &str = "restore";
pub(crate) const KIND_WAL: &str = "wal";
const MAX_STDIN_JOBS: usize = 2;

fn reports_of(st: &State) -> Vec<JobReport> {
    let mut reports: Vec<JobReport> = st
        .jobs
        .values()
        .map(|e| JobReport {
            job_id: e.record.job_id.clone(),
            state: report_state(&e.record) as i32,
            last_event_seq: e.seq,
            finished: e.finished.clone(),
            created: e.created.clone(),
        })
        .collect();
    reports.sort_by(|a, b| a.job_id.cmp(&b.job_id));
    reports
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Counters the backup writes from its progress callback; the hub's sampler
/// reads them once a tick.
#[derive(Debug, Default)]
pub struct ProgressCell {
    pub files_done: AtomicU64,
    pub bytes_processed: AtomicU64,
    pub bytes_added: AtomicU64,
    pub files_total: AtomicU64,
    pub bytes_total: AtomicU64,
    pub scan_done: AtomicBool,
    pub bytes_downloaded: AtomicU64,
    pub bytes_stored: Arc<AtomicU64>,
    /// The upload limit of the job in bytes per second, 0 without one.
    pub upload_limit: AtomicU64,
}

#[derive(Debug, Default)]
struct JobShared {
    /// A PostgreSQL or MySQL backup or a database restore.
    db: AtomicBool,
    cancel: Arc<AtomicBool>,
    user_cancel: AtomicBool,
    progress: Arc<ProgressCell>,
}

struct Entry {
    record: JobRecord,
    finished: Option<JobFinished>,
    created: Option<JobCreated>,
    shared: Arc<JobShared>,
    seq: u64,
    forget: bool,
    phase: Option<JobPhase>,
    progress: Option<JobProgress>,
}

#[derive(Default)]
struct State {
    jobs: HashMap<String, Entry>,
    out: VecDeque<AgentMessage>,
}

pub struct JobHub {
    paths: Paths,
    agent_id: String,
    store: JobStore,
    state: Mutex<State>,
    notify: Notify,
    stopping: AtomicBool,
    tick: Duration,
    net: Mutex<NetOptions>,
    channel: Arc<SharedChannel>,
    stdin_max_runtime_s: AtomicU64,
    discovery: OnceLock<Discovery>,
    pve: OnceLock<ct_backup::PveJobs>,
    vm_restore: OnceLock<vm_restore::VmRestoreEnv>,
    db: OnceLock<DbJobs>,
    wal: OnceLock<crate::wal::WalHandle>,
    wal_batcher: OnceLock<Arc<crate::wal::batch::WalBatcher>>,
}

/// What a job executor gets: report phases, events and the final result, and
/// poll for cancellation. Cheap to clone and `Send`.
#[derive(Clone)]
pub struct JobCtx {
    hub: Arc<JobHub>,
    job_id: Arc<str>,
    shared: Arc<JobShared>,
}

impl JobCtx {
    pub fn job_id(&self) -> &str {
        &self.job_id
    }

    pub fn paths(&self) -> &Paths {
        &self.hub.paths
    }

    pub fn agent_id(&self) -> &str {
        &self.hub.agent_id
    }

    /// What this host's discovery found last; `None` without discovery or before its first success.
    pub fn sources(&self) -> Option<SourceFacts> {
        self.hub.discovery.get().and_then(Discovery::current)
    }

    pub fn pve(&self) -> Option<&ct_backup::PveJobs> {
        self.hub.pve.get()
    }

    /// The batcher of the WAL archive, once the spool is open.
    pub fn wal(&self) -> Option<&Arc<crate::wal::batch::WalBatcher>> {
        self.hub.wal_batcher.get()
    }

    pub fn vm_restore(&self) -> Option<&vm_restore::VmRestoreEnv> {
        self.hub.vm_restore.get()
    }

    /// Where database servers and clients are; the system's unless set.
    pub fn db(&self) -> &DbJobs {
        self.hub.db()
    }

    pub(crate) fn job_state(&self, id: &str) -> JobState {
        self.hub.job_state(id)
    }

    /// Proxy settings the session was started with, for connections a job
    /// opens itself.
    pub fn channel(&self) -> Arc<SharedChannel> {
        self.hub.channel()
    }

    pub fn net(&self) -> NetOptions {
        self.hub
            .net
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// True once the server asked to cancel this job.
    pub fn cancelled(&self) -> bool {
        self.shared.user_cancel.load(Ordering::Relaxed)
    }

    /// True once the agent itself is stopping.
    pub fn shutting_down(&self) -> bool {
        self.hub.stopping.load(Ordering::Relaxed)
    }

    /// Set by a cancel request and by agent shutdown; this is the flag the
    /// backup watches.
    pub fn cancel_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shared.cancel)
    }

    pub fn progress_cell(&self) -> Arc<ProgressCell> {
        Arc::clone(&self.shared.progress)
    }

    pub fn phase(&self, kind: JobPhaseKind, script: &str) {
        self.hub.set_phase(
            &self.job_id,
            JobPhase {
                job_id: self.job_id.to_string(),
                phase: kind as i32,
                script: script.to_string(),
            },
        );
    }

    pub fn event(
        &self,
        level: JobEventLevel,
        kind: &str,
        path: &[u8],
        script: &str,
        message: &str,
    ) {
        self.hub
            .push_event(&self.job_id, level, kind, path, script, message);
    }

    pub fn finish(&self, finished: JobFinished) {
        self.hub.finish(&self.job_id, finished);
    }
}

pub(crate) fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn message(body: AgentBody) -> AgentMessage {
    AgentMessage { body: Some(body) }
}

fn report_state(record: &JobRecord) -> JobReportState {
    match record.state.as_str() {
        ACCEPTED => JobReportState::Accepted,
        RUNNING => JobReportState::Running,
        _ => JobReportState::Finished,
    }
}

impl JobHub {
    pub fn open(paths: &Paths, agent_id: &str) -> Result<Arc<JobHub>, AgentError> {
        Self::open_with_tick(paths, agent_id, SAMPLE_TICK)
    }

    pub fn open_with_tick(
        paths: &Paths,
        agent_id: &str,
        tick: Duration,
    ) -> Result<Arc<JobHub>, AgentError> {
        Self::open_over(paths, agent_id, tick, &[])
    }

    /// `open` for the start of the agent, told what `stop_unfinished` found.
    pub fn open_after(
        paths: &Paths,
        agent_id: &str,
        left: &[Unfinished],
    ) -> Result<Arc<JobHub>, AgentError> {
        Self::open_over(paths, agent_id, SAMPLE_TICK, left)
    }

    fn open_over(
        paths: &Paths,
        agent_id: &str,
        tick: Duration,
        left: &[Unfinished],
    ) -> Result<Arc<JobHub>, AgentError> {
        let store = JobStore::open(paths.jobs_dir())?;
        let restored = PitrRecords::new(paths);
        let records = Records::new(paths);
        let mut jobs = HashMap::new();
        for mut record in store.load_all() {
            if !valid_id(&record.job_id) {
                continue;
            }
            let seq = store
                .read_events(&record.job_id)
                .last()
                .map_or(0, |e| e.seq)
                .max(record.last_event_seq);
            let mut finished = record.finished().filter(|_| record.state == FINISHED);
            let mut saved = true;
            if finished.is_none() {
                let left = left.iter().find(|u| u.record.job_id == record.job_id);
                let cluster = restored
                    .load(&record.job_id)
                    .or_else(|| left.map(|u| u.record.clone()));
                let found = records.load(&record.job_id);
                let mut interrupted = match (&cluster, &found) {
                    (Some(cluster), _) => {
                        // Without word of its unit a copy is not called stopped.
                        let stopped = left.is_some_and(|u| u.stopped);
                        pg_pitr::finished_for(cluster, stopped, seq)
                    }
                    (None, Some(found)) => recovery::finished_for(found, seq),
                    (None, None) => JobFinished {
                        outcome: JobOutcome::Interrupted as i32,
                        error_code: "agent_restarted".into(),
                        error_message: "the agent stopped while the job was running".into(),
                        finished_at_ms: now_ms(),
                        last_event_seq: seq,
                        ..Default::default()
                    },
                };
                interrupted.job_id = record.job_id.clone();
                record.state = FINISHED.into();
                record.last_event_seq = seq;
                record.set_finished(&interrupted);
                if let Err(e) = store.save(&record) {
                    tracing::warn!(job_id = %record.job_id, error = %e, "cannot store the interrupted job");
                    saved = false;
                }
                // Only a repair that ended lets the record go; without an
                // outcome it stays for the repair loop.
                if let Some(found) = found.filter(|f| f.outcome.is_some() && !f.keep)
                    && let Err(e) = records.remove(&found.job_id)
                {
                    tracing::warn!(job_id = %found.job_id, error = %e, "cannot remove a database restore record");
                }
                finished = Some(interrupted);
            }
            // Also for a job that was stored and not settled.
            if let Some(done) = finished.as_ref().filter(|_| saved) {
                pg_pitr::settle(paths, &record.job_id, done);
            }
            jobs.insert(
                record.job_id.clone(),
                Entry {
                    created: record.created(),
                    finished,
                    record,
                    shared: Arc::default(),
                    seq,
                    forget: false,
                    phase: None,
                    progress: None,
                },
            );
        }
        // A record whose job is gone is settled all the same.
        for found in left {
            if !jobs.contains_key(&found.record.job_id) {
                let done = pg_pitr::finished_for(&found.record, found.stopped, 0);
                pg_pitr::settle(paths, &found.record.job_id, &done);
            }
        }
        Ok(Arc::new(JobHub {
            paths: paths.clone(),
            agent_id: agent_id.to_string(),
            store,
            state: Mutex::new(State {
                jobs,
                out: VecDeque::new(),
            }),
            notify: Notify::new(),
            stopping: AtomicBool::new(false),
            tick,
            net: Mutex::new(NetOptions::default()),
            channel: Arc::new(SharedChannel::new(paths)),
            stdin_max_runtime_s: AtomicU64::new(0),
            discovery: OnceLock::new(),
            pve: OnceLock::new(),
            vm_restore: OnceLock::new(),
            db: OnceLock::new(),
            wal: OnceLock::new(),
            wal_batcher: OnceLock::new(),
        }))
    }

    /// Time limit of jobs taken from the local socket; 0, the start value,
    /// means `DEFAULT_MAX_RUNTIME`. Production leaves it at 0: the cleanup
    /// pause floor knows the policies' limits, not a value set on one agent,
    /// so a longer limit here would let a stream outlive the pause.
    pub fn set_stdin_max_runtime(&self, limit: Duration) {
        self.stdin_max_runtime_s
            .store(limit.as_secs(), Ordering::Relaxed);
    }

    /// The discovery whose latest result jobs check their source against; set once.
    pub fn set_discovery(&self, discovery: Discovery) {
        let _ = self.discovery.set(discovery);
    }

    /// What container jobs need on a Proxmox VE node; set once.
    pub fn set_pve(&self, pve: ct_backup::PveJobs) {
        let _ = self.pve.set(pve);
    }

    pub fn set_vm_restore(&self, env: vm_restore::VmRestoreEnv) {
        let _ = self.vm_restore.set(env);
    }

    /// Where database jobs find servers and clients; set once.
    pub fn set_db(&self, db: DbJobs) {
        let _ = self.db.set(db);
    }

    /// The WAL spool of this agent, once it is open; set once.
    pub fn set_wal(&self, wal: crate::wal::WalHandle) {
        let _ = self.wal.set(wal);
    }

    pub fn wal(&self) -> Option<&crate::wal::WalHandle> {
        self.wal.get()
    }

    /// The batcher that makes the WAL jobs; it is told how they end.
    pub fn set_wal_batcher(&self, batcher: Arc<crate::wal::batch::WalBatcher>) {
        let _ = self.wal_batcher.set(batcher);
    }

    pub(crate) fn db(&self) -> &DbJobs {
        self.db.get_or_init(DbJobs::system)
    }

    pub(crate) fn job_state(&self, id: &str) -> JobState {
        match self.lock().jobs.get(id) {
            Some(e) => match &e.finished {
                None => JobState::Live,
                Some(f) if f.outcome == JobOutcome::Succeeded as i32 => JobState::Succeeded,
                Some(_) => JobState::Finished,
            },
            None => JobState::Gone,
        }
    }

    /// A PostgreSQL or MySQL backup or a database restore is running.
    pub(crate) fn db_job_running(&self) -> bool {
        self.lock()
            .jobs
            .values()
            .any(|e| e.finished.is_none() && e.shared.db.load(Ordering::Relaxed))
    }

    /// The server channel jobs and update downloads share; the session loop keeps it current.
    pub fn channel(&self) -> Arc<SharedChannel> {
        Arc::clone(&self.channel)
    }

    pub fn set_net(&self, net: NetOptions) {
        self.channel.set_net(net.clone());
        *self.net.lock().unwrap_or_else(|e| e.into_inner()) = net;
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn persist(&self, record: &JobRecord) -> bool {
        let saved = self.store.save(record);
        if let Err(e) = &saved {
            tracing::warn!(job_id = %record.job_id, error = %e, "cannot store the job state");
        }
        saved.is_ok()
    }

    pub fn reports(&self) -> Vec<JobReport> {
        reports_of(&self.lock())
    }

    pub fn handle(self: &Arc<Self>, body: ServerBody) {
        match body {
            ServerBody::JobAssign(a) => match a.restore {
                Some(restore) => {
                    self.start_restore_with(a.job_id, restore, restore::run_restore_job);
                }
                None => self.assign(a.job_id, a.spec.unwrap_or_default()),
            },
            ServerBody::JobCancel(c) => self.cancel(&c.job_id),
            ServerBody::JobSync(s) => self.sync(&s.job_id, s.resend_events_from),
            ServerBody::JobFinishedAck(a) => self.drop_job(&a.job_id, false, ""),
            ServerBody::JobForget(f) => self.drop_job(&f.job_id, true, &f.reason),
            _ => {}
        }
    }

    /// Everything to send now: queued messages in order, then the latest
    /// progress of each running job.
    pub fn outbound(&self) -> Vec<AgentMessage> {
        let mut st = self.lock();
        let mut out: Vec<AgentMessage> = Vec::new();
        for msg in st.out.drain(..) {
            if let Some(AgentBody::JobEvents(more)) = &msg.body
                && let Some(AgentMessage {
                    body: Some(AgentBody::JobEvents(last)),
                }) = out.last_mut()
                && last.job_id == more.job_id
                && last.events.len() + more.events.len() <= EVENT_BATCH
            {
                last.events.extend(more.events.iter().cloned());
                continue;
            }
            out.push(msg);
        }
        let mut progress: Vec<JobProgress> = st
            .jobs
            .values_mut()
            .filter_map(|e| e.progress.take())
            .collect();
        progress.sort_by(|a, b| a.job_id.cmp(&b.job_id));
        out.extend(
            progress
                .into_iter()
                .map(|p| message(AgentBody::JobProgress(p))),
        );
        out
    }

    pub async fn changed(&self) {
        self.notify.notified().await;
    }

    /// A new session starts: whatever was queued for the old stream is
    /// dropped, results the server has not confirmed are queued again and the
    /// current phase is restated. The server asks for missing events itself.
    /// Drops everything queued for the previous session and returns the job
    /// reports for the new Hello. Both happen under one lock, so every message
    /// queued afterwards belongs to the new session and no job falls between.
    pub fn session_reset(&self) -> Vec<JobReport> {
        let mut st = self.lock();
        st.out
            .retain(|m| matches!(m.body, Some(AgentBody::JobRejected(_))));
        let mut ids: Vec<String> = st.jobs.keys().cloned().collect();
        ids.sort();
        for id in ids {
            let Some(e) = st.jobs.get_mut(&id) else {
                continue;
            };
            e.progress = None;
            let msg = match (&e.finished, &e.phase) {
                (Some(f), _) => message(AgentBody::JobFinished(f.clone())),
                (None, Some(p)) => message(AgentBody::JobPhase(p.clone())),
                (None, None) => continue,
            };
            st.out.push_back(msg);
        }
        let reports = reports_of(&st);
        drop(st);
        self.notify.notify_one();
        reports
    }

    pub fn shutdown(&self) {
        self.stopping.store(true, Ordering::Relaxed);
        self.db().set_stopping();
        for e in self.lock().jobs.values() {
            if e.finished.is_none() {
                e.shared.cancel.store(true, Ordering::Relaxed);
            }
        }
    }

    /// A backup or restore is running.
    pub fn busy(&self) -> bool {
        self.lock().jobs.values().any(|e| e.finished.is_none())
    }

    /// Waits for the jobs to end for `drain`; while a replacement of a
    /// database holds its critical section, for up to `critical_drain`.
    pub async fn wait_idle(&self, drain: Duration, critical_drain: Duration) {
        let now = tokio::time::Instant::now();
        let (deadline, critical_deadline) = (now + drain, now + critical_drain);
        loop {
            let at = tokio::time::Instant::now();
            let waiting = self.busy() && at < deadline;
            let critical = self.db().critical_active() && at < critical_deadline;
            if !waiting && !critical {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn reject(&self, st: &mut State, job_id: &str, code: &str, text: &str) {
        st.out
            .push_back(message(AgentBody::JobRejected(JobRejected {
                job_id: job_id.to_string(),
                code: code.to_string(),
                message: text.to_string(),
            })));
    }

    /// Registers a job the server assigned: refuses it while another backup or
    /// restore runs, stores its record and queues `JobAccepted`. `None` when
    /// the job was refused or is already known.
    fn accept(
        self: &Arc<Self>,
        job_id: &str,
        kind: &str,
        spec: Option<&JobSpec>,
    ) -> Option<JobCtx> {
        let mut st = self.lock();
        if st.jobs.contains_key(job_id) {
            return None;
        }
        let refusal = if !valid_id(job_id) {
            Some(("invalid_job", "the job id is not valid".to_string()))
        } else if st.jobs.values().any(|e| {
            matches!(e.record.kind.as_str(), KIND_FILE | KIND_RESTORE) && e.finished.is_none()
        }) {
            Some(("busy", "another backup or restore is running".to_string()))
        } else {
            None
        };
        if let Some((code, text)) = refusal {
            self.reject(&mut st, job_id, code, &text);
            drop(st);
            self.notify.notify_one();
            return None;
        }
        let record = JobRecord {
            job_id: job_id.to_string(),
            kind: kind.into(),
            state: ACCEPTED.into(),
            finished: None,
            created: None,
            last_event_seq: 0,
        };
        let stored = match spec {
            Some(spec) => self.store.write_spec(job_id, spec),
            None => Ok(()),
        }
        .and_then(|()| self.store.save(&record));
        if let Err(e) = stored {
            self.store.remove(job_id);
            self.reject(&mut st, job_id, "store_failed", &e.to_string());
            drop(st);
            self.notify.notify_one();
            return None;
        }
        let shared = Arc::new(JobShared::default());
        st.jobs.insert(
            job_id.to_string(),
            Entry {
                record,
                finished: None,
                created: None,
                shared: Arc::clone(&shared),
                seq: 0,
                forget: false,
                phase: None,
                progress: None,
            },
        );
        st.out
            .push_back(message(AgentBody::JobAccepted(JobAccepted {
                job_id: job_id.to_string(),
                started_at_ms: now_ms(),
            })));
        drop(st);
        Some(JobCtx {
            hub: Arc::clone(self),
            job_id: job_id.into(),
            shared,
        })
    }

    fn spawn_task(
        self: &Arc<Self>,
        ctx: JobCtx,
        what: &'static str,
        run: impl FnOnce(JobCtx) + Send + 'static,
    ) {
        let spawned = std::thread::Builder::new()
            .name(format!("job-{}", ctx.job_id()))
            .spawn({
                let hub = Arc::clone(self);
                let ctx = ctx.clone();
                move || hub.run_task(ctx, what, run)
            });
        if let Err(e) = spawned {
            ctx.finish(failed("spawn_failed", &e.to_string()));
        }
        self.notify.notify_one();
    }

    fn assign(self: &Arc<Self>, job_id: String, spec: JobSpec) {
        if let Some(ctx) = self.accept(&job_id, KIND_FILE, Some(&spec)) {
            let db = spec
                .source
                .as_ref()
                .is_some_and(|s| matches!(s.r#type.as_str(), "postgres" | "mysql"));
            ctx.shared.db.store(db, Ordering::Relaxed);
            self.spawn_task(ctx, "backup", move |ctx| runner::run_file_job(ctx, spec));
        }
    }

    /// Starts a restore job with `run` as its executor. The agent passes
    /// `restore::run_restore_job`; tests pass their own. The spec is not kept
    /// on disk: it carries the repository's chunk id key.
    pub fn start_restore_with<R>(self: &Arc<Self>, job_id: String, spec: RestoreSpec, run: R)
    where
        R: FnOnce(JobCtx, RestoreSpec) + Send + 'static,
    {
        if let Some(ctx) = self.accept(&job_id, KIND_RESTORE, None) {
            // Not a point-in-time restore: the flag holds back the repair of
            // dump restores, which it never touches, and it runs for hours.
            let db = matches!(spec.target, Some(restore_spec::Target::Database(_)));
            ctx.shared.db.store(db, Ordering::Relaxed);
            self.spawn_task(ctx, "restore", move |ctx| run(ctx, spec));
        }
    }

    /// Takes a stream from the local socket. Such a job is the agent's own:
    /// it does not wait for the file-job queue and the server learns of it
    /// from `JobCreated`, now or in the next `Hello` if the server is away.
    pub fn submit_stdin(
        self: &Arc<Self>,
        header: StdinHeader,
        caller_uid: u32,
        caller_gid: u32,
        stream: UnixStream,
    ) {
        let st = self.lock();
        let running = st
            .jobs
            .values()
            .filter(|e| e.record.kind == KIND_STDIN && e.finished.is_none())
            .count();
        if running >= MAX_STDIN_JOBS {
            drop(st);
            stream::reply_error(
                &stream,
                "busy",
                &format!("{MAX_STDIN_JOBS} streams are already being written; try again later"),
            );
            return;
        }
        let job_id = uuid::Uuid::now_v7().to_string();
        let spec = JobSpec {
            policy_name: header.policy.clone().unwrap_or_default(),
            stdin_name: header.name,
            max_runtime_s: self.stdin_max_runtime_s.load(Ordering::Relaxed),
            gc_locks_required: true,
            tags: header
                .policy
                .map(|p| vec![format!("policy={p}")])
                .unwrap_or_default(),
            ..Default::default()
        };
        let created = JobCreated {
            job_id: job_id.clone(),
            spec: Some(spec.clone()),
            caller_uid,
            caller_gid,
            created_at_ms: now_ms(),
        };
        let ctx = match self.create_job(st, KIND_STDIN, &created) {
            Ok(ctx) => ctx,
            Err(e) => {
                stream::reply_error(
                    &stream,
                    "backup_failed",
                    &format!("cannot store the job: {e}"),
                );
                return;
            }
        };
        let spawned = std::thread::Builder::new()
            .name(format!("job-{job_id}"))
            .spawn({
                let hub = Arc::clone(self);
                let ctx = ctx.clone();
                move || hub.run_stdin(ctx, stream, spec)
            });
        if let Err(e) = spawned {
            ctx.finish(failed("spawn_failed", &e.to_string()));
        }
        self.notify.notify_one();
    }

    /// Registers a job the agent made itself and queues `JobCreated`; the
    /// server learns of it now or, if it is away, in the next `Hello`.
    fn create_job(
        self: &Arc<Self>,
        mut st: MutexGuard<'_, State>,
        kind: &str,
        created: &JobCreated,
    ) -> Result<JobCtx, AgentError> {
        let job_id = created.job_id.clone();
        let mut record = JobRecord {
            job_id: job_id.clone(),
            kind: kind.into(),
            state: RUNNING.into(),
            finished: None,
            created: None,
            last_event_seq: 0,
        };
        record.set_created(created);
        if let Err(e) = self.store.save(&record) {
            drop(st);
            self.store.remove(&job_id);
            return Err(e);
        }
        let shared = Arc::new(JobShared::default());
        st.jobs.insert(
            job_id.clone(),
            Entry {
                record,
                finished: None,
                created: Some(created.clone()),
                shared: Arc::clone(&shared),
                seq: 0,
                forget: false,
                phase: None,
                progress: None,
            },
        );
        st.out
            .push_back(message(AgentBody::JobCreated(created.clone())));
        drop(st);
        Ok(JobCtx {
            hub: Arc::clone(self),
            job_id: job_id.as_str().into(),
            shared,
        })
    }

    /// Starts a job of `kind` that the agent makes by itself, with `run` as
    /// its executor. Unlike a job the server assigns it does not wait for
    /// the file-job queue and does not count as one: a WAL batch is written
    /// while a base backup runs. `false` when the id is taken or the job
    /// cannot be stored.
    pub(crate) fn start_created_job<R>(
        self: &Arc<Self>,
        job_id: String,
        kind: &'static str,
        spec: JobSpec,
        run: R,
    ) -> bool
    where
        R: FnOnce(JobCtx) + Send + 'static,
    {
        let st = self.lock();
        if !valid_id(&job_id) || st.jobs.contains_key(&job_id) {
            return false;
        }
        let created = JobCreated {
            job_id,
            spec: Some(spec),
            caller_uid: 0,
            caller_gid: 0,
            created_at_ms: now_ms(),
        };
        match self.create_job(st, kind, &created) {
            Ok(ctx) => {
                self.spawn_task(ctx, "WAL batch", run);
                true
            }
            Err(e) => {
                tracing::warn!(job_id = %created.job_id, error = %e, "cannot store the job");
                false
            }
        }
    }

    fn run_stdin(self: Arc<Self>, ctx: JobCtx, stream: UnixStream, spec: JobSpec) {
        let (stop, stopped) = mpsc::channel::<()>();
        let sampler = std::thread::spawn({
            let ctx = ctx.clone();
            let tick = self.tick;
            move || sample_loop(&ctx, &stopped, tick)
        });
        let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
            stream::run_stdin_job(ctx.clone(), stream, spec);
        }));
        drop(stop);
        let _ = sampler.join();
        if result.is_err() {
            ctx.finish(failed("internal_error", "the backup task panicked"));
        }
    }

    fn run_task(self: Arc<Self>, ctx: JobCtx, what: &str, run: impl FnOnce(JobCtx)) {
        self.set_state(ctx.job_id(), RUNNING);
        let (stop, stopped) = mpsc::channel::<()>();
        let sampler = std::thread::spawn({
            let ctx = ctx.clone();
            let tick = self.tick;
            move || sample_loop(&ctx, &stopped, tick)
        });
        let result = std::panic::catch_unwind(AssertUnwindSafe(|| run(ctx.clone())));
        drop(stop);
        let _ = sampler.join();
        if result.is_err() {
            ctx.finish(failed(
                "internal_error",
                &format!("the {what} task panicked"),
            ));
        } else {
            ctx.finish(failed(
                "internal_error",
                &format!("the {what} task ended without a result"),
            ));
        }
    }

    fn set_state(&self, id: &str, state: &str) {
        let mut st = self.lock();
        if let Some(e) = st.jobs.get_mut(id)
            && e.finished.is_none()
        {
            e.record.state = state.into();
            self.persist(&e.record);
        }
    }

    fn cancel(&self, id: &str) {
        if let Some(e) = self.lock().jobs.get(id)
            && e.finished.is_none()
        {
            e.shared.user_cancel.store(true, Ordering::Relaxed);
            e.shared.cancel.store(true, Ordering::Relaxed);
        }
    }

    fn drop_job(&self, id: &str, forget: bool, reason: &str) {
        let wal = {
            let st = self.lock();
            let Some(e) = st.jobs.get(id) else {
                return;
            };
            (e.record.kind == KIND_WAL).then(|| {
                e.finished
                    .as_ref()
                    .map(|f| f.outcome == JobOutcome::Succeeded as i32)
            })
        };
        // The batcher goes first and without the lock: it syncs files. An
        // acknowledged job stays until the batcher has recorded its files.
        if let (Some(finished), Some(batcher)) = (wal, self.wal_batcher.get()) {
            let settled = if forget {
                batcher.forgotten(id, reason);
                true
            } else {
                match finished {
                    Some(succeeded) => batcher.acknowledged(id, succeeded),
                    None => true,
                }
            };
            if !settled {
                return;
            }
        }
        let mut st = self.lock();
        let Some(e) = st.jobs.get_mut(id) else {
            return;
        };
        if let Some(done) = &e.finished {
            // The server names the job again after the next connect.
            if e.record.kind == KIND_RESTORE && !pg_pitr::settle(&self.paths, id, done) {
                return;
            }
            st.jobs.remove(id);
            self.store.remove(id);
        } else if forget {
            e.forget = true;
            e.shared.user_cancel.store(true, Ordering::Relaxed);
            e.shared.cancel.store(true, Ordering::Relaxed);
        }
    }

    fn sync(&self, id: &str, from: u64) {
        let mut st = self.lock();
        if !st.jobs.contains_key(id) {
            return;
        }
        let events: Vec<JobEvent> = self
            .store
            .read_events(id)
            .into_iter()
            .filter(|e| e.seq >= from)
            .collect();
        for batch in events.chunks(EVENT_BATCH) {
            st.out.push_back(message(AgentBody::JobEvents(JobEvents {
                job_id: id.to_string(),
                events: batch.to_vec(),
            })));
        }
        drop(st);
        self.notify.notify_one();
    }

    fn set_phase(&self, id: &str, phase: JobPhase) {
        let mut st = self.lock();
        let Some(e) = st.jobs.get_mut(id) else {
            return;
        };
        e.phase = Some(phase.clone());
        st.out.push_back(message(AgentBody::JobPhase(phase)));
        drop(st);
        self.notify.notify_one();
    }

    fn set_progress(&self, id: &str, progress: JobProgress) {
        let mut st = self.lock();
        if let Some(e) = st.jobs.get_mut(id)
            && e.finished.is_none()
        {
            e.progress = Some(progress);
            drop(st);
            self.notify.notify_one();
        }
    }

    fn push_event(
        &self,
        id: &str,
        level: JobEventLevel,
        kind: &str,
        path: &[u8],
        script: &str,
        text: &str,
    ) {
        let mut st = self.lock();
        let Some(e) = st.jobs.get_mut(id) else {
            return;
        };
        if e.seq >= EVENT_CAP {
            return;
        }
        e.seq += 1;
        let mut event = JobEvent {
            seq: e.seq,
            at_ms: now_ms(),
            level: level as i32,
            kind: kind.to_string(),
            path: String::from_utf8_lossy(path).into_owned(),
            script: script.to_string(),
            message: text.to_string(),
        };
        if e.seq == EVENT_CAP {
            event = JobEvent {
                level: JobEventLevel::Warning as i32,
                kind: "log_limit".into(),
                path: String::new(),
                script: String::new(),
                message: format!("the log reached {EVENT_CAP} lines; later events are not kept"),
                ..event
            };
        }
        if let Err(err) = self.store.append_event(id, &event) {
            tracing::warn!(job_id = id, error = %err, "cannot store a job event");
        }
        st.out.push_back(message(AgentBody::JobEvents(JobEvents {
            job_id: id.to_string(),
            events: vec![event],
        })));
        drop(st);
        self.notify.notify_one();
    }

    fn finish(&self, id: &str, mut finished: JobFinished) {
        let mut st = self.lock();
        let Some(e) = st.jobs.get_mut(id) else {
            return;
        };
        if e.finished.is_some() {
            return;
        }
        finished.job_id = id.to_string();
        finished.last_event_seq = e.seq;
        finished.finished_at_ms = now_ms();
        e.progress = None;
        let restore = e.record.kind == KIND_RESTORE;
        if e.forget {
            // Left as unfinished, the job has the next start stop the copy.
            if !restore || pg_pitr::settle(&self.paths, id, &finished) {
                self.store.remove(id);
            }
            st.jobs.remove(id);
            return;
        }
        e.record.state = FINISHED.into();
        e.record.last_event_seq = e.seq;
        e.record.set_finished(&finished);
        // Before the report leaves: a record goes only once that is stored.
        if self.persist(&e.record) && restore {
            pg_pitr::settle(&self.paths, id, &finished);
        }
        e.finished = Some(finished.clone());
        let last = progress_of(id, &e.shared.progress, 0, 0, None);
        st.out.push_back(message(AgentBody::JobProgress(last)));
        st.out.push_back(message(AgentBody::JobFinished(finished)));
        drop(st);
        self.notify.notify_one();
    }
}

/// A context for a database job of a unit test, on a hub in `paths`.
#[cfg(test)]
pub(crate) fn test_ctx(paths: &Paths, db: DbJobs, job_id: &str) -> (Arc<JobHub>, JobCtx) {
    let hub = JobHub::open_with_tick(paths, "agent-test", Duration::from_millis(10)).unwrap();
    hub.set_db(db);
    let ctx = hub.accept(job_id, KIND_RESTORE, None).unwrap();
    ctx.shared.db.store(true, Ordering::Relaxed);
    (hub, ctx)
}

pub(crate) fn failed(code: &str, text: &str) -> JobFinished {
    JobFinished {
        outcome: JobOutcome::Failed as i32,
        error_code: code.into(),
        error_message: text.into(),
        ..Default::default()
    }
}

fn sample_loop(ctx: &JobCtx, stopped: &mpsc::Receiver<()>, tick: Duration) {
    let cell = ctx.progress_cell();
    let mut ring: VecDeque<(Instant, u64, u64)> = VecDeque::with_capacity(ETA_WINDOW + 1);
    ring.push_back((
        Instant::now(),
        cell.bytes_processed.load(Ordering::Relaxed),
        cell.bytes_stored.load(Ordering::Relaxed),
    ));
    while let Err(RecvTimeoutError::Timeout) = stopped.recv_timeout(tick) {
        let processed = cell.bytes_processed.load(Ordering::Relaxed);
        ring.push_back((
            Instant::now(),
            processed,
            cell.bytes_stored.load(Ordering::Relaxed),
        ));
        if ring.len() > ETA_WINDOW {
            ring.pop_front();
        }
        let last = ring[ring.len() - 1];
        let per_sec = |first: (Instant, u64, u64), pick: fn(&(Instant, u64, u64)) -> u64| {
            let secs = last.0.duration_since(first.0).as_secs_f64();
            if secs > 0.0 {
                (pick(&last).saturating_sub(pick(&first)) as f64 / secs) as u64
            } else {
                0
            }
        };
        let recent = ring[ring.len().saturating_sub(SPEED_WINDOW + 1)];
        let speed = per_sec(recent, |s| s.1);
        let upload_speed = per_sec(recent, |s| s.2);
        // A throttled backup reads a pack, then waits for its upload slot, so
        // the read speed over a few seconds is often zero; the estimate looks
        // at the last minute. Deduplicated data reads far faster than the
        // limit allows new data to go out, so a limited job never estimates
        // above its limit.
        let steady = eta_speed(
            per_sec(ring[0], |s| s.1),
            cell.upload_limit.load(Ordering::Relaxed),
        );
        let scan_done = cell.scan_done.load(Ordering::Relaxed);
        let bytes_total = cell.bytes_total.load(Ordering::Relaxed);
        let eta_s = (scan_done && steady > 0)
            .then(|| bytes_total.saturating_sub(processed).div_ceil(steady));
        ctx.hub.set_progress(
            ctx.job_id(),
            progress_of(ctx.job_id(), &cell, speed, upload_speed, eta_s),
        );
    }
}

/// The read speed the time left is estimated from, capped by the upload
/// limit (0 when there is none or nothing was read).
fn eta_speed(read: u64, limit: u64) -> u64 {
    match (read, limit) {
        (0, limit) => limit,
        (read, 0) => read,
        (read, limit) => read.min(limit),
    }
}

/// A progress sample of the counters as they are now. The hub also sends one
/// when a job finishes, so a job shorter than a tick still reports its totals.
fn progress_of(
    job_id: &str,
    cell: &ProgressCell,
    speed_bps: u64,
    upload_speed_bps: u64,
    eta_s: Option<u64>,
) -> JobProgress {
    JobProgress {
        job_id: job_id.to_string(),
        files_done: cell.files_done.load(Ordering::Relaxed),
        bytes_done: cell.bytes_processed.load(Ordering::Relaxed),
        bytes_uploaded: cell.bytes_added.load(Ordering::Relaxed),
        files_total: cell.files_total.load(Ordering::Relaxed),
        bytes_total: cell.bytes_total.load(Ordering::Relaxed),
        scan_done: cell.scan_done.load(Ordering::Relaxed),
        speed_bps,
        eta_s,
        bytes_downloaded: cell.bytes_downloaded.load(Ordering::Relaxed),
        upload_speed_bps,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;
    use crate::db::recovery::{BoxFuture, Outcome, Record, Repair, repair_loop_with};
    use crate::db::testing::tempdir;

    fn paths_in(dir: &std::path::Path) -> Paths {
        Paths {
            config_dir: dir.join("etc"),
            state_dir: dir.join("var"),
        }
    }

    /// A job the agent started before it stopped.
    fn running_job(paths: &Paths, id: &str) {
        let store = JobStore::open(paths.jobs_dir()).unwrap();
        let record = JobRecord {
            job_id: id.into(),
            kind: KIND_RESTORE.into(),
            state: RUNNING.into(),
            finished: None,
            created: None,
            last_event_seq: 0,
        };
        store.save(&record).unwrap();
    }

    fn report_of(hub: &JobHub, id: &str) -> JobFinished {
        hub.reports()
            .into_iter()
            .find(|r| r.job_id == id)
            .and_then(|r| r.finished)
            .unwrap()
    }

    fn pg_record(id: &str, step: &str) -> Record {
        let mut record = Record::new(id, "postgres", "replace", "7301234567890123456", "shop");
        record.step = step.into();
        record.temp = Some("shop_restoring_2026_12_02".into());
        record
    }

    #[test]
    fn job_hub_reports_record_after_restart() {
        let (_tmp, dir) = tempdir();
        let paths = paths_in(&dir);
        running_job(&paths, "job-a");
        running_job(&paths, "job-b");
        let journal = dir.join("var/db-restore/job-a.sql");
        let mut record = Record::new("job-a", "mysql", "replace", "uuid", "shop");
        record.step = "moving".into();
        record.journal = Some(journal.clone());
        record.before = Some("shop_before_restore_2026_12_02".into());
        record.outcome = Some(Outcome {
            code: "db_replace_incomplete".into(),
            message: "Triggers were put back.".into(),
            replaced: false,
        });
        Records::new(&paths).write(&mut record).unwrap();

        let hub = JobHub::open(&paths, "agent-test").unwrap();
        let a = report_of(&hub, "job-a");
        assert_eq!(a.error_code, "db_replace_incomplete");
        assert_eq!(a.error_message, "Triggers were put back.");
        assert_eq!(a.error_detail["record"], record.path.display().to_string());
        let result = a.restore.unwrap().database.unwrap();
        assert_eq!(result.journal, journal.display().to_string());
        assert_eq!(result.before_name, "shop_before_restore_2026_12_02");
        assert!(
            Records::new(&paths).load("job-a").is_none(),
            "a record with an outcome is removed once reported"
        );

        let b = report_of(&hub, "job-b");
        assert_eq!(b.error_code, "agent_restarted");
        assert!(b.restore.is_none());
    }

    #[test]
    fn an_interrupted_replace_reports_no_renamed_database() {
        for engine in ["mysql", "postgres"] {
            let (_tmp, dir) = tempdir();
            let paths = paths_in(&dir);
            running_job(&paths, "job-a");
            let mut record = Record::new("job-a", engine, "replace", "uuid", "shop");
            record.step = "moving".into();
            record.before = Some("shop_before_restore_2026_12_03_3".into());
            record.outcome = Some(Outcome {
                code: "db_replace_interrupted".into(),
                message: "The repair put the old database back.".into(),
                replaced: false,
            });
            Records::new(&paths).write(&mut record).unwrap();

            let hub = JobHub::open(&paths, "agent-test").unwrap();
            let report = report_of(&hub, "job-a");
            assert_eq!(report.error_code, "db_replace_interrupted");
            let result = report.restore.unwrap().database.unwrap();
            assert_eq!(result.database, "shop", "{engine}");
            assert!(!result.replaced, "{engine}");
            assert_eq!(result.before_name, "", "{engine}");
        }
    }

    #[test]
    fn record_without_outcome_survives_open() {
        let (_tmp, dir) = tempdir();
        let paths = paths_in(&dir);
        running_job(&paths, "job-a");
        let mut record = pg_record("job-a", "closed");
        record.last_error = Some("connection refused".into());
        Records::new(&paths).write(&mut record).unwrap();

        let hub = JobHub::open(&paths, "agent-test").unwrap();
        let a = report_of(&hub, "job-a");
        assert_eq!(a.error_code, "db_replace_incomplete");
        assert_eq!(a.error_detail["pending"], "true");
        assert_eq!(a.error_detail["last_error"], "connection refused");
        assert_eq!(
            a.error_detail["rollback"],
            "ALTER DATABASE \"shop\" WITH ALLOW_CONNECTIONS true;"
        );
        assert!(a.error_message.contains("datallowconn = false"));
        assert!(record.path.exists(), "the record stays for the repair");
        drop(hub);

        let again = JobHub::open(&paths, "agent-test").unwrap();
        assert_eq!(
            report_of(&again, "job-a").error_code,
            "db_replace_incomplete",
            "the job is finished now and is not reported anew"
        );
        assert!(record.path.exists());
    }

    fn after(
        calls: &Arc<AtomicUsize>,
        results: Vec<Option<Repair>>,
    ) -> impl Fn(Record) -> BoxFuture<Repair> + Send + Sync + use<> {
        let calls = Arc::clone(calls);
        let results = Mutex::new(VecDeque::from(results));
        move |_| -> BoxFuture<Repair> {
            calls.fetch_add(1, Ordering::SeqCst);
            let next = results.lock().unwrap().pop_front().flatten();
            Box::pin(async move {
                next.unwrap_or(Repair::Done(Outcome {
                    code: "agent_restarted".into(),
                    message: "repaired".into(),
                    replaced: true,
                }))
            })
        }
    }

    async fn until(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !done() {
            assert!(tokio::time::Instant::now() < deadline, "{what}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn repair_loop_finishes_later() {
        let (_tmp, dir) = tempdir();
        let paths = paths_in(&dir);
        let hub = JobHub::open(&paths, "agent-test").unwrap();
        let records = Records::new(&paths);
        records.write(&mut pg_record("old-1", "closed")).unwrap();
        let mut kept = pg_record("old-2", "closed");
        kept.keep = true;
        records.write(&mut kept).unwrap();

        let calls = Arc::new(AtomicUsize::new(0));
        let pending = || Some(Repair::Pending("connection refused".into()));
        let branch = after(&calls, vec![pending(), pending(), None, None]);
        let stop = tokio_util::sync::CancellationToken::new();
        let looping = tokio::spawn(repair_loop_with(
            paths.clone(),
            Arc::clone(&hub),
            stop.clone(),
            Duration::from_millis(50),
            branch,
        ));
        until("the repair finished", || {
            records.load("old-1").is_none()
                && records.load("old-2").is_some_and(|r| r.outcome.is_some())
        })
        .await;
        assert!(
            calls.load(Ordering::SeqCst) >= 4,
            "two refusals, then both finished"
        );
        assert!(
            records.load("old-2").unwrap().keep,
            "a kept record stays with its outcome"
        );
        stop.cancel();
        looping.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn repair_loop_waits_for_database_jobs_only() {
        let (_tmp, dir) = tempdir();
        let paths = paths_in(&dir);
        let hub = JobHub::open(&paths, "agent-test").unwrap();
        let records = Records::new(&paths);
        records.write(&mut pg_record("old-1", "closed")).unwrap();

        let db_ctx = hub.accept("run-db", KIND_RESTORE, None).unwrap();
        db_ctx.shared.db.store(true, Ordering::Relaxed);
        let calls = Arc::new(AtomicUsize::new(0));
        let stop = tokio_util::sync::CancellationToken::new();
        let looping = tokio::spawn(repair_loop_with(
            paths.clone(),
            Arc::clone(&hub),
            stop.clone(),
            Duration::from_millis(50),
            after(&calls, Vec::new()),
        ));
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 0, "a database job is running");
        assert!(records.load("old-1").is_some());
        db_ctx.finish(failed("test", "over"));

        // A file job does not hold the repair back, but its own record is left alone.
        let file_ctx = hub.accept("run-file", KIND_FILE, None).unwrap();
        records.write(&mut pg_record("run-file", "closed")).unwrap();
        until("the repair ran beside a file job", || {
            records.load("old-1").is_none()
        })
        .await;
        assert!(
            records
                .load("run-file")
                .is_some_and(|r| r.outcome.is_none()),
            "the record of a job that still runs is not repaired"
        );
        file_ctx.finish(failed("test", "over"));
        stop.cancel();
        looping.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn shutdown_waits_for_critical_section() {
        let (_tmp, dir) = tempdir();
        let hub = JobHub::open(&paths_in(&dir), "agent-test").unwrap();
        let started = Instant::now();
        hub.wait_idle(Duration::from_millis(50), Duration::from_secs(2))
            .await;
        assert!(started.elapsed() < Duration::from_millis(500));

        let guard = hub.db().enter_critical().ok().unwrap();
        hub.shutdown();
        let holder = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(guard);
        });
        let started = Instant::now();
        hub.wait_idle(Duration::from_millis(50), Duration::from_secs(2))
            .await;
        assert!(
            started.elapsed() >= Duration::from_millis(280),
            "{:?}",
            started.elapsed()
        );
        assert!(started.elapsed() < Duration::from_secs(2));
        holder.join().unwrap();
        assert!(!hub.db().critical_active());

        // A guard nobody drops ends the wait at the critical limit.
        let _held = hub.db().enter_critical().err();
        let stuck = JobHub::open(&paths_in(&dir), "agent-test-2").unwrap();
        let _forever = stuck.db().enter_critical().ok().unwrap();
        let started = Instant::now();
        stuck
            .wait_idle(Duration::from_millis(50), Duration::from_millis(400))
            .await;
        assert!(started.elapsed() >= Duration::from_millis(380));
        assert!(started.elapsed() < Duration::from_secs(3));
        // Once the agent is stopping, no step crosses the point of no return.
        let refused = hub.db().enter_critical().err().unwrap();
        assert_eq!(refused.error_code, "agent_stopped");
    }

    #[test]
    fn a_wal_job_and_a_file_job_never_block_each_other() {
        let (_tmp, dir) = tempdir();
        let hub = JobHub::open(&paths_in(&dir), "agent-test").unwrap();
        let (release, held) = mpsc::channel::<()>();
        let (file_release, file_held) = mpsc::channel::<()>();

        let file = hub.accept("file-1", KIND_FILE, None).unwrap();
        hub.spawn_task(file, "backup", move |_| {
            let _ = file_held.recv();
        });
        assert!(
            hub.start_created_job("wal-1".into(), KIND_WAL, JobSpec::default(), move |_| {
                let _ = held.recv();
            }),
            "a WAL job starts while a file job is open"
        );
        assert!(
            hub.outbound()
                .iter()
                .all(|m| !matches!(m.body, Some(AgentBody::JobRejected(_)))),
            "no busy"
        );
        assert!(hub.busy());

        file_release.send(()).unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        while hub.job_state("file-1") == JobState::Live {
            assert!(Instant::now() < until, "the file job did not end");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            hub.accept("file-2", KIND_FILE, None).is_some(),
            "an open WAL job is not a reason to refuse a file job"
        );
        assert_eq!(hub.job_state("wal-1"), JobState::Live);
        release.send(()).unwrap();
    }

    #[test]
    fn a_point_in_time_restore_holds_backups_off_but_not_the_wal() {
        let (_tmp, dir) = tempdir();
        let hub = JobHub::open(&paths_in(&dir), "agent-test").unwrap();
        let (release, held) = mpsc::channel::<()>();
        let spec = RestoreSpec {
            target: Some(restore_spec::Target::Postgres(Default::default())),
            ..Default::default()
        };
        hub.start_restore_with("pitr-1".into(), spec, move |_, _| {
            let _ = held.recv();
        });
        assert!(
            !hub.db_job_running(),
            "the repair of dump restores must not wait for it"
        );
        let answer = |id: &str| {
            hub.outbound().into_iter().find_map(|m| match m.body? {
                AgentBody::JobAccepted(a) if a.job_id == id => Some(String::new()),
                AgentBody::JobRejected(r) if r.job_id == id => Some(r.code),
                _ => None,
            })
        };
        hub.assign("file-1".into(), JobSpec::default());
        assert_eq!(answer("file-1").as_deref(), Some("busy"));
        assert!(
            hub.start_created_job("wal-1".into(), KIND_WAL, JobSpec::default(), |_| {}),
            "a WAL job starts during the restore"
        );

        release.send(()).unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        while hub.job_state("pitr-1") == JobState::Live {
            assert!(Instant::now() < until, "the restore did not end");
            std::thread::sleep(Duration::from_millis(10));
        }
        hub.assign("file-1".into(), JobSpec::default());
        assert_eq!(answer("file-1").as_deref(), Some(""));
    }

    #[test]
    fn eta_speed_never_exceeds_the_limit() {
        assert_eq!(eta_speed(500 << 20, 2 << 20), 2 << 20);
        assert_eq!(eta_speed(1 << 20, 2 << 20), 1 << 20);
        assert_eq!(eta_speed(0, 2 << 20), 2 << 20);
        assert_eq!(eta_speed(7, 0), 7);
        assert_eq!(eta_speed(0, 0), 0);
    }
}
