//! A backup of one database: one snapshot of the layout of
//! `lodestore_format::db`, written only after the dump client ended with
//! code 0 and the database was found to be the one the job names.

use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use lodestore_format::Error;
use lodestore_format::db::{DUMP_TOO_LARGE, DbMeta, GUARANTEED_DUMP_BYTES};
use lodestore_format::source::{SourceKey, SourceType};
use lodestore_format::writer::{
    BackupOptions, BackupProgress, DbBackup, Deadline, PendingDb, Writer,
};
use lodestore_proto::agent::v1::{JobEventLevel, JobFinished, JobOutcome, JobSpec};

use super::runner::{
    gc_locks_gate, interrupted, open_writer_with, read_write_keys, record_progress, time_limit,
    written,
};
use super::throttle::Throttled;
use super::{JobCtx, distrusted, failed, own_shards};
use crate::db::recovery::{self, REPAIR_BEFORE_JOB};
use crate::db::{Refused, mysql, pg, refuse};
use lodestore_format::store::Store;

const WATCH_EVERY: Duration = Duration::from_millis(50);

/// What a database dump is made of: the stream of the dump client, the small
/// file next to it and the facts of the snapshot. A client that does not end
/// with code 0 ends the stream with an error, never with its end.
pub(crate) struct DbDump {
    pub key: SourceKey,
    pub meta: DbMeta,
    pub side: Vec<u8>,
    pub dump: Box<dyn Read + Send>,
    /// `(code, text)` of what the snapshot should warn about.
    pub warnings: Vec<(String, String)>,
}

/// Rises when the job is cancelled or its time is up, whichever is first,
/// so the client of the dump is ended in either case.
pub struct StopFlag {
    flag: Arc<AtomicBool>,
    done: Arc<AtomicBool>,
}

impl StopFlag {
    pub fn watch(cancel: Arc<AtomicBool>, deadline: Deadline) -> StopFlag {
        let flag = Arc::new(AtomicBool::new(false));
        let done = Arc::new(AtomicBool::new(false));
        let (raise, finished) = (Arc::clone(&flag), Arc::clone(&done));
        std::thread::spawn(move || {
            while !finished.load(Ordering::Acquire) {
                if cancel.load(Ordering::Relaxed) || deadline.expired() {
                    raise.store(true, Ordering::Release);
                    return;
                }
                std::thread::sleep(WATCH_EVERY);
            }
        });
        StopFlag { flag, done }
    }

    pub fn flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.flag)
    }
}

impl Drop for StopFlag {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
    }
}

struct Guarded<R> {
    inner: R,
    _stop: StopFlag,
}

impl<R: Read> Read for Guarded<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
    }
}

/// `reader`, with `stop` kept alive for as long as it is read.
pub(crate) fn guarded<R: Read + Send + 'static>(reader: R, stop: StopFlag) -> Box<dyn Read + Send> {
    Box::new(Guarded {
        inner: reader,
        _stop: stop,
    })
}

pub(crate) async fn run(ctx: &JobCtx, spec: &JobSpec, deadline: Deadline) -> JobFinished {
    recovery::repair_pending(
        ctx.paths(),
        ctx.db(),
        REPAIR_BEFORE_JOB,
        Some(ctx.job_id()),
        &|id| ctx.job_state(id),
    )
    .await;
    match backup(ctx, spec, deadline).await {
        Ok(finished) => finished,
        Err(refused) => *refused,
    }
}

async fn backup(ctx: &JobCtx, spec: &JobSpec, deadline: Deadline) -> Result<JobFinished, Refused> {
    let invalid = |text: &str| refuse("source_invalid", text);
    let key = spec
        .instance
        .as_ref()
        .ok_or_else(|| invalid("the job names no database instance"))
        .and_then(|i| {
            SourceKey::parse(&i.key).map_err(|_| invalid("the job's instance key is not valid"))
        })?;
    match key.kind() {
        SourceType::Postgres => {
            let prepared = pg::dump::prepare(ctx, &key, deadline).await?;
            let (writer, pending, warnings) =
                write_pending(ctx, spec, deadline, prepared.dump).await?;
            if let Some((step, pause)) = ctx.db().hooks.delay_after
                && step == "dumped"
            {
                tokio::time::sleep(pause).await;
            }
            prepared.check.run().await?;
            Ok(commit_dump(ctx, writer, pending, warnings).await)
        }
        SourceType::PostgresCluster => pg::base::backup(ctx, spec, &key, deadline).await,
        SourceType::Mysql => Ok(mysql::backup(ctx, spec, deadline).await),
        _ => Err(invalid("the job's instance key is not a database key")),
    }
}

/// Opens the repository of the agent for one job: the writer keys, the shards
/// the server distrusts, the upload limit of the job and the check that the
/// agent can see `locks/` when the server needs it to.
pub(crate) async fn open_job_writer(
    ctx: &JobCtx,
    spec: &JobSpec,
) -> Result<Writer<Throttled<Store>>, Refused> {
    let keys = read_write_keys(ctx.paths()).map_err(|e| refuse("repository_unavailable", &e))?;
    distrusted::record_or_warn(ctx.paths(), &spec.distrusted_shards);
    let rate = spec.limits.as_ref().map(|l| l.upload_rate_bps);
    ctx.progress_cell()
        .upload_limit
        .store(rate.unwrap_or(0), Ordering::Relaxed);
    let uploaded = Arc::clone(&ctx.progress_cell().bytes_stored);
    let writer = open_writer_with(ctx.paths(), keys, rate, uploaded)
        .await
        .map_err(|e| refuse("repository_unavailable", &e))?;
    if let Some(refused) = gc_locks_gate(writer.gc_locks_denied(), spec.gc_locks_required) {
        return Err(Box::new(refused));
    }
    Ok(writer)
}

/// What a backup of this job reports of its progress.
pub(crate) fn progress_recorder(ctx: &JobCtx) -> impl Fn(&BackupProgress) + use<> {
    let cell = ctx.progress_cell();
    move |p| record_progress(&cell, p)
}

/// The result of a job whose snapshot could not be written.
pub(crate) fn write_failed(ctx: &JobCtx, e: Error) -> JobFinished {
    super::runner::backup_error(ctx, e)
}

/// Uploads the dump and returns the snapshot not yet written, so the caller
/// can check the database once more before it is.
pub(crate) async fn write_pending(
    ctx: &JobCtx,
    spec: &JobSpec,
    deadline: Deadline,
    dump: DbDump,
) -> Result<(Writer<Throttled<Store>>, PendingDb, Vec<(String, String)>), Refused> {
    let mut writer = open_job_writer(ctx, spec).await?;
    let DbDump {
        key,
        meta,
        side,
        dump: mut stream,
        mut warnings,
    } = dump;
    if meta.db_size > GUARANTEED_DUMP_BYTES {
        warnings.push((
            "db_dump_may_exceed_limit".to_string(),
            format!(
                "The database {} is larger than {} GiB. A dump above the size one snapshot is guaranteed to hold may not fit and then fails with db_dump_too_large; back it up another way if that happens.",
                meta.database,
                GUARANTEED_DUMP_BYTES >> 30
            ),
        ));
    }
    let name = meta.database.clone();
    let cell = ctx.progress_cell();
    let progress = move |p: &BackupProgress| record_progress(&cell, p);
    let result = writer
        .backup_db(
            DbBackup { key, meta, side },
            &mut *stream,
            BackupOptions {
                tags: spec.tags.clone(),
                agent_id: Some(ctx.agent_id().as_bytes().to_vec()),
                cancel: ctx.cancel_flag(),
                deadline: Some(deadline),
                ..Default::default()
            },
            &progress,
        )
        .await;
    own_shards::record_written(ctx.paths(), &writer);
    match result {
        Ok(pending) => Ok((writer, pending, warnings)),
        Err(e) => Err(Box::new(dump_error(ctx, deadline, &name, e))),
    }
}

fn dump_error(ctx: &JobCtx, deadline: Deadline, name: &str, e: Error) -> JobFinished {
    match e {
        Error::Interrupted => interrupted(ctx),
        Error::DeadlineExceeded { limit_secs } => time_limit(limit_secs),
        Error::InvalidInput(text) if text == DUMP_TOO_LARGE => failed(
            "db_dump_too_large",
            &format!(
                "The dump of {name} is larger than one snapshot can hold. No snapshot was written; back this database up another way."
            ),
        ),
        // A client ended by the watcher fails the read before the writer looks.
        _ if ctx.cancel_flag().load(Ordering::Relaxed) => interrupted(ctx),
        _ if deadline.expired() => time_limit(deadline.limit().as_secs()),
        e => failed(
            "db_dump_failed",
            &format!("The dump of {name} did not finish. No snapshot was written: {e}"),
        ),
    }
}

/// Writes the snapshot of an uploaded dump and builds the result of the job.
pub(crate) async fn commit_dump(
    ctx: &JobCtx,
    mut writer: Writer<Throttled<Store>>,
    pending: PendingDb,
    warnings: Vec<(String, String)>,
) -> JobFinished {
    let outcome = match pending.commit(&mut writer).await {
        Ok(outcome) => outcome,
        Err(e) => return super::runner::backup_error(ctx, e),
    };
    let mut finished = written(ctx, &outcome);
    for (code, text) in &warnings {
        ctx.event(JobEventLevel::Warning, code, b"", "", text);
    }
    let extra = u64::try_from(warnings.len()).unwrap_or(u64::MAX);
    finished.warnings_total = finished.warnings_total.saturating_add(extra);
    if extra > 0 && finished.outcome == JobOutcome::Succeeded as i32 {
        finished.outcome = JobOutcome::Warnings as i32;
    }
    finished
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::Cursor;
    use std::time::Instant;

    use lodestore_format::db::{DbEngine, GlobalsMode};
    use lodestore_proto::agent::v1::agent_message::Body as AgentBody;

    use super::*;
    use crate::db::DbJobs;
    use crate::db::process::{ChildReader, Spec};
    use crate::db::testing::{local_agent, tempdir};

    fn meta(db_size: u64) -> DbMeta {
        DbMeta {
            engine: DbEngine::Postgres,
            database: "shop".into(),
            server_version: "16.4".into(),
            port: 0,
            client_tool: "pg_dump".into(),
            client_version: "16.4".into(),
            db_size,
            create: BTreeMap::new(),
            globals: Some(GlobalsMode::Full),
            binlog: None,
            nontx: None,
            owner: None,
            public_privs: None,
            db_extra: Vec::new(),
        }
    }

    fn dump_of(db_size: u64, stream: Box<dyn Read + Send>) -> DbDump {
        DbDump {
            key: SourceKey::postgres(7_301_234_567_890_123_456, 16384).unwrap(),
            meta: meta(db_size),
            side: b"CREATE ROLE app;\n".to_vec(),
            dump: stream,
            warnings: Vec::new(),
        }
    }

    fn long() -> Deadline {
        Deadline::starting_now(Duration::from_secs(600))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn write_pending_warns_over_guaranteed_size() {
        let (_tmp, dir) = tempdir();
        let paths = local_agent(&dir).await;
        let (hub, ctx) = crate::jobs::test_ctx(&paths, DbJobs::system(), "job-1");
        let big = dump_of(
            GUARANTEED_DUMP_BYTES + 1,
            Box::new(Cursor::new(vec![7u8; 4096])),
        );
        let (writer, pending, warnings) = write_pending(&ctx, &JobSpec::default(), long(), big)
            .await
            .ok()
            .unwrap();
        let done = commit_dump(&ctx, writer, pending, warnings).await;
        assert_eq!(done.outcome, JobOutcome::Warnings as i32, "{done:?}");
        assert!(!done.snapshot_id.is_empty());
        assert_eq!(done.warnings_total, 1);
        let kinds: Vec<String> = hub
            .outbound()
            .into_iter()
            .filter_map(|m| match m.body {
                Some(AgentBody::JobEvents(e)) => Some(e.events),
                _ => None,
            })
            .flatten()
            .map(|e| e.kind)
            .collect();
        assert!(
            kinds.contains(&"db_dump_may_exceed_limit".to_string()),
            "{kinds:?}"
        );
        assert!(kinds.contains(&"snapshot_written".to_string()));

        let small = dump_of(1024, Box::new(Cursor::new(vec![7u8; 4096])));
        let (writer, pending, warnings) = write_pending(&ctx, &JobSpec::default(), long(), small)
            .await
            .ok()
            .unwrap();
        let done = commit_dump(&ctx, writer, pending, warnings).await;
        assert_eq!(done.outcome, JobOutcome::Succeeded as i32, "{done:?}");
    }

    /// A client that records its pid and then sleeps.
    fn sleeper(
        dir: &std::path::Path,
        stop: &StopFlag,
    ) -> (Box<dyn Read + Send>, std::path::PathBuf) {
        let pid_file = dir.join("client.pid");
        let spec = Spec {
            program: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                format!("echo $$ > {}; exec sleep 30", pid_file.display()).into(),
            ],
            env: Vec::new(),
            account: None,
        };
        let reader = ChildReader::spawn(&spec, stop.flag(), None).unwrap();
        (Box::new(reader), pid_file)
    }

    fn gone(pid_file: &std::path::Path) -> bool {
        let pid: i32 = std::fs::read_to_string(pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let pid = rustix::process::Pid::from_raw(pid).unwrap();
        let until = Instant::now() + Duration::from_secs(3);
        while Instant::now() < until {
            if rustix::process::test_kill_process(pid).is_err() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn write_pending_cancel_and_deadline() {
        let (_tmp, dir) = tempdir();
        let paths = local_agent(&dir).await;
        let (_hub, ctx) = crate::jobs::test_ctx(&paths, DbJobs::system(), "job-1");

        let deadline = long();
        let stop = StopFlag::watch(ctx.cancel_flag(), deadline);
        let (stream, pid_file) = sleeper(&dir, &stop);
        let cancel = ctx.cancel_flag();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            cancel.store(true, Ordering::Relaxed);
        });
        let started = Instant::now();
        let refused = write_pending(
            &ctx,
            &JobSpec::default(),
            deadline,
            dump_of(1, guarded(stream, stop)),
        )
        .await
        .err()
        .unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(
            refused.outcome,
            JobOutcome::Interrupted as i32,
            "{refused:?}"
        );
        assert!(
            gone(&pid_file),
            "the client of a cancelled dump keeps running"
        );

        let (_hub, ctx) = crate::jobs::test_ctx(&paths, DbJobs::system(), "job-2");
        let deadline = Deadline::starting_now(Duration::from_millis(400));
        let stop = StopFlag::watch(ctx.cancel_flag(), deadline);
        let (stream, pid_file) = sleeper(&dir, &stop);
        let started = Instant::now();
        let refused = write_pending(
            &ctx,
            &JobSpec::default(),
            deadline,
            dump_of(1, guarded(stream, stop)),
        )
        .await
        .err()
        .unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(refused.error_code, "time_limit", "{refused:?}");
        assert!(gone(&pid_file), "the client of a late dump keeps running");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_failing_client_leaves_no_snapshot() {
        let (_tmp, dir) = tempdir();
        let paths = local_agent(&dir).await;
        let (_hub, ctx) = crate::jobs::test_ctx(&paths, DbJobs::system(), "job-1");
        let deadline = long();
        let stop = StopFlag::watch(ctx.cancel_flag(), deadline);
        let spec = Spec {
            program: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                "echo partial; echo 'pg_dump: error: boom' >&2; exit 3".into(),
            ],
            env: Vec::new(),
            account: None,
        };
        let reader = ChildReader::spawn(&spec, stop.flag(), None).unwrap();
        let refused = write_pending(
            &ctx,
            &JobSpec::default(),
            deadline,
            dump_of(1, guarded(reader, stop)),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(refused.error_code, "db_dump_failed", "{refused:?}");
        assert!(refused.error_message.contains("boom"), "{refused:?}");
        assert!(!refused.error_message.contains("/bin/sh"));
        assert!(
            !paths.state_dir.join("db-restore").exists(),
            "a backup writes no restore record"
        );
    }
}
