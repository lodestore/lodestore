//! The base backup of a PostgreSQL cluster: one backup session, a walk of
//! PGDATA and every tablespace by the writer of the format, the label from
//! the end of the backup, and a snapshot that is written only once the last
//! WAL segment of the backup and its `.backup` file are in the repository.

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use lodestore_format::Error;
use lodestore_format::pg_physical::backup_file_name;
use lodestore_format::source::{Meta, SourceKey};
use lodestore_format::writer::{BackupOptions, Deadline, PgBaseBackup};
use lodestore_proto::agent::v1::{JobEventLevel, JobFinished, JobSpec};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use super::physical::{
    self, BackupSession, PG_ARCHIVE_NOT_CONFIGURED, PG_BACKUP_ABORTED, PING_EVERY,
};
use crate::db::{Refused, refuse};
use crate::jobs::{JobCtx, StopFlag, db_backup, own_shards, runner};
use crate::wal::batch::WaitError;
use crate::wal::peer;
use crate::wal::spool::Pin;

pub(crate) const WAL_NOT_ARCHIVED: &str = "pg_base_wal_not_archived";
pub(crate) const BASE_INCOMPLETE: &str = "pg_base_incomplete";
pub(crate) const DATA_DIR_UNTRUSTED: &str = "pg_data_dir_untrusted";

/// `archive_timeout` (60 s when it is off or short) for the server to switch
/// to the segment that holds the end of the backup, a minute for the archive
/// command and the spool, and the longest wait of the batcher after refusals.
pub(crate) fn archive_wait(archive_timeout_s: u32) -> Duration {
    Duration::from_secs(u64::from(archive_timeout_s).max(60) + 60 + 600)
}

fn version_text(num: u32) -> String {
    format!("{}.{}", num / 10_000, num % 10_000)
}

fn expected_command(ctx: &JobCtx) -> Result<String, Refused> {
    if let Some(command) = &ctx.db().hooks.pg_archive_command {
        return Ok(command.clone());
    }
    let exe = physical::agent_exe().ok_or_else(|| {
        refuse(
            "pg_agent_path_unsupported",
            "The agent does not know the path of its own binary, so it cannot tell what archive_command should be.",
        )
    })?;
    physical::archive_command_line(exe)
}

/// Keeps the session of the backup alive while the walk runs: the walk does
/// not wait for the database, so a dead session would show only at the stop.
struct KeepAlive {
    end: oneshot::Sender<()>,
    task: JoinHandle<(BackupSession, Result<(), Refused>)>,
}

impl KeepAlive {
    /// Pings every [`PING_EVERY`]; a failed ping raises `abort`, which stops
    /// the walk.
    fn start(mut session: BackupSession, abort: Arc<AtomicBool>) -> KeepAlive {
        let (end, mut ended) = oneshot::channel();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut ended => return (session, Ok(())),
                    () = tokio::time::sleep(PING_EVERY) => {
                        if let Err(refused) = session.ping().await {
                            abort.store(true, Ordering::Release);
                            return (session, Err(refused));
                        }
                    }
                }
            }
        });
        KeepAlive { end, task }
    }

    /// The session back, or why it is gone (and the backup with it).
    async fn finish(self) -> Result<BackupSession, Refused> {
        let _ = self.end.send(());
        match self.task.await {
            Ok((session, Ok(()))) => Ok(session),
            Ok((_, Err(refused))) => Err(refused),
            Err(e) => Err(refuse(
                PG_BACKUP_ABORTED,
                &format!("The task that keeps the backup session alive failed: {e}"),
            )),
        }
    }
}

fn stopped(ctx: &JobCtx, deadline: Deadline) -> Refused {
    Box::new(if deadline.expired() && !ctx.cancelled() {
        runner::time_limit(deadline.limit().as_secs())
    } else {
        runner::interrupted(ctx)
    })
}

fn walk_failed(ctx: &JobCtx, deadline: Deadline, e: Error) -> Refused {
    match e {
        Error::Interrupted => stopped(ctx, deadline),
        e => Box::new(db_backup::write_failed(ctx, e)),
    }
}

/// The data directory PostgreSQL names, made canonical, and the account of
/// the cluster (`uid`, `gid` of its owner): not root, holding `pg_control` of
/// `sysid`, and the directory the WAL of `sysid` is pinned to, if it is.
fn check_data_dir(
    data_directory: &Path,
    sysid: u64,
    pin: Option<(Pin, PathBuf)>,
) -> Result<(PathBuf, u32, u32), Refused> {
    use std::os::unix::fs::MetadataExt;
    let untrusted = |why: &str| {
        refuse(
            DATA_DIR_UNTRUSTED,
            &format!(
                "The data directory PostgreSQL names ({}) {why}, so the agent does not back it up as root.",
                data_directory.display()
            ),
        )
    };
    let canonical = std::fs::canonicalize(data_directory)
        .map_err(|e| untrusted(&format!("cannot be resolved: {e}")))?;
    let st =
        std::fs::metadata(&canonical).map_err(|e| untrusted(&format!("cannot be read: {e}")))?;
    if st.uid() == 0 {
        return Err(untrusted("belongs to root"));
    }
    let found = peer::resolve_dir(&canonical, st.uid())
        .map_err(|e| untrusted(&format!("is not a data directory: {}", e.0)))?;
    if found.sysid != sysid {
        return Err(untrusted(&format!(
            "holds the system identifier {}, not {sysid}",
            found.sysid
        )));
    }
    let here = Pin {
        uid: found.owner_uid,
        dev: found.dev,
        ino: found.ino,
    };
    if pin.is_some_and(|(pin, dir)| {
        let same_path = std::fs::canonicalize(&dir).unwrap_or(dir) == canonical;
        !pin.holds(&here, same_path)
    }) {
        return Err(untrusted(
            "is not the directory or the account that archives the WAL of this cluster",
        ));
    }
    Ok((canonical, st.uid(), st.gid()))
}

fn path_of(bytes: Vec<u8>) -> PathBuf {
    PathBuf::from(OsString::from_vec(bytes))
}

pub(crate) async fn backup(
    ctx: &JobCtx,
    spec: &JobSpec,
    key: &SourceKey,
    deadline: Deadline,
) -> Result<JobFinished, Refused> {
    let server_id = key.as_str().rsplit('/').next().unwrap_or_default();
    let sysid: u64 = server_id.parse().map_err(|_| {
        refuse(
            "source_invalid",
            "the job's instance key has no system identifier",
        )
    })?;
    let wal = ctx.wal().map(Arc::clone).ok_or_else(|| {
        refuse(
            PG_ARCHIVE_NOT_CONFIGURED,
            "The agent has no WAL archive socket (wal.sock), so the WAL a base backup needs cannot reach the repository. Turn on the WAL archive of the agent and let PostgreSQL archive through it.",
        )
    })?;
    let expected = expected_command(ctx)?;
    let (mut session, pre) =
        physical::open_server(ctx.paths(), ctx.db(), server_id, &expected).await?;
    let (data_dir, owner_uid, owner_gid) =
        check_data_dir(&pre.data_directory, sysid, wal.pinned(sysid))?;
    let mut writer = db_backup::open_job_writer(ctx, spec).await?;

    let timeout = session.start_timeout();
    let start = session
        .start(&format!("lodestore {}", ctx.job_id()), timeout)
        .await?;
    let tablespaces: Vec<(u32, PathBuf)> = session
        .tablespaces()
        .await?
        .into_iter()
        .map(|(oid, location)| (oid, path_of(location)))
        .collect();
    let same_fs = wal.same_fs(sysid);
    if same_fs == Some(true) {
        ctx.event(
            JobEventLevel::Warning,
            "pg_spool_same_fs",
            b"",
            "",
            "The WAL spool of the agent is on the filesystem of pg_wal: a full spool can fill the disk PostgreSQL writes its WAL to. Move the spool to another filesystem.",
        );
    }
    let mut meta = Meta::from([
        (
            "server_version".to_string(),
            version_text(pre.server_version_num),
        ),
        ("start_lsn".to_string(), start.to_string()),
        ("log_timezone".to_string(), pre.log_timezone.clone()),
    ]);
    if let Some(same) = same_fs {
        meta.insert("spool_same_fs".to_string(), same.to_string());
    }
    let mut config_files: Vec<PathBuf> = Vec::new();
    for file in &pre.config_files {
        if !file.starts_with(&pre.data_directory) && !config_files.contains(file) {
            config_files.push(file.clone());
        }
    }

    let stop = StopFlag::watch(ctx.cancel_flag(), deadline);
    let alive = KeepAlive::start(session, stop.flag());
    let progress = db_backup::progress_recorder(ctx);
    let walked = writer
        .backup_pg_base(
            PgBaseBackup {
                key: key.clone(),
                meta,
                data_dir,
                tablespaces,
                config_files,
                owner_uid,
                owner_gid,
            },
            BackupOptions {
                tags: spec.tags.clone(),
                agent_id: Some(ctx.agent_id().as_bytes().to_vec()),
                cancel: stop.flag(),
                deadline: Some(deadline),
                ..Default::default()
            },
            &progress,
        )
        .await;
    own_shards::record_written(ctx.paths(), &writer);
    let session = alive.finish().await?;
    let mut pending = match walked {
        Ok(pending) => pending,
        Err(e) => return Err(walk_failed(ctx, deadline, e)),
    };
    if let Some(first) = pending.problems().first() {
        let count = pending.problems().len();
        return Err(refuse(
            BASE_INCOMPLETE,
            &format!(
                "The base backup would be incomplete, so no snapshot was written ({count} problem{} found, the first: {first}). A link or a file that is not regular in the data directory or a tablespace, a file the agent cannot read, or a tablespace or a config file the account of the cluster cannot read, makes a base unusable.",
                if count == 1 { "" } else { "s" }
            ),
        ));
    }

    let ended = session.stop().await?;
    let after = Meta::from([
        ("stop_lsn".to_string(), ended.lsn.to_string()),
        ("timeline".to_string(), ended.tli.to_string()),
    ]);
    pending
        .add_label(&ended.label, &ended.spcmap, after)
        .map_err(|e| {
            refuse(
                BASE_INCOMPLETE,
                &format!("The label PostgreSQL returned for the backup cannot be stored: {e}"),
            )
        })?;

    let names = [
        ended.end_file.clone(),
        backup_file_name(ended.parsed.start_tli, ended.parsed.start_lsn, pre.seg_size),
    ];
    let wait = ctx
        .db()
        .hooks
        .pg_archive_wait
        .unwrap_or_else(|| archive_wait(pre.archive_timeout_s));
    ctx.event(
        JobEventLevel::Info,
        "pg_waiting_for_wal",
        b"",
        "",
        &format!(
            "waiting for {} and {} to reach the repository",
            names[0], names[1]
        ),
    );
    wal.flush_now(sysid);
    match wal
        .wait_committed(sysid, &names, Instant::now() + wait, &stop)
        .await
    {
        Ok(()) => {}
        Err(WaitError::Stopped) => return Err(stopped(ctx, deadline)),
        Err(WaitError::Deadline) => {
            return Err(refuse(
                WAL_NOT_ARCHIVED,
                &format!(
                    "{} and {} did not reach the repository within {} s, so the base backup is not usable and no snapshot was written. Check that PostgreSQL archives through the agent and that the server accepts the WAL batches.",
                    names[0],
                    names[1],
                    wait.as_secs()
                ),
            ));
        }
    }

    let committed = pending.commit(&mut writer).await;
    own_shards::record_written(ctx.paths(), &writer);
    let outcome = committed.map_err(|e| Box::new(db_backup::write_failed(ctx, e)))?;
    Ok(runner::written(ctx, &outcome))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wal::batch::{FORGET_BACKOFF, MIN_BATCH_INTERVAL};

    #[test]
    fn the_wait_for_the_archive_follows_archive_timeout_with_a_floor() {
        assert_eq!(archive_wait(0), Duration::from_secs(60 + 60 + 600));
        assert_eq!(archive_wait(30), Duration::from_secs(60 + 60 + 600));
        assert_eq!(archive_wait(300), Duration::from_secs(300 + 60 + 600));
    }

    #[test]
    fn the_wait_outlasts_the_longest_backoff_and_the_least_batch_interval() {
        assert!(archive_wait(0) > FORGET_BACKOFF * 20 + MIN_BATCH_INTERVAL);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn without_a_wal_archive_the_job_is_refused_and_names_the_socket() {
        use crate::db::DbJobs;
        use crate::db::testing::{local_agent, tempdir};
        let (_tmp, dir) = tempdir();
        let paths = local_agent(&dir).await;
        let (_hub, ctx) = crate::jobs::test_ctx(&paths, DbJobs::system(), "job-1");
        let key = SourceKey::postgres_cluster(7_301_234_567_890_123_456).unwrap();
        let refused = backup(
            &ctx,
            &JobSpec::default(),
            &key,
            Deadline::starting_now(Duration::from_secs(60)),
        )
        .await
        .unwrap_err();
        assert_eq!(refused.error_code, PG_ARCHIVE_NOT_CONFIGURED);
        assert!(refused.error_message.contains("wal.sock"), "{refused:?}");
    }

    #[test]
    fn only_a_data_directory_of_the_cluster_is_backed_up() {
        use std::os::unix::fs::MetadataExt;
        const SYSID: u64 = 7_301_234_567_890_123_456;
        let code = |r: Result<(PathBuf, u32, u32), Refused>| r.map_err(|e| e.error_code);
        assert_eq!(
            code(check_data_dir(Path::new("/"), SYSID, None)),
            Err(DATA_DIR_UNTRUSTED.to_string()),
            "root's own directory"
        );

        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("main");
        std::fs::create_dir_all(data.join("global")).unwrap();
        std::fs::write(data.join("PG_VERSION"), "18\n").unwrap();
        let mut control = SYSID.to_le_bytes().to_vec();
        control.resize(64, 0);
        std::fs::write(data.join("global/pg_control"), &control).unwrap();
        if rustix::process::geteuid().is_root() {
            std::os::unix::fs::chown(&data, Some(65534), Some(65534)).unwrap();
        }
        let st = std::fs::metadata(&data).unwrap();
        let canonical = std::fs::canonicalize(&data).unwrap();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&data, &link).unwrap();
        assert_eq!(
            code(check_data_dir(&link, SYSID, None)),
            Ok((canonical.clone(), st.uid(), st.gid())),
            "through a link, as PostgreSQL may name it"
        );
        assert_eq!(
            code(check_data_dir(&data, SYSID + 1, None)),
            Err(DATA_DIR_UNTRUSTED.to_string()),
            "another cluster"
        );
        let pin = Pin {
            uid: st.uid(),
            dev: st.dev(),
            ino: st.ino(),
        };
        let at = |pin: Pin| Some((pin, canonical.clone()));
        assert_eq!(
            code(check_data_dir(&data, SYSID, at(pin))),
            Ok((canonical.clone(), st.uid(), st.gid()))
        );
        let remounted = Pin {
            dev: st.dev().wrapping_add(1),
            ..pin
        };
        assert_eq!(
            code(check_data_dir(&data, SYSID, at(remounted))),
            Ok((canonical.clone(), st.uid(), st.gid())),
            "a reboot or a remount changes the device number"
        );
        assert_eq!(
            code(check_data_dir(
                &data,
                SYSID,
                Some((remounted, canonical.join("elsewhere")))
            )),
            Err(DATA_DIR_UNTRUSTED.to_string()),
            "a clone made by a filesystem snapshot keeps the inode, but not the device and the path"
        );
        for other in [
            Pin {
                ino: st.ino() + 1,
                ..pin
            },
            Pin {
                uid: st.uid() + 1,
                ..pin
            },
        ] {
            assert_eq!(
                code(check_data_dir(&data, SYSID, at(other))),
                Err(DATA_DIR_UNTRUSTED.to_string()),
                "{other:?}"
            );
        }
    }

    #[test]
    fn the_version_reads_like_server_version() {
        assert_eq!(version_text(160_004), "16.4");
        assert_eq!(version_text(150_012), "15.12");
        assert_eq!(version_text(180_000), "18.0");
    }
}
