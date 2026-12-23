//! What the agent keeps about a restored cluster it has not reported on:
//! written before `postgres` starts, so that an agent that died in between
//! finds the copy, and stops it unless it had proved its target.

use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use lodestore_proto::agent::v1::{JobOutcome, PgPitrState};
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;

use super::launch::{Cluster, Systemd, plain_path, unit_name};
use crate::Paths;
use crate::db::recovery::{MAX_RECORD_BYTES, MAX_RECORDS};
use crate::identity::{ensure_dir, sync_dir, write_atomic};
use crate::jobs::store::{FINISHED, JobStore};
use crate::jobs::valid_id;

pub const RECORD_VERSION: u32 = 1;

/// Local state of the agent, not part of the repository format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PitrRecord {
    pub v: u32,
    pub job_id: String,
    pub unit: String,
    pub dir: PathBuf,
    pub port: u16,
    /// Set before the job is reported as done: such a copy is the user's.
    pub proved: Option<Proved>,
    /// The job is reported and the copy still has to be stopped.
    pub reported: bool,
}

/// What a copy had proved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proved {
    pub reached_lsn: String,
    pub reached_time: String,
    pub timeline: u32,
    /// The `PgPitrState` it was proved in.
    pub state: i32,
}

impl PitrRecord {
    pub(super) fn cluster(&self, systemd: &Systemd) -> Cluster {
        Cluster {
            unit: self.unit.clone(),
            dir: self.dir.clone(),
            systemd: systemd.clone(),
        }
    }

    /// What is known of a copy without its record: the unit, from the id of
    /// the job. The folder is empty and the port 0.
    pub(super) fn of_unit(job_id: &str) -> Option<PitrRecord> {
        Some(PitrRecord {
            v: RECORD_VERSION,
            job_id: job_id.to_string(),
            unit: unit_name(job_id)?,
            dir: PathBuf::new(),
            port: 0,
            proved: None,
            reported: false,
        })
    }

    /// Whether `systemctl` may be told anything on the word of this record.
    fn valid(&self) -> bool {
        self.v == RECORD_VERSION
            && unit_name(&self.job_id).as_deref() == Some(self.unit.as_str())
            && (self.dir.as_os_str().is_empty() || plain_path(&self.dir))
    }
}

/// Why there is no record of a job.
#[derive(Debug, thiserror::Error)]
pub(super) enum Unusable {
    #[error("there is none")]
    Missing,
    /// Reading it again gives nothing else.
    #[error("{0}")]
    Damaged(String),
    #[error("cannot be read now: {0}")]
    Unreadable(#[from] io::Error),
}

pub struct PitrRecords {
    dir: PathBuf,
}

impl PitrRecords {
    pub fn new(paths: &Paths) -> PitrRecords {
        PitrRecords {
            dir: paths.pitr_dir(),
        }
    }

    /// Stores the record: 0600, in a 0700 directory, file and directory
    /// synced.
    pub fn write(&self, record: &PitrRecord) -> io::Result<()> {
        if !record.valid() {
            return Err(io::Error::other("the restore record is not valid"));
        }
        ensure_dir(&self.dir)?;
        let path = self.path_of(&record.job_id);
        if !path.exists() && self.ids().len() >= MAX_RECORDS {
            return Err(io::Error::other(
                "too many unfinished point-in-time restores are recorded on this host",
            ));
        }
        let bytes = serde_json::to_vec(record).map_err(io::Error::other)?;
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(io::Error::other("the restore record is too large"));
        }
        write_atomic(&path, &bytes, 0o600)
    }

    pub fn remove(&self, job_id: &str) -> io::Result<()> {
        if !valid_id(job_id) {
            return Ok(());
        }
        match std::fs::remove_file(self.path_of(job_id)) {
            Ok(()) => sync_dir(&self.dir),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// `None` for a job without a record and for a file that is not a record
    /// of this job; the next start of the agent deals with such a file.
    pub fn load(&self, job_id: &str) -> Option<PitrRecord> {
        self.look(job_id).ok()
    }

    pub(super) fn look(&self, job_id: &str) -> Result<PitrRecord, Unusable> {
        if !valid_id(job_id) {
            return Err(Unusable::Missing);
        }
        let path = self.path_of(job_id);
        let found = read(&path).and_then(|record| {
            if record.job_id == job_id {
                Ok(record)
            } else {
                Err(Unusable::Damaged("it names another job".into()))
            }
        });
        if let Err(e @ (Unusable::Damaged(_) | Unusable::Unreadable(_))) = &found {
            tracing::warn!(path = %path.display(), error = %e, "a restore record cannot be used");
        }
        found
    }

    /// Whether the copy of `job_id` is to be stopped although nothing says
    /// whether it had proved its target: its record cannot be used, or holds
    /// no proof, which a full disk may have kept out of it.
    ///
    /// The job decides. Without an outcome nobody was told of a finished copy,
    /// and it is stopped, which keeps its files. After a success, or once the
    /// server has confirmed the outcome and the job is gone, it may be in use:
    /// it is left alone, and the log names its unit.
    fn to_stop(&self, jobs: &JobStore, job_id: &str) -> bool {
        let job = jobs.load_all().into_iter().find(|j| j.job_id == job_id);
        // A job that is there and cannot be read is not gone.
        let to_stop = job.map_or(jobs.has(job_id), |job| {
            let done = job.finished().filter(|_| job.state == FINISHED);
            done.is_none_or(|done| {
                let pitr = done.restore.as_ref().and_then(|r| r.pitr.as_ref());
                done.outcome != JobOutcome::Succeeded as i32
                    && pitr.is_none_or(|r| r.state() == PgPitrState::Running)
            })
        });
        if let Some(unit) = unit_name(job_id).filter(|_| !to_stop) {
            tracing::warn!(
                unit,
                "a restored cluster without a record of its proof is left alone, since its job \
                 has ended; if it still runs and is not needed, stop its unit"
            );
        }
        to_stop
    }

    /// A whole record as the start of the agent takes it, `None` when its copy
    /// is to be left alone.
    fn unless_done(&self, jobs: Option<&JobStore>, record: PitrRecord) -> Option<PitrRecord> {
        let id = &record.job_id;
        if record.proved.is_some()
            || record.reported
            || jobs.is_none_or(|jobs| self.to_stop(jobs, id))
        {
            return Some(record);
        }
        if let Err(e) = self.remove(id) {
            tracing::warn!(job_id = id, error = %e, "cannot remove a restore record");
        }
        None
    }

    /// What stands for the record of `job_id` that cannot be used, `None` when
    /// its copy is to be left alone.
    fn stand_in(&self, jobs: &JobStore, job_id: &str, why: &Unusable) -> Option<PitrRecord> {
        let to_stop = self.to_stop(jobs, job_id);
        let record = PitrRecord::of_unit(job_id).filter(|_| to_stop);
        if let Unusable::Damaged(_) = why {
            let path = self.path_of(job_id);
            let mut aside = path.clone().into_os_string();
            aside.push(".corrupt");
            let replaced = std::fs::rename(&path, &aside)
                .and_then(|()| record.as_ref().map_or(Ok(()), |record| self.write(record)));
            if let Err(e) = replaced {
                tracing::warn!(path = %path.display(), error = %e, "cannot replace a restore record");
            }
        }
        record
    }

    pub fn load_all(&self) -> Vec<PitrRecord> {
        self.ids()
            .iter()
            .take(MAX_RECORDS)
            .filter_map(|id| self.load(id))
            .collect()
    }

    fn path_of(&self, job_id: &str) -> PathBuf {
        self.dir.join(format!("{job_id}.json"))
    }

    fn ids(&self) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut ids: Vec<String> = entries
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let name = entry.file_name().into_string().ok()?;
                let id = name.strip_suffix(".json")?;
                valid_id(id).then(|| id.to_string())
            })
            .collect();
        ids.sort();
        ids
    }
}

/// Never through a link and never waiting on a FIFO.
fn read(path: &Path) -> Result<PitrRecord, Unusable> {
    let damaged = |why: &str| Unusable::Damaged(why.to_string());
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ENOENT) => Unusable::Missing,
            Some(libc::ELOOP) => damaged("it is a link"),
            _ => Unusable::Unreadable(e),
        })?;
    if !file.metadata()?.is_file() {
        return Err(damaged("it is not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_RECORD_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(damaged("it is too large"));
    }
    let record: PitrRecord = serde_json::from_slice(&bytes).map_err(|e| damaged(&e.to_string()))?;
    if !record.valid() {
        return Err(damaged("it is not valid"));
    }
    Ok(record)
}

/// How long the start of the agent gives one record; all run at once.
const START_WITHIN: Duration = Duration::from_secs(60);

/// A record found at start and whether systemd says its unit has ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unfinished {
    pub record: PitrRecord,
    pub stopped: bool,
}

/// Stops the cluster of every record that had proved nothing, for the start of
/// the agent; a proved copy is only asked about. For a record without a proof
/// its job decides, see [`PitrRecords::to_stop`]. The records stay until the
/// caller has reported them; one whose cluster could not be stopped says so,
/// and trying again is up to the caller.
pub async fn stop_unfinished(paths: &Paths) -> Vec<Unfinished> {
    stop_each(paths, &Systemd::default()).await
}

async fn stop_each(paths: &Paths, systemd: &Systemd) -> Vec<Unfinished> {
    let mut passes = JoinSet::new();
    let records = PitrRecords::new(paths);
    // Without the jobs the agent does not start.
    let jobs = JobStore::open(paths.jobs_dir()).ok();
    for id in records.ids().iter().take(MAX_RECORDS) {
        let record = match records.look(id) {
            Ok(record) => records.unless_done(jobs.as_ref(), record),
            Err(Unusable::Missing) => None,
            Err(why) => jobs
                .as_ref()
                .and_then(|jobs| records.stand_in(jobs, id, &why)),
        };
        let Some(record) = record else {
            continue;
        };
        let cluster = record.cluster(systemd);
        passes.spawn(async move {
            let pass = async {
                if record.proved.is_some() {
                    return cluster.running().await == Some(false);
                }
                let stopped = cluster.stop().await;
                match &stopped {
                    Ok(()) => tracing::warn!(
                        unit = record.unit,
                        "stopped a restored cluster that had not proved its target; its files stay"
                    ),
                    Err(e) => {
                        tracing::warn!(error = %e, unit = record.unit, "cannot stop a restored cluster left behind");
                    }
                }
                stopped.is_ok()
            };
            let stopped = tokio::time::timeout(START_WITHIN, pass)
                .await
                .unwrap_or(false);
            Unfinished { record, stopped }
        });
    }
    let mut found = passes.join_all().await;
    found.sort_by(|a, b| a.record.job_id.cmp(&b.record.job_id));
    found
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::Path;

    use lodestore_proto::agent::v1::{JobFinished, PgPitrResult, RestoreStats};

    use super::*;
    use crate::jobs::JobHub;
    use crate::jobs::store::{JobRecord, RUNNING};

    fn paths(root: &Path) -> Paths {
        Paths {
            config_dir: root.join("etc"),
            state_dir: root.join("state"),
        }
    }

    fn record(n: u64) -> PitrRecord {
        PitrRecord {
            v: RECORD_VERSION,
            job_id: format!("0190f0c2-1111-7abc-8def-{n:012x}"),
            unit: format!("lodestore-pitr-{n:012x}"),
            dir: format!("/var/lib/lodestore-pitr/{n:012x}").into(),
            port: 5499,
            proved: None,
            reported: false,
        }
    }

    /// A `systemctl` that notes its arguments and always reports `state`.
    fn fake_systemctl(root: &Path, state: &str) -> Systemd {
        let ctl = root.join("systemctl");
        let script = format!(
            "#!/bin/sh\necho \"$@\" >> '{}'\n[ \"$1\" != show ] || echo ActiveState={state}\n",
            root.join("calls").display()
        );
        std::fs::write(&ctl, script).unwrap();
        std::fs::set_permissions(&ctl, std::fs::Permissions::from_mode(0o755)).unwrap();
        Systemd {
            ctl,
            ..Systemd::default()
        }
    }

    #[test]
    fn a_record_is_private_and_read_back() {
        let root = tempfile::tempdir().unwrap();
        let records = PitrRecords::new(&paths(root.path()));
        assert_eq!(records.load_all(), []);
        records.write(&record(1)).unwrap();
        let dir = paths(root.path()).pitr_dir();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join(format!("{}.json", record(1).job_id))), 0o600);
        let again = PitrRecords::new(&paths(root.path()));
        assert_eq!(again.load(&record(1).job_id), Some(record(1)));
        assert_eq!(again.load_all(), [record(1)]);
        again.remove(&record(1).job_id).unwrap();
        again.remove(&record(1).job_id).unwrap();
        assert_eq!(again.load_all(), []);
    }

    #[test]
    fn what_a_record_may_name_is_checked() {
        let root = tempfile::tempdir().unwrap();
        let records = PitrRecords::new(&paths(root.path()));
        for bad in [
            PitrRecord {
                unit: "sshd".into(),
                ..record(1)
            },
            PitrRecord {
                unit: record(2).unit,
                ..record(1)
            },
            PitrRecord {
                dir: "relative".into(),
                ..record(1)
            },
            PitrRecord {
                dir: "/var/lib/x/../../etc".into(),
                ..record(1)
            },
            PitrRecord {
                job_id: "../../0123456789ab".into(),
                ..record(1)
            },
            PitrRecord { v: 2, ..record(1) },
        ] {
            records.write(&bad).unwrap_err();
        }
    }

    fn job(n: u64, finished: Option<JobFinished>) -> JobRecord {
        let mut job = JobRecord {
            job_id: record(n).job_id,
            kind: "restore".into(),
            state: RUNNING.into(),
            finished: None,
            created: None,
            last_event_seq: 0,
        };
        if let Some(finished) = finished {
            job.state = FINISHED.into();
            job.set_finished(&finished);
        }
        job
    }

    fn ended(outcome: JobOutcome, state: PgPitrState) -> Option<JobFinished> {
        Some(JobFinished {
            outcome: outcome as i32,
            restore: Some(RestoreStats {
                pitr: Some(PgPitrResult {
                    state: state as i32,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        })
    }

    fn calls(root: &Path) -> String {
        std::fs::read_to_string(root.join("calls")).unwrap_or_default()
    }

    /// Six files that are no record of the jobs 1 to 6 they are named for;
    /// what they say must reach no `systemctl`.
    fn damage(paths: &Paths) {
        let records = PitrRecords::new(paths);
        records.write(&record(9)).unwrap();
        let file = |n: u64| records.path_of(&record(n).job_id);
        let json = |r: &PitrRecord| serde_json::to_vec(r).unwrap();
        std::fs::write(file(1), "{").unwrap();
        std::fs::write(file(2), vec![b' '; 70_000]).unwrap();
        // Named for another job.
        std::fs::write(file(3), json(&record(9))).unwrap();
        let foreign = PitrRecord {
            unit: "sshd".into(),
            ..record(4)
        };
        std::fs::write(file(4), json(&foreign)).unwrap();
        symlink(file(9), file(5)).unwrap();
        std::fs::create_dir(file(6)).unwrap();
    }

    #[tokio::test]
    async fn a_damaged_record_of_an_unfinished_job_stops_the_unit_of_its_name() {
        let root = tempfile::tempdir().unwrap();
        let paths = paths(root.path());
        let records = PitrRecords::new(&paths);
        damage(&paths);
        let jobs = JobStore::open(paths.jobs_dir()).unwrap();
        for n in [1, 2, 3, 4, 5, 6, 9] {
            jobs.save(&job(n, None)).unwrap();
        }
        // The report said that the copy runs, and it was to be stopped.
        std::fs::write(records.path_of(&record(7).job_id), "{").unwrap();
        let running = ended(JobOutcome::Cancelled, PgPitrState::Running);
        jobs.save(&job(7, running)).unwrap();

        let found = stop_each(&paths, &fake_systemctl(root.path(), "inactive")).await;
        let units: Vec<_> = found.iter().map(|u| (&u.record.unit, u.stopped)).collect();
        let expected = [1, 2, 3, 4, 5, 6, 7, 9].map(|n| record(n).unit);
        assert_eq!(units, expected.each_ref().map(|unit| (unit, true)));
        let calls = calls(root.path());
        for call in calls.lines() {
            assert!(expected.iter().any(|unit| call.ends_with(unit)), "{call}");
        }
        for unit in &expected {
            assert!(calls.contains(&format!("stop {unit}\n")), "{calls}");
        }

        let hub = JobHub::open_after(&paths, "agent-test", &found).unwrap();
        for report in hub.reports() {
            let done = report.finished.unwrap();
            let result = done.restore.unwrap().pitr.unwrap();
            if report.job_id != record(7).job_id {
                assert_eq!(done.error_code, "agent_restarted");
                assert_eq!(result.state(), PgPitrState::Stopped);
            }
        }
        for n in 1..=7 {
            let file = records.path_of(&record(n).job_id);
            let aside = file.with_extension("json.corrupt");
            assert!(std::fs::symlink_metadata(aside).is_ok(), "{n}");
        }
    }

    #[tokio::test]
    async fn a_copy_with_a_damaged_record_that_cannot_be_stopped_is_tried_again() {
        let root = tempfile::tempdir().unwrap();
        let paths = paths(root.path());
        let records = PitrRecords::new(&paths);
        let id = record(1).job_id;
        records.write(&record(1)).unwrap();
        std::fs::write(records.path_of(&id), "{").unwrap();
        let jobs = JobStore::open(paths.jobs_dir()).unwrap();
        jobs.save(&job(1, None)).unwrap();

        let found = stop_each(&paths, &fake_systemctl(root.path(), "deactivating")).await;
        let hub = JobHub::open_after(&paths, "agent-test", &found).unwrap();
        let done = hub.reports().pop().unwrap().finished.unwrap();
        assert_eq!(done.error_code, "agent_restarted");
        let result = done.restore.unwrap().pitr.unwrap();
        assert_eq!(result.state(), PgPitrState::Running);
        // What `keep_stopping` goes by.
        let kept = records.load(&id).unwrap();
        assert_eq!((kept.unit, kept.reported), (record(1).unit, true));
    }

    #[tokio::test]
    async fn a_file_that_is_no_record_leads_to_no_systemctl() {
        let root = tempfile::tempdir().unwrap();
        let paths = paths(root.path());
        let records = PitrRecords::new(&paths);
        // The jobs are gone: the server has their outcome, which may be a
        // success, so the copies may be in use.
        damage(&paths);
        let jobs = JobStore::open(paths.jobs_dir()).unwrap();
        jobs.save(&job(9, None)).unwrap();
        for (n, outcome, state) in [
            (7, JobOutcome::Succeeded, PgPitrState::Paused),
            (8, JobOutcome::Failed, PgPitrState::Stopped),
        ] {
            std::fs::write(records.path_of(&record(n).job_id), "{").unwrap();
            jobs.save(&job(n, ended(outcome, state))).unwrap();
        }
        // No id of a job, although one is stored under it.
        let no_id = "0190f0c2-not-hex-at-all";
        std::fs::write(records.path_of(no_id), "{").unwrap();
        jobs.save(&JobRecord {
            job_id: no_id.into(),
            ..job(1, None)
        })
        .unwrap();

        let found = stop_each(&paths, &fake_systemctl(root.path(), "inactive")).await;
        assert_eq!(
            found,
            [Unfinished {
                record: record(9),
                stopped: true
            }]
        );
        let calls = calls(root.path());
        let other = |call: &str| !call.ends_with(&record(9).unit);
        assert_eq!(calls.lines().find(|c| other(c)), None, "{calls}");
        assert_eq!(records.load_all(), [record(9)]);
    }

    /// Which copies a start of the agent stops when nothing says that they
    /// had proved their target, although each record is whole.
    #[tokio::test]
    async fn a_record_without_a_proof_is_judged_by_its_job() {
        let root = tempfile::tempdir().unwrap();
        let paths = paths(root.path());
        let records = PitrRecords::new(&paths);
        let jobs = JobStore::open(paths.jobs_dir()).unwrap();
        for n in 1..=8 {
            records.write(&record(n)).unwrap();
        }
        // The outcome is confirmed and the job gone (1), stored as a success
        // (2), or stored as a failure whose copy was stopped (3).
        let success = ended(JobOutcome::Succeeded, PgPitrState::Paused);
        jobs.save(&job(2, success)).unwrap();
        let stopped = ended(JobOutcome::Failed, PgPitrState::Stopped);
        jobs.save(&job(3, stopped)).unwrap();
        // Never ended (4), ended with the copy running (5) or without a word
        // about it (6), told to be stopped with the job gone (7), and a job
        // nobody can read (8).
        jobs.save(&job(4, None)).unwrap();
        let running = ended(JobOutcome::Failed, PgPitrState::Running);
        jobs.save(&job(5, running)).unwrap();
        let panicked = JobFinished {
            outcome: JobOutcome::Failed as i32,
            ..Default::default()
        };
        jobs.save(&job(6, Some(panicked))).unwrap();
        let reported = PitrRecord {
            reported: true,
            ..record(7)
        };
        records.write(&reported).unwrap();
        let unreadable = format!("{}.json", record(8).job_id);
        std::fs::write(paths.jobs_dir().join(unreadable), "{").unwrap();

        let found = stop_each(&paths, &fake_systemctl(root.path(), "inactive")).await;
        let units: Vec<_> = found.iter().map(|u| (&u.record.unit, u.stopped)).collect();
        let expected = [4, 5, 6, 7, 8].map(|n| record(n).unit);
        assert_eq!(units, expected.each_ref().map(|unit| (unit, true)));
        let calls = calls(root.path());
        for n in 1..=3 {
            assert!(!calls.contains(&record(n).unit), "{calls}");
            assert_eq!(records.load(&record(n).job_id), None);
        }
        for unit in &expected {
            assert!(calls.contains(&format!("stop {unit}\n")), "{calls}");
        }
    }

    /// A report that is sent while nothing can be written, as on a full disk.
    /// The copy runs, so its record has to outlive the job or the job stays.
    #[tokio::test]
    async fn a_job_stays_until_its_record_says_that_the_copy_has_to_be_stopped() {
        let root = tempfile::tempdir().unwrap();
        let paths = paths(root.path());
        let records = PitrRecords::new(&paths);
        let id = record(1).job_id;
        let hub = JobHub::open(&paths, "agent-test").unwrap();
        let full = |dir: PathBuf| dir.join(format!(".{id}.json.tmp"));
        let blocked = [full(paths.pitr_dir()), full(paths.jobs_dir())];
        let (written, dirs) = (record(1), blocked.clone());
        let own = PitrRecords::new(&paths);
        hub.start_restore_with(id.clone(), Default::default(), move |ctx, _| {
            own.write(&written).unwrap();
            for dir in dirs {
                std::fs::create_dir_all(dir.join("x")).unwrap();
            }
            ctx.finish(ended(JobOutcome::Failed, PgPitrState::Running).unwrap());
        });
        while hub.reports().iter().any(|r| r.finished.is_none()) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let ack = || {
            use lodestore_proto::agent::v1::{JobFinishedAck, server_message::Body};
            hub.handle(Body::JobFinishedAck(JobFinishedAck { job_id: id.clone() }));
        };
        ack();
        assert_eq!(hub.reports().len(), 1);
        let found = stop_each(&paths, &fake_systemctl(root.path(), "active")).await;
        assert_eq!(found.len(), 1, "a start would leave the copy running");

        for dir in blocked {
            std::fs::remove_dir_all(dir).unwrap();
        }
        ack();
        assert_eq!(hub.reports(), []);
        assert!(records.load(&id).unwrap().reported);
        let found = stop_each(&paths, &fake_systemctl(root.path(), "active")).await;
        assert_eq!(found.len(), 1);
    }

    #[tokio::test]
    async fn a_record_that_cannot_be_read_now_is_kept() {
        if rustix::process::geteuid().is_root() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let paths = paths(root.path());
        let records = PitrRecords::new(&paths);
        let id = record(1).job_id;
        records.write(&record(1)).unwrap();
        let mode = |mode| {
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(records.path_of(&id), mode).unwrap();
        };
        mode(0);
        let jobs = JobStore::open(paths.jobs_dir()).unwrap();
        jobs.save(&job(1, None)).unwrap();

        let systemd = fake_systemctl(root.path(), "inactive");
        let found = stop_each(&paths, &systemd).await;
        assert!(calls(root.path()).contains(&format!("stop {}\n", record(1).unit)));
        mode(0o600);
        assert_eq!(records.load(&id), Some(record(1)));
        mode(0);
        let hub = JobHub::open_after(&paths, "agent-test", &found).unwrap();
        let done = hub.reports().pop().unwrap().finished.unwrap();
        let result = done.restore.unwrap().pitr.unwrap();
        assert_eq!(result.state(), PgPitrState::Stopped);
    }

    #[tokio::test]
    async fn a_proved_copy_is_only_asked_about() {
        let root = tempfile::tempdir().unwrap();
        let paths = paths(root.path());
        let records = PitrRecords::new(&paths);
        let proved = PitrRecord {
            proved: Some(Proved {
                reached_lsn: "0/3000060".into(),
                reached_time: String::new(),
                timeline: 1,
                state: 2,
            }),
            ..record(1)
        };
        records.write(&proved).unwrap();
        records.write(&record(2)).unwrap();
        let jobs = JobStore::open(paths.jobs_dir()).unwrap();
        jobs.save(&job(2, None)).unwrap();
        let found = stop_each(&paths, &fake_systemctl(root.path(), "active")).await;
        let stopped: Vec<_> = found.iter().map(|u| (&u.record, u.stopped)).collect();
        assert_eq!(stopped, [(&proved, false), (&record(2), false)]);
        let calls = std::fs::read_to_string(root.path().join("calls")).unwrap();
        let stops: Vec<&str> = calls.lines().filter(|c| c.starts_with("stop ")).collect();
        assert_eq!(stops, [format!("stop {}", record(2).unit)]);

        // Ended, by a restart of the host.
        let found = stop_each(&paths, &fake_systemctl(root.path(), "inactive")).await;
        assert!(found.iter().all(|u| u.stopped), "{found:?}");
    }

    #[tokio::test]
    async fn a_copy_that_cannot_be_stopped_at_start_is_reported_as_running() {
        let root = tempfile::tempdir().unwrap();
        let paths = paths(root.path());
        let records = PitrRecords::new(&paths);
        let job = record(1).job_id;
        // A dead agent: its job is stored as running and never reports.
        let (running, started) = std::sync::mpsc::channel();
        let (_keep, parked) = std::sync::mpsc::channel::<()>();
        JobHub::open(&paths, "agent-test")
            .unwrap()
            .start_restore_with(job.clone(), Default::default(), move |_, _| {
                running.send(()).unwrap();
                let _ = parked.recv();
            });
        started.recv().unwrap();
        records.write(&record(1)).unwrap();

        let found = stop_each(&paths, &fake_systemctl(root.path(), "deactivating")).await;
        let hub = JobHub::open_after(&paths, "agent-test", &found).unwrap();

        let done = hub.reports().pop().unwrap().finished.unwrap();
        assert_eq!(done.error_code, "agent_restarted");
        let result = done.restore.unwrap().pitr.unwrap();
        assert_eq!(result.state(), PgPitrState::Running);
        assert!(records.load(&job).unwrap().reported);
    }

    #[tokio::test]
    async fn a_copy_that_cannot_be_stopped_keeps_its_record() {
        let root = tempfile::tempdir().unwrap();
        let paths = paths(root.path());
        let records = PitrRecords::new(&paths);
        records.write(&record(1)).unwrap();
        let jobs = JobStore::open(paths.jobs_dir()).unwrap();
        jobs.save(&job(1, None)).unwrap();
        let found = stop_each(&paths, &fake_systemctl(root.path(), "deactivating")).await;
        assert_eq!(
            found,
            [Unfinished {
                record: record(1),
                stopped: false
            }]
        );
        assert_eq!(records.load_all(), [record(1)]);
    }
}
