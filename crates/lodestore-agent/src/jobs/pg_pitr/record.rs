//! What the agent keeps about a restored cluster it has not reported on:
//! written before `postgres` starts, so that an agent that died in between
//! finds the copy, and stops it unless it had proved its target.

use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;

use super::launch::{Cluster, Systemd, plain_path, unit_name};
use crate::Paths;
use crate::db::recovery::{MAX_RECORD_BYTES, MAX_RECORDS};
use crate::identity::{ensure_dir, sync_dir, write_atomic};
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

    /// Whether `systemctl` may be told anything on the word of this record.
    fn valid(&self) -> bool {
        self.v == RECORD_VERSION
            && unit_name(&self.job_id).as_deref() == Some(self.unit.as_str())
            && plain_path(&self.dir)
    }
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
    /// of this job, which is set aside as `.corrupt`.
    pub fn load(&self, job_id: &str) -> Option<PitrRecord> {
        if !valid_id(job_id) {
            return None;
        }
        let path = self.path_of(job_id);
        match read(&path) {
            Ok(record) if record.job_id == job_id => return Some(record),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
            Ok(_) => tracing::warn!(path = %path.display(), "a restore record of another job"),
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "a restore record cannot be used");
            }
        }
        let mut aside = path.clone().into_os_string();
        aside.push(".corrupt");
        if let Err(e) = std::fs::rename(&path, &aside) {
            tracing::warn!(path = %path.display(), error = %e, "cannot set a restore record aside");
        }
        None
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
fn read(path: &Path) -> io::Result<PitrRecord> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_RECORD_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(io::Error::other("the restore record is too large"));
    }
    let record: PitrRecord = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    if !record.valid() {
        return Err(io::Error::other("the restore record is not valid"));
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
/// the agent; a proved copy is only asked about. The records stay until the
/// caller has reported them; one whose cluster could not be stopped says so,
/// and trying again is up to the caller.
pub async fn stop_unfinished(paths: &Paths) -> Vec<Unfinished> {
    stop_each(paths, &Systemd::default()).await
}

async fn stop_each(paths: &Paths, systemd: &Systemd) -> Vec<Unfinished> {
    let mut passes = JoinSet::new();
    for record in PitrRecords::new(paths).load_all() {
        let cluster = record.cluster(systemd);
        passes.spawn(async move {
            let pass = async {
                if record.proved.is_some() {
                    return cluster.ended().await;
                }
                let stopped = cluster.stop().await;
                if let Err(e) = &stopped {
                    tracing::warn!(error = %e, unit = record.unit, "cannot stop a restored cluster left behind");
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

    use lodestore_proto::agent::v1::PgPitrState;

    use super::*;
    use crate::jobs::JobHub;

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

    #[tokio::test]
    async fn a_file_that_is_no_record_leads_to_no_systemctl() {
        let root = tempfile::tempdir().unwrap();
        let paths = paths(root.path());
        let records = PitrRecords::new(&paths);
        records.write(&record(9)).unwrap();
        let dir = paths.pitr_dir();
        let file = |n: u64| dir.join(format!("{}.json", record(n).job_id));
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

        let found = stop_each(&paths, &fake_systemctl(root.path(), "inactive")).await;
        assert_eq!(
            found,
            [Unfinished {
                record: record(9),
                stopped: true
            }]
        );
        let calls = std::fs::read_to_string(root.path().join("calls")).unwrap();
        let other = |call: &str| !call.ends_with(&record(9).unit);
        assert_eq!(calls.lines().find(|c| other(c)), None, "{calls}");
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
