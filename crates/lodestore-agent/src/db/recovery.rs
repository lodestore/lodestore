//! What the agent keeps on disk about a database restore that has not ended:
//! a record written before the first step that changes a database server.
//! After a crash the record tells the agent what is left on the host, the
//! server learns it from the report of the interrupted job, and a repair
//! that cannot reach the database server yet is tried again, at start, once
//! a minute and before every database job. A record without an outcome is
//! never removed by anything but a repair that finished.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use lodestore_proto::agent::v1::{DatabaseRestoreResult, JobFinished, JobOutcome, RestoreStats};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::quote::pg_ident;
use super::{DbJobs, Refused, mysql, pg, refuse};
use crate::Paths;
use crate::identity::{ensure_dir, sync_dir, write_atomic};
use crate::jobs::store::{FINISHED, JobStore};
use crate::jobs::{JobHub, now_ms, valid_id};

pub(crate) const MAX_RECORDS: usize = 64;
pub(crate) const MAX_RECORD_BYTES: u64 = 64 << 10;
pub(crate) const REPAIR_AT_START: Duration = Duration::from_secs(60);
pub(crate) const REPAIR_EVERY: Duration = Duration::from_secs(60);
pub(crate) const REPAIR_BUDGET: Duration = Duration::from_secs(60);
pub(crate) const REPAIR_BEFORE_JOB: Duration = Duration::from_secs(30);
const RECORD_VERSION: u32 = 1;
/// The code of the outcome of a restore into a new database that went to its
/// end; its report is a success.
pub(crate) const RESTORE_COMPLETE: &str = "db_restore_complete";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Outcome {
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub replaced: bool,
}

/// Local state of the agent, not part of the repository format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Record {
    pub v: u32,
    pub job_id: String,
    /// `postgres`, `mysql` or `mariadb`.
    pub engine: String,
    /// `new` or `replace`.
    pub mode: String,
    /// The `system_identifier` or the `server_uuid` of the server.
    pub server: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub socket: Option<PathBuf>,
    pub database: String,
    #[serde(default)]
    pub created: Option<String>,
    #[serde(default)]
    pub created_oid: Option<u32>,
    #[serde(default)]
    pub temp: Option<String>,
    #[serde(default)]
    pub temp_oid: Option<u32>,
    #[serde(default)]
    pub live_oid: Option<u32>,
    #[serde(default)]
    pub before: Option<String>,
    #[serde(default)]
    pub allow_conn_orig: Option<bool>,
    /// The owner of the source of a restore into a new database, if the
    /// server has that role: what the opening after `pg_restore` gives it.
    #[serde(default)]
    pub owner: Option<String>,
    /// The rights of PUBLIC on the source, as the layout writes them.
    #[serde(default)]
    pub public_privs: Option<String>,
    /// The data directory of the cluster the record was made on, which tells
    /// two clusters of one identifier apart.
    #[serde(default)]
    pub data_dir: Option<PathBuf>,
    pub step: String,
    #[serde(default)]
    pub journal: Option<PathBuf>,
    /// The record and the journal stay after the report; set by the
    /// replacement of a MySQL schema.
    #[serde(default)]
    pub keep: bool,
    /// The temporary account (`lodestore_r_…`@`localhost`) that loads the
    /// dump of a MySQL or MariaDB restore; written before it is created.
    #[serde(default)]
    pub account: Option<String>,
    /// The value `log_bin_trust_function_creators` had before the restore
    /// changed it, written before the change.
    #[serde(default)]
    pub trust_orig: Option<bool>,
    #[serde(default)]
    pub attempts: u32,
    /// What the last repair said, only through `stderr_excerpt`.
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub outcome: Option<Outcome>,
    #[serde(skip)]
    pub path: PathBuf,
}

impl Record {
    pub(crate) fn new(
        job_id: &str,
        engine: &str,
        mode: &str,
        server: &str,
        database: &str,
    ) -> Self {
        Record {
            v: RECORD_VERSION,
            job_id: job_id.to_string(),
            engine: engine.to_string(),
            mode: mode.to_string(),
            server: server.to_string(),
            port: 0,
            socket: None,
            database: database.to_string(),
            created: None,
            created_oid: None,
            temp: None,
            temp_oid: None,
            live_oid: None,
            before: None,
            allow_conn_orig: None,
            owner: None,
            public_privs: None,
            data_dir: None,
            step: "restoring".to_string(),
            journal: None,
            keep: false,
            account: None,
            trust_orig: None,
            attempts: 0,
            last_error: None,
            outcome: None,
            path: PathBuf::new(),
        }
    }

    fn is_pg(&self) -> bool {
        self.engine == "postgres"
    }

    /// The database a restoring step fills: the new one, or the temporary
    /// one of a replacement.
    fn filled(&self) -> &str {
        self.temp
            .as_deref()
            .or(self.created.as_deref())
            .unwrap_or(&self.database)
    }

    fn names(&self) -> impl Iterator<Item = &str> {
        [
            Some(self.database.as_str()),
            self.created.as_deref(),
            self.temp.as_deref(),
            self.before.as_deref(),
        ]
        .into_iter()
        .flatten()
    }
}

pub(crate) struct Records {
    dir: PathBuf,
}

impl Records {
    pub(crate) fn new(paths: &Paths) -> Records {
        Records {
            dir: paths.db_restore_dir(),
        }
    }

    pub(crate) fn path_of(&self, job_id: &str) -> PathBuf {
        self.dir.join(format!("{job_id}.json"))
    }

    /// Stores the record (0600, in a 0700 directory, file and directory
    /// synced). A new record is refused beyond [`MAX_RECORDS`].
    pub(crate) fn write(&self, record: &mut Record) -> io::Result<()> {
        if !valid_id(&record.job_id) {
            return Err(io::Error::other("the job id is not valid"));
        }
        ensure_dir(&self.dir)?;
        let path = self.path_of(&record.job_id);
        if !path.exists() && self.count() >= MAX_RECORDS {
            return Err(io::Error::other(
                "too many unfinished database restores are recorded on this host",
            ));
        }
        let bytes = serde_json::to_vec(record).map_err(io::Error::other)?;
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(io::Error::other("the restore record is too large"));
        }
        write_atomic(&path, &bytes, 0o600)?;
        record.path = path;
        Ok(())
    }

    pub(crate) fn update(
        &self,
        job_id: &str,
        change: impl FnOnce(&mut Record),
    ) -> io::Result<Option<Record>> {
        let Some(mut record) = self.load(job_id) else {
            return Ok(None);
        };
        change(&mut record);
        self.write(&mut record)?;
        Ok(Some(record))
    }

    pub(crate) fn remove(&self, job_id: &str) -> io::Result<()> {
        if !valid_id(job_id) {
            return Ok(());
        }
        match std::fs::remove_file(self.path_of(job_id)) {
            Ok(()) => sync_dir(&self.dir),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn count(&self) -> usize {
        self.names().len()
    }

    fn names(&self) -> Vec<(String, PathBuf)> {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut names: Vec<(String, PathBuf)> = entries
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let name = entry.file_name().into_string().ok()?;
                let id = name.strip_suffix(".json")?;
                valid_id(id).then(|| (id.to_string(), entry.path()))
            })
            .collect();
        names.sort();
        names
    }

    pub(crate) fn load(&self, job_id: &str) -> Option<Record> {
        if !valid_id(job_id) {
            return None;
        }
        self.read(job_id, self.path_of(job_id))
    }

    pub(crate) fn load_all(&self) -> Vec<Record> {
        self.names()
            .into_iter()
            .take(MAX_RECORDS)
            .filter_map(|(id, path)| self.read(&id, path))
            .collect()
    }

    /// A file that is too large, not JSON, of another version or named for
    /// another job is set aside as `.corrupt` and the others are still read.
    fn read(&self, id: &str, path: PathBuf) -> Option<Record> {
        let loaded = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&path)
            .and_then(|file| {
                if !file.metadata()?.is_file() {
                    return Err(io::Error::other("not a regular file"));
                }
                let mut bytes = Vec::new();
                file.take(MAX_RECORD_BYTES + 1).read_to_end(&mut bytes)?;
                Ok(bytes)
            });
        let bytes = match loaded {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "a database restore record cannot be read");
                self.set_aside(&path);
                return None;
            }
        };
        let parsed = (bytes.len() as u64 <= MAX_RECORD_BYTES)
            .then(|| serde_json::from_slice::<Record>(&bytes).ok())
            .flatten()
            .filter(|r| r.v == RECORD_VERSION && r.job_id == id);
        match parsed {
            Some(mut record) => {
                record.path = path;
                Some(record)
            }
            None => {
                tracing::warn!(path = %path.display(), "a database restore record is not valid; it was set aside");
                self.set_aside(&path);
                None
            }
        }
    }

    fn set_aside(&self, path: &std::path::Path) {
        let mut aside = path.as_os_str().to_owned();
        aside.push(".corrupt");
        if let Err(e) = std::fs::rename(path, &aside) {
            tracing::warn!(path = %path.display(), error = %e, "cannot set a database restore record aside");
        }
    }
}

/// What a repair of one record came to.
pub(crate) enum Repair {
    Done(Outcome),
    /// The server cannot be reached, refused the login or did not answer;
    /// the text is already scrubbed.
    Pending(String),
}

/// What the job store of the agent knows of the job a record belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JobState {
    Live,
    /// Ended, and not as a success.
    Finished,
    /// Ended as a success: the agent saw it, and told the server.
    Succeeded,
    Gone,
    /// Before the job store is open.
    Unknown,
}

fn rollback_command(record: &Record) -> String {
    let db = pg_ident(&record.database).unwrap_or_else(|_| "\"?\"".to_string());
    format!("ALTER DATABASE {db} WITH ALLOW_CONNECTIONS true;")
}

/// What a MySQL or MariaDB restore left besides its schema, in sentences that
/// start with a space, or nothing; `done` is whether the repair undid it.
fn held_text(record: &Record, done: bool) -> String {
    let mut text = String::new();
    if let Some(account) = &record.account {
        text.push_str(&if done {
            format!(" The temporary account {account} that loaded the dump was removed.")
        } else {
            format!(
                " The agent removes the temporary account {account} that loaded the dump as soon as it can reach the server."
            )
        });
    }
    if record.trust_orig.is_some() {
        text.push_str(if done {
            " log_bin_trust_function_creators, which the restore raised, was set back."
        } else {
            " The agent sets log_bin_trust_function_creators, which the restore raised, back as soon as it can reach the server."
        });
    }
    text
}

/// What the report of a job says while the repair has not run yet.
fn pending_text(record: &Record) -> (&'static str, String) {
    let name = record.filled();
    let path = record.path.display();
    if record.mode == "new" && record.is_pg() && record.step == "loaded" {
        return (
            "db_restore_interrupted",
            format!(
                "The agent stopped after {name} was restored and before it was opened. {name} is complete but closed to everybody but the account of the agent; the agent opens it as soon as it can, every minute and before each database job. Record: {path}."
            ),
        );
    }
    if record.mode == "new" && record.is_pg() && record.step == "done" {
        return (RESTORE_COMPLETE, complete(name).message);
    }
    if record.step == "restoring" {
        let text = if !record.is_pg() {
            format!(
                "The agent stopped while restoring into {name}. {name} is not complete; drop it by hand.{} Record: {path}.",
                held_text(record, false)
            )
        } else {
            format!(
                "The agent stopped while restoring into {name} and could not reach the database server yet. It removes {name} as soon as it can; it retries every minute and before each database job."
            )
        };
        return ("db_restore_interrupted", text);
    }
    let db = &record.database;
    let text = if record.is_pg() {
        let temp = record.temp.as_deref().unwrap_or("the temporary database");
        format!(
            "The agent stopped while replacing {db} and could not reach the database server yet. {db} may refuse connections (datallowconn = false) until the agent reopens it; it retries every minute and before each database job. By hand: {} then drop {temp} if it is still there. Record: {path}.",
            rollback_command(record)
        )
    } else {
        let journal = record
            .journal
            .as_ref()
            .map_or_else(String::new, |j| j.display().to_string());
        format!(
            "The agent stopped while replacing {db} and could not reach the database server yet. The agent puts the triggers back as soon as it can reach the server; finish the rest by the journal {journal}. Record: {path}."
        )
    };
    ("db_replace_incomplete", text)
}

/// The outcome of a branch that only reports: it changes nothing on the
/// server and says what is left there.
pub(crate) fn unrepaired(record: &Record) -> Outcome {
    let name = record.filled();
    let path = record.path.display();
    if record.mode == "new" && record.is_pg() && record.step == "loaded" {
        return Outcome {
            code: "db_restore_interrupted".into(),
            message: format!(
                "The agent stopped after {name} was restored and before it was opened. {name} is complete but closed to everybody but the account of the agent; open it by hand: ALTER DATABASE {} CONNECTION LIMIT -1. Record: {path}.",
                pg_ident(name).unwrap_or_else(|_| "\"?\"".to_string())
            ),
            replaced: false,
        };
    }
    if record.mode == "new" && record.is_pg() && record.step == "done" {
        return complete(name);
    }
    if record.step == "restoring" {
        return Outcome {
            code: "db_restore_interrupted".into(),
            message: format!(
                "The agent stopped while restoring into {name}. {name} is not complete and is still on the server; drop it by hand.{} Record: {path}.",
                held_text(record, true)
            ),
            replaced: false,
        };
    }
    let db = &record.database;
    let message = if record.is_pg() {
        format!(
            "The agent stopped while replacing {db}. {db} may refuse connections (datallowconn = false). By hand: {} then drop {} if it is still there. Record: {path}.",
            rollback_command(record),
            record.temp.as_deref().unwrap_or("the temporary database"),
        )
    } else {
        let journal = record
            .journal
            .as_ref()
            .map_or_else(String::new, |j| j.display().to_string());
        format!(
            "The agent stopped while replacing {db}. Finish the rest by the journal {journal}. Record: {path}."
        )
    };
    Outcome {
        code: "db_replace_incomplete".into(),
        message,
        replaced: false,
    }
}

/// The outcome of a restore into a new database that reached its end.
pub(crate) fn complete(name: &str) -> Outcome {
    Outcome {
        code: RESTORE_COMPLETE.into(),
        message: format!("The agent stopped after {name} was restored; {name} is complete."),
        replaced: false,
    }
}

/// The result of an interrupted job, from its record. With an outcome that
/// is the outcome; without one the repair has not run yet and the report
/// says what the agent will do.
pub(crate) fn finished_for(record: &Record, last_event_seq: u64) -> JobFinished {
    let database = if record.mode == "new" {
        record
            .created
            .clone()
            .unwrap_or_else(|| record.database.clone())
    } else {
        record.database.clone()
    };
    // The restore went to its end and only the agent stopped: the job is a
    // success, as the report of a job that ended in time would have said.
    if record
        .outcome
        .as_ref()
        .is_some_and(|o| o.code == RESTORE_COMPLETE)
    {
        return JobFinished {
            outcome: JobOutcome::Succeeded as i32,
            restore: Some(RestoreStats {
                database: Some(DatabaseRestoreResult {
                    database,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            finished_at_ms: now_ms(),
            last_event_seq,
            ..Default::default()
        };
    }
    let (code, message, replaced) = match &record.outcome {
        Some(o) => (o.code.clone(), o.message.clone(), o.replaced),
        None => {
            let (code, message) = pending_text(record);
            (code.to_string(), message, false)
        }
    };
    // The repair put the original name back, so no `_before_restore_` database exists.
    let before_name = if code == "db_replace_interrupted" {
        String::new()
    } else {
        record.before.clone().unwrap_or_default()
    };
    let mut detail: HashMap<String, String> = HashMap::new();
    detail.insert("record".into(), record.path.display().to_string());
    detail.insert("step".into(), record.step.clone());
    let journal = record.journal.as_ref().map(|j| j.display().to_string());
    if let Some(journal) = &journal {
        detail.insert("journal".into(), journal.clone());
    }
    if record.outcome.is_none() {
        detail.insert("pending".into(), "true".into());
        if record.is_pg() && record.mode == "replace" && record.step != "restoring" {
            detail.insert("rollback".into(), rollback_command(record));
        }
    }
    if let Some(error) = &record.last_error {
        detail.insert("last_error".into(), error.clone());
    }
    JobFinished {
        outcome: JobOutcome::Interrupted as i32,
        error_code: code,
        error_message: message,
        error_detail: detail,
        restore: Some(RestoreStats {
            database: Some(DatabaseRestoreResult {
                database,
                replaced,
                before_name,
                journal: journal.unwrap_or_default(),
                ..Default::default()
            }),
            ..Default::default()
        }),
        finished_at_ms: now_ms(),
        last_event_seq,
        ..Default::default()
    }
}

/// The records that still bind the host: no outcome yet, or kept for a
/// manual finish.
pub(crate) fn open_records(paths: &Paths) -> Vec<Record> {
    Records::new(paths)
        .load_all()
        .into_iter()
        .filter(|r| r.outcome.is_none() || r.keep)
        .collect()
}

/// Refuses a restore or a replacement of a database that an open record of
/// the same server names, before any client starts.
pub(crate) fn gate(records: &[Record], server: &str, names: &[&str]) -> Option<Refused> {
    let held = |r: &Record| r.account.is_some() || r.trust_orig.is_some();
    let record = records
        .iter()
        .find(|r| r.server == server && (held(r) || r.names().any(|n| names.contains(&n))))?;
    let text = if held(record) {
        format!(
            "An earlier restore of {} on this server has not yet removed its temporary account or put log_bin_trust_function_creators back: {}. The agent does it as soon as it can reach the server; until then no restore runs on this server. The page on the database guide explains how to do it by hand.",
            record.database,
            record.path.display()
        )
    } else {
        format!(
            "An earlier restore of {} on this server is not finished: {}. Finish or roll it back first; the page on the database guide explains how.",
            record.database,
            record.path.display()
        )
    };
    Some(refuse("db_restore_pending", &text))
}

pub(crate) type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// One repair per record, by engine. Servers are found as the jobs find
/// them, with the credentials of `agent.yaml` read again for every try.
pub(crate) fn engine_branch(
    paths: Paths,
    db: DbJobs,
) -> impl Fn(Record) -> BoxFuture<Repair> + Send + Sync + 'static {
    move |record| {
        let (paths, db) = (paths.clone(), db.clone());
        Box::pin(async move {
            match (record.engine.as_str(), record.mode.as_str()) {
                ("postgres", "new") => pg::restore::repair_new(&paths, &db, &record).await,
                ("postgres", "replace") => pg::replace::repair(&paths, &db, &record).await,
                ("mysql" | "mariadb", _) => mysql::repair(&paths, &db, &record).await,
                _ => Repair::Done(Outcome {
                    code: "db_restore_interrupted".into(),
                    message: format!(
                        "The record {} is not one this agent understands; check the databases it names by hand.",
                        record.path.display()
                    ),
                    replaced: false,
                }),
            }
        })
    }
}

static PASS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// One pass over the records without an outcome, apart from `skip_job` and
/// the records of jobs that still run. Returns how many records are still
/// without an outcome.
pub(crate) async fn pass_with(
    paths: &Paths,
    budget: Duration,
    skip_job: Option<&str>,
    state: &(dyn Fn(&str) -> JobState + Sync),
    branch: &(dyn Fn(Record) -> BoxFuture<Repair> + Sync),
) -> usize {
    let _one_at_a_time = PASS.lock().await;
    let records = Records::new(paths);
    let until = Instant::now() + budget;
    let mut open = 0;
    for mut record in records.load_all() {
        let job_state = state(&record.job_id);
        if record.outcome.is_some() {
            // Its job is over and reported, or never was: nothing waits for it.
            if !record.keep
                && job_state == JobState::Gone
                && let Err(e) = records.remove(&record.job_id)
            {
                tracing::warn!(job_id = %record.job_id, error = %e, "cannot remove a database restore record");
            }
            continue;
        }
        if skip_job == Some(record.job_id.as_str()) || job_state == JobState::Live {
            open += 1;
            continue;
        }
        let clean = record.account.is_none() && record.trust_orig.is_none();
        if record.mode == "new" && job_state == JobState::Succeeded && clean {
            // The agent saw the job succeed, so the database is complete,
            // whatever the record on disk still says: it is never repaired
            // unless the record still holds an account or a server setting.
            record.outcome = Some(complete(
                record.created.as_deref().unwrap_or(&record.database),
            ));
            record.step = "done".to_string();
            if let Err(e) = records.write(&mut record) {
                tracing::warn!(job_id = %record.job_id, error = %e, "cannot store the state of a database restore record");
            }
            continue;
        }
        let left = until.saturating_duration_since(Instant::now());
        let repaired = if left.is_zero() {
            None
        } else {
            tokio::time::timeout(left, branch(record.clone()))
                .await
                .ok()
        };
        let stored = match repaired {
            Some(Repair::Done(outcome)) => {
                tracing::info!(database = %record.database, code = %outcome.code, "a database restore that was interrupted has been dealt with");
                let outcome = if record.mode == "new" && job_state == JobState::Succeeded {
                    // Only the account and the setting were left: the database is complete.
                    record.step = "done".to_string();
                    record.account = None;
                    record.trust_orig = None;
                    complete(record.created.as_deref().unwrap_or(&record.database))
                } else {
                    outcome
                };
                record.outcome = Some(outcome);
                // A repair that undid a replacement releases its record, and one
                // that removed the account or the setting says so there.
                if let Some(fresh) = records.load(&record.job_id) {
                    record.keep = fresh.keep;
                    record.account = fresh.account;
                    record.trust_orig = fresh.trust_orig;
                }
                if !record.keep && matches!(job_state, JobState::Finished | JobState::Gone) {
                    records.remove(&record.job_id)
                } else {
                    records.write(&mut record)
                }
            }
            other => {
                open += 1;
                record.attempts = record.attempts.saturating_add(1);
                record.last_error = Some(match other {
                    Some(Repair::Pending(why)) => why,
                    _ => "the repair did not finish in time".to_string(),
                });
                records.write(&mut record)
            }
        };
        if let Err(e) = stored {
            tracing::warn!(job_id = %record.job_id, error = %e, "cannot store the state of a database restore record");
        }
    }
    open
}

pub(crate) async fn repair_pending(
    paths: &Paths,
    db: &DbJobs,
    budget: Duration,
    skip_job: Option<&str>,
    state: &(dyn Fn(&str) -> JobState + Sync),
) -> usize {
    let branch = engine_branch(paths.clone(), db.clone());
    pass_with(paths, budget, skip_job, state, &branch).await
}

/// The jobs the job store of the agent holds as ended in a success; the hub
/// that tells the same is not open yet when the agent starts.
fn succeeded_jobs(paths: &Paths) -> HashSet<String> {
    let Ok(store) = JobStore::open(paths.jobs_dir()) else {
        return HashSet::new();
    };
    store
        .load_all()
        .into_iter()
        .filter(|job| {
            job.state == FINISHED
                && job
                    .finished()
                    .is_some_and(|f| f.outcome == JobOutcome::Succeeded as i32)
        })
        .map(|job| job.job_id)
        .collect()
}

pub(crate) async fn repair_at_start(paths: &Paths, db: &DbJobs, budget: Duration) {
    let succeeded = succeeded_jobs(paths);
    let state = |id: &str| {
        if succeeded.contains(id) {
            JobState::Succeeded
        } else {
            JobState::Unknown
        }
    };
    let open = repair_pending(paths, db, budget, None, &state).await;
    if open > 0 {
        tracing::warn!(
            open,
            "a database restore was interrupted and is not repaired yet; the agent tries again every minute"
        );
    }
}

pub(crate) async fn repair_loop(
    paths: Paths,
    hub: Arc<JobHub>,
    shutdown: CancellationToken,
    every: Duration,
) {
    let branch = engine_branch(paths.clone(), hub.db().clone());
    repair_loop_with(paths, hub, shutdown, every, branch).await;
}

pub(crate) async fn repair_loop_with(
    paths: Paths,
    hub: Arc<JobHub>,
    shutdown: CancellationToken,
    every: Duration,
    branch: impl Fn(Record) -> BoxFuture<Repair> + Send + Sync,
) {
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await;
    loop {
        tokio::select! {
            () = shutdown.cancelled() => return,
            _ = tick.tick() => {}
        }
        if hub.db_job_running() {
            continue;
        }
        let waiting = Records::new(&paths)
            .load_all()
            .iter()
            .any(|r| r.outcome.is_none());
        if waiting {
            pass_with(
                &paths,
                REPAIR_BUDGET,
                None,
                &|id| hub.job_state(id),
                &branch,
            )
            .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn paths() -> (tempfile::TempDir, Paths) {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            config_dir: dir.path().join("etc"),
            state_dir: dir.path().join("var"),
        };
        (dir, paths)
    }

    fn record(job: &str, mode: &str, step: &str) -> Record {
        let mut record = Record::new(job, "postgres", mode, "7301234567890123456", "shop");
        record.step = step.into();
        record.created = (mode == "new").then(|| "shop_copy".to_string());
        record.temp = (mode == "replace").then(|| "shop_restoring_2026_12_02".to_string());
        record
    }

    fn mode_of(path: &std::path::Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn records_roundtrip() {
        let (_dir, paths) = paths();
        let records = Records::new(&paths);
        let mut one = record("job-1", "new", "restoring");
        records.write(&mut one).unwrap();
        assert_eq!(mode_of(&paths.db_restore_dir()), 0o700);
        assert_eq!(mode_of(&one.path), 0o600);
        std::fs::write(paths.db_restore_dir().join("job-1.sql"), "x").unwrap();
        std::fs::write(paths.db_restore_dir().join("job-1.objects"), "x").unwrap();
        let loaded = records.load_all();
        assert_eq!(loaded, vec![one.clone()]);
        records
            .update("job-1", |r| r.step = "closed".to_string())
            .unwrap();
        let after = records.load("job-1").unwrap();
        assert_eq!(after.step, "closed");
        assert_eq!(after.database, one.database);
        records.remove("job-1").unwrap();
        assert!(records.load_all().is_empty());
        assert!(paths.db_restore_dir().join("job-1.sql").exists());
        assert!(paths.db_restore_dir().join("job-1.objects").exists());

        let mut with_account = record("job-2", "new", "restoring");
        with_account.account = Some("lodestore_r_0123456789abcdef0123".into());
        with_account.trust_orig = Some(false);
        records.write(&mut with_account).unwrap();
        assert_eq!(records.load("job-2").unwrap(), with_account);
        let mut value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&with_account.path).unwrap()).unwrap();
        let object = value.as_object_mut().unwrap();
        object.remove("account");
        object.remove("trust_orig");
        std::fs::write(&with_account.path, serde_json::to_vec(&value).unwrap()).unwrap();
        let old = records.load("job-2").unwrap();
        assert_eq!((old.account, old.trust_orig), (None, None));
    }

    #[test]
    fn records_limits() {
        let (_dir, paths) = paths();
        let records = Records::new(&paths);
        for i in 0..MAX_RECORDS {
            records
                .write(&mut record(&format!("job-{i}"), "new", "restoring"))
                .unwrap();
        }
        assert!(
            records
                .write(&mut record("job-over", "new", "restoring"))
                .is_err()
        );
        records
            .write(&mut record("job-3", "new", "closed"))
            .unwrap();
        let dir = paths.db_restore_dir();
        std::fs::write(dir.join("job-1.json"), vec![b' '; 70 << 10]).unwrap();
        std::fs::write(dir.join("job-2.json"), b"{not json").unwrap();
        let loaded = records.load_all();
        assert_eq!(loaded.len(), MAX_RECORDS - 2);
        assert!(dir.join("job-1.json.corrupt").exists());
        assert!(dir.join("job-2.json.corrupt").exists());
        assert!(!dir.join("job-1.json").exists());
        assert!(records.write(&mut record("bad/id", "new", "x")).is_err());
    }

    #[tokio::test]
    async fn repair_at_start_reports_only() {
        let (_dir, paths) = paths();
        let records = Records::new(&paths);
        records
            .write(&mut record("job-a", "new", "restoring"))
            .unwrap();
        records
            .write(&mut record("job-b", "replace", "closing"))
            .unwrap();
        repair_at_start(&paths, &DbJobs::system(), Duration::from_secs(5)).await;
        let a = records.load("job-a").unwrap();
        assert_eq!(a.outcome.as_ref().unwrap().code, "db_restore_interrupted");
        let b = records.load("job-b").unwrap();
        assert_eq!(b.outcome.as_ref().unwrap().code, "db_replace_incomplete");
        assert!(
            b.outcome
                .as_ref()
                .unwrap()
                .message
                .contains("ALLOW_CONNECTIONS true")
        );
        let before = std::fs::read(&a.path).unwrap();
        repair_at_start(&paths, &DbJobs::system(), Duration::from_secs(5)).await;
        assert_eq!(std::fs::read(&a.path).unwrap(), before);
    }

    fn fake(results: Vec<Repair>) -> impl Fn(Record) -> BoxFuture<Repair> + Send + Sync {
        let results = std::sync::Mutex::new(
            results
                .into_iter()
                .collect::<std::collections::VecDeque<_>>(),
        );
        move |_| {
            let next = results.lock().unwrap().pop_front();
            Box::pin(async move { next.unwrap_or(Repair::Pending("none left".into())) })
        }
    }

    fn done() -> Repair {
        Repair::Done(Outcome {
            code: "agent_restarted".into(),
            message: "fine".into(),
            replaced: true,
        })
    }

    #[tokio::test]
    async fn pass_keeps_a_record_until_a_repair_finished() {
        let (_dir, paths) = paths();
        let records = Records::new(&paths);
        records
            .write(&mut record("job-a", "replace", "closed"))
            .unwrap();
        let branch = fake(vec![
            Repair::Pending("connection refused".into()),
            Repair::Pending("connection refused".into()),
            done(),
        ]);
        let gone = |_: &str| JobState::Gone;
        for _ in 0..2 {
            let open = pass_with(&paths, Duration::from_secs(5), None, &gone, &branch).await;
            assert_eq!(open, 1);
            assert!(records.load("job-a").unwrap().outcome.is_none());
        }
        let r = records.load("job-a").unwrap();
        assert_eq!(r.attempts, 2);
        assert_eq!(r.last_error.as_deref(), Some("connection refused"));
        assert_eq!(
            pass_with(&paths, Duration::from_secs(5), None, &gone, &branch).await,
            0
        );
        assert!(
            records.load("job-a").is_none(),
            "removed once repaired and finished"
        );

        let mut kept = record("job-k", "replace", "closed");
        kept.keep = true;
        records.write(&mut kept).unwrap();
        pass_with(
            &paths,
            Duration::from_secs(5),
            None,
            &gone,
            &fake(vec![done()]),
        )
        .await;
        assert!(records.load("job-k").unwrap().outcome.is_some());

        records
            .write(&mut record("job-u", "replace", "closed"))
            .unwrap();
        let unknown = |_: &str| JobState::Unknown;
        pass_with(
            &paths,
            Duration::from_secs(5),
            None,
            &unknown,
            &fake(vec![done()]),
        )
        .await;
        assert!(
            records.load("job-u").unwrap().outcome.is_some(),
            "before the job store is open the record stays with its outcome"
        );
    }

    #[tokio::test]
    async fn repair_pending_is_bounded() {
        let (_dir, paths) = paths();
        let records = Records::new(&paths);
        records
            .write(&mut record("job-a", "replace", "closed"))
            .unwrap();
        let hang = |_: Record| -> BoxFuture<Repair> {
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(60)).await;
                done()
            })
        };
        let started = std::time::Instant::now();
        let open = pass_with(
            &paths,
            Duration::from_millis(200),
            None,
            &|_| JobState::Gone,
            &hang,
        )
        .await;
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(open, 1);
        let r = records.load("job-a").unwrap();
        assert!(r.outcome.is_none());
        assert_eq!(r.attempts, 1);
    }

    #[tokio::test]
    async fn pass_skips_the_own_job_and_live_jobs() {
        let (_dir, paths) = paths();
        let records = Records::new(&paths);
        for id in ["job-own", "job-live", "job-old"] {
            records.write(&mut record(id, "new", "restoring")).unwrap();
        }
        let calls = AtomicUsize::new(0);
        let branch = |_: Record| -> BoxFuture<Repair> {
            calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { done() })
        };
        let state = |id: &str| {
            if id == "job-live" {
                JobState::Live
            } else {
                JobState::Gone
            }
        };
        let open = pass_with(
            &paths,
            Duration::from_secs(5),
            Some("job-own"),
            &state,
            &branch,
        )
        .await;
        assert_eq!(open, 2);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(records.load("job-old").is_none());
        assert!(records.load("job-own").is_some());
        assert!(records.load("job-live").is_some());
    }

    #[tokio::test]
    async fn pass_removes_a_finished_record_nobody_waits_for() {
        let (_dir, paths) = paths();
        let records = Records::new(&paths);
        let outcome = Outcome {
            code: "x".into(),
            message: "y".into(),
            replaced: false,
        };
        for (id, keep) in [("job-gone", false), ("job-kept", true)] {
            let mut r = record(id, "new", "restoring");
            r.keep = keep;
            r.outcome = Some(outcome.clone());
            records.write(&mut r).unwrap();
        }
        let never = |_: Record| -> BoxFuture<Repair> { panic!("nothing to repair") };
        let unknown = |_: &str| JobState::Unknown;
        pass_with(&paths, Duration::from_secs(5), None, &unknown, &never).await;
        assert!(
            records.load("job-gone").is_some(),
            "before the job store is open"
        );
        let gone = |_: &str| JobState::Gone;
        pass_with(&paths, Duration::from_secs(5), None, &gone, &never).await;
        assert!(records.load("job-gone").is_none());
        assert!(records.load("job-kept").is_some());
    }

    #[test]
    fn gate_names_the_record() {
        let mut open = record("job-a", "replace", "closed");
        open.before = Some("shop_before_restore_2026_12_02".into());
        let server = "7301234567890123456";
        let refused = gate(std::slice::from_ref(&open), server, &["shop"]).unwrap();
        assert_eq!(refused.error_code, "db_restore_pending");
        assert!(refused.error_message.contains("shop"));
        assert!(
            gate(
                std::slice::from_ref(&open),
                server,
                &["shop_restoring_2026_12_02"]
            )
            .is_some()
        );
        assert!(
            gate(
                std::slice::from_ref(&open),
                server,
                &["shop_before_restore_2026_12_02"]
            )
            .is_some()
        );
        assert!(gate(std::slice::from_ref(&open), server, &["other"]).is_none());
        assert!(gate(std::slice::from_ref(&open), "1", &["shop"]).is_none());
        assert!(gate(&[], server, &["shop"]).is_none());
    }

    #[test]
    fn open_records_selects_pending_and_kept() {
        let (_dir, paths) = paths();
        let records = Records::new(&paths);
        let outcome = Outcome {
            code: "x".into(),
            message: "y".into(),
            replaced: false,
        };
        let mut pending = record("job-p", "new", "restoring");
        let mut finished = record("job-f", "new", "restoring");
        finished.outcome = Some(outcome.clone());
        let mut kept = record("job-k", "replace", "closed");
        kept.outcome = Some(outcome);
        kept.keep = true;
        for r in [&mut pending, &mut finished, &mut kept] {
            records.write(r).unwrap();
        }
        let ids: Vec<String> = open_records(&paths).into_iter().map(|r| r.job_id).collect();
        assert_eq!(ids, ["job-k", "job-p"]);
    }

    #[test]
    fn finished_for_says_what_is_left() {
        let mut r = record("job-a", "replace", "closed");
        r.path = PathBuf::from("/var/lib/lodestore/db-restore/job-a.json");
        r.last_error = Some("connection refused".into());
        let f = finished_for(&r, 7);
        assert_eq!(f.error_code, "db_replace_incomplete");
        assert_eq!(f.error_detail["pending"], "true");
        assert_eq!(f.error_detail["last_error"], "connection refused");
        assert_eq!(
            f.error_detail["rollback"],
            "ALTER DATABASE \"shop\" WITH ALLOW_CONNECTIONS true;"
        );
        assert!(f.error_message.contains("datallowconn = false"));
        assert_eq!(f.last_event_seq, 7);
        let restoring = finished_for(&record("job-b", "new", "restoring"), 0);
        assert_eq!(restoring.error_code, "db_restore_interrupted");
        assert!(restoring.error_message.contains("shop_copy"));
        assert!(!restoring.error_detail.contains_key("rollback"));
    }

    #[test]
    fn a_restore_that_reached_its_end_is_reported_as_a_success() {
        let mut r = record("job-a", "new", "done");
        r.outcome = Some(complete("shop_copy"));
        let f = finished_for(&r, 3);
        assert_eq!(f.outcome, JobOutcome::Succeeded as i32);
        assert!(f.error_code.is_empty() && f.error_message.is_empty());
        assert_eq!(f.last_event_seq, 3);
        assert_eq!(f.restore.unwrap().database.unwrap().database, "shop_copy");

        let loaded = finished_for(&record("job-b", "new", "loaded"), 0);
        assert_eq!(loaded.outcome, JobOutcome::Interrupted as i32);
        assert!(loaded.error_message.contains("opens it"), "{loaded:?}");
    }

    #[tokio::test]
    async fn a_succeeded_job_with_a_load_account_is_still_repaired() {
        let (_dir, paths) = paths();
        let records = Records::new(&paths);
        for (id, account, trust) in [
            (
                "job-a",
                Some("lodestore_r_0123456789abcdef0123".to_string()),
                None,
            ),
            ("job-t", None, Some(false)),
        ] {
            let mut held = record(id, "new", "done");
            held.account = account;
            held.trust_orig = trust;
            records.write(&mut held).unwrap();
        }
        let calls = AtomicUsize::new(0);
        let pending = |_: Record| -> BoxFuture<Repair> {
            calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Repair::Pending("the server is not reachable".into()) })
        };
        let open = pass_with(
            &paths,
            Duration::from_secs(5),
            None,
            &|_| JobState::Succeeded,
            &pending,
        )
        .await;
        assert_eq!((open, calls.load(Ordering::SeqCst)), (2, 2));
        assert!(records.load("job-a").unwrap().outcome.is_none());

        let interrupted = |_: Record| -> BoxFuture<Repair> {
            Box::pin(async {
                Repair::Done(Outcome {
                    code: "db_restore_interrupted".into(),
                    message: "interrupted".into(),
                    replaced: false,
                })
            })
        };
        let open = pass_with(
            &paths,
            Duration::from_secs(5),
            None,
            &|_| JobState::Succeeded,
            &interrupted,
        )
        .await;
        assert_eq!(open, 0);
        for id in ["job-a", "job-t"] {
            let after = records.load(id).unwrap();
            assert_eq!(after.outcome.unwrap().code, RESTORE_COMPLETE);
            assert_eq!((after.account, after.trust_orig), (None, None));
        }
    }

    #[test]
    fn gate_refuses_while_a_load_account_is_left() {
        let server = "7301234567890123456";
        let mut open = Record::new("job-a", "mariadb", "new", server, "shop_copy");
        open.account = Some("lodestore_r_0123456789abcdef0123".into());
        let refused = gate(std::slice::from_ref(&open), server, &["other"]).unwrap();
        assert_eq!(refused.error_code, "db_restore_pending");
        assert!(refused.error_message.contains("temporary account"));
        assert!(gate(std::slice::from_ref(&open), "1", &["other"]).is_none());

        open.account = None;
        open.trust_orig = Some(false);
        assert!(gate(std::slice::from_ref(&open), server, &["other"]).is_some());
        open.trust_orig = None;
        assert!(gate(std::slice::from_ref(&open), server, &["other"]).is_none());
    }

    #[tokio::test]
    async fn a_succeeded_job_is_never_repaired() {
        let (_dir, paths) = paths();
        let records = Records::new(&paths);
        records
            .write(&mut record("job-a", "new", "restoring"))
            .unwrap();
        let never = |_: Record| -> BoxFuture<Repair> { panic!("a succeeded job is repaired") };
        let open = pass_with(
            &paths,
            Duration::from_secs(5),
            None,
            &|_| JobState::Succeeded,
            &never,
        )
        .await;
        assert_eq!(open, 0);
        let after = records.load("job-a").unwrap();
        assert_eq!(after.step, "done");
        assert_eq!(after.outcome.unwrap().code, RESTORE_COMPLETE);

        for (n, state) in [JobState::Finished, JobState::Gone, JobState::Unknown]
            .into_iter()
            .enumerate()
        {
            let id = format!("job-{n}");
            records.write(&mut record(&id, "new", "restoring")).unwrap();
            let calls = AtomicUsize::new(0);
            let branch = |_: Record| -> BoxFuture<Repair> {
                calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { done() })
            };
            pass_with(
                &paths,
                Duration::from_secs(5),
                None,
                &|i| if i == id { state } else { JobState::Live },
                &branch,
            )
            .await;
            assert_eq!(calls.load(Ordering::SeqCst), 1, "{state:?}");
        }

        records
            .write(&mut record("job-r", "replace", "closed"))
            .unwrap();
        let calls = AtomicUsize::new(0);
        let branch = |_: Record| -> BoxFuture<Repair> {
            calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { done() })
        };
        pass_with(
            &paths,
            Duration::from_secs(5),
            None,
            &|i| {
                if i == "job-r" {
                    JobState::Succeeded
                } else {
                    JobState::Live
                }
            },
            &branch,
        )
        .await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "only a new database is spared"
        );
    }
}
