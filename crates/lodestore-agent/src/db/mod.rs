//! Primitives for working with the database servers of this host: where a
//! password may come from, how clients are started, which client is used and
//! how a name reaches SQL or a connection string.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use lodestore_proto::agent::v1::JobFinished;

use crate::discovery;
use crate::jobs::failed;

pub(crate) mod clients;
pub(crate) mod credentials;
pub(crate) mod mysql;
pub mod pg;
pub(crate) mod process;
pub(crate) mod quote;
pub(crate) mod recovery;

pub use clients::ClientRoots;
pub use credentials::FilePolicy;

pub(crate) const REPLACE_STEP_TIMEOUT: Duration = Duration::from_secs(60);
pub(crate) const REPLACE_CRITICAL_BUDGET: Duration = Duration::from_secs(10 * 60);
pub(crate) const CRITICAL_DRAIN: Duration =
    Duration::from_secs(REPLACE_CRITICAL_BUDGET.as_secs() + 60);

/// What the agent does at start about database restores an earlier run left
/// unfinished: one repair pass over their records.
pub async fn repair_at_start(paths: &crate::Paths, db: &DbJobs, budget: Duration) {
    recovery::repair_at_start(paths, db, budget).await;
}

/// The repair that runs every `every` while the agent lives, for integration
/// tests that drive it themselves.
pub async fn repair_loop(
    paths: crate::Paths,
    hub: Arc<crate::jobs::JobHub>,
    shutdown: tokio_util::sync::CancellationToken,
    every: Duration,
) {
    recovery::repair_loop(paths, hub, shutdown, every).await;
}

/// A job that ends before or instead of a snapshot or a restored database.
pub(crate) type Refused = Box<JobFinished>;

pub(crate) fn refuse(code: &str, text: &str) -> Refused {
    Box::new(failed(code, text))
}

/// Switches only tests set: a job stops right after a step as if the agent
/// had been killed, and the server, the disk and the clock are replaced.
#[derive(Debug, Clone, Default)]
pub struct DbHooks {
    pub stop_after: Option<&'static str>,
    pub free_bytes: Option<u64>,
    pub sql_between_renames: Option<String>,
    pub sql_after_swap: Option<String>,
    /// SQL a MySQL replacement sends inside the batch that drops the
    /// triggers, right after its first statement; `{temp}` stands for the
    /// name of the temporary schema.
    pub sql_in_trigger_drop: Option<String>,
    /// The job of a MySQL replacement ends as a killed agent would this long
    /// after it sent the batch that drops the triggers, and leaves the client
    /// of the batch running.
    pub kill_in_trigger_drop: Option<Duration>,
    /// SQL a MySQL restore writes to the client of the load after the filter
    /// is done: bytes that reach the server past the filter.
    pub sql_past_filter: Option<String>,
    pub step_timeout: Option<Duration>,
    pub delay_after: Option<(&'static str, Duration)>,
    pub swap_attempts: Option<u32>,
    /// The record of a restore into a new database cannot be written or
    /// removed after `pg_restore` ended well, as if the state directory of
    /// the agent had failed. The record of a MySQL replacement cannot note
    /// that the triggers are about to be dropped.
    pub records_fail: bool,
    /// The opening of a restored database fails and the database stays closed.
    pub open_fails: bool,
    /// How old the oldest file in the WAL spool must be for the batcher to
    /// make a batch of it; the real value is 60 s.
    pub wal_batch_age: Option<Duration>,
    /// The least time between two WAL batches of one cluster; the real value
    /// is 15 s.
    pub wal_min_interval: Option<Duration>,
    /// The first wait after a refusal that is not about how often; the real
    /// value is 30 s, and the longest wait is twenty times it.
    pub wal_backoff: Option<Duration>,
    /// How long a base backup waits for its last WAL segment and its `.backup`
    /// file to reach the repository; the real value follows `archive_timeout`.
    pub pg_archive_wait: Option<Duration>,
    /// The `archive_command` a base backup expects the cluster to have; the
    /// real one is the agent's own, which a test cannot give a cluster.
    pub pg_archive_command: Option<String>,
}

/// What database jobs need of the host: where servers and clients are and
/// who may own a credentials file. Production uses [`DbJobs::system`].
#[derive(Debug, Clone)]
pub struct DbJobs {
    pub discovery: discovery::Config,
    pub clients: ClientRoots,
    pub file_policy: FilePolicy,
    pub hooks: DbHooks,
    pub critical: Arc<AtomicUsize>,
    pub stopping: Arc<AtomicBool>,
}

impl DbJobs {
    pub fn system() -> DbJobs {
        DbJobs {
            discovery: discovery::Config::system(),
            clients: ClientRoots::system(),
            file_policy: FilePolicy::system(),
            hooks: DbHooks::default(),
            critical: Arc::default(),
            stopping: Arc::default(),
        }
    }

    /// Steps past the point of no return of a replacement hold this; a
    /// stopping agent waits for the guards before it ends its clients.
    pub(crate) fn enter_critical(&self) -> Result<CriticalGuard, Refused> {
        self.critical.fetch_add(1, Ordering::SeqCst);
        let guard = CriticalGuard(Arc::clone(&self.critical));
        if self.stopping.load(Ordering::SeqCst) {
            return Err(refuse(
                "agent_stopped",
                "The agent is stopping, so the replacement was not started.",
            ));
        }
        Ok(guard)
    }

    pub(crate) fn critical_active(&self) -> bool {
        self.critical.load(Ordering::SeqCst) > 0
    }

    pub(crate) fn set_stopping(&self) {
        self.stopping.store(true, Ordering::SeqCst);
    }
}

pub(crate) struct CriticalGuard(Arc<AtomicUsize>);

impl Drop for CriticalGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use std::io;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, PoisonError};

    use super::credentials::FilePolicy;

    pub(crate) fn euid() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    pub(crate) fn tempdir() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        (tmp, root)
    }

    pub(crate) fn policy(root: &Path) -> FilePolicy {
        FilePolicy {
            owner: euid(),
            trust_from: root.to_path_buf(),
        }
    }

    pub(crate) fn file(dir: &Path, name: &str, content: &str, mode: u32) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    pub(crate) fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        file(dir, name, &format!("#!/bin/sh\n{body}\n"), 0o755)
    }

    /// A local repository with writer keys and the files of an enrolled
    /// agent, in `dir`.
    pub(crate) async fn local_agent(dir: &Path) -> crate::Paths {
        use lodestore_format::crypto::Entropy;
        use lodestore_format::keys::KdfCost;
        use lodestore_format::repo::{InitOptions, PendingInit};
        use lodestore_format::store::LocalFsStore;

        let repo_root = dir.join("repo");
        std::fs::create_dir_all(&repo_root).unwrap();
        let store = LocalFsStore::new(repo_root.clone());
        let mut entropy = Entropy::os();
        let pending = PendingInit::generate(
            &mut entropy,
            InitOptions {
                kdf: KdfCost {
                    memory_kib: 64,
                    iterations: 1,
                    parallelism: 1,
                },
                ..InitOptions::default()
            },
        )
        .unwrap();
        let config_hash = lodestore_format::config::config_hash(pending.config_bytes());
        let writer_keys = pending.read_keys().write_keys(config_hash).to_file_text();
        pending
            .commit(&store, b"test-password", &mut entropy)
            .await
            .unwrap();
        let paths = crate::Paths {
            config_dir: dir.join("etc"),
            state_dir: dir.join("var"),
        };
        crate::identity::write_private_file(&paths.writer_keys(), writer_keys.as_bytes()).unwrap();
        crate::identity::write_json_file(
            &paths.repository_json(),
            &serde_json::json!({
                "repository_id": "test",
                "backend": "local",
                "options": std::collections::BTreeMap::from([("path", repo_root.display().to_string())]),
            }),
        )
        .unwrap();
        paths
    }

    #[derive(Clone, Default)]
    pub(crate) struct LogBuf(Arc<Mutex<Vec<u8>>>);

    impl io::Write for LogBuf {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let mut inner = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            inner.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl LogBuf {
        pub(crate) fn capture(&self) -> tracing::subscriber::DefaultGuard {
            let buf = self.clone();
            tracing::subscriber::set_default(
                tracing_subscriber::fmt()
                    .with_writer(move || buf.clone())
                    .with_ansi(false)
                    .finish(),
            )
        }

        pub(crate) fn text(&self) -> String {
            let inner = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            String::from_utf8_lossy(&inner).into_owned()
        }
    }
}
