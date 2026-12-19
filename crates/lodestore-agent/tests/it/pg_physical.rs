#[cfg(target_os = "linux")]
mod real_engine {
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use std::sync::Arc;

    use lodestore_agent::Paths;
    use lodestore_agent::config::WalSettings;
    use lodestore_agent::db::DbJobs;
    use lodestore_agent::db::pg::archive_facts::{self, ArchiveFacts, Timing};
    use lodestore_agent::db::pg::physical::{self, BackupSession, Preflight, StopResult};
    use lodestore_agent::wal::Hooks;
    use lodestore_agent::wal::spool::Spool;
    use lodestore_format::pg_physical::Lsn;
    use lodestore_proto::agent::v1::PgArchiveFacts;
    use tokio_util::sync::CancellationToken;

    use crate::common::TestAgent;
    use crate::db_pg::{PgOptions, TempPg};

    struct Rig {
        _dir: tempfile::TempDir,
        pub pg: TempPg,
        pub agent: TestAgent,
        pub archive: PathBuf,
        pub command: String,
    }

    impl Rig {
        fn start() -> Rig {
            Rig::start_with(&[], None)
        }

        fn start_with(settings: &[&str], encoding: Option<&str>) -> Rig {
            Rig::build(settings, encoding, false, &[], false)
        }

        /// The archive command is the helper of the agent, which talks to a
        /// listener the test starts in `dir()`.
        fn start_archiving(settings: &[&str]) -> Rig {
            Rig::build(settings, None, true, &[], false)
        }

        /// As `start_archiving`, with `pg_wal` a link made by `initdb --waldir`.
        fn start_archiving_waldir() -> Rig {
            Rig::build(&[], None, true, &[], true)
        }

        /// With `hba` rules in front of the ones of the cluster.
        fn start_archiving_with_hba(hba: &[&str]) -> Rig {
            Rig::build(&[], None, true, hba, false)
        }

        fn dir(&self) -> &Path {
            self._dir.path()
        }

        fn build(
            settings: &[&str],
            encoding: Option<&str>,
            helper: bool,
            hba: &[&str],
            waldir: bool,
        ) -> Rig {
            let dir = tempfile::Builder::new()
                .prefix("lsphys")
                .tempdir_in("/tmp")
                .unwrap();
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
            let archive = dir.path().join("archive");
            std::fs::create_dir_all(&archive).unwrap();
            std::fs::set_permissions(&archive, std::fs::Permissions::from_mode(0o777)).unwrap();
            let command = if helper {
                format!(
                    "{} wal-archive --socket {} %p %f",
                    crate::common::agent_bin_in(dir.path()).display(),
                    dir.path().join("wal.sock").display()
                )
            } else {
                format!("test ! -f {a}/%f && cp %p {a}/%f", a = archive.display())
            };
            let mut all = vec![
                "archive_mode=on".to_string(),
                format!("archive_command={command}"),
                "checkpoint_timeout=30".to_string(),
            ];
            all.extend(settings.iter().map(ToString::to_string));
            let pg = TempPg::start_with(PgOptions {
                settings: all,
                encoding: encoding.map(ToString::to_string),
                hba_rules: hba.iter().map(ToString::to_string).collect(),
                waldir,
                ..PgOptions::default()
            });
            let agent = TestAgent {
                paths: Paths {
                    config_dir: dir.path().join("etc"),
                    state_dir: dir.path().join("var"),
                },
                agent_id: "agent-test".into(),
                repo_root: dir.path().join("repo"),
                password: String::new(),
            };
            Rig {
                _dir: dir,
                pg,
                agent,
                archive,
                command,
            }
        }

        async fn try_open(&self) -> Result<(BackupSession, Preflight), String> {
            physical::open_server(
                &self.agent.paths,
                &self.pg.jobs(),
                &self.pg.sysid(),
                &self.command,
            )
            .await
            .map_err(|e| format!("{}: {}", e.error_code, e.error_message))
        }

        async fn open(&self) -> (BackupSession, Preflight) {
            self.try_open().await.unwrap_or_else(|e| panic!("{e}"))
        }

        async fn backup(&self, label: &str) -> StopResult {
            let (mut session, _) = self.open().await;
            let timeout = session.start_timeout();
            session.start(label, timeout).await.unwrap();
            session.stop().await.unwrap()
        }

        fn archived(&self, name: &str) -> bool {
            self.archive.join(name).is_file()
        }

        fn walfile_before(&self, lsn: Lsn) -> String {
            self.pg.psql(
                "postgres",
                &format!("SELECT pg_walfile_name('{lsn}'::pg_lsn - 1)"),
            )
        }
    }

    async fn until(what: &str, done: impl Fn() -> bool) {
        for _ in 0..600 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("{what} did not happen in 60 s");
    }

    fn oid_of(pg: &TempPg, name: &str) -> u32 {
        pg.psql(
            "postgres",
            &format!("SELECT oid FROM pg_tablespace WHERE spcname = '{name}'"),
        )
        .parse()
        .unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL server binaries"]
    async fn start_stop_returns_a_label() {
        let rig = Rig::start();
        let (mut session, preflight) = rig.open().await;
        assert!(!preflight.standby);
        assert_eq!(preflight.wal_level, "replica");
        assert_eq!(preflight.sysid.to_string(), rig.pg.sysid());
        assert_eq!(preflight.seg_size, 16 << 20);
        assert_eq!(preflight.checkpoint_timeout_s, 30);
        assert_eq!(preflight.archive_command, rig.command);
        assert!(!preflight.restart_pending);
        assert_eq!(
            std::fs::canonicalize(&preflight.data_directory).unwrap(),
            std::fs::canonicalize(rig.pg.data_dir()).unwrap()
        );
        assert_eq!(preflight.config_files.len(), 3);

        let timeout = session.start_timeout();
        let start = session.start("lodestore job-1", timeout).await.unwrap();
        let stop = session.stop().await.unwrap();

        assert!(stop.parsed.start_lsn <= stop.lsn);
        assert!(start <= stop.lsn);
        assert!(stop.parsed.from_primary);
        assert_eq!(stop.parsed.label, "lodestore job-1");
        assert_eq!(stop.tli, 1);
        assert!(stop.spcmap.is_empty());
        assert_eq!(stop.end_file, rig.walfile_before(stop.lsn));
        assert!(String::from_utf8_lossy(&stop.label).starts_with("START WAL LOCATION: "));
        until("the end segment in the archive", || {
            rig.archived(&stop.end_file)
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL server binaries"]
    async fn a_cluster_that_does_not_archive_is_refused_with_the_statements() {
        let rig = Rig::start_with(&["archive_mode=off", "archive_command="], None);
        let refused = physical::open_server(
            &rig.agent.paths,
            &rig.pg.jobs(),
            &rig.pg.sysid(),
            &rig.command,
        )
        .await
        .err()
        .expect("a refusal");
        assert_eq!(refused.error_code, "pg_archive_not_configured");
        assert!(refused.error_detail["alter_system"].contains("archive_mode = 'on'"));
        assert!(refused.error_message.contains("restart"));

        let ours = Rig::start_with(&[], None);
        let other = physical::open_server(
            &ours.agent.paths,
            &ours.pg.jobs(),
            &ours.pg.sysid(),
            "/usr/local/bin/lodestore-agent wal-archive %p %f",
        )
        .await
        .err()
        .expect("a refusal");
        assert_eq!(other.error_code, "pg_archive_not_configured");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL server binaries"]
    async fn wal_level_minimal_is_refused() {
        let rig = Rig::start_with(
            &["wal_level=minimal", "max_wal_senders=0", "archive_mode=off"],
            None,
        );
        let refused = rig.try_open().await.err().expect("a refusal");
        assert!(refused.starts_with("pg_wal_level_minimal"), "{refused}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL server binaries"]
    async fn an_sql_error_aborts_the_backup() {
        let rig = Rig::start();
        let (mut session, _) = rig.open().await;
        let timeout = session.start_timeout();
        session.start("lodestore job-2", timeout).await.unwrap();
        let refused = session.raw("SELECT 1/0;").await.unwrap_err();
        assert_eq!(refused.error_code, "pg_backup_aborted");
        assert_eq!(
            session.ping().await.unwrap_err().error_code,
            "pg_backup_aborted"
        );
        drop(session);

        let stop = rig.backup("lodestore job-3").await;
        assert!(stop.parsed.start_lsn <= stop.lsn);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL server binaries"]
    async fn terminating_the_backend_aborts_the_backup() {
        let rig = Rig::start();
        let (mut session, _) = rig.open().await;
        let timeout = session.start_timeout();
        session.start("lodestore job-4", timeout).await.unwrap();
        session.ping().await.unwrap();
        assert_eq!(
            rig.pg.psql(
                "postgres",
                "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE application_name = 'lodestore'",
            ),
            "1"
        );
        assert_eq!(
            session.ping().await.unwrap_err().error_code,
            "pg_backup_aborted"
        );
        assert_eq!(
            session.stop().await.unwrap_err().error_code,
            "pg_backup_aborted"
        );

        let stop = rig.backup("lodestore job-5").await;
        assert!(stop.parsed.start_lsn <= stop.lsn);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL server binaries"]
    async fn role_timeouts_do_not_kill_the_backup() {
        let rig = Rig::start();
        rig.pg.psql(
            "postgres",
            &format!(
                "ALTER ROLE \"{}\" SET idle_session_timeout = '1s'",
                rig.pg.account
            ),
        );
        let (mut session, _) = rig.open().await;
        let timeout = session.start_timeout();
        session.start("lodestore job-6", timeout).await.unwrap();
        tokio::time::sleep(Duration::from_secs(3)).await;
        session.ping().await.unwrap();
        let stop = session.stop().await.unwrap();
        assert!(stop.parsed.start_lsn <= stop.lsn);
    }

    fn make_dir(pg: &TempPg, path: &Path) {
        std::fs::create_dir_all(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        if let Some((uid, gid)) = pg.account_ids() {
            std::os::unix::fs::chown(path, Some(uid), Some(gid)).unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL server binaries"]
    async fn tablespaces_are_listed_and_in_the_map() {
        let rig = Rig::start();
        let dir = rig.pg.tablespace_dir("ts_one");
        rig.pg.psql(
            "postgres",
            &format!("CREATE TABLESPACE ts_one LOCATION '{}'", dir.display()),
        );
        let oid = oid_of(&rig.pg, "ts_one");
        let (mut session, _) = rig.open().await;
        let timeout = session.start_timeout();
        session.start("lodestore job-7", timeout).await.unwrap();
        let listed = session.tablespaces().await.unwrap();
        assert_eq!(
            listed,
            vec![(oid, dir.as_os_str().as_encoded_bytes().to_vec())]
        );
        let stop = session.stop().await.unwrap();
        assert_eq!(
            stop.spcmap,
            format!("{oid} {}\n", dir.display()).into_bytes()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL server binaries"]
    async fn sql_ascii_paths_survive_byte_for_byte() {
        let rig = Rig::start_with(&[], Some("SQL_ASCII"));
        let mut bytes = rig
            .pg
            .data_dir()
            .parent()
            .unwrap()
            .as_os_str()
            .as_encoded_bytes()
            .to_vec();
        bytes.extend_from_slice(b"/ts_\xff");
        let dir = PathBuf::from(std::ffi::OsString::from_vec(bytes.clone()));
        make_dir(&rig.pg, &dir);
        let mut sql = Vec::new();
        sql.extend_from_slice(&bytes[..bytes.len() - 1]);
        let literal = String::from_utf8(sql).unwrap();
        rig.pg.psql(
            "postgres",
            &format!("CREATE TABLESPACE ts_raw LOCATION E'{literal}\\377'"),
        );
        let oid = oid_of(&rig.pg, "ts_raw");

        let (mut session, _) = rig.open().await;
        let timeout = session.start_timeout();
        session.start("lodestore job-8", timeout).await.unwrap();
        let listed = session.tablespaces().await.unwrap();
        assert_eq!(listed, vec![(oid, bytes.clone())]);
        let stop = session.stop().await.unwrap();
        let mut expected = format!("{oid} ").into_bytes();
        expected.extend_from_slice(&bytes);
        expected.push(b'\n');
        assert_eq!(stop.spcmap, expected);
        assert!(stop.parsed.from_primary);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL server binaries"]
    async fn a_switch_before_the_stop_names_the_segment_of_the_end_record() {
        let rig = Rig::start();
        let (mut session, _) = rig.open().await;
        let timeout = session.start_timeout();
        session.start("lodestore job-9", timeout).await.unwrap();
        rig.pg.psql("postgres", "SELECT pg_switch_wal()");
        let stop = session.stop().await.unwrap();
        assert_eq!(stop.end_file, rig.walfile_before(stop.lsn));
        until("the end segment in the archive", || {
            rig.archived(&stop.end_file)
        })
        .await;
    }

    fn account_gid() -> u32 {
        if rustix::process::geteuid().is_root() {
            65534
        } else {
            rustix::process::getegid().as_raw()
        }
    }

    struct Listener {
        spool: Arc<Spool>,
        stop: CancellationToken,
        socket: PathBuf,
    }

    impl Listener {
        async fn start(dir: &Path) -> Listener {
            let stop = CancellationToken::new();
            let mut hooks = Hooks::default();
            hooks.postgres_group = Arc::new(|| Some(account_gid()));
            hooks.free_space = Arc::new(|_| Ok((100 << 30, 100 << 30)));
            let socket = dir.join("wal.sock");
            let handle = lodestore_agent::wal::serve_with(
                WalSettings {
                    spool_dir: dir.join("spool"),
                    spool_max_bytes: 1 << 30,
                },
                socket.clone(),
                Duration::from_millis(200),
                stop.clone(),
                hooks,
            )
            .unwrap();
            let listener = Listener {
                spool: handle.spool,
                stop,
                socket,
            };
            until("the socket", || listener.socket.exists()).await;
            listener
        }

        async fn stop(&self) {
            self.stop.cancel();
            until("the socket to go", || !self.socket.exists()).await;
        }
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            self.stop.cancel();
        }
    }

    struct Collector {
        facts: ArchiveFacts,
        stop: CancellationToken,
    }

    impl Collector {
        fn start(
            rig: &Rig,
            spool: Option<Arc<Spool>>,
            jobs: DbJobs,
            expected: Option<String>,
        ) -> Collector {
            let stop = CancellationToken::new();
            let facts = archive_facts::spawn_with(
                rig.agent.paths.clone(),
                jobs,
                spool,
                stop.clone(),
                Timing {
                    every: Duration::from_secs(1),
                    discovery_every: Duration::from_secs(1),
                    query_timeout: Duration::from_secs(10),
                    expected_command: expected,
                },
            );
            Collector { facts, stop }
        }

        async fn wait_for(
            &self,
            what: &str,
            done: impl Fn(&PgArchiveFacts) -> bool,
        ) -> PgArchiveFacts {
            for _ in 0..900 {
                if let Some(found) = self.facts.current().into_iter().find(&done) {
                    return found;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            panic!("{what} did not show in 90 s: {:?}", self.facts.current());
        }
    }

    impl Drop for Collector {
        fn drop(&mut self) {
            self.stop.cancel();
        }
    }

    fn touch_wal(pg: &TempPg, table: &str) {
        pg.psql(
            "postgres",
            &format!("CREATE TABLE {table} AS SELECT generate_series(1, 1000) AS n"),
        );
        pg.psql("postgres", "SELECT pg_switch_wal()");
    }

    async fn registered(rig: &Rig, listener: &Listener) {
        touch_wal(&rig.pg, "first");
        until("the cluster in the spool registry", || {
            !listener.spool.clusters().is_empty()
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL server binaries"]
    async fn facts_of_an_archiving_cluster() {
        let rig = Rig::start_archiving(&[]);
        let listener = Listener::start(rig.dir()).await;
        registered(&rig, &listener).await;
        let collector = Collector::start(
            &rig,
            Some(Arc::clone(&listener.spool)),
            rig.pg.jobs(),
            Some(rig.command.clone()),
        );
        let facts = collector
            .wait_for("measured facts", |f| {
                f.unavailable_reason.is_empty()
                    && f.last_archived_age_s >= 0
                    && f.last_accept_age_s >= 0
                    && f.ready_count == 0
            })
            .await;
        assert_eq!(facts.server_id, rig.pg.sysid());
        assert!(facts.archive_mode_on && facts.archive_command_ours);
        assert!(facts.archive_library_empty && !facts.standby && !facts.restart_pending);
        assert_eq!(facts.wal_level, "replica");
        assert_eq!(facts.expected_archive_command, rig.command);
        assert_eq!(facts.failed_count, 0);
        assert!(facts.pg_wal_bytes > 0 && facts.pg_wal_fs_total_bytes > 0);
        assert!(facts.pg_wal_fs_free_bytes <= facts.pg_wal_fs_total_bytes);
        assert_eq!(facts.spool_limit_bytes, 1 << 30);
        assert!(facts.spool_same_fs, "the spool and pg_wal share /tmp");
        assert_eq!(facts.refusals_total, 0);
        assert_eq!(
            std::fs::canonicalize(&facts.data_dir).unwrap(),
            std::fs::canonicalize(rig.pg.data_dir()).unwrap()
        );
        assert!(!facts.last_archived_wal.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL server binaries"]
    async fn a_stalled_archive_shows_in_the_files() {
        let rig = Rig::start_archiving(&[]);
        let listener = Listener::start(rig.dir()).await;
        registered(&rig, &listener).await;
        let spool = Arc::clone(&listener.spool);
        let collector =
            Collector::start(&rig, Some(spool), rig.pg.jobs(), Some(rig.command.clone()));
        collector
            .wait_for("a quiet archive", |f| {
                f.ready_count == 0 && f.last_archived_age_s >= 0
            })
            .await;

        listener.stop().await;
        touch_wal(&rig.pg, "second");
        let stalled = collector
            .wait_for("a waiting file", |f| {
                f.ready_count >= 1 && f.last_failed_age_s >= 0 && f.oldest_ready_age_s >= 0
            })
            .await;
        let first = stalled.oldest_ready_age_s;
        let later = collector
            .wait_for("an older waiting file", |f| {
                f.ready_count >= 1 && f.oldest_ready_age_s >= first + 2
            })
            .await;
        assert!(later.failed_count > 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL server binaries"]
    async fn a_refused_login_keeps_the_cluster_and_its_files() {
        // pg_hba.conf rejects the login the agent is given, as after a change
        // of the rules; the archive path does not need that login.
        let rig = Rig::start_archiving_with_hba(&["local all backup reject"]);
        let listener = Listener::start(rig.dir()).await;
        registered(&rig, &listener).await;
        let (policy, _) = rig.pg.password_login(
            &rig.dir().join("secrets"),
            &rig.agent,
            ("backup", ""),
            "right",
        );
        let spool = Arc::clone(&listener.spool);
        listener.stop().await;
        touch_wal(&rig.pg, "second");

        let collector = Collector::start(
            &rig,
            Some(spool),
            TempPg::jobs_for(&[&rig.pg], policy),
            Some(rig.command.clone()),
        );
        let facts = collector
            .wait_for("the cluster with a reason", |f| {
                !f.unavailable_reason.is_empty() && f.ready_count >= 1
            })
            .await;
        assert_eq!(facts.server_id, rig.pg.sysid());
        assert!(
            !facts.unavailable_reason.contains("right"),
            "no password in the reason"
        );
        assert!(facts.oldest_ready_age_s >= 0);
        assert!(facts.pg_wal_bytes > 0 && facts.pg_wal_fs_total_bytes > 0);
        assert_eq!(facts.spool_limit_bytes, 1 << 30);
        assert_eq!(facts.last_archived_age_s, -1, "unmeasured, not zero");
        assert_eq!(
            std::fs::canonicalize(&facts.data_dir).unwrap(),
            std::fs::canonicalize(rig.pg.data_dir()).unwrap()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL server binaries"]
    async fn a_login_without_rights_is_measured_or_says_why() {
        let rig = Rig::start_archiving(&[]);
        let listener = Listener::start(rig.dir()).await;
        registered(&rig, &listener).await;
        let (policy, _) = rig.pg.password_login(
            &rig.dir().join("secrets"),
            &rig.agent,
            ("limited", ""),
            "right-pass",
        );
        let collector = Collector::start(
            &rig,
            Some(Arc::clone(&listener.spool)),
            TempPg::jobs_for(&[&rig.pg], policy),
            Some(rig.command.clone()),
        );
        let facts = collector
            .wait_for("the cluster", |f| f.server_id == rig.pg.sysid())
            .await;
        if facts.unavailable_reason.is_empty() {
            assert!(facts.last_archived_age_s >= -1);
        } else {
            assert_eq!(facts.last_archived_age_s, -1);
            assert_eq!(facts.last_failed_age_s, -1);
            assert!(!facts.unavailable_reason.contains("right-pass"));
        }
        assert!(facts.pg_wal_fs_total_bytes > 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL server binaries"]
    async fn a_cluster_without_the_agents_command_is_not_ours() {
        let rig = Rig::start();
        physical::set_agent_exe(&crate::common::agent_bin());
        let want =
            physical::archive_command_line(physical::agent_exe().unwrap()).unwrap_or_default();
        let collector = Collector::start(&rig, None, rig.pg.jobs(), None);
        let facts = collector
            .wait_for("the cluster", |f| {
                f.server_id == rig.pg.sysid() && f.unavailable_reason.is_empty()
            })
            .await;
        assert!(facts.archive_mode_on);
        assert!(!facts.archive_command_ours);
        assert_eq!(facts.expected_archive_command, want);
        assert!(facts.pg_wal_bytes > 0);
        assert_eq!(facts.spool_limit_bytes, 0, "no spool fact without a spool");
    }

    use std::collections::HashSet;
    use std::sync::Mutex;

    use lodestore_agent::db::DbHooks;
    use lodestore_agent::jobs::JobHub;
    use lodestore_agent::wal::batch::WalBatcher;
    use lodestore_format::crypto::BlobId;
    use lodestore_format::pg_physical::{
        backup_file_name, check_base_top, check_tablespaces, end_segment, find_backup_label,
        parse_backup_label, parse_tablespace_map, walfile_name,
    };
    use lodestore_format::reader::Reader;
    use lodestore_format::repo::Repository;
    use lodestore_format::source::{self, Meta};
    use lodestore_format::store::LocalFsStore;
    use lodestore_proto::agent::v1::agent_message::Body as AgentBody;
    use lodestore_proto::agent::v1::server_message::Body as ServerBody;
    use lodestore_proto::agent::v1::{
        AgentMessage, JobAssign, JobCancel, JobFinished, JobFinishedAck, JobOutcome, JobSpec,
        Limits, SourceInstance, SourceSelector,
    };

    use crate::common::{local_agent, snapshots};

    const SEG: u64 = 16 << 20;

    /// An agent over a cluster that archives through its helper: the hub, the
    /// batcher and a pump that answers every WAL batch the way the server
    /// does once it has linked the snapshot, and keeps what the agent sent.
    struct Stack {
        rig: Rig,
        agent: TestAgent,
        listener: Listener,
        hub: Arc<JobHub>,
        log: Arc<Mutex<Vec<AgentMessage>>>,
        stop: CancellationToken,
    }

    impl Stack {
        async fn start(rig: Rig) -> Stack {
            let jobs = rig.pg.jobs();
            Stack::start_with(rig, jobs, |_| {}).await
        }

        async fn start_with(rig: Rig, mut jobs: DbJobs, tune: impl FnOnce(&mut DbHooks)) -> Stack {
            let listener = Listener::start(rig.dir()).await;
            let agent = local_agent(&rig.dir().join("agent")).await;
            jobs.hooks.wal_batch_age = Some(Duration::from_secs(1));
            jobs.hooks.wal_min_interval = Some(Duration::from_secs(1));
            jobs.hooks.pg_archive_command = Some(rig.command.clone());
            tune(&mut jobs.hooks);
            let hub =
                JobHub::open_with_tick(&agent.paths, &agent.agent_id, Duration::from_millis(20))
                    .unwrap();
            hub.set_db(jobs);
            let stop = CancellationToken::new();
            WalBatcher::spawn(Arc::clone(&hub), Arc::clone(&listener.spool), stop.clone());
            let log: Arc<Mutex<Vec<AgentMessage>>> = Arc::default();
            tokio::spawn({
                let (hub, log, stop) = (Arc::clone(&hub), Arc::clone(&log), stop.clone());
                async move {
                    let mut batches = HashSet::new();
                    while !stop.is_cancelled() {
                        for message in hub.outbound() {
                            match &message.body {
                                Some(AgentBody::JobCreated(c)) => {
                                    batches.insert(c.job_id.clone());
                                }
                                Some(AgentBody::JobFinished(f)) if batches.contains(&f.job_id) => {
                                    hub.handle(ServerBody::JobFinishedAck(JobFinishedAck {
                                        job_id: f.job_id.clone(),
                                    }));
                                }
                                _ => {}
                            }
                            log.lock().unwrap().push(message);
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            });
            Stack {
                rig,
                agent,
                listener,
                hub,
                log,
                stop,
            }
        }

        fn assign(&self, id: &str, tune: impl FnOnce(&mut JobSpec)) {
            let mut spec = JobSpec {
                policy_name: "pitr".into(),
                source: Some(SourceSelector {
                    r#type: "postgres".into(),
                    mode: "physical".into(),
                    ..Default::default()
                }),
                instance: Some(SourceInstance {
                    key: format!("postgres-cluster/{}", self.rig.pg.sysid()),
                    vmid: 0,
                }),
                max_runtime_s: 600,
                ..Default::default()
            };
            tune(&mut spec);
            self.hub.handle(ServerBody::JobAssign(JobAssign {
                job_id: id.into(),
                spec: Some(spec),
                restore: None,
            }));
        }

        fn messages(&self) -> Vec<AgentMessage> {
            self.log.lock().unwrap().clone()
        }

        async fn finished(&self, id: &str) -> JobFinished {
            for _ in 0..2400 {
                let found = self.messages().iter().find_map(|m| match &m.body {
                    Some(AgentBody::JobFinished(f)) if f.job_id == id => Some(f.clone()),
                    _ => None,
                });
                if let Some(done) = found {
                    return done;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            panic!("{id} did not finish in 240 s");
        }

        async fn reader(&self) -> Reader<LocalFsStore> {
            let store = LocalFsStore::new(self.agent.repo_root.clone());
            let repo = Repository::open(&store, self.agent.password.as_bytes())
                .await
                .unwrap();
            Reader::open(store, repo.read_keys().duplicate(), repo.config()).unwrap()
        }

        /// `(id, key, meta)` of every snapshot in the repository.
        async fn catalog(&self) -> Vec<(BlobId, String, Meta)> {
            snapshots(&self.agent)
                .await
                .into_iter()
                .map(|e| {
                    let (key, meta) = source::decode(e.snapshot.source.as_ref()).unwrap();
                    (e.id, key.as_str().to_string(), meta)
                })
                .collect()
        }

        async fn bases(&self) -> Vec<(BlobId, Meta)> {
            let key = format!("postgres-cluster/{}", self.rig.pg.sysid());
            let mut found: Vec<_> = self
                .catalog()
                .await
                .into_iter()
                .filter(|(_, k, _)| *k == key)
                .map(|(id, _, meta)| (id, meta))
                .collect();
            found.sort_by_key(|(_, meta)| Lsn::parse(&meta["start_lsn"]));
            found
        }

        /// Whether a WAL batch in the repository holds a file of this name.
        async fn archived(&self, name: &str) -> bool {
            let wal = format!("postgres-wal/{}", self.rig.pg.sysid());
            let mut reader = self.reader().await;
            for (id, key, _) in self.catalog().await {
                if key == wal
                    && reader
                        .list_dir(&id, b"/wal")
                        .await
                        .unwrap()
                        .iter()
                        .any(|n| n.name == name.as_bytes())
                {
                    return true;
                }
            }
            false
        }

        async fn has_file(&self, id: &BlobId, path: &str) -> bool {
            let mut sink = Vec::new();
            self.reader()
                .await
                .dump_file(id, path.as_bytes(), &mut sink)
                .await
                .is_ok()
        }

        fn lodestore_sessions(&self) -> String {
            self.rig.pg.psql(
                "postgres",
                "SELECT count(*) FROM pg_stat_activity WHERE application_name = 'lodestore'",
            )
        }

        async fn no_backup_session(&self) {
            for _ in 0..100 {
                if self.lodestore_sessions() == "0" {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            panic!("the backup session of the agent is still open");
        }
    }

    impl Drop for Stack {
        fn drop(&mut self) {
            self.stop.cancel();
        }
    }

    fn position(log: &[AgentMessage], find: impl Fn(&AgentBody) -> bool) -> Vec<usize> {
        log.iter()
            .enumerate()
            .filter(|(_, m)| m.body.as_ref().is_some_and(&find))
            .map(|(at, _)| at)
            .collect()
    }

    fn is_base_job(body: &AgentBody, id: &str) -> Option<&'static str> {
        match body {
            AgentBody::JobAccepted(a) if a.job_id == id => Some("accepted"),
            AgentBody::JobFinished(f) if f.job_id == id => Some("finished"),
            _ => None,
        }
    }

    fn event_kinds(log: &[AgentMessage]) -> Vec<String> {
        log.iter()
            .filter_map(|m| match &m.body {
                Some(AgentBody::JobEvents(e)) => Some(e.events.clone()),
                _ => None,
            })
            .flatten()
            .map(|e| e.kind)
            .collect()
    }

    async fn read_file(reader: &mut Reader<LocalFsStore>, id: &BlobId, path: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        reader
            .dump_file(id, path.as_bytes(), &mut bytes)
            .await
            .unwrap();
        bytes
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL server binaries"]
    async fn a_base_backup_is_written_after_its_wal_is_in_the_repository() {
        let rig = Rig::start_archiving_waldir();
        let space = rig.pg.tablespace_dir("ts1");
        rig.pg.psql(
            "postgres",
            &format!("CREATE TABLESPACE ts1 LOCATION '{}'", space.display()),
        );
        rig.pg.psql(
            "postgres",
            "CREATE TABLE shop (id int, body text) TABLESPACE ts1; INSERT INTO shop SELECT g, md5(g::text) FROM generate_series(1, 5000) g",
        );
        let ts_oid = oid_of(&rig.pg, "ts1");
        let stack = Stack::start(rig).await;
        registered(&stack.rig, &stack.listener).await;

        stack.assign("base-1", |_| {});
        let done = stack.finished("base-1").await;
        assert!(
            done.outcome == JobOutcome::Succeeded as i32
                || done.outcome == JobOutcome::Warnings as i32,
            "{done:?}"
        );
        assert!(done.error_code.is_empty(), "{done:?}");
        assert!(!done.snapshot_id.is_empty());

        let log = stack.messages();
        assert!(
            position(&log, |b| matches!(b, AgentBody::JobRejected(_))).is_empty(),
            "no job was turned away as busy"
        );
        let accepted = position(&log, |b| is_base_job(b, "base-1") == Some("accepted"))[0];
        let ended = position(&log, |b| is_base_job(b, "base-1") == Some("finished"))[0];
        let wal_jobs = position(&log, |b| match b {
            AgentBody::JobCreated(c) => c.job_id != "base-1",
            _ => false,
        });
        let wal_ends = position(&log, |b| match b {
            AgentBody::JobFinished(f) => f.job_id != "base-1",
            _ => false,
        });
        assert!(
            wal_jobs
                .iter()
                .any(|created| *created > accepted && *created < ended),
            "a WAL batch was created while the base was running: {accepted} {wal_jobs:?} {ended}"
        );
        assert!(
            wal_ends.iter().any(|end| *end > accepted && *end < ended),
            "a WAL batch ended while the base was running: {accepted} {wal_ends:?} {ended}"
        );
        assert!(
            event_kinds(&log).contains(&"pg_spool_same_fs".to_string()),
            "the spool shares /tmp with pg_wal"
        );

        let bases = stack.bases().await;
        assert_eq!(bases.len(), 1);
        let (id, meta) = &bases[0];
        assert_eq!(meta.get("pg_layout").map(String::as_str), Some("1"));
        assert_eq!(meta.get("spool_same_fs").map(String::as_str), Some("true"));
        let mut reader = stack.reader().await;
        let top = reader.list_dir(id, b"/").await.unwrap();
        let checked = check_base_top(&top).unwrap();
        assert!(checked.tablespace_map.is_some() && checked.tablespaces.is_some());
        for empty in ["/data/pg_wal", "/data/pg_tblspc"] {
            assert!(
                reader
                    .list_dir(id, empty.as_bytes())
                    .await
                    .unwrap()
                    .is_empty(),
                "{empty} is stored empty"
            );
        }
        let data = reader.list_dir(id, b"/data").await.unwrap();
        find_backup_label(&data).unwrap();
        let wal = data.iter().find(|n| n.name == b"pg_wal").unwrap();
        assert!(wal.link_target.is_empty(), "the waldir link is not stored");
        let spaces = reader.list_dir(id, b"/tablespaces").await.unwrap();
        let listed: Vec<u32> = check_tablespaces(&spaces)
            .unwrap()
            .into_iter()
            .map(|(oid, _)| oid)
            .collect();
        assert_eq!(listed, vec![ts_oid]);
        let map = read_file(&mut reader, id, "/tablespace_map").await;
        assert_eq!(
            parse_tablespace_map(&map)
                .unwrap()
                .into_iter()
                .map(|(oid, _)| oid)
                .collect::<Vec<_>>(),
            vec![ts_oid]
        );

        let label = read_file(&mut reader, id, "/data/backup_label").await;
        let label = parse_backup_label(&label, Some(SEG)).unwrap();
        assert_eq!(meta["start_lsn"], label.start_lsn.to_string());
        let backup_file = backup_file_name(label.start_tli, label.start_lsn, SEG);
        let stop = Lsn::parse(&meta["stop_lsn"]).unwrap();
        let tli: u32 = meta["timeline"].parse().unwrap();
        let end_file = walfile_name(tli, end_segment(stop, SEG).unwrap(), SEG);
        assert!(stack.archived(&end_file).await, "{end_file} is in a batch");
        assert!(
            stack.archived(&backup_file).await,
            "{backup_file} is in a batch"
        );
        stack.no_backup_session().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL server binaries"]
    async fn a_base_whose_wal_never_arrives_leaves_no_snapshot() {
        let rig = Rig::start_archiving(&[]);
        let jobs = rig.pg.jobs();
        let stack = Stack::start_with(rig, jobs, |hooks| {
            hooks.pg_archive_wait = Some(Duration::from_secs(4));
        })
        .await;
        registered(&stack.rig, &stack.listener).await;
        stack.listener.stop().await;
        touch_wal(&stack.rig.pg, "after_stop");

        stack.assign("base-1", |_| {});
        let done = stack.finished("base-1").await;
        assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
        assert_eq!(done.error_code, "pg_base_wal_not_archived", "{done:?}");
        assert!(stack.bases().await.is_empty(), "no snapshot of the base");
        stack.no_backup_session().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL server binaries"]
    async fn a_link_in_the_data_directory_makes_the_base_incomplete() {
        let rig = Rig::start_archiving(&[]);
        let planted = rig.pg.data_dir().join("base/1/planted_link");
        std::os::unix::fs::symlink("/etc", &planted).unwrap();
        let stack = Stack::start(rig).await;
        registered(&stack.rig, &stack.listener).await;

        stack.assign("base-1", |_| {});
        let done = stack.finished("base-1").await;
        assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
        assert_eq!(done.error_code, "pg_base_incomplete", "{done:?}");
        assert!(done.error_message.contains("planted_link"), "{done:?}");
        assert!(stack.bases().await.is_empty());
        stack.no_backup_session().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL server binaries"]
    async fn a_cancelled_base_closes_its_session_and_writes_no_snapshot() {
        let rig = Rig::start_archiving(&[]);
        rig.pg.psql(
            "postgres",
            "CREATE TABLE bulk AS SELECT g, md5(g::text) || md5((g + 1)::text) AS filler FROM generate_series(1, 800000) g",
        );
        let stack = Stack::start(rig).await;
        registered(&stack.rig, &stack.listener).await;

        stack.assign("base-1", |spec| {
            spec.limits = Some(Limits {
                upload_rate_bps: 1 << 20,
                ..Default::default()
            });
        });
        until("the backup session", || stack.lodestore_sessions() != "0").await;
        tokio::time::sleep(Duration::from_secs(3)).await;
        stack.hub.handle(ServerBody::JobCancel(JobCancel {
            job_id: "base-1".into(),
        }));
        let done = stack.finished("base-1").await;
        assert_eq!(done.outcome, JobOutcome::Cancelled as i32, "{done:?}");
        assert!(stack.bases().await.is_empty());
        stack.no_backup_session().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL server binaries"]
    async fn two_bases_in_a_row_each_have_their_own_backup_file() {
        let rig = Rig::start_archiving(&[]);
        let stack = Stack::start(rig).await;
        registered(&stack.rig, &stack.listener).await;

        stack.assign("base-1", |_| {});
        let first = stack.finished("base-1").await;
        assert!(first.error_code.is_empty(), "{first:?}");
        stack.rig.pg.psql(
            "postgres",
            "CREATE TABLE later AS SELECT generate_series(1, 2000) AS n",
        );
        let file = stack
            .rig
            .pg
            .psql("postgres", "SELECT pg_relation_filepath('later')");
        stack.assign("base-2", |_| {});
        let second = stack.finished("base-2").await;
        assert!(second.error_code.is_empty(), "{second:?}");

        let bases = stack.bases().await;
        assert_eq!(bases.len(), 2);
        let mut reader = stack.reader().await;
        let mut starts = Vec::new();
        for (id, meta) in &bases {
            let label = read_file(&mut reader, id, "/data/backup_label").await;
            let label = parse_backup_label(&label, Some(SEG)).unwrap();
            starts.push(label.start_lsn);
            let name = backup_file_name(label.start_tli, label.start_lsn, SEG);
            assert!(stack.archived(&name).await, "{name} is in a batch");
            assert_eq!(meta["start_lsn"], label.start_lsn.to_string());
        }
        assert!(starts[0] < starts[1]);
        let path = format!("/data/{file}");
        let has = |id: BlobId| {
            let (stack, path) = (&stack, path.clone());
            async move { stack.has_file(&id, &path).await }
        };
        assert!(!has(bases[0].0).await, "the first base predates the table");
        assert!(has(bases[1].0).await, "the second base holds the table");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL server binaries"]
    async fn a_standby_is_refused_before_anything_is_walked() {
        let rig = Rig::start_archiving(&[]);
        touch_wal(&rig.pg, "seed");
        let standby = rig.pg.standby();
        let stack = Stack::start_with(rig, standby.jobs(), |_| {}).await;

        stack.assign("base-1", |_| {});
        let done = stack.finished("base-1").await;
        assert_eq!(done.outcome, JobOutcome::Failed as i32, "{done:?}");
        assert_eq!(done.error_code, "pg_standby_not_supported", "{done:?}");
        assert!(stack.bases().await.is_empty());
    }
}
