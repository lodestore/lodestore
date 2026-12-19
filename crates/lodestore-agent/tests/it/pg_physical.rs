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
            Rig::build(settings, encoding, false, &[])
        }

        /// The archive command is the helper of the agent, which talks to a
        /// listener the test starts in `dir()`.
        fn start_archiving(settings: &[&str]) -> Rig {
            Rig::build(settings, None, true, &[])
        }

        /// With `hba` rules in front of the ones of the cluster.
        fn start_archiving_with_hba(hba: &[&str]) -> Rig {
            Rig::build(&[], None, true, hba)
        }

        fn dir(&self) -> &Path {
            self._dir.path()
        }

        fn build(settings: &[&str], encoding: Option<&str>, helper: bool, hba: &[&str]) -> Rig {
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
}
