#[cfg(target_os = "linux")]
mod real_engine {
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use lodestore_agent::Paths;
    use lodestore_agent::db::pg::physical::{self, BackupSession, Preflight, StopResult};
    use lodestore_format::pg_physical::Lsn;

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
            let dir = tempfile::Builder::new()
                .prefix("lsphys")
                .tempdir_in("/tmp")
                .unwrap();
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
            let archive = dir.path().join("archive");
            std::fs::create_dir_all(&archive).unwrap();
            std::fs::set_permissions(&archive, std::fs::Permissions::from_mode(0o777)).unwrap();
            let command = format!("test ! -f {a}/%f && cp %p {a}/%f", a = archive.display());
            let mut all = vec![
                "archive_mode=on".to_string(),
                format!("archive_command={command}"),
                "checkpoint_timeout=30".to_string(),
            ];
            all.extend(settings.iter().map(ToString::to_string));
            let pg = TempPg::start_with(PgOptions {
                settings: all,
                encoding: encoding.map(ToString::to_string),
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
}
