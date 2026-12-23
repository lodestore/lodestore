//! A restored PostgreSQL cluster: its directory, its configuration and its
//! first start, on a real PostgreSQL under a real systemd.

#[cfg(target_os = "linux")]
mod real {
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::time::{Duration, Instant};

    use lodestore_agent::jobs::pg_pitr::config::{argv_settings, settings};
    use lodestore_agent::jobs::pg_pitr::launch::{Cluster, Launch, Systemd, unit_name};
    use lodestore_agent::jobs::pg_pitr::layout::{
        Account, PitrDir, Place, control_data, finish_layout, seal,
    };
    use lodestore_proto::agent::v1::{PgPitrAction, PgPitrTarget, PgPitrTargetKind};

    use crate::db_pg::{PgOptions, TempPg, newest_bin};
    use crate::pitr_systemd::{command, port_base, postgres_ids, unmask_sandbox};
    use crate::update_systemd::{StopOnDrop, systemd_root};

    /// The point a restore point of `Source` is named by.
    const NAMED: &str = r"it's a \ point";

    fn dir_in_var_lib(prefix: &str) -> tempfile::TempDir {
        // Not under /tmp: a unit has a private one.
        let dir = tempfile::Builder::new()
            .prefix(prefix)
            .tempdir_in("/var/lib")
            .unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        dir
    }

    /// A cluster with a tablespace that archives its WAL, and a base backup
    /// of it laid out as a snapshot holds one.
    struct Source {
        pg: TempPg,
        dir: tempfile::TempDir,
        oid: String,
        /// Rows 1..=3 are committed before this point, row 4 after it.
        mark: String,
        /// The segment that holds row 5, after the last one a restore to
        /// `mark` needs.
        tail: String,
    }

    impl Source {
        fn new() -> Source {
            let dir = dir_in_var_lib("lodestore-pitr-source");
            let (archive, space) = (dir.path().join("archive"), dir.path().join("ts"));
            let stage = dir.path().join("stage");
            for path in [&archive, &space, &stage] {
                fs::create_dir(path).unwrap();
                chown(path, Some(65534), Some(65534)).unwrap();
            }
            let pg = TempPg::start_with(PgOptions {
                settings: vec![
                    "archive_mode=on".into(),
                    format!("archive_command=cp %p {}/%f", archive.display()),
                    "autovacuum=off".into(),
                ],
                ..Default::default()
            });
            let run = |sql: &str| pg.psql("postgres", sql);
            run(&format!(
                "CREATE TABLESPACE ts LOCATION '{}'",
                space.display()
            ));
            run("CREATE TABLE t (x int) TABLESPACE ts");
            let oid = run("SELECT oid FROM pg_tablespace WHERE spcname = 'ts'");
            let (uid, gid) = pg.account_ids().unwrap();
            let status = Command::new(newest_bin().join("pg_basebackup"))
                .arg("-h")
                .arg(&pg.socket_dir)
                .args(["-p", &pg.port.to_string(), "-U", &pg.account])
                .args(["--checkpoint=fast", "--wal-method=none", "-D"])
                .arg(stage.join("data"))
                .arg("-T")
                .arg(format!(
                    "{}={}",
                    space.display(),
                    stage.join("tablespaces").join(&oid).display()
                ))
                .env_clear()
                .env("LC_ALL", "C")
                .current_dir("/")
                .uid(uid)
                .gid(gid)
                .status()
                .unwrap();
            assert!(status.success(), "pg_basebackup failed");
            // A snapshot keeps no link, and the map at its root.
            fs::remove_file(stage.join("data/pg_tblspc").join(&oid)).unwrap();
            fs::write(
                stage.join("tablespace_map"),
                format!("{oid} {}\n", space.display()),
            )
            .unwrap();

            run("INSERT INTO t VALUES (1), (2), (3)");
            let mark = run("SELECT pg_current_wal_insert_lsn()");
            run(&format!("SELECT pg_create_restore_point($n${NAMED}$n$)"));
            run("INSERT INTO t VALUES (4)");
            run("SELECT pg_switch_wal()");
            run("INSERT INTO t VALUES (5)");
            let tail = run("SELECT pg_walfile_name(pg_current_wal_lsn())");
            run("SELECT pg_switch_wal()");
            let deadline = Instant::now() + Duration::from_secs(60);
            while !archive.join(&tail).is_file() {
                assert!(Instant::now() < deadline, "{tail} was not archived");
                std::thread::sleep(Duration::from_millis(100));
            }
            command(&[
                "cp",
                "-a",
                archive.to_str().unwrap(),
                stage.join("wal").to_str().unwrap(),
            ]);
            run("CHECKPOINT");
            Source {
                pg,
                dir,
                oid,
                mark,
                tail,
            }
        }

        fn stage(&self) -> PathBuf {
            self.dir.path().join("stage")
        }

        fn target(&self, kind: PgPitrTargetKind, action: PgPitrAction) -> PgPitrTarget {
            PgPitrTarget {
                major: 0,
                timeline: 1,
                kind: kind as i32,
                action: action as i32,
                lsn: self.mark.clone(),
                name: NAMED.into(),
                ..Default::default()
            }
        }

        /// Everything a copy could change of the source: its tablespace and
        /// its archive.
        fn untouched(&self) -> Vec<(PathBuf, u64, i64, i64)> {
            let mut seen = Vec::new();
            for top in ["archive", "ts"] {
                walk(&self.dir.path().join(top), &mut seen);
            }
            seen.sort();
            seen
        }
    }

    fn walk(path: &Path, seen: &mut Vec<(PathBuf, u64, i64, i64)>) {
        let meta = fs::symlink_metadata(path).unwrap();
        seen.push((path.into(), meta.len(), meta.mtime(), meta.mtime_nsec()));
        if meta.is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                walk(&entry.unwrap().path(), seen);
            }
        }
    }

    fn account() -> Account {
        let (uid, gid) = postgres_ids();
        Account {
            name: "postgres".into(),
            uid,
            gid,
        }
    }

    /// One restored copy: `<dir>` filled from the stage, not yet sealed.
    struct Copy {
        base: tempfile::TempDir,
        place: Place,
        dir: PitrDir,
        launch_unit: String,
        superuser: String,
        _stop: (StopOnDrop, StopOnDrop),
    }

    impl Copy {
        /// `n` tells the copies of one test process apart; `tune` sees the
        /// files as the restore left them.
        fn new(source: &Source, n: u64, tune: impl FnOnce(&Path)) -> Copy {
            unmask_sandbox();
            let base = dir_in_var_lib("lodestore-pitr-copy");
            let path = base.path().join("roots/copy");
            fs::create_dir(base.path().join("state")).unwrap();
            let dir = PitrDir::create(&path, &account()).unwrap();
            let stage = source.stage();
            let from = ["data", "tablespaces", "wal", "tablespace_map"].map(|p| stage.join(p));
            let status = Command::new("cp")
                .arg("-a")
                .args(from)
                .arg(&path)
                .status()
                .unwrap();
            assert!(status.success());
            tune(&path);
            let tail = (u64::from(std::process::id()) << 8) | n;
            let unit = unit_name(&format!("00000000-0000-7000-8000-{tail:012x}")).unwrap();
            let stop = (
                StopOnDrop(unit.clone()),
                StopOnDrop(format!("{unit}-probe")),
            );
            Copy {
                base,
                place: Place {
                    dir: path,
                    port: port_base() + n as u16,
                    account: account(),
                    bin: newest_bin(),
                },
                dir,
                launch_unit: unit,
                superuser: source.pg.account.clone(),
                _stop: stop,
            }
        }

        fn path(&self, rel: &str) -> PathBuf {
            self.place.dir.join(rel)
        }

        /// `finish_layout`, `pg_controldata` as postgres, the settings and
        /// `seal`: the launch of what that leaves.
        async fn seal(&self, target: &PgPitrTarget) -> Launch {
            finish_layout(&self.dir, &self.place).unwrap();
            let control = control_data(&self.place).await.unwrap();
            let all = settings(target, &self.place, &control);
            seal(&self.dir, &self.place, &all).unwrap();
            Launch {
                unit: self.launch_unit.clone(),
                dir: self.place.dir.clone(),
                bin_dir: self.place.bin.clone(),
                account: "postgres".into(),
                hidden: self.base.path().join("state"),
                settings: argv_settings(&all, target.kind()),
                systemd: Systemd::default(),
            }
        }

        fn log(&self) -> String {
            fs::read_to_string(self.path("postgres.log")).unwrap_or_default()
        }

        fn psql(&self, sql: &str) -> Result<String, String> {
            let out = Command::new(self.place.bin.join("psql"))
                .args(["-X", "-qAt", "-d", "postgres", "-U", &self.superuser])
                .arg("-h")
                .arg(self.path("run"))
                .args(["-p", &self.place.port.to_string(), "-c", sql])
                .output()
                .unwrap();
            let text = |b: &[u8]| String::from_utf8_lossy(b).trim().to_string();
            if out.status.success() {
                Ok(text(&out.stdout))
            } else {
                Err(text(&out.stderr))
            }
        }

        fn query(&self, sql: &str) -> String {
            self.psql(sql)
                .unwrap_or_else(|e| panic!("{sql}: {e}\n{}", self.log()))
        }

        fn wait_until(&self, what: &str, done: impl Fn() -> bool) {
            let deadline = Instant::now() + Duration::from_secs(90);
            while !done() {
                assert!(Instant::now() < deadline, "{what}:\n{}", self.log());
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }

    /// Whether `script` run by the account `postgres` fails.
    fn denied_to_postgres(script: &str) -> bool {
        !Command::new("runuser")
            .args(["-u", "postgres", "--", "sh", "-c", script])
            .current_dir("/")
            .status()
            .unwrap()
            .success()
    }

    /// What `postgres` must not be able to swap, before and during replay.
    fn assert_postgres_cannot_swap(copy: &Copy) {
        let dir = copy.place.dir.display().to_string();
        let segment = fs::read_dir(copy.path("wal"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        for script in [
            format!("rm -f {dir}/postgres.log"),
            format!("ln -sfn /etc/passwd {dir}/postgres.log"),
            format!("echo x >> {dir}/postgres.log"),
            format!("ln -sfn /etc/passwd {}", segment.display()),
            format!("echo x >> {}", segment.display()),
            format!("mv {dir} {dir}.moved"),
            format!("mv {dir}/data {dir}/data.moved"),
            format!("mv {dir}/run {dir}/run.moved"),
            format!("echo x >> {dir}/hba.conf"),
            format!("touch {dir}/new"),
        ] {
            assert!(denied_to_postgres(&script), "{script}");
        }
        let mut through_descriptor = vec![0; 1 << 20];
        let read = std::os::unix::fs::FileExt::read_at(copy.dir.log(), &mut through_descriptor, 0)
            .unwrap();
        let by_path = fs::read(copy.path("postgres.log")).unwrap();
        assert!(by_path.starts_with(&through_descriptor[..read]));
        assert_eq!(
            copy.dir.log().metadata().unwrap().ino(),
            fs::metadata(copy.path("postgres.log")).unwrap().ino()
        );
    }

    fn owner_and_mode(path: &Path) -> (u32, u32, u32) {
        let meta = fs::symlink_metadata(path).unwrap();
        (meta.uid(), meta.gid(), meta.mode() & 0o7777)
    }

    fn assert_layout(copy: &Copy, oid: &str) {
        let (uid, gid) = postgres_ids();
        for (rel, want) in [
            ("", (0, gid, 0o710)),
            ("data", (uid, gid, 0o700)),
            ("data/global", (uid, gid, 0o700)),
            ("data/global/pg_control", (uid, gid, 0o600)),
            ("data/postgresql.auto.conf", (uid, gid, 0o600)),
            ("data/recovery.signal", (uid, gid, 0o600)),
            ("data/tablespace_map", (uid, gid, 0o600)),
            ("tablespaces", (uid, gid, 0o700)),
            (&format!("tablespaces/{oid}"), (uid, gid, 0o700)),
            ("run", (uid, gid, 0o700)),
            ("wal", (0, gid, 0o750)),
            ("hba.conf", (0, gid, 0o640)),
            ("ident.conf", (0, gid, 0o640)),
            ("postgres.log", (0, 0, 0o600)),
        ] {
            assert_eq!(owner_and_mode(&copy.path(rel)), want, "{rel:?}");
        }
        for entry in fs::read_dir(copy.path("wal")).unwrap() {
            assert_eq!(owner_and_mode(&entry.unwrap().path()), (0, gid, 0o640));
        }
    }

    /// The settings the source could have, all of which the copy must not
    /// follow.
    fn hostile_config(dir: &Path, source_data: &Path) {
        let marker = |name: &str| format!("touch {}/run/{name}", dir.display());
        let append = |rel: &str, text: String| {
            let path = dir.join(rel);
            let old = fs::read_to_string(&path).unwrap();
            fs::write(path, format!("{old}\n{text}")).unwrap();
        };
        append(
            "data/postgresql.conf",
            format!(
                "log_error_verbosity = verbose\n\
                 log_timezone = 'Asia/Tokyo'\n\
                 unix_socket_group = 'lodestore_no_such_group'\n\
                 max_standby_archive_delay = -1\n\
                 max_wal_size = 20GB\n\
                 include '/nonexistent.conf'\n\
                 data_directory = '{}'\n\
                 listen_addresses = '*'\n\
                 port = 5432\n\
                 ssl = on\n\
                 recovery_target_time = '2000-01-01 00:00:00+00'\n\
                 archive_cleanup_command = '{}'\n\
                 recovery_end_command = '{}'\n\
                 primary_conninfo = 'host=127.0.0.1'\n\
                 synchronous_standby_names = '*'\n",
                source_data.display(),
                marker("cleanup"),
                marker("end"),
            ),
        );
        append(
            "data/postgresql.auto.conf",
            format!(
                "archive_mode = 'on'\narchive_command = '{}'\ninclude '/nonexistent2.conf'\n",
                marker("archive")
            ),
        );
    }

    #[tokio::test]
    #[ignore = "needs root and systemd as PID 1"]
    async fn pitr_systemd_layout_starts_an_isolated_copy_at_the_mark() {
        if !systemd_root() {
            return;
        }
        let source = Source::new();
        let copy = Copy::new(&source, 1, |dir| hostile_config(dir, source.pg.data_dir()));
        let before = source.untouched();
        let target = source.target(PgPitrTargetKind::Lsn, PgPitrAction::Pause);
        let launch = copy.seal(&target).await;
        assert_layout(&copy, &source.oid);
        assert_postgres_cannot_swap(&copy);

        let cluster = Cluster::start(&launch).await.unwrap();
        copy.wait_until("the copy does not pause", || {
            copy.psql("SELECT pg_is_wal_replay_paused()").as_deref() == Ok("t")
        });
        assert_eq!(
            copy.query("SELECT string_agg(x::text, ',' ORDER BY x) FROM t"),
            "1,2,3"
        );
        let setting = |name: &str| {
            copy.query(&format!(
                "SELECT reset_val FROM pg_settings WHERE name = '{name}'"
            ))
        };
        let run = copy.path("run").display().to_string();
        for (name, want) in [
            ("archive_mode", "off"),
            ("archive_command", ""),
            ("archive_library", ""),
            ("archive_cleanup_command", ""),
            ("recovery_end_command", ""),
            ("primary_conninfo", ""),
            ("synchronous_standby_names", ""),
            ("external_pid_file", ""),
            ("ssl", "off"),
            ("listen_addresses", "localhost"),
            ("unix_socket_directories", run.as_str()),
            ("max_logical_replication_workers", "0"),
            ("max_standby_archive_delay", "30000"),
            ("max_wal_size", "1024"),
            ("log_error_verbosity", "default"),
        ] {
            assert_eq!(setting(name), want, "{name}");
        }
        assert_eq!(
            fs::read_link(copy.path("data/pg_tblspc").join(&source.oid)).unwrap(),
            copy.path("tablespaces").join(&source.oid)
        );
        assert_postgres_cannot_swap(&copy);
        cluster.stop().await.unwrap();

        let log = copy.log();
        assert!(log.contains("pausing at the end of recovery"), "{log}");
        assert!(!log.contains("00000:"), "verbose lines:\n{log}");
        for line in log.lines().filter(|l| l.contains(" LOG: ")) {
            assert!(line.contains(" UTC ["), "{line}");
        }
        for marker in ["archive", "cleanup", "end"] {
            assert!(!copy.path("run").join(marker).exists(), "{marker} ran");
        }
        assert_eq!(source.untouched(), before);
        assert_eq!(source.pg.psql("postgres", "SELECT count(*) FROM t"), "5");

        // A restart by hand reads the files alone and stays isolated.
        for (name, want) in [
            ("archive_mode", "off"),
            ("archive_command", ""),
            ("archive_cleanup_command", ""),
            ("recovery_end_command", ""),
            ("synchronous_standby_names", ""),
        ] {
            let printed = command(&[
                "runuser",
                "-u",
                "postgres",
                "--",
                copy.place.bin.join("postgres").to_str().unwrap(),
                "-C",
                name,
                "-D",
                copy.path("data").to_str().unwrap(),
            ]);
            assert_eq!(printed, want, "{name}");
        }
    }

    #[tokio::test]
    #[ignore = "needs root and systemd as PID 1"]
    async fn pitr_systemd_layout_leaves_root_files_alone_after_seal() {
        if !systemd_root() {
            return;
        }
        let source = Source::new();
        let copy = Copy::new(&source, 2, |_| {});
        let victim = copy.base.path().join("victim");
        fs::create_dir(&victim).unwrap();
        fs::write(victim.join("file"), "root only\n").unwrap();
        fs::set_permissions(victim.join("file"), fs::Permissions::from_mode(0o600)).unwrap();
        let state = || {
            [victim.clone(), victim.join("file")].map(|p| {
                let meta = fs::metadata(&p).unwrap();
                let content = fs::read(&p).unwrap_or_default();
                (
                    content,
                    meta.uid(),
                    meta.mode(),
                    meta.mtime(),
                    meta.mtime_nsec(),
                )
            })
        };
        let before = state();
        let target = source.target(PgPitrTargetKind::Lsn, PgPitrAction::Pause);
        let launch = copy.seal(&target).await;

        let file = victim.join("file").display().to_string();
        for rel in ["data/postgresql.auto.conf", "data/recovery.signal"] {
            let path = copy.path(rel).display().to_string();
            assert!(!denied_to_postgres(&format!("ln -sfn {file} {path}")));
        }
        let run = copy.path("run").display().to_string();
        assert!(denied_to_postgres(&format!(
            "rmdir {run} && ln -s {} {run}",
            victim.display()
        )));

        // It may well fail to start; nothing outside the copy may change.
        if let Ok(cluster) = Cluster::start(&launch).await {
            tokio::time::sleep(Duration::from_secs(2)).await;
            cluster.stop().await.unwrap();
        }
        assert_eq!(state(), before);
    }

    #[tokio::test]
    #[ignore = "needs root and systemd as PID 1"]
    async fn pitr_systemd_layout_takes_no_copy_error_for_the_end_of_the_archive() {
        if !systemd_root() {
            return;
        }
        let source = Source::new();

        // A name that needs quoting; the missing `.history` of the next
        // timeline is no error.
        let copy = Copy::new(&source, 3, |_| {});
        let target = source.target(PgPitrTargetKind::Name, PgPitrAction::Promote);
        let launch = copy.seal(&target).await;
        let cluster = Cluster::start(&launch).await.unwrap();
        copy.wait_until("the copy does not promote", || {
            copy.psql("SELECT pg_is_in_recovery()").as_deref() == Ok("f")
        });
        assert_eq!(
            copy.query("SELECT string_agg(x::text, ',' ORDER BY x) FROM t"),
            "1,2,3"
        );
        cluster.stop().await.unwrap();

        // A file that is there and cannot be copied.
        let copy = Copy::new(&source, 4, |_| {});
        let target = source.target(PgPitrTargetKind::Latest, PgPitrAction::Promote);
        let launch = copy.seal(&target).await;
        let tail = copy.path("wal").join(&source.tail);
        chown(&tail, Some(0), Some(0)).unwrap();
        fs::set_permissions(&tail, fs::Permissions::from_mode(0o600)).unwrap();
        let cluster = Cluster::start(&launch).await.unwrap();
        copy.wait_until("the copy does not give up", || {
            copy.log().contains("FATAL:")
        });
        let log = copy.log();
        assert!(log.contains(&source.tail), "{log}");
        assert!(log.contains("exit code 200"), "{log}");
        assert!(!log.contains("archive recovery complete"), "{log}");
        cluster.stop().await.unwrap();
    }
}
