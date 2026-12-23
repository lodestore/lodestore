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
        /// Where the base backup ends.
        base_stop: String,
        /// Right before and right after the first restore point.
        named: (String, String),
        /// After the commit of rows 1..=3 and before the one of row 4.
        between: String,
    }

    impl Source {
        /// With a superuser `postgres`, as a packaged cluster has one.
        fn new() -> Source {
            Source::with(|pg| {
                pg.psql("postgres", "CREATE ROLE postgres SUPERUSER LOGIN");
            })
        }

        /// `before` runs before the base backup.
        fn with(before: impl FnOnce(&TempPg)) -> Source {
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
            before(&pg);
            let base_stop = base_backup(&pg, &stage, &space, &oid);

            run("INSERT INTO t VALUES (1), (2), (3)");
            let mark = run("SELECT pg_current_wal_insert_lsn()");
            let now = || {
                run("SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC', \
                     'YYYY-MM-DD HH24:MI:SS.US') || '+00:00'")
            };
            let point = format!("SELECT pg_create_restore_point($n${NAMED}$n$)");
            let before_point = now();
            run(&point);
            let named = (before_point, now());
            run("SELECT pg_sleep(0.05)");
            let between = now();
            run("SELECT pg_sleep(0.05)");
            run("INSERT INTO t VALUES (4)");
            // The same name again: recovery takes the first.
            run(&point);
            run("SELECT pg_switch_wal()");
            run("INSERT INTO t VALUES (5)");
            let tail = run("SELECT pg_walfile_name(pg_current_wal_lsn())");
            run("SELECT pg_switch_wal()");
            wait_archived(&archive.join(&tail));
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
                base_stop,
                named,
                between,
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

    /// `cp` makes the file before it has all of it.
    fn wait_archived(segment: &Path) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while !fs::metadata(segment).is_ok_and(|meta| meta.len() == 16 << 20) {
            assert!(
                Instant::now() < deadline,
                "{} was not archived",
                segment.display()
            );
            std::thread::sleep(Duration::from_millis(100));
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

    /// A base backup of `pg` into `stage`, laid out as a snapshot holds one;
    /// where it ended.
    fn base_backup(pg: &TempPg, stage: &Path, space: &Path, oid: &str) -> String {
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
                stage.join("tablespaces").join(oid).display()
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
        fs::remove_file(stage.join("data/pg_tblspc").join(oid)).unwrap();
        fs::write(
            stage.join("tablespace_map"),
            format!("{oid} {}\n", space.display()),
        )
        .unwrap();
        let manifest = fs::read_to_string(stage.join("data/backup_manifest")).unwrap();
        manifest
            .split_once("\"End-LSN\": \"")
            .and_then(|(_, rest)| rest.split_once('"'))
            .expect("a WAL range in the manifest")
            .0
            .to_string()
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
            // `pg_controldata` runs as postgres, which can change nothing yet.
            let data = self.path("data").display().to_string();
            for script in [
                format!("touch {data}/new"),
                format!("touch {data}/global/new"),
                format!("echo x >> {data}/global/pg_control"),
                format!("echo x >> {data}/PG_VERSION"),
            ] {
                assert!(denied_to_postgres(&script), "{script}");
            }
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

    /// A cluster made by the Debian tools, which keep its configuration in
    /// `/etc/postgresql`; dropped with the value.
    struct DebianCluster {
        major: String,
        name: String,
    }

    impl Drop for DebianCluster {
        fn drop(&mut self) {
            let _ = Command::new("pg_dropcluster")
                .args(["--stop", &self.major, &self.name])
                .status();
        }
    }

    #[tokio::test]
    #[ignore = "needs root and systemd as PID 1"]
    async fn pitr_systemd_layout_starts_a_copy_of_a_debian_cluster() {
        if !systemd_root() {
            return;
        }
        unmask_sandbox();
        let major = newest_bin()
            .parent()
            .unwrap()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let cluster = DebianCluster {
            major: major.clone(),
            name: format!("lodestore{}", std::process::id()),
        };
        let port = (port_base() + 10).to_string();
        command(&["pg_createcluster", &major, &cluster.name, "--port", &port]);
        command(&["pg_ctlcluster", &major, &cluster.name, "start"]);
        let etc = PathBuf::from(format!("/etc/postgresql/{major}/{}", cluster.name));
        let original = fs::read_to_string(etc.join("postgresql.conf")).unwrap();
        assert!(original.contains("include_dir = 'conf.d'"), "{original}");

        let stage = dir_in_var_lib("lodestore-pitr-debian");
        let (uid, gid) = postgres_ids();
        chown(stage.path(), Some(uid), Some(gid)).unwrap();
        let data = stage.path().join("data");
        command(&[
            "runuser",
            "-u",
            "postgres",
            "--",
            newest_bin().join("pg_basebackup").to_str().unwrap(),
            "-p",
            &port,
            "--checkpoint=fast",
            "--wal-method=fetch",
            "-D",
            data.to_str().unwrap(),
        ]);
        assert!(!data.join("postgresql.conf").exists());
        // As a snapshot keeps them: the WAL apart, `pg_wal` empty, the files
        // from outside the data directory in `config/`.
        let wal = stage.path().join("wal");
        fs::create_dir(&wal).unwrap();
        for entry in fs::read_dir(data.join("pg_wal")).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_file() {
                fs::rename(entry.path(), wal.join(entry.file_name())).unwrap();
            }
        }
        fs::create_dir(stage.path().join("config")).unwrap();
        for name in ["postgresql.conf", "pg_hba.conf", "pg_ident.conf"] {
            fs::copy(etc.join(name), stage.path().join("config").join(name)).unwrap();
        }
        drop(cluster);

        let base = dir_in_var_lib("lodestore-pitr-copy");
        let path = base.path().join("copy");
        fs::create_dir(base.path().join("state")).unwrap();
        let dir = PitrDir::create(&path, &account()).unwrap();
        let from = ["data", "wal", "config"].map(|p| stage.path().join(p));
        let status = Command::new("cp").arg("-a").args(from).arg(&path).status();
        assert!(status.unwrap().success());
        let place = Place {
            dir: path.clone(),
            port: port_base() + 11,
            account: account(),
            bin: newest_bin(),
        };
        let tail = (u64::from(std::process::id()) << 8) | 5;
        let unit = unit_name(&format!("00000000-0000-7000-8000-{tail:012x}")).unwrap();
        let _stop = (
            StopOnDrop(unit.clone()),
            StopOnDrop(format!("{unit}-probe")),
        );
        let warnings = finish_layout(&dir, &place).unwrap();
        assert!(
            warnings.len() == 1 && warnings[0].contains("conf.d"),
            "{warnings:?}"
        );
        let control = control_data(&place).await.unwrap();
        let target = PgPitrTarget {
            timeline: 1,
            kind: PgPitrTargetKind::Immediate as i32,
            action: PgPitrAction::Promote as i32,
            ..Default::default()
        };
        let all = settings(&target, &place, &control);
        seal(&dir, &place, &all).unwrap();
        let launch = Launch {
            unit,
            dir: path.clone(),
            bin_dir: place.bin.clone(),
            account: "postgres".into(),
            hidden: base.path().join("state"),
            settings: argv_settings(&all, target.kind()),
            systemd: Systemd::default(),
        };
        let cluster = Cluster::start(&launch).await.unwrap();
        let query = |sql: &str| {
            let out = Command::new(place.bin.join("psql"))
                .args(["-X", "-qAt", "-U", "postgres", "-d", "postgres", "-h"])
                .arg(path.join("run"))
                .args(["-p", &place.port.to_string(), "-c", sql])
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let deadline = Instant::now() + Duration::from_secs(90);
        while query("SELECT pg_is_in_recovery()") != "f" {
            assert!(
                Instant::now() < deadline,
                "{}",
                fs::read_to_string(path.join("postgres.log")).unwrap()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(
            query("SHOW data_directory"),
            path.join("data").display().to_string()
        );
        assert_eq!(query("SHOW archive_mode"), "off");
        cluster.stop().await.unwrap();
    }

    #[test]
    #[ignore = "needs root and systemd as PID 1"]
    fn pitr_systemd_layout_refuses_a_parent_its_owner_could_swap() {
        if !systemd_root() {
            return;
        }
        let base = dir_in_var_lib("lodestore-pitr-parent");
        let parent = base.path().join("pg");
        fs::create_dir(&parent).unwrap();
        let (uid, gid) = postgres_ids();
        chown(&parent, Some(uid), Some(gid)).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
        let refused = match PitrDir::create(&parent.join("copy"), &account()) {
            Ok(_) => panic!("a folder below one of postgres was taken"),
            Err(refused) => refused,
        };
        assert_eq!(refused.error_code, "pitr_directory_not_allowed");
        assert!(
            refused
                .error_message
                .starts_with(&format!("{} ", parent.display())),
            "{}",
            refused.error_message
        );
        assert!(!parent.join("copy").exists());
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

    /// The whole job, from the plan to the proof, over a snapshot of the stage
    /// of a `Source`.
    mod job {
        use std::net::TcpListener;
        use std::os::unix::fs::symlink;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        use lodestore_agent::db::{ClientRoots, DbJobs};
        use lodestore_agent::jobs::pg_pitr::{SPACE_HEADROOM, keep_stopping};
        use lodestore_format::fs::restore::SpaceReserve;
        use lodestore_format::pg_chain::{
            BackupEndFact, BaseFact, BatchFact, ChainFacts, HistoryFact, SegmentFact, plan_target,
        };
        use lodestore_format::pg_physical::{
            WalName, parse_backup_file, parse_backup_label, parse_history, parse_long_page_header,
            parse_pg_time, parse_wal_name,
        };

        use lodestore_agent::identity::Paths;
        use lodestore_agent::jobs::JobHub;
        use lodestore_agent::jobs::pg_pitr::launch::confinement_args;
        use lodestore_agent::jobs::pg_pitr::prove::wal_end;
        use lodestore_agent::jobs::pg_pitr::record::{PitrRecords, stop_unfinished};
        use lodestore_agent::jobs::restore::{
            PlanError, PlanSource, RestoreOptions, execute_with, run_restore_with,
        };
        use lodestore_format::pg_physical::Lsn;
        use lodestore_proto::agent::v1::agent_message::Body as AgentBody;
        use lodestore_proto::agent::v1::restore_spec::Target;
        use lodestore_proto::agent::v1::server_message::Body as ServerBody;
        use lodestore_proto::agent::v1::{
            JobCancel, JobFinished, JobFinishedAck, JobOutcome, JobPhaseKind, PgPitrResult,
            PgPitrState, RestorePlanBatch, RestoreSpec,
        };
        use prost::Message;
        use tokio_util::sync::CancellationToken;

        use super::*;
        use crate::db_pg::wait_all;
        use crate::pitr_systemd::fake_systemd_run;
        use crate::restore::{Fx, MemPlan, StoreFetcher};

        const SEGMENT: u64 = 16 << 20;

        /// Counts what was asked of the plan.
        struct Counted(MemPlan, Arc<AtomicUsize>);

        impl PlanSource for Counted {
            async fn next(&mut self) -> Result<Option<RestorePlanBatch>, PlanError> {
                self.1.fetch_add(1, Ordering::Relaxed);
                self.0.next().await
            }

            async fn reopen(&mut self) -> Result<(), PlanError> {
                self.0.reopen().await
            }
        }

        struct Run {
            done: JobFinished,
            phases: Vec<JobPhaseKind>,
            plan_calls: usize,
        }

        /// What one job is made of.
        struct Prepared {
            repository: Fx,
            spec: RestoreSpec,
            plan: Counted,
            fetch: StoreFetcher,
            calls: Arc<AtomicUsize>,
        }

        /// One job: an agent of its own and a folder to restore into.
        struct JobBed<'a> {
            // Stopped before the folders go.
            _stop: (StopOnDrop, StopOnDrop),
            source: &'a Source,
            base: tempfile::TempDir,
            /// The base backup and the WAL the job restores.
            stage: PathBuf,
            /// Where the client programs of PostgreSQL are looked for, when
            /// not on this system.
            clients: Option<ClientRoots>,
            unit: String,
            job_id: String,
            paths: Paths,
            target: PgPitrTarget,
            options: RestoreOptions,
        }

        impl<'a> JobBed<'a> {
            /// `n` tells the jobs of one test process apart.
            fn new(
                source: &'a Source,
                n: u64,
                kind: PgPitrTargetKind,
                action: PgPitrAction,
            ) -> JobBed<'a> {
                unmask_sandbox();
                let base = dir_in_var_lib("lodestore-pitr-job");
                let paths = Paths {
                    config_dir: base.path().join("config"),
                    state_dir: base.path().join("state"),
                };
                fs::create_dir(&paths.config_dir).unwrap();
                fs::create_dir(&paths.state_dir).unwrap();
                let roots = base.path().join("roots");
                fs::write(
                    paths.agent_yaml(),
                    format!(
                        "restore:\n  allowed_restore_roots: ['{}']\n",
                        roots.display()
                    ),
                )
                .unwrap();
                fs::set_permissions(paths.agent_yaml(), fs::Permissions::from_mode(0o600)).unwrap();

                let tail = (u64::from(std::process::id()) << 8) | n;
                let job_id = format!("00000000-0000-7000-8000-{tail:012x}");
                let unit = unit_name(&job_id).unwrap();
                let stop = (
                    StopOnDrop(unit.clone()),
                    StopOnDrop(format!("{unit}-probe")),
                );

                let sysid = source.pg.psql(
                    "postgres",
                    "SELECT system_identifier FROM pg_control_system()",
                );
                let version = source.pg.psql("postgres", "SHOW server_version_num");
                let major: u32 = version.parse::<u32>().unwrap() / 10_000;
                let mut target = source.target(kind, action);
                target.system_identifier = sysid.clone();
                target.major = major;
                target.directory = roots.join("copy").display().to_string();
                target.stop_lsn = source.base_stop.clone();
                target.min_end_lsn = match kind {
                    PgPitrTargetKind::Lsn => source.mark.clone(),
                    PgPitrTargetKind::Latest => {
                        let last = segments(&source.stage().join("wal")).pop().unwrap();
                        Lsn(segment_start(&last) + 1).to_string()
                    }
                    _ => source.base_stop.clone(),
                };
                target.time = source.between.clone();
                target.manifest = lodestore_format::pb::Snapshot {
                    source: Some(lodestore_format::pb::Source {
                        key: format!("postgres-cluster/{sysid}"),
                        meta: vec![lodestore_format::pb::SourceMeta {
                            key: "server_version".into(),
                            value: format!("{major}.0"),
                        }],
                    }),
                    ..Default::default()
                }
                .encode_to_vec();

                let mut options = RestoreOptions::default();
                options.pitr.poll = Duration::from_millis(200);
                options.pitr.first_port = port_base() + 20 + n as u16;
                JobBed {
                    _stop: stop,
                    source,
                    base,
                    stage: source.stage(),
                    clients: None,
                    unit,
                    job_id,
                    paths,
                    target,
                    options,
                }
            }

            fn dir(&self) -> PathBuf {
                PathBuf::from(&self.target.directory)
            }

            fn log(&self) -> String {
                fs::read_to_string(self.dir().join("postgres.log")).unwrap_or_default()
            }

            /// A query to the restored copy over its socket.
            fn query(&self, port: u32, sql: &str) -> String {
                let out = Command::new(newest_bin().join("psql"))
                    .args([
                        "-X",
                        "-qAt",
                        "-d",
                        "postgres",
                        "-U",
                        &self.source.pg.account,
                    ])
                    .arg("-h")
                    .arg(self.dir().join("run"))
                    .args(["-p", &port.to_string(), "-c", sql])
                    .output()
                    .unwrap();
                let error = String::from_utf8_lossy(&out.stderr);
                assert!(out.status.success(), "{sql}: {error}\n{}", self.log());
                String::from_utf8_lossy(&out.stdout).trim().to_string()
            }

            fn rows(&self, port: u32) -> String {
                self.query(
                    port,
                    "SELECT coalesce(string_agg(x::text, ',' ORDER BY x), '') FROM t",
                )
            }

            async fn run(&self) -> Run {
                self.run_with(|_| {}, |_| {}).await
            }

            /// The hub of the agent of this job.
            fn hub(&self) -> Arc<JobHub> {
                let hub =
                    JobHub::open_with_tick(&self.paths, "pitr", Duration::from_millis(20)).unwrap();
                if let Some(clients) = &self.clients {
                    let mut db = DbJobs::system();
                    db.clients = clients.clone();
                    hub.set_db(db);
                }
                hub
            }

            /// Backs up the stage as it is now, changed by `tune`.
            async fn prepare(&self, tune: impl FnOnce(&Path)) -> Prepared {
                const ROOTS: [&str; 4] = ["data", "tablespaces", "wal", "tablespace_map"];
                let stage = self.stage.clone();
                let fx = Fx::of(|src| {
                    fs::create_dir_all(src).unwrap();
                    let status = Command::new("cp")
                        .arg("-a")
                        .args(ROOTS.map(|p| stage.join(p)))
                        .arg(src)
                        .status()
                        .unwrap();
                    assert!(status.success());
                    tune(src);
                })
                .await;
                let (plan, mut spec) = super::super::plan::plan_of_roots(&fx, &ROOTS).await;
                spec.target = Some(Target::Postgres(self.target.clone()));
                let fetch = StoreFetcher::new(&fx);
                let calls = Arc::new(AtomicUsize::new(0));
                Prepared {
                    plan: Counted(plan, calls.clone()),
                    calls,
                    spec,
                    fetch,
                    repository: fx,
                }
            }

            /// Starts the job; the repository has to be kept until it ends.
            fn start(&self, hub: &Arc<JobHub>, job: Prepared) -> Fx {
                let Prepared {
                    spec,
                    plan,
                    fetch,
                    repository,
                    ..
                } = job;
                let options = self.options.clone();
                hub.start_restore_with(self.job_id.clone(), spec, move |ctx, spec| {
                    run_restore_with(&ctx, spec, plan, fetch, &options)
                });
                repository
            }

            /// Backs up the stage as it is now, changed by `tune`, and runs
            /// the job over it.
            async fn run_with(
                &self,
                tune: impl FnOnce(&Path),
                fetching: impl FnOnce(&mut StoreFetcher),
            ) -> Run {
                let mut job = self.prepare(tune).await;
                fetching(&mut job.fetch);
                let calls = job.calls.clone();
                let hub = self.hub();
                let _repository = self.start(&hub, job);
                let (done, messages) = wait_all(&hub, &self.job_id).await;
                let phases = messages
                    .iter()
                    .filter_map(|m| match &m.body {
                        Some(AgentBody::JobPhase(p)) => Some(p.phase()),
                        _ => None,
                    })
                    .collect();
                Run {
                    done,
                    phases,
                    plan_calls: calls.load(Ordering::Relaxed),
                }
            }

            fn result(&self, run: &Run) -> PgPitrResult {
                run.done
                    .restore
                    .as_ref()
                    .and_then(|r| r.pitr.clone())
                    .unwrap_or_else(|| panic!("no result: {}", run.done.error_message))
            }

            fn succeeded(&self, run: &Run) -> PgPitrResult {
                assert_eq!(
                    run.done.outcome,
                    JobOutcome::Succeeded as i32,
                    "{} {}\n{}",
                    run.done.error_code,
                    run.done.error_message,
                    self.log()
                );
                let result = self.result(run);
                assert_eq!(result.directory, self.target.directory);
                let reached = Lsn::parse(&result.reached_lsn).unwrap();
                assert!(reached >= Lsn::parse(&self.target.min_end_lsn).unwrap());
                result
            }

            /// The job failed with `code`, the copy does not run and its
            /// files and log are kept.
            fn refused_and_kept(&self, run: &Run, code: &str) -> String {
                let message = self.refused(run, code);
                assert!(!active(&self.unit), "the unit is active");
                let running = Command::new("pgrep")
                    .args(["-f", "--", &format!("-D {}/data", self.dir().display())])
                    .output()
                    .unwrap();
                assert!(!running.status.success(), "the copy runs");
                assert!(self.dir().join("data").is_dir());
                assert!(self.dir().join("postgres.log").is_file());
                message
            }

            fn refused(&self, run: &Run, code: &str) -> String {
                assert_eq!(run.done.outcome, JobOutcome::Failed as i32);
                assert_eq!(
                    run.done.error_code,
                    code,
                    "{}\n{}",
                    run.done.error_message,
                    self.log()
                );
                run.done.error_message.clone()
            }
        }

        fn active(unit: &str) -> bool {
            let state = command(&["systemctl", "show", "-p", "ActiveState", "--value", unit]);
            !matches!(state.as_str(), "inactive" | "failed")
        }

        fn segment_start(name: &str) -> u64 {
            let part = |at: usize| u64::from_str_radix(&name[at..at + 8], 16).unwrap();
            (part(8) * 256 + part(16)) * SEGMENT
        }

        /// The segments in `wal`, in the order of their names.
        fn segments(wal: &Path) -> Vec<String> {
            let mut names: Vec<String> = fs::read_dir(wal)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .filter(|name| name.len() == 24)
                .collect();
            names.sort();
            names
        }

        impl Source {
            /// Closes the segment in use and adds it, and those before it, to
            /// the stage.
            fn close_segment(&self) -> String {
                let run = |sql: &str| self.pg.psql("postgres", sql);
                // A segment without a record is never closed.
                run("SELECT pg_logical_emit_message(false, 'close', '')");
                let last = run("SELECT pg_walfile_name(pg_current_wal_insert_lsn())");
                run("SELECT pg_switch_wal()");
                self.stage_wal_up_to(&last);
                last
            }

            /// Two more segments, each with records far into it.
            fn write_two_segments(&self) -> (String, String) {
                let run = |sql: &str| self.pg.psql("postgres", sql);
                run("SELECT pg_switch_wal()");
                let insert = "INSERT INTO t SELECT generate_series(100, 40000)";
                run(insert);
                let middle = self.close_segment();
                run(insert);
                (middle, self.close_segment())
            }

            /// Adds to the WAL of the stage what the source archived up to the
            /// segment `last`.
            fn stage_wal_up_to(&self, last: &str) {
                wait_archived(&self.dir.path().join("archive").join(last));
                let wal = self.stage().join("wal");
                for entry in fs::read_dir(self.dir.path().join("archive")).unwrap() {
                    let path = entry.unwrap().path();
                    let name = path.file_name().unwrap().to_str().unwrap().to_string();
                    if name.len() == 24 && name.as_str() <= last && !wal.join(&name).exists() {
                        command(&["cp", "-a", path.to_str().unwrap(), wal.to_str().unwrap()]);
                    }
                }
            }

            /// Row 6, then one record that starts in its segment and ends
            /// after it: the last file of the archive is full and not closed.
            fn fill_to_the_end(&self) -> String {
                let run = |sql: &str| self.pg.psql("postgres", sql);
                run("INSERT INTO t VALUES (6)");
                let full = run("SELECT pg_walfile_name(pg_current_wal_insert_lsn())");
                run("SELECT pg_logical_emit_message(false, 'fill', repeat('x', 17000000))");
                run("CHECKPOINT");
                self.stage_wal_up_to(&full);
                full
            }
        }

        fn assert_phases(run: &Run) {
            let mut seen = run.phases.clone();
            seen.retain(|p| {
                [
                    JobPhaseKind::RestorePlan,
                    JobPhaseKind::RestoreFiles,
                    JobPhaseKind::PgReplay,
                ]
                .contains(p)
            });
            seen.dedup();
            assert_eq!(
                seen,
                [
                    JobPhaseKind::RestorePlan,
                    JobPhaseKind::RestoreFiles,
                    JobPhaseKind::PgReplay
                ],
                "{:?}",
                run.phases
            );
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_target_lsn_pauses_at_the_mark() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            let before = source.untouched();
            let bed = JobBed::new(&source, 1, PgPitrTargetKind::Lsn, PgPitrAction::Pause);
            let run = bed.run().await;
            let result = bed.succeeded(&run);
            assert_eq!(result.state(), PgPitrState::Paused);
            assert_eq!(result.timeline, 1);
            assert_eq!(bed.rows(result.port), "1,2,3");
            assert_eq!(bed.query(result.port, "SELECT pg_is_in_recovery()"), "t");
            assert_phases(&run);
            assert_eq!(source.untouched(), before);
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_target_pause_with_serializable_as_the_default() {
            if !systemd_root() {
                return;
            }
            // Hot standby refuses every query of a serializable transaction.
            for (n, scope) in [
                (52, "SYSTEM"),
                (53, "ROLE postgres"),
                (54, "DATABASE postgres"),
            ] {
                let source = Source::with(|pg| {
                    pg.psql("postgres", "CREATE ROLE postgres SUPERUSER LOGIN");
                    let set = |setting: &str| {
                        pg.psql("postgres", &format!("ALTER {scope} SET {setting}"));
                    };
                    set("default_transaction_isolation = 'serializable'");
                    // On the database it would also end the queries of this test.
                    if !scope.starts_with("DATABASE") {
                        set("statement_timeout = '1ms'");
                    }
                });
                let bed = JobBed::new(&source, n, PgPitrTargetKind::Lsn, PgPitrAction::Pause);
                let result = bed.succeeded(&bed.run().await);
                assert_eq!(result.state(), PgPitrState::Paused, "{scope}");
            }
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_red_paused_copy_that_does_not_answer() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            let mut bed = JobBed::new(&source, 55, PgPitrTargetKind::Lsn, PgPitrAction::Pause);
            // Longer than the paused startup process sleeps between two looks.
            bed.options.pitr.stall = Duration::from_secs(8);
            clients_with_psql(&mut bed, "exit 2");
            let run = bed.run().await;
            let message = bed.refused_and_kept(&run, "pitr_stalled");
            assert!(message.contains("paused at the target"), "{message}");
            assert!(bed.log().contains("pausing at the end of recovery"));
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_target_latest_replays_the_whole_archive() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            // The last file was closed by a switch.
            let bed = JobBed::new(&source, 2, PgPitrTargetKind::Latest, PgPitrAction::Promote);
            let result = bed.succeeded(&bed.run().await);
            assert_eq!(result.state(), PgPitrState::Promoted);
            assert_eq!(result.timeline, 2);
            assert_eq!(bed.rows(result.port), "1,2,3,4,5");
            let end = Lsn(segment_start(&source.tail) + SEGMENT);
            assert!(Lsn::parse(&result.reached_lsn).unwrap() >= end);

            // The last file is full, and its last record goes on in a file
            // that was never archived.
            let full = source.fill_to_the_end();
            let bed = JobBed::new(&source, 3, PgPitrTargetKind::Latest, PgPitrAction::Promote);
            assert_eq!(
                bed.target.min_end_lsn,
                Lsn(segment_start(&full) + 1).to_string()
            );
            let result = bed.succeeded(&bed.run().await);
            assert_eq!(result.state(), PgPitrState::Promoted);
            assert_eq!(bed.rows(result.port), "1,2,3,4,5,6");
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_target_immediate_needs_only_the_base() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            let end = source.pg.psql(
                "postgres",
                &format!("SELECT pg_walfile_name('{}')", source.base_stop),
            );
            let bed = JobBed::new(&source, 4, PgPitrTargetKind::Immediate, PgPitrAction::Pause);
            let run = bed
                .run_with(
                    |src| {
                        for entry in fs::read_dir(src.join("wal")).unwrap() {
                            let path = entry.unwrap().path();
                            let name = path.file_name().unwrap().to_str().unwrap().to_string();
                            if name.len() == 24 && name > end {
                                fs::remove_file(path).unwrap();
                            }
                        }
                    },
                    |_| {},
                )
                .await;
            let result = bed.succeeded(&run);
            assert_eq!(result.state(), PgPitrState::Paused);
            assert_eq!(bed.rows(result.port), "");
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_target_time_promotes_before_the_next_commit() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            let bed = JobBed::new(&source, 5, PgPitrTargetKind::Time, PgPitrAction::Promote);
            let result = bed.succeeded(&bed.run().await);
            assert_eq!(result.state(), PgPitrState::Promoted);
            assert_eq!(bed.rows(result.port), "1,2,3");
            assert!(result.reached_time.ends_with("+00:00"), "{result:?}");
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_target_name_takes_the_first_point_of_that_name() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            let bed = JobBed::new(&source, 6, PgPitrTargetKind::Name, PgPitrAction::Pause);
            let result = bed.succeeded(&bed.run().await);
            assert_eq!(result.state(), PgPitrState::Paused);
            assert_eq!(bed.rows(result.port), "1,2,3");
            let (from, to) = &source.named;
            let first = source.pg.psql(
                "postgres",
                &format!(
                    "SELECT '{}'::timestamptz BETWEEN '{from}' AND '{to}'",
                    result.reached_time
                ),
            );
            assert_eq!(first, "t", "{} {:?}", result.reached_time, source.named);
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_target_wal_end_is_the_end_of_the_last_whole_record() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            let run = |sql: &str| source.pg.psql("postgres", sql);
            // Records over the whole first half of one file, closed by a switch.
            run("SELECT pg_switch_wal()");
            run("INSERT INTO t SELECT generate_series(1, 20000)");
            let closed = run("SELECT pg_walfile_name(pg_current_wal_insert_lsn())");
            run("SELECT pg_switch_wal()");
            source.stage_wal_up_to(&closed);
            let after = run("SELECT pg_current_wal_insert_lsn()");
            let full = source.fill_to_the_end();

            let dir = dir_in_var_lib("lodestore-pitr-waldump");
            let copy = |name: &str, spoil: fn(Vec<u8>) -> Vec<u8>| {
                let from = source.stage().join("wal").join(name);
                let to = dir.path().join(name);
                fs::write(&to, spoil(fs::read(from).unwrap())).unwrap();
                fs::set_permissions(&to, fs::Permissions::from_mode(0o644)).unwrap();
            };
            copy(&closed, |b| b);
            copy(&full, |b| b);
            let dir_path = dir.path();
            let end = |name: String| async move {
                wal_end(&newest_bin(), &account(), dir_path, &name).await
            };
            assert_eq!(
                end(closed.clone()).await.unwrap(),
                Lsn(segment_start(&closed) + SEGMENT)
            );
            // The last whole record is row 6, before the one that goes on.
            let whole = end(full.clone()).await.unwrap();
            assert!(whole >= Lsn::parse(&after).unwrap(), "{whole}");
            assert!(whole < Lsn(segment_start(&full) + SEGMENT), "{whole}");

            copy(&closed, |mut b| {
                b[512 << 10..(512 << 10) + 64].fill(0xAB);
                b
            });
            end(closed.clone()).await.unwrap_err();
            copy(&closed, |_| Vec::new());
            end(closed.clone()).await.unwrap_err();
            fs::remove_file(dir_path.join(&closed)).unwrap();
            end(closed).await.unwrap_err();
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_target_port_taken_meanwhile_is_left_alone() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            let bed = JobBed::new(&source, 7, PgPitrTargetKind::Lsn, PgPitrAction::Pause);
            let first = bed.options.pitr.first_port;
            let holder = Arc::new(Mutex::new(None));
            let held = holder.clone();
            let run = bed
                .run_with(
                    |_| {},
                    move |fetch| {
                        fetch.hook = Some(Box::new(move |call| {
                            if call == 1 {
                                let listener = TcpListener::bind(("127.0.0.1", first)).unwrap();
                                *held.lock().unwrap() = Some(listener);
                            }
                        }));
                    },
                )
                .await;
            assert!(holder.lock().unwrap().is_some(), "the port was not taken");
            let result = bed.succeeded(&run);
            let port = u32::from(first) + 1;
            assert_eq!(result.port, port);
            let conf = fs::read_to_string(bed.dir().join("data/postgresql.auto.conf")).unwrap();
            assert!(conf.contains(&format!("\nport = '{port}'\n")), "{conf}");
            assert_eq!(bed.query(result.port, "SHOW port"), port.to_string());
        }

        /// Changes bytes a megabyte into the file `name` of the restored WAL.
        fn corrupt(src: &Path, name: &str) {
            let path = src.join("wal").join(name);
            let mut bytes = fs::read(&path).unwrap();
            bytes[1 << 20..(1 << 20) + 64].fill(0xAB);
            fs::write(path, bytes).unwrap();
        }

        fn two_segments_bed<'a>(source: &'a Source, n: u64) -> JobBed<'a> {
            JobBed::new(source, n, PgPitrTargetKind::Latest, PgPitrAction::Promote)
        }

        /// Recovery ran out of WAL before the end of the archive.
        fn assert_short(bed: &JobBed, run: &Run) {
            let message = bed.refused_and_kept(run, "pitr_short_recovery");
            let result = bed.result(run);
            assert_eq!(result.state(), PgPitrState::Stopped);
            assert!(message.contains(&result.reached_lsn), "{message}");
            let reached = Lsn::parse(&result.reached_lsn).unwrap();
            assert!(reached < Lsn::parse(&bed.target.min_end_lsn).unwrap());
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_red_corrupted_middle_file() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            let (middle, _) = source.write_two_segments();
            let bed = two_segments_bed(&source, 11);
            let run = bed.run_with(|src| corrupt(src, &middle), |_| {}).await;
            assert_short(&bed, &run);
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_red_corrupted_last_file() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            let (_, last) = source.write_two_segments();
            let bed = two_segments_bed(&source, 12);
            let run = bed.run_with(|src| corrupt(src, &last), |_| {}).await;
            let message = bed.refused_and_kept(&run, "pitr_short_recovery");
            assert!(message.contains(&last), "{message}");
            assert_eq!(bed.result(&run).state(), PgPitrState::NotStarted);
            assert_eq!(bed.log(), "", "postgres was started");
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_red_missing_last_file() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            let (_, last) = source.write_two_segments();
            let bed = two_segments_bed(&source, 13);
            let run = bed
                .run_with(
                    |src| fs::remove_file(src.join("wal").join(&last)).unwrap(),
                    |_| {},
                )
                .await;
            assert_short(&bed, &run);
            let message = &run.done.error_message;
            assert!(message.contains(&bed.target.min_end_lsn), "{message}");
        }

        /// A copy of the base of `source`, recovered with `recovery` and
        /// promoted, with a row 7 of its own; the folder of its archive.
        fn fork(source: &Source, recovery: &str) -> (tempfile::TempDir, PathBuf) {
            let dir = dir_in_var_lib("lodestore-pitr-fork");
            let path = |rel: &str| dir.path().join(rel);
            let (archive, data) = (path("archive"), path("data"));
            chown(dir.path(), Some(65534), Some(65534)).unwrap();
            fs::create_dir(&archive).unwrap();
            chown(&archive, Some(65534), Some(65534)).unwrap();
            let stage = source.stage();
            for (from, to) in [
                ("data", "data"),
                (&format!("tablespaces/{}", source.oid), "space"),
            ] {
                command(&[
                    "cp",
                    "-a",
                    stage.join(from).to_str().unwrap(),
                    path(to).to_str().unwrap(),
                ]);
            }
            fs::write(
                data.join("tablespace_map"),
                format!("{} {}\n", source.oid, path("space").display()),
            )
            .unwrap();
            chown(data.join("tablespace_map"), Some(65534), Some(65534)).unwrap();
            fs::write(data.join("recovery.signal"), "").unwrap();
            let conf = data.join("postgresql.auto.conf");
            let old = fs::read_to_string(&conf).unwrap();
            fs::write(
                &conf,
                format!(
                    "{old}restore_command = 'cp {}/%f %p'\n{recovery}\
                     recovery_target_action = 'promote'\n\
                     archive_mode = 'on'\narchive_command = 'cp %p {}/%f'\n",
                    source.dir.path().join("archive").display(),
                    archive.display(),
                ),
            )
            .unwrap();
            let port = (port_base() + 90).to_string();
            let pg_ctl = |args: &[&str]| {
                let status = Command::new(newest_bin().join("pg_ctl"))
                    .arg("-D")
                    .arg(&data)
                    .args(args)
                    .env_clear()
                    .env("LC_ALL", "C")
                    .env("PATH", "/usr/bin:/bin")
                    .current_dir("/")
                    .uid(65534)
                    .gid(65534)
                    .stdout(std::process::Stdio::null())
                    .status()
                    .unwrap();
                let log = fs::read_to_string(path("log")).unwrap_or_default();
                assert!(status.success(), "pg_ctl {args:?}\n{log}");
            };
            let options = format!(
                "-p {port} -c listen_addresses= -c max_prepared_transactions=5 \
                 -c unix_socket_directories={}",
                dir.path().display()
            );
            pg_ctl(&[
                "-w",
                "-l",
                path("log").to_str().unwrap(),
                "-o",
                &options,
                "start",
            ]);
            let run = |sql: &str| {
                command(&[
                    "runuser",
                    "-u",
                    &source.pg.account,
                    "--",
                    newest_bin().join("psql").to_str().unwrap(),
                    "-XqAt",
                    "-h",
                    dir.path().to_str().unwrap(),
                    "-p",
                    &port,
                    "-U",
                    &source.pg.account,
                    "-d",
                    "postgres",
                    "-c",
                    sql,
                ])
            };
            let deadline = Instant::now() + Duration::from_secs(60);
            while run("SELECT pg_is_in_recovery()") != "f" {
                assert!(Instant::now() < deadline, "the fork does not promote");
                std::thread::sleep(Duration::from_millis(100));
            }
            run("INSERT INTO t VALUES (7)");
            let last = run("SELECT pg_walfile_name(pg_current_wal_lsn())");
            run("SELECT pg_switch_wal()");
            wait_archived(&archive.join(last));
            pg_ctl(&["-m", "fast", "stop"]);
            (dir, archive)
        }

        /// What the archives `dirs` hold, and the base in `stage`, as the
        /// server knows them.
        fn facts(stage: &Path, dirs: &[&Path]) -> ChainFacts {
            let label = fs::read(stage.join("data/backup_label")).unwrap();
            let label = parse_backup_label(&label, Some(SEGMENT)).unwrap();
            let mut facts = ChainFacts {
                seg_size: SEGMENT,
                batches: vec![BatchFact {
                    id: 1,
                    time_cap_ms: i64::MAX,
                }],
                bases: vec![BaseFact {
                    id: 1,
                    start_lsn: label.start_lsn,
                    start_tli: label.start_tli,
                    checkpoint_lsn: label.checkpoint_lsn,
                    time_ms: label.start_time_ms.unwrap(),
                    complete: true,
                }],
                ..Default::default()
            };
            for entry in dirs.iter().flat_map(|dir| fs::read_dir(dir).unwrap()) {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_str().unwrap().to_string();
                let digest = [u8::try_from(facts.segments.len() % 250).unwrap(); 32];
                match parse_wal_name(name.as_bytes(), SEGMENT) {
                    Some(WalName::Segment { tli, segno }) => facts.segments.push(SegmentFact {
                        tli,
                        segno,
                        page_tli: parse_long_page_header(&fs::read(&path).unwrap())
                            .unwrap()
                            .tli,
                        digest,
                        mtime_ms: label.start_time_ms.unwrap() + 1000,
                        batch: 1,
                    }),
                    Some(WalName::History { tli }) => facts.histories.push(HistoryFact {
                        tli,
                        digest,
                        entries: parse_history(&fs::read(path).unwrap(), tli).unwrap(),
                        batch: 1,
                    }),
                    Some(WalName::Backup { .. }) => {
                        let file = parse_backup_file(&fs::read(path).unwrap(), Some(SEGMENT));
                        let file = file.unwrap();
                        if file.label.start_lsn == label.start_lsn {
                            facts.backup_ends.push(BackupEndFact {
                                name,
                                digest,
                                start_lsn: file.label.start_lsn,
                                start_tli: file.label.start_tli,
                                stop_lsn: file.stop_lsn,
                                stop_tli: file.stop_tli,
                                stop_time_ms: file.stop_time_ms,
                                batch: 1,
                            });
                        }
                    }
                    _ => {}
                }
            }
            facts
        }

        /// Puts exactly `names`, taken from `dirs`, into the restored WAL.
        fn lay_wal(src: &Path, dirs: &[&Path], names: &[String]) {
            let wal = src.join("wal");
            fs::remove_dir_all(&wal).unwrap();
            fs::create_dir(&wal).unwrap();
            for name in names {
                let from = dirs
                    .iter()
                    .map(|dir| dir.join(name))
                    .find(|path| path.is_file())
                    .unwrap_or_else(|| panic!("{name} was not archived"));
                fs::copy(from, wal.join(name)).unwrap();
            }
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_target_stop_equals_switch() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            let (_fork, child) = fork(&source, "recovery_target = 'immediate'\n");
            let history = fs::read(child.join("00000002.history")).unwrap();
            let switch = parse_history(&history, 2).unwrap()[0].switch_lsn;
            assert_eq!(switch, Lsn::parse(&source.base_stop).unwrap());

            let parent = source.dir.path().join("archive");
            let dirs = [parent.as_path(), child.as_path()];
            let latest = lodestore_format::pg_chain::Target::Latest { accept_gap: None };
            let plan = plan_target(&facts(&source.stage(), &dirs), &[], Some(2), &latest)
                .expect("a base that ends where the line forks is on it");
            let names: Vec<String> = plan
                .files
                .iter()
                .chain(&plan.histories)
                .map(|(name, _)| name.clone())
                .collect();
            let mut bed = JobBed::new(&source, 14, PgPitrTargetKind::Latest, PgPitrAction::Promote);
            bed.target.timeline = 2;
            bed.target.min_end_lsn = plan.min_end_lsn.to_string();
            let run = bed
                .run_with(|src| lay_wal(src, &dirs, &names), |_| {})
                .await;
            let result = bed.succeeded(&run);
            assert_eq!(result.timeline, 3);
            assert_eq!(bed.rows(result.port), "7");
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_red_stop_after_switch() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            let stage = source.dir.path().join("second");
            fs::create_dir(&stage).unwrap();
            chown(&stage, Some(65534), Some(65534)).unwrap();
            fs::create_dir(stage.join("wal")).unwrap();
            let space = source.dir.path().join("ts");
            let stop = base_backup(&source.pg, &stage, &space, &source.oid);
            let label = fs::read(stage.join("data/backup_label")).unwrap();
            let start = parse_backup_label(&label, Some(SEGMENT)).unwrap().start_lsn;
            let segment = source.close_segment();
            let parent = source.dir.path().join("archive");
            // The record that ends the second backup, the last one before its
            // stop position.
            let records = command(&[
                newest_bin().join("pg_waldump").to_str().unwrap(),
                "-p",
                parent.to_str().unwrap(),
                &source
                    .pg
                    .psql("postgres", &format!("SELECT pg_walfile_name('{start}')")),
                &segment,
            ]);
            let end = records
                .lines()
                .filter(|line| line.contains("BACKUP_END"))
                .filter_map(|line| line.split_once("lsn: ")?.1.split_once(','))
                .filter_map(|(lsn, _)| {
                    // `pg_waldump` pads the lower half.
                    let (high, low) = lsn.split_once('/')?;
                    let half = |text| u64::from_str_radix(text, 16).ok();
                    Some(Lsn(half(high)? << 32 | half(low)?))
                })
                .find(|lsn| *lsn > start && *lsn < Lsn::parse(&stop).unwrap())
                .unwrap_or_else(|| panic!("no BACKUP_END of the second base:\n{records}"));
            let (_fork, child) = fork(
                &source,
                &format!("recovery_target_lsn = '{end}'\nrecovery_target_inclusive = 'off'\n"),
            );
            let history = fs::read(child.join("00000002.history")).unwrap();
            assert_eq!(parse_history(&history, 2).unwrap()[0].switch_lsn, end);

            let dirs = [parent.as_path(), child.as_path()];
            let latest = lodestore_format::pg_chain::Target::Latest { accept_gap: None };
            plan_target(&facts(&stage, &dirs), &[], Some(2), &latest)
                .expect_err("a base that ends after the line forks is not on it");

            let forked = segments(&child)
                .into_iter()
                .filter(|name| name.starts_with("00000002"))
                .collect::<Vec<_>>();
            let mut names = segments(&parent);
            names.retain(|name| name.starts_with("00000001") && name[8..] < forked[0][8..]);
            names.extend(forked);
            names.push("00000002.history".into());
            let mut bed = JobBed::new(&source, 15, PgPitrTargetKind::Latest, PgPitrAction::Promote);
            bed.stage = stage;
            bed.target.timeline = 2;
            bed.target.stop_lsn = stop.clone();
            bed.target.min_end_lsn = stop;
            let run = bed
                .run_with(|src| lay_wal(src, &dirs, &names), |_| {})
                .await;
            let message = bed.refused_and_kept(&run, "pitr_start_failed");
            assert!(message.starts_with("PostgreSQL stopped: "), "{message}");
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_red_tablespace_created_after_the_base() {
            if !systemd_root() {
                return;
            }
            let mut source = Source::new();
            let late = source.dir.path().join("late");
            fs::create_dir(&late).unwrap();
            chown(&late, Some(65534), Some(65534)).unwrap();
            let run = |sql: &str| source.pg.psql("postgres", sql);
            run(&format!(
                "CREATE TABLESPACE late LOCATION '{}'",
                late.display()
            ));
            run("CREATE TABLE big (x int) TABLESPACE late");
            run("INSERT INTO big SELECT generate_series(1, 1000)");
            source.close_segment();
            const SUMS: &str = "SELECT (SELECT md5(string_agg(x::text, ',' ORDER BY x)) FROM big) \
                || (SELECT md5(string_agg(x::text, ',' ORDER BY x)) FROM t)";
            let before = source.pg.psql("postgres", SUMS);
            {
                let bed = two_segments_bed(&source, 16);
                let run = bed.run().await;
                let message = bed.refused_and_kept(&run, "pitr_tablespace_outside");
                assert!(
                    message.contains(&format!("at {},", late.display())),
                    "{message}"
                );
            }
            source.pg.restart();
            assert_eq!(source.pg.psql("postgres", SUMS), before);
        }

        const MB: u64 = 1 << 20;

        /// A file system of its own, unmounted when dropped. It lives in
        /// memory, so one test has one at a time.
        struct Tmpfs(PathBuf, #[allow(dead_code)] fs::File);

        impl Tmpfs {
            fn mount(at: PathBuf) -> Tmpfs {
                let lock = fs::File::create("/run/lodestore-test-tmpfs.lock").unwrap();
                lock.lock().unwrap();
                fs::create_dir(&at).unwrap();
                command(&[
                    "mount",
                    "-t",
                    "tmpfs",
                    "-o",
                    "size=1536m,mode=755",
                    "tmpfs",
                    at.to_str().unwrap(),
                ]);
                Tmpfs(at, lock)
            }

            fn free(path: &Path) -> u64 {
                command(&["df", "--output=avail", "-B1", path.to_str().unwrap()])
                    .lines()
                    .last()
                    .unwrap()
                    .trim()
                    .parse()
                    .unwrap()
            }
        }

        impl Drop for Tmpfs {
            fn drop(&mut self) {
                let _ = Command::new("umount").arg("-l").arg(&self.0).status();
            }
        }

        /// A source whose WAL after the base is small and adds over 1 GiB when
        /// replayed: each new database is a copy of a large one.
        fn source_that_bloats() -> Source {
            let source = Source::with(|pg| {
                pg.psql("postgres", "CREATE ROLE postgres SUPERUSER LOGIN");
                pg.psql("postgres", "CREATE DATABASE heavy");
                pg.psql(
                    "heavy",
                    "CREATE TABLE b AS SELECT repeat(md5(g::text), 30) AS s \
                     FROM generate_series(1, 100000) g",
                );
            });
            for n in 0..12 {
                source.pg.psql(
                    "postgres",
                    // Into the tablespace, which is not on the file system
                    // of the source's `/tmp`.
                    &format!(
                        "CREATE DATABASE copy{n} TEMPLATE heavy TABLESPACE ts STRATEGY file_copy"
                    ),
                );
            }
            source.close_segment();
            // The server sends no segment from before the base: without this
            // the old WAL would not fit on the small file system.
            let label = fs::read(source.stage().join("data/backup_label")).unwrap();
            let first = parse_backup_label(&label, Some(SEGMENT))
                .unwrap()
                .start_file;
            let wal = source.stage().join("wal");
            for name in segments(&wal) {
                if name < first {
                    fs::remove_file(wal.join(name)).unwrap();
                }
            }
            source
        }

        /// Runs a job on a disk the replay does not fit on, and checks that
        /// the copy was stopped in time and left the reserve free.
        async fn assert_stopped_before_the_disk_is_full(bed: &mut JobBed<'_>) {
            const RESERVE: u64 = 64 * MB;
            let roots = bed.dir().parent().unwrap().to_path_buf();
            let _disk = Tmpfs::mount(roots.clone());
            bed.options.pitr.reserve = SpaceReserve {
                min_bytes: RESERVE,
                percent: 0,
            };
            let limit = RESERVE + SPACE_HEADROOM;
            let watched = roots.clone();
            let done = Arc::new(AtomicBool::new(false));
            let ended = done.clone();
            let unit = bed.unit.clone();
            // How long the copy went on after the free space went below what
            // replay is stopped at.
            let late = std::thread::spawn(move || {
                let mut crossed = None;
                while !ended.load(Ordering::Relaxed) {
                    match crossed {
                        None if Tmpfs::free(&watched) < limit => crossed = Some(Instant::now()),
                        Some(at) if !active(&unit) => return Some(Instant::elapsed(&at)),
                        _ => {}
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                crossed.map(|at| Instant::elapsed(&at))
            });
            let run = bed.run().await;
            done.store(true, Ordering::Relaxed);
            bed.refused_and_kept(&run, "pitr_no_space");
            let late = late.join().unwrap().expect("the disk never filled");
            assert_eq!(bed.result(&run).state(), PgPitrState::Stopped);
            assert!(Tmpfs::free(&roots) >= RESERVE, "{}", Tmpfs::free(&roots));
            let allowed = 2 * bed.options.pitr.poll + Duration::from_secs(1);
            assert!(late <= allowed, "{late:?} after the threshold");
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_red_disk_fills_up() {
            if !systemd_root() {
                return;
            }
            let source = source_that_bloats();
            let mut bed = two_segments_bed(&source, 17);
            assert_stopped_before_the_disk_is_full(&mut bed).await;
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_red_disk_fills_up_while_nothing_answers() {
            if !systemd_root() {
                return;
            }
            let source = source_that_bloats();
            let mut bed = two_segments_bed(&source, 18);
            hang_sql(&mut bed);
            no_answer(&mut bed, "[2-9]*|1?*");
            assert_stopped_before_the_disk_is_full(&mut bed).await;
        }

        fn hang_sql(bed: &mut JobBed) {
            clients_with_psql(bed, "exec sleep 1000");
        }

        /// The programs of the system, and a `psql` that only runs `script`.
        fn clients_with_psql(bed: &mut JobBed, script: &str) {
            let root = bed.base.path().join("clients");
            let real = newest_bin();
            let bin = root.join(real.strip_prefix("/").unwrap());
            fs::create_dir_all(&bin).unwrap();
            for program in ["postgres", "pg_controldata", "pg_waldump"] {
                symlink(real.join(program), bin.join(program)).unwrap();
            }
            fs::write(bin.join("psql"), format!("#!/bin/sh\n{script}\n")).unwrap();
            fs::set_permissions(bin.join("psql"), fs::Permissions::from_mode(0o755)).unwrap();
            // The programs run as the account of the copy reach them.
            fs::set_permissions(bed.base.path(), fs::Permissions::from_mode(0o755)).unwrap();
            bed.clients = Some(ClientRoots { root, owner: 0 });
        }

        /// A `systemd-run` that changes the arguments that match `cases`, the
        /// branches of a shell `case`.
        fn rewriting(bed: &JobBed, cases: &str) -> Systemd {
            let script = format!(
                "args=()\nfor a in \"$@\"; do\n  case \"$a\" in\n    {cases}\n    \
                 *) args+=(\"$a\") ;;\n  esac\ndone\nexec systemd-run \"${{args[@]}}\"\n"
            );
            fake_systemd_run(bed.base.path(), &script)
        }

        /// A `restore_command` that never returns for the file `name` matches.
        fn hanging_on(bed: &JobBed, name: &str) -> Systemd {
            let wal = bed.dir().join("wal").display().to_string();
            rewriting(
                bed,
                &format!(
                    "restore_command=*) args+=('restore_command=test -e {wal}/%f || exit 1; \
                     case %f in {name}) sleep 100000 ;; esac; cp {wal}/%f %p || exit 200' \
                     -c recovery_prefetch=off) ;;"
                ),
            )
        }

        /// A `systemctl` that gives no answer to the questions for the state of
        /// the copy that `which` matches, until it is told to stop the copy.
        /// The start of the copy asks the first one.
        fn no_answer(bed: &mut JobBed, which: &str) {
            let ctl = bed.base.path().join("systemctl");
            let (count, told) = (bed.base.path().join("asked"), bed.base.path().join("told"));
            let script = format!(
                "#!/bin/bash\ncase \"$*\" in\n  *ActiveState*|is-active*)\n    \
                 n=$(($(cat {count} 2>/dev/null || echo 0) + 1)); echo $n > {count}\n    \
                 [ -e {told} ] || case $n in {which}) exec sleep 60 ;; esac ;;\n  \
                 stop*|kill*) touch {told} ;;\nesac\nexec systemctl \"$@\"\n",
                count = count.display(),
                told = told.display(),
            );
            fs::write(&ctl, script).unwrap();
            fs::set_permissions(&ctl, fs::Permissions::from_mode(0o755)).unwrap();
            bed.options.pitr.systemd.ctl = ctl;
        }

        impl Source {
            /// Makes what was done until now the target of a restore to a
            /// position.
            fn mark_here(&mut self) {
                self.mark = self
                    .pg
                    .psql("postgres", "SELECT pg_current_wal_insert_lsn()");
                self.close_segment();
            }
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_red_raised_max_connections() {
            if !systemd_root() {
                return;
            }
            // Neither setting of the source may change what the log says.
            for (n, verbosity) in [(21, "verbose"), (23, "terse")] {
                let mut source = Source::with(|pg| {
                    pg.psql("postgres", "CREATE ROLE postgres SUPERUSER LOGIN");
                    pg.psql(
                        "postgres",
                        &format!("ALTER SYSTEM SET log_error_verbosity = '{verbosity}'"),
                    );
                });
                source
                    .pg
                    .psql("postgres", "ALTER SYSTEM SET max_connections = 150");
                source.pg.restart();
                source.pg.psql("postgres", "INSERT INTO t VALUES (8)");
                source.mark_here();

                let bed = JobBed::new(&source, n, PgPitrTargetKind::Lsn, PgPitrAction::Pause);
                let run = bed.run().await;
                let message = bed.refused_and_kept(&run, "pitr_settings_too_low");
                assert!(message.contains("raised max_connections"), "{message}");
                assert!(message.contains("Promote"), "{message}");
                assert!(message.contains("later base backup"), "{message}");
                assert_eq!(bed.result(&run).state(), PgPitrState::Stopped);

                // Without hot standby there is nothing to compare.
                let bed = JobBed::new(&source, n + 1, PgPitrTargetKind::Lsn, PgPitrAction::Promote);
                let result = bed.succeeded(&bed.run().await);
                assert_eq!(bed.rows(result.port), "1,2,3,4,5,8");
            }
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_red_target_not_in_the_archive() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            let mut bed = JobBed::new(&source, 25, PgPitrTargetKind::Time, PgPitrAction::Promote);
            bed.target.time = source.pg.psql(
                "postgres",
                "SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC', \
                 'YYYY-MM-DD HH24:MI:SS.US') || '+00:00'",
            );
            let run = bed.run().await;
            let message = bed.refused_and_kept(&run, "pitr_target_not_reached");
            assert!(message.contains("Latest"), "{message}");

            let mut bed = JobBed::new(&source, 26, PgPitrTargetKind::Name, PgPitrAction::Pause);
            bed.target.name = "no such point".into();
            let run = bed.run().await;
            bed.refused_and_kept(&run, "pitr_target_not_reached");
            assert!(!bed.result(&run).log_tail.is_empty());
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_red_left_recovery_instead_of_pausing() {
            if !systemd_root() {
                return;
            }
            // A transaction with 100 subtransactions, open while the base
            // backup is taken and at the target.
            let mut open = None;
            let source = Source::with(|pg| {
                pg.psql("postgres", "CREATE ROLE postgres SUPERUSER LOGIN");
                pg.psql("postgres", "CREATE TABLE sp (x int)");
                open = Some(pg.psql_background(
                    "postgres",
                    "BEGIN; DO $$ BEGIN FOR i IN 1..100 LOOP BEGIN \
                     INSERT INTO sp VALUES (i); EXCEPTION WHEN unique_violation THEN NULL; \
                     END; END LOOP; END $$; SELECT pg_sleep(600)",
                ));
                let asleep = "SELECT count(*) FROM pg_stat_activity WHERE wait_event = 'PgSleep'";
                let deadline = Instant::now() + Duration::from_secs(30);
                while pg.psql("postgres", asleep) != "1" {
                    assert!(Instant::now() < deadline, "the transaction did not start");
                    std::thread::sleep(Duration::from_millis(100));
                }
            });
            let bed = JobBed::new(&source, 27, PgPitrTargetKind::Lsn, PgPitrAction::Pause);
            let run = bed.run().await;
            let mut open = open.unwrap();
            let _ = open.kill();
            let _ = open.wait();
            let message = bed.refused_and_kept(&run, "pitr_left_recovery");
            assert!(message.contains("Promote"), "{message}");
            assert!(message.contains("another base backup"), "{message}");

            // The log is enough: the copy is open for writes meanwhile.
            let mut bed = JobBed::new(&source, 58, PgPitrTargetKind::Lsn, PgPitrAction::Pause);
            hang_sql(&mut bed);
            let run = bed.run().await;
            bed.refused_and_kept(&run, "pitr_left_recovery");
            let log = bed.log();
            let open = logged_at(&log, "shutdown request") - logged_at(&log, "recovery complete");
            assert!(open < 6_000, "open for {open} ms\n{log}");
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_target_database_postgres_takes_no_connections() {
            if !systemd_root() {
                return;
            }
            let mut source = Source::new();
            let run = |sql: &str| source.pg.psql("template1", sql);
            run("ALTER DATABASE postgres ALLOW_CONNECTIONS false");
            source.mark = run("SELECT pg_current_wal_insert_lsn()");
            run("ALTER DATABASE postgres ALLOW_CONNECTIONS true");
            source.close_segment();
            for (n, action, state) in [
                (59, PgPitrAction::Promote, PgPitrState::Promoted),
                (61, PgPitrAction::Pause, PgPitrState::Paused),
            ] {
                let mut bed = JobBed::new(&source, n, PgPitrTargetKind::Lsn, action);
                bed.options.pitr.stall = Duration::from_secs(8);
                bed.options.pitr.finish = Duration::from_secs(8);
                let result = bed.succeeded(&bed.run().await);
                assert_eq!(result.state(), state);
                assert!(
                    bed.log().contains("not currently accepting"),
                    "{}",
                    bed.log()
                );
            }
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_red_promoted_copy_that_does_not_answer() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            let mut bed = JobBed::new(&source, 62, PgPitrTargetKind::Lsn, PgPitrAction::Promote);
            bed.options.pitr.stall = Duration::from_secs(5);
            clients_with_psql(&mut bed, "exit 2");
            // What keeps the checkpointer of the copy at work.
            let writes = async {
                let port = bed.options.pitr.first_port.to_string();
                let until = Instant::now() + Duration::from_secs(90);
                while Instant::now() < until {
                    let _ = tokio::process::Command::new(newest_bin().join("psql"))
                        .args(["-X", "-q", "-d", "postgres", "-U", &source.pg.account])
                        .arg("-h")
                        .arg(bed.dir().join("run"))
                        .args([
                            "-p",
                            &port,
                            "-c",
                            "INSERT INTO t VALUES (9)",
                            "-c",
                            "CHECKPOINT",
                        ])
                        .stderr(std::process::Stdio::null())
                        .status()
                        .await;
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            };
            let run = tokio::select! {
                run = bed.run() => run,
                () = writes => panic!("waits without an end:\n{}", bed.log()),
            };
            let message = bed.refused_and_kept(&run, "pitr_stalled");
            assert!(message.contains("finished recovery"), "{message}");
            // The checkpoint that ends recovery is over before the time runs.
            let log = bed.log();
            let at = |what: &str| {
                log.find(what)
                    .unwrap_or_else(|| panic!("no {what}:\n{log}"))
            };
            assert!(at("archive recovery complete") < at("checkpoint starting: end-of-recovery"));
            assert!(at("checkpoint complete") < at("ready to accept connections"));
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_red_replay_that_stands_still_is_stopped() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            let mut bed = JobBed::new(&source, 28, PgPitrTargetKind::Lsn, PgPitrAction::Promote);
            bed.options.pitr.stall = Duration::from_secs(5);
            bed.options.pitr.systemd = hanging_on(&bed, "*");
            let run = bed.run().await;
            let message = bed.refused_and_kept(&run, "pitr_stalled");
            // Whether the copy stopped is for its state to say.
            assert!(message.ends_with("seconds."), "{message}");
            let result = bed.result(&run);
            assert_eq!(result.state(), PgPitrState::Stopped);
            // The agent asked all along, and each question grew the log.
            let asked = bed.log().matches("the database system is").count();
            assert!(asked > 5, "{}", bed.log());
        }

        /// The UTC time of the first line of the log that holds `what`.
        fn logged_at(log: &str, what: &str) -> i64 {
            let line = log
                .lines()
                .find(|line| line.contains(what))
                .unwrap_or_else(|| panic!("no {what:?}:\n{log}"));
            parse_pg_time(&line[..line.find(" [").unwrap()]).unwrap()
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_target_busy_replay_without_new_records_is_no_stall() {
            if !systemd_root() {
                return;
            }
            let mut source = Source::with(|pg| {
                pg.psql("postgres", "CREATE ROLE postgres SUPERUSER LOGIN");
                pg.psql("postgres", "CREATE DATABASE heavy");
                pg.psql(
                    "heavy",
                    "CREATE TABLE b AS SELECT repeat(md5(g::text), 30) AS s \
                     FROM generate_series(1, 400000) g",
                );
            });
            // One record that takes long to replay.
            source.pg.psql(
                "postgres",
                "CREATE DATABASE copy TEMPLATE heavy STRATEGY file_copy",
            );
            source.mark_here();
            let stall = Duration::from_secs(3);
            // How much processor time the record takes differs a lot between
            // machines: slow the copy down until the record outlasts the limit.
            for (n, quota) in [(29, 20), (66, 6), (67, 3)] {
                let mut bed = JobBed::new(&source, n, PgPitrTargetKind::Lsn, PgPitrAction::Promote);
                bed.options.pitr.stall = stall;
                let slow = format!("--) args+=(--property=CPUQuota={quota}% --) ;;");
                bed.options.pitr.systemd = rewriting(&bed, &slow);
                let result = bed.succeeded(&bed.run().await);
                assert_eq!(result.state(), PgPitrState::Promoted);
                let log = bed.log();
                // The copy is consistent just before the long record.
                let took =
                    logged_at(&log, "redo done at") - logged_at(&log, "consistent recovery state");
                eprintln!("the record took {took} ms with {quota}%");
                if 2 * took > 3 * i64::try_from(stall.as_millis()).unwrap() {
                    return;
                }
            }
            panic!("the record never took long enough to prove anything");
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_target_systemd_that_does_not_answer_for_a_while() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            let mut bed = JobBed::new(&source, 63, PgPitrTargetKind::Lsn, PgPitrAction::Pause);
            no_answer(&mut bed, "2|3");
            let result = bed.succeeded(&bed.run().await);
            assert_eq!(result.state(), PgPitrState::Paused);
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_red_systemd_that_never_answers_again() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            let mut bed = JobBed::new(&source, 64, PgPitrTargetKind::Lsn, PgPitrAction::Pause);
            bed.options.pitr.stall = Duration::from_secs(9);
            no_answer(&mut bed, "[2-9]*|1?*");
            let run = bed.run().await;
            // The copy paused at the target and says so: no proof without
            // word that its unit runs.
            assert!(bed.log().contains("pausing at the end of recovery"));
            let message = bed.refused_and_kept(&run, "pitr_stalled");
            assert!(message.contains("systemd"), "{message}");
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_red_postgres_that_exits_at_once() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            let mut bed = JobBed::new(&source, 30, PgPitrTargetKind::Lsn, PgPitrAction::Pause);
            let busy = port_base() + 80;
            let _held = [
                TcpListener::bind(("127.0.0.1", busy)).unwrap(),
                TcpListener::bind(("::1", busy)).unwrap(),
            ];
            bed.options.pitr.systemd = rewriting(&bed, &format!("port=*) args+=(port={busy}) ;;"));
            let run = bed.run().await;
            let message = bed.refused_and_kept(&run, "pitr_start_failed");
            assert!(message.contains("TCP/IP sockets"), "{message}");
            let tail = bed.result(&run).log_tail;
            assert!(tail.contains("Address already in use"), "{tail}");
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_red_role_that_the_target_does_not_have() {
            if !systemd_root() {
                return;
            }
            // No role `postgres`; the one the agent is told of is made after
            // the base backup.
            let mut source = Source::with(|_| {});
            let before = source.mark.clone();
            source
                .pg
                .psql("postgres", "CREATE ROLE checker SUPERUSER LOGIN");
            source.mark_here();
            let checker = |bed: &JobBed| {
                let yaml = fs::read_to_string(bed.paths.agent_yaml()).unwrap();
                fs::write(
                    bed.paths.agent_yaml(),
                    format!(
                        "{yaml}databases:\n  postgres:\n    - port: 5432\n      \
                         user: checker\n      password_file: /nonexistent\n"
                    ),
                )
                .unwrap();
            };

            let mut bed = JobBed::new(&source, 31, PgPitrTargetKind::Lsn, PgPitrAction::Pause);
            bed.target.lsn = before.clone();
            bed.target.min_end_lsn = before;
            checker(&bed);
            let run = bed.run().await;
            let message = bed.refused_and_kept(&run, "pitr_role_refused");
            assert!(message.contains("checker or postgres"), "{message}");
            assert!(message.contains("port 5432"), "{message}");
            assert_eq!(bed.result(&run).state(), PgPitrState::Stopped);

            // Replay gets to the role before it gets to the target.
            let bed = JobBed::new(&source, 32, PgPitrTargetKind::Lsn, PgPitrAction::Pause);
            checker(&bed);
            let result = bed.succeeded(&bed.run().await);
            assert_eq!(result.state(), PgPitrState::Paused);
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_red_log_tail_holds_nothing_of_a_session() {
            if !systemd_root() {
                return;
            }
            let source = Source::with(|pg| {
                pg.psql("postgres", "CREATE ROLE postgres SUPERUSER LOGIN");
                pg.psql("postgres", "CREATE TABLE u (k text PRIMARY KEY)");
                for setting in [
                    "SYSTEM SET shared_preload_libraries = 'auto_explain'",
                    // Up to 16, ALTER SYSTEM refuses settings of a library not loaded yet.
                    "DATABASE postgres SET auto_explain.log_min_duration = 0",
                ] {
                    pg.psql("postgres", &format!("ALTER {setting}"));
                }
            });
            // Replay waits for the last file, and the copy takes queries.
            let mut bed = JobBed::new(&source, 33, PgPitrTargetKind::Lsn, PgPitrAction::Pause);
            bed.target.lsn = "1/0".into();
            bed.target.min_end_lsn = "1/0".into();
            bed.options.pitr.stall = Duration::from_secs(8);
            bed.options.pitr.systemd = hanging_on(&bed, &source.tail);
            let port = u32::from(bed.options.pitr.first_port);
            let sessions = async {
                let deadline = Instant::now() + Duration::from_secs(120);
                let psql = |sql: &str| {
                    Command::new(newest_bin().join("psql"))
                        .args(["-X", "-qAt", "-d", "postgres", "-U", &source.pg.account])
                        .arg("-h")
                        .arg(bed.dir().join("run"))
                        .args(["-p", &port.to_string(), "-c", sql])
                        .output()
                        .unwrap()
                        .status
                        .success()
                };
                while !psql("SELECT 1") {
                    assert!(Instant::now() < deadline, "{}", bed.log());
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                assert!(psql("SELECT * FROM u WHERE k = 'SECRET-IN-A-QUERY'"));
                assert!(!psql("SELECT 'SECRET-IN-AN-ERROR'::int"));
            };
            let (run, ()) = tokio::join!(bed.run(), sessions);
            bed.refused_and_kept(&run, "pitr_stalled");
            let log = bed.log();
            for secret in ["SECRET-IN-A-QUERY", "SECRET-IN-AN-ERROR"] {
                assert!(log.contains(secret), "{log}");
            }
            assert!(log.contains("plan:"), "auto_explain did not run:\n{log}");
            let tail = bed.result(&run).log_tail;
            assert!(tail.contains("startup: "), "{tail}");
            assert!(
                !tail.contains("SECRET") && !tail.contains("plan:"),
                "{tail}"
            );
        }

        /// A `systemd-run` that loses the confinement of a probe from the
        /// probe number `from` on, and of every unit with it.
        fn losing_confinement(bed: &JobBed, from: u32) -> Systemd {
            let dropped: Vec<String> = confinement_args(&bed.dir(), &bed.paths.state_dir)
                .iter()
                .map(|a| format!("'{}'", a.to_str().unwrap()))
                .collect();
            let count = bed.base.path().join("probes");
            let script = format!(
                "count={count}\nn=$(cat \"$count\" 2>/dev/null || echo 0)\n\
                 case \"$*\" in *Type=oneshot*) n=$((n+1)); echo $n > \"$count\" ;; esac\n\
                 [ $n -ge {from} ] || exec systemd-run \"$@\"\n\
                 args=()\nfor a in \"$@\"; do\n  case \"$a\" in\n    {dropped}) ;;\n    \
                 *) args+=(\"$a\") ;;\n  esac\ndone\nexec systemd-run \"${{args[@]}}\"\n",
                count = count.display(),
                dropped = dropped.join("|"),
            );
            fake_systemd_run(bed.base.path(), &script)
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_target_host_is_refused_before_the_download() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();

            let mut bed = JobBed::new(&source, 8, PgPitrTargetKind::Lsn, PgPitrAction::Pause);
            bed.options.pitr.systemd.booted = bed.base.path().join("no-systemd");
            let run = bed.run().await;
            bed.refused(&run, "pitr_needs_systemd");
            assert_eq!(run.plan_calls, 0);
            assert!(!bed.dir().exists());

            let mut bed = JobBed::new(&source, 9, PgPitrTargetKind::Lsn, PgPitrAction::Pause);
            bed.options.pitr.systemd = losing_confinement(&bed, 1);
            let run = bed.run().await;
            bed.refused(&run, "pitr_confinement_unavailable");
            assert_eq!(run.plan_calls, 0);
            assert_eq!(bed.result(&run).state(), PgPitrState::NotStarted);
            let held: Vec<_> = fs::read_dir(bed.dir())
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert_eq!(held, ["postgres.log"]);
            assert_eq!(bed.log(), "");
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_red_unit_of_another_copy() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            let bed = JobBed::new(&source, 51, PgPitrTargetKind::Lsn, PgPitrAction::Pause);
            let unit = format!("--unit={}", bed.unit);
            command(&["systemd-run", "--quiet", &unit, "sleep", "1000"]);
            let pid = || command(&["systemctl", "show", "-p", "MainPID", "--value", &bed.unit]);
            let before = pid();
            let run = bed.run().await;
            let message = bed.refused(&run, "pitr_start_failed");
            assert!(message.contains(&bed.unit), "{message}");
            assert!(active(&bed.unit), "the other copy was stopped");
            assert_eq!(pid(), before);
            assert_eq!(bed.result(&run).state(), PgPitrState::NotStarted);
            assert_eq!(bed.log(), "");
            assert_eq!(PitrRecords::new(&bed.paths).load(&bed.job_id), None);
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_red_settings_file_that_cannot_be_used() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            let bed = JobBed::new(&source, 50, PgPitrTargetKind::Lsn, PgPitrAction::Pause);
            let yaml = bed.paths.agent_yaml();
            fs::set_permissions(&yaml, fs::Permissions::from_mode(0o666)).unwrap();
            let run = bed.run().await;
            let message = bed.refused(&run, "pitr_directory_not_allowed");
            for part in [yaml.to_str().unwrap(), "writable by group or others"] {
                assert!(message.contains(part), "{message}");
            }
            assert_eq!(run.plan_calls, 0);
            assert!(!bed.dir().exists());
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_target_confinement_lost_before_the_start_is_refused() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            let mut bed = JobBed::new(&source, 10, PgPitrTargetKind::Lsn, PgPitrAction::Pause);
            bed.options.pitr.systemd = losing_confinement(&bed, 2);
            let run = bed.run().await;
            bed.refused(&run, "pitr_confinement_unavailable");
            assert!(run.plan_calls > 0);
            assert_eq!(bed.result(&run).state(), PgPitrState::NotStarted);
            assert_eq!(bed.log(), "");
            assert!(bed.dir().join("data/recovery.signal").exists());
            assert!(!bed.dir().join("data/postmaster.pid").exists());
        }

        fn cancel(hub: &Arc<JobHub>, job_id: &str) {
            hub.handle(ServerBody::JobCancel(JobCancel {
                job_id: job_id.into(),
            }));
        }

        /// How a job is told to end: cancelled by the server, or because the
        /// agent stops.
        fn tell(hub: &Arc<JobHub>, job_id: &str, agent_stops: bool) {
            if agent_stops {
                hub.shutdown();
            } else {
                cancel(hub, job_id);
            }
        }

        fn assert_told(done: &JobFinished, agent_stops: bool, state: PgPitrState) {
            let (outcome, code) = if agent_stops {
                (JobOutcome::Interrupted, "agent_stopped")
            } else {
                (JobOutcome::Cancelled, "cancelled")
            };
            assert_eq!(
                (done.outcome, done.error_code.as_str()),
                (outcome as i32, code),
                "{}",
                done.error_message
            );
            let result = done.restore.as_ref().and_then(|r| r.pitr.as_ref());
            assert_eq!(result.expect("a result").state(), state);
        }

        impl JobBed<'_> {
            /// The copy does not run, its files are there and nothing is kept
            /// about it any more.
            fn assert_ended(&self) {
                assert!(!active(&self.unit), "the unit is active:\n{}", self.log());
                assert!(self.dir().join("data").is_dir());
                assert!(!self.dir().join("data/postmaster.pid").exists());
                assert_eq!(PitrRecords::new(&self.paths).load(&self.job_id), None);
            }

            /// Replay stands still until the job is told to end.
            fn stand_still(&mut self) {
                self.options.pitr.stall = Duration::from_secs(60);
                self.options.pitr.systemd = hanging_on(self, "*");
            }

            /// Waits until `postgres` runs and the job waits for it.
            async fn wait_replaying(&self) {
                let deadline = Instant::now() + Duration::from_secs(60);
                while !(active(&self.unit) && self.log().contains("starting PostgreSQL")) {
                    assert!(Instant::now() < deadline, "no replay:\n{}", self.log());
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_cancel_during_the_download() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            for (n, agent_stops) in [(40, false), (41, true)] {
                let bed = JobBed::new(&source, n, PgPitrTargetKind::Lsn, PgPitrAction::Pause);
                let hub = bed.hub();
                let mut job = bed.prepare(|_| {}).await;
                let (told, job_id) = (hub.clone(), bed.job_id.clone());
                job.fetch.hook = Some(Box::new(move |_| tell(&told, &job_id, agent_stops)));
                let _repository = bed.start(&hub, job);
                let (done, _) = wait_all(&hub, &bed.job_id).await;
                assert_told(&done, agent_stops, PgPitrState::NotStarted);
                assert!(!active(&bed.unit));
                assert!(bed.dir().join("data").is_dir());
                assert_eq!(bed.log(), "");
                assert_eq!(PitrRecords::new(&bed.paths).load(&bed.job_id), None);
            }
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_cancel_during_the_start() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            for (n, agent_stops) in [(42, false), (43, true)] {
                let mut bed = JobBed::new(&source, n, PgPitrTargetKind::Lsn, PgPitrAction::Pause);
                bed.stand_still();
                // The launch of the copy starts it and does not return.
                let inner = bed.options.pitr.systemd.run.display().to_string();
                bed.options.pitr.systemd = fake_systemd_run(
                    &bed.base.path().join("state"),
                    &format!(
                        "case \"$*\" in *Type=oneshot*) exec systemd-run \"$@\" ;; esac\n\
                         '{inner}' \"$@\"\nexec sleep 300\n"
                    ),
                );
                let hub = bed.hub();
                let _repository = bed.start(&hub, bed.prepare(|_| {}).await);
                bed.wait_replaying().await;
                let told = Instant::now();
                tell(&hub, &bed.job_id, agent_stops);
                let (done, _) = wait_all(&hub, &bed.job_id).await;
                assert!(
                    told.elapsed() < Duration::from_secs(10),
                    "{:?}",
                    told.elapsed()
                );
                assert_told(&done, agent_stops, PgPitrState::Stopped);
                bed.assert_ended();
            }
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_cancel_during_replay_while_nothing_answers() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            let mut bed = JobBed::new(&source, 44, PgPitrTargetKind::Lsn, PgPitrAction::Promote);
            bed.stand_still();
            hang_sql(&mut bed);
            no_answer(&mut bed, "[2-9]*|1?*");
            let hub = bed.hub();
            let _repository = bed.start(&hub, bed.prepare(|_| {}).await);
            bed.wait_replaying().await;
            let told = Instant::now();
            cancel(&hub, &bed.job_id);
            let (done, _) = wait_all(&hub, &bed.job_id).await;
            assert!(
                told.elapsed() < Duration::from_secs(10),
                "{:?}",
                told.elapsed()
            );
            assert_told(&done, false, PgPitrState::Stopped);
            bed.assert_ended();
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_cancel_with_a_log_made_endless() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            for (n, cancelled) in [(56, true), (57, false)] {
                let mut bed = JobBed::new(&source, n, PgPitrTargetKind::Lsn, PgPitrAction::Promote);
                bed.stand_still();
                bed.options.pitr.stall = Duration::from_secs(if cancelled { 60 } else { 15 });
                let hub = bed.hub();
                let _repository = bed.start(&hub, bed.prepare(|_| {}).await);
                bed.wait_replaying().await;
                // What any code in the copy can do to its standard output.
                fs::File::options()
                    .write(true)
                    .open(bed.dir().join("postgres.log"))
                    .unwrap()
                    .set_len(1 << 43)
                    .unwrap();
                let told = Instant::now();
                if cancelled {
                    cancel(&hub, &bed.job_id);
                }
                let (done, _) = wait_all(&hub, &bed.job_id).await;
                let took = told.elapsed();
                assert!(took < Duration::from_secs(40), "{took:?}");
                if cancelled {
                    assert_told(&done, false, PgPitrState::Stopped);
                } else {
                    assert_eq!(done.error_code, "pitr_stalled", "{}", done.error_message);
                    assert!(done.error_message.contains("log"), "{}", done.error_message);
                }
                assert!(!active(&bed.unit));
                assert_eq!(PitrRecords::new(&bed.paths).load(&bed.job_id), None);
            }
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_cancel_by_an_agent_stop_during_replay() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            let mut bed = JobBed::new(&source, 45, PgPitrTargetKind::Lsn, PgPitrAction::Promote);
            bed.stand_still();
            hang_sql(&mut bed);
            let hub = bed.hub();
            let _repository = bed.start(&hub, bed.prepare(|_| {}).await);
            bed.wait_replaying().await;
            // What the session does when the agent is told to stop.
            let drain = Duration::from_secs(30);
            let told = Instant::now();
            hub.shutdown();
            hub.wait_idle(drain, drain).await;
            assert!(told.elapsed() < drain / 2, "{:?}", told.elapsed());
            assert!(!hub.busy());
            let (done, _) = wait_all(&hub, &bed.job_id).await;
            assert_told(&done, true, PgPitrState::Stopped);
            bed.assert_ended();
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_cancel_that_cannot_stop_the_copy_says_it_runs() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            for (n, agent_stops) in [(46, false), (47, true)] {
                let mut bed = JobBed::new(&source, n, PgPitrTargetKind::Lsn, PgPitrAction::Promote);
                bed.stand_still();
                // A `systemctl` that can neither stop nor kill.
                let ctl = bed.base.path().join("systemctl");
                fs::write(
                    &ctl,
                    "#!/bin/sh\ncase \"$1\" in stop|kill) exit 1 ;; esac\nexec systemctl \"$@\"\n",
                )
                .unwrap();
                fs::set_permissions(&ctl, fs::Permissions::from_mode(0o755)).unwrap();
                bed.options.pitr.systemd.ctl = ctl;
                let hub = bed.hub();
                let _repository = bed.start(&hub, bed.prepare(|_| {}).await);
                bed.wait_replaying().await;
                tell(&hub, &bed.job_id, agent_stops);
                let (done, _) = wait_all(&hub, &bed.job_id).await;
                assert_told(&done, agent_stops, PgPitrState::Running);
                assert!(active(&bed.unit), "{}", bed.log());
                let records = PitrRecords::new(&bed.paths);
                let record = records.load(&bed.job_id);
                assert!(record.expect("a running copy without a record").reported);
                assert!(
                    hub.reports().iter().all(|r| {
                        let result = r.finished.as_ref().and_then(|f| f.restore.as_ref());
                        result.and_then(|r| r.pitr.as_ref()).unwrap().state()
                            != PgPitrState::Stopped
                    }),
                    "called stopped while it runs"
                );

                // `systemctl` works again.
                let stop = CancellationToken::new();
                let retries = tokio::spawn(keep_stopping(
                    bed.paths.clone(),
                    stop.clone(),
                    Duration::from_millis(200),
                ));
                let deadline = Instant::now() + Duration::from_secs(30);
                while records.load(&bed.job_id).is_some() {
                    assert!(Instant::now() < deadline, "{}", bed.log());
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                bed.assert_ended();
                stop.cancel();
                retries.await.unwrap();
            }
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_agent_start_leaves_a_copy_whose_proof_was_not_written() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            let bed = JobBed::new(&source, 65, PgPitrTargetKind::Lsn, PgPitrAction::Pause);
            let records = PitrRecords::new(&bed.paths);
            let hub = bed.hub();
            let _repository = bed.start(&hub, bed.prepare(|_| {}).await);
            let deadline = Instant::now() + Duration::from_secs(60);
            while records.load(&bed.job_id).is_none() {
                assert!(Instant::now() < deadline, "no record");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            // Nothing can be written any more, as on a full disk: neither the
            // record nor the job.
            for dir in [bed.paths.pitr_dir(), bed.paths.jobs_dir()] {
                fs::create_dir_all(dir.join(format!(".{}.json.tmp/full", bed.job_id))).unwrap();
            }
            let (done, _) = wait_all(&hub, &bed.job_id).await;
            assert_eq!(done.outcome, JobOutcome::Succeeded as i32);
            let record = records.load(&bed.job_id).expect("a record");
            assert_eq!(record.proved, None, "it was written after all");
            hub.handle(ServerBody::JobFinishedAck(JobFinishedAck {
                job_id: bed.job_id.clone(),
            }));
            assert_eq!(hub.reports(), []);
            drop(hub);

            let left = stop_unfinished(&bed.paths).await;
            JobHub::open_after(&bed.paths, "pitr", &left).unwrap();
            assert!(active(&bed.unit), "{}", bed.log());
            let result = done.restore.unwrap().pitr.unwrap();
            assert_eq!(bed.rows(result.port), "1,2,3");
            assert_eq!(records.load(&bed.job_id), None);
        }

        #[tokio::test(flavor = "multi_thread")]
        #[ignore = "needs root and systemd as PID 1"]
        async fn pitr_systemd_cancel_after_the_proof_changes_nothing() {
            if !systemd_root() {
                return;
            }
            let source = Source::new();
            for (n, agent_stops) in [(48, false), (49, true)] {
                let bed = JobBed::new(&source, n, PgPitrTargetKind::Lsn, PgPitrAction::Pause);
                let hub = bed.hub();
                let Prepared {
                    spec,
                    mut plan,
                    fetch,
                    repository: _repository,
                    ..
                } = bed.prepare(|_| {}).await;
                let options = bed.options.clone();
                let (told, job_id) = (hub.clone(), bed.job_id.clone());
                hub.start_restore_with(bed.job_id.clone(), spec, move |ctx, spec| {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap();
                    let done =
                        runtime.block_on(execute_with(&ctx, &spec, &mut plan, &fetch, &options));
                    // The target is proved and the report not made yet.
                    tell(&told, &job_id, agent_stops);
                    ctx.finish(done);
                });
                let (done, _) = wait_all(&hub, &bed.job_id).await;
                let run = Run {
                    done,
                    phases: Vec::new(),
                    plan_calls: 0,
                };
                let result = bed.succeeded(&run);
                assert_eq!(result.state(), PgPitrState::Paused);
                assert_eq!(PitrRecords::new(&bed.paths).load(&bed.job_id), None);
                // After the report a stop of the agent leaves the copy alone.
                hub.shutdown();
                hub.wait_idle(Duration::from_secs(30), Duration::from_secs(30))
                    .await;
                assert!(active(&bed.unit), "{}", bed.log());
                assert_eq!(bed.rows(result.port), "1,2,3");
            }
        }
    }
}

/// The files of a plan written into the directory of a copy, and what the
/// layout refuses. None of it starts a server.
mod plan {
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::Ordering;

    use lodestore_agent::jobs::pg_pitr::layout::{
        Account, PitrDir, Place, finish_layout, lay_out, seal,
    };
    use lodestore_agent::jobs::restore::{PlanError, PlanSource, RestoreOptions};
    use lodestore_format::fs::restore::SpaceReserve;
    use lodestore_format::pb::Node;
    use lodestore_proto::agent::v1::plan_item::Kind;
    use lodestore_proto::agent::v1::restore_spec::Target;
    use lodestore_proto::agent::v1::{JobFinished, PgPitrTarget, RestorePlanBatch, RestoreSpec};
    use prost::Message;

    use crate::restore::{Fx, MemPlan, StoreFetcher};

    const NO_RESERVE: SpaceReserve = SpaceReserve {
        min_bytes: 0,
        percent: 0,
    };

    /// The account the copy would run as: `postgres` under root, else whoever
    /// runs the test.
    fn account() -> Account {
        let name = if cfg!(target_os = "linux") {
            "postgres".to_string()
        } else {
            let out = Command::new("id").arg("-un").output().unwrap();
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        };
        Account::lookup(&name).expect("an account to run the copy as")
    }

    /// An empty folder of a copy, whose parents the layout accepts.
    struct Bed {
        _tmp: tempfile::TempDir,
        dir: PitrDir,
        place: Place,
    }

    impl Bed {
        fn new() -> Bed {
            let base = if cfg!(target_os = "linux") {
                PathBuf::from("/var/lib")
            } else {
                std::env::temp_dir().canonicalize().unwrap()
            };
            let tmp = tempfile::Builder::new()
                .prefix("lodestore-pitr-plan")
                .tempdir_in(base)
                .unwrap();
            fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).unwrap();
            let path = tmp.path().join("copy");
            let dir = PitrDir::create(&path, &account()).unwrap();
            Bed {
                _tmp: tmp,
                dir,
                place: Place {
                    dir: path,
                    port: 1,
                    account: account(),
                    bin: "/nonexistent".into(),
                },
            }
        }

        fn path(&self, rel: &str) -> PathBuf {
            self.place.dir.join(rel)
        }
    }

    fn put(path: &Path, content: &[u8], mode: u32) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// The least a base backup and its WAL are made of.
    fn base_tree(top: &Path) {
        put(&top.join("data/backup_label"), b"label", 0o600);
        put(&top.join("data/global/pg_control"), b"control", 0o600);
        put(&top.join("data/postgresql.conf"), b"include 'x'\n", 0o600);
        put(&top.join("data/base/1/suid"), b"data", 0o4755);
        put(&top.join("wal/000000010000000000000001"), b"wal", 0o600);
    }

    /// The plan the server sends: the files of the base and of the WAL at the
    /// root of the folder of the copy.
    async fn plan_of(fx: &Fx) -> (MemPlan, RestoreSpec) {
        plan_of_roots(fx, &["data", "wal"]).await
    }

    pub(super) async fn plan_of_roots(fx: &Fx, roots: &[&str]) -> (MemPlan, RestoreSpec) {
        let mut planned = fx.plan(roots, 4, None).await;
        let mut ancestors = Vec::new();
        for batch in &mut planned.batches {
            batch.items.retain(|item| match &item.kind {
                Some(Kind::Enter(enter)) => {
                    ancestors.push(enter.ancestor);
                    !enter.ancestor
                }
                Some(Kind::Leave(_)) => !ancestors.pop().unwrap(),
                _ => true,
            });
        }
        let (_, repo_id, k_id) = fx.reader().await;
        let spec = RestoreSpec {
            snapshot_id: "base".into(),
            source_repo_id: repo_id.to_vec(),
            k_id: k_id.to_vec(),
            target: Some(Target::Postgres(PgPitrTarget::default())),
            ..Default::default()
        };
        (MemPlan::new(&planned), spec)
    }

    fn set_wal_bytes(spec: &mut RestoreSpec, bytes: u64) {
        let Some(Target::Postgres(target)) = &mut spec.target else {
            unreachable!()
        };
        target.wal_bytes = bytes;
    }

    /// Runs `lay_out` as a job of the agent and returns how it refused.
    async fn run(
        fx: &Fx,
        bed: Bed,
        mut plan: impl PlanSource + Send + 'static,
        spec: RestoreSpec,
        fetch: StoreFetcher,
        reserve: SpaceReserve,
    ) -> (Bed, Laid) {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let hub = fx.hub();
        hub.start_restore_with(fx.job_id(), spec, move |ctx, spec| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let options = RestoreOptions::default();
            let laid = runtime.block_on(lay_out(
                &ctx, &spec, &bed.dir, reserve, &mut plan, &fetch, &options,
            ));
            let _ = sender.send((bed, laid));
        });
        receiver.await.expect("the job ran to its end")
    }

    type Laid = Result<JobFinished, Box<JobFinished>>;

    fn refused(laid: Laid, code: &str) -> String {
        let refused = laid.unwrap_err();
        assert_eq!(refused.error_code, code, "{}", refused.error_message);
        refused.error_message
    }

    /// Nothing was started, and nothing says it was.
    fn assert_not_started(bed: &Bed) {
        assert!(!bed.path("data/postmaster.pid").exists());
        let found = Command::new("pgrep")
            .arg("-f")
            .arg(&bed.place.dir)
            .output()
            .unwrap();
        assert!(!found.status.success(), "a process names the folder");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[cfg_attr(target_os = "linux", ignore = "needs root")]
    async fn pitr_systemd_layout_restores_the_plan_without_privileges() {
        let fx = Fx::of(base_tree).await;
        let (plan, spec) = plan_of(&fx).await;
        let fetch = StoreFetcher::new(&fx);
        let (bed, laid) = run(&fx, Bed::new(), plan, spec, fetch, NO_RESERVE).await;
        assert_eq!(laid.unwrap().restore.unwrap().files, 5);
        assert_eq!(fs::read(bed.path("data/base/1/suid")).unwrap(), b"data");
        let mode = fs::metadata(bed.path("data/base/1/suid")).unwrap().mode();
        assert_eq!(mode & 0o7000, 0, "{mode:o}");
        assert_eq!(
            finish_layout(&bed.dir, &bed.place).unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            fs::read_to_string(bed.path("data/postgresql.conf")).unwrap(),
            ""
        );
        seal(&bed.dir, &bed.place, &[("port".into(), "1".into())]).unwrap();
        assert_eq!(
            fs::read_to_string(bed.path("data/postgresql.auto.conf")).unwrap(),
            "port = '1'\n"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    #[cfg_attr(target_os = "linux", ignore = "needs root")]
    async fn pitr_systemd_layout_refuses_a_restore_that_is_not_whole() {
        let fx = Fx::of(|top| {
            base_tree(top);
            let fifo = Command::new("mkfifo")
                .arg(top.join("data/base/1/pipe"))
                .status();
            assert!(fifo.unwrap().success());
        })
        .await;
        // A special file the restorer leaves out.
        let (plan, spec) = plan_of(&fx).await;
        let fetch = StoreFetcher::new(&fx);
        let (bed, laid) = run(&fx, Bed::new(), plan, spec, fetch, NO_RESERVE).await;
        let message = refused(laid, "pitr_layout_failed");
        assert!(message.contains("special file"), "{message}");
        assert_not_started(&bed);

        let fx = Fx::of(base_tree).await;
        // A chunk that is not what the plan says.
        let (mut plan, spec) = plan_of(&fx).await;
        let items = plan.batches.iter_mut().flat_map(|b| &mut b.items);
        for item in items {
            if let Some(Kind::Entry(entry)) = &mut item.kind
                && Node::decode(entry.node.as_slice()).unwrap().name == b"pg_control"
            {
                entry.chunks[0].id = vec![7; 32];
            }
        }
        let fetch = StoreFetcher::new(&fx);
        let (bed, laid) = run(&fx, Bed::new(), plan, spec, fetch, NO_RESERVE).await;
        let message = refused(laid, "pitr_layout_failed");
        assert!(message.contains("was not restored"), "{message}");
        assert_not_started(&bed);
        assert!(bed.path("data").is_dir(), "the folder stays");

        // A name that leads out of the folder.
        let (plan, spec) = plan_of(&fx).await;
        let plan = plan.map_nodes(|node| {
            if node.name == b"suid" {
                node.name = b"..".to_vec();
            }
        });
        let fetch = StoreFetcher::new(&fx);
        let (bed, laid) = run(&fx, Bed::new(), plan, spec, fetch, NO_RESERVE).await;
        let message = refused(laid, "pitr_layout_failed");
        assert!(message.contains("cannot be restored safely"), "{message}");
        assert_not_started(&bed);
    }

    /// The server no longer has the whole plan it made.
    struct LostPlan;

    impl PlanSource for LostPlan {
        async fn next(&mut self) -> Result<Option<RestorePlanBatch>, PlanError> {
            let why = "pitr_plan_lost: ask for the restore again";
            Err(PlanError::Fatal(why.into()))
        }

        async fn reopen(&mut self) -> Result<(), PlanError> {
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    #[cfg_attr(target_os = "linux", ignore = "needs root")]
    async fn pitr_systemd_layout_reports_a_plan_the_server_lost() {
        let fx = Fx::of(base_tree).await;
        let (_, spec) = plan_of(&fx).await;
        let fetch = StoreFetcher::new(&fx);
        let (bed, laid) = run(&fx, Bed::new(), LostPlan, spec, fetch, NO_RESERVE).await;
        let message = refused(laid, "pitr_plan_lost");
        assert_eq!(message, "ask for the restore again");
        assert_not_started(&bed);
    }

    #[tokio::test(flavor = "multi_thread")]
    #[cfg_attr(target_os = "linux", ignore = "needs root")]
    async fn pitr_systemd_layout_checks_the_space_before_and_after_the_download() {
        let fx = Fx::of(base_tree).await;
        // The room for the WAL counts before a byte is read.
        let (plan, mut spec) = plan_of(&fx).await;
        set_wal_bytes(&mut spec, u64::MAX);
        let fetch = StoreFetcher::new(&fx);
        let calls = fetch.calls.clone();
        let (bed, laid) = run(&fx, Bed::new(), plan, spec, fetch, NO_RESERVE).await;
        refused(laid, "restore_no_space");
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        assert!(!bed.path("data").exists() && bed.place.dir.is_dir());

        // The server told of less WAL than it sent: measured again, from the
        // files. A sparse segment stands for one that would not fit.
        let (plan, spec) = plan_of(&fx).await;
        let bed = Bed::new();
        let segment = bed.path("wal/000000010000000000000002");
        let mut fetch = StoreFetcher::new(&fx);
        fetch.hook = Some(Box::new(move |call| {
            if call == 1 {
                fs::create_dir_all(segment.parent().unwrap()).unwrap();
                let file = fs::File::create(&segment).unwrap();
                file.set_len(1 << 43).unwrap();
            }
        }));
        let (bed, laid) = run(&fx, bed, plan, spec, fetch, NO_RESERVE).await;
        refused(laid, "restore_no_space");
        assert!(bed.path("data/backup_label").exists(), "the folder stays");
    }

    fn owner(path: &Path) -> (u32, u32, u32) {
        let meta = fs::metadata(path).unwrap();
        (meta.uid(), meta.gid(), meta.mode())
    }

    #[test]
    #[cfg_attr(target_os = "linux", ignore = "needs root")]
    fn pitr_systemd_layout_refuses_files_no_base_backup_has() {
        for name in ["postmaster.pid", "postmaster.opts", "standby.signal"] {
            let bed = Bed::new();
            base_tree(&bed.place.dir);
            put(&bed.path("data").join(name), b"1", 0o600);
            let refused = finish_layout(&bed.dir, &bed.place).unwrap_err();
            assert_eq!(refused.error_code, "pitr_layout_failed");
            assert!(
                refused.error_message.contains(name),
                "{}",
                refused.error_message
            );
        }
        type Spoil = fn(&Path, &Path);
        let cases: [(&str, Spoil); 7] = [
            ("a link", |dir, victim| {
                symlink(victim, dir.join("data/base/1/link")).unwrap()
            }),
            ("a second name", |dir, victim| {
                fs::hard_link(victim, dir.join("data/base/1/twin")).unwrap()
            }),
            ("a fifo", |dir, _| {
                let path = dir.join("wal/000000010000000000000002");
                assert!(Command::new("mkfifo").arg(path).status().unwrap().success());
            }),
            ("a log", |dir, victim| {
                fs::remove_file(dir.join("postgres.log")).unwrap();
                symlink(victim, dir.join("postgres.log")).unwrap();
            }),
            ("an access file", |dir, _| {
                put(&dir.join("hba.conf"), b"x", 0o600)
            }),
            ("no configuration", |dir, _| {
                fs::remove_file(dir.join("data/postgresql.conf")).unwrap()
            }),
            ("no label", |dir, _| {
                fs::remove_file(dir.join("data/backup_label")).unwrap()
            }),
        ];
        for (what, spoil) in cases {
            let bed = Bed::new();
            base_tree(&bed.place.dir);
            let victim = bed.path("../victim");
            put(&victim, b"mine", 0o644);
            let before = owner(&victim);
            spoil(&bed.place.dir, &victim);
            let refused = finish_layout(&bed.dir, &bed.place).unwrap_err();
            assert_eq!(refused.error_code, "pitr_layout_failed", "{what}");
            assert_eq!(owner(&victim), before, "{what}");
            assert_eq!(fs::read(&victim).unwrap(), b"mine", "{what}");
        }
    }

    #[test]
    #[cfg_attr(target_os = "linux", ignore = "needs root")]
    fn pitr_systemd_layout_gives_nothing_outside_the_folder_away() {
        let passwd = Path::new("/etc/passwd");
        for link in [true, false] {
            let bed = Bed::new();
            base_tree(&bed.place.dir);
            finish_layout(&bed.dir, &bed.place).unwrap();
            let victim = bed.path("../victim");
            put(&victim, b"mine", 0o600);
            let before = [owner(passwd), owner(&victim)];
            if link {
                symlink(passwd, bed.path("data/base/link")).unwrap();
            } else {
                fs::hard_link(&victim, bed.path("data/base/twin")).unwrap();
            }
            let refused = seal(&bed.dir, &bed.place, &[]).unwrap_err();
            assert_eq!(refused.error_code, "pitr_layout_failed");
            assert_eq!([owner(passwd), owner(&victim)], before);
        }
    }
}
