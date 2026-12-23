//! The restored PostgreSQL cluster on a real systemd: it outlives the unit of
//! the agent and cannot write outside its directory.

#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, symlink};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use lodestore_agent::identity::{AgentConfig, Identity, Trust, TrustMode};
use lodestore_agent::jobs::JobHub;
use lodestore_agent::jobs::pg_pitr::launch::{
    Cluster, Launch, STOP_WITHIN, Systemd, confinement_args, probe, unit_name,
};
use lodestore_agent::jobs::pg_pitr::record::{
    PitrRecord, PitrRecords, Proved, RECORD_VERSION, stop_unfinished,
};
use lodestore_agent::{NetOptions, Paths, RunArgs};
use lodestore_proto::agent::v1::{JobFinished, JobOutcome, PgPitrResult, PgPitrState, RestoreSpec};
use tokio_util::sync::CancellationToken;

use crate::db_pg::newest_bin;
use crate::update_systemd::{StopOnDrop, systemd_root};

const AGENT_INSTALLER: &str = include_str!("../../../lodestore-server/src/install/install.sh");

/// The first of the 100 ports of this test; nextest gives tests that run at the
/// same time different slots.
pub(crate) fn port_base() -> u16 {
    let slot: u16 = std::env::var("NEXTEST_TEST_GLOBAL_SLOT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    20000 + 100 * slot
}

/// An LXC guest, the OrbStack test machine among them, ships a drop-in that
/// switches the sandbox of every service off. Masked for our units only, so
/// that the machine behaves like a host; the agent refuses to restore with it
/// in place.
pub(crate) fn unmask_sandbox() {
    const DROP_IN: &str = "zzz-lxc-service.conf";
    if !Path::new("/run/systemd/system/service.d")
        .join(DROP_IN)
        .exists()
    {
        return;
    }
    let dir = Path::new("/run/systemd/system/lodestore-pitr-.service.d");
    fs::create_dir_all(dir).unwrap();
    match symlink("/dev/null", dir.join(DROP_IN)) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => panic!("{e}"),
        _ => {}
    }
    command(&["systemctl", "daemon-reload"]);
}

pub(crate) fn command(argv: &[&str]) -> String {
    let out = Command::new(argv[0]).args(&argv[1..]).output().unwrap();
    assert!(
        out.status.success(),
        "{argv:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

pub(crate) fn postgres_ids() -> (u32, u32) {
    let id = |flag| command(&["id", flag, "postgres"]).parse().unwrap();
    (id("-u"), id("-g"))
}

/// A directory of `postgres` with the given mode.
fn postgres_dir(path: &Path, mode: u32) {
    let (uid, gid) = postgres_ids();
    fs::create_dir_all(path).unwrap();
    chown(path, Some(uid), Some(gid)).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn job_id(n: u64) -> String {
    let tail = (u64::from(std::process::id()) << 8) | n;
    format!("00000000-0000-7000-8000-{tail:012x}")
}

/// The launch of the cluster under `base`, the same in the test and in the
/// process that stands for the agent.
fn launch_in(base: &Path, job_id: &str, port: u16) -> Launch {
    let dir = base.join("copy");
    let text = |p: PathBuf| p.to_str().unwrap().to_string();
    let settings = [
        ("port", port.to_string()),
        ("listen_addresses", String::new()),
        ("unix_socket_directories", text(dir.join("run"))),
        (
            "restore_command",
            format!("cp {}/wal/%f %p", text(dir.clone())),
        ),
        ("shared_preload_libraries", "auto_explain".into()),
        ("dynamic_shared_memory_type", "posix".into()),
        ("fsync", "off".into()),
    ];
    Launch {
        unit: unit_name(job_id).unwrap(),
        dir,
        bin_dir: newest_bin(),
        account: "postgres".into(),
        hidden: base.join("state"),
        settings: settings.map(|(n, v)| (n.to_string(), v)).into(),
        systemd: Systemd::default(),
    }
}

/// A prepared restore directory with a cluster in it that nothing runs yet.
struct Bed {
    base: tempfile::TempDir,
    launch: Launch,
    port: u16,
    _stop: (StopOnDrop, StopOnDrop),
}

impl Bed {
    /// `n` tells the tests of one process apart.
    fn new(parent: &str, n: u64) -> Bed {
        unmask_sandbox();
        // Not under /tmp: the agent has a private one.
        let base = tempfile::Builder::new()
            .prefix("lodestore-pitr-test")
            .tempdir_in(parent)
            .unwrap();
        fs::set_permissions(base.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let port = port_base() + n as u16;
        let launch = launch_in(base.path(), &job_id(n), port);
        let (uid, gid) = postgres_ids();
        fs::create_dir(&launch.dir).unwrap();
        chown(&launch.dir, Some(0), Some(gid)).unwrap();
        fs::set_permissions(&launch.dir, fs::Permissions::from_mode(0o710)).unwrap();
        for sub in ["data", "run", "wal", "tablespaces"] {
            postgres_dir(&launch.dir.join(sub), 0o700);
        }
        fs::create_dir(&launch.hidden).unwrap();
        fs::set_permissions(&launch.hidden, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(launch.hidden.join("agent.key"), "secret").unwrap();
        let status = Command::new(launch.bin_dir.join("initdb"))
            .args(["-A", "trust", "-U", "postgres", "-E", "UTF8", "-D"])
            .arg(launch.dir.join("data"))
            .env_clear()
            .env("LC_ALL", "C")
            .env("PATH", "/usr/bin:/bin")
            .current_dir("/")
            .uid(uid)
            .gid(gid)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "initdb failed");
        let stop = (
            StopOnDrop(launch.unit.clone()),
            StopOnDrop(format!("{}-probe", launch.unit)),
        );
        Bed {
            base,
            launch,
            port,
            _stop: stop,
        }
    }

    fn dir(&self) -> &str {
        self.launch.dir.to_str().unwrap()
    }

    fn cluster(&self) -> Cluster {
        Cluster {
            unit: self.launch.unit.clone(),
            dir: self.launch.dir.clone(),
            systemd: Systemd::default(),
        }
    }

    fn log(&self) -> String {
        fs::read_to_string(self.launch.dir.join("postgres.log")).unwrap_or_default()
    }

    fn set(&mut self, name: &str, value: &str) {
        let setting = self.launch.settings.iter_mut().find(|(n, _)| n == name);
        setting.unwrap().1 = value.to_string();
    }

    fn psql_command(&self, statements: &[&str]) -> Command {
        let mut cmd = Command::new(self.launch.bin_dir.join("psql"));
        cmd.args(["-X", "-qAt", "-U", "postgres", "-d", "postgres"])
            .args(["-v", "ON_ERROR_STOP=1", "-h"])
            .arg(self.launch.dir.join("run"))
            .args(["-p", &self.port.to_string()]);
        for statement in statements {
            cmd.args(["-c", statement]);
        }
        cmd
    }

    /// One session; the output, or what the server refused with.
    fn psql(&self, statements: &[&str]) -> Result<String, String> {
        let out = self.psql_command(statements).output().unwrap();
        let text = |b: &[u8]| String::from_utf8_lossy(b).trim().to_string();
        if out.status.success() {
            Ok(text(&out.stdout))
        } else {
            Err(text(&out.stderr))
        }
    }

    fn query(&self, sql: &str) -> String {
        self.psql(&[sql])
            .unwrap_or_else(|e| panic!("{sql}: {e}\n{}", self.log()))
    }

    fn wait_answers(&self) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while self.psql(&["SELECT 1"]).is_err() {
            assert!(
                Instant::now() < deadline,
                "the copy does not answer:\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// Everything a write into `dir` could change.
fn snapshot(dir: &Path) -> (u32, i64, i64, Vec<(String, String)>) {
    let meta = fs::metadata(dir).unwrap();
    let mut files: Vec<(String, String)> = fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (
                e.file_name().to_string_lossy().into_owned(),
                fs::read_to_string(e.path()).unwrap_or_default(),
            )
        })
        .collect();
    files.sort();
    (meta.mode(), meta.mtime(), meta.mtime_nsec(), files)
}

/// The `[Service]` section of the unit `install.sh` writes, so that the test
/// restarts the sandbox the agent really has.
fn agent_properties() -> Vec<String> {
    let service = AGENT_INSTALLER
        .split_once("\n[Service]\n")
        .and_then(|(_, rest)| rest.split_once("\n[Install]"))
        .expect("install.sh writes the agent unit")
        .0;
    let properties: Vec<String> = service
        .lines()
        .filter(|line| !line.is_empty())
        .filter(|line| {
            ![
                "EnvironmentFile=",
                "ExecStart=",
                "RestartPreventExitStatus=",
                "RuntimeDirectory=",
            ]
            .iter()
            .any(|skip| line.starts_with(skip))
        })
        .map(|line| format!("--property={line}"))
        .collect();
    assert!(properties.contains(&"--property=KillMode=mixed".to_string()));
    assert!(properties.contains(&"--property=PrivateTmp=yes".to_string()));
    properties
}

/// Runs inside the unit that stands for the agent: starts the copy once and
/// stays, as the agent would.
#[tokio::test]
#[ignore = "run by pitr_systemd_copy_survives_and_stays_inside inside a unit"]
async fn agent_unit_helper() {
    let Ok(base) = std::env::var("PITR_HELPER_BASE") else {
        return;
    };
    let base = PathBuf::from(base);
    let job = std::env::var("PITR_HELPER_JOB").unwrap();
    let port = std::env::var("PITR_HELPER_PORT").unwrap().parse().unwrap();
    let launch = launch_in(&base, &job, port);
    let cluster = Cluster {
        unit: launch.unit.clone(),
        dir: launch.dir.clone(),
        systemd: Systemd::default(),
    };
    let note = if cluster.running().await == Some(true) {
        "found it running".to_string()
    } else {
        match Cluster::start(&launch).await {
            Ok(_) => "started".to_string(),
            Err(e) => format!("{}: {}", e.code, e.message),
        }
    };
    let path = base.join("helper.log");
    let notes = fs::read_to_string(&path).unwrap_or_default();
    fs::write(&path, format!("{notes}{note}\n")).unwrap();
    tokio::time::sleep(Duration::from_secs(600)).await;
}

fn wait_notes(base: &Path, unit: &str, count: usize) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let notes = fs::read_to_string(base.join("helper.log")).unwrap_or_default();
        if notes.lines().count() >= count {
            return notes.lines().map(str::to_string).collect();
        }
        assert!(
            Instant::now() < deadline,
            "the agent unit did not report:\n{}",
            command(&["journalctl", "-u", unit, "--no-pager"])
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

struct Mounted(PathBuf);

impl Drop for Mounted {
    fn drop(&mut self) {
        let _ = Command::new("umount").arg(&self.0).status();
    }
}

/// What systemd and the kernel say about the running copy.
fn describe(label: &str, unit: &str, pid: u32) {
    eprintln!("=== {label}");
    eprintln!("{}", command(&["systemctl", "--version"]));
    eprintln!(
        "{}",
        command(&[
            "systemctl",
            "show",
            "-p",
            "ActiveState,MainPID,ControlGroup",
            unit
        ])
    );
    let mounts = fs::read_to_string(format!("/proc/{pid}/mountinfo")).unwrap();
    for line in mounts.lines().filter(|l| !l.contains("/docker/volumes/")) {
        eprintln!("{line}");
    }
}

/// No way of writing into `victim` from a session works.
fn assert_cannot_write(bed: &Bed, victim: &Path, tablespace: &str) {
    let before = snapshot(victim);
    let path = victim.to_str().unwrap();
    for sql in [
        format!("CREATE TABLESPACE {tablespace} LOCATION '{path}'"),
        format!("COPY (SELECT 1) TO '{path}/x'"),
    ] {
        let error = bed.psql(&[&sql]).unwrap_err();
        assert!(error.contains("Read-only file system"), "{sql}: {error}");
    }
    let sql = format!("COPY (SELECT 1) TO PROGRAM 'touch {path}/y'");
    bed.psql(&[&sql]).unwrap_err();
    assert_eq!(snapshot(victim), before, "{path} changed");
}

/// Everything recovery and a session need inside the directory works.
fn assert_works_inside(bed: &Bed, shared_memory: &str) {
    assert_eq!(bed.query("SHOW dynamic_shared_memory_type"), shared_memory);
    assert_eq!(bed.query("SHOW shared_preload_libraries"), "auto_explain");
    assert_eq!(bed.query("SELECT count(*) FROM inside"), "200000");
    bed.query("INSERT INTO inside VALUES (0)");
    bed.query("DELETE FROM inside WHERE x = 0");
    let sorted = bed
        .psql(&[
            "SET work_mem = '64kB'",
            "EXPLAIN (ANALYZE) SELECT x FROM inside ORDER BY x DESC",
        ])
        .unwrap();
    assert!(sorted.contains("Disk:"), "{sorted}");
    bed.query("COPY (SELECT 1) TO '/tmp/pitr_inside'");
    let parallel = bed
        .psql(&[
            "SET max_parallel_workers_per_gather = 2",
            "SET parallel_setup_cost = 0",
            "SET parallel_tuple_cost = 0",
            "SET min_parallel_table_scan_size = 0",
            "EXPLAIN (ANALYZE) SELECT count(*) FROM inside",
        ])
        .unwrap();
    assert!(parallel.contains("Workers Launched: 2"), "{parallel}");
}

#[tokio::test]
#[ignore = "needs root and systemd as PID 1"]
async fn pitr_systemd_copy_survives_and_stays_inside() {
    if !systemd_root() {
        return;
    }
    let mut bed = Bed::new("/var/lib", 1);
    let base = bed.base.path().to_path_buf();
    let home = tempfile::Builder::new()
        .prefix("lodestore-pitr-test")
        .tempdir_in("/home")
        .unwrap();
    fs::set_permissions(home.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let victims = [
        base.join("victim"),
        home.path().join("victim"),
        base.join("mounted"),
    ];
    let (uid, gid) = postgres_ids();
    for victim in &victims[..2] {
        postgres_dir(victim, 0o750);
        fs::write(victim.join("table"), "prod").unwrap();
        chown(victim.join("table"), Some(uid), Some(gid)).unwrap();
    }
    postgres_dir(&victims[2], 0o777);

    let agent = format!("lodestore-pitr-test-agent-{}", std::process::id());
    let _stop = StopOnDrop(agent.clone());
    let status = Command::new("systemd-run")
        .arg(format!("--unit={agent}"))
        .args(agent_properties())
        .arg(format!(
            "--property=RuntimeDirectory=lodestore-pitr-test-{}",
            std::process::id()
        ))
        .arg(format!("--setenv=PITR_HELPER_BASE={}", base.display()))
        .arg(format!("--setenv=PITR_HELPER_JOB={}", job_id(1)))
        .arg(format!("--setenv=PITR_HELPER_PORT={}", bed.port))
        .arg("--")
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "pitr_systemd::agent_unit_helper", "--ignored"])
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(wait_notes(&base, &agent, 1), ["started"]);
    bed.wait_answers();

    let cluster = bed.cluster();
    let pid = cluster.main_pid().await.expect("the copy has a main PID");
    let cgroup = fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap();
    assert!(cgroup.contains(&bed.launch.unit), "{cgroup}");
    assert!(!cgroup.contains(&agent), "{cgroup}");
    let cmdline = fs::read(format!("/proc/{pid}/cmdline")).unwrap();
    let restore_command = format!("restore_command=cp {}/wal/%f %p", bed.dir());
    assert!(
        cmdline
            .split(|b| *b == 0)
            .any(|a| a == restore_command.as_bytes()),
        "systemd changed the argv: {}",
        String::from_utf8_lossy(&cmdline)
    );
    describe("before the restart of the agent", &bed.launch.unit, pid);

    command(&["systemctl", "restart", &agent]);
    assert_eq!(
        wait_notes(&base, &agent, 2),
        ["started", "found it running"]
    );
    assert_eq!(cluster.running().await, Some(true));
    assert_eq!(cluster.main_pid().await, Some(pid));
    assert_eq!(bed.query("SELECT 1"), "1");
    describe("after the restart of the agent", &bed.launch.unit, pid);

    for (n, victim) in victims[..2].iter().enumerate() {
        assert_cannot_write(&bed, victim, &format!("outside{n}"));
    }
    // A file system the host mounts after the copy started.
    command(&[
        "mount",
        "-t",
        "tmpfs",
        "-o",
        &format!("mode=0750,uid={uid},gid={gid}"),
        "tmpfs",
        victims[2].to_str().unwrap(),
    ]);
    let _mounted = Mounted(victims[2].clone());
    assert_cannot_write(&bed, &victims[2], "outside2");

    let log = bed.launch.dir.join("postgres.log");
    let swap = format!(
        "COPY (SELECT 1) TO PROGRAM 'ln -sf /etc/passwd {}'",
        log.display()
    );
    bed.psql(&[&swap]).unwrap_err();
    let meta = fs::symlink_metadata(&log).unwrap();
    assert!(meta.is_file());
    assert_eq!((meta.uid(), meta.mode() & 0o777), (0, 0o600));
    let hidden = format!(
        "SELECT count(*) FROM pg_ls_dir('{}')",
        bed.launch.hidden.display()
    );
    assert_eq!(bed.query(&hidden), "0");

    let tablespace = bed.launch.dir.join("tablespaces/t1");
    postgres_dir(&tablespace, 0o700);
    bed.query(&format!(
        "CREATE TABLESPACE inside LOCATION '{}'",
        tablespace.display()
    ));
    bed.query("CREATE TABLE inside (x int) TABLESPACE inside");
    bed.query("INSERT INTO inside SELECT generate_series(1, 200000)");
    bed.query("ANALYZE inside");
    assert_works_inside(&bed, "posix");
    for shared_memory in ["sysv", "mmap"] {
        cluster.stop().await.unwrap();
        bed.set("dynamic_shared_memory_type", shared_memory);
        Cluster::start(&bed.launch).await.unwrap();
        bed.wait_answers();
        assert_works_inside(&bed, shared_memory);
    }
    cluster.stop().await.unwrap();
}

/// A `systemd-run` that is a shell script, for what a real host cannot be made
/// to do.
pub(crate) fn fake_systemd_run(base: &Path, script: &str) -> Systemd {
    let path = base.join("systemd-run");
    fs::write(&path, format!("#!/bin/bash\n{script}")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    Systemd {
        run: path,
        ..Systemd::default()
    }
}

/// Leaves the cluster with a `CREATE TABLESPACE` into `victim` that the next
/// start has to replay, as the WAL of a source does.
fn crash_after_creating_a_tablespace(bed: &Bed, victim: &Path) {
    let (uid, gid) = postgres_ids();
    let data = bed.launch.dir.join("data");
    let pg_ctl = |args: &[&str]| {
        let status = Command::new(bed.launch.bin_dir.join("pg_ctl"))
            .arg("-D")
            .arg(&data)
            .args(args)
            .env_clear()
            .env("LC_ALL", "C")
            .env("PATH", "/usr/bin:/bin")
            .current_dir("/")
            .uid(uid)
            .gid(gid)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "pg_ctl {args:?}");
    };
    let options = format!(
        "-p {} -c listen_addresses= -c unix_socket_directories={}/run",
        bed.port,
        bed.dir()
    );
    let log = format!("{}/run/pg_ctl.log", bed.dir());
    pg_ctl(&["-w", "-l", &log, "-o", &options, "start"]);
    bed.query("CHECKPOINT");
    let tables = data.join("pg_tblspc");
    bed.query(&format!(
        "CREATE TABLESPACE evil LOCATION '{}'",
        victim.display()
    ));
    pg_ctl(&["-m", "immediate", "stop"]);
    for link in fs::read_dir(tables).unwrap() {
        fs::remove_file(link.unwrap().path()).unwrap();
    }
    for made in fs::read_dir(victim).unwrap() {
        let made = made.unwrap().path();
        if made.is_dir() {
            fs::remove_dir_all(made).unwrap();
        }
    }
}

#[tokio::test]
#[ignore = "needs root and systemd as PID 1"]
async fn pitr_systemd_unconfined_host_is_refused() {
    if !systemd_root() {
        return;
    }
    let mut bed = Bed::new("/var/lib", 2);
    probe(&bed.launch).await.unwrap();
    probe(&Bed::new("/home", 3).launch).await.unwrap();

    let victim = bed.base.path().join("victim");
    postgres_dir(&victim, 0o750);
    fs::write(victim.join("table"), "prod").unwrap();
    crash_after_creating_a_tablespace(&bed, &victim);
    let before = snapshot(&victim);

    // What systemd 239 does where it may not mount: it drops the confinement,
    // runs the unit and reports success.
    let dropped: Vec<String> = confinement_args(&bed.launch.dir, &bed.launch.hidden)
        .iter()
        .map(|a| format!("'{}'", a.to_str().unwrap()))
        .collect();
    let script = format!(
        "args=()\nfor a in \"$@\"; do\n  case \"$a\" in\n    {}) ;;\n    \
         *) args+=(\"$a\") ;;\n  esac\ndone\nexec systemd-run \"${{args[@]}}\"\n",
        dropped.join("|")
    );
    bed.launch.systemd = fake_systemd_run(bed.base.path(), &script);
    let error = probe(&bed.launch).await.unwrap_err();
    assert_eq!(error.code, "pitr_confinement_unavailable", "{error}");
    let error = Cluster::start(&bed.launch).await.unwrap_err();
    assert_eq!(error.code, "pitr_confinement_unavailable", "{error}");
    // Time for a `postgres` that should not exist to do its damage.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!bed.launch.dir.join("data/postmaster.pid").exists());
    assert_eq!(bed.log(), "");
    assert_eq!(snapshot(&victim), before);

    // Confined, the same replay stops the copy and leaves the victim alone.
    bed.launch.systemd = Systemd::default();
    let _ = Cluster::start(&bed.launch).await;
    let deadline = Instant::now() + Duration::from_secs(60);
    while bed.cluster().running().await != Some(false) {
        assert!(Instant::now() < deadline, "{}", bed.log());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(bed.log().contains("Read-only file system"), "{}", bed.log());
    assert_eq!(snapshot(&victim), before);
    bed.cluster().stop().await.unwrap();
}

fn load_state(unit: &str) -> String {
    command(&["systemctl", "show", "-p", "LoadState", "--value", unit])
}

#[tokio::test]
#[ignore = "needs root and systemd as PID 1"]
async fn pitr_systemd_stop_is_fast_and_keeps_the_files() {
    if !systemd_root() {
        return;
    }
    let bed = Bed::new("/var/lib", 4);
    let cluster = Cluster::start(&bed.launch).await.unwrap();
    bed.wait_answers();
    let mut session = bed
        .psql_command(&["SELECT pg_sleep(300)"])
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let asleep = "SELECT count(*) FROM pg_stat_activity WHERE wait_event = 'PgSleep'";
    let deadline = Instant::now() + Duration::from_secs(30);
    while bed.query(asleep) != "1" {
        assert!(Instant::now() < deadline, "the session did not start");
        std::thread::sleep(Duration::from_millis(100));
    }

    let started = Instant::now();
    cluster.stop().await.unwrap();
    let took = started.elapsed();
    eprintln!("stop with an open session took {took:?}");
    assert!(took <= STOP_WITHIN, "{took:?}");
    let _ = session.wait();
    assert_eq!(cluster.running().await, Some(false));
    assert_eq!(cluster.main_pid().await, None);
    for kept in ["data", "wal", "postgres.log"] {
        assert!(bed.launch.dir.join(kept).exists(), "{kept}");
    }
    assert!(!bed.launch.dir.join("data/postmaster.pid").exists());

    // Stopped already, failed and never known are all stopped.
    cluster.stop().await.unwrap();
    command(&[
        "systemd-run",
        "--quiet",
        &format!("--unit={}", cluster.unit),
        "false",
    ]);
    let deadline = Instant::now() + Duration::from_secs(30);
    while command(&[
        "systemctl",
        "show",
        "-p",
        "ActiveState",
        "--value",
        &cluster.unit,
    ]) != "failed"
    {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(100));
    }
    cluster.stop().await.unwrap();
    assert_eq!(load_state(&cluster.unit), "not-found");
    let unknown = Cluster {
        unit: "lodestore-pitr-ffffffffffff".into(),
        ..cluster.clone()
    };
    unknown.stop().await.unwrap();
}

#[tokio::test]
#[ignore = "needs root and systemd as PID 1"]
async fn pitr_systemd_timed_out_start_leaves_nothing_running() {
    if !systemd_root() {
        return;
    }
    let mut bed = Bed::new("/var/lib", 5);
    // The probe goes through; the launch of the copy starts it and hangs.
    bed.launch.systemd = fake_systemd_run(
        bed.base.path(),
        "case \"$*\" in *Type=oneshot*) exec systemd-run \"$@\" ;; esac\n\
         systemd-run \"$@\"\nexec sleep 300\n",
    );
    let error = Cluster::start(&bed.launch).await.unwrap_err();
    assert_eq!(error.code, "pitr_start_failed", "{error}");
    assert!(error.message.contains("timed out"), "{error}");
    assert!(bed.log().contains("starting PostgreSQL"), "{}", bed.log());
    assert_eq!(bed.cluster().running().await, Some(false));
    assert!(!bed.launch.dir.join("data/postmaster.pid").exists());
}

#[tokio::test]
#[ignore = "needs root and systemd as PID 1"]
async fn pitr_systemd_unfinished_record_stops_the_copy() {
    if !systemd_root() {
        return;
    }
    let bed = Bed::new("/var/lib", 6);
    let paths = Paths {
        config_dir: bed.base.path().join("etc"),
        state_dir: bed.launch.hidden.clone(),
    };
    assert_eq!(stop_unfinished(&paths).await, []);
    let records = PitrRecords::new(&paths);
    let record = PitrRecord {
        v: RECORD_VERSION,
        job_id: job_id(6),
        unit: bed.launch.unit.clone(),
        dir: bed.launch.dir.clone(),
        port: bed.port,
        proved: None,
        reported: false,
    };
    job_left_running(&paths, 6);
    records.write(&record).unwrap();
    let cluster = Cluster::start(&bed.launch).await.unwrap();
    bed.wait_answers();

    let found = stop_unfinished(&paths).await;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].record, record);
    assert!(found[0].stopped);
    assert_eq!(cluster.running().await, Some(false));
    assert_eq!(records.load(&record.job_id), Some(record.clone()));
    assert!(bed.launch.dir.join("data/PG_VERSION").exists());
    assert!(bed.launch.dir.join("postgres.log").exists());

    // A copy whose record was removed is the user's.
    Cluster::start(&bed.launch).await.unwrap();
    bed.wait_answers();
    records.remove(&record.job_id).unwrap();
    assert_eq!(stop_unfinished(&paths).await, []);
    assert_eq!(cluster.running().await, Some(true));
    cluster.stop().await.unwrap();
}

const AGENT_ID: &str = "agent-test";

fn agent_paths(bed: &Bed) -> Paths {
    Paths {
        config_dir: bed.base.path().join("etc"),
        state_dir: bed.launch.hidden.clone(),
    }
}

/// The record the job of `n` writes before it starts the copy of `bed`.
fn record_of(bed: &Bed, n: u64, proved: Option<Proved>) -> PitrRecord {
    PitrRecord {
        v: RECORD_VERSION,
        job_id: job_id(n),
        unit: unit_name(&job_id(n)).unwrap(),
        dir: bed.launch.dir.clone(),
        port: bed.port,
        proved,
        reported: false,
    }
}

fn proof() -> Proved {
    Proved {
        reached_lsn: "0/3000060".into(),
        reached_time: "2026-12-23T10:00:00.000000+00:00".into(),
        timeline: 1,
        state: PgPitrState::Paused as i32,
    }
}

/// What a dead agent leaves of a restore: stored as running, never reported.
fn job_left_running(paths: &Paths, n: u64) {
    let hub = JobHub::open(paths, AGENT_ID).unwrap();
    let (running, started) = std::sync::mpsc::channel();
    hub.start_restore_with(job_id(n), RestoreSpec::default(), move |_, _| {
        running.send(()).unwrap();
        loop {
            std::thread::park();
        }
    });
    started.recv_timeout(Duration::from_secs(10)).unwrap();
}

/// Starts the agent as the host does, and stops it once it is up.
async fn restart_agent(paths: &Paths) {
    let sockets = tempfile::tempdir().unwrap();
    let socket = sockets.path().join("agent.sock");
    AgentConfig {
        grpc_address: "127.0.0.1:1".into(),
        server_name: "localhost".into(),
        trust: Trust {
            mode: TrustMode::System,
            ca_sha256: None,
            ca_bundle: None,
        },
    }
    .save(paths)
    .unwrap();
    Identity {
        agent_id: AGENT_ID.into(),
        repository_id: "test".into(),
        issued_at: 0,
        expires_at: i64::MAX / 2,
    }
    .save(paths)
    .unwrap();
    fs::write(
        paths.agent_yaml(),
        format!(
            "socket: {}\nwal:\n  spool_dir: {}\n",
            socket.display(),
            paths.state_dir.join("wal-spool").display()
        ),
    )
    .unwrap();
    fs::set_permissions(paths.agent_yaml(), fs::Permissions::from_mode(0o600)).unwrap();

    let shutdown = CancellationToken::new();
    let agent = tokio::spawn(lodestore_agent::run(RunArgs {
        paths: paths.clone(),
        net: NetOptions::default(),
        heartbeat: Duration::from_secs(15),
        shutdown: shutdown.clone(),
    }));
    // The socket opens after what was left behind is dealt with.
    let deadline = Instant::now() + Duration::from_secs(90);
    while std::os::unix::net::UnixStream::connect(&socket).is_err() {
        assert!(!agent.is_finished(), "the agent ended");
        assert!(Instant::now() < deadline, "the agent does not come up");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    shutdown.cancel();
    agent.await.unwrap().unwrap();
}

/// What the agent will report of the job of `n`.
fn report(paths: &Paths, n: u64) -> JobFinished {
    let reports = JobHub::open(paths, AGENT_ID).unwrap().reports();
    let report = reports.into_iter().find(|r| r.job_id == job_id(n));
    report.and_then(|r| r.finished).expect("a finished job")
}

fn pitr_result(done: &JobFinished) -> PgPitrResult {
    let result = done.restore.as_ref().and_then(|r| r.pitr.clone());
    result.expect("a result of a point-in-time restore")
}

/// The job of `n` ended as the restart of the agent ends one that had proved
/// nothing.
fn assert_interrupted(done: &JobFinished) {
    assert_eq!(
        (done.outcome, done.error_code.as_str()),
        (JobOutcome::Interrupted as i32, "agent_restarted"),
        "{}",
        done.error_message
    );
}

fn assert_proved(done: &JobFinished, bed: &Bed, state: PgPitrState) {
    assert_eq!(
        done.outcome,
        JobOutcome::Succeeded as i32,
        "{}",
        done.error_message
    );
    let proof = proof();
    assert_eq!(
        pitr_result(done),
        PgPitrResult {
            directory: bed.dir().into(),
            port: bed.port.into(),
            timeline: proof.timeline,
            state: state as i32,
            reached_lsn: proof.reached_lsn,
            reached_time: proof.reached_time,
            log_tail: String::new(),
        }
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root and systemd as PID 1"]
async fn pitr_systemd_agent_start_leaves_a_proved_copy_alone() {
    if !systemd_root() {
        return;
    }
    let proved = Bed::new("/var/lib", 11);
    let other = Bed::new("/var/lib", 12);
    let paths = agent_paths(&proved);
    let records = PitrRecords::new(&paths);
    job_left_running(&paths, 11);
    records
        .write(&record_of(&proved, 11, Some(proof())))
        .unwrap();
    // A record that proved nothing, next to it, of a job that runs as well.
    records.write(&record_of(&other, 12, None)).unwrap();
    let job = |n| paths.jobs_dir().join(format!("{}.json", job_id(n)));
    let running = fs::read_to_string(job(11)).unwrap();
    fs::write(job(12), running.replace(&job_id(11), &job_id(12))).unwrap();
    Cluster::start(&other.launch).await.unwrap();
    let cluster = Cluster::start(&proved.launch).await.unwrap();
    proved.wait_answers();
    let pid = cluster.main_pid().await.expect("the copy has a main PID");
    let mut session = proved
        .psql_command(&["SELECT pg_sleep(300)"])
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let asleep = "SELECT count(*) FROM pg_stat_activity WHERE wait_event = 'PgSleep'";
    let deadline = Instant::now() + Duration::from_secs(30);
    while proved.query(asleep) != "1" {
        assert!(Instant::now() < deadline, "the session did not start");
        std::thread::sleep(Duration::from_millis(100));
    }

    restart_agent(&paths).await;

    assert_eq!(cluster.main_pid().await, Some(pid));
    assert_eq!(proved.query(asleep), "1");
    assert!(session.try_wait().unwrap().is_none(), "the session ended");
    assert_eq!(other.cluster().running().await, Some(false));
    assert_eq!(records.load_all(), []);
    assert_proved(&report(&paths, 11), &proved, PgPitrState::Paused);
    cluster.stop().await.unwrap();
    let _ = session.wait();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root and systemd as PID 1"]
async fn pitr_systemd_agent_start_stops_a_copy_that_proved_nothing() {
    if !systemd_root() {
        return;
    }
    let bed = Bed::new("/var/lib", 13);
    let paths = agent_paths(&bed);
    let records = PitrRecords::new(&paths);

    // Killed during replay.
    job_left_running(&paths, 13);
    records.write(&record_of(&bed, 13, None)).unwrap();
    let cluster = Cluster::start(&bed.launch).await.unwrap();
    bed.wait_answers();
    restart_agent(&paths).await;
    assert_eq!(cluster.running().await, Some(false));
    assert_eq!(records.load_all(), []);
    let done = report(&paths, 13);
    assert_interrupted(&done);
    let result = pitr_result(&done);
    assert_eq!(result.state(), PgPitrState::Stopped);
    assert_eq!(result.directory, bed.dir());
    assert_eq!(result.port, u32::from(bed.port));
    for kept in ["data", "wal", "postgres.log"] {
        assert!(bed.launch.dir.join(kept).exists(), "{kept}");
    }

    // Killed after the record and before `postgres` was started.
    job_left_running(&paths, 14);
    records.write(&record_of(&bed, 14, None)).unwrap();
    restart_agent(&paths).await;
    assert_eq!(records.load_all(), []);
    let done = report(&paths, 14);
    assert_interrupted(&done);
    assert_eq!(pitr_result(&done).state(), PgPitrState::Stopped);

    // Killed before there was anything to record.
    job_left_running(&paths, 15);
    restart_agent(&paths).await;
    let done = report(&paths, 15);
    assert_interrupted(&done);
    assert_eq!(done.restore, None);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root and systemd as PID 1"]
async fn pitr_systemd_agent_start_stops_a_copy_with_a_damaged_record() {
    if !systemd_root() {
        return;
    }
    let bed = Bed::new("/var/lib", 17);
    let paths = agent_paths(&bed);
    let records = PitrRecords::new(&paths);
    job_left_running(&paths, 17);
    records.write(&record_of(&bed, 17, None)).unwrap();
    let file = paths.pitr_dir().join(format!("{}.json", job_id(17)));
    fs::write(&file, "{").unwrap();
    let cluster = Cluster::start(&bed.launch).await.unwrap();
    bed.wait_answers();

    restart_agent(&paths).await;

    assert_eq!(cluster.running().await, Some(false), "the copy runs");
    let done = report(&paths, 17);
    assert_interrupted(&done);
    assert_eq!(pitr_result(&done).state(), PgPitrState::Stopped);
    assert!(file.with_extension("json.corrupt").exists());
    assert_eq!(records.load_all(), []);
    assert!(bed.launch.dir.join("data/PG_VERSION").exists());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root and systemd as PID 1"]
async fn pitr_systemd_agent_start_reports_a_proved_copy_a_reboot_ended() {
    if !systemd_root() {
        return;
    }
    let bed = Bed::new("/var/lib", 16);
    let paths = agent_paths(&bed);
    let records = PitrRecords::new(&paths);
    job_left_running(&paths, 16);
    records.write(&record_of(&bed, 16, Some(proof()))).unwrap();
    let cluster = Cluster::start(&bed.launch).await.unwrap();
    bed.wait_answers();
    // A restart of the host leaves no transient unit.
    cluster.stop().await.unwrap();

    restart_agent(&paths).await;

    assert_eq!(
        cluster.running().await,
        Some(false),
        "the agent started the copy"
    );
    assert_eq!(records.load_all(), []);
    assert_proved(&report(&paths, 16), &bed, PgPitrState::Stopped);
    assert!(bed.launch.dir.join("data/PG_VERSION").exists());
}
