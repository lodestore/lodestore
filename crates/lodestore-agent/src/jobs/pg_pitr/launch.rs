//! The restored PostgreSQL cluster runs in a transient systemd unit of its
//! own, so it outlives the agent and cannot write outside its directory.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use crate::db::process::{Ran, RunError, Spec, run_buffered};
use crate::jobs::valid_id;

/// Longer than `TimeoutStopSec` of the unit, shorter than the time the agent
/// gives its jobs to end.
pub const STOP_WITHIN: Duration = Duration::from_secs(20);
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
const CHECK_TIMEOUT: Duration = Duration::from_secs(4);
/// How often systemd is asked whether a unit name is free when it does not
/// answer, and how long the agent waits in between.
const CHECK_TRIES: u32 = 5;
const CHECK_PAUSE: Duration = Duration::from_secs(1);
const UNIT_PREFIX: &str = "lodestore-pitr-";
const LOG: &str = "postgres.log";
const MAX_MOUNTINFO: u64 = 4 << 20;
const NEEDS_SYSTEMD: &str = "pitr_needs_systemd";
const SELINUX: &str = "pitr_selinux_label";
const CONFINEMENT: &str = "pitr_confinement_unavailable";
const START_FAILED: &str = "pitr_start_failed";

/// The programs and the marker of a running systemd. Only tests use others.
#[derive(Debug, Clone)]
pub struct Systemd {
    pub run: PathBuf,
    pub ctl: PathBuf,
    pub booted: PathBuf,
}

impl Default for Systemd {
    fn default() -> Self {
        Systemd {
            run: "systemd-run".into(),
            ctl: "systemctl".into(),
            booted: "/run/systemd/system".into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Launch {
    pub unit: String,
    pub dir: PathBuf,
    pub bin_dir: PathBuf,
    /// The name of the operating system account `postgres` runs as.
    pub account: String,
    /// The state directory of the agent, which the cluster must not see.
    pub hidden: PathBuf,
    pub settings: Vec<(String, String)>,
    pub systemd: Systemd,
}

#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct StartError {
    pub code: &'static str,
    pub message: String,
}

fn refuse(code: &'static str, message: impl Into<String>) -> StartError {
    StartError {
        code,
        message: message.into(),
    }
}

/// The unit of a job: the last 12 characters of its id, since the first ones
/// of a UUIDv7 are a timestamp shared by jobs created close together.
pub fn unit_name(job_id: &str) -> Option<String> {
    let tail = job_id.get(job_id.len().checked_sub(12)?..)?;
    (valid_id(job_id) && tail.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| format!("{UNIT_PREFIX}{tail}"))
}

/// Absolute, without `..`, and made of characters no unit property splits,
/// expands or escapes.
pub(super) fn plain_path(path: &Path) -> bool {
    path.is_absolute()
        && !path.components().any(|c| c == Component::ParentDir)
        && path
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(b))
}

/// What keeps the cluster inside `dir`. The only place these are listed.
pub fn confinement_args(dir: &Path, hidden: &Path) -> Vec<OsString> {
    let mut hide = arg("--property=TemporaryFileSystem=", hidden);
    hide.push(":ro");
    vec![
        "--property=ProtectSystem=strict".into(),
        // `strict` alone leaves /home, /root and /run/user writable.
        "--property=ProtectHome=read-only".into(),
        arg("--property=ReadWritePaths=", dir),
        hide,
        "--property=PrivateTmp=yes".into(),
        "--property=NoNewPrivileges=yes".into(),
        // What the host mounts later stays out of the unit.
        "--property=MountFlags=private".into(),
    ]
}

fn arg(prefix: &str, path: &Path) -> OsString {
    let mut arg = OsString::from(prefix);
    arg.push(path);
    arg
}

/// The start of every `systemd-run` line. Without `--gid` the unit takes the
/// primary group of the account.
fn run_head(unit: &str, account: &str) -> Vec<OsString> {
    vec![
        format!("--unit={unit}").into(),
        format!("--uid={account}").into(),
        "--quiet".into(),
    ]
}

pub fn unit_args(launch: &Launch) -> Vec<OsString> {
    let mut args = run_head(&launch.unit, &launch.account);
    args.extend(
        [
            "--property=KillMode=mixed",
            // A fast shutdown; SIGTERM would wait for the clients to leave.
            "--property=KillSignal=SIGINT",
            "--property=TimeoutStopSec=15s",
        ]
        .map(OsString::from),
    );
    args.extend(confinement_args(&launch.dir, &launch.hidden));
    args.extend(
        [
            "--property=OOMScoreAdjust=500",
            "--property=IOSchedulingPriority=7",
        ]
        .map(OsString::from),
    );
    args.push(arg(
        "--property=StandardOutput=file:",
        &launch.dir.join(LOG),
    ));
    args.push("--property=StandardError=inherit".into());
    args.push("--".into());
    args.push(launch.bin_dir.join("postgres").into());
    args.push("-D".into());
    args.push(launch.dir.join("data").into());
    for (name, value) in &launch.settings {
        args.push("-c".into());
        args.push(format!("{name}={value}").into());
    }
    args
}

/// Refuses a host where nothing could keep the cluster apart from the agent.
pub fn supervisor_ready(systemd: &Systemd) -> Result<(), StartError> {
    if systemd.booted.is_dir() {
        return Ok(());
    }
    Err(refuse(
        NEEDS_SYSTEMD,
        "Point-in-time restore needs systemd on the target host. Choose another host, \
         or follow the recipe for restoring without a server in the documentation.",
    ))
}

/// Refuses a unit name systemd already knows, also one that failed: the unit
/// may be the finished copy of another job, and a start that fails is stopped.
pub async fn unused(unit: &str, systemd: &Systemd) -> Result<(), StartError> {
    let mut show = systemd.show(unit, "LoadState").await;
    // A reload of systemd or a stalled disk may hold the answer up.
    for _ in 1..CHECK_TRIES {
        if show.is_ok() {
            break;
        }
        tokio::time::sleep(CHECK_PAUSE).await;
        show = systemd.show(unit, "LoadState").await;
    }
    let show = show.map_err(|e| refuse(START_FAILED, e))?;
    if property(&show, "LoadState") == "not-found" {
        return Ok(());
    }
    Err(refuse(
        START_FAILED,
        format!(
            "This host already has a unit {unit}, which this restore did not start, so it is \
             left alone. Start the restore again to get another name."
        ),
    ))
}

/// Proves that this host confines a unit with [`confinement_args`], by letting
/// such a unit print what it sees mounted. What systemd was asked for proves
/// nothing: it may drop the confinement and still report success.
pub async fn probe(launch: &Launch) -> Result<(), StartError> {
    check(launch)?;
    // The mount table names resolved paths.
    let resolve = |path: &Path| {
        std::fs::canonicalize(path).map_err(|e| {
            refuse(
                CONFINEMENT,
                format!("cannot resolve {}: {e}", path.display()),
            )
        })
    };
    let (dir, hidden) = (resolve(&launch.dir)?, resolve(&launch.hidden)?);
    if dir.starts_with(&hidden) || hidden.starts_with(&dir) {
        return Err(refuse(
            START_FAILED,
            "a restore directory that overlaps the agent state is not allowed",
        ));
    }
    let port = launch.settings.iter().find(|(name, _)| name == "port");
    if let Some(message) = selinux_refusal(
        Path::new("/sys/fs/selinux/enforce"),
        &selinux_type(&launch.bin_dir.join("postgres")),
        &selinux_type(&dir),
        &dir,
        port.map_or("PORT", |(_, port)| port),
    ) {
        return Err(refuse(SELINUX, message));
    }
    let mounts = mounts_of_a_probe(launch, &hidden).await?;
    confined(&mounts, &dir, &hidden).map_err(|seen| {
        refuse(
            CONFINEMENT,
            format!(
                "this host does not keep a unit inside its directory: {seen}. The restored \
                 cluster could write into the files of other servers, so it is not started. \
                 Containers such as LXC often drop this protection; restore on a virtual \
                 machine or on bare metal."
            ),
        )
    })
}

/// The `/proc/self/mountinfo` of a short unit with the confinement of the copy.
async fn mounts_of_a_probe(launch: &Launch, hidden: &Path) -> Result<String, StartError> {
    let unit = format!("{}-probe", launch.unit);
    let path = hidden.join(format!("{unit}.mounts"));
    let cannot =
        |e: std::io::Error| refuse(CONFINEMENT, format!("cannot read what the probe saw: {e}"));
    match std::fs::remove_file(&path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(cannot(e)),
        _ => {}
    }
    // systemd writes into this file before the unit is confined.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(cannot)?;

    let mut args = run_head(&unit, &launch.account);
    args.push("--property=Type=oneshot".into());
    args.extend(confinement_args(&launch.dir, &launch.hidden));
    args.push(arg("--property=StandardOutput=file:", &path));
    args.extend(["--", "/bin/cat", "/proc/self/mountinfo"].map(OsString::from));
    let systemd = &launch.systemd;
    let ran = systemd.call(&systemd.run, args, CALL_TIMEOUT).await;
    let failed = match ran {
        Ok(Ran { code: Some(0), .. }) => None,
        Ok(ran) => Some(systemd.failure(&unit, CONFINEMENT, &ran.excerpt).await),
        Err(e) => Some(refuse(CONFINEMENT, format!("systemd-run: {e}"))),
    };
    let mut bytes = Vec::new();
    let read = file.take(MAX_MOUNTINFO + 1).read_to_end(&mut bytes);
    let _ = std::fs::remove_file(&path);
    if let Some(mut error) = failed {
        let probe = Cluster {
            unit,
            dir: launch.dir.clone(),
            systemd: systemd.clone(),
        };
        if let Err(e) = probe.stop().await {
            error.message = format!("{}; {e}", error.message);
        }
        return Err(error);
    }
    read.map_err(cannot)?;
    if bytes.len() as u64 > MAX_MOUNTINFO {
        return Err(cannot(std::io::Error::other(
            "the mount table is too large",
        )));
    }
    String::from_utf8(bytes).map_err(|e| cannot(std::io::Error::other(e)))
}

/// Whether `mountinfo` shows everything read-only but `dir`, the private
/// temporary directories and the kernel's own trees, with `hidden` covered.
/// The error starts with the mount point that says otherwise.
fn confined(mountinfo: &str, dir: &Path, hidden: &Path) -> Result<(), String> {
    const KERNEL_AND_PRIVATE: [&str; 5] = ["/proc", "/sys", "/dev", "/tmp", "/var/tmp"];
    if !mountinfo.ends_with('\n') {
        return Err("the mount table is not complete".to_string());
    }
    // The last mount at a point is the one that is seen.
    let mut mounts = BTreeMap::new();
    for line in mountinfo.lines() {
        let mut fields = line.split(' ');
        let point = fields.nth(4).map(unescape);
        let options = fields.next();
        let kind = fields.skip_while(|f| *f != "-").nth(1);
        let (Some(point), Some(options), Some(kind)) = (point, options, kind) else {
            return Err(format!("a line of the mount table is not whole: {line:?}"));
        };
        mounts.insert(PathBuf::from(point), (options, kind));
    }
    let writable = |options: &str| !options.split(',').any(|o| o == "ro");
    for (point, (options, kind)) in &mounts {
        // Nothing can be written through an automount that has not mounted.
        let skipped = *kind == "autofs"
            || point == dir
            || KERNEL_AND_PRIVATE.iter().any(|p| point.starts_with(p));
        if !skipped && writable(options) {
            return Err(format!("{} is writable", point.display()));
        }
    }
    if !mounts.contains_key(Path::new("/")) {
        return Err("/ is missing from the mount table".to_string());
    }
    if !mounts.get(dir).is_some_and(|(o, _)| writable(o)) {
        return Err(format!(
            "{} is not mounted writable for the unit",
            dir.display()
        ));
    }
    if !mounts.get(hidden).is_some_and(|(_, k)| *k == "tmpfs") {
        return Err(format!("{} is not hidden from the unit", hidden.display()));
    }
    Ok(())
}

/// The kernel writes a space, a tab, a newline and a backslash in octal.
fn unescape(point: &str) -> String {
    point
        .replace(r"\040", " ")
        .replace(r"\011", "\t")
        .replace(r"\012", "\n")
        .replace(r"\134", r"\")
}

/// The type in the SELinux label of a file; empty without one.
fn selinux_type(path: &Path) -> String {
    let mut label = [0u8; 256];
    let read = rustix::fs::getxattr(path, "security.selinux", &mut label[..]).unwrap_or(0);
    String::from_utf8_lossy(&label[..read])
        .trim_end_matches('\0')
        .split(':')
        .nth(2)
        .unwrap_or_default()
        .to_string()
}

/// Why an enforcing SELinux would keep `postgres` out of the restore directory.
/// The probe cannot see this: `cat` does not enter the domain of the server.
fn selinux_refusal(
    enforce: &Path,
    postgres_type: &str,
    dir_type: &str,
    dir: &Path,
    port: &str,
) -> Option<String> {
    let enforcing = std::fs::read_to_string(enforce).is_ok_and(|v| v.trim() == "1");
    if !enforcing || postgres_type != "postgresql_exec_t" || dir_type == "postgresql_db_t" {
        return None;
    }
    let root = dir.parent().unwrap_or(dir).display();
    Some(format!(
        "SELinux would keep PostgreSQL out of {dir}. Label the restore root and the port, then \
         start the restore again: semanage fcontext -a -t postgresql_db_t '{root}(/.*)?' && \
         restorecon -Rv {root} && semanage port -a -t postgresql_port_t -p tcp {port}",
        dir = dir.display()
    ))
}

/// Nothing reaches an argv unchecked. systemd expands `$` in a command line.
fn check(launch: &Launch) -> Result<(), StartError> {
    let bad = |what: &str| Err(refuse(START_FAILED, format!("{what} is not allowed")));
    if !valid_unit(&launch.unit) {
        return bad("the unit name");
    }
    let paths = [&launch.dir, &launch.bin_dir, &launch.hidden];
    if !paths.into_iter().all(|p| plain_path(p)) {
        return bad("a path of the restored cluster");
    }
    if launch.dir.starts_with(&launch.hidden) || launch.hidden.starts_with(&launch.dir) {
        return bad("a restore directory that overlaps the agent state");
    }
    let settings = launch.settings.iter().flat_map(|(n, v)| [n, v]);
    if settings
        .chain([&launch.account])
        .any(|s| s.contains(['\0', '\n', '$']))
    {
        return bad("a setting of the restored cluster");
    }
    Ok(())
}

fn valid_unit(unit: &str) -> bool {
    unit.strip_prefix(UNIT_PREFIX)
        .is_some_and(|id| id.len() == 12 && id.bytes().all(|b| b.is_ascii_hexdigit()))
}

impl Systemd {
    async fn call(
        &self,
        program: &Path,
        args: Vec<OsString>,
        timeout: Duration,
    ) -> Result<Ran, RunError> {
        let spec = Spec {
            program: program.to_path_buf(),
            args,
            env: Vec::new(),
            account: None,
        };
        run_buffered(&spec, timeout, None).await
    }

    async fn ctl(&self, args: &[&str]) -> Result<Ran, RunError> {
        let args = args.iter().map(OsString::from).collect();
        self.call(&self.ctl, args, CHECK_TIMEOUT).await
    }

    /// `Name=value` lines of `systemctl show`.
    async fn show(&self, unit: &str, names: &str) -> Result<String, String> {
        let ran = self
            .ctl(&["show", "-p", names, unit])
            .await
            .and_then(Ran::ok)
            .map_err(|e| format!("systemctl show {unit}: {e}"))?;
        Ok(String::from_utf8_lossy(&ran.stdout).into_owned())
    }

    /// Why a unit did not start, from what systemd kept of it.
    async fn failure(&self, unit: &str, code: &'static str, said: &str) -> StartError {
        let show = self
            .show(unit, "ActiveState,Result,ExecMainStatus")
            .await
            .unwrap_or_default();
        let status = property(&show, "ExecMainStatus");
        match status {
            "226" => refuse(
                CONFINEMENT,
                format!("systemd could not confine the unit {unit}: {said}"),
            ),
            "217" => refuse(
                START_FAILED,
                format!("systemd does not know the account the unit {unit} runs as: {said}"),
            ),
            _ => refuse(
                code,
                format!(
                    "the unit {unit} did not start (exit status {status:?}, result {:?}): {said}",
                    property(&show, "Result")
                ),
            ),
        }
    }
}

fn property<'a>(show: &'a str, name: &str) -> &'a str {
    show.lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
        .unwrap_or_default()
}

/// A restored cluster in its transient unit.
#[derive(Debug, Clone)]
pub struct Cluster {
    pub unit: String,
    pub dir: PathBuf,
    pub systemd: Systemd,
}

impl Cluster {
    /// Starts `postgres` and returns as soon as systemd runs it; whoever
    /// waits for recovery decides how long that may take.
    pub async fn start(launch: &Launch) -> Result<Cluster, StartError> {
        probe(launch).await?;
        // postgres could not replace a log in a directory of root, and
        // systemd would create it readable by everyone.
        std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(launch.dir.join(LOG))
            .map_err(|e| refuse(START_FAILED, format!("cannot open the server log: {e}")))?;
        let cluster = Cluster {
            unit: launch.unit.clone(),
            dir: launch.dir.clone(),
            systemd: launch.systemd.clone(),
        };
        if let Err(mut error) = cluster.launch(launch).await {
            // It may have started all the same.
            if let Err(e) = cluster.stop().await {
                error.message = format!("{}; {e}", error.message);
            }
            return Err(error);
        }
        Ok(cluster)
    }

    async fn launch(&self, launch: &Launch) -> Result<(), StartError> {
        let ran = self
            .systemd
            .call(&self.systemd.run, unit_args(launch), CALL_TIMEOUT)
            .await
            .map_err(|e| refuse(START_FAILED, format!("systemd-run: {e}")))?;
        // `systemd-run` also succeeds when the process did not start.
        // Without an answer whoever waits for recovery asks again.
        let state = self.systemd.show(&self.unit, "ActiveState").await;
        let down =
            state.is_ok_and(|s| !matches!(property(&s, "ActiveState"), "active" | "activating"));
        if ran.code == Some(0) && !down {
            return Ok(());
        }
        Err(self
            .systemd
            .failure(&self.unit, START_FAILED, &ran.excerpt)
            .await)
    }

    /// Whether the unit runs. `None` is no answer: systemd cannot be asked
    /// now, or the unit is between two states.
    pub async fn running(&self) -> Option<bool> {
        let show = self.systemd.show(&self.unit, "ActiveState").await.ok()?;
        match property(&show, "ActiveState") {
            "active" | "reloading" => Some(true),
            "inactive" | "failed" => Some(false),
            _ => None,
        }
    }

    pub async fn main_pid(&self) -> Option<u32> {
        let show = self.systemd.show(&self.unit, "MainPID").await.ok()?;
        property(&show, "MainPID")
            .parse()
            .ok()
            .filter(|pid| *pid > 0)
    }

    /// Ends every process of the copy at once, for a disk that is filling up:
    /// a shutdown would let the record being replayed, which may copy a whole
    /// database, be written to its end. `stop` still has to follow.
    pub async fn kill(&self) {
        let _ = self
            .systemd
            .ctl(&["kill", "--signal=SIGKILL", &self.unit])
            .await;
    }

    /// Stops the unit and forgets its failure, keeping every file. Success
    /// means systemd says nothing of it runs.
    pub async fn stop(&self) -> Result<(), String> {
        let stopped = self
            .systemd
            .call(
                &self.systemd.ctl,
                vec!["stop".into(), self.unit.clone().into()],
                STOP_WITHIN,
            )
            .await;
        let killed = matches!(stopped, Err(RunError::Timeout));
        if killed {
            let _ = self
                .systemd
                .ctl(&["kill", "--signal=SIGKILL", &self.unit])
                .await;
        }
        let mut tries = if killed { 20 } else { 1 };
        loop {
            let show = self.systemd.show(&self.unit, "ActiveState").await?;
            let state = property(&show, "ActiveState");
            if matches!(state, "inactive" | "failed") {
                break;
            }
            tries -= 1;
            if tries == 0 {
                return Err(format!("the unit {} is still {state:?}", self.unit));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // Fails for a unit systemd has already forgotten.
        let _ = self.systemd.ctl(&["reset-failed", &self.unit]).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example() -> Launch {
        Launch {
            unit: "lodestore-pitr-0123456789ab".into(),
            dir: "/var/lib/lodestore-pitr/0123456789ab".into(),
            bin_dir: "/usr/lib/postgresql/16/bin".into(),
            account: "postgres".into(),
            hidden: "/var/lib/lodestore".into(),
            settings: vec![
                ("port".into(), "5499".into()),
                (
                    "restore_command".into(),
                    "cp /var/lib/lodestore-pitr/0123456789ab/wal/%f %p".into(),
                ),
            ],
            systemd: Systemd::default(),
        }
    }

    #[test]
    fn unit_args_is_the_expected_argv() {
        let expected = [
            "--unit=lodestore-pitr-0123456789ab",
            "--uid=postgres",
            "--quiet",
            "--property=KillMode=mixed",
            "--property=KillSignal=SIGINT",
            "--property=TimeoutStopSec=15s",
            "--property=ProtectSystem=strict",
            "--property=ProtectHome=read-only",
            "--property=ReadWritePaths=/var/lib/lodestore-pitr/0123456789ab",
            "--property=TemporaryFileSystem=/var/lib/lodestore:ro",
            "--property=PrivateTmp=yes",
            "--property=NoNewPrivileges=yes",
            "--property=MountFlags=private",
            "--property=OOMScoreAdjust=500",
            "--property=IOSchedulingPriority=7",
            "--property=StandardOutput=file:/var/lib/lodestore-pitr/0123456789ab/postgres.log",
            "--property=StandardError=inherit",
            "--",
            "/usr/lib/postgresql/16/bin/postgres",
            "-D",
            "/var/lib/lodestore-pitr/0123456789ab/data",
            "-c",
            "port=5499",
            "-c",
            "restore_command=cp /var/lib/lodestore-pitr/0123456789ab/wal/%f %p",
        ]
        .map(OsString::from);
        let launch = example();
        let args = unit_args(&launch);
        assert_eq!(args, expected);
        for arg in confinement_args(&launch.dir, &launch.hidden) {
            assert!(args.contains(&arg), "{arg:?}");
        }
        assert!(args.iter().all(|a| !a.as_encoded_bytes().contains(&b'$')));
    }

    #[test]
    fn unit_name_takes_the_random_end_of_the_job_id() {
        assert_eq!(
            unit_name("0190f0c2-1111-7abc-8def-0123456789ab").as_deref(),
            Some("lodestore-pitr-0123456789ab")
        );
        for bad in [
            "",
            "0123456789a",
            "0190f0c2-not-hex-at-all",
            "../0123456789ab",
        ] {
            assert_eq!(unit_name(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_host_without_systemd_is_refused() {
        let systemd = Systemd {
            run: "/nonexistent/systemd-run".into(),
            ctl: "/nonexistent/systemctl".into(),
            booted: "/nonexistent/systemd".into(),
        };
        let error = supervisor_ready(&systemd).unwrap_err();
        assert_eq!(error.code, "pitr_needs_systemd");
        let booted = Systemd {
            booted: "/".into(),
            ..systemd
        };
        supervisor_ready(&booted).unwrap();
    }

    #[test]
    fn a_stop_fits_into_the_drain_of_the_agent() {
        assert!(STOP_WITHIN < crate::session::JOBS_DRAIN);
    }

    #[tokio::test]
    async fn only_a_unit_systemd_does_not_know_is_unused() {
        use std::os::unix::fs::PermissionsExt;
        let scratch = tempfile::tempdir().unwrap();
        let ctl = scratch.path().join("systemctl");
        let systemd = Systemd {
            ctl: ctl.clone(),
            ..Systemd::default()
        };
        for (script, free) in [
            ("echo LoadState=not-found", true),
            ("echo LoadState=loaded", false),
            ("echo LoadState=masked", false),
            ("exit 0", false),
            ("exit 1", false),
            // No answer at first, as during a reload of systemd.
            (
                "[ -e \"$0.asked\" ] || { touch \"$0.asked\"; exit 1; }; echo LoadState=not-found",
                true,
            ),
        ] {
            std::fs::write(&ctl, format!("#!/bin/sh\n{script}\n")).unwrap();
            std::fs::set_permissions(&ctl, std::fs::Permissions::from_mode(0o755)).unwrap();
            let answer = unused("lodestore-pitr-0123456789ab", &systemd).await;
            assert_eq!(answer.is_ok(), free, "{script}: {answer:?}");
        }
    }

    const DIR: &str = "/var/lib/lodestore-pitr/0123456789ab";
    const HIDDEN: &str = "/var/lib/lodestore";

    fn judge(mountinfo: &str) -> Result<(), String> {
        confined(mountinfo, Path::new(DIR), Path::new(HIDDEN))
    }

    /// A confined unit plus `more` mounts: (mount point, options, type).
    fn mounts(more: &[(&str, &str, &str)]) -> String {
        [
            ("/", "ro,relatime", "ext4"),
            (DIR, "rw,relatime", "ext4"),
            (HIDDEN, "ro,nodev", "tmpfs"),
        ]
        .iter()
        .chain(more)
        .enumerate()
        .map(|(n, (point, options, kind))| {
            format!("{n} 0 0:{n} / {point} {options} shared:1 - {kind} source rw\n")
        })
        .collect()
    }

    /// Both taken with the arguments of a probe under systemd 239: in a
    /// container that may mount, and in one that may not, where the unit ran
    /// all the same and reported success.
    #[test]
    fn confined_reads_what_systemd_239_really_did() {
        judge(include_str!("testdata/el8-confined.mountinfo")).unwrap();
        let error = judge(include_str!("testdata/el8-unconfined.mountinfo")).unwrap_err();
        assert!(error.starts_with("/ "), "{error}");
    }

    #[test]
    fn confined_judges_every_mount_point() {
        judge(&mounts(&[])).unwrap();
        for skipped in [
            "/proc/x",
            "/sys",
            "/dev/shm",
            "/tmp",
            "/var/tmp",
            "/tmp/below",
        ] {
            judge(&mounts(&[(skipped, "rw", "tmpfs")])).expect(skipped);
        }
        for point in [
            "/home",
            "/run/user/0",
            "/tmpfiles",
            "/var/lib/lodestore-pitr",
            "/var/lib/lodestore-pitr/0123456789ab/inner",
        ] {
            let error = judge(&mounts(&[(point, "rw,nosuid", "ext4")])).unwrap_err();
            assert!(error.starts_with(&format!("{point} ")), "{error}");
        }
        // The last mount at a point is the one that is seen.
        judge(&mounts(&[("/mnt", "rw", "ext4"), ("/mnt", "ro", "ext4")])).unwrap();
        judge(&mounts(&[("/mnt", "ro", "ext4"), ("/mnt", "rw", "ext4")])).unwrap_err();
        judge(&mounts(&[(DIR, "ro", "ext4")])).unwrap_err();
        judge(&mounts(&[(HIDDEN, "ro", "ext4")])).unwrap_err();
        // An automount nothing was mounted on cannot be written through.
        judge(&mounts(&[("/net", "rw", "autofs")])).unwrap();
        judge(&mounts(&[("/net", "rw", "autofs"), ("/net", "rw", "nfs4")])).unwrap_err();
        let error = judge(&mounts(&[(r"/mnt/a\040b", "rw", "ext4")])).unwrap_err();
        assert!(error.starts_with("/mnt/a b "), "{error}");
    }

    #[test]
    fn confined_refuses_what_it_cannot_read() {
        let whole = mounts(&[]);
        let lines: Vec<&str> = whole.lines().collect();
        for (cut, named) in [
            (String::new(), "complete"),
            (whole.trim_end().to_string(), "complete"),
            (format!("{whole}9 0 0:9 / /home\n"), "line"),
            (format!("{}\n{}\n", lines[1], lines[2]), "/ "),
            (format!("{}\n{}\n", lines[0], lines[2]), DIR),
            (format!("{}\n{}\n", lines[0], lines[1]), HIDDEN),
        ] {
            let error = judge(&cut).unwrap_err();
            assert!(error.contains(named), "{error} should name {named}");
        }
    }

    #[test]
    fn selinux_refuses_only_a_directory_postgres_may_not_use() {
        let scratch = tempfile::tempdir().unwrap();
        let enforce = scratch.path().join("enforce");
        let dir = Path::new(DIR);
        let refusal = |postgres: &str, dir_type: &str| {
            selinux_refusal(&enforce, postgres, dir_type, dir, "5499")
        };
        assert_eq!(refusal("postgresql_exec_t", "var_lib_t"), None);
        std::fs::write(&enforce, "0").unwrap();
        assert_eq!(refusal("postgresql_exec_t", "var_lib_t"), None);
        std::fs::write(&enforce, "1").unwrap();
        // The unit would not enter `postgresql_t`.
        assert_eq!(refusal("bin_t", "var_lib_t"), None);
        assert_eq!(refusal("postgresql_exec_t", "postgresql_db_t"), None);
        let text = refusal("postgresql_exec_t", "var_lib_t").unwrap();
        for part in [
            DIR,
            "semanage fcontext -a -t postgresql_db_t '/var/lib/lodestore-pitr(/.*)?'",
            "restorecon -Rv /var/lib/lodestore-pitr",
            "semanage port -a -t postgresql_port_t -p tcp 5499",
        ] {
            assert!(text.contains(part), "{text}");
        }
    }
}
