//! The `/dev/nbdN` device a disk of a restored virtual machine is read from.
//! The agent serves the decrypted disk on a Unix socket and `qemu-nbd` connects
//! the kernel's NBD client to it, so `qemu-img` can copy it. The device is the
//! host's view of a guest disk, so it is attached read-only for the time of the
//! copy and hidden from the host's udev rules (blkid, `/dev/disk/by-*` links,
//! LVM and md autoactivation, udisks). Everything runs under one `flock`, and
//! the agent releases only devices it recorded itself.

use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use lodestore_format::vm;
use rustix::fs::{FlockOperation, Mode, OFlags, flock};

use crate::jobs::parent_table::BoxFuture;

/// The folder with one subfolder per restore job; a job's `device` file names
/// the device it attached.
pub const RESTORE_RUN_ROOT: &str = "/run/lodestore/restore";
/// The record of a job's device, inside the job's folder.
pub const RECORD_FILE: &str = "device";
/// The socket of a job's NBD server, inside the job's folder.
pub const SOCKET_FILE: &str = "nbd.sock";

const RULES_FILE: &str = "59-lodestore-nbd.rules";
const RULES: &str = "KERNEL==\"nbd*\", ENV{UDEV_DISABLE_PERSISTENT_STORAGE_RULES_FLAG}=\"1\", ENV{SYSTEMD_READY}=\"0\", ENV{UDISKS_IGNORE}=\"1\"\n";
const SECTOR: u64 = 512;
const POLL: Duration = Duration::from_millis(20);

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum NbdError {
    /// There is no device to use: the module is missing or all devices are taken.
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    Failed(String),
    /// The attach failed after the device connected, and the device would
    /// not detach: it stays connected and on record.
    #[error("{message}")]
    Stuck { device: PathBuf, message: String },
}

impl NbdError {
    /// The code a job reports to the provider.
    pub fn code(&self) -> &'static str {
        match self {
            NbdError::Unavailable(_) => "restore_nbd_unavailable",
            NbdError::Failed(_) | NbdError::Stuck { .. } => "restore_nbd_failed",
        }
    }
}

fn failed(what: &str, e: impl std::fmt::Display) -> NbdError {
    NbdError::Failed(format!("{what}: {e}"))
}

pub trait NbdAttach: Send + Sync {
    /// Whether a device can be attached on this node at all, asked before a
    /// restore starts anything.
    fn check(&self) -> Result<(), NbdError> {
        Ok(())
    }

    /// Connects the export `export` of the NBD server at `socket` to a free
    /// `/dev/nbdN` and returns it. `size` is the disk's size in bytes and must
    /// be the size of the device. The device is written to `record`.
    fn attach<'a>(
        &'a self,
        socket: &'a Path,
        export: &'a str,
        size: u64,
        record: &'a Path,
    ) -> BoxFuture<'a, Result<PathBuf, NbdError>>;

    /// Disconnects `device` and removes `record`.
    fn detach<'a>(
        &'a self,
        device: &'a Path,
        record: &'a Path,
    ) -> BoxFuture<'a, Result<(), NbdError>>;
}

#[derive(Debug, Clone)]
pub struct QemuNbd {
    pub qemu_nbd: PathBuf,
    pub udevadm: PathBuf,
    pub sys_root: PathBuf,
    pub proc_root: PathBuf,
    pub lock_path: PathBuf,
    pub rules_dir: PathBuf,
    /// How long a device may take to appear in or leave `/sys/block`.
    pub pid_wait: Duration,
}

impl Default for QemuNbd {
    fn default() -> Self {
        QemuNbd {
            qemu_nbd: PathBuf::from("/usr/bin/qemu-nbd"),
            udevadm: PathBuf::from("/usr/bin/udevadm"),
            sys_root: PathBuf::from("/sys"),
            proc_root: PathBuf::from("/proc"),
            lock_path: PathBuf::from("/run/lodestore/nbd.lock"),
            rules_dir: PathBuf::from("/run/udev/rules.d"),
            pid_wait: Duration::from_secs(10),
        }
    }
}

impl NbdAttach for QemuNbd {
    fn check(&self) -> Result<(), NbdError> {
        if !self.qemu_nbd.is_file() {
            return Err(NbdError::Unavailable(format!(
                "{} is not installed; install qemu-utils",
                self.qemu_nbd.display()
            )));
        }
        self.module_ready()
    }

    fn attach<'a>(
        &'a self,
        socket: &'a Path,
        export: &'a str,
        size: u64,
        record: &'a Path,
    ) -> BoxFuture<'a, Result<PathBuf, NbdError>> {
        Box::pin(async move {
            let (this, socket, export, record) = (
                self.clone(),
                socket.to_path_buf(),
                export.to_string(),
                record.to_path_buf(),
            );
            tokio::task::spawn_blocking(move || {
                this.attach_blocking(&socket, &export, size, &record)
            })
            .await
            .map_err(|e| failed("the attach did not finish", e))?
        })
    }

    fn detach<'a>(
        &'a self,
        device: &'a Path,
        record: &'a Path,
    ) -> BoxFuture<'a, Result<(), NbdError>> {
        Box::pin(async move {
            let (this, device, record) = (self.clone(), device.to_path_buf(), record.to_path_buf());
            tokio::task::spawn_blocking(move || this.detach_blocking(&device, &record))
                .await
                .map_err(|e| failed("the detach did not finish", e))?
        })
    }
}

/// `nbdN` of `/dev/nbdN`, for one to three digits.
fn device_name(device: &Path) -> Option<&str> {
    let name = device.strip_prefix("/dev").ok()?.to_str()?;
    let digits = name.strip_prefix("nbd")?;
    ((1..=3).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())).then_some(name)
}

/// The socket is part of a URI, so only plain path characters are allowed.
fn plain_socket(socket: &Path) -> bool {
    socket.to_str().is_some_and(|s| {
        s.starts_with('/')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
            && !s.split('/').any(|c| c == "..")
    })
}

fn write_record(record: &Path, device: &Path) -> Result<(), NbdError> {
    if let Some(dir) = record.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| failed("cannot create the restore folder", e))?;
    }
    let mut file = File::create(record).map_err(|e| failed("cannot record the device", e))?;
    writeln!(file, "{}", device.display()).map_err(|e| failed("cannot record the device", e))
}

fn forget(record: &Path) {
    if let Err(e) = fs::remove_file(record)
        && e.kind() != io::ErrorKind::NotFound
    {
        tracing::warn!(record = %record.display(), "cannot remove the device record: {e}");
    }
}

/// Whether some job still has a device on record under `root`.
fn has_records(root: &Path) -> bool {
    fs::read_dir(root).is_ok_and(|entries| {
        entries
            .flatten()
            .any(|e| e.path().join(RECORD_FILE).is_file())
    })
}

impl QemuNbd {
    fn locked<T>(&self, work: impl FnOnce() -> Result<T, NbdError>) -> Result<T, NbdError> {
        if let Some(dir) = self.lock_path.parent() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| failed("cannot create the lock folder", e))?;
        }
        let lock = rustix::fs::open(
            &self.lock_path,
            OFlags::CREATE | OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|e| failed("cannot open the NBD lock", e))?;
        flock(&lock, FlockOperation::LockExclusive)
            .map_err(|e| failed("cannot take the NBD lock", e))?;
        work()
    }

    fn attach_blocking(
        &self,
        socket: &Path,
        export: &str,
        size: u64,
        record: &Path,
    ) -> Result<PathBuf, NbdError> {
        if vm::device_from_pve(export).is_none() {
            return Err(NbdError::Failed("the export name is not a disk".into()));
        }
        if !plain_socket(socket) {
            return Err(NbdError::Failed(
                "the NBD socket path has characters that are not allowed".into(),
            ));
        }
        if size == 0 || !size.is_multiple_of(SECTOR) {
            return Err(NbdError::Failed(format!(
                "the disk is {size} bytes, not a multiple of {SECTOR} bytes"
            )));
        }
        let uri = format!("nbd+unix:///{export}?socket={}", socket.display());
        self.locked(|| {
            let attached = self.attach_locked(&uri, size, record);
            if attached.is_err() {
                self.drop_rules_if_unused(record);
            }
            attached
        })
    }

    fn attach_locked(&self, uri: &str, size: u64, record: &Path) -> Result<PathBuf, NbdError> {
        self.module_ready()?;
        self.write_rules()?;
        let mut last_busy = None;
        for number in self.device_numbers() {
            let name = format!("nbd{number}");
            if self.pid_file(&name).exists() {
                continue;
            }
            let device = PathBuf::from(format!("/dev/{name}"));
            write_record(record, &device)?;
            match self.connect(&device, uri, record) {
                Ok(()) => return self.confirm(&name, device, size, record),
                Err(why) if why.to_ascii_lowercase().contains("busy") => {
                    forget(record);
                    last_busy = Some(why);
                }
                Err(why) => {
                    forget(record);
                    return Err(NbdError::Failed(format!(
                        "qemu-nbd could not attach {}: {why}",
                        device.display()
                    )));
                }
            }
        }
        Err(NbdError::Unavailable(format!(
            "every /dev/nbdN device is in use{}; raise nbds_max of the nbd module",
            last_busy.map(|w| format!(" ({w})")).unwrap_or_default()
        )))
    }

    fn pid_file(&self, name: &str) -> PathBuf {
        self.sys_root.join("block").join(name).join("pid")
    }

    /// The agent cannot load a module (`ProtectKernelModules`), so `nbd` must
    /// be loaded already, and with `max_part=0`: with partitions the host
    /// would see and probe the partitions of a guest disk.
    fn module_ready(&self) -> Result<(), NbdError> {
        if !self.sys_root.join("block/nbd0").exists() {
            return Err(NbdError::Unavailable(
                "the nbd kernel module is not loaded on this node; run lodestore-agent pve install on it, or modprobe nbd max_part=0 as root".into(),
            ));
        }
        let param = self.sys_root.join("module/nbd/parameters/max_part");
        match fs::read_to_string(&param).map(|t| t.trim().parse::<u32>()) {
            Ok(Ok(0)) => Ok(()),
            Ok(Ok(n)) => Err(NbdError::Unavailable(format!(
                "the nbd kernel module is loaded with max_part={n}, so this node would see the partitions of a restored disk; unload it (rmmod nbd) and run lodestore-agent pve install, or modprobe nbd max_part=0 as root"
            ))),
            Ok(Err(e)) => Err(NbdError::Unavailable(format!(
                "cannot read {}: {e}",
                param.display()
            ))),
            Err(e) => Err(NbdError::Unavailable(format!(
                "cannot read {}: {e}; reload the nbd kernel module with modprobe nbd max_part=0 as root",
                param.display()
            ))),
        }
    }

    fn device_numbers(&self) -> Vec<u32> {
        let mut numbers: Vec<u32> = fs::read_dir(self.sys_root.join("block"))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let name = e.file_name();
                name.to_str()?.strip_prefix("nbd")?.parse().ok()
            })
            .collect();
        numbers.sort_unstable();
        numbers
    }

    fn write_rules(&self) -> Result<(), NbdError> {
        let path = self.rules_dir.join(RULES_FILE);
        if fs::read_to_string(&path).is_ok_and(|text| text == RULES) {
            return Ok(());
        }
        fs::create_dir_all(&self.rules_dir)
            .map_err(|e| failed("cannot create the udev rules folder", e))?;
        fs::write(&path, RULES).map_err(|e| failed("cannot write the udev rule", e))?;
        self.reload_udev()
    }

    fn reload_udev(&self) -> Result<(), NbdError> {
        let reloaded = Command::new(&self.udevadm)
            .args(["control", "--reload"])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| failed(&format!("cannot run {}", self.udevadm.display()), e))?;
        if reloaded.status.success() {
            return Ok(());
        }
        Err(failed(
            "udevadm control --reload failed",
            String::from_utf8_lossy(&reloaded.stderr).trim(),
        ))
    }

    /// Removes the rule once no job has a device on record. `record` is
    /// `{root}/{job}/device`.
    fn drop_rules_if_unused(&self, record: &Path) {
        let Some(root) = record.ancestors().nth(2) else {
            return;
        };
        self.drop_rules_unless_recorded(root);
    }

    fn drop_rules_unless_recorded(&self, root: &Path) {
        let rule = self.rules_dir.join(RULES_FILE);
        if !rule.exists() || has_records(root) {
            return;
        }
        if let Err(e) = fs::remove_file(&rule) {
            tracing::warn!(rule = %rule.display(), "cannot remove the udev rule: {e}");
        } else if let Err(e) = self.reload_udev() {
            tracing::warn!("{e}");
        }
    }

    /// Runs `qemu-nbd -c`, which forks and returns once the kernel has the
    /// connection. Its messages go to a file, not a pipe the daemon could keep open.
    fn connect(&self, device: &Path, uri: &str, record: &Path) -> Result<(), String> {
        let log = record.with_file_name("nbd.err");
        let sink =
            File::create(&log).map_err(|e| format!("cannot write {}: {e}", log.display()))?;
        let status = Command::new(&self.qemu_nbd)
            .arg("-c")
            .arg(device)
            .args(["-r", "-f", "raw"])
            .arg(uri)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(sink))
            .status();
        let text = fs::read_to_string(&log).unwrap_or_default();
        let _ = fs::remove_file(&log);
        match status {
            Ok(status) if status.success() => Ok(()),
            Ok(status) => Err(format!("{status}: {}", text.trim())),
            Err(e) => Err(format!("cannot run {}: {e}", self.qemu_nbd.display())),
        }
    }

    fn confirm(
        &self,
        name: &str,
        device: PathBuf,
        size: u64,
        record: &Path,
    ) -> Result<PathBuf, NbdError> {
        let undo = |error: NbdError| match self.detach_locked(&device, record) {
            Ok(()) => error,
            Err(e) => NbdError::Stuck {
                device: device.clone(),
                message: format!("{error}; {e}"),
            },
        };
        if !self.wait_until(|| self.pid_file(name).exists()) {
            return Err(undo(NbdError::Failed(format!(
                "the kernel did not connect {}",
                device.display()
            ))));
        }
        // The kernel sets the size after `qemu-nbd -c` returns: on a node it read 0 for a moment.
        self.wait_until(|| self.device_bytes(name) == Some(size));
        let bytes = self.device_bytes(name);
        if bytes != Some(size) {
            return Err(undo(NbdError::Failed(format!(
                "{} is {} bytes, the disk is {size} bytes",
                device.display(),
                bytes.map_or_else(|| "of unknown size".to_string(), |b| b.to_string())
            ))));
        }
        Ok(device)
    }

    fn device_bytes(&self, name: &str) -> Option<u64> {
        fs::read_to_string(self.sys_root.join("block").join(name).join("size"))
            .ok()
            .and_then(|text| text.trim().parse::<u64>().ok())
            .and_then(|sectors| sectors.checked_mul(SECTOR))
    }

    fn wait_until(&self, done: impl Fn() -> bool) -> bool {
        let deadline = Instant::now() + self.pid_wait;
        while !done() {
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(POLL);
        }
        true
    }

    fn detach_blocking(&self, device: &Path, record: &Path) -> Result<(), NbdError> {
        self.locked(|| self.detach_locked(device, record))
    }

    fn detach_locked(&self, device: &Path, record: &Path) -> Result<(), NbdError> {
        let name = device_name(device)
            .ok_or_else(|| NbdError::Failed("not an NBD device".into()))?
            .to_string();
        let run = Command::new(&self.qemu_nbd)
            .arg("-d")
            .arg(device)
            .stdin(Stdio::null())
            .output();
        let pid = self.pid_file(&name);
        if !self.wait_until(|| !pid.exists()) {
            let why = match run {
                Ok(out) => String::from_utf8_lossy(&out.stderr).trim().to_string(),
                Err(e) => e.to_string(),
            };
            return Err(NbdError::Failed(format!(
                "{} is still connected: {why}",
                device.display()
            )));
        }
        forget(record);
        self.drop_rules_if_unused(record);
        Ok(())
    }

    /// Whether `pid` is a `qemu-nbd` that serves `socket`.
    fn is_ours(&self, pid: &str, socket: &Path) -> bool {
        if pid.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let Ok(cmdline) = fs::read(self.proc_root.join(pid).join("cmdline")) else {
            return false;
        };
        let mut args = cmdline.split(|b| *b == 0);
        let tail = format!("?socket={}", socket.display());
        args.next().is_some_and(|a| a.ends_with(b"qemu-nbd"))
            && args.any(|a| a.ends_with(tail.as_bytes()))
    }

    fn release_stale(&self, job: &Path, record: &Path, device: &Path) -> Result<(), NbdError> {
        let ours = device_name(device).is_some_and(|name| {
            fs::read_to_string(self.pid_file(name))
                .is_ok_and(|pid| self.is_ours(pid.trim(), &job.join(SOCKET_FILE)))
        });
        if ours {
            return self.detach_locked(device, record);
        }
        forget(record);
        Ok(())
    }
}

/// At agent start, disconnects the devices the agent recorded and still holds
/// with a `qemu-nbd` of the recorded job. A recorded device that something else
/// holds is left alone and only its record goes.
pub fn clean_stale_devices(restore_run_root: &Path, nbd: &QemuNbd) {
    let Ok(entries) = fs::read_dir(restore_run_root) else {
        return;
    };
    for entry in entries.flatten() {
        let job = entry.path();
        let record = job.join(RECORD_FILE);
        let Ok(text) = fs::read_to_string(&record) else {
            continue;
        };
        let device = PathBuf::from(text.trim());
        let released = nbd.locked(|| nbd.release_stale(&job, &record, &device));
        if let Err(e) = released {
            tracing::warn!(job = %job.display(), "cannot release a stale NBD device: {e}");
        }
    }
    if nbd.rules_dir.join(RULES_FILE).exists() {
        let _ = nbd.locked(|| {
            nbd.drop_rules_unless_recorded(restore_run_root);
            Ok(())
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::OpenOptionsExt;

    const DISK: u64 = 1 << 20;

    struct Lab {
        tmp: tempfile::TempDir,
        nbd: QemuNbd,
    }

    fn script(path: &Path, calls: &Path, body: &str) {
        let text = format!(
            "#!/bin/sh\n{{ echo \"@$(basename \"$0\")\"; for a in \"$@\"; do echo \"$a\"; done; }} >> '{}'\n{body}\n",
            calls.display()
        );
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o755)
            .open(path)
            .unwrap();
        file.write_all(text.as_bytes()).unwrap();
    }

    fn lab() -> Lab {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for dir in [
            "bin",
            "sys/block",
            "sys/module/nbd/parameters",
            "proc",
            "udev",
        ] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        fs::write(root.join("sys/module/nbd/parameters/max_part"), "0\n").unwrap();
        let calls = root.join("calls");
        let sys = root.join("sys");
        let lab = root.display();
        let sys_dir = sys.display();
        script(
            &root.join("bin/qemu-nbd"),
            &calls,
            &format!(
                r#"dev=${{2##*/}}
case "$1" in
-c)
  if [ -f '{lab}/busy.'"$dev" ]; then echo "Failed: Device or resource busy" >&2; exit 1; fi
  if [ -f '{lab}/broken' ]; then echo "Failed: cannot connect" >&2; exit 1; fi
  [ -f '{lab}/udev/{RULES_FILE}' ] && echo present >> '{lab}/rule_at_connect'
  echo 4242 > '{sys_dir}/block/'"$dev"/pid
  if [ -f '{lab}/sectors.'"$dev" ]; then cp '{lab}/sectors.'"$dev" '{sys_dir}/block/'"$dev"/size; else echo 2048 > '{sys_dir}/block/'"$dev"/size; fi
  ;;
-d)
  [ -f '{lab}/stuck' ] || rm -f '{sys_dir}/block/'"$dev"/pid
  ;;
esac"#
            ),
        );
        script(&root.join("bin/udevadm"), &calls, "");
        let nbd = QemuNbd {
            qemu_nbd: root.join("bin/qemu-nbd"),
            udevadm: root.join("bin/udevadm"),
            sys_root: sys,
            proc_root: root.join("proc"),
            lock_path: root.join("run/nbd.lock"),
            rules_dir: root.join("udev"),
            pid_wait: Duration::from_millis(300),
        };
        Lab { tmp, nbd }
    }

    impl Lab {
        fn device(&self, name: &str, pid: Option<&str>) {
            let dir = self.tmp.path().join("sys/block").join(name);
            fs::create_dir_all(&dir).unwrap();
            if let Some(pid) = pid {
                fs::write(dir.join("pid"), format!("{pid}\n")).unwrap();
            }
        }

        fn flag(&self, name: &str) {
            fs::write(self.tmp.path().join(name), "1\n").unwrap();
        }

        fn job(&self, id: &str) -> (PathBuf, PathBuf) {
            let dir = self.tmp.path().join("restore").join(id);
            (dir.join(SOCKET_FILE), dir.join(RECORD_FILE))
        }

        fn rule(&self) -> PathBuf {
            self.tmp.path().join("udev").join(RULES_FILE)
        }

        fn calls(&self) -> Vec<(String, Vec<String>)> {
            let text = fs::read_to_string(self.tmp.path().join("calls")).unwrap_or_default();
            let mut out: Vec<(String, Vec<String>)> = Vec::new();
            for line in text.lines() {
                match line.strip_prefix('@') {
                    Some(name) => out.push((name.to_string(), Vec::new())),
                    None => out.last_mut().unwrap().1.push(line.to_string()),
                }
            }
            out
        }

        fn attach(&self, id: &str, export: &str, size: u64) -> Result<PathBuf, NbdError> {
            let (socket, record) = self.job(id);
            self.nbd.attach_blocking(&socket, export, size, &record)
        }
    }

    fn strings(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn attach_picks_first_free() {
        let lab = lab();
        lab.device("nbd0", Some("100"));
        lab.device("nbd1", None);
        let (socket, record) = lab.job("a");
        let device = lab.attach("a", "drive-scsi0", DISK).unwrap();
        assert_eq!(device, Path::new("/dev/nbd1"));
        assert_eq!(fs::read_to_string(&record).unwrap(), "/dev/nbd1\n");
        let rules = fs::read_to_string(lab.rule()).unwrap();
        for key in [
            "UDEV_DISABLE_PERSISTENT_STORAGE_RULES_FLAG",
            "SYSTEMD_READY",
            "UDISKS_IGNORE",
        ] {
            assert!(rules.contains(key), "{rules}");
        }
        let uri = format!("nbd+unix:///drive-scsi0?socket={}", socket.display());
        let want = strings(&["-c", "/dev/nbd1", "-r", "-f", "raw", &uri]);
        assert_eq!(
            lab.calls(),
            [
                ("udevadm".to_string(), strings(&["control", "--reload"])),
                ("qemu-nbd".to_string(), want),
            ]
        );
        assert!(lab.tmp.path().join("rule_at_connect").exists());
    }

    #[test]
    fn attach_checks_size() {
        let lab = lab();
        lab.device("nbd0", Some("100"));
        lab.device("nbd1", None);
        fs::write(lab.tmp.path().join("sectors.nbd1"), "4096\n").unwrap();
        let (_, record) = lab.job("a");
        let Err(NbdError::Failed(text)) = lab.attach("a", "drive-scsi0", DISK) else {
            panic!("a device of another size was accepted");
        };
        assert!(
            text.contains("2097152") && text.contains(&DISK.to_string()),
            "{text}"
        );
        let detached = strings(&["-d", "/dev/nbd1"]);
        assert!(
            lab.calls()
                .iter()
                .any(|(n, a)| n == "qemu-nbd" && *a == detached)
        );
        assert!(!record.exists());
        assert!(!lab.rule().exists());

        lab.flag("stuck");
        let Err(NbdError::Stuck { device, message }) = lab.attach("a", "drive-scsi0", DISK) else {
            panic!("a device that would not detach was dropped");
        };
        assert_eq!(device, Path::new("/dev/nbd1"));
        assert!(message.contains("still connected"), "{message}");
        assert_eq!(fs::read_to_string(&record).unwrap(), "/dev/nbd1\n");
        assert!(lab.rule().exists());
    }

    #[test]
    fn attach_waits_for_the_size() {
        let lab = lab();
        lab.device("nbd0", None);
        fs::write(lab.tmp.path().join("sectors.nbd0"), "0\n").unwrap();
        let dir = lab.tmp.path().join("sys/block/nbd0");
        let late = std::thread::spawn(move || {
            while !dir.join("pid").exists() {
                std::thread::sleep(Duration::from_millis(5));
            }
            std::thread::sleep(Duration::from_millis(100));
            fs::write(dir.join("size"), format!("{}\n", DISK / SECTOR)).unwrap();
        });
        let device = lab.attach("a", "drive-scsi0", DISK).unwrap();
        late.join().unwrap();
        assert_eq!(device, PathBuf::from("/dev/nbd0"));
    }

    #[test]
    fn attach_needs_the_module() {
        let lab = lab();
        let Err(NbdError::Unavailable(text)) = lab.attach("a", "drive-scsi0", DISK) else {
            panic!("a device was attached without the module");
        };
        assert!(text.contains("lodestore-agent pve install"), "{text}");
        assert!(lab.calls().is_empty(), "{:?}", lab.calls());
        assert!(!lab.rule().exists());

        lab.device("nbd0", None);
        let max_part = lab.nbd.sys_root.join("module/nbd/parameters/max_part");
        fs::write(&max_part, "16\n").unwrap();
        let Err(NbdError::Unavailable(text)) = lab.attach("a", "drive-scsi0", DISK) else {
            panic!("a device was attached with partition scanning on");
        };
        assert!(text.contains("max_part=16"), "{text}");
        assert!(lab.calls().is_empty(), "{:?}", lab.calls());

        fs::write(&max_part, "0\n").unwrap();
        assert_eq!(
            lab.attach("a", "drive-scsi0", DISK).unwrap(),
            Path::new("/dev/nbd0")
        );
    }

    #[test]
    fn attach_busy_moves_on() {
        let lab = lab();
        lab.device("nbd0", Some("100"));
        lab.device("nbd1", None);
        lab.device("nbd2", None);
        lab.flag("busy.nbd1");
        let (_, record) = lab.job("a");
        let device = lab.attach("a", "drive-scsi0", DISK).unwrap();
        assert_eq!(device, Path::new("/dev/nbd2"));
        assert_eq!(fs::read_to_string(record).unwrap(), "/dev/nbd2\n");

        lab.flag("broken");
        lab.device("nbd3", None);
        let Err(NbdError::Failed(text)) = lab.attach("b", "drive-scsi0", DISK) else {
            panic!("a failure other than busy went on");
        };
        assert!(text.contains("cannot connect"), "{text}");
        assert!(!lab.job("b").1.exists());
    }

    #[test]
    fn attach_refuses_what_is_not_plain() {
        let lab = lab();
        lab.device("nbd0", None);
        for export in ["scsi0", "drive-scsi0,x", "drive-unused0", ""] {
            assert!(lab.attach("a", export, DISK).is_err(), "{export}");
        }
        for size in [0, DISK + 100] {
            assert!(lab.attach("a", "drive-scsi0", size).is_err(), "{size}");
        }
        let (_, record) = lab.job("a");
        for socket in [
            "rel/nbd.sock",
            "/a/b?c/nbd.sock",
            "/a,b/nbd.sock",
            "/a/../b",
        ] {
            let got = lab
                .nbd
                .attach_blocking(Path::new(socket), "drive-scsi0", DISK, &record);
            assert!(got.is_err(), "{socket}");
        }
        assert!(lab.calls().is_empty());
    }

    #[test]
    fn detach_waits_for_pid() {
        let lab = lab();
        lab.device("nbd0", None);
        let (_, record) = lab.job("a");
        let device = lab.attach("a", "drive-scsi0", DISK).unwrap();
        assert!(lab.nbd.sys_root.join("block/nbd0/pid").exists());
        lab.nbd.detach_blocking(&device, &record).unwrap();
        let detached = strings(&["-d", "/dev/nbd0"]);
        assert!(
            lab.calls()
                .iter()
                .any(|(n, a)| n == "qemu-nbd" && *a == detached)
        );
        assert!(!lab.nbd.sys_root.join("block/nbd0/pid").exists());
        assert!(!record.exists());
        assert!(!lab.rule().exists());

        let device = lab.attach("a", "drive-scsi0", DISK).unwrap();
        lab.flag("stuck");
        let started = Instant::now();
        let Err(NbdError::Failed(text)) = lab.nbd.detach_blocking(&device, &record) else {
            panic!("a device that stays connected was released");
        };
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(text.contains("still connected"), "{text}");
        assert!(record.exists());
        assert!(
            lab.nbd
                .detach_blocking(Path::new("/dev/sda"), &record)
                .is_err()
        );
    }

    #[test]
    fn detach_keeps_rule_while_other_job_attached() {
        let lab = lab();
        lab.device("nbd0", None);
        lab.device("nbd1", None);
        let first = lab.attach("a", "drive-scsi0", DISK).unwrap();
        let second = lab.attach("b", "drive-scsi0", DISK).unwrap();
        assert_ne!(first, second);

        lab.nbd.detach_blocking(&first, &lab.job("a").1).unwrap();
        assert!(lab.rule().exists(), "the second job still needs the rule");
        lab.nbd.detach_blocking(&second, &lab.job("b").1).unwrap();
        assert!(!lab.rule().exists());
    }

    #[test]
    fn clean_stale_devices_only_recorded() {
        let lab = lab();
        let root = lab.tmp.path().join("restore");
        let sock = |id: &str| format!("{}/{id}/{SOCKET_FILE}", root.display());
        let qemu = |id: &str, dev: &str| {
            format!(
                "/usr/bin/qemu-nbd\0-c\0{dev}\0-r\0-f\0raw\0nbd+unix:///drive-scsi0?socket={}\0",
                sock(id)
            )
        };
        let process = |pid: &str, cmdline: &str| {
            let dir = lab.tmp.path().join("proc").join(pid);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("cmdline"), cmdline).unwrap();
        };
        for (id, dev) in [
            ("mine", "nbd0"),
            ("other_program", "nbd1"),
            ("other_job", "nbd2"),
        ] {
            let (_, record) = lab.job(id);
            fs::create_dir_all(record.parent().unwrap()).unwrap();
            fs::write(&record, format!("/dev/{dev}\n")).unwrap();
        }
        lab.device("nbd0", Some("100"));
        lab.device("nbd1", Some("200"));
        lab.device("nbd2", Some("300"));
        lab.device("nbd3", Some("400"));
        process("100", &qemu("mine", "/dev/nbd0"));
        process("200", "/usr/bin/sleep\u{0}30\u{0}");
        process("300", &qemu("someone_else", "/dev/nbd2"));
        process("400", &qemu("unrecorded", "/dev/nbd3"));
        fs::write(lab.rule(), RULES).unwrap();

        clean_stale_devices(&root, &lab.nbd);

        let detached: Vec<Vec<String>> = lab
            .calls()
            .into_iter()
            .filter(|(n, a)| n == "qemu-nbd" && a[0] == "-d")
            .map(|(_, a)| a)
            .collect();
        assert_eq!(detached, [strings(&["-d", "/dev/nbd0"])]);
        for id in ["mine", "other_program", "other_job"] {
            assert!(!lab.job(id).1.exists(), "{id}");
        }
        assert!(lab.nbd.sys_root.join("block/nbd1/pid").exists());
        assert!(lab.nbd.sys_root.join("block/nbd3/pid").exists());
        assert!(!lab.rule().exists(), "no record is left, so the rule goes");
    }

    #[test]
    fn check_needs_the_module_loaded_with_max_part_0() {
        let lab = lab();
        let unavailable = |lab: &Lab| match lab.nbd.check() {
            Err(NbdError::Unavailable(text)) => text,
            other => panic!("{other:?}"),
        };
        assert!(
            unavailable(&lab).contains("lodestore-agent pve install"),
            "a module that is not loaded is not loaded later: the agent cannot load it"
        );
        lab.device("nbd0", None);
        assert_eq!(lab.nbd.check(), Ok(()));
        let max_part = lab.nbd.sys_root.join("module/nbd/parameters/max_part");
        fs::write(&max_part, "15\n").unwrap();
        assert!(unavailable(&lab).contains("max_part=15"));
        fs::remove_file(&max_part).unwrap();
        assert!(unavailable(&lab).contains("max_part"));
        fs::write(&max_part, "0\n").unwrap();
        fs::remove_file(&lab.nbd.qemu_nbd).unwrap();
        assert!(unavailable(&lab).contains("qemu-utils"));
    }

    #[test]
    fn clean_stale_devices_ignores_a_missing_root() {
        let lab = lab();
        clean_stale_devices(&lab.tmp.path().join("nothing"), &lab.nbd);
        assert!(lab.calls().is_empty());
    }
}
