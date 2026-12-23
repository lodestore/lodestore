//! The directory of a restored cluster.
//!
//! Root and PID 1 open nothing by a name that `postgres` could swap: `<dir>`,
//! its log, `wal/` and the access files stay with root, and `postgres` gets
//! `data/`, `tablespaces/` and `run/` only when nothing is left to write there.

use std::fs::{File, Metadata, Permissions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener};
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, fchown};
use std::path::{Path, PathBuf};
use std::time::Duration;

use lodestore_format::fs::restore::SpaceReserve;
use lodestore_format::pb;
use lodestore_format::pg_physical::{
    Lsn, MAX_TABLESPACE_MAP_SIZE, parse_tablespace_map, render_tablespace_map, valid_seg_size,
};
use lodestore_format::source::{self, SourceKey};
use lodestore_proto::agent::v1::restore_spec::Target;
use lodestore_proto::agent::v1::{
    JobFinished, JobOutcome, PgPitrAction, PgPitrResult, PgPitrState, PgPitrTarget,
    PgPitrTargetKind, RestoreSpec,
};
use prost::Message;
use rustix::fs::{AtFlags, FileType, Mode, OFlags};

use super::config::{
    ControlData, max_wal_bytes, parse_controldata, render_auto_conf, render_hba, strip_includes,
};
use super::launch::{Systemd, plain_path, supervisor_ready};
use crate::db::clients::pg_server_bin;
use crate::db::process::{Spec, run_buffered};
use crate::db::{ClientRoots, Refused, refuse};
use crate::discovery::database::account;
use crate::jobs::JobCtx;
use crate::jobs::fetch::PackFetcher;
use crate::jobs::restore::{PlanSource, Prepared, RestoreOptions, execute_prepared};

pub(super) const NOT_ALLOWED: &str = "pitr_directory_not_allowed";
const NOT_EMPTY: &str = "pitr_directory_not_empty";
const LAYOUT: &str = "pitr_layout_failed";
const NO_SPACE: &str = "restore_no_space";
const LOG: &str = "postgres.log";
const MAX_CONF: usize = 8 << 20;
const CONTROLDATA_TIMEOUT: Duration = Duration::from_secs(30);
/// Files of a running server or of a standby, which no base backup holds.
const FORBIDDEN: [&str; 3] = ["postmaster.pid", "postmaster.opts", "standby.signal"];

/// The operating system account `postgres` runs as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
}

/// Where and as whom a copy is restored and run.
#[derive(Debug, Clone)]
pub struct Place {
    pub dir: PathBuf,
    pub port: u16,
    pub account: Account,
    pub bin: PathBuf,
}

pub const FIRST_PORT: u16 = 15432;
const DEFAULT_PORT: u16 = 5432;
/// `<dir>/run/.s.PGSQL.65535` has to fit the address of a socket.
const MAX_DIR_BYTES: usize = 88;

impl Account {
    /// The account `name`; `None` when there is none or it is root.
    pub fn lookup(name: &str) -> Option<Account> {
        let (uid, gid) = account(name).filter(|(uid, _)| *uid != 0)?;
        Some(Account {
            name: name.to_string(),
            uid,
            gid,
        })
    }
}

/// What the preflight asks this host about.
pub struct Host<'a> {
    pub systemd: &'a Systemd,
    pub roots: &'a [PathBuf],
    pub state_dir: &'a Path,
    /// The ports of the clusters the agent knows, which may be stopped now.
    pub taken_ports: &'a [u16],
    /// Where a port is looked for when the job names none.
    pub first_port: u16,
    pub clients: &'a ClientRoots,
    pub account: &'a str,
}

/// Refuses a request no copy could be made from, and gives the folder it
/// names: the server is not trusted with what reaches a shell or an argv.
pub fn check_target(
    target: &PgPitrTarget,
    roots: &[PathBuf],
    state_dir: &Path,
) -> Result<PathBuf, Refused> {
    let kind = PgPitrTargetKind::try_from(target.kind).unwrap_or_default();
    let action = PgPitrAction::try_from(target.action).unwrap_or_default();
    let stop = Lsn::parse(&target.stop_lsn);
    let min_end = Lsn::parse(&target.min_end_lsn);
    let sysid = &target.system_identifier;
    let fields = [
        (
            "system_identifier",
            sysid.bytes().all(|b| b.is_ascii_digit()) && sysid.parse::<u64>().is_ok(),
        ),
        ("major", (15..=18).contains(&target.major)),
        ("timeline", target.timeline != 0),
        ("kind", kind != PgPitrTargetKind::Unspecified),
        ("action", action != PgPitrAction::Unspecified),
        ("stop_lsn", stop.is_some()),
        ("min_end_lsn", min_end.is_some() && min_end >= stop),
        (
            "time",
            kind != PgPitrTargetKind::Time || is_utc_time(&target.time),
        ),
        (
            "lsn",
            kind != PgPitrTargetKind::Lsn || Lsn::parse(&target.lsn).is_some(),
        ),
        (
            "name",
            kind != PgPitrTargetKind::Name
                || (1..=63).contains(&target.name.len())
                    && !target.name.chars().any(char::is_control),
        ),
        ("port", target.port <= u32::from(u16::MAX)),
    ];
    if let Some((field, _)) = fields.iter().find(|(_, valid)| !valid) {
        return Err(refuse(
            "restore_failed",
            &format!("The restore spec is invalid: the field {field} is not acceptable."),
        ));
    }

    let dir = Path::new(&target.directory);
    // A part that is empty, `.` or `..` would name another folder than the
    // text says.
    let plain = plain_path(dir)
        && target
            .directory
            .split('/')
            .skip(1)
            .all(|part| !matches!(part, "" | "." | ".."));
    if !plain || target.directory.len() > MAX_DIR_BYTES {
        return Err(not_allowed(
            dir,
            &format!(
                "is not allowed: the folder of a cluster is an absolute path of at most \
                 {MAX_DIR_BYTES} bytes, made of letters, digits, \".\", \"_\", \"-\" and \"/\""
            ),
        ));
    }
    if dir.starts_with(state_dir) || state_dir.starts_with(dir) {
        return Err(not_allowed(
            dir,
            "overlaps the state directory of the agent",
        ));
    }
    if !roots
        .iter()
        .any(|root| dir.starts_with(root) && dir != root)
    {
        let roots: Vec<_> = roots.iter().map(|r| r.display().to_string()).collect();
        return Err(not_allowed(
            dir,
            &format!(
                "is not below a folder this host restores clusters into ({})",
                if roots.is_empty() {
                    "none is allowed".to_string()
                } else {
                    roots.join(", ")
                }
            ),
        ));
    }
    Ok(dir.to_path_buf())
}

/// `YYYY-MM-DD HH:MM:SS.ffffff+00:00`.
fn is_utc_time(text: &str) -> bool {
    const SHAPE: &[u8] = b"0000-00-00 00:00:00.000000+00:00";
    text.len() == SHAPE.len()
        && text
            .bytes()
            .zip(SHAPE)
            .enumerate()
            .all(|(at, (byte, shape))| {
                // The offset is written out, not a digit.
                if *shape == b'0' && at < SHAPE.len() - 6 {
                    byte.is_ascii_digit()
                } else {
                    byte == *shape
                }
            })
}

/// The manifest of the base is of the cluster and the version the job names.
fn check_manifest_of(target: &PgPitrTarget) -> Result<(), Refused> {
    let cluster = target
        .system_identifier
        .parse()
        .ok()
        .and_then(|id| SourceKey::postgres_cluster(id).ok());
    let described = pb::Snapshot::decode(target.manifest.as_slice())
        .ok()
        .and_then(|snapshot| source::decode(snapshot.source.as_ref()).ok())
        .filter(|(key, meta)| {
            let major = meta.get("server_version").and_then(|v| v.split('.').next());
            cluster.as_ref() == Some(key) && major == Some(target.major.to_string().as_str())
        });
    if described.is_none() {
        return Err(refuse(
            "restore_failed",
            "The restore spec is invalid: the manifest is not of a base backup of this cluster \
             and major version.",
        ));
    }
    Ok(())
}

/// Every check that needs no byte of the plan, the cheap ones first.
pub async fn preflight(target: &PgPitrTarget, host: &Host<'_>) -> Result<Place, Refused> {
    preflight_below(Path::new("/"), target, host).await
}

/// The folders above `top` are taken on trust; only tests pass one.
async fn preflight_below(
    top: &Path,
    target: &PgPitrTarget,
    host: &Host<'_>,
) -> Result<Place, Refused> {
    supervisor_ready(host.systemd).map_err(|e| refuse(e.code, &e.message))?;
    let dir = check_target(target, host.roots, host.state_dir)?;
    check_manifest_of(target)?;
    let account = Account::lookup(host.account).ok_or_else(|| {
        refuse(
            "pitr_no_account",
            &format!(
                "This host has no account {}, other than root, to run the cluster as. Install \
                 the PostgreSQL server packages.",
                host.account
            ),
        )
    })?;
    check_place(top, &dir, &account)?;
    let programs = async {
        let port = choose_port(target.port, host.first_port, host.taken_ports)?;
        let needs_waldump = target.kind() == PgPitrTargetKind::Latest;
        let bin = pg_server_bin(host.clients, target.major, needs_waldump)
            .await
            .map_err(|e| refuse(e.code(), &e.to_string()))?;
        Ok::<_, Refused>((port, bin))
    };
    // From here on the job says which folder it did not restore into.
    let (port, bin) = programs.await.map_err(|mut refused| {
        refused.restore.get_or_insert_default().pitr = Some(PgPitrResult {
            directory: dir.display().to_string(),
            port: target.port,
            timeline: target.timeline,
            state: PgPitrState::NotStarted as i32,
            ..Default::default()
        });
        refused
    })?;
    tracing::info!(major = bin.major, dir = %bin.dir.display(), "PostgreSQL programs chosen");
    Ok(Place {
        dir,
        port,
        account,
        bin: bin.dir,
    })
}

/// The port the job asks for, or with 0 the first one from `first` on that
/// nothing listens on and no cluster of this host owns. Chosen before the
/// download and again right before the start.
pub fn choose_port(asked: u32, first: u16, taken: &[u16]) -> Result<u16, Refused> {
    match u16::try_from(asked).unwrap_or_default() {
        0 => free_port(first, taken),
        asked => port_free(asked).then_some(asked),
    }
    .ok_or_else(|| {
        refuse(
            "pitr_port_in_use",
            &match asked {
                0 => format!("No port from {first} on is free on this host."),
                asked => format!("The port {asked} is in use on this host."),
            },
        )
    })
}

/// The folder can be made, or is there and empty. Writes nothing.
fn check_place(top: &Path, path: &Path, account: &Account) -> Result<(), Refused> {
    let (parent, name) = split(path)?;
    match open_parents(top, parent, account, false)? {
        Some(parent) => check_leaf(&parent, name, path),
        None => Ok(()),
    }
}

fn means_busy(error: &io::Error) -> bool {
    // A host without IPv6 has no `::1` to be busy.
    error.kind() != io::ErrorKind::AddrNotAvailable
        && error.raw_os_error() != Some(libc::EAFNOSUPPORT)
}

fn port_free(port: u16) -> bool {
    let addresses = [
        IpAddr::from(Ipv4Addr::LOCALHOST),
        IpAddr::from(Ipv6Addr::LOCALHOST),
    ];
    addresses
        .into_iter()
        .all(|ip| !TcpListener::bind((ip, port)).is_err_and(|e| means_busy(&e)))
}

/// The first port from `from` on that nothing listens on and no cluster of
/// this host owns.
pub fn free_port(from: u16, taken: &[u16]) -> Option<u16> {
    (from..=u16::MAX).find(|port| !taken.contains(port) && port_free(*port))
}

/// The directory of one copy, held open from its creation: every later step
/// works from this descriptor, and the log is read through its own.
pub struct PitrDir {
    path: PathBuf,
    fd: File,
    log: File,
}

impl PitrDir {
    /// Makes `path`, or takes it over when it is an empty folder, and creates
    /// the log of the server in it.
    pub fn create(path: &Path, account: &Account) -> Result<PitrDir, Refused> {
        PitrDir::create_below(Path::new("/"), path, account)
    }

    /// The folders above `top` are taken on trust; only tests pass one.
    pub(super) fn create_below(
        top: &Path,
        path: &Path,
        account: &Account,
    ) -> Result<PitrDir, Refused> {
        let (parent, name) = split(path)?;
        let parent = open_parents(top, parent, account, true)?
            .ok_or_else(|| not_allowed(path, "has no parent folder"))?;
        check_leaf(&parent, name, path)?;
        let cannot = |e: io::Error| not_allowed(path, &format!("cannot be used: {e}"));
        match rustix::fs::mkdirat(&parent, name, Mode::RWXU) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(e) => return Err(cannot(e.into())),
        }
        let fd = open_dir(&parent, name).map_err(cannot)?;
        own(&fd, euid(), egid(), 0o700).map_err(cannot)?;
        // Nobody but root writes into it from here on.
        if !names(&fd).map_err(cannot)?.is_empty() {
            return Err(not_empty(path));
        }
        let log = File::from(
            rustix::fs::openat(
                &fd,
                LOG,
                OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )
            .map_err(|e| cannot(e.into()))?,
        );
        Ok(PitrDir {
            path: path.to_path_buf(),
            fd,
            log,
        })
    }

    /// The log of the server, whatever has happened to its name since.
    pub fn log(&self) -> &File {
        &self.log
    }

    /// `NoSpace` once less than `headroom` is left above the reserve on the
    /// file system of the folder.
    pub fn check_space(
        &self,
        reserve: SpaceReserve,
        headroom: u64,
    ) -> lodestore_format::Result<()> {
        reserve.check(&self.fd, headroom)
    }

    /// The path still names the folder this holds.
    fn verify(&self) -> io::Result<()> {
        let held = self.fd.metadata()?;
        let named = std::fs::symlink_metadata(&self.path)?;
        if (held.dev(), held.ino()) != (named.dev(), named.ino()) {
            return Err(io::Error::other(format!(
                "{} is no longer the folder this restore created",
                self.path.display()
            )));
        }
        Ok(())
    }
}

/// Writes the base and the WAL of the plan into the folder with the restorer
/// of a file restore. A restore that left anything out refuses the copy: no
/// server is started on files that are not whole. Gives what was restored.
pub async fn lay_out<P: PlanSource, F: PackFetcher>(
    ctx: &JobCtx,
    spec: &RestoreSpec,
    dir: &PitrDir,
    reserve: SpaceReserve,
    plan: &mut P,
    fetch: &F,
    options: &RestoreOptions,
) -> Result<JobFinished, Refused> {
    let Some(Target::Postgres(target)) = &spec.target else {
        return Err(refuse(
            "restore_failed",
            "The restore spec is invalid: the target is not a PostgreSQL cluster.",
        ));
    };
    dir.verify().map_err(layout_failed)?;
    // Replay writes about as much into the tables as the WAL holds, and
    // keeps up to `max_wal_size` of it.
    let extra = target.wal_bytes.saturating_add(max_wal_bytes(0));
    let prepared = Prepared::cluster(spec, &dir.path, reserve, extra)
        .map_err(|a| refuse(a.code, &a.message))?;
    let mut done = execute_prepared(ctx, &prepared, plan, fetch, options).await;
    let stopped = [JobOutcome::Cancelled, JobOutcome::Interrupted]
        .map(|o| o as i32)
        .contains(&done.outcome);
    if done.outcome == JobOutcome::Succeeded as i32 {
        room_for_replay(dir, reserve)?;
        return Ok(done);
    }
    // The server found the plan it kept no longer whole.
    if let Some(lost) = done.error_message.strip_prefix("pitr_plan_lost: ") {
        done.error_message = lost.to_string();
        done.error_code = "pitr_plan_lost".into();
        return Err(Box::new(done));
    }
    if !stopped && done.error_code != NO_SPACE {
        let first = prepared.first_problem.get().unwrap_or(&done.error_message);
        done.error_message =
            format!("The restore is not whole, so the cluster is not started. {first}");
        done.error_code = LAYOUT.into();
        done.outcome = JobOutcome::Failed as i32;
    }
    Err(Box::new(done))
}

/// The room asked for before the download, measured again from the WAL that
/// was written; the server only told how much there would be.
fn room_for_replay(dir: &PitrDir, reserve: SpaceReserve) -> Result<(), Refused> {
    let measured = || -> io::Result<(u64, u64)> {
        let wal = open_dir(&dir.fd, "wal")?;
        let (mut total, mut segment) = (0u64, 0);
        for name in names(&wal)? {
            let st = rustix::fs::statat(&wal, &name, AtFlags::SYMLINK_NOFOLLOW)?;
            let size = u64::try_from(st.st_size).unwrap_or_default();
            total = total.saturating_add(size);
            // A segment is 24 hex digits and as large as every other.
            if name.as_bytes().len() == 24 && valid_seg_size(size) {
                segment = segment.max(size);
            }
        }
        Ok((total, segment))
    };
    let (wal, segment) = measured().map_err(layout_failed)?;
    reserve
        .check(&dir.fd, wal.saturating_add(max_wal_bytes(segment)))
        .map_err(|e| match e {
            lodestore_format::Error::NoSpace { free, reserve } => refuse(
                NO_SPACE,
                &format!(
                    "Not enough free space on {} to replay the WAL: {free} bytes are free and \
                     {reserve} bytes must stay free.",
                    dir.path.display()
                ),
            ),
            other => layout_failed(io::Error::other(other)),
        })
}

/// Turns the restored files into a directory `pg_controldata` can be run on:
/// the tablespace map, `recovery.signal`, the access files and the modes.
/// Returns what the job has to warn about.
pub fn finish_layout(dir: &PitrDir, place: &Place) -> Result<Vec<String>, Refused> {
    finish(dir, place).map_err(layout_failed)
}

fn finish(dir: &PitrDir, place: &Place) -> io::Result<Vec<String>> {
    dir.verify()?;
    let top = &dir.fd;
    check_top(dir)?;
    let (root, root_group) = (euid(), egid());
    let group = place.account.gid;
    for name in ["run", "tablespaces"] {
        match rustix::fs::mkdirat(top, name, Mode::RWXU) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(e) => return Err(e.into()),
        }
    }
    let data = open_dir(top, "data")?;
    for name in FORBIDDEN {
        if exists(&data, name)? {
            return Err(io::Error::other(format!(
                "the snapshot holds data/{name}, which no base backup has"
            )));
        }
    }
    if !exists(&data, "backup_label")? {
        return Err(io::Error::other("the snapshot holds no data/backup_label"));
    }
    let tablespaces = open_dir(top, "tablespaces")?;
    let wal = open_dir(top, "wal")?;
    set_tree(&data, root, root_group, 0o700, 0o600)?;
    set_tree(&tablespaces, root, root_group, 0o700, 0o600)?;
    set_tree(&wal, root, group, 0o750, 0o640)?;
    if exists(top, "config")? {
        set_tree(&open_dir(top, "config")?, root, root_group, 0o700, 0o600)?;
    }
    remap_tablespaces(dir, &data, &tablespaces)?;
    let warnings = configuration(top, &data)?;
    write_new(&data, "recovery.signal", b"", 0o600)?;
    for (name, content) in [("hba.conf", render_hba()), ("ident.conf", "")] {
        let file = write_new(top, name, content.as_bytes(), 0o640)?;
        fchown(&file, Some(root), Some(group))?;
    }
    // `pg_controldata` runs as postgres, which may pass to `pg_control` and
    // read it, and change nothing.
    let global = open_dir(&data, "global")?;
    let control = open_file(&global, "pg_control")?;
    own(&control, root, group, 0o640)?;
    own(&global, root, group, 0o710)?;
    own(&data, root, group, 0o710)?;
    own(top, root, group, 0o710)?;
    Ok(warnings)
}

/// The restored files are those of a base backup and its WAL, and the log is
/// still the one created before them.
fn check_top(dir: &PitrDir) -> io::Result<()> {
    let log = dir.log.metadata()?.ino();
    let mut required = 0;
    for name in names(&dir.fd)? {
        let meta = rustix::fs::statat(&dir.fd, &name, AtFlags::SYMLINK_NOFOLLOW)?;
        let kind = FileType::from_raw_mode(meta.st_mode);
        let expected = match name.as_bytes() {
            b"data" | b"wal" => {
                required += 1;
                kind == FileType::Directory
            }
            b"tablespaces" | b"config" => kind == FileType::Directory,
            b"tablespace_map" => kind == FileType::RegularFile,
            b"postgres.log" => meta.st_ino == log,
            _ => false,
        };
        if !expected {
            return Err(io::Error::other(format!(
                "the snapshot holds {}, which no base backup has",
                Path::new(std::ffi::OsStr::from_bytes(name.as_bytes())).display()
            )));
        }
    }
    if required != 2 {
        return Err(io::Error::other("the restored files lack data/ or wal/"));
    }
    Ok(())
}

/// Writes the `tablespace_map` of the copy into `data/`, where PostgreSQL
/// reads it and makes the links.
fn remap_tablespaces(dir: &PitrDir, data: &File, tablespaces: &File) -> io::Result<()> {
    remove(data, "tablespace_map")?;
    if !exists(&dir.fd, "tablespace_map")? {
        return Ok(());
    }
    let map = read_bounded(&dir.fd, "tablespace_map", MAX_TABLESPACE_MAP_SIZE)?;
    let mut entries = parse_tablespace_map(&map).map_err(io::Error::other)?;
    for (oid, path) in &mut entries {
        open_dir(tablespaces, oid.to_string())
            .map_err(|e| io::Error::other(format!("the tablespace {oid} was not restored: {e}")))?;
        let new = dir.path.join("tablespaces").join(oid.to_string());
        *path = new.into_os_string().into_encoded_bytes();
    }
    write_new(
        data,
        "tablespace_map",
        &render_tablespace_map(&entries),
        0o600,
    )?;
    Ok(())
}

/// Leaves `data/postgresql.conf` without what would make it read outside the
/// copy. `config/` holds the file a server read from outside its data
/// directory, as the packages of Debian place it.
fn configuration(top: &File, data: &File) -> io::Result<Vec<String>> {
    const NAME: &str = "postgresql.conf";
    let outside = if exists(top, "config")? {
        let config = open_dir(top, "config")?;
        exists(&config, NAME)?.then_some(config)
    } else {
        None
    };
    let from = outside.as_ref().unwrap_or(data);
    if !exists(from, NAME)? {
        return Err(io::Error::other(
            "the snapshot holds no postgresql.conf, neither in data/ nor in config/",
        ));
    }
    let conf = strip_includes(&read_bounded(from, NAME, MAX_CONF)?);
    write_new(data, NAME, &conf, 0o600)?;
    Ok(outside.map_or_else(Vec::new, |_| {
        vec![
            "The configuration of the source is kept outside its data directory. The files it \
             includes, the conf.d folder among them, are not part of the backup: check the \
             settings of the restored cluster."
                .to_string(),
        ]
    }))
}

/// What `pg_controldata`, run as `postgres`, says about the restored cluster.
pub async fn control_data(place: &Place) -> Result<ControlData, Refused> {
    let spec = Spec {
        program: place.bin.join("pg_controldata"),
        args: vec!["-D".into(), place.dir.join("data").into()],
        env: Vec::new(),
        account: Some((place.account.uid, place.account.gid)),
    };
    let ran = run_buffered(&spec, CONTROLDATA_TIMEOUT, None)
        .await
        .and_then(crate::db::process::Ran::ok)
        .map_err(|e| layout_failed(io::Error::other(format!("pg_controldata: {e}"))))?;
    parse_controldata(&String::from_utf8_lossy(&ran.stdout)).ok_or_else(|| {
        layout_failed(io::Error::other(
            "pg_controldata did not print the limits of the source",
        ))
    })
}

/// The port the cluster the copy was made of was configured to listen on, as
/// its files have it before the settings of the copy; 5432 when they say none.
pub fn source_port(dir: &PitrDir) -> u16 {
    let Ok(data) = open_dir(&dir.fd, "data") else {
        return DEFAULT_PORT;
    };
    // The last line of a name wins, and `auto.conf` is read after the file.
    ["postgresql.conf", "postgresql.auto.conf"]
        .iter()
        .filter_map(|name| read_bounded(&data, name, MAX_CONF).ok())
        .filter_map(|conf| configured_port(&conf))
        .next_back()
        .unwrap_or(DEFAULT_PORT)
}

/// The value of the last `port` line of a configuration file.
fn configured_port(conf: &[u8]) -> Option<u16> {
    String::from_utf8_lossy(conf)
        .lines()
        .filter_map(|line| {
            let line = line.split('#').next()?.trim_start();
            let (name, rest) = line.split_at_checked(4)?;
            let value = rest.trim_start();
            let value = value.strip_prefix('=').unwrap_or(value);
            let named = name.eq_ignore_ascii_case("port") && rest.starts_with([' ', '\t', '=']);
            named
                .then(|| value.trim().trim_matches('\'').parse().ok())
                .flatten()
        })
        .next_back()
}

/// The last writes of root into the copy, then `data/`, `tablespaces/` and
/// `run/` go to `postgres`. Nothing may write into them as root afterwards.
pub fn seal(dir: &PitrDir, place: &Place, settings: &[(String, String)]) -> Result<(), Refused> {
    let sealed = || -> io::Result<()> {
        const AUTO: &str = "postgresql.auto.conf";
        dir.verify()?;
        let data = open_dir(&dir.fd, "data")?;
        let existing = if exists(&data, AUTO)? {
            read_bounded(&data, AUTO, MAX_CONF)?
        } else {
            Vec::new()
        };
        let text = render_auto_conf(&existing, settings).map_err(io::Error::other)?;
        write_new(&data, AUTO, &text, 0o600)?;
        let global = open_dir(&data, "global")?;
        set_mode(&open_file(&global, "pg_control")?, 0o600)?;
        set_mode(&global, 0o700)?;
        set_mode(&data, 0o700)?;
        for name in ["data", "tablespaces", "run"] {
            own_tree(
                &open_dir(&dir.fd, name)?,
                place.account.uid,
                place.account.gid,
            )?;
        }
        Ok(())
    };
    sealed().map_err(layout_failed)
}

/// Gives `dir` and everything in it to `uid`, following no link. Each folder
/// changes hands after its content, so its new owner can swap nothing.
fn own_tree(dir: &File, uid: u32, gid: u32) -> io::Result<()> {
    walk(dir, &mut |entry, _| fchown(entry, Some(uid), Some(gid)))?;
    fchown(dir, Some(uid), Some(gid))
}

fn set_tree(dir: &File, uid: u32, gid: u32, dirs: u32, files: u32) -> io::Result<()> {
    walk(dir, &mut |entry, is_dir| {
        own(entry, uid, gid, if is_dir { dirs } else { files })
    })?;
    own(dir, uid, gid, dirs)
}

/// Visits everything below `dir`, the content of a folder before the folder.
/// Only folders and plain files with one name are let through.
fn walk(dir: &File, visit: &mut impl FnMut(&File, bool) -> io::Result<()>) -> io::Result<()> {
    for name in names(dir)? {
        let refused = || {
            io::Error::other(format!(
                "{} is a link or a special file",
                Path::new(std::ffi::OsStr::from_bytes(name.as_bytes())).display()
            ))
        };
        let st = rustix::fs::statat(dir, &name, AtFlags::SYMLINK_NOFOLLOW)?;
        let is_dir = match FileType::from_raw_mode(st.st_mode) {
            FileType::Directory => true,
            FileType::RegularFile => false,
            _ => return Err(refused()),
        };
        let entry = File::from(rustix::fs::openat(
            dir,
            &name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        let meta = entry.metadata()?;
        if meta.is_dir() != is_dir || !(meta.is_dir() || meta.is_file() && meta.nlink() == 1) {
            return Err(refused());
        }
        if is_dir {
            walk(&entry, visit)?;
        }
        visit(&entry, is_dir)?;
    }
    Ok(())
}

fn names(dir: &File) -> io::Result<Vec<std::ffi::CString>> {
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::read_from(dir)? {
        let name = entry?.file_name().to_owned();
        if name.as_bytes() != b"." && name.as_bytes() != b".." {
            names.push(name);
        }
    }
    Ok(names)
}

fn open_at(dir: impl AsFd, name: impl rustix::path::Arg, flags: OFlags) -> io::Result<File> {
    let flags = flags | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    Ok(rustix::fs::openat(dir, name, flags, Mode::empty())?.into())
}

fn open_dir(dir: impl AsFd, name: impl rustix::path::Arg) -> io::Result<File> {
    open_at(dir, name, OFlags::RDONLY | OFlags::DIRECTORY)
}

/// A plain file with one name; a device or a FIFO is not opened for long.
fn open_file(dir: &File, name: &str) -> io::Result<File> {
    let file = open_at(dir, name, OFlags::RDONLY | OFlags::NONBLOCK)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(io::Error::other(format!("{name} is not a plain file")));
    }
    Ok(file)
}

fn read_bounded(dir: &File, name: &str, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_file(dir, name)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::other(format!(
            "{name} is larger than {limit} bytes"
        )));
    }
    Ok(bytes)
}

fn exists(dir: &File, name: &str) -> io::Result<bool> {
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(rustix::io::Errno::NOENT) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn remove(dir: &File, name: &str) -> io::Result<()> {
    match rustix::fs::unlinkat(dir, name, AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Writes `name` as a new file of root, replacing whatever has that name.
fn write_new(dir: &File, name: &str, content: &[u8], mode: u32) -> io::Result<File> {
    remove(dir, name)?;
    let mut file = File::from(rustix::fs::openat(
        dir,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?);
    file.write_all(content)?;
    set_mode(&file, mode)?;
    Ok(file)
}

fn set_mode(file: &File, mode: u32) -> io::Result<()> {
    file.set_permissions(Permissions::from_mode(mode))
}

fn own(file: &File, uid: u32, gid: u32, mode: u32) -> io::Result<()> {
    fchown(file, Some(uid), Some(gid))?;
    set_mode(file, mode)
}

fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn egid() -> u32 {
    rustix::process::getegid().as_raw()
}

fn not_allowed(path: &Path, why: &str) -> Refused {
    refuse(NOT_ALLOWED, &format!("{} {why}.", path.display()))
}

fn not_empty(path: &Path) -> Refused {
    refuse(
        NOT_EMPTY,
        &format!(
            "{} is not empty. A cluster is restored into a new or an empty folder.",
            path.display()
        ),
    )
}

fn layout_failed(error: io::Error) -> Refused {
    refuse(
        LAYOUT,
        &format!("The restored files cannot be made into a cluster: {error}."),
    )
}

fn split(path: &Path) -> Result<(&Path, &std::ffi::OsStr), Refused> {
    match (path.is_absolute(), path.parent(), path.file_name()) {
        (true, Some(parent), Some(name)) => Ok((parent, name)),
        _ => Err(not_allowed(path, "is not a folder below the root")),
    }
}

/// Opens `parent` one folder at a time, following no link. Each folder has to
/// be root's and closed to writing by others, so that nobody can swap what is
/// below it, and passable for `account`. `None`: a folder is missing and was
/// not to be created.
fn open_parents(
    top: &Path,
    parent: &Path,
    account: &Account,
    create: bool,
) -> Result<Option<File>, Refused> {
    let check = |dir: &File, path: &Path| {
        let meta = dir
            .metadata()
            .map_err(|e| not_allowed(path, &format!("cannot be read: {e}")))?;
        check_parent(&meta, path, account)
    };
    let rest = parent
        .strip_prefix(top)
        .map_err(|_| not_allowed(parent, "is not an absolute path"))?;
    let mut path = top.to_path_buf();
    let mut dir = File::open(top).map_err(|e| not_allowed(top, &format!("cannot be read: {e}")))?;
    check(&dir, &path)?;
    for part in rest.components() {
        path.push(part);
        let cannot = |e: io::Error| not_allowed(&path, &format!("cannot be used: {e}"));
        dir = match open_dir(&dir, part.as_os_str()) {
            Ok(next) => next,
            Err(e) if e.kind() == io::ErrorKind::NotFound && !create => return Ok(None),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                match rustix::fs::mkdirat(&dir, part.as_os_str(), Mode::RWXU) {
                    Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                    Err(e) => return Err(cannot(e.into())),
                }
                let made = open_dir(&dir, part.as_os_str()).map_err(cannot)?;
                set_mode(&made, 0o755).map_err(cannot)?;
                made
            }
            Err(e) => return Err(cannot(e)),
        };
        check(&dir, &path)?;
    }
    Ok(Some(dir))
}

fn check_parent(meta: &Metadata, path: &Path, account: &Account) -> Result<(), Refused> {
    if meta.uid() != 0 && meta.uid() != euid() {
        return Err(not_allowed(
            path,
            "does not belong to root, so its owner could swap the restored cluster",
        ));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(not_allowed(
            path,
            "can be written by its group or by others",
        ));
    }
    // shortcut: supplementary groups and ACLs are not looked at, so a folder
    // passable only through them is refused; read them if a host needs it.
    let pass = if meta.uid() == account.uid {
        0o100
    } else if meta.gid() == account.gid {
        0o010
    } else {
        0o001
    };
    if meta.mode() & pass == 0 {
        return Err(not_allowed(
            path,
            &format!("cannot be entered by the account {}", account.name),
        ));
    }
    Ok(())
}

/// `<dir>` is absent or an empty folder.
fn check_leaf(parent: &File, name: &std::ffi::OsStr, path: &Path) -> Result<(), Refused> {
    let cannot = |e: io::Error| not_allowed(path, &format!("cannot be used: {e}"));
    let st = match rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => st,
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        Err(e) => return Err(cannot(e.into())),
    };
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return Err(not_allowed(path, "exists and is not a folder"));
    }
    let dir = open_dir(parent, name).map_err(cannot)?;
    if !names(&dir).map_err(cannot)?.is_empty() {
        return Err(not_empty(path));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    const SYSID: &str = "7301234567890123456";

    fn manifest(sysid: &str, major: &str) -> Vec<u8> {
        pb::Snapshot {
            source: Some(pb::Source {
                key: format!("postgres-cluster/{sysid}"),
                meta: vec![pb::SourceMeta {
                    key: "server_version".into(),
                    value: format!("{major}.4"),
                }],
            }),
            ..Default::default()
        }
        .encode_to_vec()
    }

    fn target(directory: &Path) -> PgPitrTarget {
        PgPitrTarget {
            system_identifier: SYSID.into(),
            major: 16,
            timeline: 1,
            kind: PgPitrTargetKind::Lsn as i32,
            time: "2026-12-18 09:39:00.000000+00:00".into(),
            lsn: "0/3000060".into(),
            name: "before-deploy".into(),
            action: PgPitrAction::Pause as i32,
            stop_lsn: "0/2000100".into(),
            min_end_lsn: "0/3000060".into(),
            directory: directory.to_str().unwrap().into(),
            port: 0,
            manifest: manifest(SYSID, "16"),
            wal_bytes: 0,
        }
    }

    fn check(target: &PgPitrTarget) -> Result<PathBuf, (String, String)> {
        check_target(
            target,
            &["/srv/pitr".into()],
            Path::new("/var/lib/lodestore"),
        )
        .map_err(|r| (r.error_code, r.error_message))
    }

    #[test]
    fn the_configured_port_is_the_last_one_set() {
        for (conf, port) in [
            ("port = 5433\n", Some(5433)),
            ("Port='5434' # comment\n", Some(5434)),
            ("\tport 5435\n", Some(5435)),
            ("port = 1\nport = 5436\n", Some(5436)),
            ("#port = 5432\nsupport_port = 7\nportable = 8\n", None),
            ("port = 70000\n", None),
            ("", None),
        ] {
            assert_eq!(configured_port(conf.as_bytes()), port, "{conf:?}");
        }
    }

    #[test]
    fn check_target_refuses_folders_a_shell_or_a_unit_would_read_differently() {
        let long = format!("/srv/pitr/{}", "a".repeat(MAX_DIR_BYTES - 10));
        assert_eq!(check(&target(Path::new(&long))), Ok(PathBuf::from(&long)));
        let longer = format!("{long}a");
        for bad in [
            "/srv/pitr/a b",
            "/srv/pitr/a'b",
            "/srv/pitr/a\"b",
            "/srv/pitr/$x",
            "/srv/pitr/%f",
            "/srv/pitr/a;b",
            "/srv/pitr/a\nb",
            "/srv/pitr/../etc",
            "/srv/pitr/./a",
            "/srv/pitr//a",
            "/srv/pitr/a/",
            "srv/pitr/a",
            "",
            "/",
            "/srv/pitr",
            "/srv/pitrx/a",
            "/etc/a",
            &longer,
        ] {
            let (code, _) = check(&target(Path::new(bad))).unwrap_err();
            assert_eq!(code, "pitr_directory_not_allowed", "{bad:?}");
        }
        let good = target(Path::new("/srv/pitr/a"));
        let state = Path::new("/var/lib/lodestore");
        for (roots, state) in [
            (vec![], state),
            (vec![PathBuf::from("/srv/pitr")], Path::new("/srv/pitr")),
            (vec![PathBuf::from("/srv/pitr")], Path::new("/srv/pitr/a/b")),
            (vec![PathBuf::from("/var/lib")], state),
        ] {
            let mut target = good.clone();
            if roots == [PathBuf::from("/var/lib")] {
                target.directory = "/var/lib/lodestore/copy".into();
            }
            let refused = check_target(&target, &roots, state).unwrap_err();
            assert_eq!(
                refused.error_code, "pitr_directory_not_allowed",
                "{roots:?}"
            );
        }
    }

    #[test]
    fn check_target_names_the_field_it_refuses() {
        type Change = fn(&mut PgPitrTarget);
        let cases: [(&str, Change); 16] = [
            ("system_identifier", |t| t.system_identifier = "0x1".into()),
            ("timeline", |t| t.timeline = 0),
            ("major", |t| t.major = 14),
            ("major", |t| t.major = 19),
            ("kind", |t| t.kind = 0),
            ("kind", |t| t.kind = 99),
            ("action", |t| t.action = 0),
            ("lsn", |t| t.lsn = "0/3000060 ".into()),
            ("stop_lsn", |t| t.stop_lsn = String::new()),
            ("min_end_lsn", |t| t.min_end_lsn = "x".into()),
            ("min_end_lsn", |t| t.min_end_lsn = "0/1".into()),
            ("time", |t| {
                t.kind = PgPitrTargetKind::Time as i32;
                t.time = "2026-12-18 09:39:00+02:00".into();
            }),
            ("time", |t| {
                t.kind = PgPitrTargetKind::Time as i32;
                t.time = "2026-12-18 09:39:00.00000$+00:00".into();
            }),
            ("name", |t| {
                t.kind = PgPitrTargetKind::Name as i32;
                t.name = "a".repeat(64);
            }),
            ("name", |t| {
                t.kind = PgPitrTargetKind::Name as i32;
                t.name = "a\tb".into();
            }),
            ("port", |t| t.port = 65536),
        ];
        for (field, change) in cases {
            let mut bad = target(Path::new("/srv/pitr/a"));
            change(&mut bad);
            let (code, message) = check(&bad).unwrap_err();
            assert_eq!(code, "restore_failed", "{field}: {message}");
            assert!(
                message.contains(&format!(" {field} ")),
                "{field}: {message}"
            );
        }
    }

    #[test]
    fn the_manifest_has_to_be_of_the_cluster_and_its_major_version() {
        let good = target(Path::new("/srv/pitr/a"));
        check_manifest_of(&good).unwrap();
        for bad in [
            manifest("1", "16"),
            manifest(SYSID, "15"),
            pb::Snapshot::default().encode_to_vec(),
            vec![0xff; 4],
            Vec::new(),
        ] {
            let target = PgPitrTarget {
                manifest: bad,
                ..good.clone()
            };
            let refused = check_manifest_of(&target).unwrap_err();
            assert_eq!(refused.error_code, "restore_failed");
        }
    }

    /// A host the preflight accepts, but for what a test breaks. Folders
    /// above the temporary one are taken on trust.
    struct Bed {
        _tmp: tempfile::TempDir,
        top: PathBuf,
        clients: ClientRoots,
        systemd: Systemd,
        account: String,
        taken: Vec<u16>,
    }

    impl Bed {
        fn new() -> Bed {
            let (tmp, top) = crate::db::testing::tempdir();
            std::fs::set_permissions(&top, Permissions::from_mode(0o755)).unwrap();
            let bin = top.join("usr/lib/postgresql/16/bin");
            std::fs::create_dir_all(&bin).unwrap();
            for dir in bin.ancestors().take_while(|d| *d != top) {
                std::fs::set_permissions(dir, Permissions::from_mode(0o755)).unwrap();
            }
            for tool in ["postgres", "pg_controldata", "psql"] {
                crate::db::testing::script(&bin, tool, "echo 'x (PostgreSQL) 16.4'");
            }
            let user = std::process::Command::new("id")
                .arg("-un")
                .output()
                .unwrap();
            Bed {
                _tmp: tmp,
                clients: ClientRoots {
                    root: top.clone(),
                    owner: euid(),
                },
                systemd: Systemd {
                    booted: top.clone(),
                    ..Systemd::default()
                },
                account: String::from_utf8(user.stdout).unwrap().trim().into(),
                taken: Vec::new(),
                top,
            }
        }

        fn dir(&self) -> PathBuf {
            self.top.join("pitr/copy")
        }

        async fn run(&self, target: &PgPitrTarget) -> Result<Place, (String, String)> {
            self.preflight(target)
                .await
                .map_err(|r| (r.error_code, r.error_message))
        }

        async fn preflight(&self, target: &PgPitrTarget) -> Result<Place, Refused> {
            let roots = [self.top.join("pitr")];
            let host = Host {
                systemd: &self.systemd,
                roots: &roots,
                state_dir: &self.top.join("state"),
                taken_ports: &self.taken,
                first_port: FIRST_PORT,
                clients: &self.clients,
                account: &self.account,
            };
            preflight_below(&self.top, target, &host).await
        }

        async fn refused(&self, target: &PgPitrTarget) -> (String, String) {
            self.run(target).await.unwrap_err()
        }
    }

    #[tokio::test]
    async fn preflight_asks_for_systemd_before_anything_else() {
        let mut bed = Bed::new();
        bed.systemd.booted = bed.top.join("no-systemd");
        let bad = PgPitrTarget {
            timeline: 0,
            ..target(Path::new("relative"))
        };
        assert_eq!(bed.refused(&bad).await.0, "pitr_needs_systemd");
        assert!(!bed.top.join("pitr").exists());
    }

    #[tokio::test]
    async fn preflight_accepts_a_free_folder_and_picks_a_port() {
        // Root has no unprivileged account to stand for postgres here.
        if euid() == 0 {
            return;
        }
        let mut bed = Bed::new();
        bed.taken = vec![FIRST_PORT];
        let place = bed.run(&target(&bed.dir())).await.unwrap();
        assert_eq!(place.dir, bed.dir());
        assert!(place.port > FIRST_PORT);
        assert_eq!(place.account.uid, euid());
        assert_eq!(place.bin, bed.top.join("usr/lib/postgresql/16/bin"));
        assert!(!bed.top.join("pitr").exists(), "preflight writes nothing");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let busy = PgPitrTarget {
            port: listener.local_addr().unwrap().port().into(),
            ..target(&bed.dir())
        };
        assert_eq!(bed.refused(&busy).await.0, "pitr_port_in_use");
        // The folder had passed its check by then.
        let refused = bed.preflight(&busy).await.unwrap_err();
        let result = refused.restore.and_then(|r| r.pitr).unwrap();
        assert_eq!(result.directory, busy.directory);
        assert_eq!(result.state(), PgPitrState::NotStarted);

        let latest = PgPitrTarget {
            kind: PgPitrTargetKind::Latest as i32,
            ..target(&bed.dir())
        };
        let (code, message) = bed.refused(&latest).await;
        assert_eq!(code, "pitr_no_server_binaries", "{message}");

        let account = std::mem::replace(&mut bed.account, "no-such-account".into());
        assert_eq!(bed.refused(&target(&bed.dir())).await.0, "pitr_no_account");
        bed.account = "root".into();
        assert_eq!(bed.refused(&target(&bed.dir())).await.0, "pitr_no_account");
        bed.account = account;
    }

    #[tokio::test]
    async fn preflight_refuses_a_folder_that_is_taken_or_could_be_swapped() {
        if euid() == 0 {
            return;
        }
        let bed = Bed::new();
        let pitr = bed.top.join("pitr");
        std::fs::create_dir(&pitr).unwrap();
        let mode = |path: &Path, mode| {
            std::fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
        };
        mode(&pitr, 0o755);
        std::fs::create_dir(bed.dir()).unwrap();
        mode(&bed.dir(), 0o755);
        bed.run(&target(&bed.dir())).await.unwrap();

        std::fs::write(bed.dir().join("keep"), "mine").unwrap();
        let (code, _) = bed.refused(&target(&bed.dir())).await;
        assert_eq!(code, "pitr_directory_not_empty");
        assert_eq!(std::fs::read(bed.dir().join("keep")).unwrap(), b"mine");
        std::fs::remove_dir_all(bed.dir()).unwrap();

        for bits in [0o775, 0o757, 0o644] {
            mode(&pitr, bits);
            let (code, message) = bed.refused(&target(&bed.dir())).await;
            assert_eq!(code, "pitr_directory_not_allowed", "{bits:o}");
            assert!(
                message.starts_with(&format!("{} ", pitr.display())),
                "{message}"
            );
        }
        mode(&pitr, 0o755);

        let elsewhere = bed.top.join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        symlink(&elsewhere, bed.dir()).unwrap();
        assert_eq!(
            bed.refused(&target(&bed.dir())).await.0,
            "pitr_directory_not_allowed"
        );
        std::fs::remove_file(bed.dir()).unwrap();
        std::fs::remove_dir(&pitr).unwrap();
        symlink(&elsewhere, &pitr).unwrap();
        assert_eq!(
            bed.refused(&target(&bed.dir())).await.0,
            "pitr_directory_not_allowed"
        );
    }

    #[test]
    fn a_new_folder_is_made_passable_and_is_held_open() {
        if euid() == 0 {
            return;
        }
        let bed = Bed::new();
        let account = Account::lookup(&bed.account).unwrap();
        let dir = PitrDir::create_below(&bed.top, &bed.dir(), &account).unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().mode() & 0o7777;
        assert_eq!(mode(&bed.top.join("pitr")), 0o755);
        assert_eq!(mode(&bed.dir()), 0o700);
        assert_eq!(mode(&bed.dir().join(LOG)), 0o600);
        dir.verify().unwrap();
        std::fs::rename(bed.dir(), bed.top.join("moved")).unwrap();
        std::fs::create_dir(bed.dir()).unwrap();
        assert!(dir.verify().is_err());
        assert_eq!(
            finish_layout(
                &dir,
                &Place {
                    dir: bed.dir(),
                    port: 1,
                    account,
                    bin: "/".into()
                }
            )
            .unwrap_err()
            .error_code,
            "pitr_layout_failed"
        );
    }

    #[test]
    fn a_missing_ipv6_is_no_busy_port() {
        for (error, busy) in [
            (io::Error::from_raw_os_error(libc::EADDRNOTAVAIL), false),
            (io::Error::from_raw_os_error(libc::EAFNOSUPPORT), false),
            (io::Error::from_raw_os_error(libc::EADDRINUSE), true),
            (io::Error::from_raw_os_error(libc::EACCES), true),
        ] {
            assert_eq!(means_busy(&error), busy, "{error}");
        }
    }

    #[test]
    fn free_port_skips_busy_and_reserved_ports() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(free_port(port, &[]).is_none_or(|p| p > port));
        assert!(free_port(port, &[port + 1]).is_none_or(|p| p > port + 1));
        assert_eq!(free_port(u16::MAX, &[u16::MAX]), None);
    }
}
