//! The directory of a restored cluster.
//!
//! Root and PID 1 open nothing by a name that `postgres` could swap: `<dir>`,
//! its log, `wal/` and the access files stay with root, and `postgres` gets
//! `data/`, `tablespaces/` and `run/` only when nothing is left to write there.

use std::fs::{File, Metadata, Permissions};
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, fchown};
use std::path::{Path, PathBuf};
use std::time::Duration;

use lodestore_format::pg_physical::{
    MAX_TABLESPACE_MAP_SIZE, parse_tablespace_map, render_tablespace_map,
};
use rustix::fs::{AtFlags, FileType, Mode, OFlags};

use super::config::{ControlData, parse_controldata, render_auto_conf, render_hba, strip_includes};
use crate::db::process::{Spec, run_buffered};
use crate::db::{Refused, refuse};

const NOT_ALLOWED: &str = "pitr_directory_not_allowed";
const NOT_EMPTY: &str = "pitr_directory_not_empty";
const LAYOUT: &str = "pitr_layout_failed";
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
    fn create_below(top: &Path, path: &Path, account: &Account) -> Result<PitrDir, Refused> {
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
            b"postgres.log" => u64::from(meta.st_ino) == log,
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
