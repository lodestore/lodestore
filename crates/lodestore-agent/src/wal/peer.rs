//! Which PostgreSQL cluster a caller of `wal.sock` archives for, found
//! without SQL and without believing the caller: the working directory of the
//! caller's process (the archiver starts `archive_command` in the data
//! directory), owned by the caller's uid, holding `PG_VERSION` and
//! `global/pg_control` as plain files. The system identifier is the first
//! eight bytes of `pg_control`.
//!
//! The uid and the directory (`st_ino`; `st_dev` is kept but not compared) of the caller are what the
//! spool pins a cluster to: a caller of another uid or in another directory
//! cannot write into the stream of a system identifier it does not own.

use std::io::Read;
use std::os::fd::{AsFd, OwnedFd};
use std::path::PathBuf;
use std::sync::Arc;

use rustix::fs::{Mode, OFlags, fstat, openat};

/// Why the caller is no cluster of its own uid. For the log only.
#[derive(Debug)]
pub struct Unresolved(pub String);

fn unresolved(what: impl std::fmt::Display) -> Unresolved {
    Unresolved(what.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCluster {
    pub sysid: u64,
    pub data_dir: PathBuf,
    pub owner_uid: u32,
    pub dev: u64,
    pub ino: u64,
}

pub type Resolver = Arc<dyn Fn(u32, u32) -> Result<PeerCluster, Unresolved> + Send + Sync>;

fn open_plain(dir: impl AsFd, path: &str, what: &str) -> Result<std::fs::File, Unresolved> {
    let fd = openat(
        dir,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|e| unresolved(format!("{what}: {e}")))?;
    let file = std::fs::File::from(fd);
    let kind = file
        .metadata()
        .map_err(|e| unresolved(format!("{what}: {e}")))?;
    if !kind.is_file() {
        return Err(unresolved(format!("{what} is not a regular file")));
    }
    Ok(file)
}

/// The cluster whose data directory is `dir` (opened by the caller, so the
/// path is only for display), if it belongs to `uid`.
pub fn resolve_fd(dir: OwnedFd, data_dir: PathBuf, uid: u32) -> Result<PeerCluster, Unresolved> {
    let st = fstat(&dir).map_err(unresolved)?;
    let owner = st.st_uid;
    if owner != uid {
        return Err(unresolved("the directory is not owned by the caller"));
    }
    open_plain(&dir, "PG_VERSION", "PG_VERSION")?;
    let global = openat(
        &dir,
        "global",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| unresolved(format!("global: {e}")))?;
    let mut control = open_plain(&global, "pg_control", "pg_control")?;
    let mut first = [0u8; 8];
    control
        .read_exact(&mut first)
        .map_err(|e| unresolved(format!("pg_control: {e}")))?;
    let sysid = u64::from_le_bytes(first);
    if sysid == 0 {
        return Err(unresolved("pg_control has no system identifier"));
    }
    Ok(PeerCluster {
        sysid,
        data_dir,
        owner_uid: owner,
        #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
        dev: st.st_dev as u64,
        #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
        ino: st.st_ino as u64,
    })
}

/// The cluster of a directory given by path; the last component must not be a
/// link.
pub fn resolve_dir(path: &std::path::Path, uid: u32) -> Result<PeerCluster, Unresolved> {
    let dir = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| unresolved(format!("{}: {e}", path.display())))?;
    resolve_fd(dir, path.to_path_buf(), uid)
}

/// The cluster of the process `pid`, if `uid` owns its working directory.
#[cfg(target_os = "linux")]
pub fn resolve(pid: u32, uid: u32) -> Result<PeerCluster, Unresolved> {
    let cwd = format!("/proc/{pid}/cwd");
    // The descriptor, not the path read from the link, is what is checked: the
    // caller cannot swap the directory between the two.
    let dir = rustix::fs::open(
        &cwd,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| unresolved(format!("{cwd}: {e}")))?;
    let path = std::fs::read_link(&cwd).map_err(unresolved)?;
    resolve_fd(dir, path, uid)
}

#[cfg(not(target_os = "linux"))]
pub fn resolve(_pid: u32, _uid: u32) -> Result<PeerCluster, Unresolved> {
    Err(unresolved(
        "only Linux can read the working directory of a process",
    ))
}
