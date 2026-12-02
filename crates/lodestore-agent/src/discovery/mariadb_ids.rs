//! Instance ids of MariaDB servers. MariaDB has no `server_uuid`, so the
//! agent makes one up and keeps it, keyed by the data directory and the
//! (device, inode) of that directory: a recreated directory is a new server.

use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use super::proxmox::new_uuid;
use super::{MAX_STATE_BYTES, read_bounded};
use crate::identity::write_private_file;

const MAX_RECORDS: usize = 64;
const FORMAT: u32 = 1;

/// Two servers found in one run must not both read the file and then write
/// it, each without the id of the other.
static WRITING: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    datadir: String,
    dev: u64,
    ino: u64,
    uuid: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct Stored {
    v: u32,
    servers: Vec<Record>,
}

pub(crate) struct MariadbIds {
    path: PathBuf,
    servers: Vec<Record>,
}

/// The data directory of a server cannot name an instance.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct BadDatadir(String);

impl MariadbIds {
    /// A missing file is an empty list; a damaged one is moved aside and
    /// every server gets a new id. Any other read error fails, so a transient
    /// error does not renew the ids of all servers.
    pub(crate) fn load(path: &Path) -> io::Result<MariadbIds> {
        let servers = match read_bounded(path, MAX_STATE_BYTES) {
            Ok(bytes) => match serde_json::from_slice::<Stored>(&bytes) {
                Ok(stored) if stored.v == FORMAT => stored
                    .servers
                    .into_iter()
                    .filter(|r| uuid::Uuid::parse_str(&r.uuid).is_ok())
                    .take(MAX_RECORDS)
                    .collect(),
                Ok(stored) => quarantine(path, &format!("format version {}", stored.v))?,
                Err(e) => quarantine(path, &e)?,
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e)
                if e.kind() == io::ErrorKind::FileTooLarge
                    || e.raw_os_error() == Some(libc::ELOOP) =>
            {
                quarantine(path, &e)?
            }
            Err(e) => return Err(e),
        };
        Ok(MariadbIds {
            path: path.to_path_buf(),
            servers,
        })
    }

    /// The id of the server in `datadir`. A new id is returned only once it
    /// is saved; `None` when it cannot be (the server is then reported
    /// without one and the id is not made up).
    pub(crate) fn uuid_for(&mut self, datadir: &str, dev: u64, ino: u64) -> Option<String> {
        if let Some(known) = self
            .servers
            .iter()
            .find(|r| r.datadir == datadir && r.dev == dev && r.ino == ino)
        {
            return Some(known.uuid.clone());
        }
        let before = self.servers.clone();
        self.servers.retain(|r| r.datadir != datadir);
        if self.servers.len() >= MAX_RECORDS {
            tracing::warn!("the MariaDB id file is full; the server is reported without an id");
            self.servers = before;
            return None;
        }
        let uuid = new_uuid();
        self.servers.push(Record {
            datadir: datadir.to_owned(),
            dev,
            ino,
            uuid: uuid.clone(),
        });
        match self.save() {
            Ok(()) => Some(uuid),
            Err(error) => {
                tracing::warn!(%error, "the MariaDB id file cannot be written; the server is reported without an id");
                self.servers = before;
                None
            }
        }
    }

    fn save(&self) -> io::Result<()> {
        let json = serde_json::to_vec(&Stored {
            v: FORMAT,
            servers: self.servers.clone(),
        })
        .map_err(io::Error::other)?;
        if json.len() as u64 > MAX_STATE_BYTES {
            return Err(io::Error::from(io::ErrorKind::FileTooLarge));
        }
        write_private_file(&self.path, &json)
    }
}

fn quarantine(path: &Path, why: &dyn std::fmt::Display) -> io::Result<Vec<Record>> {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".corrupt");
    std::fs::rename(path, path.with_file_name(name))?;
    tracing::warn!(
        file = %path.display(),
        %why,
        "the MariaDB id file is damaged; it was moved aside and servers get new ids"
    );
    Ok(Vec::new())
}

/// The id of the MariaDB server whose `@@datadir` is `datadir`. `Ok(None)`:
/// no id can be given now. The directory is looked at without following a
/// link, because a link could make two servers one or one server two.
pub(crate) fn instance_id(ids: Option<&Path>, datadir: &str) -> Result<Option<String>, BadDatadir> {
    let trimmed = datadir.trim_end_matches('/');
    let dir = Path::new(if trimmed.is_empty() { "/" } else { trimmed });
    if !datadir.starts_with('/') {
        return Err(BadDatadir(
            "the data directory is not an absolute path".into(),
        ));
    }
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|e| BadDatadir(format!("the data directory cannot be inspected: {e}")))?;
    if !meta.is_dir() {
        return Err(BadDatadir(
            "the data directory is a link or not a directory".into(),
        ));
    }
    let Some(ids) = ids else {
        return Ok(None);
    };
    let Some(key) = dir.to_str() else {
        return Err(BadDatadir("the data directory is not UTF-8".into()));
    };
    let _writing = WRITING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match MariadbIds::load(ids) {
        Ok(mut ids) => Ok(ids.uuid_for(key, meta.dev(), meta.ino())),
        Err(error) => {
            tracing::warn!(%error, "the MariaDB id file cannot be read; the server is reported without an id");
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn dirs() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let ids = root.join("state").join("mariadb-ids.json");
        (tmp, root, ids)
    }

    fn datadir(root: &Path, name: &str) -> PathBuf {
        let dir = root.join(name);
        std::fs::create_dir(&dir).unwrap();
        dir
    }

    fn id(ids: &Path, dir: &Path) -> Option<String> {
        let with_slash = format!("{}/", dir.display());
        instance_id(Some(ids), &with_slash).unwrap()
    }

    #[test]
    fn the_same_directory_keeps_its_id() {
        let (_tmp, root, ids) = dirs();
        let (a, b) = (datadir(&root, "a"), datadir(&root, "b"));
        let first = id(&ids, &a).expect("an id");
        assert_eq!(id(&ids, &a).as_deref(), Some(first.as_str()));
        let other = id(&ids, &b).expect("an id");
        assert_ne!(first, other);
        assert_eq!(id(&ids, &a).as_deref(), Some(first.as_str()));
        assert_eq!(id(&ids, &b).as_deref(), Some(other.as_str()));
        uuid::Uuid::parse_str(&first).unwrap();
    }

    #[test]
    fn a_recreated_directory_is_a_new_server() {
        let (_tmp, root, ids) = dirs();
        let a = datadir(&root, "a");
        let first = id(&ids, &a).unwrap();
        // The old directory stays, so the inode cannot be handed out again.
        std::fs::rename(&a, root.join("a-old")).unwrap();
        datadir(&root, "a");
        let second = id(&ids, &a).unwrap();
        assert_ne!(first, second);
        let stored: Stored = serde_json::from_slice(&std::fs::read(&ids).unwrap()).unwrap();
        assert_eq!(stored.servers.len(), 1, "the old record is replaced");
    }

    #[test]
    fn the_file_is_private_and_has_the_documented_shape() {
        let (_tmp, root, ids) = dirs();
        let a = datadir(&root, "a");
        let uuid = id(&ids, &a).unwrap();
        let mode = std::fs::metadata(&ids).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o600);
        let raw: serde_json::Value = serde_json::from_slice(&std::fs::read(&ids).unwrap()).unwrap();
        assert_eq!(raw["v"], 1);
        assert_eq!(raw["servers"][0]["uuid"], uuid);
        assert_eq!(raw["servers"][0]["datadir"], a.display().to_string());
        assert!(raw["servers"][0]["dev"].is_u64() && raw["servers"][0]["ino"].is_u64());
    }

    #[test]
    fn a_damaged_file_is_moved_aside() {
        for junk in [
            &b"{ broken"[..],
            br#"{"v":2,"servers":[]}"#,
            &[b' '; 1 << 21],
        ] {
            let (_tmp, root, ids) = dirs();
            let a = datadir(&root, "a");
            std::fs::create_dir_all(ids.parent().unwrap()).unwrap();
            std::fs::write(&ids, junk).unwrap();
            let uuid = id(&ids, &a).expect("a new id");
            let corrupt = ids.with_file_name("mariadb-ids.json.corrupt");
            assert_eq!(std::fs::read(&corrupt).unwrap(), junk);
            assert_eq!(id(&ids, &a).as_deref(), Some(uuid.as_str()));
        }
    }

    #[test]
    fn a_file_that_cannot_be_written_gives_no_id() {
        if rustix::process::geteuid().is_root() {
            return;
        }
        let (_tmp, root, ids) = dirs();
        let a = datadir(&root, "a");
        std::fs::create_dir(ids.parent().unwrap()).unwrap();
        std::fs::set_permissions(
            ids.parent().unwrap(),
            std::fs::Permissions::from_mode(0o500),
        )
        .unwrap();
        assert_eq!(id(&ids, &a), None);
        assert!(!ids.exists());
        std::fs::set_permissions(
            ids.parent().unwrap(),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        assert!(id(&ids, &a).is_some(), "the next run can still save");
    }

    #[test]
    fn no_file_path_gives_no_id() {
        let (_tmp, root, _) = dirs();
        let a = datadir(&root, "a");
        assert_eq!(instance_id(None, a.to_str().unwrap()).unwrap(), None);
    }

    #[test]
    fn the_file_holds_at_most_64_servers() {
        let (_tmp, root, ids) = dirs();
        for i in 0..MAX_RECORDS {
            assert!(id(&ids, &datadir(&root, &format!("d{i}"))).is_some());
        }
        assert_eq!(id(&ids, &datadir(&root, "one-too-many")), None);
        let stored: Stored = serde_json::from_slice(&std::fs::read(&ids).unwrap()).unwrap();
        assert_eq!(stored.servers.len(), MAX_RECORDS);
    }

    #[test]
    fn a_bad_data_directory_is_refused() {
        let (_tmp, root, ids) = dirs();
        let a = datadir(&root, "a");
        let link = root.join("link");
        std::os::unix::fs::symlink(&a, &link).unwrap();
        let file = root.join("file");
        std::fs::write(&file, "").unwrap();
        for bad in [
            "var/lib/mysql",
            "",
            link.to_str().unwrap(),
            file.to_str().unwrap(),
            root.join("missing").to_str().unwrap(),
        ] {
            assert!(instance_id(Some(&ids), bad).is_err(), "{bad:?}");
        }
        assert!(!ids.exists());
    }
}
