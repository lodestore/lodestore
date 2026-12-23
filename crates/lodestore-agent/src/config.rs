use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::Paths;
use crate::hooks::unsafe_reason;

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct HookSettings {
    pub allow_inline: bool,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct RestoreSettings {
    pub allowed_restore_roots: Option<Vec<PathBuf>>,
    pub allow_in_place: bool,
    pub allow_guest_in_place: bool,
    pub allow_db_in_place: bool,
    pub guest_staging_dir: Option<PathBuf>,
}

pub const DEFAULT_RESTORE_DIR: &str = "restore";
pub const PITR_ROOT: &str = "/var/lib/lodestore-pitr";
pub const DEFAULT_GUEST_STAGING_DIR: &str = "pve-staging";

impl RestoreSettings {
    /// Where a guest restore stages the files it hands to Proxmox VE.
    pub fn guest_staging_dir(&self, paths: &Paths) -> PathBuf {
        self.guest_staging_dir
            .clone()
            .unwrap_or_else(|| paths.state_dir.join(DEFAULT_GUEST_STAGING_DIR))
    }

    pub fn roots(&self, paths: &Paths) -> Vec<PathBuf> {
        self.roots_or(paths.state_dir.join(DEFAULT_RESTORE_DIR))
    }

    /// Where a PostgreSQL cluster may be restored. The default differs from
    /// [`Self::roots`]: the postgres account cannot enter the state directory.
    pub fn pitr_roots(&self) -> Vec<PathBuf> {
        self.roots_or(PITR_ROOT.into())
    }

    fn roots_or(&self, default: PathBuf) -> Vec<PathBuf> {
        let Some(list) = &self.allowed_restore_roots else {
            return vec![default];
        };
        list.iter()
            .filter(|root| {
                let ok = is_clean_absolute(root);
                if !ok {
                    tracing::warn!(
                        "ignoring restore root {}: it must be an absolute path without \"..\", \".\" or a trailing \"/\"",
                        root.display()
                    );
                }
                ok
            })
            .cloned()
            .collect()
    }
}

fn is_clean_absolute(path: &Path) -> bool {
    path.is_absolute()
        && path.as_os_str().as_encoded_bytes()[1..]
            .split(|b| *b == b'/')
            .all(|part| !part.is_empty() && part != b"." && part != b"..")
}

pub const MAX_DB_CREDENTIALS: usize = 16;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PgCredentials {
    pub port: u16,
    #[serde(default = "default_pg_user")]
    pub user: String,
    pub password_file: PathBuf,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MysqlCredentials {
    pub socket: PathBuf,
    pub options_file: PathBuf,
}

fn default_pg_user() -> String {
    "postgres".to_string()
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct DatabaseSettings {
    pub postgres: Vec<PgCredentials>,
    pub mysql: Vec<MysqlCredentials>,
}

impl DatabaseSettings {
    pub fn pg(&self, port: u16) -> Option<&PgCredentials> {
        self.postgres.iter().find(|c| c.port == port)
    }

    pub fn my(&self, socket: &Path) -> Option<&MysqlCredentials> {
        self.mysql.iter().find(|c| c.socket == socket)
    }

    fn validate(&self) -> Result<(), String> {
        if self.postgres.len() > MAX_DB_CREDENTIALS || self.mysql.len() > MAX_DB_CREDENTIALS {
            return Err(format!(
                "databases: at most {MAX_DB_CREDENTIALS} entries per list"
            ));
        }
        let bad_path = |key: &str, path: &Path| {
            format!(
                "databases.{key} {} must be an absolute path without \"..\", \".\" or a trailing \"/\"",
                path.display()
            )
        };
        for (i, c) in self.postgres.iter().enumerate() {
            if c.port == 0 {
                return Err("databases.postgres: port must be 1-65535".into());
            }
            if !valid_pg_user(&c.user) {
                return Err(format!(
                    "databases.postgres: the user of port {} must match [A-Za-z0-9_.-]{{1,63}}",
                    c.port
                ));
            }
            if !is_clean_absolute(&c.password_file) {
                return Err(bad_path("postgres.password_file", &c.password_file));
            }
            if self.postgres[..i].iter().any(|o| o.port == c.port) {
                return Err(format!(
                    "databases.postgres: port {} is listed twice",
                    c.port
                ));
            }
        }
        for (i, c) in self.mysql.iter().enumerate() {
            if !is_clean_absolute(&c.socket) {
                return Err(bad_path("mysql.socket", &c.socket));
            }
            if !is_clean_absolute(&c.options_file) {
                return Err(bad_path("mysql.options_file", &c.options_file));
            }
            if self.mysql[..i].iter().any(|o| o.socket == c.socket) {
                return Err(format!(
                    "databases.mysql: socket {} is listed twice",
                    c.socket.display()
                ));
            }
        }
        Ok(())
    }
}

fn valid_pg_user(user: &str) -> bool {
    (1..=63).contains(&user.len())
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn databases<'de, D: serde::Deserializer<'de>>(d: D) -> Result<DatabaseSettings, D::Error> {
    let settings = DatabaseSettings::deserialize(d)?;
    settings.validate().map_err(serde::de::Error::custom)?;
    Ok(settings)
}

pub const DEFAULT_WAL_SPOOL: &str = "/var/lib/lodestore/wal-spool";
pub const DEFAULT_WAL_SPOOL_MAX: u64 = 8 << 30;
pub const MIN_WAL_SPOOL_MAX: u64 = 256 << 20;
pub const MAX_WAL_SPOOL_MAX: u64 = 1 << 40;

/// Where the WAL files of PostgreSQL clusters wait for the upload, and how
/// much of the disk they may take before the agent refuses more (PostgreSQL
/// then keeps them in `pg_wal`).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct WalSettings {
    pub spool_dir: PathBuf,
    pub spool_max_bytes: u64,
}

impl Default for WalSettings {
    fn default() -> WalSettings {
        WalSettings {
            spool_dir: PathBuf::from(DEFAULT_WAL_SPOOL),
            spool_max_bytes: DEFAULT_WAL_SPOOL_MAX,
        }
    }
}

impl WalSettings {
    fn validate(&self) -> Result<(), String> {
        if !is_clean_absolute(&self.spool_dir) {
            return Err(format!(
                "wal.spool_dir {} must be an absolute path without \"..\", \".\" or a trailing \"/\"",
                self.spool_dir.display()
            ));
        }
        if !(MIN_WAL_SPOOL_MAX..=MAX_WAL_SPOOL_MAX).contains(&self.spool_max_bytes) {
            return Err(format!(
                "wal.spool_max_bytes must be between {MIN_WAL_SPOOL_MAX} (256 MiB) and {MAX_WAL_SPOOL_MAX} (1 TiB)"
            ));
        }
        Ok(())
    }
}

fn wal<'de, D: serde::Deserializer<'de>>(d: D) -> Result<WalSettings, D::Error> {
    let settings = WalSettings::deserialize(d)?;
    settings.validate().map_err(serde::de::Error::custom)?;
    Ok(settings)
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct PveSettings {
    #[serde(deserialize_with = "storage_id")]
    pub fleecing_storage: Option<String>,
}

pub fn valid_storage_id(id: &str) -> bool {
    let mut bytes = id.bytes();
    id.len() <= 64
        && bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

fn storage_id<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    let id = Option::<String>::deserialize(d)?;
    match id {
        Some(id) if !valid_storage_id(&id) => Err(serde::de::Error::custom(
            "pve.fleecing_storage is not a storage id",
        )),
        id => Ok(id),
    }
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AgentSettings {
    pub hooks: HookSettings,
    pub restore: RestoreSettings,
    pub pve: PveSettings,
    #[serde(deserialize_with = "databases")]
    pub databases: DatabaseSettings,
    #[serde(deserialize_with = "wal")]
    pub wal: WalSettings,
    pub socket: Option<PathBuf>,
}

pub const DEFAULT_SOCKET: &str = "/run/lodestore/agent.sock";

impl AgentSettings {
    pub fn socket_path(&self) -> PathBuf {
        self.socket
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET))
    }

    /// The defaults for a file that is missing or cannot be used.
    pub fn load(paths: &Paths) -> AgentSettings {
        Self::try_load(paths).unwrap_or_default()
    }

    /// The defaults for a missing file. The error says why a file that is
    /// there cannot be used.
    pub fn try_load(paths: &Paths) -> Result<AgentSettings, String> {
        let path = paths.agent_yaml();
        let read = || {
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(AgentSettings::default());
                }
                Err(e) => return Err(e.to_string()),
            };
            if !meta.is_file() {
                return Err("not a regular file".into());
            }
            if let Some(reason) = unsafe_reason(&meta) {
                return Err(reason.into());
            }
            let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
            yaml_serde::from_str(&text).map_err(|e| e.to_string())
        };
        read().inspect_err(|why| tracing::warn!("ignoring {}: {why}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(tmp: &tempfile::TempDir) -> Paths {
        Paths {
            config_dir: tmp.path().join("etc"),
            state_dir: tmp.path().join("var"),
        }
    }

    fn load(yaml: &str) -> (tempfile::TempDir, Paths, AgentSettings) {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let paths = paths(&tmp);
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        let file = paths.agent_yaml();
        std::fs::write(&file, yaml).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let settings = AgentSettings::load(&paths);
        (tmp, paths, settings)
    }

    #[test]
    fn pve_fleecing_storage_is_a_storage_id() {
        let (_tmp, _paths, settings) = load("pve:\n  fleecing_storage: local-lvm\n");
        assert_eq!(settings.pve.fleecing_storage.as_deref(), Some("local-lvm"));
        for bad in ["Local", "1lvm", "a b", "a/b", "", "-x"] {
            let (_tmp, _paths, settings) = load(&format!("pve:\n  fleecing_storage: '{bad}'\n"));
            assert_eq!(settings, AgentSettings::default(), "{bad:?}");
        }
        let long = format!("a{}", "b".repeat(64));
        let (_tmp, _paths, settings) = load(&format!("pve:\n  fleecing_storage: {long}\n"));
        assert_eq!(settings.pve.fleecing_storage, None);
    }

    #[test]
    fn databases_and_allow_db_in_place() {
        let (_tmp, _paths, settings) = load("");
        assert!(!settings.restore.allow_db_in_place);
        assert_eq!(settings.databases, DatabaseSettings::default());

        let (_tmp, _paths, settings) = load(
            "restore:\n  allow_db_in_place: true\ndatabases:\n  postgres:\n    - {port: 5432, password_file: /etc/lodestore/pg.pass}\n    - {port: 5433, user: backup, password_file: /etc/lodestore/pg2.pass}\n  mysql:\n    - {socket: /run/mysqld/mysqld.sock, options_file: /etc/lodestore/my.cnf}\n",
        );
        assert!(settings.restore.allow_db_in_place);
        assert_eq!(settings.databases.postgres.len(), 2);
        assert_eq!(settings.databases.pg(5432).unwrap().user, "postgres");
        assert_eq!(settings.databases.pg(5433).unwrap().user, "backup");
        assert!(settings.databases.pg(5434).is_none());
        assert!(
            settings
                .databases
                .my(Path::new("/run/mysqld/mysqld.sock"))
                .is_some()
        );

        let many = |n: usize| {
            let rows: String = (0..n)
                .map(|i| format!("    - {{port: {}, password_file: /etc/p{i}}}\n", 1000 + i))
                .collect();
            format!("databases:\n  postgres:\n{rows}")
        };
        let (_tmp, _paths, settings) = load(&many(16));
        assert_eq!(settings.databases.postgres.len(), 16);
        let (_tmp, _paths, settings) = load(&many(17));
        assert_eq!(settings, AgentSettings::default());

        for bad in [
            "databases:\n  postgres:\n    - {port: 5432, password_file: rel/pass}\n",
            "databases:\n  postgres:\n    - {port: 5432, password_file: /a/../pass}\n",
            "databases:\n  postgres:\n    - {port: 0, password_file: /a}\n",
            "databases:\n  postgres:\n    - {port: 70000, password_file: /a}\n",
            "databases:\n  postgres:\n    - {port: 1, user: 'a b', password_file: /a}\n",
            "databases:\n  postgres:\n    - {port: 1, password_file: /a}\n    - {port: 1, password_file: /b}\n",
            "databases:\n  postgres:\n    - {port: 1, password_file: /a, extra: 1}\n",
            "databases:\n  mysql:\n    - {socket: /s, options_file: o}\n",
            "databases:\n  mysql:\n    - {socket: /s, options_file: /a}\n    - {socket: /s, options_file: /b}\n",
        ] {
            let (_tmp, _paths, settings) = load(bad);
            assert_eq!(settings, AgentSettings::default(), "{bad}");
        }
    }

    #[test]
    fn wal_settings_default_and_limits() {
        let (_tmp, _paths, settings) = load("");
        assert_eq!(settings.wal.spool_dir, PathBuf::from(DEFAULT_WAL_SPOOL));
        assert_eq!(settings.wal.spool_max_bytes, 8 << 30);

        let (_tmp, _paths, settings) =
            load("wal:\n  spool_dir: /srv/wal\n  spool_max_bytes: 268435456\n");
        assert_eq!(settings.wal.spool_dir, PathBuf::from("/srv/wal"));
        assert_eq!(settings.wal.spool_max_bytes, 256 << 20);
        let (_tmp, _paths, settings) = load("wal:\n  spool_max_bytes: 1099511627776\n");
        assert_eq!(settings.wal.spool_max_bytes, 1 << 40);

        for bad in [
            "wal:\n  spool_dir: relative\n",
            "wal:\n  spool_dir: /a/../b\n",
            "wal:\n  spool_dir: /a/\n",
            "wal:\n  spool_max_bytes: 268435455\n",
            "wal:\n  spool_max_bytes: 1099511627777\n",
            "wal:\n  extra: 1\n",
        ] {
            let (_tmp, _paths, settings) = load(bad);
            assert_eq!(settings, AgentSettings::default(), "{bad}");
        }
    }

    #[test]
    fn restore_settings_default_root() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = paths(&tmp);
        let settings = AgentSettings::load(&paths);
        assert_eq!(
            settings.restore.roots(&paths),
            vec![paths.state_dir.join("restore")]
        );
        assert_eq!(
            settings.restore.pitr_roots(),
            vec![PathBuf::from("/var/lib/lodestore-pitr")]
        );
        assert!(!settings.restore.allow_in_place);
        assert!(!settings.restore.allow_guest_in_place);
        assert_eq!(
            settings.restore.guest_staging_dir(&paths),
            paths.state_dir.join("pve-staging")
        );
    }

    #[test]
    fn a_file_that_cannot_be_used_is_not_a_missing_one() {
        use std::os::unix::fs::PermissionsExt;
        let forbidden = "restore:\n  allowed_restore_roots: []\n";
        let (_tmp, paths, _) = load(forbidden);
        let file = paths.agent_yaml();
        let settings = AgentSettings::try_load(&paths).unwrap();
        assert!(settings.restore.pitr_roots().is_empty());

        for mode in [0o620, 0o602] {
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
            let why = AgentSettings::try_load(&paths).unwrap_err();
            assert_eq!(why, "writable by group or others");
            assert_eq!(AgentSettings::load(&paths), AgentSettings::default());
        }
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&file, format!("{forbidden}  - [")).unwrap();
        AgentSettings::try_load(&paths).unwrap_err();
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        AgentSettings::try_load(&paths).unwrap_err();
        std::fs::remove_dir(&file).unwrap();
        assert_eq!(
            AgentSettings::try_load(&paths),
            Ok(AgentSettings::default())
        );
    }

    #[test]
    fn restore_settings_explicit_list() {
        let (_tmp, paths, settings) = load(
            "restore:\n  allowed_restore_roots: [/srv/r, /mnt/x]\n  allow_in_place: true\n  allow_guest_in_place: true\n  guest_staging_dir: /srv/staging\n",
        );
        assert_eq!(
            settings.restore.roots(&paths),
            vec![PathBuf::from("/srv/r"), PathBuf::from("/mnt/x")]
        );
        assert_eq!(
            settings.restore.pitr_roots(),
            settings.restore.roots(&paths)
        );
        assert!(settings.restore.allow_in_place);
        assert!(settings.restore.allow_guest_in_place);
        assert_eq!(
            settings.restore.guest_staging_dir(&paths),
            PathBuf::from("/srv/staging")
        );

        let (_tmp, paths, settings) = load("restore:\n  allowed_restore_roots: []\n");
        assert!(settings.restore.roots(&paths).is_empty());
        assert!(settings.restore.pitr_roots().is_empty());
    }

    #[test]
    fn restore_settings_drops_relative_and_dotdot() {
        let (_tmp, paths, settings) = load(
            "socket: /run/x.sock\nhooks:\n  allow_inline: true\nrestore:\n  allowed_restore_roots: [/srv/r, rel, /a/../b, /c/, /d/./e]\n",
        );
        assert_eq!(
            settings.restore.roots(&paths),
            vec![PathBuf::from("/srv/r")]
        );
        assert_eq!(settings.restore.pitr_roots(), vec![PathBuf::from("/srv/r")]);
        assert_eq!(settings.socket, Some(PathBuf::from("/run/x.sock")));
        assert!(settings.hooks.allow_inline);
    }
}
