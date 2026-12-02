//! How the agent logs in to PostgreSQL: over the local socket, either as the
//! operating system account of the cluster (peer) or as the user of a
//! password file that only libpq reads.

use std::ffi::OsString;
use std::path::PathBuf;

use super::credentials::PgAuth;
use super::quote::{self, NameError};

#[derive(Debug, Clone)]
pub(crate) struct PgLogin {
    pub socket_dir: PathBuf,
    pub port: u16,
    pub auth: PgAuth,
}

impl PgLogin {
    pub(crate) fn env(&self) -> Vec<(&'static str, OsString)> {
        let passfile = match &self.auth {
            PgAuth::Peer { .. } => OsString::from("/dev/null"),
            PgAuth::PasswordFile { path, .. } => path.as_os_str().to_owned(),
        };
        vec![
            ("PGPASSFILE", passfile),
            ("PGAPPNAME", "lodestore-agent".into()),
            ("PGCLIENTENCODING", "UTF8".into()),
            ("PGCONNECT_TIMEOUT", "10".into()),
        ]
    }

    /// The uid and gid the client runs as; with a password file it stays root.
    pub(crate) fn account(&self) -> Option<(u32, u32)> {
        match &self.auth {
            PgAuth::Peer { account, .. } => Some(*account),
            PgAuth::PasswordFile { .. } => None,
        }
    }

    pub(crate) fn user(&self) -> &str {
        match &self.auth {
            PgAuth::Peer { user, .. } | PgAuth::PasswordFile { user, .. } => user,
        }
    }

    pub(crate) fn conninfo(&self, dbname: &str) -> Result<OsString, NameError> {
        quote::pg_conninfo(&self.socket_dir, self.port, self.user(), dbname)
    }

    pub(crate) fn psql_args(&self, dbname: &str) -> Result<Vec<OsString>, NameError> {
        Ok(vec![
            "-X".into(),
            "-v".into(),
            "ON_ERROR_STOP=1".into(),
            "--no-password".into(),
            self.conninfo(dbname)?,
        ])
    }
}
