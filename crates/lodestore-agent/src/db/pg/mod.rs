//! How the agent logs in to PostgreSQL: over the local socket, either as the
//! operating system account of the cluster (peer) or as the user of a
//! password file that only libpq reads.

use std::ffi::OsString;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::PathBuf;
use std::time::Duration;

use lodestore_format::source::SourceKey;
use lodestore_proto::agent::v1::{Database, DatabaseKind};

use super::clients::{ClientError, PgClients};
use super::credentials::{PgAuth, pg_auth};
use super::process::{Spec, run_buffered};
use super::quote::{self, NameError};
use super::{DbJobs, Refused, refuse};
use crate::Paths;
use crate::config::AgentSettings;
use crate::discovery::{self, AUTH_RETRY_AFTER, Config, ProbeMemo, scan_databases};

pub(crate) mod dump;
pub(crate) mod props;
pub(crate) mod replace;
pub(crate) mod restore;
pub(crate) mod roles;

pub(crate) const QUERY_TIMEOUT: Duration = Duration::from_secs(30);
const CREDENTIALS_LINK: &str = "https://lodestore.dev/docs/guides/postgresql/#credentials";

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

/// The decimal `system_identifier` and the oid of a `postgres/{id}/{oid}` key.
pub(crate) fn pg_key(key: &SourceKey) -> Option<(String, u32)> {
    let mut parts = key.as_str().split('/');
    (parts.next()? == "postgres").then_some(())?;
    let id = parts.next()?;
    let oid = parts.next()?.parse().ok()?;
    parts.next().is_none().then(|| (id.to_string(), oid))
}

/// A cluster the agent found itself, with the way to log in to it.
pub(crate) struct Cluster {
    pub login: PgLogin,
    pub version: String,
    pub major: u32,
    pub databases: Vec<Database>,
}

pub(crate) enum FindError {
    NotFound,
    /// Some PostgreSQL server of this host did not let the agent in.
    Denied,
    Refused(Refused),
}

impl FindError {
    /// `not_found` is what the caller says when no cluster has the identifier.
    pub(crate) fn refused(self, not_found: (&str, &str)) -> Refused {
        match self {
            FindError::NotFound => refuse(not_found.0, not_found.1),
            FindError::Denied => refuse(
                "db_access_denied",
                &format!(
                    "The agent cannot log in to a PostgreSQL server of this host over its socket. Name a credentials file for it in agent.yaml: {CREDENTIALS_LINK}"
                ),
            ),
            FindError::Refused(refused) => refused,
        }
    }
}

const SPACE_RESERVE: u128 = 1 << 30;

/// Whether `free` bytes hold a restore of `need` bytes of dump: the dump
/// size and a tenth more, and a gibibyte for the server's own writes.
pub(crate) fn space_ok(free: u64, need: u64) -> bool {
    u128::from(free) >= u128::from(need) * 11 / 10 + SPACE_RESERVE
}

pub(crate) fn major_of(version: &str) -> Option<u32> {
    let digits: String = version.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

fn socket_dir(dirs: &[PathBuf], port: u16, owner: Option<u32>) -> Option<PathBuf> {
    dirs.iter()
        .find(|dir| {
            std::fs::symlink_metadata(dir.join(format!(".s.PGSQL.{port}")))
                .is_ok_and(|m| m.file_type().is_socket() && owner.is_none_or(|o| m.uid() == o))
        })
        .cloned()
}

/// The one way to a cluster, for jobs and for repairs: the cluster is the one
/// of this host whose `system_identifier` is `server_id`, asked now, and the
/// credentials of `agent.yaml` are read again for every call.
pub(crate) async fn find_cluster(
    paths: &Paths,
    db: &DbJobs,
    server_id: &str,
) -> Result<Cluster, FindError> {
    let settings = AgentSettings::load(paths);
    let config = Config {
        file_policy: db.file_policy.clone(),
        ..db.discovery.clone().with_credentials(&settings.databases)
    };
    let (servers, _) = scan_databases(&config, &ProbeMemo::new(AUTH_RETRY_AFTER)).await;
    let postgres: Vec<_> = servers
        .iter()
        .filter(|s| s.kind == DatabaseKind::Postgres as i32)
        .collect();
    let Some(server) = postgres
        .iter()
        .find(|s| !s.unreachable && s.server_id == server_id)
    else {
        return Err(if postgres.iter().any(|s| s.unreachable) {
            FindError::Denied
        } else {
            FindError::NotFound
        });
    };
    let port = u16::try_from(server.port).map_err(|_| FindError::NotFound)?;
    let account = discovery::account(&config.pg_user);
    let socket_dir = socket_dir(&config.pg_socket_dirs, port, account.map(|(uid, _)| uid))
        .ok_or(FindError::NotFound)?;
    let auth = pg_auth(
        &settings.databases,
        port,
        account,
        &config.pg_user,
        &db.file_policy,
    )
    .map_err(|e| FindError::Refused(refuse(e.code(), &e.to_string())))?;
    let major = major_of(&server.version).ok_or(FindError::NotFound)?;
    Ok(Cluster {
        login: PgLogin {
            socket_dir,
            port,
            auth,
        },
        version: server.version.clone(),
        major,
        databases: server.databases.clone(),
    })
}

pub(crate) fn client_refused(e: &ClientError) -> Refused {
    refuse(e.code(), &e.to_string())
}

pub(crate) enum QueryError {
    Denied,
    Failed(String),
}

impl QueryError {
    pub(crate) fn refused(self, what: &str) -> Refused {
        match self {
            QueryError::Denied => FindError::Denied.refused(("", "")),
            QueryError::Failed(why) => refuse("db_dump_failed", &format!("{what}: {why}")),
        }
    }

    pub(crate) fn text(&self) -> String {
        match self {
            QueryError::Denied => "the server did not let the agent in".to_string(),
            QueryError::Failed(why) => why.clone(),
        }
    }
}

/// A refused login. libpq prints no SQLSTATE for a failed connection, so
/// this matches the English server messages.
fn login_refused(stderr: &[u8]) -> bool {
    let text = String::from_utf8_lossy(stderr);
    [
        "authentication failed",
        "no pg_hba.conf entry",
        "no password supplied",
    ]
    .iter()
    .any(|m| text.contains(m))
        || text
            .split("role \"")
            .skip(1)
            .any(|rest| rest.contains("\" does not exist"))
}

/// `psql` for one script on stdin: unaligned, tuples only, NUL between fields
/// and rows, `search_path` fixed to `pg_catalog`.
pub(crate) fn psql_spec(
    login: &PgLogin,
    clients: &PgClients,
    dbname: &str,
) -> Result<Spec, NameError> {
    let mut args = login.psql_args(dbname)?;
    let conninfo = args.pop();
    args.extend(["-A", "-t", "-q", "-z", "-0"].map(OsString::from));
    args.extend(conninfo);
    let mut env = login.env();
    env.push(("PGOPTIONS", "-c search_path=pg_catalog".into()));
    Ok(Spec {
        program: clients.psql(),
        args,
        env,
        account: login.account(),
    })
}

/// Runs `sql` in `dbname` and returns the fields of its rows.
pub(crate) async fn query(
    login: &PgLogin,
    clients: &PgClients,
    dbname: &str,
    sql: &str,
    timeout: Duration,
) -> Result<Vec<Vec<u8>>, QueryError> {
    let spec = psql_spec(login, clients, dbname).map_err(|e| QueryError::Failed(e.to_string()))?;
    let ran = run_buffered(&spec, timeout, Some(sql.as_bytes()))
        .await
        .map_err(|e| QueryError::Failed(e.to_string()))?;
    if ran.code != Some(0) {
        return Err(if login_refused(&ran.stderr) {
            QueryError::Denied
        } else {
            QueryError::Failed(ran.excerpt)
        });
    }
    let out = ran.stdout.strip_suffix(b"\0").unwrap_or(&ran.stdout);
    Ok(if out.is_empty() {
        Vec::new()
    } else {
        out.split(|&b| b == 0).map(<[u8]>::to_vec).collect()
    })
}

pub(crate) fn text_of(field: &[u8]) -> Option<&str> {
    std::str::from_utf8(field).ok()
}

/// A conninfo for `pg_dump`, `pg_dumpall` and `pg_restore`.
pub(crate) fn dbname_arg(login: &PgLogin, dbname: &str) -> Result<OsString, NameError> {
    let mut arg = OsString::from("--dbname=");
    arg.push(login.conninfo(dbname)?);
    Ok(arg)
}

pub(crate) fn client_spec(
    program: PathBuf,
    login: &PgLogin,
    dbname: &str,
    flags: &[&str],
) -> Result<Spec, NameError> {
    let mut args: Vec<OsString> = flags.iter().map(OsString::from).collect();
    args.push("--no-password".into());
    args.push(dbname_arg(login, dbname)?);
    Ok(Spec {
        program,
        args,
        env: login.env(),
        account: login.account(),
    })
}

#[cfg(test)]
mod tests {
    use super::space_ok;

    #[test]
    fn space_needs_the_dump_a_tenth_more_and_a_gibibyte() {
        let gib = 1u64 << 30;
        assert!(space_ok(gib, 0));
        assert!(!space_ok(gib - 1, 0));
        assert!(space_ok(11 * gib / 10 + gib, gib));
        assert!(!space_ok(11 * gib / 10 + gib - 1, gib));
        assert!(!space_ok(u64::MAX, u64::MAX));
        assert!(space_ok(u64::MAX, u64::MAX / 2));
    }
}
