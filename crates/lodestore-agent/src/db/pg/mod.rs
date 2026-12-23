//! How the agent logs in to PostgreSQL: over the local socket, either as the
//! operating system account of the cluster (peer) or as the user of a
//! password file that only libpq reads.

use std::ffi::OsString;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use lodestore_format::source::SourceKey;
use lodestore_proto::agent::v1::{Database, DatabaseKind, DatabaseServer};

use super::clients::{ClientError, PgClients, pg_clients};
use super::credentials::{PgAuth, pg_auth};
use super::process::{Spec, run_buffered};
use super::quote::{self, NameError};
use super::{DbJobs, Refused, refuse};
use crate::Paths;
use crate::config::AgentSettings;
use crate::discovery::{
    self, AUTH_RETRY_AFTER, Config, ProbeMemo, scan_databases, scan_databases_all,
};

pub mod archive_facts;
pub(crate) mod base;
pub(crate) mod dump;
pub mod physical;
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
    /// The operating system account the server runs as, from `agent.yaml`:
    /// libpq refuses a socket that another user holds before it sends a
    /// password or reads a dump. Never a name taken from a file or a reply.
    pub os_user: String,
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
            ("PGREQUIREPEER", OsString::from(&self.os_user)),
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
    /// `SHOW data_directory`, if the agent may read it.
    pub data_dir: Option<PathBuf>,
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

/// The server list of this host before servers of one identifier are cut
/// down to the first, with the settings it was made from.
async fn scan(paths: &Paths, db: &DbJobs) -> (Config, AgentSettings, Vec<DatabaseServer>, bool) {
    let settings = AgentSettings::load(paths);
    let config = Config {
        file_policy: db.file_policy.clone(),
        ..db.discovery.clone().with_credentials(&settings.databases)
    };
    let (servers, _) = scan_databases_all(&config, &ProbeMemo::new(AUTH_RETRY_AFTER)).await;
    let denied = servers
        .iter()
        .any(|s| s.kind == DatabaseKind::Postgres as i32 && s.unreachable);
    (config, settings, servers, denied)
}

/// How to log in to one server of the list.
fn open_cluster(
    config: &Config,
    settings: &AgentSettings,
    db: &DbJobs,
    server: &DatabaseServer,
) -> Result<Cluster, FindError> {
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
            os_user: config.pg_user.clone(),
        },
        version: server.version.clone(),
        major,
        databases: server.databases.clone(),
        data_dir: None,
    })
}

/// The one way to a cluster for a dump: the cluster is the first of this host
/// whose `system_identifier` is `server_id`, asked now, and the credentials of
/// `agent.yaml` are read again for every call.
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
    open_cluster(&config, &settings, db, server)
}

/// `SHOW data_directory`; `None` if the server does not say or the agent may
/// not ask.
pub(crate) async fn data_dir_of(login: &PgLogin, clients: &PgClients) -> Option<PathBuf> {
    let fields = query(
        login,
        clients,
        "postgres",
        "SHOW data_directory;\n",
        QUERY_TIMEOUT,
    )
    .await
    .ok()?;
    text_of(fields.first()?).map(PathBuf::from)
}

/// Which of the clusters that report one identifier a record or a job means:
/// the one with the data directory of the record, the port being only a hint
/// between two with that directory; without a directory the one on the port,
/// or the only one there is. `None` if none can be told.
pub(crate) fn pick_cluster(
    candidates: &[(u16, Option<&Path>)],
    port: u16,
    data_dir: Option<&Path>,
) -> Option<usize> {
    match data_dir {
        Some(dir) => {
            let same = || {
                candidates
                    .iter()
                    .enumerate()
                    .filter(move |(_, (_, d))| *d == Some(dir))
            };
            same()
                .find(|(_, (p, _))| *p == port)
                .or_else(|| same().next())
                .map(|(i, _)| i)
        }
        None => candidates
            .iter()
            .position(|(p, _)| *p == port)
            .or_else(|| (port == 0 && candidates.len() == 1).then_some(0)),
    }
}

/// The cluster of this host with `server_id`, told from a clone that reports
/// the same identifier by the data directory of the record (`data_dir`) and
/// then by the port. The listing of the agent shows only the first of such
/// clusters, so this looks at all of them. `port` 0 is "any".
pub(crate) async fn find_cluster_on(
    paths: &Paths,
    db: &DbJobs,
    server_id: &str,
    port: u16,
    data_dir: Option<&Path>,
) -> Result<Cluster, FindError> {
    let (config, settings, servers, denied) = scan(paths, db).await;
    let mut found: Vec<Cluster> = Vec::new();
    let mut first_error = None;
    for server in servers
        .iter()
        .filter(|s| s.kind == DatabaseKind::Postgres as i32 && !s.unreachable)
        .filter(|s| s.server_id == server_id)
    {
        match open_cluster(&config, &settings, db, server) {
            Ok(cluster) => found.push(cluster),
            Err(e) => first_error = first_error.or(Some(e)),
        }
    }
    if found.is_empty() {
        return Err(match first_error {
            Some(e) => e,
            None if denied => FindError::Denied,
            None => FindError::NotFound,
        });
    }
    for cluster in &mut found {
        if let Ok(clients) = pg_clients(&db.clients, cluster.major, cluster.major).await {
            cluster.data_dir = data_dir_of(&cluster.login, &clients).await;
        }
    }
    let candidates: Vec<(u16, Option<&Path>)> = found
        .iter()
        .map(|c| (c.login.port, c.data_dir.as_deref()))
        .collect();
    let at = pick_cluster(&candidates, port, data_dir).ok_or(FindError::NotFound)?;
    Ok(found.swap_remove(at))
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
pub(crate) fn login_refused(stderr: &[u8]) -> bool {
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
    use super::*;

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

    #[test]
    fn requirepeer_names_the_account_of_the_cluster() {
        let peer = PgLogin {
            socket_dir: PathBuf::from("/run/postgresql"),
            port: 5432,
            auth: PgAuth::Peer {
                account: (26, 26),
                user: "postgres".into(),
            },
            os_user: "postgres".into(),
        };
        let by_password = PgLogin {
            auth: PgAuth::PasswordFile {
                path: PathBuf::from("/etc/lodestore/pgpass"),
                user: "backup".into(),
            },
            ..peer.clone()
        };
        for login in [&peer, &by_password] {
            let env = login.env();
            let wanted: Vec<_> = env.iter().filter(|(k, _)| *k == "PGREQUIREPEER").collect();
            assert_eq!(wanted.len(), 1);
            assert_eq!(wanted[0].1, "postgres");
        }
        assert!(
            !by_password
                .psql_args("app")
                .unwrap()
                .iter()
                .any(|a| a.to_string_lossy().contains("requirepeer"))
        );
    }

    #[test]
    fn the_cluster_is_picked_by_identifier_and_data_directory() {
        let (a, b) = (Path::new("/var/lib/pg/a"), Path::new("/var/lib/pg/b"));
        let two = [(5432, Some(a)), (5433, Some(b))];
        assert_eq!(pick_cluster(&two, 5432, Some(b)), Some(1));
        assert_eq!(pick_cluster(&two, 5433, Some(a)), Some(0));
        assert_eq!(
            pick_cluster(&two, 5432, Some(Path::new("/elsewhere"))),
            None
        );
        assert_eq!(pick_cluster(&two, 5433, None), Some(1));
        assert_eq!(pick_cluster(&two, 5999, None), None);
        assert_eq!(pick_cluster(&two, 0, None), None);
        let one = [(5432, Some(a))];
        assert_eq!(pick_cluster(&one, 5999, None), None);
        assert_eq!(pick_cluster(&one, 0, None), Some(0));
        assert_eq!(pick_cluster(&one, 5999, Some(b)), None);
        let unknown = [(5432, None)];
        assert_eq!(pick_cluster(&unknown, 5432, Some(a)), None);
        assert_eq!(pick_cluster(&[], 5432, None), None);
        let twin = [(5432, Some(a)), (5433, Some(a))];
        assert_eq!(pick_cluster(&twin, 5433, Some(a)), Some(1));
    }
}
