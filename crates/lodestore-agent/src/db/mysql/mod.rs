//! How the agent logs in to MySQL and MariaDB: over the local socket, as
//! root of the server, or with an option file that only the client reads.

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use lodestore_format::source::SourceKey;
use lodestore_format::writer::Deadline;
use lodestore_proto::agent::v1::{
    DatabaseKind, DatabaseRestoreResult, DatabaseTarget, JobFinished, JobSpec,
};

use super::clients::{ClientError, MyClients};
use super::credentials::{MyAuth, mysql_auth};
use super::process::{Ran, Spec, run_buffered};
use super::recovery::{Record, Repair, unrepaired};
use super::{DbJobs, Refused, refuse};
use crate::Paths;
use crate::config::AgentSettings;
use crate::discovery::{
    AUTH_RETRY_AFTER, Config, MYSQL_ACCESS_DENIED, ProbeMemo, mysql_error_code, scan_databases,
    unescape,
};
use crate::jobs::JobCtx;
use crate::jobs::db_backup::{commit_dump, write_pending};
use crate::jobs::db_restore::PlanFiles;

pub(super) mod account;
pub(crate) mod dump;
pub(crate) mod filter;
mod objects;
mod replace;
pub(crate) mod restore;
mod trigger;

pub(crate) const QUERY_TIMEOUT: Duration = Duration::from_secs(30);
const CREDENTIALS_LINK: &str = "https://lodestore.dev/docs/guides/mysql/#credentials";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MyTool {
    Client,
    Dump,
}

#[derive(Debug, Clone)]
pub(crate) struct MyLogin {
    pub socket: PathBuf,
    pub auth: MyAuth,
}

const DUMP_OVERRIDES: [&str; 12] = [
    "--opt",
    "--comments",
    "--skip-force",
    "--skip-no-data",
    "--skip-no-create-info",
    "--skip-databases",
    "--skip-all-databases",
    "--skip-add-drop-database",
    "--skip-replace",
    "--skip-insert-ignore",
    "--tz-utc",
    "--where=1",
];

const CLIENT_OVERRIDES: [&str; 5] = [
    "--comments",
    "--skip-force",
    "--skip-reconnect",
    "--local-infile=0",
    "--skip-named-commands",
];

fn with_value(prefix: &str, value: &std::path::Path) -> OsString {
    let mut arg = OsString::from(prefix);
    arg.push(value);
    arg
}

impl MyLogin {
    /// The option file or `--no-defaults` first, then the login, then the
    /// options that a `[client]`, `[mysql]` or `[mysqldump]` group of
    /// `/etc/mysql/my.cnf` could otherwise change.
    pub(crate) fn args(&self, tool: MyTool) -> Vec<OsString> {
        let mut args: Vec<OsString> = vec![match &self.auth {
            MyAuth::OptionsFile(path) => with_value("--defaults-extra-file=", path),
            MyAuth::SocketRoot => "--no-defaults".into(),
            MyAuth::Load { options, .. } => with_value("--defaults-file=", options),
        }];
        args.push("--protocol=socket".into());
        args.push(with_value("--socket=", &self.socket));
        match &self.auth {
            MyAuth::SocketRoot => args.push("--user=root".into()),
            MyAuth::Load { user, .. } => args.push(format!("--user={user}").into()),
            MyAuth::OptionsFile(_) => {}
        }
        let overrides: &[&str] = match tool {
            MyTool::Dump => &DUMP_OVERRIDES,
            MyTool::Client => &CLIENT_OVERRIDES,
        };
        args.extend(overrides.iter().map(OsString::from));
        args
    }
}

/// The server uuid and the schema of a `mysql/{uuid}/{schema}` key.
pub(crate) fn mysql_key(key: &SourceKey) -> Option<(String, String)> {
    let mut parts = key.as_str().split('/');
    (parts.next()? == "mysql").then_some(())?;
    let server = percent_decode(parts.next()?)?;
    let schema = percent_decode(parts.next()?)?;
    parts.next().is_none().then_some((server, schema))
}

fn percent_decode(segment: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(segment.len());
    let mut it = segment.bytes();
    while let Some(b) = it.next() {
        if b != b'%' {
            bytes.push(b);
            continue;
        }
        let mut hex = || it.next().and_then(|c| char::from(c).to_digit(16));
        let (hi, lo) = (hex()?, hex()?);
        bytes.push(u8::try_from(hi * 16 + lo).ok()?);
    }
    String::from_utf8(bytes).ok()
}

/// A MySQL or MariaDB server the agent found itself, with the way to log in.
pub(crate) struct MyServer {
    pub login: MyLogin,
    pub version: String,
    pub mariadb: bool,
}

impl MyServer {
    pub(crate) fn engine(&self) -> &'static str {
        if self.mariadb { "mariadb" } else { "mysql" }
    }
}

pub(crate) enum FindError {
    NotFound,
    /// Some MySQL or MariaDB server of this host did not let the agent in.
    Denied,
    Refused(Refused),
}

fn access_denied() -> Refused {
    refuse(
        "db_access_denied",
        &format!(
            "The agent cannot log in to a MySQL or MariaDB server of this host over its socket. Name an option file for it in agent.yaml: {CREDENTIALS_LINK}"
        ),
    )
}

impl FindError {
    /// `not_found` is what the caller says when no server has the identifier.
    pub(crate) fn refused(self, not_found: (&str, &str)) -> Refused {
        match self {
            FindError::NotFound => refuse(not_found.0, not_found.1),
            FindError::Denied => access_denied(),
            FindError::Refused(refused) => refused,
        }
    }
}

/// The one way to a server, for jobs and for repairs: the server is the one
/// of this host with `server_id`, asked now with the credentials of
/// `agent.yaml`, which are read again for every call. Each socket is asked
/// alone, so the socket of the server is known.
pub(crate) async fn find_server(
    paths: &Paths,
    db: &DbJobs,
    server_id: &str,
) -> Result<MyServer, FindError> {
    let settings = AgentSettings::load(paths);
    let config = Config {
        mariadb_ids: Some(paths.mariadb_ids()),
        file_policy: db.file_policy.clone(),
        ..db.discovery.clone().with_credentials(&settings.databases)
    };
    let mut denied = false;
    for socket in &config.mysql_sockets {
        let one = Config {
            mysql_sockets: vec![socket.clone()],
            pg_socket_dirs: Vec::new(),
            ..config.clone()
        };
        let (servers, _) = scan_databases(&one, &ProbeMemo::new(AUTH_RETRY_AFTER)).await;
        for server in servers
            .iter()
            .filter(|s| s.kind == DatabaseKind::Mysql as i32)
        {
            if server.unreachable {
                denied = true;
            } else if server.server_id == server_id {
                let auth = mysql_auth(&settings.databases, socket, &db.file_policy)
                    .map_err(|e| FindError::Refused(refuse(e.code(), &e.to_string())))?;
                return Ok(MyServer {
                    login: MyLogin {
                        socket: socket.clone(),
                        auth,
                    },
                    version: server.version.clone(),
                    mariadb: server.mariadb,
                });
            }
        }
    }
    Err(if denied {
        FindError::Denied
    } else {
        FindError::NotFound
    })
}

pub(crate) fn client_refused(e: &ClientError) -> Refused {
    refuse(e.code(), &e.to_string())
}

pub(crate) enum QueryError {
    Denied,
    Failed { code: Option<u32>, text: String },
}

impl QueryError {
    pub(crate) fn refused(self, what: &str) -> Refused {
        match self {
            QueryError::Denied => access_denied(),
            QueryError::Failed { text, .. } => refuse("db_dump_failed", &format!("{what}: {text}")),
        }
    }

    pub(crate) fn text(&self) -> String {
        match self {
            QueryError::Denied => "the server did not let the agent in".to_string(),
            QueryError::Failed { text, .. } => text.clone(),
        }
    }

    pub(crate) fn code(&self) -> Option<u32> {
        match self {
            QueryError::Denied => None,
            QueryError::Failed { code, .. } => *code,
        }
    }
}

fn failure(ran: &Ran) -> QueryError {
    let code = mysql_error_code(&ran.stderr);
    if code.is_some_and(|c| MYSQL_ACCESS_DENIED.contains(&c)) {
        QueryError::Denied
    } else {
        QueryError::Failed {
            code,
            text: ran.excerpt.clone(),
        }
    }
}

/// The client with the login and the options a script on stdin needs; the
/// SQL never reaches an argv.
pub(crate) fn client_spec(server: &MyServer, clients: &MyClients, extra: &[&str]) -> Spec {
    let mut args = server.login.args(MyTool::Client);
    args.extend(extra.iter().map(OsString::from));
    Spec {
        program: clients.client.clone(),
        args,
        env: Vec::new(),
        account: None,
    }
}

/// Runs `sql` and returns its rows, each a list of unescaped fields.
pub(crate) async fn query(
    server: &MyServer,
    clients: &MyClients,
    sql: &str,
    timeout: Duration,
) -> Result<Vec<Vec<Vec<u8>>>, QueryError> {
    query_raw(
        server,
        clients,
        sql.as_bytes(),
        &["--default-character-set=utf8mb4"],
        timeout,
    )
    .await
}

/// `query` for a script of bytes, with the options of the caller after the
/// ones every query has; the definitions of objects are not always UTF-8.
pub(crate) async fn query_raw(
    server: &MyServer,
    clients: &MyClients,
    sql: &[u8],
    options: &[&str],
    timeout: Duration,
) -> Result<Vec<Vec<Vec<u8>>>, QueryError> {
    let mut extra = vec!["--batch", "--skip-column-names"];
    extra.extend_from_slice(options);
    let spec = client_spec(server, clients, &extra);
    let ran = run_buffered(&spec, timeout, Some(sql))
        .await
        .map_err(|e| QueryError::Failed {
            code: None,
            text: e.to_string(),
        })?;
    if ran.code != Some(0) {
        return Err(failure(&ran));
    }
    Ok(rows(&ran.stdout))
}

/// `--batch --skip-column-names` output: a line per row, a tab between
/// fields, tab, newline, backslash and NUL inside a value escaped.
pub(crate) fn rows(out: &[u8]) -> Vec<Vec<Vec<u8>>> {
    out.split(|&b| b == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| line.split(|&b| b == b'\t').map(unescape).collect())
        .collect()
}

pub(crate) fn text_of(field: &[u8]) -> Option<&str> {
    std::str::from_utf8(field).ok()
}

pub(crate) async fn backup(ctx: &JobCtx, spec: &JobSpec, deadline: Deadline) -> JobFinished {
    match run_backup(ctx, spec, deadline).await {
        Ok(finished) => finished,
        Err(refused) => *refused,
    }
}

async fn run_backup(
    ctx: &JobCtx,
    spec: &JobSpec,
    deadline: Deadline,
) -> Result<JobFinished, Refused> {
    let invalid = |text: &str| refuse("source_invalid", text);
    let key = spec
        .instance
        .as_ref()
        .ok_or_else(|| invalid("the job names no database instance"))
        .and_then(|i| {
            SourceKey::parse(&i.key).map_err(|_| invalid("the job's instance key is not valid"))
        })?;
    let prepared = dump::prepare(ctx, spec, &key, deadline).await?;
    let (writer, pending, warnings) = write_pending(ctx, spec, deadline, prepared).await?;
    Ok(commit_dump(ctx, writer, pending, warnings).await)
}

pub(crate) async fn restore(
    ctx: &JobCtx,
    target: &DatabaseTarget,
    files: PlanFiles<'_>,
) -> Result<DatabaseRestoreResult, Refused> {
    if target.in_place {
        replace::replace(ctx, target, files).await
    } else {
        restore::restore_new(ctx, target, files).await
    }
}

/// The temporary account and the raised trust flag of a restore go first,
/// by the record. A replacement is repaired as far as the agent can do it
/// alone; a restore into a new schema only reports what it left behind.
pub(crate) async fn repair(paths: &Paths, db: &DbJobs, record: &Record) -> Repair {
    if (record.account.is_some() || record.trust_orig.is_some())
        && let Err(repair) = account::repair(paths, db, record).await
    {
        return repair;
    }
    if record.mode == "replace" {
        replace::repair(paths, db, record).await
    } else {
        Repair::Done(unrepaired(record))
    }
}

/// `text` as a sentence: with a full stop unless it already ends one.
pub(super) fn sentence(text: String) -> String {
    if text.ends_with(['.', '!', '?']) {
        text
    } else {
        text + "."
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn sentence_ends_with_one_full_stop() {
        assert_eq!(super::sentence("no stop".into()), "no stop.");
        assert_eq!(super::sentence("a stop.".into()), "a stop.");
        assert_eq!(super::sentence("why?".into()), "why?");
    }

    use super::*;

    fn position(args: &[OsString], wanted: &str) -> usize {
        args.iter().position(|a| a == wanted).unwrap()
    }

    #[test]
    fn overrides_follow_the_login_args() {
        let options = MyLogin {
            socket: PathBuf::from("/run/mysqld/mysqld.sock"),
            auth: MyAuth::OptionsFile(PathBuf::from("/etc/lodestore/my.cnf")),
        };
        let dump = options.args(MyTool::Dump);
        assert_eq!(dump[0], "--defaults-extra-file=/etc/lodestore/my.cnf");
        assert!(
            !dump
                .iter()
                .any(|a| a.to_string_lossy().starts_with("--user"))
        );
        let socket = position(&dump, "--socket=/run/mysqld/mysqld.sock");
        assert!(position(&dump, "--protocol=socket") < socket);
        for wanted in ["--where=1", "--skip-force", "--tz-utc", "--skip-no-data"] {
            assert!(position(&dump, wanted) > socket, "{wanted}");
        }

        let root = MyLogin {
            socket: PathBuf::from("/run/mysqld/mysqld.sock"),
            auth: MyAuth::SocketRoot,
        };
        let client = root.args(MyTool::Client);
        assert_eq!(client[0], "--no-defaults");
        let user = position(&client, "--user=root");
        assert!(position(&client, "--socket=/run/mysqld/mysqld.sock") < user);
        for wanted in [
            "--comments",
            "--skip-force",
            "--local-infile=0",
            "--skip-named-commands",
        ] {
            assert!(position(&client, wanted) > user, "{wanted}");
        }
        assert!(!client.iter().any(|a| a == "--where=1"));

        let load = MyLogin {
            socket: PathBuf::from("/run/mysqld/mysqld.sock"),
            auth: MyAuth::Load {
                options: PathBuf::from("/var/lib/lodestore/db-restore/j.cnf"),
                user: "lodestore_r_0123456789abcdef0123".into(),
            },
        };
        let args = load.args(MyTool::Client);
        assert_eq!(
            args[0],
            "--defaults-file=/var/lib/lodestore/db-restore/j.cnf"
        );
        assert_eq!(args[1], "--protocol=socket");
        let user = position(&args, "--user=lodestore_r_0123456789abcdef0123");
        assert!(position(&args, "--socket=/run/mysqld/mysqld.sock") < user);
        for wanted in [
            "--comments",
            "--skip-force",
            "--local-infile=0",
            "--skip-named-commands",
        ] {
            assert!(position(&args, wanted) > user, "{wanted}");
        }
        assert!(args.iter().all(|a| {
            let a = a.to_string_lossy();
            !a.starts_with("--password") && !a.starts_with("-p")
        }));
    }
}
