//! How the agent logs in to MySQL and MariaDB: over the local socket, as
//! root of the server, or with an option file that only the client reads.

use std::ffi::OsString;
use std::path::PathBuf;

use lodestore_format::writer::Deadline;
use lodestore_proto::agent::v1::{DatabaseRestoreResult, DatabaseTarget, JobFinished, JobSpec};

use super::credentials::MyAuth;
use super::recovery::{Record, Repair, unrepaired};
use super::{DbJobs, Refused, refuse};
use crate::Paths;
use crate::jobs::db_restore::PlanFiles;
use crate::jobs::{JobCtx, failed};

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

const CLIENT_OVERRIDES: [&str; 4] = [
    "--skip-force",
    "--skip-reconnect",
    "--skip-one-database",
    "--local-infile=0",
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
        }];
        args.push("--protocol=socket".into());
        args.push(with_value("--socket=", &self.socket));
        if self.auth == MyAuth::SocketRoot {
            args.push("--user=root".into());
        }
        let overrides: &[&str] = match tool {
            MyTool::Dump => &DUMP_OVERRIDES,
            MyTool::Client => &CLIENT_OVERRIDES,
        };
        args.extend(overrides.iter().map(OsString::from));
        args
    }
}

/// Not ready: this agent does not declare `source:mysql` until it is.
pub(crate) async fn backup(_ctx: &JobCtx, _spec: &JobSpec, _deadline: Deadline) -> JobFinished {
    failed(
        "source_agent_outdated",
        "This agent version does not back up mysql sources yet. Update the agent.",
    )
}

pub(crate) async fn restore(
    _ctx: &JobCtx,
    _target: &DatabaseTarget,
    _files: PlanFiles<'_>,
) -> Result<DatabaseRestoreResult, Refused> {
    Err(refuse(
        "restore_failed",
        "This agent version does not restore MySQL or MariaDB databases yet. Update the agent.",
    ))
}

/// Reports what a record left behind; the repair of a replacement is not
/// part of this build.
pub(crate) async fn repair(_paths: &Paths, _db: &DbJobs, record: &Record) -> Repair {
    Repair::Done(unrepaired(record))
}

#[cfg(test)]
mod tests {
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
        for wanted in ["--skip-force", "--local-infile=0"] {
            assert!(position(&client, wanted) > user, "{wanted}");
        }
        assert!(!client.iter().any(|a| a == "--where=1"));
    }
}
