//! Where the password of a database comes from: a file named in
//! `agent.yaml`, handed to the client by path. The agent checks the file and
//! every directory above it, and never reads it.

use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use crate::config::DatabaseSettings;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PgAuth {
    Peer { account: (u32, u32), user: String },
    PasswordFile { path: PathBuf, user: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MyAuth {
    SocketRoot,
    OptionsFile(PathBuf),
    /// The temporary account of a restore, with an option file of the agent
    /// that holds its password; only this file is read.
    Load {
        options: PathBuf,
        user: String,
    },
}

/// Who may own the file and where the chain of trusted directories starts.
#[derive(Debug, Clone)]
pub struct FilePolicy {
    pub owner: u32,
    pub trust_from: PathBuf,
}

impl FilePolicy {
    pub fn system() -> FilePolicy {
        FilePolicy {
            owner: 0,
            trust_from: PathBuf::from("/"),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum CredentialsError {
    #[error("the credentials file {} cannot be used: {reason}", .path.display())]
    Unsafe { path: PathBuf, reason: String },
    #[error("there is no credentials file for this server and no `postgres` account on this host")]
    NoAccount,
}

impl CredentialsError {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            CredentialsError::Unsafe { .. } => "db_credentials_unsafe",
            CredentialsError::NoAccount => "db_access_denied",
        }
    }
}

pub(crate) fn pg_auth(
    settings: &DatabaseSettings,
    port: u16,
    peer_account: Option<(u32, u32)>,
    pg_user: &str,
    policy: &FilePolicy,
) -> Result<PgAuth, CredentialsError> {
    if let Some(entry) = settings.pg(port) {
        check_file(&entry.password_file, policy)?;
        return Ok(PgAuth::PasswordFile {
            path: entry.password_file.clone(),
            user: entry.user.clone(),
        });
    }
    peer_account
        .map(|account| PgAuth::Peer {
            account,
            user: pg_user.to_string(),
        })
        .ok_or(CredentialsError::NoAccount)
}

pub(crate) fn mysql_auth(
    settings: &DatabaseSettings,
    socket: &Path,
    policy: &FilePolicy,
) -> Result<MyAuth, CredentialsError> {
    match settings.my(socket) {
        Some(entry) => {
            check_file(&entry.options_file, policy)?;
            Ok(MyAuth::OptionsFile(entry.options_file.clone()))
        }
        None => Ok(MyAuth::SocketRoot),
    }
}

/// A regular file of the owner, mode 0600 or stricter, reached through
/// directories of the owner that nobody else may write, with no symlink or
/// `..` on the way. Only the owner can swap anything between this check and
/// the client opening the file, and the owner is root, who is trusted anyway.
/// The content is not read.
pub(crate) fn check_file(path: &Path, policy: &FilePolicy) -> Result<(), CredentialsError> {
    let refuse = |reason: String| CredentialsError::Unsafe {
        path: path.to_path_buf(),
        reason,
    };
    match std::fs::canonicalize(path) {
        Ok(real) if real == path => {}
        Ok(_) => return Err(refuse("the path has a symlink or .. component".into())),
        Err(e) => return Err(refuse(format!("the path cannot be resolved: {e}"))),
    }
    let relative = path
        .strip_prefix(&policy.trust_from)
        .map_err(|_| refuse(format!("it is not under {}", policy.trust_from.display())))?;
    let mut dir = policy.trust_from.clone();
    let mut names = relative.components().peekable();
    loop {
        check_dir(&dir, policy.owner).map_err(refuse)?;
        match names.next() {
            Some(Component::Normal(name)) if names.peek().is_some() => dir.push(name),
            _ => break,
        }
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| refuse(format!("it cannot be opened: {e}")))?;
    let meta = file
        .metadata()
        .map_err(|e| refuse(format!("it cannot be inspected: {e}")))?;
    if !meta.is_file() {
        return Err(refuse("it is not a regular file".into()));
    }
    if meta.uid() != policy.owner {
        return Err(refuse(format!("it is owned by uid {}", meta.uid())));
    }
    let mode = meta.mode() & 0o7777;
    if mode & !0o600 != 0 {
        return Err(refuse(format!(
            "its mode is {mode:04o}; it must be 0600 or stricter"
        )));
    }
    Ok(())
}

fn check_dir(dir: &Path, owner: u32) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|e| format!("{} cannot be inspected: {e}", dir.display()))?;
    if !meta.is_dir() {
        Err(format!("{} is not a directory", dir.display()))
    } else if meta.uid() != owner {
        Err(format!("{} is owned by uid {}", dir.display(), meta.uid()))
    } else if meta.mode() & 0o022 != 0 {
        Err(format!("{} is writable by group or others", dir.display()))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::time::Duration;

    use super::*;
    use crate::config::AgentSettings;
    use crate::db::mysql::{MyLogin, MyTool};
    use crate::db::pg::PgLogin;
    use crate::db::process::{Spec, run_buffered};
    use crate::db::testing::{LogBuf, file, policy, script, tempdir};

    const CANARY: &str = "lodestore-canary-7f3c91";

    fn recorder(root: &Path, bin: &Path, name: &str) -> (PathBuf, PathBuf) {
        let record = root.join(format!("{name}.rec"));
        let body = format!(
            "{{ for a in \"$@\"; do echo \"arg:$a\"; done; env; }} > {}",
            record.display()
        );
        (script(bin, name, &body), record)
    }

    fn spec(program: PathBuf, args: Vec<OsString>, env: Vec<(&'static str, OsString)>) -> Spec {
        Spec {
            program,
            args,
            env,
            account: None,
        }
    }

    #[tokio::test]
    async fn canary_never_leaves_the_file() {
        let logs = LogBuf::default();
        let _guard = logs.capture();
        let (_tmp, root) = tempdir();
        let bin = root.join("bin");
        std::fs::create_dir(&bin).unwrap();
        let pgpass = file(
            &root,
            ".pgpass",
            &format!("localhost:5432:*:postgres:{CANARY}\n"),
            0o600,
        );
        let mycnf = file(
            &root,
            "my.cnf",
            &format!("[client]\npassword={CANARY}\n"),
            0o600,
        );
        let yaml = format!(
            "databases:\n  postgres:\n    - {{port: 5432, password_file: {}}}\n  mysql:\n    - {{socket: /run/m.sock, options_file: {}}}\n",
            pgpass.display(),
            mycnf.display()
        );
        let settings: AgentSettings = yaml_serde::from_str(&yaml).unwrap();
        let policy = policy(&root);

        let auth = pg_auth(&settings.databases, 5432, Some((1, 1)), "postgres", &policy).unwrap();
        assert_eq!(
            auth,
            PgAuth::PasswordFile {
                path: pgpass.clone(),
                user: "postgres".into()
            }
        );
        let login = PgLogin {
            socket_dir: root.join("sock"),
            port: 5432,
            auth,
            os_user: "postgres".into(),
        };
        let (psql, record) = recorder(&root, &bin, "psql");
        let ran = run_buffered(
            &spec(psql, login.psql_args("app").unwrap(), login.env()),
            Duration::from_secs(10),
            None,
        )
        .await
        .unwrap();
        ran.ok().unwrap();
        let seen = std::fs::read_to_string(record).unwrap();
        assert!(!seen.contains(CANARY));
        assert!(seen.contains(&format!("PGPASSFILE={}", pgpass.display())));
        assert!(seen.contains("arg:-X"));

        let auth = mysql_auth(&settings.databases, Path::new("/run/m.sock"), &policy).unwrap();
        assert_eq!(auth, MyAuth::OptionsFile(mycnf.clone()));
        let login = MyLogin {
            socket: PathBuf::from("/run/m.sock"),
            auth,
        };
        let (mysql, record) = recorder(&root, &bin, "mysql");
        run_buffered(
            &spec(mysql, login.args(MyTool::Client), Vec::new()),
            Duration::from_secs(10),
            None,
        )
        .await
        .unwrap()
        .ok()
        .unwrap();
        let seen = std::fs::read_to_string(record).unwrap();
        assert!(!seen.contains(CANARY));
        assert!(seen.contains(&format!("arg:--defaults-extra-file={}", mycnf.display())));

        assert!(matches!(
            mysql_auth(&settings.databases, Path::new("/run/other.sock"), &policy),
            Ok(MyAuth::SocketRoot)
        ));
        assert!(matches!(
            pg_auth(&settings.databases, 5433, Some((1, 2)), "postgres", &policy),
            Ok(PgAuth::Peer {
                account: (1, 2),
                ..
            })
        ));
        assert!(matches!(
            pg_auth(&settings.databases, 5433, None, "postgres", &policy),
            Err(CredentialsError::NoAccount)
        ));

        let option_files = [
            format!("[client]\npasword={CANARY}\n"),
            format!("[client]\nuser={CANARY}\n"),
            format!("[client]\nhost={CANARY}\n"),
            format!("[client]\nssl-mode={CANARY}\n"),
        ];
        let echoes = [
            format!("mysqldump: [ERROR] unknown variable 'pasword={CANARY}'."),
            format!("mysqldump: Error while setting value '{CANARY}' to 'ssl-mode'."),
            format!("mysqldump: [ERROR] mysqldump: Incorrect integer value: '{CANARY}'."),
            format!(
                "mysqldump: Got error: 1045: \"Access denied for user '{CANARY}'@'localhost' (using password: YES)\" when trying to connect"
            ),
            format!(
                "mysqldump: Got error: 2005: \"Unknown MySQL server host '{CANARY}' (-2)\" when trying to connect"
            ),
            format!(
                "ERROR 1045 (28000): Access denied for user '{CANARY}'@'localhost' (using password: YES)"
            ),
            format!("mysqldump: Couldn't execute 'SELECT {CANARY}': no such thing (1146)"),
        ];
        let mut shown = String::new();
        for (i, content) in option_files.iter().enumerate() {
            let options = file(&root, &format!("opt{i}.cnf"), content, 0o600);
            check_file(&options, &policy).unwrap();
            let login = MyLogin {
                socket: PathBuf::from("/run/m.sock"),
                auth: MyAuth::OptionsFile(options),
            };
            for (j, echo) in echoes.iter().enumerate() {
                let stderr = file(&root, &format!("err{i}-{j}.txt"), echo, 0o600);
                let dump = script(
                    &bin,
                    "mysqldump",
                    &format!("cat {} >&2\nexit 7", stderr.display()),
                );
                let spec = spec(dump, login.args(MyTool::Dump), Vec::new());
                let ran = run_buffered(&spec, Duration::from_secs(10), None)
                    .await
                    .unwrap();
                assert_eq!(ran.code, Some(7));
                let excerpt = ran.excerpt.clone();
                let error = ran.ok().err().unwrap();
                tracing::warn!(%error, %excerpt, "the client failed");
                shown.push_str(&format!("{error} {error:?} {excerpt}\n"));
                if j == 3 {
                    assert_eq!(
                        excerpt,
                        "mysqldump: error 1045: access denied: check the user and password in the credentials file"
                    );
                }
            }
        }

        let broken = file(
            &root,
            ".pgpass-broken",
            &format!("{CANARY}:{CANARY}:{CANARY}:{CANARY}:{CANARY}\nbroken-line-{CANARY}\n"),
            0o600,
        );
        let stderr = file(
            &root,
            "psql-err.txt",
            &format!(
                "psql: error: connection to server on socket \"/x/.s.PGSQL.5432\" failed: FATAL:  password authentication failed for user \"postgres\"\npassword retrieved from file \"{}\"\n",
                broken.display()
            ),
            0o600,
        );
        let psql = script(
            &bin,
            "psql",
            &format!("cat {} >&2\nexit 7", stderr.display()),
        );
        let login = PgLogin {
            socket_dir: root.join("sock"),
            port: 5432,
            auth: PgAuth::PasswordFile {
                path: broken,
                user: "postgres".into(),
            },
            os_user: "postgres".into(),
        };
        let ran = run_buffered(
            &spec(psql, login.psql_args("app").unwrap(), login.env()),
            Duration::from_secs(10),
            None,
        )
        .await
        .unwrap();
        let excerpt = ran.excerpt.clone();
        assert!(excerpt.contains("password authentication failed"));
        let error = ran.ok().err().unwrap();
        tracing::warn!(%error, %excerpt, "the client failed");
        shown.push_str(&format!("{error} {error:?} {excerpt}\n"));

        assert!(!shown.contains(CANARY), "{shown}");
        assert!(!logs.text().contains(CANARY));
        assert!(logs.text().contains("the client failed"));
    }

    fn reason(path: &Path, policy: &FilePolicy) -> String {
        match check_file(path, policy) {
            Err(CredentialsError::Unsafe { reason, .. }) => reason,
            other => panic!("{other:?}"),
        }
    }

    fn chmod(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn check_file_accepts_strict_files() {
        let (_tmp, root) = tempdir();
        let policy = policy(&root);
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        chmod(&root.join("a"), 0o755);
        chmod(&root.join("a/b"), 0o700);
        for mode in [0o600, 0o400] {
            let path = file(&root.join("a/b"), "secret", "x", mode);
            check_file(&path, &policy).unwrap();
        }
    }

    #[test]
    fn check_file_rejects_bad_files() {
        let (_tmp, root) = tempdir();
        let policy = policy(&root);

        let real = file(&root, "real", "x", 0o600);
        let link = root.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(reason(&link, &policy).contains("symlink"));

        let dir = root.join("dir");
        std::fs::create_dir(&dir).unwrap();
        chmod(&dir, 0o600);
        assert!(reason(&dir, &policy).contains("not a regular file"));

        let fifo = root.join("fifo");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        chmod(&fifo, 0o600);
        assert!(reason(&fifo, &policy).contains("not a regular file"));

        for mode in [0o644, 0o700, 0o4600, 0o2600, 0o1600, 0o660] {
            let path = file(&root, "wide", "x", mode);
            assert!(reason(&path, &policy).contains("mode"), "{mode:o}");
        }

        let stranger = FilePolicy {
            owner: policy.owner + 1,
            ..policy.clone()
        };
        assert!(reason(&real, &stranger).contains("owned by"));

        let missing = root.join("missing");
        assert!(reason(&missing, &policy).contains("cannot be resolved"));
        assert!(reason(Path::new("relative"), &policy).contains("cannot be resolved"));
        assert!(reason(Path::new("/"), &policy).contains("not under"));
    }

    #[test]
    fn check_file_rejects_writable_ancestor() {
        let (_tmp, root) = tempdir();
        let policy = policy(&root);
        let inner = root.join("a/b");
        std::fs::create_dir_all(&inner).unwrap();
        let path = file(&inner, "secret", "x", 0o600);
        check_file(&path, &policy).unwrap();

        for mode in [0o777, 0o775, 0o757, 0o1777] {
            chmod(&root.join("a"), mode);
            let reason = reason(&path, &policy);
            assert!(
                reason.contains(&root.join("a").display().to_string())
                    && reason.contains("writable by group or others"),
                "{mode:o}: {reason}"
            );
        }
        chmod(&root.join("a"), 0o755);
        chmod(&root.join("a/b"), 0o770);
        assert!(reason(&path, &policy).contains(&inner.display().to_string()));
        chmod(&root.join("a/b"), 0o700);
        check_file(&path, &policy).unwrap();

        chmod(&root, 0o770);
        assert!(reason(&path, &policy).contains("writable by group or others"));
        chmod(&root, 0o700);

        let dotdot = root.join("a/../a/b/secret");
        assert!(reason(&dotdot, &policy).contains("symlink or .. component"));
        let linked = root.join("via");
        std::os::unix::fs::symlink(root.join("a"), &linked).unwrap();
        assert!(reason(&linked.join("b/secret"), &policy).contains("symlink or .. component"));
    }
}
