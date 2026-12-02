//! Starting database clients: a clean environment, `/` as working directory,
//! its own process group, a deadline and output limits. What a client prints
//! on stderr reaches logs and errors only through `stderr_excerpt`.

use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use rustix::process::{Pid, Signal, kill_process_group};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use crate::hooks::terminate;

pub(crate) const COMMAND_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
pub(crate) const MAX_COMMAND_OUTPUT: usize = 1 << 20;
pub(crate) const MAX_COMMAND_STDERR: usize = 64 << 10;
pub(crate) const MAX_EXCERPT_BYTES: usize = 256;

const OPTION_ERROR_HIDDEN: &str = "[client option error hidden; check the credentials file]";
const CLIENT_ERROR_HIDDEN: &str = "[client error hidden; check the credentials file]";
const UNKNOWN_ERROR_TEXT: &str = "see the MySQL error reference";
const OPTION_ERROR_MARKERS: [&str; 5] = [
    "unknown variable",
    "unknown option",
    "ambiguous option",
    "unknown suffix",
    "option '",
];

pub(crate) const MYSQL_ERROR_TEXTS: &[(u32, &str)] = &[
    (1044, "access denied to the database"),
    (
        1045,
        "access denied: check the user and password in the credentials file",
    ),
    (1049, "unknown database"),
    (1064, "SQL syntax error in the dump"),
    (1146, "table does not exist"),
    (1227, "the user lacks a privilege"),
    (1449, "the definer of an object does not exist"),
    (2002, "cannot connect through the socket"),
    (2003, "cannot connect to the server"),
    (2005, "unknown server host"),
    (2013, "lost connection to the server"),
    (2026, "TLS connection error"),
    (2059, "authentication plugin cannot be loaded"),
];

#[derive(Debug, Clone)]
pub(crate) struct Spec {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub env: Vec<(&'static str, OsString)>,
    pub account: Option<(u32, u32)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExcerptPolicy {
    Scrubbed,
    ErrorCodesOnly,
}

impl Spec {
    /// A client that reads an option file may print what it read next to an
    /// error; the caller neither chooses the policy nor can weaken it.
    pub(crate) fn excerpt_policy(&self) -> ExcerptPolicy {
        let reads_option_file = self
            .args
            .iter()
            .any(|a| a.as_encoded_bytes().starts_with(b"--defaults-extra-file="));
        if reads_option_file {
            ExcerptPolicy::ErrorCodesOnly
        } else {
            ExcerptPolicy::Scrubbed
        }
    }

    pub(crate) fn tool(&self) -> String {
        self.program
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned())
    }

    pub(crate) fn excerpt(&self, stderr: &[u8]) -> String {
        stderr_excerpt(stderr, self.excerpt_policy(), &self.tool())
    }

    fn command(&self) -> std::process::Command {
        use std::os::unix::process::CommandExt;
        let mut cmd = std::process::Command::new(&self.program);
        cmd.args(&self.args)
            .env_clear()
            .env("PATH", COMMAND_PATH)
            .env("LC_ALL", "C")
            .envs(self.env.iter().map(|(k, v)| (*k, v)))
            .current_dir("/")
            .process_group(0);
        if let Some((uid, gid)) = self.account {
            cmd.uid(uid).gid(gid);
        }
        cmd
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum RunError {
    #[error("cannot be started: {0}")]
    Spawn(io::Error),
    #[error("{0}")]
    Io(io::Error),
    #[error("timed out")]
    Timeout,
    #[error("wrote more than the output limit")]
    TooLarge,
    #[error("{}", exited_text(.code, .stderr))]
    Exited { code: Option<i32>, stderr: String },
    #[error("cancelled")]
    Cancelled,
    #[error("ran past its deadline")]
    Deadline,
}

fn exited_text(code: &Option<i32>, stderr: &str) -> String {
    let head = match code {
        Some(code) => format!("exited with code {code}"),
        None => "was killed by a signal".to_string(),
    };
    if stderr.is_empty() {
        head
    } else {
        format!("{head}: {stderr}")
    }
}

/// The raw `stderr` is for classification only (a login the server refused);
/// anything shown or logged is `excerpt`.
pub(crate) struct Ran {
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub excerpt: String,
}

impl Ran {
    pub(crate) fn ok(self) -> Result<Ran, RunError> {
        if self.code == Some(0) {
            Ok(self)
        } else {
            Err(RunError::Exited {
                code: self.code,
                stderr: self.excerpt,
            })
        }
    }
}

/// Kills the whole process group if the run is dropped before its child was
/// reaped, so a client and anything it started never outlive the agent's
/// interest in them.
struct KillGroupOnDrop(Option<Pid>);

impl Drop for KillGroupOnDrop {
    fn drop(&mut self) {
        if let Some(pgid) = self.0 {
            let _ = kill_process_group(pgid, Signal::KILL);
        }
    }
}

pub(crate) async fn run_buffered(
    spec: &Spec,
    timeout: Duration,
    stdin: Option<&[u8]>,
) -> Result<Ran, RunError> {
    let mut cmd = Command::from(spec.command());
    cmd.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .kill_on_drop(true);
    let mut child = cmd.spawn().map_err(RunError::Spawn)?;
    let mut guard = KillGroupOnDrop(
        child
            .id()
            .and_then(|id| i32::try_from(id).ok())
            .and_then(Pid::from_raw),
    );
    let (stdout, stderr, pipe) = (child.stdout.take(), child.stderr.take(), child.stdin.take());
    let done = tokio::time::timeout(timeout, async {
        tokio::try_join!(
            read_limited(stdout, MAX_COMMAND_OUTPUT),
            read_limited(stderr, MAX_COMMAND_STDERR),
            async { child.wait().await.map_err(RunError::Io) },
            async {
                let (Some(mut pipe), Some(data)) = (pipe, stdin) else {
                    return Ok(());
                };
                match pipe.write_all(data).await {
                    Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(RunError::Io(e)),
                    _ => Ok(()),
                }
            },
        )
    })
    .await;
    let result = match done {
        Ok(Ok((stdout, stderr, status, ()))) => Ok(Ran {
            code: status.code(),
            excerpt: spec.excerpt(&stderr),
            stdout,
            stderr,
        }),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(RunError::Timeout),
    };
    if result.is_err() {
        match guard.0 {
            Some(pgid) => terminate(&mut child, pgid).await,
            None => {
                let _ = child.kill().await;
            }
        }
    }
    guard.0 = None;
    result
}

/// Reads at most `limit` bytes; more is an error and ends the run at once.
async fn read_limited(
    stream: Option<impl AsyncRead + Unpin>,
    limit: usize,
) -> Result<Vec<u8>, RunError> {
    let mut bytes = Vec::new();
    if let Some(stream) = stream {
        stream
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .await
            .map_err(RunError::Io)?;
    }
    if bytes.len() > limit {
        return Err(RunError::TooLarge);
    }
    Ok(bytes)
}

/// The one place where client stderr becomes text for a log or an error. The
/// last lines, at most `MAX_EXCERPT_BYTES`, escaped. `Scrubbed` hides what
/// option parsing echoes and every `name=value`; `ErrorCodesOnly` prints
/// nothing but error codes, SQLSTATEs, line numbers and fixed text, because
/// a client that read an option file may echo any value of it.
pub(crate) fn stderr_excerpt(stderr: &[u8], policy: ExcerptPolicy, tool: &str) -> String {
    let text = String::from_utf8_lossy(stderr);
    let mut lines: Vec<String> = Vec::new();
    let mut hidden_seen = false;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        match policy {
            ExcerptPolicy::Scrubbed => lines.push(scrub_line(line)),
            ExcerptPolicy::ErrorCodesOnly => match code_line(line, tool) {
                Some(line) => lines.push(line),
                None if !hidden_seen => {
                    hidden_seen = true;
                    lines.push(CLIENT_ERROR_HIDDEN.to_string());
                }
                None => {}
            },
        }
    }
    let mut start = lines.len();
    let mut total = 0;
    while start > 0 {
        let add = lines[start - 1].len() + usize::from(total > 0);
        if total > 0 && total + add > MAX_EXCERPT_BYTES {
            break;
        }
        total += add;
        start -= 1;
    }
    let mut joined = lines[start..].join("\n");
    if joined.len() > MAX_EXCERPT_BYTES {
        let mut cut = joined.len() - MAX_EXCERPT_BYTES;
        while !joined.is_char_boundary(cut) {
            cut += 1;
        }
        joined.drain(..cut);
    }
    joined.escape_debug().to_string()
}

fn scrub_line(line: &str) -> String {
    let lower = line.to_lowercase();
    if OPTION_ERROR_MARKERS.iter().any(|m| lower.contains(m)) {
        return OPTION_ERROR_HIDDEN.to_string();
    }
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        out.push(c);
        if c != '=' {
            continue;
        }
        out.push_str("[hidden]");
        match chars.peek() {
            Some(&quote) if quote == '\'' || quote == '"' => {
                chars.next();
                for next in chars.by_ref() {
                    if next == quote {
                        break;
                    }
                }
            }
            _ => {
                while chars
                    .next_if(|n| !n.is_whitespace() && *n != '\'' && *n != '"')
                    .is_some()
                {}
            }
        }
    }
    out
}

fn take_digits(text: &str, max: usize) -> Option<(&str, &str)> {
    let n = text.bytes().take_while(u8::is_ascii_digit).count();
    (1..=max).contains(&n).then(|| text.split_at(n))
}

fn error_text(code: u32) -> &'static str {
    MYSQL_ERROR_TEXTS
        .iter()
        .find(|(known, _)| *known == code)
        .map_or(UNKNOWN_ERROR_TEXT, |(_, text)| text)
}

/// A line of a fixed shape that a MySQL or MariaDB client prints, reduced to
/// its numbers and the fixed text of the error code.
fn code_line(line: &str, tool: &str) -> Option<String> {
    if let Some(rest) = line.strip_prefix("ERROR ") {
        let (code, rest) = take_digits(rest, 5)?;
        let rest = rest.strip_prefix(" (")?;
        let state = rest.as_bytes().get(..6)?;
        let valid = state[..5]
            .iter()
            .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
            && state[5] == b')';
        if !valid {
            return None;
        }
        let (state, rest) = rest.split_at(5);
        let at = rest
            .strip_prefix(") at line ")
            .and_then(|r| take_digits(r, 10))
            .map_or_else(String::new, |(n, _)| format!(" at line {n}"));
        let code: u32 = code.parse().ok()?;
        return Some(format!(
            "{tool}: error {code} ({state}){at}: {}",
            error_text(code)
        ));
    }
    let rest = line.strip_prefix(tool)?;
    if let Some(rest) = rest.strip_prefix(": Got error: ") {
        let (code, rest) = take_digits(rest, 5)?;
        rest.starts_with(':').then_some(())?;
        let code: u32 = code.parse().ok()?;
        return Some(format!("{tool}: error {code}: {}", error_text(code)));
    }
    rest.strip_prefix(": Couldn't execute ")?;
    let inner = line.strip_suffix(')')?;
    let (_, digits) = inner.rsplit_once('(')?;
    let (code, tail) = take_digits(digits, 5)?;
    tail.is_empty().then_some(())?;
    let code: u32 = code.parse().ok()?;
    Some(format!("{tool}: error {code}: {}", error_text(code)))
}
