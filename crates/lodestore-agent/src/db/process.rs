//! Starting database clients: a clean environment, `/` as working directory,
//! its own process group, a deadline and output limits. What a client prints
//! on stderr reaches logs and errors only through `stderr_excerpt`.

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rustix::io::Errno;
use rustix::process::{Pid, Signal, kill_process_group, test_kill_process_group};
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
        let reads_option_file = self.args.iter().any(|a| {
            let a = a.as_encoded_bytes();
            a.starts_with(b"--defaults-extra-file=") || a.starts_with(b"--defaults-file=")
        });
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

const KILL_GRACE: Duration = Duration::from_secs(5);
const WATCH_INTERVAL: Duration = Duration::from_millis(50);
const REASON_CANCELLED: u8 = 1;
const REASON_DEADLINE: u8 = 2;

/// Why a streaming client did not end well, kept so every later call of the
/// stream reports the same.
#[derive(Debug, Clone)]
enum Fail {
    Cancelled,
    Deadline,
    Exited { code: Option<i32>, stderr: String },
    Wait(String),
}

impl From<&Fail> for RunError {
    fn from(fail: &Fail) -> RunError {
        match fail {
            Fail::Cancelled => RunError::Cancelled,
            Fail::Deadline => RunError::Deadline,
            Fail::Exited { code, stderr } => RunError::Exited {
                code: *code,
                stderr: stderr.clone(),
            },
            Fail::Wait(text) => RunError::Io(io::Error::other(text.clone())),
        }
    }
}

#[derive(Default)]
struct Watch {
    stop: AtomicBool,
    reason: AtomicU8,
}

/// A client with its process group, a thread keeping the tail of its stderr
/// and a thread that ends the group on cancel or deadline. The reading or
/// writing side of the pipe blocks, so something else has to do the killing.
struct Running {
    child: Child,
    pgid: Option<Pid>,
    stderr: Arc<Mutex<Vec<u8>>>,
    stderr_thread: Option<JoinHandle<()>>,
    watch: Arc<Watch>,
    policy: ExcerptPolicy,
    tool: String,
    outcome: Option<Result<(), Fail>>,
}

impl Running {
    fn start(
        spec: &Spec,
        cancel: Arc<AtomicBool>,
        deadline: Option<Instant>,
        stdin: Stdio,
        stdout: Stdio,
    ) -> Result<Running, RunError> {
        let mut cmd = spec.command();
        cmd.stdin(stdin).stdout(stdout).stderr(Stdio::piped());
        let mut child = cmd.spawn().map_err(RunError::Spawn)?;
        let pgid = i32::try_from(child.id()).ok().and_then(Pid::from_raw);
        let stderr_pipe = child.stderr.take();
        let mut running = Running {
            child,
            pgid,
            stderr: Arc::default(),
            stderr_thread: None,
            watch: Arc::default(),
            policy: spec.excerpt_policy(),
            tool: spec.tool(),
            outcome: None,
        };
        let tail = Arc::clone(&running.stderr);
        running.stderr_thread = Some(
            std::thread::Builder::new()
                .name("db-client-stderr".into())
                .spawn(move || keep_tail(stderr_pipe, &tail))
                .map_err(RunError::Io)?,
        );
        if let Some(pgid) = pgid {
            let watch = Arc::clone(&running.watch);
            std::thread::Builder::new()
                .name("db-client-watch".into())
                .spawn(move || watch_group(&watch, &cancel, deadline, pgid))
                .map_err(RunError::Io)?;
        }
        Ok(running)
    }

    fn excerpt(&self) -> String {
        let tail = self.stderr.lock().unwrap_or_else(PoisonError::into_inner);
        stderr_excerpt(&tail, self.policy, &self.tool)
    }

    /// Waits for the process once its pipe is at the end; `Ok` only for exit
    /// code 0 with neither cancel nor deadline.
    fn finish(&mut self) -> Result<(), Fail> {
        if let Some(done) = &self.outcome {
            return done.clone();
        }
        let status = self.child.wait();
        if let Some(pgid) = self.pgid.take() {
            let _ = kill_process_group(pgid, Signal::KILL);
        }
        self.watch.stop.store(true, Ordering::Release);
        if let Some(thread) = self.stderr_thread.take() {
            let _ = thread.join();
        }
        let done = match (self.watch.reason.load(Ordering::Acquire), status) {
            (REASON_CANCELLED, _) => Err(Fail::Cancelled),
            (REASON_DEADLINE, _) => Err(Fail::Deadline),
            (_, Err(e)) => Err(Fail::Wait(e.to_string())),
            (_, Ok(status)) if status.success() => Ok(()),
            (_, Ok(status)) => Err(Fail::Exited {
                code: status.code(),
                stderr: self.excerpt(),
            }),
        };
        self.outcome = Some(done.clone());
        done
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.watch.stop.store(true, Ordering::Release);
        if let Some(pgid) = self.pgid.take() {
            let _ = kill_process_group(pgid, Signal::KILL);
            let _ = self.child.wait();
        }
    }
}

fn keep_tail(pipe: Option<ChildStderr>, tail: &Mutex<Vec<u8>>) {
    let Some(mut pipe) = pipe else { return };
    let mut chunk = [0u8; 4096];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => return,
            Ok(n) => {
                let mut tail = tail.lock().unwrap_or_else(PoisonError::into_inner);
                tail.extend_from_slice(&chunk[..n]);
                if tail.len() > MAX_COMMAND_STDERR {
                    let over = tail.len() - MAX_COMMAND_STDERR;
                    tail.drain(..over);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

fn watch_group(watch: &Watch, cancel: &AtomicBool, deadline: Option<Instant>, pgid: Pid) {
    loop {
        if watch.stop.load(Ordering::Acquire) {
            return;
        }
        let reason = if cancel.load(Ordering::Acquire) {
            REASON_CANCELLED
        } else if deadline.is_some_and(|d| Instant::now() >= d) {
            REASON_DEADLINE
        } else {
            0
        };
        if reason != 0 {
            watch.reason.store(reason, Ordering::Release);
            end_group(watch, pgid);
            return;
        }
        std::thread::sleep(WATCH_INTERVAL);
    }
}

fn end_group(watch: &Watch, pgid: Pid) {
    let _ = kill_process_group(pgid, Signal::TERM);
    let until = Instant::now() + KILL_GRACE;
    while Instant::now() < until {
        if watch.stop.load(Ordering::Acquire)
            || matches!(test_kill_process_group(pgid), Err(Errno::SRCH))
        {
            return;
        }
        std::thread::sleep(WATCH_INTERVAL);
    }
    let _ = kill_process_group(pgid, Signal::KILL);
}

/// The stdout of a client as a blocking reader. The end of the stream is
/// reported only when the client exited with code 0 and was neither
/// cancelled nor late, so a cut dump is never mistaken for a whole one.
pub(crate) struct ChildReader {
    run: Running,
    stdout: Option<ChildStdout>,
}

impl ChildReader {
    pub(crate) fn spawn(
        spec: &Spec,
        cancel: Arc<AtomicBool>,
        deadline: Option<Instant>,
    ) -> Result<ChildReader, RunError> {
        let mut run = Running::start(spec, cancel, deadline, Stdio::null(), Stdio::piped())?;
        let stdout = run.child.stdout.take();
        Ok(ChildReader { run, stdout })
    }

    #[allow(dead_code)]
    pub(crate) fn stderr_excerpt(&self) -> String {
        self.run.excerpt()
    }
}

impl Read for ChildReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.run.outcome.is_none()
            && let Some(stdout) = self.stdout.as_mut()
        {
            let n = stdout.read(buf)?;
            if n > 0 || buf.is_empty() {
                return Ok(n);
            }
        }
        self.run
            .finish()
            .map(|()| 0)
            .map_err(|fail| io::Error::other(RunError::from(&fail)))
    }
}

/// The stdin of a client as a blocking writer; `finish` closes it and reports
/// how the client ended.
pub(crate) struct ChildWriter {
    run: Running,
    stdin: Option<ChildStdin>,
}

impl ChildWriter {
    pub(crate) fn spawn(
        spec: &Spec,
        cancel: Arc<AtomicBool>,
        deadline: Option<Instant>,
    ) -> Result<ChildWriter, RunError> {
        let mut run = Running::start(spec, cancel, deadline, Stdio::piped(), Stdio::null())?;
        let stdin = run.child.stdin.take();
        Ok(ChildWriter { run, stdin })
    }

    #[allow(dead_code)]
    pub(crate) fn stderr_excerpt(&self) -> String {
        self.run.excerpt()
    }

    pub(crate) fn finish(mut self) -> Result<(), RunError> {
        drop(self.stdin.take());
        self.run.finish().map_err(|fail| RunError::from(&fail))
    }
}

impl Write for ChildWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self.stdin.as_mut() {
            Some(stdin) => stdin.write(buf),
            None => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.stdin.as_mut() {
            Some(stdin) => stdin.flush(),
            None => Ok(()),
        }
    }
}

/// One client run in pieces: a piece of the script goes to its stdin, and the
/// run waits for the line the piece ends with before the next piece goes.
/// Nothing here listens to a job's cancel or deadline; every wait has a
/// timeout of its own, and a session that is dropped is killed with its group.
pub(crate) struct Session {
    child: tokio::process::Child,
    stdin: Option<tokio::process::ChildStdin>,
    stdout: tokio::io::BufReader<tokio::process::ChildStdout>,
    stderr: Option<tokio::task::JoinHandle<Vec<u8>>>,
    policy: ExcerptPolicy,
    tool: String,
    guard: KillGroupOnDrop,
}

const MAX_SESSION_LINE: usize = 64 << 10;

impl Session {
    pub(crate) fn start(spec: &Spec) -> Result<Session, RunError> {
        let mut cmd = Command::from(spec.command());
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd.spawn().map_err(RunError::Spawn)?;
        let guard = KillGroupOnDrop(
            child
                .id()
                .and_then(|id| i32::try_from(id).ok())
                .and_then(Pid::from_raw),
        );
        let (stdin, stdout, stderr) = (
            child.stdin.take(),
            child.stdout.take().ok_or_else(|| {
                RunError::Io(io::Error::other("the client has no standard output"))
            })?,
            child.stderr.take(),
        );
        Ok(Session {
            child,
            stdin,
            stdout: tokio::io::BufReader::new(stdout),
            stderr: stderr.map(|pipe| tokio::spawn(keep_stderr_tail(pipe))),
            policy: spec.excerpt_policy(),
            tool: spec.tool(),
            guard,
        })
    }

    /// Sends `script` and returns the lines the client printed before the
    /// line `marker`. A client that ends first is reported by how it ended.
    pub(crate) async fn step(
        &mut self,
        script: &[u8],
        marker: &str,
        timeout: Duration,
    ) -> Result<Vec<String>, RunError> {
        let sent = tokio::time::timeout(timeout, self.send_and_read(script, marker)).await;
        match sent {
            Ok(Ok(Some(lines))) => Ok(lines),
            Ok(Ok(None)) => Err(self.ended().await),
            Ok(Err(error)) => {
                self.kill().await;
                Err(error)
            }
            Err(_) => {
                self.kill().await;
                Err(RunError::Timeout)
            }
        }
    }

    /// `None`: the client ended before it printed the marker.
    async fn send_and_read(
        &mut self,
        script: &[u8],
        marker: &str,
    ) -> Result<Option<Vec<String>>, RunError> {
        if let Some(stdin) = self.stdin.as_mut() {
            match stdin.write_all(script).await {
                Ok(()) => stdin.flush().await.map_err(RunError::Io)?,
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Ok(None),
                Err(e) => return Err(RunError::Io(e)),
            }
        }
        let mut lines = Vec::new();
        let mut line = Vec::new();
        loop {
            line.clear();
            let n = tokio::io::AsyncBufReadExt::read_until(&mut self.stdout, b'\n', &mut line)
                .await
                .map_err(RunError::Io)?;
            if n == 0 {
                return Ok(None);
            }
            if line.len() > MAX_SESSION_LINE || lines.len() > 1024 {
                return Err(RunError::TooLarge);
            }
            let text = String::from_utf8_lossy(&line);
            let text = text.trim_end_matches(['\n', '\r']);
            if text == marker {
                return Ok(Some(lines));
            }
            lines.push(text.to_string());
        }
    }

    async fn ended(&mut self) -> RunError {
        drop(self.stdin.take());
        let status = self.child.wait().await;
        self.guard.0 = None;
        let stderr = match self.stderr.take() {
            Some(task) => task.await.unwrap_or_default(),
            None => Vec::new(),
        };
        match status {
            Ok(status) => RunError::Exited {
                code: status.code(),
                stderr: stderr_excerpt(&stderr, self.policy, &self.tool),
            },
            Err(e) => RunError::Io(e),
        }
    }

    /// Closes the script and waits for the client to end with code 0.
    pub(crate) async fn finish(mut self, timeout: Duration) -> Result<(), RunError> {
        drop(self.stdin.take());
        match tokio::time::timeout(timeout, self.child.wait()).await {
            Ok(Ok(status)) if status.success() => {
                self.guard.0 = None;
                Ok(())
            }
            Ok(_) => Err(self.ended().await),
            Err(_) => {
                self.kill().await;
                Err(RunError::Timeout)
            }
        }
    }

    /// Ends the client and everything it started, as a killed agent would.
    pub(crate) async fn kill(&mut self) {
        if let Some(pgid) = self.guard.0.take() {
            let _ = kill_process_group(pgid, Signal::KILL);
        }
        let _ = self.child.wait().await;
    }
}

async fn keep_stderr_tail(mut pipe: tokio::process::ChildStderr) -> Vec<u8> {
    let mut tail = Vec::new();
    let mut chunk = [0u8; 4096];
    while let Ok(n) = pipe.read(&mut chunk).await {
        if n == 0 {
            break;
        }
        tail.extend_from_slice(&chunk[..n]);
        if tail.len() > MAX_COMMAND_STDERR {
            let over = tail.len() - MAX_COMMAND_STDERR;
            tail.drain(..over);
        }
    }
    tail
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

#[cfg(test)]
mod tests {
    use std::path::Path;

    use proptest::prelude::*;

    use super::*;
    use crate::db::testing::{script, tempdir};

    const SECRET: &str = "секрет";

    fn spec(program: PathBuf, args: &[&str]) -> Spec {
        Spec {
            program,
            args: args.iter().map(OsString::from).collect(),
            env: Vec::new(),
            account: None,
        }
    }

    fn reader(
        root: &Path,
        body: &str,
        deadline: Option<Duration>,
    ) -> (ChildReader, Arc<AtomicBool>) {
        let program = script(root, "client", body);
        let cancel = Arc::new(AtomicBool::new(false));
        let reader = ChildReader::spawn(
            &spec(program, &[]),
            Arc::clone(&cancel),
            deadline.map(|d| Instant::now() + d),
        )
        .unwrap();
        (reader, cancel)
    }

    fn run_error(error: &io::Error) -> &RunError {
        error.get_ref().unwrap().downcast_ref::<RunError>().unwrap()
    }

    fn group_gone(pgid: Pid) -> bool {
        for _ in 0..100 {
            if matches!(test_kill_process_group(pgid), Err(Errno::SRCH)) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    #[test]
    fn reader_gives_the_whole_stream_on_success() {
        let (_tmp, root) = tempdir();
        let (mut reader, _) = reader(&root, "printf abc; exit 0", None);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"abc");
        assert_eq!(reader.read(&mut [0u8; 4]).unwrap(), 0);
    }

    #[test]
    fn reader_fails_on_nonzero_exit() {
        let (_tmp, root) = tempdir();
        let (mut reader, _) = reader(&root, "printf abc; echo oops >&2; exit 3", None);
        let mut out = Vec::new();
        let error = reader.read_to_end(&mut out).unwrap_err();
        assert_eq!(out, b"abc");
        let RunError::Exited { code, stderr } = run_error(&error) else {
            panic!("{error}");
        };
        assert_eq!(*code, Some(3));
        assert!(stderr.contains("oops") && stderr.len() <= MAX_EXCERPT_BYTES);
        assert!(reader.read(&mut [0u8; 4]).is_err());
        assert!(reader.stderr_excerpt().contains("oops"));
    }

    #[test]
    fn reader_fails_when_the_client_is_killed() {
        let (_tmp, root) = tempdir();
        let (mut reader, _) = reader(&root, "printf abc; kill -9 $$", None);
        let error = reader.read_to_end(&mut Vec::new()).unwrap_err();
        assert!(matches!(
            run_error(&error),
            RunError::Exited { code: None, .. }
        ));
    }

    #[test]
    fn reader_stops_the_group_on_cancel() {
        let (_tmp, root) = tempdir();
        let (mut reader, cancel) = reader(&root, "sleep 30", None);
        let pgid = reader.run.pgid.unwrap();
        let started = Instant::now();
        let raise = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            cancel.store(true, Ordering::Release);
        });
        let error = reader.read_to_end(&mut Vec::new()).unwrap_err();
        raise.join().unwrap();
        assert!(matches!(run_error(&error), RunError::Cancelled));
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(group_gone(pgid));
    }

    #[test]
    fn reader_stops_the_group_at_the_deadline() {
        let (_tmp, root) = tempdir();
        let (mut reader, _) = reader(&root, "sleep 30", Some(Duration::from_millis(300)));
        let pgid = reader.run.pgid.unwrap();
        let error = reader.read_to_end(&mut Vec::new()).unwrap_err();
        assert!(matches!(run_error(&error), RunError::Deadline));
        assert!(group_gone(pgid));
    }

    #[test]
    fn reader_keeps_a_bounded_stderr_and_does_not_block() {
        let (_tmp, root) = tempdir();
        let (mut reader, _) = reader(
            &root,
            "head -c 300000 /dev/zero | tr '\\0' x >&2; printf ok",
            None,
        );
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"ok");
        let kept = reader.run.stderr.lock().unwrap().len();
        assert!(kept <= MAX_COMMAND_STDERR && kept > 0);
        assert!(reader.stderr_excerpt().len() <= MAX_EXCERPT_BYTES);
    }

    #[test]
    fn dropping_the_reader_kills_the_group() {
        let (_tmp, root) = tempdir();
        let (reader, _) = reader(&root, "sleep 30", None);
        let pgid = reader.run.pgid.unwrap();
        drop(reader);
        assert!(group_gone(pgid));
    }

    #[test]
    fn writer_hands_everything_to_the_client() {
        let (_tmp, root) = tempdir();
        let target = root.join("out");
        let program = script(&root, "client", &format!("cat > {}", target.display()));
        let mut writer = ChildWriter::spawn(&spec(program, &[]), Arc::default(), None).unwrap();
        writer.write_all(b"hello dump").unwrap();
        writer.finish().unwrap();
        assert_eq!(std::fs::read(target).unwrap(), b"hello dump");
    }

    #[test]
    fn writer_reports_a_client_that_gave_up() {
        let (_tmp, root) = tempdir();
        let program = script(&root, "client", "echo broken >&2; exit 1");
        let mut writer = ChildWriter::spawn(&spec(program, &[]), Arc::default(), None).unwrap();
        let written = writer.write_all(&vec![0u8; 4 << 20]);
        let finished = writer.finish();
        assert!(written.is_err() || finished.is_err());
        assert!(matches!(
            finished,
            Err(RunError::Exited { code: Some(1), ref stderr }) if stderr.contains("broken")
        ));
    }

    #[test]
    fn spec_with_options_file_never_quotes_stderr() {
        let (_tmp, root) = tempdir();
        let program = script(
            &root,
            "mysqldump",
            "echo 'pasword=abc is not known' >&2; exit 2",
        );
        let plain = spec(program.clone(), &["--no-defaults"]);
        let with_file = spec(program.clone(), &["--defaults-extra-file=/x"]);
        assert_eq!(plain.excerpt_policy(), ExcerptPolicy::Scrubbed);
        assert_eq!(with_file.excerpt_policy(), ExcerptPolicy::ErrorCodesOnly);
        let only_file = spec(program, &["--defaults-file=/x"]);
        assert_eq!(only_file.excerpt_policy(), ExcerptPolicy::ErrorCodesOnly);

        let ran = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let plain = run_buffered(&plain, Duration::from_secs(10), None).await;
                let with_file = run_buffered(&with_file, Duration::from_secs(10), None).await;
                (plain.ok().unwrap(), with_file.ok().unwrap())
            });
        assert_eq!(ran.0.excerpt, "pasword=[hidden] is not known");
        assert_eq!(ran.1.excerpt, CLIENT_ERROR_HIDDEN);

        let reader = ChildReader::spawn(
            &spec(
                script(&root, "mysql", "echo 'host=abc' >&2"),
                &["--defaults-extra-file=/x"],
            ),
            Arc::default(),
            None,
        )
        .unwrap();
        let mut reader = reader;
        reader.read_to_end(&mut Vec::new()).unwrap();
        assert_eq!(reader.stderr_excerpt(), CLIENT_ERROR_HIDDEN);
    }

    #[test]
    fn the_fixed_texts_of_the_known_codes() {
        let line = "ERROR 1045 (28000) at line 7: Access denied for user 'x'@'h'";
        assert_eq!(
            stderr_excerpt(line.as_bytes(), ExcerptPolicy::ErrorCodesOnly, "mysql"),
            "mysql: error 1045 (28000) at line 7: access denied: check the user and password in the credentials file"
        );
        let line = "mysqldump: Couldn't execute 'SHOW x': gone (4999)";
        assert_eq!(
            stderr_excerpt(line.as_bytes(), ExcerptPolicy::ErrorCodesOnly, "mysqldump"),
            "mysqldump: error 4999: see the MySQL error reference"
        );
    }

    fn allowed_line(line: &str) -> bool {
        if line == CLIENT_ERROR_HIDDEN {
            return true;
        }
        let Some(rest) = line.strip_prefix("mysqldump: error ") else {
            return false;
        };
        let Some((head, text)) = rest.split_once(": ") else {
            return false;
        };
        let known = MYSQL_ERROR_TEXTS.iter().any(|(_, t)| *t == text) || text == UNKNOWN_ERROR_TEXT;
        let (digits, tail) = take_digits(head, 5).unwrap_or(("", "!"));
        let tail = match tail.strip_prefix(" (") {
            Some(t) => match t.get(5..) {
                Some(after)
                    if t.as_bytes()[..5]
                        .iter()
                        .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase()) =>
                {
                    after.strip_prefix(')').unwrap_or("!")
                }
                _ => "!",
            },
            None => tail,
        };
        let tail = match tail.strip_prefix(" at line ") {
            Some(n) => take_digits(n, 10).map_or("!", |(_, rest)| rest),
            None => tail,
        };
        known && !digits.is_empty() && tail.is_empty()
    }

    fn stderr_lines() -> impl Strategy<Value = Vec<String>> {
        let secret = "[a-z ]{0,5}секрет[a-z ]{0,5}";
        let line = prop_oneof![
            any::<String>(),
            secret.prop_map(|s| format!("{s}=value")),
            (0u32..100_000, secret).prop_map(|(c, s)| format!(
                "ERROR {c} (28000): Access denied for user '{s}'@'localhost'"
            )),
            (0u32..100_000, 0u32..1_000_000, secret)
                .prop_map(|(c, n, s)| format!("ERROR {c} (HY000) at line {n}: {s}")),
            (0u32..100_000, secret)
                .prop_map(|(c, s)| format!("mysqldump: Got error: {c}: \"{s}\" when trying")),
            (0u32..100_000, secret)
                .prop_map(|(c, s)| format!("mysqldump: Couldn't execute '{s}': {s} ({c})")),
        ];
        prop::collection::vec(line, 0..12)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn excerpt_error_codes_only_grammar(lines in stderr_lines()) {
            let stderr = lines.join("\n");
            let out = stderr_excerpt(stderr.as_bytes(), ExcerptPolicy::ErrorCodesOnly, "mysqldump");
            prop_assert!(!out.contains(SECRET));
            prop_assert!(out.len() <= 2 * MAX_EXCERPT_BYTES);
            for line in out.split("\\n").filter(|l| !l.is_empty()) {
                prop_assert!(allowed_line(line), "{line}");
            }
        }

        #[test]
        fn excerpt_scrubbed_hides_secrets(
            before in "[a-zA-Z0-9 :.]{0,20}",
            after in "[a-zA-Z0-9 :.]{0,20}",
            form in 0usize..3,
        ) {
            let line = match form {
                0 => format!("{before}x={SECRET}{after}"),
                1 => format!("{before}'x={SECRET}'{after}"),
                _ => format!("{before}unknown variable '{SECRET}'{after}"),
            };
            let out = stderr_excerpt(line.as_bytes(), ExcerptPolicy::Scrubbed, "psql");
            prop_assert!(!out.contains(SECRET), "{out}");
        }

        #[test]
        fn excerpt_scrubbed_keeps_plain_lines(line in "[a-zA-Z0-9 :.,()/_-]{1,60}") {
            let lower = line.to_lowercase();
            prop_assume!(!line.trim().is_empty());
            prop_assume!(!OPTION_ERROR_MARKERS.iter().any(|m| lower.contains(m)));
            prop_assert_eq!(stderr_excerpt(line.as_bytes(), ExcerptPolicy::Scrubbed, "psql"), line);
        }
    }

    #[tokio::test]
    async fn a_session_waits_for_each_marker_and_ends_with_the_client() {
        let (_tmp, root) = tempdir();
        let program = script(&root, "client", "while read l; do echo \"$l\"; done");
        let mut session = Session::start(&spec(program, &[])).unwrap();
        let lines = session
            .step(b"one\ntwo\nmark-1\n", "mark-1", Duration::from_secs(10))
            .await
            .unwrap();
        assert_eq!(lines, ["one", "two"]);
        let lines = session
            .step(b"three\nmark-2\n", "mark-2", Duration::from_secs(10))
            .await
            .unwrap();
        assert_eq!(lines, ["three"]);
        session.finish(Duration::from_secs(10)).await.unwrap();
    }

    #[tokio::test]
    async fn a_session_reports_a_client_that_ends_early_and_one_that_hangs() {
        let (_tmp, root) = tempdir();
        let program = script(
            &root,
            "quits",
            "echo 'ERROR 1192 (HY000) at line 1: x' >&2\nexit 3",
        );
        let mut session = Session::start(&spec(program, &[])).unwrap();
        let error = session
            .step(b"x\n", "never", Duration::from_secs(10))
            .await
            .unwrap_err();
        assert!(
            matches!(&error, RunError::Exited { code: Some(3), stderr } if stderr.contains("1192")),
            "{error:?}"
        );
        let program = script(&root, "hangs", "sleep 30");
        let mut session = Session::start(&spec(program, &[])).unwrap();
        let error = session
            .step(b"x\n", "never", Duration::from_millis(200))
            .await
            .unwrap_err();
        assert!(matches!(error, RunError::Timeout), "{error:?}");
    }
}
