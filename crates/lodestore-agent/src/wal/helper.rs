//! `lodestore-agent wal-archive %p %f`: the `archive_command` of a PostgreSQL
//! cluster. It runs as the `postgres` account, opens only the file it is given
//! and the agent's `wal.sock`, and reads no configuration and no key. It exits
//! 0 only when the agent says the file is safe in its spool, and never with a
//! code PostgreSQL treats as fatal.

use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use super::{OP_WAL_ARCHIVE, WAL_PROTOCOL, WalHeader};

const DEADLINE: Duration = Duration::from_secs(60);
const CHUNK: usize = 256 << 10;

fn fail(what: &str) -> std::io::Error {
    std::io::Error::other(what.to_string())
}

fn left(deadline: Instant) -> std::io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(fail("the agent did not answer in time"))
    } else {
        Ok(left)
    }
}

fn send(socket: &Path, path: &OsStr, name: &OsStr, deadline: Instant) -> std::io::Result<()> {
    let name =
        std::str::from_utf8(name.as_bytes()).map_err(|_| fail("the file name is not text"))?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(fail("not a regular file"));
    }
    let size = meta.len();
    let mtime_ms = meta
        .mtime()
        .saturating_mul(1000)
        .saturating_add(meta.mtime_nsec() / 1_000_000);

    let mut stream = UnixStream::connect(socket)?;
    let header = WalHeader {
        v: WAL_PROTOCOL,
        op: OP_WAL_ARCHIVE.to_string(),
        name: name.to_string(),
        size,
        mtime_ms,
    };
    let mut line = serde_json::to_vec(&header).map_err(std::io::Error::other)?;
    line.push(b'\n');
    // A refusal arrives before the body is read, so a failed write still
    // leaves an answer to read; its text is worth more than the broken pipe.
    let sent = write_all(&mut stream, &line, deadline).and_then(|()| {
        let mut body = file.take(size);
        let mut buf = vec![0u8; CHUNK];
        let mut count = 0u64;
        loop {
            let n = body.read(&mut buf)?;
            if n == 0 {
                break;
            }
            write_all(&mut stream, &buf[..n], deadline)?;
            count += n as u64;
        }
        if count == size {
            Ok(())
        } else {
            Err(fail("the file is shorter than it was"))
        }
    });
    stream.set_read_timeout(Some(left(deadline)?))?;
    let mut answer = String::new();
    let read = BufReader::new(&stream).take(4096).read_line(&mut answer);
    let verdict = read.is_ok()
        && serde_json::from_str::<serde_json::Value>(&answer)
            .is_ok_and(|v| v.get("ok") == Some(&serde_json::Value::Bool(true)));
    if verdict && sent.is_ok() {
        return Ok(());
    }
    let reason = serde_json::from_str::<serde_json::Value>(&answer)
        .ok()
        .and_then(|v| v.get("message")?.as_str().map(str::to_string));
    match (reason, sent) {
        (Some(reason), _) => Err(std::io::Error::other(reason)),
        (None, Err(e)) => Err(e),
        (None, Ok(())) => Err(fail("the agent gave no answer")),
    }
}

fn write_all(stream: &mut UnixStream, mut bytes: &[u8], deadline: Instant) -> std::io::Result<()> {
    while !bytes.is_empty() {
        stream.set_write_timeout(Some(left(deadline)?))?;
        match stream.write(bytes) {
            Ok(0) => return Err(fail("the agent closed the connection")),
            Ok(n) => bytes = &bytes[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Hands one file to the agent. Exits 0 on `{"ok":true}`, 1 otherwise; a panic
/// is a 1 as well, so PostgreSQL keeps the segment and tries again.
pub fn run(socket: &Path, path: &OsStr, name: &OsStr) -> ExitCode {
    let deadline = Instant::now() + DEADLINE;
    let outcome = std::panic::catch_unwind(|| send(socket, path, name, deadline));
    match outcome {
        Ok(Ok(())) => ExitCode::SUCCESS,
        Ok(Err(error)) => {
            eprintln!("lodestore wal-archive: {error}");
            ExitCode::FAILURE
        }
        Err(_) => {
            eprintln!("lodestore wal-archive: internal error");
            ExitCode::FAILURE
        }
    }
}
