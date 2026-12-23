//! Whether a restored copy reached its target. A pause or a position alone
//! prove nothing: PostgreSQL also pauses before the target when the source
//! raised a limit, and ends early on WAL it cannot read. A restore is green
//! only when the log says recovery stopped at the target and the server
//! answers that it replayed far enough.

use std::path::Path;
use std::time::Duration;

use lodestore_format::pg_physical::{Lsn, days_from_civil};
use lodestore_proto::agent::v1::{PgPitrAction, PgPitrState, PgPitrTarget, PgPitrTargetKind};

use super::layout::Account;
use crate::db::process::{Ran, Spec, run_buffered};
use crate::jobs::db_restore::civil_from_days;

pub const MAX_TAIL_LINES: usize = 50;
pub const MAX_TAIL_BYTES: usize = 16 << 10;
/// A longer line of the log is cut; what is matched is at its start.
const MAX_LINE: usize = 64 << 10;
/// One segment is read, which is 1 GiB at most.
const WALDUMP_TIMEOUT: Duration = Duration::from_secs(300);

/// Where the whole records of the WAL file `file` of `wal_dir` end, read by
/// `pg_waldump` as `account`: the bytes are not parsed by root. A damaged,
/// empty or missing file is an error.
pub async fn wal_end(
    bin: &Path,
    account: &Account,
    wal_dir: &Path,
    file: &str,
) -> Result<Lsn, String> {
    let spec = Spec {
        program: bin.join("pg_waldump"),
        args: vec!["--stats".into(), "-p".into(), wal_dir.into(), file.into()],
        env: Vec::new(),
        account: Some((account.uid, account.gid)),
    };
    let ran = run_buffered(&spec, WALDUMP_TIMEOUT, None)
        .await
        .and_then(Ran::ok)
        .map_err(|e| format!("pg_waldump: {e}"))?;
    let text = String::from_utf8_lossy(&ran.stdout);
    text.lines()
        .find_map(|line| {
            let (_, end) = line
                .strip_prefix("WAL statistics between ")?
                .split_once(" and ")?;
            Lsn::parse(end.strip_suffix(':')?)
        })
        .ok_or_else(|| "pg_waldump did not say where the WAL ends".to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopKind {
    Lsn,
    Time,
    Name,
    Immediate,
}

/// What the server processes of the copy said so far.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogState {
    /// Recovery stopped at a target of this kind.
    pub stopped: Option<StopKind>,
    /// The time of the record it stopped at, in UTC.
    pub stopped_at_time: Option<String>,
    pub paused_at_end: bool,
    pub promoted: bool,
    /// The end of recovery is done, its checkpoint too: connections for
    /// writes are taken.
    pub ready: bool,
    pub redo_done: bool,
    /// The setting the source raised; empty when the log did not name it.
    pub too_low: Option<String>,
    /// Where the WAL creates a tablespace the copy could not.
    pub tablespace: Option<String>,
    pub no_space: bool,
    /// `restore_command` found a file it could not copy.
    pub copy_failed: bool,
    pub not_reached: bool,
    /// The first FATAL or PANIC of a server process.
    pub fatal: Option<String>,
    pub replay_lsn: Option<Lsn>,
    pub startup_pid: Option<u32>,
    pub checkpointer_pid: Option<u32>,
}

/// A line of one of the processes that run recovery, as `log_line_prefix` of
/// the copy writes it: `2026-12-18 09:39:00.000 UTC [42] startup: LOG:  text`.
struct ServerLine<'a> {
    pid: u32,
    process: &'a str,
    severity: &'a str,
    message: &'a str,
}

fn server_line(line: &str) -> Option<ServerLine<'_>> {
    const TIME: &[u8] = b"0000-00-00 00:00:00.000 UTC [";
    let head = line.as_bytes().get(..TIME.len())?;
    let shaped = head.iter().zip(TIME).all(|(byte, shape)| match shape {
        b'0' => byte.is_ascii_digit(),
        _ => byte == shape,
    });
    if !shaped {
        return None;
    }
    let (pid, rest) = line.get(TIME.len()..)?.split_once("] ")?;
    let (process, rest) = rest.split_once(": ")?;
    let (severity, message) = rest.split_once(":  ")?;
    matches!(process, "startup" | "postmaster" | "checkpointer").then_some(ServerLine {
        pid: pid.parse().ok()?,
        process,
        severity,
        message,
    })
}

/// Whether the line goes into the tail a job reports: one of the server
/// processes, or of the `cp` that `restore_command` runs. A session, an
/// extension or a second line of a message writes SQL and data.
pub fn kept(line: &str) -> bool {
    line.starts_with("cp: ") || server_line(line).is_some()
}

impl LogState {
    /// Takes one whole line of the log.
    pub fn feed(&mut self, line: &str) {
        if line.starts_with("cp: ") {
            self.no_space |= line.contains("No space left on device");
            return;
        }
        let Some(line) = server_line(line) else {
            return;
        };
        match line.process {
            "startup" => self.startup_pid = Some(line.pid),
            "checkpointer" => self.checkpointer_pid = Some(line.pid),
            _ => {}
        }
        let text = line.message;
        if matches!(line.severity, "FATAL" | "PANIC") {
            self.fatal.get_or_insert_with(|| text.to_string());
            self.no_space |= text.contains("No space left on device");
        }
        if line.process == "postmaster" {
            self.ready |= text == "database system is ready to accept connections";
        }
        if line.process != "startup" {
            return;
        }
        match line.severity {
            "DETAIL" => {
                if self.too_low.as_deref() == Some("")
                    && let Some((name, _)) = text.split_once(" = ")
                    && text.contains("is a lower setting than on the primary server")
                {
                    self.too_low = Some(name.to_string());
                }
            }
            "CONTEXT" => {
                if self.fatal.is_some()
                    && let Some(rest) = text.strip_prefix("WAL redo at ")
                    && let Some((_, record)) = rest.split_once(" for Tablespace/CREATE: ")
                    && let Some((_, path)) = record.split_once('"')
                    && let Some((path, _)) = path.rsplit_once('"')
                {
                    self.tablespace = Some(path.chars().filter(|c| !c.is_control()).collect());
                }
            }
            _ => self.message(text),
        }
    }

    /// Each message is matched from its start, so that a name inside one
    /// message is never read as another.
    fn message(&mut self, text: &str) {
        let starts = |prefix: &str| text.starts_with(prefix);
        let stop = if starts("recovery stopping after WAL location")
            || starts("recovery stopping before WAL location")
        {
            Some(StopKind::Lsn)
        } else if starts("recovery stopping before commit")
            || starts("recovery stopping after commit")
            || starts("recovery stopping before abort")
            || starts("recovery stopping after abort")
        {
            Some(StopKind::Time)
        } else if starts("recovery stopping at restore point ") {
            Some(StopKind::Name)
        } else if starts("recovery stopping after reaching consistency") {
            Some(StopKind::Immediate)
        } else {
            None
        };
        if let Some(kind) = stop {
            self.stopped = Some(kind);
            if matches!(kind, StopKind::Time | StopKind::Name) {
                self.stopped_at_time = text
                    .rsplit_once(", time ")
                    .and_then(|(_, time)| utc_time(time));
            }
        } else if text == "pausing at the end of recovery" {
            self.paused_at_end = true;
        } else if text == "archive recovery complete" {
            self.promoted = true;
        } else if starts("hot standby is not possible because of insufficient parameter settings")
            || starts("recovery aborted because of insufficient parameter settings")
        {
            self.too_low.get_or_insert_default();
        } else if starts("recovery ended before configured recovery target was reached")
            || starts("requested recovery stop point is before consistent recovery point")
        {
            self.not_reached = true;
        } else if starts("could not restore file \"") {
            self.copy_failed = true;
        } else if starts("redo in progress") {
            self.position(text.split_once("current LSN: ").map(|(_, lsn)| lsn));
        } else if let Some(rest) = text.strip_prefix("redo done at ") {
            self.redo_done = true;
            self.position(rest.split(' ').next());
        } else if let Some(rest) = text.strip_prefix("consistent recovery state reached at ") {
            self.position(Some(rest));
        }
    }

    fn position(&mut self, lsn: Option<&str>) {
        self.replay_lsn = lsn.and_then(Lsn::parse).max(self.replay_lsn);
    }
}

/// `2026-12-18 06:39:00.5-03`, as a server writes a time in the zone of its
/// configuration, written in UTC as the time of a target is.
fn utc_time(text: &str) -> Option<String> {
    let (date, rest) = text.split_once(' ')?;
    let at = rest.find(['+', '-'])?;
    let (clock, zone) = rest.split_at(at);
    let (clock, fraction) = clock.split_at(clock.find('.').unwrap_or(clock.len()));
    // `HH[:MM[:SS]]` as seconds.
    let seconds = |text: &str| {
        let parts: Vec<i64> = text.split(':').map_while(|p| p.parse().ok()).collect();
        (parts.len() == text.split(':').count() && parts.len() <= 3)
            .then(|| parts.iter().zip([3600, 60, 1]).map(|(v, s)| v * s).sum())
    };
    let mut date = date.splitn(3, '-').map(|p| p.parse::<i64>().ok());
    let days = days_from_civil(date.next()??, date.next()??, date.next()??);
    let east: i64 = seconds(&zone[1..])?;
    let east = if zone.starts_with('-') { -east } else { east };
    let at = days * 86_400 + seconds(clock)? - east;
    let (year, month, day) = civil_from_days(at.div_euclid(86_400));
    let at = at.rem_euclid(86_400);
    fraction
        .bytes()
        .all(|b| b == b'.' || b.is_ascii_digit())
        .then(|| {
            format!(
                "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}{fraction}+00:00",
                at / 3600,
                at / 60 % 60,
                at % 60
            )
        })
}

/// Puts the log together from the pieces it is read in.
#[derive(Debug, Default)]
pub struct Lines {
    partial: Vec<u8>,
    cut: bool,
}

impl Lines {
    /// Bytes were left out: the line they end in is dropped.
    pub fn skip(&mut self) {
        self.partial.clear();
        self.cut = true;
    }

    /// Gives every line that `bytes` completes. A line longer than the limit
    /// is given once, cut.
    pub fn push(&mut self, bytes: &[u8], mut line: impl FnMut(&str)) {
        for piece in bytes.split_inclusive(|b| *b == b'\n') {
            let end = piece.last() == Some(&b'\n');
            let piece = &piece[..piece.len() - usize::from(end)];
            if !self.cut {
                let room = MAX_LINE - self.partial.len();
                self.partial
                    .extend_from_slice(&piece[..piece.len().min(room)]);
                if piece.len() > room {
                    line(&String::from_utf8_lossy(&self.partial));
                    self.partial.clear();
                    self.cut = true;
                }
            }
            if end {
                if !self.cut {
                    line(&String::from_utf8_lossy(&self.partial));
                    self.partial.clear();
                }
                self.cut = false;
            }
        }
    }
}

/// The last lines of `text`, printable and short enough for a job result.
pub fn log_tail(text: &[u8]) -> String {
    let text = String::from_utf8_lossy(text);
    let mut tail: Vec<String> = Vec::new();
    let mut size = 0;
    for line in text.rsplit('\n').filter(|l| !l.is_empty()) {
        if tail.len() == MAX_TAIL_LINES {
            break;
        }
        let mut line: String = line
            .chars()
            .filter(|c| *c == '\t' || !c.is_control())
            .collect();
        let room = MAX_TAIL_BYTES.saturating_sub(size + 1);
        if line.len() > room {
            // Only the newest line is worth keeping in part.
            if !tail.is_empty() {
                break;
            }
            line.truncate(line.floor_char_boundary(room));
        }
        size += line.len() + 1;
        tail.push(line);
    }
    tail.reverse();
    tail.join("\n")
}

/// What the copy answered over its socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    pub in_recovery: bool,
    /// `pg_get_wal_replay_pause_state()` is `paused`.
    pub paused: bool,
    pub replay_lsn: Option<Lsn>,
    pub timeline: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Wait,
    Reached { state: PgPitrState, lsn: Lsn },
    Refused { code: &'static str, message: String },
}

fn refused(code: &'static str, message: impl Into<String>) -> Verdict {
    Verdict::Refused {
        code,
        message: message.into(),
    }
}

/// Whether the copy is to stay read-only at the target; Latest has no pause.
pub(super) fn pauses(target: &PgPitrTarget) -> bool {
    target.kind() != PgPitrTargetKind::Latest && target.action() == PgPitrAction::Pause
}

/// What the log and the server say about the target. Every refusal comes
/// before any success. `seen` must have been asked before the log was read to
/// its end, so that the log holds all that led to the answer. `wal_end` is
/// where the last WAL file of the archive ends, for the latest position.
pub fn judge(
    target: &PgPitrTarget,
    wal_end: Option<Lsn>,
    log: &LogState,
    seen: Option<&Seen>,
) -> Verdict {
    let kind = target.kind();
    if let Some(name) = &log.too_low {
        let name = if name.is_empty() { "a limit" } else { name };
        return refused(
            "pitr_settings_too_low",
            format!(
                "The source cluster raised {name} after the base backup was taken, so PostgreSQL \
                 stopped replay before the target. Restore with Promote, or from a later base \
                 backup."
            ),
        );
    }
    if let Some(path) = &log.tablespace {
        return refused(
            "pitr_tablespace_outside",
            format!(
                "The WAL creates a tablespace at {path}, outside the restore folder, which the \
                 copy is not allowed to write to. Choose a moment before that tablespace was \
                 created, or one after the next base backup."
            ),
        );
    }
    if log.no_space {
        return refused(
            "pitr_no_space",
            "Replay ran out of disk space. Free space on the file system of the restore folder, \
             or restore somewhere larger.",
        );
    }
    if log.copy_failed {
        return refused(
            "pitr_short_recovery",
            "PostgreSQL could not read a WAL file of the archive, so recovery did not get to \
             the target.",
        );
    }
    if log.not_reached {
        return not_reached(kind);
    }
    let pause = pauses(target);
    // The copy is open for writes: nothing it answers could change this.
    if pause && (log.promoted || seen.is_some_and(|seen| !seen.in_recovery)) {
        return refused(
            "pitr_left_recovery",
            "PostgreSQL finished recovery instead of pausing at the target, which it does when a \
             transaction with more than 64 subtransactions was open. Restore with Promote, or \
             from another base backup.",
        );
    }
    let (Some(seen), Some(min_end)) = (seen, Lsn::parse(&target.min_end_lsn)) else {
        return Verdict::Wait;
    };
    let (state, needed) = if kind == PgPitrTargetKind::Latest {
        // The end of the archive is reached when recovery ended there.
        let Some(wal_end) = wal_end else {
            return Verdict::Wait;
        };
        if seen.in_recovery || !log.promoted {
            return Verdict::Wait;
        }
        (PgPitrState::Promoted, min_end.max(wal_end))
    } else {
        let expected = match kind {
            PgPitrTargetKind::Lsn => StopKind::Lsn,
            PgPitrTargetKind::Time => StopKind::Time,
            PgPitrTargetKind::Name => StopKind::Name,
            PgPitrTargetKind::Immediate => StopKind::Immediate,
            PgPitrTargetKind::Latest | PgPitrTargetKind::Unspecified => return Verdict::Wait,
        };
        let stopped = log.stopped == Some(expected);
        let state = if pause {
            if !(stopped && log.paused_at_end && seen.paused) {
                return Verdict::Wait;
            }
            PgPitrState::Paused
        } else {
            if seen.in_recovery || !log.promoted {
                return Verdict::Wait;
            }
            if !stopped {
                return not_reached(kind);
            }
            PgPitrState::Promoted
        };
        (state, min_end.max(wal_end.unwrap_or(Lsn(0))))
    };
    match seen.replay_lsn {
        Some(lsn) if lsn >= needed => Verdict::Reached { state, lsn },
        reached => refused(
            "pitr_short_recovery",
            format!(
                "Recovery ended at {} but the target needs {needed}: part of the archived WAL \
                 is damaged or missing.",
                reached.map_or_else(|| "an unknown position".to_string(), |l| l.to_string())
            ),
        ),
    }
}

fn not_reached(kind: PgPitrTargetKind) -> Verdict {
    refused(
        "pitr_target_not_reached",
        match kind {
            PgPitrTargetKind::Time => {
                "The archive holds no commit after the chosen time, so PostgreSQL cannot tell \
                 that it got there. Choose an earlier time, or Latest."
            }
            PgPitrTargetKind::Name => {
                "No restore point of this name is in the archived WAL after the base backup."
            }
            _ => "The archived WAL ends before the chosen target.",
        },
    )
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const HEAD: &str = "2026-12-18 09:39:00.123 UTC [42] ";

    fn state_of(lines: &[&str]) -> LogState {
        let mut state = LogState::default();
        for line in lines {
            state.feed(&format!("{HEAD}{line}"));
        }
        state
    }

    /// The messages are the same in PostgreSQL 15 to 18.
    #[test]
    fn a_stop_line_names_its_kind_and_time() {
        const AT: &str = "2026-12-18 09:38:59.5+00";
        for (line, kind, time) in [
            (
                r#"startup: LOG:  recovery stopping after WAL location (LSN) "0/3000060""#,
                StopKind::Lsn,
                false,
            ),
            (
                "startup: LOG:  recovery stopping before commit of transaction 7, time 2026-12-18 09:38:59.5+00",
                StopKind::Time,
                true,
            ),
            (
                "startup: LOG:  recovery stopping before abort of transaction 7, time 2026-12-18 09:38:59.5+00",
                StopKind::Time,
                true,
            ),
            (
                r#"startup: LOG:  recovery stopping at restore point "a, time b", time 2026-12-18 09:38:59.5+00"#,
                StopKind::Name,
                true,
            ),
            (
                "startup: LOG:  recovery stopping after reaching consistency",
                StopKind::Immediate,
                false,
            ),
            // A name that repeats another message is still a name.
            (
                r#"startup: LOG:  recovery stopping at restore point "recovery stopping after WAL location (LSN) "0/1"", time 2026-12-18 09:38:59.5+00"#,
                StopKind::Name,
                true,
            ),
        ] {
            let state = state_of(&[line]);
            assert_eq!(state.stopped, Some(kind), "{line}");
            assert_eq!(
                state.stopped_at_time,
                time.then(|| format!("{}+00:00", AT.strip_suffix("+00").unwrap())),
                "{line}"
            );
        }
    }

    #[test]
    fn a_time_of_another_zone_is_written_in_utc() {
        for (written, utc) in [
            ("2026-12-18 06:39:00.5-03", "2026-12-18 09:39:00.5+00:00"),
            ("2027-01-01 05:00:00+05:30", "2026-12-31 23:30:00+00:00"),
            (
                "2028-02-28 23:00:00.123456-01",
                "2028-02-29 00:00:00.123456+00:00",
            ),
        ] {
            assert_eq!(utc_time(written).as_deref(), Some(utc), "{written}");
        }
        for bad in [
            "",
            "2026-12-18 09:39:00",
            "2026-12-18 09:39:00.5 UTC",
            "x y+00",
        ] {
            assert_eq!(utc_time(bad), None, "{bad}");
        }
    }

    #[test]
    fn what_a_session_or_a_second_line_says_is_not_read() {
        const STOP: &str = "recovery stopping after reaching consistency";
        for line in [
            format!("{HEAD}client backend: LOG:  {STOP}"),
            format!("{HEAD}not initialized: LOG:  {STOP}"),
            format!("{HEAD}startup: LOG:  the query was: {STOP}"),
            format!("\t{HEAD}startup: LOG:  {STOP}"),
            format!("\t{STOP}"),
            STOP.to_string(),
            format!("{HEAD}client backend: FATAL:  No space left on device"),
        ] {
            let mut state = LogState::default();
            state.feed(&line);
            assert_eq!(state.stopped, None, "{line}");
            assert_eq!(state.fatal, None, "{line}");
            assert!(!state.no_space, "{line}");
        }
    }

    #[test]
    fn refusals_are_read_from_the_log() {
        let state = state_of(&[
            "startup: WARNING:  hot standby is not possible because of insufficient parameter settings",
            "startup: DETAIL:  max_connections = 100 is a lower setting than on the primary server, where its value was 200.",
            "startup: LOG:  recovery has paused",
        ]);
        assert_eq!(state.too_low.as_deref(), Some("max_connections"));
        assert!(!state.paused_at_end);

        let state = state_of(&[
            r#"startup: FATAL:  directory "/srv/ts" does not exist"#,
            r#"startup: CONTEXT:  WAL redo at 0/3000060 for Tablespace/CREATE: 16385 "/srv/ts""#,
            "postmaster: LOG:  startup process (PID 42) exited with exit code 1",
        ]);
        assert_eq!(state.tablespace.as_deref(), Some("/srv/ts"));
        assert_eq!(
            state.fatal.as_deref(),
            Some(r#"directory "/srv/ts" does not exist"#)
        );
        assert_eq!(state.startup_pid, Some(42));

        let state = state_of(&[
            "checkpointer: LOG:  restartpoint starting: wal",
            "startup: LOG:  redo in progress, elapsed time: 10.00 s, current LSN: 0/5000000",
            "startup: LOG:  redo done at 0/4000000 system usage: CPU: user: 0.00 s",
            "startup: LOG:  archive recovery complete",
            "startup: LOG:  pausing at the end of recovery",
            "startup: FATAL:  recovery ended before configured recovery target was reached",
            r#"startup: FATAL:  could not restore file "000000010000000000000003" from archive: child process exited with exit code 200"#,
        ]);
        assert_eq!(state.replay_lsn, Some(Lsn(0x500_0000)));
        assert_eq!(state.checkpointer_pid, Some(42));
        assert!(state.redo_done && state.promoted && state.paused_at_end);
        assert!(state.not_reached && state.copy_failed && !state.no_space);

        let mut state = LogState::default();
        state.feed("cp: error writing 'pg_wal/RECOVERYXLOG': No space left on device");
        assert!(state.no_space);
    }

    #[test]
    fn only_the_postmaster_says_that_writes_are_taken() {
        const READY: &str = "database system is ready to accept connections";
        for (line, ready) in [
            (format!("postmaster: LOG:  {READY}"), true),
            (format!("startup: LOG:  {READY}"), false),
            (format!("client backend: LOG:  {READY}"), false),
            // Hot standby.
            (
                "postmaster: LOG:  database system is ready to accept read-only connections".into(),
                false,
            ),
        ] {
            assert_eq!(state_of(&[&line]).ready, ready, "{line}");
        }
    }

    #[test]
    fn lines_survive_any_cut() {
        let text = format!(
            "one\n{}\ntwo\nunfinished",
            "x".repeat(MAX_LINE * 2 + MAX_LINE / 2)
        );
        for step in [1, 7, 4096, text.len()] {
            let (mut lines, mut got) = (Lines::default(), Vec::new());
            for chunk in text.as_bytes().chunks(step) {
                lines.push(chunk, |line| got.push(line.to_string()));
            }
            let lengths: Vec<usize> = got.iter().map(String::len).collect();
            assert_eq!(lengths, [3, MAX_LINE, 3], "step {step}");
            assert_eq!((got[0].as_str(), got[2].as_str()), ("one", "two"));
        }
    }

    #[test]
    fn a_line_that_bytes_were_left_out_of_is_dropped() {
        let (mut lines, mut got) = (Lines::default(), Vec::new());
        lines.push(b"one\nhalf a li", |line| got.push(line.to_string()));
        lines.skip();
        lines.push(b"ne of another\ntwo\n", |line| got.push(line.to_string()));
        assert_eq!(got, ["one", "two"]);
    }

    #[test]
    fn the_tail_is_short_and_printable() {
        let many: String = (0..10_000).map(|n| format!("line {n}\n")).collect();
        let tail = log_tail(many.as_bytes());
        assert_eq!(tail.lines().count(), MAX_TAIL_LINES);
        assert!(tail.starts_with("line 9950") && tail.ends_with("line 9999"));

        let long = "é".repeat(1 << 19);
        let tail = log_tail(format!("first\n{long}\n").as_bytes());
        assert!(tail.len() <= MAX_TAIL_BYTES && tail.starts_with('é'));
        let tail = log_tail(format!("{long}\nlast\n").as_bytes());
        assert_eq!(tail, "last");

        let dirty = b"a\x1b[2J\x00b\tc\r\n\xff\xfe broken \xc3\n";
        let tail = log_tail(dirty);
        assert!(
            tail.chars()
                .all(|c| c == '\n' || c == '\t' || !c.is_control()),
            "{tail:?}"
        );
        assert!(tail.starts_with("a[2Jb\tc"), "{tail:?}");
    }

    fn lsn() -> impl Strategy<Value = Option<Lsn>> {
        prop::option::of((0u64..8).prop_map(Lsn))
    }

    fn log_states() -> impl Strategy<Value = LogState> {
        let kind = prop::option::of(prop::sample::select(vec![
            StopKind::Lsn,
            StopKind::Time,
            StopKind::Name,
            StopKind::Immediate,
        ]));
        (
            kind,
            any::<[bool; 6]>(),
            prop::option::of(Just(String::new())),
        )
            .prop_map(|(stopped, flags, text)| {
                let [
                    paused_at_end,
                    promoted,
                    no_space,
                    copy_failed,
                    not_reached,
                    too_low,
                ] = flags;
                LogState {
                    stopped,
                    paused_at_end,
                    promoted,
                    // Rare, so that most cases get past the refusals.
                    no_space: no_space && copy_failed,
                    copy_failed: copy_failed && not_reached,
                    not_reached: not_reached && no_space,
                    too_low: text.filter(|_| too_low && no_space),
                    ..LogState::default()
                }
            })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(20_000))]

        #[test]
        fn nothing_is_reached_without_its_proof(
            kind in 1i32..=5,
            action in 1i32..=2,
            min_end in 0u64..8,
            wal_end in lsn(),
            log in log_states(),
            seen in prop::option::of((any::<bool>(), any::<bool>(), lsn())),
        ) {
            let target = PgPitrTarget {
                kind,
                action,
                min_end_lsn: Lsn(min_end).to_string(),
                ..Default::default()
            };
            let seen = seen.map(|(in_recovery, paused, replay_lsn)| Seen {
                in_recovery,
                paused,
                replay_lsn,
                timeline: 1,
            });
            let Verdict::Reached { state, lsn } = judge(&target, wal_end, &log, seen.as_ref()) else {
                return Ok(());
            };
            let seen = seen.expect("nothing is reached unasked");
            prop_assert!(log.too_low.is_none() && log.tablespace.is_none());
            prop_assert!(!log.no_space && !log.copy_failed && !log.not_reached);
            prop_assert!(lsn >= Lsn(min_end) && Some(lsn) == seen.replay_lsn);
            prop_assert!(wal_end.is_none_or(|end| lsn >= end));
            let paused = state == PgPitrState::Paused;
            prop_assert_eq!(paused, seen.in_recovery);
            prop_assert!(!(paused && log.promoted));
            let proved = if paused {
                log.paused_at_end && seen.paused
            } else {
                log.promoted
            };
            prop_assert!(proved);
            match target.kind() {
                PgPitrTargetKind::Latest => prop_assert!(wal_end.is_some() && !paused),
                kind => {
                    prop_assert_eq!(paused, target.action() == PgPitrAction::Pause);
                    let expected = match kind {
                        PgPitrTargetKind::Lsn => StopKind::Lsn,
                        PgPitrTargetKind::Time => StopKind::Time,
                        PgPitrTargetKind::Name => StopKind::Name,
                        _ => StopKind::Immediate,
                    };
                    prop_assert_eq!(log.stopped, Some(expected));
                }
            }
        }
    }
}
