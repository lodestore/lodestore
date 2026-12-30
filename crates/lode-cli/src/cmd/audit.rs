//! `lode audit verify`: checks an export of the server's audit log against the
//! anchors in a repository. The server is not asked.

use std::fs::File;
use std::io::{BufReader, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use data_encoding::HEXLOWER;
use lodestore_format::audit::SealKey;
use lodestore_format::audit::anchor::{MAX_NAMES, Versions, read_anchors, stays};
use lodestore_format::audit::verify::{
    Acknowledgement, Checked, FileError, Outcome, Reason, StoreView, outcome, verify_export,
};
use lodestore_format::crypto::Key32;
use lodestore_format::pb;
use lodestore_format::store::probe::is_invisible_format;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::check::count;
use crate::cli::{SecretArgs, UsageError};
use crate::open::{open_repository, shown_location};
use crate::output::{Output, clean, utc};

const EXIT_OK: u8 = 0;
/// The file does not match the anchors, or is incomplete or damaged.
const EXIT_MISMATCH: u8 = 3;
const EXIT_UNCONFIRMED: u8 = 5;
const EXIT_ACKNOWLEDGED: u8 = 6;
const EXIT_NOT_CHECKABLE: u8 = 7;
const EXIT_NEWER_VERSION: u8 = 8;
/// The most problems spelled out.
const MAX_LISTED: usize = 20;

fn code_of_outcome(found: Outcome, reasons: &[Reason]) -> u8 {
    match found {
        Outcome::Ok => EXIT_OK,
        Outcome::Acknowledged => EXIT_ACKNOWLEDGED,
        // All the anchors there are of the log need a newer `lode`.
        Outcome::Unconfirmed if reasons == [Reason::NewerVersion] => EXIT_NEWER_VERSION,
        Outcome::Unconfirmed => EXIT_UNCONFIRMED,
        Outcome::Mismatch => EXIT_MISMATCH,
    }
}

fn code_of_file_error(error: &FileError) -> u8 {
    match error {
        FileError::NotCheckable => EXIT_NOT_CHECKABLE,
        FileError::NewerVersion => EXIT_NEWER_VERSION,
        FileError::Incomplete { .. } | FileError::Malformed { .. } | FileError::Read(_) => {
            EXIT_MISMATCH
        }
    }
}

pub(super) async fn verify(url: &str, args: &SecretArgs, out: Output, file: &Path) -> Result<u8> {
    if args.writer_keys.is_some() {
        return Err(UsageError(
            "--writer-keys cannot check the audit log: it takes the repository password or \
             recovery key"
                .into(),
        )
        .into());
    }
    let (store, repo) = open_repository(url, args).await?;
    let keys = repo.read_keys();
    let progress = Default::default();
    let set = read_anchors(&store, keys.k_srv(), keys.repo_id(), MAX_NAMES, &progress).await;
    let (set, unlisted) = match set {
        Ok(set) => (set, None),
        Err(error) => (Default::default(), Some(error.to_string())),
    };
    let mut view = StoreView::from(&set);
    if unlisted.is_some() {
        view.state = Some(Reason::Unreachable);
    }
    let seal_key = SealKey {
        repo_id: *keys.repo_id(),
        k_srv: Key32::from(Zeroizing::new(*keys.k_srv())),
        since: 0,
    };
    let anchors = view.anchors.clone();
    let read = match file.to_str() {
        Some("-") => verify_export(std::io::stdin().lock(), anchors, vec![seal_key]),
        _ => {
            let opened =
                File::open(file).with_context(|| format!("cannot open {}", file.display()))?;
            verify_export(BufReader::new(opened), anchors, vec![seal_key])
        }
    };
    let storage = shown(&shown_location(url)?);
    let checked = match read {
        Ok(checked) => checked,
        Err(error) => return Ok(refuse(out, &storage, &error)),
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|since| i64::try_from(since.as_millis()).ok())
        .unwrap_or(i64::MAX);
    let (found, reasons) = outcome(
        &checked.report,
        std::slice::from_ref(&view),
        checked.now(now),
    );
    let hidden = set.hidden.iter().filter(|a| stays(a, &set, now)).count();
    let answer = Answer {
        storage,
        checked,
        view,
        found,
        reasons,
        versions: set.versions,
        hidden,
        rejected: set.rejected,
        unlisted: unlisted.map(|error| shown(&error)),
    };
    if out.json {
        out.emit("audit_verify", answer.json());
    } else {
        let mut stdout = std::io::stdout().lock();
        for line in answer.lines() {
            // A closed pipe must not change the answer.
            let _ = writeln!(stdout, "{line}");
        }
    }
    Ok(code_of_outcome(answer.found, &answer.reasons))
}

/// A file that gives no answer about a log.
fn refuse(out: Output, storage: &str, error: &FileError) -> u8 {
    let (name, said) = match error {
        FileError::NotCheckable => (
            "not_checkable",
            "Only the export of every record can be checked.".to_string(),
        ),
        FileError::Incomplete { line, why } => (
            "incomplete",
            format!("The file is incomplete, line {line}: {why}."),
        ),
        FileError::Malformed { line, why } => (
            "damaged",
            format!("The file is damaged, line {line}: {why}."),
        ),
        FileError::NewerVersion => (
            "newer_version",
            "The file was made by a newer version of Lodestore. Update lode.".to_string(),
        ),
        FileError::Read(error) => (
            "unreadable",
            format!("The file could not be read: {error}."),
        ),
    };
    if out.json {
        let body = json!({ "outcome": name, "storage": storage, "message": said });
        out.emit("audit_verify", body);
    } else {
        let _ = writeln!(std::io::stdout().lock(), "{said}");
    }
    code_of_file_error(error)
}

/// Text from a file or a storage, safe for a terminal.
fn shown(text: &str) -> String {
    clean(text)
        .chars()
        .map(|c| if is_invisible_format(c) { '?' } else { c })
        .collect()
}

/// `YYYY-MM-DD HH:MM UTC`.
fn time(ms: i64) -> String {
    let at = pb::Timestamp {
        seconds: ms.div_euclid(1000).clamp(-62_135_596_800, 253_402_300_799),
        nanos: 0,
    };
    let text = utc(Some(&at));
    format!("{} UTC", text.get(..16).unwrap_or(&text))
}

/// `Dec 28, 2026`, without the year when `year` says it follows.
fn date(ms: i64, year: bool) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let text = time(ms);
    let number = |at: std::ops::Range<usize>| text.get(at).and_then(|n| n.parse::<usize>().ok());
    let month = number(5..7).and_then(|m| MONTHS.get(m.checked_sub(1)?));
    let (Some(month), Some(day)) = (month, number(8..10)) else {
        return text;
    };
    match (year, text.get(..4)) {
        (true, Some(year)) => format!("{month} {day}, {year}"),
        _ => format!("{month} {day}"),
    }
}

fn dates(from: i64, to: i64) -> String {
    let same_year = time(from).get(..4) == time(to).get(..4);
    format!("{} to {}", date(from, !same_year), date(to, true))
}

fn number(n: i64) -> String {
    u64::try_from(n).map_or_else(|_| n.to_string(), count)
}

/// What a gap or a problem is, from its kind and how many records it has.
fn what(kind: &str, n: Option<u64>) -> String {
    let records = |n: u64| if n == 1 { "record" } else { "records" };
    match (kind, n) {
        ("missing", Some(n)) => format!("{} {} missing", count(n), records(n)),
        ("missing", None) => "records missing".into(),
        ("changed", Some(n)) => format!("{} {} changed", count(n), records(n)),
        ("changed", None) => "records changed".into(),
        ("other_log", _) => "another log in this storage".into(),
        ("columns", Some(n)) => {
            format!("{} rows of the server's list didn't match", count(n))
        }
        ("columns", None) => "rows of the server's list didn't match".into(),
        ("anchor_gone", _) => "an anchor gone".into(),
        (code, _) => shown(code),
    }
}

fn why(reason: Reason) -> &'static str {
    match reason {
        Reason::NoRepository | Reason::NoAnchors => "this storage holds no anchor of the log",
        Reason::Unreachable => "the anchors in the storage could not be listed",
        Reason::Partial => "the storage did not let every anchor be read",
        Reason::Crowded => "the storage holds more names under locks/ than lode reads",
        Reason::Behind => "no anchor reaches the last records of the file",
        Reason::NewerVersion => "the anchors were made by a newer version of Lodestore",
        Reason::StoreChanged => "the storage changed",
        Reason::CheckStalled | Reason::CheckFailed => "the check did not finish",
    }
}

struct Answer {
    storage: String,
    checked: Checked,
    view: StoreView,
    found: Outcome,
    reasons: Vec<Reason>,
    versions: Versions,
    hidden: usize,
    rejected: u64,
    /// Why the anchors could not be listed.
    unlisted: Option<String>,
}

impl Answer {
    /// The acknowledged gaps of what the file holds, and those that ended
    /// before it begins and only its header speaks of. The parts of one
    /// problem are one.
    fn gaps(&self) -> (Vec<&Acknowledgement>, Vec<&Acknowledgement>) {
        let report = &self.checked.report;
        let first = report.first.unwrap_or(1);
        let in_file = |a: &Acknowledgement| {
            i64::try_from(a.seq).is_ok_and(|seq| seq >= first && Some(seq) <= report.last)
        };
        let mut seen = Vec::new();
        let (mut own, mut earlier) = (Vec::new(), Vec::new());
        for ack in &report.acknowledged {
            if seen.contains(&ack.gap.problem) {
                continue;
            }
            seen.push(ack.gap.problem);
            // A gap that ends right before the first line is what lets the file
            // start there. The numbers of another log say nothing about this one.
            let ended = match ack.gap.logs.as_slice() {
                [] => ack.gap.to < first.saturating_sub(1),
                logs => logs.iter().all(|log| {
                    report
                        .earlier_logs
                        .iter()
                        .any(|earlier| earlier.log == *log)
                }),
            };
            let before = !in_file(ack) && (self.found == Outcome::Ok || ended);
            if before { &mut earlier } else { &mut own }.push(ack);
        }
        (own, earlier)
    }

    /// The newest anchor of the highest record the anchors confirm.
    fn confirming(&self) -> Option<i64> {
        let report = &self.checked.report;
        let anchors = self.view.anchors.iter();
        anchors
            .filter(|a| a.seq == report.confirmed_to && report.confirms(a))
            .map(|a| a.created)
            .max()
    }

    fn lines(&self) -> Vec<String> {
        let (header, report) = (&self.checked.header, &self.checked.report);
        let mut lines = Vec::new();
        let range = header.first.zip(header.last);
        lines.push(match range {
            Some((first, last)) => {
                let from = header.from.unwrap_or(self.checked.first_at);
                format!(
                    "Records {} to {}, {}.",
                    count(first),
                    count(last),
                    dates(from, self.checked.at)
                )
            }
            None => "The file holds no record of what it was asked for.".into(),
        });
        let confirmed = report.confirmed_to;
        if let Some(created) = self.confirming() {
            lines.push(format!(
                "Confirmed up to record {} (anchor of {} in {}).",
                number(confirmed),
                time(created),
                self.storage
            ));
        }
        if confirmed == 0 {
            lines.push("No record is confirmed.".into());
        }
        // To the last line, which may be past what the file was asked for.
        let first = header
            .first
            .or(report.first.and_then(|n| n.try_into().ok()));
        let last = report.last.and_then(|n| u64::try_from(n).ok());
        if let Some((first, last)) = first.zip(last)
            && u64::try_from(confirmed).is_ok_and(|confirmed| confirmed < last)
        {
            let from = first.max(u64::try_from(confirmed).map_or(first, |n| n + 1));
            // Only a storage read to the end shows that there is none.
            let unread = self.view.state.is_some() || self.view.newer;
            let reached = self.view.anchors.iter().any(|a| {
                HEXLOWER.encode(&a.log) == header.log
                    && u64::try_from(a.seq).is_ok_and(|seq| seq >= from)
            });
            let unread = unread || reached;
            lines.push(match (from == last, unread) {
                (true, true) => format!("Record {} is not confirmed.", count(last)),
                (true, false) => format!("Record {} has no anchor yet.", count(last)),
                (false, true) => format!(
                    "Records {} to {} are not confirmed.",
                    count(from),
                    count(last)
                ),
                (false, false) => format!(
                    "Records {} to {} have no anchor yet.",
                    count(from),
                    count(last)
                ),
            });
        }
        let (own, earlier) = self.gaps();
        if !own.is_empty() {
            let named: Vec<String> = own
                .iter()
                .map(|ack| {
                    let problem = HEXLOWER.encode(&ack.gap.problem);
                    format!("{} (problem {problem}).", said(ack))
                })
                .collect();
            match named.as_slice() {
                [one] => lines.push(format!("1 acknowledged gap: {one}")),
                all => {
                    lines.push(format!("{} acknowledged gaps:", all.len()));
                    lines.extend_from_slice(all);
                }
            }
            lines.push(
                "Whoever holds the storage password can record an acknowledgement.".to_string(),
            );
        }
        let unsealed = &report.unsealed_acknowledgements;
        for seq in unsealed.iter().take(MAX_LISTED) {
            lines.push(format!(
                "Record {} acknowledges a problem without a valid seal of this storage.",
                number(*seq)
            ));
        }
        for ack in earlier {
            lines.push(format!("Earlier gap, before this file: {}.", said(ack)));
        }
        if let Some(log) = report.earlier_logs.iter().max_by_key(|log| log.at) {
            lines.push(format!(
                "Another log was in this storage before: its last anchor is record {} of {}.",
                number(log.last),
                time(log.at)
            ));
        }
        if let Some(later) = report.later {
            lines.push(format!(
                "The storage has anchors up to record {} of {}: this log goes on after the file \
                 ends.",
                number(later.seq),
                time(later.created)
            ));
            if self.reasons.contains(&Reason::Behind) {
                lines.push(
                    "Nothing confirms the end of the file. Export the log again up to a later \
                     record and check that file."
                        .into(),
                );
            }
        }
        match self.versions {
            Versions::Unsupported => lines.push(
                "This storage can't list earlier versions: a deleted anchor may leave no trace."
                    .into(),
            ),
            Versions::Refused => lines.push(
                "The storage did not let lode list versions, so hidden anchors were not checked."
                    .into(),
            ),
            Versions::Read => {}
        }
        if self.hidden > 0 {
            lines.push(format!(
                "{} anchors were deleted from the storage and are still in its earlier versions.",
                self.hidden
            ));
        }
        if self.rejected > 0 {
            lines.push(format!(
                "{} names under locks/ look like anchors and do not verify.",
                count(self.rejected)
            ));
        }
        if let Some(error) = &self.unlisted {
            lines.push(format!("Listing the anchors failed: {error}"));
        }
        for problem in report.problems.iter().take(MAX_LISTED) {
            lines.push(format!(
                "Problem {}: {}, records {} to {}.",
                HEXLOWER.encode(&problem.id),
                what(problem.kind.name(), problem.count),
                number(problem.from),
                number(problem.to)
            ));
        }
        if let Some(more @ 1..) = report.problems.len().checked_sub(MAX_LISTED) {
            lines.push(format!("And {more} more problems."));
        }
        if report.more {
            lines.push("There are more breaks than the problems name.".into());
        }
        lines.push(match self.found {
            Outcome::Ok => "Confirmed.".into(),
            Outcome::Acknowledged if own.is_empty() && !unsealed.is_empty() => {
                let s = if unsealed.len() == 1 { "" } else { "s" };
                format!(
                    "Confirmed, except {} acknowledgement{s} without a valid seal.",
                    unsealed.len()
                )
            }
            Outcome::Acknowledged if own.len() == 1 => {
                "Confirmed, except 1 acknowledged gap.".into()
            }
            Outcome::Acknowledged => format!("Confirmed, except {} acknowledged gaps.", own.len()),
            Outcome::Unconfirmed => {
                let reasons: Vec<&str> = self.reasons.iter().map(|r| why(*r)).collect();
                format!("Not confirmed: {}.", reasons.join("; "))
            }
            Outcome::Mismatch => "The file does not match the anchors.".into(),
        });
        lines
    }

    fn json(&self) -> Value {
        let (header, report) = (&self.checked.header, &self.checked.report);
        let gap = |ack: &&Acknowledgement| {
            json!({
                "problem": HEXLOWER.encode(&ack.gap.problem),
                "kind": ack.gap.kind,
                "count": ack.gap.count,
                "by": actor(ack),
                "at": ack.at,
                "reason": ack.gap.reason,
            })
        };
        let problems: Vec<Value> = report
            .problems
            .iter()
            .take(MAX_LISTED)
            .map(|p| {
                json!({
                    "id": HEXLOWER.encode(&p.id),
                    "kind": p.kind.name(),
                    "from": p.from,
                    "to": p.to,
                    "count": p.count,
                })
            })
            .collect();
        let (own, earlier) = self.gaps();
        json!({
            "outcome": match self.found {
                Outcome::Ok => "ok",
                Outcome::Acknowledged => "acknowledged",
                Outcome::Unconfirmed => "unconfirmed",
                Outcome::Mismatch => "mismatch",
            },
            "reasons": self.reasons.iter().map(|r| r.code()).collect::<Vec<_>>(),
            "storage": self.storage,
            "from": header.from,
            "to": header.to,
            "first": header.first,
            "last": header.last,
            "confirmed_to": report.confirmed_to,
            "anchor_at": self.confirming(),
            "problems": problems,
            "problems_total": report.problems.len(),
            "more": report.more,
            "overflow": report.overflow,
            "acknowledged": own.iter().map(gap).collect::<Vec<_>>(),
            "unsealed_acknowledgements": report.unsealed_acknowledgements,
            "earlier_gaps": earlier.iter().map(gap).collect::<Vec<_>>(),
            "earlier_logs": report
                .earlier_logs
                .iter()
                .map(|l| json!({ "last": l.last, "at": l.at }))
                .collect::<Vec<_>>(),
            "later": report.later.map(|a| json!({ "seq": a.seq, "created": a.created })),
            "versions": match self.versions {
                Versions::Read => "read",
                Versions::Unsupported => "unsupported",
                Versions::Refused => "refused",
            },
            "hidden": self.hidden,
            "rejected": self.rejected,
        })
    }
}

fn actor(ack: &Acknowledgement) -> &str {
    let name = ack.actor.as_ref().and_then(|a| a.name.as_ref());
    name.map_or("an unnamed user", |name| name.as_str())
}

/// Who acknowledged what, when and why, without the final stop.
fn said(ack: &Acknowledgement) -> String {
    let reason = shown(&ack.gap.reason);
    format!(
        "{}, acknowledged by {} on {}. Reason: {}",
        what(&ack.gap.kind, ack.gap.count),
        shown(actor(ack)),
        time(ack.at),
        reason.trim_end_matches('.')
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The matches above are exhaustive: a new value needs a code here too.
    #[test]
    fn no_answer_but_a_confirmed_one_looks_like_success() {
        use Outcome::{Acknowledged, Mismatch, Ok as Confirmed, Unconfirmed};
        let outcomes: [(Outcome, &[Reason], u8); 7] = [
            (Confirmed, &[], 0),
            (Acknowledged, &[], 6),
            (Unconfirmed, &[Reason::Crowded], 5),
            (Unconfirmed, &[Reason::NoAnchors], 5),
            (Unconfirmed, &[Reason::NewerVersion], 8),
            (Unconfirmed, &[Reason::Behind, Reason::NewerVersion], 5),
            (Mismatch, &[], 3),
        ];
        for (found, reasons, code) in outcomes {
            assert_eq!(
                code_of_outcome(found, reasons),
                code,
                "{found:?} {reasons:?}"
            );
        }
        let errors = [
            (FileError::NotCheckable, 7),
            (FileError::Incomplete { line: 1, why: "" }, 3),
            (FileError::Malformed { line: 1, why: "" }, 3),
            (FileError::NewerVersion, 8),
            (FileError::Read(std::io::ErrorKind::Other.into()), 3),
        ];
        for (error, code) in errors {
            assert_eq!(code_of_file_error(&error), code, "{error}");
        }
    }
}
