use lodestore_format::store::probe::is_invisible_format;
use lodestore_policy::jiff::Timestamp;

use super::evaluate::Candidate;
use super::model::{AlertType, CertKind};
use crate::audit::integrity::{AuditIntegrity, IntegrityProblem, IntegrityStore};

const DAY_MS: i64 = 86_400_000;

pub fn alertname(kind: AlertType) -> &'static str {
    match kind {
        AlertType::BackupFailed => "LodestoreBackupFailed",
        AlertType::NoRecentBackup => "LodestoreNoRecentBackup",
        AlertType::AgentOffline => "LodestoreAgentOffline",
        AlertType::CheckFailed => "LodestoreCheckFailed",
        AlertType::CertificateExpiring => "LodestoreCertificateExpiring",
        AlertType::AgentUpdateFailed => "LodestoreAgentUpdateFailed",
        AlertType::SnapshotQuarantined => "LodestoreSnapshotQuarantined",
        AlertType::RepositoryUnavailable => "LodestoreRepositoryUnavailable",
        AlertType::AgentSessionConflict => "LodestoreAgentSessionConflict",
        AlertType::AgentCertificateRejected => "LodestoreAgentCertificateRejected",
        AlertType::SourceInstanceGone => "LodestoreSourceInstanceGone",
        AlertType::GuaranteeDowngraded => "LodestoreGuaranteeDowngraded",
        AlertType::HostKeyChanged => "LodestoreHostKeyChanged",
        AlertType::GuestUnprotected => "LodestoreGuestUnprotected",
        AlertType::PvePluginMissing => "LodestorePvePluginMissing",
        AlertType::IncrementalMismatch => "LodestoreIncrementalMismatch",
        AlertType::WalArchiveFailing => "LodestoreWalArchiveFailing",
        AlertType::PgWalSize => "LodestorePgWalSize",
        AlertType::WalChainGap => "LodestoreWalChainGap",
        AlertType::WalArchiveConflict => "LodestoreWalArchiveConflict",
        AlertType::AuditLogMismatch => "LodestoreAuditLogMismatch",
        AlertType::AuditLogUnconfirmed => "LodestoreAuditLogUnconfirmed",
    }
}

pub fn title(c: &Candidate, now_ms: i64) -> String {
    let host = c.hostname.as_deref().unwrap_or("unknown host");
    match c.kind {
        AlertType::BackupFailed => match c.facts.source_label.as_deref() {
            Some(label) => format!("Backup of {label} failed on {host}"),
            None => format!("Backup failed on {host}"),
        },
        AlertType::NoRecentBackup => match c.facts.source_label.as_deref() {
            Some(label) => format!("No recent backup of {label} on {host}"),
            None => format!("No recent backup on {host}"),
        },
        AlertType::SourceInstanceGone => format!(
            "{} of {host} is no longer backed up by {}",
            c.facts.source_label.as_deref().unwrap_or("A source"),
            c.policy.as_deref().unwrap_or("unknown"),
        ),
        AlertType::GuestUnprotected => format!(
            "{} on {host} is not backed up by any policy",
            c.facts.source_label.as_deref().unwrap_or("A guest"),
        ),
        AlertType::IncrementalMismatch => format!(
            "Incremental backup of {} missed writes on {}",
            c.facts
                .source_label
                .as_deref()
                .unwrap_or("a virtual machine"),
            c.facts
                .disks
                .as_ref()
                .map(|disks| disks.join(", "))
                .unwrap_or_default(),
        ),
        AlertType::PvePluginMissing => {
            let node = c.facts.pve_node.as_deref().unwrap_or("unknown node");
            let state = if c.facts.plugin_outdated == Some(true) {
                "outdated"
            } else {
                "missing"
            };
            match c.facts.pve_cluster.as_deref() {
                Some(cluster) => {
                    format!("The Lodestore plugin is {state} on {node} in {cluster}")
                }
                None => format!("The Lodestore plugin is {state} on {node}"),
            }
        }
        AlertType::WalArchiveFailing => {
            format!(
                "WAL archive of PostgreSQL cluster {} on {host} is failing",
                cluster(c)
            )
        }
        AlertType::PgWalSize => {
            format!(
                "pg_wal of PostgreSQL cluster {} on {host} is running out of space",
                cluster(c)
            )
        }
        AlertType::WalChainGap => {
            format!(
                "WAL chain of PostgreSQL cluster {} on {host} has a gap",
                cluster(c)
            )
        }
        AlertType::WalArchiveConflict => {
            format!(
                "Conflicting WAL files of PostgreSQL cluster {} on {host}",
                cluster(c)
            )
        }
        AlertType::AgentOffline => format!("{host} is offline"),
        AlertType::AgentUpdateFailed => format!("Agent update failed on {host}"),
        AlertType::AgentSessionConflict => format!("Two live agent sessions for {host}"),
        AlertType::AgentCertificateRejected => format!("Agent certificate refused for {host}"),
        AlertType::CheckFailed => format!(
            "{} check failed on {}",
            level_label(c.check_level.as_deref()),
            c.repository_name.as_deref().unwrap_or("unknown repository"),
        ),
        AlertType::SnapshotQuarantined => {
            let n = i64::try_from(c.facts.findings.unwrap_or(0)).unwrap_or(i64::MAX);
            format!(
                "{n} {} in {} cannot be read; cleanup is stopped",
                plural(n, "snapshot"),
                c.repository_name.as_deref().unwrap_or("unknown repository"),
            )
        }
        AlertType::RepositoryUnavailable => format!(
            "Repository {} is unavailable",
            c.repository_name.as_deref().unwrap_or("unknown repository"),
        ),
        AlertType::HostKeyChanged => format!(
            "SFTP host key changed for {}",
            c.repository_name.as_deref().unwrap_or("unknown repository"),
        ),
        AlertType::GuaranteeDowngraded => {
            let repository = c.repository_name.as_deref().unwrap_or("unknown repository");
            match c.facts.guarantee_reason.as_deref() {
                Some("inconclusive" | "recheck_failing" | "recheck_not_running") => {
                    format!("Storage protection of {repository} could not be checked")
                }
                _ => format!("Storage protection weakened for {repository}"),
            }
        }
        AlertType::CertificateExpiring => {
            let name = match c.cert {
                Some(CertKind::Grpc) => "Server gRPC certificate".to_string(),
                _ => format!("Agent certificate on {host}"),
            };
            let not_after = c.facts.not_after.unwrap_or(now_ms);
            if not_after <= now_ms {
                format!("{name} has expired")
            } else {
                let days = (not_after - now_ms + DAY_MS - 1) / DAY_MS;
                format!("{name} expires in {days} {}", plural(days, "day"))
            }
        }
        AlertType::AuditLogMismatch => "The audit log does not match its anchors".to_string(),
        AlertType::AuditLogUnconfirmed => match c.repository_name.as_deref() {
            Some(name) => plain(&format!("The audit log is not confirmed: {name}")),
            None => "The audit log is not confirmed".to_string(),
        },
    }
}

pub fn detail(c: &Candidate) -> String {
    match c.kind {
        AlertType::BackupFailed => format!(
            "Policy {}: {}.",
            c.policy.as_deref().unwrap_or("unknown"),
            c.facts
                .error
                .as_deref()
                .unwrap_or("The backup failed")
                .trim_end_matches('.'),
        ),
        AlertType::NoRecentBackup => {
            let last = match c.facts.last_success_at {
                Some(ms) => format!("Last success {}.", utc(ms)),
                None => "No successful backup yet.".to_string(),
            };
            match c.facts.limit_secs {
                Some(secs) => format!(
                    "{last} Expected at least every {}.",
                    duration(i64::try_from(secs).unwrap_or(i64::MAX))
                ),
                None => last,
            }
        }
        AlertType::SourceInstanceGone => {
            let last = c
                .facts
                .last_success_at
                .map(|ms| format!(" Last success {}.", utc(ms)))
                .unwrap_or_default();
            format!(
                "Policy {} no longer selects this source: it was deleted, replaced or left the selector.{last} Its snapshots stay under the retention rules; delete what you do not need by hand. This alert clears itself after a day.",
                c.policy.as_deref().unwrap_or("unknown"),
            )
        }
        AlertType::GuestUnprotected => {
            let last = match (c.facts.last_success_at, c.policy.as_deref()) {
                (Some(ms), Some(policy)) => format!("Last snapshot {} by {policy}.", utc(ms)),
                (Some(ms), None) => format!("Last snapshot {}.", utc(ms)),
                (None, _) => "It was backed up before.".to_string(),
            };
            format!("{last} Add it to a policy or silence the alert.")
        }
        AlertType::IncrementalMismatch => match c.facts.findings {
            Some(n) => {
                let n = i64::try_from(n).unwrap_or(i64::MAX);
                format!(
                    "A verification read found blocks the dirty bitmap reported unchanged. {n} {} marked Unreliable. The next clean verification read closes the alert.",
                    if n == 1 { "snapshot is" } else { "snapshots are" },
                )
            }
            None => "The agent read a disk in full because its parent was unreliable, and the server has no verification result for it. The next clean verification read closes the alert.".to_string(),
        },
        AlertType::WalArchiveFailing => wal_failing_detail(c),
        AlertType::PgWalSize => format!(
            "Only {}% of the filesystem of pg_wal is free. pg_wal holds {} and {} WAL {} wait to be archived. PostgreSQL stops when the filesystem is full: fix the archive first (pg_stat_archiver, the spool of the agent, the archive_command line), then free space.",
            c.facts.pg_wal_free_pct.unwrap_or(0),
            bytes_text(c.facts.pg_wal_bytes.unwrap_or(0)),
            c.facts.ready_count.unwrap_or(0),
            if c.facts.ready_count == Some(1) { "file" } else { "files" },
        ),
        AlertType::WalChainGap => {
            let lead = match (c.facts.wal_reason.as_deref(), c.facts.wal_file.as_deref()) {
                (Some("gap"), Some(file)) => format!(
                    "WAL file {file} is missing or unusable after the newest restorable base backup, so a restore cannot reach later points in time."
                ),
                (Some("base_broken"), _) => "The newest base backup cannot be restored from the files the server has.".to_string(),
                _ => "The newest base backup still waits for the WAL it needs to be restorable.".to_string(),
            };
            let leaves = match c.facts.timelines.as_deref() {
                Some(leaves) if !leaves.is_empty() => format!(
                    " The chain has several live timelines ({}); pick one when you restore.",
                    leaves.iter().map(u32::to_string).collect::<Vec<_>>().join(", ")
                ),
                _ => String::new(),
            };
            format!("{lead}{leaves} Check that archiving works and that no WAL job of this cluster failed.")
        }
        AlertType::WalArchiveConflict => match c.facts.wal_file.as_deref() {
            Some(file) => format!(
                "WAL file {file} exists twice with different contents, so a restore cannot use it. Look for a second cluster, such as a restored copy, archiving into the same repository."
            ),
            None => "The archive helper reports WAL files that already exist with different contents. Look for a second cluster, such as a restored copy, archiving into the same repository.".to_string(),
        },
        AlertType::PvePluginMissing => {
            let node = c.facts.pve_node.as_deref().unwrap_or("the node");
            let scope = if c.facts.pve_cluster.is_some() {
                "removes the Lodestore storage for the whole cluster"
            } else {
                "removes the Lodestore storage"
            };
            format!(
                "Run lodestore-agent pve install on {node}. A node without the plugin {scope} the next time it writes storage.cfg."
            )
        }
        AlertType::AgentOffline => match c.facts.last_seen_at {
            Some(ms) => format!("Last contact {}.", utc(ms)),
            None => "The agent has not connected yet.".to_string(),
        },
        AlertType::AgentSessionConflict => format!(
            "Two live sessions of this agent from {} and {}. If the host was cloned, re-enroll the copy with a new join token.",
            c.facts.ip.as_deref().unwrap_or("an unknown address"),
            c.facts
                .previous_ip
                .as_deref()
                .unwrap_or("an unknown address"),
        ),
        AlertType::AgentCertificateRejected => format!(
            "The server refused the agent certificate with serial {} from {}; it is not the certificate the server issued last. If the host is legitimate (restored from an old image, or the server database was restored from a backup), re-enroll it with a new join token (install.sh --force).",
            c.facts.serial.as_deref().unwrap_or("unknown"),
            c.facts.ip.as_deref().unwrap_or("an unknown address"),
        ),
        AlertType::AgentUpdateFailed => c
            .facts
            .error
            .clone()
            .unwrap_or_else(|| "The update was rolled back.".to_string()),
        AlertType::CheckFailed => {
            let n = i64::try_from(c.facts.findings.unwrap_or(0)).unwrap_or(i64::MAX);
            if let (0, Some(error)) = (n, c.facts.error.as_deref()) {
                return format!("{error} Open the report in Integrity checks.");
            }
            format!(
                "{n} {} found. Open the report in Integrity checks.",
                plural(n, "problem")
            )
        }
        AlertType::SnapshotQuarantined => format!(
            "Review them under Free up space on the repository page: exclude a snapshot the cleanup should skip, or repair or delete it. First: {}.",
            c.facts
                .error
                .as_deref()
                .unwrap_or("unknown")
                .trim_end_matches('.'),
        ),
        AlertType::RepositoryUnavailable => format!(
            "The server does not open it: {}. Cleanup, checks, restores and browsing are stopped for this repository.",
            c.facts
                .error
                .as_deref()
                .unwrap_or("unknown")
                .trim_end_matches('.'),
        ),
        AlertType::HostKeyChanged => format!(
            "The SFTP server presented {}, but {} is pinned. Backups to this repository fail until this is resolved. If the server was reinstalled or its key was rotated, confirm the new key; otherwise treat it as an interception attempt.",
            c.facts.offered_fingerprint.as_deref().unwrap_or("unknown"),
            c.facts.pinned_fingerprint.as_deref().unwrap_or("unknown"),
        ),
        AlertType::GuaranteeDowngraded => {
            let level = level_words(c.facts.guarantee_level.as_deref());
            let accepted = level_words(c.facts.guarantee_accepted.as_deref());
            let (lead, tail) = match c.facts.guarantee_reason.as_deref() {
                Some("weak_unaccepted") => (
                    format!("Measured: {level}; no level was accepted for this repository."),
                    "Backups continue. Change the storage settings, or accept the level on the repository page.",
                ),
                Some("inconclusive") => (
                    format!(
                        "The daily check could not measure the storage {} times in a row.",
                        c.facts.unchecked_runs.unwrap_or(0)
                    ),
                    "Backups continue. Check the repository again from its page.",
                ),
                Some("recheck_failing") => (
                    format!(
                        "The daily check failed {} times in a row before it measured anything.",
                        c.facts.failed_runs.unwrap_or(0)
                    ),
                    "Open the repository page and check the storage again.",
                ),
                Some("recheck_not_running") => (
                    "The daily storage check has not run for more than two days.".to_string(),
                    "Restart the Lodestore server; if this repeats, look for errors of the daily check in the server log.",
                ),
                _ => (
                    format!("Measured: {level}. Accepted: {accepted}."),
                    "Backups continue. Restore the storage settings, or accept the new level on the repository page.",
                ),
            };
            let tail = if c.facts.agent_cannot_write == Some(true) {
                "The agents' credentials cannot write to the storage, so backups from the agents fail. Replace them through the API: agent-key for S3, agent-options for Azure, GCS and SFTP."
            } else {
                tail
            };
            format!("{lead} {tail}")
        }
        AlertType::CertificateExpiring => match (c.cert, c.facts.external) {
            (Some(CertKind::Grpc), Some(true)) => {
                "The certificate comes from grpc.tls_cert_file. Replace it before it expires."
                    .to_string()
            }
            (Some(CertKind::Grpc), _) => {
                "The built-in certificate is renewed when the server restarts.".to_string()
            }
            _ if c.agent_online => "Renews automatically while the agent is online.".to_string(),
            _ => "The agent is offline and cannot renew it.".to_string(),
        },
        AlertType::AuditLogMismatch | AlertType::AuditLogUnconfirmed => {
            c.facts.text.clone().unwrap_or_default()
        }
    }
}

/// The most problems of the audit log one alert spells out.
const SHOWN_PROBLEMS: usize = 5;
/// The most characters of a store's own error one alert repeats.
const SHOWN_ERROR: usize = 300;
const BLOCKED: &str = " Nothing is deleted from the audit log until this is fixed.";

/// A text with names, addresses and reasons in it, without the characters that
/// would move or hide the rest of it.
pub(crate) fn plain(text: &str) -> String {
    let hidden = |c: char| c.is_control() || is_invisible_format(c);
    text.chars()
        .map(|c| if hidden(c) { ' ' } else { c })
        .collect()
}

/// What an alert says of a log that does not match its anchors.
pub fn audit_mismatch(log: &AuditIntegrity) -> String {
    let mut said = Vec::new();
    if log.overflow {
        said.push(
            "More was found wrong than the server can remember: over 100,000 breaks, or over 5,000 \
             anchors that don't match. Acknowledging alone does not end this: after too many \
             anchors, every repository used for the log also has to be read whole. Until then \
             nothing is deleted from the audit log."
                .to_string(),
        );
    }
    if log.problems.len() > 1 {
        said.push(format!("{} problems found.", log.problems.len()));
    }
    for problem in log.problems.iter().take(SHOWN_PROBLEMS) {
        let store = log
            .stores
            .iter()
            .find(|s| Some(&s.id) == problem.store.as_ref());
        said.push(audit_problem(problem, store.map(|s| s.name.as_str())));
    }
    if let Some(more @ 1..) = log.problems.len().checked_sub(SHOWN_PROBLEMS) {
        said.push(format!("And {more} more."));
    }
    if !log.overflow {
        said.push(
            "Look at it on the Audit log page and acknowledge the gap. New actions are still \
             recorded."
                .to_string(),
        );
    }
    plain(&said.join(" "))
}

fn audit_problem(p: &IntegrityProblem, store: Option<&str>) -> String {
    let repo = store.unwrap_or("A repository");
    let (from, to) = (p.from, p.to);
    let anchored = store.zip(p.anchor);
    let shown_by = anchored.map_or_else(String::new, |(store, record)| {
        format!(" The anchor of record {record} in {store} shows it.")
    });
    let mut said = match p.kind.as_str() {
        "missing" => {
            let lost = match p.count {
                Some(1) => "1 record is missing.".to_string(),
                Some(count) => format!("{count} records are missing."),
                None => "Records are missing.".to_string(),
            };
            let written = anchored.zip(p.to_at).map_or_else(
                || shown_by.clone(),
                |((store, record), at)| {
                    format!(
                        " The anchor written to {store} at {} covers record {record}.",
                        utc(at)
                    )
                },
            );
            format!(
                "{lost}{written} If you restored the server database from a backup, this is \
                 expected. If not, someone with access to the database removed records."
            )
        }
        "changed" if from == to => format!("Record {from} was changed.{shown_by}"),
        "changed" => format!("Records {from} to {to} were changed.{shown_by}"),
        "columns" => {
            let lead = "The list doesn't match the records.";
            let count = p.count.unwrap_or(0);
            match p.records.as_slice() {
                [n, m, ..] if count > 2 => format!(
                    "{lead} Records {n}, {m} and {} more are shown differently from what was \
                     recorded, or lost their seal.",
                    count - 2
                ),
                [n, m] => format!(
                    "{lead} Records {n} and {m} are shown differently from what was recorded, or \
                     lost their seal."
                ),
                _ => format!(
                    "{lead} Record {from} is shown differently from what was recorded, or lost its \
                     seal."
                ),
            }
        }
        "other_log" => format!(
            "Another log was here before. {repo} holds anchors of an earlier log, up to record \
             {to}. If you installed this server again or two servers share the bucket, this is \
             expected. If not, someone replaced the database."
        ),
        "anchor_gone" => {
            format!("An anchor is missing. The anchor for record {from} is gone from {repo}.")
        }
        other => format!("{other}: records {from} to {to}."),
    };
    if p.other_server {
        said.push_str(" Another copy of this server writes to this bucket.");
    }
    said
}

/// What an alert says of a repository that changed or does not confirm the log.
/// `silent` is one that has not answered for too long.
pub fn audit_store(store: &IntegrityStore, silent: bool, blocked: bool) -> String {
    let name = &store.name;
    let error = store.detail.as_deref().map_or_else(String::new, |detail| {
        let cut: String = detail.chars().take(SHOWN_ERROR).collect();
        format!(" {}.", cut.trim_end_matches('.'))
    });
    let mut said = match (store.change.as_deref(), store.state.as_deref()) {
        (Some(change), _) => {
            let places = match (&store.old_address, &store.address) {
                (Some(old), Some(new)) => {
                    format!(" The log knows it at {old}, and the database now says {new}.")
                }
                _ => String::new(),
            };
            let what = match change {
                "moved" => format!("{name} moved to another address.{places}"),
                "contents" | "key" => {
                    format!("{name} holds another key or other contents than before.{places}")
                }
                "missing" => format!("{name} is no longer connected."),
                "unknown" => format!("{name} was added outside Lodestore."),
                _ => format!("The server does not know what {name} was before."),
            };
            let buttons = if store.can_accept || change == "moved" {
                "\"Accept this address\" or \"Stop using it\""
            } else {
                "\"Stop using it\""
            };
            format!("{what} Find out who did this, then choose {buttons} on the Audit log page.")
        }
        (None, Some("crowded")) => format!(
            "{name} holds too many objects under locks/audit-v1- to read them all. Revoke the key \
             of the host that writes them, or connect another repository and stop using this one \
             for the audit log."
        ),
        (None, Some("newer_version")) => format!(
            "The anchors in {name} were made by a newer version of Lodestore. Update this server."
        ),
        (None, _) if silent => {
            let since = store.since.map_or_else(
                || "for more than 12 hours".to_string(),
                |at| format!("since {}", utc(at)),
            );
            format!(
                "{name} has not taken or shown an anchor of the log {since}.{error} Check that the \
                 server can reach it and write to it."
            )
        }
        (None, Some("partial")) => {
            let fix = match store.versions.as_deref() {
                Some("refused") => " Allow the server to list versions (s3:ListBucketVersions).",
                _ => "",
            };
            format!("{name} did not return every anchor.{error}{fix}")
        }
        (None, Some("unreachable")) => format!(
            "The anchors in {name} could not be read.{error} Check that the server can reach it \
             and list it."
        ),
        (None, _) => format!("No recent anchor of the log was read from {name}.{error}"),
    };
    if blocked {
        said.push_str(BLOCKED);
    }
    plain(&said)
}

/// What an alert says when the server itself keeps the log from being confirmed.
pub fn audit_server(log: &AuditIntegrity, lost: bool, blocked: bool) -> String {
    let stalled = log.reasons.iter().any(|r| r == "check_stalled");
    let mut said = if lost {
        "The server lost its list of repositories. On the Audit log page, accept each one or stop \
         using it for the audit log."
            .to_string()
    } else if stalled {
        let last = log.checked_at.map_or_else(
            || "No check of the audit log has finished since the server started.".to_string(),
            |at| format!("The last check of the audit log finished {}.", utc(at)),
        );
        format!("{last} Look for errors of the check in the server log, then restart the server.")
    } else {
        "The check of the audit log could not finish twice in a row. Look for its error in the \
         server log."
            .to_string()
    };
    if blocked {
        said.push_str(BLOCKED);
    }
    said
}

/// What an alert says when the server cannot tell whether the log is confirmed.
pub fn audit_unread() -> String {
    format!(
        "The state of the audit log could not be read twice in a row. Look for the error in the \
         server log.{BLOCKED}"
    )
}

fn level_label(level: Option<&str>) -> &'static str {
    match level {
        Some("structure") => "Structure",
        Some("packs") => "Pack reading",
        Some("restore") => "Test restore",
        _ => "Integrity",
    }
}

fn cluster(c: &Candidate) -> &str {
    c.facts.cluster.as_deref().unwrap_or("unknown")
}

fn bytes_text(bytes: u64) -> String {
    const MIB: f64 = 1_048_576.0;
    let mib = bytes as f64 / MIB;
    if mib >= 1024.0 {
        format!("{:.1} GiB", mib / 1024.0)
    } else {
        format!("{mib:.0} MiB")
    }
}

fn wal_failing_detail(c: &Candidate) -> String {
    let age = c
        .facts
        .wal_age_secs
        .map(|s| duration(i64::try_from(s).unwrap_or(i64::MAX)));
    let for_age = age.map(|a| format!(" for {a}")).unwrap_or_default();
    let lead = match c.facts.wal_reason.as_deref() {
        Some("archiver_failing") => {
            format!("PostgreSQL's archiver keeps failing and archived nothing{for_age}.")
        }
        Some("spool_stuck") => {
            format!(
                "The oldest WAL file in the spool of the agent has waited{for_age} for the server."
            )
        }
        Some("helper_refusing") if c.facts.wal_age_secs.is_none() => {
            "The archive helper refuses WAL files and none was accepted yet.".to_string()
        }
        Some("helper_refusing") => {
            format!("The archive helper keeps refusing WAL files and none was accepted{for_age}.")
        }
        Some("archive_off") => format!(
            "PostgreSQL does not archive WAL through the agent: archive_mode is off or archive_command is not the line of the agent, and nothing was archived{for_age}, while a physical policy covers this host. Set the archive back with the statements of the recovery window, or turn PITR off as the PostgreSQL PITR guide says."
        ),
        Some("status_unavailable") => format!(
            "The server cannot read the archive status of this cluster{for_age}: {}. Check that the agent can log in to PostgreSQL.",
            c.facts
                .error
                .as_deref()
                .unwrap_or("the agent reports no reason")
                .trim_end_matches('.'),
        ),
        _ => format!("The oldest WAL file waiting to be archived has waited{for_age}."),
    };
    let helper = c
        .facts
        .helper_refusal
        .as_deref()
        .map(|code| format!(" Last refusal of the archive helper: {code}."))
        .unwrap_or_default();
    let server = match c.facts.wal_refusal.as_deref() {
        Some("wal_no_physical_policy") => " Last refusal of the server: wal_no_physical_policy; give this cluster a physical policy again, or reset archive_command.".to_string(),
        Some(code) => format!(" Last refusal of the server: {code}."),
        None => String::new(),
    };
    format!(
        "{lead}{helper}{server} Check pg_stat_archiver, the spool of the agent and the archive_command line."
    )
}

fn level_words(level: Option<&str>) -> &'static str {
    match level {
        Some("create_only_enforced") => "create-only enforced",
        Some("overwrite_keeps_old_version") => "overwrite keeps old version",
        Some("host_can_overwrite_or_delete") => "host can overwrite or delete",
        Some("unchecked") => "unchecked",
        _ => "unknown",
    }
}

fn plural(n: i64, word: &str) -> String {
    if n == 1 {
        word.to_string()
    } else {
        format!("{word}s")
    }
}

fn utc(ms: i64) -> String {
    Timestamp::from_millisecond(ms)
        .map(|t| t.strftime("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|_| "at an unknown time".to_string())
}

pub(crate) fn duration(secs: i64) -> String {
    let (days, hours, minutes) = (secs / 86_400, secs % 86_400 / 3600, secs % 3600 / 60);
    let parts: Vec<String> = [(days, "day"), (hours, "hour"), (minutes, "minute")]
        .into_iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, unit)| format!("{n} {}", plural(n, unit)))
        .collect();
    if parts.is_empty() {
        "minute".to_string()
    } else {
        parts.join(" ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerts::model::{AlertFacts, Severity};

    const NOW: i64 = 1_800_000_000_000;

    fn candidate(kind: AlertType, facts: AlertFacts) -> Candidate {
        Candidate {
            kind,
            key: "k".into(),
            severity: Severity::Warning,
            host_id: Some("h".into()),
            hostname: Some("web-1".into()),
            agent_online: true,
            repository_id: Some("r".into()),
            repository_name: Some("main".into()),
            policy: Some("daily".into()),
            check_level: Some("structure".into()),
            cert: Some(CertKind::Agent),
            facts,
        }
    }

    fn text(kind: AlertType, facts: AlertFacts) -> (String, String) {
        let c = candidate(kind, facts);
        (title(&c, NOW), detail(&c))
    }

    #[test]
    fn alert_names() {
        assert_eq!(alertname(AlertType::BackupFailed), "LodestoreBackupFailed");
        assert_eq!(
            alertname(AlertType::NoRecentBackup),
            "LodestoreNoRecentBackup"
        );
        assert_eq!(alertname(AlertType::AgentOffline), "LodestoreAgentOffline");
        assert_eq!(alertname(AlertType::CheckFailed), "LodestoreCheckFailed");
        assert_eq!(
            alertname(AlertType::CertificateExpiring),
            "LodestoreCertificateExpiring"
        );
        assert_eq!(
            alertname(AlertType::AgentUpdateFailed),
            "LodestoreAgentUpdateFailed"
        );
        assert_eq!(
            alertname(AlertType::SnapshotQuarantined),
            "LodestoreSnapshotQuarantined"
        );
        assert_eq!(
            alertname(AlertType::RepositoryUnavailable),
            "LodestoreRepositoryUnavailable"
        );
        assert_eq!(
            alertname(AlertType::AgentSessionConflict),
            "LodestoreAgentSessionConflict"
        );
        assert_eq!(
            alertname(AlertType::AgentCertificateRejected),
            "LodestoreAgentCertificateRejected"
        );
        assert_eq!(
            alertname(AlertType::GuaranteeDowngraded),
            "LodestoreGuaranteeDowngraded"
        );
        assert_eq!(
            alertname(AlertType::HostKeyChanged),
            "LodestoreHostKeyChanged"
        );
    }

    #[test]
    fn host_key_changed_text_holds_fingerprints_only() {
        let facts = AlertFacts {
            pinned_fingerprint: Some("SHA256:old".into()),
            offered_fingerprint: Some("SHA256:new".into()),
            ..AlertFacts::default()
        };
        let (title, detail) = text(AlertType::HostKeyChanged, facts);
        assert!(title.starts_with("SFTP host key changed for"), "{title}");
        assert!(detail.contains("presented SHA256:new"), "{detail}");
        assert!(detail.contains("SHA256:old is pinned"), "{detail}");
    }

    #[test]
    fn guarantee_texts_hold_levels_and_numbers_only() {
        let facts = |reason: &str| AlertFacts {
            guarantee_level: Some("host_can_overwrite_or_delete".into()),
            guarantee_accepted: Some("overwrite_keeps_old_version".into()),
            guarantee_reason: Some(reason.into()),
            unchecked_runs: Some(3),
            failed_runs: Some(3),
            ..AlertFacts::default()
        };
        let (title, detail) = text(AlertType::GuaranteeDowngraded, facts("lower"));
        assert!(
            title.starts_with("Storage protection weakened for"),
            "{title}"
        );
        assert!(
            detail.contains("Measured: host can overwrite or delete."),
            "{detail}"
        );
        assert!(
            detail.contains("Accepted: overwrite keeps old version."),
            "{detail}"
        );
        let (title, detail) = text(AlertType::GuaranteeDowngraded, facts("inconclusive"));
        assert!(title.ends_with("could not be checked"), "{title}");
        assert!(detail.contains("3 times in a row"), "{detail}");
        let (_, detail) = text(AlertType::GuaranteeDowngraded, facts("recheck_failing"));
        assert!(detail.contains("failed 3 times in a row"), "{detail}");
        let (title, detail) = text(AlertType::GuaranteeDowngraded, facts("recheck_not_running"));
        assert!(title.ends_with("could not be checked"), "{title}");
        assert!(detail.contains("more than two days"), "{detail}");
        let (_, detail) = text(AlertType::GuaranteeDowngraded, facts("weak_unaccepted"));
        assert!(detail.contains("no level was accepted"), "{detail}");
    }

    #[test]
    fn guarantee_detail_names_failing_agent_credentials() {
        let facts = |reason: &str, failing: Option<bool>| AlertFacts {
            guarantee_level: Some("host_can_overwrite_or_delete".into()),
            guarantee_accepted: Some("overwrite_keeps_old_version".into()),
            guarantee_reason: Some(reason.into()),
            agent_cannot_write: failing,
            unchecked_runs: Some(3),
            failed_runs: Some(4),
            ..AlertFacts::default()
        };
        for reason in [
            "lower",
            "weak_unaccepted",
            "inconclusive",
            "recheck_failing",
            "recheck_not_running",
        ] {
            let (_, plain) = text(AlertType::GuaranteeDowngraded, facts(reason, None));
            let (_, same) = text(AlertType::GuaranteeDowngraded, facts(reason, Some(false)));
            assert_eq!(plain, same, "{reason}");
            let (_, detail) = text(AlertType::GuaranteeDowngraded, facts(reason, Some(true)));
            assert!(
                detail.contains("The agents' credentials cannot write to the storage"),
                "{reason}: {detail}"
            );
            assert!(detail.contains("agent-options"), "{reason}: {detail}");
            assert!(!detail.contains("Backups continue"), "{reason}: {detail}");
            let lead = plain.split(". ").next().unwrap();
            assert!(detail.starts_with(lead), "{reason}: {detail}");
        }
        let (_, detail) = text(AlertType::GuaranteeDowngraded, facts("lower", Some(true)));
        assert!(
            detail.contains("Measured: host can overwrite or delete."),
            "{detail}"
        );
        let (_, detail) = text(
            AlertType::GuaranteeDowngraded,
            facts("inconclusive", Some(true)),
        );
        assert!(detail.contains("3 times in a row"), "{detail}");
    }

    #[test]
    fn source_instance_gone_texts() {
        assert_eq!(
            alertname(AlertType::SourceInstanceGone),
            "LodestoreSourceInstanceGone"
        );
        let labelled = AlertFacts {
            source_label: Some("VM 101 \u{b7} web".into()),
            ..AlertFacts::default()
        };
        let (title, detail) = text(AlertType::SourceInstanceGone, labelled);
        assert_eq!(
            title,
            "VM 101 \u{b7} web of web-1 is no longer backed up by daily"
        );
        assert!(detail.contains("no longer selects"), "{detail}");
        let (title, _) = text(AlertType::SourceInstanceGone, AlertFacts::default());
        assert_eq!(title, "A source of web-1 is no longer backed up by daily");
        let overdue = AlertFacts {
            source_label: Some("VM 101".into()),
            ..AlertFacts::default()
        };
        assert_eq!(
            text(AlertType::NoRecentBackup, overdue.clone()).0,
            "No recent backup of VM 101 on web-1"
        );
        assert_eq!(
            text(AlertType::BackupFailed, overdue).0,
            "Backup of VM 101 failed on web-1"
        );
    }

    #[test]
    fn titles_and_details() {
        let failed = AlertFacts {
            error: Some("disk full.".into()),
            ..AlertFacts::default()
        };
        assert_eq!(
            text(AlertType::BackupFailed, failed),
            (
                "Backup failed on web-1".into(),
                "Policy daily: disk full.".into()
            )
        );
        let overdue = AlertFacts {
            last_success_at: Some(NOW - 3 * DAY_MS),
            limit_secs: Some(2 * 86_400),
            ..AlertFacts::default()
        };
        let (title, detail) = text(AlertType::NoRecentBackup, overdue);
        assert_eq!(title, "No recent backup on web-1");
        assert!(
            detail.ends_with("Expected at least every 2 days."),
            "{detail}"
        );
        let (title, detail) = text(
            AlertType::AgentOffline,
            AlertFacts {
                last_seen_at: Some(NOW),
                ..AlertFacts::default()
            },
        );
        assert_eq!(title, "web-1 is offline");
        assert!(detail.starts_with("Last contact 2027-"), "{detail}");
        let findings = AlertFacts {
            findings: Some(3),
            ..AlertFacts::default()
        };
        assert_eq!(
            text(AlertType::CheckFailed, findings),
            (
                "Structure check failed on main".into(),
                "3 problems found. Open the report in Integrity checks.".into()
            )
        );
    }

    #[test]
    fn repository_alert_texts() {
        let quarantined = AlertFacts {
            findings: Some(2),
            error: Some("snapshots/ab: decryption failed".into()),
            ..AlertFacts::default()
        };
        let (title, detail) = text(AlertType::SnapshotQuarantined, quarantined);
        assert_eq!(
            title,
            "2 snapshots in main cannot be read; cleanup is stopped"
        );
        assert!(
            detail.ends_with("First: snapshots/ab: decryption failed."),
            "{detail}"
        );
        let unavailable = AlertFacts {
            error: Some("config hash mismatch".into()),
            ..AlertFacts::default()
        };
        let (title, detail) = text(AlertType::RepositoryUnavailable, unavailable);
        assert_eq!(title, "Repository main is unavailable");
        assert!(detail.contains("config hash mismatch."), "{detail}");
    }

    #[test]
    fn agent_security_alert_texts() {
        let conflict = AlertFacts {
            ip: Some("203.0.113.9".into()),
            previous_ip: Some("198.51.100.4".into()),
            ..AlertFacts::default()
        };
        let (title, detail) = text(AlertType::AgentSessionConflict, conflict);
        assert_eq!(title, "Two live agent sessions for web-1");
        assert!(
            detail.contains("from 203.0.113.9 and 198.51.100.4"),
            "{detail}"
        );
        assert!(detail.contains("new join token"), "{detail}");
        let rejected = AlertFacts {
            serial: Some("abc123".into()),
            ip: Some("203.0.113.9".into()),
            ..AlertFacts::default()
        };
        let (title, detail) = text(AlertType::AgentCertificateRejected, rejected);
        assert_eq!(title, "Agent certificate refused for web-1");
        assert!(
            detail.contains("serial abc123 from 203.0.113.9"),
            "{detail}"
        );
        assert!(detail.contains("install.sh --force"), "{detail}");
    }

    #[test]
    fn certificate_texts() {
        let soon = AlertFacts {
            not_after: Some(NOW + 10 * DAY_MS),
            ..AlertFacts::default()
        };
        assert_eq!(
            text(AlertType::CertificateExpiring, soon),
            (
                "Agent certificate on web-1 expires in 10 days".into(),
                "Renews automatically while the agent is online.".into()
            )
        );
        let mut grpc = candidate(
            AlertType::CertificateExpiring,
            AlertFacts {
                not_after: Some(NOW - 1),
                external: Some(false),
                ..AlertFacts::default()
            },
        );
        grpc.cert = Some(CertKind::Grpc);
        assert_eq!(title(&grpc, NOW), "Server gRPC certificate has expired");
        grpc.facts.not_after = Some(NOW + 3 * DAY_MS);
        assert_eq!(
            title(&grpc, NOW),
            "Server gRPC certificate expires in 3 days"
        );
        grpc.facts.not_after = Some(NOW + DAY_MS / 2);
        assert_eq!(
            title(&grpc, NOW),
            "Server gRPC certificate expires in 1 day"
        );
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    use crate::audit::integrity::IntegrityOutcome;

    fn problem(kind: &str, from: i64, to: i64) -> IntegrityProblem {
        IntegrityProblem {
            id: "p".into(),
            kind: kind.into(),
            from,
            to,
            from_at: None,
            to_at: None,
            count: None,
            records: Vec::new(),
            store: Some("s".into()),
            anchor: None,
            other_server: false,
        }
    }

    fn store(change: Option<&str>) -> IntegrityStore {
        IntegrityStore {
            id: "s".into(),
            name: "off\u{202e}site".into(),
            state: Some("partial".into()),
            change: change.map(Into::into),
            can_accept: false,
            since: None,
            detail: Some("Versions could not be listed.".into()),
            anchor_at: None,
            anchor_record: None,
            object_lock: "off".into(),
            versions: Some("refused".into()),
            hidden: 0,
            rejected: 0,
            newer: false,
            strangers: 0,
            old_address: Some("s3://old".into()),
            address: Some("s3://new".into()),
            place: None,
            decision: None,
        }
    }

    fn log(problems: Vec<IntegrityProblem>, overflow: bool) -> AuditIntegrity {
        AuditIntegrity {
            outcome: IntegrityOutcome::Mismatch,
            reasons: Vec::new(),
            checked_at: None,
            next_at: None,
            running: false,
            records: 0,
            confirmed_to: 0,
            unanchored_since: None,
            problems,
            more: false,
            overflow,
            acknowledged: Vec::new(),
            stores: vec![store(None)],
        }
    }

    #[test]
    fn each_problem_of_the_log_has_its_sentence() {
        let cases = [
            ("changed", 4, 4, "Record 4 was changed."),
            ("changed", 4, 9, "Records 4 to 9 were changed."),
            ("columns", 4, 4, "Record 4 is shown differently"),
            (
                "other_log",
                1,
                7,
                "Another log was here before. off site holds",
            ),
            (
                "anchor_gone",
                4,
                4,
                "The anchor for record 4 is gone from off site.",
            ),
        ];
        for (kind, from, to, said) in cases {
            let text = audit_mismatch(&log(vec![problem(kind, from, to)], false));
            assert!(text.contains(said), "{text}");
            assert!(!text.contains("backup"), "{text}");
        }
        let mut other = problem("changed", 4, 4);
        other.other_server = true;
        let text = audit_mismatch(&log(vec![other], false));
        assert!(text.contains("Another copy of this server writes to this bucket."));
        // Breaks past what a check holds are told with nothing else left to show.
        let text = audit_mismatch(&log(Vec::new(), true));
        assert!(
            text.starts_with("More was found wrong than the server can remember"),
            "{text}"
        );
    }

    #[test]
    fn each_change_of_a_repository_has_its_sentence() {
        let cases = [
            (
                "contents",
                "holds another key or other contents than before. The log knows it at s3://old, \
                 and the database now says s3://new.",
            ),
            (
                "key",
                "holds another key or other contents than before. The log knows it at s3://old, \
                 and the database now says s3://new.",
            ),
            (
                "moved",
                "moved to another address. The log knows it at s3://old, and the database now \
                 says s3://new.",
            ),
            ("missing", "is no longer connected."),
            ("unknown", "was added outside Lodestore."),
        ];
        for (change, said) in cases {
            let text = audit_store(&store(Some(change)), false, true);
            assert!(text.starts_with(&format!("off site {said}")), "{text}");
            assert!(text.ends_with(BLOCKED), "{text}");
        }
        let text = audit_store(&store(None), false, false);
        assert!(text.contains("s3:ListBucketVersions"), "{text}");
        assert!(!text.contains(BLOCKED), "{text}");
    }
}
