use std::time::Duration;

use anyhow::Context;
use lodestore_policy::jiff::Timestamp;
use lodestore_policy::{PolicySpec, parse_duration};
use serde::{Deserialize, Serialize};
use sqlx::{AnyConnection, Row};
use utoipa::ToSchema;

use crate::hosts::labels::Label;
use crate::state::AppState;

pub const OFFLINE_AFTER_DEFAULT: Duration = Duration::from_secs(15 * 60);
pub const OFFLINE_AFTER_FLOOR: Duration = Duration::from_secs(5 * 60);
pub const OFFLINE_AFTER_CEILING: Duration = Duration::from_secs(30 * 24 * 3600);
pub const CERT_DAYS_DEFAULT: u32 = 14;
pub const CERT_DAYS_MAX: u32 = 60;
pub const REMINDER_EVERY: Duration = Duration::from_secs(24 * 3600);
/// How long a repository may go without answering for an anchor of the audit log
/// before that is told.
pub const UNCONFIRMED_AFTER: Duration = Duration::from_secs(12 * 3600);

pub const WAL_ARCHIVE_FAILING_DEFAULT: Duration = Duration::from_secs(900);
pub const WAL_ARCHIVE_FAILING_FLOOR: Duration = Duration::from_secs(60);
pub const WAL_ARCHIVE_FAILING_CEILING: Duration = Duration::from_secs(86_400);
pub const PG_WAL_FREE_PCT_DEFAULT: u32 = 20;
pub const PG_WAL_FREE_PCT_FLOOR: u32 = 5;
pub const PG_WAL_FREE_PCT_CEILING: u32 = 90;
pub const WAL_CHAIN_GAP_GRACE_DEFAULT: Duration = Duration::from_secs(900);
pub const WAL_CHAIN_GAP_GRACE_FLOOR: Duration = Duration::from_secs(60);
pub const WAL_CHAIN_GAP_GRACE_CEILING: Duration = Duration::from_secs(86_400);
pub const WAL_CONFLICT_WINDOW: Duration = Duration::from_secs(24 * 3600);
pub const WAL_FACTS_FRESH: Duration = Duration::from_secs(10 * 60);

pub const OFFLINE_AFTER_KEY: &str = "alerts.offline_after_s";
pub const CERT_DAYS_KEY: &str = "alerts.cert_days";
pub const WAL_ARCHIVE_FAILING_KEY: &str = "alerts.wal_archive_failing_s";
pub const PG_WAL_FREE_PCT_KEY: &str = "alerts.pg_wal_free_pct";
pub const WAL_CHAIN_GAP_GRACE_KEY: &str = "alerts.wal_chain_gap_grace_s";

const LIMIT_SLOTS: usize = 9;

pub fn overdue_limit(spec: &PolicySpec, now: Timestamp) -> Option<Duration> {
    if let Some(limit) = spec
        .alerts
        .as_ref()
        .and_then(|a| a.max_age.as_deref())
        .and_then(parse_duration)
    {
        return Some(limit);
    }
    let compiled = spec.schedule.as_ref()?.compile().ok()?;
    let slots = compiled.next_slots(now, LIMIT_SLOTS);
    let gap = slots
        .windows(2)
        .map(|w| w[1].as_second() - w[0].as_second())
        .max()?;
    Some(Duration::from_secs(2 * u64::try_from(gap).ok()?) + compiled.jitter())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum HostState {
    Failed,
    Overdue,
    Offline,
    NotProtected,
    Healthy,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PairFacts {
    pub policy: String,
    pub limit: Option<Duration>,
    pub last_success_ms: Option<i64>,
    pub baseline_ms: i64,
    pub last_failure: Option<(i64, String)>,
    /// The source instance key; empty for files, whose alert keys carry no suffix.
    pub source_ref: String,
    /// The label of the instance, if any snapshot has one.
    pub source_label: Option<String>,
    /// Whether the policy still expects this instance; one that it does not is never overdue.
    pub expected: bool,
    /// When the alert loop first saw that the policy no longer expects this instance.
    pub gone_at_ms: Option<i64>,
    /// When the instance came back inside its gone window; a later departure in that window raises nothing.
    pub returned_at_ms: Option<i64>,
}

impl PairFacts {
    pub fn age_ms(&self, now_ms: i64) -> i64 {
        now_ms - self.last_success_ms.unwrap_or(self.baseline_ms)
    }

    pub fn pair_overdue(&self, now_ms: i64) -> bool {
        self.expected
            && self
                .limit
                .is_some_and(|limit| self.age_ms(now_ms) > limit.as_millis() as i64)
    }

    pub fn pair_failed(&self) -> bool {
        self.last_failure.is_some()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SnapshotFacts {
    pub time_ms: i64,
    pub bytes_total: u64,
    pub bytes_added: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HostFacts {
    pub host_id: String,
    pub hostname: String,
    pub labels: Vec<Label>,
    pub platform: String,
    pub pairs: Vec<PairFacts>,
    pub online: bool,
    pub last_seen_ms: Option<i64>,
    pub cert_not_after_ms: i64,
    pub last_snapshot: Option<SnapshotFacts>,
}

pub fn offline(
    h: &HostFacts,
    now_ms: i64,
    process_started_ms: i64,
    offline_after: Duration,
) -> bool {
    let since = h.last_seen_ms.unwrap_or(0).max(process_started_ms);
    let limit = i64::try_from(offline_after.as_millis()).unwrap_or(i64::MAX);
    !h.online && now_ms - since > limit
}

pub fn host_state(
    h: &HostFacts,
    now_ms: i64,
    process_started_ms: i64,
    offline_after: Duration,
) -> HostState {
    if h.pairs.iter().any(PairFacts::pair_failed) {
        HostState::Failed
    } else if h.pairs.iter().any(|p| p.pair_overdue(now_ms)) {
        HostState::Overdue
    } else if offline(h, now_ms, process_started_ms, offline_after) {
        HostState::Offline
    } else if h
        .pairs
        .iter()
        .any(|p| p.expected && p.limit.is_some() && p.last_success_ms.is_some())
    {
        HostState::Healthy
    } else {
        HostState::NotProtected
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AlertType {
    BackupFailed,
    NoRecentBackup,
    AgentOffline,
    CheckFailed,
    CertificateExpiring,
    AgentUpdateFailed,
    SnapshotQuarantined,
    RepositoryUnavailable,
    AgentSessionConflict,
    AgentCertificateRejected,
    SourceInstanceGone,
    GuaranteeDowngraded,
    HostKeyChanged,
    GuestUnprotected,
    PvePluginMissing,
    IncrementalMismatch,
    WalArchiveFailing,
    PgWalSize,
    WalChainGap,
    WalArchiveConflict,
    AuditLogMismatch,
    AuditLogUnconfirmed,
}

impl AlertType {
    pub fn as_str(self) -> &'static str {
        match self {
            AlertType::BackupFailed => "backup_failed",
            AlertType::NoRecentBackup => "no_recent_backup",
            AlertType::AgentOffline => "agent_offline",
            AlertType::CheckFailed => "check_failed",
            AlertType::CertificateExpiring => "certificate_expiring",
            AlertType::AgentUpdateFailed => "agent_update_failed",
            AlertType::SnapshotQuarantined => "snapshot_quarantined",
            AlertType::RepositoryUnavailable => "repository_unavailable",
            AlertType::AgentSessionConflict => "agent_session_conflict",
            AlertType::AgentCertificateRejected => "agent_certificate_rejected",
            AlertType::SourceInstanceGone => "source_instance_gone",
            AlertType::GuaranteeDowngraded => "guarantee_downgraded",
            AlertType::HostKeyChanged => "host_key_changed",
            AlertType::GuestUnprotected => "guest_unprotected",
            AlertType::PvePluginMissing => "pve_plugin_missing",
            AlertType::IncrementalMismatch => "incremental_mismatch",
            AlertType::WalArchiveFailing => "wal_archive_failing",
            AlertType::PgWalSize => "pg_wal_size",
            AlertType::WalChainGap => "wal_chain_gap",
            AlertType::WalArchiveConflict => "wal_archive_conflict",
            AlertType::AuditLogMismatch => "audit_log_mismatch",
            AlertType::AuditLogUnconfirmed => "audit_log_unconfirmed",
        }
    }

    pub fn parse(text: &str) -> Option<AlertType> {
        Some(match text {
            "backup_failed" => AlertType::BackupFailed,
            "no_recent_backup" => AlertType::NoRecentBackup,
            "agent_offline" => AlertType::AgentOffline,
            "check_failed" => AlertType::CheckFailed,
            "certificate_expiring" => AlertType::CertificateExpiring,
            "agent_update_failed" => AlertType::AgentUpdateFailed,
            "snapshot_quarantined" => AlertType::SnapshotQuarantined,
            "repository_unavailable" => AlertType::RepositoryUnavailable,
            "agent_session_conflict" => AlertType::AgentSessionConflict,
            "agent_certificate_rejected" => AlertType::AgentCertificateRejected,
            "source_instance_gone" => AlertType::SourceInstanceGone,
            "guarantee_downgraded" => AlertType::GuaranteeDowngraded,
            "host_key_changed" => AlertType::HostKeyChanged,
            "guest_unprotected" => AlertType::GuestUnprotected,
            "pve_plugin_missing" => AlertType::PvePluginMissing,
            "incremental_mismatch" => AlertType::IncrementalMismatch,
            "wal_archive_failing" => AlertType::WalArchiveFailing,
            "pg_wal_size" => AlertType::PgWalSize,
            "wal_chain_gap" => AlertType::WalChainGap,
            "wal_archive_conflict" => AlertType::WalArchiveConflict,
            "audit_log_mismatch" => AlertType::AuditLogMismatch,
            "audit_log_unconfirmed" => AlertType::AuditLogUnconfirmed,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    Warning,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::Warning => "warning",
        }
    }

    pub fn parse(text: &str) -> Option<Severity> {
        match text {
            "critical" => Some(Severity::Critical),
            "warning" => Some(Severity::Warning),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AlertState {
    Firing,
    Resolved,
}

impl AlertState {
    pub fn as_str(self) -> &'static str {
        match self {
            AlertState::Firing => "firing",
            AlertState::Resolved => "resolved",
        }
    }

    pub fn parse(text: &str) -> Option<AlertState> {
        match text {
            "firing" => Some(AlertState::Firing),
            "resolved" => Some(AlertState::Resolved),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CertKind {
    Agent,
    Grpc,
}

impl CertKind {
    pub fn as_str(self) -> &'static str {
        match self {
            CertKind::Agent => "agent",
            CertKind::Grpc => "grpc",
        }
    }

    pub fn parse(text: &str) -> Option<CertKind> {
        match text {
            "agent" => Some(CertKind::Agent),
            "grpc" => Some(CertKind::Grpc),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct AlertFacts {
    /// The text of an alert of the audit log, made where the check's result is at hand.
    #[serde(skip)]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_success_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub findings: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guarantee_level: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guarantee_accepted: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guarantee_reason: Option<String>,
    /// The last check found that the agents' credentials cannot write to the storage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_cannot_write: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unchecked_runs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_runs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offered_fingerprint: Option<String>,
    /// The Proxmox node whose plugin is missing or outdated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pve_node: Option<String>,
    /// The cluster of that node; absent for a node outside a cluster.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pve_cluster: Option<String>,
    /// The plugin is installed but not the current one, as opposed to missing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_outdated: Option<bool>,
    /// The disks of a virtual machine whose increments a verification read found wrong.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disks: Option<Vec<String>>,
    /// The PostgreSQL cluster (system identifier) a WAL alert is about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster: Option<String>,
    /// Why the archive of a cluster counts as failing or its chain as broken, as a short code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wal_reason: Option<String>,
    /// The last refusal of a WAL batch by the server, such as `wal_no_physical_policy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wal_refusal: Option<String>,
    /// The last refusal code of the agent's archive helper.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub helper_refusal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pg_wal_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_count: Option<u64>,
    /// How much of the filesystem of `pg_wal` is free, in percent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pg_wal_free_pct: Option<u32>,
    /// How long the stuck archive has been stuck, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wal_age_secs: Option<u64>,
    /// The first missing or conflicting WAL file, or the name that two batches disagree about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wal_file: Option<String>,
    /// The timelines a chain cannot choose between.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timelines: Option<Vec<u32>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Thresholds {
    pub offline_after: Duration,
    pub cert_days: u32,
    pub wal_archive_failing: Duration,
    pub pg_wal_free_pct: u32,
    pub wal_chain_gap_grace: Duration,
}

impl Thresholds {
    pub const DEFAULT: Thresholds = Thresholds {
        offline_after: OFFLINE_AFTER_DEFAULT,
        cert_days: CERT_DAYS_DEFAULT,
        wal_archive_failing: WAL_ARCHIVE_FAILING_DEFAULT,
        pg_wal_free_pct: PG_WAL_FREE_PCT_DEFAULT,
        wal_chain_gap_grace: WAL_CHAIN_GAP_GRACE_DEFAULT,
    };
}

pub async fn load_thresholds(state: &AppState) -> anyhow::Result<Thresholds> {
    read_thresholds(&mut *state.db.pool.acquire().await?).await
}

/// The thresholds as `conn` sees them.
pub(crate) async fn read_thresholds(conn: &mut AnyConnection) -> anyhow::Result<Thresholds> {
    let rows = sqlx::query("SELECT key, value FROM settings WHERE key IN ($1, $2, $3, $4, $5)")
        .bind(OFFLINE_AFTER_KEY)
        .bind(CERT_DAYS_KEY)
        .bind(WAL_ARCHIVE_FAILING_KEY)
        .bind(PG_WAL_FREE_PCT_KEY)
        .bind(WAL_CHAIN_GAP_GRACE_KEY)
        .fetch_all(conn)
        .await
        .context("reading alert thresholds")?;
    let mut out = Thresholds::DEFAULT;
    for row in &rows {
        let key: String = row.try_get("key")?;
        let value: String = row.try_get("value")?;
        match (key.as_str(), value.trim().parse::<u64>()) {
            (OFFLINE_AFTER_KEY, Ok(secs)) => {
                out.offline_after =
                    Duration::from_secs(secs).clamp(OFFLINE_AFTER_FLOOR, OFFLINE_AFTER_CEILING);
            }
            (CERT_DAYS_KEY, Ok(days)) => {
                out.cert_days = u32::try_from(days.clamp(1, u64::from(CERT_DAYS_MAX)))?;
            }
            (WAL_ARCHIVE_FAILING_KEY, Ok(secs)) => {
                out.wal_archive_failing = Duration::from_secs(secs)
                    .clamp(WAL_ARCHIVE_FAILING_FLOOR, WAL_ARCHIVE_FAILING_CEILING);
            }
            (PG_WAL_FREE_PCT_KEY, Ok(pct)) => {
                out.pg_wal_free_pct = u32::try_from(pct.clamp(
                    u64::from(PG_WAL_FREE_PCT_FLOOR),
                    u64::from(PG_WAL_FREE_PCT_CEILING),
                ))?;
            }
            (WAL_CHAIN_GAP_GRACE_KEY, Ok(secs)) => {
                out.wal_chain_gap_grace = Duration::from_secs(secs)
                    .clamp(WAL_CHAIN_GAP_GRACE_FLOOR, WAL_CHAIN_GAP_GRACE_CEILING);
            }
            _ => {}
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use lodestore_policy::parse_yaml;

    use super::*;

    const HOUR: i64 = 3_600_000;
    const NOW_MS: i64 = 1_800_000_000_000;

    fn spec(extra: &str) -> PolicySpec {
        parse_yaml(&format!(
            "apiVersion: lodestore.io/v1alpha1\nkind: BackupPolicy\nmetadata:\n  name: p\n\
             spec:\n  repository: main\n  paths: [/etc]\n{extra}"
        ))
        .unwrap()
        .spec
    }

    fn now() -> Timestamp {
        Timestamp::from_millisecond(NOW_MS).unwrap()
    }

    fn pair(limit: Option<u64>, success_ago_h: Option<i64>) -> PairFacts {
        PairFacts {
            policy: "p".into(),
            limit: limit.map(|h| Duration::from_secs(h * 3600)),
            last_success_ms: success_ago_h.map(|h| NOW_MS - h * HOUR),
            baseline_ms: NOW_MS - HOUR,
            last_failure: None,
            source_ref: String::new(),
            source_label: None,
            expected: true,
            gone_at_ms: None,
            returned_at_ms: None,
        }
    }

    fn host(pairs: Vec<PairFacts>, online: bool, seen_ago_h: i64) -> HostFacts {
        HostFacts {
            host_id: "h".into(),
            hostname: "h".into(),
            labels: vec![],
            platform: "linux / x86_64".into(),
            pairs,
            online,
            last_seen_ms: Some(NOW_MS - seen_ago_h * HOUR),
            cert_not_after_ms: NOW_MS + 100 * 24 * HOUR,
            last_snapshot: None,
        }
    }

    fn state(h: &HostFacts) -> HostState {
        host_state(h, NOW_MS, 0, OFFLINE_AFTER_DEFAULT)
    }

    #[test]
    fn daily_limit_is_two_days() {
        let limit = overdue_limit(&spec("  schedule:\n    cron: 0 2 * * *\n"), now()).unwrap();
        assert_eq!(limit, Duration::from_secs(48 * 3600 + 15 * 60));
        let tight = overdue_limit(
            &spec("  schedule:\n    cron: 0 2 * * *\n    jitter: 0m\n"),
            now(),
        )
        .unwrap();
        assert_eq!(tight, Duration::from_secs(48 * 3600));
    }

    #[test]
    fn weekdays_limit_covers_weekend() {
        let limit = overdue_limit(
            &spec("  schedule:\n    cron: 0 2 * * 1-5\n    jitter: 0m\n"),
            now(),
        )
        .unwrap();
        assert_eq!(limit, Duration::from_secs(6 * 86_400));
    }

    #[test]
    fn max_age_overrides() {
        let limit = overdue_limit(
            &spec("  schedule:\n    cron: 0 2 * * *\n  alerts:\n    maxAge: 36h\n"),
            now(),
        )
        .unwrap();
        assert_eq!(limit, Duration::from_secs(36 * 3600));
        let manual = overdue_limit(&spec("  alerts:\n    maxAge: 3d\n"), now()).unwrap();
        assert_eq!(manual, Duration::from_secs(3 * 86_400));
    }

    #[test]
    fn manual_policy_has_no_limit() {
        assert_eq!(overdue_limit(&spec(""), now()), None);
    }

    #[test]
    fn state_priority() {
        let mut failed = pair(Some(48), Some(100));
        failed.last_failure = Some((NOW_MS, "boom".into()));
        let overdue = pair(Some(48), Some(100));
        let fresh = pair(Some(48), Some(1));

        let all = host(vec![failed.clone(), overdue.clone()], false, 100);
        assert_eq!(state(&all), HostState::Failed);
        let late = host(vec![overdue, fresh.clone()], false, 100);
        assert_eq!(state(&late), HostState::Overdue);
        let gone = host(vec![fresh.clone()], false, 100);
        assert_eq!(state(&gone), HostState::Offline);
        let none = host(vec![], true, 0);
        assert_eq!(state(&none), HostState::NotProtected);
        let manual = host(vec![pair(None, Some(1))], true, 0);
        assert_eq!(state(&manual), HostState::NotProtected);
        let first_run = host(vec![pair(Some(48), None)], true, 0);
        assert_eq!(state(&first_run), HostState::NotProtected);
        let ok = host(vec![fresh], true, 0);
        assert_eq!(state(&ok), HostState::Healthy);
    }

    #[test]
    fn gone_instances_do_not_make_a_host_healthy() {
        let mut gone = pair(Some(48), Some(1));
        gone.source_ref = "vm/a".into();
        gone.expected = false;
        let stub = PairFacts {
            source_ref: String::new(),
            ..pair(Some(48), None)
        };
        assert_eq!(
            state(&host(vec![gone.clone(), stub], true, 0)),
            HostState::NotProtected
        );
        gone.expected = true;
        assert_eq!(state(&host(vec![gone], true, 0)), HostState::Healthy);
    }

    #[test]
    fn restart_grace() {
        let h = host(vec![pair(Some(48), Some(1))], false, 3);
        let minute = 60_000;
        assert!(!offline(&h, NOW_MS, NOW_MS - minute, OFFLINE_AFTER_DEFAULT));
        assert!(offline(
            &h,
            NOW_MS,
            NOW_MS - 20 * minute,
            OFFLINE_AFTER_DEFAULT
        ));
        let online = host(vec![], true, 3);
        assert!(!offline(&online, NOW_MS, 0, OFFLINE_AFTER_DEFAULT));
    }
}
