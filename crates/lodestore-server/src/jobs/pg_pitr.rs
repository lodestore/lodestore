//! Point-in-time restore of a PostgreSQL cluster into a new folder. The target is checked against
//! the facts the server read itself, before there is a job; the list of files an accepted one
//! restores from is kept beside the job. The client names a host, a cluster and a target, never
//! snapshots, files or settings.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use anyhow::Context;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use lodestore_format::index::parse_hex32;
use lodestore_format::pb;
use lodestore_format::pg_chain::{ChainFacts, Gap, Target, TargetPlan, TargetRefusal, plan_target};
use lodestore_format::pg_physical::Lsn;
use lodestore_format::source;
use lodestore_format::store::probe::is_invisible_format;
use lodestore_policy::jiff::Timestamp;
use lodestore_policy::jiff::civil::DateTime;
use lodestore_proto::agent::v1::restore_spec::Target as SpecTarget;
use lodestore_proto::agent::v1::{
    ConflictPolicy, PgPitrAction, PgPitrResult, PgPitrState, PgPitrTarget, PgPitrTargetKind,
    RestoreSpec,
};
use prost::Message;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use tokio::sync::Semaphore;
use utoipa::ToSchema;

use super::api::RestoreCreated;
use super::db_restore::MAX_MANIFEST_BYTES;
use super::restore::{RestoreRecord, conflict_name, insert_restore_job_as};
use crate::alerts::text::duration;
use crate::auth::tokens::{RestoreDb, Scope, Scoped};
use crate::browse::tree::{read_error, reader};
use crate::catalog::pg_chain::{
    ChainIndex, PgOtherHostDto, known_cluster, known_segments, load_chain, other_hosts,
    unchecked_batches, unread_snapshots,
};
use crate::db::now_ms;
use crate::error::{ApiError, ErrorBody, ErrorCode};
use crate::grpc::registry::CAP_PG_PITR;
use crate::maintenance::attest::verify::repo_locks;
use crate::sources::{self, DbType, parse_capabilities};
use crate::state::AppState;

const PURPOSE: &str = "restore a PostgreSQL cluster";

/// The folder the server puts a cluster into when the request names none.
pub const PITR_ROOT: &str = "/var/lib/lodestore-pitr";
/// The longest folder whose unix socket, `<dir>/run/.s.PGSQL.<port>`, fits the 107 bytes of an
/// address.
pub const MAX_PITR_DIR: usize = 88;
const MAX_POINT_NAME: usize = 63;
/// The most of the PostgreSQL log a job keeps, in bytes and in lines.
pub const MAX_LOG_TAIL: usize = 16 << 10;
pub const MAX_LOG_LINES: usize = 50;

/// Facts of a stream and a plan of up to a million files are read and computed for every request.
static PLANNING: Semaphore = Semaphore::const_new(2);

/// How long an uploaded WAL batch may wait for its check before `latest` is refused. A batch
/// arrives every minute at `archive_timeout = 60s`, so a fresh one is nearly always there.
const CHECK_GRACE_MS: i64 = 10 * 60 * 1000;

/// What still works when the end of the archive is not known, which can stay so for ever.
const WITHOUT_THE_END: &str = "To restore without waiting, name the timeline (target.timeline in \
     the API) and ask for a WAL position or a time.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum PgPitrKindDto {
    /// The end of the archived WAL.
    Latest,
    /// The end of the base backup.
    Immediate,
    /// A moment, in `time`.
    Time,
    /// A WAL position, in `lsn`.
    Lsn,
    /// A restore point made with `pg_create_restore_point`, in `name`.
    Name,
}

impl PgPitrKindDto {
    fn as_str(self) -> &'static str {
        match self {
            Self::Latest => "latest",
            Self::Immediate => "immediate",
            Self::Time => "time",
            Self::Lsn => "lsn",
            Self::Name => "name",
        }
    }

    fn proto(self) -> PgPitrTargetKind {
        match self {
            Self::Latest => PgPitrTargetKind::Latest,
            Self::Immediate => PgPitrTargetKind::Immediate,
            Self::Time => PgPitrTargetKind::Time,
            Self::Lsn => PgPitrTargetKind::Lsn,
            Self::Name => PgPitrTargetKind::Name,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum PgPitrActionDto {
    /// The cluster stays read-only at the target.
    Pause,
    /// The cluster opens for writes.
    Promote,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PgPitrTargetBody {
    pub kind: PgPitrKindDto,
    /// For `time`: RFC 3339 with an offset from UTC, to the microsecond at most.
    pub time: Option<String>,
    /// For `lsn`: as PostgreSQL writes it, like `0/3000060`.
    pub lsn: Option<String>,
    /// For `name`: the name of the restore point, at most 63 bytes.
    pub name: Option<String>,
    /// The line of WAL to follow; needed when the archive holds more than one.
    pub timeline: Option<u32>,
    /// For `latest` only: `gap.name` of a `pitr_latest_before_gap` refusal, to restore up to that
    /// hole although the archive goes on after it.
    pub accept_gap: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PgPitrBody {
    /// The host the cluster was backed up on.
    pub host_id: String,
    /// The system identifier of the cluster, decimal.
    pub sysid: String,
    pub target: PgPitrTargetBody,
    /// What the cluster does at the target; `pause` when absent. Not for `latest`.
    pub action: Option<PgPitrActionDto>,
    /// The host to restore onto; `host_id` when absent.
    pub target_host_id: Option<String>,
    /// A new folder on that host; a folder under `/var/lib/lodestore-pitr` when absent.
    pub directory: Option<String>,
    /// The port of the restored cluster; the agent picks a free one when absent.
    #[schema(minimum = 1024, maximum = 65535)]
    pub port: Option<u32>,
}

/// What a restore of a cluster was asked for and what was planned for it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PgPitrRecord {
    pub sysid: String,
    pub target_kind: String,
    /// The time, position or name of the target; absent for `latest` and `immediate`.
    pub target_value: Option<String>,
    pub timeline: u32,
    pub accepted_gap: Option<String>,
    pub action: String,
    pub stop_lsn: String,
    pub min_end_lsn: String,
    pub end_lsn: String,
    pub end_time_ms: i64,
    pub directory: String,
    pub port: u16,
    pub base_time_ms: i64,
    pub files: u64,
    pub wal_bytes: u64,
    pub other_hosts: Vec<PgOtherHostDto>,
    /// Absent in jobs recorded before it was, and when the source host no longer lists the cluster.
    #[serde(default)]
    pub source_port: Option<u16>,
}

/// The point-in-time restore a job runs.
#[derive(Serialize, ToSchema)]
pub struct PgPitrInfo {
    pub sysid: String,
    /// `latest`, `immediate`, `time`, `lsn` or `name`.
    pub target_kind: String,
    /// The time, position or name of the target; absent for `latest` and `immediate`.
    pub target_value: Option<String>,
    pub timeline: u32,
    /// The missing WAL file the user accepted to stop before.
    pub accepted_gap: Option<String>,
    /// `pause` or `promote`.
    pub action: String,
    /// Where the base backup ended.
    pub stop_lsn: String,
    /// A recovery that ends before this has not reached the target.
    pub min_end_lsn: String,
    /// Where the planned WAL ends.
    pub end_lsn: String,
    /// RFC 3339 UTC, approximate: when the planned WAL ends.
    pub end_time: String,
    pub directory: String,
    /// 0 when the agent picks a free port.
    pub port: u16,
    /// RFC 3339 UTC: the time of the base backup.
    pub base_time: String,
    /// WAL and history files the restore downloads.
    pub files: u64,
    pub wal_bytes: u64,
    /// Other hosts with WAL of this cluster in the repository when the restore was started.
    pub other_hosts: Vec<PgOtherHostDto>,
    /// The port the source host runs the cluster on, as its agent last listed it.
    pub source_port: Option<u16>,
}

fn rfc3339(ms: i64) -> String {
    Timestamp::from_millisecond(ms)
        .map(|t| t.to_string())
        .unwrap_or_default()
}

impl From<PgPitrRecord> for PgPitrInfo {
    fn from(r: PgPitrRecord) -> Self {
        PgPitrInfo {
            sysid: r.sysid,
            target_kind: r.target_kind,
            target_value: r.target_value,
            timeline: r.timeline,
            accepted_gap: r.accepted_gap,
            action: r.action,
            stop_lsn: r.stop_lsn,
            min_end_lsn: r.min_end_lsn,
            end_lsn: r.end_lsn,
            end_time: rfc3339(r.end_time_ms),
            directory: r.directory,
            port: r.port,
            base_time: rfc3339(r.base_time_ms),
            files: r.files,
            wal_bytes: r.wal_bytes,
            other_hosts: r.other_hosts,
            source_port: r.source_port,
        }
    }
}

/// The files of one WAL batch a plan takes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredBatch {
    pub snapshot: String,
    pub files: Vec<String>,
}

/// The composition of a plan beyond its base, which the job itself names.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredPlan {
    /// The timelines of the line, from the oldest ancestor to the target's.
    pub path: Vec<u32>,
    /// In the order of the first WAL file each batch gives.
    pub wal: Vec<StoredBatch>,
}

pub async fn load_plan(state: &AppState, job_id: &str) -> anyhow::Result<Option<StoredPlan>> {
    sqlx::query("SELECT plan_json FROM pg_pitr_plans WHERE job_id = $1")
        .bind(job_id)
        .fetch_optional(&state.db.pool)
        .await?
        .map(|row| {
            serde_json::from_str(&row.try_get::<String, _>("plan_json")?)
                .context("a stored restore plan is not readable")
        })
        .transpose()
}

/// The last twelve hex digits of a job id, for the folder and the unit of its restore. Not the
/// first ones: those of a UUIDv7 are its time, the same for jobs made together.
pub fn short_id(job_id: &str) -> Option<&str> {
    job_id
        .get(job_id.len().checked_sub(12)?..)
        .filter(|tail| tail.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// What became of the copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PgPitrStateDto {
    NotStarted,
    /// The copy runs, read-only at the target.
    Paused,
    /// The copy runs and accepts writes.
    Promoted,
    Stopped,
    /// The agent could not stop the copy: it may still run.
    Running,
}

/// What the agent reports about the copy it started. The folder and the commands are the
/// server's own; the rest is the agent's claim, bounded.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct PgPitrResultDto {
    pub directory: String,
    /// 0 when the agent reports no port.
    pub port: u16,
    /// The last position replayed; empty when PostgreSQL reported none.
    pub reached_lsn: String,
    /// RFC 3339 UTC: the time of the record recovery stopped at; absent when PostgreSQL prints
    /// none.
    pub reached_time: Option<String>,
    pub timeline: u32,
    pub state: PgPitrStateDto,
    /// Stops the copy; absent when it does not run.
    pub stop_command: Option<String>,
    /// Removes the folder of the copy.
    pub remove_command: String,
    /// The last lines of the PostgreSQL log.
    pub log_tail: String,
}

/// The report of a finished job as it is stored. `record` is what the server asked for: nothing
/// the agent says reaches a command.
pub fn pitr_result(report: &PgPitrResult, job_id: &str, record: &PgPitrRecord) -> PgPitrResultDto {
    // a state the server can't read may be a copy that runs
    let state = match PgPitrState::try_from(report.state) {
        Ok(PgPitrState::NotStarted) => PgPitrStateDto::NotStarted,
        Ok(PgPitrState::Paused) => PgPitrStateDto::Paused,
        Ok(PgPitrState::Promoted) => PgPitrStateDto::Promoted,
        Ok(PgPitrState::Stopped) => PgPitrStateDto::Stopped,
        _ => PgPitrStateDto::Running,
    };
    let stop_command = match state {
        PgPitrStateDto::NotStarted | PgPitrStateDto::Stopped => None,
        _ => short_id(job_id).map(|id| format!("systemctl stop lodestore-pitr-{id}")),
    };
    PgPitrResultDto {
        directory: record.directory.clone(),
        port: u16::try_from(report.port).unwrap_or(0),
        reached_lsn: Lsn::parse(&report.reached_lsn)
            .map(|lsn| lsn.to_string())
            .unwrap_or_default(),
        reached_time: report
            .reached_time
            .parse::<Timestamp>()
            .ok()
            .map(|at| at.to_string()),
        timeline: report.timeline,
        state,
        stop_command,
        remove_command: format!("rm -rf {}", record.directory),
        log_tail: clip_log_tail(&report.log_tail),
    }
}

/// Text of the agent without what could reorder or hide a part of it: control characters other
/// than line breaks and tabs, direction overrides and characters of no width.
pub fn plain_text(raw: &str) -> String {
    raw.chars()
        .filter(|&c| !(c.is_control() || is_invisible_format(c)) || matches!(c, '\n' | '\t'))
        .collect()
}

/// The end of a log as [`plain_text`].
fn clip_log_tail(raw: &str) -> String {
    let clean = plain_text(raw);
    let clean = clean.trim_end_matches('\n');
    let tail = &clean[clean.ceil_char_boundary(clean.len().saturating_sub(MAX_LOG_TAIL))..];
    match tail.rmatch_indices('\n').nth(MAX_LOG_LINES - 1) {
        Some((at, _)) => &tail[at + 1..],
        None => tail,
    }
    .to_owned()
}

/// The hole in the archived WAL a restore to the latest position would stop before.
#[derive(Debug, Serialize, ToSchema)]
pub struct PgPitrGapDto {
    /// The first WAL file that is missing or can't be used; `accept_gap` takes it.
    pub name: String,
    /// Where the WAL before the hole ends.
    pub after_lsn: String,
    /// RFC 3339 UTC, approximate: the last moment that can be restored before the hole.
    pub from_time: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PgPitrErrorBody {
    pub code: String,
    pub message: String,
    /// Only with `pitr_latest_before_gap`.
    pub gap: Option<PgPitrGapDto>,
    /// Only with `pitr_timeline_ambiguous`: the timelines `target.timeline` can be.
    pub timelines: Option<Vec<u32>>,
}

pub enum PitrFailure {
    Api(ApiError),
    /// A 422 that says what to send instead.
    Choice(&'static str, Box<PgPitrErrorBody>),
}

impl<E: Into<ApiError>> From<E> for PitrFailure {
    fn from(e: E) -> Self {
        PitrFailure::Api(e.into())
    }
}

impl IntoResponse for PitrFailure {
    fn into_response(self) -> Response {
        match self {
            PitrFailure::Api(e) => e.into_response(),
            PitrFailure::Choice(code, body) => {
                let status = StatusCode::UNPROCESSABLE_ENTITY;
                let mut response = (status, Json(*body)).into_response();
                response.extensions_mut().insert(ErrorCode(code));
                response
            }
        }
    }
}

fn choice(
    code: &'static str,
    message: String,
    gap: Option<PgPitrGapDto>,
    timelines: Option<Vec<u32>>,
) -> PitrFailure {
    let body = PgPitrErrorBody {
        code: code.to_owned(),
        message,
        gap,
        timelines,
    };
    PitrFailure::Choice(code, Box::new(body))
}

fn refused(code: &'static str, message: impl Into<String>) -> ApiError {
    ApiError::Unprocessable(code, message.into())
}

/// The target of a request as the model and the agent take it.
struct Asked {
    kind: PgPitrKindDto,
    target: Target,
    timeline: Option<u32>,
    time: String,
    lsn: String,
    name: String,
    action: PgPitrAction,
}

fn parse_time(text: &str) -> Result<Timestamp, ApiError> {
    let invalid = || {
        refused(
            "pitr_target_invalid",
            "The time can't be read. Write it like 2026-12-18T09:39:00Z, to the microsecond at \
             most.",
        )
    };
    match text.parse::<Timestamp>() {
        Ok(at) if at.subsec_nanosecond() % 1000 == 0 => Ok(at),
        Err(_) if text.parse::<DateTime>().is_ok() => Err(refused(
            "pitr_time_without_offset",
            "The time needs an offset from UTC, like 2026-12-18T09:39:00Z or \
             2026-12-18T11:39:00+02:00.",
        )),
        _ => Err(invalid()),
    }
}

fn parse_asked(
    target: PgPitrTargetBody,
    action: Option<PgPitrActionDto>,
) -> Result<Asked, ApiError> {
    let kind = target.kind;
    let invalid = |message: &str| refused("pitr_target_invalid", message);
    let unused = |message: String| ApiError::BadRequest("validation", message);
    for (field, given, takes) in [
        ("time", target.time.is_some(), PgPitrKindDto::Time),
        ("lsn", target.lsn.is_some(), PgPitrKindDto::Lsn),
        ("name", target.name.is_some(), PgPitrKindDto::Name),
        (
            "accept_gap",
            target.accept_gap.is_some(),
            PgPitrKindDto::Latest,
        ),
    ] {
        if given && kind != takes {
            return Err(unused(format!(
                "A target of kind {} takes no {field}.",
                kind.as_str()
            )));
        }
    }
    let (mut time, mut lsn, mut name) = (String::new(), String::new(), String::new());
    let model = match kind {
        PgPitrKindDto::Latest => {
            let segment = |name: &str| {
                name.len() == 24 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F'))
            };
            if target.accept_gap.as_deref().is_some_and(|g| !segment(g)) {
                return Err(unused(
                    "accept_gap is the name of the missing WAL file, from gap.name.".into(),
                ));
            }
            Target::Latest {
                accept_gap: target.accept_gap,
            }
        }
        PgPitrKindDto::Immediate => Target::Immediate,
        PgPitrKindDto::Time => {
            let at = parse_time(
                &target
                    .time
                    .ok_or_else(|| invalid("A target of kind time needs time."))?,
            )?;
            time = at.strftime("%Y-%m-%d %H:%M:%S.%6f+00:00").to_string();
            Target::Time(at.as_millisecond())
        }
        PgPitrKindDto::Lsn => {
            let at =
                target.lsn.as_deref().and_then(Lsn::parse).ok_or_else(|| {
                    invalid("Write the position as PostgreSQL does, like 0/3000060.")
                })?;
            lsn = at.to_string();
            Target::Lsn(at)
        }
        PgPitrKindDto::Name => {
            name = target
                .name
                .filter(|n| {
                    !n.is_empty() && n.len() <= MAX_POINT_NAME && !n.chars().any(char::is_control)
                })
                .ok_or_else(|| {
                    invalid(
                        "Give the name of a restore point: 1 to 63 bytes without control \
                         characters.",
                    )
                })?;
            Target::Name
        }
    };
    let action = match (kind, action) {
        (PgPitrKindDto::Latest, Some(_)) => {
            return Err(refused(
                "pitr_action_not_applicable",
                "A restore to the latest position always opens the cluster for writes. Leave the \
                 action out.",
            ));
        }
        (PgPitrKindDto::Latest, None) | (_, Some(PgPitrActionDto::Promote)) => {
            PgPitrAction::Promote
        }
        _ => PgPitrAction::Pause,
    };
    Ok(Asked {
        kind,
        target: model,
        timeline: target.timeline,
        time,
        lsn,
        name,
        action,
    })
}

fn ambiguous(selected: Option<u32>, others: &[u32], no_history: &[u32]) -> PitrFailure {
    let mut message = "The archive holds more than one line of WAL.".to_owned();
    if let Some(selected) = selected {
        let left: Vec<String> = others
            .iter()
            .filter(|&&t| t != selected)
            .map(u32::to_string)
            .collect();
        if !left.is_empty() {
            message += &format!(
                " Without a choice, this restore would follow timeline {selected} and leave out \
                 timeline {}.",
                left.join(", ")
            );
        }
        if others.contains(&selected) {
            message += &format!(
                " Timeline {selected} also has WAL from before it branched off, which this \
                 restore can't use."
            );
        }
    }
    for tli in no_history {
        message += &format!(
            " The file {tli:08X}.history is missing or was archived with different contents, so \
             timeline {tli} can't be chosen until it is fixed."
        );
    }
    if !no_history.is_empty() {
        message += " Until then, a copy of this cluster that is opened for writes may take the \
                    same timeline number.";
    }
    let timelines: BTreeSet<u32> = selected
        .into_iter()
        .chain(others.iter().copied())
        .filter(|t| !no_history.contains(t))
        .collect();
    message += if timelines.is_empty() {
        " Put the missing .history file back into the archive."
    } else {
        " Choose the timeline to restore."
    };
    choice(
        "pitr_timeline_ambiguous",
        message,
        None,
        Some(timelines.into_iter().collect()),
    )
}

fn before_gap(gap: Gap) -> PitrFailure {
    let from_time = rfc3339(gap.from_time_ms);
    let message = format!(
        "WAL file {} is missing or can't be used and the archive has newer WAL, so a restore to \
         the latest position would end at {from_time}. Confirm this gap to restore up to that \
         moment, or choose an earlier target.",
        gap.name
    );
    let dto = PgPitrGapDto {
        name: gap.name,
        after_lsn: gap.after_lsn.to_string(),
        from_time,
    };
    choice("pitr_latest_before_gap", message, Some(dto), None)
}

fn refusal(why: TargetRefusal, timeline: Option<u32>) -> PitrFailure {
    let (code, message) = match why {
        TargetRefusal::TimelineAmbiguous {
            selected,
            others,
            no_history,
        } => return ambiguous(selected, &others, &no_history),
        TargetRefusal::LatestBeforeGap(gap) => return before_gap(gap),
        TargetRefusal::UnknownTimeline => (
            "pitr_unknown_timeline",
            format!(
                "Timeline {} has no usable .history file in the archive. Choose another timeline.",
                timeline.unwrap_or_default()
            ),
        ),
        TargetRefusal::HistoryInDoubt { tli } => (
            "pitr_history_in_doubt",
            format!(
                "This restore needs WAL of timeline {tli}, and the archive has two different \
                 pasts for it: {tli:08X}.history has two contents or contradicts the .history \
                 file of the timeline restored to. Two copies of the cluster took the same \
                 number, so their WAL can't be told apart. Choose a target that can start from \
                 a base backup taken after timeline {tli}."
            ),
        ),
        TargetRefusal::InGap(gap) => (
            "pitr_target_in_gap",
            format!(
                "The archived WAL has a hole at the target: {} is missing or can't be used. \
                 Choose a moment before {} or after {}.",
                gap.name,
                rfc3339(gap.from_time_ms),
                rfc3339(gap.to_time_ms)
            ),
        ),
        TargetRefusal::OutsideWindow => (
            "pitr_target_outside_window",
            "The target is outside the recovery window of this cluster. Choose a target inside \
             the window."
                .to_owned(),
        ),
        TargetRefusal::BaseNotRestorable => (
            "pitr_base_not_restorable",
            "No base backup of this cluster has the WAL it needs for this target. Choose a later \
             target, or wait for a base backup and its WAL to be archived."
                .to_owned(),
        ),
        TargetRefusal::TooLarge { files } => (
            "pitr_plan_too_large",
            format!(
                "This restore needs {files} WAL files, more than the server plans at once. Take \
                 a new base backup and restore to a target after it."
            ),
        ),
    };
    refused(code, message).into()
}

/// Whether the cluster may be restored into `dir`: a new folder below one of the folders the
/// host allows, spelled so that it needs no quoting and no resolving. The agent checks again.
fn check_directory(dir: &str, roots: &[String]) -> bool {
    let path = Path::new(dir);
    let spelled = dir.len() <= MAX_PITR_DIR
        && dir
            .strip_prefix('/')
            .is_some_and(|rest| rest.split('/').all(|part| !matches!(part, "" | "." | "..")))
        && dir
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b));
    let mut roots = roots.iter().filter(|r| r.starts_with('/')).map(Path::new);
    spelled && roots.clone().all(|root| path != root) && roots.any(|root| path.starts_with(root))
}

/// The host a cluster is restored onto.
struct Onto {
    hostname: String,
    pitr_roots: Vec<String>,
}

/// Refuses a host that can't run the restore of a cluster of `source`: its repository, the
/// architecture its data directory was made on and the capability of its agent.
async fn onto(
    state: &AppState,
    host_id: &str,
    repository_id: &str,
    source: (&str, &str),
) -> Result<Onto, ApiError> {
    let row = sqlx::query(
        "SELECT hostname, repository_id, arch, capabilities_json, facts_json FROM agents \
         WHERE id = $1 AND status <> 'revoked'",
    )
    .bind(host_id)
    .fetch_optional(&state.db.pool)
    .await?
    .ok_or_else(|| ApiError::NotFound("The host was not found.".into()))?;
    let hostname: String = row.try_get("hostname")?;
    let (source_hostname, source_arch) = source;
    if row.try_get::<String, _>("repository_id")? != repository_id {
        return Err(refused(
            "pitr_other_repository",
            format!(
                "{hostname} writes to another repository than {source_hostname}. Choose a host \
                 of the same repository."
            ),
        ));
    }
    let arch: String = row.try_get("arch")?;
    if arch != source_arch {
        return Err(refused(
            "pitr_arch_mismatch",
            format!(
                "{hostname} is {arch} and the cluster was backed up on {source_arch}. A data \
                 directory runs only on the architecture it was made on."
            ),
        ));
    }
    let capabilities: Option<String> = row.try_get("capabilities_json")?;
    if !parse_capabilities(capabilities.as_deref())
        .iter()
        .any(|c| c == CAP_PG_PITR)
    {
        return Err(refused(
            "restore_agent_outdated",
            format!("Update the agent on {hostname} to restore a PostgreSQL cluster to it."),
        ));
    }
    let facts: Option<String> = row.try_get("facts_json")?;
    let pitr_roots = facts
        .and_then(|json| serde_json::from_str::<serde_json::Value>(&json).ok())
        .and_then(|facts| {
            serde_json::from_value(facts.get("restore")?.get("pitr_roots")?.clone()).ok()
        })
        .unwrap_or_default();
    Ok(Onto {
        hostname,
        pitr_roots,
    })
}

/// The folder of the restore: the one asked for, or `short` under [`PITR_ROOT`].
fn folder(asked: Option<String>, short: &str, onto: &Onto) -> Result<String, ApiError> {
    let asked = asked.filter(|dir| !dir.is_empty());
    let code = if asked.is_some() {
        "pitr_directory_not_allowed"
    } else {
        "pitr_directory_required"
    };
    let dir = asked.unwrap_or_else(|| format!("{PITR_ROOT}/{short}"));
    if check_directory(&dir, &onto.pitr_roots) {
        return Ok(dir);
    }
    let hostname = &onto.hostname;
    Err(refused(
        code,
        if onto.pitr_roots.is_empty() {
            format!(
                "{hostname} allows no folder for PostgreSQL clusters. Add one to \
                 restore.allowed_restore_roots in the agent's agent.yaml."
            )
        } else {
            format!(
                "{hostname} can't restore a cluster into that folder. Give a new folder under \
                 {}: an absolute path of letters, digits, \".\", \"_\", \"-\" and \"/\", at most \
                 {MAX_PITR_DIR} bytes.",
                onto.pitr_roots.join(", ")
            )
        },
    ))
}

/// The plan of the model, and the gap it was accepted over. `accept_gap` counts only while the
/// hole the user saw is still the first one; `plan_target` alone says whether a target is met.
fn plan_with_gap(
    facts: &ChainFacts,
    known: &[(u32, u64)],
    timeline: Option<u32>,
    target: &Target,
) -> Result<(TargetPlan, Option<String>), TargetRefusal> {
    let Target::Latest {
        accept_gap: Some(seen),
    } = target
    else {
        return plan_target(facts, known, timeline, target).map(|plan| (plan, None));
    };
    match plan_target(facts, known, timeline, &Target::Latest { accept_gap: None }) {
        Err(TargetRefusal::LatestBeforeGap(gap)) if gap.name == *seen => {
            plan_target(facts, known, timeline, target).map(|plan| (plan, Some(gap.name)))
        }
        other => other.map(|plan| (plan, None)),
    }
}

/// An accepted plan, with the snapshots its ids stand for.
struct Planned {
    plan: TargetPlan,
    accepted_gap: Option<String>,
    stored: String,
    base: String,
    base_time_ms: i64,
}

fn stored_plan(plan: &TargetPlan, batches: &[String]) -> anyhow::Result<StoredPlan> {
    let mut wal: Vec<StoredBatch> = Vec::new();
    let mut at: HashMap<u32, usize> = HashMap::new();
    for (name, batch) in plan.files.iter().chain(&plan.histories) {
        let n = match at.get(batch) {
            Some(&n) => n,
            None => {
                let snapshot = batches
                    .get(*batch as usize)
                    .context("a plan names a batch the stream does not have")?;
                wal.push(StoredBatch {
                    snapshot: snapshot.clone(),
                    files: Vec::new(),
                });
                at.insert(*batch, wal.len() - 1);
                wal.len() - 1
            }
        };
        wal.get_mut(n)
            .context("a plan batch is out of range")?
            .files
            .push(name.clone());
    }
    Ok(StoredPlan {
        path: plan.path.clone(),
        wal,
    })
}

fn compose(
    facts: &ChainFacts,
    index: &ChainIndex,
    known: &[(u32, u64)],
    timeline: Option<u32>,
    target: &Target,
) -> Result<Planned, PitrFailure> {
    let (plan, accepted_gap) =
        plan_with_gap(facts, known, timeline, target).map_err(|why| refusal(why, timeline))?;
    let stored =
        serde_json::to_string(&stored_plan(&plan, &index.batches).map_err(ApiError::Internal)?)
            .map_err(anyhow::Error::from)?;
    let at = plan.base as usize;
    let (base, fact) = index
        .bases
        .get(at)
        .zip(facts.bases.get(at))
        .context("a plan names a base the stream does not have")?;
    Ok(Planned {
        stored,
        base: base.clone(),
        base_time_ms: fact.time_ms,
        plan,
        accepted_gap,
    })
}

/// Where the source host runs the cluster, to name it by.
async fn source_port(state: &AppState, host_id: &str, sysid: u64) -> anyhow::Result<Option<u16>> {
    let sysid = sysid.to_string();
    Ok(sources::load(state, host_id).await?.and_then(|stored| {
        let servers = stored.discovery.servers;
        let cluster = servers
            .iter()
            .find(|s| s.kind == DbType::Postgres && s.server_id == sysid);
        cluster.map(|s| s.port)
    }))
}

/// The major version the base was taken with, and the part of its manifest the agent checks.
async fn base_manifest(
    state: &AppState,
    repository_id: &str,
    snapshot: &str,
    sysid: u64,
) -> Result<(u32, Vec<u8>), ApiError> {
    let unreadable = || {
        refused(
            "pitr_base_not_restorable",
            "The manifest of the base backup can't be used. Choose a later target.",
        )
    };
    let id = parse_hex32(snapshot).ok_or_else(unreadable)?;
    let repository = reader(state, repository_id).await.map_err(read_error)?;
    let manifest = repository.snapshot(&id).await.map_err(read_error)?;
    let (key, meta) = source::decode(manifest.source.as_ref()).map_err(|_| unreadable())?;
    if key.as_str() != format!("postgres-cluster/{sysid}") {
        return Err(unreadable());
    }
    let major = meta
        .get("server_version")
        .and_then(|version| version.split('.').next()?.parse().ok())
        .ok_or_else(unreadable)?;
    let manifest = pb::Snapshot {
        paths: manifest.paths,
        source: manifest.source,
        ..Default::default()
    }
    .encode_to_vec();
    if manifest.len() > MAX_MANIFEST_BYTES {
        return Err(unreadable());
    }
    Ok((major, manifest))
}

#[utoipa::path(
    post,
    tag = "Restore",
    summary = "Restore a PostgreSQL cluster to a point in time",
    description = "Restores a base backup into a new folder and replays the archived WAL up to the target. The target is checked against the WAL and base backups the server read itself: a target it can't reach is refused and no job is created. The live cluster is not touched. A token needs `restore:db`; a token with that scope learns WAL file names and timeline numbers from a refusal.",
    security(("session" = [], "csrf" = []), ("bearer" = ["restore:db"])),
    path = "/api/v1/restores/postgres-pitr",
    request_body = PgPitrBody,
    responses(
        (status = 201, description = "Queued", body = RestoreCreated),
        (status = 400, description = "`validation`: a field the kind of target does not take, an unreadable `accept_gap` or a port outside 1024 to 65535", body = ErrorBody),
        (status = 403, description = "Missing or insufficient credentials, or CSRF check failed", body = ErrorBody),
        (status = 404, description = "Unknown host, or no data of that cluster on it", body = ErrorBody),
        (status = 422, description = "No job is created. The target: `pitr_target_invalid`, `pitr_time_without_offset`, `pitr_action_not_applicable` (`latest` takes no action), `pitr_target_outside_window`, `pitr_target_in_gap`, `pitr_base_not_restorable`, `pitr_plan_too_large`, `pitr_unknown_timeline`, `pitr_history_in_doubt` (the WAL of a timeline whose number was given out twice). `pitr_timeline_ambiguous`: the archive holds more than one line of WAL, or a newer timeline has left the line that would be taken; send `target.timeline`, one of `timelines`. `pitr_latest_before_gap`: the archive goes on after a hole, send `gap.name` as `target.accept_gap` to stop before it. `pitr_archive_not_read`: the server has not read every snapshot of the cluster yet, or an uploaded WAL batch has waited for its check for more than 10 minutes; `lsn` and `time` with `target.timeline` are not refused for either, `immediate` with it not for the batch. The host: `pitr_other_repository`, `pitr_arch_mismatch`, `restore_agent_outdated`, `pitr_directory_not_allowed`, `pitr_directory_required`", body = PgPitrErrorBody),
    )
)]
pub async fn create_pg_pitr(
    State(state): State<AppState>,
    auth: Scoped<RestoreDb>,
    Json(body): Json<PgPitrBody>,
) -> Result<(StatusCode, Json<RestoreCreated>), PitrFailure> {
    auth.require_also(Scope::RestoreDb, PURPOSE)?;
    let asked = parse_asked(body.target, body.action)?;
    let port = body
        .port
        .map(|port| {
            u16::try_from(port)
                .ok()
                .filter(|port| *port >= 1024)
                .ok_or_else(|| {
                    ApiError::BadRequest("validation", "The port is 1024 to 65535.".into())
                })
        })
        .transpose()?
        .unwrap_or(0);
    let unknown_host = || ApiError::NotFound("The host was not found.".into());

    // the source is only read, so a revoked or offline host restores too
    let source = sqlx::query("SELECT repository_id, hostname, arch FROM agents WHERE id = $1")
        .bind(&body.host_id)
        .fetch_optional(&state.db.pool)
        .await?
        .ok_or_else(unknown_host)?;
    let repository_id: String = source.try_get("repository_id")?;
    let source_hostname: String = source.try_get("hostname")?;
    let source_arch: String = source.try_get("arch")?;
    let target_host_id = body.target_host_id.as_deref().unwrap_or(&body.host_id);
    let onto = onto(
        &state,
        target_host_id,
        &repository_id,
        (&source_hostname, &source_arch),
    )
    .await?;
    let unknown_cluster =
        || ApiError::NotFound("No data of that cluster was found on the host.".into());
    let sysid: u64 = body.sysid.parse().map_err(|_| unknown_cluster())?;

    let permit = PLANNING.acquire().await.context("planning is closed")?;
    // read first: facts that arrive later are seen by the two reads below
    let unread = unread_snapshots(&state, &repository_id, &body.host_id, sysid).await?;
    if unread == 0 && !known_cluster(&state, &repository_id, &body.host_id, sysid).await? {
        return Err(unknown_cluster().into());
    }
    // a time or a position on a chosen line is met or not by what has been read; the end of the
    // archive, the only line and the first name are not known until all of it has
    let needs_all =
        asked.timeline.is_none() || !matches!(asked.kind, PgPitrKindDto::Time | PgPitrKindDto::Lsn);
    if needs_all && unread > 0 {
        let s = if unread == 1 { "" } else { "s" };
        return Err(refused(
            "pitr_archive_not_read",
            format!(
                "The server has not read {unread} snapshot{s} of this cluster yet, so it can't \
                 tell where the archive ends. Try again in a few minutes. {WITHOUT_THE_END}"
            ),
        )
        .into());
    }
    // the end of a base that restores is in what has been checked; a batch can wait for ever
    if needs_all && !(asked.kind == PgPitrKindDto::Immediate && asked.timeline.is_some()) {
        let unchecked = unchecked_batches(&state, &body.host_id, sysid).await?;
        let now = now_ms();
        let waited = unchecked.oldest_ms.map(|oldest| now.saturating_sub(oldest));
        if let Some(waited) = waited.filter(|&ms| ms > CHECK_GRACE_MS) {
            let n = unchecked.count;
            let (es, are) = if n == 1 { ("", "is") } else { ("es", "are") };
            return Err(refused(
                "pitr_archive_not_read",
                format!(
                    "{n} WAL batch{es} of this cluster {are} uploaded but not verified yet, the \
                     oldest for {}, so the server can't tell where the archive ends. Wait until \
                     the check ends and try again. {WITHOUT_THE_END}",
                    duration(waited / 1000)
                ),
            )
            .into());
        }
    }
    // before the facts: a batch that arrives between the two is in the facts, and one that stops
    // being usable is still in the list
    let known = known_segments(&state, &repository_id, &body.host_id, sysid).await?;
    let (facts, index) = load_chain(&state, &repository_id, &body.host_id, sysid).await?;
    let seg_size = facts.seg_size;
    let (timeline, target) = (asked.timeline, asked.target);
    let planned = tokio::task::spawn_blocking(move || {
        // held by the computation, which goes on when the client gives up
        let _permit = permit;
        compose(&facts, &index, &known, timeline, &target)
    })
    .await
    .context("planning a restore")??;

    let (major, manifest) = base_manifest(&state, &repository_id, &planned.base, sysid).await?;
    let id = uuid::Uuid::now_v7().to_string();
    let short = short_id(&id).context("a job id has no hex tail")?;
    let directory = folder(body.directory, short, &onto)?;
    let plan = planned.plan;
    let wal_bytes = (plan.files.len() as u64).saturating_mul(seg_size);
    let others = other_hosts(&state, &repository_id, &body.host_id, sysid).await?;
    let source_port = source_port(&state, &body.host_id, sysid).await?;

    let value = [&asked.time, &asked.lsn, &asked.name]
        .into_iter()
        .find(|v| !v.is_empty())
        .cloned();
    let record = RestoreRecord {
        snapshot_id: planned.base.clone(),
        source_repository_id: repository_id,
        source_host_id: Some(body.host_id.clone()),
        source_hostname,
        items_b64: Vec::new(),
        destination: String::new(),
        in_place: false,
        conflict: conflict_name(ConflictPolicy::Unspecified).to_string(),
        restore_owners: false,
        started_by: auth.actor(),
        started_by_id: Some(auth.user_id().to_owned()),
        image: None,
        guest: None,
        database: None,
        pitr: Some(PgPitrRecord {
            sysid: sysid.to_string(),
            target_kind: asked.kind.as_str().to_owned(),
            target_value: value,
            timeline: plan.timeline,
            accepted_gap: planned.accepted_gap,
            action: match asked.action {
                PgPitrAction::Promote => "promote",
                _ => "pause",
            }
            .to_owned(),
            stop_lsn: plan.stop_lsn.to_string(),
            min_end_lsn: plan.min_end_lsn.to_string(),
            end_lsn: plan.end_lsn.to_string(),
            end_time_ms: plan.end_time_ms,
            directory: directory.clone(),
            port,
            base_time_ms: planned.base_time_ms,
            files: (plan.files.len() + plan.histories.len()) as u64,
            wal_bytes,
            other_hosts: others,
            source_port,
        }),
    };
    // an agent that does not know the target sees no destination and no restore in place,
    // and refuses the job
    let spec = RestoreSpec {
        snapshot_id: planned.base,
        conflict: ConflictPolicy::Unspecified as i32,
        target: Some(SpecTarget::Postgres(PgPitrTarget {
            system_identifier: sysid.to_string(),
            major,
            timeline: plan.timeline,
            kind: asked.kind.proto() as i32,
            time: asked.time,
            lsn: asked.lsn,
            name: asked.name,
            action: asked.action as i32,
            stop_lsn: plan.stop_lsn.to_string(),
            min_end_lsn: plan.min_end_lsn.to_string(),
            directory,
            port: u32::from(port),
            manifest,
            wal_bytes,
        })),
        ..Default::default()
    };
    // the base can have been forgotten since it was planned; none is until the job names it
    let locks = repo_locks(&record.source_repository_id);
    let _bases = locks.bases.write().await;
    sqlx::query("SELECT 1 FROM snapshots WHERE id = $1 AND repository_id = $2")
        .bind(&record.snapshot_id)
        .bind(&record.source_repository_id)
        .fetch_optional(&state.db.pool)
        .await?
        .ok_or_else(|| {
            refused(
                "pitr_base_not_restorable",
                "The base backup of this restore was deleted while it was planned. Try again.",
            )
        })?;
    insert_restore_job_as(
        &state,
        &id,
        target_host_id,
        &spec,
        &record,
        Some(&planned.stored),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(RestoreCreated { job_id: id })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_is_new_and_below_an_allowed_one() {
        let roots = [
            "/srv/r".to_owned(),
            "/var/lib/lodestore-pitr".to_owned(),
            String::new(),
        ];
        let long = format!("/srv/r/{}", "a".repeat(81));
        for dir in [
            "/srv/r/x",
            "/srv/r/a.b_c-1/d",
            "/var/lib/lodestore-pitr/x",
            &long,
        ] {
            assert!(check_directory(dir, &roots), "{dir}");
        }
        let longer = format!("{long}a");
        for dir in [
            "",
            "/",
            "srv/r/x",
            "/srv/r",
            "/srv/r/",
            "/srv/r/x/",
            "/srv//r/x",
            "/srv/r//x",
            "/srv/r/.",
            "/srv/r/../x",
            "/srv/r/a b",
            "/srv/r/a'b",
            "/srv/r/$x",
            "/srv/r/a\n",
            "/srv/rx/y",
            "/var/lib/lodestore-pitr",
            "/etc/x",
            &longer,
        ] {
            assert!(!check_directory(dir, &roots), "{dir:?}");
        }
        assert!(!check_directory("/srv/r/x", &[]));
        assert!(!check_directory(
            "/srv/r",
            &["/srv".to_owned(), "/srv/r".to_owned()]
        ));
        // the longest folder still leaves room for the path of its socket
        assert_eq!(long.len(), MAX_PITR_DIR);
        assert_eq!(format!("{long}/run/.s.PGSQL.65535").len(), 107);
    }

    #[test]
    fn a_job_is_named_by_the_random_end_of_its_id() {
        assert_eq!(
            short_id("01a2a332-6401-7389-9be4-cfedfb985b84"),
            Some("cfedfb985b84")
        );
        assert_eq!(short_id("short"), None);
        assert_eq!(short_id("not-a-job-id-at-all"), None);
    }

    #[test]
    fn a_plan_of_too_many_files_has_its_own_code() {
        let failure = refusal(TargetRefusal::TooLarge { files: 1_000_001 }, None);
        let PitrFailure::Api(ApiError::Unprocessable(code, message)) = failure else {
            panic!("not a plain refusal");
        };
        assert_eq!(code, "pitr_plan_too_large");
        assert!(message.contains("1000001"), "{message}");
    }

    #[test]
    fn with_no_timeline_to_choose_the_refusal_asks_for_the_history() {
        let PitrFailure::Choice(_, body) = ambiguous(None, &[2], &[2]) else {
            panic!("not a refusal with a choice");
        };
        assert_eq!(body.timelines, Some(Vec::new()));
        assert!(
            body.message.contains("00000002.history"),
            "{}",
            body.message
        );
        assert!(
            body.message
                .ends_with("Put the missing .history file back into the archive."),
            "{}",
            body.message
        );
    }
}
