use std::collections::HashMap;

use lodestore_format::index::{hex32, parse_hex32};
use lodestore_format::source::{SourceKey, SourceType};
use lodestore_proto::agent::v1::agent_message::Body as AgentBody;
use lodestore_proto::agent::v1::server_message::Body as ServerBody;
use lodestore_proto::agent::v1::{
    JobCancel, JobCreated, JobEventLevel, JobFinished, JobFinishedAck, JobForget, JobOutcome,
    JobPhaseKind, JobReport, JobReportState, JobSpec, JobSync, ServerMessage, SourceInstance,
    SourceSelector,
};
use prost::Message;
use sqlx::Row;

use super::live::LiveProgress;
use crate::catalog::{self, JobLink};
use crate::db::now_ms;
use crate::maintenance;
use crate::sources::{self, DbType};
use crate::state::AppState;

pub(crate) const LOG_LIMIT: i64 = 5000;
pub(crate) const LOG_LIMIT_MESSAGE: &str = "Log limit reached. Later events are not kept.";
const MAX_TEXT: usize = 4096;
const MAX_JOB_ID: usize = 64;
const MAX_REPORTS: usize = 256;
/// Above the agent's two concurrent stdin streams, so an honest `JobCreated` that
/// races ahead of the previous job's `JobFinished` is never refused.
const MAX_OPEN_CLI_JOBS: i64 = 8;
/// One batch is in flight per cluster; the second place is for a job whose
/// `JobFinished` is still on its way when the next `JobCreated` arrives.
pub(crate) const MAX_OPEN_WAL_JOBS: i64 = 2;
/// The agent makes one batch per 15 s at most; a cluster that makes more is not honest.
pub(crate) const MAX_WAL_JOBS_PER_HOUR: i64 = 240;
const HOUR_MS: i64 = 3_600_000;
pub(crate) const WAL_NOT_LINKED: &str = "wal_not_linked";
const INGEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const SNAPSHOT_POLICY_MISMATCH: &str = "snapshot_policy_mismatch";

pub(crate) fn clip(text: &str) -> String {
    let mut end = text.len().min(MAX_TEXT);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

fn non_empty(text: &str) -> Option<String> {
    (!text.is_empty()).then(|| clip(text))
}

fn valid_job_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_JOB_ID
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn clamp(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn send(state: &AppState, agent_id: &str, body: ServerBody) -> bool {
    state
        .registry
        .send(agent_id, ServerMessage { body: Some(body) })
}

fn outcome_state(outcome: i32) -> &'static str {
    match JobOutcome::try_from(outcome) {
        Ok(JobOutcome::Succeeded) => "succeeded",
        Ok(JobOutcome::Warnings) => "warnings",
        Ok(JobOutcome::Cancelled) => "cancelled",
        Ok(JobOutcome::Interrupted) => "interrupted",
        _ => "failed",
    }
}

fn level_name(level: i32) -> &'static str {
    match JobEventLevel::try_from(level) {
        Ok(JobEventLevel::Warning) => "warning",
        Ok(JobEventLevel::Error) => "error",
        _ => "info",
    }
}

fn phase_name(phase: i32) -> Option<&'static str> {
    match JobPhaseKind::try_from(phase) {
        Ok(JobPhaseKind::PreHook) => Some("pre_hook"),
        Ok(JobPhaseKind::Backup) => Some("backup"),
        Ok(JobPhaseKind::PostHook) => Some("post_hook"),
        Ok(JobPhaseKind::Snapshot) => Some("snapshot"),
        Ok(JobPhaseKind::RestorePlan) => Some("restore_plan"),
        Ok(JobPhaseKind::RestoreFiles) => Some("restore_files"),
        Ok(JobPhaseKind::RestoreMetadata) => Some("restore_metadata"),
        Ok(JobPhaseKind::PgReplay) => Some("pg_replay"),
        _ => None,
    }
}

struct OwnJob {
    state: String,
    log_seq: i64,
    log_lines: i64,
    cancel_requested: bool,
}

async fn own_job(state: &AppState, agent_id: &str, job_id: &str) -> anyhow::Result<Option<OwnJob>> {
    let row = sqlx::query(
        "SELECT state, log_seq, log_lines, cancel_requested FROM jobs WHERE id = $1 AND host_id = $2",
    )
    .bind(job_id)
    .bind(agent_id)
    .fetch_optional(&state.db.pool)
    .await?;
    row.map(|row| {
        Ok(OwnJob {
            state: row.try_get("state")?,
            log_seq: row.try_get("log_seq")?,
            log_lines: row.try_get("log_lines")?,
            cancel_requested: row.try_get::<i64, _>("cancel_requested")? != 0,
        })
    })
    .transpose()
}

async fn job_exists(state: &AppState, job_id: &str) -> anyhow::Result<bool> {
    Ok(sqlx::query("SELECT 1 FROM jobs WHERE id = $1")
        .bind(job_id)
        .fetch_optional(&state.db.pool)
        .await?
        .is_some())
}

pub async fn session_started(state: &AppState, agent_id: &str, reports: &[JobReport]) {
    if let Err(error) = reconcile(state, agent_id, reports).await {
        tracing::warn!(%error, agent_id, "reconciling agent jobs failed");
    }
    state.registry.live.set_ready(agent_id, true);
    if let Err(error) = super::assign_queued(state, Some(agent_id)).await {
        tracing::warn!(%error, agent_id, "assigning jobs to a connected agent failed");
    }
}

async fn reconcile(state: &AppState, agent_id: &str, reports: &[JobReport]) -> anyhow::Result<()> {
    let mut reported: HashMap<&str, &JobReport> = reports
        .iter()
        .take(MAX_REPORTS)
        .map(|r| (r.job_id.as_str(), r))
        .collect();
    let active = sqlx::query(
        "SELECT id, state FROM jobs WHERE host_id = $1 AND state IN ('assigned', 'running')",
    )
    .bind(agent_id)
    .fetch_all(&state.db.pool)
    .await?;
    for row in active {
        let job_id: String = row.try_get("id")?;
        let db_state: String = row.try_get("state")?;
        match reported.remove(job_id.as_str()) {
            None if db_state == "assigned" => {
                super::requeue_assigned(state, &job_id, agent_id).await?;
            }
            None => interrupt(state, agent_id, &job_id).await?,
            Some(report) => adopt(state, agent_id, report).await?,
        }
    }
    for report in reported.into_values() {
        if let Some(own) = own_job(state, agent_id, &report.job_id).await? {
            if let Some(finished) = finished_report(report) {
                finish(state, agent_id, &report.job_id, finished).await;
            } else if own.state == "queued" {
                adopt(state, agent_id, report).await?;
            }
        } else if job_exists(state, &report.job_id).await? {
            continue;
        } else if let Some(created) = &report.created {
            let finished = finished_report(report).is_some();
            if insert_cli_job(state, agent_id, &report.job_id, created, finished).await? {
                adopt(state, agent_id, report).await?;
            }
        } else {
            send(
                state,
                agent_id,
                ServerBody::JobForget(JobForget {
                    job_id: report.job_id.clone(),
                    reason: String::new(),
                }),
            );
        }
    }
    Ok(())
}

fn finished_report(report: &JobReport) -> Option<&JobFinished> {
    (report.state == JobReportState::Finished as i32)
        .then_some(report.finished.as_ref())
        .flatten()
}

async fn adopt(state: &AppState, agent_id: &str, report: &JobReport) -> anyhow::Result<()> {
    if let Some(finished) = finished_report(report) {
        finish(state, agent_id, &report.job_id, finished).await;
        return Ok(());
    }
    if report.state == JobReportState::Finished as i32 {
        return Ok(());
    }
    sqlx::query(
        "UPDATE jobs SET state = 'running', started_at = COALESCE(started_at, $1) \
         WHERE id = $2 AND host_id = $3 AND state IN ('queued', 'assigned')",
    )
    .bind(now_ms())
    .bind(&report.job_id)
    .bind(agent_id)
    .execute(&state.db.pool)
    .await?;
    let Some(job) = own_job(state, agent_id, &report.job_id).await? else {
        return Ok(());
    };
    send(
        state,
        agent_id,
        ServerBody::JobSync(JobSync {
            job_id: report.job_id.clone(),
            resend_events_from: u64::try_from(job.log_seq).unwrap_or(0) + 1,
        }),
    );
    if job.cancel_requested {
        state.registry.live.cancel_is_new(&report.job_id);
        send(
            state,
            agent_id,
            ServerBody::JobCancel(JobCancel {
                job_id: report.job_id.clone(),
            }),
        );
    }
    Ok(())
}

pub async fn interrupt(state: &AppState, agent_id: &str, job_id: &str) -> anyhow::Result<()> {
    let progress = state
        .registry
        .live
        .get(job_id)
        .map(|p| serde_json::to_string(&p))
        .transpose()?;
    sqlx::query(
        "UPDATE jobs SET state = 'interrupted', finished_at = $1, error_code = 'interrupted', \
         error_message = 'The agent lost track of the job.', phase = NULL, \
         progress_json = COALESCE($2, progress_json) \
         WHERE id = $3 AND host_id = $4 AND state = 'running'",
    )
    .bind(now_ms())
    .bind(progress)
    .bind(job_id)
    .bind(agent_id)
    .execute(&state.db.pool)
    .await?;
    state.registry.live.remove(job_id);
    state.registry.clear_issued(job_id);
    Ok(())
}

pub async fn on_message(state: &AppState, agent_id: &str, body: AgentBody) {
    if let Err(error) = handle(state, agent_id, body).await {
        tracing::warn!(%error, agent_id, "handling a job message failed");
    }
}

async fn handle(state: &AppState, agent_id: &str, body: AgentBody) -> anyhow::Result<()> {
    let pool = &state.db.pool;
    match body {
        AgentBody::JobAccepted(m) => {
            let at = if m.started_at_ms > 0 {
                m.started_at_ms
            } else {
                now_ms()
            };
            sqlx::query(
                "UPDATE jobs SET state = 'running', started_at = $1 \
                 WHERE id = $2 AND host_id = $3 AND state = 'assigned'",
            )
            .bind(at)
            .bind(&m.job_id)
            .bind(agent_id)
            .execute(pool)
            .await?;
        }
        AgentBody::JobRejected(m) => {
            tracing::warn!(agent_id, job_id = %m.job_id, code = %m.code, "the agent rejected a job");
            if m.code == "busy" {
                super::requeue_assigned(state, &m.job_id, agent_id).await?;
            } else {
                sqlx::query(
                    "UPDATE jobs SET state = 'failed', finished_at = $1, error_code = $2, \
                     error_message = $3 WHERE id = $4 AND host_id = $5 AND state = 'assigned'",
                )
                .bind(now_ms())
                .bind(non_empty(&m.code))
                .bind(non_empty(&m.message))
                .bind(&m.job_id)
                .bind(agent_id)
                .execute(pool)
                .await?;
            }
        }
        AgentBody::JobPhase(m) => {
            if let Some(phase) = phase_name(m.phase) {
                sqlx::query(
                    "UPDATE jobs SET phase = $1 \
                     WHERE id = $2 AND host_id = $3 AND state IN ('assigned', 'running')",
                )
                .bind(phase)
                .bind(&m.job_id)
                .bind(agent_id)
                .execute(pool)
                .await?;
            }
        }
        AgentBody::JobProgress(m) => {
            let active = sqlx::query(
                "SELECT 1 FROM jobs WHERE id = $1 AND host_id = $2 AND state IN ('assigned', 'running')",
            )
            .bind(&m.job_id)
            .bind(agent_id)
            .fetch_optional(pool)
            .await?;
            if active.is_some() {
                state.registry.live.set(
                    &m.job_id,
                    LiveProgress {
                        files_done: m.files_done,
                        files_total: m.files_total,
                        bytes_done: m.bytes_done,
                        bytes_total: m.bytes_total,
                        bytes_uploaded: m.bytes_uploaded,
                        bytes_downloaded: m.bytes_downloaded,
                        scan_done: m.scan_done,
                        speed_bps: m.speed_bps,
                        upload_speed_bps: m.upload_speed_bps,
                        eta_s: m.eta_s,
                        updated_at: now_ms(),
                    },
                );
            }
        }
        AgentBody::JobEvents(m) => store_events(state, agent_id, &m.job_id, &m.events).await?,
        AgentBody::JobFinished(m) => {
            let job_id = m.job_id.clone();
            finish(state, agent_id, &job_id, &m).await;
        }
        AgentBody::JobCreated(m) => {
            let job_id = m.job_id.clone();
            insert_cli_job(state, agent_id, &job_id, &m, false).await?;
        }
        AgentBody::UpdateStatus(m) => {
            crate::agent_update::rollout::on_status(state, agent_id, m).await?;
        }
        _ => {}
    }
    Ok(())
}

async fn store_events(
    state: &AppState,
    agent_id: &str,
    job_id: &str,
    events: &[lodestore_proto::agent::v1::JobEvent],
) -> anyhow::Result<()> {
    let Some(job) = own_job(state, agent_id, job_id).await? else {
        return Ok(());
    };
    if events.is_empty() {
        return Ok(());
    }
    let mut lines = job.log_lines;
    let mut log_seq = job.log_seq;
    let mut tx = state.db.pool.begin().await?;
    for event in events {
        log_seq = log_seq.max(clamp(event.seq));
        if lines >= LOG_LIMIT {
            continue;
        }
        let capped = lines == LOG_LIMIT - 1;
        let (level, kind, message, path, script) = if capped {
            (
                "warning",
                "log_limit".to_string(),
                LOG_LIMIT_MESSAGE.to_string(),
                None,
                None,
            )
        } else {
            (
                level_name(event.level),
                clip(&event.kind),
                clip(&event.message),
                non_empty(&event.path),
                non_empty(&event.script),
            )
        };
        let at = if event.at_ms > 0 {
            event.at_ms
        } else {
            now_ms()
        };
        let inserted = sqlx::query(
            "INSERT INTO job_events (job_id, seq, at, level, kind, path, script, message) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING",
        )
        .bind(job_id)
        .bind(clamp(event.seq))
        .bind(at)
        .bind(level)
        .bind(kind)
        .bind(path)
        .bind(script)
        .bind(message)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        lines += i64::try_from(inserted).unwrap_or(0);
    }
    sqlx::query("UPDATE jobs SET log_seq = $1, log_lines = $2 WHERE id = $3 AND host_id = $4")
        .bind(log_seq)
        .bind(lines)
        .bind(job_id)
        .bind(agent_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

async fn finish(state: &AppState, agent_id: &str, job_id: &str, finished: &JobFinished) {
    match apply_finished(state, agent_id, job_id, finished).await {
        Err(error) => {
            tracing::warn!(%error, agent_id, job_id, "recording a finished job failed");
            return;
        }
        Ok(true) => {
            tokio::spawn(maintenance::attest::verify::verify_then_retain(
                state.clone(),
                job_id.to_string(),
            ));
        }
        Ok(false) => {}
    }
    match wal_batch_linked(state, agent_id, job_id).await {
        Ok(Some(false)) => {
            tracing::warn!(
                agent_id,
                job_id,
                "a finished job has no row of this host or its WAL batch is not linked; the agent keeps its files"
            );
            if let Err(error) = crate::catalog::pg_chain::note_wal_refusal_of_job(
                state,
                agent_id,
                job_id,
                WAL_NOT_LINKED,
            )
            .await
            {
                tracing::warn!(%error, agent_id, job_id, "could not record that a WAL batch was not linked");
            }
            send(
                state,
                agent_id,
                ServerBody::JobForget(JobForget {
                    job_id: job_id.to_string(),
                    reason: WAL_NOT_LINKED.to_string(),
                }),
            );
            return;
        }
        Ok(Some(true) | None) => {}
        Err(error) => {
            tracing::warn!(%error, agent_id, job_id, "checking the link of a WAL batch failed");
            return;
        }
    }
    send(
        state,
        agent_id,
        ServerBody::JobFinishedAck(JobFinishedAck {
            job_id: job_id.to_string(),
        }),
    );
}

/// For a WAL job, whether the agent may let go of the files of its batch: the
/// job is `succeeded` and a catalog row of a snapshot names it. Judged by what
/// is stored, whatever way the result came in. A job without a row of this host
/// is not linked either. `None` for any other job.
async fn wal_batch_linked(
    state: &AppState,
    agent_id: &str,
    job_id: &str,
) -> anyhow::Result<Option<bool>> {
    let row = sqlx::query(
        "SELECT j.source, j.state, \
         (SELECT COUNT(*) FROM snapshots s WHERE s.job_id = j.id AND s.host_id = j.host_id) \
         AS linked FROM jobs j WHERE j.id = $1 AND j.host_id = $2",
    )
    .bind(job_id)
    .bind(agent_id)
    .fetch_optional(&state.db.pool)
    .await?;
    let Some(row) = row else {
        return Ok(Some(false));
    };
    if row.try_get::<String, _>("source")? != "wal" {
        return Ok(None);
    }
    let linked: i64 = row.try_get("linked")?;
    Ok(Some(
        row.try_get::<String, _>("state")? == "succeeded" && linked > 0,
    ))
}

async fn ingest_before_finish(
    state: &AppState,
    agent_id: &str,
    job_id: &str,
    snapshot_id: &str,
) -> anyhow::Result<(Option<String>, Option<String>)> {
    let Some(id) = parse_hex32(snapshot_id) else {
        tracing::warn!(
            agent_id,
            job_id,
            "a finished job reported a malformed snapshot id"
        );
        return Ok((None, None));
    };
    let snapshot_id = hex32(&id);
    let active = sqlx::query(
        "SELECT a.repository_id, j.source, j.policy_name FROM jobs j \
         JOIN agents a ON a.id = j.host_id \
         WHERE j.id = $1 AND j.host_id = $2 AND j.state IN ('queued', 'assigned', 'running')",
    )
    .bind(job_id)
    .bind(agent_id)
    .fetch_optional(&state.db.pool)
    .await?;
    let Some(row) = active else {
        return Ok((Some(snapshot_id), None));
    };
    let repository: String = row.try_get("repository_id")?;
    let source: String = row.try_get("source")?;
    let policy_name: Option<String> = row.try_get("policy_name")?;
    if source == "cli"
        && let Some(name) = policy_name
    {
        let checked = crate::policies::policy_id_for_host(state, &name, agent_id).await;
        if !matches!(checked, Ok(Some(_))) {
            tracing::warn!(
                agent_id,
                job_id,
                policy = %clip(&name),
                error = ?checked.as_ref().err(),
                "a CLI job finished after its policy stopped selecting this host; recording it without a policy"
            );
            sqlx::query(
                "UPDATE jobs SET policy_id = NULL, policy_name = NULL \
                 WHERE id = $1 AND host_id = $2 AND source = 'cli'",
            )
            .bind(job_id)
            .bind(agent_id)
            .execute(&state.db.pool)
            .await?;
        }
    }
    let link = JobLink {
        job_id,
        host_id: agent_id,
    };
    let ingested = tokio::time::timeout(
        INGEST_TIMEOUT,
        catalog::ingest_snapshot(state, &repository, &snapshot_id, Some(link)),
    )
    .await
    .unwrap_or_else(|_| Err(anyhow::anyhow!("reading the snapshot timed out")));
    match ingested {
        Err(error) => match error.downcast_ref::<catalog::LinkRefused>() {
            Some(
                catalog::LinkRefused::Policy { .. }
                | catalog::LinkRefused::Stream { .. }
                | catalog::LinkRefused::Source
                | catalog::LinkRefused::OtherSource,
            ) => {
                tracing::warn!(
                    job_id,
                    snapshot_id,
                    %error,
                    "a finished job reported a snapshot that does not match its job"
                );
                let message =
                    format!("The server did not accept the snapshot of this job: {error}.");
                Ok((None, Some(clip(&message))))
            }
            Some(catalog::LinkRefused::Foreign) => {
                tracing::warn!(
                    job_id,
                    snapshot_id,
                    "a finished job reported a snapshot it does not own"
                );
                Ok((None, None))
            }
            None => {
                tracing::warn!(%error, job_id, snapshot_id, "could not read the snapshot of a finished job");
                Ok((Some(snapshot_id), None))
            }
        },
        Ok(_) => Ok((Some(snapshot_id), None)),
    }
}

async fn apply_finished(
    state: &AppState,
    agent_id: &str,
    job_id: &str,
    f: &JobFinished,
) -> anyhow::Result<bool> {
    let job = sqlx::query("SELECT kind, restore_json FROM jobs WHERE id = $1 AND host_id = $2")
        .bind(job_id)
        .bind(agent_id)
        .fetch_optional(&state.db.pool)
        .await?;
    let is_restore = job
        .as_ref()
        .map(|row| row.try_get::<String, _>("kind"))
        .transpose()?
        .is_some_and(|kind| kind == "restore");
    let asked_cluster = job
        .as_ref()
        .map(|row| row.try_get::<Option<String>, _>("restore_json"))
        .transpose()?
        .flatten()
        .and_then(|json| serde_json::from_str::<crate::jobs::restore::RestoreRecord>(&json).ok())
        .and_then(|record| record.pitr);
    let stats = if is_restore {
        f.restore.as_ref().map(|r| {
            let mut stats = serde_json::json!({
                "created": r.created,
                "overwritten": r.overwritten,
                "skipped": r.skipped,
                "files": r.files,
                "bytes": r.bytes,
            });
            if let Some(guest) = &r.guest {
                stats["guest"] = serde_json::json!(crate::jobs::guest_restore::guest_result(guest));
            }
            if let Some(database) = &r.database {
                stats["database"] = serde_json::json!(crate::jobs::db_restore::db_result(database));
            }
            if let (Some(report), Some(record)) = (&r.pitr, &asked_cluster) {
                let result = crate::jobs::pg_pitr::pitr_result(report, job_id, record);
                stats["pitr"] = serde_json::json!(result);
            }
            stats.to_string()
        })
    } else {
        f.stats.as_ref().map(|s| {
            serde_json::json!({
                "files_new": s.files_new,
                "files_changed": s.files_changed,
                "files_unchanged": s.files_unchanged,
                "dirs": s.dirs,
                "bytes_total": s.bytes_total,
                "bytes_read": s.bytes_read,
                "bytes_added": s.bytes_added,
            })
            .to_string()
        })
    };
    let detail = (!f.error_detail.is_empty())
        .then(|| serde_json::to_string(&f.error_detail))
        .transpose()?;
    let progress = state
        .registry
        .live
        .get(job_id)
        .map(|p| serde_json::to_string(&p))
        .transpose()?;
    let reported = non_empty(&f.snapshot_id).filter(|_| !is_restore);
    let (snapshot_id, refusal) = match reported {
        Some(reported) => ingest_before_finish(state, agent_id, job_id, &reported).await?,
        None => (None, None),
    };
    let outcome = if refusal.is_some() {
        "failed"
    } else {
        outcome_state(f.outcome)
    };
    let error_code = if refusal.is_some() {
        Some(SNAPSHOT_POLICY_MISMATCH.to_string())
    } else {
        non_empty(&f.error_code)
    };
    let mut error_message = refusal.clone().or_else(|| non_empty(&f.error_message));
    if asked_cluster.is_some() {
        error_message = error_message.map(|text| crate::jobs::pg_pitr::plain_text(&text));
    }
    let verify_state =
        (snapshot_id.is_some() && matches!(outcome, "succeeded" | "warnings")).then_some("pending");
    let done = sqlx::query(
        "UPDATE jobs SET state = $1, snapshot_id = $2, parent_id = $3, stats_json = $4, \
         incomplete = $5, errors_total = $6, warnings_total = $7, error_code = $8, \
         error_message = $9, error_detail_json = $10, finished_at = $11, phase = NULL, \
         progress_json = COALESCE($12, progress_json), verify_state = $15 \
         WHERE id = $13 AND host_id = $14 AND state IN ('queued', 'assigned', 'running')",
    )
    .bind(outcome)
    .bind(&snapshot_id)
    .bind(non_empty(&f.parent_id))
    .bind(&stats)
    .bind(i64::from(f.incomplete))
    .bind(clamp(f.errors_total))
    .bind(clamp(f.warnings_total))
    .bind(&error_code)
    .bind(&error_message)
    .bind(detail)
    .bind(if f.finished_at_ms > 0 {
        f.finished_at_ms
    } else {
        now_ms()
    })
    .bind(progress)
    .bind(job_id)
    .bind(agent_id)
    .bind(verify_state)
    .execute(&state.db.pool)
    .await?;
    if done.rows_affected() != 1 {
        let own_final = sqlx::query("SELECT 1 FROM jobs WHERE id = $1 AND host_id = $2")
            .bind(job_id)
            .bind(agent_id)
            .fetch_optional(&state.db.pool)
            .await?
            .is_some();
        if own_final {
            state.registry.clear_issued(job_id);
            // the job was given up, but the copy it started may run: the report names it
            if f.restore.as_ref().is_some_and(|r| r.pitr.is_some()) && asked_cluster.is_some() {
                sqlx::query(
                    "UPDATE jobs SET stats_json = $1 WHERE id = $2 AND host_id = $3 \
                     AND state = 'interrupted' AND stats_json IS NULL",
                )
                .bind(&stats)
                .bind(job_id)
                .bind(agent_id)
                .execute(&state.db.pool)
                .await?;
            }
        }
        return Ok(own_final);
    }
    state.registry.live.remove(job_id);
    state.registry.clear_issued(job_id);
    if error_code.as_deref() == Some(super::GUEST_NOT_LOCAL)
        && let Err(error) = super::redispatch_guest(state, job_id).await
    {
        tracing::warn!(%error, job_id, "queueing the container job on its own node failed");
    }
    if let Some(message) = &refusal
        && let Err(error) = crate::catalog::retention::append_event(
            state,
            job_id,
            "error",
            SNAPSHOT_POLICY_MISMATCH,
            message,
        )
        .await
    {
        tracing::warn!(%error, job_id, "writing a job log entry failed");
    }
    Ok(true)
}

async fn insert_cli_job(
    state: &AppState,
    agent_id: &str,
    job_id: &str,
    created: &JobCreated,
    finished: bool,
) -> anyhow::Result<bool> {
    if !valid_job_id(job_id) {
        tracing::warn!(agent_id, "an agent reported a job with a malformed id");
        return Ok(false);
    }
    let spec = created.spec.clone().unwrap_or_default();
    if wal_key(&spec).is_some() {
        return match insert_wal_job(state, agent_id, job_id, created, finished).await? {
            Ok(()) => Ok(true),
            Err(reason) => {
                tracing::warn!(
                    agent_id,
                    job_id,
                    reason,
                    "a WAL job was refused; telling the agent to forget it"
                );
                send(
                    state,
                    agent_id,
                    ServerBody::JobForget(JobForget {
                        job_id: job_id.to_string(),
                        reason: reason.to_string(),
                    }),
                );
                Ok(false)
            }
        };
    }
    if spec.stdin_name.is_empty() {
        tracing::warn!(
            agent_id,
            job_id,
            "an agent reported a CLI job without a stream name; telling it to forget the job"
        );
        send(
            state,
            agent_id,
            ServerBody::JobForget(JobForget {
                job_id: job_id.to_string(),
                reason: String::new(),
            }),
        );
        return Ok(false);
    }
    if !finished {
        let open: i64 = sqlx::query(
            "SELECT COUNT(*) FROM jobs WHERE host_id = $1 AND source = 'cli' \
             AND state IN ('queued', 'assigned', 'running')",
        )
        .bind(agent_id)
        .fetch_one(&state.db.pool)
        .await?
        .try_get(0)?;
        if open >= MAX_OPEN_CLI_JOBS {
            tracing::warn!(
                agent_id,
                job_id,
                "an agent reported more open CLI jobs than allowed; telling it to forget the job"
            );
            send(
                state,
                agent_id,
                ServerBody::JobForget(JobForget {
                    job_id: job_id.to_string(),
                    reason: String::new(),
                }),
            );
            return Ok(false);
        }
    }
    let policy_id = if spec.policy_name.is_empty() {
        None
    } else {
        let checked = crate::policies::policy_id_for_host(state, &spec.policy_name, agent_id).await;
        if !matches!(checked, Ok(Some(_))) {
            tracing::warn!(
                agent_id,
                job_id,
                policy = %clip(&spec.policy_name),
                error = ?checked.as_ref().err(),
                "a CLI job names a policy that does not select this host; recording it without a policy"
            );
        }
        checked.ok().flatten()
    };
    let policy_name = policy_id.as_ref().map(|_| spec.policy_name.clone());
    let at = if created.created_at_ms > 0 {
        created.created_at_ms
    } else {
        now_ms()
    };
    for policy in [policy_id, None] {
        let inserted = sqlx::query(
            "INSERT INTO jobs (id, host_id, policy_id, policy_name, stdin_name, source, state, \
             spec, queued_at, assigned_at, started_at, caller_uid, caller_gid) \
             VALUES ($1, $2, $3, $4, $5, 'cli', 'running', $6, $7, $7, $7, $8, $9) \
             ON CONFLICT DO NOTHING",
        )
        .bind(job_id)
        .bind(agent_id)
        .bind(&policy)
        .bind(&policy_name)
        .bind(non_empty(&spec.stdin_name))
        .bind(spec.encode_to_vec())
        .bind(at)
        .bind(i64::from(created.caller_uid))
        .bind(i64::from(created.caller_gid))
        .execute(&state.db.pool)
        .await?
        .rows_affected();
        if inserted == 1 || job_exists(state, job_id).await? || policy.is_none() {
            break;
        }
    }
    Ok(true)
}

/// The key a job claims for its instance, when it is a WAL stream's.
fn wal_key(spec: &JobSpec) -> Option<&str> {
    let key = spec.instance.as_ref()?.key.as_str();
    (key.split('/').next() == Some(SourceType::PostgresWal.as_str())).then_some(key)
}

fn wal_sysid(key: &str) -> Option<u64> {
    let parsed = SourceKey::parse(key).ok()?;
    if parsed.kind() != SourceType::PostgresWal {
        return None;
    }
    key.strip_prefix("postgres-wal/")?.parse().ok()
}

/// Whether this host has the cluster: its stored discovery lists it, or the
/// catalog already holds a snapshot of its WAL or its base. A login that
/// stopped working keeps the first from being refreshed, not the cluster
/// from being known.
async fn wal_cluster_known(state: &AppState, agent_id: &str, sysid: u64) -> anyhow::Result<bool> {
    let id = sysid.to_string();
    if let Some(stored) = sources::load(state, agent_id).await?
        && stored
            .discovery
            .servers
            .iter()
            .any(|s| s.kind == DbType::Postgres && s.server_id == id)
    {
        return Ok(true);
    }
    Ok(
        sqlx::query(
            "SELECT 1 FROM snapshots WHERE host_id = $1 AND source_ref IN ($2, $3) LIMIT 1",
        )
        .bind(agent_id)
        .bind(format!("postgres-wal/{id}"))
        .bind(format!("postgres-cluster/{id}"))
        .fetch_optional(&state.db.pool)
        .await?
        .is_some(),
    )
}

/// Takes a WAL batch job the agent made. The policy and the repository are
/// the host's, never the ones the agent names: the host's single physical
/// policy, enabled or not (turning a policy off stops the base backups, not
/// the archive). `Err(code)` is the refusal the agent gets as `JobForget.reason`.
pub(crate) async fn insert_wal_job(
    state: &AppState,
    agent_id: &str,
    job_id: &str,
    created: &JobCreated,
    finished: bool,
) -> anyhow::Result<Result<(), &'static str>> {
    let outcome = take_wal_job(state, agent_id, job_id, created, finished).await?;
    if let Err(code) = outcome
        && let Some(sysid) = created.spec.as_ref().and_then(wal_key).and_then(wal_sysid)
        && let Err(error) =
            crate::catalog::pg_chain::note_wal_refusal(state, agent_id, sysid, code).await
    {
        tracing::warn!(%error, agent_id, "could not record the refusal of a WAL job");
    }
    Ok(outcome)
}

async fn take_wal_job(
    state: &AppState,
    agent_id: &str,
    job_id: &str,
    created: &JobCreated,
    finished: bool,
) -> anyhow::Result<Result<(), &'static str>> {
    let spec = created.spec.clone().unwrap_or_default();
    let Some(sysid) = wal_key(&spec).and_then(wal_sysid) else {
        return Ok(Err("wal_bad_key"));
    };
    let key = SourceKey::postgres_wal(sysid)?.as_str().to_string();
    if spec.instance.as_ref().map(|i| i.key.as_str()) != Some(key.as_str()) {
        return Ok(Err("wal_bad_key"));
    }
    if job_exists(state, job_id).await? {
        return Ok(Ok(()));
    }
    let policy = match crate::sources::physical::physical_policies(state, agent_id)
        .await?
        .as_slice()
    {
        [] => return Ok(Err("wal_no_physical_policy")),
        [one] => one.clone(),
        _ => return Ok(Err("wal_policy_conflict")),
    };
    if !wal_cluster_known(state, agent_id, sysid).await? {
        return Ok(Err("wal_unknown_cluster"));
    }
    let now = now_ms();
    if !finished {
        let open: i64 = sqlx::query(
            "SELECT COUNT(*) FROM jobs WHERE host_id = $1 AND source = 'wal' AND source_ref = $2 \
             AND state IN ('queued', 'assigned', 'running')",
        )
        .bind(agent_id)
        .bind(&key)
        .fetch_one(&state.db.pool)
        .await?
        .try_get(0)?;
        if open >= MAX_OPEN_WAL_JOBS {
            return Ok(Err("wal_too_many_open"));
        }
    }
    let lately: i64 = sqlx::query(
        "SELECT COUNT(*) FROM jobs WHERE host_id = $1 AND source = 'wal' AND source_ref = $2 \
         AND queued_at > $3",
    )
    .bind(agent_id)
    .bind(&key)
    .bind(now - HOUR_MS)
    .fetch_one(&state.db.pool)
    .await?
    .try_get(0)?;
    if lately >= MAX_WAL_JOBS_PER_HOUR {
        return Ok(Err("wal_rate_limited"));
    }
    let recorded = JobSpec {
        policy_name: policy.name.clone(),
        instance: Some(SourceInstance {
            key: key.clone(),
            vmid: 0,
        }),
        source: Some(SourceSelector {
            r#type: "postgres".into(),
            mode: "physical".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let began = if created.created_at_ms > 0 {
        created.created_at_ms.min(now)
    } else {
        now
    };
    for policy_id in [Some(&policy.id), None] {
        let inserted = sqlx::query(
            "INSERT INTO jobs (id, host_id, policy_id, policy_name, source, source_ref, state, \
             spec, queued_at, assigned_at, started_at) \
             VALUES ($1, $2, $3, $4, 'wal', $5, 'running', $6, $7, $8, $8) \
             ON CONFLICT DO NOTHING",
        )
        .bind(job_id)
        .bind(agent_id)
        .bind(policy_id)
        .bind(&policy.name)
        .bind(&key)
        .bind(recorded.encode_to_vec())
        .bind(now)
        .bind(began)
        .execute(&state.db.pool)
        .await?
        .rows_affected();
        if inserted == 1 || job_exists(state, job_id).await? || policy_id.is_none() {
            break;
        }
    }
    Ok(Ok(()))
}
