//! The outcomes of what runs on after its request: a job, a download, a
//! cleanup. `failed` means here what it means for a request, that nothing
//! changed. What had already left for a host or a client, or had begun to
//! erase, may have changed something, so its failure is `unknown`.

use lodestore_format::audit::Outcome;
use sqlx::Row;
use sqlx::any::AnyRow;

use super::{Entry, write_outcome};
use crate::jobs::JobState;
use crate::maintenance::gc::{GcState, db};
use crate::state::AppState;

/// The events one tick closes per kind; the rest wait for the next one.
const PER_TICK: i64 = 200;

/// Writes the outcome of every `running` event whose job, download or cleanup
/// has ended, and returns how many it wrote. A second writer of the same
/// outcome is turned away, so ticks may overlap.
pub async fn tick(state: &AppState) -> sqlx::Result<u64> {
    Ok(jobs(state).await? + downloads(state).await? + cleanups(state).await?)
}

async fn jobs(state: &AppState) -> sqlx::Result<u64> {
    let rows = sqlx::query(
        "SELECT e.seq, e.outcome_seq, j.state, j.error_code, j.sent_at, j.finished_at \
         FROM audit_events e LEFT JOIN jobs j ON j.id = e.follow_id \
         WHERE e.kind = 'event' AND e.outcome = 'running' AND e.follow_kind = 'job' \
         AND (j.id IS NULL OR j.state IN \
         ('succeeded', 'warnings', 'failed', 'cancelled', 'interrupted', 'not_started')) \
         ORDER BY e.seq LIMIT $1",
    )
    .bind(PER_TICK)
    .fetch_all(&state.db.pool)
    .await?;
    let mut written = 0;
    for row in rows {
        let entry = match row.try_get::<Option<String>, _>("state")? {
            None => ended(Outcome::Unknown, Some("not_found")),
            Some(name) => match JobState::parse(&name) {
                Some(JobState::Queued | JobState::Running | JobState::Waiting) | None => continue,
                Some(JobState::Succeeded) => ended(Outcome::Done, None),
                Some(JobState::Warnings) => ended(Outcome::Done, Some("warnings")),
                Some(
                    JobState::Failed
                    | JobState::Cancelled
                    | JobState::Interrupted
                    | JobState::NotStarted,
                ) => unfinished(&row, &name)?,
            },
        };
        written += write(state, &row, finished(entry, &row)?).await?;
    }
    Ok(written)
}

async fn downloads(state: &AppState) -> sqlx::Result<u64> {
    let rows = sqlx::query(
        "SELECT e.seq, e.outcome_seq, d.state, d.error_code, d.sent_at, d.finished_at \
         FROM audit_events e LEFT JOIN downloads d ON d.id = e.follow_id \
         WHERE e.kind = 'event' AND e.outcome = 'running' AND e.follow_kind = 'download' \
         AND (d.id IS NULL OR d.state IN ('succeeded', 'interrupted')) \
         ORDER BY e.seq LIMIT $1",
    )
    .bind(PER_TICK)
    .fetch_all(&state.db.pool)
    .await?;
    let mut written = 0;
    for row in rows {
        let entry = match row.try_get::<Option<String>, _>("state")?.as_deref() {
            None => ended(Outcome::Unknown, Some("not_found")),
            Some("succeeded") => ended(Outcome::Done, None),
            Some(name) => unfinished(&row, name)?,
        };
        written += write(state, &row, finished(entry, &row)?).await?;
    }
    Ok(written)
}

/// A cleanup has erased something or is about to, so it is never `failed`. One
/// that stopped may be continued, and then `done` replaces its `unknown`.
async fn cleanups(state: &AppState) -> sqlx::Result<u64> {
    let rows = sqlx::query(
        "SELECT e.seq, e.outcome_seq, c.id AS cycle, c.state, c.finished_at, \
         (SELECT COUNT(*) FROM gc_events g WHERE g.cycle_id = c.id \
          AND g.kind IN ('forgotten_left', 'sweep_resumed')) AS incomplete \
         FROM audit_events e LEFT JOIN gc_cycles c ON c.id = e.follow_id \
         WHERE e.kind = 'event' AND e.follow_kind = 'gc' AND ( \
         (e.outcome = 'running' AND (c.id IS NULL OR c.state IN ('done', 'failed', 'aborted'))) \
         OR (e.outcome = 'unknown' AND c.state = 'done' AND NOT EXISTS (SELECT 1 FROM gc_events g \
         WHERE g.cycle_id = c.id AND g.kind IN ('forgotten_left', 'sweep_resumed')))) \
         ORDER BY e.seq LIMIT $1",
    )
    .bind(PER_TICK)
    .fetch_all(&state.db.pool)
    .await?;
    let mut written = 0;
    let mut unread = None;
    for row in rows {
        let Some(cycle) = row.try_get::<Option<String>, _>("cycle")? else {
            written += write(state, &row, ended(Outcome::Unknown, Some("not_found"))).await?;
            continue;
        };
        let entry = match GcState::parse(&row.try_get::<String, _>("state")?) {
            Some(GcState::Done) if row.try_get::<i64, _>("incomplete")? > 0 => {
                ended(Outcome::Unknown, Some("gc_incomplete"))
            }
            Some(GcState::Done) => match swept(state, &cycle).await {
                Ok(entry) => entry,
                // The next tick tries again; the other cycles do not wait.
                Err(error) => {
                    tracing::warn!(cycle_id = cycle, error = %format!("{error:#}"), "reading the report of a cleanup failed");
                    unread = Some(error);
                    continue;
                }
            },
            Some(GcState::Failed) => ended(Outcome::Unknown, Some("gc_failed")),
            Some(GcState::Aborted) => ended(Outcome::Unknown, Some("gc_aborted")),
            Some(
                GcState::Marking
                | GcState::Repacking
                | GcState::Waiting
                | GcState::Verifying
                | GcState::Sweeping,
            )
            | None => continue,
        };
        written += write(state, &row, finished(entry, &row)?).await?;
    }
    match unread {
        Some(error) => Err(sqlx::Error::Decode(error.into())),
        None => Ok(written),
    }
}

/// `done`, with what the report of the cycle says it erased and the storage kept.
async fn swept(state: &AppState, cycle: &str) -> anyhow::Result<Entry> {
    let mut entry = ended(Outcome::Done, None);
    if let Some(report) = db::load_plan_report(state, cycle).await? {
        for (name, count) in [
            ("packs_deleted", report.summary.packs_deleted),
            ("bytes_freed", report.summary.bytes_freed),
            ("locked_versions", report.locked.len() as u64),
            ("locked_bytes", report.summary.locked_bytes),
        ] {
            let count = i64::try_from(count).unwrap_or(i64::MAX);
            entry.details.insert(name.into(), count.into());
        }
    }
    Ok(entry)
}

fn ended(outcome: Outcome, code: Option<&str>) -> Entry {
    Entry {
        outcome,
        code: code.map(Into::into),
        ..Entry::default()
    }
}

/// How a job or a download that did not finish ended: nothing changed only if
/// it never left the server.
fn unfinished(row: &AnyRow, state: &str) -> sqlx::Result<Entry> {
    let code: Option<String> = row.try_get("error_code")?;
    let sent: Option<i64> = row.try_get("sent_at")?;
    let outcome = match sent {
        None => Outcome::Failed,
        Some(_) => Outcome::Unknown,
    };
    Ok(ended(outcome, Some(code.as_deref().unwrap_or(state))))
}

/// Adds when the work ended; the record itself has the time it was written.
fn finished(mut entry: Entry, row: &AnyRow) -> sqlx::Result<Entry> {
    if let Some(at) = row.try_get::<Option<i64>, _>("finished_at")? {
        entry.details.insert("finished_at".into(), at.into());
    }
    Ok(entry)
}

/// Writes `entry` as the outcome of the event in `row`, unless someone else
/// gave it one since the row was read.
async fn write(state: &AppState, row: &AnyRow, entry: Entry) -> sqlx::Result<u64> {
    let event = row.try_get("seq")?;
    let expected = row.try_get("outcome_seq")?;
    let seq = write_outcome(state, event, expected, entry).await?;
    Ok(u64::from(seq.is_some()))
}
