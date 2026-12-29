//! What the request layer could not finish: outcomes that were not written,
//! events whose process died before it wrote one, and work that ran on.

use std::time::Duration;

use lodestore_format::audit::Outcome;
use sqlx::Row;
use tokio_util::sync::CancellationToken;

use super::{Entry, outcomes, refusals, retention, write_outcome};
use crate::db::now_ms;
use crate::state::AppState;

const TICK: Duration = Duration::from_secs(10);
/// Every five minutes.
const TICKS_PER_SWEEP: u64 = 30;
/// Retention looks once an hour, and at every tick while it has more to delete.
const TICKS_PER_EXPIRY: u64 = 360;
/// An event still `started` after this long will never get its outcome.
const LOST_AFTER_MS: i64 = 3_600_000;

pub async fn run(state: AppState, stop: CancellationToken) -> anyhow::Result<()> {
    let mut tick = tokio::time::interval(TICK);
    let mut expiring = false;
    for ticks in 0u64.. {
        tokio::select! {
            _ = stop.cancelled() => return Ok(()),
            _ = tick.tick() => {}
        }
        refusals::flush_due(&state, now_ms()).await;
        flush(&state).await;
        if let Err(error) = outcomes::tick(&state).await {
            tracing::warn!(%error, "writing the outcomes of finished work failed");
        }
        if expiring || ticks % TICKS_PER_EXPIRY == 0 {
            expiring = retention::expire(&state, now_ms())
                .await
                .unwrap_or_else(|error| {
                    tracing::warn!(%error, "deleting expired audit records failed");
                    false
                });
        }
        if ticks % TICKS_PER_SWEEP == 0 {
            match close_lost(&state, now_ms()).await {
                Ok(0) => {}
                Ok(closed) => tracing::warn!(closed, "audit events without an outcome closed"),
                Err(error) => tracing::warn!(%error, "closing lost audit events failed"),
            }
        }
    }
    Ok(())
}

/// Writes the outcomes that are waiting, oldest first, until one fails.
pub async fn flush(state: &AppState) {
    while let Some(pending) = state.audit.take() {
        if !pending.write(state).await {
            state.audit.put_back(pending);
            break;
        }
    }
}

/// Closes as `unknown` the events that are `started` and older than an hour,
/// and returns how many.
pub async fn close_lost(state: &AppState, now: i64) -> sqlx::Result<u64> {
    let lost = sqlx::query(
        "SELECT seq, outcome_seq FROM audit_events \
         WHERE kind = 'event' AND outcome = 'started' AND at < $1 ORDER BY seq LIMIT 1000",
    )
    .bind(now - LOST_AFTER_MS)
    .fetch_all(&state.db.pool)
    .await?;
    let mut closed = 0;
    for row in lost {
        let entry = Entry {
            outcome: Outcome::Unknown,
            code: Some("interrupted".into()),
            ..Entry::default()
        };
        let event = row.try_get("seq")?;
        let expected = row.try_get("outcome_seq")?;
        if write_outcome(state, event, expected, entry)
            .await?
            .is_some()
        {
            closed += 1;
        }
    }
    Ok(closed)
}
