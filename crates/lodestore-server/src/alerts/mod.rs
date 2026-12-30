pub mod api;
pub mod evaluate;
pub mod inputs;
pub mod model;
pub mod reconcile;
pub mod text;

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::Context;
use sqlx::Row;
use tokio_util::sync::CancellationToken;

use crate::audit::integrity;
use crate::catalog::pg_chain;
use crate::db::now_ms;
use crate::state::AppState;

/// Clusters whose WAL conflicts one pass recounts.
const MAX_CONFLICT_CHECKS: usize = 16;

pub async fn tick(state: &AppState, now_ms: i64) -> anyhow::Result<reconcile::Reconciled> {
    let thresholds = model::load_thresholds(state).await?;
    if let Err(error) = pg_chain::recount_conflicts(state, MAX_CONFLICT_CHECKS, now_ms).await {
        tracing::warn!(
            error = format!("{error:#}"),
            "recounting WAL conflicts failed"
        );
    }
    if let Err(error) = inputs::refresh_windows(state, now_ms).await {
        tracing::warn!(
            error = format!("{error:#}"),
            "computing recovery windows failed"
        );
    }
    // What spoils the other alerts does not silence those of the audit log.
    let (mut inputs, failed) = match inputs::gather(state, now_ms).await {
        Ok(inputs) => (inputs, false),
        Err(error) => {
            tracing::warn!("reading what alerts are made of failed: {error:#}");
            (inputs::Inputs::default(), true)
        }
    };
    inputs.audit = integrity::watch(state)
        .await
        .inspect_err(|error| tracing::warn!("reading the state of the audit log failed: {error:#}"))
        .ok();
    let unread = match inputs.audit {
        Some(_) => 0,
        None => state.audit.unread.load(Ordering::SeqCst).saturating_add(1),
    };
    state.audit.unread.store(unread, Ordering::SeqCst);
    if let Err(error) = inputs::record_gone(state, &mut inputs.hosts, now_ms).await {
        tracing::warn!(
            error = format!("{error:#}"),
            "recording gone source instances failed"
        );
    }
    if let Err(error) = inputs::record_unprotected(state, &mut inputs, now_ms).await {
        tracing::warn!(
            error = format!("{error:#}"),
            "recording unprotected guests failed"
        );
    }
    let mut candidates = evaluate::evaluate(&inputs, now_ms, state.started_at_ms, &thresholds);
    if unread >= 2 {
        candidates.push(evaluate::audit_unread());
    }
    let unknown = reconcile::Unknown {
        server_cert: inputs.server_cert.is_none(),
        policies: inputs.unreadable_policies.iter().cloned().collect(),
        plugin_scopes: inputs.plugin_scopes.clone(),
        unread: failed,
        audit_unread: inputs.audit.is_none(),
        audit: inputs
            .audit
            .as_ref()
            .map(evaluate::audit_held)
            .unwrap_or_default(),
    };
    reconcile::reconcile(state, candidates, &unknown, now_ms).await
}

/// Puts who closed an alert of the audit log, and why, into it, for the
/// notification that closes it. The decision stands whether this works or not.
pub async fn closed_by(state: &AppState, key: &str, detail: &str) {
    let result = sqlx::query(
        "UPDATE alerts SET detail = $1, updated_at = $2 WHERE key = $3 AND state = 'firing'",
    )
    .bind(text::plain(detail))
    .bind(now_ms())
    .bind(key)
    .execute(&state.db.pool)
    .await;
    if let Err(error) = result {
        tracing::warn!(%error, key, "naming who closed an alert of the audit log failed");
    }
}

pub async fn run(state: AppState, stop: CancellationToken) -> anyhow::Result<()> {
    let period = Duration::from_secs(state.config.schedule_tick_secs.max(1));
    let mut interval = tokio::time::interval(period);
    loop {
        tokio::select! {
            _ = stop.cancelled() => return Ok(()),
            _ = interval.tick() => {}
        }
        if let Err(error) = tick(&state, now_ms()).await {
            tracing::warn!(%error, "alert evaluation failed");
        }
    }
}

pub async fn silences(
    state: &AppState,
    now_ms: i64,
) -> anyhow::Result<HashMap<String, Option<i64>>> {
    let rows = sqlx::query(
        "SELECT host_id, until_ms FROM alert_silences WHERE until_ms IS NULL OR until_ms > $1",
    )
    .bind(now_ms)
    .fetch_all(&state.db.pool)
    .await
    .context("reading alert silences")?;
    rows.iter()
        .map(|row| Ok((row.try_get("host_id")?, row.try_get("until_ms")?)))
        .collect()
}

pub async fn is_silenced(state: &AppState, host_id: &str, now_ms: i64) -> anyhow::Result<bool> {
    let row = sqlx::query(
        "SELECT host_id FROM alert_silences \
         WHERE host_id = $1 AND (until_ms IS NULL OR until_ms > $2)",
    )
    .bind(host_id)
    .bind(now_ms)
    .fetch_optional(&state.db.pool)
    .await
    .context("reading an alert silence")?;
    Ok(row.is_some())
}
