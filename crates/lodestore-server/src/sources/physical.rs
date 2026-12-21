//! The physical PostgreSQL policies of a host.
//!
//! The WAL of a cluster is one stream and its retention one rule, so a host may have at most one
//! physical policy, enabled or not: a disabled one still receives WAL.

use std::collections::{HashMap, HashSet};

use lodestore_format::pg_chain::BaseStateKind;
use lodestore_policy::source::Source;
use sqlx::Row;

use super::api::open_alerts;
use super::{DbServer, DbType};
use crate::alerts::model::{AlertType, WAL_FACTS_FRESH};
use crate::catalog::pg_chain::{ArchiveFacts, window_summary};
use crate::db::now_ms;
use crate::error::ApiError;
use crate::policies::matching::load_agents;
use crate::policies::{PolicyRow, all_policies, policies_of_host};
use crate::state::AppState;

pub const PG_PHYSICAL_CAPABILITY: &str = "pg_physical_v1";

pub const PHYSICAL_POLICY_CONFLICT: &str = "pg_physical_policy_conflict";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhysicalPolicy {
    pub id: String,
    pub name: String,
    /// A policy with a schedule runs on its own; one without is only run by hand.
    pub enabled: bool,
}

/// Every policy that backs up PostgreSQL clusters of this host, including disabled ones.
pub async fn physical_policies(
    state: &AppState,
    host_id: &str,
) -> anyhow::Result<Vec<PhysicalPolicy>> {
    let rows = all_policies(state).await?;
    let Some(host) = load_agents(state)
        .await?
        .into_iter()
        .find(|a| a.id == host_id)
    else {
        return Ok(Vec::new());
    };
    Ok(policies_of_host(&host, &rows)
        .into_iter()
        .filter(|r| matches!(&r.policy.spec.source, Some(Source::Postgres(d)) if d.is_physical()))
        .map(|r| PhysicalPolicy {
            id: r.id.clone(),
            name: r.policy.metadata.name.clone(),
            enabled: r.policy.spec.schedule.is_some(),
        })
        .collect())
}

/// The ports of the PostgreSQL servers of a host whose clusters a physical policy protects now.
/// `policies` are the ones that cover the host.
// The agent's claims are enough for a view: that a base restores is the server's own check.
pub(super) async fn protected_ports(
    state: &AppState,
    host_id: &str,
    repository_id: &str,
    capabilities: &[String],
    policies: &[PolicyRow],
    servers: &[DbServer],
) -> Result<HashSet<u16>, ApiError> {
    let mut protected = HashSet::new();
    let physical: Vec<_> = policies
        .iter()
        .filter(|p| matches!(&p.policy.spec.source, Some(Source::Postgres(d)) if d.is_physical()))
        .collect();
    let [only] = physical.as_slice() else {
        return Ok(protected);
    };
    if only.policy.spec.schedule.is_none()
        || !capabilities.iter().any(|c| c == PG_PHYSICAL_CAPABILITY)
    {
        return Ok(protected);
    }
    let fresh = i64::try_from(WAL_FACTS_FRESH.as_millis()).unwrap_or(i64::MAX);
    let facts: HashMap<String, ArchiveFacts> = sqlx::query(
        "SELECT sysid, facts_json FROM pg_archive_status WHERE host_id = $1 AND received_at >= $2",
    )
    .bind(host_id)
    .bind(now_ms().saturating_sub(fresh))
    .fetch_all(&state.db.pool)
    .await?
    .iter()
    .filter_map(|row| {
        let facts = serde_json::from_str(&row.try_get::<String, _>("facts_json").ok()?).ok()?;
        Some((row.try_get("sysid").ok()?, facts))
    })
    .collect();
    let failing = open_alerts(state, AlertType::WalArchiveFailing, host_id).await?;
    let gapped = open_alerts(state, AlertType::WalChainGap, host_id).await?;
    for server in servers.iter().filter(|s| s.kind == DbType::Postgres) {
        let Ok(sysid) = server.server_id.parse::<u64>() else {
            continue;
        };
        let key = sysid.to_string();
        let archiving = facts.get(&key).is_some_and(|f| {
            f.port == u32::from(server.port)
                && f.unavailable_reason.is_empty()
                && !f.standby
                && f.archive_mode_on
                && f.archive_command_ours
                && f.archive_library_empty
        });
        if !archiving || failing.contains(&key) || gapped.contains(&key) {
            continue;
        }
        match window_summary(state, repository_id, host_id, sysid).await {
            Ok(summary) => {
                let bases = &summary.window.bases;
                if bases.iter().any(|b| b.state == BaseStateKind::Restorable) {
                    protected.insert(server.port);
                }
            }
            Err(error) => {
                tracing::warn!(%error, host = host_id, sysid, "cannot compute the recovery window for the sources");
            }
        }
    }
    Ok(protected)
}

pub fn conflict_message(policies: &[PhysicalPolicy]) -> String {
    let names: Vec<&str> = policies.iter().map(|p| p.name.as_str()).collect();
    format!(
        "This host has more than one physical PostgreSQL policy: {}. They share one WAL stream and one retention, so only one is allowed. Delete all but one.",
        names.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_message_names_every_policy() {
        let policy = |name: &str, enabled| PhysicalPolicy {
            id: name.into(),
            name: name.into(),
            enabled,
        };
        let text = conflict_message(&[policy("pg-main", true), policy("pg-old", false)]);
        assert!(text.contains("pg-main, pg-old"), "{text}");
    }
}
