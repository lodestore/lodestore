//! The physical PostgreSQL policies of a host.
//!
//! The WAL of a cluster is one stream and its retention one rule, so a host may have at most one
//! physical policy, enabled or not: a disabled one still receives WAL.

use lodestore_policy::source::Source;

use crate::policies::matching::load_agents;
use crate::policies::{all_policies, policies_of_host};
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
