//! What an id in a path names, read before the handler runs: after a deletion
//! nothing could say it.

use std::collections::BTreeMap;

use data_encoding::BASE64URL_NOPAD;
use lodestore_format::audit::Detail;
use sqlx::Row;
use sqlx::any::AnyRow;

use crate::state::AppState;

#[derive(Debug)]
pub struct Found {
    /// The kind and id the record names. A snapshot and a download are
    /// recorded under the host they come from.
    pub kind: &'static str,
    pub id: Option<String>,
    pub name: String,
    /// What the database knows about the action before it starts.
    pub facts: BTreeMap<String, Detail>,
}

/// The thing of `kind` that `id` names. `None` if there is none or the database
/// does not answer: an id that names nothing may be anything the client typed,
/// a secret included.
pub async fn find(state: &AppState, kind: &str, id: &str) -> Option<Found> {
    match lookup(state, kind, id).await {
        Ok(found) => found,
        Err(error) => {
            tracing::warn!(%error, kind, "looking up an object for the audit log failed");
            None
        }
    }
}

async fn lookup(state: &AppState, kind: &str, id: &str) -> sqlx::Result<Option<Found>> {
    let (kind, sql): (&'static str, &'static str) = match kind {
        "user" => (
            "user",
            "SELECT id, username AS name FROM admin_users WHERE id = $1",
        ),
        "token" => ("token", "SELECT id, name FROM api_tokens WHERE id = $1"),
        "host" => (
            "host",
            "SELECT id, hostname AS name FROM agents WHERE id = $1",
        ),
        "repository" => (
            "repository",
            "SELECT id, name FROM repositories WHERE id = $1",
        ),
        "channel" => (
            "channel",
            "SELECT id, name FROM notification_channels WHERE id = $1",
        ),
        "job" => (
            "job",
            "SELECT j.id, COALESCE(j.policy_name, a.hostname) AS name FROM jobs j \
             JOIN agents a ON a.id = j.host_id WHERE j.id = $1",
        ),
        "policy" => ("policy", "SELECT id, name FROM policies WHERE name = $1"),
        "rollout" => (
            "rollout",
            "SELECT id, target_version AS name FROM agent_rollouts WHERE id = $1",
        ),
        "snapshot" => (
            "host",
            "SELECT host_id AS id, hostname AS name, id AS snapshot, time_ms AS snapshot_at, \
             policy_name AS policy FROM snapshots WHERE id = $1",
        ),
        "download" => (
            "host",
            "SELECT d.host_id AS id, d.hostname AS name, d.snapshot_id AS snapshot, \
             s.time_ms AS snapshot_at, s.policy_name AS policy, d.items_json, d.format, \
             d.started_by FROM downloads d LEFT JOIN snapshots s ON s.id = d.snapshot_id \
             WHERE d.id = $1",
        ),
        _ => return Ok(None),
    };
    let Some(row) = sqlx::query(sql)
        .bind(id)
        .fetch_optional(&state.db.pool)
        .await?
    else {
        return Ok(None);
    };
    Ok(Some(Found {
        kind,
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        facts: facts(&row),
    }))
}

/// The columns of a snapshot or a download; other kinds have none of them.
fn facts(row: &AnyRow) -> BTreeMap<String, Detail> {
    let mut facts = BTreeMap::new();
    let text = |column: &str| row.try_get::<Option<String>, _>(column).ok().flatten();
    for column in ["snapshot", "policy", "format", "started_by"] {
        if let Some(value) = text(column) {
            facts.insert(column.into(), value.into());
        }
    }
    if let Ok(Some(at)) = row.try_get::<Option<i64>, _>("snapshot_at") {
        facts.insert("snapshot_at".into(), at.into());
    }
    if let Some(items) = text("items_json") {
        let items: Vec<String> = serde_json::from_str(&items).unwrap_or_default();
        let paths: Vec<Vec<u8>> = items
            .iter()
            .filter_map(|item| BASE64URL_NOPAD.decode(item.as_bytes()).ok())
            .collect();
        facts.insert("paths".into(), super::paths(&paths));
    }
    facts
}
