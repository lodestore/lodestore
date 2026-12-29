//! Reading the log. An event is shown with everything its outcome records say.

use std::collections::{BTreeMap, HashMap, HashSet};

use axum::Json;
use axum::extract::{Query, State};
use lodestore_format::audit::{Actor, Outcome, Record};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::Row;
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::auth::tokens::{AuditRead, Scoped};
use crate::error::{ApiError, ErrorBody};
use crate::state::AppState;

const PAGE_SIZE: i64 = 50;

#[derive(Serialize, ToSchema)]
pub struct AuditPage {
    pub items: Vec<AuditItem>,
    pub total: u64,
    /// When the log began, in milliseconds since the Unix epoch.
    pub started_at: i64,
}

#[derive(Serialize, ToSchema)]
pub struct AuditItem {
    pub seq: u64,
    pub at: i64,
    pub actor: Option<AuditActor>,
    pub address: Option<String>,
    pub action: String,
    pub object: Option<AuditObject>,
    /// `started`, `running`, `done`, `refused`, `failed` or `unknown`. `refused` and `failed`
    /// mean that nothing changed; `unknown` that the server cannot promise either way.
    pub outcome: String,
    pub code: Option<String>,
    pub needs: Vec<String>,
    pub count: Option<u64>,
    pub first_at: Option<i64>,
    pub follow: Option<AuditFollow>,
    #[schema(value_type = Vec<Object>)]
    pub changes: Vec<Value>,
    #[schema(value_type = Object)]
    pub details: BTreeMap<String, Value>,
}

/// As it was when the record was written.
#[derive(Serialize, ToSchema)]
pub struct AuditActor {
    pub kind: String,
    pub id: Option<String>,
    pub name: Option<String>,
    pub role: Option<String>,
    pub owner: Option<AuditOwner>,
    /// Whether it is still there.
    pub exists: bool,
}

#[derive(Serialize, ToSchema)]
pub struct AuditOwner {
    pub id: String,
    pub name: String,
}

/// As it was when the record was written.
#[derive(Serialize, ToSchema)]
pub struct AuditObject {
    pub kind: String,
    pub id: Option<String>,
    pub name: Option<String>,
    /// Whether it is still there.
    pub exists: bool,
}

#[derive(Serialize, ToSchema)]
pub struct AuditFollow {
    pub kind: String,
    pub id: String,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AuditQuery {
    pub page: Option<u64>,
}

#[utoipa::path(
    get,
    tag = "Audit",
    operation_id = "list_audit_records",
    summary = "List audit records",
    description = "Who did what, newest first, 50 to a page.",
    security(("session" = []), ("bearer" = ["audit:read"])),
    path = "/api/v1/audit/records",
    params(AuditQuery),
    responses(
        (status = 200, description = "A page of the log", body = AuditPage),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`forbidden`: the role does not include `audit:read`", body = ErrorBody),
    )
)]
async fn list_records(
    State(state): State<AppState>,
    _auth: Scoped<AuditRead>,
    Query(query): Query<AuditQuery>,
) -> Result<Json<AuditPage>, ApiError> {
    let pool = &state.db.pool;
    let offset = i64::try_from(query.page.unwrap_or(1).max(1) - 1)
        .unwrap_or(i64::MAX)
        .saturating_mul(PAGE_SIZE);
    let started_at: i64 = sqlx::query_scalar("SELECT started_at FROM audit_head WHERE id = 1")
        .fetch_one(pool)
        .await?;
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE kind = 'event'")
        .fetch_one(pool)
        .await?;
    let events = sqlx::query(
        "SELECT seq, at, action, body FROM audit_events WHERE kind = 'event' \
         ORDER BY seq DESC LIMIT $1 OFFSET $2",
    )
    .bind(PAGE_SIZE)
    .bind(offset)
    .fetch_all(pool)
    .await?;
    let mut records = Vec::with_capacity(events.len());
    for row in &events {
        let seq: i64 = row.try_get("seq")?;
        let record = Record::parse(&row.try_get::<String, _>("body")?);
        // One damaged record must not hide the log.
        records.push((
            seq,
            match record {
                Ok(record) => record,
                Err(error) => {
                    tracing::warn!(%error, seq, "an audit record cannot be read");
                    Record {
                        seq: u64::try_from(seq).unwrap_or_default(),
                        at: row.try_get("at")?,
                        action: row.try_get("action")?,
                        outcome: Outcome::Unknown,
                        code: Some("unreadable".into()),
                        ..Record::default()
                    }
                }
            },
        ));
    }
    let outcomes = outcomes(&state, &records).await?;
    for (seq, record) in &mut records {
        for outcome in outcomes.get(seq).into_iter().flatten() {
            merge(record, outcome);
        }
    }
    let existing = existing(&state, records.iter().map(|(_, record)| record)).await?;
    Ok(Json(AuditPage {
        items: records
            .into_iter()
            .map(|(_, record)| item(record, &existing))
            .collect(),
        total: u64::try_from(total).unwrap_or_default(),
        started_at,
    }))
}

/// The outcome records of `events`, oldest first.
async fn outcomes(
    state: &AppState,
    events: &[(i64, Record)],
) -> Result<HashMap<i64, Vec<Record>>, ApiError> {
    let mut found: HashMap<i64, Vec<Record>> = HashMap::new();
    if events.is_empty() {
        return Ok(found);
    }
    let marks: Vec<String> = (1..=events.len()).map(|n| format!("${n}")).collect();
    let sql = format!(
        "SELECT of_seq, seq, body FROM audit_events WHERE of_seq IN ({}) ORDER BY seq",
        marks.join(", ")
    );
    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
    for (seq, _) in events {
        query = query.bind(*seq);
    }
    for row in query.fetch_all(&state.db.pool).await? {
        match Record::parse(&row.try_get::<String, _>("body")?) {
            Ok(record) => found
                .entry(row.try_get("of_seq")?)
                .or_default()
                .push(record),
            Err(error) => {
                let seq: i64 = row.try_get("seq")?;
                tracing::warn!(%error, seq, "an audit record cannot be read");
            }
        }
    }
    Ok(found)
}

/// Adds what a later outcome says to its event.
fn merge(event: &mut Record, outcome: &Record) {
    event.outcome.clone_from(&outcome.outcome);
    event.code.clone_from(&outcome.code);
    event.changes.extend(outcome.changes.iter().cloned());
    event.details.extend(outcome.details.clone());
    if !outcome.needs.is_empty() {
        event.needs.clone_from(&outcome.needs);
    }
    event.count = outcome.count.or(event.count);
    event.first_at = outcome.first_at.or(event.first_at);
    if outcome.follow.is_some() {
        event.follow.clone_from(&outcome.follow);
    }
    if outcome.object.is_some() {
        event.object.clone_from(&outcome.object);
    }
}

/// The table that holds the things of a kind.
fn table(kind: &str) -> Option<&'static str> {
    match kind {
        "user" => Some("admin_users"),
        "token" => Some("api_tokens"),
        "host" => Some("agents"),
        "repository" => Some("repositories"),
        "channel" => Some("notification_channels"),
        "job" => Some("jobs"),
        "policy" => Some("policies"),
        "rollout" => Some("agent_rollouts"),
        _ => None,
    }
}

/// Which of the actors and objects named on the page are still there, in one query.
async fn existing<'a>(
    state: &AppState,
    records: impl Iterator<Item = &'a Record>,
) -> Result<HashSet<(String, String)>, ApiError> {
    let mut named: BTreeMap<&'static str, (String, HashSet<&str>)> = BTreeMap::new();
    for record in records {
        let actor = record.actor.as_ref();
        let actor = actor.and_then(|actor| Some((actor.kind.as_str(), actor.id.as_deref()?)));
        let object = record.object.as_ref();
        let object = object.and_then(|object| Some((object.kind.as_str(), object.id.as_deref()?)));
        for (kind, id) in actor.into_iter().chain(object) {
            if let Some(table) = table(kind) {
                let (_, ids) = named
                    .entry(table)
                    .or_insert_with(|| (kind.to_string(), HashSet::new()));
                ids.insert(id);
            }
        }
    }
    let mut binds: Vec<&str> = Vec::new();
    let selects: Vec<String> = named
        .iter()
        .map(|(table, (kind, ids))| {
            let marks: Vec<String> = ids
                .iter()
                .map(|id| {
                    binds.push(id);
                    format!("${}", binds.len())
                })
                .collect();
            // `kind` passed `table`, so it is one of the literals there.
            format!(
                "SELECT '{kind}' AS kind, id FROM {table} WHERE id IN ({})",
                marks.join(", ")
            )
        })
        .collect();
    let mut found = HashSet::new();
    if selects.is_empty() {
        return Ok(found);
    }
    let mut query = sqlx::query(sqlx::AssertSqlSafe(selects.join(" UNION ALL ")));
    for id in binds {
        query = query.bind(id);
    }
    for row in query.fetch_all(&state.db.pool).await? {
        found.insert((row.try_get("kind")?, row.try_get("id")?));
    }
    Ok(found)
}

fn item(record: Record, existing: &HashSet<(String, String)>) -> AuditItem {
    let exists = |kind: &str, id: &Option<String>| {
        id.as_ref()
            .is_some_and(|id| existing.contains(&(kind.to_string(), id.clone())))
    };
    let actor = record.actor.map(|actor: Actor| AuditActor {
        exists: exists(actor.kind.as_str(), &actor.id),
        kind: actor.kind.as_str().into(),
        id: actor.id,
        name: actor.name.map(|name| name.as_str().into()),
        role: actor.role,
        owner: actor.owner.map(|owner| AuditOwner {
            id: owner.id,
            name: owner.name.as_str().into(),
        }),
    });
    AuditItem {
        seq: record.seq,
        at: record.at,
        actor,
        address: record.address,
        action: record.action,
        object: record.object.map(|object| AuditObject {
            exists: exists(&object.kind, &object.id),
            kind: object.kind,
            id: object.id,
            name: object.name.map(|name| name.as_str().into()),
        }),
        outcome: record.outcome.as_str().into(),
        code: record.code,
        needs: record.needs,
        count: record.count,
        first_at: record.first_at,
        follow: record.follow.map(|follow| AuditFollow {
            kind: follow.kind,
            id: follow.id,
        }),
        changes: record
            .changes
            .iter()
            .filter_map(|change| serde_json::to_value(change).ok())
            .collect(),
        details: record
            .details
            .iter()
            .filter_map(|(name, value)| Some((name.clone(), serde_json::to_value(value).ok()?)))
            .collect(),
    }
}

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(list_records))
}
