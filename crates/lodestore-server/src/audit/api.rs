//! Reading the log. An event is shown with everything its outcome records say.

use std::collections::{BTreeMap, HashMap, HashSet};

use anyhow::anyhow;
use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use lodestore_format::audit::{Actor, Change, Outcome, Record, Scalar};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::Row;
use sqlx::any::AnyRow;
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use super::export::{Export, Filter, Format, Scope, Span, Wanted};
use super::integrity::{self, AuditIntegrity};
use super::{ACTIONS, acknowledge, log, retention, seal, stores};
use crate::audit;
use crate::auth::tokens::{AuditRead, Scoped, SettingsWrite};
use crate::db::now_ms;
use crate::error::{ApiError, ErrorBody};
use crate::state::AppState;

const PAGE_SIZE: i64 = 50;
/// Actors a list to pick from holds at most.
const ACTORS: i64 = 500;

#[derive(Serialize, ToSchema)]
pub struct AuditPage {
    pub items: Vec<AuditItem>,
    pub total: u64,
    /// Every record from the start of the period, or of the log, to its end:
    /// what an export of all records of the period holds.
    pub period_records: u64,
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
pub struct PageQuery {
    /// One-based page number.
    pub page: Option<u64>,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ExportQuery {
    /// `all` (the default) takes every record of the period and can be checked
    /// for completeness; `filtered` takes what the filter selects and cannot.
    #[serde(default)]
    #[param(inline)]
    pub scope: Scope,
    /// `jsonl` (the default) or `csv`, which only a filtered export can be.
    #[serde(default)]
    #[param(inline)]
    pub format: Format,
    /// Every record after this number, instead of a period: the `last` of the
    /// previous export.
    pub after: Option<u64>,
}

#[derive(Serialize, ToSchema)]
pub struct AuditActors {
    pub items: Vec<AuditActorName>,
}

/// Somebody the log names, as the latest of their records does.
#[derive(Serialize, ToSchema)]
pub struct AuditActorName {
    pub kind: String,
    pub id: String,
    pub name: String,
}

#[utoipa::path(
    get,
    tag = "Audit",
    operation_id = "list_audit_records",
    summary = "List audit records",
    description = "Who did what, newest first, 50 to a page. A later record moves what a page \
        holds, never the order.",
    security(("session" = []), ("bearer" = ["audit:read"])),
    path = "/api/v1/audit/records",
    params(Filter, PageQuery),
    responses(
        (status = 200, description = "A page of the log", body = AuditPage),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`forbidden`: the role does not include `audit:read`", body = ErrorBody),
        (status = 422, description = "No such group or outcome, or a period that ends before it starts", body = ErrorBody),
    )
)]
async fn list_records(
    State(state): State<AppState>,
    _auth: Scoped<AuditRead>,
    Query(filter): Query<Filter>,
    Query(page): Query<PageQuery>,
) -> Result<Json<AuditPage>, ApiError> {
    let pool = &state.db.pool;
    let filter = filter.checked()?;
    let offset = i64::try_from(page.page.unwrap_or(1).max(1) - 1)
        .unwrap_or(i64::MAX)
        .saturating_mul(PAGE_SIZE);
    let started_at: i64 = sqlx::query_scalar("SELECT started_at FROM audit_head WHERE id = 1")
        .fetch_one(pool)
        .await?;
    let mut binds = Vec::new();
    let condition = filter.condition(&mut binds);
    let sql = format!("SELECT COUNT(*) FROM audit_events e WHERE {condition}");
    let mut count = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(sql));
    for value in &binds {
        count = count.bind(value.as_str());
    }
    let total = count.fetch_one(pool).await?;
    let sql = format!(
        "SELECT e.seq, e.at, e.action, e.body FROM audit_events e WHERE {condition} \
         ORDER BY e.seq DESC LIMIT {PAGE_SIZE} OFFSET {offset}"
    );
    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
    for value in &binds {
        query = query.bind(value.as_str());
    }
    let events = query.fetch_all(pool).await?;
    Ok(Json(AuditPage {
        items: items(&state, &events).await?,
        total: u64::try_from(total).unwrap_or_default(),
        period_records: Span::records(&state, filter.from, filter.to).await?,
        started_at,
    }))
}

/// The events of `rows` (`seq, at, action, body`), in their order, each with
/// what its outcomes say.
pub(super) async fn items(state: &AppState, rows: &[AnyRow]) -> Result<Vec<AuditItem>, ApiError> {
    let mut records = Vec::with_capacity(rows.len());
    for row in rows {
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
    let outcomes = outcomes(state, &records).await?;
    for (seq, record) in &mut records {
        for outcome in outcomes.get(seq).into_iter().flatten() {
            merge(record, outcome);
        }
    }
    let existing = existing(state, records.iter().map(|(_, record)| record)).await?;
    Ok(records
        .into_iter()
        .map(|(_, record)| item(record, &existing))
        .collect())
}

#[utoipa::path(
    get,
    tag = "Audit",
    operation_id = "list_audit_actors",
    summary = "List who the audit log names",
    description = "The users, tokens and hosts of the log, each under their latest name, at most \
        500, by name.",
    security(("session" = []), ("bearer" = ["audit:read"])),
    path = "/api/v1/audit/actors",
    responses(
        (status = 200, description = "Who has acted", body = AuditActors),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`forbidden`: the role does not include `audit:read`", body = ErrorBody),
    )
)]
async fn list_actors(
    State(state): State<AppState>,
    _auth: Scoped<AuditRead>,
) -> Result<Json<AuditActors>, ApiError> {
    let rows = sqlx::query(
        "SELECT actor_kind, actor_id, actor_name FROM audit_events WHERE seq IN \
         (SELECT MAX(seq) FROM audit_events WHERE kind = 'event' AND actor_id <> '' \
         GROUP BY actor_kind, actor_id) ORDER BY LOWER(actor_name), actor_id LIMIT $1",
    )
    .bind(ACTORS)
    .fetch_all(&state.db.pool)
    .await?;
    let items = rows
        .iter()
        .map(|row| {
            Ok(AuditActorName {
                kind: row.try_get("actor_kind")?,
                id: row.try_get("actor_id")?,
                name: row.try_get("actor_name")?,
            })
        })
        .collect::<Result<_, sqlx::Error>>()?;
    Ok(Json(AuditActors { items }))
}

#[utoipa::path(
    get,
    tag = "Audit",
    operation_id = "export_audit_records",
    summary = "Export audit records",
    description = "Streams the log as a file. With `scope=all` it holds every record of the \
        period, or after the number `after`, as JSON Lines: a header, then each record's exact \
        bytes with its hash and seals, so that a missing edge shows. With `scope=filtered` it \
        holds the events the filter selects, as JSON Lines or CSV, and cannot be checked. The \
        export is itself recorded.",
    security(("session" = []), ("bearer" = ["audit:read"])),
    path = "/api/v1/audit/export",
    params(ExportQuery, Filter),
    responses(
        (status = 200, description = "The file", content((String = "application/x-ndjson"), (String = "text/csv"))),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`forbidden`: the role does not include `audit:read`", body = ErrorBody),
        (status = 422, description = "Options that do not go together, or `after` past the end of the log", body = ErrorBody),
    )
)]
async fn export_records(
    State(state): State<AppState>,
    _auth: Scoped<AuditRead>,
    Query(query): Query<ExportQuery>,
    Query(filter): Query<Filter>,
) -> Result<Response, ApiError> {
    let filter = filter.checked()?;
    let invalid = |message: &str| ApiError::Validation(message.into());
    // The record of this request: the file ends there at the latest.
    let (event, _) = audit::current().ok_or_else(|| anyhow!("an export without its record"))?;
    let export = match query.scope {
        Scope::All => {
            if filter.narrows() {
                return Err(invalid(
                    "An export of all records takes a period or `after`, and no filter.",
                ));
            }
            if query.format == Format::Csv {
                return Err(invalid("An export of all records is JSON Lines only."));
            }
            let wanted = match query.after {
                Some(_) if filter.from.is_some() || filter.to.is_some() => {
                    return Err(invalid("Give either `after` or a period."));
                }
                Some(after) => Wanted::After(after),
                None => Wanted::Period {
                    from: filter.from,
                    to: filter.to,
                },
            };
            Export::all(&state, wanted, event).await?
        }
        Scope::Filtered => {
            if query.after.is_some() {
                return Err(invalid("`after` goes with `scope=all` only."));
            }
            Export::filtered(&state, filter.clone(), query.format, event).await?
        }
    };
    for (name, value) in [("from", filter.from), ("to", filter.to)] {
        if let Some(value) = value {
            audit::fact(name, value);
        }
    }
    if let Some(after) = query.after {
        audit::fact("after", i64::try_from(after).unwrap_or(i64::MAX));
    }
    audit::fact(
        "scope",
        match query.scope {
            Scope::All => "all",
            Scope::Filtered => "filtered",
        },
    );
    let (format, content_type) = match query.format {
        Format::Jsonl => ("jsonl", "application/x-ndjson"),
        Format::Csv => ("csv", "text/csv; charset=utf-8"),
    };
    audit::fact("format", format);
    audit::fact("records", i64::try_from(export.records).unwrap_or(i64::MAX));
    let disposition = format!("attachment; filename=\"{}\"", export.file_name);
    Ok((
        [
            (CONTENT_TYPE, content_type.to_string()),
            (CONTENT_DISPOSITION, disposition),
            (CACHE_CONTROL, "no-store".to_string()),
        ],
        export.into_body(),
    )
        .into_response())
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

#[derive(Serialize, ToSchema)]
pub struct AuditRetention {
    /// How long records are kept; `null` when the record that sets it can't be
    /// verified.
    pub days: Option<i64>,
    /// Why nothing is deleted, if something is wrong.
    pub problem: Option<String>,
    /// The time of the oldest record, in milliseconds since the Unix epoch.
    pub oldest_at: Option<i64>,
    /// How many records the log holds.
    pub records: u64,
    /// When the log began.
    pub started_at: i64,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RetentionPreviewQuery {
    pub days: i64,
}

#[derive(Serialize, ToSchema)]
pub struct AuditRetentionPreview {
    /// Records that the period would delete.
    pub records: u64,
    /// The time before which they are, in milliseconds since the Unix epoch.
    pub before: i64,
}

#[derive(Deserialize, ToSchema)]
pub struct SetAuditRetention {
    /// From 90 to 3650.
    pub days: i64,
}

fn check_days(days: i64) -> Result<(), ApiError> {
    if (retention::MIN_DAYS..=retention::MAX_DAYS).contains(&days) {
        return Ok(());
    }
    Err(ApiError::Validation(format!(
        "The log is kept from {} to {} days.",
        retention::MIN_DAYS,
        retention::MAX_DAYS
    )))
}

#[utoipa::path(
    get,
    tag = "Audit",
    operation_id = "get_audit_retention",
    summary = "How long the audit log is kept",
    security(("session" = []), ("bearer" = ["audit:read"])),
    path = "/api/v1/audit/retention",
    responses(
        (status = 200, description = "The period and what the log holds", body = AuditRetention),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`forbidden`: the role does not include `audit:read`", body = ErrorBody),
    )
)]
async fn get_retention(
    State(state): State<AppState>,
    _auth: Scoped<AuditRead>,
) -> Result<Json<AuditRetention>, ApiError> {
    let keys = seal::keys(&state);
    let mut conn = state.db.pool.acquire().await?;
    let days = retention::period(&mut conn, &keys).await?.days();
    let row = sqlx::query(
        "SELECT MIN(at) AS oldest_at, COUNT(*) AS records, \
         (SELECT started_at FROM audit_head WHERE id = 1) AS started_at FROM audit_events",
    )
    .fetch_one(&mut *conn)
    .await?;
    let problem = retention::problem(&state, &keys, days).await?;
    Ok(Json(AuditRetention {
        days,
        problem,
        oldest_at: row.try_get("oldest_at")?,
        records: u64::try_from(row.try_get::<i64, _>("records")?).unwrap_or_default(),
        started_at: row.try_get("started_at")?,
    }))
}

#[utoipa::path(
    get,
    tag = "Audit",
    operation_id = "preview_audit_retention",
    summary = "Count what a period would delete",
    security(("session" = []), ("bearer" = ["audit:read"])),
    path = "/api/v1/audit/retention/preview",
    params(RetentionPreviewQuery),
    responses(
        (status = 200, description = "What would be deleted", body = AuditRetentionPreview),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`forbidden`: the role does not include `audit:read`", body = ErrorBody),
        (status = 422, description = "A period out of range", body = ErrorBody),
    )
)]
async fn preview_retention(
    State(state): State<AppState>,
    _auth: Scoped<AuditRead>,
    Query(query): Query<RetentionPreviewQuery>,
) -> Result<Json<AuditRetentionPreview>, ApiError> {
    check_days(query.days)?;
    let (records, before) = retention::preview(&state, query.days, now_ms()).await?;
    Ok(Json(AuditRetentionPreview { records, before }))
}

#[utoipa::path(
    put,
    tag = "Audit",
    operation_id = "set_audit_retention",
    summary = "Set how long the audit log is kept",
    description = "Records older than the period are deleted, from the start of the log, no \
        sooner than a day later. A shorter period, or any period while the current one can't be \
        verified, needs the password entered in the last 15 minutes. The change is recorded and \
        sealed with the key of every connected repository.",
    security(("session" = ["settings:write"], "csrf" = [])),
    path = "/api/v1/audit/retention",
    request_body = SetAuditRetention,
    responses(
        (status = 204, description = "Set"),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`forbidden`, `csrf` or `step_up_required`", body = ErrorBody),
        (status = 409, description = "`repository_required`: no repository is connected, so there is no key to seal the change with", body = ErrorBody),
        (status = 422, description = "A period out of range", body = ErrorBody),
    )
)]
async fn set_retention(
    State(state): State<AppState>,
    auth: Scoped<SettingsWrite>,
    Json(input): Json<SetAuditRetention>,
) -> Result<StatusCode, ApiError> {
    check_days(input.days)?;
    let user = auth.session()?;
    // Held to the end: the record is sealed with the keys that are there when it is written.
    let memory = stores::change(&state).await;
    if memory.lost {
        return Err(ApiError::ConflictCode(
            "repository_required",
            "The server lost its list of repositories. Accept or stop using every repository first."
                .into(),
        ));
    }
    let keys = memory.keys();
    if keys.is_empty() {
        return Err(ApiError::ConflictCode(
            "repository_required",
            "Connect a repository first: the period is sealed with its key.".into(),
        ));
    }
    let failed = |error: sqlx::Error| audit::unavailable(retention::CHANGE, &error);
    let mut tx = log::begin(&state).await.map_err(failed)?;
    // The head first, so that the period it is compared with cannot change
    // before the new one is written.
    sqlx::query("UPDATE audit_head SET seq = seq WHERE id = 1")
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
    let was = retention::period(&mut tx, &keys).await?.days();
    if was.is_none_or(|was| input.days < was) {
        auth.require_step_up()?;
    }
    let actor = audit::person(&user.user_id, &user.username, user.role.as_str());
    let mut entry = audit::handled(retention::CHANGE, actor);
    entry.outcome = Outcome::Done;
    entry.details.insert("days".into(), input.days.into());
    entry.changes.push(Change::Value {
        field: "days".into(),
        was: was.map(Scalar::Int),
        now: Some(Scalar::Int(input.days)),
    });
    log::append_sealed(&mut tx, entry, &keys)
        .await
        .map_err(failed)?;
    tx.commit().await?;
    state.audit.retention.clear();
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get,
    tag = "Audit",
    operation_id = "get_audit_integrity",
    summary = "Whether the audit log matches its anchors",
    description = "The result of the latest check, with the state of each repository that holds \
        anchors of the log. A repository that moved or stopped answering shows within a minute, \
        without waiting for the next check.",
    path = "/api/v1/audit/integrity",
    security(("session" = []), ("bearer" = ["audit:read"])),
    responses(
        (status = 200, body = AuditIntegrity),
        (status = 401, description = "No valid session or token", body = ErrorBody),
        (status = 403, description = "The token lacks `audit:read`, or the role does", body = ErrorBody),
    )
)]
async fn get_integrity(
    State(state): State<AppState>,
    _auth: Scoped<AuditRead>,
) -> Result<Json<AuditIntegrity>, ApiError> {
    Ok(Json(integrity::current(&state).await?))
}

#[utoipa::path(
    post,
    tag = "Audit",
    operation_id = "start_audit_check",
    summary = "Check the audit log now",
    description = "Starts a check, unless one is running. Read the result from the same place.",
    path = "/api/v1/audit/integrity/check",
    security(("session" = ["settings:write"], "csrf" = [])),
    responses(
        (status = 202, description = "A check runs, or is about to"),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "`forbidden` or `csrf`", body = ErrorBody),
    )
)]
async fn start_check(
    State(state): State<AppState>,
    auth: Scoped<SettingsWrite>,
) -> Result<StatusCode, ApiError> {
    auth.session()?;
    integrity::ask(&state);
    Ok(StatusCode::ACCEPTED)
}

#[derive(Deserialize, ToSchema)]
pub struct AcknowledgeGap {
    /// The ids of the problems the latest check shows, all of them.
    pub problems: Vec<String>,
    /// Up to 500 characters, kept in the log.
    pub reason: String,
}

#[derive(Deserialize, ToSchema)]
pub struct DecideStore {
    /// The id of the repository.
    pub store: String,
    /// Accept it as it is now, or stop using it for the audit log.
    #[serde(rename = "use")]
    pub accept: bool,
    /// Up to 500 characters, kept in the log.
    pub reason: String,
    /// The new address as the result shows it; none if it shows none.
    pub address: Option<String>,
}

fn reason(text: &str) -> Result<&str, ApiError> {
    let text = text.trim();
    if (1..=500).contains(&text.chars().count()) {
        return Ok(text);
    }
    Err(ApiError::Validation(
        "Give a reason of up to 500 characters.".into(),
    ))
}

#[utoipa::path(
    post,
    tag = "Audit",
    operation_id = "acknowledge_audit_gap",
    summary = "Acknowledge the gaps in the audit log",
    description = "Says that the problems of the latest check are known. They stay in every \
        later result, with who acknowledged them, when and why. Needs the password entered in \
        the last 15 minutes.",
    path = "/api/v1/audit/integrity/acknowledge",
    security(("session" = ["settings:write"], "csrf" = [])),
    request_body = AcknowledgeGap,
    responses(
        (status = 200, body = AuditIntegrity),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`forbidden`, `csrf` or `step_up_required`", body = ErrorBody),
        (status = 409, description = "`integrity_changed`: the problems are not those of the latest check, or the log changed since. `repository_required`: there is no key to seal with", body = ErrorBody),
        (status = 422, description = "No reason, or a row that has to be removed by hand", body = ErrorBody),
        (status = 503, description = "`audit_unavailable`", body = ErrorBody),
    )
)]
async fn acknowledge_gap(
    State(state): State<AppState>,
    auth: Scoped<SettingsWrite>,
    Json(input): Json<AcknowledgeGap>,
) -> Result<Json<AuditIntegrity>, ApiError> {
    let user = auth.session()?;
    auth.require_step_up()?;
    let actor = audit::person(&user.user_id, &user.username, user.role.as_str());
    acknowledge::gap(&state, actor, &input.problems, reason(&input.reason)?).await?;
    Ok(Json(integrity::current(&state).await?))
}

#[utoipa::path(
    post,
    tag = "Audit",
    operation_id = "decide_audit_repository",
    summary = "Accept a repository that changed, or stop using it for the audit log",
    description = "A repository that moved, got another key or appeared outside the server is \
        trusted only after this. Needs the password entered in the last 15 minutes. The \
        decision is recorded with the reason.",
    path = "/api/v1/audit/integrity/stores",
    security(("session" = ["settings:write"], "csrf" = [])),
    request_body = DecideStore,
    responses(
        (status = 200, body = AuditIntegrity),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`forbidden`, `csrf` or `step_up_required`", body = ErrorBody),
        (status = 404, description = "No such repository", body = ErrorBody),
        (status = 409, description = "`integrity_changed`: the address is not the one the result shows", body = ErrorBody),
        (status = 422, description = "No reason, or `repository_unavailable`: it can't be accepted", body = ErrorBody),
        (status = 503, description = "`audit_unavailable`", body = ErrorBody),
    )
)]
async fn decide_store(
    State(state): State<AppState>,
    auth: Scoped<SettingsWrite>,
    Json(input): Json<DecideStore>,
) -> Result<Json<AuditIntegrity>, ApiError> {
    let user = auth.session()?;
    auth.require_step_up()?;
    let actor = audit::person(&user.user_id, &user.username, user.role.as_str());
    acknowledge::store(
        &state,
        actor,
        &input.store,
        input.accept,
        reason(&input.reason)?,
        input.address.as_deref(),
    )
    .await?;
    Ok(Json(integrity::current(&state).await?))
}

/// Every action code a record written by this version can name.
pub struct AuditAction;

impl utoipa::PartialSchema for AuditAction {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        utoipa::openapi::ObjectBuilder::new()
            .schema_type(utoipa::openapi::schema::Type::String)
            .enum_values(Some(ACTIONS.iter().map(|(code, _)| *code)))
            .into()
    }
}

impl ToSchema for AuditAction {
    fn name() -> std::borrow::Cow<'static, str> {
        "AuditAction".into()
    }
}

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_records))
        .routes(routes!(list_actors))
        .routes(routes!(export_records))
        .routes(routes!(get_retention, set_retention))
        .routes(routes!(preview_retention))
        .routes(routes!(get_integrity))
        .routes(routes!(start_check))
        .routes(routes!(acknowledge_gap))
        .routes(routes!(decide_store))
}
