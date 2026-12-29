//! The only writer of the log. A record is appended under the lock of the
//! `audit_head` row, and a transaction that holds it takes no lock outside the
//! log's own tables.

use lodestore_format::audit::{RECORD_VERSION, Record, RecordKind};
use serde_json::Value;
use sqlx::any::AnyRow;
use sqlx::{Any, AnyConnection, Row, Transaction};

use std::collections::HashMap;

use super::Entry;
use super::seal::{self, Keys};
use crate::db::{Dialect, now_ms};
use crate::state::AppState;

/// Appends `entry` to the chain and returns its number.
pub async fn append(conn: &mut AnyConnection, entry: Entry) -> sqlx::Result<i64> {
    insert(conn, entry, None).await
}

/// `append` of a service record: nothing of it is cut, and every repository of
/// `keys` seals it.
pub async fn append_sealed(
    conn: &mut AnyConnection,
    entry: Entry,
    keys: &Keys,
) -> sqlx::Result<i64> {
    if keys.is_empty() {
        return Err(sqlx::Error::Encode("no key to seal the record with".into()));
    }
    insert(conn, entry, Some(keys)).await
}

async fn insert(
    conn: &mut AnyConnection,
    mut entry: Entry,
    keys: Option<&Keys>,
) -> sqlx::Result<i64> {
    let head =
        sqlx::query("UPDATE audit_head SET seq = seq + 1 WHERE id = 1 RETURNING seq, hash, log_id")
            .fetch_optional(&mut *conn)
            .await?
            .ok_or(sqlx::Error::RowNotFound)?;
    let seq: i64 = head.try_get("seq")?;
    entry.v = RECORD_VERSION;
    entry.log = head.try_get("log_id")?;
    entry.seq = u64::try_from(seq).map_err(|error| sqlx::Error::Encode(error.into()))?;
    entry.prev = head.try_get("hash")?;
    if entry.at == 0 {
        entry.at = now_ms();
    }
    let encoded = match keys {
        Some(_) => entry.encode_whole(),
        None => entry.encode(),
    }
    .map_err(|error| sqlx::Error::Encode(error.into()))?;
    let hash = data_encoding::HEXLOWER.encode(&encoded.hash);
    let seals = match keys {
        Some(keys) => {
            let seals = seal::seals(keys, seq, &encoded.hash);
            serde_json::to_string(&seals).map_err(|error| sqlx::Error::Encode(error.into()))?
        }
        None => String::new(),
    };
    // Read back from the body, which may hold less than the entry: nothing is
    // stored that the body does not say.
    let stored = Record::parse(&encoded.body).map_err(|error| sqlx::Error::Decode(error.into()))?;
    let row = Projection::of(&stored);
    sqlx::query(
        "INSERT INTO audit_events (seq, hash, body, seals, at, kind, of_seq, actor_kind, \
         actor_id, actor_name, owner_id, address, action, object_kind, object_id, object_name, \
         outcome, outcome_seq, follow_kind, follow_id, count, search) VALUES ($1, $2, $3, $4, \
         $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, 0, $18, $19, $20, $21)",
    )
    .bind(seq)
    .bind(&hash)
    .bind(encoded.body)
    .bind(seals)
    .bind(row.at)
    .bind(row.kind)
    .bind(row.of_seq)
    .bind(row.actor_kind)
    .bind(row.actor_id)
    .bind(row.actor_name)
    .bind(row.owner_id)
    .bind(row.address)
    .bind(row.action)
    .bind(row.object_kind)
    .bind(row.object_id)
    .bind(row.object_name)
    .bind(row.outcome)
    .bind(row.follow_kind)
    .bind(row.follow_id)
    .bind(row.count)
    .bind(row.search)
    .execute(&mut *conn)
    .await?;
    sqlx::query("UPDATE audit_head SET hash = $1 WHERE id = 1")
        .bind(hash)
        .execute(&mut *conn)
        .await?;
    Ok(seq)
}

/// A transaction only for the log. On PostgreSQL it gives up on a lock, so that
/// a stuck log does not keep a connection for each record that was abandoned.
/// Later than whoever waits for the record, so that they answer first.
pub(super) async fn begin(state: &AppState) -> sqlx::Result<Transaction<'static, Any>> {
    let mut tx = state.db.begin_write().await?;
    if state.db.dialect == Dialect::Postgres {
        let limit = 2 * state.audit.intent_limit().as_millis();
        let set = format!("SET LOCAL lock_timeout = {limit}");
        sqlx::query(sqlx::AssertSqlSafe(set))
            .execute(&mut *tx)
            .await?;
    }
    Ok(tx)
}

/// `append` in a transaction of its own.
pub async fn write(state: &AppState, entry: Entry) -> sqlx::Result<i64> {
    let mut tx = begin(state).await?;
    let seq = append(&mut tx, entry).await?;
    tx.commit().await?;
    Ok(seq)
}

/// Appends an outcome of the event `event`, if the event's latest outcome is
/// still record `expected` (0 for none), and returns its number. Otherwise
/// nothing is written, so a second attempt at the same outcome is harmless.
/// The action is the event's.
pub async fn outcome(
    conn: &mut AnyConnection,
    event: i64,
    expected: i64,
    mut entry: Entry,
) -> sqlx::Result<Option<i64>> {
    // The head first: whoever else would write an outcome of this event waits here.
    sqlx::query("UPDATE audit_head SET seq = seq WHERE id = 1")
        .execute(&mut *conn)
        .await?;
    let Some(of) = sqlx::query(
        "SELECT action, outcome_seq, follow_kind, follow_id, count, object_kind, object_id, \
         object_name FROM audit_events WHERE seq = $1 AND kind = 'event'",
    )
    .bind(event)
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };
    if of.try_get::<i64, _>("outcome_seq")? != expected {
        return Ok(None);
    }
    entry.kind = RecordKind::Outcome;
    entry.of = u64::try_from(event).ok();
    entry.action = of.try_get("action")?;
    let seq = append(conn, entry).await?;
    // Read back: the body may hold less than `entry` did.
    let body: String = sqlx::query_scalar("SELECT body FROM audit_events WHERE seq = $1")
        .bind(seq)
        .fetch_one(&mut *conn)
        .await?;
    let new = Record::parse(&body).map_err(|error| sqlx::Error::Decode(error.into()))?;
    let mut columns = Projection {
        follow_kind: of.try_get("follow_kind")?,
        follow_id: of.try_get("follow_id")?,
        count: of.try_get("count")?,
        object_kind: of.try_get("object_kind")?,
        object_id: of.try_get("object_id")?,
        object_name: of.try_get("object_name")?,
        ..Projection::default()
    };
    columns.overlay(Projection::of(&new));
    sqlx::query(
        "UPDATE audit_events SET outcome = $1, outcome_seq = $2, follow_kind = $3, \
         follow_id = $4, count = $5, object_kind = $6, object_id = $7, object_name = $8 \
         WHERE seq = $9",
    )
    .bind(columns.outcome)
    .bind(seq)
    .bind(columns.follow_kind)
    .bind(columns.follow_id)
    .bind(columns.count)
    .bind(columns.object_kind)
    .bind(columns.object_id)
    .bind(columns.object_name)
    .bind(event)
    .execute(&mut *conn)
    .await?;
    Ok(Some(seq))
}

/// The columns a check compares, and a repair writes.
const COLUMNS: &str = "seq, hash, body, seals, at, kind, of_seq, actor_kind, actor_id, \
    actor_name, owner_id, address, action, object_kind, object_id, object_name, outcome, \
    outcome_seq, follow_kind, follow_id, count, search";

/// Up to `limit` rows from `from` to `to`, by number, and after them the
/// outcomes of those rows, wherever they are. One statement: an outcome changes
/// the columns of its event, so the two have to be read together.
pub(super) async fn page(
    conn: &mut AnyConnection,
    from: i64,
    to: i64,
    limit: i64,
) -> sqlx::Result<(Vec<AnyRow>, HashMap<i64, Vec<AnyRow>>)> {
    let query = format!(
        "WITH page AS (SELECT seq FROM audit_events WHERE seq >= $1 AND seq <= $2 \
          ORDER BY seq LIMIT $3) \
         SELECT {COLUMNS}, CAST(0 AS BIGINT) AS later FROM audit_events \
          WHERE seq IN (SELECT seq FROM page) \
         UNION ALL \
         SELECT {COLUMNS}, CAST(1 AS BIGINT) AS later FROM audit_events \
          WHERE of_seq IN (SELECT seq FROM page WHERE seq > 0) \
         ORDER BY later, seq"
    );
    let all = sqlx::query(sqlx::AssertSqlSafe(query))
        .bind(from)
        .bind(to)
        .bind(limit)
        .fetch_all(&mut *conn)
        .await?;
    let (mut rows, mut outcomes) = (Vec::new(), HashMap::<i64, Vec<AnyRow>>::new());
    for row in all {
        if row.try_get::<i64, _>("later")? == 0 {
            rows.push(row);
        } else if let Ok(of) = row.try_get("of_seq") {
            outcomes.entry(of).or_default().push(row);
        }
    }
    Ok((rows, outcomes))
}

/// What the columns of a row should say.
pub(super) struct Expected {
    pub columns: Projection,
    outcome_seq: i64,
    /// An outcome of the event gives no record, so what outcomes set is unknown.
    open: bool,
}

impl Expected {
    /// The columns of the record number `seq`: of its body, and for an event
    /// with its outcomes among `rows` laid over it in their order.
    pub fn of(record: &Record, seq: i64, rows: &[AnyRow]) -> Expected {
        let mut expected = Expected {
            columns: Projection::of(record),
            outcome_seq: 0,
            open: false,
        };
        if record.kind == RecordKind::Outcome {
            return expected;
        }
        for row in rows {
            let outcome = row
                .try_get::<String, _>("body")
                .ok()
                .and_then(|body| Record::parse(&body).ok());
            let (Some(outcome), Ok(number)) = (outcome, row.try_get::<i64, _>("seq")) else {
                expected.open = true;
                continue;
            };
            let of = outcome.of.and_then(|of| i64::try_from(of).ok());
            if outcome.kind == RecordKind::Outcome && of == Some(seq) {
                expected.columns.overlay(Projection::of(&outcome));
                expected.outcome_seq = number;
            }
        }
        expected
    }

    /// Writes these columns to the row `seq`, and `hash`, the one of its body.
    pub async fn write(&self, conn: &mut AnyConnection, seq: i64, hash: &str) -> sqlx::Result<()> {
        let c = &self.columns;
        sqlx::query(
            "UPDATE audit_events SET hash = $1, at = $2, kind = $3, of_seq = $4, \
             actor_kind = $5, actor_id = $6, actor_name = $7, owner_id = $8, address = $9, \
             action = $10, search = $11 WHERE seq = $12",
        )
        .bind(hash)
        .bind(c.at)
        .bind(c.kind.as_str())
        .bind(c.of_seq)
        .bind(c.actor_kind.as_str())
        .bind(c.actor_id.as_str())
        .bind(c.actor_name.as_str())
        .bind(c.owner_id.as_str())
        .bind(c.address.as_str())
        .bind(c.action.as_str())
        .bind(c.search.as_str())
        .bind(seq)
        .execute(&mut *conn)
        .await?;
        // What an outcome nobody can read has set stays.
        if self.open {
            return Ok(());
        }
        sqlx::query(
            "UPDATE audit_events SET object_kind = $1, object_id = $2, object_name = $3, \
             outcome = $4, outcome_seq = $5, follow_kind = $6, follow_id = $7, count = $8 \
             WHERE seq = $9",
        )
        .bind(c.object_kind.as_str())
        .bind(c.object_id.as_str())
        .bind(c.object_name.as_str())
        .bind(c.outcome.as_str())
        .bind(self.outcome_seq)
        .bind(c.follow_kind.as_str())
        .bind(c.follow_id.as_str())
        .bind(c.count)
        .bind(seq)
        .execute(&mut *conn)
        .await?;
        Ok(())
    }

    /// Whether the columns of `row` say this; `search` aside, which depends on
    /// the version of the server. A value of the wrong type says something else.
    pub fn held_by(&self, row: &AnyRow) -> bool {
        let c = &self.columns;
        let text = |column: &str, want: &str| {
            row.try_get::<String, _>(column)
                .is_ok_and(|value| value == want)
        };
        let int = |column: &str, want: i64| {
            row.try_get::<i64, _>(column)
                .is_ok_and(|value| value == want)
        };
        int("at", c.at)
            && text("kind", &c.kind)
            && int("of_seq", c.of_seq)
            && text("actor_kind", &c.actor_kind)
            && text("actor_id", &c.actor_id)
            && text("actor_name", &c.actor_name)
            && text("owner_id", &c.owner_id)
            && text("address", &c.address)
            && text("action", &c.action)
            && (self.open
                || (text("object_kind", &c.object_kind)
                    && text("object_id", &c.object_id)
                    && text("object_name", &c.object_name)
                    && text("outcome", &c.outcome)
                    && int("outcome_seq", self.outcome_seq)
                    && text("follow_kind", &c.follow_kind)
                    && text("follow_id", &c.follow_id)
                    && int("count", c.count)))
    }
}

/// The columns of a record. Every one of them can be read back from its body.
#[derive(Debug, Default)]
pub struct Projection {
    pub at: i64,
    pub kind: String,
    pub of_seq: i64,
    pub actor_kind: String,
    pub actor_id: String,
    pub actor_name: String,
    pub owner_id: String,
    pub address: String,
    pub action: String,
    pub object_kind: String,
    pub object_id: String,
    pub object_name: String,
    pub outcome: String,
    pub follow_kind: String,
    pub follow_id: String,
    pub count: i64,
    /// The record's values, lowercased, for a text search.
    pub search: String,
}

impl Projection {
    /// Lays the columns of an outcome over those of its event: what the outcome
    /// does not say stays as the event had it. This is the one rule, for writing
    /// an outcome, for checking the columns and for repairing them.
    pub fn overlay(&mut self, outcome: Projection) {
        self.outcome = outcome.outcome;
        for (mine, theirs) in [
            (&mut self.follow_kind, outcome.follow_kind),
            (&mut self.follow_id, outcome.follow_id),
            (&mut self.object_kind, outcome.object_kind),
            (&mut self.object_id, outcome.object_id),
            (&mut self.object_name, outcome.object_name),
        ] {
            if !theirs.is_empty() {
                *mine = theirs;
            }
        }
        if outcome.count != 0 {
            self.count = outcome.count;
        }
    }

    pub fn of(record: &Record) -> Projection {
        // PostgreSQL refuses a NUL in a TEXT value.
        let clean = |text: Option<&str>| text.unwrap_or_default().replace('\0', "");
        let actor = record.actor.as_ref();
        let object = record.object.as_ref();
        let follow = record.follow.as_ref();
        let values = serde_json::to_value((
            &record.actor,
            &record.address,
            &record.action,
            &record.object,
            &record.code,
            &record.needs,
            &record.changes,
            &record.details,
        ));
        let mut search = String::new();
        if let Ok(values) = values {
            words(&values, &mut search);
        }
        Projection {
            at: record.at,
            kind: record.kind.as_str().into(),
            of_seq: record.of.and_then(|of| i64::try_from(of).ok()).unwrap_or(0),
            actor_kind: clean(actor.map(|actor| actor.kind.as_str())),
            actor_id: clean(actor.and_then(|actor| actor.id.as_deref())),
            actor_name: clean(actor.and_then(|actor| Some(actor.name.as_ref()?.as_str()))),
            owner_id: clean(actor.and_then(|actor| Some(actor.owner.as_ref()?.id.as_str()))),
            address: clean(record.address.as_deref()),
            action: clean(Some(&record.action)),
            object_kind: clean(object.map(|object| object.kind.as_str())),
            object_id: clean(object.and_then(|object| object.id.as_deref())),
            object_name: clean(object.and_then(|object| Some(object.name.as_ref()?.as_str()))),
            outcome: clean(Some(record.outcome.as_str())),
            follow_kind: clean(follow.map(|follow| follow.kind.as_str())),
            follow_id: clean(follow.map(|follow| follow.id.as_str())),
            count: record
                .count
                .and_then(|count| i64::try_from(count).ok())
                .unwrap_or(0),
            search: search.to_lowercase().replace('\0', ""),
        }
    }
}

fn words(value: &Value, into: &mut String) {
    let mut push = |word: &str| {
        if !into.is_empty() {
            into.push(' ');
        }
        into.push_str(word);
    };
    match value {
        Value::String(text) => push(text),
        Value::Number(number) => push(&number.to_string()),
        Value::Array(items) => items.iter().for_each(|item| words(item, into)),
        Value::Object(fields) => fields.values().for_each(|field| words(field, into)),
        Value::Null | Value::Bool(_) => {}
    }
}
