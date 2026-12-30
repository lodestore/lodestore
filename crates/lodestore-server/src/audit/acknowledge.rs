//! What an administrator decides about the audit log: that a gap in it is known,
//! and whether a repository that changed is one to trust. Nothing of the chain
//! is ever rewritten.

use std::collections::HashSet;

use lodestore_format::audit::verify::{Acknowledgement, Gap, Id, ProblemKind, break_id};
use lodestore_format::audit::{ACKNOWLEDGE_GAP, Actor, Detail, Envelope, Object, Outcome, Record};
use sqlx::{AnyConnection, Row};

use super::integrity::{self, Read};
use super::stores::{self, Decision};
use super::{anchor, log};
use crate::alerts;
use crate::alerts::evaluate::{AUDIT_MISMATCH_KEY, AUDIT_SERVER_KEY, audit_store_key};
use crate::audit;
use crate::db::now_ms;
use crate::error::ApiError;
use crate::state::AppState;

const CHANGE_STORE: &str = "audit.change_store";
/// The most records appended since a check that an acknowledgement reads.
const APPENDED: i64 = 500;
/// A row this far up cannot become the head: nothing could be appended after it.
const LAST_NUMBER: i64 = 1 << 62;

fn name_of(actor: &Actor) -> String {
    actor
        .name
        .as_ref()
        .map_or_else(String::new, |name| name.as_str().into())
}

fn changed(state: &AppState) -> ApiError {
    integrity::ask(state);
    ApiError::ConflictCode(
        "integrity_changed",
        "The audit log changed since it was checked. Look at the result again.".into(),
    )
}

/// Acknowledges `problems`, exactly those the last check shows.
pub async fn gap(
    state: &AppState,
    actor: Actor,
    problems: &[String],
    reason: &str,
) -> Result<(), ApiError> {
    let failed = |error: sqlx::Error| audit::unavailable(ACKNOWLEDGE_GAP, &error);
    let name = name_of(&actor);
    let has_columns = |read: &Read| {
        let problems = &read.report.problems;
        problems.iter().any(|p| p.kind == ProblemKind::Columns)
    };
    // Before anything is locked: this reads the whole log.
    let differ = match integrity::last_read(state) {
        Some(read) if has_columns(&read) => Some(integrity::columns(state).await?),
        _ => None,
    };
    let mut memory = stores::change(state).await;
    if memory.lost || memory.keys().is_empty() {
        return Err(ApiError::ConflictCode(
            "repository_required",
            "The acknowledgement is sealed with the keys of the repositories. Connect one, or \
             accept or stop using every repository first."
                .into(),
        ));
    }
    let Some(read) = integrity::last_read(state) else {
        return Err(changed(state));
    };
    let mut accepted = read.report.problems.clone();
    let shown: HashSet<String> = accepted
        .iter()
        .map(|p| data_encoding::HEXLOWER.encode(&p.id))
        .collect();
    if shown.is_empty() || shown != problems.iter().cloned().collect() {
        return Err(changed(state));
    }
    if has_columns(&read) && differ != Some(read.tail.columns) {
        return Err(changed(state));
    }

    let mut tx = log::begin(state).await.map_err(failed)?;
    // The head first: nobody appends until this is committed.
    sqlx::query("UPDATE audit_head SET seq = seq WHERE id = 1")
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
    let Some(end) = unchanged(&mut tx, &read).await.map_err(failed)? else {
        return Err(changed(state));
    };
    if end.last > LAST_NUMBER {
        return Err(ApiError::Validation(format!(
            "Remove the row with number {} from the database by hand.",
            end.last
        )));
    }
    if let Some((was, is)) = end.renamed {
        let breaks = accepted.iter_mut().flat_map(|p| &mut p.breaks);
        breaks.filter(|id| **id == was).for_each(|id| *id = is);
    }
    let mut head = end.head;
    // Rows beyond the head are rows of the log: what is appended follows them.
    if head < end.last || head == end.last && end.hash != end.last_hash {
        sqlx::query("UPDATE audit_head SET seq = $1, hash = $2 WHERE id = 1")
            .bind(end.last)
            .bind(end.last_hash)
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        head = end.last;
    }
    memory.lower_witnesses(head);
    let keys = memory.keys();
    let mut taken = Vec::new();
    for gap in accepted.iter().flat_map(|p| Gap::of(p, reason)) {
        let mut entry = audit::handled(ACKNOWLEDGE_GAP, actor.clone());
        entry.outcome = Outcome::Done;
        entry.details = gap.details();
        let seq = log::append_sealed(&mut tx, entry, &keys)
            .await
            .map_err(failed)?;
        let body: String = sqlx::query_scalar("SELECT body FROM audit_events WHERE seq = $1")
            .bind(seq)
            .fetch_one(&mut *tx)
            .await
            .map_err(failed)?;
        let record = Record::parse(&body).ok();
        taken.extend(record.as_ref().and_then(Acknowledgement::from_record));
    }
    let points: HashSet<Id> = accepted.iter().flat_map(|p| p.points.clone()).collect();
    memory
        .gone
        .retain(|gone| !points.contains(&gone.anchor.point_id()));
    integrity::deciding(state);
    memory
        .commit(state, tx)
        .await
        .map_err(|error| match error.downcast::<sqlx::Error>() {
            Ok(error) => failed(error),
            Err(error) => error.into(),
        })?;
    state.audit.retention.clear();
    let closed = accepted.iter().map(|p| p.id).collect();
    let repair = has_columns(&read).then_some((read.tail.head, read.tail.columns));
    integrity::decided(state, None, &closed, taken, repair);
    let said = format!("Acknowledged by {name}. Reason: {reason}");
    alerts::closed_by(state, AUDIT_MISMATCH_KEY, &said).await;
    Ok(())
}

/// The end of a log that is still the one a check saw.
struct End {
    head: i64,
    hash: String,
    /// The last row, beyond the head or not.
    last: i64,
    last_hash: String,
    /// The break before the rows beyond the head, as the check named it and as
    /// it is now that records have been appended.
    renamed: Option<(Id, Id)>,
}

fn hex(hash: &[u8; 32]) -> String {
    data_encoding::HEXLOWER.encode(hash)
}

/// `None` unless the row `read` ended at is still there as it was, what was
/// appended since follows from it up to the head, and the rows beyond the head
/// are the same ones.
async fn unchanged(conn: &mut AnyConnection, read: &Read) -> sqlx::Result<Option<End>> {
    let tail = &read.tail;
    let row = sqlx::query("SELECT seq, hash, log_id FROM audit_head WHERE id = 1")
        .fetch_one(&mut *conn)
        .await?;
    let (head, hash): (i64, String) = (row.try_get("seq")?, row.try_get("hash")?);
    if row.try_get::<String, _>("log_id")? != data_encoding::HEXLOWER.encode(&read.log) {
        return Ok(None);
    }
    if let Some((seq, digest)) = tail.end {
        let row = sqlx::query("SELECT body FROM audit_events WHERE seq = $1")
            .bind(seq)
            .fetch_optional(&mut *conn)
            .await?;
        if row.is_none_or(|row| integrity::digest_of(&row) != digest) {
            return Ok(None);
        }
    }
    let appended = head.saturating_sub(tail.head);
    if !(0..=APPENDED).contains(&appended) {
        return Ok(None);
    }
    let rows =
        sqlx::query("SELECT seq, body FROM audit_events WHERE seq > $1 AND seq <= $2 ORDER BY seq")
            .bind(tail.head)
            .bind(head)
            .fetch_all(&mut *conn)
            .await?;
    let (mut at, mut prev) = (tail.head, tail.hash.clone());
    for row in rows {
        let body: String = row.try_get("body").unwrap_or_default();
        let follows = Envelope::parse(&body).is_ok_and(|e| e.prev == prev);
        if Some(row.try_get::<i64, _>("seq")?) != at.checked_add(1) || !follows {
            return Ok(None);
        }
        (at, prev) = (at.saturating_add(1), hex(&integrity::digest_of(&row)));
    }
    if at != head || prev != hash {
        return Ok(None);
    }

    let mut beyond = (0, blake3::Hasher::new());
    let mut first: Option<(i64, [u8; 32])> = None;
    let mut after = head;
    loop {
        let rows =
            sqlx::query("SELECT seq, body FROM audit_events WHERE seq > $1 ORDER BY seq LIMIT 500")
                .bind(after)
                .fetch_all(&mut *conn)
                .await?;
        for row in &rows {
            after = row.try_get("seq")?;
            integrity::add_row(&mut beyond, after, &integrity::digest_of(row));
            first.get_or_insert_with(|| {
                let body: String = row.try_get("body").unwrap_or_default();
                let named = Envelope::parse(&body).ok().map(|e| e.prev);
                let named = named.and_then(|prev| integrity::hex_bytes(&prev));
                (after, named.unwrap_or_default())
            });
        }
        if rows.len() < 500 {
            break;
        }
    }
    if (beyond.0, beyond.1.finalize()) != tail.beyond {
        return Ok(None);
    }

    let row_up_to = "SELECT seq, body FROM audit_events WHERE seq <= $1 ORDER BY seq DESC LIMIT 1";
    let mut renamed = None;
    if let Some((first, named)) = first
        && let Some(left) = sqlx::query(row_up_to)
            .bind(head)
            .fetch_optional(&mut *conn)
            .await?
    {
        let (seq, digest) = tail.end.unwrap_or_default();
        let was = break_id(&read.log, seq, &digest, first, &named);
        let left_seq: i64 = left.try_get("seq")?;
        let digest = integrity::digest_of(&left);
        renamed = Some((was, break_id(&read.log, left_seq, &digest, first, &named)));
    }
    let last = sqlx::query(row_up_to)
        .bind(i64::MAX)
        .fetch_optional(&mut *conn)
        .await?;
    let (last, last_hash) = match last {
        Some(row) => (row.try_get("seq")?, hex(&integrity::digest_of(&row))),
        None => (head, hash.clone()),
    };
    Ok(Some(End {
        head,
        hash,
        last,
        last_hash,
        renamed,
    }))
}

/// Accepts the repository `id` as the database names it now, or stops using it.
/// `place` is the one the administrator was shown.
pub async fn store(
    state: &AppState,
    actor: Actor,
    id: &str,
    accept: bool,
    reason: &str,
    place: Option<&str>,
) -> Result<(), ApiError> {
    let failed = |error: sqlx::Error| audit::unavailable(CHANGE_STORE, &error);
    // Opened before anything is locked: a repository may be slow to answer.
    let found = match accept {
        true => Some(stores::acceptable(state, id).await),
        false => None,
    };
    let mut memory = stores::change(state).await;
    let listed = stores::list_of(state, &memory).await?;
    let Some(store) = listed.iter().find(|store| store.id == id) else {
        return Err(ApiError::NotFound("No such repository.".into()));
    };
    let moved = || {
        ApiError::ConflictCode(
            "integrity_changed",
            "The repository changed again. Look at its address once more.".into(),
        )
    };
    if place != integrity::place_id(store).as_deref() {
        return Err(moved());
    }
    let found = match found {
        Some(Ok(found))
            if Some(&found.place) == store.place.as_ref() && found.host_key == store.host_key =>
        {
            Some(found)
        }
        Some(Ok(_)) => return Err(moved()),
        Some(Err(why)) => {
            return Err(ApiError::Unprocessable(
                "repository_unavailable",
                format!("This repository can't be accepted. {why}"),
            ));
        }
        None => None,
    };
    let by = name_of(&actor);
    let was_lost = memory.lost;
    let was = memory
        .stores
        .get(id)
        .map(|known| integrity::shown(&known.place));
    let name = store.name.clone();

    let mut tx = log::begin(state).await.map_err(failed)?;
    sqlx::query("UPDATE audit_head SET seq = seq WHERE id = 1")
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
    let head: i64 = sqlx::query_scalar("SELECT seq FROM audit_head WHERE id = 1")
        .fetch_one(&mut *tx)
        .await
        .map_err(failed)?;
    let now = now_ms();
    match found {
        Some(found) => memory.accept(id, found, head, now),
        None => memory.decline(id, stores::facts(state, id).await?, now),
    }
    if let Some(known) = memory.stores.get_mut(id) {
        known.decision = Some(Decision {
            accepted: accept,
            name: by.clone(),
            at: now,
            reason: reason.into(),
        });
    }
    if listed.iter().all(|s| memory.stores.contains_key(&s.id)) {
        memory.lost = false;
    }
    let found_again = was_lost && !memory.lost;
    let mut entry = audit::handled(CHANGE_STORE, actor);
    entry.outcome = Outcome::Done;
    entry.object = Some(Object {
        kind: "repository".into(),
        id: Some(id.into()),
        name: Some(name.as_str().into()),
    });
    let mut details = vec![
        ("use", Detail::Bool(accept)),
        ("reason", Detail::from(reason)),
    ];
    details.extend(was.map(|was| ("old_address", Detail::from(was.as_str()))));
    let new = store.place.as_ref().map(integrity::shown);
    details.extend(new.map(|new| ("address", Detail::from(new.as_str()))));
    entry.details = details
        .into_iter()
        .map(|(name, value)| (name.into(), value))
        .collect();
    log::append(&mut tx, entry).await.map_err(failed)?;
    integrity::deciding(state);
    memory
        .commit(state, tx)
        .await
        .map_err(|error| match error.downcast::<sqlx::Error>() {
            Ok(error) => failed(error),
            Err(error) => error.into(),
        })?;
    state.audit.anchors.reset(id);
    state.audit.retention.clear();
    integrity::decided(state, Some(id), &HashSet::new(), Vec::new(), None);
    let did = if accept {
        "accepted the change"
    } else {
        "stopped using it for the audit log"
    };
    let said = format!("{by} {did}. Reason: {reason}");
    alerts::closed_by(state, &audit_store_key(id), &said).await;
    if found_again {
        alerts::closed_by(state, AUDIT_SERVER_KEY, &said).await;
    }
    if let Err(error) = anchor::tick(state, now_ms()).await {
        tracing::warn!("anchoring the audit log after a decision failed: {error:#}");
    }
    Ok(())
}
