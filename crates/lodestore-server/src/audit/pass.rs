//! What the server deletes on its own, recorded before it starts: one record
//! for a pass that forgets snapshots, with three numbers as its outcome. A
//! delete the storage did not answer for counts as `uncertain`. The intent names
//! what was planned; what the pass then left alone is only missing from the
//! outcome's own list.
//!
//! A pass lives in a task local: a task it spawns does not see it.

use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use anyhow::Context;
use lodestore_format::audit::{Actor, ActorKind, Detail, Follow, Object, Outcome, Record, Text};
use sqlx::{AnyConnection, Row};
use tokio::sync::OnceCell;

use super::{Entry, Pending, log};
use crate::maintenance::gc::db::CycleRow;
use crate::state::AppState;

/// The snapshots a record names; it holds how many there were.
const IDS_KEPT: usize = 10;

/// What a pass deletes and on whose behalf.
pub struct Scope {
    pub action: &'static str,
    pub repository: String,
    pub policy: Option<String>,
    pub host: Option<String>,
    /// The record of the request that led to the pass, and who made it.
    pub cause: Option<(i64, String)>,
}

impl Scope {
    /// A pass that forgets snapshots of `repository`.
    pub(crate) fn retention(repository: &str) -> Scope {
        Scope {
            action: "retention.deleted",
            repository: repository.into(),
            policy: None,
            host: None,
            cause: None,
        }
    }
}

struct Pass {
    scope: Scope,
    /// The number of the intent, once something is about to be deleted.
    event: OnceCell<i64>,
    counted: Mutex<Counted>,
}

#[derive(Default)]
struct Counted {
    uncertain: u64,
    deleted: u64,
    kept: u64,
    first: Vec<Text>,
    total: u64,
    retried: bool,
    /// What the pass is going to forget, as far as it has said.
    planned: Vec<Text>,
    planned_total: u64,
    /// WAL batches that are only chosen later may go too.
    may_follow: bool,
}

tokio::task_local! {
    static PASS: Arc<Pass>;
}

/// Runs `future` as a pass of `scope` and records how it ended, if it came to
/// delete anything. Inside another pass, or inside a recorded request, it is
/// part of that one.
pub async fn run<T>(
    state: &AppState,
    scope: Scope,
    future: impl Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    if PASS.try_with(|_| ()).is_ok() || super::current().is_some() {
        return future.await;
    }
    let pass = Arc::new(Pass {
        scope,
        event: OnceCell::new(),
        counted: Mutex::default(),
    });
    let result = PASS.scope(pass.clone(), future).await;
    if let Some(&event) = pass.event.get() {
        close(state, event, pass.outcome(result.is_err())).await;
    }
    result
}

/// Says what the pass is going to forget, before it forgets any of it, so that
/// its intent names all of it. `may_follow` if it can't know all of it yet.
pub(crate) fn plan(ids: &[String], may_follow: bool) {
    let _ = PASS.try_with(|pass| {
        let mut counted = pass.counted();
        let room = IDS_KEPT.saturating_sub(counted.planned.len());
        let named = ids.iter().take(room).map(|id| Text::from(id.as_str()));
        counted.planned.extend(named);
        counted.planned_total += ids.len() as u64;
        counted.may_follow |= may_follow;
    });
}

/// Call before the first write or delete that forgets the snapshots `ids`. An
/// error means that nothing may be deleted. Inside a recorded request the
/// intent of the request already names what goes.
pub async fn before_delete(
    state: &AppState,
    repository_id: &str,
    ids: &[String],
) -> anyhow::Result<()> {
    if ids.is_empty() {
        return Ok(());
    }
    let Ok(pass) = PASS.try_with(Arc::clone) else {
        anyhow::ensure!(
            super::current().is_some(),
            "a delete outside a recorded pass"
        );
        return Ok(());
    };
    debug_assert_eq!(pass.scope.repository, repository_id);
    pass.event
        .get_or_try_init(|| async {
            tokio::time::timeout(state.audit.intent_limit(), pass.intent(state, ids))
                .await
                .context("the audit log did not take the record in time")?
                .map_err(anyhow::Error::from)
        })
        .await
        .context("the audit log can't be written, so nothing is deleted")?;
    let mut counted = pass.counted();
    let count = ids.len() as u64;
    counted.uncertain += count;
    counted.total += count;
    let room = IDS_KEPT.saturating_sub(counted.first.len());
    let named = ids.iter().take(room).map(|id| Text::from(id.as_str()));
    counted.first.extend(named);
    Ok(())
}

/// The record of what a cleanup erases, written before its first erase; how the
/// cycle ends is its outcome. `hidden_only` says that all this call erases is
/// what was already hidden: a record that says so does not cover a later call
/// that erases more. Returns whether a record was written now. An error means
/// that nothing may be erased.
pub async fn sweep_intent(
    state: &AppState,
    cycle: &CycleRow,
    hidden_only: bool,
) -> anyhow::Result<bool> {
    tokio::time::timeout(
        state.audit.intent_limit(),
        record_sweep(state, cycle, hidden_only),
    )
    .await
    .context("the audit log did not take the record in time")?
}

async fn record_sweep(
    state: &AppState,
    cycle: &CycleRow,
    hidden_only: bool,
) -> anyhow::Result<bool> {
    let mut conn = state.db.pool.acquire().await?;
    if swept(&mut conn, &cycle.id, hidden_only).await? {
        return Ok(false);
    }
    drop(conn);
    let mut entry = system(state, "gc.deleted", &cycle.repository_id).await?;
    entry.outcome = Outcome::Running;
    entry.follow = Some(Follow {
        kind: "gc".into(),
        id: cycle.id.clone(),
    });
    let details = &mut entry.details;
    details.insert("origin".into(), cycle.origin.as_str().into());
    details.insert("started_by".into(), cycle.started_by.as_str().into());
    if hidden_only {
        details.insert("hidden_only".into(), true.into());
    }
    let mut tx = log::begin(state).await?;
    // the head first: a second writer waits here and then finds the record
    sqlx::query("UPDATE audit_head SET seq = seq WHERE id = 1")
        .execute(&mut *tx)
        .await?;
    if swept(&mut tx, &cycle.id, hidden_only).await? {
        return Ok(false);
    }
    log::append(&mut tx, entry).await?;
    tx.commit().await?;
    Ok(true)
}

/// Whether a record of the cycle covers a call with this `hidden_only`.
async fn swept(conn: &mut AnyConnection, cycle_id: &str, hidden_only: bool) -> sqlx::Result<bool> {
    let bodies: Vec<String> = sqlx::query_scalar(
        "SELECT body FROM audit_events WHERE kind = 'event' AND action = 'gc.deleted' \
         AND follow_id = $1",
    )
    .bind(cycle_id)
    .fetch_all(conn)
    .await?;
    Ok(bodies.iter().any(|body| {
        hidden_only
            || Record::parse(body).is_ok_and(|record| !record.details.contains_key("hidden_only"))
    }))
}

/// Moves snapshots out of `uncertain` on the storage's own answer: `deleted`
/// are gone and `kept` were refused. The rest stay uncertain.
pub fn settled(deleted: u64, kept: u64) {
    let _ = PASS.try_with(|pass| {
        let mut counted = pass.counted();
        counted.uncertain = counted.uncertain.saturating_sub(deleted + kept);
        counted.deleted += deleted;
        counted.kept += kept;
    });
}

/// Notes that the pass repeats a delete the storage refused before.
pub(crate) fn retried() {
    let _ = PASS.try_with(|pass| pass.counted().retried = true);
}

impl Pass {
    fn counted(&self) -> MutexGuard<'_, Counted> {
        self.counted.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn intent(&self, state: &AppState, ids: &[String]) -> sqlx::Result<i64> {
        let scope = &self.scope;
        let mut entry = system(state, scope.action, &scope.repository).await?;
        let details = &mut entry.details;
        if let Some(policy) = &scope.policy {
            details.insert("policy".into(), policy.as_str().into());
        }
        if let Some(host) = &scope.host {
            details.insert("host_id".into(), host.as_str().into());
            let hostname: Option<String> =
                sqlx::query_scalar("SELECT hostname FROM agents WHERE id = $1")
                    .bind(host)
                    .fetch_optional(&state.db.pool)
                    .await?;
            if let Some(hostname) = hostname {
                details.insert("host".into(), hostname.into());
            }
        }
        if let Some((event, name)) = &scope.cause {
            details.insert("caused_by".into(), Detail::Int(*event));
            details.insert("caused_by_name".into(), name.as_str().into());
        }
        // A caller that said no plan has handed over all it forgets.
        let (mut named, mut total, may_follow) = {
            let counted = self.counted();
            (
                counted.planned.clone(),
                counted.planned_total,
                counted.may_follow,
            )
        };
        if total == 0 {
            named = ids
                .iter()
                .take(IDS_KEPT)
                .map(|id| Text::from(id.as_str()))
                .collect();
            total = ids.len() as u64;
        }
        details.insert("snapshots".into(), listed(named, total));
        if may_follow {
            details.insert("wal_may_follow".into(), true.into());
        }
        log::write(state, entry).await
    }

    fn outcome(&self, failed: bool) -> Entry {
        let counted = self.counted();
        let code = if counted.uncertain > 0 {
            Some("delete_uncertain")
        } else if counted.kept > 0 {
            Some("storage_kept")
        } else if failed {
            Some("pass_failed")
        } else {
            None
        };
        let mut entry = Entry {
            outcome: match code {
                Some(_) => Outcome::Unknown,
                None => Outcome::Done,
            },
            code: code.map(Into::into),
            ..Entry::default()
        };
        for (name, count) in [
            ("deleted", counted.deleted),
            ("kept_by_storage", counted.kept),
            ("uncertain", counted.uncertain),
        ] {
            entry.details.insert(name.into(), number(count));
        }
        if counted.retried {
            entry.details.insert("retried".into(), true.into());
        }
        entry.details.insert(
            "snapshots".into(),
            listed(counted.first.clone(), counted.total),
        );
        entry
    }
}

fn number(count: u64) -> Detail {
    Detail::Int(i64::try_from(count).unwrap_or(i64::MAX))
}

fn listed(items: Vec<Text>, total: u64) -> Detail {
    Detail::List {
        items,
        total,
        // ids are never cut
        codes: true,
    }
}

/// A record of what the server does by itself to `repository_id`.
async fn system(state: &AppState, action: &str, repository_id: &str) -> sqlx::Result<Entry> {
    let name = sqlx::query("SELECT name FROM repositories WHERE id = $1")
        .bind(repository_id)
        .fetch_optional(&state.db.pool)
        .await?
        .map(|row| row.try_get::<String, _>("name"))
        .transpose()?;
    Ok(Entry {
        action: action.into(),
        actor: Some(Actor {
            kind: ActorKind::System,
            ..Actor::default()
        }),
        object: Some(Object {
            kind: "repository".into(),
            id: Some(repository_id.into()),
            name: name.map(Into::into),
        }),
        ..Entry::default()
    })
}

/// Writes the outcome of a pass, or keeps it for later.
async fn close(state: &AppState, event: i64, entry: Entry) {
    let expected = closed_as_lost(state, event).await.unwrap_or_else(|error| {
        tracing::warn!(%error, event, "reading the audit record of a pass failed");
        0
    });
    Pending {
        event,
        expected,
        entry,
    }
    .write_or_keep(state)
    .await;
}

/// The outcome `close_lost` gave a pass that has run for over an hour, after
/// which the pass still tells its numbers; 0 if there is none.
async fn closed_as_lost(state: &AppState, event: i64) -> sqlx::Result<i64> {
    let row = sqlx::query(
        "SELECT o.seq, o.body FROM audit_events e JOIN audit_events o ON o.seq = e.outcome_seq \
         WHERE e.seq = $1",
    )
    .bind(event)
    .fetch_optional(&state.db.pool)
    .await?;
    let Some(row) = row else { return Ok(0) };
    let lost = Record::parse(&row.try_get::<String, _>("body")?).is_ok_and(|record| {
        record.outcome == Outcome::Unknown && record.code.as_deref() == Some("interrupted")
    });
    Ok(if lost { row.try_get("seq")? } else { 0 })
}
