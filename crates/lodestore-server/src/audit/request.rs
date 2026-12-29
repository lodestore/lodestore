//! The record around a request: the intent is committed before the handler
//! runs, and the outcome after it, or in the handler's own transaction.
//!
//! `failed` and `refused` promise that nothing changed; `unknown` that the
//! server cannot promise either way.

use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::extract::MatchedPath;
use axum::extract::{ConnectInfo, FromRequestParts, RawPathParams, Request};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use lodestore_format::audit::{
    Actor, ActorKind, Change, Detail, Follow, Object, Outcome, Owner, Scalar,
};
use sqlx::{Any, Transaction};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use super::classify::UNCLASSIFIED;
use super::{Entry, INTENT_LIMIT, ObjectRef, Pending, log, object, write_outcome};
use crate::auth::limits::client_ip;
use crate::auth::tokens::Principal;
use crate::error::{ApiError, ErrorCode};
use crate::state::AppState;

/// In the extensions of a recorded request, which runs on when the client
/// leaves: cancelled when the client has left, for a handler that wants to stop.
#[derive(Clone)]
pub struct ClientGone(pub CancellationToken);

/// What is being gathered about one recorded request.
#[derive(Clone)]
pub struct Draft(Arc<Mutex<Gathered>>);

#[derive(Default)]
struct Gathered {
    event: i64,
    action: &'static str,
    actor_name: String,
    /// The number of the event's latest outcome record, 0 while it has none.
    written_as: i64,
    /// What that record says.
    written: Option<(Outcome, Option<String>)>,
    changes: Vec<Change>,
    details: BTreeMap<String, Detail>,
    /// The change may have happened, so no outcome may say nothing did.
    crossed: bool,
    /// Why a successful answer does not mean that everything was done.
    unsure: Option<String>,
    /// The job that carries the action on.
    follow: Option<Follow>,
}

impl Draft {
    fn lock(&self) -> MutexGuard<'_, Gathered> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Gathered {
    /// How the request ended, from its status (`None` if the handler panicked)
    /// and the code of its error.
    fn outcome(&self, status: Option<StatusCode>, code: Option<&str>) -> (Outcome, Option<String>) {
        let Some(status) = status else {
            return (Outcome::Unknown, Some("panic".into()));
        };
        if status.is_success() {
            return match &self.unsure {
                Some(code) => (Outcome::Unknown, Some(code.clone())),
                None if self.follow.is_some() => (Outcome::Running, None),
                None => (Outcome::Done, None),
            };
        }
        let code = code.map_or_else(|| format!("http_{}", status.as_u16()), str::to_string);
        let outcome = match status {
            StatusCode::REQUEST_TIMEOUT => Outcome::Unknown,
            status if !status.is_client_error() || self.crossed => Outcome::Unknown,
            StatusCode::FORBIDDEN => Outcome::Refused,
            _ => Outcome::Failed,
        };
        (outcome, Some(code))
    }

    fn record(&self, (outcome, code): (Outcome, Option<String>)) -> Entry {
        // What an unchecked request body said is not written down.
        let changed = !matches!(outcome, Outcome::Failed | Outcome::Refused);
        let mut entry = Entry {
            outcome,
            code,
            ..Entry::default()
        };
        if changed {
            entry.changes = self.changes.clone();
            entry.details = self.details.clone();
            entry.follow = self.follow.clone();
        }
        entry
    }

    fn wrote(&mut self, seq: i64, outcome: (Outcome, Option<String>)) {
        self.written_as = seq;
        self.written = Some(outcome);
        self.changes.clear();
        self.details.clear();
    }
}

tokio::task_local! {
    static DRAFT: Draft;
}

/// Runs a handler with `draft` as its request's draft.
pub async fn within<T>(draft: Draft, handler: impl Future<Output = T>) -> T {
    DRAFT.scope(draft, handler).await
}

fn gather(add: impl FnOnce(&mut Gathered)) {
    // Outside a recorded request there is nothing to add to.
    let _ = DRAFT.try_with(|draft| add(&mut draft.lock()));
}

/// Adds a change `diff` found.
pub(super) fn push(change: Change) {
    gather(|draft| draft.changes.push(change));
}

/// Notes that `field` was `was` and is `now`; nothing if the two are equal.
pub fn change(field: &str, was: Option<Scalar>, now: Option<Scalar>) {
    if was != now {
        gather(|draft| {
            draft.changes.push(Change::Value {
                field: field.into(),
                was,
                now,
            })
        });
    }
}

/// Notes that the secret `field` changed, without either value.
pub fn secret_changed(field: &str) {
    gather(|draft| {
        draft.changes.push(Change::Secret {
            field: field.into(),
            secret: true,
        })
    });
}

pub fn fact(name: &str, value: impl Into<Detail>) {
    let value = value.into();
    gather(|draft| {
        draft.details.insert(name.into(), value);
    });
}

/// Says that the request succeeds although not everything was done: the
/// outcome is `unknown` with `code`.
pub fn unsure(code: &str) {
    gather(|draft| draft.unsure = Some(code.into()));
}

/// The number of the request's event and who acts, for a task the handler
/// spawns: the draft does not follow it there.
pub fn current() -> Option<(i64, String)> {
    DRAFT
        .try_with(|draft| {
            let gathered = draft.lock();
            (gathered.event, gathered.actor_name.clone())
        })
        .ok()
}

/// The line after which "nothing changed" can no longer be promised: call it
/// after every check that may still refuse, and before the first effect outside
/// the handler's transaction (storage, an agent, a second transaction). An
/// error means the action must not start.
pub async fn before(state: &AppState) -> Result<(), ApiError> {
    let Ok(draft) = DRAFT.try_with(Draft::clone) else {
        return Ok(());
    };
    let started = (Outcome::Started, None);
    let (action, event, expected, entry) = {
        let gathered = draft.lock();
        let entry = gathered.record(started.clone());
        (gathered.action, gathered.event, gathered.written_as, entry)
    };
    let write = write_outcome(state, event, expected, entry);
    match tokio::time::timeout(state.audit.intent_limit(), write).await {
        Ok(Ok(Some(seq))) => {
            let mut gathered = draft.lock();
            gathered.wrote(seq, started);
            gathered.crossed = true;
            Ok(())
        }
        Ok(Err(error)) => Err(unavailable(action, &error)),
        // Too slow, or the event was closed meanwhile.
        Ok(Ok(None)) | Err(_) => {
            tracing::error!(action, event, "the audit log did not take the details");
            Err(ApiError::AuditUnavailable {
                action,
                disk_full: false,
            })
        }
    }
}

/// Commits `tx` with the outcome as its last statement, so the change and the
/// account of it appear together or not at all. Outside a recorded request this
/// is a plain commit.
pub async fn commit(mut tx: Transaction<'static, Any>) -> Result<(), ApiError> {
    let Ok(draft) = DRAFT.try_with(Draft::clone) else {
        tx.commit().await?;
        return Ok(());
    };
    let (action, event, expected, outcome, entry) = {
        let gathered = draft.lock();
        let outcome = gathered.outcome(Some(StatusCode::OK), None);
        let entry = gathered.record(outcome.clone());
        let written_as = gathered.written_as;
        (gathered.action, gathered.event, written_as, outcome, entry)
    };
    let seq = log::outcome(&mut tx, event, expected, entry)
        .await
        .map_err(|error| unavailable(action, &error))?;
    // Before the commit: one that fails may still have happened.
    draft.lock().crossed = true;
    tx.commit().await?;
    if let Some(seq) = seq {
        draft.lock().wrote(seq, outcome);
    }
    Ok(())
}

fn unavailable(action: &'static str, error: &sqlx::Error) -> ApiError {
    tracing::error!(%error, action, "writing to the audit log failed");
    ApiError::AuditUnavailable {
        action,
        disk_full: disk_full(error),
    }
}

/// SQLITE_FULL, or PostgreSQL's `disk_full`.
fn disk_full(error: &sqlx::Error) -> bool {
    let code = error.as_database_error().and_then(|error| error.code());
    code.is_some_and(|code| code == "13" || code == "53100")
}

/// Commits the intent, the event `entry` of `action`, and returns the draft of
/// its request. After an error the event is not in the log as open, however late
/// the database answers, so the action must not start.
pub async fn begin(
    state: &AppState,
    action: &'static str,
    mut entry: Entry,
) -> Result<Draft, ApiError> {
    entry.action = action.into();
    let actor = entry.actor.as_ref().and_then(|actor| actor.name.as_ref());
    let actor_name = actor.map_or_else(String::new, |name| name.as_str().into());
    let (number, mut handed_over) = oneshot::channel();
    // In a task of its own: giving up on a transaction does not say whether it committed.
    tokio::spawn(write_intent(state.clone(), entry, number).in_current_span());
    let answer = match tokio::time::timeout(state.audit.intent_limit(), &mut handed_over).await {
        Ok(answer) => answer.ok(),
        Err(_) => {
            state.audit.before_close().await;
            handed_over.close();
            // The number may have arrived just now: then the action goes ahead.
            handed_over.try_recv().ok()
        }
    };
    match answer {
        Some(Ok(event)) => Ok(Draft(Arc::new(Mutex::new(Gathered {
            event,
            action,
            actor_name,
            ..Gathered::default()
        })))),
        Some(Err(error)) => Err(unavailable(action, &error)),
        None => {
            tracing::error!(action, "the audit log did not take the intent in time");
            Err(ApiError::AuditUnavailable {
                action,
                disk_full: false,
            })
        }
    }
}

/// Commits the event only while its request waits for it. One that committed
/// too late, after the request was refused, is closed as `failed`.
async fn write_intent(state: AppState, entry: Entry, number: oneshot::Sender<sqlx::Result<i64>>) {
    let written = async {
        let mut tx = state.db.begin_write().await?;
        let event = log::append(&mut tx, entry).await?;
        if number.is_closed() {
            return Ok(None);
        }
        tx.commit().await?;
        Ok(Some(event))
    }
    .await;
    match written {
        Ok(Some(event)) => {
            state.audit.before_handover().await;
            if number.send(Ok(event)).is_err() {
                let entry = Entry {
                    outcome: Outcome::Failed,
                    code: Some("audit_unavailable".into()),
                    ..Entry::default()
                };
                Pending {
                    event,
                    expected: 0,
                    entry,
                }
                .write_or_keep(&state)
                .await;
            }
        }
        Ok(None) => {}
        Err(error) => {
            if let Err(Err(error)) = number.send(Err(error)) {
                tracing::warn!(%error, "an abandoned intent failed");
            }
        }
    }
}

/// Records how the request ended, unless `commit` already said just that. If
/// the log cannot be written now, `worker::flush` writes it later.
pub async fn finish(
    state: &AppState,
    draft: &Draft,
    status: Option<StatusCode>,
    code: Option<&str>,
) {
    if state.audit.skips_finish() {
        return;
    }
    let pending = {
        let gathered = draft.lock();
        let outcome = gathered.outcome(status, code);
        if gathered.written.as_ref() == Some(&outcome)
            && gathered.changes.is_empty()
            && gathered.details.is_empty()
        {
            return;
        }
        Pending {
            event: gathered.event,
            expected: gathered.written_as,
            entry: gathered.record(outcome),
        }
    };
    pending.write_or_keep(state).await;
}

/// The object the path of a request names, with what the database knows about
/// it. An id that names nothing may be anything the client typed, so only the
/// kind is kept.
async fn named(
    state: &AppState,
    parts: &mut Parts,
    object: ObjectRef,
) -> (Object, BTreeMap<String, Detail>) {
    let id = RawPathParams::from_request_parts(parts, state)
        .await
        .ok()
        .and_then(|params| {
            params
                .iter()
                .find_map(|(name, value)| (name == object.param).then(|| value.to_string()))
        });
    let found = match &id {
        // Without a name the record still says what was done.
        Some(id) => tokio::time::timeout(INTENT_LIMIT, object::find(state, object.kind, id))
            .await
            .ok()
            .flatten(),
        None => None,
    };
    match found {
        Some(found) => {
            let named = Object {
                kind: found.kind.into(),
                id: found.id,
                name: Some(found.name.into()),
            };
            (named, found.facts)
        }
        None => {
            let unnamed = Object {
                kind: object.kind.into(),
                ..Object::default()
            };
            (unnamed, BTreeMap::new())
        }
    }
}

fn address_of(state: &AppState, parts: &Parts) -> Option<IpAddr> {
    let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>()?;
    Some(client_ip(&state.config, peer.0, &parts.headers))
}

/// The request with the intent it is to be recorded with: who, what and from where.
async fn intent(
    state: &AppState,
    action: &'static str,
    object: Option<ObjectRef>,
    request: Request,
) -> (Request, Entry) {
    // The body is not `Sync`: no `&Request` may live across an await.
    let (mut parts, body) = request.into_parts();
    let mut entry = Entry {
        actor: parts.extensions.get::<Principal>().map(actor),
        address: address_of(state, &parts).map(|address| address.to_string()),
        ..Entry::default()
    };
    if let Some(object) = object {
        let (object, facts) = named(state, &mut parts, object).await;
        entry.object = Some(object);
        // In the intent, so that they survive a crash.
        entry.details = facts;
    }
    if action == UNCLASSIFIED
        && let Some(path) = parts.extensions.get::<MatchedPath>()
    {
        entry.details.insert("route".into(), path.as_str().into());
    }
    (Request::from_parts(parts, body), entry)
}

fn actor(principal: &Principal) -> Actor {
    match principal {
        Principal::Session(user) => Actor {
            kind: ActorKind::User,
            id: Some(user.user_id.clone()),
            name: Some(user.username.clone().into()),
            role: Some(user.role.as_str().into()),
            owner: None,
        },
        Principal::Token {
            id,
            name,
            owner_id,
            owner_name,
            owner_role,
            ..
        } => Actor {
            kind: ActorKind::Token,
            id: Some(id.clone()),
            name: Some(name.clone().into()),
            role: Some(owner_role.as_str().into()),
            owner: Some(Owner {
                id: owner_id.clone(),
                name: owner_name.clone().into(),
            }),
        },
    }
}

/// A recorded route. The intent, the handler and the outcome run in their own
/// task, so a client that leaves cancels none of them.
pub(crate) async fn around(
    state: AppState,
    action: &'static str,
    object: Option<ObjectRef>,
    mut request: Request,
    next: Next,
) -> Response {
    let gone = CancellationToken::new();
    state.audit.saw_gone(&gone);
    request.extensions_mut().insert(ClientGone(gone.clone()));
    let gone = gone.drop_guard();
    let task = tokio::spawn(run(state, action, object, request, next).in_current_span());
    let response = task.await.unwrap_or_else(raise);
    // The client is still there.
    gone.disarm();
    response
}

async fn run(
    state: AppState,
    action: &'static str,
    object: Option<ObjectRef>,
    request: Request,
    next: Next,
) -> Response {
    let (request, entry) = intent(&state, action, object, request).await;
    let draft = match begin(&state, action, entry).await {
        Ok(draft) => draft,
        Err(error) => return error.into_response(),
    };
    // A task inside the task, so that a panic comes back here to be recorded.
    let handler = tokio::spawn(within(draft.clone(), next.run(request)).in_current_span());
    match handler.await {
        Ok(response) => {
            let code = response.extensions().get::<ErrorCode>().map(|code| code.0);
            finish(&state, &draft, Some(response.status()), code).await;
            response
        }
        Err(error) => {
            finish(&state, &draft, None, None).await;
            raise(error)
        }
    }
}

/// Passes a panic on, for `CatchPanicLayer` to answer.
fn raise(error: tokio::task::JoinError) -> Response {
    match error.try_into_panic() {
        Ok(panic) => std::panic::resume_unwind(panic),
        // Only a runtime that is shutting down cancels these tasks.
        Err(error) => ApiError::Internal(error.into()).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_outcome_never_hides_a_change() {
        use Outcome::{Done, Failed, Refused, Running, Unknown};
        let untouched = Gathered::default();
        // `before` and `commit` both cross the line; `commit` has also said `done`.
        let after_before = Gathered {
            crossed: true,
            written: Some((Outcome::Started, None)),
            ..Gathered::default()
        };
        let after_commit = Gathered {
            crossed: true,
            written: Some((Done, None)),
            ..Gathered::default()
        };
        let statuses = [
            (200, Done, Done),
            (204, Done, Done),
            (403, Refused, Unknown),
            (400, Failed, Unknown),
            (404, Failed, Unknown),
            (409, Failed, Unknown),
            (422, Failed, Unknown),
            (429, Failed, Unknown),
            (408, Unknown, Unknown),
            (500, Unknown, Unknown),
            (502, Unknown, Unknown),
            (503, Unknown, Unknown),
            (303, Unknown, Unknown),
        ];
        for (status, before_the_line, after_it) in statuses {
            let status = Some(StatusCode::from_u16(status).unwrap());
            assert_eq!(
                untouched.outcome(status, None).0,
                before_the_line,
                "{status:?}"
            );
            for crossed in [&after_before, &after_commit] {
                assert_eq!(crossed.outcome(status, None).0, after_it, "{status:?}");
            }
        }
        assert_eq!(untouched.outcome(None, None).0, Unknown);
        assert_eq!(
            untouched.outcome(Some(StatusCode::CONFLICT), Some("last_admin")),
            (Failed, Some("last_admin".into()))
        );
        assert_eq!(
            untouched.outcome(Some(StatusCode::CONFLICT), None),
            (Failed, Some("http_409".into()))
        );

        let partly = Gathered {
            unsure: Some("test_failed".into()),
            follow: Some(Follow {
                kind: "job".into(),
                id: "1".into(),
            }),
            ..Gathered::default()
        };
        assert_eq!(
            partly.outcome(Some(StatusCode::OK), None),
            (Unknown, Some("test_failed".into()))
        );
        let followed = Gathered {
            unsure: None,
            ..partly
        };
        assert_eq!(
            followed.outcome(Some(StatusCode::ACCEPTED), None),
            (Running, None)
        );

        // Nothing an unchecked body said is written with a refusal.
        let mut noted = Gathered::default();
        noted.details.insert("name".into(), "typed".into());
        assert!(noted.record((Failed, None)).details.is_empty());
        assert!(noted.record((Refused, None)).details.is_empty());
        assert_eq!(noted.record((Unknown, None)).details.len(), 1);
    }

    #[tokio::test]
    async fn a_full_database_disk_is_named() {
        sqlx::any::install_default_drivers();
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::raw_sql("PRAGMA max_page_count = 2; CREATE TABLE t (x BLOB)")
            .execute(&pool)
            .await
            .unwrap();
        let error = sqlx::query("INSERT INTO t VALUES (randomblob(100000))")
            .execute(&pool)
            .await
            .unwrap_err();
        assert!(disk_full(&error), "{error}");
        assert!(!disk_full(&sqlx::Error::RowNotFound));
    }
}
