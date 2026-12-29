//! The record around a request: the intent is committed before the handler
//! runs, and the outcome after it, or in the handler's own transaction.

use std::collections::BTreeMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::extract::{ConnectInfo, FromRequestParts, RawPathParams, Request};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use lodestore_format::audit::{
    Actor, ActorKind, Change, Detail, Follow, Object, Outcome, Owner, Scalar,
};
use sqlx::{Any, Transaction};

use super::{Entry, log};
use crate::auth::limits::client_ip;
use crate::auth::tokens::Principal;
use crate::error::ApiError;
use crate::state::AppState;

/// The action a route is recorded as; `None` for a route that is not recorded.
pub(crate) fn recorded(method: &Method, template: &str) -> Option<&'static str> {
    (method == Method::PUT && template == "/api/v1/users/{id}/role").then_some("user.change_role")
}

/// What is being gathered about one recorded request.
#[derive(Clone)]
pub struct Draft(Arc<Mutex<Gathered>>);

#[derive(Default)]
struct Gathered {
    event: i64,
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
    /// and the code of its error. `failed` and `refused` promise that nothing
    /// changed.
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

fn gather(add: impl FnOnce(&mut Gathered)) {
    // Outside a recorded request there is nothing to add to.
    let _ = DRAFT.try_with(|draft| add(&mut draft.lock()));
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

/// Commits `tx` with the outcome as its last statement, so the change and the
/// account of it appear together or not at all. Outside a recorded request this
/// is a plain commit.
pub async fn commit(mut tx: Transaction<'static, Any>) -> Result<(), ApiError> {
    let Ok(draft) = DRAFT.try_with(Draft::clone) else {
        tx.commit().await?;
        return Ok(());
    };
    let (event, expected, outcome, entry) = {
        let gathered = draft.lock();
        let outcome = gathered.outcome(Some(StatusCode::OK), None);
        let entry = gathered.record(outcome.clone());
        (gathered.event, gathered.written_as, outcome, entry)
    };
    let seq = log::outcome(&mut tx, event, expected, entry).await?;
    // Before the commit: one that fails may still have happened.
    draft.lock().crossed = true;
    tx.commit().await?;
    if let Some(seq) = seq {
        draft.lock().wrote(seq, outcome);
    }
    Ok(())
}

/// Commits the intent, the event `entry`, and returns the draft of its request.
pub async fn begin(state: &AppState, entry: Entry) -> Result<Draft, ApiError> {
    let event = log::write(state, entry).await?;
    Ok(Draft(Arc::new(Mutex::new(Gathered {
        event,
        ..Gathered::default()
    }))))
}

/// Records how the request ended, unless `commit` already said just that.
pub async fn finish(state: &AppState, draft: &Draft, status: Option<StatusCode>) {
    let (event, expected, entry) = {
        let gathered = draft.lock();
        let outcome = gathered.outcome(status, None);
        if gathered.written.as_ref() == Some(&outcome) {
            return;
        }
        (
            gathered.event,
            gathered.written_as,
            gathered.record(outcome),
        )
    };
    let written = async {
        let mut tx = state.db.begin_write().await?;
        log::outcome(&mut tx, event, expected, entry).await?;
        tx.commit().await
    };
    if let Err(error) = written.await {
        tracing::error!(%error, event, "writing the outcome to the audit log failed");
    }
}

/// Runs a handler with `draft` as the request's draft.
async fn within<T>(draft: Draft, handler: impl Future<Output = T>) -> T {
    DRAFT.scope(draft, handler).await
}

/// The request with the intent it is to be recorded with: who, what and from where.
async fn intent(state: &AppState, action: &str, request: Request) -> (Request, Entry) {
    // The body is not `Sync`: no `&Request` may live across an await.
    let (mut parts, body) = request.into_parts();
    let id = RawPathParams::from_request_parts(&mut parts, state)
        .await
        .ok()
        .and_then(|params| {
            params
                .iter()
                .find_map(|(name, value)| (name == "id").then(|| value.to_string()))
        });
    let name: Option<String> = match &id {
        Some(id) => sqlx::query_scalar("SELECT username FROM admin_users WHERE id = $1")
            .bind(id)
            .fetch_optional(&state.db.pool)
            .await
            .unwrap_or_default(),
        None => None,
    };
    let entry = Entry {
        action: action.into(),
        actor: parts.extensions.get::<Principal>().map(actor),
        address: parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|peer| client_ip(&state.config, peer.0, &parts.headers).to_string()),
        // An id that names nothing may be anything the client typed, so it is not kept.
        object: Some(Object {
            kind: "user".into(),
            id: id.filter(|_| name.is_some()),
            name: name.map(Into::into),
        }),
        ..Entry::default()
    };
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

/// A recorded route: its intent is committed first, and no handler runs without it.
pub(crate) async fn around(
    state: &AppState,
    action: &str,
    request: Request,
    next: Next,
) -> Response {
    let (request, entry) = intent(state, action, request).await;
    let draft = match begin(state, entry).await {
        Ok(draft) => draft,
        Err(error) => return error.into_response(),
    };
    let response = within(draft.clone(), next.run(request)).await;
    finish(state, &draft, Some(response.status())).await;
    response
}
