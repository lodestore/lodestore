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
use axum::http::request::Parts;
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use lodestore_format::audit::{
    Actor, ActorKind, Change, Detail, Follow, Object, Outcome, Owner, Scalar,
};
use sqlx::{Any, AnyConnection, Transaction};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use super::classify::UNCLASSIFIED;
use super::{
    Class, Entry, INTENT_LIMIT, ObjectRef, Pending, budget, log, object, refusals, write_outcome,
};
use crate::auth::access::{Right, Role};
use crate::auth::limits::client_ip;
use crate::auth::tokens::Principal;
use crate::error::{ApiError, ErrorCode};
use crate::jobs::restore::{RestoreRecord, conflict_name};
use crate::state::AppState;

/// In the extensions of a recorded request, which runs on when the client
/// leaves: cancelled when the client has left, for a handler that wants to stop.
#[derive(Clone)]
pub struct ClientGone(pub CancellationToken);

/// The detail of a record whose wrong password ended the session.
pub(crate) const SESSION_ENDED: &str = "session_ended";

/// What is being gathered about one recorded request.
#[derive(Clone)]
pub struct Draft(Arc<Mutex<Gathered>>);

#[derive(Default)]
struct Gathered {
    event: i64,
    action: &'static str,
    actor_name: String,
    /// Who asked, for the further events of this request.
    actor: Option<Actor>,
    /// Where the request came from, for what its handler records.
    address: Option<String>,
    /// The rights a refusal asked for.
    needs: Vec<String>,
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
    /// The object, when the path does not name it.
    object: Option<Object>,
    /// Further events that `commit` writes after the outcome.
    also: Vec<Entry>,
    /// What those came to, for the limit of the log.
    also_bytes: i64,
    /// The request's place on its accounts.
    permit: Option<budget::Permit>,
    /// A wrong password ended the session: said even of a `failed` action.
    session_ended: bool,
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
        let refused = matches!(outcome, Outcome::Refused | Outcome::Unknown);
        let mut entry = Entry {
            outcome,
            code,
            ..Entry::default()
        };
        if refused {
            entry.needs = self.needs.clone();
        }
        if changed {
            entry.object = self.object.clone();
            entry.changes = self.changes.clone();
            entry.details = self.details.clone();
            entry.follow = self.follow.clone();
        }
        if self.session_ended {
            entry.details.insert(SESSION_ENDED.into(), true.into());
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
pub(crate) fn push(change: Change) {
    gather(|draft| draft.changes.push(change));
}

/// Names what the request acts on, when its path does not.
pub fn set_object(object: Object) {
    gather(|draft| draft.object = Some(object));
}

/// Says that the action goes on in `id` of `kind` after the answer: the
/// outcome is `running`.
pub fn follow(kind: &str, id: &str) {
    gather(|draft| {
        draft.follow = Some(Follow {
            kind: kind.into(),
            id: id.into(),
        })
    });
}

/// Adds a further event of the same actor, which `commit` writes in the same
/// transaction. Nothing is written if the request does not commit.
pub fn also(action: &'static str, object: Object, changes: Vec<Change>) {
    gather(|draft| {
        draft.also.push(Entry {
            action: action.into(),
            object: Some(object),
            outcome: Outcome::Done,
            changes,
            ..Entry::default()
        })
    });
}

/// What a restore takes, from where and to where. The object is the host the
/// snapshot comes from, and `target` the host that restores it.
pub fn restore(record: &RestoreRecord, target: &Object) {
    set_object(Object {
        kind: "host".into(),
        id: record.source_host_id.clone(),
        name: Some(record.source_hostname.clone().into()),
    });
    fact("snapshot", record.snapshot_id.clone());
    if let Some(id) = &target.id {
        fact("target_host_id", id.clone());
    }
    if let Some(name) = &target.name {
        fact("target_host", Detail::Text(name.clone()));
    }
    let replace = if let Some(pitr) = &record.pitr {
        fact("kind", "pitr");
        fact("sysid", pitr.sysid.clone());
        fact("directory", pitr.directory.clone());
        fact("port", i64::from(pitr.port));
        fact("target_kind", pitr.target_kind.clone());
        if let Some(value) = &pitr.target_value {
            fact("target_value", value.clone());
        }
        fact("timeline", i64::from(pitr.timeline));
        fact("then", pitr.action.clone());
        false
    } else if let Some(database) = &record.database {
        fact("kind", "database");
        fact("engine", database.engine.clone());
        fact("source_database", database.source_database.clone());
        fact("database", database.database.clone());
        database.replace
    } else if let Some(guest) = &record.guest {
        fact("kind", guest.kind.as_str());
        fact("node", guest.node.clone());
        fact("vmid", i64::from(guest.vmid));
        fact("storage", guest.storage.clone());
        guest.replace
    } else {
        fact(
            "kind",
            if record.image.is_some() {
                "image"
            } else {
                "files"
            },
        );
        if let Some(image) = &record.image {
            fact("image", image.clone());
        }
        match record.items() {
            Some(items) => fact("paths", super::paths(&items)),
            None => fact("paths", "unreadable"),
        }
        fact("destination", record.destination.clone());
        fact("in_place", record.in_place);
        fact("restore_owners", record.restore_owners);
        fact("conflict", record.conflict.clone());
        record.in_place
            || record.conflict
                == conflict_name(lodestore_proto::agent::v1::ConflictPolicy::OverwriteChanged)
    };
    fact("replace", replace);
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

/// Says that a wrong password ended the session, whatever the outcome.
pub(crate) fn session_ended() {
    gather(|draft| draft.session_ended = true);
}

/// Notes a right that a refusal of this request asked for.
pub fn needs(right: Right) {
    gather(|draft| {
        let name = right.as_str().to_string();
        if !draft.needs.contains(&name) {
            draft.needs.push(name);
        }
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
    recorded().map(|draft| {
        let gathered = draft.lock();
        (gathered.event, gathered.actor_name.clone())
    })
}

/// The draft of a request that has an intent.
fn recorded() -> Option<Draft> {
    let draft = DRAFT.try_with(Draft::clone).ok()?;
    let event = draft.lock().event;
    (event != 0).then_some(draft)
}

/// The line after which "nothing changed" can no longer be promised: call it
/// after every check that may still refuse, and before the first effect outside
/// the handler's transaction (storage, an agent, a second transaction). An
/// error means the action must not start.
pub async fn before(state: &AppState) -> Result<(), ApiError> {
    let Some(draft) = recorded() else {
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

/// The address of the request being handled; `None` outside one.
fn address() -> Option<String> {
    DRAFT
        .try_with(|draft| draft.lock().address.clone())
        .ok()
        .flatten()
}

/// A record a handler writes itself, of `actor` at the address of its request.
pub(crate) fn handled(action: &str, actor: Actor) -> Entry {
    Entry {
        action: action.into(),
        actor: Some(actor),
        address: address(),
        ..Entry::default()
    }
}

/// A user as the actor of a record.
pub(crate) fn person(id: &str, name: &str, role: &str) -> Actor {
    Actor {
        kind: ActorKind::User,
        id: Some(id.into()),
        name: Some(name.into()),
        role: Some(role.into()),
        owner: None,
    }
}

/// A user as the object of a record.
pub(crate) fn user_object(id: &str, name: &str) -> Object {
    Object {
        kind: "user".into(),
        id: Some(id.into()),
        name: Some(name.into()),
    }
}

/// Appends `entry` of `action` to a handler's own transaction, as its last
/// statement: what it tells of and the record appear together or not at all.
/// Returns its number.
pub(crate) async fn record(
    conn: &mut AnyConnection,
    action: &'static str,
    mut entry: Entry,
) -> Result<i64, ApiError> {
    entry.action = action.into();
    log::append(conn, entry)
        .await
        .map_err(|error| unavailable(action, &error))
}

/// Commits `tx` with the outcome as its last statement, so the change and the
/// account of it appear together or not at all. Outside a recorded request this
/// is a plain commit.
pub async fn commit(mut tx: Transaction<'static, Any>) -> Result<(), ApiError> {
    let Some(draft) = recorded() else {
        tx.commit().await?;
        return Ok(());
    };
    let (action, event, expected, outcome, entry, also) = {
        let mut gathered = draft.lock();
        let outcome = gathered.outcome(Some(StatusCode::OK), None);
        let mut entry = gathered.record(outcome.clone());
        let mut also = std::mem::take(&mut gathered.also);
        if !also.is_empty() {
            entry.count = Some(also.len() as u64);
        }
        for further in &mut also {
            further.actor.clone_from(&gathered.actor);
            further.address.clone_from(&gathered.address);
        }
        let written_as = gathered.written_as;
        (
            gathered.action,
            gathered.event,
            written_as,
            outcome,
            entry,
            also,
        )
    };
    let failed = |error: sqlx::Error| unavailable(action, &error);
    let seq = log::outcome(&mut tx, event, expected, entry)
        .await
        .map_err(failed)?;
    // Numbered one after another: the head is locked until the commit.
    let mut appended: Option<(i64, i64)> = None;
    for further in also {
        let number = log::append(&mut tx, further).await.map_err(failed)?;
        appended = Some((appended.map_or(number, |(first, _)| first), number));
    }
    let mut also_bytes = match appended {
        Some((first, last)) => budget::bytes_between(&mut tx, first, last)
            .await
            .map_err(failed)?,
        None => 0,
    };
    let own = budget::bytes_of(&mut *tx, event).await.map_err(failed)?;
    {
        let mut gathered = draft.lock();
        also_bytes += gathered.also_bytes;
        // Once something happened outside this transaction, it must commit.
        if !gathered.crossed
            && let Some(permit) = &mut gathered.permit
        {
            permit.cover(own + also_bytes)?;
        }
        gathered.also_bytes = also_bytes;
        // Before the commit: one that fails may still have happened.
        gathered.crossed = true;
    }
    tx.commit().await?;
    let mut gathered = draft.lock();
    if let Some(seq) = seq {
        gathered.wrote(seq, outcome);
    }
    Ok(())
}

pub(crate) fn unavailable(action: &'static str, error: &sqlx::Error) -> ApiError {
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
    let actor = entry.actor.clone();
    let name = actor.as_ref().and_then(|actor| actor.name.as_ref());
    let actor_name = name.map_or_else(String::new, |name| name.as_str().into());
    let address = entry.address.clone();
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
            actor,
            address,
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

/// Who asked for what and from where, for a route of `class`; `None` is a
/// request that no route declares. The object is not named yet.
fn described(state: &AppState, parts: &Parts, class: Option<Class>) -> Entry {
    let principal = parts.extensions.get::<Principal>();
    let mut entry = Entry {
        actor: Some(principal.map_or_else(nobody, actor)),
        address: address_of(state, parts).map(|address| address.to_string()),
        ..Entry::default()
    };
    let route = |entry: &mut Entry| {
        if let Some(path) = parts.extensions.get::<MatchedPath>() {
            entry.details.insert("route".into(), path.as_str().into());
        }
    };
    let action = match class {
        Some(Class::Recorded { action, .. }) => {
            if action == UNCLASSIFIED {
                route(&mut entry);
            }
            action
        }
        Some(Class::ByHandler { action }) => action,
        Some(Class::NotRecorded { .. }) => {
            route(&mut entry);
            "request.read"
        }
        None => {
            // Only a method with a standard name: any other is what the client typed.
            let method = match parts.method {
                Method::GET
                | Method::HEAD
                | Method::POST
                | Method::PUT
                | Method::DELETE
                | Method::PATCH
                | Method::OPTIONS
                | Method::CONNECT
                | Method::TRACE => parts.method.as_str(),
                _ => "other",
            };
            entry.details.insert("method".into(), method.into());
            "request.unknown"
        }
    };
    entry.action = action.into();
    entry
}

/// Names the object of a route of `class` in `entry`, with what the database
/// knows about it, so that it survives a crash.
async fn name(state: &AppState, parts: &mut Parts, class: Option<Class>, entry: &mut Entry) {
    if let Some(Class::Recorded {
        object: Some(object),
        ..
    }) = class
    {
        let (object, facts) = named(state, parts, object).await;
        entry.object = Some(object);
        entry.details.extend(facts);
    }
}

/// Records a 403 of a request that started no action. `object` says whether to
/// name what the path points at.
pub(crate) async fn refuse(
    state: AppState,
    mut parts: Parts,
    class: Option<Class>,
    object: bool,
    code: &'static str,
    needs: Vec<String>,
) {
    let mut entry = described(&state, &parts, class);
    entry.outcome = Outcome::Refused;
    entry.code = Some(code.into());
    entry.needs = needs;
    // In a task of its own: a client that leaves does not take the record along.
    let task = tokio::spawn(
        async move {
            if object {
                name(&state, &mut parts, class, &mut entry).await;
            }
            refusals::refused(&state, entry).await;
        }
        .in_current_span(),
    );
    if let Err(error) = task.await {
        tracing::error!(%error, "recording a refusal failed");
    }
}

/// A route without an intent: a refusal by its handler is still recorded.
pub(crate) async fn unrecorded(
    state: AppState,
    class: Option<Class>,
    request: Request,
    next: Next,
) -> Response {
    // The body is not `Sync`: no `&Request` may live across an await.
    let (parts, body) = request.into_parts();
    let mut entry = described(&state, &parts, class);
    let draft = Draft(Arc::default());
    draft.lock().address.clone_from(&entry.address);
    let request = Request::from_parts(parts, body);
    let response = within(draft.clone(), next.run(request)).await;
    if response.status() == StatusCode::FORBIDDEN {
        let code = response.extensions().get::<ErrorCode>().map(|code| code.0);
        entry.outcome = Outcome::Refused;
        entry.code = code.map(str::to_string);
        entry.needs = std::mem::take(&mut draft.lock().needs);
        refusals::refused(&state, entry).await;
    }
    response
}

/// The actor of somebody who is not signed in.
pub(crate) fn nobody() -> Actor {
    Actor {
        kind: ActorKind::Unknown,
        ..Actor::default()
    }
}

fn actor(principal: &Principal) -> Actor {
    match principal {
        // A visitor is nobody: the session is opened under an administrator.
        Principal::Session(user) if user.role == Role::Demo => Actor {
            role: Some(Role::Demo.as_str().into()),
            ..nobody()
        },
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
    class: Class,
    mut request: Request,
    next: Next,
) -> Response {
    let gone = CancellationToken::new();
    state.audit.saw_gone(&gone);
    request.extensions_mut().insert(ClientGone(gone.clone()));
    let gone = gone.drop_guard();
    let task = tokio::spawn(run(state, class, request, next).in_current_span());
    let response = task.await.unwrap_or_else(raise);
    // The client is still there.
    gone.disarm();
    response
}

async fn run(state: AppState, class: Class, request: Request, next: Next) -> Response {
    let Class::Recorded { action, .. } = class else {
        return unrecorded(state, Some(class), request, next).await;
    };
    // The body is not `Sync`: no `&Request` may live across an await.
    let (mut parts, body) = request.into_parts();
    let mut entry = described(&state, &parts, Some(class));
    // What a refusal for the room says: not the object, so that its repeats fold.
    let asked = Entry {
        action: entry.action.clone(),
        actor: entry.actor.clone(),
        address: entry.address.clone(),
        ..Entry::default()
    };
    name(&state, &mut parts, Some(class), &mut entry).await;
    let object = entry
        .object
        .as_ref()
        .and_then(|object| object.id.as_deref());
    let principal = parts.extensions.get::<Principal>();
    let mut permit = match budget::admit(&state, action, principal, object, asked).await {
        Ok(permit) => permit,
        Err(error) => return error.into_response(),
    };
    let request = Request::from_parts(parts, body);
    // An action that does not start gives its hold back.
    let draft = match begin(&state, action, entry).await {
        Ok(draft) => draft,
        Err(error) => return error.into_response(),
    };
    permit.started();
    draft.lock().permit = Some(permit);
    // A task inside the task, so that a panic comes back here to be recorded.
    let handler = tokio::spawn(within(draft.clone(), next.run(request)).in_current_span());
    let answer = handler.await;
    match &answer {
        Ok(response) => {
            let code = response.extensions().get::<ErrorCode>().map(|code| code.0);
            finish(&state, &draft, Some(response.status()), code).await;
        }
        Err(_) => finish(&state, &draft, None, None).await,
    }
    let (event, also_bytes, permit) = {
        let mut gathered = draft.lock();
        (gathered.event, gathered.also_bytes, gathered.permit.take())
    };
    if let Some(mut permit) = permit {
        permit.spend(also_bytes);
        permit.settle(&state, event).await;
    }
    answer.unwrap_or_else(raise)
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
