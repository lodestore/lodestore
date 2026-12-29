use std::borrow::Cow;
use std::marker::PhantomData;

use axum::Json;
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use data_encoding::BASE64URL_NOPAD;
use lodestore_format::audit::Object;
use lodestore_format::crypto::Entropy;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::any::AnyRow;
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use super::access::{Access, Right, Role, SessionScope, TOKEN_REFUSED, UNDECLARED, UserRole};
use super::{AuthUser, begin_access_change};
use crate::audit;
use crate::db::now_ms;
use crate::error::{ApiError, ErrorBody};
use crate::hosts::tokens::hash_secret;
use crate::state::AppState;

pub const TOKEN_PREFIX: &str = "lsk_";
const SHOWN_PREFIX_CHARS: usize = 10;
const MAX_NAME_CHARS: usize = 64;
const LAST_USED_TOUCH_MS: i64 = 60_000;
const DAY_MS: i64 = 86_400_000;
const EXPIRY_CHOICES_DAYS: [u32; 3] = [30, 90, 365];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub enum Scope {
    #[serde(rename = "hosts:read")]
    HostsRead,
    #[serde(rename = "hosts:write")]
    HostsWrite,
    #[serde(rename = "alerts:write")]
    AlertsWrite,
    #[serde(rename = "agents:update")]
    AgentsUpdate,
    #[serde(rename = "policies:read")]
    PoliciesRead,
    #[serde(rename = "policies:write")]
    PoliciesWrite,
    #[serde(rename = "hooks:write")]
    HooksWrite,
    #[serde(rename = "jobs:read")]
    JobsRead,
    #[serde(rename = "jobs:run")]
    JobsRun,
    #[serde(rename = "metrics:read")]
    MetricsRead,
    #[serde(rename = "snapshots:read")]
    SnapshotsRead,
    #[serde(rename = "snapshots:delete")]
    SnapshotsDelete,
    #[serde(rename = "restore:download")]
    RestoreDownload,
    #[serde(rename = "restore:host")]
    RestoreHost,
    #[serde(rename = "restore:in-place")]
    RestoreInPlace,
    /// Restores a guest of a source to a Proxmox node; this is root on that node.
    #[serde(rename = "restore:guest")]
    RestoreGuest,
    /// Writes over the running guest; a session needs the password entered recently, as for restore:in-place.
    #[serde(rename = "restore:guest-in-place")]
    RestoreGuestInPlace,
    /// Restores a database of a source to a new database.
    #[serde(rename = "restore:db")]
    RestoreDb,
    /// Writes over the live database; a session needs the password entered recently, as for restore:in-place.
    #[serde(rename = "restore:db-in-place")]
    RestoreDbInPlace,
    /// Reads the audit log: names, addresses and paths of everyone who acted.
    #[serde(rename = "audit:read")]
    AuditRead,
}

impl Scope {
    pub const ALL: [Scope; 20] = [
        Scope::HostsRead,
        Scope::HostsWrite,
        Scope::AlertsWrite,
        Scope::AgentsUpdate,
        Scope::PoliciesRead,
        Scope::PoliciesWrite,
        Scope::HooksWrite,
        Scope::JobsRead,
        Scope::JobsRun,
        Scope::MetricsRead,
        Scope::SnapshotsRead,
        Scope::SnapshotsDelete,
        Scope::RestoreDownload,
        Scope::RestoreHost,
        Scope::RestoreInPlace,
        Scope::RestoreGuest,
        Scope::RestoreGuestInPlace,
        Scope::RestoreDb,
        Scope::RestoreDbInPlace,
        Scope::AuditRead,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Scope::HostsRead => "hosts:read",
            Scope::HostsWrite => "hosts:write",
            Scope::AlertsWrite => "alerts:write",
            Scope::AgentsUpdate => "agents:update",
            Scope::PoliciesRead => "policies:read",
            Scope::PoliciesWrite => "policies:write",
            Scope::HooksWrite => "hooks:write",
            Scope::JobsRead => "jobs:read",
            Scope::JobsRun => "jobs:run",
            Scope::MetricsRead => "metrics:read",
            Scope::SnapshotsRead => "snapshots:read",
            Scope::SnapshotsDelete => "snapshots:delete",
            Scope::RestoreDownload => "restore:download",
            Scope::RestoreHost => "restore:host",
            Scope::RestoreInPlace => "restore:in-place",
            Scope::RestoreGuest => "restore:guest",
            Scope::RestoreGuestInPlace => "restore:guest-in-place",
            Scope::RestoreDb => "restore:db",
            Scope::RestoreDbInPlace => "restore:db-in-place",
            Scope::AuditRead => "audit:read",
        }
    }
}

/// The rights of a route, any one of which opens it.
pub trait ScopeName {
    const RIGHTS: &'static [Right];
}

macro_rules! scope_markers {
    ($($marker:ident => [$($right:expr),+]),* $(,)?) => {
        $(
            pub struct $marker;
            impl ScopeName for $marker {
                const RIGHTS: &'static [Right] = &[$($right),+];
            }
        )*
    };
}

scope_markers! {
    HostsRead => [Right::Token(Scope::HostsRead)],
    HostsWrite => [Right::Token(Scope::HostsWrite)],
    AlertsWrite => [Right::Token(Scope::AlertsWrite)],
    AgentsUpdate => [Right::Token(Scope::AgentsUpdate)],
    PoliciesRead => [Right::Token(Scope::PoliciesRead)],
    PoliciesWrite => [Right::Token(Scope::PoliciesWrite)],
    JobsRead => [Right::Token(Scope::JobsRead)],
    JobsRun => [Right::Token(Scope::JobsRun)],
    MetricsRead => [Right::Token(Scope::MetricsRead)],
    SnapshotsRead => [Right::Token(Scope::SnapshotsRead)],
    SnapshotsDelete => [Right::Token(Scope::SnapshotsDelete)],
    RestoreDownload => [Right::Token(Scope::RestoreDownload)],
    AuditRead => [Right::Token(Scope::AuditRead)],
    ReposRead => [Right::Session(SessionScope::ReposRead)],
    ReposWrite => [Right::Session(SessionScope::ReposWrite)],
    CatalogWrite => [Right::Session(SessionScope::CatalogWrite)],
    SettingsRead => [Right::Session(SessionScope::SettingsRead)],
    SettingsWrite => [Right::Session(SessionScope::SettingsWrite)],
    TokensWrite => [Right::Session(SessionScope::TokensWrite)],
    HostsEnroll => [Right::Session(SessionScope::HostsEnroll)],
    UsersRead => [Right::Session(SessionScope::UsersRead)],
    UsersWrite => [Right::Session(SessionScope::UsersWrite)],
    TokensRead => [Right::Session(SessionScope::TokensRead)],
    RestoreWrite => [
        Right::Token(Scope::RestoreHost),
        Right::Token(Scope::RestoreInPlace)
    ],
    RestoreGuestWrite => [
        Right::Token(Scope::RestoreGuest),
        Right::Token(Scope::RestoreGuestInPlace)
    ],
    RestoreGuestPreview => [
        Right::Session(SessionScope::RestorePreview),
        Right::Token(Scope::RestoreGuest),
        Right::Token(Scope::RestoreGuestInPlace)
    ],
    RestoreDb => [Right::Token(Scope::RestoreDb)],
    RestoreDbWrite => [
        Right::Token(Scope::RestoreDb),
        Right::Token(Scope::RestoreDbInPlace)
    ],
}

#[derive(Debug, Clone)]
pub enum Principal {
    Session(AuthUser),
    Token {
        id: String,
        name: String,
        /// What it was issued with; `allows` narrows it to the owner's role.
        scopes: Vec<Scope>,
        owner_id: String,
        owner_name: String,
        owner_role: UserRole,
    },
}

/// Why a request was not admitted, and whose it was if that is known.
pub(crate) struct Denied {
    pub error: ApiError,
    pub principal: Option<Box<Principal>>,
}

impl<E: Into<ApiError>> From<E> for Denied {
    fn from(error: E) -> Self {
        Denied {
            error: error.into(),
            principal: None,
        }
    }
}

pub struct Scoped<S: ScopeName>(Principal, PhantomData<S>);

impl Principal {
    /// A session holds what its role allows, a token what it was issued with
    /// and its owner's role still allows.
    pub fn allows(&self, right: Right) -> bool {
        match self {
            Principal::Session(user) => user.role.allows(right),
            Principal::Token {
                scopes, owner_role, ..
            } => {
                matches!(right, Right::Token(scope) if scopes.contains(&scope))
                    && Role::from(*owner_role).allows(right)
            }
        }
    }
}

impl<S: ScopeName> Scoped<S> {
    pub fn principal(&self) -> &Principal {
        &self.0
    }

    /// A right the request body asks for on top of the route's own.
    pub fn require_also(
        &self,
        scope: Scope,
        purpose: impl Into<Cow<'static, str>>,
    ) -> Result<(), ApiError> {
        if self.0.allows(Right::Token(scope)) {
            return Ok(());
        }
        audit::needs(Right::Token(scope));
        let purpose = purpose.into();
        let name = scope.as_str();
        Err(ApiError::Forbidden(match &self.0 {
            Principal::Session(_) => {
                format!("Your role does not include the {name} scope, needed to {purpose}.")
            }
            Principal::Token { scopes, .. } if scopes.contains(&scope) => format!(
                "The role of the token's owner does not include the {name} scope, needed to {purpose}."
            ),
            Principal::Token { .. } => format!("The token needs the {name} scope to {purpose}."),
        }))
    }

    /// `require_also`, then `require_step_up`. The scope goes first, so nobody
    /// is asked for a password for an action they may not take.
    pub fn require_also_or_step_up(
        &self,
        scope: Scope,
        purpose: impl Into<Cow<'static, str>>,
    ) -> Result<(), ApiError> {
        self.require_also(scope, purpose)?;
        self.password_is_recent()
            .inspect_err(|_| audit::needs(Right::Token(scope)))
    }

    /// A session needs the password entered in the last 15 minutes; a token
    /// is held to its scope alone.
    pub fn require_step_up(&self) -> Result<(), ApiError> {
        self.password_is_recent()
            .inspect_err(|_| S::RIGHTS.iter().copied().for_each(audit::needs))
    }

    fn password_is_recent(&self) -> Result<(), ApiError> {
        match &self.0 {
            Principal::Session(user) => super::require_recent_password(user),
            Principal::Token { .. } => Ok(()),
        }
    }

    /// The signed-in session, for what is counted per session.
    pub fn session(&self) -> Result<&AuthUser, ApiError> {
        match &self.0 {
            Principal::Session(user) => Ok(user),
            Principal::Token { .. } => Err(ApiError::Forbidden(TOKEN_REFUSED.into())),
        }
    }

    /// The user behind the request: the session's, or the owner of the token.
    pub fn user_id(&self) -> &str {
        match &self.0 {
            Principal::Session(user) => &user.user_id,
            Principal::Token { owner_id, .. } => owner_id,
        }
    }

    pub fn actor(&self) -> String {
        match &self.0 {
            Principal::Session(user) => user.username.clone(),
            Principal::Token { name, .. } => format!("token:{name}"),
        }
    }
}

/// The token behind `secret`, if `access` admits it. A refusal is not
/// recorded as a use of the token.
pub(crate) async fn verify_token(
    state: &AppState,
    secret: &str,
    access: &Access,
) -> Result<Principal, Denied> {
    if !secret.starts_with(TOKEN_PREFIX) {
        return Err(ApiError::Unauthorized.into());
    }
    let now = now_ms();
    let row = sqlx::query(
        "SELECT t.id, t.name, t.scopes_json, t.last_used_at, t.owner_user_id, u.role, \
         u.username AS owner_name FROM api_tokens t JOIN admin_users u ON u.id = t.owner_user_id \
         WHERE t.token_hash = $1 AND t.revoked_at IS NULL \
         AND (t.expires_at IS NULL OR t.expires_at > $2) AND u.disabled_at IS NULL",
    )
    .bind(hash_secret(secret.as_bytes()))
    .bind(now)
    .fetch_optional(&state.db.pool)
    .await?
    .ok_or(ApiError::Unauthorized)?;
    let id: String = row.try_get("id")?;
    // An owner awaiting a password reset keeps their tokens, so no password check.
    let owner_role = UserRole::parse(&row.try_get::<String, _>("role")?);
    let principal = Principal::Token {
        owner_id: row.try_get("owner_user_id")?,
        owner_name: row.try_get("owner_name")?,
        owner_role: owner_role.ok_or(ApiError::Unauthorized)?,
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        scopes: parse_scopes(&row.try_get::<String, _>("scopes_json")?)
            .map_err(|_| ApiError::Unauthorized)?,
    };
    if let Err(error) = access.check(&principal) {
        return Err(Denied {
            error,
            principal: Some(Box::new(principal)),
        });
    }
    let last_used_at: Option<i64> = row.try_get("last_used_at")?;
    if last_used_at.is_none_or(|t| now - t >= LAST_USED_TOUCH_MS)
        && let Err(error) = sqlx::query("UPDATE api_tokens SET last_used_at = $1 WHERE id = $2")
            .bind(now)
            .bind(&id)
            .execute(&state.db.pool)
            .await
    {
        tracing::warn!(%error, "recording the last use of an API token failed");
    }
    Ok(principal)
}

/// The scopes stored with a token. A name this version does not know, or one
/// no token may hold, grants nothing and is not shown.
fn parse_scopes(stored: &str) -> Result<Vec<Scope>, serde_json::Error> {
    let stored: Vec<serde_json::Value> = serde_json::from_str(stored)?;
    Ok(stored
        .into_iter()
        .filter_map(|s| serde_json::from_value(s).ok())
        .collect())
}

/// `access::guard` authenticates; this only reads what it left and checks the
/// handler's own rights again, so a route the guard missed stays closed.
impl<S: ScopeName> FromRequestParts<AppState> for Scoped<S> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &AppState) -> Result<Self, ApiError> {
        let principal = parts
            .extensions
            .get::<Principal>()
            .cloned()
            .ok_or_else(|| ApiError::Forbidden(UNDECLARED.into()))?;
        Access::Needs(S::RIGHTS.to_vec()).check(&principal)?;
        Ok(Scoped(principal, PhantomData))
    }
}

#[derive(Serialize, ToSchema)]
pub struct ApiTokenItem {
    pub id: String,
    pub name: String,
    pub prefix: String,
    pub scopes: Vec<Scope>,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub last_used_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub created_by: String,
    /// `null` when the user is gone.
    pub owner: Option<TokenOwner>,
    /// What a request with the token gets now: `scopes` held to the owner's
    /// role, and nothing while the owner is disabled.
    pub effective_scopes: Vec<Scope>,
}

#[derive(Serialize, ToSchema)]
pub struct TokenOwner {
    pub id: String,
    pub username: String,
    /// `null` when the stored role is not one this version knows.
    pub role: Option<UserRole>,
    pub disabled: bool,
}

#[derive(Serialize, ToSchema)]
pub struct CreatedToken {
    pub token: String,
    pub item: ApiTokenItem,
}

#[derive(Deserialize, ToSchema)]
pub struct NewToken {
    pub name: String,
    pub scopes: Vec<Scope>,
    #[schema(minimum = 30, maximum = 365)]
    pub expires_in_days: Option<u32>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum TokenState {
    Active,
    Revoked,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum TokenOwners {
    All,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct TokensQuery {
    #[param(inline)]
    state: Option<TokenState>,
    /// `all` lists every user's tokens and needs `users:read`.
    #[param(inline)]
    owner: Option<TokenOwners>,
}

const TOKEN_SELECT: &str = "SELECT t.id, t.name, t.prefix, t.scopes_json, t.created_by, \
    t.created_at, t.expires_at, t.last_used_at, t.revoked_at, u.id AS owner_id, \
    u.username AS owner_name, u.role AS owner_role, u.disabled_at AS owner_disabled_at \
    FROM api_tokens t LEFT JOIN admin_users u ON u.id = t.owner_user_id";

fn item_from_row(row: &AnyRow) -> Result<ApiTokenItem, ApiError> {
    let id: String = row.try_get("id")?;
    // One damaged row must not hide the list it has to be revoked from.
    let scopes = parse_scopes(&row.try_get::<String, _>("scopes_json")?).unwrap_or_else(|_| {
        tracing::warn!(token_id = %id, "the stored scopes of an API token cannot be read");
        Vec::new()
    });
    let owner = match row.try_get::<Option<String>, _>("owner_id")? {
        Some(owner_id) => Some(TokenOwner {
            id: owner_id,
            username: row.try_get("owner_name")?,
            role: UserRole::parse(&row.try_get::<String, _>("owner_role")?),
            disabled: row
                .try_get::<Option<i64>, _>("owner_disabled_at")?
                .is_some(),
        }),
        None => None,
    };
    let role = owner.as_ref().filter(|o| !o.disabled).and_then(|o| o.role);
    let effective_scopes = scopes
        .iter()
        .copied()
        .filter(|&scope| role.is_some_and(|r| Role::from(r).allows(Right::Token(scope))))
        .collect();
    Ok(ApiTokenItem {
        id,
        name: row.try_get("name")?,
        prefix: row.try_get("prefix")?,
        scopes,
        owner,
        effective_scopes,
        created_at: row.try_get("created_at")?,
        expires_at: row.try_get("expires_at")?,
        last_used_at: row.try_get("last_used_at")?,
        revoked_at: row.try_get("revoked_at")?,
        created_by: row.try_get("created_by")?,
    })
}

#[utoipa::path(
    get,
    tag = "Tokens",
    summary = "List API tokens",
    description = "Your own tokens. With `owner=all`, the tokens of every user.",
    security(("session" = ["tokens:read"], "csrf" = [])),
    path = "/api/v1/tokens",
    params(TokensQuery),
    responses(
        (status = 200, description = "Tokens, newest first; the secret is never shown again", body = Vec<ApiTokenItem>),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "An API token cannot hold the `tokens:read` scope; `owner=all` needs `users:read`", body = ErrorBody),
    )
)]
async fn list_tokens(
    State(state): State<AppState>,
    auth: Scoped<TokensRead>,
    Query(query): Query<TokensQuery>,
) -> Result<Json<Vec<ApiTokenItem>>, ApiError> {
    let all = query.owner.is_some();
    if all
        && !auth
            .principal()
            .allows(Right::Session(SessionScope::UsersRead))
    {
        return Err(ApiError::Forbidden(
            "Your role does not include the users:read scope, needed to list the tokens of other users.".into(),
        ));
    }
    let filter = match query.state {
        None => "",
        Some(TokenState::Active) => " AND t.revoked_at IS NULL",
        Some(TokenState::Revoked) => " AND t.revoked_at IS NOT NULL",
    };
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "{TOKEN_SELECT} WHERE ($1 = 1 OR t.owner_user_id = $2){filter} \
         ORDER BY t.created_at DESC, t.id DESC"
    )))
    .bind(i64::from(all))
    .bind(&auth.session()?.user_id)
    .fetch_all(&state.db.pool)
    .await?
    .iter()
    .map(item_from_row)
    .collect::<Result<_, _>>()
    .map(Json)
}

#[utoipa::path(
    post,
    tag = "Tokens",
    summary = "Create an API token",
    security(("session" = ["tokens:write"], "csrf" = [])),
    path = "/api/v1/tokens",
    request_body = NewToken,
    responses(
        (status = 201, description = "The token; its secret is shown only in this response", body = CreatedToken),
        (status = 403, description = "`forbidden`: your role does not include a requested scope. `step_up_required`: the password was not entered in the last 15 minutes", body = ErrorBody),
        (status = 422, description = "Invalid name, scopes or expiry", body = ErrorBody),
    )
)]
async fn create_token(
    State(state): State<AppState>,
    auth: Scoped<TokensWrite>,
    Json(input): Json<NewToken>,
) -> Result<(StatusCode, Json<CreatedToken>), ApiError> {
    for &scope in &input.scopes {
        auth.require_also(scope, "issue a token with it")?;
    }
    auth.require_step_up()?;
    let session = auth.session()?;
    let name = input.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > MAX_NAME_CHARS {
        return Err(ApiError::Validation("Enter a name for the token.".into()));
    }
    let mut scopes = input.scopes;
    scopes.sort_by_key(|s| Scope::ALL.iter().position(|a| a == s));
    scopes.dedup();
    if scopes.is_empty() {
        return Err(ApiError::Validation(
            "Choose at least one permission.".into(),
        ));
    }
    let now = now_ms();
    let expires_at = match input.expires_in_days {
        None => None,
        Some(days) if EXPIRY_CHOICES_DAYS.contains(&days) => Some(now + i64::from(days) * DAY_MS),
        Some(_) => {
            return Err(ApiError::Validation(
                "Choose 30 days, 90 days, 1 year or no expiry.".into(),
            ));
        }
    };
    let token = format!(
        "{TOKEN_PREFIX}{}",
        BASE64URL_NOPAD.encode(&Entropy::os().bytes::<32>())
    );
    let id = uuid::Uuid::now_v7().to_string();
    let mut rights = vec![Right::Session(SessionScope::TokensWrite)];
    rights.extend(scopes.iter().copied().map(Right::Token));
    let mut tx = begin_access_change(&state, session, &rights).await?;
    sqlx::query(
        "INSERT INTO api_tokens (id, name, prefix, token_hash, scopes_json, created_by, \
         created_at, expires_at, owner_user_id) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(&id)
    .bind(&name)
    .bind(token.chars().take(SHOWN_PREFIX_CHARS).collect::<String>())
    .bind(hash_secret(token.as_bytes()))
    .bind(serde_json::to_string(&scopes).map_err(|e| ApiError::Internal(e.into()))?)
    .bind(auth.actor())
    .bind(now)
    .bind(expires_at)
    .bind(&session.user_id)
    .execute(&mut *tx)
    .await?;
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "{TOKEN_SELECT} WHERE t.id = $1"
    )))
    .bind(&id)
    .fetch_one(&mut *tx)
    .await?;
    let item = item_from_row(&row)?;
    audit::set_object(Object {
        kind: "token".into(),
        id: Some(id.clone()),
        name: Some(name.into()),
    });
    audit::codes("scopes", &[], &scopes);
    audit::diff(
        &Value::Null,
        &json!({ "expires_at": expires_at }),
        audit::TOKEN,
    );
    audit::commit(tx).await?;
    Ok((StatusCode::CREATED, Json(CreatedToken { token, item })))
}

#[utoipa::path(
    post,
    tag = "Tokens",
    summary = "Revoke an API token",
    security(("session" = ["tokens:write"], "csrf" = [])),
    path = "/api/v1/tokens/{id}/revoke",
    params(("id" = String, Path, description = "Token id")),
    responses(
        (status = 204, description = "The token no longer works; revoking it again changes nothing"),
        (status = 404, description = "Unknown token, or one of another user without `users:write`", body = ErrorBody),
    )
)]
async fn revoke_token(
    State(state): State<AppState>,
    auth: Scoped<TokensWrite>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    // Without `users:write` another user's token does not exist. No password:
    // revoking only takes rights away.
    let any = i64::from(
        auth.principal()
            .allows(Right::Session(SessionScope::UsersWrite)),
    );
    let user_id = &auth.session()?.user_id;
    let revoked = sqlx::query(
        "UPDATE api_tokens SET revoked_at = $1 \
         WHERE id = $2 AND revoked_at IS NULL AND ($3 = 1 OR owner_user_id = $4)",
    )
    .bind(now_ms())
    .bind(&id)
    .bind(any)
    .bind(user_id)
    .execute(&state.db.pool)
    .await?
    .rows_affected();
    if revoked == 0
        && sqlx::query("SELECT 1 FROM api_tokens WHERE id = $1 AND ($2 = 1 OR owner_user_id = $3)")
            .bind(&id)
            .bind(any)
            .bind(user_id)
            .fetch_optional(&state.db.pool)
            .await?
            .is_none()
    {
        return Err(ApiError::NotFound("token not found".into()));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_tokens, create_token))
        .routes(routes!(revoke_token))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::access::Role;

    #[test]
    fn metrics_scope_round_trips() {
        let scope: Scope = serde_json::from_str("\"metrics:read\"").unwrap();
        assert_eq!(scope, Scope::MetricsRead);
        assert_eq!(scope.as_str(), "metrics:read");
        assert_eq!(serde_json::to_string(&scope).unwrap(), "\"metrics:read\"");
        assert_eq!(Scope::ALL.len(), 20);
        let names: Vec<&str> = Scope::ALL.iter().map(|s| s.as_str()).collect();
        let at = names.iter().position(|n| *n == "metrics:read").unwrap();
        assert_eq!(names[at - 1], "jobs:run");
        assert_eq!(names[at + 1], "snapshots:read");
        let alerts = names.iter().position(|n| *n == "alerts:write").unwrap();
        assert_eq!(names[alerts - 1], "hosts:write");
        assert_eq!(names[alerts + 1], "agents:update");
        for scope in Scope::ALL {
            let parsed: Scope = serde_json::from_str(&format!("\"{}\"", scope.as_str())).unwrap();
            assert_eq!(parsed, scope);
        }
    }

    #[test]
    fn restore_scopes_are_independent() {
        for (scope, name) in [
            (Scope::RestoreGuest, "restore:guest"),
            (Scope::RestoreGuestInPlace, "restore:guest-in-place"),
            (Scope::RestoreDb, "restore:db"),
            (Scope::RestoreDbInPlace, "restore:db-in-place"),
        ] {
            assert_eq!(scope.as_str(), name);
            assert_eq!(
                serde_json::from_str::<Scope>(&format!("\"{name}\"")).unwrap(),
                scope
            );
            assert!(!<RestoreWrite as ScopeName>::RIGHTS.contains(&Right::Token(scope)));
        }
        assert_eq!(
            <RestoreWrite as ScopeName>::RIGHTS,
            &[
                Right::Token(Scope::RestoreHost),
                Right::Token(Scope::RestoreInPlace)
            ]
        );
    }

    fn session(role: Role, authenticated_at: Option<i64>) -> Scoped<RestoreWrite> {
        let user = AuthUser {
            id_hash: Vec::new(),
            user_id: "u".into(),
            username: "admin".into(),
            csrf_token: String::new(),
            role,
            authenticated_at,
        };
        Scoped(Principal::Session(user), PhantomData)
    }

    fn token(scopes: &[Scope]) -> Scoped<RestoreWrite> {
        let principal = Principal::Token {
            id: "t".into(),
            name: "ci".into(),
            scopes: scopes.to_vec(),
            owner_id: "u".into(),
            owner_name: "owner".into(),
            owner_role: UserRole::Admin,
        };
        Scoped(principal, PhantomData)
    }

    fn refusal(result: Result<(), ApiError>) -> String {
        match result {
            Err(ApiError::Forbidden(text)) => text,
            other => panic!("expected a scope refusal, got {other:?}"),
        }
    }

    const STALE: Option<i64> = Some(0);

    #[test]
    fn second_scope_is_checked_for_a_session() {
        let demo = session(Role::Demo, Some(now_ms()));
        assert_eq!(
            refusal(demo.require_also(Scope::RestoreInPlace, "restore in place")),
            "Your role does not include the restore:in-place scope, needed to restore in place."
        );
        let admin = session(Role::Admin, STALE);
        assert!(
            admin
                .require_also(Scope::RestoreInPlace, "restore in place")
                .is_ok()
        );
        assert_eq!(
            refusal(token(&[]).require_also(Scope::RestoreInPlace, "restore in place")),
            "The token needs the restore:in-place scope to restore in place."
        );
    }

    #[test]
    fn a_token_is_refused_for_the_role_of_its_owner() {
        let Scoped(mut principal, marker) = token(&[Scope::RestoreInPlace]);
        if let Principal::Token { owner_role, .. } = &mut principal {
            *owner_role = UserRole::Operator;
        }
        let operator: Scoped<RestoreWrite> = Scoped(principal, marker);
        assert_eq!(
            refusal(operator.require_also(Scope::RestoreInPlace, "restore in place")),
            "The role of the token's owner does not include the restore:in-place scope, needed to restore in place."
        );
        assert_eq!(
            refusal(operator.require_also(Scope::RestoreHost, "restore")),
            "The token needs the restore:host scope to restore."
        );
    }

    #[test]
    fn the_scope_comes_before_the_password() {
        let check = |auth: Scoped<RestoreWrite>| {
            auth.require_also_or_step_up(Scope::RestoreInPlace, "restore in place")
        };
        assert_eq!(
            refusal(check(session(Role::Demo, STALE))),
            "Your role does not include the restore:in-place scope, needed to restore in place."
        );
        assert!(matches!(
            check(session(Role::Admin, STALE)),
            Err(ApiError::StepUpRequired)
        ));
        assert!(check(session(Role::Admin, Some(now_ms()))).is_ok());
        assert_eq!(
            refusal(check(token(&[]))),
            "The token needs the restore:in-place scope to restore in place."
        );
        assert!(check(token(&[Scope::RestoreInPlace])).is_ok());
    }
}
