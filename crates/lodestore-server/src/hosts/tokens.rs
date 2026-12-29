use axum::Json;
use axum::extract::{Path, State};
use data_encoding::BASE64URL_NOPAD;
use lodestore_format::crypto::Entropy;
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::Row;
use sqlx::any::AnyRow;
use utoipa::ToSchema;

use crate::auth::access::{Right, Role, SessionScope, UserRole};
use crate::auth::tokens::{HostsEnroll, Scoped};
use crate::auth::{AuthUser, begin_access_change};
use crate::db::{Db, now_ms};
use crate::error::{ApiError, ErrorBody};
use crate::hosts::HostStatus;
use crate::hosts::labels::Label;
use crate::state::AppState;

pub const TOKEN_PREFIX: &str = "lode1.";

#[derive(Debug)]
pub struct IssuedToken {
    pub id: String,
    pub token: String,
    pub expires_at: i64,
}

#[derive(Debug)]
pub struct Consumed {
    pub repository_id: String,
    pub labels_json: String,
    /// The user who created the token.
    pub created_by_id: Option<String>,
    pub created_by: Option<String>,
}

pub fn hash_secret(secret: &[u8]) -> Vec<u8> {
    Sha256::digest(secret).to_vec()
}

pub fn decode_secret(encoded: &str) -> Option<[u8; 32]> {
    BASE64URL_NOPAD
        .decode(encoded.as_bytes())
        .ok()?
        .try_into()
        .ok()
}

/// A join token owned by the user of `session`, which must still be alive.
pub async fn issue(
    state: &AppState,
    session: &AuthUser,
    repository_id: &str,
    labels: &[Label],
) -> Result<IssuedToken, ApiError> {
    let secret = Entropy::os().bytes::<32>();
    let now = now_ms();
    let expires_at = now + state.config.join_token_ttl_secs * 1000;
    let id = uuid::Uuid::now_v7().to_string();
    let rights = [Right::Session(SessionScope::HostsEnroll)];
    let mut tx = begin_access_change(state, session, &rights).await?;
    sqlx::query(
        "INSERT INTO join_tokens (id, token_hash, repository_id, labels_json, created_at, expires_at, \
         owner_user_id) VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&id)
    .bind(hash_secret(&secret))
    .bind(repository_id)
    .bind(serde_json::to_string(labels).map_err(|e| ApiError::Internal(e.into()))?)
    .bind(now)
    .bind(expires_at)
    .bind(&session.user_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let payload = json!({
        "s": BASE64URL_NOPAD.encode(&secret),
        "u": state.config.public_url,
        "g": state.config.grpc.public_address,
        "f": state.pki.trust_pin(),
    });
    Ok(IssuedToken {
        id,
        token: format!(
            "{TOKEN_PREFIX}{}",
            BASE64URL_NOPAD.encode(payload.to_string().as_bytes())
        ),
        expires_at,
    })
}

/// Whether the user in `owner`, read with `disabled_at IS NULL`, may connect hosts.
fn may_enroll(owner: Option<AnyRow>) -> Result<bool, sqlx::Error> {
    let Some(owner) = owner else {
        return Ok(false);
    };
    let right = Right::Session(SessionScope::HostsEnroll);
    Ok(UserRole::parse(&owner.try_get::<String, _>("role")?)
        .is_some_and(|role| Role::from(role).allows(right)))
}

/// The repository of a join token that is unused, unexpired and owned by a user who may
/// still connect hosts.
pub async fn peek(db: &Db, token_hash: &[u8]) -> Result<Option<String>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT t.repository_id, u.role FROM join_tokens t \
         JOIN admin_users u ON u.id = t.owner_user_id AND u.disabled_at IS NULL \
         WHERE t.token_hash = $1 AND t.used_at IS NULL AND t.expires_at > $2",
    )
    .bind(token_hash.to_vec())
    .bind(now_ms())
    .fetch_optional(&db.pool)
    .await?;
    let repository_id = row
        .as_ref()
        .map(|r| r.try_get("repository_id"))
        .transpose()?;
    Ok(may_enroll(row)?.then_some(repository_id).flatten())
}

/// Uses the token up. `None` leaves a write behind, so the caller must roll back.
pub async fn consume(
    conn: &mut sqlx::AnyConnection,
    token_hash: &[u8],
    agent_id: &str,
) -> Result<Option<Consumed>, sqlx::Error> {
    let row = sqlx::query(
        "UPDATE join_tokens SET used_at = $1, used_by_agent_id = $2 \
         WHERE token_hash = $3 AND used_at IS NULL AND expires_at > $1 \
         RETURNING repository_id, labels_json, owner_user_id",
    )
    .bind(now_ms())
    .bind(agent_id)
    .bind(token_hash.to_vec())
    .fetch_optional(&mut *conn)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let created_by_id: Option<String> = row.try_get("owner_user_id")?;
    let owner =
        sqlx::query("SELECT role, username FROM admin_users WHERE id = $1 AND disabled_at IS NULL")
            .bind(&created_by_id)
            .fetch_optional(conn)
            .await?;
    let created_by = owner
        .as_ref()
        .map(|owner| owner.try_get("username"))
        .transpose()?;
    if !may_enroll(owner)? {
        return Ok(None);
    }
    Ok(Some(Consumed {
        repository_id: row.try_get("repository_id")?,
        labels_json: row.try_get("labels_json")?,
        created_by_id,
        created_by,
    }))
}

#[derive(Serialize, ToSchema, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TokenStatus {
    Pending,
    Used,
    Expired,
}

#[derive(Serialize, ToSchema)]
pub struct TokenHost {
    pub id: String,
    pub hostname: String,
    pub version: String,
    pub status: HostStatus,
}

#[derive(Serialize, ToSchema)]
pub struct JoinTokenStatus {
    pub status: TokenStatus,
    pub expires_at: i64,
    pub server_time: i64,
    pub host: Option<TokenHost>,
}

#[utoipa::path(
    get,
    tag = "Hosts",
    summary = "Get join token status",
    security(("session" = ["hosts:enroll"])),
    path = "/api/v1/join-tokens/{id}",
    params(("id" = String, Path, description = "Join token id")),
    responses(
        (status = 200, description = "Token status and the host that used it", body = JoinTokenStatus),
        (status = 404, description = "Unknown token", body = ErrorBody),
    )
)]
pub async fn get_token(
    State(state): State<AppState>,
    _auth: Scoped<HostsEnroll>,
    Path(id): Path<String>,
) -> Result<Json<JoinTokenStatus>, ApiError> {
    let row = sqlx::query(
        "SELECT t.expires_at, t.used_at, a.id AS agent_id, a.hostname, a.version, a.status \
         FROM join_tokens t LEFT JOIN agents a ON a.id = t.used_by_agent_id WHERE t.id = $1",
    )
    .bind(&id)
    .fetch_optional(&state.db.pool)
    .await?
    .ok_or_else(|| ApiError::NotFound("join token not found".into()))?;
    let now = now_ms();
    let expires_at: i64 = row.try_get("expires_at")?;
    let used_at: Option<i64> = row.try_get("used_at")?;
    let status = if used_at.is_some() {
        TokenStatus::Used
    } else if expires_at <= now {
        TokenStatus::Expired
    } else {
        TokenStatus::Pending
    };
    let host = match row.try_get::<Option<String>, _>("agent_id")? {
        Some(agent_id) => Some(TokenHost {
            status: if row.try_get::<String, _>("status")? == "revoked" {
                HostStatus::Revoked
            } else if state.registry.is_online(&agent_id) {
                HostStatus::Online
            } else {
                HostStatus::Offline
            },
            hostname: row.try_get("hostname")?,
            version: row.try_get("version")?,
            id: agent_id,
        }),
        None => None,
    };
    Ok(Json(JoinTokenStatus {
        status,
        expires_at,
        server_time: now,
        host,
    }))
}
