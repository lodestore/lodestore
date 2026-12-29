use axum::Json;
use axum::http::header::RETRY_AFTER;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use utoipa::ToSchema;

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("authentication required")]
    Unauthorized,
    /// The caller lacks a right; the text names it.
    #[error("{0}")]
    Forbidden(String),
    #[error("Enter your password again to continue.")]
    StepUpRequired,
    #[error("CSRF check failed")]
    Csrf,
    #[error("setup required")]
    SetupRequired,
    #[error("Not available in the demo.")]
    DemoMode,
    #[error("{0}")]
    NotFound(String),
    /// A not-found refused with its own error code.
    #[error("{1}")]
    NotFoundCode(&'static str, String),
    #[error("{0}")]
    Validation(String),
    /// A request refused with its own error code.
    #[error("{1}")]
    BadRequest(&'static str, String),
    /// An unprocessable request refused with its own error code.
    #[error("{1}")]
    Unprocessable(&'static str, String),
    #[error("{0}")]
    Conflict(String),
    /// A conflict refused with its own error code.
    #[error("{1}")]
    ConflictCode(&'static str, String),
    #[error("{0}")]
    PolicyConflict(String),
    #[error("too many requests")]
    RateLimited,
    #[error("{message}")]
    TooManyRuns { message: String, retry_after_s: u64 },
    #[error("{0}")]
    Backend(String),
    #[error("{0}")]
    Unavailable(String),
    /// The intent could not be written to the audit log, so the action did not start.
    #[error("{}", audit_unavailable(*.disk_full))]
    AuditUnavailable {
        action: &'static str,
        disk_full: bool,
    },
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

fn audit_unavailable(disk_full: bool) -> &'static str {
    // A full disk stops scheduled backups too, so only the other text speaks of them.
    if disk_full {
        "The server could not write this action to the audit log: the database disk is full. \
         Free up space, then try again."
    } else {
        "The server could not write this action to the audit log. Check the server log, then \
         try again. Scheduled backups continue."
    }
}

/// In the extensions of an error response: its code, for the audit log.
#[derive(Clone, Copy)]
pub struct ErrorCode(pub &'static str);

#[derive(Serialize, ToSchema)]
pub struct ErrorBody {
    pub code: String,
    pub message: String,
    /// The action that did not start; only with `audit_unavailable`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
}

impl ApiError {
    fn parts(&self) -> (StatusCode, &'static str) {
        match self {
            ApiError::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
            ApiError::Forbidden(_) => (StatusCode::FORBIDDEN, "forbidden"),
            ApiError::StepUpRequired => (StatusCode::FORBIDDEN, "step_up_required"),
            ApiError::Csrf => (StatusCode::FORBIDDEN, "csrf"),
            ApiError::SetupRequired => (StatusCode::CONFLICT, "setup_required"),
            ApiError::DemoMode => (StatusCode::FORBIDDEN, "demo_mode"),
            ApiError::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
            ApiError::NotFoundCode(code, _) => (StatusCode::NOT_FOUND, code),
            ApiError::Validation(_) => (StatusCode::UNPROCESSABLE_ENTITY, "validation"),
            ApiError::BadRequest(code, _) => (StatusCode::BAD_REQUEST, code),
            ApiError::Unprocessable(code, _) => (StatusCode::UNPROCESSABLE_ENTITY, code),
            ApiError::Conflict(_) => (StatusCode::CONFLICT, "conflict"),
            ApiError::ConflictCode(code, _) => (StatusCode::CONFLICT, code),
            ApiError::PolicyConflict(_) => (StatusCode::CONFLICT, "policy_conflict"),
            ApiError::RateLimited => (StatusCode::TOO_MANY_REQUESTS, "rate_limited"),
            ApiError::TooManyRuns { .. } => (StatusCode::TOO_MANY_REQUESTS, "rate_limited"),
            ApiError::Backend(_) => (StatusCode::BAD_GATEWAY, "backend"),
            ApiError::Unavailable(_) => (StatusCode::SERVICE_UNAVAILABLE, "repository_unavailable"),
            ApiError::AuditUnavailable { .. } => {
                (StatusCode::SERVICE_UNAVAILABLE, "audit_unavailable")
            }
            ApiError::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
        }
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        ApiError::Internal(e.into())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code) = self.parts();
        let retry_after = match &self {
            ApiError::TooManyRuns { retry_after_s, .. } => Some(*retry_after_s),
            _ => None,
        };
        let message = match &self {
            ApiError::Internal(e) => {
                tracing::error!(error = %e, "internal error");
                "internal error".to_string()
            }
            other => other.to_string(),
        };
        let action = match &self {
            ApiError::AuditUnavailable { action, .. } => Some(action.to_string()),
            _ => None,
        };
        let mut response = (
            status,
            Json(ErrorBody {
                code: code.to_string(),
                message,
                action,
            }),
        )
            .into_response();
        response.extensions_mut().insert(ErrorCode(code));
        if let Some(secs) = retry_after {
            response
                .headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from(secs));
        }
        response
    }
}
