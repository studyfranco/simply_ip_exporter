//! Application errors.

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::json;
use thiserror::Error;

/// Global application error type. Every handler returns `Result<_, AppError>`; the
/// [`IntoResponse`] implementation is the single place that decides status codes and what detail
/// reaches the client.
#[derive(Error, Debug)]
pub enum AppError {
    /// Database error.
    #[error("Database error: {0}")]
    DbError(#[from] sea_orm::DbErr),

    /// Invalid input (malformed payload, failed validation, missing required parameters).
    #[error("Invalid input: {0}")]
    InvalidInput(String),

    /// Missing or invalid credentials.
    #[error("Unauthorized: {0}")]
    Unauthorized(String),

    /// Authenticated, but lacking the required permission.
    #[error("Forbidden: {0}")]
    Forbidden(String),

    /// Resource not found.
    #[error("Not Found")]
    NotFound,

    /// The request conflicts with current state.
    #[error("Conflict: {0}")]
    Conflict(String),

    /// A conflict the caller is expected to *resolve*, carrying the structured detail needed to do
    /// so — e.g. deleting an API key that still owns endpoints: the inventory of what it owns, so
    /// the caller can decide whether to reassign or delete them without a second round-trip to
    /// discover what's blocking the delete. `details` is merged into the response body alongside
    /// `error`, so a client that only reads `error` behaves exactly as it does for [`Self::Conflict`].
    #[error("Conflict: {message}")]
    ConflictWithDetails {
        /// Human-readable summary, in the same `error` field every other variant uses.
        message: String,
        /// Machine-readable detail, merged into the response body at the top level.
        details: serde_json::Value,
    },

    /// The caller exceeded the anti-DoS rate limit.
    #[error("Too Many Requests: {0}")]
    TooManyRequests(String),

    /// A request body an extractor refused before any handler ran, carrying the extractor's own
    /// status verbatim (see [`crate::extract::StrictJson`]).
    ///
    /// Exists so a malformed-body rejection can be normalized into this service's `{"error": ...}`
    /// envelope without flattening an *unrelated* rejection into it too — the body-size limit
    /// surfaces as the same underlying `JsonRejection` type, and collapsing it here would turn a
    /// `413 Payload Too Large` into an indistinguishable `400`. The status is passed through
    /// verbatim; only the response body's shape is normalized.
    #[error("Request rejected: {1}")]
    BodyRejected(StatusCode, String),

    /// Internal server error.
    #[error("Internal Server Error")]
    Internal,

    /// `GET /api/vault-groups` (or a grant that needs a fresh group lookup) was called without
    /// `VAULT_BASE_URL`/`VAULT_API_KEY`/`VAULT_SIGNING_SECRET` configured — there is no Vault to
    /// ask. Distinct from [`Self::Internal`]: this is an operator configuration state, not a bug.
    #[error("simply_ip_vault is not configured")]
    VaultNotConfigured,

    /// A live call to Vault (listing groups) failed — network error, timeout, or a non-2xx
    /// response. `502 Bad Gateway`: this service is a client of Vault for this request, and the
    /// upstream it depends on did not answer usably.
    #[error("simply_ip_vault is unreachable")]
    VaultUnreachable,
}

fn is_transient_lock_error(err: &sea_orm::DbErr) -> bool {
    use sea_orm::{
        DbErr, RuntimeErr, SqlxError, SqlxMySqlError, SqlxPostgresError, SqlxSqliteError,
    };

    if matches!(err, DbErr::ConnectionAcquire(_)) {
        return true;
    }
    let (DbErr::Conn(runtime) | DbErr::Exec(runtime) | DbErr::Query(runtime)) = err else {
        return false;
    };
    let RuntimeErr::SqlxError(err) = runtime else {
        return false;
    };
    match err.as_ref() {
        SqlxError::PoolTimedOut | SqlxError::PoolClosed => true,
        SqlxError::Database(database) => {
            if let Some(mysql) = database.try_downcast_ref::<SqlxMySqlError>() {
                return is_mysql_contention(mysql.number());
            }
            if let Some(postgres) = database.try_downcast_ref::<SqlxPostgresError>() {
                return matches!(postgres.code(), "55P03" | "40001" | "40P01");
            }
            database.try_downcast_ref::<SqlxSqliteError>().is_some()
                && database.code().is_some_and(|code| {
                    code.parse::<u32>().is_ok_and(|n| matches!(n & 0xff, 5 | 6))
                })
        }
        _ => false,
    }
}

fn is_mysql_contention(number: u16) -> bool {
    matches!(number, 1205 | 1213 | 3572)
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        // Handled ahead of the flat match: it's the one variant whose body is not just
        // `{"error": ...}` — the structured detail is merged in at the top level rather than
        // nested, so `error` reads identically to every other variant for a client that ignores
        // the rest.
        if let AppError::ConflictWithDetails { message, details } = self {
            let mut body = json!({ "error": message });
            if let (Some(object), Some(extra)) = (body.as_object_mut(), details.as_object()) {
                for (key, value) in extra {
                    if key != "error" {
                        object.insert(key.clone(), value.clone());
                    }
                }
            }
            return (StatusCode::CONFLICT, Json(body)).into_response();
        }

        let (status, error_message) = match self {
            AppError::DbError(err) => {
                if is_transient_lock_error(&err) {
                    tracing::warn!("Transient database contention: {}", err);
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Database is temporarily busy; retry shortly".to_owned(),
                    )
                } else {
                    tracing::error!("Database error: {}", err);
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Internal database error".to_owned(),
                    )
                }
            }
            AppError::InvalidInput(msg) => (StatusCode::BAD_REQUEST, msg),
            AppError::Unauthorized(msg) => (StatusCode::UNAUTHORIZED, msg),
            AppError::Forbidden(msg) => (StatusCode::FORBIDDEN, msg),
            AppError::NotFound => (StatusCode::NOT_FOUND, "Resource not found".to_owned()),
            AppError::Conflict(msg) => (StatusCode::CONFLICT, msg),
            // Returned above; repeated here only because the match must stay exhaustive.
            AppError::ConflictWithDetails { message, .. } => (StatusCode::CONFLICT, message),
            AppError::TooManyRequests(msg) => (StatusCode::TOO_MANY_REQUESTS, msg),
            AppError::BodyRejected(status, msg) => (status, msg),
            AppError::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "An internal server error occurred".to_owned(),
            ),
            AppError::VaultNotConfigured => (
                StatusCode::SERVICE_UNAVAILABLE,
                "simply_ip_vault sync is not configured on this instance".to_owned(),
            ),
            AppError::VaultUnreachable => (
                StatusCode::BAD_GATEWAY,
                "Could not reach simply_ip_vault".to_owned(),
            ),
        };

        (status, Json(json!({ "error": error_message }))).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::{AppError, is_mysql_contention};
    use axum::{body::to_bytes, http::StatusCode, response::IntoResponse};
    use sea_orm::{ConnAcquireErr, DbErr, RuntimeErr, SqlxError};
    use serde_json::{Value, json};
    use std::sync::Arc;

    #[test]
    fn only_typed_contention_errors_return_service_unavailable() {
        for err in [
            DbErr::ConnectionAcquire(ConnAcquireErr::Timeout),
            DbErr::Query(RuntimeErr::SqlxError(Arc::new(SqlxError::PoolTimedOut))),
            DbErr::Exec(RuntimeErr::SqlxError(Arc::new(SqlxError::PoolClosed))),
        ] {
            assert_eq!(
                AppError::DbError(err).into_response().status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
        }
        let unrelated = DbErr::Custom("database is locked".to_owned());
        assert_eq!(
            AppError::DbError(unrelated).into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn mysql_uses_native_contention_numbers() {
        for code in [1205, 1213, 3572] {
            assert!(is_mysql_contention(code));
        }
        for code in [5, 261, 1062, 1452] {
            assert!(!is_mysql_contention(code));
        }
    }

    #[tokio::test]
    async fn conflict_with_details_preserves_error_field() {
        let response = AppError::ConflictWithDetails {
            message: "Key still owns endpoints".to_owned(),
            details: json!({
                "error": "shadowed",
                "endpoints": ["ep-1"],
            }),
        }
        .into_response();

        assert_eq!(response.status(), StatusCode::CONFLICT);
        let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"], "Key still owns endpoints");
        assert_eq!(body["endpoints"], json!(["ep-1"]));
    }
}
