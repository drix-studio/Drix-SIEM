use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

/// Everything a handler can fail with.
///
/// Clients get a short, safe text. Internal details go to the server log only;
/// database errors can reveal queries, paths and versions.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("{0}")]
    BadRequest(String),
    #[error("not logged in")]
    Unauthorized,
    #[error("wrong username or password")]
    BadCredentials,
    #[error("request refused")]
    Forbidden,
    #[error("not found")]
    NotFound,
    #[error("too many login attempts, try again in a few minutes")]
    Throttled,
    #[error("the event database is unavailable or the search took too long")]
    ClickHouse(#[from] siem_clickhouse::Error),
    #[error("internal error")]
    Internal(#[from] anyhow::Error),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = match &self {
            ApiError::BadRequest(_) => StatusCode::BAD_REQUEST,
            ApiError::Unauthorized | ApiError::BadCredentials => StatusCode::UNAUTHORIZED,
            ApiError::Forbidden => StatusCode::FORBIDDEN,
            ApiError::NotFound => StatusCode::NOT_FOUND,
            ApiError::Throttled => StatusCode::TOO_MANY_REQUESTS,
            ApiError::ClickHouse(error) => {
                tracing::error!(%error, "ClickHouse query failed");
                StatusCode::BAD_GATEWAY
            }
            ApiError::Internal(error) => {
                tracing::error!(error = format!("{error:#}"), "request failed");
                StatusCode::INTERNAL_SERVER_ERROR
            }
        };
        (status, Json(json!({ "error": self.to_string() }))).into_response()
    }
}
