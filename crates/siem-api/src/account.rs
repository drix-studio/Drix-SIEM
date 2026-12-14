//! What users can change about their own account.

use std::sync::Arc;
use std::time::Instant;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::app::AppState;
use crate::auth::{CurrentUser, Verdict, hash_password};
use crate::error::ApiError;

#[derive(Deserialize)]
pub struct PasswordChange {
    current: String,
    new: String,
}

/// Asks for the current password although the user is logged in: someone at an
/// unlocked computer, or with a stolen cookie, must not be able to take over the
/// account. For the same reason, attempts count towards the login limit.
pub async fn change_password(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
    Json(change): Json<PasswordChange>,
) -> Result<StatusCode, ApiError> {
    let audit = async |outcome| {
        state.store.audit(&user.username, &user.ip.to_string(), "password.change", outcome, json!({})).await
    };
    // Checked first, so that a new password that is too short does not use up an attempt.
    // Hashing is slow, so it runs outside the async worker threads.
    let new = change.new;
    let hash = tokio::task::spawn_blocking(move || hash_password(&new))
        .await
        .map_err(anyhow::Error::from)?
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;

    match state.throttle.attempt(user.ip, &user.username, Instant::now()) {
        Verdict::Allowed => {}
        Verdict::LimitReached => {
            audit("throttled").await?;
            return Err(ApiError::Throttled);
        }
        Verdict::Blocked => return Err(ApiError::Throttled),
    }
    let stored = state.store.find_user(&user.username).await?.map(|u| u.password_hash);
    if !state.hasher.verify(change.current, stored).await? {
        audit("failure").await?;
        return Err(ApiError::BadRequest("the current password is wrong".to_owned()));
    }
    state.throttle.succeeded(user.ip, &user.username);
    audit("success").await?;
    state.store.set_password(&user.username, &hash, Some(user.session)).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
pub struct SessionInfo {
    created_at: DateTime<Utc>,
    last_seen: DateTime<Utc>,
    current: bool,
}

pub async fn sessions(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
) -> Result<Json<Vec<SessionInfo>>, ApiError> {
    let sessions = state.store.sessions(&user.username, user.session, Utc::now()).await?;
    let info = sessions.into_iter().map(|s| SessionInfo {
        created_at: s.created_at,
        last_seen: s.last_seen,
        current: s.current,
    });
    Ok(Json(info.collect()))
}

pub async fn end_other_sessions(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
) -> Result<Json<Value>, ApiError> {
    let ip = user.ip.to_string();
    state.store.audit(&user.username, &ip, "sessions.end_others", "success", json!({})).await?;
    let ended = state.store.end_other_sessions(&user.username, user.session).await?;
    Ok(Json(json!({ "ended": ended })))
}
