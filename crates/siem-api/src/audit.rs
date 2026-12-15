//! Reading the audit log. There are no roles yet, so every user can see what every
//! other user did.

use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::app::AppState;
use crate::auth::CurrentUser;
use crate::error::ApiError;
use crate::perm::Permission;
use crate::store::AuditFilter;

const DEFAULT_LIMIT: u32 = 100;
const MAX_LIMIT: u32 = 500;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditParams {
    user: Option<String>,
    action: Option<String>,
    limit: Option<u32>,
    /// `next_before` from the previous page.
    before: Option<i64>,
}

#[derive(Serialize)]
pub struct AuditPage {
    entries: Vec<Entry>,
    /// Present if there are older entries.
    next_before: Option<i64>,
}

#[derive(Serialize)]
struct Entry {
    id: i64,
    at: DateTime<Utc>,
    username: String,
    ip: String,
    action: String,
    outcome: String,
    detail: Value,
}

pub async fn list(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
    params: Result<Query<AuditParams>, QueryRejection>,
) -> Result<Json<AuditPage>, ApiError> {
    user.require(Permission::ViewAudit)?;
    let Query(params) = params.map_err(|e| ApiError::BadRequest(e.body_text()))?;
    let limit = params.limit.unwrap_or(DEFAULT_LIMIT);
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(ApiError::BadRequest("'limit' must be between 1 and 500".to_owned()));
    }
    // Once per view, not per page: scrolling back would bury the log in itself.
    if params.before.is_none() {
        let detail = json!({ "user": params.user, "action": params.action });
        state.store.audit(&user.username, &user.ip.to_string(), "audit.view", "success", detail).await?;
    }
    // One more than asked for shows whether there is another page.
    let mut entries = state
        .store
        .audit_entries(AuditFilter {
            limit: limit + 1,
            before: params.before,
            username: params.user,
            action: params.action,
        })
        .await?;
    let has_more = entries.len() > limit as usize;
    entries.truncate(limit as usize);
    let next_before = entries.last().filter(|_| has_more).map(|e| e.id);
    let entries = entries.into_iter().map(|e| Entry {
        id: e.id,
        at: e.at,
        username: e.username,
        ip: e.ip,
        action: e.action,
        outcome: e.outcome,
        detail: serde_json::from_str(&e.detail).unwrap_or_default(),
    });
    Ok(Json(AuditPage { entries: entries.collect(), next_before }))
}
