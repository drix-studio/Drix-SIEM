//! Alerts: listed from ClickHouse, where siem-detect writes them, and handled here.
//! Who changed what is kept in SQLite (`alert_activity`) and in the audit log.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::json;
use uuid::Uuid;

use crate::app::AppState;
use crate::auth::CurrentUser;
use crate::error::ApiError;
use crate::perm::Permission;
use crate::store::AlertActivity;

/// The four states of an alert, in the order work goes.
pub const STATUSES: &[&str] = &["new", "investigating", "resolved", "false_positive"];
const MAX_NOTE: usize = 4000;
/// Alerts older than this are not listed (they stay in ClickHouse for a year).
const LIST_DAYS: u32 = 90;
const MAX_LIST: u32 = 1000;

#[derive(Debug, Deserialize, Serialize)]
struct AlertRow {
    alert_id: Uuid,
    rule_id: String,
    rule_name: String,
    severity: String,
    summary: String,
    description: String,
    entity: BTreeMap<String, String>,
    #[serde(rename(deserialize = "first_seen_ms"), serialize_with = "rfc3339")]
    first_seen: i64,
    #[serde(rename(deserialize = "last_seen_ms"), serialize_with = "rfc3339")]
    last_seen: i64,
    hits: u64,
    event_ids: Vec<Uuid>,
    mitre: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct AlertView {
    #[serde(flatten)]
    alert: AlertRow,
    status: String,
    /// Who set the status, and when. Absent while it is "new".
    status_by: Option<String>,
    #[serde(serialize_with = "rfc3339_opt")]
    status_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize)]
pub struct AlertList {
    alerts: Vec<AlertView>,
    /// Alerts per status, over everything listed (not only this filter).
    counts: BTreeMap<&'static str, usize>,
}

#[derive(Debug, Serialize)]
pub struct AlertDetail {
    alert: AlertView,
    activity: Vec<ActivityView>,
}

#[derive(Debug, Serialize)]
struct ActivityView {
    #[serde(serialize_with = "rfc3339_value")]
    at: DateTime<Utc>,
    username: String,
    status: Option<String>,
    note: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListParams {
    /// `open` (new and investigating, the default), `closed`, `all`, or one status.
    status: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    status: Option<String>,
    #[serde(default)]
    note: String,
}

const SELECT: &str = "SELECT alert_id, rule_id, rule_name, severity, summary, description, entity, \
    toUnixTimestamp64Milli(first_seen) AS first_seen_ms, toUnixTimestamp64Milli(last_seen) AS last_seen_ms, \
    hits, event_ids, mitre FROM siem.alerts FINAL";

pub async fn list(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
    params: Result<Query<ListParams>, QueryRejection>,
) -> Result<Json<AlertList>, ApiError> {
    user.require(Permission::ViewAlerts)?;
    let Query(params) = params.map_err(|e| ApiError::BadRequest(e.body_text()))?;
    let wanted = params.status.as_deref().unwrap_or("open");
    let matches = |status: &str| match wanted {
        "open" => matches!(status, "new" | "investigating"),
        "closed" => matches!(status, "resolved" | "false_positive"),
        "all" => true,
        one => one == status,
    };
    if !["open", "closed", "all"].contains(&wanted) && !STATUSES.contains(&wanted) {
        return Err(ApiError::BadRequest("unknown status".to_owned()));
    }
    let detail = json!({ "status": wanted });
    state.store.audit(&user.username, &user.ip.to_string(), "alerts.view", "success", detail).await?;

    let sql = format!(
        "{SELECT} WHERE first_seen > now() - INTERVAL {LIST_DAYS} DAY ORDER BY last_seen DESC LIMIT {MAX_LIST}"
    );
    let (rows, statuses) =
        tokio::try_join!(async { Ok(state.clickhouse.select::<AlertRow>(&sql, &[]).await?) }, async {
            state.store.alert_statuses().await.map_err(ApiError::from)
        })?;
    let views: Vec<AlertView> = rows.into_iter().map(|row| view(row, &statuses)).collect();
    let mut counts: BTreeMap<&'static str, usize> = STATUSES.iter().map(|s| (*s, 0)).collect();
    for view in &views {
        if let Some(count) = STATUSES.iter().find(|s| **s == view.status).and_then(|s| counts.get_mut(s)) {
            *count += 1;
        }
    }
    let alerts = views.into_iter().filter(|v| matches(&v.status)).collect();
    Ok(Json(AlertList { alerts, counts }))
}

pub async fn detail(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
    Path(id): Path<Uuid>,
) -> Result<Json<AlertDetail>, ApiError> {
    user.require(Permission::ViewAlerts)?;
    let detail = json!({ "alert": id });

    state.store.audit(&user.username, &user.ip.to_string(), "alert.view", "success", detail).await?;
    Ok(Json(load(&state, id).await?))
}

/// Changes the status, adds a note, or both.
pub async fn change(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
    Path(id): Path<Uuid>,
    Json(change): Json<Change>,
) -> Result<Json<AlertDetail>, ApiError> {
    user.require(Permission::HandleAlerts)?;
    let note = change.note.trim();
    if let Some(status) = &change.status
        && !STATUSES.contains(&status.as_str())
    {
        return Err(ApiError::BadRequest("unknown status".to_owned()));
    }
    if note.chars().count() > MAX_NOTE {
        return Err(ApiError::BadRequest(format!("a note can have at most {MAX_NOTE} characters")));
    }
    if change.status.is_none() && note.is_empty() {
        return Err(ApiError::BadRequest("give a status or a note".to_owned()));
    }
    // The alert must exist: notes on made-up ids would only clutter the database.
    load(&state, id).await?;
    let detail = json!({ "alert": id, "status": change.status, "note": !note.is_empty() });
    state.store.audit(&user.username, &user.ip.to_string(), "alert.update", "success", detail).await?;
    state.store.add_alert_activity(&id.to_string(), &user.username, change.status.as_deref(), note).await?;
    Ok(Json(load(&state, id).await?))
}

async fn load(state: &AppState, id: Uuid) -> Result<AlertDetail, ApiError> {
    let sql = format!("{SELECT} WHERE alert_id = {{id:UUID}} LIMIT 1");
    let row = state.clickhouse.select::<AlertRow>(&sql, &[("id", id.to_string())]).await?.into_iter().next();
    let row = row.ok_or(ApiError::NotFound)?;
    let key = id.to_string();
    let activity = state.store.alert_activity(&key).await?;
    let latest = activity.iter().rev().find(|a| a.status.is_some()).cloned();
    let statuses: HashMap<String, AlertActivity> = latest.into_iter().map(|a| (key.clone(), a)).collect();
    let activity = activity
        .into_iter()
        .map(|a| ActivityView { at: a.at, username: a.username, status: a.status, note: a.note })
        .collect();
    Ok(AlertDetail { alert: view(row, &statuses), activity })
}

fn view(alert: AlertRow, statuses: &HashMap<String, AlertActivity>) -> AlertView {
    match statuses.get(&alert.alert_id.to_string()) {
        Some(set) => AlertView {
            status: set.status.clone().unwrap_or_else(|| "new".to_owned()),
            status_by: Some(set.username.clone()),
            status_at: Some(set.at),
            alert,
        },
        None => AlertView { alert, status: "new".to_owned(), status_by: None, status_at: None },
    }
}

fn rfc3339<S: Serializer>(ms: &i64, s: S) -> Result<S::Ok, S::Error> {
    rfc3339_value(&DateTime::from_timestamp_millis(*ms).unwrap_or_default(), s)
}

fn rfc3339_value<S: Serializer>(time: &DateTime<Utc>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&time.to_rfc3339_opts(SecondsFormat::Millis, true))
}

fn rfc3339_opt<S: Serializer>(time: &Option<DateTime<Utc>>, s: S) -> Result<S::Ok, S::Error> {
    match time {
        Some(time) => rfc3339_value(time, s),
        None => s.serialize_none(),
    }
}
