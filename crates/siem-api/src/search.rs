//! Event search: validates the filters, builds the query, pages the result.
//!
//! The filters are shared with [`crate::summary`], so charts and lists always
//! describe the same events.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use siem_schema::{Action, Category, ParseStatus, Severity, to_ipv6};
use uuid::Uuid;

use crate::app::AppState;
use crate::auth::CurrentUser;
use crate::error::ApiError;
use crate::perm::Permission;

/// The country of an address column, or '' (private, unknown, or no address).
/// Looked up in ClickHouse's `siem.geo` dictionary, so it also works for old events.
macro_rules! country {
    ($column:literal) => {
        concat!(
            "if(",
            $column,
            " IS NULL, '', dictGetOrDefault('siem.geo', 'country', tuple(assumeNotNull(",
            $column,
            ")), ''))"
        )
    };
}

/// An attribute of `siem.intel` (`lists` or `category`) for an address column, or ''
/// if the address is on no blocklist. Several values are separated by commas.
macro_rules! intel {
    ($column:literal, $attribute:literal) => {
        concat!(
            "if(",
            $column,
            " IS NULL, '', dictGetOrDefault('siem.intel', '",
            $attribute,
            "', tuple(assumeNotNull(",
            $column,
            ")), ''))"
        )
    };
}
pub(crate) use {country, intel};

const DEFAULT_LIMIT: u32 = 100;
const MAX_LIMIT: u32 = 500;
const MAX_TEXT: usize = 256;
/// For `parse_status`: everything that is not fully parsed.
const INCOMPLETE: &str = "incomplete";
/// What the default blocklists mean; see siem-detect's configuration.
const INTEL_CATEGORIES: &[&str] = &["malicious", "botnet", "scanner", "tor"];

/// Query string of `GET /api/events` and `GET /api/events/summary`.
#[derive(Debug, Clone, Deserialize, Serialize)]
// A misspelt filter must be an error. Ignoring it would return too many results
// and look as if the filter had matched everything.
#[serde(deny_unknown_fields)]
pub struct SearchParams {
    /// Start, inclusive.
    pub from: DateTime<Utc>,
    /// End, exclusive.
    pub to: DateTime<Utc>,
    /// Case-insensitive substring of the message or the raw line.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub q: Option<String>,
    /// Matches source or destination.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<IpAddr>,
    /// Destination port.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// This severity or higher.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_severity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parse_status: Option<String>,
    /// Two-letter country code of the source or the destination.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// `listed` (on any blocklist) or a list category: malicious, botnet, scanner, tor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub intel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// `next_cursor` from the previous page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SearchResult {
    events: Vec<EventRow>,
    /// Present if there are older events.
    next_cursor: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EventRow {
    event_id: Uuid,
    #[serde(rename(deserialize = "timestamp_ms"), serialize_with = "rfc3339")]
    timestamp: i64,
    #[serde(rename(deserialize = "ingested_at_ms"), serialize_with = "rfc3339")]
    ingested_at: i64,
    #[serde(deserialize_with = "canonical_ip")]
    sender_ip: Option<IpAddr>,
    transport: String,
    host: String,
    source_type: String,
    event_category: String,
    event_type: String,
    severity: String,
    #[serde(deserialize_with = "canonical_ip")]
    src_ip: Option<IpAddr>,
    src_port: Option<u16>,
    #[serde(deserialize_with = "canonical_ip")]
    dst_ip: Option<IpAddr>,
    dst_port: Option<u16>,
    user: String,
    process: String,
    action: String,
    outcome: String,
    message: String,
    raw: String,
    parse_status: String,
    tags: Vec<String>,
    attributes: BTreeMap<String, String>,
    src_country: String,
    dst_country: String,
    /// Blocklists the address is on, comma-separated; '' for none.
    src_lists: String,
    dst_lists: String,
}

/// `::ffff:1.2.3.4` is how ClickHouse stores it; people expect `1.2.3.4`.
fn canonical_ip<'de, D: Deserializer<'de>>(d: D) -> Result<Option<IpAddr>, D::Error> {
    Ok(Option::<IpAddr>::deserialize(d)?.map(|ip| ip.to_canonical()))
}

fn rfc3339<S: Serializer>(ms: &i64, s: S) -> Result<S::Ok, S::Error> {
    let time = DateTime::from_timestamp_millis(*ms).unwrap_or_default();
    s.serialize_str(&time.to_rfc3339_opts(SecondsFormat::Millis, true))
}

pub async fn search(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
    params: Result<Query<SearchParams>, QueryRejection>,
) -> Result<Json<SearchResult>, ApiError> {
    user.require(Permission::ViewEvents)?;
    let Query(params) = params.map_err(|e| ApiError::BadRequest(e.body_text()))?;
    let query = build(&params)?;
    // Audited before running: who looked for what matters even if it fails.
    let detail = serde_json::to_value(&params).map_err(anyhow::Error::from)?;
    state.store.audit(&user.username, &user.ip.to_string(), "events.search", "success", detail).await?;

    let mut events: Vec<EventRow> = state.clickhouse.select(&query.sql, &query.params).await?;
    // One more row than asked for tells us whether there is a next page.
    let has_more = events.len() > query.limit;
    events.truncate(query.limit);
    let next_cursor =
        events.last().filter(|_| has_more).map(|last| format!("{}_{}", last.timestamp, last.event_id));
    Ok(Json(SearchResult { events, next_cursor }))
}

#[derive(Debug)]
struct SearchQuery {
    sql: String,
    params: Vec<(&'static str, String)>,
    limit: usize,
}

/// The WHERE clause for a set of filters, with its parameter values.
#[derive(Debug)]
pub struct Where {
    pub sql: String,
    pub params: Vec<(&'static str, String)>,
}

/// User input only ever goes into `params`. The SQL text is assembled from string
/// literals in this module, which is what rules out SQL injection.
pub fn filters(p: &SearchParams) -> Result<Where, ApiError> {
    let bad = |text: &str| Err(ApiError::BadRequest(text.to_owned()));
    if p.from >= p.to {
        return bad("'from' must be before 'to'");
    }
    let texts = [&p.q, &p.host, &p.user, &p.source_type, &p.event_type];
    if texts.into_iter().flatten().any(|t| t.len() > MAX_TEXT) {
        return bad("filter text is too long");
    }

    let mut conditions = vec![
        "timestamp >= fromUnixTimestamp64Milli({from:Int64}, 'UTC')",
        "timestamp < fromUnixTimestamp64Milli({to:Int64}, 'UTC')",
    ];
    let mut params =
        vec![("from", p.from.timestamp_millis().to_string()), ("to", p.to.timestamp_millis().to_string())];
    // Conditions without a parameter; `filter` holds on to `conditions`.
    let mut fixed: Vec<&'static str> = Vec::new();
    let mut filter = |condition: &'static str, name: &'static str, value: String| {
        conditions.push(condition);
        params.push((name, value));
    };

    if let Some(text) = &p.q {
        filter(
            "(positionCaseInsensitiveUTF8(message, {q:String}) > 0 \
             OR positionCaseInsensitiveUTF8(raw, {q:String}) > 0)",
            "q",
            escape(text),
        );
    }
    if let Some(ip) = p.ip {
        filter("(src_ip = {ip:IPv6} OR dst_ip = {ip:IPv6})", "ip", to_ipv6(ip).to_string());
    }
    if let Some(port) = p.port {
        filter("dst_port = {port:UInt16}", "port", port.to_string());
    }
    if let Some(event_type) = &p.event_type {
        filter("event_type = {event_type:String}", "event_type", escape(event_type));
    }
    if let Some(host) = &p.host {
        filter("host = {host:String}", "host", escape(host));
    }
    if let Some(user) = &p.user {
        filter("user = {user:String}", "user", escape(user));
    }
    if let Some(source) = &p.source_type {
        filter("source_type = {source_type:String}", "source_type", escape(source));
    }
    if let Some(name) = &p.category {
        let Some(category) = Category::from_name(name) else { return bad("unknown category") };
        filter("event_category = {category:String}", "category", category.as_str().to_owned());
    }
    if let Some(name) = &p.action {
        let Some(action) = Action::from_name(name) else { return bad("unknown action") };
        filter("action = {action:String}", "action", action.as_str().to_owned());
    }
    if let Some(name) = &p.min_severity {
        let Some(severity) = Severity::from_name(name) else { return bad("unknown severity") };
        filter("toInt8(severity) >= {severity:Int8}", "severity", severity.level().to_string());
    }
    if let Some(code) = &p.country {
        if code.len() != 2 || !code.chars().all(|c| c.is_ascii_uppercase()) {
            return bad("country must be a two-letter code such as DK");
        }
        filter(
            concat!(
                "(",
                country!("src_ip"),
                " = {country:String} OR ",
                country!("dst_ip"),
                " = {country:String})"
            ),
            "country",
            code.clone(),
        );
    }
    if p.parse_status.as_deref() == Some(INCOMPLETE) {
        fixed.push("parse_status != 'parsed'");
    } else if let Some(name) = &p.parse_status {
        let Some(status) = ParseStatus::from_name(name) else { return bad("unknown parse_status") };
        filter("parse_status = {parse_status:String}", "parse_status", status.as_str().to_owned());
    }
    match p.intel.as_deref() {
        None => {}
        Some("listed") => fixed.push(concat!(
            "(",
            intel!("src_ip", "lists"),
            " != '' OR ",
            intel!("dst_ip", "lists"),
            " != '')"
        )),
        Some(category) if INTEL_CATEGORIES.contains(&category) => filter(
            concat!(
                "(has(splitByChar(',', ",
                intel!("src_ip", "category"),
                "), {intel:String}) OR ",
                "has(splitByChar(',', ",
                intel!("dst_ip", "category"),
                "), {intel:String}))"
            ),
            "intel",
            category.to_owned(),
        ),
        Some(_) => return bad("intel must be listed, malicious, botnet, scanner or tor"),
    }
    conditions.extend(fixed);
    Ok(Where { sql: conditions.join(" AND "), params })
}

fn build(p: &SearchParams) -> Result<SearchQuery, ApiError> {
    let bad = |text: &str| Err(ApiError::BadRequest(text.to_owned()));
    let limit = p.limit.unwrap_or(DEFAULT_LIMIT);
    if !(1..=MAX_LIMIT).contains(&limit) {
        return bad("'limit' must be between 1 and 500");
    }
    let Where { sql: mut condition, mut params } = filters(p)?;
    params.push(("limit", (limit + 1).to_string()));
    if let Some(cursor) = &p.cursor {
        // Continuing from the last row seen, rather than with OFFSET, stays fast on
        // page 100 and does not skip or repeat rows while new events arrive.
        let parsed = cursor
            .split_once('_')
            .and_then(|(ms, id)| Some((ms.parse::<i64>().ok()?, Uuid::parse_str(id).ok()?)));
        let Some((ms, id)) = parsed else { return bad("invalid cursor") };
        condition.push_str(
            " AND (timestamp, event_id) < \
             (fromUnixTimestamp64Milli({cursor_ms:Int64}, 'UTC'), {cursor_id:UUID})",
        );
        params.extend([("cursor_ms", ms.to_string()), ("cursor_id", id.to_string())]);
    }

    let sql = format!(
        concat!(
            "SELECT event_id, toUnixTimestamp64Milli(timestamp) AS timestamp_ms, \
             toUnixTimestamp64Milli(ingested_at) AS ingested_at_ms, sender_ip, transport, host, source_type, \
             event_category, event_type, severity, src_ip, src_port, dst_ip, dst_port, user, process, action, \
             outcome, message, raw, parse_status, tags, attributes, ",
            country!("src_ip"),
            " AS src_country, ",
            country!("dst_ip"),
            " AS dst_country, ",
            intel!("src_ip", "lists"),
            " AS src_lists, ",
            intel!("dst_ip", "lists"),
            " AS dst_lists \
             FROM siem.events WHERE {condition} \
             ORDER BY timestamp DESC, event_id DESC LIMIT {{limit:UInt32}}"
        ),
        condition = condition
    );
    Ok(SearchQuery { sql, params, limit: limit as usize })
}

/// ClickHouse reads parameter values in its "escaped" (TSV) notation, where a
/// backslash starts an escape sequence. Without this, searching for `C:\temp`
/// would look for `C:<TAB>emp`.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\0' => out.push_str("\\0"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn params(extra: serde_json::Value) -> SearchParams {
        let mut all = serde_json::json!({ "from": "2026-12-14T00:00:00Z", "to": "2026-12-15T00:00:00Z" });
        all.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        serde_json::from_value(all).unwrap()
    }

    #[test]
    fn user_input_never_reaches_the_sql_text() {
        let evil = "x' OR 1=1 --";
        let query = build(&params(serde_json::json!({
            "q": evil, "host": evil, "user": evil, "source_type": evil, "event_type": evil
        })))
        .unwrap();
        assert!(!query.sql.contains("1=1"));
        assert_eq!(query.params.iter().filter(|(_, v)| v == evil).count(), 5);
    }

    #[test]
    fn rejects_invalid_filters() {
        for extra in [
            serde_json::json!({ "to": "2026-12-13T00:00:00Z" }),
            serde_json::json!({ "limit": 0 }),
            serde_json::json!({ "limit": 501 }),
            serde_json::json!({ "category": "nonsense" }),
            serde_json::json!({ "min_severity": "HIGH" }),
            serde_json::json!({ "cursor": "1_2" }),
            serde_json::json!({ "q": "x".repeat(257) }),
            serde_json::json!({ "country": "dk" }),
            serde_json::json!({ "country": "DNK" }),
            serde_json::json!({ "intel": "evil" }),
        ] {
            assert!(matches!(build(&params(extra.clone())), Err(ApiError::BadRequest(_))), "{extra}");
        }
    }

    #[test]
    fn incomplete_covers_both_unfinished_states() {
        let sql = build(&params(serde_json::json!({ "parse_status": "incomplete" }))).unwrap().sql;
        assert!(sql.contains("parse_status != 'parsed'"));
    }

    #[test]
    fn ipv4_filters_match_the_stored_form() {
        let query = build(&params(serde_json::json!({ "ip": "1.2.3.4" }))).unwrap();
        assert!(query.params.contains(&("ip", "::ffff:1.2.3.4".to_owned())));
    }

    #[test]
    fn escapes_backslashes_and_control_characters() {
        assert_eq!(escape("C:\\temp\t"), "C:\\\\temp\\t");
    }
}
