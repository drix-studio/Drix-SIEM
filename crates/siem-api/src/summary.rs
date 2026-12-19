//! Aggregates for the charts and lists: what the events matching a search look
//! like as a whole. Takes the same filters as the search itself.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use chrono::Duration;
use serde::{Deserialize, Serialize};
use siem_clickhouse::ClickHouse;
use siem_schema::Severity;

use crate::app::AppState;
use crate::auth::CurrentUser;
use crate::error::ApiError;
use crate::perm::Permission;
use crate::search::{SearchParams, Where, country, filters, intel};

/// Enough for a detailed chart, few enough that each step stays visible.
const MAX_BUCKETS: i64 = 120;
/// Values returned per facet.
const TOP: u32 = 10;

#[derive(Debug, Serialize)]
pub struct Summary {
    /// Width of one bucket. Buckets without events are left out.
    step_ms: i64,
    buckets: Vec<Bucket>,
    figures: Figures,
    /// The same figures for the period of equal length just before this one. Null if
    /// we were not collecting yet during all of it, as comparing would mislead.
    previous: Option<Figures>,
    /// For each field, its most common values.
    facets: BTreeMap<String, Vec<FacetValue>>,
}

#[derive(Debug, Serialize)]
struct Bucket {
    /// Start, in milliseconds since 1970.
    time: i64,
    /// Events per severity, from info to critical.
    counts: [u64; Severity::ALL.len()],
}

#[derive(Debug, Serialize, Deserialize)]
struct Figures {
    total: u64,
    blocked: u64,
    /// High and critical severity.
    high: u64,
    hosts: u64,
    /// Not (completely) understood by a parser.
    unrecognised: u64,
    /// With an address on a blocklist; the same events as the filter `intel=listed`.
    listed: u64,
    #[serde(skip_serializing)]
    complete: u8,
}

#[derive(Debug, Serialize)]
struct FacetValue {
    value: String,
    events: u64,
    last_seen: i64,
    /// More about the value: for a blocklisted address, the lists it is on.
    #[serde(skip_serializing_if = "String::is_empty")]
    note: String,
}

/// Source countries of the matching events, for the attack map's globe.
#[derive(Debug, Serialize)]
pub struct Geo {
    /// False when the geo dictionary is not loaded (threat intelligence is off).
    available: bool,
    countries: Vec<GeoCountry>,
}

#[derive(Debug, Serialize, Deserialize)]
struct GeoCountry {
    /// Two-letter country code of the source address.
    country: String,
    events: u64,
    /// High and critical severity, the ones worth an arc that stands out.
    high: u64,
}

pub async fn geo(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
    params: Result<Query<SearchParams>, QueryRejection>,
) -> Result<Json<Geo>, ApiError> {
    user.require(Permission::ViewEvents)?;
    let Query(params) = params.map_err(|e| ApiError::BadRequest(e.body_text()))?;
    if params.limit.is_some() || params.cursor.is_some() {
        return Err(ApiError::BadRequest("the map has no pages".to_owned()));
    }
    let w = filters(&params)?;
    let detail = serde_json::to_value(&params).map_err(anyhow::Error::from)?;
    state.store.audit(&user.username, &user.ip.to_string(), "events.geo", "success", detail).await?;
    let sql = format!(
        concat!(
            "SELECT ",
            country!("src_ip"),
            " AS country, count() AS events, countIf(severity IN ('high', 'critical')) AS high \
             FROM siem.events WHERE {condition} AND ",
            country!("src_ip"),
            " != '' GROUP BY country ORDER BY events DESC LIMIT 300"
        ),
        condition = w.sql,
    );
    // Without threat intelligence the `siem.geo` dictionary does not exist and the
    // query fails; show an empty map rather than an error.
    match state.clickhouse.select::<GeoCountry>(&sql, &w.params).await {
        Ok(countries) => Ok(Json(Geo { available: true, countries })),
        Err(siem_clickhouse::Error::Server { .. }) => Ok(Json(Geo { available: false, countries: Vec::new() })),
        Err(error) => Err(error.into()),
    }
}

pub async fn summary(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
    params: Result<Query<SearchParams>, QueryRejection>,
) -> Result<Json<Summary>, ApiError> {
    user.require(Permission::ViewEvents)?;
    let Query(params) = params.map_err(|e| ApiError::BadRequest(e.body_text()))?;
    if params.limit.is_some() || params.cursor.is_some() {
        return Err(ApiError::BadRequest("a summary has no pages".to_owned()));
    }
    let current = filters(&params)?;
    let length = params.to - params.from;
    let earlier = params
        .from
        .checked_sub_signed(length)
        .ok_or_else(|| ApiError::BadRequest("the time range is too long".to_owned()))?;
    let before = filters(&SearchParams { from: earlier, to: params.from, ..params.clone() })?;
    let step_ms = step(length).num_milliseconds();

    let detail = serde_json::to_value(&params).map_err(anyhow::Error::from)?;
    state.store.audit(&user.username, &user.ip.to_string(), "events.summary", "success", detail).await?;

    let db = &state.clickhouse;
    let (buckets, facets, figures, previous) = tokio::try_join!(
        buckets(db, &current, step_ms),
        facets(db, &current),
        figures(db, &current),
        figures(db, &before),
    )?;
    let previous = Some(previous).filter(|p| p.complete == 1);
    Ok(Json(Summary { step_ms, buckets, figures, previous, facets }))
}

/// The finest round step that keeps the number of buckets within the limit.
fn step(length: Duration) -> Duration {
    const MINUTE: i64 = 60;
    const HOUR: i64 = 60 * MINUTE;
    const DAY: i64 = 24 * HOUR;
    const STEPS: [i64; 13] = [
        10,
        30,
        MINUTE,
        2 * MINUTE,
        5 * MINUTE,
        15 * MINUTE,
        30 * MINUTE,
        HOUR,
        2 * HOUR,
        3 * HOUR,
        6 * HOUR,
        12 * HOUR,
        DAY,
    ];
    let seconds = length.num_seconds();
    let step = STEPS.into_iter().find(|s| seconds <= s * MAX_BUCKETS);
    // Beyond 120 days: whole days, as many as it takes.
    Duration::seconds(step.unwrap_or_else(|| (seconds / (DAY * MAX_BUCKETS) + 1) * DAY))
}

async fn buckets(db: &ClickHouse, w: &Where, step_ms: i64) -> Result<Vec<Bucket>, ApiError> {
    #[derive(Deserialize)]
    struct Row {
        time: i64,
        level: usize,
        events: u64,
    }
    let sql = format!(
        "SELECT intDiv(toUnixTimestamp64Milli(timestamp), {{step:Int64}}) * {{step:Int64}} AS time, \
         toInt8(severity) AS level, count() AS events \
         FROM siem.events WHERE {} GROUP BY time, level ORDER BY time",
        w.sql
    );
    let mut params = w.params.clone();
    params.push(("step", step_ms.to_string()));
    let mut buckets: Vec<Bucket> = Vec::new();
    for row in db.select::<Row>(&sql, &params).await? {
        if buckets.last().is_none_or(|b| b.time != row.time) {
            buckets.push(Bucket { time: row.time, counts: Default::default() });
        }
        // Levels start at 1.
        let count = buckets.last_mut().and_then(|b| b.counts.get_mut(row.level.checked_sub(1)?));
        if let Some(count) = count {
            *count = row.events;
        }
    }
    Ok(buckets)
}

async fn figures(db: &ClickHouse, w: &Where) -> Result<Figures, ApiError> {
    let sql = format!(
        concat!(
            "SELECT count() AS total, countIf(action = 'blocked') AS blocked, \
             countIf(toInt8(severity) >= {high}) AS high, uniqExact(host) AS hosts, \
             countIf(parse_status != 'parsed') AS unrecognised, \
             countIf(",
            intel!("src_ip", "lists"),
            " != '' OR ",
            intel!("dst_ip", "lists"),
            " != '') AS listed, \
             (SELECT min(timestamp) FROM siem.events) \
                 BETWEEN toDateTime64(1, 3, 'UTC') AND fromUnixTimestamp64Milli({{from:Int64}}, 'UTC') AS complete \
             FROM siem.events WHERE {condition}"
        ),
        high = Severity::High.level(),
        condition = w.sql
    );
    let rows: Vec<Figures> = db.select(&sql, &w.params).await?;
    rows.into_iter().next().ok_or_else(|| anyhow::anyhow!("count query returned no row").into())
}

/// All facets in a single pass over the data: each event is turned into one
/// (facet, value, note) triple per field, and those are counted.
///
/// `country` is that of the other side: the source if it has a country (someone
/// from outside reaching in), else the destination (a machine of ours reaching out).
/// `listed` is whichever address is on a blocklist, with the lists as its note.
async fn facets(db: &ClickHouse, w: &Where) -> Result<BTreeMap<String, Vec<FacetValue>>, ApiError> {
    #[derive(Deserialize)]
    struct Row {
        facet: String,
        value: String,
        note: String,
        events: u64,
        last_seen: i64,
    }
    let sql = format!(
        concat!(
            "SELECT triple.1 AS facet, triple.2 AS value, any(triple.3) AS note, count() AS events, \
             toUnixTimestamp64Milli(max(timestamp)) AS last_seen FROM ( \
                 SELECT timestamp, ",
            country!("src_ip"),
            " AS src_country, ",
            intel!("src_ip", "lists"),
            " AS src_lists, ",
            intel!("dst_ip", "lists"),
            " AS dst_lists, arrayJoin([ \
                     ('category', toString(event_category), ''), ('action', toString(action), ''), \
                     ('parse_status', toString(parse_status), ''), ('source_type', toString(source_type), ''), \
                     ('host', toString(host), ''), ('event_type', toString(event_type), ''), ('user', user, ''), \
                     ('src_ip', ifNull(toString(src_ip), ''), ''), ('dst_port', ifNull(toString(dst_port), ''), ''), \
                     ('country', if(src_country != '', src_country, ",
            country!("dst_ip"),
            "), ''), \
                     ('listed', if(src_lists != '', ifNull(toString(src_ip), ''), \
                                if(dst_lists != '', ifNull(toString(dst_ip), ''), '')), \
                                if(src_lists != '', src_lists, dst_lists)) \
                 ]) AS triple FROM siem.events WHERE {condition} \
             ) WHERE value != '' \
             GROUP BY facet, value ORDER BY events DESC, value LIMIT {top} BY facet"
        ),
        condition = w.sql,
        top = TOP
    );
    let mut facets: BTreeMap<String, Vec<FacetValue>> = BTreeMap::new();
    for Row { facet, mut value, note, events, last_seen } in db.select(&sql, &w.params).await? {
        if matches!(facet.as_str(), "src_ip" | "listed")
            && let Ok(ip) = value.parse::<IpAddr>()
        {
            value = ip.to_canonical().to_string();
        }
        facets.entry(facet).or_default().push(FacetValue { value, events, last_seen, note });
    }
    Ok(facets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_are_round_and_few() {
        assert_eq!(step(Duration::minutes(15)), Duration::seconds(10));
        assert_eq!(step(Duration::hours(1)), Duration::seconds(30));
        assert_eq!(step(Duration::hours(24)), Duration::minutes(15));
        assert_eq!(step(Duration::days(7)), Duration::hours(2));
        assert_eq!(step(Duration::days(30)), Duration::hours(6));
        for days in [1, 45, 120, 121, 365, 4000] {
            let length = Duration::days(days);
            assert!(length.num_seconds() / step(length).num_seconds() <= MAX_BUCKETS);
        }
    }
}
