//! Every device that has sent logs, when it was last heard from, and whether it has
//! gone quiet. Read from siem.host_hourly, so it never scans the events themselves.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::json;

use crate::app::AppState;
use crate::auth::CurrentUser;
use crate::error::ApiError;
use crate::perm::Permission;

/// Agents report every 15 minutes, even when nothing happens. Matches siem-detect.
const AGENT_QUIET: TimeDelta = TimeDelta::minutes(45);
/// Other devices log only when something happens; they count as quiet only if they
/// normally log in most hours. Matches siem-detect's defaults.
const DEVICE_QUIET: TimeDelta = TimeDelta::hours(2);
const REGULAR_HOURS: u32 = 12;
const AGENTS: &[&str] = &["macos", "linux", "windows"];

#[derive(Debug, Deserialize)]
struct Row {
    host: String,
    source_type: String,
    address: String,
    transport: String,
    first_seen_ms: i64,
    last_seen_ms: i64,
    active_hours: u32,
    /// (hour in seconds, events) for the last 24 hours; may repeat an hour.
    hours: Vec<(i64, u64)>,
}

#[derive(Debug, Serialize)]
pub struct Device {
    host: String,
    source_type: String,
    /// Where its logs come from. Behind Docker Desktop, this is Docker's address.
    address: String,
    transport: String,
    #[serde(serialize_with = "rfc3339")]
    first_seen: DateTime<Utc>,
    #[serde(serialize_with = "rfc3339")]
    last_seen: DateTime<Utc>,
    /// `active`, or `quiet` when it stopped sending.
    status: &'static str,
    agent: bool,
    events_24h: u64,
    /// Events in each of the last 24 hours, oldest first.
    hourly: Vec<u64>,
}

pub async fn list(
    State(state): State<Arc<AppState>>,
    user: CurrentUser,
) -> Result<Json<Vec<Device>>, ApiError> {
    user.require(Permission::ViewDevices)?;
    state.store.audit(&user.username, &user.ip.to_string(), "devices.view", "success", json!({})).await?;
    let sql = "SELECT host,
            argMax(source_type, last_seen) AS source_type,
            replaceRegexpOne(toString(argMax(sender_ip, last_seen)), '^::ffff:', '') AS address,
            argMax(transport, last_seen) AS transport,
            toUnixTimestamp(min(hour)) * 1000 AS first_seen_ms,
            toUnixTimestamp64Milli(max(last_seen)) AS last_seen_ms,
            uniqExactIf(hour, hour >= now() - INTERVAL 26 HOUR AND hour < now() - INTERVAL 2 HOUR) AS active_hours,
            groupArrayIf((toUnixTimestamp(hour), events), hour > now() - INTERVAL 24 HOUR) AS hours
        FROM siem.host_hourly
        WHERE hour > now() - INTERVAL 90 DAY
        GROUP BY host
        ORDER BY last_seen_ms DESC
        LIMIT 2000";
    let rows: Vec<Row> = state.clickhouse.select(sql, &[]).await?;
    let now = Utc::now();
    Ok(Json(rows.into_iter().map(|row| device(row, now)).collect()))
}

fn device(row: Row, now: DateTime<Utc>) -> Device {
    let last_seen = DateTime::from_timestamp_millis(row.last_seen_ms).unwrap_or_default();
    let agent = AGENTS.contains(&row.source_type.as_str());
    let silent = now - last_seen;
    let quiet =
        if agent { silent > AGENT_QUIET } else { row.active_hours >= REGULAR_HOURS && silent > DEVICE_QUIET };
    // Per hour, oldest first; the current hour is last.
    let this_hour = now.timestamp() / 3600 * 3600;
    let mut per_hour: BTreeMap<i64, u64> = BTreeMap::new();
    for (hour, events) in row.hours {
        *per_hour.entry(hour).or_default() += events;
    }
    let hourly: Vec<u64> =
        (0..24).rev().map(|ago| per_hour.get(&(this_hour - ago * 3600)).copied().unwrap_or(0)).collect();
    Device {
        host: row.host,
        source_type: row.source_type,
        address: row.address,
        transport: row.transport,
        first_seen: DateTime::from_timestamp_millis(row.first_seen_ms).unwrap_or_default(),
        last_seen,
        status: if quiet { "quiet" } else { "active" },
        agent,
        events_24h: hourly.iter().sum(),
        hourly,
    }
}

fn rfc3339<S: Serializer>(time: &DateTime<Utc>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&time.to_rfc3339_opts(SecondsFormat::Millis, true))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn row(source_type: &str, silent_minutes: i64, active_hours: u32, now: DateTime<Utc>) -> Row {
        let hour = now.timestamp() / 3600 * 3600;
        Row {
            host: "h".into(),
            source_type: source_type.into(),
            address: "10.0.0.1".into(),
            transport: "udp".into(),
            first_seen_ms: 0,
            last_seen_ms: (now - TimeDelta::minutes(silent_minutes)).timestamp_millis(),
            active_hours,
            hours: vec![(hour, 3), (hour, 2), (hour - 3600, 7), (hour - 30 * 3600, 99)],
        }
    }

    #[test]
    fn agents_and_devices_go_quiet_differently() {
        let now = Utc::now();
        assert_eq!(device(row("linux", 30, 0, now), now).status, "active");
        assert_eq!(device(row("linux", 60, 0, now), now).status, "quiet");
        assert_eq!(device(row("unifi", 60 * 5, 3, now), now).status, "active", "logs only now and then");
        assert_eq!(device(row("unifi", 60 * 5, 20, now), now).status, "quiet");
        assert_eq!(device(row("unifi", 60, 20, now), now).status, "active");
    }

    #[test]
    fn counts_per_hour_with_the_current_hour_last() {
        let now = Utc::now();
        let d = device(row("unifi", 1, 0, now), now);
        assert_eq!(d.hourly.len(), 24);
        assert_eq!((d.hourly[23], d.hourly[22]), (5, 7), "unmerged rows of one hour are added up");
        assert_eq!(d.events_24h, 12, "older hours are left out");
    }
}
