//! Devices that stopped sending logs.
//!
//! An agent reports at least every 15 minutes, so a longer silence means it, or its
//! computer, is gone. Other devices only log when something happens, so they count
//! only if they normally send something nearly every hour.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::Deserialize;
use siem_clickhouse::ClickHouse;
use siem_schema::Severity;

use crate::config::QuietDevices;
use uuid::Uuid;

use crate::engine::{Alert, version};

pub const RULE_ID: &str = "device-quiet";
pub const RULE_NAME: &str = "A device stopped sending logs";
const DESCRIPTION: &str = "A device that normally sends logs has gone silent. It may be switched off, \
    disconnected or broken, or someone may have stopped its logging to hide what they do. Check the device; \
    for an agent, check that its service is running.";

/// `source_type` of our own agents, which send a heartbeat.
pub const AGENTS: &str = "('macos', 'linux', 'windows')";

#[derive(Debug, Deserialize)]
struct Quiet {
    host: String,
    since: String,
}

pub async fn check(
    clickhouse: &ClickHouse,
    config: &QuietDevices,
    now: DateTime<Utc>,
) -> Result<Vec<Alert>, siem_clickhouse::Error> {
    // Devices silent for more than a week are not news any more; the alert from
    // then is still in the list.
    let sql = format!(
        "SELECT host, toString(max(last_seen)) AS since FROM siem.host_hourly
         WHERE hour >= now() - INTERVAL 8 DAY
         GROUP BY host
         HAVING max(last_seen) > now() - INTERVAL 7 DAY AND (
             (argMax(source_type, last_seen) IN {AGENTS} AND max(last_seen) < now() - toIntervalSecond({{agent:UInt32}}))
             OR (argMax(source_type, last_seen) NOT IN {AGENTS}
                 AND max(last_seen) < now() - toIntervalSecond({{device:UInt32}})
                 AND uniqExactIf(hour, hour >= now() - INTERVAL 26 HOUR AND hour < now() - INTERVAL 2 HOUR)
                     >= {{regular:UInt32}}))"
    );
    let params = [
        ("agent", config.agent_after.as_secs().to_string()),
        ("device", config.device_after.as_secs().to_string()),
        ("regular", config.regular_hours.to_string()),
    ];
    let quiet: Vec<Quiet> = clickhouse.select(&sql, &params).await?;
    Ok(quiet
        .into_iter()
        .map(|device| {
            // `since` is part of what the alert is about: if the device comes back and
            // goes quiet again later, that is a new alert.
            let entity = BTreeMap::from([
                ("host".to_owned(), device.host.clone()),
                ("since".to_owned(), device.since.clone()),
            ]);
            let summary = format!("{} has sent nothing since {} UTC", device.host, short_time(&device.since));
            Alert {
                alert_id: Uuid::now_v7(),
                version: version(now),
                rule_id: RULE_ID.to_owned(),
                rule_name: RULE_NAME.to_owned(),
                severity: Severity::Medium.as_str().to_owned(),
                summary,
                description: DESCRIPTION.to_owned(),
                entity,
                first_seen: device.since.clone(),
                last_seen: device.since,
                hits: 0,
                event_ids: Vec::new(),
                mitre: Vec::new(),
            }
        })
        .collect())
}

/// "2026-12-15 11:29:51.080" -> "2026-12-15 11:29"
fn short_time(time: &str) -> &str {
    time.get(..16).unwrap_or(time)
}
