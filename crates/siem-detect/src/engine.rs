//! Runs the rules and keeps alerts up to date.
//!
//! Every interval, each rule looks at its window ending now. A group that meets the
//! rule either starts a new alert or, if the same rule already has an alert about the
//! same thing that is still going on, makes that alert grow. So a brute-force attack
//! of an hour is one alert with many hits, not sixty alerts.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use bytes::Bytes;
use chrono::{DateTime, NaiveDateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use siem_clickhouse::ClickHouse;
use uuid::Uuid;

use crate::rules::Rule;

/// Rule queries may only read.
const READ_ONLY: &[(&str, &str)] = &[("readonly", "2")];

/// An alert that saw no new events for this long is over; the next match starts a
/// new one. Never shorter than the rule's window.
const QUIET_AFTER: Duration = Duration::from_secs(30 * 60);

/// One row of siem.alerts.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Alert {
    pub alert_id: Uuid,
    pub version: u64,
    pub rule_id: String,
    pub rule_name: String,
    pub severity: String,
    pub summary: String,
    #[serde(default)]
    pub description: String,
    pub entity: BTreeMap<String, String>,
    pub first_seen: String,
    pub last_seen: String,
    pub hits: u64,
    pub event_ids: Vec<Uuid>,
    pub mitre: Vec<String>,
}

impl Alert {
    fn key(&self) -> String {
        key(&self.rule_id, &self.entity)
    }
}

/// The values come from events, so from attackers: JSON keeps a value with odd
/// characters from passing for two fields.
fn key(rule_id: &str, entity: &BTreeMap<String, String>) -> String {
    format!("{rule_id} {}", serde_json::to_string(entity).unwrap_or_default())
}

pub struct Engine {
    clickhouse: ClickHouse,
    rules: Vec<Rule>,
    /// Alerts that may still grow, by rule and entity.
    active: HashMap<String, Alert>,
    /// Changes ClickHouse did not accept yet; sent again with the next ones.
    unsaved: HashMap<Uuid, Alert>,
}

#[derive(Debug, Deserialize)]
struct Count {
    hits: u64,
    first_seen: String,
    last_seen: String,
    event_ids: Vec<Uuid>,
}

impl Engine {
    /// Checks every rule against ClickHouse and leaves out the ones that fail, so
    /// that one typo does not stop detection altogether.
    pub async fn new(clickhouse: ClickHouse, rules: Vec<Rule>) -> anyhow::Result<Self> {
        let now = Utc::now();
        let mut working = Vec::new();
        for rule in rules {
            let params = [("from", ch_time(now)), ("to", ch_time(now))];
            let mut check = clickhouse.select_with::<Value>(&rule.query(), &params, READ_ONLY).await;
            if check.is_ok() {
                let mut params = params.to_vec();
                for i in 0..rule.group_by.len() {
                    params.push((ENTITY_PARAMS.get(i).copied().unwrap_or("e"), String::new()));
                }
                check = clickhouse.select_with::<Value>(&rule.count_query(), &params, READ_ONLY).await;
            }
            match check {
                Ok(_) => working.push(rule),
                Err(siem_clickhouse::Error::Server { message, .. }) => {
                    tracing::error!(
                        rule = rule.id,
                        error = message,
                        "rule disabled: ClickHouse rejects its SQL"
                    );
                }
                Err(error) => return Err(error.into()),
            }
        }
        tracing::info!(rules = working.len(), "rules loaded");
        let mut engine =
            Engine { clickhouse, rules: working, active: HashMap::new(), unsaved: HashMap::new() };
        engine.load_active().await?;
        Ok(engine)
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// After a restart, alerts that were still going on continue where they were.
    async fn load_active(&mut self) -> anyhow::Result<()> {
        let sql = "SELECT * FROM siem.alerts FINAL WHERE last_seen > now() - INTERVAL 1 DAY";
        for alert in self.clickhouse.select::<Alert>(sql, &[]).await? {
            self.active.insert(alert.key(), alert);
        }
        Ok(())
    }

    /// Runs every rule once. Returns the alerts that were created or changed.
    pub async fn run(&mut self, now: DateTime<Utc>) -> Vec<Alert> {
        let mut changed = Vec::new();
        for index in 0..self.rules.len() {
            let Some(rule) = self.rules.get(index).cloned() else { continue };
            match self.run_rule(&rule, now).await {
                Ok(mut alerts) => changed.append(&mut alerts),
                Err(error) => tracing::warn!(rule = rule.id, %error, "rule failed"),
            }
        }
        self.forget_finished(now);
        self.save(changed).await
    }

    /// Writes `changed` and anything left over from before. Returns what was written.
    async fn save(&mut self, changed: Vec<Alert>) -> Vec<Alert> {
        for alert in changed {
            self.unsaved.insert(alert.alert_id, alert);
        }
        let batch: Vec<Alert> = self.unsaved.values().cloned().collect();
        match self.write(&batch).await {
            Ok(()) => {
                self.unsaved.clear();
                batch
            }
            Err(error) => {
                tracing::warn!(%error, alerts = batch.len(), "cannot store alerts; trying again next round");
                Vec::new()
            }
        }
    }

    async fn run_rule(&mut self, rule: &Rule, now: DateTime<Utc>) -> anyhow::Result<Vec<Alert>> {
        let window = TimeDelta::from_std(rule.window)?;
        let params = [("from", ch_time(now - window)), ("to", ch_time(now))];
        let rows: Vec<Map<String, Value>> =
            self.clickhouse.select_with(&rule.query(), &params, READ_ONLY).await?;
        let mut changed = Vec::new();
        for row in rows {
            let mut entity = BTreeMap::new();
            for (i, field) in rule.group_by.iter().enumerate() {
                entity.insert(field.name().to_owned(), text(row.get(&format!("g{i}"))));
            }
            let mut values = entity.clone();
            for name in rule.values.keys() {
                values.insert(name.clone(), text(row.get(name)));
            }
            let count: Count = serde_json::from_value(Value::Object(row))?;
            let key = key(&rule.id, &entity);
            let keep = TimeDelta::from_std(rule.window.max(QUIET_AFTER))?;

            let continuing = self
                .active
                .get(&key)
                .filter(|alert| parse_time(&alert.last_seen).is_some_and(|last| last + keep >= now - window))
                .cloned();
            let alert = match continuing {
                Some(mut alert) => {
                    // Count everything since the alert began, not only this window.
                    let mut params = vec![
                        ("from", alert.first_seen.clone()),
                        ("to", ch_time(now + TimeDelta::seconds(1))),
                    ];
                    params.extend(entity_params(rule, &entity));
                    let total: Vec<Count> =
                        self.clickhouse.select_with(&rule.count_query(), &params, READ_ONLY).await?;
                    let Some(total) = total.into_iter().next() else { continue };
                    // Fewer than before cannot be right (a recount of nothing, for
                    // example); keep what we have rather than spoil the alert.
                    if total.hits <= alert.hits {
                        continue;
                    }
                    alert.hits = total.hits;
                    alert.last_seen = total.last_seen;
                    alert.event_ids = total.event_ids;
                    alert.summary = rule.render(total.hits, &values);
                    alert.version = version(now);
                    alert
                }
                None => Alert {
                    alert_id: Uuid::now_v7(),
                    version: version(now),
                    rule_id: rule.id.clone(),
                    rule_name: rule.name.clone(),
                    severity: rule.severity.as_str().to_owned(),
                    summary: rule.render(count.hits, &values),
                    description: rule.description.clone(),
                    entity,
                    first_seen: count.first_seen,
                    last_seen: count.last_seen,
                    hits: count.hits,
                    event_ids: count.event_ids,
                    mitre: rule.mitre.clone(),
                },
            };
            if alert.hits == count.hits && !self.active.contains_key(&key) {
                tracing::info!(
                    rule = rule.id,
                    summary = alert.summary,
                    severity = alert.severity,
                    "new alert"
                );
            }
            self.active.insert(key, alert.clone());
            changed.push(alert);
        }
        Ok(changed)
    }

    /// Adds alerts that come from outside the rules, such as quiet devices.
    pub async fn raise(&mut self, alerts: Vec<Alert>) -> Vec<Alert> {
        let new: Vec<Alert> =
            alerts.into_iter().filter(|alert| !self.active.contains_key(&alert.key())).collect();
        for alert in &new {
            tracing::info!(rule = alert.rule_id, summary = alert.summary, "new alert");
            self.active.insert(alert.key(), alert.clone());
        }
        self.save(new).await
    }

    fn forget_finished(&mut self, now: DateTime<Utc>) {
        let longest = self.rules.iter().map(|r| r.window).max().unwrap_or_default().max(QUIET_AFTER);
        let keep = TimeDelta::from_std(longest).unwrap_or(TimeDelta::hours(1)) * 2;
        self.active.retain(|_, alert| parse_time(&alert.last_seen).is_none_or(|last| last + keep > now));
    }

    async fn write(&self, alerts: &[Alert]) -> anyhow::Result<()> {
        if alerts.is_empty() {
            return Ok(());
        }
        let mut body = String::new();
        for alert in alerts {
            body.push_str(&serde_json::to_string(alert)?);
            body.push('\n');
        }
        let token = format!("alerts-{}", Uuid::new_v4());
        self.clickhouse.insert_ndjson("siem.alerts", Bytes::from(body), &token).await?;
        Ok(())
    }
}

const ENTITY_PARAMS: &[&str] = &["e0", "e1", "e2", "e3", "e4", "e5", "e6", "e7"];

/// The group's values for [`Rule::count_query`], in the rule's order: `e0` is its
/// first `group_by` field. (The entity map is sorted by name, which is another order.)
fn entity_params(rule: &Rule, entity: &BTreeMap<String, String>) -> Vec<(&'static str, String)> {
    let values = rule.group_by.iter().map(|field| entity.get(field.name()).cloned().unwrap_or_default());
    ENTITY_PARAMS.iter().copied().zip(values).collect()
}

/// Newer versions win in ReplacingMergeTree.
pub fn version(now: DateTime<Utc>) -> u64 {
    u64::try_from(now.timestamp_millis()).unwrap_or_default()
}

/// The format ClickHouse uses for DateTime64(3) in JSON and in parameters.
pub fn ch_time(time: DateTime<Utc>) -> String {
    time.format("%Y-%m-%d %H:%M:%S%.3f").to_string()
}

pub fn parse_time(text: &str) -> Option<DateTime<Utc>> {
    NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S%.f").ok().map(|t| t.and_utc())
}

fn text(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn times_round_trip_in_clickhouse_format() {
        let time = parse_time("2026-12-15 11:29:51.080").unwrap();
        assert_eq!(ch_time(time), "2026-12-15 11:29:51.080");
        assert!(parse_time("15/12/2026").is_none());
    }

    #[test]
    fn group_values_follow_the_rules_order() {
        let rule = crate::rules::parse(
            "[[rule]]\nid = \"x\"\nname = \"x\"\nseverity = \"low\"\ndescription = \"x\"\nwindow = \"5m\"\n\
             where = \"1\"\ngroup_by = [\"src_ip\", \"event_type\"]\nsummary = \"x\"",
        )
        .unwrap()
        .remove(0);
        let entity = BTreeMap::from([
            ("event_type".to_owned(), "threat".to_owned()),
            ("src_ip".to_owned(), "1.2.3.4".to_owned()),
        ]);
        assert_eq!(
            entity_params(&rule, &entity),
            [("e0", "1.2.3.4".to_owned()), ("e1", "threat".to_owned())]
        );
    }

    #[test]
    fn alerts_are_identified_by_rule_and_entity() {
        let entity = |ip: &str| BTreeMap::from([("src_ip".to_owned(), ip.to_owned())]);
        assert_eq!(key("scan", &entity("1.2.3.4")), key("scan", &entity("1.2.3.4")));
        assert_ne!(key("scan", &entity("1.2.3.4")), key("scan", &entity("1.2.3.5")));
        assert_ne!(key("scan", &entity("1.2.3.4")), key("brute", &entity("1.2.3.4")));
        // A value cannot pretend to be two fields.
        let tricky = BTreeMap::from([("src_ip".to_owned(), "1\",\"user\":\"x".to_owned())]);
        let two =
            BTreeMap::from([("src_ip".to_owned(), "1".to_owned()), ("user".to_owned(), "x".to_owned())]);
        assert_ne!(key("r", &tricky), key("r", &two));
    }
}
