//! Detection rules, read from TOML files.
//!
//! A rule picks events with a ClickHouse condition (`where`), groups them, for
//! example per source address (`group_by`), and fires for every group that meets
//! `having` within `window`:
//!
//! ```toml
//! [[rule]]
//! id = "login-brute-force"
//! name = "Brute force against a login"
//! severity = "high"
//! window = "5m"
//! where = "event_category = 'authentication' AND outcome = 'failure'"
//! group_by = ["src_ip"]
//! having = "hits >= 10"
//! summary = "{hits} failed logins from {src_ip} in {window}"
//! ```
//!
//! `values` adds named aggregates that `having` and `summary` can use, such as
//! `ports = "uniqExact(dst_port)"`.
//!
//! The SQL in a rule is trusted: rule files belong to whoever runs the SIEM, like
//! its configuration. It still runs as a user that cannot change events, with
//! `readonly = 2`, so a mistake can at worst produce a wrong alert.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use serde::Deserialize;
use siem_schema::Severity;

use crate::duration::{format_duration, parse_duration};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    #[serde(default)]
    rule: Vec<RawRule>,
    /// Fires when a group first appears that was absent in a longer baseline.
    #[serde(default)]
    firstseen: Vec<RawFirstSeen>,
    /// Fires on connections that repeat at a regular interval (a C2 beacon).
    #[serde(default)]
    beacon: Vec<RawBeacon>,
    /// Fires when one kind of event is followed by another for the same key.
    #[serde(default)]
    sequence: Vec<RawSequence>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    id: String,
    name: String,
    severity: String,
    /// What it means and what to do about it. Shown with the alert.
    description: String,
    window: String,
    #[serde(rename = "where")]
    condition: String,
    #[serde(default)]
    group_by: Vec<String>,
    #[serde(default = "default_having")]
    having: String,
    #[serde(default)]
    values: BTreeMap<String, String>,
    summary: String,
    #[serde(default)]
    mitre: Vec<String>,
    /// Which time to match the window against: "timestamp" (the sender's own time,
    /// the default) or "ingested_at" (when the SIEM received it). Use ingested_at
    /// for rules that must not be dodged by backdating a plain-syslog line.
    #[serde(default)]
    match_on: Option<String>,
    #[serde(default = "yes")]
    enabled: bool,
}

fn default_having() -> String {
    "hits >= 1".to_owned()
}

fn yes() -> bool {
    true
}

/// A condition that will be pasted into a larger query must be a single, harmless
/// fragment: not empty, and without the ';' that could end the statement.
fn check_fragment(sql: &str, what: &str) -> anyhow::Result<()> {
    ensure!(!sql.trim().is_empty(), "{what} is empty");
    ensure!(!sql.contains(';'), "{what} must not contain ';'");
    Ok(())
}

/// The SQL for one group's columns, as a comma-separated list, validating the names.
fn group_exprs(names: &[String]) -> anyhow::Result<String> {
    ensure!(!names.is_empty(), "at least one group field is required");
    let mut exprs = Vec::new();
    for name in names {
        let field =
            Field::from_name(name).with_context(|| format!("unknown field {name:?} in group list"))?;
        exprs.push(field.sql());
    }
    Ok(exprs.join(", "))
}

/// Fires when a group (for example host + src_country) appears in the window that was
/// not seen anywhere in the longer `baseline` before it: a first-of-its-kind event.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFirstSeen {
    id: String,
    name: String,
    severity: String,
    description: String,
    window: String,
    /// How far back counts as "already known", e.g. "14d". Must exceed the window.
    baseline: String,
    #[serde(rename = "where")]
    condition: String,
    group_by: Vec<String>,
    summary: String,
    #[serde(default)]
    mitre: Vec<String>,
    #[serde(default = "yes")]
    enabled: bool,
}

impl RawFirstSeen {
    fn into_raw(self) -> anyhow::Result<RawRule> {
        check_fragment(&self.condition, "where")?;
        let window = parse_duration(&self.window).map_err(anyhow::Error::msg).context("window")?;
        let baseline = parse_duration(&self.baseline).map_err(anyhow::Error::msg).context("baseline")?;
        ensure!(baseline > window, "baseline must be longer than window");
        let exprs = group_exprs(&self.group_by)?;
        let (window_s, total_s) = (window.as_secs(), window.as_secs() + baseline.as_secs());
        // Keep events whose group never appeared in [now-window-baseline, now-window).
        let condition = format!(
            "({c}) AND ({exprs}) NOT IN (SELECT {exprs} FROM siem.events \
             WHERE timestamp < now() - INTERVAL {window_s} SECOND \
             AND timestamp >= now() - INTERVAL {total_s} SECOND AND ({c}))",
            c = self.condition,
        );
        Ok(RawRule {
            id: self.id,
            name: self.name,
            severity: self.severity,
            description: self.description,
            window: self.window,
            condition,
            group_by: self.group_by,
            having: default_having(),
            values: BTreeMap::new(),
            summary: self.summary,
            mitre: self.mitre,
            match_on: None,
            enabled: self.enabled,
        })
    }
}

/// Fires on a group whose events repeat at a steady interval — the signature of a
/// command-and-control beacon. Needs `min_hits` connections whose average gap is in
/// [`min_interval`, `max_interval`] with a jitter (stddev/mean of the gaps) at most
/// `max_jitter`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBeacon {
    id: String,
    name: String,
    severity: String,
    description: String,
    window: String,
    #[serde(rename = "where")]
    condition: String,
    group_by: Vec<String>,
    min_hits: u64,
    min_interval: String,
    max_interval: String,
    max_jitter: f64,
    summary: String,
    #[serde(default)]
    mitre: Vec<String>,
    #[serde(default = "yes")]
    enabled: bool,
}

impl RawBeacon {
    fn into_raw(self) -> anyhow::Result<RawRule> {
        check_fragment(&self.condition, "where")?;
        let lo = parse_duration(&self.min_interval).map_err(anyhow::Error::msg).context("min_interval")?;
        let hi = parse_duration(&self.max_interval).map_err(anyhow::Error::msg).context("max_interval")?;
        ensure!(hi >= lo, "max_interval must be at least min_interval");
        ensure!(self.min_hits >= 3, "min_hits must be at least 3 (two gaps are needed)");
        ensure!((0.0..=2.0).contains(&self.max_jitter), "max_jitter must be between 0 and 2");
        let _ = group_exprs(&self.group_by)?;
        // The gaps between consecutive connections, in seconds (the leading 0 dropped).
        let gaps = "arraySlice(arrayDifference(arraySort(groupArray(toUnixTimestamp(timestamp)))), 2)";
        let (lo, hi, min) = (lo.as_secs(), hi.as_secs(), self.min_hits);
        let values = BTreeMap::from([
            ("beacon_interval".to_owned(), format!("if(count() >= {min}, round(arrayReduce('avg', {gaps}), 1), 0)")),
            (
                "beacon_jitter".to_owned(),
                format!(
                    "if(count() >= {min}, round(arrayReduce('stddevPop', {gaps}) / arrayReduce('avg', {gaps}), 3), 999)"
                ),
            ),
        ]);
        let having = format!(
            "hits >= {min} AND beacon_interval >= {lo} AND beacon_interval <= {hi} AND beacon_jitter <= {}",
            self.max_jitter,
        );
        Ok(RawRule {
            id: self.id,
            name: self.name,
            severity: self.severity,
            description: self.description,
            window: self.window,
            condition: self.condition,
            group_by: self.group_by,
            having,
            values,
            summary: self.summary,
            mitre: self.mitre,
            match_on: None,
            enabled: self.enabled,
        })
    }
}

/// Fires when, within the window and for the same `join` key, at least `first_min`
/// events matching `first` are followed by an event matching `then` — for example
/// many failed logins and then a success from one address.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSequence {
    id: String,
    name: String,
    severity: String,
    description: String,
    window: String,
    join: Vec<String>,
    first: String,
    first_min: u64,
    then: String,
    summary: String,
    #[serde(default)]
    mitre: Vec<String>,
    #[serde(default = "yes")]
    enabled: bool,
}

impl RawSequence {
    fn into_raw(self) -> anyhow::Result<RawRule> {
        check_fragment(&self.first, "first")?;
        check_fragment(&self.then, "then")?;
        ensure!(self.first_min >= 1, "first_min must be at least 1");
        let _ = group_exprs(&self.join)?;
        let (first, then) = (&self.first, &self.then);
        let condition = format!("(({first})) OR (({then}))");
        let values =
            BTreeMap::from([("attempts".to_owned(), format!("countIf({first})"))]);
        // The `then` must come after the first `first`: a real sequence, not a success
        // that merely happened to share the window with unrelated failures.
        let having = format!(
            "attempts >= {} AND countIf({then}) >= 1 AND minIf(timestamp, {then}) > minIf(timestamp, {first})",
            self.first_min,
        );
        Ok(RawRule {
            id: self.id,
            name: self.name,
            severity: self.severity,
            description: self.description,
            window: self.window,
            condition,
            group_by: self.join,
            having,
            values,
            summary: self.summary,
            mitre: self.mitre,
            match_on: None,
            enabled: self.enabled,
        })
    }
}

/// Event fields a rule may group by. Each becomes part of what an alert is about
/// (its entity), and of the link to the matching events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    SrcIp,
    DstIp,
    DstPort,
    User,
    Host,
    EventType,
    Process,
    SourceType,
    SrcCountry,
    DstCountry,
}

/// Two-letter country of an address, from the `siem.geo` dictionary (needs threat
/// intelligence enabled); '' for private, unknown or missing addresses.
const SRC_COUNTRY: &str =
    "if(src_ip IS NULL, '', dictGetOrDefault('siem.geo', 'country', tuple(assumeNotNull(src_ip)), ''))";
const DST_COUNTRY: &str =
    "if(dst_ip IS NULL, '', dictGetOrDefault('siem.geo', 'country', tuple(assumeNotNull(dst_ip)), ''))";

impl Field {
    pub fn name(self) -> &'static str {
        match self {
            Field::SrcIp => "src_ip",
            Field::DstIp => "dst_ip",
            Field::DstPort => "dst_port",
            Field::User => "user",
            Field::Host => "host",
            Field::EventType => "event_type",
            Field::Process => "process",
            Field::SourceType => "source_type",
            Field::SrcCountry => "src_country",
            Field::DstCountry => "dst_country",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        [
            Field::SrcIp,
            Field::DstIp,
            Field::DstPort,
            Field::User,
            Field::Host,
            Field::EventType,
            Field::Process,
            Field::SourceType,
            Field::SrcCountry,
            Field::DstCountry,
        ]
        .into_iter()
        .find(|field| field.name() == name)
    }

    /// The value as text. IPv4 addresses are stored as ::ffff:a.b.c.d; people
    /// expect a.b.c.d.
    pub fn sql(self) -> &'static str {
        match self {
            Field::SrcIp => "replaceRegexpOne(toString(src_ip), '^::ffff:', '')",
            Field::DstIp => "replaceRegexpOne(toString(dst_ip), '^::ffff:', '')",
            Field::DstPort => "toString(dst_port)",
            Field::User => "user",
            Field::Host => "host",
            Field::EventType => "event_type",
            Field::Process => "process",
            Field::SourceType => "source_type",
            Field::SrcCountry => SRC_COUNTRY,
            Field::DstCountry => DST_COUNTRY,
        }
    }

    /// Events without this field do not belong to any group.
    fn present(self) -> &'static str {
        match self {
            Field::SrcIp => "src_ip IS NOT NULL",
            Field::DstIp => "dst_ip IS NOT NULL",
            Field::DstPort => "dst_port IS NOT NULL",
            Field::User => "user != ''",
            Field::Host => "host != ''",
            Field::EventType => "event_type != ''",
            Field::Process => "process != ''",
            Field::SourceType => "source_type != ''",
            Field::SrcCountry => "src_ip IS NOT NULL",
            Field::DstCountry => "dst_ip IS NOT NULL",
        }
    }
}

/// Names a rule's `values` cannot take: they would hide columns or our aliases.
const RESERVED: &[&str] = &[
    "hits",
    "first_seen",
    "last_seen",
    "event_ids",
    "window",
    "timestamp",
    "ingested_at",
    "sender_ip",
    "transport",
    "host",
    "source_type",
    "event_category",
    "event_type",
    "severity",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "user",
    "process",
    "action",
    "outcome",
    "message",
    "raw",
    "parse_status",
    "tags",
    "attributes",
    "event_id",
];

#[derive(Debug, Clone)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub severity: Severity,
    pub description: String,
    pub window: Duration,
    pub condition: String,
    pub group_by: Vec<Field>,
    pub having: String,
    pub values: BTreeMap<String, String>,
    pub summary: String,
    pub mitre: Vec<String>,
    /// The event-time column the window is matched against; see RawRule::match_on.
    pub time_column: &'static str,
}

impl Rule {
    fn from_raw(raw: RawRule) -> anyhow::Result<Self> {
        let valid_id = !raw.id.is_empty()
            && raw.id.len() <= 64
            && raw.id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        ensure!(valid_id, "id {:?}: use 1-64 lowercase letters, digits and '-'", raw.id);
        ensure!(!raw.name.trim().is_empty(), "name is empty");
        let severity = Severity::from_name(&raw.severity).with_context(|| {
            format!("severity {:?}: use info, low, medium, high or critical", raw.severity)
        })?;
        let window = parse_duration(&raw.window).map_err(anyhow::Error::msg).context("window")?;
        for (what, sql) in [("where", &raw.condition), ("having", &raw.having)] {
            ensure!(!sql.trim().is_empty(), "{what} is empty");
            // One statement only. Nothing else in the query can be cut short.
            ensure!(!sql.contains(';'), "{what} must not contain ';'");
        }
        let mut group_by = Vec::new();
        for name in &raw.group_by {
            let field = Field::from_name(name).with_context(|| {
                format!("group_by {name:?}: use src_ip, dst_ip, dst_port, user, host, event_type, process, source_type, src_country or dst_country")
            })?;
            ensure!(!group_by.contains(&field), "group_by names {name} twice");
            group_by.push(field);
        }
        for (name, sql) in &raw.values {
            let valid = !name.is_empty()
                && name.len() <= 32
                && name.chars().all(|c| c.is_ascii_lowercase() || c == '_')
                && !RESERVED.contains(&name.as_str());
            ensure!(valid, "value name {name:?}: use lowercase letters and '_', and not a column name");
            ensure!(
                !sql.trim().is_empty() && !sql.contains(';'),
                "value {name}: give an expression without ';'"
            );
        }
        let time_column = match raw.match_on.as_deref() {
            None | Some("timestamp") => "timestamp",
            Some("ingested_at") => "ingested_at",
            Some(other) => bail!("match_on {other:?}: use \"timestamp\" or \"ingested_at\""),
        };
        let rule = Rule {
            id: raw.id,
            name: raw.name.trim().to_owned(),
            severity,
            // Lines in the file are wrapped for the editor, not for the reader.
            description: raw.description.split_whitespace().collect::<Vec<_>>().join(" "),
            window,
            condition: raw.condition,
            group_by,
            having: raw.having,
            values: raw.values,
            summary: raw.summary,
            mitre: raw.mitre,
            time_column,
        };
        rule.check_summary()?;
        Ok(rule)
    }

    /// Every `{name}` in the summary must be something the rule produces.
    fn check_summary(&self) -> anyhow::Result<()> {
        let mut rest = self.summary.as_str();
        while let Some((_, after)) = rest.split_once('{') {
            let (name, after) = after.split_once('}').context("summary has a '{' without '}'")?;
            let known = ["hits", "window"].contains(&name)
                || self.group_by.iter().any(|f| f.name() == name)
                || self.values.contains_key(name);
            ensure!(known, "summary uses {{{name}}}, which this rule does not produce");
            rest = after;
        }
        Ok(())
    }

    /// Finds the groups that meet the rule between `{from}` and `{to}`.
    pub fn query(&self) -> String {
        let mut columns: Vec<String> =
            self.group_by.iter().enumerate().map(|(i, field)| format!("{} AS g{i}", field.sql())).collect();
        let tc = self.time_column;
        columns.extend([
            "count() AS hits".to_owned(),
            format!("min({tc}) AS first_seen"),
            format!("max({tc}) AS last_seen"),
            "groupArray(20)(event_id) AS event_ids".to_owned(),
        ]);
        columns.extend(self.values.iter().map(|(name, sql)| format!("({sql}) AS {name}")));
        let group_by = if self.group_by.is_empty() {
            String::new()
        } else {
            let names: Vec<String> = (0..self.group_by.len()).map(|i| format!("g{i}")).collect();
            format!(" GROUP BY {}", names.join(", "))
        };
        format!(
            "SELECT {} FROM siem.events WHERE {}{group_by} HAVING ({}) ORDER BY hits DESC LIMIT 100",
            columns.join(", "),
            self.filter(),
            self.having,
        )
    }

    /// Counts the events of one group, from when its alert started until `{to}`.
    /// The group's values are the parameters `e0`, `e1`, ...
    pub fn count_query(&self) -> String {
        let mut filter = self.filter();
        for (i, field) in self.group_by.iter().enumerate() {
            filter.push_str(&format!(" AND {} = {{e{i}:String}}", field.sql()));
        }
        let tc = self.time_column;
        format!(
            "SELECT count() AS hits, min({tc}) AS first_seen, max({tc}) AS last_seen, \
             groupArray(20)(event_id) AS event_ids FROM siem.events WHERE {filter}"
        )
    }

    fn filter(&self) -> String {
        let tc = self.time_column;
        let mut parts = vec![
            format!("{tc} >= {{from:DateTime64(3, 'UTC')}}"),
            format!("{tc} < {{to:DateTime64(3, 'UTC')}}"),
            format!("({})", self.condition),
        ];
        parts.extend(self.group_by.iter().map(|field| field.present().to_owned()));
        parts.join(" AND ")
    }

    /// Fills in the summary. `values` holds the group fields and the rule's values.
    pub fn render(&self, hits: u64, values: &BTreeMap<String, String>) -> String {
        let mut out = String::new();
        let mut rest = self.summary.as_str();
        while let Some((before, after)) = rest.split_once('{') {
            out.push_str(before);
            let Some((name, after)) = after.split_once('}') else { break };
            match name {
                "hits" => out.push_str(&hits.to_string()),
                "window" => out.push_str(&format_duration(self.window)),
                name => out.push_str(values.get(name).map_or("?", String::as_str)),
            }
            rest = after;
        }
        out.push_str(rest);
        out
    }
}

/// Reads every `*.toml` in `dir`. A broken rule stops the whole load: better to
/// notice at once than to run without it.
pub fn load(dir: &Path) -> anyhow::Result<Vec<Rule>> {
    let mut paths: Vec<_> = std::fs::read_dir(dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| path.extension().is_some_and(|ext| ext == "toml"))
        .collect();
    paths.sort();
    let mut rules = Vec::new();
    let mut ids = HashSet::new();
    for path in paths {
        let text = std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
        rules.extend(parse(&text).with_context(|| format!("in {}", path.display()))?);
    }
    for rule in &rules {
        if !ids.insert(rule.id.clone()) {
            bail!("two rules have the id {}", rule.id);
        }
    }
    Ok(rules)
}

/// The enabled rules in one file.
pub fn parse(text: &str) -> anyhow::Result<Vec<Rule>> {
    let file: RuleFile = toml::from_str(text)?;
    let mut rules = Vec::new();
    for raw in file.rule {
        if !raw.enabled {
            continue;
        }
        let id = raw.id.clone();
        rules.push(Rule::from_raw(raw).with_context(|| format!("rule {id}"))?);
    }
    // The new kinds expand to an ordinary rule, then go through the same checks.
    for raw in file.firstseen {
        if !raw.enabled {
            continue;
        }
        let id = raw.id.clone();
        let rule = raw.into_raw().and_then(Rule::from_raw).with_context(|| format!("first-seen rule {id}"))?;
        rules.push(rule);
    }
    for raw in file.beacon {
        if !raw.enabled {
            continue;
        }
        let id = raw.id.clone();
        let rule = raw.into_raw().and_then(Rule::from_raw).with_context(|| format!("beacon rule {id}"))?;
        rules.push(rule);
    }
    for raw in file.sequence {
        if !raw.enabled {
            continue;
        }
        let id = raw.id.clone();
        let rule = raw.into_raw().and_then(Rule::from_raw).with_context(|| format!("sequence rule {id}"))?;
        rules.push(rule);
    }
    Ok(rules)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const SCAN: &str = r#"
        [[rule]]
        id = "port-scan"
        name = "Port scan"
        severity = "medium"
        description = "One address tried many ports."
        window = "5m"
        where = "action = 'blocked'"
        group_by = ["src_ip"]
        values = { ports = "uniqExact(dst_port)" }
        having = "ports >= 20"
        summary = "{src_ip} tried {ports} ports in {window} ({hits} attempts)"
        mitre = ["T1046"]
    "#;

    #[test]
    fn builds_queries_and_summaries() {
        let rules = parse(SCAN).unwrap();
        let rule = &rules[0];
        assert_eq!((rule.severity, rule.window.as_secs()), (Severity::Medium, 300));
        let query = rule.query();
        assert!(
            query.contains("(action = 'blocked') AND src_ip IS NOT NULL GROUP BY g0 HAVING (ports >= 20)")
        );
        assert!(query.contains("(uniqExact(dst_port)) AS ports"));
        assert!(
            rule.count_query().contains("replaceRegexpOne(toString(src_ip), '^::ffff:', '') = {e0:String}")
        );

        let values =
            BTreeMap::from([("src_ip".to_owned(), "1.2.3.4".to_owned()), ("ports".into(), "31".into())]);
        assert_eq!(rule.render(40, &values), "1.2.3.4 tried 31 ports in 5m (40 attempts)");
    }

    #[test]
    fn rejects_mistakes() {
        let chain = |from: &str, to: &str| format!("{:#}", parse(&SCAN.replace(from, to)).unwrap_err());
        assert!(chain("\"port-scan\"", "\"Port Scan\"").contains("id"));
        assert!(chain("\"medium\"", "\"severe\"").contains("severity"));
        assert!(chain("\"5m\"", "\"5 minutes\"").contains("window"));
        assert!(chain("[\"src_ip\"]", "[\"password\"]").contains("group_by"));
        assert!(chain("ports >= 20", "ports >= 20; DROP TABLE x").contains(';'));
        assert!(chain("{ports} ports", "{port} ports").contains("{port}"));
        assert!(chain("ports =", "user =").contains("value name"));
        assert!(parse("[[rule]]\nid = \"x\"").is_err());
        // Disabled rules are skipped, even if they are not finished.
        assert!(parse(&SCAN.replace("mitre", "enabled = false\nmitre")).unwrap().is_empty());
    }

    #[test]
    fn match_on_switches_the_window_column() {
        let rule = parse(
            &SCAN.replace("mitre = [\"T1046\"]", "match_on = \"ingested_at\"\n        mitre = [\"T1046\"]"),
        )
        .unwrap()
        .remove(0);
        assert_eq!(rule.time_column, "ingested_at");
        let q = rule.query();
        assert!(q.contains("ingested_at >= {from") && q.contains("min(ingested_at) AS first_seen"), "{q}");
        assert!(!q.contains("timestamp >= {from"), "window must not use the sender's time");
        assert!(rule.count_query().contains("ingested_at < {to"));
        // An invalid value is refused.
        let bad = format!(
            "{:#}",
            parse(&SCAN.replace("\"medium\"", "\"medium\"\n        match_on = \"yesterday\"")).unwrap_err()
        );
        assert!(bad.contains("match_on"), "{bad}");
    }

    #[test]
    fn first_seen_checks_against_a_baseline() {
        let rule = parse(
            "[[firstseen]]\nid = \"new-country\"\nname = \"x\"\nseverity = \"medium\"\ndescription = \"x\"\n\
             window = \"15m\"\nbaseline = \"21d\"\nwhere = \"outcome = 'success'\"\n\
             group_by = [\"host\", \"src_country\"]\nsummary = \"{host} from {src_country}\"",
        )
        .unwrap()
        .remove(0);
        let q = rule.query();
        assert!(q.contains("NOT IN (SELECT"), "{q}");
        // Baseline ends at the window start (900s) and reaches back window+baseline
        // (900 + 21*86400 = 1_815_300s).
        assert!(q.contains("INTERVAL 900 SECOND") && q.contains("INTERVAL 1815300 SECOND"), "{q}");
        assert!(q.contains("dictGetOrDefault('siem.geo'"), "country field expands to a geo lookup");
    }

    #[test]
    fn beacon_measures_interval_and_jitter() {
        let rule = parse(
            "[[beacon]]\nid = \"c2\"\nname = \"x\"\nseverity = \"high\"\ndescription = \"x\"\nwindow = \"2h\"\n\
             where = \"event_type = 'connection_opened'\"\ngroup_by = [\"host\", \"dst_ip\"]\n\
             min_hits = 8\nmin_interval = \"20s\"\nmax_interval = \"1h\"\nmax_jitter = 0.12\n\
             summary = \"{host} to {dst_ip} every {beacon_interval}s ({beacon_jitter})\"",
        )
        .unwrap()
        .remove(0);
        let q = rule.query();
        assert!(q.contains("arrayDifference(arraySort(groupArray(toUnixTimestamp(timestamp))))"), "{q}");
        assert!(q.contains("hits >= 8") && q.contains("beacon_interval >= 20") && q.contains("beacon_interval <= 3600"));
        assert!(q.contains("beacon_jitter <= 0.12"), "{q}");
    }

    #[test]
    fn sequence_requires_order() {
        let rule = parse(
            "[[sequence]]\nid = \"bfs\"\nname = \"x\"\nseverity = \"critical\"\ndescription = \"x\"\n\
             window = \"15m\"\njoin = [\"src_ip\"]\nfirst = \"outcome = 'failure'\"\nfirst_min = 8\n\
             then = \"outcome = 'success'\"\nsummary = \"{src_ip} after {attempts}\"",
        )
        .unwrap()
        .remove(0);
        let q = rule.query();
        assert!(q.contains("countIf(outcome = 'success') >= 1"), "{q}");
        assert!(q.contains("minIf(timestamp, outcome = 'success') > minIf(timestamp, outcome = 'failure')"), "{q}");
        assert!(q.contains("(countIf(outcome = 'failure')) AS attempts"), "{q}");
    }

    #[test]
    fn new_kinds_reject_mistakes() {
        let base = "[[beacon]]\nid = \"c2\"\nname = \"x\"\nseverity = \"high\"\ndescription = \"x\"\nwindow = \"2h\"\n\
             where = \"1\"\ngroup_by = [\"host\"]\nmin_hits = 8\nmin_interval = \"20s\"\nmax_interval = \"1h\"\nmax_jitter = 0.12\nsummary = \"{host}\"";
        assert!(format!("{:#}", parse(&base.replace("min_hits = 8", "min_hits = 2")).unwrap_err()).contains("min_hits"));
        assert!(format!("{:#}", parse(&base.replace("where = \"1\"", "where = \"a; DROP\"")).unwrap_err()).contains(';'));
        let fs = "[[firstseen]]\nid = \"x\"\nname = \"x\"\nseverity = \"low\"\ndescription = \"x\"\nwindow = \"15m\"\nbaseline = \"5m\"\nwhere = \"1\"\ngroup_by = [\"host\"]\nsummary = \"{host}\"";
        assert!(format!("{:#}", parse(fs).unwrap_err()).contains("baseline"), "baseline must exceed window");
    }

    #[test]
    fn shipped_rules_are_valid() {
        let rules = load(Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/rules"))).unwrap();
        assert!(rules.len() >= 10, "{}", rules.len());
        for rule in &rules {
            assert!(!rule.description.is_empty(), "{}", rule.id);
            assert!(!rule.description.contains('\n'), "{}: one paragraph", rule.id);
        }
    }
}
