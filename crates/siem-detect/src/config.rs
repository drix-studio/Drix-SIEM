//! Detection configuration, read from a TOML file. The password is not in it, only
//! the path of the file that holds it.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use serde::Deserialize;

use crate::duration::parse_duration;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Folder with the rule files (`*.toml`).
    pub rules_dir: PathBuf,
    /// How often every rule runs.
    #[serde(default = "default_interval", deserialize_with = "duration")]
    pub interval: Duration,
    #[serde(default)]
    pub quiet_devices: QuietDevices,
    #[serde(default)]
    pub intel: Intel,
    pub clickhouse: siem_clickhouse::Config,
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("in {}", path.display()))
    }
}

fn default_interval() -> Duration {
    Duration::from_secs(60)
}

/// An alert when a device that normally sends logs stops. That is how a crashed
/// server, a pulled cable, or an attacker who turned logging off shows up.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct QuietDevices {
    pub enabled: bool,
    /// Agents report every 15 minutes even when nothing happens.
    #[serde(deserialize_with = "duration")]
    pub agent_after: Duration,
    /// Other devices only count if they sent something in at least `regular_hours`
    /// of the last 24 hours; a printer that logs twice a week is not "quiet".
    #[serde(deserialize_with = "duration")]
    pub device_after: Duration,
    pub regular_hours: u32,
}

impl Default for QuietDevices {
    fn default() -> Self {
        QuietDevices {
            enabled: true,
            agent_after: Duration::from_secs(45 * 60),
            device_after: Duration::from_secs(2 * 3600),
            regular_hours: 12,
        }
    }
}

/// Country and blocklist data from the internet.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Intel {
    pub enabled: bool,
    /// DB-IP Lite country database; `{year}` and `{month}` are filled in.
    pub geo_url: String,
    /// How often the blocklists are fetched again.
    #[serde(deserialize_with = "duration")]
    pub refresh: Duration,
    pub lists: Vec<List>,
}

impl Default for Intel {
    fn default() -> Self {
        let list = |name: &str, category: &str, format: Format, url: &str| List {
            name: name.to_owned(),
            category: category.to_owned(),
            format,
            url: url.to_owned(),
        };
        Intel {
            enabled: true,
            geo_url: "https://download.db-ip.com/free/dbip-country-lite-{year}-{month}.csv.gz".to_owned(),
            refresh: Duration::from_secs(6 * 3600),
            lists: vec![
                list(
                    "spamhaus_drop",
                    "malicious",
                    Format::SpamhausJson,
                    "https://www.spamhaus.org/drop/drop_v4.json",
                ),
                list(
                    "spamhaus_drop_v6",
                    "malicious",
                    Format::SpamhausJson,
                    "https://www.spamhaus.org/drop/drop_v6.json",
                ),
                list(
                    "feodo",
                    "botnet",
                    Format::Lines,
                    "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
                ),
                list("cins", "scanner", Format::Lines, "https://cinsscore.com/list/ci-badguys.txt"),
                list("tor_exit", "tor", Format::Lines, "https://check.torproject.org/torbulkexitlist"),
            ],
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct List {
    /// Shown in the web page; letters, digits and `_`.
    pub name: String,
    /// What being listed means: malicious, botnet, scanner, tor, ...
    pub category: String,
    pub format: Format,
    pub url: String,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    /// One address or network per line; `#` and `;` start comments.
    Lines,
    /// Spamhaus DROP: one JSON object per line with a `cidr` field.
    SpamhausJson,
}

fn duration<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Duration, D::Error> {
    let text = String::deserialize(deserializer)?;
    parse_duration(&text).map_err(serde::de::Error::custom)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    #[test]
    fn shipped_configs_are_valid() {
        for text in [
            include_str!("../../../deploy/config/detect.docker.toml"),
            include_str!("../../../deploy/config/detect.toml"),
        ] {
            toml::from_str::<super::Config>(text).unwrap();
        }
    }
}
