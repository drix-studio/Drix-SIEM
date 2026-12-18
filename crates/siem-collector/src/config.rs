//! Collector configuration, read from a TOML file. Secrets are not in it: the
//! file only says which file to read the password from.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, ensure};
use ipnet::IpNet;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
// A typo in a security setting should stop the service, not be ignored.
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Time zone for log lines that do not state one. Must match the gateway's.
    pub timezone: chrono_tz::Tz,
    /// Networks allowed to send logs. Syslog has no authentication, so this is the
    /// first line of defence. (UDP source addresses can still be forged.)
    pub allowed_senders: Vec<IpNet>,
    pub udp_listen: Option<SocketAddr>,
    pub tcp_listen: Option<SocketAddr>,
    pub tls: Option<Tls>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub batch: BatchConfig,
    pub spool: SpoolConfig,
    pub clickhouse: siem_clickhouse::Config,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    pub listen: SocketAddr,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    /// If set, clients must present a certificate signed by this CA.
    pub client_ca_file: Option<PathBuf>,
    /// Refuse senders that cannot do the post-quantum key exchange
    /// (X25519MLKEM768), instead of falling back to plain X25519.
    #[serde(default)]
    pub post_quantum_only: bool,
    /// File of revoked agent-certificate serials (agent sign-in). A revoked agent is
    /// refused. Only meaningful together with client_ca_file.
    pub revocation_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Sustained events per second for one sender, and the burst on top.
    pub events_per_second: u32,
    pub burst: u32,
    pub max_message_bytes: usize,
    pub max_connections: usize,
    pub idle_timeout_seconds: u64,
    /// Lines held in memory between the listeners and the parser.
    pub queue_length: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            events_per_second: 2_000,
            burst: 10_000,
            max_message_bytes: 64 * 1024,
            max_connections: 256,
            idle_timeout_seconds: 600,
            queue_length: 20_000,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BatchConfig {
    /// A batch is sent when any of these three limits is reached. ClickHouse
    /// prefers few large inserts; each insert creates a file on disk.
    pub max_events: usize,
    pub max_bytes: usize,
    pub max_delay_ms: u64,
}

impl Default for BatchConfig {
    fn default() -> Self {
        BatchConfig { max_events: 10_000, max_bytes: 8 * 1024 * 1024, max_delay_ms: 1_000 }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpoolConfig {
    /// Where batches wait while ClickHouse is unavailable.
    pub dir: PathBuf,
    #[serde(default = "default_spool_bytes")]
    pub max_bytes: u64,
}

fn default_spool_bytes() -> u64 {
    5 * 1024 * 1024 * 1024
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let config: Config = toml::from_str(&text).with_context(|| format!("in {}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            self.udp_listen.is_some() || self.tcp_listen.is_some() || self.tls.is_some(),
            "no listener configured: set udp_listen, tcp_listen or [tls]"
        );
        ensure!(!self.allowed_senders.is_empty(), "allowed_senders is empty, so every log would be rejected");
        ensure!(self.limits.events_per_second > 0 && self.limits.burst > 0, "rate limits must be above 0");
        ensure!(self.limits.max_message_bytes >= 1024, "max_message_bytes must be at least 1024");
        ensure!(self.limits.max_connections > 0, "max_connections must be above 0");
        ensure!(self.limits.queue_length > 0, "queue_length must be above 0");
        ensure!(self.batch.max_events > 0 && self.batch.max_bytes > 0, "batch limits must be above 0");
        Ok(())
    }
}

impl Limits {
    pub fn idle_timeout(&self) -> Duration {
        Duration::from_secs(self.idle_timeout_seconds)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn shipped_configs_are_valid() {
        for text in [
            include_str!("../../../deploy/config/collector.docker.toml"),
            include_str!("../../../deploy/config/collector.toml"),
        ] {
            toml::from_str::<Config>(text).unwrap().validate().unwrap();
        }
    }

    #[test]
    fn typos_are_rejected() {
        let text = include_str!("../../../deploy/config/collector.toml")
            .replace("allowed_senders", "alowed_senders");
        assert!(toml::from_str::<Config>(&text).is_err());
    }
}
