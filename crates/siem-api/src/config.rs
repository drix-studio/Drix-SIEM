use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::Context;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    /// TLS is mandatory: session cookies and passwords travel over this port.
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    /// SQLite file with users, sessions and the audit log.
    pub database: PathBuf,
    /// The built frontend (`web/dist`).
    pub web_dir: PathBuf,
    /// Reverse proxies (Envoy) whose `x-siem-client-ip` header is believed. Leave
    /// empty when browsers connect to the API directly.
    #[serde(default)]
    pub trusted_proxies: Vec<IpAddr>,
    /// Agent installers offered on the Devices page. Leave out to offer none.
    pub agents: Option<crate::agents::AgentsConfig>,
    pub clickhouse: siem_clickhouse::Config,
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("in {}", path.display()))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    #[test]
    fn shipped_configs_are_valid() {
        for text in [
            include_str!("../../../deploy/config/api.docker.toml"),
            include_str!("../../../deploy/config/api.toml"),
        ] {
            toml::from_str::<super::Config>(text).unwrap();
        }
    }
}
