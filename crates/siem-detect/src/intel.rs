//! Country and blocklist data for IP addresses, downloaded from the internet.
//!
//! Each list is stored whole with a new `loaded_at`, and the dictionaries in
//! ClickHouse read only the newest copy of each list. A download that fails halfway
//! therefore never leaves half a list in use.

use std::io::Read;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use bytes::Bytes;
use chrono::{DateTime, Datelike, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use siem_clickhouse::ClickHouse;
use siem_tls::rustls::RootCertStore;

use crate::config::{Format, Intel, List};

/// No list we use is anywhere near this; a bigger answer is a mistake or an attack.
const MAX_DOWNLOAD: usize = 64 * 1024 * 1024;
const ROWS_PER_INSERT: usize = 200_000;
/// The country database comes out monthly.
const GEO_MAX_AGE: TimeDelta = TimeDelta::days(20);

pub struct Updater {
    config: Intel,
    clickhouse: ClickHouse,
    http: reqwest::Client,
}

#[derive(Serialize)]
struct GeoRow<'a> {
    network: &'a str,
    country: &'a str,
    loaded_at: &'a str,
}

#[derive(Serialize)]
struct ListRow<'a> {
    network: &'a str,
    list: &'a str,
    category: &'a str,
    loaded_at: &'a str,
}

#[derive(Deserialize)]
struct Loaded {
    list: String,
    loaded_at: String,
}

impl Updater {
    pub fn new(config: Intel, clickhouse: ClickHouse) -> anyhow::Result<Self> {
        // Public servers: TLS 1.3, post-quantum key exchange where they offer it,
        // and Mozilla's list of certificate authorities, so nothing depends on what
        // the container image happens to have installed.
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls = siem_tls::client_builder(siem_tls::KeyExchange::PreferPostQuantum)?
            .with_root_certificates(Arc::new(roots))
            .with_no_client_auth();
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(300))
            .user_agent(concat!("drix-siem/", env!("CARGO_PKG_VERSION")))
            // This service can reach ClickHouse on the internal network. A compromised
            // or spoofed blocklist server must not be able to redirect us inward: allow
            // a few hops, but only to public HTTPS addresses (a plain-http redirect to
            // an internal service, or to a cloud metadata address, is refused).
            .redirect(reqwest::redirect::Policy::custom(|attempt| {
                if attempt.previous().len() >= 5 {
                    return attempt.error("too many redirects");
                }
                match safe_redirect_target(attempt.url()) {
                    Ok(()) => attempt.follow(),
                    Err(why) => attempt.error(why),
                }
            }))
            .build()?;
        Ok(Updater { config, clickhouse, http })
    }

    /// Fetches what is out of date. Each source fails on its own.
    pub async fn update(&self, now: DateTime<Utc>) {
        let loaded = match self.loaded().await {
            Ok(loaded) => loaded,
            Err(error) => {
                tracing::warn!(%error, "cannot check the threat intelligence data");
                return;
            }
        };
        let age = |name: &str| {
            let newest =
                loaded.iter().find(|l| l.list == name).and_then(|l| crate::engine::parse_time(&l.loaded_at));
            newest.map_or(TimeDelta::MAX, |time| now - time)
        };
        let mut reload_intel = false;
        for list in &self.config.lists {
            let refresh = TimeDelta::from_std(self.config.refresh).unwrap_or(TimeDelta::hours(6));
            if age(&list.name) < refresh - TimeDelta::minutes(5) {
                continue;
            }
            match self.update_list(list, now).await {
                Ok(count) => {
                    tracing::info!(list = list.name, networks = count, "blocklist updated");
                    reload_intel = true;
                }
                Err(error) => {
                    tracing::warn!(list = list.name, error = format!("{error:#}"), "blocklist not updated")
                }
            }
        }
        if reload_intel {
            self.reload("siem.intel").await;
        }
        if age("geo") >= GEO_MAX_AGE {
            match self.update_geo(now).await {
                Ok(count) => {
                    tracing::info!(networks = count, "country database updated");
                    self.reload("siem.geo").await;
                }
                Err(error) => tracing::warn!(error = format!("{error:#}"), "country database not updated"),
            }
        }
    }

    /// When each list was last loaded. The country data counts as list "geo".
    async fn loaded(&self) -> Result<Vec<Loaded>, siem_clickhouse::Error> {
        let sql = "SELECT list, toString(max(loaded_at)) AS loaded_at FROM siem.intel_networks GROUP BY list
                   UNION ALL
                   SELECT 'geo' AS list, toString(max(loaded_at)) AS loaded_at FROM siem.geo_networks
                   HAVING count() > 0";
        self.clickhouse.select(sql, &[]).await
    }

    async fn reload(&self, dictionary: &str) {
        if let Err(error) = self.clickhouse.execute(&format!("SYSTEM RELOAD DICTIONARY {dictionary}")).await {
            tracing::warn!(dictionary, %error, "cannot reload; ClickHouse will within 15 minutes");
        }
    }

    async fn update_list(&self, list: &List, now: DateTime<Utc>) -> anyhow::Result<usize> {
        let body = self.download(&list.url).await?;
        let text = String::from_utf8_lossy(&body);
        let networks = match list.format {
            Format::Lines => parse_lines(&text),
            Format::SpamhausJson => parse_spamhaus(&text),
        };
        // An empty list is far more likely a broken download than a clean internet.
        ensure!(!networks.is_empty(), "the list is empty");
        let loaded_at = loaded_at(now);
        let rows = networks.iter().map(|network| ListRow {
            network,
            list: &list.name,
            category: &list.category,
            loaded_at: &loaded_at,
        });
        self.insert("siem.intel_networks", rows).await?;
        Ok(networks.len())
    }

    async fn update_geo(&self, now: DateTime<Utc>) -> anyhow::Result<usize> {
        // The file for this month can appear a few days late.
        let mut last_error = None;
        for months_back in 0..2 {
            let date = now - TimeDelta::days(31 * months_back);
            let url = self
                .config
                .geo_url
                .replace("{year}", &date.year().to_string())
                .replace("{month}", &format!("{:02}", date.month()));
            match self.download(&url).await {
                Ok(body) => {
                    let mut csv = String::new();
                    flate2::read::GzDecoder::new(body.as_ref())
                        .take(u64::try_from(MAX_DOWNLOAD * 4).unwrap_or(u64::MAX))
                        .read_to_string(&mut csv)
                        .context("unpacking")?;
                    let networks = parse_geo(&csv);
                    ensure!(
                        networks.len() > 1000,
                        "only {} networks: not a country database",
                        networks.len()
                    );
                    let loaded_at = loaded_at(now);
                    let rows = networks.iter().map(|(network, country)| GeoRow {
                        network,
                        country,
                        loaded_at: &loaded_at,
                    });
                    self.insert("siem.geo_networks", rows).await?;
                    return Ok(networks.len());
                }
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no download")))
    }

    async fn download(&self, url: &str) -> anyhow::Result<Bytes> {
        let mut response = self.http.get(url).send().await.with_context(|| format!("fetching {url}"))?;
        if !response.status().is_success() {
            bail!("{url} answered {}", response.status());
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            body.extend_from_slice(&chunk);
            ensure!(body.len() <= MAX_DOWNLOAD, "{url} sent more than {MAX_DOWNLOAD} bytes");
        }
        Ok(Bytes::from(body))
    }

    async fn insert<T: Serialize>(&self, table: &str, rows: impl Iterator<Item = T>) -> anyhow::Result<()> {
        let mut body = String::new();
        let mut count = 0;
        let batch = uuid::Uuid::new_v4();
        let mut part = 0;
        for row in rows {
            body.push_str(&serde_json::to_string(&row)?);
            body.push('\n');
            count += 1;
            if count == ROWS_PER_INSERT {
                self.clickhouse
                    .insert_ndjson(table, Bytes::from(std::mem::take(&mut body)), &format!("{batch}-{part}"))
                    .await?;
                (count, part) = (0, part + 1);
            }
        }
        if count > 0 {
            self.clickhouse.insert_ndjson(table, Bytes::from(body), &format!("{batch}-{part}")).await?;
        }
        Ok(())
    }
}

fn loaded_at(now: DateTime<Utc>) -> String {
    now.format("%Y-%m-%d %H:%M:%S").to_string()
}

/// A redirect may only go to a public HTTPS address. HTTP is refused because it is
/// not certificate-checked, and an IP literal in a private, loopback, link-local or
/// unique-local range is refused because it points at our own networks or at a cloud
/// metadata service. A hostname is allowed: TLS then proves it is really that server.
fn safe_redirect_target(url: &reqwest::Url) -> Result<(), &'static str> {
    if url.scheme() != "https" {
        return Err("redirect to a non-HTTPS address");
    }
    // host_str() keeps the brackets on an IPv6 literal; strip them before parsing.
    if let Some(host) = url.host_str() {
        let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
        if let Ok(ip) = host.parse::<std::net::IpAddr>()
            && is_internal(ip)
        {
            return Err("redirect to an internal address");
        }
    }
    Ok(())
}

/// True for addresses that point at our own networks or a cloud metadata service:
/// loopback, private (RFC 1918), link-local (incl. 169.254.169.254), unique-local
/// (fc00::/7) and the unspecified address. A hostname is not checked here: the
/// redirect must be HTTPS, so TLS proves the host is really who it claims to be.
fn is_internal(ip: std::net::IpAddr) -> bool {
    let ip = ip.to_canonical();
    if ip.is_loopback() || ip.is_unspecified() {
        return true;
    }
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_private() || v4.is_link_local() || v4.octets()[0] == 0,
        std::net::IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
    }
}

/// One address or network per line. `#` and `;` start comments, and anything after
/// the first word is ignored (some lists add notes there).
pub fn parse_lines(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let line = line.split(['#', ';']).next()?.trim();
            network(line.split_whitespace().next()?)
        })
        .collect()
}

/// Spamhaus DROP: `{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}` per line,
/// and a closing line with metadata.
pub fn parse_spamhaus(text: &str) -> Vec<String> {
    #[derive(Deserialize)]
    struct Entry {
        cidr: Option<String>,
    }
    text.lines()
        .filter_map(|line| serde_json::from_str::<Entry>(line).ok()?.cidr)
        .filter_map(|cidr| network(&cidr))
        .collect()
}

/// DB-IP Lite: `first,last,country`. Ranges become prefixes, because that is what
/// ClickHouse's IP dictionaries store.
pub fn parse_geo(csv: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in csv.lines() {
        let mut fields = line.split(',').map(|f| f.trim().trim_matches('"'));
        let (Some(first), Some(last), Some(country)) = (fields.next(), fields.next(), fields.next()) else {
            continue;
        };
        // ZZ: not assigned to any country.
        if country.len() != 2 || country == "ZZ" || !country.chars().all(|c| c.is_ascii_uppercase()) {
            continue;
        }
        let (Ok(first), Ok(last)) = (first.parse::<IpAddr>(), last.parse::<IpAddr>()) else { continue };
        let (first, last) = (as_u128(first), as_u128(last));
        if first > last {
            continue;
        }
        for (start, length) in range_to_prefixes(first, last) {
            out.push((format!("{}/{length}", Ipv6Addr::from(start)), country.to_owned()));
        }
    }
    out
}

/// `1.2.3.4`, `1.2.3.0/24` or `2001:db8::/32`, as an IPv6 prefix with the host part
/// cleared: IPv4 becomes `::ffff:1.2.3.0/120`.
pub fn network(text: &str) -> Option<String> {
    let (address, length) = match text.split_once('/') {
        Some((address, length)) => (address, Some(length.parse::<u8>().ok()?)),
        None => (text, None),
    };
    let address: IpAddr = address.parse().ok()?;
    let length = match (address, length) {
        (IpAddr::V4(_), Some(length)) if length <= 32 => 96 + length,
        (IpAddr::V4(_), None) => 128,
        (IpAddr::V6(_), Some(length)) if length <= 128 => length,
        (IpAddr::V6(_), None) => 128,
        _ => return None,
    };
    // A list that blocks a /0 or an IPv4 /1 would mark half the internet as bad.
    let minimum = if address.is_ipv4() { 96 + 8 } else { 16 };
    if length < minimum {
        return None;
    }
    let mask = if length == 0 { 0 } else { u128::MAX << (128 - u32::from(length)) };
    Some(format!("{}/{length}", Ipv6Addr::from(as_u128(address) & mask)))
}

fn as_u128(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(v4) => u128::from(v4.to_ipv6_mapped()),
        IpAddr::V6(v6) => u128::from(v6),
    }
}

/// The fewest prefixes that cover exactly `first..=last`.
fn range_to_prefixes(first: u128, last: u128) -> Vec<(u128, u32)> {
    let mut out = Vec::new();
    let mut start = first;
    loop {
        // The largest block that starts at `start` and does not pass `last`.
        let mut size = if start == 0 { 128 } else { start.trailing_zeros() };
        while size > 0 {
            let span = if size == 128 { u128::MAX } else { (1u128 << size) - 1 };
            if start.checked_add(span).is_some_and(|end| end <= last) {
                break;
            }
            size -= 1;
        }
        out.push((start, 128 - size));
        let span = if size == 128 { u128::MAX } else { (1u128 << size) - 1 };
        match start.checked_add(span).and_then(|end| end.checked_add(1)) {
            Some(next) if next <= last => start = next,
            _ => return out,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn redirects_may_only_go_to_public_https() {
        let ok = |u: &str| safe_redirect_target(&u.parse().unwrap()).is_ok();
        assert!(ok("https://cdn.example.com/list.txt"));
        assert!(ok("https://93.184.216.34/list.txt"));
        // Not HTTPS: a plain-http redirect is never certificate-checked.
        assert!(!ok("http://example.com/list.txt"));
        assert!(!ok("http://clickhouse:8123/"));
        // Internal / metadata addresses, even over HTTPS.
        for u in [
            "https://127.0.0.1/",
            "https://10.0.0.5/",
            "https://192.168.1.20/",
            "https://172.16.0.1/",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::1]/",
            "https://[fd00::1]/",
            "https://[fe80::1]/",
            "https://0.0.0.0/",
            "https://[::ffff:10.0.0.1]/",
        ] {
            assert!(!ok(u), "{u} should be refused");
        }
    }

    #[test]
    fn normalises_networks() {
        assert_eq!(network("1.2.3.4").unwrap(), "::ffff:1.2.3.4/128");
        assert_eq!(network("1.2.3.99/24").unwrap(), "::ffff:1.2.3.0/120");
        assert_eq!(network("2001:db8::1/32").unwrap(), "2001:db8::/32");
        for bad in ["", "1.2.3", "1.2.3.4/33", "0.0.0.0/0", "1.0.0.0/7", "::/0", "x/24", "1.2.3.4/x"] {
            assert!(network(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn reads_the_list_formats() {
        let lines = "# Feodo\n1.2.3.4\n\n5.6.7.0/24 ; note\nnonsense\n8.8.8.8 # dns\n";
        assert_eq!(parse_lines(lines), ["::ffff:1.2.3.4/128", "::ffff:5.6.7.0/120", "::ffff:8.8.8.8/128"]);
        let spamhaus = "{\"cidr\":\"1.10.16.0/20\",\"sblid\":\"SBL1\",\"rir\":\"apnic\"}\n\
                        {\"type\":\"metadata\",\"timestamp\":1,\"size\":2,\"records\":1}\n";
        assert_eq!(parse_spamhaus(spamhaus), ["::ffff:1.10.16.0/116"]);
    }

    #[test]
    fn turns_ranges_into_prefixes() {
        let csv = "1.0.0.0,1.0.0.255,AU\n1.0.1.0,1.0.3.255,CN\n2.0.0.0,2.0.0.0,ZZ\n2001:200::,2001:200:ffff:ffff:ffff:ffff:ffff:ffff,JP\nbad line\n";
        let got = parse_geo(csv);
        let want = [
            ("::ffff:1.0.0.0/120", "AU"),
            ("::ffff:1.0.1.0/120", "CN"),
            ("::ffff:1.0.2.0/119", "CN"),
            ("2001:200::/32", "JP"),
        ];
        let got: Vec<(&str, &str)> = got.iter().map(|(n, c)| (n.as_str(), c.as_str())).collect();
        assert_eq!(got, want);
    }

    #[test]
    fn prefixes_cover_ranges_exactly() {
        for (first, last) in [(0u128, 0), (5, 5), (3, 17), (0, 255), (1, u128::MAX - 1), (0, u128::MAX)] {
            let prefixes = range_to_prefixes(first, last);
            let mut next = first;
            for (start, length) in &prefixes {
                assert_eq!(*start, next, "{first}..{last}: gap or overlap");
                let span = if *length == 0 { u128::MAX } else { (1u128 << (128 - length)) - 1 };
                assert_eq!(start & span, 0, "not aligned");
                next = start.wrapping_add(span).wrapping_add(1);
            }
            assert_eq!(next, last.wrapping_add(1), "{first}..{last}: does not end at the last address");
        }
    }
}
