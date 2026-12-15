//! The common event schema.
//!
//! Every log line, whatever its origin, becomes exactly one [`Event`]. The
//! struct mirrors the ClickHouse table in
//! `deploy/clickhouse/migrations/0001_events.sql`; if you change one, change the
//! other (the collector inserts with unknown-field checking on, so a mismatch
//! fails loudly instead of dropping data).
//!
//! The naming is inspired by the Elastic Common Schema (ECS) but flat and much
//! smaller. Anything a source sends that has no column goes into `attributes`,
//! so normalisation never throws information away.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};

use chrono::{DateTime, Utc};
use serde::{Serialize, Serializer};
use uuid::Uuid;

/// Declares a fieldless enum together with its wire name, so the Rust variant,
/// the ClickHouse string and `ALL` can never drift apart.
macro_rules! string_enum {
    ($(#[$meta:meta])* $name:ident { $($(#[$vmeta:meta])* $variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum $name { $($(#[$vmeta])* $variant),+ }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            pub fn as_str(self) -> &'static str {
                match self { $($name::$variant => $text),+ }
            }

            /// Inverse of [`Self::as_str`]. Used to validate user input.
            pub fn from_name(name: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|v| v.as_str() == name)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(self.as_str())
            }
        }
    };
}

string_enum! {
    /// One severity scale for all sources. Variants are ordered, and the
    /// position (1..=5) is the number stored in the ClickHouse `Enum8`.
    Severity {
        Info => "info",
        Low => "low",
        Medium => "medium",
        High => "high",
        Critical => "critical",
    }
}

impl Severity {
    /// The numeric value used by the ClickHouse `Enum8`.
    pub fn level(self) -> u8 {
        self as u8 + 1
    }

    /// Syslog severities run backwards: 0 = emergency, 7 = debug.
    pub fn from_syslog(level: u8) -> Self {
        match level {
            0..=2 => Severity::Critical,
            3 => Severity::Medium,
            4 => Severity::Low,
            _ => Severity::Info,
        }
    }

    /// CEF severities run 0 (lowest) to 10 (highest).
    pub fn from_cef(level: u8) -> Self {
        match level {
            0..=1 => Severity::Info,
            2..=3 => Severity::Low,
            4..=6 => Severity::Medium,
            7..=8 => Severity::High,
            _ => Severity::Critical,
        }
    }
}

string_enum! {
    /// What kind of thing happened. Deliberately a short list: detection rules
    /// filter on it, so it has to mean the same thing for every source.
    Category {
        /// Users and groups created, changed or deleted.
        Account => "account",
        Authentication => "authentication",
        Configuration => "configuration",
        IntrusionDetection => "intrusion_detection",
        Network => "network",
        System => "system",
        Vpn => "vpn",
        Wireless => "wireless",
        Unknown => "unknown",
    }
}

string_enum! {
    /// What the reporting device did about it.
    Action {
        Allowed => "allowed",
        Blocked => "blocked",
        Detected => "detected",
        None => "",
    }
}

string_enum! {
    /// Whether the attempted operation succeeded (mostly for authentication).
    Outcome {
        Success => "success",
        Failure => "failure",
        Unknown => "unknown",
    }
}

string_enum! {
    /// How much of the line we understood. Searching for anything other than
    /// `parsed` shows you exactly which log formats still need a parser.
    ParseStatus {
        /// A format-specific parser recognised the line.
        Parsed => "parsed",
        /// The syslog envelope was valid but the message body is unknown.
        Partial => "partial",
        /// Not recognisable as syslog at all. Only `raw` is meaningful.
        Unparsed => "unparsed",
    }
}

string_enum! {
    /// How the event reached the collector. Plain UDP and TCP are not
    /// authenticated, so treat `host` on those with suspicion.
    Transport {
        Udp => "udp",
        Tcp => "tcp",
        Tls => "tls",
    }
}

/// One normalised event: one row in `siem.events`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Event {
    /// UUIDv7, so ids are roughly time-ordered.
    pub event_id: Uuid,
    /// When it happened, according to the source (always UTC).
    #[serde(serialize_with = "clickhouse_time")]
    pub timestamp: DateTime<Utc>,
    /// When the collector received it. Trust this one over `timestamp`.
    #[serde(serialize_with = "clickhouse_time")]
    pub ingested_at: DateTime<Utc>,
    /// The network peer that delivered the line. Unlike `host`, this is
    /// observed by us and not claimed by the sender (still spoofable over UDP).
    #[serde(serialize_with = "clickhouse_ip")]
    pub sender_ip: IpAddr,
    pub transport: Transport,

    pub host: String,
    pub source_type: String,
    pub event_category: Category,
    pub event_type: String,
    pub severity: Severity,

    #[serde(serialize_with = "clickhouse_ip_opt")]
    pub src_ip: Option<IpAddr>,
    pub src_port: Option<u16>,
    #[serde(serialize_with = "clickhouse_ip_opt")]
    pub dst_ip: Option<IpAddr>,
    pub dst_port: Option<u16>,

    pub user: String,
    pub process: String,
    pub action: Action,
    pub outcome: Outcome,

    pub message: String,
    /// The line as received. Evidence, and what lets us re-parse later.
    pub raw: String,
    pub parse_status: ParseStatus,
    pub tags: Vec<String>,
    /// Source-specific fields that have no column of their own.
    pub attributes: BTreeMap<String, String>,
}

impl Event {
    /// An event about which we know nothing except how it arrived. Parsers
    /// start from this and fill in what they recognise.
    pub fn new(received_at: DateTime<Utc>, sender_ip: IpAddr, transport: Transport, raw: String) -> Self {
        Event {
            event_id: Uuid::now_v7(),
            timestamp: received_at,
            ingested_at: received_at,
            sender_ip: sender_ip.to_canonical(),
            transport,
            host: sender_ip.to_canonical().to_string(),
            source_type: "unknown".to_owned(),
            event_category: Category::Unknown,
            event_type: String::new(),
            severity: Severity::Info,
            src_ip: None,
            src_port: None,
            dst_ip: None,
            dst_port: None,
            user: String::new(),
            process: String::new(),
            action: Action::None,
            outcome: Outcome::Unknown,
            message: raw.clone(),
            raw,
            parse_status: ParseStatus::Unparsed,
            tags: Vec::new(),
            attributes: BTreeMap::new(),
        }
    }

    pub fn tag(&mut self, tag: &str) {
        if !self.tags.iter().any(|t| t == tag) {
            self.tags.push(tag.to_owned());
        }
    }
}

/// ClickHouse stores both families in one `IPv6` column, with IPv4 addresses
/// mapped to `::ffff:a.b.c.d`.
pub fn to_ipv6(ip: IpAddr) -> Ipv6Addr {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    }
}

/// `DateTime64(3, 'UTC')` text format.
fn clickhouse_time<S: Serializer>(t: &DateTime<Utc>, s: S) -> Result<S::Ok, S::Error> {
    s.collect_str(&t.format("%Y-%m-%d %H:%M:%S%.3f"))
}

fn clickhouse_ip<S: Serializer>(ip: &IpAddr, s: S) -> Result<S::Ok, S::Error> {
    s.collect_str(&to_ipv6(*ip))
}

fn clickhouse_ip_opt<S: Serializer>(ip: &Option<IpAddr>, s: S) -> Result<S::Ok, S::Error> {
    match ip {
        Some(ip) => clickhouse_ip(ip, s),
        None => s.serialize_none(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn serialises_in_the_shape_clickhouse_expects() {
        let at = DateTime::parse_from_rfc3339("2026-12-14T12:00:00.5Z").unwrap().to_utc();
        let mut event = Event::new(at, "192.168.1.1".parse().unwrap(), Transport::Udp, "x".into());
        event.dst_ip = Some("2001:db8::1".parse().unwrap());
        let json = serde_json::to_value(&event).unwrap();
        assert_eq!(json["timestamp"], "2026-12-14 12:00:00.500");
        assert_eq!(json["sender_ip"], "::ffff:192.168.1.1");
        assert_eq!(json["src_ip"], serde_json::Value::Null);
        assert_eq!(json["dst_ip"], "2001:db8::1");
        assert_eq!(json["severity"], "info");
        assert_eq!(json["action"], "");
    }

    #[test]
    fn severity_levels_match_the_clickhouse_enum() {
        let levels: Vec<_> = Severity::ALL.iter().map(|s| s.level()).collect();
        assert_eq!(levels, [1, 2, 3, 4, 5]);
        assert!(Severity::Critical > Severity::Info);
    }
}
