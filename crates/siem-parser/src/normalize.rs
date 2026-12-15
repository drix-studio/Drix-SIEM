//! Decides which format a line is in and maps it onto the common schema.

use std::net::IpAddr;

use chrono::{DateTime, Utc};
use chrono_tz::Tz;
use siem_schema::{Action, Category, Event, Outcome, ParseStatus, Severity, Transport};

use crate::agent;
use crate::cef::{self, Cef};
use crate::netfilter;
use crate::syslog::{self, Format, Syslog};
use crate::time::{SyslogTime, is_plausible};

/// What the collector knows about a line besides its bytes.
#[derive(Debug, Clone, Copy)]
pub struct ParseContext {
    pub received_at: DateTime<Utc>,
    pub sender_ip: IpAddr,
    pub transport: Transport,
    /// Time zone for timestamps that do not state one.
    pub default_zone: Tz,
}

/// Parses one log line. Never fails and never panics; see the crate docs.
pub fn parse(raw: &[u8], ctx: &ParseContext) -> Event {
    // Invalid UTF-8 becomes U+FFFD. Tagged, because `raw` then is no longer a
    // byte-exact copy of what arrived.
    let text = String::from_utf8_lossy(raw);
    let lossy = matches!(text, std::borrow::Cow::Owned(_));
    let line = text.trim_end_matches(['\r', '\n', '\0', ' ']);

    let mut event = Event::new(ctx.received_at, ctx.sender_ip, ctx.transport, line.to_owned());
    if lossy {
        event.tag("invalid_utf8");
    }

    let log = syslog::parse(line);
    apply_envelope(&mut event, &log);

    // Which body format? Order matters only for speed; they are exclusive.
    let mut time = resolve_time(log.time, ctx.default_zone, ctx);
    // The agent format must arrive over TLS. On plain syslog it is a forgery attempt
    // or a misconfigured agent: flag it (a rule can alert), then parse as usual.
    if ctx.transport != Transport::Tls && agent::is_present(&log) {
        event.tag("agent_format_on_plain_syslog");
    }

    if agent::apply(&mut event, &log, ctx.transport) {
        // Nothing left to work out.
    } else if let Some((host, body)) = find_cef(&log)
        && let Some(parsed) = cef::parse(body)
    {
        if let Some(host) = host {
            event.host = host.to_owned();
        }
        time = cef_time(&parsed, log.time, ctx);
        apply_cef(&mut event, parsed);
    } else if let Some((host, parsed)) = find_netfilter(&log) {
        if let Some(host) = host {
            event.host = host.to_owned();
        }
        apply_netfilter(&mut event, &parsed);
    } else if let Some((device, inner)) = unifi_device_tag(&log) {
        apply_unifi_device(&mut event, device, inner);
    }

    apply_time(&mut event, time);
    event
}

fn apply_envelope(event: &mut Event, log: &Syslog) {
    if log.format == Format::None {
        return;
    }
    event.source_type = "syslog".to_owned();
    event.parse_status = ParseStatus::Partial;
    event.message = log.message.to_owned();
    if let Some(host) = log.host {
        event.host = host.to_owned();
    }
    if let Some(app) = log.app {
        event.process = app.to_owned();
    }
    if let Some(severity) = log.severity {
        event.severity = Severity::from_syslog(severity);
    }
    let extras = [
        ("syslog.facility", log.facility.map(|f| f.to_string())),
        ("syslog.pid", log.pid.map(str::to_owned)),
        ("syslog.msg_id", log.msg_id.map(str::to_owned)),
    ];
    for (key, value) in extras {
        if let Some(value) = value {
            event.attributes.insert(key.to_owned(), value);
        }
    }
    for (key, value) in &log.structured {
        event.attributes.entry(key.clone()).or_insert_with(|| value.clone());
    }
}

/// Outcome of working out the event time.
enum EventTime {
    /// The source gave no time at all; arrival time is the best we have.
    Missing,
    /// It gave one we could not place (a skipped DST hour, for example).
    Unresolvable,
    At(DateTime<Utc>),
}

fn resolve_time(time: Option<SyslogTime>, zone: Tz, ctx: &ParseContext) -> EventTime {
    match time {
        None => EventTime::Missing,
        Some(t) => t.resolve(zone, ctx.received_at).map_or(EventTime::Unresolvable, EventTime::At),
    }
}

fn apply_time(event: &mut Event, time: EventTime) {
    match time {
        EventTime::Missing => {}
        EventTime::Unresolvable => event.tag("timestamp_adjusted"),
        EventTime::At(t) if is_plausible(t, event.ingested_at) => event.timestamp = t,
        EventTime::At(t) => {
            // Keep the arrival time, but record the claim: a device whose clock
            // is far off is worth noticing.
            event.tag("timestamp_adjusted");
            event.attributes.insert("original_timestamp".to_owned(), t.to_rfc3339());
        }
    }
}

// --- CEF ---------------------------------------------------------------------

/// Finds the CEF part of a line, and the host name in front of it.
///
/// CEF is accepted in two positions only: directly after the host, or as the
/// whole message of a tagged line. Searching for "CEF:" anywhere would allow log
/// forgery. For example, an SSH login as user `CEF:0|Ubiquiti|...` makes sshd
/// write that text into a genuine log line.
fn find_cef<'a>(log: &Syslog<'a>) -> Option<(Option<&'a str>, &'a str)> {
    if log.message.starts_with("CEF:") {
        return Some((log.host, log.message));
    }
    // UniFi host names can contain spaces ("Office UDM Pro CEF:0|..."), which
    // defeats the normal one-word host split.
    let at = log.after_time.find("CEF:")?;
    let (host, body) = log.after_time.split_at_checked(at)?;
    let host = host.strip_suffix(' ')?.trim();
    // With a timestamp in front we know a host comes next. Without one there is no
    // such anchor, so only a single word is accepted.
    let max_words = if log.time.is_some() { 4 } else { 1 };
    let plain = host.len() <= 64
        && host.split(' ').count() <= max_words
        && host.chars().all(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'));
    plain.then_some((Some(host), body))
}

/// Firewall lines come from the kernel, so lines from other programs are ignored
/// even if they look right (see [`find_cef`] for why).
fn find_netfilter<'a>(log: &Syslog<'a>) -> Option<(Option<&'a str>, netfilter::Netfilter<'a>)> {
    if !matches!(log.app, None | Some("kernel")) {
        return None;
    }
    if let Some(parsed) = netfilter::parse(log.message) {
        return Some((log.host, parsed));
    }
    // "gateway [WAN_LOCAL-D-1] IN=..." without a timestamp: the envelope parser does
    // not guess at host names then, but followed by a firewall line it is clear.
    let (host, rest) = log.message.split_once(' ')?;
    let is_host = log.host.is_none()
        && log.app.is_none()
        && host.chars().all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.'));
    is_host.then(|| netfilter::parse(rest)).flatten().map(|parsed| (Some(host), parsed))
}

/// UniFi's CEF timestamps depend on product and version:
/// * Network >= 9.4.17 adds `UNIFIutcTime`, which is unambiguous
/// * Network < 9.4.17 writes the syslog time in UTC
/// * UniFi OS writes it in local time
fn cef_time(cef: &Cef, syslog_time: Option<SyslogTime>, ctx: &ParseContext) -> EventTime {
    let explicit = cef
        .extension
        .iter()
        .find(|(key, _)| key == "UNIFIutcTime")
        .and_then(|(_, value)| DateTime::parse_from_rfc3339(value).ok());
    if let Some(t) = explicit {
        return EventTime::At(t.to_utc());
    }
    let writes_utc = cef.vendor == "Ubiquiti"
        && cef.product == "UniFi Network"
        && version(&cef.device_version).is_some_and(|v| v < (9, 4, 17));
    resolve_time(syslog_time, if writes_utc { Tz::UTC } else { ctx.default_zone }, ctx)
}

fn version(text: &str) -> Option<(u32, u32, u32)> {
    let mut parts = text.split('.').map(|p| p.parse().ok());
    Some((parts.next()??, parts.next()??, parts.next()??))
}

fn apply_cef(event: &mut Event, cef: Cef) {
    event.parse_status = ParseStatus::Parsed;
    let is_unifi = cef.vendor == "Ubiquiti";
    event.source_type = if is_unifi { "unifi".to_owned() } else { slug(&cef.vendor) };
    event.process = cef.product.clone();
    if let Some(severity) = cef.severity {
        event.severity = Severity::from_cef(severity);
    }
    if cef.repaired {
        event.tag("cef_repaired");
    }

    let get = |keys: &[&str]| -> Option<&str> {
        keys.iter().find_map(|wanted| {
            let (_, value) = cef.extension.iter().find(|(key, _)| key == wanted)?;
            (!value.is_empty()).then_some(value.as_str())
        })
    };
    let ip = |keys: &[&str]| get(keys)?.parse::<IpAddr>().ok();
    let port = |keys: &[&str]| get(keys)?.parse::<u16>().ok();

    // For client events (WiFi, DHCP) the client is the one acting, so its
    // address goes in src_ip. One search then finds a machine everywhere.
    event.src_ip = ip(&["src", "UNIFIclientIp", "UNIFIclientIP"]);
    event.src_port = port(&["spt"]);
    event.dst_ip = ip(&["dst"]);
    event.dst_port = port(&["dpt"]);
    event.user = get(&["suser", "UNIFIadmin", "duser"]).unwrap_or_default().to_owned();
    event.message = get(&["msg"]).unwrap_or(&cef.name).to_owned();

    // UniFi OS events have no name, so fall back to the class ("admins").
    let name = if cef.name.is_empty() { &cef.class_id } else { &cef.name };
    event.event_type = slug(name);
    event.event_category = category(
        get(&["UNIFIcategory", "cat"]).unwrap_or_default(),
        get(&["UNIFIsubCategory"]).unwrap_or_default(),
        name,
    );
    // Judge by the event name, or by `act` if present, but never by `msg`:
    // free text can contain user-supplied words.
    let verdict = get(&["act"]).unwrap_or(name).to_ascii_lowercase();
    event.action = if ["block", "drop", "den", "reject"].iter().any(|w| verdict.contains(w)) {
        Action::Blocked
    } else if ["allow", "accept", "permit"].iter().any(|w| verdict.contains(w)) {
        Action::Allowed
    } else if event.event_category == Category::IntrusionDetection {
        Action::Detected
    } else {
        Action::None
    };
    let lower_name = name.to_ascii_lowercase();
    event.outcome = match get(&["outcome"]).map(str::to_ascii_lowercase).as_deref() {
        Some("success") => Outcome::Success,
        Some("failure") => Outcome::Failure,
        _ if lower_name.contains("fail") => Outcome::Failure,
        _ if lower_name.contains("admin accessed") => Outcome::Success,
        _ => Outcome::Unknown,
    };

    let attributes = &mut event.attributes;
    attributes.insert("cef.class_id".to_owned(), cef.class_id);
    attributes.insert("cef.device_version".to_owned(), cef.device_version);
    for (key, value) in cef.extension {
        // `msg` already has its own column. First occurrence wins (see cef.rs).
        if key != "msg" {
            attributes.entry(key).or_insert(value);
        }
    }
}

fn category(category: &str, sub: &str, name: &str) -> Category {
    let name = name.to_ascii_lowercase();
    match (category, sub) {
        ("Security", "Firewall") => Category::Network,
        ("Security", _) => Category::IntrusionDetection,
        (_, "VPN") => Category::Vpn,
        ("System", "Admin" | "Admin Activity") if name.contains("access") || name.contains("log") => {
            Category::Authentication
        }
        ("System", "Admin" | "Admin Activity") => Category::Configuration,
        (_, "WiFi") => Category::Wireless,
        ("System" | "Power", _) => Category::System,
        ("Monitoring" | "Internet", _) => Category::Network,
        // UniFi OS sends no category at all, only the class id.
        _ if name == "admins" => Category::Authentication,
        _ => Category::Unknown,
    }
}

// --- Firewall ------------------------------------------------------------------

fn apply_netfilter(event: &mut Event, log: &netfilter::Netfilter) {
    event.parse_status = ParseStatus::Parsed;
    event.event_category = Category::Network;
    event.process = "kernel".to_owned();
    event.src_ip = Some(log.src);
    event.dst_ip = Some(log.dst);
    event.src_port = log.src_port;
    event.dst_port = log.dst_port;
    event.action = log.rule.map_or(Action::None, netfilter::verdict);
    event.event_type = match event.action {
        Action::Blocked => "firewall_blocked",
        Action::Allowed => "firewall_allowed",
        _ => "firewall",
    }
    .to_owned();
    // A blocked packet is normal background noise. Detection rules raise the
    // alarm on patterns (a port scan), not on each packet.
    event.severity = if event.action == Action::Blocked { Severity::Low } else { Severity::Info };

    if let Some(rule) = log.rule {
        event.source_type = "unifi".to_owned();
        event.attributes.insert("rule".to_owned(), rule.to_owned());
    }
    if let Some(text) = log.description {
        event.attributes.insert("rule_description".to_owned(), text.to_owned());
    }
    for (key, value) in &log.fields {
        if !matches!(*key, "SRC" | "DST" | "SPT" | "DPT") {
            event.attributes.entry(format!("nf.{}", key.to_ascii_lowercase())).or_insert((*value).to_owned());
        }
    }
}

// --- UniFi access points and switches ------------------------------------------

/// UniFi APs and switches put `mac,model-version:` in front of the real tag:
/// `AP-Hall f091234518f6,UAP-AC-Pro-Gen2-6.2.49+14111: hostapd[42]: ...`
fn unifi_device_tag<'a>(log: &Syslog<'a>) -> Option<(&'a str, &'a str)> {
    let app = log.app?;
    let (mac, model) = app.split_once(',')?;
    (mac.len() == 12 && mac.bytes().all(|b| b.is_ascii_hexdigit()) && !model.is_empty())
        .then_some((app, log.message))
}

fn apply_unifi_device(event: &mut Event, device: &str, inner: &str) {
    event.source_type = "unifi".to_owned();
    if let Some((mac, model)) = device.split_once(',') {
        event.attributes.insert("device.mac".to_owned(), mac.to_owned());
        event.attributes.insert("device.model".to_owned(), model.to_owned());
    }
    // What is left is an ordinary `daemon[pid]: message`.
    let inner = syslog::parse(inner);
    event.process = inner.app.unwrap_or_default().to_owned();
    event.message = inner.message.to_owned();
    if let Some(pid) = inner.pid {
        event.attributes.insert("syslog.pid".to_owned(), pid.to_owned());
    }
}

/// "Threat Detected and Blocked" -> "threat_detected_and_blocked"
fn slug(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_alphanumeric() {
            out.extend(c.to_lowercase());
        } else if !out.is_empty() && !out.ends_with('_') {
            out.push('_');
        }
    }
    out.truncate(out.trim_end_matches('_').len());
    out
}
