#![cfg_attr(windows, allow(dead_code))]
//! OpenSSH login messages, shared by Linux (journal) and macOS (unified log).
//!
//! sshd writes the same lines on both systems, so one parser keeps them precise and
//! consistent. The `login` helper is also used for console and Proxmox logins.

use std::net::IpAddr;

use siem_schema::{Category, Outcome, Severity};

use crate::event::AgentEvent;

/// `Accepted publickey for anna from 1.2.3.4 port 50000 ssh2: ED25519 SHA256:...`
/// `Failed password for root from 1.2.3.4 port 22 ssh2`
/// `Failed password for invalid user bob from 1.2.3.4 port 22 ssh2`
/// `Invalid user bob from 1.2.3.4 port 22`
pub fn parse(text: &str) -> Option<AgentEvent> {
    if let Some(rest) = text.strip_prefix("Accepted ") {
        let (method, rest) = rest.split_once(" for ")?;
        let (user, from) = rest.split_once(" from ")?;
        let (ip, port) = address_port(from)?;
        return Some(login(Outcome::Success, user, Some(ip), port, "ssh", "").field("auth_method", method));
    }
    if let Some(rest) = text.strip_prefix("Failed ") {
        let (method, rest) = rest.split_once(" for ")?;
        // "invalid user" attempts were already reported by the "Invalid user" line
        // that starts the connection; counting them again would double every attempt.
        if rest.starts_with("invalid user ") {
            return None;
        }
        let (user, from) = rest.split_once(" from ")?;
        let (ip, port) = address_port(from)?;
        return Some(login(Outcome::Failure, user, Some(ip), port, "ssh", "").field("auth_method", method));
    }
    if let Some(rest) = text.strip_prefix("Invalid user ") {
        let (user, from) = rest.split_once(" from ")?;
        let (ip, port) = address_port(from)?;
        return Some(login(Outcome::Failure, user, Some(ip), port, "ssh", "an unknown user name"));
    }
    None
}

/// `1.2.3.4 port 22 ssh2` -> (1.2.3.4, 22)
fn address_port(text: &str) -> Option<(IpAddr, Option<u16>)> {
    let mut words = text.split_whitespace();
    let ip = words.next()?.parse::<IpAddr>().ok()?.to_canonical();
    let port = match (words.next(), words.next()) {
        (Some("port"), Some(port)) => port.parse().ok(),
        _ => None,
    };
    Some((ip, port))
}

/// Builds a login event. `method` is the channel (ssh, console, Proxmox web); `why`
/// is the reason a failure happened, or empty.
pub fn login(
    outcome: Outcome,
    user: &str,
    ip: Option<IpAddr>,
    port: Option<u16>,
    method: &str,
    why: &str,
) -> AgentEvent {
    let from = ip.map(|ip| format!(" from {ip}")).unwrap_or_default();
    let (event_type, message) = match outcome {
        Outcome::Success => ("login_succeeded", format!("{user} logged in with {method}{from}")),
        _ if why.is_empty() => ("login_failed", format!("Failed {method} login as {user}{from}")),
        _ => ("login_failed", format!("Failed {method} login as {user}{from}: {why}")),
    };
    let mut event = AgentEvent::new(Category::Authentication, event_type, message)
        .field("user", user)
        .field("method", method)
        .field("reason", why);
    if let Some(ip) = ip {
        event = event.field("src_ip", ip);
    }
    if let Some(port) = port {
        event = event.field("src_port", port);
    }
    event.outcome = outcome;
    event.severity = if outcome == Outcome::Failure { Severity::Low } else { Severity::Info };
    event
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn get<'a>(event: &'a AgentEvent, name: &str) -> Option<&'a str> {
        event.fields.iter().find(|(n, _)| *n == name).map(|(_, v)| v.as_str())
    }

    #[test]
    fn accepted_and_failed() {
        let ok = parse("Accepted publickey for anna from 10.0.0.9 port 51234 ssh2: ED25519 SHA256:x").unwrap();
        assert_eq!((ok.event_type, ok.outcome), ("login_succeeded", Outcome::Success));
        assert_eq!((get(&ok, "user"), get(&ok, "auth_method")), (Some("anna"), Some("publickey")));
        assert_eq!((get(&ok, "src_ip"), get(&ok, "src_port")), (Some("10.0.0.9"), Some("51234")));

        let failed = parse("Failed password for root from ::ffff:203.0.113.9 port 50022 ssh2").unwrap();
        assert_eq!((failed.outcome, get(&failed, "src_ip")), (Outcome::Failure, Some("203.0.113.9")));
        assert_eq!(get(&failed, "auth_method"), Some("password"));

        // A rejected key is now captured too, not only passwords.
        let key = parse("Failed publickey for anna from 1.2.3.4 port 22 ssh2").unwrap();
        assert_eq!(get(&key, "auth_method"), Some("publickey"));
    }

    #[test]
    fn invalid_user_and_noise() {
        let unknown = parse("Invalid user admin from ::ffff:198.51.100.4 port 4000").unwrap();
        assert_eq!((get(&unknown, "user"), get(&unknown, "reason")), (Some("admin"), Some("an unknown user name")));
        assert_eq!(parse("Failed password for invalid user admin from 1.2.3.4 port 4 ssh2"), None);
        assert_eq!(parse("Connection closed by 1.2.3.4 port 5 [preauth]"), None);
        assert_eq!(parse("Accepted"), None);
    }
}
