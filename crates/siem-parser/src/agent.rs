//! Events from our own agents (crates/siem-agent).
//!
//! An agent knows exactly what its events mean, so it sends the fields by name, in an
//! RFC 5424 structured data element called `drix@32473`. Nothing has to be guessed.
//!
//! Structured data sits in the header, before the message. Text that a program logs
//! ends up in the message and can therefore not imitate it.
//!
//! This format sets trusted columns directly (severity, host, source_type, src_ip,
//! ...), so it is honoured **only over TLS** (port 6514), where the agent is the one
//! talking to us. The same element arriving as plain syslog on port 514 is ignored
//! and left as attributes: anyone on the network can send there, and otherwise they
//! could forge an event from any host, pose as an agent, or set their own severity.
//! Device formats (CEF, netfilter) are device-reported anyway and are not gated.

use siem_schema::{Action, Category, Event, Outcome, ParseStatus, Severity, Transport};

use crate::syslog::Syslog;

const PREFIX: &str = "drix@32473.";

/// Whether the line carries the agent's structured data, whatever the transport.
/// Used to flag the format arriving as plain syslog, which should not happen.
pub fn is_present(log: &Syslog) -> bool {
    log.structured.iter().any(|(key, _)| key.starts_with(PREFIX))
}

/// Fills in the event, if the line comes from an agent over TLS. Returns false for
/// the agent format on any other transport, so the caller treats it as plain syslog.
pub fn apply(event: &mut Event, log: &Syslog, transport: Transport) -> bool {
    if transport != Transport::Tls {
        return false;
    }
    let mut found = false;
    for (key, value) in &log.structured {
        let Some(name) = key.strip_prefix(PREFIX) else { continue };
        found = true;
        // The envelope parser stored it under its long name.
        event.attributes.remove(key);
        if !set(event, name, value) {
            event.attributes.entry(name.to_owned()).or_insert_with(|| value.clone());
        }
    }
    if found {
        event.parse_status = ParseStatus::Parsed;
    }
    found
}

/// False if there is no column for this, or if the value does not fit in it.
fn set(event: &mut Event, name: &str, value: &str) -> bool {
    fn put<T>(target: &mut T, value: Option<T>) -> bool {
        value.map(|v| *target = v).is_some()
    }
    match name {
        "source_type" => event.source_type = value.to_owned(),
        "event_type" => event.event_type = value.to_owned(),
        "process" => event.process = value.to_owned(),
        "user" => event.user = value.to_owned(),
        "event_category" => return put(&mut event.event_category, Category::from_name(value)),
        "severity" => return put(&mut event.severity, Severity::from_name(value)),
        "action" => return put(&mut event.action, Action::from_name(value)),
        "outcome" => return put(&mut event.outcome, Outcome::from_name(value)),
        "src_ip" => return put(&mut event.src_ip, value.parse().ok().map(Some)),
        "dst_ip" => return put(&mut event.dst_ip, value.parse().ok().map(Some)),
        "src_port" => return put(&mut event.src_port, value.parse().ok().map(Some)),
        "dst_port" => return put(&mut event.dst_port, value.parse().ok().map(Some)),
        _ => return false,
    }
    true
}
