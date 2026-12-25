//! What the agent reports, and how it is written on the wire.
//!
//! Events travel as ordinary syslog (RFC 5424). The fields go in a structured data
//! element that the collector maps straight to columns, see `agent.rs` in
//! siem-parser. Any agent, on any system, can use the same format:
//!
//! ```text
//! <13>1 2026-12-14T12:00:00Z mac siem-agent 1 - [drix@32473 source_type="macos"
//!     event_type="screen_unlocked" user="anna"] anna unlocked the screen
//! ```

use std::fmt::Write;

use chrono::{DateTime, SecondsFormat, Utc};
use siem_schema::{Action, Category, Outcome, Severity};

/// What the collector files these events under, and how detection rules and the
/// device list recognise an agent.
pub const SOURCE_TYPE: &str = if cfg!(target_os = "linux") {
    "linux"
} else if cfg!(windows) {
    "windows"
} else {
    "macos"
};

/// Names our structured data. 32473 is the number reserved for examples and private
/// use; an organisation with its own registered number would use that.
const SD_ID: &str = "drix@32473";

#[derive(Debug, Clone, PartialEq)]
pub struct AgentEvent {
    pub time: DateTime<Utc>,
    pub category: Category,
    pub event_type: &'static str,
    pub severity: Severity,
    pub action: Action,
    pub outcome: Outcome,
    /// The program the event is about.
    pub process: String,
    pub message: String,
    /// Further fields. Names the collector knows (`user`, `src_ip`, ...) become
    /// columns; the rest is kept as attributes.
    pub fields: Vec<(&'static str, String)>,
}

impl AgentEvent {
    pub fn new(category: Category, event_type: &'static str, message: impl Into<String>) -> Self {
        AgentEvent {
            time: Utc::now(),
            category,
            event_type,
            severity: Severity::Info,
            action: Action::None,
            outcome: Outcome::Unknown,
            process: String::new(),
            message: message.into(),
            fields: Vec::new(),
        }
    }

    /// The agent's report that it has carried out a command the SIEM sent it (see
    /// [`crate::transport`]). The SIEM matches it to the device by `serial`, flips the
    /// device to its new state (e.g. "uninstalled") and clears the pending command, so
    /// an operator sees the outcome instead of a request that hangs forever. `detail`
    /// is empty on success and a short reason on failure.
    pub fn command_ack(serial: &str, command: &'static str, outcome: Outcome, detail: &str) -> Self {
        let message = if outcome == Outcome::Success {
            format!("the agent carried out the {command} command")
        } else {
            format!("the agent could not carry out the {command} command: {detail}")
        };
        let mut event = AgentEvent::new(Category::System, "agent_command", message)
            .field("serial", serial)
            .field("command", command)
            .field("detail", detail);
        event.outcome = outcome;
        event
    }

    pub fn field(mut self, name: &'static str, value: impl ToString) -> Self {
        let value = value.to_string();
        if !value.is_empty() {
            self.fields.push((name, value));
        }
        self
    }

    /// One RFC 5424 message, without framing.
    pub fn to_syslog(&self, host: &str) -> String {
        let mut fields = vec![
            ("source_type", SOURCE_TYPE),
            ("event_category", self.category.as_str()),
            ("event_type", self.event_type),
            ("severity", self.severity.as_str()),
            ("action", self.action.as_str()),
            ("outcome", self.outcome.as_str()),
            ("process", &self.process),
        ];
        fields.extend(self.fields.iter().map(|(name, value)| (*name, value.as_str())));

        let time = self.time.to_rfc3339_opts(SecondsFormat::Millis, true);
        // Priority 13 (user, notice): the real severity is in the fields.
        let mut out = format!("<13>1 {time} {} siem-agent - - [{SD_ID}", header_word(host));
        for (name, value) in fields.into_iter().filter(|(_, value)| !value.is_empty()) {
            let _ = write!(out, " {name}=\"{}\"", escape(value));
        }
        let _ = write!(out, "] {}", one_line(&self.message));
        out
    }
}

/// Header fields are printable ASCII without spaces, or "-" for none.
fn header_word(text: &str) -> String {
    let word: String = text.chars().filter(char::is_ascii_graphic).take(255).collect();
    if word.is_empty() { "-".to_owned() } else { word }
}

/// A process can have quotes, brackets or line breaks in its name. Unescaped, they
/// would let a program on this machine add fields or whole events of its own.
fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in one_line(value).chars() {
        if matches!(c, '"' | '\\' | ']') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn one_line(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { ' ' } else { c }).take(4096).collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use siem_parser::{ParseContext, parse};
    use siem_schema::{ParseStatus, Transport};

    use super::*;

    /// Both ends of the format, tested together.
    fn round_trip(event: &AgentEvent, host: &str) -> siem_schema::Event {
        let ctx = ParseContext {
            received_at: Utc::now(),
            sender_ip: [127, 0, 0, 1].into(),
            transport: Transport::Tls,
            default_zone: "UTC".parse().unwrap(),
        };
        parse(event.to_syslog(host).as_bytes(), &ctx)
    }

    #[test]
    fn the_collector_understands_what_we_send() {
        let mut event = AgentEvent::new(Category::Network, "connection_opened", "Brave connected")
            .field("user", "anna")
            .field("dst_ip", "203.0.113.7")
            .field("dst_port", 443)
            .field("pid", 12);
        (event.process, event.severity) = ("Brave Browser".into(), Severity::High);
        let got = round_trip(&event, "anna-mac");
        assert_eq!((got.host.as_str(), got.source_type.as_str()), ("anna-mac", SOURCE_TYPE));
        assert_eq!((got.event_type.as_str(), got.process.as_str()), ("connection_opened", "Brave Browser"));
        assert_eq!((got.severity, got.dst_port), (Severity::High, Some(443)));
        assert_eq!((got.message.as_str(), got.attributes["pid"].as_str()), ("Brave connected", "12"));
        assert_eq!(got.timestamp.timestamp_millis(), event.time.timestamp_millis());
    }

    #[test]
    fn hostile_names_cannot_add_fields_or_events() {
        let evil = "x\" severity=\"critical\"] \\\n<13>1 - - - - - [drix@32473 user=\"root\"";
        let mut event = AgentEvent::new(Category::System, "test", evil).field("command", evil);
        event.process = evil.into();
        let line = event.to_syslog("my mac\n");
        assert!(!line.contains('\n'));
        let got = round_trip(&event, "my mac\n");
        assert_eq!((got.host.as_str(), got.parse_status), ("mymac", ParseStatus::Parsed));
        assert_eq!((got.severity, got.user.as_str()), (Severity::Info, ""));
        assert_eq!(got.process, evil.replace('\n', " "));
    }
}
