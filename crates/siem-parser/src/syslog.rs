//! The syslog envelope: RFC 5424, and the loose family of formats usually
//! called "RFC 3164".
//!
//! RFC 3164 is a description of what devices were already doing, not a real
//! specification, so this parser is lenient. Each header field is optional, and
//! whatever cannot be recognised is left in the message.

use chrono::{DateTime, NaiveTime};

use crate::time::SyslogTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Rfc5424,
    Rfc3164,
    /// No priority and no timestamp: this is not syslog.
    None,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Syslog<'a> {
    pub format: Format,
    pub facility: Option<u8>,
    pub severity: Option<u8>,
    pub time: Option<SyslogTime>,
    pub host: Option<&'a str>,
    pub app: Option<&'a str>,
    pub pid: Option<&'a str>,
    pub msg_id: Option<&'a str>,
    /// RFC 5424 structured data, flattened to `("sd-id.param", value)`.
    pub structured: Vec<(String, String)>,
    /// Everything after the timestamp, including host and tag. Body parsers use
    /// it when the usual `host tag:` split does not apply.
    pub after_time: &'a str,
    pub message: &'a str,
}

pub fn parse(line: &str) -> Syslog<'_> {
    let (pri, rest) = match priority(line) {
        Some((pri, rest)) => (Some(pri), rest),
        None => (None, line),
    };
    let facility = pri.map(|p| p / 8);
    let severity = pri.map(|p| p % 8);

    // RFC 5424 always has a priority, followed by the version number "1".
    if pri.is_some()
        && let Some(body) = rest.strip_prefix("1 ")
        && let Some(parsed) = rfc5424(body)
    {
        return Syslog { facility, severity, ..parsed };
    }

    let mut log = rfc3164(rest);
    log.facility = facility;
    log.severity = severity;
    if pri.is_none() && log.time.is_none() {
        log.format = Format::None;
    }
    log
}

/// `<134>` = facility * 8 + severity, at most 191.
fn priority(line: &str) -> Option<(u8, &str)> {
    let (digits, rest) = line.strip_prefix('<')?.split_once('>')?;
    if digits.is_empty() || digits.len() > 3 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let value: u8 = digits.parse().ok()?;
    (value <= 191).then_some((value, rest))
}

/// `TIMESTAMP HOST APP PROCID MSGID STRUCTURED-DATA [MSG]`, "-" meaning absent.
fn rfc5424(body: &str) -> Option<Syslog<'_>> {
    let (timestamp, after_time) = body.split_once(' ')?;
    let time = match timestamp {
        "-" => None,
        t => Some(SyslogTime::Absolute(DateTime::parse_from_rfc3339(t).ok()?.to_utc())),
    };
    let (host, rest) = after_time.split_once(' ')?;
    let (app, rest) = rest.split_once(' ')?;
    let (pid, rest) = rest.split_once(' ')?;
    let (msg_id, rest) = rest.split_once(' ').unwrap_or((rest, "-"));
    let (structured, message) = structured_data(rest)?;

    let optional = |s| (s != "-").then_some(s);
    Some(Syslog {
        format: Format::Rfc5424,
        facility: None,
        severity: None,
        time,
        host: optional(host),
        app: optional(app),
        pid: optional(pid),
        msg_id: optional(msg_id),
        structured,
        after_time,
        // RFC 5424 lets a UTF-8 message start with a byte order mark.
        message: message.strip_prefix('\u{feff}').unwrap_or(message),
    })
}

/// Parses `-` or `[id name="value" ...][id2 ...]`, returning the parameters and
/// the remaining message. None if malformed.
#[allow(clippy::type_complexity)]
fn structured_data(input: &str) -> Option<(Vec<(String, String)>, &str)> {
    if let Some(rest) = input.strip_prefix('-') {
        return Some((Vec::new(), rest.strip_prefix(' ').unwrap_or(rest)));
    }
    let mut params = Vec::new();
    let mut rest = input;
    while let Some(element) = rest.strip_prefix('[') {
        let id_end = element.find([' ', ']'])?;
        let (id, mut tail) = element.split_at(id_end);
        loop {
            tail = tail.trim_start_matches(' ');
            if let Some(after) = tail.strip_prefix(']') {
                rest = after;
                break;
            }
            let (name, after) = tail.split_once("=\"")?;
            let (value, after) = quoted_value(after)?;
            params.push((format!("{id}.{name}"), value));
            tail = after;
        }
    }
    // Nothing consumed means the field was neither "-" nor "[...]".
    if rest.len() == input.len() {
        return None;
    }
    Some((params, rest.strip_prefix(' ').unwrap_or(rest)))
}

/// Reads up to the closing quote, undoing the `\"`, `\\` and `\]` escapes.
fn quoted_value(input: &str) -> Option<(String, &str)> {
    let mut value = String::new();
    let mut chars = input.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Some((value, input.get(i + 1..)?)),
            '\\' => match chars.next()?.1 {
                escaped @ ('"' | '\\' | ']') => value.push(escaped),
                other => value.extend(['\\', other]),
            },
            _ => value.push(c),
        }
    }
    None
}

/// `[TIMESTAMP] [HOST] [TAG[PID]:] MESSAGE`
fn rfc3164(rest: &str) -> Syslog<'_> {
    let (time, after_time) = match timestamp_3164(rest) {
        Some((time, rest)) => (Some(time), rest.trim_start_matches(' ')),
        None => (None, rest),
    };
    let mut log = Syslog {
        format: Format::Rfc3164,
        facility: None,
        severity: None,
        time,
        host: None,
        app: None,
        pid: None,
        msg_id: None,
        structured: Vec::new(),
        after_time,
        message: after_time,
    };
    // Only a timestamp tells us a host name comes next. Without one, guessing
    // would turn the first word of any message into a "host".
    if time.is_some()
        && let Some((first, tail)) = after_time.split_once(' ')
        && is_host(first)
    {
        log.host = Some(first);
        log.message = tail.trim_start_matches(' ');
    }
    if let Some((app, pid, message)) = tag(log.message) {
        log.app = Some(app);
        log.pid = pid;
        log.message = message;
    }
    log
}

fn is_host(word: &str) -> bool {
    !word.is_empty()
        && word.len() <= 255
        && !word.ends_with(':')
        && word.chars().all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
}

/// `sshd[123]: `, `kernel: `. The name is restricted to characters real daemons
/// use, so ordinary prose containing a colon is not mistaken for a tag.
fn tag(message: &str) -> Option<(&str, Option<&str>, &str)> {
    let end = message.find(|c: char| {
        !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | ',' | '+' | '(' | ')' | '@'))
    })?;
    let (name, rest) = message.split_at(end);
    if name.is_empty() || name.len() > 128 {
        return None;
    }
    let (pid, rest) = match rest.strip_prefix('[') {
        Some(bracketed) => {
            let (pid, rest) = bracketed.split_once(']')?;
            (pid.bytes().all(|b| b.is_ascii_digit()).then_some(pid)?, rest)
        }
        None => ("", rest),
    };
    let body = rest.strip_prefix(':')?;
    // Require "tag: text" so "10:30" or "CEF:0|" is not read as a tag.
    let body = if body.is_empty() { body } else { body.strip_prefix(' ')? };
    Some((name, (!pid.is_empty()).then_some(pid), body))
}

fn timestamp_3164(input: &str) -> Option<(SyslogTime, &str)> {
    // Modern rsyslog puts an RFC 3339 time in an otherwise old-style line.
    if let Some((first, rest)) = input.split_once(' ')
        && let Ok(t) = DateTime::parse_from_rfc3339(first)
    {
        return Some((SyslogTime::Absolute(t.to_utc()), rest));
    }
    // "Dec 14 13:20:24" or "Dec  4 13:20:24"
    const MONTHS: [&str; 12] =
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let (month, rest) = input.split_once(' ')?;
    let month = MONTHS.iter().position(|m| *m == month)? as u32 + 1;
    let (day, rest) = rest.trim_start_matches(' ').split_once(' ')?;
    let day: u32 = day.parse().ok().filter(|d| (1..=31).contains(d))?;
    let (time, rest) = rest.split_once(' ').unwrap_or((rest, ""));
    let time = NaiveTime::parse_from_str(time, "%H:%M:%S%.f").ok()?;
    Some((SyslogTime::Partial { month, day, time }, rest))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn rfc3164_with_everything() {
        let log = parse("<38>Dec  4 13:20:24 web-01 sshd[4242]: Accepted publickey for root");
        assert_eq!(log.format, Format::Rfc3164);
        assert_eq!((log.facility, log.severity), (Some(4), Some(6)));
        assert!(matches!(log.time, Some(SyslogTime::Partial { month: 12, day: 4, .. })));
        assert_eq!((log.host, log.app, log.pid), (Some("web-01"), Some("sshd"), Some("4242")));
        assert_eq!(log.message, "Accepted publickey for root");
    }

    #[test]
    fn rfc3164_without_priority_or_tag() {
        let log = parse("Aug 05 15:35:08 gw link is up");
        assert_eq!((log.host, log.app, log.severity), (Some("gw"), None, None));
        assert_eq!(log.message, "link is up");
    }

    #[test]
    fn rfc3164_layout_with_rfc3339_time() {
        let log = parse("<13>2026-12-14T10:00:00.123+01:00 pve pvedaemon[9]: ok");
        let want = DateTime::parse_from_rfc3339("2026-12-14T09:00:00.123Z").unwrap().to_utc();
        assert_eq!(log.time, Some(SyslogTime::Absolute(want)));
        assert_eq!((log.host, log.app), (Some("pve"), Some("pvedaemon")));
    }

    #[test]
    fn rfc5424_example_from_the_spec() {
        let log = parse(
            "<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 \
             [exampleSDID@32473 iut=\"3\" eventSource=\"App \\\"x\\\" \\]\"][b] \u{feff}An event",
        );
        assert_eq!(log.format, Format::Rfc5424);
        assert_eq!((log.facility, log.severity), (Some(20), Some(5)));
        assert_eq!((log.app, log.pid, log.msg_id), (Some("evntslog"), None, Some("ID47")));
        assert_eq!(
            log.structured,
            [
                ("exampleSDID@32473.iut".to_owned(), "3".to_owned()),
                ("exampleSDID@32473.eventSource".to_owned(), "App \"x\" ]".to_owned()),
            ]
        );
        assert_eq!(log.message, "An event");
    }

    #[test]
    fn rfc5424_without_message_or_fields() {
        let log = parse("<34>1 - - - - - -");
        assert_eq!(log.format, Format::Rfc5424);
        assert_eq!((log.time, log.host, log.message), (None, None, ""));
    }

    #[test]
    fn broken_rfc5424_falls_back_instead_of_failing() {
        let log = parse("<34>1 not-a-date host app - - [unterminated");
        assert_eq!(log.format, Format::Rfc3164);
        assert_eq!(log.message, "1 not-a-date host app - - [unterminated");
    }

    #[test]
    fn rejects_bad_priorities() {
        for line in ["<>x", "<999>x", "<192>x", "<-1>x", "<12", "<+12>x"] {
            assert_eq!(parse(line).format, Format::None, "{line}");
        }
    }

    #[test]
    fn prose_is_not_mistaken_for_a_tag_or_host() {
        let log = parse("<13>something happened at 10:30: maybe");
        assert_eq!((log.host, log.app), (None, None));
        assert_eq!(log.message, "something happened at 10:30: maybe");
    }
}
