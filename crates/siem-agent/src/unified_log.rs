#![cfg_attr(any(target_os = "linux", windows), allow(dead_code))]
//! Security events from macOS's own log.
//!
//! The unified log writes thousands of lines a minute, and nearly all of them are
//! debugging output. The predicate lets `log` pick out candidates, and [`interpret`]
//! decides what they mean. Apple does not document these messages and can reword them
//! in any release, so after a macOS update, check that a screen lock still shows up.

use std::process::Stdio;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Deserialize;
use siem_schema::{Action, Category, Outcome, Severity};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

use crate::event::AgentEvent;
use crate::queue::Queue;

const PREDICATE: &str = r#"
    (process == "loginwindow" AND (eventMessage CONTAINS "setScreenIsLocked:]_block_invoke"
                                   OR eventMessage CONTAINS "INCORRECT password"))
 OR (process == "authd" AND eventMessage BEGINSWITH "Failed to authorize right")
 OR (process == "authd" AND eventMessage CONTAINS " authenticated as user ")
 OR (process == "sudo" AND eventMessage CONTAINS "COMMAND=")
 OR (process == "sshd" AND (eventMessage BEGINSWITH "Accepted "
                            OR eventMessage BEGINSWITH "Failed "
                            OR eventMessage BEGINSWITH "Invalid user "))
 OR (process == "tccd" AND eventMessage BEGINSWITH "AUTHREQ_PROMPTING")
 OR (process BEGINSWITH "XProtect" AND (eventMessage CONTAINS "Status: "
                                        OR eventMessage BEGINSWITH "Finished system scan"))
"#;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    timestamp: String,
    #[serde(default)]
    process_image_path: String,
    #[serde(default)]
    event_message: String,
}

/// Follows the log until the agent stops.
pub async fn run(queue: Queue, user: String) {
    loop {
        if let Err(error) = follow(&queue, &user).await {
            tracing::warn!(%error, "cannot read the system log");
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

async fn follow(queue: &Queue, user: &str) -> anyhow::Result<()> {
    let mut child = Command::new("/usr/bin/log")
        .args(["stream", "--style", "ndjson", "--level", "default", "--predicate", PREDICATE])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let Some(output) = child.stdout.take() else { return Ok(()) };
    let mut lines = BufReader::new(output).lines();
    while let Some(line) = lines.next_line().await? {
        // The first line is a heading, not JSON.
        if let Ok(entry) = serde_json::from_str::<Entry>(&line)
            && let Some(event) = interpret(&entry, user)
        {
            queue.push(event);
        }
    }
    Ok(())
}

fn interpret(entry: &Entry, user: &str) -> Option<AgentEvent> {
    let text = entry.event_message.trim();
    let process = entry.process_image_path.rsplit('/').next().unwrap_or_default();
    let mut event = match process {
        "loginwindow" => screen(text, user),
        "authd" => authorization(text),
        "sudo" => crate::sudo::parse(text),
        "sshd" | "sshd-session" => crate::ssh::parse(text),
        "tccd" => privacy_prompt(text, user),
        name if name.starts_with("XProtect") => malware_scan(text),
        _ => None,
    }?;
    if event.process.is_empty() {
        event.process = process.to_owned();
    }
    if let Ok(time) = DateTime::parse_from_str(&entry.timestamp, "%Y-%m-%d %H:%M:%S%.f%z") {
        event.time = time.with_timezone(&Utc);
    }
    Some(event.field("original", text))
}

fn screen(text: &str, user: &str) -> Option<AgentEvent> {
    let (event_type, message, outcome) = if text.ends_with("setting to 1") {
        ("screen_locked", format!("The screen of {user} was locked"), Outcome::Unknown)
    } else if text.ends_with("setting to 0") {
        ("screen_unlocked", format!("{user} unlocked the screen"), Outcome::Success)
    } else if text.contains("INCORRECT password") {
        ("screen_unlock_failed", format!("Wrong password on the lock screen of {user}"), Outcome::Failure)
    } else {
        return None;
    };
    let mut event = AgentEvent::new(Category::Authentication, event_type, message).field("user", user);
    event.outcome = outcome;
    if outcome == Outcome::Failure {
        event.severity = Severity::Medium;
    }
    Some(event)
}

/// `UID 0 authenticated as user anna (UID 501) for right 'x'`
/// `Failed to authorize right 'x' by client '/Applications/A.app' [1] for ...`
fn authorization(text: &str) -> Option<AgentEvent> {
    let quoted = |after: &str| Some(text.split_once(after)?.1.split_once('\'')?.0);
    if text.starts_with("Failed to authorize right") {
        let (right, client) = (quoted("right '")?, quoted("by client '")?);
        let program = program_name(client);
        let message = format!("{program} was refused the right {right}");
        let mut event = AgentEvent::new(Category::Authentication, "authorization_denied", message)
            .field("right", right)
            .field("program_path", client);
        event.process = program.to_owned();
        (event.severity, event.outcome) = (Severity::Low, Outcome::Failure);
        return Some(event);
    }
    let right = quoted("for right '")?;
    // Unlocking the screen is already reported by `screen`.
    if right == "system.login.screensaver" {
        return None;
    }
    let user = text.split_once("authenticated as user ")?.1.split_once(" (UID")?.0;
    let message = format!("{user} entered a password to allow {right}");
    let mut event = AgentEvent::new(Category::Authentication, "admin_authorization", message)
        .field("user", user)
        .field("right", right);
    (event.severity, event.outcome) = (Severity::Low, Outcome::Success);
    Some(event)
}

/// `AUTHREQ_PROMPTING: msgID=1.2, service=kTCCServiceMicrophone, subject=Sub:{com.example.app}Resp:...`
fn privacy_prompt(text: &str, user: &str) -> Option<AgentEvent> {
    let service = text.split_once("service=kTCCService")?.1.split_once(',')?.0;
    let app = text.split_once("subject=Sub:{")?.1.split_once('}')?.0;
    let message = format!("{app} asked {user} for access to: {service}");
    let mut event = AgentEvent::new(Category::System, "privacy_access_requested", message)
        .field("user", user)
        .field("service", service);
    event.process = app.to_owned();
    event.severity = Severity::Low;
    Some(event)
}

/// `Scanner [com.apple.XProtectFramework.plugins.Adload] - Status: NoThreatDetected`
fn malware_scan(text: &str) -> Option<AgentEvent> {
    if text.starts_with("Finished system scan") {
        return Some(AgentEvent::new(
            Category::System,
            "malware_scan_finished",
            "XProtect finished a malware scan",
        ));
    }
    let (scanner, status) = text.strip_prefix("Scanner [")?.split_once("] - Status: ")?;
    // Dozens of scanners report every time. Only a finding is news.
    if matches!(status, "NoThreatDetected" | "Success") {
        return None;
    }
    let name = scanner.rsplit('.').next().unwrap_or(scanner);
    let found = status.contains("Threat");
    let mut event = AgentEvent::new(
        if found { Category::IntrusionDetection } else { Category::System },
        if found { "malware_detected" } else { "malware_scanner_status" },
        format!("XProtect scanner {name} reported: {status}"),
    )
    .field("scanner", name)
    .field("status", status);
    if found {
        (event.severity, event.action) = (Severity::Critical, Action::Detected);
    }
    Some(event)
}

/// `/Applications/NordVPN.app` -> `NordVPN`
fn program_name(path: &str) -> &str {
    let name = path.trim_end_matches('/').rsplit('/').next().unwrap_or(path);
    name.strip_suffix(".app").unwrap_or(name)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Messages as macOS 26.6 writes them.
    fn event(process: &str, message: &str) -> Option<AgentEvent> {
        let entry = Entry {
            timestamp: "2026-12-14 20:48:33.123456+0100".into(),
            process_image_path: format!("/usr/libexec/{process}"),
            event_message: message.into(),
        };
        interpret(&entry, "anna")
    }
    fn get<'a>(event: &'a AgentEvent, name: &str) -> Option<&'a str> {
        event.fields.iter().find(|(n, _)| *n == name).map(|(_, v)| v.as_str())
    }

    #[test]
    fn screen_lock() {
        let prefix = "-[LWScreenLock setScreenIsLocked:]_block_invoke | enter, setting to";
        assert_eq!(event("loginwindow", &format!("{prefix} 1")).unwrap().event_type, "screen_locked");
        let unlocked = event("loginwindow", &format!("{prefix} 0")).unwrap();
        assert_eq!((unlocked.event_type, unlocked.outcome), ("screen_unlocked", Outcome::Success));
        assert_eq!(unlocked.time.to_rfc3339(), "2026-12-14T19:48:33.123456+00:00");
        let text = "-[LWDefaultScreenLockUI authFailWithMessage:] | enter. INCORRECT password";
        let failed = event("loginwindow", text).unwrap();
        assert_eq!((failed.severity, failed.outcome), (Severity::Medium, Outcome::Failure));
    }

    #[test]
    fn authorizations() {
        let denied = event(
            "authd",
            "Failed to authorize right 'com.nordvpn.macos.sparkle2-auth' by client '/Applications/NordVPN.app' \
             [8201] for authorization created by '/Applications/NordVPN.app' [8201] (3,0) (-60005) (engine 1675)",
        )
        .unwrap();
        assert_eq!(denied.process, "NordVPN");
        assert_eq!(get(&denied, "right"), Some("com.nordvpn.macos.sparkle2-auth"));

        let text = "UID 0 authenticated as user anna (UID 501) for right";
        let granted = event("authd", &format!("{text} 'com.apple.trust-settings.admin'")).unwrap();
        assert_eq!((granted.event_type, get(&granted, "user")), ("admin_authorization", Some("anna")));
        assert_eq!(event("authd", &format!("{text} 'system.login.screensaver'")), None);
    }

    #[test]
    fn sudo_commands() {
        let ok =
            event("sudo", "anna : TTY=ttys001 ; PWD=/tmp ; USER=root ; COMMAND=/bin/sh -c a ; b").unwrap();
        assert_eq!((ok.event_type, ok.severity), ("sudo_command", Severity::Low));
        assert_eq!(get(&ok, "command"), Some("/bin/sh -c a ; b"));

        let text = "   anna : a password is required ; PWD=/Users/anna ; USER=root ; COMMAND=/usr/bin/true";
        let probe = event("sudo", text).unwrap();
        assert_eq!((probe.event_type, probe.severity), ("sudo_failed", Severity::Low));
        let text = "bob : 3 incorrect password attempts ; TTY=ttys0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls";
        let wrong = event("sudo", text).unwrap();
        assert_eq!((wrong.severity, get(&wrong, "user")), (Severity::Medium, Some("bob")));
    }

    #[test]
    fn privacy_and_malware() {
        let text = "AUTHREQ_PROMPTING: msgID=24260.6, service=kTCCServiceMicrophone, \
                    subject=Sub:{com.example.app}Resp:{TCCDProcess: identifier=com.example.app, pid=1}";
        let prompt = event("tccd", text).unwrap();
        assert_eq!(
            (prompt.process.as_str(), get(&prompt, "service")),
            ("com.example.app", Some("Microphone"))
        );

        let scan = |status| {
            event(
                "XProtect",
                &format!("Scanner [com.apple.XProtectFramework.plugins.Adload] - Status: {status}"),
            )
        };
        assert_eq!(scan("NoThreatDetected"), None);
        assert_eq!(scan("Success"), None);
        assert_eq!(scan("ThreatDetected").unwrap().severity, Severity::Critical);
        assert_eq!(scan("PluginCanceled").unwrap().severity, Severity::Info);
    }

    #[test]
    fn remote_login() {
        let ok = event("sshd", "Accepted publickey for anna from 10.0.0.9 port 51234 ssh2: ED25519 SHA256:x")
            .unwrap();
        assert_eq!((ok.event_type, ok.process.as_str()), ("login_succeeded", "sshd"));
        assert_eq!(get(&ok, "src_ip"), Some("10.0.0.9"));
        let failed = event("sshd", "Failed password for root from 203.0.113.9 port 22 ssh2").unwrap();
        assert_eq!((failed.event_type, failed.outcome), ("login_failed", Outcome::Failure));
    }

    #[test]
    fn unexpected_text_is_ignored() {
        for process in ["loginwindow", "authd", "sudo", "tccd", "XProtect", "other"] {
            for text in
                ["", " : ", "COMMAND=", "Failed to authorize right 'x", "Scanner [", "service=kTCCService"]
            {
                assert_eq!(event(process, text), None, "{process}: {text}");
            }
        }
    }
}
