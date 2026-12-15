//! sudo's log lines, which look the same on macOS and Linux.

use siem_schema::{Category, Outcome, Severity};

use crate::event::AgentEvent;

/// `anna : TTY=ttys001 ; PWD=/Users/anna ; USER=root ; COMMAND=/bin/ls`
/// `anna : 3 incorrect password attempts ; TTY=... ; COMMAND=/bin/ls`
pub fn parse(text: &str) -> Option<AgentEvent> {
    let (user, rest) = text.split_once(" : ")?;
    // The command comes last and can itself contain " ; ", so take it off first.
    let (details, command) = rest.split_once("COMMAND=")?;
    let mut problem = None;
    let (mut target, mut folder) = ("root", "");
    for part in details.split(" ; ").map(str::trim).filter(|part| !part.is_empty()) {
        match part.split_once('=') {
            Some(("USER", value)) => target = value,
            Some(("PWD", value)) => folder = value,
            Some(_) => {}
            None => problem = Some(part),
        }
    }
    let mut event = match problem {
        None => AgentEvent::new(
            Category::Authentication,
            "sudo_command",
            format!("{user} ran as {target}: {command}"),
        ),
        Some(problem) => AgentEvent::new(
            Category::Authentication,
            "sudo_failed",
            format!("sudo refused {user} ({problem}): {command}"),
        )
        .field("reason", problem),
    }
    .field("user", user)
    .field("target_user", target)
    .field("command", command)
    .field("directory", folder);
    (event.severity, event.outcome) = match problem {
        None => (Severity::Low, Outcome::Success),
        // Scripts often test whether sudo works without a password; that is harmless.
        Some("a password is required") => (Severity::Low, Outcome::Failure),
        Some(_) => (Severity::Medium, Outcome::Failure),
    };
    Some(event)
}
