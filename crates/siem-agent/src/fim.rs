#![cfg_attr(not(target_os = "linux"), allow(dead_code))]
//! File-integrity monitoring — watches the files an attacker tampers with to gain or
//! keep access (accounts, sudo, SSH keys, cron, services) and reports every change.
//!
//! It compares snapshots: each sensitive file's size, modification time and (for small
//! files) SHA-256 are recorded, and a change, creation or deletion is reported when the
//! next snapshot differs. Directories in the watch list are followed one level deep, so
//! a new file dropped into `/etc/cron.d` or `/etc/sudoers.d` is caught too.
//!
//! Polling, like the process and connection sources, needs no privileges beyond reading
//! the files, which the agent now runs with. It cannot say *who* made a change; the
//! detection rules pair these with the process and login events around them.

use std::collections::HashMap;
use std::time::Duration;

use std::os::unix::fs::MetadataExt;

use sha2::{Digest, Sha256};
use siem_schema::{Category, Severity};

use crate::event::AgentEvent;
use crate::queue::Queue;

/// How often to compare snapshots.
const INTERVAL: Duration = Duration::from_secs(5);
/// Files larger than this are tracked by size and time only, not hashed. Everything
/// worth watching here (config files, key files, crontabs) is far smaller.
const MAX_HASH_BYTES: u64 = 1024 * 1024;

/// Individual files to watch.
const FILES: &[&str] = &[
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/ld.so.preload", // a classic rootkit hook; normally absent
    "/etc/ssh/sshd_config",
    "/etc/crontab",
    "/etc/hosts",
    "/root/.ssh/authorized_keys",
];

/// Directories to watch one level deep: a new or changed file in any of these is
/// reported with its full path.
const DIRS: &[&str] = &[
    "/etc/sudoers.d",
    "/etc/cron.d",
    "/etc/cron.daily",
    "/etc/cron.hourly",
    "/etc/ssh/sshd_config.d",
    "/etc/systemd/system",
    "/etc/pam.d",
    "/var/spool/cron",
    "/var/spool/cron/crontabs",
];

/// What we remember about one file between snapshots.
#[derive(Clone, PartialEq)]
struct FileState {
    size: u64,
    mtime: i64,
    hash: String,
}

/// Watches the files forever, reporting each change.
pub async fn run(queue: Queue) {
    let mut prev = match tokio::task::spawn_blocking(snapshot).await {
        Ok(state) => state,
        Err(error) => {
            tracing::warn!(%error, "could not read watched files; file monitoring is off");
            return;
        }
    };
    let mut tick = tokio::time::interval(INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let Ok(now) = tokio::task::spawn_blocking(snapshot).await else {
            tracing::warn!("file snapshot failed; retrying");
            continue;
        };
        for event in diff(&prev, &now) {
            queue.push(event);
        }
        prev = now;
    }
}

/// The current state of every watched path.
fn snapshot() -> HashMap<String, FileState> {
    let mut out = HashMap::new();
    for path in FILES {
        if let Some(state) = state_of(path) {
            out.insert((*path).to_owned(), state);
        }
    }
    for dir in DIRS {
        collect_dir(dir, &mut out);
    }
    for path in home_key_files() {
        if let Some(state) = state_of(&path) {
            out.insert(path, state);
        }
    }
    out
}

/// Adds every regular file directly inside `dir` to `out`.
fn collect_dir(dir: &str, out: &mut HashMap<String, FileState>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file()
            && let Some(path) = path.to_str()
            && let Some(state) = state_of(path)
        {
            out.insert(path.to_owned(), state);
        }
    }
}

/// `authorized_keys` for each user under `/home`, plus is covered separately for root.
fn home_key_files() -> Vec<String> {
    let Ok(entries) = std::fs::read_dir("/home") else { return Vec::new() };
    entries
        .flatten()
        .filter_map(|entry| {
            let keys = entry.path().join(".ssh/authorized_keys");
            keys.to_str().map(str::to_owned)
        })
        .collect()
}

/// The size, modification time and (for small files) hash of a path, or None if it is
/// not a readable regular file.
fn state_of(path: &str) -> Option<FileState> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let (size, mtime) = (meta.len(), meta.mtime());
    let hash = if size <= MAX_HASH_BYTES {
        std::fs::read(path)
            .map(|bytes| Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect())
            .unwrap_or_default()
    } else {
        String::new()
    };
    Some(FileState { size, mtime, hash })
}

/// Events for every path that appeared, vanished or changed between two snapshots.
fn diff(prev: &HashMap<String, FileState>, now: &HashMap<String, FileState>) -> Vec<AgentEvent> {
    let mut events = Vec::new();
    for (path, state) in now {
        match prev.get(path) {
            None => events.push(change(path, "created", &state.hash)),
            Some(old) if old != state => events.push(change(path, "modified", &state.hash)),
            Some(_) => {}
        }
    }
    for path in prev.keys() {
        if !now.contains_key(path) {
            events.push(change(path, "removed", ""));
        }
    }
    events
}

/// One file-change event. Sensitive paths are reported a little higher so they stand
/// out even before a rule groups them.
fn change(path: &str, kind: &str, hash: &str) -> AgentEvent {
    let message = format!("{path} was {kind}");
    let mut event = AgentEvent::new(Category::Configuration, "file_changed", message);
    event.severity = if sensitive(path) { Severity::Medium } else { Severity::Low };
    event.field("path", path).field("change", kind).field("sha256", hash)
}

/// Whether a path is one of the most security-relevant files.
fn sensitive(path: &str) -> bool {
    path == "/etc/shadow"
        || path == "/etc/gshadow"
        || path == "/etc/sudoers"
        || path == "/etc/ld.so.preload"
        || path.starts_with("/etc/sudoers.d/")
        || path.ends_with("/.ssh/authorized_keys")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn state(size: u64, mtime: i64, hash: &str) -> FileState {
        FileState { size, mtime, hash: hash.to_owned() }
    }

    #[test]
    fn reports_created_modified_and_removed() {
        let mut prev = HashMap::new();
        prev.insert("/etc/sudoers".to_owned(), state(10, 1, "aa"));
        prev.insert("/etc/crontab".to_owned(), state(5, 1, "bb"));
        let mut now = HashMap::new();
        now.insert("/etc/sudoers".to_owned(), state(12, 2, "cc")); // modified
        now.insert("/etc/cron.d/new".to_owned(), state(3, 3, "dd")); // created
        // /etc/crontab is gone -> removed

        let kinds: HashMap<String, String> = diff(&prev, &now)
            .into_iter()
            .map(|e| {
                let field = |name: &str| {
                    e.fields.iter().find(|(n, _)| *n == name).map(|(_, v)| v.clone()).unwrap_or_default()
                };
                (field("path"), field("change"))
            })
            .collect();
        assert_eq!(kinds["/etc/sudoers"], "modified");
        assert_eq!(kinds["/etc/cron.d/new"], "created");
        assert_eq!(kinds["/etc/crontab"], "removed");
    }

    #[test]
    fn sensitive_paths_are_flagged() {
        assert!(sensitive("/etc/shadow"));
        assert!(sensitive("/etc/sudoers.d/90-cloud"));
        assert!(sensitive("/home/anna/.ssh/authorized_keys"));
        assert!(!sensitive("/etc/hosts"));
    }
}
