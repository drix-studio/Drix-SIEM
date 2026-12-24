#![cfg_attr(not(target_os = "linux"), allow(dead_code))]
//! Process-execution telemetry — the core EDR signal on Linux.
//!
//! Every newly started process is reported with its command line, parent, user and a
//! hash of its executable, so the SIEM can spot reverse shells, dropped tools and
//! living-off-the-land activity.
//!
//! It works by scanning `/proc` several times a second and reporting processes it has
//! not seen before. A process is identified by its PID together with the kernel's
//! start-time counter, so a reused PID still counts as a new process. Reading other
//! users' entries under `/proc` needs the privileges the agent now runs with.
//!
//! Polling misses only processes that start *and* exit within one interval. A kernel
//! real-time source (the netlink process connector) can replace [`Watcher::scan`]
//! later without changing the events it produces.

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::time::Duration;

use sha2::{Digest, Sha256};
use siem_schema::{Category, Outcome, Severity};

use crate::event::AgentEvent;
use crate::queue::Queue;

/// How often to scan `/proc`. Fast enough to catch interactive activity, slow enough
/// to stay cheap on a busy machine.
const SCAN_INTERVAL: Duration = Duration::from_millis(300);
/// Executables larger than this are not hashed; their path is still reported. A hash
/// is for matching known-bad binaries, which are small; this only bounds the cost.
const MAX_HASH_BYTES: u64 = 64 * 1024 * 1024;

/// Scans `/proc` forever, reporting each newly started process.
pub async fn run(queue: Queue) {
    // First pass: learn what is already running without reporting it, so startup does
    // not emit an event for every existing process. Done off the runtime thread.
    let mut watcher = match tokio::task::spawn_blocking(Watcher::seeded).await {
        Ok(watcher) => watcher,
        Err(error) => {
            tracing::warn!(%error, "could not read /proc; process telemetry is off");
            return;
        }
    };
    let mut tick = tokio::time::interval(SCAN_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        // A scan reads many small files and may hash a binary, so keep it off the
        // single-threaded runtime: hand the watcher to a blocking task and take it back.
        match tokio::task::spawn_blocking(move || {
            let mut watcher = watcher;
            let events = watcher.scan();
            (watcher, events)
        })
        .await
        {
            Ok((returned, events)) => {
                watcher = returned;
                for event in events {
                    queue.push(event);
                }
            }
            Err(error) => {
                // A panic in the scan (should not happen) must not silence telemetry
                // or, worse, re-seed to empty and report every process at once.
                tracing::warn!(%error, "process scan failed; retrying");
                watcher = tokio::task::spawn_blocking(Watcher::seeded).await.unwrap_or_default();
            }
        }
    }
}

/// Remembers which processes have been reported, so each is reported once.
#[derive(Default)]
struct Watcher {
    /// PID to its start-time counter, for processes already reported. A different
    /// start time for the same PID means the PID was reused by a new process.
    seen: HashMap<u32, u64>,
    /// uid to user name, from `/etc/passwd`. Re-read when a uid is not yet known.
    users: HashMap<u32, String>,
    /// Executable path to (size, mtime, hash), so each binary is hashed only once.
    hashes: HashMap<String, (u64, i64, String)>,
}

impl Watcher {
    /// A watcher that already knows every running process, so it reports only new ones.
    fn seeded() -> Self {
        let mut watcher = Watcher::default();
        watcher.load_users();
        for (pid, start) in current_processes() {
            watcher.seen.insert(pid, start);
        }
        watcher
    }

    /// Reports processes started since the last scan, and forgets ones that have gone.
    fn scan(&mut self) -> Vec<AgentEvent> {
        let mut events = Vec::new();
        let mut now = HashMap::with_capacity(self.seen.len() + 8);
        for (pid, start) in current_processes() {
            now.insert(pid, start);
            // New PID, or the same PID reused by a different process.
            if self.seen.get(&pid) != Some(&start)
                && let Some(event) = self.describe(pid)
            {
                events.push(event);
            }
        }
        // Drop processes that have exited, so the map does not grow without bound.
        self.seen = now;
        events
    }

    /// Builds an event for process `pid`, or None if it is a kernel thread or already
    /// gone. Reads from `/proc/<pid>`; any missing part is left out.
    fn describe(&mut self, pid: u32) -> Option<AgentEvent> {
        let base = format!("/proc/{pid}");
        let (comm, ppid, _start) = read_stat(&base)?;
        let cmdline = read_cmdline(&base);
        let exe = read_exe(&base);
        // A kernel thread has no executable and no arguments: not worth reporting.
        if exe.is_none() && cmdline.is_empty() {
            return None;
        }
        let user = self.user_for(&base);
        let parent = ppid.and_then(|ppid| read_comm(&format!("/proc/{ppid}")));
        let display = if cmdline.is_empty() { comm.clone() } else { cmdline.clone() };
        let who = if user.is_empty() { "a process".to_owned() } else { user.clone() };
        let message = format!("{who} ran {display}");
        let hash = exe.as_deref().map(|exe| self.hash_of(exe)).unwrap_or_default();

        let mut event = AgentEvent::new(Category::System, "process_started", message);
        event.process = exe.as_deref().map(basename).unwrap_or(&comm).to_owned();
        event.outcome = Outcome::Success;
        event.severity = Severity::Info;
        Some(
            event
                .field("pid", pid)
                .field("ppid", ppid.unwrap_or(0))
                .field("parent", parent.unwrap_or_default())
                .field("exe", exe.unwrap_or_default())
                .field("command", cmdline)
                .field("user", user)
                .field("sha256", hash),
        )
    }

    /// The user name owning the process, from the owner of its `/proc` entry.
    fn user_for(&mut self, base: &str) -> String {
        let Ok(meta) = std::fs::metadata(base) else { return String::new() };
        let uid = meta.uid();
        if let Some(name) = self.users.get(&uid) {
            return name.clone();
        }
        // A uid added since startup (a freshly created account): re-read once.
        self.load_users();
        self.users.get(&uid).cloned().unwrap_or_else(|| uid.to_string())
    }

    /// The SHA-256 of an executable, hashing each binary only once (keyed on path,
    /// size and mtime). Empty if it cannot be read or is too large.
    fn hash_of(&mut self, path: &str) -> String {
        // "/usr/bin/foo (deleted)" — the file is gone; nothing to hash.
        if path.ends_with(" (deleted)") {
            return String::new();
        }
        let Ok(meta) = std::fs::metadata(path) else { return String::new() };
        let (size, mtime) = (meta.len(), meta.mtime());
        if let Some((s, m, hash)) = self.hashes.get(path)
            && *s == size
            && *m == mtime
        {
            return hash.clone();
        }
        if size > MAX_HASH_BYTES {
            return String::new();
        }
        let Ok(bytes) = std::fs::read(path) else { return String::new() };
        let hash: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
        self.hashes.insert(path.to_owned(), (size, mtime, hash.clone()));
        hash
    }

    /// (Re)reads `/etc/passwd` into the uid-to-name map.
    fn load_users(&mut self) {
        let text = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
        for line in text.lines() {
            let mut fields = line.split(':');
            let name = fields.next().unwrap_or_default();
            let _password = fields.next();
            if let Some(uid) = fields.next().and_then(|u| u.parse::<u32>().ok()) {
                self.users.insert(uid, name.to_owned());
            }
        }
    }
}

/// The PIDs under `/proc` paired with each one's start-time counter (stat field 22).
#[cfg(target_os = "linux")]
fn current_processes() -> Vec<(u32, u64)> {
    let Ok(entries) = std::fs::read_dir("/proc") else { return Vec::new() };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
        if let Some((_comm, _ppid, start)) = read_stat(&format!("/proc/{pid}")) {
            out.push((pid, start));
        }
    }
    out
}

#[cfg(not(target_os = "linux"))]
fn current_processes() -> Vec<(u32, u64)> {
    Vec::new()
}

/// From `/proc/<pid>/stat`: the command name, the parent PID, and the start-time
/// counter (field 22). None if the file cannot be read or is malformed.
fn read_stat(base: &str) -> Option<(String, Option<u32>, u64)> {
    let text = std::fs::read_to_string(format!("{base}/stat")).ok()?;
    // comm (field 2) is wrapped in parentheses and may itself contain ')' and spaces,
    // so split at the LAST ')': everything after it is whitespace-separated fields,
    // starting at field 3 (state).
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    let comm = text.get(open + 1..close)?.to_owned();
    let rest = text.get(close + 1..)?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // rest[0] = field 3 (state); so field N is rest[N - 3].
    let ppid = fields.get(1).and_then(|p| p.parse::<u32>().ok());
    let start = fields.get(19).and_then(|s| s.parse::<u64>().ok())?;
    Some((comm, ppid, start))
}

/// The contents of `/proc/<pid>/cmdline` as a readable command line. Arguments are
/// NUL-separated on disk; they are joined with spaces here. Empty for kernel threads.
fn read_cmdline(base: &str) -> String {
    let Ok(bytes) = std::fs::read(format!("{base}/cmdline")) else { return String::new() };
    let parts: Vec<String> = bytes
        .split(|b| *b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect();
    parts.join(" ")
}

/// The target of the `/proc/<pid>/exe` symlink (the executable's path), if readable.
fn read_exe(base: &str) -> Option<String> {
    std::fs::read_link(format!("{base}/exe")).ok().map(|path| path.to_string_lossy().into_owned())
}

/// The command name from `/proc/<pid>/comm` (used for the parent's name).
fn read_comm(base: &str) -> Option<String> {
    std::fs::read_to_string(format!("{base}/comm")).ok().map(|name| name.trim().to_owned())
}

/// The last path component of an executable path.
fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_stat_line_with_a_tricky_command_name() {
        // comm is "(sh) :)" — contains spaces and parentheses.
        let line = "1234 ((sh) :)) S 1000 1234 1234 0 -1 4194304 100 0 0 0 1 2 3 4 \
                    20 0 1 0 987654 1000 0 0";
        // Rebuild it so field 22 (start time) is clearly 987654.
        let (comm, ppid, start) = read_stat_from(line).unwrap();
        assert_eq!(comm, "(sh) :)");
        assert_eq!(ppid, Some(1000));
        assert_eq!(start, 987654);
    }

    #[test]
    fn basename_takes_the_last_component() {
        assert_eq!(basename("/usr/bin/curl"), "curl");
        assert_eq!(basename("curl"), "curl");
    }

    /// Like [`read_stat`] but over an in-memory line, for the test above.
    fn read_stat_from(text: &str) -> Option<(String, Option<u32>, u64)> {
        let open = text.find('(')?;
        let close = text.rfind(')')?;
        let comm = text.get(open + 1..close)?.to_owned();
        let rest = text.get(close + 1..)?;
        let fields: Vec<&str> = rest.split_whitespace().collect();
        let ppid = fields.get(1).and_then(|p| p.parse::<u32>().ok());
        let start = fields.get(19).and_then(|s| s.parse::<u64>().ok())?;
        Some((comm, ppid, start))
    }
}
