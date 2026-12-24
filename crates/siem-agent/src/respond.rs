#![cfg_attr(not(target_os = "linux"), allow(dead_code))]
//! Response actions the SIEM can ask a verified agent to carry out: end a process, or
//! cut the machine off the network and put it back. Each is driven by a signed command
//! (see [`crate::transport`]); this module only performs the action once the signature
//! and the target device have been checked.
//!
//! Isolation is deliberately cautious: besides dropping all other traffic it keeps the
//! SIEM reachable (so the agent can still report and be told to reconnect), and it
//! schedules an automatic lift with a transient systemd timer, so a mistake cannot
//! strand the machine even if the agent is then stopped.

/// The dedicated nftables table isolation installs; lifting it just deletes the table.
#[cfg(target_os = "linux")]
const ISOLATE_TABLE: &str = "drix_isolate";
/// How long isolation lasts before it lifts itself unless renewed.
#[cfg(target_os = "linux")]
const ISOLATE_MINUTES: u32 = 30;

/// Ends the process with this PID. The PID is validated as digits before use.
#[cfg(target_os = "linux")]
pub fn kill(pid: &str) {
    if pid.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) {
        tracing::warn!(pid, "ignoring a kill command with a non-numeric PID");
        return;
    }
    // SIGKILL cannot be caught or ignored, so a hostile process cannot survive it.
    match std::process::Command::new("kill").args(["-KILL", pid]).status() {
        Ok(status) if status.success() => tracing::info!(pid, "killed a process on the SIEM's request"),
        Ok(_) => tracing::warn!(pid, "could not kill the process (already gone, or not permitted)"),
        Err(error) => tracing::error!(%error, "could not run kill"),
    }
}

