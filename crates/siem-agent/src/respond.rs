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

/// Ends the process with this PID. The PID is validated as digits before use. Returns
/// `Ok(())` when the process was killed, or `Err(reason)` with a short reason for the
/// acknowledgement the agent sends back to the SIEM.
#[cfg(target_os = "linux")]
pub fn kill(pid: &str) -> Result<(), String> {
    if pid.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) {
        tracing::warn!(pid, "ignoring a kill command with a non-numeric PID");
        return Err("the PID was not a number".to_owned());
    }
    // SIGKILL cannot be caught or ignored, so a hostile process cannot survive it.
    match std::process::Command::new("kill").args(["-KILL", pid]).status() {
        Ok(status) if status.success() => {
            tracing::info!(pid, "killed a process on the SIEM's request");
            Ok(())
        }
        Ok(_) => {
            tracing::warn!(pid, "could not kill the process (already gone, or not permitted)");
            Err("the process was already gone, or could not be killed".to_owned())
        }
        Err(error) => {
            tracing::error!(%error, "could not run kill");
            Err(format!("could not run kill: {error}"))
        }
    }
}

/// The port of the collector, so isolation can keep the SIEM reachable. Parsed from the
/// agent's `--server host:port`.
#[cfg(target_os = "linux")]
fn collector_port(server: &str) -> Option<u16> {
    server.rsplit_once(':').and_then(|(_, port)| port.parse().ok())
}

/// Cuts the machine off the network, keeping only loopback, already-open connections,
/// DNS, and traffic to the collector's port (so the agent can keep reporting and
/// reconnect). Also schedules an automatic lift after [`ISOLATE_MINUTES`].
#[cfg(target_os = "linux")]
pub fn isolate(server: &str) -> Result<(), String> {
    let Some(port) = collector_port(server) else {
        tracing::error!(server, "cannot isolate: the collector port is unknown");
        return Err("the collector port is unknown".to_owned());
    };
    // A self-contained ruleset in its own table, so lifting it is one delete and it
    // does not disturb any firewall the machine already runs.
    let ruleset = format!(
        "table inet {table} {{\n\
         \tchain input {{\n\
         \t\ttype filter hook input priority -300; policy drop;\n\
         \t\tiif lo accept\n\
         \t\tct state established,related accept\n\
         \t\tudp sport 53 accept\n\
         \t\ttcp sport {port} accept\n\
         \t}}\n\
         \tchain output {{\n\
         \t\ttype filter hook output priority -300; policy drop;\n\
         \t\toif lo accept\n\
         \t\tct state established,related accept\n\
         \t\tudp dport 53 accept\n\
         \t\ttcp dport {port} accept\n\
         \t}}\n\
         \tchain forward {{\n\
         \t\ttype filter hook forward priority -300; policy drop;\n\
         \t}}\n\
         }}\n",
        table = ISOLATE_TABLE,
    );
    // Replace any existing copy first, so re-isolating is clean and idempotent.
    let _ = run_nft(&format!("delete table inet {ISOLATE_TABLE}"));
    match run_nft(&ruleset) {
        Ok(()) => {
            tracing::warn!("isolated this machine from the network on the SIEM's request");
            schedule_auto_lift();
            Ok(())
        }
        Err(error) => {
            tracing::error!(%error, "could not isolate this machine");
            Err(format!("could not apply the firewall ruleset: {error}"))
        }
    }
}

/// Restores normal networking by removing the isolation table, and cancels the pending
/// automatic lift.
#[cfg(target_os = "linux")]
pub fn unisolate() -> Result<(), String> {
    match run_nft(&format!("delete table inet {ISOLATE_TABLE}")) {
        Ok(()) => tracing::warn!("restored this machine's network on the SIEM's request"),
        // Not an error worth shouting about: it may simply not have been isolated.
        Err(error) => tracing::info!(%error, "nothing to restore, or could not remove isolation"),
    }
    let _ = std::process::Command::new("systemctl")
        .args(["stop", "drix-agent-unisolate.timer"])
        .status();
    // Restoring is best-effort and reports success either way: the goal state (not
    // isolated) holds whether or not a table was there to remove.
    Ok(())
}

/// Schedules a one-off `nft delete` after [`ISOLATE_MINUTES`] via a transient systemd
/// timer, so isolation lifts itself even if the agent is stopped in the meantime.
#[cfg(target_os = "linux")]
fn schedule_auto_lift() {
    let result = std::process::Command::new("systemd-run")
        .args([
            "--unit=drix-agent-unisolate",
            &format!("--on-active={ISOLATE_MINUTES}min"),
            "--timer-property=AccuracySec=1s",
            "nft",
            "delete",
            "table",
            "inet",
            ISOLATE_TABLE,
        ])
        .status();
    if let Err(error) = result {
        tracing::warn!(%error, "could not schedule the automatic lift of isolation");
    }
}

/// Feeds a ruleset or command to `nft -f -` on standard input.
#[cfg(target_os = "linux")]
fn run_nft(input: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input.as_bytes())?;
    }
    let status = child.wait()?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!("nft exited with {status}")))
    }
}

// Response actions are implemented for Linux only. On other systems they are accepted
// (the signature still proves the SIEM sent them) but do nothing but say so.
#[cfg(not(target_os = "linux"))]
pub fn kill(_pid: &str) -> Result<(), String> {
    tracing::warn!("a kill command was received, but this platform does not support it");
    Err("not supported on this platform".to_owned())
}
#[cfg(not(target_os = "linux"))]
pub fn isolate(_server: &str) -> Result<(), String> {
    tracing::warn!("an isolate command was received, but this platform does not support it");
    Err("not supported on this platform".to_owned())
}
#[cfg(not(target_os = "linux"))]
pub fn unisolate() -> Result<(), String> {
    tracing::warn!("an unisolate command was received, but this platform does not support it");
    Err("not supported on this platform".to_owned())
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    fn reads_the_collector_port() {
        assert_eq!(super::collector_port("siem.example:6514"), Some(6514));
        assert_eq!(super::collector_port("[::1]:6514"), Some(6514));
        assert_eq!(super::collector_port("no-port"), None);
    }
}
