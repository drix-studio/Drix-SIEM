//! Removing the agent from this machine, when the SIEM sends a verified uninstall
//! command (see [`crate::transport`]). The caller exits straight after.
//!
//! How much the agent can do itself depends on how it runs:
//! * **Linux**: the service is deliberately unprivileged, so it cannot delete its own
//!   files or unit. It only touches a trigger file; a root `drix-agent-uninstall`
//!   systemd unit (installed beside the agent) watches that path and does the removal.
//! * **macOS**: runs as the user, so a detached helper boots out the LaunchAgent and
//!   deletes the files.
//! * **Windows**: runs as SYSTEM, so a detached helper stops the scheduled task and
//!   deletes the install and data folders.

/// Starts removal of the agent, as far as this platform allows. Returns after the
/// request is made; removal itself finishes after the agent exits.
pub fn perform() {
    #[cfg(target_os = "linux")]
    linux();
    #[cfg(target_os = "macos")]
    macos();
    #[cfg(windows)]
    windows();
}

/// Writes the trigger file the root uninstall unit watches. The agent can write here
/// because the unit grants it a private `RuntimeDirectory` (/run/drix-agent, 0700).
#[cfg(target_os = "linux")]
fn linux() {
    let trigger = std::path::Path::new("/run/drix-agent/uninstall");
    match std::fs::write(trigger, b"") {
        Ok(()) => tracing::info!("asked the system service to remove the agent"),
        Err(error) => {
            tracing::error!(%error, path = %trigger.display(), "could not write the uninstall trigger");
        }
    }
}

/// Spawns a detached helper that waits for the agent to exit, boots out the
/// LaunchAgent, and deletes the files. Paths come from the installer (`macos.sh`).
///
/// `nohup … &` run through a short-lived outer shell reparents the helper to init
/// immediately — before it boots out the agent's job — so `launchctl bootout` does
/// not take the helper down with it. (The project forbids unsafe, so no `setsid`
/// via `pre_exec`; macOS has no `setsid` command either.) The inner script's
/// `$HOME`/`$(id -u)` stay single-quoted here so the inner shell expands them.
#[cfg(target_os = "macos")]
fn macos() {
    use std::process::{Command, Stdio};

    let inner = "sleep 3; L=local.drix-siem.agent; \
        launchctl bootout \"gui/$(id -u)/$L\" 2>/dev/null || true; \
        rm -f \"$HOME/Library/LaunchAgents/$L.plist\" \"$HOME/Library/Logs/drix-siem-agent.log\"; \
        rm -rf \"$HOME/Library/Application Support/Drix SIEM\"";
    let outer = format!("nohup /bin/sh -c '{inner}' >/dev/null 2>&1 &");
    let result = Command::new("/bin/sh")
        .arg("-c")
        .arg(outer)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    if let Err(error) = result {
        tracing::error!(%error, "could not start the uninstall helper");
    }
}

/// Spawns a detached PowerShell helper (the agent runs as SYSTEM, so it can) that
/// waits for the agent to exit, stops and removes the scheduled task, and deletes the
/// install and data folders. Names and paths come from the installer (`windows.ps1`).
#[cfg(windows)]
fn windows() {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP, so the helper outlives the agent.
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    let script = "\
        Start-Sleep -Seconds 3; \
        $ErrorActionPreference='SilentlyContinue'; \
        Stop-ScheduledTask -TaskName 'Drix SIEM agent'; \
        Unregister-ScheduledTask -TaskName 'Drix SIEM agent' -Confirm:$false; \
        Get-Process -Name 'drix-agent' | Stop-Process -Force; \
        Start-Sleep -Seconds 1; \
        Remove-Item -Recurse -Force \"$env:ProgramFiles\\Drix SIEM Agent\"; \
        Remove-Item -Recurse -Force \"$env:ProgramData\\Drix SIEM Agent\"";
    let result = Command::new("powershell.exe")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", script])
        .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    if let Err(error) = result {
        tracing::error!(%error, "could not start the uninstall helper");
    }
}
