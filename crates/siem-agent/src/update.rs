//! Replaces the running agent binary with one the SIEM sent in a signed `update`
//! command (see [`crate::transport`]). By the time we get here the new binary has been
//! authenticated — the command's ed25519 signature binds its sha256, and the caller has
//! checked the bytes against that hash — so this module only has to put the binary in
//! place. The running process keeps the old inode until it exits; systemd then starts
//! the new file (`Restart=always`).

/// The sha256 of the running agent binary, as hex. This is the agent's version: it
/// changes with every build, so the SIEM can tell an agent apart from the latest one,
/// and the agent can tell whether an update command has already been applied. None if
/// the binary cannot be read.
pub fn running_hash() -> Option<String> {
    use sha2::{Digest, Sha256};
    let path = std::env::current_exe().ok()?;
    let bytes = std::fs::read(path).ok()?;
    Some(Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect())
}

/// Writes `bytes` over the running executable, atomically. Returns a short reason on
/// failure, for the acknowledgement the agent sends back to the SIEM.
#[cfg(unix)]
pub fn apply(bytes: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    let exe = std::env::current_exe().map_err(|e| format!("cannot find the agent's own path: {e}"))?;
    let dir = exe.parent().ok_or_else(|| "the agent's path has no directory".to_owned())?;
    // A temp file in the same directory, so the rename that follows is atomic (same
    // filesystem) and never leaves a half-written binary in place.
    let tmp = dir.join(".siem-agent.update");
    std::fs::write(&tmp, bytes).map_err(|e| format!("cannot write the new binary: {e}"))?;
    if let Err(e) = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot make the new binary executable: {e}"));
    }
    std::fs::rename(&tmp, &exe).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("cannot replace the binary: {e}")
    })?;
    Ok(())
}

/// Replacing a running executable this way is a Unix trick; elsewhere the command is
/// accepted (the signature still proves the SIEM sent it) but does nothing but say so.
#[cfg(not(unix))]
pub fn apply(_bytes: &[u8]) -> Result<(), String> {
    Err("in-place update is not supported on this platform".to_owned())
}
