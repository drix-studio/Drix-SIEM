//! Commands the SIEM sends to agents (currently only "uninstall").
//!
//! A command is signed here with a long-lived ed25519 key the SIEM holds; the agent
//! verifies it with the matching public key baked into its installer. It is written
//! into a per-serial file on the shared agent-state volume, next to the revocation
//! list; the collector relays it to the agent over the agent's existing connection.
//! Signing end to end means a collector (which only relays the bytes) cannot forge a
//! command, and the signature is bound to the device serial so it cannot be replayed
//! against another device.

use std::path::{Path, PathBuf};

use ed25519_dalek::{Signer, SigningKey};
use serde::Serialize;

use crate::error::ApiError;
use crate::store::Store;

/// The name of the signing key in the store.
pub const SIGNING_KEY: &str = "agent_command";
/// Remove the agent from its machine.
pub const UNINSTALL: &str = "uninstall";
/// Kill a process on the agent's machine (arg = PID).
pub const KILL: &str = "kill";
/// Cut the machine off the network, leaving only the SIEM reachable.
pub const ISOLATE: &str = "isolate";
/// Restore normal networking after an isolate.
pub const UNISOLATE: &str = "unisolate";
/// Replace the agent's own binary (arg = the new binary's sha256; the binary itself
/// travels in the command's `binary` field and is checked against that hash).
pub const UPDATE: &str = "update";

/// The agent binaries the SIEM can deliver, by their path under the agents directory.
const AGENT_BINARIES: &[&str] = &[
    "linux-x86_64/siem-agent",
    "linux-aarch64/siem-agent",
    "macos/siem-agent",
    "windows-x86_64/siem-agent.exe",
];

/// Loads the agent-command signing key, generating it on first use.
pub async fn signing_key(store: &Store) -> anyhow::Result<SigningKey> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    let seed = store.signing_seed(SIGNING_KEY, seed).await?;
    Ok(SigningKey::from_bytes(&seed))
}

/// The public key agents verify commands against, as lower-case hex.
pub fn public_key_hex(key: &SigningKey) -> String {
    key.verifying_key().to_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

/// The bytes that are signed: a fixed label and the command fields, newline-joined.
/// The agent rebuilds this exactly, so the format must not change without a version
/// bump in the `v` field. `arg` is the command's parameter (the PID for `kill`), empty
/// for commands that take none.
fn message(kind: &str, serial: &str, arg: &str, issued_at: i64) -> Vec<u8> {
    format!("drix-agent-command\n2\n{kind}\n{serial}\n{arg}\n{issued_at}").into_bytes()
}

#[derive(Serialize)]
struct Signed<'a> {
    v: u8,
    command: &'a str,
    serial: &'a str,
    arg: &'a str,
    issued_at: i64,
    /// ed25519 signature over [`message`], lower-case hex.
    sig: String,
    /// For `update` only: the new binary, base64 of its raw bytes. It is not part of
    /// the signed message; the signature binds its sha256 in `arg`, and the agent
    /// checks the bytes against that hash before using them.
    #[serde(skip_serializing_if = "Option::is_none")]
    binary: Option<&'a str>,
}

/// One signed command line (JSON, no trailing newline). `binary` carries the new agent
/// binary for an `update` command and is left out for every other kind.
pub fn sign(
    key: &SigningKey,
    kind: &str,
    serial: &str,
    arg: &str,
    issued_at: i64,
    binary: Option<&str>,
) -> String {
    let sig = key.sign(&message(kind, serial, arg, issued_at));
    let sig = sig.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let signed = Signed { v: 2, command: kind, serial, arg, issued_at, sig, binary };
    serde_json::to_string(&signed).unwrap_or_default()
}

/// The agent binaries available to deliver, as sha256 hex -> base64 of the raw bytes,
/// for embedding in a signed `update` command. Read fresh so a rebuilt binary is
/// picked up; only called when an update is actually waiting.
fn binary_map(agents_dir: &Path) -> std::collections::HashMap<String, String> {
    use base64::Engine;
    use sha2::{Digest, Sha256};
    let mut out = std::collections::HashMap::new();
    for path in AGENT_BINARIES {
        let Ok(bytes) = std::fs::read(agents_dir.join(path)) else { continue };
        let hash: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
        let encoded = base64::engine::general_purpose::STANDARD.encode(&bytes);
        out.insert(hash, encoded);
    }
    out
}

/// The directory holding per-serial command files, beside the revocation file.
pub fn command_dir(revocation_file: &Path) -> PathBuf {
    revocation_file.parent().unwrap_or_else(|| Path::new(".")).join("commands")
}

/// Rewrites the command directory from the waiting commands in the store: one file
/// per serial named by the serial, plus removal of files whose command is gone.
/// Called on every change and once at startup, like the revocation file.
pub async fn write_command_files(
    store: &Store,
    dir: &Path,
    key: &SigningKey,
    agents_dir: Option<&Path>,
) -> Result<(), ApiError> {
    std::fs::create_dir_all(dir).map_err(anyhow::Error::from)?;
    let commands = store.agent_commands().await?;
    // The binary for an `update` command is read and encoded only when one is actually
    // waiting (it is large): sha256 of the raw bytes -> base64 of the raw bytes.
    let binaries = if commands.iter().any(|(_, kind, _, _)| kind == UPDATE) {
        agents_dir.map(binary_map).unwrap_or_default()
    } else {
        std::collections::HashMap::new()
    };
    let mut wanted = std::collections::HashSet::new();
    for (serial, kind, arg, issued_at) in &commands {
        // Only plain hex serials become file names, so a command can never escape the
        // directory. Issued serials are 128-bit hex, so this never rejects a real one.
        if serial.is_empty() || !serial.bytes().all(|b| b.is_ascii_hexdigit()) {
            tracing::warn!(serial, "skipping a command with a non-hex serial");
            continue;
        }
        // An update must carry the matching binary; without it there is nothing to send.
        let binary = if kind == UPDATE {
            match binaries.get(arg) {
                Some(encoded) => Some(encoded.as_str()),
                None => {
                    tracing::warn!(serial, hash = %arg, "no agent binary matches this update; skipping");
                    continue;
                }
            }
        } else {
            None
        };
        wanted.insert(serial.clone());
        let body = sign(key, kind, serial, arg, *issued_at, binary);
        let path = dir.join(serial);
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, body).map_err(anyhow::Error::from)?;
        std::fs::rename(&tmp, &path).map_err(anyhow::Error::from)?;
    }
    // Remove files for serials that no longer have a command.
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            // A leftover temp file, or one whose command is gone.
            if name.ends_with(".tmp") || !wanted.contains(name) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    use super::*;

    #[test]
    fn a_signed_command_verifies_with_the_public_key() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let line = sign(&key, KILL, "ab12", "4242", 1_700_000_000, None);
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["command"], "kill");
        assert_eq!(value["serial"], "ab12");
        assert_eq!(value["arg"], "4242");

        // What the agent does: rebuild the message and check the signature.
        let pk: [u8; 32] = {
            let hex = public_key_hex(&key);
            let bytes: Vec<u8> =
                (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
            bytes.try_into().unwrap()
        };
        let sig_hex = value["sig"].as_str().unwrap();
        let sig: Vec<u8> =
            (0..sig_hex.len()).step_by(2).map(|i| u8::from_str_radix(&sig_hex[i..i + 2], 16).unwrap()).collect();
        let verifying = VerifyingKey::from_bytes(&pk).unwrap();
        let signature = Signature::from_slice(&sig).unwrap();
        verifying.verify(&message(KILL, "ab12", "4242", 1_700_000_000), &signature).unwrap();

        // A different serial must not verify against this signature.
        assert!(verifying.verify(&message(KILL, "ffff", "4242", 1_700_000_000), &signature).is_err());
        // Nor a different argument (a different PID).
        assert!(verifying.verify(&message(KILL, "ab12", "9999", 1_700_000_000), &signature).is_err());
    }
}
