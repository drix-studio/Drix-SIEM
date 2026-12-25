//! Delivers events to the collector over TLS, and keeps trying when it is away.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use anyhow::{Context, bail};
use chrono::Utc;
use ed25519_dalek::{Signature, VerifyingKey};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use siem_schema::Outcome;

use crate::event::AgentEvent;

const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PAUSE: Duration = Duration::from_secs(60);

/// A verified command from the SIEM.
struct Command {
    /// "uninstall", "kill", "isolate", "unisolate" or "update".
    kind: String,
    /// The command's parameter: the PID for "kill", the new binary's sha256 for
    /// "update", empty for the rest.
    arg: String,
    /// For "update", the new binary as base64 of its raw bytes. Not part of the signed
    /// message; it is checked against the signed sha256 in `arg` before use.
    binary: Option<String>,
}

/// Lets the agent verify commands the SIEM sends down the collector connection.
struct CommandAuth {
    /// The SIEM's public key; commands are signed with the matching private key.
    verifying: VerifyingKey,
    /// This device's certificate serial. A command names the serial it is for, so
    /// one meant for another device is ignored even if its signature is good.
    serial: String,
    /// The `issued_at` of the last command acted on, so the same command is not run
    /// twice (the collector re-sends it on each reconnect).
    last_acted: AtomicI64,
}

impl CommandAuth {
    /// The command in `line` if it is validly signed for this device and has not been
    /// acted on already. None otherwise.
    fn verify(&self, line: &str) -> Option<Command> {
        let line = line.trim();
        if line.is_empty() {
            return None;
        }
        let value = serde_json::from_str::<serde_json::Value>(line).ok()?;
        let command = value.get("command").and_then(|v| v.as_str()).unwrap_or_default();
        let serial = value.get("serial").and_then(|v| v.as_str()).unwrap_or_default();
        let arg = value.get("arg").and_then(|v| v.as_str()).unwrap_or_default();
        let issued_at = value.get("issued_at").and_then(serde_json::Value::as_i64).unwrap_or_default();
        let sig = value.get("sig").and_then(|v| v.as_str()).unwrap_or_default();
        if serial != self.serial {
            tracing::warn!("ignoring a command addressed to another device");
            return None;
        }
        let sig = hex_to_bytes(sig).and_then(|b| Signature::from_slice(&b).ok())?;
        // Must match the SIEM's commands module byte for byte (format version 2).
        let message = format!("drix-agent-command\n2\n{command}\n{serial}\n{arg}\n{issued_at}");
        if self.verifying.verify_strict(message.as_bytes(), &sig).is_err() {
            tracing::warn!("a command failed signature verification; ignoring it");
            return None;
        }
        // Do not act twice on the same command, and ignore a stale "kill" (its PID may
        // since have been reused). Other kinds are idempotent, so they need no window.
        if issued_at <= self.last_acted.load(Ordering::Relaxed) {
            return None;
        }
        if command == "kill" && (Utc::now().timestamp() - issued_at).abs() > 600 {
            tracing::warn!("ignoring a stale kill command");
            return None;
        }
        self.last_acted.store(issued_at, Ordering::Relaxed);
        tracing::info!(command, "verified a command from the SIEM");
        let binary = value.get("binary").and_then(|v| v.as_str()).map(str::to_owned);
        Some(Command { kind: command.to_owned(), arg: arg.to_owned(), binary })
    }
}

/// Decodes a lower-case or mixed-case hex string into bytes; None if it is not hex.
fn hex_to_bytes(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok()).collect()
}

pub struct Transport {
    server: String,
    name: ServerName<'static>,
    tls: TlsConnector,
    host: String,
    /// Set when the installer supplied a command key and serial.
    command: Option<CommandAuth>,
}

impl Transport {
    /// `server` is `host:port`. Only certificates signed by the CA in `ca_file` are
    /// accepted, so nobody else can pose as the collector.
    /// With `cert`, the agent presents a client certificate (sign-in). The collector
    /// then requires it and uses its name as this device's identity.
    pub fn new(
        server: String,
        ca_file: &Path,
        cert: Option<(&Path, &Path)>,
        host: String,
        command: Option<(&str, &str)>,
    ) -> anyhow::Result<Self> {
        // TLS 1.3 with the post-quantum key exchange only: the collector is ours
        // and supports it, so there is no reason to accept anything weaker.
        let kx = siem_tls::KeyExchange::PostQuantum;
        let config = match cert {
            Some((cert_file, key_file)) => {
                siem_tls::client_config_with_cert(ca_file, cert_file, key_file, kx)?
            }
            None => siem_tls::client_config(ca_file, kx)?,
        };
        let (name, _port) = server.rsplit_once(':').context("the server must be given as host:port")?;
        let name = ServerName::try_from(name.to_owned()).context("invalid server name")?;
        // A bad key disables commands rather than stopping the agent: sending events
        // is its main job and must not depend on the command key being well-formed.
        let command = command.and_then(|(pubkey, serial)| {
            let key = hex_to_bytes(pubkey)
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .and_then(|b| VerifyingKey::from_bytes(&b).ok());
            match key {
                Some(verifying) => Some(CommandAuth {
                    verifying,
                    serial: serial.to_owned(),
                    last_acted: AtomicI64::new(0),
                }),
                None => {
                    tracing::warn!("the command key is not a valid ed25519 public key; commands disabled");
                    None
                }
            }
        });
        Ok(Transport { name, server, tls: TlsConnector::from(Arc::new(config)), host, command })
    }

    /// Runs until every [`crate::queue::Queue`] is gone.
    pub async fn run(&self, mut events: mpsc::Receiver<AgentEvent>) {
        let mut pause = Duration::from_secs(1);
        // Survives a lost connection, so that the event in hand is sent again.
        let mut pending: Option<AgentEvent> = None;
        let mut reported = false;
        loop {
            match self.connect().await {
                Ok(stream) => {
                    tracing::info!(
                        server = self.server,
                        tls = siem_tls::describe(stream.get_ref().1),
                        "connected"
                    );
                    (pause, reported) = (Duration::from_secs(1), false);
                    match self.deliver(stream, &mut events, &mut pending).await {
                        Ok(()) => return,
                        Err(error) => tracing::warn!(%error, "connection lost"),
                    }
                }
                // Once per outage, not once per attempt.
                Err(error) if !reported => {
                    reported = true;
                    tracing::warn!(error = format!("{error:#}"), "cannot connect; will keep trying");
                }
                Err(_) => {}
            }
            sleep(pause).await;
            pause = (pause * 2).min(MAX_PAUSE);
        }
    }

    async fn connect(&self) -> anyhow::Result<TlsStream<TcpStream>> {
        timeout(TIMEOUT, async {
            let tcp = TcpStream::connect(&self.server).await?;
            Ok(self.tls.connect(self.name.clone(), tcp).await?)
        })
        .await
        .context("timed out")?
    }

    async fn deliver(
        &self,
        stream: TlsStream<TcpStream>,
        events: &mut mpsc::Receiver<AgentEvent>,
        pending: &mut Option<AgentEvent>,
    ) -> anyhow::Result<()> {
        let (reader, mut writer) = tokio::io::split(stream);
        // The collector normally stays silent; when it does speak, it is a command
        // line (one per line). Reading lines also notices a hang-up (end of stream).
        let mut reader = BufReader::new(reader);
        let mut line = String::new();
        loop {
            if pending.is_none() {
                line.clear();
                tokio::select! {
                    event = events.recv() => match event {
                        Some(event) => *pending = Some(event),
                        None => {
                            writer.shutdown().await?;
                            return Ok(());
                        }
                    },
                    read = reader.read_line(&mut line) => match read {
                        // End of stream: the collector hung up.
                        Ok(0) => bail!("closed by the collector"),
                        Ok(_) => {
                            if let Some(auth) = self.command.as_ref()
                                && let Some(command) = auth.verify(&line)
                            {
                                self.act_on(&command, &auth.serial, &mut writer).await?;
                            }
                            // Anything else from the collector is ignored.
                            continue;
                        }
                        Err(error) => return Err(error.into()),
                    },
                }
            }
            if let Some(event) = pending.as_ref() {
                self.send_event(&mut writer, event).await?;
                *pending = None;
            }
        }
    }

    /// Carries out a verified command and reports the outcome back to the SIEM over the
    /// same connection, so an operator sees what happened instead of a request that
    /// hangs. Uninstall reports success and then stops the agent.
    async fn act_on<W: AsyncWriteExt + Unpin>(
        &self,
        command: &Command,
        serial: &str,
        writer: &mut W,
    ) -> anyhow::Result<()> {
        // A static name for the acknowledgement; also rejects unknown kinds.
        let kind: &'static str = match command.kind.as_str() {
            "uninstall" => "uninstall",
            "kill" => "kill",
            "isolate" => "isolate",
            "unisolate" => "unisolate",
            "update" => "update",
            other => {
                tracing::warn!(command = other, "ignoring an unknown command");
                return Ok(());
            }
        };
        if kind == "uninstall" {
            crate::uninstall::perform();
            tracing::info!("uninstalling on the SIEM's request; stopping");
            // Confirm before we go. Best effort: the agent is leaving either way, but a
            // flushed ack is what lets the dashboard show "uninstalled".
            let ack = AgentEvent::command_ack(serial, "uninstall", Outcome::Success, "");
            if let Err(error) = self.send_event(writer, &ack).await {
                tracing::warn!(%error, "could not confirm the uninstall to the SIEM");
            }
            std::process::exit(0);
        }
        if kind == "update" {
            // Already running the requested build? Then this is a command re-sent after
            // we restarted onto it (the collector resends until the SIEM clears it, and a
            // restart resets the in-memory dedup). Confirm and keep running — never swap
            // and exit again, which would be a restart loop.
            if crate::update::running_hash().as_deref() == Some(command.arg.as_str()) {
                tracing::info!("already on the requested build; nothing to update");
                let ack = AgentEvent::command_ack(serial, "update", Outcome::Success, "");
                return self.send_event(writer, &ack).await;
            }
            match self.apply_update(command) {
                Ok(()) => {
                    tracing::info!("updated on the SIEM's request; restarting");
                    // Confirm before we restart; systemd starts the new binary.
                    let ack = AgentEvent::command_ack(serial, "update", Outcome::Success, "");
                    if let Err(error) = self.send_event(writer, &ack).await {
                        tracing::warn!(%error, "could not confirm the update to the SIEM");
                    }
                    std::process::exit(0);
                }
                Err(reason) => {
                    // Stay on the current binary and report why, so the operator knows.
                    tracing::error!(reason, "could not apply the update; keeping the current binary");
                    let ack = AgentEvent::command_ack(serial, "update", Outcome::Failure, &reason);
                    return self.send_event(writer, &ack).await;
                }
            }
        }
        let result = match kind {
            "kill" => crate::respond::kill(&command.arg),
            "isolate" => crate::respond::isolate(&self.server),
            "unisolate" => crate::respond::unisolate(),
            // The arms above cover every kind that reaches here.
            _ => return Ok(()),
        };
        let (outcome, detail) = match result {
            Ok(()) => (Outcome::Success, String::new()),
            Err(reason) => (Outcome::Failure, reason),
        };
        let ack = AgentEvent::command_ack(serial, kind, outcome, &detail);
        self.send_event(writer, &ack).await
    }

    /// Writes one event to the collector as an octet-counted syslog frame: the length
    /// comes first, so content cannot break framing.
    async fn send_event<W: AsyncWriteExt + Unpin>(
        &self,
        writer: &mut W,
        event: &AgentEvent,
    ) -> anyhow::Result<()> {
        let message = event.to_syslog(&self.host);
        let frame = format!("{} {message}", message.len());
        timeout(TIMEOUT, async {
            writer.write_all(frame.as_bytes()).await?;
            writer.flush().await
        })
        .await
        .context("timed out")??;
        Ok(())
    }

    /// Decodes the new binary from an `update` command, checks it against the sha256 the
    /// signature covers (`arg`), and replaces the running binary. The hash check is what
    /// makes the delivery safe: the signature authenticates the hash, and the bytes must
    /// match it, so a corrupted or swapped binary is refused.
    fn apply_update(&self, command: &Command) -> Result<(), String> {
        use base64::Engine;
        use sha2::{Digest, Sha256};

        let Some(encoded) = command.binary.as_deref() else {
            return Err("the update carried no binary".to_owned());
        };
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|e| format!("the update binary was not valid base64: {e}"))?;
        let hash: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
        if hash != command.arg {
            return Err("the update binary did not match its signed hash".to_owned());
        }
        crate::update::apply(&bytes)
    }
}
