//! Delivers events to the collector over TLS, and keeps trying when it is away.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::event::AgentEvent;

const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PAUSE: Duration = Duration::from_secs(60);

pub struct Transport {
    server: String,
    name: ServerName<'static>,
    tls: TlsConnector,
    host: String,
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
        Ok(Transport { name, server, tls: TlsConnector::from(Arc::new(config)), host })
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
        let (mut reader, mut writer) = tokio::io::split(stream);
        let mut nothing = [0; 16];
        loop {
            if pending.is_none() {
                tokio::select! {
                    event = events.recv() => match event {
                        Some(event) => *pending = Some(event),
                        None => {
                            writer.shutdown().await?;
                            return Ok(());
                        }
                    },
                    // The collector never answers, so anything here means it hung up.
                    // Noticing now avoids writing an event into a dead connection.
                    _ = reader.read(&mut nothing) => bail!("closed by the collector"),
                }
            }
            if let Some(event) = pending.as_ref() {
                let message = event.to_syslog(&self.host);
                // Octet counting: the length comes first, so content cannot break framing.
                let frame = format!("{} {message}", message.len());
                timeout(TIMEOUT, async {
                    writer.write_all(frame.as_bytes()).await?;
                    writer.flush().await
                })
                .await
                .context("timed out")??;
                *pending = None;
            }
        }
    }
}
