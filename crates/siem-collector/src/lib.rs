//! The collector: receives syslog, normalises it, stores it in ClickHouse.
//!
//! ```text
//!  UDP ─┐                                          ┌─► ClickHouse
//!  TCP ─┼─► queue ─► parse + batch ─► writer ──────┤        ▲
//!  TLS ─┘                                          └─► spool┘ (replay)
//! ```
//!
//! Every arrow is a bounded channel. When something on the right is slow, the
//! pressure travels left until senders wait (TCP/TLS) or packets are dropped and
//! counted (UDP). Memory use stays bounded whatever happens.

pub mod config;
pub mod framing;
pub mod gate;
pub mod listeners;
pub mod metrics;
pub mod pipeline;
pub mod spool;
pub mod writer;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use siem_clickhouse::ClickHouse;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use config::Config;
use gate::Gate;
use listeners::Shared;
use metrics::Metrics;
use spool::Spool;
use writer::Writer;

/// A running collector. The addresses are the ones actually bound, which matters
/// when the configuration asks for port 0 (in tests).
pub struct Collector {
    pub udp: Option<SocketAddr>,
    pub tcp: Option<SocketAddr>,
    pub tls: Option<SocketAddr>,
    pub metrics: Arc<Metrics>,
    shutdown: CancellationToken,
    connections: TaskTracker,
    listeners: Vec<JoinHandle<()>>,
    pipeline: JoinHandle<()>,
    writer: JoinHandle<()>,
    replay: JoinHandle<()>,
    reporter: JoinHandle<()>,
}

impl Collector {
    pub async fn start(config: Config) -> anyhow::Result<Self> {
        let clickhouse = ClickHouse::new(&config.clickhouse, Duration::from_secs(30))?;
        let spool = Spool::open(&config.spool.dir, config.spool.max_bytes)
            .with_context(|| format!("opening spool {}", config.spool.dir.display()))?;

        let metrics = Arc::new(Metrics::default());
        let shutdown = CancellationToken::new();
        let connections = TaskTracker::new();
        let (line_tx, line_rx) = mpsc::channel(config.limits.queue_length);
        let (batch_tx, batch_rx) = mpsc::channel(2);

        let shared = Shared {
            queue: line_tx,
            gate: Arc::new(Gate::new(
                config.allowed_senders.clone(),
                config.limits.events_per_second,
                config.limits.burst,
            )),
            metrics: Arc::clone(&metrics),
            limits: config.limits.clone(),
            shutdown: shutdown.clone(),
            connections: connections.clone(),
            revocation_file: config.tls.as_ref().and_then(|t| t.revocation_file.clone()).map(Arc::new),
            // Commands live beside the revocation file, in a `commands` directory.
            command_dir: config
                .tls
                .as_ref()
                .and_then(|t| t.revocation_file.as_ref())
                .and_then(|f| f.parent())
                .map(|p| Arc::new(p.join("commands"))),
        };

        // Bind everything before spawning anything, so a port conflict is a clean
        // startup error and not a half-running service.
        let udp = config.udp_listen.map(listeners::bind_udp).transpose()?;
        let tcp = match config.tcp_listen {
            Some(addr) => Some(listeners::bind_tcp(addr).await?),
            None => None,
        };
        let tls = match &config.tls {
            Some(tls) => Some((listeners::bind_tcp(tls.listen).await?, listeners::tls_acceptor(tls)?)),
            None => None,
        };
        let udp_addr = udp.as_ref().map(|s| s.local_addr()).transpose()?;
        let tcp_addr = tcp.as_ref().map(|s| s.local_addr()).transpose()?;
        let tls_addr = tls.as_ref().map(|(s, _)| s.local_addr()).transpose()?;

        let mut tasks = Vec::new();
        if let Some(socket) = udp {
            tasks.push(tokio::spawn(listeners::run_udp(socket, shared.clone())));
        }
        if let Some(listener) = tcp {
            tasks.push(tokio::spawn(listeners::run_tcp(listener, None, shared.clone())));
        }
        if let Some((listener, acceptor)) = tls {
            tasks.push(tokio::spawn(listeners::run_tcp(listener, Some(acceptor), shared.clone())));
        }
        // Only listeners may hold a queue sender: the pipeline ends when all are gone.
        drop(shared);

        let pipeline = tokio::spawn(pipeline::run(
            line_rx,
            batch_tx,
            config.timezone,
            config.batch.clone(),
            Arc::clone(&metrics),
        ));
        let writer = Writer::new(clickhouse, spool, Arc::clone(&metrics), shutdown.clone());
        let writing = tokio::spawn({
            let writer = Arc::clone(&writer);
            async move {
                writer.check_connection().await;
                writer.run(batch_rx).await;
            }
        });
        let replay = tokio::spawn(async move { writer.replay().await });
        let reporter = tokio::spawn({
            let metrics = Arc::clone(&metrics);
            async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    metrics.log();
                }
            }
        });

        tracing::info!(udp = ?udp_addr, tcp = ?tcp_addr, tls = ?tls_addr, "collector listening");
        Ok(Collector {
            udp: udp_addr,
            tcp: tcp_addr,
            tls: tls_addr,
            metrics,
            shutdown,
            connections,
            listeners: tasks,
            pipeline,
            writer: writing,
            replay,
            reporter,
        })
    }

    /// Stops left to right, so everything already received gets stored.
    pub async fn stop(self) {
        self.shutdown.cancel();
        for task in self.listeners {
            let _ = task.await;
        }
        self.connections.close();
        self.connections.wait().await;
        let _ = self.pipeline.await;
        let _ = self.writer.await;
        let _ = self.replay.await;
        self.reporter.abort();
        self.metrics.log();
    }
}
