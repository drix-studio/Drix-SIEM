//! Network listeners. Each one turns bytes into [`RawLine`]s and puts them on the
//! shared queue. They differ in what happens when that queue is full:
//!
//! * **TCP/TLS** wait. We stop reading, the kernel's receive window closes, and
//!   the *sender* has to slow down. Nothing is lost.
//! * **UDP** has no way to tell the sender, so the packet is dropped and counted.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures_util::StreamExt;
use siem_schema::Transport;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::AsyncRead;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;
use tokio_util::codec::FramedRead;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::config::{Limits, Tls};
use crate::framing::{Frame, SyslogFraming};
use crate::gate::Gate;
use crate::metrics::Metrics;

/// One log line as it came off the network.
#[derive(Debug)]
pub struct RawLine {
    pub data: Bytes,
    pub truncated: bool,
    pub sender: IpAddr,
    pub transport: Transport,
    pub received_at: DateTime<Utc>,
}

/// What every listener needs.
#[derive(Clone)]
pub struct Shared {
    pub queue: mpsc::Sender<RawLine>,
    pub gate: Arc<Gate>,
    pub metrics: Arc<Metrics>,
    pub limits: Limits,
    pub shutdown: CancellationToken,
    /// Lets shutdown wait for open connections to finish what they have read.
    pub connections: TaskTracker,
}

// --- UDP -----------------------------------------------------------------------

pub fn bind_udp(addr: SocketAddr) -> anyhow::Result<UdpSocket> {
    let bind = || -> io::Result<UdpSocket> {
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        // Bursts arrive faster than we are scheduled; a large kernel buffer absorbs
        // them. The kernel may grant less (net.core.rmem_max on Linux).
        if let Err(error) = socket.set_recv_buffer_size(4 * 1024 * 1024) {
            tracing::warn!(%error, "could not enlarge the UDP receive buffer");
        }
        socket.set_nonblocking(true)?;
        socket.bind(&addr.into())?;
        UdpSocket::from_std(socket.into())
    };
    bind().with_context(|| format!("binding UDP {addr}"))
}

pub async fn run_udp(socket: UdpSocket, shared: Shared) {
    let mut buf = vec![0; 65_535];
    loop {
        let received = tokio::select! {
            () = shared.shutdown.cancelled() => return,
            received = socket.recv_from(&mut buf) => received,
        };
        let (length, peer) = match received {
            Ok(ok) => ok,
            Err(error) => {
                tracing::warn!(%error, "UDP receive failed");
                sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let sender = peer.ip().to_canonical();
        if !shared.gate.is_allowed(sender) {
            shared.metrics.rejected_senders.add(1);
            continue;
        }
        shared.metrics.received.add(1);
        if shared.gate.take(sender).is_err() {
            shared.metrics.dropped_rate_limited.add(1);
            continue;
        }
        let kept = length.min(shared.limits.max_message_bytes);
        let line = RawLine {
            data: Bytes::copy_from_slice(buf.get(..kept).unwrap_or_default()),
            truncated: kept < length,
            sender,
            transport: Transport::Udp,
            received_at: Utc::now(),
        };
        if shared.queue.try_send(line).is_err() {
            shared.metrics.dropped_queue_full.add(1);
        }
    }
}

// --- TCP and TLS ---------------------------------------------------------------

pub async fn bind_tcp(addr: SocketAddr) -> anyhow::Result<TcpListener> {
    TcpListener::bind(addr).await.with_context(|| format!("binding TCP {addr}"))
}

/// Accepts connections; with `tls` set, each must complete a handshake first.
pub async fn run_tcp(listener: TcpListener, tls: Option<TlsAcceptor>, shared: Shared) {
    let slots = Arc::new(Semaphore::new(shared.limits.max_connections));
    loop {
        let accepted = tokio::select! {
            () = shared.shutdown.cancelled() => return,
            accepted = listener.accept() => accepted,
        };
        let (stream, peer) = match accepted {
            Ok(ok) => ok,
            Err(error) => {
                // Typically "too many open files": retrying at once would spin.
                tracing::warn!(%error, "accept failed");
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let sender = peer.ip().to_canonical();
        if !shared.gate.is_allowed(sender) {
            shared.metrics.rejected_senders.add(1);
            continue;
        }
        let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
            tracing::warn!(%sender, "connection refused: max_connections reached");
            continue;
        };
        let (tls, conn) = (tls.clone(), shared.clone());
        shared.connections.spawn(async move {
            let _slot = slot;
            let result = match tls {
                None => read_stream(stream, sender, Transport::Tcp, &conn).await,
                Some(acceptor) => {
                    // Without a time limit, idle half-open handshakes would use up
                    // every connection slot.
                    match timeout(Duration::from_secs(10), acceptor.accept(stream)).await {
                        Ok(Ok(stream)) => {
                            let session = stream.get_ref().1;
                            let tls = siem_tls::describe(session);
                            if siem_tls::is_post_quantum(session) {
                                tracing::debug!(%sender, tls, "TLS connection");
                            } else {
                                conn.metrics.tls_without_post_quantum.add(1);
                                tracing::info!(%sender, tls, "TLS connection without post-quantum key exchange");
                            }
                            read_stream(stream, sender, Transport::Tls, &conn).await
                        }
                        Ok(Err(error)) => Err(error),
                        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timed out")),
                    }
                }
            };
            if let Err(error) = result {
                tracing::info!(%sender, %error, "connection closed");
            }
        });
    }
}

async fn read_stream(
    stream: impl AsyncRead + Unpin,
    sender: IpAddr,
    transport: Transport,
    shared: &Shared,
) -> io::Result<()> {
    let mut frames = FramedRead::new(stream, SyslogFraming::new(shared.limits.max_message_bytes));
    loop {
        let next = tokio::select! {
            () = shared.shutdown.cancelled() => return Ok(()),
            next = timeout(shared.limits.idle_timeout(), frames.next()) => next,
        };
        let Frame { data, truncated } = match next {
            Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "idle for too long")),
            Ok(None) => return Ok(()),
            Ok(Some(frame)) => frame?,
        };
        let received_at = Utc::now();
        shared.metrics.received.add(1);
        // Over the limit: pause instead of dropping, which slows the sender down.
        while let Err(wait) = shared.gate.take(sender) {
            sleep(wait).await;
        }
        let line = RawLine { data, truncated, sender, transport, received_at };
        if shared.queue.send(line).await.is_err() {
            return Ok(()); // shutting down
        }
    }
}

/// TLS 1.3 only. The post-quantum key exchange is preferred; plain X25519 is
/// accepted as well unless `post_quantum_only` is set, because many devices that
/// send syslog do not have ML-KEM yet.
pub fn tls_acceptor(config: &Tls) -> anyhow::Result<TlsAcceptor> {
    let kx = if config.post_quantum_only {
        siem_tls::KeyExchange::PostQuantum
    } else {
        siem_tls::KeyExchange::PreferPostQuantum
    };
    let server =
        siem_tls::server_config(&config.cert_file, &config.key_file, config.client_ca_file.as_deref(), kx)?;
    Ok(TlsAcceptor::from(Arc::new(server)))
}
