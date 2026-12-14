//! Delivers batches to ClickHouse, with the disk spool as the fallback.
//!
//! Two tasks cooperate:
//! * [`Writer::run`] takes new batches. ClickHouse healthy: insert. Otherwise:
//!   spool. Nothing waits for a timeout per batch during an outage.
//! * [`Writer::replay`] drains the spool, oldest first, with growing pauses while
//!   ClickHouse is down. Its attempts are also what detects recovery.
//!
//! Delivery is at-least-once, and the deduplication token turns that into
//! effectively once.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::Duration;

use siem_clickhouse::ClickHouse;
use tokio::sync::{Notify, mpsc};
use tokio::time::{Instant, sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::metrics::Metrics;
use crate::spool::{Batch, Spool};

const TABLE: &str = "siem.events";
const MIN_PAUSE: Duration = Duration::from_secs(1);
const MAX_PAUSE: Duration = Duration::from_secs(30);
/// How long to keep trying at shutdown when the spool is full as well.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

pub struct Writer {
    clickhouse: ClickHouse,
    spool: Spool,
    metrics: Arc<Metrics>,
    healthy: AtomicBool,
    wake_replay: Notify,
    shutdown: CancellationToken,
}

impl Writer {
    pub fn new(
        clickhouse: ClickHouse,
        spool: Spool,
        metrics: Arc<Metrics>,
        shutdown: CancellationToken,
    ) -> Arc<Self> {
        Arc::new(Writer {
            clickhouse,
            spool,
            metrics,
            healthy: AtomicBool::new(true),
            wake_replay: Notify::new(),
            shutdown,
        })
    }

    /// Runs until the pipeline closes the channel.
    pub async fn run(&self, mut input: mpsc::Receiver<Batch>) {
        while let Some(batch) = input.recv().await {
            self.deliver(batch).await;
        }
    }

    /// Returns only when the batch is in ClickHouse or on disk. If both are
    /// unavailable this blocks, which is intended: it is the start of the
    /// backpressure chain that ends at the senders.
    async fn deliver(&self, batch: Batch) {
        let mut give_up_at: Option<Instant> = None;
        loop {
            if self.healthy.load(SeqCst) {
                match self.insert(&batch).await {
                    Ok(()) => {
                        self.metrics.inserted.add(batch.rows);
                        return;
                    }
                    Err(error) => {
                        // Rejected data goes to the spool too; replay sorts it out.
                        if !error.is_bad_data() {
                            self.set_health(false, Some(&error));
                        }
                    }
                }
            }
            match self.spool.store(&batch).await {
                Ok(()) => {
                    self.metrics.spooled.add(batch.rows);
                    self.wake_replay.notify_one();
                    return;
                }
                Err(error) => {
                    tracing::error!(%error, "cannot spool; ingest is paused until there is room");
                }
            }
            if self.shutdown.is_cancelled() {
                let deadline = *give_up_at.get_or_insert_with(|| Instant::now() + SHUTDOWN_GRACE);
                if Instant::now() >= deadline {
                    tracing::error!(rows = batch.rows, "events LOST: ClickHouse is down and spooling failed");
                    self.metrics.lost.add(batch.rows);
                    return;
                }
            }
            sleep(MIN_PAUSE).await;
        }
    }

    async fn insert(&self, batch: &Batch) -> Result<(), siem_clickhouse::Error> {
        self.clickhouse.insert_ndjson(TABLE, batch.body.clone(), &batch.id.to_string()).await
    }

    /// Drains the spool until shutdown.
    pub async fn replay(&self) {
        let mut pause = MIN_PAUSE;
        loop {
            match self.replay_all().await {
                true => pause = MIN_PAUSE,
                false => pause = (pause * 2).min(MAX_PAUSE),
            }
            tokio::select! {
                () = self.shutdown.cancelled() => return,
                () = sleep(pause) => {}
                // With ClickHouse up, a newly spooled batch is worth trying now.
                () = self.wake_replay.notified(), if self.healthy.load(SeqCst) => {}
            }
        }
    }

    /// True if everything that was waiting has been dealt with.
    async fn replay_all(&self) -> bool {
        loop {
            if self.shutdown.is_cancelled() {
                return true;
            }
            let batch = match self.spool.oldest().await {
                Ok(Some(batch)) => batch,
                Ok(None) => {
                    // Nothing to send, so probe instead.
                    if !self.healthy.load(SeqCst) {
                        match self.clickhouse.ping().await {
                            Ok(()) => self.set_health(true, None),
                            Err(_) => return false,
                        }
                    }
                    return true;
                }
                Err(error) => {
                    tracing::error!(%error, "cannot read the spool");
                    return false;
                }
            };
            let done = match self.insert(&batch).await {
                Ok(()) => {
                    self.set_health(true, None);
                    self.metrics.replayed.add(batch.rows);
                    self.spool.remove(&batch).await
                }
                Err(error) if error.is_bad_data() => {
                    tracing::error!(id = %batch.id, rows = batch.rows, %error, "batch rejected, moved to dead/");
                    self.metrics.dead_lettered.add(batch.rows);
                    self.spool.bury(&batch).await
                }
                Err(error) => {
                    self.set_health(false, Some(&error));
                    return false;
                }
            };
            if let Err(error) = done {
                // Stop, or we would resend the same batch in a tight loop.
                tracing::error!(%error, "cannot update the spool");
                return false;
            }
        }
    }

    /// Logs only on change, so an outage is two lines and not thousands.
    fn set_health(&self, healthy: bool, error: Option<&siem_clickhouse::Error>) {
        if self.healthy.swap(healthy, SeqCst) == healthy {
            return;
        }
        match error {
            Some(error) => tracing::error!(%error, "ClickHouse unavailable, buffering to disk"),
            None => tracing::info!("ClickHouse is available again"),
        }
    }

    /// Reports problems at startup without refusing to start: accepting logs
    /// matters more than having somewhere to put them right away.
    pub async fn check_connection(&self) {
        match timeout(Duration::from_secs(5), self.clickhouse.ping()).await {
            Ok(Ok(())) => tracing::info!("connected to ClickHouse"),
            Ok(Err(error)) => self.set_health(false, Some(&error)),
            Err(_) => tracing::warn!("ClickHouse is slow to answer"),
        }
    }
}
