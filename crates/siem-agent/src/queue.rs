//! Events waiting to be sent. Limited, so that a long outage cannot fill memory.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use tokio::sync::mpsc;

use crate::event::AgentEvent;

const LENGTH: usize = 20_000;

#[derive(Clone)]
pub struct Queue {
    sender: mpsc::Sender<AgentEvent>,
    dropped: Arc<AtomicU64>,
}

pub fn queue() -> (Queue, mpsc::Receiver<AgentEvent>) {
    let (sender, receiver) = mpsc::channel(LENGTH);
    (Queue { sender, dropped: Arc::default() }, receiver)
}

impl Queue {
    pub fn push(&self, event: AgentEvent) {
        if self.sender.try_send(event).is_err() {
            self.dropped.fetch_add(1, Relaxed);
        }
    }

    /// How many events were lost since the agent started.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Relaxed)
    }
}
