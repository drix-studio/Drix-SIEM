//! Counters, logged once a minute. The important ones are the `dropped_*`
//! counters: a SIEM that loses logs must at least say so.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

macro_rules! counters {
    ($($name:ident),+ $(,)?) => {
        #[derive(Debug, Default)]
        pub struct Metrics { $(pub $name: Counter),+ }

        impl Metrics {
            /// Logs the totals since startup.
            pub fn log(&self) {
                tracing::info!($($name = self.$name.get()),+, "totals since start");
            }
        }
    };
}

counters! {
    received,
    dropped_rate_limited,
    dropped_queue_full,
    rejected_senders,
    tls_without_post_quantum,
    parsed,
    partial,
    unparsed,
    inserted,
    spooled,
    replayed,
    dead_lettered,
    lost,
}

#[derive(Debug, Default)]
pub struct Counter(AtomicU64);

impl Counter {
    pub fn add(&self, n: usize) {
        self.0.fetch_add(n as u64, Relaxed);
    }
    pub fn get(&self) -> u64 {
        self.0.load(Relaxed)
    }
}
