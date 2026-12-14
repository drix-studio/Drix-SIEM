//! Decides whether a sender may deliver a line: an address allowlist and a
//! token-bucket rate limit per sender.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use ipnet::IpNet;

/// UDP source addresses can be forged, so an attacker can make up as many
/// "senders" as they like. Memory use must not grow with that.
const MAX_TRACKED: usize = 10_000;

pub struct Gate {
    allowed: Vec<IpNet>,
    rate: f64,
    burst: f64,
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
    reported: Mutex<HashSet<IpAddr>>,
}

struct Bucket {
    tokens: f64,
    updated: Instant,
}

impl Gate {
    pub fn new(allowed: Vec<IpNet>, events_per_second: u32, burst: u32) -> Self {
        Gate {
            allowed,
            rate: f64::from(events_per_second),
            burst: f64::from(burst),
            buckets: Mutex::default(),
            reported: Mutex::default(),
        }
    }

    pub fn is_allowed(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        if self.allowed.iter().any(|net| net.contains(&ip)) {
            return true;
        }
        // "Why are my logs not arriving?" should be answerable from the log, but
        // without writing a line per rejected packet.
        let mut reported = self.reported.lock().unwrap_or_else(PoisonError::into_inner);
        if reported.len() < 100 && reported.insert(ip) {
            tracing::warn!(%ip, "rejected: sender is not in allowed_senders (reported once)");
        }
        false
    }

    /// Takes one token, or returns how long until one is available.
    pub fn take(&self, ip: IpAddr) -> Result<(), Duration> {
        self.take_at(ip, Instant::now())
    }

    fn take_at(&self, ip: IpAddr, now: Instant) -> Result<(), Duration> {
        let mut key = limiter_key(ip);
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        if buckets.len() >= MAX_TRACKED && !buckets.contains_key(&key) {
            // A bucket that has had time to refill carries no information.
            let refill = Duration::from_secs_f64(self.burst / self.rate);
            buckets.retain(|_, b| now.saturating_duration_since(b.updated) < refill);
            if buckets.len() >= MAX_TRACKED {
                // Still full: newcomers share one bucket, known senders keep theirs.
                key = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
            }
        }
        let bucket = buckets.entry(key).or_insert(Bucket { tokens: self.burst, updated: now });
        let elapsed = now.saturating_duration_since(bucket.updated).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.rate).min(self.burst);
        bucket.updated = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Ok(())
        } else {
            Err(Duration::from_secs_f64((1.0 - bucket.tokens) / self.rate))
        }
    }
}

/// One IPv6 host usually controls a whole /64, so that is what gets limited.
fn limiter_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 64))),
        v4 => v4,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn allowlist_understands_mapped_addresses() {
        let gate = Gate::new(vec!["192.168.0.0/16".parse().unwrap()], 1, 1);
        assert!(gate.is_allowed(ip("192.168.1.1")));
        assert!(gate.is_allowed(ip("::ffff:192.168.1.1")));
        assert!(!gate.is_allowed(ip("8.8.8.8")));
    }

    #[test]
    fn burst_then_steady_rate_per_sender() {
        let gate = Gate::new(vec![], 10, 3);
        let start = Instant::now();
        for _ in 0..3 {
            assert!(gate.take_at(ip("10.0.0.1"), start).is_ok());
        }
        let wait = gate.take_at(ip("10.0.0.1"), start).unwrap_err();
        assert!(wait <= Duration::from_millis(100) && wait > Duration::from_millis(90));
        assert!(gate.take_at(ip("10.0.0.2"), start).is_ok(), "other senders are unaffected");
        assert!(gate.take_at(ip("10.0.0.1"), start + Duration::from_millis(101)).is_ok());
    }

    #[test]
    fn forged_senders_cannot_exhaust_memory() {
        let gate = Gate::new(vec![], 1, 5);
        let now = Instant::now();
        for n in 0..(MAX_TRACKED as u32 + 5_000) {
            let _ = gate.take_at(IpAddr::V4(n.into()), now);
        }
        assert!(gate.buckets.lock().unwrap().len() <= MAX_TRACKED + 1);
    }
}
