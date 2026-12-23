//! Request rate per client address (token buckets), in bounded memory.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::time::Instant;

use parking_lot::Mutex;

/// Addresses followed at the same time.
const MAX_ADDRESSES: usize = 4_096;

/// A number of requests allowed at once, and their rate afterwards.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RateLimit {
    /// Requests allowed at once.
    pub burst: u32,
    /// Requests per second afterwards.
    pub per_second: f64,
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    updated: Instant,
}

impl Bucket {
    fn refill(&mut self, limit: &RateLimit, now: Instant) {
        let elapsed = now.saturating_duration_since(self.updated).as_secs_f64();
        self.tokens = (self.tokens + elapsed * limit.per_second).min(f64::from(limit.burst));
        self.updated = now;
    }

    fn take(&mut self) -> bool {
        let ok = self.tokens >= 1.0;
        if ok {
            self.tokens -= 1.0;
        }
        ok
    }
}

#[derive(Debug, Default)]
struct State {
    buckets: HashMap<IpAddr, Bucket>,
    /// Shared by the addresses that are not followed when the table is full.
    others: Option<Bucket>,
}

/// Limits the requests of each address.
#[derive(Debug)]
pub(crate) struct RateLimiter {
    limit: RateLimit,
    state: Mutex<State>,
}

/// An IPv6 client usually owns a whole /64.
fn key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & !u128::from(u64::MAX))),
        v4 => v4,
    }
}

impl RateLimiter {
    pub fn new(limit: RateLimit) -> Self {
        Self {
            limit,
            state: Mutex::default(),
        }
    }

    /// `false` when the address exceeds its rate.
    pub fn allow(&self, ip: Option<IpAddr>, now: Instant) -> bool {
        let limit = &self.limit;
        let full = Bucket {
            tokens: f64::from(limit.burst),
            updated: now,
        };
        let mut state = self.state.lock();
        let ip = ip.map(key);
        if let Some(ip) = ip {
            if state.buckets.len() >= MAX_ADDRESSES && !state.buckets.contains_key(&ip) {
                // addresses that were quiet long enough need not be remembered
                state.buckets.retain(|_, b| {
                    b.refill(limit, now);
                    b.tokens < f64::from(limit.burst)
                });
            }
            if state.buckets.len() < MAX_ADDRESSES || state.buckets.contains_key(&ip) {
                let bucket = state.buckets.entry(ip).or_insert(full);
                bucket.refill(limit, now);
                return bucket.take();
            }
        }
        let bucket = state.others.get_or_insert(full);
        bucket.refill(limit, now);
        bucket.take()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::net::Ipv4Addr;
    use std::time::Duration;

    const LIMIT: RateLimit = RateLimit {
        burst: 3,
        per_second: 2.0,
    };

    #[test]
    fn burst_then_rate() {
        let l = RateLimiter::new(LIMIT);
        let (a, b) = ("10.0.0.1".parse().ok(), "10.0.0.2".parse().ok());
        let t = Instant::now();
        assert_eq!((0..5).filter(|_| l.allow(a, t)).count(), 3);
        assert!(l.allow(b, t), "addresses are independent");
        // the same address through an IPv6 socket
        assert!(!l.allow("::ffff:10.0.0.1".parse().ok(), t));
        let t = t + Duration::from_secs(1);
        assert_eq!((0..5).filter(|_| l.allow(a, t)).count(), 2);
    }

    #[test]
    fn ipv6_network_shares_a_bucket() {
        let l = RateLimiter::new(LIMIT);
        let t = Instant::now();
        let n = (0..10u16)
            .filter(|i| l.allow(format!("2001:db8::{i:x}").parse().ok(), t))
            .count();
        assert_eq!(n, 3);
        assert!(l.allow("2001:db8:0:1::1".parse().ok(), t));
    }

    #[test]
    fn memory_is_bounded() {
        let l = RateLimiter::new(LIMIT);
        let t = Instant::now();
        let allowed = (0..20_000u32)
            .filter(|i| l.allow(Some(IpAddr::V4(Ipv4Addr::from_bits(*i))), t))
            .count();
        assert_eq!(allowed, MAX_ADDRESSES + 3);
        assert_eq!(l.state.lock().buckets.len(), MAX_ADDRESSES);
        // forgotten once refilled
        assert!(l.allow(
            Some(IpAddr::V4(Ipv4Addr::from_bits(30_000))),
            t + Duration::from_secs(5)
        ));
        assert_eq!(l.state.lock().buckets.len(), 1);
    }
}
