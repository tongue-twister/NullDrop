//! Per-source in-memory dual token-bucket rate limiter (docs/ABUSE.md §2).
//!
//! Keys are `SHA-256(ephemeral_process_key || peer_ip_bytes)`. Peer IPs are
//! never logged or persisted.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::ApiError;

const IDLE_EVICT_SECS: i64 = 3_600;
const EVICT_INTERVAL_SECS: i64 = 60;
const MAX_BUCKETS: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BucketKind {
    /// Burst 10 / 10 per 60s AND burst 100 / 100 per 3600s.
    Control,
    /// Burst 20 / 20 per 60s AND burst 200 / 200 per 3600s.
    Challenge,
    /// Burst 120 / 120 per 60s AND burst 600 / 600 per 3600s.
    Credits,
}

#[derive(Debug, Clone)]
struct TokenBucket {
    tokens: f64,
    capacity: f64,
    refill_per_sec: f64,
    last_secs: i64,
}

impl TokenBucket {
    fn new(capacity: f64, window_secs: f64, now_secs: i64) -> Self {
        Self {
            tokens: capacity,
            capacity,
            refill_per_sec: capacity / window_secs,
            last_secs: now_secs,
        }
    }

    fn refill(&mut self, now_secs: i64) {
        if now_secs > self.last_secs {
            let elapsed = (now_secs - self.last_secs) as f64;
            self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
            self.last_secs = now_secs;
        }
    }

    fn retry_after_secs(&self) -> u64 {
        if self.tokens >= 1.0 {
            0
        } else {
            let needed = 1.0 - self.tokens;
            (needed / self.refill_per_sec).ceil().max(1.0) as u64
        }
    }
}

#[derive(Debug)]
struct DualBucket {
    per_min: TokenBucket,
    per_hour: TokenBucket,
    last_seen: i64,
}

impl DualBucket {
    fn new(min_cap: f64, hour_cap: f64, now_secs: i64) -> Self {
        Self {
            per_min: TokenBucket::new(min_cap, 60.0, now_secs),
            per_hour: TokenBucket::new(hour_cap, 3600.0, now_secs),
            last_seen: now_secs,
        }
    }

    fn try_consume(&mut self, now_secs: i64) -> Result<(), u64> {
        self.per_min.refill(now_secs);
        self.per_hour.refill(now_secs);
        self.last_seen = now_secs;

        let wait_min = self.per_min.retry_after_secs();
        let wait_hour = self.per_hour.retry_after_secs();
        let wait = wait_min.max(wait_hour);
        if wait > 0 {
            return Err(wait);
        }

        self.per_min.tokens -= 1.0;
        self.per_hour.tokens -= 1.0;
        Ok(())
    }
}

#[derive(Debug)]
struct BucketMap {
    entries: HashMap<[u8; 32], DualBucket>,
    last_evict_secs: i64,
}

impl BucketMap {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            last_evict_secs: i64::MIN,
        }
    }

    fn evict_idle_if_due(&mut self, now_secs: i64) {
        if now_secs.saturating_sub(self.last_evict_secs) >= EVICT_INTERVAL_SECS {
            self.evict_idle_now(now_secs);
        }
    }

    fn evict_idle_now(&mut self, now_secs: i64) {
        self.entries
            .retain(|_, b| now_secs.saturating_sub(b.last_seen) <= IDLE_EVICT_SECS);
        self.last_evict_secs = now_secs;
    }

    fn enforce_cap(&mut self, now_secs: i64) {
        if self.entries.len() < MAX_BUCKETS {
            return;
        }
        if self.last_evict_secs != now_secs {
            self.evict_idle_now(now_secs);
        }
        if self.entries.len() < MAX_BUCKETS {
            return;
        }
        let evict_count = (MAX_BUCKETS / 8).max(1);
        let mut by_age: Vec<([u8; 32], i64)> = self
            .entries
            .iter()
            .map(|(&k, b)| (k, b.last_seen))
            .collect();
        if evict_count < by_age.len() {
            by_age.select_nth_unstable_by_key(evict_count, |&(_, ts)| ts);
            for (old_key, _) in &by_age[..evict_count] {
                self.entries.remove(old_key);
            }
        } else {
            self.entries.clear();
        }
    }
}

#[derive(Debug)]
pub struct RateLimiter {
    ephemeral_key: Zeroizing<[u8; 32]>,
    disabled: bool,
    control: Mutex<BucketMap>,
    challenge: Mutex<BucketMap>,
    credits: Mutex<BucketMap>,
}

impl RateLimiter {
    pub fn new() -> Result<Self, ApiError> {
        Self::new_with_disabled(false)
    }

    pub fn new_with_disabled(disabled: bool) -> Result<Self, ApiError> {
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(key.as_mut()).map_err(|_| ApiError::Internal)?;
        Ok(Self {
            ephemeral_key: key,
            disabled,
            control: Mutex::new(BucketMap::new()),
            challenge: Mutex::new(BucketMap::new()),
            credits: Mutex::new(BucketMap::new()),
        })
    }

    pub fn check(&self, kind: BucketKind, ip: IpAddr, now_secs: i64) -> Result<(), ApiError> {
        if self.disabled {
            return Ok(());
        }
        let key = self.hash_ip(ip);
        let (map_mutex, min_cap, hour_cap) = match kind {
            BucketKind::Control => (&self.control, 10.0, 100.0),
            BucketKind::Challenge => (&self.challenge, 20.0, 200.0),
            BucketKind::Credits => (&self.credits, 120.0, 600.0),
        };

        let mut state = map_mutex.lock().map_err(|_| ApiError::Internal)?;
        state.evict_idle_if_due(now_secs);
        if !state.entries.contains_key(&key) {
            state.enforce_cap(now_secs);
        }

        let entry = state
            .entries
            .entry(key)
            .or_insert_with(|| DualBucket::new(min_cap, hour_cap, now_secs));

        entry
            .try_consume(now_secs)
            .map_err(|retry_after_secs| ApiError::RateLimited { retry_after_secs })
    }

    pub fn evict_idle(&self, now_secs: i64) {
        if let Ok(mut state) = self.control.lock() {
            state.evict_idle_now(now_secs);
        }
        if let Ok(mut state) = self.challenge.lock() {
            state.evict_idle_now(now_secs);
        }
        if let Ok(mut state) = self.credits.lock() {
            state.evict_idle_now(now_secs);
        }
    }

    fn hash_ip(&self, ip: IpAddr) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(self.ephemeral_key.as_ref());
        match ip {
            IpAddr::V4(v4) => hasher.update(v4.octets()),
            IpAddr::V6(v6) => hasher.update(v6.octets()),
        }
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn map_stays_bounded_under_many_distinct_ips() {
        let rl = RateLimiter::new().expect("rate limiter");
        let total = MAX_BUCKETS + 5_000;
        let base_ts = 1_700_000_000i64;
        for i in 0..total {
            let ip = IpAddr::V4(Ipv4Addr::from((i as u32).wrapping_add(1)));
            // Advance timestamp slowly within 1 hour so idle eviction does not clear them.
            let ts = base_ts + (i as i64 / 200);
            rl.check(BucketKind::Control, ip, ts)
                .expect("first request per IP should pass");
        }
        let len = rl.control.lock().expect("lock").entries.len();
        assert!(
            len <= MAX_BUCKETS,
            "expected len <= {MAX_BUCKETS}, got {len}"
        );
        assert!(len > 0);
    }
}
