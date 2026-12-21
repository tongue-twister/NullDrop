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
const EVICT_THRESHOLD: usize = 1_024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BucketKind {
    /// Burst 10 / 10 per 60s AND burst 100 / 100 per 3600s.
    Control,
    /// Burst 20 / 20 per 60s AND burst 200 / 200 per 3600s.
    Challenge,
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
pub struct RateLimiter {
    ephemeral_key: Zeroizing<[u8; 32]>,
    control: Mutex<HashMap<[u8; 32], DualBucket>>,
    challenge: Mutex<HashMap<[u8; 32], DualBucket>>,
}

impl RateLimiter {
    pub fn new() -> Result<Self, ApiError> {
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(key.as_mut()).map_err(|_| ApiError::Internal)?;
        Ok(Self {
            ephemeral_key: key,
            control: Mutex::new(HashMap::new()),
            challenge: Mutex::new(HashMap::new()),
        })
    }

    pub fn check(&self, kind: BucketKind, ip: IpAddr, now_secs: i64) -> Result<(), ApiError> {
        let key = self.hash_ip(ip);
        let (map_mutex, min_cap, hour_cap) = match kind {
            BucketKind::Control => (&self.control, 10.0, 100.0),
            BucketKind::Challenge => (&self.challenge, 20.0, 200.0),
        };

        let mut map = map_mutex.lock().map_err(|_| ApiError::Internal)?;
        if map.len() >= EVICT_THRESHOLD {
            map.retain(|_, b| now_secs.saturating_sub(b.last_seen) <= IDLE_EVICT_SECS);
        }

        let entry = map
            .entry(key)
            .or_insert_with(|| DualBucket::new(min_cap, hour_cap, now_secs));

        entry
            .try_consume(now_secs)
            .map_err(|retry_after_secs| ApiError::RateLimited { retry_after_secs })
    }

    pub fn evict_idle(&self, now_secs: i64) {
        if let Ok(mut map) = self.control.lock() {
            map.retain(|_, b| now_secs.saturating_sub(b.last_seen) <= IDLE_EVICT_SECS);
        }
        if let Ok(mut map) = self.challenge.lock() {
            map.retain(|_, b| now_secs.saturating_sub(b.last_seen) <= IDLE_EVICT_SECS);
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
