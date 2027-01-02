//! Bounded per-IP hashed-key rate limiter for `crates/vending`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};

const MAX_TRACKED_KEYS: usize = 10_000;
const WINDOW_SECS: i64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VendingBucket {
    Checkout,
    Poll,
    Mint,
}

impl VendingBucket {
    fn limit(self) -> u32 {
        match self {
            VendingBucket::Checkout => 15,
            VendingBucket::Poll => 180,
            VendingBucket::Mint => 30,
        }
    }
}

type BucketMap = HashMap<([u8; 16], VendingBucket), (i64, u32)>;

#[derive(Clone)]
pub struct VendingRateLimiter {
    salt: [u8; 16],
    buckets: Arc<Mutex<BucketMap>>,
}

impl Default for VendingRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl VendingRateLimiter {
    pub fn new() -> Self {
        let mut salt = [0u8; 16];
        let _ = SystemRandom::new().fill(&mut salt);
        Self {
            salt,
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn hash_ip(&self, ip: IpAddr) -> [u8; 16] {
        let mut h = Sha256::new();
        h.update(self.salt);
        match ip {
            IpAddr::V4(v4) => h.update(v4.octets()),
            IpAddr::V6(v6) => h.update(v6.octets()),
        }
        let digest = h.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest[..16]);
        out
    }

    pub fn check(&self, bucket: VendingBucket, ip: IpAddr, now_unix: i64) -> Result<(), u64> {
        let key = (self.hash_ip(ip), bucket);
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_TRACKED_KEYS && !map.contains_key(&key) {
            map.retain(|_, (start, _)| now_unix.saturating_sub(*start) < WINDOW_SECS);
            if map.len() >= MAX_TRACKED_KEYS {
                return Err(WINDOW_SECS as u64);
            }
        }
        let entry = map.entry(key).or_insert((now_unix, 0));
        if now_unix.saturating_sub(entry.0) >= WINDOW_SECS {
            entry.0 = now_unix;
            entry.1 = 0;
        }
        if entry.1 >= bucket.limit() {
            let retry_after = (WINDOW_SECS - (now_unix - entry.0)).max(1) as u64;
            return Err(retry_after);
        }
        entry.1 += 1;
        Ok(())
    }
}
