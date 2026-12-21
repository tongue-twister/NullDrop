//! Clock abstraction for deterministic testing and RFC 3339 UTC formatting.

use std::sync::atomic::{AtomicI64, Ordering};

use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// Source of Unix epoch seconds (UTC).
pub trait Clock: Send + Sync + std::fmt::Debug {
    fn now_secs(&self) -> i64;
}

/// Production wall clock backed by `time::OffsetDateTime::now_utc`.
#[derive(Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_secs(&self) -> i64 {
        OffsetDateTime::now_utc().unix_timestamp()
    }
}

/// Deterministic clock for tests. Never sleeps.
#[derive(Debug)]
pub struct FakeClock {
    now: AtomicI64,
}

impl FakeClock {
    pub fn new(epoch_secs: i64) -> Self {
        Self {
            now: AtomicI64::new(epoch_secs),
        }
    }

    pub fn advance(&self, secs: i64) {
        self.now.fetch_add(secs, Ordering::SeqCst);
    }

    pub fn set(&self, epoch_secs: i64) {
        self.now.store(epoch_secs, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now_secs(&self) -> i64 {
        self.now.load(Ordering::SeqCst)
    }
}

/// Formats a Unix epoch timestamp (seconds) as an RFC 3339 UTC string.
pub fn format_rfc3339(epoch_secs: i64) -> Option<String> {
    let dt = OffsetDateTime::from_unix_timestamp(epoch_secs).ok()?;
    dt.format(&Rfc3339).ok()
}
