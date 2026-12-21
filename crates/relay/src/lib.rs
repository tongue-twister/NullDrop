//! NullDrop blind relay library.
//!
//! Normative specs: `docs/API.md`, `docs/ABUSE.md`, `docs/THREAT_MODEL.md`.

#![forbid(unsafe_code)]

pub mod clock;
pub mod config;
pub mod error;
pub mod handlers;
pub mod ids;
pub mod pow;
pub mod ratelimit;
pub mod store;
pub mod web;

pub use clock::{Clock, FakeClock, SystemClock};
pub use config::RelayConfig;
pub use handlers::{build_router, AppState};
