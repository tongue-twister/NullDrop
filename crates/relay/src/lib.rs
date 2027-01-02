//! NullDrop blind relay library.
//!
//! Normative specs: `docs/API.md`, `docs/ABUSE.md`, `docs/THREAT_MODEL.md`.

#![forbid(unsafe_code)]

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

pub mod admin;
pub mod clock;
pub mod config;
pub mod credits;
pub mod error;
pub mod handlers;
pub mod ids;
pub mod pow;
pub mod ratelimit;
pub mod store;
pub mod web;

pub use clock::{Clock, FakeClock, SystemClock};
pub use config::{LicenseRuntimeConfig, RelayConfig, RelayFileConfig, RelayFlagOverrides};
pub use handlers::{build_router, build_router_with_web, AppState};
pub use store::{RelayStats, Store, SweepReport};
pub use web::{EmbeddedSource, FsSource, WebSource};

/// Initializes console tracing for the relay (honors `RUST_LOG`, defaults to `info`).
/// Safe to call multiple times (ignores subsequent calls).
pub fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

/// Runs the relay HTTP server with background expiry sweeps until `shutdown` resolves.
pub async fn serve<F>(
    config: RelayConfig,
    web_source: Option<Arc<dyn WebSource>>,
    shutdown: F,
) -> Result<(), String>
where
    F: Future<Output = ()> + Send + 'static,
{
    let bind_addr = config.bind.clone();
    let sweep_interval = Duration::from_secs(config.sweep_interval_secs);
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);

    let state = AppState::new(config, Arc::clone(&clock))
        .map_err(|_| "failed to initialize relay state".to_string())?;

    let sweep_state = state.clone();
    let sweep_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(sweep_interval);
        loop {
            interval.tick().await;
            let now = sweep_state.clock.now_secs();
            let s = sweep_state.clone();
            match tokio::task::spawn_blocking(move || s.sweep_expired(now)).await {
                Ok(Ok(report)) => {
                    if report.drops_deleted > 0 || report.challenges_deleted > 0 {
                        tracing::info!(event = "sweep_completed", ts = now, status = 200u16);
                    }
                }
                _ => {
                    tracing::warn!(event = "sweep_failed", ts = now, status = 500u16);
                }
            }
        }
    });

    let listener = match TcpListener::bind(&bind_addr).await {
        Ok(l) => l,
        Err(err) => {
            sweep_handle.abort();
            return Err(format!("failed to bind {bind_addr}: {err}"));
        }
    };

    tracing::info!(
        event = "relay_started",
        ts = clock.now_secs(),
        status = 200u16,
        rate_limit_disabled = state.config.disable_ip_rate_limit
    );

    let app = build_router_with_web(state, web_source);
    let result = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await;

    sweep_handle.abort();

    result.map_err(|err| format!("server error: {err}"))
}

/// Waits for Ctrl+C (SIGINT) or SIGTERM (on Unix).
pub async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

/// Queries aggregate relay stats and returns pretty-printed JSON.
pub fn admin_stats(config: RelayConfig) -> Result<String, String> {
    let clock = SystemClock;
    let now = clock.now_secs();
    let store = Store::open(config).map_err(|_| "failed to open relay store".to_string())?;
    let stats = store
        .stats(now)
        .map_err(|_| "failed to query relay stats".to_string())?;
    serde_json::to_string_pretty(&stats).map_err(|_| "failed to serialize relay stats".to_string())
}

/// Runs an immediate expired-drop and expired-challenge sweep and returns pretty-printed JSON.
pub fn admin_gc(config: RelayConfig) -> Result<String, String> {
    let clock = SystemClock;
    let now = clock.now_secs();
    let store = Store::open(config).map_err(|_| "failed to open relay store".to_string())?;
    let report = store
        .sweep_expired(now)
        .map_err(|_| "failed to run gc sweep".to_string())?;
    serde_json::to_string_pretty(&report).map_err(|_| "failed to serialize gc report".to_string())
}
