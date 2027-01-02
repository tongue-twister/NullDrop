//! Isolated NullDrop Payment & License Vending Daemon (`crates/vending`).
//!
//! Runs completely separately from `crates/relay`: holds `privkey.pem`, payment
//! provider credentials, and an ephemeral 24h SQLite `vending.db` with zero buyer
//! PII and zero `drop_id` correlation.

#![forbid(unsafe_code)]

pub mod config;
pub mod epochs;
pub mod handlers;
pub mod provider;
pub mod ratelimit;
pub mod store;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use thiserror::Error;
use time::OffsetDateTime;
use tokio::net::TcpListener;

use crate::config::{ProviderKind, VendingConfig, VendingConfigError};
use crate::epochs::{EpochError, EpochManager};
use crate::handlers::{build_router, VendingState};
use crate::provider::{BtcPayProvider, DemoProvider, PaymentProvider};
use crate::ratelimit::VendingRateLimiter;
use crate::store::{StoreError, VendingStore};

#[derive(Debug, Error)]
pub enum VendingError {
    #[error("configuration error: {0}")]
    Config(#[from] VendingConfigError),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("epoch key error: {0}")]
    Epoch(#[from] EpochError),
    #[error("network I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub fn build_state(config: VendingConfig) -> Result<VendingState, VendingError> {
    config.validate()?;
    let privkey_der = Arc::new(config.load_privkey_der()?);
    let store = VendingStore::open(&config.data_dir)?;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let epochs = EpochManager::open(&config.data_dir, Arc::clone(&privkey_der), now)?;

    let provider: Arc<dyn PaymentProvider> = match config.provider {
        ProviderKind::Demo => Arc::new(DemoProvider),
        ProviderKind::BtcPay => Arc::new(BtcPayProvider::new(
            config.btcpay_url.clone().unwrap_or_default(),
            config.btcpay_store_id.clone().unwrap_or_default(),
            config.btcpay_api_key.clone().unwrap_or_default(),
            config.btcpay_webhook_secret.clone().unwrap_or_default(),
        )),
    };

    Ok(VendingState {
        config: Arc::new(config),
        store,
        provider,
        privkey_der,
        epochs,
        rate_limiter: VendingRateLimiter::new(),
    })
}

pub async fn serve(config: VendingConfig) -> Result<(), VendingError> {
    let state = build_state(config)?;
    let bind_addr: SocketAddr =
        state.config.bind.parse().map_err(|_| {
            VendingConfigError::Invalid(format!("invalid bind {}", state.config.bind))
        })?;

    let sweep_store = state.store.clone();
    let sweeper = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            interval.tick().await;
            let now = OffsetDateTime::now_utc().unix_timestamp();
            if let Ok(deleted) = sweep_store.sweep_expired(now) {
                if deleted > 0 {
                    tracing::info!(deleted, "purged expired vending orders");
                }
            }
        }
    });

    let router = build_router(state.clone());
    let listener = TcpListener::bind(bind_addr).await?;
    tracing::info!(
        bind = %bind_addr,
        provider = state.config.provider.as_str(),
        "nulldrop vending daemon listening"
    );

    let res = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .map_err(VendingError::Io);

    sweeper.abort();
    res
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}
