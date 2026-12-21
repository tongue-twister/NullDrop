//! NullDrop blind relay CLI entrypoint (`relay serve` | `relay admin stats|gc`).

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use nulldrop_relay::clock::{Clock, SystemClock};
use nulldrop_relay::config::RelayConfig;
use nulldrop_relay::handlers::{build_router, AppState};
use nulldrop_relay::store::Store;

#[derive(Debug, Parser)]
#[command(name = "relay", about = "NullDrop blind relay")]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the HTTP relay server (default)
    Serve,
    /// Administrative maintenance commands
    Admin {
        #[command(subcommand)]
        action: AdminAction,
    },
}

#[derive(Debug, Subcommand)]
enum AdminAction {
    /// Print aggregate counts (never raw drop IDs or content)
    Stats,
    /// Run an immediate expired-drop and expired-challenge sweep
    Gc,
}

#[tokio::main]
async fn main() -> ExitCode {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();

    let cli = Cli::parse();
    let config = match RelayConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("configuration error: {err}");
            return ExitCode::FAILURE;
        }
    };

    match cli.command.unwrap_or(Command::Serve) {
        Command::Serve => run_serve(config).await,
        Command::Admin { action } => run_admin(config, action),
    }
}

fn run_admin(config: RelayConfig, action: AdminAction) -> ExitCode {
    let clock = SystemClock;
    let now = clock.now_secs();
    let store = match Store::open(config) {
        Ok(s) => s,
        Err(_) => {
            eprintln!("failed to open relay store");
            return ExitCode::FAILURE;
        }
    };

    match action {
        AdminAction::Stats => match store.stats(now) {
            Ok(stats) => match serde_json::to_string_pretty(&stats) {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(_) => ExitCode::FAILURE,
            },
            Err(_) => {
                eprintln!("failed to query relay stats");
                ExitCode::FAILURE
            }
        },
        AdminAction::Gc => match store.sweep_expired(now) {
            Ok(report) => match serde_json::to_string_pretty(&report) {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(_) => ExitCode::FAILURE,
            },
            Err(_) => {
                eprintln!("failed to run gc sweep");
                ExitCode::FAILURE
            }
        },
    }
}

async fn run_serve(config: RelayConfig) -> ExitCode {
    let bind_addr = config.bind.clone();
    let sweep_interval = Duration::from_secs(config.sweep_interval_secs);
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);

    let state = match AppState::new(config, Arc::clone(&clock)) {
        Ok(s) => s,
        Err(_) => {
            eprintln!("failed to initialize relay state");
            return ExitCode::FAILURE;
        }
    };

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
            eprintln!("failed to bind {bind_addr}: {err}");
            sweep_handle.abort();
            return ExitCode::FAILURE;
        }
    };

    tracing::info!(
        event = "relay_started",
        ts = clock.now_secs(),
        status = 200u16,
        rate_limit_disabled = state.config.disable_ip_rate_limit
    );

    let app = build_router(state);
    let result = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await;

    sweep_handle.abort();

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("server error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn shutdown_signal() {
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
