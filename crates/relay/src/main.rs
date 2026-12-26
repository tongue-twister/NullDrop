//! NullDrop blind relay CLI entrypoint (`relay serve` | `relay admin stats|gc`).

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};

use nulldrop_relay::config::{load_config_with_file, RelayFlagOverrides};
use nulldrop_relay::{
    admin_gc, admin_stats, init_tracing, serve, shutdown_signal, FsSource, WebSource,
};

#[derive(Debug, Parser)]
#[command(name = "relay", about = "NullDrop blind relay")]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the HTTP relay server (default)
    Serve {
        /// Maximum chunks per batch PUT/GET request (overrides NULLDROP_MAX_BATCH_CHUNKS)
        #[arg(long)]
        max_batch_chunks: Option<u32>,
        /// Ed25519 license public key (base64url or @path; use --license-pubkey=<val> if leading '-'; overrides NULLDROP_LICENSE_PUBKEY)
        #[arg(long)]
        license_pubkey: Option<String>,
        /// Require a valid license on POST /v1/drops (overrides NULLDROP_REQUIRE_LICENSE)
        #[arg(long)]
        require_license: bool,
        /// Hard upper cap on licensed unclaimed TTL in seconds (overrides NULLDROP_LICENSED_MAX_TTL_SECS)
        #[arg(long)]
        licensed_max_ttl_secs: Option<u64>,
    },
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
    init_tracing();

    let cli = Cli::parse();
    let data_dir = std::env::var("NULLDROP_DATA_DIR")
        .ok()
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("./data"));

    match cli.command.unwrap_or(Command::Serve {
        max_batch_chunks: None,
        license_pubkey: None,
        require_license: false,
        licensed_max_ttl_secs: None,
    }) {
        Command::Serve {
            max_batch_chunks,
            license_pubkey,
            require_license,
            licensed_max_ttl_secs,
        } => {
            let overrides = RelayFlagOverrides {
                max_batch_chunks,
                license_pubkey,
                require_license,
                licensed_max_ttl_secs,
                ..RelayFlagOverrides::default()
            };
            let config = match load_config_with_file(&data_dir, &overrides) {
                Ok(cfg) => cfg,
                Err(err) => {
                    eprintln!("configuration error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let web_source = config
                .web_dir
                .clone()
                .map(|dir| Arc::new(FsSource::new(dir)) as Arc<dyn WebSource>);
            match serve(config, web_source, shutdown_signal()).await {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("{err}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Admin { action } => {
            let config = match load_config_with_file(&data_dir, &RelayFlagOverrides::default()) {
                Ok(cfg) => cfg,
                Err(err) => {
                    eprintln!("configuration error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let res = match action {
                AdminAction::Stats => admin_stats(config),
                AdminAction::Gc => admin_gc(config),
            };
            match res {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("{err}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}
