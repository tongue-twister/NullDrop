//! NullDrop blind relay CLI entrypoint (`relay serve` | `relay admin stats|gc`).

#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};

use nulldrop_relay::config::{parse_license_pubkey_arg, RelayConfig};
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
    let config = match RelayConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("configuration error: {err}");
            return ExitCode::FAILURE;
        }
    };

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
            let mut config = config;
            if let Some(n) = max_batch_chunks {
                config.max_batch_chunks = n;
            }
            if let Some(ref pk_arg) = license_pubkey {
                match parse_license_pubkey_arg(pk_arg) {
                    Ok(pk) => config.license_pubkey = Some(pk),
                    Err(err) => {
                        eprintln!("configuration error: {err}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            if require_license {
                config.require_license = true;
            }
            if let Some(ttl) = licensed_max_ttl_secs {
                config.licensed_max_ttl_secs = ttl;
            }
            if let Err(err) = config.validate() {
                eprintln!("configuration error: {err}");
                return ExitCode::FAILURE;
            }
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
