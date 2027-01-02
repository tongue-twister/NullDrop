//! NullDrop single-binary CLI, launcher, and blind relay.
//!
//! Normative specs: `docs/FORMAT.md §8 & §9.4–§9.5`, `docs/API.md`, `docs/THREAT_MODEL.md §5`.

#![forbid(unsafe_code)]

mod commands;
mod credits_cmd;
mod error;
mod http;
mod license_cmd;
mod pow;
mod start;
mod state;
mod status;
mod ui;
mod url;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use clap::{Parser, Subcommand};

use crate::commands::{
    run_cancel, run_receive, run_revoke, run_send, CancelOptions, ReceiveOptions, RevokeOptions,
    SendOptions, WireFormat,
};
use crate::credits_cmd::{
    run_credits_balance, run_credits_buy, run_credits_claim, CreditsBalanceOptions,
    CreditsBuyOptions, CreditsClaimOptions,
};
use crate::error::{format_json_error, CliError, EXIT_GENERAL, EXIT_OK};
use crate::url::resolve_tor_mode;

const AFTER_HELP: &str = "\
SECURITY NOTES:
  - Passing a share URL or --password on the command line (argv) may expose
    secrets in shell history or process listings (ps). Omit <URL> or pass '-'
    for stdin/prompt, and prefer --password-file or --password-stdin.
  - Threat model (A3): a global passive observer watching both sender and
    receiver can correlate traffic timing. Tor raises the cost, it does not
    solve it.";

const SEND_AFTER_HELP: &str = "\
EXAMPLES:
  Send a file to a local relay (default http://127.0.0.1:8080):
    nulldrop send photo.png

  Send to a remote relay over Tor:
    nulldrop send photo.png --host https://nulldrop.com \\
      --tor-proxy socks5h://127.0.0.1:9050

  Send a password-protected drop:
    nulldrop send secret.pdf --password-file ~/.nulldrop-pw

  Send using a paid license (larger files, 90-day retention):
    nulldrop send big.bin --host https://nulldrop.com \\
      --license @license.txt --ttl 90d

  Pipe content as a secret (no file on disk; buffered in memory up to relay limit):
    echo 'api_key_here' | nulldrop send --stdin --host https://nulldrop.com

  Custom filename in the link fragment:
    cat backup.sql | nulldrop send --stdin --name backup.sql";

const RECEIVE_AFTER_HELP: &str = "\
EXAMPLES:
  Receive a drop with the URL from a different channel:
    nulldrop receive 'https://nulldrop.com/d/<id>#<key>'

  Receive from a password-protected link:
    nulldrop receive 'https://nulldrop.com/d/<id>#p1....' \\
      --password-file ~/.nulldrop-pw -o report.pdf

  Receive with URL from stdin (avoids shell history):
    # Read URL from stdin (pipe from a file, clipboard, or password manager)
    printf '%s\\n' \"$URL\" | nulldrop receive -

  Output to stdout (pipe-friendly; no .part file or resume):
    nulldrop receive '<url>' -o - | jq
    nulldrop receive '<url>' -o - | gpg --decrypt

  Force overwrite an existing output file:
    nulldrop receive <url> -o out.bin --force";

const START_AFTER_HELP: &str = "\
EXAMPLES:
  Start in the foreground (opens browser):
    nulldrop

  Start in the background (survives terminal close):
    nulldrop start --background

  Start portable (data in <exe_dir>/data):
    nulldrop start --portable

  Start with a custom port and higher size limit:
    nulldrop start --port 9000 --max-drop-bytes 10737418240";

const CANCEL_AFTER_HELP: &str = "\
EXAMPLES:
  Cancel a drop by id (uses --host to find the relay):
    nulldrop cancel Ly5Kh-LkhodE30h7gS48CQ

  Cancel a drop by passing its full URL (host + id derived):
    nulldrop cancel 'https://nulldrop.com/d/Ly5Kh...#...'";

const LICENSE_AFTER_HELP: &str = "\
EXAMPLES:
  Generate a new signing keypair:
    nulldrop license keygen --out-priv privkey.pem \\
      --out-pub pubkey.txt

  Issue a single-use pro license valid for 30 days:
    nulldrop license issue --privkey privkey.pem --tier pro \\
      --max-ttl 90d --max-drop-bytes 26843545600 \\
      --valid-days 30 --out license.txt

  Verify a license against a public key:
    nulldrop license check '@license.txt' --pubkey '@pubkey.txt'";

#[derive(Debug, Parser)]
#[command(
    name = "nulldrop",
    version,
    about = "Run without arguments to start the relay and open the web client.",
    after_help = AFTER_HELP
)]
struct Cli {
    /// Relay base URL (overrides NULLDROP_HOST; default http://127.0.0.1:8080)
    #[arg(long, global = true)]
    host: Option<String>,

    /// Emit machine-readable JSON on stdout (and structured JSON errors on stderr)
    #[arg(long, global = true)]
    json: bool,

    /// Route all HTTP requests through Tor SOCKS5h proxy (default socks5h://127.0.0.1:9050)
    #[arg(long, global = true)]
    tor: bool,

    /// Tor SOCKS5h proxy address (implies --tor; overrides NULLDROP_TOR_PROXY)
    #[arg(long, global = true, value_name = "ADDR")]
    tor_proxy: Option<String>,

    /// Disable Tor auto-detection and force a direct connection without warning
    #[arg(long, global = true)]
    no_tor: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start the local relay in-process and open the web client
    #[command(after_help = START_AFTER_HELP)]
    Start {
        /// Port to bind on (overrides port in NULLDROP_BIND; default 8080)
        #[arg(long)]
        port: Option<u16>,
        /// Do not open the browser automatically
        #[arg(long)]
        no_browser: bool,
        /// Store relay data alongside the executable (<exe_dir>/data/)
        #[arg(long)]
        portable: bool,
        /// Detach relay into background (survives terminal close)
        #[arg(long)]
        background: bool,
        /// Maximum ciphertext bytes per drop (overrides NULLDROP_MAX_DROP_BYTES)
        #[arg(long)]
        max_drop_bytes: Option<u64>,
        /// Maximum total stored bytes across all drops (0 = unlimited; overrides NULLDROP_MAX_TOTAL_BYTES)
        #[arg(long)]
        max_total_bytes: Option<u64>,
        /// Hard cap on sliding claim duration in seconds (overrides NULLDROP_MAX_CLAIM_SECS)
        #[arg(long)]
        max_claim_secs: Option<u64>,
        /// Lifetime of an unclaimed drop in seconds (overrides NULLDROP_UNCLAIMED_TTL_SECS; default 172800 = 48h)
        #[arg(long)]
        unclaimed_ttl_secs: Option<u64>,
        /// Maximum chunks per batch PUT/GET request (overrides NULLDROP_MAX_BATCH_CHUNKS; default 64, range 1..=256)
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
        /// Payment / license vending URL advertised in /v1/capabilities (overrides NULLDROP_PAYMENT_URL)
        #[arg(long)]
        payment_url: Option<String>,
    },
    /// Show status of a background relay
    Status {
        /// Check portable data directory (<exe_dir>/data/)
        #[arg(long)]
        portable: bool,
    },
    /// Stop a running background relay
    Stop {
        /// Stop relay using portable data directory (<exe_dir>/data/)
        #[arg(long)]
        portable: bool,
    },
    /// Run the blind relay server or administrative maintenance commands
    Relay {
        #[command(subcommand)]
        command: RelayCommand,
    },
    /// Encrypt and upload one or more regular files (or stdin) to a NullDrop relay
    #[command(after_help = SEND_AFTER_HELP)]
    Send {
        /// Path(s) to the regular file(s) to send (omit when using --stdin)
        #[arg(num_args = 1.., value_name = "FILE", required_unless_present = "stdin")]
        files: Vec<PathBuf>,
        /// Read payload bytes from stdin into memory (mutually exclusive with FILE)
        #[arg(long, conflicts_with_all = ["files", "password_stdin"])]
        stdin: bool,
        /// Filename to embed in the &n= URL fragment when using --stdin (default: stdin.txt)
        #[arg(long, value_name = "NAME", conflicts_with = "files")]
        name: Option<String>,
        /// Suppress terminal QR code output
        #[arg(long)]
        no_qr: bool,
        /// Disable upload resume state file on disk
        #[arg(long)]
        no_resume: bool,
        /// Discard prior upload resume state (best-effort DELETE old drop) and start fresh
        #[arg(long)]
        fresh: bool,
        /// Omit original filename (v2: empty encrypted metadata; v1: omit &n= from URL fragment)
        #[arg(long)]
        no_name_in_url: bool,
        /// Wire format version to emit (default: v2 with encrypted metadata; v1 for legacy compat)
        #[arg(long, value_enum, default_value_t = WireFormat::V2)]
        wire_format: WireFormat,
        /// Send each file as a separate independent drop (legacy behavior; incompatible with --license)
        #[arg(long, conflicts_with = "stdin")]
        separate: bool,
        /// Override chunks per batch request (capped at relay's max_batch_chunks)
        #[arg(long)]
        batch_size: Option<u32>,
        /// Disable batching and use single-chunk PUT requests (shorthand for --batch-size 1)
        #[arg(long)]
        no_batch: bool,
        /// Paid-tier license blob or @/path/to/license.txt (use @file to avoid argv/shell history exposure; use --license=<val> if needed)
        #[arg(long, value_name = "BLOB_OR_@FILE", conflicts_with_all = ["credits", "credits_file"])]
        license: Option<String>,
        /// Pay with blind-signed quota credits from the default 0600 passbook wallet
        #[arg(long, conflicts_with_all = ["license", "credits_file"])]
        credits: bool,
        /// Pay with blind-signed quota credits from a specific .ndcredits passbook file
        #[arg(long, value_name = "PATH", conflicts_with_all = ["license", "credits"])]
        credits_file: Option<PathBuf>,
        /// Requested unclaimed drop retention (e.g. 30d, 90d, 2160h, 7776000s)
        #[arg(long, value_name = "DURATION")]
        ttl: Option<String>,
        /// Protect share link with a password (visible in argv/ps; prefer --password-file or --password-stdin)
        #[arg(long, value_name = "PW", conflicts_with_all = ["password_file", "password_stdin"])]
        password: Option<String>,
        /// Read link password from a file (strips one trailing newline)
        #[arg(long, value_name = "PATH", conflicts_with_all = ["password", "password_stdin"])]
        password_file: Option<PathBuf>,
        /// Read link password as one line from stdin
        #[arg(long, conflicts_with_all = ["password", "password_file"])]
        password_stdin: bool,
        /// Copy the resulting share URL to the OS clipboard via stdin (non-fatal warning if unavailable)
        #[arg(long)]
        copy: bool,
    },
    /// Claim, download, and decrypt a NullDrop share URL
    #[command(after_help = RECEIVE_AFTER_HELP)]
    Receive {
        /// Share URL (omit or pass '-' to read from stdin / TTY prompt)
        url: Option<String>,
        /// Output file path (use '-' to write decrypted plaintext to stdout; default: original filename or nulldrop-<id8>.bin)
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
        /// Overwrite output file if it already exists
        #[arg(long)]
        force: bool,
        /// Disable download resume state file on disk
        #[arg(long)]
        no_resume: bool,
        /// Override chunks per batch request (capped at relay's max_batch_chunks)
        #[arg(long)]
        batch_size: Option<u32>,
        /// Disable batching and use single-chunk GET requests (shorthand for --batch-size 1)
        #[arg(long)]
        no_batch: bool,
        /// Password for a password-protected (#p1.) link (visible in argv/ps; prefer --password-file or --password-stdin)
        #[arg(long, value_name = "PW", conflicts_with_all = ["password_file", "password_stdin"])]
        password: Option<String>,
        /// Read link password from a file (strips one trailing newline)
        #[arg(long, value_name = "PATH", conflicts_with_all = ["password", "password_stdin"])]
        password_file: Option<PathBuf>,
        /// Read link password as one line from stdin
        #[arg(long, conflicts_with_all = ["password", "password_file"])]
        password_stdin: bool,
    },
    /// Delete a drop from the relay immediately
    #[command(after_help = CANCEL_AFTER_HELP)]
    Cancel {
        /// Bare 22-character drop_id or full NullDrop share URL
        #[arg(allow_hyphen_values = true)]
        drop_id_or_url: String,
    },
    /// Permanently burn/revoke a drop from the relay (accepts share URL or bare drop_id)
    Revoke {
        /// Full NullDrop share URL (#fragment is stripped locally) or bare 22-character drop_id
        #[arg(allow_hyphen_values = true)]
        target: String,
        /// Skip any confirmation prompt (non-interactive)
        #[arg(long)]
        yes: bool,
    },
    /// Generate, issue, and verify paid-tier license blobs offline
    #[command(after_help = LICENSE_AFTER_HELP)]
    License {
        #[command(subcommand)]
        command: LicenseCommand,
    },
    /// Run the isolated payment and license vending daemon
    Vending {
        #[command(subcommand)]
        command: VendingCommand,
    },
    /// Buy, claim, and inspect blind-signed quota credits (.ndcredits passbook)
    Credits {
        #[command(subcommand)]
        command: CreditsCommand,
    },
}

#[derive(Debug, Subcommand)]
enum CreditsCommand {
    /// Purchase and blind-mint quota credits from a vending server
    Buy {
        /// Vending server base URL (e.g. http://127.0.0.1:8090 or https://nulldrop.com/buy)
        #[arg(long, value_name = "URL")]
        vending_url: String,
        /// Credit pack tier (plus, pro, vault, enterprise)
        #[arg(long)]
        tier: String,
        /// Path to .ndcredits wallet file (default: ~/.config/nulldrop/credits.ndcredits)
        #[arg(long, value_name = "PATH")]
        wallet: Option<PathBuf>,
        /// Ed25519 public key for EpochKeyCert verification (base64url or @path; use --pubkey=<val> if leading '-')
        #[arg(long, value_name = "B64_OR_@FILE")]
        pubkey: Option<String>,
    },
    /// Resume/complete blind-minting for an existing vending invoice
    Claim {
        /// Vending server base URL
        #[arg(long, value_name = "URL")]
        vending_url: String,
        /// Invoice ID returned by checkout
        #[arg(long, value_name = "ID")]
        invoice: String,
        /// Order claim secret (prefer --secret-stdin or saved pending-mint state)
        #[arg(long, value_name = "SECRET", conflicts_with = "secret_stdin")]
        secret: Option<String>,
        /// Read order claim secret from stdin
        #[arg(long, conflicts_with = "secret")]
        secret_stdin: bool,
        /// Path to .ndcredits wallet file (default: ~/.config/nulldrop/credits.ndcredits)
        #[arg(long, value_name = "PATH")]
        wallet: Option<PathBuf>,
        /// Ed25519 public key for EpochKeyCert verification (base64url or @path)
        #[arg(long, value_name = "B64_OR_@FILE")]
        pubkey: Option<String>,
    },
    /// Print local unspent credit balance offline (zero network requests)
    Balance {
        /// Path to .ndcredits wallet file (default: ~/.config/nulldrop/credits.ndcredits)
        #[arg(long, value_name = "PATH")]
        wallet: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum VendingCommand {
    /// Start the isolated payment & single-use license vending HTTP server
    Serve {
        /// Bind address (overrides NULLDROP_VENDING_BIND; default 127.0.0.1:8090)
        #[arg(long)]
        bind: Option<String>,
        /// Data directory for vending.db (overrides NULLDROP_VENDING_DATA_DIR)
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Path to Ed25519 PKCS#8 PEM/DER private key (overrides NULLDROP_VENDING_PRIVKEY)
        #[arg(long)]
        privkey: Option<PathBuf>,
        /// Payment provider: btcpay or demo (demo requires loopback bind)
        #[arg(long)]
        provider: Option<String>,
        /// Public NullDrop URL for post-checkout redirects (overrides NULLDROP_VENDING_PUBLIC_URL)
        #[arg(long)]
        public_url: Option<String>,
        /// Path to JSON tiers override file (overrides NULLDROP_VENDING_TIERS_FILE)
        #[arg(long)]
        tiers_file: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum LicenseCommand {
    /// Generate a new Ed25519 keypair (PKCS#8 PEM private key + base64url public key)
    Keygen {
        /// Output path for PKCS#8 PEM private key
        #[arg(long, default_value = "./license-privkey.pem")]
        out_priv: PathBuf,
        /// Output path for unpadded base64url public key
        #[arg(long, default_value = "./license-pubkey.txt")]
        out_pub: PathBuf,
    },
    /// Issue and sign a new single-use license blob
    Issue {
        /// Path to PKCS#8 PEM or DER private key
        #[arg(long)]
        privkey: PathBuf,
        /// License tier name (e.g. "pro")
        #[arg(long, default_value = "pro")]
        tier: String,
        /// Maximum unclaimed drop retention (e.g. 30d, 90d, 2160h, 7776000s)
        #[arg(long)]
        max_ttl: String,
        /// Maximum ciphertext bytes per drop
        #[arg(long)]
        max_drop_bytes: u64,
        /// License validity window in days from now
        #[arg(long, default_value_t = 30)]
        valid_days: u64,
        /// Maximum uses (must be 1 in v1)
        #[arg(long, default_value_t = 1)]
        max_uses: u32,
        /// Optional explicit 22-char base64url 16-byte license id (use --id=<val> if leading '-')
        #[arg(long)]
        id: Option<String>,
        /// Optional output path (default: stdout)
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify a license blob against an Ed25519 public key offline
    Check {
        /// License blob string or @/path/to/license.txt
        blob: String,
        /// Ed25519 public key (base64url string or @/path/to/pubkey; use --pubkey=<val> if leading '-')
        #[arg(long)]
        pubkey: String,
    },
}

#[derive(Debug, Subcommand)]
enum RelayCommand {
    /// Run the HTTP relay server
    Serve {
        /// Port to bind on (overrides port in NULLDROP_BIND)
        #[arg(long)]
        port: Option<u16>,
        /// Maximum ciphertext bytes per drop (overrides NULLDROP_MAX_DROP_BYTES)
        #[arg(long)]
        max_drop_bytes: Option<u64>,
        /// Maximum total stored bytes across all drops (0 = unlimited; overrides NULLDROP_MAX_TOTAL_BYTES)
        #[arg(long)]
        max_total_bytes: Option<u64>,
        /// Hard cap on sliding claim duration in seconds (overrides NULLDROP_MAX_CLAIM_SECS)
        #[arg(long)]
        max_claim_secs: Option<u64>,
        /// Lifetime of an unclaimed drop in seconds (overrides NULLDROP_UNCLAIMED_TTL_SECS; default 172800 = 48h)
        #[arg(long)]
        unclaimed_ttl_secs: Option<u64>,
        /// Maximum chunks per batch PUT/GET request (overrides NULLDROP_MAX_BATCH_CHUNKS; default 64, range 1..=256)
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
        /// Payment / license vending URL advertised in /v1/capabilities (overrides NULLDROP_PAYMENT_URL)
        #[arg(long)]
        payment_url: Option<String>,
        /// Internal flag: create a new session on Unix when spawned by `start --background`
        #[arg(long, hide = true)]
        detached: bool,
    },
    /// Administrative maintenance commands
    Admin {
        #[command(subcommand)]
        action: RelayAdminAction,
    },
}

#[derive(Debug, Subcommand)]
enum RelayAdminAction {
    /// Print aggregate counts (never raw drop IDs or content)
    Stats,
    /// Run an immediate expired-drop and expired-challenge sweep
    Gc,
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    let command = match cli.command {
        None => return start::run_start(start::RelayOverrides::default(), false, false, false),
        Some(Command::Start {
            port,
            no_browser,
            portable,
            background,
            max_drop_bytes,
            max_total_bytes,
            max_claim_secs,
            unclaimed_ttl_secs,
            max_batch_chunks,
            license_pubkey,
            require_license,
            licensed_max_ttl_secs,
            payment_url,
        }) => {
            return start::run_start(
                start::RelayOverrides {
                    port,
                    max_drop_bytes,
                    max_total_bytes,
                    max_claim_secs,
                    unclaimed_ttl_secs,
                    max_batch_chunks,
                    license_pubkey,
                    require_license,
                    licensed_max_ttl_secs,
                    payment_url,
                },
                no_browser,
                portable,
                background,
            )
        }
        Some(Command::Status { portable }) => return status::run_status(portable),
        Some(Command::Stop { portable }) => return status::run_stop(portable),
        Some(Command::Relay { command }) => {
            return match command {
                RelayCommand::Serve {
                    port,
                    max_drop_bytes,
                    max_total_bytes,
                    max_claim_secs,
                    unclaimed_ttl_secs,
                    max_batch_chunks,
                    license_pubkey,
                    require_license,
                    licensed_max_ttl_secs,
                    payment_url,
                    detached,
                } => start::run_relay_serve(
                    start::RelayOverrides {
                        port,
                        max_drop_bytes,
                        max_total_bytes,
                        max_claim_secs,
                        unclaimed_ttl_secs,
                        max_batch_chunks,
                        license_pubkey,
                        require_license,
                        licensed_max_ttl_secs,
                        payment_url,
                    },
                    detached,
                ),
                RelayCommand::Admin { action } => match action {
                    RelayAdminAction::Stats => start::run_relay_admin_stats(),
                    RelayAdminAction::Gc => start::run_relay_admin_gc(),
                },
            };
        }
        Some(Command::License { command }) => {
            let res: Result<bool, CliError> = match command {
                LicenseCommand::Keygen { out_priv, out_pub } => {
                    license_cmd::run_keygen(&out_priv, &out_pub).map(|()| true)
                }
                LicenseCommand::Issue {
                    privkey,
                    tier,
                    max_ttl,
                    max_drop_bytes,
                    valid_days,
                    max_uses,
                    id,
                    out,
                } => license_cmd::run_issue(license_cmd::IssueArgs {
                    privkey_path: &privkey,
                    tier,
                    max_ttl: &max_ttl,
                    max_drop_bytes,
                    valid_days,
                    max_uses,
                    id,
                    out: out.as_deref(),
                })
                .map(|()| true),
                LicenseCommand::Check { blob, pubkey } => {
                    license_cmd::run_check(&blob, &pubkey, cli.json)
                }
            };
            return match res {
                Ok(true) => ExitCode::from(EXIT_OK),
                Ok(false) => ExitCode::from(EXIT_GENERAL),
                Err(err) => report_cli_error(&err, cli.json),
            };
        }
        Some(Command::Vending { command }) => {
            let VendingCommand::Serve {
                bind,
                data_dir,
                privkey,
                provider,
                public_url,
                tiers_file,
            } = command;
            let mut cfg = match nulldrop_vending::config::VendingConfig::from_env_unvalidated() {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(EXIT_GENERAL);
                }
            };
            if let Some(b) = bind {
                cfg.bind = b;
            }
            if let Some(d) = data_dir {
                cfg.data_dir = d;
            }
            if let Some(p) = privkey {
                cfg.privkey_path = p;
            }
            if let Some(pr) = provider {
                match nulldrop_vending::config::ProviderKind::parse(&pr) {
                    Ok(kind) => cfg.provider = kind,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::from(EXIT_GENERAL);
                    }
                }
            }
            if let Some(u) = public_url {
                cfg.public_url = u.trim_end_matches('/').to_string();
            }
            if let Some(tf) = tiers_file {
                match nulldrop_vending::config::load_tiers_file(&tf) {
                    Ok(tiers) => cfg.tiers = tiers,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::from(EXIT_GENERAL);
                    }
                }
            }
            if let Err(e) = cfg.validate() {
                eprintln!("error: {e}");
                return ExitCode::from(EXIT_GENERAL);
            }
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("error: failed to start runtime: {e}");
                    return ExitCode::from(EXIT_GENERAL);
                }
            };
            return match rt.block_on(nulldrop_vending::serve(cfg)) {
                Ok(()) => ExitCode::from(EXIT_OK),
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(EXIT_GENERAL)
                }
            };
        }
        Some(Command::Credits {
            command: CreditsCommand::Balance { wallet },
        }) => {
            return match run_credits_balance(CreditsBalanceOptions {
                wallet,
                json: cli.json,
            }) {
                Ok(()) => ExitCode::from(EXIT_OK),
                Err(err) => report_cli_error(&err, cli.json),
            };
        }
        Some(other) => other,
    };

    let interrupted = Arc::new(AtomicBool::new(false));
    let int_clone = Arc::clone(&interrupted);
    let _ = ctrlc::set_handler(move || {
        int_clone.store(true, Ordering::SeqCst);
    });

    let json_mode = cli.json;
    let res = match resolve_tor_mode(cli.tor, cli.tor_proxy.as_deref(), cli.no_tor) {
        Err(err) => Err(err),
        Ok(tor_mode) => match command {
            Command::Send {
                files,
                stdin,
                name,
                no_qr,
                no_resume,
                fresh,
                no_name_in_url,
                wire_format,
                separate,
                batch_size,
                no_batch,
                license,
                credits,
                credits_file,
                ttl,
                password,
                password_file,
                password_stdin,
                copy,
            } => run_send(
                SendOptions {
                    files,
                    stdin,
                    name,
                    host: cli.host,
                    tor_mode,
                    json: json_mode,
                    no_qr,
                    no_resume,
                    fresh,
                    no_name_in_url,
                    wire_format,
                    separate,
                    batch_size,
                    no_batch,
                    license,
                    credits,
                    credits_file,
                    ttl,
                    password,
                    password_file,
                    password_stdin,
                    copy,
                },
                &interrupted,
            ),
            Command::Credits { command } => match command {
                CreditsCommand::Buy {
                    vending_url,
                    tier,
                    wallet,
                    pubkey,
                } => run_credits_buy(
                    CreditsBuyOptions {
                        vending_url,
                        tier,
                        wallet,
                        pubkey,
                        host: cli.host,
                        tor_mode,
                        json: json_mode,
                    },
                    &interrupted,
                ),
                CreditsCommand::Claim {
                    vending_url,
                    invoice,
                    secret,
                    secret_stdin,
                    wallet,
                    pubkey,
                } => run_credits_claim(
                    CreditsClaimOptions {
                        vending_url,
                        invoice,
                        secret,
                        secret_stdin,
                        wallet,
                        pubkey,
                        host: cli.host,
                        tor_mode,
                        json: json_mode,
                    },
                    &interrupted,
                ),
                CreditsCommand::Balance { wallet } => run_credits_balance(CreditsBalanceOptions {
                    wallet,
                    json: json_mode,
                }),
            },
            Command::Receive {
                url,
                output,
                force,
                no_resume,
                batch_size,
                no_batch,
                password,
                password_file,
                password_stdin,
            } => run_receive(
                ReceiveOptions {
                    url,
                    output,
                    host: cli.host,
                    tor_mode,
                    json: json_mode,
                    force,
                    no_resume,
                    batch_size,
                    no_batch,
                    password,
                    password_file,
                    password_stdin,
                },
                &interrupted,
            ),
            Command::Cancel { drop_id_or_url } => run_cancel(
                CancelOptions {
                    target: drop_id_or_url,
                    host: cli.host,
                    tor_mode,
                    json: json_mode,
                },
                &interrupted,
            ),
            Command::Revoke { target, yes } => run_revoke(
                RevokeOptions {
                    target,
                    host: cli.host,
                    tor_mode,
                    json: json_mode,
                    yes,
                },
                &interrupted,
            ),
            Command::Start { .. }
            | Command::Status { .. }
            | Command::Stop { .. }
            | Command::Relay { .. }
            | Command::License { .. }
            | Command::Vending { .. } => Ok(()),
        },
    };

    match res {
        Ok(()) => ExitCode::from(EXIT_OK),
        Err(err) => report_cli_error(&err, json_mode),
    }
}

fn report_cli_error(err: &CliError, json_mode: bool) -> ExitCode {
    if let CliError::BatchFailed(code) = err {
        return ExitCode::from(*code);
    }
    if json_mode {
        eprintln!("{}", format_json_error(err));
    } else {
        eprintln!("error: {}", err.user_message());
        if let Some(hint) = err.hint() {
            eprintln!("hint: {hint}");
        }
    }
    ExitCode::from(err.exit_code())
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;

    use crate::error::{
        map_relay_exit_code, CliError, EXIT_CRYPTO, EXIT_GENERAL, EXIT_LIMIT, EXIT_STATE,
        EXIT_USAGE,
    };
    use crate::state::{derive_state_key, state_file_path};
    use crate::url::{
        build_api_url, build_share_url, decode_dek_fragment, is_non_loopback_http,
        parse_cancel_target, parse_share_url,
    };

    #[test]
    fn url_builder_never_emits_fragment_or_dek() {
        let dek = [0x42u8; 32];
        let frag = URL_SAFE_NO_PAD.encode(dek);
        let built = build_api_url(
            "https://relay.example",
            &format!("/v1/drops/AAAAAAAAAAAAAAAAAAAAAA/claim#{frag}"),
        )
        .unwrap();
        assert!(!built.contains('#'));
        assert!(!built.contains(&frag));
        assert_eq!(
            built,
            "https://relay.example/v1/drops/AAAAAAAAAAAAAAAAAAAAAA/claim"
        );

        let err = build_api_url(&format!("https://relay.example#{frag}"), "/v1/drops").unwrap_err();
        assert_eq!(err.exit_code(), EXIT_USAGE);
        assert!(!err.user_message().contains(&frag));
    }

    #[test]
    fn strict_fragment_parsing_and_no_echo_in_errors() {
        let dek = [0xABu8; 32];
        let valid_frag = URL_SAFE_NO_PAD.encode(dek);
        assert_eq!(valid_frag.len(), 43);

        let parsed = decode_dek_fragment(&valid_frag).unwrap();
        assert_eq!(*parsed, dek);

        // Missing, padded with '=', whitespace, wrong length, bad chars
        let bad_cases = [
            "",
            "AAAA",
            &format!("{valid_frag}="),
            &format!(" {valid_frag}"),
            &format!("{valid_frag}\n"),
            &"+".repeat(43),
        ];
        for bad in bad_cases {
            let err = decode_dek_fragment(bad).unwrap_err();
            assert_eq!(err.exit_code(), EXIT_USAGE);
            if !bad.trim().is_empty() {
                assert!(
                    !err.user_message().contains(bad.trim()),
                    "error leaked fragment: {}",
                    err.user_message()
                );
            }
        }

        // Full share URL round-trip and cancel stripping
        let share = build_share_url(
            "https://relay.example",
            "AAAAAAAAAAAAAAAAAAAAAA",
            &dek,
            None,
        );
        let p = parse_share_url(&share, None).unwrap();
        assert_eq!(p.host, "https://relay.example");
        assert_eq!(p.drop_id, "AAAAAAAAAAAAAAAAAAAAAA");
        match p.key {
            crate::url::FragmentKey::Unprotected(parsed_dek) => assert_eq!(*parsed_dek, dek),
            crate::url::FragmentKey::Protected { .. } => panic!("expected unprotected key"),
        }
        assert_eq!(p.filename, None);

        let share_with_name = build_share_url(
            "https://relay.example",
            "AAAAAAAAAAAAAAAAAAAAAA",
            &dek,
            Some("photo.png"),
        );
        assert!(share_with_name.contains("&n="));
        let pn = parse_share_url(&share_with_name, None).unwrap();
        assert_eq!(pn.filename.as_deref(), Some("photo.png"));

        let (c_host, c_id) = parse_cancel_target(&share_with_name, None).unwrap();
        assert_eq!(c_host, "https://relay.example");
        assert_eq!(c_id, "AAAAAAAAAAAAAAAAAAAAAA");
    }

    #[test]
    fn sanitize_filename_handles_traversal_control_reserved_and_length() {
        use crate::url::{encode_filename_param, sanitize_filename};

        assert_eq!(sanitize_filename("photo.png").as_deref(), Some("photo.png"));
        assert_eq!(
            sanitize_filename("report.final.pdf").as_deref(),
            Some("report.final.pdf")
        );
        assert_eq!(
            sanitize_filename("../../evil.png").as_deref(),
            Some("evil.png")
        );
        assert_eq!(
            sanitize_filename("C:\\temp\\x.png").as_deref(),
            Some("x.png")
        );
        assert_eq!(
            sanitize_filename("he\x00ll\x1fo\x7f.png").as_deref(),
            Some("hello.png")
        );
        assert_eq!(
            sanitize_filename("  ..photo.png..  ").as_deref(),
            Some("photo.png")
        );
        assert_eq!(sanitize_filename("CON"), None);
        assert_eq!(sanitize_filename("con.txt"), None);
        assert_eq!(sanitize_filename("NUL.png"), None);
        assert_eq!(sanitize_filename("COM1.pdf"), None);
        assert_eq!(sanitize_filename("LPT9"), None);
        assert_eq!(sanitize_filename(".."), None);
        assert_eq!(sanitize_filename("   "), None);

        let too_long = format!("{}.png", "a".repeat(100));
        assert_eq!(sanitize_filename(&too_long), None);
        assert_eq!(encode_filename_param(&too_long), None);
    }

    #[test]
    fn state_key_and_path_derivation_are_deterministic_and_distinct() {
        let k1 = derive_state_key("upload", "http://127.0.0.1:8080", "/tmp/a.bin");
        let k2 = derive_state_key("upload", "http://127.0.0.1:8080", "/tmp/a.bin");
        let k3 = derive_state_key("download", "http://127.0.0.1:8080", "/tmp/a.bin");
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
        assert_eq!(k1.len(), 64);

        let p = state_file_path(std::path::Path::new("/tmp/state"), &k1);
        assert_eq!(p, std::path::PathBuf::from(format!("/tmp/state/{k1}.json")));
    }

    #[test]
    fn non_loopback_http_detection() {
        assert!(!is_non_loopback_http("https://relay.example"));
        assert!(!is_non_loopback_http("http://127.0.0.1:8080"));
        assert!(!is_non_loopback_http("http://localhost:8080"));
        assert!(!is_non_loopback_http("http://[::1]:8080"));
        assert!(is_non_loopback_http("http://relay.example:8080"));
        assert!(is_non_loopback_http("http://10.0.0.5:8080"));
    }

    #[test]
    fn exit_code_mapping_matches_spec() {
        assert_eq!(map_relay_exit_code(400, "BAD_REQUEST"), EXIT_USAGE);
        assert_eq!(map_relay_exit_code(400, "POW_EXPIRED"), EXIT_USAGE);
        assert_eq!(map_relay_exit_code(404, "DROP_NOT_FOUND"), EXIT_STATE);
        assert_eq!(map_relay_exit_code(410, "DROP_GONE"), EXIT_STATE);
        assert_eq!(map_relay_exit_code(409, "DROP_NOT_READY"), EXIT_STATE);
        assert_eq!(map_relay_exit_code(409, "DROP_FINALIZED"), EXIT_STATE);
        assert_eq!(map_relay_exit_code(429, "RATE_LIMITED"), EXIT_LIMIT);
        assert_eq!(map_relay_exit_code(413, "DROP_TOO_LARGE"), EXIT_LIMIT);
        assert_eq!(map_relay_exit_code(500, "INTERNAL_ERROR"), EXIT_GENERAL);
        assert_eq!(
            CliError::from_format_error(nulldrop_crypto::FormatError::ChunkAuth).exit_code(),
            EXIT_CRYPTO
        );
    }

    #[test]
    fn relay_error_sanitizes_control_and_ansi_escapes() {
        let err = CliError::from_relay_status(
            400,
            "BAD\x1b[31m_REQUEST".to_string(),
            "bad\x1b]0;pwn\x07\r\nmessage".to_string(),
        );
        let msg = err.user_message();
        assert!(
            !msg.contains('\x1b'),
            "ESC leaked into user_message: {msg:?}"
        );
        assert!(
            !msg.contains('\x07'),
            "BEL leaked into user_message: {msg:?}"
        );
        assert!(!msg.contains('\r'), "CR leaked into user_message: {msg:?}");
        assert!(!msg.contains('\n'), "LF leaked into user_message: {msg:?}");

        let json = crate::error::format_json_error(&err);
        assert!(!json.contains('\x1b'), "ESC leaked into json error");

        // Documented API error codes remain unchanged and map accurately.
        let normal = CliError::from_relay_status(
            404,
            "DROP_NOT_FOUND".to_string(),
            "drop not found".to_string(),
        );
        assert_eq!(normal.error_code_str(), "DROP_NOT_FOUND");
        assert_eq!(normal.exit_code(), EXIT_STATE);
    }

    #[test]
    fn write_state_atomic_cleans_up_tmp_on_rename_failure() {
        let dir = std::env::temp_dir().join(format!("nulldrop-state-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key = "testkey";
        // Creating a directory at the final .json path forces fs::rename(file, dir) to fail.
        let blocking_dir = state_file_path(&dir, key);
        std::fs::create_dir_all(&blocking_dir).unwrap();

        let res =
            crate::state::write_state_atomic(&dir, key, &serde_json::json!({"dek": "secret"}));
        assert!(res.is_err(), "expected rename onto directory to fail");

        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp state file was not cleaned up: {leftovers:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tor_proxy_parsing_precedence_and_scheme_rejection() {
        use crate::url::{
            check_onion_policy, is_onion_host, parse_tor_proxy_addr, resolve_tor_proxy_from,
            DEFAULT_TOR_PROXY,
        };

        // Bare host:port normalized to socks5h://
        assert_eq!(
            parse_tor_proxy_addr("127.0.0.1:9050").unwrap(),
            "socks5h://127.0.0.1:9050"
        );
        assert_eq!(
            parse_tor_proxy_addr("socks5h://127.0.0.1:9150").unwrap(),
            "socks5h://127.0.0.1:9150"
        );
        assert_eq!(
            parse_tor_proxy_addr("SOCKS5H://[::1]:9050").unwrap(),
            "socks5h://[::1]:9050"
        );

        // Precedence: --tor-proxy > NULLDROP_TOR_PROXY > default (when --tor)
        assert_eq!(resolve_tor_proxy_from(false, None, None).unwrap(), None);
        assert_eq!(
            resolve_tor_proxy_from(true, None, None).unwrap(),
            Some(DEFAULT_TOR_PROXY.to_string())
        );
        assert_eq!(
            resolve_tor_proxy_from(false, None, Some("127.0.0.1:9150")).unwrap(),
            Some("socks5h://127.0.0.1:9150".to_string())
        );
        assert_eq!(
            resolve_tor_proxy_from(false, Some("127.0.0.1:9250"), Some("127.0.0.1:9150")).unwrap(),
            Some("socks5h://127.0.0.1:9250".to_string())
        );

        // Rejected schemes: socks5://, http://, https://, socks4://
        for bad in [
            "socks5://127.0.0.1:9050",
            "http://127.0.0.1:8080",
            "https://127.0.0.1:8443",
            "socks4://127.0.0.1:9050",
            "127.0.0.1:0",
            "127.0.0.1",
            "",
        ] {
            let err = parse_tor_proxy_addr(bad).unwrap_err();
            assert_eq!(err.exit_code(), EXIT_USAGE, "expected exit 2 for {bad:?}");
        }

        // .onion policy & cleartext exemption
        assert!(is_onion_host("http://examplev3address.onion"));
        assert!(is_onion_host("http://EXAMPLEV3ADDRESS.ONION:8080"));
        assert!(!is_onion_host("http://onion.example.com"));
        assert!(!is_non_loopback_http("http://examplev3address.onion"));
        assert!(is_non_loopback_http("http://relay.example.com"));

        let err = check_onion_policy("http://examplev3address.onion", false).unwrap_err();
        assert_eq!(err.exit_code(), EXIT_USAGE);
        assert!(err
            .user_message()
            .contains("*.onion URLs require Tor (--tor)"));
        assert!(check_onion_policy("http://examplev3address.onion", true).is_ok());

        // Trailing-dot .onion FQDN regression tests
        assert!(is_onion_host("http://examplev3address.onion."));
        assert!(is_onion_host("HTTP://EXAMPLEV3ADDRESS.ONION."));
        assert!(is_onion_host("http://EXAMPLEV3ADDRESS.ONION.:8080"));
        assert!(!is_non_loopback_http("http://examplev3address.onion."));

        let err_fqdn = check_onion_policy("http://examplev3address.onion.", false).unwrap_err();
        assert_eq!(err_fqdn.exit_code(), EXIT_USAGE);
        assert!(err_fqdn
            .user_message()
            .contains("*.onion URLs require Tor (--tor)"));
        assert!(check_onion_policy("http://examplev3address.onion.", true).is_ok());
    }
}
