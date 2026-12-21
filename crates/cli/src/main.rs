//! NullDrop command-line client (`nulldrop send` | `receive` | `cancel`).
//!
//! Normative specs: `docs/FORMAT.md §8 & §9.4`, `docs/API.md`, `docs/THREAT_MODEL.md §5`.

#![forbid(unsafe_code)]

mod commands;
mod error;
mod http;
mod pow;
mod state;
mod ui;
mod url;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use clap::{Parser, Subcommand};

use crate::commands::{
    run_cancel, run_receive, run_send, CancelOptions, ReceiveOptions, SendOptions,
};
use crate::error::{format_json_error, EXIT_OK};

const AFTER_HELP: &str = "\
SECURITY NOTES:
  - Passing a share URL on the command line (argv) may expose the decryption
    key in shell history or process listings (ps). Omit <URL> or pass '-' to
    read the URL from stdin or a TTY prompt instead.
  - Threat model (A3): a global passive observer watching both sender and
    receiver can correlate traffic timing. Tor raises the cost, it does not
    solve it.";

#[derive(Debug, Parser)]
#[command(
    name = "nulldrop",
    about = "NullDrop one-time end-to-end encrypted file drop CLI",
    after_help = AFTER_HELP
)]
struct Cli {
    /// Relay base URL (overrides NULLDROP_HOST; default http://127.0.0.1:8080)
    #[arg(long, global = true)]
    host: Option<String>,

    /// Emit machine-readable JSON on stdout (and structured JSON errors on stderr)
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Encrypt and upload a regular file to a NullDrop relay
    Send {
        /// Path to the regular file to send
        file: PathBuf,
        /// Suppress terminal QR code output
        #[arg(long)]
        no_qr: bool,
        /// Disable upload resume state file on disk
        #[arg(long)]
        no_resume: bool,
        /// Discard prior upload resume state (best-effort DELETE old drop) and start fresh
        #[arg(long)]
        fresh: bool,
    },
    /// Claim, download, and decrypt a NullDrop share URL
    Receive {
        /// Share URL (omit or pass '-' to read from stdin / TTY prompt)
        url: Option<String>,
        /// Output file path (default: nulldrop-<first 8 chars of drop_id>.bin in cwd)
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
        /// Overwrite output file if it already exists
        #[arg(long)]
        force: bool,
        /// Disable download resume state file on disk
        #[arg(long)]
        no_resume: bool,
    },
    /// Delete a drop from the relay immediately
    Cancel {
        /// Bare 22-character drop_id or full NullDrop share URL
        drop_id_or_url: String,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let interrupted = Arc::new(AtomicBool::new(false));
    let int_clone = Arc::clone(&interrupted);
    let _ = ctrlc::set_handler(move || {
        int_clone.store(true, Ordering::SeqCst);
    });

    let json_mode = cli.json;
    let res = match cli.command {
        Command::Send {
            file,
            no_qr,
            no_resume,
            fresh,
        } => run_send(
            SendOptions {
                file,
                host: cli.host,
                json: json_mode,
                no_qr,
                no_resume,
                fresh,
            },
            &interrupted,
        ),
        Command::Receive {
            url,
            output,
            force,
            no_resume,
        } => run_receive(
            ReceiveOptions {
                url,
                output,
                host: cli.host,
                json: json_mode,
                force,
                no_resume,
            },
            &interrupted,
        ),
        Command::Cancel { drop_id_or_url } => run_cancel(
            CancelOptions {
                target: drop_id_or_url,
                host: cli.host,
                json: json_mode,
            },
            &interrupted,
        ),
    };

    match res {
        Ok(()) => ExitCode::from(EXIT_OK),
        Err(err) => {
            if json_mode {
                eprintln!("{}", format_json_error(&err));
            } else {
                eprintln!("error: {}", err.user_message());
            }
            ExitCode::from(err.exit_code())
        }
    }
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
        let share = build_share_url("https://relay.example", "AAAAAAAAAAAAAAAAAAAAAA", &dek);
        let p = parse_share_url(&share, None).unwrap();
        assert_eq!(p.host, "https://relay.example");
        assert_eq!(p.drop_id, "AAAAAAAAAAAAAAAAAAAAAA");
        assert_eq!(*p.dek, dek);

        let (c_host, c_id) = parse_cancel_target(&share, None).unwrap();
        assert_eq!(c_host, "https://relay.example");
        assert_eq!(c_id, "AAAAAAAAAAAAAAAAAAAAAA");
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
}
