//! Integration tests for CLI v1.9.0 password-protected links.

use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;

use nulldrop_relay::{build_router, AppState, RelayConfig, SystemClock};
use serde_json::Value;
use tempfile::TempDir;

const CLI_BIN: &str = env!("CARGO_BIN_EXE_nulldrop");

struct TestRelay {
    addr: SocketAddr,
    _data_dir: TempDir,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl TestRelay {
    async fn start() -> Self {
        let data_dir = TempDir::new().expect("temp data dir");
        let cfg = RelayConfig {
            data_dir: data_dir.path().to_path_buf(),
            pow_difficulty: 4,
            ..RelayConfig::default()
        };
        cfg.validate().expect("valid config");
        let clock: Arc<dyn nulldrop_relay::Clock> = Arc::new(SystemClock);
        let state = AppState::new(cfg, clock).expect("AppState::new");
        let router = build_router(state);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind relay");
        let addr = listener.local_addr().expect("local_addr");
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await;
        });

        Self {
            addr,
            _data_dir: data_dir,
            shutdown_tx: Some(tx),
        }
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

impl Drop for TestRelay {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

fn run_cli(args: &[&str], state_dir: &Path) -> Output {
    Command::new(CLI_BIN)
        .args(args)
        .env("NULLDROP_STATE_DIR", state_dir)
        .output()
        .expect("run nulldrop")
}

fn run_cli_with_stdin(args: &[&str], state_dir: &Path, stdin_bytes: &[u8]) -> Output {
    let mut child = Command::new(CLI_BIN)
        .args(args)
        .env("NULLDROP_STATE_DIR", state_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn nulldrop");
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(stdin_bytes).expect("write stdin");
    }
    child.wait_with_output().expect("wait nulldrop")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_with_password_flag_creates_p1_fragment() {
    let relay = TestRelay::start().await;
    let work = TempDir::new().unwrap();
    let state_dir = work.path().join("state");
    let src = work.path().join("secret.txt");
    fs::write(&src, b"hello password world").unwrap();

    let out = run_cli(
        &[
            "send",
            src.to_str().unwrap(),
            "--host",
            &relay.base_url(),
            "--password",
            "secret-pass",
            "--json",
            "--no-qr",
        ],
        &state_dir,
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["ok"], true);
    assert_eq!(json["password_protected"], true);
    let url = json["url"].as_str().unwrap();
    let frag = url.split_once('#').unwrap().1;
    let key_part = frag.split('&').next().unwrap();
    assert!(
        key_part.starts_with("p1."),
        "unexpected fragment: {key_part}"
    );
    let parts: Vec<&str> = key_part.split('.').collect();
    assert_eq!(parts.len(), 3);
    assert_eq!(parts[0], "p1");
    assert_eq!(parts[1].len(), 22);
    assert_eq!(parts[2].len(), 64);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_with_password_file_reads_password() {
    let relay = TestRelay::start().await;
    let work = TempDir::new().unwrap();
    let state_dir = work.path().join("state");
    let src = work.path().join("doc.bin");
    let pw_file = work.path().join("pw.txt");
    fs::write(&src, b"file-password-payload").unwrap();
    fs::write(&pw_file, "from-file-pw\r\n").unwrap();

    let send_out = run_cli(
        &[
            "send",
            src.to_str().unwrap(),
            "--host",
            &relay.base_url(),
            "--password-file",
            pw_file.to_str().unwrap(),
            "--json",
            "--no-qr",
        ],
        &state_dir,
    );
    assert!(send_out.status.success());
    let json: Value = serde_json::from_slice(&send_out.stdout).unwrap();
    let url = json["url"].as_str().unwrap();
    assert!(url.contains("#p1."));

    let dst = work.path().join("out.bin");
    let recv_out = run_cli(
        &[
            "receive",
            url,
            "-o",
            dst.to_str().unwrap(),
            "--password",
            "from-file-pw",
        ],
        &state_dir,
    );
    assert!(
        recv_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&recv_out.stderr)
    );
    assert_eq!(fs::read(&dst).unwrap(), b"file-password-payload");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_with_password_stdin_reads_password() {
    let relay = TestRelay::start().await;
    let work = TempDir::new().unwrap();
    let state_dir = work.path().join("state");
    let src = work.path().join("stdin.bin");
    fs::write(&src, b"stdin-password-payload").unwrap();

    let send_out = run_cli_with_stdin(
        &[
            "send",
            src.to_str().unwrap(),
            "--host",
            &relay.base_url(),
            "--password-stdin",
            "--json",
            "--no-qr",
        ],
        &state_dir,
        b"stdin-pass-123\n",
    );
    assert!(
        send_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&send_out.stderr)
    );
    let json: Value = serde_json::from_slice(&send_out.stdout).unwrap();
    let url = json["url"].as_str().unwrap();
    assert!(url.contains("#p1."));

    let dst = work.path().join("out.bin");
    let recv_out = run_cli_with_stdin(
        &[
            "receive",
            url,
            "-o",
            dst.to_str().unwrap(),
            "--password-stdin",
        ],
        &state_dir,
        b"stdin-pass-123\n",
    );
    assert!(
        recv_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&recv_out.stderr)
    );
    assert_eq!(fs::read(&dst).unwrap(), b"stdin-password-payload");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_without_password_creates_legacy_fragment() {
    let relay = TestRelay::start().await;
    let work = TempDir::new().unwrap();
    let state_dir = work.path().join("state");
    let src = work.path().join("plain.txt");
    fs::write(&src, b"no password needed").unwrap();

    let send_out = run_cli(
        &[
            "send",
            src.to_str().unwrap(),
            "--host",
            &relay.base_url(),
            "--json",
            "--no-qr",
        ],
        &state_dir,
    );
    assert!(send_out.status.success());
    let json: Value = serde_json::from_slice(&send_out.stdout).unwrap();
    assert_eq!(json["password_protected"], false);
    let url = json["url"].as_str().unwrap();
    let frag = url.split_once('#').unwrap().1;
    let key_part = frag.split('&').next().unwrap();
    assert_eq!(key_part.len(), 43);
    assert!(!key_part.starts_with("p1."));

    // Legacy fragment receive works without any password flag.
    let dst = work.path().join("plain_out.txt");
    let recv_out = run_cli(&["receive", url, "-o", dst.to_str().unwrap()], &state_dir);
    assert!(recv_out.status.success());
    assert_eq!(fs::read(&dst).unwrap(), b"no password needed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn receive_with_correct_and_wrong_password_does_not_burn_drop() {
    let relay = TestRelay::start().await;
    let work = TempDir::new().unwrap();
    let state_dir = work.path().join("state");
    let src = work.path().join("vault.bin");
    fs::write(&src, b"top secret payload").unwrap();

    let send_out = run_cli(
        &[
            "send",
            src.to_str().unwrap(),
            "--host",
            &relay.base_url(),
            "--password",
            "correct-horse",
            "--json",
            "--no-qr",
        ],
        &state_dir,
    );
    assert!(send_out.status.success());
    let json: Value = serde_json::from_slice(&send_out.stdout).unwrap();
    let url = json["url"].as_str().unwrap();

    // 1. Wrong password -> exit 4 (EXIT_CRYPTO), generic non-oracle error.
    let dst = work.path().join("vault_out.bin");
    let wrong_out = run_cli(
        &[
            "receive",
            url,
            "-o",
            dst.to_str().unwrap(),
            "--password",
            "wrong-horse",
        ],
        &state_dir,
    );
    assert_eq!(wrong_out.status.code(), Some(4));
    let stderr = String::from_utf8_lossy(&wrong_out.stderr);
    assert!(
        stderr.contains("invalid password or corrupted link"),
        "unexpected stderr: {stderr}"
    );
    assert!(!dst.exists());

    // 2. Drop MUST still be claimable with the right password!
    let ok_out = run_cli(
        &[
            "receive",
            url,
            "-o",
            dst.to_str().unwrap(),
            "--password",
            "correct-horse",
        ],
        &state_dir,
    );
    assert!(
        ok_out.status.success(),
        "drop was burned on wrong password! stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    assert_eq!(fs::read(&dst).unwrap(), b"top secret payload");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn receive_p1_without_password_and_nontty_fails() {
    let relay = TestRelay::start().await;
    let work = TempDir::new().unwrap();
    let state_dir = work.path().join("state");
    let src = work.path().join("nontty.bin");
    fs::write(&src, b"nontty").unwrap();

    let send_out = run_cli(
        &[
            "send",
            src.to_str().unwrap(),
            "--host",
            &relay.base_url(),
            "--password",
            "pw",
            "--json",
            "--no-qr",
        ],
        &state_dir,
    );
    assert!(send_out.status.success());
    let json: Value = serde_json::from_slice(&send_out.stdout).unwrap();
    let url = json["url"].as_str().unwrap();

    // Pipe URL via stdin (non-TTY), no --password* flag -> exit 2.
    let recv_out = run_cli_with_stdin(&["receive"], &state_dir, format!("{url}\n").as_bytes());
    assert_eq!(recv_out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&recv_out.stderr);
    assert!(
        stderr.contains("--password-file or --password-stdin"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn unsupported_version_p2_and_malformed_p1_fragments_rejected() {
    let work = TempDir::new().unwrap();
    let state_dir = work.path().join("state");

    // Unknown version p2. -> exit 2, "unsupported link version", no echo.
    let p2_url = "http://127.0.0.1:8080/d/AAAAAAAAAAAAAAAAAAAAAA#p2.AAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let p2_out = run_cli(&["receive", p2_url, "--password", "x"], &state_dir);
    assert_eq!(p2_out.status.code(), Some(2));
    let p2_err = String::from_utf8_lossy(&p2_out.stderr);
    assert!(
        p2_err.contains("unsupported link version"),
        "unexpected stderr: {p2_err}"
    );
    assert!(!p2_err.contains("p2."));

    // Malformed p1. cases -> exit 2, no panic, no fragment echo.
    let bad_frags = [
        "p1.only-two-parts",
        "p1.badbase64!.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "p1.AAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "p1.AAAAAAAAAAAAAAAAAAAAAA.AAAA",
        "p1.AAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.extra",
    ];
    for frag in bad_frags {
        let url = format!("http://127.0.0.1:8080/d/AAAAAAAAAAAAAAAAAAAAAA#{frag}");
        let out = run_cli(&["receive", &url, "--password", "x"], &state_dir);
        assert_eq!(out.status.code(), Some(2), "expected exit 2 for {frag}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains(frag),
            "error echoed fragment {frag}: {stderr}"
        );
    }
}
