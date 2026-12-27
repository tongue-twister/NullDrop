//! Integration tests for CLI `--stdin`, `--name`, and `receive -o -` (stdout) (v1.14.0).

use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::Arc;

use nulldrop_relay::clock::SystemClock;
use nulldrop_relay::config::RelayConfig;
use nulldrop_relay::handlers::{build_router, AppState};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const CLI_BIN: &str = env!("CARGO_BIN_EXE_nulldrop");

async fn spawn_relay() -> (TempDir, String, tokio::task::JoinHandle<()>) {
    let dir = TempDir::new().expect("tempdir");
    let cfg = RelayConfig {
        data_dir: dir.path().to_path_buf(),
        pow_difficulty: 8,
        disable_ip_rate_limit: true,
        ..RelayConfig::default()
    };
    cfg.validate().expect("valid config");
    let state = AppState::new(cfg, Arc::new(SystemClock)).expect("state");
    let router = build_router(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (dir, format!("http://{addr}"), handle)
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn run_send_stdin(host: &str, payload: &[u8], extra_args: &[&str]) -> std::process::Output {
    let mut cmd = Command::new(CLI_BIN);
    cmd.args(["send", "--stdin", "--host", host, "--no-qr"])
        .args(extra_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn nulldrop send --stdin");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(payload)
        .expect("write stdin");
    child.wait_with_output().expect("wait send")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_from_stdin_creates_drop() {
    let (_dir, host, server) = spawn_relay().await;
    let work = TempDir::new().expect("work dir");

    let payload = b"hello from stdin";
    let send_out = run_send_stdin(&host, payload, &[]);
    assert!(
        send_out.status.success(),
        "send --stdin failed: {}",
        String::from_utf8_lossy(&send_out.stderr)
    );
    let url = String::from_utf8_lossy(&send_out.stdout).trim().to_string();
    assert!(
        !url.contains("&n="),
        "v2 send --stdin must omit &n= from URL fragment: {url}"
    );

    // Receive without -o in work dir -> saves as default "stdin.txt"
    let recv_out = Command::new(CLI_BIN)
        .args(["receive", &url, "--no-resume"])
        .current_dir(work.path())
        .output()
        .expect("run receive");
    assert!(
        recv_out.status.success(),
        "receive failed: {}",
        String::from_utf8_lossy(&recv_out.stderr)
    );
    let saved = work.path().join("stdin.txt");
    assert!(saved.exists(), "expected default filename stdin.txt");
    assert_eq!(fs::read(&saved).expect("read saved"), payload);

    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_from_stdin_with_custom_name() {
    let (_dir, host, server) = spawn_relay().await;
    let work = TempDir::new().expect("work dir");

    let payload = b"top secret api key";
    let send_out = run_send_stdin(&host, payload, &["--name", "mysecret.txt"]);
    assert!(
        send_out.status.success(),
        "send --stdin --name failed: {}",
        String::from_utf8_lossy(&send_out.stderr)
    );
    let url = String::from_utf8_lossy(&send_out.stdout).trim().to_string();

    let recv_out = Command::new(CLI_BIN)
        .args(["receive", &url, "--no-resume"])
        .current_dir(work.path())
        .output()
        .expect("run receive");
    assert!(recv_out.status.success());
    let saved = work.path().join("mysecret.txt");
    assert!(saved.exists(), "expected custom filename mysecret.txt");
    assert_eq!(fs::read(&saved).expect("read saved"), payload);

    server.abort();
}

#[test]
fn send_stdin_and_file_are_mutually_exclusive() {
    let out = Command::new(CLI_BIN)
        .args(["send", "f1.txt", "--stdin"])
        .output()
        .expect("run send conflict");
    assert_eq!(out.status.code(), Some(2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_from_stdin_empty_content_creates_zero_byte_drop() {
    let (_dir, host, server) = spawn_relay().await;

    let send_out = run_send_stdin(&host, b"", &[]);
    assert!(
        send_out.status.success(),
        "empty stdin should create valid 0-byte drop: {}",
        String::from_utf8_lossy(&send_out.stderr)
    );
    let url = String::from_utf8_lossy(&send_out.stdout).trim().to_string();

    let recv_out = Command::new(CLI_BIN)
        .args(["receive", &url, "-o", "-"])
        .output()
        .expect("run receive -o -");
    assert!(recv_out.status.success());
    assert!(recv_out.stdout.is_empty());

    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn receive_to_stdout_and_no_part_file() {
    let (_dir, host, server) = spawn_relay().await;
    let work = TempDir::new().expect("work dir");
    let src_path = work.path().join("payload.bin");
    let payload: Vec<u8> = (0..150_000).map(|i| ((i * 37 + 11) & 0xff) as u8).collect();
    fs::write(&src_path, &payload).expect("write src");

    let send_out = Command::new(CLI_BIN)
        .args([
            "send",
            src_path.to_str().unwrap(),
            "--host",
            &host,
            "--no-qr",
            "--no-resume",
        ])
        .output()
        .expect("send");
    assert!(send_out.status.success());
    let url = String::from_utf8_lossy(&send_out.stdout).trim().to_string();

    let empty_cwd = TempDir::new().expect("empty cwd");
    let recv_out = Command::new(CLI_BIN)
        .args(["receive", &url, "-o", "-"])
        .current_dir(empty_cwd.path())
        .output()
        .expect("receive -o -");
    assert!(
        recv_out.status.success(),
        "receive -o - failed: {}",
        String::from_utf8_lossy(&recv_out.stderr)
    );
    assert_eq!(sha256_hex(&recv_out.stdout), sha256_hex(&payload));
    assert_eq!(recv_out.stdout.len(), payload.len());

    // Verify no .part or leftover files were created in cwd.
    let entries: Vec<_> = fs::read_dir(empty_cwd.path()).expect("read_dir").collect();
    assert!(
        entries.is_empty(),
        "receive -o - must not leave .part or output files on disk"
    );

    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn text_roundtrip_unicode() {
    let (_dir, host, server) = spawn_relay().await;

    let unicode_payload = "Árvíztűrő tükörfúrógép — 日本語 — line2\n".as_bytes();
    let send_out = run_send_stdin(&host, unicode_payload, &[]);
    assert!(send_out.status.success());
    let url = String::from_utf8_lossy(&send_out.stdout).trim().to_string();

    let recv_out = Command::new(CLI_BIN)
        .args(["receive", &url, "-o", "-"])
        .output()
        .expect("receive -o -");
    assert!(recv_out.status.success());
    assert_eq!(recv_out.stdout.as_slice(), unicode_payload);

    server.abort();
}
