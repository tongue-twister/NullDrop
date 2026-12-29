//! Integration tests for NullDrop v1.11.0 CLI multi-file upload.

use std::io::Write;
use std::net::{SocketAddr, TcpListener};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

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
        let config = RelayConfig {
            data_dir: data_dir.path().to_path_buf(),
            pow_difficulty: 8,
            pow_adaptive_threshold: 10_000,
            pow_max_difficulty: 8,
            ..RelayConfig::default()
        };
        let clock: Arc<dyn nulldrop_relay::Clock> = Arc::new(SystemClock);
        let state = AppState::new(config, clock).expect("AppState::new");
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_two_files_creates_two_urls() {
    let relay = TestRelay::start().await;
    let dir = TempDir::new().expect("temp dir");
    let f1 = dir.path().join("alpha.txt");
    let f2 = dir.path().join("beta.txt");
    std::fs::write(&f1, b"alpha contents").expect("write f1");
    std::fs::write(&f2, b"beta contents").expect("write f2");

    let out = Command::new(CLI_BIN)
        .args([
            "send",
            f1.to_str().unwrap(),
            f2.to_str().unwrap(),
            "--separate",
            "--host",
            &relay.base_url(),
            "--no-resume",
            "--json",
        ])
        .output()
        .expect("run send");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let v: Value = serde_json::from_slice(&out.stdout).expect("valid json");
    assert_eq!(v["ok"], true);
    let drops = v["drops"].as_array().expect("drops array");
    assert_eq!(drops.len(), 2);
    assert_eq!(drops[0]["ok"], true);
    assert_eq!(drops[1]["ok"], true);
    let id0 = drops[0]["drop_id"].as_str().expect("drop_id 0");
    let id1 = drops[1]["drop_id"].as_str().expect("drop_id 1");
    assert_ne!(id0, id1);
    assert!(drops[0]["url"].as_str().unwrap().contains(id0));
    assert!(drops[1]["url"].as_str().unwrap().contains(id1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_two_files_stdout_human() {
    let relay = TestRelay::start().await;
    let dir = TempDir::new().expect("temp dir");
    let f1 = dir.path().join("one.txt");
    let f2 = dir.path().join("two.txt");
    std::fs::write(&f1, b"first").expect("write f1");
    std::fs::write(&f2, b"second").expect("write f2");

    let out = Command::new(CLI_BIN)
        .args([
            "send",
            f1.to_str().unwrap(),
            f2.to_str().unwrap(),
            "--separate",
            "--host",
            &relay.base_url(),
            "--no-resume",
        ])
        .output()
        .expect("run send");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "expected 2 URL lines, got: {stdout}");
    assert!(lines[0].starts_with(&format!("{}/d/", relay.base_url())));
    assert!(lines[1].starts_with(&format!("{}/d/", relay.base_url())));
    assert_ne!(lines[0], lines[1]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_three_files_one_fails_continues() {
    let relay = TestRelay::start().await;
    let dir = TempDir::new().expect("temp dir");
    let f1 = dir.path().join("first.txt");
    let missing = dir.path().join("nonexistent.txt");
    let f3 = dir.path().join("third.txt");
    std::fs::write(&f1, b"first").expect("write f1");
    std::fs::write(&f3, b"third").expect("write f3");

    // Human mode: 2 URLs on stdout, non-zero exit
    let out_human = Command::new(CLI_BIN)
        .args([
            "send",
            f1.to_str().unwrap(),
            missing.to_str().unwrap(),
            f3.to_str().unwrap(),
            "--separate",
            "--host",
            &relay.base_url(),
            "--no-resume",
        ])
        .output()
        .expect("run send human");
    assert_eq!(out_human.status.code(), Some(1));
    let stdout_human = String::from_utf8_lossy(&out_human.stdout);
    let lines: Vec<&str> = stdout_human.lines().collect();
    assert_eq!(lines.len(), 2, "expected 2 URLs, got: {stdout_human}");

    // JSON mode: 3 entries (2 ok, 1 error), top-level ok=false, non-zero exit
    let out_json = Command::new(CLI_BIN)
        .args([
            "send",
            f1.to_str().unwrap(),
            missing.to_str().unwrap(),
            f3.to_str().unwrap(),
            "--separate",
            "--host",
            &relay.base_url(),
            "--no-resume",
            "--json",
        ])
        .output()
        .expect("run send json");
    assert_eq!(out_json.status.code(), Some(1));
    let v: Value = serde_json::from_slice(&out_json.stdout).expect("valid json");
    assert_eq!(v["ok"], false);
    let drops = v["drops"].as_array().expect("drops array");
    assert_eq!(drops.len(), 3);
    assert_eq!(drops[0]["ok"], true);
    assert_eq!(drops[1]["ok"], false);
    assert!(drops[1]["file"]
        .as_str()
        .unwrap()
        .contains("nonexistent.txt"));
    assert!(drops[1]["error"]["code"].is_string());
    assert_eq!(drops[2]["ok"], true);
}

#[test]
fn send_with_license_multiple_files_rejected_before_network() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind spy");
    let addr = listener.local_addr().expect("local_addr");
    listener.set_nonblocking(true).expect("nonblocking");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::SeqCst) {
            if listener.accept().is_ok() {
                hits_bg.fetch_add(1, Ordering::SeqCst);
            }
            thread::sleep(std::time::Duration::from_millis(5));
        }
    });

    let dir = TempDir::new().expect("temp dir");
    let f1 = dir.path().join("a.txt");
    let f2 = dir.path().join("b.txt");
    std::fs::write(&f1, b"a").expect("write f1");
    std::fs::write(&f2, b"b").expect("write f2");

    let out = Command::new(CLI_BIN)
        .args([
            "send",
            f1.to_str().unwrap(),
            f2.to_str().unwrap(),
            "--separate",
            "--host",
            &format!("http://{addr}"),
            "--license",
            "ndl1.dummy.sig",
            "--no-resume",
        ])
        .output()
        .expect("run send");

    stop.store(true, Ordering::SeqCst);
    let _ = handle.join();

    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.to_ascii_lowercase().contains("one license per file"),
        "stderr={stderr}"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "must not make any network call when rejecting multi-file + --license"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_password_stdin_reads_once_for_multiple_files() {
    let relay = TestRelay::start().await;
    let dir = TempDir::new().expect("temp dir");
    let f1 = dir.path().join("s1.txt");
    let f2 = dir.path().join("s2.txt");
    std::fs::write(&f1, b"secret one").expect("write f1");
    std::fs::write(&f2, b"secret two").expect("write f2");

    let mut child = Command::new(CLI_BIN)
        .args([
            "send",
            f1.to_str().unwrap(),
            f2.to_str().unwrap(),
            "--separate",
            "--host",
            &relay.base_url(),
            "--password-stdin",
            "--no-resume",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn send");

    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"shared-passphrase\n")
        .expect("write stdin");
    let out = child.wait_with_output().expect("wait send");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let v: Value = serde_json::from_slice(&out.stdout).expect("valid json");
    assert_eq!(v["ok"], true);
    let drops = v["drops"].as_array().expect("drops array");
    assert_eq!(drops.len(), 2);
    assert_eq!(drops[0]["password_protected"], true);
    assert_eq!(drops[1]["password_protected"], true);
    let url0 = drops[0]["url"].as_str().unwrap();
    let url1 = drops[1]["url"].as_str().unwrap();
    assert!(url0.contains("#p1."));
    assert!(url1.contains("#p1."));
    // Distinct salts/wrapped DEKs per file
    let frag0 = url0.split('#').nth(1).unwrap();
    let frag1 = url1.split('#').nth(1).unwrap();
    assert_ne!(frag0, frag1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_no_qr_for_multiple_files() {
    let relay = TestRelay::start().await;
    let dir = TempDir::new().expect("temp dir");
    let f1 = dir.path().join("q1.txt");
    let f2 = dir.path().join("q2.txt");
    std::fs::write(&f1, b"q1").expect("write f1");
    std::fs::write(&f2, b"q2").expect("write f2");

    let out = Command::new(CLI_BIN)
        .args([
            "send",
            f1.to_str().unwrap(),
            f2.to_str().unwrap(),
            "--separate",
            "--host",
            &relay.base_url(),
            "--no-resume",
        ])
        .output()
        .expect("run send");
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    // Unicode QR blocks use full/half block chars
    assert!(
        !stderr.contains('█') && !stderr.contains('▀') && !stderr.contains('▄'),
        "unexpected QR in multi-file stderr: {stderr}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn json_single_file_keeps_old_schema_and_multi_uses_drops_array() {
    let relay = TestRelay::start().await;
    let dir = TempDir::new().expect("temp dir");
    let f1 = dir.path().join("single.txt");
    let f2 = dir.path().join("second.txt");
    std::fs::write(&f1, b"one").expect("write f1");
    std::fs::write(&f2, b"two").expect("write f2");

    let out1 = Command::new(CLI_BIN)
        .args([
            "send",
            f1.to_str().unwrap(),
            "--host",
            &relay.base_url(),
            "--no-resume",
            "--json",
        ])
        .output()
        .expect("run single send");
    assert!(out1.status.success());
    let v1: Value = serde_json::from_slice(&out1.stdout).expect("valid json 1");
    assert_eq!(v1["ok"], true);
    assert!(v1.get("drop_id").is_some(), "single file must have drop_id");
    assert!(v1.get("drops").is_none(), "single file must not have drops");

    let out2 = Command::new(CLI_BIN)
        .args([
            "send",
            f1.to_str().unwrap(),
            f2.to_str().unwrap(),
            "--separate",
            "--host",
            &relay.base_url(),
            "--no-resume",
            "--json",
        ])
        .output()
        .expect("run multi send");
    assert!(out2.status.success());
    let v2: Value = serde_json::from_slice(&out2.stdout).expect("valid json 2");
    assert_eq!(v2["ok"], true);
    assert!(v2.get("drops").is_some(), "multi file must have drops");
    assert!(
        v2.get("drop_id").is_none(),
        "multi file must not have top-level drop_id"
    );
}
