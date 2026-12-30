//! Integration tests for v1.4.0 Tor auto-detection and `--no-tor` behavior.
//!
//! Simulates a local Tor SOCKS5 listener on `127.0.0.1:9050` / `127.0.0.1:9150`
//! using `std::net::TcpListener` only. Serializes port binding via a mutex so
//! parallel test threads never race on 9050/9150; skips cleanly if a port is
//! already in use (`AddrInUse`).

use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use tempfile::TempDir;

const CLI_BIN: &str = env!("CARGO_BIN_EXE_nulldrop");
const TEST_V3_ONION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion";

static TOR_PORT_LOCK: Mutex<()> = Mutex::new(());

struct FakeSocksGreetingServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    accepted: Arc<AtomicUsize>,
    handle: Option<thread::JoinHandle<()>>,
}

impl FakeSocksGreetingServer {
    /// Tries to bind `127.0.0.1:<port>`. Returns `None` on `AddrInUse` so the
    /// test can skip cleanly when a real Tor daemon is already running.
    fn try_start(port: u16, reply: [u8; 2]) -> Option<Self> {
        let listener = match TcpListener::bind(("127.0.0.1", port)) {
            Ok(l) => l,
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => return None,
            Err(e) => panic!("failed to bind 127.0.0.1:{port}: {e}"),
        };
        let addr = listener.local_addr().expect("local_addr");
        listener.set_nonblocking(true).expect("set_nonblocking");

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_bg = Arc::clone(&accepted);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        if stop_bg.load(Ordering::SeqCst) {
                            break;
                        }
                        accepted_bg.fetch_add(1, Ordering::SeqCst);
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                        let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
                        let mut greeting = [0u8; 3];
                        if stream.read_exact(&mut greeting).is_ok() {
                            let _ = stream.write_all(&reply);
                            let _ = stream.flush();
                            let _ = stream.shutdown(std::net::Shutdown::Write);
                        }
                        // Close after greeting so any subsequent CONNECT fails fast
                        // without hanging the test.
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Some(Self {
            addr,
            stop,
            accepted,
            handle: Some(handle),
        })
    }

    fn accepted_count(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
}

impl Drop for FakeSocksGreetingServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn port_is_free(port: u16) -> bool {
    TcpListener::bind(("127.0.0.1", port)).is_ok()
}

fn make_sample_file(dir: &Path) -> std::path::PathBuf {
    let p = dir.join("sample.txt");
    let mut f = File::create(&p).expect("create sample");
    f.write_all(b"hello tor auto").expect("write sample");
    p
}

fn run_isolated_cli(args: &[&str], state_dir: &Path) -> Output {
    let mut cmd = Command::new(CLI_BIN);
    cmd.env_clear()
        .env("NULLDROP_STATE_DIR", state_dir)
        .args(args);
    for key in ["PATH", "SYSTEMROOT", "SystemRoot", "WINDIR"] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    cmd.output().expect("spawn nulldrop")
}

/// Cases 1 & 7: Fake SOCKS5 on 9050 -> auto-detects 127.0.0.1:9050 for non-loopback host.
#[test]
fn auto_detect_finds_socks5_on_9050() {
    let _guard = TOR_PORT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(srv) = FakeSocksGreetingServer::try_start(9050, [0x05, 0x00]) else {
        return;
    };
    let work = TempDir::new().expect("work");
    let state = TempDir::new().expect("state");
    let file = make_sample_file(work.path());

    let out = run_isolated_cli(
        &[
            "send",
            file.to_str().expect("utf8"),
            "--host",
            "http://example.invalid:8080",
            "--no-qr",
        ],
        state.path(),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Tor proxy detected at 127.0.0.1:9050. Routing through Tor."),
        "expected auto-detect message for 9050, got: {stderr}"
    );
    assert!(
        !stderr.contains("Tor not detected"),
        "unexpected not-detected warning: {stderr}"
    );
    assert!(
        srv.accepted_count() >= 1,
        "expected probe/proxy connection on 9050"
    );
}

/// Case 2: Fake SOCKS5 on 9150 (with 9050 closed) -> auto-detects 127.0.0.1:9150.
#[test]
fn auto_detect_finds_socks5_on_9150_when_9050_closed() {
    let _guard = TOR_PORT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !port_is_free(9050) {
        return;
    }
    let Some(srv) = FakeSocksGreetingServer::try_start(9150, [0x05, 0x00]) else {
        return;
    };
    let work = TempDir::new().expect("work");
    let state = TempDir::new().expect("state");
    let file = make_sample_file(work.path());

    let out = run_isolated_cli(
        &[
            "send",
            file.to_str().expect("utf8"),
            "--host",
            "http://example.invalid:8080",
            "--no-qr",
        ],
        state.path(),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Tor proxy detected at 127.0.0.1:9150. Routing through Tor."),
        "expected auto-detect message for 9150, got: {stderr}"
    );
    assert!(srv.accepted_count() >= 1);
}

/// Cases 3 & 6: No listener on 9050/9150 -> non-loopback warns "Tor not detected" + "--no-tor".
#[test]
fn auto_detect_no_tor_warns_on_non_loopback() {
    let _guard = TOR_PORT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !port_is_free(9050) || !port_is_free(9150) {
        return;
    }
    let work = TempDir::new().expect("work");
    let state = TempDir::new().expect("state");
    let file = make_sample_file(work.path());

    let out = run_isolated_cli(
        &[
            "send",
            file.to_str().expect("utf8"),
            "--host",
            "http://example.invalid:8080",
            "--no-qr",
        ],
        state.path(),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Tor not detected"),
        "expected Tor not detected warning, got: {stderr}"
    );
    assert!(
        stderr.contains("--no-tor"),
        "expected --no-tor hint in warning, got: {stderr}"
    );
}

/// Case 4: Non-SOCKS5 listener on 9050 replying [0x04, 0x00] -> treated as no Tor.
#[test]
fn auto_detect_rejects_non_socks5_reply_on_9050() {
    let _guard = TOR_PORT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !port_is_free(9150) {
        return;
    }
    let Some(_srv) = FakeSocksGreetingServer::try_start(9050, [0x04, 0x00]) else {
        return;
    };
    let work = TempDir::new().expect("work");
    let state = TempDir::new().expect("state");
    let file = make_sample_file(work.path());

    let out = run_isolated_cli(
        &[
            "send",
            file.to_str().expect("utf8"),
            "--host",
            "http://example.invalid:8080",
            "--no-qr",
        ],
        state.path(),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Tor not detected"),
        "non-SOCKS5 reply must not be treated as Tor, got: {stderr}"
    );
    assert!(!stderr.contains("Tor proxy detected"));
}

/// Case 5: Loopback target skips probe and emits neither detected nor not-detected messages.
#[test]
fn loopback_target_skips_probe_and_warning() {
    let _guard = TOR_PORT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(srv) = FakeSocksGreetingServer::try_start(9050, [0x05, 0x00]) else {
        return;
    };
    let work = TempDir::new().expect("work");
    let state = TempDir::new().expect("state");
    let file = make_sample_file(work.path());

    let out = run_isolated_cli(
        &[
            "send",
            file.to_str().expect("utf8"),
            "--host",
            "http://127.0.0.1:18099",
            "--no-qr",
        ],
        state.path(),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("Tor proxy detected"),
        "loopback must not probe Tor: {stderr}"
    );
    assert!(
        !stderr.contains("Tor not detected"),
        "loopback must not warn about Tor: {stderr}"
    );
    assert_eq!(srv.accepted_count(), 0, "loopback must not connect to 9050");
}

/// Case 8: `--no-tor` silences the warning and skips probing.
#[test]
fn no_tor_flag_silences_warning_and_skips_probe() {
    let _guard = TOR_PORT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(srv) = FakeSocksGreetingServer::try_start(9050, [0x05, 0x00]) else {
        return;
    };
    let work = TempDir::new().expect("work");
    let state = TempDir::new().expect("state");
    let file = make_sample_file(work.path());

    let out = run_isolated_cli(
        &[
            "send",
            file.to_str().expect("utf8"),
            "--no-tor",
            "--host",
            "http://example.invalid:8080",
            "--no-qr",
        ],
        state.path(),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("Tor not detected"), "got: {stderr}");
    assert!(!stderr.contains("Tor proxy detected"), "got: {stderr}");
    assert_eq!(srv.accepted_count(), 0);
}

/// Case 9: `.onion` with no Tor running -> exit 2 with "*.onion URLs require Tor".
#[test]
fn onion_target_without_tor_exits_2() {
    let _guard = TOR_PORT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if !port_is_free(9050) || !port_is_free(9150) {
        return;
    }
    let work = TempDir::new().expect("work");
    let state = TempDir::new().expect("state");
    let file = make_sample_file(work.path());

    let out = run_isolated_cli(
        &[
            "send",
            file.to_str().expect("utf8"),
            "--host",
            &format!("http://{TEST_V3_ONION}"),
            "--no-qr",
        ],
        state.path(),
    );
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("*.onion URLs require Tor"),
        "expected .onion error, got: {stderr}"
    );
}

/// Case 10: `.onion` with fake SOCKS5 on 9050 -> auto-detects and attempts proxy connection.
#[test]
fn onion_target_with_fake_socks5_on_9050_uses_proxy() {
    let _guard = TOR_PORT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(srv) = FakeSocksGreetingServer::try_start(9050, [0x05, 0x00]) else {
        return;
    };
    let work = TempDir::new().expect("work");
    let state = TempDir::new().expect("state");
    let file = make_sample_file(work.path());

    let out = run_isolated_cli(
        &[
            "send",
            file.to_str().expect("utf8"),
            "--host",
            &format!("http://{TEST_V3_ONION}"),
            "--no-qr",
        ],
        state.path(),
    );
    // Should NOT exit 2 (Tor was detected); it attempts to use 9050 (>= 2 connections: probe + ureq).
    assert_ne!(out.status.code(), Some(2));
    assert!(
        srv.accepted_count() >= 2,
        "expected probe + proxy attempt on 9050, got {}",
        srv.accepted_count()
    );
}

/// Case 11: Explicit `--tor-proxy` overrides auto-detect (no "Tor proxy detected" message).
#[test]
fn explicit_tor_proxy_overrides_auto_detect() {
    let _guard = TOR_PORT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(srv) = FakeSocksGreetingServer::try_start(9050, [0x05, 0x00]) else {
        return;
    };
    let work = TempDir::new().expect("work");
    let state = TempDir::new().expect("state");
    let file = make_sample_file(work.path());

    let out = run_isolated_cli(
        &[
            "send",
            file.to_str().expect("utf8"),
            "--tor-proxy",
            "socks5h://127.0.0.1:9051",
            "--host",
            "http://example.invalid:8080",
            "--no-qr",
        ],
        state.path(),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("Tor proxy detected"),
        "explicit --tor-proxy must override auto-detect: {stderr}"
    );
    assert_eq!(
        srv.accepted_count(),
        0,
        "explicit proxy must not probe 9050"
    );
}
