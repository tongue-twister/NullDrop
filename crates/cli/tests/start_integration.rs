//! Integration tests for `nulldrop` single-binary launcher, embedded web UI,
//! single-instance detection, port conflict handling, relay subcommands, and SIGINT shutdown.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;

use nulldrop_relay::{build_router, AppState, RelayConfig, SystemClock};
use serde_json::Value;
use tempfile::TempDir;

const CLI_BIN: &str = env!("CARGO_BIN_EXE_nulldrop");

#[cfg(unix)]
fn pick_free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local_addr").port()
}

#[test]
fn version_and_help_match_contract() {
    let ver = Command::new(CLI_BIN)
        .arg("--version")
        .output()
        .expect("run --version");
    assert!(ver.status.success());
    assert_eq!(
        String::from_utf8_lossy(&ver.stdout).trim(),
        format!("nulldrop {}", env!("CARGO_PKG_VERSION"))
    );

    let help = Command::new(CLI_BIN)
        .arg("--help")
        .output()
        .expect("run --help");
    assert!(help.status.success());
    let stdout = String::from_utf8_lossy(&help.stdout);
    let first_line = stdout.lines().next().unwrap_or("");
    assert_eq!(
        first_line,
        "Run without arguments to start the relay and open the web client."
    );
}

#[test]
fn start_port_busy_with_non_relay_exits_1_with_clear_message() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind dummy server");
    let port = listener.local_addr().expect("local_addr").port();

    // Serve a non-NullDrop HTTP response for the single-instance probe.
    let handle = thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                );
            }
        }
    });

    let data_dir = TempDir::new().expect("temp data dir");
    let out = Command::new(CLI_BIN)
        .args(["start", "--no-browser", "--port", &port.to_string()])
        .env("NULLDROP_DATA_DIR", data_dir.path())
        .env_remove("NULLDROP_BIND")
        .env_remove("NULLDROP_WEB_DIR")
        .output()
        .expect("run nulldrop start");

    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("already in use"),
        "expected clear port-busy message, got stderr: {stderr:?}"
    );
    drop(handle);
}

#[tokio::test]
async fn start_detects_existing_relay_and_exits_0_without_second_relay() {
    let data_dir = TempDir::new().expect("temp data dir");
    let cfg = RelayConfig {
        data_dir: data_dir.path().to_path_buf(),
        pow_difficulty: 8,
        pow_max_difficulty: 8,
        ..RelayConfig::default()
    };
    let state = AppState::new(cfg, Arc::new(SystemClock)).expect("AppState::new");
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

    let second_data_dir = TempDir::new().expect("second data dir");
    let port_str = addr.port().to_string();
    let second_dir_path = second_data_dir.path().to_path_buf();
    let out = tokio::task::spawn_blocking(move || {
        Command::new(CLI_BIN)
            .args(["start", "--no-browser", "--port", &port_str])
            .env("NULLDROP_DATA_DIR", &second_dir_path)
            .env_remove("NULLDROP_BIND")
            .env_remove("NULLDROP_WEB_DIR")
            .output()
            .expect("run nulldrop start")
    })
    .await
    .expect("join blocking");

    let _ = tx.send(());

    assert!(
        out.status.success(),
        "expected exit 0, got {:?}, stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let expected_url = format!("http://localhost:{}", addr.port());
    assert!(
        stdout.contains(&expected_url),
        "expected stdout to contain {expected_url}, got {stdout:?}"
    );
    // Second data dir should not have had a relay DB initialized.
    assert!(
        !second_data_dir.path().join("nulldrop.db").exists(),
        "second relay should not have been started"
    );
}

#[test]
fn relay_admin_stats_and_gc_return_json() {
    let data_dir = TempDir::new().expect("temp data dir");

    let stats = Command::new(CLI_BIN)
        .args(["relay", "admin", "stats"])
        .env("NULLDROP_DATA_DIR", data_dir.path())
        .output()
        .expect("run relay admin stats");
    assert!(
        stats.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&stats.stderr)
    );
    let stats_json: Value = serde_json::from_slice(&stats.stdout).expect("valid stats json");
    assert!(stats_json.is_object());

    let gc = Command::new(CLI_BIN)
        .args(["relay", "admin", "gc"])
        .env("NULLDROP_DATA_DIR", data_dir.path())
        .output()
        .expect("run relay admin gc");
    assert!(
        gc.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&gc.stderr)
    );
    let gc_json: Value = serde_json::from_slice(&gc.stdout).expect("valid gc json");
    assert!(gc_json.get("drops_deleted").is_some());
}

#[cfg(unix)]
#[test]
fn start_serves_embedded_web_and_exits_0_on_sigint() {
    let port = pick_free_port();
    let data_dir = TempDir::new().expect("temp data dir");

    let mut child = Command::new(CLI_BIN)
        .args(["start", "--no-browser", "--port", &port.to_string()])
        .env("NULLDROP_DATA_DIR", data_dir.path())
        .env_remove("NULLDROP_BIND")
        .env_remove("NULLDROP_WEB_DIR")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn nulldrop start");

    let stdout = child.stdout.take().expect("child stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let mut ready_seen = false;
    while reader.read_line(&mut line).unwrap_or(0) > 0 {
        if line.contains("NullDrop is running at") {
            ready_seen = true;
            break;
        }
        line.clear();
    }
    assert!(ready_seen, "relay did not print ready URL");

    let base = format!("http://127.0.0.1:{port}");
    let agent = ureq::AgentBuilder::new()
        .try_proxy_from_env(false)
        .redirects(0)
        .build();

    // GET / returns embedded HTML containing "NullDrop" + CSP with font-src 'self'
    let resp = agent.get(&format!("{base}/")).call().expect("GET /");
    assert_eq!(resp.status(), 200);
    let csp = resp
        .header("content-security-policy")
        .expect("CSP header present");
    assert!(
        csp.contains("font-src 'self'"),
        "CSP missing font-src 'self': {csp}"
    );
    assert_eq!(resp.header("cache-control"), Some("no-store"));
    let html = resp.into_string().expect("read body");
    assert!(html.contains("NullDrop"), "body missing NullDrop: {html}");

    // GET /assets/<asset> returns 200 (placeholder.txt when web/dist absent, or styles.css when present)
    let asset_ok = agent
        .get(&format!("{base}/assets/placeholder.txt"))
        .call()
        .is_ok()
        || agent
            .get(&format!("{base}/assets/styles.css"))
            .call()
            .is_ok();
    assert!(asset_ok, "expected embedded /assets/* to serve an asset");

    // POST /v1/pow/challenge returns JSON with data.nonce
    let pow = agent
        .post(&format!("{base}/v1/pow/challenge"))
        .call()
        .expect("POST /v1/pow/challenge");
    assert_eq!(pow.status(), 200);
    let pow_body = pow.into_string().expect("pow body");
    let pow_json: Value = serde_json::from_str(&pow_body).expect("pow json");
    assert!(pow_json["data"]["nonce"].is_string());

    // Send SIGINT and assert clean exit 0
    let pid = child.id().to_string();
    let kill_status = Command::new("kill")
        .args(["-INT", &pid])
        .status()
        .expect("send SIGINT");
    assert!(kill_status.success());

    let exit_status = child.wait().expect("wait for child");
    assert_eq!(
        exit_status.code(),
        Some(0),
        "expected clean exit 0 on SIGINT, got {exit_status:?}"
    );
}
