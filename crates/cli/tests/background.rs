//! Integration tests for NullDrop v1.6.0 background mode, status, stop,
//! `--unclaimed-ttl-secs`, and `expires_at` in `nulldrop send --json`.

use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;
use tempfile::TempDir;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

const CLI_BIN: &str = env!("CARGO_BIN_EXE_nulldrop");

fn find_free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind free port");
    listener.local_addr().expect("local_addr").port()
}

fn wait_for_pid_file(data_dir: &std::path::Path, timeout: Duration) -> Option<Value> {
    let pid_path = data_dir.join("relay.pid");
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(raw) = fs::read_to_string(&pid_path) {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                return Some(v);
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    None
}

struct BgGuard {
    data_dir: std::path::PathBuf,
}

impl Drop for BgGuard {
    fn drop(&mut self) {
        let _ = Command::new(CLI_BIN)
            .args(["stop"])
            .env("NULLDROP_DATA_DIR", &self.data_dir)
            .output();
    }
}

#[test]
fn start_background_spawns_and_status_reports_running() {
    let data_dir = TempDir::new().expect("temp data dir");
    let port = find_free_port();
    let _guard = BgGuard {
        data_dir: data_dir.path().to_path_buf(),
    };

    let out = Command::new(CLI_BIN)
        .args([
            "start",
            "--background",
            "--port",
            &port.to_string(),
            "--no-browser",
        ])
        .env("NULLDROP_DATA_DIR", data_dir.path())
        .env("NULLDROP_POW_DIFFICULTY", "8")
        .output()
        .expect("run start --background");
    assert!(
        out.status.success(),
        "start --background failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let pid_json = wait_for_pid_file(data_dir.path(), Duration::from_secs(5))
        .expect("relay.pid must exist and be valid JSON");
    assert_eq!(pid_json["port"].as_u64(), Some(u64::from(port)));
    assert!(pid_json["pid"].as_u64().unwrap_or(0) > 0);
    assert!(pid_json["started_at"].as_str().is_some());
    assert!(pid_json["exe_path"].as_str().is_some());

    let status_out = Command::new(CLI_BIN)
        .args(["status"])
        .env("NULLDROP_DATA_DIR", data_dir.path())
        .output()
        .expect("run status");
    assert!(
        status_out.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&status_out.stdout)
    );
    let status_stdout = String::from_utf8_lossy(&status_out.stdout);
    assert!(status_stdout.contains("Relay: running"), "{status_stdout}");
    assert!(
        status_stdout.contains(&format!("Port: {port}")),
        "{status_stdout}"
    );

    let stop_out = Command::new(CLI_BIN)
        .args(["stop"])
        .env("NULLDROP_DATA_DIR", data_dir.path())
        .output()
        .expect("run stop");
    assert!(
        stop_out.status.success(),
        "stop failed: {}",
        String::from_utf8_lossy(&stop_out.stderr)
    );
    assert!(!data_dir.path().join("relay.pid").exists());

    // Port must be free again
    let rebind = TcpListener::bind(("127.0.0.1", port));
    assert!(rebind.is_ok(), "port {port} still bound after stop");
}

#[test]
fn start_background_idempotent_when_already_running() {
    let data_dir = TempDir::new().expect("temp data dir");
    let port = find_free_port();
    let _guard = BgGuard {
        data_dir: data_dir.path().to_path_buf(),
    };

    let out1 = Command::new(CLI_BIN)
        .args([
            "start",
            "--background",
            "--port",
            &port.to_string(),
            "--no-browser",
        ])
        .env("NULLDROP_DATA_DIR", data_dir.path())
        .output()
        .expect("first start");
    assert!(out1.status.success());

    let pid1 = wait_for_pid_file(data_dir.path(), Duration::from_secs(5))
        .expect("pid file")
        .get("pid")
        .and_then(|v| v.as_u64())
        .expect("pid1");

    let out2 = Command::new(CLI_BIN)
        .args([
            "start",
            "--background",
            "--port",
            &port.to_string(),
            "--no-browser",
        ])
        .env("NULLDROP_DATA_DIR", data_dir.path())
        .output()
        .expect("second start");
    assert!(out2.status.success());
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(
        stdout2.contains("already running"),
        "expected 'already running' in: {stdout2}"
    );

    let pid2 = wait_for_pid_file(data_dir.path(), Duration::from_secs(2))
        .expect("pid file")
        .get("pid")
        .and_then(|v| v.as_u64())
        .expect("pid2");
    assert_eq!(pid1, pid2, "second start must not change PID");
}

#[test]
fn start_background_port_busy_non_nulldrop() {
    let data_dir = TempDir::new().expect("temp data dir");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind dummy listener");
    let port = listener.local_addr().expect("addr").port();

    // Accept one connection and return 404 so HTTP ping sees non-NullDrop
    let handle = thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
        }
    });

    let out = Command::new(CLI_BIN)
        .args([
            "start",
            "--background",
            "--port",
            &port.to_string(),
            "--no-browser",
        ])
        .env("NULLDROP_DATA_DIR", data_dir.path())
        .output()
        .expect("run start on busy port");
    let _ = handle.join();

    assert_eq!(out.status.code(), Some(2), "expected exit code 2");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(&port.to_string()),
        "stderr should mention busy port {port}: {stderr}"
    );
}

#[test]
fn stop_removes_pid_file_and_terminates_relay() {
    let data_dir = TempDir::new().expect("temp data dir");
    let port = find_free_port();
    let _guard = BgGuard {
        data_dir: data_dir.path().to_path_buf(),
    };

    let start = Command::new(CLI_BIN)
        .args([
            "start",
            "--background",
            "--port",
            &port.to_string(),
            "--no-browser",
        ])
        .env("NULLDROP_DATA_DIR", data_dir.path())
        .output()
        .expect("start");
    assert!(start.status.success());

    let stop = Command::new(CLI_BIN)
        .args(["stop"])
        .env("NULLDROP_DATA_DIR", data_dir.path())
        .output()
        .expect("stop");
    assert!(stop.status.success());
    assert!(String::from_utf8_lossy(&stop.stdout).contains("Relay stopped"));
    assert!(!data_dir.path().join("relay.pid").exists());

    let status = Command::new(CLI_BIN)
        .args(["status"])
        .env("NULLDROP_DATA_DIR", data_dir.path())
        .output()
        .expect("status after stop");
    assert_eq!(status.status.code(), Some(1));
}

#[test]
fn stop_with_no_pid_file_returns_1() {
    let data_dir = TempDir::new().expect("temp data dir");
    let out = Command::new(CLI_BIN)
        .args(["stop"])
        .env("NULLDROP_DATA_DIR", data_dir.path())
        .output()
        .expect("stop without pid file");
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("not running"));
}

#[test]
fn stop_with_stale_pid_file_does_not_kill_unrelated_process() {
    let data_dir = TempDir::new().expect("temp data dir");
    let unused_port = find_free_port();
    let pid_file = serde_json::json!({
        "pid": 1,
        "port": unused_port,
        "started_at": "2026-12-25T00:00:00Z",
        "exe_path": "/usr/local/bin/nulldrop"
    });
    fs::write(
        data_dir.path().join("relay.pid"),
        serde_json::to_string_pretty(&pid_file).unwrap(),
    )
    .expect("write stale pid file");

    let out = Command::new(CLI_BIN)
        .args(["stop"])
        .env("NULLDROP_DATA_DIR", data_dir.path())
        .output()
        .expect("stop with stale pid 1");
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("stale PID file"),
        "expected stale PID message: {stdout}"
    );
    assert!(
        !data_dir.path().join("relay.pid").exists(),
        "stale PID file must be removed"
    );
}

#[test]
fn unclaimed_ttl_secs_flag_overrides_default() {
    let data_dir = TempDir::new().expect("temp data dir");
    let work_dir = TempDir::new().expect("work dir");
    let port = find_free_port();
    let _guard = BgGuard {
        data_dir: data_dir.path().to_path_buf(),
    };

    let start = Command::new(CLI_BIN)
        .args([
            "start",
            "--background",
            "--port",
            &port.to_string(),
            "--no-browser",
            "--unclaimed-ttl-secs",
            "3600",
        ])
        .env("NULLDROP_DATA_DIR", data_dir.path())
        .env("NULLDROP_POW_DIFFICULTY", "8")
        .output()
        .expect("start with ttl 3600");
    assert!(
        start.status.success(),
        "start failed: {}",
        String::from_utf8_lossy(&start.stderr)
    );

    let file_path = work_dir.path().join("ttl-test.txt");
    fs::write(&file_path, b"hello ttl").expect("write file");

    let now_before = OffsetDateTime::now_utc().unix_timestamp();
    let send = Command::new(CLI_BIN)
        .args([
            "send",
            "--host",
            &format!("http://127.0.0.1:{port}"),
            "--no-qr",
            "--no-resume",
            "--json",
        ])
        .arg(&file_path)
        .output()
        .expect("send");
    assert!(
        send.status.success(),
        "send failed: {}",
        String::from_utf8_lossy(&send.stderr)
    );
    let v: Value = serde_json::from_slice(&send.stdout).expect("parse send json");
    let exp_str = v["expires_at"].as_str().expect("expires_at present");
    let exp_dt = OffsetDateTime::parse(exp_str, &Rfc3339).expect("valid RFC3339");
    let delta = exp_dt.unix_timestamp() - now_before;
    assert!(
        (3550..=3660).contains(&delta),
        "expected ~3600s TTL, got delta={delta}s"
    );
}

#[test]
fn send_json_output_includes_expires_at() {
    let data_dir = TempDir::new().expect("temp data dir");
    let work_dir = TempDir::new().expect("work dir");
    let port = find_free_port();
    let _guard = BgGuard {
        data_dir: data_dir.path().to_path_buf(),
    };

    let start = Command::new(CLI_BIN)
        .args([
            "start",
            "--background",
            "--port",
            &port.to_string(),
            "--no-browser",
        ])
        .env("NULLDROP_DATA_DIR", data_dir.path())
        .env("NULLDROP_POW_DIFFICULTY", "8")
        .output()
        .expect("start");
    assert!(start.status.success());

    let file_path = work_dir.path().join("expires-check.txt");
    fs::write(&file_path, b"check expires_at in json").expect("write file");

    let now_before = OffsetDateTime::now_utc().unix_timestamp();
    let send = Command::new(CLI_BIN)
        .args([
            "send",
            "--host",
            &format!("http://127.0.0.1:{port}"),
            "--no-qr",
            "--no-resume",
            "--json",
        ])
        .arg(&file_path)
        .output()
        .expect("send");
    assert!(
        send.status.success(),
        "send failed: {}",
        String::from_utf8_lossy(&send.stderr)
    );
    let v: Value = serde_json::from_slice(&send.stdout).expect("parse send json");
    let exp_str = v["expires_at"]
        .as_str()
        .expect("expires_at must be present in --json");
    let exp_dt = OffsetDateTime::parse(exp_str, &Rfc3339).expect("valid RFC3339");
    let delta = exp_dt.unix_timestamp() - now_before;
    // Default unclaimed TTL is 48h (172800s)
    assert!(
        (172_700..=172_900).contains(&delta),
        "expected ~172800s (48h) default TTL, got delta={delta}s"
    );
}
