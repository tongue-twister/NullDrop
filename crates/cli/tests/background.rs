//! Integration tests for NullDrop v1.6.0 background mode, status, stop,
//! `--unclaimed-ttl-secs`, and `expires_at` in `nulldrop send --json`.

use std::fs::{self, File};
use std::io::Write;
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;
use tempfile::TempDir;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

const CLI_BIN: &str = env!("CARGO_BIN_EXE_nulldrop");
const BG_TIMEOUT: Duration = Duration::from_secs(15);

fn find_free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind free port");
    listener.local_addr().expect("local_addr").port()
}

fn format_bg_diagnostics(data_dir: &Path, port: u16) -> String {
    let pid_path = data_dir.join("relay.pid");
    let pid_exists = pid_path.exists();
    let log_path = data_dir.join("relay.log");
    let log_tail = match fs::read_to_string(&log_path) {
        Ok(content) => {
            let lines: Vec<&str> = content.lines().rev().take(20).collect();
            if lines.is_empty() {
                "<empty>".to_string()
            } else {
                lines.into_iter().rev().collect::<Vec<_>>().join("\n")
            }
        }
        Err(_) => "<relay.log not found>".to_string(),
    };
    format!(
        "port={port}, pid_file={}, pid_file_exists={pid_exists}, relay_log_last_20_lines:\n{log_tail}",
        pid_path.display()
    )
}

fn wait_for_pid_file(data_dir: &Path, port: u16, timeout: Duration) -> Value {
    let pid_path = data_dir.join("relay.pid");
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(raw) = fs::read_to_string(&pid_path) {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                return v;
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!(
        "timed out after {}s waiting for relay.pid ({})",
        timeout.as_secs(),
        format_bg_diagnostics(data_dir, port)
    );
}

/// Runs `nulldrop start --background ...` with an explicit timeout and file-backed
/// stdout/stderr capture. Using files instead of pipes avoids blocking on Windows
/// if the detached relay grandchild inherits the parent's stdout/stderr pipe handles.
fn run_start_background(
    data_dir: &Path,
    port: u16,
    extra_args: &[&str],
    extra_envs: &[(&str, &str)],
    timeout: Duration,
) -> (ExitStatus, String, String) {
    let capture_dir = TempDir::new().expect("temp capture dir");
    let stdout_path = capture_dir.path().join("stdout.txt");
    let stderr_path = capture_dir.path().join("stderr.txt");
    let stdout_file = File::create(&stdout_path).expect("create stdout capture");
    let stderr_file = File::create(&stderr_path).expect("create stderr capture");

    let port_str = port.to_string();
    let mut cmd = Command::new(CLI_BIN);
    cmd.args(["start", "--background", "--port", &port_str, "--no-browser"])
        .args(extra_args)
        .env("NULLDROP_DATA_DIR", data_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file));
    for (k, v) in extra_envs {
        cmd.env(k, v);
    }

    let mut child = cmd.spawn().expect("spawn start --background");
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait().expect("poll start --background") {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                let stdout = fs::read_to_string(&stdout_path).unwrap_or_default();
                let stderr = fs::read_to_string(&stderr_path).unwrap_or_default();
                panic!(
                    "start --background timed out after {}s ({})\nstdout={stdout}\nstderr={stderr}",
                    timeout.as_secs(),
                    format_bg_diagnostics(data_dir, port)
                );
            }
            None => thread::sleep(Duration::from_millis(50)),
        }
    };

    let stdout = fs::read_to_string(&stdout_path).unwrap_or_default();
    let stderr = fs::read_to_string(&stderr_path).unwrap_or_default();
    (status, stdout, stderr)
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

    let (status, stdout, stderr) = run_start_background(
        data_dir.path(),
        port,
        &[],
        &[("NULLDROP_POW_DIFFICULTY", "8")],
        BG_TIMEOUT,
    );
    assert!(
        status.success(),
        "start --background failed: stdout={stdout} stderr={stderr} ({})",
        format_bg_diagnostics(data_dir.path(), port)
    );

    let pid_json = wait_for_pid_file(data_dir.path(), port, BG_TIMEOUT);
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

    let (status1, stdout1, stderr1) =
        run_start_background(data_dir.path(), port, &[], &[], BG_TIMEOUT);
    assert!(
        status1.success(),
        "first start failed: stdout={stdout1} stderr={stderr1} ({})",
        format_bg_diagnostics(data_dir.path(), port)
    );

    let pid1 = wait_for_pid_file(data_dir.path(), port, BG_TIMEOUT)
        .get("pid")
        .and_then(|v| v.as_u64())
        .expect("pid1");

    let (status2, stdout2, stderr2) =
        run_start_background(data_dir.path(), port, &[], &[], BG_TIMEOUT);
    assert!(
        status2.success(),
        "second start failed: stdout={stdout2} stderr={stderr2}"
    );
    assert!(
        stdout2.contains("already running"),
        "expected 'already running' in: {stdout2}"
    );

    let pid2 = wait_for_pid_file(data_dir.path(), port, BG_TIMEOUT)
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

    let (status, _stdout, stderr) =
        run_start_background(data_dir.path(), port, &[], &[], BG_TIMEOUT);
    let _ = handle.join();

    assert_eq!(status.code(), Some(2), "expected exit code 2");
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

    let (status, stdout, stderr) =
        run_start_background(data_dir.path(), port, &[], &[], BG_TIMEOUT);
    assert!(
        status.success(),
        "start failed: stdout={stdout} stderr={stderr} ({})",
        format_bg_diagnostics(data_dir.path(), port)
    );
    let _ = wait_for_pid_file(data_dir.path(), port, BG_TIMEOUT);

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

    let (status, stdout, stderr) = run_start_background(
        data_dir.path(),
        port,
        &["--unclaimed-ttl-secs", "3600"],
        &[("NULLDROP_POW_DIFFICULTY", "8")],
        BG_TIMEOUT,
    );
    assert!(
        status.success(),
        "start failed: stdout={stdout} stderr={stderr} ({})",
        format_bg_diagnostics(data_dir.path(), port)
    );
    let _ = wait_for_pid_file(data_dir.path(), port, BG_TIMEOUT);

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

    let (status, stdout, stderr) = run_start_background(
        data_dir.path(),
        port,
        &[],
        &[("NULLDROP_POW_DIFFICULTY", "8")],
        BG_TIMEOUT,
    );
    assert!(
        status.success(),
        "start failed: stdout={stdout} stderr={stderr} ({})",
        format_bg_diagnostics(data_dir.path(), port)
    );
    let _ = wait_for_pid_file(data_dir.path(), port, BG_TIMEOUT);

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
