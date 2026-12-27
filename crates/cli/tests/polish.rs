//! Integration tests for NullDrop v1.10.0 CLI polish:
//! error hints (human + JSON), non-oracle crypto hints, after_help EXAMPLES,
//! and unified license subcommand error formatting.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::thread;

use serde_json::Value;
use tempfile::TempDir;

const CLI_BIN: &str = env!("CARGO_BIN_EXE_nulldrop");

/// Spawns a tiny single-request HTTP mock server returning a fixed JSON error.
fn spawn_mock_error_relay(
    status_line: &'static str,
    body: &'static str,
    extra_headers: &'static str,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock relay");
    let addr = listener.local_addr().expect("local_addr");
    thread::spawn(move || {
        // Handle up to 2 requests (e.g. POST /v1/pow/challenge then POST /v1/drops)
        for _ in 0..4 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            if req.starts_with("POST /v1/pow/challenge ") {
                let pow_body = r#"{"data":{"nonce":"0000000000000000000000000000000000000000000000000000000000000000","difficulty":1,"expires_at":"2099-01-01T00:00:00Z","max_drop_bytes":104857600},"error":null,"meta":{}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    pow_body.len(),
                    pow_body
                );
                let _ = stream.write_all(resp.as_bytes());
                continue;
            }
            let resp = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    format!("http://{addr}")
}

#[test]
fn hint_shown_for_license_required() {
    let host = spawn_mock_error_relay(
        "401 Unauthorized",
        r#"{"data":null,"error":{"code":"LICENSE_REQUIRED","message":"This relay requires a license."},"meta":{}}"#,
        "",
    );
    let dir = TempDir::new().expect("temp dir");
    let file = dir.path().join("sample.txt");
    std::fs::write(&file, b"hello").expect("write file");

    let out = Command::new(CLI_BIN)
        .args([
            "send",
            file.to_str().unwrap(),
            "--host",
            &host,
            "--no-resume",
            "--no-qr",
        ])
        .output()
        .expect("run send");
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("error: LICENSE_REQUIRED:"),
        "stderr={stderr}"
    );
    assert!(
        stderr.contains("hint:"),
        "expected hint line in stderr={stderr}"
    );
    assert!(
        stderr.contains("--license"),
        "expected --license in hint: {stderr}"
    );
}

#[test]
fn hint_shown_for_rate_limited() {
    let host = spawn_mock_error_relay(
        "429 Too Many Requests",
        r#"{"data":null,"error":{"code":"RATE_LIMITED","message":"rate limit exceeded"},"meta":{}}"#,
        "Retry-After: 1\r\n",
    );
    let out = Command::new(CLI_BIN)
        .args([
            "receive",
            &format!("{host}/d/AAAAAAAAAAAAAAAAAAAAAA#AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            "--no-resume",
        ])
        .output()
        .expect("run receive");
    assert_eq!(out.status.code(), Some(6));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("error: RATE_LIMITED:"), "stderr={stderr}");
    assert!(
        stderr.contains("hint:"),
        "expected hint line in stderr={stderr}"
    );
    assert!(stderr.contains("Retry-After"), "stderr={stderr}");
}

#[test]
fn hint_shown_for_drop_gone() {
    let host = spawn_mock_error_relay(
        "410 Gone",
        r#"{"data":null,"error":{"code":"DROP_GONE","message":"drop has already been claimed"},"meta":{}}"#,
        "",
    );
    let out = Command::new(CLI_BIN)
        .args([
            "receive",
            &format!("{host}/d/AAAAAAAAAAAAAAAAAAAAAA#AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            "--no-resume",
        ])
        .output()
        .expect("run receive");
    assert_eq!(out.status.code(), Some(5));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("error: DROP_GONE:"), "stderr={stderr}");
    assert!(
        stderr.contains("hint:"),
        "expected hint line in stderr={stderr}"
    );
    assert!(stderr.contains("exactly once"), "stderr={stderr}");
}

#[test]
fn hint_shown_for_missing_fragment() {
    let out = Command::new(CLI_BIN)
        .args(["receive", "http://127.0.0.1:8080/d/AAAAAAAAAAAAAAAAAAAAAA"])
        .output()
        .expect("run receive");
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("error:"), "stderr={stderr}");
    assert!(
        stderr.contains("hint:"),
        "expected hint line in stderr={stderr}"
    );
    assert!(stderr.contains("#fragment"), "stderr={stderr}");
}

#[test]
fn hint_shown_for_onion_without_tor() {
    let dir = TempDir::new().expect("temp dir");
    let file = dir.path().join("sample.txt");
    std::fs::write(&file, b"hello").expect("write file");

    let out = Command::new(CLI_BIN)
        .args([
            "send",
            file.to_str().unwrap(),
            "--host",
            "http://examplev3address.onion",
            "--no-tor",
        ])
        .output()
        .expect("run send");
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("error:"), "stderr={stderr}");
    assert!(
        stderr.contains("hint:"),
        "expected hint line in stderr={stderr}"
    );
    assert!(stderr.contains("--tor"), "stderr={stderr}");
}

#[test]
fn hint_json_mode_includes_hint_field() {
    let out = Command::new(CLI_BIN)
        .args([
            "--json",
            "receive",
            "http://127.0.0.1:8080/d/AAAAAAAAAAAAAAAAAAAAAA",
        ])
        .output()
        .expect("run receive --json");
    assert_eq!(out.status.code(), Some(2));
    let v: Value = serde_json::from_slice(&out.stderr).expect("parse json stderr");
    assert_eq!(v["ok"], false);
    assert_eq!(v["error"]["code"], "USAGE_ERROR");
    let hint = v["error"]["hint"]
        .as_str()
        .expect("hint field should be present");
    assert!(hint.contains("#fragment"), "hint={hint}");
}

#[test]
fn hint_absent_for_internal_error() {
    let host = spawn_mock_error_relay(
        "500 Internal Server Error",
        r#"{"data":null,"error":{"code":"INTERNAL_ERROR","message":"internal server error"},"meta":{}}"#,
        "",
    );
    let out = Command::new(CLI_BIN)
        .args([
            "--json",
            "receive",
            &format!("{host}/d/AAAAAAAAAAAAAAAAAAAAAA#AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            "--no-resume",
        ])
        .output()
        .expect("run receive --json");
    assert_eq!(out.status.code(), Some(1));
    let v: Value = serde_json::from_slice(&out.stderr).expect("parse json stderr");
    assert_eq!(v["error"]["code"], "INTERNAL_ERROR");
    assert!(
        v["error"].get("hint").is_none(),
        "INTERNAL_ERROR must omit hint: {v}"
    );
}

#[test]
fn after_help_in_send_output() {
    let out = Command::new(CLI_BIN)
        .args(["send", "--help"])
        .output()
        .expect("send --help");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("EXAMPLES:"), "stdout={stdout}");
    assert!(
        stdout.contains("nulldrop send photo.png"),
        "stdout={stdout}"
    );
}

#[test]
fn after_help_in_receive_output() {
    let out = Command::new(CLI_BIN)
        .args(["receive", "--help"])
        .output()
        .expect("receive --help");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("EXAMPLES:"), "stdout={stdout}");
    assert!(stdout.contains("nulldrop receive"), "stdout={stdout}");
}

#[test]
fn after_help_in_start_output() {
    let out = Command::new(CLI_BIN)
        .args(["start", "--help"])
        .output()
        .expect("start --help");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("EXAMPLES:"), "stdout={stdout}");
    assert!(
        stdout.contains("nulldrop start --background"),
        "stdout={stdout}"
    );
}

#[test]
fn after_help_in_license_output() {
    let out = Command::new(CLI_BIN)
        .args(["license", "--help"])
        .output()
        .expect("license --help");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("EXAMPLES:"), "stdout={stdout}");
    assert!(
        stdout.contains("nulldrop license keygen"),
        "stdout={stdout}"
    );
}

#[test]
fn license_subcommand_error_format() {
    let out = Command::new(CLI_BIN)
        .args([
            "license",
            "check",
            "ndl1.a.b",
            "--pubkey",
            "not-a-valid-key",
        ])
        .output()
        .expect("license check bad pubkey");
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("error: invalid public key:"),
        "stderr={stderr}"
    );
    assert!(stderr.contains("hint:"), "expected hint in stderr={stderr}");
}
