//! Integration tests for NullDrop v1.10.0 CLI polish:
//! error hints (human + JSON), non-oracle crypto hints, after_help EXAMPLES,
//! and unified license subcommand error formatting.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::thread;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nulldrop_crypto::password::wrap_dek_with_password;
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
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Write);
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(50)));
                let _ = stream.read(&mut buf);
                continue;
            }
            let resp = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(50)));
            let _ = stream.read(&mut buf);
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
fn after_help_in_cancel_output() {
    let out = Command::new(CLI_BIN)
        .args(["cancel", "--help"])
        .output()
        .expect("cancel --help");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("EXAMPLES:"), "stdout={stdout}");
    assert!(stdout.contains("nulldrop cancel"), "stdout={stdout}");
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

#[test]
fn crypto_error_hint_identical_across_failure_modes() {
    let dek = [0x42u8; 32];
    let correct_pw = "correct-horse-battery-staple";
    let (salt, wrapped) =
        wrap_dek_with_password(correct_pw.as_bytes(), &dek).expect("wrap_dek_with_password");

    let mut tampered_salt = salt;
    tampered_salt[0] ^= 0x01;

    let mut tampered_wrapped = wrapped;
    tampered_wrapped[0] ^= 0x01;

    let make_url = |s: &[u8], w: &[u8]| {
        format!(
            "http://127.0.0.1:1/d/AAAAAAAAAAAAAAAAAAAAAA#p1.{}.{}",
            URL_SAFE_NO_PAD.encode(s),
            URL_SAFE_NO_PAD.encode(w)
        )
    };

    let cases = [
        (
            "wrong_password",
            make_url(&salt, &wrapped),
            "wrong-password",
        ),
        (
            "tampered_salt",
            make_url(&tampered_salt, &wrapped),
            correct_pw,
        ),
        (
            "tampered_wrapped_dek",
            make_url(&salt, &tampered_wrapped),
            correct_pw,
        ),
    ];

    let mut human_errors = Vec::new();
    let mut human_hints = Vec::new();
    let mut json_messages = Vec::new();
    let mut json_hints = Vec::new();

    for (label, url, pw) in &cases {
        // Human mode
        let out = Command::new(CLI_BIN)
            .args(["receive", url, "--password", pw, "--no-resume"])
            .output()
            .expect("run receive human");
        assert_eq!(out.status.code(), Some(4), "{label}: expected exit 4");
        let stderr = String::from_utf8_lossy(&out.stderr);
        let err_line = stderr
            .lines()
            .find(|l| l.starts_with("error: "))
            .unwrap_or_else(|| panic!("{label}: missing error line in stderr={stderr}"));
        let hint_line = stderr
            .lines()
            .find(|l| l.starts_with("hint: "))
            .unwrap_or_else(|| panic!("{label}: missing hint line in stderr={stderr}"));
        human_errors.push(err_line.to_string());
        human_hints.push(hint_line.to_string());

        // JSON mode
        let out_json = Command::new(CLI_BIN)
            .args(["--json", "receive", url, "--password", pw, "--no-resume"])
            .output()
            .expect("run receive --json");
        assert_eq!(
            out_json.status.code(),
            Some(4),
            "{label} (json): expected exit 4"
        );
        let v: Value = serde_json::from_slice(&out_json.stderr)
            .unwrap_or_else(|e| panic!("{label}: invalid json stderr: {e}"));
        assert_eq!(v["ok"], false, "{label}");
        assert_eq!(v["error"]["code"], "CRYPTO_ERROR", "{label}");
        let msg = v["error"]["message"]
            .as_str()
            .unwrap_or_else(|| panic!("{label}: missing error.message"));
        let hint = v["error"]["hint"]
            .as_str()
            .unwrap_or_else(|| panic!("{label}: missing error.hint"));
        json_messages.push(msg.to_string());
        json_hints.push(hint.to_string());
    }

    assert!(
        human_errors.windows(2).all(|w| w[0] == w[1]),
        "human error lines diverged: {human_errors:?}"
    );
    assert!(
        human_hints.windows(2).all(|w| w[0] == w[1]),
        "human hint lines diverged: {human_hints:?}"
    );
    assert!(
        json_messages.windows(2).all(|w| w[0] == w[1]),
        "json error.message diverged: {json_messages:?}"
    );
    assert!(
        json_hints.windows(2).all(|w| w[0] == w[1]),
        "json error.hint diverged: {json_hints:?}"
    );
}
