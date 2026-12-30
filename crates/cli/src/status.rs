//! Background relay PID file management, `nulldrop status`, and `nulldrop stop`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::start::resolve_start_data_dir;

const PING_TIMEOUT: Duration = Duration::from_millis(500);
const STOP_GRACE: Duration = Duration::from_secs(3);
const STOP_POLL: Duration = Duration::from_millis(50);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PidFile {
    pub pid: u32,
    pub port: u16,
    pub started_at: String,
    pub exe_path: String,
}

pub fn pid_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join("relay.pid")
}

pub fn log_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join("relay.log")
}

pub fn write_pid_file(data_dir: &Path, info: &PidFile) -> Result<(), String> {
    fs::create_dir_all(data_dir)
        .map_err(|e| format!("failed to create data dir {}: {e}", data_dir.display()))?;
    let path = pid_file_path(data_dir);
    let json = serde_json::to_string_pretty(info)
        .map_err(|e| format!("failed to serialize PID file: {e}"))?;

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits());
    }
    let mut f = opts
        .open(&path)
        .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
    }
    f.write_all(json.as_bytes())
        .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    let _ = f.sync_all();
    Ok(())
}

pub fn read_pid_file(data_dir: &Path) -> Option<PidFile> {
    let raw = fs::read_to_string(pid_file_path(data_dir)).ok()?;
    serde_json::from_str::<PidFile>(&raw).ok()
}

pub fn remove_pid_file(data_dir: &Path) {
    let _ = fs::remove_file(pid_file_path(data_dir));
}

pub fn is_relay_responding(port: u16, timeout: Duration) -> bool {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(timeout)
        .timeout_read(timeout)
        .redirects(0)
        .try_proxy_from_env(false)
        .build();
    let url = format!("http://{addr}/v1/pow/challenge");
    let resp = match agent.post(&url).call() {
        Ok(r) => r,
        Err(_) => return false,
    };
    if resp.status() != 200 {
        return false;
    }
    let Ok(body) = resp.into_string() else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<Value>(&body) else {
        return false;
    };
    val.get("data")
        .and_then(|d| d.get("nonce"))
        .and_then(|n| n.as_str())
        .is_some_and(|s| !s.is_empty())
}

#[cfg(unix)]
pub fn is_pid_alive(pid: u32) -> bool {
    let Ok(raw) = i32::try_from(pid) else {
        return false;
    };
    if raw <= 0 {
        return false;
    }
    match nix::sys::signal::kill(nix::unistd::Pid::from_raw(raw), None) {
        Ok(()) => true,
        Err(nix::errno::Errno::EPERM) => true,
        Err(_) => false,
    }
}

#[cfg(windows)]
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let Ok(out) = std::process::Command::new("tasklist")
        .args(["/FI", &format!("PID eq {pid}"), "/NH"])
        .output()
    else {
        return false;
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    stdout.contains(&pid.to_string())
}

#[cfg(unix)]
fn terminate_pid(pid: u32) -> Result<(), String> {
    let raw = i32::try_from(pid).map_err(|_| "invalid PID".to_string())?;
    let nix_pid = nix::unistd::Pid::from_raw(raw);
    let _ = nix::sys::signal::kill(nix_pid, nix::sys::signal::Signal::SIGTERM);

    let deadline = Instant::now() + STOP_GRACE;
    while Instant::now() < deadline {
        if !is_pid_alive(pid) {
            return Ok(());
        }
        thread::sleep(STOP_POLL);
    }

    let _ = nix::sys::signal::kill(nix_pid, nix::sys::signal::Signal::SIGKILL);
    let kill_deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < kill_deadline {
        if !is_pid_alive(pid) {
            return Ok(());
        }
        thread::sleep(STOP_POLL);
    }
    Ok(())
}

#[cfg(windows)]
fn terminate_pid(pid: u32) -> Result<(), String> {
    let pid_str = pid.to_string();
    let _ = std::process::Command::new("taskkill")
        .args(["/PID", &pid_str])
        .output();

    let deadline = Instant::now() + STOP_GRACE;
    while Instant::now() < deadline {
        if !is_pid_alive(pid) {
            return Ok(());
        }
        thread::sleep(STOP_POLL);
    }

    let _ = std::process::Command::new("taskkill")
        .args(["/F", "/PID", &pid_str])
        .output();
    let kill_deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < kill_deadline {
        if !is_pid_alive(pid) {
            return Ok(());
        }
        thread::sleep(STOP_POLL);
    }
    Ok(())
}

fn format_uptime(started_at_rfc3339: &str) -> String {
    let Ok(started) = OffsetDateTime::parse(started_at_rfc3339, &Rfc3339) else {
        return "unknown".to_string();
    };
    let secs = (OffsetDateTime::now_utc().unix_timestamp() - started.unix_timestamp()).max(0);
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    format!("{h}h {m}m {s}s")
}

pub fn run_status(portable: bool) -> ExitCode {
    let data_dir = resolve_start_data_dir(portable);
    let pid_path = pid_file_path(&data_dir);
    let Some(info) = read_pid_file(&data_dir) else {
        println!("Relay: not running");
        println!("(no PID file at {})", pid_path.display());
        return ExitCode::FAILURE;
    };

    if is_relay_responding(info.port, PING_TIMEOUT) {
        let uptime = format_uptime(&info.started_at);
        println!("Relay: running");
        println!("PID: {}", info.pid);
        println!("Port: {}", info.port);
        println!("Uptime: {uptime}");
        println!("URL: http://127.0.0.1:{}", info.port);
        println!("Data dir: {}", data_dir.display());
        println!("Log: {}", log_file_path(&data_dir).display());
        ExitCode::SUCCESS
    } else {
        println!("Relay: not responding (stale PID file)");
        println!(
            "PID {} is not running. Remove {} and\nrun 'nulldrop start' again.",
            info.pid,
            pid_path.display()
        );
        ExitCode::FAILURE
    }
}

pub fn run_stop(portable: bool) -> ExitCode {
    let data_dir = resolve_start_data_dir(portable);
    let Some(info) = read_pid_file(&data_dir) else {
        println!("Relay is not running (no PID file).");
        return ExitCode::FAILURE;
    };

    // Verify HTTP ping before sending any signal so a reused PID is never killed.
    if !is_relay_responding(info.port, PING_TIMEOUT) {
        println!(
            "PID file points to {} but no relay is responding on port {}. This is likely a stale PID file from a crash. Removing it. Verify no relay is running, then run 'nulldrop start' again.",
            info.pid, info.port
        );
        remove_pid_file(&data_dir);
        return ExitCode::FAILURE;
    }

    if let Err(err) = terminate_pid(info.pid) {
        eprintln!("error: failed to stop relay (PID {}): {err}", info.pid);
        return ExitCode::FAILURE;
    }

    remove_pid_file(&data_dir);
    println!("Relay stopped (PID {}).", info.pid);
    ExitCode::SUCCESS
}
