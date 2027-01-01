//! In-process relay launcher (`nulldrop`, `nulldrop start`, `nulldrop relay`).

use std::env;
use std::fs::{self, OpenOptions};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use include_dir::{include_dir, Dir};
use nulldrop_relay::config::{load_config_with_file, RelayFlagOverrides};
use nulldrop_relay::{
    admin_gc, admin_stats, init_tracing, serve, shutdown_signal, EmbeddedSource, FsSource,
    RelayConfig, WebSource,
};
use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::status::{
    is_pid_alive, log_file_path, pid_file_path, read_pid_file, remove_pid_file, write_pid_file,
    PidFile,
};

static WEB_DIR: Dir<'static> = include_dir!("$NULLDROP_WEB_DIR");

const PORT_CHECK_TIMEOUT: Duration = Duration::from_millis(200);
const READY_POLL_INTERVAL: Duration = Duration::from_millis(50);
const READY_POLL_ATTEMPTS: usize = 100;

fn resolve_web_source(config: &RelayConfig) -> Arc<dyn WebSource> {
    match config.web_dir.clone() {
        Some(dir) => Arc::new(FsSource::new(dir)),
        None => Arc::new(EmbeddedSource::new(&WEB_DIR)),
    }
}

pub fn apply_port_override(bind: &str, port: Option<u16>) -> Result<String, String> {
    let Some(p) = port else {
        return Ok(bind.to_string());
    };
    if p == 0 {
        return Err("port must be between 1 and 65535".to_string());
    }
    if let Ok(mut addr) = bind.parse::<SocketAddr>() {
        addr.set_port(p);
        return Ok(addr.to_string());
    }
    if let Some((host, _)) = bind.rsplit_once(':') {
        return Ok(format!("{host}:{p}"));
    }
    Err(format!("invalid bind address: {bind}"))
}

pub fn resolve_start_data_dir(portable: bool) -> PathBuf {
    if let Some(v) = env::var_os("NULLDROP_DATA_DIR") {
        if !v.is_empty() {
            return PathBuf::from(v);
        }
    }
    if portable {
        return env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("data")))
            .unwrap_or_else(|| PathBuf::from("./data"));
    }
    #[cfg(windows)]
    {
        if let Some(local) = env::var_os("LOCALAPPDATA") {
            if !local.is_empty() {
                return PathBuf::from(local).join("NullDrop").join("data");
            }
        }
        PathBuf::from("./data")
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = env::var_os("XDG_DATA_HOME") {
            if !xdg.is_empty() {
                return PathBuf::from(xdg).join("nulldrop");
            }
        }
        if let Some(home) = env::var_os("HOME") {
            if !home.is_empty() {
                return PathBuf::from(home)
                    .join(".local")
                    .join("share")
                    .join("nulldrop");
            }
        }
        PathBuf::from("./data")
    }
}

fn probe_addr_and_browser_url(bind: &str) -> Result<(SocketAddr, String), String> {
    let addr = match bind.parse::<SocketAddr>() {
        Ok(a) => a,
        Err(_) => bind
            .to_socket_addrs()
            .map_err(|e| format!("failed to resolve bind address {bind}: {e}"))?
            .next()
            .ok_or_else(|| format!("invalid bind address: {bind}"))?,
    };
    let port = addr.port();
    let probe_addr = match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
        }
        IpAddr::V6(ip) if ip.is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port)
        }
        _ => addr,
    };
    let browser_url = if addr.ip().is_unspecified() || addr.ip().is_loopback() {
        format!("http://localhost:{port}")
    } else if addr.is_ipv6() {
        format!("http://[{}]:{port}", addr.ip())
    } else {
        format!("http://{}:{port}", addr.ip())
    };
    Ok((probe_addr, browser_url))
}

fn is_nulldrop_relay(probe_addr: SocketAddr) -> bool {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_millis(500))
        .timeout_read(Duration::from_millis(1000))
        .redirects(0)
        .try_proxy_from_env(false)
        .build();
    let url = format!("http://{probe_addr}/v1/pow/challenge");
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

fn open_browser(url: &str) {
    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("cmd").args(["/c", "start", "", url]).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg(url).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}

#[derive(Debug, Default)]
pub struct RelayOverrides {
    pub port: Option<u16>,
    pub max_drop_bytes: Option<u64>,
    pub max_total_bytes: Option<u64>,
    pub max_claim_secs: Option<u64>,
    pub unclaimed_ttl_secs: Option<u64>,
    pub max_batch_chunks: Option<u32>,
    pub license_pubkey: Option<String>,
    pub require_license: bool,
    pub licensed_max_ttl_secs: Option<u64>,
    pub payment_url: Option<String>,
}

fn load_relay_config(
    data_dir: &std::path::Path,
    overrides: &RelayOverrides,
) -> Result<RelayConfig, String> {
    let base_bind = env::var("NULLDROP_BIND")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "127.0.0.1:8080".to_string());
    let bind = if overrides.port.is_some() {
        Some(apply_port_override(&base_bind, overrides.port)?)
    } else {
        None
    };
    let flag_overrides = RelayFlagOverrides {
        bind,
        max_drop_bytes: overrides.max_drop_bytes,
        max_total_bytes: overrides.max_total_bytes,
        max_claim_secs: overrides.max_claim_secs,
        unclaimed_ttl_secs: overrides.unclaimed_ttl_secs,
        max_batch_chunks: overrides.max_batch_chunks,
        license_pubkey: overrides.license_pubkey.clone(),
        require_license: overrides.require_license,
        licensed_max_ttl_secs: overrides.licensed_max_ttl_secs,
        payment_url: overrides.payment_url.clone(),
    };
    load_config_with_file(data_dir, &flag_overrides).map_err(|e| e.to_string())
}

pub fn run_start(
    overrides: RelayOverrides,
    no_browser: bool,
    portable: bool,
    background: bool,
) -> ExitCode {
    let data_dir = resolve_start_data_dir(portable);
    let config = match load_relay_config(&data_dir, &overrides) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("configuration error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let (probe_addr, browser_url) = match probe_addr_and_browser_url(&config.bind) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };

    if background {
        return run_start_background(&config, &overrides, probe_addr, &browser_url, no_browser);
    }

    if TcpStream::connect_timeout(&probe_addr, PORT_CHECK_TIMEOUT).is_ok() {
        if is_nulldrop_relay(probe_addr) {
            println!("NullDrop relay is already running at {browser_url}");
            if !no_browser {
                open_browser(&browser_url);
            }
            return ExitCode::SUCCESS;
        }
        eprintln!(
            "error: port {} is already in use by another application (use --port <N> to choose another port)",
            probe_addr.port()
        );
        return ExitCode::FAILURE;
    }

    init_tracing();
    let web_source = resolve_web_source(&config);

    let rt = match tokio::runtime::Runtime::new() {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error: failed to start async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    rt.block_on(async move {
        let serve_handle = tokio::spawn(serve(config, Some(web_source), shutdown_signal()));

        let mut ready = false;
        for _ in 0..READY_POLL_ATTEMPTS {
            if serve_handle.is_finished() {
                break;
            }
            let check = tokio::task::spawn_blocking(move || is_nulldrop_relay(probe_addr)).await;
            if matches!(check, Ok(true)) {
                ready = true;
                break;
            }
            tokio::time::sleep(READY_POLL_INTERVAL).await;
        }

        if !ready {
            if serve_handle.is_finished() {
                match serve_handle.await {
                    Ok(Err(err)) => eprintln!("error: {err}"),
                    Ok(Ok(())) => eprintln!("error: relay exited before becoming ready"),
                    Err(err) => eprintln!("error: relay task failed: {err}"),
                }
            } else {
                serve_handle.abort();
                eprintln!("error: relay did not become ready at {browser_url}");
            }
            return ExitCode::FAILURE;
        }

        println!("NullDrop is running at {browser_url}");
        let _ = std::io::Write::flush(&mut std::io::stdout());
        if !no_browser {
            open_browser(&browser_url);
        }

        match serve_handle.await {
            Ok(Ok(())) => ExitCode::SUCCESS,
            Ok(Err(err)) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
            Err(err) => {
                eprintln!("error: relay task failed: {err}");
                ExitCode::FAILURE
            }
        }
    })
}

fn run_start_background(
    config: &RelayConfig,
    overrides: &RelayOverrides,
    probe_addr: SocketAddr,
    browser_url: &str,
    no_browser: bool,
) -> ExitCode {
    if let Some(existing) = read_pid_file(&config.data_dir) {
        if !is_pid_alive(existing.pid) {
            remove_pid_file(&config.data_dir);
        }
    }

    if TcpStream::connect_timeout(&probe_addr, PORT_CHECK_TIMEOUT).is_ok() {
        if is_nulldrop_relay(probe_addr) {
            if let Some(existing) = read_pid_file(&config.data_dir) {
                println!(
                    "NullDrop relay is already running at {browser_url} (PID {} from {})",
                    existing.pid,
                    pid_file_path(&config.data_dir).display()
                );
            } else {
                println!("NullDrop relay is already running at {browser_url}");
            }
            if !no_browser {
                open_browser(browser_url);
            }
            return ExitCode::SUCCESS;
        }
        eprintln!(
            "Port {} is in use by another process. Use --port <M> to pick a different port.",
            probe_addr.port()
        );
        return ExitCode::from(2);
    }

    if let Err(err) = fs::create_dir_all(&config.data_dir) {
        eprintln!(
            "error: failed to create data dir {}: {err}",
            config.data_dir.display()
        );
        return ExitCode::FAILURE;
    }

    let log_path = log_file_path(&config.data_dir);
    let mut log_opts = OpenOptions::new();
    log_opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        log_opts
            .mode(0o600)
            .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits());
    }
    let log_out = match log_opts.open(&log_path) {
        Ok(f) => f,
        Err(err) => {
            eprintln!(
                "error: failed to open log file {}: {err}",
                log_path.display()
            );
            return ExitCode::FAILURE;
        }
    };
    let log_err = match log_out.try_clone() {
        Ok(f) => f,
        Err(err) => {
            eprintln!("error: failed to clone log handle: {err}");
            return ExitCode::FAILURE;
        }
    };

    let exe_path = match env::current_exe() {
        Ok(p) => p,
        Err(err) => {
            eprintln!("error: cannot locate current executable: {err}");
            return ExitCode::FAILURE;
        }
    };

    let mut cmd = Command::new(&exe_path);
    cmd.args(["relay", "serve", "--detached"]);
    if let Some(p) = overrides.port {
        cmd.args(["--port", &p.to_string()]);
    }
    if let Some(v) = overrides.max_drop_bytes {
        cmd.args(["--max-drop-bytes", &v.to_string()]);
    }
    if let Some(v) = overrides.max_total_bytes {
        cmd.args(["--max-total-bytes", &v.to_string()]);
    }
    if let Some(v) = overrides.max_claim_secs {
        cmd.args(["--max-claim-secs", &v.to_string()]);
    }
    if let Some(v) = overrides.unclaimed_ttl_secs {
        cmd.args(["--unclaimed-ttl-secs", &v.to_string()]);
    }
    if let Some(v) = overrides.max_batch_chunks {
        cmd.args(["--max-batch-chunks", &v.to_string()]);
    }
    if let Some(ref pk) = overrides.license_pubkey {
        cmd.arg(format!("--license-pubkey={pk}"));
    }
    if overrides.require_license {
        cmd.arg("--require-license");
    }
    if let Some(ref url) = overrides.payment_url {
        cmd.args(["--payment-url", url]);
    }
    if let Some(v) = overrides.licensed_max_ttl_secs {
        cmd.args(["--licensed-max-ttl-secs", &v.to_string()]);
    }
    cmd.env("NULLDROP_DATA_DIR", &config.data_dir);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(log_out))
        .stderr(Stdio::from(log_err));

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW);
    }

    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: failed to spawn background relay: {err}");
            return ExitCode::FAILURE;
        }
    };
    let child_pid = child.id();

    let mut ready = false;
    for _ in 0..READY_POLL_ATTEMPTS {
        if is_nulldrop_relay(probe_addr) {
            ready = true;
            break;
        }
        thread::sleep(READY_POLL_INTERVAL);
    }

    if !ready {
        eprintln!(
            "error: background relay failed to start on {browser_url} within 5s (see {})",
            log_path.display()
        );
        if let Ok(log_text) = fs::read_to_string(&log_path) {
            let tail: Vec<&str> = log_text.lines().rev().take(15).collect();
            for line in tail.into_iter().rev() {
                eprintln!("  {line}");
            }
        }
        return ExitCode::FAILURE;
    }

    let started_at = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
    let pid_info = PidFile {
        pid: child_pid,
        port: probe_addr.port(),
        started_at,
        exe_path: exe_path.to_string_lossy().to_string(),
    };
    if let Err(err) = write_pid_file(&config.data_dir, &pid_info) {
        eprintln!("warning: relay started (PID {child_pid}) but failed to write PID file: {err}");
    }

    println!("NullDrop relay started in background at {browser_url} (PID {child_pid})");
    if !no_browser {
        open_browser(browser_url);
    }
    ExitCode::SUCCESS
}

pub fn run_relay_serve(overrides: RelayOverrides, detached: bool) -> ExitCode {
    #[cfg(unix)]
    if detached {
        let _ = nix::unistd::setsid();
    }
    #[cfg(not(unix))]
    let _ = detached;

    init_tracing();

    let data_dir = env::var("NULLDROP_DATA_DIR")
        .ok()
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("./data"));
    let config = match load_relay_config(&data_dir, &overrides) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("configuration error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let web_source = resolve_web_source(&config);
    let rt = match tokio::runtime::Runtime::new() {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error: failed to start async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    match rt.block_on(serve(config, Some(web_source), shutdown_signal())) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}

pub fn run_relay_admin_stats() -> ExitCode {
    let config = match RelayConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("configuration error: {err}");
            return ExitCode::FAILURE;
        }
    };
    match admin_stats(config) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}

pub fn run_relay_admin_gc() -> ExitCode {
    let config = match RelayConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("configuration error: {err}");
            return ExitCode::FAILURE;
        }
    };
    match admin_gc(config) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}
