//! In-process relay launcher (`nulldrop`, `nulldrop start`, `nulldrop relay`).

use std::env;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::sync::Arc;
use std::time::Duration;

use include_dir::{include_dir, Dir};
use nulldrop_relay::{
    admin_gc, admin_stats, init_tracing, serve, shutdown_signal, EmbeddedSource, FsSource,
    RelayConfig, WebSource,
};
use serde_json::Value;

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
}

fn apply_overrides(config: &mut RelayConfig, overrides: &RelayOverrides) -> Result<(), String> {
    config.bind = apply_port_override(&config.bind, overrides.port)?;
    if let Some(v) = overrides.max_drop_bytes {
        config.max_drop_bytes = v;
    }
    if let Some(v) = overrides.max_total_bytes {
        config.max_total_bytes = v;
    }
    if let Some(v) = overrides.max_claim_secs {
        config.max_claim_secs = v;
    }
    config.validate().map_err(|e| e.to_string())
}

pub fn run_start(overrides: RelayOverrides, no_browser: bool, portable: bool) -> ExitCode {
    let mut config = match RelayConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("configuration error: {err}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(err) = apply_overrides(&mut config, &overrides) {
        eprintln!("error: {err}");
        return ExitCode::FAILURE;
    }
    config.data_dir = resolve_start_data_dir(portable);

    let (probe_addr, browser_url) = match probe_addr_and_browser_url(&config.bind) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };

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

pub fn run_relay_serve(overrides: RelayOverrides) -> ExitCode {
    init_tracing();

    let mut config = match RelayConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("configuration error: {err}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(err) = apply_overrides(&mut config, &overrides) {
        eprintln!("error: {err}");
        return ExitCode::FAILURE;
    }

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
