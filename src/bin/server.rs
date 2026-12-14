//! AnyTLS Server binary

use anyhow::{Context, Result};
use anytls_rs::padding::PaddingFactory;
use anytls_rs::server::{ForwardTarget, OutboundProxy, Server};
use anytls_rs::util::{
    CertReloader, CertReloaderConfig, StringMap, create_server_config, set_custom_dns_servers,
};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};
use tokio_rustls::TlsAcceptor;
use tracing::{error, info, warn};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const APP_NAME: &str = "anytls-server";

#[tokio::main]
async fn main() -> Result<()> {
    // Parse command line arguments first to get log level
    let mut args = std::env::args().skip(1);
    let mut listen_addr = "0.0.0.0:8443".to_string();
    let mut password = None;
    let mut padding_scheme_file = None;
    let mut cert_path = None;
    let mut key_path = None;
    let mut idle_session_check_interval: Option<u64> = None;
    let mut idle_session_timeout: Option<u64> = None;
    let mut min_idle_session: Option<usize> = None;
    let mut log_level = "info".to_string();
    let mut watch_cert = false;
    let mut show_cert_info = false;
    let mut expiry_warning_days: u64 = 30;
    let mut dns_servers: Vec<String> = Vec::new();
    let mut forward_target: Option<String> = None;
    let mut outbound_proxy: Option<String> = None;
    let mut handshake_timeout: Option<u64> = None;
    let mut max_connections: Option<usize> = None;
    let mut max_streams_per_session: Option<usize> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-l" | "--listen" => {
                listen_addr = args.next().context("Expected listen address after -l")?;
            }
            "-p" | "--password" => {
                password = Some(args.next().context("Expected password after -p")?);
            }
            "--padding-scheme" => {
                padding_scheme_file = Some(
                    args.next()
                        .context("Expected padding scheme file after --padding-scheme")?,
                );
            }
            "--cert" => {
                cert_path = Some(
                    args.next()
                        .context("Expected certificate path after --cert")?,
                );
            }
            "--key" => {
                key_path = Some(
                    args.next()
                        .context("Expected private key path after --key")?,
                );
            }
            "-I" | "--idle-session-check-interval" => {
                let value = args
                    .next()
                    .context("Expected seconds after --idle-session-check-interval")?;
                idle_session_check_interval =
                    Some(parse_u64(&value, "--idle-session-check-interval")?);
            }
            "-T" | "--idle-session-timeout" => {
                let value = args
                    .next()
                    .context("Expected seconds after --idle-session-timeout")?;
                idle_session_timeout = Some(parse_u64(&value, "--idle-session-timeout")?);
            }
            "-M" | "--min-idle-session" => {
                let value = args
                    .next()
                    .context("Expected value after --min-idle-session")?;
                min_idle_session = Some(parse_positive_usize(&value, "--min-idle-session")?);
            }
            "-L" | "--log-level" => {
                log_level = args
                    .next()
                    .context("Expected log level after --log-level")?;
            }
            "--watch-cert" => {
                watch_cert = true;
            }
            "--show-cert-info" => {
                show_cert_info = true;
            }
            "--expiry-warning-days" => {
                let value = args
                    .next()
                    .context("Expected days after --expiry-warning-days")?;
                expiry_warning_days = parse_u64(&value, "--expiry-warning-days")?;
            }
            "--dns" => {
                let value = args.next().context("Expected DNS server after --dns")?;
                dns_servers.extend(parse_dns_entries(&value));
            }
            "--forward" => {
                forward_target = Some(
                    args.next()
                        .context("Expected forward URL after --forward")?,
                );
            }
            "--outbound-proxy" => {
                outbound_proxy = Some(
                    args.next()
                        .context("Expected proxy URL after --outbound-proxy")?,
                );
            }
            "--handshake-timeout" => {
                let value = args
                    .next()
                    .context("Expected seconds after --handshake-timeout")?;
                // 0 disables the timeout entirely.
                handshake_timeout = Some(parse_usize(&value, "--handshake-timeout")? as u64);
            }
            "--max-connections" => {
                let value = args
                    .next()
                    .context("Expected count after --max-connections")?;
                // 0 means unlimited (same as the default).
                max_connections = Some(parse_usize(&value, "--max-connections")?);
            }
            "--max-streams-per-session" => {
                let value = args
                    .next()
                    .context("Expected count after --max-streams-per-session")?;
                // 0 disables the limit.
                max_streams_per_session = Some(parse_usize(&value, "--max-streams-per-session")?);
            }
            "-V" | "--version" => {
                println!("{APP_NAME} {VERSION}");
                return Ok(());
            }
            "-h" | "--help" => {
                println!("Usage: anytls-server [OPTIONS]");
                println!();
                println!("Options:");
                println!("  -l, --listen ADDRESS      Listen address (default: 0.0.0.0:8443)");
                println!("  -p, --password PASSWORD    Server password (or ANYTLS_PASSWORD env)");
                println!("      --cert FILE            Path to PEM encoded TLS certificate");
                println!("      --key  FILE            Path to PEM encoded TLS private key");
                println!("      --padding-scheme FILE  Path to padding scheme file");
                println!(
                    "  -I, --idle-session-check-interval SECS  Hint for clients (default: 30)"
                );
                println!(
                    "  -T, --idle-session-timeout SECS         Hint for clients (default: 60)"
                );
                println!("  -M, --min-idle-session COUNT            Hint for clients (default: 1)");
                println!(
                    "  -L, --log-level LEVEL     Log level: error|warn|info|debug|trace (default: info)"
                );
                println!();
                println!("Certificate Options:");
                println!(
                    "      --watch-cert          Watch certificate files for changes and auto-reload"
                );
                println!("      --show-cert-info      Display certificate information at startup");
                println!(
                    "      --expiry-warning-days DAYS  Certificate expiry warning threshold (default: 30)"
                );
                println!(
                    "      --dns SERVER           Custom DNS resolver (repeatable, comma-separated)"
                );
                println!();
                println!("Forwarding Options:");
                println!(
                    "      --forward URL          Relay unauthenticated connections to this http(s):// URL"
                );
                println!(
                    "      --outbound-proxy URL   Route outbound traffic through this socks5://[user:pass@]host:port proxy"
                );
                println!();
                println!("Hardening Options (lenient defaults):");
                println!(
                    "      --handshake-timeout SECS      Timeout for TLS handshake + auth (default: 30, 0 = disabled)"
                );
                println!(
                    "      --max-connections COUNT       Max concurrent connections (default: unlimited)"
                );
                println!(
                    "      --max-streams-per-session N   Max concurrent streams per session (default: 1024, 0 = unlimited)"
                );
                #[cfg(unix)]
                {
                    println!();
                    println!("Signal Handling:");
                    println!("      SIGHUP                Manually reload TLS certificates");
                }
                println!();
                println!("Other:");
                println!("  -V, --version             Show version information");
                println!("  -h, --help                Show this help message");
                return Ok(());
            }
            _ => {
                error!("Unknown argument: {}", arg);
                return Err(anyhow::anyhow!("Unknown argument: {}", arg));
            }
        }
    }

    // Initialize tracing with configured log level
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(&log_level)),
        )
        .init();

    // CLI flag wins; otherwise fall back to the environment so systemd
    // units / containers can avoid putting the secret on the command line.
    let password = password
        .or_else(|| {
            std::env::var("ANYTLS_PASSWORD")
                .ok()
                .filter(|p| !p.is_empty())
        })
        .context("Password is required (use -p, --password, or ANYTLS_PASSWORD)")?;

    // Load padding scheme if provided
    let padding = if let Some(file_path) = padding_scheme_file {
        let scheme_bytes = std::fs::read(&file_path)
            .with_context(|| format!("Failed to read padding scheme file: {}", file_path))?;
        // The scheme is pushed to clients in an UpdatePaddingScheme control
        // frame, whose payload must fit the control-plane cap.
        anyhow::ensure!(
            scheme_bytes.len() <= anytls_rs::protocol::MAX_CONTROL_PAYLOAD_SIZE,
            "padding scheme file is {} bytes, exceeds the {} byte control payload limit",
            scheme_bytes.len(),
            anytls_rs::protocol::MAX_CONTROL_PAYLOAD_SIZE
        );
        let factory = PaddingFactory::new(&scheme_bytes)
            .map_err(|e| anyhow::anyhow!("Failed to parse padding scheme: {}", e))?;
        info!("[Server] Loaded padding scheme from: {}", file_path);
        Arc::new(factory)
    } else {
        PaddingFactory::default()
    };

    if !dns_servers.is_empty() {
        set_custom_dns_servers(&dns_servers)
            .await
            .map_err(|err| anyhow::anyhow!("Failed to configure DNS resolver: {}", err))?;
        info!("Custom DNS servers: {}", dns_servers.join(", "));
    }

    info!("{APP_NAME} v{VERSION}");

    // Create TLS acceptor with optional certificate reloading
    let (tls_acceptor_ref, cert_reloader) = match (cert_path.as_deref(), key_path.as_deref()) {
        (Some(cert), Some(key)) => {
            info!("[Server] Loading TLS certificate from {}", cert);

            // Create certificate reloader
            let config = CertReloaderConfig {
                cert_path: PathBuf::from(cert),
                key_path: PathBuf::from(key),
                watch_enabled: watch_cert,
                debounce_ms: 500,
                check_expiry: true,
                expiry_warning_days,
            };

            let reloader = CertReloader::new(config)
                .with_context(|| format!("Failed to load certificate/key: {cert}, {key}"))?;

            // Show certificate info if requested
            if show_cert_info {
                reloader.show_cert_info();
            }

            let acceptor_ref = reloader.get_acceptor_ref();
            (acceptor_ref, Some(Arc::new(reloader)))
        }
        (None, None) => {
            info!("[Server] No certificate provided, generating self-signed certificate");
            let tls_config =
                create_server_config().context("Failed to create TLS server config")?;
            let tls_acceptor = Arc::new(TlsAcceptor::from(tls_config));
            (Arc::new(std::sync::RwLock::new(tls_acceptor)), None)
        }
        _ => {
            anyhow::bail!("Both --cert and --key must be provided together");
        }
    };

    info!("Listening on {}", listen_addr);

    let mut server_settings_map = StringMap::new();
    if let Some(interval) = idle_session_check_interval {
        server_settings_map.insert("idle_session_check_interval", interval.to_string());
    }
    if let Some(timeout) = idle_session_timeout {
        server_settings_map.insert("idle_session_timeout", timeout.to_string());
    }
    if let Some(min_idle) = min_idle_session {
        server_settings_map.insert("min_idle_session", min_idle.to_string());
    }
    let server_settings = if server_settings_map.is_empty() {
        None
    } else {
        Some(server_settings_map)
    };

    // Create and start server
    let mut server =
        Server::new_with_reloadable_tls(&password, tls_acceptor_ref, padding, server_settings);

    if let Some(url) = forward_target.as_deref() {
        let target =
            ForwardTarget::parse(url).map_err(|e| anyhow::anyhow!("Invalid --forward URL: {e}"))?;
        info!(
            "[Server] Unauthenticated connections will be forwarded to {}://{}:{}",
            if target.https { "https" } else { "http" },
            target.host,
            target.port
        );
        server = server.with_forward_target(target);
    }

    if let Some(url) = outbound_proxy.as_deref() {
        let proxy = OutboundProxy::parse(url)
            .map_err(|e| anyhow::anyhow!("Invalid --outbound-proxy URL: {e}"))?;
        info!("[Server] Outbound traffic will be routed via SOCKS5 proxy {proxy}");
        server = server.with_outbound_proxy(proxy);
    }

    // Entry-phase hardening (all lenient by default; see help text)
    if let Some(secs) = handshake_timeout {
        server = server.with_handshake_timeout((secs > 0).then(|| Duration::from_secs(secs)));
        if secs == 0 {
            info!("[Server] Handshake timeout disabled");
        } else {
            info!("[Server] Handshake/auth timeout: {secs}s");
        }
    }
    if let Some(max) = max_connections {
        server = server.with_max_connections((max > 0).then_some(max));
        if max == 0 {
            info!("[Server] Connection limit disabled");
        } else {
            info!("[Server] Max concurrent connections: {max}");
        }
    }
    if let Some(max) = max_streams_per_session {
        server = server.with_max_streams_per_session(max);
        if max == 0 {
            info!("[Server] Per-session stream limit disabled");
        } else {
            info!("[Server] Max concurrent streams per session: {max}");
        }
    }

    // Start certificate file watching if enabled
    if let Some(ref reloader) = cert_reloader
        && watch_cert
    {
        let reloader_clone = reloader.clone();
        if let Err(e) = reloader_clone.start_watching() {
            warn!("[Server] Failed to start certificate file watching: {}", e);
        } else {
            info!("[Server] Certificate file watching enabled");
        }

        // Start expiry checker (check every hour)
        reloader
            .clone()
            .start_expiry_checker(Duration::from_secs(3600));
    }

    // Setup SIGHUP signal handler for manual reload (Unix only)
    #[cfg(unix)]
    if let Some(reloader) = cert_reloader.clone() {
        tokio::spawn(async move {
            let mut sighup = match signal(SignalKind::hangup()) {
                Ok(s) => s,
                Err(e) => {
                    warn!("[Server] Failed to setup SIGHUP handler: {}", e);
                    return;
                }
            };

            info!("[Server] SIGHUP handler ready (send SIGHUP to reload certificates)");

            // recv() returns None if the signal registration fails; exit the
            // task instead of spinning forever.
            while sighup.recv().await.is_some() {
                info!("[Server] SIGHUP received, reloading certificates...");

                match reloader.reload() {
                    Ok(_) => {
                        info!("[Server] Certificate reload successful");
                        if let Some(info) = reloader.get_cert_info() {
                            info!("[Server] New certificate: {}", info.summary());
                        }
                    }
                    Err(e) => {
                        error!("[Server] Certificate reload failed: {}", e);
                    }
                }
            }
        });
    }

    #[cfg(not(unix))]
    if cert_reloader.is_some() {
        info!(
            "[Server] Note: SIGHUP signal reload not available on Windows. Use --watch-cert for automatic reload."
        );
    }

    // Start listening
    server
        .listen(&listen_addr)
        .await
        .context("Failed to start server")?;

    Ok(())
}

fn parse_u64(value: &str, flag: &str) -> Result<u64> {
    let parsed = value
        .parse::<u64>()
        .map_err(|e| anyhow::anyhow!("{} expects a positive integer: {}", flag, e))?;
    if parsed == 0 {
        anyhow::bail!("{} expects a value greater than 0", flag);
    }
    Ok(parsed)
}

fn parse_usize(value: &str, flag: &str) -> Result<usize> {
    value
        .parse::<usize>()
        .map_err(|e| anyhow::anyhow!("{} expects a non-negative integer: {}", flag, e))
}

fn parse_positive_usize(value: &str, flag: &str) -> Result<usize> {
    let parsed = parse_usize(value, flag)?;
    if parsed == 0 {
        anyhow::bail!("{} expects a value greater than 0", flag);
    }
    Ok(parsed)
}

fn parse_dns_entries(value: &str) -> Vec<String> {
    value
        .split([',', ';'])
        .map(|entry| entry.trim())
        .filter(|entry| !entry.is_empty())
        .map(|entry| entry.to_string())
        .collect()
}
