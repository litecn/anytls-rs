//! AnyTLS Client binary

use anyhow::{Context, Result, anyhow};
use anytls_rs::client::{
    Client, SessionPoolConfig, start_http_proxy_server, start_mixed_server, start_socks5_server,
};
use anytls_rs::padding::PaddingFactory;
use anytls_rs::util::create_client_config;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tracing::{error, info};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const APP_NAME: &str = "anytls-client";

#[tokio::main]
async fn main() -> Result<()> {
    // Parse command line arguments first to get log level
    let mut args = std::env::args().skip(1);
    let mut listen_addr = "127.0.0.1:1080".to_string();
    let mut http_listen_addr: Option<String> = None;
    let mut mixed_listen_addr: Option<String> = None;
    let mut server_addr = "127.0.0.1:8443".to_string();
    let mut sni = None;
    let mut password = None;
    let mut idle_check_interval: Option<u64> = None;
    let mut idle_timeout: Option<u64> = None;
    let mut min_idle_sessions: Option<usize> = None;
    let mut log_level = "info".to_string();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-l" | "--listen" => {
                listen_addr = args.next().context("Expected listen address after -l")?;
            }
            "-s" | "--server" => {
                server_addr = args.next().context("Expected server address after -s")?;
            }
            "--sni" => {
                sni = Some(args.next().context("Expected SNI after --sni")?);
            }
            "-p" | "--password" => {
                password = Some(args.next().context("Expected password after -p")?);
            }
            "-H" | "--http-listen" => {
                http_listen_addr = Some(
                    args.next()
                        .context("Expected listen address after --http-listen")?,
                );
            }
            "-m" | "--mixed" => {
                mixed_listen_addr = Some(
                    args.next()
                        .context("Expected listen address after --mixed")?,
                );
            }
            "-I" | "--idle-session-check-interval" => {
                let value = args
                    .next()
                    .context("Expected seconds after --idle-session-check-interval")?;
                idle_check_interval = Some(parse_u64(&value, "--idle-session-check-interval")?);
            }
            "-T" | "--idle-session-timeout" => {
                let value = args
                    .next()
                    .context("Expected seconds after --idle-session-timeout")?;
                idle_timeout = Some(parse_u64(&value, "--idle-session-timeout")?);
            }
            "-M" | "--min-idle-session" => {
                let value = args
                    .next()
                    .context("Expected value after --min-idle-session")?;
                min_idle_sessions = Some(parse_positive_usize(&value, "--min-idle-session")?);
            }
            "-L" | "--log-level" => {
                log_level = args
                    .next()
                    .context("Expected log level after --log-level")?;
            }
            "-V" | "--version" => {
                println!("{APP_NAME} {VERSION}");
                return Ok(());
            }
            "-h" | "--help" => {
                println!("Usage: anytls-client [OPTIONS]");
                println!("Options:");
                println!(
                    "  -l, --listen ADDRESS      SOCKS5 listen address (default: 127.0.0.1:1080)"
                );
                println!("  -s, --server ADDRESS     Server address (default: 127.0.0.1:8443)");
                println!("  --sni SNI                 TLS SNI (optional)");
                println!("  -H, --http-listen ADDRESS  HTTP proxy listen address (optional)");
                println!(
                    "                              (if ADDRESS equals -l, SOCKS5+HTTP share one mixed listener)"
                );
                println!("  -m, --mixed ADDRESS     Enable mixed SOCKS5+HTTP listener on ADDRESS");
                println!(
                    "                              (overrides -l; cannot be combined with -H)"
                );
                println!(
                    "  -I, --idle-session-check-interval SECS  Idle session check interval (default: 30)"
                );
                println!(
                    "  -T, --idle-session-timeout SECS         Idle session timeout (default: 60)"
                );
                println!(
                    "  -M, --min-idle-session COUNT            Minimum idle sessions retained (default: 1)"
                );
                println!(
                    "  -L, --log-level LEVEL     Log level: error|warn|info|debug|trace (default: info)"
                );
                println!("  -V, --version             Show version information");
                println!("  -p, --password PASSWORD  Server password (required)");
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

    let password = password.context("Password is required (use -p or --password)")?;

    // -m explicitly enables the mixed SOCKS5+HTTP listener on the given
    // address, overriding -l. When -m is absent the original behaviour is
    // kept: mixed mode is implied when -H is given the same address as -l,
    // while a different -H address keeps the two listeners separate.
    if mixed_listen_addr.is_some() && http_listen_addr.is_some() {
        return Err(anyhow!(
            "-m/--mixed cannot be combined with -H/--http-listen"
        ));
    }
    let mixed_listen_addr = mixed_listen_addr.or_else(|| {
        http_listen_addr
            .as_deref()
            .filter(|http_addr| same_listen_addr(http_addr, &listen_addr))
            .map(|_| listen_addr.clone())
    });
    if mixed_listen_addr.is_some() {
        // Consume http_listen_addr so the separate-listener branch below is not
        // taken; the mixed listener already serves HTTP on its own address.
        http_listen_addr = None;
    }

    // Determine effective SNI / server name
    let effective_sni = match sni.as_deref() {
        Some(value) if !value.trim().is_empty() => value.trim().to_string(),
        _ => derive_sni_from_server_addr(&server_addr),
    };
    let server_name = build_server_name(&effective_sni)
        .with_context(|| format!("Invalid SNI or server hostname '{}'", effective_sni))?;

    // Create TLS config
    let client_config = create_client_config().context("Failed to create TLS client config")?;

    // Create TLS connector
    let tls_connector = TlsConnector::from(client_config);

    // Create padding factory & session pool config
    // The client starts with the default scheme; if it mismatches the server,
    // the server pushes its scheme via UpdatePaddingScheme after handshake.
    let padding = PaddingFactory::default();
    let mut pool_config = SessionPoolConfig::default();
    if let Some(secs) = idle_check_interval {
        pool_config.check_interval = Duration::from_secs(secs);
    }
    if let Some(secs) = idle_timeout {
        pool_config.idle_timeout = Duration::from_secs(secs);
    }
    if let Some(count) = min_idle_sessions {
        pool_config.min_idle_sessions = count;
    }
    // The session heartbeat runs at check_interval and expires sessions at
    // idle_timeout; a timeout not larger than the check interval makes the
    // heartbeat fire too late (or never) to keep sessions alive.
    if pool_config.idle_timeout <= pool_config.check_interval {
        anyhow::bail!(
            "--idle-session-timeout ({}s) must be greater than --idle-session-check-interval ({}s)",
            pool_config.idle_timeout.as_secs(),
            pool_config.check_interval.as_secs()
        );
    }

    info!("{APP_NAME} v{VERSION}");
    info!("TLS SNI host: {}", effective_sni);
    if let Some(mixed_addr) = mixed_listen_addr.as_deref() {
        info!("MIXED (SOCKS5+HTTP) {} => {}", mixed_addr, server_addr);
    } else if let Some(http_addr) = http_listen_addr.as_ref() {
        info!(
            "SOCKS5 {} + HTTP {} => {}",
            listen_addr, http_addr, server_addr
        );
    } else {
        info!("SOCKS5 {} => {}", listen_addr, server_addr);
    }

    // Create client
    let client = Arc::new(Client::with_pool_config(
        &password,
        server_addr,
        server_name,
        Arc::new(tls_connector),
        padding,
        pool_config,
    ));

    info!("Client ready");

    // Start proxy servers
    if let Some(mixed_addr) = mixed_listen_addr {
        start_mixed_server(&mixed_addr, client)
            .await
            .context("MIXED server error")?;
    } else if let Some(http_addr) = http_listen_addr {
        let socks_addr = listen_addr.clone();
        let socks_client = Arc::clone(&client);
        let http_client = Arc::clone(&client);

        let socks_task = tokio::spawn(async move {
            start_socks5_server(&socks_addr, socks_client)
                .await
                .context("SOCKS5 server error")
        });
        let http_task = tokio::spawn(async move {
            start_http_proxy_server(&http_addr, http_client)
                .await
                .context("HTTP proxy server error")
        });

        tokio::select! {
            res = socks_task => res.context("SOCKS5 task join error")??,
            res = http_task => res.context("HTTP task join error")??,
        }
    } else {
        start_socks5_server(&listen_addr, client)
            .await
            .context("SOCKS5 server error")?;
    }

    Ok(())
}

/// Compare two `host:port` listen addresses for equality. Parses as
/// `SocketAddr` when possible (so `0.0.0.0:1080` and an equivalent numeric
/// form match); otherwise falls back to a case-insensitive string compare
/// that tolerates differing `localhost` spellings only when identical.
fn same_listen_addr(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    match (
        a.parse::<std::net::SocketAddr>(),
        b.parse::<std::net::SocketAddr>(),
    ) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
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

fn derive_sni_from_server_addr(addr: &str) -> String {
    let trimmed = addr.trim();
    if trimmed.starts_with('[')
        && let Some(end) = trimmed.find(']')
    {
        return trimmed[1..end].to_string();
    }

    if let Some(idx) = trimmed.rfind(':') {
        let host_part = &trimmed[..idx];
        if host_part.contains(':') && !trimmed.contains(']') {
            // Likely an IPv6 literal without brackets; return as-is
            return trimmed.trim_matches('[').trim_matches(']').to_string();
        }
        return host_part
            .trim()
            .trim_matches('[')
            .trim_matches(']')
            .to_string();
    }

    trimmed.trim_matches('[').trim_matches(']').to_string()
}

fn build_server_name(value: &str) -> Result<ServerName<'static>> {
    let normalized = value.trim().trim_matches('[').trim_matches(']');
    if normalized.is_empty() {
        return Err(anyhow!("Server name cannot be empty"));
    }

    if let Ok(ip) = normalized.parse::<IpAddr>() {
        Ok(ServerName::IpAddress(ip.into()))
    } else {
        ServerName::try_from(normalized.to_string())
            .map_err(|_| anyhow!("Invalid DNS name for SNI: {}", normalized))
    }
}
