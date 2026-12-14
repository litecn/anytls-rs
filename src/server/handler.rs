//! Server connection handlers

use crate::protocol::{Command, Frame};
use crate::server::outbound_proxy::OutboundProxy;
use crate::session::{Session, Stream};
use crate::util::{AnyTlsError, Result, configure_tcp_stream, resolve_host_with_cache};
use bytes::Bytes;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Duration, timeout};

/// Handler trait for processing new streams
pub trait StreamHandler: Send + Sync {
    /// Handle a new stream
    fn handle_stream(
        &self,
        stream: Arc<Stream>,
        session: Arc<crate::session::Session>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + '_>>;
}

/// Default stream handler that proxies TCP connections
pub struct TcpProxyHandler {
    // Optional upstream SOCKS5 proxy for outbound connections
    outbound_proxy: Option<Arc<OutboundProxy>>,
}

impl Default for TcpProxyHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl TcpProxyHandler {
    /// Create a new TCP proxy handler (direct outbound connections)
    pub fn new() -> Self {
        Self {
            outbound_proxy: None,
        }
    }

    /// Create a new TCP proxy handler that relays outbound connections
    /// through an upstream SOCKS5 proxy
    pub fn with_outbound_proxy(proxy: Arc<OutboundProxy>) -> Self {
        Self {
            outbound_proxy: Some(proxy),
        }
    }
}

impl StreamHandler for TcpProxyHandler {
    fn handle_stream(
        &self,
        stream: Arc<Stream>,
        session: Arc<crate::session::Session>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async move {
            let stream_id = stream.id();
            let peer_version = session.peer_version();
            tracing::debug!(
                "[Proxy] Handling stream {} (peer_version={})",
                stream_id,
                peer_version
            );

            // Read SOCKS5 address to determine the destination
            let destination = match read_socks_addr(stream.clone()).await {
                Ok(addr) => addr,
                Err(e) => {
                    tracing::error!("[Proxy] Failed to read SOCKS5 address: {}", e);
                    return Err(e);
                }
            };

            tracing::info!(
                "[Proxy] Destination: {}:{}",
                sanitize_addr(&destination.addr),
                destination.port
            );

            // Check if this is a UDP over TCP request.
            // Exact match on the magic address (same as sing-box): a suffix or
            // substring match would let unrelated domains such as
            // "evil.udp-over-tcp.arpa" reach the UDP handler.
            if destination.addr == crate::client::udp_client::UDP_OVER_TCP_MAGIC_ADDR {
                tracing::debug!("[Proxy] Detected UDP over TCP request");
                // The SYNACK must be sent *before* reading the inner request:
                // the inner request is stream data, and v2 clients do not
                // send data until they have been acked.
                if peer_version >= 2 {
                    tracing::debug!(
                        "[Proxy] Sending SYNACK for UDP stream {} (connection established)",
                        stream_id
                    );
                    let synack_frame = Frame::control(Command::SynAck, stream_id);
                    if let Err(e) = session.write_control_frame(synack_frame).await {
                        tracing::error!("[Proxy] Failed to send SYNACK: {}", e);
                        return Err(e);
                    }
                }
                crate::server::udp_proxy::handle_udp_over_tcp(stream, self.outbound_proxy.clone())
                    .await
            } else {
                // Regular TCP proxy
                proxy_tcp_connection_with_synack_internal(
                    stream,
                    session,
                    stream_id,
                    peer_version,
                    destination,
                    self.outbound_proxy.clone(),
                )
                .await
            }
        })
    }
}
/// Escape control characters in a client-supplied address before it is
/// embedded in log lines (prevents log injection via crafted domains).
fn sanitize_addr(addr: &str) -> String {
    if addr.bytes().all(|b| !b.is_ascii_control() && b != b' ') {
        return addr.to_string();
    }
    addr.chars()
        .map(|c| if c.is_control() || c == ' ' { '.' } else { c })
        .collect()
}

/// SOCKS5 address (similar to Go's M.Socksaddr)
#[derive(Debug, Clone)]
struct SocksAddr {
    addr: String,
    port: u16,
}

/// Read SOCKS5 address format from stream
/// Format: [ATYP (1 byte) | ADDR (variable) | PORT (2 bytes)]
///
/// 新实现：直接使用 StreamReader，无需额外的 Mutex 包装
async fn read_socks_addr(stream: Arc<Stream>) -> Result<SocksAddr> {
    let stream_id = stream.id();
    tracing::debug!(
        "[Proxy] read_socks_addr: Starting to read SOCKS5 address from stream {}",
        stream_id
    );

    // 获取 reader 的引用
    let reader_mutex = stream.reader();

    // Read ATYP byte first
    tracing::trace!(
        "[Proxy] read_socks_addr: Reading ATYP byte from stream {}",
        stream_id
    );
    let mut atyp_buf = [0u8; 1];
    {
        let mut reader = reader_mutex.lock().await;
        reader
            .read_exact(&mut atyp_buf)
            .await
            .map_err(|e| AnyTlsError::Protocol(format!("Failed to read address type: {}", e)))?;
    }
    tracing::trace!(
        "[Proxy] read_socks_addr: Read ATYP={:02x} from stream {}",
        atyp_buf[0],
        stream_id
    );

    let atyp = atyp_buf[0];
    let addr =
        match atyp {
            0x01 => {
                // IPv4: 4 bytes
                tracing::trace!(
                    "[Proxy] read_socks_addr: Reading IPv4 address (stream {})",
                    stream_id
                );
                let mut ip_buf = [0u8; 4];
                {
                    let mut reader = reader_mutex.lock().await;
                    reader.read_exact(&mut ip_buf).await.map_err(|e| {
                        AnyTlsError::Protocol(format!("Failed to read IPv4: {}", e))
                    })?;
                }
                IpAddr::V4(Ipv4Addr::from(ip_buf)).to_string()
            }
            0x03 => {
                // Domain name: [LEN (1 byte) | DOMAIN (LEN bytes)]
                tracing::trace!(
                    "[Proxy] read_socks_addr: Reading domain name (stream {})",
                    stream_id
                );
                let mut len_buf = [0u8; 1];
                {
                    let mut reader = reader_mutex.lock().await;
                    reader.read_exact(&mut len_buf).await.map_err(|e| {
                        AnyTlsError::Protocol(format!("Failed to read domain length: {}", e))
                    })?;
                }

                let domain_len = len_buf[0] as usize;
                tracing::trace!(
                    "[Proxy] read_socks_addr: Domain length={} (stream {})",
                    domain_len,
                    stream_id
                );
                if domain_len == 0 || domain_len > 255 {
                    return Err(AnyTlsError::Protocol("Invalid domain length".to_string()));
                }

                let mut domain_buf = vec![0u8; domain_len];
                {
                    let mut reader = reader_mutex.lock().await;
                    reader.read_exact(&mut domain_buf).await.map_err(|e| {
                        AnyTlsError::Protocol(format!("Failed to read domain: {}", e))
                    })?;
                }

                String::from_utf8(domain_buf)
                    .map_err(|e| AnyTlsError::Protocol(format!("Invalid domain name: {}", e)))?
            }
            0x04 => {
                // IPv6: 16 bytes
                tracing::trace!(
                    "[Proxy] read_socks_addr: Reading IPv6 address (stream {})",
                    stream_id
                );
                let mut ip_buf = [0u8; 16];
                {
                    let mut reader = reader_mutex.lock().await;
                    reader.read_exact(&mut ip_buf).await.map_err(|e| {
                        AnyTlsError::Protocol(format!("Failed to read IPv6: {}", e))
                    })?;
                }
                IpAddr::V6(Ipv6Addr::from(ip_buf)).to_string()
            }
            _ => {
                return Err(AnyTlsError::Protocol(format!(
                    "Unsupported address type: 0x{:02x}",
                    atyp
                )));
            }
        };

    // Read port (2 bytes, big-endian)
    tracing::trace!(
        "[Proxy] read_socks_addr: Reading port (stream {})",
        stream_id
    );
    let mut port_buf = [0u8; 2];
    {
        let mut reader = reader_mutex.lock().await;
        reader
            .read_exact(&mut port_buf)
            .await
            .map_err(|e| AnyTlsError::Protocol(format!("Failed to read port: {}", e)))?;
    }
    let port = u16::from_be_bytes(port_buf);

    tracing::debug!(
        "[Proxy] read_socks_addr: Successfully read address {}:{} from stream {}",
        addr,
        port,
        stream_id
    );
    Ok(SocksAddr { addr, port })
}

/// Proxy TCP connection with SYNACK support (internal version with destination already provided)
async fn proxy_tcp_connection_with_synack_internal(
    stream: Arc<Stream>,
    session: Arc<Session>,
    stream_id: u32,
    peer_version: u8,
    destination: SocksAddr,
    outbound_proxy: Option<Arc<OutboundProxy>>,
) -> Result<()> {
    tracing::debug!(
        "[Proxy] proxy_tcp_connection_with_synack: Starting for stream {} (peer_version={})",
        stream_id,
        peer_version
    );
    tracing::debug!(
        "[Proxy] Connecting to {}:{}",
        destination.addr,
        destination.port
    );

    let target_display = format!("{}:{}", sanitize_addr(&destination.addr), destination.port);
    // When an upstream SOCKS5 proxy is configured, hand the (possibly domain)
    // target to the proxy unresolved; otherwise resolve locally and connect
    // directly.
    let proxy_display = outbound_proxy
        .as_ref()
        .map(|proxy| format!(" (via outbound proxy {proxy})"))
        .unwrap_or_default();
    let connect_fut: std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<TcpStream>> + Send>,
    > = if let Some(proxy) = outbound_proxy.as_ref() {
        let host = destination.addr.clone();
        let port = destination.port;
        Box::pin(async move { proxy.tcp_connect(&host, port).await })
    } else {
        let target_socket = if let Ok(ip) = destination.addr.parse::<IpAddr>() {
            Ok(SocketAddr::new(ip, destination.port))
        } else {
            resolve_host_with_cache(&destination.addr, destination.port).await
        }
        .map_err(|err| {
            tracing::error!(
                "[Proxy] DNS resolution failed for {}: {}",
                target_display,
                err
            );
            err
        })?;
        Box::pin(async move { Ok(TcpStream::connect(target_socket).await?) })
    };

    // Create outbound TCP connection with timeout
    // Default 15s timeout for DNS resolution + TCP handshake
    // This prevents hanging on slow/unreachable targets
    let connect_timeout = Duration::from_secs(15);
    let outbound = match timeout(connect_timeout, connect_fut).await {
        Ok(Ok(conn)) => {
            configure_tcp_stream(&conn, &target_display);
            tracing::info!(
                "[Proxy] Successfully connected to {}{}",
                target_display,
                proxy_display
            );
            conn
        }
        Ok(Err(e)) => {
            tracing::error!("[Proxy] Failed to connect to {}: {}", target_display, e);
            // Send SYNACK with error if protocol version >= 2
            // Note: All streams should receive SYNACK in protocol v2+, including stream_id=1
            if peer_version >= 2 {
                // Generic detail to the client; specifics stay in the log.
                let synack_frame = Frame::with_data(
                    Command::SynAck,
                    stream_id,
                    Bytes::from_static(b"open failed: connection failed"),
                );
                if let Err(send_err) = session.write_control_frame(synack_frame).await {
                    tracing::error!("[Proxy] Failed to send SYNACK with error: {}", send_err);
                }
            }
            return Err(AnyTlsError::Protocol(format!(
                "Failed to connect to {}: {}",
                target_display, e
            )));
        }
        Err(_) => {
            tracing::error!(
                "[Proxy] Connection timeout ({}s) to {}",
                connect_timeout.as_secs(),
                target_display
            );
            // Send SYNACK with timeout error
            if peer_version >= 2 {
                let synack_frame = Frame::with_data(
                    Command::SynAck,
                    stream_id,
                    Bytes::from_static(b"open failed: connection timeout"),
                );
                if let Err(send_err) = session.write_control_frame(synack_frame).await {
                    tracing::error!("[Proxy] Failed to send SYNACK with error: {}", send_err);
                }
            }
            return Err(AnyTlsError::Protocol(format!(
                "Connection timeout ({}s) to {}",
                connect_timeout.as_secs(),
                target_display
            )));
        }
    };

    // Send SYNACK after successful connection (protocol v >= 2)
    // Note: All streams should receive SYNACK in protocol v2+, including stream_id=1
    // Similar to Go's ReportHandshakeSuccess - called after TCP connection is established
    if peer_version >= 2 {
        tracing::debug!(
            "[Proxy] Sending SYNACK for stream {} (connection established)",
            stream_id
        );
        let synack_frame = Frame::control(Command::SynAck, stream_id);
        if let Err(e) = session.write_control_frame(synack_frame).await {
            tracing::error!("[Proxy] Failed to send SYNACK: {}", e);
            return Err(e);
        }
        tracing::debug!("[Proxy] SYNACK sent for stream {}", stream_id);
    }

    // Now forward data bidirectionally
    tracing::debug!(
        "[Proxy] proxy_tcp_connection_with_synack: Calling proxy_tcp_connection_data_forwarding for stream {}",
        stream_id
    );
    proxy_tcp_connection_data_forwarding(stream, outbound, destination).await
}

/// Forward data between stream and outbound connection
///
/// 新实现：完全移除 Mutex 包装，直接使用 Stream
/// Stream 内部的 reader 和 writer 已经分离，无锁竞争
async fn proxy_tcp_connection_data_forwarding(
    stream: Arc<Stream>,
    outbound: TcpStream,
    destination: SocksAddr,
) -> Result<()> {
    let stream_id = stream.id();
    tracing::debug!(
        "[Proxy] Starting data forwarding for stream {} to {}:{}",
        stream_id,
        destination.addr,
        destination.port
    );

    // 分离 outbound 的读写
    let (mut outbound_read, mut outbound_write) = tokio::io::split(outbound);

    // ===== 关键改变：不再需要 Arc<Mutex<>> 包装！=====
    // 直接克隆 Arc<Stream> 用于两个任务
    let stream_for_read = Arc::clone(&stream);
    let stream_for_write = Arc::clone(&stream);
    let bytes_to_outbound = Arc::new(AtomicU64::new(0));
    let bytes_to_client = Arc::new(AtomicU64::new(0));

    // Task 1: Stream -> Outbound（从 stream 读取，写入 outbound）
    tracing::debug!(
        "[Proxy] Spawning Task1 (stream->outbound) for stream {}",
        stream_id
    );
    let bytes_to_outbound_clone = Arc::clone(&bytes_to_outbound);
    let stream_for_fin1 = Arc::clone(&stream);
    let task1 = tokio::spawn(async move {
        tracing::debug!("[Proxy-Task1] Task started for stream {}", stream_id);

        // 获取 reader 的引用（无需锁整个 stream）
        let reader_mutex = stream_for_read.reader();
        let mut buf = vec![0u8; 8192];
        let mut iteration = 0u64;

        loop {
            iteration += 1;

            // 获取 reader 的锁并读取
            // 注意：锁只在读取时持有，不影响 Task2 的写入
            let n = {
                let mut reader = reader_mutex.lock().await;
                match reader.read(&mut buf).await {
                    Ok(0) => {
                        tracing::debug!(
                            "[Proxy-Task1] Stream EOF (stream_id={}, iteration={})",
                            stream_id,
                            iteration
                        );
                        break;
                    }
                    Ok(n) => {
                        tracing::debug!(
                            "[Proxy-Task1] Read {} bytes from stream {} (iteration={})",
                            n,
                            stream_id,
                            iteration
                        );
                        n
                    }
                    Err(e) => {
                        tracing::error!(
                            "[Proxy-Task1] Stream read error (stream_id={}, iteration={}): {}",
                            stream_id,
                            iteration,
                            e
                        );
                        break;
                    }
                }
            }; // reader 锁在这里释放

            // 写入 outbound（无锁）
            if let Err(e) = outbound_write.write_all(&buf[..n]).await {
                tracing::error!("[Proxy-Task1] Outbound write error: {}", e);
                break;
            }
            bytes_to_outbound_clone.fetch_add(n as u64, Ordering::Relaxed);

            tracing::trace!(
                "[Proxy-Task1] Forwarded {} bytes to outbound (iteration={})",
                n,
                iteration
            );
        }

        tracing::debug!(
            "[Proxy-Task1] Task completed for stream {} after {} iterations",
            stream_id,
            iteration
        );
        // Client->origin direction ended: half-close the outbound leg so the
        // origin sees FIN (matters for protocols like SMTP/FTP), and tell the
        // peer (wire FIN) that no more data flows in this direction.
        let _ = outbound_write.shutdown().await;
        let _ = stream_for_fin1.send_fin().await;
    });

    // Task 2: Outbound -> Stream（从 outbound 读取，写入 stream）
    tracing::debug!(
        "[Proxy] Spawning Task2 (outbound->stream) for stream {}",
        stream_id
    );
    let bytes_to_client_clone = Arc::clone(&bytes_to_client);
    let stream_for_fin2 = Arc::clone(&stream);
    let task2 = tokio::spawn(async move {
        tracing::debug!("[Proxy-Task2] Task started for stream {}", stream_id);
        let mut buf = vec![0u8; 8192];
        let mut iteration = 0u64;

        loop {
            iteration += 1;

            // 从 outbound 读取（无锁）
            let n = match outbound_read.read(&mut buf).await {
                Ok(0) => {
                    tracing::debug!(
                        "[Proxy-Task2] Outbound EOF (stream_id={}, iteration={})",
                        stream_id,
                        iteration
                    );
                    break;
                }
                Ok(n) => {
                    tracing::debug!(
                        "[Proxy-Task2] Read {} bytes from outbound (iteration={})",
                        n,
                        iteration
                    );
                    n
                }
                Err(e) => {
                    tracing::error!("[Proxy-Task2] Outbound read error: {}", e);
                    break;
                }
            };

            // 写入 stream（send_data 无锁；队列满时在此挂起形成背压）
            use bytes::Bytes;
            if let Err(e) = stream_for_write
                .send_data(Bytes::copy_from_slice(&buf[..n]))
                .await
            {
                tracing::error!(
                    "[Proxy-Task2] Stream write error (stream_id={}, iteration={}): {:?}",
                    stream_id,
                    iteration,
                    e
                );
                break;
            }
            bytes_to_client_clone.fetch_add(n as u64, Ordering::Relaxed);

            tracing::trace!(
                "[Proxy-Task2] Wrote {} bytes to stream {} (iteration={})",
                n,
                stream_id,
                iteration
            );
        }

        tracing::debug!(
            "[Proxy-Task2] Task completed for stream {} after {} iterations",
            stream_id,
            iteration
        );
        // Origin->client direction ended: tell the peer (wire FIN). The
        // outbound socket is dropped when this task's half goes away.
        let _ = stream_for_fin2.send_fin().await;
    });

    // 等待两个任务完成（一方结束后给对端 FIN 一个排空宽限期，防止旧版
    // 客户端从不发 FIN 导致本任务永久挂起、出站连接泄漏）
    tracing::debug!(
        "[Proxy] Waiting for tasks to complete for stream {}",
        stream_id
    );
    crate::util::join_relay_with_grace(task1, task2, Duration::from_secs(30)).await;
    let outbound_bytes = bytes_to_outbound.load(Ordering::Relaxed);
    let client_bytes = bytes_to_client.load(Ordering::Relaxed);

    tracing::debug!(
        stream_id = stream_id,
        bytes_outbound = outbound_bytes,
        bytes_client = client_bytes,
        "[Proxy] Connection closed for stream {} to {}:{}",
        stream_id,
        destination.addr,
        destination.port
    );

    Ok(())
}
