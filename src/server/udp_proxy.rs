//! UDP over TCP proxy implementation
//!
//! Implements sing-box udp-over-tcp v2 protocol, in both of its modes:
//!
//! * **Connect mode** (`isConnect=1`): the initial request carries the
//!   target address; all subsequent packets are bare `Length + Payload`
//!   frames. This is what sing-box / NekoBox use.
//! * **Datagram mode** (`isConnect=0`): the initial request carries an
//!   (unspecified) placeholder address; every packet is
//!   `Address + Length + Payload` and replies are tagged with the source
//!   address. This is what the ssrlive reference client uses.
//!
//! # Protocol Format
//!
//! ## Request (sent once at stream start):
//! ```text
//! | isConnect | ATYP | Address | Port |
//! | u8        | u8   | variable| u16be|
//! ```
//!
//! ## Data packets (Connect mode, isConnect=1):
//! ```text
//! | Length | Data     |
//! | u16be  | variable |
//! ```
//!
//! ## Data packets (Datagram mode, isConnect=0):
//! ```text
//! | ATYP | Address | Port | Length | Data |
//! | u8   | variable| u16be| u16be  | var  |
//! ```
//!
//! Reference: <https://github.com/SagerNet/sing-box/blob/dev-next/docs/configuration/shared/udp-over-tcp.md>

use crate::server::outbound_proxy::{OutboundProxy, UdpOutbound, UdpTarget, encode_sockaddr_into};
use crate::session::{Stream, StreamReader};
use crate::util::{AnyTlsError, Result, resolve_host_with_cache};
use bytes::{BufMut, Bytes, BytesMut};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tracing::{Instrument, field, info_span};

const MAX_UDP_PACKET_SIZE: usize = 65535;

/// How long a UDP association may stay idle (no inbound datagram on the UDP
/// leg) before it is torn down. Same order of magnitude as sing-box's UDP
/// timeout (5 minutes).
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// UoT v2 framing mode, from the leading `isConnect` byte of the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UotMode {
    /// Per-packet addressing (ssrlive reference client).
    Datagram,
    /// Single fixed target, bare payload frames (sing-box / NekoBox).
    Connected,
}

/// Handle UDP over TCP stream
///
/// Target address should be "sp.v2.udp-over-tcp.arpa"
pub async fn handle_udp_over_tcp(
    stream: Arc<Stream>,
    outbound_proxy: Option<Arc<OutboundProxy>>,
) -> Result<()> {
    let stream_id = stream.id();
    let udp_span = info_span!(
        "anytls.udp.proxy",
        stream_id,
        local_udp = field::Empty,
        target = field::Empty,
        packets_in = field::Empty,
        packets_out = field::Empty,
        bytes_in = field::Empty,
        bytes_out = field::Empty
    );
    // Instrument (not enter): the proxy awaits across the whole relay, and
    // an entered guard must never be held across an await point.
    handle_udp_over_tcp_inner(stream, outbound_proxy, &udp_span)
        .instrument(udp_span.clone())
        .await
}

async fn handle_udp_over_tcp_inner(
    stream: Arc<Stream>,
    outbound_proxy: Option<Arc<OutboundProxy>>,
    udp_span: &tracing::Span,
) -> Result<()> {
    let stream_id = stream.id();

    tracing::debug!("[UDP] Starting UDP over TCP proxy for stream {}", stream_id);

    let reader = stream.reader();
    let mut reader_guard = reader.lock().await;

    // Step 1: Read initial request (mode byte + SOCKS5 address).
    let (mode, target) = match read_initial_request(&mut reader_guard).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("[UDP] Failed to read initial request: {}", e);
            return Err(e);
        }
    };
    udp_span.record("target", field::display(target.clone()));
    tracing::debug!("[UDP] Target UDP address: {} (mode: {:?})", target, mode);

    // reader_guard borrows `stream`, so hand the relays their own Arc clone.
    let result = match mode {
        UotMode::Connected => {
            connect_mode_relay(
                stream.clone(),
                &mut reader_guard,
                target,
                outbound_proxy,
                udp_span,
            )
            .await
        }
        UotMode::Datagram => {
            datagram_mode_relay(stream.clone(), &mut reader_guard, outbound_proxy, udp_span).await
        }
    };
    drop(reader_guard);
    result
}

/// Create the UDP outbound for a fixed target: a connected direct socket,
/// or one relayed through the configured upstream SOCKS5 proxy. Domain
/// resolution happens only for the direct leg: a proxied outbound hands the
/// domain to the proxy unresolved, avoiding a local DNS leak.
async fn create_udp_outbound(
    target: &UdpTarget,
    outbound_proxy: Option<&Arc<OutboundProxy>>,
) -> Result<(UdpOutbound, UdpTarget)> {
    if let Some(proxy) = outbound_proxy {
        let associate = proxy.udp_associate().await.map_err(|e| {
            tracing::error!("[UDP] Failed to create SOCKS5 UDP association via {proxy}: {e}");
            e
        })?;
        tracing::debug!("[UDP] Using SOCKS5 UDP relay via {proxy}");
        Ok((UdpOutbound::Proxied(associate), target.clone()))
    } else {
        let send_target = match target {
            UdpTarget::Ip(addr) => *addr,
            UdpTarget::Domain(host, port) => resolve_host_with_cache(host, *port).await?,
        };
        // Bind an unspecified socket in the target's address family, then
        // *connect* it: a connected UDP socket makes the kernel drop
        // datagrams from other sources (spoofing protection) and enables
        // ICMP error reporting. (Binding a dual-stack v6 socket and
        // connecting it to a v4 peer is rejected with EINVAL on some
        // platforms, hence the per-family bind.)
        let socket = bind_udp_socket_for(send_target).await?;
        socket.connect(send_target).await.map_err(|e| {
            tracing::error!("[UDP] Failed to connect UDP socket to {send_target}: {e}");
            AnyTlsError::Io(e)
        })?;
        Ok((
            UdpOutbound::Direct {
                socket,
                connected_to: Some(send_target),
            },
            UdpTarget::Ip(send_target),
        ))
    }
}

/// Bind an unconnected UDP socket in the family of `hint`.
async fn bind_udp_socket_for(hint: SocketAddr) -> Result<UdpSocket> {
    let bind_addr: SocketAddr = if hint.is_ipv4() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    };
    UdpSocket::bind(bind_addr).await.map_err(|e| {
        tracing::error!("[UDP] Failed to create UDP socket: {}", e);
        AnyTlsError::Io(e)
    })
}

/// Relay for Connect mode (sing-box semantics): one fixed target, bare
/// `Length + Payload` frames in both directions.
async fn connect_mode_relay(
    stream: Arc<Stream>,
    reader_guard: &mut tokio::sync::MutexGuard<'_, StreamReader>,
    target: UdpTarget,
    outbound_proxy: Option<Arc<OutboundProxy>>,
    udp_span: &tracing::Span,
) -> Result<()> {
    let stream_id = stream.id();

    // Create UDP outbound (direct socket, or relayed through the configured
    // upstream SOCKS5 proxy).
    let (udp_outbound, send_target) = create_udp_outbound(&target, outbound_proxy.as_ref()).await?;

    let local_addr = udp_outbound.local_addr()?;
    tracing::debug!("[UDP] Created UDP outbound on {}", local_addr);
    udp_span.record("local_udp", field::display(local_addr));

    // The SYNACK was already sent by the stream handler (v2 clients wait for
    // it before sending the inner request). Start forwarding.
    let packets_stream_to_udp = Arc::new(AtomicU64::new(0));
    let bytes_stream_to_udp = Arc::new(AtomicU64::new(0));
    let packets_udp_to_stream = Arc::new(AtomicU64::new(0));
    let bytes_udp_to_stream = Arc::new(AtomicU64::new(0));

    tokio::select! {
        result = stream_to_udp(
            stream_id,
            reader_guard,
            &udp_outbound,
            &send_target,
            Arc::clone(&packets_stream_to_udp),
            Arc::clone(&bytes_stream_to_udp)
        ) => {
            if let Err(e) = result {
                tracing::error!("[UDP] Stream → UDP error: {}", e);
                return Err(e);
            }
        }
        result = udp_to_stream(
            &stream,
            &udp_outbound,
            Arc::clone(&packets_udp_to_stream),
            Arc::clone(&bytes_udp_to_stream)
        ) => {
            if let Err(e) = result {
                tracing::error!("[UDP] UDP → Stream error: {}", e);
                return Err(e);
            }
        }
    }

    record_udp_stats(
        udp_span,
        stream_id,
        &packets_stream_to_udp,
        &bytes_stream_to_udp,
        &packets_udp_to_stream,
        &bytes_udp_to_stream,
    );
    Ok(())
}

/// Relay for Datagram mode (ssrlive semantics): every frame carries its own
/// destination address; replies are tagged with the source address. A single
/// *unconnected* outbound multiplexes all peers (the destination/source
/// travels inside the frames, and inside the SOCKS5 UDP header when proxied).
async fn datagram_mode_relay(
    stream: Arc<Stream>,
    reader_guard: &mut tokio::sync::MutexGuard<'_, StreamReader>,
    outbound_proxy: Option<Arc<OutboundProxy>>,
    udp_span: &tracing::Span,
) -> Result<()> {
    let stream_id = stream.id();

    // The outbound leg is created lazily by the first outbound packet: the
    // socket family must match the first resolved destination (the initial
    // request's placeholder address is unspecified and tells us nothing).
    let outbound: Arc<Mutex<Option<Arc<UdpOutbound>>>> = Arc::new(Mutex::new(None));
    if let Some(proxy) = outbound_proxy.as_ref() {
        let associate = proxy.udp_associate().await.map_err(|e| {
            tracing::error!("[UDP] Failed to create SOCKS5 UDP association via {proxy}: {e}");
            e
        })?;
        tracing::debug!("[UDP] Using SOCKS5 UDP relay via {proxy} (datagram mode)");
        let local = associate.local_addr()?;
        udp_span.record("local_udp", field::display(local));
        *outbound.lock().await = Some(Arc::new(UdpOutbound::Proxied(associate)));
    }

    let packets_stream_to_udp = Arc::new(AtomicU64::new(0));
    let bytes_stream_to_udp = Arc::new(AtomicU64::new(0));
    let packets_udp_to_stream = Arc::new(AtomicU64::new(0));
    let bytes_udp_to_stream = Arc::new(AtomicU64::new(0));

    tokio::select! {
        result = datagram_stream_to_udp(
            reader_guard,
            &outbound,
            outbound_proxy.as_ref(),
            Arc::clone(&packets_stream_to_udp),
            Arc::clone(&bytes_stream_to_udp)
        ) => {
            if let Err(e) = result {
                tracing::error!("[UDP] Stream → UDP (datagram) error: {}", e);
                return Err(e);
            }
        }
        result = datagram_udp_to_stream(
            &stream,
            &outbound,
            Arc::clone(&packets_udp_to_stream),
            Arc::clone(&bytes_udp_to_stream)
        ) => {
            if let Err(e) = result {
                tracing::error!("[UDP] UDP → Stream (datagram) error: {}", e);
                return Err(e);
            }
        }
    }

    record_udp_stats(
        udp_span,
        stream_id,
        &packets_stream_to_udp,
        &bytes_stream_to_udp,
        &packets_udp_to_stream,
        &bytes_udp_to_stream,
    );
    Ok(())
}

fn record_udp_stats(
    udp_span: &tracing::Span,
    stream_id: u32,
    packets_out: &AtomicU64,
    bytes_out: &AtomicU64,
    packets_in: &AtomicU64,
    bytes_in: &AtomicU64,
) {
    udp_span.record("packets_out", packets_out.load(Ordering::Relaxed));
    udp_span.record("bytes_out", bytes_out.load(Ordering::Relaxed));
    udp_span.record("packets_in", packets_in.load(Ordering::Relaxed));
    udp_span.record("bytes_in", bytes_in.load(Ordering::Relaxed));

    tracing::debug!(
        "[UDP] UDP over TCP proxy completed for stream {} (packets_out={}, packets_in={})",
        stream_id,
        packets_out.load(Ordering::Relaxed),
        packets_in.load(Ordering::Relaxed)
    );
}

/// Read initial request from stream
///
/// Format (sing-box udp-over-tcp v2 request):
/// ```text
/// | isConnect | ATYP | Address | Port |
/// | u8        | u8   | variable| u16be|
/// ```
///
/// Returns the framing mode and the target. Domains are intentionally left
/// unresolved here — the caller resolves only when the outbound is direct.
async fn read_initial_request(reader: &mut StreamReader) -> Result<(UotMode, UdpTarget)> {
    // Read isConnect (1 byte)
    let mut is_connect_buf = [0u8; 1];
    reader
        .read_exact(&mut is_connect_buf)
        .await
        .map_err(AnyTlsError::Io)?;

    let mode = match is_connect_buf[0] {
        1 => UotMode::Connected,
        0 => UotMode::Datagram,
        other => {
            return Err(AnyTlsError::Protocol(format!(
                "Unsupported UDP over TCP format: isConnect={}",
                other
            )));
        }
    };

    tracing::debug!(
        "[UDP] Using {} format (isConnect={})",
        if mode == UotMode::Connected {
            "Connect"
        } else {
            "Datagram"
        },
        is_connect_buf[0]
    );

    let target = read_socks_target(reader).await?;
    Ok((mode, target))
}

/// Read a SOCKS5 address (ATYP + Address + Port) from the stream.
async fn read_socks_target(reader: &mut StreamReader) -> Result<UdpTarget> {
    // Read ATYP (1 byte)
    let mut atyp_buf = [0u8; 1];
    reader
        .read_exact(&mut atyp_buf)
        .await
        .map_err(AnyTlsError::Io)?;

    let atyp = atyp_buf[0];

    match atyp {
        0x01 => {
            // IPv4: 4 bytes IP + 2 bytes port
            let mut ip_buf = [0u8; 4];
            reader
                .read_exact(&mut ip_buf)
                .await
                .map_err(AnyTlsError::Io)?;

            let mut port_buf = [0u8; 2];
            reader
                .read_exact(&mut port_buf)
                .await
                .map_err(AnyTlsError::Io)?;

            let ip = Ipv4Addr::from(ip_buf);
            let port = u16::from_be_bytes(port_buf);

            Ok(UdpTarget::Ip(SocketAddr::from((ip, port))))
        }
        0x04 => {
            // IPv6: 16 bytes IP + 2 bytes port
            let mut ip_buf = [0u8; 16];
            reader
                .read_exact(&mut ip_buf)
                .await
                .map_err(AnyTlsError::Io)?;

            let mut port_buf = [0u8; 2];
            reader
                .read_exact(&mut port_buf)
                .await
                .map_err(AnyTlsError::Io)?;

            let ip = Ipv6Addr::from(ip_buf);
            let port = u16::from_be_bytes(port_buf);

            Ok(UdpTarget::Ip(SocketAddr::from((ip, port))))
        }
        0x03 => {
            // Domain: length (1 byte) + domain + 2 bytes port
            let mut len_buf = [0u8; 1];
            reader
                .read_exact(&mut len_buf)
                .await
                .map_err(AnyTlsError::Io)?;

            let domain_len = len_buf[0] as usize;
            if domain_len == 0 || domain_len > 255 {
                return Err(AnyTlsError::Protocol("Invalid domain length".into()));
            }

            let mut domain_buf = vec![0u8; domain_len];
            reader
                .read_exact(&mut domain_buf)
                .await
                .map_err(AnyTlsError::Io)?;

            let domain = String::from_utf8(domain_buf)
                .map_err(|e| AnyTlsError::Protocol(format!("Invalid domain name: {}", e)))?;

            let mut port_buf = [0u8; 2];
            reader
                .read_exact(&mut port_buf)
                .await
                .map_err(AnyTlsError::Io)?;

            let port = u16::from_be_bytes(port_buf);

            Ok(UdpTarget::Domain(domain, port))
        }
        _ => Err(AnyTlsError::Protocol(format!(
            "Unknown address type: {}",
            atyp
        ))),
    }
}

/// Stream → UDP (Connect mode): Read packets from Stream, send to UDP
///
/// Protocol: Each packet is Length (2 bytes BE) + Payload
/// The payload is pure UDP data (target address already known from initial request)
async fn stream_to_udp(
    stream_id: u32,
    reader_guard: &mut tokio::sync::MutexGuard<'_, StreamReader>,
    udp: &UdpOutbound,
    target: &UdpTarget,
    packets_counter: Arc<AtomicU64>,
    bytes_counter: Arc<AtomicU64>,
) -> Result<()> {
    tracing::debug!("[UDP] Stream → UDP task started for stream {}", stream_id);

    loop {
        // Read one UDP packet (Length + Payload format)
        let payload = match read_udp_packet(reader_guard).await {
            Ok(Some(data)) => data,
            Ok(None) => {
                tracing::debug!("[UDP] Stream closed (EOF), stopping Stream → UDP");
                break;
            }
            Err(e) => {
                tracing::error!("[UDP] Failed to read UDP packet from stream: {}", e);
                return Err(e);
            }
        };

        tracing::trace!("[UDP] Stream → UDP: {} bytes to {}", payload.len(), target);

        // Send to UDP. A zero-length payload is a legitimate empty datagram
        // and is forwarded as-is (it is *not* treated as EOF).
        let sent = udp.send_to(&payload, target).await?;

        if sent != payload.len() {
            tracing::warn!("[UDP] Partial UDP send: {} / {} bytes", sent, payload.len());
        }
        packets_counter.fetch_add(1, Ordering::Relaxed);
        bytes_counter.fetch_add(sent as u64, Ordering::Relaxed);
    }

    Ok(())
}

/// Stream → UDP (Datagram mode): each frame carries its own destination.
async fn datagram_stream_to_udp(
    reader_guard: &mut tokio::sync::MutexGuard<'_, StreamReader>,
    outbound: &Arc<Mutex<Option<Arc<UdpOutbound>>>>,
    outbound_proxy: Option<&Arc<OutboundProxy>>,
    packets_counter: Arc<AtomicU64>,
    bytes_counter: Arc<AtomicU64>,
) -> Result<()> {
    loop {
        // Frame: ATYP + Address + Port + Length (2 BE) + Payload
        // Clean EOF at a frame boundary ends the association quietly.
        let target = match read_socks_target(reader_guard).await {
            Ok(target) => target,
            Err(AnyTlsError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                tracing::debug!("[UDP] Stream closed (EOF), stopping Stream → UDP (datagram)");
                break;
            }
            Err(e) => {
                tracing::error!("[UDP] Failed to read packet address from stream: {}", e);
                return Err(e);
            }
        };
        let payload = match read_udp_packet(reader_guard).await {
            Ok(Some(data)) => data,
            Ok(None) => {
                tracing::debug!("[UDP] Stream closed (EOF), stopping Stream → UDP (datagram)");
                break;
            }
            Err(e) => {
                tracing::error!("[UDP] Failed to read UDP packet from stream: {}", e);
                return Err(e);
            }
        };

        // Resolve the send address: proxied outbounds hand the domain to the
        // proxy unresolved (socks5h semantics); direct outbounds resolve
        // locally.
        let send_target = match &target {
            UdpTarget::Domain(host, port) if outbound_proxy.is_none() => {
                UdpTarget::Ip(resolve_host_with_cache(host, *port).await?)
            }
            other => other.clone(),
        };

        // Ensure the shared outbound exists (direct mode: created on first
        // packet, in the family of the first resolved destination).
        let udp = {
            let mut guard = outbound.lock().await;
            if guard.is_none() {
                let hint = match &send_target {
                    UdpTarget::Ip(addr) => *addr,
                    UdpTarget::Domain(_, port) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, *port)),
                };
                let socket = bind_udp_socket_for(hint).await?;
                tracing::debug!(
                    "[UDP] Datagram mode outbound created on {}",
                    socket.local_addr()?
                );
                *guard = Some(Arc::new(UdpOutbound::Direct {
                    socket,
                    connected_to: None,
                }));
            }
            Arc::clone(guard.as_ref().expect("just populated"))
        };

        let sent = udp.send_to(&payload, &send_target).await?;

        if sent != payload.len() {
            tracing::warn!("[UDP] Partial UDP send: {} / {} bytes", sent, payload.len());
        }
        packets_counter.fetch_add(1, Ordering::Relaxed);
        bytes_counter.fetch_add(sent as u64, Ordering::Relaxed);
    }

    Ok(())
}

/// UDP → Stream (Connect mode): Read from UDP, encode and send to Stream
///
/// Protocol: Each packet is Length (2 bytes BE) + Payload
async fn udp_to_stream(
    stream: &Stream,
    udp: &UdpOutbound,
    packets_counter: Arc<AtomicU64>,
    bytes_counter: Arc<AtomicU64>,
) -> Result<()> {
    let stream_id = stream.id();

    tracing::debug!("[UDP] UDP → Stream task started for stream {}", stream_id);

    let mut buf = vec![0u8; MAX_UDP_PACKET_SIZE];

    loop {
        // Receive from UDP with an idle timeout, so an association whose
        // target stopped replying (or whose client vanished) is reclaimed
        // instead of leaking the socket forever.
        let received = match tokio::time::timeout(UDP_IDLE_TIMEOUT, udp.recv_from(&mut buf)).await {
            Ok(Ok(result)) => result,
            Ok(Err(e)) => {
                tracing::error!("[UDP] Failed to receive from UDP: {}", e);
                return Err(e);
            }
            Err(_) => {
                tracing::debug!(
                    "[UDP] UDP leg idle for {}s, closing association for stream {}",
                    UDP_IDLE_TIMEOUT.as_secs(),
                    stream_id
                );
                return Ok(());
            }
        };
        let (len, addr) = received;

        tracing::trace!("[UDP] UDP → Stream: {} bytes from {}", len, addr);

        // Encode: Length (2 bytes BE) + Payload
        let packet = encode_udp_packet_simple(&buf[..len])?;

        // Send to Stream using the send_data method (backpressure when queue full)
        if let Err(e) = stream.send_data(packet).await {
            tracing::error!("[UDP] Failed to send to stream: {}", e);
            return Err(AnyTlsError::Protocol("Channel send failed".into()));
        }
        packets_counter.fetch_add(1, Ordering::Relaxed);
        bytes_counter.fetch_add(len as u64, Ordering::Relaxed);
    }
}

/// UDP → Stream (Datagram mode): replies are tagged with their source
/// address so the client can demultiplex them.
async fn datagram_udp_to_stream(
    stream: &Stream,
    outbound: &Arc<Mutex<Option<Arc<UdpOutbound>>>>,
    packets_counter: Arc<AtomicU64>,
    bytes_counter: Arc<AtomicU64>,
) -> Result<()> {
    let stream_id = stream.id();

    tracing::debug!(
        "[UDP] UDP → Stream (datagram) task started for stream {}",
        stream_id
    );

    let mut buf = vec![0u8; MAX_UDP_PACKET_SIZE];

    loop {
        // Wait until the outbound leg exists (created by the first
        // outbound packet in direct mode). The Arc is cloned out of the
        // lock so recv never holds it.
        let udp = loop {
            let guard = outbound.lock().await;
            if let Some(udp) = guard.as_ref() {
                break Arc::clone(udp);
            }
            drop(guard);
            // If the sending leg already ended (stream EOF), stop waiting.
            tokio::time::sleep(Duration::from_millis(50)).await;
        };

        let received = match tokio::time::timeout(UDP_IDLE_TIMEOUT, udp.recv_from(&mut buf)).await {
            Ok(Ok(result)) => result,
            Ok(Err(e)) => {
                tracing::error!("[UDP] Failed to receive from UDP: {}", e);
                return Err(e);
            }
            Err(_) => {
                tracing::debug!(
                    "[UDP] UDP leg idle for {}s, closing datagram association for stream {}",
                    UDP_IDLE_TIMEOUT.as_secs(),
                    stream_id
                );
                return Ok(());
            }
        };
        let (len, addr) = received;

        tracing::trace!("[UDP] UDP → Stream (datagram): {} bytes from {}", len, addr);

        // Encode: Source addr + Length (2 bytes BE) + Payload
        let mut packet = Vec::with_capacity(20 + len);
        encode_sockaddr_into(&mut packet, addr);
        packet.extend_from_slice(&(len as u16).to_be_bytes());
        packet.extend_from_slice(&buf[..len]);

        if let Err(e) = stream.send_data(Bytes::from(packet)).await {
            tracing::error!("[UDP] Failed to send to stream: {}", e);
            return Err(AnyTlsError::Protocol("Channel send failed".into()));
        }
        packets_counter.fetch_add(1, Ordering::Relaxed);
        bytes_counter.fetch_add(len as u64, Ordering::Relaxed);
    }
}

/// Read one UDP packet from Stream
///
/// Format: | Length (2 bytes BE) | Payload |
///
/// Returns `Ok(Some(payload))` for a packet (possibly zero-length — empty
/// datagrams are valid), `Ok(None)` on clean stream EOF.
async fn read_udp_packet(reader: &mut StreamReader) -> Result<Option<Vec<u8>>> {
    // Read 2-byte length (Big-Endian)
    let mut len_buf = [0u8; 2];
    match reader.read_exact(&mut len_buf).await {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(AnyTlsError::Io(e)),
    }

    // u16 can never exceed MAX_UDP_PACKET_SIZE (65535), so no size check
    // is needed here.
    let len = u16::from_be_bytes(len_buf) as usize;

    // Read the actual payload (a zero-length read succeeds immediately)
    let mut data = vec![0u8; len];
    match reader.read_exact(&mut data).await {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            // Stream closed mid-datagram: treat as end of association.
            return Ok(None);
        }
        Err(e) => return Err(AnyTlsError::Io(e)),
    }

    Ok(Some(data))
}

/// Encode UDP packet (Connect mode)
///
/// Format (sing-box v2 after initial request):
/// | Length (2 bytes BE) | Payload |
///
/// The payload is pure UDP data (no address encoding needed)
fn encode_udp_packet_simple(payload: &[u8]) -> Result<Bytes> {
    let mut buf = BytesMut::new();

    if payload.len() > MAX_UDP_PACKET_SIZE {
        return Err(AnyTlsError::Protocol(format!(
            "UDP packet too large: {} bytes",
            payload.len()
        )));
    }

    // Write length (2 bytes, Big-Endian)
    buf.put_u16(payload.len() as u16);

    // Write payload
    buf.put_slice(payload);

    Ok(buf.freeze())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_read_udp_packet_length() {
        // Test that we can encode and decode length correctly
        let payload = b"Test UDP data";
        let encoded = encode_udp_packet_simple(payload).unwrap();

        // Check length prefix
        let len = u16::from_be_bytes([encoded[0], encoded[1]]) as usize;
        assert_eq!(len, payload.len());
        assert_eq!(encoded.len(), 2 + payload.len());

        // Check payload
        assert_eq!(&encoded[2..], payload);
    }

    #[test]
    fn test_encode_empty_packet() {
        let payload = b"";
        let encoded = encode_udp_packet_simple(payload).unwrap();

        // Should have 2-byte length header with value 0
        assert_eq!(encoded.len(), 2);
        assert_eq!(u16::from_be_bytes([encoded[0], encoded[1]]), 0);
    }

    #[test]
    fn test_encode_large_packet() {
        let payload = vec![0u8; 65535]; // Max UDP packet size
        let result = encode_udp_packet_simple(&payload);
        assert!(result.is_ok());

        let encoded = result.unwrap();
        assert_eq!(encoded.len(), 2 + 65535);
        assert_eq!(u16::from_be_bytes([encoded[0], encoded[1]]), 65535);
    }

    #[test]
    fn test_encode_too_large_packet() {
        let payload = vec![0u8; 65536]; // Too large
        let result = encode_udp_packet_simple(&payload);
        assert!(result.is_err());

        if let Err(e) = result {
            assert!(e.to_string().contains("too large"));
        }
    }
}
