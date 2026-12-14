//! AnyTLS Server implementation

use crate::padding::PaddingFactory;
use crate::server::forward::{ForwardTarget, read_auth_prefix, relay_forward_stream};
use crate::server::handler::{StreamHandler, TcpProxyHandler};
use crate::server::outbound_proxy::OutboundProxy;
use crate::session::Session;
use crate::session::session::DEFAULT_MAX_STREAMS_PER_SESSION;
use crate::util::{
    AnyTlsError, PASSWORD_DIGEST_SIZE, Result, StringMap, configure_tcp_stream, hash_password,
};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tracing::{Instrument, Span, field, info_span};

/// Default timeout for the connection entry phase (TLS handshake + auth
/// header). Deliberately generous: weak links (e.g. congested international
/// uplinks) can take tens of seconds for an RSA handshake. 0 disables it.
pub const DEFAULT_HANDSHAKE_TIMEOUT_SECS: u64 = 30;

/// Default bound on the per-connection new-stream callback queue.
const STREAM_CALLBACK_QUEUE_CAPACITY: usize = 256;

/// Per-connection admission limits, shared by the accept loop and handlers.
#[derive(Clone, Copy)]
struct Limits {
    handshake_timeout: Option<Duration>,
    max_streams_per_session: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            handshake_timeout: (DEFAULT_HANDSHAKE_TIMEOUT_SECS > 0)
                .then(|| Duration::from_secs(DEFAULT_HANDSHAKE_TIMEOUT_SECS)),
            max_streams_per_session: DEFAULT_MAX_STREAMS_PER_SESSION,
        }
    }
}

/// Server manages AnyTLS server connections
pub struct Server {
    password_hash: [u8; 32],
    tls_config: Arc<RwLock<Arc<TlsAcceptor>>>,
    padding: Arc<PaddingFactory>,
    on_new_stream: Option<Arc<dyn Fn(Arc<crate::session::Stream>) + Send + Sync + 'static>>,
    server_settings: Option<StringMap>,
    forward_target: Option<ForwardTarget>,
    outbound_proxy: Option<Arc<OutboundProxy>>,
    limits: Limits,
    /// Global connection admission gate. `None` means unlimited.
    connection_slots: Option<Arc<Semaphore>>,
}

impl Server {
    /// Create a new server
    pub fn new(
        password: &str,
        tls_config: Arc<TlsAcceptor>,
        padding: Arc<PaddingFactory>,
        server_settings: Option<StringMap>,
    ) -> Self {
        let password_hash = hash_password(password);

        Self {
            password_hash,
            tls_config: Arc::new(RwLock::new(tls_config)),
            padding,
            on_new_stream: None,
            server_settings,
            forward_target: None,
            outbound_proxy: None,
            limits: Limits::default(),
            connection_slots: None,
        }
    }

    /// Create a new server with reloadable TLS config
    pub fn new_with_reloadable_tls(
        password: &str,
        tls_config: Arc<RwLock<Arc<TlsAcceptor>>>,
        padding: Arc<PaddingFactory>,
        server_settings: Option<StringMap>,
    ) -> Self {
        let password_hash = hash_password(password);

        Self {
            password_hash,
            tls_config,
            padding,
            on_new_stream: None,
            server_settings,
            forward_target: None,
            outbound_proxy: None,
            limits: Limits::default(),
            connection_slots: None,
        }
    }

    /// Set callback for new streams
    pub fn with_stream_handler<F>(mut self, callback: F) -> Self
    where
        F: Fn(Arc<crate::session::Stream>) + Send + Sync + 'static,
    {
        self.on_new_stream = Some(Arc::new(callback));
        self
    }

    /// Relay unauthenticated connections to the given target instead of dropping them
    pub fn with_forward_target(mut self, target: ForwardTarget) -> Self {
        self.forward_target = Some(target);
        self
    }

    /// Route outbound proxy traffic (TCP and UDP-over-TCP targets) through an
    /// upstream SOCKS5 proxy
    pub fn with_outbound_proxy(mut self, proxy: OutboundProxy) -> Self {
        self.outbound_proxy = Some(Arc::new(proxy));
        self
    }

    /// Timeout for the connection entry phase (TLS handshake + auth header).
    /// `None` disables it. Defaults to [`DEFAULT_HANDSHAKE_TIMEOUT_SECS`].
    pub fn with_handshake_timeout(mut self, dur: Option<Duration>) -> Self {
        self.limits.handshake_timeout = dur;
        self
    }

    /// Maximum number of concurrently accepted connections. `None` (the
    /// default) means unlimited.
    pub fn with_max_connections(mut self, max: Option<usize>) -> Self {
        self.connection_slots = max.map(|m| Arc::new(Semaphore::new(m)));
        self
    }

    /// Maximum number of concurrently open streams per session. 0 disables
    /// the limit. Defaults to [`DEFAULT_MAX_STREAMS_PER_SESSION`].
    pub fn with_max_streams_per_session(mut self, max: usize) -> Self {
        self.limits.max_streams_per_session = max;
        self
    }

    /// Start the server and listen for connections
    pub async fn listen(&self, addr: &str) -> Result<()> {
        let listener = TcpListener::bind(addr).await?;

        tracing::info!("[Server] Listening on {}", addr);

        let mut accept_backoff_us: u64 = 0;
        loop {
            match listener.accept().await {
                Ok((stream, addr)) => {
                    accept_backoff_us = 0;
                    // Admission control: when the connection budget is full,
                    // drop the connection immediately instead of queueing it.
                    let permit = match self.connection_slots.as_ref() {
                        None => None,
                        Some(slots) => match slots.clone().try_acquire_owned() {
                            Ok(permit) => Some(permit),
                            Err(_) => {
                                tracing::debug!(
                                    "[Server] Rejecting connection from {}: connection limit reached",
                                    addr
                                );
                                continue;
                            }
                        },
                    };
                    // Recover from a poisoned lock rather than crashing the
                    // accept loop: the data is an Arc<TlsAcceptor> that a
                    // panicking writer could not have left inconsistent.
                    let tls_config = {
                        let guard = self
                            .tls_config
                            .read()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        guard.clone()
                    };
                    let password_hash = self.password_hash;
                    let padding = Arc::clone(&self.padding);
                    let on_new_stream = self.on_new_stream.clone();
                    let server_settings = self.server_settings.clone();
                    let forward_target = self.forward_target.clone();
                    let outbound_proxy = self.outbound_proxy.clone();
                    let limits = self.limits;
                    let span = info_span!(
                        "anytls.connection",
                        peer_addr = %addr,
                        session_id = field::Empty
                    );

                    tokio::spawn(
                        async move {
                            // The permit lives as long as the connection.
                            let _permit = permit;
                            if let Err(e) = handle_connection(
                                stream,
                                tls_config,
                                password_hash,
                                padding,
                                on_new_stream,
                                server_settings,
                                forward_target,
                                outbound_proxy,
                                limits,
                            )
                            .await
                            {
                                // Failed authentication is expected noise
                                // (scanners, decoy hits): log it quietly.
                                if matches!(e, AnyTlsError::AuthenticationFailed) {
                                    tracing::debug!("[Server] {}", e);
                                } else {
                                    tracing::error!("[Server] Connection error: {}", e);
                                }
                            }
                        }
                        .instrument(span),
                    );
                }
                Err(e) => {
                    crate::util::handle_accept_error("Server", &e, &mut accept_backoff_us).await;
                }
            }
        }
    }
}

/// Handle a single TCP connection
#[allow(clippy::too_many_arguments)]
async fn handle_connection(
    tcp_stream: tokio::net::TcpStream,
    tls_config: Arc<TlsAcceptor>,
    password_hash: [u8; 32],
    padding: Arc<PaddingFactory>,
    on_new_stream: Option<Arc<dyn Fn(Arc<crate::session::Stream>) + Send + Sync + 'static>>,
    server_settings: Option<StringMap>,
    forward_target: Option<ForwardTarget>,
    outbound_proxy: Option<Arc<OutboundProxy>>,
    limits: Limits,
) -> Result<()> {
    let peer_addr = tcp_stream
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    configure_tcp_stream(&tcp_stream, &peer_addr);
    let handshake_span = info_span!(
        "anytls.handshake",
        peer_addr = %peer_addr,
        session_id = field::Empty,
        tls_version = field::Empty,
        cipher_suite = field::Empty
    );
    // The handshake span is attached to the entry future via instrument
    // (never enter: the entry phase awaits, and an entered guard must not be
    // held across an await point).
    tracing::info!("[Server] New connection from {}", peer_addr);
    // Perform TLS handshake
    tracing::debug!("[Server] Starting TLS handshake");
    // Entry-phase timeout: a client that starts a TCP connection but stalls
    // (half-open, half-MITM, or hostile) must not pin a task forever. The
    // default is generous enough for weak links doing full RSA handshakes.
    let entry = async {
        let mut tls_stream = tls_config.accept(tcp_stream).await.map_err(|e| {
            tracing::error!("[Server] TLS handshake failed: {}", e);
            AnyTlsError::Tls(format!("TLS handshake failed: {}", e))
        })?;
        tracing::debug!("[Server] TLS handshake successful");
        // Authenticate client: read the fixed auth header manually so that an
        // unauthenticated connection can be forwarded verbatim (bytes already
        // read are replayed to the forward target).
        tracing::debug!("[Server] Authenticating client");
        let (prefix, prefix_len) = read_auth_prefix(&mut tls_stream).await?;
        std::result::Result::<_, AnyTlsError>::Ok((tls_stream, prefix, prefix_len))
    };
    let (mut tls_stream, prefix, prefix_len) = match limits.handshake_timeout {
        Some(dur) => match timeout(dur, entry.instrument(handshake_span.clone())).await {
            Ok(res) => res?,
            Err(_) => {
                tracing::debug!(
                    "[Server] Entry phase timed out after {}s for {}",
                    dur.as_secs(),
                    peer_addr
                );
                return Err(AnyTlsError::Protocol(format!(
                    "handshake/auth timeout for {peer_addr}"
                )));
            }
        },
        None => entry.instrument(handshake_span.clone()).await?,
    };
    let (_, server_connection) = tls_stream.get_ref();
    if let Some(protocol) = server_connection.protocol_version() {
        handshake_span.record("tls_version", field::display(format!("{:?}", protocol)));
    }
    if let Some(suite) = server_connection.negotiated_cipher_suite() {
        handshake_span.record(
            "cipher_suite",
            field::display(format!("{:?}", suite.suite())),
        );
    }

    // Authenticate client decision (the auth prefix was already read by the
    // timed entry phase above). Constant-time compare of the password digest.
    let authenticated = prefix_len == PASSWORD_DIGEST_SIZE + 2
        && bool::from(prefix[..PASSWORD_DIGEST_SIZE].ct_eq(&password_hash));
    if !authenticated {
        if let Some(target) = forward_target.as_ref() {
            tracing::debug!(
                "[Server] Authentication failed for {}; forwarding to {}:{}",
                peer_addr,
                target.host,
                target.port
            );
            if let Err(e) = relay_forward_stream(&peer_addr, target, tls_stream, prefix_len).await {
                tracing::debug!("[Server] Forward relay failed for {}: {}", peer_addr, e);
            }
            return Ok(());
        }
        tracing::debug!(
            "[Server] Authentication failed for {}; no forward target",
            peer_addr
        );
        return Err(AnyTlsError::AuthenticationFailed);
    }
    // Drain the auth padding so the session reader starts at the first frame.
    // `read_auth_prefix` already consumed the 2-byte padding length, so read it
    // back from the prefix instead of reading it again from the stream.
    let padding_len = u16::from_be_bytes([
        prefix[PASSWORD_DIGEST_SIZE],
        prefix[PASSWORD_DIGEST_SIZE + 1],
    ]) as usize;
    if padding_len > 0 {
        let mut padding_buf = vec![0u8; padding_len];
        tokio::io::AsyncReadExt::read_exact(&mut tls_stream, &mut padding_buf).await?;
    }
    let (reader, writer) = tokio::io::split(tls_stream);
    tracing::debug!("[Server] Client authenticated");

    // Create callback channel for new streams (bounded: a stalled accept
    // side applies backpressure via rejection instead of growing memory)
    let (stream_callback_tx, mut stream_callback_rx) =
        tokio::sync::mpsc::channel::<Arc<crate::session::Stream>>(STREAM_CALLBACK_QUEUE_CAPACITY);

    // Create server session
    let session = Session::new_server(reader, writer, padding)
        .with_max_streams_per_session(limits.max_streams_per_session);
    let mut session = session;
    session.set_server_settings(server_settings.clone());

    // Set callback channel in session
    session.set_stream_callback(stream_callback_tx);

    let session = Arc::new(session);
    let session_id = session.id();
    Span::current().record("session_id", session_id);
    handshake_span.record("session_id", field::display(session_id));

    tracing::info!(
        session_id = session_id,
        peer_addr = %peer_addr,
        "[Server] Session {} created",
        session_id
    );

    // Handle new streams in a task
    if let Some(callback) = on_new_stream {
        tracing::debug!("[Server] Using custom stream callback");
        tokio::spawn(async move {
            while let Some(stream) = stream_callback_rx.recv().await {
                tracing::debug!(
                    "[Server] Received stream {} in custom callback",
                    stream.id()
                );
                // Spawn a new task for each stream to handle it asynchronously
                let stream_clone = Arc::clone(&stream);
                let callback_clone = Arc::clone(&callback);
                let stream_id = stream_clone.id();
                let stream_span =
                    info_span!("anytls.stream.callback", session_id = session_id, stream_id);
                tokio::spawn(
                    async move {
                        callback_clone(stream_clone);
                    }
                    .instrument(stream_span),
                );
            }
        });
    } else {
        // Use default TCP proxy handler if no callback is provided
        tracing::debug!("[Server] Using default TCP proxy handler");
        let session_for_handler = Arc::clone(&session);
        tokio::spawn(async move {
            while let Some(stream) = stream_callback_rx.recv().await {
                tracing::debug!(
                    "[Server] Received stream {} for default handler",
                    stream.id()
                );
                let stream_clone = Arc::clone(&stream);
                let session_clone = Arc::clone(&session_for_handler);
                // Create a new handler instance for each stream (TcpProxyHandler is small and stateless)
                let handler = match outbound_proxy.as_ref() {
                    Some(proxy) => TcpProxyHandler::with_outbound_proxy(Arc::clone(proxy)),
                    None => TcpProxyHandler::new(),
                };
                let stream_id = stream_clone.id();
                let stream_span = info_span!(
                    "anytls.stream.proxy",
                    session_id = session_clone.id(),
                    stream_id
                );
                tokio::spawn(
                    async move {
                        if let Err(e) = handler
                            .handle_stream(stream_clone.clone(), session_clone.clone())
                            .await
                        {
                            tracing::error!("[Proxy] Handler error: {}", e);
                        }
                        // Deregister the stream regardless of how the handler
                        // ended (TCP relay, UDP association, or early error),
                        // so the session can become idle again.
                        session_clone.finish_stream(stream_clone.id()).await;
                    }
                    .instrument(stream_span),
                );
            }
        });
    }

    // Start receive loop
    tracing::debug!("[Server] Starting receive loop");
    let session_clone = Arc::clone(&session);
    let recv_span = info_span!(
        "anytls.session.recv_loop",
        session_id = session_clone.id(),
        peer_addr = %peer_addr
    );
    let recv_handle = tokio::spawn(
        async move {
            tracing::debug!("[Server] recv_loop task spawned");
            let r = session_clone.recv_loop().await;
            crate::session::log_transport_exit("recv_loop", r);
        }
        .instrument(recv_span),
    );

    // Start stream data processing
    tracing::debug!("[Server] Starting stream data processing");
    let session_clone = Arc::clone(&session);
    let process_span = info_span!(
        "anytls.session.process_stream_data",
        session_id = session_clone.id(),
        peer_addr = %peer_addr
    );
    let process_handle = tokio::spawn(
        async move {
            tracing::debug!("[Server] process_stream_data task spawned");
            let r = session_clone.process_stream_data().await;
            crate::session::log_transport_exit("process_stream_data", r);
        }
        .instrument(process_span),
    );

    // Supervise the transport pair: if either half exits, close the session
    // and let the sibling unwind instead of lingering as a zombie.
    let supervisor_session = Arc::clone(&session);
    tokio::spawn(async move {
        crate::session::supervise_transport(&supervisor_session, recv_handle, process_handle).await;
    });

    tracing::debug!("[Server] Connection handler setup complete");

    // Wait for connection to close
    // The connection will be managed by the spawned tasks
    // In a production implementation, we'd wait for the session to close

    Ok(())
}
