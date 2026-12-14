//! Session reuse: after a proxy stream finishes (FIN lifecycle), the session
//! must return to the pool and be reused by the next connection instead of
//! triggering a fresh TCP+TLS+auth handshake.

mod common;

use anyhow::Result;
use common::{TestConfig, create_test_client, create_test_server};
use std::net::TcpListener;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener as TokioTcpListener;
use tokio::time::{Duration, sleep};

fn available_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral port")
        .local_addr()
        .expect("get local addr")
        .port()
}

#[tokio::test]
async fn test_session_reused_after_stream_finishes() -> Result<()> {
    let _ = tracing_subscriber::fmt::try_init();

    let server_port = available_port();
    let echo_port = available_port();

    let config = TestConfig {
        server_addr: format!("127.0.0.1:{server_port}"),
        client_listen: format!("127.0.0.1:{}", available_port()),
        password: "reuse_password".to_string(),
    };

    // Echo upstream: read until EOF, echo everything back, close.
    let echo_listener = TokioTcpListener::bind(("127.0.0.1", echo_port)).await?;
    let echo_task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = echo_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 1024];
                loop {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if socket.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = socket.shutdown().await;
            });
        }
    });

    let server = create_test_server(&config).await?;
    let server_clone = Arc::clone(&server);
    let server_addr = config.server_addr.clone();
    let _server_task = tokio::spawn(async move {
        if let Err(e) = server_clone.listen(&server_addr).await {
            tracing::error!("[Test] Server error: {}", e);
        }
    });
    sleep(Duration::from_millis(300)).await;

    let client = create_test_client(&config).await?;

    // --- First proxy stream ---
    let (stream1, session1) = client
        .create_proxy_stream(("127.0.0.1".to_string(), echo_port))
        .await?;
    let first_session_id = session1.id();

    stream1
        .send_data(bytes::Bytes::from_static(b"ping"))
        .await?;
    let mut buf = vec![0u8; 16];
    let n = {
        let mut reader = stream1.reader().lock().await;
        tokio::time::timeout(Duration::from_secs(5), reader.read(&mut buf)).await??
    };
    assert_eq!(&buf[..n], b"ping");

    // Finish the stream exactly like the SOCKS5/HTTP handlers do.
    stream1.send_fin().await?;
    session1.finish_stream(stream1.id()).await;
    client.release_session(session1.clone()).await;
    assert!(!session1.has_active_streams());

    // --- Second proxy stream: must reuse the pooled session ---
    let (stream2, session2) = client
        .create_proxy_stream(("127.0.0.1".to_string(), echo_port))
        .await?;
    assert_eq!(
        session1.id(),
        session2.id(),
        "second stream must reuse the pooled session (no new handshake)"
    );
    assert_eq!(first_session_id, session2.id());

    stream2
        .send_data(bytes::Bytes::from_static(b"pong"))
        .await?;
    let mut buf = vec![0u8; 16];
    let n = {
        let mut reader = stream2.reader().lock().await;
        tokio::time::timeout(Duration::from_secs(5), reader.read(&mut buf)).await??
    };
    assert_eq!(&buf[..n], b"pong");

    stream2.send_fin().await?;
    session2.finish_stream(stream2.id()).await;

    // Session must be considered idle again (counter back to zero).
    assert!(!session2.has_active_streams());

    echo_task.abort();
    Ok(())
}
