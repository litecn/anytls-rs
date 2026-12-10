//! Regression test for auth-padding alignment.
//!
//! `read_auth_prefix` already consumes the 32-byte password digest *and* the
//! 2-byte padding length. The server must therefore read the padding length
//! back from the prefix it already has, not read 2 more bytes off the stream.
//! Reading them again left `padding_len - 2` zero bytes in the stream, which
//! the frame codec then mis-parsed as bogus Waste frames. With the built-in
//! `0=30-30` scheme this was invisible (30 - 2 = 28 is a multiple of the 7-byte
//! frame header), but a randomized `0=30-300` scheme stalled most connections.
//!
//! This test pins the client's first padding to 31 (31 - 2 = 29, not a multiple
//! of 7), so it fails against the buggy server and passes after the fix.

mod common;

use anyhow::Result;
use anytls_rs::client::{Client, SessionPoolConfig};
use anytls_rs::padding::PaddingFactory;
use anytls_rs::server::Server;
use anytls_rs::util::tls;
use common::TestConfig;
use std::net::{Ipv4Addr, TcpListener};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Duration, sleep, timeout};

fn available_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral port")
        .local_addr()
        .expect("get local addr")
        .port()
}

async fn roundtrip_with_client_padding(client_scheme: &[u8]) -> Result<()> {
    let server_port = available_port();
    let client_port = available_port();
    let http_port = available_port();

    let config = TestConfig {
        server_addr: format!("127.0.0.1:{server_port}"),
        client_listen: format!("127.0.0.1:{client_port}"),
        password: "auth_padding_password".to_string(),
    };

    // Upstream HTTP server that returns a fixed body.
    let http_listener = tokio::net::TcpListener::bind(("127.0.0.1", http_port)).await?;
    let http_task = tokio::spawn(async move {
        if let Ok((mut socket, _)) = http_listener.accept().await {
            let mut buf = vec![0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let response =
                b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nHello AnyTLS";
            let _ = socket.write_all(response).await;
            let _ = socket.shutdown().await;
        }
    });

    // Server uses the default scheme; the auth padding length is dictated by
    // the client, so the server must drain whatever the client actually sent.
    let server_config = tls::create_server_config()?;
    let tls_acceptor = Arc::new(tokio_rustls::TlsAcceptor::from(server_config));
    let server = Arc::new(Server::new(
        &config.password,
        tls_acceptor,
        PaddingFactory::default(),
        None,
    ));
    let server_clone = Arc::clone(&server);
    let server_addr = config.server_addr.clone();
    let server_task = tokio::spawn(async move {
        if let Err(e) = server_clone.listen(&server_addr).await {
            tracing::error!("[Test] Server error: {}", e);
        }
    });
    sleep(Duration::from_millis(300)).await;

    // Client with the custom (misaligned) auth padding scheme.
    let client_config = tls::create_client_config()?;
    let tls_connector = Arc::new(tokio_rustls::TlsConnector::from(client_config));
    let padding = Arc::new(PaddingFactory::new(client_scheme).map_err(anyhow::Error::msg)?);
    let server_name =
        tokio_rustls::rustls::pki_types::ServerName::IpAddress(Ipv4Addr::LOCALHOST.into());
    let client = Arc::new(Client::with_pool_config(
        &config.password,
        config.server_addr.clone(),
        server_name,
        tls_connector,
        padding,
        SessionPoolConfig::default(),
    ));
    let client_clone = Arc::clone(&client);
    let socks_addr = config.client_listen.clone();
    let socks_task = tokio::spawn(async move {
        if let Err(e) =
            anytls_rs::client::start_socks5_server(&socks_addr, client_clone).await
        {
            tracing::error!("[Test] SOCKS5 error: {}", e);
        }
    });
    sleep(Duration::from_millis(500)).await;

    let connect = async {
        let mut stream = TcpStream::connect(&config.client_listen).await?;
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut method_resp = [0u8; 2];
        stream.read_exact(&mut method_resp).await?;
        let mut request = vec![0x05, 0x01, 0x00, 0x01];
        request.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
        request.extend_from_slice(&http_port.to_be_bytes());
        stream.write_all(&request).await?;
        let mut reply = [0u8; 10];
        stream.read_exact(&mut reply).await?;
        anyhow::ensure!(reply[1] == 0x00, "SOCKS5 connect failed: {}", reply[1]);
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await?;
        let mut buf = Vec::new();
        let mut temp = [0u8; 1024];
        loop {
            let n = stream.read(&mut temp).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&temp[..n]);
            if String::from_utf8_lossy(&buf).contains("Hello AnyTLS") {
                break;
            }
        }
        anyhow::ensure!(
            String::from_utf8_lossy(&buf).contains("Hello AnyTLS"),
            "expected proxied response, got: {}",
            String::from_utf8_lossy(&buf)
        );
        Ok::<(), anyhow::Error>(())
    };

    let result = timeout(Duration::from_secs(8), connect).await;

    socks_task.abort();
    let _ = socks_task.await;
    server_task.abort();
    let _ = server_task.await;
    http_task.abort();
    let _ = http_task.await;

    result.map_err(|_| anyhow::anyhow!("connection stalled (auth padding misaligned)"))?
}

#[tokio::test]
async fn auth_padding_31_roundtrips() -> Result<()> {
    // 31 - 2 = 29 is NOT a multiple of the 7-byte frame header: the buggy
    // server left 29 stray zero bytes and stalled.
    roundtrip_with_client_padding(b"stop=8\n0=31-31\n1=100-400").await
}

#[tokio::test]
async fn auth_padding_30_roundtrips() -> Result<()> {
    // The historically-working case (30 - 2 = 28 = 4 * 7).
    roundtrip_with_client_padding(b"stop=8\n0=30-30\n1=100-400").await
}

#[tokio::test]
async fn auth_padding_299_roundtrips() -> Result<()> {
    // 299 - 2 = 297 is NOT a multiple of 7.
    roundtrip_with_client_padding(b"stop=8\n0=299-299\n1=100-400").await
}
