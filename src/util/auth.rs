//! Authentication utilities for AnyTLS protocol

use crate::padding::PaddingFactory;
use crate::util::{AnyTlsError, Result};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Size of the password digest sent during authentication.
pub const PASSWORD_DIGEST_SIZE: usize = 32;
/// Size of the fixed AnyTLS auth header: password digest + 2-byte padding length.
pub const AUTH_HEADER_SIZE: usize = PASSWORD_DIGEST_SIZE + 2;

/// Compute SHA256 hash of password
pub fn hash_password(password: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(password.as_bytes());
    hasher.finalize().into()
}

/// Authenticate a client connection (server side)
///
/// Reads authentication data from the connection:
/// - SHA256(password) (32 bytes)
/// - padding0_length (2 bytes, big-endian)
/// - padding0 (variable length)
pub async fn authenticate_client<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    expected_password_hash: &[u8; 32],
    _padding_factory: &Arc<PaddingFactory>,
) -> Result<()> {
    // Read SHA256(password)
    let mut password_hash = [0u8; 32];
    reader.read_exact(&mut password_hash).await?;

    // Verify password (constant-time to avoid timing side channels)
    if password_hash.ct_eq(expected_password_hash).unwrap_u8() != 1 {
        return Err(AnyTlsError::AuthenticationFailed);
    }

    // Read padding0_length
    let mut padding_len_bytes = [0u8; 2];
    reader.read_exact(&mut padding_len_bytes).await?;
    let padding_len = u16::from_be_bytes(padding_len_bytes) as usize;

    // Read padding0
    if padding_len > 0 {
        let mut padding = vec![0u8; padding_len];
        reader.read_exact(&mut padding).await?;
        // Padding is discarded
    }

    Ok(())
}

/// Send authentication data (client side)
///
/// Writes authentication data to the connection:
/// - SHA256(password) (32 bytes)
/// - padding0_length (2 bytes, big-endian)
/// - padding0 (variable length)
pub async fn send_authentication<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    password_hash: &[u8; 32],
    padding_factory: &Arc<PaddingFactory>,
) -> Result<()> {
    // Get padding0 length from padding scheme
    let padding_sizes = padding_factory.generate_record_payload_sizes(0);
    let padding_len = padding_sizes.first().copied().unwrap_or(0);

    // Ensure padding_len is non-negative
    let padding_len = if padding_len < 0 {
        0u16
    } else {
        padding_len as u16
    };

    // The whole auth header (SHA256(password) + padding0_length + padding0)
    // MUST be written in a single write so it is emitted as one TLS record.
    // The reference (sing-box) server reads the first record once and parses
    // the entire header from it; splitting across records makes it hit EOF
    // while reading the padding length and reject the connection.
    let mut header = Vec::with_capacity(AUTH_HEADER_SIZE + padding_len as usize);
    header.extend_from_slice(password_hash);
    header.extend_from_slice(&padding_len.to_be_bytes());
    if padding_len > 0 {
        header.resize(header.len() + padding_len as usize, 0u8);
    }

    writer.write_all(&header).await?;
    writer.flush().await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::padding::PaddingFactory;
    use tokio::io::duplex;

    #[tokio::test]
    async fn test_authentication_success() {
        let password = "test_password";
        let password_hash = hash_password(password);

        let (mut client, mut server) = duplex(1024);
        let padding = PaddingFactory::default();

        // Client sends authentication
        send_authentication(&mut client, &password_hash, &padding)
            .await
            .unwrap();

        // Server authenticates
        authenticate_client(&mut server, &password_hash, &padding)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_authentication_failure() {
        let password = "test_password";
        let password_hash = hash_password(password);
        let wrong_hash = hash_password("wrong_password");

        let (mut client, mut server) = duplex(1024);
        let padding = PaddingFactory::default();

        // Client sends authentication with correct password
        send_authentication(&mut client, &password_hash, &padding)
            .await
            .unwrap();

        // Server authenticates with wrong password - should fail
        let result = authenticate_client(&mut server, &wrong_hash, &padding).await;
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            AnyTlsError::AuthenticationFailed
        ));
    }

    /// The reference (sing-box) server parses the whole auth header from the
    /// *first* TLS record, so the client must emit it in a single write.
    #[tokio::test]
    async fn test_authentication_sent_in_single_write() {
        use std::io;
        use std::pin::Pin;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Context, Poll};
        use tokio::io::AsyncWrite;

        struct CountingWriter {
            written: Vec<u8>,
            write_calls: AtomicUsize,
        }

        impl AsyncWrite for CountingWriter {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let this = self.get_mut();
                this.write_calls.fetch_add(1, Ordering::SeqCst);
                this.written.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let password_hash = hash_password("single-write-test");
        let padding = PaddingFactory::default();
        let expected_padding_len = padding
            .generate_record_payload_sizes(0)
            .first()
            .copied()
            .unwrap_or(0)
            .max(0) as usize;

        let mut writer = CountingWriter {
            written: Vec::new(),
            write_calls: AtomicUsize::new(0),
        };
        send_authentication(&mut writer, &password_hash, &padding)
            .await
            .unwrap();

        assert_eq!(
            writer.write_calls.load(Ordering::SeqCst),
            1,
            "auth header must be emitted in a single write (one TLS record)"
        );
        assert_eq!(
            writer.written.len(),
            AUTH_HEADER_SIZE + expected_padding_len
        );
        assert_eq!(&writer.written[..32], &password_hash[..]);
    }

    #[tokio::test]
    async fn test_hash_password() {
        let hash1 = hash_password("test");
        let hash2 = hash_password("test");
        let hash3 = hash_password("different");

        assert_eq!(hash1, hash2);
        assert_ne!(hash1, hash3);
    }
}
