//! Upstream DNS transports used by the iterative resolver.

mod https;
mod limits;
mod tcp;
mod tls;
mod udp;

pub use https::HttpsClient;
pub use tcp::TcpClient;
pub use tls::TlsClient;
pub use udp::UdpClient;

use std::fmt;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout_at;

/// An upstream DNS transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Transport {
    /// Classic DNS over UDP.
    Udp,
    /// DNS over TCP.
    Tcp,
    /// DNS over TLS (RFC 7858).
    Tls,
    /// DNS over HTTPS (RFC 8484).
    Https,
    /// DNS over QUIC (RFC 9250).
    Quic,
}

impl fmt::Display for Transport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::Tls => "tls",
            Self::Https => "https",
            Self::Quic => "quic",
        };
        formatter.write_str(name)
    }
}

/// Upstream exchange result
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ClientError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("timeout")]
    Timeout,
    #[error("unexpected reply")]
    UnexpectedReply,
    #[error("truncated")]
    Truncated,
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("HTTP error: {0}")]
    Http(String),
}

/// Write one length-prefixed DNS message and read the length-prefixed reply.
///
/// Shared by the stream transports (TCP and TLS) so framing and timeout
/// behavior stay identical.
pub(crate) async fn exchange<S>(
    stream: &mut S,
    query: &[u8],
    dur: Duration,
) -> Result<Vec<u8>, ClientError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // One deadline for the whole exchange: write, length read, and body read
    // share it instead of each getting a full timeout of their own.
    let deadline = tokio::time::Instant::now() + dur;
    let mut out = Vec::with_capacity(query.len() + 2);
    out.push((query.len() >> 8) as u8);
    out.push(query.len() as u8);
    out.extend_from_slice(query);
    timeout_at(deadline, stream.write_all(&out))
        .await
        .map_err(|_| ClientError::Timeout)??;

    let mut lenbuf = [0u8; 2];
    timeout_at(deadline, stream.read_exact(&mut lenbuf))
        .await
        .map_err(|_| ClientError::Timeout)??;
    let len = usize::from(u16::from_be_bytes(lenbuf));
    if len == 0 {
        return Err(ClientError::Truncated);
    }
    let mut response = vec![0u8; len];
    timeout_at(deadline, stream.read_exact(&mut response))
        .await
        .map_err(|_| ClientError::Timeout)??;
    Ok(response)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::{ClientError, exchange};

    #[tokio::test]
    async fn exchange_rejects_a_zero_length_response() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let address = listener.local_addr().expect("local address");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut length = [0u8; 2];
            stream
                .read_exact(&mut length)
                .await
                .expect("request length");
            let mut body = vec![0u8; usize::from(u16::from_be_bytes(length))];
            stream.read_exact(&mut body).await.expect("request body");
            stream.write_all(&[0, 0]).await.expect("zero length reply");
        });

        let mut stream = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect loopback");
        let error = exchange(&mut stream, &[1, 2, 3, 4], Duration::from_secs(2))
            .await
            .expect_err("zero length reply");
        assert!(matches!(error, ClientError::Truncated), "{error}");
        server.await.expect("server task");
    }
}
