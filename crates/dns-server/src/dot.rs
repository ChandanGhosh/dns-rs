//! DNS-over-TLS listener (RFC 7858).

use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::pipeline::{PipelineHandle, Transport};
use crate::ratelimit::ConnectionLimiter;
use crate::tcp;
use dns_proto::buffer_pool::BufferPool;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn run(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    pipeline: PipelineHandle,
    shutdown: CancellationToken,
    connections: Arc<Semaphore>,
    per_ip: Arc<ConnectionLimiter>,
) -> std::io::Result<()> {
    run_with_handshake_timeout(
        listener,
        acceptor,
        pipeline,
        shutdown,
        connections,
        per_ip,
        HANDSHAKE_TIMEOUT,
    )
    .await
}

async fn run_with_handshake_timeout(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    pipeline: PipelineHandle,
    shutdown: CancellationToken,
    connections: Arc<Semaphore>,
    per_ip: Arc<ConnectionLimiter>,
    handshake_timeout: Duration,
) -> std::io::Result<()> {
    let pool = BufferPool::default();
    let mut backoff = tcp::ACCEPT_BACKOFF_MIN;
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            result = listener.accept() => {
                match result {
                    Ok((stream, client)) => {
                        backoff = tcp::ACCEPT_BACKOFF_MIN;
                        if let Err(err) = stream.set_nodelay(true) {
                            warn!(%err, "failed to set TCP_NODELAY");
                        }
                        let Some(per_ip_permit) = per_ip.try_acquire(client.ip()) else {
                            debug!(%client, "per-IP connection limit reached");
                            continue;
                        };
                        let permit = tokio::select! {
                            _ = shutdown.cancelled() => break,
                            permit = Arc::clone(&connections).acquire_owned() => {
                                match permit {
                                    Ok(permit) => permit,
                                    Err(_) => break,
                                }
                            }
                        };
                        let acceptor = acceptor.clone();
                        let pipeline = pipeline.clone();
                        let pool = pool.clone();
                        let conn_shutdown = shutdown.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _per_ip_permit = per_ip_permit;
                            let stream = match tokio::time::timeout(
                                handshake_timeout,
                                acceptor.accept(stream),
                            )
                            .await
                            {
                                Ok(Ok(stream)) => stream,
                                Ok(Err(error)) => {
                                    debug!(%client, %error, "DoT handshake failed");
                                    return;
                                }
                                Err(_) => {
                                    debug!(%client, "DoT handshake timed out");
                                    return;
                                }
                            };
                            tcp::serve_connection(
                                stream,
                                client,
                                pipeline,
                                Transport::Tls,
                                pool,
                                conn_shutdown,
                            )
                            .await;
                        });
                    }
                    Err(error) => {
                        debug!(%error, "DoT accept error");
                        if !tcp::sleep_accept_backoff(&shutdown, &mut backoff).await {
                            break;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use dns_config::Config;
    use rustls::pki_types::PrivateKeyDer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Semaphore;
    use tokio::time::timeout;
    use tokio_rustls::TlsAcceptor;
    use tokio_util::sync::CancellationToken;

    use super::run_with_handshake_timeout;
    use crate::pipeline::PipelineHandle;

    async fn listener_with_short_handshake() -> (std::net::SocketAddr, CancellationToken) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("address");
        let shutdown = CancellationToken::new();
        let pipeline = PipelineHandle::new(Arc::new(Config::default()));
        let server_shutdown = shutdown.clone();
        tokio::spawn(async move {
            run_with_handshake_timeout(
                listener,
                acceptor(),
                pipeline,
                server_shutdown,
                Arc::new(Semaphore::new(4)),
                Arc::new(crate::ratelimit::ConnectionLimiter::new(4)),
                Duration::from_millis(80),
            )
            .await
            .expect("DoT listener");
        });
        (addr, shutdown)
    }

    fn acceptor() -> TlsAcceptor {
        let certified =
            rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("certificate");
        let certificates = vec![certified.cert.der().clone()];
        let key = PrivateKeyDer::try_from(certified.key_pair.serialize_der()).expect("key");
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(certificates, key)
            .expect("server config");
        TlsAcceptor::from(Arc::new(config))
    }

    async fn assert_closed(stream: &mut TcpStream) {
        let mut byte = [0u8; 1];
        timeout(Duration::from_secs(2), async {
            loop {
                if stream.read(&mut byte).await.expect("read") == 0 {
                    break;
                }
            }
        })
        .await
        .expect("connection closed after a failed handshake");
    }

    #[tokio::test]
    async fn failed_handshake_closes_the_connection() {
        let (addr, shutdown) = listener_with_short_handshake().await;
        let mut client = TcpStream::connect(addr).await.expect("connect");
        client
            .write_all(b"not a TLS ClientHello")
            .await
            .expect("write garbage");
        assert_closed(&mut client).await;
        shutdown.cancel();
    }

    #[tokio::test]
    async fn stalled_handshake_times_out() {
        let (addr, shutdown) = listener_with_short_handshake().await;
        let mut client = TcpStream::connect(addr).await.expect("connect");
        assert_closed(&mut client).await;
        shutdown.cancel();
    }
}
