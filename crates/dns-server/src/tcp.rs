use std::io::IoSlice;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::pipeline::{PipelineHandle, Transport};
use dns_proto::buffer_pool::BufferPool;

/// First pause after a failed `accept`, doubling up to the cap below. Without
/// it, a persistent error such as EMFILE spins the listener loop at full CPU.
pub(crate) const ACCEPT_BACKOFF_MIN: Duration = Duration::from_millis(10);

/// Longest pause between `accept` retries after repeated failures.
pub(crate) const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(1);

/// Pause before retrying a failed `accept`, growing `backoff` toward the cap.
///
/// Returns `false` when `shutdown` fires during the pause, so the caller
/// should break its loop instead of accepting again.
pub(crate) async fn sleep_accept_backoff(
    shutdown: &CancellationToken,
    backoff: &mut Duration,
) -> bool {
    tokio::select! {
        _ = shutdown.cancelled() => false,
        _ = tokio::time::sleep(*backoff) => {
            *backoff = (*backoff * 2).min(ACCEPT_BACKOFF_MAX);
            true
        }
    }
}

/// Non-consuming readability probe used to notice a client disconnect while a
/// query is still resolving.
///
/// The explicit `impl Future + Send` return type is required: an `async fn` in
/// a trait does not promise that the returned future is `Send`, but this
/// future is awaited inside a spawned connection task.
#[allow(clippy::manual_async_fn)]
pub trait Probe {
    fn probe(&self) -> impl std::future::Future<Output = std::io::Result<usize>> + Send;
}

#[allow(clippy::manual_async_fn)]
impl Probe for TcpStream {
    fn probe(&self) -> impl std::future::Future<Output = std::io::Result<usize>> + Send {
        async move {
            let mut byte = [0u8; 1];
            self.peek(&mut byte).await
        }
    }
}

#[allow(clippy::manual_async_fn)]
impl Probe for tokio_rustls::server::TlsStream<TcpStream> {
    fn probe(&self) -> impl std::future::Future<Output = std::io::Result<usize>> + Send {
        async move {
            let mut byte = [0u8; 1];
            self.get_ref().0.peek(&mut byte).await
        }
    }
}

pub async fn run(
    listener: TcpListener,
    pipeline: PipelineHandle,
    shutdown: CancellationToken,
    connections: Arc<Semaphore>,
) -> std::io::Result<()> {
    let pool = BufferPool::default();
    let mut backoff = ACCEPT_BACKOFF_MIN;
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            result = listener.accept() => {
                match result {
                    Ok((stream, client)) => {
                        backoff = ACCEPT_BACKOFF_MIN;
                        if let Err(err) = stream.set_nodelay(true) {
                            warn!(%err, "failed to set TCP_NODELAY");
                        }
                        // Wait for a connection slot before spawning. This
                        // applies backpressure to the accept queue instead of
                        // letting idle clients grow unbounded tasks.
                        let permit = tokio::select! {
                            _ = shutdown.cancelled() => break,
                            permit = Arc::clone(&connections).acquire_owned() => {
                                match permit {
                                    Ok(permit) => permit,
                                    Err(_) => break,
                                }
                            }
                        };
                        let pipeline = pipeline.clone();
                        let pool = pool.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            serve_connection(stream, client, pipeline, Transport::Tcp, pool).await;
                        });
                    }
                    Err(err) => {
                        debug!(%err, "TCP accept error");
                        if !sleep_accept_backoff(&shutdown, &mut backoff).await {
                            break;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Per-message read window: the length prefix and the message body must both
/// arrive inside the same window, so a client cannot hold a connection (and
/// its permit) indefinitely by dripping bytes across two separate timeouts.
const READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Write window for one response. A client that receives but never ACKs can
/// otherwise park the write forever while holding its connection permit.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum message that fits a 2-byte length prefix.
const MAX_TCP_MESSAGE: usize = u16::MAX as usize;

/// Write a 2-byte length prefix followed by `body` as two vectored slices.
///
/// The response is written straight from the pipeline's buffer instead of
/// being copied into a fixed-size frame buffer, so a message at the protocol
/// maximum is framable without extra capacity.
///
/// # Arguments
///
/// * `stream` - Destination stream
/// * `prefix` - Big-endian message length
/// * `body` - Encoded DNS message
///
/// # Errors
///
/// Returns an error when the stream fails or accepts zero bytes.
async fn write_framed<W>(stream: &mut W, prefix: [u8; 2], body: &[u8]) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let mut bufs = [IoSlice::new(&prefix), IoSlice::new(body)];
    let mut remaining: &mut [IoSlice<'_>] = &mut bufs;
    while !remaining.is_empty() {
        let written = stream.write_vectored(remaining).await?;
        if written == 0 {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        IoSlice::advance_slices(&mut remaining, written);
    }
    Ok(())
}

/// Serve length-prefixed DNS messages on one connection until it closes.
pub async fn serve_connection<S>(
    stream: S,
    client: SocketAddr,
    pipeline: PipelineHandle,
    transport: Transport,
    pool: BufferPool,
) where
    S: AsyncRead + AsyncWrite + Unpin + Probe,
{
    serve_connection_with_timeouts(
        stream,
        client,
        pipeline,
        transport,
        pool,
        READ_TIMEOUT,
        WRITE_TIMEOUT,
        MAX_TCP_MESSAGE,
    )
    .await
}

/// Serve one connection with custom deadlines and framing limit.
#[allow(clippy::too_many_arguments)]
async fn serve_connection_with_timeouts<S>(
    mut stream: S,
    client: SocketAddr,
    pipeline: PipelineHandle,
    transport: Transport,
    pool: BufferPool,
    read_timeout: Duration,
    write_timeout: Duration,
    max_message: usize,
) where
    S: AsyncRead + AsyncWrite + Unpin + Probe,
{
    loop {
        // One pooled buffer per message, released back to the pool when this
        // iteration ends or the connection returns early.
        let mut buf = pool.get();
        // One deadline covers the whole message: length prefix + body.
        let len = match tokio::time::timeout(read_timeout, async {
            let mut lenbuf = [0u8; 2];
            stream.read_exact(&mut lenbuf).await?;
            let len = usize::from(u16::from_be_bytes(lenbuf));
            if len > 0 {
                stream.read_exact(&mut buf[0..len]).await?;
            }
            Ok::<usize, std::io::Error>(len)
        })
        .await
        {
            Ok(Ok(len)) => len,
            Ok(Err(_)) => break,
            Err(_) => break,
        };
        if len == 0 {
            break;
        }

        // While the query resolves, watch the socket without consuming data.
        // EOF means the client is gone, so the upstream subquery tree can be
        // dropped. A readable socket means the client pipelined another query;
        // in that case stop probing and let the current query finish.
        let cancel = CancellationToken::new();
        let mut handle =
            Box::pin(pipeline.handle_with_cancel(&buf[..len], client, transport, cancel.clone()));
        let mut probing = true;
        let response = loop {
            if !probing {
                break handle.await;
            }
            tokio::select! {
                biased;
                response = &mut handle => break response,
                result = stream.probe() => {
                    match result {
                        Ok(0) => {
                            debug!(%client, "client closed while a query was in flight");
                            cancel.cancel();
                            return;
                        }
                        Ok(_) => probing = false,
                        Err(error) => {
                            debug!(%client, %error, "client probe failed");
                            cancel.cancel();
                            return;
                        }
                    }
                }
            }
        };
        let Some(response) = response else {
            break;
        };
        if response.len() > max_message {
            // A message larger than a 2-byte length prefix cannot be framed.
            // Send a TC-marked question-only stub so the client retries via a
            // transport that handles the answer, instead of desyncing the
            // stream when the tail is re-read as a new length prefix.
            debug!(%client, "response exceeds the TCP message limit");
            let truncation = match dns_proto::decode(&response) {
                Ok(mut message) => {
                    message.answers.clear();
                    message.authorities.clear();
                    message.additionals.clear();
                    message.metadata.truncation = true;
                    dns_proto::encode(&message).ok()
                }
                Err(_) => None,
            };
            let Some(truncation) = truncation else { break };
            let Ok(length) = u16::try_from(truncation.len()) else {
                break;
            };
            if tokio::time::timeout(
                write_timeout,
                write_framed(&mut stream, length.to_be_bytes(), &truncation),
            )
            .await
            .is_err()
            {
                debug!(%client, "TCP write timed out");
            }
            break;
        }
        let Ok(length) = u16::try_from(response.len()) else {
            break;
        };
        if tokio::time::timeout(
            write_timeout,
            write_framed(&mut stream, length.to_be_bytes(), &response),
        )
        .await
        .is_err()
        {
            debug!(%client, "TCP write timed out");
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::{self, ErrorKind};
    use std::net::{SocketAddr, UdpSocket as StdUdpSocket};
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};
    use std::time::Duration;

    use dns_config::{Config, ForwardTarget, ForwardZoneConfig};
    use dns_proto::RecordType;
    use dns_proto::buffer_pool::BufferPool;
    use dns_testutil::{query_bytes, query_with_id};
    use rustls::pki_types::{PrivateKeyDer, ServerName};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::{sleep, timeout};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    use tokio_util::sync::CancellationToken;

    use super::{
        ACCEPT_BACKOFF_MAX, ACCEPT_BACKOFF_MIN, MAX_TCP_MESSAGE, Probe,
        serve_connection_with_timeouts, sleep_accept_backoff, write_framed,
    };
    use crate::pipeline::{PipelineHandle, Transport};

    fn client() -> SocketAddr {
        "127.0.0.1:53000".parse().expect("client address")
    }

    #[tokio::test]
    async fn accept_backoff_grows_to_the_cap_and_honours_shutdown() {
        let shutdown = CancellationToken::new();
        let mut backoff = ACCEPT_BACKOFF_MIN;

        assert!(sleep_accept_backoff(&shutdown, &mut backoff).await);
        assert_eq!(backoff, ACCEPT_BACKOFF_MIN * 2, "backoff doubles");

        backoff = ACCEPT_BACKOFF_MAX;
        assert!(sleep_accept_backoff(&shutdown, &mut backoff).await);
        assert_eq!(backoff, ACCEPT_BACKOFF_MAX, "backoff is capped");

        shutdown.cancel();
        assert!(
            !sleep_accept_backoff(&shutdown, &mut backoff).await,
            "shutdown interrupts the pause"
        );
    }

    fn pipeline(local_data: &[String]) -> PipelineHandle {
        let mut config = Config::default();
        config.server.dnssec_validation = false;
        config.local_data = local_data.to_vec();
        PipelineHandle::new(Arc::new(config))
    }

    fn framed(query: &dns_proto::Message) -> Vec<u8> {
        let wire = dns_proto::encode(query).expect("encode query");
        let mut out = Vec::with_capacity(wire.len() + 2);
        out.extend_from_slice(&(wire.len() as u16).to_be_bytes());
        out.extend_from_slice(&wire);
        out
    }

    fn responses(wire: &[u8]) -> Vec<Vec<u8>> {
        let mut result = Vec::new();
        let mut offset = 0;
        while offset < wire.len() {
            assert!(offset + 2 <= wire.len(), "truncated frame header");
            let len = usize::from(u16::from_be_bytes([wire[offset], wire[offset + 1]]));
            offset += 2;
            assert!(offset + len <= wire.len(), "truncated frame body");
            result.push(wire[offset..offset + len].to_vec());
            offset += len;
        }
        result
    }

    async fn serve_scripted(stream: ScriptedStream, pipeline: PipelineHandle) {
        timeout(
            Duration::from_secs(2),
            serve_connection_with_timeouts(
                stream,
                client(),
                pipeline,
                Transport::Tcp,
                BufferPool::default(),
                Duration::from_millis(200),
                Duration::from_millis(200),
                MAX_TCP_MESSAGE,
            ),
        )
        .await
        .expect("connection handler stops");
    }

    async fn tls_streams() -> (
        tokio_rustls::server::TlsStream<TcpStream>,
        tokio_rustls::client::TlsStream<TcpStream>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("address");
        let certified =
            rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("certificate");
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(certified.cert.der().clone())
            .expect("root certificate");
        let mut server = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![certified.cert.der().clone()],
                PrivateKeyDer::try_from(certified.key_pair.serialize_der()).expect("private key"),
            )
            .expect("server config");
        // A post-handshake session ticket is application data the client has
        // not read yet. Dropping that socket can reset the connection on macOS,
        // which would mask the EOF this fixture is trying to produce.
        server.send_tls13_tickets = 0;
        let client_config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        let acceptor = TlsAcceptor::from(Arc::new(server));
        let connector = TlsConnector::from(Arc::new(client_config));
        let name = ServerName::try_from("localhost").expect("server name");
        let connecting = tokio::spawn(async move {
            let stream = TcpStream::connect(addr).await.expect("connect");
            connector
                .connect(name, stream)
                .await
                .expect("client handshake")
        });
        let (stream, _) = listener.accept().await.expect("accept");
        let server = acceptor.accept(stream).await.expect("server handshake");
        (server, connecting.await.expect("client task"))
    }

    #[tokio::test]
    async fn probe_reports_eof_without_consuming_data() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("address");
        let accept = tokio::spawn(async move { listener.accept().await.expect("accept").0 });

        let mut client = TcpStream::connect(addr).await.expect("connect");
        let mut server = accept.await.expect("accept task");

        assert!(
            tokio::time::timeout(Duration::from_millis(50), server.probe())
                .await
                .is_err(),
            "probe must wait when the peer is idle"
        );

        client.write_all(b"x").await.expect("write");
        assert_eq!(server.probe().await.expect("probe data"), 1);

        let mut byte = [0u8; 1];
        server.read_exact(&mut byte).await.expect("read");
        assert_eq!(byte, [b'x']);

        drop(client);
        assert_eq!(server.probe().await.expect("probe eof"), 0);
    }

    #[tokio::test]
    async fn write_framed_accepts_a_full_size_message() {
        let body = vec![0xabu8; u16::MAX as usize];
        let mut out = Vec::new();

        write_framed(&mut out, 0x1234u16.to_be_bytes(), &body)
            .await
            .expect("write");

        assert_eq!(out.len(), 2 + body.len());
        assert_eq!(&out[..2], &[0x12, 0x34]);
        assert_eq!(&out[2..], body.as_slice());
    }

    #[tokio::test]
    async fn write_framed_retries_partial_writes() {
        let body: Vec<u8> = (0..=255u8).cycle().take(1000).collect();
        let mut writer = ChunkedWriter {
            written: Vec::new(),
            max_per_write: 7,
        };

        write_framed(&mut writer, [0x00, 0x2a], &body)
            .await
            .expect("write");

        assert_eq!(writer.written.len(), 2 + body.len());
        assert_eq!(&writer.written[..2], &[0x00, 0x2a]);
        assert_eq!(&writer.written[2..], body.as_slice());
    }

    /// Writer that accepts at most `max_per_write` bytes per call, so the
    /// vectored loop has to advance through partially written slices.
    struct ChunkedWriter {
        written: Vec<u8>,
        max_per_write: usize,
    }

    impl AsyncWrite for ChunkedWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let take = buf.len().min(self.max_per_write);
            self.written.extend_from_slice(&buf[..take]);
            Poll::Ready(Ok(take))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// In-memory stream with scripted inbound bytes, probe results, and writes.
    struct ScriptedStream {
        inbound: Vec<u8>,
        offset: usize,
        written: Arc<Mutex<Vec<u8>>>,
        probes: Mutex<VecDeque<io::Result<usize>>>,
        probe_delay: Duration,
        write_pending: bool,
    }

    impl ScriptedStream {
        fn new(bytes: &[u8], probes: Vec<io::Result<usize>>) -> (Self, Arc<Mutex<Vec<u8>>>) {
            let written = Arc::new(Mutex::new(Vec::new()));
            let stream = Self {
                inbound: bytes.to_vec(),
                offset: 0,
                written: Arc::clone(&written),
                probes: Mutex::new(VecDeque::from(probes)),
                probe_delay: Duration::ZERO,
                write_pending: false,
            };
            (stream, written)
        }

        fn with_probe_delay(mut self, delay: Duration) -> Self {
            self.probe_delay = delay;
            self
        }

        fn with_pending_writes(mut self) -> Self {
            self.write_pending = true;
            self
        }
    }

    impl AsyncRead for ScriptedStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            let take = buf.remaining().min(this.inbound.len() - this.offset);
            if take == 0 {
                return Poll::Ready(Ok(()));
            }
            buf.put_slice(&this.inbound[this.offset..this.offset + take]);
            this.offset += take;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for ScriptedStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.write_pending {
                return Poll::Pending;
            }
            self.written
                .lock()
                .expect("written lock")
                .extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Probe for ScriptedStream {
        async fn probe(&self) -> io::Result<usize> {
            if !self.probe_delay.is_zero() {
                sleep(self.probe_delay).await;
            }
            let mut probes = self.probes.lock().expect("probe lock");
            probes.pop_front().unwrap_or(Ok(1))
        }
    }

    /// Stream whose sends never complete, so the write deadline decides.
    struct PendingWriter {
        inbound: Vec<u8>,
        offset: usize,
    }

    impl PendingWriter {
        fn new(query: &[u8]) -> Self {
            let mut inbound = Vec::with_capacity(query.len() + 2);
            inbound.extend_from_slice(&(query.len() as u16).to_be_bytes());
            inbound.extend_from_slice(query);
            Self { inbound, offset: 0 }
        }
    }

    impl AsyncRead for PendingWriter {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            let take = buf.remaining().min(this.inbound.len() - this.offset);
            if take == 0 {
                return Poll::Ready(Ok(()));
            }
            buf.put_slice(&this.inbound[this.offset..this.offset + take]);
            this.offset += take;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for PendingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Probe for PendingWriter {
        async fn probe(&self) -> io::Result<usize> {
            Ok(1)
        }
    }

    struct ZeroWriter;

    impl AsyncWrite for ZeroWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(0))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn slow_forwarder() -> (SocketAddr, Arc<AtomicUsize>) {
        let socket = StdUdpSocket::bind("127.0.0.1:0").expect("bind forwarder");
        let addr = socket.local_addr().expect("forwarder address");
        let queries = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&queries);
        std::thread::spawn(move || {
            let mut buf = [0u8; 65_535];
            while let Ok((len, peer)) = socket.recv_from(&mut buf) {
                counter.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(500));
                let _ = socket.send_to(&buf[..len], peer);
            }
        });
        (addr, queries)
    }

    fn forwarding_pipeline(addr: SocketAddr) -> PipelineHandle {
        let mut config = Config::default();
        config.server.dnssec_validation = false;
        config.server.do_not_query_localhost = false;
        config.forward_zones = vec![ForwardZoneConfig {
            name: ".".to_owned(),
            forward_addrs: vec![ForwardTarget::new(addr, None)],
            forward_hosts: Vec::new(),
            forward_first: false,
            forward_fallback: false,
            tls_upstream: false,
        }];
        PipelineHandle::new(Arc::new(config))
    }

    async fn wait_for_query(counter: &AtomicUsize) -> bool {
        for _ in 0..100 {
            if counter.load(Ordering::SeqCst) > 0 {
                return true;
            }
            sleep(Duration::from_millis(10)).await;
        }
        false
    }

    #[tokio::test]
    async fn tls_probe_reports_eof_without_consuming_data() {
        let (mut server, mut client) = tls_streams().await;
        client.write_all(b"x").await.expect("write TLS data");
        client
            .get_mut()
            .0
            .shutdown()
            .await
            .expect("shutdown client TCP");
        drop(client);

        let mut byte = [0u8; 1];
        timeout(Duration::from_secs(2), async {
            loop {
                if server.get_mut().0.read(&mut byte).await.expect("drain") == 0 {
                    break;
                }
            }
        })
        .await
        .expect("drain TLS shutdown bytes");
        assert_eq!(server.probe().await.expect("TLS probe eof"), 0);
    }

    #[tokio::test]
    async fn write_framed_reports_write_zero() {
        let error = write_framed(&mut ZeroWriter, [0, 1], b"body")
            .await
            .expect_err("a zero-byte write cannot make progress");
        assert_eq!(error.kind(), ErrorKind::WriteZero);
    }

    #[tokio::test]
    async fn zero_length_frame_closes_the_connection() {
        let (stream, written) = ScriptedStream::new(&[0, 0], Vec::new());
        serve_scripted(stream, pipeline(&[])).await;
        assert!(written.lock().expect("written lock").is_empty());
    }

    #[tokio::test]
    async fn pipelined_queries_get_one_response_each() {
        let first = query_with_id(11, "localhost.", RecordType::A);
        let second = query_with_id(22, "localhost.", RecordType::A);
        let mut inbound = framed(&first);
        inbound.extend(framed(&second));
        let (stream, written) = ScriptedStream::new(&inbound, Vec::new());

        serve_scripted(
            stream,
            pipeline(&["localhost. 60 IN A 127.0.0.1".to_owned()]),
        )
        .await;

        let guard = written.lock().expect("written lock");
        let replies = responses(&guard);
        assert_eq!(replies.len(), 2, "both pipelined queries are answered");
        let ids: Vec<u16> = replies
            .iter()
            .map(|reply| {
                dns_proto::decode(reply)
                    .expect("decode response")
                    .metadata
                    .id
            })
            .collect();
        assert_eq!(ids, vec![11, 22]);
    }

    #[tokio::test]
    async fn client_eof_cancels_an_in_flight_resolution() {
        let (forwarder, counter) = slow_forwarder();
        let (stream, written) = ScriptedStream::new(
            &framed(&query_with_id(1, "cancel.test.", RecordType::A)),
            vec![Ok(0)],
        );
        let stream = stream.with_probe_delay(Duration::from_millis(100));

        serve_scripted(stream, forwarding_pipeline(forwarder)).await;

        assert!(
            wait_for_query(&counter).await,
            "forwarder did not receive the query"
        );
        assert!(
            written.lock().expect("written lock").is_empty(),
            "a departed client must not receive a late answer"
        );
    }

    #[tokio::test]
    async fn probe_error_closes_an_in_flight_resolution() {
        let (forwarder, counter) = slow_forwarder();
        let (stream, written) = ScriptedStream::new(
            &framed(&query_with_id(2, "probe.test.", RecordType::A)),
            vec![Err(ErrorKind::ConnectionReset.into())],
        );
        let stream = stream.with_probe_delay(Duration::from_millis(100));

        serve_scripted(stream, forwarding_pipeline(forwarder)).await;

        assert!(
            wait_for_query(&counter).await,
            "forwarder did not receive the query"
        );
        assert!(written.lock().expect("written lock").is_empty());
    }

    #[tokio::test]
    async fn oversized_response_is_replaced_with_a_truncated_stub() {
        let record = format!("big.test. 60 IN TXT \"{}\"", "x".repeat(250));
        let local_data = vec![record; 400];
        let (stream, written) = ScriptedStream::new(
            &framed(&query_with_id(33, "big.test.", RecordType::TXT)),
            Vec::new(),
        );

        timeout(
            Duration::from_secs(2),
            serve_connection_with_timeouts(
                stream,
                client(),
                pipeline(&local_data),
                Transport::Tcp,
                BufferPool::default(),
                Duration::from_millis(200),
                Duration::from_millis(200),
                1_000,
            ),
        )
        .await
        .expect("connection handler stops");

        let guard = written.lock().expect("written lock");
        let replies = responses(&guard);
        assert_eq!(replies.len(), 1, "one stub replaces the oversized answer");
        let message = dns_proto::decode(&replies[0]).expect("decode stub");
        assert!(message.metadata.truncation, "stub must carry TC");
        assert!(message.answers.is_empty());
        assert!(message.authorities.is_empty());
        assert!(message.additionals.is_empty());
    }

    #[tokio::test]
    async fn write_timeout_stops_the_connection() {
        timeout(
            Duration::from_secs(2),
            serve_connection_with_timeouts(
                PendingWriter::new(&query_bytes("localhost.", RecordType::A)),
                client(),
                pipeline(&["localhost. 60 IN A 127.0.0.1".to_owned()]),
                Transport::Tcp,
                BufferPool::default(),
                Duration::from_millis(200),
                Duration::from_millis(20),
                MAX_TCP_MESSAGE,
            ),
        )
        .await
        .expect("write deadline stops the handler");
    }

    #[tokio::test]
    async fn truncated_stub_write_timeout_stops_the_connection() {
        let record = format!("big.test. 60 IN TXT \"{}\"", "x".repeat(250));
        let local_data = vec![record; 400];
        timeout(
            Duration::from_secs(2),
            serve_connection_with_timeouts(
                PendingWriter::new(&query_bytes("big.test.", RecordType::TXT)),
                client(),
                pipeline(&local_data),
                Transport::Tcp,
                BufferPool::default(),
                Duration::from_millis(200),
                Duration::from_millis(20),
                1_000,
            ),
        )
        .await
        .expect("truncated stub write deadline stops the handler");
    }

    #[tokio::test]
    async fn probe_without_a_delay_uses_the_default_readable_result() {
        let (stream, _) = ScriptedStream::new(&[], Vec::new());
        assert_eq!(stream.probe().await.expect("probe"), 1);
    }

    #[tokio::test]
    async fn pending_writer_reports_eof_after_the_scripted_query() {
        let mut writer = PendingWriter::new(b"query");
        let mut buf = [0u8; 16];
        assert_eq!(writer.read(&mut buf).await.expect("read query"), 7);
        assert_eq!(writer.read(&mut buf).await.expect("read eof"), 0);
    }

    #[tokio::test]
    async fn wait_for_query_returns_after_the_attempt_limit() {
        assert!(!wait_for_query(&AtomicUsize::new(0)).await);
    }

    #[tokio::test]
    async fn a_malformed_frame_closes_the_connection_without_a_reply() {
        let mut inbound = vec![0, 5];
        inbound.extend_from_slice(b"nope!");
        let (stream, written) = ScriptedStream::new(&inbound, Vec::new());

        serve_scripted(stream, pipeline(&[])).await;
        assert!(written.lock().expect("written lock").is_empty());
    }

    #[tokio::test]
    async fn a_readable_socket_stops_probe_and_waits_for_the_response() {
        let (forwarder, counter) = slow_forwarder();
        let (stream, written) = ScriptedStream::new(
            &framed(&query_with_id(3, "probe-ok.test.", RecordType::A)),
            vec![Ok(1)],
        );
        let stream = stream.with_probe_delay(Duration::from_millis(100));

        serve_scripted(stream, forwarding_pipeline(forwarder)).await;
        assert!(
            wait_for_query(&counter).await,
            "forwarder did not receive the query"
        );
        assert_eq!(
            responses(&written.lock().expect("written lock")).len(),
            1,
            "the in-flight answer is still written"
        );
    }

    #[tokio::test]
    async fn pending_scripted_writes_time_out_a_normal_response() {
        let (stream, written) = ScriptedStream::new(
            &framed(&query_with_id(4, "localhost.", RecordType::A)),
            Vec::new(),
        );
        let stream = stream.with_pending_writes();

        timeout(
            Duration::from_secs(2),
            serve_connection_with_timeouts(
                stream,
                client(),
                pipeline(&["localhost. 60 IN A 127.0.0.1".to_owned()]),
                Transport::Tcp,
                BufferPool::default(),
                Duration::from_millis(200),
                Duration::from_millis(20),
                MAX_TCP_MESSAGE,
            ),
        )
        .await
        .expect("write deadline stops the handler");
        assert!(written.lock().expect("written lock").is_empty());
    }

    #[tokio::test]
    async fn pending_scripted_writes_time_out_a_truncated_stub() {
        let record = format!("big.test. 60 IN TXT \"{}\"", "x".repeat(250));
        let local_data = vec![record; 400];
        let (stream, written) = ScriptedStream::new(
            &framed(&query_with_id(5, "big.test.", RecordType::TXT)),
            Vec::new(),
        );
        let stream = stream.with_pending_writes();

        timeout(
            Duration::from_secs(2),
            serve_connection_with_timeouts(
                stream,
                client(),
                pipeline(&local_data),
                Transport::Tcp,
                BufferPool::default(),
                Duration::from_millis(200),
                Duration::from_millis(20),
                1_000,
            ),
        )
        .await
        .expect("truncated stub write deadline stops the handler");
        assert!(written.lock().expect("written lock").is_empty());
    }
}
