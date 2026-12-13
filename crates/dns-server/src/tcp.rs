use std::io::IoSlice;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::pipeline::{PipelineHandle, Transport};
use crate::ratelimit::ConnectionLimiter;
use dns_proto::buffer_pool::{BufferPool, PooledBuffer};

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

pub async fn run(
    listener: TcpListener,
    pipeline: PipelineHandle,
    shutdown: CancellationToken,
    connections: Arc<Semaphore>,
    per_ip: Arc<ConnectionLimiter>,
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
                        let Some(per_ip_permit) = per_ip.try_acquire(client.ip()) else {
                            debug!(%client, "per-IP connection limit reached");
                            continue;
                        };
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
                        let conn_shutdown = shutdown.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _per_ip_permit = per_ip_permit;
                            serve_connection(stream, client, pipeline, Transport::Tcp, pool, conn_shutdown)
                                .await;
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

/// Maximum queries resolved concurrently on one connection (RFC 7766
/// pipelining). Further frames wait in the reader channel, which applies
/// backpressure instead of spawning unbounded tasks for one client.
const MAX_PIPELINED_QUERIES: usize = 32;

/// Maximum queries served on one connection before it is closed gracefully
/// (in-flight answers are still delivered). Bounds how long one connection
/// can hold its permits without reconnecting.
const MAX_QUERIES_PER_CONNECTION: usize = 10_000_000;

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
///
/// Queries run inline while the client waits for each answer, which is the
/// common case and costs no task spawns. When the next frame is already
/// available while a query is in flight (RFC 7766 pipelining), queries are
/// dispatched to concurrent tasks instead, bounded by
/// [`MAX_PIPELINED_QUERIES`]. The connection closes gracefully after
/// [`MAX_QUERIES_PER_CONNECTION`] queries, with in-flight answers still
/// delivered.
pub async fn serve_connection<S>(
    stream: S,
    client: SocketAddr,
    pipeline: PipelineHandle,
    transport: Transport,
    pool: BufferPool,
    shutdown: CancellationToken,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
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
        MAX_QUERIES_PER_CONNECTION,
        shutdown,
    )
    .await
}

/// How one framed read attempt ended.
enum ReadOutcome {
    /// A complete frame was read into the reader's buffer.
    Frame(usize),
    /// The peer closed cleanly between frames.
    Eof,
    /// The peer closed mid-frame or the read failed.
    Failed,
    /// No complete frame arrived within the read window.
    Timeout,
    /// A zero-length frame, which closes the connection.
    ZeroLength,
}

/// Progress of one frame read. Kept in the [`FrameReader`] so a partially
/// read frame survives across polls and inline query execution.
enum ReadState {
    /// Waiting for the first length byte.
    First,
    /// Waiting for the second length byte.
    Second(u8),
    /// Reading the body.
    Body { len: usize, filled: usize },
}

/// Polling frame reader for one connection.
///
/// A manual state machine rather than an async block: the read must be
/// pollable once with a no-op waker (to detect pipelining) and then parked
/// across inline query execution without losing partially read bytes, which
/// a borrowed async future cannot express without lifetime fights.
struct FrameReader {
    buf: PooledBuffer,
    state: ReadState,
    timeout: Duration,
    deadline: tokio::time::Instant,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl FrameReader {
    fn new(buf: PooledBuffer, timeout: Duration) -> Self {
        Self {
            buf,
            state: ReadState::First,
            timeout,
            deadline: tokio::time::Instant::now() + timeout,
            sleep: None,
        }
    }

    /// Reset for the next frame with a fresh read deadline.
    fn reset(&mut self) {
        self.state = ReadState::First;
        self.deadline = tokio::time::Instant::now() + self.timeout;
        self.sleep = None;
    }

    /// Register the deadline wakeup and report pending.
    fn pending(&mut self, cx: &mut Context<'_>) -> Poll<ReadOutcome> {
        use std::future::Future as _;
        let remaining = self
            .deadline
            .saturating_duration_since(tokio::time::Instant::now());
        let sleep = self
            .sleep
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(remaining)));
        match sleep.as_mut().poll(cx) {
            Poll::Ready(()) => {
                self.reset();
                Poll::Ready(ReadOutcome::Timeout)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    /// Poll for the next complete frame.
    ///
    /// The first length byte is read on its own so a clean close between
    /// frames ([`ReadOutcome::Eof`]) is distinguishable from a truncated
    /// frame ([`ReadOutcome::Failed`]).
    fn poll_next<S>(&mut self, reader: &mut S, cx: &mut Context<'_>) -> Poll<ReadOutcome>
    where
        S: AsyncRead + Unpin,
    {
        loop {
            if tokio::time::Instant::now() >= self.deadline {
                self.reset();
                return Poll::Ready(ReadOutcome::Timeout);
            }
            match self.state {
                ReadState::First => {
                    // Read both length bytes at once when available; a
                    // one-byte fill parks in `Second` for the next poll.
                    let mut bytes = [0u8; 2];
                    let mut read_buf = tokio::io::ReadBuf::new(&mut bytes);
                    match Pin::new(&mut *reader).poll_read(cx, &mut read_buf) {
                        Poll::Ready(Ok(())) => match read_buf.filled().len() {
                            0 => {
                                self.reset();
                                return Poll::Ready(ReadOutcome::Eof);
                            }
                            1 => {
                                self.state = ReadState::Second(bytes[0]);
                            }
                            _ => {
                                let len = usize::from(u16::from_be_bytes(bytes));
                                if len == 0 {
                                    self.reset();
                                    return Poll::Ready(ReadOutcome::ZeroLength);
                                }
                                self.state = ReadState::Body { len, filled: 0 };
                            }
                        },
                        Poll::Ready(Err(_)) => {
                            self.reset();
                            return Poll::Ready(ReadOutcome::Failed);
                        }
                        Poll::Pending => return self.pending(cx),
                    }
                }
                ReadState::Second(first) => {
                    let mut byte = [0u8; 1];
                    let mut read_buf = tokio::io::ReadBuf::new(&mut byte);
                    match Pin::new(&mut *reader).poll_read(cx, &mut read_buf) {
                        Poll::Ready(Ok(())) if read_buf.filled().len() == 1 => {
                            let len = usize::from(u16::from_be_bytes([first, byte[0]]));
                            if len == 0 {
                                self.reset();
                                return Poll::Ready(ReadOutcome::ZeroLength);
                            }
                            self.state = ReadState::Body { len, filled: 0 };
                        }
                        Poll::Ready(_) => {
                            self.reset();
                            return Poll::Ready(ReadOutcome::Failed);
                        }
                        Poll::Pending => return self.pending(cx),
                    }
                }
                ReadState::Body { len, filled } => {
                    if len > self.buf.len() {
                        // A pool buffer smaller than the framed length can
                        // never hold this frame; fail the read instead of
                        // slicing out of bounds.
                        self.reset();
                        return Poll::Ready(ReadOutcome::Failed);
                    }
                    if filled >= len {
                        self.reset();
                        return Poll::Ready(ReadOutcome::Frame(len));
                    }
                    let mut read_buf = tokio::io::ReadBuf::new(&mut self.buf[filled..len]);
                    match Pin::new(&mut *reader).poll_read(cx, &mut read_buf) {
                        Poll::Ready(Ok(())) => {
                            let gained = read_buf.filled().len();
                            if gained == 0 {
                                self.reset();
                                return Poll::Ready(ReadOutcome::Failed);
                            }
                            self.state = ReadState::Body {
                                len,
                                filled: filled + gained,
                            };
                        }
                        Poll::Ready(Err(_)) => {
                            self.reset();
                            return Poll::Ready(ReadOutcome::Failed);
                        }
                        Poll::Pending => return self.pending(cx),
                    }
                }
            }
        }
    }
}

/// Resolve one query and shape its reply for the wire.
///
/// Oversized answers are replaced with a truncated question-only stub and
/// flagged `close_after`, preserving the previous behaviour of ending the
/// connection after the stub. `None` means no reply may be sent and the
/// connection must close.
async fn run_query(
    pipeline: PipelineHandle,
    query: Vec<u8>,
    client: SocketAddr,
    transport: Transport,
    cancel: CancellationToken,
    max_message: usize,
) -> Option<(Vec<u8>, bool)> {
    let response = pipeline
        .handle_with_cancel(&query, client, transport, cancel)
        .await?;
    if response.len() <= max_message {
        return Some((response, false));
    }
    // A message larger than a 2-byte length prefix cannot be framed. Send a
    // TC-marked question-only stub so the client retries via a transport
    // that handles the answer, instead of desyncing the stream when the
    // tail is re-read as a new length prefix.
    debug!(%client, "response exceeds the TCP message limit");
    let mut message = dns_proto::decode(&response).ok()?;
    message.answers.clear();
    message.authorities.clear();
    message.additionals.clear();
    message.metadata.truncation = true;
    let stub = dns_proto::encode(&message).ok()?;
    u16::try_from(stub.len()).ok()?;
    Some((stub, true))
}

/// Apply one completed read outcome to the connection state.
fn handle_read_outcome(
    outcome: ReadOutcome,
    frame_reader: &mut FrameReader,
    current: &mut Option<Vec<u8>>,
    read_done: &mut bool,
    conn_cancel: &CancellationToken,
    client: SocketAddr,
) {
    match outcome {
        ReadOutcome::Frame(len) => {
            *current = Some(frame_reader.buf[..len].to_vec());
        }
        ReadOutcome::Eof => {
            debug!(%client, "client closed connection");
            conn_cancel.cancel();
            *read_done = true;
        }
        ReadOutcome::Failed => {
            debug!(%client, "client read failed");
            conn_cancel.cancel();
            *read_done = true;
        }
        ReadOutcome::ZeroLength => {
            debug!(%client, "zero-length frame closes connection");
            conn_cancel.cancel();
            *read_done = true;
        }
        // No complete frame within the read window: stop reading and let
        // in-flight answers drain.
        ReadOutcome::Timeout => {
            *read_done = true;
        }
    }
}

/// Serve one connection with custom deadlines, framing limit, and query cap.
#[allow(clippy::too_many_arguments)]
async fn serve_connection_with_timeouts<S>(
    stream: S,
    client: SocketAddr,
    pipeline: PipelineHandle,
    transport: Transport,
    pool: BufferPool,
    read_timeout: Duration,
    write_timeout: Duration,
    max_message: usize,
    max_queries_per_connection: usize,
    shutdown: CancellationToken,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut stream = stream;
    let mut frame_reader = FrameReader::new(pool.get(), read_timeout);
    // Cancelled when the client goes away: every in-flight resolution on
    // this connection stops.
    let conn_cancel = CancellationToken::new();
    let mut in_flight: JoinSet<Option<(Vec<u8>, bool)>> = JoinSet::new();
    let mut current: Option<Vec<u8>> = None;
    let mut served = 0usize;
    let mut read_done = false;
    let mut completed_read: Option<ReadOutcome> = None;

    loop {
        if read_done && current.is_none() && in_flight.is_empty() {
            break;
        }

        // Dispatch a frame we already hold.
        if let Some(query) = current.take() {
            if !in_flight.is_empty() {
                served += 1;
                let task_pipeline = pipeline.clone();
                let task_cancel = conn_cancel.clone();
                in_flight.spawn(async move {
                    run_query(
                        task_pipeline,
                        query,
                        client,
                        transport,
                        task_cancel,
                        max_message,
                    )
                    .await
                });
                if served >= max_queries_per_connection {
                    read_done = true;
                }
                continue;
            }
            // Nothing in flight: resolve inline, but keep watching the
            // reader. If the next frame arrives (or the client goes away)
            // while this query runs, hand the query to a task and switch to
            // concurrent dispatch; a plain waiting client takes the inline
            // path with no spawns at all.
            served += 1;
            if served >= max_queries_per_connection {
                read_done = true;
            }
            let mut query_fut = Box::pin(run_query(
                pipeline.clone(),
                query,
                client,
                transport,
                conn_cancel.clone(),
                max_message,
            ));
            // Outer `None` means the query was handed off or abandoned;
            // inner `Option` is the query result itself.
            let handed_off_or_result = loop {
                if read_done {
                    break Some(query_fut.await);
                }
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => {
                        conn_cancel.cancel();
                        break None;
                    }
                    result = &mut query_fut => break Some(result),
                    outcome = std::future::poll_fn(|cx| frame_reader.poll_next(&mut stream, cx)) => {
                        let frame_arrived = matches!(outcome, ReadOutcome::Frame(_));
                        handle_read_outcome(
                            outcome,
                            &mut frame_reader,
                            &mut current,
                            &mut read_done,
                            &conn_cancel,
                            client,
                        );
                        if frame_arrived {
                            in_flight.spawn(query_fut);
                            break None;
                        }
                        if conn_cancel.is_cancelled() {
                            // Client EOF or read error: abandon the query.
                            break None;
                        }
                        // Read timeout: keep waiting for the inline query.
                    }
                }
            };
            match handed_off_or_result {
                Some(Some((payload, close_after))) => {
                    if write_one(&mut stream, &payload, write_timeout)
                        .await
                        .is_err()
                    {
                        conn_cancel.cancel();
                        read_done = true;
                    } else if close_after {
                        read_done = true;
                    }
                }
                Some(None) => {
                    conn_cancel.cancel();
                    read_done = true;
                }
                None => {}
            }
            continue;
        }

        // No frame in hand: wait for the next frame or a completion.
        tokio::select! {
            biased;
            _ = shutdown.cancelled(), if !read_done => {
                conn_cancel.cancel();
                read_done = true;
            }
            joined = in_flight.join_next(), if !in_flight.is_empty() => {
                match joined {
                    Some(Ok(Some((payload, close_after)))) => {
                        if write_one(&mut stream, &payload, write_timeout).await.is_err() {
                            conn_cancel.cancel();
                            read_done = true;
                        } else if close_after {
                            read_done = true;
                        }
                    }
                    // No reply (silent drop policy or cancelled query), or
                    // an unframable stub: close the connection.
                    Some(Ok(None)) => {
                        conn_cancel.cancel();
                        read_done = true;
                    }
                    Some(Err(error)) => {
                        debug!(%client, %error, "query task failed");
                        conn_cancel.cancel();
                        read_done = true;
                    }
                    // Guarded by !in_flight.is_empty(), so unreachable.
                    None => {}
                }
            }
            outcome = std::future::poll_fn(|cx| frame_reader.poll_next(&mut stream, cx)), if !read_done && in_flight.len() < MAX_PIPELINED_QUERIES => {
                completed_read = Some(outcome);
            }
        }

        // Handle a completed read after the select, when the reader borrow
        // held by `poll_fn` has been released.
        if let Some(outcome) = completed_read.take() {
            handle_read_outcome(
                outcome,
                &mut frame_reader,
                &mut current,
                &mut read_done,
                &conn_cancel,
                client,
            );
        }
    }
}

/// Write one framed response with the write deadline applied.
///
/// # Errors
///
/// Returns the write error, or a timed-out error when the deadline expires.
async fn write_one<W>(
    writer: &mut W,
    payload: &[u8],
    write_timeout: Duration,
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let length = u16::try_from(payload.len())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
    match tokio::time::timeout(
        write_timeout,
        write_framed(writer, length.to_be_bytes(), payload),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err(std::io::Error::from(std::io::ErrorKind::TimedOut)),
    }
}

#[cfg(test)]
mod tests {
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
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
    use tokio::time::{sleep, timeout};

    use tokio_util::sync::CancellationToken;

    use super::{
        ACCEPT_BACKOFF_MAX, ACCEPT_BACKOFF_MIN, MAX_TCP_MESSAGE, serve_connection_with_timeouts,
        sleep_accept_backoff, write_framed,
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
                usize::MAX,
                CancellationToken::new(),
            ),
        )
        .await
        .expect("connection handler stops");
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

    /// In-memory stream with scripted inbound bytes and writes.
    ///
    /// Once the inbound bytes are consumed, reads report EOF (or
    /// `read_error`), optionally after `eof_delay` — enough to keep a
    /// resolution in flight while the simulated client goes away.
    struct ScriptedStream {
        inbound: Vec<u8>,
        offset: usize,
        written: Arc<Mutex<Vec<u8>>>,
        eof_delay: Duration,
        read_error: Option<io::ErrorKind>,
        eof_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
        write_pending: bool,
    }

    impl ScriptedStream {
        fn new(bytes: &[u8]) -> (Self, Arc<Mutex<Vec<u8>>>) {
            let written = Arc::new(Mutex::new(Vec::new()));
            let stream = Self {
                inbound: bytes.to_vec(),
                offset: 0,
                written: Arc::clone(&written),
                // Stay open by default, like a real client: EOF would cancel
                // in-flight queries before scripted answers are written.
                // Tests that simulate a departure set a short delay instead.
                eof_delay: Duration::from_secs(60),
                read_error: None,
                eof_sleep: None,
                write_pending: false,
            };
            (stream, written)
        }

        fn with_eof_delay(mut self, delay: Duration) -> Self {
            self.eof_delay = delay;
            self
        }

        fn with_read_error(mut self, kind: io::ErrorKind) -> Self {
            self.read_error = Some(kind);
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
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            let take = buf.remaining().min(this.inbound.len() - this.offset);
            if take == 0 {
                if !this.eof_delay.is_zero() {
                    let sleep = this
                        .eof_sleep
                        .get_or_insert_with(|| Box::pin(tokio::time::sleep(this.eof_delay)));
                    if sleep.as_mut().poll(cx).is_pending() {
                        return Poll::Pending;
                    }
                }
                return match this.read_error {
                    Some(kind) => Poll::Ready(Err(kind.into())),
                    None => Poll::Ready(Ok(())),
                };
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
    async fn write_framed_reports_write_zero() {
        let error = write_framed(&mut ZeroWriter, [0, 1], b"body")
            .await
            .expect_err("a zero-byte write cannot make progress");
        assert_eq!(error.kind(), ErrorKind::WriteZero);
    }

    #[tokio::test]
    async fn zero_length_frame_closes_the_connection() {
        let (stream, written) = ScriptedStream::new(&[0, 0]);
        serve_scripted(stream, pipeline(&[])).await;
        assert!(written.lock().expect("written lock").is_empty());
    }

    #[tokio::test]
    async fn pipelined_queries_get_one_response_each() {
        let first = query_with_id(11, "localhost.", RecordType::A);
        let second = query_with_id(22, "localhost.", RecordType::A);
        let mut inbound = framed(&first);
        inbound.extend(framed(&second));
        let (stream, written) = ScriptedStream::new(&inbound);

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
        // Pipelined answers may complete out of order; IDs must match by
        // sorting rather than by arrival position.
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, vec![11, 22]);
    }

    #[tokio::test]
    async fn client_eof_cancels_an_in_flight_resolution() {
        let (forwarder, counter) = slow_forwarder();
        let (stream, written) =
            ScriptedStream::new(&framed(&query_with_id(1, "cancel.test.", RecordType::A)));
        // EOF lands after the upstream query is sent but before its reply.
        let stream = stream.with_eof_delay(Duration::from_millis(100));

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
    async fn client_read_error_cancels_an_in_flight_resolution() {
        let (forwarder, counter) = slow_forwarder();
        let (stream, written) =
            ScriptedStream::new(&framed(&query_with_id(2, "probe.test.", RecordType::A)));
        let stream = stream
            .with_eof_delay(Duration::from_millis(100))
            .with_read_error(ErrorKind::ConnectionReset);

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
        let (stream, written) =
            ScriptedStream::new(&framed(&query_with_id(33, "big.test.", RecordType::TXT)));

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
                usize::MAX,
                CancellationToken::new(),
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
                usize::MAX,
                CancellationToken::new(),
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
                usize::MAX,
                CancellationToken::new(),
            ),
        )
        .await
        .expect("truncated stub write deadline stops the handler");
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
        let (stream, written) = ScriptedStream::new(&inbound);

        serve_scripted(stream, pipeline(&[])).await;
        assert!(written.lock().expect("written lock").is_empty());
    }

    #[tokio::test]
    async fn in_flight_answer_is_written_when_the_reader_times_out() {
        let (forwarder, counter) = slow_forwarder();
        let (stream, written) =
            ScriptedStream::new(&framed(&query_with_id(3, "probe-ok.test.", RecordType::A)));
        // The client stays connected but silent: the reader hits its
        // deadline first, and the slow answer must still be delivered.
        let stream = stream.with_eof_delay(Duration::from_secs(10));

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
        let (stream, written) =
            ScriptedStream::new(&framed(&query_with_id(4, "localhost.", RecordType::A)));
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
                usize::MAX,
                CancellationToken::new(),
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
        let (stream, written) =
            ScriptedStream::new(&framed(&query_with_id(5, "big.test.", RecordType::TXT)));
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
                usize::MAX,
                CancellationToken::new(),
            ),
        )
        .await
        .expect("truncated stub write deadline stops the handler");
        assert!(written.lock().expect("written lock").is_empty());
    }

    #[tokio::test]
    async fn pipelined_fast_query_overtakes_a_slow_one() {
        let (forwarder, counter) = slow_forwarder();
        let mut config = Config::default();
        config.server.dnssec_validation = false;
        config.server.do_not_query_localhost = false;
        config.local_data = vec!["localhost. 60 IN A 127.0.0.1".to_owned()];
        config.forward_zones = vec![ForwardZoneConfig {
            name: ".".to_owned(),
            forward_addrs: vec![ForwardTarget::new(forwarder, None)],
            forward_hosts: Vec::new(),
            forward_first: false,
            forward_fallback: false,
            tls_upstream: false,
        }];
        let pipeline = PipelineHandle::new(Arc::new(config));

        let mut inbound = framed(&query_with_id(1, "cancel.test.", RecordType::A));
        inbound.extend(framed(&query_with_id(2, "localhost.", RecordType::A)));
        let (stream, written) = ScriptedStream::new(&inbound);

        serve_scripted(stream, pipeline).await;

        assert!(
            wait_for_query(&counter).await,
            "forwarder did not receive the slow query"
        );
        let replies = responses(&written.lock().expect("written lock"));
        let ids: Vec<u16> = replies
            .iter()
            .map(|reply| dns_proto::decode(reply).expect("decode").metadata.id)
            .collect();
        assert_eq!(ids, vec![2, 1], "the fast local answer is written first");
    }

    #[tokio::test]
    async fn connection_closes_after_the_query_cap() {
        let mut inbound = Vec::new();
        for id in 1..=3u16 {
            inbound.extend(framed(&query_with_id(id, "localhost.", RecordType::A)));
        }
        let (stream, written) = ScriptedStream::new(&inbound);

        timeout(
            Duration::from_secs(2),
            serve_connection_with_timeouts(
                stream,
                client(),
                pipeline(&["localhost. 60 IN A 127.0.0.1".to_owned()]),
                Transport::Tcp,
                BufferPool::default(),
                Duration::from_millis(200),
                Duration::from_millis(200),
                MAX_TCP_MESSAGE,
                2,
                CancellationToken::new(),
            ),
        )
        .await
        .expect("connection handler stops at the query cap");

        assert_eq!(
            responses(&written.lock().expect("written lock")).len(),
            2,
            "only the capped number of queries is answered"
        );
    }
}
