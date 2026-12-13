#[cfg(not(target_os = "linux"))]
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::Arc;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing::debug;
use tracing::warn;

use crate::phase::{Phase, PhaseTimer};
use crate::pipeline::{PipelineHandle, Prepared, Transport};

/// Largest possible DNS message; matches `dns_proto`'s buffer pool size.
pub(crate) const MAX_DATAGRAM: usize = 65_535;

/// Maximum number of replies waiting in spawned send tasks per receive loop.
const MAX_DEFERRED_SENDS: usize = 1_024;

/// Bind a non-blocking UDP socket for a DNS listener with the requested buffer
/// sizes.
///
/// # Errors
///
/// Returns an error if the socket cannot be created, configured, or bound.
pub fn bind(
    addr: SocketAddr,
    recv_buffer_size: usize,
    send_buffer_size: usize,
) -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    configure_socket(&socket, recv_buffer_size, send_buffer_size)?;
    socket.bind(&addr.into())?;
    UdpSocket::from_std(socket.into())
}

/// Apply address reuse, buffer sizes, and non-blocking mode to a UDP socket.
///
/// Buffer sizes are best-effort: a size the kernel refuses is logged and the
/// default is kept.
///
/// # Errors
///
/// Returns an I/O error when address reuse or non-blocking mode cannot be set.
fn configure_socket(
    socket: &Socket,
    recv_buffer_size: usize,
    send_buffer_size: usize,
) -> std::io::Result<()> {
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    if recv_buffer_size > 0
        && let Err(err) = socket.set_recv_buffer_size(recv_buffer_size)
    {
        warn!(%err, "failed to set UDP receive buffer size");
    }
    if send_buffer_size > 0
        && let Err(err) = socket.set_send_buffer_size(send_buffer_size)
    {
        warn!(%err, "failed to set UDP send buffer size");
    }
    socket.set_nonblocking(true)?;
    Ok(())
}

/// Spawn a reply send under the per-listener deferred-send cap.
fn defer_send(
    socket: &Arc<UdpSocket>,
    response: Vec<u8>,
    client: SocketAddr,
    permits: &Arc<Semaphore>,
) {
    let Ok(permit) = permits.clone().try_acquire_owned() else {
        debug!("deferred UDP send queue full; dropping reply");
        return;
    };
    let socket = Arc::clone(socket);
    tokio::spawn(async move {
        let _permit = permit;
        let _ = socket.send_to(&response, client).await;
    });
}

/// Receive, dispatch, and answer UDP datagrams until `shutdown` fires.
///
/// # Arguments
///
/// * `socket` - the bound UDP socket this worker owns
/// * `pipeline` - query pipeline shared with every other listener
/// * `shutdown` - cancellation token that stops the receive loop
///
/// # Returns
///
/// `Ok` once the loop has stopped and in-flight replies had a moment to
/// flush; listener errors are reported as `Err`
pub async fn run(
    socket: UdpSocket,
    pipeline: PipelineHandle,
    shutdown: CancellationToken,
) -> std::io::Result<()> {
    let socket = Arc::new(socket);
    receive_loop(&socket, &pipeline, shutdown).await?;

    // Give in-flight query tasks a moment to finish sending responses.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    Ok(())
}

/// Drain the socket until `shutdown` fires, dispatching each datagram.
///
/// On Linux every receive harvests up to `recv_batch::BATCH` datagrams in
/// one `recvmmsg(2)` syscall; other targets fall back to one
/// `recvfrom(2)` per datagram. Either way the dispatch is synchronous in
/// this loop: cache hits and short-circuit replies are answered inline,
/// and only resolutions that may wait on upstreams spawn a task.
///
/// Inline answers from a single harvest are flushed with one `sendmmsg(2)`
/// when possible to reduce per-reply syscall overhead.
#[cfg(target_os = "linux")]
async fn receive_loop(
    socket: &Arc<UdpSocket>,
    pipeline: &PipelineHandle,
    shutdown: CancellationToken,
) -> std::io::Result<()> {
    let mut batch = crate::recv_batch::RecvBatch::new();
    // Reusable response buffers for inline cache hits: avoids allocating a new
    // `Vec<u8>` per answered datagram and reduces allocator contention on the
    // hot path. Buffers that are handed to spawned send tasks are not recycled.
    let mut reply_pool: Vec<Vec<u8>> = Vec::with_capacity(32);
    // Reused across harvested batches; the buffers inside are recycled into
    // `reply_pool` or handed to deferred sends by drain below.
    let mut answers: Vec<(Vec<u8>, SocketAddr)> = Vec::with_capacity(32);
    let deferred_sends = Arc::new(Semaphore::new(MAX_DEFERRED_SENDS));

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            result = batch.recv(socket) => {
                match result {
                    Ok(count) => {
                        // The queue timer spans the gap between the receive
                        // syscall and handling starting. One timer is opened
                        // per batch and ended once per message, so each
                        // query records its own wait, including its position
                        // behind the messages dispatched before it.
                        let queue = PhaseTimer::start(Phase::Queue);
                        answers.clear();
                        for index in 0..count {
                            let Some((client, query)) = batch.message(index) else {
                                continue;
                            };
                            queue.end();
                            let prepared = pipeline.prepare(
                                query,
                                client,
                                Transport::Udp,
                                shutdown.clone(),
                                &mut reply_pool,
                            );
                            match prepared {
                                Prepared::Answer(Some(response)) => {
                                    answers.push((response, client));
                                }
                                Prepared::Answer(None) => {}
                                Prepared::Resolve(job) => {
                                    // Upstream work may not finish for a long time, so it gets its
                                    // own task; spawning a task per query is what this loop no longer
                                    // does on the hit path.
                                    let queued = PhaseTimer::start(Phase::Queue);
                                    let socket = Arc::clone(socket);
                                    let send_permits = Arc::clone(&deferred_sends);
                                    tokio::spawn(async move {
                                        queued.end();
                                        if let Some(response) = job.run().await {
                                            let send = PhaseTimer::start(Phase::Send);
                                            defer_send(&socket, response, client, &send_permits);
                                            send.end();
                                        }
                                    });
                                }
                            }
                        }
                        if !answers.is_empty() {
                            let send = PhaseTimer::start(Phase::Send);
                            let refs: Vec<(&[u8], SocketAddr)> = answers
                                .iter()
                                .map(|(buf, addr)| (buf.as_slice(), *addr))
                                .collect();
                            match crate::send_batch::send_batch(socket, &refs) {
                                Ok(sent) if sent >= refs.len() => {
                                    recycle_answers(&mut reply_pool, &mut answers);
                                }
                                Ok(sent) => {
                                    // Partial send or would-block after progress: deliver the rest
                                    // asynchronously so the receive loop stays responsive.
                                    recycle_prefix(&mut reply_pool, &mut answers, sent);
                                    for (buf, addr) in answers.drain(..) {
                                        defer_send(socket, buf, addr, &deferred_sends);
                                    }
                                }
                                Err(_) => {
                                    // Fallback: send individually without blocking the loop.
                                    for (buf, addr) in answers.drain(..) {
                                        defer_send(socket, buf, addr, &deferred_sends);
                                    }
                                }
                            }
                            send.end();
                        }
                    }
                    Err(err) => {
                        debug!(%err, "UDP recv error");
                    }
                }
            }
        }
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn recycle_answers(pool: &mut Vec<Vec<u8>>, answers: &mut Vec<(Vec<u8>, SocketAddr)>) {
    for (mut buf, _) in answers.drain(..) {
        buf.clear();
        pool.push(buf);
    }
}

#[cfg(target_os = "linux")]
fn recycle_prefix(pool: &mut Vec<Vec<u8>>, answers: &mut Vec<(Vec<u8>, SocketAddr)>, sent: usize) {
    let keep = answers.split_off(sent.min(answers.len()));
    let mut done = std::mem::replace(answers, keep);
    recycle_answers(pool, &mut done);
}

/// Portable receive path: one `recvfrom(2)` syscall per datagram.
#[cfg(not(target_os = "linux"))]
async fn receive_loop(
    socket: &Arc<UdpSocket>,
    pipeline: &PipelineHandle,
    shutdown: CancellationToken,
) -> std::io::Result<()> {
    // One scratch datagram per receive loop. Dispatch is fully synchronous
    // (a hit is answered before this loop iterates) or hands the query to a
    // task that owns its own state, so the buffer is never shared with a task
    // and the next receive can reuse it.
    let mut query = vec![0_u8; MAX_DATAGRAM];
    let deferred_sends = Arc::new(Semaphore::new(MAX_DEFERRED_SENDS));

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            result = socket.recv_from(&mut query) => {
                match result {
                    Ok((len, client)) => {
                        let queue = PhaseTimer::start(Phase::Queue);
                        queue.end();
                        dispatch(
                            socket,
                            pipeline,
                            &query[..len],
                            client,
                            &deferred_sends,
                            &shutdown,
                        );
                    }
                    Err(err) => {
                        debug!(%err, "UDP recv error");
                    }
                }
            }
        }
    }

    Ok(())
}

/// Run one received datagram through the pipeline to completion.
///
/// The caller must have ended the receive-side `Phase::Queue` timer, and
/// `query` must borrow no state that outlives this call: both reply kinds
/// either send here or move into a task that owns everything it needs.
#[cfg(not(target_os = "linux"))]
fn dispatch(
    socket: &Arc<UdpSocket>,
    pipeline: &PipelineHandle,
    query: &[u8],
    client: SocketAddr,
    deferred_sends: &Arc<Semaphore>,
    shutdown: &CancellationToken,
) {
    let mut reply_pool = Vec::new();
    let prepared = pipeline.prepare(
        query,
        client,
        Transport::Udp,
        // Linked to listener shutdown so spawned resolutions stop with it.
        shutdown.clone(),
        &mut reply_pool,
    );
    match prepared {
        Prepared::Answer(response) => {
            if let Some(response) = response {
                let send = PhaseTimer::start(Phase::Send);
                if let Err(error) = socket.try_send_to(&response, client)
                    && error.kind() == ErrorKind::WouldBlock
                {
                    // Send buffer full: hand the reply to a task that can wait
                    // for room rather than stall the receive loop.
                    defer_send(socket, response, client, deferred_sends);
                }
                send.end();
            }
        }
        Prepared::Resolve(job) => {
            // Upstream work may not finish for a long time, so it gets its
            // own task; spawning a task per query is what this loop no longer
            // does on the hit path.
            let queued = PhaseTimer::start(Phase::Queue);
            let socket = Arc::clone(socket);
            let send_permits = Arc::clone(deferred_sends);
            tokio::spawn(async move {
                queued.end();
                if let Some(response) = job.run().await {
                    let send = PhaseTimer::start(Phase::Send);
                    defer_send(&socket, response, client, &send_permits);
                    send.end();
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Duration;

    use dns_config::{Config, ListenAddress, ThreadCount};
    use dns_proto::{RecordType, ResponseCode, decode, encode};
    use dns_testutil::{query_bytes, query_with_id};
    use socket2::{Domain, Protocol, Socket, Type};
    use tokio::net::UdpSocket;
    use tokio::sync::Semaphore;
    use tokio::time::timeout;
    use tokio_util::sync::CancellationToken;

    use super::{MAX_DATAGRAM, configure_socket, defer_send};

    #[cfg(target_os = "linux")]
    use super::{recycle_answers, recycle_prefix};

    #[test]
    fn refused_buffer_sizes_are_logged_but_not_fatal() {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
            .expect("create datagram socket");
        configure_socket(&socket, usize::MAX, usize::MAX).expect("configure socket");
        assert!(socket.nonblocking().expect("non-blocking mode"));
    }

    #[test]
    fn zero_buffer_sizes_keep_the_kernel_defaults() {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
            .expect("create datagram socket");
        configure_socket(&socket, 0, 0).expect("configure socket");
        assert!(socket.nonblocking().expect("non-blocking mode"));
    }

    #[tokio::test]
    async fn defer_send_drops_a_reply_when_the_queue_is_full() {
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");
        let sender = UdpSocket::bind("127.0.0.1:0").await.expect("bind sender");
        let address = client.local_addr().expect("client address");

        defer_send(
            &Arc::new(sender),
            b"reply".to_vec(),
            address,
            &Arc::new(Semaphore::new(0)),
        );

        let mut buf = [0u8; 16];
        assert!(
            timeout(Duration::from_millis(50), client.recv_from(&mut buf))
                .await
                .is_err(),
            "no reply task can start without a permit"
        );
    }

    #[tokio::test]
    async fn defer_send_delivers_a_reply_when_a_permit_is_available() {
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");
        let sender = UdpSocket::bind("127.0.0.1:0").await.expect("bind sender");
        let address = client.local_addr().expect("client address");

        defer_send(
            &Arc::new(sender),
            b"reply".to_vec(),
            address,
            &Arc::new(Semaphore::new(1)),
        );

        let mut buf = [0u8; 16];
        let (len, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("reply")
            .expect("receive");
        assert_eq!(&buf[..len], b"reply");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn recycle_answers_returns_buffers_to_the_pool() {
        let address: SocketAddr = "127.0.0.1:53".parse().expect("address");
        let mut pool = Vec::new();
        recycle_answers(
            &mut pool,
            &mut vec![(b"one".to_vec(), address), (b"two".to_vec(), address)],
        );

        assert_eq!(pool.len(), 2);
        assert!(pool.iter().all(Vec::is_empty));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn recycle_prefix_keeps_only_the_unsent_answers() {
        let address: SocketAddr = "127.0.0.1:53".parse().expect("address");
        let mut pool = vec![Vec::new()];
        let mut answers = vec![
            (b"one".to_vec(), address),
            (b"two".to_vec(), address),
            (b"three".to_vec(), address),
        ];

        recycle_prefix(&mut pool, &mut answers, 2);
        assert_eq!(pool.len(), 3);
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].0, b"three");

        recycle_prefix(&mut pool, &mut answers, usize::MAX);
        assert_eq!(pool.len(), 4);
        assert!(answers.is_empty());
    }

    struct TestServer {
        addr: SocketAddr,
        shutdown: CancellationToken,
    }

    impl TestServer {
        async fn start() -> Self {
            let port = free_port();
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
            let mut config = Config::default();
            config.server.interfaces = vec![ListenAddress::new(addr.ip(), Some(port))];
            config.server.port = port;
            config.server.num_threads = ThreadCount::Fixed(1);
            config.server.do_tcp = false;
            config.server.do_ip6 = false;
            config.server.dnssec_validation = false;
            config.local_data = vec!["localhost. 60 IN A 127.0.0.1".to_owned()];

            let shutdown = CancellationToken::new();
            let server_shutdown = shutdown.clone();
            tokio::spawn(async move {
                crate::serve(Arc::new(config), server_shutdown)
                    .await
                    .expect("UDP server runs");
            });

            let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind probe");
            let mut buf = [0u8; MAX_DATAGRAM];
            for _ in 0..100 {
                let _ = client
                    .send_to(&query_bytes("localhost.", RecordType::A), addr)
                    .await;
                if timeout(Duration::from_millis(50), client.recv_from(&mut buf))
                    .await
                    .is_ok()
                {
                    break;
                }
            }
            Self { addr, shutdown }
        }
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.shutdown.cancel();
        }
    }

    #[tokio::test]
    async fn malformed_datagrams_are_dropped_without_stopping_the_listener() {
        let server = TestServer::start().await;
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");
        let mut buf = [0u8; MAX_DATAGRAM];

        client
            .send_to(b"not a DNS message", server.addr)
            .await
            .expect("send malformed datagram");
        assert!(
            timeout(Duration::from_millis(100), client.recv_from(&mut buf))
                .await
                .is_err(),
            "malformed datagrams must not produce a reply"
        );

        client
            .send_to(&query_bytes("localhost.", RecordType::A), server.addr)
            .await
            .expect("send query");
        let (len, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("reply")
            .expect("receive");
        assert_eq!(
            decode(&buf[..len])
                .expect("decode reply")
                .metadata
                .response_code,
            ResponseCode::NoError
        );
    }

    #[tokio::test]
    async fn a_udp_burst_receives_every_reply() {
        let server = TestServer::start().await;
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");
        let mut buf = [0u8; MAX_DATAGRAM];

        for id in 0..16_u16 {
            let query =
                encode(&query_with_id(id, "localhost.", RecordType::A)).expect("encode query");
            client
                .send_to(&query, server.addr)
                .await
                .expect("send burst query");
        }

        let mut ids = Vec::with_capacity(16);
        for _ in 0..16 {
            let (len, _) = timeout(Duration::from_secs(3), client.recv_from(&mut buf))
                .await
                .expect("burst reply")
                .expect("receive");
            ids.push(decode(&buf[..len]).expect("decode reply").metadata.id);
        }
        ids.sort_unstable();
        assert_eq!(ids, (0..16).collect::<Vec<u16>>());
    }

    fn free_port() -> u16 {
        let listener = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        listener.local_addr().expect("local address").port()
    }
}
