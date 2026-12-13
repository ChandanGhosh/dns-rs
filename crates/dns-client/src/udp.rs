use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dns_proto::buffer_pool::{BufferPool, PooledReply};
use parking_lot::Mutex;
use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::ClientError;
use crate::limits::{SHARD_COUNT, evict_server, idle_pool_capacity, pool_parameters, push_idle};

/// Ideal number of idle sockets per upstream server before the descriptor
/// budget scales it down.
const MAX_IDLE_PER_SERVER: usize = 16;
/// A pooled socket may serve at most this many exchanges before its source
/// port is retired. Reusing one port indefinitely would remove the entropy
/// that RFC 5452 expects from source-port randomisation.
const MAX_SOCKET_USES: u8 = 4;
/// Retire a pooled socket after this long even when it has uses left.
const MAX_SOCKET_AGE: Duration = Duration::from_secs(1);
/// Datagrams discarded before a socket is pooled, so a flood cannot keep the
/// drain loop spinning.
const MAX_DRAINED_DATAGRAMS: usize = 16;

struct PooledSocket {
    socket: UdpSocket,
    created: Instant,
    uses: u8,
}

type UdpSocketList = Vec<PooledSocket>;
type UdpPoolMap = HashMap<SocketAddr, UdpSocketList>;
type UdpPoolShard = Mutex<UdpPoolMap>;

#[derive(Clone)]
struct SocketPool {
    shards: Arc<Vec<UdpPoolShard>>,
    idle_per_server: usize,
    servers_per_shard: usize,
}

impl Default for SocketPool {
    fn default() -> Self {
        let (idle_per_server, servers_per_shard) =
            pool_parameters(idle_pool_capacity(), MAX_IDLE_PER_SERVER);
        let mut shards = Vec::with_capacity(SHARD_COUNT);
        for _ in 0..SHARD_COUNT {
            shards.push(Mutex::new(HashMap::new()));
        }
        Self {
            shards: Arc::new(shards),
            idle_per_server,
            servers_per_shard,
        }
    }
}

impl std::fmt::Debug for SocketPool {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("SocketPool").finish_non_exhaustive()
    }
}

fn shard_index(shards: usize, key: SocketAddr) -> usize {
    let mut h: u64 = 1469598103934665603;
    let ip = key.ip();
    match ip {
        IpAddr::V4(v4) => {
            for b in v4.octets().iter() {
                h ^= *b as u64;
                h = h.wrapping_mul(1099511628211);
            }
        }
        IpAddr::V6(v6) => {
            for b in v6.octets().iter() {
                h ^= *b as u64;
                h = h.wrapping_mul(1099511628211);
            }
        }
    }
    let port = key.port();
    h ^= port as u64;
    h = h.wrapping_mul(1099511628211);
    (h as usize) % shards
}

/// UDP transport for upstream DNS queries.
///
/// Successful exchanges park their connected socket in a per-server pool so
/// the next query to the same server reuses it instead of paying a fresh
/// `socket`/`bind`/`connect`/`close` cycle. A pooled socket stays connected
/// to one server, so the kernel still drops datagrams from any other source
/// address. Reuse is capped by both count and age, so the source port keeps
/// contributing the entropy RFC 5452 relies on instead of staying fixed for
/// the lifetime of the process.
///
/// The receive loop accepts only a datagram that echoes the query's
/// transaction ID. A mismatched datagram is treated as spoofed or stale and
/// aborts the exchange at once; it is not skipped for the rest of the timeout,
/// which would let an attacker sweep every ID in one window. A timed-out,
/// failed, or mismatched exchange drops its socket instead of returning it to
/// the pool, so a late reply has nowhere to land. Responses are read into
/// buffers borrowed from a shared [`BufferPool`], so steady-state exchanges
/// do not allocate and zero-fill a 64 KiB receive buffer per query. Pool
/// capacity is derived from the process descriptor limit, so a container with
/// a low `RLIMIT_NOFILE` cannot hit `EMFILE` by filling the pool.
#[derive(Clone, Debug, Default)]
pub struct UdpClient {
    bind_addr: Option<IpAddr>,
    pool: SocketPool,
    recv_pool: BufferPool,
}

impl UdpClient {
    /// Create a client, optionally binding outgoing sockets to `bind_addr`.
    ///
    /// # Errors
    ///
    /// Returns an error if the underlying socket pool cannot be initialised.
    pub fn try_new(bind_addr: Option<SocketAddr>) -> std::io::Result<Self> {
        Ok(Self {
            bind_addr: bind_addr.map(|addr| addr.ip()),
            pool: SocketPool::default(),
            recv_pool: BufferPool::default(),
        })
    }

    fn local_addr(&self, server: SocketAddr) -> SocketAddr {
        let bind = self.bind_addr.unwrap_or(match server {
            SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        });
        SocketAddr::new(bind, 0)
    }

    /// Send `query` to `server` and wait up to `dur` for a response.
    ///
    /// Reuses an idle pooled socket for `server` when one exists and is still
    /// young enough, otherwise binds and connects a fresh one. The socket
    /// returns to the pool only after a response carrying the query's
    /// transaction ID arrives; on timeout, I/O error, or a mismatched
    /// datagram it is dropped so a late or spoofed reply cannot be read by a
    /// later query.
    ///
    /// # Arguments
    ///
    /// * `server` - Upstream server address
    /// * `query` - DNS wire-format query; its first two bytes are the
    ///   transaction ID echoed by the response
    /// * `dur` - Budget for the whole exchange
    ///
    /// # Returns
    ///
    /// The response datagram backed by a pooled buffer, exposing exactly the
    /// bytes received; dropping it returns the buffer to the pool
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Timeout`] when no response arrives within `dur`,
    /// [`ClientError::UnexpectedReply`] when a datagram does not carry the
    /// query's transaction ID, and [`ClientError::Io`] on send or receive
    /// failures
    pub async fn send_recv(
        &self,
        server: SocketAddr,
        query: &[u8],
        dur: Duration,
    ) -> Result<PooledReply, ClientError> {
        let pooled = match self.take(server) {
            Some(socket) => socket,
            None => PooledSocket {
                socket: self.connect(server).await?,
                created: Instant::now(),
                uses: 0,
            },
        };
        pooled.socket.send(query).await?;

        // EDNS can advertise up to 65535 bytes, so the receive buffer spans a
        // full-size message; it comes from the pool instead of being freshly
        // allocated and zero-filled on every exchange.
        let mut buf = self.recv_pool.get();
        let received = timeout(dur, async {
            let len = pooled.socket.recv(&mut buf).await?;
            // `len >= 2` ensures the compared bytes were actually received
            // rather than stale buffer contents. Any other datagram is
            // dropped with the socket; waiting for a later match would let an
            // attacker sweep the whole transaction-ID space in one window.
            if len >= 2 && query.len() >= 2 && buf[..2] == query[..2] {
                Ok(len)
            } else {
                Err(ClientError::UnexpectedReply)
            }
        })
        .await;

        match received {
            Ok(Ok(len)) => {
                self.put(server, pooled);
                Ok(PooledReply::new(buf, len))
            }
            Ok(Err(error)) => Err(error),
            Err(_) => Err(ClientError::Timeout),
        }
    }

    async fn connect(&self, server: SocketAddr) -> Result<UdpSocket, ClientError> {
        let socket = UdpSocket::bind(self.local_addr(server)).await?;
        socket.connect(server).await?;
        Ok(socket)
    }

    fn take(&self, server: SocketAddr) -> Option<PooledSocket> {
        let idx = shard_index(self.pool.shards.len(), server);
        let mut pool = self.pool.shards[idx].lock();
        let mut found = None;
        let mut exhausted = false;
        if let Some(idle) = pool.get_mut(&server) {
            while let Some(pooled) = idle.pop() {
                if pooled.uses < MAX_SOCKET_USES && pooled.created.elapsed() < MAX_SOCKET_AGE {
                    found = Some(pooled);
                    break;
                }
            }
            exhausted = idle.is_empty();
        }
        // Drop a server entry once every socket in it has been retired, so
        // churn through many upstreams cannot crowd live servers out of the
        // shard's server limit with empty entries.
        if exhausted {
            pool.remove(&server);
        }
        found
    }

    fn put(&self, server: SocketAddr, mut pooled: PooledSocket) {
        pooled.uses = pooled.uses.saturating_add(1);
        if pooled.uses >= MAX_SOCKET_USES || pooled.created.elapsed() >= MAX_SOCKET_AGE {
            return;
        }
        // Only a socket that stays pooled needs its queue emptied; one that is
        // about to be retired would just pay an extra syscall.
        drain_pending(&pooled.socket);
        let idx = shard_index(self.pool.shards.len(), server);
        let mut pool = self.pool.shards[idx].lock();
        if let Some(idle) = pool.get_mut(&server) {
            push_idle(idle, pooled, self.pool.idle_per_server);
            return;
        }
        evict_server(&mut pool, &server, self.pool.servers_per_shard);
        pool.insert(server, vec![pooled]);
    }
}

/// Discard datagrams already queued on a socket before it returns to the pool.
///
/// A duplicate or spoofed reply that arrives after the accepted answer would
/// otherwise be read by the next exchange and abort it. The loop is bounded so
/// a flood cannot keep it spinning.
fn drain_pending(socket: &UdpSocket) {
    let mut scratch = [0u8; 512];
    for _ in 0..MAX_DRAINED_DATAGRAMS {
        if socket.try_recv(&mut scratch).is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use crate::ClientError;

    #[tokio::test]
    async fn times_out_when_the_server_never_responds() {
        // Keep the socket bound but never read from it so datagrams are silently
        // dropped and the client hits its deadline.
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = server.local_addr().expect("addr");

        let client = UdpClient::try_new(None).expect("client");
        let query = [0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        let error = client
            .send_recv(addr, &query, Duration::from_millis(50))
            .await
            .expect_err("timeout expected");

        assert!(matches!(error, ClientError::Timeout));
        drop(server);
    }

    #[tokio::test]
    async fn reuses_an_idle_socket_for_the_same_server() {
        let listener = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");

        let handler = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = listener.recv_from(&mut buf).await.expect("recv");
            listener.send_to(&buf[..len], peer).await.expect("send");
            let (len, peer) = listener.recv_from(&mut buf).await.expect("recv");
            listener.send_to(&buf[..len], peer).await.expect("send");
        });

        let client = UdpClient::try_new(None).expect("client");
        let query = [0xaa, 0xbb, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        let first = client
            .send_recv(addr, &query, Duration::from_secs(1))
            .await
            .expect("first exchange");
        assert_eq!(&first[..2], &query[..2]);

        let query = [0xcc, 0xdd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        let second = client
            .send_recv(addr, &query, Duration::from_secs(1))
            .await
            .expect("second exchange");
        assert_eq!(&second[..2], &query[..2]);

        handler.await.expect("handler");
    }

    #[tokio::test]
    async fn rejects_a_mismatched_transaction_id_without_waiting_for_the_timeout() {
        let listener = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let addr = listener.local_addr().expect("local address");
        let handler = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (len, peer) = listener.recv_from(&mut buf).await.expect("receive query");
            let query = buf[..len].to_vec();

            let mut wrong_id = query.clone();
            wrong_id[0] ^= 0xff;
            listener
                .send_to(&wrong_id, peer)
                .await
                .expect("send stale reply");
            listener.send_to(&query, peer).await.expect("send reply");
        });

        let client = UdpClient::try_new(None).expect("client");
        let query = [0xaa, 0xbb, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        let error = client
            .send_recv(addr, &query, Duration::from_secs(2))
            .await
            .expect_err("a mismatched transaction ID must abort the exchange");
        assert!(matches!(error, ClientError::UnexpectedReply), "{error}");
        handler.await.expect("handler");
    }

    #[tokio::test]
    async fn rejects_a_short_datagram_instead_of_skipping_it() {
        let listener = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let addr = listener.local_addr().expect("local address");
        let handler = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (len, peer) = listener.recv_from(&mut buf).await.expect("receive query");
            listener
                .send_to(&buf[..len.min(1)], peer)
                .await
                .expect("send short reply");
        });

        let client = UdpClient::try_new(None).expect("client");
        let query = [0xaa, 0xbb, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        let error = client
            .send_recv(addr, &query, Duration::from_millis(100))
            .await
            .expect_err("a one-byte datagram has no transaction ID");
        assert!(matches!(error, ClientError::UnexpectedReply), "{error}");
        handler.await.expect("handler");
    }

    #[tokio::test]
    async fn retires_a_pooled_socket_after_the_reuse_cap() {
        let client = UdpClient::try_new(None).expect("client");
        let server = SocketAddr::from(([192, 0, 2, 1], 53));
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");

        client.put(
            server,
            PooledSocket {
                socket,
                created: Instant::now(),
                uses: 0,
            },
        );
        for _ in 1..MAX_SOCKET_USES {
            let pooled = client.take(server).expect("reuse below the cap is allowed");
            client.put(server, pooled);
        }
        assert!(
            client.take(server).is_none(),
            "a socket at the reuse cap must not be handed out again"
        );
    }

    #[tokio::test]
    async fn does_not_hand_out_a_socket_past_its_maximum_age() {
        let client = UdpClient::try_new(None).expect("client");
        let server = SocketAddr::from(([192, 0, 2, 2], 53));
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let idx = shard_index(client.pool.shards.len(), server);
        client.pool.shards[idx].lock().insert(
            server,
            vec![PooledSocket {
                socket,
                created: Instant::now() - MAX_SOCKET_AGE,
                uses: 0,
            }],
        );

        assert!(
            client.take(server).is_none(),
            "a socket past its maximum age must not be handed out"
        );
    }

    #[tokio::test]
    async fn pool_bounds_the_tracked_server_count() {
        let client = UdpClient::try_new(None).expect("client");
        let limit = client.pool.servers_per_shard;
        // Fill every shard to capacity; `put` only needs a full map to
        // exercise eviction.
        for shard in client.pool.shards.iter() {
            let mut map = shard.lock();
            for port in 0..limit {
                map.insert(SocketAddr::from(([127, 0, 0, 1], port as u16)), Vec::new());
            }
        }

        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let server = SocketAddr::from(([192, 0, 2, 1], 53));
        client.put(
            server,
            PooledSocket {
                socket,
                created: Instant::now(),
                uses: 0,
            },
        );

        let idx = shard_index(client.pool.shards.len(), server);
        let map = client.pool.shards[idx].lock();
        assert_eq!(map.len(), limit);
        assert!(map.contains_key(&server));
    }
}
