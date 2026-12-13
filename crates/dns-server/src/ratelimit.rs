//! Response-rate limiting and per-client concurrency limits.

use std::hash::{BuildHasher, Hash};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

use dashmap::DashMap;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const MAX_TRACKED_CLIENTS: usize = 65_536;

/// Normalize a client address for limiter keying.
///
/// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`, produced by dual-stack
/// listeners for IPv4 clients) collapse to plain IPv4. IPv6 addresses are
/// aggregated to their /56 network: per-address (/128) limits are useless
/// when a client can rotate through a /64 of privacy addresses at will,
/// while a /56 still separates distinct subscriber networks.
#[must_use]
pub fn client_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        canonical @ IpAddr::V4(_) => canonical,
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            let mut network = [0u8; 16];
            network[..8].copy_from_slice(&octets[..8]);
            IpAddr::V6(Ipv6Addr::from(network))
        }
    }
}

/// Maximum entries examined per eviction pass once a table is over its cap.
const EVICTION_BATCH: usize = 512;

/// Eviction passes are spaced this many over-cap checks apart, bounding the
/// per-query scan cost even while an attack keeps the table full.
const EVICTION_TICK: u64 = 64;

/// Visit entries from a rotating starting point.
///
/// Each pass starts at the next shard and walks entries in that shard before
/// moving on, so later shards cannot be starved by fresh entries in the first
/// one. A second rotation moves the starting offset inside each shard once the
/// shard has been visited; together they eventually reach every entry.
///
/// At most `limit` entries are examined per pass. That bound is the important
/// one: under a flood of fresh spoofed sources nothing is stale, and an
/// unbounded scan would walk the whole table every few queries while holding
/// shard locks. Visiting stops early as soon as `visit` returns `false`.
///
/// Returns the number of entries examined.
#[expect(
    unsafe_code,
    reason = "per-shard raw iteration is safe under the shard read guard; see SAFETY comments"
)]
fn for_rotating_entries<K, V, S, F>(
    map: &DashMap<K, V, S>,
    cursor: usize,
    limit: usize,
    mut visit: F,
) -> usize
where
    K: Copy + Eq + Hash,
    S: BuildHasher + Clone,
    F: FnMut(&K, &V) -> bool,
{
    let shards = map.shards();
    if shards.is_empty() {
        return 0;
    }
    let shard_count = shards.len();
    let start = cursor % shard_count;
    let offset_step = cursor / shard_count;
    let mut examined = 0;

    for step in 0..shard_count {
        if examined >= limit {
            break;
        }
        let shard = &shards[(start + step) % shard_count];
        let guard = shard.read();
        let length = guard.len();
        if length == 0 {
            continue;
        }
        // Wrap within the shard so the rotating offset reaches every entry
        // rather than only the tail after it.
        let offset = offset_step % length;
        // SAFETY: the shard's read guard prevents concurrent mutation, so the
        // buckets returned by `RawTable::iter` stay initialized for the loop.
        let (wrapped, head) = unsafe { (guard.iter(), guard.iter()) };
        for bucket in wrapped.skip(offset).chain(head.take(offset)) {
            if examined >= limit {
                return examined;
            }
            examined += 1;
            // SAFETY: `guard` holds the shard's read lock, so every bucket
            // stays initialized and immutable for the whole loop. `as_ref`
            // returns the `(key, SharedValue)` pair stored in that bucket.
            let (key, value) = unsafe { bucket.as_ref() };
            if !visit(key, value.get()) {
                return examined;
            }
        }
    }
    examined
}

/// The action the rate limiter asks the pipeline to take for a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
#[non_exhaustive]
pub enum RateDecision {
    Allow,
    /// Drop the query silently.
    Drop,
    /// Answer with a truncated response so the client retries over TCP.
    Slip,
}

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

/// Per-client-IP token bucket.
#[derive(Clone)]
pub struct RateLimiter {
    inner: Option<Arc<Inner>>,
}

struct Inner {
    capacity: f64,
    refill_per_second: f64,
    slip: u64,
    buckets: DashMap<IpAddr, Bucket>,
    limited: AtomicU64,
    /// Cap on the number of tracked clients.
    max_clients: usize,
    /// Number of tracked clients, maintained on insert/eviction so the hot
    /// path can compare against it without scanning every map shard.
    tracked: AtomicUsize,
    /// Counts over-cap checks so eviction passes can be spaced apart.
    evict_clock: AtomicU64,
}

impl RateLimiter {
    /// `rate` is responses per second; zero disables limiting.
    pub fn new(rate: u32, slip: u32) -> Self {
        Self::with_max_clients(rate, slip, MAX_TRACKED_CLIENTS)
    }

    /// Same as [`Self::new`] with an explicit cap on tracked clients, so
    /// tests can exercise eviction without 65 536 allocations.
    pub(crate) fn with_max_clients(rate: u32, slip: u32, max_clients: usize) -> Self {
        if rate == 0 {
            return Self { inner: None };
        }
        Self {
            inner: Some(Arc::new(Inner {
                capacity: f64::from(rate),
                refill_per_second: f64::from(rate),
                slip: u64::from(slip),
                buckets: DashMap::new(),
                limited: AtomicU64::new(0),
                max_clients: max_clients.max(1),
                tracked: AtomicUsize::new(0),
                evict_clock: AtomicU64::new(0),
            })),
        }
    }

    /// Classify `client`'s next query and consume a token when it is allowed.
    pub fn check(&self, client: IpAddr) -> RateDecision {
        let client = client_key(client);
        let Some(inner) = &self.inner else {
            return RateDecision::Allow;
        };

        let now = Instant::now();
        if inner.tracked.load(Ordering::Relaxed) > inner.max_clients {
            self.evict_stale(inner, now);
        }
        let allowed = {
            let mut bucket = inner.buckets.entry(client).or_insert_with(|| {
                inner.tracked.fetch_add(1, Ordering::Relaxed);
                Bucket {
                    tokens: inner.capacity,
                    last: now,
                }
            });
            let elapsed = now.saturating_duration_since(bucket.last).as_secs_f64();
            bucket.tokens = (bucket.tokens + elapsed * inner.refill_per_second).min(inner.capacity);
            bucket.last = now;
            if bucket.tokens >= 1.0 {
                bucket.tokens -= 1.0;
                true
            } else {
                false
            }
        };

        if allowed {
            return RateDecision::Allow;
        }

        let count = inner.limited.fetch_add(1, Ordering::Relaxed) + 1;
        if inner.slip > 0 && count % inner.slip == 0 {
            RateDecision::Slip
        } else {
            RateDecision::Drop
        }
    }

    /// Evict buckets that have been idle long enough to refill completely.
    ///
    /// A bucket untouched for at least one full refill window holds a full
    /// complement of tokens, exactly like a newly inserted one, so removing
    /// it cannot change any future decision for that client. Evicting only
    /// those entries keeps the table bounded without the previous whole-table
    /// `clear()`, which let an attacker flood the table with spoofed sources
    /// and reset every client's rate limit at once.
    ///
    /// Returns the number of buckets removed.
    fn evict_stale(&self, inner: &Inner, now: Instant) -> usize {
        let tick = inner.evict_clock.fetch_add(1, Ordering::Relaxed);
        if !tick.is_multiple_of(EVICTION_TICK) {
            return 0;
        }
        self.evict_stale_pass_at(inner, now, (tick / EVICTION_TICK) as usize)
    }

    /// One eviction pass starting from a rotating cursor.
    fn evict_stale_pass_at(&self, inner: &Inner, now: Instant, cursor: usize) -> usize {
        // Collect first: the shard read locks must be released before removal.
        let mut stale = Vec::new();
        for_rotating_entries(&inner.buckets, cursor, EVICTION_BATCH, |client, bucket| {
            if now.saturating_duration_since(bucket.last).as_secs_f64() * inner.refill_per_second
                >= inner.capacity
            {
                stale.push((*client, bucket.last));
            }
            true
        });
        let mut removed = 0;
        for (client, last) in stale {
            // `last` pins the observed state: if the client was touched
            // between the scan and the removal, leave it alone.
            if inner
                .buckets
                .remove_if(&client, |_, bucket| bucket.last == last)
                .is_some()
            {
                inner.tracked.fetch_sub(1, Ordering::Relaxed);
                removed += 1;
            }
        }
        removed
    }

    /// Return the number of queries dropped by the rate limiter.
    pub fn limited_count(&self) -> u64 {
        self.inner
            .as_ref()
            .map_or(0, |inner| inner.limited.load(Ordering::Relaxed))
    }
}

/// Bounds concurrent in-flight queries per client IP.
#[derive(Clone)]
pub struct ClientConcurrency {
    max: usize,
    per_client: Arc<DashMap<IpAddr, Arc<Semaphore>>>,
    global: Arc<Semaphore>,
    /// Cap on the number of tracked clients.
    max_clients: usize,
    /// Number of tracked clients, maintained on insert/eviction so the hot
    /// path can compare against it without scanning every map shard.
    tracked: Arc<AtomicUsize>,
    /// Counts over-cap acquisitions so eviction passes can be spaced apart.
    /// `Arc` so clones of the limiter share one clock.
    evict_clock: Arc<AtomicU64>,
}

/// Keeps a per-client and a global slot alive for the duration of a query.
pub struct Permit {
    _client: OwnedSemaphorePermit,
    _global: OwnedSemaphorePermit,
}

/// Simultaneous TCP/DoT/DoH connections allowed from one client IP.
///
/// The global connection semaphore bounds total file descriptors; this
/// per-IP cap stops a single address from consuming the whole pool while
/// other clients wait. It is deliberately generous: legitimate resolvers
/// behind one NAT address rarely hold this many connections at once.
pub(crate) const MAX_CONNECTIONS_PER_IP: usize = 256;

/// Bounds concurrent connection-oriented connections per client IP.
#[derive(Clone)]
pub struct ConnectionLimiter {
    max_per_ip: usize,
    counts: Arc<DashMap<IpAddr, Arc<AtomicUsize>>>,
}

/// One per-IP connection slot, released on drop.
pub struct ConnectionPermit {
    limiter: ConnectionLimiter,
    ip: IpAddr,
    counter: Arc<AtomicUsize>,
}

impl ConnectionLimiter {
    /// Create a limiter allowing at most `max_per_ip` connections per IP.
    pub fn new(max_per_ip: usize) -> Self {
        Self {
            max_per_ip,
            counts: Arc::new(DashMap::new()),
        }
    }

    /// Claim one connection slot for `ip`, or return `None` when the IP is
    /// already at its cap.
    pub fn try_acquire(&self, ip: IpAddr) -> Option<ConnectionPermit> {
        let ip = client_key(ip);
        let counter = {
            let entry = self.counts.entry(ip).or_default();
            Arc::clone(&entry)
        };
        loop {
            let current = counter.load(Ordering::Relaxed);
            if current >= self.max_per_ip {
                return None;
            }
            if counter
                .compare_exchange(current, current + 1, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return Some(ConnectionPermit {
                    limiter: self.clone(),
                    ip,
                    counter,
                });
            }
        }
    }
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        if self.counter.fetch_sub(1, Ordering::Relaxed) == 1 {
            let counter = Arc::clone(&self.counter);
            self.limiter
                .counts
                .remove_if(&self.ip, |_, value| Arc::ptr_eq(value, &counter));
        }
    }
}

impl ClientConcurrency {
    /// Create a limiter with the given per-client and global concurrency caps.
    pub fn new(max_per_client: usize, max_global: usize) -> Self {
        Self::with_max_clients(max_per_client, max_global, MAX_TRACKED_CLIENTS)
    }

    /// Same as [`Self::new`] with an explicit cap on tracked clients, so
    /// tests can exercise eviction without 65 536 allocations.
    pub(crate) fn with_max_clients(
        max_per_client: usize,
        max_global: usize,
        max_clients: usize,
    ) -> Self {
        Self {
            max: max_per_client.max(1),
            per_client: Arc::new(DashMap::new()),
            global: Arc::new(Semaphore::new(max_global.max(1))),
            max_clients: max_clients.max(1),
            tracked: Arc::new(AtomicUsize::new(0)),
            evict_clock: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Try to reserve a slot. Returns `None` when the client or the server as
    /// a whole is already at its limit.
    pub fn try_acquire(&self, client: IpAddr) -> Option<Permit> {
        let client = client_key(client);
        if self.tracked.load(Ordering::Relaxed) > self.max_clients {
            self.evict_idle();
        }
        // The common case is an existing client: take a shared lock instead of
        // the entry API's exclusive shard lock.
        let semaphore = match self.per_client.get(&client) {
            Some(entry) => Arc::clone(entry.value()),
            None => self
                .per_client
                .entry(client)
                .or_insert_with(|| {
                    self.tracked.fetch_add(1, Ordering::Relaxed);
                    Arc::new(Semaphore::new(self.max))
                })
                .clone(),
        };
        let client_permit = semaphore.try_acquire_owned().ok()?;
        let global_permit = self.global.clone().try_acquire_owned().ok()?;
        Some(Permit {
            _client: client_permit,
            _global: global_permit,
        })
    }

    /// Drop entries whose semaphore has every permit available, meaning no
    /// query currently holds a slot for that client. Evicting only those
    /// keeps per-client limits intact for active clients; the previous
    /// whole-map `clear()` reset every client's limit whenever spoofed
    /// sources pushed the table over its cap.
    ///
    /// `available_permits` is approximate under contention, so a permit
    /// acquired in the moment between the re-check below and the removal
    /// could leave that client briefly on a fresh semaphore while its old
    /// permits wind down — at worst a transient, bounded overshoot.
    ///
    /// Returns the number of entries removed.
    fn evict_idle(&self) -> usize {
        let tick = self.evict_clock.fetch_add(1, Ordering::Relaxed);
        if !tick.is_multiple_of(EVICTION_TICK) {
            return 0;
        }
        self.evict_idle_pass_at((tick / EVICTION_TICK) as usize)
    }

    /// One eviction pass starting from a rotating cursor.
    fn evict_idle_pass_at(&self, cursor: usize) -> usize {
        // Collect first: the shard read locks must be released before removal.
        let mut idle = Vec::new();
        for_rotating_entries(
            &self.per_client,
            cursor,
            EVICTION_BATCH,
            |client, semaphore| {
                if semaphore.available_permits() >= self.max {
                    idle.push(*client);
                }
                true
            },
        );
        let mut removed = 0;
        for client in idle {
            if self
                .per_client
                .remove_if(&client, |_, semaphore| {
                    semaphore.available_permits() >= self.max
                })
                .is_some()
            {
                self.tracked.fetch_sub(1, Ordering::Relaxed);
                removed += 1;
            }
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::thread;
    use std::time::{Duration, Instant};

    use dashmap::DashMap;

    use super::{
        ClientConcurrency, ConnectionLimiter, EVICTION_BATCH, RateDecision, RateLimiter,
        for_rotating_entries,
    };

    /// The maintained entry count must match the map, otherwise the hot-path
    /// cap check either never evicts or evicts too early.
    fn assert_tracked_matches_len(limiter: &RateLimiter) {
        let Some(inner) = &limiter.inner else {
            return;
        };
        assert_eq!(
            inner.tracked.load(Ordering::Relaxed),
            inner.buckets.len(),
            "tracked count drifted from bucket map"
        );
    }

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
    }

    fn ip_index(index: u16) -> IpAddr {
        let high = u8::try_from(index / 256).expect("third octet");
        let low = u8::try_from(index % 256).expect("fourth octet");
        IpAddr::V4(Ipv4Addr::new(192, 0, high, low))
    }

    #[test]
    fn disabled_limiter_allows_everything() {
        let limiter = RateLimiter::new(0, 2);
        for _ in 0..100 {
            assert_eq!(
                limiter.check(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                RateDecision::Allow
            );
        }
    }

    #[test]
    fn limits_and_slips() {
        let limiter = RateLimiter::new(1, 2);
        let client = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(limiter.check(client), RateDecision::Allow);
        assert_eq!(limiter.check(client), RateDecision::Drop);
        assert_eq!(limiter.check(client), RateDecision::Slip);
        assert_eq!(limiter.check(client), RateDecision::Drop);
    }

    /// A table over its cap must not be wiped wholesale: a client whose
    /// bucket was just drained must stay limited. Regression test for the
    /// old `clear()` that let spoofed sources reset every rate limit.
    #[test]
    fn overflow_does_not_reset_active_client_limit() {
        let limiter = RateLimiter::with_max_clients(1, 0, 4);
        let client = ip(1);
        assert_eq!(limiter.check(client), RateDecision::Allow);
        assert_eq!(limiter.check(client), RateDecision::Drop);
        // Four more clients push the table past its cap of four.
        for last in 2..=5 {
            assert_eq!(limiter.check(ip(last)), RateDecision::Allow);
        }
        let inner = limiter.inner.as_ref().map(Arc::clone).expect("limiter");
        assert!(inner.buckets.len() > inner.max_clients);
        assert!(inner.buckets.contains_key(&client));
        // The active client keeps its drained bucket: it does not regain a
        // full complement of tokens just because the table overflowed.
        assert_eq!(limiter.check(client), RateDecision::Drop);
    }

    /// Buckets idle for at least one full refill window are refilled and
    /// therefore safe to evict; fresh buckets survive.
    #[test]
    fn evict_stale_removes_only_refilled_buckets() {
        let limiter = RateLimiter::with_max_clients(1, 1, 100);
        assert_eq!(limiter.check(ip(1)), RateDecision::Allow);
        assert_eq!(limiter.check(ip(2)), RateDecision::Allow);
        let inner = limiter.inner.as_ref().map(Arc::clone).expect("limiter");

        // A clock two seconds ahead: both buckets refilled a window ago.
        let future = Instant::now() + Duration::from_secs(2);
        assert_eq!(limiter.evict_stale_pass_at(&inner, future, 0), 2);
        assert_eq!(inner.buckets.len(), 0);
        assert_tracked_matches_len(&limiter);

        // A bucket touched just before the scan's clock is kept.
        assert_eq!(limiter.check(ip(3)), RateDecision::Allow);
        assert_eq!(limiter.evict_stale_pass_at(&inner, Instant::now(), 0), 0);
        assert_eq!(inner.buckets.len(), 1);
        assert_tracked_matches_len(&limiter);
    }

    /// With the table sitting over its cap, a later check evicts the stale
    /// entries but keeps the recently active ones.
    #[test]
    fn overflow_evicts_stale_but_keeps_active() {
        let limiter = RateLimiter::with_max_clients(1, 0, 4);
        // Four clients fill the table to its cap, each spending its token.
        for last in 1..=4 {
            let _ = limiter.check(ip(last));
        }
        // Age the buckets past one full refill window.
        thread::sleep(Duration::from_millis(1100));
        // The active client refreshes its bucket ...
        assert_eq!(limiter.check(ip(1)), RateDecision::Allow);
        // ... a fresh client pushes the table over its cap ...
        assert_eq!(limiter.check(ip(5)), RateDecision::Allow);
        // ... and the next check evicts only the aged buckets.
        let inner = limiter.inner.as_ref().map(Arc::clone).expect("limiter");
        assert_eq!(limiter.check(ip(1)), RateDecision::Drop);
        assert_eq!(inner.buckets.len(), 2);
        assert!(inner.buckets.contains_key(&ip(1)));
        assert!(inner.buckets.contains_key(&ip(5)));
        assert!(!inner.buckets.contains_key(&ip(2)));
        assert!(!inner.buckets.contains_key(&ip(3)));
        assert!(!inner.buckets.contains_key(&ip(4)));
        assert_tracked_matches_len(&limiter);
    }

    /// A rotating pass must reach stale entries past the old fixed prefix;
    /// otherwise a flood of fresh sources pins the first batch in place and
    /// lets the table grow without bound.
    #[test]
    fn rotating_eviction_reaches_stale_entries_past_first_batch() {
        let client_count = EVICTION_BATCH + 88;
        let limiter = RateLimiter::with_max_clients(1, 0, client_count * 2);
        for index in 0..client_count as u16 {
            assert_eq!(limiter.check(ip_index(index)), RateDecision::Allow);
        }
        let inner = limiter.inner.as_ref().map(Arc::clone).expect("limiter");
        let past = Instant::now();
        let now = past + Duration::from_secs(10);

        let fresh: Vec<IpAddr> = inner
            .buckets
            .iter()
            .take(EVICTION_BATCH)
            .map(|entry| *entry.key())
            .collect();
        for mut entry in inner.buckets.iter_mut() {
            entry.value_mut().last = past;
        }
        for client in &fresh {
            inner.buckets.get_mut(client).expect("fresh entry").last = now;
        }

        assert_eq!(
            limiter.evict_stale_pass_at(&inner, now, 0),
            0,
            "the first pass only sees the fresh prefix"
        );
        let mut removed = 0;
        for pass in 1..1_000 {
            removed += limiter.evict_stale_pass_at(&inner, now, pass);
            if inner.buckets.len() == EVICTION_BATCH {
                break;
            }
        }
        assert_eq!(removed, client_count - EVICTION_BATCH);
        assert_eq!(inner.buckets.len(), EVICTION_BATCH);
        assert!(
            fresh
                .iter()
                .all(|client| inner.buckets.contains_key(client))
        );
        assert_tracked_matches_len(&limiter);
    }

    /// Repeated acquisitions for one client must reuse its semaphore and not
    /// grow the tracked count (the map's shared-lock fast path).
    #[test]
    fn repeated_acquires_reuse_one_entry() {
        let cc = ClientConcurrency::with_max_clients(4, 8, 8);
        for _ in 0..100 {
            assert!(cc.try_acquire(ip(1)).is_some());
        }
        assert_eq!(cc.per_client.len(), 1);
        assert_eq!(cc.tracked.load(Ordering::Relaxed), 1);
    }

    /// Overflow eviction must never drop a semaphore whose client still
    /// holds permits; released slots are fair game.
    #[test]
    fn eviction_keeps_clients_holding_permits() {
        let cc = ClientConcurrency::with_max_clients(1, 8, 2);
        let a = cc.try_acquire(ip(1)).expect("first client acquires");
        let _b = cc.try_acquire(ip(2)).expect("second client acquires");
        let _c = cc.try_acquire(ip(3)).expect("third client acquires");
        assert_eq!(cc.per_client.len(), 3);
        assert_eq!(cc.tracked.load(Ordering::Relaxed), 3);
        // All three hold permits, so nothing is evictable ...
        assert_eq!(cc.evict_idle_pass_at(0), 0);
        assert_eq!(cc.per_client.len(), 3);
        // ... a client at its limit stays capped ...
        assert!(cc.try_acquire(ip(2)).is_none());
        // ... and once `a` releases its slot, the next eviction pass removes
        // only the idle entry.
        drop(a);
        assert_eq!(cc.evict_idle_pass_at(0), 1);
        assert_eq!(cc.per_client.len(), 2);
        assert_eq!(cc.tracked.load(Ordering::Relaxed), 2);
        assert!(!cc.per_client.contains_key(&ip(1)));
        assert!(cc.per_client.contains_key(&ip(2)));
        assert!(cc.per_client.contains_key(&ip(3)));
        // Eviction leaves the limiter fully functional.
        assert!(cc.try_acquire(ip(4)).is_some());
    }

    /// Idle semaphores beyond the old fixed prefix must still be evictable.
    #[test]
    fn rotating_eviction_reaches_idle_entries_past_first_batch() {
        let client_count = EVICTION_BATCH + 88;
        let cc = ClientConcurrency::with_max_clients(1, client_count, client_count * 2);
        let permits: Vec<(IpAddr, _)> = (0..client_count as u16)
            .map(|index| {
                let client = ip_index(index);
                let permit = cc.try_acquire(client).expect("client acquires");
                (client, permit)
            })
            .collect();
        let busy: HashSet<IpAddr> = cc
            .per_client
            .iter()
            .take(EVICTION_BATCH)
            .map(|entry| *entry.key())
            .collect();

        let mut active = Vec::new();
        for (client, permit) in permits {
            if busy.contains(&client) {
                active.push(permit);
            } else {
                drop(permit);
            }
        }

        let mut removed = 0;
        for pass in 0..1_000 {
            removed += cc.evict_idle_pass_at(pass);
            if cc.per_client.len() == EVICTION_BATCH {
                break;
            }
        }
        assert_eq!(removed, client_count - EVICTION_BATCH);
        assert_eq!(cc.per_client.len(), EVICTION_BATCH);
        assert_eq!(cc.tracked.load(Ordering::Relaxed), EVICTION_BATCH);
        assert!(busy.iter().all(|client| cc.per_client.contains_key(client)));
        assert!(!active.is_empty());
    }

    #[test]
    fn rotating_iteration_ignores_an_empty_map() {
        let map: DashMap<IpAddr, u8> = DashMap::new();
        let mut visited = false;
        for_rotating_entries(&map, 0, EVICTION_BATCH, |_, _| {
            visited = true;
            true
        });
        assert!(!visited);
    }

    #[test]
    fn rotating_iteration_stops_when_visit_returns_false() {
        let map: DashMap<IpAddr, u8> = DashMap::new();
        map.insert(ip(1), 1);
        map.insert(ip(2), 2);
        let mut visited = 0;
        for_rotating_entries(&map, 0, EVICTION_BATCH, |_, _| {
            visited += 1;
            false
        });
        assert_eq!(visited, 1);
    }

    #[test]
    fn rotating_iteration_examines_at_most_one_batch() {
        let map: DashMap<IpAddr, u8> = DashMap::new();
        for index in 0..(EVICTION_BATCH * 3) as u16 {
            map.insert(ip_index(index), 1);
        }

        let examined = for_rotating_entries(&map, 0, EVICTION_BATCH, |_, _| true);

        assert_eq!(examined, EVICTION_BATCH);
    }

    #[test]
    fn non_tick_over_cap_check_skips_stale_eviction() {
        let limiter = RateLimiter::with_max_clients(1, 0, 1);
        assert_eq!(limiter.check(ip(1)), RateDecision::Allow);
        assert_eq!(limiter.check(ip(2)), RateDecision::Allow);
        assert_eq!(limiter.check(ip(3)), RateDecision::Allow);
        let inner = limiter.inner.as_ref().map(Arc::clone).expect("limiter");
        for mut entry in inner.buckets.iter_mut() {
            entry.value_mut().last = Instant::now();
        }

        inner.evict_clock.store(1, Ordering::Relaxed);
        let future = Instant::now() + Duration::from_secs(2);
        assert_eq!(limiter.evict_stale(&inner, future), 0);

        assert_eq!(inner.buckets.len(), 3);
        assert_tracked_matches_len(&limiter);
    }

    #[test]
    fn stale_eviction_stops_after_one_batch() {
        let client_count = EVICTION_BATCH + 10;
        let limiter = RateLimiter::with_max_clients(1, 0, client_count * 2);
        for index in 0..client_count as u16 {
            assert_eq!(limiter.check(ip_index(index)), RateDecision::Allow);
        }
        let inner = limiter.inner.as_ref().map(Arc::clone).expect("limiter");

        assert_eq!(
            limiter.evict_stale_pass_at(&inner, Instant::now() + Duration::from_secs(2), 0),
            EVICTION_BATCH
        );

        assert_eq!(inner.buckets.len(), client_count - EVICTION_BATCH);
        assert_tracked_matches_len(&limiter);
    }

    #[test]
    fn limited_count_tracks_only_limited_queries() {
        let disabled = RateLimiter::new(0, 0);
        assert_eq!(disabled.check(ip(1)), RateDecision::Allow);
        assert_eq!(disabled.limited_count(), 0);

        let limiter = RateLimiter::new(1, 0);
        let shared = limiter.clone();
        assert_eq!(limiter.check(ip(2)), RateDecision::Allow);
        assert_eq!(limiter.limited_count(), 0);
        assert_eq!(limiter.check(ip(2)), RateDecision::Drop);
        assert_eq!(limiter.check(ip(2)), RateDecision::Drop);

        assert_eq!(limiter.limited_count(), 2);
        assert_eq!(shared.limited_count(), 2);
    }

    #[test]
    fn non_tick_over_cap_check_skips_idle_eviction() {
        let cc = ClientConcurrency::with_max_clients(1, 8, 1);
        let first = cc.try_acquire(ip(1)).expect("first acquire");
        cc.evict_clock.store(1, Ordering::Relaxed);
        let second = cc.try_acquire(ip(2)).expect("second acquire");
        let third = cc.try_acquire(ip(3)).expect("third acquire");
        assert_eq!(cc.per_client.len(), 3);
        drop((first, second, third));

        cc.evict_clock.store(1, Ordering::Relaxed);
        assert_eq!(cc.evict_idle(), 0);

        assert_eq!(cc.per_client.len(), 3);
        assert_eq!(cc.tracked.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn idle_eviction_stops_after_one_batch() {
        let client_count = EVICTION_BATCH + 10;
        let cc = ClientConcurrency::with_max_clients(1, client_count, client_count * 2);
        let permits: Vec<_> = (0..client_count as u16)
            .map(|index| cc.try_acquire(ip_index(index)).expect("client acquires"))
            .collect();
        drop(permits);

        assert_eq!(cc.evict_idle_pass_at(0), EVICTION_BATCH);

        assert_eq!(cc.per_client.len(), client_count - EVICTION_BATCH);
        assert_eq!(
            cc.tracked.load(Ordering::Relaxed),
            client_count - EVICTION_BATCH
        );
    }

    #[test]
    fn connection_limiter_caps_one_ip_without_affecting_others() {
        let limiter = ConnectionLimiter::new(2);
        let first = limiter.try_acquire(ip(1)).expect("first connection");
        let second = limiter.try_acquire(ip(1)).expect("second connection");
        assert!(
            limiter.try_acquire(ip(1)).is_none(),
            "third connection from the same IP exceeds the cap"
        );
        let _other = limiter
            .try_acquire(ip(2))
            .expect("a different IP is unaffected");

        drop(first);
        let third = limiter
            .try_acquire(ip(1))
            .expect("releasing a slot frees it again");
        drop((second, third, _other));
        assert_eq!(
            limiter.counts.len(),
            0,
            "counters are removed when the last slot is released"
        );
    }

    #[test]
    fn connection_limiter_zero_cap_rejects_everything() {
        let limiter = ConnectionLimiter::new(0);
        assert!(limiter.try_acquire(ip(1)).is_none());
    }

    #[test]
    fn client_key_collapses_mapped_v4_and_aggregates_v6_to_56() {
        use std::net::Ipv6Addr;

        let mapped = IpAddr::V6(Ipv6Addr::from([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1,
        ]));
        assert_eq!(super::client_key(mapped), ip(1));

        let a = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 3, 4, 5, 6));
        let same_network = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 0xff00, 9, 9, 9));
        let other_network = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 3, 3, 4, 5, 6));
        assert_eq!(
            super::client_key(a),
            super::client_key(same_network),
            "hosts inside one /56 share a bucket"
        );
        assert_ne!(
            super::client_key(a),
            super::client_key(other_network),
            "different /56 networks stay separate"
        );
    }

    #[test]
    fn rate_limiter_shares_buckets_across_a_v6_56_and_mapped_v4() {
        use std::net::Ipv6Addr;

        let limiter = RateLimiter::with_max_clients(1, 0, 16);
        let host_a = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 3, 4, 5, 6));
        let host_b = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 7, 8, 9, 10));
        assert_eq!(limiter.check(host_a), RateDecision::Allow);
        assert_eq!(
            limiter.check(host_b),
            RateDecision::Drop,
            "rotating privacy addresses inside one /56 share the bucket"
        );

        let mapped = IpAddr::V6(Ipv6Addr::from([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 7,
        ]));
        assert_eq!(limiter.check(ip(7)), RateDecision::Allow);
        assert_eq!(
            limiter.check(mapped),
            RateDecision::Drop,
            "an IPv4-mapped twin shares the plain IPv4 bucket"
        );
    }
}
