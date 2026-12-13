//! Per-server infrastructure cache: RTT, lameness, EDNS/0x20 capabilities.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use moka::sync::Cache;

/// Per-upstream infrastructure state: smoothed RTT, failure counters,
/// lameness, backoff, and capability flags.
#[derive(Clone, Debug)]
pub struct InfraEntry {
    pub rtt: Duration,
    pub timeouts: u32,
    pub failures: u32,
    pub lame: bool,
    /// Earliest time at which this server should be tried again.
    pub retry_at: Option<Instant>,
    /// Whether the server preserves QNAME case (DNS 0x20).
    pub caps_ok: bool,
    /// Recent responses that failed the QNAME-case comparison.
    pub caps_failures: u32,
    /// When the most recent case mismatch was observed.
    pub caps_failed_at: Option<Instant>,
    pub last_update: Instant,
}

impl Default for InfraEntry {
    fn default() -> Self {
        Self {
            rtt: Duration::from_millis(376),
            timeouts: 0,
            failures: 0,
            lame: false,
            retry_at: None,
            caps_ok: true,
            caps_failures: 0,
            caps_failed_at: None,
            last_update: Instant::now(),
        }
    }
}

/// Point-in-time state of one tracked upstream, for reporting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InfraSnapshot {
    /// Upstream address.
    pub address: SocketAddr,
    /// Smoothed round-trip time.
    pub rtt: Duration,
    /// Consecutive timeouts.
    pub timeouts: u32,
    /// Consecutive non-timeout failures.
    pub failures: u32,
    /// Whether the upstream is considered lame.
    pub lame: bool,
    /// Whether the upstream is inside its retry backoff window.
    pub backed_off: bool,
    /// Whether the upstream preserves QNAME case (DNS 0x20).
    pub caps_ok: bool,
}

/// Base delay before retrying a failing server. Each consecutive failure
/// doubles the delay, capped at [`BACKOFF_MAX`].
const BACKOFF_BASE: Duration = Duration::from_millis(250);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
/// Case mismatches inside this window accumulate toward disabling 0x20.
const CAPS_FAILURE_WINDOW: Duration = Duration::from_secs(300);
/// Repeated case mismatches needed before 0x20 is retired for a server.
/// One spoofed packet must not be enough.
const CAPS_FAILURE_THRESHOLD: u32 = 3;

fn backoff_delay(attempts: u32) -> Duration {
    let shift = attempts.saturating_sub(1).min(7);
    BACKOFF_BASE.saturating_mul(1u32 << shift).min(BACKOFF_MAX)
}

fn schedule_backoff(entry: &mut InfraEntry) {
    let attempts = entry.timeouts.saturating_add(entry.failures).max(1);
    entry.retry_at = Some(Instant::now() + backoff_delay(attempts));
}

/// Tracks per-upstream infrastructure state for server selection and reporting.
#[derive(Clone)]
pub struct InfraCache {
    // `SocketAddr` is `Hash + Eq`, so keying by it directly avoids the
    // per-lookup `String` allocation that formatting the address caused.
    cache: Cache<SocketAddr, InfraEntry>,
    min_rtt: Duration,
}

/// Default lifetime of an infrastructure entry.
pub const DEFAULT_INFRA_TTL: Duration = Duration::from_secs(3_600);

impl InfraCache {
    /// Build a cache with the default entry lifetime and no RTT floor.
    #[must_use]
    pub fn new(max_capacity: u64) -> Self {
        Self::with_options(max_capacity, DEFAULT_INFRA_TTL, Duration::ZERO)
    }

    /// Build a cache with explicit capacity, entry lifetime, and RTT floor.
    ///
    /// `min_rtt` mirrors Unbound's `infra-cache-min-rtt`: stored RTTs below it
    /// are raised so server selection does not over-favour a single sample.
    #[must_use]
    pub fn with_options(max_capacity: u64, ttl: Duration, min_rtt: Duration) -> Self {
        Self {
            cache: Cache::builder()
                .max_capacity(max_capacity)
                .time_to_live(ttl)
                .build(),
            min_rtt,
        }
    }

    /// Return the cached infrastructure entry for `addr`, if present.
    #[must_use]
    pub fn get(&self, addr: &SocketAddr) -> Option<InfraEntry> {
        self.cache.get(addr)
    }

    fn entry(&self, addr: &SocketAddr) -> InfraEntry {
        self.cache.get(addr).unwrap_or_default()
    }

    fn store(&self, addr: &SocketAddr, mut entry: InfraEntry) {
        entry.last_update = Instant::now();
        self.cache.insert(*addr, entry);
    }

    /// Fold a new round-trip sample into `addr`'s smoothed RTT and clear its
    /// failure state.
    pub fn update_rtt(&self, addr: &SocketAddr, rtt: Duration) {
        let mut entry = self.entry(addr);
        // Exponential moving average.
        entry.rtt =
            Duration::from_micros((entry.rtt.as_micros() as u64 * 7 + rtt.as_micros() as u64) / 8);
        if entry.rtt < self.min_rtt {
            entry.rtt = self.min_rtt;
        }
        entry.timeouts = 0;
        entry.failures = 0;
        entry.lame = false;
        entry.retry_at = None;
        self.store(addr, entry);
    }

    /// Record a timeout for `addr`, mark it lame after repeated timeouts, and
    /// schedule a retry backoff.
    pub fn record_timeout(&self, addr: &SocketAddr) {
        let mut entry = self.entry(addr);
        entry.timeouts = entry.timeouts.saturating_add(1);
        if entry.timeouts >= 3 {
            entry.lame = true;
        }
        schedule_backoff(&mut entry);
        self.store(addr, entry);
    }

    /// Record a SERVFAIL/REFUSED-style failure. A single transient error does
    /// not make a server lame; repeated failures do.
    pub fn record_failure(&self, addr: &SocketAddr) {
        let mut entry = self.entry(addr);
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= 5 {
            entry.lame = true;
        }
        schedule_backoff(&mut entry);
        self.store(addr, entry);
    }

    /// Mark `addr` lame and back it off for the maximum retry delay.
    pub fn mark_lame(&self, addr: &SocketAddr) {
        let mut entry = self.entry(addr);
        entry.lame = true;
        entry.retry_at = Some(Instant::now() + BACKOFF_MAX);
        self.store(addr, entry);
    }

    /// Return whether `addr` has been marked lame.
    #[must_use]
    pub fn is_lame(&self, addr: &SocketAddr) -> bool {
        self.get(addr).is_some_and(|entry| entry.lame)
    }

    /// True while the server is inside its retry backoff window.
    #[must_use]
    pub fn is_backed_off(&self, addr: &SocketAddr) -> bool {
        self.backoff_remaining(addr).is_some()
    }

    /// Time left in the current backoff window, if any.
    #[must_use]
    pub fn backoff_remaining(&self, addr: &SocketAddr) -> Option<Duration> {
        let retry_at = self.get(addr)?.retry_at?;
        let remaining = retry_at.saturating_duration_since(Instant::now());
        (!remaining.is_zero()).then_some(remaining)
    }

    /// Report the most recently used upstreams, newest first.
    ///
    /// `limit` bounds the result so a large cache cannot overflow the control
    /// socket's response. The second value counts entries left out.
    #[must_use]
    pub fn snapshot(&self, limit: usize) -> (Vec<InfraSnapshot>, usize) {
        let now = Instant::now();
        let mut entries = self
            .cache
            .iter()
            .map(|(address, entry)| {
                (
                    entry.last_update,
                    *address,
                    InfraSnapshot {
                        address: *address,
                        rtt: entry.rtt,
                        timeouts: entry.timeouts,
                        failures: entry.failures,
                        lame: entry.lame,
                        backed_off: entry.retry_at.is_some_and(|retry| retry > now),
                        caps_ok: entry.caps_ok,
                    },
                )
            })
            .collect::<Vec<_>>();
        let omitted = entries.len().saturating_sub(limit);
        entries.sort_by(|(left_time, left_addr, _), (right_time, right_addr, _)| {
            right_time
                .cmp(left_time)
                .then_with(|| left_addr.cmp(right_addr))
        });
        (
            entries
                .into_iter()
                .take(limit)
                .map(|(_, _, snapshot)| snapshot)
                .collect(),
            omitted,
        )
    }

    /// Return whether `addr` is believed to preserve QNAME case (DNS 0x20).
    #[must_use]
    pub fn caps_supported(&self, addr: &SocketAddr) -> bool {
        self.get(addr).is_none_or(|entry| entry.caps_ok)
    }

    /// Record that `addr` does not preserve QNAME case.
    pub fn mark_caps_unsupported(&self, addr: &SocketAddr) {
        let mut entry = self.entry(addr);
        entry.caps_ok = false;
        self.store(addr, entry);
    }

    /// Record one QNAME-case mismatch.
    ///
    /// Mismatches decay after `CAPS_FAILURE_WINDOW` without another one, and
    /// 0x20 is retired only after `CAPS_FAILURE_THRESHOLD` mismatches in that
    /// window. A single spoofed packet therefore cannot permanently downgrade
    /// a server to lowercase queries.
    pub fn record_caps_mismatch(&self, addr: &SocketAddr) {
        let now = Instant::now();
        let mut entry = self.entry(addr);
        if entry
            .caps_failed_at
            .is_none_or(|at| now.duration_since(at) > CAPS_FAILURE_WINDOW)
        {
            entry.caps_failures = 0;
        }
        entry.caps_failures = entry.caps_failures.saturating_add(1);
        entry.caps_failed_at = Some(now);
        if entry.caps_failures >= CAPS_FAILURE_THRESHOLD {
            entry.caps_ok = false;
        }
        self.store(addr, entry);
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::{Duration, Instant};

    use super::InfraCache;

    fn address() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 53)
    }

    #[test]
    fn tracks_rtt_and_lameness() {
        let cache = InfraCache::new(16);
        assert!(!cache.is_lame(&address()));
        cache.mark_lame(&address());
        assert!(cache.is_lame(&address()));

        cache.update_rtt(&address(), Duration::from_millis(50));
        let entry = cache.get(&address()).expect("entry");
        assert!(entry.rtt < Duration::from_millis(376));
        assert_eq!(entry.timeouts, 0);
    }

    #[test]
    fn applies_the_configured_rtt_floor() {
        let cache = InfraCache::with_options(16, Duration::from_secs(60), Duration::from_secs(1));
        cache.update_rtt(&address(), Duration::from_millis(1));
        let entry = cache.get(&address()).expect("entry");
        assert_eq!(entry.rtt, Duration::from_secs(1));
    }

    #[test]
    fn remembers_caps_failure() {
        let cache = InfraCache::new(16);
        assert!(cache.caps_supported(&address()));
        cache.mark_caps_unsupported(&address());
        assert!(!cache.caps_supported(&address()));
    }

    #[test]
    fn repeated_caps_mismatches_retire_0x20() {
        let cache = InfraCache::new(16);
        assert!(cache.caps_supported(&address()));
        cache.record_caps_mismatch(&address());
        assert!(
            cache.caps_supported(&address()),
            "one mismatch is not enough"
        );
        cache.record_caps_mismatch(&address());
        assert!(
            cache.caps_supported(&address()),
            "two mismatches are not enough"
        );
        cache.record_caps_mismatch(&address());
        assert!(!cache.caps_supported(&address()));
    }

    #[test]
    fn caps_mismatches_decay_after_the_window() {
        let cache = InfraCache::new(16);
        let mut entry = cache.entry(&address());
        entry.caps_failures = 2;
        entry.caps_failed_at = Some(Instant::now() - super::CAPS_FAILURE_WINDOW);
        cache.store(&address(), entry);

        cache.record_caps_mismatch(&address());
        assert_eq!(cache.get(&address()).expect("entry").caps_failures, 1);
    }

    #[test]
    fn backoff_doubles_and_is_capped() {
        assert_eq!(super::backoff_delay(1), Duration::from_millis(250));
        assert_eq!(super::backoff_delay(2), Duration::from_millis(500));
        assert_eq!(super::backoff_delay(3), Duration::from_millis(1000));
        assert_eq!(super::backoff_delay(8), Duration::from_secs(30));
        assert_eq!(super::backoff_delay(100), Duration::from_secs(30));
    }

    #[test]
    fn failures_schedule_a_backoff_and_success_clears_it() {
        let cache = InfraCache::new(16);
        assert!(!cache.is_backed_off(&address()));

        cache.record_timeout(&address());
        assert!(cache.is_backed_off(&address()));
        assert!(cache.backoff_remaining(&address()).is_some());

        cache.record_failure(&address());
        assert!(cache.is_backed_off(&address()));

        cache.update_rtt(&address(), Duration::from_millis(40));
        assert!(!cache.is_backed_off(&address()));
        assert!(!cache.is_lame(&address()));
    }

    #[test]
    fn repeated_timeouts_mark_the_server_lame() {
        let cache = InfraCache::new(16);
        for _ in 0..3 {
            cache.record_timeout(&address());
        }
        assert!(cache.is_lame(&address()));
    }

    #[test]
    fn repeated_failures_mark_the_server_lame() {
        let cache = InfraCache::new(16);
        for _ in 0..5 {
            cache.record_failure(&address());
        }
        let entry = cache.get(&address()).expect("entry");
        assert_eq!(entry.failures, 5);
        assert!(entry.lame);
        assert!(cache.is_backed_off(&address()));
    }

    #[test]
    fn snapshot_reports_state_and_respects_the_limit() {
        let cache = InfraCache::new(16);
        let second = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 53);
        cache.update_rtt(&address(), Duration::from_millis(40));
        cache.record_timeout(&second);

        let (entries, omitted) = cache.snapshot(1);
        assert_eq!(omitted, 1);
        assert_eq!(entries.len(), 1);
        let entry = &entries[0];
        assert_eq!(entry.address, second);
        assert_eq!(entry.timeouts, 1);
        assert!(entry.backed_off);
        assert!(!entry.lame);
        assert!(entry.caps_ok);
    }
}
