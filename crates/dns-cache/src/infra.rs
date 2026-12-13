//! Per-server infrastructure cache: RTT, lameness, EDNS/0x20 capabilities.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use dns_proto::Name;
use moka::ops::compute::Op;
use moka::sync::Cache;

/// Per-upstream infrastructure state that is a property of the server
/// address itself: smoothed RTT and 0x20 capability. Lameness and backoff
/// deliberately live in [`ZoneState`], keyed per (address, zone), so one
/// zone's failures on a shared authoritative server cannot back that
/// server off for every other zone it serves.
#[derive(Clone, Debug)]
pub struct InfraEntry {
    pub rtt: Duration,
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
            caps_ok: true,
            caps_failures: 0,
            caps_failed_at: None,
            last_update: Instant::now(),
        }
    }
}

/// Lameness and retry state for one (server address, zone) pair.
#[derive(Clone, Debug, Default)]
struct ZoneState {
    timeouts: u32,
    failures: u32,
    lame: bool,
    /// Earliest time at which this server should be tried again for the zone.
    retry_at: Option<Instant>,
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

fn schedule_backoff(state: &mut ZoneState) {
    let attempts = state.timeouts.saturating_add(state.failures).max(1);
    state.retry_at = Some(Instant::now() + backoff_delay(attempts));
}

/// Tracks per-upstream infrastructure state for server selection and reporting.
#[derive(Clone)]
pub struct InfraCache {
    // `SocketAddr` is `Hash + Eq`, so keying by it directly avoids the
    // per-lookup `String` allocation that formatting the address caused.
    cache: Cache<SocketAddr, InfraEntry>,
    zones: Cache<(SocketAddr, Name), ZoneState>,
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
            zones: Cache::builder()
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

    #[cfg(test)]
    fn entry(&self, addr: &SocketAddr) -> InfraEntry {
        self.cache.get(addr).unwrap_or_default()
    }

    #[cfg(test)]
    fn store(&self, addr: &SocketAddr, mut entry: InfraEntry) {
        entry.last_update = Instant::now();
        self.cache.insert(*addr, entry);
    }

    /// Atomically mutate one address entry. The compute closure runs under
    /// moka's per-key lock, so concurrent updates cannot lose each other's
    /// increments the way a get-modify-insert sequence could.
    fn mutate_base(&self, addr: &SocketAddr, mutate: impl FnOnce(&mut InfraEntry)) {
        self.cache.entry(*addr).and_compute_with(|existing| {
            let mut entry = existing.map_or_else(InfraEntry::default, |e| e.into_value());
            mutate(&mut entry);
            entry.last_update = Instant::now();
            Op::Put(entry)
        });
    }

    /// Atomically mutate one (address, zone) lameness entry.
    fn mutate_zone(&self, addr: &SocketAddr, zone: &Name, mutate: impl FnOnce(&mut ZoneState)) {
        self.zones
            .entry((*addr, zone.clone()))
            .and_compute_with(|existing| {
                let mut state = existing.map_or_else(ZoneState::default, |e| e.into_value());
                mutate(&mut state);
                Op::Put(state)
            });
    }

    fn zone_state(&self, addr: &SocketAddr, zone: &Name) -> Option<ZoneState> {
        self.zones.get(&(*addr, zone.clone()))
    }

    /// Fold a new round-trip sample into `addr`'s smoothed RTT and clear its
    /// failure state for `zone`.
    pub fn update_rtt(&self, addr: &SocketAddr, zone: &Name, rtt: Duration) {
        let min_rtt = self.min_rtt;
        self.mutate_base(addr, |entry| {
            // Exponential moving average.
            entry.rtt = Duration::from_micros(
                (entry.rtt.as_micros() as u64 * 7 + rtt.as_micros() as u64) / 8,
            );
            if entry.rtt < min_rtt {
                entry.rtt = min_rtt;
            }
        });
        self.mutate_zone(addr, zone, |state| {
            state.timeouts = 0;
            state.failures = 0;
            state.lame = false;
            state.retry_at = None;
        });
    }

    /// Record a timeout for `addr` serving `zone`, mark it lame for that
    /// zone after repeated timeouts, and schedule a retry backoff.
    pub fn record_timeout(&self, addr: &SocketAddr, zone: &Name) {
        self.mutate_zone(addr, zone, |state| {
            state.timeouts = state.timeouts.saturating_add(1);
            if state.timeouts >= 3 {
                state.lame = true;
            }
            schedule_backoff(state);
        });
    }

    /// Record a SERVFAIL/REFUSED-style failure for `addr` serving `zone`. A
    /// single transient error does not make a server lame for the zone;
    /// repeated failures do.
    pub fn record_failure(&self, addr: &SocketAddr, zone: &Name) {
        self.mutate_zone(addr, zone, |state| {
            state.failures = state.failures.saturating_add(1);
            if state.failures >= 5 {
                state.lame = true;
            }
            schedule_backoff(state);
        });
    }

    /// Mark `addr` lame for `zone` and back it off for the maximum retry delay.
    pub fn mark_lame(&self, addr: &SocketAddr, zone: &Name) {
        self.mutate_zone(addr, zone, |state| {
            state.lame = true;
            state.retry_at = Some(Instant::now() + BACKOFF_MAX);
        });
    }

    /// Return whether `addr` has been marked lame for `zone`.
    #[must_use]
    pub fn is_lame(&self, addr: &SocketAddr, zone: &Name) -> bool {
        self.zone_state(addr, zone).is_some_and(|state| state.lame)
    }

    /// True while the server is inside its retry backoff window for `zone`.
    #[must_use]
    pub fn is_backed_off(&self, addr: &SocketAddr, zone: &Name) -> bool {
        self.backoff_remaining(addr, zone).is_some()
    }

    /// Time left in the current backoff window for `zone`, if any.
    #[must_use]
    pub fn backoff_remaining(&self, addr: &SocketAddr, zone: &Name) -> Option<Duration> {
        let retry_at = self.zone_state(addr, zone)?.retry_at?;
        let remaining = retry_at.saturating_duration_since(Instant::now());
        (!remaining.is_zero()).then_some(remaining)
    }

    /// Report the most recently used upstreams, newest first.
    ///
    /// `limit` bounds the result so a large cache cannot overflow the control
    /// socket's response. The second value counts entries left out. Lameness
    /// and backoff in a snapshot aggregate every zone the address serves:
    /// `lame`/`backed_off` are true when any zone is, and the counters sum
    /// across zones.
    #[must_use]
    pub fn snapshot(&self, limit: usize) -> (Vec<InfraSnapshot>, usize) {
        let now = Instant::now();
        let mut by_address: std::collections::HashMap<SocketAddr, (u32, u32, bool, bool)> =
            std::collections::HashMap::new();
        for (key, state) in self.zones.iter() {
            let slot = by_address.entry(key.0).or_default();
            slot.0 = slot.0.saturating_add(state.timeouts);
            slot.1 = slot.1.saturating_add(state.failures);
            slot.2 |= state.lame;
            slot.3 |= state.retry_at.is_some_and(|retry| retry > now);
        }

        let mut entries = self
            .cache
            .iter()
            .map(|(address, entry)| {
                let (timeouts, failures, lame, backed_off) =
                    by_address.get(&*address).copied().unwrap_or_default();
                (
                    entry.last_update,
                    *address,
                    InfraSnapshot {
                        address: *address,
                        rtt: entry.rtt,
                        timeouts,
                        failures,
                        lame,
                        backed_off,
                        caps_ok: entry.caps_ok,
                    },
                )
            })
            .collect::<Vec<_>>();
        // Addresses with zone state but no base entry yet (only failures so
        // far) still belong in the report.
        let known: std::collections::HashSet<SocketAddr> =
            entries.iter().map(|(_, address, _)| *address).collect();
        for (address, (timeouts, failures, lame, backed_off)) in by_address {
            if !known.contains(&address) {
                entries.push((
                    Instant::now(),
                    address,
                    InfraSnapshot {
                        address,
                        rtt: InfraEntry::default().rtt,
                        timeouts,
                        failures,
                        lame,
                        backed_off,
                        caps_ok: true,
                    },
                ));
            }
        }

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
        self.mutate_base(addr, |entry| {
            entry.caps_ok = false;
        });
    }

    /// Record one QNAME-case mismatch.
    ///
    /// Mismatches decay after `CAPS_FAILURE_WINDOW` without another one, and
    /// 0x20 is retired only after `CAPS_FAILURE_THRESHOLD` mismatches in that
    /// window. A single spoofed packet therefore cannot permanently downgrade
    /// a server to lowercase queries.
    pub fn record_caps_mismatch(&self, addr: &SocketAddr) {
        let now = Instant::now();
        self.mutate_base(addr, |entry| {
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
        });
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::{Duration, Instant};

    use dns_proto::Name;

    use super::InfraCache;

    fn address() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 53)
    }

    fn zone() -> Name {
        Name::from_ascii("example.com.").expect("zone")
    }

    fn other_zone() -> Name {
        Name::from_ascii("other.example.").expect("zone")
    }

    #[test]
    fn tracks_rtt_and_lameness() {
        let cache = InfraCache::new(16);
        assert!(!cache.is_lame(&address(), &zone()));
        cache.mark_lame(&address(), &zone());
        assert!(cache.is_lame(&address(), &zone()));
        assert!(
            !cache.is_lame(&address(), &other_zone()),
            "lameness is per zone, not per address"
        );

        cache.update_rtt(&address(), &zone(), Duration::from_millis(50));
        let entry = cache.get(&address()).expect("entry");
        assert!(entry.rtt < Duration::from_millis(376));
        assert!(
            !cache.is_lame(&address(), &zone()),
            "success clears lameness"
        );
        assert!(!cache.is_backed_off(&address(), &zone()));
    }

    #[test]
    fn applies_the_configured_rtt_floor() {
        let cache = InfraCache::with_options(16, Duration::from_secs(60), Duration::from_secs(1));
        cache.update_rtt(&address(), &zone(), Duration::from_millis(1));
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
        assert!(!cache.is_backed_off(&address(), &zone()));

        cache.record_timeout(&address(), &zone());
        assert!(cache.is_backed_off(&address(), &zone()));
        assert!(cache.backoff_remaining(&address(), &zone()).is_some());
        assert!(
            !cache.is_backed_off(&address(), &other_zone()),
            "backoff for one zone must not apply to another"
        );

        cache.record_failure(&address(), &zone());
        assert!(cache.is_backed_off(&address(), &zone()));

        cache.update_rtt(&address(), &zone(), Duration::from_millis(40));
        assert!(!cache.is_backed_off(&address(), &zone()));
        assert!(!cache.is_lame(&address(), &zone()));
    }

    #[test]
    fn repeated_timeouts_mark_the_server_lame_for_that_zone_only() {
        let cache = InfraCache::new(16);
        for _ in 0..3 {
            cache.record_timeout(&address(), &zone());
        }
        assert!(cache.is_lame(&address(), &zone()));
        assert!(!cache.is_lame(&address(), &other_zone()));
    }

    #[test]
    fn repeated_failures_mark_the_server_lame() {
        let cache = InfraCache::new(16);
        for _ in 0..5 {
            cache.record_failure(&address(), &zone());
        }
        assert!(cache.is_lame(&address(), &zone()));
        assert!(cache.is_backed_off(&address(), &zone()));

        let (entries, _) = cache.snapshot(10);
        let entry = entries
            .iter()
            .find(|e| e.address == address())
            .expect("snapshot");
        assert_eq!(entry.failures, 5);
        assert!(entry.lame);
    }

    #[test]
    fn snapshot_reports_state_and_respects_the_limit() {
        let cache = InfraCache::new(16);
        let second = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 53);
        cache.update_rtt(&address(), &zone(), Duration::from_millis(40));
        cache.record_timeout(&second, &zone());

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
