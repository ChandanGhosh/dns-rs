//! Single-flight registry: coalesce identical concurrent queries.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use dashmap::DashMap;
use dns_proto::Name;
use parking_lot::Mutex;
use tokio::sync::watch;

/// Identity of a single-flight query.
#[derive(Clone, Debug, Hash, Eq, PartialEq)]
pub struct QueryKey {
    /// Query name; `Name` compares case-insensitively, so keys match without
    /// formatting the name into a lowercased string.
    pub name: Name,
    pub qtype: u16,
    pub qclass: u16,
    /// EDNS DO bit, which changes whether signatures are included.
    pub do_bit: bool,
    /// Client CD bit, which changes validation failure handling.
    pub checking_disabled: bool,
}

/// Point-in-time snapshot of single-flight registry counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CoalesceStats {
    /// Queries that started their own upstream resolution.
    pub leaders: u64,
    /// Queries that joined an in-flight resolution instead of starting one.
    pub followers: u64,
    /// Leaders dropped without publishing, e.g. because the client went away.
    pub abandoned: u64,
}

/// Shared counters behind [`CoalesceStats`]; relaxed ordering is enough
/// because the values are only ever read for reporting.
#[derive(Default)]
struct RegistryCounters {
    leaders: AtomicU64,
    followers: AtomicU64,
    abandoned: AtomicU64,
}

impl RegistryCounters {
    fn snapshot(&self) -> CoalesceStats {
        CoalesceStats {
            leaders: self.leaders.load(Ordering::Relaxed),
            followers: self.followers.load(Ordering::Relaxed),
            abandoned: self.abandoned.load(Ordering::Relaxed),
        }
    }
}

/// How one leader's upstream resolution ended, as observed by its followers.
///
/// Distinguishing the cases matters: an abandoned leader (its client went
/// away before/during resolution) leaves followers who still want the answer,
/// so one of them should take over and retry. A failed leader already spent
/// the upstream effort and failed; followers must not each retry it, so they
/// fail fast instead.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LeaderOutcome {
    /// The leader published the canonical response wire.
    Ready(Arc<Vec<u8>>),
    /// The leader left without a result (client disconnect, dropped future),
    /// so a follower may re-register and take over.
    Abandoned,
    /// The leader's resolution failed upstream; followers should fail too.
    Failed,
}

#[derive(Clone)]
struct InFlight {
    tx: watch::Sender<Option<LeaderOutcome>>,
}

/// Coalesces identical concurrent queries so only one upstream resolution runs.
#[derive(Clone)]
pub struct QueryRegistry {
    inflight: Arc<DashMap<QueryKey, Arc<Mutex<Option<InFlight>>>>>,
    counters: Arc<RegistryCounters>,
}

impl std::fmt::Debug for QueryRegistry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("QueryRegistry")
            .field("inflight", &self.inflight.len())
            .finish()
    }
}

impl QueryRegistry {
    /// Create an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inflight: Arc::new(DashMap::new()),
            counters: Arc::new(RegistryCounters::default()),
        }
    }

    /// Return the current leader, follower, and abandoned-leader counts.
    #[must_use]
    pub fn stats(&self) -> CoalesceStats {
        self.counters.snapshot()
    }

    /// Join an in-flight query for `key`, or become its leader.
    ///
    /// The returned [`RegistryEntry::Follower`] channel always observes the
    /// current state, so a follower that arrives just after the leader finishes
    /// still receives the result instead of waiting forever. When the leader
    /// is abandoned the channel reports [`LeaderOutcome::Abandoned`]; the
    /// follower-side caller is expected to call this again, at which point it
    /// either leads the retry or follows the new leader.
    ///
    /// The per-key mutex is synchronous: the critical section only inspects and
    /// updates the entry, so it never awaits and cannot stall the shard guard
    /// that `DashMap::entry` holds while the lookup runs.
    pub async fn wait_or_register(&self, key: QueryKey) -> RegistryEntry {
        let entry = self
            .inflight
            .entry(key.clone())
            .or_insert_with(|| Arc::new(Mutex::new(None)));
        let mut guard = entry.lock();

        if let Some(inflight) = guard.as_ref() {
            self.counters.followers.fetch_add(1, Ordering::Relaxed);
            let rx = inflight.tx.subscribe();
            drop(guard);
            return RegistryEntry::Follower { rx };
        }

        let (tx, _) = watch::channel(None);
        *guard = Some(InFlight { tx: tx.clone() });
        drop(guard);
        self.counters.leaders.fetch_add(1, Ordering::Relaxed);

        RegistryEntry::Leader(LeaderGuard {
            key,
            registry: self.clone(),
            tx,
            settled: false,
        })
    }

    fn remove(&self, key: &QueryKey) {
        self.inflight.remove(key);
    }
}

impl Default for QueryRegistry {
    fn default() -> Self {
        Self::new()
    }
}

// The registry is shared across query tasks; pin Send + Sync at compile time
// so a refactor cannot silently make it single-threaded-only.
const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<QueryRegistry>();
    assert_send_sync::<LeaderGuard>();
};

/// Whether a caller became the leader for a query or joined an existing one.
#[derive(Debug)]
#[non_exhaustive]
pub enum RegistryEntry {
    Leader(LeaderGuard),
    Follower {
        rx: watch::Receiver<Option<LeaderOutcome>>,
    },
}

/// Owns leadership for one query. Settle it explicitly with
/// [`LeaderGuard::complete`], [`LeaderGuard::abandon`], or
/// [`LeaderGuard::fail`]; dropping it unsettled counts as abandoned and
/// notifies followers with [`LeaderOutcome::Abandoned`] so one of them can
/// take over instead of every waiter failing.
#[derive(Debug)]
pub struct LeaderGuard {
    key: QueryKey,
    registry: QueryRegistry,
    tx: watch::Sender<Option<LeaderOutcome>>,
    settled: bool,
}

impl LeaderGuard {
    /// Publish `response` to followers and release the in-flight entry.
    pub fn complete(mut self, response: Arc<Vec<u8>>) {
        // `send` refuses to store the value while no follower is subscribed,
        // but a follower may subscribe between this publish and the entry's
        // removal below. `send_replace` always stores, so such a follower
        // reads the result instead of a closed channel.
        self.tx.send_replace(Some(LeaderOutcome::Ready(response)));
        self.settled = true;
        self.registry.remove(&self.key);
    }

    /// Release followers because this leader's client is gone, without an
    /// upstream failure. Followers observe [`LeaderOutcome::Abandoned`] and
    /// may re-register; one becomes the new leader.
    pub fn abandon(mut self) {
        self.settled = true;
        self.registry
            .counters
            .abandoned
            .fetch_add(1, Ordering::Relaxed);
        self.settle_without_result(LeaderOutcome::Abandoned);
    }

    /// Release followers because the upstream resolution failed. Followers
    /// observe [`LeaderOutcome::Failed`] and fail instead of retrying.
    pub fn fail(mut self) {
        self.settled = true;
        self.settle_without_result(LeaderOutcome::Failed);
    }

    /// Remove the entry before publishing, so a caller arriving after this
    /// leader settles starts (or joins) a fresh flight instead of subscribing
    /// to this already-decided channel and spinning on its stored value.
    fn settle_without_result(&self, outcome: LeaderOutcome) {
        self.registry.remove(&self.key);
        self.tx.send_replace(Some(outcome));
    }
}

impl Drop for LeaderGuard {
    fn drop(&mut self) {
        if !self.settled {
            self.registry
                .counters
                .abandoned
                .fetch_add(1, Ordering::Relaxed);
            self.settle_without_result(LeaderOutcome::Abandoned);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use dns_proto::Name;
    use tokio::sync::watch;

    use super::{LeaderGuard, LeaderOutcome, QueryKey, QueryRegistry, RegistryEntry};

    fn as_leader(entry: RegistryEntry) -> Option<LeaderGuard> {
        match entry {
            RegistryEntry::Leader(guard) => Some(guard),
            RegistryEntry::Follower { .. } => None,
        }
    }

    fn as_follower(entry: RegistryEntry) -> Option<watch::Receiver<Option<LeaderOutcome>>> {
        match entry {
            RegistryEntry::Leader(_) => None,
            RegistryEntry::Follower { rx } => Some(rx),
        }
    }

    fn key() -> QueryKey {
        QueryKey {
            name: Name::from_ascii("example.com.").expect("name"),
            qtype: 1,
            qclass: 1,
            do_bit: false,
            checking_disabled: false,
        }
    }

    #[tokio::test]
    async fn stats_count_leaders_followers_and_abandoned_leaders() {
        let registry = QueryRegistry::new();
        assert_eq!(registry.stats().leaders, 0);

        let leader =
            as_leader(registry.wait_or_register(key()).await).expect("first caller must lead");
        assert!(as_follower(registry.wait_or_register(key()).await).is_some());
        let stats = registry.stats();
        assert_eq!(stats.leaders, 1);
        assert_eq!(stats.followers, 1);
        assert_eq!(stats.abandoned, 0);

        // Dropping the leader without completing it counts as abandoned.
        drop(leader);
        let stats = registry.stats();
        assert_eq!(stats.abandoned, 1);
        assert_eq!(stats.leaders, 1, "counters are cumulative");

        // A completed leader is not abandoned.
        let leader = as_leader(registry.wait_or_register(key()).await)
            .expect("entry was removed, so the caller leads");
        leader.complete(Arc::new(vec![1]));
        assert_eq!(registry.stats().abandoned, 1);
    }

    #[tokio::test]
    async fn followers_receive_leader_result() {
        let registry = QueryRegistry::new();
        let leader =
            as_leader(registry.wait_or_register(key()).await).expect("first caller must lead");
        let mut rx =
            as_follower(registry.wait_or_register(key()).await).expect("second caller must follow");

        leader.complete(Arc::new(vec![1, 2, 3]));
        let value = rx
            .wait_for(|value| value.is_some())
            .await
            .expect("result arrives");
        assert_eq!(
            value.as_ref().expect("ready"),
            &LeaderOutcome::Ready(Arc::new(vec![1, 2, 3]))
        );
    }

    #[tokio::test]
    async fn follower_arriving_after_completion_sees_result() {
        let registry = QueryRegistry::new();
        let leader =
            as_leader(registry.wait_or_register(key()).await).expect("first caller must lead");
        // Follower registers while the leader is still in flight, which is the
        // only observable state; check the value is delivered even if it is
        // published before the follower starts waiting.
        let mut rx =
            as_follower(registry.wait_or_register(key()).await).expect("second caller must follow");
        leader.complete(Arc::new(vec![9]));
        let value = tokio::time::timeout(Duration::from_secs(1), rx.wait_for(|v| v.is_some()))
            .await
            .expect("does not hang")
            .expect("result arrives");
        assert_eq!(
            value.as_ref().expect("ready"),
            &LeaderOutcome::Ready(Arc::new(vec![9]))
        );
    }

    #[tokio::test]
    async fn leader_drop_releases_followers_as_abandoned() {
        let registry = QueryRegistry::new();
        let leader =
            as_leader(registry.wait_or_register(key()).await).expect("first caller must lead");
        let mut rx =
            as_follower(registry.wait_or_register(key()).await).expect("second caller must follow");
        drop(leader);
        let outcome = tokio::time::timeout(Duration::from_secs(1), rx.wait_for(|v| v.is_some()))
            .await
            .expect("does not hang")
            .expect("outcome arrives");
        assert_eq!(
            outcome.as_ref().expect("settled"),
            &LeaderOutcome::Abandoned,
            "a dropped leader is abandoned, so a follower may take over"
        );
    }

    #[tokio::test]
    async fn explicit_abandon_counts_and_releases_followers() {
        let registry = QueryRegistry::new();
        let leader =
            as_leader(registry.wait_or_register(key()).await).expect("first caller must lead");
        let mut rx =
            as_follower(registry.wait_or_register(key()).await).expect("second caller must follow");

        leader.abandon();

        let outcome = tokio::time::timeout(Duration::from_secs(1), rx.wait_for(|v| v.is_some()))
            .await
            .expect("does not hang")
            .expect("outcome arrives");
        assert_eq!(
            outcome.as_ref().expect("settled"),
            &LeaderOutcome::Abandoned
        );
        assert_eq!(registry.stats().abandoned, 1);
        assert_eq!(registry.inflight.len(), 0, "abandon releases the entry");
    }

    #[tokio::test]
    async fn failed_leader_releases_followers_without_takeover_or_abandoned_count() {
        let registry = QueryRegistry::new();
        let leader =
            as_leader(registry.wait_or_register(key()).await).expect("first caller must lead");
        let mut rx =
            as_follower(registry.wait_or_register(key()).await).expect("second caller must follow");

        leader.fail();

        let outcome = tokio::time::timeout(Duration::from_secs(1), rx.wait_for(|v| v.is_some()))
            .await
            .expect("does not hang")
            .expect("outcome arrives");
        assert_eq!(outcome.as_ref().expect("settled"), &LeaderOutcome::Failed);
        assert_eq!(
            registry.stats().abandoned,
            0,
            "an upstream failure is not an abandonment"
        );

        // A caller arriving after the failure leads a fresh flight.
        let fresh = as_leader(registry.wait_or_register(key()).await)
            .expect("entry was released, so the caller leads");
        fresh.complete(Arc::new(vec![1]));
    }

    #[tokio::test]
    async fn follower_takes_over_after_leader_abandons() {
        let registry = QueryRegistry::new();
        let leader =
            as_leader(registry.wait_or_register(key()).await).expect("first caller must lead");
        let mut rx =
            as_follower(registry.wait_or_register(key()).await).expect("second caller follows");

        leader.abandon();
        let outcome = rx
            .wait_for(|v| v.is_some())
            .await
            .expect("abandon outcome arrives");
        assert_eq!(
            outcome.as_ref().expect("settled"),
            &LeaderOutcome::Abandoned
        );
        drop(outcome);
        drop(rx);

        // The follower-side retry becomes the new leader and can publish.
        let takeover =
            as_leader(registry.wait_or_register(key()).await).expect("follower takes over");
        let mut rx2 = as_follower(registry.wait_or_register(key()).await)
            .expect("a later caller follows the takeover leader");
        takeover.complete(Arc::new(vec![5]));
        let value = rx2
            .wait_for(|v| v.is_some())
            .await
            .expect("takeover result arrives");
        assert_eq!(
            value.as_ref().expect("ready"),
            &LeaderOutcome::Ready(Arc::new(vec![5]))
        );
        let stats = registry.stats();
        assert_eq!(stats.leaders, 2);
        assert_eq!(stats.followers, 2);
        assert_eq!(stats.abandoned, 1);
    }

    #[tokio::test]
    async fn new_leader_can_register_after_completion() {
        let registry = QueryRegistry::new();
        let leader =
            as_leader(registry.wait_or_register(key()).await).expect("first caller must lead");
        leader.complete(Arc::new(vec![1]));
        let entry = registry.wait_or_register(key()).await;
        assert!(matches!(entry, RegistryEntry::Leader(_)));
    }

    #[tokio::test]
    async fn distinct_edns_and_cd_bits_do_not_coalesce() {
        let registry = QueryRegistry::new();
        let mut other = key();
        other.do_bit = true;
        let mut cd = key();
        cd.checking_disabled = true;

        let first = as_leader(registry.wait_or_register(key()).await).expect("first caller leads");
        let second =
            as_leader(registry.wait_or_register(other).await).expect("a different DO bit leads");
        let third =
            as_leader(registry.wait_or_register(cd).await).expect("a different CD bit leads");
        assert_eq!(registry.stats().leaders, 3);
        assert_eq!(registry.stats().followers, 0);
        assert!(
            format!("{registry:?}").contains("inflight"),
            "debug output reports the in-flight count"
        );

        first.complete(Arc::new(vec![1]));
        second.complete(Arc::new(vec![2]));
        drop(third);
        assert_eq!(registry.stats().abandoned, 1);
        assert_eq!(registry.inflight.len(), 0);
    }

    #[tokio::test]
    async fn entry_helpers_distinguish_leader_and_follower() {
        let registry = QueryRegistry::new();
        let leader = as_leader(registry.wait_or_register(key()).await).expect("leader");
        assert!(as_leader(registry.wait_or_register(key()).await).is_none());
        assert!(as_follower(registry.wait_or_register(key()).await).is_some());

        drop(leader);
        assert!(as_follower(registry.wait_or_register(key()).await).is_none());
        assert_eq!(registry.stats().abandoned, 2);
    }

    #[tokio::test]
    async fn default_registry_has_empty_stats() {
        let registry = QueryRegistry::default();
        assert_eq!(registry.stats(), super::CoalesceStats::default());
        assert!(format!("{registry:?}").contains("0"));
    }

    #[tokio::test]
    async fn subscription_after_publish_still_sees_the_result() {
        let registry = QueryRegistry::new();
        let leader =
            as_leader(registry.wait_or_register(key()).await).expect("first caller must lead");

        // Clone the sender before completion, mirroring a follower that looked
        // up the entry just before the leader removed it.
        let tx = {
            let entry = registry
                .inflight
                .get(&key())
                .expect("leader entry is registered");
            let guard = entry.lock();
            guard
                .as_ref()
                .expect("leader registered an in-flight entry")
                .tx
                .clone()
        };

        leader.complete(Arc::new(vec![7]));

        // `send_replace` stores the value even with no subscribers, so a
        // subscription created after the publish observes it instead of a
        // closed channel.
        let mut rx = tx.subscribe();
        let value =
            tokio::time::timeout(Duration::from_secs(1), rx.wait_for(|value| value.is_some()))
                .await
                .expect("does not hang")
                .expect("completed leader stays observable");
        assert_eq!(
            value.as_ref().expect("ready"),
            &LeaderOutcome::Ready(Arc::new(vec![7]))
        );
    }
}
