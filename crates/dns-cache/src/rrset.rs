use std::mem::size_of;
use std::time::{Duration, Instant};

use dns_proto::{BinEncodable, BinEncoder, Name, Record, RecordType};
use moka::ops::compute::Op;
use moka::sync::Cache;

/// Fixed per-entry overhead charged to the byte budget.
const ENTRY_OVERHEAD: usize = 64;

fn entry_bytes(records: &[Record]) -> u32 {
    let mut scratch = Vec::with_capacity(512);
    let bytes = size_of::<CachedRrset>()
        + records
            .iter()
            .map(|record| {
                scratch.clear();
                let encoded = {
                    let mut encoder = BinEncoder::new(&mut scratch);
                    record.emit(&mut encoder)
                };
                let wire = encoded.map_or(0, |()| scratch.len());
                size_of::<Record>() + size_of::<Name>() + wire + ENTRY_OVERHEAD
            })
            .sum::<usize>();
    u32::try_from(bytes).unwrap_or(u32::MAX).max(1)
}

/// Trust rank of cached data, following RFC 2181 section 5.4.1.
///
/// Higher-ranked data is never replaced by lower-ranked data, so glue and
/// other additional-section records cannot overwrite authoritative answers,
/// and a child zone cannot use its own NS records to outlive the delegation
/// its parent granted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Credibility {
    /// Additional-section data, such as glue supplied with a referral.
    /// Least trusted.
    Additional = 1,
    /// Delegation NS records supplied by the parent zone in a referral.
    Delegation = 2,
    /// Data from the zone authoritative for the name, or from a trusted
    /// recursive forwarder. Most trusted for ordinary data; for NS records
    /// the parent delegation still bounds its lifetime (see
    /// [`RrsetCache::insert_with_credibility`]).
    #[default]
    Authoritative = 3,
}

/// An answer RRset stored with its TTL and expiry.
#[derive(Clone, Debug)]
pub struct CachedRrset {
    pub name: Name,
    pub record_type: RecordType,
    pub records: Vec<Record>,
    pub ttl: Duration,
    pub expires_at: Instant,
    /// Trust rank the data was stored with.
    pub credibility: Credibility,
    bytes: u32,
}

/// Cache of answer RRsets bounded by a byte budget.
#[derive(Clone)]
pub struct RrsetCache {
    cache: Cache<(Name, u16), CachedRrset>,
}

impl RrsetCache {
    /// Build a cache with a byte budget.
    #[must_use]
    pub fn new(max_bytes: u64) -> Self {
        Self {
            cache: Cache::builder()
                .max_capacity(max_bytes)
                .weigher(|_, entry: &CachedRrset| entry.bytes)
                .time_to_live(Duration::from_secs(3600))
                .build(),
        }
    }

    /// Build the cache key for one rrset.
    ///
    /// `Name` hashes and compares case-insensitively, so this matches the
    /// lowercased string keys without formatting or allocating the name.
    fn key(name: &Name, record_type: RecordType) -> (Name, u16) {
        (name.clone(), u16::from(record_type))
    }

    /// Insert an RRset with [`Credibility::Authoritative`], replacing any
    /// existing entry for the same name and type.
    pub fn insert(&self, name: Name, record_type: RecordType, records: Vec<Record>, ttl: Duration) {
        self.insert_with_credibility(name, record_type, records, ttl, Credibility::Authoritative);
    }

    /// Insert an RRset only if its credibility allows it to replace the
    /// existing entry for the same name and type.
    ///
    /// Lower-ranked data never replaces higher-ranked data. NS records are
    /// the exception in both directions: parent-supplied delegation data
    /// always replaces child-side data, and child-side NS data replaces the
    /// records but its TTL is capped at the parent delegation's remaining
    /// lifetime, so a zone cannot keep itself alive past the delegation its
    /// parent granted (ghost domains).
    pub fn insert_with_credibility(
        &self,
        name: Name,
        record_type: RecordType,
        records: Vec<Record>,
        ttl: Duration,
        credibility: Credibility,
    ) {
        let now = Instant::now();
        let bytes = entry_bytes(&records);
        let key = Self::key(&name, record_type);
        self.cache.entry(key).and_compute_with(|existing| {
            let existing = existing.filter(|entry| entry.value().expires_at > now);
            if let Some(old) = &existing
                && !Self::can_replace(record_type, credibility, old.value())
            {
                return Op::Nop;
            }
            let ttl = match &existing {
                Some(old) => Self::delegated_ttl(record_type, credibility, old.value(), ttl, now),
                None => ttl,
            };
            Op::Put(CachedRrset {
                name,
                record_type,
                records,
                ttl,
                expires_at: now + ttl,
                credibility,
                bytes,
            })
        });
    }

    /// Whether data of `credibility` may replace `old` for this record type.
    fn can_replace(record_type: RecordType, credibility: Credibility, old: &CachedRrset) -> bool {
        if record_type == RecordType::NS {
            // The parent owns the delegation: its NS set always wins, and
            // child-side NS data may refresh the records (TTL-capped).
            return credibility >= Credibility::Delegation;
        }
        credibility >= old.credibility
    }

    /// Cap child-side NS TTLs at the parent delegation's remaining lifetime.
    fn delegated_ttl(
        record_type: RecordType,
        credibility: Credibility,
        old: &CachedRrset,
        ttl: Duration,
        now: Instant,
    ) -> Duration {
        if record_type == RecordType::NS
            && credibility == Credibility::Authoritative
            && old.credibility == Credibility::Delegation
        {
            return ttl.min(old.expires_at.saturating_duration_since(now));
        }
        ttl
    }

    /// Return an unexpired RRset for `name` and `record_type`.
    #[must_use]
    pub fn get(&self, name: &Name, record_type: RecordType) -> Option<CachedRrset> {
        let key = Self::key(name, record_type);
        let entry = self.cache.get(&key)?;
        if entry.expires_at <= Instant::now() {
            self.cache.invalidate(&key);
            return None;
        }
        Some(entry)
    }

    /// Remove every cached RRset.
    pub fn clear(&self) {
        self.cache.invalidate_all();
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use dns_proto::{NS, Name, RData, Record, RecordType};

    use super::{Credibility, RrsetCache, entry_bytes};

    #[test]
    fn entry_bytes_scales_with_record_count() {
        let name = Name::from_ascii("example.com.").expect("name");
        let record = || {
            Record::from_rdata(
                name.clone(),
                60,
                RData::A(Ipv4Addr::new(192, 0, 2, 1).into()),
            )
        };
        assert!(entry_bytes(&[record(), record()]) > entry_bytes(&[record()]));
    }

    #[test]
    fn lookups_match_names_case_insensitively() {
        let cache = RrsetCache::new(64 * 1024);
        let mixed = Name::from_ascii("ExAmPlE.CoM.").expect("name");
        let record = Record::from_rdata(
            mixed.clone(),
            60,
            RData::A(Ipv4Addr::new(192, 0, 2, 1).into()),
        );
        cache.insert(mixed, RecordType::A, vec![record], Duration::from_secs(60));

        let lowercase = Name::from_ascii("example.com.").expect("name");
        assert!(cache.get(&lowercase, RecordType::A).is_some());
        assert!(cache.get(&lowercase, RecordType::AAAA).is_none());
    }

    fn a_record(name: &Name, octet: u8) -> Record {
        Record::from_rdata(
            name.clone(),
            60,
            RData::A(Ipv4Addr::new(192, 0, 2, octet).into()),
        )
    }

    fn ns_record(name: &Name, target: &str) -> Record {
        Record::from_rdata(
            name.clone(),
            60,
            RData::NS(NS(Name::from_ascii(target).expect("target"))),
        )
    }

    #[test]
    fn lower_credibility_never_replaces_higher_credibility() {
        let cache = RrsetCache::new(64 * 1024);
        let name = Name::from_ascii("ns.example.com.").expect("name");

        cache.insert_with_credibility(
            name.clone(),
            RecordType::A,
            vec![a_record(&name, 1)],
            Duration::from_secs(60),
            Credibility::Authoritative,
        );
        // Glue-grade data must not overwrite the authoritative address.
        cache.insert_with_credibility(
            name.clone(),
            RecordType::A,
            vec![a_record(&name, 2)],
            Duration::from_secs(60),
            Credibility::Additional,
        );
        let entry = cache.get(&name, RecordType::A).expect("entry kept");
        assert_eq!(entry.records, vec![a_record(&name, 1)]);

        // The reverse replacement works.
        cache.insert_with_credibility(
            name.clone(),
            RecordType::A,
            vec![a_record(&name, 3)],
            Duration::from_secs(60),
            Credibility::Authoritative,
        );
        assert_eq!(
            cache
                .get(&name, RecordType::A)
                .expect("entry replaced")
                .records,
            vec![a_record(&name, 3)]
        );
    }

    #[test]
    fn child_ns_ttl_is_capped_to_the_parent_delegation() {
        let cache = RrsetCache::new(64 * 1024);
        let zone = Name::from_ascii("example.com.").expect("name");

        cache.insert_with_credibility(
            zone.clone(),
            RecordType::NS,
            vec![ns_record(&zone, "ns1.example.com.")],
            Duration::from_secs(100),
            Credibility::Delegation,
        );
        // The child answers its own NS query with a long TTL; the records may
        // refresh, but the expiry must not pass the delegation's.
        cache.insert_with_credibility(
            zone.clone(),
            RecordType::NS,
            vec![ns_record(&zone, "ns2.example.com.")],
            Duration::from_secs(3600),
            Credibility::Authoritative,
        );

        let entry = cache.get(&zone, RecordType::NS).expect("ns entry");
        assert_eq!(entry.records, vec![ns_record(&zone, "ns2.example.com.")]);
        assert!(
            entry.ttl <= Duration::from_secs(100),
            "child NS ttl {} must stay within the delegation",
            entry.ttl.as_secs()
        );
    }

    #[test]
    fn parent_delegation_replaces_child_ns_but_additional_cannot() {
        let cache = RrsetCache::new(64 * 1024);
        let zone = Name::from_ascii("example.com.").expect("name");

        cache.insert(
            zone.clone(),
            RecordType::NS,
            vec![ns_record(&zone, "ns1.example.com.")],
            Duration::from_secs(3600),
        );
        cache.insert_with_credibility(
            zone.clone(),
            RecordType::NS,
            vec![ns_record(&zone, "ns2.example.com.")],
            Duration::from_secs(50),
            Credibility::Delegation,
        );
        assert_eq!(
            cache.get(&zone, RecordType::NS).expect("ns entry").records,
            vec![ns_record(&zone, "ns2.example.com.")],
            "parent delegation wins for NS"
        );

        cache.insert_with_credibility(
            zone.clone(),
            RecordType::NS,
            vec![ns_record(&zone, "ns3.example.com.")],
            Duration::from_secs(50),
            Credibility::Additional,
        );
        assert_eq!(
            cache.get(&zone, RecordType::NS).expect("ns entry").records,
            vec![ns_record(&zone, "ns2.example.com.")],
            "additional-section NS data cannot replace a delegation"
        );
    }

    #[test]
    fn expired_rrsets_are_invalidated() {
        let cache = RrsetCache::new(64 * 1024);
        let name = Name::from_ascii("example.com.").expect("name");
        let record = Record::from_rdata(
            name.clone(),
            60,
            RData::A(Ipv4Addr::new(192, 0, 2, 1).into()),
        );
        cache.insert(name.clone(), RecordType::A, vec![record], Duration::ZERO);

        assert!(cache.get(&name, RecordType::A).is_none());
        assert_eq!(cache.cache.entry_count(), 0);
    }
}
