//! DNSSEC validation on top of the iterative walk.
//!
//! The validator fetches DNSKEY and DS records through the same iterator. The
//! fetches set DO and are marked `validating`, so they never recurse back into
//! validation. Positive answers are validated RRset by RRset; negative answers
//! are checked against NSEC or NSEC3 denial proofs, and any CNAME chain they
//! carry is validated as well.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dns_dnssec::{
    BogusReason, CryptoBudget, DnssecError, MAX_ANCHOR_KEY_PAIRS, Security, TrustAnchor,
    nsec_covers, nsec_has_dname, nsec_is_delegation, nsec_proves_nodata, nsec3_algorithm_supported,
    nsec3_covers, nsec3_has_dname, nsec3_hash, nsec3_is_delegation, nsec3_owner_hash,
    nsec3_proves_nodata, rrsig_of, same_key_ignoring_revoke, verify_dnskey_with_anchor_with_budget,
    verify_dnskey_with_ds_with_budget, verify_rrset_with_budget, wildcard_name,
};
use dns_proto::{Message, Name, RData, Record, RecordType, ResponseCode};

use crate::ResolveError;
use crate::iterator::{Budget, IteratorResolver, WalkContext};

const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const PROBE_QUERY_BUDGET: u32 = 64;

/// Maximum NSEC or NSEC3 records considered from one response.
///
/// A valid proof needs only a few records; the cap bounds the linear scans and
/// per-record signature checks a hostile authority section can trigger.
const MAX_DENIAL_RECORDS: usize = 16;

/// Maximum depth of the DS/DNSKEY chain walk before giving up as malformed.
const MAX_CHAIN_DEPTH: u32 = 24;

/// How long a validated zone status is cached when no DNSKEY TTL is known.
///
/// Insecure status is inherited by descendants, so this is also the longest
/// time a newly signed zone can remain treated as unsigned. Bounded to five
/// minutes so a delegation or signing change is picked up promptly. Secure and
/// Bogus statuses always stop inheritance, and an explicit trust anchor below
/// the cached zone bypasses this path entirely.
const ZONE_STATUS_TTL_SECS: u32 = 300;
const ZONE_STATUS_TTL: Duration = Duration::from_secs(ZONE_STATUS_TTL_SECS as u64);
const MIN_ZONE_STATUS_TTL: Duration = Duration::from_secs(30);
const MAX_ZONE_STATUS_TTL: Duration = Duration::from_secs(3600);

/// Maximum number of zone statuses retained, keyed by zone apex.
///
/// `entries` normally tracks real zones, so a few thousand entries cover a
/// long-lived resolver; the cap bounds the key material a hostile delegation
/// chain can pin.
const ZONE_STATUS_CACHE_ENTRIES: usize = 8_192;

/// Maximum number of per-name signing statuses retained.
///
/// `signed` is keyed by the queried name, not only by zone apex, so a stream
/// of unique names in signed zones would otherwise grow it without bound.
/// Evicting an entry only costs a later recomputation.
const SIGNED_STATUS_CACHE_ENTRIES: usize = 32_768;

/// Entries dropped at once when a cache reaches its cap.
///
/// Evicting in batches keeps the common insert path O(1) instead of paying a
/// scan on every insert once the map is full. The batch size is small enough
/// that the reclaimed memory is consumed promptly by new work.
const ZONE_CACHE_EVICT_BATCH: usize = 64;

/// Minimum spacing between over-cap sweeps.
///
/// Sweeping walks every entry, so it runs at most once per interval rather
/// than on each over-cap insert. Between sweeps, batch eviction keeps the map
/// bounded without needing the sweep.
const ZONE_CACHE_SWEEP_INTERVAL: Duration = Duration::from_secs(5);

/// Flags that affect one client-facing resolution.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResolveOptions {
    /// Return DNSSEC records to the client (EDNS DO bit).
    pub dnssec_ok: bool,
    /// The client asked us to skip validation (CD bit).
    pub checking_disabled: bool,
}

/// A resolved message together with its validation status.
#[derive(Clone, Debug)]
pub struct Resolved {
    /// The response to return to the client.
    pub message: Message,
    /// Whether the response is secure, insecure, or bogus.
    pub security: Security,
}

/// The result of an RFC 5011 DNSKEY probe.
#[derive(Clone, Debug)]
pub struct ProbedDnskeys {
    /// Every DNSKEY in the authenticated RRset.
    pub keys: Vec<Record>,
    /// Keys carrying the REVOKE bit whose own signature covered the RRset.
    pub revoked: Vec<Record>,
}

/// Response-level data shared by every RRset in one answer.
struct AnswerContext<'a> {
    /// Authority records, used to prove wildcard expansion.
    authorities: &'a [Record],
    /// Authoritative zone that supplied each answer owner.
    origins: &'a HashMap<Name, Name>,
}

#[derive(Clone, Debug)]
pub(crate) struct ZoneStatus {
    pub(crate) security: Security,
    pub(crate) keys: Vec<Record>,
}

impl ZoneStatus {
    fn secure(keys: Vec<Record>) -> Self {
        Self {
            security: Security::Secure,
            keys,
        }
    }

    fn insecure() -> Self {
        Self {
            security: Security::Insecure,
            keys: Vec::new(),
        }
    }

    fn bogus(reason: BogusReason) -> Self {
        Self {
            security: Security::Bogus(reason),
            keys: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
struct CachedZone<V> {
    value: V,
    expires: Instant,
}

/// Cache of validated zone keys and per-name signing statuses.
///
/// `Name` hashes and compares case-insensitively, so it is used directly as the
/// key. This mirrors the message cache and avoids formatting and lowercasing
/// (two `String` allocations) on every validation lookup. Both maps are
/// capacity-bounded so validation cannot turn attacker-supplied names into
/// unbounded memory growth; evicting an entry only costs a later recomputation.
pub(crate) struct ZoneCache {
    entries: HashMap<Name, CachedZone<ZoneStatus>>,
    signed: HashMap<Name, CachedZone<Security>>,
    /// Time of the last over-cap sweep for expired entries.
    last_sweep: Instant,
}

impl Default for ZoneCache {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            signed: HashMap::new(),
            last_sweep: Instant::now(),
        }
    }
}

impl ZoneCache {
    fn get(&mut self, zone: &Name) -> Option<ZoneStatus> {
        {
            let entry = self.entries.get(zone)?;
            if entry.expires > Instant::now() {
                return Some(entry.value.clone());
            }
        }
        self.entries.remove(zone);
        None
    }

    fn insert(&mut self, zone: &Name, status: ZoneStatus, ttl: Duration) {
        let ttl = ttl.clamp(MIN_ZONE_STATUS_TTL, MAX_ZONE_STATUS_TTL);
        insert_capped(
            &mut self.entries,
            &mut self.last_sweep,
            ZONE_STATUS_CACHE_ENTRIES,
            zone,
            status,
            ttl,
        );
    }

    fn get_signed(&mut self, name: &Name) -> Option<Security> {
        {
            let entry = self.signed.get(name)?;
            if entry.expires > Instant::now() {
                return Some(entry.value.clone());
            }
        }
        self.signed.remove(name);
        None
    }

    fn insert_signed(&mut self, name: &Name, security: Security, ttl: Duration) {
        let ttl = ttl.clamp(MIN_ZONE_STATUS_TTL, MAX_ZONE_STATUS_TTL);
        insert_capped(
            &mut self.signed,
            &mut self.last_sweep,
            SIGNED_STATUS_CACHE_ENTRIES,
            name,
            security,
            ttl,
        );
    }
}

/// Insert `value` under `key`, keeping `map` within `cap` entries.
///
/// A redundant insert replaces the existing entry in place without evicting
/// anything. Once the map is full, expired entries are swept at most once per
/// [`ZONE_CACHE_SWEEP_INTERVAL`]; if that does not free room, a whole batch of
/// live entries is dropped. Either way the map stays bounded and a missing
/// entry is only ever a cache miss.
fn insert_capped<V>(
    map: &mut HashMap<Name, CachedZone<V>>,
    last_sweep: &mut Instant,
    cap: usize,
    key: &Name,
    value: V,
    ttl: Duration,
) {
    let now = Instant::now();
    if map.len() >= cap && !map.contains_key(key) {
        if now.saturating_duration_since(*last_sweep) >= ZONE_CACHE_SWEEP_INTERVAL {
            map.retain(|_, entry| entry.expires > now);
            *last_sweep = now;
        }
        if map.len() >= cap {
            let victims: Vec<Name> = map.keys().take(ZONE_CACHE_EVICT_BATCH).cloned().collect();
            for victim in victims {
                map.remove(&victim);
            }
        }
    }
    map.insert(
        key.clone(),
        CachedZone {
            value,
            expires: now + ttl,
        },
    );
}

impl IteratorResolver {
    /// Whether `name` falls under a configured `domain-insecure` entry.
    ///
    /// The entry is a static negative trust anchor (RFC 7646): it marks the
    /// named domain and everything below it as insecure. The longest matching
    /// entry wins, and an explicit trust anchor at or below it re-enables
    /// validation for the subtree it covers, matching Unbound's semantics.
    fn is_domain_insecure(&self, name: &Name) -> bool {
        let Some(domain) = self
            .config
            .domain_insecure
            .iter()
            .filter(|domain| domain.zone_of(name))
            .max_by_key(|domain| domain.num_labels())
        else {
            return false;
        };
        !self.config.trust_store.anchor_within(domain, name)
    }

    /// Whether `name` is covered by a cached zone that is already unsigned.
    ///
    /// Everything below a delegation without a DS RRset is insecure, so a
    /// zone's probe result applies to all of its descendants (RFC 4035
    /// section 5.2). The search starts at `name` and walks strict ancestors,
    /// stopping at the first cached zone status: a `Secure` ancestor says
    /// nothing about a delegation below it, and a bogus ancestor must not mask
    /// the name's own status. A trust anchor inside the covered subtree
    /// re-enables validation, so the walk also stops before crossing one.
    fn cached_insecure_cover(&self, name: &Name) -> bool {
        // Hold the cache lock for the whole ancestor walk: the status is a
        // single consistent snapshot, and a deep name no longer locks once per
        // label on the validation hot path.
        let Ok(mut cache) = self.zones.lock() else {
            return false;
        };
        let mut candidate = name.clone();
        loop {
            if self.config.trust_store.anchor_within(&candidate, name) {
                return false;
            }
            if let Some(status) = cache.get(&candidate) {
                return status.security == Security::Insecure;
            }
            if candidate.num_labels() == 0 {
                return false;
            }
            let parent = candidate.base_name();
            if parent == candidate {
                return false;
            }
            candidate = parent;
        }
    }

    /// Validate a response and classify it as secure, insecure, or bogus.
    ///
    /// `origins` maps each answer owner to the authoritative zone that supplied
    /// it. Unsigned RRsets use it to start the chain of trust at a real zone
    /// apex instead of probing DS at the owner name.
    pub(crate) async fn validate_message<'a>(
        &'a self,
        message: &Message,
        qtype: RecordType,
        origins: &HashMap<Name, Name>,
        context: &'a WalkContext<'a>,
    ) -> Security {
        match message.metadata.response_code {
            ResponseCode::NoError | ResponseCode::NXDomain => {}
            _ => return Security::Insecure,
        }

        if message.answers.is_empty() || crate::scrub::is_negative(message) {
            let denial = self
                .validate_negative(message, qtype, context.clone())
                .await;
            if message.answers.is_empty() {
                return denial;
            }

            // A negative answer can still carry a CNAME chain. The denial
            // proves only the target's absence; every answer RRset must also
            // authenticate before the response can be called secure.
            let answers = self
                .validate_positive(message, origins, context.clone())
                .await;
            return combine(answers, denial);
        }

        self.validate_positive(message, origins, context.clone())
            .await
    }

    /// Fetch a zone's DNSKEY RRset and authenticate it against the current
    /// trust anchor.
    ///
    /// This is used by RFC 5011 maintenance. The returned records are the raw
    /// DNSKEY RRset; the caller runs the autotrust state machine over them.
    pub async fn probe_dnskey(&self, zone: &Name) -> Result<ProbedDnskeys, ResolveError> {
        let deadline = Instant::now() + PROBE_TIMEOUT;
        let ancestors = HashSet::new();
        let context = WalkContext {
            depth: 0,
            ancestors: &ancestors,
            deadline,
            budget: std::sync::Arc::new(Budget::new(PROBE_QUERY_BUDGET)),
            recursion_desired: false,
            dnssec_ok: true,
            validating: true,
            checking_disabled: true,
            forward_only: false,
        };
        let response = self
            .fetch_internal(zone, RecordType::DNSKEY, &context)
            .await?;
        if response.metadata.response_code != ResponseCode::NoError {
            return Err(ResolveError::InvalidResponse(format!(
                "DNSKEY probe for {zone} returned {:?}",
                response.metadata.response_code
            )));
        }

        let keys = records_of(&response.answers, zone, RecordType::DNSKEY);
        let signatures = sigs_for(&response.answers, zone, RecordType::DNSKEY);
        if keys.is_empty() || signatures.is_empty() {
            return Err(ResolveError::InvalidResponse(format!(
                "DNSKEY probe for {zone} returned no signed keys"
            )));
        }

        let anchor =
            self.config.trust_store.anchor_for(zone).ok_or_else(|| {
                ResolveError::InvalidResponse(format!("no trust anchor for {zone}"))
            })?;
        let now = unix_now();
        let budget = context.budget.crypto();
        if !dnskey_rrset_authentic(zone, &keys, &signatures, &anchor, now, budget) {
            return Err(ResolveError::InvalidResponse(format!(
                "DNSKEY probe for {zone} was not signed by a trusted key"
            )));
        }

        // RFC 5011 only honors a revoke when the revoked key itself signed
        // the DNSKEY RRset, not merely when another trusted key did.
        let revoked = keys
            .iter()
            .filter(|record| {
                dns_dnssec::dnskey_of(record).is_some_and(|key| key.revoke())
                    && verify_rrset_with_budget(
                        &keys,
                        &signatures,
                        std::slice::from_ref(record),
                        now,
                        budget,
                    )
                    .is_ok()
            })
            .cloned()
            .collect();
        Ok(ProbedDnskeys { keys, revoked })
    }

    async fn validate_positive(
        &self,
        message: &Message,
        origins: &HashMap<Name, Name>,
        context: WalkContext<'_>,
    ) -> Security {
        let now = unix_now();
        let answer = AnswerContext {
            authorities: &message.authorities,
            origins,
        };
        let mut result = Security::Secure;
        let mut validated = false;
        // Group the answer section in one pass. This replaces a re-scan of
        // every answer for each RRset and each signature lookup.
        let mut rrsets: HashMap<(&Name, u16), Vec<Record>> = HashMap::new();
        let mut signatures: HashMap<(&Name, u16), Vec<Record>> = HashMap::new();
        let mut order: Vec<(&Name, u16)> = Vec::new();
        for record in &message.answers {
            if record.record_type() == RecordType::RRSIG {
                if let Some(sig) = rrsig_of(record) {
                    signatures
                        .entry((&record.name, u16::from(sig.input().type_covered)))
                        .or_default()
                        .push(record.clone());
                }
                continue;
            }
            let key = (&record.name, u16::from(record.record_type()));
            let rrset = rrsets.entry(key).or_default();
            if rrset.is_empty() {
                order.push(key);
            }
            rrset.push(record.clone());
        }

        // Synthesised CNAMEs (RFC 6672) carry no signature of their own;
        // their trust comes from the DNAME that produced them. Map each
        // such CNAME RRset key to its DNAME RRset key so it can inherit
        // that verdict.
        let mut synthesised: HashMap<(&Name, u16), (&Name, u16)> = HashMap::new();
        for (key, rrset) in &rrsets {
            if key.1 != u16::from(RecordType::CNAME) {
                continue;
            }
            for record in rrset {
                let RData::CNAME(target) = &record.data else {
                    continue;
                };
                for (dname_key, dname_rrset) in &rrsets {
                    if dname_key.1 != u16::from(RecordType::DNAME) {
                        continue;
                    }
                    for dname_record in dname_rrset {
                        let Some(dname_target) = crate::scrub::dname_target_of(dname_record) else {
                            continue;
                        };
                        if crate::scrub::dname_substitute(&dname_record.name, &dname_target, key.0)
                            == Some(target.0.clone())
                        {
                            synthesised.insert(*key, *dname_key);
                        }
                    }
                }
            }
        }

        let mut outcomes: HashMap<(&Name, u16), Security> = HashMap::new();
        let mut deferred: Vec<(&Name, u16)> = Vec::new();
        for key in order {
            let rrset = rrsets.get(&key).map_or_default(Vec::as_slice);
            let signatures = signatures.get(&key).map_or_default(Vec::as_slice);
            if signatures.is_empty() && synthesised.contains_key(&key) {
                deferred.push(key);
                continue;
            }
            let outcome = self
                .validate_rrset(rrset, signatures, key.0, &answer, context.clone(), now)
                .await;
            outcomes.insert(key, outcome.clone());
            result = combine(result, outcome);
            validated = true;
        }
        for key in deferred {
            let outcome = match synthesised.get(&key).and_then(|dk| outcomes.get(dk)) {
                Some(Security::Secure) => Security::Secure,
                Some(other) => other.clone(),
                None => {
                    let rrset = rrsets.get(&key).map_or_default(Vec::as_slice);
                    self.validate_rrset(rrset, &[], key.0, &answer, context.clone(), now)
                        .await
                }
            };
            result = combine(result, outcome);
            validated = true;
        }

        if validated {
            result
        } else {
            Security::Insecure
        }
    }

    async fn validate_rrset(
        &self,
        rrset: &[Record],
        signatures: &[Record],
        owner: &Name,
        answer: &AnswerContext<'_>,
        context: WalkContext<'_>,
        now: u64,
    ) -> Security {
        if self.is_domain_insecure(owner) {
            return Security::Insecure;
        }
        if signatures.is_empty() {
            let zone = match answer.origins.get(owner) {
                // The walk recorded the zone that owns this name. Start the
                // chain of trust there instead of probing DS at an alias.
                Some(origin) => {
                    let origin_security = self
                        .zone_status(origin.clone(), context.clone(), 0)
                        .await
                        .security;
                    if origin_security != Security::Secure || origin == owner {
                        origin_security
                    } else {
                        // The answer came from an ancestor zone. The owner may
                        // still be a delegation the walk did not have to
                        // follow, so probe the owner's own zone before treating
                        // the ancestor's status as final.
                        self.zone_is_signed(owner, context).await
                    }
                }
                // Forwarded answers do not reveal the authoritative zone;
                // fall back to probing DS at the owner.
                None => self.zone_is_signed(owner, context).await,
            };
            return match zone {
                Security::Secure if self.config.harden_dnssec_stripped => {
                    Security::Bogus(BogusReason::MissingSignature)
                }
                Security::Secure => Security::Insecure,
                other => other,
            };
        }

        let Some(signer) = signatures
            .iter()
            .find_map(|record| rrsig_of(record).map(|sig| sig.input().signer_name.clone()))
        else {
            return Security::Bogus(BogusReason::Malformed);
        };
        // RFC 4035 section 5.3.1: the signer is the apex of the zone that
        // owns the RRset. This is also a trust boundary: the signer selects
        // the zone whose keys and status are used below, so an attacker must
        // not be able to name an unrelated or unsigned zone here.
        if !signer.zone_of(owner) {
            return Security::Bogus(BogusReason::Malformed);
        }
        // The walk records the zone that answered every answer owner. A signer
        // above that zone cannot be the owner's own zone apex, so reject it
        // before it selects a different status. The origin may be a coarser
        // ancestor than the signer when the answering server returned an
        // authoritative answer without a referral, so a deeper signer is
        // allowed; it must still validate against its own zone below.
        let origin = answer.origins.get(owner);
        if origin.is_some_and(|origin| !origin.zone_of(&signer)) {
            return Security::Bogus(BogusReason::Malformed);
        }
        // Only an exact match lets the signer's status stand in for the
        // owner's zone status. A signer below the recorded origin could be
        // chosen freely by the response, so its status must be cross-checked
        // against the owner's own zone.
        let signer_is_origin = origin.is_some_and(|origin| *origin == signer);

        let zone = self.zone_status(signer, context.clone(), 0).await;
        if zone.security != Security::Secure {
            if signer_is_origin || matches!(zone.security, Security::Bogus(_)) {
                // The signer is the zone that answered, so its status is the
                // owner's own status. A bogus signer status is already a
                // fail-closed verdict and must not be softened.
                return zone.security;
            }
            // The signer is below the recorded origin, so the response chose
            // it freely. An insecure status must not downgrade an owner that
            // actually lives in a signed zone; cross-check the owner's own
            // zone before returning Insecure.
            return match self.zone_is_signed(owner, context).await {
                Security::Secure => Security::Bogus(BogusReason::MissingSignature),
                other => other,
            };
        }

        let budget = context.budget.crypto();
        match verify_rrset_with_budget(rrset, signatures, &zone.keys, now, budget) {
            Ok(()) => {
                if wildcard_labels(rrset, signatures).is_some() {
                    match wildcard_proof(
                        owner,
                        signatures,
                        answer.authorities,
                        &zone.keys,
                        now,
                        self.config.nsec3_max_iterations,
                        budget,
                    ) {
                        Ok(()) => Security::Secure,
                        Err(error) => Security::Bogus(error.into()),
                    }
                } else {
                    Security::Secure
                }
            }
            Err(error) => Security::Bogus(error.into()),
        }
    }

    async fn validate_negative(
        &self,
        message: &Message,
        qtype: RecordType,
        context: WalkContext<'_>,
    ) -> Security {
        if message
            .queries
            .first()
            .is_some_and(|query| self.is_domain_insecure(&query.name))
        {
            return Security::Insecure;
        }
        let Some(qname) = effective_qname(message) else {
            return Security::Insecure;
        };
        if self.is_domain_insecure(&qname) {
            return Security::Insecure;
        }
        let Some(zone_name) = negative_zone(message) else {
            // A negative answer with no SOA and no RRSIG carries no denial
            // proof. If the name is in a signed zone this is a stripped
            // answer, so fail closed rather than downgrade it to Insecure.
            return match self.zone_is_signed(&qname, context).await {
                Security::Secure => Security::Bogus(BogusReason::MissingSignature),
                other => other,
            };
        };
        // The denial must come from a zone that actually contains the queried
        // name. Without this bailiwick check an upstream can attach NSEC
        // records from one of its own signed zones (whose RRSIG signer names
        // resolve the zone for us) and manufacture a "Secure" NXDOMAIN or
        // NODATA answer for a name it has no authority over.
        if !zone_name.zone_of(&qname) {
            return Security::Insecure;
        }

        let zone = self.zone_status(zone_name, context.clone(), 0).await;
        if zone.security != Security::Secure {
            return zone.security;
        }

        match verify_negative_proof(
            message,
            &qname,
            qtype,
            &zone.keys,
            unix_now(),
            self.config.nsec3_max_iterations,
            context.budget.crypto(),
        ) {
            Ok(Proof::Secure) => Security::Secure,
            Ok(Proof::Insecure) => Security::Insecure,
            Err(error) => Security::Bogus(error.into()),
        }
    }

    /// Probe whether the zone containing `name` is signed.
    ///
    /// Used when the walk did not record a distinct authoritative zone for an
    /// unsigned RRset: either the answer was forwarded, or the owner may be a
    /// delegation below the zone that answered. A DS query for a non-delegation
    /// name returns NODATA from its enclosing zone. The denial is validated
    /// against the parent: if it proves an unsigned delegation (including an
    /// NSEC3 opt-out span), everything below `name` is insecure. Otherwise the
    /// enclosing zone is signed, so an RRset without a signature is bogus.
    ///
    /// A DS query for an alias is answered with a CNAME, so the probe follows
    /// the alias up to the zone that owns it.
    async fn zone_is_signed(&self, name: &Name, context: WalkContext<'_>) -> Security {
        let original = name.clone();
        let mut name = name.clone();
        loop {
            if self.is_domain_insecure(&name) {
                return Security::Insecure;
            }
            if let Ok(mut cache) = self.zones.lock()
                && let Some(security) = cache.get_signed(&name)
            {
                return security;
            }
            if self.cached_insecure_cover(&name) {
                return Security::Insecure;
            }

            let response = match self.fetch_internal(&name, RecordType::DS, &context).await {
                Ok(response) => response,
                // Transient resolution failure (upstream SERVFAIL/refusal,
                // network error): probe the parent instead of failing open.
                // Letting this path return Insecure would let an attacker
                // downgrade a signed zone by jamming one DS probe; returning
                // Bogus instead would break genuinely unsigned names whose
                // proof lives at the delegation level, not the qname.
                Err(_) => {
                    if name.num_labels() == 0 {
                        return Security::Bogus(BogusReason::MissingKey);
                    }
                    name = name.base_name();
                    continue;
                }
            };

            // A DS query for an alias is answered with a CNAME instead of a
            // denial from the parent zone. The alias is not a delegation, and
            // the target's denial does not cover the alias name. The alias
            // itself lives in the parent zone, so determine that zone's
            // signing status instead.
            if crate::scrub::cname_target(&response, &name).is_some() {
                if name.num_labels() == 0 {
                    return Security::Insecure;
                }
                name = name.base_name();
                continue;
            }

            let security = if !records_of(&response.answers, &name, RecordType::DS).is_empty() {
                // The name is a delegation. It is only securely signed when the
                // parent chain is secure; an unsigned DS RRset means the parent
                // is insecure, so the child is an island of security.
                let signatures = sigs_for(&response.answers, &name, RecordType::DS);
                match signatures
                    .iter()
                    .find_map(|record| rrsig_of(record).map(|sig| sig.input().signer_name.clone()))
                {
                    Some(parent_name) => {
                        // A DS RRset is signed by the parent zone. Following a
                        // signer at or below the child would recurse into the
                        // same status lookup, so treat it as malformed.
                        if parent_name == name || !parent_name.zone_of(&name) {
                            return Security::Bogus(BogusReason::Malformed);
                        }
                        self.zone_status(parent_name, context.clone(), 0)
                            .await
                            .security
                    }
                    None => Security::Insecure,
                }
            } else {
                let Some(parent_name) = negative_zone(&response)
                    .and_then(|candidate| ds_probe_parent(&name, candidate))
                else {
                    return Security::Insecure;
                };
                // Same bailiwick requirement: the denial of the DS record must
                // come from a zone containing the name, not from an unrelated
                // signed zone a hostile upstream supplies. A child-served SOA
                // falls back to the immediate parent (see `ds_probe_parent`).
                let parent = self.zone_status(parent_name, context.clone(), 0).await;
                if parent.security != Security::Secure {
                    parent.security
                } else {
                    match verify_negative_proof(
                        &response,
                        &name,
                        RecordType::DS,
                        &parent.keys,
                        unix_now(),
                        self.config.nsec3_max_iterations,
                        context.budget.crypto(),
                    ) {
                        Ok(Proof::Secure) => Security::Secure,
                        Ok(Proof::Insecure) => Security::Insecure,
                        Err(error) => Security::Bogus(error.into()),
                    }
                }
            };

            if !matches!(security, Security::Bogus(_))
                && let Ok(mut cache) = self.zones.lock()
            {
                cache.insert_signed(&original, security.clone(), ZONE_STATUS_TTL);
                cache.insert_signed(&name, security.clone(), ZONE_STATUS_TTL);
            }
            return security;
        }
    }

    fn zone_status<'a>(
        &'a self,
        zone: Name,
        context: WalkContext<'a>,
        depth: u32,
    ) -> Pin<Box<dyn Future<Output = ZoneStatus> + Send + 'a>> {
        Box::pin(async move {
            if depth > MAX_CHAIN_DEPTH {
                return ZoneStatus::bogus(BogusReason::Malformed);
            }
            if self.is_domain_insecure(&zone) {
                return ZoneStatus::insecure();
            }
            if let Ok(mut cache) = self.zones.lock()
                && let Some(status) = cache.get(&zone)
            {
                return status;
            }

            if let Some(anchor) = self.config.trust_store.anchor_for(&zone) {
                let status = self.status_from_anchor(&zone, &anchor, &context).await;
                self.cache_zone(&zone, &status);
                return status;
            }
            if self.cached_insecure_cover(&zone) {
                return ZoneStatus::insecure();
            }

            // A configured stub zone is trusted by appointment: the operator
            // selected its servers directly, so the public chain of trust does
            // not reach it (like Unbound, stub zones validate only through an
            // explicit trust anchor, handled above). Probing DS here would
            // walk the delegation the stub replaces, which cannot succeed for
            // private zones and errors out. Forward zones are deliberately
            // excluded: their upstream is a recursive resolver and DS probes
            // sent through it are legitimate, so those keep the full chain
            // below.
            if self
                .config
                .stub_zones
                .iter()
                .any(|stub| stub.zone.zone_of(&zone))
            {
                return ZoneStatus::insecure();
            }

            let ds_response = match self.fetch_internal(&zone, RecordType::DS, &context).await {
                Ok(response) => response,
                // Failing closed: without proof of signing status the data
                // cannot be vouched for, and an attacker able to jam the DS
                // exchange must not downgrade the zone to Insecure. Not
                // cached, so recovery after the outage is immediate.
                Err(_) => return ZoneStatus::bogus(BogusReason::MissingKey),
            };

            let ds_records = records_of(&ds_response.answers, &zone, RecordType::DS);
            if !ds_records.is_empty() {
                let ds_signatures = sigs_for(&ds_response.answers, &zone, RecordType::DS);
                let Some(parent_name) = ds_signatures
                    .iter()
                    .find_map(|record| rrsig_of(record).map(|sig| sig.input().signer_name.clone()))
                else {
                    return self.cached_bogus(&zone, BogusReason::MissingSignature);
                };
                // A DS RRset is signed by the parent zone. Following a signer
                // at or below this zone would recurse without making progress.
                if parent_name == zone || !parent_name.zone_of(&zone) {
                    return self.cached_bogus(&zone, BogusReason::Malformed);
                }
                let parent = self
                    .zone_status(parent_name, context.clone(), depth + 1)
                    .await;
                if parent.security != Security::Secure {
                    return match &parent.security {
                        Security::Bogus(reason) => self.cached_bogus(&zone, reason.clone()),
                        _ => parent,
                    };
                }
                if let Err(error) = verify_rrset_with_budget(
                    &ds_records,
                    &ds_signatures,
                    &parent.keys,
                    unix_now(),
                    context.budget.crypto(),
                ) {
                    return self.cached_bogus(&zone, error.into());
                }

                let key_response = match self
                    .fetch_internal(&zone, RecordType::DNSKEY, &context)
                    .await
                {
                    Ok(response) => response,
                    Err(_) => return ZoneStatus::bogus(BogusReason::MissingKey),
                };
                let keys = records_of(&key_response.answers, &zone, RecordType::DNSKEY);
                let key_signatures = sigs_for(&key_response.answers, &zone, RecordType::DNSKEY);
                if keys.is_empty() {
                    return self.cached_bogus(&zone, BogusReason::MissingKey);
                }
                match verify_dnskey_with_ds_with_budget(
                    &zone,
                    &keys,
                    &key_signatures,
                    &ds_records,
                    unix_now(),
                    context.budget.crypto(),
                ) {
                    Ok(()) => {
                        let status = ZoneStatus::secure(keys);
                        self.cache_zone(&zone, &status);
                        status
                    }
                    Err(error) => self.cached_bogus(&zone, error.into()),
                }
            } else {
                // No DS: the parent must prove the delegation is unsigned, and
                // the proof must come from a zone containing the child.
                let Some(parent_name) = negative_zone(&ds_response)
                    .and_then(|candidate| ds_probe_parent(&zone, candidate))
                else {
                    return ZoneStatus::insecure();
                };
                let parent = self
                    .zone_status(parent_name, context.clone(), depth + 1)
                    .await;
                if parent.security != Security::Secure {
                    return parent;
                }
                let status = match verify_negative_proof(
                    &ds_response,
                    &zone,
                    RecordType::DS,
                    &parent.keys,
                    unix_now(),
                    self.config.nsec3_max_iterations,
                    context.budget.crypto(),
                ) {
                    // Only an unsigned delegation may be treated as insecure.
                    // A secure proof that the name exists without a DS means
                    // it is not a zone apex, so it cannot own the keys being
                    // validated.
                    Ok(Proof::Insecure) => ZoneStatus::insecure(),
                    Ok(Proof::Secure) => ZoneStatus::bogus(BogusReason::Malformed),
                    Err(error) => ZoneStatus::bogus(error.into()),
                };
                self.cache_zone(&zone, &status);
                status
            }
        })
    }

    async fn status_from_anchor(
        &self,
        zone: &Name,
        anchor: &TrustAnchor,
        context: &WalkContext<'_>,
    ) -> ZoneStatus {
        let response = match self.fetch_internal(zone, RecordType::DNSKEY, context).await {
            Ok(response) => response,
            Err(_) => return ZoneStatus::bogus(BogusReason::MissingKey),
        };
        let keys = records_of(&response.answers, zone, RecordType::DNSKEY);
        let signatures = sigs_for(&response.answers, zone, RecordType::DNSKEY);
        if keys.is_empty() {
            return ZoneStatus::bogus(BogusReason::MissingKey);
        }

        let budget = context.budget.crypto();
        let result = if !anchor.keys.is_empty() {
            verify_dnskey_with_anchor_with_budget(
                zone,
                &keys,
                &signatures,
                &anchor.keys,
                unix_now(),
                budget,
            )
        } else if !anchor.ds.is_empty() {
            verify_dnskey_with_ds_with_budget(
                zone,
                &keys,
                &signatures,
                &anchor.ds,
                unix_now(),
                budget,
            )
        } else {
            return ZoneStatus::bogus(BogusReason::MissingKey);
        };

        match result {
            Ok(()) => ZoneStatus::secure(keys),
            Err(error) => ZoneStatus::bogus(error.into()),
        }
    }

    async fn fetch_internal(
        &self,
        name: &Name,
        qtype: RecordType,
        context: &WalkContext<'_>,
    ) -> Result<Message, ResolveError> {
        #[cfg(test)]
        if let Some(hook) = &self.test_fetch
            && let Some(response) = hook(name, qtype)
        {
            return response;
        }

        let sub_context = WalkContext {
            depth: context.depth + 1,
            ancestors: context.ancestors,
            deadline: context.deadline,
            budget: std::sync::Arc::clone(&context.budget),
            recursion_desired: context.recursion_desired,
            dnssec_ok: true,
            validating: true,
            checking_disabled: true,
            forward_only: false,
        };
        self.resolve_inner(name.clone(), qtype, sub_context)
            .await
            .map(|answer| answer.message)
    }

    /// Cache a bogus verdict briefly so repeated queries for a bogus zone
    /// do not refetch its DS and DNSKEY RRsets every time. Fetch failures
    /// are deliberately not cached (see the call sites), so recovery after
    /// an outage is immediate.
    fn cached_bogus(&self, zone: &Name, reason: BogusReason) -> ZoneStatus {
        let status = ZoneStatus::bogus(reason);
        if let Ok(mut cache) = self.zones.lock() {
            cache.insert(zone, status.clone(), MIN_ZONE_STATUS_TTL);
        }
        status
    }

    fn cache_zone(&self, zone: &Name, status: &ZoneStatus) {
        let ttl = if status.keys.is_empty() {
            ZONE_STATUS_TTL
        } else {
            let seconds = status
                .keys
                .iter()
                .map(|record| record.ttl)
                .min()
                .unwrap_or(ZONE_STATUS_TTL_SECS);
            Duration::from_secs(u64::from(seconds))
        };
        if let Ok(mut cache) = self.zones.lock() {
            cache.insert(zone, status.clone(), ttl);
        }
    }
}

/// Whether an NSEC or NSEC3 proof was secure or only proves an insecure
/// (opt-out) delegation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Proof {
    Secure,
    Insecure,
}

/// Whether a DNSKEY RRset is signed by one of the anchor's keys.
///
/// The comparison ignores the REVOKE bit so a key that is being retired can
/// still authenticate the RRset that carries its revoked form.
fn dnskey_rrset_authentic(
    zone: &Name,
    keys: &[Record],
    signatures: &[Record],
    anchor: &TrustAnchor,
    now: u64,
    budget: &CryptoBudget,
) -> bool {
    let mut examined = 0usize;
    'anchors: for anchor_key in &anchor.keys {
        for fetched in keys {
            if examined >= MAX_ANCHOR_KEY_PAIRS {
                break 'anchors;
            }
            examined += 1;
            if same_key_ignoring_revoke(anchor_key, fetched)
                && verify_rrset_with_budget(
                    keys,
                    signatures,
                    std::slice::from_ref(fetched),
                    now,
                    budget,
                )
                .is_ok()
            {
                return true;
            }
        }
    }
    if !anchor.ds.is_empty()
        && verify_dnskey_with_ds_with_budget(zone, keys, signatures, &anchor.ds, now, budget)
            .is_ok()
    {
        return true;
    }
    !anchor.keys.is_empty()
        && verify_dnskey_with_anchor_with_budget(zone, keys, signatures, &anchor.keys, now, budget)
            .is_ok()
}

fn verify_negative_proof(
    message: &Message,
    qname: &Name,
    qtype: RecordType,
    keys: &[Record],
    now: u64,
    max_iterations: u16,
    budget: &CryptoBudget,
) -> Result<Proof, DnssecError> {
    let nsecs: Vec<(&Record, &dns_proto::NSEC)> = message
        .authorities
        .iter()
        .filter_map(|record| dns_dnssec::nsec_of(record).map(|nsec| (record, nsec)))
        .take(MAX_DENIAL_RECORDS)
        .collect();
    let nsec3s: Vec<(&Record, &dns_proto::NSEC3)> = message
        .authorities
        .iter()
        .filter_map(|record| dns_dnssec::nsec3_of(record).map(|nsec3| (record, nsec3)))
        .take(MAX_DENIAL_RECORDS)
        .collect();

    if nsecs.is_empty() && nsec3s.is_empty() {
        return Err(DnssecError::DenialOfExistence);
    }

    verify_denial_signatures(&message.authorities, &nsecs, &nsec3s, keys, now, budget)?;

    if !nsecs.is_empty() {
        return nsec_proof(
            &nsecs,
            qname,
            qtype,
            message.metadata.response_code,
            &nsec_signer(message, &nsecs),
        );
    }
    nsec3_proof(
        &nsec3s,
        qname,
        qtype,
        message.metadata.response_code,
        max_iterations,
    )
}

/// The zone apex that signed the denial RRsets, taken from their RRSIGs.
fn nsec_signer(message: &Message, nsecs: &[(&Record, &dns_proto::NSEC)]) -> Name {
    nsecs
        .iter()
        .find_map(|(record, _)| {
            sigs_for(&message.authorities, &record.name, RecordType::NSEC)
                .iter()
                .find_map(|signature| {
                    rrsig_of(signature).map(|data| data.input().signer_name.clone())
                })
        })
        .unwrap_or_else(Name::root)
}

fn verify_denial_signatures(
    authorities: &[Record],
    nsecs: &[(&Record, &dns_proto::NSEC)],
    nsec3s: &[(&Record, &dns_proto::NSEC3)],
    keys: &[Record],
    now: u64,
    budget: &CryptoBudget,
) -> Result<(), DnssecError> {
    let mut seen = HashSet::new();
    for (record, _) in nsecs {
        if !seen.insert(&record.name) {
            continue;
        }
        let rrset: Vec<Record> = nsecs
            .iter()
            .filter(|(candidate, _)| candidate.name == record.name)
            .map(|(candidate, _)| (*candidate).clone())
            .collect();
        let signatures = sigs_for(authorities, &record.name, RecordType::NSEC);
        if signatures.is_empty() {
            return Err(DnssecError::MissingSignature);
        }
        verify_rrset_with_budget(&rrset, &signatures, keys, now, budget)?;
    }

    let mut seen = HashSet::new();
    for (record, _) in nsec3s {
        if !seen.insert(&record.name) {
            continue;
        }
        let rrset: Vec<Record> = nsec3s
            .iter()
            .filter(|(candidate, _)| candidate.name == record.name)
            .map(|(candidate, _)| (*candidate).clone())
            .collect();
        let signatures = sigs_for(authorities, &record.name, RecordType::NSEC3);
        if signatures.is_empty() {
            return Err(DnssecError::MissingSignature);
        }
        verify_rrset_with_budget(&rrset, &signatures, keys, now, budget)?;
    }
    Ok(())
}

fn nsec_proof(
    nsecs: &[(&Record, &dns_proto::NSEC)],
    qname: &Name,
    qtype: RecordType,
    rcode: ResponseCode,
    zone: &Name,
) -> Result<Proof, DnssecError> {
    if rcode == ResponseCode::NoError {
        let Some((_, nsec)) = nsecs
            .iter()
            .find(|(record, nsec)| record.name == *qname && nsec_proves_nodata(nsec, qtype))
        else {
            return nsec_wildcard_nodata_proof(nsecs, qname, qtype, zone);
        };
        // A DS NODATA whose NSEC has NS but no DS is an unsigned delegation.
        if qtype == RecordType::DS {
            let types: Vec<RecordType> = nsec.type_bit_maps().collect();
            if types.contains(&RecordType::NS) && !types.contains(&RecordType::DS) {
                return Ok(Proof::Insecure);
            }
        }
        return Ok(Proof::Secure);
    }

    let Some((covering_record, covering_nsec)) = nsecs
        .iter()
        .find(|(record, nsec)| nsec_covers(&record.name, nsec.next_domain_name(), qname))
    else {
        return Err(DnssecError::DenialOfExistence);
    };
    // An NSEC at a delegation point or DNAME owner cannot deny names below
    // it; that data belongs to the child zone or to the DNAME target
    // (RFC 6840 section 4.1).
    if nsec_denies_subdomain(covering_record, covering_nsec, qname, zone) {
        return Err(DnssecError::DenialOfExistence);
    }

    let Some(closest) = nsec_closest_encloser(qname, nsecs) else {
        return Err(DnssecError::DenialOfExistence);
    };
    // The closest encloser must be an authoritative name in this zone, not
    // the parent side of a zone cut or a DNAME redirection point.
    if nsecs.iter().any(|(record, nsec)| {
        record.name == closest
            && (nsec_is_ancestor_delegation(record, nsec, zone) || nsec_has_dname(nsec))
    }) {
        return Err(DnssecError::DenialOfExistence);
    }
    let Some(wildcard) = wildcard_name(&closest) else {
        return Err(DnssecError::DenialOfExistence);
    };
    let wildcard_covered = nsecs.iter().any(|(record, nsec)| {
        nsec_covers(&record.name, nsec.next_domain_name(), &wildcard)
            && !nsec_denies_subdomain(record, nsec, &wildcard, zone)
    });
    if wildcard_covered {
        Ok(Proof::Secure)
    } else {
        Err(DnssecError::DenialOfExistence)
    }
}

/// Wildcard NODATA proof (RFC 4035 section 3.1.3.4): the name matches a
/// wildcard that exists but has no data of `qtype`. Requires the closest
/// encloser, a covering NSEC for the next closer name, and an exact NSEC
/// at the wildcard owner whose bitmap lacks `qtype`.
fn nsec_wildcard_nodata_proof(
    nsecs: &[(&Record, &dns_proto::NSEC)],
    qname: &Name,
    qtype: RecordType,
    zone: &Name,
) -> Result<Proof, DnssecError> {
    let Some(closest) = nsec_closest_encloser(qname, nsecs) else {
        return Err(DnssecError::DenialOfExistence);
    };
    if nsecs.iter().any(|(record, nsec)| {
        record.name == closest
            && (nsec_is_ancestor_delegation(record, nsec, zone) || nsec_has_dname(nsec))
    }) {
        return Err(DnssecError::DenialOfExistence);
    }
    let Some(next_closer) = next_closer(qname, &closest) else {
        return Err(DnssecError::DenialOfExistence);
    };
    let next_covered = nsecs.iter().any(|(record, nsec)| {
        nsec_covers(&record.name, nsec.next_domain_name(), &next_closer)
            && !nsec_denies_subdomain(record, nsec, &next_closer, zone)
    });
    if !next_covered {
        return Err(DnssecError::DenialOfExistence);
    }
    let Some(wildcard) = wildcard_name(&closest) else {
        return Err(DnssecError::DenialOfExistence);
    };
    let Some((_, wildcard_nsec)) = nsecs.iter().find(|(record, _)| record.name == wildcard) else {
        return Err(DnssecError::DenialOfExistence);
    };
    if !nsec_proves_nodata(wildcard_nsec, qtype) {
        return Err(DnssecError::DenialOfExistence);
    }
    Ok(Proof::Secure)
}

/// Whether an NSEC is barred from denying `name` because `name` is at or
/// below a delegation point or DNAME owner (RFC 6840 section 4.1).
fn nsec_denies_subdomain(
    record: &Record,
    nsec: &dns_proto::NSEC,
    name: &Name,
    zone: &Name,
) -> bool {
    record.name.zone_of(name)
        && (nsec_is_ancestor_delegation(record, nsec, zone) || nsec_has_dname(nsec))
}

/// Whether an NSEC marks an ancestor delegation, not the apex itself.
///
/// RFC 6840 section 4.1 defines this as the NS bit set, the SOA bit clear, and
/// a signer shorter than the NSEC owner. An apex NSEC may carry NS without SOA
/// in a malformed zone, but its signer is the owner, so it still speaks for the
/// names below it.
fn nsec_is_ancestor_delegation(record: &Record, nsec: &dns_proto::NSEC, zone: &Name) -> bool {
    nsec_is_delegation(nsec) && record.name != *zone
}

/// Result of a closest-encloser proof (RFC 5155 sections 7.2.4 and 8.6).
struct ClosestEncloserProof {
    /// Longest ancestor of the query name with an exact NSEC3 match.
    closest: Name,
    /// Whether the NSEC3 covering the next closer name has Opt-Out set.
    covering_opt_out: bool,
}

/// Prove the closest encloser of `qname` and that the next closer name does
/// not exist, per RFC 5155 section 8.3.
fn nsec3_closest_encloser_proof(
    nsec3s: &[(&Record, &dns_proto::NSEC3)],
    qname: &Name,
    iterations: u16,
    salt: &[u8],
    max_iterations: u16,
) -> Result<ClosestEncloserProof, DnssecError> {
    let mut closest = None;
    for ancestor in ancestors(qname).into_iter().skip(1) {
        let ancestor_hash = nsec3_hash(&ancestor, iterations, salt, max_iterations)?;
        if let Some((_, nsec3)) = nsec3s.iter().find(|(record, _)| {
            nsec3_owner_hash(record).as_deref() == Some(ancestor_hash.as_slice())
        }) {
            // RFC 5155 section 8.3: the matching NSEC3 must come from the
            // proper zone. A DNAME bit, or NS without SOA, means the name is
            // a redirection point or a zone cut whose descendants this record
            // cannot deny.
            if nsec3_is_delegation(nsec3) || nsec3_has_dname(nsec3) {
                return Err(DnssecError::DenialOfExistence);
            }
            closest = Some(ancestor);
            break;
        }
    }
    let closest = closest.ok_or(DnssecError::DenialOfExistence)?;

    let next_closer = next_closer(qname, &closest).ok_or(DnssecError::DenialOfExistence)?;
    let next_hash = nsec3_hash(&next_closer, iterations, salt, max_iterations)?;
    let Some((_, next_record)) = nsec3s.iter().find(|(record, nsec3)| {
        let owner = nsec3_owner_hash(record).unwrap_or_default();
        nsec3_covers(&owner, nsec3.next_hashed_owner_name(), &next_hash) && !nsec3_has_dname(nsec3)
    }) else {
        return Err(DnssecError::DenialOfExistence);
    };

    Ok(ClosestEncloserProof {
        closest,
        covering_opt_out: next_record.opt_out(),
    })
}

fn nsec3_proof(
    nsec3s: &[(&Record, &dns_proto::NSEC3)],
    qname: &Name,
    qtype: RecordType,
    rcode: ResponseCode,
    max_iterations: u16,
) -> Result<Proof, DnssecError> {
    // RFC 9276 section 3.2: a denial proof whose NSEC3 iteration count
    // exceeds the validator limit is treated as insecure, not bogus. The
    // limit still bounds the hashing work performed.
    match nsec3_proof_inner(nsec3s, qname, qtype, rcode, max_iterations) {
        Err(DnssecError::IterationLimit) => Ok(Proof::Insecure),
        other => other,
    }
}

fn nsec3_proof_inner(
    nsec3s: &[(&Record, &dns_proto::NSEC3)],
    qname: &Name,
    qtype: RecordType,
    rcode: ResponseCode,
    max_iterations: u16,
) -> Result<Proof, DnssecError> {
    let (_, first) = nsec3s[0];
    if !nsec3_algorithm_supported(first) {
        return Err(DnssecError::UnsupportedAlgorithm);
    }
    let iterations = first.iterations();
    let salt = first.salt();

    let hash = nsec3_hash(qname, iterations, salt, max_iterations)?;
    if rcode == ResponseCode::NoError {
        if let Some((_, nsec3)) = nsec3s
            .iter()
            .find(|(record, _)| nsec3_owner_hash(record).as_deref() == Some(hash.as_slice()))
        {
            if !nsec3_proves_nodata(nsec3, qtype) {
                return Err(DnssecError::DenialOfExistence);
            }
            // A DS NODATA whose NSEC3 has NS but no DS is an unsigned
            // delegation. A DNAME bit would make the record unable to deny
            // below its owner, so reject that ambiguous combination.
            if qtype == RecordType::DS && nsec3_is_delegation(nsec3) && !nsec3_has_dname(nsec3) {
                return Ok(Proof::Insecure);
            }
            return Ok(Proof::Secure);
        }

        if qtype == RecordType::DS {
            // Opt-out span covering the delegation (RFC 5155 sections 7.2.4
            // and 8.6): insecure only with a closest provable encloser proof
            // whose next closer name falls in an opt-out span. A covering
            // record alone could be forged to evade validation for a signed
            // delegation inside the span.
            let proof =
                nsec3_closest_encloser_proof(nsec3s, qname, iterations, salt, max_iterations)?;
            return if proof.covering_opt_out {
                Ok(Proof::Insecure)
            } else {
                Err(DnssecError::DenialOfExistence)
            };
        }

        // Wildcard NODATA (RFC 5155 section 7.2.5): the name matches a
        // wildcard that exists but has no data of `qtype`.
        let proof = nsec3_closest_encloser_proof(nsec3s, qname, iterations, salt, max_iterations)?;
        let wildcard = wildcard_name(&proof.closest).ok_or(DnssecError::DenialOfExistence)?;
        let wildcard_hash = nsec3_hash(&wildcard, iterations, salt, max_iterations)?;
        let Some((_, wildcard_nsec3)) = nsec3s.iter().find(|(record, _)| {
            nsec3_owner_hash(record).as_deref() == Some(wildcard_hash.as_slice())
        }) else {
            return Err(DnssecError::DenialOfExistence);
        };
        if !nsec3_proves_nodata(wildcard_nsec3, qtype) || nsec3_has_dname(wildcard_nsec3) {
            return Err(DnssecError::DenialOfExistence);
        }
        return Ok(if proof.covering_opt_out {
            Proof::Insecure
        } else {
            Proof::Secure
        });
    }

    let proof = nsec3_closest_encloser_proof(nsec3s, qname, iterations, salt, max_iterations)?;

    let wildcard = wildcard_name(&proof.closest).ok_or(DnssecError::DenialOfExistence)?;
    let wildcard_hash = nsec3_hash(&wildcard, iterations, salt, max_iterations)?;
    let wildcard_covered = nsec3s.iter().any(|(record, nsec3)| {
        let owner = nsec3_owner_hash(record).unwrap_or_default();
        nsec3_covers(&owner, nsec3.next_hashed_owner_name(), &wildcard_hash)
            && !nsec3_has_dname(nsec3)
    });
    if !wildcard_covered {
        return Err(DnssecError::DenialOfExistence);
    }

    if proof.covering_opt_out {
        Ok(Proof::Insecure)
    } else {
        Ok(Proof::Secure)
    }
}

fn nsec_closest_encloser(qname: &Name, nsecs: &[(&Record, &dns_proto::NSEC)]) -> Option<Name> {
    let mut best = Name::root();
    for (record, nsec) in nsecs {
        for candidate in [&record.name, nsec.next_domain_name()] {
            let common = common_suffix(qname, candidate);
            if common.num_labels() > best.num_labels() {
                best = common;
            }
        }
    }
    if best.num_labels() == 0 {
        None
    } else {
        Some(best)
    }
}

fn common_suffix(left: &Name, right: &Name) -> Name {
    let mut suffix = left.clone();
    loop {
        if suffix.zone_of(right) {
            return suffix;
        }
        if suffix.num_labels() == 0 {
            return Name::root();
        }
        suffix = suffix.base_name();
    }
}

fn ancestors(name: &Name) -> Vec<Name> {
    let mut result = Vec::new();
    let mut current = name.clone();
    loop {
        result.push(current.clone());
        if current.num_labels() == 0 {
            break;
        }
        current = current.base_name();
    }
    result
}

fn next_closer(qname: &Name, closest: &Name) -> Option<Name> {
    let mut current = qname.clone();
    while current.num_labels() > closest.num_labels() + 1 {
        current = current.base_name();
    }
    if current.num_labels() == closest.num_labels() + 1 {
        Some(current)
    } else {
        None
    }
}

/// Follow CNAMEs in the answer section to the name the negative proof covers.
fn effective_qname(message: &Message) -> Option<Name> {
    let mut name = message.queries.first()?.name.clone();
    for _ in 0..8 {
        let target = message.answers.iter().find_map(|record| {
            if record.name == name
                && let RData::CNAME(target) = &record.data
            {
                Some(target.0.clone())
            } else {
                None
            }
        });
        match target {
            Some(target) => name = target,
            None => break,
        }
    }
    Some(name)
}

/// Pick the parent zone named by a DS probe's negative answer.
///
/// Normally the SOA or RRSIG in the denial names the zone holding the DS
/// RRset. A server authoritative for both a zone and its parent may instead
/// answer a DS query at the child apex from the child zone, putting the
/// child's own SOA in the authority section. Treating that owner as the parent
/// would recurse into the same zone until the depth cap and report the zone as
/// bogus, so fall back to the immediate parent name. The returned name is
/// always a strict ancestor (or `None` at the root), guaranteeing progress.
fn ds_probe_parent(probed: &Name, candidate: Name) -> Option<Name> {
    if candidate != *probed && candidate.zone_of(probed) {
        Some(candidate)
    } else if probed.num_labels() > 0 {
        Some(probed.base_name())
    } else {
        None
    }
}

fn negative_zone(message: &Message) -> Option<Name> {
    message
        .authorities
        .iter()
        .find(|record| record.record_type() == RecordType::SOA)
        .map(|record| record.name.clone())
        .or_else(|| {
            message
                .authorities
                .iter()
                .find_map(|record| rrsig_of(record).map(|sig| sig.input().signer_name.clone()))
        })
}

fn records_of(records: &[Record], owner: &Name, rtype: RecordType) -> Vec<Record> {
    records
        .iter()
        .filter(|record| &record.name == owner && record.record_type() == rtype)
        .cloned()
        .collect()
}

fn sigs_for(records: &[Record], owner: &Name, covered: RecordType) -> Vec<Record> {
    records
        .iter()
        .filter(|record| {
            &record.name == owner
                && record.record_type() == RecordType::RRSIG
                && rrsig_of(record).is_some_and(|sig| sig.input().type_covered == covered)
        })
        .cloned()
        .collect()
}

fn wildcard_labels(rrset: &[Record], signatures: &[Record]) -> Option<u8> {
    let owner_labels = rrset.first()?.name.num_labels();
    signatures.iter().find_map(|record| {
        let sig = rrsig_of(record)?;
        (sig.input().num_labels < owner_labels).then_some(sig.input().num_labels)
    })
}

fn wildcard_proof(
    owner: &Name,
    signatures: &[Record],
    authorities: &[Record],
    keys: &[Record],
    now: u64,
    max_iterations: u16,
    budget: &CryptoBudget,
) -> Result<(), DnssecError> {
    let Some(labels) = signatures.iter().find_map(|record| {
        let sig = rrsig_of(record)?;
        (sig.input().num_labels < owner.num_labels()).then_some(sig.input().num_labels)
    }) else {
        return Ok(());
    };

    let mut closest = owner.clone();
    while closest.num_labels() > labels {
        closest = closest.base_name();
    }
    let Some(next_closer) = next_closer(owner, &closest) else {
        return Err(DnssecError::DenialOfExistence);
    };

    let nsecs: Vec<(&Record, &dns_proto::NSEC)> = authorities
        .iter()
        .filter_map(|record| dns_dnssec::nsec_of(record).map(|nsec| (record, nsec)))
        .take(MAX_DENIAL_RECORDS)
        .collect();
    let nsec3s: Vec<(&Record, &dns_proto::NSEC3)> = authorities
        .iter()
        .filter_map(|record| dns_dnssec::nsec3_of(record).map(|nsec3| (record, nsec3)))
        .take(MAX_DENIAL_RECORDS)
        .collect();
    if nsecs.is_empty() && nsec3s.is_empty() {
        return Err(DnssecError::DenialOfExistence);
    }
    // The wildcard proof is only as trustworthy as the denial RRsets that
    // carry it, so authenticate them against the same signer keys first.
    verify_denial_signatures(authorities, &nsecs, &nsec3s, keys, now, budget)?;

    if !nsecs.is_empty() {
        let zone = keys
            .first()
            .map_or_else(Name::root, |record| record.name.clone());
        let covered = nsecs.iter().any(|(record, nsec)| {
            nsec_covers(&record.name, nsec.next_domain_name(), &next_closer)
                && !nsec_denies_subdomain(record, nsec, &next_closer, &zone)
        });
        return if covered {
            Ok(())
        } else {
            Err(DnssecError::DenialOfExistence)
        };
    }

    let Some((_, first)) = nsec3s.first() else {
        return Err(DnssecError::DenialOfExistence);
    };
    let iterations = first.iterations();
    let salt = first.salt();
    let closest_hash = nsec3_hash(&closest, iterations, salt, max_iterations)?;
    let closest_match = nsec3s.iter().any(|(record, nsec3)| {
        nsec3_owner_hash(record).as_deref() == Some(closest_hash.as_slice())
            && !nsec3_is_delegation(nsec3)
            && !nsec3_has_dname(nsec3)
    });
    let next_hash = nsec3_hash(&next_closer, iterations, salt, max_iterations)?;
    let next_covered = nsec3s.iter().any(|(record, nsec3)| {
        // An NSEC3 with the DNAME bit cannot deny names below its original
        // owner, which is not recoverable from the hash (RFC 6840 4.1).
        let owner = nsec3_owner_hash(record).unwrap_or_default();
        nsec3_covers(&owner, nsec3.next_hashed_owner_name(), &next_hash) && !nsec3_has_dname(nsec3)
    });
    if closest_match && next_covered {
        Ok(())
    } else {
        Err(DnssecError::DenialOfExistence)
    }
}

fn combine(left: Security, right: Security) -> Security {
    match (left, right) {
        (Security::Bogus(reason), _) | (_, Security::Bogus(reason)) => Security::Bogus(reason),
        (Security::Insecure, _) | (_, Security::Insecure) => Security::Insecure,
        (Security::Secure, Security::Secure) => Security::Secure,
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use dns_dnssec::{
        BogusReason, CryptoBudget, DnssecError, MAX_NSEC3_ITERATIONS, Security, TrustAnchor,
        TrustStore, nsec_of, nsec3_of,
    };
    use dns_proto::{
        Algorithm, CNAME, DNSKEY, DNSSECRData, DS, DigestType, Message, MessageType, NSEC, NSEC3,
        Name, Nsec3HashAlgorithm, OpCode, PublicKeyBuf, Query, RData, RRSIG, Record, RecordType,
        ResponseCode, SOA, SerialNumber, SigInput, TBS,
    };
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    use super::{
        Budget, IteratorResolver, MAX_CHAIN_DEPTH, Proof, WalkContext, ZONE_STATUS_TTL, ZoneCache,
        ZoneStatus, ancestors, combine, common_suffix, ds_probe_parent, effective_qname,
        negative_zone, next_closer, nsec_proof, nsec3_proof, records_of, sigs_for,
        verify_denial_signatures, verify_negative_proof, wildcard_labels, wildcard_proof,
    };
    use crate::{IteratorConfig, ResolveError, StubZone};

    fn n(text: &str) -> Name {
        Name::from_ascii(text).expect("name")
    }

    fn now() -> u32 {
        u32::try_from(super::unix_now()).expect("Unix time fits in u32")
    }

    struct TestKey {
        record: Record,
        tag: u16,
        pair: Ed25519KeyPair,
    }

    impl TestKey {
        fn new(owner: &str, flags: u16) -> Self {
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("key seed");
            let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("key pair");
            let dnskey = DNSKEY::with_flags(
                flags,
                PublicKeyBuf::new(pair.public_key().as_ref().to_vec(), Algorithm::ED25519),
            );
            let tag = dnskey.calculate_key_tag().expect("key tag");
            Self {
                record: Record::from_rdata(
                    n(owner),
                    3600,
                    RData::DNSSEC(DNSSECRData::DNSKEY(dnskey)),
                ),
                tag,
                pair,
            }
        }

        fn sign_with(
            &self,
            rrset: &[Record],
            now: u32,
            labels: Option<u8>,
            key_tag: Option<u16>,
        ) -> Record {
            let first = rrset.first().expect("RRset is not empty");
            let input = SigInput {
                type_covered: first.record_type(),
                algorithm: Algorithm::ED25519,
                num_labels: labels.unwrap_or(first.name.num_labels()),
                original_ttl: first.ttl,
                sig_expiration: SerialNumber::from(now + 3600),
                sig_inception: SerialNumber::from(now - 60),
                key_tag: key_tag.unwrap_or(self.tag),
                signer_name: self.record.name.clone(),
            };
            let tbs = TBS::from_input(&first.name, first.dns_class, &input, rrset.iter())
                .expect("canonical signed bytes");
            let signature = self.pair.sign(tbs.as_ref());
            Record::from_rdata(
                first.name.clone(),
                first.ttl,
                RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(
                    input,
                    signature.as_ref().to_vec(),
                ))),
            )
        }

        fn sign(&self, rrset: &[Record], now: u32) -> Record {
            self.sign_with(rrset, now, None, None)
        }

        fn ds(&self, zone: &Name) -> Record {
            let dnskey = match &self.record.data {
                RData::DNSSEC(DNSSECRData::DNSKEY(key)) => key,
                _ => unreachable!("TestKey always holds a DNSKEY"),
            };
            let digest = dnskey
                .to_digest(zone, DigestType::SHA256)
                .expect("DNSKEY digest");
            Record::from_rdata(
                zone.clone(),
                3600,
                RData::DNSSEC(DNSSECRData::DS(DS::new(
                    self.tag,
                    Algorithm::ED25519,
                    DigestType::SHA256,
                    digest.as_ref().to_vec(),
                ))),
            )
        }
    }

    fn signed(rrset: Vec<Record>, signer: &TestKey, now: u32) -> Message {
        let signature = signer.sign(&rrset, now);
        let mut answer = response_message(ResponseCode::NoError);
        answer.answers = rrset;
        answer.answers.push(signature);
        answer
    }

    fn response_message(rcode: ResponseCode) -> Message {
        let mut message = Message::new(1, MessageType::Response, OpCode::Query);
        message.metadata.response_code = rcode;
        message
    }

    fn with_query(mut message: Message, name: &Name, qtype: RecordType) -> Message {
        message.add_query(Query::query(name.clone(), qtype));
        message
    }

    fn nsec(
        owner: &Name,
        next: &Name,
        types: &[RecordType],
        signer: &TestKey,
        now: u32,
    ) -> Vec<Record> {
        let rrset = vec![Record::from_rdata(
            owner.clone(),
            300,
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(next.clone(), types.to_vec()))),
        )];
        let signature = signer.sign(&rrset, now);
        vec![rrset.into_iter().next().expect("NSEC record"), signature]
    }

    fn nsec3_owner(zone: &Name, hash: &[u8]) -> Name {
        n(&format!(
            "{}.{zone}",
            data_encoding::BASE32HEX_NOPAD
                .encode(hash)
                .to_ascii_lowercase()
        ))
    }

    struct Nsec3Spec<'a> {
        zone: &'a Name,
        owner_hash: &'a [u8],
        next_hash: &'a [u8],
        types: &'a [RecordType],
        opt_out: bool,
        iterations: u16,
        salt: &'a [u8],
        signer: &'a TestKey,
        now: u32,
    }

    fn nsec3(spec: Nsec3Spec<'_>) -> Vec<Record> {
        let rrset = vec![Record::from_rdata(
            nsec3_owner(spec.zone, spec.owner_hash),
            300,
            RData::DNSSEC(DNSSECRData::NSEC3(NSEC3::new(
                Nsec3HashAlgorithm::SHA1,
                spec.opt_out,
                spec.iterations,
                spec.salt.to_vec(),
                spec.next_hash.to_vec(),
                spec.types.to_vec(),
            ))),
        )];
        let signature = spec.signer.sign(&rrset, spec.now);
        vec![rrset.into_iter().next().expect("NSEC3 record"), signature]
    }

    fn soa(zone: &Name) -> Record {
        Record::from_rdata(
            zone.clone(),
            300,
            RData::SOA(SOA::new(
                n("ns.example."),
                n("hostmaster.example."),
                1,
                3600,
                600,
                86_400,
                60,
            )),
        )
    }

    struct TestConfig {
        responses: HashMap<(Name, RecordType), Message>,
        errors: HashSet<(Name, RecordType)>,
        anchors: Vec<TrustAnchor>,
        domain_insecure: Vec<Name>,
        stub_zones: Vec<StubZone>,
        harden_dnssec_stripped: bool,
        nsec3_max_iterations: u16,
    }

    impl Default for TestConfig {
        fn default() -> Self {
            Self {
                responses: HashMap::new(),
                errors: HashSet::new(),
                anchors: Vec::new(),
                domain_insecure: Vec::new(),
                stub_zones: Vec::new(),
                harden_dnssec_stripped: true,
                nsec3_max_iterations: MAX_NSEC3_ITERATIONS,
            }
        }
    }

    impl TestConfig {
        fn with_response(mut self, name: &Name, qtype: RecordType, message: Message) -> Self {
            self.responses.insert((name.clone(), qtype), message);
            self
        }

        fn with_error(mut self, name: &Name, qtype: RecordType) -> Self {
            self.errors.insert((name.clone(), qtype));
            self
        }

        fn with_anchor(mut self, anchor: TrustAnchor) -> Self {
            self.anchors.push(anchor);
            self
        }

        fn resolver(self) -> IteratorResolver {
            let store = TrustStore::default();
            for anchor in &self.anchors {
                store.insert(anchor.clone());
            }
            let mut resolver = IteratorResolver::with_config(
                IteratorConfig {
                    trust_store: store,
                    domain_insecure: self.domain_insecure,
                    stub_zones: self.stub_zones,
                    harden_dnssec_stripped: self.harden_dnssec_stripped,
                    nsec3_max_iterations: self.nsec3_max_iterations,
                    dnssec_validation: true,
                    ..IteratorConfig::default()
                },
                None,
            )
            .expect("resolver");
            let answers = self.responses;
            let errors = self.errors;
            resolver.test_fetch = Some(Arc::new(move |name, qtype| {
                let key = (name.clone(), qtype);
                if errors.contains(&key) {
                    return Some(Err(ResolveError::Io("scripted fetch failure".to_owned())));
                }
                answers.get(&key).cloned().map(Ok)
            }));
            resolver
        }
    }

    fn context(ancestors: &HashSet<(Name, u16)>) -> WalkContext<'_> {
        WalkContext {
            depth: 0,
            ancestors,
            deadline: Instant::now() + Duration::from_secs(10),
            budget: Arc::new(Budget::new(64)),
            recursion_desired: false,
            dnssec_ok: true,
            validating: true,
            checking_disabled: true,
            forward_only: false,
        }
    }

    fn resolver_with_anchor(anchor: Option<&str>) -> IteratorResolver {
        let store = TrustStore::builtin();
        if let Some(name) = anchor {
            let key = Record::from_rdata(
                n(name),
                3600,
                RData::DNSSEC(DNSSECRData::DNSKEY(DNSKEY::with_flags(
                    257,
                    PublicKeyBuf::new(vec![7; 32], Algorithm::ED25519),
                ))),
            );
            store.insert(TrustAnchor::from_keys(n(name), vec![key]));
        }
        let config = IteratorConfig {
            trust_store: store,
            ..IteratorConfig::default()
        };
        IteratorResolver::with_config(config, None).expect("resolver")
    }

    fn cache_status(resolver: &IteratorResolver, zone: &str, status: ZoneStatus) {
        resolver
            .zones
            .lock()
            .expect("zone cache")
            .insert(&n(zone), status, ZONE_STATUS_TTL);
    }

    #[test]
    fn cached_insecure_cover_applies_to_descendants() {
        let resolver = resolver_with_anchor(None);
        cache_status(&resolver, "google.com.", ZoneStatus::insecure());

        assert!(resolver.cached_insecure_cover(&n("www.l.google.com.")));
        assert!(resolver.cached_insecure_cover(&n("google.com.")));
        assert!(!resolver.cached_insecure_cover(&n("www.example.net.")));
    }

    #[test]
    fn cached_insecure_cover_stops_at_a_trust_anchor() {
        let resolver = resolver_with_anchor(Some("secure.l.google.com."));
        cache_status(&resolver, "google.com.", ZoneStatus::insecure());

        assert!(!resolver.cached_insecure_cover(&n("www.secure.l.google.com.")));
        assert!(!resolver.cached_insecure_cover(&n("secure.l.google.com.")));
        assert!(resolver.cached_insecure_cover(&n("www.l.google.com.")));
    }

    #[test]
    fn cached_secure_status_stops_the_walk() {
        let resolver = resolver_with_anchor(None);
        cache_status(&resolver, "google.com.", ZoneStatus::insecure());
        cache_status(
            &resolver,
            "secure.l.google.com.",
            ZoneStatus::secure(Vec::new()),
        );

        assert!(!resolver.cached_insecure_cover(&n("www.secure.l.google.com.")));
    }

    #[test]
    fn zone_cache_round_trips_statuses() {
        let mut cache = ZoneCache::default();
        let zone = n("example.com.");
        cache.insert(&zone, ZoneStatus::insecure(), ZONE_STATUS_TTL);
        assert_eq!(
            cache.get(&zone).map(|status| status.security),
            Some(Security::Insecure)
        );

        let signed = n("www.example.com.");
        cache.insert_signed(&signed, Security::Secure, ZONE_STATUS_TTL);
        assert_eq!(cache.get_signed(&signed), Some(Security::Secure));
        assert_eq!(cache.get_signed(&n("other.example.com.")), None);
    }

    /// The cache is fed attacker-chosen names, so both maps must stay bounded
    /// once they reach their caps instead of growing with the query stream.
    #[test]
    fn zone_cache_stays_within_capacity() {
        use super::{SIGNED_STATUS_CACHE_ENTRIES, ZONE_STATUS_CACHE_ENTRIES};

        let mut cache = ZoneCache::default();
        let total = ZONE_STATUS_CACHE_ENTRIES + 1_000;
        for index in 0..total {
            cache.insert(
                &n(&format!("zone{index}.example.com.")),
                ZoneStatus::insecure(),
                ZONE_STATUS_TTL,
            );
        }
        assert!(
            cache.entries.len() <= ZONE_STATUS_CACHE_ENTRIES,
            "entries grew to {}",
            cache.entries.len()
        );

        let total = SIGNED_STATUS_CACHE_ENTRIES + 1_000;
        for index in 0..total {
            cache.insert_signed(
                &n(&format!("host{index}.example.com.")),
                Security::Secure,
                ZONE_STATUS_TTL,
            );
        }
        assert!(
            cache.signed.len() <= SIGNED_STATUS_CACHE_ENTRIES,
            "signed grew to {}",
            cache.signed.len()
        );
    }

    #[test]
    fn common_suffix_finds_longest_shared_ancestor() {
        assert_eq!(
            common_suffix(&n("a.b.example.com."), &n("x.example.com.")),
            n("example.com.")
        );
        assert_eq!(
            common_suffix(&n("a.b.example.com."), &n("b.example.com.")),
            n("b.example.com.")
        );
        assert_eq!(common_suffix(&n("a.example."), &n("other.")), Name::root());
    }

    #[test]
    fn next_closer_is_one_label_below_the_closest_encloser() {
        assert_eq!(
            next_closer(&n("a.b.example.com."), &n("example.com.")),
            Some(n("b.example.com."))
        );
        assert_eq!(
            next_closer(&n("a.example.com."), &n("example.com.")),
            Some(n("a.example.com."))
        );
        assert_eq!(next_closer(&n("example.com."), &n("example.com.")), None);
    }

    #[test]
    fn ancestors_walk_from_the_name_to_the_root() {
        assert_eq!(
            ancestors(&n("a.b.example.com.")),
            vec![
                n("a.b.example.com."),
                n("b.example.com."),
                n("example.com."),
                n("com."),
                Name::root(),
            ]
        );
    }

    #[test]
    fn combine_prefers_bogus_then_insecure() {
        let bogus = Security::Bogus(BogusReason::Signature);
        assert_eq!(
            combine(Security::Secure, Security::Secure),
            Security::Secure
        );
        assert_eq!(
            combine(Security::Secure, Security::Insecure),
            Security::Insecure
        );
        assert_eq!(
            combine(Security::Insecure, Security::Secure),
            Security::Insecure
        );
        assert_eq!(combine(Security::Secure, bogus.clone()), bogus);
        assert_eq!(combine(bogus.clone(), Security::Insecure), bogus);
    }

    #[test]
    fn ds_probe_parent_falls_back_for_a_child_owned_denial() {
        let child = n("child.example.com.");
        assert_eq!(
            ds_probe_parent(&child, n("example.com.")),
            Some(n("example.com."))
        );
        assert_eq!(
            ds_probe_parent(&child, child.clone()),
            Some(n("example.com."))
        );
        assert_eq!(
            ds_probe_parent(&child, n("other.net.")),
            Some(n("example.com."))
        );
        assert_eq!(ds_probe_parent(&Name::root(), Name::root()), None);
    }

    #[test]
    fn negative_helper_records_the_denial_zone_and_record_sets() {
        let key = TestKey::new("example.com.", 257);
        let owner = n("www.example.com.");
        let answer = signed(
            vec![Record::from_rdata(
                owner.clone(),
                300,
                RData::A(Ipv4Addr::LOCALHOST.into()),
            )],
            &key,
            now(),
        );
        let mut negative = response_message(ResponseCode::NXDomain);
        negative.authorities = nsec(
            &n("example.com."),
            &n("zzz.example.com."),
            &[RecordType::A],
            &key,
            now(),
        );

        assert_eq!(negative_zone(&negative), Some(n("example.com.")));
        assert_eq!(records_of(&answer.answers, &owner, RecordType::A).len(), 1);
        assert!(records_of(&answer.answers, &owner, RecordType::AAAA).is_empty());
        assert!(records_of(&answer.answers, &n("other.example.com."), RecordType::A).is_empty());
        assert_eq!(sigs_for(&answer.answers, &owner, RecordType::A).len(), 1);
        assert!(sigs_for(&answer.answers, &owner, RecordType::AAAA).is_empty());
    }

    #[test]
    fn effective_qname_follows_a_bounded_alias_chain() {
        let mut message = with_query(
            response_message(ResponseCode::NXDomain),
            &n("a.example.com."),
            RecordType::A,
        );
        for (owner, target) in [
            ("a.example.com.", "b.example.com."),
            ("b.example.com.", "c.example.com."),
        ] {
            message.add_answer(Record::from_rdata(
                n(owner),
                300,
                RData::CNAME(CNAME(n(target))),
            ));
        }
        assert_eq!(effective_qname(&message), Some(n("c.example.com.")));
        assert_eq!(
            effective_qname(&response_message(ResponseCode::NXDomain)),
            None
        );

        let mut looped = with_query(
            response_message(ResponseCode::NXDomain),
            &n("step0.example.com."),
            RecordType::A,
        );
        for index in 0..9 {
            looped.add_answer(Record::from_rdata(
                n(&format!("step{index}.example.com.")),
                300,
                RData::CNAME(CNAME(n(&format!("step{}.example.com.", index + 1)))),
            ));
        }
        assert_eq!(effective_qname(&looped), Some(n("step8.example.com.")));

        let mut plain = with_query(
            response_message(ResponseCode::NXDomain),
            &n("www.example.com."),
            RecordType::A,
        );
        plain.add_answer(Record::from_rdata(
            n("www.example.com."),
            300,
            RData::A(Ipv4Addr::LOCALHOST.into()),
        ));
        assert_eq!(effective_qname(&plain), Some(n("www.example.com.")));
    }

    #[test]
    fn wildcard_helpers_detect_signatures_with_fewer_labels() {
        let key = TestKey::new("example.com.", 257);
        let rrset = vec![Record::from_rdata(
            n("www.example.com."),
            300,
            RData::A(Ipv4Addr::LOCALHOST.into()),
        )];
        let signature = key.sign_with(&rrset, now(), Some(2), None);
        let authorities = nsec(
            &n("example.com."),
            &n("z.example.com."),
            &[RecordType::A],
            &key,
            now(),
        );

        assert_eq!(
            wildcard_labels(&rrset, std::slice::from_ref(&signature)),
            Some(2)
        );
        assert_eq!(wildcard_labels(&rrset, &[]), None);
        assert!(
            wildcard_proof(
                &n("www.example.com."),
                std::slice::from_ref(&signature),
                &authorities,
                std::slice::from_ref(&key.record),
                u64::from(now()),
                MAX_NSEC3_ITERATIONS,
                &CryptoBudget::unlimited()
            )
            .is_ok()
        );
        assert!(matches!(
            wildcard_proof(
                &n("www.example.com."),
                std::slice::from_ref(&signature),
                &[],
                std::slice::from_ref(&key.record),
                u64::from(now()),
                MAX_NSEC3_ITERATIONS,
                &CryptoBudget::unlimited()
            ),
            Err(DnssecError::DenialOfExistence)
        ));
    }

    #[test]
    fn nsec_proof_covers_nodata_and_wildcard_denial() {
        let key = TestKey::new("example.com.", 257);
        let records = nsec(
            &n("www.example.com."),
            &n("zzz.example.com."),
            &[RecordType::A],
            &key,
            now(),
        );
        let nsecs: Vec<_> = records
            .iter()
            .filter_map(|record| nsec_of(record).map(|data| (record, data)))
            .collect();
        assert_eq!(
            nsec_proof(
                &nsecs,
                &n("www.example.com."),
                RecordType::AAAA,
                ResponseCode::NoError,
                &n("example.com.")
            ),
            Ok(Proof::Secure)
        );
        assert_eq!(
            nsec_proof(
                &nsecs,
                &n("www.example.com."),
                RecordType::A,
                ResponseCode::NoError,
                &n("example.com.")
            ),
            Err(DnssecError::DenialOfExistence)
        );

        let delegation = nsec(
            &n("child.example.com."),
            &n("zzz.example.com."),
            &[RecordType::NS],
            &key,
            now(),
        );
        let delegations: Vec<_> = delegation
            .iter()
            .filter_map(|record| nsec_of(record).map(|data| (record, data)))
            .collect();
        assert_eq!(
            nsec_proof(
                &delegations,
                &n("child.example.com."),
                RecordType::DS,
                ResponseCode::NoError,
                &n("example.com.")
            ),
            Ok(Proof::Insecure)
        );

        let wildcard = nsec(
            &n("example.com."),
            &n("z.example.com."),
            &[RecordType::A],
            &key,
            now(),
        );
        let wildcards: Vec<_> = wildcard
            .iter()
            .filter_map(|record| nsec_of(record).map(|data| (record, data)))
            .collect();
        assert_eq!(
            nsec_proof(
                &wildcards,
                &n("a.b.example.com."),
                RecordType::A,
                ResponseCode::NXDomain,
                &n("example.com.")
            ),
            Ok(Proof::Secure)
        );
    }

    #[test]
    fn nsec3_proof_handles_nodata_optout_and_iteration_limits() {
        let key = TestKey::new("example.com.", 257);
        let zone = n("example.com.");
        let qname = n("www.example.com.");
        let hash = dns_dnssec::nsec3_hash(&qname, 0, &[], MAX_NSEC3_ITERATIONS).expect("hash");
        let records = nsec3(Nsec3Spec {
            zone: &zone,
            owner_hash: &hash,
            next_hash: &hash,
            types: &[RecordType::A, RecordType::RRSIG, RecordType::NSEC3],
            opt_out: false,
            iterations: 0,
            salt: &[],
            signer: &key,
            now: now(),
        });
        let nsec3s: Vec<_> = records
            .iter()
            .filter_map(|record| nsec3_of(record).map(|data| (record, data)))
            .collect();
        assert_eq!(
            nsec3_proof(
                &nsec3s,
                &qname,
                RecordType::AAAA,
                ResponseCode::NoError,
                MAX_NSEC3_ITERATIONS
            ),
            Ok(Proof::Secure)
        );

        let mut opt_out = nsec3(Nsec3Spec {
            zone: &zone,
            owner_hash: &[0; 20],
            next_hash: &[0xff; 20],
            types: &[RecordType::NS],
            opt_out: true,
            iterations: 0,
            salt: &[],
            signer: &key,
            now: now(),
        });
        // RFC 5155 section 8.6: the opt-out span alone is not proof; the
        // closest provable encloser (here the zone apex) must match too.
        let apex_hash =
            dns_dnssec::nsec3_hash(&zone, 0, &[], MAX_NSEC3_ITERATIONS).expect("apex hash");
        opt_out.extend(nsec3(Nsec3Spec {
            zone: &zone,
            owner_hash: &apex_hash,
            next_hash: &[0xff; 20],
            types: &[
                RecordType::SOA,
                RecordType::NS,
                RecordType::RRSIG,
                RecordType::NSEC3,
            ],
            opt_out: false,
            iterations: 0,
            salt: &[],
            signer: &key,
            now: now(),
        }));
        let opt_out_records: Vec<_> = opt_out
            .iter()
            .filter_map(|record| nsec3_of(record).map(|data| (record, data)))
            .collect();
        assert_eq!(
            nsec3_proof(
                &opt_out_records,
                &n("child.example.com."),
                RecordType::DS,
                ResponseCode::NoError,
                MAX_NSEC3_ITERATIONS
            ),
            Ok(Proof::Insecure)
        );

        let excessive = nsec3(Nsec3Spec {
            zone: &zone,
            owner_hash: &hash,
            next_hash: &hash,
            types: &[RecordType::A],
            opt_out: false,
            iterations: MAX_NSEC3_ITERATIONS + 1,
            salt: &[],
            signer: &key,
            now: now(),
        });
        let excessive_records: Vec<_> = excessive
            .iter()
            .filter_map(|record| nsec3_of(record).map(|data| (record, data)))
            .collect();
        assert_eq!(
            nsec3_proof(
                &excessive_records,
                &qname,
                RecordType::AAAA,
                ResponseCode::NoError,
                MAX_NSEC3_ITERATIONS
            ),
            Ok(Proof::Insecure)
        );
    }

    #[test]
    fn nsec3_proof_uses_wildcard_coverage_for_nxdomain() {
        let key = TestKey::new("example.com.", 257);
        let zone = n("example.com.");
        let closest_hash =
            dns_dnssec::nsec3_hash(&zone, 0, &[], MAX_NSEC3_ITERATIONS).expect("closest hash");
        let mut records = nsec3(Nsec3Spec {
            zone: &zone,
            owner_hash: &closest_hash,
            next_hash: &closest_hash,
            types: &[RecordType::A],
            opt_out: false,
            iterations: 0,
            salt: &[],
            signer: &key,
            now: now(),
        });
        records.extend(nsec3(Nsec3Spec {
            zone: &zone,
            owner_hash: &[0; 20],
            next_hash: &[0xff; 20],
            types: &[RecordType::NS],
            opt_out: false,
            iterations: 0,
            salt: &[],
            signer: &key,
            now: now(),
        }));
        let nsec3s: Vec<_> = records
            .iter()
            .filter_map(|record| nsec3_of(record).map(|data| (record, data)))
            .collect();
        assert_eq!(
            nsec3_proof(
                &nsec3s,
                &n("www.example.com."),
                RecordType::A,
                ResponseCode::NXDomain,
                MAX_NSEC3_ITERATIONS
            ),
            Ok(Proof::Secure)
        );

        let mut opt_out_records = nsec3(Nsec3Spec {
            zone: &zone,
            owner_hash: &closest_hash,
            next_hash: &closest_hash,
            types: &[RecordType::A],
            opt_out: true,
            iterations: 0,
            salt: &[],
            signer: &key,
            now: now(),
        });
        opt_out_records.extend(nsec3(Nsec3Spec {
            zone: &zone,
            owner_hash: &[0; 20],
            next_hash: &[0xff; 20],
            types: &[RecordType::NS],
            opt_out: true,
            iterations: 0,
            salt: &[],
            signer: &key,
            now: now(),
        }));
        let opt_out: Vec<_> = opt_out_records
            .iter()
            .filter_map(|record| nsec3_of(record).map(|data| (record, data)))
            .collect();
        assert_eq!(
            nsec3_proof(
                &opt_out,
                &n("www.example.com."),
                RecordType::A,
                ResponseCode::NXDomain,
                MAX_NSEC3_ITERATIONS
            ),
            Ok(Proof::Insecure)
        );
    }

    #[test]
    fn nsec_wildcard_nodata_proves_secure() {
        let zone = n("example.com.");
        let make = |wildcard_types: Vec<RecordType>| {
            let records = [
                Record::from_rdata(
                    n("example.com."),
                    300,
                    RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                        n("*.example.com."),
                        vec![
                            RecordType::SOA,
                            RecordType::NS,
                            RecordType::RRSIG,
                            RecordType::NSEC,
                        ],
                    ))),
                ),
                Record::from_rdata(
                    n("*.example.com."),
                    300,
                    RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                        n("a.example.com."),
                        wildcard_types,
                    ))),
                ),
                Record::from_rdata(
                    n("a.example.com."),
                    300,
                    RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                        n("zzz.example.com."),
                        vec![RecordType::A, RecordType::RRSIG, RecordType::NSEC],
                    ))),
                ),
            ];
            let nsecs: Vec<_> = records
                .iter()
                .filter_map(|record| dns_dnssec::nsec_of(record).map(|data| (record, data)))
                .collect();
            nsec_proof(
                &nsecs,
                &n("www.example.com."),
                RecordType::AAAA,
                ResponseCode::NoError,
                &zone,
            )
        };

        assert_eq!(
            make(vec![RecordType::A, RecordType::RRSIG, RecordType::NSEC]),
            Ok(Proof::Secure),
            "wildcard exists but has no AAAA"
        );
        assert_eq!(
            make(vec![
                RecordType::A,
                RecordType::AAAA,
                RecordType::RRSIG,
                RecordType::NSEC,
            ]),
            Err(DnssecError::DenialOfExistence),
            "wildcard with AAAA cannot prove AAAA NODATA"
        );
    }

    #[test]
    fn nsec3_wildcard_nodata_proves_secure() {
        let key = TestKey::new("example.com.", 257);
        let zone = n("example.com.");
        let closest_hash =
            dns_dnssec::nsec3_hash(&zone, 0, &[], MAX_NSEC3_ITERATIONS).expect("closest hash");
        let wildcard_hash =
            dns_dnssec::nsec3_hash(&n("*.example.com."), 0, &[], MAX_NSEC3_ITERATIONS)
                .expect("wildcard hash");

        let make = |wildcard_types: &'static [RecordType]| {
            let mut records = nsec3(Nsec3Spec {
                zone: &zone,
                owner_hash: &closest_hash,
                next_hash: &closest_hash,
                types: &[
                    RecordType::SOA,
                    RecordType::NS,
                    RecordType::RRSIG,
                    RecordType::NSEC3,
                ],
                opt_out: false,
                iterations: 0,
                salt: &[],
                signer: &key,
                now: now(),
            });
            records.extend(nsec3(Nsec3Spec {
                zone: &zone,
                owner_hash: &wildcard_hash,
                next_hash: &wildcard_hash,
                types: wildcard_types,
                opt_out: false,
                iterations: 0,
                salt: &[],
                signer: &key,
                now: now(),
            }));
            records.extend(nsec3(Nsec3Spec {
                zone: &zone,
                owner_hash: &[0; 20],
                next_hash: &[0xff; 20],
                types: &[RecordType::NS],
                opt_out: false,
                iterations: 0,
                salt: &[],
                signer: &key,
                now: now(),
            }));
            let nsec3s: Vec<_> = records
                .iter()
                .filter_map(|record| nsec3_of(record).map(|data| (record, data)))
                .collect();
            nsec3_proof(
                &nsec3s,
                &n("www.example.com."),
                RecordType::AAAA,
                ResponseCode::NoError,
                MAX_NSEC3_ITERATIONS,
            )
        };

        assert_eq!(
            make(&[RecordType::A, RecordType::RRSIG, RecordType::NSEC3]),
            Ok(Proof::Secure),
            "wildcard exists but has no AAAA"
        );
        assert_eq!(
            make(&[
                RecordType::A,
                RecordType::AAAA,
                RecordType::RRSIG,
                RecordType::NSEC3,
            ]),
            Err(DnssecError::DenialOfExistence),
            "wildcard with AAAA cannot prove AAAA NODATA"
        );
    }

    #[test]
    fn denial_signatures_are_required_for_every_proof_rrset() {
        let key = TestKey::new("example.com.", 257);
        let owner = n("example.com.");
        let record = Record::from_rdata(
            owner.clone(),
            300,
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                n("z.example.com."),
                [RecordType::A],
            ))),
        );
        let nsecs: Vec<_> = std::slice::from_ref(&record)
            .iter()
            .filter_map(|candidate| nsec_of(candidate).map(|data| (candidate, data)))
            .collect();
        assert_eq!(
            verify_denial_signatures(
                std::slice::from_ref(&record),
                &nsecs,
                &[],
                &[],
                u64::from(now()),
                &CryptoBudget::unlimited()
            ),
            Err(DnssecError::MissingSignature)
        );

        let signed = nsec(&owner, &n("z.example.com."), &[RecordType::A], &key, now());
        let signed_nsecs: Vec<_> = signed
            .iter()
            .filter_map(|candidate| nsec_of(candidate).map(|data| (candidate, data)))
            .collect();
        assert_eq!(
            verify_denial_signatures(
                &signed,
                &signed_nsecs,
                &[],
                std::slice::from_ref(&key.record),
                u64::from(now()),
                &CryptoBudget::unlimited()
            ),
            Ok(())
        );
        assert_eq!(
            verify_denial_signatures(
                &signed,
                &signed_nsecs,
                &[],
                std::slice::from_ref(&key.record),
                u64::from(now()),
                &CryptoBudget::new(0)
            ),
            Err(DnssecError::WorkBudget)
        );
    }

    #[test]
    fn verify_negative_proof_rejects_missing_and_invalid_denials() {
        let key = TestKey::new("example.com.", 257);
        let mut message = response_message(ResponseCode::NXDomain);
        assert_eq!(
            verify_negative_proof(
                &message,
                &n("www.example.com."),
                RecordType::A,
                std::slice::from_ref(&key.record),
                u64::from(now()),
                MAX_NSEC3_ITERATIONS,
                &CryptoBudget::unlimited()
            ),
            Err(DnssecError::DenialOfExistence)
        );

        let unsigned = Record::from_rdata(
            n("example.com."),
            300,
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                n("z.example.com."),
                [RecordType::A],
            ))),
        );
        message.add_authority(unsigned);
        assert_eq!(
            verify_negative_proof(
                &message,
                &n("www.example.com."),
                RecordType::A,
                std::slice::from_ref(&key.record),
                u64::from(now()),
                MAX_NSEC3_ITERATIONS,
                &CryptoBudget::unlimited()
            ),
            Err(DnssecError::MissingSignature)
        );

        let mut signed = response_message(ResponseCode::NoError);
        for record in nsec(
            &n("www.example.com."),
            &n("zzz.example.com."),
            &[RecordType::A],
            &key,
            now(),
        ) {
            signed.add_authority(record);
        }
        assert_eq!(
            verify_negative_proof(
                &signed,
                &n("www.example.com."),
                RecordType::AAAA,
                std::slice::from_ref(&key.record),
                u64::from(now()),
                MAX_NSEC3_ITERATIONS,
                &CryptoBudget::unlimited()
            ),
            Ok(Proof::Secure)
        );
    }

    #[tokio::test]
    async fn zone_status_is_secure_from_key_and_ds_anchors() {
        let zone = n("example.com.");
        let key = TestKey::new("example.com.", 257);
        let response = signed(vec![key.record.clone()], &key, now());

        let from_key = TestConfig::default()
            .with_anchor(TrustAnchor::from_keys(
                zone.clone(),
                vec![key.record.clone()],
            ))
            .with_response(&zone, RecordType::DNSKEY, response.clone())
            .resolver();
        let from_ds = TestConfig::default()
            .with_anchor(TrustAnchor::from_ds(zone.clone(), vec![key.ds(&zone)]))
            .with_response(&zone, RecordType::DNSKEY, response)
            .resolver();

        for resolver in [from_key, from_ds] {
            let status = resolver
                .zone_status(zone.clone(), context(&HashSet::new()), 0)
                .await;
            assert_eq!(status.security, Security::Secure);
            assert_eq!(status.keys.len(), 1);
        }
    }

    #[tokio::test]
    async fn status_from_anchor_rejects_missing_untrusted_and_unavailable_keys() {
        let zone = n("example.com.");
        let key = TestKey::new("example.com.", 257);
        let response = signed(vec![key.record.clone()], &key, now());

        let empty = TrustAnchor {
            name: zone.clone(),
            keys: Vec::new(),
            ds: Vec::new(),
        };
        let resolver = TestConfig::default()
            .with_anchor(empty)
            .with_response(&zone, RecordType::DNSKEY, response.clone())
            .resolver();
        let status = resolver
            .zone_status(zone.clone(), context(&HashSet::new()), 0)
            .await;
        assert_eq!(status.security, Security::Bogus(BogusReason::MissingKey));

        let other = TestKey::new("example.com.", 257);
        let resolver = TestConfig::default()
            .with_anchor(TrustAnchor::from_keys(
                zone.clone(),
                vec![other.record.clone()],
            ))
            .with_response(&zone, RecordType::DNSKEY, response)
            .resolver();
        let status = resolver
            .zone_status(zone.clone(), context(&HashSet::new()), 0)
            .await;
        assert!(matches!(status.security, Security::Bogus(_)));

        let resolver = TestConfig::default()
            .with_anchor(TrustAnchor::from_keys(
                zone.clone(),
                vec![key.record.clone()],
            ))
            .with_error(&zone, RecordType::DNSKEY)
            .resolver();
        let status = resolver
            .zone_status(zone, context(&HashSet::new()), 0)
            .await;
        assert_eq!(status.security, Security::Bogus(BogusReason::MissingKey));
    }

    #[tokio::test]
    async fn zone_status_follows_a_signed_ds_chain_to_the_child_keys() {
        let parent = n("example.com.");
        let child = n("child.example.com.");
        let parent_key = TestKey::new("example.com.", 257);
        let child_key = TestKey::new("child.example.com.", 257);
        let timestamp = now();
        let child_ds = signed(vec![child_key.ds(&child)], &parent_key, timestamp);

        let resolver = TestConfig::default()
            .with_anchor(TrustAnchor::from_keys(
                parent.clone(),
                vec![parent_key.record.clone()],
            ))
            .with_response(
                &parent,
                RecordType::DNSKEY,
                signed(vec![parent_key.record.clone()], &parent_key, timestamp),
            )
            .with_response(&child, RecordType::DS, child_ds)
            .with_response(
                &child,
                RecordType::DNSKEY,
                signed(vec![child_key.record.clone()], &child_key, timestamp),
            )
            .resolver();

        let status = resolver
            .zone_status(child, context(&HashSet::new()), 0)
            .await;
        assert_eq!(status.security, Security::Secure);
        assert_eq!(status.keys, vec![child_key.record.clone()]);
    }

    #[tokio::test]
    async fn zone_status_rejects_malformed_and_unsigned_ds_sets() {
        let child = n("child.example.com.");
        let child_key = TestKey::new("child.example.com.", 257);
        let timestamp = now();

        let circular = signed(vec![child_key.ds(&child)], &child_key, timestamp);
        let resolver = TestConfig::default()
            .with_response(&child, RecordType::DS, circular)
            .resolver();
        let status = resolver
            .zone_status(child.clone(), context(&HashSet::new()), 0)
            .await;
        assert_eq!(status.security, Security::Bogus(BogusReason::Malformed));

        let mut unsigned = response_message(ResponseCode::NoError);
        unsigned.answers.push(child_key.ds(&child));
        let resolver = TestConfig::default()
            .with_response(&child, RecordType::DS, unsigned)
            .resolver();
        let status = resolver
            .zone_status(child, context(&HashSet::new()), 0)
            .await;
        assert_eq!(
            status.security,
            Security::Bogus(BogusReason::MissingSignature)
        );
    }

    #[tokio::test]
    async fn zone_status_fails_closed_when_child_keys_are_unavailable() {
        let parent = n("example.com.");
        let child = n("child.example.com.");
        let parent_key = TestKey::new("example.com.", 257);
        let child_key = TestKey::new("child.example.com.", 257);
        let timestamp = now();
        let resolver = TestConfig::default()
            .with_anchor(TrustAnchor::from_keys(
                parent.clone(),
                vec![parent_key.record.clone()],
            ))
            .with_response(
                &parent,
                RecordType::DNSKEY,
                signed(vec![parent_key.record.clone()], &parent_key, timestamp),
            )
            .with_response(
                &child,
                RecordType::DS,
                signed(vec![child_key.ds(&child)], &parent_key, timestamp),
            )
            .with_error(&child, RecordType::DNSKEY)
            .resolver();

        let status = resolver
            .zone_status(child, context(&HashSet::new()), 0)
            .await;
        assert_eq!(status.security, Security::Bogus(BogusReason::MissingKey));
    }

    #[tokio::test]
    async fn zone_status_distinguishes_unsigned_and_malformed_ds_denials() {
        let parent = n("example.com.");
        let child = n("child.example.com.");
        let parent_key = TestKey::new("example.com.", 257);
        let timestamp = now();
        let parent_dnskey = signed(vec![parent_key.record.clone()], &parent_key, timestamp);

        for (types, expected) in [
            (vec![RecordType::NS], Security::Insecure),
            (vec![RecordType::A], Security::Bogus(BogusReason::Malformed)),
        ] {
            let mut denial = response_message(ResponseCode::NoError);
            denial.authorities = nsec(
                &child,
                &n("zzz.example.com."),
                &types,
                &parent_key,
                timestamp,
            );
            let resolver = TestConfig::default()
                .with_anchor(TrustAnchor::from_keys(
                    parent.clone(),
                    vec![parent_key.record.clone()],
                ))
                .with_response(&parent, RecordType::DNSKEY, parent_dnskey.clone())
                .with_response(&child, RecordType::DS, denial)
                .resolver();

            let status = resolver
                .zone_status(child.clone(), context(&HashSet::new()), 0)
                .await;
            assert_eq!(status.security, expected, "types: {types:?}");
        }
    }

    #[tokio::test]
    async fn zone_status_caps_chain_depth_and_honours_stub_zones() {
        let zone = n("example.com.");
        let resolver = TestConfig::default().resolver();
        let status = resolver
            .zone_status(zone.clone(), context(&HashSet::new()), MAX_CHAIN_DEPTH + 1)
            .await;
        assert_eq!(status.security, Security::Bogus(BogusReason::Malformed));

        let stub = StubZone {
            zone: zone.clone(),
            servers: Vec::new(),
            stub_first: false,
            prime: false,
            no_cache: false,
        };
        let resolver = TestConfig {
            stub_zones: vec![stub],
            ..TestConfig::default()
        }
        .resolver();
        let status = resolver
            .zone_status(zone, context(&HashSet::new()), 0)
            .await;
        assert_eq!(status.security, Security::Insecure);
    }

    #[tokio::test]
    async fn zone_is_signed_uses_delegation_proofs_aliases_and_caches() {
        let parent = n("example.com.");
        let child = n("child.example.com.");
        let alias = n("alias.example.com.");
        let parent_key = TestKey::new("example.com.", 257);
        let child_key = TestKey::new("child.example.com.", 257);
        let timestamp = now();
        let parent_dnskey = signed(vec![parent_key.record.clone()], &parent_key, timestamp);
        let anchor = TrustAnchor::from_keys(parent.clone(), vec![parent_key.record.clone()]);

        let signed_ds = TestConfig::default()
            .with_anchor(anchor.clone())
            .with_response(&parent, RecordType::DNSKEY, parent_dnskey.clone())
            .with_response(
                &child,
                RecordType::DS,
                signed(vec![child_key.ds(&child)], &parent_key, timestamp),
            )
            .resolver();
        let security = signed_ds
            .zone_is_signed(&child, context(&HashSet::new()))
            .await;
        assert_eq!(security, Security::Secure);

        let mut unsigned_ds = response_message(ResponseCode::NoError);
        unsigned_ds.answers.push(child_key.ds(&child));
        let unsigned = TestConfig::default()
            .with_response(&child, RecordType::DS, unsigned_ds)
            .resolver();
        let security = unsigned
            .zone_is_signed(&child, context(&HashSet::new()))
            .await;
        assert_eq!(security, Security::Insecure);

        let mut alias_response = response_message(ResponseCode::NoError);
        alias_response.answers.push(Record::from_rdata(
            alias.clone(),
            300,
            RData::CNAME(CNAME(n("target.example.com."))),
        ));
        let com = n("com.");
        let com_key = TestKey::new("com.", 257);
        let mut parent_denial = response_message(ResponseCode::NoError);
        parent_denial.authorities = nsec(
            &parent,
            &n("zzz.example.com."),
            &[RecordType::A],
            &com_key,
            timestamp,
        );
        let aliases = TestConfig::default()
            .with_anchor(TrustAnchor::from_keys(
                com.clone(),
                vec![com_key.record.clone()],
            ))
            .with_response(
                &com,
                RecordType::DNSKEY,
                signed(vec![com_key.record.clone()], &com_key, timestamp),
            )
            .with_response(&alias, RecordType::DS, alias_response)
            .with_response(&parent, RecordType::DS, parent_denial)
            .resolver();
        let security = aliases
            .zone_is_signed(&alias, context(&HashSet::new()))
            .await;
        assert_eq!(security, Security::Secure);

        let mut unavailable = TestConfig::default();
        unavailable.errors.insert((alias.clone(), RecordType::DS));
        unavailable.errors.insert((parent.clone(), RecordType::DS));
        unavailable.errors.insert((Name::root(), RecordType::DS));
        let security = unavailable
            .resolver()
            .zone_is_signed(&alias, context(&HashSet::new()))
            .await;
        assert_eq!(security, Security::Bogus(BogusReason::MissingKey));

        let excluded = TestConfig {
            domain_insecure: vec![alias.clone()],
            ..TestConfig::default()
        };
        let security = excluded
            .resolver()
            .zone_is_signed(&alias, context(&HashSet::new()))
            .await;
        assert_eq!(security, Security::Insecure);

        let cached = TestConfig::default().resolver();
        cached.zones.lock().expect("zone cache").insert_signed(
            &alias,
            Security::Secure,
            ZONE_STATUS_TTL,
        );
        let security = cached
            .zone_is_signed(&alias, context(&HashSet::new()))
            .await;
        assert_eq!(security, Security::Secure);
    }

    #[tokio::test]
    async fn probe_dnskey_authenticates_keys_and_identifies_revoked_keys() {
        let zone = n("example.com.");
        let timestamp = now();
        let key = TestKey::new("example.com.", 257);
        let revoked = TestKey::new("example.com.", 257 | 128);
        let keys = vec![key.record.clone(), revoked.record.clone()];
        let mut response = response_message(ResponseCode::NoError);
        response.answers = keys.clone();
        response.answers.push(key.sign(&keys, timestamp));
        response.answers.push(revoked.sign(&keys, timestamp));

        let resolver = TestConfig::default()
            .with_anchor(TrustAnchor::from_keys(
                zone.clone(),
                vec![key.record.clone()],
            ))
            .with_response(&zone, RecordType::DNSKEY, response)
            .resolver();

        let probed = resolver
            .probe_dnskey(&zone)
            .await
            .expect("authenticated keys");
        assert_eq!(probed.keys.len(), 2);
        assert_eq!(probed.revoked.len(), 1);
        assert_eq!(probed.revoked[0].name, zone);
    }

    #[tokio::test]
    async fn probe_dnskey_rejects_bad_responses_and_missing_anchors() {
        let zone = n("example.com.");
        let key = TestKey::new("example.com.", 257);
        let signed_response = signed(vec![key.record.clone()], &key, now());

        let failed = response_message(ResponseCode::ServFail);
        let resolver = TestConfig::default()
            .with_response(&zone, RecordType::DNSKEY, failed)
            .resolver();
        assert!(resolver.probe_dnskey(&zone).await.is_err());

        let mut unsigned = response_message(ResponseCode::NoError);
        unsigned.answers.push(key.record.clone());
        let resolver = TestConfig::default()
            .with_response(&zone, RecordType::DNSKEY, unsigned)
            .resolver();
        assert!(resolver.probe_dnskey(&zone).await.is_err());

        let resolver = TestConfig::default()
            .with_response(&zone, RecordType::DNSKEY, signed_response.clone())
            .resolver();
        assert!(resolver.probe_dnskey(&zone).await.is_err());

        let other = TestKey::new("example.com.", 257);
        let resolver = TestConfig::default()
            .with_anchor(TrustAnchor::from_keys(
                zone.clone(),
                vec![other.record.clone()],
            ))
            .with_response(&zone, RecordType::DNSKEY, signed_response)
            .resolver();
        assert!(resolver.probe_dnskey(&zone).await.is_err());

        let empty = TestConfig::default()
            .with_anchor(TrustAnchor::from_keys(
                zone.clone(),
                vec![key.record.clone()],
            ))
            .with_response(
                &zone,
                RecordType::DNSKEY,
                response_message(ResponseCode::NoError),
            )
            .resolver();
        assert!(empty.probe_dnskey(&zone).await.is_err());
    }

    #[tokio::test]
    async fn validate_positive_checks_signatures_and_stripping_policy() {
        let zone = n("example.com.");
        let owner = zone.clone();
        let key = TestKey::new("example.com.", 257);
        let other = TestKey::new("example.com.", 257);
        let timestamp = now();
        let rrset = vec![Record::from_rdata(
            owner.clone(),
            300,
            RData::A(Ipv4Addr::LOCALHOST.into()),
        )];
        let origins = HashMap::from([(owner.clone(), zone.clone())]);
        let dnskey = signed(vec![key.record.clone()], &key, timestamp);

        let mut valid = response_message(ResponseCode::NoError);
        valid.answers = rrset.clone();
        valid.answers.push(key.sign(&rrset, timestamp));
        let resolver = TestConfig::default()
            .with_anchor(TrustAnchor::from_keys(
                zone.clone(),
                vec![key.record.clone()],
            ))
            .with_response(&zone, RecordType::DNSKEY, dnskey.clone())
            .resolver();
        let security = resolver
            .validate_positive(&valid, &origins, context(&HashSet::new()))
            .await;
        assert_eq!(security, Security::Secure);

        let mut invalid = response_message(ResponseCode::NoError);
        invalid.answers = rrset.clone();
        invalid.answers.push(other.sign(&rrset, timestamp));
        let resolver = TestConfig::default()
            .with_anchor(TrustAnchor::from_keys(
                zone.clone(),
                vec![key.record.clone()],
            ))
            .with_response(&zone, RecordType::DNSKEY, dnskey.clone())
            .resolver();
        let security = resolver
            .validate_positive(&invalid, &origins, context(&HashSet::new()))
            .await;
        assert!(matches!(security, Security::Bogus(_)));

        let mut stripped = response_message(ResponseCode::NoError);
        stripped.answers = rrset.clone();
        for harden in [true, false] {
            let resolver = TestConfig {
                harden_dnssec_stripped: harden,
                ..TestConfig::default()
            }
            .with_anchor(TrustAnchor::from_keys(
                zone.clone(),
                vec![key.record.clone()],
            ))
            .with_response(&zone, RecordType::DNSKEY, dnskey.clone())
            .resolver();
            let security = resolver
                .validate_positive(&stripped, &origins, context(&HashSet::new()))
                .await;
            let expected = if harden {
                Security::Bogus(BogusReason::MissingSignature)
            } else {
                Security::Insecure
            };
            assert_eq!(security, expected);
        }

        let resolver = TestConfig {
            domain_insecure: vec![owner],
            ..TestConfig::default()
        }
        .resolver();
        let security = resolver
            .validate_positive(&stripped, &origins, context(&HashSet::new()))
            .await;
        assert_eq!(security, Security::Insecure);
    }

    #[tokio::test]
    async fn validate_positive_rejects_signers_outside_the_owner_zone() {
        let owner = n("www.example.com.");
        let timestamp = now();
        let rrset = vec![Record::from_rdata(
            owner.clone(),
            300,
            RData::A(Ipv4Addr::LOCALHOST.into()),
        )];
        let resolver = TestConfig::default().resolver();

        // The signer is not an ancestor of the owner, so it cannot be the
        // zone apex that owns the RRset.
        let unrelated = TestKey::new("unrelated.example.", 257);
        let mut message = response_message(ResponseCode::NoError);
        message.answers = rrset.clone();
        message.answers.push(unrelated.sign(&rrset, timestamp));
        assert_eq!(
            resolver
                .validate_positive(&message, &HashMap::new(), context(&HashSet::new()))
                .await,
            Security::Bogus(BogusReason::Malformed)
        );

        // The signer is an ancestor of the owner but above the zone the walk
        // recorded as the source of the answer.
        let parent = TestKey::new("example.com.", 257);
        let mut message = response_message(ResponseCode::NoError);
        let signature = parent.sign(&rrset, timestamp);
        message.answers = rrset;
        message.answers.push(signature);
        let origins = HashMap::from([(owner, n("child.example.com."))]);
        assert_eq!(
            resolver
                .validate_positive(&message, &origins, context(&HashSet::new()))
                .await,
            Security::Bogus(BogusReason::Malformed)
        );
    }

    #[test]
    fn wildcard_proof_requires_signed_denials() {
        let key = TestKey::new("example.com.", 257);
        let owner = n("www.example.com.");
        let rrset = vec![Record::from_rdata(
            owner.clone(),
            300,
            RData::A(Ipv4Addr::LOCALHOST.into()),
        )];
        let signature = key.sign_with(&rrset, now(), Some(2), None);
        let unsigned = Record::from_rdata(
            n("example.com."),
            300,
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                n("z.example.com."),
                vec![RecordType::A],
            ))),
        );
        assert_eq!(
            wildcard_proof(
                &owner,
                std::slice::from_ref(&signature),
                std::slice::from_ref(&unsigned),
                std::slice::from_ref(&key.record),
                u64::from(now()),
                MAX_NSEC3_ITERATIONS,
                &CryptoBudget::unlimited()
            ),
            Err(DnssecError::MissingSignature)
        );
    }

    #[test]
    fn nsec_proof_rejects_ancestor_delegation_and_dname_denials() {
        let key = TestKey::new("example.com.", 257);
        let zone = n("example.com.");

        let delegation = nsec(
            &n("child.example.com."),
            &n("zzz.example.com."),
            &[RecordType::NS],
            &key,
            now(),
        );
        let nsecs: Vec<_> = delegation
            .iter()
            .filter_map(|record| nsec_of(record).map(|data| (record, data)))
            .collect();
        assert_eq!(
            nsec_proof(
                &nsecs,
                &n("www.child.example.com."),
                RecordType::A,
                ResponseCode::NXDomain,
                &zone
            ),
            Err(DnssecError::DenialOfExistence)
        );

        let dname = nsec(
            &n("alias.example.com."),
            &n("zzz.example.com."),
            &[RecordType::DNAME],
            &key,
            now(),
        );
        let nsecs: Vec<_> = dname
            .iter()
            .filter_map(|record| nsec_of(record).map(|data| (record, data)))
            .collect();
        assert_eq!(
            nsec_proof(
                &nsecs,
                &n("www.alias.example.com."),
                RecordType::A,
                ResponseCode::NXDomain,
                &zone
            ),
            Err(DnssecError::DenialOfExistence)
        );
    }

    #[test]
    fn nsec3_proof_rejects_delegation_closest_enclosers_and_dname_covers() {
        let key = TestKey::new("example.com.", 257);
        let zone = n("example.com.");

        let closest = n("child.example.com.");
        let closest_hash =
            dns_dnssec::nsec3_hash(&closest, 0, &[], MAX_NSEC3_ITERATIONS).expect("NSEC3 hash");
        let records = nsec3(Nsec3Spec {
            zone: &zone,
            owner_hash: &closest_hash,
            next_hash: &[0xff; 20],
            types: &[RecordType::NS],
            opt_out: false,
            iterations: 0,
            salt: &[],
            signer: &key,
            now: now(),
        });
        let nsec3s: Vec<_> = records
            .iter()
            .filter_map(|record| nsec3_of(record).map(|data| (record, data)))
            .collect();
        assert_eq!(
            nsec3_proof(
                &nsec3s,
                &n("www.child.example.com."),
                RecordType::A,
                ResponseCode::NXDomain,
                MAX_NSEC3_ITERATIONS
            ),
            Err(DnssecError::DenialOfExistence)
        );

        let apex_hash =
            dns_dnssec::nsec3_hash(&zone, 0, &[], MAX_NSEC3_ITERATIONS).expect("NSEC3 hash");
        let mut records = nsec3(Nsec3Spec {
            zone: &zone,
            owner_hash: &apex_hash,
            next_hash: &[0xff; 20],
            types: &[RecordType::NS, RecordType::SOA],
            opt_out: false,
            iterations: 0,
            salt: &[],
            signer: &key,
            now: now(),
        });
        records.extend(nsec3(Nsec3Spec {
            zone: &zone,
            owner_hash: &[0; 20],
            next_hash: &[0xff; 20],
            types: &[RecordType::DNAME],
            opt_out: false,
            iterations: 0,
            salt: &[],
            signer: &key,
            now: now(),
        }));
        let nsec3s: Vec<_> = records
            .iter()
            .filter_map(|record| nsec3_of(record).map(|data| (record, data)))
            .collect();
        assert_eq!(
            nsec3_proof(
                &nsec3s,
                &n("www.example.com."),
                RecordType::A,
                ResponseCode::NXDomain,
                MAX_NSEC3_ITERATIONS
            ),
            Err(DnssecError::DenialOfExistence)
        );
    }

    #[tokio::test]
    async fn validate_negative_checks_domain_bailiwick_and_denial_proofs() {
        let zone = n("example.com.");
        let qname = n("www.example.com.");
        let key = TestKey::new("example.com.", 257);
        let timestamp = now();
        let anchor = TrustAnchor::from_keys(zone.clone(), vec![key.record.clone()]);
        let dnskey = signed(vec![key.record.clone()], &key, timestamp);

        let mut valid = with_query(
            response_message(ResponseCode::NoError),
            &qname,
            RecordType::AAAA,
        );
        valid.authorities = nsec(
            &qname,
            &n("zzz.example.com."),
            &[RecordType::A],
            &key,
            timestamp,
        );
        let resolver = TestConfig::default()
            .with_anchor(anchor.clone())
            .with_response(&zone, RecordType::DNSKEY, dnskey.clone())
            .resolver();
        let security = resolver
            .validate_negative(&valid, RecordType::AAAA, context(&HashSet::new()))
            .await;
        assert_eq!(security, Security::Secure);

        let resolver = TestConfig {
            domain_insecure: vec![qname.clone()],
            ..TestConfig::default()
        }
        .resolver();
        let security = resolver
            .validate_negative(&valid, RecordType::AAAA, context(&HashSet::new()))
            .await;
        assert_eq!(security, Security::Insecure);

        let resolver = TestConfig::default().resolver();
        let security = resolver
            .validate_negative(
                &response_message(ResponseCode::NXDomain),
                RecordType::A,
                context(&HashSet::new()),
            )
            .await;
        assert_eq!(security, Security::Insecure);

        let mut foreign = with_query(
            response_message(ResponseCode::NXDomain),
            &n("www.other.net."),
            RecordType::A,
        );
        foreign.authorities = nsec(
            &zone,
            &n("zzz.example.com."),
            &[RecordType::A],
            &key,
            timestamp,
        );
        let resolver = TestConfig::default()
            .with_anchor(anchor.clone())
            .with_response(&zone, RecordType::DNSKEY, dnskey.clone())
            .resolver();
        let security = resolver
            .validate_negative(&foreign, RecordType::A, context(&HashSet::new()))
            .await;
        assert_eq!(security, Security::Insecure);

        let mut bogus = with_query(
            response_message(ResponseCode::NXDomain),
            &qname,
            RecordType::A,
        );
        bogus.authorities = nsec(
            &n("a.example.com."),
            &n("z.example.com."),
            &[RecordType::A],
            &key,
            timestamp,
        );
        let resolver = TestConfig::default()
            .with_anchor(anchor)
            .with_response(&zone, RecordType::DNSKEY, dnskey)
            .resolver();
        let security = resolver
            .validate_negative(&bogus, RecordType::A, context(&HashSet::new()))
            .await;
        assert_eq!(security, Security::Bogus(BogusReason::DenialOfExistence));
    }

    #[tokio::test]
    async fn validate_message_dispatches_errors_denials_and_answers() {
        let zone = n("example.com.");
        let qname = n("www.example.com.");
        let key = TestKey::new("example.com.", 257);
        let timestamp = now();
        let anchor = TrustAnchor::from_keys(zone.clone(), vec![key.record.clone()]);
        let dnskey = signed(vec![key.record.clone()], &key, timestamp);
        let origins = HashMap::new();

        let resolver = TestConfig::default().resolver();
        let security = resolver
            .validate_message(
                &response_message(ResponseCode::ServFail),
                RecordType::A,
                &origins,
                &context(&HashSet::new()),
            )
            .await;
        assert_eq!(security, Security::Insecure);

        let mut denial = with_query(
            response_message(ResponseCode::NXDomain),
            &qname,
            RecordType::A,
        );
        denial.authorities = nsec(
            &zone,
            &n("z.example.com."),
            &[RecordType::NS],
            &key,
            timestamp,
        );
        denial.authorities.push(soa(&zone));
        let resolver = TestConfig::default()
            .with_anchor(anchor.clone())
            .with_response(&zone, RecordType::DNSKEY, dnskey.clone())
            .resolver();
        let security = resolver
            .validate_message(&denial, RecordType::A, &origins, &context(&HashSet::new()))
            .await;
        assert_eq!(security, Security::Secure);

        let mut chained = with_query(
            response_message(ResponseCode::NXDomain),
            &qname,
            RecordType::A,
        );
        chained.answers.push(Record::from_rdata(
            qname.clone(),
            300,
            RData::CNAME(CNAME(n("target.example.com."))),
        ));
        chained.authorities.push(soa(&zone));
        let excluded = TestConfig {
            domain_insecure: vec![qname.clone(), n("target.example.com.")],
            ..TestConfig::default()
        };
        let security = excluded
            .resolver()
            .validate_message(&chained, RecordType::A, &origins, &context(&HashSet::new()))
            .await;
        assert_eq!(security, Security::Insecure);

        let rrset = vec![Record::from_rdata(
            qname.clone(),
            300,
            RData::A(Ipv4Addr::LOCALHOST.into()),
        )];
        let mut answer = response_message(ResponseCode::NoError);
        answer.answers = rrset.clone();
        answer.answers.push(key.sign(&rrset, timestamp));
        let origins = HashMap::from([(qname, zone.clone())]);
        let resolver = TestConfig::default()
            .with_anchor(anchor)
            .with_response(&zone, RecordType::DNSKEY, dnskey)
            .resolver();
        let security = resolver
            .validate_message(&answer, RecordType::A, &origins, &context(&HashSet::new()))
            .await;
        assert_eq!(security, Security::Secure);
    }

    #[test]
    fn zone_cache_expires_entries_and_sweeps_old_entries() {
        use super::{CachedZone, ZONE_CACHE_SWEEP_INTERVAL, ZONE_STATUS_CACHE_ENTRIES};

        let mut cache = ZoneCache::default();
        let zone = n("example.com.");
        cache.entries.insert(
            zone.clone(),
            CachedZone {
                value: ZoneStatus::insecure(),
                expires: Instant::now() - Duration::from_secs(1),
            },
        );
        assert!(cache.get(&zone).is_none());
        assert!(cache.entries.is_empty());

        let signed = n("www.example.com.");
        cache.signed.insert(
            signed.clone(),
            CachedZone {
                value: Security::Secure,
                expires: Instant::now() - Duration::from_secs(1),
            },
        );
        assert_eq!(cache.get_signed(&signed), None);
        assert!(cache.signed.is_empty());

        let mut cache = ZoneCache::default();
        for index in 0..ZONE_STATUS_CACHE_ENTRIES {
            let expires = if index % 2 == 0 {
                Instant::now() - Duration::from_secs(1)
            } else {
                Instant::now() + Duration::from_secs(3600)
            };
            cache.entries.insert(
                n(&format!("zone{index}.example.com.")),
                CachedZone {
                    value: ZoneStatus::insecure(),
                    expires,
                },
            );
        }
        cache.last_sweep = Instant::now() - ZONE_CACHE_SWEEP_INTERVAL - Duration::from_secs(1);
        cache.insert(
            &n("new.example.com."),
            ZoneStatus::insecure(),
            ZONE_STATUS_TTL,
        );
        assert!(cache.entries.contains_key(&n("new.example.com.")));
        assert!(cache.entries.len() < ZONE_STATUS_CACHE_ENTRIES);
    }

    #[tokio::test]
    async fn zone_is_signed_rejects_a_ds_rrset_signed_by_its_child() {
        let child = n("child.example.com.");
        let key = TestKey::new("child.example.com.", 257);
        let ds = key.ds(&child);
        let mut response = response_message(ResponseCode::NoError);
        response.answers.push(ds.clone());
        response
            .answers
            .push(key.sign(std::slice::from_ref(&ds), now()));
        let resolver = TestConfig::default()
            .with_response(&child, RecordType::DS, response)
            .resolver();
        let ancestors = HashSet::new();

        assert_eq!(
            resolver.zone_is_signed(&child, context(&ancestors)).await,
            Security::Bogus(BogusReason::Malformed)
        );
    }

    #[test]
    fn denial_signature_verification_skips_duplicate_proof_rrsets() {
        let key = TestKey::new("example.com.", 257);
        let owner = n("example.com.");
        let nsec_records = nsec(&owner, &n("z.example.com."), &[RecordType::A], &key, now());
        let nsecs: Vec<_> = nsec_records
            .iter()
            .filter_map(|record| nsec_of(record).map(|data| (record, data)))
            .collect();
        let duplicates = vec![nsecs[0], nsecs[0]];
        let duplicate_rrset = vec![nsecs[0].0.clone(), nsecs[0].0.clone()];
        let duplicate_signature = key.sign(&duplicate_rrset, now());
        assert_eq!(
            verify_denial_signatures(
                std::slice::from_ref(&duplicate_signature),
                &duplicates,
                &[],
                std::slice::from_ref(&key.record),
                u64::from(now()),
                &CryptoBudget::unlimited(),
            ),
            Ok(())
        );

        let nsec3_records = nsec3(Nsec3Spec {
            zone: &owner,
            owner_hash: &[1; 20],
            next_hash: &[2; 20],
            types: &[RecordType::A],
            opt_out: false,
            iterations: 0,
            salt: &[],
            signer: &key,
            now: now(),
        });
        let nsec3s: Vec<_> = nsec3_records
            .iter()
            .filter_map(|record| nsec3_of(record).map(|data| (record, data)))
            .collect();
        let nsec3_duplicates = vec![nsec3s[0], nsec3s[0]];
        let duplicate_nsec3_rrset = vec![nsec3s[0].0.clone(), nsec3s[0].0.clone()];
        let duplicate_nsec3_signature = key.sign(&duplicate_nsec3_rrset, now());
        assert_eq!(
            verify_denial_signatures(
                &[],
                &[],
                &nsec3_duplicates,
                std::slice::from_ref(&key.record),
                u64::from(now()),
                &CryptoBudget::unlimited(),
            ),
            Err(DnssecError::MissingSignature)
        );
        assert_eq!(
            verify_denial_signatures(
                std::slice::from_ref(&duplicate_nsec3_signature),
                &[],
                &nsec3_duplicates,
                std::slice::from_ref(&key.record),
                u64::from(now()),
                &CryptoBudget::unlimited(),
            ),
            Ok(())
        );

        let unsigned = nsec3_records[0].clone();
        let unsigned_nsec3s: Vec<_> = std::slice::from_ref(&unsigned)
            .iter()
            .filter_map(|record| nsec3_of(record).map(|data| (record, data)))
            .collect();
        assert_eq!(
            verify_denial_signatures(
                std::slice::from_ref(&unsigned),
                &[],
                &unsigned_nsec3s,
                std::slice::from_ref(&key.record),
                u64::from(now()),
                &CryptoBudget::unlimited(),
            ),
            Err(DnssecError::MissingSignature)
        );
    }

    #[test]
    fn nsec3_proof_rejects_nodata_mismatches_and_wildcard_gaps() {
        let key = TestKey::new("example.com.", 257);
        let zone = n("example.com.");
        let qname = n("www.example.com.");
        let timestamp = now();
        let hash = |name: &Name| {
            dns_dnssec::nsec3_hash(name, 0, &[], MAX_NSEC3_ITERATIONS).expect("NSEC3 hash")
        };

        let exact = nsec3(Nsec3Spec {
            zone: &zone,
            owner_hash: &hash(&qname),
            next_hash: &hash(&qname),
            types: &[RecordType::A, RecordType::RRSIG, RecordType::NSEC3],
            opt_out: false,
            iterations: 0,
            salt: &[],
            signer: &key,
            now: timestamp,
        });
        let exact_records: Vec<_> = exact
            .iter()
            .filter_map(|record| nsec3_of(record).map(|data| (record, data)))
            .collect();
        assert_eq!(
            nsec3_proof(
                &exact_records,
                &qname,
                RecordType::A,
                ResponseCode::NoError,
                MAX_NSEC3_ITERATIONS,
            ),
            Err(DnssecError::DenialOfExistence)
        );

        let unsigned_delegation = nsec3(Nsec3Spec {
            zone: &zone,
            owner_hash: &hash(&qname),
            next_hash: &hash(&qname),
            types: &[RecordType::NS, RecordType::RRSIG, RecordType::NSEC3],
            opt_out: false,
            iterations: 0,
            salt: &[],
            signer: &key,
            now: timestamp,
        });
        let delegation_records: Vec<_> = unsigned_delegation
            .iter()
            .filter_map(|record| nsec3_of(record).map(|data| (record, data)))
            .collect();
        assert_eq!(
            nsec3_proof(
                &delegation_records,
                &qname,
                RecordType::DS,
                ResponseCode::NoError,
                MAX_NSEC3_ITERATIONS,
            ),
            Ok(Proof::Insecure)
        );

        let unrelated = nsec3(Nsec3Spec {
            zone: &zone,
            owner_hash: &[0x10; 20],
            next_hash: &[0x20; 20],
            types: &[RecordType::A],
            opt_out: false,
            iterations: 0,
            salt: &[],
            signer: &key,
            now: timestamp,
        });
        let unrelated_records: Vec<_> = unrelated
            .iter()
            .filter_map(|record| nsec3_of(record).map(|data| (record, data)))
            .collect();
        assert_eq!(
            nsec3_proof(
                &unrelated_records,
                &qname,
                RecordType::A,
                ResponseCode::NXDomain,
                MAX_NSEC3_ITERATIONS,
            ),
            Err(DnssecError::DenialOfExistence)
        );

        let closest_hash = hash(&zone);
        let mut narrow = closest_hash.clone();
        let last = narrow.last_mut().expect("non-empty NSEC3 hash");
        *last = last.wrapping_add(1);
        let mut spanning = nsec3(Nsec3Spec {
            zone: &zone,
            owner_hash: &closest_hash,
            next_hash: &narrow,
            types: &[RecordType::A],
            opt_out: false,
            iterations: 0,
            salt: &[],
            signer: &key,
            now: timestamp,
        });
        spanning.extend(nsec3(Nsec3Spec {
            zone: &zone,
            owner_hash: &[0xa0; 20],
            next_hash: &[0xd0; 20],
            types: &[RecordType::NS],
            opt_out: false,
            iterations: 0,
            salt: &[],
            signer: &key,
            now: timestamp,
        }));
        let spanning_records: Vec<_> = spanning
            .iter()
            .filter_map(|record| nsec3_of(record).map(|data| (record, data)))
            .collect();
        assert_eq!(
            nsec3_proof(
                &spanning_records,
                &qname,
                RecordType::A,
                ResponseCode::NXDomain,
                MAX_NSEC3_ITERATIONS,
            ),
            Err(DnssecError::DenialOfExistence)
        );
    }

    #[test]
    fn wildcard_proof_rejects_missing_and_partial_denials() {
        let key = TestKey::new("example.com.", 257);
        let qname = n("www.example.com.");
        let rrset = vec![Record::from_rdata(
            qname.clone(),
            300,
            RData::A(Ipv4Addr::LOCALHOST.into()),
        )];
        let signature = key.sign_with(&rrset, now(), Some(1), None);
        let signatures = std::slice::from_ref(&signature);
        let keys = std::slice::from_ref(&key.record);

        assert_eq!(
            wildcard_proof(
                &qname,
                signatures,
                &[],
                keys,
                u64::from(now()),
                MAX_NSEC3_ITERATIONS,
                &CryptoBudget::unlimited()
            ),
            Err(DnssecError::DenialOfExistence)
        );

        let unrelated_nsec = nsec(
            &n("zzz.example.com."),
            &n("zzzz.example.com."),
            &[RecordType::A],
            &key,
            now(),
        );
        assert_eq!(
            wildcard_proof(
                &qname,
                signatures,
                &unrelated_nsec,
                keys,
                u64::from(now()),
                MAX_NSEC3_ITERATIONS,
                &CryptoBudget::unlimited()
            ),
            Err(DnssecError::DenialOfExistence)
        );

        let zone = n("example.com.");
        let zone_hash =
            dns_dnssec::nsec3_hash(&zone, 0, &[], MAX_NSEC3_ITERATIONS).expect("NSEC3 hash");
        let mut narrow = zone_hash.clone();
        let last = narrow.last_mut().expect("non-empty NSEC3 hash");
        *last = last.wrapping_add(1);
        let unrelated_nsec3 = nsec3(Nsec3Spec {
            zone: &zone,
            owner_hash: &[0; 20],
            next_hash: &[0xff; 20],
            types: &[RecordType::NS],
            opt_out: false,
            iterations: 0,
            salt: &[],
            signer: &key,
            now: now(),
        });
        assert_eq!(
            wildcard_proof(
                &qname,
                signatures,
                &unrelated_nsec3,
                keys,
                u64::from(now()),
                MAX_NSEC3_ITERATIONS,
                &CryptoBudget::unlimited()
            ),
            Err(DnssecError::DenialOfExistence)
        );

        let narrow_nsec3 = nsec3(Nsec3Spec {
            zone: &zone,
            owner_hash: &zone_hash,
            next_hash: &narrow,
            types: &[RecordType::A],
            opt_out: false,
            iterations: 0,
            salt: &[],
            signer: &key,
            now: now(),
        });
        assert_eq!(
            wildcard_proof(
                &qname,
                signatures,
                &narrow_nsec3,
                keys,
                u64::from(now()),
                MAX_NSEC3_ITERATIONS,
                &CryptoBudget::unlimited()
            ),
            Err(DnssecError::DenialOfExistence)
        );

        let normal = key.sign(&rrset, now());
        assert_eq!(
            wildcard_proof(
                &qname,
                std::slice::from_ref(&normal),
                &[],
                keys,
                u64::from(now()),
                MAX_NSEC3_ITERATIONS,
                &CryptoBudget::unlimited()
            ),
            Ok(())
        );
    }

    #[test]
    fn cache_insert_replaces_existing_entry_at_capacity() {
        use super::{SIGNED_STATUS_CACHE_ENTRIES, ZONE_STATUS_CACHE_ENTRIES};

        let mut cache = ZoneCache::default();
        for index in 0..ZONE_STATUS_CACHE_ENTRIES {
            cache.insert(
                &n(&format!("zone{index}.example.com.")),
                ZoneStatus::insecure(),
                ZONE_STATUS_TTL,
            );
        }
        let duplicate = n("zone0.example.com.");
        cache.insert(
            &duplicate,
            ZoneStatus::bogus(BogusReason::Signature),
            ZONE_STATUS_TTL,
        );
        assert_eq!(cache.entries.len(), ZONE_STATUS_CACHE_ENTRIES);
        assert_eq!(
            cache
                .get(&duplicate)
                .map(|status| status.security)
                .expect("replaced status"),
            Security::Bogus(BogusReason::Signature)
        );

        for index in 0..SIGNED_STATUS_CACHE_ENTRIES {
            cache.insert_signed(
                &n(&format!("host{index}.example.com.")),
                Security::Secure,
                ZONE_STATUS_TTL,
            );
        }
        let duplicate = n("host0.example.com.");
        cache.insert_signed(&duplicate, Security::Insecure, ZONE_STATUS_TTL);
        assert_eq!(cache.signed.len(), SIGNED_STATUS_CACHE_ENTRIES);
        assert_eq!(cache.get_signed(&duplicate), Some(Security::Insecure));
    }

    #[tokio::test]
    async fn validate_positive_returns_insecure_without_an_answer_rrset() {
        let resolver = TestConfig::default().resolver();
        let answer = response_message(ResponseCode::NoError);
        let security = resolver
            .validate_positive(&answer, &HashMap::new(), context(&HashSet::new()))
            .await;
        assert_eq!(security, Security::Insecure);
    }

    #[tokio::test]
    async fn validate_negative_early_exits_for_exclusions_and_missing_denials() {
        let qname = n("www.example.com.");
        let ancestors = HashSet::new();

        let excluded = TestConfig {
            domain_insecure: vec![n("example.com.")],
            ..TestConfig::default()
        }
        .resolver();
        let mut denied = with_query(
            response_message(ResponseCode::NXDomain),
            &qname,
            RecordType::A,
        );
        denied.add_authority(soa(&n("example.com.")));
        assert_eq!(
            excluded
                .validate_negative(&denied, RecordType::A, context(&ancestors))
                .await,
            Security::Insecure
        );

        let responder = TestConfig::default().resolver();
        cache_status(&responder, "example.com.", ZoneStatus::insecure());
        let message = with_query(
            response_message(ResponseCode::NoError),
            &qname,
            RecordType::A,
        );
        assert_eq!(
            responder
                .validate_negative(&message, RecordType::A, context(&ancestors))
                .await,
            Security::Insecure
        );
    }

    #[tokio::test]
    async fn validate_negative_fails_closed_when_a_signed_answer_is_stripped() {
        let zone = n("example.com.");
        let qname = n("www.example.com.");
        let ancestors = HashSet::new();
        let key = TestKey::new("example.com.", 257);
        let dnskey = signed(vec![key.record.clone()], &key, now());
        // The DS probe for the plain host is a signed NODATA from the zone,
        // which proves the name lives in a signed zone.
        let mut ds = with_query(
            response_message(ResponseCode::NoError),
            &qname,
            RecordType::DS,
        );
        ds.authorities = nsec(
            &qname,
            &n("z.example.com."),
            &[RecordType::A, RecordType::RRSIG, RecordType::NSEC],
            &key,
            now(),
        );
        let resolver = TestConfig::default()
            .with_anchor(TrustAnchor::from_keys(
                zone.clone(),
                vec![key.record.clone()],
            ))
            .with_response(&zone, RecordType::DNSKEY, dnskey)
            .with_response(&qname, RecordType::DS, ds)
            .resolver();
        let stripped = with_query(
            response_message(ResponseCode::NXDomain),
            &qname,
            RecordType::A,
        );
        assert_eq!(
            resolver
                .validate_negative(&stripped, RecordType::A, context(&ancestors))
                .await,
            Security::Bogus(BogusReason::MissingSignature)
        );
    }

    #[tokio::test]
    async fn validate_negative_returns_an_insecure_zone_status() {
        let resolver = TestConfig::default().resolver();
        cache_status(&resolver, "example.com.", ZoneStatus::insecure());
        let qname = n("www.example.com.");
        let mut message = with_query(
            response_message(ResponseCode::NXDomain),
            &qname,
            RecordType::A,
        );
        message.add_authority(soa(&n("example.com.")));

        assert_eq!(
            resolver
                .validate_negative(&message, RecordType::A, context(&HashSet::new()))
                .await,
            Security::Insecure
        );
    }

    #[tokio::test]
    async fn zone_is_signed_uses_a_cached_insecure_cover_and_missing_denials() {
        let ancestors = HashSet::new();

        let cached = TestConfig::default().resolver();
        cache_status(&cached, "example.com.", ZoneStatus::insecure());
        assert_eq!(
            cached
                .zone_is_signed(&n("www.example.com."), context(&ancestors))
                .await,
            Security::Insecure
        );

        let child = n("child.example.com.");
        let responder = TestConfig::default()
            .with_response(
                &child,
                RecordType::DS,
                response_message(ResponseCode::NoError),
            )
            .resolver();
        assert_eq!(
            responder.zone_is_signed(&child, context(&ancestors)).await,
            Security::Insecure
        );
    }

    #[tokio::test]
    async fn ds_probes_reject_signers_outside_the_probed_zone() {
        let child = n("child.example.com.");
        let key = TestKey::new("unrelated.example.", 257);
        let ds = key.ds(&child);
        let mut response = response_message(ResponseCode::NoError);
        response.answers.push(ds.clone());
        response
            .answers
            .push(key.sign(std::slice::from_ref(&ds), now()));
        let resolver = TestConfig::default()
            .with_response(&child, RecordType::DS, response)
            .resolver();
        let ancestors = HashSet::new();

        assert_eq!(
            resolver.zone_is_signed(&child, context(&ancestors)).await,
            Security::Bogus(BogusReason::Malformed)
        );
        assert_eq!(
            resolver
                .zone_status(child, context(&ancestors), 0)
                .await
                .security,
            Security::Bogus(BogusReason::Malformed)
        );
    }

    #[tokio::test]
    async fn zone_status_handles_domain_exclusions_and_empty_ds_denials() {
        let ancestors = HashSet::new();
        let excluded = TestConfig {
            domain_insecure: vec![n("example.com.")],
            ..TestConfig::default()
        }
        .resolver();
        assert_eq!(
            excluded
                .zone_status(n("www.example.com."), context(&ancestors), 0)
                .await
                .security,
            Security::Insecure
        );

        let child = n("child.example.com.");
        let responder = TestConfig::default()
            .with_response(
                &child,
                RecordType::DS,
                response_message(ResponseCode::NoError),
            )
            .resolver();
        assert_eq!(
            responder
                .zone_status(child, context(&ancestors), 0)
                .await
                .security,
            Security::Insecure
        );
    }

    #[tokio::test]
    async fn zone_status_covers_parent_failures_and_missing_child_keys() {
        let child = n("child.example.com.");
        let parent = n("example.com.");
        let ancestors = HashSet::new();
        let key = TestKey::new("example.com.", 257);
        let ds = key.ds(&child);
        let ds_rrset = vec![ds.clone()];
        let mut signed_ds = response_message(ResponseCode::NoError);
        signed_ds.answers.push(ds);
        signed_ds.answers.push(key.sign(&ds_rrset, now()));

        let failed_parent = TestConfig::default()
            .with_response(&child, RecordType::DS, signed_ds.clone())
            .with_error(&parent, RecordType::DS)
            .resolver();
        assert_eq!(
            failed_parent
                .zone_status(child.clone(), context(&ancestors), 0)
                .await
                .security,
            Security::Bogus(BogusReason::MissingKey)
        );

        let other = TestKey::new("example.com.", 257);
        let mut bad_signature = signed_ds.clone();
        bad_signature.answers.pop();
        bad_signature.answers.push(other.sign(&ds_rrset, now()));
        let bad_parent = TestConfig::default()
            .with_anchor(TrustAnchor::from_keys(
                parent.clone(),
                vec![key.record.clone()],
            ))
            .with_response(
                &parent,
                RecordType::DNSKEY,
                signed(vec![key.record.clone()], &key, now()),
            )
            .with_response(&child, RecordType::DS, bad_signature)
            .resolver();
        assert!(matches!(
            bad_parent
                .zone_status(child.clone(), context(&ancestors), 0)
                .await
                .security,
            Security::Bogus(_)
        ));

        let missing_keys = TestConfig::default()
            .with_response(&child, RecordType::DS, signed_ds)
            .with_response(
                &child,
                RecordType::DNSKEY,
                response_message(ResponseCode::NoError),
            )
            .resolver();
        cache_status(
            &missing_keys,
            "example.com.",
            ZoneStatus::secure(vec![key.record.clone()]),
        );
        assert_eq!(
            missing_keys
                .zone_status(child, context(&ancestors), 0)
                .await
                .security,
            Security::Bogus(BogusReason::MissingKey)
        );
    }

    #[tokio::test]
    async fn status_from_anchor_handles_ds_anchors_and_empty_key_rrsets() {
        let zone = n("example.com.");
        let key = TestKey::new("example.com.", 257);
        let dnskey = signed(vec![key.record.clone()], &key, now());
        let ancestors = HashSet::new();

        let empty = TestConfig::default()
            .with_anchor(TrustAnchor::from_keys(
                zone.clone(),
                vec![key.record.clone()],
            ))
            .with_response(
                &zone,
                RecordType::DNSKEY,
                response_message(ResponseCode::NoError),
            )
            .resolver();
        assert_eq!(
            empty
                .zone_status(zone.clone(), context(&ancestors), 0)
                .await
                .security,
            Security::Bogus(BogusReason::MissingKey)
        );

        let trusted = TestConfig::default()
            .with_anchor(TrustAnchor::from_ds(zone.clone(), vec![key.ds(&zone)]))
            .with_response(&zone, RecordType::DNSKEY, dnskey.clone())
            .resolver();
        assert_eq!(
            trusted
                .zone_status(zone.clone(), context(&ancestors), 0)
                .await
                .security,
            Security::Secure
        );

        let other = TestKey::new("example.com.", 257);
        let untrusted = TestConfig::default()
            .with_anchor(TrustAnchor::from_ds(zone.clone(), vec![other.ds(&zone)]))
            .with_response(&zone, RecordType::DNSKEY, dnskey)
            .resolver();
        assert!(matches!(
            untrusted
                .zone_status(zone, context(&ancestors), 0)
                .await
                .security,
            Security::Bogus(_)
        ));
    }

    #[test]
    fn nsec_proof_rejects_unrelated_nodata_owners_and_uncovered_names() {
        let key = TestKey::new("example.com.", 257);
        let unrelated = nsec(
            &n("other.example.com."),
            &n("zzz.example.com."),
            &[RecordType::A],
            &key,
            now(),
        );
        let nsecs: Vec<_> = unrelated
            .iter()
            .filter_map(|record| nsec_of(record).map(|data| (record, data)))
            .collect();
        assert_eq!(
            nsec_proof(
                &nsecs,
                &n("www.example.com."),
                RecordType::AAAA,
                ResponseCode::NoError,
                &n("example.com.")
            ),
            Err(DnssecError::DenialOfExistence)
        );
        assert_eq!(
            nsec_proof(
                &nsecs,
                &n("aaa.example.com."),
                RecordType::A,
                ResponseCode::NXDomain,
                &n("example.com.")
            ),
            Err(DnssecError::DenialOfExistence)
        );
    }

    #[test]
    fn nsec3_proof_rejects_nodata_gaps_without_opt_out() {
        let key = TestKey::new("example.com.", 257);
        let zone = n("example.com.");
        let records = nsec3(Nsec3Spec {
            zone: &zone,
            owner_hash: &[0; 20],
            next_hash: &[0xff; 20],
            types: &[RecordType::NS],
            opt_out: false,
            iterations: 0,
            salt: &[],
            signer: &key,
            now: now(),
        });
        let nsec3s: Vec<_> = records
            .iter()
            .filter_map(|record| nsec3_of(record).map(|data| (record, data)))
            .collect();
        assert_eq!(
            nsec3_proof(
                &nsec3s,
                &n("www.example.com."),
                RecordType::AAAA,
                ResponseCode::NoError,
                MAX_NSEC3_ITERATIONS
            ),
            Err(DnssecError::DenialOfExistence)
        );
        assert_eq!(
            nsec3_proof(
                &nsec3s,
                &n("www.example.com."),
                RecordType::DS,
                ResponseCode::NoError,
                MAX_NSEC3_ITERATIONS
            ),
            Err(DnssecError::DenialOfExistence)
        );
    }

    #[test]
    fn wildcard_proof_accepts_a_matching_nsec3_closest_encloser() {
        let key = TestKey::new("example.com.", 257);
        let owner = n("www.example.com.");
        let rrset = vec![Record::from_rdata(
            owner.clone(),
            300,
            RData::A(Ipv4Addr::LOCALHOST.into()),
        )];
        let signature = key.sign_with(&rrset, now(), Some(2), None);
        let zone = n("example.com.");
        let closest_hash =
            dns_dnssec::nsec3_hash(&zone, 0, &[], MAX_NSEC3_ITERATIONS).expect("NSEC3 hash");
        let mut records = nsec3(Nsec3Spec {
            zone: &zone,
            owner_hash: &closest_hash,
            next_hash: &[0xff; 20],
            types: &[RecordType::A],
            opt_out: false,
            iterations: 0,
            salt: &[],
            signer: &key,
            now: now(),
        });
        records.extend(nsec3(Nsec3Spec {
            zone: &zone,
            owner_hash: &[0; 20],
            next_hash: &[0xff; 20],
            types: &[RecordType::A],
            opt_out: false,
            iterations: 0,
            salt: &[],
            signer: &key,
            now: now(),
        }));

        assert_eq!(
            wildcard_proof(
                &owner,
                std::slice::from_ref(&signature),
                &records,
                std::slice::from_ref(&key.record),
                u64::from(now()),
                MAX_NSEC3_ITERATIONS,
                &CryptoBudget::unlimited()
            ),
            Ok(())
        );
    }
}
