//! DNSSEC cryptographic primitives and RRset verification.
//!
//! Wire parsing and the canonical "to be signed" serialization come from
//! `hickory-proto` through the `dns-proto` facade. Signature and digest
//! verification use `ring` directly so the supported algorithm set and the
//! failure classification stay under our control.

use std::sync::atomic::{AtomicU32, Ordering};

use dns_proto::{
    Algorithm, DNSKEY, DNSSECRData, DS, DigestType, NSEC, NSEC3, Name, PublicKey, RData, RRSIG,
    Record, RecordType, TBS,
};
use ring::signature::{
    self, RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
    RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY, RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
    RsaPublicKeyComponents, UnparsedPublicKey,
};

use crate::DnssecError;

/// Maximum RRSIG records examined for one RRset.
///
/// A zone can publish an arbitrary number of signatures over the same RRset.
/// Only a handful are ever needed; limiting the search keeps a hostile zone
/// from turning one validation into unbounded public-key work.
pub const MAX_SIGNATURES_PER_RRSET: usize = 8;

/// Maximum tag-matching DNSKEYs tried for one RRSIG.
///
/// KeyTrap (CVE-2023-50387) relies on many keys sharing one key tag, so the
/// expensive verification attempts, not just the key set size, must be capped.
pub const MAX_KEYS_PER_SIGNATURE: usize = 4;

/// Maximum DS/DNSKEY pairs examined while authenticating one DNSKEY RRset.
pub const MAX_DS_KEY_PAIRS: usize = 8;

/// Maximum trust-anchor/DNSKEY pairs examined while authenticating one DNSKEY
/// RRset.
pub const MAX_ANCHOR_KEY_PAIRS: usize = 8;

/// Caps the public-key operations performed during one validation pass.
///
/// The per-RRset limits bound a single verification. This budget bounds the
/// whole DS/DNSKEY chain, so an attacker cannot multiply the work across many
/// RRsets inside one resolution. When it is exhausted the data must be
/// treated as bogus rather than returned.
#[derive(Debug)]
pub struct CryptoBudget {
    remaining: AtomicU32,
}

impl CryptoBudget {
    /// Create a budget that allows `limit` signature verifications.
    #[must_use]
    pub fn new(limit: u32) -> Self {
        Self {
            remaining: AtomicU32::new(limit),
        }
    }

    /// A budget large enough to be effectively unlimited.
    #[must_use]
    pub fn unlimited() -> Self {
        Self::new(u32::MAX)
    }

    /// Reserve one signature verification.
    ///
    /// Returns `false` once the budget is exhausted; the caller must stop and
    /// report [`DnssecError::WorkBudget`].
    pub fn spend(&self) -> bool {
        let mut remaining = self.remaining.load(Ordering::Relaxed);
        loop {
            if remaining == 0 {
                return false;
            }
            match self.remaining.compare_exchange_weak(
                remaining,
                remaining - 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => remaining = actual,
            }
        }
    }

    /// Number of verifications still available.
    #[must_use]
    pub fn remaining(&self) -> u32 {
        self.remaining.load(Ordering::Relaxed)
    }
}

/// Extract the DNSKEY rdata from a record.
#[must_use]
pub fn dnskey_of(record: &Record) -> Option<&DNSKEY> {
    match &record.data {
        RData::DNSSEC(DNSSECRData::DNSKEY(key)) => Some(key),
        _ => None,
    }
}

/// Extract the DS rdata from a record.
#[must_use]
pub fn ds_of(record: &Record) -> Option<&DS> {
    match &record.data {
        RData::DNSSEC(DNSSECRData::DS(ds)) => Some(ds),
        _ => None,
    }
}

/// Extract the RRSIG rdata from a record.
#[must_use]
pub fn rrsig_of(record: &Record) -> Option<&RRSIG> {
    match &record.data {
        RData::DNSSEC(DNSSECRData::RRSIG(sig)) => Some(sig),
        _ => None,
    }
}

/// Extract the NSEC rdata from a record.
#[must_use]
pub fn nsec_of(record: &Record) -> Option<&NSEC> {
    match &record.data {
        RData::DNSSEC(DNSSECRData::NSEC(nsec)) => Some(nsec),
        _ => None,
    }
}

/// Extract the NSEC3 rdata from a record.
#[must_use]
pub fn nsec3_of(record: &Record) -> Option<&NSEC3> {
    match &record.data {
        RData::DNSSEC(DNSSECRData::NSEC3(nsec3)) => Some(nsec3),
        _ => None,
    }
}

/// Whether two DNSKEY rdata values are the same key.
#[must_use]
pub fn same_key(left: &DNSKEY, right: &DNSKEY) -> bool {
    left.flags() == right.flags()
        && left.public_key().algorithm() == right.public_key().algorithm()
        && left.public_key().public_bytes() == right.public_key().public_bytes()
}

/// Whether a DS record covers a DNSKEY at `zone`.
#[must_use]
pub fn ds_matches_key(ds: &DS, zone: &Name, key: &DNSKEY) -> bool {
    if !key.zone_key() {
        return false;
    }
    if ds.algorithm() != key.public_key().algorithm() {
        return false;
    }
    if key.calculate_key_tag().ok() != Some(ds.key_tag()) {
        return false;
    }
    let Ok(digest) = key.to_digest(zone, ds.digest_type()) else {
        return false;
    };
    digest.as_ref() == ds.digest()
}

/// Validate the parts of an RRSIG that do not depend on the DNSKEY and build
/// the canonical signed data once.
///
/// The caller can then try one or more keys without rebuilding the signed data
/// for every `(RRSIG, key)` pair, which is the expensive part of KeyTrap.
fn signature_tbs<'a>(
    rrset: &[Record],
    rrsig_record: &'a Record,
    now: u64,
) -> Result<(&'a RRSIG, TBS), DnssecError> {
    let Some(rrsig) = rrsig_of(rrsig_record) else {
        return Err(DnssecError::Malformed);
    };
    let Some(first) = rrset.first() else {
        return Err(DnssecError::Malformed);
    };
    if rrset
        .iter()
        .any(|record| record.name != first.name || record.record_type() != first.record_type())
    {
        return Err(DnssecError::Malformed);
    }

    // The RRSIG owner is the RRset owner.
    if rrsig_record.name != first.name {
        return Err(DnssecError::Malformed);
    }
    if !rrsig.input().signer_name.zone_of(&first.name) {
        return Err(DnssecError::Malformed);
    }
    if rrsig.input().type_covered != first.record_type() {
        return Err(DnssecError::Malformed);
    }

    check_validity(
        rrsig.input().sig_inception.get(),
        rrsig.input().sig_expiration.get(),
        now,
    )?;

    let tbs = TBS::from_input(&first.name, first.dns_class, rrsig.input(), rrset.iter())
        .map_err(|_| DnssecError::Malformed)?;
    Ok((rrsig, tbs))
}

/// Whether the cheap DNSKEY metadata matches an RRSIG.
fn key_matches_signature(key_record: &Record, key: &DNSKEY, signature: &RRSIG) -> bool {
    key_record.name == signature.input().signer_name
        && key.public_key().algorithm() == signature.input().algorithm
        && key.calculate_key_tag().ok() == Some(signature.input().key_tag)
}

/// Whether a key may verify an RRset of `rrset_type` under RFC 5011 section 2.1.
///
/// A key with the REVOKE bit set may only validate the DNSKEY RRset that
/// carries its own revocation, never ordinary data such as an A or DS RRset.
fn key_may_verify(key: &DNSKEY, rrset_type: RecordType) -> bool {
    !key.revoke() || rrset_type == RecordType::DNSKEY
}

/// Verify one RRSIG over an RRset using a DNSKEY record.
///
/// `rrset` must contain only records with the same owner name, type and class.
/// `now` is Unix time in seconds.
pub fn verify_rrsig(
    rrset: &[Record],
    rrsig_record: &Record,
    dnskey_record: &Record,
    now: u64,
) -> Result<(), DnssecError> {
    let Some(key) = dnskey_of(dnskey_record) else {
        return Err(DnssecError::Malformed);
    };
    let (rrsig, tbs) = signature_tbs(rrset, rrsig_record, now)?;

    // The signer name is the zone apex and must also be the DNSKEY owner.
    if dnskey_record.name != rrsig.input().signer_name {
        return Err(DnssecError::Malformed);
    }
    if !key.zone_key() {
        return Err(DnssecError::InvalidKey);
    }
    if !key_may_verify(key, rrsig.input().type_covered) {
        return Err(DnssecError::InvalidKey);
    }
    if !key_matches_signature(dnskey_record, key, rrsig) {
        return Err(DnssecError::KeyTagMismatch);
    }

    verify_signature(
        key.public_key().algorithm(),
        key.public_key().public_bytes(),
        tbs.as_ref(),
        rrsig.sig(),
    )
}

/// Verify that at least one RRSIG over `rrset` validates with one of `keys`.
///
/// Work is bounded by [`MAX_SIGNATURES_PER_RRSET`] and
/// [`MAX_KEYS_PER_SIGNATURE`], and every signature verification must reserve
/// one unit from `budget`.
pub fn verify_rrset_with_budget(
    rrset: &[Record],
    rrsigs: &[Record],
    keys: &[Record],
    now: u64,
    budget: &CryptoBudget,
) -> Result<(), DnssecError> {
    let Some(first) = rrset.first() else {
        return Err(DnssecError::Malformed);
    };
    let qtype = first.record_type();
    let mut saw_signature = false;
    let mut last_error = DnssecError::MissingKey;
    let mut signatures_examined = 0usize;

    for signature_record in rrsigs {
        if signatures_examined >= MAX_SIGNATURES_PER_RRSET {
            break;
        }
        let Some(signature) = rrsig_of(signature_record) else {
            continue;
        };
        if signature.input().type_covered != qtype {
            continue;
        }
        saw_signature = true;
        signatures_examined += 1;

        // Gather the tag-matching keys once. The same list is reused after the
        // signed data is built, and this also preserves the MissingKey result
        // when no DNSKEY matches the signature.
        let mut candidates: [Option<&DNSKEY>; MAX_KEYS_PER_SIGNATURE] =
            [None; MAX_KEYS_PER_SIGNATURE];
        let mut candidate_count = 0usize;
        for key_record in keys {
            if candidate_count == MAX_KEYS_PER_SIGNATURE {
                break;
            }
            let Some(key) = dnskey_of(key_record) else {
                continue;
            };
            if !key_may_verify(key, qtype) || !key_matches_signature(key_record, key, signature) {
                continue;
            }
            candidates[candidate_count] = Some(key);
            candidate_count += 1;
        }
        if candidate_count == 0 {
            continue;
        }

        // Build the signed data once for this signature and reuse it for every
        // candidate key.
        let tbs = match signature_tbs(rrset, signature_record, now) {
            Ok((_, tbs)) => tbs,
            Err(error) => {
                last_error = error;
                continue;
            }
        };

        for key in candidates[..candidate_count].iter().flatten() {
            if !key.zone_key() {
                last_error = DnssecError::InvalidKey;
                continue;
            }
            if !budget.spend() {
                return Err(DnssecError::WorkBudget);
            }
            match verify_signature(
                key.public_key().algorithm(),
                key.public_key().public_bytes(),
                tbs.as_ref(),
                signature.sig(),
            ) {
                Ok(()) => return Ok(()),
                Err(error) => last_error = error,
            }
        }
    }

    if saw_signature {
        Err(last_error)
    } else {
        Err(DnssecError::MissingSignature)
    }
}

/// Verify that at least one RRSIG over `rrset` validates with one of `keys`.
///
/// This convenience wrapper uses an unlimited budget. Resolver paths should
/// call [`verify_rrset_with_budget`] so the work is bounded per resolution.
pub fn verify_rrset(
    rrset: &[Record],
    rrsigs: &[Record],
    keys: &[Record],
    now: u64,
) -> Result<(), DnssecError> {
    verify_rrset_with_budget(rrset, rrsigs, keys, now, &CryptoBudget::unlimited())
}

/// Validate a DNSKEY RRset against a DS set from the parent zone.
///
/// A DS must match one of the DNSKEYs, and that key must sign the DNSKEY RRset.
pub fn verify_dnskey_with_ds(
    zone: &Name,
    keys: &[Record],
    rrsigs: &[Record],
    ds_records: &[Record],
    now: u64,
) -> Result<(), DnssecError> {
    verify_dnskey_with_ds_with_budget(
        zone,
        keys,
        rrsigs,
        ds_records,
        now,
        &CryptoBudget::unlimited(),
    )
}

/// Validate a DNSKEY RRset against a DS set from the parent zone, charging
/// signature verifications to `budget`.
///
/// At most [`MAX_DS_KEY_PAIRS`] DS/DNSKEY pairs are examined so a hostile DS
/// set cannot multiply digest work.
pub fn verify_dnskey_with_ds_with_budget(
    zone: &Name,
    keys: &[Record],
    rrsigs: &[Record],
    ds_records: &[Record],
    now: u64,
    budget: &CryptoBudget,
) -> Result<(), DnssecError> {
    // RFC 4509 section 3: when a SHA-256 DS exists for a key, SHA-1 DS
    // records for the same key must be ignored (SHA-1 collision attacks on
    // the weaker digest must not bypass the stronger one).
    let sha256_keys: Vec<(u16, Algorithm)> = ds_records
        .iter()
        .filter_map(|record| ds_of(record))
        .filter(|ds| ds.digest_type() == DigestType::SHA256)
        .map(|ds| (ds.key_tag(), ds.algorithm()))
        .collect();

    let mut saw_ds = false;
    let mut last_error = DnssecError::MissingKey;
    let mut examined = 0usize;
    for ds_record in ds_records {
        let Some(ds) = ds_of(ds_record) else {
            continue;
        };
        saw_ds = true;
        if ds.digest_type() == DigestType::SHA1
            && sha256_keys.contains(&(ds.key_tag(), ds.algorithm()))
        {
            continue;
        }
        for key_record in keys {
            if examined >= MAX_DS_KEY_PAIRS {
                return Err(DnssecError::WorkBudget);
            }
            examined += 1;
            let Some(key) = dnskey_of(key_record) else {
                continue;
            };
            if key_record.name != *zone || !ds_matches_key(ds, zone, key) {
                continue;
            }
            match verify_rrset_with_budget(
                keys,
                rrsigs,
                std::slice::from_ref(key_record),
                now,
                budget,
            ) {
                Ok(()) => return Ok(()),
                Err(error) => last_error = error,
            }
        }
    }

    if saw_ds {
        Err(last_error)
    } else {
        Err(DnssecError::MissingKey)
    }
}

/// Validate a DNSKEY RRset against configured DNSKEY trust anchors.
pub fn verify_dnskey_with_anchor(
    zone: &Name,
    keys: &[Record],
    rrsigs: &[Record],
    anchors: &[Record],
    now: u64,
) -> Result<(), DnssecError> {
    verify_dnskey_with_anchor_with_budget(
        zone,
        keys,
        rrsigs,
        anchors,
        now,
        &CryptoBudget::unlimited(),
    )
}

/// Validate a DNSKEY RRset against configured trust anchors, charging
/// signature verifications to `budget`.
///
/// At most [`MAX_ANCHOR_KEY_PAIRS`] anchor/DNSKEY pairs are examined.
pub fn verify_dnskey_with_anchor_with_budget(
    zone: &Name,
    keys: &[Record],
    rrsigs: &[Record],
    anchors: &[Record],
    now: u64,
    budget: &CryptoBudget,
) -> Result<(), DnssecError> {
    let mut last_error = DnssecError::MissingKey;
    let mut examined = 0usize;
    for anchor_record in anchors {
        let Some(anchor) = dnskey_of(anchor_record) else {
            continue;
        };
        if anchor_record.name != *zone {
            continue;
        }
        for key_record in keys {
            if examined >= MAX_ANCHOR_KEY_PAIRS {
                return Err(DnssecError::WorkBudget);
            }
            examined += 1;
            let Some(key) = dnskey_of(key_record) else {
                continue;
            };
            if !same_key(anchor, key) {
                continue;
            }
            match verify_rrset_with_budget(
                keys,
                rrsigs,
                std::slice::from_ref(key_record),
                now,
                budget,
            ) {
                Ok(()) => return Ok(()),
                Err(error) => last_error = error,
            }
        }
    }

    Err(last_error)
}

/// Check RRSIG inception/expiration using RFC 1982 serial arithmetic.
pub fn check_validity(inception: u32, expiration: u32, now: u64) -> Result<(), DnssecError> {
    let now = now as u32;
    if !serial_le(inception, now) {
        return Err(DnssecError::NotYetValid);
    }
    if !serial_le(now, expiration) {
        return Err(DnssecError::Expired);
    }
    Ok(())
}

fn serial_le(left: u32, right: u32) -> bool {
    right.wrapping_sub(left) < 0x8000_0000
}

/// Verify a signature with a raw DNSKEY public key.
pub fn verify_signature(
    algorithm: Algorithm,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), DnssecError> {
    match algorithm {
        Algorithm::ED25519 => {
            let key = UnparsedPublicKey::new(&signature::ED25519, public_key);
            key.verify(message, signature)
                .map_err(|_| DnssecError::BadSignature)
        }
        Algorithm::ECDSAP256SHA256 => verify_ecdsa(
            &signature::ECDSA_P256_SHA256_FIXED,
            public_key,
            message,
            signature,
        ),
        Algorithm::ECDSAP384SHA384 => verify_ecdsa(
            &signature::ECDSA_P384_SHA384_FIXED,
            public_key,
            message,
            signature,
        ),
        Algorithm::RSASHA256 => verify_rsa(
            &RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
            public_key,
            message,
            signature,
        ),
        Algorithm::RSASHA512 => verify_rsa(
            &RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
            public_key,
            message,
            signature,
        ),
        // SHA-1 verification is retained for interoperability with legacy
        // signed zones. New deployments should not use these algorithms.
        #[allow(deprecated)]
        Algorithm::RSASHA1 | Algorithm::RSASHA1NSEC3SHA1 => verify_rsa(
            &RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
            public_key,
            message,
            signature,
        ),
        _ => Err(DnssecError::UnsupportedAlgorithm),
    }
}

/// Whether we can verify signatures made with `algorithm`.
#[must_use]
pub fn algorithm_supported(algorithm: Algorithm) -> bool {
    matches!(
        algorithm,
        Algorithm::ED25519
            | Algorithm::ECDSAP256SHA256
            | Algorithm::ECDSAP384SHA384
            | Algorithm::RSASHA256
            | Algorithm::RSASHA512
    ) || {
        #[allow(deprecated)]
        {
            matches!(algorithm, Algorithm::RSASHA1 | Algorithm::RSASHA1NSEC3SHA1)
        }
    }
}

fn verify_ecdsa(
    parameters: &'static signature::EcdsaVerificationAlgorithm,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), DnssecError> {
    // DNSKEY stores the raw X || Y coordinates; ring wants the SEC1
    // uncompressed point prefix.
    let mut encoded = Vec::with_capacity(public_key.len() + 1);
    encoded.push(0x04);
    encoded.extend_from_slice(public_key);
    UnparsedPublicKey::new(parameters, encoded)
        .verify(message, signature)
        .map_err(|_| DnssecError::BadSignature)
}

fn verify_rsa(
    parameters: &'static signature::RsaParameters,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), DnssecError> {
    let (modulus, exponent) = rsa_components(public_key)?;
    let components = RsaPublicKeyComponents {
        n: modulus,
        e: exponent,
    };
    components
        .verify(parameters, message, signature)
        .map_err(|_| DnssecError::BadSignature)
}

/// Split a DNSKEY RSA public key into `(modulus, exponent)` (RFC 3110).
pub fn rsa_components(public_key: &[u8]) -> Result<(&[u8], &[u8]), DnssecError> {
    let Some(&first) = public_key.first() else {
        return Err(DnssecError::InvalidKey);
    };
    let (exponent_len, offset) = if first == 0 {
        if public_key.len() < 3 {
            return Err(DnssecError::InvalidKey);
        }
        let length = usize::from(u16::from_be_bytes([public_key[1], public_key[2]]));
        (length, 3)
    } else {
        (usize::from(first), 1)
    };
    if exponent_len == 0 || public_key.len() <= offset + exponent_len {
        return Err(DnssecError::InvalidKey);
    }
    let exponent = &public_key[offset..offset + exponent_len];
    let modulus = &public_key[offset + exponent_len..];
    if modulus.is_empty() {
        return Err(DnssecError::InvalidKey);
    }
    Ok((modulus, exponent))
}

/// Whether a record type is DNSSEC metadata that should not be cached as data.
#[must_use]
pub fn is_dnssec_type(record_type: RecordType) -> bool {
    record_type.is_dnssec()
}

/// Digest types we can compute.
#[must_use]
pub fn digest_supported(digest: DigestType) -> bool {
    matches!(
        digest,
        DigestType::SHA1 | DigestType::SHA256 | DigestType::SHA384
    )
}

#[cfg(test)]
mod tests {
    use dns_proto::{
        Algorithm, DNSKEY, DNSSECRData, DS, DigestType, NSEC, NSEC3, Name, Nsec3HashAlgorithm,
        PublicKey, PublicKeyBuf, RData, RRSIG, Record, RecordType, SerialNumber, SigInput, TBS,
    };
    use ring::rand::SystemRandom;
    use ring::signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair,
        Ed25519KeyPair, KeyPair,
    };

    use super::{
        CryptoBudget, MAX_DS_KEY_PAIRS, MAX_SIGNATURES_PER_RRSET, algorithm_supported,
        check_validity, digest_supported, dnskey_of, ds_matches_key, ds_of, is_dnssec_type,
        nsec_of, nsec3_of, rrsig_of, rsa_components, same_key, verify_dnskey_with_ds_with_budget,
        verify_rrset, verify_rrset_with_budget, verify_rrsig, verify_signature,
    };
    use crate::DnssecError;
    use crate::test_support::{TestKey, ds_record};

    const NOW: u32 = 1_700_000_000;

    fn name(text: &str) -> Name {
        Name::from_ascii(text).expect("valid name")
    }

    fn dnskey_record(owner: &str, key: &DNSKEY) -> Record {
        Record::from_rdata(
            name(owner),
            3600,
            RData::DNSSEC(DNSSECRData::DNSKEY(key.clone())),
        )
    }

    fn a_record(owner: &str, address: [u8; 4]) -> Record {
        Record::from_rdata(
            name(owner),
            300,
            RData::A(std::net::Ipv4Addr::from(address).into()),
        )
    }

    fn sig_input(
        type_covered: RecordType,
        algorithm: Algorithm,
        key_tag: u16,
        signer: &str,
        now: u32,
    ) -> SigInput {
        SigInput {
            type_covered,
            algorithm,
            num_labels: 3,
            original_ttl: 300,
            sig_expiration: SerialNumber::from(now + 3600),
            sig_inception: SerialNumber::from(now - 60),
            key_tag,
            signer_name: name(signer),
        }
    }

    #[test]
    fn ed25519_rrsig_round_trip() {
        let random = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&random).expect("generate key");
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse key");

        let key = DNSKEY::with_flags(
            257,
            PublicKeyBuf::new(pair.public_key().as_ref().to_vec(), Algorithm::ED25519),
        );
        let key_record = dnskey_record("example.com.", &key);
        let tag = key.calculate_key_tag().expect("key tag");

        let rrset = vec![a_record("www.example.com.", [192, 0, 2, 1])];
        let input = sig_input(
            RecordType::A,
            Algorithm::ED25519,
            tag,
            "example.com.",
            1_700_000_000,
        );
        let tbs = TBS::from_input(
            &name("www.example.com."),
            dns_proto::DNSClass::IN,
            &input,
            rrset.iter(),
        )
        .expect("tbs");
        let signature = pair.sign(tbs.as_ref());
        let rrsig = RRSIG::from_sig(input, signature.as_ref().to_vec());
        let sig_record = Record::from_rdata(
            name("www.example.com."),
            300,
            RData::DNSSEC(DNSSECRData::RRSIG(rrsig)),
        );

        verify_rrsig(&rrset, &sig_record, &key_record, 1_700_000_000).expect("signature verifies");
        verify_rrset(
            &rrset,
            std::slice::from_ref(&sig_record),
            std::slice::from_ref(&key_record),
            1_700_000_000,
        )
        .expect("rrset verifies");

        let mut modified = rrset;
        modified[0] = a_record("www.example.com.", [192, 0, 2, 2]);
        assert!(verify_rrsig(&modified, &sig_record, &key_record, 1_700_000_000).is_err());
    }

    #[test]
    fn ecdsa_p256_rrsig_round_trip() {
        let random = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random)
            .expect("generate key");
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &random)
                .expect("parse key");
        // DNSKEY stores X || Y without the 0x04 SEC1 prefix.
        let public = &pair.public_key().as_ref()[1..];

        let key = DNSKEY::with_flags(
            257,
            PublicKeyBuf::new(public.to_vec(), Algorithm::ECDSAP256SHA256),
        );
        let key_record = dnskey_record("example.com.", &key);
        let tag = key.calculate_key_tag().expect("key tag");

        let rrset = vec![a_record("www.example.com.", [192, 0, 2, 1])];
        let input = sig_input(
            RecordType::A,
            Algorithm::ECDSAP256SHA256,
            tag,
            "example.com.",
            1_700_000_000,
        );
        let tbs = TBS::from_input(
            &name("www.example.com."),
            dns_proto::DNSClass::IN,
            &input,
            rrset.iter(),
        )
        .expect("tbs");
        let signature = pair.sign(&random, tbs.as_ref()).expect("sign");
        let rrsig = RRSIG::from_sig(input, signature.as_ref().to_vec());
        let sig_record = Record::from_rdata(
            name("www.example.com."),
            300,
            RData::DNSSEC(DNSSECRData::RRSIG(rrsig)),
        );

        verify_rrsig(&rrset, &sig_record, &key_record, 1_700_000_000).expect("signature verifies");
    }

    #[test]
    fn rejects_expired_and_future_signatures() {
        assert!(matches!(
            check_validity(100, 200, 250),
            Err(DnssecError::Expired)
        ));
        assert!(matches!(
            check_validity(300, 400, 250),
            Err(DnssecError::NotYetValid)
        ));
        check_validity(100, 200, 150).expect("valid");
    }

    #[test]
    fn serial_arithmetic_wraps() {
        // A signature that expires just after the 32-bit wrap.
        check_validity(u32::MAX - 100, 100, 50).expect("valid across wrap");
        check_validity(u32::MAX - 100, 100, 200).expect_err("expired after wrap");
    }

    #[test]
    fn ds_covers_matching_key() {
        let random = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&random).expect("generate key");
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse key");
        let key = DNSKEY::with_flags(
            257,
            PublicKeyBuf::new(pair.public_key().as_ref().to_vec(), Algorithm::ED25519),
        );
        let zone = name("example.com.");
        let ds = dns_proto::DS::new(
            key.calculate_key_tag().expect("tag"),
            Algorithm::ED25519,
            DigestType::SHA256,
            key.to_digest(&zone, DigestType::SHA256)
                .expect("digest")
                .as_ref()
                .to_vec(),
        );
        assert!(ds_matches_key(&ds, &zone, &key));

        let other = name("other.example.");
        assert!(!ds_matches_key(&ds, &other, &key));

        let bytes = key.public_key().public_bytes().to_vec();
        let non_zone_key = DNSKEY::with_flags(256, PublicKeyBuf::new(bytes, Algorithm::ED25519));
        assert!(!ds_matches_key(&ds, &zone, &non_zone_key));

        let other_algorithm = dns_proto::DS::new(
            ds.key_tag(),
            Algorithm::ECDSAP256SHA256,
            DigestType::SHA256,
            ds.digest().to_vec(),
        );
        assert!(!ds_matches_key(&other_algorithm, &zone, &key));

        let unsupported_digest = dns_proto::DS::new(
            ds.key_tag(),
            Algorithm::ED25519,
            DigestType::from(250),
            vec![0],
        );
        assert!(!ds_matches_key(&unsupported_digest, &zone, &key));
    }

    #[test]
    fn unsupported_algorithms_are_reported() {
        assert!(algorithm_supported(Algorithm::RSASHA256));
        assert!(algorithm_supported(Algorithm::ECDSAP384SHA384));
        assert!(!algorithm_supported(Algorithm::Unknown(253)));
        assert!(matches!(
            verify_signature(Algorithm::Unknown(253), &[], b"", &[]),
            Err(DnssecError::UnsupportedAlgorithm)
        ));
    }

    #[test]
    fn rsa_sha256_signature_verifies() {
        // Deterministic 2048-bit RSA/SHA-256 PKCS#1 v1.5 vector.
        let modulus = data_encoding::HEXLOWER
            .decode(
                b"bca35dd8b81f02ab772dcb86effc8cde8a93ac5fb9625f5576f626dd1491c6658fa932b6a7f599bbc6a1c98ad72c933ff8ead10117ef0ea9f7ce6af1827e0202689efd24e5ceb923b5c3ff3e0d302655d78bbe342697e844353c189df9701988ac8f3d587ca5e201b6b6b9f798cddbdf66ffa6ca079a4433fa815f996eeec82b93055e5d43ab38996e9f405599d1b6f28103d58c8ffc46b8f9ab779db9ccb62648f700ab62ec9e0fcc1a79453d02f665d55c7b0b598c8809250e43d8fd261fe4f6a978f901cf7bfbfe7fb005d930fc2e770776f569b66dcafd679ac4f6257dc88b8f2024e24de8c14bddc73b351a64ee26178a58db2e049ca97289fed0277327",
            )
            .expect("modulus hex");
        let signature = data_encoding::HEXLOWER
            .decode(
                b"6e481c60a65546c64a5d96e0a26d99a313d40ad267de4c84383869a5064dc460cc821d4d188015eed4b8a4e8ae5d4905559bf482fa56d116463e4c96abbd9d5128ddd66c88830a3eab05bc1bd5e629ee9fd11af3874d492795c0acebff1f31a68b8098e5e72e836a093afe04824894efdd6852a11250cf56e85c10cc9c1e951e0d7a4d4a36fe60a1f426b3caa5691a8b4891d55a2875d947c15766ea3fddc28f24ae3e16b1777ef627c7bd3fb95e727e4d0d1854533ed68b1f18de433237a3ec6ce16ed1666db72b88c18aaf40890d42a5824947b735025f77567171552e51b40e93ae40a6996a93256da23e7652885995c0b317feb6273791597eb0ff44b95f",
            )
            .expect("signature hex");

        // RFC 3110 form: one-byte exponent length followed by 65537.
        let mut public_key = vec![3, 1, 0, 1];
        public_key.extend_from_slice(&modulus);

        verify_signature(
            Algorithm::RSASHA256,
            &public_key,
            b"dns-rs rsa test vector",
            &signature,
        )
        .expect("RSA signature verifies");

        assert!(
            verify_signature(
                Algorithm::RSASHA256,
                &public_key,
                b"dns-rs rsa test vectoR",
                &signature,
            )
            .is_err()
        );
    }

    #[test]
    fn rsa_components_parses_both_length_forms() {
        let short = [3u8, 1, 0, 1, 0xaa, 0xbb];
        let (modulus, exponent) = super::rsa_components(&short).expect("short exponent");
        assert_eq!(exponent, &[1, 0, 1]);
        assert_eq!(modulus, &[0xaa, 0xbb]);

        let long = [0u8, 0, 3, 1, 0, 1, 0xcc];
        let (modulus, exponent) = super::rsa_components(&long).expect("long exponent");
        assert_eq!(exponent, &[1, 0, 1]);
        assert_eq!(modulus, &[0xcc]);
    }

    fn signed_rrset() -> (Vec<Record>, TestKey, Record) {
        let key = TestKey::new("example.com.", 257);
        let rrset = vec![a_record("www.example.com.", [192, 0, 2, 1])];
        let signature = key.sign(&rrset, NOW);
        (rrset, key, signature)
    }

    #[test]
    fn revoked_key_only_verifies_a_dnskey_rrset() {
        let key = TestKey::new("example.com.", 257 | 0x0080);
        let now = u64::from(NOW);

        let rrset = vec![a_record("www.example.com.", [192, 0, 2, 1])];
        let signature = key.sign(&rrset, NOW);
        assert_eq!(
            verify_rrsig(&rrset, &signature, &key.record, now),
            Err(DnssecError::InvalidKey)
        );
        assert_eq!(
            verify_rrset(
                &rrset,
                std::slice::from_ref(&signature),
                std::slice::from_ref(&key.record),
                now,
            ),
            Err(DnssecError::MissingKey)
        );

        let dnskey_rrset = vec![key.record.clone()];
        let self_signature = key.sign(&dnskey_rrset, NOW);
        verify_rrsig(&dnskey_rrset, &self_signature, &key.record, now)
            .expect("a revoked key may sign its own DNSKEY RRset");
    }

    #[test]
    fn record_accessors_return_only_matching_rdata() {
        let key = TestKey::new("example.com.", 257);
        let zone = name("example.com.");
        let ds = ds_record(&zone, &key.dnskey, DigestType::SHA256);
        let (rrset, _, signature) = signed_rrset();
        let nsec = Record::from_rdata(
            name("a.example.com."),
            300,
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                name("z.example.com."),
                vec![RecordType::A],
            ))),
        );
        let nsec3 = Record::from_rdata(
            name("hash.example.com."),
            300,
            RData::DNSSEC(DNSSECRData::NSEC3(NSEC3::new(
                Nsec3HashAlgorithm::SHA1,
                false,
                0,
                Vec::new(),
                vec![0x01],
                vec![RecordType::A],
            ))),
        );

        assert!(dnskey_of(&key.record).is_some());
        assert!(ds_of(&ds).is_some());
        assert!(rrsig_of(&signature).is_some());
        assert!(nsec_of(&nsec).is_some());
        assert!(nsec3_of(&nsec3).is_some());

        assert!(dnskey_of(&ds).is_none());
        assert!(ds_of(&key.record).is_none());
        assert!(rrsig_of(&rrset[0]).is_none());
        assert!(nsec_of(&nsec3).is_none());
        assert!(nsec3_of(&nsec).is_none());
    }

    #[test]
    fn same_key_compares_flags_algorithm_and_key_bytes() {
        let key = TestKey::new("example.com.", 257);
        let bytes = key.dnskey.public_key().public_bytes().to_vec();
        let different_flags =
            DNSKEY::with_flags(256, PublicKeyBuf::new(bytes.clone(), Algorithm::ED25519));
        let different_algorithm =
            DNSKEY::with_flags(257, PublicKeyBuf::new(bytes, Algorithm::ECDSAP256SHA256));
        let different_bytes =
            DNSKEY::with_flags(257, PublicKeyBuf::new(vec![1; 32], Algorithm::ED25519));

        assert!(same_key(&key.dnskey, &key.dnskey));
        assert!(!same_key(&key.dnskey, &different_flags));
        assert!(!same_key(&key.dnskey, &different_algorithm));
        assert!(!same_key(&key.dnskey, &different_bytes));
    }

    #[test]
    fn rrsig_rejects_malformed_inputs_before_verification() {
        let (rrset, key, signature) = signed_rrset();
        let now = u64::from(NOW);
        let not_a_signature = a_record("www.example.com.", [1, 2, 3, 4]);

        assert_eq!(
            verify_rrsig(&rrset, &not_a_signature, &key.record, now),
            Err(DnssecError::Malformed)
        );
        assert_eq!(
            verify_rrsig(&rrset, &signature, &not_a_signature, now),
            Err(DnssecError::Malformed)
        );
        assert_eq!(
            verify_rrsig(&[], &signature, &key.record, now),
            Err(DnssecError::Malformed)
        );
        let mixed = vec![
            a_record("www.example.com.", [192, 0, 2, 1]),
            a_record("other.example.com.", [192, 0, 2, 2]),
        ];
        assert_eq!(
            verify_rrsig(&mixed, &signature, &key.record, now),
            Err(DnssecError::Malformed)
        );

        let wrong_owner_signature = key.sign(&[a_record("other.example.com.", [1, 2, 3, 4])], NOW);
        assert_eq!(
            verify_rrsig(&rrset, &wrong_owner_signature, &key.record, now),
            Err(DnssecError::Malformed)
        );

        let wrong_key_owner = Record::from_rdata(
            name("other.example."),
            3600,
            RData::DNSSEC(DNSSECRData::DNSKEY(key.dnskey.clone())),
        );
        assert_eq!(
            verify_rrsig(&rrset, &signature, &wrong_key_owner, now),
            Err(DnssecError::Malformed)
        );

        let other_zone = TestKey::new("other.example.", 257);
        let foreign_signer = other_zone.sign(&rrset, NOW);
        assert_eq!(
            verify_rrsig(&rrset, &foreign_signer, &other_zone.record, now),
            Err(DnssecError::Malformed)
        );

        let wrong_type = key.sign_with(&rrset, NOW, None, None, Some(RecordType::AAAA));
        assert_eq!(
            verify_rrsig(&rrset, &wrong_type, &key.record, now),
            Err(DnssecError::Malformed)
        );
    }

    #[test]
    fn rrsig_rejects_non_zone_keys_and_mismatched_key_metadata() {
        let (rrset, key, _) = signed_rrset();
        let now = u64::from(NOW);

        let non_zone_key = TestKey::new("example.com.", 1);
        let non_zone_signature = non_zone_key.sign(&rrset, NOW);
        assert_eq!(
            verify_rrsig(&rrset, &non_zone_signature, &non_zone_key.record, now),
            Err(DnssecError::InvalidKey)
        );

        let wrong_algorithm =
            key.sign_with(&rrset, NOW, None, Some(Algorithm::ECDSAP256SHA256), None);
        assert_eq!(
            verify_rrsig(&rrset, &wrong_algorithm, &key.record, now),
            Err(DnssecError::KeyTagMismatch)
        );

        let wrong_tag = key.sign_with(&rrset, NOW, Some(key.tag.wrapping_add(1)), None, None);
        assert_eq!(
            verify_rrsig(&rrset, &wrong_tag, &key.record, now),
            Err(DnssecError::KeyTagMismatch)
        );
    }

    #[test]
    fn verify_rrset_skips_nonmatching_signatures_and_keys() {
        let (rrset, key, signature) = signed_rrset();
        let now = u64::from(NOW);

        assert_eq!(
            verify_rrset(
                &[],
                std::slice::from_ref(&signature),
                std::slice::from_ref(&key.record),
                now
            ),
            Err(DnssecError::Malformed)
        );
        assert_eq!(
            verify_rrset(
                &rrset,
                &[a_record("www.example.com.", [1, 2, 3, 4])],
                std::slice::from_ref(&key.record),
                now
            ),
            Err(DnssecError::MissingSignature)
        );
        let wrong_type = key.sign_with(&rrset, NOW, None, None, Some(RecordType::AAAA));
        assert_eq!(
            verify_rrset(
                &rrset,
                &[wrong_type],
                std::slice::from_ref(&key.record),
                now
            ),
            Err(DnssecError::MissingSignature)
        );
        assert_eq!(
            verify_rrset(&rrset, std::slice::from_ref(&signature), &[], now),
            Err(DnssecError::MissingKey)
        );

        let other_zone = TestKey::new("other.example.", 257);
        assert_eq!(
            verify_rrset(
                &rrset,
                std::slice::from_ref(&signature),
                std::slice::from_ref(&other_zone.record),
                now
            ),
            Err(DnssecError::MissingKey)
        );

        let wrong_algorithm_key = Record::from_rdata(
            key.record.name.clone(),
            3600,
            RData::DNSSEC(DNSSECRData::DNSKEY(DNSKEY::with_flags(
                257,
                PublicKeyBuf::new(
                    key.dnskey.public_key().public_bytes().to_vec(),
                    Algorithm::ECDSAP256SHA256,
                ),
            ))),
        );
        assert_eq!(
            verify_rrset(
                &rrset,
                std::slice::from_ref(&signature),
                &[wrong_algorithm_key],
                now
            ),
            Err(DnssecError::MissingKey)
        );

        let wrong_tag_signature = key.sign_with(&rrset, NOW, Some(key.tag + 1), None, None);
        assert_eq!(
            verify_rrset(
                &rrset,
                &[wrong_tag_signature],
                std::slice::from_ref(&key.record),
                now
            ),
            Err(DnssecError::MissingKey)
        );

        let invalid_first = a_record("www.example.com.", [1, 2, 3, 4]);
        verify_rrset(
            &rrset,
            &[invalid_first, signature],
            &[a_record("example.com.", [1, 2, 3, 4]), key.record],
            now,
        )
        .expect("a later valid key and signature verify");
    }

    #[test]
    fn dnskey_chain_helpers_report_missing_inputs() {
        let key = TestKey::new("example.com.", 257);
        let zone = name("example.com.");
        let keys = vec![key.record.clone()];
        let signature = key.sign(&keys, NOW);
        let now = u64::from(NOW);
        let ds = ds_record(&zone, &key.dnskey, DigestType::SHA256);

        assert_eq!(
            super::verify_dnskey_with_ds(&zone, &keys, std::slice::from_ref(&signature), &[], now),
            Err(DnssecError::MissingKey)
        );
        assert_eq!(
            super::verify_dnskey_with_ds(
                &zone,
                &keys,
                std::slice::from_ref(&signature),
                &[a_record("example.com.", [1, 2, 3, 4])],
                now
            ),
            Err(DnssecError::MissingKey)
        );
        assert_eq!(
            super::verify_dnskey_with_anchor(&zone, &keys, &[signature], &[], now),
            Err(DnssecError::MissingKey)
        );
        assert_eq!(
            super::verify_dnskey_with_anchor(
                &zone,
                &keys,
                &[key.sign(&keys, NOW)],
                &[a_record("example.com.", [1, 2, 3, 4])],
                now
            ),
            Err(DnssecError::MissingKey)
        );
        assert!(ds_of(&ds).is_some());
    }

    #[test]
    fn rsa_components_rejects_malformed_wire_keys() {
        let cases: &[&[u8]] = &[
            &[][..],
            &[0][..],
            &[0, 0][..],
            &[0, 0, 0][..],
            &[0, 0, 1, 0xaa][..],
            &[3, 1, 0, 1][..],
        ];
        for key in cases {
            assert_eq!(rsa_components(key), Err(DnssecError::InvalidKey), "{key:?}");
        }
    }

    #[test]
    fn ecdsa_p384_signatures_verify() {
        let random = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &random)
            .expect("generate key");
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, pkcs8.as_ref(), &random)
                .expect("parse key");
        let public = &pair.public_key().as_ref()[1..];

        let key = DNSKEY::with_flags(
            257,
            PublicKeyBuf::new(public.to_vec(), Algorithm::ECDSAP384SHA384),
        );
        let rrset = [a_record("www.example.com.", [192, 0, 2, 1])];
        let input = sig_input(
            RecordType::A,
            Algorithm::ECDSAP384SHA384,
            key.calculate_key_tag().expect("tag"),
            "example.com.",
            NOW,
        );
        let tbs = TBS::from_input(
            &name("www.example.com."),
            dns_proto::DNSClass::IN,
            &input,
            rrset.iter(),
        )
        .expect("tbs");
        let signature = pair.sign(&random, tbs.as_ref()).expect("sign");

        verify_signature(
            Algorithm::ECDSAP384SHA384,
            public,
            tbs.as_ref(),
            signature.as_ref(),
        )
        .expect("ECDSA P-384 signature verifies");
        assert_eq!(
            verify_signature(
                Algorithm::ECDSAP384SHA384,
                public,
                b"other message",
                signature.as_ref()
            ),
            Err(DnssecError::BadSignature)
        );
    }

    #[test]
    fn legacy_rsa_verifiers_report_bad_signatures() {
        let mut public_key = vec![3, 1, 0, 1];
        public_key.extend_from_slice(&[0xab; 256]);
        let signature = [0u8; 256];

        #[allow(deprecated)]
        let legacy = [
            Algorithm::RSASHA512,
            Algorithm::RSASHA1,
            Algorithm::RSASHA1NSEC3SHA1,
        ];
        for algorithm in legacy {
            assert_eq!(
                verify_signature(algorithm, &public_key, b"message", &signature),
                Err(DnssecError::BadSignature),
                "{algorithm:?}"
            );
        }
    }

    #[test]
    fn digest_and_record_type_predicates() {
        assert!(digest_supported(DigestType::SHA1));
        assert!(digest_supported(DigestType::SHA256));
        assert!(digest_supported(DigestType::SHA384));
        assert!(!digest_supported(DigestType::from(250)));

        assert!(is_dnssec_type(RecordType::DNSKEY));
        assert!(is_dnssec_type(RecordType::RRSIG));
        assert!(!is_dnssec_type(RecordType::A));
    }

    #[test]
    fn validity_checks_include_boundaries() {
        check_validity(100, 200, 100).expect("inception is inclusive");
        check_validity(100, 200, 200).expect("expiration is inclusive");
        assert_eq!(check_validity(101, 200, 100), Err(DnssecError::NotYetValid));
        assert_eq!(check_validity(100, 199, 200), Err(DnssecError::Expired));
    }

    #[test]
    fn dnskey_chain_builders_skip_non_key_records_and_wrong_owners() {
        let key = TestKey::new("example.com.", 257);
        let zone = name("example.com.");
        let keys = vec![key.record.clone()];
        let signature = key.sign(&keys, NOW);
        let ds = ds_record(&zone, &key.dnskey, DigestType::SHA256);
        let now = u64::from(NOW);

        let non_key = a_record("example.com.", [1, 2, 3, 4]);
        let mixed_keys = vec![non_key, key.record.clone()];
        assert!(
            super::verify_dnskey_with_ds(
                &zone,
                &mixed_keys,
                std::slice::from_ref(&signature),
                std::slice::from_ref(&ds),
                now
            )
            .is_err()
        );
        assert!(
            super::verify_dnskey_with_anchor(
                &zone,
                &keys,
                std::slice::from_ref(&signature),
                std::slice::from_ref(&key.record),
                now
            )
            .is_ok()
        );
        assert!(
            super::verify_dnskey_with_anchor(
                &zone,
                &mixed_keys,
                std::slice::from_ref(&signature),
                std::slice::from_ref(&key.record),
                now
            )
            .is_err()
        );

        let wrong_owner = Record::from_rdata(
            name("other.example."),
            3600,
            RData::DNSSEC(DNSSECRData::DNSKEY(key.dnskey)),
        );
        assert!(
            super::verify_dnskey_with_ds(
                &zone,
                std::slice::from_ref(&wrong_owner),
                std::slice::from_ref(&signature),
                std::slice::from_ref(&ds),
                now
            )
            .is_err()
        );
    }

    /// Copy `signature` and flip one byte so it parses but fails to verify.
    fn tampered(signature: &Record) -> Record {
        let data = rrsig_of(signature).expect("RRSIG record");
        let mut bytes = data.sig().to_vec();
        bytes[0] ^= 0xff;
        let replacement = RRSIG::from_sig(data.input().clone(), bytes);
        Record::from_rdata(
            signature.name.clone(),
            signature.ttl,
            RData::DNSSEC(DNSSECRData::RRSIG(replacement)),
        )
    }

    /// Build an Ed25519 DNSKEY whose key tag equals `tag`.
    ///
    /// The key bytes are arbitrary; the point is to exercise the tag-collision
    /// cap without generating real colliding key pairs.
    fn fake_key_with_tag(owner: &str, tag: u16) -> Record {
        let mut bytes = [0u8; 32];
        for candidate in 0..=u16::MAX {
            bytes[30..].copy_from_slice(&candidate.to_be_bytes());
            let key =
                DNSKEY::with_flags(257, PublicKeyBuf::new(bytes.to_vec(), Algorithm::ED25519));
            if key.calculate_key_tag().ok() == Some(tag) {
                return Record::from_rdata(
                    name(owner),
                    3600,
                    RData::DNSSEC(DNSSECRData::DNSKEY(key)),
                );
            }
        }
        panic!("every 16-bit value is reachable by the trailing key bytes");
    }

    #[test]
    fn signature_cap_bounds_trials_per_rrset() {
        let (rrset, key, signature) = signed_rrset();
        let now = u64::from(NOW);
        let mut signatures: Vec<Record> = (0..MAX_SIGNATURES_PER_RRSET)
            .map(|_| tampered(&signature))
            .collect();
        signatures.push(signature);
        assert_eq!(
            verify_rrset_with_budget(
                &rrset,
                &signatures,
                std::slice::from_ref(&key.record),
                now,
                &CryptoBudget::unlimited()
            ),
            Err(DnssecError::BadSignature)
        );
    }

    #[test]
    fn key_cap_bounds_trials_per_signature() {
        let (rrset, key, signature) = signed_rrset();
        let now = u64::from(NOW);
        let fake = fake_key_with_tag("example.com.", key.tag);
        let keys = vec![
            fake.clone(),
            fake.clone(),
            fake.clone(),
            fake,
            key.record.clone(),
        ];
        assert_eq!(
            verify_rrset_with_budget(
                &rrset,
                std::slice::from_ref(&signature),
                &keys,
                now,
                &CryptoBudget::unlimited()
            ),
            Err(DnssecError::BadSignature)
        );
    }

    #[test]
    fn crypto_budget_stops_signature_verification() {
        let (rrset, key, signature) = signed_rrset();
        let now = u64::from(NOW);
        let signatures = std::slice::from_ref(&signature);
        let keys = std::slice::from_ref(&key.record);

        let exhausted = CryptoBudget::new(0);
        assert_eq!(
            verify_rrset_with_budget(&rrset, signatures, keys, now, &exhausted),
            Err(DnssecError::WorkBudget)
        );

        let one = CryptoBudget::new(1);
        verify_rrset_with_budget(&rrset, signatures, keys, now, &one)
            .expect("one verification fits the budget");
        assert_eq!(one.remaining(), 0);
    }

    #[test]
    fn sha1_ds_is_ignored_when_sha256_ds_exists_for_the_same_key() {
        let key = TestKey::new("example.com.", 257);
        let zone = name("example.com.");
        let keys = vec![key.record.clone()];
        let signature = key.sign(&keys, NOW);
        let good_sha1 = ds_record(&zone, &key.dnskey, DigestType::SHA1);

        // Correct SHA-1 alone validates.
        verify_dnskey_with_ds_with_budget(
            &zone,
            &keys,
            std::slice::from_ref(&signature),
            std::slice::from_ref(&good_sha1),
            u64::from(NOW),
            &CryptoBudget::unlimited(),
        )
        .expect("SHA-1 DS alone validates");

        // A wrong SHA-256 DS for the same key presence disables the SHA-1
        // DS (RFC 4509 section 3), so validation must fail.
        let mut wrong_digest = key
            .dnskey
            .to_digest(&zone, DigestType::SHA256)
            .expect("digest")
            .as_ref()
            .to_vec();
        wrong_digest[0] ^= 1;
        let wrong_sha256 = Record::from_rdata(
            zone.clone(),
            3600,
            RData::DNSSEC(DNSSECRData::DS(DS::new(
                key.dnskey.calculate_key_tag().expect("key tag"),
                key.dnskey.public_key().algorithm(),
                DigestType::SHA256,
                wrong_digest,
            ))),
        );
        let err = verify_dnskey_with_ds_with_budget(
            &zone,
            &keys,
            std::slice::from_ref(&signature),
            &[good_sha1, wrong_sha256],
            u64::from(NOW),
            &CryptoBudget::unlimited(),
        )
        .expect_err("SHA-1 must not rescue a failed SHA-256 DS");
        assert_eq!(err, DnssecError::MissingKey);
    }

    #[test]
    fn ds_pair_cap_bounds_digest_work() {
        let key = TestKey::new("example.com.", 257);
        let zone = name("example.com.");
        let keys = vec![key.record.clone()];
        let signature = key.sign(&keys, NOW);
        let wrong = TestKey::new("example.com.", 257);
        let wrong_ds = ds_record(&zone, &wrong.dnskey, DigestType::SHA256);
        let mut ds_records = vec![wrong_ds; MAX_DS_KEY_PAIRS];
        ds_records.push(ds_record(&zone, &key.dnskey, DigestType::SHA256));

        assert_eq!(
            verify_dnskey_with_ds_with_budget(
                &zone,
                &keys,
                std::slice::from_ref(&signature),
                &ds_records,
                u64::from(NOW),
                &CryptoBudget::unlimited()
            ),
            Err(DnssecError::WorkBudget)
        );
    }
}
