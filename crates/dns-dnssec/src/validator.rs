//! High-level RRset and delegation validation.

use dns_proto::{DNSKEY, DS, Name, RData, Record};

use crate::crypto::{
    algorithm_supported, digest_supported, dnskey_of, ds_of, verify_dnskey_with_anchor,
    verify_dnskey_with_ds, verify_rrset,
};
use crate::{BogusReason, Security};

/// Outcome of validating one RRset or delegation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationOutcome {
    /// Signed and chained to a trust anchor.
    Secure,
    /// Unsigned, or below an unsigned delegation.
    Insecure,
    /// Signed but invalid.
    Bogus(BogusReason),
}

impl From<ValidationOutcome> for Security {
    fn from(outcome: ValidationOutcome) -> Self {
        match outcome {
            ValidationOutcome::Secure => Self::Secure,
            ValidationOutcome::Insecure => Self::Insecure,
            ValidationOutcome::Bogus(reason) => Self::Bogus(reason),
        }
    }
}

/// Validates RRsets against a set of DNSKEY records at a fixed time.
#[derive(Debug, Clone, Copy)]
pub struct RrsetValidator {
    now: u64,
}

impl RrsetValidator {
    /// Create a validator for the given Unix time in seconds.
    #[must_use]
    pub fn new(now: u64) -> Self {
        Self { now }
    }

    /// Current validation time.
    #[must_use]
    pub fn now(&self) -> u64 {
        self.now
    }

    /// Verify a signed RRset with the zone's DNSKEY set.
    ///
    /// An RRset without any RRSIG is classified as insecure; callers that know
    /// the zone is signed should treat that as bogus themselves.
    #[must_use]
    pub fn verify_signed_rrset(
        &self,
        rrset: &[Record],
        rrsigs: &[Record],
        keys: &[Record],
    ) -> ValidationOutcome {
        if rrsigs.is_empty() {
            return ValidationOutcome::Insecure;
        }
        match verify_rrset(rrset, rrsigs, keys, self.now) {
            Ok(()) => ValidationOutcome::Secure,
            Err(error) => ValidationOutcome::Bogus(error.into()),
        }
    }

    /// Verify a DNSKEY RRset against a DS set from the parent.
    ///
    /// An empty DS set means the delegation is unsigned, so the child zone is
    /// insecure. If the DS set only names unsupported algorithms or digests,
    /// the zone is also treated as insecure, matching RFC 4035 §5.2.
    pub fn verify_dnskey_with_ds(
        &self,
        zone: &Name,
        keys: &[Record],
        rrsigs: &[Record],
        ds_records: &[Record],
    ) -> ValidationOutcome {
        let ds: Vec<&DS> = ds_records.iter().filter_map(ds_of).collect();
        if ds.is_empty() {
            return ValidationOutcome::Insecure;
        }
        if !ds
            .iter()
            .any(|ds| algorithm_supported(ds.algorithm()) && digest_supported(ds.digest_type()))
        {
            return ValidationOutcome::Insecure;
        }
        match verify_dnskey_with_ds(zone, keys, rrsigs, ds_records, self.now) {
            Ok(()) => ValidationOutcome::Secure,
            Err(error) => ValidationOutcome::Bogus(error.into()),
        }
    }

    /// Verify a DNSKEY RRset against configured DNSKEY trust anchors.
    #[must_use]
    pub fn verify_dnskey_with_anchor(
        &self,
        zone: &Name,
        keys: &[Record],
        rrsigs: &[Record],
        anchors: &[Record],
    ) -> ValidationOutcome {
        match verify_dnskey_with_anchor(zone, keys, rrsigs, anchors, self.now) {
            Ok(()) => ValidationOutcome::Secure,
            Err(error) => ValidationOutcome::Bogus(error.into()),
        }
    }

    /// Whether a DNSKEY RRset contains a key covered by any DS.
    pub fn dnskey_matches_ds(&self, zone: &Name, keys: &[Record], ds_records: &[Record]) -> bool {
        let ds: Vec<&DS> = ds_records.iter().filter_map(ds_of).collect();
        keys.iter().filter_map(dnskey_of).any(|key| {
            ds.iter()
                .any(|ds| crate::crypto::ds_matches_key(ds, zone, key))
        })
    }
}

/// Extract DNSKEY rdata from records.
#[must_use]
pub fn dnskey_records(records: &[Record]) -> Vec<&DNSKEY> {
    records.iter().filter_map(dnskey_of).collect()
}

/// Extract DS rdata from records.
#[must_use]
pub fn ds_records(records: &[Record]) -> Vec<&DS> {
    records.iter().filter_map(ds_of).collect()
}

/// Whether a record is a DNSKEY.
#[must_use]
pub fn is_dnskey(record: &Record) -> bool {
    matches!(
        record.data,
        RData::DNSSEC(dns_proto::DNSSECRData::DNSKEY(_))
    )
}

#[cfg(test)]
mod tests {
    use dns_proto::{Algorithm, DNSSECRData, DS, DigestType};

    use super::*;
    use crate::test_support::{TestKey, a_record, ds_record, name};

    const NOW: u32 = 1_700_000_000;

    fn validator() -> RrsetValidator {
        RrsetValidator::new(u64::from(NOW))
    }

    fn signed_rrset() -> (Vec<Record>, TestKey, Record) {
        let key = TestKey::new("example.com.", 257);
        let rrset = vec![a_record("www.example.com.", [192, 0, 2, 1])];
        let signature = key.sign(&rrset, NOW);
        (rrset, key, signature)
    }

    fn signed_dnskeys() -> (Vec<Record>, TestKey, Record) {
        let key = TestKey::new("example.com.", 257);
        let keys = vec![key.record.clone()];
        let signature = key.sign(&keys, NOW);
        (keys, key, signature)
    }

    #[test]
    fn validator_reports_its_validation_time() {
        let validator = RrsetValidator::new(42);
        assert_eq!(validator.now(), 42);
    }

    #[test]
    fn unsigned_rrset_is_insecure() {
        let (rrset, key, _) = signed_rrset();
        let outcome = validator().verify_signed_rrset(&rrset, &[], &[key.record]);
        assert_eq!(outcome, ValidationOutcome::Insecure);
    }

    #[test]
    fn correctly_signed_rrset_is_secure() {
        let (rrset, key, signature) = signed_rrset();
        let outcome = validator().verify_signed_rrset(&rrset, &[signature], &[key.record]);
        assert_eq!(outcome, ValidationOutcome::Secure);
        assert_eq!(Security::from(outcome), Security::Secure);
    }

    #[test]
    fn tampered_and_unverifiable_rrsets_are_bogus() {
        let (rrset, key, signature) = signed_rrset();
        let tampered = vec![a_record("www.example.com.", [192, 0, 2, 9])];
        assert_eq!(
            validator().verify_signed_rrset(
                &tampered,
                std::slice::from_ref(&signature),
                std::slice::from_ref(&key.record)
            ),
            ValidationOutcome::Bogus(BogusReason::Signature)
        );
        assert_eq!(
            validator().verify_signed_rrset(&rrset, &[signature], &[]),
            ValidationOutcome::Bogus(BogusReason::MissingKey)
        );
    }

    #[test]
    fn signatures_outside_the_validity_window_are_bogus() {
        let (rrset, key, signature) = signed_rrset();
        let expired = RrsetValidator::new(u64::from(NOW) + 7_200);
        assert_eq!(
            expired.verify_signed_rrset(
                &rrset,
                std::slice::from_ref(&signature),
                std::slice::from_ref(&key.record)
            ),
            ValidationOutcome::Bogus(BogusReason::Expired)
        );
        let premature = RrsetValidator::new(u64::from(NOW) - 120);
        assert_eq!(
            premature.verify_signed_rrset(&rrset, &[signature], &[key.record]),
            ValidationOutcome::Bogus(BogusReason::NotYetValid)
        );
    }

    #[test]
    fn non_signature_records_do_not_count_as_signatures() {
        let (rrset, key, _) = signed_rrset();
        let outcome = validator().verify_signed_rrset(
            &rrset,
            &[a_record("www.example.com.", [1, 2, 3, 4])],
            &[key.record],
        );
        assert_eq!(
            outcome,
            ValidationOutcome::Bogus(BogusReason::MissingSignature)
        );
        assert_eq!(
            Security::from(outcome),
            Security::Bogus(BogusReason::MissingSignature)
        );
    }

    #[test]
    fn dnskey_chain_validates_against_a_matching_ds() {
        let (keys, key, signature) = signed_dnskeys();
        let zone = name("example.com.");
        let ds = ds_record(&zone, &key.dnskey, DigestType::SHA256);
        let outcome = validator().verify_dnskey_with_ds(&zone, &keys, &[signature], &[ds]);
        assert_eq!(outcome, ValidationOutcome::Secure);
    }

    #[test]
    fn empty_or_unsupported_ds_sets_are_insecure() {
        let (keys, _, signature) = signed_dnskeys();
        let zone = name("example.com.");
        assert_eq!(
            validator().verify_dnskey_with_ds(&zone, &keys, std::slice::from_ref(&signature), &[]),
            ValidationOutcome::Insecure
        );
        let unsupported = Record::from_rdata(
            zone.clone(),
            3600,
            RData::DNSSEC(DNSSECRData::DS(DS::new(
                1,
                Algorithm::Unknown(253),
                DigestType::from(250),
                vec![0; 32],
            ))),
        );
        assert_eq!(
            validator().verify_dnskey_with_ds(&zone, &keys, &[signature], &[unsupported]),
            ValidationOutcome::Insecure
        );
    }

    #[test]
    fn ds_failures_are_classified_as_bogus() {
        let (keys, key, signature) = signed_dnskeys();
        let zone = name("example.com.");
        let ds = ds_record(&zone, &key.dnskey, DigestType::SHA256);

        assert_eq!(
            validator().verify_dnskey_with_ds(&zone, &[], &[], std::slice::from_ref(&ds)),
            ValidationOutcome::Bogus(BogusReason::MissingKey)
        );

        let other_key = TestKey::new("example.com.", 257);
        let wrong_ds = ds_record(&zone, &other_key.dnskey, DigestType::SHA256);
        assert_eq!(
            validator().verify_dnskey_with_ds(
                &zone,
                &keys,
                std::slice::from_ref(&signature),
                &[wrong_ds]
            ),
            ValidationOutcome::Bogus(BogusReason::MissingKey)
        );

        let unrelated_signature = key.sign(&[other_key.record], NOW);
        assert_eq!(
            validator().verify_dnskey_with_ds(&zone, &keys, &[unrelated_signature], &[ds]),
            ValidationOutcome::Bogus(BogusReason::Signature)
        );
    }

    #[test]
    fn anchor_validation_accepts_matching_signed_keys() {
        let (keys, key, signature) = signed_dnskeys();
        let zone = name("example.com.");
        let outcome =
            validator().verify_dnskey_with_anchor(&zone, &keys, &[signature], &[key.record]);
        assert_eq!(outcome, ValidationOutcome::Secure);
        assert_eq!(Security::from(outcome), Security::Secure);
    }

    #[test]
    fn anchor_validation_rejects_missing_and_mismatched_keys() {
        let (keys, key, signature) = signed_dnskeys();
        let zone = name("example.com.");

        assert_eq!(
            validator().verify_dnskey_with_anchor(
                &zone,
                &keys,
                &[],
                std::slice::from_ref(&key.record)
            ),
            ValidationOutcome::Bogus(BogusReason::MissingSignature)
        );

        let other = TestKey::new("example.com.", 257);
        assert_eq!(
            validator().verify_dnskey_with_anchor(
                &zone,
                &keys,
                std::slice::from_ref(&signature),
                &[other.record]
            ),
            ValidationOutcome::Bogus(BogusReason::MissingKey)
        );

        let other_zone = TestKey::new("other.example.", 257);
        assert_eq!(
            validator().verify_dnskey_with_anchor(&zone, &keys, &[signature], &[other_zone.record]),
            ValidationOutcome::Bogus(BogusReason::MissingKey)
        );
    }

    #[test]
    fn ds_matching_checks_zone_and_key_material() {
        let (keys, key, _) = signed_dnskeys();
        let zone = name("example.com.");
        let ds = ds_record(&zone, &key.dnskey, DigestType::SHA256);
        let records = vec![
            keys[0].clone(),
            ds.clone(),
            a_record("www.example.com.", [192, 0, 2, 1]),
        ];
        let validator = validator();
        assert!(validator.dnskey_matches_ds(&zone, &records, &records));
        assert!(!validator.dnskey_matches_ds(&name("other.example."), &records, &records));
        assert!(!validator.dnskey_matches_ds(
            &zone,
            &[a_record("www.example.com.", [1, 2, 3, 4])],
            &[ds]
        ));

        let mismatched = ds_record(
            &zone,
            &TestKey::new("example.com.", 257).dnskey,
            DigestType::SHA256,
        );
        assert!(!validator.dnskey_matches_ds(&zone, &records, &[mismatched]));
    }

    #[test]
    fn dnskey_and_ds_extractors_ignore_other_records() {
        let key = TestKey::new("example.com.", 257);
        let zone = name("example.com.");
        let ds = ds_record(&zone, &key.dnskey, DigestType::SHA256);
        let records = vec![
            key.record.clone(),
            ds.clone(),
            a_record("www.example.com.", [1, 2, 3, 4]),
        ];

        assert_eq!(dnskey_records(&records).len(), 1);
        assert_eq!(ds_records(&records).len(), 1);
        assert!(is_dnskey(&records[0]));
        assert!(!is_dnskey(&records[1]));
        assert!(dnskey_records(&[ds]).is_empty());
        assert!(ds_records(&[key.record]).is_empty());
    }

    #[test]
    fn outcome_conversion_covers_bogus_reasons() {
        for reason in [
            BogusReason::Signature,
            BogusReason::MissingKey,
            BogusReason::MissingSignature,
            BogusReason::MissingDs,
            BogusReason::Expired,
            BogusReason::NotYetValid,
            BogusReason::UnsupportedAlgorithm,
            BogusReason::DenialOfExistence,
            BogusReason::IterationLimit,
            BogusReason::Malformed,
            BogusReason::KeyTagMismatch,
            BogusReason::WorkBudget,
        ] {
            assert_eq!(
                Security::from(ValidationOutcome::Bogus(reason.clone())),
                Security::Bogus(reason)
            );
        }
        assert_eq!(
            Security::from(ValidationOutcome::Insecure),
            Security::Insecure
        );
    }
}
