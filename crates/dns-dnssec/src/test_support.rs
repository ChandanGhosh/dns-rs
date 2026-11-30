//! Shared fixtures for DNSSEC unit tests.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use dns_proto::{
    Algorithm, DNSKEY, DNSSECRData, DS, DigestType, Name, PublicKey, PublicKeyBuf, RData, RRSIG,
    Record, RecordType, SerialNumber, SigInput, TBS,
};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};

pub(super) fn name(text: &str) -> Name {
    Name::from_ascii(text).expect("valid test name")
}

pub(super) fn a_record(owner: &str, address: [u8; 4]) -> Record {
    Record::from_rdata(
        name(owner),
        300,
        RData::A(std::net::Ipv4Addr::from(address).into()),
    )
}

pub(super) struct TestKey {
    pub dnskey: DNSKEY,
    pub record: Record,
    pub tag: u16,
    pair: Ed25519KeyPair,
}

impl TestKey {
    pub fn new(owner: &str, flags: u16) -> Self {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("generate key");
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse key");
        let dnskey = DNSKEY::with_flags(
            flags,
            PublicKeyBuf::new(pair.public_key().as_ref().to_vec(), Algorithm::ED25519),
        );
        let tag = dnskey.calculate_key_tag().expect("key tag");
        let record = Record::from_rdata(
            name(owner),
            3600,
            RData::DNSSEC(DNSSECRData::DNSKEY(dnskey.clone())),
        );
        Self {
            dnskey,
            record,
            tag,
            pair,
        }
    }

    /// Sign `rrset`, with optional overrides for malformed-signature tests.
    pub fn sign_with(
        &self,
        rrset: &[Record],
        now: u32,
        key_tag: Option<u16>,
        algorithm: Option<Algorithm>,
        type_covered: Option<RecordType>,
    ) -> Record {
        let first = rrset.first().expect("RRset is not empty");
        let input = SigInput {
            type_covered: type_covered.unwrap_or_else(|| first.record_type()),
            algorithm: algorithm.unwrap_or(Algorithm::ED25519),
            num_labels: first.name.num_labels(),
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

    pub fn sign(&self, rrset: &[Record], now: u32) -> Record {
        self.sign_with(rrset, now, None, None, None)
    }
}

pub(super) fn ds_record(zone: &Name, key: &DNSKEY, digest_type: DigestType) -> Record {
    let digest = key
        .to_digest(zone, digest_type)
        .expect("DNSKEY digest")
        .as_ref()
        .to_vec();
    Record::from_rdata(
        zone.clone(),
        3600,
        RData::DNSSEC(DNSSECRData::DS(DS::new(
            key.calculate_key_tag().expect("key tag"),
            key.public_key().algorithm(),
            digest_type,
            digest,
        ))),
    )
}

pub(super) fn temp_dir(label: &str) -> PathBuf {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "dns-rs-dnssec-{label}-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&path).expect("create test directory");
    path
}
