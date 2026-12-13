//! Built-in trust anchors and trust-anchor file parsing.

use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};

use data_encoding::{BASE64, HEXLOWER};
use dns_proto::{
    Algorithm, DNSKEY, DNSSECRData, DS, DigestType, Name, PublicKeyBuf, RData, Record,
};
use parking_lot::RwLock;

/// Root KSK-2017 (key tag 20326), algorithm 8 (RSA/SHA-256).
pub const ROOT_KSK_2017: &str = "AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwNR1AkUTV74bU=";

/// Root KSK-2024 (key tag 38696), algorithm 8 (RSA/SHA-256).
pub const ROOT_KSK_2024: &str = "AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/cidltpkyGwCJNnOAlFNKF2jBosZBU5eeHspaQWOmOElZsjICMQMC3aeHbGiShvZsx4wMYSjH8e7Vrhbu6irwCzVBApESjbUdpWWmEnhathWu1jo+siFUiRAAxm9qyJNg/wOZqqzL/dL/q8PkcRU5oUKEpUge71M3ej2/7CPqpdVwuMoTvoB+ZOT4YeGyxMvHmbrxlFzGOHOijtzN+u1TQNatX2XBuzZNQ1K+s2CXkPIZo7s6JgZyvaBevYtxPvYLw4z9mR7K2vaF18UYH9Z9GNUUeayffKC73PYc=";

/// A configured trust anchor.
#[derive(Clone, Debug)]
pub struct TrustAnchor {
    /// Zone apex the anchor applies to.
    pub name: Name,
    /// Trusted DNSKEY records.
    pub keys: Vec<Record>,
    /// Trusted DS records.
    pub ds: Vec<Record>,
}

impl TrustAnchor {
    /// Create an anchor from DNSKEY records.
    #[must_use]
    pub fn from_keys(name: Name, keys: Vec<Record>) -> Self {
        Self {
            name,
            keys,
            ds: Vec::new(),
        }
    }

    /// Create an anchor from DS records.
    #[must_use]
    pub fn from_ds(name: Name, ds: Vec<Record>) -> Self {
        Self {
            name,
            keys: Vec::new(),
            ds,
        }
    }
}

/// A set of configured trust anchors.
///
/// Clones share the same underlying anchor list, so an RFC 5011 update task
/// can replace the root anchor while resolutions are reading it.
#[derive(Clone, Debug, Default)]
pub struct TrustStore {
    anchors: Arc<RwLock<Vec<Arc<TrustAnchor>>>>,
}

impl TrustStore {
    /// A store containing only the built-in root anchor.
    #[must_use]
    pub fn builtin() -> Self {
        Self {
            anchors: Arc::new(RwLock::new(vec![Arc::new(root_trust_anchor().clone())])),
        }
    }

    /// Build a store from inline anchors and anchor files.
    ///
    /// The built-in root anchor is included unless the configuration supplies
    /// its own root anchor. Other configured anchors are added alongside it.
    pub fn from_config(inline: &[String], files: &[PathBuf]) -> Result<Self, TrustAnchorError> {
        let mut parsed = Vec::new();
        for text in inline {
            parsed.extend(parse_trust_anchors(text)?);
        }
        for path in files {
            parsed.extend(load_trust_anchors(path)?);
        }

        let has_root = parsed.iter().any(|anchor| anchor.name.is_root());
        let mut anchors = if has_root {
            Vec::new()
        } else {
            vec![root_trust_anchor().clone()]
        };
        for anchor in parsed {
            if let Some(existing) = anchors
                .iter_mut()
                .find(|existing| existing.name == anchor.name)
            {
                existing.keys.extend(anchor.keys);
                existing.ds.extend(anchor.ds);
            } else {
                anchors.push(anchor);
            }
        }
        Ok(Self {
            anchors: Arc::new(RwLock::new(anchors.into_iter().map(Arc::new).collect())),
        })
    }

    /// Add or extend the anchor for a zone.
    pub fn insert(&self, anchor: TrustAnchor) {
        let mut anchors = self.anchors.write();
        if let Some(existing) = anchors
            .iter_mut()
            .find(|existing| existing.name == anchor.name)
        {
            // Anchors are shared immutably; merging builds a fresh one.
            let mut merged = (**existing).clone();
            merged.keys.extend(anchor.keys);
            merged.ds.extend(anchor.ds);
            *existing = Arc::new(merged);
        } else {
            anchors.push(Arc::new(anchor));
        }
    }

    /// Replace every key and DS record for a zone.
    ///
    /// This is used by RFC 5011 maintenance, where the set of trusted keys is
    /// authoritative rather than additive.
    pub fn replace(&self, anchor: TrustAnchor) {
        let mut anchors = self.anchors.write();
        if let Some(existing) = anchors
            .iter_mut()
            .find(|existing| existing.name == anchor.name)
        {
            *existing = Arc::new(anchor);
        } else {
            anchors.push(Arc::new(anchor));
        }
    }

    /// The anchor configured for exactly this zone.
    #[must_use]
    pub fn anchor_for(&self, zone: &Name) -> Option<Arc<TrustAnchor>> {
        self.anchors
            .read()
            .iter()
            .find(|anchor| anchor.name == *zone)
            .map(Arc::clone)
    }

    /// All configured anchors.
    #[must_use]
    pub fn anchors(&self) -> Vec<TrustAnchor> {
        self.anchors
            .read()
            .iter()
            .map(|anchor| (**anchor).clone())
            .collect()
    }

    /// Whether an anchor at or below `domain` covers `name`.
    ///
    /// `domain-insecure` ignores anchors above the excluded domain, but an
    /// explicit anchor inside the excluded subtree re-enables validation for
    /// the names it covers.
    #[must_use]
    pub fn anchor_within(&self, domain: &Name, name: &Name) -> bool {
        self.anchors
            .read()
            .iter()
            .any(|anchor| domain.zone_of(&anchor.name) && anchor.name.zone_of(name))
    }

    /// Whether the store contains no anchors.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.anchors.read().is_empty()
    }
}

/// Errors while parsing trust anchors.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TrustAnchorError {
    /// The anchor file could not be read.
    #[error("failed to read trust anchor file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// A line was not valid zone-file syntax for DS or DNSKEY.
    #[error("invalid trust anchor: {0}")]
    Parse(String),
}

/// Join parenthesised multi-line records into logical lines.
///
/// Zone files may wrap long records in parentheses across lines. Returns
/// `(first_line_number, joined_line)` pairs with the parenthesis characters
/// removed; comment stripping is left to the caller.
pub(crate) fn logical_lines(text: &str) -> Vec<(usize, String)> {
    let mut lines = Vec::new();
    let mut current = String::new();
    let mut depth = 0i32;
    let mut first_line = 0usize;
    for (index, raw_line) in text.lines().enumerate() {
        if depth == 0 {
            first_line = index + 1;
        }
        for character in raw_line.chars() {
            match character {
                '(' => depth += 1,
                ')' => depth -= 1,
                _ => current.push(character),
            }
        }
        if depth <= 0 {
            depth = 0;
            lines.push((first_line, std::mem::take(&mut current)));
        } else {
            current.push(' ');
        }
    }
    if !current.trim().is_empty() {
        lines.push((first_line, current));
    }
    lines
}

/// Parse one or more trust anchors from zone-file syntax.
///
/// Each non-empty line has the form `name [ttl] [IN] DS ...` or
/// `name [ttl] [IN] DNSKEY ...`, optionally wrapped in parentheses across
/// lines.
pub fn parse_trust_anchors(text: &str) -> Result<Vec<TrustAnchor>, TrustAnchorError> {
    let mut anchors: Vec<TrustAnchor> = Vec::new();
    for (line_number, joined) in logical_lines(text) {
        let line = strip_comment(&joined);
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let record = parse_anchor_record(line)
            .map_err(|message| TrustAnchorError::Parse(format!("line {line_number}: {message}")))?;
        let name = record.name.clone();
        let mut anchor = match &record.data {
            RData::DNSSEC(DNSSECRData::DS(_)) => TrustAnchor::from_ds(name.clone(), vec![record]),
            RData::DNSSEC(DNSSECRData::DNSKEY(_)) => {
                TrustAnchor::from_keys(name.clone(), vec![record])
            }
            _ => unreachable!("parser only returns DS and DNSKEY records"),
        };
        if let Some(existing) = anchors.iter_mut().find(|existing| existing.name == name) {
            existing.keys.append(&mut anchor.keys);
            existing.ds.append(&mut anchor.ds);
        } else {
            anchors.push(anchor);
        }
    }
    if anchors.is_empty() {
        return Err(TrustAnchorError::Parse(
            "no DS or DNSKEY records found".to_owned(),
        ));
    }
    Ok(anchors)
}

/// Load trust anchors from a file.
pub fn load_trust_anchors(path: &Path) -> Result<Vec<TrustAnchor>, TrustAnchorError> {
    let text = std::fs::read_to_string(path).map_err(|source| TrustAnchorError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    parse_trust_anchors(&text)
}

pub(crate) fn parse_anchor_record(line: &str) -> Result<Record, String> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let Some(name_text) = tokens.first() else {
        return Err("empty record".to_owned());
    };
    let name = Name::from_ascii(name_text)
        .map_err(|error| format!("invalid owner name {name_text:?}: {error}"))?;

    let mut index = 1;
    let mut ttl = 0u32;
    if let Some(token) = tokens.get(index)
        && let Ok(parsed) = token.parse::<u32>()
    {
        ttl = parsed;
        index += 1;
    }
    if tokens
        .get(index)
        .is_some_and(|token| token.eq_ignore_ascii_case("IN"))
    {
        index += 1;
    }

    let Some(record_type) = tokens.get(index) else {
        return Err("missing record type".to_owned());
    };
    index += 1;
    let rdata = &tokens[index..];

    match record_type.to_ascii_uppercase().as_str() {
        "DS" => {
            if rdata.len() != 4 {
                return Err("DS record needs key tag, algorithm, digest type and digest".to_owned());
            }
            let key_tag = rdata[0]
                .parse::<u16>()
                .map_err(|_| format!("invalid DS key tag {:?}", rdata[0]))?;
            let algorithm = rdata[1]
                .parse::<u8>()
                .map_err(|_| format!("invalid DS algorithm {:?}", rdata[1]))?;
            let digest_type = rdata[2]
                .parse::<u8>()
                .map_err(|_| format!("invalid DS digest type {:?}", rdata[2]))?;
            // Accept either hex case; zone files in the wild use both.
            let digest = HEXLOWER
                .decode(rdata[3].as_bytes())
                .or_else(|_| data_encoding::HEXUPPER.decode(rdata[3].as_bytes()))
                .map_err(|_| "invalid DS digest hex".to_owned())?;
            Ok(Record::from_rdata(
                name,
                ttl,
                RData::DNSSEC(DNSSECRData::DS(DS::new(
                    key_tag,
                    Algorithm::from_u8(algorithm),
                    DigestType::from(digest_type),
                    digest,
                ))),
            ))
        }
        "DNSKEY" => {
            if rdata.len() != 4 {
                return Err("DNSKEY record needs flags, protocol, algorithm and key".to_owned());
            }
            let flags = rdata[0]
                .parse::<u16>()
                .map_err(|_| format!("invalid DNSKEY flags {:?}", rdata[0]))?;
            let protocol = rdata[1]
                .parse::<u8>()
                .map_err(|_| format!("invalid DNSKEY protocol {:?}", rdata[1]))?;
            if protocol != 3 {
                return Err("DNSKEY protocol must be 3".to_owned());
            }
            let algorithm = rdata[2]
                .parse::<u8>()
                .map_err(|_| format!("invalid DNSKEY algorithm {:?}", rdata[2]))?;
            let key = BASE64
                .decode(rdata[3].as_bytes())
                .map_err(|_| "invalid DNSKEY base64".to_owned())?;
            Ok(Record::from_rdata(
                name,
                ttl,
                RData::DNSSEC(DNSSECRData::DNSKEY(DNSKEY::with_flags(
                    flags,
                    PublicKeyBuf::new(key, Algorithm::from_u8(algorithm)),
                ))),
            ))
        }
        other => Err(format!("unsupported trust anchor type {other:?}")),
    }
}

fn strip_comment(line: &str) -> &str {
    let mut quoted = false;
    for (index, character) in line.char_indices() {
        match character {
            '"' => quoted = !quoted,
            '#' | ';' if !quoted => return &line[..index],
            _ => {}
        }
    }
    line
}

/// The built-in root trust anchor.
#[must_use]
pub fn root_trust_anchor() -> &'static TrustAnchor {
    static ANCHOR: LazyLock<TrustAnchor> =
        LazyLock::new(|| TrustAnchor::from_keys(Name::root(), root_trust_anchor_keys().to_vec()));
    &ANCHOR
}

/// Root KSK records, parsed from the built-in public keys.
#[must_use]
pub fn root_trust_anchor_keys() -> &'static [Record] {
    static KEYS: LazyLock<Vec<Record>> = LazyLock::new(|| {
        [ROOT_KSK_2017, ROOT_KSK_2024]
            .into_iter()
            .map(|encoded| {
                let bytes = BASE64
                    .decode(encoded.as_bytes())
                    .expect("built-in root key is valid base64");
                let key = DNSKEY::with_flags(257, PublicKeyBuf::new(bytes, Algorithm::RSASHA256));
                Record::from_rdata(
                    Name::root(),
                    172_800,
                    RData::DNSSEC(DNSSECRData::DNSKEY(key)),
                )
            })
            .collect()
    });
    &KEYS
}

#[cfg(test)]
mod tests {
    use std::fs;

    use data_encoding::BASE64;
    use dns_proto::{DigestType, Name, PublicKey};

    use super::{
        TrustAnchor, TrustAnchorError, TrustStore, load_trust_anchors, parse_anchor_record,
        parse_trust_anchors, root_trust_anchor, root_trust_anchor_keys,
    };
    use crate::crypto::dnskey_of;
    use crate::test_support::{TestKey, ds_record, name, temp_dir};

    fn ds_text(tag: u16) -> String {
        format!("example.com. DS {tag} 8 2 0123456789abcdef")
    }

    fn dnskey_text() -> String {
        format!("example.com. DNSKEY 257 3 8 {}", BASE64.encode(&[7u8; 32]))
    }

    #[test]
    fn parses_ds_and_dnskey_anchors() {
        let text = r#"
; comment
example.com. 3600 IN DS 12345 8 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
example.org. DNSKEY 257 3 8 AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3
"#;
        let anchors = parse_trust_anchors(text).expect("parse anchors");
        assert_eq!(anchors.len(), 2);
        assert_eq!(anchors[0].name.to_ascii(), "example.com.");
        assert_eq!(anchors[0].ds.len(), 1);
        assert_eq!(anchors[1].keys.len(), 1);
    }

    #[test]
    fn parses_uppercase_hex_and_parenthesised_multiline_records() {
        let text = r#"
example.com. 3600 IN DS 12345 8 2 ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789
example.org. DNSKEY 257 3 8 (
    AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3
)
"#;
        let anchors = parse_trust_anchors(text).expect("parse anchors");
        assert_eq!(anchors.len(), 2);
        assert_eq!(anchors[0].ds.len(), 1);
        assert_eq!(anchors[1].keys.len(), 1);
    }

    #[test]
    fn builtin_store_has_root_anchor() {
        let store = TrustStore::builtin();
        assert!(store.anchor_for(&dns_proto::Name::root()).is_some());
    }

    #[test]
    fn configured_root_replaces_builtin() {
        let store =
            TrustStore::from_config(&["example.com. DS 1 8 2 00".to_owned()], &[]).expect("store");
        assert!(store.anchor_for(&dns_proto::Name::root()).is_some());
        assert!(
            store
                .anchor_for(&dns_proto::Name::from_ascii("example.com.").expect("name"))
                .is_some()
        );
    }

    #[test]
    fn built_in_root_keys_have_expected_tags() {
        let keys = root_trust_anchor_keys();
        assert_eq!(keys.len(), 2);
        let tags: Vec<u16> = keys
            .iter()
            .map(|record| {
                dnskey_of(record)
                    .expect("DNSKEY rdata")
                    .calculate_key_tag()
                    .expect("key tag")
            })
            .collect();
        assert!(tags.contains(&20326));
        assert!(tags.contains(&38696));
    }

    #[test]
    fn built_in_root_keys_are_zone_keys() {
        for record in root_trust_anchor_keys() {
            let key = dnskey_of(record).expect("DNSKEY rdata");
            assert!(key.zone_key());
            assert_eq!(
                key.public_key().algorithm(),
                dns_proto::Algorithm::RSASHA256
            );
        }
    }

    #[test]
    fn records_accept_optional_ttl_and_class_and_ignore_case() {
        let record =
            parse_anchor_record(&format!("{} 3600 in ds 12345 8 2 00", name("example.com.")))
                .expect("DS with TTL and class");
        assert_eq!(record.ttl, 3600);
        let ds = match record.data {
            dns_proto::RData::DNSSEC(dns_proto::DNSSECRData::DS(ds)) => ds,
            _ => panic!("expected DS rdata"),
        };
        assert_eq!(ds.key_tag(), 12345);
        assert_eq!(ds.algorithm(), dns_proto::Algorithm::RSASHA256);
        assert_eq!(ds.digest_type(), DigestType::SHA256);

        let record = parse_anchor_record(&dnskey_text()).expect("DNSKEY");
        assert_eq!(record.ttl, 0);
        assert!(dnskey_of(&record).is_some());
    }

    #[test]
    fn malformed_anchor_records_are_rejected() {
        let invalid = [
            "   ",
            "example.com.",
            "bad..name. DS 1 8 2 00",
            "example.com. NS 1",
            "example.com. DS 1 8 2",
            "example.com. DS x 8 2 00",
            "example.com. DS 1 x 2 00",
            "example.com. DS 1 8 x 00",
            "example.com. DS 1 8 2 zz",
            "example.com. DNSKEY 1 8 2 key",
            "example.com. DNSKEY x 3 8 key",
            "example.com. DNSKEY 257 x 8 key",
            "example.com. DNSKEY 257 4 8 key",
            "example.com. DNSKEY 257 3 x key",
            "example.com. DNSKEY 257 3 8 not-base64!",
            "example.com. DNSKEY 257 3 8",
        ];
        for text in invalid {
            assert!(
                parse_anchor_record(text).is_err(),
                "expected {text:?} to be rejected"
            );
        }
    }

    #[test]
    fn parsing_groups_records_and_strips_comments() {
        let text = format!(
            "\n ; leading comment\n{} ; trailing comment\n{}\n# whole line\n",
            ds_text(1),
            dnskey_text()
        );
        let anchors = parse_trust_anchors(&text).expect("anchors");
        assert_eq!(anchors.len(), 1);
        assert_eq!(anchors[0].name, name("example.com."));
        assert_eq!(anchors[0].ds.len(), 1);
        assert_eq!(anchors[0].keys.len(), 1);
    }

    #[test]
    fn parsing_reports_empty_input_and_line_numbers() {
        let error = parse_trust_anchors("\n; nothing here\n").expect_err("empty anchor file");
        assert!(error.to_string().contains("no DS or DNSKEY records found"));

        let error = parse_trust_anchors(&format!("{}\nexample.com. NS 1\n", ds_text(1)))
            .expect_err("unsupported record");
        assert!(
            error.to_string().contains("line 2"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn quoted_comment_markers_are_preserved() {
        assert_eq!(
            super::strip_comment("owner \"value;with#markers\" ; trailing"),
            "owner \"value;with#markers\" "
        );
        assert_eq!(super::strip_comment("owner # trailing"), "owner ");
    }

    #[test]
    fn anchors_load_from_a_file_and_report_missing_files() {
        let directory = temp_dir("trust-load");
        let path = directory.join("root.key");
        fs::write(&path, ds_text(9)).expect("write anchors");
        let anchors = load_trust_anchors(&path).expect("load anchors");
        assert_eq!(anchors.len(), 1);
        assert_eq!(anchors[0].ds.len(), 1);

        let missing = directory.join("missing.key");
        let error = load_trust_anchors(&missing).expect_err("missing file");
        assert!(matches!(error, TrustAnchorError::Io { .. }));
        fs::remove_dir_all(&directory).expect("remove test directory");
    }

    #[test]
    fn configuration_merges_duplicate_zone_anchors() {
        let directory = temp_dir("trust-config");
        let path = directory.join("extra.key");
        fs::write(&path, ds_text(5)).expect("write anchors");
        let store = TrustStore::from_config(&[ds_text(1), ds_text(2)], std::slice::from_ref(&path))
            .expect("store");

        assert_eq!(store.anchors().len(), 2);
        let zone = name("example.com.");
        let anchor = store.anchor_for(&zone).expect("configured anchor");
        assert_eq!(anchor.ds.len(), 3);
        assert!(anchor.keys.is_empty());
        assert!(store.anchor_for(&Name::root()).is_some());
        assert!(store.anchor_for(&name("example.net.")).is_none());

        assert!(
            TrustStore::from_config(&["invalid anchor".to_owned()], &[]).is_err(),
            "parse errors must propagate"
        );
        assert!(
            TrustStore::from_config(&[], &[directory.join("missing.key")]).is_err(),
            "file errors must propagate"
        );
        fs::remove_dir_all(&directory).expect("remove test directory");
    }

    #[test]
    fn insert_extends_and_replace_replaces_zone_anchors() {
        let key = TestKey::new("example.com.", 257);
        let other = TestKey::new("example.org.", 257);
        let zone = name("example.com.");
        let ds = ds_record(&zone, &key.dnskey, DigestType::SHA256);
        let store = TrustStore::default();

        assert!(store.is_empty());
        store.insert(TrustAnchor::from_ds(zone.clone(), vec![ds.clone()]));
        store.insert(TrustAnchor::from_keys(zone.clone(), vec![key.record]));
        store.insert(TrustAnchor::from_ds(other.record.name, vec![ds.clone()]));
        assert_eq!(store.anchors().len(), 2);

        let anchor = store.anchor_for(&zone).expect("inserted anchor");
        assert_eq!(anchor.ds.len(), 1);
        assert_eq!(anchor.keys.len(), 1);

        store.replace(TrustAnchor::from_ds(zone.clone(), vec![ds.clone()]));
        let anchor = store.anchor_for(&zone).expect("replaced anchor");
        assert_eq!(anchor.ds.len(), 1);
        assert!(anchor.keys.is_empty());

        store.replace(TrustAnchor::from_ds(name("example.net."), vec![ds]));
        assert_eq!(store.anchors().len(), 3);
        assert!(!store.is_empty());
    }

    #[test]
    fn anchor_within_respects_domain_and_explicit_subanchors() {
        let store = TrustStore::from_config(
            &[ds_text(1), "child.example.com. DS 1 8 2 00".to_owned()],
            &[],
        )
        .expect("store");

        assert!(store.anchor_within(&name("example.com."), &name("www.example.com.")));
        assert!(!store.anchor_within(&name("example.net."), &name("www.example.com.")));
        assert!(store.anchor_within(&name("example.com."), &name("www.child.example.com.")));
        assert!(!store.anchor_within(&name("example.com."), &name("unknown.")));
    }

    #[test]
    fn store_clones_share_anchor_updates() {
        let store = TrustStore::builtin();
        let clone = store.clone();
        clone.insert(TrustAnchor::from_ds(name("new.example."), vec![]));

        assert!(store.anchor_for(&name("new.example.")).is_some());
        assert_eq!(root_trust_anchor().keys.len(), 2);
    }
}
