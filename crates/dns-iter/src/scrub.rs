//! Response scrubbing and referral extraction.
//!
//! Every upstream response passes through these checks before any of its data
//! is used or cached. They implement the bailiwick, question-match, class and
//! TTL rules from RFC 2181, RFC 4035 and Unbound's hardening defaults.

use std::net::IpAddr;

use dns_proto::{DNSClass, Message, Name, RData, Record, RecordType, ResponseCode};

/// A validated delegation.
#[derive(Clone, Debug)]
pub struct Referral {
    pub zone: Name,
    pub nameservers: Vec<Name>,
    pub nameserver_records: Vec<Record>,
    pub glue: Vec<Record>,
}

/// Check that a response answers the question we asked.
///
/// When `require_case` is set (DNS 0x20), the QNAME case must match exactly.
pub fn question_matches(
    sent_name: &Name,
    qtype: RecordType,
    response: &Message,
    require_case: bool,
) -> bool {
    if response.queries.len() != 1 {
        return false;
    }
    let question = &response.queries[0];
    if question.query_type != qtype || question.query_class != DNSClass::IN {
        return false;
    }

    // `Name` equality is case-insensitive; the 0x20 path compares the raw
    // label bytes so the echoed case must match exactly, without formatting
    // either name into a `String`.
    if require_case {
        sent_name.is_fqdn() == question.name.is_fqdn() && sent_name.iter().eq(question.name.iter())
    } else {
        sent_name == &question.name
    }
}

/// Strip data we never trust: non-IN records, OPT pseudo-records in the
/// additional section, and TTLs outside the configured bounds.
pub fn sanitize(message: &mut Message, min_ttl: u32, max_ttl: u32) {
    for section in [
        &mut message.answers,
        &mut message.authorities,
        &mut message.additionals,
    ] {
        section.retain(|record| {
            record.record_type() != RecordType::OPT && record.dns_class == DNSClass::IN
        });
        for record in section.iter_mut() {
            record.ttl = record.ttl.clamp(min_ttl, max_ttl.max(min_ttl));
        }
    }
}

/// True for an authoritative negative answer (NXDOMAIN or NODATA).
pub fn is_negative(response: &Message) -> bool {
    if response.metadata.response_code == ResponseCode::NXDomain {
        return true;
    }
    response.metadata.response_code == ResponseCode::NoError
        && response.answers.is_empty()
        && response
            .authorities
            .iter()
            .any(|record| record.record_type() == RecordType::SOA)
}

/// Keep only authority records that are relevant to `qname`.
pub fn scrub_authorities(response: &mut Message, qname: &Name) {
    // RFC 2181 §5.4.1: a resolver must not trust data from outside the
    // authoritative zone it was querying. For negative answers the SOA owner
    // must be an ancestor of the query name.
    response
        .authorities
        .retain(|record| record.record_type() != RecordType::SOA || record.name.zone_of(qname));
}

/// Extract the closest delegation from a referral response.
///
/// `source_zone` is the zone the responding servers are authoritative for.
/// Glue is always restricted to the delegated NS names. With `harden_glue`
/// set, the responding server must also be authoritative for the glue owner
/// (so root and TLD glue works, but out-of-bailiwick glue from a child zone is
/// discarded). Returns `None` when the response is not a referral, when the
/// delegation is not an ancestor of the query, or when the NS set is empty.
pub fn extract_referral(
    response: &Message,
    qname: &Name,
    source_zone: &Name,
    harden_glue: bool,
) -> Option<Referral> {
    let mut zone: Option<Name> = None;

    // Delegations normally live in the authority section, but some servers
    // (and some middleboxes) put them in the answer section. Accept both.
    for record in response.authorities.iter().chain(response.answers.iter()) {
        if record.record_type() != RecordType::NS {
            continue;
        }
        if !record.name.zone_of(qname) {
            // Delegation outside the query's ancestry: ignore (bailiwick).
            continue;
        }
        let is_deeper = zone
            .as_ref()
            .is_none_or(|current| record.name.num_labels() > current.num_labels());
        if is_deeper {
            zone = Some(record.name.clone());
        }
    }

    let zone = zone?;

    let nameserver_records: Vec<Record> = response
        .authorities
        .iter()
        .chain(response.answers.iter())
        .filter(|record| record.record_type() == RecordType::NS && record.name == zone)
        .cloned()
        .collect();

    let nameservers: Vec<Name> = nameserver_records
        .iter()
        .filter_map(|record| match &record.data {
            RData::NS(target) => Some(target.0.clone()),
            _ => None,
        })
        .collect();

    if nameservers.is_empty() {
        return None;
    }

    let glue = response
        .additionals
        .iter()
        .filter(|record| {
            if !matches!(record.data, RData::A(_) | RData::AAAA(_)) {
                return false;
            }
            nameservers.iter().any(|ns| ns == &record.name)
                && (!harden_glue || source_zone.zone_of(&record.name))
        })
        .cloned()
        .collect();

    Some(Referral {
        zone,
        nameservers,
        nameserver_records,
        glue,
    })
}

/// Addresses carried by A/AAAA records.
#[must_use]
pub fn addresses(records: &[Record]) -> Vec<IpAddr> {
    records
        .iter()
        .filter_map(|record| match &record.data {
            RData::A(address) => Some(IpAddr::V4(address.0)),
            RData::AAAA(address) => Some(IpAddr::V6(address.0)),
            _ => None,
        })
        .collect()
}

/// Find the CNAME target for `name`, if the response contains one.
pub fn cname_target(response: &Message, name: &Name) -> Option<Name> {
    response.answers.iter().find_map(|record| {
        if record.record_type() == RecordType::CNAME && &record.name == name {
            match &record.data {
                RData::CNAME(target) => Some(target.0.clone()),
                _ => None,
            }
        } else {
            None
        }
    })
}

/// Decode the target name of a DNAME record.
///
/// hickory-proto has no DNAME rdata type: DNAME records arrive as
/// `RData::Unknown` with the raw wire bytes. The target is an uncompressed
/// label sequence in practice (servers must not compress it per RFC 3597
/// guidance for newer types); a compression pointer or any malformed tail
/// makes the record unusable here.
#[must_use]
pub fn dname_target_of(record: &Record) -> Option<Name> {
    if record.record_type() != RecordType::DNAME {
        return None;
    }
    let RData::Unknown { code, rdata } = &record.data else {
        return None;
    };
    if *code != RecordType::DNAME {
        return None;
    }
    let bytes = &rdata.anything;
    let mut labels: Vec<&[u8]> = Vec::new();
    let mut offset = 0usize;
    loop {
        let len = usize::from(*bytes.get(offset)?);
        if len == 0 {
            break;
        }
        if len & 0xc0 != 0 {
            return None;
        }
        offset += 1;
        let end = offset.checked_add(len)?;
        labels.push(bytes.get(offset..end)?);
        offset = end;
    }
    Name::from_labels(labels).ok()
}

/// Substitute `name` below a DNAME owner with the DNAME target (RFC 6672
/// section 2.2): `www.sub.example.com.` under owner `sub.example.com.` with
/// target `alias.example.net.` becomes `www.alias.example.net.`.
#[must_use]
pub fn dname_substitute(owner: &Name, target: &Name, name: &Name) -> Option<Name> {
    if !owner.zone_of(name) || owner == name {
        return None;
    }
    let relative = usize::from(name.num_labels().checked_sub(owner.num_labels())?);
    let mut substituted = target.clone();
    let labels: Vec<&[u8]> = name.iter().take(relative).collect();
    for label in labels.iter().rev() {
        substituted = substituted.prepend_label(*label).ok()?;
    }
    Some(substituted)
}

/// Find a DNAME record in `records` whose owner is a strict ancestor of
/// `name`, returning the record and the substituted target name.
pub fn dname_redirect_for(records: &[Record], name: &Name) -> Option<(Record, Name)> {
    records.iter().find_map(|record| {
        let target = dname_target_of(record)?;
        let substituted = dname_substitute(&record.name, &target, name)?;
        Some((record.clone(), substituted))
    })
}

/// Identify a response that carries no usable answer (lame server).
pub fn is_lame(response: &Message) -> bool {
    match response.metadata.response_code {
        ResponseCode::NoError => {
            response.answers.is_empty()
                && !response
                    .authorities
                    .iter()
                    .any(|record| matches!(record.record_type(), RecordType::NS | RecordType::SOA))
        }
        ResponseCode::NXDomain => false,
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use dns_proto::{
        CNAME, DNSClass, Message, MessageType, NS, NULL, Name, OpCode, Query, RData, Record,
        RecordType, ResponseCode, SOA,
    };

    use super::{
        addresses, cname_target, dname_redirect_for, dname_substitute, dname_target_of,
        extract_referral, is_lame, is_negative, question_matches, sanitize, scrub_authorities,
    };

    fn name(text: &str) -> Name {
        Name::from_ascii(text).expect("valid name")
    }

    fn referral(zone: &str, ns: &str, glue: &str) -> Message {
        let mut message = Message::new(1, MessageType::Response, OpCode::Query);
        message.add_query(dns_proto::Query::query(name(ns), RecordType::NS));
        message.add_authority(Record::from_rdata(
            name(zone),
            3600,
            RData::NS(dns_proto::NS(name(ns))),
        ));
        message.add_additional(Record::from_rdata(
            name(glue),
            3600,
            RData::A(Ipv4Addr::new(192, 0, 2, 1).into()),
        ));
        message
    }

    #[test]
    fn accepts_root_glue_for_tlds() {
        let response = referral("com.", "a.gtld-servers.net.", "a.gtld-servers.net.");
        let found = extract_referral(&response, &name("www.example.com."), &name("."), true)
            .expect("referral");
        assert_eq!(found.zone, name("com."));
        assert_eq!(found.glue.len(), 1);
    }

    #[test]
    fn rejects_referral_outside_query_ancestry() {
        let response = referral("other.net.", "ns.other.net.", "ns.other.net.");
        assert!(extract_referral(&response, &name("www.example.com."), &name("."), true).is_none());
    }

    #[test]
    fn rejects_glue_outside_server_authority() {
        let response = referral("example.com.", "ns.other.net.", "ns.other.net.");
        let found = extract_referral(&response, &name("www.example.com."), &name("com."), true)
            .expect("referral");
        assert!(found.glue.is_empty());
    }

    #[test]
    fn rejects_unrelated_glue() {
        let response = referral("example.com.", "ns.example.com.", "evil.example.com.");
        let found = extract_referral(&response, &name("www.example.com."), &name("."), true)
            .expect("referral");
        assert!(found.glue.is_empty());
    }

    #[test]
    fn relaxed_glue_accepts_out_of_bailiwick_ns_address() {
        let response = referral("example.com.", "ns.other.net.", "ns.other.net.");
        let found = extract_referral(&response, &name("www.example.com."), &name("com."), false)
            .expect("referral");
        assert_eq!(found.glue.len(), 1);
    }

    #[test]
    fn relaxed_glue_rejects_unrelated_additional() {
        let response = referral("example.com.", "ns.example.com.", "evil.example.com.");
        let found = extract_referral(&response, &name("www.example.com."), &name("."), false)
            .expect("referral");
        assert!(found.glue.is_empty());
    }

    #[test]
    fn strips_non_internet_and_caps_ttl() {
        let mut message = Message::new(1, MessageType::Response, OpCode::Query);
        message.add_answer(Record::from_rdata(
            name("example.com."),
            999_999,
            RData::A(Ipv4Addr::new(192, 0, 2, 1).into()),
        ));
        sanitize(&mut message, 0, 60);
        assert_eq!(message.answers.len(), 1);
        assert_eq!(message.answers[0].ttl, 60);
    }

    #[test]
    fn enforces_question_case_when_requested() {
        let mut query = Message::new(1, MessageType::Query, OpCode::Query);
        query.add_query(dns_proto::Query::query(name("ExAmPlE.CoM."), RecordType::A));
        assert!(question_matches(
            &name("ExAmPlE.CoM."),
            RecordType::A,
            &query,
            true
        ));
        assert!(!question_matches(
            &name("example.com."),
            RecordType::A,
            &query,
            true
        ));
    }

    #[test]
    fn question_matches_checks_type_class_and_question_count() {
        let mut query = Message::new(1, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(name("example.com."), RecordType::A));

        assert!(question_matches(
            &name("ExAmPlE.CoM."),
            RecordType::A,
            &query,
            false
        ));
        assert!(!question_matches(
            &name("other.com."),
            RecordType::A,
            &query,
            false
        ));
        assert!(!question_matches(
            &name("example.com."),
            RecordType::AAAA,
            &query,
            false
        ));

        query.queries[0].query_class = DNSClass::CH;
        assert!(!question_matches(
            &name("example.com."),
            RecordType::A,
            &query,
            false
        ));

        query.queries[0].query_class = DNSClass::IN;
        query.add_query(Query::query(name("example.com."), RecordType::A));
        assert!(!question_matches(
            &name("example.com."),
            RecordType::A,
            &query,
            false
        ));
    }

    #[test]
    fn sanitize_strips_untrusted_records_in_every_section() {
        let mut message = Message::new(1, MessageType::Response, OpCode::Query);
        let owner = name("example.com.");
        let mut non_in = Record::from_rdata(
            owner.clone(),
            500,
            RData::A(Ipv4Addr::new(192, 0, 2, 1).into()),
        );
        non_in.dns_class = DNSClass::CH;
        message.add_answer(Record::from_rdata(
            owner.clone(),
            0,
            RData::A(Ipv4Addr::new(192, 0, 2, 2).into()),
        ));
        message.add_answer(non_in);
        message.add_answer(Record::from_rdata(
            owner.clone(),
            0,
            RData::Update0(RecordType::OPT),
        ));
        message.add_authority(Record::from_rdata(
            owner.clone(),
            500,
            RData::SOA(SOA::new(
                name("ns.example.com."),
                name("hostmaster.example.com."),
                1,
                3600,
                600,
                86_400,
                60,
            )),
        ));
        message.add_additional(Record::from_rdata(
            owner.clone(),
            1_000,
            RData::A(Ipv4Addr::new(192, 0, 2, 3).into()),
        ));
        message.add_additional(Record::from_rdata(
            owner,
            0,
            RData::Update0(RecordType::OPT),
        ));

        sanitize(&mut message, 30, 100);

        assert_eq!(message.answers.len(), 1);
        assert_eq!(message.answers[0].ttl, 30);
        assert_eq!(message.authorities[0].ttl, 100);
        assert_eq!(message.additionals.len(), 1);
        assert_eq!(message.additionals[0].ttl, 100);
    }

    #[test]
    fn negative_answers_require_a_relevant_soa() {
        let mut message = Message::new(1, MessageType::Response, OpCode::Query);
        message.metadata.response_code = ResponseCode::NXDomain;
        assert!(is_negative(&message));

        message.metadata.response_code = ResponseCode::NoError;
        message.add_authority(Record::from_rdata(
            name("example.com."),
            60,
            RData::SOA(SOA::new(
                name("ns.example.com."),
                name("hostmaster.example.com."),
                1,
                3600,
                600,
                86_400,
                60,
            )),
        ));
        assert!(is_negative(&message));

        message.add_answer(Record::from_rdata(
            name("www.example.com."),
            60,
            RData::A(Ipv4Addr::new(192, 0, 2, 1).into()),
        ));
        assert!(!is_negative(&message));

        message.answers.clear();
        message.authorities.clear();
        message.add_authority(Record::from_rdata(
            name("example.com."),
            60,
            RData::NS(NS(name("ns.example.com."))),
        ));
        assert!(!is_negative(&message));

        message.metadata.response_code = ResponseCode::ServFail;
        assert!(!is_negative(&message));
    }

    #[test]
    fn authority_scrubbing_keeps_only_soas_covering_the_question() {
        let mut message = Message::new(1, MessageType::Response, OpCode::Query);
        let soa = |zone: &str| {
            Record::from_rdata(
                name(zone),
                60,
                RData::SOA(SOA::new(
                    name("ns.example.com."),
                    name("hostmaster.example.com."),
                    1,
                    3600,
                    600,
                    86_400,
                    60,
                )),
            )
        };
        message.add_authority(soa("example.com."));
        message.add_authority(soa("other.net."));
        message.add_authority(Record::from_rdata(
            name("other.net."),
            60,
            RData::NS(NS(name("ns.other.net."))),
        ));

        scrub_authorities(&mut message, &name("www.example.com."));

        assert_eq!(message.authorities.len(), 2);
        assert_eq!(message.authorities[0].name, name("example.com."));
        assert_eq!(message.authorities[1].record_type(), RecordType::NS);
    }

    #[test]
    fn extract_referral_prefers_the_deepest_delegation() {
        let mut message = Message::new(1, MessageType::Response, OpCode::Query);
        for (zone, target) in [
            ("com.", "a.gtld-servers.net."),
            ("example.com.", "ns.example.com."),
        ] {
            message.add_answer(Record::from_rdata(
                name(zone),
                300,
                RData::NS(NS(name(target))),
            ));
        }
        message.add_additional(Record::from_rdata(
            name("ns.example.com."),
            300,
            RData::A(Ipv4Addr::new(192, 0, 2, 1).into()),
        ));
        message.add_additional(Record::from_rdata(
            name("ns.example.com."),
            300,
            RData::AAAA(Ipv6Addr::LOCALHOST.into()),
        ));
        message.add_additional(Record::from_rdata(
            name("unrelated.example.com."),
            300,
            RData::AAAA(Ipv6Addr::LOCALHOST.into()),
        ));

        let referral = extract_referral(&message, &name("www.example.com."), &name("com."), false)
            .expect("deepest referral");

        assert_eq!(referral.zone, name("example.com."));
        assert_eq!(referral.nameservers, vec![name("ns.example.com.")]);
        assert_eq!(referral.nameserver_records.len(), 1);
        assert_eq!(referral.glue.len(), 2);
    }

    #[test]
    fn address_and_alias_helpers_ignore_unrelated_records() {
        let records = vec![
            Record::from_rdata(
                name("example.com."),
                60,
                RData::A(Ipv4Addr::LOCALHOST.into()),
            ),
            Record::from_rdata(
                name("example.com."),
                60,
                RData::AAAA(Ipv6Addr::LOCALHOST.into()),
            ),
            Record::from_rdata(
                name("example.com."),
                60,
                RData::NS(NS(name("ns.example.com."))),
            ),
        ];
        assert_eq!(
            addresses(&records),
            vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            ]
        );

        let mut message = Message::new(1, MessageType::Response, OpCode::Query);
        message.add_answer(Record::from_rdata(
            name("alias.example.com."),
            60,
            RData::CNAME(CNAME(name("www.example.com."))),
        ));
        assert_eq!(
            cname_target(&message, &name("alias.example.com.")),
            Some(name("www.example.com."))
        );
        assert_eq!(cname_target(&message, &name("www.example.com.")), None);
    }

    #[test]
    fn lame_responses_have_no_usable_answer_or_delegation() {
        let mut message = Message::new(1, MessageType::Response, OpCode::Query);
        assert!(is_lame(&message));

        message.add_authority(Record::from_rdata(
            name("example.com."),
            60,
            RData::SOA(SOA::new(
                name("ns.example.com."),
                name("hostmaster.example.com."),
                1,
                3600,
                600,
                86_400,
                60,
            )),
        ));
        assert!(!is_lame(&message));

        message.metadata.response_code = ResponseCode::NXDomain;
        assert!(!is_lame(&message));

        message.metadata.response_code = ResponseCode::ServFail;
        assert!(is_lame(&message));
    }

    fn name_wire(name: &Name) -> Vec<u8> {
        let mut wire = Vec::new();
        for label in name.iter() {
            wire.push(label.len() as u8);
            wire.extend_from_slice(label);
        }
        wire.push(0);
        wire
    }

    fn dname_record(owner: &str, target: &Name) -> Record {
        Record::from_rdata(
            name(owner),
            300,
            RData::Unknown {
                code: RecordType::DNAME,
                rdata: NULL::with(name_wire(target)),
            },
        )
    }

    #[test]
    fn dname_target_decodes_the_unknown_rdata_form() {
        let record = dname_record("sub.example.com.", &name("alias.example.net."));
        assert_eq!(
            dname_target_of(&record),
            Some(name("alias.example.net.")),
            "hickory carries DNAME as Unknown type 39 with raw wire bytes"
        );

        let compressed = Record::from_rdata(
            name("sub.example.com."),
            300,
            RData::Unknown {
                code: RecordType::DNAME,
                rdata: NULL::with(vec![0xc0, 0x0c]),
            },
        );
        assert_eq!(
            dname_target_of(&compressed),
            None,
            "compression pointers cannot be resolved from raw rdata alone"
        );
    }

    #[test]
    fn dname_substitute_rewrites_the_relative_suffix() {
        let owner = name("sub.example.com.");
        let target = name("alias.example.net.");
        assert_eq!(
            dname_substitute(&owner, &target, &name("www.sub.example.com.")),
            Some(name("www.alias.example.net."))
        );
        assert_eq!(
            dname_substitute(&owner, &target, &name("a.b.sub.example.com.")),
            Some(name("a.b.alias.example.net."))
        );
        assert_eq!(
            dname_substitute(&owner, &target, &owner),
            None,
            "the DNAME owner itself is not redirected"
        );
        assert_eq!(
            dname_substitute(&owner, &target, &name("www.example.com.")),
            None,
            "names outside the owner subtree are not redirected"
        );

        let records = vec![dname_record("sub.example.com.", &target)];
        let (record, substituted) =
            dname_redirect_for(&records, &name("www.sub.example.com.")).expect("redirect");
        assert_eq!(record.name, owner);
        assert_eq!(substituted, name("www.alias.example.net."));
    }
}
