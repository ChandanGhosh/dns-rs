//! Semantic DNS message comparison for replay assertions.

use std::collections::HashMap;
use std::net::IpAddr;

use dns_proto::{Message, Record};

use crate::model::{Entry, RecordLine, Reply};

/// Compare a replay entry with a resolver message.
///
/// Header flags are checked only when the replay entry asserts them as true.
/// Record TTLs are ignored; compression, record order, and the fake-network
/// address aliases do not affect the result.
pub fn compare_answer(
    expected: &Entry,
    actual: &Message,
    aliases: &HashMap<IpAddr, IpAddr>,
) -> Vec<String> {
    let Some(reply) = expected.first_reply() else {
        return vec!["entry has no reply".to_owned()];
    };
    let mut problems = Vec::new();
    compare_header(reply, actual, &mut problems);
    let questions = actual
        .queries
        .iter()
        .map(|query| RecordLine {
            owner: query.name().to_string(),
            ttl: None,
            class: query.query_class().to_string(),
            rtype: query.query_type().to_string(),
            rdata: Vec::new(),
        })
        .collect::<Vec<_>>();
    compare_text_records("question", &reply.question, &questions, &mut problems);
    compare_wire_records(
        "answer",
        &reply.answer,
        &actual.answers,
        aliases,
        &mut problems,
    );
    compare_wire_records(
        "authority",
        &reply.authority,
        &actual.authorities,
        aliases,
        &mut problems,
    );
    compare_wire_records(
        "additional",
        &reply.additional,
        &actual.additionals,
        aliases,
        &mut problems,
    );
    problems
}

fn compare_header(reply: &Reply, actual: &Message, problems: &mut Vec<String>) {
    if reply.rcode != actual.metadata.response_code {
        problems.push(format!(
            "rcode: expected {:?}, got {:?}",
            reply.rcode, actual.metadata.response_code
        ));
    }
    let flags = reply.flags;
    if flags.qr && actual.metadata.message_type != dns_proto::MessageType::Response {
        problems.push("QR flag: expected response".to_owned());
    }
    if flags.aa && !actual.metadata.authoritative {
        problems.push("AA flag: expected authoritative answer".to_owned());
    }
    if flags.tc && !actual.metadata.truncation {
        problems.push("TC flag: expected truncated answer".to_owned());
    }
    if flags.rd && !actual.metadata.recursion_desired {
        problems.push("RD flag: expected recursion desired".to_owned());
    }
    if flags.ra && !actual.metadata.recursion_available {
        problems.push("RA flag: expected recursion available".to_owned());
    }
    if flags.ad && !actual.metadata.authentic_data {
        problems.push("AD flag: expected authentic data".to_owned());
    }
    if flags.cd && !actual.metadata.checking_disabled {
        problems.push("CD flag: expected checking disabled".to_owned());
    }
}

fn compare_wire_records(
    section: &str,
    expected: &[RecordLine],
    actual: &[Record],
    aliases: &HashMap<IpAddr, IpAddr>,
    problems: &mut Vec<String>,
) {
    let expected_lines = expected.iter().map(canonical_expected).collect::<Vec<_>>();
    let actual_lines = actual
        .iter()
        .map(|record| canonical_actual(record, aliases))
        .collect::<Vec<_>>();
    compare_sorted(section, &expected_lines, &actual_lines, problems);
}

fn compare_text_records(
    section: &str,
    expected: &[RecordLine],
    actual: &[RecordLine],
    problems: &mut Vec<String>,
) {
    let expected_lines = expected.iter().map(canonical_expected).collect::<Vec<_>>();
    let actual_lines = actual.iter().map(canonical_expected).collect::<Vec<_>>();
    compare_sorted(section, &expected_lines, &actual_lines, problems);
}

fn compare_sorted(
    section: &str,
    expected: &[String],
    actual: &[String],
    problems: &mut Vec<String>,
) {
    let mut expected_lines = expected.to_vec();
    let mut actual_lines = actual.to_vec();
    expected_lines.sort_unstable();
    actual_lines.sort_unstable();
    if expected_lines != actual_lines {
        problems.push(format!(
            "{section}: expected {expected_lines:?}, got {actual_lines:?}"
        ));
    }
}

fn canonical_expected(record: &RecordLine) -> String {
    format!(
        "{} {} {} {}",
        normalize_name(&record.owner),
        record.class.to_ascii_uppercase(),
        record.rtype.to_ascii_uppercase(),
        record
            .rdata
            .join(" ")
            .trim_matches('"')
            .to_ascii_lowercase()
    )
}

fn canonical_actual(record: &Record, aliases: &HashMap<IpAddr, IpAddr>) -> String {
    let data = record
        .data
        .to_string()
        .split_whitespace()
        .map(|token| match token.parse::<IpAddr>() {
            Ok(address) => aliases
                .get(&address)
                .map(ToString::to_string)
                .unwrap_or_else(|| token.to_owned()),
            Err(_) => token.to_owned(),
        })
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "{} {} {} {}",
        normalize_name(&record.name.to_string()),
        record.dns_class,
        record.record_type(),
        data.trim_matches('"').to_ascii_lowercase()
    )
}

fn normalize_name(name: &str) -> String {
    name.trim_end_matches('.')
        .trim_matches('"')
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use dns_proto::{Message, MessageType, Name, OpCode, Query, RecordType};

    use super::compare_answer;
    use crate::model::{Entry, EntryFlags, RecordLine, Reply};

    #[test]
    fn compares_semantic_message_fields() {
        let name = Name::from_ascii("www.example.com.").expect("name");
        let mut actual = Message::new(7, MessageType::Response, OpCode::Query);
        actual.queries.push(Query::query(name, RecordType::A));
        let entry = Entry {
            replies: vec![Reply {
                flags: EntryFlags {
                    qr: true,
                    ..EntryFlags::default()
                },
                question: vec![RecordLine {
                    owner: "www.example.com.".to_owned(),
                    class: "IN".to_owned(),
                    rtype: "A".to_owned(),
                    ..RecordLine::default()
                }],
                ..Reply::default()
            }],
            ..Entry::default()
        };
        assert!(compare_answer(&entry, &actual, &HashMap::new()).is_empty());
    }

    #[test]
    fn reports_response_code_mismatches() {
        let actual = Message::new(7, MessageType::Response, OpCode::Query);
        let entry = Entry {
            replies: vec![Reply {
                rcode: dns_proto::ResponseCode::NXDomain,
                ..Reply::default()
            }],
            ..Entry::default()
        };
        let problems = compare_answer(&entry, &actual, &HashMap::new());
        assert!(problems.iter().any(|problem| problem.starts_with("rcode:")));
    }

    #[test]
    fn compares_all_sections_flags_and_address_aliases() {
        use std::net::{IpAddr, Ipv4Addr};

        use dns_proto::{RData, Record};

        let name = Name::from_ascii("www.example.com.").expect("name");
        let mut actual = Message::new(7, MessageType::Response, OpCode::Query);
        actual.metadata.authoritative = true;
        actual.metadata.truncation = true;
        actual.metadata.recursion_desired = true;
        actual.metadata.recursion_available = true;
        actual.metadata.authentic_data = true;
        actual.metadata.checking_disabled = true;
        actual
            .queries
            .push(Query::query(name.clone(), RecordType::A));
        for section in [
            &mut actual.answers,
            &mut actual.authorities,
            &mut actual.additionals,
        ] {
            section.push(Record::from_rdata(
                name.clone(),
                60,
                RData::A(Ipv4Addr::new(192, 0, 2, 1).into()),
            ));
        }
        let aliases = HashMap::from([(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        )]);
        let record_line = RecordLine {
            owner: "WWW.EXAMPLE.COM".to_owned(),
            ttl: None,
            class: "in".to_owned(),
            rtype: "a".to_owned(),
            rdata: vec!["127.0.0.1".to_owned()],
        };
        let entry = Entry {
            replies: vec![Reply {
                flags: crate::model::EntryFlags {
                    qr: true,
                    aa: true,
                    tc: true,
                    rd: true,
                    ra: true,
                    ad: true,
                    cd: true,
                },
                question: vec![RecordLine {
                    rdata: Vec::new(),
                    ..record_line.clone()
                }],
                answer: vec![record_line.clone()],
                authority: vec![record_line.clone()],
                additional: vec![record_line],
                ..Reply::default()
            }],
            ..Entry::default()
        };

        assert!(compare_answer(&entry, &actual, &aliases).is_empty());

        let mut mismatched = entry.clone();
        mismatched.replies[0].answer[0].rdata = vec!["192.0.2.9".to_owned()];
        let problems = compare_answer(&mismatched, &actual, &aliases);
        assert!(
            problems
                .iter()
                .any(|problem| problem.starts_with("answer:"))
        );
    }

    #[test]
    fn reports_every_asserted_flag_mismatch() {
        let actual = Message::new(7, MessageType::Query, OpCode::Query);
        let entry = Entry {
            replies: vec![Reply {
                flags: EntryFlags {
                    qr: true,
                    aa: true,
                    tc: true,
                    rd: true,
                    ra: true,
                    ad: true,
                    cd: true,
                },
                ..Reply::default()
            }],
            ..Entry::default()
        };

        let problems = compare_answer(&entry, &actual, &HashMap::new());
        for expected in [
            "QR flag: expected response",
            "AA flag: expected authoritative answer",
            "TC flag: expected truncated answer",
            "RD flag: expected recursion desired",
            "RA flag: expected recursion available",
            "AD flag: expected authentic data",
            "CD flag: expected checking disabled",
        ] {
            assert!(
                problems.iter().any(|problem| problem == expected),
                "{expected} missing from {problems:?}"
            );
        }
    }

    #[test]
    fn reports_an_entry_without_a_reply() {
        let actual = Message::new(7, MessageType::Response, OpCode::Query);
        assert_eq!(
            compare_answer(&Entry::default(), &actual, &HashMap::new()),
            vec!["entry has no reply".to_owned()]
        );
    }
}
