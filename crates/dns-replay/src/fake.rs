//! Loopback fake authoritative servers driven by replay ranges.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;

use dns_iter::IteratorConfig;
use dns_proto::{
    DNSClass, Edns, Message, MessageType, Name, OpCode, Query, RData, Record, RecordType, decode,
    encode,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;

use crate::error::ReplayError;
use crate::model::{Entry, Range, RecordLine, Reply, Scenario};

/// One upstream query observed by the fake network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryLog {
    /// Replay address of the server that received the query.
    pub address: IpAddr,
    /// Queried owner name.
    pub name: String,
    /// Queried record type.
    pub rtype: String,
    /// Queried class.
    pub class: String,
}

/// Shared state used by every fake server in a scenario.
#[derive(Debug, Default)]
pub struct FakeNetworkState {
    current_time: Mutex<u64>,
    queries: Mutex<Vec<QueryLog>>,
}

impl FakeNetworkState {
    /// Return the simulated time used to select active ranges.
    pub async fn time(&self) -> u64 {
        *self.current_time.lock().await
    }

    /// Set the simulated time used to select active ranges.
    pub async fn set_time(&self, time: u64) {
        *self.current_time.lock().await = time;
    }

    /// Return every upstream query observed so far.
    pub async fn queries(&self) -> Vec<QueryLog> {
        self.queries.lock().await.clone()
    }

    async fn record(&self, log: QueryLog) {
        self.queries.lock().await.push(log);
    }
}

/// Loopback address mapping and shared UDP/TCP port for one scenario.
#[derive(Debug, Clone)]
pub struct AddressMap {
    aliases: HashMap<IpAddr, IpAddr>,
    reverse: HashMap<IpAddr, IpAddr>,
    port: u16,
    root: IpAddr,
}

impl AddressMap {
    /// Return the replay address used as the pinned root server.
    #[must_use]
    pub fn root(&self) -> IpAddr {
        self.root
    }

    /// Return the loopback address standing in for a replay address.
    #[must_use]
    pub fn local(&self, address: IpAddr) -> Option<IpAddr> {
        self.aliases.get(&address).copied()
    }

    /// Return the shared fake-server port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Return aliases from loopback addresses back to replay addresses.
    #[must_use]
    pub fn reverse(&self) -> &HashMap<IpAddr, IpAddr> {
        &self.reverse
    }

    /// Return the socket address the resolver should use as its root server.
    #[must_use]
    pub fn root_socket(&self) -> SocketAddr {
        SocketAddr::new(
            self.local(self.root)
                .expect("pinned root address must be present in the alias map"),
            self.port,
        )
    }
}

/// Running fake servers for one scenario.
pub struct FakeNetwork {
    map: AddressMap,
    state: Arc<FakeNetworkState>,
    shutdown: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl FakeNetwork {
    /// Bind loopback sockets and start serving the scenario's ranges.
    pub async fn start(scenario: &Scenario) -> Result<Self, ReplayError> {
        let originals = unique_addresses(scenario)?;
        if originals.len() > 253 {
            return Err(ReplayError::Scenario {
                scenario: scenario.name.clone(),
                message: "too many server addresses for 127.0.0.0/8 aliases".to_owned(),
            });
        }
        if originals.is_empty() {
            return Err(ReplayError::Scenario {
                scenario: scenario.name.clone(),
                message: "scenario has no server addresses".to_owned(),
            });
        }
        let locals = (1..=originals.len())
            .map(|index| IpAddr::V4(Ipv4Addr::new(127, 0, 0, index as u8)))
            .collect::<Vec<_>>();
        let mut udp_sockets = Vec::with_capacity(originals.len());
        let first = UdpSocket::bind(SocketAddr::new(locals[0], 0)).await?;
        let port = first.local_addr()?.port();
        udp_sockets.push(first);
        for local in locals.iter().skip(1) {
            udp_sockets.push(UdpSocket::bind(SocketAddr::new(*local, port)).await?);
        }
        let mut tcp_listeners = Vec::with_capacity(originals.len());
        for local in &locals {
            tcp_listeners.push(TcpListener::bind(SocketAddr::new(*local, port)).await?);
        }

        let aliases = originals
            .iter()
            .zip(locals.iter())
            .map(|(original, local)| (*original, *local))
            .collect::<HashMap<_, _>>();
        let reverse = aliases.iter().map(|(a, b)| (*b, *a)).collect();
        let map = AddressMap {
            aliases,
            reverse,
            port,
            root: root_address(scenario),
        };
        let state = Arc::new(FakeNetworkState::default());
        let (shutdown, receiver) = watch::channel(false);
        let mut tasks = Vec::with_capacity(originals.len() * 2);
        for (original, socket) in originals.iter().zip(udp_sockets) {
            let ranges = scenario
                .ranges
                .iter()
                .filter(|range| range.address == Some(*original))
                .cloned()
                .collect::<Vec<_>>();
            tasks.push(tokio::spawn(serve_udp(
                *original,
                socket,
                ranges,
                map.clone(),
                Arc::clone(&state),
                receiver.clone(),
            )));
        }
        for (original, listener) in originals.iter().zip(tcp_listeners) {
            let ranges = scenario
                .ranges
                .iter()
                .filter(|range| range.address == Some(*original))
                .cloned()
                .collect::<Vec<_>>();
            tasks.push(tokio::spawn(serve_tcp(
                *original,
                listener,
                ranges,
                map.clone(),
                Arc::clone(&state),
                receiver.clone(),
            )));
        }
        Ok(Self {
            map,
            state,
            shutdown,
            tasks,
        })
    }

    /// Return the address map used by this fake network.
    #[must_use]
    pub fn map(&self) -> &AddressMap {
        &self.map
    }

    /// Return the shared state used by this fake network.
    #[must_use]
    pub fn state(&self) -> &Arc<FakeNetworkState> {
        &self.state
    }

    /// Stop all fake server tasks.
    pub async fn stop(mut self) {
        let _ = self.shutdown.send(true);
        for task in &mut self.tasks {
            task.abort();
        }
    }
}

/// Build resolver configuration pointing at the fake root server.
#[must_use]
pub fn resolver_config(map: &AddressMap) -> IteratorConfig {
    IteratorConfig {
        root_servers: Some(vec![map.root_socket()]),
        nameserver_port: map.port(),
        case_randomization: false,
        qname_minimization: false,
        cookies: false,
        allow_ipv6: false,
        do_not_query: Vec::new(),
        ..IteratorConfig::default()
    }
}

fn unique_addresses(scenario: &Scenario) -> Result<Vec<IpAddr>, ReplayError> {
    let mut addresses = Vec::new();
    for range in &scenario.ranges {
        let Some(address) = range.address else {
            continue;
        };
        if !matches!(address, IpAddr::V4(_)) {
            return Err(ReplayError::Scenario {
                scenario: scenario.name.clone(),
                message: format!("IPv6 replay address {address} is not supported"),
            });
        }
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    if addresses.is_empty() {
        return Err(ReplayError::Scenario {
            scenario: scenario.name.clone(),
            message: "no RANGE ADDRESS directives".to_owned(),
        });
    }
    Ok(addresses)
}

fn root_address(scenario: &Scenario) -> IpAddr {
    scenario
        .ranges
        .iter()
        .find(|range| {
            range.entries.iter().any(|entry| {
                entry.first_reply().is_some_and(|reply| {
                    reply
                        .question
                        .first()
                        .is_some_and(|question| question.owner == ".")
                })
            })
        })
        .and_then(|range| range.address)
        .or_else(|| scenario.ranges.first().and_then(|range| range.address))
        .expect("unique_addresses rejects scenarios without ranges")
}

async fn serve_udp(
    address: IpAddr,
    socket: UdpSocket,
    ranges: Vec<Range>,
    map: AddressMap,
    state: Arc<FakeNetworkState>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut buffer = [0_u8; 4096];
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            received = socket.recv_from(&mut buffer) => {
                let Ok((length, peer)) = received else { break; };
                let Some(response) = response_for(
                    &buffer[..length], address, &ranges, &map, &state, false,
                ).await else { continue; };
                if socket.send_to(&response, peer).await.is_err() {
                    break;
                }
            }
        }
    }
}

async fn serve_tcp(
    address: IpAddr,
    listener: TcpListener,
    ranges: Vec<Range>,
    map: AddressMap,
    state: Arc<FakeNetworkState>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            accepted = listener.accept() => {
                let Ok((mut stream, _)) = accepted else { break; };
                while let Ok(length) = stream.read_u16().await {
                    let mut buffer = vec![0_u8; usize::from(length)];
                    if stream.read_exact(&mut buffer).await.is_err() {
                        break;
                    }
                    let Some(response) = response_for(
                        &buffer, address, &ranges, &map, &state, true,
                    ).await else { break; };
                    let length = u16::try_from(response.len()).unwrap_or(u16::MAX);
                    if stream.write_all(&length.to_be_bytes()).await.is_err()
                        || stream.write_all(&response).await.is_err()
                    {
                        break;
                    }
                }
            }
        }
    }
}

async fn response_for(
    wire: &[u8],
    address: IpAddr,
    ranges: &[Range],
    map: &AddressMap,
    state: &FakeNetworkState,
    tcp: bool,
) -> Option<Vec<u8>> {
    let query = decode(wire).ok()?;
    state
        .record(QueryLog {
            address,
            name: query
                .queries
                .first()
                .map_or_default(|entry| entry.name().to_string()),
            rtype: query
                .queries
                .first()
                .map_or_default(|entry| entry.query_type().to_string()),
            class: query
                .queries
                .first()
                .map_or_default(|entry| entry.query_class().to_string()),
        })
        .await;
    let time = state.time().await;
    for range in ranges {
        if time < range.start || time > range.end {
            continue;
        }
        for entry in &range.entries {
            if !entry_matches(entry, &query) {
                continue;
            }
            let reply = select_reply(entry, tcp)?;
            return encode(&build_response(&query, reply, &entry.adjusts, map).ok()?).ok();
        }
    }
    None
}

fn select_reply(entry: &Entry, tcp: bool) -> Option<&Reply> {
    if tcp {
        entry
            .replies
            .iter()
            .find(|reply| !reply.flags.tc)
            .or_else(|| entry.replies.first())
    } else {
        entry.replies.first()
    }
}

fn entry_matches(entry: &Entry, query: &Message) -> bool {
    let Some(question) = entry.first_reply().and_then(|reply| reply.question.first()) else {
        return true;
    };
    let Some(query_question) = query.queries.first() else {
        return false;
    };
    let matches = entry.matches.iter().map(String::as_str).collect::<Vec<_>>();
    if matches.contains(&"all") {
        return true;
    }
    let check_name =
        matches.contains(&"qname") || matches.contains(&"subdomain") || matches.is_empty();
    if check_name && !name_matches(&question.owner, query_question.name(), &matches) {
        return false;
    }
    if (matches.contains(&"qtype") || matches.is_empty())
        && !question
            .rtype
            .eq_ignore_ascii_case(&query_question.query_type().to_string())
    {
        return false;
    }
    if matches.contains(&"qclass")
        && !question
            .class
            .eq_ignore_ascii_case(&query_question.query_class().to_string())
    {
        return false;
    }
    true
}

fn name_matches(expected: &str, actual: &Name, matches: &[&str]) -> bool {
    let expected = expected.trim_end_matches('.').to_ascii_lowercase();
    let actual = actual
        .to_string()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if actual == expected {
        return true;
    }
    matches.contains(&"subdomain") && actual.ends_with(&format!(".{expected}"))
}

fn build_response(
    query: &Message,
    reply: &Reply,
    adjusts: &[String],
    map: &AddressMap,
) -> Result<Message, ReplayError> {
    let mut response = Message::new(
        query.metadata.id,
        MessageType::Response,
        parse_op_code(&reply.op_code),
    );
    response.metadata.response_code = reply.rcode;
    response.metadata.authoritative = reply.flags.aa;
    response.metadata.truncation = reply.flags.tc;
    response.metadata.recursion_desired = reply.flags.rd;
    response.metadata.recursion_available = reply.flags.ra;
    response.metadata.authentic_data = reply.flags.ad;
    response.metadata.checking_disabled = reply.flags.cd;
    if query.edns.is_some() {
        response.edns = Some(Edns::new());
    }
    let copy_query = adjusts.iter().any(|adjust| adjust == "copy_query");
    let question = if copy_query {
        query.queries.first().cloned()
    } else {
        match reply.question.first() {
            Some(line) => Some(build_query(line)?),
            None => query.queries.first().cloned(),
        }
    };
    if let Some(question) = question {
        response.queries.push(question);
    }
    for (line, section) in reply
        .answer
        .iter()
        .map(|line| (line, 0))
        .chain(reply.authority.iter().map(|line| (line, 1)))
        .chain(reply.additional.iter().map(|line| (line, 2)))
    {
        let record = build_record(line, map)?;
        match section {
            0 => response.add_answer(record),
            1 => response.add_authority(record),
            _ => response.add_additional(record),
        };
    }
    Ok(response)
}

fn build_query(line: &RecordLine) -> Result<Query, ReplayError> {
    let name = parse_name(&line.owner)?;
    let rtype = parse_record_type(&line.rtype)?;
    let mut query = Query::query(name, rtype);
    query.set_query_class(parse_class(&line.class)?);
    Ok(query)
}

fn build_record(line: &RecordLine, map: &AddressMap) -> Result<Record, ReplayError> {
    let name = parse_name(&line.owner)?;
    let rtype = parse_record_type(&line.rtype)?;
    let class = parse_class(&line.class)?;
    let mut rdata_tokens = line.rdata.clone();
    if let Some(address) = rdata_tokens
        .first()
        .and_then(|token| token.parse::<IpAddr>().ok())
        && let Some(local) = map.local(address)
    {
        rdata_tokens[0] = local.to_string();
    }
    let data = RData::try_from_str(rtype, &rdata_tokens.join(" "))
        .map_err(|error| ReplayError::Message(error.to_string()))?;
    let mut record = Record::from_rdata(name, line.ttl.unwrap_or(3600), data);
    record.dns_class = class;
    Ok(record)
}

fn parse_name(value: &str) -> Result<Name, ReplayError> {
    Name::from_ascii(value).map_err(|error| ReplayError::Message(error.to_string()))
}

fn parse_record_type(value: &str) -> Result<RecordType, ReplayError> {
    RecordType::from_str(&value.to_ascii_uppercase())
        .map_err(|error| ReplayError::Message(error.to_string()))
}

fn parse_class(value: &str) -> Result<DNSClass, ReplayError> {
    DNSClass::from_str(&value.to_ascii_uppercase())
        .map_err(|error| ReplayError::Message(error.to_string()))
}

fn parse_op_code(value: &str) -> OpCode {
    match value.to_ascii_uppercase().as_str() {
        "STATUS" => OpCode::Status,
        "NOTIFY" => OpCode::Notify,
        "UPDATE" => OpCode::Update,
        _ => OpCode::Query,
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use dns_proto::{
        Edns, Message, MessageType, Name, OpCode, Query as DnsQuery, RecordType, ResponseCode,
        decode, encode,
    };

    use super::{
        AddressMap, Entry, FakeNetwork, FakeNetworkState, Range, RecordLine, Reply, Scenario,
        build_query, build_record, build_response, entry_matches, name_matches, parse_op_code,
        resolver_config, response_for, root_address, select_reply, serve_tcp, unique_addresses,
    };
    use crate::model::EntryFlags;

    fn root() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(193, 0, 14, 129))
    }

    fn map() -> AddressMap {
        let alias = IpAddr::V4(Ipv4Addr::LOCALHOST);
        AddressMap {
            aliases: std::collections::HashMap::from([(root(), alias)]),
            reverse: std::collections::HashMap::from([(alias, root())]),
            port: 5300,
            root: root(),
        }
    }

    fn query() -> Message {
        let mut message = Message::new(0x1234, MessageType::Query, OpCode::Query);
        message.add_query(DnsQuery::query(
            Name::from_ascii("www.example.com.").expect("name"),
            RecordType::A,
        ));
        message
    }

    fn expected_entry(matches: &[&str], owner: &str, rtype: &str, class: &str) -> Entry {
        Entry {
            matches: matches.iter().map(|token| (*token).to_owned()).collect(),
            replies: vec![Reply {
                question: vec![RecordLine {
                    owner: owner.to_owned(),
                    rtype: rtype.to_owned(),
                    class: class.to_owned(),
                    ..RecordLine::default()
                }],
                ..Reply::default()
            }],
            ..Entry::default()
        }
    }

    fn scenario() -> Scenario {
        Scenario {
            name: "loopback".to_owned(),
            ranges: vec![Range {
                start: 0,
                end: 100,
                address: Some(root()),
                entries: vec![Entry {
                    matches: vec!["all".to_owned()],
                    replies: vec![Reply {
                        rcode: ResponseCode::NoError,
                        flags: EntryFlags {
                            qr: true,
                            aa: true,
                            ..EntryFlags::default()
                        },
                        question: vec![RecordLine {
                            owner: "example.com.".to_owned(),
                            class: "IN".to_owned(),
                            rtype: "A".to_owned(),
                            ..RecordLine::default()
                        }],
                        answer: vec![RecordLine {
                            owner: "example.com.".to_owned(),
                            ttl: Some(60),
                            class: "IN".to_owned(),
                            rtype: "A".to_owned(),
                            rdata: vec!["192.0.2.1".to_owned()],
                        }],
                        ..Reply::default()
                    }],
                    ..Entry::default()
                }],
            }],
            steps: Vec::new(),
        }
    }

    #[test]
    fn maps_replay_opcodes() {
        assert_eq!(parse_op_code("NOTIFY"), OpCode::Notify);
        assert_eq!(parse_op_code("STATUS"), OpCode::Status);
        assert_eq!(parse_op_code("update"), OpCode::Update);
        assert_eq!(parse_op_code(""), OpCode::Query);
    }

    #[test]
    fn rejects_unsupported_address_layouts_and_deduplicates() {
        let mut no_addresses = scenario();
        no_addresses.ranges[0].address = None;
        assert!(unique_addresses(&no_addresses).is_err());

        let mut ipv6 = scenario();
        ipv6.ranges[0].address = Some("2001:db8::1".parse().expect("address"));
        assert!(unique_addresses(&ipv6).is_err());

        let mut duplicated = scenario();
        duplicated.ranges.push(duplicated.ranges[0].clone());
        assert_eq!(unique_addresses(&duplicated).expect("unique"), vec![root()]);
    }

    #[test]
    fn root_address_prefers_the_root_hint() {
        let mut candidate = scenario();
        candidate.ranges[0].address = Some("192.0.2.53".parse().expect("address"));
        let mut root_range = scenario();
        root_range.ranges[0].address = Some(root());
        root_range.ranges[0].entries[0].replies[0].question[0].owner = ".".to_owned();
        candidate.ranges.push(root_range.ranges[0].clone());

        assert_eq!(root_address(&candidate), root());
        assert_eq!(root_address(&scenario()), root());
    }

    #[test]
    fn address_map_exposes_loopback_aliases() {
        let map = map();
        assert_eq!(map.root(), root());
        assert_eq!(map.local(root()), Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert_eq!(map.local("192.0.2.1".parse().expect("address")), None);
        assert_eq!(map.port(), 5300);
        assert_eq!(
            map.reverse().get(&IpAddr::V4(Ipv4Addr::LOCALHOST)),
            Some(&root())
        );
        assert_eq!(map.root_socket().ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(map.root_socket().port(), 5300);
    }

    #[test]
    fn resolver_config_targets_the_fake_root() {
        let config = resolver_config(&map());
        assert_eq!(config.root_servers, Some(vec![map().root_socket()]));
        assert_eq!(config.nameserver_port, 5300);
        assert!(!config.case_randomization);
        assert!(!config.qname_minimization);
        assert!(!config.cookies);
        assert!(!config.allow_ipv6);
    }

    #[test]
    fn entry_matches_respects_match_tokens() {
        let message = query();
        let question = &message.queries[0];

        assert!(entry_matches(&Entry::default(), &message));
        assert!(entry_matches(
            &expected_entry(&["all"], "wrong.example.", "AAAA", "CH"),
            &message
        ));
        assert!(entry_matches(
            &expected_entry(&[], "WWW.EXAMPLE.COM", "a", "in"),
            &message
        ));
        assert!(entry_matches(
            &expected_entry(&["qname", "qtype", "qclass"], "www.example.com.", "A", "IN"),
            &message
        ));
        assert!(!entry_matches(
            &expected_entry(&[], "other.example.", "A", "IN"),
            &message
        ));
        assert!(!entry_matches(
            &expected_entry(&[], "www.example.com.", "AAAA", "IN"),
            &message
        ));
        assert!(!entry_matches(
            &expected_entry(&["qclass"], "www.example.com.", "A", "CH"),
            &message
        ));
        assert!(entry_matches(
            &expected_entry(&["subdomain"], "example.com.", "A", "IN"),
            &message
        ));
        assert!(!entry_matches(
            &expected_entry(&["subdomain"], "example.org.", "A", "IN"),
            &message
        ));
        assert!(name_matches(
            "www.example.com.",
            question.name(),
            &["subdomain"]
        ));
    }

    #[test]
    fn tcp_selects_the_first_untruncated_reply() {
        let mut entry = expected_entry(&[], "example.com.", "A", "IN");
        entry.replies[0].flags.tc = true;
        entry.replies.push(Reply::default());
        assert!(!select_reply(&entry, true).expect("tcp reply").flags.tc);
        assert!(select_reply(&entry, false).expect("udp reply").flags.tc);

        entry.replies.pop();
        assert!(select_reply(&entry, true).expect("fallback reply").flags.tc);
    }

    #[test]
    fn builds_response_with_flags_edns_aliases_and_copy_query() {
        let mut message = query();
        message.edns = Some(Edns::new());
        let reply = Reply {
            rcode: ResponseCode::ServFail,
            op_code: "STATUS".to_owned(),
            flags: EntryFlags {
                qr: true,
                aa: true,
                tc: true,
                rd: true,
                ra: true,
                ad: true,
                cd: true,
            },
            question: vec![RecordLine {
                owner: "example.com.".to_owned(),
                class: "IN".to_owned(),
                rtype: "A".to_owned(),
                ..RecordLine::default()
            }],
            answer: vec![RecordLine {
                owner: "example.com.".to_owned(),
                ttl: Some(42),
                class: "IN".to_owned(),
                rtype: "A".to_owned(),
                rdata: vec![root().to_string()],
            }],
            ..Reply::default()
        };

        let response =
            build_response(&message, &reply, &["copy_query".to_owned()], &map()).expect("build");
        assert_eq!(response.metadata.id, 0x1234);
        assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(response.metadata.op_code, OpCode::Status);
        assert!(response.metadata.authoritative);
        assert!(response.metadata.truncation);
        assert!(response.metadata.recursion_desired);
        assert!(response.metadata.recursion_available);
        assert!(response.metadata.authentic_data);
        assert!(response.metadata.checking_disabled);
        assert!(response.edns.is_some());
        assert_eq!(response.queries[0].name().to_string(), "www.example.com.");
        assert_eq!(response.answers[0].ttl, 42);
        assert_eq!(response.answers[0].data.to_string(), "127.0.0.1");

        let without_copy = build_response(&message, &reply, &[], &map()).expect("build");
        assert_eq!(without_copy.queries[0].name().to_string(), "example.com.");

        let without_edns = build_response(&query(), &reply, &[], &map()).expect("build");
        assert!(without_edns.edns.is_none());
    }

    #[test]
    fn rejects_invalid_record_lines() {
        let map = map();
        let bad_name = RecordLine {
            owner: format!("{}.example.", "a".repeat(64)),
            class: "IN".to_owned(),
            rtype: "A".to_owned(),
            ..RecordLine::default()
        };
        assert!(build_query(&bad_name).is_err());
        assert!(build_record(&bad_name, &map).is_err());

        let bad_type = RecordLine {
            owner: "example.".to_owned(),
            class: "IN".to_owned(),
            rtype: "BOGUS".to_owned(),
            ..RecordLine::default()
        };
        assert!(build_query(&bad_type).is_err());

        let bad_class = RecordLine {
            owner: "example.".to_owned(),
            class: "BOGUS".to_owned(),
            rtype: "A".to_owned(),
            ..RecordLine::default()
        };
        assert!(build_query(&bad_class).is_err());

        let bad_rdata = RecordLine {
            owner: "example.".to_owned(),
            class: "IN".to_owned(),
            rtype: "A".to_owned(),
            rdata: vec!["not-an-address".to_owned()],
            ..RecordLine::default()
        };
        assert!(build_record(&bad_rdata, &map).is_err());
    }

    #[tokio::test]
    async fn response_for_honors_ranges_and_logs_queries() {
        let state = FakeNetworkState::default();
        let ranges = scenario().ranges;
        let wire = encode(&query()).expect("encode query");

        let response = response_for(&wire, root(), &ranges, &map(), &state, false)
            .await
            .expect("response");
        assert_eq!(decode(&response).expect("decode").queries.len(), 1);
        let logged = state.queries().await;
        assert_eq!(logged.len(), 1);
        assert_eq!(logged[0].name, "www.example.com.");
        assert_eq!(logged[0].rtype, "A");
        assert_eq!(logged[0].class, "IN");
        assert_eq!(logged[0].address, root());

        assert!(
            response_for(&wire, root(), &ranges, &map(), &state, true)
                .await
                .is_some()
        );
        state.set_time(200).await;
        assert_eq!(state.time().await, 200);
        assert!(
            response_for(&wire, root(), &ranges, &map(), &state, false)
                .await
                .is_none()
        );
        assert!(
            response_for(&[0xff; 4], root(), &ranges, &map(), &state, false)
                .await
                .is_none()
        );
        assert_eq!(state.queries().await.len(), 3);
    }

    #[tokio::test]
    async fn fake_network_serves_udp_and_tcp() {
        use std::time::Duration;

        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let scenario = scenario();
        let network = FakeNetwork::start(&scenario).await.expect("start");
        let server = network.map().root_socket();
        let wire = encode(&query()).expect("encode query");

        let client = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind udp");
        client.send_to(&wire, server).await.expect("send udp");
        let mut buffer = [0u8; 512];
        let (length, _) =
            tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
                .await
                .expect("udp response timeout")
                .expect("recv udp");
        let answer = decode(&buffer[..length]).expect("decode udp response");
        assert_eq!(answer.answers[0].ttl, 60);
        assert_eq!(answer.answers[0].data.to_string(), "192.0.2.1");

        let mut stream = tokio::net::TcpStream::connect(server)
            .await
            .expect("connect tcp");
        stream
            .write_all(&(wire.len() as u16).to_be_bytes())
            .await
            .expect("write length");
        stream.write_all(&wire).await.expect("write tcp query");
        let mut length = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut length))
            .await
            .expect("tcp length timeout")
            .expect("read length");
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(length))];
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut body))
            .await
            .expect("tcp body timeout")
            .expect("read tcp response");
        assert_eq!(
            decode(&body).expect("decode tcp response").metadata.id,
            0x1234
        );

        drop(stream);
        network.stop().await;
    }

    #[tokio::test]
    async fn rejects_more_than_253_replay_addresses() {
        let mut scenario = scenario();
        scenario.ranges = (1u16..255)
            .map(|index| Range {
                start: 0,
                end: 100,
                address: Some(IpAddr::V4(Ipv4Addr::new(10, 0, index as u8, 1))),
                entries: Vec::new(),
            })
            .collect();

        let error = FakeNetwork::start(&scenario)
            .await
            .err()
            .expect("too many addresses");
        assert!(error.to_string().contains("too many server addresses"));
    }

    #[tokio::test]
    async fn udp_servers_ignore_undecodable_queries() {
        let network = FakeNetwork::start(&scenario()).await.expect("start");
        let server = network.map().root_socket();
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind udp");

        client
            .send_to(&[0xff; 4], server)
            .await
            .expect("send malformed query");
        client
            .send_to(&encode(&query()).expect("encode query"), server)
            .await
            .expect("send valid query");
        let mut buffer = [0_u8; 512];
        let (length, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.recv_from(&mut buffer),
        )
        .await
        .expect("udp response timeout")
        .expect("recv udp");

        assert_eq!(
            decode(&buffer[..length]).expect("decode").metadata.id,
            0x1234
        );
        assert_eq!(network.state().queries().await.len(), 1);
        network.stop().await;
    }

    #[tokio::test]
    async fn tcp_servers_recover_from_truncated_and_undecodable_queries() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let network = FakeNetwork::start(&scenario()).await.expect("start");
        let server = network.map().root_socket();
        let wire = encode(&query()).expect("encode query");

        let mut truncated = tokio::net::TcpStream::connect(server)
            .await
            .expect("connect truncated");
        truncated
            .write_all(&8_u16.to_be_bytes())
            .await
            .expect("write truncated length");
        drop(truncated);

        let mut malformed = tokio::net::TcpStream::connect(server)
            .await
            .expect("connect malformed");
        malformed
            .write_all(&4_u16.to_be_bytes())
            .await
            .expect("write malformed length");
        malformed
            .write_all(&[0xff; 4])
            .await
            .expect("write malformed query");
        drop(malformed);

        let mut stream = tokio::net::TcpStream::connect(server)
            .await
            .expect("connect valid");
        stream
            .write_all(&(wire.len() as u16).to_be_bytes())
            .await
            .expect("write length");
        stream.write_all(&wire).await.expect("write query");
        let mut length = [0_u8; 2];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            stream.read_exact(&mut length),
        )
        .await
        .expect("tcp length timeout")
        .expect("read length");
        let mut body = vec![0_u8; usize::from(u16::from_be_bytes(length))];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            stream.read_exact(&mut body),
        )
        .await
        .expect("tcp body timeout")
        .expect("read response");

        assert_eq!(
            decode(&body).expect("decode tcp response").metadata.id,
            0x1234
        );
        drop(stream);
        network.stop().await;
    }

    #[tokio::test]
    async fn ranges_outside_the_simulated_time_are_skipped() {
        let state = FakeNetworkState::default();
        let mut ranges = scenario().ranges;
        ranges[0].start = 1000;
        ranges[0].end = 2000;
        let wire = encode(&query()).expect("encode query");

        assert!(
            response_for(&wire, root(), &ranges, &map(), &state, false)
                .await
                .is_none()
        );
    }

    #[test]
    fn entries_and_responses_without_questions_are_supported() {
        let empty = Message::new(0x1234, MessageType::Query, OpCode::Query);
        let entry = expected_entry(&[], "example.com.", "A", "IN");

        assert!(!entry_matches(&entry, &empty));
        let response = build_response(&empty, &Reply::default(), &[], &map()).expect("build");
        assert!(response.queries.is_empty());
    }

    #[tokio::test]
    async fn response_for_skips_entries_that_do_not_match() {
        let mut ranges = scenario().ranges;
        ranges[0].entries = vec![expected_entry(&[], "other.test.", "A", "IN")];
        let wire = encode(&query()).expect("encode query");

        assert!(
            response_for(
                &wire,
                root(),
                &ranges,
                &map(),
                &FakeNetworkState::default(),
                false,
            )
            .await
            .is_none()
        );
    }

    async fn start_tcp_server(
        ranges: Vec<Range>,
    ) -> (
        std::net::SocketAddr,
        tokio::sync::watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind tcp");
        let address = listener.local_addr().expect("local address");
        let (shutdown, receiver) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(serve_tcp(
            root(),
            listener,
            ranges,
            map(),
            std::sync::Arc::new(FakeNetworkState::default()),
            receiver,
        ));
        (address, shutdown, task)
    }

    #[tokio::test]
    async fn tcp_server_stops_when_a_client_closes_without_a_length() {
        let (address, shutdown, task) = start_tcp_server(scenario().ranges).await;
        let stream = std::net::TcpStream::connect(address).expect("connect");
        drop(stream);

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        shutdown.send(true).expect("shutdown");
        tokio::time::timeout(std::time::Duration::from_secs(2), task)
            .await
            .expect("join timeout")
            .expect("join");
    }

    #[tokio::test]
    async fn tcp_server_stops_when_the_client_cannot_receive_a_reply() {
        use std::io::Write as _;

        let (address, shutdown, task) = start_tcp_server(scenario().ranges).await;
        let mut stream = std::net::TcpStream::connect(address).expect("connect");
        stream
            .shutdown(std::net::Shutdown::Read)
            .expect("shutdown read");
        let wire = encode(&query()).expect("encode query");
        stream
            .write_all(&(wire.len() as u16).to_be_bytes())
            .expect("write length");
        stream.write_all(&wire).expect("write query");
        drop(stream);

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        shutdown.send(true).expect("shutdown");
        tokio::time::timeout(std::time::Duration::from_secs(2), task)
            .await
            .expect("join timeout")
            .expect("join");
    }

    #[tokio::test]
    async fn tcp_server_stops_when_a_large_response_cannot_be_written() {
        use std::io::Write as _;

        let answers = (0..1_000)
            .map(|index| RecordLine {
                owner: "example.com.".to_owned(),
                ttl: Some(60),
                class: "IN".to_owned(),
                rtype: "A".to_owned(),
                rdata: vec![format!("192.0.2.{}", index % 254 + 1)],
            })
            .collect();
        let mut ranges = scenario().ranges;
        ranges[0].entries[0].replies[0].answer = answers;

        let (address, shutdown, task) = start_tcp_server(ranges).await;
        let mut stream = std::net::TcpStream::connect(address).expect("connect");
        let wire = encode(&query()).expect("encode query");
        stream
            .write_all(&(wire.len() as u16).to_be_bytes())
            .expect("write length");
        stream.write_all(&wire).expect("write query");
        drop(stream);

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        shutdown.send(true).expect("shutdown");
        tokio::time::timeout(std::time::Duration::from_secs(2), task)
            .await
            .expect("join timeout")
            .expect("join");
    }
}
