//! Iterative resolver with 0x20, QNAME minimisation and response scrubbing.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use dns_cache::{InfraCache, RrsetCache};
use dns_client::{HttpsClient, TcpClient, TlsClient, UdpClient};
use dns_dnssec::{CryptoBudget, MAX_NSEC3_ITERATIONS, Security, TrustStore, unix_now};
use dns_proto::{
    CNAME, Edns, Message, MessageType, Name, OpCode, Query, RData, Record, RecordType, ResponseCode,
};
use ipnet::IpNet;
use parking_lot::RwLock;
use rand::Rng;
use tracing::{debug, info, trace, warn};

use crate::ResolveError;
use crate::cookies::CookieJar;
use crate::hints;
use crate::scrub::{self, Referral};
use crate::validate::{ResolveOptions, Resolved, ZoneCache};

const MAX_DEPTH: u32 = 16;
const MAX_CNAME_CHAIN: usize = 8;
const MAX_REFERRAL_ROUNDS: usize = 12;
const MAX_SERVERS_PER_QUERY: usize = 8;
const MAX_QUERIES_PER_RESOLUTION: u32 = 64;
const MAX_NS_ADDRESS_PROBES: usize = 3;

/// Signature verifications allowed for one client query.
///
/// KeyTrap (CVE-2023-50387) lets a zone publish many DNSKEY/RRSIG pairs that
/// share a key tag. A legitimate chain needs a few dozen verifications, so
/// this leaves headroom while bounding the CPU one query can consume.
const MAX_CRYPTO_OPS_PER_RESOLUTION: u32 = 512;
const UDP_TIMEOUT: Duration = Duration::from_secs(2);
const TCP_TIMEOUT: Duration = Duration::from_secs(3);
const RESOLUTION_TIMEOUT: Duration = Duration::from_secs(10);
const ROOT_PRIME_TIMEOUT: Duration = Duration::from_secs(5);
const ROOT_PRIME_INTERVAL: Duration = Duration::from_secs(3600);
const ROOT_PRIME_RETRY: Duration = Duration::from_secs(60);
/// Servers whose RTT falls in the same bucket are shuffled on every query.
const RTT_BUCKET_MS: u128 = 10;

static LOCAL_DOMAINS: OnceLock<HashSet<Name>> = OnceLock::new();
static LOCAL_FORWARD_NETS: OnceLock<Vec<IpNet>> = OnceLock::new();

/// Whether a name belongs to a built-in local or private-reverse namespace.
fn is_local_name(name: &Name) -> bool {
    let domains = LOCAL_DOMAINS.get_or_init(|| {
        dns_config::local_domains()
            .into_iter()
            .collect::<HashSet<_>>()
    });
    let mut suffix = name.clone();
    loop {
        if domains.contains(&suffix) {
            return true;
        }
        if suffix.is_root() {
            return false;
        }
        suffix = suffix.base_name();
    }
}

/// Networks that are safe to use as a forwarder for local names.
fn local_forward_nets() -> &'static [IpNet] {
    LOCAL_FORWARD_NETS.get_or_init(|| {
        [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "::1/128",
            "fc00::/7",
            "fe80::/10",
        ]
        .iter()
        .map(|network| {
            network
                .parse()
                .expect("static local forward network is valid")
        })
        .collect()
    })
}

/// A zone whose queries are sent to recursive forwarders instead of being
/// resolved iteratively.
#[derive(Clone, Debug)]
pub struct ForwardZone {
    /// Zone apex. Use the root name for a global forwarder.
    pub zone: Name,
    /// Recursive resolvers to ask.
    pub servers: Vec<ForwardServer>,
    /// Fall back to iterative resolution when every forwarder fails.
    pub forward_first: bool,
    /// Resolve iteratively first and use the forwarders only when iteration
    /// fails with a reachability error.
    pub forward_fallback: bool,
}

/// Whether a resolution error means the network could not reach authoritative
/// servers.
///
/// Negative answers (`NXDOMAIN`, NODATA) and DNSSEC verdicts are returned as
/// data, never as these errors, so a `forward_fallback` zone cannot override an
/// authoritative answer or a validation failure.
fn is_reachability_error(error: &ResolveError) -> bool {
    matches!(
        error,
        ResolveError::NoNameservers | ResolveError::Timeout | ResolveError::Io(_)
    )
}

/// A zone whose queries are resolved iteratively starting from the listed
/// authoritative servers instead of from the root.
#[derive(Clone, Debug)]
pub struct StubZone {
    /// Zone apex.
    pub zone: Name,
    /// Authoritative servers for the zone.
    pub servers: Vec<ForwardServer>,
    /// Fall back to normal resolution when the stub servers fail.
    pub stub_first: bool,
    /// Refresh the delegation from the zone's published NS set.
    pub prime: bool,
    /// Do not cache data learned through this stub.
    pub no_cache: bool,
}

/// Transport used to reach one forwarder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ForwardTransport {
    /// Classic UDP with TCP fallback.
    Plain,
    /// DNS over TLS (RFC 7858).
    Tls,
    /// DNS over HTTPS (RFC 8484).
    Https,
}

/// One recursive resolver used by a forward zone.
#[derive(Clone, Debug)]
pub struct ForwardServer {
    /// Socket address to connect to.
    pub addr: SocketAddr,
    /// Transport to use.
    pub transport: ForwardTransport,
    /// TLS authentication name for DoT, or HTTP authority for DoH.
    ///
    /// For DoT, `None` verifies the certificate chain but accepts any name in
    /// the certificate, matching Unbound's behaviour when `#auth-name` is
    /// omitted.
    pub tls_name: Option<String>,
    /// HTTP path for DoH.
    pub path: Option<String>,
}

impl ForwardServer {
    /// Whether this forwarder may receive local/private queries.
    ///
    /// Local queries may only go to a plain-DNS server on a local network.
    /// Encrypted transports and public addresses are never allowed.
    fn is_local_plain(&self) -> bool {
        let address = self.addr.ip();
        self.transport == ForwardTransport::Plain
            && local_forward_nets()
                .iter()
                .any(|network| network.contains(&address))
    }
}

impl From<SocketAddr> for ForwardServer {
    fn from(addr: SocketAddr) -> Self {
        Self {
            addr,
            transport: ForwardTransport::Plain,
            tls_name: None,
            path: None,
        }
    }
}

/// Tunables that affect how outgoing queries are built and validated.
#[derive(Clone, Debug)]
pub struct IteratorConfig {
    /// Randomise QNAME case and verify it is echoed (DNS 0x20).
    pub case_randomization: bool,
    /// Minimise QNAMEs sent to authoritative servers (RFC 9156).
    pub qname_minimization: bool,
    /// Do not relax minimisation on NODATA, CNAME, or NXDOMAIN responses.
    pub qname_minimization_strict: bool,
    /// Reject out-of-bailiwick glue.
    pub harden_glue: bool,
    /// Send DNS COOKIEs upstream.
    pub cookies: bool,
    /// EDNS payload size advertised upstream.
    pub edns_payload: u16,
    /// Lower bound applied to upstream TTLs.
    pub min_ttl: u32,
    /// Upper bound applied to upstream TTLs.
    pub max_ttl: u32,
    /// Allow outgoing queries to IPv4 servers.
    pub allow_ipv4: bool,
    /// Allow outgoing queries to IPv6 servers.
    ///
    /// When disabled, IPv6 root hints, priming glue, and delegation addresses
    /// are skipped so an IPv4-only host does not burn its budget on
    /// connections that cannot work.
    pub allow_ipv6: bool,
    /// Netblocks that are never queried upstream (`do-not-query-address`,
    /// `do-not-query-localhost`).
    ///
    /// Applied to every candidate address, including ones learned from
    /// referrals, so a malicious delegation cannot point the resolver at a
    /// loopback or otherwise sensitive service.
    pub do_not_query: Vec<IpNet>,
    /// Secret used for DNS cookies.
    pub cookie_secret: [u8; 32],
    /// Override the root server set (useful for tests and private roots).
    /// When set, root priming is disabled and these servers are used as-is.
    pub root_servers: Option<Vec<SocketAddr>>,
    /// Servers used to prime the root delegation when `root_servers` is unset.
    /// Defaults to the built-in root hints.
    pub bootstrap_servers: Option<Vec<SocketAddr>>,
    /// Port used for authoritative servers learned from referrals.
    pub nameserver_port: u16,
    /// Forward zones, most specific first or in any order.
    pub forward_zones: Vec<ForwardZone>,
    /// Stub zones, most specific first or in any order.
    pub stub_zones: Vec<StubZone>,
    /// Validate DNSSEC signatures and denial proofs.
    pub dnssec_validation: bool,
    /// Trust anchors used to start validation chains.
    pub trust_store: TrustStore,
    /// Domains whose DNSSEC chain of trust is ignored.
    ///
    /// Each entry is a static negative trust anchor (RFC 7646): the domain and
    /// all names below it are treated as insecure. An explicit trust anchor at
    /// or below an entry overrides the exclusion.
    pub domain_insecure: Vec<Name>,
    /// Treat unsigned data in a signed zone as bogus.
    pub harden_dnssec_stripped: bool,
    /// Maximum NSEC3 iteration count accepted during validation.
    ///
    /// Proofs with more iterations are treated as bogus before any hashing, so
    /// a signed zone cannot force unbounded CPU work (RFC 9276 section 3.2).
    pub nsec3_max_iterations: u16,
    /// Return bogus data instead of failing (validation still runs).
    pub val_permissive_mode: bool,
    /// Strip additional-section data after validation.
    pub val_clean_additional: bool,
    /// PEM bundle used to verify upstream DoT and DoH servers.
    pub tls_cert_bundle: Option<PathBuf>,
    /// Trust the system (webpki) roots for upstream encrypted transports.
    pub tls_use_system_ca: bool,
}

impl Default for IteratorConfig {
    fn default() -> Self {
        let mut cookie_secret = [0u8; 32];
        rand::rng().fill(&mut cookie_secret);
        Self {
            case_randomization: true,
            qname_minimization: true,
            qname_minimization_strict: false,
            harden_glue: true,
            cookies: true,
            edns_payload: 1232,
            min_ttl: 0,
            max_ttl: 86_400,
            allow_ipv4: true,
            allow_ipv6: true,
            do_not_query: Vec::new(),
            cookie_secret,
            root_servers: None,
            bootstrap_servers: None,
            nameserver_port: 53,
            forward_zones: Vec::new(),
            stub_zones: Vec::new(),
            dnssec_validation: false,
            trust_store: TrustStore::builtin(),
            domain_insecure: Vec::new(),
            harden_dnssec_stripped: true,
            nsec3_max_iterations: MAX_NSEC3_ITERATIONS,
            val_permissive_mode: false,
            val_clean_additional: true,
            tls_cert_bundle: None,
            tls_use_system_ca: true,
        }
    }
}

/// Iterative DNS resolver.
#[derive(Clone)]
pub struct IteratorResolver {
    pub(crate) udp: UdpClient,
    pub(crate) tcp: TcpClient,
    pub(crate) tls: Option<TlsClient>,
    pub(crate) https: Option<HttpsClient>,
    pub(crate) config: IteratorConfig,
    pub(crate) cookies: CookieJar,
    pub(crate) rrsets: Option<Arc<RrsetCache>>,
    pub(crate) infra: Option<Arc<InfraCache>>,
    pub(crate) zones: Arc<std::sync::Mutex<ZoneCache>>,
    pub(crate) prime_state: Arc<RwLock<RootPrimeState>>,
    prime_lock: Arc<tokio::sync::Mutex<()>>,
    #[cfg(test)]
    pub(crate) test_udp: Option<Arc<TestUdp>>,
    #[cfg(test)]
    pub(crate) test_fetch: Option<Arc<TestFetch>>,
}

#[cfg(test)]
type TestUdp = dyn Fn(SocketAddr, &Message) -> Option<Result<Message, ResolveError>> + Send + Sync;

#[cfg(test)]
type TestFetch = dyn Fn(&Name, RecordType) -> Option<Result<Message, ResolveError>> + Send + Sync;

#[derive(Clone, Copy, Debug, Default)]
struct ResponseChecks {
    require_case: bool,
    require_cookie: bool,
}

/// Root delegation learned by the last successful priming query.
#[derive(Debug, Default)]
pub(crate) struct RootPrimeState {
    servers: Vec<SocketAddr>,
    last_success: Option<Instant>,
    last_attempt: Option<Instant>,
}

enum Minimized {
    /// Authoritative negative answer obtained during the minimised walk.
    Answer(Message),
    /// Continue with the full query.
    Continue,
}

/// Caps the total number of upstream exchanges and signature verifications
/// for one client query, which bounds the work an adversarial delegation graph
/// or a KeyTrap-style answer can cause.
#[derive(Debug)]
pub(crate) struct Budget {
    remaining: AtomicU32,
    crypto: CryptoBudget,
}

impl Budget {
    pub(crate) fn new(limit: u32) -> Self {
        Self {
            remaining: AtomicU32::new(limit),
            crypto: CryptoBudget::new(MAX_CRYPTO_OPS_PER_RESOLUTION),
        }
    }

    /// Crypto budget shared by every validation step in this resolution.
    pub(crate) fn crypto(&self) -> &CryptoBudget {
        &self.crypto
    }

    fn spend(&self) -> bool {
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
}

/// State shared by one client-facing resolution walk.
#[derive(Clone)]
pub(crate) struct WalkContext<'a> {
    pub(crate) depth: u32,
    pub(crate) ancestors: &'a HashSet<(Name, u16)>,
    pub(crate) deadline: Instant,
    pub(crate) budget: Arc<Budget>,
    /// Forwarded queries set RD; iterative queries must clear it.
    pub(crate) recursion_desired: bool,
    /// Request DNSSEC records from upstream servers.
    pub(crate) dnssec_ok: bool,
    /// This walk is an internal fetch for the validator; do not validate it.
    pub(crate) validating: bool,
    /// Ask upstream recursive servers not to validate (RFC 4035 section 3.2.2).
    ///
    /// Set when this resolver validates the answer itself, or when the client
    /// disabled checking and will validate on its own.
    pub(crate) checking_disabled: bool,
    /// Resolve only through forwarders.
    ///
    /// Set once a query is being answered by a forwarder, so a subquery for a
    /// CNAME target inside the same zone does not run the iteration-first
    /// fallback again.
    pub(crate) forward_only: bool,
}

/// A walk result plus the authoritative zone that supplied each answer owner.
///
/// Validation needs the zone that owns an unsigned RRset to start the chain of
/// trust at a real apex. Deriving it from the owner name is wrong for aliases:
/// a DS query for an alias is answered with a CNAME, not a delegation denial.
/// `origins` is empty for forwarded answers, where the authoritative zone is
/// not known and validation has to fall back to a DS probe.
pub(crate) struct WalkAnswer {
    pub(crate) message: Message,
    pub(crate) origins: HashMap<Name, Name>,
}

impl WalkAnswer {
    fn new(message: Message) -> Self {
        Self {
            message,
            origins: HashMap::new(),
        }
    }

    /// Record the zone that answered every owner in `records`.
    fn note(&mut self, records: &[Record], zone: Option<&Name>) {
        note_origins(&mut self.origins, records, zone);
    }
}

fn note_origins(origins: &mut HashMap<Name, Name>, records: &[Record], zone: Option<&Name>) {
    let Some(zone) = zone else {
        return;
    };
    for record in records {
        origins.insert(record.name.clone(), zone.clone());
    }
}

impl IteratorResolver {
    /// Create a resolver with default configuration.
    ///
    /// # Errors
    ///
    /// Returns an error if the default DNS clients cannot be initialised.
    pub fn try_new() -> std::io::Result<Self> {
        Self::with_config(IteratorConfig::default(), None)
    }

    /// Create a resolver with explicit configuration and an optional source
    /// bind address.
    ///
    /// # Errors
    ///
    /// Returns an error if the configured DNS clients cannot be initialised.
    pub fn with_config(
        config: IteratorConfig,
        bind_addr: Option<SocketAddr>,
    ) -> std::io::Result<Self> {
        let cookies = CookieJar::new(&config.cookie_secret);
        let needs_tls = config.forward_zones.iter().any(|zone| {
            zone.servers
                .iter()
                .any(|server| server.transport == ForwardTransport::Tls)
        });
        let needs_https = config.forward_zones.iter().any(|zone| {
            zone.servers
                .iter()
                .any(|server| server.transport == ForwardTransport::Https)
        });
        let tls = needs_tls
            .then(|| {
                TlsClient::try_new(config.tls_cert_bundle.as_deref(), config.tls_use_system_ca)
            })
            .transpose()
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
        let https = needs_https
            .then(|| {
                HttpsClient::try_new(config.tls_cert_bundle.as_deref(), config.tls_use_system_ca)
            })
            .transpose()
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
        Ok(Self {
            udp: UdpClient::try_new(bind_addr)?,
            tcp: TcpClient::new(),
            tls,
            https,
            config,
            cookies,
            rrsets: None,
            infra: None,
            zones: Arc::new(std::sync::Mutex::new(ZoneCache::default())),
            prime_state: Arc::new(RwLock::new(RootPrimeState::default())),
            prime_lock: Arc::new(tokio::sync::Mutex::new(())),
            #[cfg(test)]
            test_udp: None,
            #[cfg(test)]
            test_fetch: None,
        })
    }

    /// Attach shared RRset and infrastructure caches.
    #[must_use]
    pub fn with_caches(mut self, rrsets: Arc<RrsetCache>, infra: Arc<InfraCache>) -> Self {
        self.rrsets = Some(rrsets);
        self.infra = Some(infra);
        self
    }

    /// Return the cookie jar used for outgoing queries.
    #[must_use]
    pub fn cookies(&self) -> &CookieJar {
        &self.cookies
    }

    /// Resolve `qname`/`qtype` from the root.
    pub async fn resolve(&self, qname: &str, qtype: RecordType) -> Result<Message, ResolveError> {
        self.resolve_with_options(qname, qtype, ResolveOptions::default())
            .await
            .map(|resolved| resolved.message)
    }

    /// Resolve with explicit DNSSEC request flags and validation result.
    pub async fn resolve_with_options(
        &self,
        qname: &str,
        qtype: RecordType,
        options: ResolveOptions,
    ) -> Result<Resolved, ResolveError> {
        let name = Name::from_ascii(qname)
            .map_err(|error| ResolveError::InvalidResponse(error.to_string()))?;
        self.resolve_name_with_options(name, qtype, options).await
    }

    /// Resolve an already-parsed name with explicit DNSSEC request flags.
    ///
    /// Use this when the caller already owns a [`Name`]. It skips the ASCII
    /// formatting and reparsing that [`resolve_with_options`](Self::resolve_with_options)
    /// performs on every query.
    ///
    /// # Errors
    ///
    /// Returns [`ResolveError`] for cycles, depth or query-budget limits,
    /// invalid upstream responses, timeouts, and transport failures.
    pub async fn resolve_name_with_options(
        &self,
        name: Name,
        qtype: RecordType,
        options: ResolveOptions,
    ) -> Result<Resolved, ResolveError> {
        let deadline = Instant::now() + RESOLUTION_TIMEOUT;
        let ancestors = HashSet::new();
        let context = WalkContext {
            depth: 0,
            ancestors: &ancestors,
            deadline,
            budget: Arc::new(Budget::new(MAX_QUERIES_PER_RESOLUTION)),
            recursion_desired: false,
            // Validation needs signatures even when the client did not ask
            // for them; they are stripped before the response is returned.
            dnssec_ok: self.config.dnssec_validation || options.dnssec_ok,
            validating: false,
            checking_disabled: options.checking_disabled,
            forward_only: false,
        };
        let WalkAnswer {
            mut message,
            origins,
        } = self.resolve_inner(name, qtype, context.clone()).await?;
        message.metadata.recursion_available = true;

        let security = if self.config.dnssec_validation {
            self.validate_message(&message, qtype, &origins, &context)
                .await
        } else {
            Security::Insecure
        };

        if security == Security::Secure {
            // RFC 4035 section 5.3.3: authenticated data must not outlive the
            // signature that proves it, regardless of the TTL on the wire.
            cap_authenticated_ttls(&mut message, unix_now() as u32);
        }
        if self.config.val_clean_additional && self.config.dnssec_validation {
            message.additionals.clear();
        }
        if !options.dnssec_ok {
            strip_dnssec_records(&mut message, qtype);
        }
        message.metadata.authentic_data =
            security == Security::Secure && !options.checking_disabled;

        Ok(Resolved { message, security })
    }

    pub(crate) fn resolve_inner<'a>(
        &'a self,
        name: Name,
        qtype: RecordType,
        context: WalkContext<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<WalkAnswer, ResolveError>> + Send + 'a>> {
        Box::pin(async move {
            if context.depth > MAX_DEPTH {
                return Err(ResolveError::DepthExceeded);
            }
            if Instant::now() >= context.deadline {
                return Err(ResolveError::Timeout);
            }

            // `Name` compares and hashes case-insensitively, so it is the key
            // directly. This replaces a formatted, lowercased `String` pair
            // with one (usually inline) `Name` clone per resolution step.
            let key = (name.clone(), u16::from(qtype));
            if context.ancestors.contains(&key) {
                return Err(ResolveError::Cycle);
            }
            let mut path = context.ancestors.clone();
            path.insert(key);

            let context = WalkContext {
                ancestors: &path,
                ..context
            };
            self.walk(name, qtype, context).await
        })
    }

    async fn walk(
        &self,
        name: Name,
        qtype: RecordType,
        context: WalkContext<'_>,
    ) -> Result<WalkAnswer, ResolveError> {
        let forward = self.forward_zone(&name).cloned();
        let local = is_local_name(&name);

        if local {
            // Local names never go to an encrypted or public resolver, and they
            // never start an iterative walk toward the root. The pipeline has
            // already answered configured local data; everything else may only
            // go to the built-in gateway route or a plain on-LAN forwarder.
            let Some(zone) = &forward else {
                return Ok(self.refused(&name, qtype));
            };
            let usable = zone.servers.iter().all(ForwardServer::is_local_plain);
            if !usable {
                warn!(
                    qname = %name,
                    zone = %zone.zone,
                    "refusing local query with a public or encrypted forwarder"
                );
                return Ok(self.refused(&name, qtype));
            }
            return match self.walk_forward(&name, qtype, zone, &context).await {
                Ok(message) => Ok(message),
                Err(error) => {
                    warn!(
                        qname = %name,
                        zone = %zone.zone,
                        %error,
                        "local forwarder failed"
                    );
                    Ok(self.refused(&name, qtype))
                }
            };
        } else if let Some(zone) = &forward
            && !zone.forward_fallback
        {
            // A matching forward zone normally short-circuits iteration.
            // Subqueries inherit this path, so a CNAME target inside the zone
            // is forwarded too. A `forward_fallback` zone is only used when
            // iteration fails.
            match self.walk_forward(&name, qtype, zone, &context).await {
                Ok(message) => return Ok(message),
                Err(error) if zone.forward_first => {
                    debug!(
                        qname = %name,
                        zone = %zone.zone,
                        %error,
                        "forwarding failed; falling back to iteration"
                    );
                }
                Err(error) => return Err(error),
            }
        }

        // Iterative queries must never set RD.
        let context = WalkContext {
            recursion_desired: false,
            ..context
        };
        let forward_only = context.forward_only;

        // A matching stub zone seeds the walk with its authoritative servers.
        // `stub-first` falls back to normal resolution when the stub fails.
        let iterated = if let Some(stub) = self.stub_zone(&name).cloned() {
            let start = Some((stub.zone.clone(), stub.servers.clone()));
            match self
                .iterate(name.clone(), qtype, context.clone(), start, stub.no_cache)
                .await
            {
                Ok(message) => Ok(message),
                Err(error) if stub.stub_first => {
                    debug!(
                        qname = %name,
                        zone = %stub.zone,
                        %error,
                        "stub resolution failed; falling back to normal resolution"
                    );
                    self.iterate(name.clone(), qtype, context.clone(), None, false)
                        .await
                }
                Err(error) => Err(error),
            }
        } else {
            self.iterate(name.clone(), qtype, context.clone(), None, false)
                .await
        };

        let error = match iterated {
            Ok(message) => return Ok(message),
            Err(error) => error,
        };

        // `forward_fallback` keeps iteration as the primary path and uses the
        // forwarders only when the network cannot reach authoritative servers.
        match forward {
            Some(zone)
                if zone.forward_fallback && !forward_only && is_reachability_error(&error) =>
            {
                // One warning per client query is actionable; validator and
                // NS-address subqueries would otherwise repeat it many times.
                if context.validating || context.depth > 0 {
                    debug!(
                        qname = %name,
                        zone = %zone.zone,
                        %error,
                        "iteration failed; falling back to forwarders"
                    );
                } else {
                    warn!(
                        qname = %name,
                        zone = %zone.zone,
                        %error,
                        "iteration failed; falling back to forwarders"
                    );
                }
                self.walk_forward(&name, qtype, &zone, &context).await
            }
            _ => Err(error),
        }
    }

    /// Return the most specific stub zone covering `name`.
    fn stub_zone(&self, name: &Name) -> Option<&StubZone> {
        self.config
            .stub_zones
            .iter()
            .filter(|zone| zone.zone.zone_of(name))
            .max_by_key(|zone| zone.zone.num_labels())
    }

    /// Walk delegations from either the cache, the root, or a stub zone.
    async fn iterate(
        &self,
        name: Name,
        qtype: RecordType,
        context: WalkContext<'_>,
        start: Option<(Name, Vec<ForwardServer>)>,
        no_cache: bool,
    ) -> Result<WalkAnswer, ResolveError> {
        // Reuse the closest cached delegation instead of walking from the
        // root again for every query. DS records live in the parent zone, so
        // a DS query must start from the delegation above the name rather than
        // from the child servers that may already be cached.
        let delegation_name = if qtype == RecordType::DS {
            name.base_name()
        } else {
            name.clone()
        };
        let mut stub_servers = None;
        let (mut servers, mut zone) = match start {
            Some((stub_zone, stub_start)) => match self.cached_delegation(&delegation_name) {
                Some((cached_zone, cached_servers))
                    if cached_zone.num_labels() >= stub_zone.num_labels()
                        && stub_zone.zone_of(&cached_zone) =>
                {
                    (
                        self.ordered_servers(cached_servers, &cached_zone),
                        cached_zone,
                    )
                }
                _ => {
                    stub_servers = Some(stub_start);
                    (Vec::new(), stub_zone)
                }
            },
            None => match self.cached_delegation(&delegation_name) {
                Some((zone, servers)) => (self.ordered_servers(servers, &zone), zone),
                None => {
                    // The first iterative query primes the root delegation. This
                    // refreshes the built-in hints without delaying startup, and
                    // failures fall back to the current hint list.
                    if let Err(error) = self.prime_if_stale().await {
                        debug!(%error, "root priming failed; using current root hints");
                    }
                    (
                        self.ordered_servers(self.root_servers(), &Name::root()),
                        Name::root(),
                    )
                }
            },
        };

        // Minimise the client-facing walk only. Subqueries (NS addresses,
        // CNAME targets) and validator fetches use plain queries to avoid
        // amplification and to keep DS lookups at the parent. A stub server is
        // already authoritative for the whole zone, so there is nothing to
        // minimise.
        if stub_servers.is_none()
            && self.config.qname_minimization
            && context.depth == 0
            && !context.validating
        {
            match self
                .minimize(&name, qtype, &mut servers, &mut zone, &context)
                .await?
            {
                Minimized::Answer(message) => {
                    let records = message.answers.clone();
                    let mut answer = WalkAnswer::new(message);
                    answer.note(&records, Some(&zone));
                    return Ok(answer);
                }
                Minimized::Continue => {}
            }
        }

        for _ in 0..MAX_REFERRAL_ROUNDS {
            let mut response = if let Some(stub) = stub_servers.take() {
                self.query_stub_servers(&stub, &name, qtype, &context)
                    .await?
            } else {
                self.query_servers(&servers, &name, qtype, &context, &zone)
                    .await?
            };
            scrub::scrub_authorities(&mut response, &name);

            // Answer chains first: an NXDOMAIN can carry a CNAME whose target
            // does not exist (RFC 6604), and dropping the CNAME here would
            // lose the alias and make validation check the denial against
            // the wrong name.
            if let Some(answer) = self
                .answer_chain(&name, qtype, &response, context.clone(), Some(&zone))
                .await?
            {
                if !no_cache {
                    self.cache_answers(&answer.message, Some(&zone));
                }
                return Ok(answer);
            }

            if response.metadata.response_code == ResponseCode::NXDomain {
                debug!(qname = %name, "authoritative NXDOMAIN");
                return Ok(WalkAnswer::new(
                    self.negative_message(&name, qtype, response),
                ));
            }
            if scrub::is_negative(&response) {
                debug!(qname = %name, "authoritative NODATA");
                return Ok(WalkAnswer::new(
                    self.negative_message(&name, qtype, response),
                ));
            }

            let Some(referral) =
                scrub::extract_referral(&response, &name, &zone, self.config.harden_glue)
            else {
                return Err(ResolveError::NoNameservers);
            };

            if !referral.zone.zone_of(&name) {
                return Err(ResolveError::InvalidResponse(
                    "referral outside the query ancestry".to_owned(),
                ));
            }
            if referral.zone.num_labels() <= zone.num_labels() {
                return Err(ResolveError::InvalidResponse(
                    "referral did not advance the delegation".to_owned(),
                ));
            }

            debug!(
                qname = %name,
                zone = %referral.zone,
                nameservers = referral.nameservers.len(),
                glue = referral.glue.len(),
                "following delegation"
            );
            if !no_cache {
                self.cache_referral(&referral);
            }
            match self.referral_servers(&referral, &context).await {
                Ok(next) => servers = next,
                Err(error) => {
                    debug!(%error, zone = %referral.zone, "could not resolve delegated NS; staying put");
                }
            }
            zone = referral.zone;
        }

        Err(ResolveError::DepthExceeded)
    }

    /// Walk delegations one label at a time using NS queries (RFC 9156).
    async fn minimize(
        &self,
        qname: &Name,
        qtype: RecordType,
        servers: &mut Vec<SocketAddr>,
        zone: &mut Name,
        context: &WalkContext<'_>,
    ) -> Result<Minimized, ResolveError> {
        let mut suffixes = Vec::new();
        let mut current = qname.base_name();
        while current.num_labels() > 0 {
            suffixes.push(current.clone());
            current = current.base_name();
        }
        suffixes.reverse();

        for suffix in suffixes {
            if suffix.num_labels() <= zone.num_labels() {
                continue;
            }

            debug!(qname = %qname, step = %suffix, "QNAME minimisation step");

            let mut response = match self
                .query_servers(servers, &suffix, RecordType::NS, context, zone)
                .await
            {
                Ok(response) => response,
                Err(error) => {
                    // RFC 9156 permits falling back to the full query. This
                    // also covers unreachable servers and timeouts, which must
                    // not turn an otherwise answerable name into SERVFAIL.
                    debug!(step = %suffix, %error, "minimisation fell back to full query");
                    return Ok(Minimized::Continue);
                }
            };

            if response.metadata.response_code == ResponseCode::NXDomain
                && scrub::cname_target(&response, &suffix).is_some()
            {
                // A CNAME at this suffix (with an NXDOMAIN target) is not a
                // minimisation result; let the full walk resolve the chain.
                debug!(step = %suffix, "minimisation fell back to full query for CNAME");
                return Ok(Minimized::Continue);
            }
            if response.metadata.response_code == ResponseCode::NXDomain {
                // Authorities sometimes return NXDOMAIN for an empty
                // non-terminal while still serving names beneath it from a
                // wildcard. Only a denial for the full QNAME, or an explicit
                // strict-mode request, may be returned to the client.
                if self.config.qname_minimization_strict || suffix == *qname {
                    debug!(step = %suffix, "minimised query proved NXDOMAIN");
                    scrub::scrub_authorities(&mut response, qname);
                    return Ok(Minimized::Answer(
                        self.negative_message(qname, qtype, response),
                    ));
                }
                debug!(step = %suffix, "minimisation relaxed after NXDOMAIN");
                return Ok(Minimized::Continue);
            }

            let authoritative_ns = response
                .answers
                .iter()
                .any(|record| record.record_type() == RecordType::NS && record.name == suffix);
            if authoritative_ns {
                // The server returned the delegation in the answer section
                // (common in flat or proxied deployments). Use the NS set to
                // move to the child servers, resolving addresses if no glue
                // was provided.
                if let Some(referral) =
                    scrub::extract_referral(&response, qname, zone, self.config.harden_glue)
                {
                    debug!(
                        step = %suffix,
                        zone = %referral.zone,
                        nameservers = referral.nameservers.len(),
                        glue = referral.glue.len(),
                        "minimised answer delegation"
                    );
                    self.cache_referral(&referral);
                    match self.referral_servers(&referral, context).await {
                        Ok(next) => *servers = next,
                        Err(_) => {
                            debug!(step = %suffix, "could not resolve delegated NS; staying put");
                        }
                    }
                    *zone = referral.zone;
                } else {
                    *zone = suffix;
                }
                continue;
            }
            if !response.answers.is_empty() {
                // CNAME or DNAME at a delegation point: stop minimising.
                debug!(step = %suffix, "minimisation relaxed on alias answer");
                return Ok(Minimized::Continue);
            }

            if let Some(referral) =
                scrub::extract_referral(&response, &suffix, zone, self.config.harden_glue)
            {
                if !referral.zone.zone_of(qname) || referral.zone.num_labels() <= zone.num_labels()
                {
                    return Err(ResolveError::InvalidResponse(
                        "minimised referral did not advance".to_owned(),
                    ));
                }
                debug!(
                    step = %suffix,
                    zone = %referral.zone,
                    nameservers = referral.nameservers.len(),
                    glue = referral.glue.len(),
                    "minimised delegation"
                );
                self.cache_referral(&referral);
                *servers = self.referral_servers(&referral, context).await?;
                *zone = referral.zone;
                continue;
            }

            if self.config.qname_minimization_strict
                && suffix == *qname
                && scrub::is_negative(&response)
            {
                return Ok(Minimized::Answer(
                    self.negative_message(qname, qtype, response),
                ));
            }

            debug!(step = %suffix, "minimisation relaxed after NODATA");
            return Ok(Minimized::Continue);
        }

        Ok(Minimized::Continue)
    }

    /// Walk any CNAME chain, resolving the target when it is out of message.
    ///
    /// `zone` is the authoritative zone that answered `response`, when known.
    /// The owner-to-zone map it produces lets validation start at a real zone
    /// apex instead of probing DS at an alias.
    ///
    /// In-message targets are only trusted when `zone` owns them (RFC 2181
    /// §5.4.1). An authority for `evil.test` must not be able to append
    /// `victim.test A 6.6.6.6` (or an `NS` RRset) to a CNAME chain: those
    /// records would otherwise be cached and later used as a delegation. An
    /// out-of-bailiwick target is resolved through the normal walk instead.
    async fn answer_chain(
        &self,
        qname: &Name,
        qtype: RecordType,
        response: &Message,
        context: WalkContext<'_>,
        zone: Option<&Name>,
    ) -> Result<Option<WalkAnswer>, ResolveError> {
        if response.answers.is_empty() {
            return Ok(None);
        }

        let mut chain: Vec<Record> = Vec::new();
        let mut origins: HashMap<Name, Name> = HashMap::new();
        let mut current = qname.clone();
        let mut seen = HashSet::new();
        let mut links = 0usize;

        loop {
            if !seen.insert(current.clone()) {
                return Err(ResolveError::Cycle);
            }

            let direct = select_rrset(&response.answers, &current, qtype);
            if !direct.is_empty() {
                note_origins(&mut origins, &direct, zone);
                chain.extend(direct);
                return Ok(Some(WalkAnswer {
                    message: self.build_response(
                        qname,
                        qtype,
                        ResponseCode::NoError,
                        chain,
                        dnssec_authorities(response),
                        Vec::new(),
                    ),
                    origins,
                }));
            }

            let Some(target) = scrub::cname_target(response, &current) else {
                // No CNAME at this name: a DNAME at an ancestor redirects
                // the whole subtree (RFC 6672). Synthesise the CNAME the
                // server would have sent, carrying the signed DNAME along
                // so validation can trust the synthesis.
                if let Some((dname_record, substituted)) =
                    scrub::dname_redirect_for(&response.answers, &current)
                    && zone.is_none_or(|zone| zone.zone_of(&dname_record.name))
                {
                    if links == MAX_CNAME_CHAIN {
                        return Err(ResolveError::CnameChainTooLong);
                    }
                    links += 1;
                    let dname_ttl = dname_record.ttl;
                    note_origins(&mut origins, std::slice::from_ref(&dname_record), zone);
                    let signatures =
                        rrsigs_for(&response.answers, &dname_record.name, RecordType::DNAME);
                    note_origins(&mut origins, &signatures, zone);
                    chain.push(dname_record);
                    chain.extend(signatures);
                    chain.push(Record::from_rdata(
                        current.clone(),
                        dname_ttl,
                        RData::CNAME(CNAME(substituted.clone())),
                    ));
                    if !zone.is_none_or(|zone| zone.zone_of(&substituted)) {
                        debug!(
                            %current,
                            %substituted,
                            "DNAME target is outside the answering zone; resolving it separately"
                        );
                        return self
                            .resolve_chain_target(
                                qname,
                                qtype,
                                substituted,
                                chain,
                                origins,
                                context,
                            )
                            .await
                            .map(Some);
                    }
                    current = substituted;
                    continue;
                }

                if chain.is_empty() {
                    // Answers exist but none belong to this query.
                    return Ok(None);
                }

                return self
                    .resolve_chain_target(qname, qtype, current, chain, origins, context)
                    .await
                    .map(Some);
            };

            // Bailiwick: only follow a target that the answering zone owns.
            // Otherwise the target must be resolved from the delegation tree;
            // records for it in this response are not authoritative.
            let in_bailiwick = zone.is_none_or(|zone| zone.zone_of(&target));

            if let Some(record) = response
                .answers
                .iter()
                .find(|record| record.record_type() == RecordType::CNAME && record.name == current)
            {
                note_origins(&mut origins, std::slice::from_ref(record), zone);
                chain.push(record.clone());
                let signatures = rrsigs_for(&response.answers, &current, RecordType::CNAME);
                note_origins(&mut origins, &signatures, zone);
                chain.extend(signatures);
            }

            if !in_bailiwick {
                debug!(
                    %current,
                    %target,
                    "CNAME target is outside the answering zone; resolving it separately"
                );
                return self
                    .resolve_chain_target(qname, qtype, target, chain, origins, context)
                    .await
                    .map(Some);
            }

            if links == MAX_CNAME_CHAIN {
                return Err(ResolveError::CnameChainTooLong);
            }
            links += 1;
            current = target;
        }
    }

    /// Finish a CNAME chain by resolving `target` through the normal walk.
    ///
    /// Used when the response has no record for the target, or when the target
    /// is outside the answering zone and its in-message records cannot be
    /// trusted.
    async fn resolve_chain_target(
        &self,
        qname: &Name,
        qtype: RecordType,
        target: Name,
        mut chain: Vec<Record>,
        mut origins: HashMap<Name, Name>,
        context: WalkContext<'_>,
    ) -> Result<WalkAnswer, ResolveError> {
        let sub_context = WalkContext {
            depth: context.depth + 1,
            ..context.clone()
        };
        let WalkAnswer {
            message: sub,
            origins: sub_origins,
        } = self.resolve_inner(target, qtype, sub_context).await?;
        let authorities = dnssec_authorities(&sub);
        let rcode = sub.metadata.response_code;
        chain.extend(sub.answers);
        origins.extend(sub_origins);
        Ok(WalkAnswer {
            message: self.build_response(qname, qtype, rcode, chain, authorities, Vec::new()),
            origins,
        })
    }

    /// Return the most specific forward zone covering `name`.
    fn forward_zone(&self, name: &Name) -> Option<&ForwardZone> {
        self.config
            .forward_zones
            .iter()
            .filter(|zone| zone.zone.zone_of(name))
            .max_by_key(|zone| zone.zone.num_labels())
    }

    /// Resolve through a recursive forwarder.
    async fn walk_forward(
        &self,
        name: &Name,
        qtype: RecordType,
        forward: &ForwardZone,
        context: &WalkContext<'_>,
    ) -> Result<WalkAnswer, ResolveError> {
        let context = WalkContext {
            recursion_desired: true,
            // Subqueries for this answer already go to the forwarders; the
            // iteration-first fallback must not run again inside them.
            forward_only: true,
            // A validating resolver must receive the raw data so it can judge
            // it; a client that set CD is validating on its own.
            checking_disabled: context.checking_disabled || self.config.dnssec_validation,
            ..context.clone()
        };
        let mut last_error = None;

        for server in forward.servers.iter().take(MAX_SERVERS_PER_QUERY) {
            let mut response = match self.forward_exchange(server, name, qtype, &context).await {
                Ok(response) => response,
                Err(error) => {
                    trace!(addr = %server.addr, transport = ?server.transport, %error, "forwarder exchange failed");
                    last_error = Some(error);
                    continue;
                }
            };

            if matches!(
                response.metadata.response_code,
                ResponseCode::ServFail
                    | ResponseCode::Refused
                    | ResponseCode::NotImp
                    | ResponseCode::FormErr
            ) {
                debug!(
                    addr = %server.addr,
                    rcode = ?response.metadata.response_code,
                    "forwarder returned an error; trying the next one"
                );
                if let Some(infra) = &self.infra {
                    infra.record_failure(&server.addr, &Name::root());
                }
                last_error = Some(ResolveError::NoNameservers);
                continue;
            }

            scrub::scrub_authorities(&mut response, name);

            // A recursive forwarder may answer NODATA (NOERROR with an empty
            // answer section) without the SOA that `is_negative` requires; the
            // SOA is only a SHOULD in RFC 2308 and nextdns.io omits it. Treat
            // such a reply as negative here, otherwise every later forwarder is
            // asked and the valid NODATA becomes `NoNameservers`.
            // Chains first, as in the iterative walk: a forwarder NXDOMAIN
            // can carry the CNAME that led to the missing target (RFC 6604).
            if let Some(answer) = self
                .answer_chain(name, qtype, &response, context.clone(), None)
                .await?
            {
                // Forwarders are configured and trusted to have resolved and
                // scrubbed the response, so its answer RRsets may span zones.
                self.cache_answers(&answer.message, None);
                return Ok(answer);
            }

            let negative = response.metadata.response_code == ResponseCode::NXDomain
                || (response.metadata.response_code == ResponseCode::NoError
                    && response.answers.is_empty());
            if negative {
                return Ok(WalkAnswer::new(
                    self.negative_message(name, qtype, response),
                ));
            }

            debug!(addr = %server.addr, "forwarder returned no usable answer; trying the next one");
            last_error = Some(ResolveError::NoNameservers);
        }

        Err(last_error.unwrap_or(ResolveError::NoNameservers))
    }

    /// Send one query to a forwarder over the transport it selected.
    async fn forward_exchange(
        &self,
        server: &ForwardServer,
        name: &Name,
        qtype: RecordType,
        context: &WalkContext<'_>,
    ) -> Result<Message, ResolveError> {
        if server.transport == ForwardTransport::Plain {
            return self
                .exchange(server.addr, name, qtype, context, &Name::root())
                .await;
        }
        if !context.budget.spend() {
            return Err(ResolveError::DepthExceeded);
        }

        // Encrypted transports already authenticate the server, so 0x20 case
        // randomisation and DNS cookies add nothing. RD follows the walk: set
        // for forward zones (recursive peers) and clear for stub zones
        // (authoritative peers).
        let mut query = self.build_query_with_cookies(
            name,
            qtype,
            server.addr,
            context.recursion_desired,
            context.dnssec_ok,
            false,
        );
        query.metadata.checking_disabled = context.checking_disabled;
        let wire = dns_proto::encode(&query)
            .map_err(|error| ResolveError::InvalidResponse(error.to_string()))?;
        let timeout = remaining(context.deadline, TCP_TIMEOUT);
        if timeout.is_zero() {
            return Err(ResolveError::Timeout);
        }

        let response_wire =
            match server.transport {
                ForwardTransport::Tls => {
                    let client = self.tls.as_ref().ok_or_else(|| {
                        ResolveError::Io("TLS client is not configured".to_owned())
                    })?;
                    client
                        .send_recv(server.addr, server.tls_name.as_deref(), &wire, timeout)
                        .await
                        .map_err(|error| ResolveError::Io(error.to_string()))?
                }
                ForwardTransport::Https => {
                    let client = self.https.as_ref().ok_or_else(|| {
                        ResolveError::Io("HTTPS client is not configured".to_owned())
                    })?;
                    let host = server.tls_name.as_deref().ok_or_else(|| {
                        ResolveError::InvalidResponse("HTTPS forwarder has no hostname".to_owned())
                    })?;
                    let path = server.path.as_deref().unwrap_or("/dns-query");
                    client
                        .send_recv(server.addr, host, path, &wire, timeout)
                        .await
                        .map_err(|error| ResolveError::Io(error.to_string()))?
                }
                ForwardTransport::Plain => unreachable!("plain forwarders use exchange"),
            };

        let response = dns_proto::decode(&response_wire)
            .map_err(|error| ResolveError::InvalidResponse(error.to_string()))?;
        if !self.response_valid(
            &query,
            name,
            qtype,
            ResponseChecks {
                require_case: false,
                require_cookie: false,
            },
            &response,
            server.addr,
        ) {
            return Err(ResolveError::InvalidResponse(
                "forwarder response failed validation".to_owned(),
            ));
        }
        if response.metadata.truncation {
            return Err(ResolveError::InvalidResponse(
                "truncated encrypted forwarder response".to_owned(),
            ));
        }
        Ok(self.finish_response(response))
    }

    /// Query the configured servers of a stub zone. The transport may be
    /// plain DNS or encrypted, unlike referrals which are always plain.
    async fn query_stub_servers(
        &self,
        servers: &[ForwardServer],
        name: &Name,
        qtype: RecordType,
        context: &WalkContext<'_>,
    ) -> Result<Message, ResolveError> {
        if servers.is_empty() {
            return Err(ResolveError::NoNameservers);
        }
        let mut last_error = None;
        for server in servers.iter().take(MAX_SERVERS_PER_QUERY) {
            match self.forward_exchange(server, name, qtype, context).await {
                Ok(response) => {
                    if scrub::is_lame(&response) {
                        debug!(
                            addr = %server.addr,
                            rcode = ?response.metadata.response_code,
                            "stub server returned an unusable response"
                        );
                        last_error = Some(ResolveError::NoNameservers);
                        continue;
                    }
                    return Ok(response);
                }
                Err(error) => {
                    trace!(addr = %server.addr, %error, "stub exchange failed");
                    last_error = Some(error);
                }
            }
        }
        match last_error {
            // Budget exhaustion is not "no nameservers": reporting it as such
            // would wrongly trigger forward fallback to another upstream.
            Some(error)
                if matches!(
                    error,
                    ResolveError::InvalidResponse(_) | ResolveError::DepthExceeded
                ) =>
            {
                Err(error)
            }
            _ => Err(ResolveError::NoNameservers),
        }
    }

    async fn query_servers(
        &self,
        servers: &[SocketAddr],
        name: &Name,
        qtype: RecordType,
        context: &WalkContext<'_>,
        zone: &Name,
    ) -> Result<Message, ResolveError> {
        if servers.is_empty() {
            return Err(ResolveError::NoNameservers);
        }

        let mut last_error = None;
        // Prefer servers that are not in a retry backoff window. If every
        // server is backed off, fail open and try them anyway rather than
        // turning a transient outage into a hard failure.
        let candidates: Vec<SocketAddr> = if let Some(infra) = &self.infra {
            let ready: Vec<SocketAddr> = servers
                .iter()
                .take(MAX_SERVERS_PER_QUERY)
                .copied()
                .filter(|server| !infra.is_backed_off(server, zone))
                .collect();
            if ready.is_empty() {
                servers
                    .iter()
                    .take(MAX_SERVERS_PER_QUERY)
                    .copied()
                    .collect()
            } else {
                ready
            }
        } else {
            servers
                .iter()
                .take(MAX_SERVERS_PER_QUERY)
                .copied()
                .collect()
        };

        for server in &candidates {
            match self.exchange(*server, name, qtype, context, zone).await {
                Ok(response) => {
                    if scrub::is_lame(&response) {
                        debug!(
                            %server,
                            rcode = ?response.metadata.response_code,
                            answers = response.answers.len(),
                            authorities = response.authorities.len(),
                            additionals = response.additionals.len(),
                            truncation = response.metadata.truncation,
                            "lame or unusable response"
                        );
                        if let Some(infra) = &self.infra {
                            if response.metadata.response_code == ResponseCode::NoError {
                                infra.mark_lame(server, zone);
                            } else {
                                infra.record_failure(server, zone);
                            }
                        }
                        last_error = Some(ResolveError::NoNameservers);
                        continue;
                    }
                    return Ok(response);
                }
                Err(error) => {
                    trace!(%server, %error, "upstream exchange failed");
                    last_error = Some(error);
                }
            }
        }

        // A total transport failure must not abort a minimised walk; callers
        // fall back to the full query. Keep protocol violations visible so
        // spoofed/garbled replies still surface as errors.
        match last_error {
            // Budget exhaustion is not "no nameservers": reporting it as such
            // would wrongly trigger forward fallback to another upstream.
            Some(error)
                if matches!(
                    error,
                    ResolveError::InvalidResponse(_) | ResolveError::DepthExceeded
                ) =>
            {
                Err(error)
            }
            _ => Err(ResolveError::NoNameservers),
        }
    }

    async fn exchange(
        &self,
        server: SocketAddr,
        name: &Name,
        qtype: RecordType,
        context: &WalkContext<'_>,
        zone: &Name,
    ) -> Result<Message, ResolveError> {
        if !context.budget.spend() {
            return Err(ResolveError::DepthExceeded);
        }
        let caps = self.config.case_randomization
            && self
                .infra
                .as_ref()
                .is_none_or(|infra| infra.caps_supported(&server));
        let mut sent_name = if caps {
            randomize_case(name)
        } else {
            name.clone()
        };
        let mut require_case = caps;

        let mut query = self.build_query(
            &sent_name,
            qtype,
            server,
            context.recursion_desired,
            context.dnssec_ok,
        );
        query.metadata.checking_disabled = context.checking_disabled;
        let started = Instant::now();
        let mut response = self
            .udp_exchange_with_retry(server, &query, context.deadline, zone, &context.budget)
            .await?;

        // EDNS negotiation fallback: FORMERR/NOTIMP/BADVERS mean this server
        // cannot handle our EDNS, and BADCOOKIE (RFC 7873 section 5.3) asks
        // for a retry carrying its current server cookie. Retry once in the
        // requested form instead of letting the caller mark the server lame.
        // Identity is checked first so a spoofed error cannot force the
        // downgrade; the retry response is still fully validated below.
        if query.edns.is_some() && self.response_identity_valid(&query, &response, server, false) {
            match response.metadata.response_code {
                ResponseCode::BADCOOKIE => {
                    let stored = self.config.cookies
                        && self
                            .cookies
                            .validate_response(server, response.edns.as_ref());
                    if !stored {
                        self.cookies.forget_server_cookie(server);
                    }
                    debug!(%server, "BADCOOKIE; retrying with the fresh server cookie");
                    if !context.budget.spend() {
                        return Err(ResolveError::DepthExceeded);
                    }
                    query = self.build_query(
                        &sent_name,
                        qtype,
                        server,
                        context.recursion_desired,
                        context.dnssec_ok,
                    );
                    query.metadata.checking_disabled = context.checking_disabled;
                    response = self
                        .udp_exchange_with_retry(
                            server,
                            &query,
                            context.deadline,
                            zone,
                            &context.budget,
                        )
                        .await?;
                }
                ResponseCode::FormErr | ResponseCode::NotImp | ResponseCode::BADVERS => {
                    debug!(%server, rcode = ?response.metadata.response_code, "EDNS refused; retrying without EDNS");
                    let mut plain = Message::new(rand::random(), MessageType::Query, OpCode::Query);
                    plain.metadata.recursion_desired = context.recursion_desired;
                    plain.metadata.checking_disabled = context.checking_disabled;
                    plain.add_query(Query::query(sent_name.clone(), qtype));
                    if !context.budget.spend() {
                        return Err(ResolveError::DepthExceeded);
                    }
                    query = plain;
                    response = self
                        .udp_exchange_with_retry(
                            server,
                            &query,
                            context.deadline,
                            zone,
                            &context.budget,
                        )
                        .await?;
                }
                _ => {}
            }
        }

        let checks = ResponseChecks {
            require_case,
            require_cookie: self.config.cookies,
        };
        if !self.response_valid(&query, &sent_name, qtype, checks, &response, server) {
            // A response that fails identity or COOKIE validation is not a
            // 0x20 negotiation signal; reject it immediately so a spoofed
            // packet cannot force a lowercase retry or disable 0x20.
            if !caps || !self.response_case_mismatch(&query, &sent_name, qtype, &response, server) {
                return Err(ResolveError::InvalidResponse(
                    "response failed validation".to_owned(),
                ));
            }

            // The server does not echo QNAME case. Retry once in lowercase;
            // repeated mismatches retire 0x20 for this server.
            debug!(%server, "0x20 case mismatch; retrying without case randomisation");
            if let Some(infra) = &self.infra {
                infra.record_caps_mismatch(&server);
            }
            let plain = name.clone();
            let mut plain_query = self.build_query(
                &plain,
                qtype,
                server,
                context.recursion_desired,
                context.dnssec_ok,
            );
            plain_query.metadata.checking_disabled = context.checking_disabled;
            if !context.budget.spend() {
                return Err(ResolveError::DepthExceeded);
            }
            let plain_response = self
                .udp_exchange_with_retry(
                    server,
                    &plain_query,
                    context.deadline,
                    zone,
                    &context.budget,
                )
                .await?;
            if !self.response_valid(
                &plain_query,
                &plain,
                qtype,
                ResponseChecks {
                    require_case: false,
                    require_cookie: self.config.cookies,
                },
                &plain_response,
                server,
            ) {
                return Err(ResolveError::InvalidResponse(
                    "response failed validation".to_owned(),
                ));
            }
            // Fall through with the lowercase exchange as the current one so
            // the truncation check below also applies to this response.
            query = plain_query;
            sent_name = plain;
            require_case = false;
            response = plain_response;
        }

        if response.metadata.truncation {
            debug!(%server, "truncated UDP response; retrying over TCP");
            if !context.budget.spend() {
                return Err(ResolveError::DepthExceeded);
            }
            let wire = dns_proto::encode(&query)
                .map_err(|error| ResolveError::InvalidResponse(error.to_string()))?;
            let wire = self
                .tcp
                .send_recv(server, &wire, remaining(context.deadline, TCP_TIMEOUT))
                .await
                .map_err(|error| ResolveError::Io(error.to_string()))?;
            let response = dns_proto::decode(&wire)
                .map_err(|error| ResolveError::InvalidResponse(error.to_string()))?;
            if !self.response_valid(
                &query,
                &sent_name,
                qtype,
                ResponseChecks {
                    require_case,
                    require_cookie: self.config.cookies,
                },
                &response,
                server,
            ) {
                return Err(ResolveError::InvalidResponse(
                    "truncated response failed validation".to_owned(),
                ));
            }
            if let Some(infra) = &self.infra {
                infra.update_rtt(&server, zone, started.elapsed());
            }
            return Ok(self.finish_response(response));
        }

        if let Some(infra) = &self.infra {
            infra.update_rtt(&server, zone, started.elapsed());
        }
        Ok(self.finish_response(response))
    }

    async fn udp_exchange(
        &self,
        server: SocketAddr,
        query: &Message,
        deadline: Instant,
    ) -> Result<Message, ResolveError> {
        #[cfg(test)]
        if let Some(hook) = &self.test_udp
            && let Some(response) = hook(server, query)
        {
            return response;
        }

        let timeout = remaining(deadline, UDP_TIMEOUT);
        if timeout.is_zero() {
            return Err(ResolveError::Timeout);
        }
        let wire = dns_proto::encode(query)
            .map_err(|error| ResolveError::InvalidResponse(error.to_string()))?;
        let wire = self
            .udp
            .send_recv(server, &wire, timeout)
            .await
            .map_err(|error| ResolveError::Io(error.to_string()))?;
        dns_proto::decode(&wire).map_err(|error| ResolveError::InvalidResponse(error.to_string()))
    }

    /// UDP exchange with one retry after a timeout.
    ///
    /// The delay comes from the infrastructure cache's exponential backoff and
    /// is capped by both the resolution deadline and one second, so a slow or
    /// black-holed server cannot consume the whole query budget. Transport
    /// errors such as ECONNREFUSED are recorded but not retried.
    async fn udp_exchange_with_retry(
        &self,
        server: SocketAddr,
        query: &Message,
        deadline: Instant,
        zone: &Name,
        budget: &Budget,
    ) -> Result<Message, ResolveError> {
        match self.udp_exchange(server, query, deadline).await {
            Ok(response) => Ok(response),
            Err(error @ ResolveError::Timeout) => {
                let Some(infra) = &self.infra else {
                    return Err(error);
                };
                infra.record_timeout(&server, zone);
                let delay = infra
                    .backoff_remaining(&server, zone)
                    .unwrap_or_default()
                    .min(remaining(deadline, Duration::from_secs(1)));
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                if Instant::now() >= deadline {
                    return Err(error);
                }
                if !budget.spend() {
                    return Err(ResolveError::DepthExceeded);
                }
                let result = self.udp_exchange(server, query, deadline).await;
                if result.is_err() {
                    infra.record_timeout(&server, zone);
                }
                result
            }
            Err(error) => {
                if let Some(infra) = &self.infra
                    && matches!(error, ResolveError::Io(_))
                {
                    infra.record_timeout(&server, zone);
                }
                Err(error)
            }
        }
    }

    fn response_valid(
        &self,
        query: &Message,
        sent_name: &Name,
        qtype: RecordType,
        checks: ResponseChecks,
        response: &Message,
        server: SocketAddr,
    ) -> bool {
        if !self.response_identity_valid(query, response, server, checks.require_cookie) {
            return false;
        }
        if !scrub::question_matches(sent_name, qtype, response, checks.require_case) {
            return false;
        }
        true
    }

    /// Validate the parts of a response that do not depend on QNAME case.
    ///
    /// Kept separate so a case-only mismatch can be distinguished from a
    /// spoofed packet before 0x20 is downgraded for the server.
    fn response_identity_valid(
        &self,
        query: &Message,
        response: &Message,
        server: SocketAddr,
        require_cookie: bool,
    ) -> bool {
        if response.metadata.id != query.metadata.id
            || response.metadata.message_type != MessageType::Response
            || response.metadata.op_code != OpCode::Query
        {
            return false;
        }
        if require_cookie
            && self.config.cookies
            && !self
                .cookies
                .validate_response(server, response.edns.as_ref())
        {
            debug!(%server, "DNS COOKIE mismatch; rejecting response");
            return false;
        }
        true
    }

    /// Whether the response is a legitimate answer to our query that differs
    /// only in QNAME case.
    fn response_case_mismatch(
        &self,
        query: &Message,
        sent_name: &Name,
        qtype: RecordType,
        response: &Message,
        server: SocketAddr,
    ) -> bool {
        self.response_identity_valid(query, response, server, self.config.cookies)
            && !scrub::question_matches(sent_name, qtype, response, true)
            && scrub::question_matches(sent_name, qtype, response, false)
    }

    fn build_query(
        &self,
        name: &Name,
        qtype: RecordType,
        server: SocketAddr,
        recursion_desired: bool,
        dnssec_ok: bool,
    ) -> Message {
        self.build_query_with_cookies(name, qtype, server, recursion_desired, dnssec_ok, true)
    }

    fn build_query_with_cookies(
        &self,
        name: &Name,
        qtype: RecordType,
        server: SocketAddr,
        recursion_desired: bool,
        dnssec_ok: bool,
        cookies: bool,
    ) -> Message {
        let mut message = Message::new(rand::random(), MessageType::Query, OpCode::Query);
        message.metadata.recursion_desired = recursion_desired;
        message.queries.push(Query::query(name.clone(), qtype));

        let mut edns = Edns::new();
        edns.set_version(0);
        edns.set_max_payload(self.config.edns_payload);
        edns.set_dnssec_ok(dnssec_ok);
        if cookies && self.config.cookies {
            edns.options_mut().insert(self.cookies.option_for(server));
        }
        message.edns = Some(edns);
        message
    }

    fn finish_response(&self, mut response: Message) -> Message {
        // Never keep upstream EDNS state; the server adds its own OPT on the
        // way back to the client.
        response.edns = None;
        scrub::sanitize(&mut response, self.config.min_ttl, self.config.max_ttl);
        response
    }

    fn negative_message(&self, name: &Name, qtype: RecordType, response: Message) -> Message {
        self.build_response(
            name,
            qtype,
            response.metadata.response_code,
            Vec::new(),
            response.authorities,
            Vec::new(),
        )
    }

    /// Build a local REFUSED answer without contacting any upstream.
    fn refused(&self, name: &Name, qtype: RecordType) -> WalkAnswer {
        WalkAnswer::new(self.build_response(
            name,
            qtype,
            ResponseCode::Refused,
            Vec::new(),
            Vec::new(),
            Vec::new(),
        ))
    }

    fn build_response(
        &self,
        name: &Name,
        qtype: RecordType,
        rcode: ResponseCode,
        answers: Vec<Record>,
        authorities: Vec<Record>,
        additionals: Vec<Record>,
    ) -> Message {
        let mut message = Message::new(0, MessageType::Response, OpCode::Query);
        message.metadata.recursion_available = true;
        message.metadata.response_code = rcode;
        message.queries.push(Query::query(name.clone(), qtype));
        message.answers = answers;
        message.authorities = authorities;
        message.additionals = additionals;
        message
    }

    fn root_servers(&self) -> Vec<SocketAddr> {
        if let Some(pinned) = &self.config.root_servers {
            return pinned.clone();
        }
        {
            let state = self.prime_state.read();
            if !state.servers.is_empty() {
                return state.servers.clone();
            }
        }
        self.config
            .bootstrap_servers
            .clone()
            .unwrap_or_else(hints::root_hints)
    }

    /// Refresh the root delegation if the last success is stale.
    ///
    /// Priming is skipped when `root_servers` pins a private root set. Failed
    /// attempts are retried at most once per minute so a broken network cannot
    /// turn every query into a burst of root probes.
    pub async fn prime_if_stale(&self) -> Result<(), ResolveError> {
        if self.config.root_servers.is_some() {
            return Ok(());
        }
        {
            let state = self.prime_state.read();
            if state
                .last_success
                .is_some_and(|at| at.elapsed() < ROOT_PRIME_INTERVAL)
            {
                return Ok(());
            }
            if state
                .last_attempt
                .is_some_and(|at| at.elapsed() < ROOT_PRIME_RETRY)
            {
                return Ok(());
            }
        }
        self.prime().await
    }

    /// Query the current root servers for the root NS set and its glue.
    ///
    /// The learned addresses replace the built-in hints. Priming never
    /// recurses through the iterator: it sends one NS query for the root and
    /// reads the NS targets plus A/AAAA glue from the reply.
    pub async fn prime(&self) -> Result<(), ResolveError> {
        if self.config.root_servers.is_some() {
            return Ok(());
        }

        let _guard = self.prime_lock.lock().await;

        // Another caller may have completed priming while we waited.
        {
            let state = self.prime_state.read();
            if state
                .last_success
                .is_some_and(|at| at.elapsed() < ROOT_PRIME_INTERVAL)
            {
                return Ok(());
            }
        }
        {
            let mut state = self.prime_state.write();
            state.last_attempt = Some(Instant::now());
        }

        let seeds = self
            .config
            .bootstrap_servers
            .clone()
            .unwrap_or_else(hints::root_hints);
        let name = Name::root();
        let deadline = Instant::now() + ROOT_PRIME_TIMEOUT;
        let mut last_error = None;

        for server in self
            .ordered_servers(seeds, &Name::root())
            .into_iter()
            .take(MAX_SERVERS_PER_QUERY)
        {
            if Instant::now() >= deadline {
                break;
            }
            let query =
                self.build_query_with_cookies(&name, RecordType::NS, server, false, false, true);
            let response = match self.udp_exchange(server, &query, deadline).await {
                Ok(response) => response,
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            };
            // A truncated priming reply must be retried over TCP; accepting
            // the partial UDP answer would silently drop NS targets or glue.
            let response = if response.metadata.truncation {
                let wire = match dns_proto::encode(&query) {
                    Ok(wire) => wire,
                    Err(error) => {
                        last_error = Some(ResolveError::InvalidResponse(error.to_string()));
                        continue;
                    }
                };
                let wire = match self
                    .tcp
                    .send_recv(server, &wire, remaining(deadline, TCP_TIMEOUT))
                    .await
                {
                    Ok(wire) => wire,
                    Err(error) => {
                        last_error = Some(ResolveError::Io(error.to_string()));
                        continue;
                    }
                };
                match dns_proto::decode(&wire) {
                    Ok(response) => response,
                    Err(error) => {
                        last_error = Some(ResolveError::InvalidResponse(error.to_string()));
                        continue;
                    }
                }
            } else {
                response
            };
            let valid = self.response_valid(
                &query,
                &name,
                RecordType::NS,
                ResponseChecks {
                    require_case: false,
                    require_cookie: true,
                },
                &response,
                server,
            );
            if !valid || !response.metadata.authoritative {
                last_error = Some(ResolveError::InvalidResponse(
                    "root priming response failed validation".to_owned(),
                ));
                continue;
            }

            // With the built-in hints, accept only addresses that are already
            // part of the trusted root set. A spoofed priming answer can then
            // reorder liveness but cannot replace the roots with an arbitrary
            // list for the next hour. A configured bootstrap list is trusted
            // as-is because it is an explicit operator choice.
            let servers = self.trusted_root_addresses(self.root_addresses(&response));
            if servers.is_empty() {
                last_error = Some(ResolveError::InvalidResponse(
                    "root priming response had no trusted NS addresses".to_owned(),
                ));
                continue;
            }

            {
                let mut state = self.prime_state.write();
                state.servers = servers.clone();
                state.last_success = Some(Instant::now());
            }
            info!(servers = servers.len(), "primed root delegation");
            return Ok(());
        }

        Err(last_error.unwrap_or(ResolveError::NoNameservers))
    }

    /// Extract NS targets and matching A/AAAA glue from a root NS response.
    fn root_addresses(&self, response: &Message) -> Vec<SocketAddr> {
        let root = Name::root();
        let mut names = HashSet::new();
        for record in response.answers.iter().chain(response.authorities.iter()) {
            if record.record_type() != RecordType::NS || record.name != root {
                continue;
            }
            if let RData::NS(target) = &record.data {
                names.insert(target.0.clone());
            }
        }
        if names.is_empty() {
            return Vec::new();
        }

        let mut servers = Vec::new();
        for record in response.additionals.iter().chain(response.answers.iter()) {
            if !names.contains(&record.name) {
                continue;
            }
            match &record.data {
                RData::A(address) => servers.push(SocketAddr::new(
                    IpAddr::V4(address.0),
                    self.config.nameserver_port,
                )),
                RData::AAAA(address) => servers.push(SocketAddr::new(
                    IpAddr::V6(address.0),
                    self.config.nameserver_port,
                )),
                _ => {}
            }
        }
        servers.sort_unstable();
        servers.dedup();
        servers.retain(|server| self.address_allowed(server));
        servers
    }

    /// Restrict learned root addresses to the built-in hint set.
    ///
    /// The address list is replaced for an hour, so without this check a single
    /// spoofed priming reply could redirect every subsequent resolution through
    /// an attacker-controlled "root". Bootstrap servers configured by the
    /// operator bypass the check because they are explicitly trusted.
    fn trusted_root_addresses(&self, learned: Vec<SocketAddr>) -> Vec<SocketAddr> {
        if self.config.bootstrap_servers.is_some() {
            return learned;
        }
        let hint_ips: HashSet<IpAddr> = hints::root_hints()
            .into_iter()
            .map(|hint| hint.ip())
            .collect();
        learned
            .into_iter()
            .filter(|server| hint_ips.contains(&server.ip()))
            .collect()
    }

    fn ordered_servers(&self, servers: Vec<SocketAddr>, zone: &Name) -> Vec<SocketAddr> {
        use rand::seq::SliceRandom;

        let mut servers: Vec<SocketAddr> = servers
            .into_iter()
            .filter(|server| self.address_allowed(server))
            .collect();
        // Dedup in place: a server list is at most a handful of addresses, so
        // sort-and-dedup beats building a set and allocating for it.
        servers.sort_unstable();
        servers.dedup();
        // Shuffle first so an attacker cannot predict which address will be
        // tried next. The stable sort below preserves this order within an RTT
        // bucket, leaving only servers with meaningfully different latency
        // preferred over each other.
        servers.shuffle(&mut rand::rng());
        if let Some(infra) = &self.infra {
            servers.sort_by_key(|server| {
                let entry = infra.get(server);
                (
                    infra.is_lame(server, zone),
                    infra.is_backed_off(server, zone),
                    entry.map_or(100, |entry| entry.rtt.as_millis() / RTT_BUCKET_MS),
                )
            });
        }
        servers
    }

    /// Whether outgoing queries may use this address family.
    ///
    /// `do_ip4`/`do_ip6` disable the transport, not just the listeners, so a
    /// host without working IPv6 does not spend its budget on unreachable
    /// upstreams.
    fn family_allowed(&self, addr: IpAddr) -> bool {
        match addr {
            IpAddr::V4(_) => self.config.allow_ipv4,
            IpAddr::V6(_) => self.config.allow_ipv6,
        }
    }

    /// Whether outgoing queries may use this address.
    ///
    /// `do_ip4`/`do_ip6` disable the transport, not just the listeners, so a
    /// host without working IPv6 does not spend its budget on unreachable
    /// upstreams. Addresses in `do_not_query` are skipped for the same reason:
    /// sending to them would be a configuration or security error.
    fn address_allowed(&self, addr: &SocketAddr) -> bool {
        let ip = addr.ip();
        self.family_allowed(ip)
            && !self
                .config
                .do_not_query
                .iter()
                .any(|network| network.contains(&ip))
    }

    /// Address record types that may be used to reach upstream servers.
    fn address_qtypes(&self) -> &'static [RecordType] {
        match (self.config.allow_ipv4, self.config.allow_ipv6) {
            (true, true) => &[RecordType::A, RecordType::AAAA],
            (true, false) => &[RecordType::A],
            (false, true) => &[RecordType::AAAA],
            (false, false) => &[],
        }
    }

    async fn referral_servers(
        &self,
        referral: &Referral,
        context: &WalkContext<'_>,
    ) -> Result<Vec<SocketAddr>, ResolveError> {
        let mut addresses: Vec<IpAddr> = scrub::addresses(&referral.glue);
        let glue_names: HashSet<Name> = referral
            .glue
            .iter()
            .map(|record| record.name.clone())
            .collect();

        for nameserver in referral.nameservers.iter().take(MAX_NS_ADDRESS_PROBES) {
            if addresses.len() >= 4 {
                break;
            }
            if glue_names.contains(nameserver) {
                continue;
            }

            let cached = self.cached_addresses(nameserver);
            if !cached.is_empty() {
                addresses.extend(cached);
                continue;
            }

            for qtype in self.address_qtypes().iter().copied() {
                let sub_context = WalkContext {
                    depth: context.depth + 1,
                    ancestors: context.ancestors,
                    deadline: context.deadline,
                    budget: Arc::clone(&context.budget),
                    recursion_desired: context.recursion_desired,
                    dnssec_ok: context.dnssec_ok,
                    validating: context.validating,
                    checking_disabled: context.checking_disabled,
                    forward_only: false,
                };
                let Ok(answer) = self
                    .resolve_inner(nameserver.clone(), qtype, sub_context)
                    .await
                else {
                    continue;
                };
                let found = scrub::addresses(&answer.message.answers);
                let had_found = !found.is_empty();
                addresses.extend(found);
                if had_found {
                    break;
                }
            }
        }

        addresses.sort_unstable();
        addresses.dedup();
        addresses.retain(|address| self.family_allowed(*address));
        let servers: Vec<SocketAddr> = addresses
            .into_iter()
            .map(|address| SocketAddr::new(address, self.config.nameserver_port))
            .collect();
        if servers.is_empty() {
            return Err(ResolveError::NoNameservers);
        }
        Ok(self.ordered_servers(servers, &referral.zone))
    }

    /// Find the deepest cached NS delegation covering `qname`.
    fn cached_delegation(&self, qname: &Name) -> Option<(Name, Vec<SocketAddr>)> {
        let cache = self.rrsets.as_ref()?;
        let mut candidate = qname.clone();
        loop {
            if let Some(entry) = cache.get(&candidate, RecordType::NS) {
                let mut addresses = Vec::new();
                for record in &entry.records {
                    let RData::NS(target) = &record.data else {
                        continue;
                    };
                    for qtype in self.address_qtypes().iter().copied() {
                        if let Some(addresses_entry) = cache.get(&target.0, qtype) {
                            addresses.extend(scrub::addresses(&addresses_entry.records));
                        }
                    }
                }
                addresses.sort_unstable();
                addresses.dedup();
                if !addresses.is_empty() {
                    let servers = addresses
                        .into_iter()
                        .map(|address| SocketAddr::new(address, self.config.nameserver_port))
                        .collect();
                    return Some((candidate, servers));
                }
            }
            if candidate.num_labels() == 0 {
                break;
            }
            candidate = candidate.base_name();
        }
        None
    }

    fn cached_addresses(&self, name: &Name) -> Vec<IpAddr> {
        let Some(cache) = &self.rrsets else {
            return Vec::new();
        };
        let mut addresses = Vec::new();
        for qtype in self.address_qtypes().iter().copied() {
            if let Some(entry) = cache.get(name, qtype) {
                addresses.extend(scrub::addresses(&entry.records));
            }
        }
        addresses
    }

    fn cache_referral(&self, referral: &Referral) {
        let Some(cache) = &self.rrsets else {
            return;
        };

        if !referral.nameserver_records.is_empty() {
            let ttl = min_ttl(&referral.nameserver_records);
            cache.insert_with_credibility(
                referral.zone.clone(),
                RecordType::NS,
                referral.nameserver_records.clone(),
                Duration::from_secs(u64::from(ttl)),
                dns_cache::Credibility::Delegation,
            );
        }

        for (name, qtype, records, ttl) in group_rrsets(&referral.glue) {
            cache.insert_with_credibility(
                name,
                qtype,
                records,
                Duration::from_secs(u64::from(ttl)),
                // Glue rides along in a referral's additional section; it must
                // never overwrite addresses learned authoritatively.
                dns_cache::Credibility::Additional,
            );
        }
    }

    /// Cache answer RRsets, optionally restricted to the answering zone.
    ///
    /// RFC 2181 §5.4.1: only data at or below the zone that answered is
    /// authoritative. Restricting writes here keeps an authority for one zone
    /// from injecting NS or address RRsets for a foreign name into the shared
    /// RRset cache, where delegation selection would later trust them.
    ///
    /// `zone` is `None` for recursive forwarders, whose answers are already
    /// trusted to have been resolved and scrubbed on our behalf.
    fn cache_answers(&self, message: &Message, zone: Option<&Name>) {
        let Some(cache) = &self.rrsets else {
            return;
        };
        for (name, qtype, records, ttl) in group_rrsets(&message.answers) {
            if let Some(zone) = zone
                && !zone.zone_of(&name)
            {
                debug!(
                    name = %name,
                    zone = %zone,
                    "not caching an out-of-bailiwick answer RRset"
                );
                continue;
            }
            cache.insert(name, qtype, records, Duration::from_secs(u64::from(ttl)));
        }
    }
}

impl Default for IteratorResolver {
    fn default() -> Self {
        Self::try_new().expect("failed to create resolver")
    }
}

/// Select an RRset and the signatures that cover it.
fn select_rrset(answers: &[Record], name: &Name, qtype: RecordType) -> Vec<Record> {
    let mut selected = Vec::new();
    for record in answers {
        if &record.name != name {
            continue;
        }
        if qtype == RecordType::ANY {
            selected.push(record.clone());
            continue;
        }
        if record.record_type() == qtype {
            selected.push(record.clone());
            continue;
        }
        if record.record_type() == RecordType::RRSIG
            && dns_dnssec::rrsig_of(record).is_some_and(|sig| sig.input().type_covered == qtype)
        {
            selected.push(record.clone());
        }
    }
    selected
}

/// Signatures covering one RRset at `name`.
fn rrsigs_for(answers: &[Record], name: &Name, covered: RecordType) -> Vec<Record> {
    answers
        .iter()
        .filter(|record| {
            &record.name == name
                && record.record_type() == RecordType::RRSIG
                && dns_dnssec::rrsig_of(record)
                    .is_some_and(|sig| sig.input().type_covered == covered)
        })
        .cloned()
        .collect()
}

/// Authority records that carry DNSSEC proofs or negative-answer metadata.
fn dnssec_authorities(message: &Message) -> Vec<Record> {
    message
        .authorities
        .iter()
        .filter(|record| {
            matches!(
                record.record_type(),
                RecordType::SOA
                    | RecordType::NSEC
                    | RecordType::NSEC3
                    | RecordType::RRSIG
                    | RecordType::DS
                    | RecordType::DNSKEY
            )
        })
        .cloned()
        .collect()
}

/// Remove DNSSEC metadata from a response for a client that did not set DO.
fn strip_dnssec_records(message: &mut Message, qtype: RecordType) {
    let keep = |record: &Record| match record.record_type() {
        RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3 | RecordType::NSEC3PARAM => false,
        RecordType::DNSKEY | RecordType::DS => record.record_type() == qtype,
        _ => true,
    };
    message.answers.retain(keep);
    message.authorities.retain(keep);
    message.additionals.retain(keep);
}

/// Cap every authenticated RRset to its signature validity window.
///
/// The wire TTL is not covered by the signature, so an attacker can replay a
/// valid RRset with an inflated TTL. RFC 4035 section 5.3.3 requires the TTL
/// of an authenticated RRset and its RRSIG to be no greater than the minimum
/// of the received TTL, the RRSIG's Original TTL, and the time until the
/// signature expires.
fn cap_authenticated_ttls(message: &mut Message, now: u32) {
    cap_section_ttls(&mut message.answers, now);
    cap_section_ttls(&mut message.authorities, now);
    cap_section_ttls(&mut message.additionals, now);
    cap_negative_soa_ttl(message);
}

/// Apply [`cap_authenticated_ttls`] within one message section.
fn cap_section_ttls(records: &mut [Record], now: u32) {
    let mut caps: HashMap<(Name, u16), u32> = HashMap::new();
    for record in records.iter() {
        let Some(signature) = dns_dnssec::rrsig_of(record) else {
            continue;
        };
        // Several signatures can cover the same RRset (key rollover or
        // algorithm diversity). The earliest-expiring one is the safe bound
        // because validation may have accepted any of them.
        let cap = record
            .ttl
            .min(signature.input().original_ttl)
            .min(signature.input().sig_expiration.get().saturating_sub(now));
        caps.entry((
            record.name.clone(),
            u16::from(signature.input().type_covered),
        ))
        .and_modify(|current| *current = (*current).min(cap))
        .or_insert(cap);
    }
    if caps.is_empty() {
        return;
    }

    for record in records.iter_mut() {
        let covered = if record.record_type() == RecordType::RRSIG {
            dns_dnssec::rrsig_of(record).map(|signature| signature.input().type_covered)
        } else {
            Some(record.record_type())
        };
        if let Some(covered) = covered
            && let Some(cap) = caps.get(&(record.name.clone(), u16::from(covered)))
        {
            record.ttl = record.ttl.min(*cap);
        }
    }
}

/// Bound a negative answer's SOA TTL by its denial proof.
///
/// RFC 4035 section 5.4: the negative TTL is also limited by the NSEC or NSEC3
/// records that prove the denial. Without this, a signed SOA with a long TTL
/// would keep an NXDOMAIN or NODATA answer cached after the denial expired.
fn cap_negative_soa_ttl(message: &mut Message) {
    let Some(denial_ttl) = message
        .authorities
        .iter()
        .filter(|record| matches!(record.record_type(), RecordType::NSEC | RecordType::NSEC3))
        .map(|record| record.ttl)
        .min()
    else {
        return;
    };

    for record in &mut message.authorities {
        let is_soa = match record.record_type() {
            RecordType::SOA => true,
            RecordType::RRSIG => dns_dnssec::rrsig_of(record)
                .is_some_and(|signature| signature.input().type_covered == RecordType::SOA),
            _ => false,
        };
        if is_soa {
            record.ttl = record.ttl.min(denial_ttl);
        }
    }
}

fn remaining(deadline: Instant, default: Duration) -> Duration {
    deadline
        .saturating_duration_since(Instant::now())
        .min(default)
}

fn min_ttl(records: &[Record]) -> u32 {
    records.iter().map(|record| record.ttl).min().unwrap_or(0)
}

fn group_rrsets(records: &[Record]) -> Vec<(Name, RecordType, Vec<Record>, u32)> {
    let mut grouped: HashMap<(Name, u16), (Vec<Record>, u32)> = HashMap::new();
    for record in records {
        let key = (record.name.clone(), u16::from(record.record_type()));
        let entry = grouped
            .entry(key)
            .or_insert_with(|| (Vec::new(), record.ttl));
        entry.0.push(record.clone());
        entry.1 = entry.1.min(record.ttl);
    }
    grouped
        .into_iter()
        .map(|((name, _), (records, ttl))| {
            let qtype = records[0].record_type();
            (name, qtype, records, ttl)
        })
        .collect()
}

/// Randomise letter case in every label (DNS 0x20).
fn randomize_case(name: &Name) -> Name {
    // `Name::to_ascii` escapes non-ASCII bytes, so the buffer is ASCII and
    // can be case-flipped in place instead of being rebuilt character by
    // character into a second `String`.
    let mut mixed = name.to_ascii().into_bytes();
    let mut rng = rand::rng();
    let mut has_upper = false;
    for byte in &mut mixed {
        if byte.is_ascii_alphabetic() && rng.random_bool(0.5) {
            *byte = byte.to_ascii_uppercase();
            has_upper = true;
        }
    }
    if !has_upper {
        // Guarantee at least one flipped bit so the response check is useful.
        if let Some(byte) = mixed.iter_mut().find(|byte| byte.is_ascii_alphabetic()) {
            *byte = byte.to_ascii_uppercase();
        }
    }
    let mixed = String::from_utf8(mixed).expect("Name::to_ascii produces ASCII");
    Name::from_ascii(&mixed).unwrap_or_else(|_| name.clone())
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, VecDeque};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use dns_cache::{InfraCache, RrsetCache};
    use dns_dnssec::{TrustAnchor, TrustStore};
    use dns_proto::{
        Algorithm, CNAME, DNSKEY, DNSSECRData, Edns, EdnsCode, EdnsOption, Message, MessageType,
        NS, NSEC, Name, OpCode, PublicKeyBuf, Query, RData, RRSIG, Record, RecordType,
        ResponseCode, SOA, SerialNumber, SigInput, TBS,
    };
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    use super::{
        Budget, ForwardServer, ForwardTransport, ForwardZone, IteratorConfig, IteratorResolver,
        MAX_CNAME_CHAIN, MAX_DEPTH, Minimized, ResponseChecks, StubZone, WalkContext,
        cap_authenticated_ttls, group_rrsets, is_local_name, is_reachability_error, note_origins,
        randomize_case, select_rrset, strip_dnssec_records,
    };
    use crate::scrub::Referral;
    use crate::{ResolveError, ResolveOptions, Security};

    #[test]
    fn do_not_query_blocks_matching_candidates() {
        let config = IteratorConfig {
            do_not_query: vec![
                "127.0.0.0/8".parse().expect("netblock"),
                "::1/128".parse().expect("netblock"),
            ],
            ..IteratorConfig::default()
        };
        let resolver = IteratorResolver::with_config(config, None).expect("resolver");

        assert!(!resolver.address_allowed(&"127.0.0.1:53".parse().expect("address")));
        assert!(!resolver.address_allowed(&"127.1.2.3:53".parse().expect("address")));
        assert!(!resolver.address_allowed(&"[::1]:53".parse().expect("address")));
        assert!(resolver.address_allowed(&"192.0.2.1:53".parse().expect("address")));
        assert!(resolver.address_allowed(&"[2001:db8::1]:53".parse().expect("address")));
    }

    #[test]
    fn randomisation_preserves_name() {
        let name = Name::from_ascii("www.example.com.").expect("name");
        for _ in 0..20 {
            let mixed = randomize_case(&name);
            assert!(mixed.to_ascii().eq_ignore_ascii_case("www.example.com."));
        }
    }

    #[test]
    fn groups_records_into_rrsets() {
        let name = Name::from_ascii("example.com.").expect("name");
        let records = vec![
            Record::from_rdata(
                name.clone(),
                60,
                RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1).into()),
            ),
            Record::from_rdata(
                name,
                30,
                RData::A(std::net::Ipv4Addr::new(192, 0, 2, 2).into()),
            ),
        ];
        let grouped = group_rrsets(&records);
        assert_eq!(grouped.len(), 1);
        assert_eq!(grouped[0].1, RecordType::A);
        assert_eq!(grouped[0].2.len(), 2);
        assert_eq!(grouped[0].3, 30);
    }

    #[test]
    fn groups_case_variant_owners_into_one_rrset() {
        let mixed = Name::from_ascii("ExAmPlE.CoM.").expect("name");
        let lower = Name::from_ascii("example.com.").expect("name");
        let records = vec![
            Record::from_rdata(
                mixed,
                60,
                RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1).into()),
            ),
            Record::from_rdata(
                lower,
                60,
                RData::A(std::net::Ipv4Addr::new(192, 0, 2, 2).into()),
            ),
        ];
        let grouped = group_rrsets(&records);
        assert_eq!(grouped.len(), 1);
        assert_eq!(grouped[0].2.len(), 2);
    }

    #[test]
    fn authenticated_ttls_are_capped_to_the_signature() {
        let now = 1_000_000;
        let mut message = response(ResponseCode::NoError);
        message.add_answer(Record::from_rdata(
            n("www.example.com."),
            3600,
            RData::A(Ipv4Addr::new(192, 0, 2, 1).into()),
        ));
        message.add_answer(rrsig(
            "www.example.com.",
            RecordType::A,
            3600,
            300,
            now + 60,
        ));
        message.add_authority(ns("example.com.", "ns.example.com."));

        cap_authenticated_ttls(&mut message, now);

        assert_eq!(message.answers[0].ttl, 60, "expiry is the tightest bound");
        assert_eq!(message.answers[1].ttl, 60, "the RRSIG TTL is capped too");
        assert_eq!(
            message.authorities[0].ttl, 300,
            "unsigned records keep their wire TTL"
        );
    }

    #[test]
    fn authenticated_ttl_uses_the_tightest_signature_field() {
        let now = 1_000_000;
        let owner = "www.example.com.";
        let cases = [
            (3600, 120, now + 600, 120), // Original TTL
            (30, 300, now + 600, 30),    // RRSIG TTL
            (3600, 300, now + 60, 60),   // Remaining signature validity
        ];

        for (rrsig_ttl, original_ttl, expiration, expected) in cases {
            let mut message = response(ResponseCode::NoError);
            message.add_answer(Record::from_rdata(
                n(owner),
                3600,
                RData::A(Ipv4Addr::new(192, 0, 2, 1).into()),
            ));
            message.add_answer(rrsig(
                owner,
                RecordType::A,
                rrsig_ttl,
                original_ttl,
                expiration,
            ));

            cap_authenticated_ttls(&mut message, now);

            assert_eq!(message.answers[0].ttl, expected);
            assert_eq!(message.answers[1].ttl, expected);
        }
    }

    #[test]
    fn earliest_expiring_signature_bounds_the_rrset() {
        let now = 1_000_000;
        let owner = "www.example.com.";
        let mut message = response(ResponseCode::NoError);
        message.add_answer(Record::from_rdata(
            n(owner),
            3600,
            RData::A(Ipv4Addr::new(192, 0, 2, 1).into()),
        ));
        message.add_answer(rrsig(owner, RecordType::A, 3600, 300, now + 600));
        message.add_answer(rrsig(owner, RecordType::A, 3600, 300, now + 60));

        cap_authenticated_ttls(&mut message, now);

        assert_eq!(message.answers[0].ttl, 60);
        assert_eq!(message.answers[1].ttl, 60);
        assert_eq!(message.answers[2].ttl, 60);
    }

    #[test]
    fn negative_soa_ttl_is_bounded_by_the_denial() {
        let now = 1_000_000;
        let mut message = response(ResponseCode::NXDomain);
        message.add_authority(soa("example.com."));
        message.add_authority(rrsig(
            "example.com.",
            RecordType::SOA,
            3600,
            3600,
            now + 100_000,
        ));
        message.add_authority(Record::from_rdata(
            n("example.com."),
            3600,
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                n("zzz.example.com."),
                vec![RecordType::SOA],
            ))),
        ));
        message.add_authority(rrsig(
            "example.com.",
            RecordType::NSEC,
            3600,
            60,
            now + 100_000,
        ));

        cap_authenticated_ttls(&mut message, now);

        // The NSEC is capped to its 60-second Original TTL; the SOA and its
        // signature must not outlive the proof that the name does not exist.
        assert_eq!(message.authorities[0].ttl, 60);
        assert_eq!(message.authorities[1].ttl, 60);
        assert_eq!(message.authorities[2].ttl, 60);
        assert_eq!(message.authorities[3].ttl, 60);
    }

    #[test]
    fn orders_backed_off_servers_last() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let resolver =
            IteratorResolver::with_config(IteratorConfig::default(), None).expect("resolver");
        let infra = std::sync::Arc::new(InfraCache::new(16));
        let resolver = resolver.with_caches(
            std::sync::Arc::new(RrsetCache::new(16)),
            std::sync::Arc::clone(&infra),
        );

        let failing = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 53);
        let healthy = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 53);
        infra.record_timeout(&failing, &Name::root());

        let ordered = resolver.ordered_servers(vec![failing, healthy], &Name::root());
        assert_eq!(ordered[0], healthy, "backed-off servers must be tried last");
        assert_eq!(ordered[1], failing);
    }

    #[tokio::test]
    async fn local_query_with_public_forwarder_is_refused() {
        let config = IteratorConfig {
            forward_zones: vec![ForwardZone {
                zone: Name::from_ascii(".").expect("root zone"),
                servers: vec![ForwardServer::from(
                    "8.8.8.8:53"
                        .parse::<std::net::SocketAddr>()
                        .expect("forwarder address"),
                )],
                forward_first: false,
                forward_fallback: false,
            }],
            ..IteratorConfig::default()
        };
        let resolver = IteratorResolver::with_config(config, None).expect("resolver");

        let response = resolver
            .resolve("host.localdomain.", RecordType::A)
            .await
            .expect("local response");

        assert_eq!(response.metadata.response_code, ResponseCode::Refused);
        assert!(response.answers.is_empty(), "refusal must carry no data");
    }

    #[tokio::test]
    async fn local_query_without_local_forwarder_is_refused() {
        let resolver = IteratorResolver::try_new().expect("resolver");

        let response = resolver
            .resolve("1.1.10.in-addr.arpa.", RecordType::PTR)
            .await
            .expect("local response");

        assert_eq!(response.metadata.response_code, ResponseCode::Refused);
    }

    #[test]
    fn local_names_cover_private_domains_and_reverse_zones() {
        for name in [
            "host.localdomain.",
            "printer.lan.",
            "10.1.168.192.in-addr.arpa.",
            "8.b.d.0.1.0.0.2.ip6.arpa.",
        ] {
            assert!(
                is_local_name(&Name::from_ascii(name).expect("name")),
                "{name}"
            );
        }
        assert!(!is_local_name(
            &Name::from_ascii("www.example.com.").expect("name")
        ));
    }

    #[test]
    fn encrypted_forwarder_is_never_local() {
        let mut server = ForwardServer {
            addr: "192.168.1.1:853".parse().expect("address"),
            transport: ForwardTransport::Tls,
            tls_name: Some("router.localdomain".to_owned()),
            path: None,
        };
        assert!(!server.is_local_plain());

        server.transport = ForwardTransport::Plain;
        server.addr = "192.168.1.1:53".parse().expect("address");
        assert!(server.is_local_plain());

        server.addr = "8.8.8.8:53".parse().expect("address");
        assert!(!server.is_local_plain());
    }

    type Script =
        Arc<Mutex<HashMap<(SocketAddr, Name, u16), VecDeque<Result<Message, ResolveError>>>>>;
    type QueryLog = Arc<Mutex<Vec<(SocketAddr, Name, RecordType)>>>;

    fn n(text: &str) -> Name {
        Name::from_ascii(text).expect("valid name")
    }

    fn response(rcode: ResponseCode) -> Message {
        let mut message = Message::new(1, MessageType::Response, OpCode::Query);
        message.metadata.response_code = rcode;
        message
    }

    fn a(owner: &str, octets: [u8; 4]) -> Record {
        Record::from_rdata(n(owner), 300, RData::A(Ipv4Addr::from(octets).into()))
    }

    fn sign_rrset(
        rrset: &[Record],
        signer: &Name,
        pair: &Ed25519KeyPair,
        key_tag: u16,
        now: u32,
    ) -> Record {
        let first = rrset.first().expect("non-empty RRset");
        let input = SigInput {
            type_covered: first.record_type(),
            algorithm: Algorithm::ED25519,
            num_labels: first.name.num_labels(),
            original_ttl: first.ttl,
            sig_expiration: SerialNumber::from(now + 3600),
            sig_inception: SerialNumber::from(now - 60),
            key_tag,
            signer_name: signer.clone(),
        };
        let tbs = TBS::from_input(&first.name, first.dns_class, &input, rrset.iter())
            .expect("canonical signed bytes");
        let signature = pair.sign(tbs.as_ref());
        Record::from_rdata(
            first.name.clone(),
            first.ttl,
            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(
                input,
                signature.as_ref().to_vec(),
            ))),
        )
    }

    /// Build an RRSIG record with explicit TTL metadata; the signature bytes
    /// are irrelevant to the TTL-capping tests.
    fn rrsig(
        owner: &str,
        covered: RecordType,
        ttl: u32,
        original_ttl: u32,
        expiration: u32,
    ) -> Record {
        let owner = n(owner);
        let input = SigInput {
            type_covered: covered,
            algorithm: Algorithm::ED25519,
            num_labels: owner.num_labels(),
            original_ttl,
            sig_expiration: SerialNumber::from(expiration),
            sig_inception: SerialNumber::from(expiration.saturating_sub(3600)),
            key_tag: 1,
            signer_name: owner.clone(),
        };
        Record::from_rdata(
            owner,
            ttl,
            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, Vec::new()))),
        )
    }

    fn ns(owner: &str, target: &str) -> Record {
        Record::from_rdata(n(owner), 300, RData::NS(NS(n(target))))
    }

    fn soa(zone: &str) -> Record {
        Record::from_rdata(
            n(zone),
            300,
            RData::SOA(SOA::new(
                n("ns.example.com."),
                n("hostmaster.example.com."),
                1,
                3600,
                600,
                86_400,
                60,
            )),
        )
    }

    fn referral_message(zone: &str, target: &str, server: SocketAddr) -> Message {
        let mut message = response(ResponseCode::NoError);
        message.add_authority(ns(zone, target));
        message.add_additional(Record::from_rdata(
            n(target),
            300,
            RData::A(
                server
                    .ip()
                    .to_string()
                    .parse::<Ipv4Addr>()
                    .expect("IPv4 glue")
                    .into(),
            ),
        ));
        message
    }

    fn empty_script() -> Script {
        Arc::new(Mutex::new(HashMap::new()))
    }

    fn empty_query_log() -> QueryLog {
        Arc::new(Mutex::new(Vec::new()))
    }

    fn queue(script: &Script, server: SocketAddr, name: &str, qtype: RecordType, message: Message) {
        let key = (server, n(name), u16::from(qtype));
        script
            .lock()
            .expect("script")
            .entry(key)
            .or_default()
            .push_back(Ok(message));
    }

    fn queue_error(
        script: &Script,
        server: SocketAddr,
        name: &str,
        qtype: RecordType,
        error: ResolveError,
    ) {
        let key = (server, n(name), u16::from(qtype));
        script
            .lock()
            .expect("script")
            .entry(key)
            .or_default()
            .push_back(Err(error));
    }

    fn scripted_resolver(config: IteratorConfig, script: Script) -> IteratorResolver {
        scripted_resolver_with_log(config, script, empty_query_log())
    }

    fn scripted_resolver_with_log(
        config: IteratorConfig,
        script: Script,
        queries: QueryLog,
    ) -> IteratorResolver {
        let mut resolver = IteratorResolver::with_config(config, None).expect("resolver");
        resolver.test_udp = Some(Arc::new(move |server, query| {
            let question = query.queries.first()?;
            let qtype = question.query_type;
            let key = (server, question.name.clone(), u16::from(qtype));
            queries
                .lock()
                .expect("query log")
                .push((server, question.name.clone(), qtype));
            // An unscripted query must fail instead of falling through to the
            // real network: reserved addresses such as 192.0.2.0/24 are routed
            // to a resolver on some hosts, which would make tests depend on
            // the environment.
            let reply = script
                .lock()
                .expect("script")
                .get_mut(&key)
                .and_then(std::collections::VecDeque::pop_front)
                .unwrap_or(Err(ResolveError::NoNameservers));
            Some(reply.map(|mut message| {
                message.metadata.id = query.metadata.id;
                message.queries = query.queries.clone();
                message
            }))
        }));
        resolver
    }

    fn plain_config(root: SocketAddr) -> IteratorConfig {
        IteratorConfig {
            root_servers: Some(vec![root]),
            case_randomization: false,
            cookies: false,
            qname_minimization: false,
            ..IteratorConfig::default()
        }
    }

    fn context<'a>(
        ancestors: &'a std::collections::HashSet<(Name, u16)>,
        depth: u32,
    ) -> WalkContext<'a> {
        WalkContext {
            depth,
            ancestors,
            deadline: Instant::now() + Duration::from_secs(10),
            budget: Arc::new(Budget::new(32)),
            recursion_desired: false,
            dnssec_ok: false,
            validating: false,
            checking_disabled: false,
            forward_only: false,
        }
    }

    #[test]
    fn budget_stops_after_the_configured_number_of_exchanges() {
        let budget = Budget::new(2);
        assert!(budget.spend());
        assert!(budget.spend());
        assert!(!budget.spend());
    }

    #[test]
    fn reachability_errors_are_distinguished_from_data_errors() {
        for error in [
            ResolveError::NoNameservers,
            ResolveError::Timeout,
            ResolveError::Io("refused".to_owned()),
        ] {
            assert!(is_reachability_error(&error), "{error}");
        }
        for error in [
            ResolveError::Cycle,
            ResolveError::DepthExceeded,
            ResolveError::CnameChainTooLong,
            ResolveError::InvalidResponse("bad".to_owned()),
        ] {
            assert!(!is_reachability_error(&error), "{error}");
        }
    }

    #[test]
    fn answering_zones_are_noted_for_each_answer_owner() {
        let mut origins = HashMap::new();
        let records = vec![a("www.example.com.", [192, 0, 2, 1])];
        note_origins(&mut origins, &records, None);
        assert!(origins.is_empty());

        note_origins(&mut origins, &records, Some(&n("example.com.")));
        assert_eq!(
            origins.get(&n("www.example.com.")),
            Some(&n("example.com."))
        );
    }

    #[test]
    fn answer_records_are_stripped_for_clients_without_dnssec() {
        let mut message = Message::new(1, MessageType::Response, OpCode::Query);
        message.add_answer(a("www.example.com.", [192, 0, 2, 1]));
        message.add_answer(Record::from_rdata(
            n("example.com."),
            300,
            RData::DNSSEC(dns_proto::DNSSECRData::DNSKEY(
                dns_proto::DNSKEY::with_flags(
                    257,
                    dns_proto::PublicKeyBuf::new(vec![7; 32], dns_proto::Algorithm::ED25519),
                ),
            )),
        ));
        message.add_answer(Record::from_rdata(
            n("example.com."),
            300,
            RData::DNSSEC(dns_proto::DNSSECRData::DS(dns_proto::DS::new(
                1,
                dns_proto::Algorithm::ED25519,
                dns_proto::DigestType::SHA256,
                vec![3; 32],
            ))),
        ));

        strip_dnssec_records(&mut message, RecordType::DNSKEY);
        assert_eq!(message.answers.len(), 2);
        assert_eq!(message.answers[1].record_type(), RecordType::DNSKEY);

        strip_dnssec_records(&mut message, RecordType::A);
        assert_eq!(message.answers.len(), 1);
    }

    #[test]
    fn finish_response_removes_upstream_edns_and_clamps_ttls() {
        let resolver = IteratorResolver::with_config(
            IteratorConfig {
                min_ttl: 30,
                max_ttl: 120,
                ..IteratorConfig::default()
            },
            None,
        )
        .expect("resolver");
        let mut message = Message::new(1, MessageType::Response, OpCode::Query);
        message.edns = Some(Edns::new());
        message.add_answer(Record::from_rdata(
            n("www.example.com."),
            999,
            RData::A(Ipv4Addr::LOCALHOST.into()),
        ));

        let finished = resolver.finish_response(message);

        assert!(finished.edns.is_none());
        assert_eq!(finished.answers[0].ttl, 120);
    }

    #[test]
    fn locally_built_responses_keep_the_question_and_authorities() {
        let resolver =
            IteratorResolver::with_config(IteratorConfig::default(), None).expect("resolver");
        let authorities = vec![Record::from_rdata(
            n("example.com."),
            60,
            RData::SOA(SOA::new(
                n("ns.example.com."),
                n("hostmaster.example.com."),
                1,
                3600,
                600,
                86_400,
                60,
            )),
        )];
        let negative = resolver.negative_message(&n("www.example.com."), RecordType::A, {
            let mut message = response(ResponseCode::NXDomain);
            message.authorities = authorities;
            message
        });
        assert_eq!(negative.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(negative.queries[0].name, n("www.example.com."));
        assert_eq!(negative.authorities.len(), 1);

        let refused = resolver.refused(&n("host.localdomain."), RecordType::A);
        assert_eq!(
            refused.message.metadata.response_code,
            ResponseCode::Refused
        );
        assert!(refused.message.answers.is_empty());
    }

    #[test]
    fn build_query_controls_edns_flags_and_cookies() {
        let resolver = IteratorResolver::with_config(
            IteratorConfig {
                cookies: true,
                edns_payload: 1232,
                ..IteratorConfig::default()
            },
            None,
        )
        .expect("resolver");
        let server: SocketAddr = "192.0.2.53:53".parse().expect("server");
        let query =
            resolver.build_query(&n("www.example.com."), RecordType::A, server, false, true);
        let edns = query.edns.as_ref().expect("EDNS");
        assert_eq!(edns.version(), 0);
        assert_eq!(edns.max_payload(), 1232);
        assert!(edns.flags().dnssec_ok);
        assert!(edns.option(EdnsCode::Cookie).is_some());
        assert!(!query.metadata.recursion_desired);

        let query = resolver.build_query_with_cookies(
            &n("www.example.com."),
            RecordType::A,
            server,
            true,
            false,
            false,
        );
        let edns = query.edns.as_ref().expect("EDNS");
        assert!(!edns.flags().dnssec_ok);
        assert!(edns.option(EdnsCode::Cookie).is_none());
        assert!(query.metadata.recursion_desired);
    }

    #[test]
    fn response_valid_enforces_identity_question_and_cookie() {
        let resolver = IteratorResolver::with_config(
            IteratorConfig {
                cookies: true,
                case_randomization: false,
                ..IteratorConfig::default()
            },
            None,
        )
        .expect("resolver");
        let server: SocketAddr = "192.0.2.53:53".parse().expect("server");
        let name = n("www.example.com.");
        let query = resolver.build_query(&name, RecordType::A, server, false, false);
        let mut reply = response(ResponseCode::NoError);
        reply.metadata.id = query.metadata.id;
        reply.queries = query.queries.clone();
        let mut edns = Edns::new();
        edns.options_mut()
            .insert(resolver.cookies().option_for(server));
        reply.edns = Some(edns);
        let checks = ResponseChecks {
            require_case: false,
            require_cookie: true,
        };

        assert!(resolver.response_valid(&query, &name, RecordType::A, checks, &reply, server));

        let mut bad = reply.clone();
        bad.metadata.id = bad.metadata.id.wrapping_add(1);
        assert!(!resolver.response_valid(&query, &name, RecordType::A, checks, &bad, server));

        let mut bad = reply.clone();
        bad.metadata.message_type = MessageType::Query;
        assert!(!resolver.response_valid(&query, &name, RecordType::A, checks, &bad, server));

        let mut bad = reply.clone();
        bad.metadata.op_code = OpCode::Update;
        assert!(!resolver.response_valid(&query, &name, RecordType::A, checks, &bad, server));

        let mut bad = reply.clone();
        bad.queries[0].query_type = RecordType::AAAA;
        assert!(!resolver.response_valid(&query, &name, RecordType::A, checks, &bad, server));

        let mut bad = reply.clone();
        edns = Edns::new();
        edns.options_mut()
            .insert(EdnsOption::Unknown(10, vec![0u8; 8]));
        bad.edns = Some(edns);
        assert!(!resolver.response_valid(&query, &name, RecordType::A, checks, &bad, server));

        let mixed_case = n("WwW.ExAmPlE.CoM.");
        let case_checks = ResponseChecks {
            require_case: true,
            require_cookie: false,
        };
        assert!(resolver.response_valid(&query, &name, RecordType::A, case_checks, &reply, server));
        assert!(!resolver.response_valid(
            &query,
            &mixed_case,
            RecordType::A,
            case_checks,
            &reply,
            server
        ));
    }

    #[test]
    fn root_addresses_filter_glue_by_bailiwick_family_and_policy() {
        let root: SocketAddr = "192.0.2.53:53".parse().expect("root");
        let mut message = response(ResponseCode::NoError);
        message.add_authority(ns(".", "a.root-servers.net."));
        message.add_authority(ns(".", "b.root-servers.net."));
        message.add_additional(a("a.root-servers.net.", [192, 0, 2, 1]));
        message.add_additional(a("a.root-servers.net.", [192, 0, 2, 1]));
        message.add_additional(Record::from_rdata(
            n("a.root-servers.net."),
            300,
            RData::AAAA(Ipv6Addr::LOCALHOST.into()),
        ));
        message.add_additional(a("b.root-servers.net.", [127, 0, 0, 1]));
        message.add_additional(a("unrelated.root-servers.net.", [192, 0, 2, 9]));
        message.add_authority(ns("com.", "a.gtld-servers.net."));

        let config = IteratorConfig {
            nameserver_port: 5353,
            allow_ipv6: false,
            do_not_query: vec!["127.0.0.0/8".parse().expect("netblock")],
            ..plain_config(root)
        };
        let resolver = IteratorResolver::with_config(config, None).expect("resolver");
        assert_eq!(
            resolver.root_addresses(&message),
            vec!["192.0.2.1:5353".parse().expect("glue")]
        );

        let config = IteratorConfig {
            nameserver_port: 5353,
            ..plain_config(root)
        };
        let resolver = IteratorResolver::with_config(config, None).expect("resolver");
        let addresses = resolver.root_addresses(&message);
        assert_eq!(addresses.len(), 3);
        assert!(addresses.contains(&"[::1]:5353".parse().expect("IPv6 glue")));
        assert!(addresses.contains(&"127.0.0.1:5353".parse().expect("permitted glue")));
    }

    #[test]
    fn zone_selection_prefers_the_longest_suffix() {
        let server = ForwardServer::from("192.0.2.53:53".parse::<SocketAddr>().expect("server"));
        let config = IteratorConfig {
            forward_zones: vec![
                ForwardZone {
                    zone: n("com."),
                    servers: vec![server.clone()],
                    forward_first: false,
                    forward_fallback: false,
                },
                ForwardZone {
                    zone: n("example.com."),
                    servers: vec![server.clone()],
                    forward_first: false,
                    forward_fallback: false,
                },
            ],
            stub_zones: vec![
                StubZone {
                    zone: n("example.com."),
                    servers: vec![server.clone()],
                    stub_first: false,
                    prime: false,
                    no_cache: false,
                },
                StubZone {
                    zone: n("internal.example.com."),
                    servers: vec![server],
                    stub_first: false,
                    prime: false,
                    no_cache: false,
                },
            ],
            ..IteratorConfig::default()
        };
        let resolver = IteratorResolver::with_config(config, None).expect("resolver");

        assert_eq!(
            resolver
                .forward_zone(&n("www.example.com."))
                .map(|zone| zone.zone.clone()),
            Some(n("example.com."))
        );
        assert_eq!(
            resolver
                .forward_zone(&n("other.net."))
                .map(|zone| zone.zone.clone()),
            None
        );
        assert_eq!(
            resolver
                .stub_zone(&n("host.internal.example.com."))
                .map(|zone| zone.zone.clone()),
            Some(n("internal.example.com."))
        );
        assert_eq!(
            resolver
                .stub_zone(&n("www.other.net."))
                .map(|zone| zone.zone.clone()),
            None
        );
    }

    #[test]
    fn skips_disabled_address_families() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

        let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 53);
        let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 53);

        let config = IteratorConfig {
            allow_ipv6: false,
            ..IteratorConfig::default()
        };
        let resolver = IteratorResolver::with_config(config, None).expect("resolver");
        assert_eq!(
            resolver.ordered_servers(vec![v4, v6], &Name::root()),
            vec![v4],
            "do_ip6 = false must drop IPv6 upstreams"
        );

        let config = IteratorConfig {
            allow_ipv4: false,
            ..IteratorConfig::default()
        };
        let resolver = IteratorResolver::with_config(config, None).expect("resolver");
        assert_eq!(
            resolver.ordered_servers(vec![v4, v6], &Name::root()),
            vec![v6],
            "do_ip4 = false must drop IPv4 upstreams"
        );
    }

    #[tokio::test]
    async fn minimisation_walks_labels_and_follows_referrals() {
        let root: SocketAddr = "127.0.0.1:5300".parse().expect("root");
        let tld: SocketAddr = "127.0.0.2:53".parse().expect("TLD");
        let child: SocketAddr = "127.0.0.3:53".parse().expect("child");
        let script = empty_script();
        queue(
            &script,
            root,
            "com.",
            RecordType::NS,
            response(ResponseCode::NoError),
        );
        queue(
            &script,
            root,
            "www.example.com.",
            RecordType::A,
            referral_message("com.", "ns.com.", tld),
        );
        queue(
            &script,
            tld,
            "www.example.com.",
            RecordType::A,
            referral_message("example.com.", "ns.example.com.", child),
        );
        let mut answer = response(ResponseCode::NoError);
        answer.add_answer(a("www.example.com.", [192, 0, 2, 7]));
        queue(&script, child, "www.example.com.", RecordType::A, answer);

        let config = IteratorConfig {
            qname_minimization: true,
            ..plain_config(root)
        };
        let resolver = scripted_resolver(config, Arc::clone(&script));
        let message = resolver
            .resolve("www.example.com.", RecordType::A)
            .await
            .expect("resolved answer");

        assert_eq!(message.answers.len(), 1);
        assert_eq!(
            message.answers[0].data,
            RData::A(Ipv4Addr::new(192, 0, 2, 7).into())
        );
        assert!(
            script
                .lock()
                .expect("script")
                .values()
                .all(|queued| queued.is_empty()),
            "every minimisation step should have been queried"
        );
    }

    #[tokio::test]
    async fn strict_minimisation_returns_an_intermediate_nxdomain() {
        let root: SocketAddr = "127.0.0.1:5300".parse().expect("root");
        let script = empty_script();
        let mut denial = response(ResponseCode::NXDomain);
        denial.add_authority(Record::from_rdata(
            n("."),
            60,
            RData::SOA(SOA::new(
                n("ns.root."),
                n("hostmaster.root."),
                1,
                3600,
                600,
                86_400,
                60,
            )),
        ));
        queue(&script, root, "com.", RecordType::NS, denial);

        let config = IteratorConfig {
            qname_minimization: true,
            qname_minimization_strict: true,
            ..plain_config(root)
        };
        let resolver = scripted_resolver(config, Arc::clone(&script));
        let message = resolver
            .resolve("www.example.com.", RecordType::A)
            .await
            .expect("minimised denial");

        assert_eq!(message.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(message.queries[0].name, n("www.example.com."));
        assert!(
            script
                .lock()
                .expect("script")
                .values()
                .all(|q| q.is_empty())
        );
    }

    #[tokio::test]
    async fn minimisation_relaxes_after_an_alias_answer() {
        let root: SocketAddr = "127.0.0.1:5300".parse().expect("root");
        let script = empty_script();
        let mut step = response(ResponseCode::NoError);
        step.add_answer(Record::from_rdata(
            n("com."),
            300,
            RData::CNAME(CNAME(n("other-com."))),
        ));
        queue(&script, root, "com.", RecordType::NS, step);
        let mut answer = response(ResponseCode::NoError);
        answer.add_answer(a("www.example.com.", [192, 0, 2, 5]));
        queue(&script, root, "www.example.com.", RecordType::A, answer);

        let config = IteratorConfig {
            qname_minimization: true,
            ..plain_config(root)
        };
        let resolver = scripted_resolver(config, Arc::clone(&script));
        let message = resolver
            .resolve("www.example.com.", RecordType::A)
            .await
            .expect("resolved after relaxation");

        assert_eq!(message.answers.len(), 1);
        assert!(
            script
                .lock()
                .expect("script")
                .values()
                .all(|q| q.is_empty())
        );
    }

    #[tokio::test]
    async fn referral_outside_the_query_ancestry_is_rejected() {
        let root: SocketAddr = "127.0.0.1:5300".parse().expect("root");
        let script = empty_script();
        queue(
            &script,
            root,
            "www.example.com.",
            RecordType::A,
            referral_message(
                "other.net.",
                "ns.other.net.",
                "127.0.0.1:5301".parse().expect("ns"),
            ),
        );

        let resolver = scripted_resolver(plain_config(root), script);
        let error = resolver
            .resolve("www.example.com.", RecordType::A)
            .await
            .expect_err("foreign referral");
        assert!(matches!(error, ResolveError::NoNameservers), "{error}");
    }

    #[tokio::test]
    async fn out_of_bailiwick_glue_is_resolved_separately() {
        let root: SocketAddr = "127.0.0.1:5300".parse().expect("root");
        let tld: SocketAddr = "127.0.0.2:53".parse().expect("TLD");
        let child: SocketAddr = "192.0.2.99:53".parse().expect("child");
        let script = empty_script();
        queue(
            &script,
            root,
            "www.example.com.",
            RecordType::A,
            referral_message("com.", "ns.com.", tld),
        );
        let mut poisoned = response(ResponseCode::NoError);
        poisoned.add_authority(ns("example.com.", "ns.other.net."));
        poisoned.add_additional(a("ns.other.net.", [192, 0, 2, 99]));
        queue(&script, tld, "www.example.com.", RecordType::A, poisoned);
        let mut address_answer = response(ResponseCode::NoError);
        address_answer.add_answer(a("ns.other.net.", [192, 0, 2, 99]));
        queue(
            &script,
            root,
            "ns.other.net.",
            RecordType::A,
            address_answer,
        );
        let mut answer = response(ResponseCode::NoError);
        answer.add_answer(a("www.example.com.", [192, 0, 2, 7]));
        queue(&script, child, "www.example.com.", RecordType::A, answer);

        let resolver = scripted_resolver(plain_config(root), Arc::clone(&script));
        let message = resolver
            .resolve("www.example.com.", RecordType::A)
            .await
            .expect("resolved with a separately resolved nameserver");

        assert_eq!(message.answers.len(), 1);
        assert_eq!(
            message.answers[0].data,
            RData::A(Ipv4Addr::new(192, 0, 2, 7).into())
        );
        assert!(
            script
                .lock()
                .expect("script")
                .values()
                .all(|q| q.is_empty())
        );
    }

    #[tokio::test]
    async fn stub_zone_with_no_cache_does_not_populate_the_rrset_cache() {
        let server: SocketAddr = "192.0.2.53:53".parse().expect("stub server");
        let cache = Arc::new(RrsetCache::new(64));
        let script = empty_script();
        let mut answer = response(ResponseCode::NoError);
        answer.add_answer(a("www.example.com.", [192, 0, 2, 1]));
        queue(&script, server, "www.example.com.", RecordType::A, answer);

        let config = IteratorConfig {
            stub_zones: vec![StubZone {
                zone: n("example.com."),
                servers: vec![ForwardServer::from(server)],
                stub_first: false,
                prime: false,
                no_cache: true,
            }],
            ..plain_config(server)
        };
        let resolver = scripted_resolver(config, script)
            .with_caches(Arc::clone(&cache), Arc::new(InfraCache::new(16)));

        let message = resolver
            .resolve("www.example.com.", RecordType::A)
            .await
            .expect("stub answer");
        assert_eq!(message.answers.len(), 1);
        assert!(cache.get(&n("www.example.com."), RecordType::A).is_none());
    }

    #[tokio::test]
    async fn forward_zone_answers_directly_and_caches_the_result() {
        let server: SocketAddr = "192.0.2.53:53".parse().expect("forwarder");
        let cache = Arc::new(RrsetCache::new(64));
        let script = empty_script();
        let mut answer = response(ResponseCode::NoError);
        answer.add_answer(a("www.example.com.", [192, 0, 2, 1]));
        queue(&script, server, "www.example.com.", RecordType::A, answer);

        let config = IteratorConfig {
            forward_zones: vec![ForwardZone {
                zone: n("example.com."),
                servers: vec![ForwardServer::from(server)],
                forward_first: false,
                forward_fallback: false,
            }],
            ..plain_config(server)
        };
        let resolver = scripted_resolver(config, script)
            .with_caches(Arc::clone(&cache), Arc::new(InfraCache::new(16)));

        let message = resolver
            .resolve("www.example.com.", RecordType::A)
            .await
            .expect("forwarded answer");
        assert_eq!(message.answers.len(), 1);
        assert!(cache.get(&n("www.example.com."), RecordType::A).is_some());
    }

    #[tokio::test]
    async fn resolve_with_options_honours_checking_disabled() {
        let forwarder: SocketAddr = "192.0.2.53:53".parse().expect("forwarder");
        let zone = n("example.com.");
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("key seed");
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("key pair");
        let dnskey = DNSKEY::with_flags(
            257,
            PublicKeyBuf::new(pair.public_key().as_ref().to_vec(), Algorithm::ED25519),
        );
        let key_tag = dnskey.calculate_key_tag().expect("key tag");
        let key_record = Record::from_rdata(
            zone.clone(),
            3600,
            RData::DNSSEC(DNSSECRData::DNSKEY(dnskey)),
        );
        let now = u32::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock")
                .as_secs(),
        )
        .expect("Unix time fits in u32");

        let addresses = vec![a("www.example.com.", [192, 0, 2, 1])];
        let mut answer = response(ResponseCode::NoError);
        answer.answers = addresses.clone();
        answer
            .answers
            .push(sign_rrset(&addresses, &zone, &pair, key_tag, now));

        let mut dnskeys = response(ResponseCode::NoError);
        dnskeys.answers.push(key_record.clone());
        dnskeys.answers.push(sign_rrset(
            std::slice::from_ref(&key_record),
            &zone,
            &pair,
            key_tag,
            now,
        ));

        let trust_store = TrustStore::default();
        trust_store.insert(TrustAnchor::from_keys(zone.clone(), vec![key_record]));
        let config = IteratorConfig {
            forward_zones: vec![ForwardZone {
                zone: zone.clone(),
                servers: vec![ForwardServer::from(forwarder)],
                forward_first: false,
                forward_fallback: false,
            }],
            dnssec_validation: true,
            trust_store,
            val_clean_additional: true,
            cookies: false,
            case_randomization: false,
            qname_minimization: false,
            ..plain_config(forwarder)
        };
        let script = empty_script();
        queue(
            &script,
            forwarder,
            "www.example.com.",
            RecordType::A,
            answer.clone(),
        );
        queue(
            &script,
            forwarder,
            "www.example.com.",
            RecordType::A,
            answer,
        );
        let mut resolver = scripted_resolver(config, script);
        resolver.test_fetch = Some(Arc::new(move |name, qtype| {
            (name == &zone && qtype == RecordType::DNSKEY).then(|| Ok(dnskeys.clone()))
        }));

        for checking_disabled in [false, true] {
            let resolved = resolver
                .resolve_with_options(
                    "www.example.com.",
                    RecordType::A,
                    ResolveOptions {
                        dnssec_ok: true,
                        checking_disabled,
                    },
                )
                .await
                .expect("validated answer");
            assert_eq!(resolved.security, Security::Secure);
            assert_eq!(resolved.message.metadata.authentic_data, !checking_disabled);
            assert_eq!(resolved.message.answers.len(), 2);
        }
    }

    #[tokio::test]
    async fn a_failing_local_forwarder_returns_refused() {
        let server: SocketAddr = "127.0.0.1:5300".parse().expect("local forwarder");
        let script = empty_script();
        queue_error(
            &script,
            server,
            "host.localdomain.",
            RecordType::A,
            ResolveError::Io("connection refused".to_owned()),
        );
        let config = IteratorConfig {
            forward_zones: vec![ForwardZone {
                zone: n("."),
                servers: vec![ForwardServer::from(server)],
                forward_first: false,
                forward_fallback: false,
            }],
            ..plain_config(server)
        };
        let resolver = scripted_resolver(config, script);

        let message = resolver
            .resolve("host.localdomain.", RecordType::A)
            .await
            .expect("local refusal");
        assert_eq!(message.metadata.response_code, ResponseCode::Refused);
    }

    #[tokio::test]
    async fn resolve_inner_guards_depth_deadlines_and_cycles() {
        let resolver =
            IteratorResolver::with_config(IteratorConfig::default(), None).expect("resolver");
        let name = n("example.com.");
        let ancestors = std::collections::HashSet::new();

        let deep = context(&ancestors, MAX_DEPTH + 1);
        assert!(matches!(
            resolver
                .resolve_inner(name.clone(), RecordType::A, deep)
                .await,
            Err(ResolveError::DepthExceeded)
        ));

        let expired = WalkContext {
            deadline: Instant::now() - Duration::from_secs(1),
            ..context(&ancestors, 0)
        };
        assert!(matches!(
            resolver
                .resolve_inner(name.clone(), RecordType::A, expired)
                .await,
            Err(ResolveError::Timeout)
        ));

        let visited = std::collections::HashSet::from([(name.clone(), u16::from(RecordType::A))]);
        let cyclic = context(&visited, 0);
        assert!(matches!(
            resolver.resolve_inner(name, RecordType::A, cyclic).await,
            Err(ResolveError::Cycle)
        ));
    }

    #[tokio::test]
    async fn answer_chain_keeps_in_bailiwick_aliases_with_origins() {
        let resolver =
            IteratorResolver::with_config(IteratorConfig::default(), None).expect("resolver");
        let ancestors = std::collections::HashSet::new();
        let mut message = response(ResponseCode::NoError);
        message.add_answer(Record::from_rdata(
            n("alias.example.com."),
            300,
            RData::CNAME(CNAME(n("www.example.com."))),
        ));
        message.add_answer(a("www.example.com.", [192, 0, 2, 1]));

        let answer = resolver
            .answer_chain(
                &n("alias.example.com."),
                RecordType::A,
                &message,
                context(&ancestors, 0),
                Some(&n("example.com.")),
            )
            .await
            .expect("chain result")
            .expect("chained answer");

        assert_eq!(answer.message.answers.len(), 2);
        assert_eq!(
            answer.origins.get(&n("alias.example.com.")),
            Some(&n("example.com."))
        );
        assert_eq!(
            answer.origins.get(&n("www.example.com.")),
            Some(&n("example.com."))
        );
    }

    #[tokio::test]
    async fn answer_chain_detects_cycles_and_overlong_chains() {
        let resolver =
            IteratorResolver::with_config(IteratorConfig::default(), None).expect("resolver");
        let ancestors = std::collections::HashSet::new();
        let mut cycle = response(ResponseCode::NoError);
        cycle.add_answer(Record::from_rdata(
            n("a.example.com."),
            300,
            RData::CNAME(CNAME(n("b.example.com."))),
        ));
        cycle.add_answer(Record::from_rdata(
            n("b.example.com."),
            300,
            RData::CNAME(CNAME(n("a.example.com."))),
        ));
        assert!(matches!(
            resolver
                .answer_chain(
                    &n("a.example.com."),
                    RecordType::A,
                    &cycle,
                    context(&ancestors, 0),
                    Some(&n("example.com.")),
                )
                .await,
            Err(ResolveError::Cycle)
        ));

        let mut long = response(ResponseCode::NoError);
        for index in 0..=MAX_CNAME_CHAIN {
            long.add_answer(Record::from_rdata(
                n(&format!("cname{index}.example.com.")),
                300,
                RData::CNAME(CNAME(n(&format!("cname{}.example.com.", index + 1)))),
            ));
        }
        assert!(matches!(
            resolver
                .answer_chain(
                    &n("cname0.example.com."),
                    RecordType::A,
                    &long,
                    context(&ancestors, 0),
                    Some(&n("example.com.")),
                )
                .await,
            Err(ResolveError::CnameChainTooLong)
        ));
    }

    #[tokio::test]
    async fn answer_chain_resolves_out_of_bailiwick_targets_separately() {
        let root: SocketAddr = "192.0.2.53:53".parse().expect("root");
        let script = empty_script();
        let mut target_answer = response(ResponseCode::NoError);
        target_answer.add_answer(a("target.example.net.", [192, 0, 2, 8]));
        queue(
            &script,
            root,
            "target.example.net.",
            RecordType::A,
            target_answer,
        );
        let resolver = scripted_resolver(plain_config(root), Arc::clone(&script));
        let ancestors = std::collections::HashSet::new();
        let mut message = response(ResponseCode::NoError);
        message.add_answer(Record::from_rdata(
            n("alias.example.com."),
            300,
            RData::CNAME(CNAME(n("target.example.net."))),
        ));
        message.add_answer(a("target.example.net.", [6, 6, 6, 6]));

        let answer = resolver
            .answer_chain(
                &n("alias.example.com."),
                RecordType::A,
                &message,
                context(&ancestors, 0),
                Some(&n("example.com.")),
            )
            .await
            .expect("chain result")
            .expect("separately resolved target");

        assert_eq!(answer.message.answers.len(), 2);
        assert_eq!(
            answer.message.answers[1].data,
            RData::A(Ipv4Addr::new(192, 0, 2, 8).into())
        );
        assert_eq!(
            answer.origins.get(&n("target.example.net.")),
            Some(&Name::root())
        );
        assert!(
            script
                .lock()
                .expect("script")
                .values()
                .all(|q| q.is_empty())
        );
    }

    #[tokio::test]
    async fn referral_servers_uses_only_allowed_glue_addresses() {
        let config = IteratorConfig {
            nameserver_port: 5353,
            allow_ipv6: false,
            ..IteratorConfig::default()
        };
        let resolver = IteratorResolver::with_config(config, None).expect("resolver");
        let referral = Referral {
            zone: n("example.com."),
            nameservers: vec![n("ns1.example.com."), n("ns2.example.com.")],
            nameserver_records: Vec::new(),
            glue: vec![
                a("ns1.example.com.", [192, 0, 2, 1]),
                Record::from_rdata(
                    n("ns2.example.com."),
                    300,
                    RData::AAAA(Ipv6Addr::LOCALHOST.into()),
                ),
            ],
        };
        let ancestors = std::collections::HashSet::new();

        let servers = resolver
            .referral_servers(&referral, &context(&ancestors, 0))
            .await
            .expect("IPv4 glue");
        assert_eq!(servers, vec!["192.0.2.1:5353".parse().expect("glue")]);

        let config = IteratorConfig {
            nameserver_port: 5353,
            allow_ipv4: false,
            ..IteratorConfig::default()
        };
        let resolver = IteratorResolver::with_config(config, None).expect("resolver");
        let servers = resolver
            .referral_servers(&referral, &context(&ancestors, 0))
            .await
            .expect("IPv6 glue");
        assert_eq!(servers, vec!["[::1]:5353".parse().expect("glue")]);
    }

    #[tokio::test]
    async fn cached_delegations_and_cache_writes_respect_bailiwick() {
        let cache = Arc::new(RrsetCache::new(64));
        let resolver = IteratorResolver::with_config(IteratorConfig::default(), None)
            .expect("resolver")
            .with_caches(Arc::clone(&cache), Arc::new(InfraCache::new(16)));
        cache.insert(
            n("example.com."),
            RecordType::NS,
            vec![ns("example.com.", "ns.example.com.")],
            Duration::from_secs(300),
        );
        cache.insert(
            n("ns.example.com."),
            RecordType::A,
            vec![a("ns.example.com.", [192, 0, 2, 1])],
            Duration::from_secs(300),
        );

        assert_eq!(
            resolver.cached_delegation(&n("www.example.com.")),
            Some((
                n("example.com."),
                vec!["192.0.2.1:53".parse().expect("glue")]
            ))
        );
        assert_eq!(resolver.cached_delegation(&n("other.net.")), None);

        let referral = Referral {
            zone: n("sub.example.com."),
            nameservers: vec![n("ns.sub.example.com.")],
            nameserver_records: vec![ns("sub.example.com.", "ns.sub.example.com.")],
            glue: vec![a("ns.sub.example.com.", [192, 0, 2, 2])],
        };
        resolver.cache_referral(&referral);
        assert!(cache.get(&n("sub.example.com."), RecordType::NS).is_some());
        assert!(
            cache
                .get(&n("ns.sub.example.com."), RecordType::A)
                .is_some()
        );

        let mut message = response(ResponseCode::NoError);
        message.add_answer(a("www.sub.example.com.", [192, 0, 2, 3]));
        message.add_answer(a("foreign.net.", [6, 6, 6, 6]));
        resolver.cache_answers(&message, Some(&n("sub.example.com.")));
        assert!(
            cache
                .get(&n("www.sub.example.com."), RecordType::A)
                .is_some()
        );
        assert!(cache.get(&n("foreign.net."), RecordType::A).is_none());

        resolver.cache_answers(&message, None);
        assert!(cache.get(&n("foreign.net."), RecordType::A).is_some());
    }

    #[tokio::test]
    async fn root_priming_learns_addresses_and_disables_pinned_roots() {
        let seed: SocketAddr = "192.0.2.53:53".parse().expect("seed");
        let script = empty_script();
        let mut priming = response(ResponseCode::NoError);
        priming.metadata.authoritative = true;
        priming.add_authority(ns(".", "a.root-servers.net."));
        priming.add_additional(a("a.root-servers.net.", [192, 0, 2, 4]));
        queue(&script, seed, ".", RecordType::NS, priming);

        let config = IteratorConfig {
            root_servers: None,
            bootstrap_servers: Some(vec![seed]),
            ..plain_config(seed)
        };
        let resolver = scripted_resolver(config, Arc::clone(&script));
        resolver.prime().await.expect("priming");

        assert_eq!(
            resolver.root_servers(),
            vec!["192.0.2.4:53".parse().expect("primed root")]
        );
        assert!(
            script
                .lock()
                .expect("script")
                .values()
                .all(|q| q.is_empty())
        );
        resolver
            .prime_if_stale()
            .await
            .expect("fresh priming is skipped");

        let pinned: SocketAddr = "192.0.2.9:53".parse().expect("pinned root");
        let config = IteratorConfig {
            root_servers: Some(vec![pinned]),
            ..IteratorConfig::default()
        };
        let resolver = IteratorResolver::with_config(config, None).expect("resolver");
        assert_eq!(resolver.root_servers(), vec![pinned]);
        resolver
            .prime()
            .await
            .expect("pinned roots need no priming");
        resolver
            .prime_if_stale()
            .await
            .expect("pinned roots need no refresh");
    }

    #[tokio::test]
    async fn priming_without_root_addresses_reports_an_error() {
        let seed: SocketAddr = "192.0.2.53:53".parse().expect("seed");
        let script = empty_script();
        let mut priming = response(ResponseCode::NoError);
        priming.metadata.authoritative = true;
        priming.add_authority(ns(".", "a.root-servers.net."));
        queue(&script, seed, ".", RecordType::NS, priming);

        let config = IteratorConfig {
            root_servers: None,
            bootstrap_servers: Some(vec![seed]),
            ..plain_config(seed)
        };
        let resolver = scripted_resolver(config, script);
        let error = resolver.prime().await.expect_err("no glue");
        assert!(matches!(error, ResolveError::InvalidResponse(_)), "{error}");

        assert!(resolver.prime_state.read().last_success.is_none());
    }

    #[tokio::test]
    async fn priming_requires_an_authoritative_reply() {
        let seed: SocketAddr = "192.0.2.53:53".parse().expect("seed");
        let script = empty_script();
        let mut priming = response(ResponseCode::NoError);
        priming.add_authority(ns(".", "a.root-servers.net."));
        priming.add_additional(a("a.root-servers.net.", [192, 0, 2, 4]));
        queue(&script, seed, ".", RecordType::NS, priming);

        let config = IteratorConfig {
            root_servers: None,
            bootstrap_servers: Some(vec![seed]),
            ..plain_config(seed)
        };
        let resolver = scripted_resolver(config, script);
        let error = resolver.prime().await.expect_err("AA must be required");
        assert!(matches!(error, ResolveError::InvalidResponse(_)), "{error}");
        assert!(resolver.prime_state.read().last_success.is_none());
    }

    #[test]
    fn priming_keeps_root_addresses_inside_the_hint_set() {
        let hint: SocketAddr = "198.41.0.4:53".parse().expect("root hint");
        let attacker: SocketAddr = "203.0.113.9:53".parse().expect("attacker");
        let config = IteratorConfig {
            root_servers: None,
            bootstrap_servers: None,
            ..plain_config(hint)
        };
        let resolver = IteratorResolver::with_config(config, None).expect("resolver");

        assert_eq!(
            resolver.trusted_root_addresses(vec![hint, attacker]),
            vec![hint]
        );
    }

    #[tokio::test]
    async fn exchange_and_helper_edge_cases_cover_zero_and_empty_paths() {
        let server: SocketAddr = "192.0.2.53:53".parse().expect("server");
        let name = n("www.example.com.");
        let resolver = IteratorResolver::with_config(plain_config(server), None).expect("resolver");
        let ancestors = std::collections::HashSet::new();

        assert!(!Budget::new(0).spend());

        let encrypted = ForwardServer {
            transport: ForwardTransport::Tls,
            ..ForwardServer::from(server)
        };
        assert!(!encrypted.is_local_plain());

        let query = resolver.build_query(&name, RecordType::A, server, false, false);
        let no_budget = WalkContext {
            budget: Arc::new(Budget::new(0)),
            ..context(&ancestors, 0)
        };
        assert!(matches!(
            resolver
                .exchange(server, &name, RecordType::A, &no_budget, &Name::root())
                .await,
            Err(ResolveError::DepthExceeded)
        ));
        assert!(matches!(
            resolver
                .forward_exchange(&encrypted, &name, RecordType::A, &no_budget)
                .await,
            Err(ResolveError::DepthExceeded)
        ));

        let expired = WalkContext {
            deadline: Instant::now() - Duration::from_secs(1),
            ..context(&ancestors, 0)
        };
        assert!(matches!(
            resolver
                .udp_exchange(server, &query, expired.deadline)
                .await,
            Err(ResolveError::Timeout)
        ));
        assert!(matches!(
            resolver
                .udp_exchange_with_retry(
                    server,
                    &query,
                    expired.deadline,
                    &Name::root(),
                    &Budget::new(100)
                )
                .await,
            Err(ResolveError::Timeout)
        ));
        assert!(matches!(
            resolver
                .query_servers(
                    &[],
                    &name,
                    RecordType::A,
                    &context(&ancestors, 0),
                    &Name::root()
                )
                .await,
            Err(ResolveError::NoNameservers)
        ));
        assert!(matches!(
            resolver
                .query_stub_servers(&[], &name, RecordType::A, &context(&ancestors, 0))
                .await,
            Err(ResolveError::NoNameservers)
        ));
        let empty_referral = Referral {
            zone: name.clone(),
            nameservers: Vec::new(),
            nameserver_records: Vec::new(),
            glue: Vec::new(),
        };
        assert!(matches!(
            resolver
                .referral_servers(&empty_referral, &context(&ancestors, 0))
                .await,
            Err(ResolveError::NoNameservers)
        ));

        assert!(
            resolver
                .root_addresses(&response(ResponseCode::NoError))
                .is_empty()
        );
        let records = vec![a("www.example.com.", [192, 0, 2, 1])];
        assert_eq!(
            select_rrset(&records, &name, RecordType::ANY).len(),
            records.len()
        );
        assert_eq!(randomize_case(&Name::root()), Name::root());

        let mut reply = response(ResponseCode::NoError);
        reply.metadata.id = query.metadata.id;
        reply.queries = query.queries.clone();
        assert!(resolver.response_valid(
            &query,
            &name,
            RecordType::A,
            ResponseChecks {
                require_case: false,
                require_cookie: true,
            },
            &reply,
            server,
        ));
    }

    #[tokio::test]
    async fn udp_retry_covers_timeout_backoff_and_transport_errors() {
        let server: SocketAddr = "192.0.2.53:53".parse().expect("server");
        let name = "www.example.com.";
        let script = empty_script();
        queue_error(&script, server, name, RecordType::A, ResolveError::Timeout);
        queue(
            &script,
            server,
            name,
            RecordType::A,
            response(ResponseCode::NoError),
        );
        let mut resolver = scripted_resolver(plain_config(server), Arc::clone(&script));
        resolver.infra = Some(Arc::new(InfraCache::new(16)));
        let query = resolver.build_query(&n(name), RecordType::A, server, false, false);

        let reply = resolver
            .udp_exchange_with_retry(
                server,
                &query,
                Instant::now() + Duration::from_secs(2),
                &Name::root(),
                &Budget::new(100),
            )
            .await
            .expect("retry succeeds");
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert!(
            resolver
                .infra
                .as_ref()
                .expect("infra")
                .snapshot(10)
                .0
                .iter()
                .any(|entry| entry.address == server),
            "the timeout must be recorded in the per-zone state"
        );

        queue_error(&script, server, name, RecordType::A, ResolveError::Timeout);
        assert!(matches!(
            resolver
                .udp_exchange_with_retry(
                    server,
                    &query,
                    Instant::now() - Duration::from_secs(1),
                    &Name::root(),
                    &Budget::new(100)
                )
                .await,
            Err(ResolveError::Timeout)
        ));

        for _ in 0..2 {
            queue_error(&script, server, name, RecordType::A, ResolveError::Timeout);
        }
        assert!(matches!(
            resolver
                .udp_exchange_with_retry(
                    server,
                    &query,
                    Instant::now() + Duration::from_secs(2),
                    &Name::root(),
                    &Budget::new(100)
                )
                .await,
            Err(ResolveError::Timeout)
        ));

        queue_error(
            &script,
            server,
            name,
            RecordType::A,
            ResolveError::Io("connection refused".to_owned()),
        );
        assert!(matches!(
            resolver
                .udp_exchange_with_retry(
                    server,
                    &query,
                    Instant::now() + Duration::from_secs(2),
                    &Name::root(),
                    &Budget::new(100)
                )
                .await,
            Err(ResolveError::Io(_))
        ));

        let no_hook = IteratorResolver::with_config(plain_config(server), None).expect("resolver");
        assert!(matches!(
            no_hook
                .udp_exchange(server, &query, Instant::now() - Duration::from_secs(1))
                .await,
            Err(ResolveError::Timeout)
        ));
    }

    /// Return `name` with the case of every letter flipped.
    fn toggled_case(name: &Name) -> Name {
        let text = name.to_string();
        let toggled = if text.bytes().any(|byte| byte.is_ascii_uppercase()) {
            text.to_ascii_lowercase()
        } else {
            text.to_ascii_uppercase()
        };
        Name::from_ascii(toggled).expect("toggled name")
    }

    #[tokio::test]
    async fn exchange_retries_caps_mismatch_and_retires_0x20_only_after_repeats() {
        let server: SocketAddr = "192.0.2.53:53".parse().expect("server");
        let name = n("www.example.com.");
        let ancestors = std::collections::HashSet::new();
        let config = IteratorConfig {
            case_randomization: true,
            cookies: false,
            ..plain_config(server)
        };

        let calls = Arc::new(Mutex::new(0usize));
        let mut resolver = IteratorResolver::with_config(config, None).expect("resolver");
        resolver.infra = Some(Arc::new(InfraCache::new(16)));
        let hook_calls = Arc::clone(&calls);
        resolver.test_udp = Some(Arc::new(move |_server, query| {
            let question = query.queries.first()?.clone();
            let mut reply = response(ResponseCode::NoError);
            reply.metadata.id = query.metadata.id;
            let mut calls = hook_calls.lock().expect("call count");
            *calls += 1;
            // Every first call of an exchange answers with different case;
            // the lowercase retry gets an exact echo.
            if *calls % 2 == 1 {
                reply
                    .queries
                    .push(Query::query(toggled_case(&question.name), RecordType::A));
            } else {
                reply.queries.push(question);
            }
            reply.answers.push(a("www.example.com.", [192, 0, 2, 1]));
            Some(Ok(reply))
        }));

        for expected in [true, true, false] {
            let answer = resolver
                .exchange(
                    server,
                    &name,
                    RecordType::A,
                    &context(&ancestors, 0),
                    &Name::root(),
                )
                .await
                .expect("case retry succeeds");
            assert_eq!(answer.answers.len(), 1);
            assert_eq!(
                resolver
                    .infra
                    .as_ref()
                    .expect("infra")
                    .caps_supported(&server),
                expected,
                "0x20 must survive one or two mismatches but not three"
            );
        }
        // 0x20 is retired: the next exchange sends one lowercase query.
        resolver
            .exchange(
                server,
                &name,
                RecordType::A,
                &context(&ancestors, 0),
                &Name::root(),
            )
            .await
            .expect("lowercase exchange succeeds");
        assert_eq!(*calls.lock().expect("call count"), 7);

        let mut always_mismatched = IteratorResolver::with_config(
            IteratorConfig {
                case_randomization: true,
                cookies: false,
                ..plain_config(server)
            },
            None,
        )
        .expect("resolver");
        always_mismatched.infra = Some(Arc::new(InfraCache::new(16)));
        let retry_calls = Arc::new(Mutex::new(0usize));
        let second_calls = Arc::clone(&retry_calls);
        always_mismatched.test_udp = Some(Arc::new(move |_server, query| {
            let question = query.queries.first()?.clone();
            let mut reply = response(ResponseCode::NoError);
            reply.metadata.id = query.metadata.id;
            let mut calls = second_calls.lock().expect("call count");
            *calls += 1;
            match *calls {
                1 => reply
                    .queries
                    .push(Query::query(toggled_case(&question.name), RecordType::A)),
                _ => reply
                    .queries
                    .push(Query::query(question.name, RecordType::AAAA)),
            }
            Some(Ok(reply))
        }));
        assert!(matches!(
            always_mismatched
                .exchange(
                    server,
                    &name,
                    RecordType::A,
                    &context(&ancestors, 0),
                    &Name::root()
                )
                .await,
            Err(ResolveError::InvalidResponse(_))
        ));

        let script = empty_script();
        queue(
            &script,
            server,
            "www.example.com.",
            RecordType::A,
            response(ResponseCode::NoError),
        );
        let mut measured = scripted_resolver(plain_config(server), script);
        measured.infra = Some(Arc::new(InfraCache::new(16)));
        measured
            .exchange(
                server,
                &name,
                RecordType::A,
                &context(&ancestors, 0),
                &Name::root(),
            )
            .await
            .expect("plain exchange succeeds");
        assert!(
            measured
                .infra
                .as_ref()
                .expect("infra")
                .get(&server)
                .is_some()
        );
    }

    #[tokio::test]
    async fn minimisation_relaxes_after_a_transport_failure() {
        let server: SocketAddr = "192.0.2.53:53".parse().expect("server");
        let log = empty_query_log();
        let resolver =
            scripted_resolver_with_log(plain_config(server), empty_script(), Arc::clone(&log));
        let ancestors = std::collections::HashSet::new();
        let mut servers = vec![server];
        let mut zone = Name::root();

        assert!(matches!(
            resolver
                .minimize(
                    &n("www.example.com."),
                    RecordType::A,
                    &mut servers,
                    &mut zone,
                    &context(&ancestors, 0),
                )
                .await,
            Ok(Minimized::Continue)
        ));

        assert_eq!(zone, Name::root());
        assert_eq!(servers, vec![server]);
        assert_eq!(
            log.lock().expect("query log").as_slice(),
            &[(server, n("com."), RecordType::NS)]
        );
    }

    #[tokio::test]
    async fn minimisation_follows_answer_section_delegations() {
        let root: SocketAddr = "192.0.2.53:53".parse().expect("root");
        let tld: SocketAddr = "192.0.2.10:53".parse().expect("TLD");
        let child: SocketAddr = "192.0.2.20:53".parse().expect("child");
        let script = empty_script();

        let mut com_delegation = response(ResponseCode::NoError);
        com_delegation.add_answer(ns("com.", "ns.com."));
        com_delegation.add_authority(ns("com.", "ns.com."));
        com_delegation.add_additional(a("ns.com.", [192, 0, 2, 10]));
        queue(&script, root, "com.", RecordType::NS, com_delegation);

        let mut example_delegation = response(ResponseCode::NoError);
        example_delegation.add_answer(ns("example.com.", "ns.example.com."));
        example_delegation.add_authority(ns("example.com.", "ns.example.com."));
        example_delegation.add_additional(a("ns.example.com.", [192, 0, 2, 20]));
        queue(
            &script,
            tld,
            "example.com.",
            RecordType::NS,
            example_delegation,
        );

        let log = empty_query_log();
        let resolver = scripted_resolver_with_log(plain_config(root), script, Arc::clone(&log));
        let ancestors = std::collections::HashSet::new();
        let mut servers = vec![root];
        let mut zone = Name::root();

        assert!(matches!(
            resolver
                .minimize(
                    &n("www.example.com."),
                    RecordType::A,
                    &mut servers,
                    &mut zone,
                    &context(&ancestors, 0),
                )
                .await,
            Ok(Minimized::Continue)
        ));

        assert_eq!(zone, n("example.com."));
        assert_eq!(servers, vec![child]);
        assert_eq!(
            log.lock().expect("query log").as_slice(),
            &[
                (root, n("com."), RecordType::NS),
                (tld, n("example.com."), RecordType::NS),
            ]
        );
    }

    #[tokio::test]
    async fn minimisation_skips_suffixes_covered_by_the_current_zone() {
        let server: SocketAddr = "192.0.2.53:53".parse().expect("server");
        let script = empty_script();
        queue(
            &script,
            server,
            "com.",
            RecordType::NS,
            referral_message(
                "com.",
                "ns.com.",
                "192.0.2.10:53".parse().expect("com nameserver"),
            ),
        );
        queue(
            &script,
            server,
            "example.com.",
            RecordType::NS,
            referral_message(
                "example.com.",
                "ns.example.com.",
                "192.0.2.20:53".parse().expect("example nameserver"),
            ),
        );
        let log = empty_query_log();
        let resolver = scripted_resolver_with_log(plain_config(server), script, Arc::clone(&log));
        let ancestors = std::collections::HashSet::new();
        let mut servers = vec![server];
        let mut zone = n("example.com.");

        assert!(matches!(
            resolver
                .minimize(
                    &n("www.example.com."),
                    RecordType::A,
                    &mut servers,
                    &mut zone,
                    &context(&ancestors, 0),
                )
                .await,
            Ok(Minimized::Continue)
        ));

        assert_eq!(zone, n("example.com."));
        assert_eq!(servers, vec![server]);
        assert!(log.lock().expect("query log").is_empty());
    }

    #[tokio::test]
    async fn iterate_rejects_stale_referrals_and_respects_validation_context() {
        let server: SocketAddr = "192.0.2.53:53".parse().expect("server");
        let name = n("www.example.com.");
        let ancestors = std::collections::HashSet::new();

        let script = empty_script();
        queue_error(
            &script,
            server,
            "www.example.com.",
            RecordType::A,
            ResolveError::Timeout,
        );
        let resolver = scripted_resolver(plain_config(server), script);
        let validating = WalkContext {
            validating: true,
            ..context(&ancestors, 0)
        };
        assert!(matches!(
            resolver
                .iterate(name.clone(), RecordType::A, validating, None, false)
                .await,
            Err(ResolveError::NoNameservers)
        ));

        let script = empty_script();
        queue(
            &script,
            server,
            "www.example.com.",
            RecordType::A,
            referral_message("com.", "ns.com.", server),
        );
        let resolver = scripted_resolver(plain_config(server), script);
        let start = Some((n("com."), vec![ForwardServer::from(server)]));
        assert!(matches!(
            resolver
                .iterate(
                    name.clone(),
                    RecordType::A,
                    context(&ancestors, 0),
                    start,
                    false
                )
                .await,
            Err(ResolveError::InvalidResponse(_))
        ));

        let script = empty_script();
        queue(
            &script,
            server,
            "www.example.com.",
            RecordType::A,
            referral_message("example.com.", "ns.example.com.", server),
        );
        queue(
            &script,
            server,
            "www.example.com.",
            RecordType::A,
            response(ResponseCode::NXDomain),
        );
        let resolver = scripted_resolver(plain_config(server), script);
        assert!(
            resolver
                .iterate(
                    name.clone(),
                    RecordType::A,
                    context(&ancestors, 0),
                    None,
                    true
                )
                .await
                .is_ok()
        );
        assert!(resolver.rrsets.is_none());
    }

    #[tokio::test]
    async fn forward_fallback_uses_forwarders_after_reachability_failures() {
        let server: SocketAddr = "192.0.2.53:53".parse().expect("server");
        let forwarder: SocketAddr = "192.0.2.54:53".parse().expect("forwarder");
        let script = empty_script();
        queue_error(
            &script,
            server,
            "www.example.com.",
            RecordType::A,
            ResolveError::Timeout,
        );
        let mut answer = response(ResponseCode::NoError);
        answer.add_answer(a("www.example.com.", [192, 0, 2, 1]));
        queue(
            &script,
            forwarder,
            "www.example.com.",
            RecordType::A,
            answer,
        );
        let config = IteratorConfig {
            forward_zones: vec![ForwardZone {
                zone: n("example.com."),
                servers: vec![ForwardServer::from(forwarder)],
                forward_first: false,
                forward_fallback: true,
            }],
            ..plain_config(server)
        };
        let resolver = scripted_resolver(config, script);
        let message = resolver
            .resolve("www.example.com.", RecordType::A)
            .await
            .expect("forwarded answer");
        assert_eq!(message.answers.len(), 1);

        let script = empty_script();
        queue_error(
            &script,
            server,
            "www.example.com.",
            RecordType::A,
            ResolveError::Timeout,
        );
        queue(
            &script,
            forwarder,
            "www.example.com.",
            RecordType::A,
            response(ResponseCode::NoError),
        );
        let config = IteratorConfig {
            forward_zones: vec![ForwardZone {
                zone: n("example.com."),
                servers: vec![ForwardServer::from(forwarder)],
                forward_first: false,
                forward_fallback: true,
            }],
            ..plain_config(server)
        };
        let resolver = scripted_resolver(config, script);
        let ancestors = std::collections::HashSet::new();
        let validating = WalkContext {
            validating: true,
            ..context(&ancestors, 0)
        };
        let fallback = resolver
            .walk(n("www.example.com."), RecordType::A, validating)
            .await
            .expect("forward fallback answer");
        assert_eq!(
            fallback.message.metadata.response_code,
            ResponseCode::NoError
        );
    }

    #[tokio::test]
    async fn validating_walk_skips_qname_minimisation() {
        let server: SocketAddr = "192.0.2.53:53".parse().expect("server");
        let script = empty_script();
        let mut answer = response(ResponseCode::NoError);
        answer.add_answer(a("www.example.com.", [192, 0, 2, 1]));
        queue(&script, server, "www.example.com.", RecordType::A, answer);
        let config = IteratorConfig {
            qname_minimization: true,
            ..plain_config(server)
        };
        let resolver = scripted_resolver(config, script);
        let ancestors = std::collections::HashSet::new();
        let validating = WalkContext {
            validating: true,
            ..context(&ancestors, 0)
        };
        let answered = resolver
            .iterate(
                n("www.example.com."),
                RecordType::A,
                validating,
                None,
                false,
            )
            .await
            .expect("validating walk skips minimisation");
        assert_eq!(answered.message.answers.len(), 1);
    }

    #[tokio::test]
    async fn val_clean_additional_is_ignored_without_validation() {
        let server: SocketAddr = "192.0.2.53:53".parse().expect("server");
        let mut answer = response(ResponseCode::NoError);
        answer.add_answer(a("www.example.com.", [192, 0, 2, 1]));
        answer.add_additional(a("ns.example.com.", [192, 0, 2, 9]));
        let script = empty_script();
        queue(&script, server, "www.example.com.", RecordType::A, answer);
        let config = IteratorConfig {
            dnssec_validation: false,
            val_clean_additional: true,
            ..plain_config(server)
        };
        let resolver = scripted_resolver(config, script);
        let resolved = resolver
            .resolve_with_options(
                "www.example.com.",
                RecordType::A,
                ResolveOptions {
                    dnssec_ok: true,
                    checking_disabled: false,
                },
            )
            .await
            .expect("resolved answer");
        assert_eq!(resolved.security, Security::Insecure);
        assert!(resolved.message.additionals.is_empty());
    }

    #[tokio::test]
    async fn query_servers_handles_backoff_lame_and_failure_responses() {
        let server: SocketAddr = "192.0.2.53:53".parse().expect("server");
        let infra = Arc::new(InfraCache::new(16));
        infra.record_failure(&server, &n("example.com."));
        assert!(infra.is_backed_off(&server, &n("example.com.")));

        let script = empty_script();
        let mut answer = response(ResponseCode::NoError);
        answer.add_answer(a("www.example.com.", [192, 0, 2, 1]));
        queue(&script, server, "www.example.com.", RecordType::A, answer);
        let mut resolver = scripted_resolver(plain_config(server), script);
        resolver.infra = Some(Arc::clone(&infra));
        let ancestors = std::collections::HashSet::new();
        let answered = resolver
            .query_servers(
                &[server],
                &n("www.example.com."),
                RecordType::A,
                &context(&ancestors, 0),
                &n("example.com."),
            )
            .await
            .expect("backed-off server is still tried");
        assert_eq!(answered.answers.len(), 1);

        let script = empty_script();
        queue(
            &script,
            server,
            "www.example.com.",
            RecordType::A,
            response(ResponseCode::NoError),
        );
        let lame_script = Arc::clone(&script);
        resolver.test_udp = Some(Arc::new(move |server, query| {
            let question = query.queries.first()?;
            let key = (
                server,
                question.name.clone(),
                u16::from(question.query_type),
            );
            let queued = lame_script
                .lock()
                .expect("script")
                .get_mut(&key)?
                .pop_front()?;
            let mut reply = queued.ok()?;
            reply.metadata.id = query.metadata.id;
            reply.queries = query.queries.clone();
            Some(Ok(reply))
        }));
        assert!(matches!(
            resolver
                .query_servers(
                    &[server],
                    &n("www.example.com."),
                    RecordType::A,
                    &context(&ancestors, 0),
                    &n("example.com."),
                )
                .await,
            Err(ResolveError::NoNameservers)
        ));
        assert!(infra.is_lame(&server, &n("example.com.")));

        let script = empty_script();
        queue(
            &script,
            server,
            "www.example.com.",
            RecordType::A,
            response(ResponseCode::ServFail),
        );
        let failure_script = Arc::clone(&script);
        resolver.test_udp = Some(Arc::new(move |server, query| {
            let question = query.queries.first()?;
            let key = (
                server,
                question.name.clone(),
                u16::from(question.query_type),
            );
            let queued = failure_script
                .lock()
                .expect("script")
                .get_mut(&key)?
                .pop_front()?;
            let mut reply = queued.ok()?;
            reply.metadata.id = query.metadata.id;
            reply.queries = query.queries.clone();
            Some(Ok(reply))
        }));
        assert!(matches!(
            resolver
                .query_servers(
                    &[server],
                    &n("www.example.com."),
                    RecordType::A,
                    &context(&ancestors, 0),
                    &n("example.com."),
                )
                .await,
            Err(ResolveError::NoNameservers)
        ));
    }

    #[tokio::test]
    async fn retry_without_infra_returns_the_original_timeout() {
        let server: SocketAddr = "192.0.2.53:53".parse().expect("server");
        let mut resolver =
            IteratorResolver::with_config(plain_config(server), None).expect("resolver");
        let query =
            resolver.build_query(&n("www.example.com."), RecordType::A, server, false, false);
        resolver.test_udp = Some(Arc::new(|_, _| Some(Err(ResolveError::Timeout))));
        assert!(matches!(
            resolver
                .udp_exchange_with_retry(
                    server,
                    &query,
                    Instant::now() + Duration::from_secs(1),
                    &Name::root(),
                    &Budget::new(100)
                )
                .await,
            Err(ResolveError::Timeout)
        ));
    }

    #[tokio::test]
    async fn cached_stub_delegation_wins_and_failed_priming_uses_saved_roots() {
        let root: SocketAddr = "192.0.2.53:53".parse().expect("root");
        let child: SocketAddr = "192.0.2.54:53".parse().expect("child");
        let stub: SocketAddr = "192.0.2.254:53".parse().expect("stub");
        let ancestors = std::collections::HashSet::new();

        let cache = Arc::new(RrsetCache::new(64));
        cache.insert(
            n("sub.example.com."),
            RecordType::NS,
            vec![ns("sub.example.com.", "ns.sub.example.com.")],
            Duration::from_secs(300),
        );
        cache.insert(
            n("ns.sub.example.com."),
            RecordType::A,
            vec![a("ns.sub.example.com.", [192, 0, 2, 54])],
            Duration::from_secs(300),
        );
        let script = empty_script();
        let mut answer = response(ResponseCode::NoError);
        answer.add_answer(a("www.sub.example.com.", [192, 0, 2, 3]));
        queue(
            &script,
            child,
            "www.sub.example.com.",
            RecordType::A,
            answer,
        );
        let resolver = scripted_resolver(plain_config(root), script)
            .with_caches(cache, Arc::new(InfraCache::new(16)));
        let start = Some((n("example.com."), vec![ForwardServer::from(stub)]));
        let answered = resolver
            .iterate(
                n("www.sub.example.com."),
                RecordType::A,
                context(&ancestors, 0),
                start,
                false,
            )
            .await
            .expect("cached child delegation is preferred");
        assert_eq!(answered.message.answers.len(), 1);

        let script = empty_script();
        queue_error(&script, root, ".", RecordType::NS, ResolveError::Timeout);
        let mut answer = response(ResponseCode::NoError);
        answer.add_answer(a("www.example.com.", [192, 0, 2, 1]));
        queue(&script, root, "www.example.com.", RecordType::A, answer);
        let config = IteratorConfig {
            root_servers: None,
            bootstrap_servers: Some(vec![root]),
            ..plain_config(root)
        };
        let resolver = scripted_resolver(config, script);
        {
            let mut state = resolver.prime_state.write();
            state.servers = vec![root];
            state.last_success = Some(Instant::now() - Duration::from_secs(86_400));
            state.last_attempt = None;
        }
        let answered = resolver
            .iterate(
                n("www.example.com."),
                RecordType::A,
                context(&ancestors, 0),
                None,
                false,
            )
            .await
            .expect("failed priming falls back to saved roots");
        assert_eq!(answered.message.answers.len(), 1);
    }

    #[tokio::test]
    async fn forward_fallback_guards_reject_unusable_fallbacks() {
        let server: SocketAddr = "192.0.2.53:53".parse().expect("server");
        let forwarder: SocketAddr = "192.0.2.54:53".parse().expect("forwarder");
        let ancestors = std::collections::HashSet::new();
        let qname = n("www.example.com.");

        let fallback_zone = |first, fallback| ForwardZone {
            zone: n("example.com."),
            servers: vec![ForwardServer::from(forwarder)],
            forward_first: first,
            forward_fallback: fallback,
        };

        let script = empty_script();
        queue_error(
            &script,
            forwarder,
            "www.example.com.",
            RecordType::A,
            ResolveError::Timeout,
        );
        queue_error(
            &script,
            server,
            "www.example.com.",
            RecordType::A,
            ResolveError::Timeout,
        );
        let resolver = scripted_resolver(
            IteratorConfig {
                forward_zones: vec![fallback_zone(true, false)],
                ..plain_config(server)
            },
            script,
        );
        assert!(matches!(
            resolver
                .walk(qname.clone(), RecordType::A, context(&ancestors, 0))
                .await,
            Err(ResolveError::NoNameservers)
        ));

        let script = empty_script();
        queue_error(
            &script,
            server,
            "www.example.com.",
            RecordType::A,
            ResolveError::Timeout,
        );
        let resolver = scripted_resolver(
            IteratorConfig {
                forward_zones: vec![fallback_zone(false, true)],
                ..plain_config(server)
            },
            script,
        );
        let forward_only = WalkContext {
            forward_only: true,
            ..context(&ancestors, 0)
        };
        assert!(matches!(
            resolver
                .walk(qname.clone(), RecordType::A, forward_only)
                .await,
            Err(ResolveError::NoNameservers)
        ));

        let script = empty_script();
        queue_error(
            &script,
            server,
            "www.example.com.",
            RecordType::A,
            ResolveError::InvalidResponse("bad".to_owned()),
        );
        let resolver = scripted_resolver(
            IteratorConfig {
                forward_zones: vec![fallback_zone(false, true)],
                ..plain_config(server)
            },
            script,
        );
        assert!(matches!(
            resolver
                .walk(qname.clone(), RecordType::A, context(&ancestors, 0))
                .await,
            Err(ResolveError::InvalidResponse(_))
        ));

        let script = empty_script();
        queue_error(
            &script,
            forwarder,
            "www.example.com.",
            RecordType::A,
            ResolveError::Timeout,
        );
        queue_error(
            &script,
            server,
            "www.example.com.",
            RecordType::A,
            ResolveError::Timeout,
        );
        let resolver = scripted_resolver(
            IteratorConfig {
                forward_zones: vec![fallback_zone(false, true)],
                ..plain_config(server)
            },
            script,
        );
        assert!(matches!(
            resolver
                .walk(qname, RecordType::A, context(&ancestors, 1))
                .await,
            Err(ResolveError::Timeout)
        ));
    }

    #[tokio::test]
    async fn stub_delegation_queries_the_stub_instead_of_a_shorter_cached_zone() {
        let root: SocketAddr = "192.0.2.53:53".parse().expect("root");
        let stub: SocketAddr = "192.0.2.254:53".parse().expect("stub");
        let cache = Arc::new(RrsetCache::new(64));
        cache.insert(
            n("com."),
            RecordType::NS,
            vec![ns("com.", "ns.com.")],
            Duration::from_secs(300),
        );
        cache.insert(
            n("ns.com."),
            RecordType::A,
            vec![a("ns.com.", [192, 0, 2, 10])],
            Duration::from_secs(300),
        );

        let script = empty_script();
        let mut stub_answer = response(ResponseCode::NoError);
        stub_answer.add_answer(a("www.example.com.", [198, 51, 100, 7]));
        queue(
            &script,
            stub,
            "www.example.com.",
            RecordType::A,
            stub_answer,
        );

        let log = empty_query_log();
        let resolver = scripted_resolver_with_log(plain_config(root), script, Arc::clone(&log))
            .with_caches(cache, Arc::new(InfraCache::new(16)));
        let start = Some((n("example.com."), vec![ForwardServer::from(stub)]));
        let ancestors = std::collections::HashSet::new();

        let answer = resolver
            .iterate(
                n("www.example.com."),
                RecordType::A,
                context(&ancestors, 0),
                start,
                false,
            )
            .await
            .expect("stub answer");

        assert_eq!(answer.message.answers.len(), 1);
        assert_eq!(
            answer.message.answers[0].data,
            RData::A(Ipv4Addr::new(198, 51, 100, 7).into())
        );
        assert_eq!(
            log.lock().expect("query log").as_slice(),
            &[(stub, n("www.example.com."), RecordType::A)]
        );
    }

    #[tokio::test]
    async fn minimisation_relaxes_after_a_nodata_step_without_a_referral() {
        let server: SocketAddr = "192.0.2.53:53".parse().expect("server");
        let script = empty_script();
        let mut nodata = response(ResponseCode::NoError);
        nodata.add_authority(soa("example.com."));
        queue(&script, server, "www.example.com.", RecordType::NS, nodata);
        let resolver = scripted_resolver(plain_config(server), script);
        let ancestors = std::collections::HashSet::new();
        let mut servers = vec![server];
        let mut zone = n("example.com.");

        assert!(matches!(
            resolver
                .minimize(
                    &n("www.example.com."),
                    RecordType::A,
                    &mut servers,
                    &mut zone,
                    &context(&ancestors, 0),
                )
                .await,
            Ok(Minimized::Continue)
        ));
    }

    #[test]
    fn root_servers_uses_bootstrap_without_a_primed_delegation() {
        let bootstrap: SocketAddr = "192.0.2.53:53".parse().expect("bootstrap");
        let config = IteratorConfig {
            root_servers: None,
            bootstrap_servers: Some(vec![bootstrap]),
            ..plain_config(bootstrap)
        };
        let resolver = IteratorResolver::with_config(config, None).expect("resolver");

        assert_eq!(resolver.root_servers(), vec![bootstrap]);
    }

    #[tokio::test]
    async fn priming_skips_recent_attempts_and_successes() {
        let bootstrap: SocketAddr = "192.0.2.53:53".parse().expect("bootstrap");
        let config = IteratorConfig {
            root_servers: None,
            bootstrap_servers: Some(vec![bootstrap]),
            ..plain_config(bootstrap)
        };
        let resolver = IteratorResolver::with_config(config, None).expect("resolver");
        {
            let mut state = resolver.prime_state.write();
            state.last_success = Some(Instant::now() - Duration::from_secs(3_600));
            state.last_attempt = Some(Instant::now());
        }
        resolver
            .prime_if_stale()
            .await
            .expect("recent attempt is kept");

        {
            let mut state = resolver.prime_state.write();
            state.last_success = Some(Instant::now());
            state.last_attempt = None;
        }
        resolver.prime().await.expect("recent success is kept");
    }

    #[tokio::test]
    async fn root_priming_rejects_an_invalid_upstream_response() {
        let bootstrap: SocketAddr = "192.0.2.53:53".parse().expect("bootstrap");
        let config = IteratorConfig {
            root_servers: None,
            bootstrap_servers: Some(vec![bootstrap]),
            ..plain_config(bootstrap)
        };
        let mut resolver = IteratorResolver::with_config(config, None).expect("resolver");
        resolver.test_udp = Some(Arc::new(|_, _| Some(Ok(response(ResponseCode::NoError)))));

        assert!(resolver.prime().await.is_err());
    }

    #[test]
    fn root_addresses_ignores_non_ns_and_non_root_records() {
        let resolver =
            IteratorResolver::with_config(IteratorConfig::default(), None).expect("resolver");
        let mut message = response(ResponseCode::NoError);
        message.add_answer(a("www.example.com.", [192, 0, 2, 1]));
        message.add_authority(ns("example.com.", "ns.example.com."));

        assert!(resolver.root_addresses(&message).is_empty());
    }

    #[tokio::test]
    async fn referral_servers_stops_after_four_glue_addresses() {
        let root: SocketAddr = "192.0.2.53:53".parse().expect("root");
        let resolver = IteratorResolver::with_config(plain_config(root), None).expect("resolver");
        let mut glue = Vec::new();
        for octet in 1_u8..=4 {
            glue.push(a("ns.example.com.", [192, 0, 2, octet]));
        }
        let referral = Referral {
            zone: n("example.com."),
            nameservers: vec![n("ns.example.com.")],
            nameserver_records: vec![ns("example.com.", "ns.example.com.")],
            glue,
        };
        let ancestors = std::collections::HashSet::new();

        let servers = resolver
            .referral_servers(&referral, &context(&ancestors, 0))
            .await
            .expect("glue addresses");
        assert_eq!(servers.len(), 4);
    }

    #[tokio::test]
    async fn referral_servers_reports_failed_address_probes() {
        let root: SocketAddr = "192.0.2.53:53".parse().expect("root");
        let script = empty_script();
        queue_error(
            &script,
            root,
            "ns.example.com.",
            RecordType::A,
            ResolveError::Timeout,
        );
        queue_error(
            &script,
            root,
            "ns.example.com.",
            RecordType::AAAA,
            ResolveError::Timeout,
        );
        let resolver = scripted_resolver(plain_config(root), script);
        let referral = Referral {
            zone: n("example.com."),
            nameservers: vec![n("ns.example.com.")],
            nameserver_records: vec![ns("example.com.", "ns.example.com.")],
            glue: Vec::new(),
        };
        let ancestors = std::collections::HashSet::new();

        assert!(matches!(
            resolver
                .referral_servers(&referral, &context(&ancestors, 0))
                .await,
            Err(ResolveError::NoNameservers)
        ));
    }

    #[test]
    fn cache_referral_accepts_glue_without_ns_records() {
        let root: SocketAddr = "192.0.2.53:53".parse().expect("root");
        let cache = Arc::new(RrsetCache::new(16));
        let resolver = IteratorResolver::with_config(plain_config(root), None)
            .expect("resolver")
            .with_caches(Arc::clone(&cache), Arc::new(InfraCache::new(16)));
        let referral = Referral {
            zone: n("example.com."),
            nameservers: Vec::new(),
            nameserver_records: Vec::new(),
            glue: vec![a("ns.example.com.", [192, 0, 2, 10])],
        };

        resolver.cache_referral(&referral);
        assert!(cache.get(&n("ns.example.com."), RecordType::A).is_some());
        assert!(cache.get(&n("example.com."), RecordType::NS).is_none());
    }
}
