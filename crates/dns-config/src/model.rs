use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;

use dns_proto::Name;
use ipnet::IpNet;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::ConfigError;

/// Default DNS service port.
pub const DEFAULT_PORT: u16 = 53;
/// Default DNS-over-TLS port.
///
/// Unbound uses this port for a `forward-addr` or `stub-addr` that has an
/// `#auth-name` but no explicit `@port`.
pub const DEFAULT_TLS_PORT: u16 = 853;
/// Default `unbound-control` compatible port.
pub const DEFAULT_CONTROL_PORT: u16 = 8953;

/// Root configuration object.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Global resolver settings.
    pub server: ServerConfig,
    /// Forward zones, evaluated before iterative resolution.
    pub forward_zones: Vec<ForwardZoneConfig>,
    /// Stub zones, resolved iteratively starting from the listed authorities.
    pub stub_zones: Vec<StubZoneConfig>,
    /// Authority zones served from a local zone file.
    pub auth_zones: Vec<AuthZoneConfig>,
    /// Global local zones.
    pub local_zones: Vec<LocalZoneConfig>,
    /// Global `local-data` records in zone-file syntax.
    pub local_data: Vec<String>,
    /// Client-dependent overrides.
    pub views: Vec<ViewConfig>,
    /// Remote control settings.
    pub remote_control: RemoteControlConfig,
}

impl Config {
    /// Validate cross-field invariants.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let server = &self.server;

        if server.interfaces.is_empty() {
            return Err(ConfigError::Validation(
                "at least one interface must be configured".to_owned(),
            ));
        }
        if server.port == 0 {
            return Err(ConfigError::Validation(
                "server port must be between 1 and 65535".to_owned(),
            ));
        }
        if let ThreadCount::Fixed(count) = server.num_threads
            && (count == 0 || count > ThreadCount::MAX)
        {
            return Err(ConfigError::Validation(format!(
                "num-threads must be between 1 and {}, or 0/\"auto\" to use all CPUs",
                ThreadCount::MAX
            )));
        }
        if !server.do_ip4 && !server.do_ip6 {
            return Err(ConfigError::Validation(
                "at least one of do-ip4 or do-ip6 must be enabled".to_owned(),
            ));
        }
        if !server.do_udp && !server.do_tcp {
            return Err(ConfigError::Validation(
                "at least one of do-udp or do-tcp must be enabled".to_owned(),
            ));
        }
        if server.username.as_deref().is_some_and(str::is_empty) {
            return Err(ConfigError::Validation(
                "username must not be empty when set".to_owned(),
            ));
        }
        if server.edns_buffer_size < 512 || server.max_udp_size < 512 {
            return Err(ConfigError::Validation(
                "edns-buffer-size and max-udp-size must be at least 512".to_owned(),
            ));
        }
        if server.cache_min_ttl > server.cache_max_ttl {
            return Err(ConfigError::Validation(
                "cache-min-ttl must not exceed cache-max-ttl".to_owned(),
            ));
        }
        if server.cache_max_bytes == 0 || server.rrset_cache_max_bytes == 0 {
            return Err(ConfigError::Validation(
                "cache byte budgets must be greater than zero".to_owned(),
            ));
        }
        if server.min_ttl > server.max_ttl {
            return Err(ConfigError::Validation(
                "min-ttl must not exceed max-ttl".to_owned(),
            ));
        }
        if server.max_concurrent_queries_per_client == 0 {
            return Err(ConfigError::Validation(
                "max-concurrent-queries-per-client must be at least 1".to_owned(),
            ));
        }
        if server.infra_cache_numhosts == 0 {
            return Err(ConfigError::Validation(
                "infra-cache-numhosts must be at least 1".to_owned(),
            ));
        }
        for address in &server.private_address {
            parse_ip_network("private-address", address)?;
        }
        for address in &server.do_not_query_address {
            parse_ip_network("do-not-query-address", address)?;
        }
        let mut private_domains = BTreeSet::new();
        for domain in &server.private_domain {
            let name = absolute_name(domain)?;
            if !private_domains.insert(name.to_ascii().to_ascii_lowercase()) {
                return Err(ConfigError::Validation(format!(
                    "duplicate private-domain for {domain:?}"
                )));
            }
        }
        let mut insecure_domains = BTreeSet::new();
        for domain in &server.domain_insecure {
            let name = absolute_name(domain)?;
            if name.is_root() {
                return Err(ConfigError::Validation(
                    "domain-insecure must name a non-root domain; disable dnssec-validation instead"
                        .to_owned(),
                ));
            }
            if !insecure_domains.insert(name.to_ascii().to_ascii_lowercase()) {
                return Err(ConfigError::Validation(format!(
                    "duplicate domain-insecure for {domain:?}"
                )));
            }
        }
        match (&server.tls_service_key, &server.tls_service_pem) {
            (Some(_), Some(_)) => {}
            (None, None) => {}
            _ => {
                return Err(ConfigError::Validation(
                    "tls-service-key and tls-service-pem must be set together".to_owned(),
                ));
            }
        }
        if server.tls_port == 0 || server.https_port == 0 {
            return Err(ConfigError::Validation(
                "tls-port and https-port must be between 1 and 65535".to_owned(),
            ));
        }
        if server.tls_port == server.https_port {
            return Err(ConfigError::Validation(
                "tls-port and https-port must differ".to_owned(),
            ));
        }
        if !server.http_endpoint.starts_with('/') {
            return Err(ConfigError::Validation(
                "http-endpoint must start with '/'".to_owned(),
            ));
        }

        let mut zone_names = BTreeSet::new();
        for zone in &self.forward_zones {
            zone.validate()?;
            let name = Name::from_ascii(&zone.name).map_err(|error| {
                ConfigError::Validation(format!(
                    "invalid forward-zone name {:?}: {error}",
                    zone.name
                ))
            })?;
            let canonical = name.to_ascii().to_ascii_lowercase();
            if !zone_names.insert(canonical.clone()) {
                return Err(ConfigError::Validation(format!(
                    "duplicate forward-zone for {canonical}"
                )));
            }
        }

        let mut stub_names = BTreeSet::new();
        for zone in &self.stub_zones {
            zone.validate()?;
            if !stub_names.insert(zone.canonical_name()?) {
                return Err(ConfigError::Validation(format!(
                    "duplicate stub-zone for {:?}",
                    zone.name
                )));
            }
        }

        let mut auth_names = BTreeSet::new();
        for zone in &self.auth_zones {
            zone.validate()?;
            if !auth_names.insert(zone.canonical_name()?) {
                return Err(ConfigError::Validation(format!(
                    "duplicate auth-zone for {:?}",
                    zone.name
                )));
            }
        }

        let mut local_names = BTreeSet::new();
        for zone in &self.local_zones {
            zone.validate()?;
            if !local_names.insert(zone.canonical_name()?) {
                return Err(ConfigError::Validation(format!(
                    "duplicate local-zone for {:?}",
                    zone.name
                )));
            }
        }
        for data in &self.local_data {
            validate_local_data(data)?;
        }

        let mut view_names = BTreeSet::new();
        for view in &self.views {
            view.validate()?;
            if !view_names.insert(view.name.to_ascii_lowercase()) {
                return Err(ConfigError::Validation(format!(
                    "duplicate view {:?}",
                    view.name
                )));
            }
        }
        for mapping in &self.server.access_control_view {
            if !view_names.contains(&mapping.view.to_ascii_lowercase()) {
                return Err(ConfigError::Validation(format!(
                    "access-control-view refers to unknown view {:?}",
                    mapping.view
                )));
            }
        }

        self.remote_control.validate()?;

        Ok(())
    }
}

/// Worker-thread setting as written in the configuration.
///
/// Both the string `"auto"` and the number `0` mean "use every CPU available
/// to the process". A positive number is used verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadCount {
    /// Detect the CPUs visible to this process.
    ///
    /// Detection uses [`std::thread::available_parallelism`], which honours CPU
    /// affinity and cgroup CPU quotas, so container limits are respected.
    Auto,
    /// Use exactly this many worker threads.
    Fixed(usize),
}

impl ThreadCount {
    /// Largest accepted worker count.
    pub const MAX: usize = 1024;

    /// Interpret a numeric configuration value, mapping zero to [`Self::Auto`].
    ///
    /// # Arguments
    ///
    /// * `count` - Numeric value read from a configuration front-end
    ///
    /// # Returns
    ///
    /// [`Self::Auto`] for zero, otherwise [`Self::Fixed`].
    #[must_use]
    pub fn from_count(count: usize) -> Self {
        if count == 0 {
            Self::Auto
        } else {
            Self::Fixed(count)
        }
    }

    /// Resolve the setting to a concrete worker count.
    ///
    /// # Returns
    ///
    /// A value in `1..=MAX`. Automatic detection falls back to one worker when
    /// the platform cannot report a CPU count.
    pub fn resolve(self) -> usize {
        let count = match self {
            Self::Auto => std::thread::available_parallelism()
                .map(std::num::NonZeroUsize::get)
                .unwrap_or(1),
            Self::Fixed(count) => count,
        };
        // A hand-built configuration can bypass parsing, so clamp instead of
        // letting a zero reach the runtime or the TCP-capacity calculation.
        count.clamp(1, Self::MAX)
    }
}

impl fmt::Display for ThreadCount {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // Include the detected value so `checkconf` and the startup log
            // show the effective count rather than only the word "auto".
            Self::Auto => write!(formatter, "auto ({})", self.resolve()),
            Self::Fixed(count) => write!(formatter, "{count}"),
        }
    }
}

impl From<usize> for ThreadCount {
    fn from(count: usize) -> Self {
        Self::from_count(count)
    }
}

impl Serialize for ThreadCount {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Auto => serializer.serialize_str("auto"),
            Self::Fixed(count) => serializer.serialize_u64(*count as u64),
        }
    }
}

impl<'de> Deserialize<'de> for ThreadCount {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ThreadCountVisitor;

        impl serde::de::Visitor<'_> for ThreadCountVisitor {
            type Value = ThreadCount;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a thread count, 0, or \"auto\"")
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                let count =
                    usize::try_from(value).map_err(|_| E::custom("thread count is too large"))?;
                Ok(ThreadCount::from_count(count))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                let count = usize::try_from(value)
                    .map_err(|_| E::custom("thread count must not be negative"))?;
                Ok(ThreadCount::from_count(count))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                if value.trim().eq_ignore_ascii_case("auto") {
                    Ok(ThreadCount::Auto)
                } else {
                    Err(E::custom("expected a thread count or \"auto\""))
                }
            }
        }

        deserializer.deserialize_any(ThreadCountVisitor)
    }
}

/// Global resolver settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    /// Addresses to listen on.
    pub interfaces: Vec<ListenAddress>,
    /// Default service port for interfaces without an explicit port.
    pub port: u16,
    /// Log verbosity, 0-5, mirroring Unbound's `verbosity`: 0 logs warnings
    /// and errors, 1 (default) adds info, 2-3 add per-query debug lines, and
    /// 4-5 add trace. `-v`/`-vv` or `RUST_LOG` override it.
    pub verbosity: u8,
    /// Worker-thread setting. `0` or `"auto"` uses every CPU available to the
    /// process; the default is 1.
    pub num_threads: ThreadCount,
    /// Detach from the terminal. Parsed for Unbound compatibility but not
    /// enforced; run the resolver under a process supervisor.
    pub do_daemonize: bool,
    /// User to drop privileges to after listeners and the control socket are
    /// bound. The account must exist in the system user database. Requires
    /// root unless the process already runs as that user. Non-Unix targets
    /// ignore the setting with a warning.
    pub username: Option<String>,
    /// Directory to chroot into. Parsed but not enforced.
    pub chroot: Option<PathBuf>,
    /// Working directory. Parsed but not enforced; the resolver keeps the
    /// directory it was started in.
    pub directory: Option<PathBuf>,
    /// Log file path. Parsed but not enforced; logs go to stderr.
    pub logfile: Option<PathBuf>,
    /// PID file path. Parsed but not enforced.
    pub pidfile: Option<PathBuf>,
    /// Send logs to syslog. Parsed but not enforced; logs go to stderr.
    pub use_syslog: bool,
    /// Enable IPv4 service.
    pub do_ip4: bool,
    /// Enable IPv6 service.
    pub do_ip6: bool,
    /// Enable UDP service.
    pub do_udp: bool,
    /// Enable TCP service.
    pub do_tcp: bool,
    /// Source addresses for outgoing queries.
    pub outgoing_interfaces: Vec<IpAddr>,
    /// Addresses that must never be queried upstream (`do-not-query-address`).
    ///
    /// Entries are IP addresses or CIDR netblocks. A referral that points at a
    /// blocked address is ignored instead of being queried, which also stops
    /// referral-driven requests to loopback or link-local services.
    pub do_not_query_address: Vec<String>,
    /// Add loopback (`127.0.0.0/8`, `::1`) to the outgoing block list.
    ///
    /// Mirrors Unbound's `do-not-query-localhost`, which defaults to `yes`.
    /// Set it to `no` when a forward zone or stub zone targets a resolver on
    /// the local host.
    pub do_not_query_localhost: bool,
    /// Client access policy.
    pub access_control: Vec<AccessControl>,
    /// Map client networks to named views (`access-control-view`).
    pub access_control_view: Vec<AccessControlView>,
    /// Reject out-of-bailiwick glue records from referrals.
    pub harden_glue: bool,
    /// Validate DNSSEC signatures and denial proofs.
    pub dnssec_validation: bool,
    /// Reject unsigned data in signed zones (used by the DNSSEC validator).
    pub harden_dnssec_stripped: bool,
    /// Maximum NSEC3 iteration count accepted by the validator.
    ///
    /// Responses whose NSEC3 records exceed this are treated as bogus before
    /// any hashing (RFC 9276 section 3.2). 150 matches Unbound's default.
    pub nsec3_max_iterations: u16,
    /// Return bogus data instead of SERVFAIL (validation still runs).
    pub val_permissive_mode: bool,
    /// Domains whose DNSSEC chain of trust is ignored (`domain-insecure`).
    ///
    /// Each entry is a static negative trust anchor (RFC 7646): the domain and
    /// everything below it are marked insecure. A trust anchor at or below the
    /// entry overrides the exclusion and re-enables validation for that
    /// subtree.
    pub domain_insecure: Vec<String>,
    /// Strip unvalidated additional-section data from responses.
    pub val_clean_additional: bool,
    /// Inline trust anchors in zone-file syntax (`name DS ...` or `name DNSKEY ...`).
    pub trust_anchor: Vec<String>,
    /// File containing trust anchors in zone-file syntax.
    pub trust_anchor_file: Option<PathBuf>,
    /// File used for RFC 5011 automatic trust-anchor maintenance.
    pub auto_trust_anchor_file: Option<PathBuf>,
    /// Zone-file formatted files with root server hints (`root-hints`).
    ///
    /// When set, the addresses in these files seed root priming instead of the
    /// built-in list. Loaded when the query pipeline is built; a read failure
    /// warns and falls back to the built-in hints. `checkconf` validates only
    /// the main configuration file.
    pub root_hints: Vec<PathBuf>,
    /// Minimise QNAMEs sent to authoritative servers (RFC 9156).
    pub qname_minimisation: bool,
    /// Use strict minimisation (no relaxation on NXDOMAIN/NODATA/CNAME).
    pub qname_minimisation_strict: bool,
    /// Randomise the case of outgoing QNAMEs (DNS 0x20).
    pub use_caps_for_id: bool,
    /// EDNS payload size advertised to upstream servers.
    pub edns_buffer_size: u16,
    /// Maximum UDP response size sent to clients.
    pub max_udp_size: u16,
    /// Maximum TTL for cached records.
    pub cache_max_ttl: u32,
    /// Minimum TTL for cached records.
    pub cache_min_ttl: u32,
    /// Maximum TTL for negative (NXDOMAIN and NODATA) cache entries.
    ///
    /// A negative response is never cached for longer than this value, even
    /// when the SOA minimum suggests a longer TTL. `cache-min-ttl` still takes
    /// precedence, so a larger minimum can keep the entry longer.
    pub cache_max_negative_ttl: u32,
    /// Byte budget for cached full responses, including per-entry overhead.
    pub cache_max_bytes: u64,
    /// Byte budget for cached RRsets, including per-entry overhead.
    pub rrset_cache_max_bytes: u64,
    /// Lifetime in seconds of per-server infrastructure cache entries.
    pub infra_host_ttl: u32,
    /// Minimum round-trip time in milliseconds used for upstream selection.
    ///
    /// Measured RTTs below this floor are raised to it, mirroring Unbound's
    /// `infra-cache-min-rtt`.
    pub infra_cache_min_rtt: u32,
    /// Maximum number of upstream servers tracked by the infrastructure cache.
    pub infra_cache_numhosts: usize,
    /// Refresh cache entries shortly before they expire.
    pub prefetch: bool,
    /// Serve expired cache entries while refreshing them.
    pub serve_expired: bool,
    /// Seconds an expired entry stays available for serve-expired.
    ///
    /// Zero selects the built-in 30 second window.
    pub serve_expired_ttl: u32,
    /// TTL attached to a serve-expired reply.
    pub serve_expired_reply_ttl: u32,
    /// Maximum TTL accepted from upstream servers.
    pub max_ttl: u32,
    /// Minimum TTL accepted from upstream servers.
    pub min_ttl: u32,
    /// Responses per second allowed per client IP. Zero disables rate limiting.
    pub ratelimit: u32,
    /// Send a truncated response for every Nth rate-limited query. Zero drops all.
    pub ratelimit_slip: u32,
    /// Maximum in-flight queries per client IP.
    pub max_concurrent_queries_per_client: usize,
    /// Address ranges treated as private for DNS rebinding protection.
    ///
    /// A or AAAA records whose owner name is not covered by
    /// [`Self::private_domain`] are removed when the address falls inside one
    /// of these networks. This is Unbound's `private-address` option. The
    /// default blocks the standard RFC 1918, link-local, and IPv6 unique-local
    /// ranges; set an empty list to disable the protection.
    pub private_address: Vec<String>,
    /// Domains (and their subdomains) allowed to contain private addresses.
    ///
    /// This is Unbound's `private-domain` option. The default covers common
    /// local-only namespaces (`.local`, `.lan`, `.home.arpa`, and similar)
    /// that are not delegated in the public DNS. Local zones, auth zones, and
    /// built-in local data are always allowed to contain private addresses.
    pub private_domain: Vec<String>,
    /// Whether private reverse zones are answered locally (`unblock-lan-zones`).
    ///
    /// Unbound answers reverse lookups for RFC 1918 space locally unless this
    /// is set. dns-rs never synthesises those zones, so `yes` matches the
    /// default behaviour and `no` is reported as unsupported. `None` means the
    /// option was not present in the configuration.
    pub unblock_lan_zones: Option<bool>,
    /// Skip DNSSEC validation for private reverse zones (`insecure-lan-zones`).
    ///
    /// Adds the RFC 1918, link-local, and unique-local reverse zones to the
    /// negative trust anchor set.
    pub insecure_lan_zones: bool,
    /// Maximum concurrent plain-TCP, DoT, and DoH connections per worker thread.
    ///
    /// The server enforces `incoming_num_tcp * num_threads` connections across
    /// all TCP, DoT, and DoH listeners. Zero disables those listeners.
    pub incoming_num_tcp: usize,
    /// PEM-encoded private key for downstream DNS-over-TLS and DNS-over-HTTPS.
    pub tls_service_key: Option<PathBuf>,
    /// PEM-encoded certificate chain for downstream DNS-over-TLS and DNS-over-HTTPS.
    pub tls_service_pem: Option<PathBuf>,
    /// Port on which configured interfaces serve DNS-over-TLS.
    pub tls_port: u16,
    /// Port on which configured interfaces serve DNS-over-HTTPS.
    pub https_port: u16,
    /// HTTP path used by the DNS-over-HTTPS listener.
    pub http_endpoint: String,
    /// PEM bundle used to verify upstream DNS-over-TLS and DNS-over-HTTPS servers.
    pub tls_cert_bundle: Option<PathBuf>,
    /// Trust the system (webpki) roots for upstream encrypted transports.
    pub tls_use_system_ca: bool,
    /// Parsed for compatibility but not enforced. The Unbound front-end warns
    /// when this is set; name checking is controlled by the `forward-addr`
    /// auth name (`#auth-name`). Use a specific auth name when certificate
    /// name verification is required.
    pub tls_enforce_name_check: bool,
    /// UDP receive socket buffer size in bytes. Zero uses the OS default.
    /// Defaults to 4 MiB to absorb bursts under load.
    pub udp_recv_buffer_size: usize,
    /// UDP send socket buffer size in bytes. Zero uses the OS default.
    pub udp_send_buffer_size: usize,
    /// TCP receive socket buffer size in bytes. Zero uses the OS default.
    pub tcp_recv_buffer_size: usize,
    /// TCP send socket buffer size in bytes. Zero uses the OS default.
    pub tcp_send_buffer_size: usize,
    /// TCP user timeout in milliseconds. Zero uses the OS default.
    pub tcp_user_timeout_ms: u32,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            interfaces: vec![
                ListenAddress::new(IpAddr::V4(Ipv4Addr::LOCALHOST), None),
                ListenAddress::new(IpAddr::V6(Ipv6Addr::LOCALHOST), None),
            ],
            port: DEFAULT_PORT,
            verbosity: 1,
            num_threads: ThreadCount::Fixed(1),
            do_daemonize: false,
            username: None,
            chroot: None,
            directory: None,
            logfile: None,
            pidfile: None,
            use_syslog: false,
            do_ip4: true,
            do_ip6: true,
            do_udp: true,
            do_tcp: true,
            outgoing_interfaces: Vec::new(),
            do_not_query_address: Vec::new(),
            // Unbound adds loopback to the block list by default so a referral
            // can never turn the resolver into a local-host port scanner.
            do_not_query_localhost: true,
            access_control: default_access_control(),
            access_control_view: Vec::new(),
            harden_glue: true,
            dnssec_validation: true,
            harden_dnssec_stripped: true,
            nsec3_max_iterations: 150,
            val_permissive_mode: false,
            domain_insecure: Vec::new(),
            val_clean_additional: true,
            trust_anchor: Vec::new(),
            trust_anchor_file: None,
            auto_trust_anchor_file: None,
            root_hints: Vec::new(),
            qname_minimisation: true,
            qname_minimisation_strict: false,
            use_caps_for_id: true,
            edns_buffer_size: 1232,
            max_udp_size: 1232,
            cache_max_ttl: 86_400,
            cache_min_ttl: 0,
            // Matches Unbound's default; without it a negative response could
            // be cached for as long as cache-max-ttl.
            cache_max_negative_ttl: 3_600,
            cache_max_bytes: 64 * 1024 * 1024,
            rrset_cache_max_bytes: 32 * 1024 * 1024,
            // These are Unbound's defaults.
            infra_host_ttl: 900,
            infra_cache_min_rtt: 50,
            infra_cache_numhosts: 10_000,
            prefetch: false,
            serve_expired: false,
            serve_expired_ttl: 0,
            serve_expired_reply_ttl: 30,
            max_ttl: 86_400,
            min_ttl: 0,
            ratelimit: 0,
            ratelimit_slip: 2,
            max_concurrent_queries_per_client: 64,
            private_address: default_private_address(),
            private_domain: default_private_domains(),
            unblock_lan_zones: None,
            insecure_lan_zones: false,
            incoming_num_tcp: 10,
            tls_service_key: None,
            tls_service_pem: None,
            tls_port: DEFAULT_TLS_PORT,
            https_port: 443,
            http_endpoint: "/dns-query".to_owned(),
            tls_cert_bundle: None,
            tls_use_system_ca: true,
            tls_enforce_name_check: false,
            udp_recv_buffer_size: 4 * 1024 * 1024,
            udp_send_buffer_size: 0,
            tcp_recv_buffer_size: 0,
            tcp_send_buffer_size: 0,
            tcp_user_timeout_ms: 0,
        }
    }
}

impl ServerConfig {
    /// Domains excluded from DNSSEC validation, in absolute form.
    ///
    /// This includes `insecure-lan-zones`, which adds the reverse zones for
    /// private address space.
    ///
    /// The values are validated by [`Config::validate`]; invalid entries are
    /// skipped here so the accessor is also safe for hand-built configs.
    pub fn insecure_domains(&self) -> Vec<Name> {
        let mut domains = self
            .domain_insecure
            .iter()
            .filter_map(|domain| absolute_name(domain).ok())
            .collect::<Vec<_>>();
        if self.insecure_lan_zones {
            domains.extend(
                PRIVATE_REVERSE_ZONES
                    .iter()
                    .filter_map(|zone| Name::from_ascii(zone).ok()),
            );
        }
        // A configuration may repeat one of the LAN zones in `domain-insecure`.
        domains.sort_unstable();
        domains.dedup();
        domains
    }

    /// Networks that must never be queried upstream.
    ///
    /// Combines `do-not-query-address` with `do-not-query-localhost`, which
    /// adds `127.0.0.0/8` and `::1/128` like Unbound does. The values are
    /// validated by [`Config::validate`]; invalid entries are skipped here so
    /// the accessor is also safe for hand-built configs.
    pub fn do_not_query_networks(&self) -> Vec<IpNet> {
        let mut networks = self
            .do_not_query_address
            .iter()
            .filter_map(|address| parse_ip_network("do-not-query-address", address).ok())
            .collect::<Vec<_>>();
        if self.do_not_query_localhost {
            // `IpNet::new` only fails for prefix lengths above the address
            // width, so these constants cannot fail. The address is zeroed
            // because `IpNet::new` keeps the host bits as written.
            networks
                .push(IpNet::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)), 8).expect("valid /8"));
            networks.push(IpNet::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 128).expect("valid /128"));
        }
        networks.sort();
        networks.dedup();
        networks
    }

    /// Private address ranges for DNS rebinding protection, parsed.
    ///
    /// The values are validated by [`Config::validate`]; invalid entries are
    /// skipped here so the accessor is also safe for hand-built configs.
    pub fn private_networks(&self) -> Vec<IpNet> {
        let mut networks = self
            .private_address
            .iter()
            .filter_map(|address| parse_ip_network("private-address", address).ok())
            .collect::<Vec<_>>();
        networks.sort();
        networks.dedup();
        networks
    }

    /// Domains allowed to contain private addresses, in absolute form.
    ///
    /// The values are validated by [`Config::validate`]; invalid entries are
    /// skipped here so the accessor is also safe for hand-built configs.
    pub fn private_domains(&self) -> Vec<Name> {
        let mut seen = BTreeSet::new();
        self.private_domain
            .iter()
            .filter_map(|domain| absolute_name(domain).ok())
            .filter(|name| seen.insert(name.to_ascii().to_ascii_lowercase()))
            .collect()
    }
}

/// Parse a configured domain name, treating an omitted trailing dot as the
/// root label.
fn absolute_name(value: &str) -> Result<Name, ConfigError> {
    let candidate = if value.ends_with('.') {
        value.to_owned()
    } else {
        format!("{value}.")
    };
    Name::from_ascii(&candidate)
        .map_err(|error| ConfigError::Validation(format!("invalid domain name {value:?}: {error}")))
}

/// Parse a `private-address` or `do-not-query-address` value: either a CIDR
/// prefix or a bare address.
fn parse_ip_network(field: &str, value: &str) -> Result<IpNet, ConfigError> {
    let value = value.trim();
    if value.is_empty() {
        return Err(ConfigError::Validation(format!(
            "{field} must not be empty"
        )));
    }
    if let Ok(network) = value.parse::<IpNet>() {
        return Ok(network);
    }
    let address = value
        .parse::<IpAddr>()
        .map_err(|error| ConfigError::Validation(format!("invalid {field} {value:?}: {error}")))?;
    Ok(match address {
        IpAddr::V4(_) => IpNet::new(address, 32).expect("valid IPv4 prefix length"),
        IpAddr::V6(_) => IpNet::new(address, 128).expect("valid IPv6 prefix length"),
    })
}

/// Reverse zones for private address space, matching Unbound's
/// `insecure-lan-zones` table.
const PRIVATE_REVERSE_ZONES: [&str; 25] = [
    "10.in-addr.arpa.",
    "16.172.in-addr.arpa.",
    "17.172.in-addr.arpa.",
    "18.172.in-addr.arpa.",
    "19.172.in-addr.arpa.",
    "20.172.in-addr.arpa.",
    "21.172.in-addr.arpa.",
    "22.172.in-addr.arpa.",
    "23.172.in-addr.arpa.",
    "24.172.in-addr.arpa.",
    "25.172.in-addr.arpa.",
    "26.172.in-addr.arpa.",
    "27.172.in-addr.arpa.",
    "28.172.in-addr.arpa.",
    "29.172.in-addr.arpa.",
    "30.172.in-addr.arpa.",
    "31.172.in-addr.arpa.",
    "168.192.in-addr.arpa.",
    "254.169.in-addr.arpa.",
    "d.f.ip6.arpa.",
    "8.e.f.ip6.arpa.",
    "9.e.f.ip6.arpa.",
    "a.e.f.ip6.arpa.",
    "b.e.f.ip6.arpa.",
    "8.b.d.0.1.0.0.2.ip6.arpa.",
];

/// The private ranges blocked by default, matching Unbound's example config.
fn default_private_address() -> Vec<String> {
    [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "fd00::/8",
        "fe80::/10",
        "::ffff:0:0/96",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

/// Local-only namespaces allowed to contain private addresses by default.
///
/// None of these are delegated in the public DNS: `.local` is mDNS special
/// use (RFC 6762), `.home.arpa` is the home-network name (RFC 8375),
/// `.internal` is reserved for private use, and the rest are conventional
/// local names. `.example` is deliberately absent so documentation names
/// still exercise the filter.
fn default_private_domains() -> Vec<String> {
    [
        "local",
        "localdomain",
        "lan",
        "home",
        "home.arpa",
        "internal",
        "intranet",
        "corp",
        "private",
        "test",
        "localhost",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

/// Local namespaces that must never be sent to a public resolver.
const LOCAL_NAMESPACES: [&str; 10] = [
    "local",
    "localdomain",
    "lan",
    "home",
    "home.arpa",
    "internal",
    "intranet",
    "corp",
    "private",
    "localhost",
];

/// All built-in local and private-reverse namespaces.
///
/// These names are never sent to a public resolver. They are absolute,
/// deduplicated, and independent of the user-configured `private-domain` list
/// so a configuration cannot silently disable the protection. The reserved
/// `.test` namespace is deliberately absent: it is for documentation and test
/// fixtures, not private LAN data.
pub fn local_domains() -> Vec<Name> {
    let mut domains = LOCAL_NAMESPACES
        .iter()
        .filter_map(|domain| absolute_name(domain).ok())
        .collect::<Vec<_>>();
    domains.extend(
        PRIVATE_REVERSE_ZONES
            .iter()
            .filter_map(|zone| Name::from_ascii(zone).ok()),
    );
    domains.sort_unstable();
    domains.dedup();
    domains
}

fn default_access_control() -> Vec<AccessControl> {
    vec![
        AccessControl {
            network: IpNet::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)), 8)
                .expect("static IPv4 CIDR is valid"),
            action: AccessAction::Allow,
        },
        AccessControl {
            network: IpNet::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 128)
                .expect("static IPv6 CIDR is valid"),
            action: AccessAction::Allow,
        },
        AccessControl {
            network: IpNet::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                .expect("static IPv4 CIDR is valid"),
            action: AccessAction::Refuse,
        },
        AccessControl {
            network: IpNet::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                .expect("static IPv6 CIDR is valid"),
            action: AccessAction::Refuse,
        },
    ]
}

/// A listening address, optionally with an explicit port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListenAddress {
    /// IP address to bind.
    pub addr: IpAddr,
    /// Optional port override.
    pub port: Option<u16>,
}

impl ListenAddress {
    /// Create a listening address.
    pub const fn new(addr: IpAddr, port: Option<u16>) -> Self {
        Self { addr, port }
    }

    /// Resolve the effective socket address using the server's default port.
    pub fn socket_addr(self, default_port: u16) -> SocketAddr {
        SocketAddr::new(self.addr, self.port.unwrap_or(default_port))
    }
}

impl fmt::Display for ListenAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.port {
            Some(port) => write!(formatter, "{}@{port}", self.addr),
            None => write!(formatter, "{}", self.addr),
        }
    }
}

impl FromStr for ListenAddress {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let value = value.trim();
        if value.is_empty() {
            return Err("empty interface address".to_owned());
        }

        let (address, port) = match value.rsplit_once('@') {
            Some((address, port)) => (address, Some(parse_port(port)?)),
            None => (value, None),
        };
        let addr = IpAddr::from_str(address).map_err(|_| {
            format!("invalid interface address {address:?}; interface names are not supported yet")
        })?;
        Ok(Self { addr, port })
    }
}

impl Serialize for ListenAddress {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for ListenAddress {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::from_str(&value).map_err(serde::de::Error::custom)
    }
}

/// Access-control action for a client network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum AccessAction {
    /// Allow recursive service.
    Allow,
    /// Drop the query without a response.
    Deny,
    /// Respond with REFUSED.
    Refuse,
    /// Allow access and permit cache snooping.
    AllowSnoop,
    /// Allow access and answer every query as if RD was set.
    AllowSetrd,
    /// Allow access; cookie enforcement is not implemented yet.
    ///
    /// Accepted for configuration compatibility. The network is treated as
    /// [`Self::Allow`] and the `unbound.conf` front-end reports a warning.
    AllowCookie,
    /// Allow only queries for locally served data.
    DenyNonLocal,
    /// Respond REFUSED outside locally served data.
    RefuseNonLocal,
}

impl fmt::Display for AccessAction {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Refuse => "refuse",
            Self::AllowSnoop => "allow_snoop",
            Self::AllowSetrd => "allow_setrd",
            Self::AllowCookie => "allow_cookie",
            Self::DenyNonLocal => "deny_non_local",
            Self::RefuseNonLocal => "refuse_non_local",
        };
        formatter.write_str(value)
    }
}

impl FromStr for AccessAction {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let normalized = value.trim().to_ascii_lowercase().replace('-', "_");
        match normalized.as_str() {
            "allow" => Ok(Self::Allow),
            "deny" => Ok(Self::Deny),
            "refuse" => Ok(Self::Refuse),
            "allow_snoop" => Ok(Self::AllowSnoop),
            "allow_setrd" => Ok(Self::AllowSetrd),
            "allow_cookie" => Ok(Self::AllowCookie),
            "deny_non_local" => Ok(Self::DenyNonLocal),
            "refuse_non_local" => Ok(Self::RefuseNonLocal),
            _ => Err(format!("unknown access-control action {value:?}")),
        }
    }
}

/// A client network and its access policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessControl {
    /// Client network.
    pub network: IpNet,
    /// Action applied to matching clients.
    pub action: AccessAction,
}

impl fmt::Display for AccessControl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} {}", self.network, self.action)
    }
}

impl FromStr for AccessControl {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let mut parts = value.split_whitespace();
        let network = parts
            .next()
            .ok_or_else(|| "missing network in access-control entry".to_owned())?;
        let action = parts
            .next()
            .ok_or_else(|| "missing action in access-control entry".to_owned())?;
        if parts.next().is_some() {
            return Err(format!(
                "unexpected trailing data in access-control entry {value:?}"
            ));
        }

        Ok(Self {
            network: IpNet::from_str(network)
                .map_err(|error| format!("invalid access-control network {network:?}: {error}"))?,
            action: AccessAction::from_str(action)?,
        })
    }
}

impl Serialize for AccessControl {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for AccessControl {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::from_str(&value).map_err(serde::de::Error::custom)
    }
}

/// A forward zone.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ForwardZoneConfig {
    /// Zone name. Use `"."` for the default forwarder.
    pub name: String,
    /// Forwarder addresses.
    pub forward_addrs: Vec<ForwardTarget>,
    /// Forwarder hostnames, resolved at startup.
    pub forward_hosts: Vec<String>,
    /// Fall back to iterative resolution if forwarding fails.
    pub forward_first: bool,
    /// Resolve iteratively first and use the forwarders only when iteration
    /// fails with a reachability error.
    pub forward_fallback: bool,
    /// Require TLS for forwarding.
    pub tls_upstream: bool,
}

impl ForwardZoneConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.name.is_empty() {
            return Err(ConfigError::Validation(
                "forward-zone is missing a name".to_owned(),
            ));
        }
        let name = Name::from_ascii(&self.name).map_err(|error| {
            ConfigError::Validation(format!(
                "invalid forward-zone name {:?}: {error}",
                self.name
            ))
        })?;
        if !name.is_fqdn() {
            return Err(ConfigError::Validation(format!(
                "forward-zone name {:?} must be fully qualified",
                self.name
            )));
        }
        if self.forward_first && self.forward_fallback {
            return Err(ConfigError::Validation(format!(
                "forward-zone {:?} sets both forward-first and forward-fallback; choose one",
                self.name
            )));
        }
        if self.forward_addrs.is_empty() && self.forward_hosts.is_empty() {
            return Err(ConfigError::Validation(format!(
                "forward-zone {:?} has no forward-addr or forward-host",
                self.name
            )));
        }
        for target in &self.forward_addrs {
            if target.port() == 0 {
                return Err(ConfigError::Validation(format!(
                    "forward-zone {:?} has a target with port 0",
                    self.name
                )));
            }
            if target.is_https() && target.host.is_none() {
                return Err(ConfigError::Validation(format!(
                    "forward-zone {:?} has an HTTPS target without a hostname",
                    self.name
                )));
            }
            if !target.is_https() && target.addr.is_none() {
                return Err(ConfigError::Validation(format!(
                    "forward-zone {:?} has a target without an address",
                    self.name
                )));
            }
        }
        Ok(())
    }
}

/// A stub zone: iterative resolution starts at the listed authority servers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StubZoneConfig {
    /// Zone apex. Queries at or below this name start from `stub_addrs`.
    pub name: String,
    /// Authoritative server addresses.
    pub stub_addrs: Vec<ForwardTarget>,
    /// Authoritative server hostnames, resolved at startup.
    pub stub_hosts: Vec<String>,
    /// Refresh the delegation from the zone's published NS set.
    pub stub_prime: bool,
    /// Fall back to normal resolution when the stub servers fail.
    pub stub_first: bool,
    /// Do not cache data learned through this stub.
    pub stub_no_cache: bool,
    /// Require DNS-over-TLS for the stub servers.
    pub tls_upstream: bool,
}

impl StubZoneConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.name.is_empty() {
            return Err(ConfigError::Validation(
                "stub-zone is missing a name".to_owned(),
            ));
        }
        let name = Name::from_ascii(&self.name).map_err(|error| {
            ConfigError::Validation(format!("invalid stub-zone name {:?}: {error}", self.name))
        })?;
        if !name.is_fqdn() {
            return Err(ConfigError::Validation(format!(
                "stub-zone name {:?} must be fully qualified",
                self.name
            )));
        }
        if self.stub_addrs.is_empty() && self.stub_hosts.is_empty() {
            return Err(ConfigError::Validation(format!(
                "stub-zone {:?} has no stub-addr or stub-host",
                self.name
            )));
        }
        for target in &self.stub_addrs {
            validate_target("stub-zone", &self.name, target)?;
        }
        Ok(())
    }

    fn canonical_name(&self) -> Result<String, ConfigError> {
        let name = Name::from_ascii(&self.name).map_err(|error| {
            ConfigError::Validation(format!("invalid stub-zone name {:?}: {error}", self.name))
        })?;
        Ok(name.to_ascii().to_ascii_lowercase())
    }
}

/// An authority zone loaded from a zone file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthZoneConfig {
    /// Zone apex.
    pub name: String,
    /// Zone file to load.
    pub zonefile: Option<PathBuf>,
    /// AXFR/IXFR primaries. Not fetched yet; accepted for compatibility.
    pub primaries: Vec<String>,
    /// Zone-file download URLs. Not fetched yet; accepted for compatibility.
    pub urls: Vec<String>,
    /// Fall back to recursive resolution when local data cannot answer.
    pub fallback_enabled: bool,
    /// Answer downstream clients authoritatively from the zone contents.
    pub for_downstream: bool,
    /// Answer internal recursive lookups from the zone contents.
    pub for_upstream: bool,
}

impl Default for AuthZoneConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            zonefile: None,
            primaries: Vec::new(),
            urls: Vec::new(),
            fallback_enabled: false,
            for_downstream: true,
            for_upstream: true,
        }
    }
}

impl AuthZoneConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.name.is_empty() {
            return Err(ConfigError::Validation(
                "auth-zone is missing a name".to_owned(),
            ));
        }
        let name = Name::from_ascii(&self.name).map_err(|error| {
            ConfigError::Validation(format!("invalid auth-zone name {:?}: {error}", self.name))
        })?;
        if !name.is_fqdn() {
            return Err(ConfigError::Validation(format!(
                "auth-zone name {:?} must be fully qualified",
                self.name
            )));
        }
        if self.zonefile.is_none() && self.primaries.is_empty() && self.urls.is_empty() {
            return Err(ConfigError::Validation(format!(
                "auth-zone {:?} has no zonefile, primary, or url",
                self.name
            )));
        }
        Ok(())
    }

    fn canonical_name(&self) -> Result<String, ConfigError> {
        let name = Name::from_ascii(&self.name).map_err(|error| {
            ConfigError::Validation(format!("invalid auth-zone name {:?}: {error}", self.name))
        })?;
        Ok(name.to_ascii().to_ascii_lowercase())
    }
}

/// Policy applied to a local zone when local data does not match.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum LocalZoneType {
    /// Drop the query.
    Deny,
    /// Answer REFUSED.
    Refuse,
    /// Answer from local data, otherwise NODATA or NXDOMAIN.
    #[default]
    Static,
    /// Answer from local data, otherwise resolve normally.
    Transparent,
    /// Answer every name under the zone from the zone apex data.
    Redirect,
    /// Answer matching types locally, resolve other types normally.
    Typetransparent,
    /// Resolve normally and log the client.
    Inform,
    /// Drop the query and log the client.
    InformDeny,
    /// Redirect and log the client.
    InformRedirect,
    /// Ignore local data and resolve normally.
    AlwaysTransparent,
    /// Ignore local data and answer REFUSED.
    AlwaysRefuse,
    /// Ignore local data and answer NXDOMAIN.
    AlwaysNxdomain,
    /// Ignore local data and answer NODATA.
    AlwaysNodata,
    /// Ignore local data and drop the query.
    AlwaysDeny,
    /// Answer 0.0.0.0 / :: for every name in the zone.
    AlwaysNull,
    /// Resolve normally except A queries, which get NODATA.
    BlockA,
    /// Resolve normally except AAAA queries, which get NODATA.
    BlockAaaa,
    /// Like `block-a`, but use local data when present.
    BlockAWdata,
    /// Like `block-aaaa`, but use local data when present.
    BlockAaaaWdata,
    /// Disable built-in content for this zone.
    Nodefault,
}

impl LocalZoneType {
    /// Whether the zone should be answered from local data before applying
    /// the fallback policy.
    pub const fn uses_local_data(self) -> bool {
        !matches!(
            self,
            Self::AlwaysTransparent
                | Self::AlwaysRefuse
                | Self::AlwaysNxdomain
                | Self::AlwaysNodata
                | Self::AlwaysDeny
                | Self::AlwaysNull
                | Self::BlockA
                | Self::BlockAaaa
                | Self::Nodefault
        )
    }

    /// Whether the policy answers identically for every name in the zone
    /// without consulting local data.
    ///
    /// A descendant zone with the same name-independent policy cannot change
    /// the response, so the query path can drop it as redundant. This is the
    /// common shape of a generated blocklist, which repeats `always_nxdomain`
    /// for a parent and many of its children.
    pub const fn is_name_independent(self) -> bool {
        matches!(
            self,
            Self::AlwaysTransparent
                | Self::AlwaysNxdomain
                | Self::AlwaysNodata
                | Self::AlwaysNull
                | Self::BlockA
                | Self::BlockAaaa
                | Self::Nodefault
        )
    }
}

impl fmt::Display for LocalZoneType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Deny => "deny",
            Self::Refuse => "refuse",
            Self::Static => "static",
            Self::Transparent => "transparent",
            Self::Redirect => "redirect",
            Self::Typetransparent => "typetransparent",
            Self::Inform => "inform",
            Self::InformDeny => "inform_deny",
            Self::InformRedirect => "inform_redirect",
            Self::AlwaysTransparent => "always_transparent",
            Self::AlwaysRefuse => "always_refuse",
            Self::AlwaysNxdomain => "always_nxdomain",
            Self::AlwaysNodata => "always_nodata",
            Self::AlwaysDeny => "always_deny",
            Self::AlwaysNull => "always_null",
            Self::BlockA => "block_a",
            Self::BlockAaaa => "block_aaaa",
            Self::BlockAWdata => "block_a_wdata",
            Self::BlockAaaaWdata => "block_aaaa_wdata",
            Self::Nodefault => "nodefault",
        };
        formatter.write_str(text)
    }
}

impl FromStr for LocalZoneType {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let normalized = value.trim().to_ascii_lowercase().replace('-', "_");
        let zone_type = match normalized.as_str() {
            "deny" => Self::Deny,
            "refuse" => Self::Refuse,
            "static" => Self::Static,
            "transparent" => Self::Transparent,
            "redirect" => Self::Redirect,
            "typetransparent" | "type_transparent" => Self::Typetransparent,
            "inform" => Self::Inform,
            "inform_deny" => Self::InformDeny,
            "inform_redirect" => Self::InformRedirect,
            "always_transparent" => Self::AlwaysTransparent,
            "always_refuse" => Self::AlwaysRefuse,
            "always_nxdomain" => Self::AlwaysNxdomain,
            "always_nodata" => Self::AlwaysNodata,
            "always_deny" => Self::AlwaysDeny,
            "always_null" => Self::AlwaysNull,
            "block_a" => Self::BlockA,
            "block_aaaa" => Self::BlockAaaa,
            "block_a_wdata" => Self::BlockAWdata,
            "block_aaaa_wdata" => Self::BlockAaaaWdata,
            "nodefault" => Self::Nodefault,
            _ => return Err(format!("unknown local-zone type {value:?}")),
        };
        Ok(zone_type)
    }
}

/// A local zone served from static data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LocalZoneConfig {
    /// Zone apex.
    pub name: String,
    /// Fallback policy when local data does not match.
    #[serde(rename = "type")]
    pub zone_type: LocalZoneType,
    /// Records in zone-file syntax. Owners must fall inside the zone.
    pub data: Vec<String>,
}

impl Default for LocalZoneConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            zone_type: LocalZoneType::Static,
            data: Vec::new(),
        }
    }
}

impl LocalZoneConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.name.is_empty() {
            return Err(ConfigError::Validation(
                "local-zone is missing a name".to_owned(),
            ));
        }
        let name = Name::from_ascii(&self.name).map_err(|error| {
            ConfigError::Validation(format!("invalid local-zone name {:?}: {error}", self.name))
        })?;
        if !name.is_fqdn() {
            return Err(ConfigError::Validation(format!(
                "local-zone name {:?} must be fully qualified",
                self.name
            )));
        }
        for data in &self.data {
            validate_local_data(data)?;
        }
        Ok(())
    }

    fn canonical_name(&self) -> Result<String, ConfigError> {
        let name = Name::from_ascii(&self.name).map_err(|error| {
            ConfigError::Validation(format!("invalid local-zone name {:?}: {error}", self.name))
        })?;
        Ok(name.to_ascii().to_ascii_lowercase())
    }
}

/// A named collection of local-zone overrides.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ViewConfig {
    /// Unique view name, referenced by `access-control-view`.
    pub name: String,
    /// Fall back to global local zones when the view does not match.
    pub view_first: bool,
    /// View-specific local zones.
    pub local_zones: Vec<LocalZoneConfig>,
    /// View-specific `local-data` records in zone-file syntax.
    pub local_data: Vec<String>,
}

impl ViewConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.name.is_empty() {
            return Err(ConfigError::Validation("view is missing a name".to_owned()));
        }
        for zone in &self.local_zones {
            zone.validate()?;
        }
        for data in &self.local_data {
            validate_local_data(data)?;
        }
        Ok(())
    }
}

/// Map a client network to a named view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessControlView {
    /// Client network.
    pub network: IpNet,
    /// View name.
    pub view: String,
}

impl fmt::Display for AccessControlView {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} {}", self.network, self.view)
    }
}

impl FromStr for AccessControlView {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let mut parts = value.split_whitespace();
        let network = parts
            .next()
            .ok_or_else(|| "missing network in access-control-view entry".to_owned())?;
        let view = parts
            .next()
            .ok_or_else(|| "missing view name in access-control-view entry".to_owned())?;
        if parts.next().is_some() {
            return Err(format!(
                "unexpected trailing data in access-control-view entry {value:?}"
            ));
        }
        Ok(Self {
            network: network
                .parse()
                .map_err(|error| format!("invalid network {network:?}: {error}"))?,
            view: view.to_owned(),
        })
    }
}

impl Serialize for AccessControlView {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for AccessControlView {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::from_str(&value).map_err(serde::de::Error::custom)
    }
}

fn validate_target(kind: &str, zone: &str, target: &ForwardTarget) -> Result<(), ConfigError> {
    if target.port() == 0 {
        return Err(ConfigError::Validation(format!(
            "{kind} {zone:?} has a target with port 0"
        )));
    }
    if target.is_https() && target.host.is_none() {
        return Err(ConfigError::Validation(format!(
            "{kind} {zone:?} has an HTTPS target without a hostname"
        )));
    }
    if !target.is_https() && target.addr.is_none() {
        return Err(ConfigError::Validation(format!(
            "{kind} {zone:?} has a target without an address"
        )));
    }
    Ok(())
}

/// Default TTL Unbound applies to `local-data` records without one.
pub const LOCAL_DATA_DEFAULT_TTL: u32 = 3600;

/// Parse a `local-data` value, applying Unbound's default TTL.
///
/// Unbound accepts records without a TTL, such as
/// `local-data: "router.lan. IN A 192.168.1.1"`, and uses 3600 seconds. The
/// underlying zone-file parser requires a TTL unless a `$TTL` default is in
/// effect, so one is prepended. An explicit TTL in the record still wins.
///
/// # Errors
///
/// Returns the zone-file parser's message when the text is not a valid record.
pub fn parse_local_data(text: &str) -> Result<Vec<dns_proto::Record>, String> {
    let input = format!("$TTL {LOCAL_DATA_DEFAULT_TTL}\n{text}");
    dns_proto::parse_zone_records(&input, None)
}

fn validate_local_data(text: &str) -> Result<(), ConfigError> {
    let records = parse_local_data(text).map_err(|error| {
        ConfigError::Validation(format!("invalid local-data {text:?}: {error}"))
    })?;
    if records.is_empty() {
        return Err(ConfigError::Validation(format!(
            "local-data {text:?} contains no records"
        )));
    }
    Ok(())
}

/// One upstream forwarder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardTarget {
    /// Socket address of the forwarder. `None` for HTTPS targets, whose
    /// hostname is resolved at startup.
    pub addr: Option<SocketAddr>,
    /// Hostname used by DNS-over-HTTPS targets.
    pub host: Option<String>,
    /// TLS authentication name, when using DNS over TLS.
    pub tls_name: Option<String>,
    /// HTTP path for DNS-over-HTTPS targets.
    pub https_path: Option<String>,
    /// Destination port.
    pub port: u16,
}

impl ForwardTarget {
    /// Create a plain DNS or DNS-over-TLS target.
    pub const fn new(addr: SocketAddr, tls_name: Option<String>) -> Self {
        Self {
            addr: Some(addr),
            host: None,
            tls_name,
            https_path: None,
            port: addr.port(),
        }
    }

    /// Create a DNS-over-HTTPS target.
    pub fn https(host: String, port: u16, path: String) -> Self {
        Self {
            addr: None,
            tls_name: Some(host.clone()),
            host: Some(host),
            https_path: Some(path),
            port,
        }
    }

    /// Whether this target uses DNS-over-HTTPS.
    pub const fn is_https(&self) -> bool {
        self.https_path.is_some()
    }

    /// Destination port.
    pub const fn port(&self) -> u16 {
        self.port
    }
}

impl fmt::Display for ForwardTarget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_https() {
            let host = self.host.as_deref().unwrap_or_default();
            write!(formatter, "https://{host}")?;
            if self.port != 443 {
                write!(formatter, ":{}", self.port)?;
            }
            return write!(
                formatter,
                "{}",
                self.https_path.as_deref().unwrap_or("/dns-query")
            );
        }
        if let Some(addr) = self.addr {
            write!(formatter, "{}@{}", addr.ip(), addr.port())?;
        }
        if let Some(tls_name) = &self.tls_name {
            write!(formatter, "#{tls_name}")?;
        }
        Ok(())
    }
}

impl FromStr for ForwardTarget {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let value = value.trim();
        if value.is_empty() {
            return Err("empty forwarder address".to_owned());
        }
        if let Some(rest) = value.strip_prefix("https://") {
            return parse_https_target(rest);
        }
        if value.starts_with("http://") {
            return Err("DNS-over-HTTPS forwarders must use https://".to_owned());
        }

        let (address, tls_name) = match value.rsplit_once('#') {
            Some((address, tls_name)) => {
                if tls_name.is_empty() {
                    return Err("empty TLS name after '#'".to_owned());
                }
                (address, Some(tls_name.to_owned()))
            }
            None => (value, None),
        };

        let (host, port) = match address.rsplit_once('@') {
            Some((host, port)) => (host, parse_port(port)?),
            // Unbound defaults to the TLS port when an auth name is given
            // without an explicit port.
            None if tls_name.is_some() => (address, DEFAULT_TLS_PORT),
            None => (address, DEFAULT_PORT),
        };
        let ip = IpAddr::from_str(host)
            .map_err(|_| format!("forwarder {host:?} is not an IP address; use forward-host"))?;

        Ok(Self::new(SocketAddr::new(ip, port), tls_name))
    }
}

fn parse_https_target(rest: &str) -> Result<ForwardTarget, String> {
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/dns-query"),
    };
    if authority.is_empty() {
        return Err("HTTPS forwarder is missing a hostname".to_owned());
    }
    if !path.starts_with('/') {
        return Err(format!("invalid HTTPS forwarder path {path:?}"));
    }

    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (host, tail) = stripped
            .split_once(']')
            .ok_or_else(|| format!("invalid IPv6 HTTPS authority {authority:?}"))?;
        let port = match tail.strip_prefix(':') {
            Some(port) => parse_port(port)?,
            None if tail.is_empty() => 443,
            None => return Err(format!("invalid HTTPS authority {authority:?}")),
        };
        (host.to_owned(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => (host.to_owned(), parse_port(port)?),
            _ => (authority.to_owned(), 443),
        }
    };
    if host.is_empty() {
        return Err("HTTPS forwarder is missing a hostname".to_owned());
    }
    Ok(ForwardTarget::https(host, port, path.to_owned()))
}

impl Serialize for ForwardTarget {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for ForwardTarget {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::from_str(&value).map_err(serde::de::Error::custom)
    }
}

/// Remote-control settings.
///
/// The control channel is a Unix domain socket only. `port` exists for
/// `unbound.conf` compatibility and must remain the Unbound default so a
/// configuration that expects TCP control cannot silently do nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RemoteControlConfig {
    /// Enable the control socket.
    pub enabled: bool,
    /// Absolute Unix socket paths to serve.
    pub interfaces: Vec<PathBuf>,
    /// Unbound compatibility field; must remain the default `8953`.
    pub port: u16,
}

impl Default for RemoteControlConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interfaces: Vec::new(),
            port: DEFAULT_CONTROL_PORT,
        }
    }
}

impl RemoteControlConfig {
    /// Validate control socket settings.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Validation`] for a non-default port, an empty
    /// interface list when enabled, a relative path, or a duplicate path.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.port != DEFAULT_CONTROL_PORT {
            return Err(ConfigError::Validation(format!(
                "control-port is not supported: the control channel is a Unix socket; \
                 remove control-port or set it to {DEFAULT_CONTROL_PORT}"
            )));
        }
        if !self.enabled {
            return Ok(());
        }
        if self.interfaces.is_empty() {
            return Err(ConfigError::Validation(
                "control-interface must be set when control-enable is enabled".to_owned(),
            ));
        }
        let mut paths = BTreeSet::new();
        for path in &self.interfaces {
            if !path.is_absolute() {
                return Err(ConfigError::Validation(format!(
                    "control-interface must be an absolute Unix socket path, not {:?}; \
                     TCP control is not supported",
                    path.display()
                )));
            }
            if !paths.insert(path) {
                return Err(ConfigError::Validation(format!(
                    "duplicate control-interface {:?}",
                    path.display()
                )));
            }
        }
        Ok(())
    }
}

fn parse_port(value: &str) -> Result<u16, String> {
    let port = value
        .trim()
        .parse::<u16>()
        .map_err(|_| format!("invalid port {value:?}"))?;
    if port == 0 {
        return Err("port must be between 1 and 65535".to_owned());
    }
    Ok(port)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::PathBuf;

    use super::{
        AccessAction, AccessControl, AccessControlView, Config, ForwardTarget, ListenAddress,
        LocalZoneType, ThreadCount, validate_target,
    };

    #[test]
    fn name_independent_policies_ignore_data_and_names() {
        for zone_type in [
            LocalZoneType::AlwaysTransparent,
            LocalZoneType::AlwaysNxdomain,
            LocalZoneType::AlwaysNodata,
            LocalZoneType::AlwaysNull,
            LocalZoneType::BlockA,
            LocalZoneType::BlockAaaa,
            LocalZoneType::Nodefault,
        ] {
            assert!(
                zone_type.is_name_independent(),
                "{zone_type} must be name independent"
            );
        }
        for zone_type in [
            LocalZoneType::AlwaysRefuse,
            LocalZoneType::AlwaysDeny,
            LocalZoneType::Static,
            LocalZoneType::Redirect,
            LocalZoneType::Transparent,
            LocalZoneType::BlockAWdata,
        ] {
            assert!(
                !zone_type.is_name_independent(),
                "{zone_type} must consult names or local data"
            );
        }
    }

    #[test]
    fn thread_count_accepts_auto_and_zero() {
        for value in ["\"auto\"", "\"AUTO\"", "0"] {
            let config: Config = toml::from_str(&format!("[server]\nnum_threads = {value}\n"))
                .expect("parse thread count");
            assert_eq!(config.server.num_threads, ThreadCount::Auto);
        }
        let config: Config =
            toml::from_str("[server]\nnum_threads = 6\n").expect("parse thread count");
        assert_eq!(config.server.num_threads, ThreadCount::Fixed(6));
    }

    #[test]
    fn thread_count_resolution_is_bounded() {
        assert_eq!(ThreadCount::Fixed(0).resolve(), 1);
        assert_eq!(
            ThreadCount::Fixed(ThreadCount::MAX + 1).resolve(),
            ThreadCount::MAX
        );
        assert!(ThreadCount::Auto.resolve() >= 1);
    }

    #[test]
    fn rejects_excessive_thread_count() {
        let mut config = Config::default();
        config.server.num_threads = ThreadCount::Fixed(ThreadCount::MAX + 1);
        let error = config.validate().expect_err("thread count must be bounded");
        assert!(error.to_string().contains("num-threads"));
    }

    #[test]
    fn rejects_zero_cache_byte_budget() {
        let mut config = Config::default();
        config.server.cache_max_bytes = 0;
        let error = config.validate().expect_err("byte budget must be positive");
        assert!(error.to_string().contains("cache byte budgets"));
    }

    #[test]
    fn parses_listen_address_with_port() {
        let address = "127.0.0.1@5353"
            .parse::<ListenAddress>()
            .expect("valid address");
        assert_eq!(address.addr, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(address.port, Some(5353));
        assert_eq!(address.socket_addr(53).port(), 5353);
    }

    #[test]
    fn parses_forward_target_with_tls_name() {
        let target = "192.0.2.1@853#cloudflare-dns.com"
            .parse::<ForwardTarget>()
            .expect("valid target");
        assert_eq!(target.addr.expect("address").port(), 853);
        assert_eq!(target.tls_name.as_deref(), Some("cloudflare-dns.com"));
    }

    #[test]
    fn auth_name_without_port_defaults_to_the_tls_port() {
        let target = "192.0.2.1#cloudflare-dns.com"
            .parse::<ForwardTarget>()
            .expect("valid target");
        assert_eq!(target.addr.expect("address").port(), 853);
        assert_eq!(target.tls_name.as_deref(), Some("cloudflare-dns.com"));
    }

    #[test]
    fn explicit_port_wins_over_the_auth_name_default() {
        let target = "192.0.2.1@5353#resolver.example"
            .parse::<ForwardTarget>()
            .expect("valid target");
        assert_eq!(target.addr.expect("address").port(), 5353);
    }

    #[test]
    fn target_without_auth_name_keeps_the_plain_dns_port() {
        let target = "192.0.2.1".parse::<ForwardTarget>().expect("valid target");
        assert_eq!(target.addr.expect("address").port(), 53);
        assert!(target.tls_name.is_none());
    }

    #[test]
    fn parses_https_forward_target() {
        let target = "https://cloudflare-dns.com/dns-query"
            .parse::<ForwardTarget>()
            .expect("valid HTTPS target");
        assert!(target.is_https());
        assert_eq!(target.host.as_deref(), Some("cloudflare-dns.com"));
        assert_eq!(target.port(), 443);
        assert_eq!(target.https_path.as_deref(), Some("/dns-query"));
        assert_eq!(target.to_string(), "https://cloudflare-dns.com/dns-query");
    }

    #[test]
    fn parses_https_forward_target_with_port_and_path() {
        let target = "https://dns.example:8443/custom"
            .parse::<ForwardTarget>()
            .expect("valid HTTPS target");
        assert_eq!(target.host.as_deref(), Some("dns.example"));
        assert_eq!(target.port(), 8443);
        assert_eq!(target.https_path.as_deref(), Some("/custom"));
        assert_eq!(target.to_string(), "https://dns.example:8443/custom");
    }

    #[test]
    fn rejects_plain_http_forward_target() {
        assert!(
            "http://dns.example/dns-query"
                .parse::<ForwardTarget>()
                .is_err()
        );
    }

    #[test]
    fn parses_access_control() {
        let control = "127.0.0.0/8 allow"
            .parse::<AccessControl>()
            .expect("valid access control");
        assert_eq!(control.action, AccessAction::Allow);
        assert_eq!(control.network.prefix_len(), 8);
    }

    #[test]
    fn local_data_without_a_ttl_uses_the_unbound_default() {
        let records =
            super::parse_local_data("router.lan. IN A 192.168.1.1").expect("TTL-less local-data");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].ttl, super::LOCAL_DATA_DEFAULT_TTL);
    }

    #[test]
    fn local_data_keeps_an_explicit_ttl() {
        let records =
            super::parse_local_data("router.lan. 120 IN A 192.168.1.1").expect("local-data");
        assert_eq!(records[0].ttl, 120);
    }

    #[test]
    fn local_data_validation_accepts_a_missing_ttl() {
        super::validate_local_data("router.lan. IN A 192.168.1.1").expect("valid local-data");
    }

    #[test]
    fn local_data_without_a_record_is_rejected() {
        let error = super::validate_local_data("router.lan.").expect_err("no record");
        assert!(error.to_string().contains("contains no records"));
    }

    #[test]
    fn rejects_relative_forward_zone_name() {
        let config = Config {
            forward_zones: vec![super::ForwardZoneConfig {
                name: "example.com".to_owned(),
                forward_addrs: vec!["192.0.2.1".parse().expect("valid target")],
                ..super::ForwardZoneConfig::default()
            }],
            ..Config::default()
        };
        let error = config.validate().expect_err("relative name must fail");
        assert!(error.to_string().contains("fully qualified"));
    }

    #[test]
    fn rejects_forward_first_with_forward_fallback() {
        let config = Config {
            forward_zones: vec![super::ForwardZoneConfig {
                name: ".".to_owned(),
                forward_addrs: vec!["192.0.2.1".parse().expect("valid target")],
                forward_first: true,
                forward_fallback: true,
                ..super::ForwardZoneConfig::default()
            }],
            ..Config::default()
        };
        let error = config
            .validate()
            .expect_err("the two fallback directions are mutually exclusive");
        assert!(error.to_string().contains("forward-fallback"));
    }

    #[test]
    fn domain_insecure_names_are_made_absolute() {
        let config = Config {
            server: super::ServerConfig {
                domain_insecure: vec!["docker.com".to_owned(), "internal.example.".to_owned()],
                ..super::ServerConfig::default()
            },
            ..Config::default()
        };
        config.validate().expect("valid exclusions");

        let names = config.server.insecure_domains();
        assert_eq!(
            names,
            vec![
                super::Name::from_ascii("docker.com.").expect("name"),
                super::Name::from_ascii("internal.example.").expect("name"),
            ]
        );
    }

    #[test]
    fn domain_insecure_rejects_root() {
        let config = Config {
            server: super::ServerConfig {
                domain_insecure: vec![".".to_owned()],
                ..super::ServerConfig::default()
            },
            ..Config::default()
        };
        let error = config.validate().expect_err("root must fail");
        assert!(error.to_string().contains("non-root"));
    }

    #[test]
    fn domain_insecure_rejects_duplicates() {
        let config = Config {
            server: super::ServerConfig {
                domain_insecure: vec!["docker.com".to_owned(), "DOCKER.COM.".to_owned()],
                ..super::ServerConfig::default()
            },
            ..Config::default()
        };
        let error = config.validate().expect_err("duplicate must fail");
        assert!(error.to_string().contains("duplicate"));
    }

    #[test]
    fn private_address_defaults_block_rfc1918_and_ula() {
        let networks = Config::default().server.private_networks();
        assert!(
            networks
                .iter()
                .any(|network| network.contains(&IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))))
        );
        assert!(
            networks
                .iter()
                .any(|network| network.contains(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))))
        );
        assert!(
            networks.iter().any(
                |network| network.contains(&"fd00::1".parse::<IpAddr>().expect("IPv6 address"))
            )
        );
    }

    #[test]
    fn private_domain_defaults_cover_common_local_names() {
        let domains = Config::default().server.private_domains();
        for expected in [
            "local.",
            "localdomain.",
            "lan.",
            "home.",
            "home.arpa.",
            "internal.",
            "intranet.",
            "corp.",
            "private.",
            "test.",
            "localhost.",
        ] {
            assert!(
                domains.iter().any(|domain| domain.to_ascii() == expected),
                "missing default private-domain {expected}"
            );
        }
        assert!(
            !domains.iter().any(|domain| domain.to_ascii() == "example."),
            ".example must stay filtered so documentation names are still tested"
        );
    }

    #[test]
    fn private_address_accepts_bare_addresses_and_prefixes() {
        let config = Config {
            server: super::ServerConfig {
                private_address: vec!["192.168.1.10".to_owned(), "2001:db8::/32".to_owned()],
                private_domain: vec!["home.example".to_owned()],
                ..super::ServerConfig::default()
            },
            ..Config::default()
        };
        config.validate().expect("valid private policy");

        let networks = config.server.private_networks();
        assert!(
            networks
                .iter()
                .any(|network| network.to_string() == "192.168.1.10/32")
        );
        assert!(
            networks
                .iter()
                .any(|network| network.to_string() == "2001:db8::/32")
        );
        assert_eq!(
            config.server.private_domains(),
            vec![super::Name::from_ascii("home.example.").expect("name")]
        );
    }

    #[test]
    fn private_address_rejects_invalid_values() {
        let config = Config {
            server: super::ServerConfig {
                private_address: vec!["not-an-address".to_owned()],
                ..super::ServerConfig::default()
            },
            ..Config::default()
        };
        let error = config.validate().expect_err("invalid address must fail");
        assert!(error.to_string().contains("private-address"));
    }

    #[test]
    fn empty_private_address_disables_filtering() {
        let config = Config {
            server: super::ServerConfig {
                private_address: Vec::new(),
                ..super::ServerConfig::default()
            },
            ..Config::default()
        };
        config.validate().expect("an empty list is valid");
        assert!(config.server.private_networks().is_empty());
    }

    #[test]
    fn private_domain_rejects_duplicates() {
        let config = Config {
            server: super::ServerConfig {
                private_domain: vec!["home.example".to_owned(), "HOME.EXAMPLE.".to_owned()],
                ..super::ServerConfig::default()
            },
            ..Config::default()
        };
        let error = config.validate().expect_err("duplicate must fail");
        assert!(error.to_string().contains("duplicate private-domain"));
    }

    fn assert_validation_error(mutate: impl FnOnce(&mut Config), fragment: &str) {
        let mut config = Config::default();
        mutate(&mut config);
        let error = config
            .validate()
            .expect_err("configuration must be invalid");
        assert!(
            error.to_string().contains(fragment),
            "expected error containing {fragment:?}, got {error}"
        );
    }

    #[test]
    fn default_config_is_valid() {
        Config::default()
            .validate()
            .expect("default config is valid");
    }

    #[test]
    fn server_validation_rejects_missing_interfaces() {
        assert_validation_error(
            |config| config.server.interfaces.clear(),
            "at least one interface must be configured",
        );
    }

    #[test]
    fn server_validation_rejects_zero_port() {
        assert_validation_error(
            |config| config.server.port = 0,
            "server port must be between 1 and 65535",
        );
    }

    #[test]
    fn server_validation_rejects_zero_thread_count() {
        assert_validation_error(
            |config| config.server.num_threads = ThreadCount::Fixed(0),
            "num-threads must be between",
        );
    }

    #[test]
    fn server_validation_rejects_disabled_ip_families() {
        assert_validation_error(
            |config| {
                config.server.do_ip4 = false;
                config.server.do_ip6 = false;
            },
            "at least one of do-ip4 or do-ip6 must be enabled",
        );
    }

    #[test]
    fn server_validation_rejects_disabled_transports() {
        assert_validation_error(
            |config| {
                config.server.do_udp = false;
                config.server.do_tcp = false;
            },
            "at least one of do-udp or do-tcp must be enabled",
        );
    }

    #[test]
    fn server_validation_rejects_empty_username() {
        assert_validation_error(
            |config| config.server.username = Some(String::new()),
            "username must not be empty",
        );
    }

    #[test]
    fn server_validation_rejects_small_edns_buffer() {
        assert_validation_error(
            |config| config.server.edns_buffer_size = 511,
            "edns-buffer-size and max-udp-size must be at least 512",
        );
    }

    #[test]
    fn server_validation_rejects_small_max_udp_size() {
        assert_validation_error(
            |config| config.server.max_udp_size = 511,
            "edns-buffer-size and max-udp-size must be at least 512",
        );
    }

    #[test]
    fn server_validation_rejects_inverted_cache_ttl_bounds() {
        assert_validation_error(
            |config| {
                config.server.cache_min_ttl = 100;
                config.server.cache_max_ttl = 99;
            },
            "cache-min-ttl must not exceed cache-max-ttl",
        );
    }

    #[test]
    fn server_validation_rejects_zero_rrset_cache_budget() {
        assert_validation_error(
            |config| config.server.rrset_cache_max_bytes = 0,
            "cache byte budgets must be greater than zero",
        );
    }

    #[test]
    fn server_validation_rejects_inverted_ttl_bounds() {
        assert_validation_error(
            |config| {
                config.server.min_ttl = 2;
                config.server.max_ttl = 1;
            },
            "min-ttl must not exceed max-ttl",
        );
    }

    #[test]
    fn server_validation_rejects_zero_concurrency_limit() {
        assert_validation_error(
            |config| config.server.max_concurrent_queries_per_client = 0,
            "max-concurrent-queries-per-client must be at least 1",
        );
    }

    #[test]
    fn server_validation_rejects_zero_infra_cache_size() {
        assert_validation_error(
            |config| config.server.infra_cache_numhosts = 0,
            "infra-cache-numhosts must be at least 1",
        );
    }

    #[test]
    fn server_validation_rejects_empty_private_address() {
        assert_validation_error(
            |config| config.server.private_address = vec![String::new()],
            "private-address must not be empty",
        );
    }

    #[test]
    fn server_validation_rejects_empty_do_not_query_address() {
        assert_validation_error(
            |config| config.server.do_not_query_address = vec![String::new()],
            "do-not-query-address must not be empty",
        );
    }

    #[test]
    fn server_validation_rejects_invalid_do_not_query_address() {
        assert_validation_error(
            |config| config.server.do_not_query_address = vec!["nope".to_owned()],
            "invalid do-not-query-address",
        );
    }

    #[test]
    fn server_validation_rejects_invalid_domain_insecure() {
        assert_validation_error(
            |config| config.server.domain_insecure = vec![format!("{}.", "a".repeat(64))],
            "invalid domain name",
        );
    }

    #[test]
    fn server_validation_rejects_tls_key_without_certificate() {
        assert_validation_error(
            |config| config.server.tls_service_key = Some(PathBuf::from("/tmp/key.pem")),
            "tls-service-key and tls-service-pem must be set together",
        );
    }

    #[test]
    fn server_validation_rejects_zero_tls_port() {
        assert_validation_error(
            |config| config.server.tls_port = 0,
            "tls-port and https-port must be between 1 and 65535",
        );
    }

    #[test]
    fn server_validation_rejects_zero_https_port() {
        assert_validation_error(
            |config| config.server.https_port = 0,
            "tls-port and https-port must be between 1 and 65535",
        );
    }

    #[test]
    fn server_validation_rejects_equal_tls_ports() {
        assert_validation_error(
            |config| config.server.https_port = config.server.tls_port,
            "tls-port and https-port must differ",
        );
    }

    #[test]
    fn server_validation_rejects_relative_http_endpoint() {
        assert_validation_error(
            |config| config.server.http_endpoint = "dns-query".to_owned(),
            "http-endpoint must start with '/'",
        );
    }

    #[test]
    fn server_validation_accepts_one_ip_family_and_one_transport() {
        for (do_ip4, do_ip6) in [(true, false), (false, true)] {
            let mut config = Config::default();
            config.server.do_ip4 = do_ip4;
            config.server.do_ip6 = do_ip6;
            config.validate().expect("one IP family is enough");
        }
        for (do_udp, do_tcp) in [(true, false), (false, true)] {
            let mut config = Config::default();
            config.server.do_udp = do_udp;
            config.server.do_tcp = do_tcp;
            config.validate().expect("one transport is enough");
        }
    }

    #[test]
    fn zone_validation_accepts_host_and_url_only_zones() {
        let mut config = Config {
            forward_zones: vec![super::ForwardZoneConfig {
                name: ".".to_owned(),
                forward_hosts: vec!["resolver.example".to_owned()],
                ..super::ForwardZoneConfig::default()
            }],
            stub_zones: vec![super::StubZoneConfig {
                name: "stub.example.".to_owned(),
                stub_hosts: vec!["ns.example".to_owned()],
                ..super::StubZoneConfig::default()
            }],
            auth_zones: vec![super::AuthZoneConfig {
                name: "auth.example.".to_owned(),
                urls: vec!["https://example.invalid/zone".to_owned()],
                ..super::AuthZoneConfig::default()
            }],
            ..Config::default()
        };
        config
            .validate()
            .expect("host and URL lists satisfy the zones");

        config.auth_zones = vec![super::AuthZoneConfig {
            name: "auth.example.".to_owned(),
            primaries: vec!["192.0.2.1".to_owned()],
            ..super::AuthZoneConfig::default()
        }];
        config
            .validate()
            .expect("a primary satisfies the auth zone");

        config.auth_zones = vec![super::AuthZoneConfig {
            name: "auth.example.".to_owned(),
            fallback_enabled: true,
            ..super::AuthZoneConfig::default()
        }];
        let error = config
            .validate()
            .expect_err("fallback alone is not a source");
        assert!(error.to_string().contains("no zonefile, primary, or url"));
    }

    #[test]
    fn zone_validation_rejects_incomplete_hand_built_targets() {
        let mut config = Config {
            forward_zones: vec![super::ForwardZoneConfig {
                name: ".".to_owned(),
                forward_addrs: vec![super::ForwardTarget {
                    addr: None,
                    host: Some("resolver.example".to_owned()),
                    tls_name: None,
                    https_path: None,
                    port: 53,
                }],
                ..super::ForwardZoneConfig::default()
            }],
            ..Config::default()
        };
        let error = config
            .validate()
            .expect_err("plain target needs an address");
        assert!(error.to_string().contains("target without an address"));

        config.forward_zones[0].forward_addrs = vec![super::ForwardTarget {
            addr: None,
            host: None,
            tls_name: None,
            https_path: Some("/dns-query".to_owned()),
            port: 443,
        }];
        let error = config
            .validate()
            .expect_err("HTTPS target needs a hostname");
        assert!(
            error
                .to_string()
                .contains("HTTPS target without a hostname")
        );

        let target = super::ForwardTarget {
            addr: None,
            host: None,
            tls_name: None,
            https_path: None,
            port: 53,
        };
        assert_eq!(target.to_string(), "");
    }

    #[test]
    fn validate_target_checks_https_hosts_and_plain_addresses() {
        let plain = ForwardTarget::new("192.0.2.1:53".parse().expect("socket address"), None);
        let https =
            ForwardTarget::https("resolver.example".to_owned(), 443, "/dns-query".to_owned());
        validate_target("stub-zone", "stub.example.", &plain).expect("plain target");
        validate_target("stub-zone", "stub.example.", &https).expect("HTTPS target");

        let https_without_host = ForwardTarget {
            addr: None,
            host: None,
            tls_name: None,
            https_path: Some("/dns-query".to_owned()),
            port: 443,
        };
        let error = validate_target("stub-zone", "stub.example.", &https_without_host)
            .expect_err("HTTPS target needs a hostname");
        assert!(
            error
                .to_string()
                .contains("HTTPS target without a hostname")
        );

        let plain_without_address = ForwardTarget {
            addr: None,
            host: Some("resolver.example".to_owned()),
            tls_name: None,
            https_path: None,
            port: 53,
        };
        let error = validate_target("stub-zone", "stub.example.", &plain_without_address)
            .expect_err("plain target needs an address");
        assert!(error.to_string().contains("target without an address"));
    }

    #[test]
    fn remote_control_validation_rejects_enabled_without_interfaces() {
        assert_validation_error(
            |config| {
                config.remote_control.enabled = true;
                config.remote_control.interfaces.clear();
            },
            "control-interface must be set when control-enable is enabled",
        );
    }

    fn forward_zone(name: &str) -> super::ForwardZoneConfig {
        super::ForwardZoneConfig {
            name: name.to_owned(),
            forward_addrs: vec!["192.0.2.1".parse().expect("valid forward target")],
            ..super::ForwardZoneConfig::default()
        }
    }

    fn stub_zone(name: &str) -> super::StubZoneConfig {
        super::StubZoneConfig {
            name: name.to_owned(),
            stub_addrs: vec!["192.0.2.53".parse().expect("valid stub target")],
            ..super::StubZoneConfig::default()
        }
    }

    fn auth_zone(name: &str) -> super::AuthZoneConfig {
        super::AuthZoneConfig {
            name: name.to_owned(),
            zonefile: Some(PathBuf::from("/tmp/auth.zone")),
            ..super::AuthZoneConfig::default()
        }
    }

    fn local_zone(name: &str) -> super::LocalZoneConfig {
        super::LocalZoneConfig {
            name: name.to_owned(),
            ..super::LocalZoneConfig::default()
        }
    }

    #[test]
    fn thread_count_display_and_serde_round_trip() {
        assert_eq!(ThreadCount::Fixed(4).to_string(), "4");
        assert!(ThreadCount::Auto.to_string().starts_with("auto ("));

        let auto: Config = toml::from_str("[server]\nnum_threads = \"auto\"\n")
            .expect("deserialize automatic thread count");
        assert_eq!(auto.server.num_threads, ThreadCount::Auto);
        assert!(
            toml::to_string(&auto)
                .expect("serialize automatic thread count")
                .contains("num_threads = \"auto\"")
        );

        let fixed = Config {
            server: super::ServerConfig {
                num_threads: ThreadCount::Fixed(4),
                ..super::ServerConfig::default()
            },
            ..Config::default()
        };
        assert!(
            toml::to_string(&fixed)
                .expect("serialize fixed thread count")
                .contains("num_threads = 4")
        );
    }

    #[test]
    fn thread_count_deserialization_rejects_invalid_values() {
        let negative = toml::from_str::<Config>("[server]\nnum_threads = -1\n")
            .expect_err("negative thread count must fail")
            .to_string();
        assert!(negative.contains("thread count must not be negative"));

        let invalid = toml::from_str::<Config>("[server]\nnum_threads = \"sometimes\"\n")
            .expect_err("non-numeric thread count must fail")
            .to_string();
        assert!(invalid.contains("expected a thread count or \"auto\""));
    }

    #[test]
    fn listen_address_display_parse_errors_and_serde() {
        let ipv6 = "::1"
            .parse::<ListenAddress>()
            .expect("valid IPv6 listen address");
        assert_eq!(ipv6.port, None);
        assert_eq!(ipv6.to_string(), "::1");

        assert_eq!(
            "".parse::<ListenAddress>()
                .expect_err("empty address must fail"),
            "empty interface address"
        );
        assert!(
            "eth0"
                .parse::<ListenAddress>()
                .expect_err("interface names are unsupported")
                .contains("interface names are not supported yet")
        );
        assert!(
            "127.0.0.1@abc"
                .parse::<ListenAddress>()
                .expect_err("non-numeric port must fail")
                .contains("invalid port")
        );
        assert!(
            "127.0.0.1@0"
                .parse::<ListenAddress>()
                .expect_err("zero port must fail")
                .contains("port must be between 1 and 65535")
        );

        let config: Config = toml::from_str("[server]\ninterfaces = [\"127.0.0.1@5353\"]\n")
            .expect("deserialize listen address");
        assert_eq!(config.server.interfaces[0].to_string(), "127.0.0.1@5353");
        assert!(
            toml::to_string(&config)
                .expect("serialize listen address")
                .contains("interfaces = [\"127.0.0.1@5353\"]")
        );
    }

    #[test]
    fn access_action_display_parse_and_aliases() {
        for action in [
            AccessAction::Allow,
            AccessAction::Deny,
            AccessAction::Refuse,
            AccessAction::AllowSnoop,
            AccessAction::AllowSetrd,
            AccessAction::AllowCookie,
            AccessAction::DenyNonLocal,
            AccessAction::RefuseNonLocal,
        ] {
            assert_eq!(
                action
                    .to_string()
                    .parse::<AccessAction>()
                    .expect("action round-trip"),
                action
            );
        }
        assert_eq!(AccessAction::AllowSnoop.to_string(), "allow_snoop");
        assert_eq!(AccessAction::AllowCookie.to_string(), "allow_cookie");
        assert_eq!(
            "deny-non-local"
                .parse::<AccessAction>()
                .expect("hyphenated alias"),
            AccessAction::DenyNonLocal
        );
        assert!(
            "bogus"
                .parse::<AccessAction>()
                .expect_err("unknown action must fail")
                .to_string()
                .contains("unknown access-control action")
        );
    }

    #[test]
    fn access_control_parse_errors_and_serde() {
        assert_eq!(
            "".parse::<AccessControl>()
                .expect_err("missing network must fail"),
            "missing network in access-control entry"
        );
        assert_eq!(
            "192.0.2.0/24"
                .parse::<AccessControl>()
                .expect_err("missing action must fail"),
            "missing action in access-control entry"
        );
        assert!(
            "192.0.2.0/24 allow extra"
                .parse::<AccessControl>()
                .expect_err("trailing data must fail")
                .to_string()
                .contains("unexpected trailing data")
        );
        assert!(
            "bad allow"
                .parse::<AccessControl>()
                .expect_err("invalid network must fail")
                .to_string()
                .contains("invalid access-control network")
        );

        let control = "192.0.2.0/24 allow_snoop"
            .parse::<AccessControl>()
            .expect("valid access control");
        assert_eq!(control.to_string(), "192.0.2.0/24 allow_snoop");

        let config: Config =
            toml::from_str("[server]\naccess_control = [\"192.0.2.0/24 allow_snoop\"]\n")
                .expect("deserialize access control");
        assert_eq!(config.server.access_control, vec![control]);
        assert!(
            toml::to_string(&config)
                .expect("serialize access control")
                .contains("access_control = [\"192.0.2.0/24 allow_snoop\"]")
        );
    }

    #[test]
    fn access_control_view_parse_errors_and_serde() {
        let mapping = "10.0.0.0/8 trusted"
            .parse::<AccessControlView>()
            .expect("valid access-control-view");
        assert_eq!(mapping.to_string(), "10.0.0.0/8 trusted");

        assert_eq!(
            "".parse::<AccessControlView>()
                .expect_err("missing network must fail"),
            "missing network in access-control-view entry"
        );
        assert_eq!(
            "10.0.0.0/8"
                .parse::<AccessControlView>()
                .expect_err("missing view must fail"),
            "missing view name in access-control-view entry"
        );
        assert!(
            "10.0.0.0/8 trusted extra"
                .parse::<AccessControlView>()
                .expect_err("trailing data must fail")
                .to_string()
                .contains("unexpected trailing data")
        );
        assert!(
            "bad trusted"
                .parse::<AccessControlView>()
                .expect_err("invalid network must fail")
                .to_string()
                .contains("invalid network")
        );

        let config: Config =
            toml::from_str("[server]\naccess_control_view = [\"10.0.0.0/8 trusted\"]\n")
                .expect("deserialize access-control-view");
        assert_eq!(config.server.access_control_view, vec![mapping]);
        assert!(
            toml::to_string(&config)
                .expect("serialize access-control-view")
                .contains("access_control_view = [\"10.0.0.0/8 trusted\"]")
        );
    }

    #[test]
    fn local_zone_type_round_trip_and_defaults() {
        for zone_type in [
            LocalZoneType::Deny,
            LocalZoneType::Refuse,
            LocalZoneType::Static,
            LocalZoneType::Transparent,
            LocalZoneType::Redirect,
            LocalZoneType::Typetransparent,
            LocalZoneType::Inform,
            LocalZoneType::InformDeny,
            LocalZoneType::InformRedirect,
            LocalZoneType::AlwaysTransparent,
            LocalZoneType::AlwaysRefuse,
            LocalZoneType::AlwaysNxdomain,
            LocalZoneType::AlwaysNodata,
            LocalZoneType::AlwaysDeny,
            LocalZoneType::AlwaysNull,
            LocalZoneType::BlockA,
            LocalZoneType::BlockAaaa,
            LocalZoneType::BlockAWdata,
            LocalZoneType::BlockAaaaWdata,
            LocalZoneType::Nodefault,
        ] {
            assert_eq!(
                zone_type
                    .to_string()
                    .parse::<LocalZoneType>()
                    .expect("zone type round-trip"),
                zone_type
            );
        }

        assert_eq!(LocalZoneType::default(), LocalZoneType::Static);
        assert_eq!(
            LocalZoneType::Typetransparent.to_string(),
            "typetransparent"
        );
        assert_eq!(
            "type-transparent"
                .parse::<LocalZoneType>()
                .expect("hyphenated alias"),
            LocalZoneType::Typetransparent
        );
        assert_eq!(
            "block-a-wdata"
                .parse::<LocalZoneType>()
                .expect("hyphenated alias"),
            LocalZoneType::BlockAWdata
        );
        assert!(
            "bogus"
                .parse::<LocalZoneType>()
                .expect_err("unknown zone type must fail")
                .to_string()
                .contains("unknown local-zone type")
        );

        assert!(LocalZoneType::Static.uses_local_data());
        assert!(LocalZoneType::BlockAWdata.uses_local_data());
        assert!(!LocalZoneType::AlwaysNodata.uses_local_data());
        assert!(!LocalZoneType::BlockA.uses_local_data());

        let zone = super::LocalZoneConfig::default();
        assert!(zone.name.is_empty());
        assert_eq!(zone.zone_type, LocalZoneType::Static);
        assert!(zone.data.is_empty());
    }

    #[test]
    fn forward_target_parse_errors_and_serde() {
        assert_eq!(
            "".parse::<ForwardTarget>()
                .expect_err("empty target must fail"),
            "empty forwarder address"
        );
        assert!(
            "192.0.2.1#"
                .parse::<ForwardTarget>()
                .expect_err("empty TLS name must fail")
                .to_string()
                .contains("empty TLS name after '#'")
        );
        assert!(
            "192.0.2.1@abc"
                .parse::<ForwardTarget>()
                .expect_err("non-numeric port must fail")
                .to_string()
                .contains("invalid port")
        );
        assert!(
            "192.0.2.1@0"
                .parse::<ForwardTarget>()
                .expect_err("zero port must fail")
                .to_string()
                .contains("port must be between 1 and 65535")
        );
        assert!(
            "example.com"
                .parse::<ForwardTarget>()
                .expect_err("hostname must be rejected")
                .to_string()
                .contains("is not an IP address; use forward-host")
        );
        assert!(
            "https://"
                .parse::<ForwardTarget>()
                .expect_err("missing HTTPS host must fail")
                .to_string()
                .contains("HTTPS forwarder is missing a hostname")
        );
        assert!(
            "https://dns.example:"
                .parse::<ForwardTarget>()
                .expect_err("invalid HTTPS port must fail")
                .to_string()
                .contains("invalid port")
        );
        assert!(
            "https://[::1/dns-query"
                .parse::<ForwardTarget>()
                .expect_err("invalid IPv6 authority must fail")
                .to_string()
                .contains("invalid IPv6 HTTPS authority")
        );
        assert!(
            "https://[::1]x/dns-query"
                .parse::<ForwardTarget>()
                .expect_err("malformed IPv6 authority must fail")
                .to_string()
                .contains("invalid HTTPS authority")
        );
        assert!(
            "https://:443/x"
                .parse::<ForwardTarget>()
                .expect_err("empty HTTPS host must fail")
                .to_string()
                .contains("HTTPS forwarder is missing a hostname")
        );

        let plain = "192.0.2.1".parse::<ForwardTarget>().expect("plain target");
        assert_eq!(plain.to_string(), "192.0.2.1@53");
        let tls = "192.0.2.1@853#tls.example"
            .parse::<ForwardTarget>()
            .expect("TLS target");
        assert_eq!(tls.to_string(), "192.0.2.1@853#tls.example");
        let https = "https://dns.example"
            .parse::<ForwardTarget>()
            .expect("HTTPS target");
        assert_eq!(https.host.as_deref(), Some("dns.example"));
        assert_eq!(https.port(), 443);
        assert_eq!(https.https_path.as_deref(), Some("/dns-query"));
        assert_eq!(https.to_string(), "https://dns.example/dns-query");
        let ipv6 = "https://[::1]:8443/x"
            .parse::<ForwardTarget>()
            .expect("IPv6 HTTPS target");
        assert_eq!(ipv6.host.as_deref(), Some("::1"));
        assert_eq!(ipv6.port(), 8443);
        assert_eq!(ipv6.https_path.as_deref(), Some("/x"));

        let config: Config = toml::from_str(
            "[[forward_zones]]\nname = \".\"\nforward_addrs = [\n  \"192.0.2.1@853#tls.example\",\n  \"https://dns.example:8443/custom\",\n]\n",
        )
        .expect("deserialize forward targets");
        assert_eq!(config.forward_zones[0].forward_addrs.len(), 2);
        let serialized = toml::to_string(&config).expect("serialize forward targets");
        assert!(serialized.contains("192.0.2.1@853#tls.example"));
        assert!(serialized.contains("https://dns.example:8443/custom"));
    }

    #[test]
    fn parses_https_ipv6_authorities_without_explicit_port() {
        let bracketed = "https://[2001:db8::1]/dns-query"
            .parse::<ForwardTarget>()
            .expect("bracketed IPv6 HTTPS target");
        assert_eq!(bracketed.host.as_deref(), Some("2001:db8::1"));
        assert_eq!(bracketed.port(), 443);

        let unbracketed = "https://2001:db8::1/dns-query"
            .parse::<ForwardTarget>()
            .expect("unbracketed IPv6 HTTPS target");
        assert_eq!(unbracketed.host.as_deref(), Some("2001:db8::1"));
        assert_eq!(unbracketed.port(), 443);
    }

    #[test]
    fn server_accessors_skip_invalid_entries_and_apply_defaults() {
        let server = super::ServerConfig {
            do_not_query_localhost: false,
            do_not_query_address: vec!["203.0.113.7".to_owned()],
            ..super::ServerConfig::default()
        };
        let networks = server.do_not_query_networks();
        assert_eq!(networks.len(), 1);
        assert_eq!(networks[0].to_string(), "203.0.113.7/32");
        let loopback = "127.0.0.1".parse::<IpAddr>().expect("IPv4 address");
        assert!(!networks.iter().any(|network| network.contains(&loopback)));

        let server = super::ServerConfig {
            insecure_lan_zones: false,
            domain_insecure: vec!["bad..name".to_owned()],
            ..super::ServerConfig::default()
        };
        assert!(server.insecure_domains().is_empty());

        let server = super::ServerConfig {
            insecure_lan_zones: true,
            ..super::ServerConfig::default()
        };
        assert!(
            server
                .insecure_domains()
                .iter()
                .any(|name| name.to_ascii() == "10.in-addr.arpa.")
        );

        let server = super::ServerConfig {
            private_address: vec!["bad".to_owned(), "192.168.1.1".to_owned()],
            private_domain: vec![
                "home.example".to_owned(),
                "HOME.EXAMPLE.".to_owned(),
                "bad..name".to_owned(),
            ],
            ..super::ServerConfig::default()
        };
        let networks = server.private_networks();
        assert_eq!(networks.len(), 1);
        assert_eq!(networks[0].to_string(), "192.168.1.1/32");
        assert_eq!(
            server.private_domains(),
            vec![super::Name::from_ascii("home.example.").expect("name")]
        );

        let domains = super::local_domains();
        assert!(domains.iter().any(|name| name.to_ascii() == "local."));
        assert!(
            domains
                .iter()
                .any(|name| name.to_ascii() == "10.in-addr.arpa.")
        );
        assert!(!domains.iter().any(|name| name.to_ascii() == "test."));
    }

    #[test]
    fn do_not_query_networks_includes_localhost_by_default() {
        let networks = Config::default().server.do_not_query_networks();
        assert!(
            networks
                .iter()
                .any(|network| network.to_string() == "127.0.0.0/8")
        );
        assert!(
            networks
                .iter()
                .any(|network| network.to_string() == "::1/128")
        );
    }

    #[test]
    fn config_validation_rejects_duplicate_and_malformed_forward_zones() {
        assert_validation_error(
            |config| {
                config.forward_zones = vec![forward_zone("."), forward_zone(".")];
            },
            "duplicate forward-zone",
        );
        assert_validation_error(
            |config| {
                config.forward_zones = vec![forward_zone("")];
            },
            "forward-zone is missing a name",
        );
        assert_validation_error(
            |config| {
                config.forward_zones = vec![forward_zone(&format!("{}.", "a".repeat(64)))];
            },
            "invalid forward-zone name",
        );
        assert_validation_error(
            |config| {
                config.forward_zones = vec![super::ForwardZoneConfig {
                    name: ".".to_owned(),
                    ..super::ForwardZoneConfig::default()
                }];
            },
            "has no forward-addr or forward-host",
        );
        assert_validation_error(
            |config| {
                let mut target = "192.0.2.1".parse::<ForwardTarget>().expect("target");
                target.port = 0;
                config.forward_zones = vec![super::ForwardZoneConfig {
                    name: ".".to_owned(),
                    forward_addrs: vec![target],
                    ..super::ForwardZoneConfig::default()
                }];
            },
            "target with port 0",
        );
        assert_validation_error(
            |config| {
                config.forward_zones = vec![super::ForwardZoneConfig {
                    name: ".".to_owned(),
                    forward_addrs: vec![super::ForwardTarget {
                        addr: None,
                        host: None,
                        tls_name: None,
                        https_path: Some("/dns-query".to_owned()),
                        port: 443,
                    }],
                    ..super::ForwardZoneConfig::default()
                }];
            },
            "HTTPS target without a hostname",
        );
        assert_validation_error(
            |config| {
                config.forward_zones = vec![super::ForwardZoneConfig {
                    name: ".".to_owned(),
                    forward_addrs: vec![super::ForwardTarget {
                        port: 53,
                        ..super::ForwardTarget {
                            addr: None,
                            host: None,
                            tls_name: None,
                            https_path: None,
                            port: 53,
                        }
                    }],
                    ..super::ForwardZoneConfig::default()
                }];
            },
            "target without an address",
        );
    }

    #[test]
    fn config_validation_rejects_duplicate_and_malformed_stub_zones() {
        assert_validation_error(
            |config| {
                config.stub_zones = vec![stub_zone("corp.test."), stub_zone("CORP.TEST.")];
            },
            "duplicate stub-zone",
        );
        assert_validation_error(
            |config| {
                config.stub_zones = vec![stub_zone("")];
            },
            "stub-zone is missing a name",
        );
        assert_validation_error(
            |config| {
                config.stub_zones = vec![stub_zone("corp.test")];
            },
            "must be fully qualified",
        );
        assert_validation_error(
            |config| {
                config.stub_zones = vec![super::StubZoneConfig {
                    name: "corp.test.".to_owned(),
                    ..super::StubZoneConfig::default()
                }];
            },
            "has no stub-addr or stub-host",
        );
        assert_validation_error(
            |config| {
                let mut target = "192.0.2.53".parse::<ForwardTarget>().expect("target");
                target.port = 0;
                config.stub_zones = vec![super::StubZoneConfig {
                    name: "corp.test.".to_owned(),
                    stub_addrs: vec![target],
                    ..super::StubZoneConfig::default()
                }];
            },
            "target with port 0",
        );
    }

    #[test]
    fn config_validation_rejects_duplicate_and_malformed_auth_zones() {
        assert_validation_error(
            |config| {
                config.auth_zones = vec![auth_zone("auth.test."), auth_zone("AUTH.TEST.")];
            },
            "duplicate auth-zone",
        );
        assert_validation_error(
            |config| {
                config.auth_zones = vec![auth_zone("")];
            },
            "auth-zone is missing a name",
        );
        assert_validation_error(
            |config| {
                config.auth_zones = vec![auth_zone("auth.test")];
            },
            "must be fully qualified",
        );
        assert_validation_error(
            |config| {
                config.auth_zones = vec![super::AuthZoneConfig {
                    name: "auth.test.".to_owned(),
                    ..super::AuthZoneConfig::default()
                }];
            },
            "has no zonefile, primary, or url",
        );
    }

    #[test]
    fn config_validation_rejects_duplicate_and_malformed_local_zones() {
        assert_validation_error(
            |config| {
                config.local_zones = vec![local_zone("local.test."), local_zone("LOCAL.TEST.")];
            },
            "duplicate local-zone",
        );
        assert_validation_error(
            |config| {
                config.local_zones = vec![local_zone("")];
            },
            "local-zone is missing a name",
        );
        assert_validation_error(
            |config| {
                config.local_zones = vec![local_zone("local.test")];
            },
            "must be fully qualified",
        );
        assert_validation_error(
            |config| {
                config.local_zones = vec![super::LocalZoneConfig {
                    name: "local.test.".to_owned(),
                    data: vec!["not valid record".to_owned()],
                    ..super::LocalZoneConfig::default()
                }];
            },
            "invalid local-data",
        );
        assert_validation_error(
            |config| {
                config.local_data = vec!["router.lan.".to_owned()];
            },
            "contains no records",
        );
    }

    #[test]
    fn config_validation_rejects_duplicate_and_unknown_views() {
        assert_validation_error(
            |config| {
                config.views = vec![
                    super::ViewConfig {
                        name: "trusted".to_owned(),
                        ..super::ViewConfig::default()
                    },
                    super::ViewConfig {
                        name: "TRUSTED".to_owned(),
                        ..super::ViewConfig::default()
                    },
                ];
            },
            "duplicate view",
        );
        assert_validation_error(
            |config| {
                config.views = vec![super::ViewConfig::default()];
            },
            "view is missing a name",
        );
        assert_validation_error(
            |config| {
                config.views = vec![super::ViewConfig {
                    name: "trusted".to_owned(),
                    local_data: vec!["router.lan.".to_owned()],
                    ..super::ViewConfig::default()
                }];
            },
            "contains no records",
        );
        assert_validation_error(
            |config| {
                config.server.access_control_view = vec![
                    "10.0.0.0/8 missing"
                        .parse::<AccessControlView>()
                        .expect("access-control-view"),
                ];
            },
            "refers to unknown view",
        );
    }

    #[test]
    fn remote_control_validation_rejects_unsupported_settings() {
        assert_validation_error(
            |config| config.remote_control.port = 8952,
            "control-port is not supported",
        );
        assert_validation_error(
            |config| {
                config.remote_control.enabled = true;
                config.remote_control.interfaces = vec![PathBuf::from("dns-rs.sock")];
            },
            "must be an absolute Unix socket path",
        );
        assert_validation_error(
            |config| {
                config.remote_control.enabled = true;
                config.remote_control.interfaces = vec![
                    PathBuf::from("/tmp/dns-rs.sock"),
                    PathBuf::from("/tmp/dns-rs.sock"),
                ];
            },
            "duplicate control-interface",
        );
    }
}
