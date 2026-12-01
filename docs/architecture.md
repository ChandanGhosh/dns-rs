# Architecture

Audience: contributors and reviewers who need to find the right crate for a
change. The workspace default member is `dns-daemon`, so plain `cargo build`
builds the resolver binary.

## Crates

| Crate | Responsibility |
|---|---|
| `dns-proto` | DNS wire types and codecs, isolated behind one dependency facade (`hickory-proto` today) |
| `dns-config` | Typed configuration model, TOML front-end, Unbound-subset parser, includes, warnings, and built-in hints |
| `dns-cache` | TTL-aware cache primitives, message/RRset/infra caches, and the in-flight query registry |
| `dns-client` | Upstream UDP/TCP/DoT/DoH transports with connection and socket pooling; DoQ is not implemented |
| `dns-iter` | Iterative resolution: 0x20, QNAME minimisation, scrubbing, cookies, forward and stub zones |
| `dns-dnssec` | RRSIG/DNSKEY/DS validation, NSEC/NSEC3 proofs, trust anchors, and RFC 5011 autotrust |
| `dns-filter` | Placeholder for RPZ, DNS64, and response-IP filtering |
| `dns-server` | UDP/TCP/DoT/DoH listeners, ACLs, views, EDNS, rate limiting, local/auth zones, query pipeline, and statistics |
| `dns-control` | Unix-socket control channel and JSON protocol for status, statistics, Prometheus text, reload, and shutdown |
| `dns-daemon` | The `dns-rs` binary: `checkconf`, `run`, `control`, `healthcheck`, logging, and signal handling |
| `dns-testutil` | DNS message builders for tests plus the signed authoritative mock used by the DNSSEC benchmark |

## Component view

The diagram below expands each major component with its internal flow. The
arrows show the request path and the operational reload path. `dns-filter` is
marked as a placeholder because it is not active in the current pipeline; see
[Query path](#query-path) for the step-by-step lookup sequence.

![dns-rs components](diagrams/components.png)

The editable source is [components.excalidraw](diagrams/components.excalidraw). For the
crate-to-responsibility map, see [Crates](#crates) above.

## Query path

1. A listener in `dns-server` decodes a query and applies ACL, rate-limit, and
   concurrency checks.
2. The query pipeline probes the message cache. A hit is encoded and returned;
   a near-expiry hit may start a background prefetch.
3. Identical in-flight questions coalesce through the registry in `dns-cache`:
   one leader resolves, followers wait for the result.
4. `dns-iter` performs iterative resolution or applies forward/stub zones, using
   `dns-client` for upstream transport.
5. `dns-dnssec` validates chains and denial proofs. Validated status and keys
   are cached.
6. Rebinding policy and local/auth zone data are applied, the response is
   encoded, and the listener writes it back.

Reload builds a fresh pipeline with empty caches and swaps it atomically.
In-flight queries finish on the old pipeline. Listeners, TLS acceptors, thread
pools, control sockets, and log filters are created at startup and cannot change
through a reload.

## Control and configuration

`dns-config` loads one file; the extension selects TOML or the Unbound subset.
Includes are expanded at load time as Unbound syntax only. Warnings are
collected and returned with the config so `checkconf` and startup can report
them without failing on compatibility options.

`dns-control` owns the Unix socket, peer-credential check, JSON framing, and
closed command set. `dns-daemon` assembles the configuration, logging, runtime,
and control server. The daemon never daemonizes; when started as root it can
drop to the configured `username` after binding its sockets. Otherwise the
supervisor owns process identity.

## Compared with Unbound

dns-rs follows Unbound's operational model but is not a drop-in replacement.
These differences are intentional and affect deployment choices.

- **Implementation and packaging.** dns-rs is a Rust workspace with a Tokio
  runtime and a small multi-arch `scratch`-based image. Unbound is a mature C
  daemon. The advantage is a compact, memory-safe implementation with no native
  runtime dependencies; the trade-off is a smaller feature set.
- **Configuration.** New deployments can use typed TOML; existing `.conf` files
  can reuse a practical Unbound subset. Unbound uses one syntax. This gives a
  typed model without forcing a full migration on day one.
- **Security defaults.** Rebinding protection and `use-caps-for-id` are enabled
  by default; Unbound defaults differ. dns-rs also keeps common local namespaces
  on the LAN instead of sending them to public or encrypted upstreams. These
  defaults favor safer client-facing deployments and remain configurable.
- **Control surface.** `remote-control` opens a Unix socket with one JSON
  command per line and Prometheus text output. `unbound-control` clients do not
  work. The closed command set is simple to automate in containers, at the cost
  of protocol compatibility.
- **Process model.** dns-rs logs to stdout and leaves daemonization, `chroot`,
  PID files, and syslog to the supervisor. Unbound owns those concerns. This
  fits systemd, Docker, and Kubernetes, but you must configure the supervisor.

**When dns-rs is a better fit:** you want a compact Rust resolver, typed config
with an Unbound migration path, safer defaults for client-facing traffic, and a
small JSON control surface. Keep Unbound when RPZ, DNS64, response-IP filtering,
DoQ, auth-zone transfers, per-interface views, or `unbound-control`
compatibility are hard requirements.

See [Limitations](limitations.md) and
[Unbound compatibility](unbound-compatibility.md) for the authoritative matrix.

## Where to make a change

- New configuration field: `crates/dns-config/src/model.rs`, both parsers in
  `crates/dns-config/src/`, warnings if it is compatibility-only, then
  [`examples/full.toml`](../examples/full.toml),
  [`examples/full.conf`](../examples/full.conf), and
  [Configuration](configuration.md).
- Resolver behavior: `dns-iter` for resolution policy, `dns-dnssec` for
  validation, `dns-cache` for cache and coalescing.
- Downstream protocol or access policy: `dns-server`.
- New control command: `dns-control` for the protocol, `dns-daemon` for the CLI,
  and [Operations](operations.md) for the reference.
- Benchmark workload or switch: `scripts/bench-loopback.sh`,
  `scripts/bench-compare.sh`, and [Benchmarking](benchmarking.md).

The test suites live beside each crate plus `crates/dns-config/tests/unbound_compat.rs`
and `crates/dns-server/tests/`. `crates/dns-server/tests/delv_corpus.rs` needs
`delv` and is skipped when it is not installed. See
[CONTRIBUTING.md](../CONTRIBUTING.md) for the validation commands.
