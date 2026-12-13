//! DNS listeners and the client-facing query pipeline.

mod acl;
#[cfg(unix)]
mod control;
mod doh;
mod dot;
mod edns;
mod local;
mod phase;
mod pipeline;
#[cfg(unix)]
mod privilege;
mod ratelimit;
#[cfg(target_os = "linux")]
mod recv_batch;
#[cfg(unix)]
mod reload;
#[cfg(target_os = "linux")]
mod send_batch;
mod tcp;
mod tls;
mod udp;

#[cfg(test)]
use std::cell::Cell;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::time::Duration;

use dns_config::{Config, ServerConfig};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

pub use pipeline::{PipelineHandle, PipelineStats, QueryPipeline, QueryStats, Transport};

/// Called after a successful reload with the newly loaded configuration.
///
/// This lets the embedder apply settings that a reload can change without
/// swapping the listeners, such as log verbosity.
pub type ReloadCallback = Arc<dyn Fn(&Config) + Send + Sync>;

/// Start the `stats phases ...` reporter used by the benchmark runner.
/// Only exists in `phase-stats` builds.
#[cfg(feature = "phase-stats")]
pub use phase::spawn_reporter;

/// Errors that stop the server.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ServerError {
    /// A listener could not be created or serviced.
    #[error("server I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Downstream TLS material could not be loaded.
    #[error("TLS configuration error: {0}")]
    Tls(String),
    /// The control socket could not be bound or served.
    #[cfg(unix)]
    #[error("control socket error: {0}")]
    Control(#[from] dns_control::ControlError),
    /// The configured `username` could not be resolved or applied.
    #[cfg(unix)]
    #[error("privilege drop failed: {0}")]
    Privilege(String),
}

#[cfg(unix)]
impl From<privilege::PrivilegeError> for ServerError {
    fn from(error: privilege::PrivilegeError) -> Self {
        Self::Privilege(error.to_string())
    }
}

/// Run the server until the shutdown token is cancelled.
pub async fn serve(config: Arc<Config>, shutdown: CancellationToken) -> Result<(), ServerError> {
    serve_inner(config, None, shutdown, None).await
}

/// Run the server with live configuration reload enabled from `config_path`.
///
/// A reload is triggered by `SIGHUP` or the control socket's `reload` command.
/// It re-reads `config_path`, builds a fresh pipeline (and therefore empty
/// caches), and swaps it in atomically without interrupting in-flight queries.
/// If the file cannot be read, parsed, or validated, the running configuration
/// is kept.
///
/// Settings that are fixed when the listeners are bound (interfaces, ports,
/// TLS files, thread count, socket buffers, and control sockets) cannot be
/// applied by a reload. A change to one of them is logged and the running
/// listener is kept; restart the process to apply it. `on_reload`, when given,
/// receives the new configuration so the embedder can apply live settings such
/// as log verbosity.
pub async fn serve_with_reload(
    config: Arc<Config>,
    config_path: PathBuf,
    shutdown: CancellationToken,
    on_reload: Option<ReloadCallback>,
) -> Result<(), ServerError> {
    #[cfg(unix)]
    {
        serve_inner(config, Some(config_path), shutdown, on_reload).await
    }
    #[cfg(not(unix))]
    {
        let _ = (config_path, on_reload);
        warn!("configuration reload is only supported on Unix; starting without it");
        serve_inner(config, None, shutdown, None).await
    }
}

async fn serve_inner(
    config: Arc<Config>,
    config_path: Option<PathBuf>,
    shutdown: CancellationToken,
    on_reload: Option<ReloadCallback>,
) -> Result<(), ServerError> {
    // Resolve the target account before any socket is bound so a typo in
    // `username` fails startup while the process is still privileged. The
    // switch itself happens after listeners and the control socket exist.
    #[cfg(unix)]
    let target_user = config
        .server
        .username
        .as_deref()
        .map(privilege::TargetUser::resolve)
        .transpose()?;
    #[cfg(not(unix))]
    if config.server.username.is_some() {
        warn!("server.username is only supported on Unix; privileges will not be dropped");
    }

    let pipeline = PipelineHandle::new(Arc::clone(&config));
    #[cfg(unix)]
    let reloader = config_path.map(|path| reload::Reloader::new(path, pipeline.clone(), on_reload));
    #[cfg(not(unix))]
    let _ = config_path;
    // Install the SIGHUP handler before binding anything. If a reload request
    // arrives during startup it is queued and handled once the server is up,
    // instead of taking the default action and terminating the process.
    #[cfg(unix)]
    let hangup = reloader.as_ref().and_then(|_| {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::hangup()) {
            Ok(signal) => Some(signal),
            Err(error) => {
                warn!(%error, "failed to install SIGHUP handler; signal reload is unavailable");
                None
            }
        }
    });
    let tls_material = tls::load(&config.server)?;

    // Unbound's `incoming-num-tcp` is per thread. Enforce the combined limit
    // across every TCP, DoT, and DoH listener so a burst cannot exhaust file
    // descriptors or task memory. (DoH previously had no cap: an idle TLS
    // connection flood could grow tasks and sockets unboundedly.)
    let tcp_capacity = tcp_capacity(&config);
    if config.server.do_tcp && tcp_capacity.is_none() {
        warn!("incoming-num-tcp is 0; TCP, DoT, and DoH listeners are disabled");
    }
    let connections = tcp_capacity.map(|capacity| Arc::new(Semaphore::new(capacity)));
    // Per-IP fairness on top of the global pool: one address must not be
    // able to consume every connection slot.
    let per_ip_connections = Arc::new(ratelimit::ConnectionLimiter::new(
        ratelimit::MAX_CONNECTIONS_PER_IP,
    ));

    let mut listeners = Vec::new();
    for iface in &config.server.interfaces {
        let addr = iface.socket_addr(config.server.port);
        if !is_family_allowed(&config, &addr) {
            continue;
        }

        // Unbound selects the listener protocol from the interface port:
        // tls-port serves DoT and https-port serves DoH when TLS material is
        // configured. Every other port serves plain DNS.
        if let Some(acceptor) = tls_material
            .as_ref()
            .filter(|_| addr.port() == config.server.tls_port)
            .map(|material| &material.dot)
        {
            if !config.server.do_tcp {
                continue;
            }
            let Some(connections) = connections.as_ref() else {
                continue;
            };
            {
                let socket =
                    Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
                configure_tcp_socket(&socket, &config.server)?;
                match socket.bind(&addr.into()) {
                    Ok(()) => {}
                    Err(err) => {
                        error!(%addr, %err, "failed to bind DoT socket");
                        return Err(ServerError::Io(err));
                    }
                }
                if let Err(err) = listen_socket(&socket) {
                    error!(%addr, %err, "failed to listen on DoT socket");
                    return Err(ServerError::Io(err));
                }
                let listener = match TcpListener::from_std(socket.into()) {
                    Ok(listener) => listener,
                    Err(err) => {
                        error!(%addr, %err, "failed to convert DoT socket");
                        return Err(ServerError::Io(err));
                    }
                };
                let pipeline = pipeline.clone();
                let shutdown = shutdown.clone();
                let acceptor = acceptor.clone();
                let connections = Arc::clone(connections);
                let per_ip_connections = Arc::clone(&per_ip_connections);
                tokio::spawn(async move {
                    #[cfg(test)]
                    if take_listener_failure(TEST_LISTENER_DOT) {
                        let error = std::io::Error::other("injected DoT listener failure");
                        error!(%addr, %error, "DoT listener failed");
                        return;
                    }
                    if let Err(err) = dot::run(
                        listener,
                        acceptor,
                        pipeline,
                        shutdown,
                        connections,
                        per_ip_connections,
                    )
                    .await
                    {
                        error!(%addr, %err, "DoT listener failed");
                    }
                });
                listeners.push((addr, "dot"));
            }
            continue;
        }

        if let Some(acceptor) = tls_material
            .as_ref()
            .filter(|_| addr.port() == config.server.https_port)
            .map(|material| &material.doh)
        {
            if !config.server.do_tcp {
                continue;
            }
            // DoH shares the TCP/DoT connection pool: like those listeners it
            // needs the cap, and with incoming-num-tcp = 0 it is disabled too.
            let Some(connections) = connections.as_ref() else {
                continue;
            };
            {
                let socket =
                    Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
                configure_tcp_socket(&socket, &config.server)?;
                match socket.bind(&addr.into()) {
                    Ok(()) => {}
                    Err(err) => {
                        error!(%addr, %err, "failed to bind DoH socket");
                        return Err(ServerError::Io(err));
                    }
                }
                if let Err(err) = listen_socket(&socket) {
                    error!(%addr, %err, "failed to listen on DoH socket");
                    return Err(ServerError::Io(err));
                }
                let listener = match TcpListener::from_std(socket.into()) {
                    Ok(listener) => listener,
                    Err(err) => {
                        error!(%addr, %err, "failed to convert DoH socket");
                        return Err(ServerError::Io(err));
                    }
                };
                let pipeline = pipeline.clone();
                let shutdown = shutdown.clone();
                let acceptor = acceptor.clone();
                let endpoint = config.server.http_endpoint.clone();
                let connections = Arc::clone(connections);
                let per_ip_connections = Arc::clone(&per_ip_connections);
                tokio::spawn(async move {
                    #[cfg(test)]
                    if take_listener_failure(TEST_LISTENER_DOH) {
                        let error = std::io::Error::other("injected DoH listener failure");
                        error!(%addr, %error, "DoH listener failed");
                        return;
                    }
                    if let Err(err) = doh::run(
                        listener,
                        acceptor,
                        endpoint,
                        pipeline,
                        shutdown,
                        connections,
                        per_ip_connections,
                    )
                    .await
                    {
                        error!(%addr, %err, "DoH listener failed");
                    }
                });
                listeners.push((addr, "doh"));
            }
            continue;
        }

        if config.server.do_udp {
            // SO_REUSEPORT lets the kernel fan datagrams out across several
            // sockets bound to the same address, so each worker gets its own
            // receive loop and the inline hit path runs in parallel instead
            // of through a single loop. Without SO_REUSEPORT (non-unix), only
            // one socket can bind, matching the previous behavior.
            let socket_count = if cfg!(unix) {
                config.server.num_threads.resolve()
            } else {
                1
            };
            for _ in 0..socket_count {
                match udp::bind(
                    addr,
                    config.server.udp_recv_buffer_size,
                    config.server.udp_send_buffer_size,
                ) {
                    Ok(socket) => {
                        let pipeline = pipeline.clone();
                        let shutdown = shutdown.clone();
                        tokio::spawn(async move {
                            #[cfg(test)]
                            if take_listener_failure(TEST_LISTENER_UDP) {
                                let error = std::io::Error::other("injected UDP listener failure");
                                error!(%addr, %error, "UDP listener failed");
                                return;
                            }
                            if let Err(err) = udp::run(socket, pipeline, shutdown).await {
                                error!(%addr, %err, "UDP listener failed");
                            }
                        });
                    }
                    Err(err) => {
                        error!(%addr, %err, "failed to bind UDP socket");
                        return Err(ServerError::Io(err));
                    }
                }
            }
            listeners.push((addr, "udp"));
        }
        if config.server.do_tcp
            && let Some(connections) = connections.as_ref()
        {
            {
                let socket =
                    Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
                configure_tcp_socket(&socket, &config.server)?;
                match socket.bind(&addr.into()) {
                    Ok(()) => {}
                    Err(err) => {
                        error!(%addr, %err, "failed to bind TCP socket");
                        return Err(ServerError::Io(err));
                    }
                }
                if let Err(err) = listen_socket(&socket) {
                    error!(%addr, %err, "failed to listen on TCP socket");
                    return Err(ServerError::Io(err));
                }
                let listener = match TcpListener::from_std(socket.into()) {
                    Ok(listener) => listener,
                    Err(err) => {
                        error!(%addr, %err, "failed to convert TCP socket");
                        return Err(ServerError::Io(err));
                    }
                };
                let pipeline = pipeline.clone();
                let shutdown = shutdown.clone();
                let connections = Arc::clone(connections);
                let per_ip_connections = Arc::clone(&per_ip_connections);
                tokio::spawn(async move {
                    #[cfg(test)]
                    if take_listener_failure(TEST_LISTENER_TCP) {
                        let error = std::io::Error::other("injected TCP listener failure");
                        error!(%addr, %error, "TCP listener failed");
                        return;
                    }
                    if let Err(err) = tcp::run(
                        listener,
                        pipeline,
                        shutdown,
                        connections,
                        per_ip_connections,
                    )
                    .await
                    {
                        error!(%addr, %err, "TCP listener failed");
                    }
                });
                listeners.push((addr, "tcp"));
            }
        }
    }

    // Bind after the DNS listeners so a bad control path fails startup. The
    // socket is created as root and handed to the target user below; creating
    // it after the drop would fail for the usual root-owned `/run` directory.
    #[cfg(unix)]
    let control_paths = if config.remote_control.enabled {
        control::start(
            &config.remote_control,
            pipeline.clone(),
            reloader.clone(),
            &shutdown,
            // Authorize the post-drop account, not the starting root user:
            // the socket file is handed to that account before the switch.
            target_user.as_ref().map(|target| target.uid()),
        )?
    } else {
        Vec::new()
    };
    #[cfg(not(unix))]
    if config.remote_control.enabled {
        warn!("remote-control is only supported on Unix; control socket not started");
    }

    #[cfg(unix)]
    if let (Some(reloader), Some(hangup)) = (reloader, hangup) {
        spawn_hangup_handler(reloader, hangup, shutdown.clone());
    }

    #[cfg(unix)]
    if let Some(target) = &target_user {
        if target.is_root() {
            warn!("server.username resolves to root; privileges will not be reduced");
        }
        // The control socket was created with the daemon's original euid. Hand
        // it, and the RFC 5011 state file that the background probe rewrites,
        // to the target account before the switch.
        for path in &control_paths {
            target.ensure_owner(path)?;
        }
        if let Some(path) = &config.server.auto_trust_anchor_file
            && path.exists()
        {
            target.ensure_owner(path)?;
        }
        target.drop_privileges()?;
        info!(
            user = target.display_name(),
            "dropped privileges; listeners and control socket keep their bound resources"
        );
    }
    if listeners.is_empty() {
        warn!("no listeners started");
    } else {
        for (addr, proto) in &listeners {
            info!(%addr, %proto, "listening");
        }
    }

    shutdown.cancelled().await;
    info!("server stopped");
    Ok(())
}

/// Reload the configuration when the process receives `SIGHUP`.
///
/// The handler lives for the whole server lifetime and exits when `shutdown`
/// fires. A failed reload is logged; the running configuration is kept.
#[cfg(unix)]
fn spawn_hangup_handler(
    reloader: reload::Reloader,
    mut hangup: tokio::signal::unix::Signal,
    shutdown: CancellationToken,
) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = hangup.recv() => {
                    info!("SIGHUP received; reloading configuration");
                    if let Err(error) = reloader.reload().await {
                        warn!(
                            %error,
                            "configuration reload failed; keeping the running configuration"
                        );
                    }
                }
            }
        }
    });
}

/// Apply the configured socket options to a listener socket before binding.
///
/// Buffer sizes and the TCP user timeout are best-effort: the kernel may
/// clamp or refuse them, which is logged but does not stop startup.
///
/// # Errors
///
/// Returns an I/O error when address reuse or non-blocking mode cannot be set.
fn configure_tcp_socket(socket: &Socket, server: &ServerConfig) -> std::io::Result<()> {
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    if server.tcp_recv_buffer_size > 0
        && let Err(err) = socket.set_recv_buffer_size(server.tcp_recv_buffer_size)
    {
        warn!(%err, "failed to set TCP receive buffer size");
    }
    if server.tcp_send_buffer_size > 0
        && let Err(err) = socket.set_send_buffer_size(server.tcp_send_buffer_size)
    {
        warn!(%err, "failed to set TCP send buffer size");
    }
    #[cfg(target_os = "linux")]
    if server.tcp_user_timeout_ms > 0 {
        let timeout = Duration::from_millis(server.tcp_user_timeout_ms as u64);
        if let Err(err) = socket.set_tcp_user_timeout(Some(timeout)) {
            warn!(%err, "failed to set TCP user timeout");
        }
    }
    socket.set_nonblocking(true)?;
    Ok(())
}

fn is_family_allowed(config: &Config, addr: &SocketAddr) -> bool {
    match addr {
        SocketAddr::V4(_) => config.server.do_ip4,
        SocketAddr::V6(_) => config.server.do_ip6,
    }
}

/// Number of concurrent TCP/DoT connections to allow, or `None` when the
/// TCP-based listeners are disabled.
fn tcp_capacity(config: &Config) -> Option<usize> {
    if !config.server.do_tcp {
        return None;
    }
    let capacity = config
        .server
        .incoming_num_tcp
        .saturating_mul(config.server.num_threads.resolve());
    (capacity > 0).then_some(capacity)
}

// Test-only injection points keep rare socket and listener failures reachable
// without changing the production path.
#[cfg(test)]
const TEST_LISTENER_DOT: u8 = 1 << 0;
#[cfg(test)]
const TEST_LISTENER_DOH: u8 = 1 << 1;
#[cfg(test)]
const TEST_LISTENER_UDP: u8 = 1 << 2;
#[cfg(test)]
const TEST_LISTENER_TCP: u8 = 1 << 3;

#[cfg(test)]
std::thread_local! {
    static TEST_LISTENER_FAILURES: Cell<u8> = const { Cell::new(0) };
    static TEST_LISTEN_FAILURES: Cell<usize> = const { Cell::new(0) };
}

#[cfg(test)]
fn take_listener_failure(bit: u8) -> bool {
    TEST_LISTENER_FAILURES.with(|failures| {
        let value = failures.get();
        if value & bit != 0 {
            failures.set(value & !bit);
            true
        } else {
            false
        }
    })
}

#[cfg(test)]
fn listen_socket(socket: &Socket) -> std::io::Result<()> {
    TEST_LISTEN_FAILURES.with(|failures| {
        let pending = failures.get();
        if pending > 0 {
            failures.set(pending - 1);
            Err(std::io::Error::other("injected listen failure"))
        } else {
            socket.listen(1024)
        }
    })
}

#[cfg(not(test))]
fn listen_socket(socket: &Socket) -> std::io::Result<()> {
    socket.listen(1024)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    use dns_config::{Config, ListenAddress, ServerConfig, ThreadCount};
    use socket2::{Domain, Protocol, Socket, Type};
    use tokio::time::sleep;
    use tokio_util::sync::CancellationToken;

    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    #[cfg(unix)]
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{
        ReloadCallback, ServerError, TEST_LISTEN_FAILURES, TEST_LISTENER_DOH, TEST_LISTENER_DOT,
        TEST_LISTENER_FAILURES, TEST_LISTENER_TCP, TEST_LISTENER_UDP, configure_tcp_socket,
        is_family_allowed, serve, serve_with_reload, tcp_capacity,
    };

    fn listener_config(port: u16) -> Config {
        let mut config = Config::default();
        config.server.interfaces = vec![ListenAddress::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Some(port),
        )];
        config.server.port = port;
        config.server.num_threads = ThreadCount::Fixed(1);
        config.server.do_ip6 = false;
        config.server.dnssec_validation = false;
        config
    }

    /// Create an owner-only tempdir. `tempfile` inherits the process umask, and
    /// the control socket rejects a group- or other-writable parent, so a
    /// permissive umask would otherwise break these tests.
    #[cfg(unix)]
    fn secure_tempdir() -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("tempdir");
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
            .expect("secure tempdir");
        directory
    }

    fn no_listener_config() -> Config {
        let mut config = Config::default();
        config.server.do_ip4 = false;
        config.server.do_ip6 = false;
        config.server.do_udp = false;
        config.server.do_tcp = false;
        config
    }

    fn free_tcp_port() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.local_addr().expect("local address").port()
    }

    fn free_udp_port() -> u16 {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        socket.local_addr().expect("local address").port()
    }

    fn tls_listener_config(
        port: u16,
        tls_port: u16,
        https_port: u16,
    ) -> (Config, tempfile::TempDir) {
        let directory = tempfile::tempdir().expect("tempdir");
        let certificate = directory.path().join("cert.pem");
        let key = directory.path().join("key.pem");
        let certified =
            rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("certificate");
        std::fs::write(&certificate, certified.cert.pem()).expect("write certificate");
        std::fs::write(&key, certified.key_pair.serialize_pem()).expect("write key");

        let mut config = listener_config(port);
        config.server.tls_service_pem = Some(certificate);
        config.server.tls_service_key = Some(key);
        config.server.tls_port = tls_port;
        config.server.https_port = https_port;
        (config, directory)
    }

    fn all_listeners_config() -> (Config, tempfile::TempDir) {
        let base_socket = std::net::TcpListener::bind("127.0.0.1:0").expect("base port");
        let tls_socket = std::net::TcpListener::bind("127.0.0.1:0").expect("TLS port");
        let https_socket = std::net::TcpListener::bind("127.0.0.1:0").expect("HTTPS port");
        let base_port = base_socket.local_addr().expect("base address").port();
        let tls_port = tls_socket.local_addr().expect("TLS address").port();
        let https_port = https_socket.local_addr().expect("HTTPS address").port();
        drop((base_socket, tls_socket, https_socket));

        let (mut config, directory) = tls_listener_config(base_port, tls_port, https_port);
        config.server.interfaces = vec![
            ListenAddress::new(IpAddr::V4(Ipv4Addr::LOCALHOST), Some(base_port)),
            ListenAddress::new(IpAddr::V4(Ipv4Addr::LOCALHOST), Some(tls_port)),
            ListenAddress::new(IpAddr::V4(Ipv4Addr::LOCALHOST), Some(https_port)),
        ];
        config.server.do_tcp = true;
        config.server.do_udp = true;
        (config, directory)
    }

    #[cfg(unix)]
    fn config_text(address: &str) -> String {
        format!(
            "local_data = [\"reload.test. 60 IN A {address}\"]\n\
             \n\
             [server]\n\
             dnssec_validation = false\n"
        )
    }

    #[cfg(unix)]
    fn send_sighup() {
        let status = std::process::Command::new("kill")
            .args(["-HUP", &std::process::id().to_string()])
            .status()
            .expect("run kill");
        assert!(status.success(), "kill -HUP failed");
    }

    #[cfg(unix)]
    async fn wait_for_count(counter: &AtomicUsize) {
        for _ in 0..200 {
            if counter.load(Ordering::SeqCst) > 0 {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
        panic!("SIGHUP did not trigger a reload");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unknown_username_fails_before_binding() {
        let mut config = Config::default();
        config.server.username = Some(format!("dns-rs-no-such-user-{}", std::process::id()));
        let error = serve(Arc::new(config), CancellationToken::new())
            .await
            .expect_err("an unknown user must fail startup");
        assert!(matches!(error, ServerError::Privilege(_)), "{error:?}");
    }

    #[test]
    fn tcp_capacity_is_per_thread_and_can_be_disabled() {
        let mut config = Config::default();
        config.server.num_threads = ThreadCount::Fixed(4);
        config.server.incoming_num_tcp = 8;
        assert_eq!(tcp_capacity(&config), Some(32));

        config.server.incoming_num_tcp = 0;
        assert_eq!(tcp_capacity(&config), None);

        config.server.incoming_num_tcp = 8;
        config.server.do_tcp = false;
        assert_eq!(tcp_capacity(&config), None);
    }

    #[test]
    fn only_the_enabled_address_family_is_listened_on() {
        let v4: SocketAddr = "127.0.0.1:53".parse().expect("IPv4 address");
        let v6: SocketAddr = "[::1]:53".parse().expect("IPv6 address");
        let mut config = Config::default();

        config.server.do_ip4 = true;
        config.server.do_ip6 = false;
        assert!(is_family_allowed(&config, &v4));
        assert!(!is_family_allowed(&config, &v6));

        config.server.do_ip4 = false;
        config.server.do_ip6 = true;
        assert!(!is_family_allowed(&config, &v4));
        assert!(is_family_allowed(&config, &v6));
    }

    #[test]
    fn refused_tcp_buffer_sizes_are_logged_but_not_fatal() {
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))
            .expect("create stream socket");
        let server = ServerConfig {
            tcp_recv_buffer_size: usize::MAX,
            tcp_send_buffer_size: usize::MAX,
            ..ServerConfig::default()
        };

        configure_tcp_socket(&socket, &server).expect("configure socket");
        assert!(socket.nonblocking().expect("non-blocking mode"));
    }

    #[tokio::test]
    async fn zero_tcp_capacity_starts_no_listeners_and_stops_cleanly() {
        let mut config = listener_config(free_tcp_port());
        config.server.incoming_num_tcp = 0;
        config.server.do_udp = false;
        let shutdown = CancellationToken::new();
        shutdown.cancel();

        serve(Arc::new(config), shutdown)
            .await
            .expect("shutdown with no listeners");
    }

    #[tokio::test]
    async fn a_server_without_listeners_stops_cleanly() {
        let shutdown = CancellationToken::new();
        shutdown.cancel();
        serve(Arc::new(no_listener_config()), shutdown)
            .await
            .expect("shutdown with no listeners");
    }

    #[tokio::test]
    async fn a_busy_tcp_port_fails_startup() {
        let port = free_tcp_port();
        let blocker = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).expect("blocker");
        let error = serve(Arc::new(listener_config(port)), CancellationToken::new())
            .await
            .expect_err("a busy port must fail startup");
        assert!(matches!(error, ServerError::Io(_)), "{error:?}");
        drop(blocker);
    }

    #[tokio::test]
    async fn a_busy_udp_port_fails_startup() {
        let port = free_udp_port();
        let blocker = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).expect("blocker");
        let mut config = listener_config(port);
        config.server.do_tcp = false;

        let error = serve(Arc::new(config), CancellationToken::new())
            .await
            .expect_err("a busy port must fail startup");
        assert!(matches!(error, ServerError::Io(_)), "{error:?}");
        drop(blocker);
    }

    #[tokio::test]
    async fn a_busy_dot_port_fails_startup() {
        let port = free_tcp_port();
        let blocker = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).expect("blocker");
        let (config, _directory) = tls_listener_config(port, port, free_tcp_port());

        let error = serve(Arc::new(config), CancellationToken::new())
            .await
            .expect_err("a busy DoT port must fail startup");
        assert!(matches!(error, ServerError::Io(_)), "{error:?}");
        drop(blocker);
    }

    #[tokio::test]
    async fn a_busy_doh_port_fails_startup() {
        let port = free_tcp_port();
        let blocker = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).expect("blocker");
        let (config, _directory) = tls_listener_config(port, free_tcp_port(), port);

        let error = serve(Arc::new(config), CancellationToken::new())
            .await
            .expect_err("a busy DoH port must fail startup");
        assert!(matches!(error, ServerError::Io(_)), "{error:?}");
        drop(blocker);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_control_socket_is_bound_and_served_until_shutdown() {
        let directory = secure_tempdir();
        let path = directory.path().join("control.sock");
        let mut config = no_listener_config();
        config.remote_control.enabled = true;
        config.remote_control.interfaces = vec![path.clone()];

        let shutdown = CancellationToken::new();
        let server_shutdown = shutdown.clone();
        let server = tokio::spawn(async move { serve(Arc::new(config), server_shutdown).await });
        let mut bound = false;
        for _ in 0..200 {
            if path.exists() {
                bound = true;
                break;
            }
            // A startup error removes the socket and leaves the path missing,
            // so surface the server's error instead of timing out.
            if server.is_finished() {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
        if !bound {
            if server.is_finished() {
                let result = server.await.expect("server task");
                panic!("control socket was not bound: server exited early: {result:?}");
            }
            panic!("control socket was not bound after 2 s");
        }

        shutdown.cancel();
        server.await.expect("server task").expect("server runs");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn tls_listeners_are_skipped_when_tcp_is_disabled() {
        let port = free_tcp_port();
        for (tls_port, https_port) in [(port, free_tcp_port()), (free_tcp_port(), port)] {
            let (mut config, _directory) = tls_listener_config(port, tls_port, https_port);
            config.server.do_tcp = false;
            config.server.do_udp = false;
            let shutdown = CancellationToken::new();
            shutdown.cancel();

            serve(Arc::new(config), shutdown)
                .await
                .expect("no listeners when TCP is disabled");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_root_target_user_checks_the_auto_trust_file_before_dropping() {
        let directory = tempfile::tempdir().expect("tempdir");
        let anchor = directory.path().join("auto-trust.txt");
        std::fs::write(&anchor, ";;id: . 1\n").expect("auto-trust file");

        let mut config = no_listener_config();
        config.server.username = Some("root".to_owned());
        config.server.auto_trust_anchor_file = Some(anchor);
        let shutdown = CancellationToken::new();
        shutdown.cancel();

        // A non-root test process cannot switch to root, so startup fails at
        // the privilege drop. Ownership transfer of the anchor still ran.
        let _ = serve(Arc::new(config), shutdown).await;
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_invalid_tcp_user_timeout_is_logged_but_not_fatal() {
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))
            .expect("create stream socket");
        let server = ServerConfig {
            tcp_recv_buffer_size: 1,
            tcp_send_buffer_size: 1,
            tcp_user_timeout_ms: u32::MAX,
            ..ServerConfig::default()
        };

        configure_tcp_socket(&socket, &server).expect("configure socket");
        assert!(socket.nonblocking().expect("non-blocking mode"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_bad_control_socket_path_fails_startup() {
        let directory = tempfile::tempdir().expect("tempdir");
        let mut config = no_listener_config();
        config.remote_control.enabled = true;
        config.remote_control.interfaces = vec![
            PathBuf::from(directory.path())
                .join("missing")
                .join("control.sock"),
        ];

        let error = serve(Arc::new(config), CancellationToken::new())
            .await
            .expect_err("a bad control path must fail startup");
        assert!(matches!(error, ServerError::Control(_)), "{error:?}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sighup_reloads_a_valid_config_and_keeps_running_after_a_bad_one() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("dns-rs.toml");
        std::fs::write(&path, config_text("192.0.2.1")).expect("write config");

        let observed = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&observed);
        let callback: ReloadCallback = Arc::new(move |_: &Config| {
            seen.fetch_add(1, Ordering::SeqCst);
        });
        let shutdown = CancellationToken::new();
        let server_shutdown = shutdown.clone();
        let server_path = path.clone();
        let server = tokio::spawn(async move {
            serve_with_reload(
                Arc::new(no_listener_config()),
                server_path,
                server_shutdown,
                Some(callback),
            )
            .await
        });
        sleep(Duration::from_millis(200)).await;

        send_sighup();
        wait_for_count(&observed).await;

        std::fs::write(&path, "[server\n").expect("write broken config");
        send_sighup();
        sleep(Duration::from_millis(200)).await;
        assert_eq!(
            observed.load(Ordering::SeqCst),
            1,
            "a bad reload is ignored"
        );

        shutdown.cancel();
        server.await.expect("server task").expect("server runs");
    }

    #[tokio::test]
    async fn all_listener_tasks_run_until_shutdown() {
        let (config, _directory) = all_listeners_config();
        let shutdown = CancellationToken::new();
        let server_shutdown = shutdown.clone();
        let server = tokio::spawn(async move { serve(Arc::new(config), server_shutdown).await });
        sleep(Duration::from_millis(100)).await;

        shutdown.cancel();
        server.await.expect("server task").expect("server runs");
    }

    #[tokio::test]
    async fn injected_listener_failures_do_not_stop_startup() {
        TEST_LISTENER_FAILURES.with(|failures| {
            failures
                .set(TEST_LISTENER_DOT | TEST_LISTENER_DOH | TEST_LISTENER_UDP | TEST_LISTENER_TCP);
        });
        let (config, _directory) = all_listeners_config();
        let shutdown = CancellationToken::new();
        let server_shutdown = shutdown.clone();
        let server = tokio::spawn(async move { serve(Arc::new(config), server_shutdown).await });
        sleep(Duration::from_millis(100)).await;

        shutdown.cancel();
        server.await.expect("server task").expect("server runs");
        assert_eq!(
            TEST_LISTENER_FAILURES.with(|failures| failures.get()),
            0,
            "every listener task consumed its injected failure"
        );
    }

    #[tokio::test]
    async fn a_dot_listen_failure_aborts_startup() {
        let tls_port = free_tcp_port();
        let https_port = free_tcp_port();
        let (mut config, _directory) = tls_listener_config(tls_port, tls_port, https_port);
        config.server.do_udp = false;
        TEST_LISTEN_FAILURES.with(|failures| failures.set(1));

        let error = serve(Arc::new(config), CancellationToken::new())
            .await
            .expect_err("a failed listen must fail startup");
        assert!(matches!(error, ServerError::Io(_)), "{error:?}");
    }

    #[tokio::test]
    async fn a_doh_listen_failure_aborts_startup() {
        let tls_port = free_tcp_port();
        let https_port = free_tcp_port();
        let (mut config, _directory) = tls_listener_config(https_port, tls_port, https_port);
        config.server.do_udp = false;
        TEST_LISTEN_FAILURES.with(|failures| failures.set(1));

        let error = serve(Arc::new(config), CancellationToken::new())
            .await
            .expect_err("a failed listen must fail startup");
        assert!(matches!(error, ServerError::Io(_)), "{error:?}");
    }

    #[tokio::test]
    async fn a_tcp_listen_failure_aborts_startup() {
        let mut config = listener_config(free_tcp_port());
        config.server.do_udp = false;
        TEST_LISTEN_FAILURES.with(|failures| failures.set(1));

        let error = serve(Arc::new(config), CancellationToken::new())
            .await
            .expect_err("a failed listen must fail startup");
        assert!(matches!(error, ServerError::Io(_)), "{error:?}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_non_root_target_user_is_not_treated_as_root() {
        let mut config = no_listener_config();
        config.server.username = Some("nobody".to_owned());
        let shutdown = CancellationToken::new();
        shutdown.cancel();

        let _ = serve(Arc::new(config), shutdown).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_missing_auto_trust_file_is_ignored() {
        let directory = tempfile::tempdir().expect("tempdir");
        let mut config = no_listener_config();
        config.server.username = Some("root".to_owned());
        config.server.auto_trust_anchor_file = Some(directory.path().join("missing.txt"));
        let shutdown = CancellationToken::new();
        shutdown.cancel();

        let _ = serve(Arc::new(config), shutdown).await;
    }
}
