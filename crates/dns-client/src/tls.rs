//! DNS over TLS (RFC 7858) with a small connection pool.
//!
//! Each server gets a pool of idle TLS connections. A query takes a
//! connection exclusively, writes the two-byte length prefix and the message,
//! then returns the connection to the pool. Connections that fail are dropped
//! and the query is retried once on a fresh connection, which also handles
//! servers that close idle connections.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::ClientConfig;
use rustls::RootCertStore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::ServerName;
use rustls::pki_types::UnixTime;
use rustls::pki_types::pem::PemObject;
use rustls::server::ParsedCertificate;
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::limits::{SHARD_COUNT, evict_server, idle_pool_capacity, pool_parameters, push_idle};
use crate::{ClientError, exchange};

/// Ideal number of idle connections per upstream server before the descriptor
/// budget scales it down.
const MAX_IDLE_PER_SERVER: usize = 4;

type PoolKey = (SocketAddr, Option<String>);
type TlsStreamList = Vec<TlsStream<TcpStream>>;
type TlsPoolMap = HashMap<PoolKey, TlsStreamList>;
type TlsPoolShard = Mutex<TlsPoolMap>;

#[derive(Clone)]
struct ConnectionPool {
    shards: Arc<Vec<TlsPoolShard>>,
    idle_per_server: usize,
    servers_per_shard: usize,
}

impl ConnectionPool {
    fn new() -> Self {
        let (idle_per_server, servers_per_shard) =
            pool_parameters(idle_pool_capacity(), MAX_IDLE_PER_SERVER);
        let mut shards = Vec::with_capacity(SHARD_COUNT);
        for _ in 0..SHARD_COUNT {
            shards.push(Mutex::new(HashMap::new()));
        }
        Self {
            shards: Arc::new(shards),
            idle_per_server,
            servers_per_shard,
        }
    }

    fn shard_idx(&self, key: &PoolKey) -> usize {
        let mut h: u64 = 1469598103934665603;
        let server = key.0;
        match server.ip() {
            std::net::IpAddr::V4(v4) => {
                for b in v4.octets().iter() {
                    h ^= *b as u64;
                    h = h.wrapping_mul(1099511628211);
                }
            }
            std::net::IpAddr::V6(v6) => {
                for b in v6.octets().iter() {
                    h ^= *b as u64;
                    h = h.wrapping_mul(1099511628211);
                }
            }
        }
        h ^= server.port() as u64;
        h = h.wrapping_mul(1099511628211);
        if let Some(name) = &key.1 {
            for b in name.as_bytes() {
                h ^= *b as u64;
                h = h.wrapping_mul(1099511628211);
            }
        }
        (h as usize) % self.shards.len()
    }
}

/// DNS-over-TLS client with a pooled connection cache.
#[derive(Clone)]
pub struct TlsClient {
    connector: TlsConnector,
    /// Used when a forwarder has no `#auth-name`: the chain is still verified,
    /// but the certificate name is not, matching Unbound.
    connector_without_name: TlsConnector,
    pool: ConnectionPool,
}

impl TlsClient {
    /// Create a client that verifies servers against the configured roots.
    ///
    /// # Errors
    ///
    /// Returns an error if the trust roots or TLS configuration cannot be built.
    pub fn try_new(ca_bundle: Option<&Path>, use_system_ca: bool) -> Result<Self, ClientError> {
        let roots = load_roots(ca_bundle, use_system_ca)?;
        let config = client_config_with_roots(roots.clone(), &[])?;
        let without_name = chain_only_client_config(roots, &[])?;
        Ok(Self {
            connector: TlsConnector::from(config),
            connector_without_name: TlsConnector::from(without_name),
            pool: ConnectionPool::new(),
        })
    }

    /// Send one DNS message over TLS and wait for the response.
    ///
    /// `tls_name` is the certificate name from `#auth-name`. When it is
    /// `None`, any certificate that chains to a trusted CA is accepted, which
    /// is Unbound's behaviour for a forwarder without an auth name.
    pub async fn send_recv(
        &self,
        server: SocketAddr,
        tls_name: Option<&str>,
        query: &[u8],
        dur: Duration,
    ) -> Result<Vec<u8>, ClientError> {
        let key = (server, tls_name.map(str::to_owned));
        let mut last_error = None;
        let mut use_pool = true;

        for _ in 0..2 {
            let mut stream = match if use_pool { self.take(&key) } else { None } {
                Some(stream) => stream,
                None => match self.connect(server, tls_name, dur).await {
                    Ok(stream) => stream,
                    Err(error) => {
                        last_error = Some(error);
                        use_pool = false;
                        continue;
                    }
                },
            };

            match exchange(&mut stream, query, dur).await {
                Ok(response) => {
                    self.put(key.clone(), stream);
                    return Ok(response);
                }
                Err(error) => {
                    last_error = Some(error);
                    self.clear(&key);
                    use_pool = false;
                }
            }
        }

        Err(last_error.unwrap_or(ClientError::Timeout))
    }

    async fn connect(
        &self,
        server: SocketAddr,
        tls_name: Option<&str>,
        dur: Duration,
    ) -> Result<TlsStream<TcpStream>, ClientError> {
        let stream = timeout(dur, TcpStream::connect(server))
            .await
            .map_err(|_| ClientError::Timeout)??;
        stream.set_nodelay(true)?;
        let (connector, name) = match tls_name {
            Some(tls_name) => {
                let name = ServerName::try_from(tls_name.to_owned()).map_err(|error| {
                    ClientError::Tls(format!("invalid TLS server name: {error}"))
                })?;
                (&self.connector, name)
            }
            None => (
                &self.connector_without_name,
                ServerName::IpAddress(server.ip().into()),
            ),
        };
        timeout(dur, connector.connect(name, stream))
            .await
            .map_err(|_| ClientError::Timeout)?
            .map_err(|error| ClientError::Tls(error.to_string()))
    }

    fn take(&self, key: &PoolKey) -> Option<TlsStream<TcpStream>> {
        let idx = self.pool.shard_idx(key);
        self.pool.shards[idx]
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get_mut(key)
            .and_then(Vec::pop)
    }

    fn put(&self, key: PoolKey, stream: TlsStream<TcpStream>) {
        let idx = self.pool.shard_idx(&key);
        let mut pool = self.pool.shards[idx]
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(idle) = pool.get_mut(&key) {
            push_idle(idle, stream, self.pool.idle_per_server);
            return;
        }
        evict_server(&mut pool, &key, self.pool.servers_per_shard);
        pool.insert(key, vec![stream]);
    }

    /// Drop all idle connections to `key`. This is called when an exchange
    /// failure suggests the peer closed idle connections, so that later
    /// queries open fresh ones instead of retrying on stale pooled sockets.
    fn clear(&self, key: &PoolKey) {
        let idx = self.pool.shard_idx(key);
        self.pool.shards[idx]
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .remove(key);
    }
}
/// Build a rustls client configuration with optional system roots and a PEM
/// bundle, and the given ALPN protocols.
pub(crate) fn client_config(
    ca_bundle: Option<&Path>,
    use_system_ca: bool,
    alpn: &[&[u8]],
) -> Result<Arc<ClientConfig>, ClientError> {
    client_config_with_roots(load_roots(ca_bundle, use_system_ca)?, alpn)
}

/// Load the trust anchors used to authenticate upstream servers.
fn load_roots(ca_bundle: Option<&Path>, use_system_ca: bool) -> Result<RootCertStore, ClientError> {
    let mut roots = RootCertStore::empty();
    if use_system_ca {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    if let Some(path) = ca_bundle {
        for certificate in CertificateDer::pem_file_iter(path)
            .map_err(|error| ClientError::Tls(format!("invalid CA bundle: {error}")))?
        {
            let certificate = certificate
                .map_err(|error| ClientError::Tls(format!("invalid CA certificate: {error}")))?;
            roots
                .add(certificate)
                .map_err(|error| ClientError::Tls(format!("invalid CA certificate: {error}")))?;
        }
    }
    if roots.is_empty() {
        return Err(ClientError::Tls(
            "no upstream CA certificates configured".to_owned(),
        ));
    }
    Ok(roots)
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn client_config_with_roots(
    roots: RootCertStore,
    alpn: &[&[u8]],
) -> Result<Arc<ClientConfig>, ClientError> {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|error| ClientError::Tls(error.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Ok(Arc::new(config))
}

/// Build a configuration that verifies the certificate chain but accepts any
/// name in the certificate.
fn chain_only_client_config(
    roots: RootCertStore,
    alpn: &[&[u8]],
) -> Result<Arc<ClientConfig>, ClientError> {
    let provider = provider();
    let verifier = Arc::new(ChainOnlyVerifier {
        roots,
        supported: provider.signature_verification_algorithms,
    });
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| ClientError::Tls(error.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Ok(Arc::new(config))
}

/// Verify the certificate chain, validity period, and key usage, but skip the
/// subject-name check.
///
/// Unbound uses the same rule when a forwarder has no `#auth-name`: the
/// certificate must chain to a configured CA, but any name is accepted.
struct ChainOnlyVerifier {
    roots: RootCertStore,
    supported: WebPkiSupportedAlgorithms,
}

impl std::fmt::Debug for ChainOnlyVerifier {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ChainOnlyVerifier")
            .finish_non_exhaustive()
    }
}

impl ServerCertVerifier for ChainOnlyVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let certificate = ParsedCertificate::try_from(end_entity)?;
        rustls::client::verify_server_cert_signed_by_trust_anchor(
            &certificate,
            &self.roots,
            intermediates,
            now,
            self.supported.all,
        )?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv6Addr, SocketAddr};
    use std::path::Path;
    use std::time::Duration;

    use tokio::net::TcpListener;

    use super::{ConnectionPool, TlsClient, client_config, load_roots};
    use crate::ClientError;

    #[test]
    fn loads_system_roots_and_rejects_empty_trust_stores() {
        assert!(!load_roots(None, true).expect("system roots").is_empty());
        let error = load_roots(None, false).expect_err("no trust anchors");
        assert!(error.to_string().contains("no upstream CA certificates"));
        assert!(TlsClient::try_new(None, true).is_ok());
        assert!(TlsClient::try_new(None, false).is_err());
    }

    #[test]
    fn reports_missing_and_invalid_ca_bundles() {
        let missing = Path::new("/nonexistent/dns-rs-ca-bundle.pem");
        let error = load_roots(Some(missing), true).expect_err("missing bundle");
        assert!(error.to_string().contains("invalid CA bundle"));

        let path =
            std::env::temp_dir().join(format!("dns-rs-invalid-ca-{}.pem", std::process::id()));
        std::fs::write(
            &path,
            b"-----BEGIN CERTIFICATE-----\nnot base64!\n-----END CERTIFICATE-----\n",
        )
        .expect("write bundle");
        let result = load_roots(Some(&path), true);
        std::fs::remove_file(&path).expect("remove bundle");
        assert!(result.is_err());
    }

    #[test]
    fn client_config_carries_alpn_protocols() {
        let config = client_config(None, true, &[b"h2", b"dns-tls"]).expect("config");
        assert_eq!(
            config.alpn_protocols,
            vec![b"h2".to_vec(), b"dns-tls".to_vec()]
        );
        assert!(client_config(Some(Path::new("/nonexistent/ca.pem")), false, &[]).is_err());
    }

    #[test]
    fn pool_shard_index_covers_ipv4_ipv6_and_names() {
        let pool = ConnectionPool::new();
        let ipv4: SocketAddr = ([127, 0, 0, 1], 853).into();
        let ipv6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 853);
        let named = (ipv4, Some("dns.example.".to_owned()));
        let key4 = (ipv4, None);
        let key6 = (ipv6, None);

        for index in [
            pool.shard_idx(&key4),
            pool.shard_idx(&key6),
            pool.shard_idx(&named),
        ] {
            assert!(index < pool.shards.len());
        }
        assert_eq!(pool.shard_idx(&key4), pool.shard_idx(&key4));
    }

    #[tokio::test]
    async fn retries_a_failed_connection_then_reports_the_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let server = listener.local_addr().expect("address");
        drop(listener);

        let client = TlsClient::try_new(None, true).expect("client");
        for name in [Some("localhost"), None] {
            let error = client
                .send_recv(server, name, &[0u8; 12], Duration::from_millis(200))
                .await
                .expect_err("connection refused");
            assert!(matches!(error, ClientError::Io(_)), "{error}");
        }
    }

    #[tokio::test]
    async fn rejects_an_invalid_tls_server_name() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let server = listener.local_addr().expect("address");
        let handler = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let client = TlsClient::try_new(None, true).expect("client");
        let error = client
            .connect(server, Some("bad\0name"), Duration::from_secs(1))
            .await
            .expect_err("invalid server name");
        assert!(
            error.to_string().contains("invalid TLS server name"),
            "{error}"
        );
        handler.await.expect("handler");
    }
}
