//! Downstream TLS material for DNS-over-TLS and DNS-over-HTTPS.

use std::sync::Arc;

use dns_config::ServerConfig;
use rustls::ServerConfig as RustlsServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::TlsAcceptor;

use crate::ServerError;

/// TLS acceptors derived from the configured certificate and key.
pub struct TlsMaterial {
    /// DoT acceptor. It advertises no ALPN, because ALPN is optional for
    /// DNS-over-TLS and some clients (notably `dig`) offer only `dot`.
    pub dot: TlsAcceptor,
    /// DoH acceptor, preferring HTTP/2 and falling back to HTTP/1.1.
    pub doh: TlsAcceptor,
}

/// Load the configured certificate chain and private key.
///
/// Returns `None` when no TLS service material is configured, which disables
/// both DoT and DoH listeners.
pub fn load(server: &ServerConfig) -> Result<Option<TlsMaterial>, ServerError> {
    let (Some(key_path), Some(cert_path)) = (&server.tls_service_key, &server.tls_service_pem)
    else {
        return Ok(None);
    };

    let certificates: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|error| ServerError::Tls(format!("{}: {error}", cert_path.display())))?
        .collect::<Result<_, _>>()
        .map_err(|error| ServerError::Tls(format!("{}: {error}", cert_path.display())))?;
    if certificates.is_empty() {
        return Err(ServerError::Tls(format!(
            "{} contains no certificates",
            cert_path.display()
        )));
    }

    let key: PrivateKeyDer<'static> = match PrivateKeyDer::from_pem_file(key_path) {
        Ok(key) => key,
        Err(rustls::pki_types::pem::Error::NoItemsFound) => {
            return Err(ServerError::Tls(format!(
                "{} contains no private key",
                key_path.display()
            )));
        }
        Err(error) => {
            return Err(ServerError::Tls(format!("{}: {error}", key_path.display())));
        }
    };

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = RustlsServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| ServerError::Tls(error.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certificates.clone(), key.clone_key())
        .map_err(|error| ServerError::Tls(error.to_string()))?;

    // DoH negotiates HTTP/2 (preferred) or HTTP/1.1. DoT deliberately leaves
    // ALPN empty: a server that lists protocols rejects clients offering an
    // unlisted one, and `dig` offers `dot`.
    let mut doh = config.clone();
    doh.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    Ok(Some(TlsMaterial {
        dot: TlsAcceptor::from(Arc::new(config)),
        doh: TlsAcceptor::from(Arc::new(doh)),
    }))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use dns_config::ServerConfig;
    use rcgen::generate_simple_self_signed;
    use tempfile::{TempDir, tempdir};

    use super::load;
    use crate::ServerError;

    fn config(cert: Option<&Path>, key: Option<&Path>) -> ServerConfig {
        ServerConfig {
            tls_service_pem: cert.map(Path::to_path_buf),
            tls_service_key: key.map(Path::to_path_buf),
            ..ServerConfig::default()
        }
    }

    fn write_material(directory: &TempDir, stem: &str) -> (PathBuf, PathBuf) {
        let certified =
            generate_simple_self_signed(vec!["localhost".to_owned()]).expect("self-signed cert");
        let cert_path = directory.path().join(format!("{stem}.pem"));
        let key_path = directory.path().join(format!("{stem}.key"));
        fs::write(&cert_path, certified.cert.pem()).expect("write certificate");
        fs::write(&key_path, certified.key_pair.serialize_pem()).expect("write key");
        (cert_path, key_path)
    }

    fn tls_error(config: &ServerConfig) -> String {
        match load(config) {
            Err(ServerError::Tls(message)) => message,
            Err(other) => panic!("unexpected error: {other:?}"),
            Ok(_) => panic!("expected a TLS error"),
        }
    }

    #[test]
    fn no_tls_paths_disables_tls() {
        assert!(load(&ServerConfig::default()).expect("load").is_none());
        assert!(
            load(&config(Some(Path::new("cert.pem")), None))
                .expect("load")
                .is_none()
        );
        assert!(
            load(&config(None, Some(Path::new("key.pem"))))
                .expect("load")
                .is_none()
        );
    }

    #[test]
    fn valid_material_builds_both_acceptors() {
        let directory = tempdir().expect("tempdir");
        let (cert, key) = write_material(&directory, "valid");
        assert!(
            load(&config(Some(&cert), Some(&key)))
                .expect("load")
                .is_some()
        );
    }

    #[test]
    fn a_missing_certificate_is_reported() {
        let directory = tempdir().expect("tempdir");
        let (_, key) = write_material(&directory, "valid");
        let missing = directory.path().join("absent.pem");
        let error = tls_error(&config(Some(&missing), Some(&key)));
        assert!(error.contains("absent.pem"), "{error}");
    }

    #[test]
    fn an_empty_certificate_is_rejected() {
        let directory = tempdir().expect("tempdir");
        let (_, key) = write_material(&directory, "valid");
        let empty = directory.path().join("empty.pem");
        fs::write(&empty, b"").expect("write empty certificate");
        let error = tls_error(&config(Some(&empty), Some(&key)));
        assert!(error.contains("contains no certificates"), "{error}");
    }

    #[test]
    fn a_malformed_certificate_is_rejected() {
        let directory = tempdir().expect("tempdir");
        let (_, key) = write_material(&directory, "valid");
        let broken = directory.path().join("broken.pem");
        fs::write(
            &broken,
            b"-----BEGIN CERTIFICATE-----\nnot-base64!\n-----END CERTIFICATE-----\n",
        )
        .expect("write malformed certificate");
        let error = tls_error(&config(Some(&broken), Some(&key)));
        assert!(error.contains("broken.pem"), "{error}");
    }

    #[test]
    fn a_missing_key_is_reported() {
        let directory = tempdir().expect("tempdir");
        let (cert, _) = write_material(&directory, "valid");
        let missing = directory.path().join("absent.key");
        let error = tls_error(&config(Some(&cert), Some(&missing)));
        assert!(error.contains("absent.key"), "{error}");
    }

    #[test]
    fn an_empty_key_is_rejected() {
        let directory = tempdir().expect("tempdir");
        let (cert, _) = write_material(&directory, "valid");
        let empty = directory.path().join("empty.key");
        fs::write(&empty, b"").expect("write empty key");
        let error = tls_error(&config(Some(&cert), Some(&empty)));
        assert!(error.contains("contains no private key"), "{error}");
    }

    #[test]
    fn a_malformed_key_is_rejected() {
        let directory = tempdir().expect("tempdir");
        let (cert, _) = write_material(&directory, "valid");
        let broken = directory.path().join("broken.key");
        fs::write(
            &broken,
            b"-----BEGIN PRIVATE KEY-----\nnot-base64!\n-----END PRIVATE KEY-----\n",
        )
        .expect("write malformed key");
        let error = tls_error(&config(Some(&cert), Some(&broken)));
        assert!(error.contains("broken.key"), "{error}");
    }

    #[test]
    fn a_mismatched_certificate_and_key_are_rejected() {
        let directory = tempdir().expect("tempdir");
        let (cert, _) = write_material(&directory, "first");
        let (_, other_key) = write_material(&directory, "second");
        let error = tls_error(&config(Some(&cert), Some(&other_key)));
        assert!(!error.is_empty());
        assert!(!error.contains("first.pem"), "{error}");
        assert!(!error.contains("second.key"), "{error}");
    }
}
