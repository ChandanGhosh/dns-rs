//! DNS over HTTPS (RFC 8484) using HTTP/2.
//!
//! One HTTP/2 connection is kept per (server, authority) pair. Hyper's
//! `SendRequest` is cloneable and multiplexes concurrent queries over the
//! connection, so it can be cached and shared directly. A failed request
//! evicts the cached sender and retries once on a fresh connection.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper::body::Bytes;
use hyper::client::conn::http2::SendRequest;
use hyper::header::{ACCEPT, CONTENT_LENGTH, CONTENT_TYPE};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::ClientError;
use crate::limits::{evict_server, idle_pool_capacity};
use crate::tls::client_config;

const DNS_MESSAGE: &str = "application/dns-message";
const MAX_RESPONSE: usize = 65_535;
/// Ideal number of upstream HTTP/2 connections kept alive before the
/// descriptor budget scales it down.
const MAX_SENDERS: usize = 1024;

type SenderKey = (SocketAddr, String);
type SenderCache = Arc<Mutex<HashMap<SenderKey, SendRequest<Full<Bytes>>>>>;

/// DNS-over-HTTPS client with a bounded pool of HTTP/2 senders.
#[derive(Clone)]
pub struct HttpsClient {
    connector: TlsConnector,
    senders: SenderCache,
    max_senders: usize,
}

impl HttpsClient {
    /// Create a client that verifies servers against the configured roots.
    ///
    /// # Errors
    ///
    /// Returns an error if the trust roots or TLS configuration cannot be built.
    pub fn try_new(ca_bundle: Option<&Path>, use_system_ca: bool) -> Result<Self, ClientError> {
        let config = client_config(ca_bundle, use_system_ca, &[b"h2"])?;
        Ok(Self {
            connector: TlsConnector::from(config),
            senders: Arc::new(Mutex::new(HashMap::new())),
            max_senders: MAX_SENDERS.min(idle_pool_capacity()),
        })
    }

    /// POST one DNS message to `https://{host}{path}` and return the response.
    pub async fn send_recv(
        &self,
        server: SocketAddr,
        host: &str,
        path: &str,
        query: &[u8],
        dur: Duration,
    ) -> Result<Vec<u8>, ClientError> {
        let key = (server, host.to_owned());
        let mut last_error = None;

        for _ in 0..2 {
            let mut sender = match self.sender(server, host, dur).await {
                Ok(sender) => sender,
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            };

            match self.request(&mut sender, host, path, query, dur).await {
                Ok(response) => return Ok(response),
                Err(error) => {
                    self.senders.lock().await.remove(&key);
                    last_error = Some(error);
                }
            }
        }

        Err(last_error.unwrap_or(ClientError::Timeout))
    }

    async fn sender(
        &self,
        server: SocketAddr,
        host: &str,
        dur: Duration,
    ) -> Result<SendRequest<Full<Bytes>>, ClientError> {
        let key = (server, host.to_owned());
        if let Some(sender) = self.senders.lock().await.get(&key).cloned() {
            return Ok(sender);
        }

        let stream = timeout(dur, TcpStream::connect(server))
            .await
            .map_err(|_| ClientError::Timeout)??;
        stream.set_nodelay(true)?;
        let name = ServerName::try_from(host.to_owned())
            .map_err(|error| ClientError::Tls(format!("invalid HTTPS server name: {error}")))?;
        let stream = timeout(dur, self.connector.connect(name, stream))
            .await
            .map_err(|_| ClientError::Timeout)?
            .map_err(|error| ClientError::Tls(error.to_string()))?;

        let (sender, connection) = timeout(
            dur,
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream)),
        )
        .await
        .map_err(|_| ClientError::Timeout)?
        .map_err(|error| ClientError::Http(error.to_string()))?;
        tokio::spawn(async move {
            let _ = connection.await;
        });

        let mut senders = self.senders.lock().await;
        evict_server(&mut senders, &key, self.max_senders);
        senders.insert(key, sender.clone());
        drop(senders);
        Ok(sender)
    }

    async fn request(
        &self,
        sender: &mut SendRequest<Full<Bytes>>,
        host: &str,
        path: &str,
        query: &[u8],
        dur: Duration,
    ) -> Result<Vec<u8>, ClientError> {
        let uri = format!("https://{host}{path}");
        let request = Request::builder()
            .method("POST")
            .uri(uri)
            .header(CONTENT_TYPE, DNS_MESSAGE)
            .header(ACCEPT, DNS_MESSAGE)
            .header(CONTENT_LENGTH, query.len())
            .body(Full::new(Bytes::copy_from_slice(query)))
            .map_err(|error| ClientError::Http(error.to_string()))?;

        let response = timeout(dur, sender.send_request(request))
            .await
            .map_err(|_| ClientError::Timeout)?
            .map_err(|error| ClientError::Http(error.to_string()))?;
        if response.status() != hyper::StatusCode::OK {
            return Err(ClientError::Http(format!(
                "DoH server returned HTTP {}",
                response.status()
            )));
        }
        if let Some(content_type) = response.headers().get(CONTENT_TYPE) {
            let content_type = content_type.to_str().unwrap_or_default();
            if !content_type.starts_with(DNS_MESSAGE) {
                return Err(ClientError::Http(format!(
                    "DoH server returned content type {content_type:?}"
                )));
            }
        }

        // Accumulate with the cap enforced as frames arrive, so a hostile or
        // buggy upstream cannot force an unbounded allocation that is only
        // rejected after it has already been buffered in full.
        let body = timeout(dur, async {
            let mut body = response.into_body();
            let mut out = Vec::new();
            while let Some(frame) = body.frame().await {
                let frame = frame.map_err(|error| ClientError::Http(error.to_string()))?;
                if let Ok(data) = frame.into_data() {
                    if out.len() + data.len() > MAX_RESPONSE {
                        return Err(ClientError::Http("DoH response is too large".to_owned()));
                    }
                    out.extend_from_slice(&data);
                }
            }
            Ok::<Vec<u8>, ClientError>(out)
        })
        .await
        .map_err(|_| ClientError::Timeout)??;
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::net::SocketAddr;
    use std::time::Duration;

    use http_body_util::{BodyExt, Full};
    use hyper::body::{Bytes, Incoming};
    use hyper::client::conn::http2::SendRequest;
    use hyper::server::conn::http2;
    use hyper::service::service_fn;
    use hyper::{Request, Response, StatusCode};
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;

    use super::{CONTENT_TYPE, DNS_MESSAGE, HttpsClient, MAX_RESPONSE};
    use crate::ClientError;

    async fn h2_pair(
        status: StatusCode,
        content_type: Option<&'static str>,
        body: Vec<u8>,
        delay: bool,
    ) -> (SendRequest<Full<Bytes>>, JoinHandle<()>) {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let (sender, connection) = hyper::client::conn::http2::handshake::<_, _, Full<Bytes>>(
            hyper_util::rt::TokioExecutor::new(),
            hyper_util::rt::TokioIo::new(client_io),
        )
        .await
        .expect("client handshake");
        tokio::spawn(async move {
            let _ = connection.await;
        });

        let service = service_fn(move |request: Request<Incoming>| {
            let body = body.clone();
            async move {
                let _ = request.into_body().collect().await;
                if delay {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                let mut response = Response::builder().status(status);
                if let Some(content_type) = content_type {
                    response = response.header(CONTENT_TYPE, content_type);
                }
                Ok::<_, Infallible>(
                    response
                        .body(Full::new(Bytes::from(body)))
                        .expect("build response"),
                )
            }
        });
        let server = tokio::spawn(async move {
            let _ = http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .serve_connection(hyper_util::rt::TokioIo::new(server_io), service)
                .await;
        });
        (sender, server)
    }

    #[tokio::test]
    async fn posts_a_dns_message_and_returns_the_body() {
        let (mut sender, server) = h2_pair(
            StatusCode::OK,
            Some(DNS_MESSAGE),
            b"dns response".to_vec(),
            false,
        )
        .await;
        let client = HttpsClient::try_new(None, true).expect("client");

        let response = client
            .request(
                &mut sender,
                "dns.example",
                "/dns-query",
                &[0xaa, 0xbb],
                Duration::from_secs(2),
            )
            .await
            .expect("response");
        assert_eq!(response, b"dns response");
        server.abort();
    }

    #[tokio::test]
    async fn rejects_bad_responses() {
        let client = HttpsClient::try_new(None, true).expect("client");
        let cases = [
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Some(DNS_MESSAGE),
                vec![1],
                "HTTP 503",
            ),
            (StatusCode::OK, Some("text/plain"), vec![1], "content type"),
            (
                StatusCode::OK,
                Some(DNS_MESSAGE),
                vec![0; MAX_RESPONSE + 1],
                "too large",
            ),
        ];
        for (status, content_type, body, expected) in cases {
            let (mut sender, server) = h2_pair(status, content_type, body, false).await;
            let error = client
                .request(
                    &mut sender,
                    "dns.example",
                    "/dns-query",
                    &[1, 2],
                    Duration::from_secs(2),
                )
                .await
                .expect_err(expected);
            assert!(error.to_string().contains(expected), "{error}");
            server.abort();
        }
    }

    #[tokio::test]
    async fn accepts_a_response_without_a_content_type() {
        let (mut sender, server) = h2_pair(StatusCode::OK, None, vec![7, 8], false).await;
        let client = HttpsClient::try_new(None, true).expect("client");
        let response = client
            .request(
                &mut sender,
                "dns.example",
                "/dns-query",
                &[1],
                Duration::from_secs(2),
            )
            .await
            .expect("response");
        assert_eq!(response, vec![7, 8]);
        server.abort();
    }

    #[tokio::test]
    async fn times_out_a_slow_response() {
        let (mut sender, server) = h2_pair(StatusCode::OK, Some(DNS_MESSAGE), vec![1], true).await;
        let client = HttpsClient::try_new(None, true).expect("client");
        let error = client
            .request(
                &mut sender,
                "dns.example",
                "/dns-query",
                &[1],
                Duration::from_millis(20),
            )
            .await
            .expect_err("timeout");
        assert!(matches!(error, ClientError::Timeout), "{error}");
        drop(sender);
        server.abort();
    }

    #[tokio::test]
    async fn reports_connect_and_server_name_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let closed: SocketAddr = listener.local_addr().expect("address");
        drop(listener);

        let client = HttpsClient::try_new(None, true).expect("client");
        let error = client
            .send_recv(
                closed,
                "dns.example",
                "/dns-query",
                &[1],
                Duration::from_millis(200),
            )
            .await
            .expect_err("connection refused");
        assert!(matches!(error, ClientError::Io(_)), "{error}");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let open: SocketAddr = listener.local_addr().expect("address");
        let handler = tokio::spawn(async move {
            loop {
                let _ = listener.accept().await;
            }
        });
        let error = client
            .send_recv(
                open,
                "bad\0host",
                "/dns-query",
                &[1],
                Duration::from_secs(1),
            )
            .await
            .expect_err("invalid server name");
        assert!(
            error.to_string().contains("invalid HTTPS server name"),
            "{error}"
        );
        handler.abort();
    }
}
