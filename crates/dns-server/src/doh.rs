//! DNS-over-HTTPS listener (RFC 8484).
//!
//! Supports `POST` with an `application/dns-message` body and `GET` with a
//! base64url-encoded `?dns=` parameter. HTTP/2 is preferred; HTTP/1.1 is
//! accepted as a fallback.

use std::mem::DropGuard;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use data_encoding::BASE64URL_NOPAD;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body, Bytes, Incoming};
use hyper::header::{ALLOW, CACHE_CONTROL, CONTENT_TYPE};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::pipeline::{PipelineHandle, Transport};
use crate::ratelimit::ConnectionLimiter;
use crate::tcp;

const DNS_MESSAGE: &str = "application/dns-message";
const MAX_REQUEST: usize = 65_535;

/// Deadline for reading one HTTP/1.1 request header block. An idle
/// keep-alive connection waiting for its next request is closed when this
/// expires, releasing its permits, without disturbing active requests.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Interval between HTTP/2 keep-alive pings on an idle connection.
const HTTP2_PING_INTERVAL: Duration = Duration::from_secs(20);
/// How long to wait for a keep-alive ping acknowledgement before closing
/// the HTTP/2 connection. Healthy clients answer pings automatically, so
/// active sessions are unaffected.
const HTTP2_PING_TIMEOUT: Duration = Duration::from_secs(20);

pub async fn run(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    endpoint: String,
    pipeline: PipelineHandle,
    shutdown: CancellationToken,
    connections: Arc<Semaphore>,
    per_ip: Arc<ConnectionLimiter>,
) -> std::io::Result<()> {
    let mut backoff = tcp::ACCEPT_BACKOFF_MIN;
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            result = listener.accept() => {
                match result {
                    Ok((stream, client)) => {
                        backoff = tcp::ACCEPT_BACKOFF_MIN;
                        if let Err(err) = stream.set_nodelay(true) {
                            warn!(%err, "failed to set TCP_NODELAY");
                        }
                        let Some(per_ip_permit) = per_ip.try_acquire(client.ip()) else {
                            debug!(%client, "per-IP connection limit reached");
                            continue;
                        };
                        // Share the connection permit pool with the TCP and
                        // DoT listeners: without a cap, an idle-connection
                        // flood grows tasks, sockets, and TLS buffers
                        // unboundedly.
                        let permit = tokio::select! {
                            _ = shutdown.cancelled() => break,
                            permit = Arc::clone(&connections).acquire_owned() => {
                                match permit {
                                    Ok(permit) => permit,
                                    Err(_) => break,
                                }
                            }
                        };
                        let acceptor = acceptor.clone();
                        let pipeline = pipeline.clone();
                        let endpoint = endpoint.clone();
                        tokio::spawn(async move {
                            // Held for the whole connection lifetime, like the
                            // TCP and DoT listeners. Idle connections are
                            // reaped by hyper's own timers below (header-read
                            // deadline for HTTP/1.1, keep-alive pings for
                            // HTTP/2) instead of a blanket timeout that would
                            // also cut healthy active sessions.
                            let _permit = permit;
                            let _per_ip_permit = per_ip_permit;
                            let stream: tokio_rustls::server::TlsStream<TcpStream> =
                                match tokio::time::timeout(
                                    Duration::from_secs(10),
                                    acceptor.accept(stream),
                                )
                                .await
                                {
                                    Ok(Ok(stream)) => stream,
                                    Ok(Err(error)) => {
                                        debug!(%client, %error, "DoH handshake failed");
                                        return;
                                    }
                                    Err(_) => {
                                        debug!(%client, "DoH handshake timed out");
                                        return;
                                    }
                                };

                            let service = hyper::service::service_fn(move |request| {
                                handle(request, pipeline.clone(), client, endpoint.clone())
                            });
                            let mut builder = Builder::new(TokioExecutor::new());
                            // Without a timer, hyper enforces no header-read or
                            // keep-alive deadlines and an idle connection lives
                            // forever. The 10s handshake timeout above only
                            // covers the TLS setup.
                            builder
                                .http1()
                                .timer(TokioTimer::new())
                                .header_read_timeout(HEADER_READ_TIMEOUT);
                            builder
                                .http2()
                                .timer(TokioTimer::new())
                                .keep_alive_interval(HTTP2_PING_INTERVAL)
                                .keep_alive_timeout(HTTP2_PING_TIMEOUT);
                            if let Err(error) = builder
                                .serve_connection(TokioIo::new(stream), service)
                                .await
                            {
                                debug!(%client, %error, "DoH connection closed with an error");
                            }
                        });
                    }
                    Err(error) => {
                        debug!(%error, "DoH accept error");
                        if !tcp::sleep_accept_backoff(&shutdown, &mut backoff).await {
                            break;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

async fn handle(
    request: Request<Incoming>,
    pipeline: PipelineHandle,
    client: SocketAddr,
    endpoint: String,
) -> Result<Response<Full<Bytes>>, !> {
    match handle_inner(request, pipeline, client, &endpoint).await {
        Ok(response) => Ok(response),
        Err(status) => Ok(error_response(status)),
    }
}

async fn handle_inner<B>(
    request: Request<B>,
    pipeline: PipelineHandle,
    client: SocketAddr,
    endpoint: &str,
) -> Result<Response<Full<Bytes>>, StatusCode>
where
    B: Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    if request.uri().path() != endpoint {
        return Err(StatusCode::NOT_FOUND);
    }

    let query = match *request.method() {
        Method::POST => {
            let content_type = request
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default();
            if !is_dns_message(content_type) {
                return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
            }
            Limited::new(request.into_body(), MAX_REQUEST)
                .collect()
                .await
                .map_err(|_| StatusCode::BAD_REQUEST)?
                .to_bytes()
                .to_vec()
        }
        Method::GET => {
            let encoded = request
                .uri()
                .query()
                .and_then(|query| {
                    query.split('&').find_map(|pair| {
                        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
                        (key == "dns").then_some(value)
                    })
                })
                .ok_or(StatusCode::BAD_REQUEST)?;
            let mut decoded = percent_decode(encoded);
            // Base64url padding is optional; strip all trailing '=' (some
            // clients send the full padded form).
            while decoded.last() == Some(&b'=') {
                decoded.pop();
            }
            BASE64URL_NOPAD
                .decode(&decoded)
                .map_err(|_| StatusCode::BAD_REQUEST)?
        }
        _ => return Err(StatusCode::METHOD_NOT_ALLOWED),
    };
    if query.is_empty() || dns_proto::decode(&query).is_err() {
        // Malformed DNS payloads get 400; FORBIDDEN below is reserved for
        // well-formed queries the pipeline silently refuses (ACL, limits).
        return Err(StatusCode::BAD_REQUEST);
    }

    let cancel = CancellationToken::new();
    let _cancel_on_drop = DropGuard::new(cancel.clone(), |token| token.cancel());
    let response = pipeline
        .handle_with_cancel(&query, client, Transport::Https, cancel)
        .await
        .ok_or(StatusCode::FORBIDDEN)?;

    let max_age = dns_proto::decode(&response).ok().map_or(0, |message| {
        let server = &pipeline.config().server;
        dns_cache::response_ttl(
            &message,
            0,
            server.cache_max_ttl,
            server.cache_max_negative_ttl,
        )
        .as_secs()
    });
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, DNS_MESSAGE)
        .header(CACHE_CONTROL, format!("max-age={max_age}"))
        .body(Full::new(Bytes::from(response)))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

fn error_response(status: StatusCode) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = status;
    if status == StatusCode::METHOD_NOT_ALLOWED {
        response
            .headers_mut()
            .insert(ALLOW, "GET, POST".parse().expect("static header value"));
    }
    response
}

fn percent_decode(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && let (Some(high), Some(low)) = (
                bytes.get(index + 1).and_then(|byte| hex(*byte)),
                bytes.get(index + 2).and_then(|byte| hex(*byte)),
            )
        {
            output.push(high * 16 + low);
            index += 3;
            continue;
        }
        output.push(bytes[index]);
        index += 1;
    }
    output
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Whether a `Content-Type` value names the DNS wire-format media type.
///
/// Parameters after `;` are ignored and the media type compares
/// case-insensitively, but the type and subtype must match exactly so a value
/// such as `application/dns-message-extra` is rejected.
fn is_dns_message(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case(DNS_MESSAGE))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    use data_encoding::BASE64URL_NOPAD;
    use dns_config::{Config, ServerConfig};
    use dns_proto::{Message, RData, RecordType, ResponseCode};
    use dns_testutil::query_bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::body::Bytes;
    use hyper::header::{ALLOW, CACHE_CONTROL, CONTENT_TYPE};
    use hyper::{Method, Request, Response, StatusCode};

    use super::{
        DNS_MESSAGE, MAX_REQUEST, error_response, handle_inner, hex, is_dns_message, percent_decode,
    };
    use crate::pipeline::PipelineHandle;

    const ENDPOINT: &str = "/dns-query";

    fn client() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1234)
    }

    fn pipeline() -> PipelineHandle {
        let config = Config {
            local_data: vec!["doh.test. 60 IN A 192.0.2.1".to_owned()],
            ..Config::default()
        };
        config.validate().expect("valid config");
        PipelineHandle::new(Arc::new(config))
    }

    fn request(
        method: Method,
        uri: &str,
        content_type: Option<&str>,
        body: Vec<u8>,
    ) -> Request<Full<Bytes>> {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(content_type) = content_type {
            builder = builder.header(CONTENT_TYPE, content_type);
        }
        builder.body(Full::new(Bytes::from(body))).expect("request")
    }

    fn post(body: Vec<u8>) -> Request<Full<Bytes>> {
        request(Method::POST, ENDPOINT, Some(DNS_MESSAGE), body)
    }

    fn query() -> Vec<u8> {
        query_bytes("doh.test.", RecordType::A)
    }

    fn encoded_query() -> String {
        BASE64URL_NOPAD.encode(&query())
    }

    async fn body(response: Response<Full<Bytes>>) -> Bytes {
        response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
    }

    async fn assert_dns_response(response: Response<Full<Bytes>>) {
        assert_eq!(response.status(), StatusCode::OK);
        let message = Message::from_vec(&body(response).await).expect("decodable response");
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        match &message.answers.first().expect("answer").data {
            RData::A(address) => assert_eq!(address.0, Ipv4Addr::new(192, 0, 2, 1)),
            other => panic!("unexpected record: {other:?}"),
        }
    }

    #[test]
    fn accepts_only_the_dns_message_media_type() {
        assert!(is_dns_message("application/dns-message"));
        assert!(is_dns_message("application/dns-message; charset=utf-8"));
        assert!(is_dns_message("Application/DNS-Message"));
        assert!(!is_dns_message("application/dns-message-extra"));
        assert!(!is_dns_message("application/octet-stream"));
        assert!(!is_dns_message(""));
    }

    #[tokio::test]
    async fn unknown_endpoint_is_not_found() {
        let request = request(Method::POST, "/other", Some(DNS_MESSAGE), query());
        let result = handle_inner(request, pipeline(), client(), ENDPOINT).await;
        assert_eq!(result.expect_err("404"), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn unsupported_method_is_not_allowed() {
        let request = request(Method::DELETE, ENDPOINT, Some(DNS_MESSAGE), query());
        let result = handle_inner(request, pipeline(), client(), ENDPOINT).await;
        assert_eq!(result.expect_err("405"), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn post_requires_the_dns_message_media_type() {
        let missing = request(Method::POST, ENDPOINT, None, query());
        let wrong = request(
            Method::POST,
            ENDPOINT,
            Some("application/octet-stream"),
            query(),
        );
        assert_eq!(
            handle_inner(missing, pipeline(), client(), ENDPOINT)
                .await
                .expect_err("missing content type"),
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
        assert_eq!(
            handle_inner(wrong, pipeline(), client(), ENDPOINT)
                .await
                .expect_err("wrong content type"),
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
    }

    #[tokio::test]
    async fn oversized_post_body_is_bad_request() {
        let request = post(vec![0; MAX_REQUEST + 1]);
        let result = handle_inner(request, pipeline(), client(), ENDPOINT).await;
        assert_eq!(
            result.expect_err("413 mapped to 400"),
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn empty_post_body_is_bad_request() {
        let result = handle_inner(post(Vec::new()), pipeline(), client(), ENDPOINT).await;
        assert_eq!(result.expect_err("empty query"), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn post_answers_with_a_cache_ttl() {
        let response = handle_inner(post(query()), pipeline(), client(), ENDPOINT).await;
        let response = response.expect("successful response");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(CONTENT_TYPE).expect("content type"),
            DNS_MESSAGE
        );
        assert_eq!(
            response
                .headers()
                .get(CACHE_CONTROL)
                .expect("cache control"),
            "max-age=60"
        );
        assert_dns_response(response).await;
    }

    #[tokio::test]
    async fn get_percent_decodes_base64url_query() {
        // Every character is escaped once with upper-case hex and once with
        // lower-case hex, after an unrelated query pair that must be skipped.
        let encoded = encoded_query();
        let parameters = encoded
            .bytes()
            .map(|byte| format!("%{byte:02X}"))
            .collect::<String>();
        let upper_uri = format!("{ENDPOINT}?foo=bar&dns={parameters}");
        let upper = request(Method::GET, &upper_uri, None, Vec::new());
        let lower_parameters = encoded
            .bytes()
            .map(|byte| format!("%{byte:02x}"))
            .collect::<String>();
        let lower_uri = format!("{ENDPOINT}?dns={lower_parameters}");
        let lower = request(Method::GET, &lower_uri, None, Vec::new());

        let response = handle_inner(upper, pipeline(), client(), ENDPOINT)
            .await
            .expect("upper-case escapes");
        assert_dns_response(response).await;
        let response = handle_inner(lower, pipeline(), client(), ENDPOINT)
            .await
            .expect("lower-case escapes");
        assert_dns_response(response).await;
    }

    #[tokio::test]
    async fn get_rejects_invalid_dns_parameters() {
        for uri in [
            format!("{ENDPOINT}?foo=bar"),
            format!("{ENDPOINT}?dns"),
            format!("{ENDPOINT}?dns="),
            format!("{ENDPOINT}?dns=!!!!"),
        ] {
            let request = request(Method::GET, &uri, None, Vec::new());
            let result = handle_inner(request, pipeline(), client(), ENDPOINT).await;
            assert_eq!(result.err(), Some(StatusCode::BAD_REQUEST), "400 for {uri}");
        }
    }

    #[tokio::test]
    async fn dropped_query_is_forbidden() {
        let config = Config {
            server: ServerConfig {
                access_control: vec!["127.0.0.1/32 deny".parse().expect("access rule")],
                ..ServerConfig::default()
            },
            ..Config::default()
        };
        config.validate().expect("valid config");
        let pipeline = PipelineHandle::new(Arc::new(config));
        let result = handle_inner(post(query()), pipeline, client(), ENDPOINT).await;
        assert_eq!(result.expect_err("403"), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn answer_without_a_ttl_has_zero_max_age() {
        let config = Config::default();
        let pipeline = PipelineHandle::new(Arc::new(config));
        let refused = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1234);
        let response = handle_inner(post(query()), pipeline, refused, ENDPOINT)
            .await
            .expect("refused response");
        assert_eq!(
            response
                .headers()
                .get(CACHE_CONTROL)
                .expect("cache control"),
            "max-age=0"
        );
        let message = Message::from_vec(&body(response).await).expect("decodable response");
        assert_eq!(message.metadata.response_code, ResponseCode::Refused);
    }

    #[test]
    fn error_response_adds_allow_only_for_method_not_allowed() {
        let response = error_response(StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(response.headers().get(ALLOW).expect("allow"), "GET, POST");

        let response = error_response(StatusCode::BAD_REQUEST);
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(!response.headers().contains_key(ALLOW));
    }

    #[test]
    fn percent_decode_handles_valid_and_invalid_escapes() {
        assert_eq!(percent_decode(""), b"");
        assert_eq!(percent_decode("plain"), b"plain");
        assert_eq!(percent_decode("%41%6a%7A"), b"Ajz");
        assert_eq!(percent_decode("a%2Cb"), b"a,b");
        assert_eq!(percent_decode("%A"), b"%A");
        assert_eq!(percent_decode("%GG"), b"%GG");
        assert_eq!(percent_decode("%"), b"%");
    }

    #[test]
    fn hex_decodes_both_cases_and_rejects_other_bytes() {
        assert_eq!(hex(b'0'), Some(0));
        assert_eq!(hex(b'9'), Some(9));
        assert_eq!(hex(b'a'), Some(10));
        assert_eq!(hex(b'f'), Some(15));
        assert_eq!(hex(b'A'), Some(10));
        assert_eq!(hex(b'F'), Some(15));
        assert_eq!(hex(b'g'), None);
        assert_eq!(hex(b'/'), None);
    }
}
