//! DNS COOKIE support (RFC 7873 / RFC 9018).
//!
//! Outgoing queries carry a client cookie bound to the upstream server
//! address. Responses that echo a different client cookie are rejected, which
//! makes off-path spoofing harder. If the upstream returns a server cookie we
//! remember it and include it in subsequent queries.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use dns_proto::{EDNS_COOKIE, Edns, EdnsOption};
use ring::hmac;

const COOKIE_OPTION_CODE: u16 = 10;
/// Total cookie length we send upstream: 8-byte client part + 8-byte server part.
const SERVER_COOKIE_LEN: usize = 8;
/// Maximum number of upstream server cookies remembered. Each value is at most
/// 32 bytes, so this bounds the jar when a zone rotates nameserver addresses.
const MAX_SERVER_COOKIES: usize = 4096;

/// Issues and validates DNS COOKIEs and remembers server cookies per upstream.
#[derive(Clone)]
pub struct CookieJar {
    key: Arc<hmac::Key>,
    server_cookies: Arc<Mutex<HashMap<SocketAddr, Vec<u8>>>>,
}

impl std::fmt::Debug for CookieJar {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("CookieJar").finish_non_exhaustive()
    }
}

impl CookieJar {
    /// Create a jar using `secret` as the client-cookie HMAC key.
    #[must_use]
    pub fn new(secret: &[u8]) -> Self {
        Self {
            key: Arc::new(hmac::Key::new(hmac::HMAC_SHA256, secret)),
            server_cookies: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn mac(&self, data: &[u8]) -> [u8; 32] {
        let tag = hmac::sign(&self.key, data);
        let mut output = [0u8; 32];
        output.copy_from_slice(tag.as_ref());
        output
    }

    fn ip_bytes(address: IpAddr) -> Vec<u8> {
        match address {
            IpAddr::V4(address) => address.octets().to_vec(),
            IpAddr::V6(address) => address.octets().to_vec(),
        }
    }

    /// Deterministic client cookie for one upstream server.
    #[must_use]
    pub fn client_cookie(&self, server: SocketAddr) -> [u8; 8] {
        let mac = self.mac(&Self::ip_bytes(server.ip()));
        let mut cookie = [0u8; 8];
        cookie.copy_from_slice(&mac[..8]);
        cookie
    }

    /// Build the COOKIE option to include in an outgoing query.
    #[must_use]
    pub fn option_for(&self, server: SocketAddr) -> EdnsOption {
        let mut data = self.client_cookie(server).to_vec();
        if let Ok(cookies) = self.server_cookies.lock()
            && let Some(server_cookie) = cookies.get(&server)
        {
            data.extend_from_slice(server_cookie);
        }
        EdnsOption::Unknown(COOKIE_OPTION_CODE, data)
    }

    /// Validate the COOKIE option in an upstream response.
    ///
    /// Returns `false` when the response contains a cookie whose client part
    /// does not match ours, which means the packet did not answer our query.
    /// It also returns `false` when this server has already issued a server
    /// cookie but the response carries no COOKIE option: RFC 7873 section 5.3
    /// says a server that supports cookies must include one in every response.
    #[must_use]
    pub fn validate_response(&self, server: SocketAddr, edns: Option<&Edns>) -> bool {
        let mut cookies = self.server_cookies.lock().ok();
        let expects_cookie = cookies
            .as_ref()
            .is_some_and(|jar| jar.contains_key(&server));
        let Some(edns) = edns else {
            return !expects_cookie;
        };
        let Some(EdnsOption::Unknown(_, data)) = edns.option(EDNS_COOKIE) else {
            return !expects_cookie;
        };
        // RFC 7873: the option is the 8-byte client cookie alone, or plus a
        // server cookie of 8 to 32 bytes. Anything between is malformed.
        if !(data.len() == 8 || (16..=40).contains(&data.len())) {
            return false;
        }
        if !constant_time_eq(&data[..8], &self.client_cookie(server)) {
            return false;
        }
        if data.len() > 8
            && let Some(cookies) = cookies.as_mut()
        {
            if cookies.len() >= MAX_SERVER_COOKIES
                && !cookies.contains_key(&server)
                && let Some(evicted) = cookies.keys().next().copied()
            {
                // Evict one entry so a zone that keeps rotating nameserver
                // addresses cannot grow the jar without bound.
                cookies.remove(&evicted);
            }
            cookies.insert(server, data[8..].to_vec());
        }
        true
    }

    /// Forget any stored server cookie for `server`.
    ///
    /// Used after a BADCOOKIE reply that carried no usable cookie: the next
    /// query goes out with the client cookie only, prompting the server to
    /// issue a fresh one (RFC 7873 section 5.3).
    pub fn forget_server_cookie(&self, server: SocketAddr) {
        if let Ok(mut cookies) = self.server_cookies.lock() {
            cookies.remove(&server);
        }
    }

    /// Produce a stateless server cookie for a downstream client.
    ///
    /// A request may carry just the 8-byte client cookie or the full
    /// client+server cookie echoed from a previous response. RFC 7873 section
    /// 5.2.2 requires the server to keep answering with a fresh server cookie
    /// in either case, so only the leading client cookie is significant.
    #[must_use]
    pub fn answer_cookie(&self, client: IpAddr, data: &[u8]) -> Option<Vec<u8>> {
        let client_cookie = data.get(..8)?;
        let mut input = Self::ip_bytes(client);
        input.extend_from_slice(client_cookie);
        let mac = self.mac(&input);
        let mut cookie = client_cookie.to_vec();
        cookie.extend_from_slice(&mac[..SERVER_COOKIE_LEN]);
        Some(cookie)
    }

    /// Verify a cookie echoed by a downstream client.
    #[must_use]
    pub fn verify_client_cookie(&self, client: IpAddr, data: &[u8]) -> bool {
        if data.len() != 8 + SERVER_COOKIE_LEN {
            return false;
        }
        let client_cookie = &data[..8];
        let mut input = Self::ip_bytes(client);
        input.extend_from_slice(client_cookie);
        let mac = self.mac(&input);
        constant_time_eq(&data[8..], &mac[..SERVER_COOKIE_LEN])
    }
}

/// Constant-time slice equality for cookie comparisons.
///
/// Length mismatch still returns early; cookie lengths are not secret.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right) {
        diff |= a ^ b;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use dns_proto::{EDNS_COOKIE, Edns, EdnsOption};

    use super::{CookieJar, MAX_SERVER_COOKIES};

    fn server() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 41, 0, 4)), 53)
    }

    #[test]
    fn client_cookie_is_stable_and_server_bound() {
        let jar = CookieJar::new(b"test-secret");
        let first = jar.client_cookie(server());
        let second = jar.client_cookie(server());
        assert_eq!(first, second);

        let other = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(199, 7, 91, 13)), 53);
        assert_ne!(first, jar.client_cookie(other));
    }

    #[test]
    fn rejects_mismatched_client_cookie() {
        let jar = CookieJar::new(b"test-secret");
        let mut edns = Edns::new();
        edns.options_mut()
            .insert(EdnsOption::Unknown(10, vec![0u8; 8]));
        assert!(!jar.validate_response(server(), Some(&edns)));
        assert!(edns.option(EDNS_COOKIE).is_some());
    }

    #[test]
    fn stores_server_cookie() {
        let jar = CookieJar::new(b"test-secret");
        let mut data = jar.client_cookie(server()).to_vec();
        data.extend_from_slice(&[7u8; 8]);
        let mut edns = Edns::new();
        edns.options_mut().insert(EdnsOption::Unknown(10, data));

        assert!(jar.validate_response(server(), Some(&edns)));
        let EdnsOption::Unknown(_, sent) = jar.option_for(server()) else {
            panic!("cookie option expected");
        };
        assert_eq!(sent.len(), 16);
    }

    #[test]
    fn bounds_the_server_cookie_jar() {
        let jar = CookieJar::new(b"test-secret");
        for port in 0..(MAX_SERVER_COOKIES + 16) {
            let server = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), port as u16);
            let mut data = jar.client_cookie(server).to_vec();
            data.extend_from_slice(&[7u8; 8]);
            let mut edns = Edns::new();
            edns.options_mut().insert(EdnsOption::Unknown(10, data));
            assert!(jar.validate_response(server, Some(&edns)));
        }

        let stored = jar.server_cookies.lock().expect("cookie jar").len();
        assert_eq!(stored, MAX_SERVER_COOKIES);
    }

    #[test]
    fn forgetting_a_server_cookie_drops_its_server_part() {
        let jar = CookieJar::new(b"test-secret");
        let mut data = jar.client_cookie(server()).to_vec();
        data.extend_from_slice(&[7u8; 8]);
        let mut edns = Edns::new();
        edns.options_mut().insert(EdnsOption::Unknown(10, data));
        assert!(jar.validate_response(server(), Some(&edns)));
        let EdnsOption::Unknown(_, sent) = jar.option_for(server()) else {
            panic!("cookie option expected");
        };
        assert_eq!(sent.len(), 16);

        jar.forget_server_cookie(server());
        let EdnsOption::Unknown(_, sent) = jar.option_for(server()) else {
            panic!("cookie option expected");
        };
        assert_eq!(sent.len(), 8, "only the client cookie remains");
    }

    #[test]
    fn downstream_cookie_round_trips() {
        let jar = CookieJar::new(b"test-secret");
        let client = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
        let client_cookie = [1u8; 8];
        let answer = jar.answer_cookie(client, &client_cookie).expect("cookie");
        assert!(jar.verify_client_cookie(client, &answer));

        let other_client = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert!(!jar.verify_client_cookie(other_client, &answer));
    }

    #[test]
    fn echoed_client_and_server_cookie_is_renewed() {
        let jar = CookieJar::new(b"test-secret");
        let client = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
        let first = jar.answer_cookie(client, &[1u8; 8]).expect("cookie");
        assert_eq!(first.len(), 16);

        // A client that echoes the whole cookie must still receive a cookie.
        let second = jar
            .answer_cookie(client, &first)
            .expect("echoed cookie is renewed");
        assert_eq!(second.len(), 16);
        assert_eq!(&second[..8], &first[..8]);
        assert!(jar.verify_client_cookie(client, &second));

        // A bare client cookie that is too short is ignored.
        assert!(jar.answer_cookie(client, &[1u8; 4]).is_none());
    }

    #[test]
    fn responses_without_a_cookie_option_are_accepted_until_one_is_issued() {
        let jar = CookieJar::new(b"test-secret");
        assert!(jar.validate_response(server(), None));

        let mut edns = Edns::new();
        edns.options_mut()
            .insert(EdnsOption::Unknown(11, vec![1u8; 16]));
        assert!(jar.validate_response(server(), Some(&edns)));

        let mut data = jar.client_cookie(server()).to_vec();
        data.extend_from_slice(&[7u8; 8]);
        let mut cookie = Edns::new();
        cookie.options_mut().insert(EdnsOption::Unknown(10, data));
        assert!(jar.validate_response(server(), Some(&cookie)));

        // Once the server has issued a cookie, a reply without one cannot be
        // trusted even if its transaction ID was guessed correctly.
        assert!(!jar.validate_response(server(), None));
        assert!(!jar.validate_response(server(), Some(&Edns::new())));
        assert!(!jar.validate_response(server(), Some(&edns)));
    }

    #[test]
    fn rejects_cookie_options_outside_the_allowed_length_range() {
        let jar = CookieJar::new(b"test-secret");
        let client = jar.client_cookie(server());

        for length in [7, 9, 15, 41] {
            let mut data = client.to_vec();
            data.resize(length, 7);
            let mut edns = Edns::new();
            edns.options_mut().insert(EdnsOption::Unknown(10, data));
            assert!(
                !jar.validate_response(server(), Some(&edns)),
                "length {length}"
            );
        }
    }

    #[test]
    fn accepts_the_longest_cookie_and_replaces_a_stored_cookie() {
        let jar = CookieJar::new(b"test-secret");
        let client = jar.client_cookie(server());
        let mut maximum = client.to_vec();
        maximum.extend_from_slice(&[3u8; 32]);
        let mut edns = Edns::new();
        edns.options_mut().insert(EdnsOption::Unknown(10, maximum));

        assert!(jar.validate_response(server(), Some(&edns)));
        let EdnsOption::Unknown(_, sent) = jar.option_for(server()) else {
            panic!("cookie option expected");
        };
        assert_eq!(sent.len(), 40);

        let mut shorter = client.to_vec();
        shorter.extend_from_slice(&[9u8; 8]);
        let mut edns = Edns::new();
        edns.options_mut().insert(EdnsOption::Unknown(10, shorter));
        assert!(jar.validate_response(server(), Some(&edns)));
        let EdnsOption::Unknown(_, sent) = jar.option_for(server()) else {
            panic!("cookie option expected");
        };
        assert_eq!(sent.len(), 16);
        assert_eq!(&sent[8..], &[9u8; 8]);
    }

    #[test]
    fn ipv6_addresses_use_their_own_cookie_inputs() {
        let jar = CookieJar::new(b"test-secret");
        let server = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 53);
        let client = IpAddr::V6(Ipv6Addr::LOCALHOST);

        let cookie = jar.client_cookie(server);
        assert_eq!(cookie, jar.client_cookie(server));
        assert_ne!(
            cookie,
            jar.client_cookie(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                53
            ))
        );

        let answer = jar.answer_cookie(client, &cookie).expect("IPv6 cookie");
        assert!(jar.verify_client_cookie(client, &answer));
    }

    #[test]
    fn client_cookie_verification_rejects_wrong_lengths() {
        let jar = CookieJar::new(b"test-secret");
        let client = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));

        assert!(!jar.verify_client_cookie(client, &[1u8; 8]));
        assert!(!jar.verify_client_cookie(client, &[1u8; 17]));
    }

    #[test]
    fn refreshing_a_known_server_does_not_evict_another_cookie() {
        let jar = CookieJar::new(b"test-secret");
        let known = server();
        let other = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 1);

        for address in [known, other] {
            let mut data = jar.client_cookie(address).to_vec();
            data.extend_from_slice(&[4u8; 8]);
            let mut edns = Edns::new();
            edns.options_mut().insert(EdnsOption::Unknown(10, data));
            assert!(jar.validate_response(address, Some(&edns)));
        }

        let cookies = jar.server_cookies.lock().expect("cookie jar");
        assert_eq!(cookies.len(), 2);
        assert_eq!(cookies.get(&known), Some(&vec![4u8; 8]));
    }
}
