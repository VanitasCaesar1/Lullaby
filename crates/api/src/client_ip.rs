//! Which address a request really came from.
//!
//! Lullaby runs behind a reverse proxy, and the apps' own
//! servers call it on behalf of their users. Every rate limit, alert
//! and audit row keys on the client address, so it is resolved once per request
//! here and nowhere else.
//!
//! Rules, in order:
//!
//! 1. Start from the TCP peer. A peer outside the trusted proxy ranges is the
//!    client, whatever its headers say.
//! 2. From a trusted peer, walk `X-Forwarded-For` right to left, skipping
//!    trusted proxies. The first other address is the client, except that a
//!    Cloudflare edge address hands over to `CF-Connecting-IP`, which only
//!    Cloudflare can set on that hop.
//! 3. A loopback peer without `X-Forwarded-For` (the in-process tests, or a
//!    caller on this host) may state the client with `CF-Connecting-IP` or
//!    `X-Real-IP`. Any other trusted peer without a forwarding chain is itself
//!    the client: a published container port reached through the Docker
//!    gateway must not let a caller pick its address.
//! 4. A BFF server that sends its forwarder key may name its own user with
//!    `X-Lullaby-End-User-IP`. Without the key that header is ignored, so all of
//!    a BFF's users would otherwise share the BFF's address.
//!
//! The result is written to the internal `x-lullaby-client-ip` header after any
//! incoming copy is removed, and the forwarder headers are removed too, so
//! handlers and logs never see a caller-chosen value.
//!
//! Beside it goes `x-lullaby-client-ip-source`, how much the address says about a person
//! ([`IpSource`]). An address that names a server (a BFF on the internal network, a BFF with its
//! key and no end-user address, a chain of our own proxies) must not become a protection counter
//! key: every user of that server would share it (`site/content/docs/operations/protection.mdx`).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue};
use axum::middleware::Next;
use axum::response::Response;
use ipnet::IpNet;
use subtle::ConstantTimeEq;

/// Internal header holding the resolved client address. Never accepted from a caller.
pub const CLIENT_IP_HEADER: &str = lullaby_common::headers::CLIENT_IP;
/// Internal header holding how the client address was derived ([`IpSource`]). Never accepted from
/// a caller.
pub const CLIENT_IP_SOURCE_HEADER: &str = lullaby_common::headers::CLIENT_IP_SOURCE;
/// Header a BFF server sends with its forwarder key.
pub const FORWARDER_KEY_HEADER: &str = lullaby_common::headers::FORWARDER_KEY;
/// Header a BFF server uses to name its user's address.
pub const END_USER_IP_HEADER: &str = lullaby_common::headers::END_USER_IP;

/// Cloudflare's published edge ranges (https://www.cloudflare.com/ips/, read
/// 2026-10-27). `CLOUDFLARE_IP_RANGES` replaces the list when Cloudflare changes it.
const CLOUDFLARE_RANGES: &[&str] = &[
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

/// Loopback and private ranges: the Docker networks a reverse proxy and the
/// BFF containers sit on. `TRUSTED_PROXY_CIDRS` replaces the list.
const DEFAULT_TRUSTED: &[&str] = &[
    "127.0.0.0/8",
    "::1/128",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
];

/// How the client address was derived, and so whether it names a person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpSource {
    /// From the forwarding chain, Cloudflare, a loopback caller's stated address, or a direct
    /// caller from the internet: the address of the client. Attributed.
    Edge,
    /// A BFF with its forwarder key named its user's address. Attributed.
    ForwardedUser,
    /// The TCP peer with no usable forwarding chain: an internal server (or the in-process test
    /// harness). Names a server, not a person.
    Peer,
    /// A BFF with its forwarder key and no end-user address. Names the BFF, not a person.
    ForwarderNoUser,
}

impl IpSource {
    /// The header value.
    pub fn as_str(self) -> &'static str {
        match self {
            IpSource::Edge => "edge",
            IpSource::ForwardedUser => "forwarded_user",
            IpSource::Peer => "peer",
            IpSource::ForwarderNoUser => "forwarder_no_user",
        }
    }

    /// Read a header value; anything unknown is the least trusted source.
    pub fn parse(value: &str) -> Self {
        match value {
            "edge" => IpSource::Edge,
            "forwarded_user" => IpSource::ForwardedUser,
            "forwarder_no_user" => IpSource::ForwarderNoUser,
            _ => IpSource::Peer,
        }
    }

    /// Whether the address names a person, so it may become a protection counter key.
    // Read by the protection recorder wired in with the next commit (6.9).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn is_attributed(self) -> bool {
        matches!(self, IpSource::Edge | IpSource::ForwardedUser)
    }
}

/// A BFF allowed to name its user's address.
#[derive(Clone)]
struct Forwarder {
    name: String,
    key: Vec<u8>,
}

/// The trust settings, read once at start-up.
#[derive(Clone)]
pub struct ClientIpPolicy {
    trusted: Vec<IpNet>,
    cloudflare: Vec<IpNet>,
    forwarders: Vec<Forwarder>,
}

fn parse_ranges(raw: &str) -> Vec<IpNet> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|s| match s.parse::<IpNet>() {
            Ok(net) => Some(net),
            Err(_) => match s.parse::<IpAddr>() {
                Ok(ip) => Some(IpNet::from(ip)),
                Err(_) => {
                    tracing::warn!(range = %s, "Ignoring an address range that does not parse");
                    None
                }
            },
        })
        .collect()
}

fn parse_forwarders(raw: &str) -> Vec<Forwarder> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|entry| {
            let (name, key) = entry.split_once('=')?;
            let (name, key) = (name.trim(), key.trim());
            // A short key is guessable; refuse it rather than trust it.
            if name.is_empty() || key.len() < 32 {
                tracing::warn!(forwarder = %name, "Ignoring a forwarder key shorter than 32 characters");
                return None;
            }
            Some(Forwarder {
                name: name.to_string(),
                key: key.as_bytes().to_vec(),
            })
        })
        .collect()
}

impl ClientIpPolicy {
    /// Policy from `TRUSTED_PROXY_CIDRS`, `CLOUDFLARE_IP_RANGES` and
    /// `TRUSTED_FORWARDER_KEYS` (`name=key,name=key`), with the defaults above.
    pub fn from_env() -> Self {
        let trusted = std::env::var("TRUSTED_PROXY_CIDRS").ok();
        if trusted.as_deref().map(str::trim).unwrap_or("").is_empty() {
            tracing::warn!(
                "TRUSTED_PROXY_CIDRS is unset: every private address is trusted as a proxy. \
                 Set it to the reverse proxy's network."
            );
        }
        let cloudflare = std::env::var("CLOUDFLARE_IP_RANGES").ok();
        let forwarders = std::env::var("TRUSTED_FORWARDER_KEYS").ok();
        Self::new(
            trusted.as_deref(),
            cloudflare.as_deref(),
            forwarders.as_deref(),
        )
    }

    /// Policy from explicit values; `None` means the default.
    pub fn new(trusted: Option<&str>, cloudflare: Option<&str>, forwarders: Option<&str>) -> Self {
        let trusted = match trusted {
            Some(raw) if !raw.trim().is_empty() => parse_ranges(raw),
            _ => parse_ranges(&DEFAULT_TRUSTED.join(",")),
        };
        let cloudflare = match cloudflare {
            Some(raw) if !raw.trim().is_empty() => parse_ranges(raw),
            _ => parse_ranges(&CLOUDFLARE_RANGES.join(",")),
        };
        let forwarders = forwarders.map(parse_forwarders).unwrap_or_default();
        Self {
            trusted,
            cloudflare,
            forwarders,
        }
    }

    fn is_trusted(&self, ip: &IpAddr) -> bool {
        self.trusted.iter().any(|net| net.contains(ip))
    }

    fn is_cloudflare(&self, ip: &IpAddr) -> bool {
        self.cloudflare.iter().any(|net| net.contains(ip))
    }

    /// Name of the forwarder whose key the request carries, if any.
    fn forwarder_for(&self, headers: &HeaderMap) -> Option<&str> {
        let sent = headers.get(FORWARDER_KEY_HEADER)?.as_bytes();
        self.forwarders
            .iter()
            .find(|f| f.key.len() == sent.len() && bool::from(f.key.as_slice().ct_eq(sent)))
            .map(|f| f.name.as_str())
    }

    /// The client address for a request from `peer` with `headers`.
    #[cfg(test)]
    pub fn resolve(&self, peer: Option<IpAddr>, headers: &HeaderMap) -> IpAddr {
        self.resolve_with_source(peer, headers).0
    }

    /// The client address and how it was derived.
    pub fn resolve_with_source(
        &self,
        peer: Option<IpAddr>,
        headers: &HeaderMap,
    ) -> (IpAddr, IpSource) {
        let (network, source) = self.network_client(peer, headers);
        if self.forwarder_for(headers).is_some() {
            return match header_ip(headers, END_USER_IP_HEADER) {
                Some(user) => (user, IpSource::ForwardedUser),
                None => (network, IpSource::ForwarderNoUser),
            };
        }
        (network, source)
    }

    fn network_client(&self, peer: Option<IpAddr>, headers: &HeaderMap) -> (IpAddr, IpSource) {
        // In-process tests have no socket; they stand for a caller on this host.
        let peer = peer.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        if !self.is_trusted(&peer) {
            // Straight from the internet: the peer is the client.
            return (peer, IpSource::Edge);
        }

        let hops: Vec<IpAddr> = headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .filter_map(|s| s.trim().parse::<IpAddr>().ok())
            .collect();

        for hop in hops.iter().rev() {
            if self.is_trusted(hop) {
                continue;
            }
            if self.is_cloudflare(hop) {
                return (
                    header_ip(headers, "cf-connecting-ip").unwrap_or(*hop),
                    IpSource::Edge,
                );
            }
            return (*hop, IpSource::Edge);
        }

        if let Some(first) = hops.first() {
            // Every hop was a trusted proxy: the earliest one is the nearest we know, and it is
            // one of our own servers, so it names no person.
            return (*first, IpSource::Peer);
        }
        if peer.is_loopback() {
            return match header_ip(headers, "cf-connecting-ip")
                .or_else(|| header_ip(headers, "x-real-ip"))
            {
                Some(stated) => (stated, IpSource::Edge),
                None => (peer, IpSource::Peer),
            };
        }
        (peer, IpSource::Peer)
    }
}

fn header_ip(headers: &HeaderMap, name: &str) -> Option<IpAddr> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<IpAddr>().ok())
}

/// Outermost middleware: resolve the client once, publish it as
/// [`CLIENT_IP_HEADER`], and drop the headers a caller must not control.
pub async fn client_ip_middleware(
    State(policy): State<Arc<ClientIpPolicy>>,
    mut request: Request,
    next: Next,
) -> Response {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip());
    let (ip, source) = policy.resolve_with_source(peer, request.headers());
    let headers = request.headers_mut();
    headers.remove(CLIENT_IP_HEADER);
    headers.remove(CLIENT_IP_SOURCE_HEADER);
    headers.remove(FORWARDER_KEY_HEADER);
    headers.remove(END_USER_IP_HEADER);
    if let Ok(value) = HeaderValue::from_str(&ip.to_string()) {
        headers.insert(CLIENT_IP_HEADER, value);
    }
    headers.insert(
        CLIENT_IP_SOURCE_HEADER,
        HeaderValue::from_static(source.as_str()),
    );
    next.run(request).await
}

/// The resolved client address, or an empty string when the middleware did not run.
pub fn from_headers(headers: &HeaderMap) -> String {
    headers
        .get(CLIENT_IP_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .unwrap_or_default()
}

/// How the client address was derived; [`IpSource::Peer`] (unattributed) when the middleware did
/// not run.
// Read by the protection recorder wired in with the next commit (6.9).
#[cfg_attr(not(test), allow(dead_code))]
pub fn source_from_headers(headers: &HeaderMap) -> IpSource {
    headers
        .get(CLIENT_IP_SOURCE_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(IpSource::parse)
        .unwrap_or(IpSource::Peer)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "website-forwarder-key-0123456789abcdef";

    fn policy() -> ClientIpPolicy {
        ClientIpPolicy::new(None, None, Some(&format!("example-website={KEY}")))
    }

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn public_peer_is_the_client_whatever_it_claims() {
        let h = headers(&[
            ("cf-connecting-ip", "1.1.1.1"),
            ("x-real-ip", "2.2.2.2"),
            ("x-forwarded-for", "3.3.3.3"),
        ]);
        assert_eq!(
            policy().resolve(Some(ip("203.0.113.5")), &h),
            ip("203.0.113.5")
        );
    }

    #[test]
    fn cloudflare_through_the_proxy_uses_cf_connecting_ip() {
        // Cloudflare edge -> reverse proxy (172.18.0.2) -> Lullaby.
        let h = headers(&[
            ("x-forwarded-for", "104.23.1.9"),
            ("cf-connecting-ip", "49.36.10.20"),
        ]);
        assert_eq!(
            policy().resolve(Some(ip("172.18.0.2")), &h),
            ip("49.36.10.20")
        );
    }

    #[test]
    fn bypassing_cloudflare_cannot_choose_the_address() {
        // Straight to the VPS: the proxy appends the attacker's real address.
        let h = headers(&[
            ("x-forwarded-for", "9.9.9.9, 198.51.100.77"),
            ("cf-connecting-ip", "9.9.9.9"),
        ]);
        assert_eq!(
            policy().resolve(Some(ip("172.18.0.2")), &h),
            ip("198.51.100.77")
        );
    }

    #[test]
    fn spoofed_left_entries_are_ignored() {
        let h = headers(&[("x-forwarded-for", "6.6.6.6, 104.23.1.9")]);
        // Cloudflare hop without a CF header: the edge address, never 6.6.6.6.
        assert_eq!(policy().resolve(Some(ip("10.0.0.3")), &h), ip("104.23.1.9"));
    }

    #[test]
    fn only_a_loopback_caller_may_state_the_client() {
        let h = headers(&[("x-real-ip", "49.36.10.21")]);
        assert_eq!(
            policy().resolve(Some(ip("127.0.0.1")), &h),
            ip("49.36.10.21")
        );
        assert_eq!(policy().resolve(None, &h), ip("49.36.10.21"));
        assert_eq!(policy().resolve(None, &HeaderMap::new()), ip("127.0.0.1"));
        // A Docker gateway peer with no forwarding chain cannot pick its address.
        assert_eq!(
            policy().resolve(Some(ip("172.17.0.1")), &h),
            ip("172.17.0.1")
        );
    }

    #[test]
    fn forwarder_key_lets_a_bff_name_its_user() {
        let h = headers(&[
            ("x-forwarded-for", "104.23.1.9"),
            ("cf-connecting-ip", "34.93.1.1"),
            (FORWARDER_KEY_HEADER, KEY),
            (END_USER_IP_HEADER, "49.36.10.22"),
        ]);
        assert_eq!(
            policy().resolve(Some(ip("172.18.0.2")), &h),
            ip("49.36.10.22")
        );
    }

    #[test]
    fn wrong_or_missing_key_ignores_the_end_user_header() {
        let wrong = headers(&[
            (
                FORWARDER_KEY_HEADER,
                "not-the-key-but-long-enough-0123456789",
            ),
            (END_USER_IP_HEADER, "49.36.10.22"),
        ]);
        assert_eq!(
            policy().resolve(Some(ip("203.0.113.5")), &wrong),
            ip("203.0.113.5")
        );
        let none = headers(&[(END_USER_IP_HEADER, "49.36.10.22")]);
        assert_eq!(
            policy().resolve(Some(ip("203.0.113.5")), &none),
            ip("203.0.113.5")
        );
    }

    #[test]
    fn short_forwarder_keys_are_refused() {
        let p = ClientIpPolicy::new(None, None, Some("example-website=short"));
        let h = headers(&[
            (FORWARDER_KEY_HEADER, "short"),
            (END_USER_IP_HEADER, "49.36.10.22"),
        ]);
        assert_eq!(p.resolve(Some(ip("203.0.113.5")), &h), ip("203.0.113.5"));
    }

    #[tokio::test]
    async fn middleware_replaces_caller_headers() {
        use axum::{body::Body, routing::get, Router};
        use tower::ServiceExt;

        async fn echo(headers: HeaderMap) -> String {
            format!(
                "{}|{}|{}",
                from_headers(&headers),
                headers.contains_key(FORWARDER_KEY_HEADER),
                headers.contains_key(END_USER_IP_HEADER)
            )
        }
        let app = Router::new()
            .route("/", get(echo))
            .layer(axum::middleware::from_fn_with_state(
                Arc::new(policy()),
                client_ip_middleware,
            ));
        let request = axum::http::Request::builder()
            .uri("/")
            .header(CLIENT_IP_HEADER, "6.6.6.6")
            .header("x-real-ip", "49.36.10.24")
            .header(FORWARDER_KEY_HEADER, KEY)
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            "49.36.10.24|false|false"
        );
    }

    fn source(peer: Option<&str>, h: &HeaderMap) -> (IpAddr, IpSource) {
        policy().resolve_with_source(peer.map(ip), h)
    }

    #[test]
    fn peer_and_forwarder_without_user_are_unattributed() {
        // A BFF on the internal network with no forwarding chain: the peer names a server.
        let (addr, src) = source(Some("172.18.0.9"), &HeaderMap::new());
        assert_eq!((addr, src), (ip("172.18.0.9"), IpSource::Peer));
        assert!(!src.is_attributed());
        // The in-process harness (no socket, no headers) is the same.
        assert_eq!(source(None, &HeaderMap::new()).1, IpSource::Peer);
        // A valid forwarder key with no end-user address names the BFF, not a person.
        let h = headers(&[(FORWARDER_KEY_HEADER, KEY)]);
        let (addr, src) = source(Some("172.18.0.9"), &h);
        assert_eq!((addr, src), (ip("172.18.0.9"), IpSource::ForwarderNoUser));
        assert!(!src.is_attributed());
        // Even when the BFF sits behind the public edge: the key still says "a server".
        let h = headers(&[
            ("x-forwarded-for", "49.36.10.20"),
            (FORWARDER_KEY_HEADER, KEY),
        ]);
        assert_eq!(source(Some("172.18.0.2"), &h).1, IpSource::ForwarderNoUser);
        // A chain made only of our own proxies names no client either.
        let h = headers(&[("x-forwarded-for", "10.0.0.4")]);
        assert_eq!(source(Some("172.18.0.2"), &h).1, IpSource::Peer);
    }

    #[test]
    fn cf_and_forwarded_user_are_attributed() {
        let h = headers(&[
            ("x-forwarded-for", "104.23.1.9"),
            ("cf-connecting-ip", "49.36.10.20"),
        ]);
        let (addr, src) = source(Some("172.18.0.2"), &h);
        assert_eq!((addr, src), (ip("49.36.10.20"), IpSource::Edge));
        assert!(src.is_attributed());
        // A chain that ends at a public address.
        let h = headers(&[("x-forwarded-for", "9.9.9.9, 198.51.100.77")]);
        assert_eq!(
            source(Some("172.18.0.2"), &h),
            (ip("198.51.100.77"), IpSource::Edge)
        );
        // A loopback caller stating the client (the in-process tests).
        let h = headers(&[("x-real-ip", "49.36.10.21")]);
        assert_eq!(source(Some("127.0.0.1"), &h).1, IpSource::Edge);
        assert_eq!(source(None, &h).1, IpSource::Edge);
        // A caller straight from the internet is the client.
        assert_eq!(
            source(Some("203.0.113.5"), &HeaderMap::new()),
            (ip("203.0.113.5"), IpSource::Edge)
        );
        // A BFF with its key and its user's address.
        let h = headers(&[
            (FORWARDER_KEY_HEADER, KEY),
            (END_USER_IP_HEADER, "49.36.10.22"),
        ]);
        assert_eq!(
            source(Some("172.18.0.2"), &h),
            (ip("49.36.10.22"), IpSource::ForwardedUser)
        );
        // A wrong key is no forwarder: the stated user address is ignored.
        let h = headers(&[
            (
                FORWARDER_KEY_HEADER,
                "not-the-key-but-long-enough-0123456789",
            ),
            (END_USER_IP_HEADER, "49.36.10.22"),
        ]);
        assert_eq!(source(Some("172.18.0.2"), &h).1, IpSource::Peer);
    }

    #[test]
    fn source_names_round_trip_and_unknown_is_unattributed() {
        for src in [
            IpSource::Edge,
            IpSource::ForwardedUser,
            IpSource::Peer,
            IpSource::ForwarderNoUser,
        ] {
            assert_eq!(IpSource::parse(src.as_str()), src);
        }
        assert_eq!(IpSource::parse("something-else"), IpSource::Peer);
        assert_eq!(source_from_headers(&HeaderMap::new()), IpSource::Peer);
    }

    #[tokio::test]
    async fn middleware_publishes_the_source_and_drops_a_forged_one() {
        use axum::{body::Body, routing::get, Router};
        use tower::ServiceExt;

        async fn echo(headers: HeaderMap) -> String {
            format!(
                "{}|{}",
                from_headers(&headers),
                source_from_headers(&headers).as_str()
            )
        }
        let app = Router::new()
            .route("/", get(echo))
            .layer(axum::middleware::from_fn_with_state(
                Arc::new(policy()),
                client_ip_middleware,
            ));
        // A caller claims to be an attributed edge address; the middleware overwrites it.
        let request = axum::http::Request::builder()
            .uri("/")
            .header(CLIENT_IP_SOURCE_HEADER, "edge")
            .body(Body::empty())
            .unwrap();
        let body = axum::body::to_bytes(
            app.clone().oneshot(request).await.unwrap().into_body(),
            1024,
        )
        .await
        .unwrap();
        assert_eq!(std::str::from_utf8(&body).unwrap(), "127.0.0.1|peer");
        let request = axum::http::Request::builder()
            .uri("/")
            .header("x-real-ip", "49.36.10.24")
            .body(Body::empty())
            .unwrap();
        let body = axum::body::to_bytes(app.oneshot(request).await.unwrap().into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(std::str::from_utf8(&body).unwrap(), "49.36.10.24|edge");
    }

    #[test]
    fn configured_ranges_replace_the_defaults() {
        let p = ClientIpPolicy::new(Some("100.64.0.0/10"), None, None);
        let h = headers(&[("x-forwarded-for", "49.36.10.23")]);
        // 10.x is no longer trusted, so its chain is ignored.
        assert_eq!(p.resolve(Some(ip("10.0.0.7")), &h), ip("10.0.0.7"));
        assert_eq!(p.resolve(Some(ip("100.64.1.1")), &h), ip("49.36.10.23"));
    }
}
