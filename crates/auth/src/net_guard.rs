//! Outbound URL safety for log streams and webhooks.
//!
//! A URL an administrator types makes this service call out with a signed or keyed request, so
//! it must never reach an address inside the network: the metadata service, a database, a
//! neighbour. Three checks hold together, because each covers what the others cannot:
//!
//! 1. [`validate_stream_url`] at write time: `https` only, no credentials, a host, and an IP
//!    literal that [`forbidden_ip`] does not list. (`localhost` is refused by name.)
//! 2. A resolver the HTTP client uses for every connection ([`GuardedResolver`]): it drops every
//!    forbidden address from the answer and fails when none is left, so a hostname that resolves
//!    to a private address, or that changes its answer between the check and the call (DNS
//!    rebinding), cannot connect. It does not matter what the name was when it was saved.
//! 3. [`GuardedClient::post`] at send time: an IP-literal host never reaches the resolver, so its
//!    address is checked there.
//!
//! The client also sets `.no_proxy()` (reqwest reads `HTTP(S)_PROXY` by default, and a proxy
//! resolves names itself and would bypass the resolver) and never follows a redirect (a receiver
//! could bounce the request to an internal address). A failure to build it is an error the caller
//! must treat as fatal: the old `unwrap_or_default()` would have dropped both protections without
//! a word.
//!
//! The webhook client uses the same resolver with `allow_loopback = true`, so a developer can
//! still point a webhook at `http://localhost:3000`; a stream never can.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};

/// The address the cloud metadata service of the DEV hosts answers on (inside the CGNAT range,
/// listed on its own because webhooks have blocked it by name since they shipped).
pub const METADATA_ADDRESS: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 200);

/// True for an address a stream or webhook must not be sent to. `allow_loopback` lets loopback
/// through (webhooks, for local development); nothing else is ever allowed.
///
/// Listed: the unspecified address and `0.0.0.0/8`; loopback (unless allowed); private `10/8`,
/// `172.16/12`, `192.168/16`; link-local `169.254/16` and `fe80::/10`; CGNAT `100.64/10` (with the
/// metadata address); `198.18/15` (benchmarking); `192.0.0.0/24` (IETF protocol assignments) and
/// the documentation blocks `192.0.2/24`, `198.51.100/24`, `203.0.113/24` and `2001:db8::/32`;
/// `240.0.0.0/4` and the broadcast address;
/// multicast; unique-local `fc00::/7` (and the deprecated site-local `fec0::/10`); IPv4-mapped and
/// IPv4-compatible IPv6, judged by the IPv4 address inside (so a documentation address mapped into
/// IPv6 is refused too), the IPv4-translated `::ffff:0:0:0/96`; NAT64 `64:ff9b::/96` (and the
/// local-use `64:ff9b:1::/48`) and 6to4 `2002::/16`, whatever they embed.
pub fn forbidden_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => forbidden_v4(v4, allow_loopback),
        IpAddr::V6(v6) => forbidden_v6(v6, allow_loopback),
    }
}

fn forbidden_v4(ip: Ipv4Addr, allow_loopback: bool) -> bool {
    let [a, b, c, _] = ip.octets();
    if ip.is_loopback() {
        return !allow_loopback;
    }
    a == 0                                   // 0.0.0.0/8, including unspecified
        || a == 10                           // 10/8
        || (a == 172 && (16..=31).contains(&b)) // 172.16/12
        || (a == 192 && b == 168)            // 192.168/16
        || (a == 169 && b == 254)            // link-local
        || (a == 100 && (64..=127).contains(&b)) // CGNAT 100.64/10
        || ip == METADATA_ADDRESS
        || (a == 198 && (18..=19).contains(&b)) // 198.18/15
        || (a == 192 && b == 0 && (c == 0 || c == 2)) // 192.0.0.0/24 (IETF protocol) and 192.0.2/24
        || (a == 198 && b == 51 && c == 100) // 198.51.100/24 (documentation)
        || (a == 203 && b == 0 && c == 113)  // 203.0.113/24 (documentation)
        || a >= 240                          // 240/4 and broadcast
        || ip.is_multicast() // 224/4
}

fn forbidden_v6(ip: Ipv6Addr, allow_loopback: bool) -> bool {
    if ip.is_loopback() {
        return !allow_loopback;
    }
    if ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    let seg = ip.segments();
    if (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
        || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (seg[0] & 0xffc0) == 0xfec0 // fec0::/10 site-local (deprecated)
        || seg[0] == 0x2002 // 6to4
        || (seg[0] == 0x2001 && seg[1] == 0x0db8) // 2001:db8::/32 documentation
        || (seg[..4] == [0, 0, 0, 0] && seg[4] == 0xffff && seg[5] == 0)
    // ::ffff:0:0:0/96, IPv4-translated (SIIT)
    {
        return true;
    }
    // NAT64: the well-known prefix 64:ff9b::/96 and the local-use 64:ff9b:1::/48.
    if seg[0] == 0x0064 && seg[1] == 0xff9b && (seg[2..6] == [0, 0, 0, 0] || seg[2] == 1) {
        return true;
    }
    // IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible (::a.b.c.d): the IPv4 address decides.
    if let Some(v4) = ip.to_ipv4_mapped() {
        return forbidden_v4(v4, allow_loopback);
    }
    if seg[..6] == [0, 0, 0, 0, 0, 0] {
        let [_, _, _, _, _, _, hi, lo] = seg;
        let v4 = Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8);
        return forbidden_v4(v4, allow_loopback);
    }
    false
}

/// A stream's URL must be: at most 2048 characters, `https`, without credentials, with a host,
/// not `localhost` (or a name under it), and, when the host is an IP literal, not an address
/// [`forbidden_ip`] lists (loopback included). A hostname is checked again at every connection by
/// [`GuardedResolver`].
pub fn validate_stream_url(raw: &str) -> Result<(), &'static str> {
    if raw.len() > 2048 {
        return Err("url is too long");
    }
    let url = url::Url::parse(raw).map_err(|_| "url is not valid")?;
    if url.scheme() != "https" {
        return Err("url must use https");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("url must not contain credentials");
    }
    match url.host() {
        None => Err("url needs a host"),
        Some(url::Host::Domain(d)) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            if d == "localhost" || d.ends_with(".localhost") {
                Err("url points at a private or reserved address")
            } else {
                Ok(())
            }
        }
        Some(url::Host::Ipv4(ip)) => literal_ok(IpAddr::V4(ip), false),
        Some(url::Host::Ipv6(ip)) => literal_ok(IpAddr::V6(ip), false),
    }
}

/// The URL without its query and fragment, and whether it had a query. A token may ride in the
/// query, so the console shows the first and says the second. `None` when `raw` is not a URL.
pub fn without_query(raw: &str) -> Option<(String, bool)> {
    let mut url = url::Url::parse(raw).ok()?;
    let had_query = url.query().is_some();
    url.set_query(None);
    url.set_fragment(None);
    Some((url.to_string(), had_query))
}

fn literal_ok(ip: IpAddr, allow_loopback: bool) -> Result<(), &'static str> {
    if forbidden_ip(ip, allow_loopback) {
        Err("url points at a private or reserved address")
    } else {
        Ok(())
    }
}

/// Why a client or a request was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetGuardError {
    /// The URL does not parse or is not `http(s)`.
    BadUrl,
    /// The URL's host is an IP literal that may not be called.
    Forbidden,
    /// The HTTP client or its resolver could not be built. Fatal for the caller.
    Build(String),
}

impl std::fmt::Display for NetGuardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadUrl => f.write_str("url is not valid"),
            Self::Forbidden => f.write_str("url points at a private or reserved address"),
            Self::Build(why) => write!(f, "could not build the HTTP client: {why}"),
        }
    }
}

impl std::error::Error for NetGuardError {}

/// Where a hostname's addresses come from. Production uses [`SystemLookup`]; tests program one.
#[async_trait]
pub trait HostLookup: Send + Sync {
    async fn lookup(&self, host: &str) -> std::io::Result<Vec<IpAddr>>;
}

/// Hickory on the system's DNS configuration (the same dependency `HickoryProbe` uses). The
/// hosts file is read, so `localhost` resolves for webhooks; whatever it says is filtered.
///
/// A host whose DNS configuration hickory cannot read (for example a `resolv.conf` naming a
/// link-local IPv6 nameserver with a zone, `fe80::1%en0`) gets a resolver with no nameserver:
/// the hosts file still answers and every other lookup fails, so an outbound call fails closed
/// instead of the whole process refusing to start (`HickoryProbe` already degrades this way).
pub struct SystemLookup {
    resolver: hickory_resolver::TokioResolver,
}

impl SystemLookup {
    pub fn from_system() -> Result<Self, NetGuardError> {
        let mut builder = match hickory_resolver::Resolver::builder_tokio() {
            Ok(builder) => builder,
            Err(e) => {
                tracing::error!(error = %e, "outbound HTTP: system DNS configuration unreadable; only the hosts file will answer");
                hickory_resolver::Resolver::builder_with_config(
                    hickory_resolver::config::ResolverConfig::from_name_servers(Vec::new()),
                    hickory_resolver::net::runtime::TokioRuntimeProvider::default(),
                )
            }
        };
        let opts = builder.options_mut();
        opts.timeout = Duration::from_secs(5);
        opts.attempts = 2;
        let resolver = builder
            .build()
            .map_err(|e| NetGuardError::Build(format!("DNS resolver: {e}")))?;
        Ok(Self { resolver })
    }
}

#[async_trait]
impl HostLookup for SystemLookup {
    async fn lookup(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        let fqdn = if host.ends_with('.') {
            host.to_string()
        } else {
            format!("{host}.")
        };
        let found = self
            .resolver
            .lookup_ip(fqdn)
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        Ok(found.iter().collect())
    }
}

/// The resolver the clients use: asks a [`HostLookup`], drops every forbidden address and fails
/// when none is left.
pub struct GuardedResolver {
    lookup: Arc<dyn HostLookup>,
    allow_loopback: bool,
}

impl GuardedResolver {
    pub fn new(lookup: Arc<dyn HostLookup>, allow_loopback: bool) -> Self {
        Self {
            lookup,
            allow_loopback,
        }
    }

    /// The allowed addresses of `host`, or an error when the lookup failed or nothing allowed is
    /// left (the error says neither what the name resolved to nor which were dropped).
    pub async fn resolve_allowed(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        let found = self.lookup.lookup(host).await?;
        let allowed: Vec<IpAddr> = found
            .into_iter()
            .filter(|ip| !forbidden_ip(*ip, self.allow_loopback))
            .collect();
        if allowed.is_empty() {
            Err(std::io::Error::other("no allowed address for the host"))
        } else {
            Ok(allowed)
        }
    }
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let lookup = Arc::clone(&self.lookup);
        let allow_loopback = self.allow_loopback;
        Box::pin(async move {
            let resolver = GuardedResolver {
                lookup,
                allow_loopback,
            };
            let allowed = resolver
                .resolve_allowed(name.as_str())
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            // The port is set by the client from the URL.
            let addrs: Addrs = Box::new(
                allowed
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, 0))
                    .collect::<Vec<_>>()
                    .into_iter(),
            );
            Ok(addrs)
        })
    }
}

/// An HTTP client that cannot be pointed at the inside of the network: the guarded resolver, no
/// proxy, no redirects. Requests start with [`GuardedClient::post`], which checks an IP-literal
/// host before anything is sent.
#[derive(Clone)]
pub struct GuardedClient {
    client: reqwest::Client,
    allow_loopback: bool,
}

impl GuardedClient {
    /// The production client: the system resolver. `allow_loopback` is for webhooks only.
    pub fn new(
        allow_loopback: bool,
        timeout: Duration,
        user_agent: &str,
    ) -> Result<Self, NetGuardError> {
        Self::with_lookup(
            Arc::new(SystemLookup::from_system()?),
            allow_loopback,
            timeout,
            user_agent,
        )
    }

    /// The same with a chosen lookup (tests).
    pub fn with_lookup(
        lookup: Arc<dyn HostLookup>,
        allow_loopback: bool,
        timeout: Duration,
        user_agent: &str,
    ) -> Result<Self, NetGuardError> {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .user_agent(user_agent)
            // A proxy resolves names itself, which would bypass the resolver; reqwest reads
            // HTTP(S)_PROXY and ALL_PROXY from the environment unless told not to.
            .no_proxy()
            // A redirect would let a receiver bounce the request to an internal address.
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(GuardedResolver::new(lookup, allow_loopback)))
            .build()
            .map_err(|e| NetGuardError::Build(e.without_url().to_string()))?;
        Ok(Self {
            client,
            allow_loopback,
        })
    }

    /// Start a POST to `url`. Refuses a URL that does not parse, is not `http(s)`, or whose host
    /// is an IP literal [`forbidden_ip`] lists (an IP literal never reaches the resolver, so this
    /// is its only check).
    pub fn post(&self, url: &str) -> Result<reqwest::RequestBuilder, NetGuardError> {
        let parsed = url::Url::parse(url).map_err(|_| NetGuardError::BadUrl)?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(NetGuardError::BadUrl);
        }
        match parsed.host() {
            None => return Err(NetGuardError::BadUrl),
            Some(url::Host::Ipv4(ip)) => literal_ok(IpAddr::V4(ip), self.allow_loopback)
                .map_err(|_| NetGuardError::Forbidden)?,
            Some(url::Host::Ipv6(ip)) => literal_ok(IpAddr::V6(ip), self.allow_loopback)
                .map_err(|_| NetGuardError::Forbidden)?,
            Some(url::Host::Domain(_)) => {}
        }
        Ok(self.client.post(parsed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// A lookup with programmed answers that counts its calls.
    #[derive(Default)]
    struct StubLookup {
        answers: Mutex<HashMap<String, Vec<IpAddr>>>,
        calls: AtomicUsize,
    }

    impl StubLookup {
        fn with(host: &str, ips: &[&str]) -> Arc<Self> {
            let s = Self::default();
            s.answers
                .lock()
                .unwrap()
                .insert(host.to_string(), ips.iter().map(|i| ip(i)).collect());
            Arc::new(s)
        }
    }

    #[async_trait]
    impl HostLookup for StubLookup {
        async fn lookup(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.answers
                .lock()
                .unwrap()
                .get(host)
                .cloned()
                .ok_or_else(|| std::io::Error::other("NXDOMAIN"))
        }
    }

    /// A one-shot-per-connection HTTP server on loopback: answers `status` (with `location` for a
    /// redirect) to every request and counts them. Returns (port, request counter).
    async fn server(status: &'static str, location: Option<String>) -> (u16, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let counter = Arc::clone(&counter);
                let location = location.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let mut seen = Vec::new();
                    while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                        match socket.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => seen.extend_from_slice(&buf[..n]),
                        }
                    }
                    counter.fetch_add(1, Ordering::SeqCst);
                    let extra = location
                        .map(|l| format!("Location: {l}\r\n"))
                        .unwrap_or_default();
                    let reply = format!(
                        "HTTP/1.1 {status}\r\n{extra}Content-Length: 2\r\nConnection: close\r\n\r\nok"
                    );
                    let _ = socket.write_all(reply.as_bytes()).await;
                });
            }
        });
        (port, hits)
    }

    fn client(lookup: Arc<StubLookup>, allow_loopback: bool) -> GuardedClient {
        GuardedClient::with_lookup(
            lookup,
            allow_loopback,
            Duration::from_secs(5),
            "Lullaby-Test/1",
        )
        .unwrap()
    }

    #[test]
    fn private_loopback_http_and_cgnat_urls_refused() {
        for url in [
            "http://example.com/hook",
            "ftp://example.com/",
            "https://localhost/x",
            "https://LOCALHOST./x",
            "https://api.localhost/x",
            "https://127.0.0.1/",
            "https://127.255.255.254/",
            "https://0.0.0.0/",
            "https://0.1.2.3/",
            "https://10.0.0.1/",
            "https://10.255.255.255/",
            "https://172.16.0.1/",
            "https://172.31.255.255/",
            "https://192.168.1.1/",
            "https://169.254.169.254/latest/meta-data",
            "https://100.64.0.1/",
            "https://100.127.255.255/",
            "https://100.100.100.200/",
            "https://198.18.0.1/",
            "https://198.19.255.255/",
            "https://224.0.0.1/",
            "https://240.0.0.1/",
            "https://255.255.255.255/",
            "https://[::1]/",
            "https://[::]/",
            "https://[fe80::1]/",
            "https://[fc00::1]/",
            "https://[fd12:3456::1]/",
            "https://[ff02::1]/",
            "https://[64:ff9b::808:808]/",
            "https://[2002:808:808::1]/",
            // The numeric spellings the URL parser turns into an address.
            "https://2130706433/",
            "https://0x7f000001/",
            "https://0177.0.0.1/",
            "https://127.1/",
            // Credentials, no host, too long.
            "https://user:pass@example.com/",
            "https://user@example.com/",
            "https://",
            "not a url",
            "",
        ] {
            assert!(validate_stream_url(url).is_err(), "{url} should be refused");
        }
        let long = format!("https://example.com/{}", "a".repeat(2100));
        assert!(validate_stream_url(&long).is_err());
        for url in [
            "https://example.com/hook",
            "https://http-intake.logs.datadoghq.com/api/v2/logs",
            "https://splunk.example.org:8088/services/collector/event?channel=1",
            "https://8.8.8.8/",
            "https://[2001:4860:4860::8888]/",
            // Just outside every listed range.
            "https://100.63.255.255/",
            "https://100.128.0.1/",
            "https://172.15.255.255/",
            "https://172.32.0.1/",
            "https://198.17.255.255/",
            "https://198.20.0.1/",
            "https://11.0.0.1/",
            "https://223.255.255.255/",
            "https://169.253.0.1/",
        ] {
            assert_eq!(validate_stream_url(url), Ok(()), "{url} should pass");
        }
    }

    #[test]
    fn without_query_drops_query_and_fragment() {
        assert_eq!(
            without_query("https://h.example.org:8088/p/q?token=secret&a=b#frag"),
            Some(("https://h.example.org:8088/p/q".to_string(), true))
        );
        assert_eq!(
            without_query("https://h.example.org/p"),
            Some(("https://h.example.org/p".to_string(), false))
        );
        assert_eq!(without_query("not a url"), None);
    }

    #[test]
    fn reserved_and_documentation_ranges_are_forbidden() {
        // IANA special-purpose blocks no public host answers on, so a name that resolves into
        // one is not a receiver: the IETF protocol block 192.0.0.0/24, the three IPv4
        // documentation blocks, the IPv6 documentation prefix, and the same inside an IPv4-mapped
        // or IPv4-translated address.
        for reserved in [
            "192.0.0.0",
            "192.0.0.8",
            "192.0.0.170",
            "192.0.0.255",
            "192.0.2.0",
            "192.0.2.55",
            "192.0.2.255",
            "198.51.100.0",
            "198.51.100.7",
            "198.51.100.255",
            "203.0.113.0",
            "203.0.113.9",
            "203.0.113.255",
            "2001:db8::",
            "2001:db8::1",
            "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
            "::ffff:192.0.0.8",
            "::ffff:192.0.2.1",
            "::ffff:198.51.100.1",
            "::ffff:203.0.113.1",
            "::ffff:0:192.0.2.1",
            "::ffff:0:10.0.0.1",
            "::ffff:0.0.0.1",
            "::192.0.2.1",
        ] {
            assert!(forbidden_ip(ip(reserved), false), "{reserved}");
            assert!(
                forbidden_ip(ip(reserved), true),
                "{reserved} (loopback allowed)"
            );
        }
        // The edges of those blocks are ordinary public addresses.
        for fine in [
            "191.255.255.255",
            "192.0.1.1",
            "192.0.3.1",
            "198.51.99.255",
            "198.51.101.1",
            "203.0.112.255",
            "203.0.114.1",
            "2001:db7::1",
            "2001:db9::1",
            "::ffff:8.8.8.8",
        ] {
            assert!(!forbidden_ip(ip(fine), false), "{fine}");
        }
        // And the same through the URL checks.
        for url in [
            "https://192.0.2.1/x",
            "https://198.51.100.1/x",
            "https://203.0.113.1/x",
            "https://192.0.0.8/x",
            "https://[2001:db8::1]/x",
            "https://[::ffff:192.0.2.1]/x",
        ] {
            assert!(validate_stream_url(url).is_err(), "{url}");
        }
    }

    #[test]
    fn forbidden_ip_is_the_one_list() {
        // Loopback is the only thing `allow_loopback` changes.
        for loopback in [
            "127.0.0.1",
            "127.9.9.9",
            "::1",
            "::ffff:127.0.0.1",
            "::127.0.0.1",
        ] {
            assert!(forbidden_ip(ip(loopback), false), "{loopback}");
            assert!(!forbidden_ip(ip(loopback), true), "{loopback} when allowed");
        }
        for always in [
            "10.1.1.1",
            "169.254.1.1",
            "100.100.100.200",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::1",
            "2002::1",
            "fe80::1",
            "fc00::1",
            "0.0.0.0",
            "::",
        ] {
            assert!(forbidden_ip(ip(always), false), "{always}");
            assert!(
                forbidden_ip(ip(always), true),
                "{always} even when loopback is allowed"
            );
        }
        for fine in ["8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:2800:220:1::1"] {
            assert!(!forbidden_ip(ip(fine), false), "{fine}");
        }
    }

    #[test]
    fn ipv4_mapped_ipv6_refused() {
        // Judged by the IPv4 address inside, in both forms.
        for url in [
            "https://[::ffff:10.0.0.1]/",
            "https://[::ffff:a00:1]/",
            "https://[::ffff:127.0.0.1]/",
            "https://[::ffff:7f00:1]/",
            "https://[::ffff:169.254.169.254]/",
            "https://[::ffff:100.100.100.200]/",
            "https://[::ffff:192.168.0.1]/",
            "https://[::10.0.0.1]/",
            "https://[::a00:1]/",
            "https://[::127.0.0.1]/",
            "https://[::100.64.0.1]/",
        ] {
            assert!(validate_stream_url(url).is_err(), "{url}");
        }
        // A public address inside is a public address.
        assert_eq!(validate_stream_url("https://[::ffff:8.8.8.8]/"), Ok(()));
        // NAT64 and 6to4 are refused whatever they embed, even a public IPv4.
        assert!(validate_stream_url("https://[64:ff9b::8.8.8.8]/").is_err());
        assert!(validate_stream_url("https://[2002:808:808::1]/").is_err());
        // The send-time check sees the same, for the webhook client (loopback allowed) too.
        let c = client(Arc::new(StubLookup::default()), true);
        assert!(c.post("https://[::ffff:10.0.0.1]/").is_err());
        assert!(c.post("https://[::ffff:127.0.0.1]/").is_ok());
    }

    #[tokio::test]
    async fn ip_literal_checked_at_send_time() {
        let lookup = Arc::new(StubLookup::default());
        let c = client(Arc::clone(&lookup), false);
        for url in [
            "https://10.0.0.5/x",
            "http://169.254.169.254/latest",
            "https://127.0.0.1/",
            "https://[::1]/",
            "https://[::ffff:10.0.0.1]/",
            "https://100.64.1.1/",
        ] {
            assert_eq!(c.post(url).err(), Some(NetGuardError::Forbidden), "{url}");
        }
        assert_eq!(c.post("nonsense").err(), Some(NetGuardError::BadUrl));
        assert_eq!(
            c.post("ftp://example.com/").err(),
            Some(NetGuardError::BadUrl)
        );
        assert_eq!(
            c.post("file:///etc/passwd").err(),
            Some(NetGuardError::BadUrl)
        );
        // A literal never reaches the resolver, refused or not.
        assert_eq!(lookup.calls.load(Ordering::SeqCst), 0);
        // A hostname passes this check (the resolver judges it at connect time).
        assert!(c.post("https://example.com/").is_ok());
    }

    #[tokio::test]
    async fn resolver_dropping_private_results_fails_delivery() {
        // Every address is private: no connection, the request fails, and the error names no
        // address.
        let lookup = StubLookup::with(
            "evil.example.test",
            &["10.0.0.5", "127.0.0.1", "169.254.169.254"],
        );
        let resolver = GuardedResolver::new(lookup.clone(), false);
        let err = resolver
            .resolve_allowed("evil.example.test")
            .await
            .unwrap_err();
        assert!(!err.to_string().contains("10.0.0.5"), "{err}");

        let (port, hits) = server("200 OK", None).await;
        let c = client(lookup.clone(), false);
        let sent = c
            .post(&format!("http://evil.example.test:{port}/"))
            .unwrap()
            .send()
            .await;
        let e = sent.expect_err("must not connect");
        assert!(e.is_connect(), "{e}");
        assert!(lookup.calls.load(Ordering::SeqCst) >= 1);
        assert_eq!(hits.load(Ordering::SeqCst), 0, "nothing reached the server");

        // A mixed answer keeps only the allowed address.
        let mixed = StubLookup::with(
            "mixed.example.test",
            &["10.0.0.5", "93.184.216.34", "::ffff:10.1.1.1"],
        );
        let kept = GuardedResolver::new(mixed, false)
            .resolve_allowed("mixed.example.test")
            .await
            .unwrap();
        assert_eq!(kept, [ip("93.184.216.34")]);
        // A lookup that fails fails the delivery too.
        assert!(GuardedResolver::new(Arc::new(StubLookup::default()), false)
            .resolve_allowed("nxdomain.example.test")
            .await
            .is_err());
        // The rebinding case: the name answered a public address once and a private one the
        // next time; each connection asks again, so the second is refused.
        let flip = StubLookup::with("flip.example.test", &["93.184.216.34"]);
        let guarded = GuardedResolver::new(flip.clone(), false);
        assert!(guarded.resolve_allowed("flip.example.test").await.is_ok());
        flip.answers
            .lock()
            .unwrap()
            .insert("flip.example.test".to_string(), vec![ip("10.9.9.9")]);
        assert!(guarded.resolve_allowed("flip.example.test").await.is_err());
    }

    #[tokio::test]
    async fn webhook_to_localhost_still_allowed() {
        // T19: the webhook client (loopback allowed) reaches a local receiver by name.
        let (port, hits) = server("200 OK", None).await;
        let lookup = StubLookup::with("hooks.localtest.example", &["127.0.0.1"]);
        let c = client(lookup, true);
        let res = c
            .post(&format!("http://hooks.localtest.example:{port}/hook"))
            .unwrap()
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        // By literal too.
        let res = c
            .post(&format!("http://127.0.0.1:{port}/hook"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
        // The stream client, with the same answers, refuses both.
        let stream = client(
            StubLookup::with("hooks.localtest.example", &["127.0.0.1"]),
            false,
        );
        assert!(stream
            .post(&format!("http://hooks.localtest.example:{port}/hook"))
            .unwrap()
            .send()
            .await
            .is_err());
        assert_eq!(
            stream.post(&format!("http://127.0.0.1:{port}/")).err(),
            Some(NetGuardError::Forbidden)
        );
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn redirect_not_followed() {
        // A receiver that answers 302 to a second server: the answer is the 302 itself and the
        // second server is never contacted.
        let (target_port, target_hits) = server("200 OK", None).await;
        let (port, hits) = server(
            "302 Found",
            Some(format!("http://127.0.0.1:{target_port}/inner")),
        )
        .await;
        let c = client(StubLookup::with("r.example.test", &["127.0.0.1"]), true);
        let res = c
            .post(&format!("http://r.example.test:{port}/"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 302);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(target_hits.load(Ordering::SeqCst), 0);
    }

    /// Serializes the test that sets proxy variables (the environment is process-wide).
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[tokio::test]
    async fn proxy_env_does_not_bypass_filter() {
        // A proxy that records any connection. With the variables set, a client that honoured
        // them would send the request here, and the proxy would resolve the name itself.
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        let proxied = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&proxied);
        tokio::spawn(async move {
            while proxy.accept().await.is_ok() {
                seen.fetch_add(1, Ordering::SeqCst);
            }
        });
        let (port, hits) = server("200 OK", None).await;
        let lookup = StubLookup::with("p.example.test", &["127.0.0.1"]);
        let private = StubLookup::with("private.example.test", &["10.0.0.9"]);

        let vars = [
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
        ];
        let guard = ENV_LOCK.lock().unwrap();
        for v in vars {
            std::env::set_var(v, format!("http://127.0.0.1:{proxy_port}"));
        }
        let allowed = client(lookup, true);
        let filtered = client(private, false);
        for v in vars {
            std::env::remove_var(v);
        }
        drop(guard);

        // Through the guarded client the request goes straight to the server...
        let res = allowed
            .post(&format!("http://p.example.test:{port}/"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        // ...and a name that resolves to a private address still fails, instead of being handed
        // to the proxy.
        let err = filtered
            .post(&format!("http://private.example.test:{port}/"))
            .unwrap()
            .send()
            .await
            .unwrap_err();
        assert!(err.is_connect(), "{err}");
        assert_eq!(
            proxied.load(Ordering::SeqCst),
            0,
            "nothing went to the proxy"
        );
    }

    #[test]
    fn a_client_that_cannot_be_built_is_an_error_not_a_default() {
        // The constructor returns the failure; there is no `unwrap_or_default` path.
        let built = GuardedClient::with_lookup(
            Arc::new(StubLookup::default()),
            false,
            Duration::from_secs(1),
            "Lullaby-Test/1",
        );
        assert!(built.is_ok());
        assert_eq!(
            NetGuardError::Build("x".into()).to_string(),
            "could not build the HTTP client: x"
        );
    }
}
