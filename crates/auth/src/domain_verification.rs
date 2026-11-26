//! Organization domain verification: proof that an organization controls a domain.
//!
//! SAML sign-in, auto-join by e-mail domain and invitations admit a user only when the e-mail
//! domain is verified for the organization, so this is a trust boundary: a wrong "verified"
//! lets one organization admit (or take over) another company's staff.
//!
//! An organization adds a domain and gets a random token. It then proves control by one of
//! three methods (the strings below are also what `add_domain` tells the admin to publish):
//!
//! * `DnsText`: a TXT record at `_lullaby-verification.{domain}` whose value is the token.
//! * `DnsCname`: a CNAME at `_lullaby-verification.{domain}` pointing to
//!   `{token}.{zone}`, where the zone is the operator's `[domain_verification] cname_zone`. With
//!   no zone configured the method is unavailable (the API refuses it, and a row that has it
//!   never verifies).
//! * `HttpFile`: `https://{domain}/.well-known/lullaby-verification.txt` whose body is the token.
//!
//! Lookups go through the [`DomainProbe`] trait so handler tests can fake the network.
//! [`HickoryProbe`] is the real one. Its HTTP fetch follows the same SSRF rule as the SAML
//! metadata fetch (`saml::fetch_metadata`): resolve first, refuse any non-public address, pin
//! the request to the address that was checked, no redirects.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use hickory_resolver::config::ResolveHosts;
use hickory_resolver::net::NetError;
use hickory_resolver::proto::rr::{RData, RecordType};
use hickory_resolver::{Resolver, TokioResolver};
use lullaby_common::{DomainVerification, VerificationMethod};
use subtle::ConstantTimeEq;

use crate::saml::{check_metadata_url, is_public_ip};

/// Label under the domain where the TXT or CNAME record lives.
pub const RECORD_LABEL: &str = "_lullaby-verification";
/// Path of the verification file on the domain's own web server.
pub const HTTP_FILE_PATH: &str = "/.well-known/lullaby-verification.txt";

/// One DNS lookup, all attempts included.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
/// One attempt against one name server; with three attempts the 5 s lookup budget still wins.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_ATTEMPTS: usize = 3;
/// A fresh answer matters more than a cached one: the admin has just edited the zone.
const MAX_CACHE_TTL: Duration = Duration::from_secs(5);
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
/// The token is 43 characters; anything beyond this is not our file.
const MAX_HTTP_BYTES: usize = 4 * 1024;
const MAX_DOMAIN_LEN: usize = 253;

/// Mailbox providers: nobody owns these domains, and an organization verifying one would admit
/// every account on it.
const MAILBOX_PROVIDERS: &[&str] = &[
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "yahoo.com",
    "icloud.com",
    "proton.me",
    "protonmail.com",
    "rediffmail.com",
];

// ── Probe ───────────────────────────────────────────────────────────────────────

/// Why a lookup gave no answer. Carries no resolver or network text: it can reach a log line
/// but never a response body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProbeError {
    /// The name does not exist (NXDOMAIN).
    #[error("name does not exist")]
    NxDomain,
    #[error("lookup timed out")]
    Timeout,
    /// Server failure, refused address, unreadable body, oversized file and so on.
    #[error("lookup failed")]
    Other,
}

/// What `check` needs from the outside world. Names are fully formed by the caller
/// (`_lullaby-verification.example.com`).
#[async_trait::async_trait]
pub trait DomainProbe: Send + Sync {
    /// Every TXT value at `name`, the character strings of one record joined. Empty when the
    /// name exists but has no TXT record.
    async fn txt(&self, name: &str) -> Result<Vec<String>, ProbeError>;
    /// The CNAME target at `name` (not followed), `None` when there is none.
    async fn cname(&self, name: &str) -> Result<Option<String>, ProbeError>;
    /// The trimmed body of `https://{domain}/.well-known/lullaby-verification.txt`; `None` when
    /// the server answers with anything but success (404, a redirect, ...).
    async fn http_file(&self, domain: &str) -> Result<Option<String>, ProbeError>;
}

/// The production probe: hickory resolver on the system configuration for DNS, reqwest for the
/// file.
pub struct HickoryProbe {
    /// `None` when the system DNS configuration could not be read: every DNS lookup then fails
    /// with `ProbeError::Other` (and the service still boots).
    resolver: Option<TokioResolver>,
}

impl HickoryProbe {
    pub fn from_system() -> Self {
        let resolver = match Resolver::builder_tokio() {
            Ok(mut builder) => {
                let opts = builder.options_mut();
                opts.timeout = ATTEMPT_TIMEOUT;
                opts.attempts = MAX_ATTEMPTS;
                opts.use_hosts_file = ResolveHosts::Never;
                opts.positive_max_ttl = Some(MAX_CACHE_TTL);
                opts.negative_max_ttl = Some(MAX_CACHE_TTL);
                match builder.build() {
                    Ok(resolver) => Some(resolver),
                    Err(e) => {
                        tracing::error!(error = %e, "domain verification: DNS resolver did not build");
                        None
                    }
                }
            }
            Err(e) => {
                tracing::error!(error = %e, "domain verification: system DNS configuration unreadable");
                None
            }
        };
        Self { resolver }
    }

    async fn lookup(&self, name: &str, record_type: RecordType) -> Result<Vec<RData>, ProbeError> {
        let resolver = self.resolver.as_ref().ok_or(ProbeError::Other)?;
        // Fully qualified: no search-domain expansion of the admin's input.
        let fqdn = if name.ends_with('.') {
            name.to_string()
        } else {
            format!("{name}.")
        };
        let lookup = tokio::time::timeout(LOOKUP_TIMEOUT, resolver.lookup(fqdn, record_type))
            .await
            .map_err(|_| ProbeError::Timeout)?;
        match lookup {
            Ok(found) => Ok(found
                .answers()
                .iter()
                .map(|record| record.data.clone())
                .collect()),
            // The name exists but holds no record of this type (NOERROR, no data).
            Err(e) if e.is_no_records_found() && !e.is_nx_domain() => Ok(Vec::new()),
            Err(e) => Err(classify(&e)),
        }
    }
}

/// `Ok(empty)` is for "name exists, no such record", so only NXDOMAIN is an error of that kind.
fn classify(e: &NetError) -> ProbeError {
    if e.is_nx_domain() {
        ProbeError::NxDomain
    } else if matches!(e, NetError::Timeout) {
        ProbeError::Timeout
    } else {
        ProbeError::Other
    }
}

#[async_trait::async_trait]
impl DomainProbe for HickoryProbe {
    async fn txt(&self, name: &str) -> Result<Vec<String>, ProbeError> {
        let rdata = self.lookup(name, RecordType::TXT).await?;
        Ok(rdata
            .into_iter()
            .filter_map(|data| match data {
                RData::TXT(txt) => Some(
                    txt.txt_data
                        .iter()
                        .map(|part| String::from_utf8_lossy(part).into_owned())
                        .collect::<String>(),
                ),
                _ => None,
            })
            .collect())
    }

    async fn cname(&self, name: &str) -> Result<Option<String>, ProbeError> {
        let rdata = self.lookup(name, RecordType::CNAME).await?;
        Ok(rdata.into_iter().find_map(|data| match data {
            RData::CNAME(cname) => Some(cname.0.to_ascii()),
            _ => None,
        }))
    }

    async fn http_file(&self, domain: &str) -> Result<Option<String>, ProbeError> {
        tokio::time::timeout(HTTP_TIMEOUT, fetch_file(domain))
            .await
            .map_err(|_| ProbeError::Timeout)?
    }
}

/// `https://{domain}/.well-known/lullaby-verification.txt`, fetched the way metadata is: every
/// address the host resolves to must be public, the request is pinned to one of them, no
/// redirects, at most 4 KiB, 10 seconds. No proxy either: a proxy would reach what the pin
/// forbids.
async fn fetch_file(domain: &str) -> Result<Option<String>, ProbeError> {
    let url = check_metadata_url(&format!("https://{domain}{HTTP_FILE_PATH}"))
        .map_err(|_| ProbeError::Other)?;
    let host = match url.host() {
        Some(url::Host::Domain(host)) => host.to_string(),
        // `check_metadata_url` lets a public IP literal through; a domain is never one.
        _ => return Err(ProbeError::Other),
    };
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        LOOKUP_TIMEOUT,
        tokio::net::lookup_host((host.as_str(), 443)),
    )
    .await
    .map_err(|_| ProbeError::Timeout)?
    .map_err(|_| ProbeError::Other)?
    .collect();
    let first = pinned_address(&addrs).ok_or(ProbeError::Other)?;
    let client = reqwest::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .no_proxy()
        .user_agent("Lullaby-DomainVerify/1")
        .resolve(&host, first)
        .build()
        .map_err(|_| ProbeError::Other)?;
    let mut response = client.get(url).send().await.map_err(|e| {
        if e.is_timeout() {
            ProbeError::Timeout
        } else {
            ProbeError::Other
        }
    })?;
    let status = response.status();
    if status.is_server_error() {
        return Err(ProbeError::Other);
    }
    if !status.is_success() {
        return Ok(None);
    }
    if response
        .content_length()
        .is_some_and(|n| n > MAX_HTTP_BYTES as u64)
    {
        return Err(ProbeError::Other);
    }
    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| ProbeError::Other)? {
        if body.len() + chunk.len() > MAX_HTTP_BYTES {
            return Err(ProbeError::Other);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(String::from_utf8_lossy(&body).trim().to_string()))
}

/// The address to pin to, or `None` when the host resolved to nothing or to any address that
/// is not public (one private answer among public ones is still a refusal).
fn pinned_address(addrs: &[SocketAddr]) -> Option<SocketAddr> {
    if addrs.is_empty() || addrs.iter().any(|a| !is_public_ip(a.ip())) {
        return None;
    }
    addrs.first().copied()
}

// ── Check ───────────────────────────────────────────────────────────────────────

/// What a probe found, compared with the stored token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Verified,
    /// Nothing to compare: no such name, record or file. `found` counts what the probe
    /// returned (0 here today; kept so a caller can tell "empty" from "filtered").
    NotFound {
        found: usize,
    },
    /// Something is published, but it is not this organization's token.
    Mismatch,
}

/// `_lullaby-verification.{domain}`: where the TXT and CNAME records go.
pub fn record_name(domain: &str) -> String {
    format!("{RECORD_LABEL}.{domain}")
}

/// `{token}.{zone}`: the CNAME target.
pub fn cname_target(token: &str, zone: &str) -> String {
    format!("{token}.{zone}")
}

/// `https://{domain}/.well-known/lullaby-verification.txt`.
pub fn http_file_url(domain: &str) -> String {
    format!("https://{domain}{HTTP_FILE_PATH}")
}

/// The sentence shown to the admin: exactly what to publish. `cname_zone` is the configured
/// zone of CNAME targets (`None`: the CNAME method is unavailable).
pub fn instructions(
    method: &VerificationMethod,
    domain: &str,
    token: &str,
    cname_zone: Option<&str>,
) -> String {
    match method {
        VerificationMethod::DnsText => {
            format!("Add TXT record: {} = {}", record_name(domain), token)
        }
        VerificationMethod::DnsCname => match cname_zone {
            Some(zone) => format!(
                "Add CNAME: {} -> {}",
                record_name(domain),
                cname_target(token, zone)
            ),
            None => "CNAME verification is not available on this server: use a TXT record or a \
                     file instead"
                .to_string(),
        },
        VerificationMethod::HttpFile => format!(
            "Create file: {} with content: {}",
            http_file_url(domain),
            token
        ),
    }
}

/// Constant-time equality of two strings (different lengths are simply unequal).
fn same(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// Compare what is published with the token of `v`.
///
/// `Err` is a probe that could not answer (timeout, resolver failure); a name that does not
/// exist is an answer (`NotFound`). A CNAME row with no `cname_zone` configured is a `Mismatch`
/// without a lookup: no target can be right.
pub async fn check(
    probe: &dyn DomainProbe,
    v: &DomainVerification,
    cname_zone: Option<&str>,
) -> Result<Outcome, ProbeError> {
    let token = v.verification_token.as_str();
    match v.verification_method {
        VerificationMethod::DnsText => match probe.txt(&record_name(&v.domain)).await {
            Ok(values) => Ok(compare_txt(&values, token)),
            Err(ProbeError::NxDomain) => Ok(Outcome::NotFound { found: 0 }),
            Err(e) => Err(e),
        },
        VerificationMethod::DnsCname => match cname_zone {
            None => Ok(Outcome::Mismatch),
            Some(zone) => match probe.cname(&record_name(&v.domain)).await {
                Ok(Some(target)) => {
                    // DNS names are case-insensitive and carry a trailing dot.
                    let got = target.trim().trim_end_matches('.').to_ascii_lowercase();
                    let want = cname_target(token, zone).to_ascii_lowercase();
                    Ok(if same(&got, &want) {
                        Outcome::Verified
                    } else {
                        Outcome::Mismatch
                    })
                }
                Ok(None) | Err(ProbeError::NxDomain) => Ok(Outcome::NotFound { found: 0 }),
                Err(e) => Err(e),
            },
        },
        VerificationMethod::HttpFile => match probe.http_file(&v.domain).await? {
            Some(body) if same(body.trim(), token) => Ok(Outcome::Verified),
            Some(_) => Ok(Outcome::Mismatch),
            None => Ok(Outcome::NotFound { found: 0 }),
        },
    }
}

fn compare_txt(values: &[String], token: &str) -> Outcome {
    if values.is_empty() {
        return Outcome::NotFound { found: 0 };
    }
    // No early exit: every value is compared.
    let mut hit = false;
    for value in values {
        hit |= same(value.trim(), token);
    }
    if hit {
        Outcome::Verified
    } else {
        Outcome::Mismatch
    }
}

// ── Domain names ────────────────────────────────────────────────────────────────

/// Why a domain was refused. Each maps to a client-safe sentence in the handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DomainError {
    /// Not a host name (empty, too long, bad characters, an IP address, ...).
    #[error("not a valid domain name")]
    Invalid,
    /// A public suffix, a bare TLD or a single label: nobody can own it.
    #[error("not a registrable domain")]
    NotRegistrable,
    /// A shared mailbox provider.
    #[error("shared mailbox provider")]
    MailboxProvider,
}

/// Lower-case, trim, convert to ASCII (IDNA) and refuse what an organization cannot own.
///
/// A subdomain of a registrable domain (`hr.example.co.uk`) is accepted: the e-mail domain
/// has to match exactly, so verifying it admits only addresses on it.
pub fn normalize_domain(raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_DOMAIN_LEN * 2 {
        return Err(DomainError::Invalid);
    }
    let trimmed = trimmed.trim_end_matches('.').to_lowercase();
    let ascii = idna::domain_to_ascii_strict(&trimmed).map_err(|_| DomainError::Invalid)?;
    if ascii.is_empty()
        || ascii.len() > MAX_DOMAIN_LEN
        || ascii.parse::<IpAddr>().is_ok()
        || ascii.split('.').any(str::is_empty)
    {
        return Err(DomainError::Invalid);
    }
    // A numeric last label is how legacy IPv4 spellings ("127.1") look; no TLD is numeric.
    if ascii
        .rsplit('.')
        .next()
        .is_some_and(|tld| tld.chars().all(|c| c.is_ascii_digit()))
    {
        return Err(DomainError::Invalid);
    }
    if !ascii.contains('.') {
        return Err(DomainError::NotRegistrable);
    }
    // `psl::domain` is `None` when the whole name is a public suffix (`com`, `co.uk`,
    // `github.io`): there is no registrable part to own.
    let Some(registrable) = psl::domain(ascii.as_bytes()) else {
        return Err(DomainError::NotRegistrable);
    };
    let registrable =
        std::str::from_utf8(registrable.as_bytes()).map_err(|_| DomainError::Invalid)?;
    if MAILBOX_PROVIDERS.contains(&registrable) {
        return Err(DomainError::MailboxProvider);
    }
    Ok(ascii)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::sync::Mutex;
    use uuid::Uuid;

    /// The operator's CNAME zone in these tests.
    const ZONE: &str = "verify.example.test";

    /// Answers programmed per test; records the names it was asked.
    #[derive(Default)]
    struct Fake {
        txt: Mutex<Option<Result<Vec<String>, ProbeError>>>,
        cname: Mutex<Option<Result<Option<String>, ProbeError>>>,
        http: Mutex<Option<Result<Option<String>, ProbeError>>>,
        asked: Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl DomainProbe for Fake {
        async fn txt(&self, name: &str) -> Result<Vec<String>, ProbeError> {
            self.asked.lock().unwrap().push(name.to_string());
            self.txt
                .lock()
                .unwrap()
                .clone()
                .unwrap_or(Err(ProbeError::NxDomain))
        }
        async fn cname(&self, name: &str) -> Result<Option<String>, ProbeError> {
            self.asked.lock().unwrap().push(name.to_string());
            self.cname
                .lock()
                .unwrap()
                .clone()
                .unwrap_or(Err(ProbeError::NxDomain))
        }
        async fn http_file(&self, domain: &str) -> Result<Option<String>, ProbeError> {
            self.asked.lock().unwrap().push(domain.to_string());
            self.http.lock().unwrap().clone().unwrap_or(Ok(None))
        }
    }

    fn row(method: VerificationMethod) -> DomainVerification {
        DomainVerification {
            id: Uuid::new_v4(),
            organization_id: Uuid::new_v4(),
            domain: "corp.example.com".to_string(),
            verification_method: method,
            verification_token: "Tok-en_123".to_string(),
            verified: false,
            verified_at: None,
            created_at: Utc::now(),
        }
    }

    #[tokio::test]
    async fn txt_is_checked_at_the_verification_label() {
        let fake = Fake::default();
        *fake.txt.lock().unwrap() = Some(Ok(vec!["v=spf1 -all".into(), " Tok-en_123 ".into()]));
        let v = row(VerificationMethod::DnsText);
        assert_eq!(check(&fake, &v, Some(ZONE)).await, Ok(Outcome::Verified));
        assert_eq!(
            fake.asked.lock().unwrap().as_slice(),
            ["_lullaby-verification.corp.example.com"]
        );

        *fake.txt.lock().unwrap() = Some(Ok(vec!["tok-en_123".into()])); // token is case-sensitive
        assert_eq!(check(&fake, &v, Some(ZONE)).await, Ok(Outcome::Mismatch));
        *fake.txt.lock().unwrap() = Some(Ok(vec![]));
        assert_eq!(
            check(&fake, &v, Some(ZONE)).await,
            Ok(Outcome::NotFound { found: 0 })
        );
        *fake.txt.lock().unwrap() = Some(Err(ProbeError::NxDomain));
        assert_eq!(
            check(&fake, &v, Some(ZONE)).await,
            Ok(Outcome::NotFound { found: 0 })
        );
        *fake.txt.lock().unwrap() = Some(Err(ProbeError::Timeout));
        assert_eq!(check(&fake, &v, Some(ZONE)).await, Err(ProbeError::Timeout));
    }

    #[tokio::test]
    async fn cname_target_ignores_case_and_the_trailing_dot_but_nothing_else() {
        let fake = Fake::default();
        let v = row(VerificationMethod::DnsCname);
        for good in [
            "Tok-en_123.verify.example.test.",
            "tok-en_123.VERIFY.example.test",
        ] {
            *fake.cname.lock().unwrap() = Some(Ok(Some(good.into())));
            assert_eq!(
                check(&fake, &v, Some(ZONE)).await,
                Ok(Outcome::Verified),
                "{good}"
            );
        }
        for bad in [
            "Tok-en_123.verify.example.test.evil.test.",
            "other.verify.example.test.",
            "Tok-en_123.verify.example.com.",
        ] {
            *fake.cname.lock().unwrap() = Some(Ok(Some(bad.into())));
            assert_eq!(
                check(&fake, &v, Some(ZONE)).await,
                Ok(Outcome::Mismatch),
                "{bad}"
            );
        }
        *fake.cname.lock().unwrap() = Some(Ok(None));
        assert_eq!(
            check(&fake, &v, Some(ZONE)).await,
            Ok(Outcome::NotFound { found: 0 })
        );
        *fake.cname.lock().unwrap() = Some(Err(ProbeError::Other));
        assert_eq!(check(&fake, &v, Some(ZONE)).await, Err(ProbeError::Other));
    }

    #[tokio::test]
    async fn with_no_zone_a_cname_row_never_verifies_and_nothing_is_looked_up() {
        let fake = Fake::default();
        let v = row(VerificationMethod::DnsCname);
        *fake.cname.lock().unwrap() = Some(Ok(Some("Tok-en_123.verify.example.test.".into())));
        assert_eq!(check(&fake, &v, None).await, Ok(Outcome::Mismatch));
        assert!(fake.asked.lock().unwrap().is_empty());
        assert_eq!(
            instructions(&VerificationMethod::DnsCname, "a.example.com", "T", None),
            "CNAME verification is not available on this server: use a TXT record or a file instead"
        );
    }

    #[tokio::test]
    async fn http_file_body_must_equal_the_token() {
        let fake = Fake::default();
        let v = row(VerificationMethod::HttpFile);
        *fake.http.lock().unwrap() = Some(Ok(Some("Tok-en_123".into())));
        assert_eq!(check(&fake, &v, Some(ZONE)).await, Ok(Outcome::Verified));
        assert_eq!(fake.asked.lock().unwrap().as_slice(), ["corp.example.com"]);
        *fake.http.lock().unwrap() = Some(Ok(Some("Tok-en_123 and more".into())));
        assert_eq!(check(&fake, &v, Some(ZONE)).await, Ok(Outcome::Mismatch));
        *fake.http.lock().unwrap() = Some(Ok(None));
        assert_eq!(
            check(&fake, &v, Some(ZONE)).await,
            Ok(Outcome::NotFound { found: 0 })
        );
        *fake.http.lock().unwrap() = Some(Err(ProbeError::Timeout));
        assert_eq!(check(&fake, &v, Some(ZONE)).await, Err(ProbeError::Timeout));
    }

    #[test]
    fn instructions_name_the_exact_record() {
        assert_eq!(
            instructions(
                &VerificationMethod::DnsText,
                "a.example.com",
                "T",
                Some(ZONE)
            ),
            "Add TXT record: _lullaby-verification.a.example.com = T"
        );
        assert_eq!(
            instructions(
                &VerificationMethod::DnsCname,
                "a.example.com",
                "T",
                Some(ZONE)
            ),
            "Add CNAME: _lullaby-verification.a.example.com -> T.verify.example.test"
        );
        assert_eq!(
            instructions(&VerificationMethod::HttpFile, "a.example.com", "T", Some(ZONE)),
            "Create file: https://a.example.com/.well-known/lullaby-verification.txt with content: T"
        );
    }

    #[test]
    fn domains_are_normalized_and_the_unownable_refused() {
        assert_eq!(
            normalize_domain("  Corp.Example.COM. ").unwrap(),
            "corp.example.com"
        );
        assert_eq!(
            normalize_domain("bücher.example.org").unwrap(),
            "xn--bcher-kva.example.org"
        );
        assert_eq!(
            normalize_domain("hr.example.co.uk").unwrap(),
            "hr.example.co.uk"
        );
        assert_eq!(
            normalize_domain("d1.example.invalid").unwrap(),
            "d1.example.invalid"
        );
        for bare in ["com", "co.uk", "github.io", "localhost", "in"] {
            assert_eq!(
                normalize_domain(bare),
                Err(DomainError::NotRegistrable),
                "{bare}"
            );
        }
        for provider in [
            "gmail.com",
            "Gmail.com",
            "mail.gmail.com",
            "rediffmail.com",
            "proton.me",
        ] {
            assert_eq!(
                normalize_domain(provider),
                Err(DomainError::MailboxProvider),
                "{provider}"
            );
        }
        for bad in [
            "",
            " ",
            "a..com",
            "ex ample.com",
            "a@b.com",
            "https://a.com",
            "a.com/x",
            "127.0.0.1",
            "127.1",
            "[::1]",
            "-a.com",
            "a_b.com",
            "*.example.com",
        ] {
            assert_eq!(normalize_domain(bad), Err(DomainError::Invalid), "{bad:?}");
        }
        assert_eq!(
            normalize_domain(&format!("{}.com", "a".repeat(64))),
            Err(DomainError::Invalid)
        );
    }

    #[test]
    fn the_pin_refuses_any_private_answer() {
        let public: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let private: SocketAddr = "10.0.0.5:443".parse().unwrap();
        let metadata: SocketAddr = "169.254.169.254:443".parse().unwrap();
        assert_eq!(pinned_address(&[public]), Some(public));
        assert_eq!(pinned_address(&[]), None);
        assert_eq!(pinned_address(&[private]), None);
        assert_eq!(pinned_address(&[public, metadata]), None);
        assert_eq!(pinned_address(&["[::1]:443".parse().unwrap()]), None);
    }

    #[tokio::test]
    async fn the_real_http_probe_refuses_a_name_that_resolves_locally() {
        // `localhost` is refused before any lookup; no network involved.
        assert_eq!(fetch_file("localhost").await, Err(ProbeError::Other));
        assert_eq!(fetch_file("127.0.0.1").await, Err(ProbeError::Other));
        assert_eq!(fetch_file("169.254.169.254").await, Err(ProbeError::Other));
    }

    /// Live DNS through the system resolver. Run by hand: `cargo test -p lullaby-core
    /// live_ -- --ignored`.
    #[tokio::test]
    #[ignore = "needs network"]
    async fn live_resolver_reads_txt_cname_and_nxdomain() {
        let probe = HickoryProbe::from_system();
        let txt = probe.txt("_dmarc.google.com").await.unwrap();
        assert!(txt.iter().any(|v| v.starts_with("v=DMARC1")), "{txt:?}");
        let cname = probe.cname("www.github.com").await.unwrap();
        assert!(cname.is_some(), "{cname:?}");
        assert_eq!(probe.cname("github.com").await, Ok(None));
        assert_eq!(
            probe.txt("no-such-name-lullaby.invalid").await,
            Err(ProbeError::NxDomain)
        );
    }
}
