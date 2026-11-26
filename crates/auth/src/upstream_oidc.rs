//! Sign in with an upstream OpenID Connect provider (Microsoft first), on the `openidconnect`
//! crate. Nothing here parses a JWT or builds a protocol message by hand: discovery, the
//! authorize URL, the code exchange, the ID token signature, `iss`, `aud`, `exp`, `nonce` and
//! `at_hash` checks all run inside the crate.
//!
//! # Discovery
//!
//! [`UpstreamOidc::discover`] fetches `{issuer}/.well-known/openid-configuration` and the JWKS
//! it points to (5 s timeout, redirects off so a hostile issuer cannot bounce the request to an
//! internal address) and caches the result in memory for one hour, per issuer URL. When a token
//! arrives signed with a key the cached JWKS does not hold (a rotation), the document is
//! fetched again, at most once a minute.
//!
//! # Microsoft multi-tenant endpoints
//!
//! `https://login.microsoftonline.com/common/v2.0` (also `organizations` and `consumers`)
//! serves a discovery document whose `issuer` is the template
//! `https://login.microsoftonline.com/{tenantid}/v2.0`, and the crate refuses a document whose
//! issuer differs from the one asked for. For these three endpoints only:
//!
//! 1. the literal `{tenantid}` in the discovery response is replaced by the endpoint's own
//!    path segment (`common`), so the crate's discovery check passes;
//! 2. the crate's issuer comparison is switched off for the ID token (every tenant has its own
//!    `iss`), and [`microsoft_tenant_issuer`] checks `iss` instead: exactly
//!    `https://login.microsoftonline.com/<tenant GUID>/v2.0`, with `organizations` refusing the
//!    personal-account tenant and `consumers` requiring it.
//!
//! Signature, audience (our client id only), nonce, expiry and `at_hash` stay strict. A
//! single-tenant issuer (`.../<tenant GUID>/v2.0`) takes the normal path: the crate compares
//! `iss` to the configured issuer exactly.
//!
//! Only RS256 ID tokens are accepted (the crate's default), and a client secret is never used
//! as an HMAC key.
//!
//! # Organization single sign-on
//!
//! Organization OIDC SSO (`handlers/sso_oidc.rs`) uses the same type with two extras on
//! [`UpstreamConfig`]:
//!
//! - `endpoints`: authorization, token, userinfo and JWKS URLs used only when the issuer
//!   publishes no discovery document (a 404 or 410 at `/.well-known/openid-configuration`).
//!   The JWKS is then fetched from `jwks_uri`, and everything else (verification, refresh on
//!   an unknown key) is unchanged. They are part of the cache key, so they can never be
//!   served as the document of an issuer that has one.
//! - `untrusted`: the issuer URL was typed in by a tenant administrator, so every request
//!   (discovery, JWKS, token, userinfo) may only go to https URLs whose host resolves to
//!   public addresses, bodies are capped at 1 MiB, and a discovery document that names a
//!   non-https endpoint is refused. The check runs at connect time, on the addresses the
//!   connection actually uses, so a second DNS answer cannot redirect it.
//!
//! The ID token's non-standard claims (a `groups` claim, a custom e-mail claim name) are kept in
//! [`ExtraClaims`] so an organization can map them; they are read-only and never serialized
//! back, so the claims stored for audit stay the standard set.
//!
//! # Google and Apple sign-in
//!
//! `handlers/social.rs` verifies the ID tokens of the native Google and Apple SDKs, and the
//! tokens of their browser flows, with the same type:
//!
//! - [`UpstreamOidc::verify_native_id_token`] takes an optional nonce (the apps send one only
//!   sometimes); the checks it makes are the same as for [`UpstreamOidc::verify_id_token`].
//! - [`ProviderQuirks`] (set with [`UpstreamOidc::with_quirks`]) sends the client secret in the
//!   token request body, which Apple requires, and skips the userinfo call.
//! - One client id per instance is the audience. A provider with several (web, iOS, Android)
//!   gets one instance per id from the same cached discovery document.
//! - A token whose `iss` is not an absolute URL (Google's scheme-less `accounts.google.com`)
//!   is refused as malformed: the crate cannot read it.
//! - `accept-string-booleans` is enabled because Apple sends `"email_verified": "true"`.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use openidconnect::core::{
    CoreAuthenticationFlow, CoreClient, CoreGenderClaim, CoreIdTokenVerifier, CoreJsonWebKeySet,
    CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm, CoreProviderMetadata,
    CoreResponseType, CoreSubjectIdentifierType, CoreUserInfoClaims,
};
use openidconnect::{
    AccessToken, AccessTokenHash, AdditionalClaims, AsyncHttpClient, AuthType, AuthUrl,
    AuthorizationCode, ClaimsVerificationError, ClientId, ClientSecret, CsrfToken, DiscoveryError,
    EmptyAdditionalProviderMetadata, HttpClientError, HttpRequest, HttpResponse, IdToken,
    IdTokenClaims, IssuerUrl, JsonWebKeySetUrl, LoginHint, Nonce, OAuth2TokenResponse,
    PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, ResponseTypes, Scope,
    SignatureVerificationError, TokenResponse, TokenUrl, UserInfoUrl,
};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

/// The reason of the [`UpstreamError::IdToken`] for a token the crate cannot parse at all (not a
/// JWT, or a claim of the wrong type, such as an `iss` that is not a URL).
pub const MALFORMED_ID_TOKEN: &str = "malformed ID token";

/// How long a discovery document and its JWKS are served from memory.
pub const DISCOVERY_TTL: Duration = Duration::from_secs(3600);
/// A cached document is not re-fetched on a key miss more often than this.
const REFRESH_MIN_AGE: Duration = Duration::from_secs(60);
/// Timeout of every request to the provider.
const HTTP_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest response body read from a provider (discovery document, JWKS, token response).
const MAX_BODY_BYTES: usize = 1024 * 1024;
/// Discovery documents kept in memory. Past `CACHE_PRUNE_AT` expired ones are dropped first;
/// past `CACHE_MAX` a new document is used but not kept.
const CACHE_PRUNE_AT: usize = 256;
const CACHE_MAX: usize = 1024;

const MICROSOFT_HOST: &str = "login.microsoftonline.com";
/// The tenant id Microsoft uses for personal (consumer) accounts.
const MICROSOFT_CONSUMERS_TENANT: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";
const TENANT_TEMPLATE: &str = "{tenantid}";

#[derive(Debug, thiserror::Error)]
pub enum UpstreamError {
    /// The provider row is unusable (bad issuer, redirect URI).
    #[error("invalid upstream configuration: {0}")]
    Config(String),
    /// The discovery document or JWKS could not be fetched or is inconsistent.
    #[error("discovery failed: {0}")]
    Discovery(String),
    /// The token endpoint refused the code or could not be reached.
    #[error("token exchange failed: {0}")]
    Exchange(String),
    /// The provider answered without an ID token.
    #[error("the provider returned no ID token")]
    NoIdToken,
    /// The ID token failed verification (signature, issuer, audience, expiry, at_hash).
    #[error("ID token rejected: {0}")]
    IdToken(String),
    /// The ID token carries another nonce than the sign-in that started it.
    #[error("ID token nonce does not match")]
    NonceMismatch,
}

/// What the service knows about a provider; built from the `upstream_providers` row plus the
/// secret read from the environment.
#[derive(Clone, Default)]
pub struct UpstreamConfig {
    pub id: String,
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub scopes: Vec<String>,
    pub use_pkce: bool,
    /// Used only when the issuer publishes no discovery document.
    pub endpoints: Option<ManualEndpoints>,
    /// The issuer URL came from a tenant administrator: public https hosts only (see the
    /// module docs).
    pub untrusted: bool,
}

/// Endpoints of a provider that publishes no discovery document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManualEndpoints {
    pub authorization: String,
    pub token: String,
    pub userinfo: Option<String>,
    pub jwks_uri: String,
}

/// How a provider with fixed, well-known behaviour (Google, Apple) differs from the defaults.
/// Set with [`UpstreamOidc::with_quirks`]; the default changes nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProviderQuirks {
    /// Send the client id and secret in the token request body instead of HTTP Basic (Apple's
    /// token endpoint only takes `client_secret_post`).
    pub secret_in_body: bool,
    /// Do not call the userinfo endpoint after a code exchange (the caller only needs the ID
    /// token, so there is no point sending the access token anywhere).
    pub skip_userinfo: bool,
}

impl fmt::Debug for UpstreamConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamConfig")
            .field("id", &self.id)
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "<set>"),
            )
            .field("scopes", &self.scopes)
            .field("use_pkce", &self.use_pkce)
            .field("endpoints", &self.endpoints)
            .field("untrusted", &self.untrusted)
            .finish()
    }
}

/// A PKCE verifier. Keep it server-side; the S256 challenge derived from it goes into the
/// authorize URL.
pub struct PkceCodes {
    pub verifier: String,
}

impl PkceCodes {
    /// A fresh random S256 pair.
    #[must_use]
    pub fn generate() -> Self {
        let (_, verifier) = PkceCodeChallenge::new_random_sha256();
        Self {
            verifier: verifier.secret().clone(),
        }
    }
}

/// The claims of an ID token beyond the standard set. Read with [`ExtraClaims::get`]; never
/// serialized, so the claims a caller stores stay the standard ones.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct ExtraClaims {
    #[serde(flatten, skip_serializing)]
    values: HashMap<String, serde_json::Value>,
}

impl AdditionalClaims for ExtraClaims {}

impl ExtraClaims {
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&serde_json::Value> {
        self.values.get(name)
    }
}

/// The claims of an ID token whose signature, issuer, audience, expiry and nonce were checked.
pub type VerifiedClaims = IdTokenClaims<ExtraClaims, CoreGenderClaim>;

type VerifiedIdToken = IdToken<
    ExtraClaims,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJwsSigningAlgorithm,
>;

/// The value of the claim called `name`: a standard claim (`email`, `name`, `picture`,
/// `preferred_username`, ...) or a custom one.
#[must_use]
pub fn claim_value(claims: &VerifiedClaims, name: &str) -> Option<serde_json::Value> {
    if let Some(value) = claims.additional_claims().get(name) {
        return Some(value.clone());
    }
    match serde_json::to_value(claims) {
        Ok(serde_json::Value::Object(mut standard)) => standard.remove(name),
        _ => None,
    }
}

/// Every claim of a verified ID token as one JSON object: the standard claims plus the
/// custom ones ([`ExtraClaims`]), for storing next to a linked identity.
#[must_use]
pub fn all_claims(claims: &VerifiedClaims) -> serde_json::Value {
    let mut all = match serde_json::to_value(claims) {
        Ok(serde_json::Value::Object(standard)) => standard,
        _ => serde_json::Map::new(),
    };
    for (name, value) in &claims.additional_claims().values {
        all.entry(name.clone()).or_insert_with(|| value.clone());
    }
    serde_json::Value::Object(all)
}

/// Test hook: pretend the cached discovery document of `config`'s issuer was fetched `age`
/// ago, so the once-a-minute limit on key refreshes does not stand in a test's way. Does
/// nothing when nothing is cached. Moving a fetch time back only makes the next refresh
/// possible sooner, so it is harmless anywhere else.
#[doc(hidden)]
pub async fn backdate_cached_discovery(config: &UpstreamConfig, age: Duration) {
    let Ok(issuer) = parse_issuer(&config.issuer) else {
        return;
    };
    if let Some(entry) = cache().write().await.get_mut(&cache_key(config, &issuer)) {
        entry.fetched = Instant::now().checked_sub(age).unwrap_or_else(Instant::now);
    }
}

/// Everything the service takes from an ID token (and the optional userinfo document).
#[derive(Debug, Clone)]
pub struct UpstreamIdentity {
    /// The provider's stable subject, the link key.
    pub subject: String,
    pub email: Option<String>,
    /// The provider's `email_verified` claim; `None` when it sends none (Microsoft).
    pub email_verified: Option<bool>,
    pub name: Option<String>,
    pub picture: Option<String>,
    /// The verified ID token claims, for the audit trail and debugging.
    pub raw_claims: serde_json::Value,
}

impl UpstreamIdentity {
    /// Merge the verified ID token claims with the userinfo document. The ID token wins; the
    /// userinfo fills gaps (an `email` the ID token left out, the display name).
    #[must_use]
    pub fn from_claims(claims: &VerifiedClaims, user_info: Option<&CoreUserInfoClaims>) -> Self {
        let mut email = claims.email().map(|e| e.as_str().to_string());
        let mut email_verified = claims.email_verified();
        let mut name = claims
            .name()
            .and_then(|n| n.get(None))
            .map(|n| n.as_str().to_string());
        let mut picture = claims
            .picture()
            .and_then(|p| p.get(None))
            .map(|p| p.as_str().to_string());
        if let Some(ui) = user_info {
            if email.is_none() {
                email = ui.email().map(|e| e.as_str().to_string());
                email_verified = ui.email_verified();
            }
            if name.is_none() {
                name = ui
                    .name()
                    .and_then(|n| n.get(None))
                    .map(|n| n.as_str().to_string());
            }
            if picture.is_none() {
                picture = ui
                    .picture()
                    .and_then(|p| p.get(None))
                    .map(|p| p.as_str().to_string());
            }
        }
        Self {
            subject: claims.subject().as_str().to_string(),
            email: email.filter(|e| !e.trim().is_empty()),
            email_verified,
            name: name.filter(|n| !n.trim().is_empty()),
            picture,
            raw_claims: serde_json::to_value(claims).unwrap_or_default(),
        }
    }
}

// ----------------------------------------------------------------------------
// HTTP client and discovery cache
// ----------------------------------------------------------------------------

fn base_builder() -> openidconnect::reqwest::ClientBuilder {
    openidconnect::reqwest::ClientBuilder::new()
        .timeout(HTTP_TIMEOUT)
        .connect_timeout(HTTP_TIMEOUT)
        // Following redirects would let a provider URL reach internal services.
        .redirect(openidconnect::reqwest::redirect::Policy::none())
}

fn shared_client() -> Result<&'static openidconnect::reqwest::Client, String> {
    static CLIENT: OnceLock<Result<openidconnect::reqwest::Client, String>> = OnceLock::new();
    CLIENT
        .get_or_init(|| base_builder().build().map_err(|e| e.to_string()))
        .as_ref()
        .map_err(Clone::clone)
}

/// Resolves a host to its public addresses only. It runs inside the connection, on the very
/// addresses the socket then uses, so there is no gap between the check and the connect.
struct PublicOnly;

impl openidconnect::reqwest::dns::Resolve for PublicOnly {
    fn resolve(
        &self,
        name: openidconnect::reqwest::dns::Name,
    ) -> openidconnect::reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|a| crate::saml::is_public_ip(a.ip()))
                .collect();
            if addrs.is_empty() {
                let refused: Box<dyn std::error::Error + Send + Sync> =
                    "host has no public address".into();
                return Err(refused);
            }
            Ok(Box::new(addrs.into_iter()) as openidconnect::reqwest::dns::Addrs)
        })
    }
}

/// The client for issuers a tenant administrator typed in: like [`shared_client`], with the
/// [`PublicOnly`] resolver.
fn untrusted_client() -> Result<&'static openidconnect::reqwest::Client, String> {
    static CLIENT: OnceLock<Result<openidconnect::reqwest::Client, String>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            base_builder()
                .dns_resolver(Arc::new(PublicOnly))
                .build()
                .map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(Clone::clone)
}

/// The checks that need no DNS: https, and a host that is not `localhost` or a private,
/// loopback or link-local address literal. Hostnames are checked by [`PublicOnly`].
fn check_untrusted_target(uri: &openidconnect::http::Uri) -> Result<(), String> {
    if uri.scheme_str() != Some("https") {
        return Err("only https URLs are allowed".to_string());
    }
    let host = uri.host().unwrap_or_default();
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() || host.eq_ignore_ascii_case("localhost") || host.ends_with(".localhost") {
        return Err("host is not allowed".to_string());
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) if !crate::saml::is_public_ip(ip) => Err("address is not public".to_string()),
        _ => Ok(()),
    }
}

/// Send `request` and read the answer, at most [`MAX_BODY_BYTES`] of it.
async fn send_capped(
    client: &openidconnect::reqwest::Client,
    request: HttpRequest,
) -> Result<HttpResponse, HttpClientError<openidconnect::reqwest::Error>> {
    let request = request.try_into().map_err(Box::new)?;
    let mut response = client.execute(request).await.map_err(Box::new)?;
    let mut builder = openidconnect::http::Response::builder()
        .status(response.status())
        .version(response.version());
    for (name, value) in response.headers() {
        builder = builder.header(name, value);
    }
    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(Box::new)? {
        if body.len() + chunk.len() > MAX_BODY_BYTES {
            return Err(HttpClientError::Other("response is too large".to_string()));
        }
        body.extend_from_slice(&chunk);
    }
    builder.body(body).map_err(HttpClientError::Http)
}

/// The HTTP client handed to the OIDC crate: the shared reqwest client (5 s timeout, no
/// redirects). It has no lifetime parameter on purpose: the crate's `AsyncHttpClient<'c>`
/// bound otherwise makes every future that uses it fail the `Send` check inside a handler.
///
/// `template_segment` is set for discovery on a Microsoft multi-tenant endpoint: the issuer
/// template in the discovery document is replaced by the endpoint's own path segment.
#[derive(Clone, Copy)]
struct Http {
    template_segment: Option<&'static str>,
    untrusted: bool,
}

impl<'c> AsyncHttpClient<'c> for Http {
    type Error = HttpClientError<openidconnect::reqwest::Error>;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, Self::Error>> + Send + 'c>>;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        let segment = self.template_segment;
        let untrusted = self.untrusted;
        Box::pin(async move {
            let client = if untrusted {
                check_untrusted_target(request.uri()).map_err(HttpClientError::Other)?;
                untrusted_client()
            } else {
                shared_client()
            }
            .map_err(HttpClientError::Other)?;
            let is_document = request
                .uri()
                .path()
                .ends_with("/.well-known/openid-configuration");
            let response = send_capped(client, request).await?;
            match segment {
                Some(segment) if is_document => {
                    let (parts, body) = response.into_parts();
                    let text = String::from_utf8_lossy(&body).replace(TENANT_TEMPLATE, segment);
                    Ok(HttpResponse::from_parts(parts, text.into_bytes()))
                }
                _ => Ok(response),
            }
        })
    }
}

struct Cached {
    metadata: Arc<CoreProviderMetadata>,
    fetched: Instant,
    /// Built from [`ManualEndpoints`] because the issuer has no discovery document.
    manual: bool,
}

fn cache() -> &'static RwLock<HashMap<String, Cached>> {
    static CACHE: OnceLock<RwLock<HashMap<String, Cached>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

/// The tenant segment (`common`, `organizations`, `consumers`) when `issuer` is one of
/// Microsoft's multi-tenant v2.0 endpoints.
fn multi_tenant_segment(issuer: &IssuerUrl) -> Option<&'static str> {
    let url = issuer.url();
    if url.scheme() != "https" || url.host_str() != Some(MICROSOFT_HOST) {
        return None;
    }
    let mut segments = url.path_segments()?.filter(|s| !s.is_empty());
    let tenant = segments.next()?;
    let version = segments.next()?;
    if version != "v2.0" || segments.next().is_some() {
        return None;
    }
    match tenant {
        "common" => Some("common"),
        "organizations" => Some("organizations"),
        "consumers" => Some("consumers"),
        _ => None,
    }
}

/// True when `issuer` is an absolute https URL with a host and no query or fragment. The
/// admin API requires it of every provider row; discovery itself also runs over plain http so
/// that tests can use a loopback stub.
#[must_use]
pub fn is_https_issuer(issuer: &str) -> bool {
    openidconnect::url::Url::parse(issuer).is_ok_and(|u| {
        u.scheme() == "https"
            && u.host_str().is_some_and(|h| !h.is_empty())
            && u.query().is_none()
            && u.fragment().is_none()
    })
}

/// True when `issuer` is one of Microsoft's multi-tenant v2.0 endpoints (`common`,
/// `organizations`, `consumers`), where any tenant's users can sign in.
#[must_use]
pub fn is_microsoft_multi_tenant(issuer: &str) -> bool {
    IssuerUrl::new(issuer.trim_end_matches('/').to_string())
        .ok()
        .is_some_and(|i| multi_tenant_segment(&i).is_some())
}

/// True when `iss` is `https://login.microsoftonline.com/<tenant GUID>/v2.0` and the tenant is
/// acceptable for the multi-tenant endpoint `segment` (`common`, `organizations`, `consumers`).
#[must_use]
pub fn microsoft_tenant_issuer(iss: &str, segment: &str) -> bool {
    let Some(rest) = iss.strip_prefix("https://login.microsoftonline.com/") else {
        return false;
    };
    let Some(tenant) = rest.strip_suffix("/v2.0") else {
        return false;
    };
    // A GUID in canonical form, nothing else: no path tricks, no uppercase surprises.
    let Ok(parsed) = uuid::Uuid::parse_str(tenant) else {
        return false;
    };
    if parsed.hyphenated().to_string() != tenant {
        return false;
    }
    let consumers = tenant == MICROSOFT_CONSUMERS_TENANT;
    match segment {
        "common" => true,
        "organizations" => !consumers,
        "consumers" => consumers,
        _ => false,
    }
}

/// The key a provider is cached under. The issuer alone for a provider that is discovered; the
/// manual endpoints are part of it, so a document built from them is never served as the
/// discovered document of the same issuer.
fn cache_key(config: &UpstreamConfig, issuer: &IssuerUrl) -> String {
    match &config.endpoints {
        None => issuer.as_str().to_string(),
        Some(e) => format!(
            "{}\n{}\n{}\n{}\n{}",
            issuer.as_str(),
            e.authorization,
            e.token,
            e.userinfo.as_deref().unwrap_or_default(),
            e.jwks_uri
        ),
    }
}

/// True when the provider answered 404 or 410 for its discovery document itself (not for the
/// JWKS it points to).
fn no_discovery_document<RE: std::error::Error + 'static>(e: &DiscoveryError<RE>) -> bool {
    matches!(
        e,
        DiscoveryError::Response(status, _, what)
            if (status.as_u16() == 404 || status.as_u16() == 410)
                && what.ends_with("/.well-known/openid-configuration")
    )
}

/// Discovery documents name URLs; for an untrusted issuer every one must be https.
fn require_https_endpoints(metadata: &CoreProviderMetadata) -> Result<(), UpstreamError> {
    let urls = [
        Some(metadata.authorization_endpoint().as_str()),
        metadata.token_endpoint().map(|u| u.as_str()),
        metadata.userinfo_endpoint().map(|u| u.as_str()),
        Some(metadata.jwks_uri().as_str()),
    ];
    if urls
        .into_iter()
        .flatten()
        .all(|u| u.starts_with("https://"))
    {
        Ok(())
    } else {
        Err(UpstreamError::Discovery(
            "the discovery document names a URL that is not https".to_string(),
        ))
    }
}

/// Endpoints given by hand, for an issuer without a discovery document: the JWKS is fetched,
/// the rest is taken as given.
async fn build_manual(
    issuer: &IssuerUrl,
    endpoints: &ManualEndpoints,
    http: &Http,
) -> Result<CoreProviderMetadata, UpstreamError> {
    let bad = |what: &str, e: openidconnect::url::ParseError| {
        UpstreamError::Config(format!("{what}: {e}"))
    };
    let authorization = AuthUrl::new(endpoints.authorization.clone())
        .map_err(|e| bad("authorization endpoint", e))?;
    let token = TokenUrl::new(endpoints.token.clone()).map_err(|e| bad("token endpoint", e))?;
    let jwks_uri =
        JsonWebKeySetUrl::new(endpoints.jwks_uri.clone()).map_err(|e| bad("jwks uri", e))?;
    let userinfo = endpoints
        .userinfo
        .clone()
        .map(UserInfoUrl::new)
        .transpose()
        .map_err(|e| bad("userinfo endpoint", e))?;
    let jwks = CoreJsonWebKeySet::fetch_async(&jwks_uri, http)
        .await
        .map_err(|e| UpstreamError::Discovery(describe(&e)))?;
    Ok(CoreProviderMetadata::new(
        issuer.clone(),
        authorization,
        jwks_uri,
        vec![ResponseTypes::new(vec![CoreResponseType::Code])],
        vec![CoreSubjectIdentifierType::Public],
        vec![CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256],
        EmptyAdditionalProviderMetadata {},
    )
    .set_token_endpoint(Some(token))
    .set_userinfo_endpoint(userinfo)
    .set_jwks(jwks))
}

/// The provider's metadata, and whether it was built from the manual endpoints.
async fn fetch_metadata(
    issuer: &IssuerUrl,
    config: &UpstreamConfig,
) -> Result<(CoreProviderMetadata, bool), UpstreamError> {
    let http = Http {
        template_segment: multi_tenant_segment(issuer),
        untrusted: config.untrusted,
    };
    let (metadata, manual) = match CoreProviderMetadata::discover_async(issuer.clone(), &http).await
    {
        Ok(metadata) => (metadata, false),
        Err(e) => match &config.endpoints {
            Some(endpoints) if no_discovery_document(&e) => {
                (build_manual(issuer, endpoints, &http).await?, true)
            }
            _ => return Err(UpstreamError::Discovery(describe(&e))),
        },
    };
    if config.untrusted {
        require_https_endpoints(&metadata)?;
    }
    Ok((metadata, manual))
}

/// An error and its sources, joined, for a log line. Never includes a request body.
fn describe(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut source = e.source();
    while let Some(s) = source {
        out.push_str(": ");
        out.push_str(&s.to_string());
        source = s.source();
    }
    out
}

// ----------------------------------------------------------------------------
// The client
// ----------------------------------------------------------------------------

/// One upstream provider, ready to start and finish a sign-in.
pub struct UpstreamOidc {
    config: UpstreamConfig,
    metadata: Arc<CoreProviderMetadata>,
    /// `Some(segment)` for a Microsoft multi-tenant issuer.
    tenant_segment: Option<&'static str>,
    fetched: Instant,
    manual: bool,
    quirks: ProviderQuirks,
}

impl fmt::Debug for UpstreamOidc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamOidc")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl UpstreamOidc {
    /// Build the client for `config`, discovering the provider (or reusing the copy cached
    /// for the issuer within the last hour).
    ///
    /// # Errors
    /// [`UpstreamError::Config`] for an unusable issuer, [`UpstreamError::Discovery`] when the
    /// provider cannot be reached or its document is inconsistent.
    pub async fn discover(config: UpstreamConfig) -> Result<Self, UpstreamError> {
        let issuer = parse_issuer(&config.issuer)?;
        if let Some(c) = cache().read().await.get(&cache_key(&config, &issuer)) {
            if c.fetched.elapsed() < DISCOVERY_TTL {
                return Ok(Self::from_cached(config, &issuer, c));
            }
        }
        Self::discover_fresh(config).await
    }

    /// Like [`discover`](Self::discover) but always fetches, and replaces the cached copy.
    /// The admin API uses it to prove a provider row works before saving it.
    ///
    /// # Errors
    /// As [`discover`](Self::discover).
    pub async fn discover_fresh(config: UpstreamConfig) -> Result<Self, UpstreamError> {
        let issuer = parse_issuer(&config.issuer)?;
        let (metadata, manual) = fetch_metadata(&issuer, &config).await?;
        let metadata = Arc::new(metadata);
        let fetched = Instant::now();
        {
            let mut cache = cache().write().await;
            if cache.len() >= CACHE_PRUNE_AT {
                cache.retain(|_, c| c.fetched.elapsed() < DISCOVERY_TTL);
            }
            let key = cache_key(&config, &issuer);
            if cache.len() < CACHE_MAX || cache.contains_key(&key) {
                cache.insert(
                    key,
                    Cached {
                        metadata: Arc::clone(&metadata),
                        fetched,
                        manual,
                    },
                );
            }
        }
        Ok(Self {
            tenant_segment: multi_tenant_segment(&issuer),
            config,
            metadata,
            fetched,
            manual,
            quirks: ProviderQuirks::default(),
        })
    }

    fn from_cached(config: UpstreamConfig, issuer: &IssuerUrl, c: &Cached) -> Self {
        Self {
            tenant_segment: multi_tenant_segment(issuer),
            config,
            metadata: Arc::clone(&c.metadata),
            fetched: c.fetched,
            manual: c.manual,
            quirks: ProviderQuirks::default(),
        }
    }

    /// Apply the provider's [`ProviderQuirks`]. They survive a key refresh.
    #[must_use]
    pub fn with_quirks(mut self, quirks: ProviderQuirks) -> Self {
        self.quirks = quirks;
        self
    }

    /// True when the provider has no discovery document and its endpoints are the ones given in
    /// [`UpstreamConfig::endpoints`].
    #[must_use]
    pub fn is_manual(&self) -> bool {
        self.manual
    }

    /// The provider's discovered issuer (the template-free form for Microsoft endpoints).
    #[must_use]
    pub fn issuer(&self) -> &str {
        self.metadata.issuer().as_str()
    }

    fn client(
        &self,
        redirect_uri: Option<&str>,
    ) -> Result<
        CoreClient<
            openidconnect::EndpointSet,
            openidconnect::EndpointNotSet,
            openidconnect::EndpointNotSet,
            openidconnect::EndpointNotSet,
            openidconnect::EndpointMaybeSet,
            openidconnect::EndpointMaybeSet,
        >,
        UpstreamError,
    > {
        let mut client = CoreClient::from_provider_metadata(
            (*self.metadata).clone(),
            ClientId::new(self.config.client_id.clone()),
            self.config.client_secret.clone().map(ClientSecret::new),
        );
        if self.quirks.secret_in_body {
            client = client.set_auth_type(AuthType::RequestBody);
        }
        match redirect_uri {
            Some(uri) => {
                let redirect = RedirectUrl::new(uri.to_string())
                    .map_err(|e| UpstreamError::Config(format!("redirect URI: {e}")))?;
                Ok(client.set_redirect_uri(redirect))
            }
            None => Ok(client),
        }
    }

    /// The URL to send the browser to. `state` and `nonce` are the caller's own random
    /// values (kept server-side and compared on the callback); `pkce` is `Some` when the
    /// provider row asks for PKCE; `login_hint` is the address the person typed, which the
    /// provider may use to skip its own prompt (`login_hint`, OIDC Core 1.0 section 3.1.2.1).
    ///
    /// # Errors
    /// [`UpstreamError::Config`] when `redirect_uri` is not a URL.
    pub fn authorize_url(
        &self,
        state: &str,
        nonce: &str,
        pkce: Option<&PkceCodes>,
        redirect_uri: &str,
        login_hint: Option<&str>,
        reauth_max_age: Option<std::time::Duration>,
    ) -> Result<String, UpstreamError> {
        let client = self.client(Some(redirect_uri))?;
        let (state, nonce) = (state.to_string(), nonce.to_string());
        let mut request = client.authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            move || CsrfToken::new(state),
            move || Nonce::new(nonce),
        );
        for scope in &self.config.scopes {
            // The crate adds `openid` itself.
            if scope != "openid" {
                request = request.add_scope(Scope::new(scope.clone()));
            }
        }
        if let Some(p) = pkce {
            request = request.set_pkce_challenge(PkceCodeChallenge::from_code_verifier_sha256(
                &PkceCodeVerifier::new(p.verifier.clone()),
            ));
        }
        if let Some(hint) = login_hint {
            request = request.set_login_hint(LoginHint::new(hint.to_string()));
        }
        // A re-authentication: the IdP must ask the person again (`prompt=login`) and say when
        // they did (`max_age` makes it return `auth_time`).
        if let Some(max_age) = reauth_max_age {
            request = request
                .add_prompt(openidconnect::core::CoreAuthPrompt::Login)
                .set_max_age(max_age);
        }
        let (url, _, _) = request.url();
        Ok(url.to_string())
    }

    /// Exchange the authorization `code`, then verify the ID token and read the userinfo
    /// document when the provider has one. Returns the verified claims.
    ///
    /// # Errors
    /// [`UpstreamError::Exchange`] when the token endpoint fails, [`UpstreamError::NoIdToken`]
    /// when it returns no ID token, [`UpstreamError::IdToken`] when verification fails.
    pub async fn exchange_code(
        &self,
        code: &str,
        pkce_verifier: Option<&str>,
        redirect_uri: &str,
        nonce: &str,
    ) -> Result<(VerifiedClaims, Option<CoreUserInfoClaims>), UpstreamError> {
        let http = Http {
            template_segment: None,
            untrusted: self.config.untrusted,
        };
        let client = self.client(Some(redirect_uri))?;
        let mut request = client
            .exchange_code(AuthorizationCode::new(code.to_string()))
            .map_err(|e| UpstreamError::Config(e.to_string()))?;
        if let Some(v) = pkce_verifier {
            request = request.set_pkce_verifier(PkceCodeVerifier::new(v.to_string()));
        }
        let response = request
            .request_async(&http)
            .await
            .map_err(|e| UpstreamError::Exchange(describe(&e)))?;

        // The token was parsed once by the crate's token response (standard claims only); it is
        // parsed again here so the custom claims are kept, and verified once, below.
        let raw = match response.id_token().map(serde_json::to_value) {
            Some(Ok(serde_json::Value::String(raw))) => raw,
            Some(_) => return Err(UpstreamError::IdToken(MALFORMED_ID_TOKEN.to_string())),
            None => return Err(UpstreamError::NoIdToken),
        };
        // A rotated signing key is handled inside: the keys are fetched again (rate limited)
        // and the same token is checked against them, so the spent code is not wasted.
        let claims = self
            .verify_with_refresh(&raw, Some(nonce), Some(response.access_token()))
            .await?;

        if self.quirks.skip_userinfo {
            return Ok((claims, None));
        }
        // Userinfo is a best-effort supplement: a failure never blocks the sign-in, and a
        // document for a different subject is discarded by the crate's own check.
        let user_info = match client.user_info(
            response.access_token().clone(),
            Some(claims.subject().clone()),
        ) {
            Ok(req) => match req.request_async::<_, _, CoreGenderClaim>(&http).await {
                Ok(ui) => Some(ui),
                Err(e) => {
                    tracing::info!(provider = %self.config.id, error = %describe(&e), "userinfo not used");
                    None
                }
            },
            Err(_) => None,
        };
        Ok((claims, user_info))
    }

    /// Verify an ID token the platform SDK produced for a native app: signature, issuer,
    /// audience (our client id), expiry and `nonce`.
    ///
    /// # Errors
    /// [`UpstreamError::IdToken`] when the token is malformed or fails any check.
    pub async fn verify_id_token(
        &self,
        raw: &str,
        nonce: &str,
    ) -> Result<VerifiedClaims, UpstreamError> {
        self.verify_with_refresh(raw, Some(nonce), None).await
    }

    /// Like [`verify_id_token`](Self::verify_id_token) for a native sign-in whose client may
    /// not have set a nonce: with `Some(nonce)` the token must carry exactly that nonce, with
    /// `None` the nonce is not checked. Signature, issuer, audience and expiry are always
    /// checked, and a signing key the cached JWKS does not hold is refreshed once, as above.
    ///
    /// # Errors
    /// [`UpstreamError::IdToken`] for a malformed token or any failed check,
    /// [`UpstreamError::NonceMismatch`] when `nonce` is given and the token carries another.
    pub async fn verify_native_id_token(
        &self,
        raw: &str,
        nonce: Option<&str>,
    ) -> Result<VerifiedClaims, UpstreamError> {
        self.verify_with_refresh(raw, nonce, None).await
    }

    /// Verify `raw`; on a signing key the cached JWKS does not hold, fetch the document again
    /// (at most once a minute) and verify once more. `access_token` is checked against the
    /// token's `at_hash` when the provider sends one.
    async fn verify_with_refresh(
        &self,
        raw: &str,
        nonce: Option<&str>,
        access_token: Option<&AccessToken>,
    ) -> Result<VerifiedClaims, UpstreamError> {
        match self.verify_once(raw, nonce, access_token) {
            Err(VerifyFailure::UnknownKey) => match self.refreshed().await {
                Some(fresh) => fresh
                    .verify_once(raw, nonce, access_token)
                    .map_err(Into::into),
                None => Err(UpstreamError::IdToken("signing key not found".to_string())),
            },
            other => other.map_err(Into::into),
        }
    }

    fn verify_once(
        &self,
        raw: &str,
        nonce: Option<&str>,
        access_token: Option<&AccessToken>,
    ) -> Result<VerifiedClaims, VerifyFailure> {
        let reject = |why: &str| VerifyFailure::Rejected(why.to_string());
        let token = VerifiedIdToken::from_str(raw).map_err(|_| reject(MALFORMED_ID_TOKEN))?;
        let verifier = self.verifier();
        let verified = match nonce {
            Some(nonce) => token.claims(&verifier, &Nonce::new(nonce.to_string())),
            None => token.claims(&verifier, |_: Option<&Nonce>| Ok(())),
        };
        let claims = verified.map_err(|e| match e {
            ClaimsVerificationError::SignatureVerification(
                SignatureVerificationError::NoMatchingKey,
            ) => VerifyFailure::UnknownKey,
            ClaimsVerificationError::InvalidNonce(_) => VerifyFailure::Nonce,
            other => VerifyFailure::Rejected(other.to_string()),
        })?;
        self.check_tenant_issuer(claims)
            .map_err(|e| VerifyFailure::Rejected(e.to_string()))?;

        // Bind the access token to this ID token when the provider supplies at_hash.
        if let (Some(access_token), Some(expected)) = (access_token, claims.access_token_hash()) {
            let alg = token
                .signing_alg()
                .map_err(|e| VerifyFailure::Rejected(e.to_string()))?;
            let key = token
                .signing_key(&verifier)
                .map_err(|e| VerifyFailure::Rejected(e.to_string()))?;
            let actual = AccessTokenHash::from_token(access_token, alg, key)
                .map_err(|e| VerifyFailure::Rejected(e.to_string()))?;
            if actual != *expected {
                return Err(reject("access token hash mismatch"));
            }
        }
        Ok(claims.clone())
    }

    fn verifier(&self) -> CoreIdTokenVerifier<'_> {
        // Public-client verifier: asymmetric signatures only, never the client secret as an
        // HMAC key.
        let verifier = CoreIdTokenVerifier::new_public_client(
            ClientId::new(self.config.client_id.clone()),
            self.metadata.issuer().clone(),
            self.metadata.jwks().clone(),
        );
        if self.tenant_segment.is_some() {
            // Each Microsoft tenant signs its own `iss`; `check_tenant_issuer` replaces the
            // crate's exact comparison.
            verifier.require_issuer_match(false)
        } else {
            verifier
        }
    }

    fn check_tenant_issuer(&self, claims: &VerifiedClaims) -> Result<(), UpstreamError> {
        match &self.tenant_segment {
            Some(segment) if !microsoft_tenant_issuer(claims.issuer().as_str(), segment) => {
                Err(UpstreamError::IdToken("unexpected issuer".to_string()))
            }
            _ => Ok(()),
        }
    }

    /// A client over a re-fetched discovery document, unless this one is under a minute old.
    async fn refreshed(&self) -> Option<Self> {
        if self.fetched.elapsed() < REFRESH_MIN_AGE {
            return None;
        }
        match Self::discover_fresh(self.config.clone()).await {
            Ok(fresh) => Some(fresh.with_quirks(self.quirks.clone())),
            Err(e) => {
                tracing::warn!(provider = %self.config.id, error = %e, "JWKS refresh failed");
                None
            }
        }
    }
}

enum VerifyFailure {
    UnknownKey,
    Nonce,
    Rejected(String),
}

impl From<VerifyFailure> for UpstreamError {
    fn from(f: VerifyFailure) -> Self {
        match f {
            VerifyFailure::UnknownKey => UpstreamError::IdToken("signing key not found".into()),
            VerifyFailure::Nonce => UpstreamError::NonceMismatch,
            VerifyFailure::Rejected(m) => UpstreamError::IdToken(m),
        }
    }
}

fn parse_issuer(issuer: &str) -> Result<IssuerUrl, UpstreamError> {
    IssuerUrl::new(issuer.trim_end_matches('/').to_string())
        .map_err(|e| UpstreamError::Config(format!("issuer: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";

    #[test]
    fn microsoft_endpoints_are_recognised() {
        let seg = |s: &str| multi_tenant_segment(&IssuerUrl::new(s.to_string()).unwrap());
        assert_eq!(
            seg("https://login.microsoftonline.com/common/v2.0"),
            Some("common")
        );
        assert_eq!(
            seg("https://login.microsoftonline.com/organizations/v2.0"),
            Some("organizations")
        );
        assert_eq!(
            seg("https://login.microsoftonline.com/consumers/v2.0"),
            Some("consumers")
        );
        // A single tenant, another host, plain http, another version: the normal path.
        assert_eq!(
            seg(&format!("https://login.microsoftonline.com/{TENANT}/v2.0")),
            None
        );
        assert_eq!(seg("https://login.example.com/common/v2.0"), None);
        assert_eq!(seg("http://login.microsoftonline.com/common/v2.0"), None);
        assert_eq!(seg("https://login.microsoftonline.com/common/v1.0"), None);
        assert_eq!(
            seg("https://login.microsoftonline.com/common/v2.0/extra"),
            None
        );
    }

    #[test]
    fn tenant_issuer_accepts_only_a_guid_tenant() {
        let ok = format!("https://login.microsoftonline.com/{TENANT}/v2.0");
        assert!(microsoft_tenant_issuer(&ok, "common"));
        assert!(microsoft_tenant_issuer(&ok, "organizations"));
        assert!(!microsoft_tenant_issuer(&ok, "consumers"));

        let personal =
            format!("https://login.microsoftonline.com/{MICROSOFT_CONSUMERS_TENANT}/v2.0");
        assert!(microsoft_tenant_issuer(&personal, "common"));
        assert!(microsoft_tenant_issuer(&personal, "consumers"));
        assert!(!microsoft_tenant_issuer(&personal, "organizations"));

        for bad in [
            "https://login.microsoftonline.com/common/v2.0",
            "https://login.microsoftonline.com/{tenantid}/v2.0",
            "https://login.microsoftonline.com.evil.test/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0",
            "https://evil.test/login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0",
            "http://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0",
            "https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v1.0",
            "https://login.microsoftonline.com/72F988BF-86F1-41AF-91AB-2D7CD011DB47/v2.0",
            "https://login.microsoftonline.com/72f988bf86f141af91ab2d7cd011db47/v2.0",
            "https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/extra/v2.0",
            "https://sts.windows.net/72f988bf-86f1-41af-91ab-2d7cd011db47/",
            "",
        ] {
            assert!(!microsoft_tenant_issuer(bad, "common"), "{bad:?}");
        }
        assert!(!microsoft_tenant_issuer(&ok, "other"));
    }

    #[test]
    fn config_debug_hides_the_secret() {
        let c = UpstreamConfig {
            id: "microsoft".into(),
            issuer: "https://login.microsoftonline.com/common/v2.0".into(),
            client_id: "cid".into(),
            client_secret: Some("hunter2-secret".into()),
            scopes: vec![],
            use_pkce: true,
            ..UpstreamConfig::default()
        };
        assert!(!format!("{c:?}").contains("hunter2"));
    }
}

#[cfg(test)]
mod send_checks {
    use super::*;

    fn is_send<T: Send>(_: &T) {}

    /// Compile-time check: every future a handler awaits must be `Send`.
    #[allow(dead_code)]
    async fn futures_are_send(oidc: &UpstreamOidc, cfg: UpstreamConfig) {
        let f1 = UpstreamOidc::discover(cfg.clone());
        is_send(&f1);
        let f2 = UpstreamOidc::discover_fresh(cfg);
        is_send(&f2);
        let f3 = oidc.exchange_code("c", None, "http://x", "n");
        is_send(&f3);
        let f4 = oidc.verify_id_token("t", "n");
        is_send(&f4);
    }
}

#[cfg(test)]
mod stub_tests {
    //! A one-purpose HTTP stub on 127.0.0.1 serves a Microsoft-style discovery document (issuer
    //! template `{tenantid}`) and a JWKS; tokens are signed with a generated RSA key.

    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::keys::{sign_claims, RsaKeyPair};

    const TENANT: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";
    const CLIENT: &str = "client-123";

    /// Serves `/common/v2.0/.well-known/openid-configuration` and `/keys`; returns the base URL.
    async fn spawn(key: &RsaKeyPair) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let document = json!({
            "issuer": format!("{base}/{TENANT_TEMPLATE}/v2.0"),
            "authorization_endpoint": format!("{base}/common/oauth2/v2.0/authorize"),
            "token_endpoint": format!("{base}/common/oauth2/v2.0/token"),
            "jwks_uri": format!("{base}/keys"),
            "response_types_supported": ["code", "id_token"],
            "subject_types_supported": ["pairwise"],
            "id_token_signing_alg_values_supported": ["RS256"],
        })
        .to_string();
        let jwks = serde_json::to_string(&key.to_jwks()).unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let (document, jwks) = (document.clone(), jwks.clone());
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buf[..n]).to_string();
                    let path = request.split_whitespace().nth(1).unwrap_or("").to_string();
                    let (status, body) = match path.as_str() {
                        "/common/v2.0/.well-known/openid-configuration" => ("200 OK", document),
                        "/keys" => ("200 OK", jwks),
                        _ => ("404 Not Found", "{}".to_string()),
                    };
                    let response = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        base
    }

    fn token(key: &RsaKeyPair, iss: &str, aud: &str, nonce: &str, exp_in: i64) -> String {
        let now = chrono::Utc::now().timestamp();
        sign_claims(
            key,
            &json!({
                "iss": iss, "aud": aud, "sub": "AAAA-pairwise-sub", "nonce": nonce,
                "iat": now, "exp": now + exp_in, "email": "dr@hospital.example", "name": "Dr",
            }),
        )
        .unwrap()
    }

    fn client(metadata: CoreProviderMetadata, segment: Option<&'static str>) -> UpstreamOidc {
        UpstreamOidc {
            config: UpstreamConfig {
                id: "microsoft".into(),
                issuer: metadata.issuer().as_str().to_string(),
                client_id: CLIENT.into(),
                client_secret: None,
                scopes: vec!["openid".into(), "profile".into(), "email".into()],
                use_pkce: true,
                ..UpstreamConfig::default()
            },
            metadata: Arc::new(metadata),
            tenant_segment: segment,
            fetched: Instant::now(),
            manual: false,
            quirks: ProviderQuirks::default(),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn common_endpoint_discovers_and_accepts_any_tenant_issuer_strictly() {
        let key = RsaKeyPair::generate().unwrap();
        let base = spawn(&key).await;
        let issuer = IssuerUrl::new(format!("{base}/common/v2.0")).unwrap();

        // The crate refuses the template issuer on its own...
        let plain = Http {
            template_segment: None,
            untrusted: false,
        };
        assert!(CoreProviderMetadata::discover_async(issuer.clone(), &plain)
            .await
            .is_err());
        // ...and accepts it once `{tenantid}` is replaced by the endpoint's segment.
        let fixed = Http {
            template_segment: Some("common"),
            untrusted: false,
        };
        let metadata = CoreProviderMetadata::discover_async(issuer.clone(), &fixed)
            .await
            .unwrap();
        assert_eq!(metadata.issuer(), &issuer);
        let oidc = client(metadata, Some("common"));

        let tenant_iss = format!("https://login.microsoftonline.com/{TENANT}/v2.0");
        let ok = oidc
            .verify_id_token(&token(&key, &tenant_iss, CLIENT, "n-1", 300), "n-1")
            .await
            .unwrap();
        assert_eq!(ok.subject().as_str(), "AAAA-pairwise-sub");
        assert_eq!(
            UpstreamIdentity::from_claims(&ok, None).email.as_deref(),
            Some("dr@hospital.example")
        );

        // Audience, nonce, expiry, signature and issuer stay strict.
        let cases = [
            (
                "audience",
                token(&key, &tenant_iss, "another-app", "n-1", 300),
                "n-1",
            ),
            ("nonce", token(&key, &tenant_iss, CLIENT, "n-1", 300), "n-2"),
            (
                "expired",
                token(&key, &tenant_iss, CLIENT, "n-1", -600),
                "n-1",
            ),
            (
                "template issuer",
                token(
                    &key,
                    "https://login.microsoftonline.com/{tenantid}/v2.0",
                    CLIENT,
                    "n-1",
                    300,
                ),
                "n-1",
            ),
            (
                "foreign host",
                token(
                    &key,
                    &format!("https://evil.example/{TENANT}/v2.0"),
                    CLIENT,
                    "n-1",
                    300,
                ),
                "n-1",
            ),
            (
                "consumers tenant on organizations",
                token(
                    &key,
                    &format!("https://login.microsoftonline.com/{MICROSOFT_CONSUMERS_TENANT}/v2.0"),
                    CLIENT,
                    "n-1",
                    300,
                ),
                "n-1",
            ),
        ];
        let organizations = client(
            CoreProviderMetadata::discover_async(issuer.clone(), &fixed)
                .await
                .unwrap(),
            Some("organizations"),
        );
        for (name, tok, nonce) in &cases {
            let against_common = oidc.verify_id_token(tok, nonce).await;
            let against_orgs = organizations.verify_id_token(tok, nonce).await;
            if *name == "consumers tenant on organizations" {
                assert!(against_common.is_ok(), "{name}: allowed on common");
                assert!(against_orgs.is_err(), "{name}: refused on organizations");
            } else {
                assert!(against_common.is_err(), "{name}");
            }
        }
        let tampered = format!("{}x", token(&key, &tenant_iss, CLIENT, "n-1", 300));
        assert!(oidc.verify_id_token(&tampered, "n-1").await.is_err());
        assert!(oidc.verify_id_token("not.a.jwt", "n-1").await.is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn single_tenant_issuer_is_compared_exactly() {
        let key = RsaKeyPair::generate().unwrap();
        let base = spawn(&key).await;
        let issuer = IssuerUrl::new(format!("{base}/common/v2.0")).unwrap();
        let fixed = Http {
            template_segment: Some("common"),
            untrusted: false,
        };
        let metadata = CoreProviderMetadata::discover_async(issuer, &fixed)
            .await
            .unwrap();
        let exact = metadata.issuer().as_str().to_string();
        // No tenant segment: the crate's own `iss` check applies.
        let oidc = client(metadata, None);

        assert!(oidc
            .verify_id_token(&token(&key, &exact, CLIENT, "n", 300), "n")
            .await
            .is_ok());
        let other = format!("https://login.microsoftonline.com/{TENANT}/v2.0");
        assert!(oidc
            .verify_id_token(&token(&key, &other, CLIENT, "n", 300), "n")
            .await
            .is_err());
    }
}

#[cfg(test)]
mod org_tests {
    //! The parts organization SSO relies on: the untrusted-issuer guard, the body cap, manual
    //! endpoints and key rotation. A stub on 127.0.0.1 serves whatever the test puts in its
    //! route table.

    use std::collections::HashMap;
    use std::sync::Mutex;

    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::keys::{sign_claims, RsaKeyPair};

    const CLIENT: &str = "org-client";

    type Routes = Arc<Mutex<HashMap<String, (u16, String)>>>;

    fn set(routes: &Routes, path: &str, status: u16, body: String) {
        routes
            .lock()
            .unwrap()
            .insert(path.to_string(), (status, body));
    }

    /// Serves `routes` (path -> status, JSON body); returns the base URL.
    async fn spawn(routes: Routes) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let routes = Arc::clone(&routes);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buf[..n]).to_string();
                    let path = request.split_whitespace().nth(1).unwrap_or("").to_string();
                    let (status, body) = routes
                        .lock()
                        .unwrap()
                        .get(&path)
                        .cloned()
                        .unwrap_or((404, "{}".to_string()));
                    let head = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = socket.write_all(head.as_bytes()).await;
                    let _ = socket.write_all(body.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        base
    }

    fn document(base: &str, prefix: &str) -> String {
        json!({
            "issuer": format!("{base}{prefix}"),
            "authorization_endpoint": format!("{base}/authorize"),
            "token_endpoint": format!("{base}/token"),
            "jwks_uri": format!("{base}/keys"),
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
        })
        .to_string()
    }

    fn jwks(key: &RsaKeyPair) -> String {
        serde_json::to_string(&key.to_jwks()).unwrap()
    }

    fn config(issuer: &str) -> UpstreamConfig {
        UpstreamConfig {
            id: "org".into(),
            issuer: issuer.to_string(),
            client_id: CLIENT.into(),
            client_secret: Some("secret".into()),
            scopes: vec!["openid".into()],
            use_pkce: true,
            ..UpstreamConfig::default()
        }
    }

    fn token(key: &RsaKeyPair, iss: &str, nonce: &str) -> String {
        let now = chrono::Utc::now().timestamp();
        sign_claims(
            key,
            &json!({
                "iss": iss, "aud": CLIENT, "sub": "s-1", "nonce": nonce,
                "iat": now, "exp": now + 300, "email": "a@b.example", "groups": ["x", "y"],
            }),
        )
        .unwrap()
    }

    #[test]
    fn untrusted_targets_must_be_public_https() {
        let ok = |s: &str| check_untrusted_target(&s.parse().unwrap());
        assert!(ok("https://idp.example.com/.well-known/openid-configuration").is_ok());
        assert!(ok("https://8.8.8.8/keys").is_ok());
        for bad in [
            "http://idp.example.com/keys",
            "https://127.0.0.1/keys",
            "https://127.0.0.1:8443/keys",
            "https://[::1]/keys",
            "https://10.0.0.5/keys",
            "https://192.168.1.1/keys",
            "https://169.254.169.254/latest/meta-data",
            "https://[::ffff:10.0.0.1]/keys",
            "https://localhost/keys",
            "https://admin.localhost/keys",
            "https://LOCALHOST:9/keys",
        ] {
            assert!(ok(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_untrusted_issuer_is_never_reached_on_a_private_address() {
        // The stub is on loopback over http: both reasons to refuse apply.
        let routes: Routes = Arc::default();
        let base = spawn(Arc::clone(&routes)).await;
        let key = RsaKeyPair::generate().unwrap();
        set(
            &routes,
            "/.well-known/openid-configuration",
            200,
            document(&base, ""),
        );
        set(&routes, "/keys", 200, jwks(&key));
        let trusted = UpstreamOidc::discover_fresh(config(&base)).await;
        assert!(
            trusted.is_ok(),
            "the same stub is fine for a trusted issuer"
        );

        let mut untrusted = config(&base.replacen("http://", "https://", 1));
        untrusted.untrusted = true;
        let err = UpstreamOidc::discover_fresh(untrusted).await.unwrap_err();
        assert!(matches!(err, UpstreamError::Discovery(_)), "{err}");

        // A name that is not `localhost` to the literal check but resolves to loopback (the
        // trailing dot) is stopped by the resolver, on the addresses the connection would use.
        let port = base.rsplit(':').next().unwrap();
        let mut dotted = config(&format!("https://localhost.:{port}"));
        dotted.untrusted = true;
        let err = UpstreamOidc::discover_fresh(dotted).await.unwrap_err();
        assert!(err.to_string().contains("no public address"), "{err}");

        // A document that names an http endpoint is refused for an untrusted issuer.
        let metadata = serde_json::from_str::<CoreProviderMetadata>(&document(&base, "")).unwrap();
        assert!(require_https_endpoints(&metadata).is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_response_over_the_cap_is_refused() {
        let routes: Routes = Arc::default();
        let base = spawn(Arc::clone(&routes)).await;
        let big = format!("{{\"pad\":\"{}\"}}", "x".repeat(MAX_BODY_BYTES + 1024));
        set(&routes, "/.well-known/openid-configuration", 200, big);
        let err = UpstreamOidc::discover_fresh(config(&base))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("too large"), "{err}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn manual_endpoints_apply_only_to_a_missing_document() {
        let routes: Routes = Arc::default();
        let base = spawn(Arc::clone(&routes)).await;
        let key = RsaKeyPair::generate().unwrap();
        set(&routes, "/keys", 200, jwks(&key));
        let manual = |base: &str| UpstreamConfig {
            endpoints: Some(ManualEndpoints {
                authorization: format!("{base}/authorize"),
                token: format!("{base}/token"),
                userinfo: None,
                jwks_uri: format!("{base}/keys"),
            }),
            ..config(base)
        };

        // 404 for the document: built from the endpoints.
        let oidc = UpstreamOidc::discover_fresh(manual(&base)).await.unwrap();
        assert!(oidc.is_manual());
        assert_eq!(oidc.issuer(), base);
        let url = oidc
            .authorize_url(
                "st",
                "no",
                Some(&PkceCodes::generate()),
                "https://sp.example/cb",
                Some("asha.rao@hospital.example"),
                None,
            )
            .unwrap();
        assert!(url.starts_with(&format!("{base}/authorize?")), "{url}");
        // The typed-in address reaches the provider as `login_hint`, through the crate.
        let hint = reqwest::Url::parse(&url)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "login_hint")
            .map(|(_, v)| v.into_owned());
        assert_eq!(hint.as_deref(), Some("asha.rao@hospital.example"));
        // ...and verifies tokens against the JWKS it fetched.
        let ok = oidc
            .verify_id_token(&token(&key, &base, "n"), "n")
            .await
            .unwrap();
        assert_eq!(ok.subject().as_str(), "s-1");
        assert_eq!(
            claim_value(&ok, "groups"),
            Some(json!(["x", "y"])),
            "custom claims are readable"
        );
        assert_eq!(claim_value(&ok, "email"), Some(json!("a@b.example")));
        assert!(!serde_json::to_string(&ok).unwrap().contains("groups"));

        // The same issuer without endpoints is a different cache entry, and has no document.
        assert!(UpstreamOidc::discover_fresh(config(&base)).await.is_err());

        // A server error for the document is not "no document": no fallback.
        set(
            &routes,
            "/.well-known/openid-configuration",
            500,
            "{}".into(),
        );
        assert!(UpstreamOidc::discover_fresh(manual(&base)).await.is_err());

        // A dead JWKS URI fails the manual setup.
        set(
            &routes,
            "/.well-known/openid-configuration",
            404,
            "{}".into(),
        );
        set(&routes, "/keys", 404, "{}".into());
        assert!(UpstreamOidc::discover_fresh(manual(&base)).await.is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_unknown_signing_key_refreshes_the_keys_once_and_retries() {
        let routes: Routes = Arc::default();
        let base = spawn(Arc::clone(&routes)).await;
        let (old, new) = (
            RsaKeyPair::generate().unwrap(),
            RsaKeyPair::generate().unwrap(),
        );
        set(
            &routes,
            "/.well-known/openid-configuration",
            200,
            document(&base, ""),
        );
        set(&routes, "/keys", 200, jwks(&old));
        let oidc = UpstreamOidc::discover(config(&base)).await.unwrap();
        assert!(oidc
            .verify_id_token(&token(&old, &base, "n"), "n")
            .await
            .is_ok());

        // The provider rotates. A token under the new key, right after the keys were fetched:
        // no refresh yet (at most once a minute), so it is refused.
        set(&routes, "/keys", 200, jwks(&new));
        let rotated = token(&new, &base, "n");
        let err = oidc.verify_id_token(&rotated, "n").await.unwrap_err();
        assert!(matches!(err, UpstreamError::IdToken(_)), "{err}");

        // Once the cached copy is over a minute old the same token is accepted: the keys are
        // fetched again and the token is checked against them.
        {
            let mut cache = cache().write().await;
            let key = cache_key(&config(&base), &parse_issuer(&base).unwrap());
            cache.get_mut(&key).unwrap().fetched = Instant::now() - Duration::from_secs(120);
        }
        let aged = UpstreamOidc::discover(config(&base)).await.unwrap();
        assert!(aged.verify_id_token(&rotated, "n").await.is_ok());
        // The refreshed keys are cached for the next sign-in.
        let next = UpstreamOidc::discover(config(&base)).await.unwrap();
        assert!(next.verify_id_token(&rotated, "n").await.is_ok());
        // The old key no longer verifies anything.
        assert!(next
            .verify_id_token(&token(&old, &base, "n"), "n")
            .await
            .is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_wrong_nonce_is_its_own_error() {
        let routes: Routes = Arc::default();
        let base = spawn(Arc::clone(&routes)).await;
        let key = RsaKeyPair::generate().unwrap();
        set(
            &routes,
            "/.well-known/openid-configuration",
            200,
            document(&base, ""),
        );
        set(&routes, "/keys", 200, jwks(&key));
        let oidc = UpstreamOidc::discover_fresh(config(&base)).await.unwrap();
        let err = oidc
            .verify_id_token(&token(&key, &base, "n-1"), "n-2")
            .await
            .unwrap_err();
        assert!(matches!(err, UpstreamError::NonceMismatch), "{err}");
    }
    async fn quirky(key: &RsaKeyPair, quirks: ProviderQuirks) -> UpstreamOidc {
        let routes: Routes = Arc::default();
        // A stub per call: the discovery cache is keyed by issuer, which is the stub's address.
        let stub = spawn(Arc::clone(&routes)).await;
        set(
            &routes,
            "/.well-known/openid-configuration",
            200,
            document(&stub, ""),
        );
        set(&routes, "/keys", 200, jwks(key));
        UpstreamOidc::discover_fresh(config(&stub))
            .await
            .unwrap()
            .with_quirks(quirks)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_native_token_without_a_nonce_is_checked_only_when_one_is_asked_for() {
        let key = RsaKeyPair::generate().unwrap();
        let oidc = quirky(&key, ProviderQuirks::default()).await;
        let own = oidc.issuer().to_string();
        let signed = token(&key, &own, "n");

        // No nonce asked for: not checked. One asked for: must match.
        assert!(oidc.verify_native_id_token(&signed, None).await.is_ok());
        assert!(oidc
            .verify_native_id_token(&signed, Some("n"))
            .await
            .is_ok());
        let err = oidc
            .verify_native_id_token(&signed, Some("other"))
            .await
            .unwrap_err();
        assert!(matches!(err, UpstreamError::NonceMismatch), "{err}");
        // Everything else stays strict without a nonce.
        let other = RsaKeyPair::generate().unwrap();
        assert!(oidc
            .verify_native_id_token(&token(&other, &own, "n"), None)
            .await
            .is_err());
        assert!(oidc
            .verify_native_id_token(&token(&key, "https://evil.example", "n"), None)
            .await
            .is_err());
        // A scheme-less issuer is not a URL: the crate cannot read such a token at all.
        assert!(oidc
            .verify_native_id_token(&token(&key, "accounts.google.com", "n"), None)
            .await
            .is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn string_booleans_in_standard_claims_are_read() {
        // Apple sends `"email_verified": "true"` (a string) in its ID tokens.
        let key = RsaKeyPair::generate().unwrap();
        let oidc = quirky(&key, ProviderQuirks::default()).await;
        let now = chrono::Utc::now().timestamp();
        let raw = sign_claims(
            &key,
            &json!({
                "iss": oidc.issuer(), "aud": CLIENT, "sub": "s-1", "iat": now, "exp": now + 300,
                "email": "x@privaterelay.appleid.com", "email_verified": "true",
                "is_private_email": "true", "real_user_status": 2,
            }),
        )
        .unwrap();
        let claims = oidc.verify_native_id_token(&raw, None).await.unwrap();
        assert_eq!(claims.email_verified(), Some(true));
        let all = all_claims(&claims);
        assert_eq!(all["email_verified"], json!(true));
        assert_eq!(
            all["is_private_email"],
            json!("true"),
            "custom claims are kept"
        );
        assert_eq!(all["real_user_status"], json!(2));
    }
}
