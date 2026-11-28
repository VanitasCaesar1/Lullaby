//! SAML sign-in through the real router: `sso_login` -> `saml_acs` -> redirect with a code.
//!
//! The IdP is built in the test: `samael::idp::IdentityProvider` generates the key and the
//! certificate, and responses are signed with `samael`'s XML signer, so no key or certificate is
//! committed. Nothing here talks to the network.
//!
//! Skipped (each test returns at once) without `LULLABY_TEST_DATABASE_URL`. The tests that need
//! the replay guard also need Redis: `LULLABY_TEST_REDIS_URL`, or a `redis-server` on `PATH`
//! (`test_support::test_redis` starts one on a free port). Without either they are skipped too.
//!
//! `GET /sso/:slug/login` and the ACS are browser navigations: a refusal is a `303` to
//! `/sign-in/sso#e=<public code>` (`assert_refused`). The configure routes answer
//! `{"error": "<message>"}`, so those assertions compare messages.

use std::sync::Arc;

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::{DateTime, Duration, Utc};
use lullaby_common::{
    CredentialType, DomainVerification, MemberRole, OAuthClient, Organization, OrganizationMember,
    SsoProviderType, User, UserRole, VerificationMethod,
};
use lullaby_storage::{LinkedVia, SsoLink};
use samael::crypto::{CertificateDer, Crypto, CryptoProvider};
use samael::idp::response_builder::{build_response_template, ResponseAttribute};
use samael::idp::sp_extractor::RequiredAttribute;
use samael::idp::{CertificateParams, IdentityProvider, KeyType, Rsa};
use samael::traits::ToXml;
use serde_json::{json, Value};
use sha2::Digest;
use uuid::Uuid;

use crate::handlers::sign_in_experience::tests::{authed, user_with_token};
use crate::test_support::{
    app_for, cookie_request, handoff_session, post_handoff, request, send, set_cookie_pair,
    test_database_url, test_redis, test_state_with_cache, FakeProbe, TestRedis, TestResponse,
    TEST_ORIGIN,
};
use crate::AppState;

const ISSUER: &str = "http://localhost:3005"; // `jwt.issuer` of the test config
const IDP_ENTITY: &str = "https://idp.example.test/entity";

// ── IdP ─────────────────────────────────────────────────────────────────────────

struct Idp {
    provider: IdentityProvider,
    cert: CertificateDer,
    pem: String,
}

fn pem_of(der: &CertificateDer) -> String {
    let x509 = openssl::x509::X509::from_der(der.der_data()).unwrap();
    String::from_utf8(x509.to_pem().unwrap()).unwrap()
}

fn new_idp() -> Idp {
    let provider = IdentityProvider::generate_new(KeyType::Rsa(Rsa::Rsa2048)).unwrap();
    let cert = provider
        .create_certificate(&CertificateParams {
            common_name: "idp.example.test",
            issuer_name: "idp.example.test",
            days_until_expiration: 30,
        })
        .unwrap();
    let pem = pem_of(&cert);
    Idp {
        provider,
        cert,
        pem,
    }
}

/// A certificate that expired yesterday.
fn expired_cert_pem() -> String {
    use openssl::asn1::Asn1Time;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::pkey::PKey;
    use openssl::x509::{X509Builder, X509NameBuilder};

    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "old.example.test")
        .unwrap();
    let name = name.build();
    let now = Utc::now().timestamp();
    let mut b = X509Builder::new().unwrap();
    b.set_version(2).unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(&key).unwrap();
    b.set_not_before(&Asn1Time::from_unix(now - 10 * 86_400).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::from_unix(now - 86_400).unwrap())
        .unwrap();
    b.sign(&key, MessageDigest::sha256()).unwrap();
    String::from_utf8(b.build().to_pem().unwrap()).unwrap()
}

/// What goes into a signed response. `Spec::valid` is one the SP accepts.
struct Spec {
    name_id: String,
    attrs: Vec<(String, String)>,
    audience: String,
    acs: String,
    in_response_to: String,
    /// An IdP-initiated response: no `InResponseTo` on the response or the confirmation data.
    unsolicited: bool,
    issued: DateTime<Utc>,
    not_on_or_after: DateTime<Utc>,
    /// `AuthnStatement/@AuthnInstant`: `Some(Some(t))` sets it, `Some(None)` leaves it out,
    /// `None` keeps the template's.
    authn_instant: Option<Option<DateTime<Utc>>>,
    /// One `AuthnStatement` per class, each naming it in `AuthnContextClassRef`; empty keeps the
    /// template's statement.
    authn_classes: Vec<String>,
    /// Which element the IdP signs: the Response (the template's), only the Assertion (Microsoft
    /// Entra ID's default), or both (Okta can).
    signed: SignedPart,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SignedPart {
    Response,
    Assertion,
    Both,
}

/// The response of `spec` as the IdP would send it, signed.
fn sign(idp: &Idp, spec: &Spec) -> String {
    let xml = unsigned_xml(idp, spec);
    if spec.signed != SignedPart::Both {
        return sign_xml(idp, &xml);
    }
    // xmlsec signs the first template it finds. Sign the Assertion with the Response's template
    // taken out, then put that back and sign the Response over the signed Assertion, in the
    // order an IdP signs them.
    const CLOSE: &str = "</ds:Signature>";
    let start = xml
        .find("<ds:Signature")
        .expect("the Response's signature template");
    let end = start + xml[start..].find(CLOSE).unwrap() + CLOSE.len();
    let template = &xml[start..end];
    let before = &xml[..start];
    let marker = &before[before.rfind("</").expect("the Issuer before the signature")..];
    let inner = sign_xml(idp, &format!("{before}{}", &xml[end..]));
    let at = inner.find(marker).unwrap() + marker.len();
    let signed = sign_xml(idp, &format!("{}{template}{}", &inner[..at], &inner[at..]));
    assert_eq!(signed.matches("</ds:SignatureValue>").count(), 2);
    signed
}

/// Sign `xml` (a response with a signature template) with the IdP's key.
fn sign_xml(idp: &Idp, xml: &str) -> String {
    Crypto::sign_xml(xml, &idp.provider.export_private_key_der().unwrap()).unwrap()
}

/// The response of `spec` before it is signed: its signature template is in place.
fn unsigned_xml(idp: &Idp, spec: &Spec) -> String {
    let attrs: Vec<ResponseAttribute> = spec
        .attrs
        .iter()
        .map(|(name, value)| ResponseAttribute {
            required_attribute: RequiredAttribute {
                name: name.clone(),
                format: None,
            },
            value,
        })
        .collect();
    let mut response = build_response_template(
        &idp.cert,
        &spec.name_id,
        &spec.audience,
        IDP_ENTITY,
        &spec.acs,
        &spec.in_response_to,
        &attrs,
    );
    // samael's signature template digests with SHA-1, which the SP refuses.
    for reference in &mut response.signature.as_mut().unwrap().signed_info.reference {
        reference.digest_method.algorithm = samael::signature::DigestAlgorithm::Sha256;
    }
    response.issue_instant = spec.issued;
    if spec.unsolicited {
        response.in_response_to = None;
    }
    let assertion = response.assertion.as_mut().unwrap();
    assertion.issue_instant = spec.issued;
    assertion.conditions.as_mut().unwrap().not_on_or_after = Some(spec.not_on_or_after);
    for confirmation in assertion
        .subject
        .as_mut()
        .unwrap()
        .subject_confirmations
        .iter_mut()
        .flatten()
    {
        confirmation
            .subject_confirmation_data
            .as_mut()
            .unwrap()
            .not_on_or_after = Some(spec.not_on_or_after);
        if spec.unsolicited {
            confirmation
                .subject_confirmation_data
                .as_mut()
                .unwrap()
                .in_response_to = None;
        }
    }
    if !spec.authn_classes.is_empty() {
        let template = assertion.authn_statements.as_ref().unwrap()[0].clone();
        assertion.authn_statements = Some(
            spec.authn_classes
                .iter()
                .map(|class| samael::schema::AuthnStatement {
                    authn_context: Some(samael::schema::AuthnContext {
                        value: Some(samael::schema::AuthnContextClassRef {
                            value: Some(class.clone()),
                        }),
                    }),
                    ..template.clone()
                })
                .collect(),
        );
    }
    for statement in assertion.authn_statements.iter_mut().flatten() {
        statement.session_index = Some("session-1".to_string());
        if let Some(instant) = spec.authn_instant {
            statement.authn_instant = instant;
        }
    }
    if spec.signed != SignedPart::Response {
        let mut template = samael::signature::Signature::template(&assertion.id, &idp.cert);
        for reference in &mut template.signed_info.reference {
            reference.digest_method.algorithm = samael::signature::DigestAlgorithm::Sha256;
        }
        assertion.signature = Some(template);
        if spec.signed == SignedPart::Assertion {
            response.signature = None;
        }
    }
    response.to_string().unwrap()
}

fn b64(xml: &str) -> String {
    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, xml.as_bytes())
}

// ── Fixture ─────────────────────────────────────────────────────────────────────

struct Env {
    state: AppState,
    app: Router,
    /// Answers the domain-verification lookups.
    probe: Arc<FakeProbe>,
    idp: Idp,
    _redis: Option<TestRedis>,
}

/// `None` (skip) without a database, or, when the test needs the replay guard, without Redis.
async fn env(with_cache: bool) -> Option<Env> {
    test_database_url()?;
    let (cache, redis) = if with_cache {
        let Some(redis) = test_redis().await else {
            eprintln!("skipped: no Redis (LULLABY_TEST_REDIS_URL or redis-server)");
            return None;
        };
        (redis.cache.clone(), Some(redis))
    } else {
        let cache = lullaby_storage::CacheStore::connect(&lullaby_common::CacheConfig {
            enabled: false,
            ..lullaby_common::CacheConfig::default()
        })
        .await;
        (cache, None)
    };
    let mut state =
        test_state_with_cache(cache, |c| c.security.detect_suspicious_logins = true).await;
    let probe = Arc::new(FakeProbe::default());
    state.domain_probe = probe.clone();
    let app = app_for(state.clone()).await;
    Some(Env {
        state,
        app,
        probe,
        idp: new_idp(),
        _redis: redis,
    })
}

#[derive(Default, Clone)]
struct OrgOpts {
    idp_initiated: bool,
    /// The organization verifies a domain (the e-mails the tests use are on it).
    verified_domain: bool,
    /// Attribute that carries the stable user id.
    id_attribute: Option<&'static str>,
    /// No redirect URI on the registered client.
    client_without_redirect: bool,
    /// The configured NameID format (`persistent`, `unspecified`, ...); e-mail when `None`.
    name_id_format: Option<&'static str>,
}

struct Fixture {
    org: Organization,
    owner: User,
    owner_token: String,
    slug: String,
    client_id: String,
    domain: String,
    users: Vec<Uuid>,
}

impl Fixture {
    fn entity_id(&self) -> String {
        format!("{ISSUER}/sso/saml/{}/metadata", self.slug)
    }

    fn acs(&self) -> String {
        format!("{ISSUER}/sso/saml/{}/acs", self.slug)
    }

    fn email(&self, local: &str) -> String {
        format!("{local}@{}", self.domain)
    }

    /// A response the SP accepts. The NameID is the same on every call: an IdP names a person
    /// the same way each time (a test that wants another person sets another one).
    fn spec(&self, in_response_to: &str) -> Spec {
        Spec {
            name_id: format!("nameid-{}", self.slug),
            attrs: vec![
                ("email".to_string(), self.email("asha.rao")),
                ("displayName".to_string(), "Asha Rao".to_string()),
            ],
            audience: self.entity_id(),
            acs: self.acs(),
            in_response_to: in_response_to.to_string(),
            unsolicited: false,
            issued: Utc::now(),
            not_on_or_after: Utc::now() + Duration::minutes(5),
            authn_instant: None,
            authn_classes: Vec::new(),
            signed: SignedPart::Response,
        }
    }

    /// A response the IdP sent on its own: it answers no request.
    fn unsolicited(&self) -> Spec {
        Spec {
            unsolicited: true,
            ..self.spec("")
        }
    }

    async fn cleanup(&self, env: &Env) {
        let _ = env
            .state
            .storage
            .organizations()
            .delete_organization(self.org.id)
            .await;
        let _ = env.state.storage.clients().delete(&self.client_id).await;
        let _ = env.state.storage.users().delete(self.owner.id).await;
        for user in &self.users {
            let _ = env.state.storage.users().delete(*user).await;
        }
        if let Ok(Some(user)) = env
            .state
            .storage
            .users()
            .get_by_email(&self.email("asha.rao"))
            .await
        {
            let _ = env.state.storage.users().delete(user.id).await;
        }
    }
}

/// An organization with an owner, a registered client, an optional verified domain, and SAML
/// configured through the API (so `configure_saml` is part of every test).
async fn fixture(env: &Env, opts: OrgOpts) -> Fixture {
    let (owner, owner_token) = user_with_token(&env.state, UserRole::User).await;
    let tag = Uuid::new_v4().simple().to_string();
    let slug = format!("saml-{tag}");
    let org = Organization::new(format!("SAML {tag}"), slug.clone(), owner.id);
    let store = env.state.storage.organizations();
    store.create_organization(&org).await.unwrap();
    store
        .add_member(&OrganizationMember::new(
            org.id,
            owner.id,
            MemberRole::Owner,
        ))
        .await
        .unwrap();

    let client_id = format!("saml-client-{tag}");
    let redirect_uri = format!("https://app-{tag}.example.test/callback");
    let uris = if opts.client_without_redirect {
        Vec::new()
    } else {
        vec![redirect_uri, "https://second.example.test/cb".into()]
    };
    env.state
        .storage
        .clients()
        .upsert(&OAuthClient::new(
            client_id.clone(),
            "SAML test client".into(),
            uris,
            vec!["openid".into()],
        ))
        .await
        .unwrap();

    let domain = format!("d{tag}.example.invalid");
    if opts.verified_domain {
        store
            .create_domain_verification(&DomainVerification {
                id: Uuid::new_v4(),
                organization_id: org.id,
                domain: domain.clone(),
                verification_method: VerificationMethod::DnsText,
                verification_token: "t".into(),
                verified: true,
                verified_at: Some(Utc::now()),
                created_at: Utc::now(),
            })
            .await
            .unwrap();
    }

    let fx = Fixture {
        org,
        owner,
        owner_token,
        slug,
        client_id,
        domain,
        users: Vec::new(),
    };
    if !opts.client_without_redirect {
        let mut body = json!({
            "idp_entity_id": IDP_ENTITY,
            "idp_sso_url": "https://idp.example.test/sso",
            "idp_certificate": env.idp.pem,
            "allow_idp_initiated": opts.idp_initiated,
            "idp_initiated_client_id": opts.idp_initiated.then(|| fx.client_id.clone()),
        });
        if let Some(attr) = opts.id_attribute {
            body["attribute_mapping"] =
                json!({ "email": "email", "name": "displayName", "id": attr });
        }
        if let Some(format) = opts.name_id_format {
            body["name_id_format"] = json!(format);
        }
        let res = configure(env, &fx, &body).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    }
    fx
}

/// Configure SAML through the API and, when it answers `200`, approve the draft at once (the
/// interim route), so a test that configures and then signs in finds a live connection. A draft
/// already pending is replaced: its version goes in `If-Match`. The draft tests (`drafts`) send
/// their own requests.
async fn configure(env: &Env, fx: &Fixture, body: &Value) -> TestResponse {
    let if_match = env
        .state
        .storage
        .sso_drafts()
        .get(fx.org.id)
        .await
        .expect("read draft")
        .map(|d| format!("\"{}\"", d.version));
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(format!("/organizations/{}/sso/saml", fx.org.id))
        .header(header::AUTHORIZATION, format!("Bearer {}", fx.owner_token))
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(v) = if_match {
        builder = builder.header(header::IF_MATCH, v);
    }
    let res = send(
        &env.app,
        builder
            .body(Body::from(body.to_string()))
            .expect("valid request"),
    )
    .await;
    if res.status == StatusCode::OK {
        crate::test_support::publish_draft(&env.state, fx.org.id, fx.owner.id).await;
    }
    res
}

// ── Flow helpers ────────────────────────────────────────────────────────────────

/// The `name=value` pair of the `lullaby_sso_bind` cookie in `res`.
fn bind_cookie_pair(res: &TestResponse) -> Option<String> {
    res.headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("lullaby_sso_bind="))
        .and_then(|v| v.split(';').next())
        .map(str::to_string)
}

/// The full `lullaby_sso_bind` `Set-Cookie` line of `res`.
fn bind_set_cookie(res: &TestResponse) -> String {
    res.headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("lullaby_sso_bind="))
        .unwrap_or_else(|| panic!("no lullaby_sso_bind Set-Cookie in {:?}", res.headers))
        .to_string()
}

/// The ACS cleared the binding cookie (`SameSite=None` like the cookie it clears).
fn assert_bind_cookie_cleared(res: &TestResponse) {
    let line = bind_set_cookie(res);
    assert!(
        line.starts_with("lullaby_sso_bind=;") && line.contains("Max-Age=0"),
        "{line}"
    );
    for attribute in ["HttpOnly", "Path=/sso/", "SameSite=None"] {
        assert!(line.contains(attribute), "{attribute} missing in {line}");
    }
}

/// `GET /sso/:slug/login`; returns the RelayState, the ID of the AuthnRequest and the binding
/// cookie pair the browser sends back to the ACS.
async fn start(env: &Env, fx: &Fixture) -> (String, String, String) {
    let uri = format!("/sso/{}/login", fx.slug);
    let res = request(&env.app, Method::GET, &uri).await;
    assert_eq!(res.status, StatusCode::TEMPORARY_REDIRECT, "{}", res.text());
    let cookie = bind_cookie_pair(&res).expect("the login response sets the binding cookie");
    let location = res.headers.get(header::LOCATION).unwrap().to_str().unwrap();
    let url = reqwest::Url::parse(location).unwrap();
    assert_eq!(url.host_str(), Some("idp.example.test"));
    let pairs: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert!(pairs.contains_key("SAMLRequest"));
    let relay = pairs["RelayState"].clone();
    let request_id = env
        .state
        .storage
        .organizations()
        .get_sso_state(&relay)
        .await
        .unwrap()
        .unwrap()
        .request_id
        .unwrap();
    (relay, request_id, cookie)
}

/// The ACS as a browser that holds no binding cookie.
async fn post_acs(env: &Env, slug: &str, saml_b64: &str, relay: Option<&str>) -> TestResponse {
    post_acs_with(env, slug, saml_b64, relay, None).await
}

/// `POST` the ACS form, sending `cookie` (a `name=value` pair) when given.
async fn post_acs_with(
    env: &Env,
    slug: &str,
    saml_b64: &str,
    relay: Option<&str>,
    cookie: Option<&str>,
) -> TestResponse {
    let headers: Vec<(&str, &str)> = cookie.map(|c| ("cookie", c)).into_iter().collect();
    post_acs_full(env, slug, saml_b64, relay, &headers).await
}

/// `POST` the ACS form with any request headers.
async fn post_acs_full(
    env: &Env,
    slug: &str,
    saml_b64: &str,
    relay: Option<&str>,
    headers: &[(&str, &str)],
) -> TestResponse {
    let mut body = format!("SAMLResponse={}", urlencoding::encode(saml_b64));
    if let Some(relay) = relay {
        body.push_str(&format!("&RelayState={}", urlencoding::encode(relay)));
    }
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(format!("/sso/saml/{slug}/acs"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    send(&env.app, builder.body(Body::from(body)).unwrap()).await
}

fn assert_error(res: &TestResponse, status: StatusCode, message: &str) {
    assert_eq!(res.status, status, "{}", res.text());
    // The wire body is `{"error": "<code>", "message": "<English>"}`.
    assert_eq!(res.json()["message"], message, "{}", res.text());
    let code = res.json()["error"].as_str().unwrap_or_default().to_string();
    assert!(
        !code.is_empty() && !code.contains(' '),
        "error should be a code: {}",
        res.text()
    );
}

/// A refused browser navigation: a 303 to the hosted page with the public code in the fragment
/// (`sso::public_sso_code`), and no JSON body.
fn assert_refused(res: &TestResponse, public_code: &str) {
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
    assert_eq!(location(res), format!("/sign-in/sso#e={public_code}"));
    assert!(
        res.headers.get(header::CONTENT_TYPE).is_none(),
        "{:?}",
        res.headers
    );
}

fn location(res: &TestResponse) -> String {
    res.headers
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string()
}

/// The sign-in succeeded: a 303 to the hosted page with the handoff secret in the fragment and
/// the browser token in its cookie, and nothing else.
fn assert_signed_in(res: &TestResponse) -> FinishedSignIn {
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
    let loc = location(res);
    let secret = loc
        .strip_prefix("/sign-in/sso#h=")
        .unwrap_or_else(|| panic!("unexpected redirect {loc}"));
    assert!(secret.len() >= 43 && !secret.contains('&'), "{loc}");
    let cookie = res
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("lullaby_sso_handoff=") && !v.starts_with("lullaby_sso_handoff=;"))
        .unwrap_or_else(|| panic!("no handoff cookie in {:?}", res.headers))
        .to_string();
    for attribute in ["HttpOnly", "SameSite=Lax", "Path=/sso/", "Max-Age=60"] {
        assert!(
            cookie.contains(attribute),
            "{attribute} missing in {cookie}"
        );
    }
    FinishedSignIn {
        secret: secret.to_string(),
        cookie: cookie.split(';').next().unwrap_or_default().to_string(),
    }
}

/// The sign-in needs the person to prove the account: a 303 to the confirm page
/// with the pending link's secret in the fragment and the browser token in a cookie that lives
/// as long as the link (ten minutes). Nothing is signed in and nothing is linked.
fn assert_needs_proof(res: &TestResponse) -> FinishedSignIn {
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
    let loc = location(res);
    let secret = loc
        .strip_prefix("/sign-in/sso-confirm#p=")
        .unwrap_or_else(|| panic!("unexpected redirect {loc}"));
    assert!(secret.len() >= 43 && !secret.contains('&'), "{loc}");
    let cookie = res
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("lullaby_sso_handoff=") && !v.starts_with("lullaby_sso_handoff=;"))
        .unwrap_or_else(|| panic!("no pending cookie in {:?}", res.headers))
        .to_string();
    for attribute in ["HttpOnly", "SameSite=Lax", "Path=/sso/", "Max-Age=600"] {
        assert!(
            cookie.contains(attribute),
            "{attribute} missing in {cookie}"
        );
    }
    FinishedSignIn {
        secret: secret.to_string(),
        cookie: cookie.split(';').next().unwrap_or_default().to_string(),
    }
}

/// What a finished sign-in leaves with the browser.
struct FinishedSignIn {
    /// The handoff secret (the URL fragment).
    secret: String,
    /// `lullaby_sso_handoff=<token>`, as the browser sends it back.
    cookie: String,
}

/// Run a full SP-initiated sign-in with `spec_edit` applied to the response.
async fn sp_initiated(env: &Env, fx: &Fixture, edit: impl FnOnce(&mut Spec)) -> TestResponse {
    let (relay, request_id, cookie) = start(env, fx).await;
    let mut spec = fx.spec(&request_id);
    edit(&mut spec);
    let response = b64(&sign(&env.idp, &spec));
    post_acs_with(env, &fx.slug, &response, Some(&relay), Some(&cookie)).await
}

async fn failure_events(env: &Env, fx: &Fixture) -> Vec<lullaby_common::audit::StoredAuditEvent> {
    env.state
        .storage
        .audit()
        .list_events(&lullaby_storage::audit::AuditEventFilter {
            organization_id: Some(fx.org.id),
            key_prefix: Some("Interaction.SignIn".to_string()),
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap()
        .events
}

/// The link key of a connection that maps no id attribute.
fn nameid_key() -> String {
    format!("saml|{IDP_ENTITY}|nameid")
}

/// The link key of a connection that maps `attribute` as the user id.
fn attr_key(attribute: &str) -> String {
    format!("saml|{IDP_ENTITY}|attr:{attribute}")
}

/// An account with a seat in the organization and a link for `subject` under `idp_key`, as an
/// earlier sign-in leaves them. Its address is not on the verified domain.
async fn seed_linked_user(
    env: &Env,
    fx: &mut Fixture,
    idp_key: &str,
    subject: &str,
    name_id_format: Option<&str>,
) -> User {
    seed_linked_user_at(
        env,
        fx,
        idp_key,
        subject,
        name_id_format,
        format!("linked-{}@example.invalid", Uuid::new_v4()),
    )
    .await
}

/// [`seed_linked_user`] for an account whose (unverified) address is `address`.
async fn seed_linked_user_at(
    env: &Env,
    fx: &mut Fixture,
    idp_key: &str,
    subject: &str,
    name_id_format: Option<&str>,
    address: String,
) -> User {
    let mut user = User::new(address, String::new());
    user.role = UserRole::User;
    env.state.storage.users().create(&user).await.unwrap();
    fx.users.push(user.id);
    env.state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(
            fx.org.id,
            user.id,
            MemberRole::Member,
        ))
        .await
        .unwrap();
    let mut tx = env.state.storage.begin().await.unwrap();
    env.state
        .storage
        .sso_links()
        .insert_in(
            &mut tx,
            &SsoLink {
                organization_id: fx.org.id,
                idp_key: idp_key.to_string(),
                subject: subject.to_string(),
                name_id_format: name_id_format.map(str::to_string),
                user_id: user.id,
                linked_at: Utc::now(),
                linked_via: LinkedVia::Migrated,
            },
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    user
}

// ── Tests: sign-in ──────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn sp_initiated_sign_in_ends_in_a_handoff_for_a_session_bound_to_the_organization() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let mixed_case = fx
        .email("Asha.Rao")
        .replace(&fx.domain, &fx.domain.to_uppercase());
    let res = sp_initiated(&env, &fx, |s| s.attrs[0].1 = format!("  {mixed_case} ")).await;
    let finished = assert_signed_in(&res);
    let (handoff, session) = handoff_session(&env.state, &finished.secret).await;
    assert_eq!(handoff.initiated, lullaby_storage::Initiated::Sp);
    assert_eq!(session.sso_org_id, Some(fx.org.id));
    assert_eq!(session.client_id, None);
    assert_eq!(session.assurance.amr, vec!["sso".to_string()]);

    // The user was created with the lower-cased, trimmed address, and joined the organization
    // with the SAML identity (external id = NameID: no id attribute is mapped).
    let user = env
        .state
        .storage
        .users()
        .get_by_email(&fx.email("asha.rao"))
        .await
        .unwrap()
        .expect("user created");
    let member = env
        .state
        .storage
        .organizations()
        .get_member(fx.org.id, user.id)
        .await
        .unwrap()
        .expect("member added");
    let identity = member.sso_identity.expect("identity linked");
    assert_eq!(identity.provider_type, SsoProviderType::Saml);
    assert!(identity.external_id.starts_with("nameid-"));
    assert_eq!(identity.name.as_deref(), Some("Asha Rao"));

    // The account is the organization's, with an unverified e-mail credential, and linked to
    // the NameID at this IdP; the link keeps the NameID format it was made under.
    let storage = &env.state.storage;
    assert_eq!(
        storage.users().managed_by_org(user.id).await.unwrap(),
        Some(fx.org.id)
    );
    let credential = storage
        .credentials()
        .find_by_identifier(CredentialType::Email, &fx.email("asha.rao"))
        .await
        .unwrap()
        .expect("e-mail credential");
    assert_eq!(credential.user_id, user.id);
    assert!(!credential.is_verified);
    let link = storage
        .sso_links()
        .get(fx.org.id, &nameid_key(), &identity.external_id)
        .await
        .unwrap()
        .expect("link made");
    assert_eq!(link.user_id, user.id);
    assert_eq!(link.linked_via, LinkedVia::Provisioned);
    assert_eq!(link.name_id_format.as_deref(), Some("emailAddress"));
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mapped_id_attribute_is_the_external_id_not_the_name_id() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            id_attribute: Some("employeeId"),
            ..OrgOpts::default()
        },
    )
    .await;
    let res = sp_initiated(&env, &fx, |s| {
        s.attrs.push(("employeeId".into(), "emp-1042".into()))
    })
    .await;
    assert_signed_in(&res);
    let member = env
        .state
        .storage
        .organizations()
        .get_member_by_sso_external_id(fx.org.id, "saml", "emp-1042")
        .await
        .unwrap()
        .expect("member found by the mapped id");
    assert_eq!(member.sso_identity.unwrap().external_id, "emp-1042");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_response_without_the_mapped_id_attribute_is_refused() {
    // No falling back to the NameID, which an IdP may reassign.
    let Some(env) = env(true).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            id_attribute: Some("employeeId"),
            ..OrgOpts::default()
        },
    )
    .await;
    for attrs in [None, Some("   ")] {
        let res = sp_initiated(&env, &fx, |s| {
            if let Some(blank) = attrs {
                s.attrs.push(("employeeId".into(), blank.into()))
            }
        })
        .await;
        assert_refused(&res, "sso_email_missing");
    }
    let events = failure_events(&env, &fx).await;
    assert!(
        events
            .iter()
            .any(|e| e.error.as_deref() == Some("subject_missing")),
        "{events:?}"
    );
    assert!(env
        .state
        .storage
        .users()
        .get_by_email(&fx.email("asha.rao"))
        .await
        .unwrap()
        .is_none());

    // With the attribute the same response signs in, and the link is under the attribute's key.
    let res = sp_initiated(&env, &fx, |s| {
        s.attrs.push(("employeeId".into(), " emp-2001 ".into()))
    })
    .await;
    assert_signed_in(&res);
    let link = env
        .state
        .storage
        .sso_links()
        .get(fx.org.id, &attr_key("employeeId"), "emp-2001")
        .await
        .unwrap()
        .expect("link under the attribute's key, trimmed");
    assert_eq!(link.name_id_format, None);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_name_id_an_idp_may_reassign_is_trusted_only_with_the_address_it_was_linked_under() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let with = |name_id: &'static str, local: &str| {
        let address = fx.email(local);
        move |s: &mut Spec| {
            s.name_id = name_id.to_string();
            s.attrs[0].1 = address;
        }
    };

    // The first sign-in creates the account and links the NameID (format `emailAddress`).
    let res = sp_initiated(&env, &fx, with("nid-reassigned", "asha.rao")).await;
    assert_signed_in(&res);
    let link = env
        .state
        .storage
        .sso_links()
        .get(fx.org.id, &nameid_key(), "nid-reassigned")
        .await
        .unwrap()
        .expect("link made");

    // The IdP reassigns the NameID to a colleague with another address on the domain: the link
    // does not match, the sign-in needs a proof of the linked account, and no account
    // is made.
    let res = sp_initiated(&env, &fx, with("nid-reassigned", "ceo")).await;
    assert_needs_proof(&res);
    assert!(env
        .state
        .storage
        .users()
        .get_by_email(&fx.email("ceo"))
        .await
        .unwrap()
        .is_none());

    // The same NameID with the address it was linked under signs in.
    let res = sp_initiated(&env, &fx, with("nid-reassigned", "asha.rao")).await;
    assert_signed_in(&res);
    assert_eq!(link.name_id_format.as_deref(), Some("emailAddress"));
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn under_an_email_name_id_a_managed_account_needs_no_verified_address_and_others_do() {
    // §A.4 exception: an account this organization's SSO created has an unverified address, and
    // the default `emailAddress` NameID must still let it sign in again. Any other account
    // needs a verified address for the link to match.
    let Some(env) = env(true).await else { return };
    let mut fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let storage = env.state.storage.clone();

    // Managed: created by the first sign-in (address unverified), signs in twice more.
    for _ in 0..3 {
        let res = sp_initiated(&env, &fx, |s| s.name_id = "nid-managed".into()).await;
        assert_signed_in(&res);
    }
    let managed = storage
        .users()
        .get_by_email(&fx.email("asha.rao"))
        .await
        .unwrap()
        .unwrap();
    assert!(!managed.email_verified);
    assert_eq!(
        storage.users().managed_by_org(managed.id).await.unwrap(),
        Some(fx.org.id)
    );

    // Not managed, same setup (linked under `emailAddress`, address unverified): needs a proof.
    let ops_address = fx.email("ops");
    let mut other = seed_linked_user_at(
        &env,
        &mut fx,
        &nameid_key(),
        "nid-unmanaged",
        Some("emailAddress"),
        ops_address.clone(),
    )
    .await;
    assert_eq!(
        storage.users().managed_by_org(other.id).await.unwrap(),
        None
    );
    let ops = |s: &mut Spec| {
        s.name_id = "nid-unmanaged".into();
        s.attrs[0].1 = ops_address.clone();
    };
    let res = sp_initiated(&env, &fx, ops).await;
    assert_needs_proof(&res);

    // With the address verified the same link matches.
    other.email_verified = true;
    storage.users().update(&other).await.unwrap();
    let res = sp_initiated(&env, &fx, ops).await;
    assert_signed_in(&res);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_persistent_name_id_is_the_person_whatever_address_the_idp_sends() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            name_id_format: Some("persistent"),
            ..OrgOpts::default()
        },
    )
    .await;
    let res = sp_initiated(&env, &fx, |s| s.name_id = "nid-persistent".into()).await;
    assert_signed_in(&res);
    let link = env
        .state
        .storage
        .sso_links()
        .get(fx.org.id, &nameid_key(), "nid-persistent")
        .await
        .unwrap()
        .expect("link made");
    assert_eq!(link.name_id_format.as_deref(), Some("persistent"));

    // Another address, same NameID: the same person, and no second account.
    let res = sp_initiated(&env, &fx, |s| {
        s.name_id = "nid-persistent".into();
        s.attrs[0].1 = fx.email("ceo");
    })
    .await;
    assert_signed_in(&res);
    assert!(env
        .state
        .storage
        .users()
        .get_by_email(&fx.email("ceo"))
        .await
        .unwrap()
        .is_none());
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_name_id_is_the_email_when_the_format_is_email_and_no_attribute_is_sent() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let res = sp_initiated(&env, &fx, |s| {
        s.attrs.clear();
        s.name_id = fx.email("asha.rao");
    })
    .await;
    assert_signed_in(&res);

    // No attribute and a NameID that is not an address: nothing to sign in.
    let res = sp_initiated(&env, &fx, |s| s.attrs.clear()).await;
    assert_refused(&res, "sso_email_missing");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_response_signed_by_another_key_is_refused() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let (relay, request_id, cookie) = start(&env, &fx).await;
    let attacker = new_idp();
    let response = b64(&sign(&attacker, &fx.spec(&request_id)));
    let res = post_acs_with(&env, &fx.slug, &response, Some(&relay), Some(&cookie)).await;
    assert_refused(&res, "sso_provider_error");
    assert!(env
        .state
        .storage
        .users()
        .get_by_email(&fx.email("asha.rao"))
        .await
        .unwrap()
        .is_none());

    // The audit row says why, by code, and holds no address or XML.
    let events = failure_events(&env, &fx).await;
    let event = events
        .iter()
        .find(|e| e.error.is_some())
        .expect("failure audited");
    assert_eq!(event.error.as_deref(), Some("verification_failed"));
    let dump = serde_json::to_string(&events).unwrap();
    assert!(
        !dump.contains("asha") && !dump.contains("Assertion"),
        "{dump}"
    );
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unsigned_response_is_refused() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let (relay, request_id, cookie) = start(&env, &fx).await;
    let spec = fx.spec(&request_id);
    let response = build_response_template(
        &env.idp.cert,
        &spec.name_id,
        &spec.audience,
        IDP_ENTITY,
        &spec.acs,
        &spec.in_response_to,
        &[],
    );
    let res = post_acs_with(
        &env,
        &fx.slug,
        &b64(&response.to_string().unwrap()),
        Some(&relay),
        Some(&cookie),
    )
    .await;
    assert_refused(&res, "sso_provider_error");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_attribute_changed_after_signing_is_refused() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let (relay, request_id, cookie) = start(&env, &fx).await;
    let signed = sign(&env.idp, &fx.spec(&request_id));
    let tampered = signed.replace(&fx.email("asha.rao"), &fx.email("ceo"));
    assert_ne!(signed, tampered, "the address appears in the response");
    let res = post_acs_with(&env, &fx.slug, &b64(&tampered), Some(&relay), Some(&cookie)).await;
    assert_refused(&res, "sso_provider_error");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_response_for_another_request_is_refused() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let res = sp_initiated(&env, &fx, |s| s.in_response_to = "id-someone-elses".into()).await;
    assert_refused(&res, "sso_provider_error");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_expired_assertion_is_refused() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let res = sp_initiated(&env, &fx, |s| {
        s.issued = Utc::now() - Duration::hours(1);
        s.not_on_or_after = Utc::now() - Duration::minutes(30);
    })
    .await;
    assert_refused(&res, "sso_provider_error");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_assertion_for_another_audience_is_refused() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let res = sp_initiated(&env, &fx, |s| {
        s.audience = "https://other-sp.example.test/metadata".into()
    })
    .await;
    assert_refused(&res, "sso_provider_error");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_relay_state_works_once() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let (relay, request_id, cookie) = start(&env, &fx).await;
    let response = b64(&sign(&env.idp, &fx.spec(&request_id)));
    let first = post_acs_with(&env, &fx.slug, &response, Some(&relay), Some(&cookie)).await;
    assert_signed_in(&first);
    // The same form again: the state is gone, and IdP-initiated sign-in is off.
    let second = post_acs_with(&env, &fx.slug, &response, Some(&relay), Some(&cookie)).await;
    assert_refused(&second, "sso_not_configured");
    fx.cleanup(&env).await;
}

// ── Tests: browser binding (login CSRF) ─────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn login_sets_a_cross_site_binding_cookie_and_the_state_keeps_only_its_hash() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, OrgOpts::default()).await;
    let uri = format!("/sso/{}/login", fx.slug);
    let res = request(&env.app, Method::GET, &uri).await;
    assert_eq!(res.status, StatusCode::TEMPORARY_REDIRECT, "{}", res.text());
    let line = bind_set_cookie(&res);
    // The IdP's POST is cross-site, so the cookie is `SameSite=None`; the test config's issuer
    // is http, so no `Secure` (the unit test in `sso.rs` covers https).
    for attribute in ["HttpOnly", "SameSite=None", "Path=/sso/", "Max-Age=600"] {
        assert!(line.contains(attribute), "{attribute} missing in {line}");
    }
    let token = bind_cookie_pair(&res)
        .and_then(|pair| pair.strip_prefix("lullaby_sso_bind=").map(str::to_string))
        .unwrap();
    assert!(token.len() >= 43, "32 random bytes, base64: {token}");
    let url = reqwest::Url::parse(&location(&res)).unwrap();
    let relay = url
        .query_pairs()
        .find(|(k, _)| k == "RelayState")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    let row = env
        .state
        .storage
        .organizations()
        .get_sso_state(&relay)
        .await
        .unwrap()
        .unwrap();
    let hash = row.browser_token_hash.expect("the state stores a hash");
    assert_eq!(hash, hex::encode(sha2::Sha256::digest(token.as_bytes())));
    assert_ne!(hash, token);
    assert!(!location(&res).contains(&token));
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_with_the_login_cookie_works_and_the_cookie_is_cleared() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let res = sp_initiated(&env, &fx, |_| {}).await;
    assert_signed_in(&res);
    assert_bind_cookie_cleared(&res);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_response_posted_by_a_browser_without_the_cookie_is_refused() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    // The attacker started this sign-in and captured the IdP's response; the victim's browser
    // posts it and holds no cookie.
    let (relay, request_id, cookie) = start(&env, &fx).await;
    let response = b64(&sign(&env.idp, &fx.spec(&request_id)));
    let res = post_acs(&env, &fx.slug, &response, Some(&relay)).await;
    assert_refused(&res, "sso_invalid_state");
    assert_bind_cookie_cleared(&res);
    let events = failure_events(&env, &fx).await;
    let event = events
        .iter()
        .find(|e| e.error.as_deref() == Some("browser_mismatch"))
        .unwrap_or_else(|| panic!("no browser_mismatch audit row: {events:?}"));
    assert_eq!(event.metadata.as_ref().unwrap()["method"], "saml");
    let dump = serde_json::to_string(&events).unwrap();
    assert!(!dump.contains("asha") && !dump.contains(&cookie), "{dump}");
    assert!(env
        .state
        .storage
        .users()
        .get_by_email(&fx.email("asha.rao"))
        .await
        .unwrap()
        .is_none());
    // The state is spent: the attacker's own browser cannot finish it either.
    let res = post_acs_with(&env, &fx.slug, &response, Some(&relay), Some(&cookie)).await;
    assert_refused(&res, "sso_not_configured");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_captured_sp_initiated_response_cannot_be_posted_as_idp_initiated() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            idp_initiated: true,
            ..OrgOpts::default()
        },
    )
    .await;
    // The attacker started a sign-in, captured the IdP's response, and strips the RelayState
    // (or swaps in one nobody issued) so that the ACS takes it for an IdP-initiated response,
    // which needs no state and so no cookie.
    let (_relay, request_id, _cookie) = start(&env, &fx).await;
    let captured = b64(&sign(&env.idp, &fx.spec(&request_id)));
    for relay in [None, Some("never-issued")] {
        let res = post_acs(&env, &fx.slug, &captured, relay).await;
        assert_refused(&res, "sso_provider_error");
        assert_bind_cookie_cleared(&res);
    }
    let events = failure_events(&env, &fx).await;
    let refused = events
        .iter()
        .filter(|e| e.error.as_deref() == Some("unsolicited_with_request_id"))
        .count();
    assert_eq!(refused, 2, "{events:?}");
    assert_eq!(
        events
            .iter()
            .find(|e| e.error.as_deref() == Some("unsolicited_with_request_id"))
            .and_then(|e| e.metadata.as_ref())
            .map(|m| m["method"].clone()),
        Some(json!("saml"))
    );
    assert!(env
        .state
        .storage
        .users()
        .get_by_email(&fx.email("asha.rao"))
        .await
        .unwrap()
        .is_none());

    // A genuine IdP-initiated response, with the flag on, still signs in.
    let genuine = b64(&sign(&env.idp, &fx.unsolicited()));
    let res = post_acs(&env, &fx.slug, &genuine, None).await;
    assert_signed_in(&res);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cookie_for_another_state_or_a_made_up_one_is_refused() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let (_, _, mine) = start(&env, &fx).await;
    for (case, cookie) in [
        ("another state's cookie", mine.as_str()),
        ("made-up value", "lullaby_sso_bind=made-up"),
        ("empty value", "lullaby_sso_bind="),
        ("other cookie name", "other=abc"),
    ] {
        let (relay, request_id, _) = start(&env, &fx).await;
        let response = b64(&sign(&env.idp, &fx.spec(&request_id)));
        let res = post_acs_with(&env, &fx.slug, &response, Some(&relay), Some(cookie)).await;
        assert_eq!(res.status, StatusCode::SEE_OTHER, "{case}: {}", res.text());
        assert_eq!(location(&res), "/sign-in/sso#e=sso_invalid_state", "{case}");
        assert_bind_cookie_cleared(&res);
    }
    let events = failure_events(&env, &fx).await;
    assert_eq!(
        events
            .iter()
            .filter(|e| e.error.as_deref() == Some("browser_mismatch"))
            .count(),
        4,
        "{events:?}"
    );
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_state_written_before_the_migration_has_no_hash_and_is_refused() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let now = Utc::now();
    let relay = format!("old-{}", Uuid::new_v4().simple());
    env.state
        .storage
        .organizations()
        .save_sso_state(&lullaby_common::SsoLoginState {
            id: relay.clone(),
            organization_id: fx.org.id,
            redirect_uri: None,
            client_id: None,
            pkce_verifier: None,
            nonce: None,
            request_id: Some("id-old".into()),
            browser_token_hash: None,
            flow_id: None,
            reauth_session_id: None,
            reauth_purpose: None,
            test_target: None,
            test_version: None,
            test_actor_id: None,
            test_setup_link_id: None,
            created_at: now,
            expires_at: now + Duration::minutes(5),
        })
        .await
        .unwrap();
    let response = b64(&sign(&env.idp, &fx.spec("id-old")));
    let res = post_acs_with(
        &env,
        &fx.slug,
        &response,
        Some(&relay),
        Some("lullaby_sso_bind=anything"),
    )
    .await;
    assert_refused(&res, "sso_invalid_state");
    assert_bind_cookie_cleared(&res);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn idp_initiated_sign_in_does_not_need_the_cookie_and_still_clears_it() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            idp_initiated: true,
            ..OrgOpts::default()
        },
    )
    .await;
    // No state row, no cookie.
    let response = b64(&sign(&env.idp, &fx.unsolicited()));
    let res = post_acs(&env, &fx.slug, &response, None).await;
    assert_signed_in(&res);
    assert_bind_cookie_cleared(&res);
    // A stale or foreign cookie does not get in its way.
    let response = b64(&sign(&env.idp, &fx.unsolicited()));
    let res = post_acs_with(
        &env,
        &fx.slug,
        &response,
        None,
        Some("lullaby_sso_bind=stale"),
    )
    .await;
    assert_signed_in(&res);
    assert_bind_cookie_cleared(&res);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_cookie_is_cleared_on_every_kind_of_failure() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    // A response that does not verify.
    let (relay, request_id, cookie) = start(&env, &fx).await;
    let response = b64(&sign(&new_idp(), &fx.spec(&request_id)));
    let res = post_acs_with(&env, &fx.slug, &response, Some(&relay), Some(&cookie)).await;
    assert_refused(&res, "sso_provider_error");
    assert_bind_cookie_cleared(&res);
    // A state nobody issued.
    let res = post_acs_with(
        &env,
        &fx.slug,
        &response,
        Some("never-issued"),
        Some(&cookie),
    )
    .await;
    assert_refused(&res, "sso_not_configured");
    assert_bind_cookie_cleared(&res);
    // An unknown organization.
    let res = post_acs(&env, "no-such-org-xyz", &response, Some(&relay)).await;
    assert_refused(&res, "sso_not_configured");
    assert_bind_cookie_cleared(&res);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_relay_state_of_another_organization_is_refused() {
    let Some(env) = env(true).await else { return };
    let opts = OrgOpts {
        verified_domain: true,
        ..OrgOpts::default()
    };
    let a = fixture(&env, opts.clone()).await;
    let b = fixture(&env, opts).await;
    let (relay_of_b, request_id, _) = start(&env, &b).await;
    // A response valid for A, answering B's request, with B's state.
    let response = b64(&sign(&env.idp, &a.spec(&request_id)));
    let res = post_acs(&env, &a.slug, &response, Some(&relay_of_b)).await;
    assert_refused(&res, "sso_invalid_state");
    // The state was taken: B's own sign-in with it no longer works either.
    let b_response = b64(&sign(&env.idp, &b.spec(&request_id)));
    let res = post_acs(&env, &b.slug, &b_response, Some(&relay_of_b)).await;
    assert_refused(&res, "sso_not_configured");
    a.cleanup(&env).await;
    b.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn idp_initiated_sign_in_is_off_unless_the_organization_turns_it_on() {
    let Some(env) = env(true).await else { return };
    let off = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let response = b64(&sign(&env.idp, &off.unsolicited()));
    let res = post_acs(&env, &off.slug, &response, None).await;
    assert_refused(&res, "sso_not_configured");
    let res = post_acs(&env, &off.slug, &response, Some("never-issued")).await;
    assert_refused(&res, "sso_not_configured");

    let on = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            idp_initiated: true,
            ..OrgOpts::default()
        },
    )
    .await;
    // The RelayState is ignored: it picks nothing.
    let response = b64(&sign(&env.idp, &on.unsolicited()));
    let res = post_acs(
        &env,
        &on.slug,
        &response,
        Some("https://evil.example.test/"),
    )
    .await;
    assert_signed_in(&res);
    off.cleanup(&env).await;
    on.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_replayed_assertion_is_refused_and_audited_by_hash() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            idp_initiated: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let response = b64(&sign(&env.idp, &fx.unsolicited()));
    let first = post_acs(&env, &fx.slug, &response, None).await;
    assert_signed_in(&first);
    let second = post_acs(&env, &fx.slug, &response, None).await;
    assert_refused(&second, "sso_provider_error");

    let events = failure_events(&env, &fx).await;
    let event = events
        .iter()
        .find(|e| e.error.as_deref() == Some("assertion_replayed"))
        .expect("replay audited");
    let meta = event.metadata.as_ref().unwrap();
    assert_eq!(meta["reason"], "assertion_replayed");
    assert_eq!(meta["assertion_id_sha256"].as_str().unwrap().len(), 64);
    assert!(!serde_json::to_string(&events).unwrap().contains("asha"));
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_cache_the_replay_guard_fails_closed_with_503() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let res = sp_initiated(&env, &fx, |_| {}).await;
    assert_refused(&res, "sso_unavailable");
    assert!(env
        .state
        .storage
        .users()
        .get_by_email(&fx.email("asha.rao"))
        .await
        .unwrap()
        .is_none());
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_address_outside_the_verified_domains_is_refused() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let res = sp_initiated(&env, &fx, |s| {
        s.attrs[0].1 = format!("asha.rao@not-{}", fx.domain)
    })
    .await;
    assert_refused(&res, "sso_domain_not_allowed");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_organization_without_verified_domains_admits_no_new_user_but_keeps_linked_ones() {
    let Some(env) = env(true).await else { return };
    let mut fx = fixture(
        &env,
        OrgOpts {
            id_attribute: Some("employeeId"),
            ..OrgOpts::default()
        },
    )
    .await;
    // A new user: refused, however plausible the address.
    let res = sp_initiated(&env, &fx, |s| {
        s.attrs.push(("employeeId".into(), "emp-new".into()))
    })
    .await;
    assert_refused(&res, "sso_domain_not_allowed");

    // A user whose subject is linked at this IdP signs in, whatever the address the IdP sends
    // now.
    let user = seed_linked_user(&env, &mut fx, &attr_key("employeeId"), "emp-7", None).await;
    let res = sp_initiated(&env, &fx, |s| {
        s.attrs.push(("employeeId".into(), "emp-7".into()))
    })
    .await;
    assert_signed_in(&res);
    let after = env
        .state
        .storage
        .organizations()
        .get_member(fx.org.id, user.id)
        .await
        .unwrap()
        .unwrap();
    assert!(after.last_sso_login.is_some());
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_domain_verified_through_the_api_admits_the_first_saml_user() {
    let Some(env) = env(true).await else { return };
    // SAML is configured; the organization has not verified any domain yet.
    let fx = fixture(&env, OrgOpts::default()).await;
    let res = sp_initiated(&env, &fx, |_| {}).await;
    assert_refused(&res, "sso_domain_not_allowed");
    assert!(env
        .state
        .storage
        .users()
        .get_by_email(&fx.email("asha.rao"))
        .await
        .unwrap()
        .is_none());

    // The owner adds the domain and publishes the TXT record.
    let added = authed(
        &env.app,
        Method::POST,
        &format!("/organizations/{}/domains", fx.org.id),
        &fx.owner_token,
        Some(&json!({ "domain": fx.domain.to_uppercase() })),
    )
    .await;
    assert_eq!(added.status, StatusCode::OK, "{}", added.text());
    let (id, token) = (
        added.json()["id"].as_str().unwrap().to_string(),
        added.json()["verification_token"]
            .as_str()
            .unwrap()
            .to_string(),
    );
    let verify_uri = format!("/organizations/{}/domains/{id}/verify", fx.org.id);
    let verify = || authed(&env.app, Method::POST, &verify_uri, &fx.owner_token, None);

    // Before the record is there: pending, and the user is still refused.
    let res = verify().await;
    assert_eq!(res.json()["detail"], "txt_not_found", "{}", res.text());
    assert!(!res.json()["verified"].as_bool().unwrap());
    env.state
        .cache
        .delete(&format!("domain_verify:{id}"))
        .await
        .unwrap(); // skip the 30-second wait between two checks
    let res = sp_initiated(&env, &fx, |_| {}).await;
    assert_refused(&res, "sso_domain_not_allowed");

    // With the record: verified, and the same sign-in now creates the user and the membership.
    env.probe.set_txt(
        &format!("_lullaby-verification.{}", fx.domain),
        Ok(vec![token]),
    );
    let res = verify().await;
    assert_eq!(res.json()["verified"], true, "{}", res.text());
    // The organization started enterprise SSO when it configured SAML, so verifying does not
    // approve the domain (QB1): it does not govern yet.
    let res = sp_initiated(&env, &fx, |_| {}).await;
    assert_refused(&res, "sso_domain_not_allowed");
    // An owner approves it (the route and its proof are covered in sso_domain_approval_tests).
    let mut tx = env.state.storage.begin().await.unwrap();
    env.state
        .storage
        .organizations()
        .approve_domain_in(&mut tx, fx.org.id, id.parse().unwrap(), fx.org.owner_id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let res = sp_initiated(&env, &fx, |_| {}).await;
    assert_signed_in(&res);
    let user = env
        .state
        .storage
        .users()
        .get_by_email(&fx.email("asha.rao"))
        .await
        .unwrap()
        .expect("user created");
    let member = env
        .state
        .storage
        .organizations()
        .get_member(fx.org.id, user.id)
        .await
        .unwrap()
        .expect("member added");
    assert_eq!(
        member.sso_identity.expect("identity linked").provider_type,
        SsoProviderType::Saml
    );

    // Another person (another NameID) with an address on another domain is still refused.
    let res = sp_initiated(&env, &fx, |s| {
        s.name_id = "nameid-other-person".to_string();
        s.attrs[0].1 = "asha.rao@other.example.invalid".to_string()
    })
    .await;
    assert_refused(&res, "sso_domain_not_allowed");
    fx.cleanup(&env).await;
}

// ── Tests: configuration and metadata ───────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn configure_takes_exactly_one_source_and_refuses_bad_metadata_urls() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, OrgOpts::default()).await;
    let cases = [
        (json!({}), "no source"),
        (
            json!({"metadata_url": "https://idp.example.com/m", "metadata_xml": "<x/>"}),
            "two sources",
        ),
        (
            json!({"metadata_url": "https://idp.example.com/m", "idp_entity_id": "x"}),
            "url and manual",
        ),
        (json!({"idp_entity_id": "x"}), "partial manual fields"),
        (
            json!({"metadata_url": "http://idp.example.com/metadata"}),
            "plain http",
        ),
        (
            json!({"metadata_url": "https://127.0.0.1/metadata"}),
            "loopback",
        ),
        (
            json!({"metadata_url": "https://169.254.169.254/latest/meta-data/"}),
            "cloud metadata address",
        ),
        (
            json!({"metadata_url": "https://localhost/metadata"}),
            "localhost",
        ),
        (json!({"metadata_xml": "<not-metadata/>"}), "not metadata"),
    ];
    for (body, why) in cases {
        let res = configure(&env, &fx, &body).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{why}: {}", res.text());
    }
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_expired_idp_certificate_is_refused_at_configure() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, OrgOpts::default()).await;
    let res = configure(
        &env,
        &fx,
        &json!({
            "idp_entity_id": IDP_ENTITY,
            "idp_sso_url": "https://idp.example.test/sso",
            "idp_certificate": expired_cert_pem(),
        }),
    )
    .await;
    assert_error(
        &res,
        StatusCode::BAD_REQUEST,
        "The IdP signing certificate has expired",
    );
    // A certificate that is not one is refused too.
    let res = configure(
        &env,
        &fx,
        &json!({
            "idp_entity_id": IDP_ENTITY,
            "idp_sso_url": "https://idp.example.test/sso",
            "idp_certificate": "not a certificate",
        }),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn idp_initiated_needs_a_registered_client_with_a_redirect_uri() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, OrgOpts::default()).await;
    let base = |client: Value| {
        json!({
            "idp_entity_id": IDP_ENTITY,
            "idp_sso_url": "https://idp.example.test/sso",
            "idp_certificate": env.idp.pem,
            "allow_idp_initiated": true,
            "idp_initiated_client_id": client,
        })
    };
    for client in [json!(null), json!("no-such-client")] {
        let res = configure(&env, &fx, &base(client)).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    }
    let bare = fixture(
        &env,
        OrgOpts {
            client_without_redirect: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let res = configure(&env, &fx, &base(json!(bare.client_id))).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    let res = configure(&env, &fx, &base(json!(fx.client_id))).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    bare.cleanup(&env).await;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn configuration_is_for_owners_and_admins_and_reports_the_sp_values() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, OrgOpts::default()).await;

    // Configure answered with the SP values (the fixture asserted 200); read them back.
    let res = authed(
        &env.app,
        Method::GET,
        &format!("/organizations/{}/sso", fx.org.id),
        &fx.owner_token,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["type"], "saml");
    assert_eq!(body["entity_id"], fx.entity_id());
    assert_eq!(body["acs_url"], fx.acs());
    assert_eq!(
        body["metadata_url"],
        format!("{ISSUER}/sso/saml/{}/metadata", fx.slug)
    );
    assert_eq!(body["idp_entity_id"], IDP_ENTITY);
    assert_eq!(body["allow_idp_initiated"], false);
    let expires: DateTime<Utc> = body["certificate_expires_at"]
        .as_str()
        .expect("certificate_expires_at")
        .parse()
        .unwrap();
    assert!((expires - Utc::now()).num_days() >= 29);
    assert!(!body.to_string().contains("PRIVATE"));

    // A plain member cannot configure or refresh; an outsider cannot read.
    let (member, member_token) = user_with_token(&env.state, UserRole::User).await;
    env.state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(
            fx.org.id,
            member.id,
            MemberRole::Member,
        ))
        .await
        .unwrap();
    for path in ["sso/saml", "sso/saml/refresh-metadata"] {
        let res = authed(
            &env.app,
            Method::POST,
            &format!("/organizations/{}/{path}", fx.org.id),
            &member_token,
            Some(&json!({"idp_entity_id": "x"})),
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{path}");
    }
    let (outsider, outsider_token) = user_with_token(&env.state, UserRole::User).await;
    let res = authed(
        &env.app,
        Method::GET,
        &format!("/organizations/{}/sso", fx.org.id),
        &outsider_token,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);

    // The owner refreshing a setup that was not made from a metadata URL: nothing to fetch.
    let res = authed(
        &env.app,
        Method::POST,
        &format!("/organizations/{}/sso/saml/refresh-metadata", fx.org.id),
        &fx.owner_token,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());

    let _ = env.state.storage.users().delete(member.id).await;
    let _ = env.state.storage.users().delete(outsider.id).await;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sp_metadata_is_public_and_lists_the_acs_and_the_logout_endpoints_of_a_keyed_connection() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, OrgOpts::default()).await;
    let res = request(
        &env.app,
        Method::GET,
        &format!("/sso/saml/{}/metadata", fx.slug),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.content_type(), "application/samlmetadata+xml");
    let xml = res.text();
    assert!(
        xml.contains(&format!("entityID=\"{}\"", fx.entity_id())),
        "{xml}"
    );
    assert!(xml.contains(&fx.acs()));
    // The fixture's connection has an SP key: its logout endpoints are advertised.
    assert!(xml.contains("SingleLogoutService"));
    assert!(xml.contains(&format!("{ISSUER}/sso/saml/{}/slo", fx.slug)));
    assert!(!xml.contains("localhost:8080"));
    let res = request(&env.app, Method::GET, "/sso/saml/no-such-org-xyz/metadata").await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_or_redirect_uri_on_the_login_url_is_ignored() {
    // The sign-in ends in the hosted page's handoff, never in a redirect to a client, so an old
    // caller's parameters pick nothing: not even an unregistered redirect URI is read.
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, OrgOpts::default()).await;
    let uri = format!(
        "/sso/{}/login?client_id=no-such-client&redirect_uri=https%3A%2F%2Fevil.example.test%2F",
        fx.slug
    );
    let res = request(&env.app, Method::GET, &uri).await;
    assert_eq!(res.status, StatusCode::TEMPORARY_REDIRECT, "{}", res.text());
    let url = reqwest::Url::parse(&location(&res)).unwrap();
    let relay = url
        .query_pairs()
        .find(|(k, _)| k == "RelayState")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    let row = env
        .state
        .storage
        .organizations()
        .get_sso_state(&relay)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((row.client_id, row.redirect_uri), (None, None));
    fx.cleanup(&env).await;
}

// ── Tests: IdP MFA and the IdP-initiated handoff ────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn the_entra_multiple_authn_attribute_makes_idp_mfa_and_nothing_else_does() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let attribute = "http://schemas.microsoft.com/claims/authnmethodsreferences".to_string();
    let multiple = "http://schemas.microsoft.com/claims/multipleauthn".to_string();
    let password = "http://schemas.microsoft.com/ws/2008/06/identity/authenticationmethod/password";

    let res = sp_initiated(&env, &fx, |s| {
        s.attrs.push((attribute.clone(), multiple.clone()))
    })
    .await;
    let finished = assert_signed_in(&res);
    let (_, session) = handoff_session(&env.state, &finished.secret).await;
    assert_eq!(
        session.assurance.amr,
        vec!["sso".to_string(), "idp_mfa".to_string()]
    );
    assert_eq!(session.assurance.acr, None);

    // Only the password method, or the value under another attribute name: no `idp_mfa`.
    for (name, value) in [
        (attribute.clone(), password.to_string()),
        ("some-other-attribute".to_string(), multiple.clone()),
    ] {
        let res = sp_initiated(&env, &fx, |s| s.attrs.push((name, value))).await;
        let finished = assert_signed_in(&res);
        let (_, session) = handoff_session(&env.state, &finished.secret).await;
        assert_eq!(session.assurance.amr, vec!["sso".to_string()]);
    }

    // An organization that requires MFA refuses the second and admits the first.
    sqlx::query("UPDATE organizations SET is_mfa_required = TRUE WHERE id = $1")
        .bind(fx.org.id)
        .execute(
            &sqlx::PgPool::connect(&test_database_url().unwrap())
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    let res = sp_initiated(&env, &fx, |_| {}).await;
    assert_refused(&res, "idp_mfa_required");
    let res = sp_initiated(&env, &fx, |s| {
        s.attrs.push((attribute.clone(), multiple.clone()))
    })
    .await;
    assert_signed_in(&res);
    fx.cleanup(&env).await;
}

/// B6: an `AuthnContextClassRef` the connection lists as MFA makes `idp_mfa`, also when it is in
/// the second of two statements; and the owner-approved attestation admits a sign-in with no
/// signal at all, without writing `idp_mfa` into the session.
#[tokio::test(flavor = "multi_thread")]
async fn a_listed_authn_context_class_or_the_attestation_satisfies_org_mfa() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    // The live connection lists one class (a stored config holds no secret for SAML, so the
    // JSON is edited in place; the API path is the approved draft).
    sqlx::query(
        "UPDATE organizations SET is_mfa_required = TRUE, \
             sso_config = jsonb_set(sso_config, '{mfa_context_classes}', '[\"urn:test:mfa\"]') \
          WHERE id = $1",
    )
    .bind(fx.org.id)
    .execute(&pool)
    .await
    .unwrap();
    let password = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport";

    let res = sp_initiated(&env, &fx, |s| s.authn_classes = vec![password.into()]).await;
    assert_refused(&res, "idp_mfa_required");
    let res = sp_initiated(&env, &fx, |s| {
        s.authn_classes = vec![password.into(), "urn:test:mfa".into()]
    })
    .await;
    let finished = assert_signed_in(&res);
    let (_, session) = handoff_session(&env.state, &finished.secret).await;
    assert_eq!(
        session.assurance.amr,
        vec!["sso".to_string(), "idp_mfa".to_string()]
    );

    // The attestation: a sign-in with no signal is admitted, and its session says only `sso`.
    sqlx::query(
        "UPDATE organizations SET sso_config = jsonb_set(sso_config, '{idp_enforces_mfa}', 'true') \
          WHERE id = $1",
    )
    .bind(fx.org.id)
    .execute(&pool)
    .await
    .unwrap();
    let res = sp_initiated(&env, &fx, |s| s.authn_classes = vec![password.into()]).await;
    let finished = assert_signed_in(&res);
    let (_, session) = handoff_session(&env.state, &finished.secret).await;
    assert_eq!(session.assurance.amr, vec!["sso".to_string()]);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_idp_initiated_sign_in_ends_in_a_handoff_only_web_session_can_spend() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            idp_initiated: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let unsolicited = || b64(&sign(&env.idp, &fx.unsolicited()));

    // `initiated = idp`, no `flow_id`: nothing here picks a client or a redirect.
    let res = post_acs(&env, &fx.slug, &unsolicited(), None).await;
    let finished = assert_signed_in(&res);
    let (handoff, session) = handoff_session(&env.state, &finished.secret).await;
    assert_eq!(handoff.initiated, lullaby_storage::Initiated::Idp);
    assert_eq!(handoff.flow_id, None);
    assert_eq!(session.sso_org_id, Some(fx.org.id));

    // `authorize` is for a sign-in this service started: refused, and the handoff is spent.
    let res = post_handoff(
        &env.app,
        &finished.secret,
        "authorize",
        Some(&finished.cookie),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], "invalid_handoff");
    let res = post_handoff(
        &env.app,
        &finished.secret,
        "web_session",
        Some(&finished.cookie),
    )
    .await;
    assert_eq!(res.json()["error"], "invalid_handoff");

    // `web_session` works, and gives the pair for `POST /web/session`.
    let res = post_acs(&env, &fx.slug, &unsolicited(), None).await;
    let finished = assert_signed_in(&res);
    let res = post_handoff(
        &env.app,
        &finished.secret,
        "web_session",
        Some(&finished.cookie),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["initiated"], "idp");
    assert_eq!(body["flow_id"], Value::Null);
    assert!(body["refresh_token"]
        .as_str()
        .is_some_and(|t| !t.is_empty()));
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn auto_gives_an_idp_initiated_handoff_a_web_session_even_in_a_tab_with_an_oauth_request() {
    let Some(env) = env(true).await else { return };
    let fx = idp_initiated_org(&env).await;
    let unsolicited = || b64(&sign(&env.idp, &fx.unsolicited()));

    // The tab parked an OAuth request (`flow_id`); the sign-in began at the portal. `authorize`
    // would be refused and spent (`invalid_handoff`); `auto` answers the pair for `/web/session`.
    let res = post_acs(&env, &fx.slug, &unsolicited(), None).await;
    let finished = assert_signed_in(&res);
    let res = crate::test_support::post_handoff_auto(
        &env.app,
        &finished.secret,
        Some("flow_0123456789abcdef"),
        Some(&finished.cookie),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["initiated"], "idp");
    assert_eq!(body["flow_id"], Value::Null);
    assert!(body["refresh_token"]
        .as_str()
        .is_some_and(|t| !t.is_empty()));
    fx.cleanup(&env).await;
}

// ── Tests: `POST /sso/:slug/start` and the launch gate ─────────────────────────

const FLOW: &str = "flow_0123456789abcdef";

async fn post_start(env: &Env, slug: &str, body: Value) -> TestResponse {
    send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/sso/{slug}/start"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn start_gives_the_idp_url_with_the_login_hint_and_the_flow_id_comes_back_in_the_handoff() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let res = post_start(
        &env,
        &fx.slug,
        json!({ "flow_id": FLOW, "login_hint": "Asha.Rao@Acme.Example" }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let redirect = res.json()["redirect"].as_str().unwrap().to_string();
    let url = reqwest::Url::parse(&redirect).unwrap();
    assert_eq!(url.host_str(), Some("idp.example.test"));
    let pairs: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert!(pairs.contains_key("SAMLRequest") && pairs.contains_key("RelayState"));
    assert_eq!(pairs["login_hint"], "asha.rao@acme.example");
    let cookie = bind_cookie_pair(&res).expect("the binding cookie");
    assert!(bind_set_cookie(&res).contains("SameSite=None"));
    let row = env
        .state
        .storage
        .organizations()
        .get_sso_state(&pairs["RelayState"])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.flow_id.as_deref(), Some(FLOW));

    // The IdP answers; the handoff carries the flow id back.
    let request_id = row.request_id.unwrap();
    let response = b64(&sign(&env.idp, &fx.spec(&request_id)));
    let res = post_acs_with(
        &env,
        &fx.slug,
        &response,
        Some(&pairs["RelayState"]),
        Some(&cookie),
    )
    .await;
    let finished = assert_signed_in(&res);
    let res = post_handoff(
        &env.app,
        &finished.secret,
        "authorize",
        Some(&finished.cookie),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["flow_id"], FLOW);
    assert_eq!(res.json()["initiated"], "sp");
    assert!(res.json().get("refresh_token").is_none());

    // A hint that is not an address, and a flow id that does not fit, are left out.
    let res = post_start(
        &env,
        &fx.slug,
        json!({ "flow_id": "short", "login_hint": "x y" }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(!res.json()["redirect"]
        .as_str()
        .unwrap()
        .contains("login_hint"));
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn with_the_launch_gate_off_saml_answers_sso_unavailable_at_the_start_and_at_the_acs() {
    let Some(_) = test_database_url() else { return };
    let cache = lullaby_storage::CacheStore::connect(&lullaby_common::CacheConfig {
        enabled: false,
        ..lullaby_common::CacheConfig::default()
    })
    .await;
    let state = test_state_with_cache(cache, |c| c.security.enterprise_sso_enabled = false).await;
    let app = app_for(state.clone()).await;
    let off = Env {
        state,
        app,
        idp: new_idp(),
        probe: Arc::new(FakeProbe::default()),
        _redis: None,
    };
    let fx = fixture(
        &off,
        OrgOpts {
            verified_domain: true,
            idp_initiated: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let res = request(&off.app, Method::GET, &format!("/sso/{}/login", fx.slug)).await;
    assert_refused(&res, "sso_unavailable");
    let res = post_start(&off, &fx.slug, json!({ "flow_id": FLOW })).await;
    assert_eq!(
        res.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        res.text()
    );
    assert_eq!(res.json()["error"], "sso_unavailable");

    // An IdP-initiated response, which needs no start, signs nobody in.
    let response = b64(&sign(&off.idp, &fx.unsolicited()));
    let res = post_acs(&off, &fx.slug, &response, None).await;
    assert_refused(&res, "sso_unavailable");
    assert!(off
        .state
        .storage
        .users()
        .get_by_email(&fx.email("asha.rao"))
        .await
        .unwrap()
        .is_none());
    fx.cleanup(&off).await;
}

// ── Tests: IdP-initiated sign-in through the handoff (design §A.1 step 6) ───────

/// The `authorization_codes` rows of a user: an SSO sign-in makes none, whoever began it.
async fn code_count(user_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM authorization_codes WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(
            &sqlx::PgPool::connect(&test_database_url().unwrap())
                .await
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn idp_initiated_org(env: &Env) -> Fixture {
    fixture(
        env,
        OrgOpts {
            verified_domain: true,
            idp_initiated: true,
            ..OrgOpts::default()
        },
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unsolicited_response_creates_no_authorization_codes_row() {
    let Some(env) = env(true).await else { return };
    let fx = idp_initiated_org(&env).await;
    let response = b64(&sign(&env.idp, &fx.unsolicited()));
    let res = post_acs(&env, &fx.slug, &response, None).await;
    // The redirect is the hosted page's own, whatever the configured client's redirect URI is.
    assert!(
        location(&res).starts_with("/sign-in/sso#h="),
        "{}",
        location(&res)
    );
    let finished = assert_signed_in(&res);
    let user = env
        .state
        .storage
        .users()
        .get_by_email(&fx.email("asha.rao"))
        .await
        .unwrap()
        .expect("the account the sign-in made");
    assert_eq!(code_count(user.id).await, 0, "no code at the ACS");

    // Nor when the person then confirms.
    let res = post_handoff(
        &env.app,
        &finished.secret,
        "web_session",
        Some(&finished.cookie),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(code_count(user.id).await, 0, "no code at the handoff");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_handoff_says_who_is_signing_in_and_whether_it_replaces_another_account() {
    let Some(env) = env(true).await else { return };
    let fx = idp_initiated_org(&env).await;
    let spend = |with: Option<String>| {
        let (app, idp, fx_spec) = (env.app.clone(), &env.idp, fx.unsolicited());
        let slug = fx.slug.clone();
        let response = b64(&sign(idp, &fx_spec));
        async move {
            let res = send(
                &app,
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/sso/saml/{slug}/acs"))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "SAMLResponse={}",
                        urlencoding::encode(&response)
                    )))
                    .unwrap(),
            )
            .await;
            let finished = assert_signed_in(&res);
            let cookie = match with {
                Some(browser) => format!("{}; {browser}", finished.cookie),
                None => finished.cookie.clone(),
            };
            post_handoff(&app, &finished.secret, "web_session", Some(&cookie)).await
        }
    };

    // No session in the browser: nothing is replaced. The address is masked and the
    // organization named.
    let res = spend(None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(
        body["account"]["email_masked"],
        format!("a***@{}", fx.domain)
    );
    assert_eq!(body["account"]["org_name"], fx.org.name);
    assert_eq!(body["replaces_other_account"], false);
    assert!(
        !body.to_string().contains("asha.rao"),
        "the address is not sent whole: {body}"
    );
    let user = env
        .state
        .storage
        .users()
        .get_by_email(&fx.email("asha.rao"))
        .await
        .unwrap()
        .unwrap();

    // The same person's own session in the browser: nothing is replaced.
    let (own, _) = crate::test_support::browser_session(&env.state, &user).await;
    let own_cookie = format!("{}={own}", crate::cookies::SESSION_COOKIE);
    let res = spend(Some(own_cookie)).await;
    assert_eq!(
        res.json()["replaces_other_account"],
        false,
        "{}",
        res.text()
    );

    // Another account's live session: continuing replaces it.
    let (other_user, _) = user_with_token(&env.state, UserRole::User).await;
    let (other, other_session) =
        crate::test_support::browser_session(&env.state, &other_user).await;
    let other_cookie = format!("{}={other}", crate::cookies::SESSION_COOKIE);
    let res = spend(Some(other_cookie.clone())).await;
    assert_eq!(res.json()["replaces_other_account"], true, "{}", res.text());
    assert_eq!(res.json()["account"]["org_name"], fx.org.name);

    // A made-up cookie, and a session that has ended, replace nothing.
    let res = spend(Some(format!(
        "{}=not-a-session",
        crate::cookies::SESSION_COOKIE
    )))
    .await;
    assert_eq!(res.json()["replaces_other_account"], false);
    env.state
        .storage
        .sessions()
        .revoke_session(other_session)
        .await
        .unwrap();
    let res = spend(Some(other_cookie)).await;
    assert_eq!(
        res.json()["replaces_other_account"],
        false,
        "{}",
        res.text()
    );
    let _ = env.state.storage.users().delete(other_user.id).await;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_account_page_gets_the_app_the_idp_initiated_sign_in_belongs_to() {
    let Some(env) = env(true).await else { return };
    let fx = idp_initiated_org(&env).await;
    let cookie = idp_initiated_cookie(&env, &fx).await;
    let client = env
        .state
        .storage
        .clients()
        .get(&fx.client_id)
        .await
        .unwrap()
        .unwrap();
    let origin = reqwest::Url::parse(&client.redirect_uris[0])
        .unwrap()
        .origin()
        .ascii_serialization();
    let res = cookie_request(
        &env.app,
        Method::GET,
        "/profile",
        &cookie,
        Some(TEST_ORIGIN),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(
        res.json()["sso_app"],
        json!({ "name": "SAML test client", "url": origin })
    );

    // A connection that names no client has no link; a person not signed in through SSO has none.
    let plain = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let acs = sp_initiated(&env, &plain, |_| {}).await;
    let cookie = browser_cookie_of(&env, &acs).await;
    let res = cookie_request(
        &env.app,
        Method::GET,
        "/profile",
        &cookie,
        Some(TEST_ORIGIN),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.json().get("sso_app").is_none(), "{}", res.text());
    let user = env
        .state
        .storage
        .users()
        .get_by_email(&plain.email("asha.rao"))
        .await
        .unwrap()
        .unwrap();
    let (unbound, _) = crate::test_support::browser_session(&env.state, &user).await;
    let res = cookie_request(
        &env.app,
        Method::GET,
        "/profile",
        &unbound,
        Some(TEST_ORIGIN),
        None,
    )
    .await;
    assert!(res.json().get("sso_app").is_none(), "{}", res.text());
    plain.cleanup(&env).await;
    fx.cleanup(&env).await;
}

/// Turn a finished sign-in (the ACS answer) into a browser session, as the hosted page does: spend
/// the handoff for the pair, then `POST /web/session`. The cookie secret.
async fn browser_cookie_of(env: &Env, acs: &TestResponse) -> String {
    let finished = assert_signed_in(acs);
    let res = post_handoff(
        &env.app,
        &finished.secret,
        "web_session",
        Some(&finished.cookie),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let pair = res.json();
    let res = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/web/session")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ORIGIN, TEST_ORIGIN)
            .body(Body::from(
                json!({
                    "refresh_token": pair["refresh_token"],
                    "access_token": pair["access_token"],
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    set_cookie_pair(&res)
        .and_then(|p| {
            p.strip_prefix(&format!("{}=", crate::cookies::SESSION_COOKIE))
                .map(str::to_string)
        })
        .expect("the session cookie")
}

/// An IdP-initiated sign-in finished into a browser session: the cookie secret.
async fn idp_initiated_cookie(env: &Env, fx: &Fixture) -> String {
    let response = b64(&sign(&env.idp, &fx.unsolicited()));
    let res = post_acs(env, &fx.slug, &response, None).await;
    browser_cookie_of(env, &res).await
}

// ── Cache claim ─────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn set_if_absent_claims_once_and_errors_without_a_connection() {
    // Skipped without Redis (LULLABY_TEST_REDIS_URL or redis-server on PATH).
    let Some(redis) = test_redis().await else {
        return;
    };
    let key = format!("saml:assertion:test-{}", Uuid::new_v4());
    assert!(redis.cache.set_if_absent(&key, "1", 60).await.unwrap());
    assert!(!redis.cache.set_if_absent(&key, "1", 60).await.unwrap());
    assert!(redis.cache.ttl(&key).await.unwrap().is_some());

    let none = lullaby_storage::CacheStore::connect(&lullaby_common::CacheConfig {
        enabled: false,
        ..lullaby_common::CacheConfig::default()
    })
    .await;
    assert!(none.set_if_absent(&key, "1", 60).await.is_err());
}

// ── Tests: refresh cooldown ─────────────────────────────────────────────────────

/// A SAML setup whose stored metadata URL is plain http: the refresh route claims its
/// cooldown, then `fetch_metadata` refuses the URL at once (https only), so no network is used.
async fn with_unfetchable_metadata_url(env: &Env, fx: &Fixture) -> Organization {
    let store = env.state.storage.organizations();
    let mut org = store.get_organization(fx.org.id).await.unwrap().unwrap();
    let Some(lullaby_common::SsoConfig::Saml(config)) = org.sso_config.as_mut() else {
        panic!("SAML is configured");
    };
    config.metadata_url = Some("http://idp.example.test/metadata".into());
    store.update_organization(&org).await.unwrap();
    org
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_metadata_refresh_within_thirty_seconds_is_a_429() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, OrgOpts::default()).await;
    with_unfetchable_metadata_url(&env, &fx).await;
    let uri = format!("/organizations/{}/sso/saml/refresh-metadata", fx.org.id);

    // The first call gets past the cooldown and fails at the fetch.
    let res = authed(&env.app, Method::POST, &uri, &fx.owner_token, None).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    let res = authed(&env.app, Method::POST, &uri, &fx.owner_token, None).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());

    // The cooldown is per organization.
    let other = fixture(&env, OrgOpts::default()).await;
    with_unfetchable_metadata_url(&env, &other).await;
    let res = authed(
        &env.app,
        Method::POST,
        &format!("/organizations/{}/sso/saml/refresh-metadata", other.org.id),
        &other.owner_token,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert!(
        env.state
            .cache
            .ttl(&format!("sso_refresh:saml:{}", fx.org.id))
            .await
            .unwrap()
            .is_some_and(|t| (1..=30).contains(&t)),
        "the cooldown is a 30 second key"
    );
    other.cleanup(&env).await;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn refreshing_metadata_without_a_cache_is_a_503() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, OrgOpts::default()).await;
    with_unfetchable_metadata_url(&env, &fx).await;
    let uri = format!("/organizations/{}/sso/saml/refresh-metadata", fx.org.id);
    let res = authed(&env.app, Method::POST, &uri, &fx.owner_token, None).await;
    assert_error(
        &res,
        StatusCode::SERVICE_UNAVAILABLE,
        "Refreshing is temporarily unavailable",
    );
    fx.cleanup(&env).await;
}

// ── Tests: sign-in records and new-device alerts ────────────────────────────────

const BROWSER: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15";

/// A full SP-initiated sign-in as a browser at `ip`.
async fn sp_initiated_from(env: &Env, fx: &Fixture, ip: &str) -> TestResponse {
    let (relay, request_id, cookie) = start(env, fx).await;
    let response = b64(&sign(&env.idp, &fx.spec(&request_id)));
    post_acs_full(
        env,
        &fx.slug,
        &response,
        Some(&relay),
        &[
            ("cookie", &cookie),
            ("x-real-ip", ip),
            ("user-agent", BROWSER),
        ],
    )
    .await
}

/// A random private address, so a rerun never meets an address a past run recorded.
fn random_ip() -> String {
    format!(
        "10.{}.{}.{}",
        rand::random::<u8>(),
        rand::random::<u8>(),
        rand::random::<u8>()
    )
}

/// `(login-history rows, success events, suspicious-login events)` of a user.
async fn sign_in_records(
    env: &Env,
    user_id: Uuid,
) -> (
    Vec<lullaby_common::LoginAttempt>,
    Vec<lullaby_common::audit::StoredAuditEvent>,
    Vec<lullaby_common::audit::StoredAuditEvent>,
) {
    let audit = env.state.storage.audit();
    let history = audit.get_user_login_history(user_id, 50).await.unwrap();
    let events = |prefix: &'static str| {
        let audit = env.state.storage.audit();
        async move {
            audit
                .list_events(&lullaby_storage::audit::AuditEventFilter {
                    key_prefix: Some(prefix.to_string()),
                    actor_id: Some(user_id.to_string()),
                    limit: 50,
                    ..Default::default()
                })
                .await
                .unwrap()
                .events
        }
    };
    (
        history,
        events("Interaction.SignIn.Submit").await,
        events("Security.SuspiciousLogin").await,
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_from_a_new_device_raises_the_alert_and_the_first_one_does_not() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let (home, away) = (random_ip(), random_ip());

    // The first sign-in creates the account: recorded like any sign-in, no alert.
    let res = sp_initiated_from(&env, &fx, &home).await;
    assert_signed_in(&res);
    let user = env
        .state
        .storage
        .users()
        .get_by_email(&fx.email("asha.rao"))
        .await
        .unwrap()
        .expect("the account was created");
    let (history, events, suspicious) = sign_in_records(&env, user.id).await;
    assert_eq!(history.len(), 1, "{history:?}");
    assert!(history[0].success);
    assert_eq!(
        history[0].login_method,
        Some(lullaby_common::LoginMethod::Sso)
    );
    assert_eq!(history[0].ip_address, home);
    assert_eq!(history[0].client_id, None);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(
        events[0].metadata,
        Some(json!({
            "channel": "sso",
            "provider": "saml",
            "organization_id": fx.org.id.to_string(),
        }))
    );
    assert!(
        suspicious.is_empty(),
        "first sign-in alerted: {suspicious:?}"
    );

    // The same device again: recorded, no alert.
    let res = sp_initiated_from(&env, &fx, &home).await;
    assert_signed_in(&res);
    let (history, events, suspicious) = sign_in_records(&env, user.id).await;
    assert_eq!((history.len(), events.len()), (2, 2));
    assert!(suspicious.is_empty(), "{suspicious:?}");

    // A device the account has not used: the alert.
    let res = sp_initiated_from(&env, &fx, &away).await;
    assert_signed_in(&res);
    let (history, events, suspicious) = sign_in_records(&env, user.id).await;
    assert_eq!((history.len(), events.len()), (3, 3));
    assert_eq!(suspicious.len(), 1, "{suspicious:?}");

    // Once it is known, it no longer is.
    let res = sp_initiated_from(&env, &fx, &away).await;
    assert_signed_in(&res);
    let (history, _, suspicious) = sign_in_records(&env, user.id).await;
    assert_eq!(history.len(), 4);
    assert_eq!(suspicious.len(), 1, "{suspicious:?}");
    fx.cleanup(&env).await;
}

mod cores;
mod drafts;
mod encrypted;
mod idp_shapes;
mod link;
mod reauth;
mod signed;
mod slo;
mod sp_key_life;
mod sp_keys;
mod test_runs;
