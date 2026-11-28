//! Organization OIDC sign-in through the real router: `sso_login` -> the IdP -> `oidc_callback`
//! -> redirect with a code.
//!
//! The IdP is `test_support::Stub`, an OpenID provider on 127.0.0.1 that serves discovery, a
//! JWKS with the test RSA key and a token endpoint; the tests set the claims it signs, or hand
//! it a forged ID token. Nothing here leaves the machine.
//!
//! Skipped (each test returns at once) without `LULLABY_TEST_DATABASE_URL`.
//!
//! The configure route only takes https issuers and the stub speaks http, so the tests that
//! need a saved setup call `sso_oidc::configure` with `allow_http = true`; the route itself is
//! driven for everything it must refuse.
//!
//! The callback and `GET /sso/:slug/login` are browser navigations: a refusal is a `303` to
//! `/sign-in/sso#e=<public code>` (`assert_refused`). The configure routes answer
//! `{"error": "<message>"}`, so those assertions compare messages.

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use axum::{
    http::{header, Method, StatusCode},
    Router,
};
use chrono::Utc;
use lullaby_common::{
    Credential, CredentialType, DomainVerification, MemberRole, MemberStatus, OAuthClient,
    OidcConfig, Organization, OrganizationMember, SsoConfig, SsoLoginState, SsoProviderType, User,
    UserRole, VerificationMethod,
};
use lullaby_core::RsaKeyPair;
use lullaby_storage::{LinkedVia, SsoLink};
use serde_json::{json, Value};
use sha2::Digest;
use uuid::Uuid;

use super::sso_draft::IfMatch;
use super::sso_oidc::{configure as configure_draft, ConfigureOidcRequest};
use crate::handlers::sign_in_experience::tests::{authed, user_with_token};
use crate::handlers::sso_binding_tests::{code_in, form, payload, pkce};
use crate::test_support::{
    app_for, handoff_request, handoff_session, post_handoff, post_handoff_auto, publish_draft,
    request, send, spawn_stub, test_database_url, test_redis, test_state_with_cache, Stub,
    TestRedis, TestResponse,
};
use crate::AppState;

/// Configure OIDC the way the console does and approve the draft at once (the interim route), so a
/// test that configures and then signs in finds a live connection. Names the stored draft's version
/// in `If-Match` when there is one. The draft tests (`drafts`) call the real `configure`.
async fn configure(
    state: &AppState,
    user_id: Uuid,
    org_id: Uuid,
    req: ConfigureOidcRequest,
    allow_http: bool,
) -> Result<axum::Json<serde_json::Value>, crate::error::ApiError> {
    let if_match = match state
        .storage
        .sso_drafts()
        .get(org_id)
        .await
        .expect("read draft")
    {
        Some(d) => IfMatch::Version(d.version),
        None => IfMatch::Absent,
    };
    let res = configure_draft(state, user_id, org_id, req, if_match, allow_http).await?;
    publish_draft(state, org_id, user_id).await;
    Ok(res)
}

const ISSUER: &str = "http://localhost:3005"; // `jwt.issuer` of the test config
const MSG_DISCOVERY: &str = "The identity provider's discovery document could not be fetched";
const SECRET: &str = "s3cr3t-value-for-tests";

// ── Fixture ─────────────────────────────────────────────────────────────────────

struct Env {
    state: AppState,
    app: Router,
    stub: Stub,
    _redis: Option<TestRedis>,
}

/// `None` (skip) without a database. The cache is disabled: what needs `SET NX` (the refresh
/// cooldown) uses `env_with_cache`.
async fn env() -> Option<Env> {
    test_database_url()?;
    let cache = lullaby_storage::CacheStore::connect(&lullaby_common::CacheConfig {
        enabled: false,
        ..lullaby_common::CacheConfig::default()
    })
    .await;
    Some(build_env(cache, None).await)
}

/// `None` (skip) without a database, or without Redis.
async fn env_with_cache() -> Option<Env> {
    test_database_url()?;
    let Some(redis) = test_redis().await else {
        eprintln!("skipped: no Redis (LULLABY_TEST_REDIS_URL or redis-server)");
        return None;
    };
    Some(build_env(redis.cache.clone(), Some(redis)).await)
}

async fn build_env(cache: lullaby_storage::CacheStore, redis: Option<TestRedis>) -> Env {
    build_env_with(cache, redis, |_| {}).await
}

async fn build_env_with(
    cache: lullaby_storage::CacheStore,
    redis: Option<TestRedis>,
    tweak: impl FnOnce(&mut lullaby_common::Config),
) -> Env {
    let state = test_state_with_cache(cache, |c| {
        c.security.detect_suspicious_logins = true;
        tweak(c);
    })
    .await;
    let stub = spawn_stub(crate::test_support::stub_idp_key()).await;
    let app = app_for(state.clone()).await;
    Env {
        state,
        app,
        stub,
        _redis: redis,
    }
}

#[derive(Default, Clone)]
struct OrgOpts {
    /// The organization verifies a domain (the e-mails the tests use are on it).
    verified_domain: bool,
    /// Leave the organization without any SSO setup.
    unconfigured: bool,
}

struct Fixture {
    org: Organization,
    owner: User,
    owner_token: String,
    slug: String,
    client_id: String,
    redirect_uri: String,
    domain: String,
    /// Client id at the IdP.
    idp_client: String,
    users: Vec<Uuid>,
}

impl Fixture {
    fn callback(&self) -> String {
        format!("{ISSUER}/sso/oidc/{}/callback", self.slug)
    }

    fn email(&self, local: &str) -> String {
        format!("{local}@{}", self.domain)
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
        for local in ["asha.rao", "ceo"] {
            if let Ok(Some(user)) = env
                .state
                .storage
                .users()
                .get_by_email(&self.email(local))
                .await
            {
                let _ = env.state.storage.users().delete(user.id).await;
            }
        }
    }
}

fn request_for(issuer: &str, client: &str) -> ConfigureOidcRequest {
    ConfigureOidcRequest {
        issuer: issuer.to_string(),
        client_id: client.to_string(),
        client_secret: Some(SECRET.to_string()),
        scopes: None,
        claim_mapping: None,
        authorization_endpoint: None,
        token_endpoint: None,
        userinfo_endpoint: None,
        jwks_uri: None,
        idp_enforces_mfa: None,
    }
}

/// An organization with an owner, a registered client, an optional verified domain, and OIDC
/// configured against the stub through `configure` (so discovery runs for every test).
async fn fixture(env: &Env, opts: OrgOpts) -> Fixture {
    let (owner, owner_token) = user_with_token(&env.state, UserRole::User).await;
    let tag = Uuid::new_v4().simple().to_string();
    let slug = format!("oidc-{tag}");
    let org = Organization::new(format!("OIDC {tag}"), slug.clone(), owner.id);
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

    let client_id = format!("oidc-client-{tag}");
    let redirect_uri = format!("https://app-{tag}.example.test/callback");
    env.state
        .storage
        .clients()
        .upsert(&{
            // A public app of ours: first party (no consent screen) and PKCE required, as the
            // apps that sign in through the hosted page are.
            let mut client = OAuthClient::new(
                client_id.clone(),
                "OIDC test client".into(),
                vec![
                    redirect_uri.clone(),
                    "https://second.example.test/cb".into(),
                ],
                vec!["openid".into()],
            )
            .as_first_party();
            client.require_pkce = true;
            client
        })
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
        redirect_uri,
        domain,
        idp_client: format!("idp-client-{tag}"),
        users: Vec::new(),
    };
    if !opts.unconfigured {
        let res = configure(
            &env.state,
            fx.owner.id,
            fx.org.id,
            request_for(&env.stub.base, &fx.idp_client),
            true,
        )
        .await
        .unwrap_or_else(|e| panic!("configure failed: {}", e.message()));
        assert_eq!(res.0["type"], "oidc");
    }
    fx
}

// ── Flow helpers ────────────────────────────────────────────────────────────────

struct Started {
    state_id: String,
    nonce: String,
    location: String,
    query: HashMap<String, String>,
    /// `lullaby_sso_bind=<token>`: the cookie pair the login response set, as a browser sends it
    /// back.
    cookie: String,
}

/// The `name=value` pair of the `lullaby_sso_bind` cookie in `res`'s `Set-Cookie` headers.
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

/// The callback cleared the binding cookie.
fn assert_bind_cookie_cleared(res: &TestResponse) {
    let line = bind_set_cookie(res);
    assert!(
        line.starts_with("lullaby_sso_bind=;") && line.contains("Max-Age=0"),
        "{line}"
    );
    assert!(
        line.contains("HttpOnly") && line.contains("Path=/sso/"),
        "{line}"
    );
}

fn query_of(location: &str) -> HashMap<String, String> {
    reqwest::Url::parse(location)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

/// `GET /sso/:slug/login`.
async fn start(env: &Env, fx: &Fixture) -> Started {
    let uri = format!("/sso/{}/login", fx.slug);
    let res = request(&env.app, Method::GET, &uri).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
    let location = location(&res);
    assert!(
        location.starts_with(&format!("{}/authorize?", env.stub.base)),
        "{location}"
    );
    let query = query_of(&location);
    let cookie = bind_cookie_pair(&res).expect("the login response sets the binding cookie");
    Started {
        state_id: query["state"].clone(),
        nonce: query["nonce"].clone(),
        location,
        query,
        cookie,
    }
}

/// `GET` the callback, sending `cookie` (a `name=value` pair) when given.
async fn callback_with(env: &Env, slug: &str, query: &str, cookie: Option<&str>) -> TestResponse {
    let headers: Vec<(&str, &str)> = cookie.map(|c| ("cookie", c)).into_iter().collect();
    callback_full(env, slug, query, &headers).await
}

/// `GET` the callback with any request headers.
async fn callback_full(
    env: &Env,
    slug: &str,
    query: &str,
    headers: &[(&str, &str)],
) -> TestResponse {
    let mut builder = axum::http::Request::builder()
        .method(Method::GET)
        .uri(format!("/sso/oidc/{slug}/callback?{query}"));
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    send(&env.app, builder.body(axum::body::Body::empty()).unwrap()).await
}

/// The callback as a browser that holds no binding cookie.
async fn callback(env: &Env, slug: &str, query: &str) -> TestResponse {
    callback_with(env, slug, query, None).await
}

/// The callback as the browser that started `started`, with a code.
async fn callback_for(env: &Env, slug: &str, started: &Started) -> TestResponse {
    callback_with(
        env,
        slug,
        &format!(
            "code=good-code&state={}",
            urlencoding::encode(&started.state_id)
        ),
        Some(&started.cookie),
    )
    .await
}

async fn callback_with_code(env: &Env, slug: &str, state_id: &str) -> TestResponse {
    callback(
        env,
        slug,
        &format!("code=good-code&state={}", urlencoding::encode(state_id)),
    )
    .await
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

fn assert_id_token_refused(case: &str, res: &TestResponse) {
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{case}: {}", res.text());
    assert_eq!(location(res), "/sign-in/sso#e=sso_provider_error", "{case}");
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

/// Claims the stub signs for a sign-in that began with `nonce`.
fn claims(nonce: &str, sub: &str, email: &str) -> Value {
    json!({
        "sub": sub,
        "nonce": nonce,
        "email": email,
        "email_verified": true,
        "name": "Asha Rao",
    })
}

fn set_claims(env: &Env, value: Value) {
    *env.stub.claims.lock().unwrap() = value;
}

/// A full sign-in with `edit` applied to the claims the IdP signs.
async fn sign_in_with(env: &Env, fx: &Fixture, edit: impl FnOnce(&mut Value)) -> TestResponse {
    let started = start(env, fx).await;
    let mut value = claims(&started.nonce, "sub-1001", &fx.email("asha.rao"));
    edit(&mut value);
    set_claims(env, value);
    callback_for(env, &fx.slug, &started).await
}

/// Start a sign-in and have the IdP answer with exactly `id_token`.
async fn sign_in_forged(
    env: &Env,
    fx: &Fixture,
    forge: impl FnOnce(&Stub, &Started) -> String,
) -> TestResponse {
    let started = start(env, fx).await;
    let token = forge(&env.stub, &started);
    *env.stub.forced_id_token.lock().unwrap() = Some(token);
    let res = callback_for(env, &fx.slug, &started).await;
    *env.stub.forced_id_token.lock().unwrap() = None;
    res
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

/// The audit rows of refused sign-ins hold the reason code and no address, token or code.
async fn assert_refused_for(env: &Env, fx: &Fixture, reason: &str) {
    let events = failure_events(env, fx).await;
    let event = events
        .iter()
        .find(|e| e.error.as_deref() == Some(reason))
        .unwrap_or_else(|| panic!("no audit row with reason {reason}: {events:?}"));
    assert_eq!(event.metadata.as_ref().unwrap()["method"], "oidc");
    let dump = serde_json::to_string(&events).unwrap();
    for secret in ["asha", "good-code", "stub-access-token", SECRET, "eyJ"] {
        assert!(!dump.contains(secret), "{secret} in {dump}");
    }
}

async fn user_by_email(env: &Env, email: &str) -> Option<User> {
    env.state.storage.users().get_by_email(email).await.unwrap()
}

/// The link key of the fixture's connection: `oidc|<issuer>|<client id>`.
fn idp_key(env: &Env, fx: &Fixture) -> String {
    format!("oidc|{}|{}", env.stub.base, fx.idp_client)
}

/// What an earlier sign-in leaves behind: an account (not on the verified domain, so only the
/// link admits it), its seat in the organization with `status`, and the link for `sub` under
/// `idp_key`.
async fn seed_linked_user(
    env: &Env,
    fx: &mut Fixture,
    idp_key: &str,
    sub: &str,
    status: MemberStatus,
) -> User {
    let mut user = User::new(
        format!("linked-{}@example.invalid", Uuid::new_v4()),
        String::new(),
    );
    user.role = UserRole::User;
    env.state.storage.users().create(&user).await.unwrap();
    fx.users.push(user.id);
    let mut seat = OrganizationMember::new(fx.org.id, user.id, MemberRole::Member);
    seat.status = status;
    env.state
        .storage
        .organizations()
        .add_member(&seat)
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
                subject: sub.to_string(),
                name_id_format: None,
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

/// An e-mail credential on `user` for `address`.
async fn add_email_credential(env: &Env, user: &User, address: &str, verified: bool) {
    let now = Utc::now();
    env.state
        .storage
        .credentials()
        .create(&Credential {
            id: Uuid::new_v4(),
            user_id: user.id,
            credential_type: CredentialType::Email,
            identifier: address.to_string(),
            identifier_normalized: address.to_lowercase(),
            is_verified: verified,
            verified_at: verified.then_some(now),
            is_primary: false,
            metadata: json!({}),
            created_at: now,
            updated_at: now,
            detached_at: None,
        })
        .await
        .unwrap();
}

// ── Tests: configuration ────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn configure_refuses_what_it_must_and_the_http_issuer_in_particular() {
    let Some(env) = env().await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            unconfigured: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let uri = format!("/organizations/{}/sso/oidc", fx.org.id);
    let post = |body: Value| {
        let (app, uri, token) = (env.app.clone(), uri.clone(), fx.owner_token.clone());
        async move { authed(&app, Method::POST, &uri, &token, Some(&body)).await }
    };
    let good =
        |issuer: &str| json!({ "issuer": issuer, "client_id": "c", "client_secret": SECRET });

    // An http issuer, with or without a reachable provider behind it.
    for issuer in [
        env.stub.base.as_str(),
        "http://idp.example.test",
        "ftp://idp.example.test",
        "https://idp.example.test/?x=1",
        "https://idp.example.test/#frag",
        "idp.example.test",
        "",
    ] {
        let res = post(good(issuer)).await;
        assert_eq!(
            res.status,
            StatusCode::BAD_REQUEST,
            "{issuer}: {}",
            res.text()
        );
        assert!(
            res.json()["message"]
                .as_str()
                .unwrap()
                .contains("https URL"),
            "{issuer}"
        );
    }
    assert_eq!(env.stub.token_calls.load(Ordering::SeqCst), 0);

    // Microsoft's multi-tenant endpoints admit every tenant.
    let res = post(good("https://login.microsoftonline.com/common/v2.0")).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());

    // The secret is required; scopes and mapping are checked.
    let res = post(json!({ "issuer": "https://idp.example.test", "client_id": "c" })).await;
    assert_error(
        &res,
        StatusCode::BAD_REQUEST,
        "The client secret is required",
    );
    let res = post(json!({
        "issuer": "https://idp.example.test", "client_id": "c", "client_secret": SECRET,
        "claim_mapping": { "email": "e".repeat(129) },
    }))
    .await;
    assert_error(
        &res,
        StatusCode::BAD_REQUEST,
        "Claim names must be 1 to 128 characters",
    );
    let res = post(json!({
        "issuer": "https://idp.example.test", "client_id": "c", "client_secret": SECRET,
        "claim_mapping": { "email": "email", "groups": "g".repeat(129) },
    }))
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    let res = post(json!({
        "issuer": "https://idp.example.test", "client_id": "c", "client_secret": SECRET,
        "scopes": ["openid", "has space"],
    }))
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());

    // Nothing was saved by any of the above.
    let org = env
        .state
        .storage
        .organizations()
        .get_organization(fx.org.id)
        .await
        .unwrap()
        .unwrap();
    assert!(org.sso_config.is_none());
    fx.cleanup(&env).await;
}

/// `[test_mode] allow_loopback_http_issuer`: the route takes the stub's `http://127.0.0.1`
/// issuer when it is on and the deployment is not production, and refuses it otherwise.
#[tokio::test(flavor = "multi_thread")]
async fn the_route_takes_a_loopback_http_issuer_only_when_test_mode_allows_it() {
    use lullaby_common::config::DeploymentName;
    if test_database_url().is_none() {
        return;
    }
    for (allow, production) in [(true, false), (false, false), (true, true)] {
        let cache = lullaby_storage::CacheStore::connect(&lullaby_common::CacheConfig {
            enabled: false,
            ..lullaby_common::CacheConfig::default()
        })
        .await;
        let env = build_env_with(cache, None, |c| {
            c.test_mode.allow_loopback_http_issuer = allow;
            if production {
                c.deployment.name = Some(DeploymentName::Production);
            }
        })
        .await;
        let fx = fixture(
            &env,
            OrgOpts {
                unconfigured: true,
                ..OrgOpts::default()
            },
        )
        .await;
        let res = authed(
            &env.app,
            Method::POST,
            &format!("/organizations/{}/sso/oidc", fx.org.id),
            &fx.owner_token,
            Some(&json!({ "issuer": env.stub.base, "client_id": fx.idp_client, "client_secret": SECRET })),
        )
        .await;
        if allow && !production {
            assert_eq!(res.status, StatusCode::OK, "allowed: {}", res.text());
            assert_eq!(res.json()["issuer"], env.stub.base.as_str());
        } else {
            assert_eq!(
                res.status,
                StatusCode::BAD_REQUEST,
                "allow={allow} production={production}: {}",
                res.text()
            );
            assert!(res.json()["message"]
                .as_str()
                .unwrap()
                .contains("https URL"));
        }
        fx.cleanup(&env).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn configure_with_unreachable_discovery_is_a_400_with_a_fixed_message() {
    let Some(env) = env().await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            unconfigured: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let uri = format!("/organizations/{}/sso/oidc", fx.org.id);
    // https issuers that must not be reached: a closed loopback port, `localhost`, and private
    // and link-local addresses (the guard answers without any network access).
    for issuer in [
        "https://127.0.0.1:1",
        "https://localhost:9",
        "https://10.1.2.3",
        "https://169.254.169.254",
        "https://[::1]:8443",
    ] {
        let res = authed(
            &env.app,
            Method::POST,
            &uri,
            &fx.owner_token,
            Some(&json!({ "issuer": issuer, "client_id": "c", "client_secret": SECRET })),
        )
        .await;
        assert_error(&res, StatusCode::BAD_REQUEST, MSG_DISCOVERY);
        assert!(!res.text().contains(issuer), "{issuer} echoed");
    }
    let org = env
        .state
        .storage
        .organizations()
        .get_organization(fx.org.id)
        .await
        .unwrap()
        .unwrap();
    assert!(org.sso_config.is_none());
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn configure_saves_defaults_audits_and_get_sso_config_never_returns_the_secret() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, OrgOpts::default()).await;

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
    assert_eq!(body["type"], "oidc");
    assert_eq!(body["issuer"], env.stub.base);
    assert_eq!(body["client_id"], fx.idp_client);
    assert_eq!(body["scopes"], json!(["openid", "profile", "email"]));
    assert_eq!(body["secret_set"], true);
    assert_eq!(body["callback_url"], fx.callback());
    assert_eq!(body["discovery"], "document");
    assert_eq!(body["claim_mapping"]["email"], "email");
    let text = res.text();
    assert!(!text.contains(SECRET), "{text}");
    assert!(!text.contains("client_secret"), "{text}");

    // The secret is stored and comes back decrypted for the code exchange.
    let org = env
        .state
        .storage
        .organizations()
        .get_organization(fx.org.id)
        .await
        .unwrap()
        .unwrap();
    let Some(SsoConfig::Oidc(stored)) = org.sso_config else {
        panic!("OIDC not stored")
    };
    assert_eq!(stored.client_secret, SECRET);
    assert!(!format!("{stored:?}").contains(SECRET), "Debug leaks it");

    // `Organization.Sso.Configured` with provider oidc, no secret in it.
    let events = env
        .state
        .storage
        .audit()
        .list_events(&lullaby_storage::audit::AuditEventFilter {
            organization_id: Some(fx.org.id),
            key_prefix: Some("Organization.Sso.Configured".to_string()),
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap()
        .events;
    // The configure itself and the draft's approval (B1: configure writes a draft, approving
    // makes it live), told apart by their metadata.
    assert_eq!(events.len(), 2, "{events:?}");
    let configured: Vec<_> = events
        .iter()
        .filter(|e| e.metadata.as_ref().is_some_and(|m| m["provider"] == "oidc"))
        .collect();
    assert_eq!(configured.len(), 1, "{events:?}");
    assert!(events.iter().any(|e| e
        .metadata
        .as_ref()
        .is_some_and(|m| m["change"] == "draft_approved")));
    assert!(!serde_json::to_string(&events).unwrap().contains(SECRET));

    // A member who is not an owner or admin cannot read the secret's setup route, and an
    // outsider cannot read the config.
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
    let res = authed(
        &env.app,
        Method::POST,
        &format!("/organizations/{}/sso/oidc", fx.org.id),
        &outsider_token,
        Some(
            &json!({ "issuer": "https://x.example.test", "client_id": "c", "client_secret": "s" }),
        ),
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    let _ = env.state.storage.users().delete(outsider.id).await;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_secret_may_be_left_out_only_for_the_same_issuer_and_client() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, OrgOpts::default()).await;

    // Same issuer and client: other settings change, the stored secret stays.
    let mut req = request_for(&env.stub.base, &fx.idp_client);
    req.client_secret = None;
    req.scopes = Some(vec![
        "openid".into(),
        "email".into(),
        "offline_access".into(),
    ]);
    let res = configure(&env.state, fx.owner.id, fx.org.id, req, true)
        .await
        .unwrap_or_else(|e| panic!("{}", e.message()));
    assert_eq!(
        res.0["scopes"],
        json!(["openid", "email", "offline_access"])
    );
    let org = env
        .state
        .storage
        .organizations()
        .get_organization(fx.org.id)
        .await
        .unwrap()
        .unwrap();
    let Some(SsoConfig::Oidc(stored)) = org.sso_config else {
        panic!("OIDC not stored")
    };
    assert_eq!(stored.client_secret, SECRET);

    // Another client at the same issuer: the secret is not carried over.
    let mut req = request_for(&env.stub.base, "another-client");
    req.client_secret = None;
    let err = configure(&env.state, fx.owner.id, fx.org.id, req, true)
        .await
        .expect_err("refused");
    assert_eq!(err.status(), StatusCode::BAD_REQUEST);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn endpoint_overrides_are_kept_only_when_the_issuer_has_no_discovery_document() {
    let Some(env) = env().await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            unconfigured: true,
        },
    )
    .await;
    let with_endpoints = || {
        let mut req = request_for(&env.stub.base, &fx.idp_client);
        req.authorization_endpoint = Some(format!("{}/authorize", env.stub.base));
        req.token_endpoint = Some(format!("{}/token", env.stub.base));
        req.jwks_uri = Some(format!("{}/jwks", env.stub.base));
        req
    };

    // The issuer has a document: the endpoints are not stored.
    let res = configure(&env.state, fx.owner.id, fx.org.id, with_endpoints(), true)
        .await
        .unwrap_or_else(|e| panic!("{}", e.message()));
    assert_eq!(res.0["discovery"], "document");
    assert!(res.0["token_endpoint"].is_null());

    // No document: the endpoints are used, and a sign-in works through them.
    env.stub.discovery.store(false, Ordering::SeqCst);
    let res = configure(&env.state, fx.owner.id, fx.org.id, with_endpoints(), true)
        .await
        .unwrap_or_else(|e| panic!("{}", e.message()));
    assert_eq!(res.0["discovery"], "manual");
    let res = sign_in_with(&env, &fx, |_| {}).await;
    assert_signed_in(&res);

    // No document and no endpoints: refused. Only some endpoints: refused.
    let err = configure(
        &env.state,
        fx.owner.id,
        fx.org.id,
        request_for(&env.stub.base, &fx.idp_client),
        true,
    )
    .await
    .expect_err("refused");
    assert_eq!(err.message(), MSG_DISCOVERY);
    let mut partial = request_for(&env.stub.base, &fx.idp_client);
    partial.token_endpoint = Some(format!("{}/token", env.stub.base));
    let err = configure(&env.state, fx.owner.id, fx.org.id, partial, true)
        .await
        .expect_err("refused");
    assert_eq!(err.status(), StatusCode::BAD_REQUEST);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn refreshing_discovery_is_for_owners_and_admins() {
    let Some(env) = env_with_cache().await else {
        return;
    };
    let fx = fixture(&env, OrgOpts::default()).await;
    let uri = format!("/organizations/{}/sso/oidc/refresh", fx.org.id);

    let res = authed(&env.app, Method::POST, &uri, &fx.owner_token, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["message"], "OIDC discovery refreshed");
    assert!(!res.text().contains(SECRET));

    let (admin, admin_token) = user_with_token(&env.state, UserRole::User).await;
    let (member, member_token) = user_with_token(&env.state, UserRole::User).await;
    let (outsider, outsider_token) = user_with_token(&env.state, UserRole::User).await;
    let store = env.state.storage.organizations();
    for (user, role) in [(&admin, MemberRole::Admin), (&member, MemberRole::Member)] {
        store
            .add_member(&OrganizationMember::new(fx.org.id, user.id, role))
            .await
            .unwrap();
    }
    reset_cooldown(&env, fx.org.id).await;
    let res = authed(&env.app, Method::POST, &uri, &admin_token, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    for token in [&member_token, &outsider_token] {
        let res = authed(&env.app, Method::POST, &uri, token, None).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    }
    let res = request(&env.app, Method::POST, &uri).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);

    // The provider stops answering: the refresh says so, with the fixed message, and the
    // setup is left as it was.
    env.stub.discovery.store(false, Ordering::SeqCst);
    reset_cooldown(&env, fx.org.id).await;
    let res = authed(&env.app, Method::POST, &uri, &fx.owner_token, None).await;
    assert_error(&res, StatusCode::BAD_REQUEST, MSG_DISCOVERY);
    env.stub.discovery.store(true, Ordering::SeqCst);
    reset_cooldown(&env, fx.org.id).await;
    let res = authed(&env.app, Method::POST, &uri, &fx.owner_token, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    // An organization without OIDC has nothing to refresh.
    let bare = fixture(
        &env,
        OrgOpts {
            unconfigured: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let res = authed(
        &env.app,
        Method::POST,
        &format!("/organizations/{}/sso/oidc/refresh", bare.org.id),
        &bare.owner_token,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());

    for user in [admin, member, outsider] {
        let _ = env.state.storage.users().delete(user.id).await;
    }
    bare.cleanup(&env).await;
    fx.cleanup(&env).await;
}

/// Forget the refresh cooldown of an organization, for tests that refresh it repeatedly.
async fn reset_cooldown(env: &Env, org_id: Uuid) {
    env.state
        .cache
        .delete(&format!("sso_refresh:oidc:{org_id}"))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_refresh_within_thirty_seconds_is_a_429() {
    let Some(env) = env_with_cache().await else {
        return;
    };
    let fx = fixture(&env, OrgOpts::default()).await;
    let uri = format!("/organizations/{}/sso/oidc/refresh", fx.org.id);
    let res = authed(&env.app, Method::POST, &uri, &fx.owner_token, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let discoveries = env.stub.discovery_calls.load(Ordering::SeqCst);

    let res = authed(&env.app, Method::POST, &uri, &fx.owner_token, None).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    assert_eq!(
        env.stub.discovery_calls.load(Ordering::SeqCst),
        discoveries,
        "a refused refresh does not reach the IdP"
    );
    // The cooldown is per organization.
    let other = fixture(&env, OrgOpts::default()).await;
    let res = authed(
        &env.app,
        Method::POST,
        &format!("/organizations/{}/sso/oidc/refresh", other.org.id),
        &other.owner_token,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    // And it expires.
    assert!(
        env.state
            .cache
            .ttl(&format!("sso_refresh:oidc:{}", fx.org.id))
            .await
            .unwrap()
            .is_some_and(|t| (1..=30).contains(&t)),
        "the cooldown is a 30 second key"
    );
    other.cleanup(&env).await;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn refreshing_without_a_cache_is_a_503() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, OrgOpts::default()).await;
    let uri = format!("/organizations/{}/sso/oidc/refresh", fx.org.id);
    let discoveries = env.stub.discovery_calls.load(Ordering::SeqCst);
    let res = authed(&env.app, Method::POST, &uri, &fx.owner_token, None).await;
    assert_error(
        &res,
        StatusCode::SERVICE_UNAVAILABLE,
        "Refreshing is temporarily unavailable",
    );
    assert_eq!(env.stub.discovery_calls.load(Ordering::SeqCst), discoveries);
    fx.cleanup(&env).await;
}

// ── Tests: starting a sign-in ───────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn a_client_or_redirect_uri_on_the_login_url_is_ignored() {
    // The sign-in ends in the hosted page's handoff, never in a redirect to a client, so an old
    // caller's parameters pick nothing: not even an unregistered redirect URI is read.
    let Some(env) = env().await else { return };
    let fx = fixture(&env, OrgOpts::default()).await;
    let uri = format!(
        "/sso/{}/login?client_id=no-such-client&redirect_uri=https%3A%2F%2Fevil.example.test%2F",
        fx.slug
    );
    let res = request(&env.app, Method::GET, &uri).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
    let started = query_of(&location(&res));
    let row = env
        .state
        .storage
        .organizations()
        .get_sso_state(&started["state"])
        .await
        .unwrap()
        .expect("state parked");
    assert_eq!((row.client_id, row.redirect_uri), (None, None));
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_authorize_url_is_built_by_the_crate_with_pkce_and_the_parked_state() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, OrgOpts::default()).await;
    let started = start(&env, &fx).await;
    let q = &started.query;
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["client_id"], fx.idp_client);
    assert_eq!(q["redirect_uri"], fx.callback());
    assert_eq!(q["code_challenge_method"], "S256");
    assert!(q["code_challenge"].len() >= 43);
    assert_eq!(q["scope"], "openid profile email");
    assert!(q["state"].len() >= 43 && q["nonce"].len() >= 43);
    assert_ne!(q["state"], q["nonce"]);
    assert!(!started.location.contains(SECRET));

    // The verifier and nonce are parked server-side, never in the URL.
    let row = env
        .state
        .storage
        .organizations()
        .get_sso_state(&started.state_id)
        .await
        .unwrap()
        .expect("state parked");
    assert_eq!(row.organization_id, fx.org.id);
    assert_eq!(row.nonce.as_deref(), Some(started.nonce.as_str()));
    let verifier = row.pkce_verifier.expect("verifier parked");
    assert!(!started.location.contains(&verifier));
    assert_eq!((row.client_id, row.redirect_uri), (None, None));
    assert!(row.request_id.is_none());

    // An organization that does not exist is a refusal like any other: a 303, never JSON.
    let res = request(&env.app, Method::GET, "/sso/no-such-org-xyz/login").await;
    assert_refused(&res, "sso_not_configured");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stored_multi_tenant_issuer_fails_closed() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, OrgOpts::default()).await;
    let mut org = env
        .state
        .storage
        .organizations()
        .get_organization(fx.org.id)
        .await
        .unwrap()
        .unwrap();
    org.sso_config = Some(SsoConfig::Oidc(OidcConfig {
        issuer: "https://login.microsoftonline.com/common/v2.0".into(),
        client_id: "c".into(),
        client_secret: SECRET.into(),
        authorization_endpoint: None,
        token_endpoint: None,
        userinfo_endpoint: None,
        jwks_uri: None,
        scopes: vec!["openid".into()],
        claim_mapping: Default::default(),
        idp_enforces_mfa: false,
    }));
    env.state
        .storage
        .organizations()
        .update_organization(&org)
        .await
        .unwrap();
    let res = request(&env.app, Method::GET, &format!("/sso/{}/login", fx.slug)).await;
    assert_refused(&res, "sso_unavailable");
    fx.cleanup(&env).await;
}

// ── Tests: the callback ─────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_ends_in_a_redirect_with_a_code_and_links_the_issuer_and_subject() {
    let Some(env) = env().await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let started = start(&env, &fx).await;
    let verifier = env
        .state
        .storage
        .organizations()
        .get_sso_state(&started.state_id)
        .await
        .unwrap()
        .unwrap()
        .pkce_verifier
        .unwrap();
    let mixed_case = fx
        .email("Asha.Rao")
        .replace(&fx.domain, &fx.domain.to_uppercase());
    set_claims(
        &env,
        claims(&started.nonce, "sub-1001", &format!("  {mixed_case} ")),
    );
    let res = callback_for(&env, &fx.slug, &started).await;
    assert_signed_in(&res);

    // The code exchange carried the PKCE verifier, this service's callback URL and the secret
    // (HTTP Basic), and nothing else of ours.
    let form = env.stub.last_form.lock().unwrap().clone();
    assert_eq!(form["code"], "good-code");
    assert_eq!(form["code_verifier"], verifier);
    assert_eq!(form["redirect_uri"], fx.callback());
    assert_eq!(
        env.stub.last_basic.lock().unwrap().clone(),
        Some((fx.idp_client.clone(), SECRET.to_string()))
    );
    assert!(!form.contains_key("client_secret"));
    assert_eq!(env.stub.token_calls.load(Ordering::SeqCst), 1);

    // The state is spent.
    assert!(env
        .state
        .storage
        .organizations()
        .get_sso_state(&started.state_id)
        .await
        .unwrap()
        .is_none());

    // The user has the lower-cased address and a membership that carries `(issuer, sub)`.
    let user = user_by_email(&env, &fx.email("asha.rao"))
        .await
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
    assert_eq!(identity.provider_type, SsoProviderType::Oidc);
    assert_eq!(identity.external_id, format!("{} sub-1001", env.stub.base));
    assert_eq!(identity.name.as_deref(), Some("Asha Rao"));
    let found = env
        .state
        .storage
        .organizations()
        .get_member_by_sso_external_id(fx.org.id, "oidc", &identity.external_id)
        .await
        .unwrap();
    assert_eq!(found.map(|m| m.user_id), Some(user.id));

    // The account is the organization's: managed by it, with an unverified e-mail credential,
    // and linked to `(issuer, client id)` and `sub`.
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
        .get(fx.org.id, &idp_key(&env, &fx), "sub-1001")
        .await
        .unwrap()
        .expect("link made");
    assert_eq!(link.user_id, user.id);
    assert_eq!(link.linked_via, LinkedVia::Provisioned);
    assert_eq!(link.name_id_format, None);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_sign_in_finds_the_user_by_subject_and_not_by_address() {
    let Some(env) = env().await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let res = sign_in_with(&env, &fx, |_| {}).await;
    assert_signed_in(&res);
    let user = user_by_email(&env, &fx.email("asha.rao")).await.unwrap();

    // The same subject with another address on the domain: the same user, not a new one.
    let res = sign_in_with(&env, &fx, |c| c["email"] = json!(fx.email("ceo"))).await;
    assert_signed_in(&res);
    assert!(user_by_email(&env, &fx.email("ceo")).await.is_none());

    // The membership still carries the identity it was admitted with.
    let before = env
        .state
        .storage
        .organizations()
        .get_member(fx.org.id, user.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        before.sso_identity.unwrap().external_id,
        format!("{} sub-1001", env.stub.base)
    );
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_state_is_refused_and_audited() {
    let Some(env) = env().await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    for query in [
        "code=good-code&state=no-such-state".to_string(),
        "code=good-code".to_string(),
        format!("code=good-code&state={}", "x".repeat(500)),
    ] {
        let res = callback(&env, &fx.slug, &query).await;
        assert_refused(&res, "sso_invalid_state");
    }
    assert_eq!(env.stub.token_calls.load(Ordering::SeqCst), 0);
    assert_refused_for(&env, &fx, "state_unknown").await;
    let res = callback(&env, "no-such-org-xyz", "code=c&state=s").await;
    assert_refused(&res, "sso_not_configured");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_state_of_another_organization_is_refused_and_spent() {
    let Some(env) = env().await else { return };
    let opts = OrgOpts {
        verified_domain: true,
        ..OrgOpts::default()
    };
    let a = fixture(&env, opts.clone()).await;
    let b = fixture(&env, opts).await;
    let started = start(&env, &b).await;
    set_claims(&env, claims(&started.nonce, "sub-1", &a.email("asha.rao")));
    let res = callback_with_code(&env, &a.slug, &started.state_id).await;
    assert_refused(&res, "sso_invalid_state");
    assert_eq!(env.stub.token_calls.load(Ordering::SeqCst), 0);
    assert_refused_for(&env, &a, "state_wrong_organization").await;
    // The state was taken: B's own callback with it does not work either.
    let res = callback_with_code(&env, &b.slug, &started.state_id).await;
    assert_refused(&res, "sso_invalid_state");
    a.cleanup(&env).await;
    b.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_state_works_once() {
    let Some(env) = env().await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let started = start(&env, &fx).await;
    set_claims(
        &env,
        claims(&started.nonce, "sub-1001", &fx.email("asha.rao")),
    );
    let first = callback_for(&env, &fx.slug, &started).await;
    assert_signed_in(&first);
    let second = callback_for(&env, &fx.slug, &started).await;
    assert_refused(&second, "sso_invalid_state");
    assert_eq!(env.stub.token_calls.load(Ordering::SeqCst), 1);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn of_two_callbacks_racing_on_one_state_one_wins() {
    let Some(env) = env().await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let started = start(&env, &fx).await;
    set_claims(
        &env,
        claims(&started.nonce, "sub-1001", &fx.email("asha.rao")),
    );
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let (app, barrier) = (env.app.clone(), Arc::clone(&barrier));
        let cookie = started.cookie.clone();
        let uri = format!(
            "/sso/oidc/{}/callback?code=good-code&state={}",
            fx.slug,
            urlencoding::encode(&started.state_id)
        );
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            let req = axum::http::Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header(header::COOKIE, cookie)
                .body(axum::body::Body::empty())
                .unwrap();
            send(&app, req).await
        }));
    }
    let mut refused = 0;
    for task in tasks {
        let res = task.await.unwrap();
        assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
        if location(&res) == "/sign-in/sso#e=sso_invalid_state" {
            refused += 1;
        }
    }
    assert_eq!(refused, 1, "exactly one callback signs in");
    assert_eq!(
        env.stub.token_calls.load(Ordering::SeqCst),
        1,
        "the loser never reaches the token endpoint"
    );
    fx.cleanup(&env).await;
}

// ── Tests: browser binding (login CSRF) ─────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn login_sets_a_binding_cookie_and_the_state_keeps_only_its_hash() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, OrgOpts::default()).await;
    let uri = format!("/sso/{}/login", fx.slug);
    let res = request(&env.app, Method::GET, &uri).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
    let line = bind_set_cookie(&res);
    // The test config's issuer is http: no `Secure`. An OIDC callback is a top-level GET.
    for attribute in ["HttpOnly", "SameSite=Lax", "Path=/sso/", "Max-Age=600"] {
        assert!(line.contains(attribute), "{attribute} missing in {line}");
    }
    assert!(!line.contains("Secure"), "{line}");

    let token = bind_cookie_pair(&res)
        .and_then(|pair| pair.strip_prefix("lullaby_sso_bind=").map(str::to_string))
        .unwrap();
    assert!(token.len() >= 43, "32 random bytes, base64: {token}");
    let state_id = query_of(&location(&res))["state"].clone();
    let row = env
        .state
        .storage
        .organizations()
        .get_sso_state(&state_id)
        .await
        .unwrap()
        .unwrap();
    let hash = row.browser_token_hash.expect("the state stores a hash");
    assert_eq!(hash, hex::encode(sha2::Sha256::digest(token.as_bytes())));
    assert_ne!(hash, token);
    // Nothing in the redirect to the IdP carries the token.
    assert!(!location(&res).contains(&token));
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_with_the_login_cookie_works_and_the_cookie_is_cleared() {
    let Some(env) = env().await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let started = start(&env, &fx).await;
    set_claims(
        &env,
        claims(&started.nonce, "sub-1001", &fx.email("asha.rao")),
    );
    let res = callback_for(&env, &fx.slug, &started).await;
    assert_signed_in(&res);
    assert_bind_cookie_cleared(&res);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_callback_without_the_cookie_is_refused_before_the_idp_is_called() {
    let Some(env) = env().await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    // The attacker started this sign-in and captured the IdP's answer; the victim's browser
    // posts it and holds no cookie.
    let started = start(&env, &fx).await;
    set_claims(
        &env,
        claims(&started.nonce, "sub-1001", &fx.email("asha.rao")),
    );
    let res = callback(
        &env,
        &fx.slug,
        &format!(
            "code=good-code&state={}",
            urlencoding::encode(&started.state_id)
        ),
    )
    .await;
    assert_refused(&res, "sso_invalid_state");
    assert_bind_cookie_cleared(&res);
    assert_refused_for(&env, &fx, "browser_mismatch").await;
    assert_eq!(env.stub.token_calls.load(Ordering::SeqCst), 0);
    assert!(user_by_email(&env, &fx.email("asha.rao")).await.is_none());
    // The state is spent: the attacker's own browser cannot finish it either.
    let res = callback_for(&env, &fx.slug, &started).await;
    assert_refused(&res, "sso_invalid_state");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cookie_for_another_state_or_a_made_up_one_is_refused() {
    let Some(env) = env().await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let mine = start(&env, &fx).await;
    let theirs = start(&env, &fx).await;
    assert_ne!(mine.cookie, theirs.cookie);
    set_claims(&env, claims(&theirs.nonce, "sub-1", &fx.email("asha.rao")));
    let query = format!(
        "code=good-code&state={}",
        urlencoding::encode(&theirs.state_id)
    );
    let res = callback_with(&env, &fx.slug, &query, Some(&mine.cookie)).await;
    assert_refused(&res, "sso_invalid_state");
    assert_bind_cookie_cleared(&res);
    assert_refused_for(&env, &fx, "browser_mismatch").await;

    let query = format!(
        "code=good-code&state={}",
        urlencoding::encode(&mine.state_id)
    );
    let res = callback_with(&env, &fx.slug, &query, Some("lullaby_sso_bind=made-up")).await;
    assert_refused(&res, "sso_invalid_state");
    // Another cookie name does not count either.
    let started = start(&env, &fx).await;
    let query = format!(
        "code=good-code&state={}",
        urlencoding::encode(&started.state_id)
    );
    let other = started.cookie.replace("lullaby_sso_bind=", "other=");
    let res = callback_with(&env, &fx.slug, &query, Some(&other)).await;
    assert_refused(&res, "sso_invalid_state");
    assert_eq!(env.stub.token_calls.load(Ordering::SeqCst), 0);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_state_written_before_the_migration_has_no_hash_and_is_refused() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, OrgOpts::default()).await;
    let now = Utc::now();
    let id = format!("old-{}", Uuid::new_v4().simple());
    env.state
        .storage
        .organizations()
        .save_sso_state(&SsoLoginState {
            id: id.clone(),
            organization_id: fx.org.id,
            redirect_uri: None,
            client_id: None,
            pkce_verifier: None,
            nonce: Some("n".into()),
            request_id: None,
            browser_token_hash: None,
            flow_id: None,
            reauth_session_id: None,
            reauth_purpose: None,
            test_target: None,
            test_version: None,
            test_actor_id: None,
            test_setup_link_id: None,
            created_at: now,
            expires_at: now + chrono::Duration::minutes(5),
        })
        .await
        .unwrap();
    let query = format!("code=good-code&state={}", urlencoding::encode(&id));
    let res = callback_with(&env, &fx.slug, &query, Some("lullaby_sso_bind=anything")).await;
    assert_refused(&res, "sso_invalid_state");
    assert_refused_for(&env, &fx, "browser_mismatch").await;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_cookie_is_cleared_on_every_kind_of_failure() {
    let Some(env) = env().await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    // Unknown state.
    let res = callback_with(
        &env,
        &fx.slug,
        "code=c&state=never-issued",
        Some("lullaby_sso_bind=x"),
    )
    .await;
    assert_refused(&res, "sso_invalid_state");
    assert_bind_cookie_cleared(&res);
    // A bad code at the token endpoint.
    let started = start(&env, &fx).await;
    let query = format!(
        "code=bad-code&state={}",
        urlencoding::encode(&started.state_id)
    );
    let res = callback_with(&env, &fx.slug, &query, Some(&started.cookie)).await;
    assert_refused(&res, "sso_provider_error");
    assert_bind_cookie_cleared(&res);
    // An unknown organization.
    let res = callback_with(&env, "no-such-org-xyz", "code=c&state=s", None).await;
    assert_refused(&res, "sso_not_configured");
    assert_bind_cookie_cleared(&res);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_state_that_is_not_an_oidc_state_is_refused() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, OrgOpts::default()).await;
    let now = Utc::now();
    for (id, nonce, request_id) in [
        ("no-nonce", None, None),
        (
            "saml-state",
            Some("n".to_string()),
            Some("id-1".to_string()),
        ),
    ] {
        let id = format!("{id}-{}", Uuid::new_v4().simple());
        env.state
            .storage
            .organizations()
            .save_sso_state(&SsoLoginState {
                id: id.clone(),
                organization_id: fx.org.id,
                redirect_uri: None,
                client_id: None,
                pkce_verifier: None,
                nonce,
                request_id,
                browser_token_hash: None,
                flow_id: None,
                reauth_session_id: None,
                reauth_purpose: None,
                test_target: None,
                test_version: None,
                test_actor_id: None,
                test_setup_link_id: None,
                created_at: now,
                expires_at: now + chrono::Duration::minutes(5),
            })
            .await
            .unwrap();
        let res = callback_with_code(&env, &fx.slug, &id).await;
        assert_refused(&res, "sso_invalid_state");
    }
    assert_refused_for(&env, &fx, "state_wrong_flow").await;
    assert_eq!(env.stub.token_calls.load(Ordering::SeqCst), 0);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_nonce_is_refused() {
    let Some(env) = env().await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let res = sign_in_with(&env, &fx, |c| c["nonce"] = json!("someone-elses-nonce")).await;
    assert_refused(&res, "sso_provider_error");
    let res = sign_in_with(&env, &fx, |c| {
        c.as_object_mut().unwrap().remove("nonce");
    })
    .await;
    assert_refused(&res, "sso_provider_error");
    assert!(user_by_email(&env, &fx.email("asha.rao")).await.is_none());
    assert_refused_for(&env, &fx, "nonce_mismatch").await;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_id_token_that_does_not_verify_is_refused() {
    let Some(env) = env().await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let attacker = RsaKeyPair::generate().unwrap();
    let good = |fx: &Fixture, s: &Started| claims(&s.nonce, "sub-1", &fx.email("asha.rao"));

    // Signed by another key (the same `kid`-less shape as the real one).
    let res = sign_in_forged(&env, &fx, |stub, s| {
        stub.sign_with(&attacker, good(&fx, s), &fx.idp_client, 300)
    })
    .await;
    assert_id_token_refused("other key", &res);

    // Another audience.
    let res = sign_in_forged(&env, &fx, |stub, s| {
        stub.sign(good(&fx, s), "another-client", 300)
    })
    .await;
    assert_id_token_refused("other audience", &res);

    // Expired.
    let res = sign_in_forged(&env, &fx, |stub, s| {
        stub.sign(good(&fx, s), &fx.idp_client, -600)
    })
    .await;
    assert_id_token_refused("expired", &res);

    // Another issuer.
    let res = sign_in_forged(&env, &fx, |stub, s| {
        let mut c = good(&fx, s);
        c["iss"] = json!("https://evil.example.test");
        // `sign_with` sets `iss` itself, so sign by hand.
        let now = Utc::now().timestamp();
        c["aud"] = json!(fx.idp_client);
        c["iat"] = json!(now);
        c["exp"] = json!(now + 300);
        lullaby_core::keys::sign_claims(&stub.key, &c).unwrap()
    })
    .await;
    assert_id_token_refused("other issuer", &res);

    // A token changed after signing.
    let res = sign_in_forged(&env, &fx, |stub, s| {
        format!("{}x", stub.sign(good(&fx, s), &fx.idp_client, 300))
    })
    .await;
    assert_id_token_refused("tampered", &res);

    // Not a JWT at all: the token response itself is malformed, so the exchange failed.
    let res = sign_in_forged(&env, &fx, |_, _| "not.a.jwt".to_string()).await;
    assert_refused(&res, "sso_provider_error");

    assert!(user_by_email(&env, &fx.email("asha.rao")).await.is_none());
    assert_refused_for(&env, &fx, "id_token_invalid").await;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_code_the_idp_refuses_is_a_bad_gateway() {
    let Some(env) = env().await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let started = start(&env, &fx).await;
    let res = callback_with(
        &env,
        &fx.slug,
        &format!(
            "code=bad-code&state={}",
            urlencoding::encode(&started.state_id)
        ),
        Some(&started.cookie),
    )
    .await;
    assert_refused(&res, "sso_provider_error");
    assert!(!res.text().contains("invalid_grant"));
    assert_refused_for(&env, &fx, "exchange_failed").await;

    // No code at all.
    let started = start(&env, &fx).await;
    let res = callback_with(
        &env,
        &fx.slug,
        &format!("state={}", urlencoding::encode(&started.state_id)),
        Some(&started.cookie),
    )
    .await;
    assert_refused(&res, "sso_invalid_state");
    assert_refused_for(&env, &fx, "code_missing").await;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_idp_error_gets_a_fixed_message_and_an_audit_reason() {
    let Some(env) = env().await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let started = start(&env, &fx).await;
    let res = callback(
        &env,
        &fx.slug,
        &format!(
            "error=access_denied&error_description={}&state={}",
            urlencoding::encode("<script>alert(1)</script> asha.rao"),
            urlencoding::encode(&started.state_id)
        ),
    )
    .await;
    assert_refused(&res, "sso_provider_error");
    let text = res.text();
    assert!(
        !text.contains("script") && !text.contains("access_denied") && !text.contains("asha"),
        "{text}"
    );
    assert_refused_for(&env, &fx, "idp_error").await;
    assert_bind_cookie_cleared(&res);
    let dump = serde_json::to_string(&failure_events(&env, &fx).await).unwrap();
    assert!(!dump.contains("script") && !dump.contains("access_denied"));

    // The state is spent, and no token request was made.
    assert!(env
        .state
        .storage
        .organizations()
        .get_sso_state(&started.state_id)
        .await
        .unwrap()
        .is_none());
    assert_eq!(env.stub.token_calls.load(Ordering::SeqCst), 0);

    // An error callback without a state is refused the same way.
    let res = callback(&env, &fx.slug, "error=server_error").await;
    assert_refused(&res, "sso_provider_error");
    fx.cleanup(&env).await;
}

// ── Tests: sign-in records and new-device alerts ────────────────────────────────

const BROWSER: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15";

/// A full sign-in as a browser at `ip`, for the claims the stub signs.
async fn sign_in_from(env: &Env, fx: &Fixture, ip: &str) -> TestResponse {
    let started = start(env, fx).await;
    set_claims(
        env,
        claims(&started.nonce, "sub-1001", &fx.email("asha.rao")),
    );
    callback_full(
        env,
        &fx.slug,
        &format!(
            "code=good-code&state={}",
            urlencoding::encode(&started.state_id)
        ),
        &[
            ("cookie", &started.cookie),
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
    let Some(env) = env().await else { return };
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
    let res = sign_in_from(&env, &fx, &home).await;
    assert_signed_in(&res);
    let user = user_by_email(&env, &fx.email("asha.rao"))
        .await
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
            "provider": "oidc",
            "organization_id": fx.org.id.to_string(),
        }))
    );
    assert!(
        suspicious.is_empty(),
        "first sign-in alerted: {suspicious:?}"
    );

    // The same device again: recorded, no alert.
    let res = sign_in_from(&env, &fx, &home).await;
    assert_signed_in(&res);
    let (history, events, suspicious) = sign_in_records(&env, user.id).await;
    assert_eq!((history.len(), events.len()), (2, 2));
    assert!(suspicious.is_empty(), "{suspicious:?}");

    // A device the account has not used: the alert.
    let res = sign_in_from(&env, &fx, &away).await;
    assert_signed_in(&res);
    let (history, events, suspicious) = sign_in_records(&env, user.id).await;
    assert_eq!((history.len(), events.len()), (3, 3));
    assert_eq!(suspicious.len(), 1, "{suspicious:?}");

    // Once it is known, it no longer is.
    let res = sign_in_from(&env, &fx, &away).await;
    assert_signed_in(&res);
    let (history, _, suspicious) = sign_in_records(&env, user.id).await;
    assert_eq!(history.len(), 4);
    assert_eq!(suspicious.len(), 1, "{suspicious:?}");
    fx.cleanup(&env).await;
}

// ── Tests: who is admitted ──────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn an_address_outside_the_verified_domains_is_refused() {
    let Some(env) = env().await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let res = sign_in_with(&env, &fx, |c| {
        c["email"] = json!(format!("asha.rao@not-{}", fx.domain))
    })
    .await;
    assert_refused(&res, "sso_domain_not_allowed");
    assert_refused_for(&env, &fx, "domain_not_allowed").await;
    fx.cleanup(&env).await;
}

/// The callback is a browser navigation, so a refusal is never JSON: it is a `303` to the hosted
/// page with the public code, the binding cookie is cleared and the internal reason is audited.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_callback_answers_a_303_to_the_sign_in_page_with_the_public_code() {
    let Some(env) = env().await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let res = sign_in_with(&env, &fx, |c| {
        c["email"] = json!(format!("asha.rao@not-{}", fx.domain))
    })
    .await;
    assert_refused(&res, "sso_domain_not_allowed");
    assert_bind_cookie_cleared(&res);
    assert_refused_for(&env, &fx, "domain_not_allowed").await;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_verified_domain_no_new_user_is_admitted() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, OrgOpts::default()).await;
    let res = sign_in_with(&env, &fx, |_| {}).await;
    assert_refused(&res, "sso_domain_not_allowed");
    assert!(user_by_email(&env, &fx.email("asha.rao")).await.is_none());
    assert_refused_for(&env, &fx, "no_verified_domains").await;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unverified_address_does_not_admit_a_new_user() {
    let Some(env) = env().await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let res = sign_in_with(&env, &fx, |c| c["email_verified"] = json!(false)).await;
    assert_refused(&res, "sso_email_unverified");
    assert!(user_by_email(&env, &fx.email("asha.rao")).await.is_none());
    assert_refused_for(&env, &fx, "email_unverified").await;

    // An existing account of that address is not linked by it either.
    let mut owner_of_address = User::new(fx.email("asha.rao"), String::new());
    owner_of_address.role = UserRole::User;
    owner_of_address.email_verified = false;
    env.state
        .storage
        .users()
        .create(&owner_of_address)
        .await
        .unwrap();
    let res = sign_in_with(&env, &fx, |c| c["email_verified"] = json!(false)).await;
    assert_refused(&res, "sso_email_unverified");
    let seat = |env: &Env, user: Uuid| {
        let orgs = env.state.storage.organizations();
        let org = fx.org.id;
        async move { orgs.get_member(org, user).await.unwrap() }
    };
    assert!(seat(&env, owner_of_address.id).await.is_none());

    // A claim that is absent (Microsoft Entra sends none) is not "false": the domain check
    // decides and admits the address. The account that holds it has not verified it, so it is
    // not signed in by the address either.
    let absent = |c: &mut Value| {
        c.as_object_mut().unwrap().remove("email_verified");
    };
    let res = sign_in_with(&env, &fx, absent).await;
    assert_refused(&res, "sso_link_unverified");
    assert!(seat(&env, owner_of_address.id).await.is_none());

    // With no account of that address, the same sign-in creates one.
    env.state
        .storage
        .users()
        .delete(owner_of_address.id)
        .await
        .unwrap();
    let res = sign_in_with(&env, &fx, absent).await;
    assert_signed_in(&res);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_existing_account_is_not_signed_in_by_address_alone() {
    // The first sign-in of an account that already exists needs the person to prove they hold
    // it: the callback sends the browser to the confirm page with a pending
    // link, and nothing is linked or signed in until the proof.
    let Some(env) = env().await else { return };
    let mut fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let mut holder = User::new(fx.email("asha.rao"), String::new());
    holder.role = UserRole::User;
    holder.email_verified = true;
    env.state.storage.users().create(&holder).await.unwrap();
    fx.users.push(holder.id);
    env.state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(
            fx.org.id,
            holder.id,
            MemberRole::Member,
        ))
        .await
        .unwrap();

    let res = sign_in_with(&env, &fx, |_| {}).await;
    let pending = assert_needs_proof(&res);
    let stored = env
        .state
        .storage
        .sso_link_pending()
        .get(&crate::handlers::sso_flow::handoff_hash(&pending.secret))
        .await
        .unwrap()
        .expect("the pending link is stored by its secret's hash");
    assert_eq!(
        (stored.user_id, stored.organization_id),
        (holder.id, fx.org.id)
    );
    assert_eq!(stored.subject, "sub-1001");
    assert_eq!(stored.amr, ["sso"]);
    // No address and no raw attribute is kept with it.
    assert!(
        !stored.identity.to_string().contains("asha"),
        "{}",
        stored.identity
    );
    assert!(env
        .state
        .storage
        .sso_handoffs()
        .get(&crate::handlers::sso_flow::handoff_hash(&pending.secret))
        .await
        .unwrap()
        .is_none());
    assert!(env
        .state
        .storage
        .sso_links()
        .get(fx.org.id, &idp_key(&env, &fx), "sub-1001")
        .await
        .unwrap()
        .is_none());

    // Two accounts that hold the address, in the two places it is kept: refused by name.
    let mut other = User::new(
        format!("other-{}@example.invalid", Uuid::new_v4()),
        String::new(),
    );
    other.role = UserRole::User;
    env.state.storage.users().create(&other).await.unwrap();
    fx.users.push(other.id);
    add_email_credential(&env, &other, &fx.email("asha.rao"), true).await;
    let res = sign_in_with(&env, &fx, |_| {}).await;
    assert_refused(&res, "sso_link_ambiguous");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_already_linked_user_signs_in_whatever_email_verified_says() {
    let Some(env) = env().await else { return };
    let mut fx = fixture(&env, OrgOpts::default()).await;
    // No verified domain at all: only the link admits this user.
    let key = idp_key(&env, &fx);
    let user = seed_linked_user(&env, &mut fx, &key, "sub-linked", MemberStatus::Active).await;

    let res = sign_in_with(&env, &fx, |c| {
        c["sub"] = json!("sub-linked");
        c["email_verified"] = json!(false);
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

    // The same subject at another issuer is another identity: not linked.
    let other_issuer = format!("oidc|https://other.example.test|{}", fx.idp_client);
    seed_linked_user(
        &env,
        &mut fx,
        &other_issuer,
        "sub-elsewhere",
        MemberStatus::Active,
    )
    .await;
    let res = sign_in_with(&env, &fx, |c| c["sub"] = json!("sub-elsewhere")).await;
    assert_refused(&res, "sso_domain_not_allowed");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_email_is_required_and_a_suspended_member_is_refused() {
    let Some(env) = env().await else { return };
    let mut fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            ..OrgOpts::default()
        },
    )
    .await;
    for edit in [
        (|c: &mut Value| {
            c.as_object_mut().unwrap().remove("email");
        }) as fn(&mut Value),
        |c| c["email"] = json!("not-an-address"),
        |c| c["email"] = json!(""),
    ] {
        let res = sign_in_with(&env, &fx, edit).await;
        assert_refused(&res, "sso_email_missing");
    }
    assert_refused_for(&env, &fx, "email_missing").await;

    // A linked member who was suspended stays out.
    let key = idp_key(&env, &fx);
    seed_linked_user(&env, &mut fx, &key, "sub-susp", MemberStatus::Suspended).await;
    let res = sign_in_with(&env, &fx, |c| c["sub"] = json!("sub-susp")).await;
    assert_refused(&res, "sso_membership_suspended");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_claim_mapping_picks_the_email_name_and_groups_claims() {
    let Some(env) = env().await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            unconfigured: true,
        },
    )
    .await;
    let mut req = request_for(&env.stub.base, &fx.idp_client);
    req.claim_mapping = Some(lullaby_common::OidcClaimMapping {
        email: "upn".into(),
        name: Some("display".into()),
        picture: None,
        groups: Some("roles".into()),
    });
    let _ = configure(&env.state, fx.owner.id, fx.org.id, req, true)
        .await
        .unwrap_or_else(|e| panic!("{}", e.message()));

    let res = sign_in_with(&env, &fx, |c| {
        c["upn"] = json!(fx.email("Asha.Rao"));
        c["display"] = json!("  Dr. Asha Rao ");
        c["roles"] = json!(["engineers", "oncall", 7, "x".repeat(400)]);
        // Not the mapped claims: ignored.
        c["email"] = json!("someone-else@elsewhere.example.test");
        c["name"] = json!("Not Used");
        // `email_verified` describes `email`, not `upn`.
        c["email_verified"] = json!(false);
    })
    .await;
    assert_signed_in(&res);
    let user = user_by_email(&env, &fx.email("asha.rao")).await.unwrap();
    let identity = env
        .state
        .storage
        .organizations()
        .get_member(fx.org.id, user.id)
        .await
        .unwrap()
        .unwrap()
        .sso_identity
        .unwrap();
    assert_eq!(identity.name.as_deref(), Some("Dr. Asha Rao"));
    assert_eq!(identity.groups.len(), 3);
    assert_eq!(&identity.groups[..2], ["engineers", "oncall"]);
    assert_eq!(identity.groups[2].len(), 256);
    fx.cleanup(&env).await;
}

// ── Tests: the handoff ────────────────────────────────────────────

fn verified() -> OrgOpts {
    OrgOpts {
        verified_domain: true,
        ..OrgOpts::default()
    }
}

async fn handoff(env: &Env, secret: &str, use_: &str, cookie: Option<&str>) -> TestResponse {
    post_handoff(&env.app, secret, use_, cookie).await
}

fn assert_invalid_handoff(res: &TestResponse) {
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], "invalid_handoff", "{}", res.text());
}

/// The handoff cookie is cleared by every answer of the route.
fn assert_handoff_cookie_cleared(res: &TestResponse) {
    let cleared = res
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| {
            v.starts_with("lullaby_sso_handoff=;")
                && v.contains("Max-Age=0")
                && v.contains("Path=/sso/")
        });
    assert!(cleared, "{:?}", res.headers);
}

/// The session a finished sign-in made, through its handoff row.
async fn session_of(env: &Env, finished: &FinishedSignIn) -> lullaby_common::Session {
    handoff_session(&env.state, &finished.secret).await.1
}

#[tokio::test(flavor = "multi_thread")]
async fn a_public_client_finishes_sso_with_pkce_state_and_nonce() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, verified()).await;
    let finished = assert_signed_in(&sign_in_with(&env, &fx, |_| {}).await);

    // The page spends the handoff for an access token and no refresh token.
    let res = handoff(&env, &finished.secret, "authorize", Some(&finished.cookie)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_handoff_cookie_cleared(&res);
    let body = res.json();
    assert!(body.get("refresh_token").is_none(), "{body}");
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["initiated"], "sp");
    assert_eq!(body["flow_id"], Value::Null);
    // "Continue as": the address masked, the organization named, nothing replaced.
    assert_eq!(
        body["account"]["email_masked"],
        format!("a***@{}", fx.domain)
    );
    assert_eq!(body["account"]["org_name"], fx.org.name);
    assert_eq!(body["replaces_other_account"], false);
    let access = body["access_token"].as_str().unwrap().to_string();
    let claims = payload(&access);
    assert_eq!(claims["lullaby"]["sso_org"], fx.org.id.to_string());
    assert_eq!(claims["amr"], json!(["sso"]));
    assert_eq!(claims["lullaby"]["global_roles"], json!([]));
    assert!(claims["acr"].is_null(), "{claims}");

    // ...and posts it to `/oauth/authorize` with the app's own PKCE challenge, `state` and `nonce`.
    let authorize = |challenge: String| {
        let (app, access, client, uri) = (
            env.app.clone(),
            access.clone(),
            fx.client_id.clone(),
            fx.redirect_uri.clone(),
        );
        async move {
            form(
                &app,
                "/oauth/authorize",
                Some(&access),
                &[
                    ("client_id", &client),
                    ("redirect_uri", &uri),
                    ("scope", "openid"),
                    ("response_type", "code"),
                    ("state", "app-state-1"),
                    ("nonce", "app-nonce-1"),
                    ("code_challenge", &challenge),
                    ("code_challenge_method", "S256"),
                ],
            )
            .await
        }
    };
    let redeem = |code: String, verifier: String| {
        let (app, client, uri) = (
            env.app.clone(),
            fx.client_id.clone(),
            fx.redirect_uri.clone(),
        );
        async move {
            form(
                &app,
                "/token",
                None,
                &[
                    ("grant_type", "authorization_code"),
                    ("code", &code),
                    ("redirect_uri", &uri),
                    ("client_id", &client),
                    ("code_verifier", &verifier),
                ],
            )
            .await
        }
    };
    let (verifier, challenge) = pkce();
    let res = authorize(challenge.clone()).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let redirect = res.json()["redirect_uri"].as_str().unwrap().to_string();
    assert!(
        redirect.starts_with(&format!("{}?code=", fx.redirect_uri)),
        "{redirect}"
    );
    assert!(redirect.ends_with("&state=app-state-1"), "{redirect}");
    let code = code_in(&redirect);
    let stored = env.state.storage.codes().get(&code).await.unwrap().unwrap();
    assert_eq!(stored.sso_org_id, Some(fx.org.id), "the code is bound");
    assert_eq!(stored.amr, vec!["sso".to_string()]);

    // A code does not redeem without the verifier its challenge was made from (and is spent by
    // the try); the right one does.
    let other = code_in(
        authorize(challenge).await.json()["redirect_uri"]
            .as_str()
            .unwrap(),
    );
    let res = redeem(
        other,
        "a-verifier-that-is-not-the-one-the-challenge-was-made-from".into(),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    let res = redeem(code, verifier).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let tokens = res.json();
    let id_token = payload(tokens["id_token"].as_str().expect("an ID token"));
    assert_eq!(id_token["nonce"], "app-nonce-1");
    let app_access = payload(tokens["access_token"].as_str().unwrap());
    assert_eq!(app_access["lullaby"]["sso_org"], fx.org.id.to_string());
    assert_eq!(app_access["amr"], json!(["sso"]));
    let sid = Uuid::parse_str(app_access["sid"].as_str().unwrap()).unwrap();
    let session = env
        .state
        .storage
        .sessions()
        .get(sid)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        session.sso_org_id,
        Some(fx.org.id),
        "the app's session is bound"
    );

    // The handoff is spent.
    let res = handoff(&env, &finished.secret, "authorize", Some(&finished.cookie)).await;
    assert_invalid_handoff(&res);
    assert_handoff_cookie_cleared(&res);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_sign_in_makes_a_bound_hosted_session_that_records_sso_and_what_the_idp_said() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, verified()).await;
    let finished = assert_signed_in(&sign_in_with(&env, &fx, |_| {}).await);
    let session = session_of(&env, &finished).await;
    assert_eq!(session.sso_org_id, Some(fx.org.id));
    assert_eq!(session.client_id, None, "the hosted session has no client");
    assert_eq!(session.assurance.amr, vec!["sso".to_string()]);
    assert_eq!(session.assurance.acr, None);
    assert!(session.assurance.auth_time.is_some());
    assert!(!session.is_revoked);
    // Web lifetime: an hour of idle time, not the thirty days the old path gave.
    assert!(session.expires_at < Utc::now() + chrono::Duration::minutes(61));
    let (row, _) = handoff_session(&env.state, &finished.secret).await;
    assert_eq!(row.initiated, lullaby_storage::Initiated::Sp);
    assert_ne!(row.handoff_hash, finished.secret, "only the hash is stored");
    assert_ne!(row.browser_hash, finished.cookie);

    // An ID token whose `amr` names `mfa` makes `idp_mfa`, which is not a factor of ours.
    let finished =
        assert_signed_in(&sign_in_with(&env, &fx, |c| c["amr"] = json!(["pwd", "mfa"])).await);
    let session = session_of(&env, &finished).await;
    assert_eq!(
        session.assurance.amr,
        vec!["sso".to_string(), "idp_mfa".to_string()]
    );
    assert_eq!(session.assurance.acr, None);
    // A claim that only looks like it does not.
    let finished =
        assert_signed_in(&sign_in_with(&env, &fx, |c| c["amr"] = json!(["pwd", "otp"])).await);
    assert_eq!(
        session_of(&env, &finished).await.assurance.amr,
        vec!["sso".to_string()]
    );
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn use_web_session_rotates_the_refresh_token_and_the_pair_becomes_a_bound_cookie() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, verified()).await;
    let finished = assert_signed_in(&sign_in_with(&env, &fx, |_| {}).await);
    let before = session_of(&env, &finished).await;

    let res = handoff(
        &env,
        &finished.secret,
        "web_session",
        Some(&finished.cookie),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    let refresh = body["refresh_token"]
        .as_str()
        .expect("a refresh token")
        .to_string();
    let access = body["access_token"].as_str().unwrap().to_string();
    let after = env
        .state
        .storage
        .sessions()
        .get(before.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        after.refresh_token_hash,
        lullaby_core::JwtService::hash_refresh_token(&refresh),
        "the stored hash is the new token's"
    );
    assert_ne!(after.refresh_token_hash, before.refresh_token_hash);

    // The pair is spent on `POST /web/session`; the cookie session stays bound.
    let res = request_with(
        &env,
        Method::POST,
        "/web/session",
        &[("origin", ISSUER)],
        Some(json!({ "refresh_token": refresh, "access_token": access })),
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    assert!(crate::test_support::set_cookie_pair(&res)
        .unwrap()
        .starts_with("__Host-lullaby_session="));
    let browser = env
        .state
        .storage
        .sessions()
        .get(before.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(browser.sso_org_id, Some(fx.org.id));
    assert_eq!(browser.assurance.amr, vec!["sso".to_string()]);
    fx.cleanup(&env).await;
}

async fn request_with(
    env: &Env,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> TestResponse {
    let mut builder = axum::http::Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let body = match body {
        Some(b) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            axum::body::Body::from(b.to_string())
        }
        None => axum::body::Body::empty(),
    };
    send(&env.app, builder.body(body).unwrap()).await
}

#[tokio::test(flavor = "multi_thread")]
async fn of_two_concurrent_consumes_of_one_handoff_one_wins() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, verified()).await;
    let finished = assert_signed_in(&sign_in_with(&env, &fx, |_| {}).await);
    let before = session_of(&env, &finished).await;

    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let (app, barrier) = (env.app.clone(), Arc::clone(&barrier));
        let request = handoff_request(&finished.secret, "web_session", Some(&finished.cookie));
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            send(&app, request).await
        }));
    }
    let mut winners = Vec::new();
    let mut losers = 0;
    for task in tasks {
        let res = task.await.unwrap();
        if res.status == StatusCode::OK {
            winners.push(res);
        } else {
            assert_invalid_handoff(&res);
            losers += 1;
        }
    }
    assert_eq!((winners.len(), losers), (1, 1));
    // The one refresh token the winner got is the session's, rotated exactly once.
    let refresh = winners[0].json()["refresh_token"]
        .as_str()
        .unwrap()
        .to_string();
    let after = env
        .state
        .storage
        .sessions()
        .get(before.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.rotation_count, before.rotation_count + 1);
    assert_eq!(
        after.refresh_token_hash,
        lullaby_core::JwtService::hash_refresh_token(&refresh)
    );
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_handoff_from_another_browser_is_refused_and_spent() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, verified()).await;

    // No cookie, a cookie of another handoff, and a made-up one: each refused, and the secret
    // is gone after the first try, so the right browser cannot use it either.
    for cookie in [
        None,
        Some("lullaby_sso_handoff=somebody-elses"),
        Some("lullaby_sso_handoff="),
    ] {
        let finished = assert_signed_in(&sign_in_with(&env, &fx, |_| {}).await);
        let res = handoff(&env, &finished.secret, "authorize", cookie).await;
        assert_invalid_handoff(&res);
        assert_handoff_cookie_cleared(&res);
        let res = handoff(&env, &finished.secret, "authorize", Some(&finished.cookie)).await;
        assert_invalid_handoff(&res);
    }

    // The token of one browser does not open another's handoff.
    let first = assert_signed_in(&sign_in_with(&env, &fx, |_| {}).await);
    let second = assert_signed_in(&sign_in_with(&env, &fx, |_| {}).await);
    let res = handoff(&env, &second.secret, "authorize", Some(&first.cookie)).await;
    assert_invalid_handoff(&res);

    // A guess is no handoff, and an oversize one is refused outright.
    for secret in ["", "not-a-handoff", &"x".repeat(500)] {
        let res = handoff(&env, secret, "authorize", Some(&first.cookie)).await;
        assert_invalid_handoff(&res);
    }
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_use_is_refused_without_spending_the_handoff() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, verified()).await;
    let finished = assert_signed_in(&sign_in_with(&env, &fx, |_| {}).await);
    for use_ in ["", "token", "AUTHORIZE", "web-session"] {
        let res = handoff(&env, &finished.secret, use_, Some(&finished.cookie)).await;
        assert_invalid_handoff(&res);
    }
    let res = handoff(&env, &finished.secret, "authorize", Some(&finished.cookie)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_session_or_an_inactive_account_gets_no_token_from_its_handoff() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, verified()).await;
    let finished = assert_signed_in(&sign_in_with(&env, &fx, |_| {}).await);
    let session = session_of(&env, &finished).await;
    env.state
        .storage
        .sessions()
        .revoke_session(session.id)
        .await
        .unwrap();
    for use_ in ["authorize", "web_session"] {
        let again = if use_ == "authorize" {
            finished.secret.clone()
        } else {
            // A second sign-in, its session revoked too.
            let next = assert_signed_in(&sign_in_with(&env, &fx, |_| {}).await);
            let s = session_of(&env, &next).await;
            env.state
                .storage
                .sessions()
                .revoke_session(s.id)
                .await
                .unwrap();
            let res = handoff(&env, &next.secret, use_, Some(&next.cookie)).await;
            assert_invalid_handoff(&res);
            continue;
        };
        let res = handoff(&env, &again, use_, Some(&finished.cookie)).await;
        assert_invalid_handoff(&res);
    }
    fx.cleanup(&env).await;
}

// ── Tests: the organization's MFA rule ──────────────

#[tokio::test(flavor = "multi_thread")]
async fn an_organization_that_requires_mfa_signs_in_only_what_the_idp_vouched_for() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, verified()).await;
    sqlx::query("UPDATE organizations SET is_mfa_required = TRUE WHERE id = $1")
        .bind(fx.org.id)
        .execute(
            &sqlx::PgPool::connect(&test_database_url().unwrap())
                .await
                .unwrap(),
        )
        .await
        .unwrap();

    // No `amr` from the IdP: refused, audited, and no account made.
    let res = sign_in_with(&env, &fx, |_| {}).await;
    assert_refused(&res, "idp_mfa_required");
    assert_refused_for(&env, &fx, "idp_mfa_required").await;
    assert!(user_by_email(&env, &fx.email("asha.rao")).await.is_none());

    // With `mfa` in it: in.
    let res = sign_in_with(&env, &fx, |c| c["amr"] = json!(["pwd", "mfa"])).await;
    let finished = assert_signed_in(&res);
    assert_eq!(
        session_of(&env, &finished).await.assurance.amr,
        vec!["sso".to_string(), "idp_mfa".to_string()]
    );
    // The linked account is held to the same rule on its next sign-in.
    let res = sign_in_with(&env, &fx, |_| {}).await;
    assert_refused(&res, "idp_mfa_required");
    fx.cleanup(&env).await;
}

#[test]
fn only_an_amr_that_lists_mfa_is_idp_mfa() {
    use super::sso_oidc::amr_names_mfa;
    assert!(amr_names_mfa(Some(json!(["pwd", "mfa"]))));
    assert!(amr_names_mfa(Some(json!(["mfa"]))));
    for not in [
        Some(json!(["pwd", "otp"])),
        Some(json!([])),
        Some(json!("mfa")),
        Some(json!({ "mfa": true })),
        Some(json!([["mfa"]])),
        None,
    ] {
        assert!(!amr_names_mfa(not.clone()), "{not:?}");
    }
}

// ── Tests: `POST /sso/:slug/start` and the launch gate ─────────────────────────

const FLOW: &str = "flow_0123456789abcdef";

async fn post_start(env: &Env, slug: &str, body: Value) -> TestResponse {
    request_with(
        env,
        Method::POST,
        &format!("/sso/{slug}/start"),
        &[],
        Some(body),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn start_answers_the_idp_url_sets_the_cookie_and_the_flow_id_comes_back_in_the_handoff() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, verified()).await;
    let res = post_start(
        &env,
        &fx.slug,
        json!({ "flow_id": FLOW, "login_hint": "  Asha.Rao@Acme.Example " }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let location = res.json()["redirect"].as_str().unwrap().to_string();
    assert!(
        location.starts_with(&format!("{}/authorize?", env.stub.base)),
        "{location}"
    );
    let query = query_of(&location);
    assert_eq!(query["login_hint"], "asha.rao@acme.example");
    let cookie = bind_cookie_pair(&res).expect("the binding cookie");
    let row = env
        .state
        .storage
        .organizations()
        .get_sso_state(&query["state"])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.flow_id.as_deref(), Some(FLOW));

    // The IdP answers; the handoff carries the flow id back to the page that started it.
    set_claims(
        &env,
        claims(&query["nonce"], "sub-1001", &fx.email("asha.rao")),
    );
    let res = callback_with(
        &env,
        &fx.slug,
        &format!(
            "code=good-code&state={}",
            urlencoding::encode(&query["state"])
        ),
        Some(&cookie),
    )
    .await;
    let finished = assert_signed_in(&res);
    let res = handoff(&env, &finished.secret, "authorize", Some(&finished.cookie)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["flow_id"], FLOW);
    assert_eq!(res.json()["initiated"], "sp");
    fx.cleanup(&env).await;
}

/// A finished sign-in that began at `POST /sso/:slug/start` with `flow_id` (none: the portal-less
/// `GET /sso/:slug/login`, whose row has no `flow_id`).
async fn finished_with_flow(env: &Env, fx: &Fixture, flow_id: Option<&str>) -> FinishedSignIn {
    let Some(flow_id) = flow_id else {
        return assert_signed_in(&sign_in_with(env, fx, |_| {}).await);
    };
    let res = post_start(env, &fx.slug, json!({ "flow_id": flow_id })).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let query = query_of(res.json()["redirect"].as_str().unwrap());
    let cookie = bind_cookie_pair(&res).expect("the binding cookie");
    set_claims(
        env,
        claims(&query["nonce"], "sub-1001", &fx.email("asha.rao")),
    );
    let res = callback_with(
        env,
        &fx.slug,
        &format!(
            "code=good-code&state={}",
            urlencoding::encode(&query["state"])
        ),
        Some(&cookie),
    )
    .await;
    assert_signed_in(&res)
}

#[tokio::test(flavor = "multi_thread")]
async fn auto_chooses_authorize_for_the_tabs_own_flow_and_web_session_otherwise() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, verified()).await;
    let other = "flow_fedcba9876543210";

    // `sp` with its own `flow_id`: an access token and no refresh token, for `/oauth/authorize`.
    let finished = finished_with_flow(&env, &fx, Some(FLOW)).await;
    let res = post_handoff_auto(
        &env.app,
        &finished.secret,
        Some(FLOW),
        Some(&finished.cookie),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_handoff_cookie_cleared(&res);
    assert!(res.json().get("refresh_token").is_none(), "{}", res.text());
    assert_eq!(res.json()["initiated"], "sp");
    assert_eq!(res.json()["flow_id"], FLOW);

    // `sp` with a row `flow_id` and a tab that parked nothing: a web session.
    let finished = finished_with_flow(&env, &fx, Some(FLOW)).await;
    let res = post_handoff_auto(&env.app, &finished.secret, None, Some(&finished.cookie)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.json()["refresh_token"]
        .as_str()
        .is_some_and(|t| !t.is_empty()));

    // `sp` whose row has no `flow_id` and a tab with one: a web session, never `authorize`.
    let finished = finished_with_flow(&env, &fx, None).await;
    let res = post_handoff_auto(
        &env.app,
        &finished.secret,
        Some(FLOW),
        Some(&finished.cookie),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.json()["refresh_token"]
        .as_str()
        .is_some_and(|t| !t.is_empty()));
    assert_eq!(res.json()["flow_id"], Value::Null);

    // Two different `flow_id`s: `409`, and the handoff is spent.
    let finished = finished_with_flow(&env, &fx, Some(FLOW)).await;
    let res = post_handoff_auto(
        &env.app,
        &finished.secret,
        Some(other),
        Some(&finished.cookie),
    )
    .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json()["error"], "handoff_other_tab", "{}", res.text());
    assert_handoff_cookie_cleared(&res);
    let res = post_handoff_auto(
        &env.app,
        &finished.secret,
        Some(FLOW),
        Some(&finished.cookie),
    )
    .await;
    assert_invalid_handoff(&res);

    // The other-tab answer is for the browser that holds the cookie, nobody else: a wrong
    // cookie is `invalid_handoff` and spends the row.
    let finished = finished_with_flow(&env, &fx, Some(FLOW)).await;
    let res = post_handoff_auto(&env.app, &finished.secret, Some(other), None).await;
    assert_invalid_handoff(&res);
    let res = post_handoff_auto(
        &env.app,
        &finished.secret,
        Some(FLOW),
        Some(&finished.cookie),
    )
    .await;
    assert_invalid_handoff(&res);

    // An oversize `flow_id` is refused without spending the handoff.
    let finished = finished_with_flow(&env, &fx, Some(FLOW)).await;
    let long = "x".repeat(500);
    let res = post_handoff_auto(
        &env.app,
        &finished.secret,
        Some(&long),
        Some(&finished.cookie),
    )
    .await;
    assert_invalid_handoff(&res);
    let res = post_handoff_auto(
        &env.app,
        &finished.secret,
        Some(FLOW),
        Some(&finished.cookie),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn of_two_concurrent_auto_consumes_of_one_handoff_one_wins() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, verified()).await;
    let finished = finished_with_flow(&env, &fx, Some(FLOW)).await;
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let (app, secret, cookie) = (
            env.app.clone(),
            finished.secret.clone(),
            finished.cookie.clone(),
        );
        tasks.push(tokio::spawn(async move {
            post_handoff_auto(&app, &secret, Some(FLOW), Some(&cookie)).await
        }));
    }
    let mut ok = 0;
    for task in tasks {
        let res = task.await.unwrap();
        if res.status == StatusCode::OK {
            ok += 1;
        } else {
            assert_invalid_handoff(&res);
        }
    }
    assert_eq!(ok, 1);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn start_ignores_a_bad_flow_id_or_login_hint_and_refuses_what_it_must_with_coded_errors() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, verified()).await;
    for flow_id in [
        "short",
        "has a space-0123456789",
        &"x".repeat(65),
        "dots.are.not.allowed..",
    ] {
        let res = post_start(
            &env,
            &fx.slug,
            json!({ "flow_id": flow_id, "login_hint": "not an address" }),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{flow_id}: {}", res.text());
        let query = query_of(res.json()["redirect"].as_str().unwrap());
        assert!(!query.contains_key("login_hint"), "{query:?}");
        let row = env
            .state
            .storage
            .organizations()
            .get_sso_state(&query["state"])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.flow_id, None, "{flow_id}");
    }
    // Nothing in the body at all is a start with neither.
    let res = post_start(&env, &fx.slug, json!({})).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    // An unknown organization and one without SSO: coded errors, never a redirect.
    let res = post_start(&env, "no-such-org-xyz", json!({ "flow_id": FLOW })).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    assert_eq!(res.json()["error"], "organization_not_found");
    assert!(res.json()["message"].is_string());
    let bare = fixture(
        &env,
        OrgOpts {
            unconfigured: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let res = post_start(&env, &bare.slug, json!({ "flow_id": FLOW })).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], "sso_not_configured");
    bare.cleanup(&env).await;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn get_login_takes_the_flow_id_too() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, verified()).await;
    let res = request(
        &env.app,
        Method::GET,
        &format!(
            "/sso/{}/login?flow_id={FLOW}&login_hint=asha@x.example",
            fx.slug
        ),
    )
    .await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
    let query = query_of(&location(&res));
    // The hint belongs to the POST: the old route does not carry the address in a URL.
    assert!(!query.contains_key("login_hint"), "{query:?}");
    let row = env
        .state
        .storage
        .organizations()
        .get_sso_state(&query["state"])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.flow_id.as_deref(), Some(FLOW));
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn with_the_launch_gate_off_sso_answers_sso_unavailable_everywhere_it_signs_anyone_in() {
    let Some(_) = test_database_url() else { return };
    let cache = lullaby_storage::CacheStore::connect(&lullaby_common::CacheConfig {
        enabled: false,
        ..lullaby_common::CacheConfig::default()
    })
    .await;
    let state = test_state_with_cache(cache, |c| c.security.enterprise_sso_enabled = false).await;
    let stub = spawn_stub(crate::test_support::stub_idp_key()).await;
    let app = app_for(state.clone()).await;
    let off = Env {
        state,
        app,
        stub,
        _redis: None,
    };
    let fx = fixture(&off, verified()).await;

    // Start, both ways: a 303 with the public code for the navigation, a coded 503 for the page.
    let res = request(&off.app, Method::GET, &format!("/sso/{}/login", fx.slug)).await;
    assert_refused(&res, "sso_unavailable");
    assert!(bind_cookie_pair(&res).is_none(), "no binding cookie is set");
    let res = post_start(&off, &fx.slug, json!({ "flow_id": FLOW })).await;
    assert_eq!(
        res.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        res.text()
    );
    assert_eq!(res.json()["error"], "sso_unavailable");
    assert!(bind_cookie_pair(&res).is_none());
    // An unknown organization is the same answer: the gate comes first.
    let res = request(&off.app, Method::GET, "/sso/no-such-org-xyz/login").await;
    assert_refused(&res, "sso_unavailable");

    // The IdP's answer signs nobody in either, and the IdP is not even called.
    let res = callback_with_code(&off, &fx.slug, "any-state").await;
    assert_refused(&res, "sso_unavailable");
    assert_eq!(off.stub.token_calls.load(Ordering::SeqCst), 0);
    assert!(user_by_email(&off, &fx.email("asha.rao")).await.is_none());
    fx.cleanup(&off).await;
}

/// The key a connection is approved under (`sso_key::connection_idp_key`) is the key its own
/// sign-ins store, also for an issuer typed with a trailing `/` (before B4 the callback keyed on
/// the ID token's issuer, the configuration kept the slash, and the two never met).
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_and_its_sign_ins_agree_on_the_key_even_with_a_trailing_slash() {
    let Some(env) = env().await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            unconfigured: true,
        },
    )
    .await;
    let _ = configure(
        &env.state,
        fx.owner.id,
        fx.org.id,
        request_for(&format!("{}/", env.stub.base), &fx.idp_client),
        true,
    )
    .await
    .unwrap_or_else(|e| panic!("configure failed: {}", e.message()));
    let live = env
        .state
        .storage
        .organizations()
        .get_organization(fx.org.id)
        .await
        .unwrap()
        .unwrap()
        .sso_config
        .expect("live connection");
    let key = super::sso_key::connection_idp_key(&live).expect("a key");
    assert_eq!(key, idp_key(&env, &fx), "one spelling, no trailing slash");

    let started = start(&env, &fx).await;
    set_claims(
        &env,
        claims(&started.nonce, "sub-slash", &fx.email("asha.rao")),
    );
    let res = callback_for(&env, &fx.slug, &started).await;
    assert_signed_in(&res);
    let link = env
        .state
        .storage
        .sso_links()
        .get(fx.org.id, &key, "sub-slash")
        .await
        .unwrap();
    assert!(
        link.is_some(),
        "the sign-in linked under the connection's key"
    );
    fx.cleanup(&env).await;
}

/// B6: the attestation is a connection field that configure sets and a later save that leaves it
/// out keeps; it shows in the draft's diff (approval-class) and in the settings.
#[tokio::test(flavor = "multi_thread")]
async fn configure_sets_and_keeps_the_mfa_attestation() {
    let Some(env) = env().await else { return };
    let fx = fixture(&env, OrgOpts::default()).await;
    let attest = ConfigureOidcRequest {
        idp_enforces_mfa: Some(true),
        client_secret: None,
        ..request_for(&env.stub.base, &fx.idp_client)
    };
    let before = env
        .state
        .storage
        .organizations()
        .get_organization(fx.org.id)
        .await
        .unwrap()
        .unwrap()
        .sso_config;
    let res = configure(&env.state, fx.owner.id, fx.org.id, attest, true)
        .await
        .unwrap_or_else(|e| panic!("configure failed: {}", e.message()));
    assert_eq!(res.0["idp_enforces_mfa"], true, "{}", res.0);
    let after = env
        .state
        .storage
        .organizations()
        .get_organization(fx.org.id)
        .await
        .unwrap()
        .unwrap()
        .sso_config
        .unwrap();
    let changes = super::sso_draft::diff(before.as_ref(), &after);
    assert!(
        changes.iter().any(|c| c.field == "idp_enforces_mfa"),
        "{changes:?}"
    );
    assert_eq!(
        super::sso_draft::change_class(before.as_ref(), &after),
        super::sso_draft::ChangeClass::Approval
    );
    let keep = ConfigureOidcRequest {
        client_secret: None,
        ..request_for(&env.stub.base, &fx.idp_client)
    };
    let res = configure(&env.state, fx.owner.id, fx.org.id, keep, true)
        .await
        .unwrap_or_else(|e| panic!("configure failed: {}", e.message()));
    assert_eq!(res.0["idp_enforces_mfa"], true, "{}", res.0);
    fx.cleanup(&env).await;
}

mod drafts;
mod idp_shapes;
mod link_proof;
mod reauth;
mod secret_reuse;
mod start_limits;
mod test_runs;
