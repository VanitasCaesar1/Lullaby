//! Treato Health refuses SSO (enterprise SSO design §A.8, commit A10): a bound hosted session
//! gets no Health code, a bound code is not exchanged, and an email code is neither mailed nor
//! verified for an address on a verified domain of an organization with a live SSO connection.
//!
//! DB-backed: every test returns at once without `TREATO_TEST_DATABASE_URL`.

use axum::http::{Method, StatusCode};
use chrono::{Duration, Utc};
use serde_json::{json, Value};
use treato_common::{
    mobile_auth::{HEALTH_CLIENT_ID, HEALTH_REFRESH_INACTIVITY_SECS},
    AuthorizationCode, DomainVerification, HealthOtpChallenge, OidcConfig, Organization,
    OtpChannel, SsoConfig, User, VerificationMethod,
};
use uuid::Uuid;

use super::health_otp::opaque;
use super::sso_binding_tests::{code_in, env, form, pkce, REDIRECT};
use crate::handlers::sign_in_experience::tests::ROW_LOCK;
use crate::middleware::suspension_tests::session_token;
use crate::test_support::{app_for, request_json_with, test_database_url, test_state};
use crate::AppState;

pub(crate) const HEALTH_REDIRECT: &str = "com.treatoapp.health://oauth2redirect";

/// Register the Treato Health native client these tests (and the Health API they cover) need:
/// public, first-party, PKCE, rotating refresh tokens with its own lifetimes. Nothing registers
/// it at boot.
pub(crate) async fn with_health_client(state: &AppState) {
    let client = treato_common::OAuthClient::new(
        HEALTH_CLIENT_ID.to_string(),
        "Treato Health".to_string(),
        vec![
            HEALTH_REDIRECT.to_string(),
            "com.treatoapp.health.dev://oauth2redirect".to_string(),
        ],
        vec!["health.session".to_string(), "offline_access".to_string()],
    )
    .as_first_party()
    .with_max_sessions(3)
    .with_token_policy(900, 604800, 2592000);
    state
        .storage
        .clients()
        .upsert(&client)
        .await
        .expect("register the Health client");
    state.jwt_service.add_expected_audience(&client.id);
}

fn oidc() -> SsoConfig {
    SsoConfig::Oidc(OidcConfig {
        issuer: "https://idp.example.invalid".to_string(),
        client_id: "x".to_string(),
        client_secret: "not-a-secret".to_string(),
        authorization_endpoint: None,
        token_endpoint: None,
        userinfo_endpoint: None,
        jwks_uri: None,
        scopes: vec!["openid".to_string()],
        claim_mapping: Default::default(),
        idp_enforces_mfa: false,
    })
}

/// An organization that owns a fresh verified domain, with or without a live SSO connection.
struct Governed {
    org: Uuid,
    owner: Uuid,
    domain: String,
}

impl Governed {
    async fn new(state: &AppState, sso: bool) -> Self {
        let tag = Uuid::new_v4().simple().to_string();
        let owner = User::new(format!("own-{tag}@example.invalid"), String::new());
        state.storage.users().create(&owner).await.unwrap();
        let mut org = Organization::new(format!("Health {tag}"), format!("health-{tag}"), owner.id);
        org.sso_config = sso.then(oidc);
        let store = state.storage.organizations();
        store.create_organization(&org).await.unwrap();
        let domain = format!("h{tag}.example.invalid");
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
        Self {
            org: org.id,
            owner: owner.id,
            domain,
        }
    }

    fn address(&self) -> String {
        format!("dr@{}", self.domain)
    }

    async fn cleanup(self, state: &AppState) {
        let _ = state
            .storage
            .organizations()
            .delete_organization(self.org)
            .await;
        let _ = state.storage.users().delete(self.owner).await;
    }
}

/// `POST /v1/mobile-auth/otp/challenges` for an email destination, as Health sends it.
async fn create_email_challenge(
    app: &axum::Router,
    destination: &str,
) -> crate::test_support::TestResponse {
    let idempotency = opaque("idem_");
    request_json_with(
        app,
        Method::POST,
        "/v1/mobile-auth/otp/challenges",
        &json!({
            "client_id": HEALTH_CLIENT_ID,
            "channel": "email",
            "destination": destination,
            "purpose": "sign_in",
            "redirect_uri": HEALTH_REDIRECT,
            "code_challenge": "a".repeat(43),
            "code_challenge_method": "S256",
            "state": "b".repeat(22),
        }),
        &[
            ("idempotency-key", idempotency.as_str()),
            ("x-installation-id", opaque("inst_").as_str()),
            ("x-real-ip", &crate::test_http::own_ip()),
        ],
    )
    .await
}

fn error_code(res: &crate::test_support::TestResponse) -> Value {
    res.json()["error"]["code"].clone()
}

fn email_challenge(destination: &str) -> HealthOtpChallenge {
    let now = Utc::now();
    HealthOtpChallenge {
        id: opaque("och_"),
        client_id: HEALTH_CLIENT_ID.into(),
        channel: OtpChannel::Email,
        destination: destination.into(),
        destination_hint: "d***@example.invalid".into(),
        provider_request_id: Some(Uuid::new_v4().to_string()),
        purpose: "sign_in".into(),
        redirect_uri: HEALTH_REDIRECT.into(),
        code_challenge: "a".repeat(43),
        code_challenge_method: "S256".into(),
        state: "b".repeat(22),
        installation_hash: "hash".into(),
        create_idempotency_key: opaque("idem_"),
        resend_idempotency_key: None,
        verify_idempotency_key: None,
        authorization_code: None,
        replaced_by: None,
        possession_verified_at: None,
        created_at: now,
        expires_at: now + Duration::minutes(5),
        resend_at: now + Duration::seconds(30),
    }
}

/// Health with a bound hosted session is `403 sso_not_for_health`; an unbound session still gets
/// its code, so only the binding decides.
#[tokio::test(flavor = "multi_thread")]
async fn health_refuses_a_bound_hosted_session() {
    if test_database_url().is_none() {
        return;
    }
    let e = env(&["password"]).await;
    with_health_client(&e.state).await;
    let (_verifier, challenge) = pkce();
    let body = [
        ("client_id", HEALTH_CLIENT_ID),
        ("redirect_uri", HEALTH_REDIRECT),
        ("scope", "health.session offline_access"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("response_type", "code"),
    ];

    let res = form(&e.app, "/oauth/authorize", Some(&e.bound.bearer), &body).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(res.json()["error"], "sso_not_for_health");

    // The same account, signed in without SSO, is served.
    let (unbound, _) = session_token(&e.state, &e.user).await;
    let res = form(&e.app, "/oauth/authorize", Some(&unbound), &body).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let code = code_in(res.json()["redirect_uri"].as_str().unwrap());
    let stored = e.state.storage.codes().get(&code).await.unwrap().unwrap();
    assert_eq!(stored.sso_org_id, None);

    // Another client is not affected by the Health rule: a bound session still gets its code.
    let other = format!("bound-{}", Uuid::new_v4().simple());
    let mut client = treato_common::OAuthClient::new(
        other.clone(),
        "Not Health".into(),
        vec![REDIRECT.into()],
        vec!["openid".into()],
    );
    client.first_party = true;
    e.state.storage.clients().upsert(&client).await.unwrap();
    let res = form(
        &e.app,
        "/oauth/authorize",
        Some(&e.bound.bearer),
        &[
            ("client_id", other.as_str()),
            ("redirect_uri", REDIRECT),
            ("scope", "openid"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("response_type", "code"),
        ],
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let _ = e.state.storage.clients().delete(&other).await;
    e.cleanup().await;
}

/// A Health code with `sso_org_id` is refused at the exchange, whatever minted it; the same code
/// without the binding is exchanged.
#[tokio::test(flavor = "multi_thread")]
async fn a_bound_health_code_is_not_exchanged() {
    if test_database_url().is_none() {
        return;
    }
    let e = env(&[]).await;
    with_health_client(&e.state).await;
    let mut results = Vec::new();
    for bound in [true, false] {
        let (verifier, challenge) = pkce();
        let now = Utc::now();
        let code = opaque("ac_");
        e.state
            .storage
            .codes()
            .create(&AuthorizationCode {
                code: code.clone(),
                client_id: HEALTH_CLIENT_ID.into(),
                user_id: e.user.id,
                redirect_uri: HEALTH_REDIRECT.into(),
                scopes: vec!["health.session".into(), "offline_access".into()],
                code_challenge: Some(challenge),
                code_challenge_method: Some("S256".into()),
                nonce: None,
                created_at: now,
                expires_at: now + Duration::seconds(120),
                used: false,
                authentication_method: Some("password".into()),
                assurance_level: Some("baseline".into()),
                security_transaction_id: None,
                amr: vec!["password".into()],
                acr: None,
                auth_time: Some(now),
                sso_org_id: bound.then_some(e.org),
            })
            .await
            .unwrap();
        let res = request_health_exchange(&e.app, &code, &verifier).await;
        results.push((res.status, res.json()));
    }
    assert_eq!(results[0].0, StatusCode::FORBIDDEN, "{:?}", results[0]);
    assert_eq!(results[0].1["error"], "sso_not_for_health");
    assert_eq!(results[1].0, StatusCode::OK, "{:?}", results[1]);
    assert!(
        results[1].1["refresh_inactivity_expires_in"].as_i64()
            == Some(HEALTH_REFRESH_INACTIVITY_SECS),
        "{:?}",
        results[1]
    );
    e.cleanup().await;
}

pub(crate) async fn request_health_exchange(
    app: &axum::Router,
    code: &str,
    verifier: &str,
) -> crate::test_support::TestResponse {
    use axum::{
        body::Body,
        http::{header, Request},
    };
    let encoded = [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", HEALTH_REDIRECT),
        ("client_id", HEALTH_CLIENT_ID),
        ("code_verifier", verifier),
    ]
    .iter()
    .map(|(k, v)| format!("{k}={}", urlencoding::encode(v)))
    .collect::<Vec<_>>()
    .join("&");
    crate::test_support::send(
        app,
        Request::builder()
            .method(Method::POST)
            .uri("/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("idempotency-key", opaque("idem_"))
            .body(Body::from(encoded))
            .unwrap(),
    )
    .await
}

/// An email-code send to an address on an SSO domain answers `403 health_use_phone` and mails
/// nothing. With the email provider unconfigured, any send that reaches delivery is a `503`, so
/// a `403` is proof the refusal came first; the controls (no connection, another domain) reach
/// delivery.
#[tokio::test(flavor = "multi_thread")]
async fn health_email_code_send_is_refused_on_an_sso_domain() {
    if test_database_url().is_none() {
        return;
    }
    let _row = ROW_LOCK.lock().await;
    let state = test_state().await;
    with_health_client(&state).await;
    let app = app_for(state.clone()).await;
    let live = Governed::new(&state, true).await;
    let no_connection = Governed::new(&state, false).await;

    let res = create_email_challenge(&app, &live.address()).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(error_code(&res), "health_use_phone");
    assert_eq!(
        res.json()["error"]["message"],
        "Sign in to Treato Health with your phone number"
    );
    // The address is normalised first: case and spacing do not get around it.
    let res = create_email_challenge(&app, &format!("  DR@{}  ", live.domain.to_uppercase())).await;
    assert_eq!(error_code(&res), "health_use_phone");

    for control in [
        no_connection.address(),
        format!("dr@other-{}.example.invalid", Uuid::new_v4().simple()),
    ] {
        let res = create_email_challenge(&app, &control).await;
        assert_ne!(error_code(&res), "health_use_phone", "{control}");
        assert_eq!(
            res.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            res.text()
        );
    }
    live.cleanup(&state).await;
    no_connection.cleanup(&state).await;
}

/// A challenge created before the domain went to SSO cannot be verified or resent either.
#[tokio::test(flavor = "multi_thread")]
async fn health_email_code_verify_and_resend_are_refused_on_an_sso_domain() {
    if test_database_url().is_none() {
        return;
    }
    let _row = ROW_LOCK.lock().await;
    let state = test_state().await;
    with_health_client(&state).await;
    let app = app_for(state.clone()).await;
    let live = Governed::new(&state, true).await;
    let free = format!("dr@free-{}.example.invalid", Uuid::new_v4().simple());

    for (destination, refused) in [(live.address(), true), (free, false)] {
        let challenge = email_challenge(&destination);
        state
            .storage
            .health()
            .reserve_otp_challenge(&challenge)
            .await
            .unwrap();
        let idempotency = opaque("idem_");
        let verify = request_json_with(
            &app,
            Method::POST,
            &format!("/v1/mobile-auth/otp/challenges/{}/verify", challenge.id),
            &json!({"code": "123456"}),
            &[("idempotency-key", idempotency.as_str())],
        )
        .await;
        let resend = request_json_with(
            &app,
            Method::POST,
            &format!("/v1/mobile-auth/otp/challenges/{}/resend", challenge.id),
            &json!({}),
            &[("idempotency-key", opaque("idem_").as_str())],
        )
        .await;
        let _ = state
            .storage
            .health()
            .delete_otp_challenge(&challenge.id)
            .await;
        if refused {
            for res in [&verify, &resend] {
                assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
                assert_eq!(error_code(res), "health_use_phone");
            }
        } else {
            for res in [&verify, &resend] {
                assert_ne!(error_code(res), "health_use_phone", "{}", res.text());
            }
        }
    }
    live.cleanup(&state).await;
}
