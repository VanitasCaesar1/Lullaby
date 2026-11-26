//! SSO-bound sessions: the claims wrapper and the minters (enterprise SSO design §A.5 parts 1
//! and 3, commit A7). These tests bind sessions by hand (`test_support::bound_sessions`); the
//! tests of the SSO sign-in that binds them are in `sso_oidc_tests.rs` and `sso_saml_tests.rs`.
//!
//! DB-backed: every test returns at once without `LULLABY_TEST_DATABASE_URL`.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use base64::Engine;
use lullaby_common::{MemberRole, OAuthClient, Organization, OrganizationMember, UserRole};
use lullaby_common::{User, UserStatus};
use serde_json::{json, Value};
use sha2::Digest;
use uuid::Uuid;

use crate::handlers::claims::{build_lullaby_claims_for_session, ClaimsRequest};
use crate::middleware::suspension_tests::{make_user, session_token, unbound_token};
use crate::sso_binding::SessionBinding;
use crate::test_support::{
    app_for, bound_sessions, bound_sessions_signed_in_with, request_json, send, test_database_url,
    test_state, BoundSessions, Via,
};
use crate::AppState;

pub(crate) const REDIRECT: &str = "https://app.example.invalid/callback";

/// A person with a seat in two organizations, `org` (the SSO one) and `other`, and a bound
/// bearer session and a bound cookie session in `org`.
pub(crate) struct Env {
    pub state: AppState,
    pub app: Router,
    pub user: User,
    pub org: Uuid,
    pub other: Uuid,
    pub bound: BoundSessions,
}

pub(crate) async fn org_with(state: &AppState, member: &User) -> Uuid {
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(
        format!("Bound {tag}"),
        format!("bound-{tag}"),
        Uuid::new_v4(),
    );
    let store = state.storage.organizations();
    store.create_organization(&org).await.unwrap();
    store
        .add_member(&OrganizationMember::new(
            org.id,
            member.id,
            MemberRole::Member,
        ))
        .await
        .unwrap();
    org.id
}

pub(crate) async fn env(amr: &[&str]) -> Env {
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    let org = org_with(&state, &user).await;
    let other = org_with(&state, &user).await;
    let bound = bound_sessions_signed_in_with(&state, &user, org, amr).await;
    Env {
        state,
        app,
        user,
        org,
        other,
        bound,
    }
}

impl Env {
    pub async fn cleanup(self) {
        let store = self.state.storage.organizations();
        let _ = store.delete_organization(self.org).await;
        let _ = store.delete_organization(self.other).await;
        let _ = self.state.storage.users().delete(self.user.id).await;
    }
}

pub(crate) fn payload(jwt: &str) -> Value {
    let part = jwt.split('.').nth(1).expect("a JWT");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(part)
        .expect("base64url payload");
    serde_json::from_slice(&bytes).expect("json payload")
}

async fn client(state: &AppState, first_party: bool) -> String {
    let client_id = format!("bound-{}", Uuid::new_v4().simple());
    let mut client = OAuthClient::new(
        client_id.clone(),
        "Bound test".into(),
        vec![REDIRECT.into()],
        ["openid", "profile", "email", "offline_access"]
            .map(String::from)
            .to_vec(),
    );
    client.first_party = first_party;
    state.storage.clients().upsert(&client).await.unwrap();
    client_id
}

pub(crate) async fn form(
    app: &Router,
    uri: &str,
    bearer: Option<&str>,
    body: &[(&str, &str)],
) -> crate::test_support::TestResponse {
    let encoded = body
        .iter()
        .map(|(k, v)| format!("{k}={}", urlencoding::encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(token) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    send(app, builder.body(Body::from(encoded)).unwrap()).await
}

pub(crate) fn pkce() -> (String, String) {
    let verifier = format!("verifier-{}-{}", Uuid::new_v4(), Uuid::new_v4());
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

pub(crate) fn code_in(redirect: &str) -> String {
    webauthn_rs::prelude::Url::parse(redirect)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("a code")
}

// ---------------------------------------------------------------------------------------------
// 1. Claims
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn the_claims_wrapper_narrows_a_bound_session_to_its_org() {
    if test_database_url().is_none() {
        return;
    }
    let e = env(&[]).await;
    crate::test_support::ensure_test_vocabulary().await;
    e.state
        .storage
        .rbac()
        .assign_global_role(e.user.id, crate::test_support::TEST_GLOBAL_ROLE, None)
        .await
        .unwrap();
    let unbound = SessionBinding::unbound(Uuid::new_v4());
    let bound = SessionBinding::for_new_session(Uuid::new_v4(), Some(e.org));

    // Not bound: global roles and both seats, and no `sso_org`.
    let c = build_lullaby_claims_for_session(
        &e.state,
        &ClaimsRequest::new(e.user.id, &unbound).org(Some(e.other), None),
    )
    .await
    .unwrap();
    assert!(c
        .global_roles
        .contains(&crate::test_support::TEST_GLOBAL_ROLE.to_string()));
    assert_eq!(c.tenants.as_ref().unwrap().len(), 2);
    assert_eq!(c.active_org.as_ref().unwrap().id, e.other.to_string());
    assert_eq!(c.sso_org, None);

    // Bound: no global roles, only the org's seat, no `mfa_enabled`, and the binding.
    let c = build_lullaby_claims_for_session(&e.state, &ClaimsRequest::new(e.user.id, &bound))
        .await
        .unwrap();
    assert!(c.global_roles.is_empty());
    let tenants = c.tenants.as_ref().unwrap();
    assert_eq!(tenants.len(), 1);
    assert_eq!(tenants[0].id, e.org.to_string());
    assert!(!c.mfa_enabled);
    assert_eq!(c.sso_org, Some(e.org.to_string()));
    assert!(c.active_org.is_none());
    // The enrolment flag cannot be put back on bound claims.
    let c = crate::handlers::claims::with_mfa_enabled(Some(c), true).unwrap();
    assert!(!c.mfa_enabled);

    // Bound, asking for the active org: its own works, another organization is dropped.
    let c = build_lullaby_claims_for_session(
        &e.state,
        &ClaimsRequest::new(e.user.id, &bound).org(Some(e.org), None),
    )
    .await
    .unwrap();
    assert_eq!(c.active_org.unwrap().id, e.org.to_string());
    let c = build_lullaby_claims_for_session(
        &e.state,
        &ClaimsRequest::new(e.user.id, &bound).org(Some(e.other), None),
    )
    .await
    .unwrap();
    assert!(c.active_org.is_none());
    assert_eq!(c.tenants.unwrap().len(), 1);

    // A bound session with no active seat has no tenant, but still carries the binding.
    let stranger = make_user(&e.state, UserStatus::Active, UserRole::User).await;
    let c = build_lullaby_claims_for_session(
        &e.state,
        &ClaimsRequest::new(stranger.id, &bound).org(Some(e.org), None),
    )
    .await
    .unwrap();
    assert!(c.tenants.is_none() && c.active_org.is_none());
    assert_eq!(c.sso_org, Some(e.org.to_string()));
    let _ = e.state.storage.users().delete(stranger.id).await;

    // The bearer token the harness minted carries it too.
    let token = payload(&e.bound.bearer);
    assert_eq!(token["lullaby"]["sso_org"], e.org.to_string());
    assert_eq!(token["lullaby"]["tenants"].as_array().unwrap().len(), 1);
    e.cleanup().await;
}

// ---------------------------------------------------------------------------------------------
// 3. Minters
// ---------------------------------------------------------------------------------------------

/// `/oauth/authorize` copies the binding into the code, `/token` makes a bound session with
/// bound claims, and both refresh routes keep it (and the `amr`).
#[tokio::test(flavor = "multi_thread")]
async fn a_bound_code_makes_a_bound_session_that_stays_bound_through_both_refreshes() {
    if test_database_url().is_none() {
        return;
    }
    let amr = ["password", "totp", "mfa"];
    let e = env(&amr).await;
    let client_id = client(&e.state, true).await;
    let (verifier, challenge) = pkce();

    // `authorize_with_token`: bearer only.
    let res = form(
        &e.app,
        "/oauth/authorize",
        Some(&e.bound.bearer),
        &[
            ("client_id", &client_id),
            ("redirect_uri", REDIRECT),
            ("scope", "openid profile email offline_access"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("response_type", "code"),
        ],
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let code = code_in(res.json()["redirect_uri"].as_str().unwrap());
    let stored = e.state.storage.codes().get(&code).await.unwrap().unwrap();
    assert_eq!(stored.sso_org_id, Some(e.org), "the code is bound");

    // `/token` code grant: bound session, bound claims.
    let res = form(
        &e.app,
        "/token",
        None,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT),
            ("client_id", &client_id),
            ("code_verifier", &verifier),
        ],
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let tokens = res.json();
    let access = payload(tokens["access_token"].as_str().unwrap());
    assert_eq!(access["lullaby"]["sso_org"], e.org.to_string());
    assert_eq!(access["lullaby"]["tenants"].as_array().unwrap().len(), 1);
    assert_eq!(access["lullaby"]["tenants"][0]["id"], e.org.to_string());
    assert_eq!(access["lullaby"]["global_roles"], json!([]));
    let sid = Uuid::parse_str(access["sid"].as_str().unwrap()).unwrap();
    let session = e.state.storage.sessions().get(sid).await.unwrap().unwrap();
    assert_eq!(session.sso_org_id, Some(e.org), "the session is bound");

    // `/token` refresh grant.
    let refresh = tokens["refresh_token"].as_str().unwrap().to_string();
    let res = form(
        &e.app,
        "/token",
        None,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh),
            ("client_id", &client_id),
        ],
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let refreshed = res.json();
    let access = payload(refreshed["access_token"].as_str().unwrap());
    assert_eq!(access["lullaby"]["sso_org"], e.org.to_string());
    assert_eq!(access["lullaby"]["tenants"].as_array().unwrap().len(), 1);
    assert_eq!(access["amr"], json!(amr));
    let refresh = refreshed["refresh_token"]
        .as_str()
        .unwrap_or(&refresh)
        .to_string();

    // `POST /refresh`: bound, and `amr` survives.
    let res = request_json(
        &e.app,
        Method::POST,
        "/refresh",
        &json!({ "refresh_token": refresh }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let access = payload(res.json()["access_token"].as_str().unwrap());
    assert_eq!(access["lullaby"]["sso_org"], e.org.to_string());
    assert_eq!(access["lullaby"]["tenants"].as_array().unwrap().len(), 1);
    assert_eq!(access["amr"], json!(amr));

    let _ = e.state.storage.clients().delete(&client_id).await;
    e.cleanup().await;
}

/// `authorize_with_token` refuses a token with no `sid`.
#[tokio::test(flavor = "multi_thread")]
async fn authorize_refuses_a_token_with_no_session() {
    if test_database_url().is_none() {
        return;
    }
    let e = env(&[]).await;
    let client_id = client(&e.state, true).await;
    let (_, challenge) = pkce();
    let no_sid = unbound_token(&e.state, &e.user);
    let res = form(
        &e.app,
        "/oauth/authorize",
        Some(&no_sid),
        &[
            ("client_id", &client_id),
            ("redirect_uri", REDIRECT),
            ("scope", "openid"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("response_type", "code"),
        ],
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    let _ = e.state.storage.clients().delete(&client_id).await;
    e.cleanup().await;
}

/// `POST /authorize/consent` with a bound cookie session or a bound bearer: the code is bound.
#[tokio::test(flavor = "multi_thread")]
async fn a_consent_code_of_a_bound_session_is_bound() {
    if test_database_url().is_none() {
        return;
    }
    let e = env(&[]).await;
    let client_id = client(&e.state, false).await;
    for via in Via::BOTH {
        let (_, challenge) = pkce();
        let res = e
            .bound
            .call(
                &e.app,
                via,
                Method::POST,
                "/authorize/consent",
                Some(json!({
                    "consent": "allow",
                    "client_id": client_id,
                    "redirect_uri": REDIRECT,
                    "scope": "openid",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                })),
            )
            .await;
        assert_eq!(res.status, StatusCode::OK, "{via:?}: {}", res.text());
        let code = code_in(res.json()["redirect_uri"].as_str().unwrap());
        let stored = e.state.storage.codes().get(&code).await.unwrap().unwrap();
        assert_eq!(stored.sso_org_id, Some(e.org), "{via:?}: the code is bound");
    }
    let _ = e.state.storage.clients().delete(&client_id).await;
    e.cleanup().await;
}

/// Token exchange refuses a subject token with no `sid` and one whose session is bound; an
/// ordinary session's token is still exchanged (a cookie is not a token and cannot be exchanged).
#[tokio::test(flavor = "multi_thread")]
async fn token_exchange_refuses_a_bound_subject_and_one_with_no_session() {
    if test_database_url().is_none() {
        return;
    }
    let e = env(&[]).await;
    let client_id = crate::handlers::token_exchange::tests::public_client(&e.state).await;
    let exchange = crate::handlers::token_exchange::tests::exchange;

    let res = exchange(&e.app, &client_id, &e.bound.bearer).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(res.json()["error"], "sso_session_org_bound");

    let res = exchange(&e.app, &client_id, &unbound_token(&e.state, &e.user)).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(res.json()["error"], "sso_session_org_bound");

    let (ordinary, _) = session_token(&e.state, &e.user).await;
    let res = exchange(&e.app, &client_id, &ordinary).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    // The exchanged token is not bound and has no `sso_org`.
    let access = payload(res.json()["access_token"].as_str().unwrap());
    assert!(access["lullaby"].get("sso_org").is_none());
    e.cleanup().await;
}

/// An organization that requires MFA is entered by a bound session only when its own IdP said
/// the person used more than one factor (`idp_mfa`, design §A.6); `sso` alone is not enough.
#[tokio::test(flavor = "multi_thread")]
async fn idp_mfa_opens_an_mfa_organization_to_a_session_bound_to_it_and_sso_alone_does_not() {
    if test_database_url().is_none() {
        return;
    }
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    for (amr, allowed) in [(&["sso", "idp_mfa"][..], true), (&["sso"][..], false)] {
        let e = env(amr).await;
        sqlx::query("UPDATE organizations SET is_mfa_required = TRUE WHERE id = $1")
            .bind(e.org)
            .execute(&pool)
            .await
            .unwrap();
        for via in Via::BOTH {
            let res = e
                .bound
                .call(
                    &e.app,
                    via,
                    Method::POST,
                    "/switch-org",
                    Some(json!({ "org_id": e.org })),
                )
                .await;
            if allowed {
                assert_eq!(res.status, StatusCode::OK, "{via:?}: {}", res.text());
            } else {
                assert_eq!(res.status, StatusCode::FORBIDDEN, "{via:?}: {}", res.text());
                assert_eq!(
                    res.json()["error"],
                    "mfa_required_for_organization",
                    "{via:?}"
                );
            }
        }
        e.cleanup().await;
    }
}

/// `/switch-org`: another organization is refused for a bound session (bearer and cookie); its
/// own works and the token it returns is still bound.
#[tokio::test(flavor = "multi_thread")]
async fn switch_org_keeps_a_bound_session_in_its_org() {
    if test_database_url().is_none() {
        return;
    }
    let e = env(&[]).await;
    for via in Via::BOTH {
        let res = e
            .bound
            .call(
                &e.app,
                via,
                Method::POST,
                "/switch-org",
                Some(json!({ "org_id": e.other })),
            )
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{via:?}: {}", res.text());
        assert_eq!(res.json()["error"], "sso_session_org_bound", "{via:?}");

        let res = e
            .bound
            .call(
                &e.app,
                via,
                Method::POST,
                "/switch-org",
                Some(json!({ "org_id": e.org })),
            )
            .await;
        assert_eq!(res.status, StatusCode::OK, "{via:?}: {}", res.text());
        assert_eq!(res.json()["active_org"]["org_id"], e.org.to_string());
        if via == Via::Bearer {
            let access = payload(res.json()["access_token"].as_str().unwrap());
            assert_eq!(access["lullaby"]["sso_org"], e.org.to_string(), "{via:?}");
            assert_eq!(access["lullaby"]["tenants"].as_array().unwrap().len(), 1);
            assert_eq!(access["lullaby"]["active_org"]["id"], e.org.to_string());
        }
    }
    e.cleanup().await;
}

/// `POST /web/session`: the browser session made from a bound session keeps `sso_org_id`, and
/// the cookie path resolves it with the binding in its claims.
#[tokio::test(flavor = "multi_thread")]
async fn a_bound_session_stays_bound_when_it_becomes_a_browser_session() {
    if test_database_url().is_none() {
        return;
    }
    let e = env(&[]).await;
    let mut session = lullaby_common::Session::new(
        e.user.id,
        lullaby_core::JwtService::hash_refresh_token("bound-refresh-token"),
        chrono::Utc::now() + chrono::Duration::hours(1),
    );
    session.sso_org_id = Some(e.org);
    e.state.storage.sessions().create(&session).await.unwrap();
    let claims = build_lullaby_claims_for_session(
        &e.state,
        &ClaimsRequest::new(e.user.id, &SessionBinding::of_session(&session)),
    )
    .await;
    let access = e
        .state
        .jwt_service
        .create_access_token_with_session(
            e.user.id,
            &e.user.email,
            None,
            None,
            None,
            claims,
            None,
            session.id,
        )
        .unwrap();
    let res = crate::test_support::request_json_with(
        &e.app,
        Method::POST,
        "/web/session",
        &json!({ "refresh_token": "bound-refresh-token", "access_token": access }),
        &[("origin", crate::test_support::TEST_ORIGIN)],
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    let cookie = crate::test_support::set_cookie_pair(&res).expect("a session cookie");

    let mut headers = axum::http::HeaderMap::new();
    headers.insert(header::COOKIE, cookie.parse().unwrap());
    let auth = crate::web_session::resolve_browser_session(&e.state, &Method::GET, &headers)
        .await
        .unwrap();
    assert_eq!(auth.sso_org_id, Some(e.org));
    assert_eq!(
        auth.claims.lullaby.unwrap().sso_org,
        Some(e.org.to_string()),
        "the request claims say so"
    );
    e.cleanup().await;
}

/// `admin_middleware` and `console_power` refuse a bound session, whatever `ADMIN_MFA_REQUIRED`
/// says.
#[tokio::test(flavor = "multi_thread")]
async fn a_bound_session_has_no_console_power_with_the_mfa_rule_off() {
    if test_database_url().is_none() {
        return;
    }
    let state =
        crate::test_support::test_state_with(|c| c.security.admin_mfa_required = false).await;
    let app = app_for(state.clone()).await;
    let admin = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
    let org = org_with(&state, &admin).await;
    let bound = bound_sessions(&state, &admin, org).await;

    // Control: the same account on an ordinary cookie session reaches the console.
    let (plain, _) = crate::test_support::browser_session(&state, &admin).await;
    let res =
        crate::test_support::cookie_request(&app, Method::GET, "/admin/stats", &plain, None, None)
            .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    // The bound cookie session is refused, and a bearer never gets a console route.
    let res = bound
        .call(&app, Via::Cookie, Method::GET, "/admin/stats", None)
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(res.json()["error"], "sso_session_org_bound");
    let res = bound
        .call(&app, Via::Bearer, Method::GET, "/admin/stats", None)
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());

    // `console_power` is false for a bound request even for this administrator.
    let binding = SessionBinding::for_new_session(Uuid::new_v4(), Some(org));
    let power = |binding: Option<SessionBinding>| {
        let run = || {
            crate::handlers::console_guard::BROWSER_SESSION.sync_scope(true, || {
                crate::handlers::console_guard::console_power(&state, &admin)
            })
        };
        match binding {
            Some(b) => crate::sso_binding::SSO_BINDING.sync_scope(b, run),
            None => run(),
        }
    };
    assert!(power(None));
    assert!(!power(Some(binding)));

    let _ = state.storage.organizations().delete_organization(org).await;
    let _ = state.storage.users().delete(admin.id).await;
}
