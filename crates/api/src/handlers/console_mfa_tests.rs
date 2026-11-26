//! The console's admin MFA rule reads how the browser session was signed in (its stored `amr`),
//! not only which factors the account has enrolled. Each way around it the re-audit of d1aed33
//! found is refused here: a passkey-only administrator signing in by email code or link, a
//! session with no recorded sign-in (what the retired `migrate` exchange stored), and an LDAP
//! sign-in that skipped the MFA policy. The legacy `POST /authorize` password form is covered in
//! `authorize.rs`.
//!
//! DB-backed: each test returns at once without `TREATO_TEST_DATABASE_URL`.

use axum::{
    body::Body,
    http::{header, HeaderMap, Method, Request, StatusCode},
    response::IntoResponse,
    Router,
};
use serde_json::{json, Value};
use treato_common::{User, UserRole, UserStatus};
use webauthn_authenticator_rs::{softpasskey::SoftPasskey, WebauthnAuthenticator};

use super::console_guard::{ADMIN_MFA_SIGN_IN_REQUIRED, SECOND_FACTOR_USED};
use super::email_otp::{complete_email_login, EmailProof};
use super::mfa_policy::SignInOutcome;
use crate::cookies::SESSION_COOKIE;
use crate::middleware::suspension_tests::make_user;
use crate::test_support::{
    app_for, browser_session, browser_session_signed_in_with, cookie_request, request_json, send,
    test_database_url, test_state_with, TestResponse, AMR_PASSWORD_TOTP, RAW_REQUEST_HEADER,
};
use crate::AppState;

const ORIGIN: &str = "http://localhost:3005";

async fn strict_state() -> AppState {
    test_state_with(|c| c.security.admin_mfa_required = true).await
}

async fn with_totp(state: &AppState, mut user: User) -> User {
    user.totp_secret = Some(treato_auth_core::TotpService::generate_secret().unwrap());
    user.totp_enabled = true;
    state.storage.users().update(&user).await.unwrap();
    state
        .storage
        .users()
        .set_mfa(
            user.id,
            user.totp_secret.as_deref(),
            user.totp_enabled,
            &user.backup_codes,
        )
        .await
        .unwrap();
    user
}

/// Register a software passkey for `user` through the real handlers; the authenticator signs
/// later assertions.
async fn register_passkey(state: &AppState, user: &User) -> WebauthnAuthenticator<SoftPasskey> {
    use axum::{extract::State, Extension, Json};
    let origin = webauthn_rs::prelude::Url::parse(ORIGIN).unwrap();
    let Json(reg) = super::passkey::passkey_register_start(
        State(state.clone()),
        Extension(user.id),
        axum::http::HeaderMap::new(),
        None,
        None,
    )
    .await
    .unwrap();
    let mut authenticator = WebauthnAuthenticator::new(SoftPasskey::new(true));
    let created = authenticator
        .do_registration(origin, serde_json::from_value(reg.challenge).unwrap())
        .unwrap();
    let _added = super::passkey::passkey_register_finish(
        State(state.clone()),
        Extension(user.id),
        None,
        None,
        Json(super::passkey::PasskeyFinishRequest {
            session_id: reg.session_id,
            name: "Soft key".into(),
            credential: serde_json::to_value(&created).unwrap(),
        }),
    )
    .await
    .unwrap();
    authenticator
}

/// `POST /web/session` with the sign-in token pair, as the hosted page sends it; the cookie
/// secret it set.
async fn exchange(app: &Router, access: &str, refresh: &str) -> String {
    let req = Request::builder()
        .method(Method::POST)
        .uri("/web/session")
        .header(RAW_REQUEST_HEADER, "1")
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "access_token": access, "refresh_token": refresh }).to_string(),
        ))
        .unwrap();
    let res = send(app, req).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    let cookie = res
        .headers
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    cookie
        .strip_prefix(&format!("{SESSION_COOKIE}="))
        .and_then(|rest| rest.split(';').next())
        .unwrap_or_default()
        .to_string()
}

async fn console(app: &Router, secret: &str) -> TestResponse {
    cookie_request(app, Method::GET, "/admin/users", secret, None, None).await
}

fn is_sign_in_again(res: &TestResponse) -> bool {
    res.status == StatusCode::FORBIDDEN
        && res.json() == json!({ "error": ADMIN_MFA_SIGN_IN_REQUIRED })
}

/// A session with no recorded sign-in (what `migrate` stored, and what a code, link, SSO or
/// trusted-device sign-in records) gets no console, even for an administrator with a factor;
/// the same administrator signed in with the factor does.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_whose_sign_in_used_no_second_factor_is_told_to_sign_in_again() {
    if test_database_url().is_none() {
        return;
    }
    let state = strict_state().await;
    let app = app_for(state.clone()).await;
    let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    let admin = with_totp(&state, admin).await;

    let (empty, _) = browser_session(&state, &admin).await;
    let res = console(&app, &empty).await;
    assert!(is_sign_in_again(&res), "{} {}", res.status, res.text());

    let (password_only, _) = browser_session_signed_in_with(&state, &admin, &["password"]).await;
    assert!(is_sign_in_again(&console(&app, &password_only).await));

    let (signed_in, _) = browser_session_signed_in_with(&state, &admin, AMR_PASSWORD_TOTP).await;
    let res = console(&app, &signed_in).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    let _ = state.storage.users().delete(admin.id).await;
}

/// Platform-admin power on organization routes reads the same thing: the factor must have been
/// used at this session's sign-in.
#[tokio::test(flavor = "multi_thread")]
async fn platform_admin_power_needs_the_factor_used_at_sign_in() {
    if test_database_url().is_none() {
        return;
    }
    let state = strict_state().await;
    let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    let admin = with_totp(&state, admin).await;
    let power = |used: bool| {
        super::console_guard::BROWSER_SESSION.sync_scope(true, || {
            SECOND_FACTOR_USED
                .sync_scope(used, || super::console_guard::console_power(&state, &admin))
        })
    };
    assert!(!power(false));
    assert!(power(true));
    let _ = state.storage.users().delete(admin.id).await;
}

/// Bypass (a): a passkey-only administrator signs in with an email code or a magic link. The
/// sign-in owes no second factor (a code cannot be followed by a passkey step), so it records
/// none, and the console refuses the session it becomes.
#[tokio::test(flavor = "multi_thread")]
async fn a_passkey_only_admin_signed_in_by_email_code_or_link_gets_no_console() {
    if test_database_url().is_none() {
        return;
    }
    let state = strict_state().await;
    let app = app_for(state.clone()).await;
    let mut admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    admin.email_verified = true;
    state.storage.users().update(&admin).await.unwrap();
    let _authenticator = register_passkey(&state, &admin).await;
    let admin = state.storage.users().get(admin.id).await.unwrap().unwrap();
    assert!(admin.has_passkeys() && !admin.has_totp());

    for proof in [EmailProof::Code, EmailProof::Link] {
        let fresh = state.storage.users().get(admin.id).await.unwrap().unwrap();
        let outcome = complete_email_login(
            &state,
            &HeaderMap::new(),
            fresh,
            &admin.email,
            None,
            None,
            proof,
        )
        .await
        .map_err(|e| e.into_response().status())
        .unwrap();
        let SignInOutcome::Tokens(tokens) = outcome else {
            panic!("{proof:?}: a passkey-only account owes no step after a code");
        };
        let secret = exchange(&app, &tokens.access_token, &tokens.refresh_token).await;
        let res = console(&app, &secret).await;
        assert!(
            is_sign_in_again(&res),
            "{proof:?}: {} {}",
            res.status,
            res.text()
        );
    }
    let _ = state.storage.users().delete(admin.id).await;
}

/// A passkey sign-in the authenticator user-verified is two factor classes (founder, 6 Nov
/// 2026: the key plus the device's biometric or PIN): the sign-in records
/// `amr: ["passkey", "uv", "mfa"]` with `urn:treato:mfa`, and the administrator whose only
/// factor is that passkey gets the console (before, `admin_mfa_sign_in_required`). The refresh
/// token's session stores the same assurance.
#[tokio::test(flavor = "multi_thread")]
async fn a_user_verified_passkey_sign_in_is_multi_factor_and_opens_the_console() {
    if test_database_url().is_none() {
        return;
    }
    let state = strict_state().await;
    let app = app_for(state.clone()).await;
    let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    let mut authenticator = register_passkey(&state, &admin).await;

    let start = request_json(
        &app,
        Method::POST,
        "/login/passkey/start",
        &json!({ "identifier": admin.email }),
    )
    .await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.text());
    let start = start.json();
    let assertion = authenticator
        .do_authentication(
            webauthn_rs::prelude::Url::parse(ORIGIN).unwrap(),
            serde_json::from_value(start["challenge"].clone()).unwrap(),
        )
        .unwrap();
    let finish = request_json(
        &app,
        Method::POST,
        "/login/passkey/finish",
        &json!({
            "session_id": start["session_id"],
            "credential": serde_json::to_value(&assertion).unwrap(),
        }),
    )
    .await;
    assert_eq!(finish.status, StatusCode::OK, "{}", finish.text());
    let tokens: Value = finish.json();
    let access = tokens["access_token"].as_str().unwrap();
    let claims = state.jwt_service.verify_access_token(access).unwrap();
    assert_eq!(
        claims.amr,
        vec!["passkey".to_string(), "uv".to_string(), "mfa".to_string()]
    );
    assert_eq!(claims.acr.as_deref(), Some("urn:treato:mfa"));
    assert!(treato_common::amr::is_multi_factor(&claims.amr));
    // The stored session records the same, and `GET /admin/stats` (admin_middleware) passes.
    let session = state
        .storage
        .sessions()
        .get(uuid::Uuid::parse_str(tokens["session_id"].as_str().unwrap()).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(session.assurance.amr, claims.amr);

    let secret = exchange(&app, access, tokens["refresh_token"].as_str().unwrap()).await;
    let res = console(&app, &secret).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let stats = cookie_request(&app, Method::GET, "/admin/stats", &secret, None, None).await;
    assert_eq!(stats.status, StatusCode::OK, "{}", stats.text());
    let _ = state.storage.users().delete(admin.id).await;
}

/// `uv` is never taken from a client: an assertion whose user-verification flag was cleared no
/// longer verifies (the signature covers it), so there is no token, no session and no `uv`.
#[tokio::test(flavor = "multi_thread")]
async fn an_assertion_without_the_uv_flag_is_refused_and_records_no_uv() {
    if test_database_url().is_none() {
        return;
    }
    let state = strict_state().await;
    let app = app_for(state.clone()).await;
    let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    let mut authenticator = register_passkey(&state, &admin).await;

    let start = request_json(
        &app,
        Method::POST,
        "/login/passkey/start",
        &json!({ "identifier": admin.email }),
    )
    .await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.text());
    let start = start.json();
    let assertion = authenticator
        .do_authentication(
            webauthn_rs::prelude::Url::parse(ORIGIN).unwrap(),
            serde_json::from_value(start["challenge"].clone()).unwrap(),
        )
        .unwrap();
    let mut forged = serde_json::to_value(&assertion).unwrap();
    // authenticatorData: rpIdHash (32 bytes), flags, counter. Clear the UV bit (0x04).
    use base64::Engine as _;
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let data = forged["response"]["authenticatorData"].as_str().unwrap();
    let mut bytes = engine.decode(data).unwrap();
    assert_ne!(bytes[32] & 0x04, 0, "the soft key set the UV flag");
    bytes[32] &= !0x04;
    forged["response"]["authenticatorData"] = json!(engine.encode(bytes));
    let finish = request_json(
        &app,
        Method::POST,
        "/login/passkey/finish",
        &json!({ "session_id": start["session_id"], "credential": forged }),
    )
    .await;
    assert_eq!(finish.status, StatusCode::UNAUTHORIZED, "{}", finish.text());
    assert!(finish.json().get("access_token").is_none());
    let _ = state.storage.users().delete(admin.id).await;
}

/// An email code followed by the authenticator code records the real methods (`email_otp`,
/// `totp`), which are two factors, and opens the console.
#[tokio::test(flavor = "multi_thread")]
async fn an_email_code_then_the_authenticator_records_both_and_opens_the_console() {
    if test_database_url().is_none() {
        return;
    }
    let mut state = strict_state().await;
    // `/login/mfa` counts its attempts in the cache.
    let Some(_redis) = crate::test_support::give_redis(&mut state).await else {
        return;
    };
    let app = app_for(state.clone()).await;
    let mut admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    admin.email_verified = true;
    state.storage.users().update(&admin).await.unwrap();
    let admin = with_totp(&state, admin).await;
    let outcome = complete_email_login(
        &state,
        &HeaderMap::new(),
        admin.clone(),
        &admin.email,
        None,
        None,
        EmailProof::Code,
    )
    .await
    .map_err(|e| e.into_response().status())
    .unwrap();
    let SignInOutcome::MfaRequired(challenge) = outcome else {
        panic!("an account with an authenticator owes the code after an email code");
    };
    let secret_key = admin.totp_secret.clone().unwrap();
    let code =
        treato_auth_core::TotpService::generate_current(&secret_key, &admin.email, "Treato ID")
            .unwrap();
    let res = request_json(
        &app,
        Method::POST,
        "/login/mfa",
        &json!({ "mfa_token": challenge.mfa_token, "code": code, "method": "totp" }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let tokens: Value = res.json();
    let access = tokens["access_token"].as_str().unwrap();
    let claims = state.jwt_service.verify_access_token(access).unwrap();
    assert_eq!(
        claims.amr,
        vec![
            "email_otp".to_string(),
            "totp".to_string(),
            "mfa".to_string()
        ]
    );
    let secret = exchange(&app, access, tokens["refresh_token"].as_str().unwrap()).await;
    let res = console(&app, &secret).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let _ = state.storage.users().delete(admin.id).await;
}

/// The console decides from the verified factors, never from an `mfa` marker: a session whose
/// recorded methods are one factor is refused even when `mfa` was added to it; two factor
/// classes pass.
#[tokio::test(flavor = "multi_thread")]
async fn the_console_counts_factor_classes_not_the_mfa_marker() {
    if test_database_url().is_none() {
        return;
    }
    let state = strict_state().await;
    let app = app_for(state.clone()).await;
    let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    let admin = with_totp(&state, admin).await;
    for single in [
        &["email_otp", "mfa"][..],
        &["magic_link", "mfa"],
        &["sms", "mfa"],
        &["passkey", "mfa"],
        &["fed", "mfa"],
        &["uv", "mfa"],
        &["uv", "email_otp", "mfa"],
        &["mfa"],
    ] {
        let (secret, _) = browser_session_signed_in_with(&state, &admin, single).await;
        let res = console(&app, &secret).await;
        assert!(
            is_sign_in_again(&res),
            "{single:?}: {} {}",
            res.status,
            res.text()
        );
    }
    for multi in [
        &["password", "totp", "mfa"][..],
        &["passkey", "totp", "mfa"],
        &["password", "passkey", "mfa"],
        &["passkey", "uv", "mfa"],
    ] {
        let (secret, _) = browser_session_signed_in_with(&state, &admin, multi).await;
        let res = console(&app, &secret).await;
        assert_eq!(res.status, StatusCode::OK, "{multi:?}: {}", res.text());
    }
    let _ = state.storage.users().delete(admin.id).await;
}

/// Bypass (c): after the directory bind, LDAP applies the account rules and the MFA policy as
/// `/login` does. An account with an authenticator gets the challenge and no tokens; a
/// suspended account gets nothing.
#[tokio::test(flavor = "multi_thread")]
async fn ldap_sign_in_applies_the_mfa_policy_and_the_account_rules() {
    if test_database_url().is_none() {
        return;
    }
    let state = strict_state().await;
    let req = super::login::LdapLoginRequest {
        login: "ignored".into(),
        password: "ignored".into(),
        app_source: None,
        client_id: None,
    };
    let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    let admin = with_totp(&state, admin).await;
    let axum::Json(answer) =
        super::login::complete_ldap_sign_in(&state, &HeaderMap::new(), admin.clone(), &req)
            .await
            .map_err(|e| e.into_response().status())
            .unwrap();
    assert_eq!(answer.requires_mfa, Some(true));
    assert!(answer.mfa_token.is_some());
    assert!(answer.access_token.is_none() && answer.refresh_token.is_none());

    let suspended = make_user(&state, UserStatus::Suspended, UserRole::User).await;
    let refused =
        super::login::complete_ldap_sign_in(&state, &HeaderMap::new(), suspended.clone(), &req)
            .await;
    let status = refused.err().map(|e| e.into_response().status());
    assert_eq!(status, Some(StatusCode::FORBIDDEN));

    for id in [admin.id, suspended.id] {
        let _ = state.storage.users().delete(id).await;
    }
}
