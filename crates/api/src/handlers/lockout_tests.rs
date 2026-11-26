//! The progressive lockout, end to end in process (Wave 6, item 2).
//!
//! The pure gate tests need nothing. The rest are DB-backed: each returns at once when
//! `TREATO_TEST_DATABASE_URL` is unset, and fails under `TREATO_REQUIRE_DB=1`. They replace the
//! ignored brute-force tests in `crates/api/tests/security_tests.rs`, which needed a running
//! server.

use axum::http::{header, Method, StatusCode};
use chrono::{Duration, Utc};
use serde_json::json;
use treato_auth_core::PasswordService;
use treato_common::{AccountLockout, User};
use uuid::Uuid;

use super::login::{gate_from, GateRoute};
use crate::test_support::{
    app_for, request_json, request_json_with, test_database_url, test_state_with,
    test_state_with_redis,
};
use crate::AppState;

const PASSWORD: &str = "Correct-Horse-Battery-4711!";
const MAX: u32 = 5;

fn unique_phone() -> String {
    format!("+9198{:08}", Uuid::new_v4().as_u128() % 100_000_000)
}

fn locked_row(level: i32, locked_secs_ago: i64) -> AccountLockout {
    AccountLockout {
        user_id: Uuid::new_v4(),
        consecutive_lockouts: level,
        last_lockout_at: Some(Utc::now() - Duration::seconds(locked_secs_ago)),
        last_failed_at: Some(Utc::now()),
        total_failed_attempts: level * MAX as i32,
    }
}

/// A stored user with a password, a verified email and a verified phone.
async fn make_user(state: &AppState) -> User {
    let hash = PasswordService::hash_async(PASSWORD.to_string())
        .await
        .unwrap();
    let mut user = User::new(format!("lockout-{}@example.invalid", Uuid::new_v4()), hash);
    user.email_verified = true;
    user.phone = Some(unique_phone());
    user.phone_verified = true;
    state.storage.users().create(&user).await.unwrap();
    user
}

/// Starts a lockout the way real failures do.
async fn lock(state: &AppState, user: &User) {
    for _ in 0..MAX {
        state
            .storage
            .lockout()
            .record_failure(user.id, MAX)
            .await
            .unwrap();
    }
}

// ── The pure gate ───────────────────────────────────────────────────

#[test]
fn gate_from_read_error_is_503() {
    let err = || Err(treato_common::Error::Storage("boom".into()));
    let refusal = gate_from(err(), true, GateRoute::Password).unwrap_err();
    assert_eq!(refusal.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refusal.error, "Service unavailable");
    assert_eq!(refusal.retry_after, None);
    // `/login/phone` keeps the 500 it always had.
    let refusal = gate_from(err(), true, GateRoute::Phone).unwrap_err();
    assert_eq!(refusal.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(refusal.error, "Internal error");
}

#[test]
fn gate_from_locked_has_retry_after() {
    let refusal = gate_from(Ok(Some(locked_row(1, 0))), true, GateRoute::Password).unwrap_err();
    assert_eq!(refusal.status, StatusCode::FORBIDDEN);
    let wait = refusal.retry_after.expect("Retry-After");
    assert!((58..=60).contains(&wait), "{wait}");
    assert!(
        refusal
            .error
            .starts_with("Account is temporarily locked. Try again in "),
        "{}",
        refusal.error
    );

    let refusal = gate_from(Ok(Some(locked_row(2, 0))), true, GateRoute::Phone).unwrap_err();
    assert_eq!(refusal.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(refusal.retry_after.is_some());
    assert!(refusal
        .error
        .starts_with("Account temporarily locked. Try again in "));
}

#[test]
fn gate_allows_a_clean_or_expired_row() {
    assert!(gate_from(Ok(None), true, GateRoute::Password).is_ok());
    // Level 1 lasts 60 seconds; this one ended an hour ago.
    assert!(gate_from(Ok(Some(locked_row(1, 3600))), true, GateRoute::Phone).is_ok());
    // Failures counted, no level reached yet.
    assert!(gate_from(Ok(Some(locked_row(0, 0))), true, GateRoute::Password).is_ok());
}

#[test]
fn gate_off_allows_a_locked_row() {
    assert!(gate_from(Ok(Some(locked_row(3, 0))), false, GateRoute::Password).is_ok());
    assert!(gate_from(Ok(Some(locked_row(3, 0))), false, GateRoute::Phone).is_ok());
    // Off refuses nothing, not even when the book cannot be read.
    let err = Err(treato_common::Error::Storage("boom".into()));
    assert!(gate_from(err, false, GateRoute::Password).is_ok());
}

// ── Routes ──────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn locked_login_has_retry_after() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|c| c.security.progressive_lockout = true).await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state).await;
    lock(&state, &user).await;

    // The right password is refused while locked, with the same 403 and body as before.
    let res = request_json(
        &app,
        Method::POST,
        "/login",
        &json!({ "email": user.email, "password": PASSWORD }),
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert!(res.json()["error"]
        .as_str()
        .unwrap()
        .starts_with("Account is temporarily locked. Try again in "));
    let wait: u64 = res
        .headers
        .get(header::RETRY_AFTER)
        .expect("Retry-After")
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=60).contains(&wait), "{wait}");
    assert!(res.json().get("access_token").is_none());

    // Negative control: with the flag off the very same request signs in.
    let off = test_state_with(|c| c.security.progressive_lockout = false).await;
    let app_off = app_for(off).await;
    let res = request_json(
        &app_off,
        Method::POST,
        "/login",
        &json!({ "email": user.email, "password": PASSWORD }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    state.storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn phone_login_refuses_a_locked_account_with_retry_after() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|c| c.security.progressive_lockout = true).await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state).await;
    lock(&state, &user).await;

    let res = request_json(
        &app,
        Method::POST,
        "/login/phone",
        &json!({ "phone": user.phone, "password": PASSWORD }),
    )
    .await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    assert!(res.json()["error"]
        .as_str()
        .unwrap()
        .starts_with("Account temporarily locked. Try again in "));
    assert!(res.headers.get(header::RETRY_AFTER).is_some());
    state.storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn phone_login_honours_progressive_lockout_off() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|c| c.security.progressive_lockout = false).await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state).await;
    lock(&state, &user).await;

    // The book is locked, but the flag is off: nothing is refused.
    let res = request_json(
        &app,
        Method::POST,
        "/login/phone",
        &json!({ "phone": user.phone, "password": PASSWORD }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.headers.get(header::RETRY_AFTER).is_none());
    state.storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn ldap_sign_in_of_a_locked_account_is_refused_with_retry_after() {
    use axum::response::IntoResponse;
    if test_database_url().is_none() {
        return;
    }
    let req = super::login::LdapLoginRequest {
        login: "ignored".into(),
        password: "ignored".into(),
        app_source: None,
        client_id: None,
    };
    let state = test_state_with(|c| c.security.progressive_lockout = true).await;
    let user = make_user(&state).await;
    lock(&state, &user).await;

    let refused = super::login::complete_ldap_sign_in(
        &state,
        &axum::http::HeaderMap::new(),
        user.clone(),
        &req,
    )
    .await
    .map(|_| ())
    .unwrap_err()
    .into_response();
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(refused.headers().get(header::RETRY_AFTER).is_some());

    // Negative control: with the flag off the directory-proven sign-in goes through.
    let off = test_state_with(|c| c.security.progressive_lockout = false).await;
    let signed_in = super::login::complete_ldap_sign_in(
        &off,
        &axum::http::HeaderMap::new(),
        user.clone(),
        &req,
    )
    .await;
    assert!(signed_in.is_ok());
    state.storage.users().delete(user.id).await.unwrap();
}

// ── One lockout book (D1, D5) ───────────────────────────────────────

async fn wrong_password(app: &axum::Router, route: &str, id_field: &str, id: &str) -> StatusCode {
    request_json(
        app,
        Method::POST,
        route,
        &json!({ id_field: id, "password": "not-the-password-1" }),
    )
    .await
    .status
}

/// How many `Identifier.Lockout` events name this user.
async fn lockout_events(state: &AppState, user: &User) -> usize {
    state
        .storage
        .audit()
        .list_events(&treato_storage::audit::AuditEventFilter {
            key_prefix: Some("Identifier.Lockout".to_string()),
            target_id: Some(user.id.to_string()),
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap()
        .events
        .len()
}

async fn book(state: &AppState, user: &User) -> Option<AccountLockout> {
    state.storage.lockout().get(user.id).await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_passwords_do_not_lock_otp_sign_in() {
    use treato_common::{HealthOtpChallenge, OtpChannel};
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|c| c.security.progressive_lockout = true).await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state).await;
    for _ in 0..MAX {
        wrong_password(&app, "/login", "email", &user.email).await;
    }
    // The account is locked for passwords.
    assert_eq!(
        wrong_password(&app, "/login", "email", &user.email).await,
        StatusCode::FORBIDDEN
    );

    // The default clients, Treato Health among them (the code references oauth_clients).
    super::health_sso_tests::with_health_client(&state).await;
    let client_id = treato_common::mobile_auth::HEALTH_CLIENT_ID.to_string();
    let now = Utc::now();
    let challenge = HealthOtpChallenge {
        id: super::health_otp::opaque("och_"),
        client_id: client_id.clone(),
        channel: OtpChannel::Email,
        destination: user.email.clone(),
        destination_hint: "l***@example.invalid".into(),
        provider_request_id: None,
        purpose: "sign_in".into(),
        redirect_uri: super::health_sso_tests::HEALTH_REDIRECT.into(),
        code_challenge: "a".repeat(43),
        code_challenge_method: "S256".into(),
        state: "b".repeat(22),
        installation_hash: "hash".into(),
        create_idempotency_key: super::health_otp::opaque("idem_"),
        resend_idempotency_key: None,
        verify_idempotency_key: None,
        authorization_code: None,
        replaced_by: None,
        // The code was already proven; only the account rules are left.
        possession_verified_at: Some(now),
        created_at: now,
        expires_at: now + Duration::minutes(5),
        resend_at: now + Duration::seconds(30),
    };
    state
        .storage
        .health()
        .reserve_otp_challenge(&challenge)
        .await
        .unwrap();
    // The code was proven; only the account rules are left.
    state
        .storage
        .health()
        .mark_otp_verified(&challenge.id)
        .await
        .unwrap();

    let res = request_json_with(
        &app,
        Method::POST,
        &format!("/v1/mobile-auth/otp/challenges/{}/verify", challenge.id),
        &json!({ "code": "123456" }),
        &[(
            "idempotency-key",
            super::health_otp::opaque("idem_").as_str(),
        )],
    )
    .await;
    let _ = state
        .storage
        .health()
        .delete_otp_challenge(&challenge.id)
        .await;
    assert_ne!(res.status, StatusCode::LOCKED, "{}", res.text());
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    // The code sign-in completed, so it also cleared the book.
    assert!(book(&state, &user).await.is_none());
    state.storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn identifier_lockout_fires_on_phone_password_too() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|c| c.security.progressive_lockout = true).await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state).await;
    let phone = user.phone.clone().unwrap();

    for n in 1..=MAX {
        assert_eq!(
            wrong_password(&app, "/login/phone", "phone", &phone).await,
            StatusCode::UNAUTHORIZED
        );
        let expected = usize::from(n == MAX);
        assert_eq!(lockout_events(&state, &user).await, expected, "after {n}");
    }
    assert_eq!(
        wrong_password(&app, "/login/phone", "phone", &phone).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    // The refusal is not another failure and not another event.
    assert_eq!(lockout_events(&state, &user).await, 1);
    state.storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn identifier_lockout_fires_once_per_level_on_login_and_the_legacy_book_stays_empty() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|c| c.security.progressive_lockout = true).await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state).await;
    for _ in 0..MAX {
        assert_eq!(
            wrong_password(&app, "/login", "email", &user.email).await,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(lockout_events(&state, &user).await, 1);
    let stored = state.storage.users().get(user.id).await.unwrap().unwrap();
    assert_eq!(stored.failed_login_attempts, 0, "no legacy counter");
    assert!(stored.locked_until.is_none(), "no legacy lock");
    assert_eq!(book(&state, &user).await.unwrap().consecutive_lockouts, 1);
    state.storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_starting_password_step_is_not_a_completed_sign_in() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|c| c.security.progressive_lockout = true).await;
    let app = app_for(state.clone()).await;
    let mut user = make_user(&state).await;
    user.must_reset_password = true;
    state.storage.users().update(&user).await.unwrap();
    for _ in 0..3 {
        wrong_password(&app, "/login", "email", &user.email).await;
    }

    let res = request_json(
        &app,
        Method::POST,
        "/login",
        &json!({ "email": user.email, "password": PASSWORD }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["password_change_required"], true);
    assert_eq!(
        book(&state, &user).await.unwrap().total_failed_attempts,
        3,
        "the change token step must not erase the failures"
    );
    state.storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_completed_password_sign_in_clears_the_book() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|c| c.security.progressive_lockout = true).await;
    let app = app_for(state.clone()).await;
    for route in ["/login", "/login/phone"] {
        let user = make_user(&state).await;
        for _ in 0..3 {
            state
                .storage
                .lockout()
                .record_failure(user.id, MAX)
                .await
                .unwrap();
        }
        let body = if route == "/login" {
            json!({ "email": user.email, "password": PASSWORD })
        } else {
            json!({ "phone": user.phone, "password": PASSWORD })
        };
        let res = request_json(&app, Method::POST, route, &body).await;
        assert_eq!(res.status, StatusCode::OK, "{route}: {}", res.text());
        assert!(book(&state, &user).await.is_none(), "{route}");
        state.storage.users().delete(user.id).await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn email_reset_clears_the_lockout_book() {
    use treato_common::PasswordResetToken;
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|c| c.security.progressive_lockout = true).await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state).await;
    lock(&state, &user).await;
    assert!(book(&state, &user).await.unwrap().is_locked());

    let token = PasswordResetToken::new(user.id, &user.email);
    state
        .storage
        .verification()
        .create_password_reset(&token)
        .await
        .unwrap();
    let res = request_json(
        &app,
        Method::POST,
        &format!("/password/reset/{}", token.token),
        &json!({ "new_password": "A-Brand-New-Passphrase-9182!" }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(book(&state, &user).await.is_none());
    state.storage.users().delete(user.id).await.unwrap();
}

// ── Second-factor failures count, reset at completion (D4, D5, D7) ──

/// A user whose second factor is an authenticator app.
async fn make_totp_user(state: &AppState) -> User {
    let mut user = make_user(state).await;
    user.totp_enabled = true;
    user.totp_secret = Some(treato_auth_core::TotpService::generate_secret().unwrap());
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

/// A fresh documentation-range address, so the per-IP request tiers never see one client.
fn fresh_ip() -> String {
    let b = Uuid::new_v4().into_bytes();
    format!("198.51.{}.{}", b[0], b[1])
}

/// `POST /login` with the right password: the answer must be an MFA challenge.
async fn password_step(app: &axum::Router, user: &User) -> String {
    let res = request_json_with(
        app,
        Method::POST,
        "/login",
        &json!({ "email": user.email, "password": PASSWORD }),
        &[("x-real-ip", fresh_ip().as_str())],
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    res.json()["mfa_token"]
        .as_str()
        .unwrap_or_else(|| panic!("no challenge in {}", res.text()))
        .to_string()
}

async fn wrong_code(app: &axum::Router, mfa_token: &str) -> crate::test_support::TestResponse {
    request_json_with(
        app,
        Method::POST,
        "/login/mfa",
        &json!({ "mfa_token": mfa_token, "code": "000000", "method": "totp" }),
        &[("x-real-ip", fresh_ip().as_str())],
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_codes_across_fresh_challenges_lock_a_password_first_account() {
    if test_database_url().is_none() {
        return;
    }
    let Some((state, _redis)) =
        test_state_with_redis(|c| c.security.progressive_lockout = true).await
    else {
        return;
    };
    let app = app_for(state.clone()).await;
    let user = make_totp_user(&state).await;

    for n in 1..=MAX {
        // Each round: the right password (a fresh challenge), then one wrong code.
        let token = password_step(&app, &user).await;
        let res = wrong_code(&app, &token).await;
        assert_eq!(
            res.status,
            StatusCode::UNAUTHORIZED,
            "round {n}: {}",
            res.text()
        );
    }
    assert_eq!(lockout_events(&state, &user).await, 1);
    let res = request_json_with(
        &app,
        Method::POST,
        "/login",
        &json!({ "email": user.email, "password": PASSWORD }),
        &[("x-real-ip", fresh_ip().as_str())],
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert!(res.headers.get(header::RETRY_AFTER).is_some());

    // Negative control: flag off, the failures are still recorded and nothing is refused.
    let (off, _redis_off) = test_state_with_redis(|c| c.security.progressive_lockout = false)
        .await
        .unwrap();
    let app_off = app_for(off.clone()).await;
    let other = make_totp_user(&off).await;
    for _ in 0..MAX {
        let token = password_step(&app_off, &other).await;
        wrong_code(&app_off, &token).await;
    }
    assert_eq!(book(&off, &other).await.unwrap().total_failed_attempts, 5);
    password_step(&app_off, &other).await;
    off.storage.users().delete(other.id).await.unwrap();
    state.storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_codes_on_a_phone_code_challenge_do_not_lock() {
    if test_database_url().is_none() {
        return;
    }
    let Some((state, _redis)) =
        test_state_with_redis(|c| c.security.progressive_lockout = true).await
    else {
        return;
    };
    let app = app_for(state.clone()).await;
    let user = make_totp_user(&state).await;

    for _ in 0..(MAX + 2) {
        // A challenge a phone code started: only someone holding the phone can open one.
        let challenge = super::login::create_mfa_challenge(&state, &user, None, "sms")
            .await
            .unwrap();
        let res = wrong_code(&app, challenge.mfa_token.as_deref().unwrap()).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    }
    assert!(
        book(&state, &user).await.is_none(),
        "no failure was counted"
    );
    assert_eq!(lockout_events(&state, &user).await, 0);
    // The password still works.
    password_step(&app, &user).await;
    state.storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_locked_account_refuses_a_password_first_challenge_and_not_a_code_first_one() {
    if test_database_url().is_none() {
        return;
    }
    let Some((state, _redis)) =
        test_state_with_redis(|c| c.security.progressive_lockout = true).await
    else {
        return;
    };
    let app = app_for(state.clone()).await;
    let user = make_totp_user(&state).await;
    let password_first = super::login::create_mfa_challenge(&state, &user, None, "password")
        .await
        .unwrap();
    let phone_first = super::login::create_mfa_challenge(&state, &user, None, "sms")
        .await
        .unwrap();
    lock(&state, &user).await;

    let res = wrong_code(&app, password_first.mfa_token.as_deref().unwrap()).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert!(res.headers.get(header::RETRY_AFTER).is_some());
    let res = wrong_code(&app, phone_first.mfa_token.as_deref().unwrap()).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());

    // The passkey second step is gated the same way.
    let res = request_json(
        &app,
        Method::POST,
        "/login/mfa/passkey/finish",
        &json!({
            "mfa_token": password_first.mfa_token,
            "session_id": "unused",
            "credential": {},
        }),
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert!(res.headers.get(header::RETRY_AFTER).is_some());
    state.storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn correct_password_with_pending_factor_keeps_the_failures() {
    if test_database_url().is_none() {
        return;
    }
    let Some((state, _redis)) =
        test_state_with_redis(|c| c.security.progressive_lockout = true).await
    else {
        return;
    };
    let app = app_for(state.clone()).await;
    let user = make_totp_user(&state).await;
    for _ in 0..3 {
        wrong_password(&app, "/login", "email", &user.email).await;
    }
    password_step(&app, &user).await;
    assert_eq!(
        book(&state, &user).await.unwrap().total_failed_attempts,
        3,
        "the password step owes a second factor; it has not completed the sign-in"
    );

    // The phone-password route is the same.
    let phone = user.phone.clone().unwrap();
    let res = request_json(
        &app,
        Method::POST,
        "/login/phone",
        &json!({ "phone": phone, "password": PASSWORD }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(book(&state, &user).await.unwrap().total_failed_attempts, 3);
    state.storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn mfa_attempt_counter_is_atomic() {
    if test_database_url().is_none() {
        return;
    }
    let Some((state, _redis)) =
        test_state_with_redis(|c| c.security.progressive_lockout = true).await
    else {
        return;
    };
    let app = app_for(state.clone()).await;
    let user = make_totp_user(&state).await;
    // A challenge that never counts toward the lock, so only the attempt cap is under test.
    let challenge = super::login::create_mfa_challenge(&state, &user, None, "sms")
        .await
        .unwrap();
    let token = challenge.mfa_token.unwrap();

    let calls: Vec<_> = (0..12)
        .map(|_| {
            let app = app.clone();
            let token = token.clone();
            tokio::spawn(async move { wrong_code(&app, &token).await.status })
        })
        .collect();
    let mut wrong = 0;
    let mut burned = 0;
    for call in calls {
        match call.await.unwrap() {
            StatusCode::UNAUTHORIZED => wrong += 1,
            StatusCode::TOO_MANY_REQUESTS => burned += 1,
            other => panic!("unexpected {other}"),
        }
    }
    assert_eq!(wrong, 5, "exactly five attempts are allowed per challenge");
    assert_eq!(burned, 7);
    state.storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn mfa_attempts_without_a_cache_is_503() {
    if test_database_url().is_none() {
        return;
    }
    // The default test state has no cache.
    let state = test_state_with(|c| c.security.progressive_lockout = true).await;
    let app = app_for(state.clone()).await;
    let user = make_totp_user(&state).await;
    let challenge = super::login::create_mfa_challenge(&state, &user, None, "password")
        .await
        .unwrap();

    let res = wrong_code(&app, challenge.mfa_token.as_deref().unwrap()).await;
    assert_eq!(
        res.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        res.text()
    );
    assert_eq!(res.json(), json!({ "error": "Service unavailable" }));
    state.storage.users().delete(user.id).await.unwrap();
}

// ── The ignored brute-force tests, replaced (Item 2, tests 1, 2, 5, 9, 10) ──

/// Rewrites the lockout row as it would stand at `level` locks, the last one `ago` seconds ago.
async fn set_lockout(user: &User, level: i32, ago_secs: i64) {
    let url = test_database_url().expect("database");
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    let at = Utc::now() - Duration::seconds(ago_secs);
    sqlx::query(
        "INSERT INTO account_lockouts \
         (user_id, total_failed_attempts, consecutive_lockouts, last_failed_at, last_lockout_at) \
         VALUES ($1, $2, $3, $4, $4) \
         ON CONFLICT (user_id) DO UPDATE SET total_failed_attempts = $2, \
         consecutive_lockouts = $3, last_failed_at = $4, last_lockout_at = $4",
    )
    .bind(user.id)
    .bind(level * MAX as i32)
    .bind(level)
    .bind(at)
    .execute(&pool)
    .await
    .unwrap();
}

async fn right_password(
    app: &axum::Router,
    route: &str,
    user: &User,
) -> crate::test_support::TestResponse {
    let body = if route == "/login" {
        json!({ "email": user.email, "password": PASSWORD })
    } else {
        json!({ "phone": user.phone, "password": PASSWORD })
    };
    request_json_with(
        app,
        Method::POST,
        route,
        &body,
        &[("x-real-ip", fresh_ip().as_str())],
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn five_wrong_passwords_then_the_right_one_is_refused_on_both_routes() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|c| c.security.progressive_lockout = true).await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state).await;
    for _ in 0..MAX {
        let res = request_json_with(
            &app,
            Method::POST,
            "/login",
            &json!({ "email": user.email, "password": "not-the-password-1" }),
            &[("x-real-ip", fresh_ip().as_str())],
        )
        .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    }
    let res = right_password(&app, "/login", &user).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert!(res.headers.get(header::RETRY_AFTER).is_some());
    let res = right_password(&app, "/login/phone", &user).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    assert!(res.headers.get(header::RETRY_AFTER).is_some());

    // Negative control: flag off, the same five failures are recorded, nothing is refused.
    let off = test_state_with(|c| c.security.progressive_lockout = false).await;
    let app_off = app_for(off.clone()).await;
    let other = make_user(&off).await;
    for _ in 0..MAX {
        let res = request_json_with(
            &app_off,
            Method::POST,
            "/login",
            &json!({ "email": other.email, "password": "not-the-password-1" }),
            &[("x-real-ip", fresh_ip().as_str())],
        )
        .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    }
    let recorded = book(&off, &other).await.expect("failures still recorded");
    assert_eq!(recorded.total_failed_attempts, 5);
    assert_eq!(recorded.consecutive_lockouts, 1);
    for route in ["/login", "/login/phone"] {
        let res = right_password(&app_off, route, &other).await;
        assert_eq!(res.status, StatusCode::OK, "{route}: {}", res.text());
    }
    off.storage.users().delete(other.id).await.unwrap();
    state.storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_lockout_steps_are_one_five_fifteen_and_sixty_minutes() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|c| c.security.progressive_lockout = true).await;
    let app = app_for(state.clone()).await;
    let off = test_state_with(|c| c.security.progressive_lockout = false).await;
    let app_off = app_for(off).await;
    let user = make_user(&state).await;

    // (level, lock seconds); a fifth lock stays at the one-hour cap.
    for (level, secs) in [(1, 60), (2, 300), (3, 900), (4, 3600), (5, 3600)] {
        // Thirty seconds before the lock ends: refused, with that much left to wait.
        set_lockout(&user, level, secs - 30).await;
        let res = right_password(&app, "/login", &user).await;
        assert_eq!(
            res.status,
            StatusCode::FORBIDDEN,
            "level {level}: {}",
            res.text()
        );
        let wait: i64 = res
            .headers
            .get(header::RETRY_AFTER)
            .expect("Retry-After")
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!((25..=31).contains(&wait), "level {level}: waits {wait}s");
        // The same locked row does nothing when the flag is off.
        set_lockout(&user, level, secs - 30).await;
        let res = right_password(&app_off, "/login", &user).await;
        assert_eq!(
            res.status,
            StatusCode::OK,
            "level {level} flag off: {}",
            res.text()
        );

        // Five seconds after it ended: the right password signs in.
        set_lockout(&user, level, secs + 5).await;
        let res = right_password(&app, "/login", &user).await;
        assert_eq!(
            res.status,
            StatusCode::OK,
            "level {level} expired: {}",
            res.text()
        );
    }
    state.storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn mfa_completion_clears_the_lockout_book() {
    if test_database_url().is_none() {
        return;
    }
    let Some((state, _redis)) =
        test_state_with_redis(|c| c.security.progressive_lockout = true).await
    else {
        return;
    };
    let app = app_for(state.clone()).await;
    let user = make_totp_user(&state).await;
    for _ in 0..3 {
        wrong_password(&app, "/login", "email", &user.email).await;
    }
    let token = password_step(&app, &user).await;
    assert_eq!(
        book(&state, &user).await.unwrap().total_failed_attempts,
        3,
        "still on record while the second factor is owed"
    );

    let secret = state
        .storage
        .users()
        .get(user.id)
        .await
        .unwrap()
        .unwrap()
        .totp_secret
        .unwrap();
    let code =
        treato_auth_core::TotpService::generate_current(&secret, &user.email, "Treato ID").unwrap();
    let res = request_json_with(
        &app,
        Method::POST,
        "/login/mfa",
        &json!({ "mfa_token": token, "code": code, "method": "totp" }),
        &[("x-real-ip", fresh_ip().as_str())],
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.json()["access_token"].is_string());
    assert!(
        book(&state, &user).await.is_none(),
        "the completed sign-in starts the book over"
    );
    state.storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_identifier_gets_the_wrong_password_answer_and_no_lockout_row() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|c| c.security.progressive_lockout = true).await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state).await;
    let ghost_email = format!("ghost-{}@example.invalid", Uuid::new_v4());
    let ghost_phone = unique_phone();

    for (route, field, known, ghost) in [
        ("/login", "email", user.email.clone(), ghost_email),
        (
            "/login/phone",
            "phone",
            user.phone.clone().unwrap(),
            ghost_phone,
        ),
    ] {
        let wrong = request_json_with(
            &app,
            Method::POST,
            route,
            &json!({ field: known, "password": "not-the-password-1" }),
            &[("x-real-ip", fresh_ip().as_str())],
        )
        .await;
        let unknown = request_json_with(
            &app,
            Method::POST,
            route,
            &json!({ field: ghost, "password": "not-the-password-1" }),
            &[("x-real-ip", fresh_ip().as_str())],
        )
        .await;
        assert_eq!(unknown.status, wrong.status, "{route}");
        assert_eq!(unknown.json(), wrong.json(), "{route}");
        assert_eq!(unknown.status, StatusCode::UNAUTHORIZED);
        // Nobody to lock: a lockout row needs a user.
        assert_eq!(lockout_events(&state, &user).await, 0);
    }
    // The known account did get its failures (the control for the unknown one getting none).
    assert_eq!(book(&state, &user).await.unwrap().total_failed_attempts, 2);
    state.storage.users().delete(user.id).await.unwrap();
}

/// How many extra hashes `password` cost (`spend_a_verify` calls with exactly that password).
fn spent(password: &str) -> usize {
    super::login::SPENT_VERIFIES
        .lock()
        .unwrap()
        .iter()
        .filter(|p| p.as_str() == password)
        .count()
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_identifier_costs_one_hash() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|c| c.security.progressive_lockout = true).await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state).await;

    for (route, field, known, ghost) in [
        (
            "/login",
            "email",
            user.email.clone(),
            format!("ghost-{}@example.invalid", Uuid::new_v4()),
        ),
        (
            "/login/phone",
            "phone",
            user.phone.clone().unwrap(),
            unique_phone(),
        ),
    ] {
        // A known account is verified against its own hash: no extra hash.
        let known_pw = format!("wrong-{}", Uuid::new_v4());
        request_json_with(
            &app,
            Method::POST,
            route,
            &json!({ field: known, "password": known_pw }),
            &[("x-real-ip", fresh_ip().as_str())],
        )
        .await;
        assert_eq!(spent(&known_pw), 0, "{route}: a known account");

        // An unknown identifier costs exactly one.
        let ghost_pw = format!("wrong-{}", Uuid::new_v4());
        let res = request_json_with(
            &app,
            Method::POST,
            route,
            &json!({ field: ghost, "password": ghost_pw }),
            &[("x-real-ip", fresh_ip().as_str())],
        )
        .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED);
        assert_eq!(spent(&ghost_pw), 1, "{route}: an unknown identifier");
    }
    state.storage.users().delete(user.id).await.unwrap();
}

/// The per-phone OTP budget `/otp/send` and `/phone/otp/request` use (10 per 5 minutes) stops
/// the eleventh request; the ignored server test `brute_force_otp_rate_limited_per_phone`
/// checked this over HTTP. Per-IP limiting has its own in-process tests in `ratelimit.rs`.
#[tokio::test(flavor = "multi_thread")]
async fn the_per_phone_otp_budget_stops_the_eleventh_request() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|_| {}).await;
    let key = format!("otp_phone:{}", unique_phone());
    for n in 1..=10 {
        let (allowed, _) = state
            .storage
            .audit()
            .check_email_rate_limit(&key, 300, 10)
            .await
            .unwrap();
        assert!(allowed, "request {n}");
    }
    let (allowed, _) = state
        .storage
        .audit()
        .check_email_rate_limit(&key, 300, 10)
        .await
        .unwrap();
    assert!(!allowed, "the eleventh request in the window is refused");
}

/// A password hash planted with an extreme Argon2 cost (1 GiB of memory; the ceiling is 64 MiB)
/// is never run: sign-in answers it exactly like a wrong password (401, the same body), counts
/// the failure, and does not turn it into a 500 or an allocation.
#[tokio::test(flavor = "multi_thread")]
async fn a_planted_extreme_cost_hash_answers_as_a_wrong_password() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|_| {}).await;
    let app = app_for(state.clone()).await;
    let normal = make_user(&state).await;
    let planted_hash = "$argon2id$v=19$m=1048576,t=1,p=1$c29tZXNhbHRzb21lc2FsdA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let mut planted = User::new(
        format!("planted-{}@example.invalid", Uuid::new_v4()),
        planted_hash.to_string(),
    );
    planted.email_verified = true;
    state.storage.users().create(&planted).await.unwrap();

    let started = std::time::Instant::now();
    let refused = request_json(
        &app,
        Method::POST,
        "/login",
        &json!({ "email": planted.email, "password": PASSWORD }),
    )
    .await;
    let elapsed = started.elapsed();
    let wrong = request_json(
        &app,
        Method::POST,
        "/login",
        &json!({ "email": normal.email, "password": "not-the-password-1" }),
    )
    .await;
    assert_eq!(
        refused.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        refused.text()
    );
    assert_eq!(refused.status, wrong.status);
    assert_eq!(refused.json(), wrong.json());
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "the planted cost was run ({elapsed:?})"
    );
    state.storage.users().delete(planted.id).await.unwrap();
    state.storage.users().delete(normal.id).await.unwrap();
}
