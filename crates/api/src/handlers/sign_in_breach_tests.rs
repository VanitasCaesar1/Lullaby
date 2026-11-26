//! A correct password that is in a known breach, at sign-in (Wave 6, row 6.13; founder Q2).
//!
//! HIBP is a local stub of its range API (`breach_tests::start_stub`, a test double of an external
//! HTTP service, not a production stub). These need a database and a real Redis (the `/login/mfa`
//! attempt counter fails closed without one, and the memo and the alert de-duplication live
//! there): each returns at once without `TREATO_TEST_DATABASE_URL` or a Redis, and fails under
//! `TREATO_REQUIRE_DB=1` / `TREATO_REQUIRE_REDIS=1`.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use axum::http::{Method, StatusCode};
use serde_json::{json, Value};
use treato_auth_core::{PasswordService, TotpService};
use treato_common::audit::StoredAuditEvent;
use treato_common::BreachCheckMode;
use treato_common::User;
use treato_storage::audit::AuditEventFilter;
use uuid::Uuid;

use super::breach_tests::{start_stub, stub_checker, Stub, BREACHED, CLEAN};
use super::sign_in_experience::tests::{RowGuard, ROW_LOCK};
use crate::test_support::{
    app_for, request_json_with, test_database_url, test_state_with_redis, TestRedis, TestResponse,
};
use crate::AppState;

const TRUSTED: &str = "fp-trusted-device";
const CHOSEN: &str = "Quartz-Maple-Zebra-9-chosen";

/// A fresh client address per request, so the per-address rate limit never interferes.
fn ip() -> String {
    format!("203.0.113.{}", (Uuid::new_v4().as_u128() % 250) as u8 + 1)
}

struct Fx {
    state: AppState,
    app: axum::Router,
    stub: Arc<Stub>,
    _redis: TestRedis,
    /// The shared side of the sign-in experience row lock: `/login` reads that one global row, and
    /// a test that switches a captcha or an MFA policy on (they hold the exclusive side) would
    /// make these sign-ins answer `403 captcha_required`.
    _row: RowGuard,
}

async fn fixture(mode: BreachCheckMode) -> Option<Fx> {
    test_database_url()?;
    let row = ROW_LOCK.read().await;
    let (url, stub) = start_stub().await;
    let (mut state, redis) = test_state_with_redis(|_| {}).await?;
    state.breach_checker = Arc::new(stub_checker(&url, mode));
    let app = app_for(state.clone()).await;
    Some(Fx {
        state,
        app,
        stub,
        _redis: redis,
        _row: row,
    })
}

async fn user(state: &AppState, password: &str, totp: bool) -> User {
    let hash = PasswordService::hash_async(password.to_string())
        .await
        .unwrap();
    let mut user = User::new(format!("breach-{}@example.invalid", Uuid::new_v4()), hash);
    user.email_verified = true;
    if totp {
        user.totp_secret = Some(TotpService::generate_secret().unwrap());
        user.totp_enabled = true;
    }
    state.storage.users().create(&user).await.unwrap();
    crate::handlers::devices::trust_device(state, user.id, TRUSTED, "", "").await;
    user
}

async fn login(fx: &Fx, user: &User, password: &str, supports: &[&str]) -> TestResponse {
    request_json_with(
        &fx.app,
        Method::POST,
        "/login",
        &json!({
            "email": user.email,
            "password": password,
            "device_fingerprint": TRUSTED,
            "supports": supports,
        }),
        &[("x-real-ip", ip().as_str())],
    )
    .await
}

async fn mfa(fx: &Fx, user: &User, token: &str) -> TestResponse {
    let code = TotpService::generate_current(
        user.totp_secret.as_deref().unwrap(),
        &user.email,
        "Treato ID",
    )
    .unwrap();
    request_json_with(
        &fx.app,
        Method::POST,
        "/login/mfa",
        &json!({"mfa_token": token, "code": code}),
        &[("x-real-ip", ip().as_str())],
    )
    .await
}

async fn events(state: &AppState, user: &User, key: &str) -> Vec<StoredAuditEvent> {
    state
        .storage
        .audit()
        .list_events(&AuditEventFilter {
            key_prefix: Some(key.to_string()),
            target_id: Some(user.id.to_string()),
            limit: 20,
            ..Default::default()
        })
        .await
        .unwrap()
        .events
}

async fn sign_in_events(state: &AppState, user: &User) -> Vec<StoredAuditEvent> {
    state
        .storage
        .audit()
        .list_events(&AuditEventFilter {
            key_prefix: Some("Interaction.SignIn.Submit".to_string()),
            actor_id: Some(user.id.to_string()),
            limit: 20,
            ..Default::default()
        })
        .await
        .unwrap()
        .events
}

async fn drop_user(state: &AppState, user: &User) {
    let _ = state.storage.users().delete(user.id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn breach_with_totp_user_forces_mfa_with_reason_password_breached() {
    let Some(fx) = fixture(BreachCheckMode::Enforce).await else {
        return;
    };
    let breached = user(&fx.state, BREACHED, true).await;
    let clean = user(&fx.state, CLEAN, true).await;

    // Control: a clean password on a trusted device skips the step, as it always did.
    let res = login(&fx, &clean, CLEAN, &[]).await;
    assert!(res.json()["access_token"].is_string(), "{}", res.text());

    // The breached one is challenged even from the trusted device, with its reason.
    let res = login(&fx, &breached, BREACHED, &[]).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["requires_mfa"], json!(true), "{body}");
    assert_eq!(body["reason"], json!("password_breached"), "{body}");
    assert!(body.get("access_token").is_none());
    assert_eq!(
        events(&fx.state, &breached, "Security.Password.Breached")
            .await
            .len(),
        1
    );
    drop_user(&fx.state, &breached).await;
    drop_user(&fx.state, &clean).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn change_step_only_after_the_second_factor() {
    let Some(fx) = fixture(BreachCheckMode::Enforce).await else {
        return;
    };
    let user = user(&fx.state, BREACHED, true).await;

    // The password step: a challenge, and no sign of a change token.
    let res = login(&fx, &user, BREACHED, &["password_change"]).await;
    let body = res.json();
    assert_eq!(body["requires_mfa"], json!(true), "{body}");
    assert!(body.get("password_change_token").is_none(), "{body}");
    assert!(body.get("password_change_required").is_none(), "{body}");
    assert!(body.get("access_token").is_none(), "{body}");
    let mfa_token = body["mfa_token"].as_str().unwrap().to_string();

    // The second factor proven: the step, not tokens.
    let res = mfa(&fx, &user, &mfa_token).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["password_change_required"], json!(true), "{body}");
    assert!(body.get("access_token").is_none() && body.get("refresh_token").is_none());
    let token = body["password_change_token"].as_str().unwrap().to_string();

    let change = |password: &'static str| {
        let (app, token) = (fx.app.clone(), token.clone());
        async move {
            request_json_with(
                &app,
                Method::POST,
                "/login/password-change",
                &json!({"password_change_token": token, "new_password": password}),
                &[("x-real-ip", ip().as_str())],
            )
            .await
        }
    };
    // The password it was found in is not an acceptable new one; the token survives the refusal.
    let res = change(BREACHED).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    let res = change(CHOSEN).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(
        change("Another-Passw0rd-x!").await.status,
        StatusCode::BAD_REQUEST,
        "single use"
    );

    // The old password is gone; the new one signs in (a trusted device, a clean password).
    assert_eq!(
        login(&fx, &user, BREACHED, &[]).await.status,
        StatusCode::UNAUTHORIZED
    );
    let res = login(&fx, &user, CHOSEN, &[]).await;
    assert!(res.json()["access_token"].is_string(), "{}", res.text());
    drop_user(&fx.state, &user).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn password_alone_cannot_obtain_a_breach_change_token() {
    let Some(fx) = fixture(BreachCheckMode::Enforce).await else {
        return;
    };
    let with_app = user(&fx.state, BREACHED, true).await;
    let without = user(&fx.state, BREACHED, false).await;

    // The review's attack: someone holding only the password, on a caller that supports the step.
    // A person with an authenticator app: a challenge and nothing else.
    let body = login(&fx, &with_app, BREACHED, &["password_change"])
        .await
        .json();
    assert!(body.get("password_change_token").is_none(), "{body}");
    assert!(body.get("access_token").is_none(), "{body}");
    // A person with none: signed in as before, and still no change token to end their sessions.
    let body = login(&fx, &without, BREACHED, &["password_change"])
        .await
        .json();
    assert!(body["access_token"].is_string(), "{body}");
    assert!(body.get("password_change_token").is_none(), "{body}");

    // Nothing the password alone yields opens the change route: not a made-up token, and not the
    // starting-password token of an account that has no starting password to change.
    let route = |token: String| {
        let app = fx.app.clone();
        async move {
            request_json_with(
                &app,
                Method::POST,
                "/login/password-change",
                &json!({"password_change_token": token, "new_password": CHOSEN}),
                &[("x-real-ip", ip().as_str())],
            )
            .await
        }
    };
    let unknown = route("not-a-token".to_string()).await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
    let starting = super::password_change::challenge(&fx.state, &without)
        .await
        .unwrap()
        .password_change_token
        .unwrap();
    let res = route(starting).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    // Refused exactly as a token that never existed.
    assert_eq!(res.json(), unknown.json());
    // The password is untouched.
    assert!(PasswordService::verify_async(
        BREACHED.to_string(),
        fx.state
            .storage
            .users()
            .get(without.id)
            .await
            .unwrap()
            .unwrap()
            .password_hash
    )
    .await
    .unwrap());
    drop_user(&fx.state, &with_app).await;
    drop_user(&fx.state, &without).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn native_caller_gets_tokens_after_the_code_and_an_alert() {
    let Some(fx) = fixture(BreachCheckMode::Enforce).await else {
        return;
    };
    let user = user(&fx.state, BREACHED, true).await;
    // No `supports`: the step is not armed, and the code finishes the sign-in.
    let body = login(&fx, &user, BREACHED, &[]).await.json();
    assert_eq!(body["reason"], json!("password_breached"), "{body}");
    let res = mfa(&fx, &user, body["mfa_token"].as_str().unwrap()).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let done = res.json();
    assert!(done["access_token"].is_string(), "{done}");
    assert!(done.get("password_change_required").is_none(), "{done}");
    assert_eq!(
        events(&fx.state, &user, "Security.Password.Breached")
            .await
            .len(),
        1
    );
    // The completed sign-in's event names the reason.
    assert_eq!(
        sign_in_events(&fx.state, &user).await[0].metadata,
        Some(json!({"adaptive_reason": "password_breached"}))
    );
    drop_user(&fx.state, &user).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn user_without_a_factor_signs_in_and_gets_the_alert() {
    let Some(fx) = fixture(BreachCheckMode::Enforce).await else {
        return;
    };
    let user = user(&fx.state, BREACHED, false).await;
    let body = login(&fx, &user, BREACHED, &["password_change"])
        .await
        .json();
    assert!(body["access_token"].is_string(), "{body}");
    assert!(body.get("requires_mfa").is_none() && body.get("reason").is_none());
    let alerts = events(&fx.state, &user, "Security.Password.Breached").await;
    assert_eq!(alerts.len(), 1);
    assert_eq!(
        alerts[0].metadata,
        Some(json!({"alert": "password_breached", "user_id": user.id.to_string()}))
    );
    assert_eq!(
        sign_in_events(&fx.state, &user).await[0].metadata,
        Some(json!({"adaptive_reason": "password_breached"}))
    );
    drop_user(&fx.state, &user).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn warn_mode_raises_the_reason_but_never_the_change_step() {
    let Some(fx) = fixture(BreachCheckMode::Warn).await else {
        return;
    };
    let user = user(&fx.state, BREACHED, true).await;
    let body = login(&fx, &user, BREACHED, &["password_change"])
        .await
        .json();
    assert_eq!(body["reason"], json!("password_breached"), "{body}");
    let res = mfa(&fx, &user, body["mfa_token"].as_str().unwrap()).await;
    assert!(res.json()["access_token"].is_string(), "{}", res.text());
    drop_user(&fx.state, &user).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn off_mode_never_calls_the_service() {
    let Some(fx) = fixture(BreachCheckMode::Off).await else {
        return;
    };
    let user = user(&fx.state, BREACHED, true).await;
    let res = login(&fx, &user, BREACHED, &["password_change"]).await;
    assert!(res.json()["access_token"].is_string(), "{}", res.text());
    assert_eq!(fx.stub.hits.load(Ordering::SeqCst), 0);
    drop_user(&fx.state, &user).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn hibp_timeout_fails_open_and_writes_no_memo() {
    let Some(fx) = fixture(BreachCheckMode::Enforce).await else {
        return;
    };
    let user = user(&fx.state, BREACHED, true).await;
    // Slower than the 800 ms the sign-in will wait, faster than the client's own 3 s cap: only
    // the sign-in's budget cuts it short.
    *fx.stub.delay.lock().unwrap() = Some(Duration::from_millis(2500));
    // The check itself gives up at its budget (the sign-in's own Argon2 work is not timed here).
    let started = std::time::Instant::now();
    let found = super::sign_in_breach::check_at_sign_in(&fx.state, &user, BREACHED).await;
    assert_eq!(found, None);
    assert!(
        started.elapsed() < Duration::from_millis(2000),
        "waited for the service: {:?}",
        started.elapsed()
    );
    let res = login(&fx, &user, BREACHED, &["password_change"]).await;
    // Fails open: signed in from the trusted device as it was before this check, no alert.
    assert!(res.json()["access_token"].is_string(), "{}", res.text());
    let memo = fx
        .state
        .protection_key
        .breach_memo_key(user.id, &user.password_hash);
    assert_eq!(fx.state.cache.get(&memo).await.unwrap(), None);
    assert!(events(&fx.state, &user, "Security.Password.Breached")
        .await
        .is_empty());
    drop_user(&fx.state, &user).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn memo_is_dropped_when_the_password_changes() {
    if test_database_url().is_none() {
        return;
    }
    let row = ROW_LOCK.read().await;
    let (url, stub) = start_stub().await;
    let Some((mut state, _redis)) = test_state_with_redis(|_| {}).await else {
        return;
    };
    // No prefix cache, so a second stub request can only mean the memo did not answer.
    state.breach_checker = Arc::new(
        stub_checker(&url, BreachCheckMode::Enforce).with_cache(0, Duration::from_secs(60)),
    );
    let fx = Fx {
        app: app_for(state.clone()).await,
        state,
        stub,
        _redis,
        _row: row,
    };
    let mut user = user(&fx.state, CLEAN, false).await;

    assert!(login(&fx, &user, CLEAN, &[]).await.json()["access_token"].is_string());
    let first = fx
        .state
        .protection_key
        .breach_memo_key(user.id, &user.password_hash);
    assert!(
        fx.state.cache.get(&first).await.unwrap().is_some(),
        "memo written"
    );
    assert_eq!(fx.stub.hits.load(Ordering::SeqCst), 1);
    // Within the memo's week the service is not asked again.
    assert!(login(&fx, &user, CLEAN, &[]).await.json()["access_token"].is_string());
    assert_eq!(
        fx.stub.hits.load(Ordering::SeqCst),
        1,
        "answered by the memo"
    );

    // A new password is a new stored hash, so a new key: the service is asked again.
    user.password_hash = PasswordService::hash_async(CHOSEN.to_string())
        .await
        .unwrap();
    fx.state
        .storage
        .users()
        .set_password(user.id, &user.password_hash, None, None)
        .await
        .unwrap();
    let second = fx
        .state
        .protection_key
        .breach_memo_key(user.id, &user.password_hash);
    assert_ne!(first, second);
    assert!(login(&fx, &user, CHOSEN, &[]).await.json()["access_token"].is_string());
    assert_eq!(
        fx.stub.hits.load(Ordering::SeqCst),
        2,
        "the new password was checked"
    );
    assert!(fx.state.cache.get(&second).await.unwrap().is_some());
    drop_user(&fx.state, &user).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn phone_password_sign_in_gets_the_same_check() {
    let Some(fx) = fixture(BreachCheckMode::Enforce).await else {
        return;
    };
    let mut user = user(&fx.state, BREACHED, true).await;
    user.phone = Some(format!(
        "+9195{:08}",
        Uuid::new_v4().as_u128() % 100_000_000
    ));
    user.phone_verified = true;
    fx.state.storage.users().update(&user).await.unwrap();
    let res = request_json_with(
        &fx.app,
        Method::POST,
        "/login/phone",
        &json!({
            "phone": user.phone,
            "password": BREACHED,
            "device_fingerprint": TRUSTED,
            "supports": ["password_change"],
        }),
        &[("x-real-ip", ip().as_str())],
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body: Value = res.json();
    assert_eq!(body["requires_mfa"], json!(true), "{body}");
    assert_eq!(body["reason"], json!("password_breached"), "{body}");
    assert!(body.get("password_change_token").is_none(), "{body}");
    // The second factor, then the step.
    let res = mfa(&fx, &user, body["mfa_token"].as_str().unwrap()).await;
    assert_eq!(
        res.json()["password_change_required"],
        json!(true),
        "{}",
        res.text()
    );
    drop_user(&fx.state, &user).await;
}
