//! A pending authenticator secret and a started passkey registration are not a factor until the
//! account proves it may add one (review N1, 3 Nov 2026). DB-backed: each test returns at once
//! without `LULLABY_TEST_DATABASE_URL`.
//!
//! - `POST /2fa/totp/enable` on an account that has a passkey needs a `factor_enrol` proof that
//!   was spent at setup for this secret, or one spent with the enable; a pending secret lives 15
//!   minutes and is dropped when a passkey is added.
//! - `POST /2fa/passkey/register/finish` refuses when a factor appeared after a start that spent
//!   no proof.
//! - `POST /2fa/totp/setup` names the purpose when it asks for a proof.

use axum::{
    body::Body,
    http::{header, HeaderMap, Method, Request, StatusCode},
    Router,
};
use chrono::Duration;
use lullaby_common::{User, UserRole, UserStatus};
use lullaby_core::TotpService;
use serde_json::{json, Value};
use webauthn_authenticator_rs::{softpasskey::SoftPasskey, WebauthnAuthenticator};

use super::console_guard::STEP_UP_HEADER;
use super::factor_change_tests::mint_by;
use super::factor_enrol_tests::with_passkey;
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::test_support::{app_for, send, test_database_url, test_state, TestResponse};
use crate::AppState;

async fn post(
    app: &Router,
    uri: &str,
    bearer: &str,
    proof: Option<&str>,
    body: Value,
) -> TestResponse {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(proof) = proof {
        builder = builder.header(STEP_UP_HEADER, proof);
    }
    send(app, builder.body(Body::from(body.to_string())).unwrap()).await
}

async fn proof(state: &AppState, user: &User, session: uuid::Uuid) -> String {
    mint_by(
        state,
        user,
        session,
        "factor_enrol",
        Some("passkey"),
        Duration::seconds(300),
    )
    .await
}

async fn pool() -> sqlx::PgPool {
    sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap()
}

async fn current_code(state: &AppState, user: &User) -> String {
    let stored = state.storage.users().get(user.id).await.unwrap().unwrap();
    TotpService::generate_current(
        stored.totp_secret.as_deref().unwrap(),
        &stored.email,
        "Lullaby",
    )
    .unwrap()
}

async fn totp_on(state: &AppState, user: &User) -> bool {
    state
        .storage
        .users()
        .get(user.id)
        .await
        .unwrap()
        .unwrap()
        .totp_enabled
}

async fn passkeys(state: &AppState, user: &User) -> usize {
    state
        .storage
        .passkeys()
        .count_for_user(user.id)
        .await
        .unwrap()
}

/// Setup while the account has no factor needs no proof, so the pending secret is not proven.
/// The owner then adds a passkey. Someone signed in by SMS must not be able to switch that
/// secret on as a second factor: they hold the secret (they called setup) and need no passkey.
#[tokio::test(flavor = "multi_thread")]
async fn a_pending_secret_is_not_enabled_once_a_passkey_was_added() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    let (token, _) = session_token(&state, &user).await;

    let res = post(&app, "/2fa/totp/setup", &token, None, json!({})).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let code = current_code(&state, &user).await;
    with_passkey(&state, &user).await;

    let res = post(
        &app,
        "/2fa/totp/enable",
        &token,
        None,
        json!({ "code": code }),
    )
    .await;
    assert_ne!(res.status, StatusCode::OK, "enabled: {}", res.text());
    assert!(!totp_on(&state, &user).await, "TOTP stays off");
    assert_eq!(passkeys(&state, &user).await, 1, "the passkey is untouched");
    let _ = state.storage.users().delete(user.id).await;
}

/// The guard itself, with the pending secret still there beside a passkey (a passkey moved onto
/// the account behind the handlers, so nothing cleared the secret): enable asks for a
/// `factor_enrol` proof, and takes one spent with the enable.
#[tokio::test(flavor = "multi_thread")]
async fn enable_beside_a_passkey_needs_a_factor_enrol_proof_not_spent_at_setup() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    let helper = make_user(&state, UserStatus::Active, UserRole::User).await;
    let (token, session) = session_token(&state, &user).await;

    let res = post(&app, "/2fa/totp/setup", &token, None, json!({})).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let code = current_code(&state, &user).await;
    with_passkey(&state, &helper).await;
    sqlx::query("UPDATE passkeys SET user_id = $1 WHERE user_id = $2")
        .bind(user.id)
        .bind(helper.id)
        .execute(&pool().await)
        .await
        .unwrap();

    let res = post(
        &app,
        "/2fa/totp/enable",
        &token,
        None,
        json!({ "code": code }),
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(res.json()["error"], "step_up_required", "{}", res.text());
    assert_eq!(res.json()["purpose"], "factor_enrol", "{}", res.text());
    assert!(!totp_on(&state, &user).await);

    // A proof made by a factor, spent now, is what the account needed.
    let proof = proof(&state, &user, session).await;
    let res = post(
        &app,
        "/2fa/totp/enable",
        &token,
        Some(&proof),
        json!({ "code": code }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(totp_on(&state, &user).await);
    for id in [user.id, helper.id] {
        let _ = state.storage.users().delete(id).await;
    }
}

/// Setup made with a proof (the account had a passkey) is proven: enable needs nothing more.
#[tokio::test(flavor = "multi_thread")]
async fn a_secret_set_up_with_a_proof_enables_without_another() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    with_passkey(&state, &user).await;
    let (token, session) = session_token(&state, &user).await;

    let proof = proof(&state, &user, session).await;
    let res = post(&app, "/2fa/totp/setup", &token, Some(&proof), json!({})).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let code = current_code(&state, &user).await;
    let res = post(
        &app,
        "/2fa/totp/enable",
        &token,
        None,
        json!({ "code": code }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(totp_on(&state, &user).await);
    let _ = state.storage.users().delete(user.id).await;
}

/// A pending secret works for 15 minutes; later, enable is refused and the secret is dropped.
#[tokio::test(flavor = "multi_thread")]
async fn a_pending_secret_expires() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    let (token, _) = session_token(&state, &user).await;

    let res = post(&app, "/2fa/totp/setup", &token, None, json!({})).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let code = current_code(&state, &user).await;
    sqlx::query("UPDATE users SET totp_pending_at = NOW() - INTERVAL '16 minutes' WHERE id = $1")
        .bind(user.id)
        .execute(&pool().await)
        .await
        .unwrap();
    let res = post(
        &app,
        "/2fa/totp/enable",
        &token,
        None,
        json!({ "code": code }),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert!(!totp_on(&state, &user).await);
    let stored = state.storage.users().get(user.id).await.unwrap().unwrap();
    assert!(stored.totp_secret.is_none(), "the stale secret is dropped");

    // A fresh setup is good for its 15 minutes.
    let res = post(&app, "/2fa/totp/setup", &token, None, json!({})).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let code = current_code(&state, &user).await;
    let res = post(
        &app,
        "/2fa/totp/enable",
        &token,
        None,
        json!({ "code": code }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let _ = state.storage.users().delete(user.id).await;
}

/// A passkey registration started while the account had no factor spent no proof. When the app
/// is switched on before the finish, the finish must not add a passkey beside it.
#[tokio::test(flavor = "multi_thread")]
async fn passkey_finish_refuses_a_factor_that_appeared_after_an_unproven_start() {
    if test_database_url().is_none() {
        return;
    }
    use axum::{extract::State, Extension, Json};
    let state = test_state().await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    let origin = webauthn_rs::prelude::Url::parse("http://localhost:3005").unwrap();
    let Json(reg) = super::passkey::passkey_register_start(
        State(state.clone()),
        Extension(user.id),
        HeaderMap::new(),
        None,
        None,
    )
    .await
    .unwrap();
    let created = WebauthnAuthenticator::new(SoftPasskey::new(true))
        .do_registration(origin, serde_json::from_value(reg.challenge).unwrap())
        .unwrap();
    // The owner switches the app on in between.
    let secret = TotpService::generate_secret().unwrap();
    state
        .storage
        .users()
        .set_mfa(user.id, Some(&secret), true, &[])
        .await
        .unwrap();

    let err = super::passkey::passkey_register_finish(
        State(state.clone()),
        Extension(user.id),
        None,
        None,
        Json(super::passkey::PasskeyFinishRequest {
            session_id: reg.session_id,
            name: "Late key".into(),
            credential: serde_json::to_value(&created).unwrap(),
        }),
    )
    .await
    .expect_err("a passkey beside a factor that appeared after the start");
    assert_eq!(err.status(), StatusCode::FORBIDDEN);
    assert_eq!(err.code(), "existing_factor_sign_in_required");
    assert_eq!(passkeys(&state, &user).await, 0);
    let _ = state.storage.users().delete(user.id).await;
}

/// A start that spent a proof (the account had the app) finishes.
#[tokio::test(flavor = "multi_thread")]
async fn passkey_finish_adds_a_passkey_started_with_a_proof() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    let secret = TotpService::generate_secret().unwrap();
    state
        .storage
        .users()
        .set_mfa(user.id, Some(&secret), true, &[])
        .await
        .unwrap();
    let (token, session) = session_token(&state, &user).await;
    let proof = proof(&state, &user, session).await;
    let res = post(
        &app,
        "/2fa/passkey/register/start",
        &token,
        Some(&proof),
        json!({}),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let start = res.json();
    let created = WebauthnAuthenticator::new(SoftPasskey::new(true))
        .do_registration(
            webauthn_rs::prelude::Url::parse("http://localhost:3005").unwrap(),
            serde_json::from_value(start["challenge"].clone()).unwrap(),
        )
        .unwrap();
    let res = post(
        &app,
        "/2fa/passkey/register/finish",
        &token,
        None,
        json!({
            "session_id": start["session_id"],
            "name": "Second",
            "credential": serde_json::to_value(&created).unwrap(),
        }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(passkeys(&state, &user).await, 1);
    let _ = state.storage.users().delete(user.id).await;
}

/// N4: the refusal of setup names the purpose; an enrolment token keeps its own code.
#[tokio::test(flavor = "multi_thread")]
async fn totp_setup_refusals_are_coded() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    with_passkey(&state, &user).await;
    let (token, _) = session_token(&state, &user).await;
    let res = post(&app, "/2fa/totp/setup", &token, None, json!({})).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(
        res.json(),
        json!({
            "error": "step_up_required",
            "message": crate::handlers::console_guard::STEP_UP_MESSAGE,
            "purpose": "factor_enrol",
        })
    );

    let challenge = super::mfa_policy::create_enrollment_challenge(&state, &user, "password")
        .await
        .unwrap();
    let res = post(
        &app,
        "/2fa/totp/setup",
        &challenge.mfa_token.unwrap(),
        None,
        json!({}),
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(res.json()["error"], "existing_factor_sign_in_required");
    let _ = state.storage.users().delete(user.id).await;
}

/// `totp_enable` reads the account once; a passkey that is there by the time the row is locked
/// needs a proof. When the stale read saw no factor, `require_enrol_proof` has nothing to spend
/// and answers `Ok(false)`: that is no proof, so the enable is refused (`existing_factor_sign_in_required`),
/// not switched on beside the passkey.
#[tokio::test(flavor = "multi_thread")]
async fn enable_refuses_when_the_stale_read_saw_no_factor_but_the_locked_row_has_one() {
    if test_database_url().is_none() {
        return;
    }
    use axum::Json;
    let state = test_state().await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    // What the handler read: no passkey, no app.
    let stale = state.storage.users().get(user.id).await.unwrap().unwrap();
    assert!(!stale.has_passkeys() && !stale.has_totp());
    // Then the account gained a passkey, and an unproven pending secret is there (the state a
    // setup that raced the passkey leaves).
    with_passkey(&state, &user).await;
    let secret = TotpService::generate_secret().unwrap();
    state
        .storage
        .users()
        .set_pending_totp_secret(user.id, &secret, false)
        .await
        .unwrap();
    let code = TotpService::generate_current(&secret, &user.email, "Lullaby").unwrap();
    let mut stale = stale;
    stale.totp_secret = Some(secret.clone());

    let err = super::totp::enable_for(
        &state,
        stale,
        &HeaderMap::new(),
        None,
        None,
        super::totp::TotpVerifyRequest { code },
    )
    .await
    .map(|Json(r)| r.enabled)
    .expect_err("an app beside a passkey with no proof");
    assert_eq!(err.status(), StatusCode::FORBIDDEN);
    assert_eq!(err.code(), "existing_factor_sign_in_required");
    assert!(!totp_on(&state, &user).await);
    let _ = state.storage.users().delete(user.id).await;
}
