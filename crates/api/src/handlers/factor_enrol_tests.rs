//! A new second factor on an account that already has one needs a `factor_enrol` step-up proof
//! (minted with an existing passkey or authenticator app). A first factor needs none, and a
//! sign-in's forced enrolment (enrolment token) still enrols a first factor.
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`.

use axum::{
    body::Body,
    http::{header, HeaderMap, Method, Request, StatusCode},
    Router,
};
use chrono::{Duration, Utc};
use lullaby_common::{User, UserRole, UserStatus};
use lullaby_core::JwtService;
use serde_json::{json, Value};
use uuid::Uuid;

use super::console_guard::{STEP_UP_HEADER, STEP_UP_MESSAGE, STEP_UP_REQUIRED};
use super::passkey::FACTOR_ENROL;
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::test_support::{app_for, send, test_database_url, test_state_with, TestResponse};
use crate::AppState;

async fn guarded() -> (AppState, Router) {
    let state = test_state_with(|c| c.security.console_step_up_required = true).await;
    let app = app_for(state.clone()).await;
    (state, app)
}

async fn mint(state: &AppState, user: &User, session: Uuid) -> String {
    let proof = format!("spt_{}", Uuid::new_v4());
    state
        .storage
        .step_up_proofs()
        .insert_step_up_proof_with(&lullaby_storage::NewStepUpProof {
            token_hash: &JwtService::hash_refresh_token(&proof),
            user_id: user.id,
            session_id: session,
            purpose: FACTOR_ENROL,
            expires_at: Utc::now() + Duration::seconds(300),
            // As `POST /account/step-up` records it: only a passkey or the app makes this proof.
            method: Some("passkey"),
            sso_org_id: None,
            anchor_org_id: None,
        })
        .await
        .unwrap();
    proof
}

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

/// `403 step_up_required` naming the purpose, on passkey registration and on `POST /2fa/totp/setup`
/// alike.
fn refused(res: &TestResponse) -> bool {
    res.status == StatusCode::FORBIDDEN
        && res.json()
            == json!({
                "error": STEP_UP_REQUIRED,
                "message": STEP_UP_MESSAGE,
                "purpose": FACTOR_ENROL,
            })
}

/// A first passkey, through the handlers (no factor yet, so no proof).
pub(super) async fn with_passkey(state: &AppState, user: &User) {
    use axum::{extract::State, Extension, Json};
    use webauthn_authenticator_rs::{softpasskey::SoftPasskey, WebauthnAuthenticator};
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
            name: "First key".into(),
            credential: serde_json::to_value(&created).unwrap(),
        }),
    )
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_passkey_or_an_app_after_a_passkey_needs_a_proof() {
    if test_database_url().is_none() {
        return;
    }
    let (state, app) = guarded().await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    with_passkey(&state, &user).await;
    let (token, session) = session_token(&state, &user).await;

    for uri in ["/2fa/passkey/register/start", "/2fa/totp/setup"] {
        let res = post(&app, uri, &token, None, json!({})).await;
        assert!(
            refused(&res),
            "{uri} without a proof: {} {}",
            res.status,
            res.text()
        );
        let proof = mint(&state, &user, session).await;
        let res = post(&app, uri, &token, Some(&proof), json!({})).await;
        assert_eq!(
            res.status,
            StatusCode::OK,
            "{uri} with a proof: {}",
            res.text()
        );
        // Spent: the same proof does not serve twice.
        let res = post(&app, uri, &token, Some(&proof), json!({})).await;
        assert!(refused(&res), "{uri}: a proof is spent once");
    }
    let _ = state.storage.users().delete(user.id).await;
}

/// With an authenticator app on: a passkey needs the proof; replacing the app still needs its
/// current code (409 without it), which is the proof of the existing factor.
#[tokio::test(flavor = "multi_thread")]
async fn with_an_app_a_passkey_needs_a_proof_and_a_new_app_needs_the_code() {
    if test_database_url().is_none() {
        return;
    }
    let (state, app) = guarded().await;
    let mut user = make_user(&state, UserStatus::Active, UserRole::User).await;
    user.totp_secret = Some(lullaby_core::TotpService::generate_secret().unwrap());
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
    let (token, session) = session_token(&state, &user).await;

    let res = post(&app, "/2fa/passkey/register/start", &token, None, json!({})).await;
    assert!(refused(&res), "{} {}", res.status, res.text());
    let proof = mint(&state, &user, session).await;
    let res = post(
        &app,
        "/2fa/passkey/register/start",
        &token,
        Some(&proof),
        json!({}),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    let res = post(&app, "/2fa/totp/setup", &token, None, json!({})).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    let _ = state.storage.users().delete(user.id).await;
}

/// A first factor needs no proof, and its enrolment is recorded with the session's `amr`.
#[tokio::test(flavor = "multi_thread")]
async fn a_first_factor_needs_no_proof() {
    if test_database_url().is_none() {
        return;
    }
    let (state, app) = guarded().await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    let (token, _) = session_token(&state, &user).await;
    for uri in ["/2fa/passkey/register/start", "/2fa/totp/setup"] {
        let res = post(&app, uri, &token, None, json!({})).await;
        assert_eq!(res.status, StatusCode::OK, "{uri}: {}", res.text());
    }
    // Enable the app with its code: the enrolment time is recorded.
    let stored = state.storage.users().get(user.id).await.unwrap().unwrap();
    let code = lullaby_core::TotpService::generate_current(
        stored.totp_secret.as_deref().unwrap(),
        &stored.email,
        "Lullaby",
    )
    .unwrap();
    let res = post(
        &app,
        "/2fa/totp/enable",
        &token,
        None,
        json!({ "code": code }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    let (at,): (Option<chrono::DateTime<Utc>>,) =
        sqlx::query_as("SELECT totp_enrolled_at FROM users WHERE id = $1")
            .bind(user.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(at.is_some(), "totp_enrolled_at recorded");
    let _ = state.storage.users().delete(user.id).await;
}

/// A sign-in's forced enrolment still enrols a first factor with its enrolment token; with a
/// factor already on the account the token is refused (sign in with that factor instead), and
/// a proof for `factor_enrol` cannot be minted with a code.
#[tokio::test(flavor = "multi_thread")]
async fn forced_enrolment_still_enrols_a_first_factor() {
    if test_database_url().is_none() {
        return;
    }
    let (state, app) = guarded().await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    let challenge = super::mfa_policy::create_enrollment_challenge(&state, &user, "password")
        .await
        .unwrap();
    let enrol_token = challenge.mfa_token.unwrap();
    let res = post(&app, "/2fa/totp/setup", &enrol_token, None, json!({})).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    let other = make_user(&state, UserStatus::Active, UserRole::User).await;
    with_passkey(&state, &other).await;
    let challenge = super::mfa_policy::create_enrollment_challenge(&state, &other, "password")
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

    let (token, _) = session_token(&state, &other).await;
    let res = post(
        &app,
        "/account/step-up",
        &token,
        None,
        json!({ "purpose": "factor_enrol", "method": "otp", "request_id": "x", "otp": "123456" }),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    for id in [user.id, other.id] {
        let _ = state.storage.users().delete(id).await;
    }
}
