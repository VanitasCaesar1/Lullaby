//! Email codes have a purpose (enterprise SSO design §A.10, commit A12): a code only verifies for
//! what it was sent for, and each of the five handlers that send one says what that is.
//!
//! DB-backed, with a local Redis for the codes and a stand-in for the mail provider: every test
//! returns at once without `TREATO_TEST_DATABASE_URL` or without a `redis-server`.

use axum::http::{Method, StatusCode};
use serde_json::{json, Value};
use treato_auth_core::EmailOtpPurpose;
use treato_common::{User, UserRole, UserStatus};
use uuid::Uuid;

use super::reauth::test_helpers::{mail_state, MailStub};
use crate::handlers::sign_in_experience::tests::ROW_LOCK;
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::test_support::{
    app_for, request_json_with, test_database_url, test_redis, TestRedis, TestResponse,
};
use crate::AppState;

const ALL: [EmailOtpPurpose; 8] = [
    EmailOtpPurpose::SignIn,
    EmailOtpPurpose::SignUp,
    EmailOtpPurpose::Reauth,
    EmailOtpPurpose::Recovery,
    EmailOtpPurpose::HealthSignIn,
    EmailOtpPurpose::SsoLink,
    EmailOtpPurpose::SetupLink,
    EmailOtpPurpose::Merge,
];

struct Harness {
    state: AppState,
    app: axum::Router,
    stub: MailStub,
    _redis: TestRedis,
}

async fn harness() -> Option<Harness> {
    test_database_url()?;
    let redis = test_redis().await?;
    let stub = MailStub::start().await;
    let state = mail_state(&stub, &redis).await;
    let app = app_for(state.clone()).await;
    Some(Harness {
        state,
        app,
        stub,
        _redis: redis,
    })
}

fn email() -> String {
    format!("purpose-{}@example.invalid", Uuid::new_v4())
}

async fn post(h: &Harness, uri: &str, body: Value) -> TestResponse {
    request_json_with(
        &h.app,
        Method::POST,
        uri,
        &body,
        &[("x-real-ip", crate::test_http::own_ip().as_str())],
    )
    .await
}

/// The purposes `address` has a code pending for.
async fn pending_purposes(h: &Harness, address: &str) -> Vec<&'static str> {
    let mut found = Vec::new();
    for purpose in ALL {
        if h.state
            .email_otp_service
            .find_pending_by_email(address, purpose)
            .await
            .unwrap()
            .is_some()
        {
            found.push(purpose.as_str());
        }
    }
    found
}

async fn user_with_email(h: &Harness, address: &str) -> User {
    let mut user = make_user(&h.state, UserStatus::Active, UserRole::User).await;
    user.email = address.to_string();
    user.email_verified = true;
    h.state.storage.users().update(&user).await.unwrap();
    user
}

/// A code sent for an SSO link does not sign anyone in at `/email/otp/verify`, whoever holds it,
/// and the failed attempt neither counts against nor consumes it.
#[tokio::test(flavor = "multi_thread")]
async fn an_sso_link_code_fails_at_email_otp_verify() {
    let Some(h) = harness().await else { return };
    let address = email();
    let user = user_with_email(&h, &address).await;

    let request_id = h
        .state
        .email_otp_service
        .send_otp(&address, None, EmailOtpPurpose::SsoLink)
        .await
        .unwrap();
    let code = h.stub.last_code().expect("the code was mailed");

    for _ in 0..8 {
        let res = post(
            &h,
            "/email/otp/verify",
            json!({ "email": address, "code": code }),
        )
        .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
        assert!(res.json().get("access_token").is_none());
    }
    // Not the lookup by address and not the request id either: the other sign-in-shaped
    // verifiers refuse it too.
    let service = &h.state.email_otp_service;
    for wrong in ALL.iter().filter(|p| **p != EmailOtpPurpose::SsoLink) {
        let err = service
            .verify_otp(&request_id.to_string(), &address, &code, *wrong)
            .await
            .unwrap_err();
        assert!(err.contains("not found"), "{wrong:?}: {err}");
    }
    // It was neither counted nor consumed: the SSO link still verifies it, once.
    assert!(service
        .verify_otp(
            &request_id.to_string(),
            &address,
            &code,
            EmailOtpPurpose::SsoLink
        )
        .await
        .unwrap());
    let _ = h.state.storage.users().delete(user.id).await;
}

/// A sign-in code still signs in at `/email/otp/verify`: the purpose changes nothing for the
/// code the route has always accepted.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_code_still_signs_in() {
    let Some(h) = harness().await else { return };
    let _row = ROW_LOCK.lock().await;
    let address = email();
    let user = user_with_email(&h, &address).await;

    let res = post(&h, "/email/otp/send", json!({ "email": address })).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let code = h.stub.last_code().expect("the code was mailed");
    let res = post(
        &h,
        "/email/otp/verify",
        json!({ "email": address, "code": code }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.json()["access_token"].is_string());
    let _ = h.state.storage.users().delete(user.id).await;
}

/// Each sender stores the purpose that is its own, and only that one is pending for the address.
#[tokio::test(flavor = "multi_thread")]
async fn each_of_the_five_senders_sends_its_own_purpose() {
    let Some(h) = harness().await else { return };
    let _row = ROW_LOCK.lock().await;

    // `sign_in`: POST /email/otp/send.
    let address = email();
    let user = user_with_email(&h, &address).await;
    let res = post(&h, "/email/otp/send", json!({ "email": address })).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(pending_purposes(&h, &address).await, ["sign_in"]);
    let _ = h.state.storage.users().delete(user.id).await;

    // `sign_up`: POST /register/email/start.
    let address = email();
    let res = post(&h, "/register/email/start", json!({ "email": address })).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(pending_purposes(&h, &address).await, ["sign_up"]);

    // `reauth`: POST /account/reauth/otp, a passwordless account with a verified email.
    let address = email();
    let mut user = user_with_email(&h, &address).await;
    user.password_hash = String::new();
    h.state.storage.users().update(&user).await.unwrap();
    h.state
        .storage
        .users()
        .set_password(user.id, &user.password_hash, None, None)
        .await
        .unwrap();
    let (token, _) = session_token(&h.state, &user).await;
    let res = crate::handlers::sign_in_experience::tests::authed(
        &h.app,
        Method::POST,
        "/account/reauth/otp",
        &token,
        Some(&json!({})),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(pending_purposes(&h, &address).await, ["reauth"]);
    let _ = h.state.storage.users().delete(user.id).await;

    // `recovery`: POST /recovery/send for the email rung. The account's email must be old
    // enough to be a rung.
    let address = email();
    let user = user_with_email(&h, &address).await;
    let now = chrono::Utc::now() - chrono::Duration::days(30);
    h.state
        .storage
        .credentials()
        .create(&treato_common::Credential {
            id: Uuid::new_v4(),
            user_id: user.id,
            credential_type: treato_common::CredentialType::Email,
            identifier: address.clone(),
            identifier_normalized: address.clone(),
            is_verified: true,
            verified_at: Some(now),
            is_primary: true,
            metadata: json!({}),
            created_at: now,
            updated_at: now,
            detached_at: None,
        })
        .await
        .unwrap();
    let res = post(&h, "/recovery/initiate", json!({ "identifier": address })).await;
    assert_eq!(res.status, StatusCode::ACCEPTED, "{}", res.text());
    let attempt = res.json()["attempt_id"].as_str().unwrap().to_string();
    let res = post(
        &h,
        "/recovery/send",
        json!({ "attempt_id": attempt, "rung": "email_code" }),
    )
    .await;
    assert_eq!(res.status, StatusCode::ACCEPTED, "{}", res.text());
    assert_eq!(pending_purposes(&h, &address).await, ["recovery"]);
    let _ = h.state.storage.users().delete(user.id).await;

    // `health_sign_in`: Treato Health's challenge for an email destination.
    super::health_sso_tests::with_health_client(&h.state).await;
    let address = email();
    let res = post_health_challenge(&h, &address).await;
    assert_eq!(res.status, StatusCode::ACCEPTED, "{}", res.text());
    assert_eq!(pending_purposes(&h, &address).await, ["health_sign_in"]);
}

async fn post_health_challenge(h: &Harness, destination: &str) -> TestResponse {
    request_json_with(
        &h.app,
        Method::POST,
        "/v1/mobile-auth/otp/challenges",
        &json!({
            "client_id": treato_common::mobile_auth::HEALTH_CLIENT_ID,
            "channel": "email",
            "destination": destination,
            "purpose": "sign_in",
            "redirect_uri": super::health_sso_tests::HEALTH_REDIRECT,
            "code_challenge": "a".repeat(43),
            "code_challenge_method": "S256",
            "state": "b".repeat(22),
        }),
        &[
            (
                "idempotency-key",
                super::health_otp::opaque("idem_").as_str(),
            ),
            (
                "x-installation-id",
                super::health_otp::opaque("inst_").as_str(),
            ),
            ("x-real-ip", crate::test_http::own_ip().as_str()),
        ],
    )
    .await
}

/// A code from one sender does not verify at another: Health's challenge code is not a
/// sign-in code, and a sign-in code is not Health's.
#[tokio::test(flavor = "multi_thread")]
async fn a_code_from_one_sender_does_not_verify_at_another() {
    let Some(h) = harness().await else { return };
    let _row = ROW_LOCK.lock().await;
    super::health_sso_tests::with_health_client(&h.state).await;

    // Health's code at `/email/otp/verify`.
    let address = email();
    let user = user_with_email(&h, &address).await;
    let res = post_health_challenge(&h, &address).await;
    assert_eq!(res.status, StatusCode::ACCEPTED, "{}", res.text());
    let code = h.stub.last_code().expect("the code was mailed");
    let res = post(
        &h,
        "/email/otp/verify",
        json!({ "email": address, "code": code }),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());

    // A sign-in code at Health's challenge: the provider check fails, so no code is issued.
    let id = h
        .state
        .email_otp_service
        .send_otp(&address, None, EmailOtpPurpose::SignIn)
        .await
        .unwrap();
    let sign_in_code = h.stub.last_code().unwrap();
    let err = h
        .state
        .email_otp_service
        .verify_otp(
            &id.to_string(),
            &address,
            &sign_in_code,
            EmailOtpPurpose::HealthSignIn,
        )
        .await
        .unwrap_err();
    assert!(err.contains("not found"), "{err}");
    let _ = h.state.storage.users().delete(user.id).await;
}

/// A code sent to open a setup link does not sign anyone in at `/email/otp/verify` either, and the
/// other purposes refuse it without counting it.
#[tokio::test(flavor = "multi_thread")]
async fn a_setup_link_code_fails_at_email_otp_verify_and_every_other_purpose() {
    let Some(h) = harness().await else { return };
    let address = email();
    let user = user_with_email(&h, &address).await;
    let request_id = h
        .state
        .email_otp_service
        .send_otp(&address, None, EmailOtpPurpose::SetupLink)
        .await
        .unwrap();
    let code = h.stub.last_code().expect("the code was mailed");
    for _ in 0..8 {
        let res = post(
            &h,
            "/email/otp/verify",
            json!({ "email": address, "code": code }),
        )
        .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
        assert!(res.json().get("access_token").is_none());
    }
    let service = &h.state.email_otp_service;
    for wrong in ALL.iter().filter(|p| **p != EmailOtpPurpose::SetupLink) {
        let err = service
            .verify_otp(&request_id.to_string(), &address, &code, *wrong)
            .await
            .unwrap_err();
        assert!(err.contains("not found"), "{wrong:?}: {err}");
    }
    assert!(service
        .verify_otp(
            &request_id.to_string(),
            &address,
            &code,
            EmailOtpPurpose::SetupLink
        )
        .await
        .unwrap());
    let _ = h.state.storage.users().delete(user.id).await;
}
