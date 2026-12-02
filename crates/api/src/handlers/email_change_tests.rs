//! E-mail change for a passwordless account: the re-auth code goes to its verified e-mail
//! (preferred) or phone, never to a "Google/Apple" dead end.
//!
//! DB-backed and Redis-backed: each test returns at once (and says so) without
//! `LULLABY_TEST_DATABASE_URL` or a Redis (`LULLABY_TEST_REDIS_URL` or `redis-server`). Mail goes to
//! a local stand-in for the Resend API (`reauth::test_helpers::MailStub`).

use axum::http::{Method, StatusCode};
use lullaby_common::User;
use lullaby_core::EmailOtpPurpose;
use serde_json::json;
use uuid::Uuid;

use super::reauth::test_helpers::{mail_state, MailStub};
use super::sign_in_experience::tests::authed;
use crate::middleware::suspension_tests::session_token;
use crate::test_support::{app_for, test_database_url, test_redis, TestResponse};
use crate::AppState;

const OTP_URI: &str = "/account/email/change/otp";
const CHANGE_URI: &str = "/account/email/change";

/// A passwordless user. `email_verified`, and a phone `Some((number, verified))`.
async fn passwordless(state: &AppState, email_verified: bool, phone: Option<(&str, bool)>) -> User {
    let mut user = User::new(
        format!("emailchange-{}@example.invalid", Uuid::new_v4()),
        String::new(),
    );
    user.email_verified = email_verified;
    user.phone = phone.map(|(p, _)| p.to_string());
    user.phone_verified = phone.is_some_and(|(_, v)| v);
    state.storage.users().create(&user).await.unwrap();
    user
}

async fn post(app: &axum::Router, uri: &str, token: &str, body: serde_json::Value) -> TestResponse {
    authed(app, Method::POST, uri, token, Some(&body)).await
}

/// Mails the stub has seen that are addressed to `address`.
fn mails_to(stub: &MailStub, address: &str) -> usize {
    stub.sent().iter().filter(|b| b.contains(address)).count()
}

fn new_address() -> String {
    format!("new-{}@example.invalid", Uuid::new_v4())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_passwordless_account_without_a_phone_changes_its_email_with_a_code_to_its_current_email()
{
    if test_database_url().is_none() {
        eprintln!("skipped: no LULLABY_TEST_DATABASE_URL");
        return;
    }
    let Some(redis) = test_redis().await else {
        eprintln!("skipped: no Redis (LULLABY_TEST_REDIS_URL or redis-server)");
        return;
    };
    let stub = MailStub::start().await;
    let state = mail_state(&stub, &redis).await;
    let app = app_for(state.clone()).await;
    let user = passwordless(&state, true, None).await;
    let (token, _) = session_token(&state, &user).await;

    // The code goes to the CURRENT address, one mail.
    let res = post(&app, OTP_URI, &token, json!({})).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["channel"], "email");
    let hint = body["phone_hint"].as_str().unwrap();
    assert_eq!(hint, body["destination_hint"].as_str().unwrap());
    assert!(
        hint.contains("@example.invalid") && hint.contains("••••"),
        "{hint}"
    );
    assert!(!hint.contains("emailchange-"), "the local part is masked");
    assert_eq!(mails_to(&stub, &user.email), 1);
    let request_id = body["request_id"].as_str().unwrap().to_string();
    let code = stub.last_code().expect("the code was mailed");

    // Without the code, or with a wrong one, nothing is sent to the new address.
    let new = new_address();
    let res = post(&app, CHANGE_URI, &token, json!({ "new_email": new })).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    let wrong = if code == "000000" { "000001" } else { "000000" };
    let res = post(
        &app,
        CHANGE_URI,
        &token,
        json!({ "new_email": new, "request_id": request_id, "otp": wrong }),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    assert_eq!(mails_to(&stub, &new), 0);

    // The right code: the confirmation link goes to the new address.
    let res = post(
        &app,
        CHANGE_URI,
        &token,
        json!({ "new_email": new, "request_id": request_id, "otp": code }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(mails_to(&stub, &new), 1);

    // Single use: the same code does not start a second change.
    let again = post(
        &app,
        CHANGE_URI,
        &token,
        json!({ "new_email": new_address(), "request_id": request_id, "otp": code }),
    )
    .await;
    assert_eq!(again.status, StatusCode::UNAUTHORIZED, "{}", again.text());

    state.storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_code_or_another_accounts_code_cannot_be_replayed_to_change_an_email() {
    if test_database_url().is_none() {
        eprintln!("skipped: no LULLABY_TEST_DATABASE_URL");
        return;
    }
    let Some(redis) = test_redis().await else {
        eprintln!("skipped: no Redis (LULLABY_TEST_REDIS_URL or redis-server)");
        return;
    };
    let stub = MailStub::start().await;
    let state = mail_state(&stub, &redis).await;
    let app = app_for(state.clone()).await;
    let user = passwordless(&state, true, None).await;
    let other = passwordless(&state, true, None).await;
    let (token, _) = session_token(&state, &user).await;
    let (other_token, _) = session_token(&state, &other).await;

    // A genuine sign-in code for this very address.
    let sign_in_id = state
        .email_otp_service
        .send_otp(&user.email, None, EmailOtpPurpose::SignIn)
        .await
        .unwrap();
    let sign_in_code = stub.last_code().unwrap();
    let res = post(
        &app,
        CHANGE_URI,
        &token,
        json!({ "new_email": new_address(), "request_id": sign_in_id.to_string(), "otp": sign_in_code }),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());

    // A genuine change code issued to `other`, presented by `user`.
    let res = post(&app, OTP_URI, &other_token, json!({})).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let other_id = res.json()["request_id"].as_str().unwrap().to_string();
    let other_code = stub.last_code().unwrap();
    let res = post(
        &app,
        CHANGE_URI,
        &token,
        json!({ "new_email": new_address(), "request_id": other_id, "otp": other_code }),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());

    state.storage.users().delete(user.id).await.unwrap();
    state.storage.users().delete(other.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_account_with_both_a_verified_email_and_phone_gets_the_code_by_email() {
    if test_database_url().is_none() {
        eprintln!("skipped: no LULLABY_TEST_DATABASE_URL");
        return;
    }
    let Some(redis) = test_redis().await else {
        eprintln!("skipped: no Redis (LULLABY_TEST_REDIS_URL or redis-server)");
        return;
    };
    let stub = MailStub::start().await;
    let state = mail_state(&stub, &redis).await;
    let app = app_for(state.clone()).await;
    let phone = format!("+9198{:08}", Uuid::new_v4().as_u128() % 100_000_000);
    let user = passwordless(&state, true, Some((&phone, true))).await;
    let (token, _) = session_token(&state, &user).await;

    let res = post(&app, OTP_URI, &token, json!({})).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["channel"], "email");
    assert_eq!(mails_to(&stub, &user.email), 1);

    state.storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_account_with_nothing_to_prove_with_is_told_what_to_do_without_naming_google_or_apple() {
    if test_database_url().is_none() {
        eprintln!("skipped: no LULLABY_TEST_DATABASE_URL");
        return;
    }
    let Some(redis) = test_redis().await else {
        eprintln!("skipped: no Redis (LULLABY_TEST_REDIS_URL or redis-server)");
        return;
    };
    let stub = MailStub::start().await;
    let state = mail_state(&stub, &redis).await;
    let app = app_for(state.clone()).await;
    // Unverified email, unverified phone, no password.
    let phone = format!("+9198{:08}", Uuid::new_v4().as_u128() % 100_000_000);
    let user = passwordless(&state, false, Some((&phone, false))).await;
    let (token, _) = session_token(&state, &user).await;

    for (uri, body) in [
        (OTP_URI, json!({})),
        (CHANGE_URI, json!({ "new_email": new_address() })),
    ] {
        let res = post(&app, uri, &token, body).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{uri}: {}", res.text());
        assert_eq!(res.json()["error"], "reauth_unavailable", "{uri}");
        let message = res.json()["message"].as_str().unwrap().to_string();
        assert!(message.contains("Set a password"), "{message}");
        let lower = message.to_lowercase();
        assert!(
            !lower.contains("google") && !lower.contains("apple"),
            "{message}"
        );
    }
    assert!(stub.sent().is_empty());
    state.storage.users().delete(user.id).await.unwrap();
}
