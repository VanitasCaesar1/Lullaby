//! Accounts nobody proved the address of (security audit 30 Oct 2026). `POST /register` made an
//! email + password account with no code, and password sign-in accepted it, so anyone could
//! hold someone else's address. Now the route is closed unless the server opens it for test
//! accounts on `.invalid`, and a password signs in by an address only once the account proved it.
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`.

use axum::http::{Method, StatusCode};
use lullaby_common::{User, UserRole, UserStatus};
use lullaby_core::PasswordService;
use serde_json::json;

use crate::middleware::suspension_tests::make_user;
use crate::test_support::{app_for, request_json, test_database_url, test_state, test_state_with};

const PASSWORD: &str = "unverified-Test-pass-5521";

#[tokio::test(flavor = "multi_thread")]
async fn register_is_closed_on_a_server_that_did_not_open_it() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    assert!(
        !state.config.security.test_account_register,
        "closed unless configured"
    );
    let app = app_for(state.clone()).await;
    let email = format!("victim-{}@example.com", uuid::Uuid::new_v4().simple());
    let res = request_json(
        &app,
        Method::POST,
        "/register",
        &json!({ "email": email, "password": PASSWORD, "name": "Squatter" }),
    )
    .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    assert!(state
        .storage
        .users()
        .get_by_email(&email)
        .await
        .unwrap()
        .is_none());
}

async fn user_with_password(verified: bool) -> (crate::AppState, User) {
    let state = test_state().await;
    let mut user = make_user(&state, UserStatus::Active, UserRole::User).await;
    user.password_hash = PasswordService::hash_async(PASSWORD.to_string())
        .await
        .unwrap();
    user.email_verified = verified;
    state.storage.users().update(&user).await.unwrap();
    state
        .storage
        .users()
        .set_password(user.id, &user.password_hash, None, None)
        .await
        .unwrap();
    (state, user)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_password_never_signs_in_by_an_unproven_address() {
    if test_database_url().is_none() {
        return;
    }
    let (state, squatted) = user_with_password(false).await;
    let app = app_for(state.clone()).await;

    // Wrong password: the usual refusal, nothing about the address.
    let res = request_json(
        &app,
        Method::POST,
        "/login",
        &json!({ "email": squatted.email, "password": "not-the-password-1" }),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    assert_eq!(res.json()["error"], "invalid_credentials");

    // The right password on an address the account never proved: no tokens.
    let res = request_json(
        &app,
        Method::POST,
        "/login",
        &json!({ "email": squatted.email, "password": PASSWORD }),
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(res.json()["error"], "email_not_verified");
    assert!(res.json().get("access_token").is_none());
    // And no unverified credential row was left behind for the address.
    let row = state
        .storage
        .credentials()
        .find_by_identifier(
            lullaby_common::CredentialType::Email,
            &squatted.email.to_lowercase(),
        )
        .await
        .unwrap();
    assert!(row.is_none(), "{row:?}");

    // A proven address signs in.
    let (state, owner) = user_with_password(true).await;
    let app = app_for(state.clone()).await;
    let res = request_json(
        &app,
        Method::POST,
        "/login",
        &json!({ "email": owner.email, "password": PASSWORD }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    for id in [squatted.id, owner.id] {
        let _ = state.storage.users().delete(id).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_opened_route_creates_only_dot_invalid_test_accounts_that_can_sign_in() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|c| c.security.test_account_register = true).await;
    let app = app_for(state.clone()).await;
    let real = format!("victim-{}@example.com", uuid::Uuid::new_v4().simple());
    let res = request_json(
        &app,
        Method::POST,
        "/register",
        &json!({ "email": real, "password": PASSWORD }),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert!(state
        .storage
        .users()
        .get_by_email(&real)
        .await
        .unwrap()
        .is_none());

    let test = format!("e2e-dr-{}@lullaby.invalid", uuid::Uuid::new_v4().simple());
    let res = request_json(
        &app,
        Method::POST,
        "/register",
        &json!({ "email": test, "password": PASSWORD, "name": "E2E Tester" }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let user = state
        .storage
        .users()
        .get_by_email(&test)
        .await
        .unwrap()
        .unwrap();
    assert!(user.email_verified);
    // The e2e scripts sign in with it.
    let res = request_json(
        &app,
        Method::POST,
        "/login",
        &json!({ "email": test, "password": PASSWORD }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let _ = state.storage.users().delete(user.id).await;
}
