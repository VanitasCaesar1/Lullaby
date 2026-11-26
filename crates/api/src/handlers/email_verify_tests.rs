//! Email verification only ever concerns the account's current address.
//!
//! `POST /email/verify/send` refuses a different `email`, and `POST /email/verify/:token` never
//! changes `users.email` nor verifies an address the account no longer has. DB-backed: every
//! test returns at once when `LULLABY_TEST_DATABASE_URL` is unset.

use axum::{http::Method, http::StatusCode, Router};
use lullaby_common::{EmailVerificationToken, User, UserRole};
use serde_json::json;

use crate::handlers::sign_in_experience::tests::{authed, user_with_token};
use crate::test_support::{app_for, request_json, test_database_url, test_state, TestResponse};
use crate::AppState;

const USE_CHANGE_FLOW: &str = "To use a different email address, start from the email change flow";
const LINK_INVALID: &str = "This verification link is invalid or has expired";

struct Env {
    state: AppState,
    app: Router,
    user: User,
    token: String,
}

async fn env() -> Option<Env> {
    test_database_url()?;
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let (user, token) = user_with_token(&state, UserRole::User).await;
    Some(Env {
        state,
        app,
        user,
        token,
    })
}

async fn reload(env: &Env) -> User {
    env.state
        .storage
        .users()
        .get(env.user.id)
        .await
        .expect("get")
        .expect("user exists")
}

async fn issue(env: &Env, email: &str) -> String {
    let token = EmailVerificationToken::new(env.user.id, email);
    env.state
        .storage
        .verification()
        .create_email_verification(&token)
        .await
        .expect("create token");
    token.token
}

async fn verify(env: &Env, token: &str) -> TestResponse {
    request_json(
        &env.app,
        Method::POST,
        &format!("/email/verify/{token}"),
        &json!({}),
    )
    .await
}

async fn cleanup(env: &Env) {
    let _ = env.state.storage.users().delete(env.user.id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn send_refuses_an_email_that_is_not_the_current_one() {
    let Some(env) = env().await else { return };

    let res = authed(
        &env.app,
        Method::POST,
        "/email/verify/send",
        &env.token,
        Some(&json!({"email": "attacker@example.invalid"})),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], USE_CHANGE_FLOW);

    let after = reload(&env).await;
    assert_eq!(after.email, env.user.email);
    assert!(!after.email_verified);

    cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn send_for_the_current_email_works_with_or_without_the_body_field() {
    let Some(env) = env().await else { return };

    for body in [json!({}), json!({"email": env.user.email.clone()})] {
        let res = authed(
            &env.app,
            Method::POST,
            "/email/verify/send",
            &env.token,
            Some(&body),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert_eq!(res.json()["email"], env.user.email);
    }

    cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_for_another_address_is_consumed_and_changes_nothing() {
    let Some(env) = env().await else { return };
    let token = issue(&env, "attacker@example.invalid").await;

    let res = verify(&env, &token).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], LINK_INVALID);

    let after = reload(&env).await;
    assert_eq!(after.email, env.user.email, "users.email must not change");
    assert!(!after.email_verified);

    // Consumed: it cannot be replayed.
    let again = verify(&env, &token).await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);

    cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_for_the_current_address_verifies_it_once() {
    let Some(env) = env().await else { return };
    let token = issue(&env, &env.user.email).await;

    let res = verify(&env, &token).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let after = reload(&env).await;
    assert!(after.email_verified);
    assert_eq!(after.email, env.user.email);

    let again = verify(&env, &token).await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);

    cleanup(&env).await;
}
