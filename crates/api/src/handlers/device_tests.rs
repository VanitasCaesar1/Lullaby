//! Device authorization grant (RFC 8628) driven through the HTTP handlers.
//!
//! These need a database (`LULLABY_TEST_DATABASE_URL`); without one they are skipped.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use lullaby_common::{OAuthClient, UserRole};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::sign_in_experience::tests::{authed, user_with_token};
use crate::test_support::{app_for, send, test_database_url, test_state, TestResponse};
use crate::AppState;

const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

struct Env {
    state: AppState,
    app: Router,
    client_id: String,
}

async fn env() -> Option<Env> {
    test_database_url()?;
    let state = test_state().await;
    let client_id = format!("device-client-{}", Uuid::new_v4().simple());
    state
        .storage
        .clients()
        .upsert(&OAuthClient::new(
            client_id.clone(),
            "Device test client".into(),
            vec![],
            vec!["openid".into(), "profile".into()],
        ))
        .await
        .unwrap();
    let app = app_for(state.clone()).await;
    Some(Env {
        state,
        app,
        client_id,
    })
}

async fn form(app: &Router, uri: &str, body: String) -> TestResponse {
    let req = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .expect("valid request");
    send(app, req).await
}

async fn start(env: &Env) -> Value {
    let res = form(
        &env.app,
        "/device/code",
        format!("client_id={}&scope=openid", env.client_id),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    res.json()
}

fn poll_body(env: &Env, device_code: &str) -> String {
    format!(
        "grant_type={}&device_code={device_code}&client_id={}",
        urlencoding::encode(DEVICE_GRANT),
        env.client_id
    )
}

fn payload(jwt: &str) -> Value {
    use base64::Engine;
    let segment = jwt.split('.').nth(1).expect("three-part jwt");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(segment)
        .expect("base64url payload");
    serde_json::from_slice(&bytes).expect("json payload")
}

async fn cleanup(env: &Env, user: Uuid) {
    let _ = env.state.storage.clients().delete(&env.client_id).await;
    let _ = env.state.storage.users().delete(user).await;
}

/// The grant advertised in discovery is redeemed at the standard token
/// endpoint: pending while the user has not approved, tokens once approved,
/// and the code is single use.
#[tokio::test(flavor = "multi_thread")]
async fn device_grant_is_redeemed_at_the_token_endpoint() {
    let Some(env) = env().await else { return };
    let (user, _) = user_with_token(&env.state, UserRole::User).await;
    // Approval needs a token that names a live session.
    let (token, _) = crate::middleware::suspension_tests::session_token(&env.state, &user).await;
    let started = start(&env).await;
    let device_code = started["device_code"].as_str().unwrap().to_string();
    let user_code = started["user_code"].as_str().unwrap().to_string();

    let pending = form(&env.app, "/token", poll_body(&env, &device_code)).await;
    assert_eq!(pending.status, StatusCode::BAD_REQUEST);
    assert_eq!(pending.json()["error"], "authorization_pending");

    let approved = authed(
        &env.app,
        Method::POST,
        "/device/authorize",
        &token,
        Some(&json!({"user_code": user_code, "action": "allow"})),
    )
    .await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.text());

    let issued = form(&env.app, "/token", poll_body(&env, &device_code)).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.text());
    let body = issued.json();
    assert!(body["access_token"].as_str().is_some_and(|t| !t.is_empty()));
    // The token is addressed to the device's client, so read the claims
    // directly instead of going through the first-party audience check.
    let claims = payload(body["access_token"].as_str().unwrap());
    assert_eq!(claims["sub"], user.id.to_string());
    assert_eq!(claims["aud"], json!([env.client_id]));

    let replay = form(&env.app, "/token", poll_body(&env, &device_code)).await;
    assert_eq!(replay.status, StatusCode::BAD_REQUEST);
    assert_eq!(replay.json()["error"], "invalid_grant");

    cleanup(&env, user.id).await;
}

/// A device code belongs to the client that requested it.
#[tokio::test(flavor = "multi_thread")]
async fn device_grant_rejects_another_client_and_missing_fields() {
    let Some(env) = env().await else { return };
    let (user, _) = user_with_token(&env.state, UserRole::User).await;
    let started = start(&env).await;
    let device_code = started["device_code"].as_str().unwrap();

    let other = form(
        &env.app,
        "/token",
        format!(
            "grant_type={}&device_code={device_code}&client_id=someone-else",
            urlencoding::encode(DEVICE_GRANT)
        ),
    )
    .await;
    assert_eq!(other.status, StatusCode::BAD_REQUEST);
    assert_eq!(other.json()["error"], "invalid_grant");

    let missing = form(
        &env.app,
        "/token",
        format!("grant_type={}", urlencoding::encode(DEVICE_GRANT)),
    )
    .await;
    assert_eq!(missing.status, StatusCode::BAD_REQUEST);
    assert_eq!(missing.json()["error"], "invalid_request");

    // The dedicated endpoint still works for existing clients.
    let legacy = form(&env.app, "/device/token", poll_body(&env, device_code)).await;
    assert_eq!(legacy.status, StatusCode::BAD_REQUEST);
    assert_eq!(legacy.json()["error"], "authorization_pending");

    cleanup(&env, user.id).await;
}
