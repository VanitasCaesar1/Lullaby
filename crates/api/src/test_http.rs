//! HTTP helpers for handler tests: requests against the router from a client address of their
//! own, and neutral OAuth client fixtures registered the way boot registers configured clients.

#![cfg(test)]

use axum::body::Body;
use axum::http::{header, Method, Request};
use axum::Router;
use serde_json::Value;
use uuid::Uuid;

use crate::test_support::{send, TestResponse};
use crate::AppState;

/// A confidential, first-party browser app with a server side (BFF): one refresh token per
/// session, secret [`TEST_WEB_SECRET`].
pub(crate) const TEST_WEB_CLIENT: &str = "test-web";
pub(crate) const TEST_WEB_REDIRECT: &str = "https://web.example.invalid/api/auth/callback";
pub(crate) const TEST_WEB_SECRET: &str = "test-web-secret-0123456789abcdef0123";

/// A public, first-party native app: PKCE, native-class sessions, rotating refresh tokens.
pub(crate) const TEST_NATIVE_CLIENT: &str = "test-native";
pub(crate) const TEST_NATIVE_REDIRECT: &str = "test-native://callback";

/// Register the neutral fixtures (`test-web`, `test-native`) through the configured-client
/// bootstrap, as boot would with these `[[clients]]`, and accept every stored client's
/// audience.
pub(crate) async fn with_clients(state: &AppState) {
    let entries: Vec<treato_common::bootstrap_client::BootstrapClient> =
        serde_json::from_value(serde_json::json!([
            {
                "id": TEST_WEB_CLIENT,
                "name": "Test web",
                "type": "confidential",
                "secret_env": "TEST_WEB_CLIENT_SECRET",
                "redirect_uris": [TEST_WEB_REDIRECT],
                "allowed_origins": ["https://web.example.invalid"],
                "scopes": ["openid", "profile", "email", "offline_access"],
                "first_party": true,
                "rotate_refresh_tokens": false
            },
            {
                "id": TEST_NATIVE_CLIENT,
                "name": "Test native",
                "type": "public",
                "native": true,
                "redirect_uris": [TEST_NATIVE_REDIRECT],
                "scopes": ["openid", "profile", "email", "offline_access"],
                "first_party": true
            }
        ]))
        .expect("fixture entries");
    let env = |k: &str| (k == "TEST_WEB_CLIENT_SECRET").then(|| TEST_WEB_SECRET.to_string());
    crate::client_bootstrap::bootstrap_clients(&state.storage, &entries, &env)
        .await
        .expect("register fixture clients");
    crate::client_bootstrap::load_audiences(&state.storage, &state.jwt_service)
        .await
        .expect("load audiences");
}

/// The machine client the backend-only routes (internal erasure, directory, API-key checks,
/// events, sign-in links, step-up) are tested with: confidential, first-party, no redirect URI,
/// holding every backend scope. `secret_hash` is the hashed secret. Tests register it
/// themselves; nothing registers it at boot.
pub(crate) fn backend_client(secret_hash: String) -> treato_common::OAuthClient {
    use crate::middleware;
    treato_common::OAuthClient::new(
        middleware::BACKEND_CLIENT_ID.to_string(),
        "Backend".to_string(),
        Vec::new(),
        vec![
            middleware::SCOPE_INTERNAL_ERASE.to_string(),
            middleware::SCOPE_INTERNAL_READ.to_string(),
            middleware::SCOPE_INTERNAL_STEP_UP.to_string(),
            middleware::SCOPE_DIRECTORY_WRITE.to_string(),
            middleware::SCOPE_PLATFORM_ROLES_DOCTOR_CREATOR.to_string(),
            middleware::SCOPE_PLATFORM_ROLES_ADMIN.to_string(),
            middleware::SCOPE_API_KEYS_VERIFY.to_string(),
            middleware::SCOPE_EVENTS_READ.to_string(),
            middleware::SCOPE_SIGN_IN_LINKS_SEND.to_string(),
        ],
    )
    .as_first_party()
    .with_secret(secret_hash)
}

/// A loopback-stated client address of its own, so tests never share a rate-limit bucket.
pub(crate) fn own_ip() -> String {
    let n = Uuid::new_v4().as_u128();
    format!("198.51.{}.{}", (n >> 8) as u8 % 250, n as u8 % 250 + 1)
}

pub(crate) async fn post_json(app: &Router, uri: &str, body: &Value) -> TestResponse {
    let req = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-real-ip", own_ip())
        .body(Body::from(body.to_string()))
        .unwrap();
    send(app, req).await
}

pub(crate) async fn get_auth(app: &Router, uri: &str, token: &str) -> TestResponse {
    let req = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("x-real-ip", own_ip())
        .body(Body::empty())
        .unwrap();
    send(app, req).await
}

pub(crate) async fn get(app: &Router, uri: &str) -> TestResponse {
    let req = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header("x-real-ip", own_ip())
        .body(Body::empty())
        .unwrap();
    send(app, req).await
}
