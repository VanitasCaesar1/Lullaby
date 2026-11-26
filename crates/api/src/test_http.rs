//! HTTP helpers for handler tests: requests against the router from a client address of their
//! own, and the built-in clients registered as boot registers them.

#![cfg(test)]

use axum::body::Body;
use axum::http::{header, Method, Request};
use axum::Router;
use serde_json::Value;
use uuid::Uuid;

use crate::test_support::{send, TestResponse};
use crate::AppState;

/// Register every built-in client the way boot does, and accept their audiences.
pub(crate) async fn with_clients(state: &AppState) {
    crate::register_default_clients(&state.storage, true, false)
        .await
        .expect("register default clients");
    for client in [
        "treato-website",
        "treato-clinic",
        "treato-clinic-desktop",
        "treato-health",
        "treato-mobile",
        "liken",
    ] {
        state.jwt_service.add_expected_audience(client);
    }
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
