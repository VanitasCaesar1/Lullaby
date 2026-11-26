//! An access token names an email address only once the account proved it (audit 30 Oct 2026,
//! "unverified email grants admin"): the operator's backend granted admin to a token whose `email` matched
//! `admin_staff`, and an account could hold any address unverified. The refresh grant at `/token`
//! is the path every app takes.
//!
//! Needs `LULLABY_TEST_DATABASE_URL`; skipped otherwise.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use chrono::{Duration, Utc};
use lullaby_common::{OAuthClient, Session, User};
use lullaby_core::JwtService;

use crate::test_support::{app_for, send, test_database_url, test_state};

/// The claims of a JWT, read without checking its signature (the test only looks).
fn payload(token: &str) -> serde_json::Value {
    let part = token.split('.').nth(1).expect("a JWT");
    let bytes =
        base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, part).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_carries_the_email_only_once_it_is_verified() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let email = format!("squat-{}@example.invalid", uuid::Uuid::new_v4().simple());
    let user = User::new(email.clone(), String::new());
    assert!(!user.email_verified);
    state.storage.users().create(&user).await.unwrap();

    let client_id = format!("email-claim-{}", uuid::Uuid::new_v4().simple());
    state
        .storage
        .clients()
        .upsert(&OAuthClient::new(
            client_id.clone(),
            "Email claim test client".into(),
            vec![],
            vec!["openid".into()],
        ))
        .await
        .unwrap();
    let refresh = state.jwt_service.create_refresh_token();
    let mut session = Session::new(
        user.id,
        JwtService::hash_refresh_token(&refresh),
        Utc::now() + Duration::days(1),
    );
    session.client_id = Some(client_id.clone());
    state.storage.sessions().create(&session).await.unwrap();

    let grant = |token: &str| {
        Request::builder()
            .method(Method::POST)
            .uri("/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=refresh_token&refresh_token={}&client_id={client_id}",
                urlencoding::encode(token)
            )))
            .expect("valid request")
    };

    // Unverified: no `email` claim at all.
    let res = send(&app, grant(&refresh)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    let claims = payload(body["access_token"].as_str().unwrap());
    assert!(
        claims.get("email").is_none(),
        "an unverified address is never asserted: {claims}"
    );
    assert!(claims.get("email_verified").is_none(), "{claims}");

    // Verified: the claim is there.
    let mut verified = state.storage.users().get(user.id).await.unwrap().unwrap();
    verified.email_verified = true;
    state.storage.users().update(&verified).await.unwrap();
    let next = body["refresh_token"].as_str().unwrap().to_string();
    let res = send(&app, grant(&next)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let claims = payload(res.json()["access_token"].as_str().unwrap());
    assert_eq!(claims["email"], email.as_str());
    assert_eq!(
        claims["email_verified"], true,
        "a gateway can tell it from an old token"
    );

    let _ = state.storage.clients().delete(&client_id).await;
    let _ = state.storage.users().delete(user.id).await;
}
