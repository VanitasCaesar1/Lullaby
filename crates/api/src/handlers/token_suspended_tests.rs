//! A suspended account must not get a new access token from the refresh grant
//! at `/token`, the path every app uses (nobody calls `/refresh`).
//!
//! Needs `TREATO_TEST_DATABASE_URL`; skipped otherwise.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use chrono::{Duration, Utc};
use treato_auth_core::JwtService;
use treato_common::{OAuthClient, Session, User, UserStatus};

use crate::test_support::{app_for, send, test_database_url, test_state};

#[tokio::test(flavor = "multi_thread")]
async fn suspended_user_cannot_refresh_at_the_token_endpoint() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;

    let mut user = User::new(
        format!("susp-{}@example.invalid", uuid::Uuid::new_v4()),
        String::new(),
    );
    user.status = UserStatus::Active;
    state.storage.users().create(&user).await.unwrap();

    let client_id = format!("susp-client-{}", uuid::Uuid::new_v4().simple());
    state
        .storage
        .clients()
        .upsert(&OAuthClient::new(
            client_id.clone(),
            "Suspension test client".into(),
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

    let body_for = |token: &str| {
        format!(
            "grant_type=refresh_token&refresh_token={}&client_id={client_id}",
            urlencoding::encode(token)
        )
    };
    let post = |body: String| {
        Request::builder()
            .method(Method::POST)
            .uri("/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .expect("valid request")
    };

    // Active: the grant works and rotates the token.
    let ok = send(&app, post(body_for(&refresh))).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    let rotated = ok.json()["refresh_token"]
        .as_str()
        .expect("rotated refresh token")
        .to_string();

    // Suspend, then the fresh refresh token is refused with the middleware's fixed reason.
    let mut suspended = state.storage.users().get(user.id).await.unwrap().unwrap();
    suspended.status = UserStatus::Suspended;
    state
        .storage
        .users()
        .set_status(suspended.id, suspended.status)
        .await
        .unwrap();

    let refused = send(&app, post(body_for(&rotated))).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.text());
    assert_eq!(refused.json()["error"], "account_suspended");

    let _ = state.storage.sessions().delete_all_for_user(user.id).await;
    let _ = state.storage.users().delete(user.id).await;
    let _ = state.storage.clients().delete(&client_id).await;
}
