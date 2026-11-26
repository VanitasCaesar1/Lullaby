//! A suspended account gets no new tokens from phone OTP verify (`/otp/verify`,
//! `/phone/otp/verify`) or from `/refresh`: the same `403 account_suspended` the auth
//! middleware answers with.
//!
//! DB-backed: every test returns at once when `TREATO_TEST_DATABASE_URL` is unset. The OTP
//! routes need the SMS provider to accept a code, so their account resolution (which decides
//! who is signed in) is tested directly.

use axum::http::{HeaderMap, Method, StatusCode};
use serde_json::json;
use treato_auth_core::JwtService;
use treato_common::{Credential, CredentialType, Session, User, UserStatus};
use uuid::Uuid;

use super::{otp::resolve_or_create_user, phone::resolve_phone_user, ACCOUNT_SUSPENDED};
use crate::test_support::{app_for, request_json, test_database_url, test_state};
use crate::AppState;

fn unique_phone() -> String {
    format!("+9196{:08}", Uuid::new_v4().as_u128() % 100_000_000)
}

async fn make_user(state: &AppState, status: UserStatus, phone: Option<&str>) -> User {
    let mut user = User::new(
        format!("susp-{}@example.invalid", Uuid::new_v4()),
        String::new(),
    );
    user.status = status;
    user.phone = phone.map(str::to_string);
    user.phone_verified = phone.is_some();
    state.storage.users().create(&user).await.unwrap();
    user
}

async fn add_phone_credential(state: &AppState, user: &User, phone: &str) {
    let now = chrono::Utc::now();
    state
        .storage
        .credentials()
        .create(&Credential {
            id: Uuid::new_v4(),
            user_id: user.id,
            credential_type: CredentialType::Phone,
            identifier: phone.to_string(),
            identifier_normalized: phone.to_string(),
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
}

/// A live (non-revoked, unexpired) session of `user` and the refresh token that opens it.
async fn session_with_refresh_token(state: &AppState, user: &User) -> String {
    let refresh_token = state.jwt_service.create_refresh_token();
    let session = Session::new(
        user.id,
        JwtService::hash_refresh_token(&refresh_token),
        chrono::Utc::now() + chrono::Duration::hours(1),
    );
    state.storage.sessions().create(&session).await.unwrap();
    refresh_token
}

#[tokio::test(flavor = "multi_thread")]
async fn refresh_refuses_a_suspended_account_and_still_serves_an_active_one() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;

    let active = make_user(&state, UserStatus::Active, None).await;
    let token = session_with_refresh_token(&state, &active).await;
    let res = request_json(
        &app,
        Method::POST,
        "/refresh",
        &json!({ "refresh_token": token }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "control: {}", res.text());

    let suspended = make_user(&state, UserStatus::Suspended, None).await;
    let token = session_with_refresh_token(&state, &suspended).await;
    let res = request_json(
        &app,
        Method::POST,
        "/refresh",
        &json!({ "refresh_token": token }),
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(res.json()["error"], ACCOUNT_SUSPENDED);
    assert!(res.json().get("access_token").is_none());

    for u in [&active, &suspended] {
        state.storage.users().delete(u.id).await.unwrap();
    }
}

/// Both OTP verify handlers resolve the account through these; run the same cases on each.
async fn assert_resolution_refuses_suspended<F, Fut>(resolve: F)
where
    F: Fn(AppState, String) -> Fut,
    Fut: std::future::Future<Output = Result<(User, bool), (StatusCode, String)>>,
{
    let state = test_state().await;

    // Credential path.
    let phone = unique_phone();
    let user = make_user(&state, UserStatus::Suspended, Some(&phone)).await;
    add_phone_credential(&state, &user, &phone).await;
    let err = resolve(state.clone(), phone).await.unwrap_err();
    assert_eq!(err, (StatusCode::FORBIDDEN, ACCOUNT_SUSPENDED.to_string()));

    // Legacy users.phone path (no credential row).
    let legacy_phone = unique_phone();
    let legacy = make_user(&state, UserStatus::Suspended, Some(&legacy_phone)).await;
    let err = resolve(state.clone(), legacy_phone).await.unwrap_err();
    assert_eq!(err, (StatusCode::FORBIDDEN, ACCOUNT_SUSPENDED.to_string()));

    // Control: an active account resolves.
    let ok_phone = unique_phone();
    let active = make_user(&state, UserStatus::Active, Some(&ok_phone)).await;
    add_phone_credential(&state, &active, &ok_phone).await;
    let (found, is_new) = resolve(state.clone(), ok_phone).await.unwrap();
    assert_eq!(found.id, active.id);
    assert!(!is_new);

    for u in [&user, &legacy, &active] {
        state.storage.users().delete(u.id).await.unwrap();
    }
}

fn flatten(
    r: Result<(User, bool), (StatusCode, axum::Json<super::register::ErrorResponse>)>,
) -> Result<(User, bool), (StatusCode, String)> {
    r.map_err(|(status, body)| (status, body.0.error))
}

#[tokio::test(flavor = "multi_thread")]
async fn unified_otp_verify_resolution_refuses_a_suspended_account() {
    if test_database_url().is_none() {
        return;
    }
    assert_resolution_refuses_suspended(|state, phone| async move {
        flatten(resolve_or_create_user(&state, &phone, &phone, &HeaderMap::new()).await)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn phone_otp_verify_resolution_refuses_a_suspended_account() {
    if test_database_url().is_none() {
        return;
    }
    assert_resolution_refuses_suspended(|state, phone| async move {
        flatten(resolve_phone_user(&state, &HeaderMap::new(), &phone).await)
    })
    .await;
}
