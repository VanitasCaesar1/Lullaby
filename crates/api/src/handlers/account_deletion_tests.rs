//! Deleting one's own account: a deletion proof, then `DELETE /account` with it.
//!
//! DB-backed: every test returns at once when `TREATO_TEST_DATABASE_URL` is unset. A password
//! proof stands in for a code (the SMS and email providers are not reachable from tests); all
//! three channels mint the same proof.

use axum::http::{Method, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use treato_auth_core::PasswordService;
use treato_common::{User, UserRole, UserStatus};
use uuid::Uuid;

use super::sign_in_experience::tests::authed;
use crate::middleware::suspension_tests::session_token;
use crate::test_support::{app_for, test_database_url, test_state};
use crate::AppState;

const PASSWORD: &str = "Delete-Me-Password-4711!";

async fn user_with_password(state: &AppState, role: UserRole) -> User {
    let hash = PasswordService::hash_async(PASSWORD.to_string())
        .await
        .unwrap();
    let mut user = User::new(format!("delete-{}@example.invalid", Uuid::new_v4()), hash);
    user.role = role;
    state.storage.users().create(&user).await.unwrap();
    user
}

/// A proof from `/v1/security/deletion-password`.
async fn proof(app: &Router, token: &str) -> String {
    let res = authed(
        app,
        Method::POST,
        "/v1/security/deletion-password",
        token,
        Some(&json!({"scope": "account", "action": "request", "password": PASSWORD})),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body: Value = res.json();
    assert_eq!(body["scope"], "account");
    assert_eq!(body["action"], "request");
    body["proof_token"].as_str().unwrap().to_string()
}

async fn delete(app: &Router, token: &str, proof: &str) -> crate::test_support::TestResponse {
    authed(
        app,
        Method::DELETE,
        "/account",
        token,
        Some(&json!({ "proof_token": proof })),
    )
    .await
}

async fn status(state: &AppState, user: &User) -> UserStatus {
    state
        .storage
        .users()
        .get(user.id)
        .await
        .unwrap()
        .unwrap()
        .status
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_deletes_their_own_account_with_a_proof_once() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = user_with_password(&state, UserRole::User).await;
    let (token, _) = session_token(&state, &user).await;

    // Without a real proof nothing happens.
    let res = delete(&app, &token, "dpr_not-a-proof").await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    assert_eq!(res.json()["error"]["code"], "invalid_grant");
    assert_eq!(status(&state, &user).await, UserStatus::Active);

    let proof = proof(&app, &token).await;
    let res = delete(&app, &token, &proof).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body: Value = res.json();
    let job = body["erasure_job_id"].as_str().unwrap().to_string();
    assert!(body["proof"].is_object(), "{body}");
    assert_eq!(status(&state, &user).await, UserStatus::Deleted);

    // The erasure is the engine's: the same proof the internal route reads back.
    let stored = state
        .storage
        .erasure()
        .executed_for_user(user.id)
        .await
        .unwrap()
        .expect("an executed erasure");
    assert_eq!(stored.job_id.to_string(), job);
    assert_eq!(stored.proof, body["proof"]);

    // The session went with the account: the proof cannot be replayed.
    let again = delete(&app, &token, &proof).await;
    assert_eq!(again.status, StatusCode::UNAUTHORIZED, "{}", again.text());

    let deleted = state
        .storage
        .audit()
        .list_events(&treato_storage::audit::AuditEventFilter {
            target_id: Some(user.id.to_string()),
            key_prefix: Some(treato_common::audit::key::USER_DELETED.to_string()),
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap()
        .events;
    assert_eq!(deleted.len(), 1);
    assert_eq!(
        deleted[0].metadata.as_ref().unwrap()["requested_via"],
        "self"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_account_scope_mints_a_proof() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = user_with_password(&state, UserRole::User).await;
    let (token, _) = session_token(&state, &user).await;
    for (scope, action) in [
        ("health", "request"),
        ("family", "request"),
        ("account", "cancel"),
    ] {
        let res = authed(
            &app,
            Method::POST,
            "/v1/security/deletion-password",
            &token,
            Some(&json!({"scope": scope, "action": action, "password": PASSWORD})),
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{scope} {action}");
        assert_eq!(res.json()["error"]["code"], "invalid_request");
    }
    let _ = state.storage.users().delete(user.id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_deletion_changes_nothing_but_the_spent_proof() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let staff = user_with_password(&state, UserRole::Admin).await;
    let (token, _) = session_token(&state, &staff).await;

    let proof = proof(&app, &token).await;
    let res = delete(&app, &token, &proof).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json()["error"]["code"], "admin_account");
    assert_eq!(status(&state, &staff).await, UserStatus::Active);
    assert!(state
        .storage
        .erasure()
        .executed_for_user(staff.id)
        .await
        .unwrap()
        .is_none());

    // The proof was spent.
    let again = delete(&app, &token, &proof).await;
    assert_eq!(again.status, StatusCode::UNAUTHORIZED, "{}", again.text());
    assert_eq!(again.json()["error"]["code"], "invalid_grant");
    let _ = state.storage.users().delete(staff.id).await;
}
