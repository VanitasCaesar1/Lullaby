//! `POST /phone/password`: first password of a passwordless account only, behind re-auth.
//!
//! DB-backed: every test returns at once when `LULLABY_TEST_DATABASE_URL` is unset. The phone
//! OTP success path needs the SMS provider, so the post-proof steps are tested through
//! `commit_first_password` and the proof checks through the HTTP route.

use axum::http::{Method, StatusCode};
use lullaby_common::{AuditAction, Session, User};
use lullaby_core::PasswordService;
use serde_json::json;
use uuid::Uuid;

use super::phone::{commit_first_password, PASSWORD_ALREADY_SET};
use super::sign_in_experience::tests::authed;
use crate::middleware::suspension_tests::session_token;
use crate::test_support::{app_for, test_database_url, test_state};
use crate::AppState;

const STRONG: &str = "Correct-Horse-Battery-4711!";

fn unique_phone() -> String {
    format!("+9198{:08}", Uuid::new_v4().as_u128() % 100_000_000)
}

/// A stored user; `password` set or not, phone verified or not.
async fn make_user(state: &AppState, password: Option<&str>, phone_verified: bool) -> User {
    let hash = match password {
        Some(p) => PasswordService::hash_async(p.to_string()).await.unwrap(),
        None => String::new(),
    };
    let mut user = User::new(format!("pwtest-{}@example.invalid", Uuid::new_v4()), hash);
    user.phone = Some(unique_phone());
    user.phone_verified = phone_verified;
    state.storage.users().create(&user).await.unwrap();
    user
}

async fn extra_session(state: &AppState, user: &User) -> Uuid {
    let session = Session::new(
        user.id,
        format!("hash-{}", Uuid::new_v4()),
        chrono::Utc::now() + chrono::Duration::hours(1),
    );
    state.storage.sessions().create(&session).await.unwrap();
    session.id
}

async fn stored(state: &AppState, id: Uuid) -> User {
    state.storage.users().get(id).await.unwrap().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_account_with_a_password_gets_409_and_keeps_it() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, Some("Old-Password-1234!"), true).await;
    let before = stored(&state, user.id).await.password_hash;
    let (token, _) = session_token(&state, &user).await;

    let res = authed(
        &app,
        Method::POST,
        "/phone/password",
        &token,
        Some(&json!({ "password": STRONG })),
    )
    .await;

    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json()["error"], "password_already_set");
    assert_eq!(res.json()["message"], PASSWORD_ALREADY_SET);
    assert_eq!(stored(&state, user.id).await.password_hash, before);
    state.storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bearer_token_alone_cannot_set_the_first_password() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, None, true).await;
    let (token, _) = session_token(&state, &user).await;

    // No proof.
    let res = authed(
        &app,
        Method::POST,
        "/phone/password",
        &token,
        Some(&json!({ "password": STRONG })),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], super::reauth::REAUTH_REQUIRED);

    // A request id nobody issued.
    let res = authed(
        &app,
        Method::POST,
        "/phone/password",
        &token,
        Some(&json!({
            "password": STRONG,
            "request_id": Uuid::new_v4().to_string(),
            "otp": "123456",
        })),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    assert_eq!(res.json()["error"], super::reauth::REAUTH_FAILED);

    assert!(!stored(&state, user.id).await.has_password());
    state.storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_code_issued_to_another_user_is_refused() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let victim = make_user(&state, None, true).await;
    let attacker = make_user(&state, None, true).await;
    let (token, _) = session_token(&state, &attacker).await;

    // A binding that exists, but for the victim.
    let request_id = Uuid::new_v4().to_string();
    let binding = json!({
        "user_id": victim.id,
        "channel": "sms",
        "destination": victim.phone,
        "request_id": request_id,
    });
    state
        .storage
        .sessions()
        .store_temp(
            &format!("reauth_otp:{request_id}"),
            &binding.to_string(),
            60,
        )
        .await
        .unwrap();

    let res = authed(
        &app,
        Method::POST,
        "/phone/password",
        &token,
        Some(&json!({ "password": STRONG, "request_id": request_id, "otp": "123456" })),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    assert!(!stored(&state, attacker.id).await.has_password());

    let _ = state
        .storage
        .sessions()
        .delete_temp(&format!("reauth_otp:{request_id}"))
        .await;
    state.storage.users().delete(victim.id).await.unwrap();
    state.storage.users().delete(attacker.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_passwordless_account_without_a_verified_phone_has_no_way_to_prove() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, None, false).await;
    let (token, _) = session_token(&state, &user).await;

    let res = authed(
        &app,
        Method::POST,
        "/phone/password",
        &token,
        Some(&json!({ "password": STRONG })),
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert!(!stored(&state, user.id).await.has_password());
    state.storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn setting_the_first_password_audits_stamps_and_ends_other_sessions() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let user = make_user(&state, None, true).await;
    let (_, keep) = session_token(&state, &user).await;
    let other = extra_session(&state, &user).await;

    let warnings = commit_first_password(&state, user.clone(), STRONG, Some(keep))
        .await
        .unwrap();
    assert!(warnings.is_empty());

    let after = stored(&state, user.id).await;
    assert!(after.has_password());
    assert!(after.password_changed_at.is_some());
    assert!(
        PasswordService::verify_async(STRONG.to_string(), after.password_hash.clone())
            .await
            .unwrap()
    );

    let sessions = state.storage.sessions();
    assert!(!sessions.get(keep).await.unwrap().unwrap().is_revoked);
    assert!(sessions.get(other).await.unwrap().unwrap().is_revoked);

    let logs = state
        .storage
        .audit()
        .get_user_audit_logs(user.id, 20)
        .await
        .unwrap();
    assert!(logs
        .iter()
        .any(|l| l.action == AuditAction::PasswordChanged));
    state.storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_weak_first_password_is_refused_and_nothing_changes() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let user = make_user(&state, None, true).await;

    let err = commit_first_password(&state, user.clone(), "short", None)
        .await
        .unwrap_err();
    assert_eq!(err.status(), StatusCode::BAD_REQUEST);
    assert!(!stored(&state, user.id).await.has_password());
    state.storage.users().delete(user.id).await.unwrap();
}
