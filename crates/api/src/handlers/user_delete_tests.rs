//! `DELETE /admin/users/:id` for an account that took part in an impersonation (migration 059):
//! it used to answer 500 because `impersonation_sessions` pointed at `users(id)` with no
//! ON DELETE. Now the user is deleted and the impersonation history stays, by id.
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`.

use axum::http::{Method, StatusCode};
use chrono::{Duration, Utc};
use lullaby_common::{ImpersonationLog, UserRole};
use uuid::Uuid;

use crate::handlers::sign_in_experience::tests::{authed, user_with_token};
use crate::test_support::{app_for, test_database_url, test_state};

#[tokio::test(flavor = "multi_thread")]
async fn deleting_a_user_who_was_impersonated_succeeds_and_keeps_the_history() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let (super_admin, token) = user_with_token(&state, UserRole::SuperAdmin).await;
    let (support, _) = user_with_token(&state, UserRole::Admin).await;
    let (target, _) = user_with_token(&state, UserRole::User).await;
    let session = Uuid::new_v4();
    state
        .storage
        .lockout()
        .create_impersonation_session(&ImpersonationLog {
            id: session,
            admin_id: support.id,
            target_user_id: target.id,
            reason: Some("reproducing a reported sign-in problem".to_string()),
            started_at: Utc::now(),
            expires_at: Utc::now() + Duration::minutes(30),
            ip_address: Some("203.0.113.9".to_string()),
            user_agent: Some("test".to_string()),
            ended_at: None,
            end_reason: None,
            access_token_jti: Some(Uuid::new_v4()),
        })
        .await
        .unwrap();

    let res = authed(
        &app,
        Method::DELETE,
        &format!("/admin/users/{}", target.id),
        &token,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(state
        .storage
        .users()
        .get(target.id)
        .await
        .unwrap()
        .is_none());

    // The same for the administrator who impersonated.
    let res = authed(
        &app,
        Method::DELETE,
        &format!("/admin/users/{}", support.id),
        &token,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    // The row says who impersonated whom, and that it ended with the account.
    let logs = state
        .storage
        .lockout()
        .get_impersonation_logs_with_emails(500)
        .await
        .unwrap();
    let row = logs.iter().find(|r| r.log.id == session).unwrap();
    assert_eq!(row.log.admin_id, support.id);
    assert_eq!(row.log.target_user_id, target.id);
    assert!(row.log.ended_at.is_some());
    assert_eq!(row.log.end_reason.as_deref(), Some("account_deleted"));

    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    let _ = sqlx::query("DELETE FROM impersonation_sessions WHERE id = $1")
        .bind(session)
        .execute(&pool)
        .await;
    let _ = state.storage.users().delete(super_admin.id).await;
}
