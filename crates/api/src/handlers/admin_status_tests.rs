//! `POST /admin/users/bulk-status`: one proof for up to 100 accounts, `check_target` per
//! account, per-account results and one audit event per account changed.
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::{Duration, Utc};
use lullaby_common::{User, UserRole, UserStatus};
use lullaby_core::JwtService;
use serde_json::{json, Value};
use uuid::Uuid;

use super::console_guard::{ConsolePurpose, STEP_UP_HEADER, STEP_UP_MESSAGE, STEP_UP_REQUIRED};
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::test_support::{app_for, send, test_database_url, test_state_with, TestResponse};
use crate::AppState;

async fn guarded() -> (AppState, Router) {
    let state = test_state_with(|c| c.security.console_step_up_required = true).await;
    let app = app_for(state.clone()).await;
    (state, app)
}

async fn mint(state: &AppState, user: &User, session: Uuid, purpose: ConsolePurpose) -> String {
    let proof = format!("spt_{}", Uuid::new_v4());
    state
        .storage
        .step_up_proofs()
        .insert_step_up_proof(
            &JwtService::hash_refresh_token(&proof),
            user.id,
            session,
            purpose.as_str(),
            Utc::now() + Duration::seconds(300),
        )
        .await
        .unwrap();
    proof
}

pub(super) async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    token: &str,
    proof: Option<&str>,
    body: Option<Value>,
) -> TestResponse {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    if let Some(proof) = proof {
        builder = builder.header(STEP_UP_HEADER, proof);
    }
    let body = match body {
        Some(b) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(b.to_string())
        }
        None => Body::empty(),
    };
    send(app, builder.body(body).unwrap()).await
}

async fn status_of(state: &AppState, id: Uuid) -> UserStatus {
    state.storage.users().get(id).await.unwrap().unwrap().status
}

/// An Admin suspends three ordinary accounts with one proof; another Admin, themself and an
/// unknown id are refused per account; the request is audited per account changed.
#[tokio::test(flavor = "multi_thread")]
async fn one_proof_suspends_many_and_each_account_is_checked_and_audited() {
    if test_database_url().is_none() {
        return;
    }
    let (state, app) = guarded().await;
    let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    let (token, session) = session_token(&state, &admin).await;
    let mut users = Vec::new();
    for _ in 0..3 {
        users.push(make_user(&state, UserStatus::Active, UserRole::User).await);
    }
    let other_admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    let unknown = Uuid::new_v4();
    let mut ids: Vec<Uuid> = users.iter().map(|u| u.id).collect();
    ids.extend([other_admin.id, admin.id, unknown, users[0].id]);
    let body = json!({ "user_ids": ids, "status": "suspended", "reason": "bulk test" });

    // No proof: nothing happens.
    let res = call(
        &app,
        Method::POST,
        "/admin/users/bulk-status",
        &token,
        None,
        Some(body.clone()),
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert_eq!(
        res.json(),
        json!({ "error": STEP_UP_REQUIRED, "message": STEP_UP_MESSAGE })
    );
    assert_eq!(status_of(&state, users[0].id).await, UserStatus::Active);

    let proof = mint(&state, &admin, session, ConsolePurpose::UserBan).await;
    let res = call(
        &app,
        Method::POST,
        "/admin/users/bulk-status",
        &token,
        Some(&proof),
        Some(body),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let out = res.json();
    assert_eq!(out["status"], "suspended");
    assert_eq!(out["updated"], 3);
    assert_eq!(out["failed"], 3);
    let results = out["results"].as_array().unwrap();
    assert_eq!(results.len(), 6, "the repeated id counts once: {out}");
    let error_of = |id: Uuid| {
        results
            .iter()
            .find(|r| r["user_id"] == id.to_string())
            .map(|r| r["error"].clone())
            .unwrap()
    };
    for u in &users {
        assert_eq!(error_of(u.id), Value::Null);
        assert_eq!(status_of(&state, u.id).await, UserStatus::Suspended);
    }
    assert_eq!(error_of(other_admin.id), "super_admin_required");
    assert_eq!(error_of(admin.id), "own_account");
    assert_eq!(error_of(unknown), "not_found");
    assert_eq!(status_of(&state, other_admin.id).await, UserStatus::Active);

    // One suspension event per account changed.
    for u in &users {
        let events = state
            .storage
            .audit()
            .list_events(&lullaby_storage::audit::AuditEventFilter {
                target_id: Some(u.id.to_string()),
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap()
            .events;
        let n = events
            .iter()
            .filter(|e| e.key == lullaby_common::audit::key::USER_SUSPENDED)
            .count();
        assert_eq!(n, 1, "one suspension event for {}", u.id);
    }

    // Reactivating needs no proof.
    let res = call(
        &app,
        Method::POST,
        "/admin/users/bulk-status",
        &token,
        None,
        Some(json!({ "user_ids": [users[0].id], "status": "active" })),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(status_of(&state, users[0].id).await, UserStatus::Active);

    for id in users.iter().map(|u| u.id).chain([other_admin.id, admin.id]) {
        let _ = state.storage.users().delete(id).await;
    }
}

/// The body is checked before a proof is spent: an unknown status, no ids, more than 100, or a
/// suspension without a reason is `400`, and the proof still works afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn a_bad_bulk_request_is_400_and_spends_no_proof() {
    if test_database_url().is_none() {
        return;
    }
    let (state, app) = guarded().await;
    let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    let (token, session) = session_token(&state, &admin).await;
    let target = make_user(&state, UserStatus::Active, UserRole::User).await;
    let proof = mint(&state, &admin, session, ConsolePurpose::UserBan).await;
    let too_many: Vec<Uuid> = (0..101).map(|_| Uuid::new_v4()).collect();
    for bad in [
        json!({ "user_ids": [target.id], "status": "banished", "reason": "x" }),
        json!({ "user_ids": [], "status": "suspended", "reason": "x" }),
        json!({ "user_ids": too_many, "status": "suspended", "reason": "x" }),
        json!({ "user_ids": [target.id], "status": "suspended" }),
        json!({ "user_ids": [target.id], "status": "suspended", "reason": "x".repeat(501) }),
    ] {
        let res = call(
            &app,
            Method::POST,
            "/admin/users/bulk-status",
            &token,
            Some(&proof),
            Some(bad.clone()),
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{bad}: {}", res.text());
    }
    let res = call(
        &app,
        Method::POST,
        "/admin/users/bulk-status",
        &token,
        Some(&proof),
        Some(json!({ "user_ids": [target.id], "status": "suspended", "reason": "ok" })),
    )
    .await;
    assert_eq!(
        res.status,
        StatusCode::OK,
        "the proof is unspent: {}",
        res.text()
    );
    assert_eq!(res.json()["updated"], 1);
    for id in [admin.id, target.id] {
        let _ = state.storage.users().delete(id).await;
    }
}

/// `PUT /admin/users/:id/status`: an Admin cannot suspend another Admin; a super admin can.
#[tokio::test(flavor = "multi_thread")]
async fn an_admin_cannot_suspend_another_admin_but_a_super_admin_can() {
    if test_database_url().is_none() {
        return;
    }
    let (state, app) = guarded().await;
    let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    let (token, session) = session_token(&state, &admin).await;
    let owner = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
    let (owner_token, owner_session) = session_token(&state, &owner).await;
    let other = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    let uri = format!("/admin/users/{}/status", other.id);
    let body = json!({ "status": "suspended", "reason": "admin-on-admin test" });

    let proof = mint(&state, &admin, session, ConsolePurpose::UserBan).await;
    let res = call(
        &app,
        Method::PUT,
        &uri,
        &token,
        Some(&proof),
        Some(body.clone()),
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(status_of(&state, other.id).await, UserStatus::Active);

    let proof = mint(&state, &owner, owner_session, ConsolePurpose::UserBan).await;
    let res = call(
        &app,
        Method::PUT,
        &uri,
        &owner_token,
        Some(&proof),
        Some(body),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(status_of(&state, other.id).await, UserStatus::Suspended);

    for id in [admin.id, owner.id, other.id] {
        let _ = state.storage.users().delete(id).await;
    }
}

async fn revoke_events(state: &AppState, session: Uuid) -> usize {
    state
        .storage
        .audit()
        .list_events(&lullaby_storage::audit::AuditEventFilter {
            target_id: Some(session.to_string()),
            limit: 50,
            ..Default::default()
        })
        .await
        .unwrap()
        .events
        .len()
}

/// `DELETE /admin/sessions/:id`: an unknown id is 404 and audits nothing; an Admin cannot end
/// another administrator's session; an ordinary user's session ends and is audited once.
#[tokio::test(flavor = "multi_thread")]
async fn revoking_a_session_checks_its_account_and_audits_only_real_revocations() {
    if test_database_url().is_none() {
        return;
    }
    let (state, app) = guarded().await;
    let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    let (token, _) = session_token(&state, &admin).await;
    let other_admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    let (_, admin_session) = session_token(&state, &other_admin).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    let (_, user_session) = session_token(&state, &user).await;

    let unknown = Uuid::new_v4();
    let res = call(
        &app,
        Method::DELETE,
        &format!("/admin/sessions/{unknown}"),
        &token,
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    assert_eq!(revoke_events(&state, unknown).await, 0);

    let res = call(
        &app,
        Method::DELETE,
        &format!("/admin/sessions/{admin_session}"),
        &token,
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert!(state
        .storage
        .sessions()
        .get(admin_session)
        .await
        .unwrap()
        .is_some());
    assert_eq!(revoke_events(&state, admin_session).await, 0);

    let res = call(
        &app,
        Method::DELETE,
        &format!("/admin/sessions/{user_session}"),
        &token,
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(state
        .storage
        .sessions()
        .get(user_session)
        .await
        .unwrap()
        .is_none());
    assert_eq!(revoke_events(&state, user_session).await, 1);
    // A second revoke of the same id is a 404 and adds no event.
    let res = call(
        &app,
        Method::DELETE,
        &format!("/admin/sessions/{user_session}"),
        &token,
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    assert_eq!(revoke_events(&state, user_session).await, 1);

    for id in [admin.id, other_admin.id, user.id] {
        let _ = state.storage.users().delete(id).await;
    }
}

/// A suspension whose reason cannot be stored (here: over the column's 500-character check)
/// still ends every session and audits the change; the call then answers 500 so it is repeated.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_reason_write_does_not_leave_the_suspended_account_with_live_sessions() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|_| {}).await;
    let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    let (_, session) = session_token(&state, &user).await;
    state
        .storage
        .users()
        .set_status_guarded(&[user.id], UserStatus::Suspended)
        .await
        .unwrap();
    let too_long = "x".repeat(501);

    let result = super::admin::finish_status_write(
        &state,
        &axum::http::HeaderMap::new(),
        admin.id,
        user.id,
        UserStatus::Suspended,
        Some(&too_long),
    )
    .await;

    assert_eq!(result, Err(StatusCode::INTERNAL_SERVER_ERROR));
    assert!(
        state
            .storage
            .sessions()
            .get(session)
            .await
            .unwrap()
            .is_none(),
        "the session must be gone even though the reason write failed"
    );
    let audited = state
        .storage
        .audit()
        .list_events(&lullaby_storage::audit::AuditEventFilter {
            target_id: Some(user.id.to_string()),
            limit: 50,
            ..Default::default()
        })
        .await
        .unwrap()
        .events;
    assert!(
        audited.iter().any(|e| e.action.contains("uspend")),
        "the suspension is audited: {audited:?}"
    );
    for id in [admin.id, user.id] {
        let _ = state.storage.users().delete(id).await;
    }
}
