//! Audit request context on the console and organization writes (Wave 2 repair item 8),
//! spot-checked through the real router: a user edit, an organization edit by platform power
//! and by the owner, a webhook test, and the user view (no email in the text).
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use lullaby_common::audit::{key, AuditActorType, StoredAuditEvent};
use lullaby_common::{UserRole, UserStatus};
use lullaby_storage::audit::AuditEventFilter;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::middleware::suspension_tests::{make_user, session_token};
use crate::test_support::{app_for, send, test_database_url, test_state, TestResponse};
use crate::AppState;

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    token: &str,
    agent: &str,
    body: Option<Value>,
) -> TestResponse {
    // The request id is the server's own (the request-id layer sets it), so each call is told
    // apart by a unique user agent.
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::USER_AGENT, agent);
    let body = match body {
        Some(b) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(b.to_string())
        }
        None => Body::empty(),
    };
    send(app, builder.body(body).unwrap()).await
}

async fn events_for(state: &AppState, target: &str, audit_key: &str) -> Vec<StoredAuditEvent> {
    state
        .storage
        .audit()
        .list_events(&AuditEventFilter {
            target_id: Some(target.to_string()),
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap()
        .events
        .into_iter()
        .filter(|e| e.key == audit_key)
        .collect()
}

fn carries(event: &StoredAuditEvent, agent: &str) {
    assert_eq!(
        event.context.user_agent.as_deref(),
        Some(agent),
        "{event:?}"
    );
    assert!(event.context.request_id.is_some(), "{event:?}");
    assert!(event.context.ip.is_some(), "{event:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn console_user_writes_and_views_carry_the_request_and_no_email() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    let (token, _) = session_token(&state, &admin).await;
    let target = make_user(&state, UserStatus::Active, UserRole::User).await;
    let uri = format!("/admin/users/{}", target.id);

    let rid = format!("agent-{}", Uuid::new_v4());
    let res = call(
        &app,
        Method::PATCH,
        &uri,
        &token,
        &rid,
        Some(json!({"name": "Renamed"})),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let events = events_for(&state, &target.id.to_string(), key::USER_PROFILE_UPDATED).await;
    assert_eq!(events.len(), 1);
    carries(&events[0], &rid);
    assert_eq!(
        events[0].actor.as_ref().unwrap().kind,
        AuditActorType::Admin
    );

    let rid = format!("agent-{}", Uuid::new_v4());
    let res = call(&app, Method::GET, &uri, &token, &rid, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let viewed: Vec<_> = state
        .storage
        .audit()
        .list_events(&AuditEventFilter {
            target_id: Some(target.id.to_string()),
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap()
        .events
        .into_iter()
        .filter(|e| e.context.user_agent.as_deref() == Some(rid.as_str()))
        .collect();
    assert_eq!(viewed.len(), 1, "one view event");
    let text = serde_json::to_string(&viewed[0]).unwrap();
    assert!(
        !text.contains(&target.email),
        "the email leaked into the audit: {text}"
    );

    for id in [admin.id, target.id] {
        let _ = state.storage.users().delete(id).await;
    }
}

/// An organization edit by a platform admin who is not a member is recorded with an `admin`
/// actor; the same edit by the owner with a `user` actor. Both carry the request.
#[tokio::test(flavor = "multi_thread")]
async fn organization_writes_name_the_platform_admin_as_admin_and_carry_the_request() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    let (admin_token, _) = session_token(&state, &admin).await;
    let owner = make_user(&state, UserStatus::Active, UserRole::User).await;
    let (owner_token, _) = session_token(&state, &owner).await;
    let slug = format!("audit-{}", Uuid::new_v4().simple());
    let res = call(
        &app,
        Method::POST,
        "/organizations",
        &owner_token,
        "req-create",
        Some(json!({"name": "Audit org", "slug": slug})),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let org: Uuid = res.json()["id"].as_str().unwrap().parse().unwrap();
    let uri = format!("/organizations/{org}");

    for (token, rid, kind) in [
        (
            &admin_token,
            format!("agent-{}", Uuid::new_v4()),
            AuditActorType::Admin,
        ),
        (
            &owner_token,
            format!("agent-{}", Uuid::new_v4()),
            AuditActorType::User,
        ),
    ] {
        let res = call(
            &app,
            Method::PUT,
            &uri,
            token,
            &rid,
            Some(json!({"name": "Renamed org"})),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let events = events_for(&state, &org.to_string(), key::ORGANIZATION_DATA_UPDATED).await;
        let event = events
            .iter()
            .find(|e| e.context.user_agent.as_deref() == Some(rid.as_str()))
            .unwrap_or_else(|| panic!("no event for {rid}: {events:?}"));
        carries(event, &rid);
        assert_eq!(event.actor.as_ref().unwrap().kind, kind);
    }

    let _ = state.storage.organizations().delete_organization(org).await;
    for id in [admin.id, owner.id] {
        let _ = state.storage.users().delete(id).await;
    }
}

/// Sending a webhook test event is audited, with the request.
#[tokio::test(flavor = "multi_thread")]
async fn a_webhook_test_is_audited() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    let (token, _) = session_token(&state, &admin).await;
    let res = call(
        &app,
        Method::POST,
        "/admin/webhooks",
        &token,
        "req-hook",
        Some(json!({"url": "http://localhost:1/audit-context-test"})),
    )
    .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let hook = res.json()["id"].as_str().unwrap().to_string();

    let rid = format!("agent-{}", Uuid::new_v4());
    let res = call(
        &app,
        Method::POST,
        &format!("/admin/webhooks/{hook}/test"),
        &token,
        &rid,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let events = events_for(&state, &hook, key::WEBHOOK_TESTED).await;
    assert_eq!(events.len(), 1);
    carries(&events[0], &rid);

    let _ = call(
        &app,
        Method::DELETE,
        &format!("/admin/webhooks/{hook}"),
        &token,
        "req-cleanup",
        None,
    )
    .await;
    let _ = state.storage.users().delete(admin.id).await;
}
