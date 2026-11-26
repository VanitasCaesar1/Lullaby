//! The report-only reconcile route and the run report (`POST /admin/authz/reconcile` with
//! `{"dry_run": true}`, `GET /admin/authz/reconcile/runs/:id`): it needs the step-up proof and
//! the console role, reads OpenFGA with Treato ID's read connection without the writer, and
//! writes and queues nothing.
//!
//! DB-backed (and needs an `openfga` binary for the store): each test returns at once without
//! `TREATO_TEST_DATABASE_URL`, or without the binary where it needs one.

use std::sync::Arc;

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use chrono::{Duration, Utc};
use serde_json::{json, Value};
use treato_auth_core::JwtService;
use treato_common::{UserRole, UserStatus};
use uuid::Uuid;

use super::console_guard::{ConsolePurpose, STEP_UP_HEADER, STEP_UP_REQUIRED};
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::openfga_roles::OpenFgaRoles;
use crate::openfga_test_server::{test_openfga, FgaTuple};
use crate::test_support::{app_for, send, test_database_url, test_state_with, TestResponse};
use crate::AppState;

struct Caller {
    id: Uuid,
    token: String,
    session: Uuid,
}

async fn caller(state: &AppState, role: UserRole) -> Caller {
    let user = make_user(state, UserStatus::Active, role).await;
    let (token, session) = session_token(state, &user).await;
    Caller {
        id: user.id,
        token,
        session,
    }
}

async fn proof(state: &AppState, who: &Caller) -> String {
    let proof = format!("spt_{}", Uuid::new_v4());
    state
        .storage
        .step_up_proofs()
        .insert_step_up_proof(
            &JwtService::hash_refresh_token(&proof),
            who.id,
            who.session,
            ConsolePurpose::AuthzRepair.as_str(),
            Utc::now() + Duration::seconds(300),
        )
        .await
        .unwrap();
    proof
}

async fn call(
    app: &axum::Router,
    method: Method,
    uri: &str,
    who: &Caller,
    proof: Option<&str>,
    body: Option<Value>,
) -> TestResponse {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {}", who.token));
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

fn refused(res: &TestResponse) -> bool {
    res.status == StatusCode::FORBIDDEN && res.json() == json!({ "error": STEP_UP_REQUIRED })
}

/// Needs the test database. Without OpenFGA configured a dry run is a 409; a bad body is a 400;
/// both need the proof first.
#[tokio::test(flavor = "multi_thread")]
async fn a_dry_run_needs_the_proof_and_a_configured_store() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|c| c.security.console_step_up_required = true).await;
    assert!(state.openfga_roles.is_none());
    let app = app_for(state.clone()).await;
    let admin = caller(&state, UserRole::SuperAdmin).await;
    let body = Some(json!({ "dry_run": true }));

    let res = call(
        &app,
        Method::POST,
        "/admin/authz/reconcile",
        &admin,
        None,
        body.clone(),
    )
    .await;
    assert!(refused(&res), "{} {}", res.status, res.text());

    let p = proof(&state, &admin).await;
    let res = call(
        &app,
        Method::POST,
        "/admin/authz/reconcile",
        &admin,
        Some(&p),
        body,
    )
    .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());

    let p = proof(&state, &admin).await;
    let res = call(
        &app,
        Method::POST,
        "/admin/authz/reconcile",
        &admin,
        Some(&p),
        Some(json!({ "dry_run": "yes please" })),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());

    // Without the dry-run flag the writer must be on, as before.
    let p = proof(&state, &admin).await;
    let res = call(
        &app,
        Method::POST,
        "/admin/authz/reconcile",
        &admin,
        Some(&p),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(
        res.json()["error"],
        "The seat writer is off (AUTHZ_WRITER_ENABLED)"
    );
    let _ = state.storage.users().delete(admin.id).await;
}

/// Needs the test database and `openfga`. With the writer off, a dry run reads the store,
/// records what it would delete (grouped by relation, capped), leaves OpenFGA as it was and
/// queues nothing; the run report needs the console role.
#[tokio::test(flavor = "multi_thread")]
async fn a_dry_run_reports_what_the_writer_would_delete_and_writes_nothing() {
    if test_database_url().is_none() {
        return;
    }
    let Some(server) = test_openfga().await else {
        return;
    };
    let mut state = test_state_with(|c| c.security.console_step_up_required = true).await;
    state.openfga_roles = Some(Arc::new(OpenFgaRoles::for_tests(&server)));
    let app = app_for(state.clone()).await;
    let admin = caller(&state, UserRole::SuperAdmin).await;

    // Roles OpenFGA holds that Treato ID's tables lack, as on 5 Nov.
    let people: Vec<Uuid> = (0..3).map(|_| Uuid::new_v4()).collect();
    let held: Vec<FgaTuple> = people
        .iter()
        .map(|id| FgaTuple::new(&format!("user:{id}"), "doctor", "platform:treato"))
        .collect();
    server.write(&held).await;

    let p = proof(&state, &admin).await;
    let res = call(
        &app,
        Method::POST,
        "/admin/authz/reconcile",
        &admin,
        Some(&p),
        Some(json!({ "dry_run": true })),
    )
    .await;
    assert_eq!(res.status, StatusCode::ACCEPTED, "{}", res.text());
    assert_eq!(res.json()["mode"], "dry_run");

    // The run lands in the background, and other tests record runs too. A report compares every
    // key, queued ones included, so on the shared test database it takes minutes: poll for up to
    // 20 minutes for a dry run whose doctor group carries at least this test's three deletes.
    // (The capped detail is not checked for these three: on a shared database other tests'
    // leftovers can fill it; its order is unit-tested in `authz_sync`.)
    let mut report = Value::Null;
    for _ in 0..12_000 {
        let res = call(
            &app,
            Method::GET,
            "/admin/authz/reconcile/runs/latest",
            &admin,
            None,
            None,
        )
        .await;
        if res.status == StatusCode::OK {
            let body = res.json();
            let doctor_deletes = body["groups"].as_array().and_then(|g| {
                g.iter()
                    .find(|g| g["relation"] == "platform:treato#doctor")
                    .and_then(|g| g["would_delete"].as_u64())
            });
            if body["run"]["mode"] == "dry_run" && doctor_deletes.is_some_and(|n| n >= 3) {
                report = body;
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(!report.is_null(), "no dry run reported the doctor deletes");
    assert_eq!(report["run"]["error"], Value::Null);
    assert_eq!(report["detail"]["key_cap"], 500);
    // If this test's tuples made the capped detail, they are shaped as documented.
    if let Some(tuple) = report["detail"]["tuples"].as_array().and_then(|t| {
        t.iter()
            .find(|r| r["user"] == format!("user:{}", people[0]))
    }) {
        assert_eq!(tuple["action"], "delete");
        assert_eq!(tuple["relation"], "doctor");
        assert_eq!(tuple["object"], "platform:treato");
        assert_eq!(tuple["key_kind"], "platform");
        assert_eq!(tuple["user_id"], people[0].to_string());
        assert!(tuple.get("email").is_none());
    }

    // The same run by id, and the status page's last run now names its id.
    let id = report["run"]["id"].as_i64().unwrap();
    let res = call(
        &app,
        Method::GET,
        &format!("/admin/authz/reconcile/runs/{id}"),
        &admin,
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["run"]["id"], id);
    let res = call(
        &app,
        Method::GET,
        "/admin/authz/reconcile/runs/9223372036854775807",
        &admin,
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    let res = call(
        &app,
        Method::GET,
        "/admin/authz/reconcile/runs/not-a-number",
        &admin,
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    let res = call(&app, Method::GET, "/admin/authz/outbox", &admin, None, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["reconcile_apply"], false);

    // Nothing was written or queued.
    let now = server.tuples().await;
    assert!(held.iter().all(|t| now.contains(t)), "a dry run deleted");
    for id in &people {
        let rows = state
            .storage
            .authz_outbox()
            .rows_for_user(*id)
            .await
            .unwrap();
        assert!(rows.is_empty(), "a dry run queued {rows:?}");
    }

    // The role gate: a plain user is refused the report.
    let person = caller(&state, UserRole::User).await;
    let res = call(
        &app,
        Method::GET,
        &format!("/admin/authz/reconcile/runs/{id}"),
        &person,
        None,
        None,
    )
    .await;
    assert!(res.status.is_client_error(), "{}", res.status);
    for who in [&admin, &person] {
        let _ = state.storage.users().delete(who.id).await;
    }
}
