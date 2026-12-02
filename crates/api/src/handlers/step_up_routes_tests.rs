//! Step-up on the account-takeover writes the re-audit of d1aed33 found unguarded: each route
//! refuses without a proof (`403 {"error":"step_up_required"}`) and lets the request through
//! with a valid one. Where a route needs a proof only for some calls, both kinds are shown.
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::{Duration, Utc};
use lullaby_common::{OAuthClient, OrganizationMember, User, UserRole, UserStatus};
use lullaby_core::JwtService;
use serde_json::{json, Value};
use uuid::Uuid;

use super::console_guard::{ConsolePurpose, STEP_UP_HEADER, STEP_UP_MESSAGE, STEP_UP_REQUIRED};
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::test_support::{app_for, send, test_database_url, test_state_with, TestResponse};
use crate::AppState;

/// A caller and the session its token (and so its proofs) is bound to.
struct Caller {
    user: User,
    token: String,
    session: Uuid,
}

async fn caller(state: &AppState, role: UserRole) -> Caller {
    let user = make_user(state, UserStatus::Active, role).await;
    let (token, session) = session_token(state, &user).await;
    Caller {
        user,
        token,
        session,
    }
}

async fn guarded() -> (AppState, Router) {
    let mut state = test_state_with(|c| c.security.console_step_up_required = true).await;
    // One test walks about thirty routes, three calls each, from one address.
    state.admin_rate_limiter =
        std::sync::Arc::new(crate::ratelimit::AdminRateLimiter::new(1_000_000, 60));
    let app = app_for(state.clone()).await;
    (state, app)
}

/// A stored, unspent proof for the caller's session and `purpose`.
async fn mint(state: &AppState, who: &Caller, purpose: ConsolePurpose) -> String {
    let proof = format!("spt_{}", Uuid::new_v4());
    state
        .storage
        .step_up_proofs()
        .insert_step_up_proof(
            &JwtService::hash_refresh_token(&proof),
            who.user.id,
            who.session,
            purpose.as_str(),
            Utc::now() + Duration::seconds(300),
        )
        .await
        .unwrap();
    proof
}

async fn call(
    app: &Router,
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
    res.status == StatusCode::FORBIDDEN
        && res.json() == json!({ "error": STEP_UP_REQUIRED, "message": STEP_UP_MESSAGE })
}

/// Without a proof: refused. With a fresh one for `purpose`: past the gate (the handler's own
/// answer, whatever it is). Returns that answer.
async fn refuses_then_passes(
    state: &AppState,
    app: &Router,
    who: &Caller,
    (method, uri, body): (Method, &str, Option<Value>),
    purpose: ConsolePurpose,
) -> TestResponse {
    let res = call(app, method.clone(), uri, who, None, body.clone()).await;
    assert!(
        refused(&res),
        "{method} {uri} without a proof: {} {}",
        res.status,
        res.text()
    );
    let wrong = mint(state, who, ConsolePurpose::UserDelete).await;
    let res = call(app, method.clone(), uri, who, Some(&wrong), body.clone()).await;
    assert!(refused(&res), "{method} {uri} with another purpose's proof");
    let proof = mint(state, who, purpose).await;
    let res = call(app, method.clone(), uri, who, Some(&proof), body).await;
    assert!(
        !refused(&res),
        "{method} {uri} with a proof: {}",
        res.text()
    );
    res
}

/// The routes whose every call needs a proof. Bodies that fail the handler's own validation are
/// used where a valid one would write shared settings (sign-in experience, retention): the
/// proof is checked before the body is read, so a `400`/`404`/`422` shows the gate let it pass.
#[tokio::test(flavor = "multi_thread")]
async fn the_always_guarded_routes_refuse_without_a_proof_and_pass_with_one() {
    if test_database_url().is_none() {
        return;
    }
    let (state, app) = guarded().await;
    let owner = caller(&state, UserRole::SuperAdmin).await;
    let client_id = format!("stepup-{}", Uuid::new_v4());
    let client = OAuthClient::new(
        client_id.clone(),
        "Step-up test".into(),
        vec!["https://stepup.example.invalid/cb".into()],
        vec!["openid".into()],
    );
    state.storage.clients().upsert(&client).await.unwrap();
    let nobody = Uuid::new_v4();

    let cases: Vec<(Method, String, Option<Value>, ConsolePurpose)> = vec![
        (
            Method::PUT,
            format!("/clients/{client_id}"),
            Some(json!({
                "name": "Step-up test renamed",
                "redirect_uris": ["https://stepup.example.invalid/cb"],
                "scopes": ["openid"],
            })),
            ConsolePurpose::ClientChange,
        ),
        (
            Method::PUT,
            "/admin/upstream-providers/stepup-test".into(),
            Some(json!({})),
            ConsolePurpose::UpstreamChange,
        ),
        (
            Method::DELETE,
            format!("/admin/upstream-providers/stepup-{nobody}"),
            None,
            ConsolePurpose::UpstreamChange,
        ),
        (
            Method::POST,
            format!("/admin/impersonate/{nobody}"),
            Some(json!({ "reason": "step-up route test, no such user" })),
            ConsolePurpose::ImpersonationStart,
        ),
        (
            Method::PUT,
            "/admin/sign-in-experience".into(),
            Some(json!({ "not": "a sign-in experience" })),
            ConsolePurpose::SignInExperienceChange,
        ),
        (
            Method::PUT,
            format!("/admin/organizations/{nobody}/mfa-required"),
            Some(json!({ "required": true })),
            ConsolePurpose::OrgMfaChange,
        ),
        (
            Method::PUT,
            "/admin/retention/no_such_class".into(),
            Some(json!({ "retention_days": 30 })),
            ConsolePurpose::RetentionChange,
        ),
        (
            Method::DELETE,
            format!("/admin/webhooks/{nobody}"),
            None,
            ConsolePurpose::WebhookChange,
        ),
        // W9.1: the writes that had no proof. Ids and bodies are ones the handler refuses or
        // finds nothing for, so reaching it changes nothing.
        (
            Method::POST,
            "/admin/authz/outbox/999999999999/retry".into(),
            None,
            ConsolePurpose::AuthzRepair,
        ),
        (
            Method::POST,
            "/admin/authz/reconcile".into(),
            None,
            ConsolePurpose::AuthzRepair,
        ),
        (
            Method::POST,
            format!("/admin/erasure-jobs/{nobody}/cancel"),
            None,
            ConsolePurpose::ErasureCancel,
        ),
        (
            Method::POST,
            "/admin/developer-scopes".into(),
            Some(json!({ "name": "Not A Scope", "description": "" })),
            ConsolePurpose::DeveloperScopeChange,
        ),
        (
            Method::PUT,
            "/admin/developer-scopes/stepup:none".into(),
            Some(json!({ "retired": true })),
            ConsolePurpose::DeveloperScopeChange,
        ),
        (
            Method::DELETE,
            "/admin/developer-scopes/stepup:none".into(),
            None,
            ConsolePurpose::DeveloperScopeChange,
        ),
        (
            Method::PUT,
            format!("/admin/users/{nobody}/metadata"),
            Some(json!({})),
            ConsolePurpose::MetadataChange,
        ),
        (
            Method::PUT,
            format!("/admin/organizations/{nobody}/metadata"),
            Some(json!({})),
            ConsolePurpose::MetadataChange,
        ),
        (
            Method::POST,
            "/admin/consent-notices".into(),
            Some(json!({})),
            ConsolePurpose::ConsentNoticePublish,
        ),
        (
            Method::PUT,
            format!("/admin/users/{nobody}/minor"),
            Some(json!({})),
            ConsolePurpose::UserMinorChange,
        ),
    ];
    for (method, uri, body, purpose) in cases {
        refuses_then_passes(&state, &app, &owner, (method, &uri, body), purpose).await;
    }
    // The client change went through.
    let stored = state
        .storage
        .clients()
        .get(&client_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.name, "Step-up test renamed");

    // Creating a webhook, then deleting it.
    let res = refuses_then_passes(
        &state,
        &app,
        &owner,
        (
            Method::POST,
            "/admin/webhooks",
            Some(json!({ "url": "https://hooks.example.com/lullaby-step-up-test" })),
        ),
        ConsolePurpose::WebhookChange,
    )
    .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let hook = res.json()["id"].as_str().unwrap().to_string();
    let res = refuses_then_passes(
        &state,
        &app,
        &owner,
        (Method::DELETE, &format!("/admin/webhooks/{hook}"), None),
        ConsolePurpose::WebhookChange,
    )
    .await;
    assert!(res.status.is_success(), "{}", res.text());

    let _ = state.storage.clients().delete(&client_id).await;
    let _ = state.storage.users().delete(owner.user.id).await;
}

/// `PATCH /admin/users/:id`: a new email or phone needs a proof and leaves the address
/// unverified (user row and credential); a name change does not need one.
#[tokio::test(flavor = "multi_thread")]
async fn changing_a_users_email_or_phone_needs_a_proof_and_leaves_it_unverified() {
    if test_database_url().is_none() {
        return;
    }
    let (state, app) = guarded().await;
    let admin = caller(&state, UserRole::Admin).await;
    let mut target = make_user(&state, UserStatus::Active, UserRole::User).await;
    target.email_verified = true;
    state.storage.users().update(&target).await.unwrap();
    let uri = format!("/admin/users/{}", target.id);

    let res = call(
        &app,
        Method::PATCH,
        &uri,
        &admin,
        None,
        Some(json!({ "name": "Renamed" })),
    )
    .await;
    assert_eq!(
        res.status,
        StatusCode::OK,
        "a name needs no proof: {}",
        res.text()
    );

    let new_email = format!("moved-{}@example.invalid", Uuid::new_v4());
    let res = refuses_then_passes(
        &state,
        &app,
        &admin,
        (
            Method::PATCH,
            &uri,
            Some(json!({ "email": new_email, "send_verification": false })),
        ),
        ConsolePurpose::UserContactChange,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let stored = state.storage.users().get(target.id).await.unwrap().unwrap();
    assert_eq!(stored.email, new_email);
    assert!(!stored.email_verified);
    let cred = state
        .storage
        .credentials()
        .find_by_identifier(lullaby_common::CredentialType::Email, &new_email)
        .await
        .unwrap()
        .unwrap();
    assert!(
        !cred.is_verified,
        "the new address's credential is unverified"
    );

    let phone = format!("+9199{:08}", rand::random::<u32>() % 100_000_000);
    let res = refuses_then_passes(
        &state,
        &app,
        &admin,
        (Method::PATCH, &uri, Some(json!({ "phone": phone }))),
        ConsolePurpose::UserContactChange,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let stored = state.storage.users().get(target.id).await.unwrap().unwrap();
    assert!(!stored.phone_verified);

    for id in [admin.user.id, target.id] {
        let _ = state.storage.users().delete(id).await;
    }
}

/// `POST /clients` needs a proof only for a first-party client; a webhook edit only for a new
/// URL or added PII.
#[tokio::test(flavor = "multi_thread")]
async fn first_party_clients_and_webhook_destinations_need_a_proof() {
    if test_database_url().is_none() {
        return;
    }
    let (state, app) = guarded().await;
    let admin = caller(&state, UserRole::Admin).await;
    let body = |id: &str, first_party: bool| {
        json!({
            "client_id": id,
            "name": "Step-up client",
            "redirect_uris": ["https://stepup.example.invalid/cb"],
            "scopes": ["openid"],
            "first_party": first_party,
        })
    };
    let third = format!("stepup-third-{}", Uuid::new_v4());
    let res = call(
        &app,
        Method::POST,
        "/clients",
        &admin,
        None,
        Some(body(&third, false)),
    )
    .await;
    assert_eq!(
        res.status,
        StatusCode::OK,
        "third party needs none: {}",
        res.text()
    );
    let first = format!("stepup-first-{}", Uuid::new_v4());
    let res = refuses_then_passes(
        &state,
        &app,
        &admin,
        (Method::POST, "/clients", Some(body(&first, true))),
        ConsolePurpose::ClientChange,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(
        state
            .storage
            .clients()
            .get(&first)
            .await
            .unwrap()
            .unwrap()
            .first_party
    );

    let proof = mint(&state, &admin, ConsolePurpose::WebhookChange).await;
    let res = call(
        &app,
        Method::POST,
        "/admin/webhooks",
        &admin,
        Some(&proof),
        Some(json!({ "url": "https://hooks.example.com/lullaby-step-up-edit" })),
    )
    .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let hook = format!("/admin/webhooks/{}", res.json()["id"].as_str().unwrap());
    let res = call(
        &app,
        Method::PATCH,
        &hook,
        &admin,
        None,
        Some(json!({ "description": "renamed" })),
    )
    .await;
    assert_eq!(
        res.status,
        StatusCode::OK,
        "a description needs none: {}",
        res.text()
    );
    for change in [
        json!({ "url": "https://hooks.example.com/lullaby-step-up-moved" }),
        json!({ "include_pii": true }),
    ] {
        refuses_then_passes(
            &state,
            &app,
            &admin,
            (Method::PATCH, &hook, Some(change)),
            ConsolePurpose::WebhookChange,
        )
        .await;
    }
    let proof = mint(&state, &admin, ConsolePurpose::WebhookChange).await;
    let _ = call(&app, Method::DELETE, &hook, &admin, Some(&proof), None).await;

    for id in [&third, &first] {
        let _ = state.storage.clients().delete(id).await;
    }
    let _ = state.storage.users().delete(admin.user.id).await;
}

/// Organization SSO configure and remove need a proof when a platform admin acts by that power,
/// and none from the organization's own owner. Ownership transfer needs one from every caller.
#[tokio::test(flavor = "multi_thread")]
async fn org_sso_by_platform_power_and_every_ownership_transfer_need_a_proof() {
    if test_database_url().is_none() {
        return;
    }
    let (state, app) = guarded().await;
    let admin = caller(&state, UserRole::Admin).await;
    let owner = caller(&state, UserRole::User).await;
    let heir = make_user(&state, UserStatus::Active, UserRole::User).await;
    let slug = format!("stepup-{}", Uuid::new_v4().simple());
    let res = call(
        &app,
        Method::POST,
        "/organizations",
        &owner,
        None,
        Some(json!({ "name": "Step-up org", "slug": slug })),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let org: Uuid = res.json()["id"].as_str().unwrap().parse().unwrap();
    state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(
            org,
            heir.id,
            lullaby_common::MemberRole::Member,
        ))
        .await
        .unwrap();

    let saml = format!("/organizations/{org}/sso/saml");
    let oidc = format!("/organizations/{org}/sso/oidc");
    // Bodies that parse but fail the handler's checks (no metadata; an `http` issuer), so no
    // provider is ever contacted.
    let bad_saml = Some(json!({}));
    let bad_oidc = Some(json!({ "issuer": "http://idp.example.invalid", "client_id": "x" }));
    // Removing the connection (`DELETE .../sso`) is an owner's act with the anchored
    // `sso_config_approve` proof since B3a, for an owner too: sso_approval_tests covers it.
    for (method, uri, body) in [
        (Method::POST, saml.as_str(), bad_saml),
        (Method::POST, oidc.as_str(), bad_oidc),
    ] {
        refuses_then_passes(
            &state,
            &app,
            &admin,
            (method.clone(), uri, body.clone()),
            ConsolePurpose::OrgSsoChange,
        )
        .await;
        // The owner acts as themself: no proof.
        let res = call(&app, method.clone(), uri, &owner, None, body).await;
        assert!(!refused(&res), "owner {method} {uri}: {}", res.text());
    }

    let transfer = format!("/organizations/{org}/transfer-ownership");
    let res = refuses_then_passes(
        &state,
        &app,
        &owner,
        (Method::POST, &transfer, Some(json!({ "user_id": heir.id }))),
        ConsolePurpose::OrgTransfer,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let row = state
        .storage
        .organizations()
        .get_organization(org)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.owner_id, heir.id);

    let _ = state.storage.organizations().delete_organization(org).await;
    for id in [admin.user.id, owner.user.id, heir.id] {
        let _ = state.storage.users().delete(id).await;
    }
}
