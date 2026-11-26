//! The policy route (enterprise SSO design, Phase B, commit B5a): every refusal with its trigger
//! and none outside it, the proof only for a security field, the dry run, and `enforced_domains`.
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use chrono::Utc;
use lullaby_common::{DomainVerification, UserRole, VerificationMethod};
use lullaby_storage::{LinkedVia, SsoLink};
use serde_json::{json, Value};
use uuid::Uuid;

use super::console_guard::STEP_UP_HEADER;
use super::sso_approval_tests::{fx, proof_spent, Fx};
use super::sso_key::connection_idp_key;
use crate::test_support::{mint_step_up_proof, send, TestResponse};

fn code(res: &TestResponse) -> Value {
    res.json()["error"].clone()
}

async fn put(fx: &Fx, token: &str, body: Value, proof: Option<&str>) -> TestResponse {
    let mut builder = Request::builder()
        .method(Method::PUT)
        .uri(format!("/organizations/{}/policy", fx.org.id))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(p) = proof {
        builder = builder.header(STEP_UP_HEADER, p);
    }
    send(&fx.app, builder.body(Body::from(body.to_string())).unwrap()).await
}

async fn get(fx: &Fx, token: &str) -> TestResponse {
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("/organizations/{}/policy", fx.org.id))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    send(&fx.app, req).await
}

async fn proof(fx: &Fx) -> String {
    mint_step_up_proof(
        &fx.state,
        fx.owner.id,
        fx.owner_session,
        "sso_policy_change",
        Some("totp"),
        Some(fx.org.id),
    )
    .await
}

/// A domain row of the organization: approved (or only verified), not enforced.
async fn domain(fx: &Fx, approved: bool) -> String {
    let domain = format!("p{}.example.invalid", Uuid::new_v4().simple());
    let row = DomainVerification {
        id: Uuid::new_v4(),
        organization_id: fx.org.id,
        domain: domain.clone(),
        verification_method: VerificationMethod::DnsText,
        verification_token: "t".into(),
        verified: false,
        verified_at: None,
        created_at: Utc::now(),
    };
    let orgs = fx.state.storage.organizations();
    orgs.create_domain_verification(&row).await.unwrap();
    // The fixture's organization has no enterprise start yet only before `go_live`; set the
    // approval explicitly either way.
    orgs.mark_domain_verified(row.id).await.unwrap();
    let pool = sqlx::PgPool::connect(&crate::test_support::test_database_url().unwrap())
        .await
        .unwrap();
    sqlx::query(
        "UPDATE domain_verifications SET approved_at = CASE WHEN $2 THEN NOW() END, \
                enforced = FALSE WHERE id = $1",
    )
    .bind(row.id)
    .bind(approved)
    .execute(&pool)
    .await
    .unwrap();
    domain
}

async fn link_owner(fx: &Fx) {
    let live = fx
        .state
        .storage
        .organizations()
        .get_organization(fx.org.id)
        .await
        .unwrap()
        .unwrap()
        .sso_config
        .unwrap();
    let mut tx = fx.state.storage.begin().await.unwrap();
    fx.state
        .storage
        .sso_links()
        .insert_in(
            &mut tx,
            &SsoLink {
                organization_id: fx.org.id,
                idp_key: connection_idp_key(&live).unwrap(),
                subject: format!("owner-{}", Uuid::new_v4().simple()),
                name_id_format: None,
                user_id: fx.owner.id,
                linked_at: Utc::now(),
                linked_via: LinkedVia::Proof,
            },
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

async fn tested_live(fx: &Fx) {
    let version = fx
        .state
        .storage
        .organizations()
        .sso_versions(fx.org.id)
        .await
        .unwrap()
        .unwrap()
        .config_version;
    fx.tested(version).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn only_owners_change_security_fields_and_only_with_the_proof() {
    let Some(fx) = fx().await else { return };
    // An admin reads it, but may not change it.
    let res = get(&fx, &fx.admin_token).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["auto_provision_users"], true);
    let res = put(
        &fx,
        &fx.admin_token,
        json!({ "auto_provision_users": false }),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(code(&res), "owner_required");

    // A no-op write needs no proof.
    let res = put(
        &fx,
        &fx.owner_token,
        json!({ "auto_provision_users": true }),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    // An organization with no SSO toggling auto-provisioning: no `sso_not_live`, only the proof.
    let res = put(
        &fx,
        &fx.owner_token,
        json!({ "auto_provision_users": false }),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(code(&res), "step_up_required");
    let p = proof(&fx).await;
    let res = put(
        &fx,
        &fx.owner_token,
        json!({ "auto_provision_users": false }),
        Some(&p),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["auto_provision_users"], false);
    assert!(proof_spent(&p).await);

    // `default_role` is not a security field, and owner or admin is refused.
    let res = put(
        &fx,
        &fx.owner_token,
        json!({ "default_role": "admin" }),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(code(&res), "invalid_default_role");

    // MFA with no connection needs no IdP proof; an owner sets and clears it with the step-up.
    let p = proof(&fx).await;
    let res = put(
        &fx,
        &fx.owner_token,
        json!({ "mfa_required": true }),
        Some(&p),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let p = proof(&fx).await;
    let res = put(
        &fx,
        &fx.owner_token,
        json!({ "mfa_required": false }),
        Some(&p),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["mfa_required"], false);
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn enforcing_sso_is_refused_by_each_check_in_turn_then_allowed() {
    let Some(fx) = fx().await else { return };
    let approved = domain(&fx, true).await;
    let unapproved = domain(&fx, false).await;
    let enforce = json!({ "enforce_sso": true, "enforced_domains": [approved] });

    // An unapproved domain cannot be enforced.
    let res = put(
        &fx,
        &fx.owner_token,
        json!({ "enforced_domains": [unapproved] }),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(code(&res), "domain_not_approved");

    // No live connection.
    let p = proof(&fx).await;
    let res = put(&fx, &fx.owner_token, enforce.clone(), Some(&p)).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "sso_not_live");
    assert!(!proof_spent(&p).await);

    // Live, untested.
    fx.go_live("client-1").await;
    let res = put(&fx, &fx.owner_token, enforce.clone(), Some(&p)).await;
    assert_eq!(code(&res), "sso_not_tested", "{}", res.text());

    // Tested, but the owner has no link under the live key.
    tested_live(&fx).await;
    let res = put(&fx, &fx.owner_token, enforce.clone(), Some(&p)).await;
    assert_eq!(code(&res), "no_live_link", "{}", res.text());

    // Linked; a platform staff account has an address on the domain.
    link_owner(&fx).await;
    let mut staff = lullaby_common::User::new(format!("staff@{approved}"), "x".into());
    staff.role = UserRole::Admin;
    fx.state.storage.users().create(&staff).await.unwrap();
    let res = put(&fx, &fx.owner_token, enforce.clone(), Some(&p)).await;
    assert_eq!(code(&res), "platform_staff_on_domain", "{}", res.text());
    assert!(!proof_spent(&p).await);

    // The dry run shows the same blocker, counts the account, and writes nothing.
    let mut dry = enforce.clone();
    dry["dry_run"] = json!(true);
    let res = put(&fx, &fx.owner_token, dry, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["blockers"], json!(["platform_staff_on_domain"]));
    assert_eq!(body["governed_accounts"], 1);
    assert_eq!(body["stranded_owners"], 0);
    assert_eq!(body["changes"], json!(["enforce_sso", "enforced_domains"]));
    assert_eq!(get(&fx, &fx.owner_token).await.json()["enforce_sso"], false);

    // Confirmed: enforced, and the domain row says so.
    let mut confirmed = enforce.clone();
    confirmed["confirm"] = json!(["platform_staff_on_domain"]);
    let res = put(&fx, &fx.owner_token, confirmed, Some(&p)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(proof_spent(&p).await);
    let body = res.json();
    assert_eq!(body["enforce_sso"], true);
    assert_eq!(body["enforced_domains"], json!([approved]));
    assert_eq!(body["enforcement_active"], true);
    let rows = fx
        .state
        .storage
        .organizations()
        .list_domain_rows(fx.org.id)
        .await
        .unwrap();
    for row in rows {
        assert_eq!(
            row.approval.enforced,
            row.verification.domain == approved,
            "{}",
            row.verification.domain
        );
    }

    // MFA on over a connection not known to ask for a second factor.
    let p = proof(&fx).await;
    let res = put(
        &fx,
        &fx.owner_token,
        json!({ "mfa_required": true }),
        Some(&p),
    )
    .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "idp_mfa_unproven");

    // Turning enforcement off is owner and proof only.
    let res = put(
        &fx,
        &fx.owner_token,
        json!({ "enforce_sso": false }),
        Some(&p),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let _ = fx.state.storage.users().delete(staff.id).await;
    fx.cleanup().await;
}

/// B7: the session cap is a security field set here; tightening it ends a live session of the
/// organization at once (its next bearer request is `401`); out-of-range values are refused.
#[tokio::test(flavor = "multi_thread")]
async fn tightening_the_session_cap_ends_an_over_cap_session_at_once() {
    let Some(fx) = fx().await else { return };
    // A session of the owner in this organization, signed in two hours ago.
    let mut session = lullaby_common::Session::new(
        fx.owner.id,
        format!("cap-{}", Uuid::new_v4()),
        Utc::now() + chrono::Duration::days(1),
    );
    session.created_at = Utc::now() - chrono::Duration::hours(2);
    session.org_id = Some(fx.org.id);
    fx.state.storage.sessions().create(&session).await.unwrap();
    let token = fx
        .state
        .jwt_service
        .create_access_token_with_session(
            fx.owner.id,
            &fx.owner.email,
            None,
            None,
            None,
            None,
            None,
            session.id,
        )
        .unwrap();
    assert_eq!(get(&fx, &token).await.status, StatusCode::OK);

    for bad in [
        json!({ "session_cap_hours": 721 }),
        json!({ "session_idle_minutes": 4 }),
    ] {
        let res = put(&fx, &fx.owner_token, bad, None).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
        assert_eq!(code(&res), "invalid_session_cap");
    }
    let res = put(
        &fx,
        &fx.owner_token,
        json!({ "session_cap_hours": 1 }),
        None,
    )
    .await;
    assert_eq!(code(&res), "step_up_required", "{}", res.text());
    let p = proof(&fx).await;
    let res = put(
        &fx,
        &fx.owner_token,
        json!({ "session_cap_hours": 1 }),
        Some(&p),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["session_cap_hours"], 1);

    let res = get(&fx, &token).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    let stored = fx
        .state
        .storage
        .sessions()
        .get(session.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.org_cap_at.map(|t| t.timestamp()),
        Some((session.created_at + chrono::Duration::hours(1)).timestamp())
    );
    fx.cleanup().await;
}
