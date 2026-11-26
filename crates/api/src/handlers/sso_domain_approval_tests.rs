//! A verified domain governs only once an owner approves it (enterprise SSO design, Phase B,
//! commit B3b): home-realm discovery, the SSO domain gate, auto-join, the sign-in policy and
//! Health's refusal all read approved domains; removing a domain takes its links with it.
//!
//! DB-backed: each test returns at once without `TREATO_TEST_DATABASE_URL`.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use chrono::Utc;
use serde_json::{json, Value};
use treato_common::{
    DomainVerification, MemberRole, SsoIdentity, SsoProviderType, User, UserRole, UserStatus,
    VerificationMethod,
};
use treato_storage::{Initiated, LinkedVia, SsoLink};
use uuid::Uuid;

use super::console_guard::STEP_UP_HEADER;
use super::sso_approval_tests::{fx, oidc, proof_spent, Fx};
use super::sso_flow::{dry_run, Attempt, LinkKey, Verdict};
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::test_support::{
    bound_sessions, mint_step_up_proof, send, test_database_url, TestResponse,
};

fn code(res: &TestResponse) -> Value {
    res.json()["error"].clone()
}

/// A domain row of the organization: `verified` as `create_domain_verification` records it
/// (a verified row is approved, as the migration does for existing rows), then, for `approved:
/// false`, the state `verify_domain` leaves for an organization that has started enterprise SSO.
pub(super) async fn add_domain(
    fx: &Fx,
    label: &str,
    verified: bool,
    approved: bool,
) -> (Uuid, String) {
    let domain = format!("{label}-{}.example.invalid", Uuid::new_v4().simple());
    let id = Uuid::new_v4();
    fx.state
        .storage
        .organizations()
        .create_domain_verification(&DomainVerification {
            id,
            organization_id: fx.org.id,
            domain: domain.clone(),
            verification_method: VerificationMethod::DnsText,
            verification_token: "t".into(),
            verified,
            verified_at: verified.then(Utc::now),
            created_at: Utc::now(),
        })
        .await
        .unwrap();
    if !approved {
        let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
            .await
            .unwrap();
        sqlx::query(
            "UPDATE domain_verifications SET approved_at = NULL, approved_by = NULL, \
                    enforced = FALSE WHERE id = $1",
        )
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    }
    (id, domain)
}

async fn dcall(
    fx: &Fx,
    token: &str,
    method: Method,
    id: Uuid,
    tail: &str,
    proof: Option<&str>,
) -> TestResponse {
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("/organizations/{}/domains/{id}{tail}", fx.org.id))
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    if let Some(p) = proof {
        builder = builder.header(STEP_UP_HEADER, p);
    }
    send(&fx.app, builder.body(Body::empty()).unwrap()).await
}

async fn domain_proof(fx: &Fx) -> String {
    mint_step_up_proof(
        &fx.state,
        fx.owner.id,
        fx.owner_session,
        "sso_domain_approve",
        Some("totp"),
        Some(fx.org.id),
    )
    .await
}

pub(super) async fn user_on(fx: &Fx, domain: &str) -> User {
    let mut user = User::new(
        format!("person-{}@{domain}", Uuid::new_v4().simple()),
        "not-a-real-hash".to_string(),
    );
    user.email_verified = true;
    user.status = UserStatus::Active;
    user.role = UserRole::User;
    fx.state.storage.users().create(&user).await.unwrap();
    user
}

async fn link(fx: &Fx, user: &User) {
    let mut tx = fx.state.storage.begin().await.unwrap();
    fx.state
        .storage
        .sso_links()
        .insert_in(
            &mut tx,
            &SsoLink {
                organization_id: fx.org.id,
                idp_key: "oidc|https://idp.example.test|client-1".into(),
                subject: format!("sub-{}", user.id.simple()),
                name_id_format: None,
                user_id: user.id,
                linked_at: Utc::now(),
                linked_via: LinkedVia::Proof,
            },
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

async fn has_link(fx: &Fx, user: &User) -> bool {
    !fx.state
        .storage
        .sso_links()
        .list_for_user(user.id, None)
        .await
        .unwrap()
        .is_empty()
}

fn attempt(email: &str) -> Attempt {
    Attempt {
        identity: SsoIdentity {
            provider_type: SsoProviderType::Oidc,
            external_id: format!("sub-{}", Uuid::new_v4().simple()),
            email: email.into(),
            name: None,
            groups: Vec::new(),
            raw_attributes: json!({}),
        },
        key: LinkKey {
            idp_key: "oidc|https://idp.example.test|client-1".into(),
            subject: format!("sub-{}", Uuid::new_v4().simple()),
            name_id_format: None,
        },
        email_verified: true,
        idp_mfa: false,
        initiated: Initiated::Sp,
        flow_id: None,
        idp_session_hash: None,
    }
}

async fn org_now(fx: &Fx) -> treato_common::Organization {
    fx.state
        .storage
        .organizations()
        .get_organization(fx.org.id)
        .await
        .unwrap()
        .unwrap()
}

async fn list_domains(fx: &Fx, token: &str) -> TestResponse {
    let res = send(
        &fx.app,
        Request::builder()
            .method(Method::GET)
            .uri(format!("/organizations/{}/domains", fx.org.id))
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    res
}

/// `(approved_at, approved_by, enforced, verified)` of a domain row, straight from the table.
async fn approval(id: Uuid) -> (Option<chrono::DateTime<Utc>>, Option<Uuid>, bool, bool) {
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    sqlx::query_as(
        "SELECT approved_at, approved_by, enforced, verified FROM domain_verifications WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap()
}

pub(super) async fn identify(fx: &Fx, address: &str) -> Value {
    let res = send(
        &fx.app,
        Request::builder()
            .method(Method::POST)
            .uri("/identify")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "identifier": address, "supports": ["sso"] }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    res.json()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_verified_domain_governs_nothing_until_an_owner_approves_it() {
    let Some(fx) = fx().await else { return };
    fx.go_live("live-client").await;
    let (id, domain) = add_domain(&fx, "gov", true, false).await;
    let orgs = fx.state.storage.organizations();
    orgs.set_jit_domains(fx.org.id, std::slice::from_ref(&domain))
        .await
        .unwrap();
    let address = format!("someone@{domain}");
    let live_config = oidc("live-client");

    // Unapproved: no discovery, no domain gate pass, no governing organization, no Health
    // refusal, no auto-join. The claim check still sees the domain as taken.
    assert_ne!(identify(&fx, &address).await["status"], "sso");
    assert_eq!(
        dry_run(
            &fx.state,
            &org_now(&fx).await,
            &live_config,
            &attempt(&address)
        )
        .await
        .unwrap(),
        Verdict::Refused("sso_domain_not_allowed")
    );
    assert!(
        !super::org_sign_in::is_sso_governed_address(&fx.state, &address)
            .await
            .unwrap()
    );
    assert_eq!(orgs.jit_org_for_email_domain(&domain).await.unwrap(), None);
    assert_eq!(
        orgs.verified_domain_owner(&domain).await.unwrap(),
        Some(fx.org.id),
        "the claim check keeps the broad rule"
    );
    let listed = list_domains(&fx, &fx.owner_token).await.json();
    let row = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == json!(id))
        .unwrap();
    assert_eq!(row["verified"], true);
    assert_eq!(row["approved"], false);
    assert_eq!(row["enforced"], false);

    // Approved: each of them turns on.
    let proof = domain_proof(&fx).await;
    let res = dcall(
        &fx,
        &fx.owner_token,
        Method::POST,
        id,
        "/approve",
        Some(&proof),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(identify(&fx, &address).await["status"], "sso");
    assert_ne!(
        dry_run(
            &fx.state,
            &org_now(&fx).await,
            &live_config,
            &attempt(&address)
        )
        .await
        .unwrap(),
        Verdict::Refused("sso_domain_not_allowed")
    );
    assert!(
        super::org_sign_in::is_sso_governed_address(&fx.state, &address)
            .await
            .unwrap()
    );
    assert_eq!(
        orgs.jit_org_for_email_domain(&domain).await.unwrap(),
        Some(fx.org.id)
    );
    let listed = list_domains(&fx, &fx.owner_token).await.json();
    let row = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == json!(id))
        .unwrap();
    assert_eq!(row["approved"], true);
    assert_eq!(
        row["enforced"], false,
        "a newly approved domain starts unenforced"
    );
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn approving_a_domain_needs_an_owner_a_verified_domain_and_an_anchored_proof() {
    let Some(fx) = fx().await else { return };
    let (verified, _) = add_domain(&fx, "a", true, false).await;
    let (unverified, _) = add_domain(&fx, "b", false, false).await;
    let admin_proof = mint_step_up_proof(
        &fx.state,
        fx.admin.id,
        fx.admin_session,
        "sso_domain_approve",
        Some("totp"),
        Some(fx.org.id),
    )
    .await;
    let res = dcall(
        &fx,
        &fx.admin_token,
        Method::POST,
        verified,
        "/approve",
        Some(&admin_proof),
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(code(&res), "owner_required");
    assert!(!proof_spent(&admin_proof).await);

    // Each of these is `step_up_required`, and the domain stays unapproved.
    let wrong_purpose = mint_step_up_proof(
        &fx.state,
        fx.owner.id,
        fx.owner_session,
        "sso_config_approve",
        Some("totp"),
        Some(fx.org.id),
    )
    .await;
    let by_code = mint_step_up_proof(
        &fx.state,
        fx.owner.id,
        fx.owner_session,
        "sso_domain_approve",
        Some("otp"),
        Some(fx.org.id),
    )
    .await;
    for (why, proof) in [
        ("none", None),
        ("another purpose", Some(wrong_purpose.as_str())),
        ("a code", Some(by_code.as_str())),
    ] {
        let res = dcall(
            &fx,
            &fx.owner_token,
            Method::POST,
            verified,
            "/approve",
            proof,
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{why}: {}", res.text());
        assert_eq!(code(&res), "step_up_required", "{why}");
    }

    // A domain not yet verified cannot be approved; the proof is not spent by the refusal.
    let proof = domain_proof(&fx).await;
    let res = dcall(
        &fx,
        &fx.owner_token,
        Method::POST,
        unverified,
        "/approve",
        Some(&proof),
    )
    .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "domain_not_verified");
    assert!(!proof_spent(&proof).await);
    // Another organization's row is not found.
    let res = dcall(
        &fx,
        &fx.owner_token,
        Method::POST,
        Uuid::new_v4(),
        "/approve",
        Some(&proof),
    )
    .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());

    // The owner approves; the row records who and when; the proof is spent.
    let res = dcall(
        &fx,
        &fx.owner_token,
        Method::POST,
        verified,
        "/approve",
        Some(&proof),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(proof_spent(&proof).await);
    let (at, by, enforced, _) = approval(verified).await;
    assert!(at.is_some() && !enforced);
    assert_eq!(by, Some(fx.owner.id));
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_domain_verified_by_an_organization_with_no_enterprise_start_is_approved_at_once() {
    let Some(fx) = fx().await else { return };
    let orgs = fx.state.storage.organizations();
    // A clinic: no draft has ever been saved (QB1).
    let (id, _) = add_domain(&fx, "clinic", false, false).await;
    let done = orgs.mark_domain_verified(id).await.unwrap();
    assert!(matches!(
        done,
        treato_storage::organizations::DomainVerifyResult::Verified(_)
    ));
    let (at, by, enforced, _) = approval(id).await;
    assert!(at.is_some(), "approved in the transaction that verified it");
    assert_eq!(by, None);
    assert!(!enforced);

    // From the first draft, a domain that verifies waits for an owner.
    fx.draft(None, &oidc("c"), &fx.admin).await;
    let (id, _) = add_domain(&fx, "hospital", false, false).await;
    orgs.mark_domain_verified(id).await.unwrap();
    let (at, _, _, verified) = approval(id).await;
    assert!(verified && at.is_none());
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn removing_a_domain_takes_the_links_of_ordinary_accounts_and_not_of_managed_ones() {
    let Some(fx) = fx().await else { return };
    fx.go_live("live-client").await;
    let (id, domain) = add_domain(&fx, "gone", true, true).await;
    fx.state
        .storage
        .organizations()
        .set_jit_domains(fx.org.id, std::slice::from_ref(&domain))
        .await
        .unwrap();
    let ordinary = user_on(&fx, &domain).await;
    let managed = user_on(&fx, &domain).await;
    let elsewhere = make_user(&fx.state, UserStatus::Active, UserRole::User).await;
    for u in [&ordinary, &managed, &elsewhere] {
        link(&fx, u).await;
    }
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    sqlx::query("UPDATE users SET managed_by_org_id = $2 WHERE id = $1")
        .bind(managed.id)
        .bind(fx.org.id)
        .execute(&pool)
        .await
        .unwrap();
    let bound_ordinary = bound_sessions(&fx.state, &ordinary, fx.org.id).await;
    let bound_managed = bound_sessions(&fx.state, &managed, fx.org.id).await;

    // An approved domain is removed by an owner with the proof, not by an admin.
    let proof = domain_proof(&fx).await;
    let res = dcall(&fx, &fx.admin_token, Method::DELETE, id, "", Some(&proof)).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(code(&res), "owner_required");
    let res = dcall(&fx, &fx.owner_token, Method::DELETE, id, "", None).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(code(&res), "step_up_required");
    assert!(has_link(&fx, &ordinary).await);

    let res = dcall(&fx, &fx.owner_token, Method::DELETE, id, "", Some(&proof)).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    assert!(proof_spent(&proof).await);
    assert!(
        !has_link(&fx, &ordinary).await,
        "an ordinary account's link goes"
    );
    assert!(
        has_link(&fx, &managed).await,
        "a managed account keeps its link"
    );
    assert!(
        has_link(&fx, &elsewhere).await,
        "an account with no address on it keeps its link"
    );
    let revoked = |s: Uuid| {
        let state = fx.state.clone();
        async move {
            state
                .storage
                .sessions()
                .get(s)
                .await
                .unwrap()
                .unwrap()
                .is_revoked
        }
    };
    assert!(revoked(bound_ordinary.bearer_session).await);
    assert!(revoked(bound_ordinary.cookie_session).await);
    assert!(!revoked(bound_managed.bearer_session).await);
    // No JIT match, no row.
    assert_eq!(
        fx.state
            .storage
            .organizations()
            .jit_org_for_email_domain(&domain)
            .await
            .unwrap(),
        None
    );
    assert!(fx
        .state
        .storage
        .organizations()
        .jit_domains(fx.org.id)
        .await
        .unwrap()
        .is_empty());
    // The alert an account reads, once, for the account that lost its link.
    let events = fx
        .state
        .storage
        .audit()
        .list_events(&treato_storage::audit::AuditEventFilter {
            organization_id: Some(fx.org.id),
            key_prefix: Some("Organization.Sso.LinksDeleted".into()),
            limit: 20,
            ..Default::default()
        })
        .await
        .unwrap()
        .events;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(
        events[0].metadata.as_ref().unwrap()["reason"],
        "domain_removed"
    );
    // The removal itself is audited, event-only.
    let removed = fx
        .state
        .storage
        .audit()
        .list_events(&treato_storage::audit::AuditEventFilter {
            organization_id: Some(fx.org.id),
            key_prefix: Some("Organization.Domain.Removed".into()),
            limit: 20,
            ..Default::default()
        })
        .await
        .unwrap()
        .events;
    assert_eq!(removed.len(), 1);
    assert!(
        treato_common::webhook::HookEvent::for_audit_key("Organization.Domain.Removed").is_none()
    );
    for u in [ordinary, managed, elsewhere] {
        let _ = fx.state.storage.users().delete(u.id).await;
    }
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_admin_may_remove_an_unapproved_domain_and_a_member_may_not() {
    let Some(fx) = fx().await else { return };
    let (id, _) = add_domain(&fx, "draft", true, false).await;
    let (other, _) = add_domain(&fx, "second", true, false).await;
    let member = make_user(&fx.state, UserStatus::Active, UserRole::User).await;
    fx.state
        .storage
        .organizations()
        .add_member(&treato_common::OrganizationMember::new(
            fx.org.id,
            member.id,
            MemberRole::Member,
        ))
        .await
        .unwrap();
    let (member_token, _) = session_token(&fx.state, &member).await;
    let res = dcall(&fx, &member_token, Method::DELETE, id, "", None).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    // No proof, no owner: an admin removes a domain that never governed.
    let res = dcall(&fx, &fx.admin_token, Method::DELETE, id, "", None).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    let res = dcall(&fx, &fx.admin_token, Method::DELETE, id, "", None).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    // The row is gone from the list; the other stays.
    let listed = list_domains(&fx, &fx.owner_token).await.json();
    let ids: Vec<Value> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].clone())
        .collect();
    assert_eq!(ids, vec![json!(other)]);
    let _ = fx.state.storage.users().delete(member.id).await;
    fx.cleanup().await;
}
