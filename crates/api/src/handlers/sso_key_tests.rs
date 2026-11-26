//! IdP key changes and their carry-over (enterprise SSO design, Phase B, commit B4): an approval
//! that changes the key leaves the old links dormant and records the change; `status` counts the
//! links by class; an owner carries chosen classes over, once; a later change supersedes an open
//! one and removing the connection closes it.
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use chrono::Utc;
use lullaby_common::{
    DomainVerification, MemberRole, Organization, OrganizationMember, SsoIdentity, SsoProviderType,
    User, VerificationMethod,
};
use lullaby_storage::{Initiated, LinkedVia, SsoLink};
use serde_json::{json, Value};
use uuid::Uuid;

use super::console_guard::STEP_UP_HEADER;
use super::sso_approval_tests::{fx, oidc, proof_spent, Fx};
use super::sso_flow::{dry_run, Attempt, LinkKey, Verdict};
use super::sso_key::connection_idp_key;
use crate::test_support::{mint_step_up_proof, send, TestResponse};

fn code(res: &TestResponse) -> Value {
    res.json()["error"].clone()
}

fn key_of(client_id: &str) -> String {
    connection_idp_key(&oidc(client_id)).unwrap()
}

/// Submit and approve a draft of `client_id` as the fixture's admin and owner. The response.
async fn approve(fx: &Fx, client_id: &str) -> TestResponse {
    let v = fx.draft(None, &oidc(client_id), &fx.admin).await;
    let res = fx
        .call(
            &fx.admin_token,
            Method::POST,
            "/draft/submit",
            Some(v),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let proof = fx.owner_proof().await;
    fx.call(
        &fx.owner_token,
        Method::POST,
        "/draft/approve",
        Some(v),
        Some(&proof),
    )
    .await
}

async fn carry(fx: &Fx, token: &str, classes: Value, proof: Option<&str>) -> TestResponse {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(fx.uri("/key-change/carry-over"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(p) = proof {
        builder = builder.header(STEP_UP_HEADER, p);
    }
    send(
        &fx.app,
        builder
            .body(Body::from(json!({ "classes": classes }).to_string()))
            .unwrap(),
    )
    .await
}

async fn carry_proof(fx: &Fx) -> String {
    mint_step_up_proof(
        &fx.state,
        fx.owner.id,
        fx.owner_session,
        "sso_links_carry",
        Some("totp"),
        Some(fx.org.id),
    )
    .await
}

async fn status(fx: &Fx) -> Value {
    let res = fx
        .call(&fx.owner_token, Method::GET, "/status", None, None)
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    res.json()
}

async fn link(fx: &Fx, user_id: Uuid, key: &str, via: LinkedVia) -> String {
    let subject = format!("sub-{}", Uuid::new_v4().simple());
    let mut tx = fx.state.storage.begin().await.unwrap();
    fx.state
        .storage
        .sso_links()
        .insert_in(
            &mut tx,
            &SsoLink {
                organization_id: fx.org.id,
                idp_key: key.to_string(),
                subject: subject.clone(),
                name_id_format: None,
                user_id,
                linked_at: Utc::now(),
                linked_via: via,
            },
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    subject
}

/// A user with a verified address `local@domain`, optionally with a seat here.
async fn person(fx: &mut Fx, local: &str, domain: &str, seat: Option<MemberRole>) -> User {
    let mut user = User::new(format!("{local}@{domain}"), "not-a-real-hash".into());
    user.email_verified = true;
    fx.state.storage.users().create(&user).await.unwrap();
    fx.users.push(user.id);
    if let Some(role) = seat {
        fx.state
            .storage
            .organizations()
            .add_member(&OrganizationMember::new(fx.org.id, user.id, role))
            .await
            .unwrap();
    }
    user
}

/// An approved domain of the fixture's organization.
async fn domain(fx: &Fx) -> String {
    let domain = format!("k{}.example.invalid", fx.org.id.simple());
    fx.state
        .storage
        .organizations()
        .create_domain_verification(&DomainVerification {
            id: Uuid::new_v4(),
            organization_id: fx.org.id,
            domain: domain.clone(),
            verification_method: VerificationMethod::DnsText,
            verification_token: "t".into(),
            verified: true,
            verified_at: Some(Utc::now()),
            created_at: Utc::now(),
        })
        .await
        .unwrap();
    domain
}

fn attempt(email: &str, idp_key: &str, subject: &str) -> Attempt {
    Attempt {
        identity: SsoIdentity {
            provider_type: SsoProviderType::Oidc,
            external_id: subject.into(),
            email: email.into(),
            name: None,
            groups: Vec::new(),
            raw_attributes: json!({}),
        },
        key: LinkKey {
            idp_key: idp_key.into(),
            subject: subject.into(),
            name_id_format: None,
        },
        email_verified: true,
        idp_mfa: false,
        initiated: Initiated::Sp,
        flow_id: None,
        idp_session_hash: None,
    }
}

async fn org_now(fx: &Fx) -> Organization {
    fx.state
        .storage
        .organizations()
        .get_organization(fx.org.id)
        .await
        .unwrap()
        .unwrap()
}

/// One link of each class under the live key `client-1`; the people, in class order.
async fn one_link_per_class(fx: &mut Fx, domain: &str) -> [(User, String); 5] {
    let old = key_of("client-1");
    let owner = fx.owner.clone();
    let admin = fx.admin.clone();
    // An owner of another organization, with only a member seat here.
    let privileged = person(fx, "priv", domain, Some(MemberRole::Member)).await;
    let elsewhere = Organization::new(
        format!("Else {}", Uuid::new_v4().simple()),
        format!("else-{}", Uuid::new_v4().simple()),
        privileged.id,
    );
    fx.state
        .storage
        .organizations()
        .create_organization(&elsewhere)
        .await
        .unwrap();
    let migrated = person(fx, "migr", domain, Some(MemberRole::Member)).await;
    let other = person(fx, "other", domain, Some(MemberRole::Member)).await;
    let s_owner = link(fx, owner.id, &old, LinkedVia::Proof).await;
    let s_admin = link(fx, admin.id, &old, LinkedVia::Proof).await;
    let s_priv = link(fx, privileged.id, &old, LinkedVia::Proof).await;
    let s_migr = link(fx, migrated.id, &old, LinkedVia::Migrated).await;
    let s_other = link(fx, other.id, &old, LinkedVia::Provisioned).await;
    [
        (owner, s_owner),
        (admin, s_admin),
        (privileged, s_priv),
        (migrated, s_migr),
        (other, s_other),
    ]
}

async fn cleanup(fx: Fx) {
    // Organizations the privileged person owns go with them; ours goes in `Fx::cleanup`.
    for id in &fx.users {
        let _ = sqlx::query("DELETE FROM organizations WHERE owner_id = $1 AND id <> $2")
            .bind(id)
            .bind(fx.org.id)
            .execute(
                &sqlx::PgPool::connect(&crate::test_support::test_database_url().unwrap())
                    .await
                    .unwrap(),
            )
            .await;
    }
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_key_leaves_the_old_links_dormant_and_counted_by_class() {
    let Some(mut fx) = fx().await else { return };
    let domain = domain(&fx).await;
    fx.go_live("client-1").await;
    let people = one_link_per_class(&mut fx, &domain).await;
    let (other, subject) = &people[4];

    // Under the live key the linked person signs in.
    let live = org_now(&fx).await.sso_config.unwrap();
    let before = dry_run(
        &fx.state,
        &org_now(&fx).await,
        &live,
        &attempt(&other.email, &key_of("client-1"), subject),
    )
    .await
    .unwrap();
    assert_eq!(before, Verdict::WouldSignIn);
    assert!(status(&fx).await["key_change"].is_null());

    // A draft with another client id is a new key: approved, it records the change.
    let res = approve(&fx, "client-2").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["key_changed"], true);
    let live = org_now(&fx).await.sso_config.unwrap();
    let after = dry_run(
        &fx.state,
        &org_now(&fx).await,
        &live,
        &attempt(&other.email, &key_of("client-2"), subject),
    )
    .await
    .unwrap();
    assert_eq!(
        after,
        Verdict::WouldNeedProof,
        "the old link no longer matches"
    );

    let change = &status(&fx).await["key_change"];
    assert_eq!(change["open"], true);
    // The owner of another organization counts as privileged, not as other.
    assert_eq!(
        change["counts"],
        json!({ "owner": 1, "admin": 1, "privileged": 1, "migrated": 1, "other": 1 })
    );
    // The old links are still there.
    for (user, subject) in &people {
        let found = fx
            .state
            .storage
            .sso_links()
            .get(fx.org.id, &key_of("client-1"), subject)
            .await
            .unwrap();
        assert_eq!(found.map(|l| l.user_id), Some(user.id));
    }
    cleanup(fx).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_carry_over_copies_only_the_chosen_classes_and_only_once() {
    let Some(mut fx) = fx().await else { return };
    let domain = domain(&fx).await;
    fx.go_live("client-1").await;
    let people = one_link_per_class(&mut fx, &domain).await;
    let res = approve(&fx, "client-2").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    // Refusals spend nothing: no proof, an admin, a class nobody has.
    let res = carry(&fx, &fx.owner_token, json!(["other"]), None).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(code(&res), "step_up_required");
    let admin_proof = mint_step_up_proof(
        &fx.state,
        fx.admin.id,
        fx.admin_session,
        "sso_links_carry",
        Some("totp"),
        Some(fx.org.id),
    )
    .await;
    let res = carry(&fx, &fx.admin_token, json!(["other"]), Some(&admin_proof)).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(code(&res), "owner_required");
    let proof = carry_proof(&fx).await;
    for bad in [json!([]), json!(["everyone"])] {
        let res = carry(&fx, &fx.owner_token, bad, Some(&proof)).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
        assert_eq!(code(&res), "invalid_classes");
    }
    assert!(!proof_spent(&proof).await);

    // `other` only: one link copied, as `carried`, under the new key.
    let res = carry(&fx, &fx.owner_token, json!(["other"]), Some(&proof)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(
        res.json()["copied"],
        json!({ "owner": 0, "admin": 0, "privileged": 0, "migrated": 0, "other": 1 })
    );
    assert!(proof_spent(&proof).await);
    let links = fx.state.storage.sso_links();
    for (i, (user, subject)) in people.iter().enumerate() {
        let carried = links
            .get(fx.org.id, &key_of("client-2"), subject)
            .await
            .unwrap();
        if i == 4 {
            let carried = carried.expect("carried");
            assert_eq!(carried.user_id, user.id);
            assert_eq!(carried.linked_via, LinkedVia::Carried);
        } else {
            assert!(carried.is_none(), "class {i} was not chosen");
        }
    }
    let change = &status(&fx).await["key_change"];
    assert_eq!(change["open"], false);
    assert!(change["carried_at"].is_string());

    // Once.
    let again = carry_proof(&fx).await;
    let res = carry(&fx, &fx.owner_token, json!(["owner"]), Some(&again)).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "already_carried");
    assert!(!proof_spent(&again).await);
    cleanup(fx).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_key_records_nothing_and_a_later_change_or_removal_closes_an_open_one() {
    let Some(fx) = fx().await else { return };
    fx.go_live("client-1").await;

    // The same client id (another secret, other scopes) is the same key: no change.
    let v = {
        let mut same = oidc("client-1");
        if let lullaby_common::SsoConfig::Oidc(c) = &mut same {
            c.scopes = vec!["openid".into(), "email".into()];
        }
        fx.draft(None, &same, &fx.admin).await
    };
    fx.call(
        &fx.admin_token,
        Method::POST,
        "/draft/submit",
        Some(v),
        None,
    )
    .await;
    let proof = fx.owner_proof().await;
    let res = fx
        .call(
            &fx.owner_token,
            Method::POST,
            "/draft/approve",
            Some(v),
            Some(&proof),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["key_changed"], false);
    let changes = fx.state.storage.sso_key_changes();
    assert!(changes.latest(fx.org.id).await.unwrap().is_none());

    // Two changes: the second supersedes the first, whose links can no longer be carried.
    assert_eq!(approve(&fx, "client-2").await.status, StatusCode::OK);
    let first = changes.latest(fx.org.id).await.unwrap().unwrap();
    assert_eq!(
        (first.old_idp_key.as_str(), first.new_idp_key.as_str()),
        (key_of("client-1").as_str(), key_of("client-2").as_str())
    );
    assert_eq!(approve(&fx, "client-3").await.status, StatusCode::OK);
    let second = changes.latest(fx.org.id).await.unwrap().unwrap();
    assert_ne!(second.id, first.id);
    assert_eq!(second.old_idp_key, key_of("client-2"));
    assert!(second.is_open());
    let open: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sso_key_changes WHERE organization_id = $1 AND carried_at IS NULL",
    )
    .bind(fx.org.id)
    .fetch_one(
        &sqlx::PgPool::connect(&crate::test_support::test_database_url().unwrap())
            .await
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(open, 1);
    let superseded: Option<String> =
        sqlx::query_scalar("SELECT carried->>'closed' FROM sso_key_changes WHERE id = $1")
            .bind(first.id)
            .fetch_one(
                &sqlx::PgPool::connect(&crate::test_support::test_database_url().unwrap())
                    .await
                    .unwrap(),
            )
            .await
            .unwrap();
    assert_eq!(superseded.as_deref(), Some("superseded"));

    // Removing the connection closes the open change.
    let proof = fx.owner_proof().await;
    let res = fx
        .call(&fx.owner_token, Method::DELETE, "", None, Some(&proof))
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    let closed = changes.latest(fx.org.id).await.unwrap().unwrap();
    assert_eq!(closed.closed_reason(), Some("removed"));
    let res = carry(
        &fx,
        &fx.owner_token,
        json!(["other"]),
        Some(&carry_proof(&fx).await),
    )
    .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "key_change_closed");

    // Reconnecting after a removal has no live key to differ from: no change.
    assert_eq!(approve(&fx, "client-9").await.json()["key_changed"], false);
    fx.cleanup().await;
}
