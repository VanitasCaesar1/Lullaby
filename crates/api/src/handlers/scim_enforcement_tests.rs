//! E5b: what an authoritative directory does to sign-in, seats, auto-provisioning and auto-join,
//! against a database (see `sso_directory_tests`); `observing` changes nothing.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use chrono::Utc;
use lullaby_common::{
    MemberRole, OrganizationMember, SsoIdentity, SsoProviderType, User, UserStatus,
};
use lullaby_storage::{Initiated, LinkedVia, SsoLink};
use serde_json::{json, Value};
use uuid::Uuid;

use super::console_guard::STEP_UP_HEADER;
use super::sso_approval_tests::{fx_with, Fx};
use super::sso_domain_approval_tests::add_domain;
use super::sso_flow::{sign_in, Attempt, LinkKey, Outcome};
use crate::test_support::{mint_step_up_proof, send, test_database_url, test_state_with};

struct E {
    fx: Fx,
    domain: String,
    directory: Uuid,
}

async fn e(state: &str) -> Option<E> {
    test_database_url()?;
    let fx = fx_with(test_state_with(|c| c.security.scim_enabled = true).await).await;
    let (_, domain) = add_domain(&fx, "enf", true, true).await;
    let mut tx = fx.state.storage.begin().await.unwrap();
    let dir = fx
        .state
        .storage
        .scim()
        .create_directory_in(&mut tx, fx.org.id, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    sqlx::query("UPDATE scim_directories SET state = $2 WHERE id = $1")
        .bind(dir.id)
        .bind(state)
        .execute(
            &sqlx::PgPool::connect(&test_database_url().unwrap())
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    Some(E {
        fx,
        domain,
        directory: dir.id,
    })
}

fn attempt(email: &str, subject: &str) -> Attempt {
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
            idp_key: "oidc|https://idp.example.test|client-1".into(),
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

impl E {
    async fn org(&self) -> lullaby_common::Organization {
        self.fx
            .state
            .storage
            .organizations()
            .get_organization(self.fx.org.id)
            .await
            .unwrap()
            .unwrap()
    }

    /// A linked account on the organization's domain with a seat and a directory user.
    async fn member(&self, subject: &str, directory_user: Option<bool>) -> User {
        let mut user = User::new(
            format!("m-{}@{}", Uuid::new_v4().simple(), self.domain),
            String::new(),
        );
        user.email_verified = true;
        user.status = UserStatus::Active;
        self.fx.state.storage.users().create(&user).await.unwrap();
        let orgs = self.fx.state.storage.organizations();
        orgs.add_member(&OrganizationMember::new(
            self.fx.org.id,
            user.id,
            MemberRole::Member,
        ))
        .await
        .unwrap();
        let mut tx = self.fx.state.storage.begin().await.unwrap();
        self.fx
            .state
            .storage
            .sso_links()
            .insert_in(
                &mut tx,
                &SsoLink {
                    organization_id: self.fx.org.id,
                    idp_key: "oidc|https://idp.example.test|client-1".into(),
                    subject: subject.into(),
                    name_id_format: None,
                    user_id: user.id,
                    linked_at: Utc::now(),
                    linked_via: LinkedVia::Proof,
                },
            )
            .await
            .unwrap();
        if let Some(active) = directory_user {
            let resource = json!({"userName": user.email});
            self.fx
                .state
                .storage
                .scim()
                .insert_user_in(
                    &mut tx,
                    &lullaby_storage::scim::NewScimUser {
                        directory_id: self.directory,
                        user_id: Some(user.id),
                        user_name: &user.email,
                        external_id: None,
                        work_email: Some(&user.email),
                        active,
                        display_name: None,
                        link_state: "linked",
                        resource: &resource,
                    },
                )
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();
        user
    }

    async fn code(&self, user: &User, subject: &str) -> String {
        match sign_in(
            &self.fx.state,
            &self.org().await,
            attempt(&user.email, subject),
        )
        .await
        {
            Ok(Outcome::SignedIn(_)) => "signed_in".into(),
            Ok(Outcome::NeedsProof(_)) => "needs_proof".into(),
            Err((_, e)) => e.code().to_string(),
        }
    }

    async fn cleanup(&self) {
        let _ = self
            .fx
            .state
            .storage
            .organizations()
            .delete_organization(self.fx.org.id)
            .await;
        for id in &self.fx.users {
            let _ = self.fx.state.storage.users().delete(*id).await;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_authoritative_directory_signs_in_only_the_people_it_lists_as_active() {
    let Some(e) = e("authoritative").await else {
        return;
    };
    let listed = e.member("s-listed", Some(true)).await;
    let unknown = e.member("s-unknown", None).await;
    let off = e.member("s-off", Some(false)).await;
    assert_eq!(e.code(&listed, "s-listed").await, "signed_in");
    assert_eq!(e.code(&unknown, "s-unknown").await, "sso_not_provisioned");
    assert_eq!(e.code(&off, "s-off").await, "sso_deprovisioned");
    // The account being suspended too still reads as deprovisioned (the directory rule is first).
    e.fx.state
        .storage
        .users()
        .set_status(off.id, UserStatus::Suspended)
        .await
        .unwrap();
    assert_eq!(e.code(&off, "s-off").await, "sso_deprovisioned");
    e.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_exempt_owner_signs_in_as_before_and_observing_changes_no_decision() {
    let Some(e) = e("authoritative").await else {
        return;
    };
    // The owner has no directory user and is not listed.
    let owner = e.member("s-owner", None).await;
    sqlx::query("UPDATE organizations SET owner_id = $2 WHERE id = $1")
        .bind(e.fx.org.id)
        .bind(owner.id)
        .execute(
            &sqlx::PgPool::connect(&test_database_url().unwrap())
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(e.code(&owner, "s-owner").await, "signed_in");
    e.cleanup().await;

    let Some(e) = e_observing().await else { return };
    let unknown = e.member("s-unknown", None).await;
    let off = e.member("s-off", Some(false)).await;
    assert_eq!(e.code(&unknown, "s-unknown").await, "signed_in");
    assert_eq!(e.code(&off, "s-off").await, "signed_in");
    e.cleanup().await;
}

async fn e_observing() -> Option<E> {
    e("observing").await
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_address_creates_no_account_or_seat_even_with_auto_provision_on() {
    let Some(e) = e("authoritative").await else {
        return;
    };
    assert!(e.org().await.settings.auto_provision_users, "on by default");
    let address = format!("new-{}@{}", Uuid::new_v4().simple(), e.domain);
    match sign_in(&e.fx.state, &e.org().await, attempt(&address, "s-new")).await {
        Err((_, err)) => assert_eq!(err.code(), "sso_not_provisioned"),
        Ok(_) => panic!("signed in"),
    }
    assert!(e
        .fx
        .state
        .storage
        .credentials()
        .find_accounts_by_email(&address)
        .await
        .unwrap()
        .is_empty());
    e.cleanup().await;
}

fn policy(fx: &Fx, body: Value, proof: &str) -> Request<Body> {
    Request::builder()
        .method(Method::PUT)
        .uri(format!("/organizations/{}/policy", fx.org.id))
        .header(header::AUTHORIZATION, format!("Bearer {}", fx.owner_token))
        .header(header::CONTENT_TYPE, "application/json")
        .header(STEP_UP_HEADER, proof)
        .body(Body::from(body.to_string()))
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn turning_auto_provision_on_is_409_while_authoritative_and_auto_join_is_refused() {
    let Some(e) = e("observing").await else {
        return;
    };
    let proof = |purpose: &'static str| {
        let fx = &e.fx;
        async move {
            mint_step_up_proof(
                &fx.state,
                fx.owner.id,
                fx.owner_session,
                purpose,
                Some("totp"),
                Some(fx.org.id),
            )
            .await
        }
    };
    // Observing: turning it off and on again works.
    let p = proof("sso_policy_change").await;
    assert_eq!(
        send(
            &e.fx.app,
            policy(&e.fx, json!({"auto_provision_users": false}), &p)
        )
        .await
        .status,
        StatusCode::OK
    );
    sqlx::query("UPDATE scim_directories SET state = 'authoritative' WHERE id = $1")
        .bind(e.directory)
        .execute(
            &sqlx::PgPool::connect(&test_database_url().unwrap())
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    let p = proof("sso_policy_change").await;
    let res = send(
        &e.fx.app,
        policy(&e.fx, json!({"auto_provision_users": true}), &p),
    )
    .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json()["error"], "directory_authoritative");

    // PUT /jit: setting auto-join is refused, clearing it is not.
    let jit = |body: Value| {
        Request::builder()
            .method(Method::PUT)
            .uri(format!("/organizations/{}/jit", e.fx.org.id))
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", e.fx.owner_token),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let res = send(
        &e.fx.app,
        jit(json!({"email_domains": [e.domain.clone()], "role_names": []})),
    )
    .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json()["error"], "directory_authoritative");
    let res = send(
        &e.fx.app,
        jit(json!({"email_domains": [], "role_names": []})),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    e.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_never_joins_an_organization_by_domain_while_the_directory_is_authoritative() {
    let Some(e) = e("observing").await else {
        return;
    };
    // Auto-join for the organization's domain, set while the directory only observes.
    let role =
        e.fx.state
            .storage
            .organizations()
            .list_template_roles(Some("organization"))
            .await
            .unwrap()
            .into_iter()
            .find(|r| r.name == "member")
            .unwrap();
    let orgs = e.fx.state.storage.organizations();
    orgs.set_jit_domains(e.fx.org.id, std::slice::from_ref(&e.domain))
        .await
        .unwrap();
    orgs.set_jit_roles(e.fx.org.id, &[role.id]).await.unwrap();
    let joiner = |n: u8| {
        let state = e.fx.state.clone();
        let domain = e.domain.clone();
        async move {
            let mut u = User::new(
                format!("j{n}-{}@{domain}", Uuid::new_v4().simple()),
                String::new(),
            );
            u.email_verified = true;
            state.storage.users().create(&u).await.unwrap();
            u
        }
    };
    let first = joiner(1).await;
    assert_eq!(
        super::jit::apply_jit_membership(&e.fx.state, &first).await,
        Some(e.fx.org.id)
    );
    assert!(e
        .fx
        .state
        .storage
        .organizations()
        .get_member(e.fx.org.id, first.id)
        .await
        .unwrap()
        .is_some());
    sqlx::query("UPDATE scim_directories SET state = 'authoritative' WHERE id = $1")
        .bind(e.directory)
        .execute(
            &sqlx::PgPool::connect(&test_database_url().unwrap())
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    let second = joiner(2).await;
    assert_eq!(
        super::jit::apply_jit_membership(&e.fx.state, &second).await,
        None
    );
    assert!(
        e.fx.state
            .storage
            .organizations()
            .get_member(e.fx.org.id, second.id)
            .await
            .unwrap()
            .is_none(),
        "no seat was made"
    );
    let _ = e.fx.state.storage.users().delete(first.id).await;
    let _ = e.fx.state.storage.users().delete(second.id).await;
    e.cleanup().await;
}
