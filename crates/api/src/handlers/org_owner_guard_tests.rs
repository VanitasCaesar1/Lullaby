//! The legacy `PUT /organizations/:id` guard (enterprise SSO design §A.15, commit A15; Phase B,
//! B5b): only an owner or a platform admin changes how members sign in, with the anchored
//! `sso_policy_change` proof and every check of the policy route; enforcing SSO needs every owner
//! to have a way back in; a default role never becomes owner or admin; a settings field the body
//! leaves out keeps its stored value.
//!
//! DB-backed: every test returns at once without `LULLABY_TEST_DATABASE_URL`.

use axum::http::{Method, StatusCode};
use lullaby_common::factor::EnrolmentRecord;
use lullaby_common::{MemberRole, Organization, OrganizationMember, User, UserRole, UserStatus};
use serde_json::{json, Value};
use uuid::Uuid;

use axum::{body::Body, http::header, http::Request};
use chrono::Utc;
use lullaby_storage::{LinkedVia, SsoLink};

use super::console_guard::STEP_UP_HEADER;
use crate::middleware::suspension_tests::{call, make_user, session_token};
use crate::test_support::{
    app_for, mint_step_up_proof, send, test_database_url, test_state, TestResponse,
};
use crate::AppState;

struct Fx {
    state: AppState,
    app: axum::Router,
    org: Organization,
    owner: User,
    users: Vec<Uuid>,
}

impl Fx {
    async fn new() -> Self {
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let owner = make_user(&state, UserStatus::Active, UserRole::User).await;
        let tag = Uuid::new_v4().simple().to_string();
        let org = Organization::new(format!("Guard {tag}"), format!("guard-{tag}"), owner.id);
        let store = state.storage.organizations();
        store.create_organization(&org).await.unwrap();
        store
            .add_member(&OrganizationMember::new(
                org.id,
                owner.id,
                MemberRole::Owner,
            ))
            .await
            .unwrap();
        Self {
            state,
            app,
            org,
            users: vec![owner.id],
            owner,
        }
    }

    async fn member(&mut self, role: MemberRole) -> String {
        let user = make_user(&self.state, UserStatus::Active, UserRole::User).await;
        self.users.push(user.id);
        self.state
            .storage
            .organizations()
            .add_member(&OrganizationMember::new(self.org.id, user.id, role))
            .await
            .unwrap();
        session_token(&self.state, &user).await.0
    }

    /// The authenticator app, enabled and recorded as enrolled by a password sign-in. The
    /// organization has no enterprise start yet, so it is anchored.
    async fn give_break_glass(&self, user: &User) {
        let mut u = self
            .state
            .storage
            .users()
            .get(user.id)
            .await
            .unwrap()
            .unwrap();
        u.totp_secret = Some("JBSWY3DPEHPK3PXP".to_string());
        u.totp_enabled = true;
        self.state.storage.users().update(&u).await.unwrap();
        self.state
            .storage
            .users()
            .set_mfa(
                u.id,
                u.totp_secret.as_deref(),
                u.totp_enabled,
                &u.backup_codes,
            )
            .await
            .unwrap();
        self.state
            .storage
            .users()
            .record_totp_enrolment(
                user.id,
                &EnrolmentRecord {
                    amr: Some(vec!["password".to_string()]),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
    }

    async fn put(&self, token: &str, body: Value) -> TestResponse {
        call(
            &self.app,
            Method::PUT,
            &format!("/organizations/{}", self.org.id),
            token,
            Some(body),
        )
        .await
    }

    /// `PUT` with a `sso_policy_change` proof minted for `user` in the session behind `token`.
    async fn put_proved(&self, user: &User, body: Value) -> TestResponse {
        let (token, session) = session_token(&self.state, user).await;
        let proof = mint_step_up_proof(
            &self.state,
            user.id,
            session,
            "sso_policy_change",
            Some("totp"),
            Some(self.org.id),
        )
        .await;
        let req = Request::builder()
            .method(Method::PUT)
            .uri(format!("/organizations/{}", self.org.id))
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header(STEP_UP_HEADER, proof)
            .body(Body::from(body.to_string()))
            .unwrap();
        send(&self.app, req).await
    }

    /// A live OIDC connection, a verified test of it, and a link for `linked` under its key:
    /// what enforcing SSO needs before the owners are counted.
    async fn live_and_tested(&self, linked: &User) {
        let mut org = self.stored().await;
        let config = lullaby_common::SsoConfig::Oidc(lullaby_common::OidcConfig {
            issuer: "https://idp.example.test".into(),
            client_id: format!("c-{}", self.org.id.simple()),
            client_secret: "s".into(),
            authorization_endpoint: None,
            token_endpoint: None,
            userinfo_endpoint: None,
            jwks_uri: None,
            scopes: vec!["openid".into()],
            claim_mapping: lullaby_common::OidcClaimMapping::default(),
            idp_enforces_mfa: false,
        });
        org.sso_config = Some(config.clone());
        let store = self.state.storage.organizations();
        store.update_organization(&org).await.unwrap();
        let version = store
            .sso_versions(org.id)
            .await
            .unwrap()
            .unwrap()
            .config_version;
        self.state
            .storage
            .sso_tests()
            .insert(&lullaby_storage::NewSsoTestResult {
                organization_id: org.id,
                target: "live".into(),
                version,
                actor_id: Some(linked.id),
                setup_link_id: None,
                verified: true,
                reason: None,
                idp_mfa: None,
                result: json!({}),
            })
            .await
            .unwrap();
        let mut tx = self.state.storage.begin().await.unwrap();
        self.state
            .storage
            .sso_links()
            .insert_in(
                &mut tx,
                &SsoLink {
                    organization_id: org.id,
                    idp_key: super::sso_key::connection_idp_key(&config).unwrap(),
                    subject: format!("sub-{}", linked.id.simple()),
                    name_id_format: None,
                    user_id: linked.id,
                    linked_at: Utc::now(),
                    linked_via: LinkedVia::Proof,
                },
            )
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    async fn stored(&self) -> Organization {
        self.state
            .storage
            .organizations()
            .get_organization(self.org.id)
            .await
            .unwrap()
            .unwrap()
    }

    async fn cleanup(self) {
        let _ = self
            .state
            .storage
            .organizations()
            .delete_organization(self.org.id)
            .await;
        for id in self.users {
            let _ = self.state.storage.users().delete(id).await;
        }
    }
}

fn settings(enforce: bool, password: bool, provision: bool, role: &str) -> Value {
    json!({ "settings": {
        "enforce_sso": enforce,
        "allow_password_login": password,
        "auto_provision_users": provision,
        "default_role": role,
    }})
}

#[tokio::test(flavor = "multi_thread")]
async fn an_org_admin_cannot_change_how_members_sign_in() {
    if test_database_url().is_none() {
        return;
    }
    let mut fx = Fx::new().await;
    fx.give_break_glass(&fx.owner.clone()).await;
    let admin = fx.member(MemberRole::Admin).await;

    for body in [
        settings(true, true, true, "member"),
        settings(false, false, true, "member"),
        settings(false, true, false, "member"),
    ] {
        let res = fx.put(&admin, body.clone()).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{body}: {}", res.text());
        assert_eq!(res.json()["error"], "owner_required");
    }
    let stored = fx.stored().await.settings;
    assert!(!stored.enforce_sso && stored.allow_password_login && stored.auto_provision_users);

    // The same values sent back, with a new name, is no change of those fields.
    let mut body = settings(false, true, true, "member");
    body["name"] = json!("Renamed by the admin");
    let res = fx.put(&admin, body).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(fx.stored().await.name, "Renamed by the admin");

    // And an admin cannot make new members admins by way of the default role.
    for role in ["admin", "owner"] {
        let res = fx.put(&admin, settings(false, true, true, role)).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
        assert_eq!(res.json()["error"], "invalid_default_role");
    }
    assert_eq!(fx.stored().await.settings.default_role, MemberRole::Member);
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn enforcing_with_a_stranded_owner_is_refused_with_the_count() {
    if test_database_url().is_none() {
        return;
    }
    let mut fx = Fx::new().await;
    // A second owner seat, also with nothing to sign in with but SSO.
    let co_owner = make_user(&fx.state, UserStatus::Active, UserRole::User).await;
    fx.users.push(co_owner.id);
    fx.state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(
            fx.org.id,
            co_owner.id,
            MemberRole::Owner,
        ))
        .await
        .unwrap();
    let owner = fx.owner.clone();
    // The owner's authenticator app predates the enterprise start, so it is anchored.
    fx.give_break_glass(&owner).await;

    // Every check of the policy route holds here: no connection first.
    let res = fx
        .put_proved(&owner, settings(true, true, true, "member"))
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json()["error"], "sso_not_live");

    fx.live_and_tested(&owner).await;
    let res = fx
        .put_proved(&owner, settings(true, true, true, "member"))
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    let body = res.json();
    assert_eq!(body["error"], "owner_stranded", "{body}");
    assert_eq!(body["stranded_owners"], 1, "{body}");
    assert!(!fx.stored().await.settings.enforce_sso);

    // Without the stranded owner, enforcement goes through.
    fx.state
        .storage
        .organizations()
        .remove_member(fx.org.id, co_owner.id)
        .await
        .unwrap();
    let res = fx
        .put_proved(&owner, settings(true, true, true, "member"))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(fx.stored().await.settings.enforce_sso);
    // Switching it back off is checked for nothing but the owner and the proof.
    let res = fx
        .put_proved(&owner, settings(false, true, true, "member"))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_settings_patch_keeps_what_it_leaves_out_and_needs_the_proof() {
    if test_database_url().is_none() {
        return;
    }
    let fx = Fx::new().await;
    let owner = fx.owner.clone();
    let owner_token = session_token(&fx.state, &owner).await.0;

    // A security field without the proof: refused, nothing written.
    let res = fx
        .put(
            &owner_token,
            json!({ "settings": { "auto_provision_users": false } }),
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(res.json()["error"], "step_up_required");
    assert!(fx.stored().await.settings.auto_provision_users);

    // With it, one field changes and the others stay as stored (the old code reset them).
    let res = fx
        .put_proved(
            &owner,
            json!({ "settings": { "allow_password_login": false } }),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let stored = fx.stored().await.settings;
    assert!(!stored.allow_password_login);
    assert!(stored.auto_provision_users);
    assert!(!stored.enforce_sso);
    assert_eq!(stored.default_role, MemberRole::Member);

    // A name-only `PUT`, and a no-op settings body, need no proof.
    let res = fx.put(&owner_token, json!({ "name": "Renamed" })).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = fx
        .put(
            &owner_token,
            json!({ "settings": { "allow_password_login": false } }),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(fx.stored().await.name, "Renamed");
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_platform_admin_may_change_the_fields_with_the_proof() {
    if test_database_url().is_none() {
        return;
    }
    let fx = Fx::new().await;
    let admin = make_user(&fx.state, UserStatus::Active, UserRole::Admin).await;
    let token = session_token(&fx.state, &admin).await.0;
    let body = json!({ "settings": { "auto_provision_users": false } });
    let res = fx.put(&token, body.clone()).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    let res = fx.put_proved(&admin, body).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(!fx.stored().await.settings.auto_provision_users);
    let _ = fx.state.storage.users().delete(admin.id).await;
    fx.cleanup().await;
}
