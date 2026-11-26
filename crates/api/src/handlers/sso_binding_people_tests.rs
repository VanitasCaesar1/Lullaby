//! SSO-bound sessions: bound views, people limits and the organization guards (enterprise SSO
//! design §A.5, commit A7). Each handler named in the tables runs with a bound bearer session
//! and a bound cookie session; SSO sign-in does not set `sessions.sso_org_id` until phase A8,
//! so the sessions are bound by hand.
//!
//! DB-backed: every test returns at once without `LULLABY_TEST_DATABASE_URL`.

use axum::http::{Method, StatusCode};
use lullaby_common::{
    InviteeKind, MemberRole, Organization, OrganizationMember, Session, User, UserRole, UserStatus,
};
use lullaby_storage::organizations::NewInvitation;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::sso_binding_tests::{env, org_with};
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::test_support::{
    app_for, bound_sessions, test_database_url, test_state, BoundSessions, TestResponse, Via,
};
use crate::AppState;

const BOUND: &str = "sso_session_org_bound";

fn assert_bound_refusal(res: &TestResponse, what: &str) {
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{what}: {}", res.text());
    assert_eq!(res.json()["error"], BOUND, "{what}: {}", res.text());
}

// ---------------------------------------------------------------------------------------------
// Bound views
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn the_profile_of_a_bound_session_is_redacted() {
    if test_database_url().is_none() {
        return;
    }
    let e = env(&[]).await;
    // The person has things outside the organization: a phone and a recovery email.
    let mut full = e
        .state
        .storage
        .users()
        .get(e.user.id)
        .await
        .unwrap()
        .unwrap();
    full.phone = Some("+919999912345".into());
    full.phone_verified = true;
    full.recovery_email = Some("recovery@example.invalid".into());
    e.state.storage.users().update(&full).await.unwrap();
    // A plain session still sees everything.
    let (plain, _) = session_token(&e.state, &e.user).await;
    let res = crate::handlers::sign_in_experience::tests::authed(
        &e.app,
        Method::GET,
        "/profile",
        &plain,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["phone"], "+919999912345");

    for via in Via::BOTH {
        let res = e
            .bound
            .call(&e.app, via, Method::GET, "/profile", None)
            .await;
        assert_eq!(res.status, StatusCode::OK, "{via:?}: {}", res.text());
        let p = res.json();
        assert_eq!(p["email"], e.user.email, "{via:?}");
        assert!(p["phone"].is_null(), "{via:?}: no phone");
        assert_eq!(p["phone_verified"], false);
        assert!(p["recovery_email"].is_null(), "{via:?}: no recovery email");
        assert_eq!(p["linked_social"], json!([]), "{via:?}");
        assert_eq!(p["has_totp"], false);
        assert_eq!(p["has_passkeys"], false);
        assert_eq!(p["role"], "user");
        assert_eq!(p["security_alerts"]["password_changed"], false);
        let tenants = p["tenants"].as_array().expect("its own tenant");
        assert_eq!(tenants.len(), 1, "{via:?}: only org O");
        assert_eq!(tenants[0]["id"], e.org.to_string());
    }
    e.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bound_session_lists_and_revokes_only_its_orgs_sessions() {
    if test_database_url().is_none() {
        return;
    }
    let e = env(&[]).await;
    // A session of the same person that no IdP signed in (an app session).
    let (_, ordinary) = session_token(&e.state, &e.user).await;

    for via in Via::BOTH {
        let res = e
            .bound
            .call(&e.app, via, Method::GET, "/sessions", None)
            .await;
        assert_eq!(res.status, StatusCode::OK, "{via:?}: {}", res.text());
        let ids: Vec<String> = res.json()["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["id"].as_str().unwrap().to_string())
            .collect();
        assert!(
            ids.contains(&e.bound.session(via).to_string()),
            "{via:?}: its own"
        );
        assert!(
            !ids.contains(&ordinary.to_string()),
            "{via:?}: the ordinary session is not listed"
        );

        // Revoking the ordinary session is `404` and it stays live.
        let res = e
            .bound
            .call(
                &e.app,
                via,
                Method::DELETE,
                &format!("/sessions/{ordinary}"),
                None,
            )
            .await;
        assert_eq!(res.status, StatusCode::NOT_FOUND, "{via:?}: {}", res.text());
        let still = e
            .state
            .storage
            .sessions()
            .get(ordinary)
            .await
            .unwrap()
            .unwrap();
        assert!(!still.is_revoked, "{via:?}: still live");

        // A session of its own org can be revoked.
        let mut mine = Session::new(
            e.user.id,
            format!("hash-{}", Uuid::new_v4()),
            chrono::Utc::now() + chrono::Duration::hours(1),
        );
        mine.sso_org_id = Some(e.org);
        e.state.storage.sessions().create(&mine).await.unwrap();
        let res = e
            .bound
            .call(
                &e.app,
                via,
                Method::DELETE,
                &format!("/sessions/{}", mine.id),
                None,
            )
            .await;
        assert_eq!(
            res.status,
            StatusCode::NO_CONTENT,
            "{via:?}: {}",
            res.text()
        );
    }
    e.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bound_session_lists_only_its_org() {
    if test_database_url().is_none() {
        return;
    }
    let e = env(&[]).await;
    for via in Via::BOTH {
        let res = e
            .bound
            .call(&e.app, via, Method::GET, "/organizations", None)
            .await;
        assert_eq!(res.status, StatusCode::OK, "{via:?}: {}", res.text());
        let ids: Vec<String> = res
            .json()
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o["id"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(ids, vec![e.org.to_string()], "{via:?}");
    }
    e.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bound_session_accepts_the_terms_and_no_other_consent() {
    if test_database_url().is_none() {
        return;
    }
    let e = env(&[]).await;
    for via in Via::BOTH {
        let res = e
            .bound
            .call(
                &e.app,
                via,
                Method::POST,
                "/account/consents",
                Some(json!({"purpose": "marketing", "channel": "web"})),
            )
            .await;
        assert_bound_refusal(&res, &format!("{via:?} marketing consent"));
        let res = e
            .bound
            .call(
                &e.app,
                via,
                Method::DELETE,
                "/account/consents/marketing",
                None,
            )
            .await;
        assert_bound_refusal(&res, &format!("{via:?} withdraw"));
        // The terms purpose is not refused as a bound session (the notice may or may not
        // exist in this database: anything but the bound refusal is fine).
        let res = e
            .bound
            .call(
                &e.app,
                via,
                Method::POST,
                "/account/consents",
                Some(json!({"purpose": "account", "channel": "web"})),
            )
            .await;
        assert_ne!(res.json()["error"], BOUND, "{via:?} terms: {}", res.text());
        assert!(
            res.status.is_success(),
            "{via:?} terms: {} {}",
            res.status,
            res.text()
        );
        let res = e
            .bound
            .call(&e.app, via, Method::GET, "/account/legal/pending", None)
            .await;
        assert_eq!(res.status, StatusCode::OK, "{via:?}: {}", res.text());
    }
    e.cleanup().await;
}

// ---------------------------------------------------------------------------------------------
// People limits
// ---------------------------------------------------------------------------------------------

struct People {
    state: AppState,
    app: axum::Router,
    owner: User,
    org: Uuid,
    bound: BoundSessions,
    plain: User,
    admin: User,
    co_owner: User,
    users: Vec<Uuid>,
}

async fn member(state: &AppState, org: Uuid, role: MemberRole, template: &str) -> User {
    let user = make_user(state, UserStatus::Active, UserRole::User).await;
    let store = state.storage.organizations();
    store
        .add_member(&OrganizationMember::new(org, user.id, role))
        .await
        .unwrap();
    let ids = store
        .resolve_role_names(org, &[template.to_string()])
        .await
        .unwrap();
    store
        .set_member_roles(org, user.id, &[ids[0].id], None)
        .await
        .unwrap();
    user
}

/// An organization whose owner (`owner_id`, owner seat) has a bound bearer and cookie session in
/// it, with a plain member, an admin and a co-owner.
async fn people() -> People {
    crate::test_support::ensure_test_vocabulary().await;
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let owner = make_user(&state, UserStatus::Active, UserRole::User).await;
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(format!("People {tag}"), format!("people-{tag}"), owner.id);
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
    // The owner also holds the test vocabulary, so it may hand out `test_reader`.
    let ids: Vec<Uuid> = store
        .resolve_role_names(
            org.id,
            &[
                "owner".to_string(),
                crate::test_support::TEST_STAFF_ROLE.to_string(),
            ],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.id)
        .collect();
    store
        .set_member_roles(org.id, owner.id, &ids, None)
        .await
        .unwrap();
    let plain = member(&state, org.id, MemberRole::Member, "member").await;
    let admin = member(&state, org.id, MemberRole::Admin, "admin").await;
    let co_owner = member(&state, org.id, MemberRole::Owner, "owner").await;
    let bound = bound_sessions(&state, &owner, org.id).await;
    People {
        users: vec![owner.id, plain.id, admin.id, co_owner.id],
        state,
        app,
        owner,
        org: org.id,
        bound,
        plain,
        admin,
        co_owner,
    }
}

impl People {
    fn uri(&self, rest: &str) -> String {
        format!("/organizations/{}{rest}", self.org)
    }

    async fn call(
        &self,
        via: Via,
        method: Method,
        rest: &str,
        body: Option<Value>,
    ) -> TestResponse {
        self.bound
            .call(&self.app, via, method, &self.uri(rest), body)
            .await
    }

    async fn invitation(&self, template: &str) -> Uuid {
        let store = self.state.storage.organizations();
        let role = store
            .resolve_role_names(self.org, &[template.to_string()])
            .await
            .unwrap();
        let created = store
            .create_invitation(&NewInvitation {
                organization_id: self.org,
                inviter_id: self.owner.id,
                identifier: format!("seeded-{}@example.invalid", Uuid::new_v4()),
                kind: InviteeKind::Email,
                role_ids: vec![role[0].id],
                ttl: chrono::Duration::days(1),
                invitee_user_id: None,
            })
            .await
            .unwrap();
        match created {
            lullaby_storage::organizations::InvitationCreate::Created(c) => c.invitation.id,
            other => panic!("expected a created invitation, got {}", debug_kind(&other)),
        }
    }

    async fn cleanup(self) {
        let _ = self
            .state
            .storage
            .organizations()
            .delete_organization(self.org)
            .await;
        for id in &self.users {
            let _ = self.state.storage.users().delete(*id).await;
        }
    }
}

fn debug_kind(c: &lullaby_storage::organizations::InvitationCreate) -> &'static str {
    match c {
        lullaby_storage::organizations::InvitationCreate::Created(_) => "created",
        lullaby_storage::organizations::InvitationCreate::AlreadyPending => "already pending",
    }
}

fn email() -> String {
    format!("invitee-{}@example.invalid", Uuid::new_v4())
}

/// Invitation create and bulk: an admin role is refused, a plain role is allowed, and so is no role
/// that carries `org:members:write` or `org:settings:write`.
#[tokio::test(flavor = "multi_thread")]
async fn a_bound_session_invites_staff_and_never_an_admin() {
    if test_database_url().is_none() {
        return;
    }
    let p = people().await;
    // A custom template role with a managing scope, though it is not named owner or admin.
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    let manager = format!("manager_{}", &Uuid::new_v4().simple().to_string()[..8]);
    sqlx::query(
        "INSERT INTO roles (name, display_name, description, org_type, is_default, is_system) \
         VALUES ($1, 'Manager', 'test', 'organization', FALSE, FALSE)",
    )
    .bind(&manager)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO organization_role_scopes (org_role_id, scope_id) \
         SELECT r.id, s.id FROM roles r, organization_scopes s \
         WHERE r.name = $1 AND r.org_type = 'organization' AND s.name = 'org:members:write'",
    )
    .bind(&manager)
    .execute(&pool)
    .await
    .unwrap();

    for via in Via::BOTH {
        for role in ["admin", manager.as_str()] {
            let res = p
                .call(
                    via,
                    Method::POST,
                    "/invitations",
                    Some(json!({"identifier": email(), "kind": "email", "roles": [role]})),
                )
                .await;
            assert_bound_refusal(&res, &format!("{via:?} invite as {role}"));
            let res = p
                .call(
                    via,
                    Method::POST,
                    "/invitations/bulk",
                    Some(json!({"identifiers": [email()], "roles": [role]})),
                )
                .await;
            assert_bound_refusal(&res, &format!("{via:?} bulk invite as {role}"));
        }
        let res = p
            .call(
                via,
                Method::POST,
                "/invitations",
                Some(json!({"identifier": email(), "kind": "email", "roles": ["member"]})),
            )
            .await;
        assert_eq!(res.status, StatusCode::CREATED, "{via:?}: {}", res.text());
        let res = p
            .call(
                via,
                Method::POST,
                "/invitations/bulk",
                Some(json!({"identifiers": [email()], "roles": ["member"]})),
            )
            .await;
        assert_eq!(res.status, StatusCode::OK, "{via:?}: {}", res.text());
        assert_eq!(res.json()["created"], 1, "{via:?}");
        // Adding by email is an invitation, with the same limit.
        let res = p
            .call(
                via,
                Method::POST,
                "/members",
                Some(json!({"email": email(), "role": "admin"})),
            )
            .await;
        assert_bound_refusal(&res, &format!("{via:?} add as admin"));
        let res = p
            .call(
                via,
                Method::POST,
                "/members",
                Some(json!({"email": email(), "roles": [manager]})),
            )
            .await;
        assert_bound_refusal(&res, &format!("{via:?} add with a managing role"));
        let res = p
            .call(
                via,
                Method::POST,
                "/members",
                Some(json!({"email": email(), "roles": ["member"]})),
            )
            .await;
        assert_eq!(res.status, StatusCode::ACCEPTED, "{via:?}: {}", res.text());
    }
    let _ = sqlx::query("DELETE FROM roles WHERE name = $1 AND org_type = 'organization'")
        .bind(&manager)
        .execute(&pool)
        .await;
    p.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bound_session_cannot_resend_or_revoke_an_admin_invitation() {
    if test_database_url().is_none() {
        return;
    }
    let p = people().await;
    for via in Via::BOTH {
        let admin_inv = p.invitation("admin").await;
        let res = p
            .call(
                via,
                Method::POST,
                &format!("/invitations/{admin_inv}/resend"),
                None,
            )
            .await;
        assert_bound_refusal(&res, &format!("{via:?} resend an admin invitation"));
        let res = p
            .call(
                via,
                Method::DELETE,
                &format!("/invitations/{admin_inv}"),
                None,
            )
            .await;
        assert_bound_refusal(&res, &format!("{via:?} revoke an admin invitation"));

        // An ordinary invitation is not refused as a bound session.
        let plain_inv = p.invitation("member").await;
        let res = p
            .call(
                via,
                Method::POST,
                &format!("/invitations/{plain_inv}/resend"),
                None,
            )
            .await;
        assert_ne!(
            res.json()["error"],
            BOUND,
            "{via:?} resend plain: {}",
            res.text()
        );
        let res = p
            .call(
                via,
                Method::DELETE,
                &format!("/invitations/{plain_inv}"),
                None,
            )
            .await;
        assert_eq!(
            res.status,
            StatusCode::NO_CONTENT,
            "{via:?}: {}",
            res.text()
        );
    }
    p.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bound_session_cannot_grant_admin_or_change_an_admin_by_roles() {
    if test_database_url().is_none() {
        return;
    }
    let p = people().await;
    for via in Via::BOTH {
        for role in ["owner", "admin"] {
            let res = p
                .call(
                    via,
                    Method::PUT,
                    &format!("/members/{}/roles", p.plain.id),
                    Some(json!({"role_names": [role]})),
                )
                .await;
            assert_bound_refusal(&res, &format!("{via:?} grant {role}"));
        }
        let res = p
            .call(
                via,
                Method::PUT,
                &format!("/members/{}/roles", p.admin.id),
                Some(json!({"role_names": ["member"]})),
            )
            .await;
        assert_bound_refusal(&res, &format!("{via:?} change an admin's roles"));
        let res = p
            .call(
                via,
                Method::PUT,
                &format!("/members/{}/roles", p.plain.id),
                Some(json!({"role_names": [crate::test_support::TEST_READER_ROLE]})),
            )
            .await;
        assert_eq!(res.status, StatusCode::OK, "{via:?}: {}", res.text());
        let res = p
            .call(
                via,
                Method::PUT,
                &format!("/members/{}/roles", p.plain.id),
                Some(json!({"role_names": ["member"]})),
            )
            .await;
        assert_eq!(res.status, StatusCode::OK, "{via:?}: {}", res.text());
    }
    p.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bound_owner_cannot_promote_demote_or_remove_the_seats_that_manage() {
    if test_database_url().is_none() {
        return;
    }
    let p = people().await;
    for via in Via::BOTH {
        // update_member_role: promote to Admin, demote an admin, demote a co-owner.
        let res = p
            .call(
                via,
                Method::PUT,
                &format!("/members/{}", p.plain.id),
                Some(json!("admin")),
            )
            .await;
        assert_bound_refusal(&res, &format!("{via:?} promote to admin"));
        let res = p
            .call(
                via,
                Method::PUT,
                &format!("/members/{}", p.admin.id),
                Some(json!("member")),
            )
            .await;
        assert_bound_refusal(&res, &format!("{via:?} change an admin"));
        let res = p
            .call(
                via,
                Method::PUT,
                &format!("/members/{}", p.co_owner.id),
                Some(json!("member")),
            )
            .await;
        assert_bound_refusal(&res, &format!("{via:?} demote a co-owner"));
        let res = p
            .call(
                via,
                Method::PUT,
                &format!("/members/{}", p.plain.id),
                Some(json!("member")),
            )
            .await;
        assert_eq!(res.status, StatusCode::OK, "{via:?}: {}", res.text());

        // remove_member: a co-owner, an admin, the owner.
        for (who, name) in [
            (p.co_owner.id, "a co-owner"),
            (p.admin.id, "an admin"),
            (p.owner.id, "the owner"),
        ] {
            let res = p
                .call(via, Method::DELETE, &format!("/members/{who}"), None)
                .await;
            assert_bound_refusal(&res, &format!("{via:?} remove {name}"));
        }
    }
    // An ordinary member is removed, by the last request so the loop's members stay.
    let res = p
        .call(
            Via::Bearer,
            Method::DELETE,
            &format!("/members/{}", p.plain.id),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    p.cleanup().await;
}

// ---------------------------------------------------------------------------------------------
// Org guards: a bound session is refused in any other org before any membership read
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn every_org_guard_refuses_another_org_to_a_bound_session() {
    if test_database_url().is_none() {
        return;
    }
    let e = env(&[]).await;
    let other = e.other;
    let org = e.org;
    let uid = e.user.id;
    // (guard, method, route, body)
    let cases: Vec<(&str, Method, String, Option<Value>)> = vec![
        (
            "require_member",
            Method::GET,
            format!("/organizations/{other}"),
            None,
        ),
        (
            "require_manage",
            Method::GET,
            format!("/organizations/{other}/invitations"),
            None,
        ),
        (
            "require_org_admin",
            Method::GET,
            format!("/organizations/{other}/sso"),
            None,
        ),
        (
            "require_domain_admin",
            Method::GET,
            format!("/organizations/{other}/domains"),
            None,
        ),
        (
            "add_member",
            Method::POST,
            format!("/organizations/{other}/members"),
            Some(json!({"email": "x@example.invalid", "roles": ["member"]})),
        ),
        (
            "update_member_role",
            Method::PUT,
            format!("/organizations/{other}/members/{uid}"),
            Some(json!("member")),
        ),
        (
            "remove_member",
            Method::DELETE,
            format!("/organizations/{other}/members/{uid}"),
            None,
        ),
    ];
    for via in Via::BOTH {
        for (guard, method, uri, body) in &cases {
            let res = e
                .bound
                .call(&e.app, via, method.clone(), uri, body.clone())
                .await;
            assert_bound_refusal(&res, &format!("{via:?} {guard}"));
        }
        // Its own org is not refused as a bound session (the seat checks decide).
        let res = e
            .bound
            .call(
                &e.app,
                via,
                Method::GET,
                &format!("/organizations/{org}"),
                None,
            )
            .await;
        assert_eq!(res.status, StatusCode::OK, "{via:?}: {}", res.text());
    }
    // org_with keeps the unused-import check honest for the shared helper.
    let _ = org_with;
    e.cleanup().await;
}

// ---------------------------------------------------------------------------------------------
// Custom roles (OR2)
// ---------------------------------------------------------------------------------------------

/// A custom role is a bundle of scopes, so the limits of a bound session read its scopes like a
/// template role's: no role that carries `org:members:write`, `org:settings:write` or
/// `org:credentials:write` (`PRIVILEGED_SCOPES`) may be given by a bound session, and a member who
/// holds one is as untouchable as an admin. `org:billing:write` is administrative for role
/// authority but is not in `PRIVILEGED_SCOPES`, and stays as it is.
#[tokio::test(flavor = "multi_thread")]
async fn a_bound_session_cannot_be_granted_a_custom_role_with_privileged_scopes() {
    use lullaby_storage::org_custom_roles::NewCustomRole;

    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let owner = make_user(&state, UserStatus::Active, UserRole::User).await;
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(format!("CR {tag}"), format!("crbound-{tag}"), owner.id);
    let store = state.storage.organizations();
    store.create_organization(&org).await.unwrap();
    let roles = state.storage.custom_roles();
    let make_role = |slug: &'static str, scope: &'static str| {
        let roles = &roles;
        let org_id = org.id;
        async move {
            let scopes = vec![scope.to_string()];
            roles
                .create(&NewCustomRole {
                    organization_id: org_id,
                    slug,
                    display_name: slug,
                    description: None,
                    scopes: &scopes,
                    actor: None,
                })
                .await
                .unwrap()
        }
    };
    let ops = make_role("ops", "org:settings:write").await;
    let keys = make_role("keys", "org:credentials:write").await;
    let people = make_role("people-admin", "org:members:write").await;
    let view = make_role("reader-plus", "org:members:read").await;
    let billing = make_role("billing-only", "org:billing:write").await;

    let plain = make_user(&state, UserStatus::Active, UserRole::User).await;
    let holder = make_user(&state, UserStatus::Active, UserRole::User).await;
    let viewer = make_user(&state, UserStatus::Active, UserRole::User).await;
    for u in [&plain, &holder, &viewer] {
        store
            .add_member(&OrganizationMember::new(org.id, u.id, MemberRole::Member))
            .await
            .unwrap();
    }
    roles
        .set_member_roles(org.id, holder.id, &[ops.id], None)
        .await
        .unwrap();
    roles
        .set_member_roles(org.id, viewer.id, &[view.id], None)
        .await
        .unwrap();

    let bound = crate::sso_binding::SessionBinding {
        session_id: Some(Uuid::new_v4()),
        sso_org_id: Some(org.id),
    };
    let unbound = crate::sso_binding::SessionBinding::none();
    let limits = |binding: &crate::sso_binding::SessionBinding, target: Uuid, grant: Vec<Uuid>| {
        let state = state.clone();
        let org = org.clone();
        let binding = *binding;
        async move {
            crate::sso_binding::people_limits(
                &state,
                &binding,
                &org,
                Some(target),
                &[],
                None,
                &grant,
            )
            .await
        }
    };

    // Granting a role with a privileged scope is refused, each of the three.
    for role in [&ops, &keys, &people] {
        let err = limits(&bound, plain.id, vec![role.id]).await.unwrap_err();
        assert_eq!(err.status(), StatusCode::FORBIDDEN, "{}", role.slug);
        assert_eq!(err.code(), BOUND, "{}", role.slug);
    }
    // One of them among harmless ones is refused too.
    assert!(limits(&bound, plain.id, vec![view.id, ops.id])
        .await
        .is_err());
    // A role without them, and the billing-only role, may be given.
    limits(&bound, plain.id, vec![view.id]).await.unwrap();
    limits(&bound, plain.id, vec![billing.id]).await.unwrap();
    // A member who holds a privileged custom role is untouchable, like an admin seat; one
    // who holds only a harmless role is not.
    let err = limits(&bound, holder.id, vec![]).await.unwrap_err();
    assert_eq!(err.code(), BOUND);
    limits(&bound, viewer.id, vec![]).await.unwrap();
    // A session that is not bound is never limited here.
    limits(&unbound, holder.id, vec![ops.id]).await.unwrap();

    let _ = store.delete_organization(org.id).await;
    for u in [&owner, &plain, &holder, &viewer] {
        let _ = state.storage.users().delete(u.id).await;
    }
}
