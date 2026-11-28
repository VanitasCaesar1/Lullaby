//! Archiving and restoring an organization through the real router: an archived organization is
//! inert on every path (switch, token claims, invitations, member and role writes, SSO sign-in,
//! account lists, sign-in policy) and a platform admin restores it with its members and roles
//! as they were.
//!
//! DB-backed: each test returns at once when `LULLABY_TEST_DATABASE_URL` is unset.

use axum::http::{Method, StatusCode};
use lullaby_common::audit::StoredAuditEvent;
use lullaby_common::{
    InviteeKind, MemberRole, Organization, OrganizationKind, OrganizationMember,
    OrganizationSettings, OrganizationStatus, User, UserRole,
};
use lullaby_storage::audit::AuditEventFilter;
use lullaby_storage::organizations::{InvitationCreate, NewInvitation};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::sign_in_experience::tests::{authed, user_with_token};
use crate::test_support::{app_for, test_database_url, test_state, test_state_with, TestResponse};
use crate::AppState;

struct Who {
    user: User,
    token: String,
}

struct Fx {
    state: AppState,
    app: axum::Router,
    owner: Who,
    member: Who,
    org_id: Uuid,
    slug: String,
    users: Vec<Uuid>,
    orgs: Vec<Uuid>,
}

async fn who(state: &AppState, role: UserRole) -> Who {
    let (user, token) = user_with_token(state, role).await;
    Who { user, token }
}

impl Fx {
    /// An organization created by its owner through the API, with one member holding `viewer`.
    async fn new() -> Self {
        Self::with_state(test_state().await).await
    }

    async fn with_state(state: AppState) -> Self {
        let app = app_for(state.clone()).await;
        let owner = who(&state, UserRole::User).await;
        let member = who(&state, UserRole::User).await;
        let slug = format!("arch-{}", Uuid::new_v4().simple());
        let res = authed(
            &app,
            Method::POST,
            "/organizations",
            &owner.token,
            Some(&json!({"name": "Archive test", "slug": slug})),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let org_id: Uuid = res.json()["id"].as_str().unwrap().parse().unwrap();
        let store = state.storage.organizations();
        store
            .add_member(&OrganizationMember::new(
                org_id,
                member.user.id,
                MemberRole::Member,
            ))
            .await
            .unwrap();
        let viewer = store
            .list_template_roles(Some("organization"))
            .await
            .unwrap()
            .into_iter()
            .find(|r| r.name == "member")
            .unwrap();
        store
            .set_member_roles(org_id, member.user.id, &[viewer.id], Some(owner.user.id))
            .await
            .unwrap();
        Self {
            users: vec![owner.user.id, member.user.id],
            orgs: vec![org_id],
            state,
            app,
            owner,
            member,
            org_id,
            slug,
        }
    }

    async fn call(
        &self,
        method: Method,
        uri: &str,
        as_: &Who,
        body: Option<Value>,
    ) -> TestResponse {
        authed(&self.app, method, uri, &as_.token, body.as_ref()).await
    }

    fn uri(&self, rest: &str) -> String {
        format!("/organizations/{}{rest}", self.org_id)
    }

    async fn archive(&self) {
        let res = self
            .call(Method::DELETE, &self.uri(""), &self.owner, None)
            .await;
        assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    }

    async fn events(&self, prefix: &str) -> Vec<StoredAuditEvent> {
        self.state
            .storage
            .audit()
            .list_events(&AuditEventFilter {
                key_prefix: Some(prefix.to_string()),
                target_id: Some(self.org_id.to_string()),
                limit: 50,
                ..Default::default()
            })
            .await
            .unwrap()
            .events
    }

    async fn cleanup(self) {
        let store = self.state.storage.organizations();
        for id in self.orgs.iter().rev() {
            let _ = store.delete_organization(*id).await;
        }
        for id in &self.users {
            let _ = self.state.storage.users().delete(*id).await;
        }
    }
}

/// The wire error is `{"error": "<code>", "message": "<English>"}`.
fn assert_error(res: &TestResponse, contains: &str) {
    let msg = res.json()["message"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(
        msg.contains(contains),
        "{msg:?} should contain {contains:?}"
    );
}

macro_rules! db_only {
    () => {
        if test_database_url().is_none() {
            return;
        }
    };
}

#[tokio::test(flavor = "multi_thread")]
async fn archiving_audits_once_and_is_idempotent() {
    db_only!();
    let f = Fx::new().await;
    f.archive().await;
    // Again: the same 204, and still one audit row.
    f.archive().await;
    let events = f.events("Organization.Archived").await;
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].actor.as_ref().unwrap().id,
        f.owner.user.id.to_string()
    );
    assert!(f.events("Organization.Deleted").await.is_empty());
    let org = f
        .state
        .storage
        .organizations()
        .get_organization(f.org_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(org.status, OrganizationStatus::Archived);
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_archived_organization_is_not_a_membership_and_gives_no_token_context() {
    db_only!();
    let f = Fx::new().await;
    // Before: a listed membership, and a switch passes the membership check (it then asks for
    // a session, which this token does not carry).
    let res = f.call(Method::GET, "/organizations", &f.member, None).await;
    assert_eq!(res.json().as_array().unwrap().len(), 1, "{}", res.text());
    assert_eq!(res.json()[0]["status"], json!("active"));
    let switch = json!({"org_id": f.org_id.to_string()});
    let res = f
        .call(Method::POST, "/switch-org", &f.member, Some(switch.clone()))
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    let claims = crate::handlers::claims::build_lullaby_claims_for_session(
        &f.state,
        &crate::handlers::claims::ClaimsRequest::new(
            f.member.user.id,
            &crate::sso_binding::SessionBinding::none(),
        )
        .org(Some(f.org_id), None),
    )
    .await
    .unwrap();
    assert_eq!(claims.tenants.as_ref().map(Vec::len), Some(1));
    assert!(claims.active_org.is_some());

    f.archive().await;

    let res = f.call(Method::GET, "/organizations", &f.member, None).await;
    assert_eq!(res.json(), json!([]), "{}", res.text());
    let res = f
        .call(Method::POST, "/switch-org", &f.member, Some(switch))
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    // No organization claims: neither the seat nor an active context, even for a session that
    // was already switched into it.
    let claims = crate::handlers::claims::build_lullaby_claims_for_session(
        &f.state,
        &crate::handlers::claims::ClaimsRequest::new(
            f.member.user.id,
            &crate::sso_binding::SessionBinding::none(),
        )
        .org(Some(f.org_id), None),
    )
    .await;
    assert!(
        claims.is_none_or(|c| c.tenants.is_none() && c.active_org.is_none()),
        "an archived organization reached the token"
    );
    // The account detail still reads, and says archived.
    let res = f.call(Method::GET, &f.uri(""), &f.member, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["status"], json!("archived"));
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_archived_organization_takes_no_invitations_member_or_role_writes() {
    db_only!();
    let mut f = Fx::new().await;
    let store = f.state.storage.organizations();
    let viewer = store
        .list_template_roles(Some("organization"))
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.name == "member")
        .unwrap();
    // An invitation made while the organization was active, for a user with that verified email.
    let mut invitee = who(&f.state, UserRole::User).await;
    f.users.push(invitee.user.id);
    invitee.user.email_verified = true;
    f.state.storage.users().update(&invitee.user).await.unwrap();
    let created = match store
        .create_invitation(&NewInvitation {
            organization_id: f.org_id,
            inviter_id: f.owner.user.id,
            identifier: invitee.user.email.to_lowercase(),
            kind: InviteeKind::Email,
            role_ids: vec![viewer.id],
            ttl: chrono::Duration::days(1),
            invitee_user_id: None,
        })
        .await
        .unwrap()
    {
        InvitationCreate::Created(c) => c,
        InvitationCreate::AlreadyPending => panic!("fresh"),
    };

    f.archive().await;

    // Accept: refused like any unusable link; no membership appears.
    let res = f
        .call(
            Method::POST,
            &format!("/organizations/invitations/{}/accept", created.token),
            &invitee,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    assert!(store
        .get_member(f.org_id, invitee.user.id)
        .await
        .unwrap()
        .is_none());

    let owner = &f.owner;
    let member_uri = f.uri(&format!("/members/{}", f.member.user.id));
    let writes: Vec<(&str, Method, String, Option<Value>)> = vec![
        (
            "create invitation",
            Method::POST,
            f.uri("/invitations"),
            Some(
                json!({"identifier": "new@example.invalid", "kind": "email", "roles": ["member"]}),
            ),
        ),
        (
            "bulk invitations",
            Method::POST,
            f.uri("/invitations/bulk"),
            Some(json!({"identifiers": ["n2@example.invalid"], "roles": ["member"]})),
        ),
        (
            "add member",
            Method::POST,
            f.uri("/members"),
            Some(json!({"user_id": invitee.user.id})),
        ),
        (
            "set member roles",
            Method::PUT,
            format!("{member_uri}/roles"),
            Some(json!({"role_names": ["member"]})),
        ),
        (
            "change member role",
            Method::PUT,
            member_uri.clone(),
            Some(json!("admin")),
        ),
        ("remove member", Method::DELETE, member_uri, None),
        (
            "set auto-join",
            Method::PUT,
            f.uri("/jit"),
            Some(json!({"email_domains": ["example.invalid"], "role_names": []})),
        ),
        (
            "edit",
            Method::PUT,
            f.uri(""),
            Some(json!({"name": "Renamed"})),
        ),
        (
            "child",
            Method::POST,
            f.uri("/children"),
            Some(json!({"name": "Kid", "slug": format!("kid-{}", Uuid::new_v4().simple())})),
        ),
        (
            "transfer",
            Method::POST,
            f.uri("/transfer-ownership"),
            Some(json!({"user_id": f.member.user.id})),
        ),
    ];
    for (what, method, uri, body) in writes {
        let res = f.call(method, &uri, owner, body).await;
        assert_eq!(res.status, StatusCode::CONFLICT, "{what}: {}", res.text());
        assert_error(&res, "archived");
    }
    // Leaving too: the membership waits for the restore.
    let res = f
        .call(Method::POST, &f.uri("/leave"), &f.member, None)
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert!(store
        .get_member(f.org_id, f.member.user.id)
        .await
        .unwrap()
        .is_some());
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn single_sign_on_and_the_sign_in_policy_skip_an_archived_organization() {
    db_only!();
    let f = Fx::new().await;
    // Before: the organization exists but has no SSO configured; after: it does not exist as
    // far as a sign-in page can tell. Both are the same refusal, a 303 to the hosted page.
    let uri = format!("/sso/{}/login", f.slug);
    for archived in [false, true] {
        if archived {
            f.archive().await;
        }
        let res = crate::test_support::request_json(&f.app, Method::GET, &uri, &json!({})).await;
        assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
        assert_eq!(
            res.headers
                .get(axum::http::header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some("/sign-in/sso#e=sso_not_configured"),
            "archived: {archived}"
        );
    }

    // The domain policy of an archived organization does not apply.
    let mut org = Organization::new("Policy".into(), "policy-x".into(), Uuid::new_v4());
    org.kind = OrganizationKind::Organization;
    org.settings = OrganizationSettings {
        enforce_sso: false,
        allow_password_login: false,
        auto_provision_users: false,
        default_role: MemberRole::Member,
        session_cap_hours: 0,
        session_idle_minutes: 0,
    };
    org.status = OrganizationStatus::Active;
    assert!(crate::handlers::org_sign_in::decide(
        &org,
        crate::handlers::org_sign_in::SignInMethod::Password,
        true
    )
    .is_some());
    org.status = OrganizationStatus::Archived;
    assert!(crate::handlers::org_sign_in::decide(
        &org,
        crate::handlers::org_sign_in::SignInMethod::Password,
        true
    )
    .is_none());
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_platform_admin_restores_with_members_and_roles_as_they_were() {
    db_only!();
    let mut f = Fx::new().await;
    let admin = f.users_admin().await;
    let role_names = |f: &Fx| {
        let store = f.state.storage.organizations();
        let (org, user) = (f.org_id, f.member.user.id);
        async move {
            let mut names: Vec<String> = store
                .list_member_roles(org, user)
                .await
                .unwrap()
                .into_iter()
                .map(|r| r.name)
                .collect();
            names.sort();
            names
        }
    };
    let roles_before = role_names(&f).await;
    assert_eq!(roles_before, vec!["member".to_string()]);
    let restore = format!("/admin/organizations/{}/restore", f.org_id);

    // The owner is not a platform admin: the route is not theirs.
    f.archive().await;
    let res = f.call(Method::POST, &restore, &f.owner, None).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    let res = f
        .call(
            Method::POST,
            &format!("/admin/organizations/{}/restore", Uuid::new_v4()),
            &admin,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());

    // The admin list hides it by default and shows it under the archived filter, tagged.
    let q = format!("/admin/organizations?q={}", f.slug);
    let res = f.call(Method::GET, &q, &admin, None).await;
    assert_eq!(res.json()["total"], json!(0), "{}", res.text());
    let res = f
        .call(Method::GET, &format!("{q}&status=archived"), &admin, None)
        .await;
    assert_eq!(res.json()["total"], json!(1), "{}", res.text());
    assert_eq!(res.json()["organizations"][0]["status"], json!("archived"));
    assert!(res.json()["organizations"][0]["archived_at"].is_string());
    let res = f
        .call(Method::GET, &format!("{q}&status=bogus"), &admin, None)
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    let res = f
        .call(
            Method::GET,
            &format!("/admin/organizations/{}", f.org_id),
            &admin,
            None,
        )
        .await;
    assert_eq!(res.json()["status"], json!("archived"));
    assert_eq!(res.json()["archived_by"], json!(f.owner.user.id));

    let res = f.call(Method::POST, &restore, &admin, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["status"], json!("active"));
    let org = f
        .state
        .storage
        .organizations()
        .get_organization(f.org_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(org.status, OrganizationStatus::Active);
    assert_eq!(role_names(&f).await, roles_before);
    // The member has the organization back in the account list and in the token.
    let res = f.call(Method::GET, "/organizations", &f.member, None).await;
    assert_eq!(res.json().as_array().unwrap().len(), 1);
    let claims = crate::handlers::claims::build_lullaby_claims_for_session(
        &f.state,
        &crate::handlers::claims::ClaimsRequest::new(
            f.member.user.id,
            &crate::sso_binding::SessionBinding::none(),
        )
        .org(Some(f.org_id), None),
    )
    .await
    .unwrap();
    assert!(claims.active_org.is_some());
    // Writes work again.
    let res = f
        .call(
            Method::PUT,
            &f.uri(""),
            &f.owner,
            Some(json!({"name": "Back again"})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    // Audited once, by the admin; a second restore is a no-op.
    let res = f.call(Method::POST, &restore, &admin, None).await;
    assert_eq!(res.status, StatusCode::OK);
    let events = f.events("Organization.Restored").await;
    assert_eq!(events.len(), 1);
    let actor = events[0].actor.as_ref().unwrap();
    assert_eq!(actor.id, admin.user.id.to_string());
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_child_is_not_restored_under_an_archived_parent() {
    db_only!();
    let mut f = Fx::new().await;
    let admin = f.users_admin().await;
    let slug = format!("kid-{}", Uuid::new_v4().simple());
    let res = f
        .call(
            Method::POST,
            &f.uri("/children"),
            &f.owner,
            Some(json!({"name": "Kid", "slug": slug})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let child: Uuid = res.json()["id"].as_str().unwrap().parse().unwrap();
    f.orgs.push(child);
    // The parent cannot be archived while the child is live (409), then both are.
    let res = f.call(Method::DELETE, &f.uri(""), &f.owner, None).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    let res = f
        .call(
            Method::DELETE,
            &format!("/organizations/{child}"),
            &f.owner,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    f.archive().await;

    let restore_child = format!("/admin/organizations/{child}/restore");
    let res = f.call(Method::POST, &restore_child, &admin, None).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_error(&res, "parent");
    let res = f
        .call(
            Method::POST,
            &format!("/admin/organizations/{}/restore", f.org_id),
            &admin,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = f.call(Method::POST, &restore_child, &admin, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn restore_needs_a_step_up_proof() {
    db_only!();
    let mut f =
        Fx::with_state(test_state_with(|c| c.security.console_step_up_required = true).await).await;
    let admin = f.users_admin().await;
    f.archive().await;
    let res = f
        .call(
            Method::POST,
            &format!("/admin/organizations/{}/restore", f.org_id),
            &admin,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(
        res.json(),
        json!({
            "error": "step_up_required",
            "message": crate::handlers::console_guard::STEP_UP_MESSAGE,
        })
    );
    f.cleanup().await;
}

impl Fx {
    async fn users_admin(&mut self) -> Who {
        let w = who(&self.state, UserRole::Admin).await;
        self.users.push(w.user.id);
        w
    }
}
