//! The access catalog through the real router: who may read and write it, the step-up proof,
//! the validation, the refusals that keep organizations working, and the audit trail.
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`. The database is shared
//! with every other test, so each test makes its own uniquely named roles and scopes, deletes them
//! again, and never changes a built-in role (it only checks that such changes are refused).

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use lullaby_common::audit::StoredAuditEvent;
use lullaby_common::{
    InviteeKind, MemberRole, Organization, OrganizationMember, User, UserRole, UserStatus,
};
use lullaby_storage::audit::AuditEventFilter;
use lullaby_storage::org_custom_roles::NewCustomRole;
use lullaby_storage::organizations::{InvitationCreate, NewInvitation};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::console_guard::STEP_UP_HEADER;
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::test_support::{
    app_for, mint_step_up_proof, send, test_database_url, test_state_with, TestResponse,
};
use crate::AppState;

const PURPOSE: &str = "console_access_catalog_change";

struct Person {
    user: User,
    token: String,
    session: Uuid,
}

struct Fx {
    state: AppState,
    app: Router,
    /// Console Admin role.
    admin: Person,
    /// Console Read-only role.
    reader: Person,
    /// No console role.
    outsider: Person,
    users: Vec<Uuid>,
    orgs: Vec<Uuid>,
    tag: String,
}

async fn person(state: &AppState, role: UserRole) -> Person {
    let user = make_user(state, UserStatus::Active, role).await;
    let (token, session) = session_token(state, &user).await;
    Person {
        user,
        token,
        session,
    }
}

async fn fx() -> Option<Fx> {
    test_database_url()?;
    let state = test_state_with(|c| c.security.console_step_up_required = true).await;
    let app = app_for(state.clone()).await;
    let admin = person(&state, UserRole::Admin).await;
    let reader = person(&state, UserRole::ReadOnly).await;
    let outsider = person(&state, UserRole::User).await;
    let users = vec![admin.user.id, reader.user.id, outsider.user.id];
    Some(Fx {
        state,
        app,
        admin,
        reader,
        outsider,
        users,
        orgs: Vec::new(),
        tag: Uuid::new_v4().simple().to_string()[..10].to_string(),
    })
}

impl Fx {
    async fn cleanup(self) {
        for id in &self.orgs {
            let _ = self
                .state
                .storage
                .organizations()
                .delete_organization(*id)
                .await;
        }
        for id in &self.users {
            let _ = self.state.storage.users().delete(*id).await;
        }
    }

    async fn proof(&self) -> String {
        mint_step_up_proof(
            &self.state,
            self.admin.user.id,
            self.admin.session,
            PURPOSE,
            Some("totp"),
            None,
        )
        .await
    }

    /// A write as the console admin, with a fresh proof.
    async fn write(&self, method: Method, uri: &str, body: Option<Value>) -> TestResponse {
        let proof = self.proof().await;
        call(
            &self.app,
            &self.admin.token,
            method,
            uri,
            Some(&proof),
            body,
        )
        .await
    }

    async fn read(&self, who: &Person, uri: &str) -> TestResponse {
        call(&self.app, &who.token, Method::GET, uri, None, None).await
    }

    async fn events(&self, target: &str) -> Vec<StoredAuditEvent> {
        self.state
            .storage
            .audit()
            .list_events(&AuditEventFilter {
                key_prefix: Some("AccessCatalog.".to_string()),
                target_id: Some(target.to_string()),
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap()
            .events
    }

    async fn org_with_member(&self, member: &User) -> Uuid {
        let orgs = self.state.storage.organizations();
        let org = Organization::new(
            format!("Catalog {}", self.tag),
            format!("catalog-{}", self.tag),
            self.admin.user.id,
        );
        orgs.create_organization(&org).await.unwrap();
        orgs.add_member(&OrganizationMember::new(
            org.id,
            member.id,
            MemberRole::Member,
        ))
        .await
        .unwrap();
        org.id
    }

    async fn template_role_id(&self, name: &str) -> Uuid {
        self.state
            .storage
            .organizations()
            .list_template_roles(Some("organization"))
            .await
            .unwrap()
            .into_iter()
            .find(|r| r.name == name)
            .unwrap()
            .id
    }
}

async fn call(
    app: &Router,
    token: &str,
    method: Method,
    uri: &str,
    proof: Option<&str>,
    body: Option<Value>,
) -> TestResponse {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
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
    send(app, builder.body(body).expect("valid request")).await
}

fn code(res: &TestResponse) -> String {
    res.json()["error"].as_str().unwrap_or_default().to_string()
}

fn names(list: &Value) -> Vec<String> {
    list.as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap().to_string())
        .collect()
}

fn find<'a>(list: &'a Value, name: &str) -> &'a Value {
    list.as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == name)
        .unwrap_or_else(|| panic!("{name} in {list}"))
}

const LISTS: [&str; 3] = [
    "/admin/global-roles",
    "/admin/organization-scopes",
    "/admin/organization-roles",
];

#[tokio::test(flavor = "multi_thread")]
async fn only_console_staff_read_the_catalog_and_only_admins_with_a_proof_change_it() {
    let Some(f) = fx().await else { return };
    let writes = [
        (
            "/admin/global-roles",
            json!({"name": format!("t_{}", f.tag)}),
        ),
        (
            "/admin/organization-scopes",
            json!({"name": format!("t{}:read", f.tag)}),
        ),
        (
            "/admin/organization-roles",
            json!({"name": format!("t_{}", f.tag), "display_name": "T"}),
        ),
    ];
    for uri in LISTS {
        // No console role: refused, even to read.
        let res = f.read(&f.outsider, uri).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{uri}: {}", res.text());
        // Read-only staff read it.
        let res = f.read(&f.reader, uri).await;
        assert_eq!(res.status, StatusCode::OK, "{uri}: {}", res.text());
    }
    for (uri, body) in &writes {
        let res = call(
            &f.app,
            &f.outsider.token,
            Method::POST,
            uri,
            None,
            Some(body.clone()),
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{uri}: {}", res.text());
        // Read-only staff cannot write, even with a proof of their own.
        let proof = mint_step_up_proof(
            &f.state,
            f.reader.user.id,
            f.reader.session,
            PURPOSE,
            Some("totp"),
            None,
        )
        .await;
        let res = call(
            &f.app,
            &f.reader.token,
            Method::POST,
            uri,
            Some(&proof),
            Some(body.clone()),
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{uri}: {}", res.text());
        // An admin needs the proof.
        let res = call(
            &f.app,
            &f.admin.token,
            Method::POST,
            uri,
            None,
            Some(body.clone()),
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{uri}: {}", res.text());
        assert!(res.text().contains("step_up_required"), "{}", res.text());
    }
    // Nothing was made.
    let res = f.read(&f.admin, "/admin/global-roles").await;
    assert!(!names(&res.json()["roles"]).contains(&format!("t_{}", f.tag)));
    let res = f.read(&f.admin, "/admin/organization-scopes").await;
    assert!(!names(&res.json()["scopes"]).contains(&format!("t{}:read", f.tag)));
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_global_role_is_defined_described_and_deleted_once_nobody_holds_it() {
    let Some(mut f) = fx().await else { return };
    let name = format!("t_{}", f.tag);
    let uri = format!("/admin/global-roles/{name}");

    for (body, expected) in [
        (json!({"name": "Not A Role"}), "invalid_role_name"),
        (json!({"name": "x"}), "invalid_role_name"),
        (
            json!({"name": name, "display_name": " "}),
            "invalid_display_name",
        ),
        (
            json!({"name": name, "description": "x".repeat(301)}),
            "invalid_description",
        ),
    ] {
        let res = f
            .write(Method::POST, "/admin/global-roles", Some(body))
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
        assert_eq!(code(&res), expected);
    }

    let res = f
        .write(
            Method::POST,
            "/admin/global-roles",
            Some(json!({"name": name, "description": "Reviews things"})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let role = &res.json()["role"];
    assert_eq!(role["display_name"], json!(name), "defaults to the name");
    assert_eq!(role["built_in"], json!(false));
    assert_eq!(role["holders"], json!(0));
    let res = f
        .write(
            Method::POST,
            "/admin/global-roles",
            Some(json!({"name": name})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "role_exists");

    let res = f
        .write(
            Method::PUT,
            &uri,
            Some(json!({"display_name": "Reviewer", "description": null})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["role"]["display_name"], json!("Reviewer"));
    assert!(res.json()["role"]["description"].is_null());
    let res = f
        .write(Method::PUT, &uri, Some(json!({"scopes": []})))
        .await;
    assert_eq!(
        code(&res),
        "invalid_request",
        "a global role holds no scopes"
    );

    // Held by someone: refused with the count; the holder keeps it.
    let holder = make_user(&f.state, UserStatus::Active, UserRole::User).await;
    f.users.push(holder.id);
    f.state
        .storage
        .directory()
        .change_global_roles(holder.id, std::slice::from_ref(&name), &[], None)
        .await
        .unwrap();
    let res = f.read(&f.reader, "/admin/global-roles").await;
    assert_eq!(find(&res.json()["roles"], &name)["holders"], json!(1));
    let res = f.write(Method::DELETE, &uri, None).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "role_in_use");
    assert_eq!(res.json()["holders"], json!(1));
    let held = f
        .state
        .storage
        .rbac()
        .get_global_roles(holder.id)
        .await
        .unwrap();
    assert_eq!(held, std::slice::from_ref(&name));

    // Revoked, it goes.
    f.state
        .storage
        .directory()
        .change_global_roles(holder.id, &[], std::slice::from_ref(&name), None)
        .await
        .unwrap();
    let res = f.write(Method::DELETE, &uri, None).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    let res = f.write(Method::DELETE, &uri, None).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    assert_eq!(code(&res), "role_not_found");

    // The built-in `admin` stays.
    let res = f
        .write(Method::DELETE, "/admin/global-roles/admin", None)
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "built_in");

    let events = f.events(&name).await;
    let keys: Vec<&str> = events.iter().map(|e| e.key.as_str()).collect();
    for expected in [
        "AccessCatalog.GlobalRole.Created",
        "AccessCatalog.GlobalRole.Updated",
        "AccessCatalog.GlobalRole.Deleted",
    ] {
        assert_eq!(
            keys.iter().filter(|k| **k == expected).count(),
            1,
            "{expected} once in {keys:?}"
        );
    }
    for event in &events {
        let actor = event.actor.as_ref().unwrap();
        assert_eq!(actor.id, f.admin.user.id.to_string());
        assert_eq!(event.targets[0].kind, "global_role");
    }
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn scopes_and_template_roles_change_only_in_ways_that_keep_organizations_working() {
    let Some(mut f) = fx().await else { return };
    let scope = format!("t{}:write", f.tag);
    let other = format!("t{}:read", f.tag);
    let role = format!("t_{}", f.tag);
    let role_uri = format!("/admin/organization-roles/{role}");
    let scope_uri = format!("/admin/organization-scopes/{scope}");

    // Scope names.
    for (name, expected) in [
        ("Not A Scope", "invalid_scope_name"),
        ("org:projects:write", "reserved_name"),
    ] {
        let res = f
            .write(
                Method::POST,
                "/admin/organization-scopes",
                Some(json!({"name": name})),
            )
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
        assert_eq!(code(&res), expected);
    }
    for name in [&scope, &other] {
        let res = f
            .write(
                Method::POST,
                "/admin/organization-scopes",
                Some(json!({"name": name, "description": "Test scope"})),
            )
            .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    }
    let res = f
        .write(
            Method::POST,
            "/admin/organization-scopes",
            Some(json!({"name": scope})),
        )
        .await;
    assert_eq!(code(&res), "scope_exists");
    let res = f
        .write(
            Method::PUT,
            &scope_uri,
            Some(json!({"description": "Edit projects"})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["scope"]["description"], json!("Edit projects"));

    // Template role names and scopes.
    for (body, expected) in [
        (
            json!({"name": "custom_x", "display_name": "X"}),
            "reserved_name",
        ),
        (
            json!({"name": role, "display_name": "X", "scopes": ["t:none"]}),
            "unknown_scope",
        ),
    ] {
        let res = f
            .write(Method::POST, "/admin/organization-roles", Some(body))
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
        assert_eq!(code(&res), expected);
    }
    let res = f
        .write(
            Method::POST,
            "/admin/organization-roles",
            Some(json!({"name": "owner", "display_name": "Owner"})),
        )
        .await;
    assert_eq!(code(&res), "role_exists");
    let res = f
        .write(
            Method::POST,
            "/admin/organization-roles",
            Some(json!({"name": role, "display_name": "Editor", "scopes": [scope, "org:members:read"]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    assert_eq!(
        res.json()["role"]["scopes"],
        json!(["org:members:read", scope])
    );
    let res = f.read(&f.reader, "/admin/organization-scopes").await;
    assert_eq!(find(&res.json()["scopes"], &scope)["roles"], json!([role]));
    assert_eq!(
        find(&res.json()["scopes"], "org:members:read")["built_in"],
        json!(true)
    );

    // A member holds the role; an organization's custom role carries the scope.
    let member = make_user(&f.state, UserStatus::Active, UserRole::User).await;
    f.users.push(member.id);
    let org = f.org_with_member(&member).await;
    f.orgs.push(org);
    let role_id = f.template_role_id(&role).await;
    f.state
        .storage
        .organizations()
        .set_member_roles(org, member.id, &[role_id], None)
        .await
        .unwrap();
    let custom = f
        .state
        .storage
        .custom_roles()
        .create(&NewCustomRole {
            organization_id: org,
            slug: "projects",
            display_name: "Projects",
            description: None,
            scopes: std::slice::from_ref(&scope),
            actor: None,
        })
        .await
        .unwrap();

    // The scope is the custom role's: it cannot leave the template or be deleted.
    let res = f
        .write(
            Method::PUT,
            &role_uri,
            Some(json!({"scopes": ["org:members:read"]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "scope_in_use");
    assert_eq!(res.json()["scope"], json!(scope));
    let res = f.write(Method::DELETE, &scope_uri, None).await;
    assert_eq!(code(&res), "scope_in_use");

    // Changing the scopes marks the holders' tokens stale.
    let outbox = f.state.storage.authz_outbox();
    let before = outbox.authz_version(member.id).await.unwrap();
    let res = f
        .write(
            Method::PUT,
            &role_uri,
            Some(json!({"scopes": ["org:members:read", scope, other]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["added"], json!([other]));
    assert_eq!(res.json()["removed"], json!([]));
    assert!(outbox.authz_version(member.id).await.unwrap() > before);
    let scopes = f
        .state
        .storage
        .organizations()
        .effective_scopes(org, member.id)
        .await
        .unwrap();
    assert!(scopes.contains(&other), "{scopes:?}");

    // Held by a member: the role stays.
    let res = f.write(Method::DELETE, &role_uri, None).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "role_in_use");
    assert_eq!(res.json()["holders"], json!(1));

    // A pending invitation hands the role out: no administrative scope for it.
    let created = f
        .state
        .storage
        .organizations()
        .create_invitation(&NewInvitation {
            organization_id: org,
            inviter_id: f.admin.user.id,
            identifier: format!("invitee-{}@example.invalid", f.tag),
            kind: InviteeKind::Email,
            role_ids: vec![role_id],
            ttl: chrono::Duration::days(1),
            invitee_user_id: None,
        })
        .await
        .unwrap();
    assert!(matches!(created, InvitationCreate::Created(_)));
    let res = f
        .write(
            Method::PUT,
            &role_uri,
            Some(json!({"scopes": ["org:members:read", "org:members:write", scope, other]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "role_delegated");

    // `owner` keeps every built-in scope; built-ins are never deleted.
    let res = f
        .write(
            Method::PUT,
            "/admin/organization-roles/owner",
            Some(json!({"scopes": ["org:members:read"]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "owner_scope_required");
    for uri in [
        "/admin/organization-roles/owner",
        "/admin/organization-roles/member",
        "/admin/organization-scopes/org:members:read",
    ] {
        let res = f.write(Method::DELETE, uri, None).await;
        assert_eq!(res.status, StatusCode::CONFLICT, "{uri}: {}", res.text());
        assert_eq!(code(&res), "built_in");
    }
    let res = f.read(&f.reader, "/admin/organization-roles").await;
    let roles = res.json();
    let owner = find(&roles["roles"], "owner");
    assert_eq!(owner["built_in"], json!(true));
    for scope in lullaby_storage::access_catalog::BUILT_IN_SCOPES {
        assert!(
            owner["scopes"].as_array().unwrap().contains(&json!(scope)),
            "{scope}"
        );
    }

    // Take every use away, then both go. Deleting the scope takes it from the role.
    f.state
        .storage
        .custom_roles()
        .delete(org, custom.id, None)
        .await
        .unwrap();
    let res = f.write(Method::DELETE, &scope_uri, None).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    let deleted = f
        .events(&scope)
        .await
        .into_iter()
        .find(|e| e.key == "AccessCatalog.Scope.Deleted")
        .unwrap();
    assert_eq!(deleted.metadata.unwrap()["roles"], json!([role]));
    f.state
        .storage
        .organizations()
        .delete_organization(org)
        .await
        .unwrap();
    f.orgs.clear();
    let res = f.write(Method::DELETE, &role_uri, None).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    let res = f
        .write(
            Method::DELETE,
            &format!("/admin/organization-scopes/{other}"),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    let res = f.read(&f.reader, "/admin/organization-roles").await;
    assert!(!names(&res.json()["roles"]).contains(&role));

    let keys: Vec<String> = f.events(&role).await.into_iter().map(|e| e.key).collect();
    for expected in [
        "AccessCatalog.TemplateRole.Created",
        "AccessCatalog.TemplateRole.Updated",
        "AccessCatalog.TemplateRole.Deleted",
    ] {
        assert!(keys.iter().any(|k| k == expected), "{expected} in {keys:?}");
    }
    let keys: Vec<String> = f.events(&scope).await.into_iter().map(|e| e.key).collect();
    assert!(keys.contains(&"AccessCatalog.Scope.Created".to_string()));
    assert!(keys.contains(&"AccessCatalog.Scope.Updated".to_string()));
    f.cleanup().await;
}
