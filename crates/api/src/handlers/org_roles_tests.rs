//! Custom organization roles through the real router (OR3): who may write a role,
//! the escalation rule, the administrative scopes' owner authority and proof, `If-Match`, the
//! bound-session policy, the audit rows and the owners' alert.
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`. The step-up guard is
//! on in every state these tests build.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use lullaby_common::audit::StoredAuditEvent;
use lullaby_common::{MemberRole, Organization, OrganizationMember, User, UserRole, UserStatus};
use lullaby_storage::audit::AuditEventFilter;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::console_guard::STEP_UP_HEADER;
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::test_support::{
    app_for, bound_sessions, ensure_test_vocabulary, mint_step_up_proof, send, test_database_url,
    test_state_with, TestResponse, TEST_BILLING_ROLE, TEST_READER_ROLE, TEST_STAFF_ROLE,
    TEST_WRITER_ROLE,
};
use crate::AppState;

const PURPOSE: &str = "console_org_role_change";

struct Person {
    user: User,
    token: String,
    session: Uuid,
}

struct Fx {
    state: AppState,
    app: Router,
    org: Uuid,
    owner: Person,
    admin: Person,
    co_owner: Person,
    member: Person,
    platform: Person,
    outsider: Person,
    orgs: Vec<Uuid>,
    users: Vec<Uuid>,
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
    let owner = person(&state, UserRole::User).await;
    let admin = person(&state, UserRole::User).await;
    let co_owner = person(&state, UserRole::User).await;
    let member = person(&state, UserRole::User).await;
    let platform = person(&state, UserRole::SuperAdmin).await;
    let outsider = person(&state, UserRole::User).await;
    let tag = Uuid::new_v4().simple().to_string();
    let orgs = state.storage.organizations();
    let org = Organization::new(
        format!("Roles {tag}"),
        format!("roles-{tag}"),
        owner.user.id,
    );
    orgs.create_organization(&org).await.unwrap();
    for (who, role) in [
        (&owner, MemberRole::Owner),
        (&admin, MemberRole::Admin),
        (&co_owner, MemberRole::Owner),
        (&member, MemberRole::Member),
    ] {
        orgs.add_member(&OrganizationMember::new(org.id, who.user.id, role))
            .await
            .unwrap();
    }
    // The test vocabulary stands in for an application's scopes: the member holds `test_staff`
    // (records read, reports read and write); the owners and the admin hold every test scope
    // beside their own role, and the admin billing too (`test_billing`): the admin holds every
    // scope and lacks only owner authority.
    ensure_test_vocabulary().await;
    let names = |list: &[&str]| list.iter().map(|n| n.to_string()).collect::<Vec<_>>();
    for (who, roles) in [
        (&owner, names(&["owner", TEST_STAFF_ROLE, TEST_WRITER_ROLE])),
        (
            &co_owner,
            names(&["owner", TEST_STAFF_ROLE, TEST_WRITER_ROLE]),
        ),
        (
            &admin,
            names(&[
                "admin",
                TEST_STAFF_ROLE,
                TEST_WRITER_ROLE,
                TEST_BILLING_ROLE,
            ]),
        ),
        (&member, names(&[TEST_STAFF_ROLE])),
    ] {
        let ids: Vec<Uuid> = orgs
            .resolve_role_names(org.id, &roles)
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(ids.len(), roles.len(), "{roles:?}");
        orgs.set_member_roles(org.id, who.user.id, &ids, None)
            .await
            .unwrap();
    }
    let users = [&owner, &admin, &co_owner, &member, &platform, &outsider]
        .iter()
        .map(|p| p.user.id)
        .collect();
    Some(Fx {
        state,
        app,
        org: org.id,
        owner,
        admin,
        co_owner,
        member,
        platform,
        outsider,
        orgs: vec![org.id],
        users,
    })
}

impl Fx {
    async fn cleanup(self) {
        let orgs = self.state.storage.organizations();
        for id in &self.orgs {
            let _ = orgs.delete_organization(*id).await;
        }
        for id in &self.users {
            let _ = self.state.storage.users().delete(*id).await;
        }
    }

    fn uri(&self, tail: &str) -> String {
        format!("/organizations/{}{tail}", self.org)
    }

    async fn call(
        &self,
        who: &Person,
        method: Method,
        tail: &str,
        proof: Option<&str>,
        body: Option<Value>,
    ) -> TestResponse {
        call(
            &self.app,
            &who.token,
            method,
            &self.uri(tail),
            proof,
            body,
            None,
        )
        .await
    }

    async fn proof(&self, who: &Person) -> String {
        mint_step_up_proof(
            &self.state,
            who.user.id,
            who.session,
            PURPOSE,
            Some("totp"),
            None,
        )
        .await
    }

    /// Create a role as `who`; with a proof when `proof` is set.
    async fn create(&self, who: &Person, slug: &str, scopes: &[&str], proof: bool) -> TestResponse {
        let proof = if proof {
            Some(self.proof(who).await)
        } else {
            None
        };
        self.call(
            who,
            Method::POST,
            "/roles",
            proof.as_deref(),
            Some(json!({"slug": slug, "display_name": "A role", "scopes": scopes})),
        )
        .await
    }

    async fn role(&self, slug: &str, scopes: &[&str]) -> Value {
        let res = self.create(&self.owner, slug, scopes, true).await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        res.json()
    }

    async fn put(
        &self,
        who: &Person,
        id: &str,
        version: Option<i64>,
        proof: bool,
        body: Value,
    ) -> TestResponse {
        let proof = if proof {
            Some(self.proof(who).await)
        } else {
            None
        };
        call(
            &self.app,
            &who.token,
            Method::PUT,
            &self.uri(&format!("/roles/{id}")),
            proof.as_deref(),
            Some(body),
            version.map(|v| v.to_string()),
        )
        .await
    }

    async fn events(&self, prefix: &str) -> Vec<StoredAuditEvent> {
        self.state
            .storage
            .audit()
            .list_events(&AuditEventFilter {
                key_prefix: Some(prefix.to_string()),
                organization_id: Some(self.org),
                limit: 200,
                ..Default::default()
            })
            .await
            .unwrap()
            .events
    }
}

async fn call(
    app: &Router,
    token: &str,
    method: Method,
    uri: &str,
    proof: Option<&str>,
    body: Option<Value>,
    if_match: Option<String>,
) -> TestResponse {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    if let Some(proof) = proof {
        builder = builder.header(STEP_UP_HEADER, proof);
    }
    if let Some(v) = if_match {
        builder = builder.header(header::IF_MATCH, v);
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

fn message(res: &TestResponse) -> String {
    res.json()["message"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

const PLAIN: [&str; 3] = [
    "test:reports:read",
    "test:records:read",
    "test:reports:write",
];

#[tokio::test(flavor = "multi_thread")]
async fn an_admin_creates_a_role_without_administrative_scopes_with_no_proof() {
    let Some(f) = fx().await else { return };
    let res = f.create(&f.admin, "front-desk", &PLAIN, false).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let role = res.json();
    assert_eq!(role["slug"], "front-desk");
    assert_eq!(role["name"], "custom:front-desk");
    assert_eq!(role["version"], 1);
    assert_eq!(role["member_count"], 0);
    assert_eq!(
        role["scopes"],
        json!([
            "test:records:read",
            "test:reports:read",
            "test:reports:write"
        ])
    );
    // An ordinary member, who lacks org:settings:write, may not; neither may an outsider.
    for who in [&f.member, &f.outsider] {
        let res = f.create(who, "other", &PLAIN, false).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
        assert_eq!(code(&res), "insufficient_organization_scope");
    }
    // Bad input is a coded 400 whatever the caller's power, and takes no proof.
    for (slug, scopes, expect) in [
        ("owner", &PLAIN[..], "reserved_slug"),
        ("custom-x", &PLAIN[..], "reserved_slug"),
        ("Bad Slug", &PLAIN[..], "invalid_role_slug"),
        ("no-scopes", &[][..], "invalid_role_scope"),
        ("made-up", &["org:nothing:read"][..], "invalid_role_scope"),
    ] {
        let res = f.create(&f.admin, slug, scopes, false).await;
        assert_eq!(
            res.status,
            StatusCode::BAD_REQUEST,
            "{slug}: {}",
            res.text()
        );
        assert_eq!(code(&res), expect, "{slug}");
    }
    let res = f.create(&f.admin, "front-desk", &PLAIN, false).await;
    assert_eq!(
        (res.status, code(&res).as_str()),
        (StatusCode::CONFLICT, "role_slug_taken")
    );
    // The roles are listed with the scopes (and the template roles stay in `roles`).
    let res = f.call(&f.member, Method::GET, "/scopes", None, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let listed = res.json();
    assert_eq!(listed["custom_roles"][0]["slug"], "front-desk");
    assert!(listed["roles"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| !r["name"].as_str().unwrap().starts_with("custom:")));
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_administrative_scope_needs_role_authority_and_a_proof() {
    let Some(f) = fx().await else { return };
    let scopes = ["test:records:read", "org:billing:write"];
    // An org admin holds every scope but is not an owner: no role authority, and no proof helps.
    let res = f.create(&f.admin, "billing-view", &scopes, true).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(code(&res), "owner_required");
    // The owner needs the proof.
    let res = f.create(&f.owner, "billing-view", &scopes, false).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(code(&res), "step_up_required");
    let res = f.create(&f.owner, "billing-view", &scopes, true).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    // A proof for another purpose is not enough, and a proof is spent once.
    let wrong = mint_step_up_proof(
        &f.state,
        f.owner.user.id,
        f.owner.session,
        "console_org_owner_change",
        Some("totp"),
        None,
    )
    .await;
    let res = f
        .call(
            &f.owner,
            Method::POST,
            "/roles",
            Some(&wrong),
            Some(json!({"slug": "second", "display_name": "S", "scopes": scopes})),
        )
        .await;
    assert_eq!(code(&res), "step_up_required");
    // A shape error takes no proof: the proof is still good afterwards.
    let proof = f.proof(&f.owner).await;
    let bad = f
        .call(
            &f.owner,
            Method::POST,
            "/roles",
            Some(&proof),
            Some(json!({"slug": "BAD", "display_name": "S", "scopes": scopes})),
        )
        .await;
    assert_eq!(code(&bad), "invalid_role_slug");
    let good = f
        .call(
            &f.owner,
            Method::POST,
            "/roles",
            Some(&proof),
            Some(json!({"slug": "second", "display_name": "S", "scopes": scopes})),
        )
        .await;
    assert_eq!(good.status, StatusCode::CREATED, "{}", good.text());
    let again = f
        .call(
            &f.owner,
            Method::POST,
            "/roles",
            Some(&proof),
            Some(json!({"slug": "third", "display_name": "S", "scopes": scopes})),
        )
        .await;
    assert_eq!(code(&again), "step_up_required", "spent");
    // Each administrative scope counts, including the credentials scope.
    for (n, scope) in [
        "org:members:write",
        "org:settings:write",
        "org:credentials:write",
    ]
    .iter()
    .enumerate()
    {
        let res = f
            .create(&f.admin, &format!("admin-{n}"), &[scope], true)
            .await;
        assert_eq!(code(&res), "owner_required", "{scope}");
    }
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn role_authority_needs_a_proof_even_for_the_organizations_owner() {
    let Some(f) = fx().await else { return };
    // `require_owner_authority` lets owner_id through with no proof; role authority does not.
    let role = f.role("owner-made", &["org:settings:write"]).await;
    let id = role["id"].as_str().unwrap();
    let res = f
        .put(
            &f.owner,
            id,
            Some(1),
            false,
            json!({"display_name": "Renamed"}),
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(code(&res), "step_up_required");
    let res = f
        .call(
            &f.owner,
            Method::DELETE,
            &format!("/roles/{id}"),
            None,
            None,
        )
        .await;
    assert_eq!(code(&res), "step_up_required");
    // The role is untouched by the refusals.
    let res = f.call(&f.owner, Method::GET, "/scopes", None, None).await;
    assert_eq!(res.json()["custom_roles"][0]["display_name"], "A role");
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_co_owner_with_a_proof_may_edit_an_administrative_role() {
    let Some(f) = fx().await else { return };
    let role = f
        .role("shared", &["org:billing:write", "test:records:read"])
        .await;
    let id = role["id"].as_str().unwrap();
    let res = f
        .put(
            &f.co_owner,
            id,
            Some(1),
            true,
            json!({"scopes": ["org:billing:write", "test:records:read", "test:records:write"]}),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["version"], 2);
    assert_eq!(res.json()["scopes"].as_array().unwrap().len(), 3);
    // An org admin (not an owner) still may not touch it, nor may a member.
    let res = f
        .put(&f.admin, id, Some(2), true, json!({"display_name": "X"}))
        .await;
    assert_eq!(code(&res), "owner_required");
    let res = f
        .put(&f.member, id, Some(2), true, json!({"display_name": "X"}))
        .await;
    assert_eq!(code(&res), "insufficient_organization_scope");
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_admin_cannot_put_a_scope_they_lack_in_a_role() {
    let Some(f) = fx().await else { return };
    // The owner makes a role that gives its holder org:settings:write and nothing to read
    // records with, and gives it to the member.
    let role = f.role("settings-only", &["org:settings:write"]).await;
    f.state
        .storage
        .custom_roles()
        .set_member_roles(
            f.org,
            f.member.user.id,
            &[Uuid::parse_str(role["id"].as_str().unwrap()).unwrap()],
            None,
        )
        .await
        .unwrap();
    // The member now holds org:settings:write through it, and test:records:read through
    // test_staff.
    // Replace the template role so the member holds only the custom one.
    let reader = f
        .state
        .storage
        .organizations()
        .resolve_role_names(f.org, &[TEST_READER_ROLE.to_string()])
        .await
        .unwrap();
    f.state
        .storage
        .organizations()
        .set_member_roles(f.org, f.member.user.id, &[reader[0].id], None)
        .await
        .unwrap();
    // test_reader holds records read and reports read, no orders: the member may not write a role
    // carrying test:orders:write.
    let res = f
        .create(&f.member, "rx-role", &["test:orders:write"], false)
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(code(&res), "cannot_grant_unheld_scope");
    // One they hold is fine.
    let res = f
        .create(&f.member, "read-role", &["test:records:read"], false)
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    // Adding a scope they lack to a role they can edit is refused, and so is taking a scope they
    // lack out of a role (it is as much a change to it).
    let id = res.json()["id"].as_str().unwrap().to_string();
    let res = f
        .put(
            &f.member,
            &id,
            Some(1),
            false,
            json!({"scopes": ["test:records:read", "test:orders:write"]}),
        )
        .await;
    assert_eq!(code(&res), "cannot_grant_unheld_scope");
    let rx = f
        .role("rx", &["test:orders:write", "test:records:read"])
        .await;
    let res = f
        .put(
            &f.member,
            rx["id"].as_str().unwrap(),
            Some(1),
            false,
            json!({"scopes": ["test:records:read"]}),
        )
        .await;
    assert_eq!(code(&res), "cannot_grant_unheld_scope");
    let res = f
        .call(
            &f.member,
            Method::DELETE,
            &format!("/roles/{}", rx["id"].as_str().unwrap()),
            None,
            None,
        )
        .await;
    assert_eq!(code(&res), "cannot_grant_unheld_scope");
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_platform_admin_with_a_proof_may_do_all_of_it() {
    let Some(f) = fx().await else { return };
    // Without any seat in the organization, by console power: no scopes of its own to hold.
    let scopes = ["org:billing:write", "test:orders:write"];
    let res = f.create(&f.platform, "by-platform", &scopes, false).await;
    assert_eq!(code(&res), "step_up_required");
    let res = f.create(&f.platform, "by-platform", &scopes, true).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let id = res.json()["id"].as_str().unwrap().to_string();
    let res = f
        .put(
            &f.platform,
            &id,
            Some(1),
            true,
            json!({"scopes": ["org:billing:write"]}),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let proof = f.proof(&f.platform).await;
    let res = f
        .call(
            &f.platform,
            Method::DELETE,
            &format!("/roles/{id}"),
            Some(&proof),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    // The audit actor is recorded as the platform admin, not an ordinary user.
    let events = f.events("Organization.Role.Created").await;
    assert_eq!(events[0].actor.as_ref().unwrap().kind.as_str(), "admin");
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stale_if_match_is_412_and_a_missing_one_428() {
    let Some(f) = fx().await else { return };
    let role = f.create(&f.admin, "versioned", &PLAIN, false).await.json();
    let id = role["id"].as_str().unwrap();
    let res = f
        .put(&f.admin, id, None, false, json!({"display_name": "One"}))
        .await;
    assert_eq!(
        res.status,
        StatusCode::PRECONDITION_REQUIRED,
        "{}",
        res.text()
    );
    assert_eq!(code(&res), "precondition_required");
    let res = f
        .put(&f.admin, id, Some(1), false, json!({"display_name": "One"}))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["version"], 2);
    // The old version again, and a version from the future.
    for v in [1, 9] {
        let res = f
            .put(&f.admin, id, Some(v), false, json!({"display_name": "Two"}))
            .await;
        assert_eq!(
            res.status,
            StatusCode::PRECONDITION_FAILED,
            "{v}: {}",
            res.text()
        );
        assert_eq!(code(&res), "role_changed");
    }
    // A quoted and a weak validator are read too.
    let res = call(
        &f.app,
        &f.admin.token,
        Method::PUT,
        &f.uri(&format!("/roles/{id}")),
        None,
        Some(json!({"display_name": "Three"})),
        Some("W/\"2\"".into()),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = call(
        &f.app,
        &f.admin.token,
        Method::PUT,
        &f.uri(&format!("/roles/{id}")),
        None,
        Some(json!({"display_name": "Four"})),
        Some("not-a-version".into()),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    // Unknown fields are refused.
    let res = f
        .put(&f.admin, id, Some(3), false, json!({"slug": "renamed"}))
        .await;
    assert_eq!(code(&res), "invalid_request");
    f.cleanup().await;
}

/// An owner's edit in flight: a transaction that holds the role's row lock and has made the role
/// administrative (`org:settings:write`, version + 1), not yet committed. A request for the role
/// that reads it meanwhile sees the version before.
async fn owner_edit_in_flight(
    f: &Fx,
    role_id: &str,
) -> (sqlx::Transaction<'static, sqlx::Postgres>, i32, i64) {
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    let id = Uuid::parse_str(role_id).unwrap();
    let mut tx = pool.begin().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "SELECT id FROM organization_custom_roles WHERE organization_id = $1 AND id = $2 \
         FOR UPDATE",
    )
    .bind(f.org)
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let version: i64 = sqlx::query_scalar(
        "UPDATE organization_custom_roles SET version = version + 1 \
          WHERE organization_id = $1 AND id = $2 RETURNING version",
    )
    .bind(f.org)
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO organization_custom_role_scopes (custom_role_id, scope_id) \
         SELECT $1, id FROM organization_scopes WHERE name = 'org:settings:write'",
    )
    .bind(id)
    .execute(&mut *tx)
    .await
    .unwrap();
    (tx, pid, version)
}

/// Wait until `request` is waiting on the lock `blocker` holds, or has finished: the order the
/// race needs, with no sleep to tune. A request that is refused before it reaches the lock is
/// finished at once.
async fn until_blocked_or_done<T>(f: &Fx, blocker: i32, request: &tokio::task::JoinHandle<T>) {
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    for _ in 0..200 {
        if request.is_finished() {
            return;
        }
        let waiting: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))",
        )
        .bind(blocker)
        .fetch_one(&pool)
        .await
        .unwrap();
        if waiting > 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!(
        "the request neither finished nor waited for the lock ({})",
        f.org
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_update_naming_the_next_version_is_412_while_an_owner_makes_the_role_administrative() {
    let Some(f) = fx().await else { return };
    let role = f.create(&f.admin, "raced-put", &PLAIN, false).await.json();
    let id = role["id"].as_str().unwrap().to_string();
    let (tx, pid, next) = owner_edit_in_flight(&f, &id).await;
    assert_eq!(next, 2);
    // A non-owner admin names the version the owner's edit is about to make and takes the
    // administrative scope away again. The handler used to decide "not administrative" from the
    // committed version 1, then the store waited for the owner's commit and wrote at 2.
    let (app, token, uri) = (
        f.app.clone(),
        f.admin.token.clone(),
        f.uri(&format!("/roles/{id}")),
    );
    let racer = tokio::spawn(async move {
        call(
            &app,
            &token,
            Method::PUT,
            &uri,
            None,
            Some(json!({"scopes": ["test:records:read"]})),
            Some("2".into()),
        )
        .await
    });
    until_blocked_or_done(&f, pid, &racer).await;
    tx.commit().await.unwrap();
    let res = racer.await.unwrap();
    assert_eq!(
        res.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        res.text()
    );
    assert_eq!(code(&res), "role_changed");
    let kept = f
        .state
        .storage
        .custom_roles()
        .get(f.org, Uuid::parse_str(&id).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(kept.scopes.contains(&"org:settings:write".to_string()));
    assert_eq!(kept.version, 2);
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_delete_decided_on_a_role_that_became_administrative_meanwhile_is_412() {
    let Some(f) = fx().await else { return };
    let role = f.create(&f.admin, "raced-del", &PLAIN, false).await.json();
    let id = role["id"].as_str().unwrap().to_string();
    let (tx, pid, _) = owner_edit_in_flight(&f, &id).await;
    // An admin who is not an owner deletes the role as the handler read it (not administrative,
    // version 1). The store waits for the owner's edit to commit; it used to delete the
    // administrative role then, with no role authority and no proof.
    let (app, token, uri) = (
        f.app.clone(),
        f.admin.token.clone(),
        f.uri(&format!("/roles/{id}")),
    );
    let racer =
        tokio::spawn(
            async move { call(&app, &token, Method::DELETE, &uri, None, None, None).await },
        );
    until_blocked_or_done(&f, pid, &racer).await;
    tx.commit().await.unwrap();
    let res = racer.await.unwrap();
    assert_eq!(
        res.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        res.text()
    );
    assert_eq!(code(&res), "role_changed");
    assert!(f
        .state
        .storage
        .custom_roles()
        .get(f.org, Uuid::parse_str(&id).unwrap())
        .await
        .unwrap()
        .is_some());
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_administrative_write_leaves_the_owners_proof_unspent() {
    let Some(f) = fx().await else { return };
    let admin_scopes = ["org:billing:write", "test:records:read"];
    let first = f.role("ops", &admin_scopes).await;
    let id = first["id"].as_str().unwrap().to_string();

    // Create: the slug is taken. The proof used to be spent before the store said so.
    let proof = f.proof(&f.owner).await;
    let body =
        |slug: &str| Some(json!({"slug": slug, "display_name": "Ops", "scopes": admin_scopes}));
    let res = f
        .call(&f.owner, Method::POST, "/roles", Some(&proof), body("ops"))
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "role_slug_taken");
    let res = f
        .call(
            &f.owner,
            Method::POST,
            "/roles",
            Some(&proof),
            body("ops-two"),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());

    // Update: a name the store refuses (over 60 characters).
    let proof = f.proof(&f.owner).await;
    let long = "x".repeat(61);
    let uri = f.uri(&format!("/roles/{id}"));
    let put = |name: String| {
        let (app, token, uri, proof) = (
            f.app.clone(),
            f.owner.token.clone(),
            uri.clone(),
            proof.clone(),
        );
        async move {
            call(
                &app,
                &token,
                Method::PUT,
                &uri,
                Some(&proof),
                Some(json!({"display_name": name})),
                Some("1".into()),
            )
            .await
        }
    };
    let res = put(long).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    let res = put("Operations".into()).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    // Delete: members hold the role.
    let proof = f.proof(&f.owner).await;
    let role_id = Uuid::parse_str(&id).unwrap();
    let store = f.state.storage.custom_roles();
    store
        .set_member_roles(f.org, f.member.user.id, &[role_id], None)
        .await
        .unwrap();
    let tail = format!("/roles/{id}");
    let delete = || f.call(&f.owner, Method::DELETE, &tail, Some(&proof), None);
    let res = delete().await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "role_in_use");
    store
        .set_member_roles(f.org, f.member.user.id, &[], None)
        .await
        .unwrap();
    let res = delete().await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());

    // A proof that was spent is still spent: the one that did the delete is no good again.
    let res = f
        .call(
            &f.owner,
            Method::POST,
            "/roles",
            Some(&proof),
            body("ops-three"),
        )
        .await;
    assert_eq!(code(&res), "step_up_required");
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_foreign_role_id_is_404() {
    let Some(f) = fx().await else { return };
    // A role of another organization, and one that does not exist, are the same answer.
    let other = Organization::new(
        "Other".to_string(),
        format!("other-{}", Uuid::new_v4().simple()),
        f.owner.user.id,
    );
    f.state
        .storage
        .organizations()
        .create_organization(&other)
        .await
        .unwrap();
    let foreign = f
        .state
        .storage
        .custom_roles()
        .create(&lullaby_storage::org_custom_roles::NewCustomRole {
            organization_id: other.id,
            slug: "elsewhere",
            display_name: "Elsewhere",
            description: None,
            scopes: &["test:records:read".to_string()],
            actor: None,
        })
        .await
        .unwrap();
    for id in [foreign.id, Uuid::new_v4()] {
        let res = f
            .put(
                &f.admin,
                &id.to_string(),
                Some(1),
                false,
                json!({"display_name": "X"}),
            )
            .await;
        assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
        assert_eq!(code(&res), "role_not_found");
        let res = f
            .call(
                &f.admin,
                Method::DELETE,
                &format!("/roles/{id}"),
                None,
                None,
            )
            .await;
        assert_eq!(
            (res.status, code(&res).as_str()),
            (StatusCode::NOT_FOUND, "role_not_found")
        );
    }
    // The foreign role is untouched.
    let still = f
        .state
        .storage
        .custom_roles()
        .get(other.id, foreign.id)
        .await
        .unwrap();
    assert_eq!(still.unwrap().version, 1);
    let _ = f
        .state
        .storage
        .organizations()
        .delete_organization(other.id)
        .await;
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_in_use_is_409_with_the_count() {
    let Some(f) = fx().await else { return };
    let role = f.create(&f.admin, "in-use", &PLAIN, false).await.json();
    let id = Uuid::parse_str(role["id"].as_str().unwrap()).unwrap();
    let store = f.state.storage.custom_roles();
    for who in [&f.member, &f.admin] {
        store
            .set_member_roles(f.org, who.user.id, &[id], None)
            .await
            .unwrap();
    }
    let res = f
        .call(
            &f.admin,
            Method::DELETE,
            &format!("/roles/{id}"),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "role_in_use");
    assert_eq!(res.json()["count"], 2);
    for who in [&f.member, &f.admin] {
        store
            .set_member_roles(f.org, who.user.id, &[], None)
            .await
            .unwrap();
    }
    let res = f
        .call(
            &f.admin,
            Method::DELETE,
            &format!("/roles/{id}"),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bound_session_is_refused_on_every_write_and_may_read() {
    let Some(f) = fx().await else { return };
    let role = f
        .create(&f.admin, "bound-check", &PLAIN, false)
        .await
        .json();
    let id = role["id"].as_str().unwrap().to_string();
    // The owner signed in through the organization's IdP.
    let bound = bound_sessions(&f.state, &f.owner.user, f.org).await;
    for (method, tail, body) in [
        (
            Method::POST,
            "/roles".to_string(),
            Some(json!({"slug": "mine", "display_name": "M", "scopes": ["org:members:write"]})),
        ),
        (
            Method::PUT,
            format!("/roles/{id}"),
            Some(json!({"display_name": "X"})),
        ),
        (Method::DELETE, format!("/roles/{id}"), None),
    ] {
        let res = call(
            &f.app,
            &bound.bearer,
            method.clone(),
            &f.uri(&tail),
            None,
            body,
            Some("1".into()),
        )
        .await;
        assert_eq!(
            res.status,
            StatusCode::FORBIDDEN,
            "{method} {tail}: {}",
            res.text()
        );
        assert_eq!(code(&res), "sso_session_org_bound", "{method} {tail}");
    }
    // Reads of the org's roles are allowed in that org.
    let res = call(
        &f.app,
        &bound.bearer,
        Method::GET,
        &f.uri("/scopes"),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["custom_roles"][0]["slug"], "bound-check");
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_audit_metadata_holds_slugs_and_scope_names_only() {
    let Some(f) = fx().await else { return };
    let role = f.create(&f.admin, "audit-role", &PLAIN, false).await.json();
    let id = role["id"].as_str().unwrap();
    let res = f
        .put(
            &f.admin,
            id,
            Some(1),
            false,
            json!({"scopes": ["test:records:read", "test:reports:read"], "description": "About"}),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = f
        .call(
            &f.admin,
            Method::DELETE,
            &format!("/roles/{id}"),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);

    let created = f.events("Organization.Role.Created").await;
    let updated = f.events("Organization.Role.Updated").await;
    let deleted = f.events("Organization.Role.Deleted").await;
    assert_eq!((created.len(), updated.len(), deleted.len()), (1, 1, 1));
    let m = created[0].metadata.clone().unwrap();
    assert_eq!(m["slug"], "audit-role");
    assert_eq!(
        m["added"],
        json!([
            "test:records:read",
            "test:reports:read",
            "test:reports:write"
        ])
    );
    let m = updated[0].metadata.clone().unwrap();
    assert_eq!(m["removed"], json!(["test:reports:write"]));
    assert_eq!(m["added"], json!([]));
    // No person, no name, no e-mail anywhere in the three rows' metadata or description.
    for e in created.iter().chain(&updated).chain(&deleted) {
        let text = serde_json::to_string(&e.metadata).unwrap();
        for forbidden in ["@", &f.admin.user.id.to_string(), "About", "A role"] {
            assert!(!text.contains(forbidden), "{forbidden} in {text}");
        }
        assert_eq!(e.actor.as_ref().unwrap().id, f.admin.user.id.to_string());
    }
    // No administrative scope was involved, so no alert.
    assert!(f.events("Organization.Role.AdminChanged").await.is_empty());
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn role_admin_changed_alerts_owners_with_fixed_text_every_time() {
    let Some(f) = fx().await else { return };
    // Created, changed (a scope added, then another change within the hour) and deleted: one
    // alert each, none held back by the one-per-hour quiet window.
    let role = f.role("alerting", &["org:billing:write"]).await;
    let id = role["id"].as_str().unwrap().to_string();
    let res = f
        .put(
            &f.owner,
            &id,
            Some(1),
            true,
            json!({"scopes": ["org:billing:write", "org:members:write"]}),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = f
        .put(
            &f.owner,
            &id,
            Some(2),
            true,
            json!({"scopes": ["org:members:write"]}),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    // A change that touches no administrative scope (a rename) raises none.
    let res = f
        .put(
            &f.owner,
            &id,
            Some(3),
            true,
            json!({"display_name": "Renamed"}),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let proof = f.proof(&f.owner).await;
    let res = f
        .call(
            &f.owner,
            Method::DELETE,
            &format!("/roles/{id}"),
            Some(&proof),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());

    let alerts = f.events("Organization.Role.AdminChanged").await;
    let mut changes: Vec<String> = alerts
        .iter()
        .map(|e| {
            e.metadata.clone().unwrap()["change"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    changes.sort();
    assert_eq!(changes, ["created", "deleted", "updated", "updated"]);
    for e in &alerts {
        let m = e.metadata.clone().unwrap();
        assert_eq!(m["alert"], "org_role_admin_changed");
        assert_eq!(m["slug"], "alerting");
        assert_eq!(e.organization_id, Some(f.org));
    }
    // The mail's text is fixed: it names neither the role nor the organization nor a person, and
    // the kind is never de-duplicated and goes to the owners.
    let kind = crate::handlers::security_alert::AlertKind::OrgRoleAdminChanged;
    let (headline, detail) = kind.notice();
    assert!(!headline.contains("alerting") && !detail.contains("alerting"));
    assert!(!kind.deduplicates_for_test());
    assert_eq!(
        lullaby_common::webhook::HookEvent::for_audit_key(kind.audit_key()),
        Some(lullaby_common::webhook::HookEvent::SecurityAlert)
    );
    f.cleanup().await;
}

// ---------------------------------------------------------------------------------------------
// Giving custom roles to members (OR4)
// ---------------------------------------------------------------------------------------------

impl Fx {
    async fn assign(
        &self,
        who: &Person,
        target: &Person,
        proof: bool,
        body: Value,
    ) -> TestResponse {
        let proof = if proof {
            Some(self.proof(who).await)
        } else {
            None
        };
        self.call(
            who,
            Method::PUT,
            &format!("/members/{}/roles", target.user.id),
            proof.as_deref(),
            Some(body),
        )
        .await
    }

    async fn template_id(&self, name: &str) -> String {
        self.state
            .storage
            .organizations()
            .resolve_role_names(self.org, &[name.to_string()])
            .await
            .unwrap()[0]
            .id
            .to_string()
    }

    /// A new active member of the organization with a session.
    async fn extra_member(&mut self) -> Person {
        let who = person(&self.state, UserRole::User).await;
        self.state
            .storage
            .organizations()
            .add_member(&OrganizationMember::new(
                self.org,
                who.user.id,
                MemberRole::Member,
            ))
            .await
            .unwrap();
        self.users.push(who.user.id);
        who
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn member_roles_route_accepts_template_and_custom_ids_together() {
    let Some(f) = fx().await else { return };
    let desk = f.create(&f.admin, "front-desk", &PLAIN, false).await.json();
    let staff_role = f.template_id(TEST_STAFF_ROLE).await;
    let res = f
        .assign(
            &f.admin,
            &f.member,
            false,
            json!({"role_ids": [staff_role], "custom_role_ids": [desk["id"]]}),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["roles"][0]["name"], TEST_STAFF_ROLE);
    assert_eq!(body["custom_roles"][0]["slug"], "front-desk");
    // The members list shows both, apart.
    let res = f.call(&f.admin, Method::GET, "/members", None, None).await;
    let listed = res.json();
    let row = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["user_id"] == f.member.user.id.to_string())
        .unwrap();
    assert_eq!(row["roles"], json!([TEST_STAFF_ROLE]));
    assert_eq!(row["custom_roles"][0]["slug"], "front-desk");
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_custom_only_member_gets_the_legacy_text_member_and_no_roles_claim_over_the_route() {
    let Some(f) = fx().await else { return };
    let desk = f.create(&f.admin, "front-desk", &PLAIN, false).await.json();
    let res = f
        .assign(
            &f.admin,
            &f.member,
            false,
            json!({"custom_role_ids": [desk["id"]]}),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["roles"], json!([]));
    let m = f
        .state
        .storage
        .organizations()
        .get_member(f.org, f.member.user.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(m.role, MemberRole::Member);
    assert!(m.roles.is_empty());
    let (tenants, _) = f
        .state
        .storage
        .organizations()
        .user_tenants(f.member.user.id, 20)
        .await
        .unwrap();
    assert!(tenants[0].roles.is_empty());
    assert!(tenants[0].scopes.contains(&"test:records:read".to_string()));
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn at_least_one_role_of_either_kind_is_required_over_the_route() {
    let Some(f) = fx().await else { return };
    for body in [
        json!({}),
        json!({"role_ids": [], "role_names": [], "custom_role_ids": []}),
    ] {
        let res = f.assign(&f.admin, &f.member, false, body).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
        assert_eq!(code(&res), "roles_required");
        assert_eq!(message(&res), "At least one role is required");
    }
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn max_roles_per_request_counts_template_and_custom() {
    let Some(f) = fx().await else { return };
    // 11 template ids and 10 custom ids: 21, over the cap of 20, though each list is under it.
    let ids: Vec<String> = (0..11).map(|_| Uuid::new_v4().to_string()).collect();
    let custom: Vec<String> = (0..10).map(|_| Uuid::new_v4().to_string()).collect();
    let res = f
        .assign(
            &f.admin,
            &f.member,
            false,
            json!({"role_ids": ids, "custom_role_ids": custom}),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], "too_many_roles");
    assert_eq!(res.json()["message"], "Too many roles");
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn role_names_with_a_custom_prefix_is_400() {
    let Some(f) = fx().await else { return };
    f.create(&f.admin, "front-desk", &PLAIN, false).await;
    let res = f
        .assign(
            &f.admin,
            &f.member,
            false,
            json!({"role_names": ["custom:front-desk"]}),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(code(&res), "use_custom_role_ids");
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_foreign_custom_role_id_is_404_when_assigned() {
    let Some(f) = fx().await else { return };
    let res = f
        .assign(
            &f.admin,
            &f.member,
            false,
            json!({"custom_role_ids": [Uuid::new_v4()]}),
        )
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    assert_eq!(code(&res), "role_not_found");
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn assigning_an_administrative_custom_role_needs_role_authority_and_a_proof() {
    let Some(f) = fx().await else { return };
    let ops = f
        .role("ops", &["org:billing:write", "test:records:read"])
        .await;
    let ids = json!({"custom_role_ids": [ops["id"]]});
    // An org admin holds the scopes but is not an owner.
    let res = f.assign(&f.admin, &f.member, true, ids.clone()).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(code(&res), "owner_required");
    // The owner needs a proof.
    let res = f.assign(&f.owner, &f.member, false, ids.clone()).await;
    assert_eq!(code(&res), "step_up_required");
    let res = f.assign(&f.owner, &f.member, true, ids.clone()).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    // Taking it away is the same change.
    let res = f
        .assign(
            &f.admin,
            &f.member,
            true,
            json!({"role_ids": [f.template_id(TEST_STAFF_ROLE).await]}),
        )
        .await;
    assert_eq!(code(&res), "owner_required");
    let res = f
        .assign(
            &f.owner,
            &f.member,
            true,
            json!({"role_ids": [f.template_id(TEST_STAFF_ROLE).await]}),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    // The owners are told each time.
    let alerts = f.events("Organization.Role.AdminChanged").await;
    let assigned = alerts
        .iter()
        .filter(|e| e.metadata.clone().unwrap()["change"] == "assigned")
        .count();
    assert_eq!(assigned, 2);
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn one_proof_covers_an_administrative_role_change_on_an_owner_seat() {
    let Some(f) = fx().await else { return };
    let ops = f
        .role("ops", &["org:billing:write", "test:records:read"])
        .await;
    let ops_id = Uuid::parse_str(ops["id"].as_str().unwrap()).unwrap();
    let store = f.state.storage.custom_roles();
    store
        .set_member_roles(f.org, f.co_owner.user.id, &[ops_id], None)
        .await
        .unwrap();
    let staff = f.template_id(TEST_STAFF_ROLE).await;
    let body = json!({"role_ids": [staff]});
    // A co-owner has role authority but may not change another owner seat: refused, whatever
    // proof they send.
    let res = f.assign(&f.co_owner, &f.owner, true, body.clone()).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert!(
        res.text().contains("Only the organization's owner"),
        "{}",
        res.text()
    );
    // A platform admin takes the administrative role off a co-owner with one role-change proof.
    // The request touches an administrative role (`console_org_role_change`) and an owner seat
    // (`console_org_owner_change`), and used to ask for a second proof from the same header.
    let res = f.assign(&f.platform, &f.co_owner, true, body).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(store
        .member_roles(f.org, f.co_owner.user.id)
        .await
        .unwrap()
        .is_empty());
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_legacy_role_route_refuses_while_the_member_holds_an_administrative_custom_role() {
    let Some(mut f) = fx().await else { return };
    let ops = f
        .role("ops", &["org:settings:write", "test:records:read"])
        .await;
    let plain = f.role("plain", &PLAIN).await;
    let id = |v: &Value| Uuid::parse_str(v["id"].as_str().unwrap()).unwrap();
    let store = f.state.storage.custom_roles();
    store
        .set_member_roles(f.org, f.admin.user.id, &[id(&ops)], None)
        .await
        .unwrap();
    // Demoting the Admin there used to leave them with the administrative custom role.
    let res = f
        .call(
            &f.owner,
            Method::PUT,
            &format!("/members/{}", f.admin.user.id),
            None,
            Some(json!("member")),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "admin_custom_roles_held");
    assert_eq!(
        store
            .member_roles(f.org, f.admin.user.id)
            .await
            .unwrap()
            .len(),
        1
    );
    // The role editor is where it ends: take the role away, and the demotion goes through.
    let res = f
        .assign(
            &f.owner,
            &f.admin,
            true,
            json!({"role_ids": [f.template_id(TEST_STAFF_ROLE).await]}),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = f
        .call(
            &f.owner,
            Method::PUT,
            &format!("/members/{}", f.admin.user.id),
            None,
            Some(json!("member")),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    // A custom role with no administrative scope never stood in the way.
    let other = f.extra_member().await;
    store
        .set_member_roles(f.org, other.user.id, &[id(&plain)], None)
        .await
        .unwrap();
    let res = f
        .call(
            &f.owner,
            Method::PUT,
            &format!("/members/{}", other.user.id),
            None,
            Some(json!("member")),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn removing_a_privileged_custom_role_needs_the_scopes_of_the_caller() {
    let Some(mut f) = fx().await else { return };
    // The caller manages members (a custom role with org:members:write) but holds nothing else.
    let manager_role = f.role("manager", &["org:members:write"]).await;
    let held = f
        .role("rx-manager", &["org:members:write", "test:orders:write"])
        .await;
    let manager = f.extra_member().await;
    let target = f.extra_member().await;
    let store = f.state.storage.custom_roles();
    let id = |v: &Value| Uuid::parse_str(v["id"].as_str().unwrap()).unwrap();
    store
        .set_member_roles(f.org, manager.user.id, &[id(&manager_role)], None)
        .await
        .unwrap();
    store
        .set_member_roles(f.org, target.user.id, &[id(&held)], None)
        .await
        .unwrap();
    // Replacing it with a role the manager does hold takes away test:orders:write, which the
    // manager lacks.
    let res = f
        .assign(
            &manager,
            &target,
            false,
            json!({"custom_role_ids": [manager_role["id"]]}),
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(code(&res), "cannot_grant_unheld_scope");
    assert_eq!(
        message(&res),
        "You cannot assign roles with permissions you do not hold"
    );
    // The target keeps the role.
    let kept = store.member_roles(f.org, target.user.id).await.unwrap();
    assert_eq!(kept[0].slug, "rx-manager");
    f.cleanup().await;
}

// ---------------------------------------------------------------------------------------------
// Invitations (OR4)
// ---------------------------------------------------------------------------------------------

impl Fx {
    async fn invite(&self, who: &Person, body: Value) -> TestResponse {
        self.call(who, Method::POST, "/invitations", None, Some(body))
            .await
    }

    /// A person whose verified address is `email`, with a session.
    async fn invitee(&mut self) -> Person {
        let who = person(&self.state, UserRole::User).await;
        let mut user = self
            .state
            .storage
            .users()
            .get(who.user.id)
            .await
            .unwrap()
            .unwrap();
        user.email_verified = true;
        self.state.storage.users().update(&user).await.unwrap();
        self.users.push(who.user.id);
        who
    }

    async fn accept(&self, who: &Person, token: &str) -> TestResponse {
        call(
            &self.app,
            &who.token,
            Method::POST,
            &format!("/organizations/invitations/{token}/accept"),
            None,
            None,
            None,
        )
        .await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invitation_names_custom_roles_and_accept_gives_them() {
    let Some(mut f) = fx().await else { return };
    let desk = f.create(&f.admin, "front-desk", &PLAIN, false).await.json();
    let invitee = f.invitee().await;
    let email = invitee.user.email.to_lowercase();
    // A custom role alone is a valid invitation.
    let res = f
        .invite(
            &f.admin,
            json!({"identifier": email, "kind": "email", "custom_role_ids": [desk["id"]]}),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let body = res.json();
    assert_eq!(body["custom_role_ids"], json!([desk["id"]]));
    assert_eq!(body["roles"], json!([]));
    let token = body["token"].as_str().unwrap().to_string();

    let res = f.accept(&invitee, &token).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let m = f
        .state
        .storage
        .organizations()
        .get_member(f.org, invitee.user.id)
        .await
        .unwrap()
        .unwrap();
    assert!(m.roles.is_empty());
    assert_eq!(m.custom_roles[0].slug, "front-desk");
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn invitation_rules_for_custom_roles() {
    let Some(f) = fx().await else { return };
    let desk = f.create(&f.admin, "front-desk", &PLAIN, false).await.json();
    let ops = f.role("ops", &["org:billing:write"]).await;
    let email = "someone@example.invalid";
    // No role of either kind.
    let res = f
        .invite(&f.admin, json!({"identifier": email, "kind": "email"}))
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(code(&res), "roles_required");
    assert_eq!(message(&res), "At least one role is required");
    // A role of another organization, or none: 404.
    let res = f
        .invite(
            &f.admin,
            json!({"identifier": email, "kind": "email", "custom_role_ids": [Uuid::new_v4()]}),
        )
        .await;
    assert_eq!(
        (res.status, code(&res).as_str()),
        (StatusCode::NOT_FOUND, "role_not_found")
    );
    // A role with an administrative scope does not ride an invitation.
    let res = f
        .invite(
            &f.admin,
            json!({"identifier": email, "kind": "email", "custom_role_ids": [ops["id"]]}),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(code(&res), "administrative_role_not_invitable");
    // The cap counts both kinds.
    let many: Vec<String> = (0..21).map(|_| Uuid::new_v4().to_string()).collect();
    let res = f
        .invite(
            &f.admin,
            json!({"identifier": email, "kind": "email", "custom_role_ids": many}),
        )
        .await;
    assert_eq!(res.json()["error"], "too_many_roles");
    assert_eq!(res.json()["message"], "Too many roles");
    // The caller must hold every scope of the role: a member with settings:write alone cannot
    // invite with a role that carries record scopes they lack... they cannot invite at all
    // without a manage scope.
    let res = f
        .invite(
            &f.member,
            json!({"identifier": email, "kind": "email", "custom_role_ids": [desk["id"]]}),
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    // Bulk takes the same field.
    let res = f
        .call(
            &f.admin,
            Method::POST,
            "/invitations/bulk",
            None,
            Some(json!({"identifiers": ["a@example.invalid", "b@example.invalid"], "custom_role_ids": [desk["id"]]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["created"], 2);
    assert_eq!(
        res.json()["results"][0]["invitation"]["custom_role_ids"],
        json!([desk["id"]])
    );
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn accept_skips_a_role_that_gained_an_administrative_scope_and_the_audit_names_it() {
    let Some(mut f) = fx().await else { return };
    let grows = f.create(&f.admin, "grows", &PLAIN, false).await.json();
    let steady = f.create(&f.admin, "steady", &PLAIN, false).await.json();
    let invitee = f.invitee().await;
    let res = f
        .invite(
            &f.admin,
            json!({
                "identifier": invitee.user.email.to_lowercase(),
                "kind": "email",
                "custom_role_ids": [grows["id"], steady["id"]]
            }),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let token = res.json()["token"].as_str().unwrap().to_string();
    // After the invitation was written, the role gains an administrative scope (an owner edits
    // it, with a proof).
    let res = f
        .put(
            &f.owner,
            grows["id"].as_str().unwrap(),
            Some(1),
            true,
            json!({"scopes": ["test:reports:read", "org:billing:write"]}),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    let res = f.accept(&invitee, &token).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let m = f
        .state
        .storage
        .organizations()
        .get_member(f.org, invitee.user.id)
        .await
        .unwrap()
        .unwrap();
    let slugs: Vec<&str> = m.custom_roles.iter().map(|r| r.slug.as_str()).collect();
    assert_eq!(slugs, ["steady"]);
    let events = f.events("Organization.Invitation.Accepted").await;
    assert_eq!(
        events[0].metadata.clone().unwrap()["skipped_custom_roles"],
        json!(["grows"])
    );
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn jit_roles_refuse_a_custom_role_with_custom_role_not_allowed() {
    let Some(f) = fx().await else { return };
    let desk = f.create(&f.admin, "front-desk", &PLAIN, false).await.json();
    // Auto-join grants template roles only (Q-R4), whether named or given by id.
    for body in [
        json!({"email_domains": [], "role_names": ["custom:front-desk"]}),
        json!({"email_domains": [], "role_names": [], "custom_role_ids": [desk["id"]]}),
    ] {
        let res = f
            .call(&f.admin, Method::PUT, "/jit", None, Some(body))
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
        assert_eq!(code(&res), "custom_role_not_allowed");
    }
    // A template role still works.
    let res = f
        .call(
            &f.admin,
            Method::PUT,
            "/jit",
            None,
            Some(json!({"email_domains": [], "role_names": [TEST_STAFF_ROLE]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    f.cleanup().await;
}
