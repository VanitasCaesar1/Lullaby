//! The admin console API through the real router: user search, filters, sort and paging;
//! sessions and security events by user; the platform-wide organization list and platform
//! admins managing any organization; impersonation logs with emails; real stats, version and
//! uptime; `PUT /clients/:id` and the actor on a client delete.
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`. Rows carry a
//! unique tag in the email so a search isolates them from whatever else is in the database.

use axum::{http::Method, http::StatusCode, Router};
use lullaby_common::{
    AuditAction, AuditLog, ImpersonationLog, MemberRole, Organization, OrganizationMember, Session,
    User, UserRole, UserStatus,
};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::sign_in_experience::tests::{authed, user_with_token};
use crate::test_support::{app_for, test_database_url, test_state, TestResponse};
use crate::AppState;

struct Env {
    state: AppState,
    app: Router,
    admin: User,
    token: String,
    tag: String,
    users: Vec<Uuid>,
}

async fn env() -> Option<Env> {
    test_database_url()?;
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let (admin, token) = user_with_token(&state, UserRole::Admin).await;
    Some(Env {
        state,
        app,
        users: vec![admin.id],
        admin,
        token,
        tag: Uuid::new_v4().simple().to_string(),
    })
}

impl Env {
    /// A user whose email starts with `label` and carries this test's tag.
    async fn user(&mut self, label: &str, tweak: impl FnOnce(&mut User)) -> User {
        let mut user = User::new(
            format!("{label}-{}@example.invalid", self.tag),
            String::new(),
        );
        tweak(&mut user);
        self.state.storage.users().create(&user).await.unwrap();
        self.users.push(user.id);
        user
    }

    async fn get(&self, uri: &str) -> TestResponse {
        authed(&self.app, Method::GET, uri, &self.token, None).await
    }

    async fn send(&self, method: Method, uri: &str, body: Option<&Value>) -> TestResponse {
        authed(&self.app, method, uri, &self.token, body).await
    }

    async fn cleanup(self) {
        for id in &self.users {
            let _ = self.state.storage.users().delete(*id).await;
        }
    }
}

async fn list_users(env: &Env, extra: &str) -> TestResponse {
    env.get(&format!("/admin/users?q={}{extra}", env.tag)).await
}

fn emails(res: &TestResponse, key: &str) -> Vec<String> {
    res.json()[key]
        .as_array()
        .unwrap_or_else(|| panic!("{key} is not a list: {}", res.text()))
        .iter()
        .map(|u| u["email"].as_str().unwrap_or_default().to_string())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_user_list_searches_filters_sorts_and_pages() {
    // DB-backed. Before this the list took only limit and offset and ignored the rest.
    let Some(mut env) = env().await else { return };
    let tag = env.tag.clone();
    let alice = env
        .user("alice", |u| {
            u.name = Some("Alice Search".into());
            u.phone = Some(format!(
                "+9199{}",
                &tag[..8].replace(|c: char| !c.is_ascii_digit(), "7")
            ));
        })
        .await;
    let bob = env
        .user("bob", |u| {
            u.status = UserStatus::Suspended;
            u.totp_enabled = true;
            u.totp_secret = Some("JBSWY3DPEHPK3PXP".into());
        })
        .await;
    let carol = env.user("carol", |u| u.role = UserRole::Admin).await;
    // Sign-in order for the last-login sort: carol, then alice; bob never.
    for (u, mins) in [(&carol, 5), (&alice, 10)] {
        let mut u = u.clone();
        u.last_login = Some(chrono::Utc::now() - chrono::Duration::minutes(mins));
        env.state.storage.users().update(&u).await.unwrap();
    }

    let res = list_users(&env, "").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["total"], json!(3), "{}", res.text());
    assert_eq!(res.json()["limit"], json!(50));
    // Default order: newest first.
    assert_eq!(
        emails(&res, "users"),
        vec![carol.email.clone(), bob.email.clone(), alice.email.clone()]
    );
    assert!(
        res.json()["users"][2]["phone"].is_string(),
        "phone is listed"
    );

    // Search: by name, by phone and by user id; a SQL wildcard is literal.
    let res = env.get("/admin/users?q=Alice%20Search").await;
    assert_eq!(emails(&res, "users"), vec![alice.email.clone()]);
    let res = env
        .get(&format!(
            "/admin/users?q={}",
            alice.phone.as_deref().unwrap().replace('+', "%2B")
        ))
        .await;
    assert_eq!(emails(&res, "users"), vec![alice.email.clone()]);
    let res = env.get(&format!("/admin/users?q={}", bob.id)).await;
    assert_eq!(emails(&res, "users"), vec![bob.email.clone()]);
    let res = env.get(&format!("/admin/users?q={}%25", env.tag)).await;
    assert_eq!(res.json()["total"], json!(0), "% is not a wildcard");

    // Filters.
    let res = list_users(&env, "&status=suspended").await;
    assert_eq!(emails(&res, "users"), vec![bob.email.clone()]);
    let res = list_users(&env, "&role=admin").await;
    assert_eq!(emails(&res, "users"), vec![carol.email.clone()]);
    let res = list_users(&env, "&mfa=enabled").await;
    assert_eq!(emails(&res, "users"), vec![bob.email.clone()]);
    assert_eq!(res.json()["users"][0]["has_2fa"], json!(true));
    let res = list_users(&env, "&mfa=disabled").await;
    assert_eq!(res.json()["total"], json!(2));

    // Sort.
    let res = list_users(&env, "&sort=email").await;
    assert_eq!(
        emails(&res, "users"),
        vec![alice.email.clone(), bob.email.clone(), carol.email.clone()]
    );
    let res = list_users(&env, "&sort=-email").await;
    assert_eq!(emails(&res, "users")[0], carol.email);
    let res = list_users(&env, "&sort=-last_login_at").await;
    assert_eq!(
        emails(&res, "users"),
        vec![carol.email.clone(), alice.email.clone(), bob.email.clone()],
        "most recent sign-in first, never signed in last"
    );

    // Paging: total stays 3, pages do not overlap.
    let page1 = list_users(&env, "&sort=email&limit=2&offset=0").await;
    let page2 = list_users(&env, "&sort=email&limit=2&offset=2").await;
    assert_eq!(page1.json()["total"], json!(3));
    assert_eq!(page1.json()["limit"], json!(2));
    assert_eq!(page2.json()["offset"], json!(2));
    assert_eq!(
        [emails(&page1, "users"), emails(&page2, "users")].concat(),
        vec![alice.email.clone(), bob.email.clone(), carol.email.clone()]
    );

    // Bad values are 400s, not silently ignored.
    for bad in [
        "&sort=password",
        "&status=banana",
        "&role=root",
        "&mfa=maybe",
    ] {
        let res = list_users(&env, bad).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{bad}: {}", res.text());
    }
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn stats_count_every_user_and_report_the_real_version_and_uptime() {
    // DB-backed. Before this the totals came from a sample of at most 5,000 or 10,000 users,
    // the version was "1.0.0" and the uptime 0.
    let Some(mut env) = env().await else { return };
    env.user("stat-a", |u| u.email_verified = true).await;
    env.user("stat-b", |u| u.status = UserStatus::Suspended)
        .await;

    // Other tests add and delete users meanwhile, so only what this test made is certain.
    let users = env.state.storage.users();
    let stats = users.stats().await.unwrap();
    assert!(stats.total >= 3, "{stats:?}");
    assert!(stats.suspended >= 1 && stats.verified_emails >= 1);
    assert!(stats.active + stats.suspended <= stats.total);
    assert!(stats.registered_since_today >= 2);
    assert!(stats.registered_last_30_days >= stats.registered_last_7_days);
    assert!(stats.registered_last_7_days >= stats.registered_since_today);

    let res = env.get("/admin/stats").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert!(body["total_users"].as_u64().unwrap() >= 3, "{body}");
    assert!(body["suspended_users"].as_u64().unwrap() >= 1, "{body}");
    let res = env.get("/admin/stats/enhanced").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let enhanced = res.json();
    assert!(enhanced["total_users"].as_u64().unwrap() >= 3, "{enhanced}");
    assert!(
        enhanced["registrations_today"].as_u64().unwrap() >= 2,
        "{enhanced}"
    );

    let _ = crate::handlers::admin_stats::started_at();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let res = crate::test_support::request(&env.app, Method::GET, "/health/detailed").await;
    let health = res.json();
    assert_eq!(health["version"], json!(env!("CARGO_PKG_VERSION")));
    assert!(health["uptime_secs"].as_u64().unwrap() >= 1, "{health}");
    env.cleanup().await;
}

#[tokio::test]
async fn version_answers_the_release_version_without_signing_in() {
    let app = crate::test_support::test_app().await;
    let res = crate::test_support::request(&app, Method::GET, "/version").await;
    assert_eq!(res.status, 200);
    let body = res.json();
    assert_eq!(body["version"], json!(env!("CARGO_PKG_VERSION")));
    // No LULLABY_GIT_SHA in a test build: the field is left out, never empty.
    assert_eq!(
        body.get("revision").is_some(),
        crate::handlers::admin_stats::build_revision().is_some()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sessions_and_security_events_filter_by_user() {
    // DB-backed. Before this both feeds were global and ignored `user_id`.
    let Some(mut env) = env().await else { return };
    let a = env.user("sess-a", |_| {}).await;
    let b = env.user("sess-b", |_| {}).await;
    let sessions = env.state.storage.sessions();
    for (user, n) in [(&a, 2), (&b, 1)] {
        for i in 0..n {
            let s = Session::new(
                user.id,
                format!("hash-{}-{i}", Uuid::new_v4()),
                chrono::Utc::now() + chrono::Duration::hours(1),
            );
            sessions.create(&s).await.unwrap();
        }
    }
    let res = env.get(&format!("/admin/sessions?user_id={}", a.id)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["total"], json!(2), "{body}");
    let rows = body["sessions"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|s| s["user_id"] == json!(a.id.to_string())));
    assert!(rows.iter().all(|s| s["user_email"] == json!(a.email)));
    let res = env
        .get(&format!(
            "/admin/sessions?user_id={}&limit=1&offset=1",
            a.id
        ))
        .await;
    assert_eq!(res.json()["total"], json!(2));
    assert_eq!(res.json()["sessions"].as_array().unwrap().len(), 1);
    let res = env.get("/admin/sessions?user_id=not-a-uuid").await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);

    let audit = env.state.storage.audit();
    for (user, action) in [
        (&a, AuditAction::LoginFailed),
        (&a, AuditAction::LoginFailed),
        (&a, AuditAction::Login),
        (&a, AuditAction::AccountDeleted),
        (&b, AuditAction::LoginFailed),
    ] {
        audit
            .record_audit(&AuditLog::new(user.id, action).with_details("console test"))
            .await
            .unwrap();
    }
    let res = env
        .get(&format!("/admin/security/events?user_id={}", a.id))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["total"], json!(4), "{body}");
    let events = body["events"].as_array().unwrap();
    assert!(events
        .iter()
        .all(|e| e["user_id"] == json!(a.id.to_string())));
    assert!(events.iter().all(|e| e["user_email"] == json!(a.email)));

    let res = env
        .get(&format!(
            "/admin/security/events?user_id={}&severity=warning",
            a.id
        ))
        .await;
    assert_eq!(res.json()["total"], json!(2), "{}", res.text());
    let res = env
        .get(&format!(
            "/admin/security/events?user_id={}&severity=critical",
            a.id
        ))
        .await;
    assert_eq!(res.json()["total"], json!(1));
    assert_eq!(res.json()["events"][0]["action"], json!("AccountDeleted"));
    let res = env
        .get(&format!(
            "/admin/security/events?user_id={}&limit=1&offset=3",
            a.id
        ))
        .await;
    assert_eq!(res.json()["total"], json!(4));
    assert_eq!(res.json()["events"].as_array().unwrap().len(), 1);
    let res = env.get("/admin/security/events?severity=bogus").await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn impersonation_logs_carry_both_emails() {
    // DB-backed.
    let Some(mut env) = env().await else { return };
    let target = env.user("imp-target", |_| {}).await;
    let started = chrono::Utc::now();
    let log = ImpersonationLog {
        id: Uuid::new_v4(),
        admin_id: env.admin.id,
        target_user_id: target.id,
        reason: Some("console api test of the log".into()),
        started_at: started,
        expires_at: started + chrono::Duration::minutes(10),
        ip_address: None,
        user_agent: None,
        ended_at: None,
        end_reason: None,
        access_token_jti: Some(Uuid::new_v4()),
    };
    env.state
        .storage
        .lockout()
        .create_impersonation_session(&log)
        .await
        .unwrap();
    let res = env.get("/admin/impersonation-logs").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let rows = res.json();
    let row = rows
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == json!(log.id.to_string()))
        .unwrap_or_else(|| panic!("session missing from {rows}"));
    assert_eq!(row["admin_email"], json!(env.admin.email));
    assert_eq!(row["target_user_email"], json!(target.email));
    assert_eq!(row["admin_id"], json!(env.admin.id.to_string()));
    assert!(
        row.get("access_token_jti").is_none(),
        "the jti stays server-side"
    );
    sqlx_cleanup_impersonation(&env, log.id).await;
    env.cleanup().await;
}

async fn sqlx_cleanup_impersonation(env: &Env, id: Uuid) {
    // The session row cascades with its users; ending it keeps the test tidy meanwhile.
    let _ = env
        .state
        .storage
        .lockout()
        .end_impersonation_session(id, "test")
        .await;
}

struct OrgFx {
    org: Organization,
    owner: User,
    member: User,
}

async fn org_fx(env: &mut Env) -> OrgFx {
    let owner = env.user("org-owner", |_| {}).await;
    let member = env.user("org-member", |_| {}).await;
    let org = Organization::new(
        format!("Console {}", env.tag),
        format!("console-{}", env.tag),
        owner.id,
    );
    let store = env.state.storage.organizations();
    store.create_organization(&org).await.unwrap();
    store
        .add_member(&OrganizationMember::new(
            org.id,
            owner.id,
            MemberRole::Owner,
        ))
        .await
        .unwrap();
    OrgFx { org, owner, member }
}

#[tokio::test(flavor = "multi_thread")]
async fn platform_admins_list_every_organization() {
    // DB-backed. There was no platform-wide list at all.
    let Some(mut env) = env().await else { return };
    let fx = org_fx(&mut env).await;
    let res = env
        .get(&format!("/admin/organizations?q={}", env.tag))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["total"], json!(1), "{body}");
    let row = &body["organizations"][0];
    assert_eq!(row["id"], json!(fx.org.id.to_string()));
    assert_eq!(row["slug"], json!(fx.org.slug));
    assert_eq!(row["member_count"], json!(1));
    assert_eq!(row["has_sso"], json!(false));
    assert_eq!(row["domains"], json!([]));
    assert_eq!(row["kind"], json!("organization"));
    // The admin is not a member of it, and it still shows.
    let res = env.get("/admin/organizations?q=zzz-no-such-org-zzz").await;
    assert_eq!(res.json()["total"], json!(0));
    let res = env.get("/admin/organizations?limit=1").await;
    assert_eq!(res.json()["organizations"].as_array().unwrap().len(), 1);

    // A non-admin does not get the list.
    let (_, user_token) = user_with_token(&env.state, UserRole::User).await;
    let res = authed(
        &env.app,
        Method::GET,
        "/admin/organizations",
        &user_token,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    let _ = env
        .state
        .storage
        .organizations()
        .delete_organization(fx.org.id)
        .await;
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn platform_admins_manage_any_organizations_members_domains_and_sso() {
    // DB-backed. Every one of these answered 403 "Not a member of this organization" to a
    // platform admin who was not a member.
    let Some(mut env) = env().await else { return };
    let fx = org_fx(&mut env).await;
    let org = fx.org.id;
    let (outsider, outsider_token) = user_with_token(&env.state, UserRole::User).await;
    env.users.push(outsider.id);

    // The same calls from an ordinary non-member stay refused.
    let refused = |res: TestResponse| {
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    };
    refused(
        authed(
            &env.app,
            Method::POST,
            &format!("/organizations/{org}/members"),
            &outsider_token,
            Some(&json!({"user_id": fx.member.id, "role": "member"})),
        )
        .await,
    );
    refused(
        authed(
            &env.app,
            Method::DELETE,
            &format!("/organizations/{org}/sso"),
            &outsider_token,
            None,
        )
        .await,
    );

    // Members.
    let res = env
        .send(
            Method::POST,
            &format!("/organizations/{org}/members"),
            Some(&json!({"user_id": fx.member.id, "role": "member"})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = env
        .send(
            Method::PUT,
            &format!("/organizations/{org}/members/{}", fx.member.id),
            Some(&json!("admin")),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let stored = env
        .state
        .storage
        .organizations()
        .get_member(org, fx.member.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.role, MemberRole::Admin);
    let res = env
        .send(Method::GET, &format!("/organizations/{org}/members"), None)
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    // The owner stays protected from removal, platform admin or not.
    let res = env
        .send(
            Method::DELETE,
            &format!("/organizations/{org}/members/{}", fx.owner.id),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    let res = env
        .send(
            Method::DELETE,
            &format!("/organizations/{org}/members/{}", fx.member.id),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());

    // Domains.
    let domain = format!("console-{}.example.invalid", env.tag);
    let res = env
        .send(
            Method::POST,
            &format!("/organizations/{org}/domains"),
            Some(&json!({"domain": domain, "verification_method": "dns_text"})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = env
        .send(Method::GET, &format!("/organizations/{org}/domains"), None)
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json().as_array().map(Vec::len), Some(1));

    // Settings and SSO.
    let res = env
        .send(
            Method::PUT,
            &format!("/organizations/{org}"),
            Some(&json!({"name": "Renamed by platform"})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    // Removing the connection takes the approval proof, which a platform admin needs too.
    let (admin_token, admin_session) =
        crate::middleware::suspension_tests::session_token(&env.state, &env.admin).await;
    let proof = crate::test_support::mint_step_up_proof(
        &env.state,
        env.admin.id,
        admin_session,
        "sso_config_approve",
        Some("totp"),
        Some(org),
    )
    .await;
    let res = crate::test_support::send(
        &env.app,
        axum::http::Request::builder()
            .method(Method::DELETE)
            .uri(format!("/organizations/{org}/sso"))
            .header(
                axum::http::header::AUTHORIZATION,
                format!("Bearer {admin_token}"),
            )
            .header("x-lullaby-step-up", proof)
            .body(axum::body::Body::empty())
            .expect("valid request"),
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());

    // The membership changes are in the audit log, naming the admin.
    let page = env
        .state
        .storage
        .audit()
        .list_events(&lullaby_storage::audit::AuditEventFilter {
            organization_id: Some(org),
            key_prefix: Some("Organization.Membership".into()),
            limit: 50,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.events.len(), 3, "added, role changed, removed");
    assert!(page.events.iter().all(
        |e| e.actor.as_ref().map(|a| a.id.as_str()) == Some(env.admin.id.to_string().as_str())
    ));
    let _ = env
        .state
        .storage
        .organizations()
        .delete_organization(org)
        .await;
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_can_be_edited_and_its_delete_names_the_actor() {
    // DB-backed. `PUT /clients/:id` did not exist, and deletes were attributed to the nil uuid.
    let Some(env) = env().await else { return };
    let client_id = format!("console-test-{}", env.tag);
    let res = env
        .send(
            Method::POST,
            "/clients",
            Some(&json!({
                "client_id": client_id,
                "name": "Console test",
                "redirect_uris": ["https://app.example.invalid/cb"],
                "scopes": ["openid"],
                "client_type": "confidential",
            })),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    // A new client's session settings: browser class, rotating refresh tokens, five sessions.
    assert_eq!(res.json()["native"], json!(false));
    assert_eq!(res.json()["rotate_refresh_tokens"], json!(true));
    assert_eq!(res.json()["max_sessions_per_user"], json!(5));
    let before = env
        .state
        .storage
        .clients()
        .get(&client_id)
        .await
        .unwrap()
        .unwrap();
    let secret_hash = before.secret_hash.clone();
    assert!(secret_hash.is_some());

    let uri = format!("/clients/{client_id}");
    let res = env
        .send(
            Method::PUT,
            &uri,
            Some(&json!({
                "name": "  Console test renamed ",
                "redirect_uris": ["https://app.example.invalid/cb", "https://app.example.invalid/cb2"],
                "scopes": ["openid", "profile"],
                "client_type": "confidential",
                "description": "edited",
                "terms_url": "https://app.example.invalid/terms",
                "first_party": true,
                "native": true,
                "rotate_refresh_tokens": false,
                "max_sessions_per_user": 2,
            })),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["name"], json!("Console test renamed"));
    assert_eq!(body["client_type"], json!("confidential"));
    assert_eq!(body["first_party"], json!(true));
    let after = env
        .state
        .storage
        .clients()
        .get(&client_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.redirect_uris.len(), 2);
    assert_eq!(after.scopes, vec!["openid", "profile"]);
    assert_eq!(after.description.as_deref(), Some("edited"));
    assert_eq!(after.secret_hash, secret_hash, "the secret is untouched");
    assert!(after.native);
    assert!(!after.rotate_refresh_tokens);
    assert_eq!(after.max_sessions_per_user, 2);
    assert_eq!(body["native"], json!(true));
    assert_eq!(body["rotate_refresh_tokens"], json!(false));
    assert_eq!(body["max_sessions_per_user"], json!(2));

    // Refused: a type change, a wildcard redirect, a javascript: link, an unknown client.
    let base = json!({
        "name": "x", "redirect_uris": ["https://app.example.invalid/cb"], "scopes": ["openid"],
    });
    for (patch, why) in [
        (json!({"client_type": "public"}), "type change"),
        (
            json!({"redirect_uris": ["https://*.example.invalid/cb"]}),
            "wildcard",
        ),
        (json!({"terms_url": "javascript:alert(1)"}), "link scheme"),
        (json!({"name": "  "}), "empty name"),
        (json!({"max_sessions_per_user": 0}), "no sessions"),
        (json!({"max_sessions_per_user": 101}), "too many sessions"),
    ] {
        let mut body = base.clone();
        for (k, v) in patch.as_object().unwrap() {
            body[k] = v.clone();
        }
        let res = env.send(Method::PUT, &uri, Some(&body)).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{why}: {}", res.text());
    }
    let res = env
        .send(Method::PUT, "/clients/no-such-client-xyz", Some(&base))
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    let (_, user_token) = user_with_token(&env.state, UserRole::User).await;
    let res = authed(&env.app, Method::PUT, &uri, &user_token, Some(&base)).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "admins only");

    // The edit is in the audit log, naming the admin.
    let page = env
        .state
        .storage
        .audit()
        .list_events(&lullaby_storage::audit::AuditEventFilter {
            limit: 20,
            key_prefix: Some("Application.Updated".into()),
            target_id: Some(client_id.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.events.len(), 1, "one edit was made");
    assert_eq!(
        page.events[0].actor.as_ref().map(|a| a.id.as_str()),
        Some(env.admin.id.to_string().as_str())
    );

    // Delete records the actor, not the nil uuid.
    let res = env.send(Method::DELETE, &uri, None).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    let logs = env
        .state
        .storage
        .audit()
        .get_user_audit_logs(env.admin.id, 50)
        .await
        .unwrap();
    assert!(
        logs.iter()
            .any(|l| l.action == AuditAction::OAuthClientDeleted
                && l.details.as_deref() == Some(&format!("client_id={client_id}"))),
        "the delete is attributed to the admin: {logs:?}"
    );
    env.cleanup().await;
}
