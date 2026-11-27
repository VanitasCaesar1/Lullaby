//! The last-owner rule and the role-change route (console team roles design A.5 to A.7) through
//! the real router.
//!
//! The rule counts every active Owner in `users`, so these tests run in a schema of their own
//! (`test_support::OWNER_SCHEMA`) and one at a time. DB-backed: each test returns at once without
//! `LULLABY_TEST_DATABASE_URL`.

use axum::{http::Method, http::StatusCode, Router};
use lullaby_common::audit::key;
use lullaby_common::webhook::HookEvent;
use lullaby_common::CacheConfig;
use lullaby_common::{Organization, User, UserRole, UserStatus};
use lullaby_storage::audit::AuditEventFilter;
use lullaby_storage::CacheStore;
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use tokio::sync::MutexGuard;
use uuid::Uuid;

use super::claims::{build_lullaby_claims_for_session, ClaimsRequest};
use super::security_alert_tests::{mail_config, mail_stub};
use crate::handlers::sign_in_experience::tests::{authed, user_with_token};
use crate::sso_binding::SessionBinding;
use crate::test_support::{
    app_for, schema_url, test_redis, test_state_in_schema, TestResponse, OWNER_SCHEMA, OWNER_TESTS,
};
use crate::AppState;

struct Env {
    _guard: MutexGuard<'static, ()>,
    state: AppState,
    app: Router,
    pool: PgPool,
    ids: Vec<Uuid>,
}

async fn env_with(
    cache: Option<CacheStore>,
    tweak: impl FnOnce(&mut lullaby_common::Config),
) -> Option<Env> {
    let url = schema_url(OWNER_SCHEMA).await?;
    let guard = OWNER_TESTS.lock().await;
    let cache = match cache {
        Some(c) => c,
        None => {
            CacheStore::connect(&CacheConfig {
                enabled: false,
                ..CacheConfig::default()
            })
            .await
        }
    };
    let mut state = test_state_in_schema(OWNER_SCHEMA, cache, tweak).await?;
    // A race test makes dozens of console calls from one address.
    state.admin_rate_limiter =
        std::sync::Arc::new(crate::ratelimit::AdminRateLimiter::new(1_000_000, 60));
    let app = app_for(state.clone()).await;
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();
    // Nobody left over from an earlier, failed run is an Owner or an Admin.
    sqlx::query("UPDATE users SET role = 'user' WHERE role <> 'user'")
        .execute(&pool)
        .await
        .unwrap();
    Some(Env {
        _guard: guard,
        state,
        app,
        pool,
        ids: Vec::new(),
    })
}

async fn env() -> Option<Env> {
    env_with(None, |_| {}).await
}

impl Env {
    /// An account with `role` and a token for it.
    async fn account(&mut self, role: UserRole) -> (User, String) {
        let (mut user, token) = user_with_token(&self.state, role).await;
        // Eligible to hold a console role: a verified address.
        sqlx::query("UPDATE users SET email_verified = TRUE WHERE id = $1")
            .bind(user.id)
            .execute(&self.pool)
            .await
            .unwrap();
        user.email_verified = true;
        self.ids.push(user.id);
        (user, token)
    }

    async fn put(&self, token: &str, uri: &str, body: Value) -> TestResponse {
        authed(&self.app, Method::PUT, uri, token, Some(&body)).await
    }

    async fn set_role(&self, token: &str, id: Uuid, role: &str) -> TestResponse {
        self.put(
            token,
            &format!("/admin/users/{id}/role"),
            json!({ "role": role }),
        )
        .await
    }

    async fn role_of(&self, id: Uuid) -> UserRole {
        self.state
            .storage
            .users()
            .get(id)
            .await
            .unwrap()
            .unwrap()
            .role
    }

    async fn status_of(&self, id: Uuid) -> UserStatus {
        self.state
            .storage
            .users()
            .get(id)
            .await
            .unwrap()
            .unwrap()
            .status
    }

    async fn active_owners(&self) -> i64 {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM users WHERE role = 'super_admin' AND status = 'active'",
        )
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    async fn cleanup(self) {
        for id in &self.ids {
            let _ = self.state.storage.users().delete(*id).await;
        }
        self.pool.close().await;
    }
}

fn code(res: &TestResponse) -> String {
    res.json()["error"].as_str().unwrap_or_default().to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_role_change_takes_the_five_wire_values_and_keeps_its_answer_shape() {
    let Some(mut e) = env().await else { return };
    let (owner, token) = e.account(UserRole::SuperAdmin).await;
    let (target, _) = e.account(UserRole::User).await;
    for (sent, stored, wire) in [
        ("read_only", UserRole::ReadOnly, "read_only"),
        ("support", UserRole::Support, "support"),
        ("admin", UserRole::Admin, "admin"),
        ("owner", UserRole::SuperAdmin, "superadmin"),
        ("super_admin", UserRole::SuperAdmin, "superadmin"),
        ("SuperAdmin", UserRole::SuperAdmin, "superadmin"),
        ("user", UserRole::User, "user"),
    ] {
        let res = e.set_role(&token, target.id, sent).await;
        assert_eq!(res.status, StatusCode::OK, "{sent}: {}", res.text());
        let body = res.json();
        // `message` and `user_id` as before, and the role as the profile writes it.
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .starts_with("User role updated to "),
            "{body}"
        );
        assert_eq!(body["user_id"], json!(target.id.to_string()));
        assert_eq!(body["role"], json!(wire), "{sent}");
        assert_eq!(e.role_of(target.id).await, stored, "{sent}");
    }
    assert_eq!(e.role_of(owner.id).await, UserRole::SuperAdmin);
    e.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invalid_role_is_400_invalid_role() {
    let Some(mut e) = env().await else { return };
    let (_, token) = e.account(UserRole::SuperAdmin).await;
    let (target, _) = e.account(UserRole::User).await;
    for bad in [
        "root",
        "",
        "readonly",
        "platform_admin",
        "support ",
        "super admin",
    ] {
        let res = e.set_role(&token, target.id, bad).await;
        assert_eq!(
            res.status,
            StatusCode::BAD_REQUEST,
            "{bad:?}: {}",
            res.text()
        );
        assert_eq!(code(&res), "invalid_role", "{bad:?}");
    }
    assert_eq!(e.role_of(target.id).await, UserRole::User);
    // A stranger is 404.
    let res = e.set_role(&token, Uuid::new_v4(), "admin").await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    e.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn only_an_owner_changes_a_role_and_never_their_own() {
    let Some(mut e) = env().await else { return };
    let (owner, owner_token) = e.account(UserRole::SuperAdmin).await;
    let (_, admin_token) = e.account(UserRole::Admin).await;
    let (target, _) = e.account(UserRole::User).await;
    let res = e.set_role(&admin_token, target.id, "support").await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(e.role_of(target.id).await, UserRole::User);
    let res = e.set_role(&owner_token, owner.id, "admin").await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert_eq!(code(&res), "own_account");
    assert_eq!(e.role_of(owner.id).await, UserRole::SuperAdmin);
    e.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_managed_minor_inactive_unverified_or_phone_only_account_cannot_hold_a_console_role() {
    let Some(mut e) = env().await else { return };
    let (_, token) = e.account(UserRole::SuperAdmin).await;
    let org = Organization::new(
        "Managed".into(),
        format!("managed-{}", Uuid::new_v4().simple()),
        e.ids[0],
    );
    e.state
        .storage
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();

    let mut cases: Vec<(&str, Uuid)> = Vec::new();
    for (label, sql) in [
        (
            "suspended",
            "UPDATE users SET status = 'suspended' WHERE id = $1",
        ),
        (
            "unverified",
            "UPDATE users SET email_verified = FALSE WHERE id = $1",
        ),
        ("minor", "UPDATE users SET is_minor = TRUE WHERE id = $1"),
        (
            "erasure pending",
            "UPDATE users SET erasure_pending = TRUE WHERE id = $1",
        ),
    ] {
        let (u, _) = e.account(UserRole::User).await;
        sqlx::query(sql).bind(u.id).execute(&e.pool).await.unwrap();
        cases.push((label, u.id));
    }
    let (managed, _) = e.account(UserRole::User).await;
    sqlx::query("UPDATE users SET managed_by_org_id = $2 WHERE id = $1")
        .bind(managed.id)
        .bind(org.id)
        .execute(&e.pool)
        .await
        .unwrap();
    cases.push(("managed", managed.id));
    let phone = User::new_with_phone(format!(
        "+9199{}",
        &Uuid::new_v4().simple().to_string()[..8].replace(|c: char| !c.is_ascii_digit(), "7")
    ));
    e.state.storage.users().create(&phone).await.unwrap();
    e.ids.push(phone.id);
    sqlx::query("UPDATE users SET email_verified = TRUE WHERE id = $1")
        .bind(phone.id)
        .execute(&e.pool)
        .await
        .unwrap();
    cases.push(("phone only", phone.id));

    for (label, id) in &cases {
        for role in ["read_only", "support", "admin", "owner"] {
            let res = e.set_role(&token, *id, role).await;
            assert_eq!(
                res.status,
                StatusCode::BAD_REQUEST,
                "{label} {role}: {}",
                res.text()
            );
            assert_eq!(code(&res), "not_eligible", "{label} {role}");
        }
        assert_eq!(e.role_of(*id).await, UserRole::User, "{label}");
    }
    // Taking a console role away is never refused for eligibility.
    sqlx::query("UPDATE users SET role = 'admin' WHERE id = $1")
        .bind(managed.id)
        .execute(&e.pool)
        .await
        .unwrap();
    let res = e.set_role(&token, managed.id, "user").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(e.role_of(managed.id).await, UserRole::User);
    let _ = e
        .state
        .storage
        .organizations()
        .delete_organization(org.id)
        .await;
    e.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn granting_a_console_role_writes_no_global_role_no_outbox_row_no_authz_version_and_no_claim()
{
    // Console roles are not platform roles and not organization roles (CUJ 3, TR4): granting one
    // leaves `user_global_roles`, `authz_outbox`, `users.authz_version` and the next token's
    // claims as they were.
    let Some(mut e) = env().await else { return };
    let (_, token) = e.account(UserRole::SuperAdmin).await;
    let (target, _) = e.account(UserRole::User).await;
    async fn snapshot(e: &Env, id: Uuid) -> (i64, i64, i64, Value) {
        let global: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM user_global_roles WHERE user_id = $1")
                .bind(id)
                .fetch_one(&e.pool)
                .await
                .unwrap();
        let outbox: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM authz_outbox")
            .fetch_one(&e.pool)
            .await
            .unwrap();
        let version: i64 = sqlx::query_scalar("SELECT authz_version FROM users WHERE id = $1")
            .bind(id)
            .fetch_one(&e.pool)
            .await
            .unwrap();
        let binding = SessionBinding::none();
        let claims =
            build_lullaby_claims_for_session(&e.state, &ClaimsRequest::new(id, &binding)).await;
        (
            global,
            outbox,
            version,
            serde_json::to_value(claims).unwrap(),
        )
    }
    let before = snapshot(&e, target.id).await;
    for role in ["read_only", "support", "admin", "owner", "user"] {
        let res = e.set_role(&token, target.id, role).await;
        assert_eq!(res.status, StatusCode::OK, "{role}: {}", res.text());
        assert_eq!(snapshot(&e, target.id).await, before, "after {role}");
    }
    e.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_role_change_audit_is_a_new_key_names_roles_not_emails_and_fires_no_webhook() {
    let Some(mut e) = env().await else { return };
    let (owner, token) = e.account(UserRole::SuperAdmin).await;
    let (target, _) = e.account(UserRole::User).await;
    let res = e.set_role(&token, target.id, "support").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    let events = e
        .state
        .storage
        .audit()
        .list_events(&AuditEventFilter {
            target_id: Some(target.id.to_string()),
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap()
        .events;
    let changed: Vec<_> = events
        .iter()
        .filter(|ev| ev.key == key::ADMIN_USER_CONSOLE_ROLE_CHANGED)
        .collect();
    assert_eq!(changed.len(), 1, "{events:?}");
    assert_eq!(
        changed[0].metadata,
        Some(json!({ "from": "user", "to": "support" }))
    );
    assert_eq!(
        changed[0].actor.as_ref().map(|a| a.id.clone()),
        Some(owner.id.to_string())
    );
    let stored = serde_json::to_string(changed[0]).unwrap();
    assert!(
        !stored.contains(&target.email) && !stored.contains(&owner.email),
        "{stored}"
    );
    // The platform-role key is not reused, and the new key fires no hook of its own.
    assert!(
        events.iter().all(|ev| ev.key != key::USER_ROLE_UPDATED),
        "{events:?}"
    );
    assert_eq!(
        HookEvent::for_audit_key(key::ADMIN_USER_CONSOLE_ROLE_CHANGED),
        None
    );
    // The alert it raises is a security alert, not a data change.
    assert_eq!(
        HookEvent::for_audit_key(key::SECURITY_CONSOLE_ROLE_CHANGED),
        Some(HookEvent::SecurityAlert)
    );
    // A change to the role the account already has records nothing more.
    let res = e.set_role(&token, target.id, "support").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let again = e
        .state
        .storage
        .audit()
        .list_events(&AuditEventFilter {
            target_id: Some(target.id.to_string()),
            key_prefix: Some("Admin.User.ConsoleRoleChanged".into()),
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap()
        .events;
    assert_eq!(again.len(), 1);
    e.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_role_changes_within_an_hour_each_alert_the_holder() {
    // The account alerts are kept quiet for an hour per kind and account; a role change
    // is not one of them. A real cache is needed for the de-duplication to exist at all.
    let Some(redis) = test_redis().await else {
        return;
    };
    let (base, mail) = mail_stub().await;
    let Some(mut e) = env_with(Some(redis.cache.clone()), mail_config(base)).await else {
        return;
    };
    let (_, token) = e.account(UserRole::SuperAdmin).await;
    let (target, _) = e.account(UserRole::User).await;
    for role in ["support", "read_only", "admin"] {
        let res = e.set_role(&token, target.id, role).await;
        assert_eq!(res.status, StatusCode::OK, "{role}: {}", res.text());
    }
    assert_eq!(
        mail.wait_for(&target.email, 3).await,
        3,
        "one e-mail per change"
    );
    let raised = e
        .state
        .storage
        .audit()
        .list_events(&AuditEventFilter {
            target_id: Some(target.id.to_string()),
            key_prefix: Some("Security.ConsoleRole.Changed".into()),
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap()
        .events;
    assert_eq!(raised.len(), 3);
    // Fixed text and metadata: no role name, no address.
    // The words people read (subject, text and the HTML body; the head's `supported-color-schemes` is no role).
    let sent = mail.to(&target.email)[0].clone();
    let html = sent["html"].as_str().unwrap_or_default();
    let body = html.split("<body").nth(1).unwrap_or_default();
    let read = format!("{} {} {body}", sent["subject"], sent["text"]);
    for word in ["support", "read_only", "Support", "Read-only"] {
        assert!(!read.contains(word), "{read}");
    }
    let stored = serde_json::to_string(&raised[0]).unwrap();
    assert!(!stored.contains(&target.email), "{stored}");
    assert_eq!(
        raised[0].metadata.as_ref().unwrap()["alert"],
        "console_role_changed"
    );
    e.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_user_still_refuses_every_owner() {
    let Some(mut e) = env().await else { return };
    let (_, token) = e.account(UserRole::SuperAdmin).await;
    let (other_owner, _) = e.account(UserRole::SuperAdmin).await;
    let res = authed(
        &e.app,
        Method::DELETE,
        &format!("/admin/users/{}", other_owner.id),
        &token,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert!(e
        .state
        .storage
        .users()
        .get(other_owner.id)
        .await
        .unwrap()
        .is_some());
    e.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_owners_demoting_each_other_concurrently_leave_exactly_one() {
    let Some(mut e) = env().await else { return };
    for round in 0..6 {
        let (a, ta) = e.account(UserRole::SuperAdmin).await;
        let (b, tb) = e.account(UserRole::SuperAdmin).await;
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
        let go = |token: String, target: Uuid| {
            let (app, barrier) = (e.app.clone(), barrier.clone());
            tokio::spawn(async move {
                barrier.wait().await;
                authed(
                    &app,
                    Method::PUT,
                    &format!("/admin/users/{target}/role"),
                    &token,
                    Some(&json!({"role": "admin"})),
                )
                .await
            })
        };
        let (x, y) = (go(ta, b.id), go(tb, a.id));
        let (x, y) = (x.await.unwrap(), y.await.unwrap());
        let wins = [&x, &y]
            .iter()
            .filter(|r| r.status == StatusCode::OK)
            .count();
        assert_eq!(wins, 1, "round {round}: {} / {}", x.text(), y.text());
        assert_eq!(e.active_owners().await, 1, "round {round}");
        // The one that lost is told `last_owner`, or was demoted before its request got that far
        // and is refused as no longer an owner.
        let lost = if x.status == StatusCode::OK { &y } else { &x };
        assert!(
            code(lost) == "last_owner" || lost.status == StatusCode::FORBIDDEN,
            "round {round}: {}",
            lost.text()
        );
        for id in [a.id, b.id] {
            let _ = e.state.storage.users().delete(id).await;
        }
    }
    e.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_suspended_while_another_is_demoted_leaves_one() {
    let Some(mut e) = env().await else { return };
    for round in 0..6 {
        let (a, ta) = e.account(UserRole::SuperAdmin).await;
        let (b, tb) = e.account(UserRole::SuperAdmin).await;
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
        // `a` suspends `b` while `b` demotes `a`: two different rows.
        let (app1, b1) = (e.app.clone(), barrier.clone());
        let suspend = tokio::spawn(async move {
            b1.wait().await;
            authed(
                &app1,
                Method::PUT,
                &format!("/admin/users/{}/status", b.id),
                &ta,
                Some(&json!({"status": "suspended", "reason": "race test"})),
            )
            .await
        });
        let (app2, b2) = (e.app.clone(), barrier.clone());
        let demote = tokio::spawn(async move {
            b2.wait().await;
            authed(
                &app2,
                Method::PUT,
                &format!("/admin/users/{}/role", a.id),
                &tb,
                Some(&json!({"role": "admin"})),
            )
            .await
        });
        let (s, d) = (suspend.await.unwrap(), demote.await.unwrap());
        assert_eq!(
            e.active_owners().await,
            1,
            "round {round}: {} / {}",
            s.text(),
            d.text()
        );
        for id in [a.id, b.id] {
            let _ = e.state.storage.users().delete(id).await;
        }
    }
    e.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bulk_suspend_never_leaves_zero_owners() {
    let Some(mut e) = env().await else { return };
    // Through the route: an Owner suspends the other Owners and ordinary accounts together; the
    // actor stays, so the rest are written and none is refused.
    let (_, token) = e.account(UserRole::SuperAdmin).await;
    let (o2, _) = e.account(UserRole::SuperAdmin).await;
    let (o3, _) = e.account(UserRole::SuperAdmin).await;
    let (plain, _) = e.account(UserRole::User).await;
    let body =
        json!({"user_ids": [o2.id, o3.id, plain.id], "status": "suspended", "reason": "bulk test"});
    let res = authed(
        &e.app,
        Method::POST,
        "/admin/users/bulk-status",
        &token,
        Some(&body),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["updated"], json!(3), "{}", res.text());
    assert_eq!(e.active_owners().await, 1);
    // Reasons and the end of sessions follow the commit, for each account written.
    for id in [o2.id, o3.id, plain.id] {
        assert_eq!(e.status_of(id).await, UserStatus::Suspended);
        assert!(
            e.state
                .storage
                .user_admin()
                .suspension(id)
                .await
                .unwrap()
                .is_some(),
            "{id}"
        );
    }

    // Two Owners bulk-suspending each other at once: one Owner is left, whoever wins. The first
    // part's actor is set aside so that only these two count.
    sqlx::query("UPDATE users SET status = 'suspended' WHERE id = $1")
        .bind(e.ids[0])
        .execute(&e.pool)
        .await
        .unwrap();
    for round in 0..4 {
        let (a, ta) = e.account(UserRole::SuperAdmin).await;
        let (b, tb) = e.account(UserRole::SuperAdmin).await;
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
        let go = |token: String, target: Uuid| {
            let (app, barrier) = (e.app.clone(), barrier.clone());
            tokio::spawn(async move {
                barrier.wait().await;
                authed(&app, Method::POST, "/admin/users/bulk-status", &token, Some(&json!({"user_ids": [target], "status": "suspended", "reason": "race test"}))).await
            })
        };
        let (x, y) = (go(ta, b.id), go(tb, a.id));
        let (x, y) = (x.await.unwrap(), y.await.unwrap());
        assert_eq!(
            e.active_owners().await,
            1,
            "round {round}: {} / {}",
            x.text(),
            y.text()
        );
        for id in [a.id, b.id] {
            let _ = e.state.storage.users().delete(id).await;
        }
    }
    e.cleanup().await;
}

#[test]
fn the_last_owner_answer_is_a_coded_409() {
    let refusal = super::admin::last_owner();
    assert_eq!(refusal.status(), StatusCode::CONFLICT);
    assert_eq!(refusal.code(), "last_owner");
}
