//! DB-backed tests for the transaction-scoped cores phase E builds on (E1c): a rolled-back
//! deactivation leaves no trace and announces nothing, a directory suspension never relabels an
//! administrator's (B2), the lift takes only a row of its own organization, and the org's sessions
//! end through the shared revocation.
//!
//! Skipped (each test returns at once) unless `TREATO_TEST_DATABASE_URL` points at a database
//! whose name starts with `treato_test_`; with `TREATO_REQUIRE_DB=1` a missing database fails.

mod support;

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use treato_common::audit::{key, AuditActor, AuditEvent, AuditTarget};
use treato_common::webhook::HookEvent;
use treato_common::{Organization, User, UserStatus};
use treato_storage::{HookDispatcher, Storage};
use uuid::Uuid;

/// Remembers the keys of the audit events it was told about.
#[derive(Default)]
struct Recorder(Mutex<Vec<String>>);

impl HookDispatcher for Recorder {
    fn dispatch<'a>(
        &'a self,
        _event: HookEvent,
        audit: &'a AuditEvent,
        _created_at: DateTime<Utc>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            self.0.lock().unwrap().push(audit.key.clone());
        })
    }
}

struct Env {
    storage: Storage,
    raw: PgPool,
    hooks: Arc<Recorder>,
}

async fn env() -> Option<Env> {
    let url = support::test_url()?;
    let hooks = Arc::new(Recorder::default());
    let storage = Storage::connect(&url, &treato_common::config::DatabaseConfig::default())
        .await
        .unwrap()
        .with_hook_dispatcher(hooks.clone());
    let raw = PgPool::connect(&url).await.unwrap();
    Some(Env {
        storage,
        raw,
        hooks,
    })
}

async fn account(env: &Env) -> User {
    let user = User::new(
        format!("cores-{}@example.invalid", Uuid::new_v4().simple()),
        String::new(),
    );
    env.storage.users().create(&user).await.unwrap();
    user
}

async fn org(env: &Env) -> Organization {
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(
        format!("Cores {tag}"),
        format!("cores-{tag}"),
        Uuid::new_v4(),
    );
    env.storage
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();
    org
}

async fn session(env: &Env, user: &User, org_id: Option<Uuid>, sso_org_id: Option<Uuid>) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO sessions (id, user_id, refresh_token_hash, expires_at, org_id, sso_org_id) \
         VALUES ($1, $2, $3, NOW() + INTERVAL '1 day', $4, $5)",
    )
    .bind(id)
    .bind(user.id)
    .bind(format!("h{id}"))
    .bind(org_id)
    .bind(sso_org_id)
    .execute(&env.raw)
    .await
    .unwrap();
    id
}

async fn live_sessions(env: &Env, user: &User) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE user_id = $1 AND NOT is_revoked")
        .bind(user.id)
        .fetch_one(&env.raw)
        .await
        .unwrap()
}

async fn status(env: &Env, user: &User) -> UserStatus {
    env.storage
        .users()
        .get(user.id)
        .await
        .unwrap()
        .unwrap()
        .status
}

async fn suspension_row(env: &Env, user: &User) -> Option<(String, Option<Uuid>)> {
    sqlx::query_as("SELECT source, org_id FROM user_suspensions WHERE user_id = $1")
        .bind(user.id)
        .fetch_optional(&env.raw)
        .await
        .unwrap()
}

async fn audit_rows(env: &Env, marker: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs WHERE metadata->>'marker' = $1")
        .bind(marker.to_string())
        .fetch_one(&env.raw)
        .await
        .unwrap()
}

fn membership_event(user: &User, org: &Organization, marker: Uuid) -> AuditEvent {
    AuditEvent::new(key::ORGANIZATION_MEMBERSHIP_UPDATED)
        .actor(AuditActor::system("scim"))
        .target(AuditTarget::new("user", user.id))
        .user_id(user.id)
        .org(org.id)
        .metadata(serde_json::json!({ "marker": marker.to_string() }))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rolled_back_deactivation_leaves_the_user_active_the_sessions_alive_and_announces_nothing(
) {
    let Some(env) = env().await else { return };
    let (person, org) = (account(&env).await, org(&env).await);
    session(&env, &person, None, Some(org.id)).await;
    // The chain is verified over the window of this test's own writes: another test of the shared
    // schema may have tampered with an older row on purpose.
    let window_start = Utc::now() - chrono::Duration::seconds(1);
    let marker = Uuid::new_v4();

    // Everything a directory deactivation does, then a rollback.
    let mut tx = env.storage.begin().await.unwrap();
    assert!(env
        .storage
        .user_admin()
        .suspend_for_directory_in(&mut tx, person.id, org.id, "Deactivated by the directory")
        .await
        .unwrap());
    env.storage
        .sessions()
        .delete_all_for_user_in(&mut tx, person.id)
        .await
        .unwrap();
    env.storage
        .tokens()
        .revoke_all_for_user_in(&mut tx, person.id)
        .await
        .unwrap();
    env.storage
        .health()
        .revoke_all_refresh_for_user_in(&mut tx, person.id)
        .await
        .unwrap();
    let pending = env
        .storage
        .audit()
        .record_event_in(&mut tx, &membership_event(&person, &org, marker))
        .await
        .unwrap();
    assert!(pending.is_some(), "the membership key is a hook event");
    tx.rollback().await.unwrap();

    assert_eq!(status(&env, &person).await, UserStatus::Active);
    assert_eq!(suspension_row(&env, &person).await, None);
    assert_eq!(live_sessions(&env, &person).await, 1);
    assert_eq!(audit_rows(&env, marker).await, 0, "no audit row");
    assert!(
        env.hooks.0.lock().unwrap().is_empty(),
        "no hook on a rollback"
    );
    let report = env
        .storage
        .audit()
        .verify_chain(Some(window_start), None)
        .await
        .unwrap();
    assert!(report.ok, "the chain still verifies: {report:?}");

    // The same transaction committed: the row is there, the hook goes once, after the commit.
    let mut tx = env.storage.begin().await.unwrap();
    env.storage
        .sessions()
        .delete_all_for_user_in(&mut tx, person.id)
        .await
        .unwrap();
    let pending = env
        .storage
        .audit()
        .record_event_in(&mut tx, &membership_event(&person, &org, marker))
        .await
        .unwrap()
        .unwrap();
    assert!(
        env.hooks.0.lock().unwrap().is_empty(),
        "nothing dispatched inside the transaction"
    );
    tx.commit().await.unwrap();
    env.storage.audit().dispatch_pending(pending).await;
    assert_eq!(audit_rows(&env, marker).await, 1);
    assert_eq!(
        env.hooks.0.lock().unwrap().as_slice(),
        [key::ORGANIZATION_MEMBERSHIP_UPDATED.to_string()]
    );
    assert_eq!(live_sessions(&env, &person).await, 0);
    let report = env
        .storage
        .audit()
        .verify_chain(Some(window_start), None)
        .await
        .unwrap();
    assert!(report.ok, "{report:?}");
    let _ = env
        .storage
        .organizations()
        .delete_organization(org.id)
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_directory_suspension_never_relabels_an_administrators_and_admin_wins_over_it() {
    let Some(env) = env().await else { return };
    let (admin, org_a, org_b) = (account(&env).await, org(&env).await, org(&env).await);
    let (person, other_admin_row) = (account(&env).await, account(&env).await);
    let _ = admin;

    // An active account: the directory suspends it and says which org did.
    let mut tx = env.storage.begin().await.unwrap();
    assert!(env
        .storage
        .user_admin()
        .suspend_for_directory_in(&mut tx, person.id, org_a.id, "gone")
        .await
        .unwrap());
    tx.commit().await.unwrap();
    assert_eq!(status(&env, &person).await, UserStatus::Suspended);
    assert_eq!(
        suspension_row(&env, &person).await,
        Some(("directory".into(), Some(org_a.id)))
    );

    // A second organization cannot take it over, nor relabel it.
    let mut tx = env.storage.begin().await.unwrap();
    assert!(!env
        .storage
        .user_admin()
        .suspend_for_directory_in(&mut tx, person.id, org_b.id, "gone")
        .await
        .unwrap());
    tx.commit().await.unwrap();
    assert_eq!(
        suspension_row(&env, &person).await,
        Some(("directory".into(), Some(org_a.id)))
    );

    // An administrator's set_suspension over a directory row relabels it admin (admin wins).
    env.storage
        .user_admin()
        .set_suspension(person.id, "fraud", Uuid::new_v4())
        .await
        .unwrap();
    assert_eq!(
        suspension_row(&env, &person).await,
        Some(("admin".into(), None))
    );
    // And the directory's lift cannot lift it any more.
    let mut tx = env.storage.begin().await.unwrap();
    assert!(!env
        .storage
        .user_admin()
        .lift_directory_suspension_in(&mut tx, person.id, org_a.id)
        .await
        .unwrap());
    tx.commit().await.unwrap();
    assert_eq!(status(&env, &person).await, UserStatus::Suspended);

    // A platform admin's suspended account: the directory's deactivation is a no-op on it.
    env.storage
        .users()
        .set_status(other_admin_row.id, UserStatus::Suspended)
        .await
        .unwrap();
    env.storage
        .user_admin()
        .set_suspension(other_admin_row.id, "abuse", Uuid::new_v4())
        .await
        .unwrap();
    let mut tx = env.storage.begin().await.unwrap();
    assert!(!env
        .storage
        .user_admin()
        .suspend_for_directory_in(&mut tx, other_admin_row.id, org_a.id, "gone")
        .await
        .unwrap());
    assert!(!env
        .storage
        .user_admin()
        .lift_directory_suspension_in(&mut tx, other_admin_row.id, org_a.id)
        .await
        .unwrap());
    tx.commit().await.unwrap();
    assert_eq!(status(&env, &other_admin_row).await, UserStatus::Suspended);
    assert_eq!(
        suspension_row(&env, &other_admin_row).await,
        Some(("admin".into(), None))
    );
    for o in [&org_a, &org_b] {
        let _ = env.storage.organizations().delete_organization(o.id).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_lift_takes_only_a_row_of_its_own_organization_and_a_suspended_account_with_no_row_stays(
) {
    let Some(env) = env().await else { return };
    let (org_a, org_b) = (org(&env).await, org(&env).await);
    let (person, bare) = (account(&env).await, account(&env).await);
    let mut tx = env.storage.begin().await.unwrap();
    assert!(env
        .storage
        .user_admin()
        .suspend_for_directory_in(&mut tx, person.id, org_a.id, "gone")
        .await
        .unwrap());
    tx.commit().await.unwrap();

    // Another organization's reactivation lifts nothing.
    let mut tx = env.storage.begin().await.unwrap();
    assert!(!env
        .storage
        .user_admin()
        .lift_directory_suspension_in(&mut tx, person.id, org_b.id)
        .await
        .unwrap());
    tx.commit().await.unwrap();
    assert_eq!(status(&env, &person).await, UserStatus::Suspended);

    // The suspending organization's does: the row goes and the account is active.
    let mut tx = env.storage.begin().await.unwrap();
    assert!(env
        .storage
        .user_admin()
        .lift_directory_suspension_in(&mut tx, person.id, org_a.id)
        .await
        .unwrap());
    tx.commit().await.unwrap();
    assert_eq!(status(&env, &person).await, UserStatus::Active);
    assert_eq!(suspension_row(&env, &person).await, None);

    // A suspended account with no row counts as admin-suspended and is never lifted.
    env.storage
        .users()
        .set_status(bare.id, UserStatus::Suspended)
        .await
        .unwrap();
    let mut tx = env.storage.begin().await.unwrap();
    assert!(!env
        .storage
        .user_admin()
        .lift_directory_suspension_in(&mut tx, bare.id, org_a.id)
        .await
        .unwrap());
    tx.commit().await.unwrap();
    assert_eq!(status(&env, &bare).await, UserStatus::Suspended);
    for o in [&org_a, &org_b] {
        let _ = env.storage.organizations().delete_organization(o.id).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn ending_an_organizations_sessions_takes_bound_and_signed_in_ones_only() {
    let Some(env) = env().await else { return };
    let (org_a, org_b) = (org(&env).await, org(&env).await);
    let person = account(&env).await;
    session(&env, &person, None, Some(org_a.id)).await; // signed in through A's IdP
    session(&env, &person, Some(org_a.id), None).await; // bound to A
    session(&env, &person, None, Some(org_b.id)).await; // B's
    session(&env, &person, None, None).await; // personal
    let mut tx = env.storage.begin().await.unwrap();
    let ended = env
        .storage
        .sso_links()
        .end_org_sessions_in(&mut tx, person.id, org_a.id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(ended, 2);
    assert_eq!(live_sessions(&env, &person).await, 2);
    for o in [&org_a, &org_b] {
        let _ = env.storage.organizations().delete_organization(o.id).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_reach_facts_read_the_four_things_the_account_rule_needs() {
    let Some(env) = env().await else { return };
    let (org, other) = (org(&env).await, org(&env).await);
    let person = account(&env).await;
    let scim = env.storage.scim();
    let facts = scim.account_reach(org.id, person.id).await.unwrap();
    assert_eq!(
        (
            facts.managed_by_this_org,
            facts.other_active_seat,
            facts.has_phone,
            facts.health_session_or_consent
        ),
        (false, false, false, false)
    );

    // Managed by this organization.
    sqlx::query("UPDATE users SET managed_by_org_id = $2 WHERE id = $1")
        .bind(person.id)
        .bind(org.id)
        .execute(&env.raw)
        .await
        .unwrap();
    assert!(
        scim.account_reach(org.id, person.id)
            .await
            .unwrap()
            .managed_by_this_org
    );
    assert!(
        !scim
            .account_reach(other.id, person.id)
            .await
            .unwrap()
            .managed_by_this_org
    );

    // A seat here does not count; an active seat elsewhere does, a suspended one does not.
    let orgs = env.storage.organizations();
    orgs.add_member(&treato_common::OrganizationMember::new(
        org.id,
        person.id,
        treato_common::MemberRole::Member,
    ))
    .await
    .unwrap();
    assert!(
        !scim
            .account_reach(org.id, person.id)
            .await
            .unwrap()
            .other_active_seat
    );
    orgs.add_member(&treato_common::OrganizationMember::new(
        other.id,
        person.id,
        treato_common::MemberRole::Member,
    ))
    .await
    .unwrap();
    assert!(
        scim.account_reach(org.id, person.id)
            .await
            .unwrap()
            .other_active_seat
    );
    sqlx::query("UPDATE organization_members SET status = 'suspended' WHERE organization_id = $1 AND user_id = $2").bind(other.id).bind(person.id).execute(&env.raw).await.unwrap();
    assert!(
        !scim
            .account_reach(org.id, person.id)
            .await
            .unwrap()
            .other_active_seat
    );

    // A phone number, or a phone credential.
    sqlx::query("UPDATE users SET phone = '+919800000001' WHERE id = $1")
        .bind(person.id)
        .execute(&env.raw)
        .await
        .unwrap();
    assert!(
        scim.account_reach(org.id, person.id)
            .await
            .unwrap()
            .has_phone
    );
    sqlx::query("UPDATE users SET phone = NULL WHERE id = $1")
        .bind(person.id)
        .execute(&env.raw)
        .await
        .unwrap();
    assert!(
        !scim
            .account_reach(org.id, person.id)
            .await
            .unwrap()
            .has_phone
    );

    // A Health consent (active, not withdrawn) and a live Health refresh token.
    sqlx::query("INSERT INTO consents (id, user_id, purpose, granted_at, channel) VALUES ($1, $2, 'account', NOW(), 'health_app')")
        .bind(Uuid::new_v4()).bind(person.id).execute(&env.raw).await.unwrap();
    assert!(
        scim.account_reach(org.id, person.id)
            .await
            .unwrap()
            .health_session_or_consent
    );
    sqlx::query("UPDATE consents SET withdrawn_at = NOW() WHERE user_id = $1")
        .bind(person.id)
        .execute(&env.raw)
        .await
        .unwrap();
    assert!(
        !scim
            .account_reach(org.id, person.id)
            .await
            .unwrap()
            .health_session_or_consent
    );
    for o in [&org, &other] {
        let _ = env.storage.organizations().delete_organization(o.id).await;
    }
}
