//! DB-backed tests for the lock that keeps an administrative custom role from being given by a
//! path that decided "not administrative" before an owner's edit committed: assigning a role to a
//! member (`set_member_role_sets`) and accepting an invitation that names it. Each holds the
//! edit in flight from a separate transaction, the way the SCIM group tests do, so the order is
//! fixed and not left to timing.
//!
//! Skipped (each test returns at once) unless `LULLABY_TEST_DATABASE_URL` names a database that
//! starts with `lullaby_test_`; with `LULLABY_REQUIRE_DB=1` a missing database fails.

mod support;

use std::time::Duration as Wait;

use support::test_url;

use chrono::Duration;
use lullaby_common::{InviteeKind, MemberRole, Organization, OrganizationMember};
use lullaby_storage::org_custom_roles::{AdminRoles, CustomRole, NewCustomRole, RoleError};
use lullaby_storage::organizations::{AcceptOutcome, InvitationCreate, NewInvitation};
use lullaby_storage::Storage;
use sqlx::PgPool;
use uuid::Uuid;

struct Ctx {
    storage: Storage,
    pool: PgPool,
}

async fn ctx() -> Option<Ctx> {
    let url = test_url()?;
    let storage = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let pool = PgPool::connect(&url).await.unwrap();
    Some(Ctx { storage, pool })
}

async fn org(c: &Ctx) -> Organization {
    let tag = Uuid::new_v4().simple().to_string();
    let o = Organization::new(
        format!("Locks {tag}"),
        format!("clock-{tag}"),
        Uuid::new_v4(),
    );
    c.storage
        .organizations()
        .create_organization(&o)
        .await
        .unwrap();
    o
}

async fn role(c: &Ctx, org: Uuid, slug: &str, scopes: &[&str]) -> CustomRole {
    let list: Vec<String> = scopes.iter().map(|s| s.to_string()).collect();
    c.storage
        .custom_roles()
        .create(&NewCustomRole {
            organization_id: org,
            slug,
            display_name: slug,
            description: None,
            scopes: &list,
            actor: None,
        })
        .await
        .unwrap()
}

async fn plain_member(c: &Ctx, org: Uuid) -> Uuid {
    c.storage
        .organizations()
        .resolve_role_names(org, &["member".to_string()])
        .await
        .unwrap()[0]
        .id
}

/// An owner's edit in flight: a transaction that holds the role's row lock the way
/// `CustomRoleStore::update` does and has given the role `org:settings:write`, not yet
/// committed.
async fn edit_in_flight(
    c: &Ctx,
    org: Uuid,
    role: Uuid,
) -> (sqlx::Transaction<'static, sqlx::Postgres>, i32) {
    let mut tx = c.pool.begin().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "SELECT id FROM organization_custom_roles WHERE organization_id = $1 AND id = $2 \
         FOR UPDATE",
    )
    .bind(org)
    .bind(role)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO organization_custom_role_scopes (custom_role_id, scope_id) \
         SELECT $1, id FROM organization_scopes WHERE name = 'org:settings:write'",
    )
    .bind(role)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query("UPDATE organization_custom_roles SET version = version + 1 WHERE id = $1")
        .bind(role)
        .execute(&mut *tx)
        .await
        .unwrap();
    (tx, pid)
}

/// Wait until `task` waits on the lock `blocker` holds, or has finished: the order the race needs
/// with no sleep to tune (a task that does not wait for the lock is finished at once).
async fn until_blocked_or_done<T>(c: &Ctx, blocker: i32, task: &tokio::task::JoinHandle<T>) {
    for _ in 0..200 {
        if task.is_finished() {
            return;
        }
        let waiting: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))",
        )
        .bind(blocker)
        .fetch_one(&c.pool)
        .await
        .unwrap();
        if waiting > 0 {
            return;
        }
        tokio::time::sleep(Wait::from_millis(50)).await;
    }
    panic!("the task neither finished nor waited for the lock");
}

async fn held(c: &Ctx, org: Uuid, user: Uuid) -> Vec<String> {
    c.storage
        .custom_roles()
        .member_roles(org, user)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.slug)
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_assignment_decided_before_an_edit_commits_does_not_give_the_administrative_role() {
    let Some(c) = ctx().await else { return };
    let o = org(&c).await;
    let user = Uuid::new_v4();
    c.storage
        .organizations()
        .add_member(&OrganizationMember::new(o.id, user, MemberRole::Member))
        .await
        .unwrap();
    let r = role(&c, o.id, "raced-assign", &["org:members:read"]).await;
    let (tx, pid) = edit_in_flight(&c, o.id, r.id).await;
    // The assigner read the role as not administrative, so asked no authority and no proof.
    let storage = c.storage.clone();
    let template = plain_member(&c, o.id).await;
    let assign = tokio::spawn(async move {
        storage
            .organizations()
            .set_member_role_sets(o.id, user, &[template], &[r.id], None, AdminRoles::Refuse)
            .await
    });
    until_blocked_or_done(&c, pid, &assign).await;
    tx.commit().await.unwrap();
    let outcome = assign.await.unwrap();
    assert!(
        matches!(outcome, Err(RoleError::AdministrativeRole)),
        "the role is administrative now: {outcome:?}"
    );
    assert!(held(&c, o.id, user).await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_accept_decided_before_an_edit_commits_skips_the_role_that_became_administrative() {
    let Some(c) = ctx().await else { return };
    let o = org(&c).await;
    let orgs = c.storage.organizations();
    let r = role(&c, o.id, "raced-accept", &["org:members:read"]).await;
    let email = format!("{}@example.invalid", Uuid::new_v4().simple());
    let created = match orgs
        .create_invitation_with_custom(
            &NewInvitation {
                organization_id: o.id,
                inviter_id: Uuid::new_v4(),
                identifier: email.clone(),
                kind: InviteeKind::Email,
                role_ids: vec![plain_member(&c, o.id).await],
                ttl: Duration::days(7),
                invitee_user_id: None,
            },
            &[r.id],
        )
        .await
        .unwrap()
    {
        InvitationCreate::Created(c) => c,
        InvitationCreate::AlreadyPending => panic!("new"),
    };
    let hash = orgs.invitation_token_hash(&created.token).await.unwrap();
    let (tx, pid) = edit_in_flight(&c, o.id, r.id).await;
    let user = Uuid::new_v4();
    let storage = c.storage.clone();
    let accept = tokio::spawn(async move {
        storage
            .organizations()
            .accept_invitation_detailed(&hash, user, &email)
            .await
    });
    until_blocked_or_done(&c, pid, &accept).await;
    tx.commit().await.unwrap();
    let (outcome, skipped) = accept.await.unwrap().unwrap();
    assert!(matches!(outcome, AcceptOutcome::Accepted(_)));
    assert_eq!(skipped, vec!["raced-accept".to_string()]);
    assert!(held(&c, o.id, user).await.is_empty());
}
