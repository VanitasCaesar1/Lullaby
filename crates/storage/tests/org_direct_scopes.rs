//! DB-backed tests for `OrganizationStore::direct_scopes` (Wave 4, M2): the scopes a user holds in
//! one organization through their own active seat, with nothing inherited from a parent. Managing
//! API keys and machine apps is checked with it, so a parent organization's admin cannot create or
//! see a child's credentials.
//!
//! Skipped (each test returns at once) unless `LULLABY_TEST_DATABASE_URL` names a database that
//! starts with `lullaby_test_`; with `LULLABY_REQUIRE_DB=1` a missing database fails.

mod support;

use support::test_url;

use lullaby_common::{MemberRole, MemberStatus, Organization, OrganizationMember};
use lullaby_storage::Storage;
use uuid::Uuid;

#[tokio::test(flavor = "multi_thread")]
async fn direct_scopes_come_from_the_users_own_active_seat_only() {
    let Some(url) = test_url() else { return };
    let storage = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let orgs = storage.organizations();
    let tag = Uuid::new_v4().simple().to_string();
    let boss = Uuid::new_v4();
    let parent = Organization::new(format!("Direct {tag}"), format!("dir-{tag}"), boss);
    orgs.create_organization(&parent).await.unwrap();
    let child = Organization::new(format!("Direct child {tag}"), format!("dirc-{tag}"), boss);
    let child = orgs.create_child(parent.id, &child).await.unwrap();

    let parent_admin = Uuid::new_v4();
    let child_admin = Uuid::new_v4();
    let child_member = Uuid::new_v4();
    let suspended_admin = Uuid::new_v4();
    for (org, user, role) in [
        (parent.id, parent_admin, MemberRole::Admin),
        (child.id, child_admin, MemberRole::Admin),
        (child.id, child_member, MemberRole::Member),
        (child.id, suspended_admin, MemberRole::Admin),
    ] {
        orgs.add_member(&OrganizationMember::new(org, user, role))
            .await
            .unwrap();
    }
    let mut seat = orgs
        .get_member(child.id, suspended_admin)
        .await
        .unwrap()
        .unwrap();
    seat.status = MemberStatus::Suspended;
    sqlx::query("UPDATE organization_members SET status = 'suspended' WHERE id = $1")
        .bind(seat.id)
        .execute(&sqlx::PgPool::connect(&url).await.unwrap())
        .await
        .unwrap();

    let scope = "org:credentials:write".to_string();
    // The child's own admin holds it.
    assert!(orgs
        .direct_scopes(child.id, child_admin)
        .await
        .unwrap()
        .contains(&scope));
    // The parent's admin holds it on the parent, and inherits it on the child (effective_scopes),
    // but holds nothing directly on the child.
    assert!(orgs
        .direct_scopes(parent.id, parent_admin)
        .await
        .unwrap()
        .contains(&scope));
    assert!(orgs
        .effective_scopes(child.id, parent_admin)
        .await
        .unwrap()
        .contains(&scope));
    assert!(orgs
        .direct_scopes(child.id, parent_admin)
        .await
        .unwrap()
        .is_empty());
    // An ordinary member, a suspended admin and a stranger hold none.
    for user in [child_member, suspended_admin, Uuid::new_v4()] {
        assert!(
            !orgs
                .direct_scopes(child.id, user)
                .await
                .unwrap()
                .contains(&scope),
            "{user}"
        );
    }
    // The scopes of the seat are sorted and distinct.
    let held = orgs.direct_scopes(child.id, child_admin).await.unwrap();
    let mut sorted = held.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(held, sorted);

    let _ = orgs.delete_organization(child.id).await;
    let _ = orgs.delete_organization(parent.id).await;
}
