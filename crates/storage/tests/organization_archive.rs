//! DB-backed tests for archiving and restoring an organization (migration 058): nothing is
//! deleted, members and roles survive, seats are re-marked, the parent and children rules hold
//! and an archived organization is inert for invitations, memberships and lists.
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a database whose name starts with
//! `lullaby_test_`; otherwise each test is a no-op.

mod support;

use chrono::Duration;
use lullaby_common::{
    InviteeKind, MemberRole, Organization, OrganizationMember, OrganizationStatus,
};
use lullaby_storage::organizations::{
    AcceptOutcome, ArchiveOutcome, InvitationCreate, NewInvitation, OrganizationListing,
    OrganizationSearch, RestoreOutcome,
};
use lullaby_storage::{OrganizationStore, Storage};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use support::test_url;
use uuid::Uuid;

async fn connect(url: &str) -> (Storage, PgPool) {
    let storage = Storage::connect(url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(url)
        .await
        .unwrap();
    (storage, pool)
}

async fn org_with_owner(store: &OrganizationStore) -> (Organization, Uuid) {
    let tag = Uuid::new_v4().simple().to_string();
    let owner = Uuid::new_v4();
    let org = Organization::new(format!("Archive {tag}"), format!("ar-{tag}"), owner);
    store.create_organization(&org).await.unwrap();
    store
        .add_member(&OrganizationMember::new(org.id, owner, MemberRole::Owner))
        .await
        .unwrap();
    (org, owner)
}

async fn cleanup(pool: &PgPool, ids: &[Uuid]) {
    for _ in 0..3 {
        let _ = sqlx::query(
            "DELETE FROM organizations o WHERE o.id = ANY($1) AND NOT EXISTS \
             (SELECT 1 FROM organizations c WHERE c.parent_id = o.id)",
        )
        .bind(ids)
        .execute(pool)
        .await;
    }
}

async fn role_names(store: &OrganizationStore, org: Uuid, user: Uuid) -> Vec<String> {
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

async fn pending_seats(pool: &PgPool, org: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM authz_outbox WHERE kind = 'membership' AND organization_id = $1 \
         AND status = 'pending'",
    )
    .bind(org)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn settle_outbox(pool: &PgPool, org: Uuid) {
    sqlx::query("UPDATE authz_outbox SET status = 'applied' WHERE organization_id = $1")
        .bind(org)
        .execute(pool)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn archive_keeps_everything_records_who_and_restore_brings_it_back() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = storage.organizations();
    let (org, owner) = org_with_owner(&store).await;
    let member = Uuid::new_v4();
    store
        .add_member(&OrganizationMember::new(org.id, member, MemberRole::Member))
        .await
        .unwrap();
    let roles = store
        .list_template_roles(Some("organization"))
        .await
        .unwrap();
    let role = roles.iter().find(|r| r.name == "member").unwrap();
    store
        .set_member_roles(org.id, member, &[role.id], Some(owner))
        .await
        .unwrap();
    let roles_before = role_names(&store, org.id, member).await;
    let members_before = store.list_organization_members(org.id).await.unwrap().len();
    settle_outbox(&pool, org.id).await;

    let by = Uuid::new_v4();
    assert_eq!(
        store.archive_organization(org.id, by).await.unwrap(),
        ArchiveOutcome::Archived
    );
    let archived = store.get_organization(org.id).await.unwrap().unwrap();
    assert_eq!(archived.status, OrganizationStatus::Archived);
    let info = store.archive_info(org.id).await.unwrap().unwrap();
    assert_eq!(info.archived_by, Some(by));
    assert!(info.archived_at.is_some());
    // Same second call: no change, `archived_by` is not overwritten.
    assert_eq!(
        store
            .archive_organization(org.id, Uuid::new_v4())
            .await
            .unwrap(),
        ArchiveOutcome::AlreadyArchived
    );
    assert_eq!(
        store
            .archive_info(org.id)
            .await
            .unwrap()
            .unwrap()
            .archived_by,
        Some(by)
    );

    // Everything is still there, and every member's seat is queued for the sync (which
    // removes it: an archived organization holds no seat).
    assert_eq!(
        store.list_organization_members(org.id).await.unwrap().len(),
        members_before
    );
    assert_eq!(role_names(&store, org.id, member).await, roles_before);
    assert_eq!(pending_seats(&pool, org.id).await, members_before as i64);

    // Inert: not a membership, no seat in the user's tenants, no org context.
    assert!(!store
        .get_user_organizations(member)
        .await
        .unwrap()
        .contains(&org.id));
    assert!(store.user_tenants(member, 10).await.unwrap().0.is_empty());
    assert!(storage
        .rbac()
        .get_org_membership(member, org.id)
        .await
        .unwrap()
        .is_none());
    assert!(storage
        .directory()
        .memberships(member)
        .await
        .unwrap()
        .is_empty());

    // Restore: active again, the same members and roles, seats queued again.
    settle_outbox(&pool, org.id).await;
    assert_eq!(
        store.restore_organization(org.id).await.unwrap(),
        RestoreOutcome::Restored
    );
    let restored = store.get_organization(org.id).await.unwrap().unwrap();
    assert_eq!(restored.status, OrganizationStatus::Active);
    let info = store.archive_info(org.id).await.unwrap().unwrap();
    assert_eq!((info.archived_at, info.archived_by), (None, None));
    assert_eq!(
        store.list_organization_members(org.id).await.unwrap().len(),
        members_before
    );
    assert_eq!(role_names(&store, org.id, member).await, roles_before);
    assert_eq!(pending_seats(&pool, org.id).await, members_before as i64);
    assert!(store
        .get_user_organizations(member)
        .await
        .unwrap()
        .contains(&org.id));
    assert_eq!(store.user_tenants(member, 10).await.unwrap().0.len(), 1);
    assert!(storage
        .rbac()
        .get_org_membership(member, org.id)
        .await
        .unwrap()
        .is_some());
    // Restoring an active organization changes nothing.
    assert_eq!(
        store.restore_organization(org.id).await.unwrap(),
        RestoreOutcome::AlreadyActive
    );
    assert_eq!(
        store.restore_organization(Uuid::new_v4()).await.unwrap(),
        RestoreOutcome::NotFound
    );
    cleanup(&pool, &[org.id]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn children_block_archive_and_an_archived_parent_blocks_restore() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = storage.organizations();
    let (parent, _) = org_with_owner(&store).await;
    let tag = Uuid::new_v4().simple().to_string();
    let child = store
        .create_child(
            parent.id,
            &Organization::new(format!("Kid {tag}"), format!("kid-{tag}"), Uuid::new_v4()),
        )
        .await
        .unwrap();
    let by = Uuid::new_v4();

    assert_eq!(
        store.archive_organization(parent.id, by).await.unwrap(),
        ArchiveOutcome::HasLiveChildren
    );
    assert_eq!(
        store.archive_organization(child.id, by).await.unwrap(),
        ArchiveOutcome::Archived
    );
    assert_eq!(
        store.archive_organization(parent.id, by).await.unwrap(),
        ArchiveOutcome::Archived
    );
    // The child cannot come back under an archived parent; the parent first.
    assert_eq!(
        store.restore_organization(child.id).await.unwrap(),
        RestoreOutcome::ParentArchived
    );
    assert_eq!(
        store.restore_organization(parent.id).await.unwrap(),
        RestoreOutcome::Restored
    );
    assert_eq!(
        store.restore_organization(child.id).await.unwrap(),
        RestoreOutcome::Restored
    );
    // No child can be created under an archived parent.
    store.archive_organization(child.id, by).await.unwrap();
    store.archive_organization(parent.id, by).await.unwrap();
    let again = Organization::new(format!("K2 {tag}"), format!("k2-{tag}"), Uuid::new_v4());
    assert!(store.create_child(parent.id, &again).await.is_err());
    // A suspended organization is not restored by the archive route.
    let (sus, _) = org_with_owner(&store).await;
    sqlx::query("UPDATE organizations SET status = 'suspended' WHERE id = $1")
        .bind(sus.id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        store.restore_organization(sus.id).await.unwrap(),
        RestoreOutcome::NotArchived
    );
    cleanup(&pool, &[parent.id, child.id, sus.id]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invitation_to_an_archived_organization_is_not_accepted_until_it_is_restored() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = storage.organizations();
    let (org, owner) = org_with_owner(&store).await;
    let roles = store
        .list_template_roles(Some("organization"))
        .await
        .unwrap();
    let role = roles.iter().find(|r| r.name == "member").unwrap();
    let invitee = format!("arch-{}@example.invalid", Uuid::new_v4());
    let created = match store
        .create_invitation(&NewInvitation {
            organization_id: org.id,
            inviter_id: owner,
            identifier: invitee.clone(),
            kind: InviteeKind::Email,
            role_ids: vec![role.id],
            ttl: Duration::days(1),
            invitee_user_id: None,
        })
        .await
        .unwrap()
    {
        InvitationCreate::Created(c) => c,
        InvitationCreate::AlreadyPending => panic!("fresh invitation"),
    };
    let hash = store.invitation_token_hash(&created.token).await.unwrap();
    store.archive_organization(org.id, owner).await.unwrap();

    let user = Uuid::new_v4();
    let out = store
        .accept_invitation(&hash, user, &invitee)
        .await
        .unwrap();
    assert!(matches!(out, AcceptOutcome::Unavailable), "{out:?}");
    assert!(store.get_member(org.id, user).await.unwrap().is_none());

    // The invitation was not spent: after the restore the same link works.
    store.restore_organization(org.id).await.unwrap();
    let out = store
        .accept_invitation(&hash, user, &invitee)
        .await
        .unwrap();
    assert!(matches!(out, AcceptOutcome::Accepted(_)), "{out:?}");
    cleanup(&pool, &[org.id]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_platform_list_hides_archived_organizations_unless_asked() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = storage.organizations();
    let (live, _) = org_with_owner(&store).await;
    let (gone, _) = org_with_owner(&store).await;
    store
        .archive_organization(gone.id, Uuid::new_v4())
        .await
        .unwrap();
    let names = |listing| {
        let store = &store;
        async move {
            let (rows, _) = store
                .search_organizations(
                    &OrganizationSearch {
                        q: Some("Archive "),
                        listing,
                        ..Default::default()
                    },
                    200,
                    0,
                )
                .await
                .unwrap();
            rows.into_iter()
                .map(|r| (r.id, r.status))
                .collect::<Vec<_>>()
        }
    };
    let live_list = names(OrganizationListing::Live).await;
    assert!(live_list.iter().any(|(id, _)| *id == live.id));
    assert!(!live_list.iter().any(|(id, _)| *id == gone.id));
    let archived = names(OrganizationListing::Archived).await;
    assert!(archived.contains(&(gone.id, OrganizationStatus::Archived)));
    assert!(!archived.iter().any(|(id, _)| *id == live.id));
    let all = names(OrganizationListing::All).await;
    assert!(all.iter().any(|(id, _)| *id == live.id) && all.iter().any(|(id, _)| *id == gone.id));
    cleanup(&pool, &[live.id, gone.id]).await;
}
