//! DB-backed tests for the Wave 2 organization store methods (migration 053): ownership
//! transfer, owner-safe removal, invitation resend, metadata, the platform list filters and
//! the children check.
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a database whose name starts with
//! `lullaby_test_`; otherwise each test is a no-op. Every test makes its own organizations
//! with unique slugs and removes them at the end.

mod support;

use std::sync::Arc;
use support::test_url;

use chrono::Duration;
use lullaby_common::{InviteeKind, MemberRole, Organization, OrganizationKind, OrganizationMember};
use lullaby_storage::organizations::{
    InvitationCreate, NewInvitation, OrganizationSearch, OrganizationSort, RemoveOutcome,
    RotateOutcome, TransferOutcome,
};
use lullaby_storage::{OrganizationStore, Storage};
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use tokio::sync::Barrier;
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

/// An organization with an owner member, a unique name and slug.
async fn org_with_owner(store: &OrganizationStore, kind: OrganizationKind) -> (Organization, Uuid) {
    let tag = Uuid::new_v4().simple().to_string();
    let owner = Uuid::new_v4();
    let mut org = Organization::new(format!("Wave2 {tag}"), format!("w2-{tag}"), owner);
    org.kind = kind;
    store.create_organization(&org).await.unwrap();
    store
        .add_member(&OrganizationMember::new(org.id, owner, MemberRole::Owner))
        .await
        .unwrap();
    (org, owner)
}

async fn add(store: &OrganizationStore, org_id: Uuid) -> Uuid {
    let user = Uuid::new_v4();
    store
        .add_member(&OrganizationMember::new(org_id, user, MemberRole::Member))
        .await
        .unwrap();
    user
}

async fn cleanup(pool: &PgPool, org_ids: &[Uuid]) {
    for _ in 0..3 {
        let _ = sqlx::query(
            "DELETE FROM organizations o WHERE o.id = ANY($1) AND NOT EXISTS \
             (SELECT 1 FROM organizations c WHERE c.parent_id = o.id)",
        )
        .bind(org_ids)
        .execute(pool)
        .await;
    }
}

async fn role_names(store: &OrganizationStore, org: Uuid, user: Uuid) -> Vec<String> {
    let mut n: Vec<String> = store
        .list_member_roles(org, user)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.name)
        .collect();
    n.sort();
    n
}

#[tokio::test(flavor = "multi_thread")]
async fn transfer_moves_owner_id_and_roles_in_one_step() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = storage.organizations();
    let (org, owner) = org_with_owner(&store, OrganizationKind::Organization).await;
    let next = add(&store, org.id).await;

    assert_eq!(
        store.transfer_ownership(org.id, owner, next).await.unwrap(),
        TransferOutcome::Transferred
    );
    let after = store.get_organization(org.id).await.unwrap().unwrap();
    assert_eq!(after.owner_id, next);
    assert_eq!(role_names(&store, org.id, next).await, vec!["owner"]);
    assert_eq!(role_names(&store, org.id, owner).await, vec!["admin"]);
    assert_eq!(
        store.get_member(org.id, next).await.unwrap().unwrap().role,
        MemberRole::Owner
    );
    assert_eq!(
        store.get_member(org.id, owner).await.unwrap().unwrap().role,
        MemberRole::Admin
    );

    // The previous owner no longer owns it: a second transfer from them is refused.
    assert_eq!(
        store
            .transfer_ownership(org.id, owner, owner)
            .await
            .unwrap(),
        TransferOutcome::NotOwner
    );
    // The new owner must be an active member.
    assert_eq!(
        store
            .transfer_ownership(org.id, next, Uuid::new_v4())
            .await
            .unwrap(),
        TransferOutcome::TargetNotActiveMember
    );
    assert_eq!(
        store
            .transfer_ownership(Uuid::new_v4(), next, owner)
            .await
            .unwrap(),
        TransferOutcome::NotFound
    );
    cleanup(&pool, &[org.id]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_concurrent_transfers_make_exactly_one_new_owner() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = Arc::new(storage.organizations());
    let (org, owner) = org_with_owner(&store, OrganizationKind::Organization).await;
    let (a, b) = (add(&store, org.id).await, add(&store, org.id).await);

    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for target in [a, b] {
        let (store, barrier) = (store.clone(), barrier.clone());
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            store
                .transfer_ownership(org.id, owner, target)
                .await
                .unwrap()
        }));
    }
    let outcomes: Vec<TransferOutcome> = futures_join(handles).await;
    assert_eq!(
        outcomes
            .iter()
            .filter(|o| **o == TransferOutcome::Transferred)
            .count(),
        1,
        "{outcomes:?}"
    );
    assert_eq!(
        outcomes
            .iter()
            .filter(|o| **o == TransferOutcome::NotOwner)
            .count(),
        1,
        "{outcomes:?}"
    );
    // Exactly one owner role holder besides nobody else.
    let owner_id = store
        .get_organization(org.id)
        .await
        .unwrap()
        .unwrap()
        .owner_id;
    assert!([a, b].contains(&owner_id));
    cleanup(&pool, &[org.id]).await;
}

async fn futures_join<T>(handles: Vec<tokio::task::JoinHandle<T>>) -> Vec<T> {
    let mut out = Vec::new();
    for h in handles {
        out.push(h.await.unwrap());
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn the_owner_cannot_be_removed_but_anyone_else_can() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = storage.organizations();
    let (org, owner) = org_with_owner(&store, OrganizationKind::Organization).await;
    let member = add(&store, org.id).await;

    assert_eq!(
        store
            .remove_member_unless_owner(org.id, owner)
            .await
            .unwrap(),
        RemoveOutcome::IsOwner
    );
    assert!(store.get_member(org.id, owner).await.unwrap().is_some());
    assert_eq!(
        store
            .remove_member_unless_owner(org.id, member)
            .await
            .unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(
        store
            .remove_member_unless_owner(org.id, member)
            .await
            .unwrap(),
        RemoveOutcome::NotMember
    );
    cleanup(&pool, &[org.id]).await;
}

fn invitation(org: Uuid, email: &str, role_ids: Vec<Uuid>) -> NewInvitation {
    NewInvitation {
        organization_id: org,
        inviter_id: Uuid::new_v4(),
        identifier: email.to_string(),
        kind: InviteeKind::Email,
        role_ids,
        ttl: Duration::days(1),
        invitee_user_id: None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn resend_rotates_the_token_and_expiry_and_is_rate_limited() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = storage.organizations();
    let (org, _) = org_with_owner(&store, OrganizationKind::Organization).await;
    let roles = store
        .resolve_role_names(org.id, &["member".to_string()])
        .await
        .unwrap();
    let email = format!("resend-{}@example.invalid", Uuid::new_v4());
    let InvitationCreate::Created(first) = store
        .create_invitation(&invitation(
            org.id,
            &email,
            roles.iter().map(|r| r.id).collect(),
        ))
        .await
        .unwrap()
    else {
        panic!("expected a new invitation")
    };

    // Just sent: a resend inside the minimum interval is refused.
    assert!(matches!(
        store
            .rotate_invitation(org.id, first.invitation.id, Duration::days(3), 3600)
            .await
            .unwrap(),
        RotateOutcome::TooSoon
    ));
    // Not this organization's invitation, or no such invitation.
    assert!(matches!(
        store
            .rotate_invitation(Uuid::new_v4(), first.invitation.id, Duration::days(3), 0)
            .await
            .unwrap(),
        RotateOutcome::Closed
    ));

    let RotateOutcome::Rotated(second) = store
        .rotate_invitation(org.id, first.invitation.id, Duration::days(3), 0)
        .await
        .unwrap()
    else {
        panic!("expected a rotation")
    };
    assert_ne!(second.token, first.token);
    assert!(second.invitation.expires_at > first.invitation.expires_at + Duration::days(1));
    // The old link is dead, the new one resolves to the same invitation.
    let old_hash = store.invitation_token_hash(&first.token).await.unwrap();
    assert!(store.get_by_token_hash(&old_hash).await.unwrap().is_none());
    let new_hash = store.invitation_token_hash(&second.token).await.unwrap();
    assert_eq!(
        store
            .get_by_token_hash(&new_hash)
            .await
            .unwrap()
            .unwrap()
            .id,
        first.invitation.id
    );

    // Revoked invitations cannot be sent again.
    assert!(store
        .revoke_invitation(org.id, first.invitation.id)
        .await
        .unwrap());
    assert!(matches!(
        store
            .rotate_invitation(org.id, first.invitation.id, Duration::days(3), 0)
            .await
            .unwrap(),
        RotateOutcome::Closed
    ));
    cleanup(&pool, &[org.id]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_expired_invitation_is_revived_by_a_resend() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = storage.organizations();
    let (org, _) = org_with_owner(&store, OrganizationKind::Organization).await;
    let roles = store
        .resolve_role_names(org.id, &["member".to_string()])
        .await
        .unwrap();
    let email = format!("expired-{}@example.invalid", Uuid::new_v4());
    let InvitationCreate::Created(c) = store
        .create_invitation(&invitation(
            org.id,
            &email,
            roles.iter().map(|r| r.id).collect(),
        ))
        .await
        .unwrap()
    else {
        panic!("expected a new invitation")
    };
    sqlx::query(
        "UPDATE organization_invitations SET expires_at = NOW() - interval '1 hour', \
         updated_at = NOW() - interval '2 hours' WHERE id = $1",
    )
    .bind(c.invitation.id)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        store.list_invitations(org.id).await.unwrap()[0].status,
        lullaby_common::InvitationStatus::Expired
    );
    let RotateOutcome::Rotated(again) = store
        .rotate_invitation(org.id, c.invitation.id, Duration::days(1), 60)
        .await
        .unwrap()
    else {
        panic!("expected a rotation")
    };
    assert_eq!(
        again.invitation.status,
        lullaby_common::InvitationStatus::Pending
    );
    cleanup(&pool, &[org.id]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_concurrent_resends_send_once() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = Arc::new(storage.organizations());
    let (org, _) = org_with_owner(&store, OrganizationKind::Organization).await;
    let roles = store
        .resolve_role_names(org.id, &["member".to_string()])
        .await
        .unwrap();
    let email = format!("race-{}@example.invalid", Uuid::new_v4());
    let InvitationCreate::Created(c) = store
        .create_invitation(&invitation(
            org.id,
            &email,
            roles.iter().map(|r| r.id).collect(),
        ))
        .await
        .unwrap()
    else {
        panic!("expected a new invitation")
    };
    // Age it past the interval so both calls are eligible.
    sqlx::query(
        "UPDATE organization_invitations SET updated_at = NOW() - interval '1 hour' WHERE id = $1",
    )
    .bind(c.invitation.id)
    .execute(&pool)
    .await
    .unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let (store, barrier) = (store.clone(), barrier.clone());
        let id = c.invitation.id;
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            store
                .rotate_invitation(org.id, id, Duration::days(1), 60)
                .await
                .unwrap()
        }));
    }
    let outcomes = futures_join(handles).await;
    let rotated = outcomes
        .iter()
        .filter(|o| matches!(o, RotateOutcome::Rotated(_)))
        .count();
    let too_soon = outcomes
        .iter()
        .filter(|o| matches!(o, RotateOutcome::TooSoon))
        .count();
    assert_eq!((rotated, too_soon), (1, 1), "{outcomes:?}");
    cleanup(&pool, &[org.id]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn private_metadata_is_stored_apart_from_the_public_object() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = storage.organizations();
    let (org, _) = org_with_owner(&store, OrganizationKind::Organization).await;

    assert_eq!(
        store.private_metadata(org.id).await.unwrap(),
        Some(json!({}))
    );
    assert!(store
        .set_metadata(
            org.id,
            Some(&json!({"plan": "pro"})),
            Some(&json!({"crm_id": "c-9"}))
        )
        .await
        .unwrap());
    // Setting only one leaves the other.
    assert!(store
        .set_metadata(org.id, Some(&json!({"plan": "free"})), None)
        .await
        .unwrap());
    let read = store.get_organization(org.id).await.unwrap().unwrap();
    assert_eq!(read.custom_data, json!({"plan": "free"}));
    assert_eq!(
        store.private_metadata(org.id).await.unwrap(),
        Some(json!({"crm_id": "c-9"}))
    );
    assert!(!store
        .set_metadata(Uuid::new_v4(), None, Some(&json!({})))
        .await
        .unwrap());
    cleanup(&pool, &[org.id]).await;
}

async fn names_by(
    store: &OrganizationStore,
    tag: &str,
    sort: OrganizationSort,
    kind: Option<OrganizationKind>,
) -> (Vec<String>, usize) {
    let search = OrganizationSearch {
        q: Some(tag),
        kind,
        sort,
        ..Default::default()
    };
    let (rows, total) = store.search_organizations(&search, 50, 0).await.unwrap();
    (rows.into_iter().map(|r| r.name).collect(), total)
}

#[tokio::test(flavor = "multi_thread")]
async fn platform_list_filters_by_kind_and_sorts() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = storage.organizations();
    let tag = Uuid::new_v4().simple().to_string();
    let mut ids = Vec::new();
    // Names sort B, A (by name: A first); member counts: B has two members, A one.
    let mut made = Vec::new();
    for (name, kind) in [
        ("Beta", OrganizationKind::Team),
        ("Alpha", OrganizationKind::Organization),
    ] {
        let owner = Uuid::new_v4();
        let mut org = Organization::new(
            format!("{name} {tag}"),
            format!("{}-{tag}", name.to_lowercase()),
            owner,
        );
        org.kind = kind;
        store.create_organization(&org).await.unwrap();
        store
            .add_member(&OrganizationMember::new(org.id, owner, MemberRole::Owner))
            .await
            .unwrap();
        ids.push(org.id);
        made.push(org);
    }
    add(&store, made[0].id).await;

    let (names, total) = names_by(&store, &tag, OrganizationSort::Name, None).await;
    assert_eq!(total, 2);
    assert_eq!(names, vec![format!("Alpha {tag}"), format!("Beta {tag}")]);
    let (names, _) = names_by(&store, &tag, OrganizationSort::Members, None).await;
    assert_eq!(names[0], format!("Beta {tag}"));
    let (names, total) = names_by(
        &store,
        &tag,
        OrganizationSort::Newest,
        Some(OrganizationKind::Team),
    )
    .await;
    assert_eq!((names, total), (vec![format!("Beta {tag}")], 1));
    cleanup(&pool, &ids).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn has_children_sees_a_child_organization() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = storage.organizations();
    let (parent, _) = org_with_owner(&store, OrganizationKind::Organization).await;
    assert!(!store.has_children(parent.id).await.unwrap());
    let tag = Uuid::new_v4().simple().to_string();
    let child = Organization::new(
        format!("Child {tag}"),
        format!("child-{tag}"),
        Uuid::new_v4(),
    );
    let child = store.create_child(parent.id, &child).await.unwrap();
    assert!(store.has_children(parent.id).await.unwrap());
    cleanup(&pool, &[parent.id, child.id]).await;
}
