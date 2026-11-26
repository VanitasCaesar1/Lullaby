//! DB-backed tests for the people who STOP being owners (SCIM, 3 Nov 2026): the directory skips an
//! owner, so a person who leaves that class must be recomputed, or an inactive former owner keeps
//! the seat. A transfer of ownership and a backendgo seat write that drops the `owner` row queue the
//! account's directory rows in the same transaction; migration 098 queues every live person of every
//! authoritative directory once (the deploy itself ends the exemption of former manual admins).
//!
//! Skipped (each test returns at once) unless `LULLABY_TEST_DATABASE_URL` points at a database
//! whose name starts with `lullaby_test_`; with `LULLABY_REQUIRE_DB=1` a missing database fails.

mod support;

use lullaby_common::{MemberRole, Organization, OrganizationMember, User};
use lullaby_storage::organizations::TransferOutcome;
use lullaby_storage::scim::{DirectoryState, NewScimUser, ScimDirectory};
use lullaby_storage::{SeatPut, Storage};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

struct Env {
    storage: Storage,
    raw: PgPool,
}

async fn env() -> Option<Env> {
    let url = support::test_url()?;
    let storage = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let raw = PgPool::connect(&url).await.unwrap();
    Some(Env { storage, raw })
}

async fn account(env: &Env) -> User {
    let user = User::new(
        format!("requeue-{}@example.invalid", Uuid::new_v4().simple()),
        String::new(),
    );
    env.storage.users().create(&user).await.unwrap();
    user
}

/// An organization whose `owner` holds the owner seat (and `owner_id`), with `target` an active member,
/// and an authoritative directory.
struct World {
    org: Organization,
    owner: User,
    target: User,
    dir: ScimDirectory,
}

async fn world(env: &Env, state: DirectoryState) -> World {
    let owner = account(env).await;
    let target = account(env).await;
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(format!("Requeue {tag}"), format!("requeue-{tag}"), owner.id);
    let orgs = env.storage.organizations();
    orgs.create_organization(&org).await.unwrap();
    for (user, role) in [(&owner, MemberRole::Owner), (&target, MemberRole::Member)] {
        orgs.add_member(&OrganizationMember::new(org.id, user.id, role))
            .await
            .unwrap();
    }
    let mut tx = env.storage.begin().await.unwrap();
    let scim = env.storage.scim();
    let dir = scim
        .create_directory_in(&mut tx, org.id, None)
        .await
        .unwrap();
    let dir = scim
        .set_state_in(&mut tx, dir.id, state, None, owner.id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    World {
        org,
        owner,
        target,
        dir,
    }
}

/// A directory person holding `account`.
async fn person(env: &Env, w: &World, account: &User, active: bool) -> Uuid {
    let name = format!("p-{}", Uuid::new_v4().simple());
    let resource = json!({"userName": name});
    let mut tx = env.storage.begin().await.unwrap();
    let u = env
        .storage
        .scim()
        .insert_user_in(
            &mut tx,
            &NewScimUser {
                directory_id: w.dir.id,
                user_id: Some(account.id),
                user_name: &name,
                external_id: None,
                work_email: None,
                active,
                display_name: None,
                link_state: "linked",
                resource: &resource,
            },
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    u.id
}

async fn drain(env: &Env, w: &World) {
    sqlx::query("UPDATE scim_recompute_queue SET status = 'done' WHERE directory_id = $1")
        .bind(w.dir.id)
        .execute(&env.raw)
        .await
        .unwrap();
}

async fn pending(env: &Env, scim_user: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM scim_recompute_queue WHERE scim_user_id = $1 AND status = 'pending'",
    )
    .bind(scim_user)
    .fetch_one(&env.raw)
    .await
    .unwrap()
}

async fn delete_person(env: &Env, w: &World, id: Uuid) {
    let mut tx = env.storage.begin().await.unwrap();
    env.storage
        .scim()
        .soft_delete_user_in(&mut tx, w.dir.id, id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

async fn cleanup(env: &Env, w: &World) {
    let _ = env
        .storage
        .organizations()
        .delete_organization(w.org.id)
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_transfer_of_ownership_queues_the_former_owners_directory_person() {
    let Some(env) = env().await else { return };
    let w = world(&env, DirectoryState::Authoritative).await;
    let old = person(&env, &w, &w.owner, false).await;
    let new = person(&env, &w, &w.target, true).await;
    drain(&env, &w).await;

    let out = env
        .storage
        .organizations()
        .transfer_ownership(w.org.id, w.owner.id, w.target.id)
        .await
        .unwrap();
    assert_eq!(out, TransferOutcome::Transferred);
    assert_eq!(
        pending(&env, old).await,
        1,
        "the former owner is no longer exempt: the worker must look at them"
    );
    assert_eq!(pending(&env, new).await, 0, "the new owner is exempt");

    // A refused transfer queues nothing.
    drain(&env, &w).await;
    let out = env
        .storage
        .organizations()
        .transfer_ownership(w.org.id, w.owner.id, w.target.id)
        .await
        .unwrap();
    assert_eq!(out, TransferOutcome::NotOwner);
    assert_eq!(pending(&env, old).await, 0);
    cleanup(&env, &w).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_former_owner_who_was_deleted_from_the_directory_is_queued_through_the_deleted_row() {
    let Some(env) = env().await else { return };
    let w = world(&env, DirectoryState::Authoritative).await;
    // A DELETE while exempt leaves a soft-deleted row (it keeps `user_id`) and an untouched seat.
    let older = person(&env, &w, &w.owner, true).await;
    delete_person(&env, &w, older).await;
    let latest = person(&env, &w, &w.owner, true).await;
    delete_person(&env, &w, latest).await;
    drain(&env, &w).await;

    env.storage
        .organizations()
        .transfer_ownership(w.org.id, w.owner.id, w.target.id)
        .await
        .unwrap();
    assert_eq!(
        pending(&env, latest).await + pending(&env, older).await,
        1,
        "one row for the account, not one per deleted row"
    );
    assert_eq!(pending(&env, latest).await, 1, "the latest deleted row");

    cleanup(&env, &w).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_live_row_is_queued_and_the_deleted_ones_of_the_same_account_are_not() {
    let Some(env) = env().await else { return };
    let w = world(&env, DirectoryState::Authoritative).await;
    let old = person(&env, &w, &w.owner, true).await;
    delete_person(&env, &w, old).await;
    let live = person(&env, &w, &w.owner, true).await;
    drain(&env, &w).await;
    env.storage
        .organizations()
        .transfer_ownership(w.org.id, w.owner.id, w.target.id)
        .await
        .unwrap();
    assert_eq!(pending(&env, live).await, 1);
    assert_eq!(pending(&env, old).await, 0);
    cleanup(&env, &w).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_seat_write_that_drops_an_owner_row_queues_the_person_and_one_that_does_not_queues_nobody(
) {
    let Some(env) = env().await else { return };
    let w = world(&env, DirectoryState::Authoritative).await;
    // A co-owner: an `owner` role row, but `owner_id` is somebody else.
    let co = account(&env).await;
    env.storage
        .organizations()
        .add_member(&OrganizationMember::new(w.org.id, co.id, MemberRole::Owner))
        .await
        .unwrap();
    let co_person = person(&env, &w, &co, false).await;
    let plain = person(&env, &w, &w.target, true).await;
    drain(&env, &w).await;
    let dir = env.storage.directory();

    // Keeping the owner row, or writing a plain member's seat, changes nobody's exemption.
    dir.put_seat(w.org.id, co.id, MemberRole::Owner, &[])
        .await
        .unwrap();
    dir.put_seat(w.org.id, w.target.id, MemberRole::Admin, &[])
        .await
        .unwrap();
    assert_eq!(pending(&env, co_person).await, 0);
    assert_eq!(pending(&env, plain).await, 0);

    // Demoting the co-owner does.
    let out = dir
        .put_seat(w.org.id, co.id, MemberRole::Admin, &[])
        .await
        .unwrap();
    assert!(matches!(out, SeatPut::Applied { changed: true }), "{out:?}");
    assert_eq!(pending(&env, co_person).await, 1);
    assert_eq!(pending(&env, plain).await, 0);
    cleanup(&env, &w).await;
}

/// Migration 098, read from the file and run on a transaction that is rolled back (so the test
/// cannot touch a parallel test's queue).
async fn run_migration(tx: &mut sqlx::PgConnection) {
    let path = format!(
        "{}/../../migrations/098_scim_requeue_after_owners_only.sql",
        env!("CARGO_MANIFEST_DIR")
    );
    let sql = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    sqlx::raw_sql(&sql).execute(&mut *tx).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_migration_queues_every_live_person_and_each_deleted_accounts_latest_row_once() {
    let Some(env) = env().await else { return };
    let auth = world(&env, DirectoryState::Authoritative).await;
    let watching = world(&env, DirectoryState::Observing).await;
    let a = person(&env, &auth, &auth.owner, true).await;
    let b = person(&env, &auth, &auth.target, false).await;
    let gone_account = account(&env).await;
    let older_gone = person(&env, &auth, &gone_account, true).await;
    delete_person(&env, &auth, older_gone).await;
    let gone = person(&env, &auth, &gone_account, true).await;
    delete_person(&env, &auth, gone).await;
    let covered = account(&env).await;
    let covered_old = person(&env, &auth, &covered, true).await;
    delete_person(&env, &auth, covered_old).await;
    let covered_live = person(&env, &auth, &covered, true).await;
    let observed = person(&env, &watching, &watching.owner, true).await;
    drain(&env, &auth).await;
    drain(&env, &watching).await;

    let mut tx = env.raw.begin().await.unwrap();
    run_migration(&mut tx).await;
    let count = |id: Uuid| {
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM scim_recompute_queue WHERE scim_user_id = $1 AND status = 'pending'",
        )
        .bind(id)
    };
    assert_eq!(count(a).fetch_one(&mut *tx).await.unwrap(), 1);
    assert_eq!(
        count(b).fetch_one(&mut *tx).await.unwrap(),
        1,
        "inactive too"
    );
    assert_eq!(
        count(gone).fetch_one(&mut *tx).await.unwrap(),
        1,
        "an account's latest deleted row is queued when no live row holds it (an owner the \
         directory DELETEd while exempt, and a manual admin it deleted before 2 Nov)"
    );
    assert_eq!(
        count(older_gone).fetch_one(&mut *tx).await.unwrap(),
        0,
        "one row per account: not the older deleted row"
    );
    assert_eq!(
        count(covered_old).fetch_one(&mut *tx).await.unwrap(),
        0,
        "a deleted row is not queued when a live row holds the account"
    );
    assert_eq!(
        count(covered_live).fetch_one(&mut *tx).await.unwrap(),
        1,
        "the live row is"
    );
    assert_eq!(
        count(observed).fetch_one(&mut *tx).await.unwrap(),
        0,
        "an observing directory is queued by its switch"
    );
    // Idempotent: the one-pending-row index keeps it at one.
    run_migration(&mut tx).await;
    assert_eq!(count(a).fetch_one(&mut *tx).await.unwrap(), 1);
    assert_eq!(count(b).fetch_one(&mut *tx).await.unwrap(), 1);
    tx.rollback().await.unwrap();
    cleanup(&env, &auth).await;
    cleanup(&env, &watching).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn backendgo_cannot_make_a_co_owner_while_the_directory_decides_seats() {
    let Some(env) = env().await else { return };
    let w = world(&env, DirectoryState::Observing).await;
    let dir = env.storage.directory();
    // Observing: the call is unchanged.
    let out = dir
        .put_seat(w.org.id, w.target.id, MemberRole::Owner, &[])
        .await
        .unwrap();
    assert!(matches!(out, SeatPut::Applied { changed: true }), "{out:?}");
    dir.put_seat(w.org.id, w.target.id, MemberRole::Member, &[])
        .await
        .unwrap();

    let mut tx = env.storage.begin().await.unwrap();
    env.storage
        .scim()
        .set_state_in(
            &mut tx,
            w.dir.id,
            DirectoryState::Authoritative,
            None,
            w.owner.id,
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let out = dir
        .put_seat(w.org.id, w.target.id, MemberRole::Owner, &[])
        .await
        .unwrap();
    assert_eq!(format!("{out:?}"), "DirectoryAuthoritativeOwner");
    let rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM organization_member_roles mr JOIN roles r ON r.id = mr.role_id \
         WHERE mr.organization_id = $1 AND mr.user_id = $2 AND r.name = 'owner'",
    )
    .bind(w.org.id)
    .bind(w.target.id)
    .fetch_one(&env.raw)
    .await
    .unwrap();
    assert_eq!(rows, 0, "nothing was written");
    // A member or admin seat is still fine.
    let out = dir
        .put_seat(w.org.id, w.target.id, MemberRole::Admin, &[])
        .await
        .unwrap();
    assert!(matches!(out, SeatPut::Applied { .. }), "{out:?}");
    cleanup(&env, &w).await;
}

/// The role a console demotion gives: any template role that is not `owner`.
async fn viewer(env: &Env) -> Uuid {
    sqlx::query_scalar(
        "SELECT id FROM roles WHERE name = 'member' AND org_type = 'organization' LIMIT 1",
    )
    .fetch_one(&env.raw)
    .await
    .unwrap()
}

/// A co-owner (an `owner` role row, `owner_id` is somebody else) with a directory person.
async fn co_owner(env: &Env, w: &World) -> (User, Uuid) {
    let co = account(env).await;
    env.storage
        .organizations()
        .add_member(&OrganizationMember::new(w.org.id, co.id, MemberRole::Owner))
        .await
        .unwrap();
    let id = person(env, w, &co, false).await;
    drain(env, w).await;
    (co, id)
}

/// New-1 (re-check of 82a8309): the console's member-roles editor rewrites the role rows
/// (`write_member_roles`); taking a co-owner's `owner` row away ends their exemption and nothing
/// queued them.
#[tokio::test(flavor = "multi_thread")]
async fn a_console_role_change_that_drops_the_owner_row_queues_the_person() {
    let Some(env) = env().await else { return };
    let w = world(&env, DirectoryState::Authoritative).await;
    let (co, co_person) = co_owner(&env, &w).await;
    let plain = person(&env, &w, &w.target, true).await;
    drain(&env, &w).await;
    let orgs = env.storage.organizations();
    let viewer = viewer(&env).await;

    // Writing a plain member's roles queues nobody.
    orgs.set_member_role_sets(
        w.org.id,
        w.target.id,
        &[viewer],
        &[],
        None,
        lullaby_storage::org_custom_roles::AdminRoles::Refuse,
    )
    .await
    .unwrap();
    assert_eq!(pending(&env, plain).await, 0);
    assert_eq!(pending(&env, co_person).await, 0);

    orgs.set_member_role_sets(
        w.org.id,
        co.id,
        &[viewer],
        &[],
        None,
        lullaby_storage::org_custom_roles::AdminRoles::Refuse,
    )
    .await
    .unwrap();
    assert_eq!(pending(&env, co_person).await, 1);
    assert_eq!(pending(&env, plain).await, 0);
    cleanup(&env, &w).await;
}

/// New-1: the SSO console's role change (`update_member`, the legacy `role` text) mirrors the
/// `owner` row away through `mirror_legacy_role`.
#[tokio::test(flavor = "multi_thread")]
async fn an_sso_role_change_that_drops_the_owner_row_queues_the_person() {
    let Some(env) = env().await else { return };
    let w = world(&env, DirectoryState::Authoritative).await;
    let (co, co_person) = co_owner(&env, &w).await;
    let orgs = env.storage.organizations();
    let mut member = orgs.get_member(w.org.id, co.id).await.unwrap().unwrap();
    member.role = MemberRole::Member;
    orgs.update_member(&member).await.unwrap();
    assert_eq!(pending(&env, co_person).await, 1);
    cleanup(&env, &w).await;
}

/// New-1: whatever writes `organizations.owner_id` (a transfer, an operator's statement) ends the
/// old owner's exemption; and a directory that is not authoritative queues nobody.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_of_owner_id_queues_the_old_owner_in_an_authoritative_directory_only() {
    let Some(env) = env().await else { return };
    let w = world(&env, DirectoryState::Authoritative).await;
    let old = person(&env, &w, &w.owner, false).await;
    let watching = world(&env, DirectoryState::Observing).await;
    let observed = person(&env, &watching, &watching.owner, false).await;
    drain(&env, &w).await;
    drain(&env, &watching).await;
    for (org, to) in [
        (w.org.id, w.target.id),
        (watching.org.id, watching.target.id),
    ] {
        sqlx::query("UPDATE organizations SET owner_id = $2 WHERE id = $1")
            .bind(org)
            .bind(to)
            .execute(&env.raw)
            .await
            .unwrap();
    }
    assert_eq!(pending(&env, old).await, 1);
    assert_eq!(pending(&env, observed).await, 0);
    // Rewriting the same owner changes nothing.
    drain(&env, &w).await;
    sqlx::query("UPDATE organizations SET owner_id = owner_id, name = name || '' WHERE id = $1")
        .bind(w.org.id)
        .execute(&env.raw)
        .await
        .unwrap();
    assert_eq!(pending(&env, old).await, 0);
    cleanup(&env, &w).await;
    cleanup(&env, &watching).await;
}

/// m3 (re-check of cb520a8): a directory paused from authoritative still decides seats on
/// resume, so a former owner demoted while it is paused is queued too (the worker holds the row
/// until the resume). A directory paused from observing queues nobody.
#[tokio::test(flavor = "multi_thread")]
async fn a_directory_paused_from_authoritative_still_queues_a_former_owner() {
    let Some(env) = env().await else { return };
    let w = world(&env, DirectoryState::Authoritative).await;
    let old = person(&env, &w, &w.owner, false).await;
    let watching = world(&env, DirectoryState::Observing).await;
    let observed = person(&env, &watching, &watching.owner, false).await;
    drain(&env, &w).await;
    drain(&env, &watching).await;
    let scim = env.storage.scim();
    let mut tx = env.storage.begin().await.unwrap();
    scim.set_state_in(
        &mut tx,
        w.dir.id,
        DirectoryState::Paused,
        Some(DirectoryState::Authoritative),
        w.owner.id,
    )
    .await
    .unwrap();
    scim.set_state_in(
        &mut tx,
        watching.dir.id,
        DirectoryState::Paused,
        Some(DirectoryState::Observing),
        watching.owner.id,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    for (org, to) in [
        (w.org.id, w.target.id),
        (watching.org.id, watching.target.id),
    ] {
        sqlx::query("UPDATE organizations SET owner_id = $2 WHERE id = $1")
            .bind(org)
            .bind(to)
            .execute(&env.raw)
            .await
            .unwrap();
    }
    assert_eq!(pending(&env, old).await, 1);
    assert_eq!(pending(&env, observed).await, 0);
    cleanup(&env, &w).await;
    cleanup(&env, &watching).await;
}
