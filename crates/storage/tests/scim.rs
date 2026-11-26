//! DB-backed tests for the SCIM store (enterprise SSO phase E, E1a, migration 092): the token
//! cap, the lookup by hash, the cascade, the partial unique indexes and the composite keys that
//! keep a directory inside itself.
//!
//! Skipped (each test returns at once) unless `LULLABY_TEST_DATABASE_URL` points at a database
//! whose name starts with `lullaby_test_`; with `LULLABY_REQUIRE_DB=1` a missing database fails.

mod support;

use std::sync::Arc;

use lullaby_common::{Organization, User};
use lullaby_storage::scim::{
    CreateDirectoryError, CreateTokenError, GroupWriteError, NewScimUser, ScimDirectory,
    UserWriteError, MAX_LIVE_TOKENS,
};
use lullaby_storage::Storage;
use serde_json::json;
use tokio::sync::Barrier;
use uuid::Uuid;

async fn storage() -> Option<Storage> {
    let url = support::test_url()?;
    Some(
        Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
            .await
            .unwrap(),
    )
}

async fn org(storage: &Storage) -> Organization {
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(format!("Scim {tag}"), format!("scim-{tag}"), Uuid::new_v4());
    storage
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();
    org
}

async fn account(storage: &Storage) -> User {
    let user = User::new(
        format!("scim-{}@example.invalid", Uuid::new_v4().simple()),
        String::new(),
    );
    storage.users().create(&user).await.unwrap();
    user
}

async fn directory(storage: &Storage, org: &Organization) -> ScimDirectory {
    let mut tx = storage.begin().await.unwrap();
    let d = storage
        .scim()
        .create_directory_in(&mut tx, org.id, None)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    d
}

fn hash() -> String {
    format!("h{}", Uuid::new_v4().simple())
}

async fn token(storage: &Storage, d: &ScimDirectory, h: &str) -> Result<(), CreateTokenError> {
    let mut tx = storage.begin().await.unwrap();
    let r = storage
        .scim()
        .create_token_in(&mut tx, d.id, h, Some("idp"), None)
        .await;
    tx.commit().await.unwrap();
    r.map(|_| ())
}

async fn user_row(
    storage: &Storage,
    d: &ScimDirectory,
    name: &str,
    account: Option<Uuid>,
) -> Result<lullaby_storage::scim::ScimUser, UserWriteError> {
    let resource = json!({"userName": name});
    let mut tx = storage.begin().await.unwrap();
    let r = storage
        .scim()
        .insert_user_in(
            &mut tx,
            &NewScimUser {
                directory_id: d.id,
                user_id: account,
                user_name: name,
                external_id: None,
                work_email: Some(name),
                active: true,
                display_name: None,
                link_state: if account.is_some() {
                    "linked"
                } else {
                    "pending_link"
                },
                resource: &resource,
            },
        )
        .await;
    match &r {
        Ok(_) => tx.commit().await.unwrap(),
        Err(_) => tx.rollback().await.unwrap(),
    }
    r
}

fn email() -> String {
    format!("p-{}@example.invalid", Uuid::new_v4().simple())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_third_live_token_is_refused_under_two_concurrent_creates() {
    let Some(storage) = storage().await else {
        return;
    };
    let org = org(&storage).await;
    let d = directory(&storage, &org).await;
    token(&storage, &d, &hash()).await.unwrap();
    assert_eq!(MAX_LIVE_TOKENS, 2);

    let barrier = Arc::new(Barrier::new(2));
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let (storage, d, barrier) = (storage.clone(), d.clone(), barrier.clone());
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            token(&storage, &d, &hash()).await
        }));
    }
    let mut ok = 0;
    let mut too_many = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(()) => ok += 1,
            Err(CreateTokenError::TooMany) => too_many += 1,
            Err(e) => panic!("{e:?}"),
        }
    }
    assert_eq!(
        (ok, too_many),
        (1, 1),
        "exactly one of two concurrent creates wins"
    );
    let live = storage.scim().tokens(d.id).await.unwrap();
    assert_eq!(live.iter().filter(|t| t.revoked_at.is_none()).count(), 2);

    // A revoked token frees a slot.
    let mut tx = storage.begin().await.unwrap();
    storage
        .scim()
        .revoke_token_in(&mut tx, d.id, live[0].id)
        .await
        .unwrap()
        .unwrap();
    tx.commit().await.unwrap();
    token(&storage, &d, &hash()).await.unwrap();
    storage
        .organizations()
        .delete_organization(org.id)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_or_unknown_hash_finds_nothing() {
    let Some(storage) = storage().await else {
        return;
    };
    let org = org(&storage).await;
    let d = directory(&storage, &org).await;
    let h = hash();
    token(&storage, &d, &h).await.unwrap();

    let found = storage.scim().find_live_token(&h).await.unwrap().unwrap();
    assert_eq!(found.directory_id, d.id);
    assert_eq!(found.organization_id, org.id);
    assert!(storage
        .scim()
        .find_live_token(&hash())
        .await
        .unwrap()
        .is_none());

    let mut tx = storage.begin().await.unwrap();
    // Another directory's id cannot revoke it.
    let other = Uuid::new_v4();
    assert!(storage
        .scim()
        .revoke_token_in(&mut tx, other, found.token_id)
        .await
        .unwrap()
        .is_none());
    storage
        .scim()
        .revoke_token_in(&mut tx, d.id, found.token_id)
        .await
        .unwrap()
        .unwrap();
    tx.commit().await.unwrap();
    assert!(storage.scim().find_live_token(&h).await.unwrap().is_none());
    storage
        .organizations()
        .delete_organization(org.id)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn touching_a_token_stamps_it_at_most_once_a_minute() {
    let Some(storage) = storage().await else {
        return;
    };
    let org = org(&storage).await;
    let d = directory(&storage, &org).await;
    let h = hash();
    token(&storage, &d, &h).await.unwrap();
    let id = storage
        .scim()
        .find_live_token(&h)
        .await
        .unwrap()
        .unwrap()
        .token_id;
    storage.scim().touch_token(id).await.unwrap();
    let first = storage.scim().tokens(d.id).await.unwrap()[0].last_used_at;
    assert!(first.is_some());
    storage.scim().touch_token(id).await.unwrap();
    let second = storage.scim().tokens(d.id).await.unwrap()[0].last_used_at;
    assert_eq!(
        first, second,
        "a second touch inside the minute writes nothing"
    );
    storage
        .organizations()
        .delete_organization(org.id)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_directory_for_an_organization_is_refused_and_deleting_the_org_cascades() {
    let Some(storage) = storage().await else {
        return;
    };
    let org = org(&storage).await;
    let d = directory(&storage, &org).await;
    let h = hash();
    token(&storage, &d, &h).await.unwrap();
    let u = user_row(&storage, &d, &email(), None).await.unwrap();
    {
        let mut tx = storage.begin().await.unwrap();
        let again = storage
            .scim()
            .create_directory_in(&mut tx, org.id, None)
            .await;
        assert!(matches!(again, Err(CreateDirectoryError::Exists)));
    }
    storage
        .organizations()
        .delete_organization(org.id)
        .await
        .unwrap();
    assert!(storage.scim().directory(d.id).await.unwrap().is_none());
    assert!(storage.scim().find_live_token(&h).await.unwrap().is_none());
    assert!(storage.scim().user(d.id, u.id).await.unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_linked_account_cannot_be_held_by_two_live_directory_users_but_a_deleted_row_does_not_block(
) {
    let Some(storage) = storage().await else {
        return;
    };
    let org = org(&storage).await;
    let d = directory(&storage, &org).await;
    let person = account(&storage).await;
    let first = user_row(&storage, &d, &email(), Some(person.id))
        .await
        .unwrap();
    let second = user_row(&storage, &d, &email(), Some(person.id)).await;
    assert!(matches!(second, Err(UserWriteError::AccountTaken)));

    // Delete the first: the account is free for a re-created user (QE4).
    let mut tx = storage.begin().await.unwrap();
    storage
        .scim()
        .soft_delete_user_in(&mut tx, d.id, first.id)
        .await
        .unwrap()
        .unwrap();
    tx.commit().await.unwrap();
    let again = user_row(&storage, &d, &email(), Some(person.id))
        .await
        .unwrap();
    assert_eq!(again.user_id, Some(person.id));
    // The deleted row keeps its account until erasure, and an answered GET still sees it deleted.
    let gone = storage.scim().user(d.id, first.id).await.unwrap().unwrap();
    assert!(gone.deleted_at.is_some());
    assert_eq!(gone.user_id, Some(person.id));
    assert_eq!(gone.resource, json!({}));

    // userName is unique case-insensitively among live rows, and free again after deletion.
    let name = email();
    user_row(&storage, &d, &name, None).await.unwrap();
    assert!(matches!(
        user_row(&storage, &d, &name.to_uppercase(), None).await,
        Err(UserWriteError::UserNameTaken)
    ));
    storage
        .organizations()
        .delete_organization(org.id)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_member_row_and_a_queue_row_cannot_cross_directories() {
    let Some(storage) = storage().await else {
        return;
    };
    let (org_a, org_b) = (org(&storage).await, org(&storage).await);
    let (a, b) = (
        directory(&storage, &org_a).await,
        directory(&storage, &org_b).await,
    );
    let user_a = user_row(&storage, &a, &email(), None).await.unwrap();
    let user_b = user_row(&storage, &b, &email(), None).await.unwrap();
    let mut tx = storage.begin().await.unwrap();
    let group_a = storage
        .scim()
        .insert_group_in(
            &mut tx,
            a.id,
            "Engineers",
            Some("g-1"),
            &json!({"displayName": "Engineers"}),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();

    // Same directory works; adding twice changes nothing.
    let mut tx = storage.begin().await.unwrap();
    assert!(storage
        .scim()
        .add_member_in(&mut tx, a.id, group_a.id, user_a.id)
        .await
        .unwrap());
    assert!(!storage
        .scim()
        .add_member_in(&mut tx, a.id, group_a.id, user_a.id)
        .await
        .unwrap());
    tx.commit().await.unwrap();

    // A user of directory B in directory A's group: refused, whichever directory id is claimed.
    for claimed in [a.id, b.id] {
        let mut tx = storage.begin().await.unwrap();
        let r = storage
            .scim()
            .add_member_in(&mut tx, claimed, group_a.id, user_b.id)
            .await;
        assert!(
            matches!(r, Err(GroupWriteError::ForeignMember)),
            "{claimed}: {r:?}"
        );
    }
    assert_eq!(
        storage.scim().member_ids(a.id, group_a.id).await.unwrap(),
        vec![user_a.id]
    );

    // A queue row naming a user of another directory is refused.
    let mut tx = storage.begin().await.unwrap();
    assert!(storage
        .scim()
        .enqueue_in(&mut tx, a.id, user_b.id)
        .await
        .is_err());
    drop(tx);

    // A duplicate externalId among live groups is refused.
    let mut tx = storage.begin().await.unwrap();
    let dup = storage
        .scim()
        .insert_group_in(&mut tx, a.id, "Designers", Some("g-1"), &json!({}))
        .await;
    assert!(matches!(dup, Err(GroupWriteError::ExternalIdTaken)));
    drop(tx);
    for o in [&org_a, &org_b] {
        storage
            .organizations()
            .delete_organization(o.id)
            .await
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn there_is_one_pending_queue_row_per_user() {
    let Some(storage) = storage().await else {
        return;
    };
    let org = org(&storage).await;
    let d = directory(&storage, &org).await;
    let u = user_row(&storage, &d, &email(), None).await.unwrap();
    let mut tx = storage.begin().await.unwrap();
    assert!(storage
        .scim()
        .enqueue_in(&mut tx, d.id, u.id)
        .await
        .unwrap());
    assert!(!storage
        .scim()
        .enqueue_in(&mut tx, d.id, u.id)
        .await
        .unwrap());
    tx.commit().await.unwrap();
    assert_eq!(storage.scim().pending_count(d.id).await.unwrap(), 1);

    // A row the worker has claimed no longer blocks a fresh pending row.
    sqlx::query("UPDATE scim_recompute_queue SET status = 'processing' WHERE directory_id = $1")
        .bind(d.id)
        .execute(&raw_pool().await)
        .await
        .unwrap();
    let mut tx = storage.begin().await.unwrap();
    assert!(storage
        .scim()
        .enqueue_in(&mut tx, d.id, u.id)
        .await
        .unwrap());
    tx.commit().await.unwrap();
    assert_eq!(storage.scim().pending_count(d.id).await.unwrap(), 1);
    storage
        .organizations()
        .delete_organization(org.id)
        .await
        .unwrap();
}

async fn raw_pool() -> sqlx::PgPool {
    sqlx::PgPool::connect(&support::test_url().unwrap())
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn request_errors_come_back_newest_first_and_hold_no_values() {
    let Some(storage) = storage().await else {
        return;
    };
    let org = org(&storage).await;
    let d = directory(&storage, &org).await;
    for status in [400, 409] {
        storage
            .scim()
            .record_request_error(&lullaby_storage::scim::NewRequestError {
                directory_id: d.id,
                token_id: None,
                method: "POST",
                route: "/Users",
                status,
                scim_type: Some("uniqueness"),
                detail: None,
            })
            .await
            .unwrap();
    }
    let errors = storage.scim().last_request_errors(d.id, 20).await.unwrap();
    assert_eq!(
        errors.iter().map(|e| e.status).collect::<Vec<_>>(),
        vec![409, 400]
    );
    storage
        .organizations()
        .delete_organization(org.id)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_proof_settles_the_pending_link_for_that_address_and_never_a_second_holder() {
    let Some(storage) = storage().await else {
        return;
    };
    let org = org(&storage).await;
    let d = directory(&storage, &org).await;
    let address = email();
    let person = account(&storage).await;
    let other = account(&storage).await;
    // A pending link with the address, and one that another directory user could never hold.
    let waiting = user_row_with(&storage, &d, "waiting", &address, "pending_link").await;
    let mut tx = storage.begin().await.unwrap();
    let linked = storage
        .scim()
        .link_pending_by_email_in(&mut tx, org.id, &address, person.id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(linked, vec![(d.id, waiting.id)]);
    let row = storage
        .scim()
        .user(d.id, waiting.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (row.link_state.as_str(), row.user_id),
        ("linked", Some(person.id))
    );

    // A second pending user with the same address cannot take an account already held.
    let second = user_row_with(&storage, &d, "second", &address, "pending_link").await;
    let mut tx = storage.begin().await.unwrap();
    let none = storage
        .scim()
        .link_pending_by_email_in(&mut tx, org.id, &address, person.id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(none.is_empty());
    assert_eq!(
        storage
            .scim()
            .user(d.id, second.id)
            .await
            .unwrap()
            .unwrap()
            .link_state,
        "pending_link"
    );
    // `mark_conflict_for_account` lets go of an account.
    assert_eq!(
        storage
            .scim()
            .mark_conflict_for_account(org.id, person.id)
            .await
            .unwrap(),
        1
    );
    let row = storage
        .scim()
        .user(d.id, waiting.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((row.link_state.as_str(), row.user_id), ("conflict", None));
    let _ = other;
    storage
        .organizations()
        .delete_organization(org.id)
        .await
        .unwrap();
}

async fn user_row_with(
    storage: &Storage,
    d: &ScimDirectory,
    name: &str,
    address: &str,
    state: &str,
) -> lullaby_storage::scim::ScimUser {
    let resource = json!({"userName": name});
    let mut tx = storage.begin().await.unwrap();
    let r = storage
        .scim()
        .insert_user_in(
            &mut tx,
            &NewScimUser {
                directory_id: d.id,
                user_id: None,
                user_name: name,
                external_id: None,
                work_email: Some(address),
                active: true,
                display_name: None,
                link_state: state,
                resource: &resource,
            },
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    r
}
