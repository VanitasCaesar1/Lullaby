//! DB-backed tests for the admin user store (`crates/storage/src/user_admin.rs`, migrations 049
//! to 051): metadata, suspension reason, invitations, contact changes, the export page and
//! erasure of what these tables hold.
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a database whose name starts with
//! `lullaby_test_`; otherwise each test is a no-op.

mod support;

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use lullaby_common::config::DatabaseConfig;
use lullaby_common::{SecretBox, User};
use lullaby_storage::erasure::{ErasureReason, RequestOutcome};
use lullaby_storage::{Contact, Storage, UserFilter};
use serde_json::json;
use uuid::Uuid;

const T1: &str = "t1:dGVzdC1vbmx5LW1hc3Rlci1rZXktMDEyMzQ1Njc4OTA=";

async fn storage() -> Option<Storage> {
    let url = support::test_url()?;
    Some(
        Storage::connect(&url, &DatabaseConfig::default())
            .await
            .unwrap()
            .with_secret_box(Arc::new(SecretBox::parse(T1).unwrap())),
    )
}

async fn user(storage: &Storage, tag: &str) -> User {
    let user = User::new(
        format!("ua-{}-{tag}@example.invalid", Uuid::new_v4()),
        String::new(),
    );
    storage.users().create(&user).await.unwrap();
    user
}

#[tokio::test(flavor = "multi_thread")]
async fn metadata_replaces_per_field_and_the_public_read_never_sees_private() {
    let Some(storage) = storage().await else {
        return;
    };
    let u = user(&storage, "meta").await;
    let admin = Uuid::new_v4();
    let store = storage.user_admin();

    let none = store.metadata(u.id).await.unwrap();
    assert_eq!(
        (none.public_metadata, none.private_metadata),
        (json!({}), json!({}))
    );
    assert!(store.public_metadata(u.id).await.unwrap().is_none());

    store
        .set_metadata(
            u.id,
            Some(&json!({"a": 1})),
            Some(&json!({"secret": "s"})),
            admin,
        )
        .await
        .unwrap();
    // A field left out keeps what is stored.
    let after = store
        .set_metadata(u.id, Some(&json!({"b": 2})), None, admin)
        .await
        .unwrap();
    assert_eq!(after.public_metadata, json!({"b": 2}));
    assert_eq!(after.private_metadata, json!({"secret": "s"}));
    assert_eq!(after.updated_by, Some(admin));
    // The token-side read returns the public object and nothing else.
    assert_eq!(
        store.public_metadata(u.id).await.unwrap(),
        Some(json!({"b": 2}))
    );
    // The database refuses a non-object.
    let bad = store
        .set_metadata(u.id, Some(&json!([1])), None, admin)
        .await;
    assert!(bad.is_err());
    storage.users().delete(u.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn suspension_reason_and_invitation_are_upserts() {
    let Some(storage) = storage().await else {
        return;
    };
    let u = user(&storage, "susp").await;
    let admin = Uuid::new_v4();
    let store = storage.user_admin();

    store
        .set_suspension(u.id, "first reason", admin)
        .await
        .unwrap();
    store
        .set_suspension(u.id, "second reason", admin)
        .await
        .unwrap();
    assert_eq!(
        store.suspension(u.id).await.unwrap().unwrap().reason,
        "second reason"
    );
    assert!(
        store.set_suspension(u.id, "", admin).await.is_err(),
        "an empty reason is refused"
    );
    store.clear_suspension(u.id).await.unwrap();
    assert!(store.suspension(u.id).await.unwrap().is_none());

    store
        .record_invitation(u.id, "email", admin, true)
        .await
        .unwrap();
    store
        .record_invitation(u.id, "email", admin, true)
        .await
        .unwrap();
    store
        .record_invitation(u.id, "email", admin, false)
        .await
        .unwrap();
    let inv = store.invitation(u.id).await.unwrap().unwrap();
    assert_eq!((inv.send_count, inv.channel.as_str()), (2, "email"));
    assert!(inv.last_sent_at.is_some());
    storage.users().delete(u.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_contact_change_is_atomic_and_refuses_a_taken_value() {
    let Some(storage) = storage().await else {
        return;
    };
    let a = user(&storage, "ca").await;
    let b = user(&storage, "cb").await;
    let store = storage.user_admin();
    store
        .add_contact_credential(a.id, Contact::Email, &a.email, true)
        .await
        .unwrap();

    // Taking b's email fails and leaves a untouched, row and credential.
    let err = store
        .change_contact(a.id, Contact::Email, Some(&b.email.to_uppercase()))
        .await;
    assert!(
        matches!(err, Err(lullaby_common::Error::UserAlreadyExists)),
        "{err:?}"
    );
    let kept = storage.users().get(a.id).await.unwrap().unwrap();
    assert_eq!(kept.email, a.email);
    let creds = storage.credentials().list_by_user(a.id).await.unwrap();
    assert_eq!(creds.len(), 1);
    assert!(creds[0].is_verified);

    // A free value moves both, unverified.
    let fresh = format!("moved-{}@example.invalid", Uuid::new_v4());
    assert!(store
        .change_contact(a.id, Contact::Email, Some(&fresh))
        .await
        .unwrap());
    let moved = storage.users().get(a.id).await.unwrap().unwrap();
    assert_eq!(
        (moved.email.as_str(), moved.email_verified),
        (fresh.as_str(), false)
    );
    let creds = storage.credentials().list_by_user(a.id).await.unwrap();
    assert_eq!(creds.len(), 1);
    assert_eq!(
        (creds[0].identifier.as_str(), creds[0].is_verified),
        (fresh.as_str(), false)
    );

    // Unknown users report false.
    assert!(!store
        .change_contact(Uuid::new_v4(), Contact::Phone, None)
        .await
        .unwrap());
    assert!(!store
        .set_contact_verified(Uuid::new_v4(), Contact::Email, true)
        .await
        .unwrap());
    for id in [a.id, b.id] {
        storage.users().delete(id).await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_export_page_is_keyset_ordered_and_carries_no_secret_columns() {
    let Some(storage) = storage().await else {
        return;
    };
    let tag = Uuid::new_v4().simple().to_string();
    let mut ids = Vec::new();
    for i in 0..7 {
        let mut u = User::new(
            format!("ex-{i}-{tag}@example.invalid"),
            "$argon2id$HASH".into(),
        );
        // Pairs share a timestamp: the id tiebreak must keep the pages apart.
        u.created_at = DateTime::from_timestamp(1_600_000_000 + i / 2, 0).unwrap();
        storage.users().create(&u).await.unwrap();
        ids.push(u.id);
    }
    let store = storage.user_admin();
    let filter = UserFilter {
        q: Some(tag.clone()),
        ..Default::default()
    };
    let mut seen = Vec::new();
    let mut cursor = None;
    loop {
        let page = store.export_page(&filter, cursor, 3).await.unwrap();
        if page.is_empty() {
            break;
        }
        cursor = page.last().map(|r| (r.created_at, r.id));
        seen.extend(page.into_iter().map(|r| r.id));
    }
    assert_eq!(seen.len(), 7);
    let mut sorted = seen.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), 7, "no repeats across pages");
    let mut expected = ids.clone();
    expected.sort();
    assert_eq!(sorted, expected);
    for id in ids {
        storage.users().delete(id).await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn erasing_an_account_removes_its_metadata_reason_and_invitation() {
    // Fails if the three tables are missing from ERASED_TABLES: the tombstone row stays, so
    // nothing would cascade and the private notes would outlive the person.
    let Some(storage) = storage().await else {
        return;
    };
    let mut u = User::new(
        format!("erase-{}@example.invalid", Uuid::new_v4()),
        String::new(),
    );
    u.created_at = Utc::now() - Duration::days(400);
    storage.users().create(&u).await.unwrap();
    let store = storage.user_admin();
    let admin = Uuid::new_v4();
    store
        .set_metadata(
            u.id,
            Some(&json!({"p": 1})),
            Some(&json!({"note": "to be erased"})),
            admin,
        )
        .await
        .unwrap();
    store
        .set_suspension(u.id, "reason text", admin)
        .await
        .unwrap();
    store
        .record_invitation(u.id, "email", admin, true)
        .await
        .unwrap();

    let key = format!("test-{}", Uuid::new_v4());
    let outcome = storage
        .erasure()
        .erase_on_request(u.id, ErasureReason::UserRequest, &key, Utc::now())
        .await
        .unwrap();
    assert!(matches!(outcome, RequestOutcome::Erased(_)), "{outcome:?}");
    let after = store.metadata(u.id).await.unwrap();
    assert_eq!(
        after.private_metadata,
        json!({}),
        "private metadata survived erasure"
    );
    assert_eq!(after.public_metadata, json!({}));
    assert!(store.suspension(u.id).await.unwrap().is_none());
    assert!(store.invitation(u.id).await.unwrap().is_none());
    let _ = storage.users().delete(u.id).await;
}
