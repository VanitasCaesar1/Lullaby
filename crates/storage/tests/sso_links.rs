//! DB-backed tests for SSO links and managed accounts (enterprise SSO design §A.4, migration
//! 065; commit A6).
//!
//! Skipped (each test returns at once) unless `LULLABY_TEST_DATABASE_URL` points at a database
//! whose name starts with `lullaby_test_`; with `LULLABY_REQUIRE_DB=1` a missing database fails.
//! Every row uses a fresh `@example.invalid` address or random slug and is deleted at the end.

mod support;

use std::sync::Arc;

use chrono::{DateTime, Utc};
use lullaby_common::{Organization, SecretBox, User};
use lullaby_storage::erasure::{ErasureReason, RequestOutcome};
use lullaby_storage::{LinkedVia, SsoLink, Storage};
use uuid::Uuid;

const T1: &str = "t1:dGVzdC1vbmx5LW1hc3Rlci1rZXktMDEyMzQ1Njc4OTA=";

async fn storage() -> Option<Storage> {
    let url = support::test_url()?;
    Some(
        Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
            .await
            .unwrap()
            .with_secret_box(Arc::new(SecretBox::parse(T1).unwrap())),
    )
}

async fn user(storage: &Storage) -> User {
    let user = User::new(
        format!("link-{}@example.invalid", Uuid::new_v4().simple()),
        String::new(),
    );
    storage.users().create(&user).await.unwrap();
    user
}

async fn org(storage: &Storage) -> Organization {
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(
        format!("Links {tag}"),
        format!("links-{tag}"),
        Uuid::new_v4(),
    );
    storage
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();
    org
}

fn micros(t: DateTime<Utc>) -> DateTime<Utc> {
    DateTime::from_timestamp_micros(t.timestamp_micros()).unwrap()
}

fn link(org: &Organization, user: &User, subject: &str) -> SsoLink {
    SsoLink {
        organization_id: org.id,
        idp_key: "saml|https://idp.example.test|nameid".into(),
        subject: subject.into(),
        name_id_format: Some("emailAddress".into()),
        user_id: user.id,
        linked_at: micros(Utc::now()),
        linked_via: LinkedVia::Provisioned,
    }
}

async fn insert(storage: &Storage, link: &SsoLink) -> lullaby_common::Result<()> {
    let mut tx = storage.begin().await.unwrap();
    storage.sso_links().insert_in(&mut tx, link).await?;
    tx.commit().await.unwrap();
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_is_found_by_organization_key_and_subject_only() {
    let Some(storage) = storage().await else {
        return;
    };
    let (org, other_org, user) = (
        org(&storage).await,
        org(&storage).await,
        user(&storage).await,
    );
    let l = link(&org, &user, "nameid-1");
    insert(&storage, &l).await.unwrap();

    let links = storage.sso_links();
    assert_eq!(
        links
            .get(org.id, &l.idp_key, "nameid-1")
            .await
            .unwrap()
            .as_ref(),
        Some(&l)
    );
    // Another organization, another IdP key, another subject (even by case): no link.
    assert!(links
        .get(other_org.id, &l.idp_key, "nameid-1")
        .await
        .unwrap()
        .is_none());
    assert!(links
        .get(org.id, "saml|https://idp.example.test|attr:id", "nameid-1")
        .await
        .unwrap()
        .is_none());
    assert!(links
        .get(org.id, &l.idp_key, "NAMEID-1")
        .await
        .unwrap()
        .is_none());

    storage
        .organizations()
        .delete_organization(org.id)
        .await
        .unwrap();
    storage
        .organizations()
        .delete_organization(other_org.id)
        .await
        .unwrap();
    storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn one_subject_is_one_account_and_one_account_is_one_subject_per_idp_key() {
    let Some(storage) = storage().await else {
        return;
    };
    let (org, a, b) = (
        org(&storage).await,
        user(&storage).await,
        user(&storage).await,
    );
    insert(&storage, &link(&org, &a, "s-1")).await.unwrap();
    // The same subject for another account, and another subject for the same account.
    assert!(insert(&storage, &link(&org, &b, "s-1")).await.is_err());
    assert!(insert(&storage, &link(&org, &a, "s-2")).await.is_err());
    // Another IdP key may name the same account.
    let mut elsewhere = link(&org, &a, "s-2");
    elsewhere.idp_key = "oidc|https://issuer.example.test|client".into();
    elsewhere.name_id_format = None;
    elsewhere.linked_via = LinkedVia::Migrated;
    insert(&storage, &elsewhere).await.unwrap();
    assert_eq!(
        storage
            .sso_links()
            .get(org.id, &elsewhere.idp_key, "s-2")
            .await
            .unwrap(),
        Some(elsewhere)
    );

    storage
        .organizations()
        .delete_organization(org.id)
        .await
        .unwrap();
    storage.users().delete(a.id).await.unwrap();
    storage.users().delete(b.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn links_go_with_their_organization_and_with_their_account() {
    let Some(storage) = storage().await else {
        return;
    };
    let (org_a, org_b) = (org(&storage).await, org(&storage).await);
    let (a, b) = (user(&storage).await, user(&storage).await);
    insert(&storage, &link(&org_a, &a, "gone-with-org"))
        .await
        .unwrap();
    insert(&storage, &link(&org_b, &b, "gone-with-user"))
        .await
        .unwrap();
    let links = storage.sso_links();
    let key = "saml|https://idp.example.test|nameid";

    storage
        .organizations()
        .delete_organization(org_a.id)
        .await
        .unwrap();
    assert!(links
        .get(org_a.id, key, "gone-with-org")
        .await
        .unwrap()
        .is_none());
    storage.users().delete(b.id).await.unwrap();
    assert!(links
        .get(org_b.id, key, "gone-with-user")
        .await
        .unwrap()
        .is_none());

    storage
        .organizations()
        .delete_organization(org_b.id)
        .await
        .unwrap();
    storage.users().delete(a.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn erasing_a_person_removes_their_links() {
    // Fails if `sso_links` is missing from ERASED_TABLES: erasure keeps the tombstone row of
    // the account, so nothing would cascade and the link (an IdP's name for the person) would
    // outlive them.
    let Some(storage) = storage().await else {
        return;
    };
    let org = org(&storage).await;
    let (erased, bystander) = (user(&storage).await, user(&storage).await);
    insert(&storage, &link(&org, &erased, "erased"))
        .await
        .unwrap();
    let mut other = link(&org, &bystander, "bystander");
    other.idp_key = "oidc|https://issuer.example.test|client".into();
    insert(&storage, &other).await.unwrap();

    let outcome = storage
        .erasure()
        .erase_on_request(
            erased.id,
            ErasureReason::UserRequest,
            &format!("test-key-{}", Uuid::new_v4()),
            micros(Utc::now()),
        )
        .await
        .unwrap();
    let RequestOutcome::Erased(done) = outcome else {
        panic!("not erased");
    };
    assert_eq!(done.proof["tables"]["sso_links"], 1);
    let links = storage.sso_links();
    assert!(links
        .get(org.id, "saml|https://idp.example.test|nameid", "erased")
        .await
        .unwrap()
        .is_none());
    assert!(links
        .get(org.id, &other.idp_key, "bystander")
        .await
        .unwrap()
        .is_some());

    storage
        .organizations()
        .delete_organization(org.id)
        .await
        .unwrap();
    storage.users().delete(erased.id).await.unwrap();
    storage.users().delete(bystander.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_managed_account_names_its_organization_and_forgets_it_with_the_organization() {
    let Some(storage) = storage().await else {
        return;
    };
    let (org, managed, plain) = (
        org(&storage).await,
        user(&storage).await,
        user(&storage).await,
    );
    let users = storage.users();
    assert_eq!(users.managed_by_org(managed.id).await.unwrap(), None);

    let mut tx = storage.begin().await.unwrap();
    users
        .set_managed_by_org_in(&mut tx, managed.id, org.id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        users.managed_by_org(managed.id).await.unwrap(),
        Some(org.id)
    );
    assert_eq!(users.managed_by_org(plain.id).await.unwrap(), None);

    // A full write of the user does not reset it.
    users.update(&managed).await.unwrap();
    assert_eq!(
        users.managed_by_org(managed.id).await.unwrap(),
        Some(org.id)
    );

    storage
        .organizations()
        .delete_organization(org.id)
        .await
        .unwrap();
    assert_eq!(users.managed_by_org(managed.id).await.unwrap(), None);
    users.delete(managed.id).await.unwrap();
    users.delete(plain.id).await.unwrap();
}
