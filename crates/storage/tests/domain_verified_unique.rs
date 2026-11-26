//! DB-backed tests for verified domains: a domain is verified by at most one organization, and
//! `mark_domain_verified` settles two organizations racing for it.
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a database whose name starts with
//! `lullaby_test_`; otherwise each test is a no-op.

mod support;

use std::sync::Arc;
use support::test_url;

use chrono::Utc;
use lullaby_common::{DomainVerification, Organization, VerificationMethod};
use lullaby_storage::organizations::DomainVerifyResult;
use lullaby_storage::Storage;
use tokio::sync::Barrier;
use uuid::Uuid;

async fn connect(url: &str) -> Storage {
    Storage::connect(url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap()
}

async fn org(storage: &Storage) -> Organization {
    let org = Organization::new(
        "D".into(),
        format!("dom-uniq-{}", Uuid::new_v4()),
        Uuid::new_v4(),
    );
    storage
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();
    org
}

async fn row(storage: &Storage, org: &Organization, domain: &str) -> DomainVerification {
    let v = DomainVerification {
        id: Uuid::new_v4(),
        organization_id: org.id,
        domain: domain.to_string(),
        verification_method: VerificationMethod::DnsText,
        verification_token: "token".into(),
        verified: false,
        verified_at: None,
        created_at: Utc::now(),
    };
    storage
        .organizations()
        .create_domain_verification(&v)
        .await
        .unwrap();
    v
}

async fn cleanup(storage: &Storage, orgs: &[&Organization]) {
    for o in orgs {
        let _ = storage.organizations().delete_organization(o.id).await;
    }
}

fn unique_domain() -> String {
    format!("u{}.example.invalid", Uuid::new_v4().simple())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_index_refuses_a_second_verified_row_for_a_domain_in_any_case() {
    let Some(url) = test_url() else { return };
    let storage = connect(&url).await;
    let store = storage.organizations();
    let (a, b) = (org(&storage).await, org(&storage).await);
    let domain = unique_domain();
    let ra = row(&storage, &a, &domain).await;
    let mut rb = row(&storage, &b, &domain.to_uppercase()).await;

    assert!(matches!(
        store.mark_domain_verified(ra.id).await.unwrap(),
        DomainVerifyResult::Verified(_)
    ));
    // The guarded path says so...
    assert!(matches!(
        store.mark_domain_verified(rb.id).await.unwrap(),
        DomainVerifyResult::ClaimedElsewhere
    ));
    // ...and a direct write that skips the check is stopped by the index itself.
    rb.verified = true;
    rb.verified_at = Some(Utc::now());
    assert!(store.update_domain_verification(&rb).await.is_err());
    assert_eq!(
        store.verified_domain_owner(&domain).await.unwrap(),
        Some(a.id)
    );
    assert!(
        !store
            .get_domain_verification(rb.id)
            .await
            .unwrap()
            .unwrap()
            .verified
    );

    // Unverified rows may repeat freely, and a verified row is verified once: asking again is
    // not an error.
    row(&storage, &b, &unique_domain()).await;
    assert!(matches!(
        store.mark_domain_verified(ra.id).await.unwrap(),
        DomainVerifyResult::AlreadyVerified(_)
    ));
    assert!(matches!(
        store.mark_domain_verified(Uuid::new_v4()).await.unwrap(),
        DomainVerifyResult::NotFound
    ));
    cleanup(&storage, &[&a, &b]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_organizations_racing_for_a_domain_get_one_winner() {
    let Some(url) = test_url() else { return };
    let storage = Arc::new(connect(&url).await);
    let (a, b) = (org(&storage).await, org(&storage).await);
    let domain = unique_domain();
    let ra = row(&storage, &a, &domain).await;
    let rb = row(&storage, &b, &domain).await;

    let barrier = Arc::new(Barrier::new(2));
    let mut tasks = Vec::new();
    for id in [ra.id, rb.id] {
        let (storage, barrier) = (Arc::clone(&storage), Arc::clone(&barrier));
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            storage.organizations().mark_domain_verified(id).await
        }));
    }
    let mut verified = 0;
    let mut claimed = 0;
    for t in tasks {
        match t.await.unwrap().unwrap() {
            DomainVerifyResult::Verified(_) => verified += 1,
            DomainVerifyResult::ClaimedElsewhere => claimed += 1,
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!((verified, claimed), (1, 1));
    cleanup(&storage, &[&a, &b]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_clicks_on_the_same_row_verify_it_once() {
    let Some(url) = test_url() else { return };
    let storage = Arc::new(connect(&url).await);
    let a = org(&storage).await;
    let ra = row(&storage, &a, &unique_domain()).await;
    let barrier = Arc::new(Barrier::new(2));
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let (storage, barrier) = (Arc::clone(&storage), Arc::clone(&barrier));
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            storage.organizations().mark_domain_verified(ra.id).await
        }));
    }
    let mut fresh = 0;
    for t in tasks {
        match t.await.unwrap().unwrap() {
            DomainVerifyResult::Verified(_) => fresh += 1,
            DomainVerifyResult::AlreadyVerified(_) => {}
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(fresh, 1);
    cleanup(&storage, &[&a]).await;
}
