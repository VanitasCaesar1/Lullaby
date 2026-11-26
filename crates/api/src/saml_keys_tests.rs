//! The SAML SP key holder against a real database (enterprise SSO phase C, C2).
//!
//! DB-backed: each test returns at once without `TREATO_TEST_DATABASE_URL`. Every test makes its
//! own organization, so they do not share rows. The pure trust-rule tests live beside the code
//! in `crates/auth/src/saml_keys.rs`.

use std::sync::Arc;
use std::time::Duration;

use treato_auth_core::key_ring::RefreshConfig;
use treato_auth_core::saml_keys::{SamlKeys, SpKeyError};
use treato_common::config::DatabaseConfig;
use treato_common::{Organization, SecretBox};
use treato_storage::Storage;
use uuid::Uuid;

use crate::test_support::{test_database_url, TEST_SECRET_KEYS};

async fn storage(keys: &str) -> Option<(Arc<Storage>, String)> {
    let url = test_database_url()?;
    let storage = Storage::connect(&url, &DatabaseConfig::default())
        .await
        .expect("connect test database")
        .with_secret_box(Arc::new(SecretBox::parse(keys).unwrap()));
    Some((Arc::new(storage), url))
}

async fn new_org(storage: &Storage) -> (Uuid, String) {
    let tag = Uuid::new_v4().simple().to_string();
    let slug = format!("spk-{tag}");
    let org = Organization::new(format!("Org {tag}"), slug.clone(), Uuid::new_v4());
    storage
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();
    (org.id, slug)
}

async fn drop_org(url: &str, org: Uuid) {
    let pool = sqlx::PgPool::connect(url).await.unwrap();
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(org)
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ensure_active_creates_one_key_under_ten_concurrent_calls() {
    let Some((storage, url)) = storage(TEST_SECRET_KEYS).await else {
        return;
    };
    let (org, slug) = new_org(&storage).await;
    // Two holders on one database stand for two instances: ten calls, one stored key.
    let holders = [
        SamlKeys::new(Arc::clone(&storage)),
        SamlKeys::new(Arc::clone(&storage)),
    ];
    let actor = Uuid::new_v4();
    let epoch = storage.saml_sp_keys().epoch().await.unwrap();
    let mut tasks = Vec::new();
    for i in 0..10 {
        let holder = Arc::clone(&holders[i % 2]);
        let slug = slug.clone();
        tasks.push(tokio::spawn(async move {
            holder.ensure_active(org, &slug, Some(actor)).await
        }));
    }
    let mut seen = Vec::new();
    for t in tasks {
        let keys = t.await.unwrap().expect("every call gets the key");
        seen.push((keys.active.id, keys.active.cert_sha256.clone()));
    }
    seen.dedup();
    assert_eq!(
        seen.len(),
        1,
        "every call returns the one stored key: {seen:?}"
    );
    let rows = storage.saml_sp_keys().list_for_org(org).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, seen[0].0);
    assert_eq!(rows[0].created_by, Some(actor));
    let sealed = rows[0].private_sealed.as_deref().unwrap();
    assert!(sealed.starts_with("v1.") && !sealed.contains("PRIVATE"));
    // The epoch is global and other tests write beside this one: it moved, that is all.
    assert!(storage.saml_sp_keys().epoch().await.unwrap() > epoch);
    // A later call is a cache hit and creates nothing.
    holders[0].ensure_active(org, &slug, None).await.unwrap();
    assert_eq!(storage.saml_sp_keys().count_for_org(org).await.unwrap(), 1);
    drop_org(&url, org).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ensure_active_is_unavailable_without_master_keys_and_writes_nothing() {
    let Some((storage, url)) = storage("").await else {
        return;
    };
    let (org, slug) = new_org(&storage).await;
    let holder = SamlKeys::new(Arc::clone(&storage));
    assert!(!holder.can_hold_keys());
    match holder.ensure_active(org, &slug, None).await {
        Err(SpKeyError::Unavailable) => {}
        other => panic!("expected Unavailable, got {other:?}"),
    }
    assert_eq!(storage.saml_sp_keys().count_for_org(org).await.unwrap(), 0);
    // The epoch is global and other tests (and other work trees on this database) move it, so
    // it is not compared; no row for this org and no keys held are what "writes nothing" means.
    assert!(holder.keys_for(org).await.unwrap().is_none());
    drop_org(&url, org).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unusable_active_row_is_never_replaced_by_ensure_active() {
    let Some((storage, url)) = storage(TEST_SECRET_KEYS).await else {
        return;
    };
    let (org, slug) = new_org(&storage).await;
    // A hand-written active row holding a plaintext key.
    sqlx::query(
        "INSERT INTO saml_sp_keys (organization_id, status, private_sealed, certificate_pem, \
                                   cert_sha256, not_after) \
         VALUES ($1, 'active', '-----BEGIN PRIVATE KEY-----\nplanted', 'cert', 'sha', NOW())",
    )
    .bind(org)
    .execute(&sqlx::PgPool::connect(&url).await.unwrap())
    .await
    .unwrap();
    let holder = SamlKeys::new(Arc::clone(&storage));
    match holder.ensure_active(org, &slug, None).await {
        Err(SpKeyError::Unusable) => {}
        other => panic!("expected Unusable, got {other:?}"),
    }
    assert_eq!(storage.saml_sp_keys().count_for_org(org).await.unwrap(), 1);
    assert!(holder.keys_for(org).await.unwrap().is_none());
    drop_org(&url, org).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_made_by_another_instance_clears_this_instances_cache_on_notification() {
    let Some((storage, url)) = storage(TEST_SECRET_KEYS).await else {
        return;
    };
    let (org, slug) = new_org(&storage).await;
    let (a, b) = (
        SamlKeys::new(Arc::clone(&storage)),
        SamlKeys::new(Arc::clone(&storage)),
    );
    // B listens and never polls within the test: only a notification can clear its cache.
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let tasks = b.spawn_refresh(
        url.clone(),
        RefreshConfig {
            poll_every: Duration::from_secs(3600),
            listener: true,
        },
        stop_rx,
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    // B remembers "no key".
    assert!(b.keys_for(org).await.unwrap().is_none());
    // A creates one, as another instance would.
    let created = a.ensure_active(org, &slug, None).await.unwrap();
    // B sees it as soon as the notification arrives.
    let mut seen = None;
    for _ in 0..50 {
        if let Some(keys) = b.keys_for(org).await.unwrap() {
            seen = Some(keys);
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let seen = seen.expect("B's cache was cleared by the notification");
    assert_eq!(seen.active.id, created.active.id);
    let _ = stop_tx.send(true);
    for t in tasks {
        let _ = tokio::time::timeout(Duration::from_secs(5), t).await;
    }
    drop_org(&url, org).await;
}
