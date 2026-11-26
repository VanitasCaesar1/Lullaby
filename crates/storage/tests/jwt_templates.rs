//! DB-backed tests for the JWT template store (Wave 4, T1; migration 079) and the organization
//! public-metadata reader it needs: create and update only against the version the caller saw,
//! one writer wins a race, the template goes with its client, and the reader never selects the
//! private object.
//!
//! Skipped (each test returns at once) unless `LULLABY_TEST_DATABASE_URL` names a database that
//! starts with `lullaby_test_`; with `LULLABY_REQUIRE_DB=1` a missing database fails. Every test
//! uses its own client and organization ids.

mod support;

use std::sync::Arc;
use support::test_url;

use lullaby_common::{OAuthClient, Organization, OrganizationKind};
use lullaby_storage::jwt_templates::{DeleteOutcome, SaveError};
use lullaby_storage::Storage;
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

async fn client(storage: &Storage) -> String {
    let id = format!("test-jwt-template-{}", Uuid::new_v4());
    storage
        .clients()
        .upsert(&OAuthClient::new(
            id.clone(),
            "Template test".to_string(),
            vec!["https://app.example.invalid/cb".to_string()],
            vec!["openid".to_string()],
        ))
        .await
        .unwrap();
    id
}

fn claims(tag: &str) -> serde_json::Value {
    json!({ "tier": {"literal": tag} })
}

#[tokio::test(flavor = "multi_thread")]
async fn save_creates_then_updates_only_against_the_version_seen() {
    let Some(url) = test_url() else { return };
    let (storage, _pool) = connect(&url).await;
    let store = storage.jwt_templates();
    let id = client(&storage).await;
    assert!(store.get(&id).await.unwrap().is_none());

    // 0 means "there is none yet".
    let admin = Uuid::new_v4();
    let first = store.save(&id, &claims("a"), 0, Some(admin)).await.unwrap();
    assert_eq!(first.version, 1);
    assert_eq!(first.claims, claims("a"));
    assert_eq!(first.updated_by, Some(admin));
    assert_eq!(store.get(&id).await.unwrap().unwrap().version, 1);

    // Creating again, or updating from a stale version, is a mismatch that says what is stored.
    for stale in [0, 2, 7] {
        match store.save(&id, &claims("x"), stale, None).await {
            Err(SaveError::VersionMismatch { current }) => assert_eq!(current, Some(1)),
            other => panic!("expected a mismatch for {stale}, got {other:?}"),
        }
    }
    assert_eq!(store.get(&id).await.unwrap().unwrap().claims, claims("a"));

    let second = store.save(&id, &claims("b"), 1, None).await.unwrap();
    assert_eq!(second.version, 2);
    assert_eq!(second.claims, claims("b"));
    assert!(second.updated_at >= first.updated_at);

    // Updating something that does not exist is a mismatch with no current version.
    let nothing = format!("test-jwt-template-none-{}", Uuid::new_v4());
    match store.save(&nothing, &claims("a"), 3, None).await {
        Err(SaveError::VersionMismatch { current: None }) => {}
        other => panic!("{other:?}"),
    }
    storage.clients().delete(&id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_template_needs_a_real_client_and_goes_with_it() {
    let Some(url) = test_url() else { return };
    let (storage, _pool) = connect(&url).await;
    let store = storage.jwt_templates();

    let unknown = format!("test-jwt-template-ghost-{}", Uuid::new_v4());
    assert!(matches!(
        store.save(&unknown, &claims("a"), 0, None).await,
        Err(SaveError::ClientNotFound)
    ));

    let id = client(&storage).await;
    store.save(&id, &claims("a"), 0, None).await.unwrap();
    storage.clients().delete(&id).await.unwrap();
    assert!(store.get(&id).await.unwrap().is_none(), "ON DELETE CASCADE");
}

#[tokio::test(flavor = "multi_thread")]
async fn two_writers_with_the_same_version_one_wins() {
    let Some(url) = test_url() else { return };
    let (storage, _pool) = connect(&url).await;
    let storage = Arc::new(storage);
    let id = client(&storage).await;
    storage
        .jwt_templates()
        .save(&id, &claims("start"), 0, None)
        .await
        .unwrap();

    let barrier = Arc::new(Barrier::new(6));
    let mut tasks = Vec::new();
    for n in 0..6 {
        let (storage, id, barrier) = (Arc::clone(&storage), id.clone(), Arc::clone(&barrier));
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            storage
                .jwt_templates()
                .save(&id, &claims(&format!("w{n}")), 1, None)
                .await
        }));
    }
    let mut wins = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(saved) => {
                assert_eq!(saved.version, 2);
                wins += 1;
            }
            Err(SaveError::VersionMismatch { .. }) => {}
            Err(other) => panic!("{other:?}"),
        }
    }
    assert_eq!(wins, 1, "exactly one writer moves the version");
    assert_eq!(
        storage
            .jwt_templates()
            .get(&id)
            .await
            .unwrap()
            .unwrap()
            .version,
        2
    );

    // Two creators racing for the same client: one row.
    let fresh = client(&storage).await;
    let barrier = Arc::new(Barrier::new(4));
    let mut tasks = Vec::new();
    for n in 0..4 {
        let (storage, id, barrier) = (Arc::clone(&storage), fresh.clone(), Arc::clone(&barrier));
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            storage
                .jwt_templates()
                .save(&id, &claims(&format!("c{n}")), 0, None)
                .await
                .is_ok()
        }));
    }
    let mut created = 0;
    for t in tasks {
        created += usize::from(t.await.unwrap());
    }
    assert_eq!(created, 1);
    storage.clients().delete(&id).await.unwrap();
    storage.clients().delete(&fresh).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_checks_the_version_when_given_one() {
    let Some(url) = test_url() else { return };
    let (storage, _pool) = connect(&url).await;
    let store = storage.jwt_templates();
    let id = client(&storage).await;

    assert_eq!(
        store.delete(&id, None).await.unwrap(),
        DeleteOutcome::NotFound
    );
    store.save(&id, &claims("a"), 0, None).await.unwrap();
    assert_eq!(
        store.delete(&id, Some(5)).await.unwrap(),
        DeleteOutcome::VersionMismatch
    );
    assert!(store.get(&id).await.unwrap().is_some());
    assert_eq!(
        store.delete(&id, Some(1)).await.unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(store.get(&id).await.unwrap().is_none());

    // Without a version it removes whatever is there.
    store.save(&id, &claims("a"), 0, None).await.unwrap();
    assert_eq!(
        store.delete(&id, None).await.unwrap(),
        DeleteOutcome::Deleted
    );
    storage.clients().delete(&id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_column_refuses_a_document_over_4_kib() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let id = client(&storage).await;
    let big = json!({ "x": {"literal": "y".repeat(5000)} });
    // The model refuses it first; the CHECK is the second line for a write that skips the model.
    let direct = sqlx::query("INSERT INTO jwt_templates (client_id, claims) VALUES ($1, $2)")
        .bind(&id)
        .bind(&big)
        .execute(&pool)
        .await;
    assert!(direct.is_err());
    assert!(storage
        .jwt_templates()
        .save(&id, &big, 0, None)
        .await
        .is_err());
    storage.clients().delete(&id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn organization_public_metadata_never_reads_the_private_object() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let orgs = storage.organizations();
    let tag = Uuid::new_v4().simple().to_string();
    let mut org = Organization::new(format!("T1 {tag}"), format!("t1-{tag}"), Uuid::new_v4());
    org.kind = OrganizationKind::Organization;
    orgs.create_organization(&org).await.unwrap();

    // Nothing set: an empty object, not an error.
    assert_eq!(orgs.public_metadata(org.id).await.unwrap(), Some(json!({})));

    let public = json!({"plan": "pro"});
    let private = json!({"internal_note": "never in a token"});
    assert!(orgs
        .set_metadata(org.id, Some(&public), Some(&private))
        .await
        .unwrap());
    let got = orgs.public_metadata(org.id).await.unwrap().unwrap();
    assert_eq!(got, public);
    assert!(!got.to_string().contains("internal_note"));

    // An organization that does not exist is None.
    assert_eq!(orgs.public_metadata(Uuid::new_v4()).await.unwrap(), None);
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(org.id)
        .execute(&pool)
        .await
        .unwrap();
}
