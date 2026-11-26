//! DB-backed tests for migration 025 (`sign_in_experience`, `organizations.is_mfa_required`)
//! and `SignInExperienceStore`.
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a database whose name starts with
//! `lullaby_test_`; otherwise each test is a no-op.
//!
//! The table has one global row: tests that read or change it hold `ROW_LOCK` and put the seed
//! back before releasing it.

mod support;

use lullaby_common::{MfaPolicy, Organization, SignInExperience, SignInMethod};
use lullaby_storage::Storage;
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use support::test_url;
use uuid::Uuid;

static ROW_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn connect(url: &str) -> (Storage, PgPool) {
    // Connecting through Storage runs the migrations.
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

fn as_json(v: &SignInExperience) -> serde_json::Value {
    serde_json::to_value(v).unwrap()
}

#[tokio::test]
async fn seed_row_exists_and_matches_default() {
    let Some(url) = test_url() else { return };
    let _row = ROW_LOCK.lock().await;
    let (storage, pool) = connect(&url).await;

    let (rows,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM sign_in_experience")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 1);

    // The id = 1 CHECK rejects a second row.
    let second = sqlx::query(
        "INSERT INTO sign_in_experience (id, sign_in, sign_up, social, mfa, password_policy, captcha) \
         VALUES (2, '[]', '{}', '[]', '{}', '{}', '{}')",
    )
    .execute(&pool)
    .await;
    assert!(second.is_err());

    // Every test restores the row, so what is stored is the seed.
    let stored = storage.sign_in_experience().get().await.unwrap();
    assert_eq!(as_json(&stored), as_json(&SignInExperience::default()));
}

#[tokio::test]
async fn update_get_and_invalidate() {
    let Some(url) = test_url() else { return };
    let _row = ROW_LOCK.lock().await;
    let (storage, pool) = connect(&url).await;
    let store = storage.sign_in_experience();
    let original = store.get().await.unwrap();

    let admin = Uuid::new_v4();
    let mut changed = original.clone();
    changed.sign_in = vec![SignInMethod {
        identifier: "email".to_string(),
        verification_code: true,
        password: false,
        is_password_primary: false,
        magic_link: false,
    }];
    changed.social = vec!["google".to_string()];
    changed.passkey_sign_in = false;
    changed.mfa.policy = MfaPolicy::Mandatory;
    changed.password_policy.min_length = 12;
    store.update(&changed, Some(admin)).await.unwrap();

    // A second store handle from the same Storage shares the cache and sees the new value.
    assert_eq!(
        as_json(&storage.sign_in_experience().get().await.unwrap()),
        as_json(&changed)
    );

    // The row is what was written, with the admin recorded.
    let (by, mfa): (Option<Uuid>, serde_json::Value) =
        sqlx::query_as("SELECT updated_by, mfa FROM sign_in_experience WHERE id = $1")
            .bind(1_i16)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(by, Some(admin));
    assert_eq!(mfa["policy"], json!("mandatory"));

    // Cache: a write that bypasses the store is not seen until invalidate().
    sqlx::query("UPDATE sign_in_experience SET passkey_sign_in = $2 WHERE id = $1")
        .bind(1_i16)
        .bind(true)
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        !store.get().await.unwrap().passkey_sign_in,
        "served from cache"
    );
    store.invalidate().await;
    assert!(
        store.get().await.unwrap().passkey_sign_in,
        "re-read after invalidate"
    );

    // A fresh Storage (separate process stand-in) reads the database directly.
    let (other, _) = connect(&url).await;
    assert!(
        other
            .sign_in_experience()
            .get()
            .await
            .unwrap()
            .passkey_sign_in
    );

    // Restore the seed.
    store.update(&original, None).await.unwrap();
    store.invalidate().await;
    assert_eq!(
        as_json(&store.get().await.unwrap()),
        as_json(&SignInExperience::default())
    );
    sqlx::query("UPDATE sign_in_experience SET updated_by = NULL WHERE id = $1")
        .bind(1_i16)
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn org_mfa_required_flag() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;

    let owner = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,email,status) VALUES($1,$2,'active')")
        .bind(owner)
        .bind(format!("sie-{owner}@example.invalid"))
        .execute(&pool)
        .await
        .unwrap();
    let org = Organization::new(
        "SIE test".to_string(),
        format!("sie-{}", Uuid::new_v4()),
        owner,
    );
    storage
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();

    let read = |id| orgs_get(&storage, id);
    assert!(!read(org.id).await, "defaults to not required");

    assert!(storage
        .organizations()
        .set_mfa_required(org.id, true)
        .await
        .unwrap());
    assert!(read(org.id).await);
    // update_organization must not reset the flag.
    let loaded = storage
        .organizations()
        .get_organization(org.id)
        .await
        .unwrap()
        .unwrap();
    storage
        .organizations()
        .update_organization(&loaded)
        .await
        .unwrap();
    assert!(read(org.id).await);

    assert!(storage
        .organizations()
        .set_mfa_required(org.id, false)
        .await
        .unwrap());
    assert!(!read(org.id).await);

    // Unknown organization reports false rather than succeeding silently.
    assert!(!storage
        .organizations()
        .set_mfa_required(Uuid::new_v4(), true)
        .await
        .unwrap());

    let _ = sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(org.id)
        .execute(&pool)
        .await;
    let _ = sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(owner)
        .execute(&pool)
        .await;
}

async fn orgs_get(storage: &Storage, id: Uuid) -> bool {
    storage
        .organizations()
        .get_organization(id)
        .await
        .unwrap()
        .unwrap()
        .is_mfa_required
}
