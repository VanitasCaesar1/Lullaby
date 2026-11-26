//! DB-backed tests for migration 077 (`login_attempts.device_key`).
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a database whose name starts with
//! `lullaby_test_`; otherwise each test is a no-op. Each test uses a fresh random user id.

mod support;

use lullaby_common::LoginAttempt;
use lullaby_storage::Storage;
use sqlx::postgres::PgPoolOptions;
use support::test_url;
use uuid::Uuid;

#[tokio::test]
async fn a_login_attempt_keeps_its_device_key_and_the_old_shape_has_none() {
    let Some(url) = test_url() else { return };
    let storage = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();
    let audit = storage.audit();
    let user = Uuid::new_v4();
    let key = format!("{:016x}", user.as_u128() as u64);

    let with_key = LoginAttempt::success(user, "devkey@example.invalid", "203.0.113.9", "ua")
        .with_device_key(Some(key.clone()));
    let without = LoginAttempt::success(user, "devkey@example.invalid", "203.0.113.9", "ua");
    audit.record_login(&with_key).await.unwrap();
    audit.record_login(&without).await.unwrap();

    let stored: Vec<(Uuid, Option<String>)> =
        sqlx::query_as("SELECT id, device_key FROM login_attempts WHERE user_id = $1")
            .bind(user)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(stored.len(), 2);
    for (id, stored_key) in stored {
        if id == with_key.id {
            assert_eq!(stored_key.as_deref(), Some(key.as_str()));
        } else {
            assert_eq!(
                stored_key, None,
                "an attempt with no fingerprint has no key"
            );
        }
    }

    // The history read still works with the extra column (it selects the table's columns).
    let history = audit.get_user_login_history(user, 10).await.unwrap();
    assert_eq!(history.len(), 2);

    // The partial index the operator lookup uses exists.
    let indexed: Option<String> = sqlx::query_scalar(
        "SELECT indexdef FROM pg_indexes WHERE indexname = 'idx_login_attempts_device_key'",
    )
    .fetch_optional(&pool)
    .await
    .unwrap();
    let def = indexed.expect("idx_login_attempts_device_key exists");
    assert!(def.contains("device_key IS NOT NULL"), "{def}");

    sqlx::query("DELETE FROM login_attempts WHERE user_id = $1")
        .bind(user)
        .execute(&pool)
        .await
        .unwrap();
}
