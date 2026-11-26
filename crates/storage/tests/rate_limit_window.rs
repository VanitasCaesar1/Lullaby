//! DB-backed: the attempt window of `AuditStore::check_email_rate_limit` (`check_rate_limit`)
//! allows exactly `max_attempts` per window and keeps only the newest `max_attempts` timestamps,
//! so a caller that keeps guessing cannot grow the row without bound (review N5, 3 Nov 2026).
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a database whose name starts with
//! `lullaby_test_`; otherwise the test is a no-op.

mod support;

use lullaby_storage::Storage;
use support::test_url;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_window_keeps_only_the_newest_max_attempts_timestamps() {
    let Some(url) = test_url() else { return };
    let storage = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    let email = format!("window-{}@example.invalid", uuid::Uuid::new_v4());
    let audit = storage.audit();

    let mut allowed = 0;
    for _ in 0..40 {
        let (ok, _) = audit.check_email_rate_limit(&email, 300, 5).await.unwrap();
        if ok {
            allowed += 1;
        }
    }
    assert_eq!(allowed, 5, "exactly max_attempts get through");

    let key = format!("rate_limit:email:{}", email.to_lowercase());
    let value: String = sqlx::query_scalar("SELECT value FROM temp_data WHERE key = $1")
        .bind(&key)
        .fetch_one(&pool)
        .await
        .unwrap();
    let stamps: Vec<i64> = serde_json::from_str(&value).unwrap();
    assert_eq!(
        stamps.len(),
        5,
        "35 refused attempts did not pile up: {value}"
    );
    assert!(stamps.windows(2).all(|w| w[0] <= w[1]), "oldest first");

    // Still refused while the window is full.
    let (ok, _) = audit.check_email_rate_limit(&email, 300, 5).await.unwrap();
    assert!(!ok);
    sqlx::query("DELETE FROM temp_data WHERE key = $1")
        .bind(&key)
        .execute(&pool)
        .await
        .unwrap();
}
