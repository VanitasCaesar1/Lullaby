//! DB-backed tests for the `password_resets` table (migration 045) and the reset methods of
//! `VerificationStore`: only a hash of the emailed token is stored.
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a database whose name starts with
//! `lullaby_test_`; otherwise each test is a no-op.

mod support;

use lullaby_common::PasswordResetToken;
use lullaby_storage::Storage;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use support::test_url;
use uuid::Uuid;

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

#[tokio::test]
async fn the_emailed_token_is_not_stored_and_still_works_once() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let user_id = Uuid::new_v4();
    let reset = PasswordResetToken::new(user_id, &format!("reset-{user_id}@example.invalid"));
    let verification = storage.verification();
    verification.create_password_reset(&reset).await.unwrap();

    // Nothing in the row is the token a reader of the database could use.
    let row: serde_json::Value =
        sqlx::query_scalar("SELECT to_jsonb(p) FROM password_resets p WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    let values = row.as_object().unwrap();
    assert!(
        values
            .values()
            .all(|v| v.as_str() != Some(reset.token.as_str())),
        "the reset token is stored as it was emailed: {row}"
    );

    let found = verification
        .get_password_reset(&reset.token)
        .await
        .unwrap()
        .expect("found by the emailed token");
    assert_eq!(found.user_id, user_id);
    assert!(verification
        .get_password_reset("not-the-token")
        .await
        .unwrap()
        .is_none());

    let used = verification
        .use_password_reset(&reset.token)
        .await
        .unwrap()
        .expect("claimed once");
    assert_eq!(used.user_id, user_id);
    assert!(verification
        .use_password_reset(&reset.token)
        .await
        .unwrap()
        .is_none());

    sqlx::query("DELETE FROM password_resets WHERE user_id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();
}
