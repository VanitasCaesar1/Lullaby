//! DB-backed tests for `TokenStore` revocation: `revoke_all_for_user`, `is_revoked` and
//! `record_revoked`.
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a database whose name starts with
//! `lullaby_test_`; otherwise each test is a no-op.
//!
//! Each test uses its own unique `*@example.invalid` users and token hashes, and removes
//! its rows at the end, so the tests can run in parallel.

mod support;

use chrono::{Duration, Utc};
use lullaby_common::{TokenInfo, TokenType};
use lullaby_storage::Storage;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use uuid::Uuid;

async fn insert_user(pool: &PgPool, user_id: Uuid) {
    sqlx::query("INSERT INTO users(id,email,status) VALUES($1,$2,'active')")
        .bind(user_id)
        .bind(format!("tokens-rev-{user_id}@example.invalid"))
        .execute(pool)
        .await
        .unwrap();
}

/// Delete the test users' tokens and users. `tokens` has no foreign key to `users`,
/// so the tokens are removed explicitly.
async fn cleanup(pool: PgPool, user_ids: &[Uuid]) {
    let _ = sqlx::query("DELETE FROM tokens WHERE user_id = ANY($1)")
        .bind(user_ids)
        .execute(&pool)
        .await;
    let _ = sqlx::query("DELETE FROM users WHERE id = ANY($1)")
        .bind(user_ids)
        .execute(&pool)
        .await;
    pool.close().await;
}

async fn live_count(pool: &PgPool, user_id: Uuid) -> i64 {
    sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM tokens WHERE user_id = $1 AND revoked = FALSE",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .unwrap()
}

fn token(user_id: Uuid, hash: String) -> TokenInfo {
    TokenInfo {
        token_hash: hash,
        token_type: TokenType::Access,
        client_id: "example-web".to_string(),
        user_id,
        scopes: vec!["openid".to_string()],
        created_at: Utc::now(),
        expires_at: Utc::now() + Duration::hours(1),
        revoked: false,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoke_all_for_user_revokes_only_that_users_tokens() {
    let Some(url) = support::test_url() else {
        return;
    };

    // Connecting through Storage runs the migrations.
    let storage = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();
    let tokens = storage.tokens();

    let user = Uuid::new_v4();
    let other = Uuid::new_v4();
    insert_user(&pool, user).await;
    insert_user(&pool, other).await;

    let mine: Vec<TokenInfo> = (0..3)
        .map(|_| token(user, format!("tok-rev-{}", Uuid::new_v4())))
        .collect();
    for info in &mine {
        tokens.create(info).await.unwrap();
    }
    let theirs = token(other, format!("tok-rev-{}", Uuid::new_v4()));
    tokens.create(&theirs).await.unwrap();

    let revoked = tokens.revoke_all_for_user(user).await.unwrap();
    assert_eq!(revoked, 3, "all three of the user's tokens are revoked");
    assert_eq!(live_count(&pool, user).await, 0);

    for info in &mine {
        let row = tokens.get(&info.token_hash).await.unwrap().unwrap();
        assert!(row.revoked, "{} must be revoked", info.token_hash);
    }
    let untouched = tokens.get(&theirs.token_hash).await.unwrap().unwrap();
    assert!(
        !untouched.revoked,
        "the other user's token must be untouched"
    );
    assert_eq!(live_count(&pool, other).await, 1);

    // Nothing live is left, so a second call changes no rows.
    assert_eq!(tokens.revoke_all_for_user(user).await.unwrap(), 0);

    cleanup(pool, &[user, other]).await;
}

/// `get_by_user` returns only the newest 100 rows. Here the newest 100 are already
/// revoked and the live tokens are older, so a bulk revoke that reads through that
/// cap would leave them alive.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoke_all_for_user_is_not_capped_at_100_rows() {
    let Some(url) = support::test_url() else {
        return;
    };

    let storage = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();

    let user = Uuid::new_v4();
    insert_user(&pool, user).await;
    let marker = format!("tok-cap-{user}");

    // 100 newer tokens that are already revoked.
    sqlx::query(
        "INSERT INTO tokens (token_hash, token_type, client_id, user_id, scopes, created_at, expires_at, revoked) \
         SELECT $1::text || 'r' || i::text, 'access', 'example-web', $2, '[]'::jsonb, NOW(), NOW() + INTERVAL '1 hour', TRUE \
         FROM generate_series(1, 100) AS i",
    )
    .bind(&marker)
    .bind(user)
    .execute(&pool)
    .await
    .unwrap();
    // 5 older tokens that are still live.
    sqlx::query(
        "INSERT INTO tokens (token_hash, token_type, client_id, user_id, scopes, created_at, expires_at, revoked) \
         SELECT $1::text || 'l' || i::text, 'access', 'example-web', $2, '[]'::jsonb, NOW() - INTERVAL '1 day', NOW() + INTERVAL '1 hour', FALSE \
         FROM generate_series(1, 5) AS i",
    )
    .bind(&marker)
    .bind(user)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(live_count(&pool, user).await, 5);

    let revoked = storage.tokens().revoke_all_for_user(user).await.unwrap();
    assert_eq!(
        revoked, 5,
        "the five live tokens beyond the first 100 are revoked"
    );
    assert_eq!(live_count(&pool, user).await, 0);

    cleanup(pool, &[user]).await;
}

/// `is_revoked` is false for a token with no record and for a live record, true once the record
/// is revoked; `record_revoked` inserts a revoked record for a token that had none, revokes a
/// live one, and changes nothing the second time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn is_revoked_reads_the_record_and_record_revoked_writes_one() {
    let Some(url) = support::test_url() else {
        return;
    };

    let storage = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();
    let tokens = storage.tokens();
    let user = Uuid::new_v4();
    insert_user(&pool, user).await;

    // No record: not revoked. Recording it revoked inserts a revoked row.
    let unrecorded = token(user, format!("tok-isrev-{}", Uuid::new_v4()));
    assert!(!tokens.is_revoked(&unrecorded.token_hash).await.unwrap());
    assert!(tokens.record_revoked(&unrecorded).await.unwrap());
    assert!(tokens.is_revoked(&unrecorded.token_hash).await.unwrap());
    let row = tokens.get(&unrecorded.token_hash).await.unwrap().unwrap();
    assert!(row.revoked && row.token_type == TokenType::Access);
    assert!(!tokens.record_revoked(&unrecorded).await.unwrap());

    // A live record: not revoked until `record_revoked` (or `revoke`) marks it.
    let recorded = token(user, format!("tok-isrev-{}", Uuid::new_v4()));
    tokens.create(&recorded).await.unwrap();
    assert!(!tokens.is_revoked(&recorded.token_hash).await.unwrap());
    assert!(tokens.record_revoked(&recorded).await.unwrap());
    assert!(tokens.is_revoked(&recorded.token_hash).await.unwrap());
    assert!(!tokens.revoke(&recorded.token_hash).await.unwrap());

    cleanup(pool, &[user]).await;
}
