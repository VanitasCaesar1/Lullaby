//! DB-backed tests for migration 029 (`one_time_tokens`) and `OneTimeTokenStore`.
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a database whose name starts with
//! `lullaby_test_`; otherwise each test is a no-op.
//!
//! Each test uses its own unique `*@example.invalid` address and removes its rows with a
//! cleanup call at the end, so tests can run in parallel.

mod support;

use std::sync::Arc;
use std::time::Duration;
use support::test_url;

use lullaby_storage::{NewOneTimeToken, OneTimeTokenPurpose, Storage};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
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

fn new_token<'a>(email: &'a str, ttl: Duration) -> NewOneTimeToken<'a> {
    NewOneTimeToken {
        email,
        purpose: OneTimeTokenPurpose::SignIn,
        client_id: Some("lullaby-test-client"),
        app_source: Some("web"),
        request_ip: Some("203.0.113.9"),
        ttl,
    }
}

async fn remove(pool: &PgPool, email: &str) {
    sqlx::query("DELETE FROM one_time_tokens WHERE email = $1")
        .bind(email)
        .execute(pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn only_the_hash_is_stored() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let email = format!("ott-hash-{}@example.invalid", Uuid::new_v4());

    let token = storage
        .one_time_tokens()
        .create(new_token(&email, Duration::from_secs(900)))
        .await
        .unwrap();
    assert_eq!(token.len(), 43, "256 bits as unpadded base64url");

    let (hash, ip_hash, purpose): (String, Option<String>, String) = sqlx::query_as(
        "SELECT token_hash, request_ip_hash, purpose FROM one_time_tokens WHERE email = $1",
    )
    .bind(&email)
    .fetch_one(&pool)
    .await
    .unwrap();
    let (expected,): (String,) =
        sqlx::query_as("SELECT encode(sha256(convert_to($1, 'UTF8')), 'hex')")
            .bind(&token)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(hash, expected);
    assert_ne!(hash, token);
    assert_eq!(purpose, "sign_in");
    // The IP is stored only as a hash.
    let ip_hash = ip_hash.unwrap();
    assert_eq!(ip_hash.len(), 64);
    assert!(!ip_hash.contains("203.0.113.9"));

    // The plaintext is nowhere in the row.
    let (found,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM one_time_tokens WHERE email = $1 AND row_to_json(one_time_tokens)::text LIKE '%' || $2 || '%'",
    )
    .bind(&email)
    .bind(&token)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(found, 0);

    remove(&pool, &email).await;
}

#[tokio::test]
async fn consume_returns_the_row_once_and_unknown_tokens_get_none() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = storage.one_time_tokens();
    let email = format!("ott-once-{}@example.invalid", Uuid::new_v4());

    let token = store
        .create(NewOneTimeToken {
            purpose: OneTimeTokenPurpose::SignUp,
            ..new_token(&email, Duration::from_secs(900))
        })
        .await
        .unwrap();

    let row = store.consume(&token).await.unwrap().unwrap();
    assert_eq!(row.email, email);
    assert_eq!(row.purpose, OneTimeTokenPurpose::SignUp);
    assert_eq!(row.client_id.as_deref(), Some("lullaby-test-client"));
    assert_eq!(row.app_source.as_deref(), Some("web"));
    assert!(row.consumed_at.is_some());

    assert!(store.consume(&token).await.unwrap().is_none(), "replay");
    assert!(store.consume("not-a-token").await.unwrap().is_none());

    remove(&pool, &email).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_concurrent_consumers_get_exactly_one_row() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = Arc::new(storage.one_time_tokens());
    let email = format!("ott-race-{}@example.invalid", Uuid::new_v4());
    let token = Arc::new(
        store
            .create(new_token(&email, Duration::from_secs(900)))
            .await
            .unwrap(),
    );

    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let (store, token, barrier) = (store.clone(), token.clone(), barrier.clone());
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            store.consume(&token).await.unwrap()
        }));
    }
    let mut winners = 0;
    for t in tasks {
        if t.await.unwrap().is_some() {
            winners += 1;
        }
    }
    assert_eq!(winners, 1, "exactly one concurrent consume wins");

    remove(&pool, &email).await;
}

#[tokio::test]
async fn expired_tokens_cannot_be_consumed() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = storage.one_time_tokens();
    let email = format!("ott-expired-{}@example.invalid", Uuid::new_v4());

    // A zero TTL expires at creation time.
    let token = store
        .create(new_token(&email, Duration::ZERO))
        .await
        .unwrap();
    assert!(store.consume(&token).await.unwrap().is_none());

    // The row is still there (consumed_at untouched) until cleanup.
    let (consumed,): (Option<chrono::DateTime<chrono::Utc>>,) =
        sqlx::query_as("SELECT consumed_at FROM one_time_tokens WHERE email = $1")
            .bind(&email)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(consumed.is_none());

    remove(&pool, &email).await;
}

#[tokio::test]
async fn recent_count_counts_the_window_per_email() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = storage.one_time_tokens();
    let email = format!("ott-count-{}@example.invalid", Uuid::new_v4());
    let other = format!("ott-count-other-{}@example.invalid", Uuid::new_v4());

    assert_eq!(
        store
            .recent_count(&email, Duration::from_secs(3600))
            .await
            .unwrap(),
        0
    );
    for _ in 0..3 {
        store
            .create(new_token(&email, Duration::from_secs(900)))
            .await
            .unwrap();
    }
    store
        .create(new_token(&other, Duration::from_secs(900)))
        .await
        .unwrap();

    assert_eq!(
        store
            .recent_count(&email, Duration::from_secs(3600))
            .await
            .unwrap(),
        3
    );

    // Age two of the rows out of a one-hour window.
    sqlx::query(
        "UPDATE one_time_tokens SET created_at = NOW() - INTERVAL '2 hours' \
         WHERE id IN (SELECT id FROM one_time_tokens WHERE email = $1 LIMIT 2)",
    )
    .bind(&email)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        store
            .recent_count(&email, Duration::from_secs(3600))
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .recent_count(&email, Duration::from_secs(3 * 3600))
            .await
            .unwrap(),
        3
    );

    remove(&pool, &email).await;
    remove(&pool, &other).await;
}

#[tokio::test]
async fn cleanup_removes_only_tokens_expired_over_a_day_ago() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let store = storage.one_time_tokens();
    let email = format!("ott-clean-{}@example.invalid", Uuid::new_v4());

    for _ in 0..2 {
        store
            .create(new_token(&email, Duration::from_secs(900)))
            .await
            .unwrap();
    }
    sqlx::query(
        "UPDATE one_time_tokens SET expires_at = NOW() - INTERVAL '2 days' \
         WHERE id IN (SELECT id FROM one_time_tokens WHERE email = $1 LIMIT 1)",
    )
    .bind(&email)
    .execute(&pool)
    .await
    .unwrap();

    assert!(store.cleanup_expired().await.unwrap() >= 1);
    let (left,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM one_time_tokens WHERE email = $1")
        .bind(&email)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 1);

    remove(&pool, &email).await;
}
