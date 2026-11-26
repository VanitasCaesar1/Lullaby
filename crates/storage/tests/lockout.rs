//! DB-backed: `LockoutStore::record_failure` is one atomic statement and failures decay
//! (Wave 6, item 2; decisions D2 and D3).
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a database whose name starts with
//! `lullaby_test_`; otherwise each test is a no-op (and fails under `LULLABY_REQUIRE_DB=1`).
//! Each test makes its own user and deletes it (the lockout row goes with it).

mod support;

use chrono::{DateTime, Duration, Utc};
use lullaby_common::{AccountLockout, User};
use lullaby_storage::Storage;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use support::test_url;
use uuid::Uuid;

const MAX: u32 = 5;

async fn connect(url: &str) -> (Storage, PgPool) {
    let storage = Storage::connect(url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(url)
        .await
        .unwrap();
    (storage, pool)
}

async fn make_user(storage: &Storage) -> Uuid {
    let user = User::new(
        format!("lockout-{}@example.invalid", Uuid::new_v4()),
        String::new(),
    );
    storage.users().create(&user).await.unwrap();
    user.id
}

/// Writes the lockout row as it would stand after earlier failures.
async fn seed(
    pool: &PgPool,
    user: Uuid,
    count: i32,
    consecutive: i32,
    last_failed: DateTime<Utc>,
    last_lockout: Option<DateTime<Utc>>,
) {
    sqlx::query(
        "INSERT INTO account_lockouts \
         (user_id, total_failed_attempts, consecutive_lockouts, last_failed_at, last_lockout_at) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(user)
    .bind(count)
    .bind(consecutive)
    .bind(last_failed)
    .bind(last_lockout)
    .execute(pool)
    .await
    .unwrap();
}

async fn row(storage: &Storage, user: Uuid) -> AccountLockout {
    storage.lockout().get(user).await.unwrap().unwrap()
}

#[tokio::test]
async fn failures_older_than_24h_restart_the_whole_row() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let user = make_user(&storage).await;
    let old = Utc::now() - Duration::hours(25);
    seed(&pool, user, 7, 1, old, Some(old)).await;

    storage.lockout().record_failure(user, MAX).await.unwrap();

    let after = row(&storage, user).await;
    assert_eq!(after.total_failed_attempts, 1, "count restarts");
    assert_eq!(after.consecutive_lockouts, 0, "level restarts");
    assert!(after.last_lockout_at.is_none(), "old lockout time cleared");
    assert!(
        !after.is_locked(),
        "a person quiet for a day is not locked by one new failure"
    );
    storage.users().delete(user).await.unwrap();
}

#[tokio::test]
async fn failures_23h_old_keep_counting() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let user = make_user(&storage).await;
    let recent = Utc::now() - Duration::hours(23);
    seed(&pool, user, 7, 1, recent, Some(recent)).await;

    storage.lockout().record_failure(user, MAX).await.unwrap();

    let after = row(&storage, user).await;
    assert_eq!(after.total_failed_attempts, 8);
    assert_eq!(after.consecutive_lockouts, 1, "8 is not a multiple of 5");
    let kept = after.last_lockout_at.expect("last lockout time kept");
    assert!((kept - recent).num_seconds().abs() < 2);
    storage.users().delete(user).await.unwrap();
}

#[tokio::test]
async fn crossing_a_multiple_starts_the_next_level_and_reports_it() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let user = make_user(&storage).await;
    let recent = Utc::now() - Duration::hours(1);
    seed(&pool, user, 9, 1, recent, Some(recent)).await;

    let out = storage.lockout().record_failure(user, MAX).await.unwrap();

    let after = row(&storage, user).await;
    assert_eq!(after.total_failed_attempts, 10);
    assert_eq!(after.consecutive_lockouts, 2);
    let at = after.last_lockout_at.expect("lockout time set");
    assert!((Utc::now() - at).num_seconds().abs() < 5, "set to now");
    assert!(out.began_lockout, "the 10th failure begins a lockout");
    assert_eq!(out.lockout.consecutive_lockouts, 2);
    storage.users().delete(user).await.unwrap();
}

#[tokio::test]
async fn a_first_failure_creates_the_row_without_a_lockout() {
    let Some(url) = test_url() else { return };
    let (storage, _pool) = connect(&url).await;
    let user = make_user(&storage).await;

    let out = storage.lockout().record_failure(user, MAX).await.unwrap();

    assert_eq!(out.lockout.total_failed_attempts, 1);
    assert_eq!(out.lockout.consecutive_lockouts, 0);
    assert!(!out.began_lockout);
    storage.users().delete(user).await.unwrap();
}

#[tokio::test]
async fn zero_max_attempts_never_locks_and_does_not_divide_by_zero() {
    let Some(url) = test_url() else { return };
    let (storage, _pool) = connect(&url).await;
    let user = make_user(&storage).await;

    for _ in 0..3 {
        let out = storage.lockout().record_failure(user, 0).await.unwrap();
        assert!(!out.began_lockout);
    }
    let after = row(&storage, user).await;
    assert_eq!(after.total_failed_attempts, 3);
    assert_eq!(after.consecutive_lockouts, 0);
    storage.users().delete(user).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_failures_count_all_and_level_matches() {
    let Some(url) = test_url() else { return };
    let (storage, _pool) = connect(&url).await;
    let user = make_user(&storage).await;

    let tasks: Vec<_> = (0..20)
        .map(|_| {
            let lockout = storage.lockout();
            tokio::spawn(async move { lockout.record_failure(user, MAX).await.unwrap() })
        })
        .collect();
    let mut began = 0;
    for task in tasks {
        if task.await.unwrap().began_lockout {
            began += 1;
        }
    }

    let after = row(&storage, user).await;
    assert_eq!(after.total_failed_attempts, 20);
    assert_eq!(after.consecutive_lockouts, 4, "levels at 5, 10, 15 and 20");
    assert_eq!(
        began, 4,
        "exactly the failures 5, 10, 15, 20 report a lockout"
    );
    assert!(after.last_lockout_at.is_some());
    storage.users().delete(user).await.unwrap();
}
