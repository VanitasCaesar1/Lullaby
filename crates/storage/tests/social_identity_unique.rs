//! DB-backed tests for migration 041: an account holds at most one Google and one Apple
//! identity, `SocialStore::create` reports which unique index refused a link, two links racing
//! for one account settle to exactly one, and the migration's clean-up keeps the earliest
//! duplicate.
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a database whose name starts with
//! `lullaby_test_`; otherwise each test is a no-op.

mod support;

use std::sync::Arc;
use support::test_url;

use chrono::{Duration, Utc};
use lullaby_common::{SocialAccount, SocialProvider, User};
use lullaby_storage::{CreateLink, Storage};
use sqlx::postgres::PgPoolOptions;
use tokio::sync::Barrier;
use uuid::Uuid;

async fn connect(url: &str) -> Storage {
    Storage::connect(url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap()
}

async fn user(storage: &Storage) -> User {
    let user = User::new(
        format!("social-unique-{}@example.invalid", Uuid::new_v4()),
        String::new(),
    );
    storage.users().create(&user).await.unwrap();
    user
}

fn link(user: &User, provider: SocialProvider, sub: &str) -> SocialAccount {
    let now = Utc::now();
    SocialAccount {
        id: Uuid::new_v4(),
        user_id: user.id,
        provider,
        provider_user_id: sub.to_string(),
        email: None,
        name: None,
        avatar_url: None,
        raw_claims: serde_json::json!({}),
        created_at: now,
        updated_at: now,
    }
}

fn sub() -> String {
    format!("sub-{}", Uuid::new_v4().simple())
}

async fn cleanup(storage: &Storage, users: &[&User]) {
    for u in users {
        let _ = storage.users().delete(u.id).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_index_refuses_a_second_identity_per_provider() {
    let Some(url) = test_url() else { return };
    let storage = connect(&url).await;
    let (a, b) = (user(&storage).await, user(&storage).await);
    let social = storage.social();
    let (first, other) = (sub(), sub());

    assert_eq!(
        social
            .create(&link(&a, SocialProvider::Google, &first))
            .await
            .unwrap(),
        CreateLink::Created
    );
    // Same account, same provider, another identity: the new index.
    assert_eq!(
        social
            .create(&link(&a, SocialProvider::Google, &other))
            .await
            .unwrap(),
        CreateLink::ProviderAlreadyLinked
    );
    // The same identity for another account: the old index.
    assert_eq!(
        social
            .create(&link(&b, SocialProvider::Google, &first))
            .await
            .unwrap(),
        CreateLink::IdentityTaken
    );
    // Another provider on the same account is fine, and so is the same sub text elsewhere.
    assert_eq!(
        social
            .create(&link(&a, SocialProvider::Apple, &first))
            .await
            .unwrap(),
        CreateLink::Created
    );
    assert_eq!(social.list_by_user(a.id).await.unwrap().len(), 2);
    assert_eq!(social.list_by_user(b.id).await.unwrap().len(), 0);

    // Unlinking frees the slot.
    assert!(social.delete(a.id, SocialProvider::Google).await.unwrap());
    assert_eq!(
        social
            .create(&link(&a, SocialProvider::Google, &other))
            .await
            .unwrap(),
        CreateLink::Created
    );
    cleanup(&storage, &[&a, &b]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upstream_providers_are_not_held_to_one_per_account() {
    // The index is partial: other providers keep the table's old rules (their insert is
    // `ON CONFLICT (provider, provider_user_id)` and would error on a second index).
    let Some(url) = test_url() else { return };
    let storage = connect(&url).await;
    let a = user(&storage).await;
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();
    for _ in 0..2 {
        sqlx::query(
            "INSERT INTO social_accounts (id, user_id, provider, provider_user_id) \
             VALUES ($1, $2, 'microsoft', $3)",
        )
        .bind(Uuid::new_v4())
        .bind(a.id)
        .bind(sub())
        .execute(&pool)
        .await
        .unwrap();
    }
    cleanup(&storage, &[&a]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn links_racing_for_one_account_settle_to_exactly_one() {
    let Some(url) = test_url() else { return };
    let storage = Arc::new(connect(&url).await);
    let a = user(&storage).await;
    let racers = 8;
    let barrier = Arc::new(Barrier::new(racers));
    let mut tasks = Vec::new();
    for _ in 0..racers {
        let (storage, barrier) = (Arc::clone(&storage), Arc::clone(&barrier));
        let account = link(&a, SocialProvider::Google, &sub());
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            storage.social().create(&account).await.unwrap()
        }));
    }
    let mut outcomes = Vec::new();
    for t in tasks {
        outcomes.push(t.await.unwrap());
    }
    let created = outcomes
        .iter()
        .filter(|o| **o == CreateLink::Created)
        .count();
    let refused = outcomes
        .iter()
        .filter(|o| **o == CreateLink::ProviderAlreadyLinked)
        .count();
    assert_eq!((created, refused), (1, racers - 1), "{outcomes:?}");
    assert_eq!(storage.social().list_by_user(a.id).await.unwrap().len(), 1);
    cleanup(&storage, &[&a]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_migration_cleanup_keeps_the_earliest_duplicate() {
    // The clean-up statement of 039, run on a scratch table that has the columns but no unique
    // indexes, so duplicates can exist.
    let Some(url) = test_url() else { return };
    let _ = connect(&url).await; // migrations
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    let migration = include_str!("../../../migrations/041_social_identity_unique.sql");
    let cleanup_sql = migration
        .split("CREATE UNIQUE INDEX")
        .next()
        .unwrap()
        .lines()
        .filter(|l| !l.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n")
        .replace("social_accounts", "sa_039");
    assert!(cleanup_sql.contains("DELETE FROM sa_039"), "{cleanup_sql}");

    let mut conn = pool.acquire().await.unwrap();
    sqlx::query(
        "CREATE TEMP TABLE sa_039 (id UUID PRIMARY KEY, user_id UUID NOT NULL, \
         provider TEXT NOT NULL, provider_user_id TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL)",
    )
    .execute(&mut *conn)
    .await
    .unwrap();
    let now = Utc::now();
    let (u1, u2) = (Uuid::new_v4(), Uuid::new_v4());
    // Ids are chosen so that the earliest row does not sort first by id; where rows tie on
    // created_at the lower id wins.
    let rows = [
        (u1, "google", 10, "00000000-0000-0000-0000-0000000000f1"), // earliest: kept
        (u1, "google", 5, "00000000-0000-0000-0000-0000000000a1"),  // later: deleted
        (u1, "google", 5, "00000000-0000-0000-0000-0000000000a2"),  // later, tie: deleted
        (u1, "apple", 1, "00000000-0000-0000-0000-0000000000b1"),   // other provider: kept
        (u2, "google", 1, "00000000-0000-0000-0000-0000000000c1"),  // other user: kept
        (u2, "apple", 4, "00000000-0000-0000-0000-0000000000e2"),   // tie on created_at: deleted
        (u2, "apple", 4, "00000000-0000-0000-0000-0000000000e1"),   // tie, lower id: kept
        (u2, "microsoft", 3, "00000000-0000-0000-0000-0000000000d1"), // not covered: kept
        (u2, "microsoft", 2, "00000000-0000-0000-0000-0000000000d2"), // not covered: kept
    ];
    for (user_id, provider, age, id) in rows {
        sqlx::query("INSERT INTO sa_039 VALUES ($1, $2, $3, $4, $5)")
            .bind(Uuid::parse_str(id).unwrap())
            .bind(user_id)
            .bind(provider)
            .bind(sub())
            .bind(now - Duration::hours(age))
            .execute(&mut *conn)
            .await
            .unwrap();
    }
    sqlx::query(&cleanup_sql).execute(&mut *conn).await.unwrap();
    let kept: Vec<(String,)> = sqlx::query_as("SELECT id::text FROM sa_039 ORDER BY id")
        .fetch_all(&mut *conn)
        .await
        .unwrap();
    let kept: Vec<&str> = kept.iter().map(|(id,)| id.as_str()).collect();
    assert_eq!(
        kept,
        [
            "00000000-0000-0000-0000-0000000000b1",
            "00000000-0000-0000-0000-0000000000c1",
            "00000000-0000-0000-0000-0000000000d1",
            "00000000-0000-0000-0000-0000000000d2",
            "00000000-0000-0000-0000-0000000000e1",
            "00000000-0000-0000-0000-0000000000f1",
        ]
    );
}
