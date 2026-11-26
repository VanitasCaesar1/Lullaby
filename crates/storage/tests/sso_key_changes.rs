//! DB-backed tests for migration 075's one spelling of an OIDC issuer in a link key (enterprise SSO
//! design, Phase B, commit B4): keys of `oidc|<issuer>/|<client>` lose the trailing `/`, and a link
//! that would then duplicate another of the organization (same subject, or same account) is
//! deleted. The test runs the migration's `DO` block again over fresh rows.
//!
//! Skipped (each test returns at once) unless `LULLABY_TEST_DATABASE_URL` points at a database
//! whose name starts with `lullaby_test_`; with `LULLABY_REQUIRE_DB=1` a missing database fails.

mod support;

use chrono::{Duration, Utc};
use lullaby_common::{Organization, User};
use lullaby_storage::{LinkedVia, SsoLink, Storage};
use sqlx::PgPool;
use uuid::Uuid;

const MIGRATION: &str = include_str!("../../../migrations/075_sso_key_changes.sql");

/// The data part of migration 075: its `DO` block.
fn rewrite_block() -> &'static str {
    &MIGRATION[MIGRATION.find("DO $$").expect("the DO block")..]
}

#[tokio::test(flavor = "multi_thread")]
async fn slashed_issuer_keys_are_rewritten_and_their_duplicates_dropped() {
    let Some(url) = support::test_url() else {
        return;
    };
    let storage = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let pool = PgPool::connect(&url).await.unwrap();
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(format!("Keys {tag}"), format!("keys-{tag}"), Uuid::new_v4());
    storage
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();
    let mut users = Vec::new();
    for _ in 0..3 {
        let user = User::new(
            format!("key-{}@example.invalid", Uuid::new_v4().simple()),
            String::new(),
        );
        storage.users().create(&user).await.unwrap();
        users.push(user);
    }
    let issuer = format!("https://idp-{tag}.example.test");
    let stripped = format!("oidc|{issuer}|client");
    let slashed = format!("oidc|{issuer}/|client");
    let doubled = format!("oidc|{issuer}//|client");
    let at = Utc::now() - Duration::hours(1);
    let rows = [
        // Already under the stripped key.
        (&users[0], stripped.as_str(), "sub-a", at),
        // The same subject under the slashed key: the older spelling of an existing link.
        (&users[1], slashed.as_str(), "sub-a", at),
        // Only under the slashed key: rewritten.
        (&users[2], slashed.as_str(), "sub-c", at),
        // The same account under a doubled slash, linked later: dropped for the one above.
        (
            &users[2],
            doubled.as_str(),
            "sub-d",
            at + Duration::minutes(5),
        ),
    ];
    let mut tx = storage.begin().await.unwrap();
    for (user, key, subject, linked_at) in rows {
        storage
            .sso_links()
            .insert_in(
                &mut tx,
                &SsoLink {
                    organization_id: org.id,
                    idp_key: key.to_string(),
                    subject: subject.to_string(),
                    name_id_format: None,
                    user_id: user.id,
                    linked_at,
                    linked_via: LinkedVia::Provisioned,
                },
            )
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();

    sqlx::query(rewrite_block()).execute(&pool).await.unwrap();

    let mut left: Vec<(String, String, Uuid)> = sqlx::query_as(
        "SELECT idp_key, subject, user_id FROM sso_links WHERE organization_id = $1",
    )
    .bind(org.id)
    .fetch_all(&pool)
    .await
    .unwrap();
    left.sort();
    assert_eq!(
        left,
        vec![
            (stripped.clone(), "sub-a".to_string(), users[0].id),
            (stripped.clone(), "sub-c".to_string(), users[2].id),
        ]
    );

    // Running it again changes nothing.
    sqlx::query(rewrite_block()).execute(&pool).await.unwrap();
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sso_links WHERE organization_id = $1")
            .bind(org.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 2);

    let _ = storage.organizations().delete_organization(org.id).await;
    for user in users {
        let _ = storage.users().delete(user.id).await;
    }
}
