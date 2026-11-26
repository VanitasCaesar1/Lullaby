//! DB-backed: deleting a user must not fail on the tables that point at `users(id)`
//! (migration 059). Before it, `impersonation_sessions` (and four more tables) refused the
//! delete and `DELETE /admin/users/:id` answered 500.
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a database whose name starts with
//! `lullaby_test_`; otherwise each test is a no-op.

mod support;

use chrono::{Duration, Utc};
use lullaby_common::{ImpersonationLog, User};
use lullaby_storage::Storage;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use support::test_url;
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

async fn user(storage: &Storage) -> User {
    let user = User::new(
        format!("fk-{}@example.invalid", Uuid::new_v4()),
        String::new(),
    );
    storage.users().create(&user).await.unwrap();
    user
}

async fn impersonate(storage: &Storage, admin: Uuid, target: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    storage
        .lockout()
        .create_impersonation_session(&ImpersonationLog {
            id,
            admin_id: admin,
            target_user_id: target,
            reason: Some("support ticket investigation".to_string()),
            started_at: Utc::now(),
            expires_at: Utc::now() + Duration::minutes(30),
            ip_address: Some("203.0.113.7".to_string()),
            user_agent: Some("test".to_string()),
            ended_at: None,
            end_reason: None,
            access_token_jti: Some(Uuid::new_v4()),
        })
        .await
        .unwrap();
    id
}

/// (impersonator, target, ended, end_reason) of one session row.
async fn session_row(pool: &PgPool, id: Uuid) -> (Uuid, Uuid, bool, Option<String>) {
    sqlx::query_as(
        "SELECT impersonator_id, target_user_id, ended_at IS NOT NULL, end_reason \
         FROM impersonation_sessions WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn deleting_an_impersonated_user_or_an_impersonator_keeps_the_history_and_ends_the_session() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let admin = user(&storage).await;
    let target = user(&storage).await;
    let other = user(&storage).await;
    let open = impersonate(&storage, admin.id, target.id).await;
    let closed = impersonate(&storage, admin.id, other.id).await;
    storage
        .lockout()
        .end_impersonation_session(closed, "manual")
        .await
        .unwrap();

    // The target goes: used to fail on the foreign key.
    storage.users().delete(target.id).await.unwrap();
    let (who, whom, ended, reason) = session_row(&pool, open).await;
    assert_eq!(
        (who, whom),
        (admin.id, target.id),
        "who impersonated whom stays"
    );
    assert!(ended, "an open session ends with the account");
    assert_eq!(reason.as_deref(), Some("account_deleted"));

    // The impersonator goes: the other session stays as it was (already ended: reason kept).
    storage.users().delete(admin.id).await.unwrap();
    let (who, whom, ended, reason) = session_row(&pool, closed).await;
    assert_eq!((who, whom), (admin.id, other.id));
    assert!(ended);
    assert_eq!(reason.as_deref(), Some("manual"));

    // The console list still shows both, with no email for the deleted accounts.
    let list = storage
        .lockout()
        .get_impersonation_logs_with_emails(500)
        .await
        .unwrap();
    let row = list.iter().find(|r| r.log.id == open).unwrap();
    assert_eq!(row.admin_email, None);
    assert_eq!(row.target_email, None);
    sqlx::query("DELETE FROM impersonation_sessions WHERE id = ANY($1)")
        .bind(vec![open, closed])
        .execute(&pool)
        .await
        .unwrap();
    storage.users().delete(other.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn every_other_table_that_pointed_at_the_user_follows_its_rule() {
    let Some(url) = test_url() else { return };
    let (storage, pool) = connect(&url).await;
    let person = user(&storage).await;
    let contact = user(&storage).await;
    let survivor = user(&storage).await;

    // Rows of the person: credential and recovery history go with them.
    sqlx::query("INSERT INTO credential_changes (user_id, change_type) VALUES ($1, 'added')")
        .bind(person.id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO recovery_attempts (user_id, method) VALUES ($1, 'contact')")
        .bind(person.id)
        .execute(&pool)
        .await
        .unwrap();
    // The person's recovery contact is another account; deleting that account keeps the row.
    sqlx::query(
        "INSERT INTO recovery_contacts (user_id, contact_user_id, contact_phone, contact_name, \
         relationship) VALUES ($1, $2, '+911234567890', 'Contact', 'friend')",
    )
    .bind(person.id)
    .bind(contact.id)
    .execute(&pool)
    .await
    .unwrap();
    // Merge bookkeeping that points at the survivor.
    let donor = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO account_merges (survivor_id, donor_id, initiated_by, donor_snapshot) \
         VALUES ($1, $2, 'admin', '{}'::jsonb)",
    )
    .bind(survivor.id)
    .bind(donor)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO identity_redirects (old_id, new_id, expires_at) \
         VALUES ($1, $2, NOW() + INTERVAL '1 day')",
    )
    .bind(donor)
    .bind(survivor.id)
    .execute(&pool)
    .await
    .unwrap();

    storage.users().delete(contact.id).await.unwrap();
    let contact_ref: (Option<Uuid>,) =
        sqlx::query_as("SELECT contact_user_id FROM recovery_contacts WHERE user_id = $1")
            .bind(person.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(contact_ref.0, None, "the owner's contact row stays");

    storage.users().delete(survivor.id).await.unwrap();
    let merges: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM account_merges WHERE donor_id = $1")
        .bind(donor)
        .fetch_one(&pool)
        .await
        .unwrap();
    let redirects: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM identity_redirects WHERE old_id = $1")
            .bind(donor)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((merges.0, redirects.0), (0, 0));

    storage.users().delete(person.id).await.unwrap();
    for table in [
        "credential_changes",
        "recovery_attempts",
        "recovery_contacts",
    ] {
        let left: (i64,) =
            sqlx::query_as(&format!("SELECT COUNT(*) FROM {table} WHERE user_id = $1"))
                .bind(person.id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(left.0, 0, "{table}");
    }
}
