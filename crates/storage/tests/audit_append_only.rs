//! The audit log is append-only apart from retention (migration 106, TRE-98 D6).
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a `lullaby_test_*` database; otherwise each
//! test is a no-op (and fails when `LULLABY_REQUIRE_DB=1`). `raw` is an ordinary pool, so the
//! trigger applies to it; the cleanup of each test uses maintenance mode.

mod support;

use chrono::{DateTime, Duration, Utc};
use lullaby_common::audit::{key, AuditActor, AuditActorType, AuditEvent, AuditTarget};
use lullaby_storage::Storage;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use uuid::Uuid;

struct Env {
    storage: Storage,
    raw: PgPool,
    /// Every connection in maintenance mode: for cleanup only.
    maintenance: PgPool,
}

async fn setup() -> Option<Env> {
    let url = support::test_url()?;
    // Connecting through Storage runs the migrations.
    let storage = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let raw = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();
    let maintenance = support::audit_maintenance_pool(&url, 2).await;
    Some(Env {
        storage,
        raw,
        maintenance,
    })
}

/// A chained row, written the way the service writes them.
async fn chained_row(env: &Env) -> Uuid {
    let event = AuditEvent::new(key::USER_PROFILE_UPDATED)
        .actor(AuditActor::new(
            AuditActorType::User,
            Uuid::new_v4().to_string(),
        ))
        .target(AuditTarget::new("user", Uuid::new_v4()));
    env.storage.audit().record_event(&event).await.unwrap();
    event.id
}

/// A row with no hash (as before the chain existed), `age` old.
async fn legacy_row(env: &Env, age: Duration, details: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO audit_logs (id, user_id, action, details, timestamp) \
         VALUES ($1, $2, 'login', $3, $4)",
    )
    .bind(id)
    .bind(Uuid::new_v4())
    .bind(details)
    .bind(Utc::now() - age)
    .execute(&env.raw)
    .await
    .unwrap();
    id
}

async fn exists(pool: &PgPool, id: Uuid) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM audit_logs WHERE id = $1)")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn forget(env: &Env, ids: &[Uuid]) {
    sqlx::query("DELETE FROM audit_logs WHERE id = ANY($1)")
        .bind(ids)
        .execute(&env.maintenance)
        .await
        .unwrap();
}

/// The SQLSTATE of a failed statement.
fn code(result: Result<sqlx::postgres::PgQueryResult, sqlx::Error>) -> String {
    match result {
        Err(sqlx::Error::Database(e)) => e.code().map(|c| c.to_string()).unwrap_or_default(),
        Ok(done) => panic!("statement succeeded ({} rows)", done.rows_affected()),
        Err(other) => panic!("not a database error: {other}"),
    }
}

#[tokio::test]
async fn a_recent_row_cannot_be_updated_or_deleted() {
    let Some(env) = setup().await else { return };
    let id = chained_row(&env).await;

    for sql in [
        "UPDATE audit_logs SET details = 'rewritten' WHERE id = $1",
        "UPDATE audit_logs SET key = 'User.Deleted' WHERE id = $1",
        "UPDATE audit_logs SET timestamp = NOW() - INTERVAL '400 days' WHERE id = $1",
        "UPDATE audit_logs SET hash = NULL WHERE id = $1",
        "DELETE FROM audit_logs WHERE id = $1",
    ] {
        let refused = sqlx::query(sql).bind(id).execute(&env.raw).await;
        assert_eq!(code(refused), "23514", "{sql}");
    }
    assert!(exists(&env.raw, id).await);
    let (details, key): (Option<String>, Option<String>) =
        sqlx::query_as("SELECT details, key FROM audit_logs WHERE id = $1")
            .bind(id)
            .fetch_one(&env.raw)
            .await
            .unwrap();
    assert_eq!(details, None, "the row is as it was written");
    assert_eq!(key.as_deref(), Some(key::USER_PROFILE_UPDATED));

    // Maintenance mode lifts the guard for the session that sets it, and only for it.
    let mut tx = env.raw.begin().await.unwrap();
    sqlx::query("SET LOCAL lullaby.audit_maintenance = 'on'")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE audit_logs SET details = 'fixed by a reviewed script' WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let again = sqlx::query("DELETE FROM audit_logs WHERE id = $1")
        .bind(id)
        .execute(&env.raw)
        .await;
    assert_eq!(
        code(again),
        "23514",
        "the setting ended with its transaction"
    );
    forget(&env, &[id]).await;
    assert!(!exists(&env.raw, id).await, "maintenance mode may delete");
}

#[tokio::test]
async fn only_a_row_past_the_retention_floor_can_be_deleted() {
    let Some(env) = setup().await else { return };
    let old = legacy_row(&env, Duration::days(400), "old").await;
    let at_floor = legacy_row(&env, Duration::days(365), "floor").await;
    let young = legacy_row(&env, Duration::days(300), "young").await;
    let edge = legacy_row(&env, Duration::days(363), "edge").await;

    // 364 days is the trigger's line (one day of margin under the 365-day floor).
    for id in [young, edge] {
        let refused = sqlx::query("DELETE FROM audit_logs WHERE id = $1")
            .bind(id)
            .execute(&env.raw)
            .await;
        assert_eq!(code(refused), "23514");
    }
    for id in [old, at_floor] {
        sqlx::query("DELETE FROM audit_logs WHERE id = $1")
            .bind(id)
            .execute(&env.raw)
            .await
            .unwrap();
        assert!(!exists(&env.raw, id).await);
    }
    forget(&env, &[young, edge]).await;
}

#[tokio::test]
async fn the_retention_worker_deletes_a_400_day_old_row_and_keeps_a_recent_one() {
    let Some(env) = setup().await else { return };
    let old = legacy_row(&env, Duration::days(400), "old").await;
    let recent = legacy_row(&env, Duration::days(10), "recent").await;
    let aged = legacy_row(&env, Duration::days(100), "aged").await;
    let chained = chained_row(&env).await;

    // The cutoff the worker computes for the 365-day floor.
    let cutoff: DateTime<Utc> = Utc::now() - Duration::days(365);
    let deleted = env.storage.audit().cleanup_old_audit_logs(cutoff).await;
    assert!(deleted.unwrap() >= 1);
    assert!(!exists(&env.raw, old).await, "400 days old: retention");
    assert!(exists(&env.raw, recent).await);
    assert!(exists(&env.raw, chained).await);

    // A cutoff that reaches into the year is refused by the database, not just by the policy.
    let too_early = env
        .storage
        .audit()
        .cleanup_old_audit_logs(Utc::now() - Duration::days(30))
        .await;
    assert!(too_early.is_err(), "rows 30 to 364 days old cannot go");
    assert!(exists(&env.raw, aged).await);
    forget(&env, &[recent, aged, chained]).await;
}

#[tokio::test]
async fn only_the_details_of_a_row_from_before_the_chain_can_be_rewritten() {
    let Some(env) = setup().await else { return };
    let legacy = legacy_row(&env, Duration::days(10), "mail me at a@example.invalid").await;
    let chained = chained_row(&env).await;

    // The boot-time redaction: `details` of a row with no hash.
    sqlx::query("UPDATE audit_logs SET details = $2 WHERE id = $1 AND hash IS NULL")
        .bind(legacy)
        .bind("mail me at <email>")
        .execute(&env.raw)
        .await
        .unwrap();
    // Nothing else of that row, and not `details` of a chained row.
    for (sql, id) in [
        (
            "UPDATE audit_logs SET action = 'logout' WHERE id = $1",
            legacy,
        ),
        (
            "UPDATE audit_logs SET user_id = gen_random_uuid() WHERE id = $1",
            legacy,
        ),
        ("UPDATE audit_logs SET hash = '\\x00' WHERE id = $1", legacy),
        ("UPDATE audit_logs SET details = 'x' WHERE id = $1", chained),
    ] {
        let refused = sqlx::query(sql).bind(id).execute(&env.raw).await;
        assert_eq!(code(refused), "23514", "{sql}");
    }
    let details: Option<String> =
        sqlx::query_scalar("SELECT details FROM audit_logs WHERE id = $1")
            .bind(legacy)
            .fetch_one(&env.raw)
            .await
            .unwrap();
    assert_eq!(details.as_deref(), Some("mail me at <email>"));
    forget(&env, &[legacy, chained]).await;
}

#[tokio::test]
async fn a_forked_prev_hash_is_refused() {
    let Some(env) = setup().await else { return };
    let first = chained_row(&env).await;
    let second = chained_row(&env).await;
    let prev: Vec<u8> = sqlx::query_scalar("SELECT prev_hash FROM audit_logs WHERE id = $1")
        .bind(second)
        .fetch_one(&env.raw)
        .await
        .unwrap();

    // A second row claiming the same predecessor would fork the chain.
    let fork = Uuid::new_v4();
    let refused = sqlx::query(
        "INSERT INTO audit_logs (id, user_id, action, prev_hash, hash) \
         VALUES ($1, $2, 'login', $3, $4)",
    )
    .bind(fork)
    .bind(Uuid::new_v4())
    .bind(&prev)
    .bind(vec![9u8; 32])
    .execute(&env.raw)
    .await;
    assert_eq!(code(refused), "23505");
    assert!(!exists(&env.raw, fork).await);

    // Rows with no predecessor (the first row, legacy rows) are not constrained.
    let a = legacy_row(&env, Duration::days(1), "no predecessor").await;
    let b = legacy_row(&env, Duration::days(1), "no predecessor either").await;
    forget(&env, &[first, second, a, b]).await;
}
