//! Shared by the DB-backed storage tests (each test file is its own crate and declares
//! `mod support;`).

/// The test database URL, or `None` when the test is skipped (no `TREATO_TEST_DATABASE_URL`).
///
/// Panics, failing the test, when `TREATO_REQUIRE_DB=1` and no database is set, or when the
/// database name does not start with `treato_test_` (see `treato_storage::test_db::db_gate`).
pub fn test_url() -> Option<String> {
    use treato_storage::test_db::{db_gate, Gate, DATABASE_URL_ENV, REQUIRE_DB_ENV};
    let url = std::env::var(DATABASE_URL_ENV).ok();
    let require = std::env::var(REQUIRE_DB_ENV).ok();
    match db_gate(url.as_deref(), require.as_deref()) {
        Gate::Run(url) => Some(url),
        Gate::Skip => None,
        Gate::Fail(reason) => panic!("{reason}"),
    }
}

/// A pool for the raw SQL of a test that rewrites or deletes recent `audit_logs` rows. Every
/// connection runs `SET treato_auth.audit_maintenance = 'on'`, which the append-only trigger of
/// migration 106 honours; the `Storage` the test also holds has its own pool and stays guarded.
#[allow(dead_code)]
pub async fn audit_maintenance_pool(url: &str, max_connections: u32) -> sqlx::PgPool {
    use sqlx::Executor;
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(max_connections)
        .after_connect(|conn, _| {
            Box::pin(async move {
                conn.execute("SET treato_auth.audit_maintenance = 'on'")
                    .await?;
                Ok(())
            })
        })
        .connect(url)
        .await
        .unwrap()
}
