//! DB-backed test of the test harness itself: `ensure_schema` is called by many tests at once
//! on a schema that does not exist yet (a fresh work tree's first run), and every call must
//! succeed. Skipped unless `LULLABY_TEST_DATABASE_URL` points at a `lullaby_test_*` database.

mod support;

use lullaby_storage::test_db::ensure_schema;

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_creates_of_a_new_schema_all_succeed() {
    let Some(url) = support::test_url() else {
        return;
    };
    let schema = format!("ens_{}", uuid::Uuid::new_v4().simple());
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let (url, schema) = (url.clone(), schema.clone());
        tasks.push(tokio::spawn(
            async move { ensure_schema(&url, &schema).await },
        ));
    }
    let mut failures = Vec::new();
    for t in tasks {
        if let Err(e) = t.await.unwrap() {
            failures.push(e.to_string());
        }
    }
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    // The URL may name a lane, in which case the schema made is `<schema>_<lane>`.
    sqlx::query(&format!(
        "DO $$ DECLARE s text; BEGIN FOR s IN SELECT nspname FROM pg_namespace \
         WHERE nspname LIKE '{schema}%' LOOP EXECUTE 'DROP SCHEMA ' || quote_ident(s) || ' CASCADE'; \
         END LOOP; END $$"
    ))
    .execute(&pool)
    .await
    .unwrap();
    assert!(
        failures.is_empty(),
        "{} of 16 failed: {failures:?}",
        failures.len()
    );
}
