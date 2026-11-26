//! DB-backed tests for migration 042 and the two adaptive MFA reads on `AuditStore`
//! (`successful_countries_since`, `last_successful`).
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a database whose name starts with
//! `lullaby_test_`; otherwise each test is a no-op. Each test uses a fresh random user id and
//! deletes its rows at the end, so it can run next to the others.

mod support;

use chrono::{Duration, Utc};
use lullaby_common::LoginAttempt;
use lullaby_storage::Storage;
use sqlx::postgres::PgPoolOptions;
use support::test_url;
use uuid::Uuid;

fn attempt(
    user: Uuid,
    success: bool,
    country: Option<&str>,
    ip: &str,
    ago: Duration,
) -> LoginAttempt {
    let mut a = LoginAttempt::success(user, "adaptive@example.invalid", ip, "ua")
        .with_country_code(country.map(str::to_string));
    a.success = success;
    a.timestamp = Utc::now() - ago;
    a
}

#[tokio::test]
async fn countries_and_last_login_read_only_this_users_successes() {
    let Some(url) = test_url() else { return };
    let storage = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();
    let audit = storage.audit();
    let user = Uuid::new_v4();
    let other = Uuid::new_v4();

    // Empty history.
    assert!(audit.last_successful(user).await.unwrap().is_none());
    assert!(audit
        .successful_countries_since(user, Utc::now() - Duration::days(90))
        .await
        .unwrap()
        .is_empty());

    for a in [
        attempt(user, true, Some("IN"), "10.0.0.1", Duration::days(40)),
        attempt(user, true, Some("IN"), "10.0.0.2", Duration::days(20)),
        attempt(user, true, Some("AE"), "10.0.0.3", Duration::days(10)),
        // Older than the window.
        attempt(user, true, Some("US"), "10.0.0.4", Duration::days(120)),
        // No country known.
        attempt(user, true, None, "10.0.0.5", Duration::days(5)),
        // A failed attempt is not a sign-in, and it is the newest row.
        attempt(user, false, Some("RU"), "10.0.0.6", Duration::minutes(1)),
        // Another user's success.
        attempt(other, true, Some("BR"), "10.0.0.7", Duration::minutes(2)),
    ] {
        audit.record_login(&a).await.unwrap();
    }

    let mut countries = audit
        .successful_countries_since(user, Utc::now() - Duration::days(90))
        .await
        .unwrap();
    countries.sort();
    assert_eq!(
        countries,
        ["AE", "IN"],
        "distinct, in window, successes only"
    );

    let last = audit.last_successful(user).await.unwrap().unwrap();
    assert_eq!(last.ip, "10.0.0.5", "newest success, failures skipped");
    assert_eq!(last.country_code, None);
    assert!(Utc::now() - last.created_at < Duration::days(6));

    // The country is also written for the history reader.
    let history = audit.get_user_login_history(user, 50).await.unwrap();
    assert!(history.iter().any(|h| h.ip_address == "10.0.0.3"));

    for id in [user, other] {
        sqlx::query("DELETE FROM login_attempts WHERE user_id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
    }
}
