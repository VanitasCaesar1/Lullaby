//! The console analytics queries against the real schema: sign-ups, active users, sign-ins by
//! method, and MFA enrolments, per day, with zero-filled days.
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a database whose name starts with
//! `lullaby_test_`; otherwise it is a no-op. Every row is dated in a six-day window of the 1980s
//! chosen from a random id, so counts of that window are the test's own, whatever else the
//! database holds; the rows are deleted at the end.

mod support;

use chrono::{DateTime, Duration, NaiveDate, Utc};
use lullaby_common::{LoginAttempt, LoginFailureReason, LoginMethod};
use lullaby_storage::analytics::Granularity;
use lullaby_storage::{NewPasskey, Storage};
use sqlx::PgPool;
use uuid::Uuid;

// A serialized webauthn-rs passkey (the table only needs valid JSON here).
const PASSKEY: &str = r#"{"cred":{"cred_id":"AQIDBAUGBwgJCgsMDQ4PEA","cred":{"type_":"ES256","key":{"EC_EC2":{"curve":"SECP256R1","x":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA","y":"ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8"}}},"counter":0,"transports":null,"user_verified":true,"backup_eligible":false,"backup_state":false,"registration_policy":"preferred","extensions":{"cred_protect":"Ignored","hmac_create_secret":"NotRequested","appid":"NotRequested","cred_props":"Ignored"},"attestation":{"data":"None","metadata":"None"},"attestation_format":"none"}}"#;

fn at(day: NaiveDate, hour: i64) -> DateTime<Utc> {
    day.and_hms_opt(0, 0, 0).unwrap().and_utc() + Duration::hours(hour)
}

async fn insert_user(pool: &PgPool, created: DateTime<Utc>, totp: bool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users(id, email, status, created_at, totp_enabled, totp_secret) \
         VALUES($1, $2, 'active', $3, $4, $5)",
    )
    .bind(id)
    .bind(format!("analytics-{id}@example.invalid"))
    .bind(created)
    .bind(totp)
    .bind(totp.then_some("JBSWY3DPEHPK3PXP"))
    .execute(pool)
    .await
    .unwrap();
    id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn analytics_count_real_rows_per_day() {
    let Some(url) = support::test_url() else {
        return;
    };
    // Connecting through Storage runs the migrations.
    let storage = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    // The test deletes a recent audit row it made; maintenance mode (migration 106) allows that.
    let pool = support::audit_maintenance_pool(&url, 2).await;
    let analytics = storage.analytics();

    let seed = Uuid::new_v4().as_u128() as i64;
    let d0 = NaiveDate::from_ymd_opt(1980, 1, 1).unwrap() + Duration::days(seed.rem_euclid(3000));
    let day = |n: i64| d0 + Duration::days(n);
    let to = day(5);

    // Accounts: two on day 1, one on day 3 (with an authenticator app, enrolled on day 4), one
    // on day 3 with a passkey enrolled on day 3, and one on day 4 with no factor.
    let u1 = insert_user(&pool, at(day(1), 2), false).await;
    let u2 = insert_user(&pool, at(day(1), 20), false).await;
    let u3 = insert_user(&pool, at(day(3), 5), true).await;
    let u4 = insert_user(&pool, at(day(3), 6), false).await;
    let u5 = insert_user(&pool, at(day(4), 7), false).await;
    let users = [u1, u2, u3, u4, u5];
    let audit_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO audit_logs(id, user_id, action, key, timestamp) \
         VALUES($1, $2, 'totp_enabled', 'User.Mfa.Totp.Enabled', $3)",
    )
    .bind(audit_id)
    .bind(u3)
    .bind(at(day(4), 9))
    .execute(&pool)
    .await
    .unwrap();
    storage
        .passkeys()
        .insert(
            u4,
            &NewPasskey {
                id: Uuid::new_v4(),
                credential_id: Uuid::new_v4().as_bytes().to_vec(),
                name: "Key".into(),
                passkey: serde_json::from_str(PASSKEY).unwrap(),
                aaguid: None,
                user_verified: true,
                backup_eligible: false,
                backup_state: false,
                transports: None,
                platform: None,
                created_at: at(day(3), 8),
                enrolment: Default::default(),
            },
        )
        .await
        .unwrap();

    // Sign-ins: u1 twice on day 1 (password) and once on day 2 (phone code); u2 once on day 2
    // (password); two failures on day 2 (password) and one on day 5 (phone code); one with no
    // recorded method on day 5. u1 signs in again in the next month.
    let tag = Uuid::new_v4().simple().to_string();
    let email = format!("analytics-{tag}@example.invalid");
    let mut attempts = Vec::new();
    let success = |user: Uuid, when: DateTime<Utc>, method: Option<LoginMethod>| {
        let mut a = LoginAttempt::success(user, &email, "", "");
        a.timestamp = when;
        a.login_method = method;
        a
    };
    let failure = |when: DateTime<Utc>, method: LoginMethod| {
        let mut a = LoginAttempt::failure(&email, LoginFailureReason::InvalidCredentials, "", "")
            .with_login_method(method);
        a.timestamp = when;
        a
    };
    attempts.push(success(u1, at(day(1), 3), Some(LoginMethod::Password)));
    attempts.push(success(u1, at(day(1), 18), Some(LoginMethod::Password)));
    attempts.push(success(u1, at(day(2), 1), Some(LoginMethod::PhoneOtp)));
    attempts.push(success(u2, at(day(2), 12), Some(LoginMethod::Password)));
    attempts.push(failure(at(day(2), 13), LoginMethod::Password));
    attempts.push(failure(at(day(2), 14), LoginMethod::Password));
    attempts.push(failure(at(day(5), 14), LoginMethod::PhoneOtp));
    attempts.push(success(u2, at(day(5), 23), None));
    attempts.push(success(u1, at(day(40), 4), Some(LoginMethod::Password)));
    for a in &attempts {
        storage.audit().record_login(a).await.unwrap();
    }

    let result = async {
        // Sign-ups: zero on the empty days.
        let signups = analytics.signups(d0, to).await.unwrap();
        let counts: Vec<i64> = signups.iter().map(|b| b.count).collect();
        assert_eq!(counts, vec![0, 2, 0, 2, 1, 0], "daily sign-ups");
        assert_eq!(signups[0].date, d0);

        // Active users: distinct accounts per day, and a month bucket spans the month.
        let active = analytics
            .active_users(d0, to, Granularity::Day)
            .await
            .unwrap();
        let counts: Vec<i64> = active.iter().map(|b| b.count).collect();
        assert_eq!(counts, vec![0, 1, 2, 0, 0, 1], "u1 counts once on day 1");
        let months = analytics
            .active_users(d0, day(45), Granularity::Month)
            .await
            .unwrap();
        let first_month = d0.format("%Y-%m-01").to_string();
        assert_eq!(months[0].date.to_string(), first_month);
        assert!(
            months.iter().map(|b| b.count).sum::<i64>() >= 2,
            "u1 and u2 signed in during these months"
        );
        // today's and the month's actives are computed from `now`; this window is long past.
        assert_eq!(
            analytics
                .active_since(at(day(0), 0) + Duration::days(60_000))
                .await
                .unwrap(),
            0
        );

        // Sign-ins by method.
        let rows = analytics.sign_ins(d0, to).await.unwrap();
        let find = |n: i64, method: &str| {
            rows.iter()
                .find(|r| r.date == day(n) && r.method == method)
                .map(|r| (r.success, r.failure))
        };
        assert_eq!(find(1, "password"), Some((2, 0)));
        assert_eq!(find(2, "phone_otp"), Some((1, 0)));
        assert_eq!(find(2, "password"), Some((1, 2)));
        assert_eq!(find(5, "phone_otp"), Some((0, 1)));
        assert_eq!(find(5, "unknown"), Some((1, 0)), "no recorded method");
        assert_eq!(find(3, "password"), None);
        assert_eq!(rows.len(), 5, "the day-40 sign-in is outside the range");

        // MFA: the passkey on day 3, the authenticator app on day 4; u3 and u4 have a factor.
        let days = analytics.mfa_days(d0, to).await.unwrap();
        let by = |n: i64| days.iter().find(|d| d.date == day(n)).unwrap();
        assert_eq!(
            (by(3).new_with_mfa, by(3).new_passkey, by(3).new_totp),
            (1, 1, 0)
        );
        assert_eq!(
            (by(4).new_with_mfa, by(4).new_passkey, by(4).new_totp),
            (1, 0, 1)
        );
        assert_eq!(days.len(), 6);
        assert_eq!(days.iter().map(|d| d.new_with_mfa).sum::<i64>(), 2);
        // The opening totals grow by what the range added.
        let before = analytics.mfa_opening(d0).await.unwrap();
        let after = analytics.mfa_opening(day(6)).await.unwrap();
        assert_eq!(after.users - before.users, 5);
        assert_eq!(after.with_mfa - before.with_mfa, 2);
        assert_eq!(after.with_totp - before.with_totp, 1);
        assert_eq!(after.with_passkey - before.with_passkey, 1);
        // A TOTP factor with no audit row has no date: it is in the opening total, on no day.
        sqlx::query("DELETE FROM audit_logs WHERE id = $1")
            .bind(audit_id)
            .execute(&pool)
            .await
            .unwrap();
        let days = analytics.mfa_days(d0, to).await.unwrap();
        assert_eq!(days.iter().map(|d| d.new_totp).sum::<i64>(), 0);
        let after = analytics.mfa_opening(day(6)).await.unwrap();
        assert_eq!(
            after.with_totp - before.with_totp,
            1,
            "counted in the opening total"
        );
    }
    .await;

    // Clean up whatever the outcome.
    for id in users {
        let _ = storage.users().delete(id).await;
    }
    let _ = sqlx::query("DELETE FROM login_attempts WHERE email = $1")
        .bind(&email)
        .execute(&pool)
        .await;
    let _ = sqlx::query("DELETE FROM audit_logs WHERE id = $1")
        .bind(audit_id)
        .execute(&pool)
        .await;
    result
}
