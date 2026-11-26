//! Regression test: the admin/metrics session queries must run against the
//! real `sessions` schema (column `is_revoked`) and count only active rows.
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a database whose name
//! starts with `lullaby_test_`; otherwise it is a no-op.

mod support;

use chrono::{DateTime, Duration, Utc};
use lullaby_common::{OAuthClient, Session};
use lullaby_storage::{RefreshRotation, RefreshRotationOutcome, Storage};
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

/// Both tests assert on global active-session counts, so they must not overlap.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_count_and_list_queries_use_is_revoked() {
    let Some(url) = support::test_url() else {
        return;
    };
    let _serial = SERIAL.lock().await;

    // Connecting through Storage runs the migrations.
    let storage = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();

    let sessions = storage.sessions();
    let methods_before = sessions.count_by_login_method().await.unwrap();

    let user_id = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,email,status) VALUES($1,$2,'active')")
        .bind(user_id)
        .bind(format!("sessions-{user_id}@example.invalid"))
        .execute(&pool)
        .await
        .unwrap();
    let cleanup = TestCleanup {
        pool: pool.clone(),
        user_id,
    };

    // A unique browser label lets us isolate this user's rows in the grouped count.
    let browser = format!("test-browser-{user_id}");
    let active_id = Uuid::new_v4();
    let rows = [
        (active_id, false, Utc::now() + Duration::hours(1)),
        (Uuid::new_v4(), true, Utc::now() + Duration::hours(1)),
        (Uuid::new_v4(), false, Utc::now() - Duration::hours(1)),
    ];
    for (id, is_revoked, expires_at) in rows {
        sqlx::query(
            "INSERT INTO sessions(id,user_id,refresh_token_hash,expires_at,is_revoked,browser) \
             VALUES($1,$2,$3,$4,$5,$6)",
        )
        .bind(id)
        .bind(user_id)
        .bind(format!("test-{id}"))
        .bind(expires_at)
        .bind(is_revoked)
        .bind(&browser)
        .execute(&pool)
        .await
        .unwrap();
    }

    // The database is shared and other tests' sessions expire while this runs, so a count is
    // checked against the rule itself, read just before and just after it: expiry only lowers
    // the true count, so a correct query lands between the two reads. Counting the revoked
    // or the expired row would put it above the earlier read.
    let truth = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM sessions WHERE NOT is_revoked AND expires_at > NOW()",
        )
        .fetch_one(&pool)
        .await
        .unwrap() as usize
    };
    let high = truth().await;
    let active = sessions.count_active().await.unwrap();
    let low = truth().await;
    assert!(
        (low..=high).contains(&active),
        "count_active {active} outside {low}..={high}"
    );

    let methods_after = sessions.count_by_login_method().await.unwrap();
    let before_for_browser = methods_before.iter().filter(|(b, _)| *b == browser).count();
    assert_eq!(before_for_browser, 0);
    let ours: Vec<_> = methods_after
        .iter()
        .filter(|(b, _)| *b == browser)
        .collect();
    assert_eq!(ours.len(), 1);
    assert_eq!(ours[0].1, 1);

    let high = truth().await;
    let (_, listed_after) = sessions.list_all_active(1, 0).await.unwrap();
    let low = truth().await;
    assert!(
        (low..=high).contains(&listed_after),
        "list_all_active total {listed_after} outside {low}..={high}"
    );

    // The list itself must contain this user's active session and nothing else of theirs.
    let (page, _) = sessions.list_all_active(200, 0).await.unwrap();
    let mine: Vec<_> = page.iter().filter(|s| s.user_id == user_id).collect();
    if listed_after <= 200 {
        assert_eq!(mine.len(), 1);
        assert_eq!(mine[0].id, active_id);
    }
    cleanup.run().await;
}

/// Every column of the `sessions` table, in the order of the `Session` struct.
/// A column added by a migration must be added here, to `Session`, and to
/// `SESSION_COLUMNS` in `crates/storage/src/sessions.rs`.
const SESSION_TABLE_COLUMNS: [&str; 34] = [
    "id",
    "user_id",
    "refresh_token_hash",
    "user_agent",
    "ip_address",
    "created_at",
    "last_used",
    "expires_at",
    "device_fingerprint",
    "family_id",
    "rotated_at",
    "is_revoked",
    "rotation_count",
    "device_name",
    "device_type",
    "os",
    "browser",
    "country",
    "country_code",
    "city",
    "org_id",
    "org_type",
    "app_source",
    "client_id",
    "absolute_expires_at",
    // Migration 060: how the session was signed in (`Session::assurance`, migration 064 made
    // them the record for every session).
    "auth_amr",
    "auth_acr",
    "auth_time",
    // Migration 064: the SSO binding.
    "sso_org_id",
    // Migration 067: the factor that signed the session in.
    "auth_factor_ref",
    // Migration 064: the organization's session cap, stamped since phase B7.
    "org_cap_at",
    "org_idle_secs",
    // Migration 112: the session's class, from its client's setting at creation.
    "native",
    // Read by its own queries, not by `Session`: the browser cookie (060).
    "browser_secret_hash",
];

/// Postgres stores microseconds; truncate so values compare equal after a round trip.
fn micros(t: DateTime<Utc>) -> DateTime<Utc> {
    DateTime::from_timestamp_micros(t.timestamp_micros()).unwrap()
}

/// Assert every `Session` field, so a field the SELECT list drops (and so reads
/// back as NULL or a default) fails by name.
fn assert_all_fields(path: &str, got: &Session, want: &Session) {
    assert_eq!(got.id, want.id, "{path}: id");
    assert_eq!(got.user_id, want.user_id, "{path}: user_id");
    assert_eq!(
        got.refresh_token_hash, want.refresh_token_hash,
        "{path}: refresh_token_hash"
    );
    assert_eq!(got.user_agent, want.user_agent, "{path}: user_agent");
    assert_eq!(got.ip_address, want.ip_address, "{path}: ip_address");
    assert_eq!(got.created_at, want.created_at, "{path}: created_at");
    assert_eq!(got.last_used, want.last_used, "{path}: last_used");
    assert_eq!(got.expires_at, want.expires_at, "{path}: expires_at");
    assert_eq!(
        got.device_fingerprint, want.device_fingerprint,
        "{path}: device_fingerprint"
    );
    assert_eq!(got.family_id, want.family_id, "{path}: family_id");
    assert_eq!(got.rotated_at, want.rotated_at, "{path}: rotated_at");
    assert_eq!(got.is_revoked, want.is_revoked, "{path}: is_revoked");
    assert_eq!(
        got.rotation_count, want.rotation_count,
        "{path}: rotation_count"
    );
    assert_eq!(got.device_name, want.device_name, "{path}: device_name");
    assert_eq!(got.device_type, want.device_type, "{path}: device_type");
    assert_eq!(got.os, want.os, "{path}: os");
    assert_eq!(got.browser, want.browser, "{path}: browser");
    assert_eq!(got.country, want.country, "{path}: country");
    assert_eq!(got.country_code, want.country_code, "{path}: country_code");
    assert_eq!(got.city, want.city, "{path}: city");
    assert_eq!(got.org_id, want.org_id, "{path}: org_id");
    assert_eq!(got.org_type, want.org_type, "{path}: org_type");
    assert_eq!(got.app_source, want.app_source, "{path}: app_source");
    assert_eq!(got.client_id, want.client_id, "{path}: client_id");
    assert_eq!(
        got.absolute_expires_at, want.absolute_expires_at,
        "{path}: absolute_expires_at"
    );
    assert_eq!(got.assurance, want.assurance, "{path}: assurance");
    assert_eq!(got.sso_org_id, want.sso_org_id, "{path}: sso_org_id");
    assert_eq!(
        got.auth_factor_ref, want.auth_factor_ref,
        "{path}: auth_factor_ref"
    );
    assert_eq!(got.org_cap_at, want.org_cap_at, "{path}: org_cap_at");
    assert_eq!(
        got.org_idle_secs, want.org_idle_secs,
        "{path}: org_idle_secs"
    );
    assert_eq!(got.native, want.native, "{path}: native");
}

/// A session with every column set to a distinct non-default value.
fn full_session(user_id: Uuid, created_at: DateTime<Utc>) -> Session {
    let id = Uuid::new_v4();
    let mut s = Session::new(
        user_id,
        format!("roundtrip-{id}"),
        micros(Utc::now() + Duration::hours(2)),
    );
    s.id = id;
    s.created_at = created_at;
    s.last_used = created_at + Duration::minutes(5);
    s.user_agent = Some("Mozilla/5.0 round-trip".into());
    s.ip_address = Some("203.0.113.7".into());
    s.device_fingerprint = Some(format!("fp-{id}"));
    s.family_id = Some(Uuid::new_v4());
    s.rotated_at = Some(created_at + Duration::minutes(3));
    s.is_revoked = false;
    s.rotation_count = 7;
    s.device_name = Some("Chrome on macOS".into());
    s.device_type = Some("desktop".into());
    s.os = Some("macOS 14.1".into());
    s.browser = Some(format!("rt-browser-{id}"));
    s.country = Some("India".into());
    s.country_code = Some("IN".into());
    s.city = Some("Mumbai".into());
    s.org_id = Some(Uuid::new_v4());
    s.org_type = Some("organization".into());
    s.app_source = Some(format!("rt-app-{id}"));
    s.client_id = Some(format!("rt-client-{id}"));
    s.absolute_expires_at = Some(micros(created_at + Duration::days(3)));
    s.assurance = lullaby_common::SessionAssurance {
        amr: vec!["password".into(), "totp".into(), "mfa".into()],
        acr: Some("urn:lullaby:mfa".into()),
        auth_time: Some(micros(created_at - Duration::minutes(1))),
    };
    s.sso_org_id = Some(Uuid::new_v4());
    s.auth_factor_ref = Some(format!("passkey:{}", "ab".repeat(8)));
    // Later than `expires_at`, so the stamp leaves the expiry as it is.
    s.org_cap_at = Some(micros(created_at + Duration::hours(30)));
    s.org_idle_secs = Some(1800);
    s.native = true;
    s
}

/// Create a session with every column set and read it back through each read
/// path of the store; all fields must survive. Also fails when the table gains
/// a column this test (and the `SESSION_COLUMNS` list) does not know about.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_round_trips_every_column_through_every_read_path() {
    let Some(url) = support::test_url() else {
        return;
    };
    let _serial = SERIAL.lock().await;

    let storage = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();
    let sessions = storage.sessions();

    let user_id = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,email,status) VALUES($1,$2,'active')")
        .bind(user_id)
        .bind(format!("sessions-rt-{user_id}@example.invalid"))
        .execute(&pool)
        .await
        .unwrap();
    let cleanup = TestCleanup {
        pool: pool.clone(),
        user_id,
    };

    // The table has exactly the columns the store knows about.
    let mut table_columns: Vec<String> = sqlx::query_scalar(
        "SELECT column_name::text FROM information_schema.columns \
         WHERE table_schema = current_schema() AND table_name = 'sessions'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    table_columns.sort();
    let mut known: Vec<String> = SESSION_TABLE_COLUMNS
        .iter()
        .map(|c| c.to_string())
        .collect();
    known.sort();
    assert_eq!(
        table_columns, known,
        "sessions table columns changed: update Session, SessionRow, SESSION_COLUMNS and this test"
    );

    // Created in the future so the admin list (newest first) returns it on page one.
    let created_at = micros(Utc::now() + Duration::days(1));
    let want = full_session(user_id, created_at);
    sessions.create(&want).await.unwrap();

    let got = sessions.get(want.id).await.unwrap().expect("get");
    assert_all_fields("get", &got, &want);

    let got = sessions
        .get_by_refresh_hash(&want.refresh_token_hash)
        .await
        .unwrap()
        .expect("get_by_refresh_hash");
    assert_all_fields("get_by_refresh_hash", &got, &want);

    let listed = sessions.get_by_user(user_id).await.unwrap();
    assert_eq!(listed.len(), 1, "get_by_user");
    assert_all_fields("get_by_user", &listed[0], &want);

    let active = sessions.get_active_for_user(user_id).await.unwrap();
    assert_eq!(active.len(), 1, "get_active_for_user");
    assert_all_fields("get_active_for_user", &active[0], &want);

    let (page, total) = sessions.list_all_active(10, 0).await.unwrap();
    let found = page
        .iter()
        .find(|s| s.id == want.id)
        .expect("list_all_active returns the newest session on page one");
    assert_all_fields("list_all_active", found, &want);
    assert!(total >= 1);

    // Counts see exactly this one session.
    assert_eq!(
        sessions
            .count_active_for_user_app(user_id, want.app_source.as_deref().unwrap())
            .await
            .unwrap(),
        1
    );
    assert!(sessions.count_active().await.unwrap() >= 1);
    let by_method = sessions.count_by_login_method().await.unwrap();
    let browser = want.browser.clone().unwrap();
    assert_eq!(
        by_method.iter().find(|(b, _)| *b == browser).map(|r| r.1),
        Some(1),
        "count_by_login_method"
    );

    // The UPDATE ... RETURNING paths of rotate_refresh return full rows too. The session's
    // client rotates first, then is set to keep its token.
    let client_id = want.client_id.clone().unwrap();
    let mut client = OAuthClient::new(client_id.clone(), "Round trip".into(), vec![], vec![]);
    storage.clients().upsert(&client).await.unwrap();
    let rotation = || RefreshRotation {
        new_refresh_hash: format!("rotated-{}", want.id),
    };

    let outcome = sessions
        .rotate_refresh(&want.refresh_token_hash, rotation())
        .await
        .unwrap();
    let RefreshRotationOutcome::Rotated(rotated) = outcome else {
        panic!("expected Rotated, got {outcome:?}");
    };
    assert_eq!(rotated.id, want.id);
    assert_eq!(rotated.refresh_token_hash, format!("rotated-{}", want.id));
    assert_eq!(rotated.rotation_count, want.rotation_count + 1);
    assert!(rotated.rotated_at.is_some());
    assert_ne!(rotated.rotated_at, want.rotated_at);
    // Everything the rotation does not touch is carried through.
    assert_eq!(rotated.user_id, want.user_id);
    assert_eq!(rotated.user_agent, want.user_agent);
    assert_eq!(rotated.ip_address, want.ip_address);
    assert_eq!(rotated.created_at, want.created_at);
    assert_eq!(rotated.device_fingerprint, want.device_fingerprint);
    assert_eq!(rotated.family_id, want.family_id);
    assert_eq!(rotated.is_revoked, want.is_revoked);
    assert_eq!(rotated.device_name, want.device_name);
    assert_eq!(rotated.device_type, want.device_type);
    assert_eq!(rotated.os, want.os);
    assert_eq!(rotated.browser, want.browser);
    assert_eq!(rotated.country, want.country);
    assert_eq!(rotated.country_code, want.country_code);
    assert_eq!(rotated.city, want.city);
    assert_eq!(rotated.org_id, want.org_id);
    assert_eq!(rotated.org_type, want.org_type);
    assert_eq!(rotated.app_source, want.app_source);
    assert_eq!(rotated.client_id, want.client_id);
    assert_eq!(rotated.native, want.native);

    client.rotate_refresh_tokens = false;
    storage.clients().upsert(&client).await.unwrap();
    let outcome = sessions
        .rotate_refresh(&rotated.refresh_token_hash, rotation())
        .await
        .unwrap();
    let RefreshRotationOutcome::Extended(extended) = outcome else {
        panic!("expected Extended, got {outcome:?}");
    };
    assert_eq!(extended.id, want.id);
    assert_eq!(extended.refresh_token_hash, rotated.refresh_token_hash);
    assert_eq!(extended.rotation_count, rotated.rotation_count);
    assert_eq!(extended.user_agent, want.user_agent);
    assert_eq!(extended.family_id, want.family_id);
    assert_eq!(extended.org_id, want.org_id);
    assert_eq!(extended.client_id, want.client_id);
    assert_eq!(extended.app_source, want.app_source);
    assert_eq!(extended.city, want.city);
    assert_eq!(extended.native, want.native);

    let _ = storage.clients().delete(&client_id).await;
    cleanup.run().await;
}

struct TestCleanup {
    pool: sqlx::PgPool,
    user_id: Uuid,
}

impl TestCleanup {
    /// Delete the test user (sessions go with it by ON DELETE CASCADE) and close
    /// the pool. Called at the end of the test; if the test panics first, the
    /// rows carry unique markers and are harmless.
    async fn run(self) {
        let _ = sqlx::query("DELETE FROM users WHERE id=$1")
            .bind(self.user_id)
            .execute(&self.pool)
            .await;
        self.pool.close().await;
    }
}
