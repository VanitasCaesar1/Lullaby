//! DB-backed tests for the users store (`crates/storage/src/users.rs`): the `users` column set
//! matches what the store reads, and a user with every nullable column set reads back through
//! every read path with each field intact.
//!
//! Runs only when `TREATO_TEST_DATABASE_URL` points at a database whose name starts with
//! `treato_test_`; otherwise each test is a no-op.

mod support;

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use treato_common::config::DatabaseConfig;
use treato_common::user::{SecurityAlerts, UserStatus, WebAuthnCredential};
use treato_common::verification::UserRole;
use treato_common::{SecretBox, User};
use treato_storage::Storage;
use uuid::Uuid;

/// The fixed, public, test-only key the other storage test binaries use (`t1`).
const T1: &str = "t1:dGVzdC1vbmx5LW1hc3Rlci1rZXktMDEyMzQ1Njc4OTA=";

/// Every column of the `users` table, in table order. A column added by a migration must be
/// added here, to `UserRow`, and to `USER_COLUMNS` in `crates/storage/src/users.rs`.
/// `webauthn_credentials`, `has_password` and `passkey_count` are not read by `UserStore`.
/// `is_minor` and `guardian_user_id` are read here and written only by the consent store
/// (`ConsentStore::set_minor`), not by `create` or `update`. `erasure_pending` is read here and
/// written only by the erasure store (`ErasureStore`).
const USER_TABLE_COLUMNS: [&str; 46] = [
    "id",
    "email",
    "email_verified",
    "phone",
    "phone_verified",
    "password_hash",
    "name",
    "avatar_url",
    "created_at",
    "updated_at",
    "last_login",
    "failed_login_attempts",
    "locked_until",
    "status",
    "role",
    "totp_secret",
    "totp_enabled",
    "backup_codes",
    "webauthn_credentials",
    "password_history",
    "password_changed_at",
    "accepted_terms_at",
    "accepted_privacy_at",
    "recovery_email",
    "recovery_email_verified",
    "security_alerts",
    "must_reset_password",
    "is_minor",
    "guardian_user_id",
    "erasure_pending",
    // Read into `User`; written only by `PlaceholderStore` (migration 110), never by `create` or
    // `update`, so a full user write cannot move a placeholder's number or claim.
    "registered_by",
    "placeholder_phone",
    "claimed_at",
    "phone_disputed_at",
    // Written only by the seat triggers (migration 047) and read by `AuthzOutboxStore`; it is
    // deliberately not a `User` field, so no user write can reset it.
    "authz_version",
    "has_password",
    // Written only by `UserStore::claim_totp_step` and `reset_totp_step` (migration 061); not a
    // `User` field, so a full user write can never move it back.
    "totp_last_step",
    // Written only by `UserStore::record_totp_enrolment` (migrations 063 and 067); not `User`
    // fields.
    "totp_enrolled_at",
    "totp_enrolled_amr",
    "totp_enrolled_sso_org_id",
    "totp_enrolled_via_factor",
    "totp_enrolled_via_enrol_token",
    // Written only by `UserStore::set_managed_by_org_in` (migration 065); not a `User` field.
    "managed_by_org_id",
    // Written only by `UserStore::set_pending_totp_secret`, `enable_totp` and the writers that
    // clear the secret (migration 100); not `User` fields.
    "totp_pending_at",
    "totp_pending_proven",
    "passkey_count",
];

/// A `Storage` with the test key installed, and a second pool for raw SQL. `None` (the test is a
/// no-op) when `TREATO_TEST_DATABASE_URL` is unset.
async fn setup() -> Option<(Storage, PgPool)> {
    let url = support::test_url()?;
    // Connecting through Storage runs the migrations.
    let storage = Storage::connect(&url, &DatabaseConfig::default())
        .await
        .unwrap()
        .with_secret_box(Arc::new(SecretBox::parse(T1).unwrap()));
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();
    Some((storage, pool))
}

/// Postgres stores microseconds; truncate so values compare equal after a round trip.
fn micros(t: DateTime<Utc>) -> DateTime<Utc> {
    DateTime::from_timestamp_micros(t.timestamp_micros()).unwrap()
}

/// A user with every nullable column set (and the non-default value of every other column).
/// Created one day in the future so `list_all` (newest first) returns it on page one.
fn full_user() -> User {
    let id = Uuid::new_v4();
    let digits = format!("{:010}", Uuid::new_v4().as_u128() % 10_000_000_000);
    let created = micros(Utc::now() + Duration::days(1));

    let mut user = User::new(
        format!("users-rt-{id}@example.invalid"),
        "argon2-hash-round-trip".into(),
    );
    user.id = id;
    user.email_verified = true;
    user.phone = Some(format!("+91{digits}"));
    user.phone_verified = true;
    user.name = Some("Ananya Rao".into());
    user.avatar_url = Some("https://cdn.example.invalid/avatar.png".into());
    user.created_at = created;
    user.updated_at = created + Duration::minutes(5);
    user.last_login = Some(created + Duration::minutes(2));
    user.failed_login_attempts = 3;
    user.locked_until = Some(created + Duration::hours(1));
    user.status = UserStatus::Suspended;
    user.role = UserRole::Admin;
    user.totp_secret = Some("JBSWY3DPEHPK3PXP".into());
    user.totp_enabled = true;
    user.backup_codes = vec!["code-one".into(), "code-two".into()];
    user.password_history = vec!["old-hash-1".into(), "old-hash-2".into()];
    user.password_changed_at = Some(created + Duration::minutes(3));
    user.accepted_terms_at = Some(created - Duration::minutes(1));
    user.accepted_privacy_at = Some(created - Duration::minutes(2));
    user.recovery_email = Some("recovery-rt@example.invalid".into());
    user.recovery_email_verified = true;
    user.security_alerts = SecurityAlerts {
        new_device_login: false,
        password_changed: false,
        two_factor_changed: true,
        new_app_authorized: false,
    };
    user.must_reset_password = true;
    user.is_minor = true;
    user.guardian_user_id = Some(Uuid::new_v4());
    user
}

/// The phone as typed by a caller: `get_by_phone` must normalize it to the stored form.
fn spaced_phone(stored: &str) -> String {
    format!("+91 {} {}", &stored[3..8], &stored[8..])
}

/// Insert one passkey row for `user_id` and return the summary the store must read back.
async fn insert_passkey(
    pool: &PgPool,
    user_id: Uuid,
    created: DateTime<Utc>,
    last_used: DateTime<Utc>,
) -> WebAuthnCredential {
    let id = Uuid::new_v4();
    let name = format!("Round-trip key {id}");
    sqlx::query(
        "INSERT INTO passkeys (id, user_id, credential_id, name, passkey, created_at, last_used_at) \
         VALUES ($1,$2,$3,$4,'{}'::jsonb,$5,$6)",
    )
    .bind(id)
    .bind(user_id)
    .bind(id.as_bytes().to_vec())
    .bind(&name)
    .bind(created)
    .bind(last_used)
    .execute(pool)
    .await
    .unwrap();
    WebAuthnCredential {
        id: id.to_string(),
        name,
        credential_data: String::new(),
        created_at: created,
        last_used: Some(last_used),
    }
}

/// Assert every `User` field, so a column the SELECT list drops (and so reads back as NULL or a
/// default) fails by name. `passkey` is the expected `webauthn_credentials` summary.
fn assert_user(path: &str, got: &User, want: &User, passkey: &WebAuthnCredential) {
    assert_eq!(got.id, want.id, "{path}: id");
    assert_eq!(got.email, want.email, "{path}: email");
    assert_eq!(
        got.email_verified, want.email_verified,
        "{path}: email_verified"
    );
    assert_eq!(got.phone, want.phone, "{path}: phone");
    assert_eq!(
        got.phone_verified, want.phone_verified,
        "{path}: phone_verified"
    );
    assert_eq!(
        got.password_hash, want.password_hash,
        "{path}: password_hash"
    );
    assert_eq!(got.name, want.name, "{path}: name");
    assert_eq!(got.avatar_url, want.avatar_url, "{path}: avatar_url");
    assert_eq!(got.created_at, want.created_at, "{path}: created_at");
    assert_eq!(got.updated_at, want.updated_at, "{path}: updated_at");
    assert_eq!(got.last_login, want.last_login, "{path}: last_login");
    assert_eq!(
        got.failed_login_attempts, want.failed_login_attempts,
        "{path}: failed_login_attempts"
    );
    assert_eq!(got.locked_until, want.locked_until, "{path}: locked_until");
    assert_eq!(got.status, want.status, "{path}: status");
    assert_eq!(got.role, want.role, "{path}: role");
    assert_eq!(got.totp_secret, want.totp_secret, "{path}: totp_secret");
    assert_eq!(got.totp_enabled, want.totp_enabled, "{path}: totp_enabled");
    assert_eq!(got.backup_codes, want.backup_codes, "{path}: backup_codes");
    assert_eq!(
        got.password_history, want.password_history,
        "{path}: password_history"
    );
    assert_eq!(
        got.password_changed_at, want.password_changed_at,
        "{path}: password_changed_at"
    );
    assert_eq!(
        got.accepted_terms_at, want.accepted_terms_at,
        "{path}: accepted_terms_at"
    );
    assert_eq!(
        got.accepted_privacy_at, want.accepted_privacy_at,
        "{path}: accepted_privacy_at"
    );
    assert_eq!(
        got.recovery_email, want.recovery_email,
        "{path}: recovery_email"
    );
    assert_eq!(
        got.recovery_email_verified, want.recovery_email_verified,
        "{path}: recovery_email_verified"
    );
    assert_eq!(
        got.security_alerts.new_device_login, want.security_alerts.new_device_login,
        "{path}: security_alerts.new_device_login"
    );
    assert_eq!(
        got.security_alerts.password_changed, want.security_alerts.password_changed,
        "{path}: security_alerts.password_changed"
    );
    assert_eq!(
        got.security_alerts.two_factor_changed, want.security_alerts.two_factor_changed,
        "{path}: security_alerts.two_factor_changed"
    );
    assert_eq!(
        got.security_alerts.new_app_authorized, want.security_alerts.new_app_authorized,
        "{path}: security_alerts.new_app_authorized"
    );
    assert_eq!(
        got.must_reset_password, want.must_reset_password,
        "{path}: must_reset_password"
    );
    assert_eq!(got.is_minor, want.is_minor, "{path}: is_minor");
    assert_eq!(
        got.guardian_user_id, want.guardian_user_id,
        "{path}: guardian_user_id"
    );

    assert_eq!(
        got.webauthn_credentials.len(),
        1,
        "{path}: webauthn_credentials"
    );
    let c = &got.webauthn_credentials[0];
    assert_eq!(c.id, passkey.id, "{path}: webauthn_credentials[0].id");
    assert_eq!(c.name, passkey.name, "{path}: webauthn_credentials[0].name");
    assert_eq!(
        c.credential_data, passkey.credential_data,
        "{path}: webauthn_credentials[0].credential_data"
    );
    assert_eq!(
        c.created_at, passkey.created_at,
        "{path}: webauthn_credentials[0].created_at"
    );
    assert_eq!(
        c.last_used, passkey.last_used,
        "{path}: webauthn_credentials[0].last_used"
    );
}

/// The `users` table has exactly the columns the store knows about.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn users_table_columns_match_the_store() {
    let Some((_storage, pool)) = setup().await else {
        return;
    };

    let mut table_columns: Vec<String> = sqlx::query_scalar(
        "SELECT column_name::text FROM information_schema.columns \
         WHERE table_schema = current_schema() AND table_name = 'users'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    table_columns.sort();
    let mut known: Vec<String> = USER_TABLE_COLUMNS.iter().map(|c| c.to_string()).collect();
    known.sort();
    assert_eq!(
        table_columns, known,
        "users table columns changed: update User, UserRow, USER_COLUMNS and this test"
    );
    pool.close().await;
}

/// Create a user with every nullable column set, check the secret columns are encrypted at rest,
/// then read it back through get, get_by_email, get_by_phone and list_all: every field must
/// survive each path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn user_round_trips_every_column_through_every_read_path() {
    let Some((storage, pool)) = setup().await else {
        return;
    };
    let users = storage.users();

    let want = full_user();
    let id = want.id;
    users.create(&want).await.unwrap();
    let cleanup = TestCleanup {
        pool: pool.clone(),
        user_id: id,
    };
    // `create` leaves the minor flag at its default; only the consent store writes it.
    sqlx::query("UPDATE users SET is_minor = $2, guardian_user_id = $3 WHERE id = $1")
        .bind(id)
        .bind(want.is_minor)
        .bind(want.guardian_user_id)
        .execute(&pool)
        .await
        .unwrap();

    let passkey = insert_passkey(
        &pool,
        id,
        micros(Utc::now() + Duration::days(1)),
        micros(Utc::now() + Duration::days(2)),
    )
    .await;

    // Secrets at rest: the raw columns hold ciphertext, not the plaintext the caller set.
    let (raw_totp, raw_codes_type): (Option<String>, String) =
        sqlx::query_as("SELECT totp_secret, jsonb_typeof(backup_codes) FROM users WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        raw_totp.as_deref().is_some_and(SecretBox::is_encrypted),
        "totp_secret is stored in plaintext"
    );
    assert_eq!(
        raw_codes_type, "string",
        "backup_codes is stored in plaintext"
    );

    let by_id = users.get(id).await.unwrap().expect("get: user not found");
    assert_user("get", &by_id, &want, &passkey);

    let by_email = users
        .get_by_email(&want.email.to_uppercase())
        .await
        .unwrap()
        .expect("get_by_email: user not found");
    assert_user("get_by_email", &by_email, &want, &passkey);

    let stored_phone = want.phone.clone().unwrap();
    let by_phone = users
        .get_by_phone(&spaced_phone(&stored_phone))
        .await
        .unwrap()
        .expect("get_by_phone: user not found");
    assert_user("get_by_phone", &by_phone, &want, &passkey);

    let (page, total) = users.list_all(5, 0).await.unwrap();
    assert!(total >= 1, "list_all: total must count the test user");
    let by_list = page
        .iter()
        .find(|u| u.id == id)
        .expect("list_all: test user not on page one");
    assert_user("list_all", by_list, &want, &passkey);

    cleanup.run().await;
}

/// Deletes the test user (passkeys go with it by ON DELETE CASCADE) and closes the pool. If the
/// test panics first, the rows carry unique markers and are harmless.
struct TestCleanup {
    pool: PgPool,
    user_id: Uuid,
}

impl TestCleanup {
    async fn run(self) {
        let _ = sqlx::query("DELETE FROM users WHERE id=$1")
            .bind(self.user_id)
            .execute(&self.pool)
            .await;
        self.pool.close().await;
    }
}
