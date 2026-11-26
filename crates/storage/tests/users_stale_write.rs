//! DB-backed tests: a stale full-row `UserStore::update` cannot undo a suspension, a demotion or a
//! password change made after the caller loaded the user (a sign-in loads the user, spends
//! hundreds of milliseconds in Argon2, then writes the whole row back).
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a database whose name starts with
//! `lullaby_test_`; otherwise each test is a no-op.

mod support;

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use lullaby_common::config::DatabaseConfig;
use lullaby_common::user::UserStatus;
use lullaby_common::verification::UserRole;
use lullaby_common::{SecretBox, User};
use lullaby_storage::{Storage, TotpEnable};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use uuid::Uuid;

const T1: &str = "t1:dGVzdC1vbmx5LW1hc3Rlci1rZXktMDEyMzQ1Njc4OTA=";

async fn setup() -> Option<(Storage, PgPool)> {
    let url = support::test_url()?;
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

fn micros(t: DateTime<Utc>) -> DateTime<Utc> {
    DateTime::from_timestamp_micros(t.timestamp_micros()).unwrap()
}

fn user(label: &str, role: UserRole) -> User {
    let mut user = User::new(
        format!("stale-{label}-{}@example.invalid", Uuid::new_v4()),
        "hash-before".into(),
    );
    user.role = role;
    user.password_changed_at = Some(micros(Utc::now() - Duration::days(30)));
    user
}

async fn remove(pool: PgPool, id: Uuid) {
    let _ = sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(id)
        .execute(&pool)
        .await;
    pool.close().await;
}

/// A sign-in loaded the user, an administrator then suspended and demoted them, and the sign-in
/// writes its copy back: the suspension and the demotion stay, the sign-in's own columns land.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_concurrent_sign_in_write_cannot_undo_a_suspension_or_a_demotion() {
    let Some((storage, pool)) = setup().await else {
        return;
    };
    let users = storage.users();
    let original = user("susp", UserRole::Admin);
    users.create(&original).await.unwrap();

    // The sign-in's copy, loaded before the administrator acts.
    let mut stale = users.get(original.id).await.unwrap().unwrap();
    assert_eq!(stale.status, UserStatus::Active);
    assert_eq!(stale.role, UserRole::Admin);

    // The administrator's write, whatever path made it.
    sqlx::query("UPDATE users SET status = 'suspended', role = 'user' WHERE id = $1")
        .bind(original.id)
        .execute(&pool)
        .await
        .unwrap();

    let signed_in = micros(Utc::now());
    stale.last_login = Some(signed_in);
    stale.failed_login_attempts = 0;
    users.update(&stale).await.unwrap();

    let after = users.get(original.id).await.unwrap().unwrap();
    assert_eq!(after.status, UserStatus::Suspended, "suspension undone");
    assert_eq!(after.role, UserRole::User, "demotion undone");
    assert_eq!(after.last_login, Some(signed_in), "the sign-in write lost");
    remove(pool, original.id).await;
}

/// A person changed their password while a sign-in held the old row: the old hash, history and
/// change time do not come back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_write_cannot_restore_an_old_password_hash() {
    let Some((storage, pool)) = setup().await else {
        return;
    };
    let users = storage.users();
    let original = user("pw", UserRole::User);
    users.create(&original).await.unwrap();

    let mut stale = users.get(original.id).await.unwrap().unwrap();

    let changed_at = micros(Utc::now());
    sqlx::query(
        "UPDATE users SET password_hash = 'hash-after', \
             password_history = '[\"hash-before\"]'::jsonb, password_changed_at = $2 WHERE id = $1",
    )
    .bind(original.id)
    .bind(changed_at)
    .execute(&pool)
    .await
    .unwrap();

    stale.last_login = Some(micros(Utc::now()));
    users.update(&stale).await.unwrap();

    let after = users.get(original.id).await.unwrap().unwrap();
    assert_eq!(after.password_hash, "hash-after", "old hash restored");
    assert_eq!(
        after.password_history,
        vec!["hash-before".to_string()],
        "history rolled back"
    );
    assert_eq!(after.password_changed_at, Some(changed_at));
    assert_eq!(after.last_login, stale.last_login);
    remove(pool, original.id).await;
}

/// The column-scoped writers persist their own column and leave every other one as stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_scoped_writers_change_only_their_own_columns() {
    let Some((storage, pool)) = setup().await else {
        return;
    };
    let users = storage.users();
    let mut original = user("scoped", UserRole::Admin);
    original.must_reset_password = true;
    original.password_history = vec!["older".into()];
    users.create(&original).await.unwrap();
    let id = original.id;

    users.set_status(id, UserStatus::Suspended).await.unwrap();
    let after = users.get(id).await.unwrap().unwrap();
    assert_eq!(after.status, UserStatus::Suspended);
    assert_eq!(after.role, UserRole::Admin);
    assert_eq!(after.password_hash, "hash-before");

    users.set_role(id, UserRole::User).await.unwrap();
    let after = users.get(id).await.unwrap().unwrap();
    assert_eq!(after.role, UserRole::User);
    assert_eq!(after.status, UserStatus::Suspended);

    // `None` history and change time stay as stored; the password write clears the reset flag.
    users
        .set_password(id, "hash-one", None, None)
        .await
        .unwrap();
    let after = users.get(id).await.unwrap().unwrap();
    assert_eq!(after.password_hash, "hash-one");
    assert_eq!(after.password_history, vec!["older".to_string()]);
    assert_eq!(after.password_changed_at, original.password_changed_at);
    assert!(!after.must_reset_password);
    assert_eq!(after.status, UserStatus::Suspended);
    assert_eq!(after.role, UserRole::User);

    let changed_at = micros(Utc::now());
    let history = vec!["hash-one".to_string(), "older".to_string()];
    users
        .set_password(id, "hash-two", Some(&history), Some(changed_at))
        .await
        .unwrap();
    let after = users.get(id).await.unwrap().unwrap();
    assert_eq!(after.password_hash, "hash-two");
    assert_eq!(after.password_history, history);
    assert_eq!(after.password_changed_at, Some(changed_at));

    // The combined writers apply both parts, in one transaction.
    let mut copy = users.get(id).await.unwrap().unwrap();
    copy.name = Some("Renamed".into());
    copy.failed_login_attempts = 4;
    users
        .update_and_set_status(&copy, UserStatus::Active)
        .await
        .unwrap();
    let after = users.get(id).await.unwrap().unwrap();
    assert_eq!(after.status, UserStatus::Active);
    assert_eq!(after.name.as_deref(), Some("Renamed"));
    assert_eq!(after.failed_login_attempts, 4);

    copy.failed_login_attempts = 0;
    users
        .update_and_set_password(&copy, "hash-three", None, None)
        .await
        .unwrap();
    let after = users.get(id).await.unwrap().unwrap();
    assert_eq!(after.password_hash, "hash-three");
    assert_eq!(after.failed_login_attempts, 0);
    remove(pool, id).await;
}

/// The owner removed an authenticator app (recovery, or an administrator's factor removal) while
/// a sign-in held the old row: the sign-in's write does not bring the app, its secret or its
/// backup codes back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_write_cannot_restore_a_removed_authenticator() {
    let Some((storage, pool)) = setup().await else {
        return;
    };
    let users = storage.users();
    let mut original = user("totp", UserRole::User);
    original.totp_secret = Some("JBSWY3DPEHPK3PXP".into());
    original.totp_enabled = true;
    original.backup_codes = vec!["code-one".into(), "code-two".into()];
    users.create(&original).await.unwrap();

    let mut stale = users.get(original.id).await.unwrap().unwrap();
    assert!(stale.totp_enabled && stale.totp_secret.is_some());

    // The removal, through the administrator's factor-removal writer.
    assert!(storage.user_admin().clear_totp(original.id).await.unwrap());

    stale.last_login = Some(micros(Utc::now()));
    users.update(&stale).await.unwrap();

    let after = users.get(original.id).await.unwrap().unwrap();
    assert!(!after.totp_enabled, "the authenticator came back");
    assert_eq!(after.totp_secret, None, "the secret came back");
    assert!(after.backup_codes.is_empty(), "the backup codes came back");
    assert_eq!(after.last_login, stale.last_login);
    remove(pool, original.id).await;
}

/// The second-factor writers: the secret, the enable (only for the verified secret), the clear,
/// the backup-code replacement (only with a factor) and the provisioning writer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_second_factor_writers_change_only_their_own_columns() {
    let Some((storage, pool)) = setup().await else {
        return;
    };
    let users = storage.users();
    let original = user("mfa", UserRole::User);
    users.create(&original).await.unwrap();
    let id = original.id;
    let codes = vec!["hash-a".to_string(), "hash-b".to_string()];

    // A pending secret: stored sealed, `totp_enabled` untouched.
    users
        .set_pending_totp_secret(id, "SECRET-ONE", false)
        .await
        .unwrap();
    let after = users.get(id).await.unwrap().unwrap();
    assert_eq!(after.totp_secret.as_deref(), Some("SECRET-ONE"));
    assert!(!after.totp_enabled);
    let raw: Option<String> = sqlx::query_scalar("SELECT totp_secret FROM users WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(raw.as_deref().is_some_and(SecretBox::is_encrypted));

    // Backup codes need a factor: refused while the app is off.
    assert!(!users.replace_backup_codes(id, &codes).await.unwrap());

    // Enable is for the verified secret only.
    assert_eq!(
        users
            .enable_totp(id, "SECRET-TWO", &codes, false)
            .await
            .unwrap(),
        TotpEnable::SecretChanged
    );
    let after = users.get(id).await.unwrap().unwrap();
    assert!(!after.totp_enabled && after.backup_codes.is_empty());
    assert_eq!(
        users
            .enable_totp(id, "SECRET-ONE", &codes, false)
            .await
            .unwrap(),
        TotpEnable::Enabled
    );
    let after = users.get(id).await.unwrap().unwrap();
    assert!(after.totp_enabled);
    assert_eq!(after.backup_codes, codes);

    // A rotation keeps the app on; regeneration replaces the codes while a factor exists.
    users
        .set_totp_secret(id, Some("SECRET-THREE"))
        .await
        .unwrap();
    let after = users.get(id).await.unwrap().unwrap();
    assert!(after.totp_enabled);
    assert_eq!(after.totp_secret.as_deref(), Some("SECRET-THREE"));
    let fresh = vec!["hash-c".to_string()];
    assert!(users.replace_backup_codes(id, &fresh).await.unwrap());
    assert_eq!(users.get(id).await.unwrap().unwrap().backup_codes, fresh);

    // The clear drops all three; a second clear finds nothing; a stale enable cannot revive it.
    assert!(users.clear_totp(id).await.unwrap());
    assert!(!users.clear_totp(id).await.unwrap());
    assert_eq!(
        users
            .enable_totp(id, "SECRET-THREE", &codes, false)
            .await
            .unwrap(),
        TotpEnable::SecretChanged
    );
    let after = users.get(id).await.unwrap().unwrap();
    assert!(!after.totp_enabled && after.totp_secret.is_none() && after.backup_codes.is_empty());

    // Provisioning writes all three outright.
    users
        .set_mfa(id, Some("SECRET-FOUR"), true, &codes)
        .await
        .unwrap();
    let after = users.get(id).await.unwrap().unwrap();
    assert_eq!(after.totp_secret.as_deref(), Some("SECRET-FOUR"));
    assert!(after.totp_enabled);
    assert_eq!(after.backup_codes, codes);
    remove(pool, id).await;
}

/// Many requests spend one backup code at the same moment: exactly one gets `true`, the code is
/// gone, the others stay; spending an absent code is `false`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_concurrent_spends_of_one_backup_code_succeed_once() {
    let Some((storage, pool)) = setup().await else {
        return;
    };
    let users = storage.users();
    let original = user("spend", UserRole::User);
    users.create(&original).await.unwrap();
    let id = original.id;
    let codes: Vec<String> = ["aa", "bb", "cc"].iter().map(|c| c.repeat(32)).collect();
    users
        .set_mfa(id, Some("JBSWY3DPEHPK3PXP"), true, &codes)
        .await
        .unwrap();

    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let storage = storage.clone();
        let code = codes[1].clone();
        tasks.spawn(async move {
            storage
                .users()
                .consume_backup_code(id, &code)
                .await
                .unwrap()
        });
    }
    let mut wins = 0;
    while let Some(done) = tasks.join_next().await {
        wins += usize::from(done.unwrap());
    }
    assert_eq!(wins, 1);
    let after = users.get(id).await.unwrap().unwrap();
    assert_eq!(after.backup_codes, vec![codes[0].clone(), codes[2].clone()]);
    assert!(!users.consume_backup_code(id, &codes[1]).await.unwrap());
    assert!(users.consume_backup_code(id, &codes[0]).await.unwrap());
    remove(pool, id).await;
}
