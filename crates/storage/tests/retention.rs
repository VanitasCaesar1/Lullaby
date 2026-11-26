//! DB-backed tests for the retention schedule and erasure jobs (migration 034):
//! `crates/storage/src/retention.rs` and `crates/storage/src/erasure.rs`.
//!
//! Skipped (each test returns at once) unless `TREATO_TEST_DATABASE_URL` points at a database
//! whose name starts with `treato_test_`. Every test creates its own users with unique
//! `@example.invalid` emails and removes them (and their jobs) at the end; counts are checked
//! as membership, never as absolute numbers, because the database is shared with other tests.
//! Policies are one shared table: tests that change one hold `POLICY_LOCK` and put it back.

mod support;

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use serde_json::Value;
use sqlx::PgPool;
use treato_common::config::{DatabaseConfig, RetentionConfig};
use treato_common::user::UserStatus;
use treato_common::verification::UserRole;
use treato_common::{AccountMerge, HealthOtpChallenge, Organization, OtpChannel, SecretBox, User};
use treato_storage::erasure::{ExecuteOutcome, JobStatus};
use treato_storage::retention::class;
use treato_storage::Storage;
use uuid::Uuid;

const T1: &str = "t1:dGVzdC1vbmx5LW1hc3Rlci1rZXktMDEyMzQ1Njc4OTA=";

static POLICY_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Env {
    storage: Storage,
    pool: PgPool,
    created: std::sync::Mutex<Vec<Uuid>>,
}

async fn setup() -> Option<Env> {
    let url = support::test_url()?;
    let storage = Storage::connect(&url, &DatabaseConfig::default())
        .await
        .unwrap()
        .with_secret_box(Arc::new(SecretBox::parse(T1).unwrap()));
    // Tests here delete and rewrite recent audit rows; maintenance mode (migration 106) allows that
    // on this pool. `storage` has its own pool and stays guarded, so the retention worker is tested
    // under the real trigger.
    let pool = support::audit_maintenance_pool(&url, 2).await;
    Some(Env {
        storage,
        pool,
        created: Default::default(),
    })
}

impl Env {
    /// An active, email-verified account created `created_days_ago` days ago that never signed in.
    async fn user(&self, created_days_ago: i64) -> User {
        let mut user = User::new(
            format!("erasure-{}@example.invalid", Uuid::new_v4()),
            "argon2-hash".into(),
        );
        user.email_verified = true;
        user.name = Some("Test Person".into());
        user.created_at = micros(Utc::now() - Duration::days(created_days_ago));
        user.updated_at = user.created_at;
        self.storage.users().create(&user).await.unwrap();
        self.created.lock().unwrap().push(user.id);
        user
    }

    async fn add_session(&self, user_id: Uuid, last_used: DateTime<Utc>) {
        sqlx::query(
            "INSERT INTO sessions (id, user_id, refresh_token_hash, last_used, expires_at) \
             VALUES ($1, $2, $3, $4, NOW() + INTERVAL '1 day')",
        )
        .bind(Uuid::new_v4())
        .bind(user_id)
        .bind(format!("hash-{}", Uuid::new_v4()))
        .bind(last_used)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    async fn row_count(&self, table: &str, user_id: Uuid) -> i64 {
        let (n,): (i64,) =
            sqlx::query_as(&format!("SELECT COUNT(*) FROM {table} WHERE user_id = $1"))
                .bind(user_id)
                .fetch_one(&self.pool)
                .await
                .unwrap();
        n
    }

    async fn finish(self) {
        let ids = self.created.lock().unwrap().clone();
        for id in ids {
            let _ = sqlx::query("DELETE FROM account_merges WHERE survivor_id = $1")
                .bind(id)
                .execute(&self.pool)
                .await;
            let _ = sqlx::query("DELETE FROM organizations WHERE owner_id = $1")
                .bind(id)
                .execute(&self.pool)
                .await;
            let _ = sqlx::query("DELETE FROM erasure_jobs WHERE user_id = $1")
                .bind(id)
                .execute(&self.pool)
                .await;
            let _ = sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(id)
                .execute(&self.pool)
                .await;
        }
        self.pool.close().await;
    }
}

fn micros(t: DateTime<Utc>) -> DateTime<Utc> {
    DateTime::from_timestamp_micros(t.timestamp_micros()).unwrap()
}

// ---- retention policies ---------------------------------------------------------------------

#[tokio::test]
async fn seed_is_present_and_the_schedule_reads_it() {
    let Some(env) = setup().await else { return };
    let store = env.storage.retention();
    let all = store.get_all().await.unwrap();
    let classes: Vec<&str> = all.iter().map(|p| p.data_class.as_str()).collect();
    for c in class::ALL {
        assert!(classes.contains(&c), "class {c} is not seeded: {classes:?}");
    }
    let get = |c: &str| all.iter().find(|p| p.data_class == c).unwrap();
    assert!(get(class::LOGIN_HISTORY).retain_days >= 365);
    assert!(get(class::AUDIT_LOG).retain_days >= 365);
    assert_eq!(
        get(class::INACTIVE_ACCOUNTS).notes.as_deref(),
        Some("48-hour notice before erasure")
    );
    assert!(get(class::INACTIVE_ACCOUNTS).retain_days > 0);
    assert!(get(class::DELETED_ACCOUNT_TOMBSTONE).retain_days > 0);
    assert!(all.iter().all(|p| !p.legal_basis.is_empty()));

    // The schedule is what the table says, floor applied.
    let schedule = store.schedule(&RetentionConfig::default()).await.unwrap();
    assert!(schedule.login_history >= 365 || schedule.login_history == 0);
    assert_eq!(
        schedule.days(class::INACTIVE_ACCOUNTS),
        Some(get(class::INACTIVE_ACCOUNTS).retain_days as u32)
    );
    env.finish().await;
}

#[tokio::test]
async fn set_and_get_round_trip_and_the_log_floor_holds() {
    let Some(env) = setup().await else { return };
    let _lock = POLICY_LOCK.lock().await;
    let store = env.storage.retention();
    let admin = Uuid::new_v4();

    // Ordinary class: the new value, basis, notes and author are stored.
    let original = store.get(class::TEMP_DATA).await.unwrap().unwrap();
    let set = store
        .set(
            class::TEMP_DATA,
            4,
            "test basis",
            Some("test notes"),
            Some(admin),
        )
        .await
        .unwrap();
    assert_eq!(set.retain_days, 4);
    assert_eq!(set.updated_by, Some(admin));
    let got = store.get(class::TEMP_DATA).await.unwrap().unwrap();
    assert_eq!(got, set);
    assert_eq!(got.legal_basis, "test basis");
    assert_eq!(got.notes.as_deref(), Some("test notes"));
    assert!(got.updated_at >= original.updated_at);

    // The guard: 1..364 is refused for the two log classes, in the store and in the table.
    for c in [class::AUDIT_LOG, class::LOGIN_HISTORY] {
        for days in [1, 90, 364] {
            let err = store.set(c, days, "x", None, None).await.unwrap_err();
            assert!(
                matches!(err, treato_common::Error::Validation(_)),
                "{c} {days}: {err}"
            );
        }
        let raw =
            sqlx::query("UPDATE retention_policies SET retain_days = 90 WHERE data_class = $1")
                .bind(c)
                .execute(&env.pool)
                .await;
        assert!(
            raw.is_err(),
            "{c}: the CHECK constraint must refuse 90 days"
        );
        // 365 and "forever" are accepted; put the original back afterwards.
        let before = store.get(c).await.unwrap().unwrap();
        assert_eq!(
            store
                .set(c, 365, "x", None, None)
                .await
                .unwrap()
                .retain_days,
            365
        );
        assert_eq!(
            store.set(c, 0, "x", None, None).await.unwrap().retain_days,
            0
        );
        store
            .set(
                c,
                before.retain_days as i64,
                &before.legal_basis,
                before.notes.as_deref(),
                before.updated_by,
            )
            .await
            .unwrap();
    }

    // Unknown class, negative days and an empty basis are refused too.
    assert!(store.set("nonsense", 5, "x", None, None).await.is_err());
    assert!(store
        .set(class::TEMP_DATA, -1, "x", None, None)
        .await
        .is_err());
    assert!(store
        .set(class::TEMP_DATA, 5, "  ", None, None)
        .await
        .is_err());

    store
        .set(
            class::TEMP_DATA,
            original.retain_days as i64,
            &original.legal_basis,
            original.notes.as_deref(),
            original.updated_by,
        )
        .await
        .unwrap();
    env.finish().await;
}

// ---- erasure jobs ---------------------------------------------------------------------------

#[tokio::test]
async fn create_then_cancel_is_never_executed() {
    let Some(env) = setup().await else { return };
    let erasure = env.storage.erasure();
    let user = env.user(1000).await;
    let t0 = micros(Utc::now());

    let job = erasure.create_job(user.id, t0).await.unwrap().expect("job");
    assert_eq!(job.status(), JobStatus::Pending);
    assert_eq!(job.scheduled_for, t0 + Duration::hours(48));
    assert!(
        env.storage
            .users()
            .get(user.id)
            .await
            .unwrap()
            .unwrap()
            .erasure_pending
    );
    // One open job per user.
    assert!(erasure.create_job(user.id, t0).await.unwrap().is_none());

    // Not notified: not due, however late.
    assert!(matches!(
        erasure
            .execute(job.id, t0 + Duration::days(30))
            .await
            .unwrap(),
        ExecuteOutcome::NotDue
    ));
    assert!(erasure.mark_notified(job.id, t0).await.unwrap());
    assert!(
        !erasure.mark_notified(job.id, t0).await.unwrap(),
        "only once"
    );
    assert!(erasure
        .due_jobs(t0 + Duration::hours(47), 10_000)
        .await
        .unwrap()
        .iter()
        .all(|j| j.id != job.id));
    assert!(erasure
        .due_jobs(t0 + Duration::hours(49), 10_000)
        .await
        .unwrap()
        .iter()
        .any(|j| j.id == job.id));

    // The person comes back: one UPDATE cancels the job and clears the flag.
    let cancelled = erasure.cancel_pending_erasure(user.id).await.unwrap();
    assert_eq!(cancelled, vec![job.id]);
    assert!(
        !env.storage
            .users()
            .get(user.id)
            .await
            .unwrap()
            .unwrap()
            .erasure_pending
    );
    assert!(erasure
        .cancel_pending_erasure(user.id)
        .await
        .unwrap()
        .is_empty());

    let after = erasure.get(job.id).await.unwrap().unwrap();
    assert_eq!(after.status(), JobStatus::Cancelled);
    assert_eq!(after.cancelled_reason.as_deref(), Some("user_activity"));
    assert!(matches!(
        erasure
            .execute(job.id, t0 + Duration::days(30))
            .await
            .unwrap(),
        ExecuteOutcome::Finished
    ));
    // The account is untouched.
    let kept = env.storage.users().get(user.id).await.unwrap().unwrap();
    assert_eq!(kept.status, UserStatus::Active);
    assert_eq!(kept.email, user.email);
    assert!(erasure
        .list(Some(JobStatus::Cancelled), 200, 0)
        .await
        .unwrap()
        .iter()
        .any(|j| j.id == job.id));
    env.finish().await;
}

#[tokio::test]
async fn create_execute_stores_a_verifiable_proof_and_a_tombstone() {
    let Some(env) = setup().await else { return };
    let erasure = env.storage.erasure();
    let user = env.user(1000).await;
    env.add_session(user.id, Utc::now() - Duration::days(900))
        .await;
    env.add_session(user.id, Utc::now() - Duration::days(800))
        .await;
    let t0 = micros(Utc::now());

    let job = erasure.create_job(user.id, t0).await.unwrap().expect("job");
    assert!(erasure
        .mark_notified(job.id, t0 + Duration::minutes(5))
        .await
        .unwrap());
    // scheduled_for passed, but the notice is under 48 hours old.
    assert!(matches!(
        erasure
            .execute(job.id, t0 + Duration::hours(48))
            .await
            .unwrap(),
        ExecuteOutcome::NotDue
    ));
    assert_eq!(env.row_count("sessions", user.id).await, 2);

    let now = t0 + Duration::hours(49);
    let ExecuteOutcome::Executed { proof } = erasure.execute(job.id, now).await.unwrap() else {
        panic!("job was not executed");
    };

    // Proof shape and content.
    assert_eq!(proof["user_id"], serde_json::json!(user.id));
    assert_eq!(proof["tombstone_id"], serde_json::json!(user.id));
    assert_eq!(proof["tables"]["sessions"], 2);
    for table in [
        "passkeys",
        "tokens",
        "user_credentials",
        "credential_changes",
    ] {
        assert_eq!(proof["tables"][table], 0, "{table}");
    }
    let hash = proof["hash"].as_str().expect("hash");
    assert_eq!(hash.len(), 64);
    assert!(erasure.verify_proof(&proof).await.unwrap());

    // The stored proof is the returned one, and tampering breaks the hash.
    let stored = erasure.get(job.id).await.unwrap().unwrap();
    assert_eq!(stored.status(), JobStatus::Executed);
    assert_eq!(stored.executed_at, Some(now));
    assert_eq!(stored.proof.as_ref(), Some(&proof));
    let mut forged: Value = proof.clone();
    forged["tables"]["sessions"] = serde_json::json!(0);
    assert!(!erasure.verify_proof(&forged).await.unwrap());
    let mut no_hash = proof.clone();
    no_hash.as_object_mut().unwrap().remove("hash");
    assert!(!erasure.verify_proof(&no_hash).await.unwrap());
    // The hash is the SHA-256 of the canonical proof without it, computed independently.
    let mut body = proof.clone();
    body.as_object_mut().unwrap().remove("hash");
    let (expected,): (String,) = sqlx::query_as("SELECT encode(sha256($1::bytea), 'hex')")
        .bind(treato_storage::erasure::canonical_json(&body).as_bytes())
        .fetch_one(&env.pool)
        .await
        .unwrap();
    assert_eq!(hash, expected);

    // The rows are gone and the account is a tombstone that holds nothing personal.
    assert_eq!(env.row_count("sessions", user.id).await, 0);
    let tomb = env.storage.users().get(user.id).await.unwrap().unwrap();
    assert_eq!(tomb.status, UserStatus::Deleted);
    assert_ne!(tomb.email, user.email);
    assert!(tomb.email.ends_with("@erased.invalid"));
    assert!(tomb.name.is_none() && tomb.phone.is_none() && tomb.avatar_url.is_none());
    assert!(tomb.password_hash.is_empty() && !tomb.erasure_pending);
    assert!(env
        .storage
        .users()
        .get_by_email(&user.email)
        .await
        .unwrap()
        .is_none());

    // Executing again does nothing.
    assert!(matches!(
        erasure.execute(job.id, now).await.unwrap(),
        ExecuteOutcome::Finished
    ));
    env.finish().await;
}

#[tokio::test]
async fn execution_cancels_when_the_person_signed_in_or_is_not_eligible() {
    let Some(env) = setup().await else { return };
    let erasure = env.storage.erasure();
    let t0 = micros(Utc::now());

    // Signed in after the job was created, by a path that does not clear the flag.
    let active = env.user(1000).await;
    let job = erasure.create_job(active.id, t0).await.unwrap().unwrap();
    erasure.mark_notified(job.id, t0).await.unwrap();
    sqlx::query("UPDATE users SET last_login = $2 WHERE id = $1")
        .bind(active.id)
        .bind(t0 + Duration::hours(1))
        .execute(&env.pool)
        .await
        .unwrap();
    assert!(matches!(
        erasure
            .execute(job.id, t0 + Duration::hours(50))
            .await
            .unwrap(),
        ExecuteOutcome::Cancelled { reason: "activity" }
    ));
    let kept = env.storage.users().get(active.id).await.unwrap().unwrap();
    assert_eq!(kept.status, UserStatus::Active);
    assert!(!kept.erasure_pending);

    // An administrator is never erased by this path.
    let admin = env.user(1000).await;
    let job = erasure.create_job(admin.id, t0).await.unwrap().unwrap();
    erasure.mark_notified(job.id, t0).await.unwrap();
    sqlx::query("UPDATE users SET role = 'admin' WHERE id = $1")
        .bind(admin.id)
        .execute(&env.pool)
        .await
        .unwrap();
    assert!(matches!(
        erasure
            .execute(job.id, t0 + Duration::hours(50))
            .await
            .unwrap(),
        ExecuteOutcome::Cancelled {
            reason: "not_eligible"
        }
    ));
    assert_eq!(
        env.storage
            .users()
            .get(admin.id)
            .await
            .unwrap()
            .unwrap()
            .role,
        UserRole::Admin
    );
    env.finish().await;
}

#[tokio::test]
async fn admin_cancel_clears_the_flag_and_buys_a_full_inactivity_period() {
    let Some(env) = setup().await else { return };
    let erasure = env.storage.erasure();
    let user = env.user(1000).await;
    let now = Utc::now();
    let cutoff = now - Duration::days(730);

    let before = erasure.inactive_candidates(cutoff, 100_000).await.unwrap();
    assert!(before.iter().any(|c| c.user_id == user.id));

    let job = erasure
        .create_job(user.id, micros(now))
        .await
        .unwrap()
        .unwrap();
    // An open job hides the user from the candidates.
    let during = erasure.inactive_candidates(cutoff, 100_000).await.unwrap();
    assert!(!during.iter().any(|c| c.user_id == user.id));

    let cancelled = erasure
        .cancel_job(job.id, "admin: patient called")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        cancelled.cancelled_reason.as_deref(),
        Some("admin: patient called")
    );
    assert!(erasure.cancel_job(job.id, "again").await.unwrap().is_none());
    assert!(
        !env.storage
            .users()
            .get(user.id)
            .await
            .unwrap()
            .unwrap()
            .erasure_pending
    );
    // Still inactive, but cancelled recently: not picked again straight away.
    let after = erasure.inactive_candidates(cutoff, 100_000).await.unwrap();
    assert!(!after.iter().any(|c| c.user_id == user.id));
    env.finish().await;
}

#[tokio::test]
async fn candidate_selection_rules() {
    let Some(env) = setup().await else { return };
    let erasure = env.storage.erasure();
    let now = Utc::now();
    let cutoff = now - Duration::days(730);

    let old = env.user(1000).await; // never signed in, created 1000 days ago
    let recent = env.user(10).await;
    let old_but_signed_in_lately = env.user(1000).await;
    sqlx::query("UPDATE users SET last_login = NOW() - INTERVAL '5 days' WHERE id = $1")
        .bind(old_but_signed_in_lately.id)
        .execute(&env.pool)
        .await
        .unwrap();
    let old_with_live_session = env.user(1000).await;
    env.add_session(old_with_live_session.id, now - Duration::days(1))
        .await;
    let owner = env.user(1000).await;
    sqlx::query("INSERT INTO organizations (id, name, slug, owner_id) VALUES ($1, 'T', $2, $3)")
        .bind(Uuid::new_v4())
        .bind(format!("erasure-{}", Uuid::new_v4()))
        .bind(owner.id)
        .execute(&env.pool)
        .await
        .unwrap();
    let staff = env.user(1000).await;
    sqlx::query("UPDATE users SET role = 'admin' WHERE id = $1")
        .bind(staff.id)
        .execute(&env.pool)
        .await
        .unwrap();
    let suspended = env.user(1000).await;
    sqlx::query("UPDATE users SET status = 'suspended' WHERE id = $1")
        .bind(suspended.id)
        .execute(&env.pool)
        .await
        .unwrap();
    let unverified = env.user(1000).await;
    sqlx::query("UPDATE users SET email_verified = FALSE WHERE id = $1")
        .bind(unverified.id)
        .execute(&env.pool)
        .await
        .unwrap();

    let unreachable_before = erasure.count_unreachable(cutoff).await.unwrap();
    let ids: Vec<Uuid> = erasure
        .inactive_candidates(cutoff, 100_000)
        .await
        .unwrap()
        .into_iter()
        .map(|c| c.user_id)
        .collect();
    assert!(
        ids.contains(&old.id),
        "inactive account must be a candidate"
    );
    for (who, name) in [
        (&recent, "recent"),
        (&old_but_signed_in_lately, "signed in lately"),
        (&old_with_live_session, "live session"),
        (&owner, "organization owner"),
        (&staff, "admin"),
        (&suspended, "suspended"),
        (&unverified, "no verified email"),
    ] {
        assert!(!ids.contains(&who.id), "{name} must not be a candidate");
    }
    // The one with no verified email is counted as unreachable instead.
    sqlx::query("UPDATE users SET email_verified = TRUE WHERE id = $1")
        .bind(unverified.id)
        .execute(&env.pool)
        .await
        .unwrap();
    let unreachable_after = erasure.count_unreachable(cutoff).await.unwrap();
    assert_eq!(unreachable_after, unreachable_before - 1);
    env.finish().await;
}

#[tokio::test]
async fn tombstones_are_purged_after_their_retention() {
    let Some(env) = setup().await else { return };
    let erasure = env.storage.erasure();
    // A fixed past clock, so the purge cutoff cannot reach tombstones other tests make now.
    let t0 = micros(
        DateTime::parse_from_rfc3339("2020-01-01T00:00:00Z")
            .unwrap()
            .into(),
    );
    let mut user = User::new(
        format!("erasure-{}@example.invalid", Uuid::new_v4()),
        "h".into(),
    );
    user.email_verified = true;
    user.created_at = t0 - Duration::days(900);
    env.storage.users().create(&user).await.unwrap();
    env.created.lock().unwrap().push(user.id);

    let job = erasure.create_job(user.id, t0).await.unwrap().unwrap();
    erasure.mark_notified(job.id, t0).await.unwrap();
    let now = t0 + Duration::hours(49);
    assert!(matches!(
        erasure.execute(job.id, now).await.unwrap(),
        ExecuteOutcome::Executed { .. }
    ));

    // Too early: kept.
    erasure
        .purge_tombstones(now - Duration::days(1), 1_000)
        .await
        .unwrap();
    assert!(env.storage.users().get(user.id).await.unwrap().is_some());
    // After the retention: removed; the job and its proof stay.
    let (purged, _blocked) = erasure
        .purge_tombstones(now + Duration::days(365), 1_000)
        .await
        .unwrap();
    assert!(purged >= 1);
    assert!(env.storage.users().get(user.id).await.unwrap().is_none());
    let kept = erasure.get(job.id).await.unwrap().unwrap();
    assert!(erasure
        .verify_proof(kept.proof.as_ref().unwrap())
        .await
        .unwrap());
    env.finish().await;
}

// ---- contact data: migration 036 ------------------------------------------------------------

/// Tests that run the one-off legacy redaction share one marker row and rewrite every legacy
/// audit row in the database, so they run one at a time.
static LEGACY_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn merge(survivor: Uuid, donor: Uuid, age_days: i64) -> AccountMerge {
    AccountMerge {
        id: Uuid::new_v4(),
        survivor_id: survivor,
        donor_id: donor,
        initiated_by: "test".into(),
        admin_id: None,
        credentials_moved: 1,
        records_migrated: serde_json::json!({}),
        donor_snapshot: serde_json::json!({"email": "donor@example.invalid", "name": "Donor"}),
        status: "completed".into(),
        rolled_back_at: None,
        rollback_reason: None,
        created_at: micros(Utc::now() - Duration::days(age_days)),
    }
}

#[tokio::test]
async fn contact_data_classes_are_seeded_and_in_the_schedule() {
    let Some(env) = setup().await else { return };
    let store = env.storage.retention();
    for c in [
        class::MERGE_SNAPSHOTS,
        class::INVITATIONS,
        class::OTP_CHALLENGES,
    ] {
        let p = store
            .get(c)
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("{c} is not seeded"));
        assert!(!p.legal_basis.is_empty(), "{c}");
        assert!(p.retain_days >= 0, "{c}");
        let schedule = store.schedule(&RetentionConfig::default()).await.unwrap();
        assert_eq!(schedule.days(c), Some(p.retain_days as u32), "{c}");
    }
    env.finish().await;
}

#[tokio::test]
async fn merge_snapshots_are_nulled_by_age_and_the_merge_row_stays() {
    let Some(env) = setup().await else { return };
    let merges = env.storage.merges();
    let survivor = env.user(10).await;
    let old = merge(survivor.id, Uuid::new_v4(), 100);
    let recent = merge(survivor.id, Uuid::new_v4(), 10);
    merges.create(&old).await.unwrap();
    merges.create(&recent).await.unwrap();

    let cutoff = Utc::now() - Duration::days(90);
    let n = merges.null_snapshots_older_than(cutoff).await.unwrap();
    assert!(n >= 1, "the old snapshot is counted");

    let old_after = merges.get(old.id).await.unwrap().expect("merge row kept");
    assert_eq!(old_after.donor_snapshot, Value::Null);
    assert_eq!(old_after.survivor_id, survivor.id);
    assert_eq!(old_after.donor_id, old.donor_id);
    assert_eq!(old_after.status, "completed");
    let recent_after = merges.get(recent.id).await.unwrap().unwrap();
    assert_eq!(recent_after.donor_snapshot, recent.donor_snapshot);

    // Running again changes nothing of ours.
    merges.null_snapshots_older_than(cutoff).await.unwrap();
    assert_eq!(
        merges.get(recent.id).await.unwrap().unwrap().donor_snapshot,
        recent.donor_snapshot
    );
    // A class of 0 days is "keep forever": the worker never calls this, and a cutoff in the
    // distant past nulls nothing of ours.
    merges
        .null_snapshots_older_than(Utc::now() - Duration::days(36_500))
        .await
        .unwrap();
    assert_ne!(
        merges.get(recent.id).await.unwrap().unwrap().donor_snapshot,
        Value::Null
    );
    env.finish().await;
}

#[tokio::test]
async fn closed_invitations_are_pruned_after_their_age_and_pending_ones_stay() {
    let Some(env) = setup().await else { return };
    let orgs = env.storage.organizations();
    let org = Organization::new(
        "Invitation retention".into(),
        format!("inv-retention-{}", Uuid::new_v4().simple()),
        Uuid::new_v4(),
    );
    orgs.create_organization(&org).await.unwrap();

    // (status, updated_days_ago, expires_in_days) -> deleted at a 90-day cutoff?
    let cases: [(&str, i64, i64, bool); 10] = [
        ("accepted", 100, -100, true),
        ("accepted", 10, -10, false),
        ("revoked", 100, 5, true),
        ("revoked", 10, 5, false),
        ("expired", 100, -100, true),
        ("expired", 5, -5, false),
        // Pending and still valid, however old the row: never touched.
        ("pending", 200, 30, false),
        // Pending but lapsed long ago: it can no longer be accepted.
        ("pending", 200, -100, true),
        // Pending, lapsed recently.
        ("pending", 200, -10, false),
        ("pending", 1, 1, false),
    ];
    let mut rows = Vec::new();
    for (i, (status, updated_days_ago, expires_in_days, deleted)) in cases.iter().enumerate() {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO organization_invitations (id, organization_id, inviter_id, \
                 invitee_identifier, invitee_kind, role_ids, status, token_hash, created_at, \
                 updated_at, expires_at) \
             VALUES ($1, $2, $3, $4, 'email', ARRAY[]::uuid[], $5, $6, \
                 NOW() - make_interval(days => $7), NOW() - make_interval(days => $7), \
                 NOW() + make_interval(days => $8))",
        )
        .bind(id)
        .bind(org.id)
        .bind(Uuid::new_v4())
        .bind(format!("invitee-{i}-{}@example.invalid", Uuid::new_v4()))
        .bind(status)
        .bind(format!("hash-{}", Uuid::new_v4()))
        .bind(*updated_days_ago as i32)
        .bind(*expires_in_days as i32)
        .execute(&env.pool)
        .await
        .unwrap();
        rows.push((id, *status, *deleted));
    }

    let purged = orgs
        .purge_closed_invitations(Utc::now() - Duration::days(90))
        .await
        .unwrap();
    assert!(purged >= 4, "the four old closed rows went, got {purged}");
    for (id, status, deleted) in rows {
        let (exists,): (bool,) =
            sqlx::query_as("SELECT EXISTS (SELECT 1 FROM organization_invitations WHERE id = $1)")
                .bind(id)
                .fetch_one(&env.pool)
                .await
                .unwrap();
        assert_eq!(exists, !deleted, "{status} {id}");
    }
    let _ = sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(org.id)
        .execute(&env.pool)
        .await;
    env.finish().await;
}

fn challenge(client: &str, age: Duration) -> HealthOtpChallenge {
    let created_at = micros(Utc::now() - age);
    HealthOtpChallenge {
        id: format!("otp-{}", Uuid::new_v4()),
        client_id: client.to_string(),
        channel: OtpChannel::Sms,
        destination: "+919000000001".into(),
        destination_hint: "+91 ••••••0001".into(),
        provider_request_id: None,
        purpose: "sign_in".into(),
        redirect_uri: "treato://callback".into(),
        code_challenge: "c".into(),
        code_challenge_method: "S256".into(),
        state: "s".into(),
        installation_hash: "i".into(),
        create_idempotency_key: format!("key-{}", Uuid::new_v4()),
        resend_idempotency_key: None,
        verify_idempotency_key: None,
        authorization_code: None,
        replaced_by: None,
        possession_verified_at: None,
        created_at,
        expires_at: created_at + Duration::minutes(10),
        resend_at: created_at + Duration::minutes(1),
    }
}

#[tokio::test]
async fn otp_challenges_older_than_the_class_are_deleted() {
    let Some(env) = setup().await else { return };
    let health = env.storage.health();
    let client = format!("otp-retention-{}", Uuid::new_v4().simple());
    sqlx::query("INSERT INTO oauth_clients (id, name) VALUES ($1, 'OTP retention test')")
        .bind(&client)
        .execute(&env.pool)
        .await
        .unwrap();

    let old = challenge(&client, Duration::days(3));
    let old_replaced = challenge(&client, Duration::days(2));
    let fresh = challenge(&client, Duration::hours(1));
    for c in [&old, &old_replaced, &fresh] {
        health.reserve_otp_challenge(c).await.unwrap();
    }
    // `fresh` replaced `old_replaced`: deleting the old one would break the foreign key, so the
    // prune keeps it until `fresh` goes too.
    sqlx::query("UPDATE health_otp_challenges SET replaced_by = $2 WHERE id = $1")
        .bind(&fresh.id)
        .bind(&old_replaced.id)
        .execute(&env.pool)
        .await
        .unwrap();

    let cutoff = Utc::now() - Duration::days(1);
    let n = health.purge_otp_challenges(cutoff).await.unwrap();
    assert!(n >= 1, "the old challenge went, got {n}");
    assert!(health.get_otp_challenge(&old.id).await.unwrap().is_none());
    assert!(health
        .get_otp_challenge(&old_replaced.id)
        .await
        .unwrap()
        .is_some());
    assert!(health.get_otp_challenge(&fresh.id).await.unwrap().is_some());

    // Once the newer challenge is old too, both go (one statement, no FK error).
    sqlx::query("UPDATE health_otp_challenges SET created_at = $2 WHERE id = $1")
        .bind(&fresh.id)
        .bind(Utc::now() - Duration::days(2))
        .execute(&env.pool)
        .await
        .unwrap();
    health.purge_otp_challenges(cutoff).await.unwrap();
    assert!(health.get_otp_challenge(&fresh.id).await.unwrap().is_none());
    assert!(health
        .get_otp_challenge(&old_replaced.id)
        .await
        .unwrap()
        .is_none());

    let _ = sqlx::query("DELETE FROM oauth_clients WHERE id = $1")
        .bind(&client)
        .execute(&env.pool)
        .await;
    env.finish().await;
}

async fn insert_legacy_row(pool: &PgPool, key: &str, details: Option<&str>) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO audit_logs (id, user_id, action, details, key, timestamp) \
         VALUES ($1, $2, 'account_suspended', $3, $4, NOW() - INTERVAL '400 days')",
    )
    .bind(id)
    .bind(Uuid::new_v4())
    .bind(details)
    .bind(key)
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn audit_row(pool: &PgPool, id: Uuid) -> (Option<String>, Option<Vec<u8>>) {
    sqlx::query_as("SELECT details, hash FROM audit_logs WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn legacy_audit_details_are_redacted_once_and_chained_rows_are_left_alone() {
    let Some(env) = setup().await else { return };
    let _lock = LEGACY_LOCK.lock().await;
    let audit = env.storage.audit();
    let run = treato_storage::audit::REDACT_LEGACY_DETAILS_RUN;
    sqlx::query("DELETE FROM maintenance_runs WHERE name = $1")
        .bind(run)
        .execute(&env.pool)
        .await
        .unwrap();

    let tag = Uuid::new_v4().simple().to_string();
    let with_pii = format!("Suspended person-{tag}@example.invalid, phone +919876543210");
    let legacy_key = insert_legacy_row(&env.pool, "Legacy.custom_action", Some(&with_pii)).await;
    let mapped_key = insert_legacy_row(
        &env.pool,
        "User.Suspended",
        Some(&format!("by admin-{tag}@example.invalid")),
    )
    .await;
    let clean = insert_legacy_row(&env.pool, "Legacy.custom_action", Some("no contact data")).await;
    let none = insert_legacy_row(&env.pool, "Legacy.custom_action", None).await;

    // A chained row that carries an email in `details`.
    let chained_details = format!("chained-{tag}@example.invalid");
    audit
        .record_event(
            &treato_common::audit::AuditEvent::new("Test.LegacyRedaction")
                .details(&chained_details),
        )
        .await
        .unwrap();
    let (chained_id,): (Uuid,) = sqlx::query_as("SELECT id FROM audit_logs WHERE details = $1")
        .bind(&chained_details)
        .fetch_one(&env.pool)
        .await
        .unwrap();
    let chained_before = audit_row(&env.pool, chained_id).await;
    assert!(chained_before.1.is_some(), "the v2 row is chained");

    let first = audit.redact_legacy_audit_details().await.unwrap();
    assert!(!first.already_done);
    assert!(first.redacted >= 2, "two rows of ours changed: {first:?}");
    assert!(first.chained_skipped >= 1, "{first:?}");

    assert_eq!(
        audit_row(&env.pool, legacy_key).await,
        (Some("Suspended <email>, phone <phone>".to_string()), None)
    );
    assert_eq!(
        audit_row(&env.pool, mapped_key).await,
        (Some("by <email>".to_string()), None)
    );
    assert_eq!(
        audit_row(&env.pool, clean).await,
        (Some("no contact data".to_string()), None)
    );
    assert_eq!(audit_row(&env.pool, none).await, (None, None));
    // The chained row: same details, same hash.
    assert_eq!(audit_row(&env.pool, chained_id).await, chained_before);

    // Done once: the marker holds the counts and a second call does nothing.
    let (result,): (Value,) = sqlx::query_as("SELECT result FROM maintenance_runs WHERE name = $1")
        .bind(run)
        .fetch_one(&env.pool)
        .await
        .unwrap();
    assert_eq!(result["redacted"], first.redacted);
    let second = audit.redact_legacy_audit_details().await.unwrap();
    assert!(second.already_done);
    assert_eq!((second.scanned, second.redacted), (0, 0));

    // Without the marker the rewrite is idempotent: nothing is left to change.
    sqlx::query("DELETE FROM maintenance_runs WHERE name = $1")
        .bind(run)
        .execute(&env.pool)
        .await
        .unwrap();
    let third = audit.redact_legacy_audit_details().await.unwrap();
    assert!(!third.already_done);
    assert_eq!(third.redacted, 0, "{third:?}");
    assert_eq!(audit_row(&env.pool, chained_id).await, chained_before);

    sqlx::query("DELETE FROM audit_logs WHERE id = ANY($1)")
        .bind(vec![legacy_key, mapped_key, clean, none])
        .execute(&env.pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM maintenance_runs WHERE name = $1")
        .bind(run)
        .execute(&env.pool)
        .await
        .unwrap();
    env.finish().await;
}

// ---- migration 087: setup link contacts ---------------------------------------------------

#[tokio::test]
async fn the_setup_links_class_is_seeded_at_thirty_days_and_is_in_the_schedule() {
    let Some(env) = setup().await else { return };
    let store = env.storage.retention();
    let policy = store
        .get(class::SETUP_LINKS)
        .await
        .unwrap()
        .expect("migration 087 seeds the class");
    assert_eq!(policy.retain_days, 30);
    assert!(!policy.legal_basis.is_empty());
    let schedule = store.schedule(&RetentionConfig::default()).await.unwrap();
    assert_eq!(schedule.days(class::SETUP_LINKS), Some(30));
    assert_eq!(schedule.setup_links, 30);
    // The class is overridable like the other contact-data classes (the guard allows 0 and 7).
    treato_storage::retention::validate_days(class::SETUP_LINKS, 7).unwrap();
    assert!(store
        .get_all()
        .await
        .unwrap()
        .iter()
        .any(|p| p.data_class == class::SETUP_LINKS));
    env.finish().await;
}

// ---- migration 043: idempotency keys, recovery attempts, known IPs ------------------------

#[tokio::test]
async fn idempotency_recovery_and_ip_classes_are_seeded_and_purge_only_old_rows() {
    let Some(env) = setup().await else { return };
    let store = env.storage.retention();
    let schedule = store.schedule(&RetentionConfig::default()).await.unwrap();
    for c in [
        class::IDEMPOTENCY_KEYS,
        class::RECOVERY_ATTEMPTS,
        class::KNOWN_IPS,
    ] {
        let p = store
            .get(c)
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("{c} is not seeded"));
        assert!(!p.legal_basis.is_empty(), "{c}");
        assert_eq!(schedule.days(c), Some(p.retain_days as u32), "{c}");
    }

    let user = env.user(10).await;
    let now = Utc::now();
    let cutoff = now - Duration::days(30);
    let old = now - Duration::days(400);
    let recent = now - Duration::days(2);

    // Idempotency keys: one expired long ago, one still live.
    for (key, expires) in [("old", old), ("live", now + Duration::hours(1))] {
        sqlx::query(
            "INSERT INTO health_idempotency (idempotency_key, user_id, operation, expires_at) \
             VALUES ($1, $2, 'test', $3)",
        )
        .bind(format!("{key}-{}", user.id))
        .bind(user.id)
        .bind(expires)
        .execute(&env.pool)
        .await
        .unwrap();
    }
    // Recovery attempts: closed and old, closed and recent, pending and old.
    for (status, created, resolved) in [
        ("rejected", old, Some(old)),
        ("approved", recent, Some(recent)),
        ("pending", old, None),
    ] {
        sqlx::query(
            "INSERT INTO recovery_attempts (user_id, method, status, created_at, resolved_at) \
             VALUES ($1, 'test', $2, $3, $4)",
        )
        .bind(user.id)
        .bind(status)
        .bind(created)
        .bind(resolved)
        .execute(&env.pool)
        .await
        .unwrap();
    }
    // Known IPs: one stale, one seen recently.
    for (ip, seen) in [("192.0.2.1", old), ("192.0.2.2", recent)] {
        sqlx::query(
            "INSERT INTO user_known_ips (user_id, ip_address, first_seen, last_seen) \
             VALUES ($1, $2, $3, $3)",
        )
        .bind(user.id)
        .bind(ip)
        .bind(seen)
        .execute(&env.pool)
        .await
        .unwrap();
    }

    assert!(store.purge_idempotency_keys(cutoff).await.unwrap() >= 1);
    assert!(store.purge_recovery_attempts(cutoff).await.unwrap() >= 1);
    assert!(store.purge_known_ips(cutoff).await.unwrap() >= 1);

    assert_eq!(env.row_count("health_idempotency", user.id).await, 1);
    let statuses: Vec<(String,)> =
        sqlx::query_as("SELECT status FROM recovery_attempts WHERE user_id = $1 ORDER BY status")
            .bind(user.id)
            .fetch_all(&env.pool)
            .await
            .unwrap();
    assert_eq!(
        statuses.into_iter().map(|(s,)| s).collect::<Vec<_>>(),
        vec!["approved".to_string(), "pending".to_string()]
    );
    let ips: Vec<(String,)> =
        sqlx::query_as("SELECT ip_address FROM user_known_ips WHERE user_id = $1")
            .bind(user.id)
            .fetch_all(&env.pool)
            .await
            .unwrap();
    assert_eq!(ips, vec![("192.0.2.2".to_string(),)]);

    // recovery_attempts has no ON DELETE CASCADE.
    sqlx::query("DELETE FROM recovery_attempts WHERE user_id = $1")
        .bind(user.id)
        .execute(&env.pool)
        .await
        .unwrap();
    env.finish().await;
}
