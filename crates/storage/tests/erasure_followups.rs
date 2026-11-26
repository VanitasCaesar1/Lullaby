//! DB-backed tests for what erasure cleans besides the `ERASED_TABLES` rows (migration 036,
//! docs/compliance/data-map.md section 3): merge snapshots, magic-link tokens, rights-request
//! free text and consent evidence, and their counts in the proof.
//!
//! Skipped (each test returns at once) unless `TREATO_TEST_DATABASE_URL` points at a database
//! whose name starts with `treato_test_`. Every test creates its own users with unique
//! `@example.invalid` emails and removes everything it made.

mod support;

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use treato_common::config::DatabaseConfig;
use treato_common::{AccountMerge, SecretBox, User};
use treato_storage::erasure::{
    ErasureReason, ExecuteOutcome, RequestOutcome, ERASED_TABLES, ERASURE_EXTRA_TABLES,
};
use treato_storage::Storage;
use uuid::Uuid;

const T1: &str = "t1:dGVzdC1vbmx5LW1hc3Rlci1rZXktMDEyMzQ1Njc4OTA=";

struct Env {
    storage: Storage,
    pool: PgPool,
    users: std::sync::Mutex<Vec<Uuid>>,
    token_hashes: std::sync::Mutex<Vec<String>>,
}

async fn setup() -> Option<Env> {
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
    Some(Env {
        storage,
        pool,
        users: Default::default(),
        token_hashes: Default::default(),
    })
}

fn micros(t: DateTime<Utc>) -> DateTime<Utc> {
    DateTime::from_timestamp_micros(t.timestamp_micros()).unwrap()
}

impl Env {
    /// An active, email-verified account that has been idle for 1000 days.
    async fn user(&self) -> User {
        let mut user = User::new(
            format!("followup-{}@example.invalid", Uuid::new_v4()),
            "argon2-hash".into(),
        );
        user.email_verified = true;
        user.created_at = micros(Utc::now() - Duration::days(1000));
        user.updated_at = user.created_at;
        self.storage.users().create(&user).await.unwrap();
        self.users.lock().unwrap().push(user.id);
        user
    }

    async fn merge(&self, survivor: Uuid, donor: Uuid) -> AccountMerge {
        let merge = AccountMerge {
            id: Uuid::new_v4(),
            survivor_id: survivor,
            donor_id: donor,
            initiated_by: "test".into(),
            admin_id: None,
            credentials_moved: 2,
            records_migrated: json!({"sessions": 1}),
            donor_snapshot: json!({"email": "donor@example.invalid", "name": "Donor"}),
            status: "completed".into(),
            rolled_back_at: None,
            rollback_reason: None,
            created_at: micros(Utc::now() - Duration::days(5)),
        };
        self.storage.merges().create(&merge).await.unwrap();
        merge
    }

    async fn token(&self, email: &str) -> String {
        let hash = format!("hash-{}", Uuid::new_v4());
        sqlx::query(
            "INSERT INTO one_time_tokens (id, token_hash, email, purpose, expires_at) \
             VALUES ($1, $2, $3, 'sign_in', NOW() + INTERVAL '1 hour')",
        )
        .bind(Uuid::new_v4())
        .bind(&hash)
        .bind(email)
        .execute(&self.pool)
        .await
        .unwrap();
        self.token_hashes.lock().unwrap().push(hash.clone());
        hash
    }

    async fn rights_request(&self, user_id: Uuid, details: Value) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO rights_requests (id, user_id, kind, status, received_at, due_at, details, response) \
             VALUES ($1, $2, 'grievance', 'received', NOW(), NOW() + INTERVAL '90 days', $3, 'we will look')",
        )
        .bind(id)
        .bind(user_id)
        .bind(&details)
        .execute(&self.pool)
        .await
        .unwrap();
        id
    }

    async fn consent(&self, user_id: Uuid, evidence: Value) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO consents (id, user_id, purpose, granted_at, channel, evidence) \
             VALUES ($1, $2, 'account', NOW(), 'web', $3)",
        )
        .bind(id)
        .bind(user_id)
        .bind(&evidence)
        .execute(&self.pool)
        .await
        .unwrap();
        id
    }

    /// Notice and execution, as the worker does it.
    async fn erase(&self, user_id: Uuid) -> Value {
        let erasure = self.storage.erasure();
        let t0 = micros(Utc::now());
        let job = erasure.create_job(user_id, t0).await.unwrap().expect("job");
        assert!(erasure
            .mark_notified(job.id, t0 + Duration::minutes(5))
            .await
            .unwrap());
        let ExecuteOutcome::Executed { proof } = erasure
            .execute(job.id, t0 + Duration::hours(49))
            .await
            .unwrap()
        else {
            panic!("job was not executed");
        };
        assert!(erasure.verify_proof(&proof).await.unwrap());
        proof
    }

    async fn snapshot(&self, merge_id: Uuid) -> Option<Value> {
        let (snapshot,): (Option<Value>,) =
            sqlx::query_as("SELECT donor_snapshot FROM account_merges WHERE id = $1")
                .bind(merge_id)
                .fetch_one(&self.pool)
                .await
                .unwrap();
        snapshot
    }

    async fn finish(self) {
        let ids = self.users.lock().unwrap().clone();
        let hashes = self.token_hashes.lock().unwrap().clone();
        let _ = sqlx::query("DELETE FROM one_time_tokens WHERE token_hash = ANY($1)")
            .bind(&hashes)
            .execute(&self.pool)
            .await;
        for id in ids {
            for sql in [
                "DELETE FROM account_merges WHERE survivor_id = $1 OR donor_id = $1",
                "DELETE FROM rights_requests WHERE user_id = $1",
                "DELETE FROM erasure_jobs WHERE user_id = $1",
                // Consents no longer cascade from the user (migration 105).
                "DELETE FROM consents WHERE user_id = $1",
                "DELETE FROM users WHERE id = $1",
            ] {
                let _ = sqlx::query(sql).bind(id).execute(&self.pool).await;
            }
        }
        self.pool.close().await;
    }
}

#[tokio::test]
async fn erasing_the_survivor_nulls_the_snapshot_and_keeps_the_merge_row() {
    let Some(env) = setup().await else { return };
    let survivor = env.user().await;
    let donor = Uuid::new_v4();
    let merge = env.merge(survivor.id, donor).await;
    let other_survivor = env.user().await;
    let unrelated = env.merge(other_survivor.id, Uuid::new_v4()).await;

    let proof = env.erase(survivor.id).await;

    assert_eq!(proof["tables"]["account_merges"], 1);
    assert_eq!(env.snapshot(merge.id).await, None, "snapshot is NULL");
    // The merge row is the audit trail and stays whole.
    let row = env.storage.merges().get(merge.id).await.unwrap().unwrap();
    assert_eq!(row.survivor_id, survivor.id);
    assert_eq!(row.donor_id, donor);
    assert_eq!(row.status, "completed");
    assert_eq!(row.credentials_moved, 2);
    assert_eq!(row.records_migrated, json!({"sessions": 1}));
    assert_eq!(row.donor_snapshot, Value::Null);
    // Someone else's merge is not touched.
    assert_eq!(
        env.snapshot(unrelated.id).await,
        Some(unrelated.donor_snapshot.clone())
    );
    env.finish().await;
}

#[tokio::test]
async fn erasing_the_donor_nulls_the_snapshot_too() {
    let Some(env) = setup().await else { return };
    let donor = env.user().await;
    let survivor = env.user().await;
    let merge = env.merge(survivor.id, donor.id).await;
    // A merge with the same donor but a different survivor goes as well; a merge of the
    // survivor with someone else does not.
    let second = env.merge(survivor.id, donor.id).await;
    let elsewhere = env.merge(survivor.id, Uuid::new_v4()).await;

    let proof = env.erase(donor.id).await;

    assert_eq!(proof["tables"]["account_merges"], 2);
    assert_eq!(env.snapshot(merge.id).await, None);
    assert_eq!(env.snapshot(second.id).await, None);
    assert_eq!(
        env.snapshot(elsewhere.id).await,
        Some(elsewhere.donor_snapshot.clone())
    );
    assert!(env.storage.merges().get(merge.id).await.unwrap().is_some());
    env.finish().await;
}

#[tokio::test]
async fn erasure_clears_tokens_request_text_and_consent_evidence_and_counts_them() {
    let Some(env) = setup().await else { return };
    let user = env.user().await;
    let stranger = env.user().await;

    let mine = env.token(&user.email).await;
    let mine_upper = env.token(&user.email.to_uppercase()).await;
    let theirs = env.token(&stranger.email).await;
    let request = env
        .rights_request(user.id, json!({"text": "my number is +919876543210"}))
        .await;
    let empty_request = env.rights_request(user.id, json!({})).await;
    let strangers_request = env
        .rights_request(stranger.id, json!({"text": "keep me"}))
        .await;
    let consent = env
        .consent(user.id, json!({"ip_hash": "abc", "request_id": "r1"}))
        .await;
    let strangers_consent = env.consent(stranger.id, json!({"ip_hash": "def"})).await;

    let proof = env.erase(user.id).await;

    // Counts, under the table names the module lists.
    for table in ERASURE_EXTRA_TABLES {
        assert!(
            proof["tables"].get(*table).is_some(),
            "{table} in the proof"
        );
    }
    assert_eq!(proof["tables"]["one_time_tokens"], 2);
    assert_eq!(
        proof["tables"]["rights_requests"], 1,
        "an empty one is not counted"
    );
    assert_eq!(proof["tables"]["consents"], 1);
    assert_eq!(proof["tables"]["account_merges"], 0);

    let token_exists = |hash: String| {
        let pool = env.pool.clone();
        async move {
            let (n,): (i64,) =
                sqlx::query_as("SELECT COUNT(*) FROM one_time_tokens WHERE token_hash = $1")
                    .bind(hash)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            n == 1
        }
    };
    assert!(!token_exists(mine).await);
    assert!(!token_exists(mine_upper).await);
    assert!(token_exists(theirs).await, "another person's token stays");

    // The request rows stay; only the free text goes.
    let read_request = |id: Uuid| {
        let pool = env.pool.clone();
        async move {
            sqlx::query_as::<_, (Value, String, String)>(
                "SELECT details, kind, response FROM rights_requests WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(
        read_request(request).await,
        (
            json!({}),
            "grievance".to_string(),
            "we will look".to_string()
        )
    );
    assert_eq!(read_request(empty_request).await.0, json!({}));
    assert_eq!(
        read_request(strangers_request).await.0,
        json!({"text": "keep me"})
    );

    // The consent row stays; only the evidence goes.
    let read_consent = |id: Uuid| {
        let pool = env.pool.clone();
        async move {
            sqlx::query_as::<_, (Value, String, String, Option<DateTime<Utc>>)>(
                "SELECT evidence, purpose, channel, withdrawn_at FROM consents WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(
        read_consent(consent).await,
        (json!({}), "account".to_string(), "web".to_string(), None)
    );
    assert_eq!(
        read_consent(strangers_consent).await.0,
        json!({"ip_hash": "def"})
    );
    env.finish().await;
}

// ---------------------------------------------------------------------------------------------
// Erasure on request (migration 037, docs/INTERNAL_ERASURE.md)
// ---------------------------------------------------------------------------------------------

fn key() -> String {
    format!("test-key-{}", Uuid::new_v4())
}

#[tokio::test]
async fn a_request_erases_through_the_same_path_and_repeats_as_already_erased() {
    let Some(env) = setup().await else { return };
    let erasure = env.storage.erasure();
    let user = env.user().await;
    let donor = Uuid::new_v4();
    let merge = env.merge(user.id, donor).await;
    let token = env.token(&user.email).await;
    env.rights_request(user.id, json!({"text": "private"}))
        .await;
    env.consent(user.id, json!({"ip_hash": "abc"})).await;
    // What the inactivity path produces for another user, to compare the proofs.
    let worker_proof = env.erase(env.user().await.id).await;

    let now = micros(Utc::now());
    let k = key();
    let RequestOutcome::Erased(done) = erasure
        .erase_on_request(user.id, ErasureReason::UserRequest, &k, now)
        .await
        .unwrap()
    else {
        panic!("not erased");
    };
    assert_eq!(done.user_id, user.id);
    assert_eq!(done.reason, ErasureReason::UserRequest);
    assert!(erasure.verify_proof(&done.proof).await.unwrap());
    assert_eq!(done.proof["user_id"], json!(user.id));
    assert_eq!(done.proof["tombstone_id"], json!(user.id));
    // Same shape and the same tables as the worker's proof.
    let keys = |p: &Value| {
        let mut k: Vec<String> = p.as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    };
    assert_eq!(keys(&done.proof), keys(&worker_proof));
    assert_eq!(
        keys(&done.proof["tables"]),
        keys(&worker_proof["tables"]),
        "request and worker clean the same places"
    );
    for table in ERASED_TABLES
        .iter()
        .map(|(t, _)| *t)
        .chain(ERASURE_EXTRA_TABLES.iter().copied())
    {
        assert!(done.proof["tables"].get(table).is_some(), "{table}");
    }
    assert_eq!(done.proof["tables"]["account_merges"], 1);
    assert_eq!(done.proof["tables"]["one_time_tokens"], 1);
    assert_eq!(done.proof["tables"]["rights_requests"], 1);
    assert_eq!(done.proof["tables"]["consents"], 1);

    // The tombstone, the merge row, the job row with reason and key.
    let (status, email): (String, String) =
        sqlx::query_as("SELECT status, email FROM users WHERE id = $1")
            .bind(user.id)
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert_eq!(status, "deleted");
    assert_eq!(email, format!("erased+{}@erased.invalid", user.id));
    assert!(env.snapshot(merge.id).await.is_none());
    let (left,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM one_time_tokens WHERE token_hash = $1")
            .bind(&token)
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert_eq!(left, 0);
    let (reason, stored_key, executed): (String, Option<String>, bool) = sqlx::query_as(
        "SELECT reason, idempotency_key, executed_at IS NOT NULL FROM erasure_jobs WHERE id = $1",
    )
    .bind(done.job_id)
    .fetch_one(&env.pool)
    .await
    .unwrap();
    assert_eq!(
        (reason.as_str(), stored_key.as_deref(), executed),
        ("user_request", Some(k.as_str()), true)
    );

    // Same key: the stored proof, nothing new.
    let RequestOutcome::AlreadyErased(again) = erasure
        .erase_on_request(
            user.id,
            ErasureReason::UserRequest,
            &k,
            now + Duration::seconds(5),
        )
        .await
        .unwrap()
    else {
        panic!("not already erased");
    };
    assert_eq!(again, done);
    // Another key for the tombstoned user: same proof again, and no second job.
    let RequestOutcome::AlreadyErased(other_key) = erasure
        .erase_on_request(user.id, ErasureReason::Admin, &key(), now)
        .await
        .unwrap()
    else {
        panic!("not already erased");
    };
    assert_eq!(other_key.job_id, done.job_id);
    let (jobs,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM erasure_jobs WHERE user_id = $1")
        .bind(user.id)
        .fetch_one(&env.pool)
        .await
        .unwrap();
    assert_eq!(jobs, 1);
    // The key belongs to this user only.
    let stranger = env.user().await;
    assert_eq!(
        erasure
            .erase_on_request(stranger.id, ErasureReason::UserRequest, &k, now)
            .await
            .unwrap(),
        RequestOutcome::KeyConflict
    );
    assert_eq!(
        erasure.executed_for_user(user.id).await.unwrap(),
        Some(done)
    );
    assert_eq!(erasure.executed_for_user(stranger.id).await.unwrap(), None);
    env.finish().await;
}

#[tokio::test]
async fn a_request_supersedes_an_open_inactivity_job_and_needs_no_notice() {
    let Some(env) = setup().await else { return };
    let erasure = env.storage.erasure();
    let user = env.user().await;
    let now = micros(Utc::now());
    // An inactivity job, created but never notified: the worker could not run it.
    let job = erasure
        .create_job(user.id, now)
        .await
        .unwrap()
        .expect("job");
    assert_eq!(
        erasure.execute(job.id, now).await.unwrap(),
        ExecuteOutcome::NotDue
    );
    let RequestOutcome::Erased(done) = erasure
        .erase_on_request(user.id, ErasureReason::UserRequest, &key(), now)
        .await
        .unwrap()
    else {
        panic!("not erased");
    };
    assert_ne!(done.job_id, job.id);
    let old = erasure.get(job.id).await.unwrap().expect("old job");
    assert_eq!(old.cancelled_reason.as_deref(), Some("superseded"));
    assert!(old.executed_at.is_none());
    let (pending,): (bool,) = sqlx::query_as("SELECT erasure_pending FROM users WHERE id = $1")
        .bind(user.id)
        .fetch_one(&env.pool)
        .await
        .unwrap();
    assert!(!pending);
    env.finish().await;
}

#[tokio::test]
async fn a_request_refuses_an_administrator_and_an_unknown_user_and_keeps_the_key_free() {
    let Some(env) = setup().await else { return };
    let erasure = env.storage.erasure();
    let admin = env.user().await;
    sqlx::query("UPDATE users SET role = 'admin' WHERE id = $1")
        .bind(admin.id)
        .execute(&env.pool)
        .await
        .unwrap();
    let now = micros(Utc::now());
    let k = key();
    assert_eq!(
        erasure
            .erase_on_request(admin.id, ErasureReason::UserRequest, &k, now)
            .await
            .unwrap(),
        RequestOutcome::NotEligible {
            reason: "admin_account"
        }
    );
    let (status,): (String,) = sqlx::query_as("SELECT status FROM users WHERE id = $1")
        .bind(admin.id)
        .fetch_one(&env.pool)
        .await
        .unwrap();
    assert_eq!(status, "active", "a refusal changes nothing");
    let (used,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM erasure_jobs WHERE idempotency_key = $1")
            .bind(&k)
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert_eq!(used, 0, "a refusal leaves no job and no key behind");

    assert_eq!(
        erasure
            .erase_on_request(Uuid::new_v4(), ErasureReason::UserRequest, &k, now)
            .await
            .unwrap(),
        RequestOutcome::NotFound
    );
    // Once the cause is gone the same key works.
    sqlx::query("UPDATE users SET role = 'user' WHERE id = $1")
        .bind(admin.id)
        .execute(&env.pool)
        .await
        .unwrap();
    assert!(matches!(
        erasure
            .erase_on_request(admin.id, ErasureReason::UserRequest, &k, now)
            .await
            .unwrap(),
        RequestOutcome::Erased(_)
    ));
    // The inactivity reason is not a request.
    assert!(erasure
        .erase_on_request(admin.id, ErasureReason::Inactivity, &key(), now)
        .await
        .is_err());
    env.finish().await;
}

#[tokio::test]
async fn two_concurrent_requests_with_one_key_erase_once() {
    let Some(env) = setup().await else { return };
    let user = env.user().await;
    let k = key();
    let now = micros(Utc::now());
    let (first, second) = (env.storage.erasure(), env.storage.erasure());
    let (a, b) = tokio::join!(
        first.erase_on_request(user.id, ErasureReason::UserRequest, &k, now),
        second.erase_on_request(user.id, ErasureReason::UserRequest, &k, now),
    );
    let outcomes = [a.unwrap(), b.unwrap()];
    let erased = outcomes
        .iter()
        .filter(|o| matches!(o, RequestOutcome::Erased(_)))
        .count();
    let already = outcomes
        .iter()
        .filter(|o| matches!(o, RequestOutcome::AlreadyErased(_)))
        .count();
    assert_eq!((erased, already), (1, 1), "{outcomes:?}");
    env.finish().await;
}

#[tokio::test]
async fn erasure_deletes_the_health_otp_challenges_of_the_persons_codes() {
    let Some(env) = setup().await else { return };
    let user = env.user().await;
    let other = env.user().await;
    // `health_otp_challenges.client_id` is a foreign key.
    let client = treato_common::OAuthClient::new(
        format!("followup-client-{}", Uuid::new_v4()),
        "Followup".into(),
        vec![],
        vec![],
    );
    env.storage.clients().upsert(&client).await.unwrap();
    let challenge = |id: &str, code: Option<&str>, replaced_by: Option<&str>| {
        let (pool, client_id) = (env.pool.clone(), client.id.clone());
        let (id, code, replaced_by) = (
            id.to_string(),
            code.map(str::to_string),
            replaced_by.map(str::to_string),
        );
        async move {
            sqlx::query(
                "INSERT INTO health_otp_challenges (id, client_id, channel, destination, \
                     destination_hint, purpose, redirect_uri, code_challenge, \
                     code_challenge_method, oauth_state, installation_hash, \
                     create_idempotency_key, authorization_code, replaced_by, expires_at, resend_at) \
                 VALUES ($1, $2, 'sms', '+910000000000', '+91 ••••00', 'sign_in', 'x://cb', 'c', \
                     'S256', 's', 'h', $1, $3, $4, NOW() + INTERVAL '1 hour', NOW())",
            )
            .bind(id)
            .bind(client_id)
            .bind(code)
            .bind(replaced_by)
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    let code = |code: &str, user_id: Uuid| {
        let (pool, client_id) = (env.pool.clone(), client.id.clone());
        let code = code.to_string();
        async move {
            sqlx::query(
                "INSERT INTO authorization_codes (code, client_id, user_id, redirect_uri, expires_at) \
                 VALUES ($1, $2, $3, 'x://cb', NOW() + INTERVAL '1 hour')",
            )
            .bind(code)
            .bind(client_id)
            .bind(user_id)
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    let tag = Uuid::new_v4().to_string();
    let (new, old, mine_code, theirs_code) = (
        format!("new-{tag}"),
        format!("old-{tag}"),
        format!("mine-{tag}"),
        format!("theirs-{tag}"),
    );
    code(&mine_code, user.id).await;
    code(&theirs_code, other.id).await;
    // `old` was replaced by `new` (a foreign key), and only `new` ended in the person's code.
    challenge(&new, Some(&mine_code), None).await;
    challenge(&old, None, Some(&new)).await;
    let theirs = format!("theirs-{tag}-c");
    challenge(&theirs, Some(&theirs_code), None).await;

    let proof = env.erase(user.id).await;
    assert_eq!(proof["tables"]["health_otp_challenges"], 1);
    let exists = |id: String| {
        let pool = env.pool.clone();
        async move {
            let (n,): (i64,) =
                sqlx::query_as("SELECT COUNT(*) FROM health_otp_challenges WHERE id = $1")
                    .bind(id)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            n == 1
        }
    };
    assert!(!exists(new).await);
    assert!(
        exists(old).await,
        "a challenge with no code is not linked to anyone"
    );
    assert!(exists(theirs).await, "another person's challenge stays");

    for sql in [
        "DELETE FROM health_otp_challenges WHERE client_id = $1",
        "DELETE FROM authorization_codes WHERE client_id = $1",
    ] {
        sqlx::query(sql)
            .bind(&client.id)
            .execute(&env.pool)
            .await
            .unwrap();
    }
    env.storage.clients().delete(&client.id).await.unwrap();
    env.finish().await;
}
