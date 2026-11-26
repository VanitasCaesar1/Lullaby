use std::{
    env,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

use chrono::{Duration, Utc};
use lullaby_storage::{AccountDeletionStore, DeletionOtpDestination, OtpReservation};
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deletion_otp_storage_is_idempotent_bounded_and_phone_bound() {
    let url = match env::var("DELETION_TEST_AUTH_DATABASE_URL") {
        Ok(url) => url,
        Err(_) => return,
    };
    let runtime = env::var("DELETION_TEST_RUNTIME").expect("isolated test runtime required");
    assert!(
        url.contains("/deletion_auth_test_")
            && runtime.contains("/.agent-test-runtime/account-deletion/"),
        "refusing database test outside the generated deletion test runtime"
    );

    let pool = PgPoolOptions::new()
        .max_connections(8)
        .connect(&url)
        .await
        .unwrap();
    let store = Arc::new(AccountDeletionStore::new(pool.clone()));
    let user_id = Uuid::new_v4();
    let session_id = Uuid::new_v4();
    let phone = format!("+1{}", user_id.simple());
    sqlx::query(
        "INSERT INTO users(id,email,phone,phone_verified,status) VALUES($1,$2,$3,TRUE,'active')",
    )
    .bind(user_id)
    .bind(format!("deletion-{user_id}@example.invalid"))
    .bind(&phone)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO sessions(id,user_id,refresh_token_hash,expires_at,is_revoked) VALUES($1,$2,$3,$4,FALSE)")
        .bind(session_id).bind(user_id).bind(format!("test-{session_id}"))
        .bind(Utc::now() + Duration::hours(1)).execute(&pool).await.unwrap();
    let cleanup = TestCleanup {
        pool: pool.clone(),
        user_id,
    };

    let idempotency_hash = format!("idem-{}", Uuid::new_v4());
    let reservations = Arc::new(AtomicUsize::new(0));
    let reserved_id = Arc::new(std::sync::Mutex::new(None));
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let store = store.clone();
        let reservations = reservations.clone();
        let reserved_id = reserved_id.clone();
        let idempotency_hash = idempotency_hash.clone();
        let phone = phone.clone();
        tasks.push(tokio::spawn(async move {
            let id = Uuid::new_v4();
            let result = store
                .reserve_otp_challenge(
                    id,
                    user_id,
                    session_id,
                    "account",
                    "request",
                    &DeletionOtpDestination::Sms {
                        phone_e164: phone.clone(),
                    },
                    "phone-hash",
                    &idempotency_hash,
                    Utc::now() + Duration::minutes(5),
                )
                .await
                .unwrap();
            if let OtpReservation::Reserved(id) = result {
                reservations.fetch_add(1, Ordering::SeqCst);
                *reserved_id.lock().unwrap() = Some(id);
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    assert_eq!(
        reservations.load(Ordering::SeqCst),
        1,
        "concurrent same-key calls must reserve one send"
    );
    let challenge_id = reserved_id
        .lock()
        .unwrap()
        .expect("one challenge should be reserved");
    assert!(store
        .finish_otp_delivery(challenge_id, Some(&format!("provider-{user_id}")))
        .await
        .unwrap());
    assert!(
        matches!(
            store
                .reserve_otp_challenge(
                    Uuid::new_v4(),
                    user_id,
                    session_id,
                    "account",
                    "request",
                    &DeletionOtpDestination::Sms {
                        phone_e164: phone.clone()
                    },
                    "phone-hash",
                    &idempotency_hash,
                    Utc::now() + Duration::minutes(5),
                )
                .await
                .unwrap(),
            OtpReservation::Existing(_),
        ),
        "same idempotency key should return the original challenge"
    );
    assert!(
        matches!(
            store
                .reserve_otp_challenge(
                    Uuid::new_v4(),
                    user_id,
                    session_id,
                    "account",
                    "request",
                    &DeletionOtpDestination::Sms {
                        phone_e164: phone.clone()
                    },
                    "phone-hash",
                    "new-key",
                    Utc::now() + Duration::minutes(5),
                )
                .await
                .unwrap(),
            OtpReservation::RateLimited,
        ),
        "new keys must obey the shared cooldown"
    );

    for _ in 0..5 {
        assert!(store
            .begin_otp_verification(challenge_id, user_id, session_id)
            .await
            .unwrap()
            .is_some());
    }
    assert!(
        store
            .begin_otp_verification(challenge_id, user_id, session_id)
            .await
            .unwrap()
            .is_none(),
        "the sixth verification attempt must be rejected"
    );
    assert!(store
        .issue_proof(
            challenge_id,
            user_id,
            session_id,
            &format!("proof-hash-{user_id}"),
            Utc::now() + Duration::minutes(5)
        )
        .await
        .unwrap());
    assert!(store
        .consume_proof(
            &format!("proof-hash-{user_id}"),
            user_id,
            session_id,
            "account",
            "request"
        )
        .await
        .unwrap());
    assert!(
        !store
            .consume_proof(
                &format!("proof-hash-{user_id}"),
                user_id,
                session_id,
                "account",
                "request"
            )
            .await
            .unwrap(),
        "proof replay must fail"
    );

    let changed_phone_proof = format!("old-phone-proof-{user_id}");
    let other_challenge_id = Uuid::new_v4();
    sqlx::query("UPDATE users SET phone=$2 WHERE id=$1")
        .bind(user_id)
        .bind(format!("+2{}", user_id.simple()))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO account_deletion_otp_challenges \
        (id,user_id,session_id,scope,action,phone_e164,phone_hash,idempotency_key_hash,delivery_state, \
         provider_request_id,expires_at,verified_at,proof_hash,proof_expires_at) \
        VALUES($1,$2,$3,'account','request',$4,'phone-hash',$5,'sent',$7, \
               NOW()+INTERVAL '5 minutes',NOW(),$6,NOW()+INTERVAL '5 minutes')")
        .bind(other_challenge_id).bind(user_id).bind(session_id).bind(&phone)
        .bind(format!("idem-{}", Uuid::new_v4())).bind(&changed_phone_proof).bind(format!("provider-old-{user_id}"))
        .execute(&pool).await.unwrap();
    assert!(
        !store
            .consume_proof(
                &changed_phone_proof,
                user_id,
                session_id,
                "account",
                "request"
            )
            .await
            .unwrap(),
        "proofs issued to an old phone must fail after phone change"
    );
    cleanup.run().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deletion_email_codes_bind_to_the_verified_email() {
    let url = match env::var("DELETION_TEST_AUTH_DATABASE_URL") {
        Ok(url) => url,
        Err(_) => return,
    };
    let runtime = env::var("DELETION_TEST_RUNTIME").expect("isolated test runtime required");
    assert!(
        url.contains("/deletion_auth_test_")
            && runtime.contains("/.agent-test-runtime/account-deletion/"),
        "refusing database test outside the generated deletion test runtime"
    );

    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .unwrap();
    let store = Arc::new(AccountDeletionStore::new(pool.clone()));
    let user_id = Uuid::new_v4();
    let session_id = Uuid::new_v4();
    let email = format!("deletion-{user_id}@example.invalid");
    // Email + password account: no phone at all.
    sqlx::query("INSERT INTO users(id,email,email_verified,status,has_password) VALUES($1,$2,TRUE,'active',TRUE)")
        .bind(user_id).bind(email.to_uppercase()).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO sessions(id,user_id,refresh_token_hash,expires_at,is_revoked) VALUES($1,$2,$3,$4,FALSE)")
        .bind(session_id).bind(user_id).bind(format!("test-{session_id}"))
        .bind(Utc::now() + Duration::hours(1)).execute(&pool).await.unwrap();
    let cleanup = TestCleanup {
        pool: pool.clone(),
        user_id,
    };

    let destination = DeletionOtpDestination::Email {
        email: email.clone(),
        code_hash: "code-hash".into(),
    };
    let id = Uuid::new_v4();
    let reserved = store
        .reserve_otp_challenge(
            id,
            user_id,
            session_id,
            "account",
            "request",
            &destination,
            "email-hash",
            "email-idem",
            Utc::now() + Duration::minutes(5),
        )
        .await
        .unwrap();
    assert!(matches!(reserved, OtpReservation::Reserved(_)));
    assert!(
        matches!(
            store
                .reserve_otp_challenge(
                    Uuid::new_v4(),
                    user_id,
                    session_id,
                    "account",
                    "request",
                    &DeletionOtpDestination::Sms {
                        phone_e164: "+15550000000".into()
                    },
                    "email-hash",
                    "email-idem",
                    Utc::now() + Duration::minutes(5),
                )
                .await
                .unwrap(),
            OtpReservation::Conflict,
        ),
        "the same key with another channel is a different request"
    );
    assert!(store
        .finish_otp_delivery(id, Some(&format!("email:{id}")))
        .await
        .unwrap());

    let challenge = store
        .begin_otp_verification(id, user_id, session_id)
        .await
        .unwrap()
        .expect("a verified email (any case) must allow verification");
    assert_eq!(challenge.channel, "email");
    assert_eq!(challenge.code_hash.as_deref(), Some("code-hash"));
    assert!(challenge.phone_e164.is_none());
    assert!(store
        .issue_proof(
            id,
            user_id,
            session_id,
            &format!("email-proof-{user_id}"),
            Utc::now() + Duration::minutes(5)
        )
        .await
        .unwrap());

    sqlx::query("UPDATE users SET email_verified=FALSE WHERE id=$1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        !store
            .consume_proof(
                &format!("email-proof-{user_id}"),
                user_id,
                session_id,
                "account",
                "request"
            )
            .await
            .unwrap(),
        "an email proof must fail once the email is no longer verified"
    );
    sqlx::query("UPDATE users SET email_verified=TRUE WHERE id=$1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(store
        .consume_proof(
            &format!("email-proof-{user_id}"),
            user_id,
            session_id,
            "account",
            "request"
        )
        .await
        .unwrap());

    let bad = sqlx::query("INSERT INTO account_deletion_otp_challenges \
        (id,user_id,session_id,scope,action,channel,email,phone_hash,idempotency_key_hash,delivery_state,expires_at) \
        VALUES($1,$2,$3,'account','request','email',$4,'h','no-code','sent',NOW()+INTERVAL '5 minutes')")
        .bind(Uuid::new_v4()).bind(user_id).bind(session_id).bind(&email)
        .execute(&pool).await;
    assert!(
        bad.is_err(),
        "an email challenge without a code hash must be rejected"
    );
    cleanup.run().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deletion_password_attempts_are_capped_and_bound_to_the_password() {
    let url = match env::var("DELETION_TEST_AUTH_DATABASE_URL") {
        Ok(url) => url,
        Err(_) => return,
    };
    let runtime = env::var("DELETION_TEST_RUNTIME").expect("isolated test runtime required");
    assert!(
        url.contains("/deletion_auth_test_")
            && runtime.contains("/.agent-test-runtime/account-deletion/"),
        "refusing database test outside the generated deletion test runtime"
    );

    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .unwrap();
    let store = Arc::new(AccountDeletionStore::new(pool.clone()));
    let user_id = Uuid::new_v4();
    let session_id = Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,email,email_verified,status,has_password,password_hash) VALUES($1,$2,FALSE,'active',TRUE,'argon2-hash')")
        .bind(user_id).bind(format!("pw-{user_id}@example.invalid")).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO sessions(id,user_id,refresh_token_hash,expires_at,is_revoked) VALUES($1,$2,$3,$4,FALSE)")
        .bind(session_id).bind(user_id).bind(format!("test-{session_id}"))
        .bind(Utc::now() + Duration::hours(1)).execute(&pool).await.unwrap();
    let cleanup = TestCleanup {
        pool: pool.clone(),
        user_id,
    };

    let mut ids = Vec::new();
    for _ in 0..5 {
        let id = store
            .record_password_attempt(
                Uuid::new_v4(),
                user_id,
                session_id,
                "account",
                "request",
                "password-hash-key",
                Utc::now() + Duration::minutes(5),
            )
            .await
            .unwrap();
        ids.push(id.expect("first five attempts are allowed"));
    }
    assert!(
        store
            .record_password_attempt(
                Uuid::new_v4(),
                user_id,
                session_id,
                "account",
                "request",
                "password-hash-key",
                Utc::now() + Duration::minutes(5)
            )
            .await
            .unwrap()
            .is_none(),
        "the sixth attempt in 15 minutes is refused"
    );

    // The handler issues a proof only after the password matched.
    assert!(store
        .issue_proof(
            ids[4],
            user_id,
            session_id,
            &format!("pw-proof-{user_id}"),
            Utc::now() + Duration::minutes(5)
        )
        .await
        .unwrap());
    assert!(store
        .consume_proof(
            &format!("pw-proof-{user_id}"),
            user_id,
            session_id,
            "account",
            "request"
        )
        .await
        .unwrap());
    assert!(
        !store
            .consume_proof(
                &format!("pw-proof-{user_id}"),
                user_id,
                session_id,
                "account",
                "request"
            )
            .await
            .unwrap(),
        "single use"
    );

    // A proof dies if the account no longer has a password.
    assert!(store
        .issue_proof(
            ids[3],
            user_id,
            session_id,
            &format!("pw-proof-2-{user_id}"),
            Utc::now() + Duration::minutes(5)
        )
        .await
        .unwrap());
    sqlx::query("UPDATE users SET has_password=FALSE,password_hash='' WHERE id=$1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(!store
        .consume_proof(
            &format!("pw-proof-2-{user_id}"),
            user_id,
            session_id,
            "account",
            "request"
        )
        .await
        .unwrap());
    cleanup.run().await;
}

struct TestCleanup {
    pool: sqlx::PgPool,
    user_id: Uuid,
}

impl TestCleanup {
    /// Delete the test user and close the pool. Called at the end of each test;
    /// if a test panics first, the rows carry unique markers and are harmless.
    async fn run(self) {
        let _ = sqlx::query("DELETE FROM users WHERE id=$1")
            .bind(self.user_id)
            .execute(&self.pool)
            .await;
        self.pool.close().await;
    }
}
