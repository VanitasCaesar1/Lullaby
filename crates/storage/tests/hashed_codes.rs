//! One-time codes are stored as SHA-256 hashes and the two replay values are sealed (migration
//! 104, TRE-98 D6): `authorization_codes.code`, `email_verifications.token`,
//! `device_codes.device_code`, `health_otp_challenges.authorization_code`,
//! `health_otp_challenges.authorization_code_sealed`, `authorization_codes.exchange_response_sealed`.
//!
//! Runs only when `TREATO_TEST_DATABASE_URL` points at a `treato_test_*` database; otherwise each
//! test is a no-op (and fails when `TREATO_REQUIRE_DB=1`). Every test uses random codes and
//! removes its rows.

mod support;

use std::sync::Arc;

use chrono::{Duration, Utc};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use treato_common::config::DatabaseConfig;
use treato_common::{
    sha256_hex, AuthorizationCode, DeviceCode, DeviceCodeStatus, EmailVerificationToken,
    HealthOtpChallenge, HealthRefreshToken, HealthSecurityTransaction, HealthSessionMetadata,
    HealthTokenResponse, OAuthClient, OtpChannel, SecretBox, Session, TokenInfo, TokenType, User,
};
use treato_storage::secrets::{aad_exchange_response, aad_health_otp_code};
use treato_storage::{CodeExchangeOutcome, Storage};
use uuid::Uuid;

/// Fixed, public, test-only key, the one the other test binaries seal under, so a row left behind
/// by a failed run still opens in their rotation tests. Never used outside tests.
const KEY: &str = "t1:dGVzdC1vbmx5LW1hc3Rlci1rZXktMDEyMzQ1Njc4OTA=";

struct Env {
    storage: Storage,
    pool: PgPool,
    sealing: Arc<SecretBox>,
}

/// A `Storage` with a real `SecretBox`, and a second pool for raw SQL; `None` (the test is a
/// no-op) when no test database is set.
async fn setup() -> Option<Env> {
    let url = support::test_url()?;
    let sealing = Arc::new(SecretBox::parse(KEY).unwrap());
    // Connecting through Storage runs the migrations.
    let storage = Storage::connect(&url, &DatabaseConfig::default())
        .await
        .unwrap()
        .with_secret_box(Arc::clone(&sealing));
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();
    Some(Env {
        storage,
        pool,
        sealing,
    })
}

fn new_session(user: &User) -> Session {
    Session::new(user.id, token(), Utc::now() + Duration::days(1))
}

fn token() -> String {
    format!("tok-{}", Uuid::new_v4().simple())
}

fn auth_code(code: &str, client_id: &str) -> AuthorizationCode {
    let now = Utc::now();
    AuthorizationCode {
        code: code.to_string(),
        client_id: client_id.to_string(),
        user_id: Uuid::new_v4(),
        redirect_uri: "x://cb".into(),
        scopes: vec!["openid".into()],
        code_challenge: Some("c".into()),
        code_challenge_method: Some("S256".into()),
        nonce: None,
        created_at: now,
        expires_at: now + Duration::seconds(120),
        used: false,
        authentication_method: None,
        assurance_level: None,
        security_transaction_id: None,
        amr: Vec::new(),
        acr: None,
        auth_time: None,
        sso_org_id: None,
    }
}

impl Env {
    async fn count(&self, sql: &str, bind: &str) -> i64 {
        sqlx::query_scalar(sql)
            .bind(bind)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    async fn client(&self) -> OAuthClient {
        let client = OAuthClient::new(
            format!("hashed-codes-{}", Uuid::new_v4().simple()),
            "Hashed codes".into(),
            vec![],
            vec![],
        );
        self.storage.clients().upsert(&client).await.unwrap();
        client
    }

    async fn drop_client(&self, client_id: &str) {
        for sql in [
            "DELETE FROM health_otp_challenges WHERE client_id = $1",
            "DELETE FROM authorization_codes WHERE client_id = $1",
            "DELETE FROM oauth_clients WHERE id = $1",
        ] {
            sqlx::query(sql)
                .bind(client_id)
                .execute(&self.pool)
                .await
                .unwrap();
        }
    }

    async fn user(&self) -> User {
        let user = User::new(
            format!("hashed-codes-{}@example.invalid", Uuid::new_v4()),
            String::new(),
        );
        self.storage.users().create(&user).await.unwrap();
        user
    }

    /// A live user with a stored session, for the tests that need one to exist.
    async fn user_with_session(&self) -> (User, Session) {
        let user = self.user().await;
        let session = new_session(&user);
        self.storage.sessions().create(&session).await.unwrap();
        (user, session)
    }
}

#[tokio::test]
async fn an_authorization_code_is_stored_hashed_and_found_by_the_raw_code() {
    let Some(env) = setup().await else { return };
    let raw = token();
    let code = auth_code(&raw, "hashed-codes-app");
    env.storage.codes().create(&code).await.unwrap();

    let hash = sha256_hex(&raw);
    const BY_CODE: &str = "SELECT count(*) FROM authorization_codes WHERE code = $1";
    assert_eq!(
        env.count(BY_CODE, &raw).await,
        0,
        "the raw code is not stored"
    );
    assert_eq!(env.count(BY_CODE, &hash).await, 1, "its SHA-256 hex is");

    // get and consume take the raw code and hand it back, never the hash.
    let got = env.storage.codes().get(&raw).await.unwrap().unwrap();
    assert_eq!(got.code, raw);
    assert!(env.storage.codes().get(&hash).await.unwrap().is_none());
    let used = env.storage.codes().consume(&raw).await.unwrap().unwrap();
    assert!(used.used);
    assert_eq!(used.code, raw);
    assert!(
        env.storage.codes().consume(&raw).await.unwrap().is_none(),
        "one use"
    );
    // The hash of a code is not a code: presenting what a database read yields redeems nothing.
    let other = token();
    env.storage
        .codes()
        .create(&auth_code(&other, "hashed-codes-app"))
        .await
        .unwrap();
    assert!(env
        .storage
        .codes()
        .consume(&sha256_hex(&other))
        .await
        .unwrap()
        .is_none());

    env.storage.codes().delete(&raw).await.unwrap();
    env.storage.codes().delete(&other).await.unwrap();
    assert_eq!(
        env.count(BY_CODE, &hash).await,
        0,
        "delete takes the raw code too"
    );
}

#[tokio::test]
async fn an_email_verification_token_is_stored_hashed_and_found_by_the_raw_token() {
    let Some(env) = setup().await else { return };
    let user_id = Uuid::new_v4();
    let mut verification = EmailVerificationToken::new(user_id, "verify@example.invalid");
    verification.token = token();
    let raw = verification.token.clone();
    let store = env.storage.verification();
    store
        .create_email_verification(&verification)
        .await
        .unwrap();

    const BY_TOKEN: &str = "SELECT count(*) FROM email_verifications WHERE token = $1";
    assert_eq!(
        env.count(BY_TOKEN, &raw).await,
        0,
        "the raw token is not stored"
    );
    assert_eq!(env.count(BY_TOKEN, &sha256_hex(&raw)).await, 1);

    let got = store.get_email_verification(&raw).await.unwrap().unwrap();
    assert_eq!((got.token.as_str(), got.user_id), (raw.as_str(), user_id));
    assert!(store
        .get_email_verification(&sha256_hex(&raw))
        .await
        .unwrap()
        .is_none());
    let used = store.use_email_verification(&raw).await.unwrap().unwrap();
    assert!(used.used);
    assert_eq!(used.token, raw);
    assert!(store.use_email_verification(&raw).await.unwrap().is_none());

    store.delete_user_verifications(user_id).await.unwrap();
}

#[tokio::test]
async fn a_device_code_is_stored_hashed_and_its_user_code_is_not() {
    let Some(env) = setup().await else { return };
    let raw = token();
    let user_code = format!(
        "T{}",
        &Uuid::new_v4().simple().to_string()[..7].to_uppercase()
    );
    let now = Utc::now();
    let code = DeviceCode {
        device_code: raw.clone(),
        user_code: user_code.clone(),
        client_id: "hashed-codes-app".into(),
        scopes: vec!["openid".into()],
        created_at: now,
        expires_at: now + Duration::minutes(10),
        interval: 5,
        status: DeviceCodeStatus::Pending,
        user_id: None,
    };
    let store = env.storage.device_codes();
    store.create(&code).await.unwrap();

    let hash = sha256_hex(&raw);
    const BY_CODE: &str = "SELECT count(*) FROM device_codes WHERE device_code = $1";
    assert_eq!(
        env.count(BY_CODE, &raw).await,
        0,
        "the raw device code is not stored"
    );
    assert_eq!(env.count(BY_CODE, &hash).await, 1);
    assert_eq!(
        env.count(
            "SELECT count(*) FROM device_codes WHERE user_code = $1",
            &user_code
        )
        .await,
        1,
        "the user code stays readable"
    );

    // The device polls with the raw code; the row it gets back holds the hash.
    let polled = store.get_by_device_code(&raw).await.unwrap().unwrap();
    assert_eq!(polled.device_code, hash);
    assert!(store.get_by_device_code(&hash).await.unwrap().is_none());
    // The verification page finds it by user code, and the row it gets back is the same.
    let shown = store.get_by_user_code(&user_code).await.unwrap().unwrap();
    assert_eq!(shown.device_code, hash);

    let user_id = Uuid::new_v4();
    store
        .update_by_hash(
            &shown.device_code,
            DeviceCodeStatus::Authorized,
            Some(user_id),
        )
        .await
        .unwrap();
    let polled = store.get_by_device_code(&raw).await.unwrap().unwrap();
    assert_eq!(polled.status, DeviceCodeStatus::Authorized);
    assert_eq!(polled.user_id, Some(user_id));

    store.delete_by_hash(&polled.device_code).await.unwrap();
    assert!(store.get_by_device_code(&raw).await.unwrap().is_none());
}

fn challenge(id: &str, client_id: &str) -> HealthOtpChallenge {
    let now = Utc::now();
    HealthOtpChallenge {
        id: id.to_string(),
        client_id: client_id.to_string(),
        channel: OtpChannel::Sms,
        destination: "+910000000000".into(),
        destination_hint: "+91 ••••00".into(),
        provider_request_id: None,
        purpose: "sign_in".into(),
        redirect_uri: "x://cb".into(),
        code_challenge: "c".into(),
        code_challenge_method: "S256".into(),
        state: "s".into(),
        installation_hash: "h".into(),
        create_idempotency_key: format!("create-{id}"),
        resend_idempotency_key: None,
        verify_idempotency_key: None,
        authorization_code: None,
        replaced_by: None,
        possession_verified_at: None,
        created_at: now,
        expires_at: now + Duration::minutes(10),
        resend_at: now,
    }
}

#[tokio::test]
async fn a_repeated_health_verify_gets_the_same_code_from_the_sealed_column() {
    let Some(env) = setup().await else { return };
    let client = env.client().await;
    let id = format!("chal-{}", Uuid::new_v4().simple());
    let health = env.storage.health();
    health
        .reserve_otp_challenge(&challenge(&id, &client.id))
        .await
        .unwrap();
    health.mark_otp_verified(&id).await.unwrap();

    let raw = token();
    let key = "verify-key-aaaaaaaaaaaaaaaaaaaaaa";
    assert_eq!(health.complete_otp(&id, key, &raw).await.unwrap(), raw);

    // The row holds the hash and a sealed copy, and the raw code nowhere.
    let (hash, sealed): (String, String) = sqlx::query_as(
        "SELECT authorization_code, authorization_code_sealed FROM health_otp_challenges \
         WHERE id = $1",
    )
    .bind(&id)
    .fetch_one(&env.pool)
    .await
    .unwrap();
    assert_eq!(hash, sha256_hex(&raw));
    assert!(
        SecretBox::is_encrypted(&sealed),
        "sealed with the master key"
    );
    assert!(!sealed.contains(&raw));
    assert_eq!(
        env.sealing
            .decrypt(&sealed, &aad_health_otp_code(&id))
            .unwrap(),
        raw,
        "the associated data is the challenge id"
    );
    assert!(
        env.sealing
            .decrypt(&sealed, &aad_health_otp_code("another-challenge"))
            .is_err(),
        "a sealed code does not open for another challenge"
    );

    // The same key replays the same code (a new random code is ignored); another key is refused.
    assert_eq!(
        health.complete_otp(&id, key, &token()).await.unwrap(),
        raw,
        "replay"
    );
    let refused = health
        .complete_otp(&id, "other-key-aaaaaaaaaaaaaaaaaaaaaaaa", &token())
        .await;
    assert!(matches!(
        refused,
        Err(treato_common::Error::Validation(ref m)) if m == "transaction_already_completed"
    ));
    // A read gives the handler the raw code for its replay check.
    let read = health.get_otp_challenge(&id).await.unwrap().unwrap();
    assert_eq!(read.authorization_code.as_deref(), Some(raw.as_str()));
    assert_eq!(read.verify_idempotency_key.as_deref(), Some(key));

    env.drop_client(&client.id).await;
}

#[tokio::test]
async fn a_health_challenge_completed_before_104_has_no_replay_but_does_not_break() {
    let Some(env) = setup().await else { return };
    let client = env.client().await;
    let id = format!("chal-{}", Uuid::new_v4().simple());
    let health = env.storage.health();
    health
        .reserve_otp_challenge(&challenge(&id, &client.id))
        .await
        .unwrap();
    health.mark_otp_verified(&id).await.unwrap();
    // What migration 104 leaves for a completed challenge: the hash and no sealed code.
    let key = "verify-key-bbbbbbbbbbbbbbbbbbbbbb";
    sqlx::query(
        "UPDATE health_otp_challenges SET verify_idempotency_key = $2, authorization_code = $3 \
         WHERE id = $1",
    )
    .bind(&id)
    .bind(key)
    .bind(sha256_hex("issued-before-104"))
    .execute(&env.pool)
    .await
    .unwrap();

    let read = health.get_otp_challenge(&id).await.unwrap().unwrap();
    assert!(read.authorization_code.is_none(), "no raw code to give");
    let again = health.complete_otp(&id, key, &token()).await;
    assert!(matches!(
        again,
        Err(treato_common::Error::Validation(ref m)) if m == "transaction_already_completed"
    ));

    env.drop_client(&client.id).await;
}

/// The three Health exchange rows `complete_code_exchange` writes, for `user` and `session`.
fn exchange_rows(
    user: &User,
    session: &Session,
) -> (
    HealthSessionMetadata,
    TokenInfo,
    TokenInfo,
    HealthRefreshToken,
    HealthTokenResponse,
) {
    let now = Utc::now();
    let family = Uuid::new_v4();
    let later = now + Duration::days(30);
    let tok = |kind| TokenInfo {
        token_hash: sha256_hex(&token()),
        token_type: kind,
        client_id: "treato-health".into(),
        user_id: user.id,
        scopes: vec!["health.session".into()],
        created_at: now,
        expires_at: later,
        revoked: false,
    };
    (
        HealthSessionMetadata {
            session_id: session.id,
            family_id: family,
            assurance_level: "baseline".into(),
            authentication_methods: vec!["sms".into()],
            authenticated_at: now,
            strong_until: None,
            absolute_expires_at: later,
        },
        tok(TokenType::Access),
        tok(TokenType::Refresh),
        HealthRefreshToken {
            token_hash: sha256_hex(&token()),
            session_id: session.id,
            family_id: family,
            client_id: "treato-health".into(),
            user_id: user.id,
            scopes: vec!["health.session".into()],
            issued_at: now,
            inactivity_expires_at: later,
            absolute_expires_at: later,
            spent_at: None,
            refresh_attempt_id: None,
            successor_response: None,
            recovery_expires_at: None,
        },
        HealthTokenResponse {
            token_type: "Bearer".into(),
            access_token: "the-access-token".into(),
            expires_in: 900,
            refresh_token: "the-refresh-token".into(),
            refresh_inactivity_expires_in: 1000,
            refresh_absolute_expires_at: later,
            scope: "health.session".into(),
            session_id: session.id.to_string(),
            refresh_family_id: family.to_string(),
        },
    )
}

#[tokio::test]
async fn a_health_code_exchange_recovers_from_the_sealed_response() {
    let Some(env) = setup().await else { return };
    let client = env.client().await;
    // `complete_code_exchange` inserts the session itself, so it is built and not stored.
    let user = env.user().await;
    let session = new_session(&user);
    let raw = token();
    env.storage
        .codes()
        .create(&auth_code(&raw, &client.id))
        .await
        .unwrap();
    let (metadata, access, refresh, refresh_row, response) = exchange_rows(&user, &session);
    let health = env.storage.health();
    let exchange = |attempt: &'static str, request: &'static str| {
        let (health, raw) = (&health, &raw);
        let (session, metadata, access, refresh, refresh_row, response) = (
            &session,
            &metadata,
            &access,
            &refresh,
            &refresh_row,
            &response,
        );
        async move {
            health
                .complete_code_exchange(
                    raw,
                    attempt,
                    request,
                    session,
                    metadata,
                    access,
                    refresh,
                    refresh_row,
                    response,
                )
                .await
                .unwrap()
        }
    };
    assert!(matches!(
        exchange("attempt-1", "request-1").await,
        CodeExchangeOutcome::Issued
    ));

    // The jsonb column is no longer written; the token pair is sealed under the code's hash.
    let (plain, sealed): (Option<serde_json::Value>, String) = sqlx::query_as(
        "SELECT exchange_response, exchange_response_sealed FROM authorization_codes \
         WHERE code = $1",
    )
    .bind(sha256_hex(&raw))
    .fetch_one(&env.pool)
    .await
    .unwrap();
    assert!(plain.is_none(), "exchange_response is not written");
    assert!(SecretBox::is_encrypted(&sealed));
    assert!(!sealed.contains("the-access-token"));
    let opened = env
        .sealing
        .decrypt(&sealed, &aad_exchange_response(&sha256_hex(&raw)))
        .unwrap();
    assert!(opened.contains("the-refresh-token"));
    assert!(env
        .sealing
        .decrypt(&sealed, &aad_exchange_response("another-code-hash"))
        .is_err());

    // The same attempt and request recover the same response; any other is an invalid grant.
    match exchange("attempt-1", "request-1").await {
        CodeExchangeOutcome::Recovered(r) => {
            assert_eq!(r.access_token, "the-access-token");
            assert_eq!(r.refresh_token, "the-refresh-token");
        }
        other => panic!("expected the recovered response, got {other:?}"),
    }
    assert!(matches!(
        exchange("attempt-2", "request-1").await,
        CodeExchangeOutcome::Invalid
    ));
    assert!(matches!(
        exchange("attempt-1", "request-2").await,
        CodeExchangeOutcome::Invalid
    ));
    // A used code with a sealed response is cleaned up only once its window ends.
    assert_eq!(
        env.count(
            "SELECT count(*) FROM authorization_codes WHERE code = $1 AND used",
            &sha256_hex(&raw)
        )
        .await,
        1
    );

    env.storage.users().delete(user.id).await.unwrap();
    env.drop_client(&client.id).await;
}

#[tokio::test]
async fn complete_step_up_consumes_a_hashed_code() {
    let Some(env) = setup().await else { return };
    let client = env.client().await;
    let (user, session) = env.user_with_session().await;
    let health = env.storage.health();

    let raw = token();
    let transaction_id = format!("su-{}", Uuid::new_v4().simple());
    let now = Utc::now();
    health
        .reserve_security_transaction(&HealthSecurityTransaction {
            id: transaction_id.clone(),
            kind: "step_up".into(),
            user_id: user.id,
            session_id: session.id,
            purpose: Some("account_delete".into()),
            redirect_uri: "x://cb".into(),
            code_challenge: "c".into(),
            state: "s".into(),
            start_idempotency_key: format!("start-{transaction_id}"),
            webauthn_state: None,
            completion_code_hash: None,
            completion_idempotency_key: None,
            completion_response: None,
            completed_at: None,
            expires_at: now + Duration::minutes(10),
            created_at: now,
        })
        .await
        .unwrap();
    let mut code = auth_code(&raw, &client.id);
    code.user_id = user.id;
    code.security_transaction_id = Some(transaction_id.clone());
    env.storage.codes().create(&code).await.unwrap();
    health
        .set_security_completion_code(&transaction_id, &sha256_hex(&raw))
        .await
        .unwrap();

    let complete = |code: &str, key: &str| {
        let (health, transaction_id) = (&health, &transaction_id);
        let (code, key) = (code.to_string(), key.to_string());
        let (user_id, session_id) = (user.id, session.id);
        async move {
            health
                .complete_step_up(
                    transaction_id,
                    user_id,
                    session_id,
                    &key,
                    &code,
                    &sha256_hex(&code),
                    &sha256_hex(&format!("proof-{key}")),
                    Utc::now() + Duration::minutes(5),
                    serde_json::json!({"done": true}),
                )
                .await
                .unwrap()
        }
    };
    // The hash of the code is not the code: the stored hash redeems nothing.
    assert!(
        complete(&sha256_hex(&raw), "key-1").await.is_none(),
        "a database read is not a credential"
    );
    assert!(
        complete(&raw, "key-1").await.is_some(),
        "the raw code the client holds completes the step-up"
    );
    let used: bool = sqlx::query_scalar("SELECT used FROM authorization_codes WHERE code = $1")
        .bind(sha256_hex(&raw))
        .fetch_one(&env.pool)
        .await
        .unwrap();
    assert!(used, "the hashed row is marked used");
    assert!(
        complete(&raw, "key-2").await.is_none(),
        "a second completion with another key is refused"
    );

    env.storage.users().delete(user.id).await.unwrap();
    env.drop_client(&client.id).await;
}
