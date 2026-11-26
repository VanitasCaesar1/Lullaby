//! DB-backed tests for secrets at rest (migration 031): the stores wrap `users.totp_secret`,
//! `users.backup_codes`, `webhooks.secret` and the secrets inside `organizations.sso_config` and
//! `sso_config_drafts.config` (the latter under its own associated data, migration 071),
//! legacy plaintext rows still read, and `SecretsStore` moves every row onto the active key.
//!
//! Runs only when `TREATO_TEST_DATABASE_URL` points at a database whose name starts with
//! `treato_test_`; otherwise each test is a no-op.
//!
//! Rotation is table-wide, so every test in this file holds `LOCK`: a rotation must not move a
//! row another test of this file is about to read through a box that lacks the new key. The
//! last step of the rotation test rotates back to `t1`, the key every other test binary uses.

mod support;

use std::sync::Arc;
use support::test_url;

use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use treato_common::config::DatabaseConfig;
use treato_common::{OidcClaimMapping, OidcConfig, Organization, SecretBox, SsoConfig, User};
use treato_storage::secrets::{
    aad_exchange_response, aad_health_otp_code, aad_log_stream_secret, aad_signing_key,
    STORE_EXCHANGE_RESPONSE, STORE_HEALTH_OTP_CODE, STORE_LOG_STREAM, STORE_SAML_SP_KEY,
    STORE_SIGNING_KEY,
};
use treato_storage::webhooks::NewWebhook;
use treato_storage::SaveOutcome;
use treato_storage::Storage;
use uuid::Uuid;

/// Same fixed, public, test-only key as `treato_api::test_support::TEST_SECRET_KEYS`.
const T1: &str = "t1:dGVzdC1vbmx5LW1hc3Rlci1rZXktMDEyMzQ1Njc4OTA=";
const T2: &str = "t2:ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";

/// Whether a status entry is one of the five columns the main status and rotation test plants
/// rows in (the others have their own tests below).
fn own_test_store(store: &str) -> bool {
    ![
        STORE_SIGNING_KEY,
        STORE_LOG_STREAM,
        STORE_SAML_SP_KEY,
        STORE_HEALTH_OTP_CODE,
        STORE_EXCHANGE_RESPONSE,
    ]
    .contains(&store)
}

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A `Storage` holding the given key list (`""` = no keys, values pass through).
async fn storage(url: &str, keys: &str) -> Storage {
    Storage::connect(url, &DatabaseConfig::default())
        .await
        .unwrap()
        .with_secret_box(Arc::new(SecretBox::parse(keys).unwrap()))
}

async fn pool(url: &str) -> PgPool {
    PgPoolOptions::new()
        .max_connections(2)
        .connect(url)
        .await
        .unwrap()
}

fn new_user(totp: &str, codes: &[&str]) -> User {
    let mut user = User::new(
        format!("secrets-{}@example.invalid", Uuid::new_v4()),
        String::new(),
    );
    user.totp_secret = Some(totp.to_string());
    user.totp_enabled = true;
    user.backup_codes = codes.iter().map(|c| c.to_string()).collect();
    user
}

fn new_org(client_secret: &str) -> Organization {
    let tag = Uuid::new_v4().simple().to_string();
    let mut org = Organization::new(
        format!("Org {tag}"),
        format!("secrets-{tag}"),
        Uuid::new_v4(),
    );
    org.sso_config = Some(SsoConfig::Oidc(OidcConfig {
        issuer: "https://idp.example.invalid".into(),
        client_id: "client-abc".into(),
        client_secret: client_secret.into(),
        authorization_endpoint: None,
        token_endpoint: None,
        userinfo_endpoint: None,
        jwks_uri: None,
        scopes: vec!["openid".into()],
        claim_mapping: OidcClaimMapping {
            email: "email".into(),
            name: None,
            picture: None,
            groups: None,
        },
        idp_enforces_mfa: false,
    }));
    org
}

async fn new_webhook(store: &Storage, secret: &str) -> Uuid {
    let id = Uuid::new_v4();
    store
        .webhooks()
        .create_hook(&NewWebhook {
            id,
            url: "https://hooks.example.invalid/treato",
            secret,
            events: &[],
            include_pii: false,
            enabled: false,
            description: None,
            created_by: Uuid::new_v4(),
        })
        .await
        .unwrap();
    id
}

async fn raw_webhook_secret(pool: &PgPool, id: Uuid) -> String {
    sqlx::query_scalar("SELECT secret FROM webhooks WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn raw_sso_config(pool: &PgPool, id: Uuid) -> Value {
    sqlx::query_scalar("SELECT sso_config FROM organizations WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn webhook_secret(store: &Storage, id: Uuid) -> String {
    let all = store.webhooks().list().await.unwrap();
    all.into_iter()
        .find(|(hook, _)| *hook == id)
        .map(|(_, cfg)| cfg.secret)
        .expect("webhook listed")
}

fn oidc_secret(org: &Organization) -> String {
    match org.sso_config.as_ref() {
        Some(SsoConfig::Oidc(c)) => c.client_secret.clone(),
        _ => panic!("expected an OIDC config"),
    }
}

async fn cleanup(pool: &PgPool, users: &[Uuid], hooks: &[Uuid], orgs: &[Uuid]) {
    for id in users {
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await;
    }
    for id in hooks {
        let _ = sqlx::query("DELETE FROM webhooks WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await;
    }
    for id in orgs {
        let _ = sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_column_is_encrypted_on_write_and_plaintext_on_read() {
    let Some(url) = test_url() else {
        return;
    };
    let _guard = LOCK.lock().await;
    let store = storage(&url, T1).await;
    let pool = pool(&url).await;

    let user = new_user("JBSWY3DPEHPK3PXP", &["hash-one", "hash-two"]);
    store.users().create(&user).await.unwrap();
    let hook = new_webhook(&store, "whsec_plain-signing-secret-0123456789").await;
    let org = new_org("hunter2-client-secret");
    store
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();

    // Raw columns.
    let secrets = store.secrets();
    let raw = secrets.raw_totp_secret(user.id).await.unwrap().unwrap();
    assert!(raw.starts_with("v1.t1."), "{raw}");
    assert!(!raw.contains("JBSWY3DPEHPK3PXP"));
    let raw_codes = secrets.raw_backup_codes(user.id).await.unwrap().unwrap();
    let raw_codes = raw_codes.as_str().expect("a JSON string").to_string();
    assert!(raw_codes.starts_with("v1.t1."), "{raw_codes}");
    let raw_hook = raw_webhook_secret(&pool, hook).await;
    assert!(raw_hook.starts_with("v1.t1."), "{raw_hook}");
    let raw_sso = raw_sso_config(&pool, org.id).await;
    let raw_secret = raw_sso["client_secret"].as_str().unwrap();
    assert!(raw_secret.starts_with("v1.t1."), "{raw_sso}");
    assert!(!raw_sso.to_string().contains("hunter2"));
    // Non-secret fields stay readable.
    assert_eq!(raw_sso["client_id"], "client-abc");

    // Reads give the plaintext back.
    let read = store.users().get(user.id).await.unwrap().unwrap();
    assert_eq!(read.totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));
    assert_eq!(read.backup_codes, ["hash-one", "hash-two"]);
    assert_eq!(
        webhook_secret(&store, hook).await,
        "whsec_plain-signing-secret-0123456789"
    );
    let read_org = store
        .organizations()
        .get_organization(org.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(oidc_secret(&read_org), "hunter2-client-secret");

    // An update re-encrypts with a fresh nonce; consuming a backup code keeps them encrypted.
    assert!(store
        .users()
        .consume_backup_code(user.id, "hash-one")
        .await
        .unwrap());
    let raw_after = secrets.raw_backup_codes(user.id).await.unwrap().unwrap();
    let raw_after = raw_after.as_str().unwrap();
    assert!(raw_after.starts_with("v1.t1."));
    assert_ne!(raw_after, raw_codes);
    let read = store.users().get(user.id).await.unwrap().unwrap();
    assert_eq!(read.backup_codes, ["hash-two"]);

    // Webhook secret rotation (the admin endpoint's store call) and org update stay encrypted.
    assert!(store
        .webhooks()
        .rotate_secret(hook, "whsec_second-signing-secret-0123456789")
        .await
        .unwrap());
    assert!(raw_webhook_secret(&pool, hook).await.starts_with("v1.t1."));
    assert_eq!(
        webhook_secret(&store, hook).await,
        "whsec_second-signing-secret-0123456789"
    );
    store
        .organizations()
        .update_organization(&read_org)
        .await
        .unwrap();
    assert!(raw_sso_config(&pool, org.id).await["client_secret"]
        .as_str()
        .unwrap()
        .starts_with("v1.t1."));

    // Removing the last backup code stores an empty array (nothing to hide).
    assert!(store
        .users()
        .consume_backup_code(user.id, "hash-two")
        .await
        .unwrap());
    assert_eq!(
        secrets.raw_backup_codes(user.id).await.unwrap().unwrap(),
        serde_json::json!([])
    );

    cleanup(&pool, &[user.id], &[hook], &[org.id]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn legacy_plaintext_rows_still_read_and_unreadable_rows_are_errors() {
    let Some(url) = test_url() else {
        return;
    };
    let _guard = LOCK.lock().await;
    let legacy = storage(&url, "").await;
    let keyed = storage(&url, T1).await;
    let pool = pool(&url).await;

    let user = new_user("LEGACYSECRET234567", &["old-hash"]);
    legacy.users().create(&user).await.unwrap();
    let hook = new_webhook(&legacy, "whsec_legacy-signing-secret-0123456789").await;
    let org = new_org("legacy-client-secret");
    legacy
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();

    // Plaintext on disk, as before this release.
    assert_eq!(
        keyed
            .secrets()
            .raw_totp_secret(user.id)
            .await
            .unwrap()
            .unwrap(),
        "LEGACYSECRET234567"
    );
    assert!(keyed
        .secrets()
        .raw_backup_codes(user.id)
        .await
        .unwrap()
        .unwrap()
        .is_array());

    // The keyed storage reads them without touching them.
    let read = keyed.users().get(user.id).await.unwrap().unwrap();
    assert_eq!(read.totp_secret.as_deref(), Some("LEGACYSECRET234567"));
    assert_eq!(read.backup_codes, ["old-hash"]);
    assert_eq!(
        webhook_secret(&keyed, hook).await,
        "whsec_legacy-signing-secret-0123456789"
    );
    let org_read = keyed
        .organizations()
        .get_organization(org.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(oidc_secret(&org_read), "legacy-client-secret");

    // Writing through the keyed storage upgrades just that row.
    keyed
        .users()
        .set_mfa(
            read.id,
            read.totp_secret.as_deref(),
            read.totp_enabled,
            &read.backup_codes,
        )
        .await
        .unwrap();
    assert!(keyed
        .secrets()
        .raw_totp_secret(user.id)
        .await
        .unwrap()
        .unwrap()
        .starts_with("v1.t1."));

    // Encrypted data without keys is an error, never garbage or plaintext.
    assert!(legacy.users().get(user.id).await.is_err());

    // A blob copied to another user's row does not authenticate there (AAD = purpose + id).
    let other = new_user("OTHERSECRET234567", &[]);
    keyed.users().create(&other).await.unwrap();
    let blob = keyed
        .secrets()
        .raw_totp_secret(user.id)
        .await
        .unwrap()
        .unwrap();
    sqlx::query("UPDATE users SET totp_secret = $2 WHERE id = $1")
        .bind(other.id)
        .bind(&blob)
        .execute(&pool)
        .await
        .unwrap();
    assert!(keyed.users().get(other.id).await.is_err());
    // A key id nobody listed is an error too.
    assert!(storage(&url, T2).await.users().get(user.id).await.is_err());

    cleanup(&pool, &[user.id, other.id], &[hook], &[org.id]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotation_moves_every_row_to_the_active_key_and_status_reports_no_stragglers() {
    let Some(url) = test_url() else {
        return;
    };
    let _guard = LOCK.lock().await;
    let pool = pool(&url).await;
    // Rows another test binary left in the global signing_keys table are not this test's.
    wipe_signing_keys(&pool).await;
    let old = storage(&url, T1).await;
    let legacy = storage(&url, "").await;
    // New active key first, the old one still listed.
    let both = storage(&url, &format!("{T2},{T1}")).await;

    // Rows under t1 and rows still plaintext.
    let u_old = new_user("OLDKEYTOTP234567", &["h1", "h2"]);
    old.users().create(&u_old).await.unwrap();
    let u_plain = new_user("PLAINTOTP2345670", &["h3"]);
    legacy.users().create(&u_plain).await.unwrap();
    let w_old = new_webhook(&old, "whsec_old-key-signing-secret-0123456789").await;
    let w_plain = new_webhook(&legacy, "whsec_plain-signing-secret-0123456789").await;
    let o_old = new_org("old-key-client-secret");
    old.organizations()
        .create_organization(&o_old)
        .await
        .unwrap();
    let o_plain = new_org("plain-client-secret");
    legacy
        .organizations()
        .create_organization(&o_plain)
        .await
        .unwrap();
    // A draft of each: one under t1, one plaintext. The rotation moves them too, without a new
    // version.
    let actor = Uuid::new_v4();
    let v_old = match old
        .sso_drafts()
        .save(
            o_old.id,
            None,
            o_old.sso_config.as_ref().unwrap(),
            Some(actor),
        )
        .await
        .unwrap()
    {
        SaveOutcome::Saved(v) => v,
        other => panic!("{other:?}"),
    };
    let v_plain = match legacy
        .sso_drafts()
        .save(
            o_plain.id,
            None,
            o_plain.sso_config.as_ref().unwrap(),
            Some(actor),
        )
        .await
        .unwrap()
    {
        SaveOutcome::Saved(v) => v,
        other => panic!("{other:?}"),
    };

    // Status before: every column has stragglers (kid t1 and plaintext), values never shown.
    let before = both.secrets().status().await.unwrap();
    assert!(before.enabled);
    assert_eq!(before.active_kid.as_deref(), Some("t2"));
    assert_eq!(before.kids, ["t2", "t1"]);
    assert_eq!(before.stores.len(), 10);
    // The five columns above have rows on both counts; `signing_keys`, `log_streams`,
    // `saml_sp_keys` and the two sealed one-time values are covered by their own tests.
    for s in before.stores.iter().filter(|s| own_test_store(s.store)) {
        assert!(s.other_kid >= 1, "{s:?}");
        assert!(s.plaintext >= 1, "{s:?}");
        assert!(s.total >= s.plaintext + s.other_kid, "{s:?}");
    }
    assert!(!before.safe_to_drop_old_keys);

    // Both keys read everything.
    assert_eq!(
        both.users()
            .get(u_old.id)
            .await
            .unwrap()
            .unwrap()
            .totp_secret
            .as_deref(),
        Some("OLDKEYTOTP234567")
    );

    // Rotate.
    let report = both.secrets().rotate_all().await.unwrap();
    assert_eq!(report.active_kid, "t2");
    assert_eq!(report.failed(), 0, "{report:?}");
    assert!(report.rotated() >= 8, "{report:?}");
    for s in report.stores.iter().filter(|s| own_test_store(s.store)) {
        assert!(s.rotated >= 2, "{s:?}");
    }

    // Raw columns are all under t2 now.
    for id in [u_old.id, u_plain.id] {
        let raw = both.secrets().raw_totp_secret(id).await.unwrap().unwrap();
        assert!(raw.starts_with("v1.t2."), "{raw}");
        let codes = both.secrets().raw_backup_codes(id).await.unwrap().unwrap();
        assert!(codes.as_str().unwrap().starts_with("v1.t2."), "{codes}");
    }
    for id in [w_old, w_plain] {
        assert!(raw_webhook_secret(&pool, id).await.starts_with("v1.t2."));
    }
    for id in [o_old.id, o_plain.id] {
        let doc = raw_sso_config(&pool, id).await;
        assert!(doc["client_secret"].as_str().unwrap().starts_with("v1.t2."));
    }

    // The drafts are under t2 as well, still at their versions, and still read.
    for (id, version, secret) in [
        (o_old.id, v_old, "old-key-client-secret"),
        (o_plain.id, v_plain, "plain-client-secret"),
    ] {
        let raw = both.sso_drafts().raw_config(id).await.unwrap().unwrap();
        assert!(raw["client_secret"].as_str().unwrap().starts_with("v1.t2."));
        let draft = both.sso_drafts().get(id).await.unwrap().unwrap();
        assert_eq!(draft.version, version);
        match draft.config {
            SsoConfig::Oidc(c) => assert_eq!(c.client_secret, secret),
            other => panic!("{other:?}"),
        }
    }
    assert!(report
        .stores
        .iter()
        .any(|s| s.store == "sso_config_drafts.config" && s.rotated >= 2));

    // Status after: nothing left, old key can go.
    let after = both.secrets().status().await.unwrap();
    assert_eq!(after.stragglers, 0, "{after:?}");
    assert!(after.safe_to_drop_old_keys);
    assert!(after.stores.iter().all(|s| s.stragglers() == 0));
    let t2 = after.key_versions.iter().find(|k| k.kid == "t2").unwrap();
    assert!(t2.retired_at.is_none());
    let t1 = after.key_versions.iter().find(|k| k.kid == "t1").unwrap();
    assert!(t1.retired_at.is_some());

    // The plaintext is unchanged, and the new key alone reads everything (t1 dropped).
    let only_new = storage(&url, T2).await;
    let read = only_new.users().get(u_old.id).await.unwrap().unwrap();
    assert_eq!(read.totp_secret.as_deref(), Some("OLDKEYTOTP234567"));
    assert_eq!(read.backup_codes, ["h1", "h2"]);
    let read = only_new.users().get(u_plain.id).await.unwrap().unwrap();
    assert_eq!(read.totp_secret.as_deref(), Some("PLAINTOTP2345670"));
    assert_eq!(
        webhook_secret(&only_new, w_old).await,
        "whsec_old-key-signing-secret-0123456789"
    );
    assert_eq!(
        webhook_secret(&only_new, w_plain).await,
        "whsec_plain-signing-secret-0123456789"
    );
    let read_org = only_new
        .organizations()
        .get_organization(o_old.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(oidc_secret(&read_org), "old-key-client-secret");
    let t1_only_fails = old.users().get(u_old.id).await.is_err();

    // A second pass has nothing to do.
    let again = both.secrets().rotate_all().await.unwrap();
    assert_eq!(again.rotated(), 0, "{again:?}");
    assert_eq!(again.failed(), 0);

    // No keys, no rotation.
    assert!(legacy.secrets().rotate_all().await.is_err());

    // Put the table back under t1, which every other test binary uses, and clean up.
    let back = storage(&url, &format!("{T1},{T2}")).await;
    let back_report = back.secrets().rotate_all().await.unwrap();
    let back_status = back.secrets().status().await.unwrap();
    cleanup(
        &pool,
        &[u_old.id, u_plain.id],
        &[w_old, w_plain],
        &[o_old.id, o_plain.id],
    )
    .await;

    assert!(t1_only_fails, "t1 alone must not read t2 rows");
    assert_eq!(back_report.failed(), 0, "{back_report:?}");
    assert_eq!(back_status.stragglers, 0, "{back_status:?}");
}

/// The draft's secret is sealed under its own associated data: it opens with the draft's and
/// not with the live column's, so a sealed draft cannot be moved into `organizations.sso_config`
/// (or another organization's draft) and still open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_draft_secret_opens_only_with_the_draft_associated_data() {
    use treato_storage::secrets::{aad_sso_config, aad_sso_config_draft};

    let Some(url) = test_url() else {
        return;
    };
    let _guard = LOCK.lock().await;
    let store = storage(&url, T1).await;
    let pool = pool(&url).await;
    let org = new_org("draft-client-secret-value");
    store
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();
    let saved = store
        .sso_drafts()
        .save(
            org.id,
            None,
            org.sso_config.as_ref().unwrap(),
            Some(Uuid::new_v4()),
        )
        .await
        .unwrap();
    assert!(matches!(saved, SaveOutcome::Saved(_)), "{saved:?}");

    let raw = store
        .sso_drafts()
        .raw_config(org.id)
        .await
        .unwrap()
        .unwrap();
    let sealed = raw["client_secret"].as_str().unwrap().to_string();
    assert!(sealed.starts_with("v1.t1."), "{raw}");
    assert!(!raw.to_string().contains("draft-client-secret-value"));
    assert_eq!(raw["client_id"], "client-abc");

    let keys = SecretBox::parse(T1).unwrap();
    let draft_aad = format!("{}:client_secret", aad_sso_config_draft(org.id));
    let live_aad = format!("{}:client_secret", aad_sso_config(org.id));
    assert_eq!(
        keys.decrypt(&sealed, &draft_aad).unwrap(),
        "draft-client-secret-value"
    );
    assert!(keys.decrypt(&sealed, &live_aad).is_err());
    let other_org = format!("{}:client_secret", aad_sso_config_draft(Uuid::new_v4()));
    assert!(keys.decrypt(&sealed, &other_org).is_err());

    // The live column of the same organization is untouched by the draft.
    let live = raw_sso_config(&pool, org.id).await;
    assert!(live["client_secret"]
        .as_str()
        .unwrap()
        .starts_with("v1.t1."));
    assert_ne!(live["client_secret"].as_str().unwrap(), sealed);

    cleanup(&pool, &[], &[], &[org.id]).await;
}

// ---- signing keys (Wave 4, K5) ----

/// The ring never trusts a row that is not sealed; these tests plant and count such rows.
async fn wipe_signing_keys(pool: &PgPool) {
    sqlx::query("DELETE FROM signing_keys")
        .execute(pool)
        .await
        .unwrap();
}

/// Insert `rows` of (kid, status, sealed value) with no other rules applied.
async fn plant_signing_keys(pool: &PgPool, rows: &[(String, &str, Option<String>)]) {
    let kids: Vec<String> = rows.iter().map(|r| r.0.clone()).collect();
    let statuses: Vec<String> = rows.iter().map(|r| r.1.to_string()).collect();
    let sealed: Vec<Option<String>> = rows.iter().map(|r| r.2.clone()).collect();
    sqlx::query(
        "INSERT INTO signing_keys (kid, status, private_sealed) \
         SELECT * FROM UNNEST($1::text[], $2::text[], $3::text[])",
    )
    .bind(kids)
    .bind(statuses)
    .bind(sealed)
    .execute(pool)
    .await
    .unwrap();
}

fn seal_for(keys: &str, kid: &str, pem: &str) -> String {
    SecretBox::parse(keys)
        .unwrap()
        .encrypt(pem, &aad_signing_key(kid))
        .unwrap()
}

async fn signing_counts(store: &Storage) -> treato_storage::secrets::StoreCounts {
    store
        .secrets()
        .status()
        .await
        .unwrap()
        .stores
        .into_iter()
        .find(|s| s.store == STORE_SIGNING_KEY)
        .expect("a signing_keys entry in the status")
}

const KID_X: &str = "5ec0000000000001";
const KID_Y: &str = "5ec0000000000002";
const KID_Z: &str = "5ec0000000000003";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secrets_status_counts_signing_keys() {
    let Some(url) = test_url() else {
        return;
    };
    let _guard = LOCK.lock().await;
    let pool = pool(&url).await;
    wipe_signing_keys(&pool).await;
    plant_signing_keys(
        &pool,
        &[
            (KID_X.into(), "active", Some(seal_for(T1, KID_X, "pem-x"))),
            (KID_Y.into(), "retired", Some(seal_for(T1, KID_Y, "pem-y"))),
            // A wiped row holds no secret.
            (KID_Z.into(), "revoked", None),
        ],
    )
    .await;

    // Under t1 alone both blobs are on the active key.
    let c = signing_counts(&storage(&url, T1).await).await;
    assert_eq!(
        (c.total, c.plaintext, c.other_kid, c.untrusted),
        (2, 0, 0, 0),
        "{c:?}"
    );
    assert_eq!(c.stragglers(), 0);

    // With t2 active, both are on the old key: stragglers a rotation would move.
    let both = storage(&url, &format!("{T2},{T1}")).await;
    let c = signing_counts(&both).await;
    assert_eq!(
        (c.total, c.plaintext, c.other_kid, c.untrusted),
        (2, 0, 2, 0),
        "{c:?}"
    );
    assert_eq!(c.stragglers(), 2);
    let status = both.secrets().status().await.unwrap();
    assert!(!status.safe_to_drop_old_keys);
    assert!(status.stragglers >= 2);
    wipe_signing_keys(&pool).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secrets_status_counts_plaintext_signing_key_as_untrusted() {
    let Some(url) = test_url() else {
        return;
    };
    let _guard = LOCK.lock().await;
    let pool = pool(&url).await;
    wipe_signing_keys(&pool).await;
    let store = storage(&url, T1).await;
    let clean = store.secrets().status().await.unwrap();

    plant_signing_keys(
        &pool,
        &[(
            KID_X.into(),
            "active",
            Some("-----BEGIN PRIVATE KEY-----\nplanted".into()),
        )],
    )
    .await;
    let c = signing_counts(&store).await;
    // A separate number: not a plaintext straggler a rotation would seal.
    assert_eq!(
        (c.total, c.plaintext, c.other_kid, c.untrusted),
        (1, 0, 0, 1),
        "{c:?}"
    );
    assert_eq!(c.stragglers(), 0);
    let status = store.secrets().status().await.unwrap();
    assert_eq!(
        status.stragglers, clean.stragglers,
        "stragglers do not include it"
    );
    assert!(
        !status.safe_to_drop_old_keys,
        "an untrusted signing key never makes dropping keys safe"
    );
    wipe_signing_keys(&pool).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotate_all_reseals_signing_keys() {
    let Some(url) = test_url() else {
        return;
    };
    let _guard = LOCK.lock().await;
    let pool = pool(&url).await;
    wipe_signing_keys(&pool).await;
    // More than one page (ROTATE_BATCH = 500), paged by kid, one of them a blob sealed for a
    // different kid (it cannot open under its own row's associated data) and one a revoked,
    // wiped row.
    let n = treato_storage::secrets::ROTATE_BATCH as usize + 20;
    let mut rows: Vec<(String, &str, Option<String>)> = (0..n)
        .map(|i| {
            let kid = format!("5ec1{i:012x}");
            let sealed = seal_for(T1, &kid, &format!("pem-{i}"));
            (kid, "retired", Some(sealed))
        })
        .collect();
    let stranger = (
        "5ec2000000000000".to_string(),
        "retired",
        Some(seal_for(T1, KID_X, "p")),
    );
    rows.push(stranger.clone());
    rows.push(("5ec2000000000001".to_string(), "revoked", None));
    plant_signing_keys(&pool, &rows).await;

    let both = storage(&url, &format!("{T2},{T1}")).await;
    let before = signing_counts(&both).await;
    assert_eq!(before.other_kid, n as i64 + 1);
    let report = both.secrets().rotate_all().await.unwrap();
    let mine = report
        .stores
        .iter()
        .find(|s| s.store == STORE_SIGNING_KEY)
        .expect("signing_keys in the report");
    assert_eq!(mine.rotated, n as i64, "{mine:?}");
    assert_eq!(mine.failed, 1, "the foreign blob cannot open: {mine:?}");

    // Every blob is on t2 now and opens under its own kid; the foreign one is untouched.
    let t2_only = SecretBox::parse(T2).unwrap();
    let sealed: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT kid, private_sealed FROM signing_keys WHERE kid LIKE '5ec1%' ORDER BY kid",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(sealed.len(), n);
    for (i, (kid, blob)) in sealed.iter().enumerate() {
        let blob = blob.as_deref().unwrap();
        assert!(blob.starts_with("v1.t2."), "{kid}");
        assert_eq!(
            t2_only.decrypt(blob, &aad_signing_key(kid)).unwrap(),
            format!("pem-{i}")
        );
    }
    let foreign: String =
        sqlx::query_scalar("SELECT private_sealed FROM signing_keys WHERE kid = $1")
            .bind(&stranger.0)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        Some(foreign),
        stranger.2,
        "a blob that did not open is left as it was"
    );
    let wiped: Option<String> = sqlx::query_scalar(
        "SELECT private_sealed FROM signing_keys WHERE kid = '5ec2000000000001'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(wiped.is_none());

    // A second pass has nothing to move.
    let again = both.secrets().rotate_all().await.unwrap();
    let again = again
        .stores
        .iter()
        .find(|s| s.store == STORE_SIGNING_KEY)
        .unwrap();
    assert_eq!(again.rotated, 0, "{again:?}");

    // Back under t1, which every other test binary uses.
    let back = storage(&url, &format!("{T1},{T2}")).await;
    let back_report = back.secrets().rotate_all().await.unwrap();
    wipe_signing_keys(&pool).await;
    assert_eq!(
        back_report
            .stores
            .iter()
            .find(|s| s.store == STORE_SIGNING_KEY)
            .unwrap()
            .rotated,
        n as i64
    );
}

/// T5: the rotation walk re-seals only values that already are blobs. A plaintext value in the
/// column (planted by anyone with write access) is never sealed, so a master-key rotation cannot
/// turn it into a trusted signing key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotate_all_never_seals_plaintext_signing_key() {
    let Some(url) = test_url() else {
        return;
    };
    let _guard = LOCK.lock().await;
    let pool = pool(&url).await;
    wipe_signing_keys(&pool).await;
    let pem = "-----BEGIN PRIVATE KEY-----\nplanted\n-----END PRIVATE KEY-----".to_string();
    // A plaintext PEM, and a value that starts like a blob but is not one.
    let lookalike = "v1.t1.not-a-blob".to_string();
    plant_signing_keys(
        &pool,
        &[
            (KID_X.into(), "active", Some(pem.clone())),
            (KID_Y.into(), "pending", Some(lookalike.clone())),
        ],
    )
    .await;

    let both = storage(&url, &format!("{T2},{T1}")).await;
    let report = both.secrets().rotate_all().await.unwrap();
    let mine = report
        .stores
        .iter()
        .find(|s| s.store == STORE_SIGNING_KEY)
        .unwrap();
    assert_eq!(mine.rotated, 0, "{mine:?}");
    let read = |kid: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, Option<String>>(
                "SELECT private_sealed FROM signing_keys WHERE kid = $1",
            )
            .bind(kid)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(read(KID_X).await, Some(pem), "the plaintext is unchanged");
    assert_eq!(
        read(KID_Y).await,
        Some(lookalike),
        "the look-alike is unchanged"
    );

    // Back under t1 and clean.
    let back = storage(&url, &format!("{T1},{T2}")).await;
    back.secrets().rotate_all().await.unwrap();
    wipe_signing_keys(&pool).await;
}

// ---- log streams (Wave 4, E3a): `log_streams.secret`, sealed under `log_stream_secret:<id>` ----

async fn wipe_log_streams(pool: &PgPool) {
    sqlx::query("DELETE FROM log_streams")
        .execute(pool)
        .await
        .unwrap();
}

/// Insert a stream row holding `secret` exactly as given.
async fn plant_log_stream(pool: &PgPool, id: Uuid, secret: &str) {
    sqlx::query(
        "INSERT INTO log_streams (id, kind, name, endpoint, secret, cursor_timestamp, cursor_id, \
                                  created_by) \
         VALUES ($1, 'https', 'planted', 'https://siem.example.invalid/x', $2, NOW(), $3, $3)",
    )
    .bind(id)
    .bind(secret)
    .bind(Uuid::nil())
    .execute(pool)
    .await
    .unwrap();
}

fn seal_stream(keys: &str, id: Uuid, secret: &str) -> String {
    SecretBox::parse(keys)
        .unwrap()
        .encrypt(secret, &aad_log_stream_secret(id))
        .unwrap()
}

async fn stream_counts(store: &Storage) -> treato_storage::secrets::StoreCounts {
    store
        .secrets()
        .status()
        .await
        .unwrap()
        .stores
        .into_iter()
        .find(|s| s.store == STORE_LOG_STREAM)
        .expect("a log_streams entry in the status")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secrets_status_counts_log_streams() {
    let Some(url) = test_url() else {
        return;
    };
    let _guard = LOCK.lock().await;
    let pool = pool(&url).await;
    wipe_log_streams(&pool).await;
    let (a, b, c) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    plant_log_stream(&pool, a, &seal_stream(T1, a, "key-a")).await;
    plant_log_stream(&pool, b, &seal_stream(T1, b, "key-b")).await;
    plant_log_stream(&pool, c, "legacy-plaintext-key").await;

    // Under t1 alone: two blobs on the active key and one plaintext straggler.
    let counts = stream_counts(&storage(&url, T1).await).await;
    assert_eq!(
        (
            counts.total,
            counts.plaintext,
            counts.other_kid,
            counts.untrusted
        ),
        (3, 1, 0, 0),
        "{counts:?}"
    );
    // With t2 active the two blobs are on the old key as well.
    let both = storage(&url, &format!("{T2},{T1}")).await;
    let counts = stream_counts(&both).await;
    assert_eq!(
        (counts.total, counts.plaintext, counts.other_kid),
        (3, 1, 2)
    );
    assert_eq!(counts.stragglers(), 3);
    assert!(!both.secrets().status().await.unwrap().safe_to_drop_old_keys);
    wipe_log_streams(&pool).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotate_all_reseals_log_streams() {
    let Some(url) = test_url() else {
        return;
    };
    let _guard = LOCK.lock().await;
    let pool = pool(&url).await;
    wipe_log_streams(&pool).await;
    // More than one page, paged by id; one plaintext row; one blob sealed for another stream.
    let n = treato_storage::secrets::ROTATE_BATCH as usize + 20;
    let ids: Vec<Uuid> = (0..n).map(|_| Uuid::new_v4()).collect();
    for (i, id) in ids.iter().enumerate() {
        plant_log_stream(&pool, *id, &seal_stream(T1, *id, &format!("key-{i}"))).await;
    }
    let plain = Uuid::new_v4();
    plant_log_stream(&pool, plain, "plaintext-key").await;
    let stranger = Uuid::new_v4();
    let foreign = seal_stream(T1, Uuid::new_v4(), "not-yours");
    plant_log_stream(&pool, stranger, &foreign).await;

    let both = storage(&url, &format!("{T2},{T1}")).await;
    let report = both.secrets().rotate_all().await.unwrap();
    let mine = report
        .stores
        .iter()
        .find(|s| s.store == STORE_LOG_STREAM)
        .expect("log_streams in the report");
    // The plaintext row is sealed (like webhooks), the foreign blob cannot open and stays.
    assert_eq!(mine.rotated, n as i64 + 1, "{mine:?}");
    assert_eq!(mine.failed, 1, "{mine:?}");

    let t2_only = SecretBox::parse(T2).unwrap();
    for (i, id) in ids.iter().enumerate() {
        let blob: String = sqlx::query_scalar("SELECT secret FROM log_streams WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(blob.starts_with("v1.t2."), "{id}");
        assert_eq!(
            t2_only.decrypt(&blob, &aad_log_stream_secret(*id)).unwrap(),
            format!("key-{i}")
        );
    }
    let sealed_plain: String = sqlx::query_scalar("SELECT secret FROM log_streams WHERE id = $1")
        .bind(plain)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        t2_only
            .decrypt(&sealed_plain, &aad_log_stream_secret(plain))
            .unwrap(),
        "plaintext-key"
    );
    let untouched: String = sqlx::query_scalar("SELECT secret FROM log_streams WHERE id = $1")
        .bind(stranger)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(untouched, foreign);

    // A second pass has nothing to move.
    let again = both.secrets().rotate_all().await.unwrap();
    assert_eq!(
        again
            .stores
            .iter()
            .find(|s| s.store == STORE_LOG_STREAM)
            .unwrap()
            .rotated,
        0
    );
    // Back under t1, which every other test binary uses.
    let back = storage(&url, &format!("{T1},{T2}")).await;
    back.secrets().rotate_all().await.unwrap();
    wipe_log_streams(&pool).await;
}

// ---- sealed one-time values (migration 104): `authorization_codes.exchange_response_sealed`
// under `authorization_codes.exchange_response:<code hash>` and
// `health_otp_challenges.authorization_code_sealed` under
// `health_otp_challenges.authorization_code:<challenge id>` ----

async fn wipe_sealed_one_time_values(pool: &PgPool) {
    for sql in [
        "DELETE FROM authorization_codes WHERE client_id = 'sealed-test'",
        "DELETE FROM health_otp_challenges WHERE client_id = 'sealed-test'",
        "DELETE FROM oauth_clients WHERE id = 'sealed-test'",
    ] {
        sqlx::query(sql).execute(pool).await.unwrap();
    }
    sqlx::query("INSERT INTO oauth_clients (id, name) VALUES ('sealed-test', 'Sealed test')")
        .execute(pool)
        .await
        .unwrap();
}

/// An exchanged code row holding `sealed` exactly as given, keyed by `code_hash`.
async fn plant_exchange_response(pool: &PgPool, code_hash: &str, sealed: &str) {
    sqlx::query(
        "INSERT INTO authorization_codes (code, client_id, user_id, redirect_uri, expires_at, \
                                          used, exchange_response_sealed) \
         VALUES ($1, 'sealed-test', $2, 'x://cb', NOW() + INTERVAL '2 minutes', TRUE, $3)",
    )
    .bind(code_hash)
    .bind(Uuid::new_v4())
    .bind(sealed)
    .execute(pool)
    .await
    .unwrap();
}

/// A completed challenge holding `sealed` exactly as given.
async fn plant_sealed_otp_code(pool: &PgPool, id: &str, sealed: &str) {
    sqlx::query(
        "INSERT INTO health_otp_challenges (id, client_id, channel, destination, \
             destination_hint, purpose, redirect_uri, code_challenge, code_challenge_method, \
             oauth_state, installation_hash, create_idempotency_key, authorization_code, \
             authorization_code_sealed, expires_at, resend_at) \
         VALUES ($1, 'sealed-test', 'sms', '+910000000000', '+91 ••••00', 'sign_in', 'x://cb', \
             'c', 'S256', 's', 'h', $1, 'a-hash', $2, NOW() + INTERVAL '1 hour', NOW())",
    )
    .bind(id)
    .bind(sealed)
    .execute(pool)
    .await
    .unwrap();
}

async fn counts_of(store: &Storage, name: &str) -> treato_storage::secrets::StoreCounts {
    store
        .secrets()
        .status()
        .await
        .unwrap()
        .stores
        .into_iter()
        .find(|s| s.store == name)
        .unwrap_or_else(|| panic!("a {name} entry in the status"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secrets_status_counts_the_sealed_one_time_values() {
    let Some(url) = test_url() else {
        return;
    };
    let _guard = LOCK.lock().await;
    let pool = pool(&url).await;
    wipe_sealed_one_time_values(&pool).await;
    // Other tests leave sealed rows in these tables, so the counts are read as deltas.
    let t1 = storage(&url, T1).await;
    let both = storage(&url, &format!("{T2},{T1}")).await;
    let base_t1 = (
        counts_of(&t1, STORE_EXCHANGE_RESPONSE).await,
        counts_of(&t1, STORE_HEALTH_OTP_CODE).await,
    );
    let base_both = (
        counts_of(&both, STORE_EXCHANGE_RESPONSE).await,
        counts_of(&both, STORE_HEALTH_OTP_CODE).await,
    );
    let seal = |keys: &str, aad: &str, value: &str| {
        SecretBox::parse(keys).unwrap().encrypt(value, aad).unwrap()
    };
    let (a, b) = ("hash-a".to_string(), "hash-b".to_string());
    plant_exchange_response(
        &pool,
        &a,
        &seal(T1, &aad_exchange_response(&a), "{\"x\":1}"),
    )
    .await;
    plant_exchange_response(&pool, &b, "{\"legacy\":\"plaintext\"}").await;
    plant_sealed_otp_code(
        &pool,
        "chal-a",
        &seal(T1, &aad_health_otp_code("chal-a"), "ac_one"),
    )
    .await;

    // Under t1 alone: the exchange table gains a blob and a plaintext straggler, the OTP table a blob.
    let delta = |now: &treato_storage::secrets::StoreCounts,
                 base: &treato_storage::secrets::StoreCounts| {
        (
            now.total - base.total,
            now.plaintext - base.plaintext,
            now.other_kid - base.other_kid,
        )
    };
    let counts = counts_of(&t1, STORE_EXCHANGE_RESPONSE).await;
    assert_eq!(delta(&counts, &base_t1.0), (2, 1, 0));
    let counts = counts_of(&t1, STORE_HEALTH_OTP_CODE).await;
    assert_eq!(delta(&counts, &base_t1.1), (1, 0, 0));
    // With t2 active the blobs are on the old key.
    let counts = counts_of(&both, STORE_EXCHANGE_RESPONSE).await;
    assert_eq!(delta(&counts, &base_both.0), (2, 1, 1));
    let counts = counts_of(&both, STORE_HEALTH_OTP_CODE).await;
    assert_eq!(delta(&counts, &base_both.1), (1, 0, 1));
    wipe_sealed_one_time_values(&pool).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotate_all_reseals_the_sealed_one_time_values() {
    let Some(url) = test_url() else {
        return;
    };
    let _guard = LOCK.lock().await;
    let pool = pool(&url).await;
    wipe_sealed_one_time_values(&pool).await;
    let t1 = SecretBox::parse(T1).unwrap();
    let t2_only = SecretBox::parse(T2).unwrap();
    // More than one page, paged by the text key; a plaintext row; a blob sealed for another row.
    let n = treato_storage::secrets::ROTATE_BATCH as usize + 20;
    let hashes: Vec<String> = (0..n)
        .map(|_| Uuid::new_v4().simple().to_string())
        .collect();
    for (i, hash) in hashes.iter().enumerate() {
        let sealed = t1
            .encrypt(&format!("response-{i}"), &aad_exchange_response(hash))
            .unwrap();
        plant_exchange_response(&pool, hash, &sealed).await;
    }
    let plain_hash = Uuid::new_v4().simple().to_string();
    plant_exchange_response(&pool, &plain_hash, "plain-response").await;
    let stranger_hash = Uuid::new_v4().simple().to_string();
    let foreign = t1
        .encrypt("not-yours", &aad_exchange_response("another-code"))
        .unwrap();
    plant_exchange_response(&pool, &stranger_hash, &foreign).await;
    let challenge = format!("chal-{}", Uuid::new_v4().simple());
    plant_sealed_otp_code(
        &pool,
        &challenge,
        &t1.encrypt("ac_code", &aad_health_otp_code(&challenge))
            .unwrap(),
    )
    .await;

    let both = storage(&url, &format!("{T2},{T1}")).await;
    let report = both.secrets().rotate_all().await.unwrap();
    let exchange = report
        .stores
        .iter()
        .find(|s| s.store == STORE_EXCHANGE_RESPONSE)
        .expect("the exchange store in the report");
    // The plaintext row is sealed (like webhooks), the foreign blob cannot open and stays.
    assert!(exchange.rotated > n as i64, "{exchange:?}");
    assert_eq!(exchange.failed, 1, "{exchange:?}");
    let otp = report
        .stores
        .iter()
        .find(|s| s.store == STORE_HEALTH_OTP_CODE)
        .expect("the OTP store in the report");
    assert!(otp.rotated >= 1, "{otp:?}");
    assert_eq!(otp.failed, 0, "{otp:?}");

    let read = |sql: &'static str, key: String| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, String>(sql)
                .bind(key)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    const EXCHANGE: &str =
        "SELECT exchange_response_sealed FROM authorization_codes WHERE code = $1";
    for (i, hash) in hashes.iter().enumerate() {
        let blob = read(EXCHANGE, hash.clone()).await;
        assert!(blob.starts_with("v1.t2."), "{hash}");
        assert_eq!(
            t2_only
                .decrypt(&blob, &aad_exchange_response(hash))
                .unwrap(),
            format!("response-{i}")
        );
    }
    let sealed = read(EXCHANGE, plain_hash.clone()).await;
    assert_eq!(
        t2_only
            .decrypt(&sealed, &aad_exchange_response(&plain_hash))
            .unwrap(),
        "plain-response"
    );
    assert_eq!(read(EXCHANGE, stranger_hash).await, foreign);
    let blob = read(
        "SELECT authorization_code_sealed FROM health_otp_challenges WHERE id = $1",
        challenge.clone(),
    )
    .await;
    assert_eq!(
        t2_only
            .decrypt(&blob, &aad_health_otp_code(&challenge))
            .unwrap(),
        "ac_code"
    );

    // The foreign row is what keeps a drop of the old key unsafe, and a second pass moves nothing.
    let again = both.secrets().rotate_all().await.unwrap();
    for name in [STORE_EXCHANGE_RESPONSE, STORE_HEALTH_OTP_CODE] {
        let s = again.stores.iter().find(|s| s.store == name).unwrap();
        assert_eq!(s.rotated, 0, "{s:?}");
    }
    // Back under t1, which every other test binary uses.
    let back = storage(&url, &format!("{T1},{T2}")).await;
    back.secrets().rotate_all().await.unwrap();
    wipe_sealed_one_time_values(&pool).await;
}
