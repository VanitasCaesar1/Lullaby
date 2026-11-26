//! DB-backed tests for the SAML SP key store (enterprise SSO phase C, C1; migration 088).
//!
//! Skipped (each test returns at once) unless `LULLABY_TEST_DATABASE_URL` points at a database
//! whose name starts with `lullaby_test_`; with `LULLABY_REQUIRE_DB=1` a missing database fails.
//! Each test makes its own organization. A master-key rotation walks every row of the table, so
//! the tests that rotate hold the write side of `GATE` and rotate back to `t1`, the key the other binaries use.

mod support;

use std::sync::Arc;
use std::time::Duration;

use lullaby_common::config::DatabaseConfig;
use lullaby_common::{Organization, SecretBox};
use lullaby_storage::saml_sp_keys::{InsertError, NewSpKey, SpKeyStatus, NOTIFY_CHANNEL};
use lullaby_storage::secrets::{aad_saml_sp_key, STORE_SAML_SP_KEY};
use lullaby_storage::Storage;
use sqlx::postgres::{PgListener, PgPoolOptions};
use sqlx::PgPool;
use support::test_url;
use uuid::Uuid;

const T1: &str = "t1:dGVzdC1vbmx5LW1hc3Rlci1rZXktMDEyMzQ1Njc4OTA=";
const T2: &str = "t2:ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";

/// Tests that write take the read side; the ones that rotate the master key (table-wide) or
/// count notifications (database-wide) take the write side, so nothing else runs beside them.
static GATE: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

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

async fn new_org(store: &Storage) -> Uuid {
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(format!("Org {tag}"), format!("spk-{tag}"), Uuid::new_v4());
    store
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();
    org.id
}

async fn drop_org(pool: &PgPool, org: Uuid) {
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(org)
        .execute(pool)
        .await
        .unwrap();
}

fn new_key(org: Uuid, keys: &str) -> NewSpKey {
    let id = Uuid::new_v4();
    NewSpKey {
        id,
        private_sealed: SecretBox::parse(keys)
            .unwrap()
            .encrypt(
                "-----BEGIN PRIVATE KEY-----\ntest",
                &aad_saml_sp_key(org, id),
            )
            .unwrap(),
        certificate_pem: "-----BEGIN CERTIFICATE-----\ntest".to_string(),
        cert_sha256: "ab".repeat(32),
        not_after: chrono::Utc::now() + chrono::Duration::days(30),
    }
}

/// Insert a row with no store rules applied (a hand-written row).
async fn plant(pool: &PgPool, org: Uuid, status: &str, sealed: Option<&str>) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO saml_sp_keys (id, organization_id, status, private_sealed, certificate_pem, \
                                   cert_sha256, not_after) \
         VALUES ($1, $2, $3, $4, 'cert', 'sha', NOW() + interval '30 days')",
    )
    .bind(id)
    .bind(org)
    .bind(status)
    .bind(sealed)
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn raw_sealed(pool: &PgPool, id: Uuid) -> Option<String> {
    sqlx::query_scalar("SELECT private_sealed FROM saml_sp_keys WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_concurrent_active_inserts_leave_one_row() {
    let Some(url) = test_url() else {
        return;
    };
    let _guard = GATE.read().await;
    let store = Arc::new(storage(&url, T1).await);
    let pool = pool(&url).await;
    let org = new_org(&store).await;
    let before = store.saml_sp_keys().epoch().await.unwrap();
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let store = Arc::clone(&store);
        tasks.push(tokio::spawn(async move {
            store
                .saml_sp_keys()
                .insert_active_if_none(org, &new_key(org, T1), None)
                .await
                .unwrap()
        }));
    }
    let mut inserted = 0;
    for t in tasks {
        inserted += usize::from(t.await.unwrap());
    }
    assert_eq!(inserted, 1, "exactly one insert wins");
    let rows = store.saml_sp_keys().list_for_org(org).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, Some(SpKeyStatus::Active));
    assert!(rows[0].activated_at.is_some());
    // The epoch is global: the one winning insert moved it, and other tests on the same
    // database may have moved it too. That exactly one insert won is asserted above.
    assert!(store.saml_sp_keys().epoch().await.unwrap() > before);
    drop_org(&pool, org).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_store_refuses_a_blob_that_is_not_a_sealed_v1_blob() {
    let Some(url) = test_url() else {
        return;
    };
    let _guard = GATE.read().await;
    let store = storage(&url, T1).await;
    let pool = pool(&url).await;
    let org = new_org(&store).await;
    for bad in [
        "-----BEGIN PRIVATE KEY-----\nplain",
        "",
        "v1.",
        "v1.t1.only-two-parts",
        "v2.t1.abc.def",
    ] {
        let mut key = new_key(org, T1);
        key.private_sealed = bad.to_string();
        let err = store
            .saml_sp_keys()
            .insert_active_if_none(org, &key, None)
            .await
            .expect_err(bad);
        assert!(matches!(err, lullaby_common::Error::Validation(_)), "{bad}");
        let err = store
            .saml_sp_keys()
            .insert(org, SpKeyStatus::Next, &key, None)
            .await
            .expect_err(bad);
        assert!(matches!(
            err,
            InsertError::Storage(lullaby_common::Error::Validation(_))
        ));
    }
    assert_eq!(store.saml_sp_keys().count_for_org(org).await.unwrap(), 0);
    drop_org(&pool, org).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_blob_opens_only_with_its_own_org_and_row_aad() {
    let Some(url) = test_url() else {
        return;
    };
    let _guard = GATE.read().await;
    let store = storage(&url, T1).await;
    let pool = pool(&url).await;
    let (org, other_org) = (new_org(&store).await, Uuid::new_v4());
    let key = new_key(org, T1);
    let id = key.id;
    assert!(store
        .saml_sp_keys()
        .insert_active_if_none(org, &key, None)
        .await
        .unwrap());
    let row = store
        .saml_sp_keys()
        .list_for_org(org)
        .await
        .unwrap()
        .remove(0);
    let sealed = row.private_sealed.unwrap();
    let secrets = SecretBox::parse(T1).unwrap();
    assert!(secrets.decrypt(&sealed, &aad_saml_sp_key(org, id)).is_ok());
    assert!(secrets
        .decrypt(&sealed, &aad_saml_sp_key(other_org, id))
        .is_err());
    assert!(secrets
        .decrypt(&sealed, &aad_saml_sp_key(org, Uuid::new_v4()))
        .is_err());
    // The Debug text never holds the column.
    assert!(!format!(
        "{:?}",
        store.saml_sp_keys().list_for_org(org).await.unwrap()
    )
    .contains("v1."));
    drop_org(&pool, org).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plaintext_value_in_the_column_is_not_sealed_by_rotation() {
    let Some(url) = test_url() else {
        return;
    };
    let _guard = GATE.write().await;
    let pool = pool(&url).await;
    // The walk is table-wide: start from an empty table so its counts are this test's own.
    sqlx::query("DELETE FROM saml_sp_keys")
        .execute(&pool)
        .await
        .unwrap();
    let t1 = storage(&url, T1).await;
    let org = new_org(&t1).await;
    let planted = plant(
        &pool,
        org,
        "active",
        Some("-----BEGIN PRIVATE KEY-----\nplanted"),
    )
    .await;
    // A look-alike that starts like a blob and is not one.
    let lookalike = plant(&pool, org, "next", Some("v1.t1.only-two-parts")).await;

    let t2_first = storage(&url, &format!("{T2},{T1}")).await;
    let report = t2_first.secrets().rotate_all().await.unwrap();
    assert_eq!(
        raw_sealed(&pool, planted).await.as_deref(),
        Some("-----BEGIN PRIVATE KEY-----\nplanted"),
        "a planted PEM must never be sealed (and so trusted)"
    );
    assert_eq!(
        raw_sealed(&pool, lookalike).await.as_deref(),
        Some("v1.t1.only-two-parts")
    );
    let mine = report
        .stores
        .iter()
        .find(|s| s.store == STORE_SAML_SP_KEY)
        .unwrap();
    assert_eq!(mine.rotated, 0, "{mine:?}");
    // The planted rows keep dropping old keys unsafe.
    let status = t2_first.secrets().status().await.unwrap();
    assert!(!status.safe_to_drop_old_keys);
    let counts = status
        .stores
        .iter()
        .find(|s| s.store == STORE_SAML_SP_KEY)
        .unwrap();
    // The planted PEM is `untrusted`; the look-alike starts with `v1.` and is counted by its key
    // id like any blob (the signing keys' rule).
    assert!(counts.untrusted >= 1, "{counts:?}");
    // Back to t1 for the other binaries.
    storage(&url, &format!("{T1},{T2}"))
        .await
        .secrets()
        .rotate_all()
        .await
        .unwrap();
    drop_org(&pool, org).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn master_key_rotation_reseals_sp_keys_and_status_counts_them() {
    let Some(url) = test_url() else {
        return;
    };
    let _guard = GATE.write().await;
    let pool = pool(&url).await;
    // The walk is table-wide: start from an empty table so its counts are this test's own.
    sqlx::query("DELETE FROM saml_sp_keys")
        .execute(&pool)
        .await
        .unwrap();
    let t1 = storage(&url, T1).await;
    let org = new_org(&t1).await;
    let (active, next, retired) = (new_key(org, T1), new_key(org, T1), new_key(org, T1));
    let ids = [active.id, next.id, retired.id];
    t1.saml_sp_keys()
        .insert_active_if_none(org, &active, None)
        .await
        .unwrap();
    t1.saml_sp_keys()
        .insert(org, SpKeyStatus::Next, &next, None)
        .await
        .unwrap();
    t1.saml_sp_keys()
        .insert(org, SpKeyStatus::Retired, &retired, None)
        .await
        .unwrap();
    // A wiped row holds no secret; a blob sealed for another row cannot open under its own.
    let wiped = plant(&pool, org, "revoked", None).await;
    let other_org = new_org(&t1).await;
    let foreign = Uuid::new_v4();
    let foreign_blob = SecretBox::parse(T1)
        .unwrap()
        .encrypt("pem", &aad_saml_sp_key(other_org, foreign))
        .unwrap();
    let stranger = plant(&pool, org, "revoked", Some(&foreign_blob)).await;

    let both = storage(&url, &format!("{T2},{T1}")).await;
    let before = both.secrets().status().await.unwrap();
    let counts = before
        .stores
        .iter()
        .find(|s| s.store == STORE_SAML_SP_KEY)
        .expect("saml_sp_keys in the status");
    assert!(counts.total >= 4, "{counts:?}");
    assert!(counts.other_kid >= 4, "{counts:?}");
    assert_eq!(counts.plaintext, 0);

    let report = both.secrets().rotate_all().await.unwrap();
    let mine = report
        .stores
        .iter()
        .find(|s| s.store == STORE_SAML_SP_KEY)
        .expect("saml_sp_keys in the report");
    assert!(mine.rotated >= 3, "{mine:?}");
    assert!(mine.failed >= 1, "the foreign blob cannot open: {mine:?}");

    // The three keys are on t2 now and open under their own organization and row.
    let t2_only = SecretBox::parse(T2).unwrap();
    for id in ids {
        let sealed = raw_sealed(&pool, id).await.unwrap();
        assert!(sealed.starts_with("v1.t2."), "{sealed}");
        assert!(t2_only.decrypt(&sealed, &aad_saml_sp_key(org, id)).is_ok());
        assert!(t2_only
            .decrypt(&sealed, &aad_saml_sp_key(other_org, id))
            .is_err());
    }
    assert_eq!(raw_sealed(&pool, wiped).await, None);
    assert_eq!(
        raw_sealed(&pool, stranger).await.as_deref(),
        Some(foreign_blob.as_str()),
        "a blob that does not open under its own row is left as it was"
    );

    storage(&url, &format!("{T1},{T2}"))
        .await
        .secrets()
        .rotate_all()
        .await
        .unwrap();
    for id in ids {
        assert!(raw_sealed(&pool, id).await.unwrap().starts_with("v1.t1."));
    }
    drop_org(&pool, org).await;
    drop_org(&pool, other_org).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_the_org_cascades_the_keys() {
    let Some(url) = test_url() else {
        return;
    };
    let _guard = GATE.read().await;
    let store = storage(&url, T1).await;
    let pool = pool(&url).await;
    let org = new_org(&store).await;
    store
        .saml_sp_keys()
        .insert_active_if_none(org, &new_key(org, T1), None)
        .await
        .unwrap();
    store
        .saml_sp_keys()
        .insert(org, SpKeyStatus::Next, &new_key(org, T1), None)
        .await
        .unwrap();
    assert_eq!(store.saml_sp_keys().count_for_org(org).await.unwrap(), 2);
    drop_org(&pool, org).await;
    assert_eq!(store.saml_sp_keys().count_for_org(org).await.unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_change_bumps_the_epoch_and_notifies_and_a_no_op_does_neither() {
    let Some(url) = test_url() else {
        return;
    };
    let _guard = GATE.write().await;
    let store = storage(&url, T1).await;
    let pool = pool(&url).await;
    let org = new_org(&store).await;
    let mut listener = PgListener::connect(&url).await.unwrap();
    listener.listen(NOTIFY_CHANNEL).await.unwrap();

    async fn next_note(listener: &mut PgListener) -> Option<String> {
        tokio::time::timeout(Duration::from_millis(1500), listener.recv())
            .await
            .ok()
            .map(|n| n.unwrap().payload().to_string())
    }
    // Drain anything a parallel test left.
    while next_note_short(&mut listener).await {}
    async fn next_note_short(listener: &mut PgListener) -> bool {
        tokio::time::timeout(Duration::from_millis(200), listener.recv())
            .await
            .is_ok()
    }

    let before = store.saml_sp_keys().epoch().await.unwrap();
    assert!(store
        .saml_sp_keys()
        .insert_active_if_none(org, &new_key(org, T1), None)
        .await
        .unwrap());
    let epoch = store.saml_sp_keys().epoch().await.unwrap();
    assert_eq!(epoch, before + 1);
    assert_eq!(next_note(&mut listener).await, Some(epoch.to_string()));

    // A second active insert changes nothing: no bump, no notification.
    assert!(!store
        .saml_sp_keys()
        .insert_active_if_none(org, &new_key(org, T1), None)
        .await
        .unwrap());
    assert_eq!(store.saml_sp_keys().epoch().await.unwrap(), epoch);
    assert_eq!(next_note(&mut listener).await, None);

    // A change bumps and notifies; one the unique index refuses rolls back and does neither.
    store
        .saml_sp_keys()
        .insert(org, SpKeyStatus::Next, &new_key(org, T1), None)
        .await
        .unwrap();
    assert_eq!(store.saml_sp_keys().epoch().await.unwrap(), epoch + 1);
    assert_eq!(
        next_note(&mut listener).await,
        Some((epoch + 1).to_string())
    );
    assert!(matches!(
        store
            .saml_sp_keys()
            .insert(org, SpKeyStatus::Next, &new_key(org, T1), None)
            .await,
        Err(InsertError::StatusTaken)
    ));
    assert_eq!(store.saml_sp_keys().epoch().await.unwrap(), epoch + 1);
    assert_eq!(next_note(&mut listener).await, None);
    drop_org(&pool, org).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_retired_key_is_refused_by_the_unique_index() {
    let Some(url) = test_url() else {
        return;
    };
    let _guard = GATE.read().await;
    let store = storage(&url, T1).await;
    let pool = pool(&url).await;
    let org = new_org(&store).await;
    store
        .saml_sp_keys()
        .insert(org, SpKeyStatus::Retired, &new_key(org, T1), None)
        .await
        .unwrap();
    assert!(matches!(
        store
            .saml_sp_keys()
            .insert(org, SpKeyStatus::Retired, &new_key(org, T1), None)
            .await,
        Err(InsertError::StatusTaken)
    ));
    // The index is per organization.
    let other = new_org(&store).await;
    store
        .saml_sp_keys()
        .insert(other, SpKeyStatus::Retired, &new_key(other, T1), None)
        .await
        .unwrap();
    // And the raw table refuses it too, not only the store.
    let err = sqlx::query(
        "INSERT INTO saml_sp_keys (organization_id, status, certificate_pem, cert_sha256, not_after) \
         VALUES ($1, 'retired', 'c', 's', NOW())",
    )
    .bind(org)
    .execute(&pool)
    .await
    .expect_err("a second retired row");
    assert!(err
        .as_database_error()
        .is_some_and(|e| e.is_unique_violation()));
    drop_org(&pool, org).await;
    drop_org(&pool, other).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_store_with_status_insert_methods_can_hold_next_and_retired_rows() {
    let Some(url) = test_url() else {
        return;
    };
    let _guard = GATE.read().await;
    let store = storage(&url, T1).await;
    let pool = pool(&url).await;
    let org = new_org(&store).await;
    let (retired, next, active) = (new_key(org, T1), new_key(org, T1), new_key(org, T1));
    let author = Uuid::new_v4();
    store
        .saml_sp_keys()
        .insert(org, SpKeyStatus::Retired, &retired, None)
        .await
        .unwrap();
    store
        .saml_sp_keys()
        .insert(org, SpKeyStatus::Next, &next, Some(author))
        .await
        .unwrap();
    store
        .saml_sp_keys()
        .insert(org, SpKeyStatus::Active, &active, None)
        .await
        .unwrap();
    let rows = store.saml_sp_keys().list_for_org(org).await.unwrap();
    let order: Vec<_> = rows.iter().map(|r| (r.id, r.status)).collect();
    assert_eq!(
        order,
        vec![
            (active.id, Some(SpKeyStatus::Active)),
            (next.id, Some(SpKeyStatus::Next)),
            (retired.id, Some(SpKeyStatus::Retired)),
        ]
    );
    assert_eq!(rows[1].created_by, Some(author));
    assert!(rows[1].activated_at.is_none() && rows[1].wipe_after.is_none());
    let wipe = rows[2].wipe_after.expect("a retired key has a wipe time");
    let days = (wipe - chrono::Utc::now()).num_hours();
    assert!((166..=168).contains(&days), "{days} hours");
    assert!(rows[2].retired_at.is_some());
    drop_org(&pool, org).await;
}

/// The rollback note of phase C (design, "Rollout and rollback"; migration 088): before an older
/// build is deployed, signed requests are switched off in the live configuration and in the
/// draft, which the older build would otherwise refuse. The statement is written there as text;
/// this runs it. `sign_requests` is a plain leaf (not in `SSO_SECRET_KEYS`), so it is readable
/// in the sealed document.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_rollback_sql_switches_sign_requests_off_in_live_and_draft_configs_and_nothing_else() {
    let Some(url) = test_url() else {
        return;
    };
    let _guard = GATE.read().await;
    let store = storage(&url, T1).await;
    let pool = pool(&url).await;
    let (signing, plain, oidc) = (
        new_org(&store).await,
        new_org(&store).await,
        new_org(&store).await,
    );
    let saml = |sign: bool| {
        serde_json::json!({
            "type": "saml", "sign_requests": sign, "idp_entity_id": "https://idp.example.test/e",
            "idp_sso_url": "https://idp.example.test/sso", "client_secret": "kept-as-it-is"
        })
    };
    for (org, doc) in [
        (signing, saml(true)),
        (plain, saml(false)),
        (
            oidc,
            serde_json::json!({ "type": "oidc", "sign_requests": true }),
        ),
    ] {
        sqlx::query("UPDATE organizations SET sso_config = $2 WHERE id = $1")
            .bind(org)
            .bind(&doc)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO sso_config_drafts (organization_id, version, base_version, config) \
             VALUES ($1, 2, 1, $2)",
        )
        .bind(org)
        .bind(&doc)
        .execute(&pool)
        .await
        .unwrap();
    }
    // The statements of the design, scoped to these three organizations for the test.
    let scope = vec![signing, plain, oidc];
    sqlx::query(
        "UPDATE organizations SET sso_config = jsonb_set(sso_config, '{sign_requests}', 'false') \
         WHERE id = ANY($1) AND sso_config->>'type' = 'saml' \
           AND (sso_config->>'sign_requests')::boolean",
    )
    .bind(&scope)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE sso_config_drafts SET config = jsonb_set(config, '{sign_requests}', 'false') \
         WHERE organization_id = ANY($1) AND config->>'type' = 'saml' \
           AND (config->>'sign_requests')::boolean",
    )
    .bind(&scope)
    .execute(&pool)
    .await
    .unwrap();
    for org in [signing, plain] {
        let live: serde_json::Value =
            sqlx::query_scalar("SELECT sso_config FROM organizations WHERE id = $1")
                .bind(org)
                .fetch_one(&pool)
                .await
                .unwrap();
        let draft: serde_json::Value =
            sqlx::query_scalar("SELECT config FROM sso_config_drafts WHERE organization_id = $1")
                .bind(org)
                .fetch_one(&pool)
                .await
                .unwrap();
        for doc in [live, draft] {
            assert_eq!(doc["sign_requests"], false);
            assert_eq!(
                doc["client_secret"], "kept-as-it-is",
                "nothing else changed"
            );
        }
    }
    // A connection of another protocol is not touched.
    let untouched: serde_json::Value =
        sqlx::query_scalar("SELECT sso_config FROM organizations WHERE id = $1")
            .bind(oidc)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(untouched["sign_requests"], true);
    for org in scope {
        drop_org(&pool, org).await;
    }
}

// ── The life cycle (phase C, C9) ─────────────────────────────────────────────────────────────

use lullaby_storage::saml_sp_keys::{PromoteError, RotateError, SamlSpKeyStore};

async fn tx(store: &Storage) -> sqlx::Transaction<'static, sqlx::Postgres> {
    store.begin().await.unwrap()
}

fn statuses(rows: &[lullaby_storage::saml_sp_keys::SpKeyRow]) -> Vec<(Uuid, Option<SpKeyStatus>)> {
    rows.iter().map(|r| (r.id, r.status)).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotate_promote_cancel_and_wipe_move_keys_through_their_states() {
    let Some(url) = test_url() else {
        return;
    };
    // Exact epoch counts: nothing else may write beside this test.
    let _guard = GATE.write().await;
    let store = storage(&url, T1).await;
    let pool = pool(&url).await;
    let org = new_org(&store).await;
    let keys = store.saml_sp_keys();
    let (first, second) = (new_key(org, T1), new_key(org, T1));

    // No active key: nothing to rotate away from. One next at a time.
    let mut t = tx(&store).await;
    assert!(matches!(
        SamlSpKeyStore::rotate_in(&mut t, org, &second, None).await,
        Err(RotateError::NoActiveKey)
    ));
    t.rollback().await.unwrap();
    assert!(keys.insert_active_if_none(org, &first, None).await.unwrap());
    let mut t = tx(&store).await;
    SamlSpKeyStore::rotate_in(&mut t, org, &second, None)
        .await
        .unwrap();
    t.commit().await.unwrap();
    let mut t = tx(&store).await;
    assert!(matches!(
        SamlSpKeyStore::rotate_in(&mut t, org, &new_key(org, T1), None).await,
        Err(RotateError::NextExists)
    ));
    t.rollback().await.unwrap();

    // Promote: next becomes active, the old active retired for a week, one transaction.
    let epoch = keys.epoch().await.unwrap();
    let mut t = tx(&store).await;
    let promoted = SamlSpKeyStore::promote_in(&mut t, org).await.unwrap();
    t.commit().await.unwrap();
    assert_eq!(
        (promoted.activated, promoted.retired),
        (second.id, first.id)
    );
    assert_eq!(keys.epoch().await.unwrap(), epoch + 1);
    let rows = keys.list_for_org(org).await.unwrap();
    assert_eq!(
        statuses(&rows),
        vec![
            (second.id, Some(SpKeyStatus::Active)),
            (first.id, Some(SpKeyStatus::Retired)),
        ]
    );
    let hours = (promoted.wipe_after - chrono::Utc::now()).num_hours();
    assert!((166..=168).contains(&hours), "{hours}");

    // A second promote needs a second retired key: refused while the first is held. With no
    // next key it is NoNext, and a refused call changes nothing and bumps nothing.
    let mut t = tx(&store).await;
    assert!(matches!(
        SamlSpKeyStore::promote_in(&mut t, org).await,
        Err(PromoteError::RetiredPending)
    ));
    t.rollback().await.unwrap();
    let third = new_key(org, T1);
    let mut t = tx(&store).await;
    SamlSpKeyStore::rotate_in(&mut t, org, &third, None)
        .await
        .unwrap();
    t.commit().await.unwrap();
    let before = statuses(&keys.list_for_org(org).await.unwrap());
    let mut t = tx(&store).await;
    assert!(matches!(
        SamlSpKeyStore::promote_in(&mut t, org).await,
        Err(PromoteError::RetiredPending)
    ));
    t.rollback().await.unwrap();
    assert_eq!(statuses(&keys.list_for_org(org).await.unwrap()), before);

    // Cancel wipes an unpromoted next; again there is nothing to cancel.
    let mut t = tx(&store).await;
    assert!(SamlSpKeyStore::cancel_next_in(&mut t, org).await.unwrap());
    t.commit().await.unwrap();
    let mut t = tx(&store).await;
    assert!(!SamlSpKeyStore::cancel_next_in(&mut t, org).await.unwrap());
    t.commit().await.unwrap();
    assert_eq!(raw_sealed(&pool, third.id).await, None);

    // The wipe takes only retired keys past their time, bumping once; with none due it does
    // nothing and bumps nothing.
    let epoch = keys.epoch().await.unwrap();
    assert!(keys.wipe_due(chrono::Utc::now()).await.unwrap().is_empty());
    assert_eq!(keys.epoch().await.unwrap(), epoch);
    assert!(keys
        .due_to_wipe(chrono::Utc::now())
        .await
        .unwrap()
        .is_empty());
    let later = chrono::Utc::now() + chrono::Duration::days(8);
    assert!(keys
        .due_to_wipe(later)
        .await
        .unwrap()
        .contains(&(org, first.id)));
    let wiped = keys.wipe_due(later).await.unwrap();
    assert!(wiped.contains(&(org, first.id)));
    assert_eq!(
        raw_sealed(&pool, first.id).await,
        None,
        "the private half is gone"
    );
    assert!(
        raw_sealed(&pool, second.id).await.is_some(),
        "the active key is untouched"
    );
    assert!(keys.epoch().await.unwrap() > epoch);
    drop_org(&pool, org).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoke_wipes_everything_and_replaces_in_the_callers_transaction() {
    let Some(url) = test_url() else {
        return;
    };
    let _guard = GATE.read().await;
    let store = storage(&url, T1).await;
    let pool = pool(&url).await;
    let org = new_org(&store).await;
    let keys = store.saml_sp_keys();
    let (a, n, r) = (new_key(org, T1), new_key(org, T1), new_key(org, T1));
    keys.insert_active_if_none(org, &a, None).await.unwrap();
    keys.insert(org, SpKeyStatus::Next, &n, None).await.unwrap();
    keys.insert(org, SpKeyStatus::Retired, &r, None)
        .await
        .unwrap();

    // A replacement that is not a sealed blob is refused before anything is wiped.
    let mut bad = new_key(org, T1);
    bad.private_sealed = "plaintext".into();
    let mut t = tx(&store).await;
    assert!(
        SamlSpKeyStore::revoke_all_and_replace_in(&mut t, org, &bad, None)
            .await
            .is_err()
    );
    t.rollback().await.unwrap();
    assert!(raw_sealed(&pool, a.id).await.is_some());

    // The caller's transaction decides: rolled back, the wipe never happened.
    let replacement = new_key(org, T1);
    let mut t = tx(&store).await;
    let wiped = SamlSpKeyStore::revoke_all_and_replace_in(&mut t, org, &replacement, None)
        .await
        .unwrap();
    assert_eq!(wiped, 3);
    t.rollback().await.unwrap();
    assert_eq!(keys.list_for_org(org).await.unwrap().len(), 3);
    assert!(raw_sealed(&pool, a.id).await.is_some());

    // Committed: three wiped, one new active, no moment without a key.
    let mut t = tx(&store).await;
    SamlSpKeyStore::revoke_all_and_replace_in(&mut t, org, &replacement, None)
        .await
        .unwrap();
    t.commit().await.unwrap();
    let rows = keys.list_for_org(org).await.unwrap();
    assert_eq!(rows.len(), 4);
    assert_eq!(
        rows.iter()
            .filter(|x| x.status == Some(SpKeyStatus::Active))
            .count(),
        1
    );
    for id in [a.id, n.id, r.id] {
        assert_eq!(raw_sealed(&pool, id).await, None);
    }
    assert!(raw_sealed(&pool, replacement.id).await.is_some());
    // Revoking again wipes only what is unrevoked: the replacement, and makes another.
    let again = new_key(org, T1);
    let mut t = tx(&store).await;
    assert_eq!(
        SamlSpKeyStore::revoke_all_and_replace_in(&mut t, org, &again, None)
            .await
            .unwrap(),
        1
    );
    t.commit().await.unwrap();
    drop_org(&pool, org).await;
}
