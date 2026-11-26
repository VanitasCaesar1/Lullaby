//! Signing-key lifecycle, Wave 4 commit K3 (`docs/designs/tokens-developers-wave4.md`, Item 1:
//! "Promotion", "State changes", audit keys): the boot import is audited once, the promotion run
//! activates a due key, retires the old signer, expires what has run out, audits each step and
//! reloads the instance's own ring. The storage rules (locks, typed errors) are in
//! `crates/storage/tests/signing_keys.rs`.
//!
//! DB-backed: each test returns at once without `TREATO_TEST_DATABASE_URL`. The table is global,
//! so tests hold the lock shared with `signing_keys_tests` and empty it first.

use sqlx::PgPool;
use std::sync::Arc;
use std::time::Duration;
use treato_auth_core::key_lifecycle::{retire_window, run_once};
use treato_auth_core::key_ring::KeyRing;
use treato_auth_core::keys::{boot_signing_keys, BootParams};
use treato_auth_core::RsaKeyPair;
use treato_common::audit::StoredAuditEvent;
use treato_common::SecretBox;
use treato_storage::audit::AuditEventFilter;
use treato_storage::signing_keys::{KeyStatus, NewKey};
use treato_storage::Storage;

use crate::signing_keys_tests::{SEED_KID, SEED_PEM, TABLE};
use crate::test_support::{test_database_url, TEST_SECRET_KEYS};

const OTHER_PEM: &str = include_str!("testdata/wave4_other_key.pem");

#[test]
fn retire_window_is_the_longest_token_life_plus_fifteen_minutes() {
    // Access 900 s, impersonation 900 s: 15 + 15 minutes.
    assert_eq!(retire_window(900, 900), Duration::from_secs(1800));
    // A longer access TTL or impersonation TTL wins.
    assert_eq!(retire_window(3600, 900), Duration::from_secs(3600 + 900));
    assert_eq!(retire_window(900, 7200), Duration::from_secs(7200 + 900));
    // Short lives get a short window: the longest life plus the margin, no floor.
    assert_eq!(retire_window(60, 60), Duration::from_secs(60 + 900));
}

struct Db {
    storage: Arc<Storage>,
    pool: PgPool,
}

impl Db {
    async fn open() -> Option<Self> {
        let url = test_database_url()?;
        let storage = Storage::connect(&url, &treato_common::config::DatabaseConfig::default())
            .await
            .expect("connect")
            .with_secret_box(Arc::new(SecretBox::parse(TEST_SECRET_KEYS).unwrap()));
        let pool = PgPool::connect(&url).await.expect("pool");
        sqlx::query("DELETE FROM signing_keys")
            .execute(&pool)
            .await
            .unwrap();
        Some(Self {
            storage: Arc::new(storage),
            pool,
        })
    }

    async fn events(
        &self,
        kid: &str,
        since: chrono::DateTime<chrono::Utc>,
    ) -> Vec<StoredAuditEvent> {
        let mut events = self
            .storage
            .audit()
            .list_events(&AuditEventFilter {
                key_prefix: Some("SigningKey.".into()),
                target_id: Some(kid.to_string()),
                since: Some(since),
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap()
            .events;
        events.sort_by_key(|e| e.timestamp);
        events
    }
}

fn boot_params() -> BootParams {
    BootParams {
        seed_env: Some(SEED_PEM.to_string()),
        key_path: String::new(),
        public_key_path: String::new(),
        public_bind: true,
        production: true,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn boot_import_is_audited_once() {
    let _t = TABLE.lock().await;
    let Some(db) = Db::open().await else { return };
    let started = chrono::Utc::now();
    // Two instances boot at once; one imports, the other reads the table.
    let params = boot_params();
    let (a, b) = tokio::join!(
        boot_signing_keys(&db.storage, &params),
        boot_signing_keys(&db.storage, &params)
    );
    a.unwrap();
    b.unwrap();
    let events = db.events(SEED_KID, started).await;
    assert_eq!(events.len(), 1, "{events:?}");
    let e = &events[0];
    assert_eq!(e.key, "SigningKey.Created");
    assert_eq!(e.actor.as_ref().unwrap().id, "signing-keys");
    let meta = e.metadata.as_ref().unwrap();
    assert_eq!(meta["source"], "boot");
    assert_eq!(meta["status"], "active");
    let text = serde_json::to_string(e).unwrap();
    assert!(
        !text.contains("PRIVATE KEY") && !text.contains("v1."),
        "no key material"
    );

    // A boot on a table that has rows imports nothing and audits nothing.
    boot_signing_keys(&db.storage, &params).await.unwrap();
    assert_eq!(db.events(SEED_KID, started).await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn promotion_run_activates_retires_audits_and_reloads_the_ring() {
    let _t = TABLE.lock().await;
    let Some(db) = Db::open().await else { return };
    let boot = boot_signing_keys(&db.storage, &boot_params())
        .await
        .unwrap();
    let ring = KeyRing::from_boot(Some(Arc::clone(&db.storage)), &boot);
    assert_eq!(ring.snapshot().signer_kid(), Some(SEED_KID));

    // Nothing pending: a run changes nothing and audits nothing.
    let started = chrono::Utc::now();
    let report = run_once(&db.storage, Some(&ring), Duration::from_secs(1800))
        .await
        .unwrap();
    assert_eq!(report.activated, None);
    assert!(report.expired.is_empty());
    assert!(db.events(SEED_KID, started).await.is_empty());

    // A due pending key (a rotation whose wait is over).
    let next = RsaKeyPair::from_pem(OTHER_PEM).unwrap();
    db.storage
        .signing_keys()
        .rotate(
            &NewKey {
                kid: next.kid.clone(),
                private_sealed: next.seal(db.storage.secret_box()).unwrap(),
            },
            None,
            Duration::ZERO,
        )
        .await
        .unwrap();
    let report = run_once(&db.storage, Some(&ring), Duration::from_secs(1800))
        .await
        .unwrap();
    assert_eq!(report.activated.as_deref(), Some(next.kid.as_str()));
    assert_eq!(report.retired.as_deref(), Some(SEED_KID));
    // The instance's own ring follows at once (no waiting for the poll).
    assert_eq!(ring.snapshot().signer_kid(), Some(next.kid.as_str()));
    assert!(
        ring.snapshot().kids().contains(&SEED_KID),
        "the retired key still verifies"
    );

    let activated = db.events(&next.kid, started).await;
    assert_eq!(activated.len(), 1);
    assert_eq!(activated[0].key, "SigningKey.Activated");
    assert_eq!(activated[0].metadata.as_ref().unwrap()["via"], "promotion");
    let retired = db.events(SEED_KID, started).await;
    assert_eq!(retired.len(), 1);
    assert_eq!(retired[0].key, "SigningKey.Retired");
    assert!(retired[0].metadata.as_ref().unwrap()["verify_until"].is_string());

    // Once the retired key's window has passed, a run expires it and wipes the private half.
    sqlx::query(
        "UPDATE signing_keys SET verify_until = NOW() - INTERVAL '1 second' WHERE kid = $1",
    )
    .bind(SEED_KID)
    .execute(&db.pool)
    .await
    .unwrap();
    let report = run_once(&db.storage, Some(&ring), Duration::from_secs(1800))
        .await
        .unwrap();
    assert_eq!(report.expired, vec![SEED_KID.to_string()]);
    let rows = db.storage.signing_keys().list().await.unwrap();
    let old = rows.iter().find(|r| r.kid == SEED_KID).unwrap();
    assert_eq!(old.status, Some(KeyStatus::Expired));
    assert!(old.private_sealed.is_none());
    assert!(!ring.snapshot().kids().contains(&SEED_KID));
}
