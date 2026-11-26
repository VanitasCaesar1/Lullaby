//! DB-backed tests for the signing key store (Wave 4, K1; migration 078): the boot import inserts
//! exactly one key when several instances race, bumps the epoch once, and notifies.
//!
//! Skipped (each test returns at once) unless `LULLABY_TEST_DATABASE_URL` points at a database whose
//! name starts with `lullaby_test_`; with `LULLABY_REQUIRE_DB=1` a missing database fails. The table
//! is global, so these tests hold one lock and empty it first.

mod support;

use lullaby_storage::signing_keys::{KeyStatus, NOTIFY_CHANNEL};
use lullaby_storage::Storage;
use sqlx::postgres::PgListener;
use sqlx::PgPool;
use std::sync::Arc;
use std::time::Duration;

static TABLE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn connect() -> Option<(Arc<Storage>, PgPool)> {
    let url = support::test_url()?;
    let storage = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let pool = PgPool::connect(&url).await.unwrap();
    sqlx::query("DELETE FROM signing_keys")
        .execute(&pool)
        .await
        .unwrap();
    Some((Arc::new(storage), pool))
}

const KID_A: &str = "0123456789abcdef";
const KID_B: &str = "fedcba9876543210";

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_imports_insert_exactly_one_row_and_bump_the_epoch_once() {
    let _t = TABLE.lock().await;
    let Some((storage, pool)) = connect().await else {
        return;
    };
    let before = storage.signing_keys().epoch().await.unwrap();
    let mut tasks = Vec::new();
    for i in 0..6 {
        let storage = Arc::clone(&storage);
        // Two different kids race, as two instances with different env keys would.
        let kid = if i % 2 == 0 { KID_A } else { KID_B };
        tasks.push(tokio::spawn(async move {
            storage
                .signing_keys()
                .import_if_empty(kid, "v1.sealed.for.test")
                .await
                .unwrap()
        }));
    }
    let mut inserted = 0;
    for t in tasks {
        inserted += usize::from(t.await.unwrap());
    }
    assert_eq!(inserted, 1, "exactly one import wins");
    let rows = storage.signing_keys().list().await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, Some(KeyStatus::Active));
    assert!(rows[0].activated_at.is_some());
    assert_eq!(storage.signing_keys().epoch().await.unwrap(), before + 1);
    sqlx::query("DELETE FROM signing_keys")
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn import_notifies_on_commit_and_never_when_the_table_has_rows() {
    let _t = TABLE.lock().await;
    let Some((storage, pool)) = connect().await else {
        return;
    };
    let url = support::test_url().unwrap();
    let mut listener = PgListener::connect(&url).await.unwrap();
    listener.listen(NOTIFY_CHANNEL).await.unwrap();

    assert!(storage
        .signing_keys()
        .import_if_empty(KID_A, "v1.sealed.for.test")
        .await
        .unwrap());
    let note = tokio::time::timeout(Duration::from_secs(5), listener.recv())
        .await
        .expect("a notification after the commit")
        .unwrap();
    let epoch = storage.signing_keys().epoch().await.unwrap();
    assert_eq!(note.payload(), epoch.to_string());

    // A second import is refused and sends nothing.
    assert!(!storage
        .signing_keys()
        .import_if_empty(KID_B, "v1.sealed.for.test")
        .await
        .unwrap());
    assert!(
        tokio::time::timeout(Duration::from_millis(500), listener.recv())
            .await
            .is_err(),
        "no notification for a refused import"
    );
    assert_eq!(storage.signing_keys().epoch().await.unwrap(), epoch);
    sqlx::query("DELETE FROM signing_keys")
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_replacement_goes_in_only_when_no_key_is_active() {
    let _t = TABLE.lock().await;
    let Some((storage, pool)) = connect().await else {
        return;
    };
    // A retired row only: a new active key may be inserted.
    sqlx::query(
        "INSERT INTO signing_keys (kid, status, private_sealed) VALUES ($1, 'retired', NULL)",
    )
    .bind(KID_A)
    .execute(&pool)
    .await
    .unwrap();
    assert!(!storage
        .signing_keys()
        .import_if_empty(KID_B, "v1.x.y.z")
        .await
        .unwrap());
    assert!(storage
        .signing_keys()
        .insert_active_if_none(KID_B, "v1.x.y.z")
        .await
        .unwrap());
    // An active row exists now (even an unusable one): the unique index and the guard refuse.
    assert!(!storage
        .signing_keys()
        .insert_active_if_none("1111111111111111", "v1.x.y.z")
        .await
        .unwrap());
    let rows = storage.signing_keys().list().await.unwrap();
    assert_eq!(rows[0].kid, KID_B, "the active key sorts first");
    assert_eq!(rows.len(), 2);
    // The debug form of a row never carries the sealed column.
    assert!(!format!("{:?}", rows[0]).contains("v1.x.y.z"));
    sqlx::query("DELETE FROM signing_keys")
        .execute(&pool)
        .await
        .unwrap();
}

// ---- K3: rotation states (rotate, promote_due, expire_due, revoke) ----

use lullaby_storage::signing_keys::{NewKey, RevokeError, RevokeRequest, RotateError};

const KID_C: &str = "aaaaaaaaaaaaaaaa";
const SEALED: &str = "v1.sealed.for.test";
const HOUR: Duration = Duration::from_secs(3600);

fn new_key(kid: &str) -> NewKey {
    NewKey {
        kid: kid.to_string(),
        private_sealed: SEALED.to_string(),
    }
}

async fn wipe(pool: &PgPool) {
    sqlx::query("DELETE FROM signing_keys")
        .execute(pool)
        .await
        .unwrap();
}

async fn status_of(storage: &Storage, kid: &str) -> Option<(Option<KeyStatus>, bool)> {
    storage
        .signing_keys()
        .list()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.kid == kid)
        .map(|r| (r.status, r.private_sealed.is_some()))
}

/// An active key `kid` and nothing else.
async fn with_active(storage: &Storage, kid: &str) {
    assert!(storage
        .signing_keys()
        .import_if_empty(kid, SEALED)
        .await
        .unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn promote_refuses_before_activate_at() {
    let _t = TABLE.lock().await;
    let Some((storage, pool)) = connect().await else {
        return;
    };
    with_active(&storage, KID_A).await;
    let store = storage.signing_keys();
    store
        .rotate(&new_key(KID_B), None, Duration::from_secs(1800))
        .await
        .unwrap();
    let rows = store.list().await.unwrap();
    let pending = rows.iter().find(|r| r.kid == KID_B).unwrap();
    assert_eq!(pending.status, Some(KeyStatus::Pending));
    assert!(pending.activate_at.unwrap() > chrono::Utc::now() + chrono::Duration::minutes(29));

    let epoch = store.epoch().await.unwrap();
    assert_eq!(store.promote_due(HOUR).await.unwrap(), None);
    assert_eq!(
        store.epoch().await.unwrap(),
        epoch,
        "a no-op changes no epoch"
    );
    assert_eq!(
        status_of(&storage, KID_A).await.unwrap().0,
        Some(KeyStatus::Active)
    );
    assert_eq!(
        status_of(&storage, KID_B).await.unwrap().0,
        Some(KeyStatus::Pending)
    );
    wipe(&pool).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn promote_swaps_active_and_pending_and_sets_the_verification_window() {
    let _t = TABLE.lock().await;
    let Some((storage, pool)) = connect().await else {
        return;
    };
    with_active(&storage, KID_A).await;
    let store = storage.signing_keys();
    store
        .rotate(&new_key(KID_B), None, Duration::ZERO)
        .await
        .unwrap();
    let mut listener = PgListener::connect(&support::test_url().unwrap())
        .await
        .unwrap();
    listener.listen(NOTIFY_CHANNEL).await.unwrap();
    let epoch = store.epoch().await.unwrap();

    let promoted = store.promote_due(HOUR).await.unwrap().expect("a due key");
    assert_eq!(promoted.activated, KID_B);
    assert_eq!(promoted.retired.as_deref(), Some(KID_A));
    assert_eq!(store.epoch().await.unwrap(), epoch + 1);
    tokio::time::timeout(Duration::from_secs(5), listener.recv())
        .await
        .expect("a notification after the promotion")
        .unwrap();

    let rows = store.list().await.unwrap();
    assert_eq!(rows[0].kid, KID_B);
    assert_eq!(rows[0].status, Some(KeyStatus::Active));
    assert!(rows[0].activated_at.is_some());
    let old = &rows[1];
    assert_eq!(
        (old.kid.as_str(), old.status),
        (KID_A, Some(KeyStatus::Retired))
    );
    assert!(old.retired_at.is_some());
    let until = old.verify_until.unwrap();
    assert!(until > chrono::Utc::now() + chrono::Duration::minutes(59));
    assert!(
        old.private_sealed.is_some(),
        "still verifies until verify_until"
    );
    wipe(&pool).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_promoters_flip_once() {
    let _t = TABLE.lock().await;
    let Some((storage, pool)) = connect().await else {
        return;
    };
    with_active(&storage, KID_A).await;
    let store = storage.signing_keys();
    store
        .rotate(&new_key(KID_B), None, Duration::ZERO)
        .await
        .unwrap();

    // The second promoter runs after the first has committed: nothing is due, so the key the
    // first activated is not retired.
    assert!(store.promote_due(HOUR).await.unwrap().is_some());
    assert_eq!(store.promote_due(HOUR).await.unwrap(), None);
    assert_eq!(
        status_of(&storage, KID_B).await.unwrap().0,
        Some(KeyStatus::Active)
    );
    assert_eq!(
        status_of(&storage, KID_A).await.unwrap().0,
        Some(KeyStatus::Retired)
    );
    wipe(&pool).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_promoters_at_once_flip_once() {
    let _t = TABLE.lock().await;
    let Some((storage, pool)) = connect().await else {
        return;
    };
    with_active(&storage, KID_A).await;
    let store = storage.signing_keys();
    store
        .rotate(&new_key(KID_B), None, Duration::ZERO)
        .await
        .unwrap();
    let epoch = store.epoch().await.unwrap();

    let mut tasks = Vec::new();
    let barrier = Arc::new(tokio::sync::Barrier::new(4));
    for _ in 0..4 {
        let storage = Arc::clone(&storage);
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            storage.signing_keys().promote_due(HOUR).await.unwrap()
        }));
    }
    let mut flips = 0;
    for t in tasks {
        flips += usize::from(t.await.unwrap().is_some());
    }
    assert_eq!(flips, 1, "exactly one promoter flips");
    assert_eq!(store.epoch().await.unwrap(), epoch + 1);
    assert_eq!(
        status_of(&storage, KID_B).await.unwrap().0,
        Some(KeyStatus::Active)
    );
    assert_eq!(
        status_of(&storage, KID_A).await.unwrap().0,
        Some(KeyStatus::Retired)
    );
    wipe(&pool).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rotate_while_pending_is_in_progress_error() {
    let _t = TABLE.lock().await;
    let Some((storage, pool)) = connect().await else {
        return;
    };
    with_active(&storage, KID_A).await;
    let store = storage.signing_keys();
    store.rotate(&new_key(KID_B), None, HOUR).await.unwrap();
    let epoch = store.epoch().await.unwrap();
    let err = store.rotate(&new_key(KID_C), None, HOUR).await.unwrap_err();
    assert!(matches!(err, RotateError::InProgress), "{err:?}");
    assert_eq!(
        status_of(&storage, KID_C).await,
        None,
        "nothing was inserted"
    );
    assert_eq!(store.epoch().await.unwrap(), epoch);

    // Two rotations at once: one wins, the other is InProgress.
    store
        .revoke(&RevokeRequest::new(KID_B, "test"))
        .await
        .unwrap();
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let mut tasks = Vec::new();
    for kid in [KID_B, KID_C] {
        let storage = Arc::clone(&storage);
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            storage
                .signing_keys()
                .rotate(&new_key(kid), None, HOUR)
                .await
        }));
    }
    let mut ok = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(()) => ok += 1,
            Err(RotateError::InProgress) | Err(RotateError::KeyExists) => {}
            Err(other) => panic!("{other:?}"),
        }
    }
    assert_eq!(ok, 1);
    wipe(&pool).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rotate_refuses_an_unsealed_value() {
    let _t = TABLE.lock().await;
    let Some((storage, pool)) = connect().await else {
        return;
    };
    with_active(&storage, KID_A).await;
    let bad = NewKey {
        kid: KID_B.to_string(),
        private_sealed: "-----BEGIN PRIVATE KEY-----".to_string(),
    };
    let err = storage
        .signing_keys()
        .rotate(&bad, None, HOUR)
        .await
        .unwrap_err();
    assert!(matches!(err, RotateError::Storage(_)), "{err:?}");
    assert_eq!(status_of(&storage, KID_B).await, None);
    wipe(&pool).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_replace_activates_pending_key() {
    let _t = TABLE.lock().await;
    let Some((storage, pool)) = connect().await else {
        return;
    };
    with_active(&storage, KID_A).await;
    let store = storage.signing_keys();
    store.rotate(&new_key(KID_B), None, HOUR).await.unwrap();

    let out = store
        .revoke(&RevokeRequest {
            replace: true,
            ..RevokeRequest::new(KID_A, "leaked")
        })
        .await
        .unwrap();
    assert_eq!(out.revoked, KID_A);
    assert_eq!(out.activated.as_deref(), Some(KID_B));
    assert!(
        !out.replacement_inserted,
        "the published pending key was used"
    );
    assert_eq!(
        status_of(&storage, KID_A).await,
        Some((Some(KeyStatus::Revoked), false))
    );
    let (status, sealed) = status_of(&storage, KID_B).await.unwrap();
    assert_eq!((status, sealed), (Some(KeyStatus::Active), true));
    let rows = store.list().await.unwrap();
    let revoked = rows.iter().find(|r| r.kid == KID_A).unwrap();
    assert_eq!(revoked.revoked_reason.as_deref(), Some("leaked"));
    assert!(revoked.revoked_at.is_some());
    wipe(&pool).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_replace_inserts_the_replacement_when_nothing_is_pending() {
    let _t = TABLE.lock().await;
    let Some((storage, pool)) = connect().await else {
        return;
    };
    with_active(&storage, KID_A).await;
    let store = storage.signing_keys();

    // Nothing pending and no replacement supplied: refused, nothing changed.
    let epoch = store.epoch().await.unwrap();
    let err = store
        .revoke(&RevokeRequest {
            replace: true,
            ..RevokeRequest::new(KID_A, "leaked")
        })
        .await
        .unwrap_err();
    assert!(matches!(err, RevokeError::ReplacementMissing), "{err:?}");
    assert_eq!(
        status_of(&storage, KID_A).await.unwrap().0,
        Some(KeyStatus::Active)
    );
    assert_eq!(store.epoch().await.unwrap(), epoch);

    let replacement = new_key(KID_C);
    let actor = uuid::Uuid::new_v4();
    let out = store
        .revoke(&RevokeRequest {
            replace: true,
            replacement: Some(&replacement),
            actor: Some(actor),
            ..RevokeRequest::new(KID_A, "leaked")
        })
        .await
        .unwrap();
    assert!(out.replacement_inserted);
    assert_eq!(out.activated.as_deref(), Some(KID_C));
    assert_eq!(store.epoch().await.unwrap(), epoch + 1);
    let rows = store.list().await.unwrap();
    assert_eq!(rows[0].kid, KID_C);
    assert_eq!(rows[0].status, Some(KeyStatus::Active));
    assert_eq!(rows[0].created_by, Some(actor));
    wipe(&pool).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_only_active_without_replace_is_error() {
    let _t = TABLE.lock().await;
    let Some((storage, pool)) = connect().await else {
        return;
    };
    with_active(&storage, KID_A).await;
    let store = storage.signing_keys();
    let epoch = store.epoch().await.unwrap();
    let err = store
        .revoke(&RevokeRequest::new(KID_A, "x"))
        .await
        .unwrap_err();
    assert!(matches!(err, RevokeError::LastActiveKey), "{err:?}");
    // A pending key does not change that: it does not sign yet.
    store.rotate(&new_key(KID_B), None, HOUR).await.unwrap();
    let err = store
        .revoke(&RevokeRequest::new(KID_A, "x"))
        .await
        .unwrap_err();
    assert!(matches!(err, RevokeError::LastActiveKey), "{err:?}");
    assert_eq!(
        status_of(&storage, KID_A).await,
        Some((Some(KeyStatus::Active), true))
    );
    assert_eq!(
        store.epoch().await.unwrap(),
        epoch + 1,
        "only the rotate counted"
    );
    wipe(&pool).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_wipes_private_half() {
    let _t = TABLE.lock().await;
    let Some((storage, pool)) = connect().await else {
        return;
    };
    with_active(&storage, KID_A).await;
    let store = storage.signing_keys();
    store
        .rotate(&new_key(KID_B), None, Duration::ZERO)
        .await
        .unwrap();
    store.promote_due(HOUR).await.unwrap().unwrap();
    // KID_A is retired, KID_B active; add a pending key and revoke each state in turn.
    store.rotate(&new_key(KID_C), None, HOUR).await.unwrap();
    for kid in [KID_A, KID_C] {
        let mut listener = PgListener::connect(&support::test_url().unwrap())
            .await
            .unwrap();
        listener.listen(NOTIFY_CHANNEL).await.unwrap();
        let out = store
            .revoke(&RevokeRequest::new(kid, "compromised"))
            .await
            .unwrap();
        assert_eq!(out.revoked, kid);
        assert_eq!(out.activated, None);
        assert_eq!(
            status_of(&storage, kid).await,
            Some((Some(KeyStatus::Revoked), false))
        );
        tokio::time::timeout(Duration::from_secs(5), listener.recv())
            .await
            .expect("a notification after the revoke")
            .unwrap();
    }
    // The raw column is NULL, not just hidden by the store.
    let left: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM signing_keys WHERE status = 'revoked' AND private_sealed IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(left, 0);
    // Revoking again, or an unknown kid, is a typed refusal that changes nothing.
    let epoch = store.epoch().await.unwrap();
    let err = store
        .revoke(&RevokeRequest::new(KID_A, "again"))
        .await
        .unwrap_err();
    assert!(matches!(err, RevokeError::NotRevocable), "{err:?}");
    let err = store
        .revoke(&RevokeRequest::new("1111111111111111", "x"))
        .await
        .unwrap_err();
    assert!(matches!(err, RevokeError::NotFound), "{err:?}");
    assert_eq!(store.epoch().await.unwrap(), epoch);
    wipe(&pool).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn expire_wipes_private_sealed() {
    let _t = TABLE.lock().await;
    let Some((storage, pool)) = connect().await else {
        return;
    };
    with_active(&storage, KID_A).await;
    let store = storage.signing_keys();
    store
        .rotate(&new_key(KID_B), None, Duration::ZERO)
        .await
        .unwrap();
    // A zero window: the retired key's verify_until is already past.
    store.promote_due(Duration::ZERO).await.unwrap().unwrap();
    // A second retired key still inside its window must stay.
    sqlx::query(
        "INSERT INTO signing_keys (kid, status, private_sealed, retired_at, verify_until) \
         VALUES ($1, 'retired', $2, NOW(), NOW() + INTERVAL '1 hour')",
    )
    .bind(KID_C)
    .bind(SEALED)
    .execute(&pool)
    .await
    .unwrap();

    let epoch = store.epoch().await.unwrap();
    let expired = store.expire_due().await.unwrap();
    assert_eq!(expired, vec![KID_A.to_string()]);
    assert_eq!(
        status_of(&storage, KID_A).await,
        Some((Some(KeyStatus::Expired), false))
    );
    assert_eq!(
        status_of(&storage, KID_C).await,
        Some((Some(KeyStatus::Retired), true))
    );
    assert_eq!(
        status_of(&storage, KID_B).await,
        Some((Some(KeyStatus::Active), true))
    );
    assert_eq!(store.epoch().await.unwrap(), epoch + 1);
    // Nothing left to expire: no change, no epoch bump.
    assert!(store.expire_due().await.unwrap().is_empty());
    assert_eq!(store.epoch().await.unwrap(), epoch + 1);
    wipe(&pool).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_planted_unsealed_pending_row_is_never_promoted() {
    let _t = TABLE.lock().await;
    let Some((storage, pool)) = connect().await else {
        return;
    };
    with_active(&storage, KID_A).await;
    for planted in [Some("-----BEGIN PRIVATE KEY-----"), None] {
        sqlx::query(
            "INSERT INTO signing_keys (kid, status, private_sealed, activate_at) \
             VALUES ($1, 'pending', $2, NOW())",
        )
        .bind(KID_B)
        .bind(planted)
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            storage.signing_keys().promote_due(HOUR).await.unwrap(),
            None
        );
        assert_eq!(
            status_of(&storage, KID_A).await.unwrap().0,
            Some(KeyStatus::Active)
        );
        sqlx::query("DELETE FROM signing_keys WHERE kid = $1")
            .bind(KID_B)
            .execute(&pool)
            .await
            .unwrap();
    }
    wipe(&pool).await;
}
