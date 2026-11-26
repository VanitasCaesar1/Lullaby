//! The key ring, Wave 4 commit K2 (`docs/designs/tokens-developers-wave4.md`, Item 1: "Key ring",
//! "Cross-instance refresh", "Verify", "Unknown-`kid` retry", "No usable signer").
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`. The `signing_keys`
//! table is global, so these tests hold one lock (shared with `signing_keys_tests`) and empty the
//! table first. Rows are seeded with raw SQL, as a rotation (K3) will one day do through the store:
//! insert a sealed row with a given status, bump the epoch, `pg_notify`.

use chrono::{DateTime, Duration, Utc};
use lullaby_common::{Error, SecretBox};
use lullaby_core::key_ring::{KeyRing, RefreshConfig, ReloadOutcome};
use lullaby_core::keys::{boot_signing_keys, BootParams};
use lullaby_core::{JwtService, RsaKeyPair};
use lullaby_storage::audit::AuditEventFilter;
use lullaby_storage::signing_keys::NOTIFY_CHANNEL;
use lullaby_storage::Storage;
use sqlx::PgPool;
use std::sync::Arc;
use std::time::Duration as StdDuration;
use uuid::Uuid;

use crate::signing_keys_tests::{SEED_PEM, TABLE};
use crate::test_support::{test_database_url, test_state, TEST_SECRET_KEYS};
use crate::AppState;

const OTHER_PEM: &str = include_str!("testdata/wave4_other_key.pem");
const THIRD_PEM: &str = include_str!("testdata/wave4_third_key.pem");

fn key(pem: &str) -> Arc<RsaKeyPair> {
    Arc::new(RsaKeyPair::from_pem(pem).expect("fixture key"))
}

struct Seed {
    key: Arc<RsaKeyPair>,
    status: &'static str,
    verify_until: Option<DateTime<Utc>>,
}

fn seed(pem: &str, status: &'static str) -> Seed {
    Seed {
        key: key(pem),
        status,
        verify_until: None,
    }
}

struct Harness {
    pool: PgPool,
    url: String,
    secret_box: Arc<SecretBox>,
}

impl Harness {
    async fn open() -> Option<Self> {
        let url = test_database_url()?;
        let pool = PgPool::connect(&url).await.expect("pool");
        Some(Self {
            pool,
            url,
            secret_box: Arc::new(SecretBox::parse(TEST_SECRET_KEYS).unwrap()),
        })
    }

    /// Replace the table with `rows`, then bump the epoch; `notify` also sends the notification a
    /// store write would send.
    async fn seed(&self, rows: &[Seed], notify: bool) {
        sqlx::query("DELETE FROM signing_keys")
            .execute(&self.pool)
            .await
            .unwrap();
        for r in rows {
            let sealed = r.key.seal(&self.secret_box).unwrap();
            sqlx::query(
                "INSERT INTO signing_keys (kid, status, private_sealed, verify_until) \
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(&r.key.kid)
            .bind(r.status)
            .bind(sealed)
            .bind(r.verify_until)
            .execute(&self.pool)
            .await
            .unwrap();
        }
        self.bump(notify).await;
    }

    async fn bump(&self, notify: bool) {
        let epoch: i64 = sqlx::query_scalar(
            "UPDATE signing_key_epoch SET epoch = epoch + 1 WHERE id RETURNING epoch",
        )
        .fetch_one(&self.pool)
        .await
        .unwrap();
        if notify {
            sqlx::query("SELECT pg_notify($1, $2)")
                .bind(NOTIFY_CHANNEL)
                .bind(epoch.to_string())
                .execute(&self.pool)
                .await
                .unwrap();
        }
    }

    async fn set_status(&self, kid: &str, status: &str, wipe: bool, notify: bool) {
        sqlx::query(
            "UPDATE signing_keys SET status = $2, \
             private_sealed = CASE WHEN $3 THEN NULL ELSE private_sealed END WHERE kid = $1",
        )
        .bind(kid)
        .bind(status)
        .bind(wipe)
        .execute(&self.pool)
        .await
        .unwrap();
        self.bump(notify).await;
    }

    async fn storage(&self) -> Arc<Storage> {
        Arc::new(
            Storage::connect(
                &self.url,
                &lullaby_common::config::DatabaseConfig::default(),
            )
            .await
            .expect("connect")
            .with_secret_box(Arc::clone(&self.secret_box)),
        )
    }

    /// One process: its own storage handle, key ring (loaded through the boot path) and JWT
    /// service. `refresh` starts the listener and the poll, as `main` does.
    async fn instance(&self, refresh: Option<RefreshConfig>) -> Instance {
        let storage = self.storage().await;
        let boot = boot_signing_keys(
            &storage,
            &BootParams {
                seed_env: None,
                key_path: String::new(),
                public_key_path: String::new(),
                public_bind: true,
                production: true,
            },
        )
        .await
        .expect("boot from the seeded table");
        let ring = KeyRing::from_boot(Some(Arc::clone(&storage)), &boot);
        let (stop, stop_rx) = tokio::sync::watch::channel(false);
        let tasks = match refresh {
            Some(cfg) => ring.spawn_refresh(self.url.clone(), cfg, stop_rx),
            None => Vec::new(),
        };
        let mut state = test_state().await;
        state.storage = Arc::clone(&storage);
        state.key_ring = Arc::clone(&ring);
        let mut jwt = service(&state.config.jwt.issuer);
        jwt.set_key_ring(Arc::clone(&ring));
        state.jwt_service = Arc::new(jwt);
        Instance { state, stop, tasks }
    }
}

struct Instance {
    state: AppState,
    stop: tokio::sync::watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Instance {
    async fn stop(self) {
        let _ = self.stop.send(true);
        for t in self.tasks {
            let _ = tokio::time::timeout(StdDuration::from_secs(5), t).await;
        }
    }
}

fn service(issuer: &str) -> JwtService {
    JwtService::with_secret(
        b"test-secret-key-at-least-32-bytes".to_vec(),
        issuer.to_string(),
        900,
        604_800,
        7_776_000,
    )
}

/// A token signed by `signer` alone, as another instance (or the process before a rotation) would
/// have minted it.
fn token_signed_by(issuer: &str, signer: &Arc<RsaKeyPair>) -> String {
    let mut jwt = service(issuer);
    jwt.set_key_ring(KeyRing::new_static(Arc::clone(signer)));
    jwt.create_access_token(Uuid::new_v4(), "ring@example.invalid", None)
        .expect("mint")
}

fn fast() -> RefreshConfig {
    RefreshConfig {
        poll_every: StdDuration::from_millis(150),
        listener: true,
    }
}

fn poll_only() -> RefreshConfig {
    RefreshConfig {
        poll_every: StdDuration::from_millis(150),
        listener: false,
    }
}

async fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    for _ in 0..100 {
        if check() {
            return;
        }
        tokio::time::sleep(StdDuration::from_millis(100)).await;
    }
    panic!("timed out waiting for: {what}");
}

/// A retired key verifies until its `verify_until`, and not a moment after. A token from a key
/// whose window has closed is refused (the row may still be in the table until K3's expiry task).
#[tokio::test(flavor = "multi_thread")]
async fn retired_key_token_verifies_until_verify_until() {
    let Some(h) = Harness::open().await else {
        return;
    };
    let _t = TABLE.lock().await;
    let active = key(SEED_PEM);
    let open_window = Seed {
        verify_until: Some(Utc::now() + Duration::minutes(10)),
        ..seed(OTHER_PEM, "retired")
    };
    let closed_window = Seed {
        verify_until: Some(Utc::now() - Duration::minutes(1)),
        ..seed(THIRD_PEM, "retired")
    };
    h.seed(
        &[
            Seed {
                key: Arc::clone(&active),
                status: "active",
                verify_until: None,
            },
            Seed {
                key: Arc::clone(&open_window.key),
                status: "retired",
                verify_until: open_window.verify_until,
            },
            Seed {
                key: Arc::clone(&closed_window.key),
                status: "retired",
                verify_until: closed_window.verify_until,
            },
        ],
        false,
    )
    .await;
    let inst = h.instance(None).await;
    let state = &inst.state;
    let issuer = &state.config.jwt.issuer;
    let jwt = &state.jwt_service;

    assert!(jwt
        .verify_access_token(&token_signed_by(issuer, &active))
        .is_ok());
    assert!(
        jwt.verify_access_token(&token_signed_by(issuer, &open_window.key))
            .is_ok(),
        "inside the window"
    );
    assert!(
        jwt.verify_access_token(&token_signed_by(issuer, &closed_window.key))
            .is_err(),
        "after verify_until"
    );
    // The JWKS lists the active key first and the retired key still verifying, not the lapsed one.
    let kids: Vec<String> = state
        .key_ring
        .jwks()
        .keys
        .iter()
        .map(|k| k.kid.clone())
        .collect();
    assert_eq!(kids, [active.kid.clone(), open_window.key.kid.clone()]);
    // New tokens are signed by the active key.
    let minted = jwt
        .create_access_token(Uuid::new_v4(), "ring@example.invalid", None)
        .unwrap();
    assert!(header_kid(&minted) == active.kid);
    inst.stop().await;
    h.seed(&[], false).await;
}

fn header_kid(token: &str) -> String {
    let h = jsonwebtoken::decode_header(token).unwrap();
    h.kid.unwrap()
}

/// A reload that cannot read the table, or finds no usable signer while the previous signer's row
/// is intact, keeps the last ring; one whose previous signer was revoked and wiped drops it, minting
/// answers `NoSigner` and the other published keys still verify.
#[tokio::test(flavor = "multi_thread")]
async fn failed_reload_keeps_ring() {
    let Some(h) = Harness::open().await else {
        return;
    };
    let _t = TABLE.lock().await;
    let a = key(SEED_PEM);
    let b = key(OTHER_PEM);
    h.seed(
        &[seed(SEED_PEM, "active"), seed(OTHER_PEM, "pending")],
        false,
    )
    .await;
    let inst = h.instance(None).await;
    let state = &inst.state;
    let issuer = state.config.jwt.issuer.clone();
    let before = state.key_ring.epoch();
    assert_eq!(state.key_ring.snapshot().signer_kid(), Some(a.kid.as_str()));

    // 1. The table cannot be read: a storage handle pointing nowhere.
    let dead = Arc::new(
        Storage::connect_lazy(
            "postgres://nobody@127.0.0.1:1/lullaby_test_nowhere?sslmode=disable",
            &lullaby_common::config::DatabaseConfig {
                acquire_timeout_secs: 1,
                ..Default::default()
            },
        )
        .unwrap()
        .with_secret_box(Arc::clone(&h.secret_box)),
    );
    let live = h.storage().await;
    let boot = boot_signing_keys(
        &live,
        &BootParams {
            seed_env: None,
            key_path: String::new(),
            public_key_path: String::new(),
            public_bind: true,
            production: true,
        },
    )
    .await
    .unwrap();
    let broken = KeyRing::from_boot(Some(dead), &boot);
    assert!(broken.reload().await.is_err());
    assert_eq!(broken.snapshot().signer_kid(), Some(a.kid.as_str()), "kept");

    // 2. The active row is overwritten with a plaintext PEM (a planted row): not a trusted key,
    //    and the previous signer's row still exists: the previous ring is kept.
    sqlx::query("UPDATE signing_keys SET private_sealed = $2 WHERE kid = $1")
        .bind(&a.kid)
        .bind(SEED_PEM)
        .execute(&h.pool)
        .await
        .unwrap();
    h.bump(false).await;
    let out = state.key_ring.reload().await.unwrap();
    assert_eq!(out, ReloadOutcome::KeptPrevious);
    assert_eq!(state.key_ring.snapshot().signer_kid(), Some(a.kid.as_str()));
    assert_eq!(
        state.key_ring.epoch(),
        before,
        "the epoch is not published for a failed reload"
    );
    assert!(state
        .jwt_service
        .create_access_token(Uuid::new_v4(), "ring@example.invalid", None)
        .is_ok());

    // 3. The signer is revoked and wiped: no signer, minting is refused, the pending key verifies.
    h.set_status(&a.kid, "revoked", true, false).await;
    let out = state.key_ring.reload().await.unwrap();
    assert_eq!(out, ReloadOutcome::NoSigner);
    assert!(matches!(
        state
            .jwt_service
            .create_access_token(Uuid::new_v4(), "ring@example.invalid", None),
        Err(Error::NoSigner)
    ));
    assert!(state
        .jwt_service
        .verify_access_token(&token_signed_by(&issuer, &b))
        .is_ok());
    assert!(
        state
            .jwt_service
            .verify_access_token(&token_signed_by(&issuer, &a))
            .is_err(),
        "the revoked key no longer verifies"
    );
    inst.stop().await;
    h.seed(&[], false).await;
}

/// Boot refuses a table with rows and no usable `active` signer on a public bind, and a running
/// ring that meets the same state keeps its last snapshot and writes `SigningKey.NoActiveSigner`
/// (once per hour per instance).
#[tokio::test(flavor = "multi_thread")]
async fn ring_without_active_key_refuses_boot_and_keeps_last_ring() {
    let Some(h) = Harness::open().await else {
        return;
    };
    let _t = TABLE.lock().await;
    let a = key(SEED_PEM);
    h.seed(&[seed(SEED_PEM, "active")], false).await;
    let inst = h.instance(None).await;
    let state = &inst.state;

    // The table now holds only a pending key: nothing active.
    h.set_status(&a.kid, "retired", false, false).await;
    sqlx::query("UPDATE signing_keys SET verify_until = NOW() + INTERVAL '1 hour' WHERE kid = $1")
        .bind(&a.kid)
        .execute(&h.pool)
        .await
        .unwrap();
    let started = Utc::now();
    assert_eq!(
        state.key_ring.reload().await.unwrap(),
        ReloadOutcome::KeptPrevious
    );
    assert_eq!(
        state.key_ring.reload().await.unwrap(),
        ReloadOutcome::KeptPrevious
    );
    assert_eq!(state.key_ring.snapshot().signer_kid(), Some(a.kid.as_str()));

    let events = state
        .storage
        .audit()
        .list_events(&AuditEventFilter {
            key_prefix: Some("SigningKey.NoActiveSigner".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .events;
    let mine = events.iter().filter(|e| e.timestamp >= started).count();
    assert_eq!(mine, 1, "written once, not on every failed reload");

    // A new process boots on the same rows and refuses.
    let fresh = h.storage().await;
    let err = boot_signing_keys(
        &fresh,
        &BootParams {
            seed_env: None,
            key_path: String::new(),
            public_key_path: String::new(),
            public_bind: true,
            production: true,
        },
    )
    .await
    .expect_err("no usable signer on a public bind");
    assert!(err.to_string().contains("signer"), "{err}");
    inst.stop().await;
    h.seed(&[], false).await;
}

/// T24: a flood of tokens with unknown `kid`s costs one reload, not one per token.
#[tokio::test(flavor = "multi_thread")]
async fn unknown_kid_reload_is_rate_limited() {
    let Some(h) = Harness::open().await else {
        return;
    };
    let _t = TABLE.lock().await;
    h.seed(&[seed(SEED_PEM, "active")], false).await;
    let inst = h.instance(None).await;
    let state = inst.state.clone();
    let stranger = key(OTHER_PEM);
    let before = state.key_ring.reload_count();
    // Sign every token first: signing 1000 tokens in a debug build on a loaded machine can take
    // longer than the 5-second reload window, and tasks spawned along the way would then
    // legitimately start a second reload.
    let issuer = state.config.jwt.issuer.clone();
    let tokens: Vec<String> = (0..1000)
        .map(|_| token_signed_by(&issuer, &stranger))
        .collect();
    let mut tasks = Vec::new();
    for token in tokens {
        let state = state.clone();
        tasks.push(tokio::spawn(
            async move { state.verify_bearer(&token).await },
        ));
    }
    for t in tasks {
        assert!(t.await.unwrap().is_err());
    }
    let reloads = state.key_ring.reload_count() - before;
    assert!(reloads <= 1, "{reloads} reloads for 1000 unknown kids");
    assert!(reloads >= 1, "the first unknown kid does reload");
    inst.stop().await;
    h.seed(&[], false).await;
}

/// `verify_bearer` reloads on an unknown `kid` and retries once: a token signed by a key another
/// instance added after this one loaded verifies; a stranger's token is refused after that one reload.
#[tokio::test(flavor = "multi_thread")]
async fn verify_bearer_retries_once_after_reload() {
    let Some(h) = Harness::open().await else {
        return;
    };
    let _t = TABLE.lock().await;
    let a = key(SEED_PEM);
    let b = key(OTHER_PEM);
    h.seed(&[seed(SEED_PEM, "active")], false).await;
    let inst = h.instance(None).await; // no listener, no poll: only the retry can learn about B
    let state = &inst.state;
    let issuer = state.config.jwt.issuer.clone();
    let token_b = token_signed_by(&issuer, &b);
    assert!(matches!(
        state.jwt_service.verify_access_token(&token_b),
        Err(Error::UnknownKid(_))
    ));

    // Another instance rotates: B pending, A still active. No notification reaches this one.
    h.seed(
        &[seed(SEED_PEM, "active"), seed(OTHER_PEM, "pending")],
        false,
    )
    .await;
    assert!(
        state.verify_bearer(&token_b).await.is_ok(),
        "reload, then retry"
    );
    assert!(state
        .verify_bearer(&token_signed_by(&issuer, &a))
        .await
        .is_ok());
    inst.stop().await;
    h.seed(&[], false).await;
}

/// Two instances on one database: after a change commits, the other converges, with the listener
/// (within the notification delay) and with it off (within the poll interval).
async fn converge(listener: bool) {
    let Some(h) = Harness::open().await else {
        return;
    };
    let _t = TABLE.lock().await;
    let a = key(SEED_PEM);
    let b = key(OTHER_PEM);
    h.seed(&[seed(SEED_PEM, "active")], false).await;
    let cfg = if listener { fast() } else { poll_only() };
    // Make the poll slow enough in the listener case that only a notification can explain a
    // quick convergence.
    let cfg = if listener {
        RefreshConfig {
            poll_every: StdDuration::from_secs(600),
            ..cfg
        }
    } else {
        cfg
    };
    let x = h.instance(Some(cfg.clone())).await;
    let y = h.instance(Some(cfg)).await;
    let issuer = x.state.config.jwt.issuer.clone();
    let token_a = token_signed_by(&issuer, &a);
    assert!(y.state.jwt_service.verify_access_token(&token_a).is_ok());
    let epoch = y.state.key_ring.epoch();
    // Give the listener a moment to be subscribed before the change.
    tokio::time::sleep(StdDuration::from_millis(500)).await;

    // The seeded change: A is revoked and wiped, B becomes the active key.
    sqlx::query("DELETE FROM signing_keys")
        .execute(&h.pool)
        .await
        .unwrap();
    let sealed_b = b.seal(&h.secret_box).unwrap();
    sqlx::query("INSERT INTO signing_keys (kid, status, private_sealed) VALUES ($1, 'active', $2)")
        .bind(&b.kid)
        .bind(sealed_b)
        .execute(&h.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO signing_keys (kid, status, private_sealed, revoked_at) VALUES ($1, 'revoked', NULL, NOW())")
        .bind(&a.kid)
        .execute(&h.pool)
        .await
        .unwrap();
    h.bump(true).await;

    // The other instance refuses the revoked key's tokens and accepts the new key's, unprompted
    // (it verifies through the synchronous call: no unknown-kid retry helps it).
    let token_b = token_signed_by(&issuer, &b);
    let jwt = Arc::clone(&y.state.jwt_service);
    eventually("the other instance trusts the new key", || {
        jwt.verify_access_token(&token_b).is_ok()
    })
    .await;
    assert!(
        jwt.verify_access_token(&token_a).is_err(),
        "the revoked key is refused once the new key is trusted"
    );
    assert!(y.state.key_ring.epoch() > epoch);
    assert_eq!(
        y.state.key_ring.snapshot().signer_kid(),
        Some(b.kid.as_str())
    );
    x.stop().await;
    y.stop().await;
    h.seed(&[], false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_instances_converge_after_epoch_bump() {
    converge(false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn new_kid_token_verifies_on_other_instance() {
    converge(true).await;
}
