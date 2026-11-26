//! Signing keys in the database, Wave 4 commit K1 (`docs/src/guides/developer-guide.md`,
//! Item 1).
//!
//! The ‡ tests are characterization tests: they pin what the service does today with the key it
//! boots with, so replacing the hand-written decoders and moving the key into a table cannot
//! change its `kid` (verifiers cache the JWKS by `kid`). They go through
//! surfaces that exist before and after the commit: the committed fixture PEM and
//! `RsaKeyPair::from_pem`.

use axum::http::{Method, StatusCode};
use base64::Engine;
use lullaby_common::SecretBox;
use lullaby_core::keys::{boot_signing_keys, resolve_seed, BootParams, BootSource};
use lullaby_core::RsaKeyPair;
use lullaby_storage::secrets::aad_signing_key;
use lullaby_storage::signing_keys::KeyStatus;
use lullaby_storage::Storage;
use sqlx::PgPool;
use std::sync::Arc;

use crate::test_support::{app_for, request, test_database_url, test_state, TEST_SECRET_KEYS};

/// A test-only RSA key (2048-bit PKCS#8), never used anywhere else.
pub(crate) const SEED_PEM: &str = include_str!("testdata/wave4_seed_key.pem");

/// The `kid` of [`SEED_PEM`], written down from a run of `RsaKeyPair::from_pem` on the parent
/// commit `aab2f88` + V1 (before K1 touched `keys.rs`), and checked independently with
/// `openssl rsa -modulus | sha256 | first 8 bytes`.
pub(crate) const SEED_KID: &str = "cef5802eda51f8ff";

/// 76 columns, as `base64` (the tool) and most PEM wrappers print it.
fn wrap_76(text: &str) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(text);
    encoded
        .as_bytes()
        .chunks(76)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
}

/// ‡ The fixture PEM, raw, gives the recorded `kid` (checked on the parent commit through
/// `RsaKeyPair::from_pem`, the JWKS route and `state.rsa_key`); imported into an empty table and
/// served from it, the JWKS carries the same `kid`.
#[tokio::test(flavor = "multi_thread")]
async fn jwks_kid_is_unchanged_after_import() {
    assert_eq!(
        RsaKeyPair::from_pem(SEED_PEM).expect("fixture parses").kid,
        SEED_KID
    );
    let Some(db) = Db::open().await else { return };
    let _t = TABLE.lock().await;
    db.wipe().await;
    let boot = boot_signing_keys(&db.storage, &params(Some(SEED_PEM), true, false))
        .await
        .expect("boot");
    assert!(
        matches!(boot.source, BootSource::Imported(_)),
        "{:?}",
        boot.source
    );
    let mut state = test_state().await;
    state.key_ring = lullaby_core::KeyRing::from_boot(Some(Arc::clone(&db.storage)), &boot);
    let app = app_for(state).await;
    let res = request(&app, Method::GET, "/.well-known/jwks.json").await;
    assert_eq!(res.status, StatusCode::OK);
    let keys = res.json()["keys"].clone();
    assert_eq!(keys.as_array().unwrap().len(), 1, "{keys}");
    assert_eq!(keys[0]["kid"], SEED_KID);
    assert_eq!(keys[0]["alg"], "RS256");
    // Boot again (a restart): same key from the table, still one row.
    let again = boot_signing_keys(&db.storage, &params(Some(SEED_PEM), true, false))
        .await
        .expect("second boot");
    assert_eq!(again.signer.kid, SEED_KID);
    assert!(
        matches!(again.source, BootSource::Database),
        "{:?}",
        again.source
    );
    assert_eq!(db.storage.signing_keys().count().await.unwrap(), 1);
    db.wipe().await;
}

/// ‡ The same key as base64 of the PEM (what some hosting platforms' env vars carry), wrapped at 76 columns,
/// unwrapped, padded, unpadded, with a trailing newline and with CRLF line ends, gives the same
/// `kid`.
#[test]
fn wrapped_base64_pem_gives_same_kid() {
    let engine = base64::engine::general_purpose::STANDARD;
    let wrapped = wrap_76(SEED_PEM);
    assert!(wrapped.contains('\n'));
    let flat = engine.encode(SEED_PEM);
    let unpadded = flat.trim_end_matches('=').to_string();
    let variants = [
        wrapped.clone(),
        format!("{wrapped}\n"),
        wrapped.replace('\n', "\r\n"),
        flat,
        unpadded,
        format!("  {wrapped}  "),
    ];
    for (i, v) in variants.iter().enumerate() {
        let key = RsaKeyPair::from_pem(v).unwrap_or_else(|e| panic!("variant {i}: {e}"));
        assert_eq!(key.kid, SEED_KID, "variant {i}");
    }
    // Raw PEM with the NUL bytes some hosting platforms inject into multiline variables.
    let nul = SEED_PEM.replace('\n', "\0\n");
    assert_eq!(RsaKeyPair::from_pem(&nul).unwrap().kid, SEED_KID);
}

// ---- the table: import, precedence, trust ----

/// The table is global: tests that use it take this lock and empty it first.
pub(crate) static TABLE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const OTHER_PEM: &str = include_str!("testdata/wave4_other_key.pem");

struct Db {
    storage: Arc<Storage>,
    pool: PgPool,
    url: String,
}

impl Db {
    async fn open() -> Option<Self> {
        Self::open_with(Arc::new(SecretBox::parse(TEST_SECRET_KEYS).unwrap())).await
    }

    async fn open_with(secret_box: Arc<SecretBox>) -> Option<Self> {
        let url = test_database_url()?;
        let storage = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
            .await
            .expect("connect")
            .with_secret_box(secret_box);
        let pool = PgPool::connect(&url).await.expect("pool");
        Some(Self {
            storage: Arc::new(storage),
            pool,
            url,
        })
    }

    /// A second handle on the same database, as a second instance would have.
    async fn second_instance(&self) -> Arc<Storage> {
        Arc::new(
            Storage::connect(
                &self.url,
                &lullaby_common::config::DatabaseConfig::default(),
            )
            .await
            .expect("connect")
            .with_secret_box(self.storage.secret_box().clone()),
        )
    }

    async fn wipe(&self) {
        sqlx::query("DELETE FROM signing_keys")
            .execute(&self.pool)
            .await
            .expect("empty signing_keys");
    }

    async fn plant(&self, kid: &str, status: &str, sealed: Option<&str>) {
        sqlx::query("INSERT INTO signing_keys (kid, status, private_sealed) VALUES ($1, $2, $3)")
            .bind(kid)
            .bind(status)
            .bind(sealed)
            .execute(&self.pool)
            .await
            .expect("plant a row");
    }
}

fn params(seed: Option<&str>, public_bind: bool, production: bool) -> BootParams {
    BootParams {
        seed_env: seed.map(str::to_string),
        key_path: String::new(),
        public_key_path: String::new(),
        public_bind,
        production,
    }
}

/// Two instances boot at once on an empty table with the same env key: one row, one epoch step,
/// both serve the seed `kid`, and the private half in the table is a sealed blob bound to it.
#[tokio::test(flavor = "multi_thread")]
async fn import_is_idempotent_with_two_instances() {
    let Some(db) = Db::open().await else { return };
    let _t = TABLE.lock().await;
    db.wipe().await;
    let epoch = db.storage.signing_keys().epoch().await.unwrap();
    let other = db.second_instance().await;
    let p = params(Some(SEED_PEM), true, true);
    let (a, b) = tokio::join!(
        boot_signing_keys(&db.storage, &p),
        boot_signing_keys(&other, &p)
    );
    let (a, b) = (a.expect("instance a"), b.expect("instance b"));
    assert_eq!(a.signer.kid, SEED_KID);
    assert_eq!(b.signer.kid, SEED_KID);
    let rows = db.storage.signing_keys().list().await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, Some(KeyStatus::Active));
    assert_eq!(rows[0].kid, SEED_KID);
    assert_eq!(
        db.storage.signing_keys().epoch().await.unwrap(),
        epoch + 1,
        "one import, one epoch step"
    );
    let sealed = rows[0].private_sealed.as_deref().expect("sealed");
    assert!(SecretBox::is_encrypted(sealed));
    assert!(!sealed.contains("PRIVATE KEY"), "never the PEM");
    let sb = db.storage.secret_box();
    assert!(sb.decrypt(sealed, &aad_signing_key(SEED_KID)).is_ok());
    assert!(
        sb.decrypt(sealed, &aad_signing_key("0000000000000000"))
            .is_err(),
        "bound to its kid"
    );
    db.wipe().await;
}

/// T4: once the table has rows, an old or different `RSA_PRIVATE_KEY` cannot change the signer.
#[tokio::test(flavor = "multi_thread")]
async fn db_key_wins_over_env_key() {
    let Some(db) = Db::open().await else { return };
    let _t = TABLE.lock().await;
    db.wipe().await;
    boot_signing_keys(&db.storage, &params(Some(SEED_PEM), true, true))
        .await
        .expect("import");
    let again = boot_signing_keys(&db.storage, &params(Some(OTHER_PEM), true, true))
        .await
        .expect("boot with a different env key");
    assert_eq!(again.signer.kid, SEED_KID, "the database wins");
    assert!(matches!(again.source, BootSource::Database));
    assert_eq!(again.jwks.keys.len(), 1);
    assert_eq!(again.jwks.keys[0].kid, SEED_KID);
    assert_eq!(db.storage.signing_keys().count().await.unwrap(), 1);
    // An env key that does not even decode is not read once the table has rows.
    let junk = boot_signing_keys(&db.storage, &params(Some("not a key"), true, true))
        .await
        .expect("table wins over junk");
    assert_eq!(junk.signer.kid, SEED_KID);
    db.wipe().await;
}

/// Today an `RSA_PRIVATE_KEY` that does not decode silently falls back to another key, which
/// changes the `kid`. On a public bind that is now a refusal, with nothing written; the text
/// carries no part of the value. A loopback run still falls back.
#[tokio::test(flavor = "multi_thread")]
async fn undecodable_rsa_private_key_refuses_boot_on_public_bind() {
    // The decision itself needs no database.
    let junk = "SUPERSECRETJUNK-not-pem-not-base64-!!";
    let err = resolve_seed(Some(junk), "", true).expect_err("refused");
    assert!(!err.to_string().contains("SUPERSECRETJUNK"), "{err}");
    assert!(err.to_string().contains("RSA_PRIVATE_KEY"), "{err}");
    // Valid base64 that is not a key, and a PEM that is not an RSA key, are refused too.
    let b64_junk = base64::engine::general_purpose::STANDARD.encode("hello, not a key");
    assert!(resolve_seed(Some(&b64_junk), "", true).is_err());
    assert!(resolve_seed(
        Some("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"),
        "",
        true
    )
    .is_err());
    // Loopback: warned about, then the rest of the order applies.
    assert!(resolve_seed(Some(junk), "", false).unwrap().is_none());
    // Unset or blank is "not set", not an error.
    assert!(resolve_seed(None, "", true).unwrap().is_none());
    assert!(resolve_seed(Some("  \n"), "", true).unwrap().is_none());

    let Some(db) = Db::open().await else { return };
    let _t = TABLE.lock().await;
    db.wipe().await;
    let err = boot_signing_keys(&db.storage, &params(Some(junk), true, false))
        .await
        .expect_err("boot refused");
    assert!(!err.to_string().contains("SUPERSECRETJUNK"), "{err}");
    assert_eq!(
        db.storage.signing_keys().count().await.unwrap(),
        0,
        "nothing written"
    );
    db.wipe().await;
}

/// With no key anywhere, production refuses to start (today it only warns); any other
/// deployment generates one and stores it, and the next boot reads it back.
#[tokio::test(flavor = "multi_thread")]
async fn no_key_anywhere_refuses_boot_on_production() {
    let Some(db) = Db::open().await else { return };
    let _t = TABLE.lock().await;
    db.wipe().await;
    let err = boot_signing_keys(&db.storage, &params(None, true, true))
        .await
        .expect_err("production without a key refuses");
    assert!(err.to_string().contains("production"), "{err}");
    assert_eq!(db.storage.signing_keys().count().await.unwrap(), 0);

    let dev = boot_signing_keys(&db.storage, &params(None, true, false))
        .await
        .expect("development generates one");
    assert!(
        matches!(dev.source, BootSource::Generated),
        "{:?}",
        dev.source
    );
    let rows = db.storage.signing_keys().list().await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].kid, dev.signer.kid);
    let again = boot_signing_keys(&db.storage, &params(None, true, true))
        .await
        .expect("production boots once the table has a key");
    assert_eq!(again.signer.kid, dev.signer.kid);
    db.wipe().await;
}

/// T5: rows that are not sealed blobs for their own `kid` are never used. Planted: a plaintext PEM,
/// an `active` row with NULL `private_sealed`, a blob sealed for another `kid`, and a blob whose
/// key derives another `kid` than the row's.
#[tokio::test(flavor = "multi_thread")]
async fn planted_unsealed_row_is_ignored() {
    let Some(db) = Db::open().await else { return };
    let _t = TABLE.lock().await;
    let sb = db.storage.secret_box().clone();
    let seed = RsaKeyPair::from_pem(SEED_PEM).unwrap();
    let other = RsaKeyPair::from_pem(OTHER_PEM).unwrap();
    let sealed_seed = seed.seal(&sb).unwrap();
    let sealed_other = other.seal(&sb).unwrap();

    // 1. A plaintext PEM as the active row.
    db.wipe().await;
    db.plant(SEED_KID, "active", Some(SEED_PEM)).await;
    let err = boot_signing_keys(&db.storage, &params(None, true, true))
        .await
        .expect_err("no usable signer on a public bind");
    assert!(err.to_string().contains("signer"), "{err}");

    // 2. An active row with NULL private_sealed, next to a plaintext pending row and a retired
    //    row holding a blob sealed for ANOTHER kid.
    db.wipe().await;
    db.plant(&other.kid, "active", None).await;
    db.plant(SEED_KID, "pending", Some(SEED_PEM)).await;
    db.plant("1111111111111111", "retired", Some(&sealed_seed))
        .await;
    assert!(boot_signing_keys(&db.storage, &params(None, true, true))
        .await
        .is_err());
    // Loopback warns and generates a key for the process; the planted rows still publish nothing.
    let loop_boot = boot_signing_keys(&db.storage, &params(None, false, false))
        .await
        .expect("loopback boots");
    let published: Vec<&str> = loop_boot.jwks.keys.iter().map(|k| k.kid.as_str()).collect();
    assert_eq!(
        published,
        [loop_boot.signer.kid.as_str()],
        "only the process's own key"
    );
    assert_ne!(loop_boot.signer.kid, SEED_KID);
    assert_ne!(loop_boot.signer.kid, other.kid);

    // 3. A genuine blob under a row whose kid is not the key's derived kid (the AAD was forged
    //    to match the row): rule 3.
    db.wipe().await;
    let forged = sb.encrypt(SEED_PEM, &aad_signing_key(&other.kid)).unwrap();
    db.plant(&other.kid, "active", Some(&forged)).await;
    assert!(boot_signing_keys(&db.storage, &params(None, true, true))
        .await
        .is_err());

    // 4. Control: the same genuine rows, correctly sealed, are used and published.
    db.wipe().await;
    db.plant(SEED_KID, "active", Some(&sealed_seed)).await;
    db.plant(&other.kid, "pending", Some(&sealed_other)).await;
    let ok = boot_signing_keys(&db.storage, &params(None, true, true))
        .await
        .expect("genuine rows boot");
    assert_eq!(ok.signer.kid, SEED_KID);
    let published: Vec<&str> = ok.jwks.keys.iter().map(|k| k.kid.as_str()).collect();
    assert_eq!(
        published,
        [SEED_KID, other.kid.as_str()],
        "active first, then pending"
    );
    db.wipe().await;
}

/// Without `SECRETS_MASTER_KEYS` nothing is stored: the process keeps today's single key. A table
/// that already has rows cannot be opened then: refused on a public bind, ignored on loopback.
#[tokio::test(flavor = "multi_thread")]
async fn no_secretbox_means_no_stored_keys() {
    let Some(db) = Db::open_with(Arc::new(SecretBox::disabled())).await else {
        return;
    };
    let _t = TABLE.lock().await;
    db.wipe().await;
    let boot = boot_signing_keys(&db.storage, &params(Some(SEED_PEM), false, false))
        .await
        .expect("single-key mode");
    assert_eq!(boot.signer.kid, SEED_KID);
    assert!(
        matches!(boot.source, BootSource::SingleKey),
        "{:?}",
        boot.source
    );
    assert_eq!(boot.jwks.keys.len(), 1);
    assert_eq!(
        db.storage.signing_keys().count().await.unwrap(),
        0,
        "nothing stored"
    );

    // Rows present and no master key.
    db.plant("1111111111111111", "active", Some("v1.x.y.z"))
        .await;
    let err = boot_signing_keys(&db.storage, &params(Some(SEED_PEM), true, true))
        .await
        .expect_err("refused on a public bind");
    assert!(err.to_string().contains("SECRETS_MASTER_KEYS"), "{err}");
    let loop_boot = boot_signing_keys(&db.storage, &params(Some(SEED_PEM), false, false))
        .await
        .expect("loopback ignores the table");
    assert_eq!(loop_boot.signer.kid, SEED_KID);
    assert!(matches!(loop_boot.source, BootSource::SingleKey));
    db.wipe().await;
}

// ---- K5: the secrets-at-rest walk and the JWKS cache header ----

/// T5, ring side: the walk that moves sealed values onto the active master key never seals a
/// plaintext signing key, so after it the ring still ignores the planted row (and a public-bind
/// boot still refuses). Only the signing-key walk runs here: a full `rotate_all` is table-wide and
/// would interleave with the tests that plant legacy rows for the other columns.
#[tokio::test(flavor = "multi_thread")]
async fn plaintext_signing_key_stays_untrusted_after_the_secrets_walk() {
    let Some(db) = Db::open().await else { return };
    let _t = TABLE.lock().await;
    db.wipe().await;
    db.plant(SEED_KID, "active", Some(SEED_PEM)).await;
    let counts = db.storage.secrets().rotate_signing_keys().await.unwrap();
    assert_eq!((counts.rotated, counts.failed), (0, 0), "{counts:?}");
    let rows = db.storage.signing_keys().list().await.unwrap();
    assert_eq!(
        rows[0].private_sealed.as_deref(),
        Some(SEED_PEM),
        "not sealed by the walk"
    );
    assert!(boot_signing_keys(&db.storage, &params(None, true, true))
        .await
        .is_err());
    // A genuine sealed row next to it is untouched when it is already on the active key.
    let sealed = RsaKeyPair::from_pem(SEED_PEM)
        .unwrap()
        .seal(db.storage.secret_box())
        .unwrap();
    db.wipe().await;
    db.plant(SEED_KID, "active", Some(&sealed)).await;
    let counts = db.storage.secrets().rotate_signing_keys().await.unwrap();
    assert_eq!(counts.rotated, 0);
    let ok = boot_signing_keys(&db.storage, &params(None, true, true))
        .await
        .unwrap();
    assert_eq!(ok.signer.kid, SEED_KID);
    db.wipe().await;
}

fn header_of<'a>(res: &'a crate::test_support::TestResponse, name: &str) -> Option<&'a str> {
    res.headers.get(name).and_then(|v| v.to_str().ok())
}

/// The JWKS may be cached for a minute (verifiers poll it); every other response keeps the
/// no-store headers.
#[tokio::test]
async fn jwks_is_cacheable_for_a_minute_and_other_routes_are_not() {
    let app = app_for(test_state().await).await;
    let res = request(&app, Method::GET, "/.well-known/jwks.json").await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(header_of(&res, "cache-control"), Some("public, max-age=60"));
    assert_eq!(
        header_of(&res, "pragma"),
        None,
        "no Pragma: no-cache on a cacheable answer"
    );
    for uri in ["/.well-known/openid-configuration", "/health"] {
        let res = request(&app, Method::GET, uri).await;
        assert_eq!(
            header_of(&res, "cache-control"),
            Some("no-store, no-cache, must-revalidate, private"),
            "{uri}"
        );
        assert_eq!(header_of(&res, "pragma"), Some("no-cache"), "{uri}");
    }
}
