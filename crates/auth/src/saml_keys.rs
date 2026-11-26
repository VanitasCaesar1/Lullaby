//! The SAML service-provider key holder (enterprise SSO phase C, C2).
//!
//! One RSA-3072 key and one self-signed certificate per organization let a SAML connection sign
//! its AuthnRequests and LogoutResponses and decrypt assertions. This module creates them
//! ([`SamlKeys::ensure_active`]), opens the sealed rows the store returns, and keeps the opened
//! keys in a per-organization cache that every notification from the database empties.
//!
//! **Where the rules live.** `crates/storage` cannot depend on this crate, so the store
//! (`saml_sp_keys`) holds the sealed blob as a string and never opens it. Opening and the trust
//! rule are here: a row is used only if its blob is a sealed `v1.` blob that opens under its own
//! organization and row (`aad_saml_sp_key`) **and** the certificate's public key equals the
//! unsealed key's public half. Someone who can write the table can change a status but cannot
//! publish a certificate for a key Treato does not hold, nor plant a plaintext key.
//!
//! **No master key, no key.** Without `SECRETS_MASTER_KEYS` a `SecretBox` would store the private
//! half as plaintext, so [`SamlKeys::ensure_active`] answers [`SpKeyError::Unavailable`] and
//! writes nothing.
//!
//! **Never returned or logged.** [`SpKey`], [`SpKeys`] and [`SamlKeys`] print `<redacted>` in
//! `Debug`; the private key leaves this module only as an `openssl` handle for the signer and the
//! decrypter in [`crate::saml`].

use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa as OsslRsa;
use openssl::x509::X509;
use samael::idp::{CertificateParams, IdentityProvider, KeyType, Rsa};
use treato_common::SecretBox;
use treato_storage::saml_sp_keys::{ChangeListener, NewSpKey, SpKeyRow, SpKeyStatus};
use treato_storage::secrets::aad_saml_sp_key;
use treato_storage::Storage;
use uuid::Uuid;

use crate::key_ring::RefreshConfig;

/// Key size. RSA-3072 is generated once per organization and lives for years; C2's test measures
/// the time (a few hundred milliseconds to about two seconds).
const KEY_BITS: Rsa = Rsa::Rsa3072;
/// Certificate life (design C.1: five years).
const CERT_DAYS: u32 = 1825;
/// Keys generated at the same time, process-wide: a burst of first-time organizations cannot take
/// the blocking pool.
const MAX_CONCURRENT_GENERATIONS: usize = 2;
/// Most organizations the cache holds before it is emptied (a bound, not a tuning knob).
const CACHE_LIMIT: usize = 4096;

/// Why a key could not be had.
#[derive(Debug, thiserror::Error)]
pub enum SpKeyError {
    /// `SECRETS_MASTER_KEYS` is not set: this server cannot seal a private key.
    #[error("this server cannot hold a signing key")]
    Unavailable,
    /// The organization has an `active` row that cannot be used (not sealed, sealed for another
    /// row, or a certificate that is not the key's). Nothing is generated on top of it.
    #[error("the organization's SP key row cannot be used")]
    Unusable,
    #[error("SP key generation failed")]
    Generation,
    #[error(transparent)]
    Storage(#[from] treato_common::Error),
}

/// Why a row was not trusted (logged as a counter, never with a value).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    /// The column holds no sealed blob (wiped, plaintext or a look-alike).
    NotSealed,
    /// The blob does not open under this organization and row.
    CannotOpen,
    /// The plaintext is not a private key.
    NotAKey,
    /// The certificate is unreadable or its public key is not the key's.
    CertificateMismatch,
}

/// What an IdP administrator is told about a key: public data only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedCert {
    pub certificate_der: Vec<u8>,
    /// Lower-case hex SHA-256 of the DER (computed here, not read from the row).
    pub cert_sha256: String,
    pub not_after: DateTime<Utc>,
}

/// One opened key.
#[derive(Clone)]
pub struct SpKey {
    pub id: Uuid,
    #[allow(dead_code)] // read through `private_key` from C3 on
    key: PKey<Private>,
    pub certificate_pem: String,
    pub certificate_der: Vec<u8>,
    pub cert_sha256: String,
    pub not_after: DateTime<Utc>,
    /// A retired key stops decrypting at this time (its `wipe_after`), even while a cache still
    /// holds it and the daily wipe has not reached it. `None` for the active and next keys.
    pub valid_until: Option<DateTime<Utc>>,
}

impl std::fmt::Debug for SpKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpKey")
            .field("id", &self.id)
            .field("cert_sha256", &self.cert_sha256)
            .field("private_key", &"<redacted>")
            .finish()
    }
}

impl SpKey {
    /// The private key, for the signer and the decrypter in `saml` only (used from C3 on).
    #[allow(dead_code)]
    pub(crate) fn private_key(&self) -> &PKey<Private> {
        &self.key
    }

    pub fn published(&self) -> PublishedCert {
        PublishedCert {
            certificate_der: self.certificate_der.clone(),
            cert_sha256: self.cert_sha256.clone(),
            not_after: self.not_after,
        }
    }

    /// Open one row: the trust rule. `stored` is the `private_sealed` column.
    pub fn open(
        secret_box: &SecretBox,
        organization_id: Uuid,
        id: Uuid,
        stored: &str,
        certificate_pem: &str,
    ) -> Result<Self, OpenError> {
        if !SecretBox::is_encrypted(stored) {
            return Err(OpenError::NotSealed);
        }
        let pem = secret_box
            .decrypt(stored, &aad_saml_sp_key(organization_id, id))
            .map_err(|_| OpenError::CannotOpen)?;
        let key = PKey::private_key_from_pem(pem.as_bytes()).map_err(|_| OpenError::NotAKey)?;
        let certificate = X509::from_pem(certificate_pem.as_bytes())
            .map_err(|_| OpenError::CertificateMismatch)?;
        let public = certificate
            .public_key()
            .map_err(|_| OpenError::CertificateMismatch)?;
        if !key.public_eq(&public) {
            return Err(OpenError::CertificateMismatch);
        }
        let certificate_der = certificate
            .to_der()
            .map_err(|_| OpenError::CertificateMismatch)?;
        let (cert_sha256, not_after) = crate::saml::certificate_expiries(&[certificate_pem])
            .ok()
            .and_then(|mut v| v.pop())
            .ok_or(OpenError::CertificateMismatch)?;
        Ok(Self {
            id,
            key,
            certificate_pem: certificate_pem.to_string(),
            certificate_der,
            cert_sha256,
            not_after,
            valid_until: None,
        })
    }
}

/// The keys of one organization: at most one of each status, and `active` always (an organization
/// without a usable `active` key has no [`SpKeys`] at all).
#[derive(Clone)]
pub struct SpKeys {
    pub active: SpKey,
    pub next: Option<SpKey>,
    pub retired: Option<SpKey>,
}

impl std::fmt::Debug for SpKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpKeys")
            .field("active", &self.active)
            .field("next", &self.next)
            .field("retired", &self.retired)
            .finish()
    }
}

impl SpKeys {
    /// Every key that may decrypt, in the order they are tried: active, next, retired.
    pub fn decryption_keys(&self) -> impl Iterator<Item = &SpKey> {
        let now = Utc::now();
        std::iter::once(&self.active)
            .chain(self.next.iter())
            .chain(self.retired.iter())
            .filter(move |k| k.valid_until.is_none_or(|until| until > now))
    }

    /// The certificates the SP metadata lists: the active key's and, while one is published, the
    /// next key's. Never a retired one.
    pub fn published(&self) -> Vec<PublishedCert> {
        std::iter::once(&self.active)
            .chain(self.next.iter())
            .map(SpKey::published)
            .collect()
    }
}

/// Open the usable keys among `rows` (one organization's, in any order). `None` when the
/// organization has no usable `active` key. A row that fails the trust rule is skipped with a
/// warning that carries ids only. A `retired` key past its `wipe_after` is not used even if the
/// daily wipe has not reached it yet.
pub fn keys_from_rows(
    secret_box: &SecretBox,
    organization_id: Uuid,
    rows: &[SpKeyRow],
    now: DateTime<Utc>,
) -> Option<SpKeys> {
    let mut active = None;
    let mut next = None;
    let mut retired = None;
    for row in rows {
        let Some(status) = row.status else { continue };
        if !matches!(
            status,
            SpKeyStatus::Active | SpKeyStatus::Next | SpKeyStatus::Retired
        ) {
            continue;
        }
        let Some(stored) = row.private_sealed.as_deref() else {
            tracing::warn!(org_id = %organization_id, key_id = %row.id, "SP key row has no private half: skipped");
            continue;
        };
        if status == SpKeyStatus::Retired && row.wipe_after.is_some_and(|w| w <= now) {
            continue;
        }
        match SpKey::open(
            secret_box,
            organization_id,
            row.id,
            stored,
            &row.certificate_pem,
        ) {
            Ok(mut key) => match status {
                SpKeyStatus::Active => active = Some(key),
                SpKeyStatus::Next => next = Some(key),
                _ => {
                    key.valid_until = row.wipe_after;
                    retired = Some(key);
                }
            },
            Err(reason) => {
                tracing::warn!(org_id = %organization_id, key_id = %row.id, ?reason, "SP key row is not trusted: skipped");
            }
        }
    }
    Some(SpKeys {
        active: active?,
        next,
        retired,
    })
}

/// A key and certificate made for one organization, before they are sealed.
struct Generated {
    private_pem: String,
    certificate_pem: String,
}

/// RSA-3072 and a self-signed SHA-256 certificate (`CN=Treato ID SAML SP <slug>`). CPU-bound:
/// run under `spawn_blocking`.
fn generate(org_slug: &str) -> Result<Generated, SpKeyError> {
    let common_name: String = format!("Treato ID SAML SP {org_slug}")
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    let identity = IdentityProvider::generate_new(KeyType::Rsa(KEY_BITS))
        .map_err(|_| SpKeyError::Generation)?;
    let certificate = identity
        .create_certificate(&CertificateParams {
            common_name: &common_name,
            issuer_name: &common_name,
            days_until_expiration: CERT_DAYS,
        })
        .map_err(|_| SpKeyError::Generation)?;
    // samael exports PKCS#1 DER; the column holds PKCS#8 PEM, as the signing keys do.
    let der = identity
        .export_private_key_der()
        .map_err(|_| SpKeyError::Generation)?;
    let key =
        PKey::from_rsa(OsslRsa::private_key_from_der(&der).map_err(|_| SpKeyError::Generation)?)
            .map_err(|_| SpKeyError::Generation)?;
    let private_pem = String::from_utf8(
        key.private_key_to_pem_pkcs8()
            .map_err(|_| SpKeyError::Generation)?,
    )
    .map_err(|_| SpKeyError::Generation)?;
    let certificate_pem = String::from_utf8(
        X509::from_der(certificate.der_data())
            .and_then(|c| c.to_pem())
            .map_err(|_| SpKeyError::Generation)?,
    )
    .map_err(|_| SpKeyError::Generation)?;
    Ok(Generated {
        private_pem,
        certificate_pem,
    })
}

/// The per-process holder of every organization's opened SP keys.
pub struct SamlKeys {
    storage: Arc<Storage>,
    secret_box: Arc<SecretBox>,
    cache: Mutex<HashMap<Uuid, Option<Arc<SpKeys>>>>,
    /// Bumped by every invalidation; a load that started before one is not cached.
    generation: AtomicU64,
    /// The epoch the last poll saw (`-1` before the first).
    epoch: AtomicI64,
    generating: tokio::sync::Semaphore,
    /// How many key generations were started in this process (see [`SamlKeys::generations_started`]).
    generations: AtomicU64,
    /// One lock per organization being created, so ten calls in one process generate one key.
    creating: Mutex<HashMap<Uuid, Arc<tokio::sync::Mutex<()>>>>,
}

impl std::fmt::Debug for SamlKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SamlKeys")
            .field("keys", &"<redacted>")
            .finish()
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl SamlKeys {
    pub fn new(storage: Arc<Storage>) -> Arc<Self> {
        let secret_box = Arc::clone(storage.secret_box());
        Arc::new(Self {
            storage,
            secret_box,
            cache: Mutex::new(HashMap::new()),
            generation: AtomicU64::new(0),
            epoch: AtomicI64::new(-1),
            generating: tokio::sync::Semaphore::new(MAX_CONCURRENT_GENERATIONS),
            generations: AtomicU64::new(0),
            creating: Mutex::new(HashMap::new()),
        })
    }

    /// How many RSA key generations this process has started. A generation is the costliest thing
    /// a request can make the server do (CPU on a blocking thread, one of two semaphore slots), so
    /// a handler that must not spend it on a caller it will refuse is tested against this count.
    pub fn generations_started(&self) -> u64 {
        self.generations.load(Ordering::Relaxed)
    }

    /// False when `SECRETS_MASTER_KEYS` is not set: no key can be created here.
    pub fn can_hold_keys(&self) -> bool {
        self.secret_box.is_enabled()
    }

    /// Forget every opened key (a change was made, here or by another instance).
    pub fn invalidate(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        lock(&self.cache).clear();
    }

    /// The organization's opened keys, `None` when it has no usable `active` key. Reads the cache,
    /// else the table; an answer of "none" is cached too (a notification empties it).
    pub async fn keys_for(&self, organization_id: Uuid) -> Result<Option<Arc<SpKeys>>, SpKeyError> {
        if let Some(hit) = lock(&self.cache).get(&organization_id) {
            return Ok(hit.clone());
        }
        let started = self.generation.load(Ordering::SeqCst);
        let rows = self
            .storage
            .saml_sp_keys()
            .list_for_org(organization_id)
            .await?;
        let keys =
            keys_from_rows(&self.secret_box, organization_id, &rows, Utc::now()).map(Arc::new);
        if self.generation.load(Ordering::SeqCst) == started {
            let mut cache = lock(&self.cache);
            if cache.len() >= CACHE_LIMIT {
                cache.clear();
            }
            cache.insert(organization_id, keys.clone());
        }
        Ok(keys)
    }

    /// The organization's keys, creating the `active` one when it has none. `actor` is the user
    /// who asked, or `None` for a setup link (never a link id in a user column). Only an
    /// authenticated save or `prepare` calls this; no anonymous request does.
    pub async fn ensure_active(
        &self,
        organization_id: Uuid,
        org_slug: &str,
        actor: Option<Uuid>,
    ) -> Result<Arc<SpKeys>, SpKeyError> {
        self.ensure_active_created(organization_id, org_slug, actor)
            .await
            .map(|(keys, _)| keys)
    }

    /// [`ensure_active`](Self::ensure_active), also saying whether this call stored the key (so a
    /// caller audits a creation once, not on every call).
    pub async fn ensure_active_created(
        &self,
        organization_id: Uuid,
        org_slug: &str,
        actor: Option<Uuid>,
    ) -> Result<(Arc<SpKeys>, bool), SpKeyError> {
        if let Some(keys) = self.keys_for(organization_id).await? {
            return Ok((keys, false));
        }
        if !self.secret_box.is_enabled() {
            return Err(SpKeyError::Unavailable);
        }
        let creating = Arc::clone(
            lock(&self.creating)
                .entry(organization_id)
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        );
        let _one_at_a_time = creating.lock().await;
        // Another call in this process may have created it while this one waited.
        self.invalidate_org(organization_id);
        if let Some(keys) = self.keys_for(organization_id).await? {
            return Ok((keys, false));
        }
        let key = self.new_key(organization_id, org_slug).await?;
        let created = self
            .storage
            .saml_sp_keys()
            .insert_active_if_none(organization_id, &key, actor)
            .await?;
        // Whoever won the insert, read the winner back (and drop what this instance cached).
        self.invalidate_org(organization_id);
        let keys = self
            .keys_for(organization_id)
            .await?
            .ok_or(SpKeyError::Unusable)?;
        Ok((keys, created))
    }

    /// A new key and certificate for the organization, sealed under its own AAD, ready to store.
    /// Generation is CPU-bound: it runs on a blocking thread behind a process-wide semaphore of 2.
    pub async fn new_key(
        &self,
        organization_id: Uuid,
        org_slug: &str,
    ) -> Result<NewSpKey, SpKeyError> {
        if !self.secret_box.is_enabled() {
            return Err(SpKeyError::Unavailable);
        }
        self.generations.fetch_add(1, Ordering::Relaxed);
        let id = Uuid::new_v4();
        let slug = org_slug.to_string();
        let secret_box = Arc::clone(&self.secret_box);
        let permit = self
            .generating
            .acquire()
            .await
            .map_err(|_| SpKeyError::Generation)?;
        let started = std::time::Instant::now();
        let (private_sealed, certificate_pem) = tokio::task::spawn_blocking(move || {
            let made = generate(&slug)?;
            let private_sealed = secret_box
                .encrypt(&made.private_pem, &aad_saml_sp_key(organization_id, id))
                .map_err(|_| SpKeyError::Generation)?;
            Ok::<_, SpKeyError>((private_sealed, made.certificate_pem))
        })
        .await
        .map_err(|_| SpKeyError::Generation)??;
        drop(permit);
        tracing::debug!(
            elapsed_ms = started.elapsed().as_millis() as u64,
            "SP key generated"
        );
        let (cert_sha256, not_after) =
            crate::saml::certificate_expiries(&[certificate_pem.as_str()])
                .ok()
                .and_then(|mut v| v.pop())
                .ok_or(SpKeyError::Generation)?;
        Ok(NewSpKey {
            id,
            private_sealed,
            certificate_pem,
            cert_sha256,
            not_after,
        })
    }

    /// Wipe the retired keys whose seven days are over, in every organization (the daily task).
    /// Returns the organizations that had one.
    pub async fn wipe_due(&self, now: DateTime<Utc>) -> Result<Vec<Uuid>, SpKeyError> {
        let wiped = self.storage.saml_sp_keys().wipe_due(now).await?;
        if !wiped.is_empty() {
            self.invalidate();
        }
        let mut orgs: Vec<Uuid> = wiped.into_iter().map(|(org, _)| org).collect();
        orgs.sort();
        orgs.dedup();
        Ok(orgs)
    }

    /// Forget one organization's entry (after a change made through the store directly).
    pub fn invalidate_org(&self, organization_id: Uuid) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        lock(&self.cache).remove(&organization_id);
    }

    /// Empty the cache when the table's epoch differs from the one last seen.
    async fn invalidate_if_changed(&self) {
        match self.storage.saml_sp_keys().epoch().await {
            Ok(epoch) => {
                if self.epoch.swap(epoch, Ordering::SeqCst) != epoch {
                    self.invalidate();
                }
            }
            Err(e) => tracing::warn!(error = %e, "SP keys: could not read the epoch"),
        }
    }

    /// Start the background refresh, as the key ring does: the epoch poll and a `LISTEN` task
    /// that empties the cache on every notification and on every (re)connect. Both stop when
    /// `shutdown` turns true. Needs a direct Postgres connection for `LISTEN`; the poll covers a
    /// lost notification.
    pub fn spawn_refresh(
        self: &Arc<Self>,
        database_url: String,
        config: RefreshConfig,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Vec<tokio::task::JoinHandle<()>> {
        let mut tasks = Vec::new();
        let this = Arc::clone(self);
        let mut stop = shutdown.clone();
        tasks.push(tokio::spawn(async move {
            let mut tick = tokio::time::interval(config.poll_every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = stop.changed() => return,
                    _ = tick.tick() => this.invalidate_if_changed().await,
                }
            }
        }));
        if config.listener {
            let this = Arc::clone(self);
            let mut stop = shutdown;
            tasks.push(tokio::spawn(async move {
                this.listen(&database_url, &mut stop).await;
            }));
        }
        tasks
    }

    async fn listen(&self, database_url: &str, stop: &mut tokio::sync::watch::Receiver<bool>) {
        let mut backoff = Duration::from_secs(1);
        loop {
            match ChangeListener::connect(database_url).await {
                Ok(mut listener) => {
                    backoff = Duration::from_secs(1);
                    // A change may have committed while this instance was not subscribed.
                    self.invalidate();
                    loop {
                        tokio::select! {
                            _ = stop.changed() => return,
                            note = listener.recv() => match note {
                                Ok(_) => self.invalidate(),
                                Err(e) => {
                                    tracing::warn!(error = %e, "SP keys: listener connection lost; reconnecting");
                                    break;
                                }
                            },
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "SP keys: could not listen; the poll covers it")
                }
            }
            tokio::select! {
                _ = stop.changed() => return,
                _ = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    }
}

/// Opened keys for another module's unit tests (a fresh RSA-3072 key sealed under a test master
/// key, then opened by the same trust rule as production).
#[cfg(test)]
pub(crate) fn test_keys() -> SpKeys {
    let secret_box = SecretBox::parse("t1:dGVzdC1vbmx5LW1hc3Rlci1rZXktMDEyMzQ1Njc4OTA=").unwrap();
    let (org, id) = (Uuid::new_v4(), Uuid::new_v4());
    let made = generate("test").unwrap();
    let sealed = secret_box
        .encrypt(&made.private_pem, &aad_saml_sp_key(org, id))
        .unwrap();
    SpKeys {
        active: SpKey::open(&secret_box, org, id, &sealed, &made.certificate_pem).unwrap(),
        next: None,
        retired: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T1: &str = "t1:dGVzdC1vbmx5LW1hc3Rlci1rZXktMDEyMzQ1Njc4OTA=";

    fn secret_box() -> SecretBox {
        SecretBox::parse(T1).unwrap()
    }

    struct Made {
        id: Uuid,
        org: Uuid,
        sealed: String,
        certificate_pem: String,
    }

    fn made(org: Uuid) -> Made {
        let generated = generate("acme").unwrap();
        let id = Uuid::new_v4();
        let sealed = secret_box()
            .encrypt(&generated.private_pem, &aad_saml_sp_key(org, id))
            .unwrap();
        Made {
            id,
            org,
            sealed,
            certificate_pem: generated.certificate_pem,
        }
    }

    fn row(m: &Made, status: SpKeyStatus, sealed: Option<String>) -> SpKeyRow {
        SpKeyRow {
            id: m.id,
            organization_id: m.org,
            status: Some(status),
            private_sealed: sealed,
            certificate_pem: m.certificate_pem.clone(),
            cert_sha256: String::new(),
            not_after: Utc::now(),
            created_by: None,
            created_at: Utc::now(),
            activated_at: None,
            retired_at: None,
            wipe_after: None,
            wiped_at: None,
        }
    }

    #[test]
    fn a_sealed_key_with_its_own_certificate_opens() {
        let org = Uuid::new_v4();
        let m = made(org);
        let keys = keys_from_rows(
            &secret_box(),
            org,
            &[row(&m, SpKeyStatus::Active, Some(m.sealed.clone()))],
            Utc::now(),
        )
        .expect("a usable key");
        assert_eq!(keys.active.id, m.id);
        assert_eq!(keys.active.cert_sha256.len(), 64);
        assert!(keys.next.is_none() && keys.retired.is_none());
        assert_eq!(keys.published().len(), 1);
    }

    #[test]
    fn a_plaintext_private_key_in_the_column_is_never_trusted() {
        let org = Uuid::new_v4();
        let m = made(org);
        let pem = generate("acme").unwrap().private_pem;
        for stored in [pem.as_str(), "", "v1.", "v1.t1.only-two-parts"] {
            assert!(
                keys_from_rows(
                    &secret_box(),
                    org,
                    &[row(&m, SpKeyStatus::Active, Some(stored.to_string()))],
                    Utc::now()
                )
                .is_none(),
                "{stored:.20}"
            );
        }
        assert_eq!(
            SpKey::open(&secret_box(), org, m.id, &pem, &m.certificate_pem).unwrap_err(),
            OpenError::NotSealed
        );
    }

    #[test]
    fn a_certificate_that_does_not_match_the_key_is_ignored() {
        let org = Uuid::new_v4();
        let (m, other) = (made(org), made(org));
        let mut planted = row(&m, SpKeyStatus::Active, Some(m.sealed.clone()));
        planted.certificate_pem = other.certificate_pem.clone();
        assert!(keys_from_rows(&secret_box(), org, &[planted], Utc::now()).is_none());
        assert_eq!(
            SpKey::open(&secret_box(), org, m.id, &m.sealed, &other.certificate_pem).unwrap_err(),
            OpenError::CertificateMismatch
        );
        // Garbage in the certificate column is no better.
        assert_eq!(
            SpKey::open(&secret_box(), org, m.id, &m.sealed, "not a certificate").unwrap_err(),
            OpenError::CertificateMismatch
        );
    }

    #[test]
    fn a_blob_copied_to_another_org_does_not_open() {
        let org = Uuid::new_v4();
        let m = made(org);
        let stranger = Uuid::new_v4();
        assert_eq!(
            SpKey::open(&secret_box(), stranger, m.id, &m.sealed, &m.certificate_pem).unwrap_err(),
            OpenError::CannotOpen
        );
        // Nor under another row of the same organization.
        assert_eq!(
            SpKey::open(
                &secret_box(),
                org,
                Uuid::new_v4(),
                &m.sealed,
                &m.certificate_pem
            )
            .unwrap_err(),
            OpenError::CannotOpen
        );
        // And the loader refuses a row that carries it for the wrong organization.
        assert!(keys_from_rows(
            &secret_box(),
            stranger,
            &[row(&m, SpKeyStatus::Active, Some(m.sealed.clone()))],
            Utc::now()
        )
        .is_none());
    }

    #[test]
    fn a_wiped_row_without_a_blob_is_skipped() {
        let org = Uuid::new_v4();
        let (active, wiped) = (made(org), made(org));
        let keys = keys_from_rows(
            &secret_box(),
            org,
            &[
                row(&wiped, SpKeyStatus::Retired, None),
                row(&wiped, SpKeyStatus::Revoked, None),
                row(&active, SpKeyStatus::Active, Some(active.sealed.clone())),
            ],
            Utc::now(),
        )
        .expect("the active key survives");
        assert!(keys.retired.is_none());
        // With only a wiped row there are no keys at all.
        assert!(keys_from_rows(
            &secret_box(),
            org,
            &[row(&wiped, SpKeyStatus::Active, None)],
            Utc::now()
        )
        .is_none());
    }

    #[test]
    fn a_retired_key_past_its_wipe_time_is_not_used_and_next_and_retired_decrypt_after_active() {
        let org = Uuid::new_v4();
        let (active, next, retired) = (made(org), made(org), made(org));
        let mut retired_row = row(&retired, SpKeyStatus::Retired, Some(retired.sealed.clone()));
        let rows = |retired_row: SpKeyRow| {
            vec![
                row(&active, SpKeyStatus::Active, Some(active.sealed.clone())),
                row(&next, SpKeyStatus::Next, Some(next.sealed.clone())),
                retired_row,
            ]
        };
        retired_row.wipe_after = Some(Utc::now() + chrono::Duration::days(1));
        let keys =
            keys_from_rows(&secret_box(), org, &rows(retired_row.clone()), Utc::now()).unwrap();
        let order: Vec<Uuid> = keys.decryption_keys().map(|k| k.id).collect();
        assert_eq!(order, vec![active.id, next.id, retired.id]);
        // The retired key is not published; the next one is.
        let published: Vec<_> = keys
            .published()
            .iter()
            .map(|p| p.cert_sha256.clone())
            .collect();
        assert_eq!(
            published,
            vec![
                keys.active.cert_sha256.clone(),
                keys.next.clone().unwrap().cert_sha256
            ]
        );
        retired_row.wipe_after = Some(Utc::now() - chrono::Duration::seconds(1));
        let keys = keys_from_rows(&secret_box(), org, &rows(retired_row), Utc::now()).unwrap();
        assert!(keys.retired.is_none());
    }

    #[test]
    fn a_cached_retired_key_stops_decrypting_at_its_wipe_time() {
        let org = Uuid::new_v4();
        let (active, retired) = (made(org), made(org));
        let mut retired_row = row(&retired, SpKeyStatus::Retired, Some(retired.sealed.clone()));
        retired_row.wipe_after = Some(Utc::now() + chrono::Duration::seconds(30));
        let rows = vec![
            row(&active, SpKeyStatus::Active, Some(active.sealed.clone())),
            retired_row,
        ];
        let mut keys = keys_from_rows(&secret_box(), org, &rows, Utc::now()).unwrap();
        assert_eq!(
            keys.decryption_keys().count(),
            2,
            "inside its week it decrypts"
        );
        // The same loaded keys, a minute later (a cache that was not emptied): not the retired one.
        keys.retired.as_mut().unwrap().valid_until =
            Some(Utc::now() - chrono::Duration::seconds(1));
        let ids: Vec<Uuid> = keys.decryption_keys().map(|k| k.id).collect();
        assert_eq!(ids, vec![active.id]);
        // The active key has no end of its own.
        assert!(keys.active.valid_until.is_none());
    }

    #[test]
    fn debug_prints_redacted() {
        let org = Uuid::new_v4();
        let m = made(org);
        let keys = keys_from_rows(
            &secret_box(),
            org,
            &[row(&m, SpKeyStatus::Active, Some(m.sealed.clone()))],
            Utc::now(),
        )
        .unwrap();
        let text = format!("{keys:?} {:?} {:#?}", keys.active, keys);
        assert!(text.contains("<redacted>"));
        assert!(!text.contains("PRIVATE"), "{text}");
        assert!(!text.contains(&m.sealed), "{text}");
    }

    #[test]
    fn generation_time_is_measured_and_recorded_in_the_test_output() {
        let started = std::time::Instant::now();
        let generated = generate("timing").unwrap();
        let elapsed = started.elapsed();
        eprintln!("RSA-3072 key and certificate generated in {elapsed:?}");
        assert!(
            elapsed < Duration::from_secs(10),
            "RSA-3072 generation took {elapsed:?}: consider Rsa2048 (design C.1)"
        );
        // The key is 3072 bits and the certificate is a five-year one.
        let key = PKey::private_key_from_pem(generated.private_pem.as_bytes()).unwrap();
        assert_eq!(key.bits(), 3072);
        let (_, not_after) =
            crate::saml::certificate_expiries(&[generated.certificate_pem.as_str()])
                .unwrap()
                .remove(0);
        let days = (not_after - Utc::now()).num_days();
        assert!((1823..=1826).contains(&days), "{days}");
        let cert = X509::from_pem(generated.certificate_pem.as_bytes()).unwrap();
        let cn = cert
            .subject_name()
            .entries()
            .next()
            .unwrap()
            .data()
            .as_utf8()
            .unwrap()
            .to_string();
        assert_eq!(cn, "Treato ID SAML SP timing");
    }
}
