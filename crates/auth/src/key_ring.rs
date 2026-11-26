//! The key ring (Wave 4 item 1, commit K2): the signing keys one process holds, swapped as a whole.
//!
//! A [`Snapshot`] is immutable: the active signer, a `kid -> DecodingKey` map for every `pending`,
//! `active` and `retired` key the process could unseal, and the JWKS those keys publish. The ring
//! keeps the current snapshot behind a std `RwLock<Arc<Snapshot>>`; a reload builds a new one and
//! swaps it in one step, so readers never see a half-loaded ring and no lock is held across an await.
//!
//! **Verification** is synchronous (`JwtService::verify_access_token`): RS256 only, by `kid`, with
//! no fallback to another key. A `kid` the snapshot does not hold is [`Error::UnknownKid`]; the one
//! async wrapper above it (`AppState::verify_bearer`) calls [`KeyRing::reload_rate_limited`] and
//! retries once.
//!
//! **Refresh** ([`KeyRing::spawn_refresh`]): a `LISTEN signing_keys_changed` task reloads on every
//! notification and on every (re)connect, and a poll reads the one-row epoch every
//! [`RefreshConfig::poll_every`] (10 seconds) and reloads when it moved, so a lost notification, a
//! missing listener or a pooled connection that cannot `LISTEN` only costs the poll interval. A
//! reload publishes the new epoch in the snapshot it swaps in, after loading it.
//!
//! **No usable signer.** A reload whose rows leave no usable `active` key counts as failed: the
//! previous ring is kept, an error is logged and `SigningKey.NoActiveSigner` is audited (at most
//! once an hour per instance). The exception is a previous signer that has since been revoked or
//! wiped: then the ring drops it, minting answers [`Error::NoSigner`] (503) and the keys still
//! published keep verifying.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use jsonwebtoken::{encode, Algorithm, DecodingKey, EncodingKey, Header};
use lullaby_common::audit::{key as audit_key, AuditActor, AuditEvent};
use lullaby_common::{Error, Jwk, Jwks, Result};
use lullaby_storage::signing_keys::{ChangeListener, KeyStatus};
use lullaby_storage::Storage;
use serde::Serialize;

use crate::keys::{open_rows, BootKeys, PublishedKey, RsaKeyPair};

/// Unknown-`kid` reloads: at most one every this long per instance.
const UNKNOWN_KID_RELOAD_EVERY: Duration = Duration::from_secs(5);
/// `SigningKey.NoActiveSigner` is audited at most once per this long per instance.
const NO_SIGNER_AUDIT_EVERY: Duration = Duration::from_secs(3600);

struct Signer {
    kid: String,
    encoding: EncodingKey,
}

struct Verifier {
    decoding: DecodingKey,
    /// `retired` keys: the last moment the key verifies. Checked at verify time too, so a key whose
    /// window closes between reloads stops verifying on time.
    verify_until: Option<DateTime<Utc>>,
}

/// One immutable view of the keys.
pub struct Snapshot {
    epoch: i64,
    signer: Option<Signer>,
    verifiers: HashMap<String, Verifier>,
    jwks: Vec<Jwk>,
}

impl Snapshot {
    fn build(epoch: i64, active: Option<&RsaKeyPair>, others: &[PublishedKey]) -> Result<Self> {
        let mut verifiers = HashMap::new();
        let mut jwks = Vec::new();
        let mut add = |key: &RsaKeyPair, verify_until: Option<DateTime<Utc>>| -> Result<()> {
            let decoding = DecodingKey::from_rsa_components(&key.modulus_b64, &key.exponent_b64)
                .map_err(|_| {
                    Error::Config("a signing key has no usable public half".to_string())
                })?;
            verifiers.insert(
                key.kid.clone(),
                Verifier {
                    decoding,
                    verify_until,
                },
            );
            jwks.push(key.to_jwk());
            Ok(())
        };
        let signer = match active {
            Some(key) => {
                add(key, None)?;
                Some(Signer {
                    kid: key.kid.clone(),
                    encoding: key.encoding_key().clone(),
                })
            }
            None => None,
        };
        for other in others {
            add(&other.key, other.verify_until)?;
        }
        Ok(Self {
            epoch,
            signer,
            verifiers,
            jwks,
        })
    }

    /// A ring of one key made of its parts (the legacy `set_rsa_encoding_key`, used by tests).
    pub(crate) fn from_parts(
        kid: String,
        encoding: EncodingKey,
        decoding: DecodingKey,
        jwk: Jwk,
    ) -> Self {
        let mut verifiers = HashMap::new();
        verifiers.insert(
            kid.clone(),
            Verifier {
                decoding,
                verify_until: None,
            },
        );
        Self {
            epoch: 0,
            signer: Some(Signer { kid, encoding }),
            verifiers,
            jwks: vec![jwk],
        }
    }

    /// The change counter this snapshot was loaded at.
    pub fn epoch(&self) -> i64 {
        self.epoch
    }

    /// The `kid` that signs, `None` when the ring has no active key.
    pub fn signer_kid(&self) -> Option<&str> {
        self.signer.as_ref().map(|s| s.kid.as_str())
    }

    /// Every `kid` the snapshot verifies (before the `verify_until` check), sorted.
    pub fn kids(&self) -> Vec<&str> {
        let mut kids: Vec<&str> = self.verifiers.keys().map(String::as_str).collect();
        kids.sort_unstable();
        kids
    }

    /// The decoding key for `kid`, unless its verification window has closed.
    pub(crate) fn verifier(&self, kid: &str, now: DateTime<Utc>) -> Option<&DecodingKey> {
        let v = self.verifiers.get(kid)?;
        match v.verify_until {
            Some(until) if until <= now => None,
            _ => Some(&v.decoding),
        }
    }

    /// Sign with the active key (RS256, the key's `kid` in the header).
    pub(crate) fn sign<T: Serialize>(&self, claims: &T) -> Result<String> {
        let signer = self.signer.as_ref().ok_or(Error::NoSigner)?;
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(signer.kid.clone());
        encode(&header, claims, &signer.encoding)
            .map_err(|e| Error::Validation(format!("Failed to sign a token: {e}")))
    }
}

/// How the background refresh runs.
#[derive(Debug, Clone)]
pub struct RefreshConfig {
    /// How often the epoch is read (10 seconds in production).
    pub poll_every: Duration,
    /// Also hold a `LISTEN` connection. Off only in tests that exercise the poll alone.
    pub listener: bool,
}

impl Default for RefreshConfig {
    fn default() -> Self {
        Self {
            poll_every: Duration::from_secs(10),
            listener: true,
        }
    }
}

/// What a reload did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReloadOutcome {
    /// A new snapshot with an active signer was swapped in.
    Swapped,
    /// No usable signer in the rows, previous signer's row intact: the old ring stays.
    KeptPrevious,
    /// The previous signer was revoked or wiped and nothing replaced it: swapped in a ring with no
    /// signer; minting answers `NoSigner`.
    NoSigner,
    /// A single-key ring: nothing to reload.
    Static,
}

#[derive(Default)]
struct ReloadGate {
    last: Option<Instant>,
}

/// The signing keys of one process. See the module docs.
pub struct KeyRing {
    current: RwLock<Arc<Snapshot>>,
    /// `None` for a single-key ring (no master keys, or a test): nothing to reload.
    storage: Option<Arc<Storage>>,
    /// One reload at a time.
    reload_lock: tokio::sync::Mutex<()>,
    /// Held across an unknown-`kid` reload, so concurrent callers wait for it and then see its result.
    unknown_kid_gate: tokio::sync::Mutex<ReloadGate>,
    reloads: AtomicU64,
    last_no_signer_alert: Mutex<Option<Instant>>,
}

impl KeyRing {
    fn with(snapshot: Snapshot, storage: Option<Arc<Storage>>) -> Arc<Self> {
        Arc::new(Self {
            current: RwLock::new(Arc::new(snapshot)),
            storage,
            reload_lock: tokio::sync::Mutex::new(()),
            unknown_kid_gate: tokio::sync::Mutex::new(ReloadGate::default()),
            reloads: AtomicU64::new(0),
            last_no_signer_alert: Mutex::new(None),
        })
    }

    /// A ring of one key that never reloads: single-key mode, and tests.
    pub fn new_static(signer: Arc<RsaKeyPair>) -> Arc<Self> {
        // An RSA key made by this process always has a usable public half.
        let snapshot = Snapshot::build(0, Some(&signer), &[]).unwrap_or(Snapshot {
            epoch: 0,
            signer: None,
            verifiers: HashMap::new(),
            jwks: Vec::new(),
        });
        Self::with(snapshot, None)
    }

    /// A ring of one key made of its parts, never reloaded.
    pub(crate) fn from_snapshot(snapshot: Snapshot) -> Arc<Self> {
        Self::with(snapshot, None)
    }

    /// The ring the boot decided on. With `storage` it reloads from the table; without, it is
    /// single-key ([`BootKeys::source`] is `SingleKey`).
    pub fn from_boot(storage: Option<Arc<Storage>>, boot: &BootKeys) -> Arc<Self> {
        let snapshot =
            Snapshot::build(boot.epoch, Some(&boot.signer), &boot.others).unwrap_or(Snapshot {
                epoch: boot.epoch,
                signer: None,
                verifiers: HashMap::new(),
                jwks: Vec::new(),
            });
        Self::with(snapshot, storage)
    }

    /// The current snapshot.
    pub fn snapshot(&self) -> Arc<Snapshot> {
        match self.current.read() {
            Ok(guard) => Arc::clone(&guard),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    fn swap(&self, snapshot: Snapshot) {
        let next = Arc::new(snapshot);
        match self.current.write() {
            Ok(mut guard) => *guard = next,
            Err(poisoned) => *poisoned.into_inner() = next,
        }
    }

    /// The epoch of the current snapshot.
    pub fn epoch(&self) -> i64 {
        self.snapshot().epoch()
    }

    /// The JWKS: the signer first, then the other published keys.
    pub fn jwks(&self) -> Jwks {
        Jwks {
            keys: self.snapshot().jwks.clone(),
        }
    }

    /// Sign claims (an ID token, an access token) with the active key. [`Error::NoSigner`] when
    /// the ring has none.
    pub fn sign_claims<T: Serialize>(&self, claims: &T) -> Result<String> {
        self.snapshot().sign(claims)
    }

    /// How many reloads this ring has started (tests; metrics later).
    pub fn reload_count(&self) -> u64 {
        self.reloads.load(Ordering::Relaxed)
    }

    /// Read the table and swap in a new snapshot. A failure keeps the last snapshot.
    pub async fn reload(&self) -> Result<ReloadOutcome> {
        let Some(storage) = &self.storage else {
            return Ok(ReloadOutcome::Static);
        };
        let _one_at_a_time = self.reload_lock.lock().await;
        self.reloads.fetch_add(1, Ordering::Relaxed);
        let store = storage.signing_keys();
        // The epoch first: a change that commits while the rows are read leaves this snapshot one
        // epoch behind, and the next poll reloads again.
        let epoch = store.epoch().await?;
        let rows = store.list().await?;
        let (active, others) = open_rows(storage.secret_box(), &rows, Utc::now());
        let previous = self.snapshot();
        if let Some(active) = active {
            self.swap(Snapshot::build(epoch, Some(&active), &others)?);
            tracing::info!(epoch, kid = %active.kid, published = others.len() + 1, "Key ring reloaded");
            return Ok(ReloadOutcome::Swapped);
        }
        // No usable active key.
        let previous_kid = previous.signer_kid().map(str::to_string);
        let previous_gone = match &previous_kid {
            None => true,
            Some(kid) => rows.iter().find(|r| &r.kid == kid).is_none_or(|r| {
                !r.status.is_some_and(KeyStatus::is_published) || r.private_sealed.is_none()
            }),
        };
        let reason = if previous_gone {
            "the previous signer was revoked or wiped and no key replaced it"
        } else {
            "no usable active key in the table; keeping the previous ring"
        };
        self.note_no_signer(storage, reason, previous_kid.as_deref())
            .await;
        if previous_gone {
            self.swap(Snapshot::build(epoch, None, &others)?);
            Ok(ReloadOutcome::NoSigner)
        } else {
            Ok(ReloadOutcome::KeptPrevious)
        }
    }

    /// Log, and audit once an hour, that a reload found no usable signer.
    async fn note_no_signer(
        &self,
        storage: &Storage,
        reason: &'static str,
        previous_kid: Option<&str>,
    ) {
        let due = {
            let mut last = match self.last_no_signer_alert.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            let due = last.is_none_or(|t| t.elapsed() >= NO_SIGNER_AUDIT_EVERY);
            if due {
                *last = Some(Instant::now());
            }
            due
        };
        if !due {
            tracing::debug!(reason, "Key ring: still no usable signer");
            return;
        }
        tracing::error!(
            reason,
            previous_kid,
            "Key ring: no usable active signing key"
        );
        let event = AuditEvent::new(audit_key::SIGNING_KEY_NO_ACTIVE_SIGNER)
            .actor(AuditActor::system("signing-keys"))
            .metadata(serde_json::json!({ "reason": reason, "previous_kid": previous_kid }));
        if let Err(e) = storage.audit().record_event(&event).await {
            tracing::error!(error = %e, "Key ring: could not audit the missing signer");
        }
    }

    /// Reload because a token named a `kid` the ring does not hold: at most one reload every 5
    /// seconds per instance, and callers that arrive during one wait for it, then retry against
    /// the snapshot it swapped in (so a flood of random `kid`s costs one query per 5 seconds).
    pub async fn reload_rate_limited(&self) {
        let mut gate = self.unknown_kid_gate.lock().await;
        if gate
            .last
            .is_some_and(|t| t.elapsed() < UNKNOWN_KID_RELOAD_EVERY)
        {
            return;
        }
        gate.last = Some(Instant::now());
        if let Err(e) = self.reload().await {
            tracing::warn!(error = %e, "Key ring: reload on an unknown kid failed; keeping the last ring");
        }
    }

    /// Reload when the table's epoch differs from the snapshot's.
    async fn reload_if_changed(&self) {
        let Some(storage) = &self.storage else { return };
        match storage.signing_keys().epoch().await {
            Ok(epoch) if epoch == self.epoch() => {}
            Ok(_) => {
                if let Err(e) = self.reload().await {
                    tracing::warn!(error = %e, "Key ring: reload failed; keeping the last ring");
                }
            }
            Err(e) => tracing::warn!(error = %e, "Key ring: could not read the epoch"),
        }
    }

    /// Start the background refresh: the epoch poll, and (unless switched off) the `LISTEN` task.
    /// Both stop when `shutdown` turns true. A single-key ring starts nothing.
    pub fn spawn_refresh(
        self: &Arc<Self>,
        database_url: String,
        config: RefreshConfig,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Vec<tokio::task::JoinHandle<()>> {
        if self.storage.is_none() {
            return Vec::new();
        }
        let mut tasks = Vec::new();
        let ring = Arc::clone(self);
        let mut stop = shutdown.clone();
        tasks.push(tokio::spawn(async move {
            let mut tick = tokio::time::interval(config.poll_every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = stop.changed() => return,
                    _ = tick.tick() => ring.reload_if_changed().await,
                }
            }
        }));
        if config.listener {
            let ring = Arc::clone(self);
            let mut stop = shutdown;
            tasks.push(tokio::spawn(async move {
                ring.listen(&database_url, &mut stop).await;
            }));
        }
        tasks
    }

    /// Hold a dedicated connection, `LISTEN`, reload on every notification and on every
    /// (re)connect; reconnect with backoff. Needs a direct Postgres connection: a transaction-pooling
    /// proxy cannot `LISTEN`, and the poll covers that.
    async fn listen(&self, database_url: &str, stop: &mut tokio::sync::watch::Receiver<bool>) {
        let mut backoff = Duration::from_secs(1);
        loop {
            match ChangeListener::connect(database_url).await {
                Ok(mut listener) => {
                    backoff = Duration::from_secs(1);
                    // A change may have committed while we were not subscribed.
                    self.reload_if_changed().await;
                    loop {
                        tokio::select! {
                            _ = stop.changed() => return,
                            note = listener.recv() => match note {
                                Ok(_) => {
                                    if let Err(e) = self.reload().await {
                                        tracing::warn!(error = %e, "Key ring: reload after a notification failed");
                                    }
                                }
                                Err(e) => {
                                    tracing::warn!(error = %e, "Key ring: listener connection lost; reconnecting");
                                    break;
                                }
                            },
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "Key ring: could not listen; the poll covers it")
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
