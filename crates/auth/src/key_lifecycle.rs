//! Signing-key lifecycle (Wave 4 item 1, commit K3): the promotion run and the audit trail of
//! every state change.
//!
//! One run ([`run_once`]) takes the storage's advisory lock twice, in two transactions: the first
//! makes a due `pending` key `active` and retires the old signer (design D3 sets how long it keeps
//! verifying, [`retire_window`]), the second expires the `retired` keys whose window has closed
//! and wipes their private half. Each change is audited (`SigningKey.Activated`, `.Retired`) and
//! the instance's own ring reloads at once; the other instances follow through the notification
//! the storage sent, or the epoch poll. [`spawn`] runs it every minute beside the webhook worker.
//!
//! Audit events carry the `kid` as the target and never a key.

use std::sync::Arc;
use std::time::Duration;

use treato_common::audit::{key as audit_key, AuditActor, AuditEvent, AuditTarget};
use treato_common::mobile_auth::HEALTH_ACCESS_TTL_SECS;
use treato_common::{Error, Result, SecretBox};
use treato_storage::signing_keys::NewKey;
use treato_storage::Storage;

use crate::key_ring::KeyRing;

/// How often the promotion task runs.
pub const PROMOTION_EVERY: Duration = Duration::from_secs(60);

/// Added to the longest token life: clock skew and the slowest verifier's cache.
const RETIRE_MARGIN: Duration = Duration::from_secs(15 * 60);

/// How long a retired key stays in the JWKS (design D3): the longest access-token life
/// (`access_ttl_secs`, `impersonation_ttl_secs` or the Health token's) plus 15 minutes, so a token
/// signed just before the switch verifies until its `exp`.
pub fn retire_window(access_ttl_secs: u64, impersonation_ttl_secs: u64) -> Duration {
    let longest = access_ttl_secs
        .max(impersonation_ttl_secs)
        .max(HEALTH_ACCESS_TTL_SECS);
    Duration::from_secs(longest) + RETIRE_MARGIN
}

/// Generate a key (on the blocking pool: RSA key generation takes seconds) and seal it for the
/// table. Fails without master keys: a key is never stored unsealed. The private half exists in
/// the clear only inside this call.
pub async fn new_sealed_key(secret_box: &Arc<SecretBox>) -> Result<NewKey> {
    let secret_box = Arc::clone(secret_box);
    tokio::task::spawn_blocking(move || {
        let key = crate::keys::RsaKeyPair::generate()?;
        let private_sealed = key.seal(&secret_box)?;
        Ok(NewKey {
            kid: key.kid.clone(),
            private_sealed,
        })
    })
    .await
    .map_err(|_| Error::Config("the key generation task did not finish".to_string()))?
}

/// What one run changed.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RunReport {
    pub activated: Option<String>,
    pub retired: Option<String>,
    pub expired: Vec<String>,
}

/// A system-actor event about one key (`metadata` must hold no key material).
fn event(key: &str, kid: &str, metadata: serde_json::Value) -> AuditEvent {
    AuditEvent::new(key)
        .actor(AuditActor::system("signing-keys"))
        .target(AuditTarget::new("signing_key", kid))
        .metadata(metadata)
}

/// Record `event`; a failure is logged, never fatal (the state change has already committed).
pub async fn record(storage: &Storage, event: &AuditEvent) {
    if let Err(e) = storage.audit().record_event(event).await {
        tracing::error!(error = %e, key = %event.key, "Failed to audit a signing key change");
    }
}

/// `SigningKey.Created` for the boot import or a loopback-generated key.
pub(crate) async fn audit_boot_created(storage: &Storage, kid: &str, source: &str) {
    record(
        storage,
        &event(
            audit_key::SIGNING_KEY_CREATED,
            kid,
            serde_json::json!({ "status": "active", "source": source }),
        ),
    )
    .await;
}

/// One promotion run: activate a due key, expire what has run out, audit each step, reload the
/// ring (when given) if anything changed. Safe on several instances at once.
pub async fn run_once(
    storage: &Storage,
    ring: Option<&KeyRing>,
    retire_for: Duration,
) -> Result<RunReport> {
    let store = storage.signing_keys();
    let mut report = RunReport::default();
    if let Some(promoted) = store.promote_due(retire_for).await? {
        record(
            storage,
            &event(
                audit_key::SIGNING_KEY_ACTIVATED,
                &promoted.activated,
                serde_json::json!({ "status": "active", "via": "promotion" }),
            ),
        )
        .await;
        if let Some(old) = &promoted.retired {
            record(
                storage,
                &event(
                    audit_key::SIGNING_KEY_RETIRED,
                    old,
                    serde_json::json!({ "status": "retired", "verify_until": promoted.verify_until }),
                ),
            )
            .await;
        }
        tracing::info!(kid = %promoted.activated, retired = ?promoted.retired, "Signing key promoted");
        report.activated = Some(promoted.activated);
        report.retired = promoted.retired;
    }
    report.expired = store.expire_due().await?;
    for kid in &report.expired {
        tracing::info!(%kid, "Signing key expired and its private half wiped");
    }
    if report.activated.is_some() || !report.expired.is_empty() {
        if let Some(ring) = ring {
            if let Err(e) = ring.reload().await {
                tracing::warn!(error = %e, "Key ring: reload after a promotion run failed");
            }
        }
    }
    Ok(report)
}

/// Run [`run_once`] every [`PROMOTION_EVERY`] until `shutdown` turns true. A failed run is logged
/// and the next one tries again.
pub fn spawn(
    storage: Arc<Storage>,
    ring: Arc<KeyRing>,
    retire_for: Duration,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(PROMOTION_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = tick.tick() => {
                    if let Err(e) = run_once(&storage, Some(&ring), retire_for).await {
                        tracing::warn!(error = %e, "Signing key promotion run failed");
                    }
                }
            }
        }
    })
}
