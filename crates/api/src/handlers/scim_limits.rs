//! The failed-authentication limiter of the SCIM routes (phase E2a, review fix S3).
//!
//! It follows `sso_link_limits.rs`: a read-only gate that runs before any database read, failures
//! counted apart, a lock set with `set_if_absent`, and a cache outage that **refuses** (never
//! counts in process). It is keyed on **(client address, directory id)**, so random
//! `/scim/v2/<uuid>` probes lock only the prober's own pair, and an IdP's shared egress address is
//! never locked by someone else's directory.
//!
//! | Limit | Window | Effect |
//! |---|---|---|
//! | 20 failed authentications per (address, directory) | a minute (fixed window) | the pair is refused `429` for 10 minutes |
//! | an unknown token hash | 5 minutes | answered `401` from the cache, no database read |

use uuid::Uuid;

use crate::AppState;

/// Failures a pair may make in a window before it is locked.
pub const FAILURES_PER_WINDOW: u64 = 20;
/// The failure window.
pub const WINDOW_SECS: u64 = 60;
/// How long a locked pair stays refused.
pub const LOCK_SECS: u64 = 600;
/// How long an unknown token hash is remembered.
pub const NEGATIVE_TTL_SECS: u64 = 300;

/// Why a request is refused before it is looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The (address, directory) pair is locked: `429`, retry after this many seconds.
    Locked(u64),
    /// The cache cannot count: `503`. Attempt limiting must never silently stop.
    Unavailable,
}

fn now_secs() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp()).unwrap_or(0)
}

fn pair(ip: &str, directory_id: Uuid) -> String {
    let ip = if ip.is_empty() { "unknown" } else { ip };
    format!("{directory_id}:{ip}")
}

fn fail_key(ip: &str, directory_id: Uuid) -> String {
    format!(
        "scim:fail:{}:{}",
        pair(ip, directory_id),
        now_secs() / WINDOW_SECS
    )
}

fn lock_key(ip: &str, directory_id: Uuid) -> String {
    format!("scim:lock:{}", pair(ip, directory_id))
}

fn negative_key(token_hash: &str) -> String {
    format!("scim:neg:{token_hash}")
}

/// The read-only gate: refuses a locked pair, or any request while the cache is down. It reads
/// the cache only, so a locked pair costs no database read.
pub async fn gate(state: &AppState, ip: &str, directory_id: Uuid) -> Result<(), Refused> {
    if !state.cache.is_available().await {
        return Err(Refused::Unavailable);
    }
    let key = lock_key(ip, directory_id);
    match state.cache.exists(&key).await {
        Ok(false) => Ok(()),
        Ok(true) => {
            let left = state
                .cache
                .ttl(&key)
                .await
                .ok()
                .flatten()
                .and_then(|s| u64::try_from(s).ok())
                .filter(|s| *s > 0)
                .unwrap_or(LOCK_SECS);
            Err(Refused::Locked(left))
        }
        Err(e) => {
            tracing::error!(error = %e, "SCIM lock unreadable");
            Err(Refused::Unavailable)
        }
    }
}

/// Count one failed authentication. The failure that reaches the limit sets the ten-minute lock.
pub async fn record_failure(state: &AppState, ip: &str, directory_id: Uuid) -> Result<(), Refused> {
    let count = match state
        .cache
        .incr_with_ttl(&fail_key(ip, directory_id), 2 * WINDOW_SECS)
        .await
    {
        Ok(Some(n)) => n,
        Ok(None) => return Err(Refused::Unavailable),
        Err(e) => {
            tracing::error!(error = %e, "SCIM failure counter unwritable");
            return Err(Refused::Unavailable);
        }
    };
    if count >= FAILURES_PER_WINDOW {
        state
            .cache
            .set_if_absent(&lock_key(ip, directory_id), "1", LOCK_SECS)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "SCIM lock unwritable");
                Refused::Unavailable
            })?;
    }
    Ok(())
}

/// Whether this token hash was found unknown in the last five minutes.
pub async fn is_known_bad(state: &AppState, token_hash: &str) -> Result<bool, Refused> {
    state
        .cache
        .exists(&negative_key(token_hash))
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "SCIM negative cache unreadable");
            Refused::Unavailable
        })
}

/// Remember an unknown token hash for five minutes. A failed write only costs a later read.
pub async fn remember_bad(state: &AppState, token_hash: &str) {
    if let Err(e) = state
        .cache
        .set(&negative_key(token_hash), "1", NEGATIVE_TTL_SECS)
        .await
    {
        tracing::warn!(error = %e, "SCIM negative cache unwritable");
    }
}
