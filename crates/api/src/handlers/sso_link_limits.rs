//! The limits on first-link proofs (enterprise SSO design §A.11). They have counters of their
//! own in Dragonfly, apart from the sign-in lockout and from `reauth`'s budget: a hostile IdP
//! that spends them locks nobody out of `/login`.
//!
//! | Limit | Window | Effect |
//! |---|---|---|
//! | 5 failures per pending link | the link's 10 minutes | `proof_attempts_exceeded` (the row counts) |
//! | 10 failures per account | an hour | `proof_attempts_exceeded` |
//! | 20 failures per account | 30 days | link proofs for the account stop until the holder allows them again (`POST /account/sso-links/allow`) |
//! | 20 attempts per IP | 10 minutes | `proof_attempts_exceeded` |
//! | 50 failures per organization | an hour | the organization's proofs pause for an hour (`sso_link_paused`), owners are told |
//!
//! Windows are fixed (a counter per window number), so a window ends when it ends and a counter
//! never lives on because failures keep coming. A missing cache refuses the proof: attempt
//! limiting must never silently stop.

use std::sync::LazyLock;

use uuid::Uuid;

use crate::error::ApiError;
use crate::ratelimit::AdminRateLimiter;
use crate::AppState;

const ACCOUNT_HOUR_LIMIT: u64 = 10;
const ACCOUNT_MONTH_LIMIT: u64 = 20;
const ORG_HOUR_LIMIT: u64 = 50;
const HOUR_SECS: u64 = 3600;
const MONTH_SECS: u64 = 30 * 86_400;
/// How long an organization's proofs stay paused.
pub(super) const PAUSE_SECS: u64 = HOUR_SECS;

/// 20 attempts per IP per 10 minutes. The fallback map is only used with no cache, and a
/// missing cache refuses the proof before this is asked.
static IP_ATTEMPTS: LazyLock<AdminRateLimiter> =
    LazyLock::new(|| AdminRateLimiter::named("sso_link_ip", 20, 600));

/// Why a proof is refused before it is looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refused {
    /// Too many failures or attempts: `429 proof_attempts_exceeded`.
    TooMany,
    /// The organization's proofs are paused: `503 sso_link_paused`.
    Paused,
    /// The counters cannot be read: `503 service_unavailable`.
    Unavailable,
}

impl From<Refused> for ApiError {
    fn from(r: Refused) -> Self {
        use axum::http::StatusCode;
        match r {
            Refused::TooMany => ApiError::coded(
                StatusCode::TOO_MANY_REQUESTS,
                "proof_attempts_exceeded",
                "Too many attempts. Try again later.",
            ),
            Refused::Paused => ApiError::coded(
                StatusCode::SERVICE_UNAVAILABLE,
                "sso_link_paused",
                "Linking accounts to your organization's sign-in is paused for now.",
            ),
            Refused::Unavailable => ApiError::coded(
                StatusCode::SERVICE_UNAVAILABLE,
                "service_unavailable",
                "Sign-in is temporarily unavailable",
            ),
        }
    }
}

fn now_secs() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp()).unwrap_or(0)
}

/// A counter key in the window that holds now.
fn window_key(kind: &str, id: Uuid, window_secs: u64) -> String {
    format!("sso_link:{kind}:{id}:{}", now_secs() / window_secs)
}

pub(super) fn account_hour_key(user_id: Uuid) -> String {
    window_key("acct_h", user_id, HOUR_SECS)
}

pub(super) fn account_month_key(user_id: Uuid) -> String {
    window_key("acct_m", user_id, MONTH_SECS)
}

pub(super) fn org_hour_key(org_id: Uuid) -> String {
    window_key("org_h", org_id, HOUR_SECS)
}

pub(super) fn org_over_key(org_id: Uuid) -> String {
    window_key("org_over", org_id, MONTH_SECS)
}

/// The pause flag of an organization (set for [`PAUSE_SECS`]).
pub(super) fn org_pause_key(org_id: Uuid) -> String {
    format!("sso_link:paused:{org_id}")
}

async fn count(state: &AppState, key: &str) -> Result<u64, Refused> {
    let count = state.cache.get_count(key).await.map_err(|e| {
        tracing::error!(error = %e, "Link-proof counter unreadable");
        Refused::Unavailable
    })?;
    Ok(count.unwrap_or(0))
}

/// Refuse the proof when the organization is paused, or the account or `ip` has used its budget.
/// Counts one attempt for `ip`; failures are counted by [`record_failure`].
pub(super) async fn gate(
    state: &AppState,
    org_id: Uuid,
    user_id: Uuid,
    ip: &str,
) -> Result<(), Refused> {
    if !state.cache.is_available().await {
        return Err(Refused::Unavailable);
    }
    if state
        .cache
        .exists(&org_pause_key(org_id))
        .await
        .map_err(|_| Refused::Unavailable)?
    {
        return Err(Refused::Paused);
    }
    if count(state, &account_month_key(user_id)).await? >= ACCOUNT_MONTH_LIMIT
        || count(state, &account_hour_key(user_id)).await? >= ACCOUNT_HOUR_LIMIT
    {
        return Err(Refused::TooMany);
    }
    if !IP_ATTEMPTS.check_shared(&state.cache, ip).await {
        return Err(Refused::TooMany);
    }
    Ok(())
}

/// What one failed proof did to the counters.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct FailureOutcome {
    /// The account's failures this hour, this one included.
    pub account_hour: u64,
    /// This failure was the account's 20th in 30 days: its proofs stop.
    pub account_stopped: bool,
    /// This failure was the organization's 50th this hour: its proofs are paused now.
    pub org_paused: bool,
}

async fn incr(state: &AppState, key: &str, ttl: u64) -> Result<u64, Refused> {
    match state.cache.incr_with_ttl(key, ttl).await {
        Ok(Some(n)) => Ok(n),
        Ok(None) => Err(Refused::Unavailable),
        Err(e) => {
            tracing::error!(error = %e, "Link-proof counter unwritable");
            Err(Refused::Unavailable)
        }
    }
}

/// Count one failed proof against the account and the organization.
pub(super) async fn record_failure(
    state: &AppState,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<FailureOutcome, Refused> {
    let account_hour = incr(state, &account_hour_key(user_id), 2 * HOUR_SECS).await?;
    let account_month = incr(state, &account_month_key(user_id), 2 * MONTH_SECS).await?;
    let org_hour = incr(state, &org_hour_key(org_id), 2 * HOUR_SECS).await?;
    let account_stopped = account_month == ACCOUNT_MONTH_LIMIT;
    if account_stopped {
        incr(state, &org_over_key(org_id), 2 * MONTH_SECS).await?;
    }
    let mut org_paused = false;
    if org_hour >= ORG_HOUR_LIMIT {
        // Whoever sets the flag announces the pause; a second failure in the same instant does
        // not announce it again.
        org_paused = state
            .cache
            .set_if_absent(&org_pause_key(org_id), "1", PAUSE_SECS)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "Link-proof pause unwritable");
                Refused::Unavailable
            })?;
    }
    Ok(FailureOutcome {
        account_hour,
        account_stopped,
        org_paused,
    })
}

/// The holder lifts the 30-day stop (`POST /account/sso-links/allow`): the account's counters
/// for the current windows are cleared.
pub(super) async fn lift_account_stop(state: &AppState, user_id: Uuid) -> Result<(), ApiError> {
    for key in [account_month_key(user_id), account_hour_key(user_id)] {
        state
            .cache
            .delete(&key)
            .await
            .map_err(ApiError::internal_from)?;
    }
    Ok(())
}

/// What the owners' banner shows (`GET /organizations/:org_id/sso/link-status`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LinkStatus {
    /// When the pause ends, if the organization is paused.
    pub paused_until: Option<chrono::DateTime<chrono::Utc>>,
    /// Accounts whose link proofs for this organization hit the 30-day stop (20 failures) in the
    /// current 30-day window. Holders who were allowed again are still counted: the number says
    /// how hard the organization's sign-ins are being guessed, not who is locked out now.
    pub accounts_over_monthly_limit: u64,
}

pub(super) async fn status(state: &AppState, org_id: Uuid) -> Result<LinkStatus, ApiError> {
    let ttl = state
        .cache
        .ttl(&org_pause_key(org_id))
        .await
        .map_err(ApiError::internal_from)?;
    let over = state
        .cache
        .get_count(&org_over_key(org_id))
        .await
        .map_err(ApiError::internal_from)?
        .unwrap_or(0);
    Ok(LinkStatus {
        paused_until: ttl.map(|secs| chrono::Utc::now() + chrono::Duration::seconds(secs)),
        accounts_over_monthly_limit: over,
    })
}
