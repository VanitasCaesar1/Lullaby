//! The budgets of the setup-link portal's front door (enterprise SSO phase D, D5): sends per
//! link, requests per client address, and wrong fresh codes per link. Windows are fixed (a counter
//! per window number) and the counters are atomic in the cache. A cache that cannot be read is a
//! `503`: attempt limiting must never silently stop. They are the portal's own: nothing here
//! shares a counter with the sign-in lockout or the link-proof limits.

use uuid::Uuid;

use crate::error::ApiError;
use crate::AppState;

const SENDS_PER_LINK_HOUR: u64 = 5;
const REQUESTS_PER_ADDRESS: u64 = 20;
const ADDRESS_WINDOW_SECS: u64 = 600;
const FRESH_FAILURES_PER_LINK_HOUR: u64 = 10;
const HOUR_SECS: u64 = 3600;

fn now_secs() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp()).unwrap_or(0)
}

fn window_key(kind: &str, id: &str, window_secs: u64) -> String {
    format!("setup_{kind}:{id}:{}", now_secs() / window_secs)
}

pub(super) fn cache_unavailable() -> ApiError {
    ApiError::coded(
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        "service_unavailable",
        "The setup page is temporarily unavailable",
    )
}

fn rate_limited() -> ApiError {
    ApiError::coded(
        axum::http::StatusCode::TOO_MANY_REQUESTS,
        "setup_rate_limited",
        "Too many requests. Try again later",
    )
}

/// Count one use of `key` and say whether it is within `limit`.
async fn within(state: &AppState, key: &str, ttl: u64, limit: u64) -> Result<bool, ApiError> {
    match state.cache.incr_with_ttl(key, ttl).await {
        Ok(Some(count)) => Ok(count <= limit),
        Ok(None) => Err(cache_unavailable()),
        Err(e) => {
            tracing::error!(error = %e, "Setup portal budget unavailable");
            Err(cache_unavailable())
        }
    }
}

/// 20 requests per client address per 10 minutes, for the two public routes.
pub(super) async fn client_budget(state: &AppState, ip: &str) -> Result<(), ApiError> {
    let ip = if ip.is_empty() { "unknown" } else { ip };
    let key = window_key("ip", ip, ADDRESS_WINDOW_SECS);
    if within(state, &key, ADDRESS_WINDOW_SECS, REQUESTS_PER_ADDRESS).await? {
        Ok(())
    } else {
        Err(rate_limited())
    }
}

/// 5 codes sent per link per hour (the open and the fresh codes share it).
pub(super) async fn send_budget(state: &AppState, link_id: Uuid) -> Result<(), ApiError> {
    let key = window_key("send", &link_id.to_string(), HOUR_SECS);
    if within(state, &key, HOUR_SECS, SENDS_PER_LINK_HOUR).await? {
        Ok(())
    } else {
        Err(rate_limited())
    }
}

fn fresh_fail_key(link_id: Uuid) -> String {
    window_key("fresh_fail", &link_id.to_string(), HOUR_SECS)
}

/// True once a link's wrong fresh codes have reached ten in this hour.
pub(super) async fn fresh_locked(state: &AppState, link_id: Uuid) -> Result<bool, ApiError> {
    if !state.cache.is_available().await {
        return Err(cache_unavailable());
    }
    let count = state
        .cache
        .get_count(&fresh_fail_key(link_id))
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Setup portal fresh-code counter unavailable");
            cache_unavailable()
        })?;
    Ok(count.unwrap_or(0) >= FRESH_FAILURES_PER_LINK_HOUR)
}

/// Count a wrong fresh code; true when it was the one that reached the limit.
pub(super) async fn record_fresh_failure(
    state: &AppState,
    link_id: Uuid,
) -> Result<bool, ApiError> {
    let key = fresh_fail_key(link_id);
    let within_limit = within(state, &key, HOUR_SECS, FRESH_FAILURES_PER_LINK_HOUR - 1).await?;
    Ok(!within_limit)
}

/// The key that holds the newest code request id of a link's open (sign-in) code.
pub(super) fn open_key(link_id: Uuid) -> String {
    format!("setup_otp:open:{link_id}")
}

/// The key that holds the newest code request id of a session's fresh code.
pub(super) fn fresh_key(session_id: Uuid) -> String {
    format!("setup_otp:fresh:{session_id}")
}
