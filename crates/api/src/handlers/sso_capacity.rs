//! How many anonymous SSO starts one organization may have in flight (design §A.16).
//!
//! Two limits sit on `begin`, after the per-address `sso` tier (`ratelimit.rs`) and before the
//! protocol writes a login state:
//!
//! * the **organization rate**: 1200 anonymous starts a minute across every address
//!   (`PublicRateLimiter::sso_org`), so one organization's hospital-wide shift change cannot
//!   eat the shared Postgres budget;
//! * the **pending cap**: each start does `INCR sso_pending:<org>:<10-minute bucket>` in
//!   Dragonfly (TTL 20 minutes, twice a login state's life). Above [`PENDING_CAP`] the start
//!   answers `sso_busy`, counts `treato_id_sso_start_capped_total{org}` and, when
//!   `PLATFORM_ALERT_EMAIL` is set, e-mails the platform team (at most once an hour per
//!   organization).
//!
//! Re-authentications of a signed-in session (`begin_in_org`) and an IdP-initiated response are
//! not anonymous starts and are not counted.
//!
//! Without a cache the cap is not enforced (the rate limits still hold in process): there is no
//! shared counter to read, and refusing every start on a cache outage would turn that outage
//! into an SSO outage.

use axum::http::StatusCode;
use chrono::Utc;
use uuid::Uuid;

use treato_common::Organization;

use crate::error::ApiError;
use crate::AppState;

/// Pending starts of one organization in a 10-minute bucket, above which a start is refused.
pub(super) const PENDING_CAP: u64 = 20_000;
/// A bucket's length: a login state's life.
const BUCKET_SECS: i64 = 600;
/// Twice the bucket, so a counter outlives the bucket that wrote it.
const COUNTER_TTL_SECS: u64 = 1200;
/// The gap between two e-mails to the platform team about one organization.
const NOTICE_EVERY_SECS: u64 = 3600;

/// The bucket that `unix_secs` falls in.
pub(super) fn bucket_of(unix_secs: i64) -> i64 {
    unix_secs.max(0) / BUCKET_SECS
}

/// The Dragonfly key of an organization's pending counter in `bucket`.
pub(super) fn pending_key(org_id: Uuid, bucket: i64) -> String {
    format!("sso_pending:{org_id}:{bucket}")
}

fn busy(status: StatusCode) -> ApiError {
    ApiError::coded(
        status,
        "sso_busy",
        "Sign-in through your organization is busy, try again in a few minutes",
    )
}

/// Admit one anonymous start of `org`, or refuse it with `sso_busy`.
pub(super) async fn admit_start(state: &AppState, org: &Organization) -> Result<(), ApiError> {
    let within_rate = state
        .public_rate_limiter
        .sso_org()
        .check_shared(&state.cache, &org.id.to_string())
        .await;
    if !within_rate {
        tracing::warn!(org_id = %org.id, "SSO start rate of an organization exceeded");
        return Err(busy(StatusCode::TOO_MANY_REQUESTS));
    }

    let key = pending_key(org.id, bucket_of(Utc::now().timestamp()));
    let pending = match state.cache.incr_with_ttl(&key, COUNTER_TTL_SECS).await {
        Ok(Some(count)) => count,
        Ok(None) => return Ok(()),
        Err(e) => {
            tracing::warn!(org_id = %org.id, error = %e, "SSO pending counter unavailable; start admitted");
            return Ok(());
        }
    };
    if pending <= PENDING_CAP {
        return Ok(());
    }

    super::metrics::count_sso_start_capped(org.id);
    tracing::error!(org_id = %org.id, pending, "SSO pending sign-ins are over the cap; start refused");
    notify_platform(state, org).await;
    Err(busy(StatusCode::SERVICE_UNAVAILABLE))
}

/// E-mail the platform team about a capped organization, once an hour per organization. Never
/// fails the request.
async fn notify_platform(state: &AppState, org: &Organization) {
    let to = state.config.security.platform_alert_email.trim();
    if to.is_empty() {
        return;
    }
    let key = format!("sso_busy_notice:{}", org.id);
    // `SET NX` claims the hour: no cache, or a claim already made, sends nothing.
    if !matches!(
        state
            .cache
            .set_if_absent(&key, "1", NOTICE_EVERY_SECS)
            .await,
        Ok(true)
    ) {
        return;
    }
    let detail = format!(
        "Organization id {}. More than {PENDING_CAP} sign-ins through its identity provider are \
         pending, so new starts are refused with sso_busy until the 10-minute window passes. \
         Check for a sign-in loop or abuse.",
        org.id
    );
    if let Err(e) = state
        .email_service
        .send_owner_security_notice(
            to,
            None,
            &org.name,
            "An organization's SSO start cap was reached",
            &detail,
        )
        .await
    {
        tracing::warn!(org_id = %org.id, error = %e, "Platform notice about the SSO cap not sent");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_are_ten_minutes_and_keys_name_the_organization() {
        assert_eq!(bucket_of(0), 0);
        assert_eq!(bucket_of(599), 0);
        assert_eq!(bucket_of(600), 1);
        assert_eq!(bucket_of(-5), 0);
        let org = Uuid::nil();
        assert_eq!(
            pending_key(org, 7),
            "sso_pending:00000000-0000-0000-0000-000000000000:7"
        );
    }
}
