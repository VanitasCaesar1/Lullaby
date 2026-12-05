//! The 72-hour hold on removing second factors after a recovery that proved no backup code
//! (review N2, 3 Nov 2026; design `site/content/docs/concepts/step-up.mdx`, "Round 3").
//!
//! A recovery ([`super::recovery_ladder`]) that proves a code to the phone and a code to the inbox
//! (what a SIM swap plus a mailbox takeover gives) must not strip the owner's passkeys, app and
//! backup codes at once: the thief would then own every factor. Like Google and GitHub, the
//! password is reset and the account stays protected by its factors, and their removal waits
//! [`HOLD_HOURS`] hours, while the owner is told on every channel and can cancel. A recovery that
//! includes a backup code (a secret only the owner saved) removes them at once, as before.
//!
//! - Placed by `POST /recovery/complete` ([`place`]).
//! - Cancelled by any sign-in with a passkey ([`on_passkey_used`]) or an accepted authenticator
//!   code ([`on_totp_used`]), by the link in the notices (`POST /recovery/hold/cancel`) or by the
//!   signed-in action (`POST /account/recovery-hold/cancel`). A cancel also closes every open
//!   recovery attempt of the account.
//! - Executed by [`run_due`] (the worker, [`spawn_worker`]): one transaction removes the
//!   passkeys, the app and the backup codes, then the audit rows, the emails and the sign-out of
//!   every session follow.
//!
//! Notices ([`notify`]): a push through the `Security.Alert` hook (account alert path) and an
//! e-mail with the cancel link to every address of the account, when a recovery starts (only for
//! an account that has a second factor), when its first rung is proven, and when the hold is
//! placed. There is no SMS notice: the SMS service sends verification codes only, with no
//! free-text message.

use axum::{extract::State, Extension, Json};
use chrono::{DateTime, Duration, Utc};
use lullaby_common::{AuditAction, AuditLog, User};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::security_alert::{self, AlertKind};
use crate::error::{ApiError, ErrorCode};
use crate::AppState;

/// How long the removal of the factors waits.
pub const HOLD_HOURS: i64 = 72;
/// A cancel token outlives the hold by a day.
const CANCEL_TOKEN_DAYS: i64 = 4;
/// Seconds between the worker's passes.
const TICK_SECS: u64 = 300;
/// Holds executed per pass.
const BATCH: i64 = 50;
/// A start or first-rung notice is sent at most once an hour per account: the route is public.
const NOTICE_WINDOW_SECS: u64 = 3600;

/// What a notice says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    /// A recovery was started for the account.
    Started,
    /// The first rung of a recovery was proven.
    FirstRung,
    /// The hold was placed: the password is reset, the factors go at the given time.
    HoldPlaced(DateTime<Utc>),
}

impl Stage {
    fn key(self) -> &'static str {
        match self {
            Stage::Started => "started",
            Stage::FirstRung => "first_rung",
            Stage::HoldPlaced(_) => "hold_placed",
        }
    }

    fn alert(self) -> AlertKind {
        match self {
            Stage::Started | Stage::FirstRung => AlertKind::RecoveryStarted,
            Stage::HoldPlaced(_) => AlertKind::RecoveryFactorHold,
        }
    }

    pub(crate) fn text(self, cancel_url: &str) -> (String, String) {
        match self {
            Stage::Started => (
                "Someone started to recover your account".to_string(),
                format!(
                    "Someone asked to recover your account with a code sent to your phone or \
                     email. If that was you, carry on. If it was not you, act now. Sign in with \
                     your passkey or authenticator app to stop it, or use the link in this \
                     email: {cancel_url}"
                ),
            ),
            Stage::FirstRung => (
                "A recovery of your account is under way".to_string(),
                format!(
                    "Someone has proven a code sent to your phone or email while recovering your \
                     account. If it was not you, act now. Sign in with your passkey or \
                     authenticator app to stop it, or use the link in this email: {cancel_url}"
                ),
            ),
            Stage::HoldPlaced(at) => (
                "Your password was reset; your sign-in methods are removed in 72 hours".to_string(),
                format!(
                    "Your account was recovered with codes sent to your phone and email, and its \
                     password was reset. Your passkeys, authenticator app and backup codes stay \
                     until {} UTC, then they are removed. If this was not you, act now. Sign in \
                     with your passkey or authenticator app to stop it, or use the link in this \
                     email: {cancel_url}",
                    at.format("%d %b %Y %H:%M")
                ),
            ),
        }
    }
}

/// Tell the account's owner on every channel that a recovery is under way, with a link that
/// cancels it. A failure is logged: the recovery itself goes on (and the hold protects the
/// factors whether or not a notice arrived).
pub(crate) async fn notify(state: &AppState, user: &User, stage: Stage) {
    if !matches!(stage, Stage::HoldPlaced(_)) {
        let key = format!("recovery_notice:{}:{}", stage.key(), user.id);
        match state
            .cache
            .set_if_absent(&key, "1", NOTICE_WINDOW_SECS)
            .await
        {
            Ok(false) => return,
            Ok(true) => {}
            // No cache, no limit: the route that raises these is public, so an unlimited notice
            // would be a way to mail the owner without end. The hold notice (below the limit
            // check) and the factors themselves do not depend on it.
            Err(e) => {
                tracing::warn!(error = %e, "Recovery notice limit unavailable; notice skipped");
                return;
            }
        }
    }
    let token = state.jwt_service.create_refresh_token();
    if let Err(e) = state
        .storage
        .recovery()
        .issue_cancel_token(user.id, &token, Duration::days(CANCEL_TOKEN_DAYS))
        .await
    {
        tracing::error!(user_id = %user.id, error = %e, "Recovery cancel token not stored");
        return;
    }
    // The push: the audit event fires `Security.Alert`; the text of the push is fixed.
    security_alert::raise_account(state, None, stage.alert(), user.id, false).await;
    let (headline, detail) = stage.text(&state.email_service.recovery_cancel_url(&token));
    security_alert::send_account_text(state, user, &headline, &detail).await;
}

/// The step-up purpose of the proof that signs other sessions out during a hold. A factor-only
/// purpose (`FACTOR_ONLY_STEP_UP_PURPOSES`): a code to the phone or inbox mints none.
pub(crate) const REVOKE_PURPOSE: &str = "session_revoke_held";

/// Signing another session of `user_id` out while a hold is active needs a proof made with a
/// passkey or the authenticator app ([`REVOKE_PURPOSE`]): whoever holds a session (a recovery
/// leaves the account with the factors still on it) must not sign the owner out of theirs to
/// silence the notices. Spends the proof; `Ok` at once when no hold is active. `403
/// step_up_required` with the purpose otherwise.
pub(crate) async fn require_proof_to_sign_others_out(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    user_id: Uuid,
    claims: Option<&lullaby_core::Claims>,
) -> Result<(), ApiError> {
    let held = state
        .storage
        .recovery()
        .active_factor_hold(user_id)
        .await
        .map_err(ApiError::internal_from)?
        .is_some();
    if !held {
        return Ok(());
    }
    super::step_up::spend_factor_change_proof(state, headers, user_id, claims, REVOKE_PURPOSE).await
}

/// Whether recovering `user` with `proofs` removes the factors only after the hold: the account
/// has a passkey or the app, and no backup code was proven.
pub(crate) fn holds_factors(user: &User, proofs: &[String]) -> bool {
    (user.has_totp() || user.has_passkeys())
        && !proofs
            .iter()
            .any(|p| p == super::recovery_ladder::BACKUP_CODE)
}

/// Place the hold for `user` and tell them. Returns its time.
pub(crate) async fn place(state: &AppState, user: &User) -> lullaby_common::Result<DateTime<Utc>> {
    let hold = state
        .storage
        .recovery()
        .place_factor_hold(user.id, Utc::now() + Duration::hours(HOLD_HOURS))
        .await?;
    tracing::info!(
        user_id = %user.id,
        execute_after = %hold.execute_after,
        "Recovery hold placed on the second factors"
    );
    notify(state, user, Stage::HoldPlaced(hold.execute_after)).await;
    Ok(hold.execute_after)
}

/// An accepted authenticator code of `user_id`: the owner is there, so the hold and any open
/// recovery end. Never fails the sign-in.
pub(crate) async fn on_totp_used(state: &AppState, user_id: Uuid) {
    match state
        .storage
        .recovery()
        .cancel_recovery(user_id, "totp_used")
        .await
    {
        Ok(done) => announce_cancel(state, &done).await,
        Err(e) => tracing::error!(user_id = %user_id, error = %e, "Recovery cancel failed"),
    }
}

/// A verified passkey assertion for passkey `passkey_id`: as [`on_totp_used`].
pub(crate) async fn on_passkey_used(state: &AppState, passkey_id: Uuid) {
    match state
        .storage
        .recovery()
        .cancel_recovery_for_passkey(passkey_id, "passkey_used")
        .await
    {
        Ok(Some(done)) => announce_cancel(state, &done).await,
        Ok(None) => {}
        Err(e) => tracing::error!(error = %e, "Recovery cancel failed"),
    }
}

/// Tell the owner a recovery was cancelled, when there was one to cancel.
async fn announce_cancel(state: &AppState, done: &lullaby_storage::RecoveryCancelled) {
    if done.holds + done.attempts == 0 {
        return;
    }
    tracing::info!(
        user_id = %done.user_id,
        holds = done.holds,
        attempts = done.attempts,
        "Recovery cancelled"
    );
    security_alert::raise_account(
        state,
        None,
        AlertKind::RecoveryCancelled,
        done.user_id,
        true,
    )
    .await;
}

#[derive(Deserialize, utoipa::ToSchema)]
#[schema(as = RecoveryHoldCancelRequest)]
pub struct CancelRequest {
    /// The token of the link in a recovery notice.
    pub token: String,
}

/// POST /recovery/hold/cancel: "this was not me", from the link in a recovery notice. Public (the
/// owner may be signed in nowhere); the token is 256 random bits that only the e-mail carries.
/// Cancels the account's hold and every open recovery attempt.
#[utoipa::path(
    post,
    path = "/recovery/hold/cancel",
    tag = "Recovery",
    operation_id = "recovery_hold_cancel_by_link",
    request_body = CancelRequest,
    responses(
        (status = 200, description = "The hold and every open recovery attempt are cancelled", body = crate::openapi::CancelledResponse),
        (status = 400, description = "The link is invalid or has expired", body = crate::openapi::ErrorBody),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody)
    )
)]
pub async fn cancel_by_link(
    State(state): State<AppState>,
    Json(req): Json<CancelRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let token = req.token.trim();
    if token.is_empty() || token.len() > 128 {
        return Err(ApiError::from_code(
            ErrorCode::InvalidToken,
            "This link is invalid or has expired",
        ));
    }
    let done = state
        .storage
        .recovery()
        .cancel_recovery_by_token(token)
        .await
        .map_err(ApiError::internal_from)?
        .ok_or_else(|| {
            ApiError::from_code(
                ErrorCode::InvalidToken,
                "This link is invalid or has expired",
            )
        })?;
    announce_cancel(&state, &done).await;
    Ok(Json(serde_json::json!({ "cancelled": true })))
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct HoldStatus {
    /// Passkeys, authenticator app and backup codes are waiting to be removed.
    pub pending: bool,
    /// When they go, unless cancelled.
    pub execute_after: Option<DateTime<Utc>>,
}

/// GET /account/recovery-hold: whether a recovery put the removal of this account's sign-in
/// methods on hold, so the app can show it with a cancel button.
#[utoipa::path(
    get,
    path = "/account/recovery-hold",
    tag = "Account",
    operation_id = "recovery_hold_status",
    responses(
        (status = 200, description = "Whether the removal of the passkeys, authenticator app and backup codes is on hold, and until when", body = HoldStatus),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn account_hold_status(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
) -> Result<Json<HoldStatus>, ApiError> {
    let hold = state
        .storage
        .recovery()
        .active_factor_hold(user_id)
        .await
        .map_err(ApiError::internal_from)?;
    Ok(Json(HoldStatus {
        pending: hold.is_some(),
        execute_after: hold.map(|h| h.execute_after),
    }))
}

/// POST /account/recovery-hold/cancel: the signed-in "this was not me". Cancelling only ever
/// protects the factors, so any session of the account may do it.
#[utoipa::path(
    post,
    path = "/account/recovery-hold/cancel",
    tag = "Account",
    operation_id = "recovery_hold_cancel",
    responses(
        (status = 200, description = "The hold and every open recovery of the account were cancelled (also when there was none)", body = crate::openapi::CancelledResponse),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn account_hold_cancel(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let done = state
        .storage
        .recovery()
        .cancel_recovery(user_id, "account_action")
        .await
        .map_err(ApiError::internal_from)?;
    announce_cancel(&state, &done).await;
    Ok(Json(serde_json::json!({ "cancelled": true })))
}

/// Carry out every hold due at `now`: one transaction per hold removes the passkeys, the app and
/// the backup codes (a cancel that lands first wins, and two workers cannot both execute one),
/// then the sessions are signed out, the audit rows written and the owner told. Returns how many
/// holds were executed. `only_user` limits the pass to one account (tests, which share a database).
pub(crate) async fn run_due(
    state: &AppState,
    now: DateTime<Utc>,
    only_user: Option<Uuid>,
) -> usize {
    let due = match state
        .storage
        .recovery()
        .due_factor_holds(now, BATCH, only_user)
        .await
    {
        Ok(due) => due,
        Err(e) => {
            tracing::error!(error = %e, "Due recovery holds not read");
            return 0;
        }
    };
    let mut executed = 0;
    for hold in due {
        let removed = match state
            .storage
            .users()
            .execute_factor_hold(hold.id, now)
            .await
        {
            Ok(Some(done)) => done,
            Ok(None) => continue,
            Err(e) => {
                tracing::error!(user_id = %hold.user_id, error = %e, "Recovery hold not executed");
                continue;
            }
        };
        executed += 1;
        after_removal(state, removed.0, removed.1).await;
    }
    executed
}

/// What follows the commit of an executed hold.
async fn after_removal(state: &AppState, user_id: Uuid, removed: lullaby_storage::FactorsRemoved) {
    let _ = state.storage.sessions().delete_all_for_user(user_id).await;
    let audit = state.storage.audit();
    if removed.authenticator {
        let _ = audit
            .record_audit(
                &AuditLog::new(user_id, AuditAction::TotpDisabled)
                    .with_details("Removed when the account recovery hold ended"),
            )
            .await;
    }
    if removed.passkeys > 0 {
        let _ = audit
            .record_audit(
                &AuditLog::new(user_id, AuditAction::PasskeyRemoved)
                    .with_details("Removed when the account recovery hold ended"),
            )
            .await;
    }
    tracing::info!(
        user_id = %user_id,
        authenticator = removed.authenticator,
        passkeys = removed.passkeys,
        "Recovery hold executed"
    );
    let user = match state.storage.users().get(user_id).await {
        Ok(Some(user)) => user,
        _ => return,
    };
    let _ = state
        .email_service
        .send_2fa_disabled(&user.email, user.name.as_deref())
        .await;
    security_alert::send_account_text(
        state,
        &user,
        "Your sign-in methods were removed",
        "The wait after the recovery of your account is over, so your passkeys, \
         authenticator app and backup codes were removed. Sign in with your new password and set \
         them up again. If this was not you, change your password now and contact support.",
    )
    .await;
}

/// Run [`run_due`] every few minutes for the life of the process.
pub fn spawn_worker(state: AppState) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(TICK_SECS));
        loop {
            interval.tick().await;
            run_due(&state, Utc::now(), None).await;
        }
    });
}
