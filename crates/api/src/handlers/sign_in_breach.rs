//! A correct password that is in a known breach, noticed at sign-in (Wave 6, item 3; founder Q2).
//!
//! Until now the breach check ran only when a password was *set*, so a password that was fine when
//! chosen and has since appeared in a breach was never noticed. After a password is proven right at
//! `/login` and `/login/phone`, [`check_at_sign_in`] asks the same HIBP client (range API, only a
//! 5-character prefix leaves the process):
//!
//! 1. A memo `breach_ok:<user_id>:<8 hex of HMAC(PROTECTION_KEY, password_hash)>` in the cache
//!    skips the call for 7 days. It is keyed by the *stored hash*, so a password change makes a new
//!    key and the old memo is never read again, with no code in the change paths. Only a clean
//!    answer is memoised.
//! 2. Otherwise the call gets an 800 ms budget (the client's own cap is 3 s, too long here). A
//!    timeout or an error fails open, as setting a password does, and writes no memo.
//! 3. A breached finding becomes the adaptive reason `password_breached` (a person with an
//!    authenticator app is challenged even on a trusted device) and the `password_breached` alert
//!    (a person with none signs in and is told). `Off` runs nothing; `Warn` and `Enforce` both
//!    raise the reason and the alert; `Enforce` also arms the change step.
//!
//! **No forced password change at sign-in.** The change step is armed on the MFA challenge (not on
//! the password response) and is answered only after the second factor is proven: the token that
//! lets someone set a new password and end every session is issued by `/login/mfa`, so a holder of
//! the password alone can never reach it (`password_change::challenge_for_breach`). Only callers
//! that send `supports: ["password_change"]` see the step; the others get tokens after the code and
//! rely on the alert.

use std::time::Duration;

use treato_auth_core::BreachResult;
use treato_common::{BreachCheckMode, User};
use uuid::Uuid;

use crate::AppState;

/// How long the sign-in waits for the breach service.
const BUDGET: Duration = Duration::from_millis(800);
/// A clean answer is remembered for a week.
const MEMO_TTL_SECS: u64 = 7 * 24 * 3600;
/// Cache key prefix of the "arm the change step" mark on an MFA challenge.
const CHANGE_PREFIX: &str = "mfa_breach:";
/// What a client puts in `supports` to say it can show the change step.
pub(crate) const SUPPORTS_PASSWORD_CHANGE: &str = "password_change";

/// A breach finding for the password just proven.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Finding {
    /// The mode is `enforce`: the change step is armed (for callers that support it).
    pub enforce: bool,
}

/// Whether a request's `supports` list contains the password-change step.
pub(crate) fn supports_password_change(supports: &[String]) -> bool {
    supports.iter().any(|s| s == SUPPORTS_PASSWORD_CHANGE)
}

/// The breach mode in force: the environment override, else the stored password policy.
pub(crate) async fn mode(state: &AppState) -> BreachCheckMode {
    super::breach_mode(state).await
}

/// Check the password a person just proved right. `None`: clean, off, memoised, or unknown (a
/// timeout or error fails open). Never blocks a sign-in.
pub(crate) async fn check_at_sign_in(
    state: &AppState,
    user: &User,
    password: &str,
) -> Option<Finding> {
    let mode = mode(state).await;
    if mode == BreachCheckMode::Off {
        return None;
    }
    let memo = state
        .protection_key
        .breach_memo_key(user.id, &user.password_hash);
    if matches!(state.cache.get(&memo).await, Ok(Some(_))) {
        return None;
    }
    match tokio::time::timeout(BUDGET, state.breach_checker.is_breached(password)).await {
        Ok(Ok(BreachResult::Clean)) => {
            if let Err(e) = state.cache.set(&memo, "1", MEMO_TTL_SECS).await {
                tracing::warn!(error = %e, "Breach memo not written");
            }
            None
        }
        Ok(Ok(BreachResult::Breached(_))) => {
            tracing::warn!(user_id = %user.id, "A correct password at sign-in is in a known breach");
            Some(Finding {
                enforce: mode == BreachCheckMode::Enforce,
            })
        }
        Ok(Err(e)) => {
            tracing::warn!(
                error_class = e.class(),
                "Sign-in breach check failed; allowing"
            );
            None
        }
        Err(_) => {
            tracing::warn!(
                error_class = "budget",
                "Sign-in breach check timed out; allowing"
            );
            None
        }
    }
}

/// Mark the MFA challenge `mfa_id` so that the second factor is followed by the change step. A
/// failed write is logged: the person then signs in after the code and still has the alert.
pub(crate) async fn arm_change_step(state: &AppState, mfa_id: &str) {
    if let Err(e) = state
        .storage
        .sessions()
        .store_temp(
            &format!("{CHANGE_PREFIX}{mfa_id}"),
            "1",
            super::login::MFA_CHALLENGE_TTL,
        )
        .await
    {
        tracing::warn!(error = %e, "Failed to arm the breach change step");
    }
}

/// Whether the challenge `mfa_id` was armed, removing the mark. Call it only with an id whose
/// `mfa_challenge:` entry was found.
pub(crate) async fn take_change_step(state: &AppState, mfa_id: &str) -> bool {
    let key = format!("{CHANGE_PREFIX}{mfa_id}");
    let sessions = state.storage.sessions();
    let armed = sessions.get_temp(&key).await.ok().flatten().is_some();
    if armed {
        let _ = sessions.delete_temp(&key).await;
    }
    armed
}

/// Raise the `password_breached` alert for `user_id`: the audit event (and so the push) and the
/// e-mail, once an hour. Never fails the sign-in.
pub(crate) async fn raise_alert(state: &AppState, headers: &axum::http::HeaderMap, user_id: Uuid) {
    super::security_alert::raise_account(
        state,
        super::consents::request_id(headers).as_deref(),
        super::security_alert::AlertKind::PasswordBreached,
        user_id,
        true,
    )
    .await;
}
