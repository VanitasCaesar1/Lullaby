//! A phone number unused for a long time (`docs/designs/dormant-phone-sign-in.md`).
//!
//! Carriers give an inactive number to someone new after a while. A code to that number then
//! proves who holds it today, not who put it on the login. When `stale_phone_days` is set in the
//! sign-in experience, a code to a number whose **last use** is older than that no longer grants
//! access to its login on its own:
//!
//! * `/otp/verify` and `/phone/otp/verify` answer `403 phone_sign_in_stale`, with a masked hint of
//!   the login's verified email when it has one, so the app can offer email sign-in instead;
//! * the SMS password reset refuses to set a password;
//! * the recovery ladder no longer counts the phone as a rung.
//!
//! A number's last use is the newest of the phone credential's `verified_at` and the `last_used`
//! of the sessions it signed in (`auth_factor_ref = phone:<credential id>`), so a login kept
//! signed in by phone never goes stale. A login on the old `users.phone` column with no credential
//! yet is judged by its `last_login`, else its creation.
//!
//! A login with an authenticator app keeps its authenticator step instead: the app proves the
//! owner, whoever holds the number. The refusal changes nothing (no tokens, no `last_login`, no
//! credential change) and is recorded as a failed sign-in (`stale_phone`).
//!
//! A read that fails is logged and treats the number as not stale, as adaptive MFA does when the
//! sign-in experience is unreadable: the rest of the sign-in reads the same store.

use axum::http::HeaderMap;
use chrono::{DateTime, Duration, Utc};
use lullaby_common::{CredentialType, User};
use serde::Serialize;

use crate::AppState;

/// The error code of the refusal.
pub(crate) const PHONE_SIGN_IN_STALE: &str = "phone_sign_in_stale";

/// The refusal's message: no hint of who held the number.
const MESSAGE: &str = "This phone number hasn't been used to sign in for a long time. \
                       Sign in another way, or contact support.";

/// The body of `403 phone_sign_in_stale`.
#[derive(Debug, Clone, Serialize)]
pub struct StalePhoneRefusal {
    /// [`PHONE_SIGN_IN_STALE`].
    pub error: &'static str,
    /// What to tell the person: sign in another way, or contact support.
    pub message: &'static str,
    /// The login's verified email, masked (`a***@example.com`), when it has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_hint: Option<String>,
}

/// Whether a number last used at `last_use` is stale after `days`, at `now`.
pub(crate) fn is_stale(last_use: DateTime<Utc>, days: u16, now: DateTime<Utc>) -> bool {
    now - last_use > Duration::days(i64::from(days))
}

/// The newest of the times given: a number's last use.
fn newest(times: impl IntoIterator<Item = Option<DateTime<Utc>>>) -> Option<DateTime<Utc>> {
    times.into_iter().flatten().max()
}

/// The configured period, or `None` when the rule is off (or the setting is unreadable).
async fn stale_after(state: &AppState) -> Option<u16> {
    match state.storage.sign_in_experience().get().await {
        Ok(exp) => exp.stale_phone_days,
        Err(e) => {
            tracing::error!(error = %e, "sign_in_experience unavailable; stale phone check skipped");
            None
        }
    }
}

/// When `phone` (normalized) was last used for `user`: its credential's verification or a
/// session it signed in, else the legacy column's `last_login` or creation. `None` when the number
/// isn't this login's.
async fn last_use(state: &AppState, user: &User, phone: &str) -> Option<DateTime<Utc>> {
    let credential = match state
        .storage
        .credentials()
        .find_verified(CredentialType::Phone, phone)
        .await
    {
        Ok(found) => found.filter(|c| c.user_id == user.id),
        Err(e) => {
            tracing::error!(user_id = %user.id, error = %e, "stale phone: credential unreadable");
            return None;
        }
    };
    match credential {
        Some(cred) => {
            let factor = lullaby_common::factor::FactorRef::Phone(cred.id).to_string();
            let session = match state
                .storage
                .sessions()
                .last_used_by_factor(user.id, &factor)
                .await
            {
                Ok(at) => at,
                Err(e) => {
                    tracing::error!(user_id = %user.id, error = %e, "stale phone: sessions unreadable");
                    return None;
                }
            };
            newest([Some(cred.verified_at.unwrap_or(cred.created_at)), session])
        }
        // A login from before the credentials table: the number is on the user row.
        None if user.phone_verified && user.phone.as_deref().map(str::trim) == Some(phone) => {
            newest([user.last_login, Some(user.created_at)])
        }
        None => None,
    }
}

/// Whether `phone` is a stale number of `user` under the current setting. Never for a login with
/// an authenticator app (its own step stays).
pub(crate) async fn is_stale_for(state: &AppState, user: &User, phone: &str) -> bool {
    if user.has_totp() {
        return false;
    }
    let Some(days) = stale_after(state).await else {
        return false;
    };
    match last_use(state, user, phone.trim()).await {
        Some(at) => is_stale(at, days, Utc::now()),
        None => false,
    }
}

/// The login's verified email, as the recovery ladder defines it: a verified, attached Email
/// credential, else the legacy column when it is verified and the login has no Email credential.
/// Never a `@lullaby.local` placeholder.
async fn verified_email(state: &AppState, user: &User) -> Option<String> {
    let credentials = state
        .storage
        .credentials()
        .list_by_user(user.id)
        .await
        .unwrap_or_default();
    let emails: Vec<_> = credentials
        .iter()
        .filter(|c| c.credential_type == CredentialType::Email)
        .collect();
    let from_credential = emails
        .iter()
        .filter(|c| c.is_verified && c.detached_at.is_none())
        .min_by_key(|c| (!c.is_primary, c.created_at))
        .map(|c| c.identifier_normalized.clone());
    let legacy = (emails.is_empty() && user.email_verified).then(|| user.email.to_lowercase());
    from_credential
        .or(legacy)
        .filter(|e| !e.is_empty() && !e.ends_with("@lullaby.local"))
}

/// The refusal for a stale number of `user`, recorded as a failed sign-in; `None` when the
/// number may sign in.
pub(crate) async fn refusal(
    state: &AppState,
    headers: &HeaderMap,
    user: &User,
    phone: &str,
) -> Option<StalePhoneRefusal> {
    if !is_stale_for(state, user, phone).await {
        return None;
    }
    let attempt = lullaby_common::LoginAttempt::failure(
        phone,
        lullaby_common::LoginFailureReason::StalePhone,
        &super::login::extract_ip(headers),
        &super::login::extract_ua(headers),
    )
    .with_user(user.id)
    .with_login_method(lullaby_common::LoginMethod::PhoneOtp);
    let _ = state.storage.audit().record_login(&attempt).await;
    tracing::info!(user_id = %user.id, "Phone code to a stale number refused");
    Some(StalePhoneRefusal {
        error: PHONE_SIGN_IN_STALE,
        message: MESSAGE,
        email_hint: verified_email(state, user)
            .await
            .map(|e| super::sso::mask_email(&e)),
    })
}

/// `403 phone_sign_in_stale` in the one error shape, with `email_hint` when the login has one.
impl From<StalePhoneRefusal> for crate::error::ApiError {
    fn from(refusal: StalePhoneRefusal) -> Self {
        let error = Self::from_code(crate::error::ErrorCode::PhoneSignInStale, refusal.message);
        match refusal.email_hint {
            Some(hint) => error.with_field("email_hint", hint),
            None => error,
        }
    }
}

/// The login a right code to `phone` would sign in to, without changing anything: the verified
/// phone credential's owner, else the legacy `users.phone` match. `None` for a number no login
/// has, which signs up as before.
async fn login_for(state: &AppState, phone: &str) -> Option<User> {
    if let Ok(Some(cred)) = state
        .storage
        .credentials()
        .find_verified(CredentialType::Phone, phone)
        .await
    {
        return state.storage.users().get(cred.user_id).await.ok().flatten();
    }
    state
        .storage
        .users()
        .get_by_phone(phone)
        .await
        .ok()
        .flatten()
}

/// For the phone-code sign-in routes, after the code is checked and before the login is
/// resolved (which marks it used): the refusal when the number is stale for its login.
pub(crate) async fn check_sign_in(
    state: &AppState,
    headers: &HeaderMap,
    phone: &str,
) -> Result<(), StalePhoneRefusal> {
    if stale_after(state).await.is_none() {
        return Ok(());
    }
    let phone = phone.trim();
    let Some(user) = login_for(state, phone).await else {
        return Ok(());
    };
    match refusal(state, headers, &user, phone).await {
        Some(refused) => Err(refused),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(days_ago: i64) -> DateTime<Utc> {
        Utc::now() - Duration::days(days_ago)
    }

    #[test]
    fn stale_only_past_the_period() {
        let now = Utc::now();
        assert!(
            !is_stale(now - Duration::days(180), 180, now),
            "exactly the period"
        );
        assert!(is_stale(
            now - Duration::days(180) - Duration::seconds(1),
            180,
            now
        ));
        assert!(!is_stale(now - Duration::days(10), 180, now));
    }

    #[test]
    fn the_newest_use_counts() {
        // A session that signed in by phone last week keeps a number verified long ago fresh.
        let last = newest([Some(at(400)), Some(at(7))]).unwrap();
        assert!(!is_stale(last, 180, Utc::now()));
        // No session left: the verification alone.
        let last = newest([Some(at(400)), None]).unwrap();
        assert!(is_stale(last, 180, Utc::now()));
        assert_eq!(newest([None, None]), None);
    }

    #[test]
    fn the_refusal_has_its_code_and_an_optional_hint() {
        let with = serde_json::to_value(StalePhoneRefusal {
            error: PHONE_SIGN_IN_STALE,
            message: MESSAGE,
            email_hint: Some(super::super::sso::mask_email("alice@example.com")),
        })
        .unwrap();
        assert_eq!(with["error"], "phone_sign_in_stale");
        assert_eq!(with["email_hint"], "a***@example.com");
        let without = serde_json::to_value(StalePhoneRefusal {
            error: PHONE_SIGN_IN_STALE,
            message: MESSAGE,
            email_hint: None,
        })
        .unwrap();
        assert!(without.get("email_hint").is_none());
    }
}
