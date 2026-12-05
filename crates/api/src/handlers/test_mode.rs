//! Test mode (`[test_mode]`, site/content/docs/operations/test-mode.mdx): the audit of each use, for sign-in,
//! sign-up and re-authentication codes. The fixed
//! codes themselves are `EmailOtpService`'s and `SmsService`'s (`with_test_mode`); boot refuses
//! test mode on production.

use lullaby_common::audit::{key, AuditActor, AuditEvent};
use lullaby_core::EmailOtpPurpose;

use crate::AppState;

/// Record that a test-mode code was issued (`step = "send"`) or accepted (`"verify"`) for
/// `email`. The address is kept as a SHA-256, never in clear.
pub(super) async fn audit_use(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    email: &str,
    purpose: EmailOtpPurpose,
    step: &str,
) {
    audit_email_use(state, Some(headers), email, purpose, step).await;
}

/// [`audit_use`] for a route that has no request at hand (a re-authentication code sent or
/// checked deep in a flow): the event then has no IP or user agent.
pub(super) async fn audit_email_use(
    state: &AppState,
    headers: Option<&axum::http::HeaderMap>,
    email: &str,
    purpose: EmailOtpPurpose,
    step: &str,
) {
    let event = AuditEvent::new(key::TEST_MODE_CODE_USED)
        .actor(AuditActor::system("test_mode"))
        .metadata(serde_json::json!({
            "step": step,
            "purpose": purpose.as_str(),
            "identifier_sha256": lullaby_common::sha256_hex(&email.trim().to_lowercase()),
        }));
    tracing::warn!(
        step,
        purpose = purpose.as_str(),
        "Test-mode email code used"
    );
    record(state, event, headers).await;
}

async fn record(state: &AppState, event: AuditEvent, headers: Option<&axum::http::HeaderMap>) {
    let event = match headers {
        Some(headers) => super::console_audit::with_request(event, headers),
        None => event,
    };
    super::console_audit::record(state, event).await;
}

/// Whether a re-authentication code to `identifier` (the account's own phone, `sms`, or address)
/// may be test mode's fixed code: it matches a test-mode pattern, and the fixed code would sign
/// this account in on its own. Step-up and re-auth prove that the person holding a session is its
/// owner; for an account whose sign-in needs more than the code (an authenticator app or a
/// passkey, a second factor the MFA policy owes, an organization that requires another sign-in,
/// a stale number) or that holds a console role, the fixed code would be a way round that, so its
/// code stays real.
pub(super) async fn reauth_may_use_test_code(
    state: &AppState,
    user: &lullaby_common::User,
    identifier: &str,
    sms: bool,
) -> bool {
    let matches = if sms {
        state.sms_service.in_test_mode(identifier)
    } else {
        state.email_otp_service.in_test_mode(identifier)
    };
    if !matches || user.console_role().is_some() || super::console_guard::has_second_factor(user) {
        return false;
    }
    if !matches!(
        super::mfa_policy::code_alone_signs_in(state, user).await,
        Ok(true)
    ) {
        return false;
    }
    let method = if sms {
        super::org_sign_in::SignInMethod::PhoneOtp
    } else {
        super::org_sign_in::SignInMethod::EmailOtp
    };
    match super::org_sign_in::governing(state, user).await {
        Ok(None) => {}
        Ok(Some(g)) if super::org_sign_in::decide(&g.org, method, g.enforced).is_none() => {}
        _ => return false,
    }
    !(sms && super::stale_phone::is_stale_for(state, user, identifier).await)
}

/// Whether `phone` gets the test-mode code for a sign-in or a sign-up (the SMS path).
pub(super) fn phone_in_test_mode(state: &AppState, phone: &str) -> bool {
    use lullaby_common::OtpAction;
    [OtpAction::Login, OtpAction::Register]
        .into_iter()
        .any(|a| state.sms_service.test_mode_code(phone, a).is_some())
}

/// [`audit_use`] for a phone number's sign-in or sign-up code: `step` is `send` or `verify`; the
/// number is kept as a SHA-256 of its stored form, never in clear.
pub(super) async fn audit_phone_use(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    phone: &str,
    step: &str,
) {
    audit_sms_use(state, Some(headers), phone, "sign_in", step).await;
}

/// [`audit_phone_use`] for any `purpose` (`sign_in`, `reauth`, `phone_attach`,
/// `account_deletion`, `merge`), with or without the request.
pub(super) async fn audit_sms_use(
    state: &AppState,
    headers: Option<&axum::http::HeaderMap>,
    phone: &str,
    purpose: &str,
    step: &str,
) {
    let number =
        lullaby_common::config::normalize_phone(phone).unwrap_or_else(|| phone.to_string());
    let event = AuditEvent::new(key::TEST_MODE_CODE_USED)
        .actor(AuditActor::system("test_mode"))
        .metadata(serde_json::json!({
            "step": step,
            "purpose": purpose,
            "channel": "sms",
            "identifier_sha256": lullaby_common::sha256_hex(&number),
        }));
    tracing::warn!(step, purpose, "Test-mode SMS code used");
    record(state, event, headers).await;
}
