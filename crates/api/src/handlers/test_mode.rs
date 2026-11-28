//! Test mode (`[test_mode]`, docs/src/advanced/test-mode.md): the audit of each use. The fixed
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
    super::console_audit::record(state, super::console_audit::with_request(event, headers)).await;
}

/// Whether `phone` gets the test-mode code for a sign-in or a sign-up (the SMS path).
pub(super) fn phone_in_test_mode(state: &AppState, phone: &str) -> bool {
    use lullaby_common::OtpAction;
    [OtpAction::Login, OtpAction::Register]
        .into_iter()
        .any(|a| state.sms_service.test_mode_code(phone, a).is_some())
}

/// [`audit_use`] for a phone number: `step` is `send` or `verify`; the number is kept as a
/// SHA-256 of its stored form, never in clear.
pub(super) async fn audit_phone_use(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    phone: &str,
    step: &str,
) {
    let number =
        lullaby_common::config::normalize_phone(phone).unwrap_or_else(|| phone.to_string());
    let event = AuditEvent::new(key::TEST_MODE_CODE_USED)
        .actor(AuditActor::system("test_mode"))
        .metadata(serde_json::json!({
            "step": step,
            "purpose": "sign_in",
            "channel": "sms",
            "identifier_sha256": lullaby_common::sha256_hex(&number),
        }));
    tracing::warn!(step, "Test-mode SMS code used");
    super::console_audit::record(state, super::console_audit::with_request(event, headers)).await;
}
