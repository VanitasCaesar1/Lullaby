//! Test mode (`[test_mode]`, docs/src/advanced/test-mode.md): the audit of each use. The fixed
//! code itself is `EmailOtpService`'s (`with_test_mode`); boot refuses test mode on production.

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
