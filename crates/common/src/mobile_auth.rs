use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const HEALTH_CLIENT_ID: &str = "treato-health";
pub const HEALTH_ACCESS_TTL_SECS: u64 = 900;
pub const HEALTH_REFRESH_INACTIVITY_SECS: i64 = 7 * 24 * 60 * 60;
pub const HEALTH_REFRESH_ABSOLUTE_SECS: i64 = 30 * 24 * 60 * 60;
pub const HEALTH_RECOVERY_WINDOW_SECS: i64 = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum OtpChannel {
    Sms,
    Email,
}

impl OtpChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sms => "sms",
            Self::Email => "email",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthOtpChallenge {
    pub id: String,
    pub client_id: String,
    pub channel: OtpChannel,
    pub destination: String,
    pub destination_hint: String,
    pub provider_request_id: Option<String>,
    pub purpose: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub state: String,
    pub installation_hash: String,
    pub create_idempotency_key: String,
    pub resend_idempotency_key: Option<String>,
    pub verify_idempotency_key: Option<String>,
    /// The raw code of a completed challenge, opened from the sealed column (the table holds only
    /// its hash, migration 104). `None` until completed, and for a challenge completed before 104.
    pub authorization_code: Option<String>,
    pub replaced_by: Option<String>,
    pub possession_verified_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub resend_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthSessionMetadata {
    pub session_id: Uuid,
    pub family_id: Uuid,
    pub assurance_level: String,
    pub authentication_methods: Vec<String>,
    pub authenticated_at: DateTime<Utc>,
    pub strong_until: Option<DateTime<Utc>>,
    pub absolute_expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthRefreshToken {
    pub token_hash: String,
    pub session_id: Uuid,
    pub family_id: Uuid,
    pub client_id: String,
    pub user_id: Uuid,
    pub scopes: Vec<String>,
    pub issued_at: DateTime<Utc>,
    pub inactivity_expires_at: DateTime<Utc>,
    pub absolute_expires_at: DateTime<Utc>,
    pub spent_at: Option<DateTime<Utc>>,
    pub refresh_attempt_id: Option<String>,
    pub successor_response: Option<serde_json::Value>,
    pub recovery_expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthTokenResponse {
    pub token_type: String,
    pub access_token: String,
    pub expires_in: u64,
    pub refresh_token: String,
    pub refresh_inactivity_expires_in: u64,
    pub refresh_absolute_expires_at: DateTime<Utc>,
    pub scope: String,
    pub session_id: String,
    pub refresh_family_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthSecurityTransaction {
    pub id: String,
    pub kind: String,
    pub user_id: Uuid,
    pub session_id: Uuid,
    pub purpose: Option<String>,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub state: String,
    pub start_idempotency_key: String,
    pub webauthn_state: Option<serde_json::Value>,
    pub completion_code_hash: Option<String>,
    pub completion_idempotency_key: Option<String>,
    pub completion_response: Option<serde_json::Value>,
    pub completed_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

pub fn valid_idempotency_key(value: &str) -> bool {
    (22..=200).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic())
}

pub fn valid_pkce_challenge(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
}

pub fn valid_oauth_state(value: &str) -> bool {
    valid_idempotency_key(value)
}

/// The step-up purposes whose proof is minted only by a passkey assertion or a current
/// authenticator code, never by a code sent to the person's phone or inbox ("sudo mode", as at
/// GitHub): changing the authentication factors themselves. Whoever holds the phone or inbox
/// (a SIM swap, a mailbox takeover) must not be able to replace the factors that protect the
/// account. `POST /account/step-up` refuses `method: "otp"` for them (`400 factor_proof_required`),
/// Health's hosted step-up page (`POST /v1/security/step-up`, which records no method) refuses
/// them too, and every route that spends one (`spend_account_proof_in`, always on, never the
/// console guard) refuses a proof whose recorded method is not `passkey` or `totp`.
///
/// Not here: `password_change`, which still takes a code, because an account whose only sign-in
/// is a phone or an inbox has nothing else to prove with when it sets its first password.
///
/// `session_revoke_held`: signing other sessions out while a recovery hold is active
/// (`handlers::recovery_hold`), so whoever holds a session cannot sign the owner out to silence
/// the notices.
pub const FACTOR_ONLY_STEP_UP_PURPOSES: &[&str] = &[
    "factor_enrol",
    "mfa_change",
    "passkey_change",
    "session_revoke_held",
];

/// The step-up purposes whose proof is minted only by a passkey or the authenticator app, and
/// only when that factor is anchored for the organization the request names (design §A.11).
pub const ANCHORED_STEP_UP_PURPOSES: &[&str] = &[
    "sso_session_widen",
    "sso_link_allow",
    "sso_link_remove",
    // Approving or removing an organization's SSO connection (design Phase B, B3a): an owner or
    // a platform admin, with an anchored factor; never IdP re-authentication.
    "sso_config_approve",
    // Approving a verified domain, and removing an approved one (B3b).
    "sso_domain_approve",
    // Carrying links over to a new IdP key after a key change (B4).
    "sso_links_carry",
    // Changing a security field of an organization's sign-in policy (B5a).
    "sso_policy_change",
    // Issuing or revoking an organization's IT setup link (phase D): an owner or platform admin,
    // with an anchored factor, spent in the transaction of the change.
    "setup_link_manage",
    // Rotating, promoting, cancelling or revoking a SAML connection's SP key (phase C): an owner,
    // with an anchored factor, spent in the transaction of the change.
    "sso_sp_key_change",
    // Directory sync (phase E): creating a directory or its tokens, switching it between
    // observing, authoritative and paused, and mapping IdP groups to roles. An owner or platform
    // admin, with an anchored factor, spent in the transaction of the change.
    "scim_manage",
    "scim_authority",
    "scim_group_map",
    // Creating, changing, deleting, rotating, testing or replaying an organization's own webhook
    // (`docs/designs/org-webhooks.md`): a seat with `org:credentials:write`, with an anchored
    // factor, spent before the change. A webhook sends the organization's events out of Treato
    // ID, so a code to a phone or inbox is not enough.
    "org_webhook_change",
];

pub fn valid_step_up_purpose(value: &str) -> bool {
    matches!(
        value,
        "health_data_export"
            | "account_delete"
            | "password_change"
            | "email_change"
            | "phone_change"
            | "passkey_change"
            | "mfa_change"
            | "revoke_other_sessions"
            // Break-the-glass chart access (plan §7.7), consumed by backendgo.
            | "emergency_access"
            // Clinic billing in backendgo consumes these (cancel or refund a bill).
            | "billing_cancel"
            | "billing_refund"
            // Enrolling a new passkey or authenticator app on an account that already has a
            // second factor (Treato ID spends it; minted only with a passkey or the app).
            | "factor_enrol"
            // Signing other sessions out while a recovery hold is active; minted only with a
            // passkey or the authenticator app (`FACTOR_ONLY_STEP_UP_PURPOSES`).
            | "session_revoke_held"
            // Creating an organization API key, machine app or machine credential, or widening an
            // app's scopes (Wave 4 M2). Not anchored: a passkey, an authenticator code or a code
            // to the person's own phone or inbox is enough, and it is spent by Treato ID itself.
            | "org_credential_create"
            // Starting an account merge (`POST /merge/initiate`): the signed-in account (the
            // survivor) re-proves itself before another account's phone or email can move onto
            // it. Not factor-only: a passkey, the app or a code to the survivor's own verified
            // phone or inbox is enough, as for an email change. Spent by Treato ID itself.
            | "account_merge"
            // Enterprise SSO (design §A.5, §A.17): minted only with a passkey or the
            // authenticator app that is anchored for the organization named in the request.
            | "sso_session_widen"
            | "sso_link_allow"
            | "sso_link_remove"
            | "sso_config_approve"
            | "sso_domain_approve"
            | "sso_links_carry"
            | "sso_policy_change"
            | "setup_link_manage"
            | "sso_sp_key_change"
            | "scim_manage"
            | "scim_authority"
            | "scim_group_map"
            | "org_webhook_change"
            // A clinic owner downloads the clinic's records (treato-clinic
            // docs/designs/clinic-records-export.md), consumed by backendgo.
            | "clinic_records_export"
            // Destructive admin-console actions, spent by Treato ID itself
            // (`handlers::console_guard::ConsolePurpose`).
            | "console_user_delete"
            | "console_user_ban"
            | "console_org_delete"
            | "console_org_restore"
            | "console_client_delete"
            | "console_secret_rotate"
            | "console_sessions_revoke_all"
            | "console_impersonation_end"
            | "console_mfa_remove"
            | "console_user_verification"
            | "console_user_password_reset"
            | "console_users_export"
            | "console_org_transfer"
            | "console_role_change"
            | "console_user_contact_change"
            | "console_client_change"
            | "console_upstream_change"
            | "console_org_sso_change"
            | "console_impersonation_start"
            | "console_sign_in_experience_change"
            | "console_org_mfa_change"
            | "console_retention_change"
            | "console_webhook_change"
            | "console_org_owner_change"
            | "console_signing_key_rotate"
            | "console_signing_key_revoke"
            | "console_org_role_change"
            | "console_log_stream_change"
            | "console_org_sp_key_change"
            | "console_authz_repair"
            | "console_developer_scope_change"
            | "console_consent_notice_publish"
            | "console_erasure_cancel"
            | "console_metadata_change"
            | "console_user_minor_change"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_security_inputs_are_allowlisted() {
        assert!(valid_idempotency_key("0123456789abcdef012345"));
        assert!(valid_pkce_challenge(&"a".repeat(43)));
        assert!(valid_step_up_purpose("health_data_export"));
        assert!(!valid_step_up_purpose("anything"));
        for purpose in ANCHORED_STEP_UP_PURPOSES {
            assert!(valid_step_up_purpose(purpose), "{purpose}");
        }
        for purpose in FACTOR_ONLY_STEP_UP_PURPOSES {
            assert!(valid_step_up_purpose(purpose), "{purpose}");
        }
    }

    #[test]
    fn an_account_merge_proof_may_be_made_by_a_code_to_the_survivors_own_phone_or_inbox() {
        assert!(valid_step_up_purpose("account_merge"));
        assert!(!FACTOR_ONLY_STEP_UP_PURPOSES.contains(&"account_merge"));
        assert!(!ANCHORED_STEP_UP_PURPOSES.contains(&"account_merge"));
    }

    #[test]
    fn a_first_password_may_still_be_set_by_a_code() {
        assert!(FACTOR_ONLY_STEP_UP_PURPOSES.contains(&"mfa_change"));
        assert!(FACTOR_ONLY_STEP_UP_PURPOSES.contains(&"passkey_change"));
        assert!(FACTOR_ONLY_STEP_UP_PURPOSES.contains(&"session_revoke_held"));
        assert!(!FACTOR_ONLY_STEP_UP_PURPOSES.contains(&"password_change"));
    }
}
