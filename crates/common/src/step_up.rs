//! Step-up purposes (what a proof minted at `POST /account/step-up` may be spent on) and the
//! idempotency-key rule the routes that take an `Idempotency-Key` share.

/// An `Idempotency-Key` (or a key of the same shape): 22 to 200 printable ASCII characters.
pub fn valid_idempotency_key(value: &str) -> bool {
    (22..=200).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic())
}

/// The step-up purposes whose proof is minted only by a passkey assertion or a current
/// authenticator code, never by a code sent to the person's phone or inbox ("sudo mode", as at
/// GitHub): changing the authentication factors themselves. Whoever holds the phone or inbox
/// (a SIM swap, a mailbox takeover) must not be able to replace the factors that protect the
/// account. `POST /account/step-up` refuses `method: "otp"` for them (`400 factor_proof_required`),
/// and every route that spends one (`spend_account_proof_in`, always on, never the console guard)
/// refuses a proof whose recorded method is not `passkey` or `totp`.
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
/// only when that factor is anchored for the organization the request names.
pub const ANCHORED_STEP_UP_PURPOSES: &[&str] = &[
    "sso_session_widen",
    "sso_link_allow",
    "sso_link_remove",
    // Approving or removing an organization's SSO connection: an owner or
    // a platform admin, with an anchored factor; never IdP re-authentication.
    "sso_config_approve",
    // Approving a verified domain, and removing an approved one.
    "sso_domain_approve",
    // Carrying links over to a new IdP key after a key change.
    "sso_links_carry",
    // Changing a security field of an organization's sign-in policy.
    "sso_policy_change",
    // Issuing or revoking an organization's IT setup link: an owner or platform admin,
    // with an anchored factor, spent in the transaction of the change.
    "setup_link_manage",
    // Rotating, promoting, cancelling or revoking a SAML connection's SP key: an owner,
    // with an anchored factor, spent in the transaction of the change.
    "sso_sp_key_change",
    // Directory sync: creating a directory or its tokens, switching it between
    // observing, authoritative and paused, and mapping IdP groups to roles. An owner or platform
    // admin, with an anchored factor, spent in the transaction of the change.
    "scim_manage",
    "scim_authority",
    "scim_group_map",
    // Creating, changing, deleting, rotating, testing or replaying an organization's own webhook
    // (`site/content/docs/clients/webhooks.mdx`): a seat with `org:credentials:write`, with an anchored
    // factor, spent before the change. A webhook sends the organization's events out of Lullaby
    // ID, so a code to a phone or inbox is not enough.
    "org_webhook_change",
];

/// `[step_up]`: what an operator's apps add to the step-up purposes.
#[cfg_attr(test, derive(serde::Serialize))]
#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct StepUpConfig {
    /// Purposes an app defines for its own sensitive actions (`app_purposes = ["payout_approve"]`):
    /// a person mints a proof for one at `POST /account/step-up` and the app spends it at
    /// `POST /internal/step-up/consume`, like the built-in `emergency_access`. Any factor the
    /// person has may mint one (passkey, authenticator app or a code); a session bound to an
    /// organization's IdP may not. Lowercase letters, digits and `_`, 3 to 64 characters,
    /// starting with a letter; never a built-in purpose and never `console_...`.
    #[serde(default)]
    pub app_purposes: Vec<String>,
}

/// The most app purposes `[step_up]` may name.
pub const MAX_APP_PURPOSES: usize = 32;

impl StepUpConfig {
    /// A purpose a proof may be minted for and spent on: a built-in one or one of `app_purposes`.
    pub fn allows(&self, purpose: &str) -> bool {
        valid_step_up_purpose(purpose) || self.app_purposes.iter().any(|p| p == purpose)
    }

    /// What refuses boot: a malformed name, a built-in or console purpose, a duplicate, too many.
    pub fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.app_purposes.len() > MAX_APP_PURPOSES {
            problems.push(format!(
                "step_up.app_purposes names more than {MAX_APP_PURPOSES} purposes"
            ));
        }
        for (i, p) in self.app_purposes.iter().enumerate() {
            let mut chars = p.chars();
            let well_formed = (3..=64).contains(&p.len())
                && chars.next().is_some_and(|c| c.is_ascii_lowercase())
                && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
            if !well_formed {
                problems.push(format!(
                    "step_up.app_purposes: {p:?} is not 3 to 64 lowercase letters, digits or _"
                ));
            } else if valid_step_up_purpose(p) || p.starts_with("console_") {
                problems.push(format!(
                    "step_up.app_purposes: {p} is one of Lullaby's own purposes"
                ));
            } else if self.app_purposes[..i].contains(p) {
                problems.push(format!("step_up.app_purposes: {p} is listed twice"));
            }
        }
        problems
    }
}

pub fn valid_step_up_purpose(value: &str) -> bool {
    matches!(
        value,
        "account_delete"
            | "password_change"
            | "email_change"
            | "phone_change"
            | "passkey_change"
            | "mfa_change"
            | "revoke_other_sessions"
            // Purposes a relying party spends through `POST /internal/step-up/consume` for its
            // own sensitive actions: break-the-glass access to records it guards, and cancelling
            // or refunding a bill. An organization's IdP may vouch for these
            // (`handlers::sso_reauth::IDP_REAUTH_PURPOSES`).
            | "emergency_access"
            | "billing_cancel"
            | "billing_refund"
            // Enrolling a new passkey or authenticator app on an account that already has a
            // second factor (Lullaby spends it; minted only with a passkey or the app).
            | "factor_enrol"
            // Signing other sessions out while a recovery hold is active; minted only with a
            // passkey or the authenticator app (`FACTOR_ONLY_STEP_UP_PURPOSES`).
            | "session_revoke_held"
            // Creating an organization API key, machine app or machine credential, or widening an
            // app's scopes. Not anchored: a passkey, an authenticator code or a code
            // to the person's own phone or inbox is enough, and it is spent by Lullaby itself.
            | "org_credential_create"
            // Starting an account merge (`POST /merge/initiate`): the signed-in account (the
            // survivor) re-proves itself before another account's phone or email can move onto
            // it. Not factor-only: a passkey, the app or a code to the survivor's own verified
            // phone or inbox is enough, as for an email change. Spent by Lullaby itself.
            | "account_merge"
            // Enterprise SSO: minted only with a passkey or the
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
            // An organization's owner exports the records a relying party keeps for it; spent
            // by that relying party, never vouched for by the organization's IdP.
            | "org_records_export"
            // Destructive admin-console actions, spent by Lullaby itself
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
            | "console_access_catalog_change"
            | "console_consent_notice_publish"
            | "console_erasure_cancel"
            | "console_metadata_change"
            | "console_user_minor_change"
            | "console_messaging_change"
            | "console_branding_change"
            | "console_management_key_change"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_purposes_extend_the_allowlist_and_are_checked() {
        let config = StepUpConfig {
            app_purposes: vec!["payout_approve".into()],
        };
        assert!(config.problems().is_empty());
        assert!(config.allows("payout_approve"));
        assert!(config.allows("account_delete"));
        assert!(!config.allows("payout"));
        assert!(!StepUpConfig::default().allows("payout_approve"));
        for bad in ["Payout", "x", "account_delete", "console_thing", "a-b"] {
            let config = StepUpConfig {
                app_purposes: vec![bad.into()],
            };
            assert_eq!(config.problems().len(), 1, "{bad}");
        }
        let twice = StepUpConfig {
            app_purposes: vec!["payout_approve".into(), "payout_approve".into()],
        };
        assert_eq!(twice.problems().len(), 1);
    }

    #[test]
    fn step_up_inputs_are_allowlisted() {
        assert!(valid_idempotency_key("0123456789abcdef012345"));
        assert!(!valid_idempotency_key("short"));
        assert!(valid_step_up_purpose("account_delete"));
        assert!(!valid_step_up_purpose("health_data_export"));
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
