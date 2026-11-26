//! An organization's MFA requirement with SSO (enterprise SSO design, Phase B, commit B6; Q3).
//!
//! A sign-in through the organization's IdP satisfies `is_mfa_required` when the IdP said the
//! person used more than one factor (`idp_mfa`: OIDC `amr` with `mfa`; SAML Entra's
//! `authnmethodsreferences`, or an `AuthnContextClassRef` the connection lists in
//! `mfa_context_classes`), or when the connection carries the owner-approved attestation
//! `idp_enforces_mfa`. The attestation is never written into a session's `amr`, which stays what
//! the IdP said: it is read from the organization's connection when the decision is made, and
//! only for a session bound to that organization.

use chrono::{Duration, Utc};
use lullaby_common::{Organization, SamlConfig, SsoConfig};

use crate::error::ApiError;
use crate::AppState;

/// How long a test sign-in that showed `idp_mfa` proves the IdP asks for more than one factor.
const PROOF_WINDOW_DAYS: i64 = 30;
const MAX_CLASSES: usize = 16;
const MAX_CLASS_LEN: usize = 256;

/// The connection attests that its IdP requires more than one factor for every sign-in.
pub(crate) fn attests(config: Option<&SsoConfig>) -> bool {
    match config {
        Some(SsoConfig::Saml(c)) => c.idp_enforces_mfa,
        Some(SsoConfig::Oidc(c)) => c.idp_enforces_mfa,
        None => false,
    }
}

/// Any of the assertion's `AuthnContextClassRef` values is one the connection lists as MFA.
pub(super) fn saml_class_says_mfa(config: &SamlConfig, class_refs: &[String]) -> bool {
    class_refs
        .iter()
        .any(|r| config.mfa_context_classes.iter().any(|c| c == r))
}

/// `mfa_context_classes` as given in a configure request: trimmed, empties dropped, duplicates
/// removed, at most 16 of at most 256 characters, no control characters.
pub(super) fn context_classes(raw: &[String]) -> Result<Vec<String>, ApiError> {
    let mut out: Vec<String> = Vec::new();
    for class in raw.iter().map(|c| c.trim()).filter(|c| !c.is_empty()) {
        if class.len() > MAX_CLASS_LEN || class.chars().any(char::is_control) {
            return Err(invalid_classes());
        }
        if !out.iter().any(|c| c == class) {
            out.push(class.to_string());
        }
    }
    if out.len() > MAX_CLASSES {
        return Err(invalid_classes());
    }
    Ok(out)
}

fn invalid_classes() -> ApiError {
    ApiError::bad_request(
        "invalid_mfa_context_classes",
        "List at most 16 authentication context classes of at most 256 characters each",
    )
}

/// Whether the organization's live connection is known to ask for more than one factor: the
/// attestation, or a verified test sign-in of the live version in the last 30 days in which the
/// IdP said so. `true` with no live connection: there is no SSO sign-in to lock out.
pub(crate) async fn idp_mfa_proven(state: &AppState, org: &Organization) -> Result<bool, ApiError> {
    let Some(config) = org.sso_config.as_ref() else {
        return Ok(true);
    };
    if attests(Some(config)) {
        return Ok(true);
    }
    let Some(versions) = state.storage.organizations().sso_versions(org.id).await? else {
        return Ok(false);
    };
    let seen = state
        .storage
        .sso_tests()
        .last_idp_mfa_at(org.id, versions.config_version)
        .await?;
    Ok(seen.is_some_and(|at| at > Utc::now() - Duration::days(PROOF_WINDOW_DAYS)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes_are_cleaned_and_bounded() {
        let raw = vec![
            " urn:mfa ".to_string(),
            String::new(),
            "urn:mfa".to_string(),
            "urn:x".to_string(),
        ];
        assert_eq!(context_classes(&raw).unwrap(), vec!["urn:mfa", "urn:x"]);
        assert!(context_classes(&["a\nb".to_string()]).is_err());
        assert!(context_classes(&["x".repeat(257)]).is_err());
        let many: Vec<String> = (0..17).map(|i| format!("urn:{i}")).collect();
        assert!(context_classes(&many).is_err());
    }
}
