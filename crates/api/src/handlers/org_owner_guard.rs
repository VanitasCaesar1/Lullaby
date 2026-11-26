//! Who may change an organization's sign-in policy, and when enforcing SSO would lock owners out
//! (enterprise SSO design §A.15, commit A15; §A.12 break-glass uses the same credential rule).
//!
//! The legacy `PUT /organizations/:id` (design Phase B, B5b, QB13) takes `settings` as a
//! [`SettingsPatch`]: a field the body leaves out keeps its stored value. Its changes go through
//! the policy route's core, [`super::sso_policy::check_policy_change`], so every refusal of the
//! policy route holds here too:
//!
//! - `enforce_sso`, `allow_password_login` and `auto_provision_users` change only by an owner
//!   (`organizations.owner_id` or an Owner seat) or a platform admin; anyone else who sends a
//!   different value gets `403 owner_required`, and the change needs the anchored
//!   `sso_policy_change` proof (the handler spends it). Sending the stored value back is no
//!   change, so an admin can still rename or resend the object unchanged.
//! - Turning `enforce_sso` on needs a live, tested connection, a link for the caller, and no
//!   owner who could not sign in without SSO (`409 owner_stranded` with the count). Such an owner
//!   has neither an anchored passkey nor a password plus an anchored authenticator app for this
//!   organization (SSO links do not count: the IdP could have made them). §A.12 lets exactly
//!   those owners in when SSO is enforced, so an organization can never enforce itself into
//!   having no way back.
//! - `default_role` cannot become `owner` or `admin` (`400 invalid_default_role`).

use axum::http::StatusCode;
use lullaby_common::factor::UserFactors;
use lullaby_common::{MemberRole, Organization, OrganizationSettings, User, UserStatus};
use serde::Deserialize;
use uuid::Uuid;

use super::factor_anchor::{
    anchor_context, is_anchored, load_user_factors, AnchorContext, FactorId,
};
use crate::error::ApiError;
use crate::AppState;

/// Whether the account holds a credential that signs it in despite enforced SSO (§A.12): an
/// anchored passkey, or a password with an anchored authenticator app.
pub(crate) fn can_break_glass(user: &User, factors: &UserFactors, ctx: &AnchorContext) -> bool {
    factors
        .passkeys
        .iter()
        .any(|p| is_anchored(factors, FactorId::Passkey(p.id), ctx))
        || (user.has_password() && is_anchored(factors, FactorId::Totp, ctx))
}

/// How many active owners of `org` cannot break glass.
pub(crate) async fn stranded_owners(
    state: &AppState,
    org: &Organization,
) -> Result<usize, ApiError> {
    let ctx = anchor_context(state, org.id).await?;
    let mut stranded = 0;
    for owner_id in super::security_alert::owners(state, org).await? {
        let Some(user) = state.storage.users().get(owner_id).await? else {
            continue;
        };
        if user.status != UserStatus::Active {
            continue;
        }
        let factors = load_user_factors(state, owner_id).await?;
        if !can_break_glass(&user, &factors, &ctx) {
            stranded += 1;
        }
    }
    Ok(stranded)
}

/// `settings` of the legacy `PUT /organizations/:id`: a field left out keeps its stored value
/// (B5b; `OrganizationSettings` itself fills absent fields with defaults).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SettingsPatch {
    pub enforce_sso: Option<bool>,
    pub allow_password_login: Option<bool>,
    pub auto_provision_users: Option<bool>,
    pub default_role: Option<MemberRole>,
}

/// What a settings patch changes: the policy before and after, and the security fields by name.
pub(crate) struct SettingsChange {
    pub old: super::sso_policy::Policy,
    pub new: super::sso_policy::Policy,
    pub security_fields: Vec<&'static str>,
}

impl SettingsChange {
    pub(crate) fn settings(&self) -> OrganizationSettings {
        self.new.settings()
    }
}

/// Check a settings patch of `org` by `user_id` (`platform_admin`: console power) through the
/// policy core. The caller spends the `sso_policy_change` proof when `security_fields` is not
/// empty.
pub(crate) async fn guard_settings_change(
    state: &AppState,
    org: &Organization,
    user_id: Uuid,
    platform_admin: bool,
    patch: &SettingsPatch,
) -> Result<SettingsChange, ApiError> {
    let domains = state
        .storage
        .organizations()
        .list_domain_rows(org.id)
        .await?;
    let old = super::sso_policy::Policy::of(org, &domains);
    let mut new = old.clone();
    if let Some(v) = patch.enforce_sso {
        new.enforce_sso = v;
    }
    if let Some(v) = patch.allow_password_login {
        new.allow_password_login = v;
    }
    if let Some(v) = patch.auto_provision_users {
        new.auto_provision_users = v;
    }
    if let Some(v) = &patch.default_role {
        new.default_role = *v;
    }
    let security_fields = old.security_changes(&new);
    if !security_fields.is_empty() {
        let owner = platform_admin
            || org.owner_id == user_id
            || super::organizations::holds_owner_seat(state, org.id, user_id).await?;
        if !owner {
            return Err(ApiError::coded(
                StatusCode::FORBIDDEN,
                "owner_required",
                "Only an owner can change how members sign in",
            ));
        }
    }
    let mut report = super::sso_policy::check_policy_change(
        state,
        org,
        user_id,
        platform_admin,
        &old,
        &new,
        &[],
    )
    .await?;
    if !report.blockers.is_empty() {
        return Err(report.blockers.remove(0));
    }
    Ok(SettingsChange {
        old,
        new,
        security_fields,
    })
}
