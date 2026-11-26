//! An organization's sign-in policy (enterprise SSO design, Phase B, commit B5a): `GET` and `PUT
//! /organizations/:org_id/policy`.
//!
//! The security fields are `enforce_sso`, `allow_password_login`, `auto_provision_users`,
//! `mfa_required`, `enforced_domains` and the session cap (`session_cap_hours`,
//! `session_idle_minutes`, B7: set only here; a change restamps the organization's live sessions). Changing any needs an owner (the
//! `owner_id` or an Owner seat) or a platform admin and a fresh `sso_policy_change` proof from an
//! anchored passkey or authenticator app, spent in the transaction that writes the policy. A request
//! that leaves every one at its stored value needs no proof. `default_role` is not a security field
//! (A15's `invalid_default_role` still holds).
//!
//! [`check_policy_change`] is the one core, shared with the legacy `PUT /organizations/:id` (B5b).
//! Its checks run by trigger, not on every write:
//!
//! * `enforce_sso` off to on, a domain added to `enforced_domains` while `enforce_sso` is on, or
//!   `allow_password_login` true to false while enforcement is active: a live connection
//!   (`sso_not_live`), a verified test of the live version in 30 days (`sso_not_tested`), a link
//!   under the live key for the caller unless a platform admin (`no_live_link`), no owner who could
//!   not break glass (`owner_stranded`), and no platform staff on an enforced domain unless
//!   `confirm` names `platform_staff_on_domain`.
//! * `mfa_required` off to on over a live connection: the IdP is known to ask for a second factor
//!   (`idp_mfa_unproven`, see [`super::sso_mfa::idp_mfa_proven`]).
//!
//! `dry_run: true` writes nothing, needs no proof and answers what the confirmation dialog shows.

use std::collections::BTreeSet;

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use chrono::{Duration, Utc};
use lullaby_common::{MemberRole, Organization, OrganizationSettings};
use lullaby_core::Claims;
use lullaby_storage::organizations::DomainRow;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::factor_anchor::{anchor_context, load_user_factors};
use super::org_owner_guard::can_break_glass;
use super::sso_approval::{require_owner, session_of};
use crate::error::ApiError;
use crate::AppState;

/// The proof purpose of changing a security field.
pub(super) const PURPOSE: &str = "sso_policy_change";
/// How recent a verified test of the live version must be to enforce SSO.
const TESTED_WITHIN_DAYS: i64 = 30;
/// The `confirm` entry that lets enforcement go on over platform staff.
const CONFIRM_STAFF: &str = "platform_staff_on_domain";

/// The policy as stored: the settings, the MFA requirement and the enforced approved domains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Policy {
    pub enforce_sso: bool,
    pub allow_password_login: bool,
    pub auto_provision_users: bool,
    pub default_role: MemberRole,
    pub mfa_required: bool,
    /// Lower case, sorted.
    pub enforced_domains: BTreeSet<String>,
    /// B7: 0 or 1 to 720.
    pub session_cap_hours: u32,
    /// B7: 0 or 5 to 1440.
    pub session_idle_minutes: u32,
}

impl Policy {
    pub(crate) fn of(org: &Organization, domains: &[DomainRow]) -> Self {
        Self {
            enforce_sso: org.settings.enforce_sso,
            allow_password_login: org.settings.allow_password_login,
            auto_provision_users: org.settings.auto_provision_users,
            default_role: org.settings.default_role,
            mfa_required: org.is_mfa_required,
            enforced_domains: domains
                .iter()
                .filter(|d| {
                    d.verification.verified
                        && d.approval.approved_at.is_some()
                        && d.approval.enforced
                })
                .map(|d| d.verification.domain.to_lowercase())
                .collect(),
            session_cap_hours: org.settings.session_cap_hours,
            session_idle_minutes: org.settings.session_idle_minutes,
        }
    }

    pub(crate) fn settings(&self) -> OrganizationSettings {
        OrganizationSettings {
            enforce_sso: self.enforce_sso,
            allow_password_login: self.allow_password_login,
            auto_provision_users: self.auto_provision_users,
            default_role: self.default_role,
            session_cap_hours: self.session_cap_hours,
            session_idle_minutes: self.session_idle_minutes,
        }
    }

    /// The session cap changes (B7): live sessions are restamped.
    fn cap_changes(&self, new: &Policy) -> bool {
        self.session_cap_hours != new.session_cap_hours
            || self.session_idle_minutes != new.session_idle_minutes
    }

    /// The security fields `new` changes against `self`, by name.
    pub(crate) fn security_changes(&self, new: &Policy) -> Vec<&'static str> {
        let mut changed = Vec::new();
        if self.enforce_sso != new.enforce_sso {
            changed.push("enforce_sso");
        }
        if self.allow_password_login != new.allow_password_login {
            changed.push("allow_password_login");
        }
        if self.auto_provision_users != new.auto_provision_users {
            changed.push("auto_provision_users");
        }
        if self.mfa_required != new.mfa_required {
            changed.push("mfa_required");
        }
        if self.enforced_domains != new.enforced_domains {
            changed.push("enforced_domains");
        }
        if self.session_cap_hours != new.session_cap_hours {
            changed.push("session_cap_hours");
        }
        if self.session_idle_minutes != new.session_idle_minutes {
            changed.push("session_idle_minutes");
        }
        changed
    }

    fn body(&self, org: &Organization) -> Value {
        json!({
            "enforce_sso": self.enforce_sso,
            "allow_password_login": self.allow_password_login,
            "auto_provision_users": self.auto_provision_users,
            "default_role": self.default_role,
            "mfa_required": self.mfa_required,
            "enforced_domains": self.enforced_domains,
            "session_cap_hours": self.session_cap_hours,
            "session_idle_minutes": self.session_idle_minutes,
            "enforcement_active": self.enforcement_active(org),
        })
    }

    /// `org_sign_in::enforcement_active` for this policy over `org`'s live connection.
    fn enforcement_active(&self, org: &Organization) -> bool {
        self.enforce_sso && org.has_sso() && !self.enforced_domains.is_empty()
    }
}

/// `PUT .../policy`: every field optional; an absent one keeps its stored value.
#[derive(Debug, Default, Deserialize)]
pub struct PolicyRequest {
    pub enforce_sso: Option<bool>,
    pub allow_password_login: Option<bool>,
    pub auto_provision_users: Option<bool>,
    pub default_role: Option<MemberRole>,
    pub mfa_required: Option<bool>,
    pub enforced_domains: Option<Vec<String>>,
    pub session_cap_hours: Option<u32>,
    pub session_idle_minutes: Option<u32>,
    /// Warnings the owner has seen and accepts (`platform_staff_on_domain`).
    #[serde(default)]
    pub confirm: Vec<String>,
    #[serde(default)]
    pub dry_run: bool,
}

impl PolicyRequest {
    /// `old` with the fields this request sends. `400 domain_not_approved` for an enforced domain
    /// that is not one of the organization's approved domains.
    fn apply(&self, old: &Policy, domains: &[DomainRow]) -> Result<Policy, ApiError> {
        let enforced_domains = match &self.enforced_domains {
            None => old.enforced_domains.clone(),
            Some(list) => {
                let approved: BTreeSet<String> = domains
                    .iter()
                    .filter(|d| d.verification.verified && d.approval.approved_at.is_some())
                    .map(|d| d.verification.domain.to_lowercase())
                    .collect();
                let mut out = BTreeSet::new();
                for domain in list {
                    let domain = domain.trim().to_lowercase();
                    if !approved.contains(&domain) {
                        return Err(ApiError::coded(
                            StatusCode::BAD_REQUEST,
                            "domain_not_approved",
                            "Only an approved domain of the organization can be enforced",
                        ));
                    }
                    out.insert(domain);
                }
                out
            }
        };
        let session_cap_hours = self.session_cap_hours.unwrap_or(old.session_cap_hours);
        let session_idle_minutes = self
            .session_idle_minutes
            .unwrap_or(old.session_idle_minutes);
        if !(session_cap_hours == 0 || (1..=720).contains(&session_cap_hours))
            || !(session_idle_minutes == 0 || (5..=1440).contains(&session_idle_minutes))
        {
            return Err(ApiError::coded(
                StatusCode::BAD_REQUEST,
                "invalid_session_cap",
                "The session cap is 1 to 720 hours and the idle limit 5 to 1440 minutes, or 0 for none",
            ));
        }
        Ok(Policy {
            session_cap_hours,
            session_idle_minutes,
            enforce_sso: self.enforce_sso.unwrap_or(old.enforce_sso),
            allow_password_login: self
                .allow_password_login
                .unwrap_or(old.allow_password_login),
            auto_provision_users: self
                .auto_provision_users
                .unwrap_or(old.auto_provision_users),
            default_role: self.default_role.unwrap_or(old.default_role),
            mfa_required: self.mfa_required.unwrap_or(old.mfa_required),
            enforced_domains,
        })
    }
}

/// What a policy change would meet: the refusals in the order the handler returns them, the
/// warnings it would give, and the counts of the confirmation dialog.
pub(crate) struct Report {
    pub blockers: Vec<ApiError>,
    pub warnings: Vec<&'static str>,
    pub governed_accounts: usize,
    pub stranded_owners: usize,
}

/// The one core of a policy change of `org` from `old` to `new` by `caller` (`platform_admin`:
/// acting by console power), shared by the policy route and the legacy `PUT` (B5b).
pub(crate) async fn check_policy_change(
    state: &AppState,
    org: &Organization,
    caller: Uuid,
    platform_admin: bool,
    old: &Policy,
    new: &Policy,
    confirm: &[String],
) -> Result<Report, ApiError> {
    let mut report = Report {
        blockers: Vec::new(),
        warnings: Vec::new(),
        governed_accounts: 0,
        stranded_owners: 0,
    };
    if new.default_role != old.default_role
        && matches!(new.default_role, MemberRole::Owner | MemberRole::Admin)
    {
        report.blockers.push(ApiError::coded(
            StatusCode::BAD_REQUEST,
            "invalid_default_role",
            "The default role of a new member can only be member",
        ));
    }
    if !old.auto_provision_users
        && new.auto_provision_users
        && super::scim_authority::directory_authoritative(state, org.id).await?
    {
        report
            .blockers
            .push(super::scim_authority::directory_authoritative_error());
    }
    let enforced: Vec<String> = new.enforced_domains.iter().cloned().collect();
    let accounts = state
        .storage
        .organizations()
        .accounts_on_domains(&enforced)
        .await?;
    report.governed_accounts = accounts.len();
    report.stranded_owners = super::org_owner_guard::stranded_owners(state, org).await?;

    // Enforcement turned on, or widened to a domain while on; or the password fallback turned off
    // while enforcement is active.
    let domain_added = new
        .enforced_domains
        .iter()
        .any(|d| !old.enforced_domains.contains(d));
    let enforcing = (new.enforce_sso && (!old.enforce_sso || domain_added))
        || (old.allow_password_login && !new.allow_password_login && new.enforcement_active(org));
    if enforcing {
        enforcement_checks(state, org, caller, platform_admin, &mut report).await?;
        if accounts.iter().any(|(_, _, staff)| *staff) {
            if confirm.iter().any(|c| c == CONFIRM_STAFF) {
                report.warnings.push(CONFIRM_STAFF);
            } else {
                report.blockers.push(ApiError::coded(
                    StatusCode::CONFLICT,
                    CONFIRM_STAFF,
                    "A platform staff account has an address on an enforced domain and would have \
                     to sign in through your identity provider. Confirm to go on",
                ));
            }
        }
    }
    if !old.mfa_required
        && new.mfa_required
        && org.has_sso()
        && !super::sso_mfa::idp_mfa_proven(state, org).await?
    {
        report.blockers.push(ApiError::coded(
            StatusCode::CONFLICT,
            "idp_mfa_unproven",
            "Nothing shows your identity provider asks for a second factor. Run a test sign-in \
             that uses one, or attest it on the connection, before requiring MFA",
        ));
    }
    if new.enforce_sso && !org.has_sso() {
        report.warnings.push("sso_not_live");
    }
    Ok(report)
}

/// The checks of turning enforcement on (or widening it), in the order they are reported.
async fn enforcement_checks(
    state: &AppState,
    org: &Organization,
    caller: Uuid,
    platform_admin: bool,
    report: &mut Report,
) -> Result<(), ApiError> {
    let Some(live) = org.sso_config.as_ref() else {
        report.blockers.push(ApiError::coded(
            StatusCode::CONFLICT,
            "sso_not_live",
            "Set up and approve a single sign-on connection first",
        ));
        return Ok(());
    };
    let version = state
        .storage
        .organizations()
        .sso_versions(org.id)
        .await?
        .map(|v| v.config_version)
        .unwrap_or_default();
    let tested = state
        .storage
        .sso_tests()
        .last_verified_at(org.id, version)
        .await?
        .is_some_and(|at| at > Utc::now() - Duration::days(TESTED_WITHIN_DAYS));
    if !tested {
        report.blockers.push(ApiError::coded(
            StatusCode::CONFLICT,
            "sso_not_tested",
            "Run a test sign-in of the live connection first (one in the last 30 days counts)",
        ));
    }
    if !platform_admin {
        let linked = match super::sso_key::connection_idp_key(live) {
            Some(key) => {
                state
                    .storage
                    .sso_links()
                    .has_link(org.id, &key, caller)
                    .await?
            }
            None => false,
        };
        if !linked {
            report.blockers.push(ApiError::coded(
                StatusCode::CONFLICT,
                "no_live_link",
                "Sign in once through your identity provider before requiring it",
            ));
        }
    }
    if report.stranded_owners > 0 {
        report.blockers.push(
            ApiError::coded(
                StatusCode::CONFLICT,
                "owner_stranded",
                "An owner has no passkey, or no password with an authenticator app, to sign in \
                 with if single sign-on is down. Add one first.",
            )
            .with_field("stranded_owners", report.stranded_owners),
        );
    }
    Ok(())
}

/// QB9: active privileged accounts on the organization's approved domains with no link under the
/// live key and no factor that could break glass. Informational, for the dialog.
async fn stranded_staff(
    state: &AppState,
    org: &Organization,
    domains: &[DomainRow],
) -> Result<usize, ApiError> {
    let approved: Vec<String> = domains
        .iter()
        .filter(|d| d.verification.verified && d.approval.approved_at.is_some())
        .map(|d| d.verification.domain.to_lowercase())
        .collect();
    let key = org
        .sso_config
        .as_ref()
        .and_then(super::sso_key::connection_idp_key);
    let ctx = anchor_context(state, org.id).await?;
    let mut stranded = 0;
    for (user_id, privileged, _) in state
        .storage
        .organizations()
        .accounts_on_domains(&approved)
        .await?
    {
        if !privileged {
            continue;
        }
        if let Some(key) = &key {
            if state
                .storage
                .sso_links()
                .has_link(org.id, key, user_id)
                .await?
            {
                continue;
            }
        }
        let Some(user) = state.storage.users().get(user_id).await? else {
            continue;
        };
        let factors = load_user_factors(state, user_id).await?;
        if !can_break_glass(&user, &factors, &ctx) {
            stranded += 1;
        }
    }
    Ok(stranded)
}

fn organization_not_found() -> ApiError {
    ApiError::not_found("organization_not_found", "Organization not found")
}

/// `GET /organizations/:org_id/policy` (owner, admin or platform admin).
pub async fn get_policy(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let org = super::sso::require_org_admin(&state, user_id, org_id).await?;
    let domains = state
        .storage
        .organizations()
        .list_domain_rows(org_id)
        .await?;
    Ok(Json(Policy::of(&org, &domains).body(&org)))
}

/// `PUT /organizations/:org_id/policy` (owner or platform admin; `X-Lullaby-Step-Up`
/// `sso_policy_change` when a security field changes). `200` with the policy now stored; with
/// `dry_run`, `200 {changes, blockers, warnings, governed_accounts, stranded_owners,
/// stranded_staff}` and nothing written.
///
/// Refusals: `403 owner_required`; `400 domain_not_approved`, `400 invalid_default_role`; the
/// checks of [`check_policy_change`]; `403 step_up_required`; `409 policy_changed` when the stored
/// policy moved under the request. None spends the proof.
pub async fn put_policy(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
    Json(req): Json<PolicyRequest>,
) -> Result<Json<Value>, ApiError> {
    crate::sso_binding::refuse_current_if_bound()?;
    let orgs = state.storage.organizations();
    let org = orgs
        .get_organization(org_id)
        .await?
        .ok_or_else(organization_not_found)?;
    let actor = require_owner(&state, user_id, &org).await?;
    let platform_admin = matches!(actor, super::sso_draft::MemberActor::PlatformAdmin(_));
    let domains = orgs.list_domain_rows(org_id).await?;
    let old = Policy::of(&org, &domains);
    let new = req.apply(&old, &domains)?;
    let changes = old.security_changes(&new);
    let mut report = check_policy_change(
        &state,
        &org,
        user_id,
        platform_admin,
        &old,
        &new,
        &req.confirm,
    )
    .await?;

    if req.dry_run {
        return Ok(Json(json!({
            "changes": changes,
            "blockers": report.blockers.iter().map(|b| b.code()).collect::<Vec<_>>(),
            "warnings": report.warnings,
            "governed_accounts": report.governed_accounts,
            "stranded_owners": report.stranded_owners,
            "stranded_staff": stranded_staff(&state, &org, &domains).await?,
        })));
    }
    if !report.blockers.is_empty() {
        return Err(report.blockers.remove(0));
    }
    if new == old {
        return Ok(Json(new.body(&org)));
    }

    let mut tx = state.storage.begin().await?;
    let spent = if changes.is_empty() {
        None
    } else {
        let session_id = session_of(&claims)?;
        Some(
            super::step_up::spend_account_proof_for_org_in(
                &state, &mut tx, &headers, user_id, session_id, PURPOSE, org_id,
            )
            .await?,
        )
    };
    let Some((settings, mfa)) = orgs.lock_policy_in(&mut tx, org_id).await? else {
        return Err(organization_not_found());
    };
    if serde_json::to_value(&settings).ok() != serde_json::to_value(old.settings()).ok()
        || mfa != old.mfa_required
    {
        // Dropping the transaction leaves the proof unspent.
        return Err(ApiError::coded(
            StatusCode::CONFLICT,
            "policy_changed",
            "The policy changed. Reload it and try again",
        ));
    }
    let enforced: Vec<String> = new.enforced_domains.iter().cloned().collect();
    let settings = new.settings();
    orgs.write_policy_in(&mut tx, org_id, &settings, new.mfa_required, &enforced)
        .await?;
    if old.cap_changes(&new) {
        state
            .storage
            .sessions()
            .restamp_org_in(
                &mut tx,
                org_id,
                settings.session_cap(),
                settings.session_idle_secs(),
            )
            .await?;
    }
    tx.commit().await.map_err(ApiError::internal_from)?;

    if let Some(spent) = spent {
        super::security_alert::raise(
            &state,
            &headers,
            super::security_alert::Alert {
                kind: super::security_alert::AlertKind::PolicyUpdated,
                scope: super::security_alert::Scope::Org(&org),
                user_id: Some(user_id),
                method: spent.method.as_deref(),
                email: true,
                extra: Some(json!({ "fields": changes })),
                actor: None,
            },
        )
        .await;
    }
    Ok(Json(new.body(&org)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> Policy {
        Policy {
            enforce_sso: false,
            allow_password_login: true,
            auto_provision_users: true,
            default_role: MemberRole::Member,
            mfa_required: false,
            enforced_domains: BTreeSet::new(),
            session_cap_hours: 0,
            session_idle_minutes: 0,
        }
    }

    #[test]
    fn the_security_fields_are_the_sign_in_fields_and_the_cap_and_not_the_default_role() {
        let old = policy();
        assert!(old.security_changes(&old).is_empty());
        let new = Policy {
            enforce_sso: true,
            allow_password_login: false,
            auto_provision_users: false,
            mfa_required: true,
            enforced_domains: BTreeSet::from(["a.example".to_string()]),
            session_cap_hours: 8,
            session_idle_minutes: 30,
            ..policy()
        };
        assert_eq!(
            old.security_changes(&new),
            [
                "enforce_sso",
                "allow_password_login",
                "auto_provision_users",
                "mfa_required",
                "enforced_domains",
                "session_cap_hours",
                "session_idle_minutes"
            ]
        );
        let role = Policy {
            default_role: MemberRole::Admin,
            ..policy()
        };
        assert!(old.security_changes(&role).is_empty());
    }
}
