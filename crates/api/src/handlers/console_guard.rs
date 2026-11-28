//! Guards for the admin console: the second-factor rule and step-up before destructive actions.
//!
//! # Who may use the console
//! Only a browser session (`web_session.rs`); `admin_middleware` refuses any `Authorization`
//! header, checks the account's console role against [`required_console_role`], and then:
//!
//! # Admins must use MFA
//! `admin_middleware` calls [`admin_mfa_refusal`]: `403 {"error":"admin_mfa_required"}` to an
//! administrator with neither a TOTP app nor a passkey, and `403
//! {"error":"admin_mfa_sign_in_required"}` to one whose browser session was not signed in with a
//! second factor (its stored `amr`; empty for a code, link, SSO or trusted-device sign-in), so the
//! console asks them to sign in again with it. Only routes behind
//! `admin_middleware` are refused. Enrolment (`/2fa/totp/*`, `/2fa/passkey/*`) and every
//! `/account/*` route sit behind `auth_middleware`, so an administrator without a factor can
//! always enrol one, and then signs in again with it to use the console.
//! `ADMIN_MFA_REQUIRED=false` is the emergency switch.
//!
//! # Step-up before a destructive console action
//! The console's confirm dialog gets a proof from `POST /account/step-up` (a TOTP code, a
//! passkey, or a code sent to the verified phone or email) for one of [`ConsolePurpose`], and
//! sends it as `X-Lullaby-Step-Up`. The server spends it once, bound to the admin, the session of
//! the token and the purpose. Two ways to require it on a route:
//!
//! 1. A layer, for a route whose every call is destructive (`routes.rs`):
//!    ```ignore
//!    .route(
//!        "/admin/foo/:id",
//!        delete(handlers::delete_foo)
//!            .route_layer(step_up_layer!(state, ConsolePurpose::ClientDelete)),
//!    )
//!    ```
//!    The route must sit in `admin_routes` (the layer reads what `admin_middleware` verified).
//! 2. The [`StepUp`] extractor, when only some calls are destructive (ban, not reactivate):
//!    take `step_up: StepUp` as a handler argument and call
//!    `step_up.require(&state, ConsolePurpose::UserBan).await?` on the destructive branch,
//!    before the change. It returns `ApiError`.
//!
//! A missing, wrong, spent, expired or foreign proof is one answer: `403 {"error":
//! "step_up_required"}`, which the console answers by asking again.

use axum::{
    extract::{FromRequestParts, Request, State},
    http::{request::Parts, HeaderMap},
    middleware::Next,
    response::{IntoResponse, Response},
};
use lullaby_common::{ConsoleRole, User};
use lullaby_core::{Claims, JwtService};
use uuid::Uuid;

use crate::{
    error::{ApiError, ErrorCode},
    AppState,
};

/// The header that carries the proof.
pub const STEP_UP_HEADER: &str = lullaby_common::headers::STEP_UP;
/// The code of the `403` for an administrator with no second factor (read by the tests).
#[cfg(test)]
pub const ADMIN_MFA_REQUIRED: &str = "admin_mfa_required";
/// The code of the `403` for a missing or unusable proof.
pub const STEP_UP_REQUIRED: &str = "step_up_required";
/// A real proof is `spt_` plus 43 characters; anything longer is not one.
const MAX_PROOF_LEN: usize = 200;

/// The code of the `403` for an administrator whose session was not signed in with a second
/// factor: the console signs the person out and asks them to sign in again with it (read by the
/// tests).
#[cfg(test)]
pub const ADMIN_MFA_SIGN_IN_REQUIRED: &str = "admin_mfa_sign_in_required";

/// Whether `user` has a second factor an administrator may rely on: a confirmed TOTP app or a
/// passkey.
pub fn has_second_factor(user: &User) -> bool {
    user.has_totp() || user.has_passkeys()
}

/// Whether a session's recorded sign-in (`amr`, stored on the browser session at the exchange)
/// verified two factor classes (`lullaby_common::amr::is_multi_factor`; the `mfa` marker counts
/// for nothing). A passkey sign-in the authenticator user-verified (`passkey` + `uv`) is two
/// classes and passes (product decision). One factor (a code, a link, SSO, a passkey without
/// `uv`) and an empty `amr` (a trusted device, a session from before the cookie) are `false`.
pub fn signed_in_with_second_factor(amr: &[String]) -> bool {
    super::mfa_policy::has_second_factor(amr)
}

tokio::task_local! {
    /// Whether the request being handled was authenticated by a browser session. Set by
    /// `auth_middleware` around the handler; absent (so `false`) anywhere else.
    pub static BROWSER_SESSION: bool;
    /// Whether that browser session was signed in with a second factor
    /// ([`signed_in_with_second_factor`] of its `amr`). Set next to [`BROWSER_SESSION`];
    /// absent (so `false`) anywhere else.
    pub static SECOND_FACTOR_USED: bool;
}

/// The admin MFA rule for a console caller: `None` when it passes, else the `403` to send.
/// With `admin_mfa_required` on: no factor enrolled is `admin_mfa_required` (enrol one); a factor
/// enrolled but not used at this session's sign-in is `admin_mfa_sign_in_required` (sign in again
/// with it). Enrolment alone is not enough: a passkey-only administrator who signed in with an
/// email code has a factor but did not use it.
pub fn admin_mfa_refusal(state: &AppState, user: &User, amr: &[String]) -> Option<Response> {
    if !state.config.security.admin_mfa_required {
        return None;
    }
    if !has_second_factor(user) {
        return Some(admin_mfa_required_response());
    }
    if !signed_in_with_second_factor(amr) {
        return Some(admin_mfa_sign_in_required_response());
    }
    None
}

/// Whether the caller of an organization route has platform-admin power there (acting on any
/// organization without being a member). All of: the request was authenticated by a browser
/// session (an access token, even an administrator's, never carries it), the account holds the
/// Admin console role, and, while the MFA rule is on, it has a second factor and that session
/// was signed in with it. Otherwise the caller is an ordinary user there. Never for a session
/// bound to an organization's IdP. Fails closed: outside `auth_middleware` it is `false`.
pub fn console_power(state: &AppState, user: &User) -> bool {
    // An SSO-bound session never has it, whatever `ADMIN_MFA_REQUIRED` says.
    if crate::sso_binding::current_is_bound() {
        return false;
    }
    let browser = BROWSER_SESSION.try_with(|b| *b).unwrap_or(false);
    let second_factor_used = SECOND_FACTOR_USED.try_with(|s| *s).unwrap_or(false);
    browser
        && user.console_role() >= Some(ConsoleRole::Admin)
        && (!state.config.security.admin_mfa_required
            || (has_second_factor(user) && second_factor_used))
}

/// The console role each console route needs: one row per `Admin`-class route (method, the route
/// template Axum matches, minimum role). Two tests walk the route recorder both ways, so a console route with no row, or a row with no route, fails the build. A route this
/// table does not know is still Admin (see [`required_console_role`]).
pub const CONSOLE_ROUTE_ROLES: &[(&str, &str, ConsoleRole)] = &[
    // Read-only: aggregates and configuration, no person-level data.
    ("GET", "/admin/audit/verify", ConsoleRole::ReadOnly),
    ("GET", "/admin/console-roles", ConsoleRole::ReadOnly),
    ("GET", "/admin/stats", ConsoleRole::ReadOnly),
    ("GET", "/admin/sign-in-experience", ConsoleRole::ReadOnly),
    ("GET", "/admin/webhooks", ConsoleRole::ReadOnly),
    ("GET", "/admin/webhooks/events", ConsoleRole::ReadOnly),
    ("GET", "/admin/environment", ConsoleRole::ReadOnly),
    ("GET", "/admin/signing-keys", ConsoleRole::ReadOnly),
    ("GET", "/admin/secrets/status", ConsoleRole::ReadOnly),
    ("GET", "/admin/retention", ConsoleRole::ReadOnly),
    (
        "GET",
        "/admin/clients/:client_id/jwt-template",
        ConsoleRole::ReadOnly,
    ),
    ("GET", "/admin/developer-scopes", ConsoleRole::ReadOnly),
    ("GET", "/admin/global-roles", ConsoleRole::ReadOnly),
    ("GET", "/admin/organization-scopes", ConsoleRole::ReadOnly),
    ("GET", "/admin/organization-roles", ConsoleRole::ReadOnly),
    ("GET", "/admin/stats/enhanced", ConsoleRole::ReadOnly),
    ("GET", "/admin/analytics/signups", ConsoleRole::ReadOnly),
    (
        "GET",
        "/admin/analytics/active-users",
        ConsoleRole::ReadOnly,
    ),
    ("GET", "/admin/analytics/sign-ins", ConsoleRole::ReadOnly),
    ("GET", "/admin/analytics/mfa", ConsoleRole::ReadOnly),
    ("GET", "/admin/upstream-providers", ConsoleRole::ReadOnly),
    ("GET", "/clients", ConsoleRole::ReadOnly),
    ("GET", "/clients/:client_id", ConsoleRole::ReadOnly),
    ("GET", "/metrics", ConsoleRole::ReadOnly),
    // Support: person-level reads (each audited) and the safe repairs. Every write here runs
    // `check_target`, so an account with a console role is out of reach below Owner.
    ("GET", "/admin/users", ConsoleRole::Support),
    ("GET", "/admin/users/:id", ConsoleRole::Support),
    ("POST", "/admin/users/:id/unlock", ConsoleRole::Support),
    ("POST", "/admin/users/:id/invite", ConsoleRole::Support),
    (
        "POST",
        "/admin/users/:id/verification-email",
        ConsoleRole::Support,
    ),
    (
        "POST",
        "/admin/users/:id/sign-in-link",
        ConsoleRole::Support,
    ),
    (
        "POST",
        "/admin/users/:id/password-reset",
        ConsoleRole::Support,
    ),
    ("GET", "/admin/users/:id/mfa", ConsoleRole::Support),
    (
        "POST",
        "/admin/users/:id/sessions/revoke",
        ConsoleRole::Support,
    ),
    ("GET", "/admin/users/:id/devices", ConsoleRole::Support),
    ("GET", "/admin/users/:id/identities", ConsoleRole::Support),
    (
        "GET",
        "/admin/users/:id/login-history",
        ConsoleRole::Support,
    ),
    ("GET", "/admin/users/:id/memberships", ConsoleRole::Support),
    ("GET", "/admin/audit", ConsoleRole::Support),
    ("GET", "/admin/audit/events", ConsoleRole::Support),
    ("GET", "/admin/erasure-jobs", ConsoleRole::Support),
    ("GET", "/admin/incidents", ConsoleRole::Support),
    ("GET", "/admin/sessions", ConsoleRole::Support),
    ("DELETE", "/admin/sessions/:id", ConsoleRole::Support),
    ("GET", "/admin/security/events", ConsoleRole::Support),
    ("GET", "/admin/organizations", ConsoleRole::Support),
    ("GET", "/admin/consent-notices", ConsoleRole::Support),
    ("GET", "/admin/rights-requests", ConsoleRole::Support),
    // Admin: every other console route (exports, metadata, status, contacts, factors,
    // organizations, clients, keys, webhooks, policy), including a route written without a row.
    (
        "POST",
        "/admin/setup-links/scrub-contact",
        ConsoleRole::Admin,
    ),
    ("PUT", "/admin/users/:id/status", ConsoleRole::Admin),
    ("POST", "/admin/users/bulk-status", ConsoleRole::Admin),
    ("POST", "/admin/users", ConsoleRole::Admin),
    ("GET", "/admin/users/export", ConsoleRole::Admin),
    ("PATCH", "/admin/users/:id", ConsoleRole::Admin),
    ("PUT", "/admin/users/:id/verification", ConsoleRole::Admin),
    ("GET", "/admin/users/:id/metadata", ConsoleRole::Admin),
    ("PUT", "/admin/users/:id/metadata", ConsoleRole::Admin),
    ("DELETE", "/admin/users/:id/mfa/totp", ConsoleRole::Admin),
    (
        "DELETE",
        "/admin/users/:id/mfa/passkeys/:passkey_id",
        ConsoleRole::Admin,
    ),
    ("GET", "/admin/audit/export", ConsoleRole::Admin),
    ("GET", "/admin/audit/export/v2", ConsoleRole::Admin),
    ("PUT", "/admin/sign-in-experience", ConsoleRole::Admin),
    (
        "PUT",
        "/admin/organizations/:org_id/mfa-required",
        ConsoleRole::Admin,
    ),
    ("POST", "/admin/webhooks", ConsoleRole::Admin),
    ("GET", "/admin/webhooks/:id", ConsoleRole::Admin),
    ("PATCH", "/admin/webhooks/:id", ConsoleRole::Admin),
    ("PUT", "/admin/webhooks/:id", ConsoleRole::Admin),
    ("DELETE", "/admin/webhooks/:id", ConsoleRole::Admin),
    (
        "POST",
        "/admin/webhooks/:id/rotate-secret",
        ConsoleRole::Admin,
    ),
    ("GET", "/admin/webhooks/:id/deliveries", ConsoleRole::Admin),
    (
        "POST",
        "/admin/webhooks/:id/deliveries/:delivery_id/replay",
        ConsoleRole::Admin,
    ),
    ("POST", "/admin/webhooks/:id/test", ConsoleRole::Admin),
    ("GET", "/admin/log-streams", ConsoleRole::Admin),
    ("GET", "/admin/authz/outbox", ConsoleRole::Admin),
    ("POST", "/admin/authz/outbox/:id/retry", ConsoleRole::Admin),
    ("POST", "/admin/authz/reconcile", ConsoleRole::Admin),
    ("GET", "/admin/authz/reconcile/runs/:id", ConsoleRole::Admin),
    ("POST", "/admin/secrets/rotate", ConsoleRole::Admin),
    ("PUT", "/admin/retention/:class", ConsoleRole::Admin),
    ("POST", "/admin/erasure-jobs/:id/cancel", ConsoleRole::Admin),
    ("POST", "/admin/incidents", ConsoleRole::Admin),
    ("PUT", "/admin/incidents/:id", ConsoleRole::Admin),
    ("GET", "/admin/impersonate/active", ConsoleRole::Admin),
    (
        "DELETE",
        "/admin/impersonate/sessions/:session_id",
        ConsoleRole::Admin,
    ),
    (
        "POST",
        "/admin/impersonate/sessions/:session_id/revoke",
        ConsoleRole::Admin,
    ),
    ("GET", "/admin/impersonation-logs", ConsoleRole::Admin),
    ("GET", "/admin/ldap/config", ConsoleRole::Admin),
    ("POST", "/admin/ldap/test", ConsoleRole::Admin),
    ("GET", "/admin/messaging", ConsoleRole::Admin),
    ("PUT", "/admin/messaging/:channel", ConsoleRole::Admin),
    ("DELETE", "/admin/messaging/:channel", ConsoleRole::Admin),
    ("POST", "/admin/messaging/:channel/test", ConsoleRole::Admin),
    ("GET", "/admin/branding", ConsoleRole::Admin),
    ("PUT", "/admin/branding", ConsoleRole::Admin),
    ("DELETE", "/admin/branding", ConsoleRole::Admin),
    ("POST", "/admin/branding/preview", ConsoleRole::Admin),
    (
        "POST",
        "/admin/clients/:client_id/branding/preview",
        ConsoleRole::Admin,
    ),
    ("GET", "/admin/branding/assets", ConsoleRole::Admin),
    ("POST", "/admin/branding/assets", ConsoleRole::Admin),
    ("DELETE", "/admin/branding/assets/:id", ConsoleRole::Admin),
    (
        "GET",
        "/admin/clients/:client_id/branding",
        ConsoleRole::Admin,
    ),
    (
        "PUT",
        "/admin/clients/:client_id/branding",
        ConsoleRole::Admin,
    ),
    (
        "DELETE",
        "/admin/clients/:client_id/branding",
        ConsoleRole::Admin,
    ),
    ("GET", "/admin/ldap/status", ConsoleRole::Admin),
    (
        "POST",
        "/admin/clients/:client_id/rotate-secret",
        ConsoleRole::Admin,
    ),
    (
        "PUT",
        "/admin/clients/:client_id/jwt-template",
        ConsoleRole::Admin,
    ),
    (
        "DELETE",
        "/admin/clients/:client_id/jwt-template",
        ConsoleRole::Admin,
    ),
    (
        "POST",
        "/admin/clients/:client_id/jwt-template/preview",
        ConsoleRole::Admin,
    ),
    ("POST", "/admin/developer-scopes", ConsoleRole::Admin),
    ("PUT", "/admin/developer-scopes/:name", ConsoleRole::Admin),
    (
        "DELETE",
        "/admin/developer-scopes/:name",
        ConsoleRole::Admin,
    ),
    ("POST", "/admin/global-roles", ConsoleRole::Admin),
    ("PUT", "/admin/global-roles/:name", ConsoleRole::Admin),
    ("DELETE", "/admin/global-roles/:name", ConsoleRole::Admin),
    ("POST", "/admin/organization-scopes", ConsoleRole::Admin),
    (
        "PUT",
        "/admin/organization-scopes/:name",
        ConsoleRole::Admin,
    ),
    (
        "DELETE",
        "/admin/organization-scopes/:name",
        ConsoleRole::Admin,
    ),
    ("POST", "/admin/organization-roles", ConsoleRole::Admin),
    ("PUT", "/admin/organization-roles/:name", ConsoleRole::Admin),
    (
        "DELETE",
        "/admin/organization-roles/:name",
        ConsoleRole::Admin,
    ),
    ("GET", "/admin/organizations/:org_id", ConsoleRole::Admin),
    (
        "GET",
        "/admin/organizations/:org_id/branding",
        ConsoleRole::Admin,
    ),
    (
        "PUT",
        "/admin/organizations/:org_id/branding",
        ConsoleRole::Admin,
    ),
    (
        "DELETE",
        "/admin/organizations/:org_id/branding",
        ConsoleRole::Admin,
    ),
    (
        "PUT",
        "/admin/organizations/:org_id/metadata",
        ConsoleRole::Admin,
    ),
    (
        "POST",
        "/admin/organizations/:org_id/restore",
        ConsoleRole::Admin,
    ),
    ("PUT", "/admin/upstream-providers/:id", ConsoleRole::Admin),
    (
        "DELETE",
        "/admin/upstream-providers/:id",
        ConsoleRole::Admin,
    ),
    ("POST", "/clients", ConsoleRole::Admin),
    ("PUT", "/clients/:client_id", ConsoleRole::Admin),
    ("DELETE", "/clients/:client_id", ConsoleRole::Admin),
    ("POST", "/clients/register", ConsoleRole::Admin),
    ("POST", "/admin/consent-notices", ConsoleRole::Admin),
    ("PUT", "/admin/rights-requests/:id", ConsoleRole::Admin),
    ("PUT", "/admin/users/:id/minor", ConsoleRole::Admin),
    // Owner: who holds power over the console and over what leaves it.
    ("DELETE", "/admin/users/:id", ConsoleRole::Owner),
    ("PUT", "/admin/users/:id/role", ConsoleRole::Owner),
    ("POST", "/admin/signing-keys/rotate", ConsoleRole::Owner),
    (
        "POST",
        "/admin/signing-keys/:kid/revoke",
        ConsoleRole::Owner,
    ),
    ("POST", "/admin/log-streams", ConsoleRole::Owner),
    ("PATCH", "/admin/log-streams/:id", ConsoleRole::Owner),
    ("DELETE", "/admin/log-streams/:id", ConsoleRole::Owner),
    ("POST", "/admin/log-streams/:id/test", ConsoleRole::Owner),
    ("POST", "/admin/impersonate/:user_id", ConsoleRole::Owner),
    ("GET", "/admin/management-keys", ConsoleRole::Owner),
    ("POST", "/admin/management-keys", ConsoleRole::Owner),
    ("DELETE", "/admin/management-keys/:id", ConsoleRole::Owner),
];

/// The console role a request to a console route needs, from the route template Axum matched
/// (`/admin/users/:id`, never the raw URI), read from [`CONSOLE_ROUTE_ROLES`]. A route the table
/// does not know is Admin (fail closed). `None` when no route matched: the caller is refused.
pub fn required_console_role(
    method: &axum::http::Method,
    matched_path: Option<&str>,
) -> Option<ConsoleRole> {
    let path = matched_path?;
    Some(
        CONSOLE_ROUTE_ROLES
            .iter()
            .find(|(m, p, _)| *m == method.as_str() && *p == path)
            .map_or(ConsoleRole::Admin, |(_, _, role)| *role),
    )
}

/// The `403` the admin routes send an administrator who has no second factor.
pub fn admin_mfa_required_response() -> Response {
    ApiError::from_code(
        ErrorCode::AdminMfaRequired,
        "Your administrator account needs a second factor to use the console",
    )
    .into_response()
}

/// The `403` the admin routes send an administrator whose session was not signed in with a
/// second factor.
pub fn admin_mfa_sign_in_required_response() -> Response {
    ApiError::from_code(
        ErrorCode::AdminMfaSignInRequired,
        "Sign in again with your second factor to use the console",
    )
    .into_response()
}

/// The destructive console actions that need a proof. Each is one step-up purpose
/// (`lullaby_common::step_up::valid_step_up_purpose` lists the same strings).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsolePurpose {
    UserDelete,
    UserBan,
    OrgDelete,
    OrgRestore,
    ClientDelete,
    SecretRotate,
    SessionsRevokeAll,
    ImpersonationEnd,
    MfaRemove,
    UserVerification,
    UserPasswordReset,
    UsersExport,
    /// Transferring an organization's ownership, by any caller (the owner on the account pages
    /// or a platform admin in the console).
    OrgTransfer,
    /// Changing a user's console role (`PUT /admin/users/:id/role`).
    RoleChange,
    /// Changing a user's email or phone (`PATCH /admin/users/:id`).
    UserContactChange,
    /// Changing an OAuth client (`PUT /clients/:id`), or creating a first-party one.
    ClientChange,
    /// Creating, changing or deleting an upstream sign-in provider.
    UpstreamChange,
    /// Configuring or removing an organization's SSO by platform-admin power.
    OrgSsoChange,
    /// Starting an impersonation (`POST /admin/impersonate/:user_id`).
    ImpersonationStart,
    /// Changing the sign-in experience (`PUT /admin/sign-in-experience`).
    SignInExperienceChange,
    /// Requiring or dropping an organization's MFA (`PUT /admin/organizations/:id/mfa-required`).
    OrgMfaChange,
    /// Changing a retention period (`PUT /admin/retention/:class`).
    RetentionChange,
    /// Creating or deleting a webhook, or pointing one at a new URL or adding PII to it.
    WebhookChange,
    /// Removing, demoting or changing the roles of an organization's co-owner (a holder of the
    /// `owner` seat who is not `owner_id`) by platform-admin power.
    OrgOwnerChange,
    /// Publishing a new signing key (`POST /admin/signing-keys/rotate`).
    SigningKeyRotate,
    /// Revoking a signing key (`POST /admin/signing-keys/:kid/revoke`).
    SigningKeyRevoke,
    /// Creating, changing, giving or deleting a custom organization role that holds an
    /// administrative scope (`org:members:write`, `org:settings:write`, `org:billing:write`,
    /// `org:credentials:write`), by an owner, a co-owner or a platform admin.
    OrgRoleChange,
    /// Creating, changing, testing or deleting a log stream.
    LogStreamChange,
    /// Rotating, promoting, cancelling or revoking a SAML connection's SP key by platform-admin
    /// power.
    OrgSpKeyChange,
    /// Re-queueing a failed seat-pipeline row or starting a reconcile
    /// (`POST /admin/authz/outbox/:id/retry`, `POST /admin/authz/reconcile`): both can rewrite who
    /// holds access in OpenFGA. A dry-run reconcile (`{"dry_run": true}`) writes nothing but takes
    /// the same proof: it reads the whole store and is an operator step, not a page view.
    AuthzRepair,
    /// Creating, changing or retiring a developer scope (`/admin/developer-scopes`): the registry
    /// of what a key or a machine app may hold.
    DeveloperScopeChange,
    /// Creating, changing or deleting a global role, an organization scope or a role of the
    /// organization role template (`/admin/global-roles`, `/admin/organization-scopes`,
    /// `/admin/organization-roles`): what roles and scopes tokens can carry.
    AccessCatalogChange,
    /// Publishing a consent notice (`POST /admin/consent-notices`): every account sees it and may
    /// have to accept it again.
    ConsentNoticePublish,
    /// Cancelling a scheduled erasure (`POST /admin/erasure-jobs/:id/cancel`).
    ErasureCancel,
    /// Replacing a user's or an organization's metadata (`PUT /admin/users/:id/metadata`,
    /// `PUT /admin/organizations/:org_id/metadata`): public metadata is read by apps from the token.
    MetadataChange,
    /// Setting or clearing the minor flag (`PUT /admin/users/:id/minor`).
    UserMinorChange,
    /// Saving or removing the email or SMS provider (`PUT`/`DELETE /admin/messaging/:channel`):
    /// whoever sets it receives every sign-in code and link.
    MessagingChange,
    /// Saving or resetting the deployment's or an app's branding (`PUT`/`DELETE /admin/branding`,
    /// `/admin/clients/:id/branding`): it changes what every sign-in page shows and says.
    BrandingChange,
    /// Creating a management key (`POST /admin/management-keys`): a bearer credential for the
    /// admin API.
    ManagementKeyChange,
}

impl ConsolePurpose {
    #[cfg(test)]
    pub const ALL: [ConsolePurpose; 39] = [
        ConsolePurpose::UserDelete,
        ConsolePurpose::UserBan,
        ConsolePurpose::OrgDelete,
        ConsolePurpose::OrgRestore,
        ConsolePurpose::ClientDelete,
        ConsolePurpose::SecretRotate,
        ConsolePurpose::SessionsRevokeAll,
        ConsolePurpose::ImpersonationEnd,
        ConsolePurpose::MfaRemove,
        ConsolePurpose::UserVerification,
        ConsolePurpose::UserPasswordReset,
        ConsolePurpose::UsersExport,
        ConsolePurpose::OrgTransfer,
        ConsolePurpose::RoleChange,
        ConsolePurpose::UserContactChange,
        ConsolePurpose::ClientChange,
        ConsolePurpose::UpstreamChange,
        ConsolePurpose::OrgSsoChange,
        ConsolePurpose::ImpersonationStart,
        ConsolePurpose::SignInExperienceChange,
        ConsolePurpose::OrgMfaChange,
        ConsolePurpose::RetentionChange,
        ConsolePurpose::WebhookChange,
        ConsolePurpose::OrgOwnerChange,
        ConsolePurpose::SigningKeyRotate,
        ConsolePurpose::SigningKeyRevoke,
        ConsolePurpose::OrgRoleChange,
        ConsolePurpose::LogStreamChange,
        ConsolePurpose::OrgSpKeyChange,
        ConsolePurpose::AuthzRepair,
        ConsolePurpose::DeveloperScopeChange,
        ConsolePurpose::AccessCatalogChange,
        ConsolePurpose::ConsentNoticePublish,
        ConsolePurpose::ErasureCancel,
        ConsolePurpose::MetadataChange,
        ConsolePurpose::UserMinorChange,
        ConsolePurpose::MessagingChange,
        ConsolePurpose::BrandingChange,
        ConsolePurpose::ManagementKeyChange,
    ];

    /// The purpose string the proof is minted and spent under.
    pub const fn as_str(self) -> &'static str {
        match self {
            ConsolePurpose::UserDelete => "console_user_delete",
            ConsolePurpose::UserBan => "console_user_ban",
            ConsolePurpose::OrgDelete => "console_org_delete",
            ConsolePurpose::OrgRestore => "console_org_restore",
            ConsolePurpose::ClientDelete => "console_client_delete",
            ConsolePurpose::SecretRotate => "console_secret_rotate",
            ConsolePurpose::SessionsRevokeAll => "console_sessions_revoke_all",
            ConsolePurpose::ImpersonationEnd => "console_impersonation_end",
            ConsolePurpose::MfaRemove => "console_mfa_remove",
            ConsolePurpose::UserVerification => "console_user_verification",
            ConsolePurpose::UserPasswordReset => "console_user_password_reset",
            ConsolePurpose::UsersExport => "console_users_export",
            ConsolePurpose::OrgTransfer => "console_org_transfer",
            ConsolePurpose::RoleChange => "console_role_change",
            ConsolePurpose::UserContactChange => "console_user_contact_change",
            ConsolePurpose::ClientChange => "console_client_change",
            ConsolePurpose::UpstreamChange => "console_upstream_change",
            ConsolePurpose::OrgSsoChange => "console_org_sso_change",
            ConsolePurpose::ImpersonationStart => "console_impersonation_start",
            ConsolePurpose::SignInExperienceChange => "console_sign_in_experience_change",
            ConsolePurpose::OrgMfaChange => "console_org_mfa_change",
            ConsolePurpose::RetentionChange => "console_retention_change",
            ConsolePurpose::WebhookChange => "console_webhook_change",
            ConsolePurpose::OrgOwnerChange => "console_org_owner_change",
            ConsolePurpose::SigningKeyRotate => "console_signing_key_rotate",
            ConsolePurpose::SigningKeyRevoke => "console_signing_key_revoke",
            ConsolePurpose::OrgRoleChange => "console_org_role_change",
            ConsolePurpose::LogStreamChange => "console_log_stream_change",
            ConsolePurpose::OrgSpKeyChange => "console_org_sp_key_change",
            ConsolePurpose::AuthzRepair => "console_authz_repair",
            ConsolePurpose::DeveloperScopeChange => "console_developer_scope_change",
            ConsolePurpose::AccessCatalogChange => "console_access_catalog_change",
            ConsolePurpose::ConsentNoticePublish => "console_consent_notice_publish",
            ConsolePurpose::ErasureCancel => "console_erasure_cancel",
            ConsolePurpose::MetadataChange => "console_metadata_change",
            ConsolePurpose::UserMinorChange => "console_user_minor_change",
            ConsolePurpose::MessagingChange => "console_messaging_change",
            ConsolePurpose::BrandingChange => "console_branding_change",
            ConsolePurpose::ManagementKeyChange => "console_management_key_change",
        }
    }
}

/// The message of every `403 step_up_required`.
pub(crate) const STEP_UP_MESSAGE: &str =
    "Confirm it is you with a passkey or authenticator code to do this";

/// `403 step_up_required`: the caller must prove it is them again (`POST /account/step-up`).
pub(crate) fn step_up_required() -> ApiError {
    ApiError::from_code(ErrorCode::StepUpRequired, STEP_UP_MESSAGE)
}

/// Spend the proof in `headers` for `purpose`, or refuse. A no-op when the guard is off
/// (`console_step_up_required = false`).
async fn spend_proof(
    state: &AppState,
    headers: &HeaderMap,
    admin_id: Uuid,
    claims: &Claims,
    purpose: ConsolePurpose,
) -> Result<(), ApiError> {
    spend_purpose(state, headers, admin_id, claims, purpose.as_str()).await
}

/// [`spend_purpose`] without spending: `403 step_up_required` unless the proof in `headers` is one
/// the spend would accept now (right user, session and purpose, unspent, unexpired). A no-op when
/// the guard is off. For a handler that must not do costly work for a caller whose proof it will
/// refuse; the spend itself still decides.
pub async fn peek_purpose(
    state: &AppState,
    headers: &HeaderMap,
    admin_id: Uuid,
    claims: &Claims,
    purpose: &str,
) -> Result<(), ApiError> {
    // A management key never has a proof: its scopes decide, whatever the switch says.
    if let Some(decision) = crate::management_keys::step_up_decision(purpose) {
        return decision;
    }
    if !state.config.security.console_step_up_required {
        return Ok(());
    }
    let proof = headers
        .get(STEP_UP_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|p| !p.is_empty() && p.len() <= MAX_PROOF_LEN)
        .ok_or_else(step_up_required)?;
    let session_id = claims
        .sid
        .as_deref()
        .and_then(|sid| Uuid::parse_str(sid).ok())
        .ok_or_else(step_up_required)?;
    state
        .storage
        .step_up_proofs()
        .peek_step_up_proof(
            &JwtService::hash_refresh_token(proof),
            admin_id,
            session_id,
            purpose,
        )
        .await
        .map_err(ApiError::internal_from)?
        .map(|_| ())
        .ok_or_else(step_up_required)
}

/// Spend the proof in `headers` for `purpose` (any step-up purpose Lullaby spends itself),
/// bound to `user_id` and the session of `claims`. A no-op when the guard is off
/// (`console_step_up_required = false`, the one step-up switch).
pub async fn spend_purpose(
    state: &AppState,
    headers: &HeaderMap,
    admin_id: Uuid,
    claims: &Claims,
    purpose: &str,
) -> Result<(), ApiError> {
    // A management key never has a proof: its scopes decide, whatever the switch says.
    if let Some(decision) = crate::management_keys::step_up_decision(purpose) {
        return decision;
    }
    if !state.config.security.console_step_up_required {
        return Ok(());
    }
    let proof = headers
        .get(STEP_UP_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|p| !p.is_empty() && p.len() <= MAX_PROOF_LEN)
        .ok_or_else(step_up_required)?;
    // A proof is bound to the session of the token: no session, no proof.
    let session_id = claims
        .sid
        .as_deref()
        .and_then(|sid| Uuid::parse_str(sid).ok())
        .ok_or_else(step_up_required)?;
    let spent = state
        .storage
        .step_up_proofs()
        .consume_step_up_proof(
            &JwtService::hash_refresh_token(proof),
            admin_id,
            session_id,
            purpose,
        )
        .await
        .map_err(ApiError::internal_from)?;
    if !spent {
        tracing::warn!(user_id = %admin_id, purpose, "step-up proof refused");
        return Err(step_up_required());
    }
    tracing::info!(user_id = %admin_id, purpose, "step-up proof spent");
    Ok(())
}

/// The caller of an admin route, with the proof it sent. Take it as a handler argument and call
/// [`StepUp::require`] on the destructive branch. Needs `admin_middleware` (it reads the
/// verified user id and claims).
pub struct StepUp {
    admin_id: Uuid,
    claims: Claims,
    headers: HeaderMap,
}

impl StepUp {
    /// Spend the proof for `purpose`: `403 step_up_required` without a valid one.
    pub async fn require(&self, state: &AppState, purpose: ConsolePurpose) -> Result<(), ApiError> {
        spend_proof(state, &self.headers, self.admin_id, &self.claims, purpose).await
    }

    /// [`Self::require`] without spending the proof: refuses what the spend would refuse now.
    pub async fn check(&self, state: &AppState, purpose: ConsolePurpose) -> Result<(), ApiError> {
        peek_purpose(
            state,
            &self.headers,
            self.admin_id,
            &self.claims,
            purpose.as_str(),
        )
        .await
    }
}

/// The proof of a request, handed to a store that spends it in its own transaction
/// ([`StepUp::for_transaction`]).
pub struct TransactionProof {
    required: bool,
    token_hash: Option<String>,
    user_id: Uuid,
    session_id: Option<Uuid>,
    purpose: &'static str,
}

impl TransactionProof {
    pub fn as_spend(&self) -> lullaby_storage::org_custom_roles::ProofSpend<'_> {
        lullaby_storage::org_custom_roles::ProofSpend {
            required: self.required,
            token_hash: self.token_hash.as_deref(),
            user_id: self.user_id,
            session_id: self.session_id,
            purpose: self.purpose,
        }
    }
}

impl StepUp {
    /// The proof for `purpose` as a spend for a store's transaction (a write that spends it
    /// itself, after its last check, so a refused write leaves it unspent). Nothing is read or
    /// spent here: pair it with [`Self::check`], which refuses what the spend would refuse now.
    pub fn for_transaction(&self, state: &AppState, purpose: ConsolePurpose) -> TransactionProof {
        let token_hash = self
            .headers
            .get(STEP_UP_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|p| !p.is_empty() && p.len() <= MAX_PROOF_LEN)
            .map(JwtService::hash_refresh_token);
        // A management key: allowed by its scopes (no proof needed), or required with no proof
        // (so the store refuses).
        let (required, token_hash) =
            match crate::management_keys::step_up_decision(purpose.as_str()) {
                Some(Ok(())) => (false, None),
                Some(Err(_)) => (true, None),
                None => (state.config.security.console_step_up_required, token_hash),
            };
        TransactionProof {
            required,
            token_hash,
            user_id: self.admin_id,
            session_id: self
                .claims
                .sid
                .as_deref()
                .and_then(|sid| Uuid::parse_str(sid).ok()),
            purpose: purpose.as_str(),
        }
    }
}

#[axum::async_trait]
impl<S: Send + Sync> FromRequestParts<S> for StepUp {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, ApiError> {
        let admin_id = parts.extensions.get::<Uuid>().copied();
        let claims = parts.extensions.get::<Claims>().cloned();
        match (admin_id, claims) {
            (Some(admin_id), Some(claims)) => Ok(StepUp {
                admin_id,
                claims,
                headers: parts.headers.clone(),
            }),
            _ => Err(ApiError::from_code(
                ErrorCode::ConsoleSessionRequired,
                "A console session is required",
            )),
        }
    }
}

/// State of [`step_up_gate`]: the app and the purpose the route needs a proof for.
#[derive(Clone)]
pub struct StepUpGate {
    state: AppState,
    purpose: ConsolePurpose,
}

impl StepUpGate {
    pub fn new(state: &AppState, purpose: ConsolePurpose) -> Self {
        Self {
            state: state.clone(),
            purpose,
        }
    }
}

/// Route layer: spend the proof for the gate's purpose before the handler runs.
pub async fn step_up_gate(
    State(gate): State<StepUpGate>,
    request: Request,
    next: Next,
) -> Response {
    let admin_id = request.extensions().get::<Uuid>().copied();
    let claims = request.extensions().get::<Claims>().cloned();
    let headers = request.headers().clone();
    let (Some(admin_id), Some(claims)) = (admin_id, claims) else {
        return ApiError::from_code(
            ErrorCode::ConsoleSessionRequired,
            "A console session is required",
        )
        .into_response();
    };
    match spend_proof(&gate.state, &headers, admin_id, &claims, gate.purpose).await {
        Ok(()) => next.run(request).await,
        Err(e) => e.into_response(),
    }
}

/// `step_up_layer!(state, ConsolePurpose::X)`: the route layer that spends a proof for `X`
/// (see the module docs). Use it as `delete(handler).route_layer(step_up_layer!(state, ..))`.
macro_rules! step_up_layer {
    ($state:expr, $purpose:expr) => {
        axum::middleware::from_fn_with_state(
            $crate::handlers::console_guard::StepUpGate::new(&$state, $purpose),
            $crate::handlers::console_guard::step_up_gate,
        )
    };
}
pub(crate) use step_up_layer;

#[cfg(test)]
mod tests {
    //! Unit tests, and DB-backed ones that return at once without `LULLABY_TEST_DATABASE_URL`.
    //! The two guards are off in the default test config; each test switches on what it tests.

    use axum::{
        body::Body,
        http::{header, Method, Request, StatusCode},
        Router,
    };
    use chrono::{Duration, Utc};
    use lullaby_common::step_up::valid_step_up_purpose;
    use lullaby_common::{UserRole, UserStatus};
    use lullaby_core::TotpService;
    use serde_json::{json, Value};

    use super::*;
    use crate::middleware::suspension_tests::{call, make_user, mfa_session_token, session_token};
    use crate::test_support::{
        app_for, send, test_database_url, test_redis, test_state, test_state_with,
        test_state_with_cache, TestResponse,
    };

    #[test]
    fn every_console_purpose_is_a_valid_step_up_purpose_and_distinct() {
        let mut seen = std::collections::HashSet::new();
        for purpose in ConsolePurpose::ALL {
            assert!(valid_step_up_purpose(purpose.as_str()), "{purpose:?}");
            assert!(purpose.as_str().starts_with("console_"));
            assert!(seen.insert(purpose.as_str()), "{purpose:?} repeats");
        }
    }

    /// A role with an administrative scope is a standing grant of power, so writing, giving or
    /// deleting one is spent under its own purpose, not `console_org_owner_change` (which is
    /// asked of platform admins only). Not anchored: a passkey, an authenticator code or a code
    /// to the person's own inbox is enough, as for `console_org_owner_change`.
    #[test]
    fn org_role_change_is_its_own_unanchored_console_purpose() {
        assert_eq!(
            ConsolePurpose::OrgRoleChange.as_str(),
            "console_org_role_change"
        );
        assert!(ConsolePurpose::ALL.contains(&ConsolePurpose::OrgRoleChange));
        assert!(valid_step_up_purpose("console_org_role_change"));
        assert!(!lullaby_common::step_up::ANCHORED_STEP_UP_PURPOSES
            .contains(&"console_org_role_change"));
    }

    /// `call` with an `X-Lullaby-Step-Up` header.
    async fn call_with_proof(
        app: &Router,
        method: Method,
        uri: &str,
        token: &str,
        proof: Option<&str>,
        body: Option<Value>,
    ) -> TestResponse {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"));
        if let Some(proof) = proof {
            builder = builder.header(STEP_UP_HEADER, proof);
        }
        let body = match body {
            Some(b) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Body::from(b.to_string())
            }
            None => Body::empty(),
        };
        send(app, builder.body(body).expect("valid request")).await
    }

    /// A stored, unspent proof for `user`, `session` and `purpose`.
    async fn mint(state: &AppState, user: &User, session: Uuid, purpose: &str) -> String {
        let proof = format!("spt_{}", Uuid::new_v4());
        state
            .storage
            .step_up_proofs()
            .insert_step_up_proof(
                &JwtService::hash_refresh_token(&proof),
                user.id,
                session,
                purpose,
                Utc::now() + Duration::seconds(300),
            )
            .await
            .unwrap();
        proof
    }

    fn is_step_up_refusal(res: &TestResponse) -> bool {
        res.status == StatusCode::FORBIDDEN && res.json()["error"] == STEP_UP_REQUIRED
    }

    // A passkey the summary query reads (credential bytes are not checked here).
    const PASSKEY: &str = r#"{"cred":{"cred_id":"AQIDBAUGBwgJCgsMDQ4PEA","cred":{"type_":"ES256","key":{"EC_EC2":{"curve":"SECP256R1","x":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA","y":"ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8"}}},"counter":0,"transports":null,"user_verified":true,"backup_eligible":false,"backup_state":false,"registration_policy":"preferred","extensions":{"cred_protect":"Ignored","hmac_create_secret":"NotRequested","appid":"NotRequested","cred_props":"Ignored"},"attestation":{"data":"None","metadata":"None"},"attestation_format":"none"}}"#;

    #[tokio::test(flavor = "multi_thread")]
    async fn an_administrator_without_a_second_factor_is_refused_but_can_enrol_one() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state_with(|c| c.security.admin_mfa_required = true).await;
        let app = app_for(state.clone()).await;
        let mut admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
        let (token, _) = session_token(&state, &admin).await;

        // No factor: every admin route says so, and a plain user still just gets 403.
        for uri in ["/admin/users", "/admin/stats/enhanced", "/admin/stats"] {
            let res = call(&app, Method::GET, uri, &token, None).await;
            assert_eq!(res.status, StatusCode::FORBIDDEN, "{uri}");
            assert_eq!(res.json()["error"], ADMIN_MFA_REQUIRED, "{uri}");
        }
        let user = make_user(&state, UserStatus::Active, UserRole::User).await;
        let (user_token, _) = session_token(&state, &user).await;
        let res = call(&app, Method::GET, "/admin/users", &user_token, None).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);
        assert_ne!(res.json()["error"], ADMIN_MFA_REQUIRED);

        // The way out stays open: the account and the enrolment routes are not admin routes.
        let res = call(&app, Method::GET, "/profile", &token, None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let res = call(
            &app,
            Method::POST,
            "/2fa/totp/setup",
            &token,
            Some(json!({})),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());

        // A pending TOTP secret is not a factor. A confirmed one is, but the session must be
        // signed in with it: the same session (no second factor at sign-in) is told to sign in
        // again, and a sign-in that used it opens the console.
        admin = state.storage.users().get(admin.id).await.unwrap().unwrap();
        assert!(!admin.totp_enabled, "setup alone does not enable it");
        let res = call(&app, Method::GET, "/admin/users", &token, None).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);
        admin.totp_secret = Some(TotpService::generate_secret().unwrap());
        admin.totp_enabled = true;
        state.storage.users().update(&admin).await.unwrap();
        state
            .storage
            .users()
            .set_mfa(
                admin.id,
                admin.totp_secret.as_deref(),
                admin.totp_enabled,
                &admin.backup_codes,
            )
            .await
            .unwrap();
        let res = call(&app, Method::GET, "/admin/users", &token, None).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);
        assert_eq!(res.json()["error"], ADMIN_MFA_SIGN_IN_REQUIRED);
        let (mfa_token, _) = mfa_session_token(&state, &admin).await;
        let res = call(&app, Method::GET, "/admin/users", &mfa_token, None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());

        // A passkey is a factor as well.
        let other = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
        let (other_token, _) = mfa_session_token(&state, &other).await;
        let res = call(&app, Method::GET, "/admin/users", &other_token, None).await;
        assert_eq!(res.json()["error"], ADMIN_MFA_REQUIRED);
        state
            .storage
            .passkeys()
            .insert(
                other.id,
                &lullaby_storage::NewPasskey {
                    id: Uuid::new_v4(),
                    credential_id: Uuid::new_v4().as_bytes().to_vec(),
                    name: "Key".into(),
                    passkey: serde_json::from_str(PASSKEY).unwrap(),
                    aaguid: None,
                    user_verified: true,
                    backup_eligible: false,
                    backup_state: false,
                    transports: None,
                    platform: None,
                    created_at: Some(Utc::now()),
                    enrolment: Default::default(),
                },
            )
            .await
            .unwrap();
        let res = call(&app, Method::GET, "/admin/users", &other_token, None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());

        // The same administrator with the rule off (the default config) passes without one.
        let relaxed_state = test_state().await;
        let relaxed = app_for(relaxed_state.clone()).await;
        let bare = make_user(&relaxed_state, UserStatus::Active, UserRole::Admin).await;
        let (bare_token, _) = session_token(&relaxed_state, &bare).await;
        let res = call(&relaxed, Method::GET, "/admin/users", &bare_token, None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn platform_admin_power_on_organization_routes_needs_the_second_factor_too() {
        if test_database_url().is_none() {
            return;
        }
        let strict = test_state_with(|c| c.security.admin_mfa_required = true).await;
        let relaxed = test_state().await;
        let mut admin = make_user(&strict, UserStatus::Active, UserRole::Admin).await;
        let power = |state: &AppState, user: &User, used: bool| {
            BROWSER_SESSION.sync_scope(true, || {
                SECOND_FACTOR_USED.sync_scope(used, || console_power(state, user))
            })
        };
        assert!(power(&relaxed, &admin, false));
        assert!(!power(&strict, &admin, true));
        admin.totp_secret = Some(TotpService::generate_secret().unwrap());
        admin.totp_enabled = true;
        assert!(power(&strict, &admin, true));
        // Enrolled but not used at this session's sign-in: no power.
        assert!(!power(&strict, &admin, false));
        let user = make_user(&strict, UserStatus::Active, UserRole::User).await;
        assert!(!power(&relaxed, &user, true));
    }

    /// Platform-admin power belongs to the browser session: the same Admin account with an
    /// access token (or with no request context at all) is an ordinary user on those routes.
    #[tokio::test(flavor = "multi_thread")]
    async fn platform_admin_power_is_for_a_browser_session_only() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
        assert!(BROWSER_SESSION.sync_scope(true, || console_power(&state, &admin)));
        assert!(!BROWSER_SESSION.sync_scope(false, || console_power(&state, &admin)));
        assert!(
            !console_power(&state, &admin),
            "outside a request: fail closed"
        );
    }

    /// Read-only and Support are console roles, not console power: an organization route still
    /// needs `>= Admin`, so they act as ordinary users there.
    #[tokio::test(flavor = "multi_thread")]
    async fn console_power_is_still_admin_and_above() {
        let state = test_state().await;
        let power = |role: UserRole| {
            let mut user = User::new("p@example.invalid".to_string(), String::new());
            user.role = role;
            BROWSER_SESSION.sync_scope(true, || console_power(&state, &user))
        };
        assert!(!power(UserRole::User));
        assert!(!power(UserRole::ReadOnly));
        assert!(!power(UserRole::Support));
        assert!(power(UserRole::Admin));
        assert!(power(UserRole::SuperAdmin));
    }

    /// Every console route the router registers, as `(method, path)`.
    async fn recorded_admin_routes() -> std::collections::BTreeSet<(String, String)> {
        let (_, recorded) = crate::routes::create_router_recorded(test_state().await);
        recorded
            .iter()
            .filter(|r| r.class == crate::route_policy::RouteClass::Admin)
            .map(|r| (r.method.to_string(), r.path.to_string()))
            .collect()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn every_admin_class_route_has_an_explicit_role_row() {
        let table: std::collections::BTreeSet<(String, String)> = CONSOLE_ROUTE_ROLES
            .iter()
            .map(|(m, p, _)| (m.to_string(), p.to_string()))
            .collect();
        let missing: Vec<String> = recorded_admin_routes()
            .await
            .difference(&table)
            .map(|(m, p)| format!("{m} {p}"))
            .collect();
        assert!(
            missing.is_empty(),
            "console routes with no row in CONSOLE_ROUTE_ROLES: {missing:?}"
        );
        assert_eq!(
            table.len(),
            CONSOLE_ROUTE_ROLES.len(),
            "a route has two rows in CONSOLE_ROUTE_ROLES"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_table_has_no_row_for_a_route_that_does_not_exist() {
        let routes = recorded_admin_routes().await;
        let stale: Vec<String> = CONSOLE_ROUTE_ROLES
            .iter()
            .filter(|(m, p, _)| !routes.contains(&(m.to_string(), p.to_string())))
            .map(|(m, p, _)| format!("{m} {p}"))
            .collect();
        assert!(
            stale.is_empty(),
            "rows in CONSOLE_ROUTE_ROLES for routes that are not registered: {stale:?}"
        );
    }

    #[test]
    fn the_route_table_names_owner_routes_and_fails_closed() {
        use axum::http::Method;
        let role = |m: Method, p: Option<&str>| required_console_role(&m, p);
        for (m, p) in [
            (Method::PUT, "/admin/users/:id/role"),
            (Method::DELETE, "/admin/users/:id"),
            (Method::POST, "/admin/impersonate/:user_id"),
            (Method::POST, "/admin/signing-keys/rotate"),
            (Method::POST, "/admin/signing-keys/:kid/revoke"),
        ] {
            assert_eq!(
                role(m.clone(), Some(p)),
                Some(ConsoleRole::Owner),
                "{m} {p}"
            );
        }
        // The same template with another method, and any other console route, is Admin;
        // reading a person's record is Support.
        assert_eq!(
            role(Method::PATCH, Some("/admin/users/:id")),
            Some(ConsoleRole::Admin)
        );
        assert_eq!(
            role(Method::GET, Some("/admin/users/:id")),
            Some(ConsoleRole::Support)
        );
        // Reading the signing keys (public keys and status) is Read-only; only the writes are Owner.
        assert_eq!(
            role(Method::GET, Some("/admin/signing-keys")),
            Some(ConsoleRole::ReadOnly)
        );
        assert_eq!(
            role(Method::GET, Some("/admin/users/:id/role")),
            Some(ConsoleRole::Admin)
        );
        assert_eq!(
            role(Method::POST, Some("/clients/register")),
            Some(ConsoleRole::Admin)
        );
        assert_eq!(
            role(Method::GET, Some("/metrics")),
            Some(ConsoleRole::ReadOnly)
        );
        assert_eq!(
            role(Method::GET, Some("/admin/not-in-the-table")),
            Some(ConsoleRole::Admin)
        );
        // The raw URI is not a template: it is not what decides.
        assert_eq!(
            role(
                Method::DELETE,
                Some("/admin/users/00000000-0000-0000-0000-000000000000")
            ),
            Some(ConsoleRole::Admin)
        );
        // No matched route: refused.
        assert_eq!(role(Method::GET, None), None);
    }

    /// Run one gated request four ways: no proof, a proof for another purpose, the right proof
    /// (spent), and that proof again. Returns the answer to the right proof.
    async fn assert_gated(
        state: &AppState,
        app: &Router,
        admin: &User,
        (token, session): (&str, Uuid),
        (method, uri, body): (Method, &str, Option<Value>),
        purpose: ConsolePurpose,
    ) -> TestResponse {
        let label = format!("{method} {uri}");
        let res = call_with_proof(app, method.clone(), uri, token, None, body.clone()).await;
        assert!(
            is_step_up_refusal(&res),
            "{label}: no proof: {}",
            res.text()
        );

        let other = ConsolePurpose::ALL
            .into_iter()
            .find(|p| *p != purpose)
            .unwrap();
        let wrong = mint(state, admin, session, other.as_str()).await;
        let res =
            call_with_proof(app, method.clone(), uri, token, Some(&wrong), body.clone()).await;
        assert!(
            is_step_up_refusal(&res),
            "{label}: wrong purpose: {}",
            res.text()
        );

        let proof = mint(state, admin, session, purpose.as_str()).await;
        let done =
            call_with_proof(app, method.clone(), uri, token, Some(&proof), body.clone()).await;
        assert!(
            !is_step_up_refusal(&done),
            "{label}: right proof: {}",
            done.text()
        );
        let again = call_with_proof(app, method, uri, token, Some(&proof), body).await;
        assert!(
            is_step_up_refusal(&again),
            "{label}: spent twice: {}",
            again.text()
        );
        done
    }

    /// A state with the step-up guard on, its router, and a super admin with a session. The
    /// admin routes allow 30 requests a minute per address and state, so each test builds its own.
    async fn fixture() -> (AppState, Router, User, String, Uuid) {
        let state = test_state_with(|c| c.security.console_step_up_required = true).await;
        let app = app_for(state.clone()).await;
        let admin = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
        let (token, session) = session_token(&state, &admin).await;
        (state, app, admin, token, session)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn deleting_and_suspending_a_user_need_a_proof() {
        if test_database_url().is_none() {
            return;
        }
        let (state, app, admin, token, session) = fixture().await;
        let who = (token.as_str(), session);

        // Delete a user: with the proof the user is gone.
        let victim = make_user(&state, UserStatus::Active, UserRole::User).await;
        let res = assert_gated(
            &state,
            &app,
            &admin,
            who,
            (Method::DELETE, &format!("/admin/users/{}", victim.id), None),
            ConsolePurpose::UserDelete,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert!(state
            .storage
            .users()
            .get(victim.id)
            .await
            .unwrap()
            .is_none());

        // Suspend: needs a proof, and with it the account is suspended.
        let target = make_user(&state, UserStatus::Active, UserRole::User).await;
        let uri = format!("/admin/users/{}/status", target.id);
        let res = assert_gated(
            &state,
            &app,
            &admin,
            who,
            (
                Method::PUT,
                &uri,
                Some(json!({"status": "suspended", "reason": "Test suspension"})),
            ),
            ConsolePurpose::UserBan,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let stored = state.storage.users().get(target.id).await.unwrap().unwrap();
        assert_eq!(stored.status, UserStatus::Suspended);
        // Reactivating is not destructive: no proof.
        let res = call(
            &app,
            Method::PUT,
            &uri,
            &token,
            Some(json!({"status": "active"})),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn changing_a_console_role_needs_a_proof() {
        if test_database_url().is_none() {
            return;
        }
        let (state, app, admin, token, session) = fixture().await;
        let mut target = make_user(&state, UserStatus::Active, UserRole::User).await;
        // A console role goes only to an account with a verified address.
        target.email_verified = true;
        state.storage.users().update(&target).await.unwrap();
        let res = assert_gated(
            &state,
            &app,
            &admin,
            (token.as_str(), session),
            (
                Method::PUT,
                &format!("/admin/users/{}/role", target.id),
                Some(json!({ "role": "admin" })),
            ),
            ConsolePurpose::RoleChange,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let stored = state.storage.users().get(target.id).await.unwrap().unwrap();
        assert_eq!(stored.role, UserRole::Admin);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn deleting_a_client_and_rotating_secrets_need_a_proof() {
        if test_database_url().is_none() {
            return;
        }
        let (state, app, admin, token, session) = fixture().await;
        let who = (token.as_str(), session);
        for (method, uri, purpose) in [
            (
                Method::DELETE,
                "/clients/no-such-client",
                ConsolePurpose::ClientDelete,
            ),
            (
                Method::POST,
                "/admin/clients/no-such-client/rotate-secret",
                ConsolePurpose::SecretRotate,
            ),
            (
                Method::POST,
                "/admin/secrets/rotate",
                ConsolePurpose::SecretRotate,
            ),
        ] {
            assert_gated(&state, &app, &admin, who, (method, uri, None), purpose).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn ending_an_impersonation_and_rotating_a_webhook_secret_need_a_proof() {
        if test_database_url().is_none() {
            return;
        }
        let (state, app, admin, token, session) = fixture().await;
        let who = (token.as_str(), session);
        let nobody = Uuid::new_v4();
        for (method, uri, body, purpose) in [
            (
                Method::POST,
                format!("/admin/webhooks/{nobody}/rotate-secret"),
                None,
                ConsolePurpose::SecretRotate,
            ),
            (
                Method::DELETE,
                format!("/admin/impersonate/sessions/{nobody}"),
                None,
                ConsolePurpose::ImpersonationEnd,
            ),
            (
                Method::POST,
                format!("/admin/impersonate/sessions/{nobody}/revoke"),
                Some(json!({"reason": "test"})),
                ConsolePurpose::ImpersonationEnd,
            ),
        ] {
            assert_gated(&state, &app, &admin, who, (method, &uri, body), purpose).await;
        }

        // A proof is the session's: another session of the same admin cannot spend it.
        let (_other_token, other_session) = session_token(&state, &admin).await;
        let theirs = mint(
            &state,
            &admin,
            other_session,
            ConsolePurpose::ImpersonationEnd.as_str(),
        )
        .await;
        let res = call_with_proof(
            &app,
            Method::DELETE,
            &format!("/admin/impersonate/sessions/{nobody}"),
            &token,
            Some(&theirs),
            None,
        )
        .await;
        assert!(
            is_step_up_refusal(&res),
            "another session's proof: {}",
            res.text()
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn user_security_changes_and_the_export_need_a_proof() {
        if test_database_url().is_none() {
            return;
        }
        let (state, app, admin, token, session) = fixture().await;
        let who = (token.as_str(), session);
        let nobody = Uuid::new_v4();
        for (method, uri, body, purpose) in [
            (
                Method::DELETE,
                format!("/admin/users/{nobody}/mfa/totp"),
                None,
                ConsolePurpose::MfaRemove,
            ),
            (
                Method::DELETE,
                format!("/admin/users/{nobody}/mfa/passkeys/{nobody}"),
                None,
                ConsolePurpose::MfaRemove,
            ),
            (
                Method::PUT,
                format!("/admin/users/{nobody}/verification"),
                Some(json!({"email_verified": true})),
                ConsolePurpose::UserVerification,
            ),
            (
                Method::POST,
                format!("/admin/users/{nobody}/password-reset"),
                Some(json!({})),
                ConsolePurpose::UserPasswordReset,
            ),
            (
                Method::GET,
                "/admin/users/export".to_string(),
                None,
                ConsolePurpose::UsersExport,
            ),
        ] {
            assert_gated(&state, &app, &admin, who, (method, &uri, body), purpose).await;
        }
    }

    /// A platform admin acting by that power needs a proof to delete or hand over an
    /// organization; its owner, through the account pages, does not (even a platform admin who
    /// owns it).
    #[tokio::test(flavor = "multi_thread")]
    async fn organization_delete_and_transfer_need_a_proof_only_from_a_platform_admin_who_is_not_the_owner(
    ) {
        if test_database_url().is_none() {
            return;
        }
        let (state, app, admin, token, session) = fixture().await;
        let owner = make_user(&state, UserStatus::Active, UserRole::User).await;
        let (owner_token, _) = session_token(&state, &owner).await;
        let create = |token: String, slug: String| {
            let app = app.clone();
            async move {
                let res = call(
                    &app,
                    Method::POST,
                    "/organizations",
                    &token,
                    Some(json!({"name": "Guarded", "slug": slug})),
                )
                .await;
                assert_eq!(res.status, StatusCode::OK, "{}", res.text());
                res.json()["id"].as_str().unwrap().to_string()
            }
        };
        let tag = Uuid::new_v4().simple().to_string();
        let owned = create(owner_token.clone(), format!("g1-{tag}")).await;
        let admins = create(token.clone(), format!("g2-{tag}")).await;

        // The platform admin, not the owner: refused without a proof, served with one.
        let uri = format!("/organizations/{owned}");
        let res = call_with_proof(&app, Method::DELETE, &uri, &token, None, None).await;
        assert!(is_step_up_refusal(&res), "{}", res.text());
        let transfer = format!("/organizations/{owned}/transfer-ownership");
        let res = call_with_proof(
            &app,
            Method::POST,
            &transfer,
            &token,
            None,
            Some(json!({"user_id": admin.id})),
        )
        .await;
        assert!(is_step_up_refusal(&res), "{}", res.text());
        let proof = mint(&state, &admin, session, ConsolePurpose::OrgDelete.as_str()).await;
        let res = call_with_proof(&app, Method::DELETE, &uri, &token, Some(&proof), None).await;
        assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());

        // The owner needs none, and a platform admin who owns the organization needs none.
        let again = create(owner_token.clone(), format!("g3-{tag}")).await;
        let res = call(
            &app,
            Method::DELETE,
            &format!("/organizations/{again}"),
            &owner_token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
        let res = call(
            &app,
            Method::DELETE,
            &format!("/organizations/{admins}"),
            &token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn one_proof_serves_one_of_two_simultaneous_requests() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state_with(|c| c.security.console_step_up_required = true).await;
        let app = app_for(state.clone()).await;
        let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
        let (token, session) = session_token(&state, &admin).await;
        let proof = mint(
            &state,
            &admin,
            session,
            ConsolePurpose::ImpersonationEnd.as_str(),
        )
        .await;
        let uri = format!("/admin/impersonate/sessions/{}", Uuid::new_v4());
        let (a, b) = tokio::join!(
            call_with_proof(&app, Method::DELETE, &uri, &token, Some(&proof), None),
            call_with_proof(&app, Method::DELETE, &uri, &token, Some(&proof), None),
        );
        let refused = [&a, &b]
            .into_iter()
            .filter(|r| is_step_up_refusal(r))
            .count();
        assert_eq!(refused, 1, "{} / {}", a.text(), b.text());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_authenticator_code_mints_a_console_proof_once() {
        if test_database_url().is_none() {
            return;
        }
        let Some(redis) = test_redis().await else {
            eprintln!("skipped: no Redis");
            return;
        };
        let state = test_state_with_cache(redis.cache.clone(), |c| {
            c.security.console_step_up_required = true
        })
        .await;
        let app = app_for(state.clone()).await;
        let mut admin = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
        let (token, _) = session_token(&state, &admin).await;
        let step_up = |code: String| json!({"purpose": "console_user_delete", "method": "totp", "code": code});

        // No authenticator app yet.
        let res = call(
            &app,
            Method::POST,
            "/account/step-up",
            &token,
            Some(step_up("123456".into())),
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());

        let secret = TotpService::generate_secret().unwrap();
        admin.totp_secret = Some(secret.clone());
        admin.totp_enabled = true;
        state.storage.users().update(&admin).await.unwrap();
        state
            .storage
            .users()
            .set_mfa(
                admin.id,
                admin.totp_secret.as_deref(),
                admin.totp_enabled,
                &admin.backup_codes,
            )
            .await
            .unwrap();
        let code = TotpService::generate_current(&secret, &admin.email, "Lullaby").unwrap();
        let wrong = if code == "000000" { "000001" } else { "000000" };
        let res = call(
            &app,
            Method::POST,
            "/account/step-up",
            &token,
            Some(step_up(wrong.into())),
        )
        .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());

        let res = call(
            &app,
            Method::POST,
            "/account/step-up",
            &token,
            Some(step_up(code.clone())),
        )
        .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        assert_eq!(res.json()["purpose"], json!("console_user_delete"));
        let proof = res.json()["proof_token"].as_str().unwrap().to_string();
        // The same code does not mint a second proof.
        let res = call(
            &app,
            Method::POST,
            "/account/step-up",
            &token,
            Some(step_up(code)),
        )
        .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());

        // The proof deletes a user through the real route, end to end.
        let victim = make_user(&state, UserStatus::Active, UserRole::User).await;
        let uri = format!("/admin/users/{}", victim.id);
        let res = call_with_proof(&app, Method::DELETE, &uri, &token, Some(&proof), None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    }
}
