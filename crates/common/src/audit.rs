//! Audit log and login history types

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Login attempt record for history and security analysis
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginAttempt {
    pub id: Uuid,
    pub user_id: Option<Uuid>, // None if user not found
    pub email: String,
    pub success: bool,
    pub failure_reason: Option<LoginFailureReason>,
    pub ip_address: String,
    pub user_agent: String,
    pub country: Option<String>,
    pub city: Option<String>,
    /// ISO 3166-1 alpha-2 code from GeoIP, for adaptive MFA. Not part of the
    /// serialized shape that login-history endpoints return.
    #[serde(skip)]
    pub country_code: Option<String>,
    pub timestamp: DateTime<Utc>,
    pub two_factor_used: Option<TwoFactorMethod>,
    /// How the user authenticated (password, OTP, passkey, SSO, etc.)
    pub login_method: Option<LoginMethod>,
    /// OAuth client_id that initiated the login (for BFF apps)
    pub client_id: Option<String>,
    /// Which app initiated the login (mobile, website, etc.)
    pub app_source: Option<String>,
    /// The keyed hash (16 hex) of the client's device fingerprint, for "which accounts did this
    /// device try" after an incident. Never the fingerprint. Not part of the
    /// serialized shape that login-history endpoints return.
    #[serde(skip)]
    pub device_key: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LoginFailureReason {
    InvalidCredentials,
    AccountLocked,
    AccountSuspended,
    TwoFactorRequired,
    TwoFactorFailed,
    RateLimited,
    InvalidClient,
    /// A right code to a phone number unused for longer than `stale_phone_days`.
    StalePhone,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TwoFactorMethod {
    Totp,
    WebAuthn,
    BackupCode,
}

/// How the user authenticated (tracks login vector for security analysis)
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LoginMethod {
    Password,
    PhoneOtp,
    EmailOtp,
    /// Passwordless sign-in by an emailed single-use link (`magic_link` on the wire).
    MagicLink,
    Passkey,
    Sso,
    Ldap,
    DeviceCode,
    Impersonation,
}

/// Audit log entry for security-relevant actions
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLog {
    pub id: Uuid,
    pub user_id: Uuid,
    pub action: AuditAction,
    pub ip_address: String,
    pub user_agent: String,
    pub details: Option<String>,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    // Auth
    Login,
    LoginFailed,
    Logout,
    LogoutAll,
    PasswordChanged,
    PasswordResetRequested,
    PasswordResetCompleted,

    // Account lifecycle
    AccountCreated,
    AccountDeleted,
    AccountSuspended,
    AccountReactivated,
    AccountMergeInitiated,
    AccountMergeCompleted,

    // Email
    EmailVerificationSent,
    EmailVerified,

    // Phone / OTP
    OtpVerified,
    OtpFailed,

    // 2FA
    TotpEnabled,
    TotpDisabled,
    PasskeyAdded,
    PasskeyRemoved,
    BackupCodesRegenerated,
    BackupCodeUsed,
    MfaFailed,

    // Profile
    ProfileUpdated,
    EmailChanged,
    PhoneChanged,
    AvatarChanged,

    // Sessions & tokens
    SessionRevoked,
    AppRevoked,
    TokenIssued,
    TokenRevoked,

    // OAuth / consent
    ConsentGranted,
    OAuthClientCreated,
    OAuthClientDeleted,
    OAuthClientSecretRotated,
    OAuthClientDynamicRegistered,

    // Devices
    DeviceTrusted,
    DeviceRemoved,
    DeviceAuthorized,

    // API keys
    ApiKeyCreated,
    ApiKeyRevoked,

    // Organizations
    OrgSwitched,
    GroupCreated,
    GroupDeleted,
    GroupMemberAdded,
    GroupMemberRemoved,
    OrganizationChildCreated,
    OrganizationMemberRolesChanged,
    OrganizationInvitationCreated,
    OrganizationInvitationAccepted,
    OrganizationInvitationRevoked,
    OrganizationJitChanged,

    // Data
    DataExported,

    // Admin
    RoleChanged,
    SignInExperienceUpdated,
    OrganizationMfaRequiredChanged,
    AdminUserViewed,
    AdminImpersonation,
    SuspiciousLogin,
}

impl LoginAttempt {
    pub fn success(user_id: Uuid, email: &str, ip: &str, ua: &str) -> Self {
        Self {
            id: Uuid::new_v4(),
            user_id: Some(user_id),
            email: email.to_string(),
            success: true,
            failure_reason: None,
            ip_address: ip.to_string(),
            user_agent: ua.to_string(),
            country: None,
            city: None,
            country_code: None,
            timestamp: Utc::now(),
            two_factor_used: None,
            login_method: None,
            client_id: None,
            app_source: None,
            device_key: None,
        }
    }

    pub fn failure(email: &str, reason: LoginFailureReason, ip: &str, ua: &str) -> Self {
        Self {
            id: Uuid::new_v4(),
            user_id: None,
            email: email.to_string(),
            success: false,
            failure_reason: Some(reason),
            ip_address: ip.to_string(),
            user_agent: ua.to_string(),
            country: None,
            city: None,
            country_code: None,
            timestamp: Utc::now(),
            two_factor_used: None,
            login_method: None,
            client_id: None,
            app_source: None,
            device_key: None,
        }
    }

    pub fn with_user(mut self, user_id: Uuid) -> Self {
        self.user_id = Some(user_id);
        self
    }

    /// The keyed device hash (`ProtectionKey::device_key`), when the client sent a fingerprint.
    pub fn with_device_key(mut self, device_key: Option<String>) -> Self {
        self.device_key = device_key;
        self
    }

    pub fn with_2fa(mut self, method: TwoFactorMethod) -> Self {
        self.two_factor_used = Some(method);
        self
    }

    pub fn with_login_method(mut self, method: LoginMethod) -> Self {
        self.login_method = Some(method);
        self
    }

    pub fn with_client_id(mut self, client_id: &str) -> Self {
        self.client_id = Some(client_id.to_string());
        self
    }

    pub fn with_app_source(mut self, app_source: &str) -> Self {
        self.app_source = Some(app_source.to_string());
        self
    }

    /// The country the request came from (`GeoInfo::country_code`).
    pub fn with_country_code(mut self, country_code: Option<String>) -> Self {
        self.country_code = country_code;
        self
    }
}

impl AuditLog {
    pub fn new(user_id: Uuid, action: AuditAction) -> Self {
        Self {
            id: Uuid::new_v4(),
            user_id,
            action,
            ip_address: String::new(),
            user_agent: String::new(),
            details: None,
            timestamp: Utc::now(),
        }
    }

    pub fn with_request_info(mut self, ip: &str, ua: &str) -> Self {
        self.ip_address = ip.to_string();
        self.user_agent = ua.to_string();
        self
    }

    pub fn with_details(mut self, details: &str) -> Self {
        self.details = Some(details.to_string());
        self
    }
}

// ============================================================================
// Audit log v2: keyed, structured, hash-chained events
// ============================================================================

/// Every audit key this service emits. One place, on purpose: a key is a public name that
/// hooks, exports and the management UI filter on, so adding or renaming one is a decision.
///
/// Shape: dotted CamelCase segments (`Family.Subject.Verb`), as Logto names its log keys.
/// Families:
///
/// - `Interaction.<Event>...`  steps of a sign-in, registration or password reset;
///   `Interaction.SignIn.Verification.<Type>.<Action>` is one verification submission;
/// - `Session.*`, `Token.*`, `Grant.*`  sessions, tokens and what an app was granted;
/// - `User.*`  changes to one account (profile, credentials, MFA, status, data);
/// - `Organization.*`, `Group.*`  tenancy: membership, invitations, auto-join, MFA requirement;
/// - `Application.*`, `ApiKey.*`, `TrustedDevice.*`  clients, keys and devices;
/// - `SignInExperience.*`, `Admin.*`, `Security.*`  tenant settings and staff actions.
///
/// Every `AuditAction` maps to exactly one key (`AuditAction::key`). A failure uses the same key as
/// its success with `result = error` (`Interaction.SignIn.Submit` covers both a login and a failed
/// login). A row whose action the table does not know gets `Legacy.<action>`.
pub mod key {
    pub const INTERACTION_SIGN_IN_SUBMIT: &str = "Interaction.SignIn.Submit";
    pub const SESSION_SIGN_OUT: &str = "Session.SignOut";
    pub const SESSION_SIGN_OUT_ALL: &str = "Session.SignOutAll";
    pub const USER_PASSWORD_UPDATED: &str = "User.Password.Updated";
    pub const INTERACTION_FORGOT_PASSWORD_CREATE: &str = "Interaction.ForgotPassword.Create";
    pub const INTERACTION_FORGOT_PASSWORD_SUBMIT: &str = "Interaction.ForgotPassword.Submit";
    pub const USER_CREATED: &str = "User.Created";
    pub const USER_DELETED: &str = "User.Deleted";
    pub const USER_SUSPENDED: &str = "User.Suspended";
    pub const USER_REACTIVATED: &str = "User.Reactivated";
    pub const USER_MERGE_INITIATED: &str = "User.Merge.Initiated";
    pub const USER_MERGE_COMPLETED: &str = "User.Merge.Completed";
    pub const USER_EMAIL_VERIFICATION_SENT: &str = "User.Email.VerificationSent";
    pub const USER_EMAIL_VERIFIED: &str = "User.Email.Verified";
    pub const INTERACTION_SIGN_IN_VERIFICATION_PHONE_VERIFICATION_CODE_SUBMIT: &str =
        "Interaction.SignIn.Verification.PhoneVerificationCode.Submit";
    pub const USER_MFA_TOTP_ENABLED: &str = "User.Mfa.Totp.Enabled";
    pub const USER_MFA_TOTP_DISABLED: &str = "User.Mfa.Totp.Disabled";
    pub const USER_PASSKEY_ADDED: &str = "User.Passkey.Added";
    pub const USER_PASSKEY_REMOVED: &str = "User.Passkey.Removed";
    pub const USER_MFA_BACKUP_CODE_REGENERATED: &str = "User.Mfa.BackupCode.Regenerated";
    pub const INTERACTION_SIGN_IN_VERIFICATION_BACKUP_CODE_SUBMIT: &str =
        "Interaction.SignIn.Verification.BackupCode.Submit";
    pub const INTERACTION_SIGN_IN_VERIFICATION_MFA_SUBMIT: &str =
        "Interaction.SignIn.Verification.Mfa.Submit";
    pub const USER_PROFILE_UPDATED: &str = "User.Profile.Updated";
    pub const USER_PHONE_CHANGED: &str = "User.Phone.Changed";
    pub const USER_EMAIL_CHANGED: &str = "User.Email.Changed";
    pub const USER_AVATAR_CHANGED: &str = "User.Avatar.Changed";
    pub const SESSION_REVOKED: &str = "Session.Revoked";
    pub const GRANT_REVOKED: &str = "Grant.Revoked";
    pub const TOKEN_ISSUED: &str = "Token.Issued";
    pub const TOKEN_REVOKED: &str = "Token.Revoked";
    pub const GRANT_CONSENT_GRANTED: &str = "Grant.Consent.Granted";
    pub const APPLICATION_CREATED: &str = "Application.Created";
    pub const APPLICATION_DELETED: &str = "Application.Deleted";
    /// `PUT /clients/:id` (event only: there is no `AuditAction` for it).
    pub const APPLICATION_UPDATED: &str = "Application.Updated";
    pub const APPLICATION_SECRET_ROTATED: &str = "Application.Secret.Rotated";
    pub const APPLICATION_DYNAMIC_REGISTERED: &str = "Application.DynamicRegistered";
    pub const TRUSTED_DEVICE_CREATED: &str = "TrustedDevice.Created";
    pub const TRUSTED_DEVICE_DELETED: &str = "TrustedDevice.Deleted";
    pub const GRANT_DEVICE_CODE_AUTHORIZED: &str = "Grant.DeviceCode.Authorized";
    pub const API_KEY_CREATED: &str = "ApiKey.Created";
    pub const API_KEY_REVOKED: &str = "ApiKey.Revoked";
    /// A management key (admin API credential) was created, revoked, or used for a write.
    pub const MANAGEMENT_KEY_CREATED: &str = "ManagementKey.Created";
    pub const MANAGEMENT_KEY_REVOKED: &str = "ManagementKey.Revoked";
    pub const MANAGEMENT_KEY_USED: &str = "ManagementKey.Used";
    /// A test-mode fixed email or SMS code was issued or accepted (`[test_mode]`); `purpose` says
    /// for what.
    pub const TEST_MODE_CODE_USED: &str = "TestMode.CodeUsed";
    pub const ORGANIZATION_SWITCHED: &str = "Organization.Switched";
    pub const GROUP_CREATED: &str = "Group.Created";
    pub const GROUP_DELETED: &str = "Group.Deleted";
    pub const GROUP_MEMBERSHIP_ADDED: &str = "Group.Membership.Added";
    pub const GROUP_MEMBERSHIP_REMOVED: &str = "Group.Membership.Removed";
    pub const ORGANIZATION_CHILD_CREATED: &str = "Organization.Child.Created";
    pub const ORGANIZATION_MEMBERSHIP_UPDATED: &str = "Organization.Membership.Updated";
    pub const ORGANIZATION_INVITATION_CREATED: &str = "Organization.Invitation.Created";
    pub const ORGANIZATION_INVITATION_ACCEPTED: &str = "Organization.Invitation.Accepted";
    pub const ORGANIZATION_INVITATION_REVOKED: &str = "Organization.Invitation.Revoked";
    pub const ORGANIZATION_JIT_UPDATED: &str = "Organization.Jit.Updated";
    pub const USER_DATA_EXPORTED: &str = "User.Data.Exported";
    pub const USER_ROLE_UPDATED: &str = "User.Role.Updated";
    pub const SIGN_IN_EXPERIENCE_UPDATED: &str = "SignInExperience.Updated";
    pub const ORGANIZATION_MFA_REQUIREMENT_UPDATED: &str = "Organization.MfaRequirement.Updated";
    pub const ADMIN_USER_VIEWED: &str = "Admin.User.Viewed";
    /// An owner changed a person's console role (`metadata {from, to}` as role names, the person
    /// as the target, no address). Not `User.Role.Updated`, which is a platform-role
    /// change; recorded as an event only and firing no hook.
    pub const ADMIN_USER_CONSOLE_ROLE_CHANGED: &str = "Admin.User.ConsoleRoleChanged";
    /// The person whose console role changed is told (`metadata.alert: console_role_changed`),
    /// by the account alert path: it fires `Security.Alert`, and is never de-duplicated.
    pub const SECURITY_CONSOLE_ROLE_CHANGED: &str = "Security.ConsoleRole.Changed";
    /// A recovery of the account was started, or its first rung proven
    /// (`metadata.alert: recovery_started`); the owner is told on every channel. Never
    /// de-duplicated here: the recovery notices de-duplicate themselves per stage.
    pub const SECURITY_RECOVERY_STARTED: &str = "Security.Recovery.Started";
    /// A recovery reset the password and put the removal of the account's passkeys, app and backup
    /// codes on a 72-hour hold (`metadata.alert: recovery_factor_hold`).
    pub const SECURITY_RECOVERY_FACTOR_HOLD: &str = "Security.Recovery.FactorHold";
    /// The owner (or a sign-in with a passkey or the app) cancelled a recovery and its hold
    /// (`metadata.alert: recovery_cancelled`).
    pub const SECURITY_RECOVERY_CANCELLED: &str = "Security.Recovery.Cancelled";
    pub const ADMIN_IMPERSONATION: &str = "Admin.Impersonation";
    pub const SECURITY_SUSPICIOUS_LOGIN_DETECTED: &str = "Security.SuspiciousLogin.Detected";

    // Keys recorded directly as `AuditEvent`s (no `AuditAction` produces them, so they are not
    // in `ALL`, which the backfill test ties to `AuditAction::key`). They exist so every hook
    // event of `webhook::HookEvent` has a key; `EVENT_ONLY` lists them.
    pub const INTERACTION_REGISTER_SUBMIT: &str = "Interaction.Register.Submit";
    pub const ORGANIZATION_CREATED: &str = "Organization.Created";
    pub const ORGANIZATION_DATA_UPDATED: &str = "Organization.Data.Updated";
    /// SSO set up or refreshed for an organization (`metadata.provider`, `.op`, `.source`).
    pub const ORGANIZATION_SSO_CONFIGURED: &str = "Organization.Sso.Configured";
    /// An administrator ran a test sign-in of the draft or live connection (`metadata.target`,
    /// `.version`, `.status`, `.reason`). Never an address or an IdP value.
    pub const ORGANIZATION_SSO_TEST_RUN: &str = "Organization.Sso.TestRun";
    /// A draft of the SSO connection was submitted for approval (`metadata.version`; never a
    /// value). Fires no hook; the owners get the approval-request mail instead.
    pub const ORGANIZATION_SSO_CHANGE_SUBMITTED: &str = "Organization.Sso.ChangeSubmitted";
    /// A submitted draft was discarded (`metadata.version`). Fires no hook.
    pub const ORGANIZATION_SSO_CHANGE_DISCARDED: &str = "Organization.Sso.ChangeDiscarded";
    /// An organization claimed a domain and must still prove it (`metadata.domain`, `.method`;
    /// never the verification token).
    pub const ORGANIZATION_DOMAIN_ADDED: &str = "Organization.Domain.Added";
    /// An administrator removed a domain from the organization (`metadata.domain`, `.approved`,
    /// `.links_deleted`: a count). Fires no hook; the accounts that lost a link get their own alert.
    pub const ORGANIZATION_DOMAIN_REMOVED: &str = "Organization.Domain.Removed";
    /// An organization proved control of a domain (`metadata.domain`, `.method`).
    pub const ORGANIZATION_DOMAIN_VERIFIED: &str = "Organization.Domain.Verified";
    // Enterprise SSO security events ("Audit keys added in phase A"). Each is
    // recorded as an `AuditEvent` with `metadata.alert` (the alert kind: `sso_link_added`,
    // `sso_proof_failed`, `sso_link_proofs_paused`, `owner_break_glass`, `sso_link_removed`,
    // `sso_links_deleted`, `sso_session_widened`, `sso_reauth_step_up`), and each fires the
    // `Security.Alert` hook (`webhook::HookEvent::SecurityAlert`). Never an address, a name or
    // an IdP value.
    /// A first-link proof linked an account to an organization's IdP (`metadata.method`).
    pub const ORGANIZATION_SSO_ACCOUNT_LINKED: &str = "Organization.Sso.AccountLinked";
    /// A first-link proof failed (`metadata.method`).
    pub const ORGANIZATION_SSO_PROOF_FAILED: &str = "Organization.Sso.ProofFailed";
    /// An organization's link proofs paused after too many failures (`metadata.until`).
    pub const ORGANIZATION_SSO_LINK_PROOFS_PAUSED: &str = "Organization.Sso.LinkProofsPaused";
    /// An owner signed in with a break-glass credential despite enforce SSO.
    pub const ORGANIZATION_SSO_OWNER_BREAK_GLASS: &str = "Organization.Sso.OwnerBreakGlass";
    /// A holder removed an SSO link.
    pub const ORGANIZATION_SSO_LINK_REMOVED: &str = "Organization.Sso.LinkRemoved";
    /// An account's links in an organization were deleted with the address that earned them.
    pub const ORGANIZATION_SSO_LINKS_DELETED: &str = "Organization.Sso.LinksDeleted";
    /// A bound session was widened to the person's other organizations with an anchored factor
    /// (`metadata.method`).
    pub const ORGANIZATION_SSO_SESSION_WIDENED: &str = "Organization.Sso.SessionWidened";
    /// A bound session got an org-scoped step-up proof by IdP re-authentication.
    pub const ORGANIZATION_SSO_REAUTH_STEP_UP: &str = "Organization.Sso.ReauthStepUp";
    /// An owner approved a draft of the SSO connection and it went live
    /// (`metadata.version`, `.fields`: names only).
    pub const ORGANIZATION_SSO_CHANGE_APPROVED: &str = "Organization.Sso.ChangeApproved";
    /// An owner removed the organization's SSO connection.
    pub const ORGANIZATION_SSO_REMOVED: &str = "Organization.Sso.Removed";
    /// An owner approved a verified domain, so it now governs sign-ins
    /// (`metadata.domain`).
    pub const ORGANIZATION_DOMAIN_APPROVED: &str = "Organization.Domain.Approved";
    /// An approval changed the connection's IdP key; the old links stay dormant
    /// (`metadata.version`). Never a key: an entity id or issuer can name the customer's tenant.
    pub const ORGANIZATION_SSO_KEY_CHANGED: &str = "Organization.Sso.KeyChanged";
    /// A SAML connection got its service-provider key and certificate, by an owner's or admin's
    /// save or `prepare`, or a setup link's (no metadata: never a key or a certificate).
    pub const ORGANIZATION_SSO_SP_KEY_CREATED: &str = "Organization.Sso.SpKeyCreated";
    /// An owner (or platform admin) published, promoted or cancelled a SAML connection's next SP
    /// key (`metadata.step`: `published`, `promoted` or `cancelled`; never a key, a
    /// certificate or a fingerprint). Fires `Security.Alert` for the first two.
    pub const ORGANIZATION_SSO_SP_KEY_ROTATED: &str = "Organization.Sso.SpKeyRotated";
    /// An owner (or platform admin) revoked a SAML connection's SP keys and made a new one
    /// (`metadata.wiped`: how many). Fires `Security.Alert`.
    pub const ORGANIZATION_SSO_SP_KEY_REVOKED: &str = "Organization.Sso.SpKeyRevoked";
    /// A verified IdP logout request ended sessions (`metadata.count`: how many sessions,
    /// never a name id or an address).
    pub const ORGANIZATION_SSO_SESSIONS_ENDED: &str = "Organization.Sso.SessionsEnded";
    /// A logout request was refused (`metadata.reason`: `bad_signature`, `stale`,
    /// `replayed`, `wrong_issuer`, `wrong_destination`, `malformed` or `no_connection`). One a
    /// minute per organization and reason.
    pub const ORGANIZATION_SSO_LOGOUT_REFUSED: &str = "Organization.Sso.LogoutRefused";
    /// An owner carried links over to the new IdP key (`metadata.classes`, `.copied`:
    /// a count).
    pub const ORGANIZATION_SSO_LINKS_CARRIED: &str = "Organization.Sso.LinksCarried";
    /// An owner changed a security field of the organization's sign-in policy
    /// (`metadata.fields`: names only).
    pub const ORGANIZATION_POLICY_UPDATED: &str = "Organization.Policy.Updated";
    /// An owner (or platform admin) issued a setup link (`metadata.alert`,
    /// `metadata.intents`; never the contact's address or the token). Fires `Security.Alert`.
    pub const ORGANIZATION_SETUP_LINK_ISSUED: &str = "Organization.SetupLink.Issued";
    /// A person revoked a setup link. Fires `Security.Alert`.
    pub const ORGANIZATION_SETUP_LINK_REVOKED: &str = "Organization.SetupLink.Revoked";
    /// A setup link expired and the daily task revoked it (actor `system`, event only:
    /// nobody is alerted, and it fires no hook).
    pub const ORGANIZATION_SETUP_LINK_EXPIRED: &str = "Organization.SetupLink.Expired";
    /// The contact finished the setup (the only event of a completion). Fires
    /// `Security.Alert` to the owners.
    pub const ORGANIZATION_SETUP_LINK_COMPLETED: &str = "Organization.SetupLink.Completed";
    /// A platform admin scrubbed a contact address from every setup link row that held it
    /// (`metadata.rows`: a count, never the address). Event only.
    pub const SETUP_LINK_CONTACT_SCRUBBED: &str = "SetupLink.ContactScrubbed";
    /// A code was sent to a setup link's contact (event only, never the address).
    pub const ORGANIZATION_SETUP_LINK_OPENED: &str = "Organization.SetupLink.Opened";
    /// A setup link's contact proved the code and a portal session began (event only).
    pub const ORGANIZATION_SETUP_LINK_VERIFIED: &str = "Organization.SetupLink.Verified";
    /// A wrong code at a setup link, at most one event a minute per link (event only).
    pub const ORGANIZATION_SETUP_LINK_CODE_FAILED: &str = "Organization.SetupLink.CodeFailed";
    /// A setup link locked after ten wrong codes (`metadata.alert`). Never an address,
    /// a token or a code. Fires `Security.Alert` to the owners and the issuer.
    pub const ORGANIZATION_SETUP_LINK_LOCKED: &str = "Organization.SetupLink.Locked";
    /// An owner created the organization's SCIM directory. Fires `Security.Alert` to the owners.
    pub const DIRECTORY_CREATED: &str = "Directory.Created";
    /// A directory token was made (never the token). Fires `Security.Alert` to the owners.
    pub const DIRECTORY_TOKEN_CREATED: &str = "Directory.Token.Created";
    /// A directory token was revoked. Fires `Security.Alert` to the owners.
    pub const DIRECTORY_TOKEN_REVOKED: &str = "Directory.Token.Revoked";
    /// A directory was switched, paused or resumed, or its seat rule changed (`metadata.from`,
    /// `.to`). Fires `Security.Alert` to the owners.
    pub const DIRECTORY_STATE_CHANGED: &str = "Directory.State.Changed";
    /// A group-to-role mapping was made or deleted (`metadata.change`, `.grants_admin`). Fires
    /// `Security.Alert` to the owners.
    pub const DIRECTORY_MAPPING_CHANGED: &str = "Directory.Mapping.Changed";
    /// The directory deactivated a person it may not touch, an owner (no change was made). Fires
    /// `Security.Alert` to the owners.
    pub const DIRECTORY_EXEMPT_PERSON: &str = "Directory.Exempt.Deactivated";
    /// A person's seat could not be recomputed after every retry (`metadata.count`). Fires
    /// `Security.Alert` to the owners.
    pub const DIRECTORY_SYNC_FAILED: &str = "Directory.Sync.Failed";
    /// An owner ran the dry run of the switch to authoritative (counts only). Event only.
    pub const DIRECTORY_DRY_RUN: &str = "Directory.DryRun";
    /// The IdP created a directory user (`metadata.link_state`; never the userName or address).
    /// Event only.
    pub const DIRECTORY_USER_CREATED: &str = "Directory.User.Created";
    /// The IdP changed a directory user's match key or its link state changed
    /// (`metadata.link_state`). Event only.
    pub const DIRECTORY_USER_UPDATED: &str = "Directory.User.Updated";
    /// The IdP deleted a directory user. Event only.
    pub const DIRECTORY_USER_DELETED: &str = "Directory.User.Deleted";
    /// The directory deactivated a person: seat suspended, sessions ended, the account per the Q1
    /// rule (`metadata.account_suspended`). Written in the deactivation's own transaction. Event
    /// only.
    pub const DIRECTORY_USER_DEACTIVATED: &str = "Directory.User.Deactivated";
    /// The directory reactivated a person. Written in the reactivation's own transaction. Event
    /// only.
    pub const DIRECTORY_USER_REACTIVATED: &str = "Directory.User.Reactivated";
    /// The IdP created, changed or deleted a group (`metadata.change`, `.members`: a count). Event
    /// only.
    pub const DIRECTORY_GROUP_CHANGED: &str = "Directory.Group.Changed";
    /// A failed credential check began a new lockout level in the `account_lockouts` book
    /// (`/login`, `/login/phone`, `/login/ldap`; the actor is `system:<route>`). Fires the
    /// `Identifier.Lockout` hook.
    pub const IDENTIFIER_LOCKOUT: &str = "Identifier.Lockout";
    pub const MESSAGE_RATE_LIMITED: &str = "Message.RateLimited";
    pub const WEBHOOK_CREATED: &str = "Webhook.Created";
    pub const WEBHOOK_UPDATED: &str = "Webhook.Updated";
    pub const WEBHOOK_DELETED: &str = "Webhook.Deleted";
    pub const WEBHOOK_SECRET_ROTATED: &str = "Webhook.Secret.Rotated";
    /// An admin sent a test event to a webhook.
    pub const WEBHOOK_TESTED: &str = "Webhook.Tested";
    /// An admin queued a past delivery again.
    pub const WEBHOOK_DELIVERY_REPLAYED: &str = "Webhook.Delivery.Replayed";
    // An organization's own webhooks (`site/content/docs/clients/webhooks.mdx`). Event only,
    // fire no hook, typed `configuration` (but for the two operational ones below), always with
    // the organization id. A URL or secret is never recorded.
    pub const ORGANIZATION_WEBHOOK_CREATED: &str = "Organization.Webhook.Created";
    pub const ORGANIZATION_WEBHOOK_UPDATED: &str = "Organization.Webhook.Updated";
    pub const ORGANIZATION_WEBHOOK_DELETED: &str = "Organization.Webhook.Deleted";
    pub const ORGANIZATION_WEBHOOK_SECRET_ROTATED: &str = "Organization.Webhook.Secret.Rotated";
    /// A test event was sent to an organization's webhook.
    pub const ORGANIZATION_WEBHOOK_TESTED: &str = "Organization.Webhook.Tested";
    /// A past delivery of an organization's webhook was queued again.
    pub const ORGANIZATION_WEBHOOK_REPLAYED: &str = "Organization.Webhook.Replayed";
    /// An organization's webhook was suspended after fifty failed deliveries in a row. Raised as
    /// an owner alert (`Security.Alert`, `metadata.alert: org_webhook_suspended`).
    pub const ORGANIZATION_WEBHOOK_SUSPENDED: &str = "Organization.Webhook.Suspended";
    // Privacy records: consent, rights requests, notices, the minor flag.
    pub const CONSENT_GRANTED: &str = "Consent.Granted";
    pub const CONSENT_WITHDRAWN: &str = "Consent.Withdrawn";
    pub const RIGHTS_REQUEST_CREATED: &str = "RightsRequest.Created";
    pub const RIGHTS_REQUEST_UPDATED: &str = "RightsRequest.Updated";
    pub const CONSENT_NOTICE_PUBLISHED: &str = "ConsentNotice.Published";
    pub const USER_MINOR_UPDATED: &str = "User.Minor.Updated";
    /// A sign-in code (or a provider-verified email) proved an identifier and another account's
    /// unproven claim to it was settled (`proven_identifier`, security audit 30 Oct 2026).
    /// `metadata.op`: `released` (an unverified credential row detached), `detached` (a legacy
    /// `users.email`/`users.phone` moved off the account) or `taken_over` (an account that
    /// proved nothing was reset and handed to the code holder). Fires no hook.
    pub const IDENTIFIER_UNPROVEN_CLAIM_SETTLED: &str = "Identifier.UnprovenClaim.Settled";
    /// A console administrator, or the backend's machine client, had the existing magic link
    /// mailed to an account's own verified address (`site/content/docs/clients/machine-clients.mdx`). The actor
    /// is the admin or the client, the target is the user; no address, link or token is
    /// recorded. Fires no hook.
    pub const USER_SIGN_IN_LINK_SENT: &str = "User.SignInLink.Sent";
    // Retention and erasure. Like the keys above these are recorded as
    // `AuditEvent`s only; they are deliberately in neither `ALL` nor `EVENT_ONLY` (the hook
    // table in `webhook.rs` has to map or list every key in those, and none of these fires a
    // hook). `User.Deleted` (`USER_DELETED`) is the key of an executed erasure.
    pub const RETENTION_UPDATED: &str = "Retention.Updated";
    pub const RETENTION_ERASURE_CANCELLED: &str = "Retention.Erasure.Cancelled";
    pub const RETENTION_ERASURE_SCHEDULED: &str = "Retention.Erasure.Scheduled";
    // Incident records: one key for create and update, told apart by
    // `metadata.op`. Fires no hook.
    pub const INCIDENT_UPDATED: &str = "Incident.Updated";
    /// A key-ring reload found no usable `active` signing key (`key_ring.rs`): a revoked or wiped
    /// signer, or rows that are not sealed keys for their own kid. Audit only: `metadata.reason`
    /// and `metadata.previous_kid`; never a key. Written at most once an hour per instance.
    /// Fires no hook.
    pub const SIGNING_KEY_NO_ACTIVE_SIGNER: &str = "SigningKey.NoActiveSigner";
    // Signing-key lifecycle. Target `signing_key:<kid>`; `metadata` never holds a key.
    // Audit only: none fires a hook.
    /// A key was added: a rotation (`metadata.status = "pending"`, `activate_at`), the boot import
    /// (`metadata.source = "boot"`, status `active`) or the replacement of an emergency revoke.
    pub const SIGNING_KEY_CREATED: &str = "SigningKey.Created";
    /// A key began signing (`metadata.status = "active"`; `metadata.via` is `promotion` or
    /// `revoke_replace`).
    pub const SIGNING_KEY_ACTIVATED: &str = "SigningKey.Activated";
    /// The old signer stopped signing and verifies until `metadata.verify_until`.
    pub const SIGNING_KEY_RETIRED: &str = "SigningKey.Retired";
    /// A key was revoked and its private half wiped (`metadata.reason`, `metadata.replaced`).
    pub const SIGNING_KEY_REVOKED: &str = "SigningKey.Revoked";
    // JWT templates. Target `client:<client_id>`; `metadata` never holds a claim value.
    // Audit only: none fires a hook.
    /// A client's JWT template was created or replaced (`metadata.version`, `claim_count`).
    pub const JWT_TEMPLATE_UPDATED: &str = "JwtTemplate.Updated";
    /// A client's JWT template was deleted (`metadata.version`).
    pub const JWT_TEMPLATE_DELETED: &str = "JwtTemplate.Deleted";
    /// An administrator rendered a template for a person (reads their public metadata): targets
    /// the client and the person, `metadata.draft` and the organization's id. Ids only.
    pub const JWT_TEMPLATE_PREVIEWED: &str = "JwtTemplate.Previewed";
    // Log streams. Target `log_stream:<id>`; `metadata` never holds the URL's
    // query, a header or the secret. Audit only: none fires a hook.
    /// A log stream was created (`metadata.kind`, `name`).
    pub const LOG_STREAM_CREATED: &str = "LogStream.Created";
    /// A log stream was changed (`metadata.changed` names the fields; the secret only as
    /// `secret`), enabled or disabled.
    pub const LOG_STREAM_UPDATED: &str = "LogStream.Updated";
    pub const LOG_STREAM_DELETED: &str = "LogStream.Deleted";
    /// Five sends in a row failed (`metadata.consecutive_failures`, `error`); once per transition.
    pub const LOG_STREAM_FAILING: &str = "LogStream.Failing";
    /// A send succeeded after the stream was failing; once per transition.
    pub const LOG_STREAM_RECOVERED: &str = "LogStream.Recovered";
    /// The stream's position was older than the audit log is kept: it skipped forward
    /// (`metadata.from`, `metadata.to`, both timestamps).
    pub const LOG_STREAM_EVENTS_LOST: &str = "LogStream.EventsLost";
    // Email and SMS providers saved in the console. Target `messaging_provider:<channel>`;
    // `metadata` names fields and secrets, never a value, an address or a number. Audit only:
    // none fires a hook.
    /// A channel's provider was saved (`metadata.channel`, `provider`, `changed` field names,
    /// `secrets_changed` secret names).
    pub const MESSAGING_PROVIDER_SAVED: &str = "Messaging.Provider.Saved";
    /// A channel's saved provider was removed; the environment's is used (`metadata.channel`,
    /// `provider`).
    pub const MESSAGING_PROVIDER_REMOVED: &str = "Messaging.Provider.Removed";
    /// An administrator sent a test message (`metadata.channel`, `provider`, `ok`,
    /// `error_class`); never the address or number.
    pub const MESSAGING_TEST_SENT: &str = "Messaging.Test.Sent";
    // Branding edited in the console. Targets `branding:deployment`, `branding:client:<id>` and
    // `branding_asset:<sha256>`; `metadata` names fields and text keys, never the CSS or a text.
    // Audit only: none fires a hook.
    /// The deployment's branding was saved (`metadata.changed` field names, `texts_changed` keys).
    pub const BRANDING_UPDATED: &str = "Branding.Updated";
    /// The deployment's branding was reset to `[branding]` and the defaults.
    pub const BRANDING_RESET: &str = "Branding.Reset";
    /// An app's branding was saved (`metadata.client_id`, `changed`).
    pub const BRANDING_APP_UPDATED: &str = "Branding.App.Updated";
    /// An app's branding was removed; it inherits the deployment's (`metadata.client_id`).
    pub const BRANDING_APP_RESET: &str = "Branding.App.Reset";
    /// An organization's branding was saved or reset (field names only).
    pub const BRANDING_ORGANIZATION_UPDATED: &str = "Branding.Organization.Updated";
    pub const BRANDING_ORGANIZATION_RESET: &str = "Branding.Organization.Reset";
    /// A brand file was uploaded (`metadata.content_type`, `byte_size`).
    pub const BRANDING_ASSET_UPLOADED: &str = "Branding.Asset.Uploaded";
    /// A brand file was deleted.
    pub const BRANDING_ASSET_DELETED: &str = "Branding.Asset.Deleted";
    // Machine apps and the developer scope registry. Targets `machine_app:<client_id>`
    // and `developer_scope:<name>`, organization set for apps; `metadata` never holds a secret or
    // its digest. Audit only: none fires a hook. Organization API keys use the existing
    // `ApiKey.Created` and `ApiKey.Revoked` (target `api_key:<id>`).
    /// An app was created (`metadata.name`, `scopes`).
    pub const MACHINE_APP_CREATED: &str = "MachineApp.Created";
    /// An app's name, scopes or enabled state changed (`metadata.changed`: names only).
    pub const MACHINE_APP_UPDATED: &str = "MachineApp.Updated";
    /// An app was disabled and its credentials revoked, by a change or a delete
    /// (`metadata.credentials_revoked`).
    pub const MACHINE_APP_DISABLED: &str = "MachineApp.Disabled";
    /// A credential was made for an app (`metadata.credential_id`, `expires_at`).
    pub const MACHINE_APP_CREDENTIAL_CREATED: &str = "MachineApp.CredentialCreated";
    /// A credential was revoked (`metadata.credential_id`).
    pub const MACHINE_APP_CREDENTIAL_REVOKED: &str = "MachineApp.CredentialRevoked";
    /// A platform admin registered a developer scope.
    pub const DEVELOPER_SCOPE_CREATED: &str = "DeveloperScope.Created";
    /// A platform admin changed a scope's description or retired or restored it
    /// (`metadata.changed`, `metadata.retired`).
    pub const DEVELOPER_SCOPE_UPDATED: &str = "DeveloperScope.Updated";
    // The access catalog (`handlers/access_catalog.rs`): global roles, organization scopes and the
    // organization role template, managed by platform admins. Targets `global_role:<name>`,
    // `organization_scope:<name>` and `template_role:<name>`. Audit only: none fires a hook.
    /// A global role was created (`metadata.display_name`).
    pub const ACCESS_CATALOG_GLOBAL_ROLE_CREATED: &str = "AccessCatalog.GlobalRole.Created";
    /// A global role's display name or description changed (`metadata.changed`).
    pub const ACCESS_CATALOG_GLOBAL_ROLE_UPDATED: &str = "AccessCatalog.GlobalRole.Updated";
    pub const ACCESS_CATALOG_GLOBAL_ROLE_DELETED: &str = "AccessCatalog.GlobalRole.Deleted";
    /// An organization scope was added to the vocabulary.
    pub const ACCESS_CATALOG_SCOPE_CREATED: &str = "AccessCatalog.Scope.Created";
    /// An organization scope's description changed.
    pub const ACCESS_CATALOG_SCOPE_UPDATED: &str = "AccessCatalog.Scope.Updated";
    /// An organization scope was deleted (`metadata.roles`: the template roles that lost it).
    pub const ACCESS_CATALOG_SCOPE_DELETED: &str = "AccessCatalog.Scope.Deleted";
    /// A template role was added (`metadata.scopes`).
    pub const ACCESS_CATALOG_TEMPLATE_ROLE_CREATED: &str = "AccessCatalog.TemplateRole.Created";
    /// A template role changed (`metadata.changed`, `metadata.added`, `metadata.removed`).
    pub const ACCESS_CATALOG_TEMPLATE_ROLE_UPDATED: &str = "AccessCatalog.TemplateRole.Updated";
    /// A template role was deleted (`metadata.scopes` it held).
    pub const ACCESS_CATALOG_TEMPLATE_ROLE_DELETED: &str = "AccessCatalog.TemplateRole.Deleted";
    /// A protection signal (`protection.rs`) delayed, challenged or refused a request. Audit
    /// only: `metadata` carries `signal`, `level` and `surface`; the target is the account when
    /// there is one. Never an address, an identifier or a count. Fires no hook.
    pub const SECURITY_SIGNAL_TRIPPED: &str = "Security.Signal.Tripped";
    // Account and operator alerts (`handlers/security_alert.rs`). Each is
    // recorded as an `AuditEvent` with `metadata.alert` (the alert kind), the account as the only
    // target (operator alerts have none) and `metadata.signal` for operator kinds, and each fires
    // the `Security.Alert` hook (`webhook::HookEvent::SecurityAlert`). Never an address, a name,
    // an IP, a country or a count.
    /// A failed credential check began a lockout (`metadata.alert: account_locked`).
    pub const SECURITY_ACCOUNT_LOCKED: &str = "Security.Account.Locked";
    /// Several distinct addresses failed against one account within an hour
    /// (`metadata.alert: many_ips_failed`).
    pub const SECURITY_ACCOUNT_ATTACK_SUSPECTED: &str = "Security.Account.AttackSuspected";
    /// A sign-in completed while the account had that spread of failures
    /// (`metadata.alert: signed_in_after_failures`).
    pub const SECURITY_ACCOUNT_SIGN_IN_AFTER_FAILURES: &str =
        "Security.Account.SignInAfterFailures";
    /// A correct password appears in a known breach (`metadata.alert: password_breached`).
    pub const SECURITY_PASSWORD_BREACHED: &str = "Security.Password.Breached";
    /// An adaptive rule fired on a sign-in that could not be challenged
    /// (`metadata.alert: adaptive_signal`).
    pub const SECURITY_SIGN_IN_FLAGGED: &str = "Security.SignIn.Flagged";
    /// A platform-wide rise of failed checks, sends or SMS sends, for the operators
    /// (`metadata.alert: signin_spike` or `sms_budget`, `metadata.signal: failures`, `sends` or
    /// `sms`). No account.
    pub const SECURITY_SPIKE: &str = "Security.Spike";
    // Organizations, end to end: recorded as `AuditEvent`s only and firing no hook,
    // like the retention keys. Membership changes reuse `ORGANIZATION_MEMBERSHIP_UPDATED`
    // with `metadata.change`.
    pub const ORGANIZATION_DELETED: &str = "Organization.Deleted";
    // Organizations are archived, never deleted (the apps an organization signs in to may keep
    // records that point at it); a platform admin restores one.
    pub const ORGANIZATION_ARCHIVED: &str = "Organization.Archived";
    pub const ORGANIZATION_RESTORED: &str = "Organization.Restored";
    pub const ORGANIZATION_METADATA_UPDATED: &str = "Organization.Metadata.Updated";
    pub const ORGANIZATION_INVITATION_RESENT: &str = "Organization.Invitation.Resent";
    // Custom roles per organization. The metadata of the first three is the
    // role's slug, the scope names it gained and lost and how many members hold it: never a
    // person. Event only, no hook.
    /// A custom role was created (`metadata`: `slug`, `added`, `member_count`).
    pub const ORGANIZATION_ROLE_CREATED: &str = "Organization.Role.Created";
    /// A custom role was changed (`metadata`: `slug`, `added`, `removed`, `member_count`).
    pub const ORGANIZATION_ROLE_UPDATED: &str = "Organization.Role.Updated";
    /// A custom role was deleted (`metadata`: `slug`, `removed`, `member_count`).
    pub const ORGANIZATION_ROLE_DELETED: &str = "Organization.Role.Deleted";
    /// An administrative scope (`org:members:write`, `org:settings:write`, `org:billing:write`,
    /// `org:credentials:write`) was put into, taken out of, given with or deleted with a custom
    /// role. Recorded in addition to the three above. Fires `Security.Alert` to the owners
    /// (`metadata.alert`, `metadata.slug`, `metadata.change`).
    pub const ORGANIZATION_ROLE_ADMIN_CHANGED: &str = "Organization.Role.AdminChanged";

    /// Keys that are only recorded as `AuditEvent`s, not through an `AuditAction`. All of them
    /// are emitted today: `INTERACTION_REGISTER_SUBMIT` (every account creation path),
    /// `IDENTIFIER_LOCKOUT` (login.rs, phone.rs), `ORGANIZATION_CREATED` and `ORGANIZATION_DATA_UPDATED`
    /// (sso.rs), `MESSAGE_RATE_LIMITED` (phone.rs, every refused OTP send), and the `WEBHOOK_*`
    /// keys (admin changes to webhook subscriptions), and the privacy keys (`CONSENT_*`,
    /// `RIGHTS_REQUEST_*`, `CONSENT_NOTICE_PUBLISHED`, `USER_MINOR_UPDATED`: consents.rs,
    /// rights_requests.rs and admin.rs). None of them fires a hook, except the
    /// `Organization.Sso.*` and `Security.*` alert keys, which fire `Security.Alert`.
    pub const EVENT_ONLY: &[&str] = &[
        INTERACTION_REGISTER_SUBMIT,
        ORGANIZATION_CREATED,
        ORGANIZATION_DATA_UPDATED,
        ORGANIZATION_SSO_CONFIGURED,
        ORGANIZATION_SSO_TEST_RUN,
        ORGANIZATION_SSO_CHANGE_SUBMITTED,
        ORGANIZATION_SSO_CHANGE_DISCARDED,
        ORGANIZATION_SSO_ACCOUNT_LINKED,
        ORGANIZATION_SSO_PROOF_FAILED,
        ORGANIZATION_SSO_LINK_PROOFS_PAUSED,
        ORGANIZATION_SSO_OWNER_BREAK_GLASS,
        ORGANIZATION_SSO_LINK_REMOVED,
        ORGANIZATION_SSO_LINKS_DELETED,
        ORGANIZATION_SSO_SESSION_WIDENED,
        ORGANIZATION_SSO_REAUTH_STEP_UP,
        ORGANIZATION_SSO_CHANGE_APPROVED,
        ORGANIZATION_SSO_REMOVED,
        ORGANIZATION_DOMAIN_APPROVED,
        ORGANIZATION_SSO_KEY_CHANGED,
        ORGANIZATION_SSO_SP_KEY_CREATED,
        ORGANIZATION_SSO_SP_KEY_ROTATED,
        ORGANIZATION_SSO_SP_KEY_REVOKED,
        ORGANIZATION_SSO_SESSIONS_ENDED,
        ORGANIZATION_SSO_LOGOUT_REFUSED,
        ORGANIZATION_SSO_LINKS_CARRIED,
        ORGANIZATION_POLICY_UPDATED,
        ORGANIZATION_SETUP_LINK_LOCKED,
        ORGANIZATION_SETUP_LINK_ISSUED,
        ORGANIZATION_SETUP_LINK_REVOKED,
        ORGANIZATION_SETUP_LINK_EXPIRED,
        ORGANIZATION_SETUP_LINK_COMPLETED,
        SETUP_LINK_CONTACT_SCRUBBED,
        ORGANIZATION_SETUP_LINK_OPENED,
        ORGANIZATION_SETUP_LINK_VERIFIED,
        ORGANIZATION_SETUP_LINK_CODE_FAILED,
        DIRECTORY_CREATED,
        DIRECTORY_TOKEN_CREATED,
        DIRECTORY_TOKEN_REVOKED,
        DIRECTORY_STATE_CHANGED,
        DIRECTORY_MAPPING_CHANGED,
        DIRECTORY_EXEMPT_PERSON,
        DIRECTORY_SYNC_FAILED,
        DIRECTORY_DRY_RUN,
        DIRECTORY_USER_CREATED,
        DIRECTORY_USER_UPDATED,
        DIRECTORY_USER_DELETED,
        DIRECTORY_USER_DEACTIVATED,
        DIRECTORY_USER_REACTIVATED,
        DIRECTORY_GROUP_CHANGED,
        ORGANIZATION_DOMAIN_ADDED,
        ORGANIZATION_DOMAIN_VERIFIED,
        ORGANIZATION_DOMAIN_REMOVED,
        IDENTIFIER_LOCKOUT,
        MESSAGE_RATE_LIMITED,
        WEBHOOK_CREATED,
        WEBHOOK_UPDATED,
        WEBHOOK_DELETED,
        WEBHOOK_SECRET_ROTATED,
        WEBHOOK_TESTED,
        WEBHOOK_DELIVERY_REPLAYED,
        ORGANIZATION_WEBHOOK_CREATED,
        ORGANIZATION_WEBHOOK_UPDATED,
        ORGANIZATION_WEBHOOK_DELETED,
        ORGANIZATION_WEBHOOK_SECRET_ROTATED,
        ORGANIZATION_WEBHOOK_TESTED,
        ORGANIZATION_WEBHOOK_REPLAYED,
        ORGANIZATION_WEBHOOK_SUSPENDED,
        CONSENT_GRANTED,
        CONSENT_WITHDRAWN,
        RIGHTS_REQUEST_CREATED,
        RIGHTS_REQUEST_UPDATED,
        CONSENT_NOTICE_PUBLISHED,
        RETENTION_UPDATED,
        RETENTION_ERASURE_CANCELLED,
        RETENTION_ERASURE_SCHEDULED,
        INCIDENT_UPDATED,
        SECURITY_SIGNAL_TRIPPED,
        SECURITY_ACCOUNT_LOCKED,
        SECURITY_ACCOUNT_ATTACK_SUSPECTED,
        SECURITY_ACCOUNT_SIGN_IN_AFTER_FAILURES,
        SECURITY_PASSWORD_BREACHED,
        SECURITY_SIGN_IN_FLAGGED,
        SECURITY_SPIKE,
        ADMIN_USER_CONSOLE_ROLE_CHANGED,
        SECURITY_CONSOLE_ROLE_CHANGED,
        SECURITY_RECOVERY_STARTED,
        SECURITY_RECOVERY_FACTOR_HOLD,
        SECURITY_RECOVERY_CANCELLED,
        ORGANIZATION_DELETED,
        ORGANIZATION_ARCHIVED,
        ORGANIZATION_RESTORED,
        ORGANIZATION_METADATA_UPDATED,
        ORGANIZATION_INVITATION_RESENT,
        ORGANIZATION_ROLE_CREATED,
        ORGANIZATION_ROLE_UPDATED,
        ORGANIZATION_ROLE_DELETED,
        ORGANIZATION_ROLE_ADMIN_CHANGED,
        APPLICATION_UPDATED,
        MANAGEMENT_KEY_CREATED,
        MANAGEMENT_KEY_REVOKED,
        MANAGEMENT_KEY_USED,
        TEST_MODE_CODE_USED,
        USER_MINOR_UPDATED,
        IDENTIFIER_UNPROVEN_CLAIM_SETTLED,
        USER_SIGN_IN_LINK_SENT,
        SIGNING_KEY_NO_ACTIVE_SIGNER,
        SIGNING_KEY_CREATED,
        SIGNING_KEY_ACTIVATED,
        SIGNING_KEY_RETIRED,
        SIGNING_KEY_REVOKED,
        JWT_TEMPLATE_UPDATED,
        JWT_TEMPLATE_DELETED,
        JWT_TEMPLATE_PREVIEWED,
        MACHINE_APP_CREATED,
        MACHINE_APP_UPDATED,
        MACHINE_APP_DISABLED,
        MACHINE_APP_CREDENTIAL_CREATED,
        MACHINE_APP_CREDENTIAL_REVOKED,
        DEVELOPER_SCOPE_CREATED,
        DEVELOPER_SCOPE_UPDATED,
        ACCESS_CATALOG_GLOBAL_ROLE_CREATED,
        ACCESS_CATALOG_GLOBAL_ROLE_UPDATED,
        ACCESS_CATALOG_GLOBAL_ROLE_DELETED,
        ACCESS_CATALOG_SCOPE_CREATED,
        ACCESS_CATALOG_SCOPE_UPDATED,
        ACCESS_CATALOG_SCOPE_DELETED,
        ACCESS_CATALOG_TEMPLATE_ROLE_CREATED,
        ACCESS_CATALOG_TEMPLATE_ROLE_UPDATED,
        ACCESS_CATALOG_TEMPLATE_ROLE_DELETED,
        LOG_STREAM_CREATED,
        LOG_STREAM_UPDATED,
        LOG_STREAM_DELETED,
        LOG_STREAM_FAILING,
        LOG_STREAM_RECOVERED,
        LOG_STREAM_EVENTS_LOST,
        MESSAGING_PROVIDER_SAVED,
        MESSAGING_PROVIDER_REMOVED,
        MESSAGING_TEST_SENT,
        BRANDING_UPDATED,
        BRANDING_RESET,
        BRANDING_APP_UPDATED,
        BRANDING_APP_RESET,
        BRANDING_ORGANIZATION_UPDATED,
        BRANDING_ORGANIZATION_RESET,
        BRANDING_ASSET_UPLOADED,
        BRANDING_ASSET_DELETED,
    ];

    /// Every key above, for docs, tests and filter validation.
    pub const ALL: &[&str] = &[
        INTERACTION_SIGN_IN_SUBMIT,
        SESSION_SIGN_OUT,
        SESSION_SIGN_OUT_ALL,
        USER_PASSWORD_UPDATED,
        INTERACTION_FORGOT_PASSWORD_CREATE,
        INTERACTION_FORGOT_PASSWORD_SUBMIT,
        USER_CREATED,
        USER_DELETED,
        USER_SUSPENDED,
        USER_REACTIVATED,
        USER_MERGE_INITIATED,
        USER_MERGE_COMPLETED,
        USER_EMAIL_VERIFICATION_SENT,
        USER_EMAIL_VERIFIED,
        INTERACTION_SIGN_IN_VERIFICATION_PHONE_VERIFICATION_CODE_SUBMIT,
        USER_MFA_TOTP_ENABLED,
        USER_MFA_TOTP_DISABLED,
        USER_PASSKEY_ADDED,
        USER_PASSKEY_REMOVED,
        USER_MFA_BACKUP_CODE_REGENERATED,
        INTERACTION_SIGN_IN_VERIFICATION_BACKUP_CODE_SUBMIT,
        INTERACTION_SIGN_IN_VERIFICATION_MFA_SUBMIT,
        USER_PROFILE_UPDATED,
        USER_PHONE_CHANGED,
        USER_EMAIL_CHANGED,
        USER_AVATAR_CHANGED,
        SESSION_REVOKED,
        GRANT_REVOKED,
        TOKEN_ISSUED,
        TOKEN_REVOKED,
        GRANT_CONSENT_GRANTED,
        APPLICATION_CREATED,
        APPLICATION_DELETED,
        APPLICATION_SECRET_ROTATED,
        APPLICATION_DYNAMIC_REGISTERED,
        TRUSTED_DEVICE_CREATED,
        TRUSTED_DEVICE_DELETED,
        GRANT_DEVICE_CODE_AUTHORIZED,
        API_KEY_CREATED,
        API_KEY_REVOKED,
        ORGANIZATION_SWITCHED,
        GROUP_CREATED,
        GROUP_DELETED,
        GROUP_MEMBERSHIP_ADDED,
        GROUP_MEMBERSHIP_REMOVED,
        ORGANIZATION_CHILD_CREATED,
        ORGANIZATION_MEMBERSHIP_UPDATED,
        ORGANIZATION_INVITATION_CREATED,
        ORGANIZATION_INVITATION_ACCEPTED,
        ORGANIZATION_INVITATION_REVOKED,
        ORGANIZATION_JIT_UPDATED,
        USER_DATA_EXPORTED,
        USER_ROLE_UPDATED,
        SIGN_IN_EXPERIENCE_UPDATED,
        ORGANIZATION_MFA_REQUIREMENT_UPDATED,
        ADMIN_USER_VIEWED,
        ADMIN_IMPERSONATION,
        SECURITY_SUSPICIOUS_LOGIN_DETECTED,
    ];

    /// Prefix given to rows whose `action` has no key (backfill only; never emitted).
    pub const LEGACY_PREFIX: &str = "Legacy.";

    /// A secrets rotation run (`POST /admin/secrets/rotate`; `metadata` holds counts, never a
    /// value). Event only; fires no hook, so it is in neither `ALL` nor `EVENT_ONLY`.
    pub const ADMIN_SECRETS_ROTATED: &str = "Admin.Secrets.Rotated";

    /// The keys of a settings write: a change to how the service is configured (sign-in
    /// experience and upstream providers, an organization's MFA requirement, sign-in policy and
    /// SSO connection, retention, secrets and signing keys, applications and their JWT templates,
    /// developer scopes, webhooks, log streams, consent notices). The store stamps every row with
    /// one of these keys with `metadata.type = "configuration"` ([`super::stamp_event_type`]),
    /// and `GET /admin/audit/events?type=configuration` returns them (rows written before the
    /// stamp are found by these keys). A key joins this list when a console or organization
    /// setting write starts to record it; a person's own account changes, sign-ins and the
    /// operational records (incidents, outbox retries) do not belong here.
    pub const CONFIGURATION: &[&str] = &[
        SIGN_IN_EXPERIENCE_UPDATED,
        ORGANIZATION_MFA_REQUIREMENT_UPDATED,
        ORGANIZATION_POLICY_UPDATED,
        ORGANIZATION_JIT_UPDATED,
        ORGANIZATION_SSO_CONFIGURED,
        ORGANIZATION_SSO_CHANGE_APPROVED,
        ORGANIZATION_SSO_REMOVED,
        ORGANIZATION_SSO_KEY_CHANGED,
        ORGANIZATION_SSO_SP_KEY_CREATED,
        ORGANIZATION_SSO_SP_KEY_ROTATED,
        ORGANIZATION_SSO_SP_KEY_REVOKED,
        RETENTION_UPDATED,
        ADMIN_SECRETS_ROTATED,
        SIGNING_KEY_CREATED,
        SIGNING_KEY_ACTIVATED,
        SIGNING_KEY_RETIRED,
        SIGNING_KEY_REVOKED,
        APPLICATION_CREATED,
        APPLICATION_UPDATED,
        APPLICATION_DELETED,
        APPLICATION_SECRET_ROTATED,
        APPLICATION_DYNAMIC_REGISTERED,
        JWT_TEMPLATE_UPDATED,
        JWT_TEMPLATE_DELETED,
        DEVELOPER_SCOPE_CREATED,
        DEVELOPER_SCOPE_UPDATED,
        ACCESS_CATALOG_GLOBAL_ROLE_CREATED,
        ACCESS_CATALOG_GLOBAL_ROLE_UPDATED,
        ACCESS_CATALOG_GLOBAL_ROLE_DELETED,
        ACCESS_CATALOG_SCOPE_CREATED,
        ACCESS_CATALOG_SCOPE_UPDATED,
        ACCESS_CATALOG_SCOPE_DELETED,
        ACCESS_CATALOG_TEMPLATE_ROLE_CREATED,
        ACCESS_CATALOG_TEMPLATE_ROLE_UPDATED,
        ACCESS_CATALOG_TEMPLATE_ROLE_DELETED,
        WEBHOOK_CREATED,
        WEBHOOK_UPDATED,
        WEBHOOK_DELETED,
        WEBHOOK_SECRET_ROTATED,
        ORGANIZATION_WEBHOOK_CREATED,
        ORGANIZATION_WEBHOOK_UPDATED,
        ORGANIZATION_WEBHOOK_DELETED,
        ORGANIZATION_WEBHOOK_SECRET_ROTATED,
        LOG_STREAM_CREATED,
        LOG_STREAM_UPDATED,
        LOG_STREAM_DELETED,
        MESSAGING_PROVIDER_SAVED,
        MESSAGING_PROVIDER_REMOVED,
        BRANDING_UPDATED,
        BRANDING_RESET,
        BRANDING_APP_UPDATED,
        BRANDING_APP_RESET,
        BRANDING_ORGANIZATION_UPDATED,
        BRANDING_ORGANIZATION_RESET,
        CONSENT_NOTICE_PUBLISHED,
    ];

    /// True for a settings write ([`CONFIGURATION`]).
    pub fn is_configuration(key: &str) -> bool {
        CONFIGURATION.contains(&key)
    }

    /// True for dotted CamelCase keys: two to eight segments, each an ASCII capital followed by
    /// letters or digits, and at most 160 bytes in all. Backfilled `Legacy.<action>` keys do
    /// not pass (they carry a snake_case action) and are never emitted.
    pub fn is_valid(key: &str) -> bool {
        if key.is_empty() || key.len() > 160 {
            return false;
        }
        let mut segments = 0;
        for seg in key.split('.') {
            segments += 1;
            let mut chars = seg.chars();
            match chars.next() {
                Some(c) if c.is_ascii_uppercase() => {}
                _ => return false,
            }
            if !chars.all(|c| c.is_ascii_alphanumeric()) {
                return false;
            }
        }
        (2..=8).contains(&segments)
    }

    /// True for a key prefix a filter may use: the same segments, optionally ending in a dot
    /// (`Organization.` or `Organization.Membership`).
    pub fn is_valid_prefix(prefix: &str) -> bool {
        let p = prefix.strip_suffix('.').unwrap_or(prefix);
        if p.is_empty() || p.len() > 160 {
            return false;
        }
        p.split('.').count() <= 8
            && p.split('.').all(|seg| {
                let mut chars = seg.chars();
                matches!(chars.next(), Some(c) if c.is_ascii_uppercase())
                    && chars.all(|c| c.is_ascii_alphanumeric())
            })
    }
}

impl AuditAction {
    /// Every variant, in declaration order (a unit test checks it against the enum source).
    pub const ALL: &'static [AuditAction] = &[
        AuditAction::Login,
        AuditAction::LoginFailed,
        AuditAction::Logout,
        AuditAction::LogoutAll,
        AuditAction::PasswordChanged,
        AuditAction::PasswordResetRequested,
        AuditAction::PasswordResetCompleted,
        AuditAction::AccountCreated,
        AuditAction::AccountDeleted,
        AuditAction::AccountSuspended,
        AuditAction::AccountReactivated,
        AuditAction::AccountMergeInitiated,
        AuditAction::AccountMergeCompleted,
        AuditAction::EmailVerificationSent,
        AuditAction::EmailVerified,
        AuditAction::OtpVerified,
        AuditAction::OtpFailed,
        AuditAction::TotpEnabled,
        AuditAction::TotpDisabled,
        AuditAction::PasskeyAdded,
        AuditAction::PasskeyRemoved,
        AuditAction::BackupCodesRegenerated,
        AuditAction::BackupCodeUsed,
        AuditAction::MfaFailed,
        AuditAction::ProfileUpdated,
        AuditAction::EmailChanged,
        AuditAction::PhoneChanged,
        AuditAction::AvatarChanged,
        AuditAction::SessionRevoked,
        AuditAction::AppRevoked,
        AuditAction::TokenIssued,
        AuditAction::TokenRevoked,
        AuditAction::ConsentGranted,
        AuditAction::OAuthClientCreated,
        AuditAction::OAuthClientDeleted,
        AuditAction::OAuthClientSecretRotated,
        AuditAction::OAuthClientDynamicRegistered,
        AuditAction::DeviceTrusted,
        AuditAction::DeviceRemoved,
        AuditAction::DeviceAuthorized,
        AuditAction::ApiKeyCreated,
        AuditAction::ApiKeyRevoked,
        AuditAction::OrgSwitched,
        AuditAction::GroupCreated,
        AuditAction::GroupDeleted,
        AuditAction::GroupMemberAdded,
        AuditAction::GroupMemberRemoved,
        AuditAction::OrganizationChildCreated,
        AuditAction::OrganizationMemberRolesChanged,
        AuditAction::OrganizationInvitationCreated,
        AuditAction::OrganizationInvitationAccepted,
        AuditAction::OrganizationInvitationRevoked,
        AuditAction::OrganizationJitChanged,
        AuditAction::DataExported,
        AuditAction::RoleChanged,
        AuditAction::SignInExperienceUpdated,
        AuditAction::OrganizationMfaRequiredChanged,
        AuditAction::AdminUserViewed,
        AuditAction::AdminImpersonation,
        AuditAction::SuspiciousLogin,
    ];

    /// The Logto-style dotted key this action is recorded under.
    pub fn key(self) -> &'static str {
        match self {
            AuditAction::Login => key::INTERACTION_SIGN_IN_SUBMIT,
            AuditAction::LoginFailed => key::INTERACTION_SIGN_IN_SUBMIT,
            AuditAction::Logout => key::SESSION_SIGN_OUT,
            AuditAction::LogoutAll => key::SESSION_SIGN_OUT_ALL,
            AuditAction::PasswordChanged => key::USER_PASSWORD_UPDATED,
            AuditAction::PasswordResetRequested => key::INTERACTION_FORGOT_PASSWORD_CREATE,
            AuditAction::PasswordResetCompleted => key::INTERACTION_FORGOT_PASSWORD_SUBMIT,
            AuditAction::AccountCreated => key::USER_CREATED,
            AuditAction::AccountDeleted => key::USER_DELETED,
            AuditAction::AccountSuspended => key::USER_SUSPENDED,
            AuditAction::AccountReactivated => key::USER_REACTIVATED,
            AuditAction::AccountMergeInitiated => key::USER_MERGE_INITIATED,
            AuditAction::AccountMergeCompleted => key::USER_MERGE_COMPLETED,
            AuditAction::EmailVerificationSent => key::USER_EMAIL_VERIFICATION_SENT,
            AuditAction::EmailVerified => key::USER_EMAIL_VERIFIED,
            AuditAction::OtpVerified => {
                key::INTERACTION_SIGN_IN_VERIFICATION_PHONE_VERIFICATION_CODE_SUBMIT
            }
            AuditAction::OtpFailed => {
                key::INTERACTION_SIGN_IN_VERIFICATION_PHONE_VERIFICATION_CODE_SUBMIT
            }
            AuditAction::TotpEnabled => key::USER_MFA_TOTP_ENABLED,
            AuditAction::TotpDisabled => key::USER_MFA_TOTP_DISABLED,
            AuditAction::PasskeyAdded => key::USER_PASSKEY_ADDED,
            AuditAction::PasskeyRemoved => key::USER_PASSKEY_REMOVED,
            AuditAction::BackupCodesRegenerated => key::USER_MFA_BACKUP_CODE_REGENERATED,
            AuditAction::BackupCodeUsed => key::INTERACTION_SIGN_IN_VERIFICATION_BACKUP_CODE_SUBMIT,
            AuditAction::MfaFailed => key::INTERACTION_SIGN_IN_VERIFICATION_MFA_SUBMIT,
            AuditAction::ProfileUpdated => key::USER_PROFILE_UPDATED,
            AuditAction::EmailChanged => key::USER_EMAIL_CHANGED,
            AuditAction::PhoneChanged => key::USER_PHONE_CHANGED,
            AuditAction::AvatarChanged => key::USER_AVATAR_CHANGED,
            AuditAction::SessionRevoked => key::SESSION_REVOKED,
            AuditAction::AppRevoked => key::GRANT_REVOKED,
            AuditAction::TokenIssued => key::TOKEN_ISSUED,
            AuditAction::TokenRevoked => key::TOKEN_REVOKED,
            AuditAction::ConsentGranted => key::GRANT_CONSENT_GRANTED,
            AuditAction::OAuthClientCreated => key::APPLICATION_CREATED,
            AuditAction::OAuthClientDeleted => key::APPLICATION_DELETED,
            AuditAction::OAuthClientSecretRotated => key::APPLICATION_SECRET_ROTATED,
            AuditAction::OAuthClientDynamicRegistered => key::APPLICATION_DYNAMIC_REGISTERED,
            AuditAction::DeviceTrusted => key::TRUSTED_DEVICE_CREATED,
            AuditAction::DeviceRemoved => key::TRUSTED_DEVICE_DELETED,
            AuditAction::DeviceAuthorized => key::GRANT_DEVICE_CODE_AUTHORIZED,
            AuditAction::ApiKeyCreated => key::API_KEY_CREATED,
            AuditAction::ApiKeyRevoked => key::API_KEY_REVOKED,
            AuditAction::OrgSwitched => key::ORGANIZATION_SWITCHED,
            AuditAction::GroupCreated => key::GROUP_CREATED,
            AuditAction::GroupDeleted => key::GROUP_DELETED,
            AuditAction::GroupMemberAdded => key::GROUP_MEMBERSHIP_ADDED,
            AuditAction::GroupMemberRemoved => key::GROUP_MEMBERSHIP_REMOVED,
            AuditAction::OrganizationChildCreated => key::ORGANIZATION_CHILD_CREATED,
            AuditAction::OrganizationMemberRolesChanged => key::ORGANIZATION_MEMBERSHIP_UPDATED,
            AuditAction::OrganizationInvitationCreated => key::ORGANIZATION_INVITATION_CREATED,
            AuditAction::OrganizationInvitationAccepted => key::ORGANIZATION_INVITATION_ACCEPTED,
            AuditAction::OrganizationInvitationRevoked => key::ORGANIZATION_INVITATION_REVOKED,
            AuditAction::OrganizationJitChanged => key::ORGANIZATION_JIT_UPDATED,
            AuditAction::DataExported => key::USER_DATA_EXPORTED,
            AuditAction::RoleChanged => key::USER_ROLE_UPDATED,
            AuditAction::SignInExperienceUpdated => key::SIGN_IN_EXPERIENCE_UPDATED,
            AuditAction::OrganizationMfaRequiredChanged => {
                key::ORGANIZATION_MFA_REQUIREMENT_UPDATED
            }
            AuditAction::AdminUserViewed => key::ADMIN_USER_VIEWED,
            AuditAction::AdminImpersonation => key::ADMIN_IMPERSONATION,
            AuditAction::SuspiciousLogin => key::SECURITY_SUSPICIOUS_LOGIN_DETECTED,
        }
    }

    /// `Some(Error)` for the actions that record a failure.
    pub fn default_result(self) -> Option<AuditResult> {
        match self {
            AuditAction::LoginFailed | AuditAction::OtpFailed | AuditAction::MfaFailed => {
                Some(AuditResult::Error)
            }
            _ => None,
        }
    }

    /// Staff actions are recorded with an `admin` actor, everything else with a `user` actor.
    pub fn actor_type(self) -> AuditActorType {
        match self {
            AuditAction::AdminUserViewed
            | AuditAction::AdminImpersonation
            | AuditAction::RoleChanged
            | AuditAction::SignInExperienceUpdated
            | AuditAction::OrganizationMfaRequiredChanged => AuditActorType::Admin,
            _ => AuditActorType::User,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditActorType {
    User,
    Admin,
    System,
    Client,
    /// An enterprise SSO setup link acting through the portal (`id` is the link's id).
    SetupLink,
}

impl AuditActorType {
    pub fn as_str(self) -> &'static str {
        match self {
            AuditActorType::User => "user",
            AuditActorType::Admin => "admin",
            AuditActorType::System => "system",
            AuditActorType::Client => "client",
            AuditActorType::SetupLink => "setup_link",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditResult {
    Success,
    Error,
}

impl AuditResult {
    pub fn as_str(self) -> &'static str {
        match self {
            AuditResult::Success => "success",
            AuditResult::Error => "error",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "success" => Some(AuditResult::Success),
            "error" => Some(AuditResult::Error),
            _ => None,
        }
    }
}

/// Who did it. `id` is a user id, an OAuth `client_id`, or a free label for `system`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditActor {
    #[serde(rename = "type")]
    pub kind: AuditActorType,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl AuditActor {
    pub fn new(kind: AuditActorType, id: impl Into<String>) -> Self {
        Self {
            kind,
            id: id.into(),
            name: None,
        }
    }

    pub fn user(id: Uuid) -> Self {
        Self::new(AuditActorType::User, id.to_string())
    }

    pub fn admin(id: Uuid) -> Self {
        Self::new(AuditActorType::Admin, id.to_string())
    }

    pub fn client(client_id: impl Into<String>) -> Self {
        Self::new(AuditActorType::Client, client_id)
    }

    pub fn system(label: impl Into<String>) -> Self {
        Self::new(AuditActorType::System, label)
    }

    /// Names are display labels, never an email address or phone number.
    pub fn named(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }
}

/// What it was done to: `{type: "user"|"organization"|"session"|..., id, name?}`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditTarget {
    #[serde(rename = "type")]
    pub kind: String,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl AuditTarget {
    pub fn new(kind: impl Into<String>, id: impl ToString) -> Self {
        Self {
            kind: kind.into(),
            id: id.to_string(),
            name: None,
        }
    }

    pub fn named(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }
}

/// Where it came from. Every field is optional and omitted from the JSON when unset.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct AuditContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<serde_json::Value>,
}

impl AuditContext {
    pub fn is_empty(&self) -> bool {
        *self == AuditContext::default()
    }
}

fn non_empty(s: &str) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

/// "Now" at the precision PostgreSQL stores (microseconds), so a timestamp survives a
/// round trip unchanged and the hash chain can be recomputed from the stored row.
pub fn now_micros() -> DateTime<Utc> {
    let now = Utc::now();
    let nanos = now.timestamp_subsec_nanos() % 1_000;
    now - chrono::Duration::nanoseconds(i64::from(nanos))
}

/// `metadata.type` of a settings write (`key::CONFIGURATION`).
pub const EVENT_TYPE_CONFIGURATION: &str = "configuration";

/// The type of an event with this key: `configuration` for a settings write, else `None`.
pub fn event_type(key: &str) -> Option<&'static str> {
    key::is_configuration(key).then_some(EVENT_TYPE_CONFIGURATION)
}

/// `metadata` as it is stored for `key`: a settings write gets `"type": "configuration"` added
/// (to an object, or as the whole object when there is none), so the type is part of the hashed
/// row and filterable. Any other key, and `metadata` that is not an object, is unchanged.
pub fn stamp_event_type(
    key: &str,
    metadata: Option<serde_json::Value>,
) -> Option<serde_json::Value> {
    let Some(kind) = event_type(key) else {
        return metadata;
    };
    match metadata {
        None => Some(serde_json::json!({ "type": kind })),
        Some(serde_json::Value::Object(mut map)) => {
            map.insert("type".to_string(), serde_json::Value::from(kind));
            Some(serde_json::Value::Object(map))
        }
        other => other,
    }
}

/// A keyed audit event: the v2 shape of an audit row.
///
/// ```ignore
/// AuditEvent::new(key::ORGANIZATION_MEMBERSHIP_UPDATED)
///     .actor(AuditActor::user(caller))
///     .target(AuditTarget::new("user", member))
///     .org(org_id)
///     .context_from(Some(ip), Some(ua), Some(request_id))
///     .metadata(json!({ "roles": ["owner"] }))
/// ```
///
/// `AuditLog` keeps working: `AuditEvent::from(&log)` maps its action to a key, and
/// `AuditStore::record_audit` does exactly that before writing.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditEvent {
    pub id: Uuid,
    pub key: String,
    pub timestamp: DateTime<Utc>,
    pub actor: Option<AuditActor>,
    pub targets: Vec<AuditTarget>,
    pub context: AuditContext,
    pub organization_id: Option<Uuid>,
    pub result: Option<AuditResult>,
    pub error: Option<String>,
    pub metadata: Option<serde_json::Value>,
    /// Legacy `audit_logs.user_id` (the account the entry is about). When unset the store
    /// derives it: the actor if it is a user or admin id, else the first `user` target,
    /// else the nil UUID (the column is NOT NULL).
    pub user_id: Option<Uuid>,
    /// Legacy `audit_logs.action`; set only for events that come from an `AuditLog`.
    pub action: Option<AuditAction>,
    /// Legacy free-text `audit_logs.details`.
    pub details: Option<String>,
}

impl AuditEvent {
    pub fn new(key: impl Into<String>) -> Self {
        Self {
            id: Uuid::new_v4(),
            key: key.into(),
            timestamp: now_micros(),
            actor: None,
            targets: Vec::new(),
            context: AuditContext::default(),
            organization_id: None,
            result: None,
            error: None,
            metadata: None,
            user_id: None,
            action: None,
            details: None,
        }
    }

    pub fn actor(mut self, actor: AuditActor) -> Self {
        self.actor = Some(actor);
        self
    }

    pub fn target(mut self, target: AuditTarget) -> Self {
        self.targets.push(target);
        self
    }

    pub fn context(mut self, context: AuditContext) -> Self {
        self.context = context;
        self
    }

    /// Fill `ip`, `user_agent` and `request_id` (empty strings count as unset). The api layer
    /// reads them from the request; this crate does not know about HTTP.
    pub fn context_from(
        mut self,
        ip: Option<&str>,
        user_agent: Option<&str>,
        request_id: Option<&str>,
    ) -> Self {
        self.context.ip = ip.and_then(non_empty);
        self.context.user_agent = user_agent.and_then(non_empty);
        self.context.request_id = request_id.and_then(non_empty);
        self
    }

    pub fn client_id(mut self, client_id: &str) -> Self {
        self.context.client_id = non_empty(client_id);
        self
    }

    pub fn session_id(mut self, session_id: &str) -> Self {
        self.context.session_id = non_empty(session_id);
        self
    }

    pub fn org(mut self, organization_id: Uuid) -> Self {
        self.organization_id = Some(organization_id);
        self
    }

    pub fn result(mut self, result: AuditResult) -> Self {
        self.result = Some(result);
        self
    }

    /// Record a failure: sets `result = error` and the error text. Never put input, secrets
    /// or an email address or phone number in `error`.
    pub fn error(mut self, error: &str) -> Self {
        self.result = Some(AuditResult::Error);
        self.error = Some(error.to_string());
        self
    }

    pub fn metadata(mut self, metadata: serde_json::Value) -> Self {
        self.metadata = Some(metadata);
        self
    }

    pub fn details(mut self, details: &str) -> Self {
        self.details = Some(details.to_string());
        self
    }

    pub fn user_id(mut self, user_id: Uuid) -> Self {
        self.user_id = Some(user_id);
        self
    }

    /// The value stored in the NOT NULL `user_id` column.
    pub fn resolved_user_id(&self) -> Uuid {
        if let Some(id) = self.user_id {
            return id;
        }
        if let Some(a) = &self.actor {
            if matches!(a.kind, AuditActorType::User | AuditActorType::Admin) {
                if let Ok(id) = Uuid::parse_str(&a.id) {
                    return id;
                }
            }
        }
        self.targets
            .iter()
            .filter(|t| t.kind == "user")
            .find_map(|t| Uuid::parse_str(&t.id).ok())
            .unwrap_or_else(Uuid::nil)
    }
}

impl From<&AuditLog> for AuditEvent {
    /// Key from the action, actor from `user_id`, context from the request info, result from
    /// the action (failures are `error`). `id` and `timestamp` carry over.
    fn from(log: &AuditLog) -> Self {
        let actor = AuditActor::new(log.action.actor_type(), log.user_id.to_string());
        let mut event = AuditEvent::new(log.action.key()).actor(actor);
        event.id = log.id;
        event.timestamp = log.timestamp;
        event.user_id = Some(log.user_id);
        event.action = Some(log.action);
        event.result = log.action.default_result();
        event.details = log.details.clone();
        event.context.ip = non_empty(&log.ip_address);
        event.context.user_agent = non_empty(&log.user_agent);
        event
    }
}

impl From<AuditLog> for AuditEvent {
    fn from(log: AuditLog) -> Self {
        AuditEvent::from(&log)
    }
}

/// An audit row as stored: the event fields plus the chain hashes (hex).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StoredAuditEvent {
    pub id: Uuid,
    pub key: String,
    pub timestamp: DateTime<Utc>,
    pub user_id: Uuid,
    pub action: String,
    pub actor: Option<AuditActor>,
    pub targets: Vec<AuditTarget>,
    pub context: AuditContext,
    pub organization_id: Option<Uuid>,
    pub result: Option<String>,
    pub error: Option<String>,
    pub metadata: Option<serde_json::Value>,
    pub details: Option<String>,
    /// Hex sha256 of the row; `None` for rows written before the chain existed.
    pub hash: Option<String>,
    pub prev_hash: Option<String>,
}

impl StoredAuditEvent {
    /// The event as it was recorded, to build a webhook payload from again (a replay). Free text
    /// (`details`, `error`) is not carried: no payload reads it.
    pub fn to_event(&self) -> AuditEvent {
        AuditEvent {
            id: self.id,
            key: self.key.clone(),
            timestamp: self.timestamp,
            actor: self.actor.clone(),
            targets: self.targets.clone(),
            context: self.context.clone(),
            organization_id: self.organization_id,
            result: self.result.as_deref().and_then(AuditResult::parse),
            error: None,
            metadata: self.metadata.clone(),
            user_id: None,
            action: None,
            details: None,
        }
    }
}

#[cfg(test)]
mod v2_tests {
    use super::*;

    #[test]
    fn configuration_keys_are_valid_distinct_and_cover_the_settings_writes() {
        let mut seen = std::collections::HashSet::new();
        for k in key::CONFIGURATION {
            assert!(key::is_valid(k), "{k}");
            assert!(seen.insert(*k), "{k} is listed twice");
        }
        for k in [
            key::SIGN_IN_EXPERIENCE_UPDATED,
            key::ORGANIZATION_MFA_REQUIREMENT_UPDATED,
            key::RETENTION_UPDATED,
            key::ADMIN_SECRETS_ROTATED,
            key::SIGNING_KEY_CREATED,
            key::SIGNING_KEY_REVOKED,
            key::WEBHOOK_CREATED,
            key::LOG_STREAM_UPDATED,
            key::DEVELOPER_SCOPE_CREATED,
            key::ORGANIZATION_SSO_CONFIGURED,
        ] {
            assert_eq!(event_type(k), Some("configuration"), "{k}");
        }
        for k in [
            key::USER_SUSPENDED,
            key::ADMIN_USER_VIEWED,
            key::INTERACTION_SIGN_IN_SUBMIT,
            key::INCIDENT_UPDATED,
        ] {
            assert_eq!(event_type(k), None, "{k}");
        }
    }

    #[test]
    fn stamping_adds_the_type_to_a_configuration_event_only() {
        let kept = serde_json::json!({ "changed": ["url"], "type": "something-else" });
        let stamped = stamp_event_type(key::WEBHOOK_UPDATED, Some(kept)).expect("metadata");
        assert_eq!(stamped["type"], "configuration", "the stamp wins");
        assert_eq!(stamped["changed"], serde_json::json!(["url"]));
        assert_eq!(
            stamp_event_type(key::RETENTION_UPDATED, None),
            Some(serde_json::json!({ "type": "configuration" })),
        );
        let plain = serde_json::json!({ "view": "detail" });
        assert_eq!(
            stamp_event_type(key::ADMIN_USER_VIEWED, Some(plain.clone())),
            Some(plain)
        );
        assert_eq!(stamp_event_type(key::ADMIN_USER_VIEWED, None), None);
        let list = serde_json::json!([1]);
        assert_eq!(
            stamp_event_type(key::WEBHOOK_CREATED, Some(list.clone())),
            Some(list),
            "metadata that is not an object is left alone"
        );
    }

    #[test]
    fn every_action_has_a_dotted_camel_case_key() {
        for action in AuditAction::ALL {
            let k = action.key();
            assert!(!k.starts_with(key::LEGACY_PREFIX), "{action:?} -> {k}");
            assert!(
                key::is_valid(k),
                "{action:?} -> {k} is not dotted CamelCase"
            );
            assert!(key::ALL.contains(&k), "{k} missing from key::ALL");
        }
    }

    #[test]
    fn key_list_has_no_duplicates_and_no_orphans() {
        let mut seen = std::collections::HashSet::new();
        for k in key::ALL {
            assert!(seen.insert(*k), "duplicate key {k}");
            assert!(key::is_valid(k), "{k}");
            assert!(
                AuditAction::ALL.iter().any(|a| a.key() == *k),
                "{k} is emitted by no action"
            );
        }
    }

    #[test]
    fn all_lists_every_variant_of_the_enum() {
        let src = include_str!("audit.rs");
        let body = src
            .split("pub enum AuditAction {")
            .nth(1)
            .and_then(|s| s.split("\n}").next())
            .unwrap_or("");
        let variants = body
            .lines()
            .map(str::trim)
            .filter(|l| l.ends_with(',') && !l.starts_with("//") && !l.contains(' '))
            .count();
        assert_eq!(AuditAction::ALL.len(), variants);
    }

    #[test]
    fn key_validation() {
        assert!(key::is_valid("User.Suspended"));
        assert!(key::is_valid(
            "Interaction.SignIn.Verification.PhoneVerificationCode.Submit"
        ));
        for bad in [
            "",
            "user.suspended",
            "User",
            "User..X",
            "User.sus_pended",
            ".User.X",
            "User.X.",
        ] {
            assert!(!key::is_valid(bad), "{bad:?}");
        }
        assert!(key::is_valid_prefix("Organization."));
        assert!(key::is_valid_prefix("Organization.Membership"));
        assert!(!key::is_valid_prefix("organization"));
        assert!(!key::is_valid_prefix("Org%"));
        assert!(!key::is_valid_prefix(""));
    }

    #[test]
    fn builder_sets_every_field() {
        let org = Uuid::new_v4();
        let user = Uuid::new_v4();
        let e = AuditEvent::new(key::ORGANIZATION_MEMBERSHIP_UPDATED)
            .actor(AuditActor::admin(user).named("Dr A"))
            .target(AuditTarget::new("user", user))
            .target(AuditTarget::new("organization", org))
            .context_from(Some("10.0.0.1"), Some(""), Some("req-1"))
            .client_id("example-web")
            .session_id("s-1")
            .org(org)
            .error("denied")
            .metadata(serde_json::json!({"roles": ["owner"]}))
            .details("legacy text");
        assert_eq!(e.key, "Organization.Membership.Updated");
        assert_eq!(e.targets.len(), 2);
        assert_eq!(e.organization_id, Some(org));
        assert_eq!(e.result, Some(AuditResult::Error));
        assert_eq!(e.error.as_deref(), Some("denied"));
        assert_eq!(e.context.ip.as_deref(), Some("10.0.0.1"));
        assert_eq!(e.context.user_agent, None, "empty string is unset");
        assert_eq!(e.context.request_id.as_deref(), Some("req-1"));
        assert_eq!(e.context.client_id.as_deref(), Some("example-web"));
        assert_eq!(e.context.session_id.as_deref(), Some("s-1"));
        assert_eq!(e.resolved_user_id(), user);
        let json = serde_json::to_value(&e.actor).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"type": "admin", "id": user.to_string(), "name": "Dr A"})
        );
        let ctx = serde_json::to_value(&e.context).unwrap();
        assert!(ctx.get("location").is_none() && ctx.get("user_agent").is_none());
    }

    #[test]
    fn user_id_falls_back_to_a_user_target_then_nil() {
        let t = Uuid::new_v4();
        let e = AuditEvent::new(key::USER_SUSPENDED)
            .actor(AuditActor::system("cron"))
            .target(AuditTarget::new("user", t));
        assert_eq!(e.resolved_user_id(), t);
        assert_eq!(
            AuditEvent::new(key::USER_SUSPENDED).resolved_user_id(),
            Uuid::nil()
        );
    }

    #[test]
    fn audit_log_converts_to_a_keyed_event() {
        let uid = Uuid::new_v4();
        let log = AuditLog::new(uid, AuditAction::OtpFailed)
            .with_request_info("1.2.3.4", "")
            .with_details("bad code");
        let e = AuditEvent::from(&log);
        assert_eq!(e.id, log.id);
        assert_eq!(e.timestamp, log.timestamp);
        assert_eq!(
            e.key,
            "Interaction.SignIn.Verification.PhoneVerificationCode.Submit"
        );
        assert_eq!(e.result, Some(AuditResult::Error));
        assert_eq!(e.user_id, Some(uid));
        assert_eq!(e.action, Some(AuditAction::OtpFailed));
        assert_eq!(e.details.as_deref(), Some("bad code"));
        assert_eq!(e.context.ip.as_deref(), Some("1.2.3.4"));
        assert_eq!(e.context.user_agent, None);
        assert_eq!(e.actor, Some(AuditActor::user(uid)));

        let admin = AuditEvent::from(&AuditLog::new(uid, AuditAction::AdminUserViewed));
        assert_eq!(admin.actor, Some(AuditActor::admin(uid)));
        assert_eq!(admin.result, None);
    }

    #[test]
    fn now_micros_has_no_sub_microsecond_part() {
        assert_eq!(now_micros().timestamp_subsec_nanos() % 1_000, 0);
    }
}
