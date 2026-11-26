//! Security alerts: an audit event under one of the `Organization.Sso.*` keys (enterprise SSO,
//! design §A.11) or the Wave 6 `Security.*` keys, which fires the `Security.Alert` hook backendgo
//! turns into a push, and an e-mail.
//!
//! The hook payload is the audit event's: `{event: "Security.Alert", created_at, organization_id,
//! targets: [user], metadata: {alert, user_id, method?, ip_country?, ...}}`. It never holds an
//! address, a name or an IdP value.
//!
//! **Scope** (`protection-wave6.md`, Item 4). An alert is about an organization ([`Scope::Org`],
//! the SSO kinds), about one account with no organization ([`Scope::Account`]: a lockout, an
//! attack on the account, a breached password, a flagged sign-in) or about the platform
//! ([`Scope::Operators`]: a spike; no account, the e-mail goes to `security.platform_alert_email`).
//! The account and operator kinds carry only `alert`, `user_id`, `method` and `signal` in their
//! metadata (the audit event has no IP, user agent or country either), whatever the caller passes
//! in `extra`: they are the alerts a push is built from, and the push text is fixed. They are
//! de-duplicated: the first one of a kind for an account (or operator signal) in the window
//! writes the event, which fires the hook, and sends the e-mail; the rest are dropped, so a long
//! attack costs the holder one e-mail and one push an hour per kind. With no cache the alert is
//! sent every time: a duplicate is better than silence.
//!
//! E-mail goes to the account's own addresses that are not on a verified domain of the
//! organization (T12): the organization's IdP administrators can read that mailbox, so an alert
//! sent there warns the attacker. Owners' notices (a pause, a break-glass sign-in) follow the
//! same rule. An account whose only address is the organization's gets the push and no e-mail.

use axum::http::HeaderMap;
use uuid::Uuid;

use treato_auth_core::domain_verification::normalize_domain;
use treato_common::audit::{key, AuditActor, AuditEvent, AuditTarget};
use treato_common::{MemberRole, MemberStatus, Organization, User};

use crate::AppState;

/// What happened. Each kind has an audit key (and so a hook event), a `metadata.alert` value and
/// the fixed text of its e-mail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AlertKind {
    LinkAdded,
    ProofFailed,
    LinkProofsPaused,
    SessionWidened,
    ReauthStepUp,
    /// An owner signed in despite enforced SSO (A16).
    OwnerBreakGlass,
    /// The holder removed the link between the account and the organization's sign-in (A19).
    LinkRemoved,
    /// An e-mail address left the account, and the links on its domain went with it (A19).
    LinksDeleted,
    /// An owner approved a draft of the SSO connection and it went live (B3a).
    ChangeApproved,
    /// An owner removed the SSO connection (B3a).
    Removed,
    /// An owner approved a verified domain, so it now governs sign-ins (B3b).
    DomainApproved,
    /// An approval changed the connection's IdP key; existing links wait for a carry-over (B4).
    KeyChanged,
    /// An owner carried links over to the new IdP key (B4).
    LinksCarried,
    /// A SAML connection's SP key was published as next, or promoted (phase C). Owners.
    SpKeyRotated,
    /// A SAML connection's SP keys were revoked and a new one made (phase C). Owners.
    SpKeyRevoked,
    /// An owner changed how members sign in: enforcement, password fallback, auto-provisioning,
    /// MFA or the enforced domains (B5a).
    PolicyUpdated,
    /// A failed credential check began a lockout (account scope).
    AccountLocked,
    /// Several distinct addresses failed against the account within an hour (account scope).
    ManyIpsFailed,
    /// A sign-in completed while the account had that spread of failures (account scope).
    SignedInAfterFailures,
    /// A correct password is in a known breach (account scope).
    PasswordBreached,
    /// An adaptive rule fired on a sign-in that could not be challenged (account scope).
    AdaptiveSignal,
    /// Failed credential checks, or sends, are far above their recent level (operators).
    SigninSpike,
    /// SMS sends reached the budget's alert level or ceiling (operators).
    SmsBudget,
    /// A setup link was locked after ten wrong codes (phase D). Owners and the issuer.
    SetupLinkLocked,
    /// An owner issued a setup link (phase D). Owners.
    SetupLinkIssued,
    /// A person revoked a setup link (phase D). Owners.
    SetupLinkRevoked,
    /// The contact finished the setup through a link (phase D). Owners.
    SetupLinkCompleted,
    /// An owner changed the person's role in the Treato ID console (account scope). Never
    /// de-duplicated: a role is not changed silently, however often it changes.
    ConsoleRoleChanged,
    /// A recovery of the account was started or its first rung proven (account scope; the
    /// recovery notices de-duplicate themselves per stage).
    RecoveryStarted,
    /// A recovery reset the password and put the removal of the second factors on a hold
    /// (account scope, never de-duplicated).
    RecoveryFactorHold,
    /// A recovery and its hold were cancelled (account scope, never de-duplicated).
    RecoveryCancelled,
    /// An owner created the organization's SCIM directory (phase E). Owners.
    DirectoryCreated,
    /// A directory token was made (phase E). Owners.
    DirectoryTokenCreated,
    /// A directory token was revoked (phase E). Owners.
    DirectoryTokenRevoked,
    /// A directory was switched, paused, resumed, or its seat rule changed (phase E). Owners.
    #[allow(dead_code)] // raised by the authority commits of phase E (E5a, E6b, E7b, E8)
    DirectoryStateChanged,
    /// A group-to-role mapping was made or deleted (phase E). Owners.
    #[allow(dead_code)] // raised by the authority commits of phase E (E5a, E6b, E7b, E8)
    DirectoryMappingChanged,
    /// The directory deactivated a person it may not touch (phase E). Owners.
    #[allow(dead_code)] // raised by the authority commits of phase E (E5a, E6b, E7b, E8)
    DirectoryExemptPerson,
    /// A person's seat could not be recomputed after every retry (phase E). Owners.
    #[allow(dead_code)] // raised by the authority commits of phase E (E5a, E6b, E7b, E8)
    DirectorySyncFailed,
    /// An administrative scope was put into, taken out of, given with or deleted with an
    /// organization's custom role. Owners. Never de-duplicated: a standing grant of power is not
    /// changed silently, however often it changes.
    OrgRoleAdminChanged,
    /// The worker suspended an organization's webhook after fifty failed deliveries in a row
    /// (`docs/designs/org-webhooks.md`). Owners. Never de-duplicated: a hook is suspended once
    /// until a platform administrator lifts it.
    WebhookSuspended,
}

/// What an alert is about, which decides its audit event, its recipients and its metadata.
#[derive(Clone, Copy)]
pub(crate) enum Scope<'a> {
    /// An organization (the SSO kinds): the event carries its id; the e-mail skips the
    /// organization's own domains (T12).
    Org(&'a Organization),
    /// One account, no organization: the event has the account as its only target and the
    /// e-mail goes to the account's own addresses.
    Account,
    /// The platform's operators: no account; the e-mail goes to `security.platform_alert_email`.
    Operators,
}

/// The metadata keys an account or operator alert may carry. The push text is fixed and the hook
/// is registered without `include_pii`, so nothing here may name a person, a place or a count.
pub(crate) const ACCOUNT_ALERT_METADATA_KEYS: &[&str] = &["alert", "user_id", "method", "signal"];

/// Seconds the first alert of a kind keeps later ones of that kind quiet for one account.
const ACCOUNT_ALERT_WINDOW_SECS: u64 = 3600;

/// The same for the operator alerts (`Security.Spike`).
const OPERATOR_ALERT_WINDOW_SECS: u64 = 1800;

/// Who gets the e-mail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Audience {
    /// The account the event is about.
    Account,
    /// Every owner of the organization.
    Owners,
    /// Every owner and the person the alert's `user_id` names (the issuer of a setup link). The
    /// same address rule applies to both: nothing goes to an address on the organization's own
    /// verified domains (T12).
    OwnersAndIssuer,
    /// The platform team (`security.platform_alert_email`).
    Operators,
}

impl AlertKind {
    /// `metadata.alert`.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::LinkAdded => "sso_link_added",
            Self::ProofFailed => "sso_proof_failed",
            Self::LinkProofsPaused => "sso_link_proofs_paused",
            Self::SessionWidened => "sso_session_widened",
            Self::ReauthStepUp => "sso_reauth_step_up",
            Self::OwnerBreakGlass => "owner_break_glass",
            Self::LinkRemoved => "sso_link_removed",
            Self::LinksDeleted => "sso_links_deleted",
            Self::ChangeApproved => "sso_change_approved",
            Self::Removed => "sso_removed",
            Self::DomainApproved => "domain_approved",
            Self::KeyChanged => "sso_key_changed",
            Self::LinksCarried => "sso_links_carried",
            Self::SpKeyRotated => "sso_sp_key_rotated",
            Self::SpKeyRevoked => "sso_sp_key_revoked",
            Self::PolicyUpdated => "policy_updated",
            Self::AccountLocked => "account_locked",
            Self::ManyIpsFailed => "many_ips_failed",
            Self::SignedInAfterFailures => "signed_in_after_failures",
            Self::PasswordBreached => "password_breached",
            Self::AdaptiveSignal => "adaptive_signal",
            Self::SigninSpike => "signin_spike",
            Self::SmsBudget => "sms_budget",
            Self::SetupLinkLocked => "setup_link_locked",
            Self::SetupLinkIssued => "setup_link_issued",
            Self::SetupLinkRevoked => "setup_link_revoked",
            Self::SetupLinkCompleted => "setup_link_completed",
            Self::ConsoleRoleChanged => "console_role_changed",
            Self::RecoveryStarted => "recovery_started",
            Self::RecoveryFactorHold => "recovery_factor_hold",
            Self::RecoveryCancelled => "recovery_cancelled",
            Self::DirectoryCreated => "directory_created",
            Self::DirectoryTokenCreated => "directory_token_created",
            Self::DirectoryTokenRevoked => "directory_token_revoked",
            Self::DirectoryStateChanged => "directory_state_changed",
            Self::DirectoryMappingChanged => "directory_mapping_changed",
            Self::DirectoryExemptPerson => "directory_exempt_person",
            Self::DirectorySyncFailed => "directory_sync_failed",
            Self::OrgRoleAdminChanged => "org_role_admin_changed",
            Self::WebhookSuspended => "org_webhook_suspended",
        }
    }

    /// The audit key, which maps to `HookEvent::SecurityAlert`.
    pub(crate) fn audit_key(self) -> &'static str {
        match self {
            Self::LinkAdded => key::ORGANIZATION_SSO_ACCOUNT_LINKED,
            Self::ProofFailed => key::ORGANIZATION_SSO_PROOF_FAILED,
            Self::LinkProofsPaused => key::ORGANIZATION_SSO_LINK_PROOFS_PAUSED,
            Self::SessionWidened => key::ORGANIZATION_SSO_SESSION_WIDENED,
            Self::ReauthStepUp => key::ORGANIZATION_SSO_REAUTH_STEP_UP,
            Self::OwnerBreakGlass => key::ORGANIZATION_SSO_OWNER_BREAK_GLASS,
            Self::LinkRemoved => key::ORGANIZATION_SSO_LINK_REMOVED,
            Self::LinksDeleted => key::ORGANIZATION_SSO_LINKS_DELETED,
            Self::ChangeApproved => key::ORGANIZATION_SSO_CHANGE_APPROVED,
            Self::Removed => key::ORGANIZATION_SSO_REMOVED,
            Self::DomainApproved => key::ORGANIZATION_DOMAIN_APPROVED,
            Self::KeyChanged => key::ORGANIZATION_SSO_KEY_CHANGED,
            Self::LinksCarried => key::ORGANIZATION_SSO_LINKS_CARRIED,
            Self::SpKeyRotated => key::ORGANIZATION_SSO_SP_KEY_ROTATED,
            Self::SpKeyRevoked => key::ORGANIZATION_SSO_SP_KEY_REVOKED,
            Self::PolicyUpdated => key::ORGANIZATION_POLICY_UPDATED,
            Self::AccountLocked => key::SECURITY_ACCOUNT_LOCKED,
            Self::ManyIpsFailed => key::SECURITY_ACCOUNT_ATTACK_SUSPECTED,
            Self::SignedInAfterFailures => key::SECURITY_ACCOUNT_SIGN_IN_AFTER_FAILURES,
            Self::PasswordBreached => key::SECURITY_PASSWORD_BREACHED,
            Self::AdaptiveSignal => key::SECURITY_SIGN_IN_FLAGGED,
            Self::SigninSpike | Self::SmsBudget => key::SECURITY_SPIKE,
            Self::SetupLinkLocked => key::ORGANIZATION_SETUP_LINK_LOCKED,
            Self::SetupLinkIssued => key::ORGANIZATION_SETUP_LINK_ISSUED,
            Self::SetupLinkRevoked => key::ORGANIZATION_SETUP_LINK_REVOKED,
            Self::SetupLinkCompleted => key::ORGANIZATION_SETUP_LINK_COMPLETED,
            Self::ConsoleRoleChanged => key::SECURITY_CONSOLE_ROLE_CHANGED,
            Self::RecoveryStarted => key::SECURITY_RECOVERY_STARTED,
            Self::RecoveryFactorHold => key::SECURITY_RECOVERY_FACTOR_HOLD,
            Self::RecoveryCancelled => key::SECURITY_RECOVERY_CANCELLED,
            Self::DirectoryCreated => key::DIRECTORY_CREATED,
            Self::DirectoryTokenCreated => key::DIRECTORY_TOKEN_CREATED,
            Self::DirectoryTokenRevoked => key::DIRECTORY_TOKEN_REVOKED,
            Self::DirectoryStateChanged => key::DIRECTORY_STATE_CHANGED,
            Self::DirectoryMappingChanged => key::DIRECTORY_MAPPING_CHANGED,
            Self::DirectoryExemptPerson => key::DIRECTORY_EXEMPT_PERSON,
            Self::DirectorySyncFailed => key::DIRECTORY_SYNC_FAILED,
            Self::OrgRoleAdminChanged => key::ORGANIZATION_ROLE_ADMIN_CHANGED,
            Self::WebhookSuspended => key::ORGANIZATION_WEBHOOK_SUSPENDED,
        }
    }

    /// Whether a repeat within the window is dropped (an hour, per account). A change of console
    /// role is always announced.
    #[cfg(test)]
    pub(crate) fn deduplicates_for_test(self) -> bool {
        self.deduplicates()
    }

    fn deduplicates(self) -> bool {
        !matches!(
            self,
            Self::ConsoleRoleChanged
                | Self::OrgRoleAdminChanged
                | Self::WebhookSuspended
                | Self::RecoveryStarted
                | Self::RecoveryFactorHold
                | Self::RecoveryCancelled
        )
    }

    fn audience(self) -> Audience {
        match self {
            Self::LinkProofsPaused
            | Self::OwnerBreakGlass
            | Self::ChangeApproved
            | Self::Removed
            | Self::DomainApproved
            | Self::KeyChanged
            | Self::LinksCarried
            | Self::SpKeyRotated
            | Self::SpKeyRevoked
            | Self::PolicyUpdated
            | Self::SetupLinkIssued
            | Self::SetupLinkRevoked
            | Self::SetupLinkCompleted
            | Self::DirectoryCreated
            | Self::DirectoryTokenCreated
            | Self::DirectoryTokenRevoked
            | Self::DirectoryStateChanged
            | Self::DirectoryMappingChanged
            | Self::DirectoryExemptPerson
            | Self::DirectorySyncFailed
            | Self::OrgRoleAdminChanged
            | Self::WebhookSuspended => Audience::Owners,
            Self::LinkAdded
            | Self::ProofFailed
            | Self::SessionWidened
            | Self::ReauthStepUp
            | Self::LinkRemoved
            | Self::LinksDeleted
            | Self::AccountLocked
            | Self::ManyIpsFailed
            | Self::SignedInAfterFailures
            | Self::PasswordBreached
            | Self::AdaptiveSignal
            | Self::RecoveryStarted
            | Self::RecoveryFactorHold
            | Self::RecoveryCancelled
            | Self::ConsoleRoleChanged => Audience::Account,
            Self::SigninSpike | Self::SmsBudget => Audience::Operators,
            Self::SetupLinkLocked => Audience::OwnersAndIssuer,
        }
    }

    /// The e-mail's headline and detail: fixed text, never a value the IdP sent.
    pub(super) fn notice(self) -> (&'static str, &'static str) {
        match self {
            Self::LinkAdded => (
                "Your account was linked to your organization's sign-in",
                "Someone proved they hold your Treato account while signing in through your \
                 organization, so that sign-in now opens it.",
            ),
            Self::ProofFailed => (
                "A proof for linking your account to your organization's sign-in failed",
                "Someone signing in through your organization tried to link your Treato account \
                 and could not prove they hold it.",
            ),
            Self::LinkProofsPaused => (
                "Linking accounts to your organization's sign-in is paused",
                "Too many proofs failed for your organization in an hour, so new links are \
                 paused for an hour. Check that your identity provider is the one you set up.",
            ),
            Self::SessionWidened => (
                "A session from your organization's sign-in was widened",
                "A session that could act only in your organization was opened to your other \
                 organizations with a passkey or authenticator code.",
            ),
            Self::ReauthStepUp => (
                "A sensitive action was approved through your organization's sign-in",
                "Your organization's identity provider re-confirmed a session, and that \
                 approved a sensitive action such as emergency chart access.",
            ),
            Self::OwnerBreakGlass => (
                "An owner signed in without your organization's single sign-on",
                "An owner of your organization signed in with a passkey, or with a password and \
                 an authenticator code, although single sign-on is required. If that was not \
                 expected, check the owners of the organization.",
            ),
            Self::LinkRemoved => (
                "Your account was unlinked from your organization's sign-in",
                "The link between your Treato account and your organization's sign-in was removed. \
                 Signing in through your organization will ask you to confirm the account again. If \
                 this was not you, change your password and check your passkeys.",
            ),
            Self::LinksDeleted => (
                "Your account was unlinked from your organization's sign-in",
                "An e-mail address of your account was removed, so the link between your account and \
                 your organization's sign-in was removed with it. Signing in through your organization \
                 will ask you to confirm the account again. If this was not you, change your password \
                 and check your passkeys.",
            ),
            Self::ChangeApproved => (
                "A change to your organization's single sign-on was approved",
                "An owner approved a change to the identity provider connection, and it is now \
                 live. If you did not expect this, check the owners of the organization.",
            ),
            Self::Removed => (
                "Your organization's single sign-on was removed",
                "An owner removed the identity provider connection. Accounts keep their links, \
                 but nobody can sign in through the organization until a connection is set up \
                 and approved again. If you did not expect this, check the owners of the \
                 organization.",
            ),
            Self::DomainApproved => (
                "A domain of your organization now governs sign-in",
                "An owner approved a verified domain. Addresses on it now sign in through your \
                 organization's single sign-on and follow its policy. If you did not expect \
                 this, check the owners of the organization.",
            ),
            Self::SpKeyRotated => (
                "Your organization's single sign-on service key was rotated",
                "The key and certificate Treato ID uses for your organization's SAML connection \
                 changed: a new one was published or made current. Your identity provider must \
                 import the new certificate from the metadata. If this was not expected, check \
                 the owners of the organization.",
            ),
            Self::SpKeyRevoked => (
                "Your organization's single sign-on service key was revoked",
                "The key and certificate Treato ID uses for your organization's SAML connection \
                 were revoked and a new one was made. Until your identity provider imports the \
                 new certificate from the metadata, signed requests and encrypted assertions will \
                 not work. If this was not expected, check the owners of the organization.",
            ),
            Self::KeyChanged => (
                "Your organization's identity provider changed",
                "An approved change points single sign-on at a different identity provider. \
                 People who signed in before will be asked to confirm their account once, unless \
                 an owner carries their links over on the organization's single sign-on page.",
            ),
            Self::WebhookSuspended => (
                "A webhook of your organization was suspended",
                "One of your organization's webhooks failed fifty deliveries in a row, so Treato ID \
                 stopped sending to it. Check that the endpoint is up, then ask Treato support to \
                 lift the suspension. Nothing is lost: deliveries that are waiting stay queued, \
                 and you can replay any of them from the organization's Developers page.",
            ),
            Self::PolicyUpdated => (
                "Your organization's sign-in policy changed",
                "An owner changed how members of your organization sign in: single sign-on \
                 enforcement, the password fallback, automatic accounts, MFA or the enforced \
                 domains. If you did not expect this, check the owners of the organization.",
            ),
            Self::AccountLocked => (
                "Your account was temporarily locked",
                "There were several failed attempts to sign in to your Treato account, so sign-in \
                 is paused for a short while. If that was you, wait and try again. If it was not \
                 you, change your password once you are back in.",
            ),
            Self::ManyIpsFailed => (
                "Several failed sign-in attempts on your account",
                "Someone tried to sign in to your Treato account from several different places \
                 and did not get in. If that was not you, change your password and check your \
                 passkeys and authenticator app.",
            ),
            Self::SignedInAfterFailures => (
                "A sign-in followed failed attempts on your account",
                "Your Treato account was signed in to after failed attempts from several \
                 different places. If that was not you, change your password and sign out of \
                 your other devices.",
            ),
            Self::PasswordBreached => (
                "Your password appears in a known data breach",
                "The password you signed in with has appeared in a breach of another service. \
                 Change it, and do not use it anywhere else.",
            ),
            Self::AdaptiveSignal => (
                "A sign-in to your account looked unusual",
                "A recent sign-in to your Treato account did not match how you usually sign in. \
                 If that was not you, change your password and check your passkeys.",
            ),
            Self::SigninSpike => (
                "Sign-in failures or code sends are unusually high",
                "A platform-wide count of failed sign-in checks or of code sends rose well \
                 above its recent level. Look at the Security.Signal.Tripped events in the audit \
                 log for where.",
            ),
            Self::SmsBudget => (
                "SMS sends are unusually high",
                "Text messages sent by the public routes reached the budget's alert level or its \
                 ceiling. Past the ceiling, password reset and recovery codes are refused until \
                 the hour passes. Look for a bot using a native client id.",
            ),
            Self::SetupLinkIssued => (
                "A setup link was issued for your organization",
                "An owner issued a link that lets an IT contact set up your organization's single \
                 sign-on. Nothing they enter goes live until an owner approves it. If you did not \
                 expect this, revoke the link in your organization's single sign-on settings and \
                 check who owns the organization.",
            ),
            Self::SetupLinkRevoked => (
                "A setup link for your organization was revoked",
                "An owner revoked the link that let an IT contact set up your organization's \
                 single sign-on. The link no longer works. Anything the contact already \
                 submitted still waits for an owner to approve or discard it.",
            ),
            Self::SetupLinkCompleted => (
                "The IT setup for your organization is finished",
                "Your organization's IT contact finished the setup through their link, and the \
                 link no longer works. Review what they submitted in your organization's single \
                 sign-on settings; nothing is live until an owner approves it.",
            ),
            Self::SetupLinkLocked => (
                "A setup link for your organization was locked",
                "Someone entered a wrong sign-in code ten times on the IT setup link for your \
                 organization, so new sign-ins with that link are paused for a while. Anyone \
                 already working through the link is not signed out. If you did not expect \
                 this, revoke the link and issue a new one.",
            ),
            Self::ConsoleRoleChanged => (
                "Your role in the Treato ID console changed",
                "An owner changed your role in the Treato ID admin console. If you did not expect \
                 this, contact the owners of the console.",
            ),
            Self::RecoveryStarted => (
                "Someone is recovering your account",
                "Someone started to recover your Treato account with a code sent to your phone or \
                 email. If that was not you, act now. Sign in with your passkey or authenticator \
                 app to stop it, or use the link in this email.",
            ),
            Self::RecoveryFactorHold => (
                "Your sign-in methods will be removed after a wait",
                "Your Treato account was recovered and its password reset. Your passkeys, \
                 authenticator app and backup codes are removed after a wait of three days. If \
                 this was not you, act now. Sign in with your passkey or authenticator app to \
                 stop it, or use the link in this email.",
            ),
            Self::RecoveryCancelled => (
                "A recovery of your account was cancelled",
                "A recovery of your Treato account and the removal of your sign-in methods were \
                 cancelled.",
            ),
            Self::DirectoryCreated => (
                "Directory sync was set up for your organization",
                "An owner created your organization's directory sync. It stores what your \
                 identity provider sends and changes nothing until an owner switches it on. If \
                 you did not expect this, check the owners of the organization.",
            ),
            Self::DirectoryTokenCreated => (
                "A directory sync token was made for your organization",
                "An owner made a token that lets an identity provider send your organization's \
                 directory. If you did not expect this, revoke it in your organization's \
                 directory settings and check the owners of the organization.",
            ),
            Self::DirectoryTokenRevoked => (
                "A directory sync token for your organization was revoked",
                "An owner revoked a token of your organization's directory sync. An identity \
                 provider that uses it can no longer send changes.",
            ),
            Self::DirectoryStateChanged => (
                "Your organization's directory sync changed",
                "An owner switched your organization's directory sync, paused it, resumed it or \
                 changed who gets a seat. While it is the source of truth, people the directory \
                 does not know cannot sign in through your organization. If you did not expect \
                 this, check the owners of the organization.",
            ),
            Self::DirectoryMappingChanged => (
                "A directory group's role in your organization changed",
                "An owner changed which role a group of your identity provider gives. If you did \
                 not expect this, check the owners of the organization.",
            ),
            Self::DirectoryExemptPerson => (
                "Your identity provider removed an owner",
                "Your organization's directory marked an owner as inactive. Directory sync never \
                 changes owners, so nothing was done to their account or seat. Check their access \
                 yourself if they have left.",
            ),
            Self::DirectorySyncFailed => (
                "Directory sync could not update some seats",
                "Directory sync could not update the seats of some people after several tries. \
                 It will try again once a day. Open your organization's directory settings to \
                 see how many are waiting.",
            ),
            Self::OrgRoleAdminChanged => (
                "A role in your organization that manages it was changed",
                "A custom role that can manage your organization's members, settings, billing \
                 or API keys was created, changed, given to someone or deleted. If you did not \
                 expect this, check the roles in your organization's settings and who the \
                 owners are.",
            ),
            Self::LinksCarried => (
                "Sign-in links were carried over to your new identity provider",
                "An owner carried existing sign-in links over to the organization's new identity \
                 provider, so those people sign in without confirming their account again. If you \
                 did not expect this, check the owners of the organization.",
            ),
        }
    }
}

/// One alert to raise.
pub(crate) struct Alert<'a> {
    pub kind: AlertKind,
    pub scope: Scope<'a>,
    /// The account the event is about; `None` for an event of the organization alone or of the
    /// platform. Required for [`Scope::Account`].
    pub user_id: Option<Uuid>,
    /// How the person proved (`passkey`, `totp`, `email_code`, `idp_reauth`).
    pub method: Option<&'a str>,
    /// Send the e-mail too (the audit event and the push always go).
    pub email: bool,
    /// More metadata, merged in (never an address, a name or an IdP value). For the account and
    /// operator scopes only the keys of [`ACCOUNT_ALERT_METADATA_KEYS`] are kept (an operator
    /// alert passes `{"signal": "failures"}`).
    pub extra: Option<serde_json::Value>,
    /// Who the audit event names as its actor. `None` records no actor, as every alert did
    /// before phase D; a setup-link alert passes the link (`{type: "setup_link", id}`).
    pub actor: Option<AuditActor>,
}

/// Record the audit event, which fires the hook, and queue the e-mail. Neither can fail the
/// request: the change already happened.
pub(crate) async fn raise(state: &AppState, headers: &HeaderMap, alert: Alert<'_>) {
    match alert.scope {
        Scope::Org(org) => raise_for_org(state, headers, org, alert).await,
        Scope::Account | Scope::Operators => {
            let request_id = super::consents::request_id(headers);
            raise_protection(state, request_id.as_deref(), alert).await
        }
    }
}

/// Raise an account alert (`kind` is one of the Wave 6 account kinds) for `user_id` from code
/// that has no request headers to hand, with the request id when it has one. `email` sends the
/// fixed-text notice to the account's own addresses too (the audit event, and so the push, always
/// go, once an hour per kind).
pub(crate) async fn raise_account(
    state: &AppState,
    request_id: Option<&str>,
    kind: AlertKind,
    user_id: Uuid,
    email: bool,
) {
    raise_protection(
        state,
        request_id,
        Alert {
            kind,
            scope: Scope::Account,
            user_id: Some(user_id),
            method: None,
            email,
            extra: None,
            actor: None,
        },
    )
    .await;
}

async fn raise_for_org(
    state: &AppState,
    headers: &HeaderMap,
    org: &Organization,
    alert: Alert<'_>,
) {
    let ip = super::login::extract_ip(headers);
    let ua = super::login::extract_ua(headers);
    let mut metadata = serde_json::Map::new();
    metadata.insert("alert".into(), alert.kind.as_str().into());
    if let Some(user_id) = alert.user_id {
        metadata.insert("user_id".into(), user_id.to_string().into());
    }
    if let Some(method) = alert.method {
        metadata.insert("method".into(), method.into());
    }
    if let Some(country) = state
        .geoip
        .lookup(&ip)
        .and_then(|geo| geo.country_code)
        .filter(|c| !c.is_empty())
    {
        metadata.insert("ip_country".into(), country.into());
    }
    if let Some(serde_json::Value::Object(extra)) = alert.extra {
        metadata.extend(extra);
    }
    let mut event = AuditEvent::new(alert.kind.audit_key())
        .org(org.id)
        .context_from(
            Some(&ip),
            Some(&ua),
            super::consents::request_id(headers).as_deref(),
        )
        .metadata(serde_json::Value::Object(metadata));
    if let Some(user_id) = alert.user_id {
        event = event
            .user_id(user_id)
            .target(AuditTarget::new("user", user_id));
    }
    if let Some(actor) = alert.actor {
        event = event.actor(actor);
    }
    super::consents::record_event(state, event).await;

    if alert.email {
        let (state, org, user_id, kind) = (state.clone(), org.clone(), alert.user_id, alert.kind);
        tokio::spawn(async move {
            send_notices(&state, &org, user_id, kind).await;
        });
    }
}

/// Tell the owners of `organization_id` that the worker suspended webhook `webhook_id` (called
/// from the delivery worker, with no request in hand). The audit event fires the
/// `Security.Alert` hook and the owners get the fixed-text e-mail. A failure is logged.
pub(crate) async fn raise_webhook_suspended(
    state: &AppState,
    organization_id: Uuid,
    webhook_id: Uuid,
) {
    let org = match state
        .storage
        .organizations()
        .get_organization(organization_id)
        .await
    {
        Ok(Some(org)) => org,
        Ok(None) => return,
        Err(e) => {
            tracing::error!(org_id = %organization_id, error = %e, "Could not read the organization for a webhook alert");
            return;
        }
    };
    raise(
        state,
        &HeaderMap::new(),
        Alert {
            kind: AlertKind::WebhookSuspended,
            scope: Scope::Org(&org),
            user_id: None,
            method: None,
            email: true,
            extra: Some(serde_json::json!({ "webhook_id": webhook_id })),
            actor: Some(AuditActor::system("webhook-worker")),
        },
    )
    .await;
}

/// The metadata of an account or operator alert: `alert`, then only what
/// [`ACCOUNT_ALERT_METADATA_KEYS`] allows of the rest.
pub(super) fn protection_metadata(
    kind: AlertKind,
    user_id: Option<Uuid>,
    method: Option<&str>,
    extra: Option<serde_json::Value>,
) -> serde_json::Map<String, serde_json::Value> {
    let mut metadata = serde_json::Map::new();
    metadata.insert("alert".into(), kind.as_str().into());
    if let Some(user_id) = user_id {
        metadata.insert("user_id".into(), user_id.to_string().into());
    }
    if let Some(method) = method {
        metadata.insert("method".into(), method.into());
    }
    if let Some(serde_json::Value::Object(extra)) = extra {
        for (name, value) in extra {
            if ACCOUNT_ALERT_METADATA_KEYS.contains(&name.as_str()) && !metadata.contains_key(&name)
            {
                metadata.insert(name, value);
            }
        }
    }
    metadata
}

/// What the de-duplication key of an account or operator alert is about: the account, or the
/// operator signal. `None` when the alert has neither (nothing to de-duplicate on: send it).
fn dedup_subject(scope: Scope<'_>, user_id: Option<Uuid>, signal: Option<&str>) -> String {
    match scope {
        Scope::Operators => signal.unwrap_or("-").to_string(),
        _ => user_id.map(|id| id.to_string()).unwrap_or_default(),
    }
}

/// True when this is the first alert of its kind for its subject in the window, or when that
/// cannot be told (no cache, a cache error): then it is sent, since a duplicate is better than
/// silence.
async fn first_in_window(state: &AppState, kind: AlertKind, subject: &str, ttl: u64) -> bool {
    let key = format!("alert:{}:{}", kind.as_str(), subject);
    match state.cache.set_if_absent(&key, "1", ttl).await {
        Ok(first) => first,
        Err(e) => {
            tracing::warn!(alert = kind.as_str(), error = %e, "Alert de-duplication unavailable; sending");
            true
        }
    }
}

async fn raise_protection(state: &AppState, request_id: Option<&str>, alert: Alert<'_>) {
    if matches!(alert.scope, Scope::Account) && alert.user_id.is_none() {
        tracing::error!(
            alert = alert.kind.as_str(),
            "An account alert needs an account"
        );
        return;
    }
    let metadata = protection_metadata(alert.kind, alert.user_id, alert.method, alert.extra);
    let signal = metadata.get("signal").and_then(|v| v.as_str());
    let (ttl, user_id) = match alert.scope {
        Scope::Operators => (OPERATOR_ALERT_WINDOW_SECS, None),
        _ => (ACCOUNT_ALERT_WINDOW_SECS, alert.user_id),
    };
    let subject = dedup_subject(alert.scope, alert.user_id, signal);
    if alert.kind.deduplicates() && !first_in_window(state, alert.kind, &subject, ttl).await {
        tracing::debug!(
            alert = alert.kind.as_str(),
            "Alert repeated in its window; dropped"
        );
        return;
    }
    // No address, user agent or country: only the request id, so the audit row can be matched to
    // the request that raised it.
    let mut event = AuditEvent::new(alert.kind.audit_key())
        .context_from(None, None, request_id)
        .metadata(serde_json::Value::Object(metadata));
    if let Some(user_id) = user_id {
        event = event
            .user_id(user_id)
            .target(AuditTarget::new("user", user_id));
    }
    if let Some(actor) = alert.actor {
        event = event.actor(actor);
    }
    super::consents::record_event(state, event).await;

    if alert.email {
        let (state, kind) = (state.clone(), alert.kind);
        tokio::spawn(async move {
            match kind.audience() {
                Audience::Operators => send_operator_notice(&state, kind).await,
                _ => {
                    if let Some(user_id) = user_id {
                        send_account_notice(&state, user_id, kind).await;
                    }
                }
            }
        });
    }
}

/// E-mail an account alert to the account's own addresses (a phone-only account has none, and the
/// placeholder address is skipped).
async fn send_account_notice(state: &AppState, user_id: Uuid, kind: AlertKind) {
    let (headline, detail) = kind.notice();
    let user = match state.storage.users().get(user_id).await {
        Ok(Some(user)) => user,
        Ok(None) => return,
        Err(e) => {
            tracing::error!(user_id = %user_id, error = %e, "Could not read the account for an alert");
            return;
        }
    };
    send_account_text(state, &user, headline, detail).await;
}

/// A security notice with the given text to every address of `user` ([`own_addresses`], the
/// placeholder skipped). For notices whose text carries a link, which the fixed
/// [`AlertKind::notice`] texts never do. A failure is logged.
pub(crate) async fn send_account_text(state: &AppState, user: &User, headline: &str, detail: &str) {
    let addresses = match own_addresses(state, user, &[]).await {
        Ok(addresses) => addresses,
        Err(e) => {
            tracing::error!(user_id = %user.id, error = %e, "Could not read the addresses for a notice");
            return;
        }
    };
    for to in addresses
        .into_iter()
        .filter(|a| !treato_auth_core::email::is_placeholder_address(a))
    {
        if let Err(e) = state
            .email_service
            .send_security_notice(&to, user.name.as_deref(), headline, detail)
            .await
        {
            tracing::warn!(user_id = %user.id, error = %e, "Security notice not sent");
        }
    }
}

/// E-mail an operator alert to `security.platform_alert_email`; with none set, log and skip.
async fn send_operator_notice(state: &AppState, kind: AlertKind) {
    let to = state.config.security.platform_alert_email.trim();
    if to.is_empty() {
        tracing::warn!(
            alert = kind.as_str(),
            "An operator alert was raised and PLATFORM_ALERT_EMAIL is not set: no e-mail sent"
        );
        return;
    }
    let (headline, detail) = kind.notice();
    if let Err(e) = state
        .email_service
        .send_security_notice(to, None, headline, detail)
        .await
    {
        tracing::warn!(alert = kind.as_str(), error = %e, "Operator notice not sent");
    }
}

/// The links of `user_id` in `organizations` were deleted because an e-mail address left the
/// account (design §A.17): one `Organization.Sso.LinksDeleted` event per organization, with the
/// `reason` (`email_change`, `email_detach`, `merge`, `console_contact_change`). `email` sends the
/// notice too. Nothing happens for an empty list.
pub(crate) async fn raise_links_deleted(
    state: &AppState,
    headers: &HeaderMap,
    user_id: Uuid,
    organizations: &[Uuid],
    reason: &str,
    email: bool,
) {
    for org_id in organizations {
        let org = match state
            .storage
            .organizations()
            .get_organization(*org_id)
            .await
        {
            Ok(Some(org)) => org,
            Ok(None) => continue,
            Err(e) => {
                tracing::error!(org_id = %org_id, error = %e, "Could not read the organization for a deleted-links alert");
                continue;
            }
        };
        raise(
            state,
            headers,
            Alert {
                kind: AlertKind::LinksDeleted,
                scope: Scope::Org(&org),
                user_id: Some(user_id),
                method: None,
                email,
                extra: Some(serde_json::json!({ "reason": reason })),
                actor: None,
            },
        )
        .await;
    }
}

async fn send_notices(
    state: &AppState,
    org: &Organization,
    user_id: Option<Uuid>,
    kind: AlertKind,
) {
    let (headline, detail) = kind.notice();
    let org_domains = match org_domains(state, org.id).await {
        Ok(domains) => domains,
        Err(e) => {
            tracing::error!(org_id = %org.id, error = %e, "Could not read the organization's domains for an alert");
            return;
        }
    };
    let recipients: Vec<Uuid> = match kind.audience() {
        Audience::Account => user_id.into_iter().collect(),
        // Operator alerts never take the organization path (`raise_protection`).
        Audience::Operators => Vec::new(),
        Audience::Owners | Audience::OwnersAndIssuer => match owners(state, org).await {
            Ok(mut owners) => {
                if kind.audience() == Audience::OwnersAndIssuer {
                    if let Some(issuer) = user_id.filter(|id| !owners.contains(id)) {
                        owners.push(issuer);
                    }
                }
                owners
            }
            Err(e) => {
                tracing::error!(org_id = %org.id, error = %e, "Could not list the owners for an alert");
                return;
            }
        },
    };
    for recipient in recipients {
        let user = match state.storage.users().get(recipient).await {
            Ok(Some(user)) => user,
            _ => continue,
        };
        let addresses = match own_addresses(state, &user, &org_domains).await {
            Ok(addresses) => addresses,
            Err(e) => {
                tracing::error!(user_id = %recipient, error = %e, "Could not read the addresses for an alert");
                continue;
            }
        };
        for to in addresses {
            let sent = match kind.audience() {
                Audience::Account | Audience::Operators => {
                    state
                        .email_service
                        .send_security_notice(&to, user.name.as_deref(), headline, detail)
                        .await
                }
                Audience::Owners | Audience::OwnersAndIssuer => {
                    state
                        .email_service
                        .send_owner_security_notice(
                            &to,
                            user.name.as_deref(),
                            &org.name,
                            headline,
                            detail,
                        )
                        .await
                }
            };
            if let Err(e) = sent {
                tracing::warn!(user_id = %recipient, alert = kind.as_str(), error = %e, "Security notice not sent");
            }
        }
    }
}

/// The organization's verified domains, lower case.
pub(crate) async fn org_domains(
    state: &AppState,
    org_id: Uuid,
) -> treato_common::Result<Vec<String>> {
    Ok(state
        .storage
        .organizations()
        .list_domain_verifications(org_id)
        .await?
        .into_iter()
        .filter(|d| d.verified)
        .map(|d| d.domain.trim().to_lowercase())
        .collect())
}

/// The organization's verified **and approved** domains, lower case: the ones that govern (B3b).
/// [`org_domains`] keeps the broader verified rule for the alert exclusion above, which must
/// protect an address on any domain the organization has proved, approved or not.
pub(crate) async fn approved_org_domains(
    state: &AppState,
    org_id: Uuid,
) -> treato_common::Result<Vec<String>> {
    state.storage.organizations().approved_domains(org_id).await
}

/// Every owner of the organization: its `owner_id` and each active Owner seat.
pub(crate) async fn owners(
    state: &AppState,
    org: &Organization,
) -> treato_common::Result<Vec<Uuid>> {
    let mut owners = vec![org.owner_id];
    for member in state
        .storage
        .organizations()
        .list_organization_members(org.id)
        .await?
    {
        if member.role == MemberRole::Owner
            && member.status == MemberStatus::Active
            && !owners.contains(&member.user_id)
        {
            owners.push(member.user_id);
        }
    }
    Ok(owners)
}

/// The account's own addresses an alert may go to: its verified e-mail addresses (credentials
/// and the legacy `users.email`) and a verified recovery address, minus any on a verified domain
/// of the organization (`org_domains`). Lower case, once each.
pub(crate) async fn own_addresses(
    state: &AppState,
    user: &User,
    org_domains: &[String],
) -> treato_common::Result<Vec<String>> {
    let mut candidates: Vec<String> = Vec::new();
    if user.email_verified {
        candidates.push(user.email.clone());
    }
    if user.recovery_email_verified {
        candidates.extend(user.recovery_email.clone());
    }
    for credential in state.storage.credentials().list_by_user(user.id).await? {
        if credential.credential_type == treato_common::CredentialType::Email
            && credential.is_verified
        {
            candidates.push(credential.identifier);
        }
    }
    Ok(outside_domains(candidates, org_domains))
}

/// `candidates` lower-cased and de-duplicated, without the addresses on `org_domains` (an
/// address whose domain cannot be read is left out too).
pub(crate) fn outside_domains(candidates: Vec<String>, org_domains: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for address in candidates {
        let address = address.trim().to_lowercase();
        let Some(domain) = address
            .rsplit_once('@')
            .and_then(|(_, domain)| normalize_domain(domain).ok())
        else {
            continue;
        };
        if org_domains.contains(&domain) || out.contains(&address) {
            continue;
        }
        out.push(address);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_has_its_own_key_and_name_and_a_notice() {
        use std::collections::HashSet;
        let kinds = [
            AlertKind::LinkAdded,
            AlertKind::ProofFailed,
            AlertKind::LinkProofsPaused,
            AlertKind::SessionWidened,
            AlertKind::ReauthStepUp,
            AlertKind::OwnerBreakGlass,
        ];
        let keys: HashSet<_> = kinds.iter().map(|k| k.audit_key()).collect();
        let names: HashSet<_> = kinds.iter().map(|k| k.as_str()).collect();
        assert_eq!((keys.len(), names.len()), (6, 6));
        for kind in kinds {
            assert_eq!(
                treato_common::webhook::HookEvent::for_audit_key(kind.audit_key()),
                Some(treato_common::webhook::HookEvent::SecurityAlert)
            );
            let (headline, detail) = kind.notice();
            assert!(!headline.is_empty() && !detail.is_empty());
        }
        assert_eq!(AlertKind::LinkProofsPaused.audience(), Audience::Owners);
        assert_eq!(AlertKind::OwnerBreakGlass.audience(), Audience::Owners);
        assert_eq!(AlertKind::OwnerBreakGlass.as_str(), "owner_break_glass");
        assert_eq!(AlertKind::LinkAdded.audience(), Audience::Account);
    }

    #[test]
    fn mail_never_goes_to_the_organizations_own_domains() {
        let domains = vec!["apollo.example".to_string()];
        let got = outside_domains(
            vec![
                "Priya@Apollo.Example".into(),
                "priya@gmail.example".into(),
                "PRIYA@gmail.example".into(),
                "other@sub.apollo.example".into(),
                "not-an-address".into(),
            ],
            &domains,
        );
        assert_eq!(got, vec!["priya@gmail.example", "other@sub.apollo.example"]);
        assert!(outside_domains(vec!["a@apollo.example".into()], &domains).is_empty());
        // The test is on the domain itself, not a suffix of it.
        let got = outside_domains(vec!["a@notapollo.example".into()], &domains);
        assert_eq!(got, vec!["a@notapollo.example"]);
    }
}
