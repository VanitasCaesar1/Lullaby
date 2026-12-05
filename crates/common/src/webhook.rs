//! Webhooks v2 (`site/content/docs/clients/webhooks.mdx`).
//!
//! - [`HookEvent`]: the closed event catalogue, with Logto-style wire names.
//! - [`HookEvent::for_audit_key`]: the one mapping from an audit key to a hook event. Hooks are
//!   emitted from exactly one place, `AuditStore::record_event`, after the audit row commits.
//! - [`WebhookPayload`]: the JSON body of a delivery. Built from an [`AuditEvent`] and never
//!   from its free text (`details`). Emails, phone numbers, names, IPs and user agents are only
//!   present when the hook was created with `include_pii: true`.
//! - [`retry_delay`]: the retry schedule (1m, 5m, 30m, 2h, 6h, 24h, with jitter).

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::audit::{key, AuditActor, AuditContext, AuditEvent, AuditResult, AuditTarget};

/// Name of the synthetic event `POST /admin/webhooks/:id/test` delivers. It is not part of the
/// catalogue: no subscription can select it and no audit key maps to it.
pub const TEST_EVENT: &str = "Test";

/// The closed list of hook events. The wire name (`as_str`, also the serde name) is what
/// subscriptions store and what a delivery's `event` field carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HookEvent {
    /// Someone completed registration (Logto `PostRegister`).
    #[serde(rename = "PostRegister")]
    PostRegister,
    /// A sign-in succeeded. Failed sign-ins do not fire it.
    #[serde(rename = "PostSignIn")]
    PostSignIn,
    /// A password was reset through the forgot-password flow.
    #[serde(rename = "PostResetPassword")]
    PostResetPassword,
    #[serde(rename = "User.Created")]
    UserCreated,
    #[serde(rename = "User.Deleted")]
    UserDeleted,
    /// Profile, email, avatar, password or role changed.
    #[serde(rename = "User.Data.Updated")]
    UserDataUpdated,
    /// Suspended or reactivated.
    #[serde(rename = "User.SuspensionStatus.Updated")]
    UserSuspensionStatusUpdated,
    /// TOTP enabled or disabled, backup codes regenerated.
    #[serde(rename = "User.Mfa.Updated")]
    UserMfaUpdated,
    #[serde(rename = "User.Passkey.Added")]
    UserPasskeyAdded,
    #[serde(rename = "User.Passkey.Removed")]
    UserPasskeyRemoved,
    #[serde(rename = "Session.Revoked")]
    SessionRevoked,
    #[serde(rename = "Organization.Created")]
    OrganizationCreated,
    #[serde(rename = "Organization.Data.Updated")]
    OrganizationDataUpdated,
    #[serde(rename = "Organization.Membership.Updated")]
    OrganizationMembershipUpdated,
    #[serde(rename = "Organization.Invitation.Created")]
    OrganizationInvitationCreated,
    #[serde(rename = "Organization.Invitation.Accepted")]
    OrganizationInvitationAccepted,
    #[serde(rename = "Application.Created")]
    ApplicationCreated,
    #[serde(rename = "Application.Secret.Rotated")]
    ApplicationSecretRotated,
    #[serde(rename = "SignInExperience.Updated")]
    SignInExperienceUpdated,
    /// An identifier was locked out after repeated failures (exception event).
    #[serde(rename = "Identifier.Lockout")]
    IdentifierLockout,
    /// A message (OTP, email) was refused by a rate limit (exception event).
    #[serde(rename = "Message.RateLimited")]
    MessageRateLimited,
    /// A security event the person or the organization's owners should hear about: an SSO link
    /// was added, a proof failed, a bound session was widened.
    /// `metadata.alert` names the kind. A receiving backend can turn it into a push.
    #[serde(rename = "Security.Alert")]
    SecurityAlert,
}

impl HookEvent {
    /// Every event, in catalogue order.
    pub const ALL: &'static [HookEvent] = &[
        HookEvent::PostRegister,
        HookEvent::PostSignIn,
        HookEvent::PostResetPassword,
        HookEvent::UserCreated,
        HookEvent::UserDeleted,
        HookEvent::UserDataUpdated,
        HookEvent::UserSuspensionStatusUpdated,
        HookEvent::UserMfaUpdated,
        HookEvent::UserPasskeyAdded,
        HookEvent::UserPasskeyRemoved,
        HookEvent::SessionRevoked,
        HookEvent::OrganizationCreated,
        HookEvent::OrganizationDataUpdated,
        HookEvent::OrganizationMembershipUpdated,
        HookEvent::OrganizationInvitationCreated,
        HookEvent::OrganizationInvitationAccepted,
        HookEvent::ApplicationCreated,
        HookEvent::ApplicationSecretRotated,
        HookEvent::SignInExperienceUpdated,
        HookEvent::IdentifierLockout,
        HookEvent::MessageRateLimited,
        HookEvent::SecurityAlert,
    ];

    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            HookEvent::PostRegister => "PostRegister",
            HookEvent::PostSignIn => "PostSignIn",
            HookEvent::PostResetPassword => "PostResetPassword",
            HookEvent::UserCreated => "User.Created",
            HookEvent::UserDeleted => "User.Deleted",
            HookEvent::UserDataUpdated => "User.Data.Updated",
            HookEvent::UserSuspensionStatusUpdated => "User.SuspensionStatus.Updated",
            HookEvent::UserMfaUpdated => "User.Mfa.Updated",
            HookEvent::UserPasskeyAdded => "User.Passkey.Added",
            HookEvent::UserPasskeyRemoved => "User.Passkey.Removed",
            HookEvent::SessionRevoked => "Session.Revoked",
            HookEvent::OrganizationCreated => "Organization.Created",
            HookEvent::OrganizationDataUpdated => "Organization.Data.Updated",
            HookEvent::OrganizationMembershipUpdated => "Organization.Membership.Updated",
            HookEvent::OrganizationInvitationCreated => "Organization.Invitation.Created",
            HookEvent::OrganizationInvitationAccepted => "Organization.Invitation.Accepted",
            HookEvent::ApplicationCreated => "Application.Created",
            HookEvent::ApplicationSecretRotated => "Application.Secret.Rotated",
            HookEvent::SignInExperienceUpdated => "SignInExperience.Updated",
            HookEvent::IdentifierLockout => "Identifier.Lockout",
            HookEvent::MessageRateLimited => "Message.RateLimited",
            HookEvent::SecurityAlert => "Security.Alert",
        }
    }

    /// One line for an admin picking events: when the event fires.
    pub fn describe(self) -> &'static str {
        match self {
            HookEvent::PostRegister => "Someone completed registration.",
            HookEvent::PostSignIn => "A sign-in succeeded. Failed sign-ins do not fire it.",
            HookEvent::PostResetPassword => "A password was reset through forgot-password.",
            HookEvent::UserCreated => "A user account was created.",
            HookEvent::UserDeleted => "A user account was deleted.",
            HookEvent::UserDataUpdated => "A profile, email, avatar, password or role changed.",
            HookEvent::UserSuspensionStatusUpdated => "A user was suspended or reactivated.",
            HookEvent::UserMfaUpdated => {
                "Two-factor was enabled or disabled, or backup codes were regenerated."
            }
            HookEvent::UserPasskeyAdded => "A passkey was added to an account.",
            HookEvent::UserPasskeyRemoved => "A passkey was removed from an account.",
            HookEvent::SessionRevoked => "A session was revoked.",
            HookEvent::OrganizationCreated => "An organization was created.",
            HookEvent::OrganizationDataUpdated => "An organization's details or settings changed.",
            HookEvent::OrganizationMembershipUpdated => {
                "A member was added, removed or had their roles changed."
            }
            HookEvent::OrganizationInvitationCreated => {
                "An invitation to an organization was sent."
            }
            HookEvent::OrganizationInvitationAccepted => {
                "An invitation to an organization was accepted."
            }
            HookEvent::ApplicationCreated => "An application (OAuth client) was created.",
            HookEvent::ApplicationSecretRotated => "An application's client secret was rotated.",
            HookEvent::SignInExperienceUpdated => "The sign-in experience settings changed.",
            HookEvent::IdentifierLockout => "An identifier was locked out after repeated failures.",
            HookEvent::MessageRateLimited => "An OTP or email was refused by a rate limit.",
            HookEvent::SecurityAlert => {
                "A security event: an SSO link changed, an account was locked or attacked, a breached password or a flagged sign-in, a platform-wide spike."
            }
        }
    }

    /// The event with this wire name, if it is in the catalogue.
    pub fn parse(s: &str) -> Option<HookEvent> {
        HookEvent::ALL.iter().copied().find(|e| e.as_str() == s)
    }

    /// The audit keys that fire this event. This table is the single source for
    /// [`HookEvent::for_audit_key`]; a key listed under two events would fire only the first,
    /// and a unit test rejects that.
    pub fn audit_keys(self) -> &'static [&'static str] {
        match self {
            HookEvent::PostRegister => &[key::INTERACTION_REGISTER_SUBMIT],
            HookEvent::PostSignIn => &[key::INTERACTION_SIGN_IN_SUBMIT],
            HookEvent::PostResetPassword => &[key::INTERACTION_FORGOT_PASSWORD_SUBMIT],
            HookEvent::UserCreated => &[key::USER_CREATED],
            HookEvent::UserDeleted => &[key::USER_DELETED],
            HookEvent::UserDataUpdated => &[
                key::USER_PROFILE_UPDATED,
                key::USER_EMAIL_CHANGED,
                key::USER_PHONE_CHANGED,
                key::USER_EMAIL_VERIFIED,
                key::USER_AVATAR_CHANGED,
                key::USER_PASSWORD_UPDATED,
                key::USER_ROLE_UPDATED,
            ],
            HookEvent::UserSuspensionStatusUpdated => &[key::USER_SUSPENDED, key::USER_REACTIVATED],
            HookEvent::UserMfaUpdated => &[
                key::USER_MFA_TOTP_ENABLED,
                key::USER_MFA_TOTP_DISABLED,
                key::USER_MFA_BACKUP_CODE_REGENERATED,
            ],
            HookEvent::UserPasskeyAdded => &[key::USER_PASSKEY_ADDED],
            HookEvent::UserPasskeyRemoved => &[key::USER_PASSKEY_REMOVED],
            HookEvent::SessionRevoked => &[key::SESSION_REVOKED, key::SESSION_SIGN_OUT_ALL],
            HookEvent::OrganizationCreated => {
                &[key::ORGANIZATION_CREATED, key::ORGANIZATION_CHILD_CREATED]
            }
            HookEvent::OrganizationDataUpdated => &[
                key::ORGANIZATION_DATA_UPDATED,
                key::ORGANIZATION_JIT_UPDATED,
                key::ORGANIZATION_MFA_REQUIREMENT_UPDATED,
            ],
            HookEvent::OrganizationMembershipUpdated => &[key::ORGANIZATION_MEMBERSHIP_UPDATED],
            HookEvent::OrganizationInvitationCreated => &[key::ORGANIZATION_INVITATION_CREATED],
            HookEvent::OrganizationInvitationAccepted => &[key::ORGANIZATION_INVITATION_ACCEPTED],
            HookEvent::ApplicationCreated => &[
                key::APPLICATION_CREATED,
                key::APPLICATION_DYNAMIC_REGISTERED,
            ],
            HookEvent::ApplicationSecretRotated => &[key::APPLICATION_SECRET_ROTATED],
            HookEvent::SignInExperienceUpdated => &[key::SIGN_IN_EXPERIENCE_UPDATED],
            HookEvent::IdentifierLockout => &[key::IDENTIFIER_LOCKOUT],
            HookEvent::MessageRateLimited => &[key::MESSAGE_RATE_LIMITED],
            HookEvent::SecurityAlert => &[
                key::ORGANIZATION_SSO_ACCOUNT_LINKED,
                key::ORGANIZATION_SSO_PROOF_FAILED,
                key::ORGANIZATION_SSO_LINK_PROOFS_PAUSED,
                key::ORGANIZATION_SSO_OWNER_BREAK_GLASS,
                key::ORGANIZATION_SSO_LINK_REMOVED,
                key::ORGANIZATION_SSO_LINKS_DELETED,
                key::ORGANIZATION_SSO_SESSION_WIDENED,
                key::ORGANIZATION_SSO_REAUTH_STEP_UP,
                key::ORGANIZATION_SSO_CHANGE_APPROVED,
                key::ORGANIZATION_SSO_REMOVED,
                key::ORGANIZATION_DOMAIN_APPROVED,
                key::ORGANIZATION_SSO_KEY_CHANGED,
                key::ORGANIZATION_SSO_SP_KEY_ROTATED,
                key::ORGANIZATION_SSO_SP_KEY_REVOKED,
                key::ORGANIZATION_SSO_LINKS_CARRIED,
                key::ORGANIZATION_POLICY_UPDATED,
                key::ORGANIZATION_SETUP_LINK_LOCKED,
                key::ORGANIZATION_SETUP_LINK_ISSUED,
                key::ORGANIZATION_SETUP_LINK_REVOKED,
                key::ORGANIZATION_SETUP_LINK_COMPLETED,
                key::DIRECTORY_CREATED,
                key::DIRECTORY_TOKEN_CREATED,
                key::DIRECTORY_TOKEN_REVOKED,
                key::DIRECTORY_STATE_CHANGED,
                key::DIRECTORY_MAPPING_CHANGED,
                key::DIRECTORY_EXEMPT_PERSON,
                key::DIRECTORY_SYNC_FAILED,
                key::SECURITY_ACCOUNT_LOCKED,
                key::SECURITY_ACCOUNT_ATTACK_SUSPECTED,
                key::SECURITY_ACCOUNT_SIGN_IN_AFTER_FAILURES,
                key::SECURITY_PASSWORD_BREACHED,
                key::SECURITY_SIGN_IN_FLAGGED,
                key::SECURITY_SPIKE,
                key::SECURITY_CONSOLE_ROLE_CHANGED,
                key::SECURITY_RECOVERY_STARTED,
                key::SECURITY_RECOVERY_FACTOR_HOLD,
                key::SECURITY_RECOVERY_CANCELLED,
                key::ORGANIZATION_ROLE_ADMIN_CHANGED,
                key::ORGANIZATION_WEBHOOK_SUSPENDED,
            ],
        }
    }

    /// The hook event an audit key fires, or `None` (see [`UNMAPPED_AUDIT_KEYS`]). The only
    /// place that decides it; `AuditStore::record_event` calls this and nothing else does.
    pub fn for_audit_key(audit_key: &str) -> Option<HookEvent> {
        HookEvent::ALL
            .iter()
            .copied()
            .find(|e| e.audit_keys().contains(&audit_key))
    }

    /// Exception events (lockout, rate limit) describe a refusal, so they fire for an audit
    /// row recorded with `result = error`. Every other event describes something that
    /// happened and is skipped when the row records a failure (a failed sign-in is not a
    /// `PostSignIn`).
    pub fn fires_on_error(self) -> bool {
        matches!(
            self,
            HookEvent::IdentifierLockout | HookEvent::MessageRateLimited
        )
    }

    /// True when an audit row with this `result` should fire the event.
    pub fn fires_for(self, result: Option<AuditResult>) -> bool {
        result != Some(AuditResult::Error) || self.fires_on_error()
    }
}

/// The audit keys an organization's own webhook may hear (`site/content/docs/clients/webhooks.mdx`,
/// "Review resolution" 1). Selection is by audit key, never by hook event: `Security.Alert`
/// covers account and platform keys too, which an organization must never see.
///
/// It starts from the events feed's organization allow-list (the five `Organization.*` hook
/// events: `handlers/events_feed.rs`, decided 30 Oct 2026, Q4) and adds the owner-audience
/// `Security.Alert` keys raised through `raise_for_org`. Left out on purpose, because they are
/// about one person and not about the organization: the five [`ORGANIZATION_PERSON_SCOPED_KEYS`].
/// A key joins only if its audit row's `organization_id` is the organization the event is about.
pub fn organization_hook_keys() -> &'static [&'static str] {
    &[
        // The feed's five events.
        key::ORGANIZATION_CREATED,
        key::ORGANIZATION_CHILD_CREATED,
        key::ORGANIZATION_DATA_UPDATED,
        key::ORGANIZATION_JIT_UPDATED,
        key::ORGANIZATION_MFA_REQUIREMENT_UPDATED,
        key::ORGANIZATION_MEMBERSHIP_UPDATED,
        key::ORGANIZATION_INVITATION_CREATED,
        key::ORGANIZATION_INVITATION_ACCEPTED,
        // Owner-audience alerts about the organization itself.
        key::ORGANIZATION_SSO_LINK_PROOFS_PAUSED,
        key::ORGANIZATION_SSO_OWNER_BREAK_GLASS,
        key::ORGANIZATION_SSO_CHANGE_APPROVED,
        key::ORGANIZATION_SSO_REMOVED,
        key::ORGANIZATION_SSO_KEY_CHANGED,
        key::ORGANIZATION_SSO_LINKS_CARRIED,
        key::ORGANIZATION_SSO_SP_KEY_ROTATED,
        key::ORGANIZATION_SSO_SP_KEY_REVOKED,
        key::ORGANIZATION_DOMAIN_APPROVED,
        key::ORGANIZATION_POLICY_UPDATED,
        key::ORGANIZATION_SETUP_LINK_LOCKED,
        key::ORGANIZATION_SETUP_LINK_ISSUED,
        key::ORGANIZATION_SETUP_LINK_REVOKED,
        key::ORGANIZATION_SETUP_LINK_COMPLETED,
        key::DIRECTORY_CREATED,
        key::DIRECTORY_TOKEN_CREATED,
        key::DIRECTORY_TOKEN_REVOKED,
        key::DIRECTORY_STATE_CHANGED,
        key::DIRECTORY_MAPPING_CHANGED,
        key::DIRECTORY_EXEMPT_PERSON,
        key::DIRECTORY_SYNC_FAILED,
    ]
}

/// `Security.Alert` keys that name one person's sign-in and never go to an organization's webhook.
pub const ORGANIZATION_PERSON_SCOPED_KEYS: &[&str] = &[
    key::ORGANIZATION_SSO_SESSION_WIDENED,
    key::ORGANIZATION_SSO_LINKS_DELETED,
    key::ORGANIZATION_SSO_PROOF_FAILED,
    key::ORGANIZATION_SSO_ACCOUNT_LINKED,
    key::ORGANIZATION_SSO_LINK_REMOVED,
];

impl HookEvent {
    /// True when an organization's webhook may subscribe to this event: at least one of its audit
    /// keys is in [`organization_hook_keys`]. (Only those keys are delivered; an event such as
    /// `Security.Alert` is chosen by name and filtered by key.)
    pub fn organization_selectable(self) -> bool {
        self.audit_keys()
            .iter()
            .any(|k| organization_hook_keys().contains(k))
    }

    /// Every event an organization's webhook may subscribe to, in catalogue order.
    pub fn organization_selectable_events() -> Vec<HookEvent> {
        HookEvent::ALL
            .iter()
            .copied()
            .filter(|e| e.organization_selectable())
            .collect()
    }
}

/// Audit keys that deliberately fire no hook (the catalogue is closed and these are either
/// noise, internal, or covered by another event). A unit test requires every audit key to be
/// either mapped by [`HookEvent::audit_keys`] or listed here.
pub const UNMAPPED_AUDIT_KEYS: &[&str] = &[
    key::MANAGEMENT_KEY_CREATED,
    key::MANAGEMENT_KEY_REVOKED,
    key::MANAGEMENT_KEY_USED,
    key::TEST_MODE_CODE_USED,
    key::ADMIN_USER_CONSOLE_ROLE_CHANGED,
    key::ORGANIZATION_SSO_CONFIGURED,
    key::ORGANIZATION_SSO_SP_KEY_CREATED,
    key::ORGANIZATION_SSO_SESSIONS_ENDED,
    key::ORGANIZATION_SSO_LOGOUT_REFUSED,
    key::ORGANIZATION_SSO_TEST_RUN,
    key::ORGANIZATION_SSO_CHANGE_SUBMITTED,
    key::ORGANIZATION_SSO_CHANGE_DISCARDED,
    key::ORGANIZATION_DOMAIN_ADDED,
    key::ORGANIZATION_SETUP_LINK_OPENED,
    key::ORGANIZATION_SETUP_LINK_EXPIRED,
    key::SETUP_LINK_CONTACT_SCRUBBED,
    key::ORGANIZATION_SETUP_LINK_VERIFIED,
    key::ORGANIZATION_SETUP_LINK_CODE_FAILED,
    key::DIRECTORY_DRY_RUN,
    key::DIRECTORY_USER_CREATED,
    key::DIRECTORY_USER_UPDATED,
    key::DIRECTORY_USER_DELETED,
    key::DIRECTORY_USER_DEACTIVATED,
    key::DIRECTORY_USER_REACTIVATED,
    key::DIRECTORY_GROUP_CHANGED,
    key::ORGANIZATION_DOMAIN_VERIFIED,
    key::ORGANIZATION_DOMAIN_REMOVED,
    key::RETENTION_UPDATED,
    key::RETENTION_ERASURE_CANCELLED,
    key::RETENTION_ERASURE_SCHEDULED,
    key::INCIDENT_UPDATED,
    key::SECURITY_SIGNAL_TRIPPED,
    key::SIGNING_KEY_NO_ACTIVE_SIGNER,
    key::SIGNING_KEY_CREATED,
    key::SIGNING_KEY_ACTIVATED,
    key::SIGNING_KEY_RETIRED,
    key::SIGNING_KEY_REVOKED,
    key::JWT_TEMPLATE_UPDATED,
    key::JWT_TEMPLATE_DELETED,
    key::JWT_TEMPLATE_PREVIEWED,
    key::MACHINE_APP_CREATED,
    key::MACHINE_APP_UPDATED,
    key::MACHINE_APP_DISABLED,
    key::MACHINE_APP_CREDENTIAL_CREATED,
    key::MACHINE_APP_CREDENTIAL_REVOKED,
    key::DEVELOPER_SCOPE_CREATED,
    key::DEVELOPER_SCOPE_UPDATED,
    key::ACCESS_CATALOG_GLOBAL_ROLE_CREATED,
    key::ACCESS_CATALOG_GLOBAL_ROLE_UPDATED,
    key::ACCESS_CATALOG_GLOBAL_ROLE_DELETED,
    key::ACCESS_CATALOG_SCOPE_CREATED,
    key::ACCESS_CATALOG_SCOPE_UPDATED,
    key::ACCESS_CATALOG_SCOPE_DELETED,
    key::ACCESS_CATALOG_TEMPLATE_ROLE_CREATED,
    key::ACCESS_CATALOG_TEMPLATE_ROLE_UPDATED,
    key::ACCESS_CATALOG_TEMPLATE_ROLE_DELETED,
    key::LOG_STREAM_CREATED,
    key::LOG_STREAM_UPDATED,
    key::LOG_STREAM_DELETED,
    key::LOG_STREAM_FAILING,
    key::LOG_STREAM_RECOVERED,
    key::LOG_STREAM_EVENTS_LOST,
    key::MESSAGING_PROVIDER_SAVED,
    key::MESSAGING_PROVIDER_REMOVED,
    key::MESSAGING_TEST_SENT,
    key::BRANDING_UPDATED,
    key::BRANDING_RESET,
    key::BRANDING_APP_UPDATED,
    key::BRANDING_APP_RESET,
    key::BRANDING_ORGANIZATION_UPDATED,
    key::BRANDING_ORGANIZATION_RESET,
    key::BRANDING_ASSET_UPLOADED,
    key::BRANDING_ASSET_DELETED,
    key::ORGANIZATION_DELETED,
    key::ORGANIZATION_ARCHIVED,
    key::ORGANIZATION_RESTORED,
    key::ORGANIZATION_METADATA_UPDATED,
    key::ORGANIZATION_INVITATION_RESENT,
    key::ORGANIZATION_ROLE_CREATED,
    key::ORGANIZATION_ROLE_UPDATED,
    key::ORGANIZATION_ROLE_DELETED,
    key::APPLICATION_UPDATED,
    key::SESSION_SIGN_OUT,
    key::INTERACTION_FORGOT_PASSWORD_CREATE,
    key::USER_MERGE_INITIATED,
    key::USER_MERGE_COMPLETED,
    key::USER_EMAIL_VERIFICATION_SENT,
    key::INTERACTION_SIGN_IN_VERIFICATION_PHONE_VERIFICATION_CODE_SUBMIT,
    key::INTERACTION_SIGN_IN_VERIFICATION_BACKUP_CODE_SUBMIT,
    key::INTERACTION_SIGN_IN_VERIFICATION_MFA_SUBMIT,
    key::GRANT_REVOKED,
    key::TOKEN_ISSUED,
    key::TOKEN_REVOKED,
    key::GRANT_CONSENT_GRANTED,
    key::APPLICATION_DELETED,
    key::TRUSTED_DEVICE_CREATED,
    key::TRUSTED_DEVICE_DELETED,
    key::GRANT_DEVICE_CODE_AUTHORIZED,
    key::API_KEY_CREATED,
    key::API_KEY_REVOKED,
    key::ORGANIZATION_SWITCHED,
    key::GROUP_CREATED,
    key::GROUP_DELETED,
    key::GROUP_MEMBERSHIP_ADDED,
    key::GROUP_MEMBERSHIP_REMOVED,
    key::ORGANIZATION_INVITATION_REVOKED,
    key::USER_DATA_EXPORTED,
    key::ADMIN_USER_VIEWED,
    key::ADMIN_IMPERSONATION,
    key::SECURITY_SUSPICIOUS_LOGIN_DETECTED,
    key::WEBHOOK_CREATED,
    key::WEBHOOK_UPDATED,
    key::WEBHOOK_DELETED,
    key::WEBHOOK_SECRET_ROTATED,
    key::WEBHOOK_TESTED,
    key::WEBHOOK_DELIVERY_REPLAYED,
    key::ORGANIZATION_WEBHOOK_CREATED,
    key::ORGANIZATION_WEBHOOK_UPDATED,
    key::ORGANIZATION_WEBHOOK_DELETED,
    key::ORGANIZATION_WEBHOOK_SECRET_ROTATED,
    key::ORGANIZATION_WEBHOOK_TESTED,
    key::ORGANIZATION_WEBHOOK_REPLAYED,
    key::CONSENT_GRANTED,
    key::CONSENT_WITHDRAWN,
    key::RIGHTS_REQUEST_CREATED,
    key::RIGHTS_REQUEST_UPDATED,
    key::CONSENT_NOTICE_PUBLISHED,
    key::USER_MINOR_UPDATED,
    key::IDENTIFIER_UNPROVEN_CLAIM_SETTLED,
    key::USER_SIGN_IN_LINK_SENT,
];

// ── Payload ─────────────────────────────────────────────────────────────

/// The JSON body of a delivery:
/// `{event, created_at, actor, targets, organization_id, metadata, audit_id, request_id}`,
/// plus `context` (ip, user agent, ...) for `include_pii` hooks only.
///
/// Built by [`WebhookPayload::from_audit`]; the audit row's free text (`details`) and its
/// `error` text never appear. Without `include_pii`, names, IPs, user agents, and any metadata
/// field or string that looks like an email address or phone number are dropped.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WebhookPayload {
    /// Wire name of a [`HookEvent`], or [`TEST_EVENT`].
    pub event: String,
    pub created_at: DateTime<Utc>,
    pub actor: Option<AuditActor>,
    pub targets: Vec<AuditTarget>,
    pub organization_id: Option<Uuid>,
    pub metadata: Option<serde_json::Value>,
    pub audit_id: Option<Uuid>,
    pub request_id: Option<String>,
    /// Only for `include_pii` hooks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<AuditContext>,
}

impl WebhookPayload {
    /// Payload for `event`, fired by `audit` (`created_at` is the stored row's timestamp).
    pub fn from_audit(
        event: HookEvent,
        audit: &AuditEvent,
        created_at: DateTime<Utc>,
        include_pii: bool,
    ) -> Self {
        let actor = audit.actor.as_ref().map(|a| {
            let mut a = a.clone();
            if include_pii {
                return a;
            }
            a.name = None;
            if looks_like_pii(&a.id) {
                a.id = REDACTED.to_string();
            }
            a
        });
        let targets = audit
            .targets
            .iter()
            .map(|t| {
                let mut t = t.clone();
                if !include_pii {
                    t.name = None;
                    if looks_like_pii(&t.id) {
                        t.id = REDACTED.to_string();
                    }
                }
                t
            })
            .collect();
        let metadata =
            audit
                .metadata
                .as_ref()
                .map(|m| if include_pii { m.clone() } else { scrub_pii(m) });
        let context = if include_pii {
            let c = AuditContext {
                ip: audit.context.ip.clone(),
                user_agent: audit.context.user_agent.clone(),
                location: audit.context.location.clone(),
                ..Default::default()
            };
            (!c.is_empty()).then_some(c)
        } else {
            None
        };
        WebhookPayload {
            event: event.as_str().to_string(),
            created_at,
            actor,
            targets,
            organization_id: audit.organization_id,
            metadata,
            audit_id: Some(audit.id),
            request_id: audit.context.request_id.clone(),
            context,
        }
    }

    /// [`from_audit`](Self::from_audit) for a delivery to `organization_hook` (an organization's
    /// own webhook) or a platform hook. An organization's payload without `include_pii` also
    /// loses the request's country (`ip_country`, a place) and, for a `Security.Alert`, whatever
    /// the raiser merged in beside `alert`, `user_id` and `method` (its `extra`: a domain, a
    /// slug, a field list): the organization hears *that* something happened and reads the
    /// details in its own console.
    pub fn from_audit_scoped(
        event: HookEvent,
        audit: &AuditEvent,
        created_at: DateTime<Utc>,
        include_pii: bool,
        organization_hook: bool,
    ) -> Self {
        let mut payload = Self::from_audit(event, audit, created_at, include_pii);
        if organization_hook && !include_pii {
            if let Some(serde_json::Value::Object(map)) = payload.metadata.as_mut() {
                map.remove("ip_country");
                if map.contains_key("alert") {
                    map.retain(|k, _| ORGANIZATION_ALERT_METADATA_KEYS.contains(&k.as_str()));
                }
            }
        }
        payload
    }

    /// The payload of the `Test` event.
    pub fn test(now: DateTime<Utc>) -> Self {
        WebhookPayload {
            event: TEST_EVENT.to_string(),
            created_at: now,
            actor: None,
            targets: Vec::new(),
            organization_id: None,
            metadata: Some(serde_json::json!({ "test": true })),
            audit_id: None,
            request_id: None,
            context: None,
        }
    }

    /// `created_at` as RFC 3339 with microseconds, as stored.
    pub fn created_at_rfc3339(&self) -> String {
        self.created_at.to_rfc3339_opts(SecondsFormat::Micros, true)
    }
}

/// What an organization's `Security.Alert` payload keeps of its metadata without `include_pii`.
pub const ORGANIZATION_ALERT_METADATA_KEYS: &[&str] = &["alert", "user_id", "method"];

/// The `metadata` of a `Security.Alert` delivery: the part every alert carries
/// (`site/content/docs/clients/webhooks.mdx`). The two places that raise alerts
/// (`handlers/security_alert.rs`) build their metadata from this struct, and
/// `contracts/webhooks/Security.Alert.v1.json` is its schema, so the wire shape and the contract
/// cannot drift apart.
///
/// An alert may add keys beside these (an organization alert: a domain, a version, a webhook id;
/// an account or operator alert: `signal`), which is why the schema allows additional properties.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct SecurityAlertMetadata {
    /// The kind of alert (`account_locked`, `sso_key_changed`, `setup_link_issued`, ...).
    pub alert: String,
    /// The account the alert is about, when it is about one.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(format = "uuid")]
    pub user_id: Option<String>,
    /// How the person proved themselves, for the alerts that follow a proof (`passkey`, `totp`,
    /// `email_code`, `idp_reauth`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// The request's country (ISO 3166-1 alpha-2), for an organization's alert. Dropped from an
    /// organization's own webhook unless it has `include_pii`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_country: Option<String>,
}

impl SecurityAlertMetadata {
    /// The metadata as the JSON object the audit event carries; the raiser may add keys to it.
    pub fn into_map(self) -> serde_json::Map<String, serde_json::Value> {
        match serde_json::to_value(self) {
            Ok(serde_json::Value::Object(map)) => map,
            _ => serde_json::Map::new(),
        }
    }
}

impl HookEvent {
    /// The JSON Schema (2020-12) of this event's `metadata`, or `None` while it is free-form
    /// (`contracts/README.md`, "Not yet listed"). A typed event lists its struct here.
    pub fn metadata_schema(self) -> Option<serde_json::Value> {
        use utoipa::PartialSchema;
        match self {
            HookEvent::SecurityAlert => {
                let mut schema = serde_json::to_value(SecurityAlertMetadata::schema()).ok()?;
                schema["description"] = serde_json::json!(
                    "What every Security.Alert carries in metadata. An alert may add keys beside \
                     these (a domain, a version, a webhook id, signal), so receivers must ignore \
                     keys they do not know."
                );
                schema["additionalProperties"] = serde_json::json!(true);
                // An absent optional key is left out of the body, never sent as null.
                if let Some(properties) = schema["properties"].as_object_mut() {
                    for property in properties.values_mut() {
                        if let Some(types) = property["type"].as_array() {
                            let kept: Vec<_> = types.iter().filter(|t| *t != "null").collect();
                            if let [only] = kept.as_slice() {
                                property["type"] = (*only).clone();
                            }
                        }
                    }
                }
                Some(schema)
            }
            _ => None,
        }
    }
}

/// One event ready to be queued for one hook: its wire name and the body to deliver.
#[derive(Debug, Clone, PartialEq)]
pub struct WebhookEvent {
    pub event: String,
    pub payload: WebhookPayload,
}

impl WebhookEvent {
    pub fn new(event: HookEvent, payload: WebhookPayload) -> Self {
        Self {
            event: event.as_str().to_string(),
            payload,
        }
    }

    pub fn test(now: DateTime<Utc>) -> Self {
        Self {
            event: TEST_EVENT.to_string(),
            payload: WebhookPayload::test(now),
        }
    }
}

/// Replacement for a dropped or masked PII string.
pub const REDACTED: &str = "[redacted]";

/// Metadata keys dropped when the hook has no `include_pii` (lower-case; also dropped when
/// the key contains `email`, `phone` or `mobile`).
const PII_KEYS: &[&str] = &[
    "ip",
    "ip_address",
    "client_ip",
    "remote_ip",
    "user_agent",
    "address",
    "username",
    "full_name",
    "first_name",
    "last_name",
    "display_name",
    "given_name",
    "family_name",
    "dob",
    "date_of_birth",
];

fn pii_key(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    PII_KEYS.contains(&k.as_str())
        || k.contains("email")
        || k.contains("phone")
        || k.contains("mobile")
}

/// True for a string that looks like an email address or a phone number.
pub fn looks_like_pii(s: &str) -> bool {
    looks_like_email(s) || looks_like_phone(s)
}

fn looks_like_email(s: &str) -> bool {
    match s.split_once('@') {
        Some((local, domain)) => {
            !local.is_empty() && domain.contains('.') && !domain.ends_with('.')
        }
        None => false,
    }
}

fn looks_like_phone(s: &str) -> bool {
    let rest = s.strip_prefix('+').unwrap_or(s);
    if rest.is_empty()
        || !rest
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, ' ' | '-' | '(' | ')'))
    {
        return false;
    }
    // An ISO date (2024-06-30) is not a phone number.
    let parts: Vec<usize> = rest.split('-').map(str::len).collect();
    if parts == [4, 2, 2] {
        return false;
    }
    (7..=15).contains(&rest.chars().filter(char::is_ascii_digit).count())
}

/// Copy of `v` without PII-keyed fields and with email or phone-looking strings masked.
/// Best effort: emitters must not put personal data in `metadata` in the first place.
pub fn scrub_pii(v: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match v {
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(k, _)| !pii_key(k))
                .map(|(k, v)| (k.clone(), scrub_pii(v)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(scrub_pii).collect()),
        Value::String(s) if looks_like_pii(s) => Value::String(REDACTED.to_string()),
        other => other.clone(),
    }
}

// ── Retry schedule ──────────────────────────────────────────────────────

/// Seconds to wait after the 1st, 2nd, ... failed attempt before the next one.
pub const RETRY_DELAYS_SECS: [i64; 6] = [60, 300, 1_800, 7_200, 21_600, 86_400];
/// One initial attempt plus one retry per entry of [`RETRY_DELAYS_SECS`].
pub const MAX_ATTEMPTS: i32 = RETRY_DELAYS_SECS.len() as i32 + 1;
/// Each delay is multiplied by a factor in `1 +- JITTER_FRACTION`.
pub const JITTER_FRACTION: f64 = 0.2;
/// Per-attempt HTTP timeout.
pub const ATTEMPT_TIMEOUT_SECS: u64 = 10;
/// Longest response body kept on a delivery row.
pub const MAX_RESPONSE_BODY_BYTES: usize = 1024;

/// Delay before the next attempt after `attempts_made` attempts have failed, or `None` when
/// the delivery has used all `MAX_ATTEMPTS` and must be marked failed. `jitter_unit` is a
/// uniform sample from `[0, 1)`: 0 gives the shortest delay, 1 the longest.
pub fn retry_delay(attempts_made: i32, jitter_unit: f64) -> Option<Duration> {
    let idx = usize::try_from(attempts_made.checked_sub(1)?).ok()?;
    let base = *RETRY_DELAYS_SECS.get(idx)?;
    let unit = jitter_unit.clamp(0.0, 1.0);
    let factor = 1.0 + (2.0 * unit - 1.0) * JITTER_FRACTION;
    Some(Duration::milliseconds(
        (base as f64 * 1000.0 * factor) as i64,
    ))
}

/// [`retry_delay`] with a random jitter.
pub fn retry_delay_jittered(attempts_made: i32) -> Option<Duration> {
    retry_delay(attempts_made, rand::random::<f64>())
}

// ── Log stream retry schedule ───────────────────────────────────────────

/// A log stream is `failing` after this many consecutive failed sends.
pub const STREAM_FAILING_AFTER: i32 = 5;
/// Delay after the first failed send of a stream; it doubles per failure.
pub const STREAM_RETRY_BASE_SECS: i64 = 10;
/// The longest delay between two sends of a failing stream. A stream retries for as long as it
/// is not disabled, so after an outage the next attempt is never more than this away.
pub const STREAM_RETRY_CAP_SECS: i64 = 300;

/// Delay before the next send after `consecutive_failures` sends in a row have failed: 10 s
/// doubling to a 5-minute cap, with the webhook jitter (`+- JITTER_FRACTION`), and the cap holds
/// after the jitter. Unlike [`retry_delay`] it never gives up: a stream is only ever stopped by an
/// administrator. A count below 1 is treated as 1. `jitter_unit` is a uniform sample from
/// `[0, 1)`.
pub fn stream_retry_delay(consecutive_failures: i32, jitter_unit: f64) -> Duration {
    let exp = u32::try_from(consecutive_failures.max(1) - 1)
        .unwrap_or(0)
        .min(16);
    let base = (STREAM_RETRY_BASE_SECS << exp).min(STREAM_RETRY_CAP_SECS);
    let unit = jitter_unit.clamp(0.0, 1.0);
    let factor = 1.0 + (2.0 * unit - 1.0) * JITTER_FRACTION;
    let millis = (base as f64 * 1000.0 * factor) as i64;
    Duration::milliseconds(millis.min(STREAM_RETRY_CAP_SECS * 1000))
}

/// [`stream_retry_delay`] with a random jitter.
pub fn stream_retry_delay_jittered(consecutive_failures: i32) -> Duration {
    stream_retry_delay(consecutive_failures, rand::random::<f64>())
}

// ── Subscription config ─────────────────────────────────────────────────

/// Webhook subscription as the storage layer hands it out.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct WebhookConfig {
    /// Webhook endpoint URL
    pub url: String,
    /// Secret for signing payloads (HMAC-SHA256). Never serialized.
    #[serde(skip_serializing)]
    pub secret: String,
    /// Events to subscribe to; empty means all.
    pub events: Vec<WebhookEventType>,
    /// Whether the webhook is enabled
    pub enabled: bool,
    /// Include names, IPs and user agents in payloads.
    #[serde(default)]
    pub include_pii: bool,
    /// Legacy (pre-v2) setting, ignored: retries follow [`RETRY_DELAYS_SECS`].
    pub max_retries: u32,
    /// Legacy (pre-v2) setting, ignored: the timeout is [`ATTEMPT_TIMEOUT_SECS`].
    pub timeout_secs: u64,
}

impl Default for WebhookConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            secret: String::new(),
            events: vec![],
            enabled: false,
            include_pii: false,
            max_retries: 3,
            timeout_secs: 30,
        }
    }
}

/// Former name of the event enum; the snake_case catalogue (`user.created`, ...) is gone.
pub type WebhookEventType = HookEvent;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditLog;
    use serde_json::json;

    #[test]
    fn every_event_has_a_one_line_description() {
        for event in HookEvent::ALL {
            let text = event.describe();
            assert!(
                !text.is_empty() && !text.contains('\n'),
                "{}",
                event.as_str()
            );
        }
    }

    /// Every audit key the code can emit: the table in `key::ALL` plus the keys that are only
    /// recorded as `AuditEvent`s.
    fn all_keys() -> impl Iterator<Item = &'static str> {
        key::ALL.iter().chain(key::EVENT_ONLY.iter()).copied()
    }

    #[test]
    fn wire_names_round_trip_and_match_serde() {
        assert_eq!(HookEvent::ALL.len(), 22);
        let mut seen = std::collections::HashSet::new();
        for e in HookEvent::ALL {
            assert!(
                seen.insert(e.as_str()),
                "duplicate wire name {}",
                e.as_str()
            );
            assert_eq!(HookEvent::parse(e.as_str()), Some(*e));
            assert_eq!(serde_json::to_value(e).unwrap(), json!(e.as_str()));
            let back: HookEvent = serde_json::from_value(json!(e.as_str())).unwrap();
            assert_eq!(back, *e);
        }
        for old in ["user.created", "UserCreated", "Test", "", "post_sign_in"] {
            assert_eq!(HookEvent::parse(old), None, "{old}");
        }
    }

    /// Custom organization roles (design B.6): creating, changing and deleting one are audit
    /// events and fire no hook; the change of an administrative scope is the one that fires
    /// `Security.Alert` (to the owners).
    #[test]
    fn role_keys_are_registered_and_only_the_admin_change_fires_a_hook() {
        for k in [
            key::ORGANIZATION_ROLE_CREATED,
            key::ORGANIZATION_ROLE_UPDATED,
            key::ORGANIZATION_ROLE_DELETED,
        ] {
            assert!(all_keys().any(|a| a == k), "{k}");
            assert!(key::EVENT_ONLY.contains(&k), "{k}");
            assert_eq!(HookEvent::for_audit_key(k), None, "{k}");
            assert!(UNMAPPED_AUDIT_KEYS.contains(&k), "{k}");
        }
        let k = key::ORGANIZATION_ROLE_ADMIN_CHANGED;
        assert!(all_keys().any(|a| a == k));
        assert!(key::EVENT_ONLY.contains(&k));
        assert_eq!(HookEvent::for_audit_key(k), Some(HookEvent::SecurityAlert));
        assert_eq!(k, "Organization.Role.AdminChanged");
    }

    #[test]
    fn every_audit_key_maps_or_is_listed_as_unmapped() {
        for k in all_keys() {
            let mapped = HookEvent::for_audit_key(k).is_some();
            let listed = UNMAPPED_AUDIT_KEYS.contains(&k);
            assert!(
                mapped ^ listed,
                "{k}: mapped={mapped} listed_unmapped={listed}"
            );
        }
        for k in UNMAPPED_AUDIT_KEYS {
            assert!(all_keys().any(|a| a == *k), "{k} is not an audit key");
        }
    }

    #[test]
    fn every_event_has_keys_and_no_key_fires_two_events() {
        let mut owner = std::collections::HashMap::new();
        for e in HookEvent::ALL {
            assert!(!e.audit_keys().is_empty(), "{e:?} has no audit key");
            for k in e.audit_keys() {
                assert!(all_keys().any(|a| a == *k), "{e:?} maps unknown key {k}");
                if let Some(prev) = owner.insert(*k, *e) {
                    panic!("{k} maps to both {prev:?} and {e:?}");
                }
                assert_eq!(HookEvent::for_audit_key(k), Some(*e));
            }
        }
        assert_eq!(HookEvent::for_audit_key("Legacy.login"), None);
        assert_eq!(HookEvent::for_audit_key(""), None);
    }

    #[test]
    fn catalogue_examples() {
        use HookEvent::*;
        for (k, e) in [
            ("Interaction.SignIn.Submit", PostSignIn),
            ("Interaction.Register.Submit", PostRegister),
            ("Interaction.ForgotPassword.Submit", PostResetPassword),
            ("User.Suspended", UserSuspensionStatusUpdated),
            ("User.Reactivated", UserSuspensionStatusUpdated),
            ("User.Mfa.Totp.Enabled", UserMfaUpdated),
            ("User.Password.Updated", UserDataUpdated),
            ("Organization.Child.Created", OrganizationCreated),
            ("Application.Secret.Rotated", ApplicationSecretRotated),
            ("Identifier.Lockout", IdentifierLockout),
            ("Message.RateLimited", MessageRateLimited),
            ("Organization.Sso.AccountLinked", SecurityAlert),
            ("Organization.Sso.ProofFailed", SecurityAlert),
            ("Organization.Sso.LinkProofsPaused", SecurityAlert),
            ("Organization.Sso.OwnerBreakGlass", SecurityAlert),
            ("Organization.Sso.LinkRemoved", SecurityAlert),
            ("Organization.Sso.LinksDeleted", SecurityAlert),
            ("Organization.Sso.SessionWidened", SecurityAlert),
            ("Organization.Sso.ReauthStepUp", SecurityAlert),
            ("Organization.SetupLink.Locked", SecurityAlert),
            ("Organization.SetupLink.Issued", SecurityAlert),
            ("Organization.SetupLink.Revoked", SecurityAlert),
            ("Organization.SetupLink.Completed", SecurityAlert),
            ("Directory.Created", SecurityAlert),
            ("Directory.Token.Created", SecurityAlert),
            ("Directory.Token.Revoked", SecurityAlert),
            ("Directory.State.Changed", SecurityAlert),
            ("Directory.Mapping.Changed", SecurityAlert),
            ("Directory.Exempt.Deactivated", SecurityAlert),
            ("Directory.Sync.Failed", SecurityAlert),
            ("Security.Account.Locked", SecurityAlert),
            ("Security.Account.AttackSuspected", SecurityAlert),
            ("Security.Account.SignInAfterFailures", SecurityAlert),
            ("Security.Password.Breached", SecurityAlert),
            ("Security.SignIn.Flagged", SecurityAlert),
            ("Security.Spike", SecurityAlert),
        ] {
            assert_eq!(HookEvent::for_audit_key(k), Some(e), "{k}");
        }
        assert_eq!(HookEvent::for_audit_key("Token.Issued"), None);
    }

    /// The account and operator alerts reach the operator's backend with no `include_pii`: the
    /// account's UUID in `targets[0].id` must survive the scrub, because it is how the operator's
    /// backend finds whom to push, and nothing that could name a person, a place or a count may
    /// ride along.
    #[test]
    fn uuid_target_survives_scrub_with_include_pii_off() {
        let user = Uuid::new_v4();
        let event = AuditEvent::new(key::SECURITY_ACCOUNT_LOCKED)
            .user_id(user)
            .target(AuditTarget::new("user", user).named("Dr Asha Rao"))
            .metadata(json!({"alert": "account_locked", "user_id": user.to_string()}));
        let payload =
            WebhookPayload::from_audit(HookEvent::SecurityAlert, &event, Utc::now(), false);
        assert_eq!(payload.event, "Security.Alert");
        assert_eq!(payload.targets.len(), 1);
        assert_eq!(payload.targets[0].id, user.to_string());
        assert_eq!(payload.targets[0].name, None);
        let metadata = payload.metadata.unwrap();
        assert_eq!(metadata["alert"], "account_locked");
        assert_eq!(metadata["user_id"], user.to_string());
        assert!(payload.context.is_none());
    }

    #[test]
    fn the_organization_allow_list_is_keys_that_fire_a_hook_and_never_a_persons() {
        let keys = organization_hook_keys();
        let mut seen = std::collections::HashSet::new();
        for k in keys {
            assert!(seen.insert(*k), "{k} is listed twice");
            assert!(
                HookEvent::for_audit_key(k).is_some(),
                "{k} fires no hook event"
            );
            assert!(all_keys().any(|a| a == *k), "{k} is not an audit key");
        }
        for k in ORGANIZATION_PERSON_SCOPED_KEYS {
            assert!(!keys.contains(k), "{k} is about one person");
        }
        // Nothing of a user, a session, an application or an interaction, and no account-scope
        // or platform alert.
        for k in keys {
            for banned in [
                "User.",
                "Session.",
                "Application.",
                "Interaction.",
                "Security.",
            ] {
                assert!(!k.starts_with(banned), "{k}");
            }
        }
        // The feed's five events are all in.
        for e in [
            HookEvent::OrganizationCreated,
            HookEvent::OrganizationDataUpdated,
            HookEvent::OrganizationMembershipUpdated,
            HookEvent::OrganizationInvitationCreated,
            HookEvent::OrganizationInvitationAccepted,
        ] {
            for k in e.audit_keys() {
                assert!(keys.contains(k), "{k}");
            }
        }
        assert_eq!(
            HookEvent::organization_selectable_events(),
            vec![
                HookEvent::OrganizationCreated,
                HookEvent::OrganizationDataUpdated,
                HookEvent::OrganizationMembershipUpdated,
                HookEvent::OrganizationInvitationCreated,
                HookEvent::OrganizationInvitationAccepted,
                HookEvent::SecurityAlert,
            ]
        );
        assert!(!HookEvent::PostSignIn.organization_selectable());
        assert!(!HookEvent::UserCreated.organization_selectable());
    }

    #[test]
    fn an_organization_alert_payload_keeps_only_alert_user_and_method_without_pii() {
        let org = Uuid::new_v4();
        let user = Uuid::new_v4();
        let event = AuditEvent::new(key::ORGANIZATION_POLICY_UPDATED)
            .org(org)
            .metadata(
                json!({"alert": "policy_updated", "user_id": user.to_string(),
                "method": "passkey", "ip_country": "IN", "fields": ["x"]}),
            );
        let scoped = WebhookPayload::from_audit_scoped(
            HookEvent::SecurityAlert,
            &event,
            Utc::now(),
            false,
            true,
        );
        assert_eq!(
            scoped.metadata.unwrap(),
            json!({"alert": "policy_updated", "user_id": user.to_string(), "method": "passkey"})
        );
        // With personal data on, or for a platform hook, the metadata is the usual one.
        for (pii, org_hook) in [(true, true), (false, false)] {
            let p = WebhookPayload::from_audit_scoped(
                HookEvent::SecurityAlert,
                &event,
                Utc::now(),
                pii,
                org_hook,
            );
            assert_eq!(p.metadata.unwrap()["ip_country"], "IN");
        }
    }

    #[test]
    fn failures_fire_only_exception_events() {
        assert!(HookEvent::PostSignIn.fires_for(None));
        assert!(HookEvent::PostSignIn.fires_for(Some(AuditResult::Success)));
        assert!(!HookEvent::PostSignIn.fires_for(Some(AuditResult::Error)));
        assert!(HookEvent::IdentifierLockout.fires_for(Some(AuditResult::Error)));
        assert!(HookEvent::MessageRateLimited.fires_for(Some(AuditResult::Error)));
        // The legacy failed-login audit row is keyed PostSignIn's key with result = error.
        let failed = AuditEvent::from(&AuditLog::new(
            Uuid::new_v4(),
            crate::audit::AuditAction::LoginFailed,
        ));
        let e = HookEvent::for_audit_key(&failed.key).unwrap();
        assert!(!e.fires_for(failed.result));
    }

    fn pii_event() -> AuditEvent {
        let admin = Uuid::new_v4();
        let user = Uuid::new_v4();
        AuditEvent::new(key::USER_PROFILE_UPDATED)
            .actor(AuditActor::admin(admin).named("Dr Asha Rao"))
            .target(AuditTarget::new("user", user).named("Ravi Kumar"))
            .target(AuditTarget::new("invitation", "ravi@example.invalid"))
            .org(Uuid::new_v4())
            .context_from(Some("203.0.113.9"), Some("Mozilla/5.0"), Some("req-7"))
            .details("changed email from ravi@example.invalid to r@example.invalid")
            .error("bad number +91 98765 43210")
            .metadata(json!({
                "fields": ["name", "avatar"],
                "email": "ravi@example.invalid",
                "new_phone": "+919876543210",
                "note": "call +91 98765 43210 or mail ravi@example.invalid",
                "nested": {"ip": "203.0.113.9", "role": "owner", "contact": "ravi@example.invalid"},
                "count": 3
            }))
    }

    #[test]
    fn payload_without_pii_has_the_documented_shape_and_no_personal_data() {
        let ev = pii_event();
        let at = Utc::now();
        let p = WebhookPayload::from_audit(HookEvent::UserDataUpdated, &ev, at, false);
        let v = serde_json::to_value(&p).unwrap();
        let obj = v.as_object().unwrap();
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "actor",
                "audit_id",
                "created_at",
                "event",
                "metadata",
                "organization_id",
                "request_id",
                "targets"
            ]
        );
        assert_eq!(v["event"], "User.Data.Updated");
        assert_eq!(v["audit_id"], ev.id.to_string());
        assert_eq!(v["request_id"], "req-7");
        assert_eq!(v["actor"]["type"], "admin");
        assert!(v["actor"].get("name").is_none());
        assert!(v["targets"][0].get("name").is_none());
        assert_eq!(v["targets"][1]["id"], REDACTED);
        assert_eq!(v["metadata"]["fields"], json!(["name", "avatar"]));
        assert_eq!(v["metadata"]["count"], 3);
        assert_eq!(
            v["metadata"]["nested"],
            json!({"role": "owner", "contact": REDACTED})
        );
        assert_eq!(v["metadata"]["note"], REDACTED);
        let text = v.to_string();
        for leak in [
            "ravi@",
            "r@example",
            "Ravi",
            "Asha",
            "98765",
            "9876543210",
            "203.0.113.9",
            "Mozilla",
            "changed email",
            "bad number",
        ] {
            assert!(!text.contains(leak), "payload leaks {leak}: {text}");
        }
    }

    #[test]
    fn payload_with_pii_keeps_names_metadata_and_context_but_never_raw_text() {
        let ev = pii_event();
        let p = WebhookPayload::from_audit(HookEvent::UserDataUpdated, &ev, Utc::now(), true);
        let v = serde_json::to_value(&p).unwrap();
        assert_eq!(v["actor"]["name"], "Dr Asha Rao");
        assert_eq!(v["targets"][0]["name"], "Ravi Kumar");
        assert_eq!(v["targets"][1]["id"], "ravi@example.invalid");
        assert_eq!(v["metadata"]["email"], "ravi@example.invalid");
        assert_eq!(v["context"]["ip"], "203.0.113.9");
        assert_eq!(v["context"]["user_agent"], "Mozilla/5.0");
        assert!(v["context"].get("request_id").is_none());
        let text = v.to_string();
        assert!(!text.contains("changed email"), "details leaked");
        assert!(!text.contains("bad number"), "error text leaked");
        assert!(v.get("details").is_none() && v.get("error").is_none());
    }

    #[test]
    fn pii_detectors() {
        for s in [
            "a@b.co",
            "ravi@example.invalid",
            "+919876543210",
            "98765 43210",
            "(022) 2345-6789",
        ] {
            assert!(looks_like_pii(s), "{s}");
        }
        for s in [
            "",
            "@",
            "a@b",
            "owner",
            "3",
            "2024-06-30",
            "5d0c7f4e-0b1a-4c3e-9a77-0e8f6e1f2a10",
            "User.Created",
            "12345",
        ] {
            assert!(!looks_like_pii(s), "{s}");
        }
        assert!(pii_key("Email"));
        assert!(pii_key("new_phone_number"));
        assert!(pii_key("IP"));
        assert!(!pii_key("recipient"));
        assert!(!pii_key("role"));
    }

    #[test]
    fn test_payload_is_not_in_the_catalogue() {
        let p = WebhookPayload::test(Utc::now());
        assert_eq!(p.event, TEST_EVENT);
        assert_eq!(HookEvent::parse(&p.event), None);
        assert!(p.audit_id.is_none());
    }

    #[test]
    fn retry_schedule_is_1m_5m_30m_2h_6h_24h_with_twenty_percent_jitter() {
        assert_eq!(MAX_ATTEMPTS, 7);
        let secs = |n: i32, u: f64| retry_delay(n, u).map(|d| d.num_milliseconds() as f64 / 1000.0);
        for (n, base) in [
            (1, 60.0),
            (2, 300.0),
            (3, 1800.0),
            (4, 7200.0),
            (5, 21600.0),
            (6, 86400.0),
        ] {
            assert_eq!(secs(n, 0.5), Some(base), "attempt {n}");
            assert_eq!(secs(n, 0.0), Some(base * 0.8));
            assert_eq!(secs(n, 1.0), Some(base * 1.2));
            let r = secs(n, rand::random::<f64>()).unwrap();
            assert!(r >= base * 0.8 && r <= base * 1.2);
        }
        assert_eq!(retry_delay(7, 0.5), None, "the 7th failure is final");
        assert_eq!(retry_delay(0, 0.5), None);
        assert_eq!(retry_delay(-1, 0.5), None);
        assert_eq!(secs(1, 9.0), Some(72.0), "jitter input is clamped");
    }

    #[test]
    fn config_never_serializes_its_secret() {
        let cfg = WebhookConfig {
            secret: "whsec_shh".into(),
            ..Default::default()
        };
        assert!(!serde_json::to_string(&cfg).unwrap().contains("whsec_shh"));
    }

    #[test]
    fn stream_retry_delay_caps_at_five_minutes() {
        let secs = |failures: i32, unit: f64| stream_retry_delay(failures, unit).num_milliseconds();
        // 10 s doubling: 10, 20, 40, 80, 160, then the 5-minute cap, and it stays there.
        for (failures, want) in [
            (1, 10),
            (2, 20),
            (3, 40),
            (4, 80),
            (5, 160),
            (6, 300),
            (7, 300),
        ] {
            assert_eq!(secs(failures, 0.5), want * 1000, "{failures}");
        }
        for failures in [8, 30, 1_000, i32::MAX] {
            assert_eq!(secs(failures, 0.5), 300_000, "{failures}");
        }
        // Zero or negative counts are the first failure, never a panic or a zero delay.
        assert_eq!(secs(0, 0.5), 10_000);
        assert_eq!(secs(-3, 0.5), 10_000);
        // Jitter is +-20 % and the cap is hard: no sample is over 300 s.
        assert_eq!(secs(1, 0.0), 8_000);
        assert_eq!(secs(1, 1.0), 12_000);
        assert_eq!(secs(4, 0.0), 64_000);
        for failures in 1..40 {
            for unit in [0.0, 0.25, 0.5, 0.75, 1.0, 7.0, -1.0] {
                let d = secs(failures, unit);
                assert!((1..=300_000).contains(&d), "{failures} {unit} {d}");
            }
        }
        // The first five delays add up to about five minutes (10+20+40+80+160 = 310 s), so
        // `failing` after five failures means about five minutes of trying.
        assert_eq!(STREAM_FAILING_AFTER, 5);
        let total: i64 = (1..=5).map(|n| secs(n, 0.5)).sum();
        assert_eq!(total, 310_000);
    }
}
