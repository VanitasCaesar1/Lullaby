use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::verification::{ConsoleRole, UserRole};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: Uuid,
    pub email: String,
    pub email_verified: bool,
    pub phone: Option<String>,
    pub phone_verified: bool,
    pub password_hash: String,
    pub name: Option<String>,
    pub avatar_url: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub last_login: Option<DateTime<Utc>>,
    pub failed_login_attempts: u32,
    pub locked_until: Option<DateTime<Utc>>,
    pub status: UserStatus,
    pub role: UserRole,
    // 2FA fields
    pub totp_secret: Option<String>,
    pub totp_enabled: bool,
    pub backup_codes: Vec<String>, // Hashed backup codes
    pub webauthn_credentials: Vec<WebAuthnCredential>,
    /// Previous password hashes for history check (most recent first)
    #[serde(default)]
    pub password_history: Vec<String>,
    /// When the password was last changed
    #[serde(default)]
    pub password_changed_at: Option<DateTime<Utc>>,
    /// When the user accepted the terms of service
    #[serde(default)]
    pub accepted_terms_at: Option<DateTime<Utc>>,
    /// When the user accepted the privacy policy
    #[serde(default)]
    pub accepted_privacy_at: Option<DateTime<Utc>>,
    /// Recovery email (separate from primary email)
    #[serde(default)]
    pub recovery_email: Option<String>,
    /// Whether recovery email is verified
    #[serde(default)]
    pub recovery_email_verified: bool,
    /// Security alert preferences
    #[serde(default)]
    pub security_alerts: SecurityAlerts,
    /// Whether the user must reset their password on next login
    #[serde(default)]
    pub must_reset_password: bool,
    /// Under 18 (DPDP Act s.9): consent needs a guardian. Set by staff, never by the user.
    #[serde(default)]
    pub is_minor: bool,
    /// The parent or guardian account that consents for a minor.
    #[serde(default)]
    pub guardian_user_id: Option<Uuid>,
    /// True while an inactivity erasure job is open for this account (migration 034). Written
    /// only by the erasure store; the auth middleware reads it to cancel the job on activity.
    #[serde(default)]
    pub erasure_pending: bool,
    /// Set when a clinic's desk created the row as a placeholder (migration 110):
    /// `{"clinic_id", "client_id", "at", "given_name"}`. Written only by the placeholder store.
    #[serde(default)]
    pub registered_by: Option<serde_json::Value>,
    /// The number a clinic registered for an unclaimed placeholder. Never a sign-in identifier:
    /// no lookup by phone reads it except the placeholder store's own.
    #[serde(default)]
    pub placeholder_phone: Option<String>,
    /// When a person proved the number and answered "Yes" (the placeholder was claimed).
    #[serde(default)]
    pub claimed_at: Option<DateTime<Utc>>,
    /// When the placeholder lost its number to a "No" or to a verified owner.
    #[serde(default)]
    pub phone_disputed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebAuthnCredential {
    pub id: String,
    pub name: String,
    pub credential_data: String, // Serialized Passkey
    pub created_at: DateTime<Utc>,
    pub last_used: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UserStatus {
    Active,
    Suspended,
    Deleted,
    /// The donor of a completed account merge: its sign-in methods now belong to the survivor, so
    /// it can sign in no more, whatever it still holds (a passkey, a password, an old token).
    Merged,
}

impl UserStatus {
    /// An account that is gone for good: erased (`Deleted`) or absorbed by a merge (`Merged`).
    /// Every sign-in and token path refuses it, as it does a suspended one, but with no way back.
    pub fn is_retired(self) -> bool {
        matches!(self, Self::Deleted | Self::Merged)
    }
}

/// Security alert preferences
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAlerts {
    /// Alert on new device login
    pub new_device_login: bool,
    /// Alert on password change
    pub password_changed: bool,
    /// Alert on 2FA changes
    pub two_factor_changed: bool,
    /// Alert on new app authorization
    pub new_app_authorized: bool,
}

impl Default for SecurityAlerts {
    fn default() -> Self {
        Self {
            new_device_login: true,
            password_changed: true,
            two_factor_changed: true,
            new_app_authorized: true,
        }
    }
}

impl User {
    /// Create user with email and password
    pub fn new(email: String, password_hash: String) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(),
            email,
            email_verified: false,
            phone: None,
            phone_verified: false,
            password_hash,
            name: None,
            avatar_url: None,
            created_at: now,
            updated_at: now,
            last_login: None,
            failed_login_attempts: 0,
            locked_until: None,
            status: UserStatus::Active,
            role: UserRole::User,
            totp_secret: None,
            totp_enabled: false,
            backup_codes: Vec::new(),
            webauthn_credentials: Vec::new(),
            password_history: Vec::new(),
            password_changed_at: Some(now),
            accepted_terms_at: None,
            accepted_privacy_at: None,
            recovery_email: None,
            recovery_email_verified: false,
            security_alerts: SecurityAlerts::default(),
            must_reset_password: false,
            is_minor: false,
            guardian_user_id: None,
            erasure_pending: false,
            registered_by: None,
            placeholder_phone: None,
            claimed_at: None,
            phone_disputed_at: None,
        }
    }

    /// Create user with phone number (generates placeholder email, no password required for OTP login)
    pub fn new_with_phone(phone: String) -> Self {
        let now = Utc::now();
        let placeholder_email = format!("phone_{}@treato.local", phone.replace("+", ""));
        Self {
            id: Uuid::new_v4(),
            email: placeholder_email,
            email_verified: false,
            phone: Some(phone),
            phone_verified: true,         // Verified via OTP
            password_hash: String::new(), // Empty - OTP only
            name: None,
            avatar_url: None,
            created_at: now,
            updated_at: now,
            last_login: None,
            failed_login_attempts: 0,
            locked_until: None,
            status: UserStatus::Active,
            role: UserRole::User,
            totp_secret: None,
            totp_enabled: false,
            backup_codes: Vec::new(),
            webauthn_credentials: Vec::new(),
            password_history: Vec::new(),
            password_changed_at: None,
            accepted_terms_at: None,
            accepted_privacy_at: None,
            recovery_email: None,
            recovery_email_verified: false,
            security_alerts: SecurityAlerts::default(),
            must_reset_password: false,
            is_minor: false,
            guardian_user_id: None,
            erasure_pending: false,
            registered_by: None,
            placeholder_phone: None,
            claimed_at: None,
            phone_disputed_at: None,
        }
    }

    /// The address an access token may assert for this account: its email once verified, else
    /// nothing. A token never names an address nobody proved: a gateway that grants anything by
    /// email (an admin list, an invitation) would otherwise hand it to whoever typed the address
    /// first.
    pub fn token_email(&self) -> &str {
        if self.email_verified {
            &self.email
        } else {
            ""
        }
    }

    /// Whether a clinic's desk created this row as a placeholder (migration 110), claimed or not.
    pub fn is_placeholder(&self) -> bool {
        self.registered_by.is_some()
    }

    /// A placeholder nobody has claimed yet: its contact details are the clinic's, not a
    /// person's, so they are not edited by hand (console) and nobody signs in to it.
    pub fn is_unclaimed_placeholder(&self) -> bool {
        self.registered_by.is_some() && self.claimed_at.is_none()
    }

    /// Check if user has a password set (required for password login)
    pub fn has_password(&self) -> bool {
        !self.password_hash.is_empty()
    }

    /// Check if this is a phone-only user (no real email)
    pub fn is_phone_only(&self) -> bool {
        self.email.ends_with("@treato.local")
    }

    /// Get primary identifier (phone if phone-only, else email)
    pub fn primary_identifier(&self) -> &str {
        if self.is_phone_only() {
            self.phone.as_deref().unwrap_or(&self.email)
        } else {
            &self.email
        }
    }

    pub fn is_locked(&self) -> bool {
        if let Some(locked_until) = self.locked_until {
            Utc::now() < locked_until
        } else {
            false
        }
    }

    pub fn has_2fa_enabled(&self) -> bool {
        self.totp_enabled || !self.webauthn_credentials.is_empty()
    }

    pub fn has_totp(&self) -> bool {
        self.totp_enabled && self.totp_secret.is_some()
    }

    pub fn has_passkeys(&self) -> bool {
        !self.webauthn_credentials.is_empty()
    }

    /// The account's role in the Treato ID console, or `None` for an ordinary user.
    ///
    /// Every console check names the minimum it needs (`user.console_role() >=
    /// Some(ConsoleRole::Admin)`), so a new level cannot widen an old check by accident.
    pub fn console_role(&self) -> Option<ConsoleRole> {
        match self.role {
            UserRole::User => None,
            UserRole::ReadOnly => Some(ConsoleRole::ReadOnly),
            UserRole::Support => Some(ConsoleRole::Support),
            UserRole::Admin => Some(ConsoleRole::Admin),
            UserRole::SuperAdmin => Some(ConsoleRole::Owner),
        }
    }
}
