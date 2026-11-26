//! Email verification and password reset token types

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Email verification token
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailVerificationToken {
    pub token: String,
    pub user_id: Uuid,
    pub email: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub used: bool,
}

impl EmailVerificationToken {
    pub fn new(user_id: Uuid, email: &str) -> Self {
        let now = Utc::now();
        Self {
            token: generate_secure_token(),
            user_id,
            email: email.to_string(),
            created_at: now,
            expires_at: now + Duration::hours(24), // 24 hour expiry
            used: false,
        }
    }

    pub fn is_valid(&self) -> bool {
        !self.used && Utc::now() < self.expires_at
    }
}

/// Password reset token
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordResetToken {
    pub token: String,
    pub user_id: Uuid,
    pub email: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub used: bool,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

impl PasswordResetToken {
    pub fn new(user_id: Uuid, email: &str) -> Self {
        let now = Utc::now();
        Self {
            token: generate_secure_token(),
            user_id,
            email: email.to_string(),
            created_at: now,
            expires_at: now + Duration::hours(1), // 1 hour expiry for security
            used: false,
            ip_address: None,
            user_agent: None,
        }
    }

    pub fn with_request_info(mut self, ip: &str, ua: &str) -> Self {
        self.ip_address = Some(ip.to_string());
        self.user_agent = Some(ua.to_string());
        self
    }

    pub fn is_valid(&self) -> bool {
        !self.used && Utc::now() < self.expires_at
    }
}

/// Generate a cryptographically secure random token
fn generate_secure_token() -> String {
    use rand::rngs::OsRng;
    use rand::Rng;
    let bytes: [u8; 32] = OsRng.gen();
    base64_url_encode(&bytes)
}

/// URL-safe base64 encoding
fn base64_url_encode(data: &[u8]) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    URL_SAFE_NO_PAD.encode(data)
}

/// A role in the Treato ID console, ordered by power (`ReadOnly < Support < Admin < Owner`; the
/// derived order is the declaration order). The stored strings are `read_only`, `support`,
/// `admin` and `super_admin`; the console role is `users.role`, never `user_global_roles`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConsoleRole {
    ReadOnly,
    Support,
    Admin,
    Owner,
}

/// Admin user role
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum UserRole {
    #[default]
    User,
    /// Console role `read_only`: aggregates and configuration, no person-level data.
    ReadOnly,
    /// Console role `support` (labelled "Console support"; not the backendgo platform role).
    Support,
    Admin,
    /// The console Owner. Stored as `super_admin`.
    SuperAdmin,
}

impl UserRole {
    /// The string the profile, the console's user views and the role-change response carry:
    /// `user`, `read_only`, `support`, `admin`, and `superadmin` for the Owner (the form the
    /// profile and the web's `normalizeRole` have always used).
    pub const fn wire(self) -> &'static str {
        match self {
            UserRole::User => "user",
            UserRole::ReadOnly => "read_only",
            UserRole::Support => "support",
            UserRole::Admin => "admin",
            UserRole::SuperAdmin => "superadmin",
        }
    }

    /// The role a wire string names, case-insensitively: `user`, `read_only`, `support`,
    /// `admin`, and `owner`, `super_admin` or `superadmin` for the Owner. Nothing else.
    pub fn parse_wire(s: &str) -> Option<UserRole> {
        match s.to_ascii_lowercase().as_str() {
            "user" => Some(UserRole::User),
            "read_only" => Some(UserRole::ReadOnly),
            "support" => Some(UserRole::Support),
            "admin" => Some(UserRole::Admin),
            "owner" | "super_admin" | "superadmin" => Some(UserRole::SuperAdmin),
            _ => None,
        }
    }
}

#[cfg(test)]
mod console_role_tests {
    use super::*;
    use crate::user::User;

    fn role_of(role: UserRole) -> Option<ConsoleRole> {
        let mut u = User::new("a@example.invalid".to_string(), String::new());
        u.role = role;
        u.console_role()
    }

    #[test]
    fn console_role_orders_read_only_support_admin_owner() {
        assert!(ConsoleRole::ReadOnly < ConsoleRole::Support);
        assert!(ConsoleRole::Support < ConsoleRole::Admin);
        assert!(ConsoleRole::Admin < ConsoleRole::Owner);
        assert_eq!(role_of(UserRole::User), None);
        assert_eq!(role_of(UserRole::ReadOnly), Some(ConsoleRole::ReadOnly));
        assert_eq!(role_of(UserRole::Support), Some(ConsoleRole::Support));
        assert_eq!(role_of(UserRole::Admin), Some(ConsoleRole::Admin));
        assert_eq!(role_of(UserRole::SuperAdmin), Some(ConsoleRole::Owner));
        // No console role sorts below "no console role" and every one sorts above it, so a
        // `>= Some(minimum)` check never admits an ordinary user.
        for role in [UserRole::ReadOnly, UserRole::Support] {
            assert!(role_of(role) > None);
            assert!(role_of(role) < Some(ConsoleRole::Admin));
        }
    }

    #[test]
    fn parse_wire_accepts_owner_super_admin_and_superadmin_and_refuses_the_rest() {
        for (s, want) in [
            ("user", UserRole::User),
            ("read_only", UserRole::ReadOnly),
            ("support", UserRole::Support),
            ("admin", UserRole::Admin),
            ("owner", UserRole::SuperAdmin),
            ("super_admin", UserRole::SuperAdmin),
            ("superadmin", UserRole::SuperAdmin),
            ("SuperAdmin", UserRole::SuperAdmin),
            ("READ_ONLY", UserRole::ReadOnly),
        ] {
            assert_eq!(UserRole::parse_wire(s), Some(want), "{s}");
        }
        for s in [
            "",
            " admin",
            "admin ",
            "readonly",
            "read-only",
            "root",
            "super admin",
            "platform",
            "support_admin",
            "compliance_officer",
        ] {
            assert_eq!(UserRole::parse_wire(s), None, "{s:?}");
        }
        // Every role's own wire string parses back to itself.
        for role in [
            UserRole::User,
            UserRole::ReadOnly,
            UserRole::Support,
            UserRole::Admin,
            UserRole::SuperAdmin,
        ] {
            assert_eq!(UserRole::parse_wire(role.wire()), Some(role));
        }
        assert_eq!(UserRole::SuperAdmin.wire(), "superadmin");
    }
}
