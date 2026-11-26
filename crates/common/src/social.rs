//! Social login (Google + Sign in with Apple) shared types.
//!
//! A [`SocialAccount`] links a Lullaby `User` to an external provider identity,
//! keyed on the provider's stable `sub` claim (`provider_user_id`). The email is
//! cached but is **not** the link key — it can change or be an Apple
//! Hide-My-Email relay address.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// External identity provider supported for social login.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SocialProvider {
    Google,
    Apple,
}

impl SocialProvider {
    /// The lowercase wire/DB representation.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            SocialProvider::Google => "google",
            SocialProvider::Apple => "apple",
        }
    }

    /// The provider's OpenID issuer, the URL its discovery document and signing keys are
    /// found under. Google's tokens may also carry the scheme-less `accounts.google.com`; a
    /// token with that form is refused (the OpenID library cannot read it, and the issuer of
    /// the discovery document is the only one accepted).
    #[must_use]
    pub fn issuer(&self) -> &'static str {
        match self {
            SocialProvider::Google => "https://accounts.google.com",
            SocialProvider::Apple => "https://appleid.apple.com",
        }
    }
}

impl std::str::FromStr for SocialProvider {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_lowercase().as_str() {
            "google" => Ok(SocialProvider::Google),
            "apple" => Ok(SocialProvider::Apple),
            _ => Err(()),
        }
    }
}

impl std::fmt::Display for SocialProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A link between a Lullaby user and an external provider identity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocialAccount {
    pub id: Uuid,
    pub user_id: Uuid,
    pub provider: SocialProvider,
    /// The provider's stable subject (`sub`) claim — the link key.
    pub provider_user_id: String,
    pub email: Option<String>,
    pub name: Option<String>,
    pub avatar_url: Option<String>,
    pub raw_claims: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Short-lived CSRF/state record for the web redirect flow (Phase C).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocialLoginState {
    pub id: String,
    pub provider: SocialProvider,
    pub oauth_params: serde_json::Value,
    pub nonce: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}
