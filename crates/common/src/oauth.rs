use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Prefix of a machine app's client id (`m2m_<32 hex>`, Wave 4 item 3). Reserved: no
/// administrator-chosen or dynamically registered client may use it, so `/token` can branch on it
/// and an organization's app can never be a row of `oauth_clients`.
pub const MACHINE_APP_CLIENT_PREFIX: &str = "m2m_";

/// The audience of an organization M2M token, and so a reserved client id.
pub const ORG_M2M_AUDIENCE: &str = "treato-api";

/// True for a client id nobody may register: the machine-app prefix (any letter case) and the
/// M2M audience.
pub fn is_reserved_client_id(client_id: &str) -> bool {
    let lower = client_id.trim().to_ascii_lowercase();
    lower.starts_with(MACHINE_APP_CLIENT_PREFIX) || lower == ORG_M2M_AUDIENCE
}

/// OAuth 2.0 Client (registered application)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthClient {
    pub id: String,                  // client_id
    pub secret_hash: Option<String>, // client_secret (hashed), None for public clients
    pub name: String,                // Display name
    pub redirect_uris: Vec<String>,  // Allowed redirect URIs
    pub scopes: Vec<String>,         // Allowed scopes
    pub client_type: ClientType,     // Public or Confidential
    pub created_at: DateTime<Utc>,
    // Branding
    #[serde(default)]
    pub logo_url: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub privacy_policy_url: Option<String>,
    #[serde(default)]
    pub terms_url: Option<String>,
    // First-party apps skip consent screen
    #[serde(default)]
    pub first_party: bool,
    // Per-client CORS origins (for JS apps making direct API calls)
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    // Branding for login page theming
    #[serde(default)]
    pub primary_color: Option<String>,
    #[serde(default)]
    pub background_color: Option<String>,
    #[serde(default)]
    pub accent_color: Option<String>,
    #[serde(default)]
    pub custom_css_url: Option<String>,
    #[serde(default)]
    pub favicon_url: Option<String>,
    #[serde(default)]
    pub login_message: Option<String>,
    /// Maximum concurrent sessions per user for this client (default: 5)
    #[serde(default = "default_max_sessions")]
    pub max_sessions_per_user: i32,
    /// Require S256 PKCE for every authorization request.
    #[serde(default)]
    pub require_pkce: bool,
    /// Rotate the refresh token on every refresh (the spent one is recorded and a replay
    /// revokes its family). `false` keeps one refresh token for the session's life and only
    /// extends the session, for a client that holds its tokens server-side. Default: `true`.
    #[serde(default = "default_rotate_refresh_tokens")]
    pub rotate_refresh_tokens: bool,
    /// Sessions this client creates are native-class (an app installed on the person's own
    /// device): `SessionLifetime::native()` instead of `SessionLifetime::web()`. Recorded on each
    /// session when it is created (`sessions.native`). Default: `false`.
    #[serde(default)]
    pub native: bool,
    #[serde(default)]
    pub access_token_ttl_secs: Option<i32>,
    #[serde(default)]
    pub refresh_inactivity_ttl_secs: Option<i32>,
    #[serde(default)]
    pub refresh_absolute_ttl_secs: Option<i32>,
}

/// The per-user session cap of a client that sets none, and of a session bucket that is not a
/// client id.
pub const DEFAULT_MAX_SESSIONS_PER_USER: i32 = 5;

fn default_max_sessions() -> i32 {
    DEFAULT_MAX_SESSIONS_PER_USER
}

fn default_rotate_refresh_tokens() -> bool {
    true
}

/// User consent — tracks which scopes a user granted to which client
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserConsent {
    pub user_id: uuid::Uuid,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub granted_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientType {
    Public,       // Native apps, SPAs (no secret)
    Confidential, // Server-side apps (has secret)
}

impl OAuthClient {
    pub fn new(id: String, name: String, redirect_uris: Vec<String>, scopes: Vec<String>) -> Self {
        Self {
            id,
            secret_hash: None,
            name,
            redirect_uris,
            scopes,
            client_type: ClientType::Public,
            created_at: Utc::now(),
            logo_url: None,
            description: None,
            privacy_policy_url: None,
            terms_url: None,
            first_party: false,
            allowed_origins: Vec::new(),
            primary_color: None,
            background_color: None,
            accent_color: None,
            custom_css_url: None,
            favicon_url: None,
            login_message: None,
            max_sessions_per_user: DEFAULT_MAX_SESSIONS_PER_USER,
            require_pkce: false,
            rotate_refresh_tokens: true,
            native: false,
            access_token_ttl_secs: None,
            refresh_inactivity_ttl_secs: None,
            refresh_absolute_ttl_secs: None,
        }
    }

    pub fn as_first_party(mut self) -> Self {
        self.first_party = true;
        self
    }

    /// Sessions of this client are native-class (see [`Self::native`]).
    pub fn as_native(mut self) -> Self {
        self.native = true;
        self
    }

    /// Keep one refresh token for a session's life instead of rotating it on every refresh.
    pub fn without_refresh_rotation(mut self) -> Self {
        self.rotate_refresh_tokens = false;
        self
    }

    /// At most `max` live sessions per person for this client; the oldest is ended to make room.
    pub fn with_max_sessions(mut self, max: i32) -> Self {
        self.max_sessions_per_user = max;
        self
    }

    pub fn with_secret(mut self, secret_hash: String) -> Self {
        self.secret_hash = Some(secret_hash);
        self.client_type = ClientType::Confidential;
        self
    }

    pub fn with_origins(mut self, origins: Vec<String>) -> Self {
        self.allowed_origins = origins;
        self
    }

    pub fn with_token_policy(
        mut self,
        access_ttl_secs: i32,
        refresh_inactivity_ttl_secs: i32,
        refresh_absolute_ttl_secs: i32,
    ) -> Self {
        self.require_pkce = true;
        self.rotate_refresh_tokens = true;
        self.access_token_ttl_secs = Some(access_ttl_secs);
        self.refresh_inactivity_ttl_secs = Some(refresh_inactivity_ttl_secs);
        self.refresh_absolute_ttl_secs = Some(refresh_absolute_ttl_secs);
        self
    }

    pub fn is_redirect_uri_valid(&self, uri: &str) -> bool {
        self.redirect_uris.iter().any(|allowed| allowed == uri)
    }

    pub fn are_scopes_valid(&self, requested: &[String]) -> bool {
        requested.iter().all(|s| self.scopes.contains(s))
    }
}

/// Authorization Code (short-lived, exchanged for tokens)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizationCode {
    /// The code the client redeems. The store hashes it (migration 104); a value read back
    /// carries the code the caller presented, never the hash.
    pub code: String,
    pub client_id: String,
    pub user_id: uuid::Uuid,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub code_challenge: Option<String>,        // PKCE
    pub code_challenge_method: Option<String>, // "S256" or "plain"
    pub nonce: Option<String>,                 // OIDC nonce
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub used: bool,
    #[serde(default)]
    pub authentication_method: Option<String>,
    #[serde(default)]
    pub assurance_level: Option<String>,
    #[serde(default)]
    pub security_transaction_id: Option<String>,
    /// The assurance of the session the code was minted for (`SessionAssurance`): the session
    /// `/token` creates from the code copies it.
    #[serde(default)]
    pub amr: Vec<String>,
    #[serde(default)]
    pub acr: Option<String>,
    #[serde(default)]
    pub auth_time: Option<DateTime<Utc>>,
    /// The organization the minting session is bound to (enterprise SSO design §A.5).
    #[serde(default)]
    pub sso_org_id: Option<uuid::Uuid>,
}

/// How recent a strong sign-in must be for a code to be marked `strong` (Treato Health's
/// `strong_until` window).
pub const STRONG_ASSURANCE_FRESHNESS_SECS: i64 = 300;

impl AuthorizationCode {
    pub fn is_expired(&self) -> bool {
        Utc::now() > self.expires_at
    }

    /// Carry the assurance and binding of the session the code is minted for. The older
    /// fields are derived for their readers: `authentication_method` is the first method,
    /// `assurance_level` is `strong` only for a [`crate::ACR_STRONG`] sign-in at most
    /// [`STRONG_ASSURANCE_FRESHNESS_SECS`] old at `now`, else `baseline`.
    pub fn with_session_assurance(
        mut self,
        assurance: &crate::SessionAssurance,
        sso_org_id: Option<uuid::Uuid>,
        now: DateTime<Utc>,
    ) -> Self {
        let fresh = assurance.auth_time.is_some_and(|t| {
            t <= now + chrono::Duration::seconds(5)
                && now - t <= chrono::Duration::seconds(STRONG_ASSURANCE_FRESHNESS_SECS)
        });
        let strong = assurance.acr.as_deref() == Some(crate::ACR_STRONG) && fresh;
        self.authentication_method = assurance.amr.first().cloned();
        self.assurance_level = Some(if strong { "strong" } else { "baseline" }.to_string());
        self.amr = assurance.amr.clone();
        self.acr = assurance.acr.clone();
        self.auth_time = assurance.auth_time;
        self.sso_org_id = sso_org_id;
        self
    }

    /// The assurance this code carries, for the session `/token` creates from it.
    pub fn session_assurance(&self) -> crate::SessionAssurance {
        crate::SessionAssurance {
            amr: self.amr.clone(),
            acr: self.acr.clone(),
            auth_time: self.auth_time,
        }
    }
}

/// Token metadata for introspection
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenInfo {
    pub token_hash: String,
    pub token_type: TokenType,
    pub client_id: String,
    pub user_id: uuid::Uuid,
    pub scopes: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenType {
    Access,
    Refresh,
}

impl TokenInfo {
    pub fn is_active(&self) -> bool {
        !self.revoked && Utc::now() < self.expires_at
    }
}

/// Device Authorization Grant (RFC 8628)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceCode {
    /// The code the device polls with. Stored as its SHA-256 hash (migration 104): a value built
    /// to be stored holds the raw code, a value read from the store holds the hash.
    pub device_code: String,
    pub user_code: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub interval: u64, // polling interval in seconds
    pub status: DeviceCodeStatus,
    pub user_id: Option<uuid::Uuid>, // set when user authorizes
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceCodeStatus {
    Pending,
    Authorized,
    Denied,
    Expired,
}

impl DeviceCode {
    pub fn is_expired(&self) -> bool {
        Utc::now() > self.expires_at
    }
}

/// Standard OAuth 2.0 scopes
pub mod scopes {
    pub const OPENID: &str = "openid";
    pub const PROFILE: &str = "profile";
    pub const EMAIL: &str = "email";
    pub const OFFLINE_ACCESS: &str = "offline_access"; // For refresh tokens
}

#[cfg(test)]
mod assurance_tests {
    use chrono::{Duration, Utc};

    use super::AuthorizationCode;
    use crate::SessionAssurance;

    fn code() -> AuthorizationCode {
        let now = Utc::now();
        AuthorizationCode {
            code: "c".into(),
            client_id: "app".into(),
            user_id: uuid::Uuid::new_v4(),
            redirect_uri: "https://app.example.invalid/cb".into(),
            scopes: vec!["openid".into()],
            code_challenge: None,
            code_challenge_method: None,
            nonce: None,
            created_at: now,
            expires_at: now + Duration::minutes(5),
            used: false,
            authentication_method: None,
            assurance_level: None,
            security_transaction_id: None,
            amr: Vec::new(),
            acr: None,
            auth_time: None,
            sso_org_id: None,
        }
    }

    #[test]
    fn a_code_carries_the_session_assurance_and_derives_the_old_fields() {
        let now = Utc::now();
        let org = uuid::Uuid::new_v4();
        let assurance = SessionAssurance::verified(
            Some(&["password".to_string(), "totp".to_string()]),
            now - Duration::hours(3),
        );
        let c = code().with_session_assurance(&assurance, Some(org), now);
        assert_eq!(c.amr, vec!["password", "totp", "mfa"]);
        assert_eq!(c.acr.as_deref(), Some(crate::ACR_MFA));
        assert_eq!(c.auth_time, assurance.auth_time);
        assert_eq!(c.sso_org_id, Some(org));
        assert_eq!(c.authentication_method.as_deref(), Some("password"));
        assert_eq!(c.assurance_level.as_deref(), Some("baseline"));
        assert_eq!(c.session_assurance(), assurance);
    }

    #[test]
    fn strong_needs_a_fresh_strong_sign_in() {
        let now = Utc::now();
        let strong = |age: Duration| SessionAssurance {
            amr: vec!["passkey".into()],
            acr: Some(crate::ACR_STRONG.into()),
            auth_time: Some(now - age),
        };
        let level = |a: &SessionAssurance| {
            code()
                .with_session_assurance(a, None, now)
                .assurance_level
                .unwrap()
        };
        assert_eq!(level(&strong(Duration::seconds(30))), "strong");
        assert_eq!(level(&strong(Duration::minutes(6))), "baseline", "stale");
        let mut no_time = strong(Duration::zero());
        no_time.auth_time = None;
        assert_eq!(level(&no_time), "baseline", "no auth_time");
        assert_eq!(level(&strong(-Duration::hours(1))), "baseline", "future");
        let mut mfa = strong(Duration::zero());
        mfa.acr = Some(crate::ACR_MFA.into());
        assert_eq!(level(&mfa), "baseline", "mfa is not strong");
    }

    #[test]
    fn a_sign_in_with_no_verified_method_records_nothing() {
        assert_eq!(
            SessionAssurance::verified(None, Utc::now()),
            SessionAssurance::default()
        );
        let one = SessionAssurance::verified(Some(&["passkey".to_string()]), Utc::now());
        assert_eq!(one.amr, vec!["passkey"]);
        assert_eq!(one.acr, None, "one factor class is not mfa");
    }

    #[test]
    fn machine_app_ids_and_the_m2m_audience_are_reserved() {
        for id in ["m2m_abc", "M2M_ABC", " m2m_x", "treato-api", "Treato-API"] {
            assert!(crate::oauth::is_reserved_client_id(id), "{id}");
        }
        for id in [
            "treato-mobile",
            "treato-backend",
            "dyn_m2m_x",
            "m2m",
            "treato-apis",
            "",
        ] {
            assert!(!crate::oauth::is_reserved_client_id(id), "{id}");
        }
    }
}
