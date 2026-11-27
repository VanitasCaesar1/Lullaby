use serde::{Deserialize, Serialize};

/// OpenID Connect Discovery Document
#[derive(Debug, Serialize)]
pub struct OpenIdConfiguration {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub jwks_uri: String,
    pub registration_endpoint: Option<String>,
    pub scopes_supported: Vec<String>,
    pub response_types_supported: Vec<String>,
    pub response_modes_supported: Vec<String>,
    pub grant_types_supported: Vec<String>,
    pub subject_types_supported: Vec<String>,
    pub id_token_signing_alg_values_supported: Vec<String>,
    pub token_endpoint_auth_methods_supported: Vec<String>,
    pub claims_supported: Vec<String>,
    /// The `amr` values tokens carry (`crate::amr`).
    pub amr_values_supported: Vec<String>,
    pub code_challenge_methods_supported: Vec<String>,
    pub introspection_endpoint: String,
    pub revocation_endpoint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_authorization_endpoint: Option<String>,
    pub pushed_authorization_request_endpoint: String,
    /// OpenID Connect RP-Initiated Logout 1.0.
    pub end_session_endpoint: String,
}

impl OpenIdConfiguration {
    pub fn new(issuer: &str) -> Self {
        Self {
            issuer: issuer.to_string(),
            authorization_endpoint: format!("{}/authorize", issuer),
            end_session_endpoint: format!("{}/oauth/end-session", issuer),
            token_endpoint: format!("{}/token", issuer),
            userinfo_endpoint: format!("{}/userinfo", issuer),
            jwks_uri: format!("{}/.well-known/jwks.json", issuer),
            registration_endpoint: None,
            scopes_supported: vec![
                "openid".to_string(),
                "profile".to_string(),
                "email".to_string(),
                "offline_access".to_string(),
            ],
            // Only the code flow exists; implicit and hybrid responses are refused
            // by `/authorize`, so they must not be advertised.
            response_types_supported: vec!["code".to_string()],
            response_modes_supported: vec!["query".to_string()],
            grant_types_supported: vec![
                "authorization_code".to_string(),
                "refresh_token".to_string(),
                "client_credentials".to_string(),
                "urn:ietf:params:oauth:grant-type:device_code".to_string(),
                "urn:ietf:params:oauth:grant-type:token-exchange".to_string(),
            ],
            subject_types_supported: vec!["public".to_string()],
            id_token_signing_alg_values_supported: vec!["RS256".to_string()],
            token_endpoint_auth_methods_supported: vec![
                "client_secret_basic".to_string(),
                "client_secret_post".to_string(),
                "none".to_string(),
            ],
            claims_supported: vec![
                "sub".to_string(),
                "iss".to_string(),
                "aud".to_string(),
                "exp".to_string(),
                "iat".to_string(),
                "auth_time".to_string(),
                "amr".to_string(),
                "acr".to_string(),
                "nonce".to_string(),
                "email".to_string(),
                "email_verified".to_string(),
                "name".to_string(),
                "picture".to_string(),
            ],
            amr_values_supported: [
                crate::amr::method::PASSWORD,
                "ldap",
                crate::amr::method::EMAIL_OTP,
                crate::amr::method::MAGIC_LINK,
                crate::amr::method::SMS,
                crate::amr::method::FEDERATED,
                crate::amr::method::TOTP,
                crate::amr::method::BACKUP,
                crate::amr::method::PASSKEY,
                crate::amr::method::USER_VERIFIED,
                crate::amr::MFA_MARKER,
            ]
            .map(String::from)
            .to_vec(),
            // `/authorize` and `/token` reject `plain`.
            code_challenge_methods_supported: vec!["S256".to_string()],
            introspection_endpoint: format!("{}/token/introspect", issuer),
            revocation_endpoint: format!("{}/token/revoke", issuer),
            device_authorization_endpoint: Some(format!("{}/device/code", issuer)),
            pushed_authorization_request_endpoint: format!("{}/par", issuer),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::OpenIdConfiguration;

    #[test]
    fn discovery_advertises_only_implemented_features() {
        let cfg = OpenIdConfiguration::new("https://auth.example.com");
        assert_eq!(cfg.response_types_supported, ["code"]);
        assert_eq!(cfg.response_modes_supported, ["query"]);
        assert_eq!(cfg.code_challenge_methods_supported, ["S256"]);
        assert_eq!(
            cfg.token_endpoint_auth_methods_supported,
            ["client_secret_basic", "client_secret_post", "none"]
        );
        assert!(cfg
            .grant_types_supported
            .iter()
            .any(|g| g == "urn:ietf:params:oauth:grant-type:token-exchange"));
        assert_eq!(
            cfg.pushed_authorization_request_endpoint,
            "https://auth.example.com/par"
        );
        // Dynamic registration is admin-only, so it is not a public endpoint.
        assert!(cfg.registration_endpoint.is_none());
    }
}

/// JWKS (JSON Web Key Set)
#[derive(Debug, Clone, Serialize)]
pub struct Jwks {
    pub keys: Vec<Jwk>,
}

/// JSON Web Key (RSA public key)
#[derive(Debug, Clone, Serialize)]
pub struct Jwk {
    pub kty: String,  // Key type: "RSA"
    pub use_: String, // Use: "sig"
    pub kid: String,  // Key ID
    pub alg: String,  // Algorithm: "RS256"
    pub n: String,    // RSA modulus (base64url)
    pub e: String,    // RSA exponent (base64url)
}

/// ID Token Claims (OIDC)
#[derive(Debug, Serialize, Deserialize)]
pub struct IdTokenClaims {
    // Required claims
    pub iss: String, // Issuer
    pub sub: String, // Subject (user ID)
    pub aud: String, // Audience (client_id)
    pub exp: i64,    // Expiration time
    pub iat: i64,    // Issued at

    // Optional claims
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<i64>, // Time of authentication (the session's sign-in, not "now")
    /// How the session was signed in.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub amr: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>, // Nonce from authorization request
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at_hash: Option<String>, // Access token hash
    /// The session the token was issued for (OpenID Connect Front-Channel Logout §3): what
    /// `/oauth/end-session` ends when the token comes back as `id_token_hint`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,

    // Profile claims
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub picture: Option<String>,

    // Email claims
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
}

/// UserInfo Response
#[derive(Debug, Serialize)]
pub struct UserInfoResponse {
    pub sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub picture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
}
