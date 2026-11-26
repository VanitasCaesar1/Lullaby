//! WebAuthn/Passkey authentication service

use base64::Engine;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use thiserror::Error;
use treato_common::config::WebauthnConfig;
use uuid::Uuid;
use webauthn_rs::prelude::*;

#[derive(Debug, Error)]
pub enum WebAuthnError {
    #[error("WebAuthn error: {0}")]
    WebAuthn(#[from] WebauthnError),
    #[error("Invalid configuration: {0}")]
    Config(String),
    #[error("Serialization error: {0}")]
    Serialization(String),
    #[error("Passkey assertion lacked user verification")]
    UserVerificationRequired,
    #[error("Passkey challenge expired")]
    ChallengeExpired,
    #[error("Credential not found")]
    CredentialNotFound,
}

/// Challenge lifetime for registration and authentication ceremonies.
const CHALLENGE_TTL_SECS: i64 = 300;

/// Stored passkey credential
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredPasskey {
    pub id: String,
    pub name: String,
    pub credential: Passkey,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

/// Registration state (stored temporarily during registration flow)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistrationState {
    pub state: PasskeyRegistration,
    pub user_id: String,
    pub expires_at: i64,
}

/// Authentication state (stored temporarily during auth flow)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticationState {
    pub state: PasskeyAuthentication,
    pub user_id: String,
    pub expires_at: i64,
}

/// Discoverable (username-less) authentication state. There is no user yet: the
/// authenticator names the user in its response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoverableState {
    pub state: DiscoverableAuthentication,
    pub expires_at: i64,
}

/// Result of a verified passkey assertion.
#[derive(Debug, Clone)]
pub struct AuthenticationOutcome {
    /// `StoredPasskey::id` of the credential that signed.
    pub passkey_id: String,
    pub user_verified: bool,
    /// True when the counter or backup flags changed and the credential must be re-saved.
    pub needs_update: bool,
    /// The credential with the new counter and backup state applied; `Some` only when
    /// `needs_update` is true.
    pub updated_credential: Option<Passkey>,
}

/// WebAuthn service for passkey registration and authentication
pub struct WebAuthnService {
    webauthn: Arc<Webauthn>,
    rp_id: String,
    require_user_verification: bool,
    origin_count: usize,
    android_origin_count: usize,
}

/// Convert an Android signing-certificate SHA-256 fingerprint (colon-separated hex, as printed by
/// `keytool -list -v`) to the origin Android native WebAuthn reports:
/// `android:apk-key-hash:<base64url, no padding>`.
pub fn android_origin_from_fingerprint(fingerprint: &str) -> Result<String, WebAuthnError> {
    let hex_digits: String = fingerprint
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect();
    let bytes = hex::decode(&hex_digits)
        .map_err(|_| WebAuthnError::Config("Invalid Android key hash: not hex".to_string()))?;
    if bytes.len() != 32 {
        return Err(WebAuthnError::Config(
            "Invalid Android key hash: expected a SHA-256 fingerprint (32 bytes)".to_string(),
        ));
    }
    Ok(format!(
        "android:apk-key-hash:{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    ))
}

fn parse_origin(origin: &str) -> Result<url::Url, WebAuthnError> {
    url::Url::parse(origin).map_err(|e| WebAuthnError::Config(format!("Invalid origin URL: {}", e)))
}

fn expiry() -> i64 {
    chrono::Utc::now().timestamp() + CHALLENGE_TTL_SECS
}

fn ensure_not_expired(expires_at: i64) -> Result<(), WebAuthnError> {
    if chrono::Utc::now().timestamp() > expires_at {
        return Err(WebAuthnError::ChallengeExpired);
    }
    Ok(())
}

fn ensure_user_verified(required: bool, verified: bool) -> Result<(), WebAuthnError> {
    if required && !verified {
        return Err(WebAuthnError::UserVerificationRequired);
    }
    Ok(())
}

impl WebAuthnService {
    /// Create a new single-origin WebAuthn service (tests and local use).
    pub fn new(rp_id: &str, rp_origin: &str, rp_name: &str) -> Result<Self, WebAuthnError> {
        let rp_origin = parse_origin(rp_origin)?;

        let builder = WebauthnBuilder::new(rp_id, &rp_origin)
            .map_err(|e| WebAuthnError::Config(format!("Failed to create builder: {}", e)))?
            .rp_name(rp_name);

        let webauthn = builder
            .build()
            .map_err(|e| WebAuthnError::Config(format!("Failed to build WebAuthn: {}", e)))?;

        Ok(Self {
            webauthn: Arc::new(webauthn),
            rp_id: rp_id.to_string(),
            require_user_verification: true,
            origin_count: 1,
            android_origin_count: 0,
        })
    }

    /// Build the service from configuration: the first origin is the primary one, the rest and
    /// the Android key-hash origins are appended.
    pub fn from_config(config: &WebauthnConfig) -> Result<Self, WebAuthnError> {
        let mut origins = config.origins.iter().map(|o| parse_origin(o.trim()));
        let primary = origins
            .next()
            .ok_or_else(|| WebAuthnError::Config("No WebAuthn origin configured".to_string()))??;

        let mut builder = WebauthnBuilder::new(&config.rp_id, &primary)
            .map_err(|e| WebAuthnError::Config(format!("Failed to create builder: {}", e)))?
            .rp_name(
                config
                    .rp_name
                    .as_deref()
                    .unwrap_or(treato_common::branding::DEFAULT_PRODUCT_NAME),
            )
            .allow_subdomains(config.allow_subdomains);

        let mut origin_count = 1;
        for origin in origins {
            builder = builder.append_allowed_origin(&origin?);
            origin_count += 1;
        }

        let mut android_origin_count = 0;
        for fingerprint in &config.android_apk_key_hashes {
            let origin = parse_origin(&android_origin_from_fingerprint(fingerprint)?)?;
            builder = builder.append_allowed_origin(&origin);
            android_origin_count += 1;
        }

        let webauthn = builder
            .build()
            .map_err(|e| WebAuthnError::Config(format!("Failed to build WebAuthn: {}", e)))?;

        Ok(Self {
            webauthn: Arc::new(webauthn),
            rp_id: config.rp_id.clone(),
            require_user_verification: config.require_user_verification,
            origin_count,
            android_origin_count,
        })
    }

    /// Start passkey registration for a user
    pub fn start_registration(
        &self,
        user_id: &str,
        username: &str,
        display_name: &str,
        existing_credentials: &[StoredPasskey],
    ) -> Result<(CreationChallengeResponse, RegistrationState), WebAuthnError> {
        let user_uuid = Uuid::parse_str(user_id)
            .unwrap_or_else(|_| Uuid::new_v5(&Uuid::NAMESPACE_OID, user_id.as_bytes()));

        // Exclude existing credentials to prevent re-registration
        let exclude: Vec<CredentialID> = existing_credentials
            .iter()
            .map(|p| p.credential.cred_id().clone())
            .collect();

        let (mut ccr, reg_state) = self.webauthn.start_passkey_registration(
            user_uuid,
            username,
            display_name,
            Some(exclude),
        )?;

        // Ask for a discoverable (resident) credential when the authenticator can make one, so
        // username-less login works. `preferred` rather than `required`: security keys without
        // resident-key storage can still enrol. User verification is left as webauthn-rs set it.
        let selection = ccr
            .public_key
            .authenticator_selection
            .get_or_insert_with(Default::default);
        // `ResidentKeyRequirement` is not re-exported by webauthn-rs and this crate does not
        // depend on webauthn-rs-proto directly, so build the value from its wire form.
        selection.resident_key = serde_json::from_value(serde_json::json!("preferred"))
            .map_err(|e| WebAuthnError::Serialization(e.to_string()))?;
        selection.require_resident_key = false;

        let state = RegistrationState {
            state: reg_state,
            user_id: user_id.to_string(),
            expires_at: expiry(),
        };

        Ok((ccr, state))
    }

    /// Complete passkey registration
    pub fn finish_registration(
        &self,
        reg_state: &RegistrationState,
        response: &RegisterPublicKeyCredential,
        passkey_name: &str,
    ) -> Result<StoredPasskey, WebAuthnError> {
        let passkey = self
            .webauthn
            .finish_passkey_registration(response, &reg_state.state)?;

        let stored = StoredPasskey {
            id: Uuid::new_v4().to_string(),
            name: passkey_name.to_string(),
            credential: passkey,
            created_at: chrono::Utc::now().timestamp(),
            last_used_at: None,
        };

        Ok(stored)
    }

    /// Start passkey authentication for a user
    pub fn start_authentication(
        &self,
        user_id: &str,
        credentials: &[StoredPasskey],
    ) -> Result<(RequestChallengeResponse, AuthenticationState), WebAuthnError> {
        if credentials.is_empty() {
            return Err(WebAuthnError::Config("No passkeys registered".to_string()));
        }

        let passkeys: Vec<Passkey> = credentials.iter().map(|p| p.credential.clone()).collect();

        let (rcr, auth_state) = self.webauthn.start_passkey_authentication(&passkeys)?;

        let state = AuthenticationState {
            state: auth_state,
            user_id: user_id.to_string(),
            expires_at: expiry(),
        };

        Ok((rcr, state))
    }

    /// Complete passkey authentication. Does not mutate `credentials`: persist
    /// `outcome.updated_credential` when present.
    pub fn finish_authentication(
        &self,
        auth_state: &AuthenticationState,
        response: &PublicKeyCredential,
        credentials: &[StoredPasskey],
    ) -> Result<AuthenticationOutcome, WebAuthnError> {
        ensure_not_expired(auth_state.expires_at)?;
        let result = self
            .webauthn
            .finish_passkey_authentication(response, &auth_state.state)?;
        self.outcome(&result, credentials)
    }

    /// Start a username-less login. The client calls `navigator.credentials.get` with an empty
    /// allow list and the authenticator picks a discoverable credential.
    pub fn start_discoverable_authentication(
        &self,
    ) -> Result<(RequestChallengeResponse, DiscoverableState), WebAuthnError> {
        let (rcr, state) = self.webauthn.start_discoverable_authentication()?;
        Ok((
            rcr,
            DiscoverableState {
                state,
                expires_at: expiry(),
            },
        ))
    }

    /// Read the user handle (the user's UUID) and credential ID out of a discoverable assertion.
    /// This is untrusted until `finish_discoverable_authentication` verifies the signature.
    pub fn identify_discoverable(
        &self,
        response: &PublicKeyCredential,
    ) -> Result<(Uuid, Vec<u8>), WebAuthnError> {
        let (user_id, cred_id) = self
            .webauthn
            .identify_discoverable_authentication(response)?;
        Ok((user_id, cred_id.to_vec()))
    }

    /// Complete a username-less login against the passkeys of the user found by
    /// `identify_discoverable`.
    pub fn finish_discoverable_authentication(
        &self,
        state: &DiscoverableState,
        response: &PublicKeyCredential,
        credentials: &[StoredPasskey],
    ) -> Result<AuthenticationOutcome, WebAuthnError> {
        ensure_not_expired(state.expires_at)?;
        let keys: Vec<DiscoverableKey> = credentials
            .iter()
            .map(|p| DiscoverableKey::from(&p.credential))
            .collect();
        let result = self.webauthn.finish_discoverable_authentication(
            response,
            state.state.clone(),
            &keys,
        )?;
        self.outcome(&result, credentials)
    }

    fn outcome(
        &self,
        result: &AuthenticationResult,
        credentials: &[StoredPasskey],
    ) -> Result<AuthenticationOutcome, WebAuthnError> {
        ensure_user_verified(self.require_user_verification, result.user_verified())?;

        let stored = credentials
            .iter()
            .find(|p| p.credential.cred_id() == result.cred_id())
            .ok_or(WebAuthnError::CredentialNotFound)?;

        let updated_credential = if result.needs_update() {
            let mut credential = stored.credential.clone();
            credential.update_credential(result);
            Some(credential)
        } else {
            None
        };

        Ok(AuthenticationOutcome {
            passkey_id: stored.id.clone(),
            user_verified: result.user_verified(),
            needs_update: result.needs_update(),
            updated_credential,
        })
    }

    /// Get the relying party ID
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// Number of allowed origins, web and Android together.
    pub fn origin_count(&self) -> usize {
        self.origin_count + self.android_origin_count
    }

    /// Number of allowed Android key-hash origins.
    pub fn android_origin_count(&self) -> usize {
        self.android_origin_count
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use webauthn_authenticator_rs::{softpasskey::SoftPasskey, WebauthnAuthenticator};

    const GOOGLE_FINGERPRINT: &str = "14:6D:E9:83:C5:73:06:50:D8:EE:B9:95:2F:34:FC:64:16:A0:83:42:E6:1D:BE:A8:8A:04:96:B2:3F:CF:44:E5";
    const GOOGLE_ORIGIN: &str = "android:apk-key-hash:FG3pg8VzBlDY7rmVLzT8ZBagg0LmHb6oigSWsj_PROU";

    const USER_ID: &str = "5f0c5f55-1f55-4f7e-9a53-0d1d2c3f4a5b";

    fn treato_config() -> WebauthnConfig {
        WebauthnConfig {
            rp_id: "treatoapp.com".to_string(),
            rp_name: Some("Lullaby".to_string()),
            origins: vec![
                "https://treatoapp.com".to_string(),
                "https://auth.treatoapp.com".to_string(),
                "https://devauth.treatoapp.com".to_string(),
            ],
            android_apk_key_hashes: vec![GOOGLE_FINGERPRINT.to_string()],
            allow_subdomains: true,
            require_user_verification: true,
        }
    }

    fn origin(s: &str) -> url::Url {
        url::Url::parse(s).expect("test origin parses")
    }

    fn authenticator() -> WebauthnAuthenticator<SoftPasskey> {
        // `true` makes the soft key report user verification, as a phone's biometric would.
        WebauthnAuthenticator::new(SoftPasskey::new(true))
    }

    /// Register a fresh soft passkey for USER_ID through the real service.
    fn register(
        service: &WebAuthnService,
        wa: &mut WebauthnAuthenticator<SoftPasskey>,
        from_origin: &str,
    ) -> StoredPasskey {
        let (ccr, reg_state) = service
            .start_registration(USER_ID, "user@example.invalid", "Test User", &[])
            .expect("start registration");
        let response = wa
            .do_registration(origin(from_origin), ccr)
            .expect("soft passkey registers");
        service
            .finish_registration(&reg_state, &response, "Soft key")
            .expect("finish registration")
    }

    #[test]
    fn test_webauthn_service_creation() {
        let service = WebAuthnService::new("localhost", "http://localhost:3005", "Treato ID");
        assert!(service.is_ok());
    }

    #[test]
    fn android_fingerprint_matches_googles_documented_example() {
        assert_eq!(
            android_origin_from_fingerprint(GOOGLE_FINGERPRINT).expect("converts"),
            GOOGLE_ORIGIN
        );
        // Case and colons are not significant.
        let lower = GOOGLE_FINGERPRINT.to_lowercase().replace(':', "");
        assert_eq!(
            android_origin_from_fingerprint(&lower).expect("converts"),
            GOOGLE_ORIGIN
        );
    }

    #[test]
    fn android_fingerprint_rejects_bad_input() {
        assert!(android_origin_from_fingerprint("").is_err());
        assert!(android_origin_from_fingerprint("not hex").is_err());
        assert!(android_origin_from_fingerprint("14:6D:E9").is_err());
        // 33 bytes
        assert!(android_origin_from_fingerprint(&format!("{GOOGLE_FINGERPRINT}:00")).is_err());
    }

    #[test]
    fn android_origin_parses_as_a_url() {
        assert!(url::Url::parse(GOOGLE_ORIGIN).is_ok());
    }

    #[test]
    fn from_config_accepts_web_and_android_origins() {
        let service = WebAuthnService::from_config(&treato_config()).expect("builds");
        assert_eq!(service.rp_id(), "treatoapp.com");
        assert_eq!(service.origin_count(), 4);
        assert_eq!(service.android_origin_count(), 1);
    }

    #[test]
    fn from_config_rejects_bad_config() {
        let mut cfg = treato_config();
        cfg.origins.clear();
        assert!(matches!(
            WebAuthnService::from_config(&cfg),
            Err(WebAuthnError::Config(_))
        ));

        let mut cfg = treato_config();
        cfg.android_apk_key_hashes = vec!["zz".to_string()];
        assert!(matches!(
            WebAuthnService::from_config(&cfg),
            Err(WebAuthnError::Config(_))
        ));

        // The RP ID must be a registrable suffix of the origin's host.
        let mut cfg = treato_config();
        cfg.rp_id = "example.com".to_string();
        assert!(WebAuthnService::from_config(&cfg).is_err());
    }

    #[test]
    fn user_verification_is_enforced_only_when_required() {
        assert!(matches!(
            ensure_user_verified(true, false),
            Err(WebAuthnError::UserVerificationRequired)
        ));
        assert!(ensure_user_verified(true, true).is_ok());
        assert!(ensure_user_verified(false, false).is_ok());
    }

    #[test]
    fn expiry_check() {
        let now = chrono::Utc::now().timestamp();
        assert!(ensure_not_expired(now + 60).is_ok());
        assert!(matches!(
            ensure_not_expired(now - 1),
            Err(WebAuthnError::ChallengeExpired)
        ));
    }

    #[test]
    fn registration_asks_for_a_discoverable_credential() {
        let service = WebAuthnService::from_config(&treato_config()).expect("builds");
        let (ccr, _state) = service
            .start_registration(USER_ID, "user@example.invalid", "Test User", &[])
            .expect("start registration");
        let json = serde_json::to_string(&ccr).expect("serializes");
        assert!(json.contains(r#""residentKey":"preferred""#), "{json}");
        assert!(json.contains(r#""requireResidentKey":false"#), "{json}");
        // User verification is still whatever webauthn-rs chose (required for passkeys).
        assert!(json.contains(r#""userVerification":"required""#), "{json}");
    }

    #[test]
    fn registration_and_login_round_trip_from_each_web_origin() {
        let service = WebAuthnService::from_config(&treato_config()).expect("builds");
        let mut wa = authenticator();
        // Registered from the apex origin (what iOS native sends).
        let stored = register(&service, &mut wa, "https://treatoapp.com");
        let creds = vec![stored];

        // Log in from every configured web origin, including the subdomain-matched ones.
        for from in [
            "https://treatoapp.com",
            "https://auth.treatoapp.com",
            "https://devauth.treatoapp.com",
        ] {
            let (rcr, state) = service
                .start_authentication(USER_ID, &creds)
                .expect("start auth");
            let response = wa.do_authentication(origin(from), rcr).expect("assertion");
            let outcome = service
                .finish_authentication(&state, &response, &creds)
                .expect("finish auth");
            assert_eq!(outcome.passkey_id, creds[0].id);
            assert!(outcome.user_verified);
        }
    }

    #[test]
    fn login_applies_counter_update_without_mutating_input() {
        let service = WebAuthnService::from_config(&treato_config()).expect("builds");
        let mut wa = authenticator();
        let creds = [register(&service, &mut wa, "https://treatoapp.com")];

        let (rcr, state) = service
            .start_authentication(USER_ID, &creds)
            .expect("start auth");
        let response = wa
            .do_authentication(origin("https://treatoapp.com"), rcr)
            .expect("assertion");
        let outcome = service
            .finish_authentication(&state, &response, &creds)
            .expect("finish auth");

        assert!(outcome.needs_update, "counter moved from 0 to 1");
        let updated = outcome.updated_credential.expect("updated credential");
        assert_eq!(updated.cred_id(), creds[0].credential.cred_id());
        // Input is untouched.
        let before = serde_json::to_value(&creds[0].credential).expect("serializes");
        let after = serde_json::to_value(&updated).expect("serializes");
        assert_ne!(before, after);
    }

    #[test]
    fn login_from_unlisted_origin_is_rejected() {
        // A real client refuses an origin outside the RP ID's domain, so the unlisted origin
        // is a sibling subdomain that only `allow_subdomains` would accept.
        let mut cfg = treato_config();
        cfg.allow_subdomains = false;
        cfg.origins = vec!["https://treatoapp.com".to_string()];
        let service = WebAuthnService::from_config(&cfg).expect("builds");
        let mut wa = authenticator();
        let creds = [register(&service, &mut wa, "https://treatoapp.com")];

        let (rcr, state) = service
            .start_authentication(USER_ID, &creds)
            .expect("start auth");
        let response = wa
            .do_authentication(origin("https://evil.treatoapp.com"), rcr)
            .expect("assertion");
        assert!(matches!(
            service.finish_authentication(&state, &response, &creds),
            Err(WebAuthnError::WebAuthn(WebauthnError::InvalidRPOrigin))
        ));
    }

    #[test]
    fn subdomains_are_rejected_when_disabled() {
        let mut cfg = treato_config();
        cfg.allow_subdomains = false;
        cfg.origins = vec!["https://treatoapp.com".to_string()];
        let service = WebAuthnService::from_config(&cfg).expect("builds");
        let mut wa = authenticator();
        let (ccr, reg_state) = service
            .start_registration(USER_ID, "user@example.invalid", "Test User", &[])
            .expect("start registration");
        let response = wa
            .do_registration(origin("https://auth.treatoapp.com"), ccr)
            .expect("soft passkey registers");
        assert!(service
            .finish_registration(&reg_state, &response, "k")
            .is_err());
    }

    #[test]
    fn expired_authentication_challenge_is_rejected() {
        let service = WebAuthnService::from_config(&treato_config()).expect("builds");
        let mut wa = authenticator();
        let creds = [register(&service, &mut wa, "https://treatoapp.com")];

        let (rcr, mut state) = service
            .start_authentication(USER_ID, &creds)
            .expect("start auth");
        let response = wa
            .do_authentication(origin("https://treatoapp.com"), rcr)
            .expect("assertion");
        state.expires_at = chrono::Utc::now().timestamp() - 1;
        assert!(matches!(
            service.finish_authentication(&state, &response, &creds),
            Err(WebAuthnError::ChallengeExpired)
        ));
    }

    #[test]
    fn replayed_assertion_against_a_new_challenge_is_rejected() {
        let service = WebAuthnService::from_config(&treato_config()).expect("builds");
        let mut wa = authenticator();
        let creds = [register(&service, &mut wa, "https://treatoapp.com")];

        let (rcr, state) = service
            .start_authentication(USER_ID, &creds)
            .expect("start auth");
        let response = wa
            .do_authentication(origin("https://treatoapp.com"), rcr)
            .expect("assertion");
        service
            .finish_authentication(&state, &response, &creds)
            .expect("first use verifies");

        let (_rcr2, state2) = service
            .start_authentication(USER_ID, &creds)
            .expect("start auth again");
        assert!(service
            .finish_authentication(&state2, &response, &creds)
            .is_err());
    }

    #[test]
    fn credential_from_another_user_is_not_found() {
        let service = WebAuthnService::from_config(&treato_config()).expect("builds");
        let mut wa = authenticator();
        let creds = [register(&service, &mut wa, "https://treatoapp.com")];
        let (rcr, state) = service
            .start_authentication(USER_ID, &creds)
            .expect("start auth");
        let response = wa
            .do_authentication(origin("https://treatoapp.com"), rcr)
            .expect("assertion");
        // The caller's passkey list no longer contains the signing credential.
        assert!(service
            .finish_authentication(&state, &response, &[])
            .is_err());
    }

    /// What a platform passkey does on a username-less sign-in: the browser or OS picks a
    /// resident credential for an empty allow list and returns the user handle. The soft key
    /// needs the credential ID up front and does not return a user handle, so the test supplies
    /// both, exactly as the platform would.
    fn discoverable_assertion(
        service: &WebAuthnService,
        wa: &mut WebauthnAuthenticator<SoftPasskey>,
        passkey: &StoredPasskey,
        from_origin: &str,
    ) -> (DiscoverableState, PublicKeyCredential) {
        let (mut rcr, state) = service
            .start_discoverable_authentication()
            .expect("start discoverable");
        assert!(
            rcr.public_key.allow_credentials.is_empty(),
            "discoverable challenge must not name credentials"
        );
        rcr.public_key.allow_credentials = serde_json::from_value(serde_json::json!([{
            "type": "public-key",
            "id": serde_json::to_value(passkey.credential.cred_id()).expect("cred id serializes"),
        }]))
        .expect("allow list parses");
        let mut response = wa
            .do_authentication(origin(from_origin), rcr)
            .expect("assertion");
        let handle = Uuid::parse_str(USER_ID).expect("uuid").as_bytes().to_vec();
        response.response.user_handle = Some(handle.into());
        (state, response)
    }

    #[test]
    fn discoverable_login_round_trip() {
        let service = WebAuthnService::from_config(&treato_config()).expect("builds");
        let mut wa = authenticator();
        let stored = register(&service, &mut wa, "https://treatoapp.com");
        let creds = vec![stored];

        let (state, response) =
            discoverable_assertion(&service, &mut wa, &creds[0], "https://auth.treatoapp.com");

        let (user_uuid, cred_id) = service.identify_discoverable(&response).expect("identify");
        assert_eq!(user_uuid.to_string(), USER_ID);
        assert_eq!(cred_id.as_slice(), creds[0].credential.cred_id().as_ref());

        let outcome = service
            .finish_discoverable_authentication(&state, &response, &creds)
            .expect("finish discoverable");
        assert_eq!(outcome.passkey_id, creds[0].id);
        assert!(outcome.user_verified);
        assert!(outcome.needs_update);
        assert!(outcome.updated_credential.is_some());
    }

    #[test]
    fn discoverable_response_without_user_handle_cannot_be_identified() {
        let service = WebAuthnService::from_config(&treato_config()).expect("builds");
        let mut wa = authenticator();
        let creds = [register(&service, &mut wa, "https://treatoapp.com")];
        let (_state, mut response) =
            discoverable_assertion(&service, &mut wa, &creds[0], "https://treatoapp.com");
        response.response.user_handle = None;
        assert!(service.identify_discoverable(&response).is_err());
    }

    #[test]
    fn expired_discoverable_challenge_is_rejected() {
        let service = WebAuthnService::from_config(&treato_config()).expect("builds");
        let mut wa = authenticator();
        let creds = [register(&service, &mut wa, "https://treatoapp.com")];
        let (mut state, response) =
            discoverable_assertion(&service, &mut wa, &creds[0], "https://treatoapp.com");
        state.expires_at = chrono::Utc::now().timestamp() - 1;
        assert!(matches!(
            service.finish_discoverable_authentication(&state, &response, &creds),
            Err(WebAuthnError::ChallengeExpired)
        ));
    }

    #[test]
    fn discoverable_login_with_wrong_users_passkeys_fails() {
        let service = WebAuthnService::from_config(&treato_config()).expect("builds");
        let mut wa = authenticator();
        let creds = [register(&service, &mut wa, "https://treatoapp.com")];
        let (state, response) =
            discoverable_assertion(&service, &mut wa, &creds[0], "https://treatoapp.com");
        assert!(service
            .finish_discoverable_authentication(&state, &response, &[])
            .is_err());
    }

    #[test]
    fn states_serialize_for_the_cache() {
        let service = WebAuthnService::from_config(&treato_config()).expect("builds");
        let (_rcr, state) = service
            .start_discoverable_authentication()
            .expect("start discoverable");
        let json = serde_json::to_string(&state).expect("serializes");
        let back: DiscoverableState = serde_json::from_str(&json).expect("deserializes");
        assert_eq!(back.expires_at, state.expires_at);
        assert!(back.expires_at > chrono::Utc::now().timestamp());
    }
}
