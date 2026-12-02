//! Sign-in experience: which sign-in methods, social providers, MFA factors and password
//! rules the hosted login offers. Stored as one row (`sign_in_experience`)
//! and edited through `/admin/sign-in-experience`; `Default` equals the seeded row.
//!
//! Every type here is the JSON shape of a column. `SignInExperience::validate` is the only
//! gate between an admin request and the table; `Error::Validation` messages are written
//! for the admin and never echo the offending value back.

use serde::{Deserialize, Serialize};

use crate::{password_policy::PasswordPolicy, Error, Result};

/// Identifiers a sign-in method or sign-up can use.
pub const KNOWN_IDENTIFIERS: &[&str] = &["phone", "email", "username"];
/// MFA factors the service implements.
pub const KNOWN_MFA_FACTORS: &[&str] = &["totp", "webauthn", "backup_code"];
/// Social providers the service implements (`SocialProvider`).
pub const KNOWN_SOCIAL_PROVIDERS: &[&str] = &["google", "apple", "microsoft"];
/// Captcha providers: `none` or Cloudflare `turnstile` (needs a `site_key`; the secret comes
/// from the `TURNSTILE_SECRET` env var and is never part of the row).
pub const KNOWN_CAPTCHA_PROVIDERS: &[&str] = &["none", "turnstile"];
/// Longest Turnstile site key accepted (real keys are about 25 characters).
const SITE_KEY_MAX_LEN: usize = 128;

/// Password length bounds an admin may set. The floor matches the 8-character minimum the
/// handlers already enforce; the ceiling bounds hashing cost.
const PASSWORD_MIN_LENGTH_FLOOR: usize = 8;
const PASSWORD_MAX_LENGTH_CEILING: usize = 1024;

fn invalid(msg: &str) -> Error {
    Error::Validation(msg.to_string())
}

/// One way to sign in with one kind of identifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignInMethod {
    /// `phone`, `email` or `username`.
    pub identifier: String,
    /// Sign in with a one-time code sent to the identifier.
    pub verification_code: bool,
    /// Sign in with a password.
    pub password: bool,
    /// Offer the password before the code.
    #[serde(default)]
    pub is_password_primary: bool,
    /// Sign in with a link emailed to the address (`email` only).
    #[serde(default)]
    pub magic_link: bool,
}

/// Which identifiers a new account may be created with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignUpSettings {
    pub identifiers: Vec<String>,
    /// Ask for a password while signing up.
    pub password: bool,
    /// Verify the identifier before the account is usable.
    pub verify: bool,
    /// Client ids whose sign-up and sign-in must show the terms of service and privacy policy
    /// (the `account` consent notice) until the person has accepted the current version. Empty
    /// by default: apps that do not ask yet keep working unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub require_terms: Vec<String>,
}

impl SignUpSettings {
    /// Whether `client_id` must show the current terms before the person continues.
    pub fn requires_terms(&self, client_id: &str) -> bool {
        self.require_terms.iter().any(|c| c == client_id)
    }
}

/// When the hosted login prompts for a second factor.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MfaPolicy {
    NoPrompt,
    #[default]
    PromptOnlyAtSignIn,
    PromptAtSignInAndSignUp,
    Mandatory,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MfaSettings {
    /// Factors users may enroll: `totp`, `webauthn`, `backup_code`.
    pub factors: Vec<String>,
    pub policy: MfaPolicy,
    /// Signals that force the MFA step for a user who has a factor (all off by default). A row
    /// stored before these existed has no `adaptive` key and reads as all off.
    #[serde(default)]
    pub adaptive: AdaptiveMfa,
}

/// Longest inactivity window an admin may set, in days.
pub const ADAPTIVE_INACTIVITY_MAX_DAYS: u16 = 365;

/// Shortest and longest `stale_phone_days` an admin may set.
pub const STALE_PHONE_MIN_DAYS: u16 = 30;
pub const STALE_PHONE_MAX_DAYS: u16 = 730;

/// Adaptive MFA switches (`mfa.adaptive`). Each one is evaluated only when it is on, and only
/// when the policy is not `no_prompt`. See `handlers::adaptive_mfa` for the rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AdaptiveMfa {
    /// Prompt when the sign-in comes from a country the user has not signed in from in 90 days.
    pub new_country: bool,
    /// Prompt when the client sent a device fingerprint that is not a trusted device.
    pub untrusted_device: bool,
    /// Prompt when the last successful sign-in is older than this many days (1 to 365).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inactivity_days: Option<u16>,
    /// Prompt when the last successful sign-in, under an hour ago, was from another country.
    pub geo_velocity: bool,
}

impl AdaptiveMfa {
    /// Whether any switch is on.
    pub fn any(&self) -> bool {
        self.new_country
            || self.untrusted_device
            || self.inactivity_days.is_some()
            || self.geo_velocity
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptchaSettings {
    /// `none` or `turnstile`.
    pub provider: String,
    /// Public widget key for the provider. Required for `turnstile`; shown to the login page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_key: Option<String>,
    /// Registered first-party public native clients skip the captcha (default true). A product
    /// choice, not a security boundary: see `handlers::sign_in_experience::native_client_exempt`.
    #[serde(default = "default_true")]
    pub exempt_native_clients: bool,
}

fn default_true() -> bool {
    true
}

impl CaptchaSettings {
    /// Whether the public start endpoints must carry a verified captcha token.
    pub fn is_enforced(&self) -> bool {
        self.provider == "turnstile"
    }
}

/// The whole row.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignInExperience {
    pub sign_in: Vec<SignInMethod>,
    pub sign_up: SignUpSettings,
    pub social: Vec<String>,
    pub mfa: MfaSettings,
    pub passkey_sign_in: bool,
    pub password_policy: PasswordPolicy,
    pub captcha: CaptchaSettings,
    /// Whether the hosted page offers "Sign in with SSO": `None` (the default) shows it when an
    /// active organization has single sign-on configured, `Some(true)` always, `Some(false)`
    /// never.
    #[serde(default)]
    pub show_sso_button: Option<bool>,
    /// How many days a phone number may go unused before a code to it alone stops granting access
    /// to its login (`handlers::stale_phone`). `None` (the default) turns the rule off.
    #[serde(default)]
    pub stale_phone_days: Option<u16>,
}

impl Default for SignInMethod {
    fn default() -> Self {
        Self {
            identifier: "phone".to_string(),
            verification_code: true,
            password: true,
            is_password_primary: false,
            magic_link: false,
        }
    }
}

impl Default for SignUpSettings {
    fn default() -> Self {
        Self {
            identifiers: vec!["phone".to_string(), "email".to_string()],
            password: false,
            verify: true,
            require_terms: Vec::new(),
        }
    }
}

impl Default for MfaSettings {
    fn default() -> Self {
        Self {
            factors: KNOWN_MFA_FACTORS.iter().map(|f| f.to_string()).collect(),
            policy: MfaPolicy::default(),
            adaptive: AdaptiveMfa::default(),
        }
    }
}

impl Default for CaptchaSettings {
    fn default() -> Self {
        Self {
            provider: "none".to_string(),
            site_key: None,
            exempt_native_clients: true,
        }
    }
}

impl Default for SignInExperience {
    fn default() -> Self {
        Self {
            sign_in: vec![
                SignInMethod::default(),
                SignInMethod {
                    identifier: "email".to_string(),
                    ..SignInMethod::default()
                },
            ],
            sign_up: SignUpSettings::default(),
            social: vec!["google".to_string(), "apple".to_string()],
            mfa: MfaSettings::default(),
            passkey_sign_in: true,
            password_policy: PasswordPolicy::default(),
            captcha: CaptchaSettings::default(),
            show_sso_button: None,
            stale_phone_days: None,
        }
    }
}

fn check_unique_known(items: &[String], known: &[&str], what: &str) -> Result<()> {
    for (i, item) in items.iter().enumerate() {
        if !known.contains(&item.as_str()) {
            return Err(Error::Validation(format!("Unknown {what}")));
        }
        if items[..i].contains(item) {
            return Err(Error::Validation(format!("Duplicate {what}")));
        }
    }
    Ok(())
}

impl SignInExperience {
    /// The sign-in method configured for `identifier` (`phone`, `email`, `username`).
    pub fn method_for(&self, identifier: &str) -> Option<&SignInMethod> {
        self.sign_in.iter().find(|m| m.identifier == identifier)
    }

    /// Check every field. Returns the first problem as `Error::Validation`.
    pub fn validate(&self) -> Result<()> {
        if self.sign_in.is_empty() {
            return Err(invalid("At least one sign-in method is required"));
        }
        let ids: Vec<String> = self.sign_in.iter().map(|m| m.identifier.clone()).collect();
        check_unique_known(&ids, KNOWN_IDENTIFIERS, "sign-in identifier")?;
        if self
            .sign_in
            .iter()
            .any(|m| !m.verification_code && !m.password)
        {
            return Err(invalid(
                "Each sign-in method needs a verification code or a password",
            ));
        }
        if self
            .sign_in
            .iter()
            .any(|m| m.is_password_primary && !m.password)
        {
            return Err(invalid(
                "A method cannot be password-primary with the password disabled",
            ));
        }

        if self
            .sign_in
            .iter()
            .any(|m| m.magic_link && m.identifier != "email")
        {
            return Err(invalid("Magic link sign-in is only available for email"));
        }

        if self.sign_up.identifiers.is_empty() {
            return Err(invalid("At least one sign-up identifier is required"));
        }
        check_unique_known(
            &self.sign_up.identifiers,
            KNOWN_IDENTIFIERS,
            "sign-up identifier",
        )?;

        if self.sign_up.require_terms.len() > 50 {
            return Err(invalid("At most 50 clients can require the terms"));
        }
        for (i, client) in self.sign_up.require_terms.iter().enumerate() {
            let well_formed = !client.is_empty()
                && client.len() <= 100
                && client
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
            if !well_formed {
                return Err(invalid("A client id in require_terms is not well formed"));
            }
            if self.sign_up.require_terms[..i].contains(client) {
                return Err(invalid("A client id is listed twice in require_terms"));
            }
        }

        check_unique_known(&self.social, KNOWN_SOCIAL_PROVIDERS, "social provider")?;
        check_unique_known(&self.mfa.factors, KNOWN_MFA_FACTORS, "MFA factor")?;
        if self.mfa.policy == MfaPolicy::Mandatory && self.mfa.factors.is_empty() {
            return Err(invalid("Mandatory MFA needs at least one factor"));
        }
        if let Some(days) = self.mfa.adaptive.inactivity_days {
            if days == 0 || days > ADAPTIVE_INACTIVITY_MAX_DAYS {
                return Err(invalid("Inactivity days must be between 1 and 365"));
            }
        }
        if let Some(days) = self.stale_phone_days {
            if !(STALE_PHONE_MIN_DAYS..=STALE_PHONE_MAX_DAYS).contains(&days) {
                return Err(invalid("Stale phone days must be between 30 and 730"));
            }
        }

        let p = &self.password_policy;
        if p.min_length < PASSWORD_MIN_LENGTH_FLOOR {
            return Err(invalid(
                "Password minimum length is below the allowed floor",
            ));
        }
        if p.max_length > PASSWORD_MAX_LENGTH_CEILING || p.max_length < p.min_length {
            return Err(invalid("Password maximum length is out of range"));
        }

        if !KNOWN_CAPTCHA_PROVIDERS.contains(&self.captcha.provider.as_str()) {
            return Err(invalid("Unknown captcha provider"));
        }
        if self.captcha.is_enforced() {
            let key_ok = self.captcha.site_key.as_deref().is_some_and(|k| {
                !k.is_empty()
                    && k.len() <= SITE_KEY_MAX_LEN
                    && k.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            });
            if !key_ok {
                return Err(invalid("Captcha provider turnstile needs a valid site key"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn default_is_valid_and_matches_seed_json() {
        let d = SignInExperience::default();
        d.validate().unwrap();
        assert_eq!(
            serde_json::to_value(&d.sign_in).unwrap(),
            json!([
                {"identifier":"phone","verification_code":true,"password":true,"is_password_primary":false,"magic_link":false},
                {"identifier":"email","verification_code":true,"password":true,"is_password_primary":false,"magic_link":false}
            ])
        );
        assert_eq!(
            serde_json::to_value(&d.sign_up).unwrap(),
            json!({"identifiers":["phone","email"],"password":false,"verify":true})
        );
        assert_eq!(
            serde_json::to_value(&d.social).unwrap(),
            json!(["google", "apple"])
        );
        assert_eq!(
            serde_json::to_value(&d.mfa).unwrap(),
            json!({"factors":["totp","webauthn","backup_code"],"policy":"prompt_only_at_sign_in",
                   "adaptive":{"new_country":false,"untrusted_device":false,"geo_velocity":false}})
        );
        assert!(d.passkey_sign_in);
        assert_eq!(
            serde_json::to_value(&d.captcha).unwrap(),
            json!({"provider":"none","exempt_native_clients":true})
        );
        assert_eq!(
            serde_json::to_value(&d.password_policy).unwrap(),
            json!({"min_length":8,"max_length":128,"require_uppercase":true,
                   "require_lowercase":true,"require_digit":true,"require_special":false,
                   "password_history_count":5,"max_age_days":0,"expiry_warning_days":14,
                   "reject_breached":true,"breach_check_mode":"enforce"})
        );
    }

    #[test]
    fn round_trips_through_json() {
        let d = SignInExperience::default();
        let back: SignInExperience =
            serde_json::from_value(serde_json::to_value(&d).unwrap()).unwrap();
        assert_eq!(
            serde_json::to_value(&d).unwrap(),
            serde_json::to_value(&back).unwrap()
        );
    }

    #[test]
    fn policy_enum_wire_names() {
        for (p, s) in [
            (MfaPolicy::NoPrompt, "no_prompt"),
            (MfaPolicy::PromptOnlyAtSignIn, "prompt_only_at_sign_in"),
            (
                MfaPolicy::PromptAtSignInAndSignUp,
                "prompt_at_sign_in_and_sign_up",
            ),
            (MfaPolicy::Mandatory, "mandatory"),
        ] {
            assert_eq!(serde_json::to_value(p).unwrap(), json!(s));
        }
        assert!(serde_json::from_value::<MfaPolicy>(json!("sometimes")).is_err());
    }

    fn rejects(f: impl FnOnce(&mut SignInExperience)) {
        let mut d = SignInExperience::default();
        f(&mut d);
        assert!(matches!(d.validate(), Err(Error::Validation(_))));
    }

    #[test]
    fn rejects_empty_sign_in() {
        rejects(|d| d.sign_in.clear());
    }

    #[test]
    fn rejects_unknown_or_duplicate_identifier() {
        rejects(|d| d.sign_in[0].identifier = "fax".to_string());
        rejects(|d| d.sign_in[1].identifier = "phone".to_string());
        rejects(|d| d.sign_up.identifiers = vec!["telegram".to_string()]);
        rejects(|d| d.sign_up.identifiers.clear());
    }

    #[test]
    fn require_terms_lists_well_formed_clients_once() {
        let mut d = SignInExperience::default();
        d.sign_up.require_terms = vec!["test-web".into(), "example-health".into()];
        d.validate().unwrap();
        assert!(d.sign_up.requires_terms("example-health"));
        assert!(!d.sign_up.requires_terms("test-native"));
        rejects(|d| d.sign_up.require_terms = vec!["Lullaby Website".into()]);
        rejects(|d| d.sign_up.require_terms = vec!["a".into(), "a".into()]);
        rejects(|d| d.sign_up.require_terms = vec![String::new()]);
        // A stored row without the field reads as no client.
        let old: SignUpSettings =
            serde_json::from_value(json!({"identifiers":["phone"],"password":false,"verify":true}))
                .unwrap();
        assert!(old.require_terms.is_empty());
    }

    #[test]
    fn rejects_method_with_nothing_enabled() {
        rejects(|d| {
            d.sign_in[0].verification_code = false;
            d.sign_in[0].password = false;
        });
        rejects(|d| {
            d.sign_in[0].password = false;
            d.sign_in[0].is_password_primary = true;
        });
    }

    #[test]
    fn magic_link_is_email_only_and_old_rows_read_as_off() {
        rejects(|d| d.sign_in[0].magic_link = true);
        let mut d = SignInExperience::default();
        d.sign_in[1].magic_link = true;
        d.validate().unwrap();

        // A stored row without a `magic_link` key.
        let old: SignInMethod = serde_json::from_value(json!({
            "identifier":"email","verification_code":true,"password":true
        }))
        .unwrap();
        assert!(!old.magic_link);
    }

    #[test]
    fn rejects_bad_mfa_social_captcha_and_password_policy() {
        rejects(|d| d.mfa.factors = vec!["sms".to_string()]);
        rejects(|d| d.mfa.factors = vec!["totp".to_string(), "totp".to_string()]);
        rejects(|d| {
            d.mfa.factors.clear();
            d.mfa.policy = MfaPolicy::Mandatory;
        });
        rejects(|d| d.social = vec!["facebook".to_string()]);
        rejects(|d| d.captcha.provider = "hcaptcha".to_string());
        // turnstile needs a well-formed site key.
        rejects(|d| d.captcha.provider = "turnstile".to_string());
        rejects(|d| {
            d.captcha.provider = "turnstile".to_string();
            d.captcha.site_key = Some(String::new());
        });
        rejects(|d| {
            d.captcha.provider = "turnstile".to_string();
            d.captcha.site_key = Some("bad key<script>".to_string());
        });
        rejects(|d| {
            d.captcha.provider = "turnstile".to_string();
            d.captcha.site_key = Some("a".repeat(129));
        });
        rejects(|d| d.password_policy.min_length = 4);
        rejects(|d| d.password_policy.max_length = 4000);
        rejects(|d| {
            d.password_policy.min_length = 20;
            d.password_policy.max_length = 10;
        });
    }

    #[test]
    fn accepts_turnstile_with_a_site_key_and_reads_the_old_row_shape() {
        let mut d = SignInExperience::default();
        d.captcha.provider = "turnstile".to_string();
        d.captcha.site_key = Some("0x4AAAAAAAbcdEFgh_ij-kL".to_string());
        d.validate().unwrap();
        assert!(d.captcha.is_enforced());

        // The seeded row predates the new fields: it must still read, with the native exemption on.
        let old: CaptchaSettings = serde_json::from_value(json!({"provider":"none"})).unwrap();
        assert_eq!(old, CaptchaSettings::default());
        assert!(!old.is_enforced());
    }

    #[test]
    fn accepts_username_only_and_no_social() {
        let d = SignInExperience {
            sign_in: vec![SignInMethod {
                identifier: "username".to_string(),
                verification_code: false,
                password: true,
                is_password_primary: true,
                magic_link: false,
            }],
            social: Vec::new(),
            mfa: MfaSettings {
                factors: Vec::new(),
                policy: MfaPolicy::NoPrompt,
                adaptive: AdaptiveMfa::default(),
            },
            ..SignInExperience::default()
        };
        d.validate().unwrap();
    }

    #[test]
    fn stale_phone_days_is_off_by_default_and_bounded() {
        let d = SignInExperience::default();
        assert_eq!(d.stale_phone_days, None);
        for (days, ok) in [
            (29, false),
            (30, true),
            (180, true),
            (730, true),
            (731, false),
            (0, false),
        ] {
            let exp = SignInExperience {
                stale_phone_days: Some(days),
                ..SignInExperience::default()
            };
            assert_eq!(exp.validate().is_ok(), ok, "{days} days");
        }
        // A body without the key (an older console) reads as off.
        let mut v = serde_json::to_value(&d).unwrap();
        v.as_object_mut().unwrap().remove("stale_phone_days");
        let back: SignInExperience = serde_json::from_value(v).unwrap();
        assert_eq!(back.stale_phone_days, None);
    }

    #[test]
    fn adaptive_is_off_by_default_and_old_rows_read_as_off() {
        // A row stored before `adaptive` existed has neither the key nor any of its fields.
        let old: MfaSettings = serde_json::from_value(json!({
            "factors":["totp"],"policy":"prompt_only_at_sign_in"
        }))
        .unwrap();
        assert_eq!(old.adaptive, AdaptiveMfa::default());
        assert!(!old.adaptive.any());

        // A partial object fills the rest with off.
        let part: MfaSettings = serde_json::from_value(json!({
            "factors":[],"policy":"no_prompt","adaptive":{"new_country":true}
        }))
        .unwrap();
        assert!(part.adaptive.new_country && part.adaptive.any());
        assert!(!part.adaptive.geo_velocity && part.adaptive.inactivity_days.is_none());
    }

    #[test]
    fn adaptive_inactivity_days_is_bounded() {
        for days in [0u16, 366, u16::MAX] {
            rejects(|d| d.mfa.adaptive.inactivity_days = Some(days));
        }
        for days in [1u16, 90, 365] {
            let mut d = SignInExperience::default();
            d.mfa.adaptive.inactivity_days = Some(days);
            d.validate().unwrap();
            let back: SignInExperience =
                serde_json::from_value(serde_json::to_value(&d).unwrap()).unwrap();
            assert_eq!(back.mfa.adaptive.inactivity_days, Some(days));
        }
    }

    #[test]
    fn method_for_finds_by_identifier() {
        let d = SignInExperience::default();
        assert!(d.method_for("email").is_some());
        assert!(d.method_for("username").is_none());
    }
}
