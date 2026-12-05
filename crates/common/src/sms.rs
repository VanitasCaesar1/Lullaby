//! SMS settings (`[sms]`) and the pending-code record of phone sign-in.
//!
//! Which provider sends the texts is a setting, not code: `provider = "twilio" | "webhook" |
//! "message_central" | "log"`. See `site/content/docs/operations/messaging.mdx`. Phone numbers are E.164
//! (`+` and the country code) everywhere; there is no default country.
//!
//! Secrets (an auth token, a password, a webhook signing secret) are never read from
//! `config.toml` and never serialized: they come from the environment only.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The text of a code message when `[sms] message` sets none. `{code}`, `{product}` and
/// `{minutes}` are filled in.
pub const DEFAULT_SMS_MESSAGE: &str =
    "{code} is your {product} verification code. It expires in {minutes} minutes.";

/// The shortest webhook signing secret accepted, in bytes. `openssl rand -hex 32` gives 64.
pub const WEBHOOK_SECRET_MIN_BYTES: usize = 32;

/// Which provider sends SMS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SmsProviderKind {
    /// Message Central's verification API: the provider makes, sends and checks the code.
    MessageCentral,
    /// Twilio's Messages API: the service makes and checks the code, Twilio delivers the text.
    Twilio,
    /// A signed HTTPS POST to a gateway of your own, which delivers the text.
    Webhook,
    /// Development only: the text (code included) goes to the server log and nowhere else.
    /// Refused on a production deployment.
    Log,
}

impl SmsProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MessageCentral => "message_central",
            Self::Twilio => "twilio",
            Self::Webhook => "webhook",
            Self::Log => "log",
        }
    }

    /// Parse a provider name (`SMS_PROVIDER`). Unknown names are `None`.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "message_central" => Some(Self::MessageCentral),
            "twilio" => Some(Self::Twilio),
            "webhook" => Some(Self::Webhook),
            "log" => Some(Self::Log),
            _ => None,
        }
    }
}

/// `[sms]`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SmsConfig {
    /// Whether phone codes are offered at all (`SMS_ENABLED`).
    #[serde(default)]
    pub enabled: bool,
    /// Which provider sends the texts (`SMS_PROVIDER`). Required when `enabled`.
    #[serde(default)]
    pub provider: Option<SmsProviderKind>,
    /// Digits in a code (4 to 10; default 6).
    #[serde(default = "default_otp_length")]
    pub otp_length: u32,
    /// How long a code lives, in seconds (default 300). Email codes use the same lifetime.
    #[serde(default = "default_otp_expiry")]
    pub otp_expiry_secs: u64,
    /// The text of a code message: `{code}` (required), `{product}` and `{minutes}` are filled
    /// in. Not used by `message_central`, which writes its own text.
    #[serde(default = "default_message")]
    pub message: String,
    #[serde(default)]
    pub twilio: TwilioConfig,
    #[serde(default)]
    pub webhook: MessageWebhookConfig,
    #[serde(default)]
    pub message_central: MessageCentralConfig,
}

fn default_otp_length() -> u32 {
    6
}
fn default_otp_expiry() -> u64 {
    300
}
fn default_message() -> String {
    DEFAULT_SMS_MESSAGE.to_string()
}

impl Default for SmsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: None,
            otp_length: default_otp_length(),
            otp_expiry_secs: default_otp_expiry(),
            message: default_message(),
            twilio: TwilioConfig::default(),
            webhook: MessageWebhookConfig::default(),
            message_central: MessageCentralConfig::default(),
        }
    }
}

/// `[sms.twilio]`: Twilio's Messages API.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TwilioConfig {
    /// Account SID (`AC...`; `TWILIO_ACCOUNT_SID`).
    #[serde(default)]
    pub account_sid: String,
    /// Auth token. Environment only (`TWILIO_AUTH_TOKEN`).
    #[serde(skip)]
    pub auth_token: String,
    /// Sender number in E.164 (`TWILIO_FROM`). Set this or `messaging_service_sid`.
    #[serde(default)]
    pub from: String,
    /// Messaging service SID (`MG...`; `TWILIO_MESSAGING_SERVICE_SID`).
    #[serde(default)]
    pub messaging_service_sid: String,
    /// API origin. Only changed for tests.
    #[serde(default = "default_twilio_api_base")]
    pub api_base: String,
}

fn default_twilio_api_base() -> String {
    "https://api.twilio.com".to_string()
}

impl Default for TwilioConfig {
    fn default() -> Self {
        Self {
            account_sid: String::new(),
            auth_token: String::new(),
            from: String::new(),
            messaging_service_sid: String::new(),
            api_base: default_twilio_api_base(),
        }
    }
}

/// `[sms.message_central]`: Message Central's verification API.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct MessageCentralConfig {
    /// Customer id (`MESSAGE_CENTRAL_CUSTOMER_ID`).
    #[serde(default)]
    pub customer_id: String,
    /// Account password. Environment only (`MESSAGE_CENTRAL_PASSWORD`).
    #[serde(skip)]
    pub password: String,
    /// The country calling code of the Message Central account, digits only (`MESSAGE_CENTRAL_COUNTRY`);
    /// its token API asks for it. Recipients' countries come from their E.164 numbers.
    #[serde(default)]
    pub account_country: String,
    /// API origin. Only changed for tests.
    #[serde(default = "default_message_central_api_base")]
    pub api_base: String,
}

fn default_message_central_api_base() -> String {
    "https://cpaas.messagecentral.com".to_string()
}

impl Default for MessageCentralConfig {
    fn default() -> Self {
        Self {
            customer_id: String::new(),
            password: String::new(),
            account_country: String::new(),
            api_base: default_message_central_api_base(),
        }
    }
}

/// A signed HTTPS endpoint of your own that delivers messages (`[sms.webhook]`,
/// `[email.webhook]`). The body is JSON; the `webhook-id`, `webhook-timestamp` and
/// `webhook-signature` headers follow Standard Webhooks (HMAC-SHA256 with `secret`).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct MessageWebhookConfig {
    /// `https://` URL (`http://` only to a loopback host, for local testing).
    #[serde(default)]
    pub url: String,
    /// Signing secret, at least 32 bytes. Environment only.
    #[serde(skip)]
    pub secret: String,
}

impl MessageWebhookConfig {
    /// What is wrong with this endpoint, if anything. `what` names it in the message
    /// (`sms.webhook`), `secret_env` names the variable that holds the secret.
    pub fn problems(&self, what: &str, secret_env: &str) -> Vec<String> {
        let mut problems = Vec::new();
        if let Err(e) = check_endpoint_url(&self.url) {
            problems.push(format!("{what}.url {e}"));
        }
        if self.secret.trim().len() < WEBHOOK_SECRET_MIN_BYTES {
            problems.push(format!(
                "{secret_env} is not set or shorter than {WEBHOOK_SECRET_MIN_BYTES} bytes"
            ));
        }
        problems
    }
}

/// An endpoint the server sends messages to must be `https://`, or `http://` to a loopback host
/// (a local stand-in). The error says why not.
pub fn check_endpoint_url(raw: &str) -> Result<(), String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("is not set".to_string());
    }
    let url = url::Url::parse(raw).map_err(|_| "is not a valid URL".to_string())?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("must not carry credentials".to_string());
    }
    match url.scheme() {
        "https" if url.host().is_some() => Ok(()),
        "http" if is_loopback_host(&url) => Ok(()),
        _ => Err("must be an https:// URL (http:// only to a loopback host)".to_string()),
    }
}

/// Whether the URL's host is `localhost` or a loopback address.
pub fn is_loopback_host(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Whether `raw` is an E.164 number: `+`, a first digit 1-9, and 7 to 15 digits in all.
pub fn is_e164(raw: &str) -> bool {
    raw.strip_prefix('+').is_some_and(|d| {
        (7..=15).contains(&d.len()) && d.bytes().all(|b| b.is_ascii_digit()) && !d.starts_with('0')
    })
}

impl SmsConfig {
    /// Apply `SMS_*` and the providers' variables. Secrets come only from here.
    pub fn apply_env(&mut self, env: &dyn Fn(&str) -> Option<String>) {
        let get = |k: &str| {
            env(k)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        if let Some(v) = get("SMS_ENABLED") {
            match v.to_ascii_lowercase().as_str() {
                "1" | "true" | "on" => self.enabled = true,
                "0" | "false" | "off" => self.enabled = false,
                _ => {}
            }
        }
        if let Some(v) = get("SMS_PROVIDER") {
            // An unknown name clears the provider, so `problems` refuses it instead of the
            // file's provider being used silently.
            self.provider = SmsProviderKind::parse(&v);
        }
        if let Some(v) = get("TWILIO_ACCOUNT_SID") {
            self.twilio.account_sid = v;
        }
        if let Some(v) = get("TWILIO_AUTH_TOKEN") {
            self.twilio.auth_token = v;
        }
        if let Some(v) = get("TWILIO_FROM") {
            self.twilio.from = v;
        }
        if let Some(v) = get("TWILIO_MESSAGING_SERVICE_SID") {
            self.twilio.messaging_service_sid = v;
        }
        if let Some(v) = get("SMS_WEBHOOK_URL") {
            self.webhook.url = v;
        }
        if let Some(v) = get("SMS_WEBHOOK_SECRET") {
            self.webhook.secret = v;
        }
        if let Some(v) = get("MESSAGE_CENTRAL_CUSTOMER_ID") {
            self.message_central.customer_id = v;
        }
        if let Some(v) = get("MESSAGE_CENTRAL_PASSWORD") {
            self.message_central.password = v;
        }
        if let Some(v) = get("MESSAGE_CENTRAL_COUNTRY") {
            self.message_central.account_country = v;
        }
    }

    /// The problems that refuse boot. Nothing is checked while SMS is off. `production` is the
    /// production deployment, where the `log` provider is refused.
    pub fn problems(&self, production: bool) -> Vec<String> {
        let mut problems = Vec::new();
        if !self.enabled {
            return problems;
        }
        if !(4..=10).contains(&self.otp_length) {
            problems.push("sms.otp_length must be between 4 and 10".to_string());
        }
        let Some(provider) = self.provider else {
            problems.push(
                "sms is enabled but sms.provider is not one of message_central, twilio, \
                 webhook or log (set SMS_PROVIDER)"
                    .to_string(),
            );
            return problems;
        };
        if provider != SmsProviderKind::MessageCentral && !self.message.contains("{code}") {
            problems.push("sms.message must contain {code}".to_string());
        }
        match provider {
            SmsProviderKind::Log => {
                if production {
                    problems.push(
                        "sms.provider = \"log\" writes codes to the log and is refused on a \
                         production deployment"
                            .to_string(),
                    );
                }
            }
            SmsProviderKind::Twilio => {
                let t = &self.twilio;
                if t.account_sid.trim().is_empty() {
                    problems.push("TWILIO_ACCOUNT_SID is not set".to_string());
                }
                if t.auth_token.trim().is_empty() {
                    problems.push("TWILIO_AUTH_TOKEN is not set".to_string());
                }
                match (
                    t.from.trim().is_empty(),
                    t.messaging_service_sid.trim().is_empty(),
                ) {
                    (true, true) => problems
                        .push("set one of TWILIO_FROM or TWILIO_MESSAGING_SERVICE_SID".to_string()),
                    (false, false) => problems.push(
                        "set only one of TWILIO_FROM and TWILIO_MESSAGING_SERVICE_SID".to_string(),
                    ),
                    (false, true) if !is_e164(t.from.trim()) => {
                        problems.push("TWILIO_FROM must be an E.164 number".to_string())
                    }
                    _ => {}
                }
                if let Err(e) = check_endpoint_url(&t.api_base) {
                    problems.push(format!("sms.twilio.api_base {e}"));
                }
            }
            SmsProviderKind::Webhook => {
                problems.extend(self.webhook.problems("sms.webhook", "SMS_WEBHOOK_SECRET"));
            }
            SmsProviderKind::MessageCentral => {
                let m = &self.message_central;
                if m.customer_id.trim().is_empty() {
                    problems.push("MESSAGE_CENTRAL_CUSTOMER_ID is not set".to_string());
                }
                if m.password.trim().is_empty() {
                    problems.push("MESSAGE_CENTRAL_PASSWORD is not set".to_string());
                }
                let cc = m.account_country.trim();
                if cc.is_empty()
                    || cc.len() > 3
                    || !cc.bytes().all(|b| b.is_ascii_digit())
                    || cc.starts_with('0')
                {
                    problems.push(
                        "MESSAGE_CENTRAL_COUNTRY must be the account's country calling code \
                         (1 to 3 digits)"
                            .to_string(),
                    );
                }
                if let Err(e) = check_endpoint_url(&m.api_base) {
                    problems.push(format!("sms.message_central.api_base {e}"));
                }
            }
        }
        problems
    }

    /// Whether the configured provider is the development `log` provider.
    pub fn is_log_provider(&self) -> bool {
        self.enabled && self.provider == Some(SmsProviderKind::Log)
    }
}

/// Action type for OTP request
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtpAction {
    Register,
    Login,
    Verify,
    PasswordReset,
    /// A rung of the recovery ladder (`/recovery/*`).
    Recovery,
}

impl OtpAction {
    /// The name a delivery webhook receives as `purpose`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Register => "register",
            Self::Login => "login",
            Self::Verify => "verify",
            Self::PasswordReset => "password_reset",
            Self::Recovery => "recovery",
        }
    }
}

/// Pending OTP request (stored temporarily)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingOtp {
    pub request_id: Uuid,
    pub phone: String,
    pub action: OtpAction,
    /// What checks the code: the provider's verification id when the provider makes and checks
    /// codes (Message Central), or a hash of the code bound to `request_id` when this service
    /// makes them (every other provider). Never the code itself.
    pub verification_id: String,
    pub created_at: String,
    pub expires_at: String,
    /// A test-mode code (`[test_mode]`): the fixed code, made and checked here, never sent and
    /// never shown to the provider.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub test_mode: bool,
}

impl PendingOtp {
    pub fn new(phone: String, action: OtpAction, verification_id: String, ttl_secs: u64) -> Self {
        let now = chrono::Utc::now();
        Self {
            request_id: Uuid::new_v4(),
            phone,
            action,
            verification_id,
            created_at: now.to_rfc3339(),
            expires_at: (now + chrono::Duration::seconds(ttl_secs as i64)).to_rfc3339(),
            test_mode: false,
        }
    }

    /// Seconds until expiry (at least 1, so it is usable as a cache TTL).
    pub fn remaining_secs(&self) -> u64 {
        chrono::DateTime::parse_from_rfc3339(&self.expires_at)
            .map(|e| {
                (e.with_timezone(&chrono::Utc) - chrono::Utc::now())
                    .num_seconds()
                    .max(1) as u64
            })
            .unwrap_or(1)
    }

    pub fn is_expired(&self) -> bool {
        if let Ok(expires) = chrono::DateTime::parse_from_rfc3339(&self.expires_at) {
            chrono::Utc::now() > expires
        } else {
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env_of(pairs: &[(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        let pairs = pairs.to_vec();
        move |k: &str| {
            pairs
                .iter()
                .find(|(name, _)| *name == k)
                .map(|(_, v)| v.to_string())
        }
    }

    fn parse(src: &str) -> Result<SmsConfig, toml::de::Error> {
        toml::from_str(src)
    }

    #[test]
    fn off_by_default_with_no_provider_and_no_country() {
        let c = SmsConfig::default();
        assert!(!c.enabled);
        assert_eq!(c.provider, None);
        assert!(c.problems(true).is_empty(), "nothing is checked while off");
        let text = toml::to_string(&c).unwrap();
        assert!(!text.contains("country_code"), "{text}");
    }

    #[test]
    fn every_provider_name_parses_and_an_unknown_one_does_not() {
        for (name, kind) in [
            ("message_central", SmsProviderKind::MessageCentral),
            ("twilio", SmsProviderKind::Twilio),
            ("webhook", SmsProviderKind::Webhook),
            ("log", SmsProviderKind::Log),
        ] {
            let c = parse(&format!("enabled = true\nprovider = \"{name}\"\n")).unwrap();
            assert_eq!(c.provider, Some(kind));
            assert_eq!(kind.as_str(), name);
        }
        assert!(parse("provider = \"carrier-pigeon\"\n").is_err());
    }

    #[test]
    fn enabled_without_a_provider_is_refused() {
        let c = parse("enabled = true\n").unwrap();
        let problems = c.problems(false);
        assert!(problems[0].contains("sms.provider"), "{problems:?}");
    }

    #[test]
    fn an_unknown_provider_in_the_environment_is_refused_not_ignored() {
        let mut c = parse("enabled = true\nprovider = \"log\"\n").unwrap();
        c.apply_env(&env_of(&[("SMS_PROVIDER", "pigeon")]));
        assert_eq!(c.provider, None);
        assert!(!c.problems(false).is_empty());
    }

    #[test]
    fn the_log_provider_is_refused_on_production_only() {
        let c = parse("enabled = true\nprovider = \"log\"\n").unwrap();
        assert!(c.problems(false).is_empty());
        assert!(c.is_log_provider());
        let problems = c.problems(true);
        assert!(
            problems[0].contains("refused on a production"),
            "{problems:?}"
        );
    }

    #[test]
    fn twilio_needs_its_credentials_and_exactly_one_sender() {
        let mut c = parse("enabled = true\nprovider = \"twilio\"\n").unwrap();
        let problems = c.problems(false).join("; ");
        assert!(problems.contains("TWILIO_ACCOUNT_SID"), "{problems}");
        assert!(problems.contains("TWILIO_AUTH_TOKEN"), "{problems}");
        assert!(problems.contains("one of TWILIO_FROM"), "{problems}");

        c.apply_env(&env_of(&[
            ("TWILIO_ACCOUNT_SID", "AC123"),
            ("TWILIO_AUTH_TOKEN", "tok"),
            ("TWILIO_FROM", "+14155550100"),
        ]));
        assert!(c.problems(false).is_empty(), "{:?}", c.problems(false));
        assert_eq!(c.twilio.auth_token, "tok");

        c.twilio.messaging_service_sid = "MG1".into();
        assert!(c.problems(false)[0].contains("only one"));
        c.twilio.messaging_service_sid.clear();
        c.twilio.from = "4155550100".into();
        assert!(c.problems(false)[0].contains("E.164"));
    }

    #[test]
    fn secrets_are_never_read_from_the_file_or_written_out() {
        let c = parse(
            "enabled = true\nprovider = \"twilio\"\n[twilio]\naccount_sid = \"AC1\"\n\
             auth_token = \"from-file\"\n[webhook]\nsecret = \"from-file\"\n\
             [message_central]\npassword = \"from-file\"\n",
        )
        .unwrap();
        assert!(c.twilio.auth_token.is_empty());
        assert!(c.webhook.secret.is_empty());
        assert!(c.message_central.password.is_empty());

        let mut c = c;
        c.twilio.auth_token = "s3cret-token".into();
        c.webhook.secret = "s3cret-hook".into();
        c.message_central.password = "s3cret-pass".into();
        let out = toml::to_string(&c).unwrap();
        assert!(!out.contains("s3cret"), "{out}");
    }

    #[test]
    fn the_webhook_needs_an_https_url_and_a_long_secret() {
        let mut c = parse("enabled = true\nprovider = \"webhook\"\n").unwrap();
        let problems = c.problems(false).join("; ");
        assert!(
            problems.contains("sms.webhook.url is not set"),
            "{problems}"
        );
        assert!(problems.contains("SMS_WEBHOOK_SECRET"), "{problems}");

        c.webhook.secret = "x".repeat(32);
        for bad in [
            "http://sms.example.com/send",
            "ftp://sms.example.com",
            "https://user:pw@sms.example.com/send",
            "not a url",
        ] {
            c.webhook.url = bad.into();
            assert!(!c.problems(false).is_empty(), "{bad}");
        }
        for good in [
            "https://sms.example.com/send",
            "http://127.0.0.1:8080/send",
            "http://localhost/send",
        ] {
            c.webhook.url = good.into();
            assert!(c.problems(false).is_empty(), "{good}");
        }
    }

    #[test]
    fn message_central_needs_credentials_and_the_account_country() {
        let mut c = parse("enabled = true\nprovider = \"message_central\"\n").unwrap();
        let problems = c.problems(false).join("; ");
        assert!(
            problems.contains("MESSAGE_CENTRAL_CUSTOMER_ID"),
            "{problems}"
        );
        assert!(problems.contains("MESSAGE_CENTRAL_PASSWORD"), "{problems}");
        assert!(problems.contains("MESSAGE_CENTRAL_COUNTRY"), "{problems}");
        c.apply_env(&env_of(&[
            ("MESSAGE_CENTRAL_CUSTOMER_ID", "C-1"),
            ("MESSAGE_CENTRAL_PASSWORD", "pw"),
            ("MESSAGE_CENTRAL_COUNTRY", "44"),
        ]));
        assert!(c.problems(false).is_empty(), "{:?}", c.problems(false));
        c.message_central.account_country = "+44".into();
        assert!(!c.problems(false).is_empty());
    }

    #[test]
    fn a_message_without_the_code_is_refused() {
        let c = parse("enabled = true\nprovider = \"log\"\nmessage = \"Hello\"\n").unwrap();
        assert!(c.problems(false)[0].contains("{code}"));
    }

    #[test]
    fn e164_numbers() {
        assert!(is_e164("+14155552671"));
        assert!(is_e164("+447911123456"));
        assert!(is_e164("+6831234"), "seven digits is the shortest");
        assert!(!is_e164("+683123"));
        assert!(!is_e164("14155552671"));
        assert!(!is_e164("+04155552671"));
        assert!(!is_e164("+1415555267100000"));
        assert!(!is_e164("+1 415 555 2671"));
    }
}
