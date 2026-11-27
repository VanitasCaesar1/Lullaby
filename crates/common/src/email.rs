use serde::{Deserialize, Serialize};

use crate::sms::{check_endpoint_url, MessageWebhookConfig};

/// Which provider sends email.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EmailProviderKind {
    /// Any SMTP server (`[email.smtp]`).
    Smtp,
    /// Resend's HTTP API (`RESEND_API_KEY`).
    Resend,
    /// A signed HTTPS POST to a mailer of your own (`[email.webhook]`).
    Webhook,
    /// Development only: the mail (links and codes included) goes to the server log and nowhere
    /// else. Refused on a production deployment.
    Log,
}

impl EmailProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Smtp => "smtp",
            Self::Resend => "resend",
            Self::Webhook => "webhook",
            Self::Log => "log",
        }
    }

    /// Parse a provider name (`EMAIL_PROVIDER`). Unknown names are `None`.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "smtp" => Some(Self::Smtp),
            "resend" => Some(Self::Resend),
            "webhook" => Some(Self::Webhook),
            "log" => Some(Self::Log),
            _ => None,
        }
    }
}

/// Email configuration (`[email]`). See `docs/src/advanced/messaging.md`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct EmailConfig {
    /// Which provider sends mail (`EMAIL_PROVIDER`). Unset: Resend when `RESEND_API_KEY` is set,
    /// otherwise email is off.
    #[serde(default)]
    pub provider: Option<EmailProviderKind>,
    /// Resend API key (`RESEND_API_KEY`). Never written out.
    #[serde(default, skip_serializing)]
    pub api_key: String,
    /// Sender address (`EMAIL_FROM`). Required once a provider is set.
    #[serde(default)]
    pub from_email: String,
    /// Sender display name (`EMAIL_FROM_NAME`). Unset: `[branding] product_name`.
    #[serde(default)]
    pub from_name: Option<String>,
    /// The public origin of the hosted pages, used in every link a mail carries (`BASE_URL`).
    #[serde(default = "default_base_url")]
    pub base_url: String,
    /// Resend API origin (override via RESEND_API_BASE). Only changed for
    /// local testing against a mail catcher.
    #[serde(default = "default_api_base")]
    pub api_base: String,
    #[serde(default)]
    pub smtp: SmtpConfig,
    #[serde(default)]
    pub webhook: MessageWebhookConfig,
    /// An environment value that names no provider or security mode; `problems` refuses it.
    #[serde(skip)]
    pub env_error: Option<String>,
}

fn default_base_url() -> String {
    "http://localhost:3005".to_string()
}
fn default_api_base() -> String {
    "https://api.resend.com".to_string()
}

impl Default for EmailConfig {
    fn default() -> Self {
        Self {
            provider: None,
            api_key: String::new(),
            from_email: String::new(),
            from_name: None,
            base_url: default_base_url(),
            api_base: default_api_base(),
            smtp: SmtpConfig::default(),
            webhook: MessageWebhookConfig::default(),
            env_error: None,
        }
    }
}

/// How an SMTP connection is protected.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpSecurity {
    /// Plain connection upgraded with STARTTLS, which must succeed (port 587 by default).
    #[default]
    Starttls,
    /// TLS from the first byte (port 465 by default).
    Tls,
    /// No encryption. Only to a loopback host (a local mail catcher); port 25 by default.
    None,
}

/// `[email.smtp]`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct SmtpConfig {
    /// Server host name (`SMTP_HOST`).
    #[serde(default)]
    pub host: String,
    /// Port (`SMTP_PORT`). Unset: 587, 465 or 25 by `security`.
    #[serde(default)]
    pub port: Option<u16>,
    /// `starttls` (default), `tls` or `none` (`SMTP_SECURITY`).
    #[serde(default)]
    pub security: SmtpSecurity,
    /// User name (`SMTP_USERNAME`). Empty: no authentication.
    #[serde(default)]
    pub username: String,
    /// Password. Environment only (`SMTP_PASSWORD`).
    #[serde(skip)]
    pub password: String,
}

impl SmtpConfig {
    /// The configured port, or the usual one for `security`.
    pub fn effective_port(&self) -> u16 {
        self.port.unwrap_or(match self.security {
            SmtpSecurity::Starttls => 587,
            SmtpSecurity::Tls => 465,
            SmtpSecurity::None => 25,
        })
    }
}

pub(crate) fn is_loopback_name(host: &str) -> bool {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// A plausible mailbox: one `@`, a non-empty local part, a dotted or `localhost` domain, no
/// spaces or angle brackets. The provider does the real check.
pub fn is_plain_address(raw: &str) -> bool {
    let Some((local, domain)) = raw.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && (domain.contains('.') || domain == "localhost")
        && !raw
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | ',' | '"'))
}

impl EmailConfig {
    /// The provider in use: the configured one, or Resend when only an API key is set.
    pub fn effective_provider(&self) -> Option<EmailProviderKind> {
        self.provider
            .or_else(|| (!self.api_key.trim().is_empty()).then_some(EmailProviderKind::Resend))
    }

    /// Apply `EMAIL_*`, `SMTP_*`, `RESEND_*` and `BASE_URL`. Secrets come only from here.
    pub fn apply_env(&mut self, env: &dyn Fn(&str) -> Option<String>) {
        let get = |k: &str| {
            env(k)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        if let Some(v) = get("EMAIL_PROVIDER") {
            match EmailProviderKind::parse(&v) {
                Some(kind) => self.provider = Some(kind),
                // Refused by `problems` rather than silently replaced.
                None => self.env_error = Some(v),
            }
        }
        if let Some(v) = get("RESEND_API_KEY").or_else(|| get("RESEND_API")) {
            self.api_key = v;
        }
        if let Some(v) = get("RESEND_API_BASE") {
            self.api_base = v;
        }
        if let Some(v) = get("EMAIL_FROM") {
            self.from_email = v;
        }
        if let Some(v) = get("EMAIL_FROM_NAME") {
            self.from_name = Some(v);
        }
        // BASE_URL is the public origin of the service (also used by WebAuthn and social
        // callbacks); links in mail must point at the same externally reachable origin.
        if let Some(v) = get("BASE_URL") {
            self.base_url = v.trim_end_matches('/').to_string();
        }
        if let Some(v) = get("SMTP_HOST") {
            self.smtp.host = v;
        }
        if let Some(v) = get("SMTP_PORT").and_then(|v| v.parse().ok()) {
            self.smtp.port = Some(v);
        }
        if let Some(v) = get("SMTP_SECURITY") {
            match v.to_ascii_lowercase().as_str() {
                "starttls" => self.smtp.security = SmtpSecurity::Starttls,
                "tls" => self.smtp.security = SmtpSecurity::Tls,
                "none" => self.smtp.security = SmtpSecurity::None,
                _ => self.env_error = Some(format!("SMTP_SECURITY={v}")),
            }
        }
        if let Some(v) = get("SMTP_USERNAME") {
            self.smtp.username = v;
        }
        if let Some(v) = get("SMTP_PASSWORD") {
            self.smtp.password = v;
        }
        if let Some(v) = get("EMAIL_WEBHOOK_URL") {
            self.webhook.url = v;
        }
        if let Some(v) = get("EMAIL_WEBHOOK_SECRET") {
            self.webhook.secret = v;
        }
    }

    /// The problems that refuse boot. Nothing is checked while email is off. `production` is the
    /// production deployment, where the `log` provider is refused.
    pub fn problems(&self, production: bool) -> Vec<String> {
        let mut problems = Vec::new();
        if let Some(raw) = &self.env_error {
            problems.push(format!(
                "unknown email setting {raw:?} (EMAIL_PROVIDER is one of smtp, resend, webhook                  or log; SMTP_SECURITY one of starttls, tls or none)"
            ));
        }
        let Some(provider) = self.effective_provider() else {
            return problems;
        };
        if !is_plain_address(self.from_email.trim()) {
            problems.push("email.from_email is not a valid address (set EMAIL_FROM)".to_string());
        }
        if self.from_name.as_deref().is_some_and(|n| {
            n.chars()
                .any(|c| c.is_control() || matches!(c, '<' | '>' | '"'))
        }) {
            problems.push(
                "email.from_name must not contain <, >, \" or control characters".to_string(),
            );
        }
        match provider {
            EmailProviderKind::Log => {
                if production {
                    problems.push(
                        "email.provider = \"log\" writes mail to the log and is refused on a \
                         production deployment"
                            .to_string(),
                    );
                }
            }
            EmailProviderKind::Resend => {
                if self.api_key.trim().is_empty() {
                    problems.push("RESEND_API_KEY is not set".to_string());
                }
                if let Err(e) = check_endpoint_url(&self.api_base) {
                    problems.push(format!("email.api_base {e}"));
                }
            }
            EmailProviderKind::Webhook => {
                problems.extend(
                    self.webhook
                        .problems("email.webhook", "EMAIL_WEBHOOK_SECRET"),
                );
            }
            EmailProviderKind::Smtp => {
                let host = self.smtp.host.trim();
                if host.is_empty() {
                    problems.push("SMTP_HOST is not set".to_string());
                } else if self.smtp.security == SmtpSecurity::None && !is_loopback_name(host) {
                    problems.push(
                        "email.smtp.security = \"none\" is allowed only to a loopback host; use \
                         starttls or tls"
                            .to_string(),
                    );
                }
                if !self.smtp.username.is_empty() && self.smtp.password.is_empty() {
                    problems.push("SMTP_USERNAME is set but SMTP_PASSWORD is not".to_string());
                }
            }
        }
        problems
    }

    /// Whether the provider in use is the development `log` provider.
    pub fn is_log_provider(&self) -> bool {
        self.effective_provider() == Some(EmailProviderKind::Log)
    }
}

/// Email template types
#[derive(Debug, Clone)]
pub enum EmailTemplate {
    Verification {
        user_name: Option<String>,
        verification_url: String,
        expires_in_hours: u32,
    },
    PasswordReset {
        user_name: Option<String>,
        reset_url: String,
        expires_in_hours: u32,
    },
    LoginNotification {
        user_name: Option<String>,
        ip_address: String,
        user_agent: String,
        timestamp: String,
        location: Option<String>,
    },
    PasswordChanged {
        user_name: Option<String>,
        timestamp: String,
    },
    TwoFactorEnabled {
        user_name: Option<String>,
        method: String,
    },
    TwoFactorDisabled {
        user_name: Option<String>,
    },
    AccountDeletionScheduled {
        user_name: Option<String>,
        deletion_date: String,
        cancel_url: String,
    },
    Welcome {
        user_name: Option<String>,
    },
    EmailChange {
        old_email: String,
        verify_url: String,
    },
    AccountRecovery {
        account_email: String,
        recovery_url: String,
    },
    /// Invitation to join an organization. `accept_url` carries the single-use token.
    OrganizationInvitation {
        org_name: String,
        inviter_name: String,
        accept_url: String,
        expires_in_hours: u32,
    },
    /// An administrator created this account and invites the person to set a password.
    /// `set_password_url` carries a single-use token that is good for `expires_in_days`.
    UserInvitation {
        user_name: Option<String>,
        set_password_url: String,
        expires_in_days: u32,
    },
    /// OTP code sent to email for login
    EmailOtp {
        user_name: Option<String>,
        otp_code: String,
        expires_in_minutes: u32,
    },
    /// The code that confirms linking an account to an organization's single sign-on (design
    /// §A.11): the person is asked for it while signing in through their organization.
    AccountLinkCode {
        user_name: Option<String>,
        otp_code: String,
        expires_in_minutes: u32,
    },
    /// The code that opens an organization's IT setup link: sent to the
    /// contact the link names, who has no account, so there is no name to greet.
    SetupLinkCode {
        otp_code: String,
        expires_in_minutes: u32,
    },
    /// The invitation to an organization's IT contact: the link, when it
    /// ends and what it allows. The issuer is "an owner of <org name>", never a name or an address.
    SetupLinkInvite {
        org_name: String,
        link_url: String,
        expires_on: String,
        /// What the link allows, as sentences ("Add and verify the organization's domains").
        allows: Vec<String>,
    },
    /// A security event on an account or an organization: what
    /// happened and what to do, in fixed text chosen by the server (`headline`, `detail`); never
    /// an address, a code or a value the IdP sent.
    SecurityNotice {
        user_name: Option<String>,
        headline: String,
        detail: String,
    },
    /// An owner is asked to approve a change to the organization's single sign-on.
    /// `changes` are fixed-format lines, one per field that differs:
    /// non-secret values as they are, a secret only as "changed". Never a secret value.
    SsoChangeRequested {
        user_name: Option<String>,
        org_name: String,
        changes: Vec<String>,
    },
    /// The identity provider's signing certificate of an organization runs out soon, or has.
    /// `days_left` is `None` once it has expired.
    SsoCertificateExpiring {
        user_name: Option<String>,
        org_name: String,
        /// The expiry date as people read it (`30 Nov 2026`).
        expires_on: String,
        days_left: Option<i64>,
        /// Whose certificate: the identity provider's or the service's own for the
        /// connection (the SP key's).
        kind: CertificateKind,
    },
    /// Sign-in link for an existing account. `link` carries the single-use token.
    MagicLink {
        user_name: Option<String>,
        link: String,
        expires_in_minutes: u32,
    },
    /// The same link for an address with no account yet: opening it creates one.
    MagicLinkSignUp {
        link: String,
        expires_in_minutes: u32,
    },
    /// Code that confirms deleting the account (`/v1/security/deletion-otp` by email).
    AccountDeletionCode {
        user_name: Option<String>,
        code: String,
        expires_in_minutes: u32,
    },
    /// 48-hour notice that an account unused for a long time will be erased (the
    /// `inactive_accounts` retention class). Signing in or contacting us cancels it. `scheduled_for` is a ready-to-print
    /// date and time; `cancel_hint` says how to keep the account.
    ErasureNotice {
        user_name: Option<String>,
        scheduled_for: String,
        cancel_hint: String,
    },
    /// The test message an administrator sends from the console's Email and SMS page to check
    /// that the provider delivers. No link, no code, no name.
    TestMessage,
}

/// A new random one-time token: 256 bits from the OS CSPRNG, base64url without padding
/// (43 characters). Used for magic links; store only its hash.
pub fn generate_one_time_token() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes)
}

/// What the IdP certificate notice says next to the advice.
const SSO_CERTIFICATE_ADVICE: &str = "When it runs out, nobody can sign in through your organization's single sign-on. Ask whoever runs your identity provider for the new certificate, then add it to the connection in {product} and have an owner approve the change.";

/// Whose certificate a notice is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertificateKind {
    /// The identity provider's signing certificate.
    Idp,
    /// The certificate of the service's own service-provider key for the connection.
    Sp,
}

/// What an owner does about a service-provider certificate that is running out.
const SP_CERTIFICATE_ADVICE: &str = "When it runs out, signed requests and encrypted assertions stop working for the connection. Open the connection's SAML settings in {product}, publish a new key, give the new metadata to whoever runs your identity provider, and then switch to the new key.";

/// The first line of the IdP certificate notice: when the certificate runs out, or that it has.
fn sso_certificate_headline(
    product: &str,
    org_name: &str,
    expires_on: &str,
    days_left: Option<i64>,
    kind: CertificateKind,
) -> String {
    if kind == CertificateKind::Sp {
        return match days_left {
            None => format!(
                "The service certificate {product} uses for the single sign-on of {org_name} ran out on {expires_on}."
            ),
            Some(1) => format!(
                "The service certificate {product} uses for the single sign-on of {org_name} runs out tomorrow, {expires_on}."
            ),
            Some(n) => format!(
                "The service certificate {product} uses for the single sign-on of {org_name} runs out in {n} days, on {expires_on}."
            ),
        };
    }
    match days_left {
        None => format!(
            "The identity provider certificate of {org_name} ran out on {expires_on}. Sign-in through single sign-on fails until it is replaced."
        ),
        Some(1) => format!(
            "The identity provider certificate of {org_name} runs out tomorrow, {expires_on}."
        ),
        Some(n) => format!(
            "The identity provider certificate of {org_name} runs out in {n} days, on {expires_on}."
        ),
    }
}

use crate::html::escape as escape_html;

/// Who a mail is from and where its links point: the brand's product name and the public
/// origin of the hosted pages (`[email] base_url`), and optionally its look and changed words.
#[derive(Debug, Clone, Copy)]
pub struct EmailBrand<'a> {
    pub product_name: &'a str,
    pub base_url: &'a str,
    /// The brand's colour, logo and text overrides; `None` is Lullaby's default look.
    pub look: Option<&'a EmailLook>,
}

/// How mails look: the brand's primary colour (buttons, codes), its logo and the operator's
/// words (`email.<kind>.subject`, `email.<kind>.intro`, `email.footer`; see
/// `branding::texts`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EmailLook {
    /// `#rrggbb`.
    pub primary_color: String,
    /// The label colour on `primary_color`.
    pub on_primary: String,
    /// An absolute https address of the logo shown at the top (mail clients need an absolute
    /// address).
    pub logo_url: Option<String>,
    pub texts: std::collections::BTreeMap<String, String>,
}

/// The button colour of the default look.
const DEFAULT_BUTTON: &str = "#0071E3";

impl EmailBrand<'_> {
    fn text(&self, key: &str) -> Option<String> {
        self.look
            .and_then(|l| l.texts.get(key))
            .filter(|t| !t.trim().is_empty())
            .map(|t| t.replace("{product}", self.product_name))
    }

    /// The button fill and its label colour, both `#rrggbb` (they go into a `style` attribute):
    /// a label colour that is not one is worked out from the fill.
    fn button(&self) -> (String, String) {
        use crate::branding::color::{normalize_hex, on_color, Rgb};
        match self
            .look
            .and_then(|l| Some((l, Rgb::parse(&l.primary_color)?)))
        {
            Some((l, fill)) => (
                fill.hex(),
                normalize_hex(&l.on_primary).unwrap_or_else(|| on_color(fill).to_string()),
            ),
            None => (DEFAULT_BUTTON.to_string(), "white".to_string()),
        }
    }

    /// The logo's address, when it may be an image source (https, or the hosted pages' own
    /// origin), escaped for the attribute.
    fn logo(&self) -> Option<String> {
        let raw = self.look.and_then(|l| l.logo_url.as_deref())?;
        crate::html::safe_url(raw, self.base_url)
    }

    /// The colour of a code or the name in the header on the white card: the primary colour
    /// when it reads on white (4.5:1), else dark ink.
    fn accent_text(&self) -> String {
        let (fill, _) = self.button();
        match crate::branding::color::Rgb::parse(&fill) {
            Some(rgb)
                if crate::branding::color::contrast(
                    rgb,
                    crate::branding::color::Rgb(255, 255, 255),
                ) >= 4.5 =>
            {
                fill
            }
            Some(_) => crate::branding::color::DARK_INK.to_string(),
            None => DEFAULT_BUTTON.to_string(),
        }
    }
}

/// The default subject of the emails of `kind` (`EmailTemplate::kind`), for the console's text
/// editor; `{product}` stands for the product name.
pub fn default_subject(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "email_verification" => "Verify your email address",
        "password_reset" => "Reset your password",
        "new_sign_in" => "New login to your account",
        "password_changed" => "Your password was changed",
        "two_factor_enabled" => "Two-factor authentication enabled",
        "two_factor_disabled" => "Two-factor authentication disabled",
        "account_deletion_scheduled" => "Account deletion scheduled",
        "welcome" => "Welcome to {product}",
        "email_change" => "Confirm your new email address",
        "account_recovery" => "Account recovery request",
        "organization_invitation" => "You have been invited to join an organization",
        "user_invitation" => "You have been invited to {product}",
        "email_code" => "Your {product} login code",
        "account_link_code" => "Your code to link your {product} account",
        "setup_link_code" => "Your code to open the setup link",
        "setup_link_invite" => "Set up single sign-on for an organization",
        "security_notice" => "A security change on your {product} account",
        "sso_change_requested" => "Approve a change to your organization's single sign-on",
        "sso_certificate_expiring" => "Your identity provider's certificate runs out soon",
        "magic_link" => "Your {product} sign-in link",
        "account_deletion_code" => "Your code to delete your account",
        "erasure_notice" => "Your {product} account will be erased in 48 hours",
        "test" => "Test email from {product}",
        _ => return None,
    })
}

/// The account's security page, where "this was not me" leads.
fn account_security_url(base_url: &str) -> String {
    format!("{}/account/security", base_url.trim_end_matches('/'))
}

/// `text` with `insert` after the first `marker`, or at the start when there is none.
fn insert_after_first(text: &str, marker: &str, insert: &str) -> String {
    match text.find(marker) {
        Some(at) => {
            let cut = at + marker.len();
            format!("{}{}{}", &text[..cut], insert, &text[cut..])
        }
        None => format!("{insert}{text}"),
    }
}

impl EmailTemplate {
    /// The subject line. `{product}` in it is the product name.
    pub fn subject(&self, brand: &EmailBrand<'_>) -> String {
        let subject = match self {
            Self::Verification { .. } => "Verify your email address",
            Self::PasswordReset { .. } => "Reset your password",
            Self::LoginNotification { .. } => "New login to your account",
            Self::PasswordChanged { .. } => "Your password was changed",
            Self::TwoFactorEnabled { .. } => "Two-factor authentication enabled",
            Self::TwoFactorDisabled { .. } => "Two-factor authentication disabled",
            Self::AccountDeletionScheduled { .. } => "Account deletion scheduled",
            Self::Welcome { .. } => "Welcome to {product}",
            Self::EmailChange { .. } => "Confirm your new email address",
            Self::AccountRecovery { .. } => "Account recovery request",
            Self::OrganizationInvitation { .. } => "You have been invited to join an organization",
            Self::UserInvitation { .. } => "You have been invited to {product}",
            Self::EmailOtp { .. } => "Your {product} login code",
            Self::AccountLinkCode { .. } => "Your code to link your {product} account",
            Self::SetupLinkCode { .. } => "Your code to open the setup link",
            Self::SetupLinkInvite { .. } => "Set up single sign-on for an organization",
            Self::SecurityNotice { .. } => "A security change on your {product} account",
            Self::SsoChangeRequested { .. } => {
                "Approve a change to your organization's single sign-on"
            }
            Self::SsoCertificateExpiring {
                days_left: Some(_),
                kind: CertificateKind::Idp,
                ..
            } => "Your identity provider's certificate runs out soon",
            Self::SsoCertificateExpiring {
                days_left: None,
                kind: CertificateKind::Idp,
                ..
            } => "Your identity provider's certificate has run out",
            Self::SsoCertificateExpiring {
                days_left: Some(_),
                kind: CertificateKind::Sp,
                ..
            } => "Your single sign-on service certificate runs out soon",
            Self::SsoCertificateExpiring {
                days_left: None,
                kind: CertificateKind::Sp,
                ..
            } => "Your single sign-on service certificate has run out",
            Self::MagicLink { .. } => "Your {product} sign-in link",
            Self::MagicLinkSignUp { .. } => "Finish creating your {product} account",
            Self::AccountDeletionCode { .. } => "Your code to delete your account",
            Self::ErasureNotice { .. } => "Your {product} account will be erased in 48 hours",
            Self::TestMessage => "Test email from {product}",
        };
        let subject = brand
            .text(&format!("email.{}.subject", self.kind()))
            .unwrap_or_else(|| subject.replace("{product}", brand.product_name));
        // A mail header: no line break from the product name or a changed subject survives.
        crate::html::header_text(&subject)
    }

    /// The HTML body. Every value the mail carries is escaped first ([`Self::escaped_for_html`]);
    /// the brand's words are escaped here, its colours are `#rrggbb` and its logo an https
    /// address (or one on the hosted pages' origin).
    pub fn render_html(&self, brand: &EmailBrand<'_>) -> String {
        self.render_html_in(brand, crate::i18n::FALLBACK)
    }

    /// The subject in `locale` (`crate::email_i18n`): a translated email's own subject, else
    /// [`Self::subject`].
    pub fn subject_in(&self, brand: &EmailBrand<'_>, locale: &str) -> String {
        match crate::email_i18n::subject(self, locale, brand.product_name) {
            Some(s) => crate::html::header_text(&s),
            None => self.subject(brand),
        }
    }

    /// The plain-text body in `locale`, else [`Self::render_text`].
    pub fn render_text_in(&self, brand: &EmailBrand<'_>, locale: &str) -> String {
        crate::email_i18n::text_body(self, locale, brand.product_name)
            .unwrap_or_else(|| self.render_text(brand))
    }

    /// [`Self::render_html`] in `locale`: a translated email's body and footer
    /// (`crate::email_i18n`), else the English mail.
    pub fn render_html_in(&self, brand: &EmailBrand<'_>, locale: &str) -> String {
        let localized = if locale == crate::i18n::FALLBACK {
            None
        } else {
            crate::email_i18n::html_body(self, locale, brand.product_name, brand.base_url)
        };
        let translated = localized.is_some();
        let body = localized.unwrap_or_else(|| {
            self.escaped_for_html(brand.base_url)
                .render_html_body(brand)
        });
        let (button, on_button) = brand.button();
        let accent = brand.accent_text();
        let body = body
            .replace(
                "background-color: #0071E3; color: white;",
                &format!("background-color: {button}; color: {on_button};"),
            )
            .replace("#0071E3", &accent);
        let intro = if translated {
            None
        } else {
            brand.text(&format!("email.{}.intro", self.kind()))
        };
        let body = match intro {
            Some(intro) => insert_after_first(
                &body,
                "</p>",
                &format!("\n                    <p>{}</p>", escape_html(&intro)),
            ),
            None => body,
        };
        let product = escape_html(brand.product_name);
        let header = match brand.logo() {
            Some(logo) => format!(
                r#"<img src="{logo}" alt="{product}" style="max-height: 40px; max-width: 200px;">"#
            ),
            None => format!(
                r#"<h1 style="color: {accent}; font-size: 24px; margin: 0;">{product}</h1>"#
            ),
        };
        let footer = escape_html(
            &(if translated {
                crate::email_i18n::footer(locale, brand.product_name)
            } else {
                brand.text("email.footer")
            })
            .unwrap_or_else(|| format!("This email was sent by {}", brand.product_name)),
        );
        format!(
            r#"<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"></head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.6; color: #333; max-width: 600px; margin: 0 auto; padding: 20px;">
    <div style="text-align: center; margin-bottom: 30px;">
        {header}
    </div>
    <div style="background: #fff; border: 1px solid #e5e5e5; border-radius: 8px; padding: 30px;">
        {body}
    </div>
    <div style="text-align: center; margin-top: 30px; color: #999; font-size: 12px;">
        <p>{footer}</p>
            </div>
</body>
</html>"#
        )
    }

    /// This mail with every value it carries made safe for HTML: text escaped, every link
    /// checked ([`crate::html::safe_url`]: https, or the hosted pages' own origin `own_origin`)
    /// and escaped for the `href`; a link that fails the check becomes `#`. Every field is named
    /// (no `..`), so a new one does not compile until it is handled here.
    /// [`Self::render_html_body`] only ever sees the result.
    fn escaped_for_html(&self, own_origin: &str) -> Self {
        let text = |v: &str| escape_html(v);
        let name = |v: &Option<String>| v.as_deref().map(escape_html);
        let lines = |v: &[String]| v.iter().map(|l| escape_html(l)).collect::<Vec<_>>();
        let href =
            |v: &str| crate::html::safe_url(v, own_origin).unwrap_or_else(|| "#".to_string());
        match self {
            Self::Verification {
                user_name,
                verification_url,
                expires_in_hours,
            } => Self::Verification {
                user_name: name(user_name),
                verification_url: href(verification_url),
                expires_in_hours: *expires_in_hours,
            },
            Self::PasswordReset {
                user_name,
                reset_url,
                expires_in_hours,
            } => Self::PasswordReset {
                user_name: name(user_name),
                reset_url: href(reset_url),
                expires_in_hours: *expires_in_hours,
            },
            Self::LoginNotification {
                user_name,
                ip_address,
                user_agent,
                timestamp,
                location,
            } => Self::LoginNotification {
                user_name: name(user_name),
                ip_address: text(ip_address),
                user_agent: text(user_agent),
                timestamp: text(timestamp),
                location: name(location),
            },
            Self::PasswordChanged {
                user_name,
                timestamp,
            } => Self::PasswordChanged {
                user_name: name(user_name),
                timestamp: text(timestamp),
            },
            Self::TwoFactorEnabled { user_name, method } => Self::TwoFactorEnabled {
                user_name: name(user_name),
                method: text(method),
            },
            Self::TwoFactorDisabled { user_name } => Self::TwoFactorDisabled {
                user_name: name(user_name),
            },
            Self::AccountDeletionScheduled {
                user_name,
                deletion_date,
                cancel_url,
            } => Self::AccountDeletionScheduled {
                user_name: name(user_name),
                deletion_date: text(deletion_date),
                cancel_url: href(cancel_url),
            },
            Self::Welcome { user_name } => Self::Welcome {
                user_name: name(user_name),
            },
            Self::EmailChange {
                old_email,
                verify_url,
            } => Self::EmailChange {
                old_email: text(old_email),
                verify_url: href(verify_url),
            },
            Self::AccountRecovery {
                account_email,
                recovery_url,
            } => Self::AccountRecovery {
                account_email: text(account_email),
                recovery_url: href(recovery_url),
            },
            Self::OrganizationInvitation {
                org_name,
                inviter_name,
                accept_url,
                expires_in_hours,
            } => Self::OrganizationInvitation {
                org_name: text(org_name),
                inviter_name: text(inviter_name),
                accept_url: href(accept_url),
                expires_in_hours: *expires_in_hours,
            },
            Self::UserInvitation {
                user_name,
                set_password_url,
                expires_in_days,
            } => Self::UserInvitation {
                user_name: name(user_name),
                set_password_url: href(set_password_url),
                expires_in_days: *expires_in_days,
            },
            Self::EmailOtp {
                user_name,
                otp_code,
                expires_in_minutes,
            } => Self::EmailOtp {
                user_name: name(user_name),
                otp_code: text(otp_code),
                expires_in_minutes: *expires_in_minutes,
            },
            Self::AccountLinkCode {
                user_name,
                otp_code,
                expires_in_minutes,
            } => Self::AccountLinkCode {
                user_name: name(user_name),
                otp_code: text(otp_code),
                expires_in_minutes: *expires_in_minutes,
            },
            Self::SetupLinkCode {
                otp_code,
                expires_in_minutes,
            } => Self::SetupLinkCode {
                otp_code: text(otp_code),
                expires_in_minutes: *expires_in_minutes,
            },
            Self::SetupLinkInvite {
                org_name,
                link_url,
                expires_on,
                allows,
            } => Self::SetupLinkInvite {
                org_name: text(org_name),
                link_url: href(link_url),
                expires_on: text(expires_on),
                allows: lines(allows),
            },
            Self::SecurityNotice {
                user_name,
                headline,
                detail,
            } => Self::SecurityNotice {
                user_name: name(user_name),
                headline: text(headline),
                detail: text(detail),
            },
            Self::SsoChangeRequested {
                user_name,
                org_name,
                changes,
            } => Self::SsoChangeRequested {
                user_name: name(user_name),
                org_name: text(org_name),
                changes: lines(changes),
            },
            Self::SsoCertificateExpiring {
                user_name,
                org_name,
                expires_on,
                days_left,
                kind,
            } => Self::SsoCertificateExpiring {
                user_name: name(user_name),
                org_name: text(org_name),
                expires_on: text(expires_on),
                days_left: *days_left,
                kind: *kind,
            },
            Self::MagicLink {
                user_name,
                link,
                expires_in_minutes,
            } => Self::MagicLink {
                user_name: name(user_name),
                link: href(link),
                expires_in_minutes: *expires_in_minutes,
            },
            Self::MagicLinkSignUp {
                link,
                expires_in_minutes,
            } => Self::MagicLinkSignUp {
                link: href(link),
                expires_in_minutes: *expires_in_minutes,
            },
            Self::AccountDeletionCode {
                user_name,
                code,
                expires_in_minutes,
            } => Self::AccountDeletionCode {
                user_name: name(user_name),
                code: text(code),
                expires_in_minutes: *expires_in_minutes,
            },
            Self::ErasureNotice {
                user_name,
                scheduled_for,
                cancel_hint,
            } => Self::ErasureNotice {
                user_name: name(user_name),
                scheduled_for: text(scheduled_for),
                cancel_hint: text(cancel_hint),
            },
            Self::TestMessage => Self::TestMessage,
        }
    }

    /// The card's content of the HTML body, in the default colours. Called only on the result
    /// of [`Self::escaped_for_html`]: every field is already HTML, so nothing here escapes a
    /// field again.
    fn render_html_body(&self, brand: &EmailBrand<'_>) -> String {
        let product = escape_html(brand.product_name);
        let security_url =
            crate::html::safe_url(&account_security_url(brand.base_url), brand.base_url)
                .unwrap_or_else(|| "#".to_string());
        let body = match self {
            Self::Verification {
                user_name,
                verification_url,
                expires_in_hours,
            } => {
                let greeting = user_name
                    .as_ref()
                    .map(|n| format!("Hi {n},"))
                    .unwrap_or_else(|| "Hi,".to_string());
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>Please verify your email address by clicking the button below:</p>
                    <p style="text-align: center; margin: 30px 0;">
                        <a href="{verification_url}" style="background-color: #0071E3; color: white; padding: 12px 24px; text-decoration: none; border-radius: 6px; display: inline-block;">Verify Email</a>
                    </p>
                    <p>Or copy and paste this link into your browser:</p>
                    <p style="word-break: break-all; color: #666;">{verification_url}</p>
                    <p>This link will expire in {expires_in_hours} hours.</p>
                    <p>If you didn't create an account, you can safely ignore this email.</p>
                "#
                )
            }
            Self::PasswordReset {
                user_name,
                reset_url,
                expires_in_hours,
            } => {
                let greeting = user_name
                    .as_ref()
                    .map(|n| format!("Hi {n},"))
                    .unwrap_or_else(|| "Hi,".to_string());
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>We received a request to reset your password. Click the button below to choose a new password:</p>
                    <p style="text-align: center; margin: 30px 0;">
                        <a href="{reset_url}" style="background-color: #0071E3; color: white; padding: 12px 24px; text-decoration: none; border-radius: 6px; display: inline-block;">Reset Password</a>
                    </p>
                    <p>Or copy and paste this link:</p>
                    <p style="word-break: break-all; color: #666;">{reset_url}</p>
                    <p>This link will expire in {expires_in_hours} hours.</p>
                    <p>If you didn't request this, you can safely ignore this email.</p>
                "#
                )
            }
            Self::LoginNotification {
                user_name,
                ip_address,
                user_agent,
                timestamp,
                location,
            } => {
                let greeting = user_name
                    .as_ref()
                    .map(|n| format!("Hi {n},"))
                    .unwrap_or_else(|| "Hi,".to_string());
                let loc = location.as_ref().map(|l| format!("<tr><td style=\"padding: 8px 16px; color: #666;\">Location:</td><td style=\"padding: 8px 16px; font-weight: 500;\">{l}</td></tr>")).unwrap_or_default();
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>We detected a new sign-in to your {product} account:</p>
                    <table style="margin: 20px 0; border-collapse: collapse; width: 100%; background: #f9fafb; border-radius: 8px;">
                        <tr><td style="padding: 8px 16px; color: #666;">Time:</td><td style="padding: 8px 16px; font-weight: 500;">{timestamp}</td></tr>
                        <tr><td style="padding: 8px 16px; color: #666;">Device:</td><td style="padding: 8px 16px; font-weight: 500;">{user_agent}</td></tr>
                        <tr><td style="padding: 8px 16px; color: #666;">IP Address:</td><td style="padding: 8px 16px; font-weight: 500;">{ip_address}</td></tr>
                        {loc}
                    </table>
                    <p>If this was you, no action is needed.</p>
                    <p><strong>If you don't recognize this sign-in</strong>, secure your account immediately:</p>
                    <p style="text-align: center; margin: 24px 0;">
                        <a href="{security_url}" style="background-color: #DC2626; color: white; padding: 12px 24px; text-decoration: none; border-radius: 6px; display: inline-block; font-weight: 600;">Secure My Account</a>
                    </p>
                "#
                )
            }
            Self::PasswordChanged {
                user_name,
                timestamp,
            } => {
                let greeting = user_name
                    .as_ref()
                    .map(|n| format!("Hi {n},"))
                    .unwrap_or_else(|| "Hi,".to_string());
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>Your password was successfully changed on {timestamp}.</p>
                    <p>If you didn't change your password, please contact support immediately.</p>
                "#
                )
            }
            Self::TwoFactorEnabled { user_name, method } => {
                let greeting = user_name
                    .as_ref()
                    .map(|n| format!("Hi {n},"))
                    .unwrap_or_else(|| "Hi,".to_string());
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>Two-factor authentication has been enabled on your account using {method}.</p>
                    <p>If you didn't enable this, please contact support immediately.</p>
                "#
                )
            }
            Self::TwoFactorDisabled { user_name } => {
                let greeting = user_name
                    .as_ref()
                    .map(|n| format!("Hi {n},"))
                    .unwrap_or_else(|| "Hi,".to_string());
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>Two-factor authentication has been disabled on your account.</p>
                    <p>We recommend re-enabling it for security. If you didn't do this, contact support immediately.</p>
                "#
                )
            }
            Self::AccountDeletionScheduled {
                user_name,
                deletion_date,
                cancel_url,
            } => {
                let greeting = user_name
                    .as_ref()
                    .map(|n| format!("Hi {n},"))
                    .unwrap_or_else(|| "Hi,".to_string());
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>Your account deletion has been scheduled for {deletion_date}.</p>
                    <p>After this date, all your data will be permanently deleted.</p>
                    <p style="text-align: center; margin: 30px 0;">
                        <a href="{cancel_url}" style="background-color: #0071E3; color: white; padding: 12px 24px; text-decoration: none; border-radius: 6px; display: inline-block;">Cancel Deletion</a>
                    </p>
                "#
                )
            }
            Self::Welcome { user_name } => {
                let greeting = user_name
                    .as_ref()
                    .map(|n| format!("Hi {n},"))
                    .unwrap_or_else(|| "Hi,".to_string());
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>Welcome to {product}! Your account has been created successfully.</p>
                    <p>You can now use it to sign in to every app that accepts {product}.</p>
                "#
                )
            }
            Self::EmailChange {
                old_email,
                verify_url,
            } => {
                format!(
                    r#"
                    <p>Hi,</p>
                    <p>A request was made to change the email on the {product} account using <strong>{old_email}</strong> to this address.</p>
                    <p style="text-align: center; margin: 30px 0;">
                        <a href="{verify_url}" style="background-color: #0071E3; color: white; padding: 12px 24px; text-decoration: none; border-radius: 6px; display: inline-block;">Confirm Email Change</a>
                    </p>
                    <p>This link expires in 1 hour. If you didn't request this, ignore this email.</p>
                "#
                )
            }
            Self::AccountRecovery {
                account_email,
                recovery_url,
            } => {
                format!(
                    r#"
                    <p>Hi,</p>
                    <p>A recovery request was made for the {product} account <strong>{account_email}</strong>.</p>
                    <p style="text-align: center; margin: 30px 0;">
                        <a href="{recovery_url}" style="background-color: #0071E3; color: white; padding: 12px 24px; text-decoration: none; border-radius: 6px; display: inline-block;">Recover Account</a>
                    </p>
                    <p>This link expires in 30 minutes. If you didn't request this, ignore this email.</p>
                "#
                )
            }
            Self::OrganizationInvitation {
                org_name,
                inviter_name,
                accept_url,
                expires_in_hours,
            } => {
                format!(
                    r#"
                    <p>Hi,</p>
                    <p><strong>{inviter_name}</strong> invited you to join <strong>{org_name}</strong> on {product}.</p>
                    <p style="text-align: center; margin: 30px 0;">
                        <a href="{accept_url}" style="background-color: #0071E3; color: white; padding: 12px 24px; text-decoration: none; border-radius: 6px; display: inline-block;">Accept Invitation</a>
                    </p>
                    <p>Or copy and paste this link into your browser:</p>
                    <p style="word-break: break-all; color: #666;">{accept_url}</p>
                    <p>This invitation expires in {expires_in_hours} hours. Sign in with this email address to accept it.</p>
                    <p>If you weren't expecting this, you can safely ignore this email.</p>
                "#
                )
            }
            Self::UserInvitation {
                user_name,
                set_password_url,
                expires_in_days,
            } => {
                let greeting = user_name
                    .as_ref()
                    .map(|n| format!("Hi {n},"))
                    .unwrap_or_else(|| "Hi,".to_string());
                let link = set_password_url;
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>An administrator created a {product} account for this email address. Choose a password to start using it.</p>
                    <p style="text-align: center; margin: 30px 0;">
                        <a href="{link}" style="background-color: #0071E3; color: white; padding: 12px 24px; text-decoration: none; border-radius: 6px; display: inline-block;">Set my password</a>
                    </p>
                    <p>Or copy and paste this link into your browser:</p>
                    <p style="word-break: break-all; color: #666;">{link}</p>
                    <p>This link expires in {expires_in_days} days and works once.</p>
                    <p>If you were not expecting this, you can safely ignore this email. Don't forward it: anyone with the link can set the password.</p>
                "#
                )
            }
            Self::EmailOtp {
                user_name,
                otp_code,
                expires_in_minutes,
            } => {
                let greeting = user_name
                    .as_ref()
                    .map(|n| format!("Hi {n},"))
                    .unwrap_or_else(|| "Hi,".to_string());
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>Your login verification code is:</p>
                    <p style="text-align: center; margin: 30px 0;">
                        <span style="font-size: 32px; font-weight: bold; letter-spacing: 8px; color: #0071E3; font-family: monospace;">{otp_code}</span>
                    </p>
                    <p>This code expires in {expires_in_minutes} minutes.</p>
                    <p>If you didn't request this code, you can safely ignore this email.</p>
                "#
                )
            }
            Self::AccountLinkCode {
                user_name,
                otp_code,
                expires_in_minutes,
            } => {
                let greeting = user_name
                    .as_ref()
                    .map(|n| format!("Hi {n},"))
                    .unwrap_or_else(|| "Hi,".to_string());
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>Your code to link your {product} account to your organization's sign-in is:</p>
                    <p style="text-align: center; margin: 30px 0;">
                        <span style="font-size: 32px; font-weight: bold; letter-spacing: 8px; color: #0071E3; font-family: monospace;">{otp_code}</span>
                    </p>
                    <p>This code expires in {expires_in_minutes} minutes.</p>
                    <p>If you did not try to sign in through your organization, do not share this code and ignore this email.</p>
                "#
                )
            }
            Self::SetupLinkInvite {
                org_name,
                link_url,
                expires_on,
                allows,
            } => {
                let items: String = allows.iter().map(|a| format!("<li>{a}</li>")).collect();
                format!(
                    r#"
                    <p>Hi,</p>
                    <p>An owner of <strong>{org_name}</strong> asked you to set up the organization's single sign-on with {product}.</p>
                    <p style="text-align: center; margin: 30px 0;"><a href="{link_url}">Open the setup page</a></p>
                    <p>With this link you can:</p>
                    <ul>{items}</ul>
                    <p>Nothing you enter goes live until an owner of {org_name} approves it. We will send a code to this address when you open the link. The link works until {expires_on}.</p>
                    <p>If you did not expect this, ignore this email; the link does nothing without the code.</p>
                "#
                )
            }
            Self::SetupLinkCode {
                otp_code,
                expires_in_minutes,
            } => {
                format!(
                    r#"
                    <p>Hi,</p>
                    <p>Your code to open the single sign-on setup link is:</p>
                    <p style="text-align: center; margin: 30px 0;">
                        <span style="font-size: 32px; font-weight: bold; letter-spacing: 8px; color: #0071E3; font-family: monospace;">{otp_code}</span>
                    </p>
                    <p>This code expires in {expires_in_minutes} minutes.</p>
                    <p>If you did not just open a setup link, do not share this code and ignore this email.</p>
                "#
                )
            }
            Self::SecurityNotice {
                user_name,
                headline,
                detail,
            } => {
                let greeting = user_name
                    .as_ref()
                    .map(|n| format!("Hi {n},"))
                    .unwrap_or_else(|| "Hi,".to_string());
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p><strong>{headline}</strong></p>
                    <p>{detail}</p>
                    <p>If this was you, no action is needed. If it was not, sign in to your {product} account and review your security settings, or contact your organization's administrators.</p>
                "#
                )
            }
            Self::SsoChangeRequested {
                user_name,
                org_name,
                changes,
            } => {
                let greeting = user_name
                    .as_ref()
                    .map(|n| format!("Hi {n},"))
                    .unwrap_or_else(|| "Hi,".to_string());
                let items: String = changes.iter().map(|c| format!("<li>{c}</li>")).collect();
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p><strong>A change to the single sign-on of {org_name} is waiting for an owner's approval.</strong></p>
                    <ul>{items}</ul>
                    <p>Nothing changes until an owner approves it. Sign in to {product} and open the organization's single sign-on page to review it with your passkey or authenticator app. If you did not expect this, do not approve it and check who administers the organization.</p>
                "#
                )
            }
            Self::SsoCertificateExpiring {
                user_name,
                org_name,
                expires_on,
                days_left,
                kind,
            } => {
                let greeting = user_name
                    .as_ref()
                    .map(|n| format!("Hi {n},"))
                    .unwrap_or_else(|| "Hi,".to_string());
                let headline =
                    sso_certificate_headline(&product, org_name, expires_on, *days_left, *kind);
                let advice = match kind {
                    CertificateKind::Idp => SSO_CERTIFICATE_ADVICE,
                    CertificateKind::Sp => SP_CERTIFICATE_ADVICE,
                }
                .replace("{product}", &product);
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p><strong>{headline}</strong></p>
                    <p>{advice}</p>
                "#
                )
            }
            Self::MagicLink {
                user_name,
                link,
                expires_in_minutes,
            } => {
                let greeting = user_name
                    .as_ref()
                    .map(|n| format!("Hi {n},"))
                    .unwrap_or_else(|| "Hi,".to_string());
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>Use the button below to sign in to {product}. No password needed.</p>
                    <p style="text-align: center; margin: 30px 0;">
                        <a href="{link}" style="background-color: #0071E3; color: white; padding: 12px 24px; text-decoration: none; border-radius: 6px; display: inline-block;">Sign in</a>
                    </p>
                    <p>Or copy and paste this link into your browser:</p>
                    <p style="word-break: break-all; color: #666;">{link}</p>
                    <p>This link expires in {expires_in_minutes} minutes and works once.</p>
                    <p>If you didn't request it, you can safely ignore this email. Don't forward it: anyone with the link can sign in.</p>
                "#
                )
            }
            Self::MagicLinkSignUp {
                link,
                expires_in_minutes,
            } => {
                format!(
                    r#"
                    <p>Hi,</p>
                    <p>Someone asked to sign in to {product} with this email address, and there is no account for it yet. Use the button below to create one.</p>
                    <p style="text-align: center; margin: 30px 0;">
                        <a href="{link}" style="background-color: #0071E3; color: white; padding: 12px 24px; text-decoration: none; border-radius: 6px; display: inline-block;">Create my account</a>
                    </p>
                    <p>Or copy and paste this link into your browser:</p>
                    <p style="word-break: break-all; color: #666;">{link}</p>
                    <p>This link expires in {expires_in_minutes} minutes and works once.</p>
                    <p>If it wasn't you, you can safely ignore this email. Don't forward it: anyone with the link can use it.</p>
                "#
                )
            }
            Self::AccountDeletionCode {
                user_name,
                code,
                expires_in_minutes,
            } => {
                let greeting = user_name
                    .as_ref()
                    .map(|n| format!("Hi {n},"))
                    .unwrap_or_else(|| "Hi,".to_string());
                let warning = "<p><strong>If you didn't ask to delete your account, don't share this code.</strong> Someone may be signed in to your account; change your password.</p>";
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>Use this code to confirm that you want to delete your account:</p>
                    <p style="text-align: center; margin: 30px 0;">
                        <span style="font-size: 32px; font-weight: bold; letter-spacing: 8px; color: #0071E3; font-family: monospace;">{code}</span>
                    </p>
                    <p>This code expires in {expires_in_minutes} minutes and works once.</p>
                    {warning}
                "#
                )
            }
            Self::ErasureNotice {
                user_name,
                scheduled_for,
                cancel_hint,
            } => {
                let greeting = user_name
                    .as_ref()
                    .map(|n| format!("Hi {n},"))
                    .unwrap_or_else(|| "Hi,".to_string());
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>You have not used your {product} account for a long time. We keep personal data only while it is needed, so we will erase this account and its data on <strong>{scheduled_for}</strong>.</p>
                    <p>If you want to keep it, do nothing more than use it: signing in, or contacting us, cancels the erasure. {cancel_hint}</p>
                    <p>Once erased, the account cannot be recovered. If you no longer want it, you don't need to do anything.</p>
                "#
                )
            }
            Self::TestMessage => format!(
                r#"
                    <p>This is a test message from {product}, sent from the console to check that email is delivered.</p>
                    <p>No action is needed.</p>
                "#
            ),
        };

        body
    }

    /// The plain-text body.
    pub fn render_text(&self, brand: &EmailBrand<'_>) -> String {
        let text = self.render_text_body(brand);
        match brand.text(&format!("email.{}.intro", self.kind())) {
            Some(intro) => insert_after_first(&text, "\n\n", &format!("{intro}\n\n")),
            None => text,
        }
    }

    fn render_text_body(&self, brand: &EmailBrand<'_>) -> String {
        let product = brand.product_name;
        let security_url = account_security_url(brand.base_url);
        match self {
            Self::Verification {
                user_name,
                verification_url,
                expires_in_hours,
            } => {
                let g = user_name
                    .as_ref()
                    .map(|n| format!("Hi {},", n))
                    .unwrap_or_else(|| "Hi,".to_string());
                format!("{g}\n\nVerify your email: {verification_url}\n\nExpires in {expires_in_hours} hours.")
            }
            Self::PasswordReset {
                user_name,
                reset_url,
                expires_in_hours,
            } => {
                let g = user_name
                    .as_ref()
                    .map(|n| format!("Hi {},", n))
                    .unwrap_or_else(|| "Hi,".to_string());
                format!("{g}\n\nReset your password: {reset_url}\n\nExpires in {expires_in_hours} hours.")
            }
            Self::LoginNotification {
                user_name,
                ip_address,
                user_agent,
                timestamp,
                location,
            } => {
                let g = user_name
                    .as_ref()
                    .map(|n| format!("Hi {},", n))
                    .unwrap_or_else(|| "Hi,".to_string());
                let loc = location
                    .as_ref()
                    .map(|l| format!("\nLocation: {l}"))
                    .unwrap_or_default();
                format!("{g}\n\nNew sign-in detected:\nTime: {timestamp}\nDevice: {user_agent}\nIP: {ip_address}{loc}\n\nIf this wasn't you, secure your account: {security_url}")
            }
            Self::PasswordChanged {
                user_name,
                timestamp,
            } => {
                let g = user_name
                    .as_ref()
                    .map(|n| format!("Hi {},", n))
                    .unwrap_or_else(|| "Hi,".to_string());
                format!("{g}\n\nYour password was changed on {timestamp}.")
            }
            Self::TwoFactorEnabled { user_name, method } => {
                let g = user_name
                    .as_ref()
                    .map(|n| format!("Hi {},", n))
                    .unwrap_or_else(|| "Hi,".to_string());
                format!("{g}\n\n2FA enabled using {method}.")
            }
            Self::TwoFactorDisabled { user_name } => {
                let g = user_name
                    .as_ref()
                    .map(|n| format!("Hi {},", n))
                    .unwrap_or_else(|| "Hi,".to_string());
                format!("{g}\n\n2FA has been disabled on your account.")
            }
            Self::AccountDeletionScheduled {
                user_name,
                deletion_date,
                cancel_url,
            } => {
                let g = user_name
                    .as_ref()
                    .map(|n| format!("Hi {},", n))
                    .unwrap_or_else(|| "Hi,".to_string());
                format!(
                    "{g}\n\nAccount deletion scheduled for {deletion_date}.\nCancel: {cancel_url}"
                )
            }
            Self::Welcome { user_name } => {
                let g = user_name
                    .as_ref()
                    .map(|n| format!("Hi {},", n))
                    .unwrap_or_else(|| "Hi,".to_string());
                format!("{g}\n\nWelcome to {product}!")
            }
            Self::EmailChange {
                old_email,
                verify_url,
            } => {
                format!("Email change requested from {old_email}.\nConfirm: {verify_url}\nExpires in 1 hour.")
            }
            Self::AccountRecovery {
                account_email,
                recovery_url,
            } => {
                format!("Recovery requested for {account_email}.\nRecover: {recovery_url}\nExpires in 30 minutes.")
            }
            Self::OrganizationInvitation {
                org_name,
                inviter_name,
                accept_url,
                expires_in_hours,
            } => {
                format!("{inviter_name} invited you to join {org_name} on {product}.\n\nAccept: {accept_url}\n\nExpires in {expires_in_hours} hours. Sign in with this email address to accept it.")
            }
            Self::UserInvitation {
                user_name,
                set_password_url,
                expires_in_days,
            } => {
                let g = user_name
                    .as_ref()
                    .map(|n| format!("Hi {},", n))
                    .unwrap_or_else(|| "Hi,".to_string());
                format!("{g}\n\nAn administrator created a {product} account for this email address. Choose a password: {set_password_url}\n\nThe link expires in {expires_in_days} days and works once. If you were not expecting this, ignore this email.")
            }
            Self::EmailOtp {
                user_name,
                otp_code,
                expires_in_minutes,
            } => {
                let g = user_name
                    .as_ref()
                    .map(|n| format!("Hi {},", n))
                    .unwrap_or_else(|| "Hi,".to_string());
                format!("{g}\n\nYour login code: {otp_code}\n\nExpires in {expires_in_minutes} minutes.")
            }
            Self::AccountLinkCode {
                user_name,
                otp_code,
                expires_in_minutes,
            } => {
                let g = user_name
                    .as_ref()
                    .map(|n| format!("Hi {},", n))
                    .unwrap_or_else(|| "Hi,".to_string());
                format!("{g}\n\nYour code to link your {product} account to your organization's sign-in: {otp_code}\n\nExpires in {expires_in_minutes} minutes. If you did not try to sign in through your organization, do not share this code.")
            }
            Self::SetupLinkInvite {
                org_name,
                link_url,
                expires_on,
                allows,
            } => {
                let items: String = allows.iter().map(|a| format!("- {a}\n")).collect();
                format!(
                    "Hi,\n\nAn owner of {org_name} asked you to set up the organization's single sign-on with {product}.\n\nOpen the setup page: {link_url}\n\nWith this link you can:\n{items}\nNothing you enter goes live until an owner of {org_name} approves it. We will send a code to this address when you open the link. The link works until {expires_on}.\n\nIf you did not expect this, ignore this email; the link does nothing without the code."
                )
            }
            Self::SetupLinkCode {
                otp_code,
                expires_in_minutes,
            } => format!(
                "Hi,\n\nYour code to open the single sign-on setup link: {otp_code}\n\nExpires in {expires_in_minutes} minutes. If you did not just open a setup link, do not share this code."
            ),
            Self::SecurityNotice {
                user_name,
                headline,
                detail,
            } => {
                let g = user_name
                    .as_ref()
                    .map(|n| format!("Hi {},", n))
                    .unwrap_or_else(|| "Hi,".to_string());
                format!("{g}\n\n{headline}\n\n{detail}\n\nIf this was you, no action is needed. If it was not, sign in to your {product} account and review your security settings, or contact your organization's administrators.")
            }
            Self::SsoChangeRequested {
                user_name,
                org_name,
                changes,
            } => {
                let g = user_name
                    .as_ref()
                    .map(|n| format!("Hi {},", n))
                    .unwrap_or_else(|| "Hi,".to_string());
                let lines: String = changes.iter().map(|c| format!("- {c}\n")).collect();
                format!("{g}\n\nA change to the single sign-on of {org_name} is waiting for an owner's approval:\n\n{lines}\nNothing changes until an owner approves it. Sign in to {product} and open the organization's single sign-on page to review it with your passkey or authenticator app. If you did not expect this, do not approve it and check who administers the organization.")
            }
            Self::SsoCertificateExpiring {
                user_name,
                org_name,
                expires_on,
                days_left,
                kind,
            } => {
                let g = user_name
                    .as_ref()
                    .map(|n| format!("Hi {},", n))
                    .unwrap_or_else(|| "Hi,".to_string());
                let headline =
                    sso_certificate_headline(product, org_name, expires_on, *days_left, *kind);
                let advice = match kind {
                    CertificateKind::Idp => SSO_CERTIFICATE_ADVICE,
                    CertificateKind::Sp => SP_CERTIFICATE_ADVICE,
                }
                .replace("{product}", product);
                format!("{g}\n\n{headline}\n\n{advice}")
            }
            Self::MagicLink {
                user_name,
                link,
                expires_in_minutes,
            } => {
                let g = user_name
                    .as_ref()
                    .map(|n| format!("Hi {},", n))
                    .unwrap_or_else(|| "Hi,".to_string());
                format!("{g}\n\nSign in to {product}: {link}\n\nExpires in {expires_in_minutes} minutes and works once. If you didn't request it, ignore this email. Don't forward it: anyone with the link can sign in.")
            }
            Self::MagicLinkSignUp {
                link,
                expires_in_minutes,
            } => {
                format!("Hi,\n\nSomeone asked to sign in to {product} with this email address and there is no account for it yet. Create one: {link}\n\nExpires in {expires_in_minutes} minutes and works once. If it wasn't you, ignore this email. Don't forward it: anyone with the link can use it.")
            }
            Self::AccountDeletionCode {
                user_name,
                code,
                expires_in_minutes,
            } => {
                let g = user_name
                    .as_ref()
                    .map(|n| format!("Hi {},", n))
                    .unwrap_or_else(|| "Hi,".to_string());
                format!("{g}\n\nYour code to delete your account: {code}\n\nExpires in {expires_in_minutes} minutes. If you didn't ask to delete your account, don't share this code and change your password.")
            }
            Self::ErasureNotice {
                user_name,
                scheduled_for,
                cancel_hint,
            } => {
                let g = user_name
                    .as_ref()
                    .map(|n| format!("Hi {},", n))
                    .unwrap_or_else(|| "Hi,".to_string());
                format!("{g}\n\nYou have not used your {product} account for a long time. We keep personal data only while it is needed, so we will erase this account and its data on {scheduled_for}.\n\nTo keep it, sign in or contact us before then; either cancels the erasure. {cancel_hint}\n\nOnce erased, the account cannot be recovered. If you no longer want it, you don't need to do anything.")
            }
            Self::TestMessage => format!(
                "This is a test message from {product}, sent from the console to check that email is delivered.\n\nNo action is needed."
            ),
        }
    }

    /// Which message this is: the stable id of [`crate::messaging::MESSAGE_KINDS`], sent to a mail
    /// webhook as `kind` and the key a template layer overrides the subject and body by.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Verification { .. } => "email_verification",
            Self::PasswordReset { .. } => "password_reset",
            Self::LoginNotification { .. } => "new_sign_in",
            Self::PasswordChanged { .. } => "password_changed",
            Self::TwoFactorEnabled { .. } => "two_factor_enabled",
            Self::TwoFactorDisabled { .. } => "two_factor_disabled",
            Self::AccountDeletionScheduled { .. } => "account_deletion_scheduled",
            Self::Welcome { .. } => "welcome",
            Self::EmailChange { .. } => "email_change",
            Self::AccountRecovery { .. } => "account_recovery",
            Self::OrganizationInvitation { .. } => "organization_invitation",
            Self::UserInvitation { .. } => "user_invitation",
            Self::EmailOtp { .. } => "email_code",
            Self::AccountLinkCode { .. } => "account_link_code",
            Self::SetupLinkCode { .. } => "setup_link_code",
            Self::SetupLinkInvite { .. } => "setup_link_invite",
            Self::SecurityNotice { .. } => "security_notice",
            Self::SsoChangeRequested { .. } => "sso_change_requested",
            Self::SsoCertificateExpiring { .. } => "sso_certificate_expiring",
            Self::MagicLink { .. } | Self::MagicLinkSignUp { .. } => "magic_link",
            Self::AccountDeletionCode { .. } => "account_deletion_code",
            Self::ErasureNotice { .. } => "erasure_notice",
            Self::TestMessage => "test",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{EmailBrand, EmailTemplate};

    const B: EmailBrand<'static> = EmailBrand {
        product_name: "Lullaby",
        base_url: "https://id.example.test/",
        look: None,
    };

    /// The product name and the public origin come from configuration: a sign-in notice names
    /// the configured product, links to the configured origin's security page, and no template
    /// is left with a placeholder or another product's name.
    #[test]
    fn the_product_name_and_links_come_from_the_brand() {
        let brand = EmailBrand {
            product_name: "Acme <ID>",
            base_url: "https://login.acme.example",
            look: None,
        };
        let t = EmailTemplate::LoginNotification {
            user_name: None,
            ip_address: "203.0.113.5".into(),
            user_agent: "Firefox".into(),
            timestamp: "now".into(),
            location: None,
        };
        let html = t.render_html(&brand);
        assert!(html.contains("Acme &lt;ID&gt;"), "escaped in HTML");
        assert!(html.contains("https://login.acme.example/account/security"));
        assert!(t
            .render_text(&brand)
            .contains("https://login.acme.example/account/security"));
        let welcome = EmailTemplate::Welcome { user_name: None };
        assert_eq!(welcome.subject(&brand), "Welcome to Acme <ID>");
        for out in [
            welcome.render_html(&brand),
            welcome.render_text(&brand),
            html,
        ] {
            assert!(!out.contains("{product}"), "{out}");
            assert!(!out.contains("Lullaby"), "{out}");
        }
    }

    /// The brand's colour, logo and words reach every mail: the button and the code take the
    /// primary colour (a pale one falls back to dark ink for the code), the logo replaces the
    /// name, the subject, the opening line and the footer follow the overrides, escaped.
    #[test]
    fn the_brands_look_and_words_reach_the_mail() {
        let mut texts = std::collections::BTreeMap::new();
        texts.insert(
            "email.email_code.subject".to_string(),
            "{product} code inside".to_string(),
        );
        texts.insert(
            "email.email_code.intro".to_string(),
            "Thanks for using <Acme>.".to_string(),
        );
        texts.insert(
            "email.footer".to_string(),
            "Acme Inc, 1 Main St".to_string(),
        );
        let look = super::EmailLook {
            primary_color: "#0b1f4d".into(),
            on_primary: "#ffffff".into(),
            logo_url: Some("https://id.acme.example/branding/assets/abc.png".into()),
            texts,
        };
        let brand = EmailBrand {
            product_name: "Acme",
            base_url: "https://id.acme.example",
            look: Some(&look),
        };
        let code = EmailTemplate::EmailOtp {
            user_name: None,
            otp_code: "123456".into(),
            expires_in_minutes: 10,
        };
        assert_eq!(code.subject(&brand), "Acme code inside");
        let html = code.render_html(&brand);
        assert!(
            html.contains("color: #0b1f4d; font-family: monospace"),
            "{html}"
        );
        assert!(!html.contains("#0071E3"));
        assert!(html
            .contains(r#"<img src="https://id.acme.example/branding/assets/abc.png" alt="Acme""#));
        assert!(
            html.contains("<p>Hi,</p>\n                    <p>Thanks for using &lt;Acme&gt;.</p>"),
            "{html}"
        );
        assert!(html.contains("<p>Acme Inc, 1 Main St</p>"));
        assert!(code
            .render_text(&brand)
            .starts_with("Hi,\n\nThanks for using <Acme>.\n\n"));

        let reset = EmailTemplate::PasswordReset {
            user_name: None,
            reset_url: "https://id.acme.example/r".into(),
            expires_in_hours: 1,
        };
        let html = reset.render_html(&brand);
        assert!(html.contains("background-color: #0b1f4d; color: #ffffff;"));
        assert_eq!(
            reset.subject(&brand),
            "Reset your password",
            "no override, the default"
        );

        let pale = super::EmailLook {
            primary_color: "#fde68a".into(),
            on_primary: "#1a1a22".into(),
            ..super::EmailLook::default()
        };
        let brand = EmailBrand {
            look: Some(&pale),
            ..brand
        };
        let html = code.render_html(&brand);
        assert!(
            html.contains("color: #1a1a22; font-family: monospace"),
            "a pale colour is not used for text"
        );
        assert!(html.contains(r#"<h1 style="color: #1a1a22;"#));
    }

    #[test]
    fn every_kind_has_a_default_subject() {
        for kind in crate::messaging::MESSAGE_KINDS
            .iter()
            .filter(|k| k.channel == crate::messaging::Channel::Email)
        {
            assert!(super::default_subject(kind.id).is_some(), "{}", kind.id);
        }
    }

    fn invitation(org: &str, inviter: &str) -> EmailTemplate {
        EmailTemplate::OrganizationInvitation {
            org_name: org.to_string(),
            inviter_name: inviter.to_string(),
            accept_url: "https://auth.example.test/invite/abc123".to_string(),
            expires_in_hours: 168,
        }
    }

    #[test]
    fn user_invitation_carries_link_and_expiry_and_escapes_the_name() {
        let t = EmailTemplate::UserInvitation {
            user_name: Some("<b>Asha</b>".to_string()),
            set_password_url: "https://auth.example.test/password/reset/tok".to_string(),
            expires_in_days: 7,
        };
        assert_eq!(t.subject(&B), "You have been invited to Lullaby");
        for out in [t.render_html(&B), t.render_text(&B)] {
            assert!(out.contains("https://auth.example.test/password/reset/tok"));
            assert!(out.contains("7 days"));
        }
        assert!(!t.render_html(&B).contains("<b>Asha"));
    }

    #[test]
    fn organization_invitation_carries_names_link_and_expiry() {
        let t = invitation("Acme Corp", "Asha Rao");
        assert_eq!(
            t.subject(&B),
            "You have been invited to join an organization"
        );
        for out in [t.render_html(&B), t.render_text(&B)] {
            assert!(out.contains("Acme Corp"));
            assert!(out.contains("Asha Rao"));
            assert!(out.contains("https://auth.example.test/invite/abc123"));
            assert!(out.contains("168 hours"));
        }
    }

    #[test]
    fn organization_invitation_escapes_names_in_html() {
        let t = invitation("<script>alert(1)</script>", "A & \"B\"");
        let html = t.render_html(&B);
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("A &amp; &quot;B&quot;"));
    }

    #[test]
    fn setup_link_invite_names_the_org_not_the_issuer_and_escapes_every_value() {
        let t = EmailTemplate::SetupLinkInvite {
            org_name: "Apollo <script>x</script>".to_string(),
            link_url: "https://id.example.test/org-setup#t=lsl_abc".to_string(),
            expires_on: "8 Nov 2026".to_string(),
            allows: vec![
                "Add <b>domains</b>".to_string(),
                "Set up single sign-on".to_string(),
            ],
        };
        assert_eq!(t.subject(&B), "Set up single sign-on for an organization");
        for out in [t.render_html(&B), t.render_text(&B)] {
            assert!(out.contains("org-setup#t=lsl_abc"));
            assert!(out.contains("8 Nov 2026"));
            assert!(out.contains("owner of Apollo"));
            assert!(out.contains("approves it"));
        }
        let html = t.render_html(&B);
        assert!(
            !html.contains("<script>") && !html.contains("<b>domains"),
            "{html}"
        );
    }

    #[test]
    fn setup_link_code_carries_the_code_and_expiry_and_greets_no_one() {
        let t = EmailTemplate::SetupLinkCode {
            otp_code: "482913".to_string(),
            expires_in_minutes: 10,
        };
        assert_eq!(t.subject(&B), "Your code to open the setup link");
        for out in [t.render_html(&B), t.render_text(&B)] {
            assert!(out.contains("482913"));
            assert!(out.contains("10 minutes"));
            assert!(out.contains("setup link"));
        }
        assert_ne!(
            t.subject(&B),
            EmailTemplate::AccountLinkCode {
                user_name: None,
                otp_code: String::new(),
                expires_in_minutes: 1
            }
            .subject(&B)
        );
    }

    #[test]
    fn account_link_code_carries_the_code_and_expiry_and_escapes_the_name() {
        let t = EmailTemplate::AccountLinkCode {
            user_name: Some("<b>Asha</b>".to_string()),
            otp_code: "482913".to_string(),
            expires_in_minutes: 10,
        };
        assert_eq!(t.subject(&B), "Your code to link your Lullaby account");
        for out in [t.render_html(&B), t.render_text(&B)] {
            assert!(out.contains("482913"));
            assert!(out.contains("10 minutes"));
        }
        assert!(!t.render_html(&B).contains("<b>Asha"));
        // It is not the sign-in mail.
        assert_ne!(
            t.subject(&B),
            EmailTemplate::EmailOtp {
                user_name: None,
                otp_code: "482913".to_string(),
                expires_in_minutes: 10,
            }
            .subject(&B)
        );
    }

    #[test]
    fn security_notice_says_what_happened_and_escapes_the_name() {
        let t = EmailTemplate::SecurityNotice {
            user_name: Some("<b>Asha</b>".to_string()),
            headline: "Your account was linked to Apollo's sign-in".to_string(),
            detail: "A passkey proved the account.".to_string(),
        };
        assert_eq!(t.subject(&B), "A security change on your Lullaby account");
        for out in [t.render_html(&B), t.render_text(&B)] {
            assert!(out.contains("linked to Apollo"));
            assert!(out.contains("A passkey proved the account."));
        }
        assert!(!t.render_html(&B).contains("<b>Asha"));
    }

    #[test]
    fn sso_change_request_lists_the_changes_and_escapes_every_value() {
        let t = EmailTemplate::SsoChangeRequested {
            user_name: Some("<b>Asha</b>".to_string()),
            org_name: "Apollo <i>".to_string(),
            changes: vec![
                "client_id: old to <script>x</script>".to_string(),
                "client_secret: changed".to_string(),
            ],
        };
        assert_eq!(
            t.subject(&B),
            "Approve a change to your organization's single sign-on"
        );
        for out in [t.render_html(&B), t.render_text(&B)] {
            assert!(out.contains("client_secret: changed"));
            assert!(out.contains("waiting for an owner's approval"));
        }
        let html = t.render_html(&B);
        assert!(!html.contains("<script>") && !html.contains("<b>Asha") && !html.contains("<i>"));
    }

    #[test]
    fn magic_link_carries_link_and_expiry_and_escapes_the_name() {
        let t = EmailTemplate::MagicLink {
            user_name: Some("<b>Asha</b>".to_string()),
            link: "https://auth.example.test/magic/tok_en-1".to_string(),
            expires_in_minutes: 15,
        };
        assert_eq!(t.subject(&B), "Your Lullaby sign-in link");
        for out in [t.render_html(&B), t.render_text(&B)] {
            assert!(out.contains("https://auth.example.test/magic/tok_en-1"));
            assert!(out.contains("15 minutes"));
        }
        assert!(!t.render_html(&B).contains("<b>Asha"));

        let up = EmailTemplate::MagicLinkSignUp {
            link: "https://auth.example.test/magic/tok_en-2".to_string(),
            expires_in_minutes: 15,
        };
        assert_eq!(up.subject(&B), "Finish creating your Lullaby account");
        assert!(up.render_html(&B).contains("magic/tok_en-2"));
        assert!(up.render_text(&B).contains("magic/tok_en-2"));
    }

    #[test]
    fn erasure_notice_carries_date_and_hint_and_escapes_the_name() {
        let t = EmailTemplate::ErasureNotice {
            user_name: Some("<b>Asha</b>".to_string()),
            scheduled_for: "23 October 2026, 12:00 UTC".to_string(),
            cancel_hint: "Sign in at https://auth.example.test to keep it.".to_string(),
        };
        assert_eq!(
            t.subject(&B),
            "Your Lullaby account will be erased in 48 hours"
        );
        for out in [t.render_html(&B), t.render_text(&B)] {
            assert!(out.contains("23 October 2026, 12:00 UTC"));
            assert!(out.contains("https://auth.example.test"));
            assert!(out.contains("cannot be recovered"));
        }
        assert!(!t.render_html(&B).contains("<b>Asha"));
    }

    /// Every value a mail carries, as a hostile person or admin would write it.
    const EVIL: &str = "<script>alert(1)</script>\"><img src=x onerror=1>'\r\nBcc: x@evil.example";
    const EVIL_URL: &str = "javascript:alert(1)";

    /// One mail of every kind, every text field [`EVIL`] and every link [`EVIL_URL`].
    fn every_kind_hostile() -> Vec<EmailTemplate> {
        use super::CertificateKind;
        let e = || EVIL.to_string();
        let n = || Some(EVIL.to_string());
        let u = || EVIL_URL.to_string();
        vec![
            EmailTemplate::Verification {
                user_name: n(),
                verification_url: u(),
                expires_in_hours: 1,
            },
            EmailTemplate::PasswordReset {
                user_name: n(),
                reset_url: u(),
                expires_in_hours: 1,
            },
            EmailTemplate::LoginNotification {
                user_name: n(),
                ip_address: e(),
                user_agent: e(),
                timestamp: e(),
                location: n(),
            },
            EmailTemplate::PasswordChanged {
                user_name: n(),
                timestamp: e(),
            },
            EmailTemplate::TwoFactorEnabled {
                user_name: n(),
                method: e(),
            },
            EmailTemplate::TwoFactorDisabled { user_name: n() },
            EmailTemplate::AccountDeletionScheduled {
                user_name: n(),
                deletion_date: e(),
                cancel_url: u(),
            },
            EmailTemplate::Welcome { user_name: n() },
            EmailTemplate::EmailChange {
                old_email: e(),
                verify_url: u(),
            },
            EmailTemplate::AccountRecovery {
                account_email: e(),
                recovery_url: u(),
            },
            EmailTemplate::OrganizationInvitation {
                org_name: e(),
                inviter_name: e(),
                accept_url: u(),
                expires_in_hours: 1,
            },
            EmailTemplate::UserInvitation {
                user_name: n(),
                set_password_url: u(),
                expires_in_days: 1,
            },
            EmailTemplate::EmailOtp {
                user_name: n(),
                otp_code: e(),
                expires_in_minutes: 1,
            },
            EmailTemplate::AccountLinkCode {
                user_name: n(),
                otp_code: e(),
                expires_in_minutes: 1,
            },
            EmailTemplate::SetupLinkCode {
                otp_code: e(),
                expires_in_minutes: 1,
            },
            EmailTemplate::SetupLinkInvite {
                org_name: e(),
                link_url: u(),
                expires_on: e(),
                allows: vec![e(), e()],
            },
            EmailTemplate::SecurityNotice {
                user_name: n(),
                headline: e(),
                detail: e(),
            },
            EmailTemplate::SsoChangeRequested {
                user_name: n(),
                org_name: e(),
                changes: vec![e()],
            },
            EmailTemplate::SsoCertificateExpiring {
                user_name: n(),
                org_name: e(),
                expires_on: e(),
                days_left: Some(3),
                kind: CertificateKind::Idp,
            },
            EmailTemplate::SsoCertificateExpiring {
                user_name: n(),
                org_name: e(),
                expires_on: e(),
                days_left: None,
                kind: CertificateKind::Sp,
            },
            EmailTemplate::MagicLink {
                user_name: n(),
                link: u(),
                expires_in_minutes: 1,
            },
            EmailTemplate::MagicLinkSignUp {
                link: u(),
                expires_in_minutes: 1,
            },
            EmailTemplate::AccountDeletionCode {
                user_name: n(),
                code: e(),
                expires_in_minutes: 1,
            },
            EmailTemplate::ErasureNotice {
                user_name: n(),
                scheduled_for: e(),
                cancel_hint: e(),
            },
            EmailTemplate::TestMessage,
        ]
    }

    /// No markup a value brings survives in any mail's HTML, whoever wrote it: a person (name,
    /// device, location), another user (organization or inviter name), an IdP or an admin
    /// (product name, changed subject, opening line and footer, colours, logo). A link that is
    /// not https or the hosted pages' own origin is no link; no subject carries a line break.
    #[test]
    fn no_hostile_value_survives_unescaped_in_any_mail() {
        let mut texts = std::collections::BTreeMap::new();
        for t in every_kind_hostile() {
            texts.insert(
                format!("email.{}.subject", t.kind()),
                format!("{{product}} {EVIL}"),
            );
            texts.insert(format!("email.{}.intro", t.kind()), EVIL.to_string());
        }
        texts.insert("email.footer".to_string(), EVIL.to_string());
        let hostile_look = super::EmailLook {
            primary_color: "#fff\" onmouseover=\"alert(1)".into(),
            on_primary: "red;background:url(javascript:alert(1))".into(),
            logo_url: Some(EVIL_URL.into()),
            texts,
        };
        let valid_colour_bad_label = super::EmailLook {
            primary_color: "#0B1F4D".into(),
            on_primary: "\"><script>alert(1)</script>".into(),
            logo_url: Some("\"><img src=x onerror=1>".into()),
            texts: std::collections::BTreeMap::new(),
        };
        let looks = [None, Some(&hostile_look), Some(&valid_colour_bad_label)];
        let mut kinds = std::collections::BTreeSet::new();
        for look in looks {
            let brand = EmailBrand {
                product_name: "<script>alert(1)</script>\r\nBcc: x@evil.example",
                base_url: "https://id.example.test",
                look,
            };
            for t in every_kind_hostile() {
                kinds.insert(t.kind());
                let html = t.render_html(&brand);
                for raw in [
                    "<script",
                    "<img src=x",
                    "onerror=1>",
                    "javascript:",
                    "onmouseover=\"",
                    "url(",
                    "Bcc: x@evil.example\">",
                ] {
                    assert!(!html.contains(raw), "{} carries {raw:?}:\n{html}", t.kind());
                }
                assert!(!html.contains("href=\"javascript"), "{}", t.kind());
                let subject = t.subject(&brand);
                assert!(
                    !subject.contains('\r') && !subject.contains('\n'),
                    "{} subject {subject:?}",
                    t.kind()
                );
                // The values are there, as text.
                assert!(
                    html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"),
                    "{}",
                    t.kind()
                );
            }
        }
        // Every kind of email the service sends was rendered.
        for kind in crate::messaging::MESSAGE_KINDS
            .iter()
            .filter(|k| k.channel == crate::messaging::Channel::Email)
        {
            assert!(kinds.contains(kind.id), "{} not rendered", kind.id);
        }
    }

    /// A link to the hosted pages' own origin stays a link on a development machine (plain
    /// http on localhost), a link anywhere else over http does not, and the brand's colours
    /// reach the mail as `#rrggbb` only.
    #[test]
    fn links_are_https_or_the_own_origin_and_colours_are_hex() {
        let brand = EmailBrand {
            product_name: "Acme",
            base_url: "http://localhost:3005",
            look: None,
        };
        let local = EmailTemplate::MagicLink {
            user_name: None,
            link: "http://localhost:3005/magic/tok".into(),
            expires_in_minutes: 5,
        };
        assert!(local
            .render_html(&brand)
            .contains(r#"href="http://localhost:3005/magic/tok""#));
        let elsewhere = EmailTemplate::MagicLink {
            user_name: None,
            link: "http://evil.example/magic/tok".into(),
            expires_in_minutes: 5,
        };
        let html = elsewhere.render_html(&brand);
        assert!(!html.contains("evil.example"), "{html}");
        assert!(html.contains(r##"href="#""##));

        let look = super::EmailLook {
            primary_color: " #0B1F4D ".into(),
            on_primary: "not a colour".into(),
            logo_url: Some("http://localhost:3005/branding/assets/a.png".into()),
            texts: std::collections::BTreeMap::new(),
        };
        let brand = EmailBrand {
            look: Some(&look),
            ..brand
        };
        let html = local.render_html(&brand);
        assert!(
            html.contains("background-color: #0b1f4d; color: #ffffff;"),
            "the fill normalised, the label worked out from it: {html}"
        );
        assert!(html.contains(r#"<img src="http://localhost:3005/branding/assets/a.png""#));
    }

    #[test]
    fn one_time_tokens_are_43_url_safe_chars_and_distinct() {
        let a = super::generate_one_time_token();
        let b = super::generate_one_time_token();
        assert_eq!(a.len(), 43);
        assert_ne!(a, b);
        assert!(a
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
    }
}
