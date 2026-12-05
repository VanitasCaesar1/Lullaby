use serde::{Deserialize, Serialize};

use crate::branding::{DEFAULT_PRIMARY, DEFAULT_PRIMARY_DARK};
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

/// Email configuration (`[email]`). See `site/content/docs/operations/messaging.mdx`.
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

/// How mails look: the email-safe subset of the resolved brand (design-system section 7). Solid
/// `#rrggbb` values only: the accent's step 9 and its label for the button, step 11 for links, the
/// same three for dark mode; the brand's font stack (system fallbacks are appended); the corner
/// radius for buttons, the card and the code box, capped at [`MAX_RADIUS_PX`]; the logo; and the
/// operator's words (`email.<kind>.subject`, `email.<kind>.intro`, `email.footer`; see
/// `branding::texts`). The brand's backgrounds are not used: a mail keeps the neutral page.
///
/// A colour that is not `#rgb`/`#rrggbb` (an empty one included) falls back to one worked out from
/// `primary_color`, or to Lullaby's own; build it with [`EmailLook::from_scales`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EmailLook {
    /// The button fill: accent step 9, light.
    pub primary_color: String,
    /// The label colour on `primary_color`.
    pub on_primary: String,
    /// Links: accent step 11, light.
    pub link_color: String,
    /// The button fill in dark mode: accent step 9, dark.
    pub primary_color_dark: String,
    /// The label colour on `primary_color_dark`.
    pub on_primary_dark: String,
    /// Links in dark mode: accent step 11, dark.
    pub link_color_dark: String,
    /// The brand's CSS font stack; the mail appends system fallbacks. Empty: Instrument Sans.
    pub font_stack: String,
    /// The CSS font stack of the product name at the top (the brand's titles); the mail appends system
    /// fallbacks. Empty: the text stack.
    pub heading_font_stack: String,
    /// The corner radius of buttons, the card and the code box, in px. More than
    /// [`MAX_RADIUS_PX`] is drawn at [`MAX_RADIUS_PX`].
    pub radius_px: u8,
    /// An absolute https address of the logo shown at the top (mail clients need an absolute
    /// address).
    pub logo_url: Option<String>,
    pub texts: std::collections::BTreeMap<String, String>,
}

/// The largest corner radius a mail draws: mail clients clip larger ones.
pub const MAX_RADIUS_PX: u8 = 12;

impl EmailLook {
    /// The look of a resolved brand: its scales' accent steps 9 (with its label) and 11, light
    /// and dark; its font stack and its heading stack; corners of radius step 3 (12px at the default) times the brand's radius factor
    /// ([`crate::branding::Corners::radius_factor`]), capped at
    /// [`MAX_RADIUS_PX`]; its logo (an absolute address) and its words.
    pub fn from_scales(
        scales: &crate::branding::color::BrandScales,
        font_stack: &str,
        heading_font_stack: &str,
        radius_factor: f64,
        logo_url: Option<String>,
        texts: std::collections::BTreeMap<String, String>,
    ) -> EmailLook {
        let step = |s: &crate::branding::color::SchemeScales, n: usize| {
            s.accent.solid.get(n - 1).cloned().unwrap_or_default()
        };
        EmailLook {
            primary_color: step(&scales.light, 9),
            on_primary: scales.light.on_solid.clone(),
            link_color: step(&scales.light, 11),
            primary_color_dark: step(&scales.dark, 9),
            on_primary_dark: scales.dark.on_solid.clone(),
            link_color_dark: step(&scales.dark, 11),
            font_stack: font_stack.to_string(),
            heading_font_stack: heading_font_stack.to_string(),
            radius_px: radius_px(radius_factor),
            logo_url,
            texts,
        }
    }
}

/// `round(12 × factor)` px (radius step 3 at the default factor), at most [`MAX_RADIUS_PX`]: email clients clip larger
/// corners. A factor that is not a number is the default.
fn radius_px(factor: f64) -> u8 {
    if !factor.is_finite() {
        return DEFAULT_RADIUS_PX;
    }
    // Clamped to 0–12 first, so the conversion cannot truncate.
    (12.0 * factor).round().clamp(0.0, f64::from(MAX_RADIUS_PX)) as u8
}

/// Lullaby's own look, used when a mail has none: the button is the web's primary (navy with a cream label in light,
/// cream with an ink label in dark), and links are accent step 11 of
/// [`crate::branding::color::default_scales`], light and dark (a test keeps them equal to the web token table).
pub(crate) const DEFAULT_BUTTON: &str = "#0c1240";
pub(crate) const DEFAULT_ON_BUTTON: &str = "#fbf3e0";
const DEFAULT_LINK: &str = "#324bc2";
pub(crate) const DEFAULT_BUTTON_DARK: &str = "#fbf3e0";
pub(crate) const DEFAULT_ON_BUTTON_DARK: &str = "#070b24";
const DEFAULT_LINK_DARK: &str = "#b6c4fd";
const DEFAULT_FONT: &str = "Instrument Sans";
const DEFAULT_RADIUS_PX: u8 = 12;

/// The fixed neutrals of every mail (the hosted frame's grey steps 12, 11, 6 and 1, and the
/// card), light and dark. With the look's six colours they are the only colours a mail carries.
pub(crate) mod neutral {
    pub const INK: &str = "#0c1240";
    /// Secondary text and the footer: 4.5:1 or better on the page and the card.
    pub const MUTED: &str = "#4a5075";
    pub const HAIRLINE: &str = "#ebe7dd";
    pub const PAGE: &str = "#f8f6f1";
    pub const CARD: &str = "#fffdf7";
    pub const INK_DARK: &str = "#fbf3e0";
    pub const MUTED_DARK: &str = "#b9c3ef";
    pub const HAIRLINE_DARK: &str = "#202542";
    pub const PAGE_DARK: &str = "#070b24";
    pub const CARD_DARK: &str = "#10163a";
    #[cfg(test)]
    pub const ALL: [&str; 10] = [
        INK,
        MUTED,
        HAIRLINE,
        PAGE,
        CARD,
        INK_DARK,
        MUTED_DARK,
        HAIRLINE_DARK,
        PAGE_DARK,
        CARD_DARK,
    ];
}

/// The monospace stack of a code.
const CODE_FONT: &str = "ui-monospace, Menlo, Consolas, 'Courier New', monospace";

/// Every colour, the font and the radius of one mail, resolved from its look: all `#rrggbb`, the
/// font a sanitised family list.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Palette {
    button: String,
    on_button: String,
    link: String,
    button_dark: String,
    on_button_dark: String,
    link_dark: String,
    font: String,
    /// The product name's stack: the text stack when the look has no heading stack.
    heading_font: String,
    /// The button's 1px edge: its label 40% over its fill, light and dark.
    button_border: String,
    button_border_dark: String,
    radius: u8,
}

/// The button's edge: `label` mixed 40% over `fill`, as solid hex (mail needs solid colours). It keeps the
/// button's edge in clients that force-invert colours.
fn button_border(fill: crate::branding::color::Rgb, label: crate::branding::color::Rgb) -> String {
    fill.mix(label, 0.4).hex()
}

/// Family names that only Lullaby's own pages define (by `@font-face`); dropped from mail stacks.
const WEB_ONLY_FACES: [&str; 1] = ["Fraunces Lullaby"];

/// `raw` as a CSS font-family list that is safe in a `style` attribute, with system fallbacks
/// before its generic family: names of letters, digits, spaces, `-` and `_` only (quoted when
/// they hold a space); anything else is dropped, and so are [`WEB_ONLY_FACES`]. Nothing usable:
/// Instrument Sans.
fn font_family(raw: &str) -> String {
    const GENERIC: [&str; 5] = ["sans-serif", "serif", "monospace", "cursive", "fantasy"];
    let mut names: Vec<String> = raw
        .split(',')
        .map(|n| n.trim().trim_matches(|c| c == '\'' || c == '"').trim())
        .filter(|n| {
            !n.is_empty()
                && n.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_'))
        })
        .map(str::to_string)
        .collect();
    let generic = names
        .iter()
        .find_map(|n| GENERIC.iter().find(|g| n.eq_ignore_ascii_case(g)).copied())
        .unwrap_or("sans-serif");
    names.retain(|n| !GENERIC.iter().any(|g| n.eq_ignore_ascii_case(g)));
    // A face that exists only as Lullaby's web font can never load in a mail client, and its name would put the
    // product's name into a white-labelled mail.
    names.retain(|n| !WEB_ONLY_FACES.iter().any(|w| n.eq_ignore_ascii_case(w)));
    if names.is_empty() {
        names.push(DEFAULT_FONT.to_string());
    }
    let fallbacks: &[&str] = match generic {
        "serif" => &["Georgia", "Times New Roman"],
        "monospace" => &["Menlo", "Consolas", "Courier New"],
        _ => &[
            "-apple-system",
            "BlinkMacSystemFont",
            "Segoe UI",
            "Roboto",
            "Helvetica",
            "Arial",
        ],
    };
    for f in fallbacks {
        if !names.iter().any(|n| n.eq_ignore_ascii_case(f)) {
            names.push((*f).to_string());
        }
    }
    names.push(generic.to_string());
    names
        .iter()
        .map(|n| {
            if n.contains(' ') || n.starts_with(|c: char| c.is_ascii_digit()) {
                format!("'{n}'")
            } else {
                n.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

impl Palette {
    /// Lullaby's own look.
    fn lullaby() -> Self {
        use crate::branding::color::Rgb;
        let rgb = |hex: &str| Rgb::parse(hex).unwrap_or(Rgb(0, 0, 0));
        Palette {
            button: DEFAULT_BUTTON.to_string(),
            on_button: DEFAULT_ON_BUTTON.to_string(),
            link: DEFAULT_LINK.to_string(),
            button_dark: DEFAULT_BUTTON_DARK.to_string(),
            on_button_dark: DEFAULT_ON_BUTTON_DARK.to_string(),
            link_dark: DEFAULT_LINK_DARK.to_string(),
            font: font_family(DEFAULT_FONT),
            heading_font: font_family(crate::branding::Font::Default.display_stack()),
            button_border: button_border(rgb(DEFAULT_BUTTON), rgb(DEFAULT_ON_BUTTON)),
            button_border_dark: button_border(
                rgb(DEFAULT_BUTTON_DARK),
                rgb(DEFAULT_ON_BUTTON_DARK),
            ),
            radius: DEFAULT_RADIUS_PX,
        }
    }

    /// `look`'s values, each checked: a fill falls back to the primary colour (or its dark
    /// variant) or Lullaby's; a label to the one that reads on its fill; a link that would not
    /// reach 4.5:1 on the page it sits on to the ink. A look whose step 9 is the default accent in both themes (no
    /// accent of its own; a brand that set only one theme's colour has its own) gets Lullaby's navy and cream
    /// button, with the label that goes with it.
    fn of(look: &EmailLook) -> Self {
        use crate::branding::color::{contrast, dark_variant, on_color, Rgb};
        let rgb = |hex: &str| Rgb::parse(hex).unwrap_or(Rgb(0, 0, 0));
        let primary = Rgb::parse(&look.primary_color);
        let label = |raw: &str, fill: Rgb| match Rgb::parse(raw) {
            Some(l) if contrast(l, fill) >= 4.5 => l.hex(),
            _ => on_color(fill).to_string(),
        };
        let readable = |c: Rgb, on: &[&str], ink: &str| {
            if on.iter().all(|bg| contrast(c, rgb(bg)) >= 4.5) {
                c.hex()
            } else {
                ink.to_string()
            }
        };
        let accent = primary.unwrap_or_else(|| rgb(DEFAULT_PRIMARY));
        let accent_dark = Rgb::parse(&look.primary_color_dark)
            .or_else(|| primary.map(dark_variant))
            .unwrap_or_else(|| rgb(DEFAULT_PRIMARY_DARK));
        let default_accent =
            accent == rgb(DEFAULT_PRIMARY) && accent_dark == rgb(DEFAULT_PRIMARY_DARK);
        let (button, button_dark) = if default_accent {
            (rgb(DEFAULT_BUTTON), rgb(DEFAULT_BUTTON_DARK))
        } else {
            (accent, accent_dark)
        };
        let (on_button, on_button_dark) = if default_accent {
            (rgb(DEFAULT_ON_BUTTON), rgb(DEFAULT_ON_BUTTON_DARK))
        } else {
            (
                rgb(&label(&look.on_primary, button)),
                rgb(&label(&look.on_primary_dark, button_dark)),
            )
        };
        let link = Rgb::parse(&look.link_color)
            .or(primary)
            .unwrap_or_else(|| rgb(DEFAULT_LINK));
        let link_dark = Rgb::parse(&look.link_color_dark)
            .or(Rgb::parse(&look.primary_color_dark))
            .or_else(|| primary.map(dark_variant))
            .unwrap_or_else(|| rgb(DEFAULT_LINK_DARK));
        let font = if look.font_stack.trim().is_empty() {
            DEFAULT_FONT
        } else {
            &look.font_stack
        };
        let heading_font = if look.heading_font_stack.trim().is_empty() {
            font_family(font)
        } else {
            font_family(&look.heading_font_stack)
        };
        Palette {
            button: button.hex(),
            on_button: on_button.hex(),
            link: readable(link, &[neutral::CARD, neutral::PAGE], neutral::INK),
            button_dark: button_dark.hex(),
            on_button_dark: on_button_dark.hex(),
            link_dark: readable(
                link_dark,
                &[neutral::CARD_DARK, neutral::PAGE_DARK],
                neutral::INK_DARK,
            ),
            font: font_family(font),
            heading_font,
            button_border: button_border(button, on_button),
            button_border_dark: button_border(button_dark, on_button_dark),
            radius: look.radius_px.min(MAX_RADIUS_PX),
        }
    }

    /// `body` (the card's content, every value already escaped) with each part's inline style:
    /// the light values, for clients that ignore `<style>`. A value can never carry one of these
    /// markers: escaping turns its `<` and `"` into entities.
    fn style(&self, body: &str) -> String {
        let r = self.radius;
        let (button, on, link, font) = (&self.button, &self.on_button, &self.link, &self.font);
        let edge = &self.button_border;
        let (ink, muted, hair, page) = (
            neutral::INK,
            neutral::MUTED,
            neutral::HAIRLINE,
            neutral::PAGE,
        );
        [
            ("<p>", r#"<p style="margin: 0 0 16px;">"#.to_string()),
            ("<ul>", r#"<ul style="margin: 0 0 16px; padding-left: 20px;">"#.to_string()),
            (
                r#"class="lx-btn-row""#,
                r#"class="lx-btn-row" role="presentation" align="center" cellpadding="0" cellspacing="0" border="0" style="margin: 24px auto;""#.to_string(),
            ),
            (
                r#"class="lx-btn-cell""#,
                format!(
                    r#"class="lx-btn-cell" align="center" bgcolor="{button}" style="background-color: {button}; border-radius: {r}px;""#
                ),
            ),
            (
                r#"class="lx-btn""#,
                format!(
                    r#"class="lx-btn" style="display: inline-block; padding: 12px 24px; font-family: {font}; font-size: 16px; font-weight: 600; line-height: 1.25; color: {on}; background-color: {button}; border: 1px solid {edge}; border-radius: {r}px; text-decoration: none;""#
                ),
            ),
            (
                r#"class="lx-code-row""#,
                r#"class="lx-code-row" style="margin: 24px 0; text-align: center;""#.to_string(),
            ),
            (
                r#"class="lx-code""#,
                format!(
                    r#"class="lx-code" style="display: inline-block; padding: 12px 20px; font-family: {CODE_FONT}; font-size: 28px; font-weight: 700; letter-spacing: 6px; color: {ink}; background-color: {page}; border: 1px solid {hair}; border-radius: {r}px;""#
                ),
            ),
            (
                r#"class="lx-link-row""#,
                r#"class="lx-link-row" style="margin: 0 0 16px; word-break: break-all;""#
                    .to_string(),
            ),
            (
                r#"class="lx-link""#,
                format!(r#"class="lx-link" style="color: {link}; text-decoration: underline;""#),
            ),
            (
                r#"class="lx-box""#,
                format!(
                    r#"class="lx-box" role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin: 0 0 16px; border-collapse: separate; background-color: {page}; border: 1px solid {hair}; border-radius: {r}px;""#
                ),
            ),
            (
                r#"class="lx-muted""#,
                format!(r#"class="lx-muted" style="padding: 8px 16px; color: {muted};""#),
            ),
            (
                r#"class="lx-value""#,
                r#"class="lx-value" style="padding: 8px 16px; font-weight: 600;""#.to_string(),
            ),
        ]
        .iter()
        .fold(body.to_string(), |out, (marker, styled)| {
            out.replace(marker, styled)
        })
    }

    /// The `<style>` block: dark mode for clients that honour `prefers-color-scheme`, and the
    /// same for Outlook.com's dark mode (`[data-ogsc]` for text, `[data-ogsb]` for backgrounds).
    fn dark_css(&self) -> String {
        use neutral::{CARD_DARK, HAIRLINE_DARK, INK_DARK, MUTED_DARK, PAGE_DARK};
        let (button, on, link) = (&self.button_dark, &self.on_button_dark, &self.link_dark);
        let edge = &self.button_border_dark;
        // `text` and `bg` prefix each selector: nothing, or Outlook.com's attribute and a space.
        let rules = |text: &str, bg: &str| {
            format!(
                "{bg}.lx-page {{ background-color: {PAGE_DARK} !important; }}
{bg}.lx-card {{ background-color: {CARD_DARK} !important; border-color: {HAIRLINE_DARK} !important; }}
{bg}.lx-code, {bg}.lx-box {{ background-color: {PAGE_DARK} !important; border-color: {HAIRLINE_DARK} !important; }}
{bg}.lx-btn-cell, {bg}.lx-btn {{ background-color: {button} !important; border-color: {edge} !important; }}
{text}.lx-text, {text}.lx-code {{ color: {INK_DARK} !important; }}
{text}.lx-muted {{ color: {MUTED_DARK} !important; }}
{text}.lx-link {{ color: {link} !important; }}
{text}.lx-btn {{ color: {on} !important; }}"
            )
        };
        format!(
            ":root {{ color-scheme: light dark; supported-color-schemes: light dark; }}
@media (prefers-color-scheme: dark) {{
{}
}}
{}",
            rules("", ""),
            rules("[data-ogsc] ", "[data-ogsb] ")
        )
    }
}

impl EmailBrand<'_> {
    fn text(&self, key: &str) -> Option<String> {
        self.look
            .and_then(|l| l.texts.get(key))
            .filter(|t| !t.trim().is_empty())
            .map(|t| t.replace("{product}", self.product_name))
    }

    /// Every colour, the font and the radius of this brand's mails.
    fn palette(&self) -> Palette {
        self.look.map(Palette::of).unwrap_or_else(Palette::lullaby)
    }

    /// The logo's address, when it may be an image source (https, or the hosted pages' own
    /// origin), escaped for the attribute.
    fn logo(&self) -> Option<String> {
        let raw = self.look.and_then(|l| l.logo_url.as_deref())?;
        crate::html::safe_url(raw, self.base_url)
    }
}

/// The parts of a card's content that the layout styles ([`Palette::style`]). Every argument is
/// already HTML: a link checked by [`crate::html::safe_url`], text escaped.
pub(crate) mod markup {
    /// A call to action: a bulletproof button (a table cell and its link, both filled).
    pub(crate) fn button(href: &str, label: &str) -> String {
        format!(
            r#"<table class="lx-btn-row"><tr><td class="lx-btn-cell"><a class="lx-btn" href="{href}">{label}</a></td></tr></table>"#
        )
    }

    /// A one-time code in its box.
    pub(crate) fn code(code: &str) -> String {
        format!(r#"<p class="lx-code-row"><span class="lx-code">{code}</span></p>"#)
    }

    /// A link written out, for clients where the button does not work.
    pub(crate) fn link(href: &str) -> String {
        format!(r#"<p class="lx-link-row"><a class="lx-link" href="{href}">{href}</a></p>"#)
    }
}

/// The default subject of the emails of `kind` (`EmailTemplate::kind`), for the console's text
/// editor; `{product}` stands for the product name.
pub fn default_subject(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "email_verification" => "Verify your email address",
        "password_reset" => "Reset your password",
        "new_sign_in" => "New sign-in to your account",
        "password_changed" => "Your password was changed",
        "two_factor_enabled" => "Two-factor authentication enabled",
        "two_factor_disabled" => "Two-factor authentication disabled",
        "account_deletion_scheduled" => "Account deletion scheduled",
        "welcome" => "Welcome to {product}",
        "email_change" => "Confirm your new email address",
        "account_recovery" => "Account recovery request",
        "organization_invitation" => "You have been invited to join an organization",
        "user_invitation" => "You have been invited to {product}",
        "email_code" => "Your {product} sign-in code",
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
            Self::LoginNotification { .. } => "New sign-in to your account",
            Self::PasswordChanged { .. } => "Your password was changed",
            Self::TwoFactorEnabled { .. } => "Two-factor authentication enabled",
            Self::TwoFactorDisabled { .. } => "Two-factor authentication disabled",
            Self::AccountDeletionScheduled { .. } => "Account deletion scheduled",
            Self::Welcome { .. } => "Welcome to {product}",
            Self::EmailChange { .. } => "Confirm your new email address",
            Self::AccountRecovery { .. } => "Account recovery request",
            Self::OrganizationInvitation { .. } => "You have been invited to join an organization",
            Self::UserInvitation { .. } => "You have been invited to {product}",
            Self::EmailOtp { .. } => "Your {product} sign-in code",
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
        let pal = brand.palette();
        let body = pal.style(&body);
        let product = escape_html(brand.product_name);
        let (font, heading, r) = (&pal.font, &pal.heading_font, pal.radius);
        let (ink, muted, hair, page, card) = (
            neutral::INK,
            neutral::MUTED,
            neutral::HAIRLINE,
            neutral::PAGE,
            neutral::CARD,
        );
        let header = match brand.logo() {
            Some(logo) => format!(
                r#"<img src="{logo}" alt="{product}" height="40" style="display: block; height: auto; max-height: 40px; max-width: 200px; border: 0;">"#
            ),
            None => format!(
                r#"<span class="lx-text" style="font-family: {heading}; font-size: 20px; font-weight: 500; line-height: 1.3; color: {ink};">{product}</span>"#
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
        // A translated mail's language is one of `crate::i18n::SUPPORTED`; every other is English.
        let lang = if translated { locale } else { "en" };
        let title = escape_html(&self.subject_in(brand, locale));
        let css = pal.dark_css();
        format!(
            r#"<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="color-scheme" content="light dark">
<meta name="supported-color-schemes" content="light dark">
<title>{title}</title>
<style>
{css}
</style>
</head>
<body class="lx-page" style="margin: 0; padding: 0; background-color: {page};">
<table role="presentation" class="lx-page" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="{page}" style="background-color: {page};">
<tr><td align="center" style="padding: 32px 16px;">
<table role="presentation" width="600" cellpadding="0" cellspacing="0" border="0" style="width: 100%; max-width: 600px;">
<tr><td align="center" style="padding: 0 0 24px;">{header}</td></tr>
<tr><td class="lx-card lx-text" bgcolor="{card}" style="background-color: {card}; border: 1px solid {hair}; border-radius: {r}px; padding: 32px; font-family: {font}; font-size: 16px; line-height: 1.6; color: {ink};">
{body}
</td></tr>
<tr><td class="lx-muted lx-footer" align="center" style="padding: 24px 16px 0; font-family: {font}; font-size: 13px; line-height: 1.5; color: {muted};">{footer}</td></tr>
</table>
</td></tr>
</table>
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
                let button = markup::button(verification_url, "Verify email");
                let link_line = markup::link(verification_url);
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>Confirm your email address with the button below.</p>
                    {button}
                    <p>Or copy and paste this link into your browser:</p>
                    {link_line}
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
                let button = markup::button(reset_url, "Reset password");
                let link_line = markup::link(reset_url);
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>We received a request to reset your password. Use the button below to choose a new one.</p>
                    {button}
                    <p>Or copy and paste this link into your browser:</p>
                    {link_line}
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
                let loc = location
                    .as_ref()
                    .map(|l| {
                        format!(
                            r#"<tr><td class="lx-muted">Location</td><td class="lx-value">{l}</td></tr>"#
                        )
                    })
                    .unwrap_or_default();
                let button = markup::button(&security_url, "Secure my account");
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>We detected a new sign-in to your {product} account:</p>
                    <table class="lx-box">
                        <tr><td class="lx-muted">Time</td><td class="lx-value">{timestamp}</td></tr>
                        <tr><td class="lx-muted">Device</td><td class="lx-value">{user_agent}</td></tr>
                        <tr><td class="lx-muted">IP address</td><td class="lx-value">{ip_address}</td></tr>
                        {loc}
                    </table>
                    <p>If this was you, no action is needed.</p>
                    <p><strong>If you don't recognize this sign-in</strong>, secure your account now.</p>
                    {button}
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
                    <p>If you didn't change your password, contact support now.</p>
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
                    <p>If you didn't enable this, contact support now.</p>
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
                let button = markup::button(cancel_url, "Cancel deletion");
                let link_line = markup::link(cancel_url);
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>Your account deletion has been scheduled for {deletion_date}.</p>
                    <p>After this date, all your data will be permanently deleted.</p>
                    {button}
                    <p>Or copy and paste this link into your browser:</p>
                    {link_line}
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
                let button = markup::button(verify_url, "Confirm email change");
                let link_line = markup::link(verify_url);
                format!(
                    r#"
                    <p>Hi,</p>
                    <p>A request was made to change the email on the {product} account using <strong>{old_email}</strong> to this address.</p>
                    {button}
                    <p>Or copy and paste this link into your browser:</p>
                    {link_line}
                    <p>This link expires in 1 hour. If you didn't request this, ignore this email.</p>
                "#
                )
            }
            Self::AccountRecovery {
                account_email,
                recovery_url,
            } => {
                let button = markup::button(recovery_url, "Recover account");
                let link_line = markup::link(recovery_url);
                format!(
                    r#"
                    <p>Hi,</p>
                    <p>A recovery request was made for the {product} account <strong>{account_email}</strong>.</p>
                    {button}
                    <p>Or copy and paste this link into your browser:</p>
                    {link_line}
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
                let button = markup::button(accept_url, "Accept invitation");
                let link_line = markup::link(accept_url);
                format!(
                    r#"
                    <p>Hi,</p>
                    <p><strong>{inviter_name}</strong> invited you to join <strong>{org_name}</strong> on {product}.</p>
                    {button}
                    <p>Or copy and paste this link into your browser:</p>
                    {link_line}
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
                let button = markup::button(link, "Set my password");
                let link_line = markup::link(link);
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>An administrator created a {product} account for this email address. Choose a password to start using it.</p>
                    {button}
                    <p>Or copy and paste this link into your browser:</p>
                    {link_line}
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
                let code_box = markup::code(otp_code);
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>Your sign-in code is:</p>
                    {code_box}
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
                let code_box = markup::code(otp_code);
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>Your code to link your {product} account to your organization's sign-in is:</p>
                    {code_box}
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
                let button = markup::button(link_url, "Open the setup page");
                let link_line = markup::link(link_url);
                format!(
                    r#"
                    <p>Hi,</p>
                    <p>An owner of <strong>{org_name}</strong> asked you to set up the organization's single sign-on with {product}.</p>
                    {button}
                    <p>Or copy and paste this link into your browser:</p>
                    {link_line}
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
                let code_box = markup::code(otp_code);
                format!(
                    r#"
                    <p>Hi,</p>
                    <p>Your code to open the single sign-on setup link is:</p>
                    {code_box}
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
                    <p>Nothing changes until an owner approves it. Sign in to {product} and open the organization's single sign-on page to review it with your passkey or authenticator app. If you didn't expect this, don't approve it, and check who administers the organization.</p>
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
                let button = markup::button(link, "Sign in");
                let link_line = markup::link(link);
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>Use the button below to sign in to {product}. No password needed.</p>
                    {button}
                    <p>Or copy and paste this link into your browser:</p>
                    {link_line}
                    <p>This link expires in {expires_in_minutes} minutes and works once.</p>
                    <p>If you didn't request it, you can safely ignore this email. Don't forward it: anyone with the link can sign in.</p>
                "#
                )
            }
            Self::MagicLinkSignUp {
                link,
                expires_in_minutes,
            } => {
                let button = markup::button(link, "Create my account");
                let link_line = markup::link(link);
                format!(
                    r#"
                    <p>Hi,</p>
                    <p>Someone asked to sign in to {product} with this email address, and there is no account for it yet. Use the button below to create one.</p>
                    {button}
                    <p>Or copy and paste this link into your browser:</p>
                    {link_line}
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
                let code_box = markup::code(code);
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>Use this code to confirm that you want to delete your account:</p>
                    {code_box}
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
                format!("{g}\n\nYour sign-in code: {otp_code}\n\nExpires in {expires_in_minutes} minutes.")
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
                format!("{g}\n\nA change to the single sign-on of {org_name} is waiting for an owner's approval:\n\n{lines}\nNothing changes until an owner approves it. Sign in to {product} and open the organization's single sign-on page to review it with your passkey or authenticator app. If you didn't expect this, don't approve it, and check who administers the organization.")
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

    /// The brand's colours, logo and words reach every mail: the button takes the primary
    /// colour and its label, links the link colour (a pale one falls back to the ink), the logo
    /// replaces the name, and the subject, the opening line and the footer follow the overrides,
    /// escaped.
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
            ..super::EmailLook::default()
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
        assert!(html.contains(r#"class="lx-code" style="#), "{html}");
        assert!(html.contains(">123456</span>"), "{html}");
        assert!(html
            .contains(r#"<img src="https://id.acme.example/branding/assets/abc.png" alt="Acme""#));
        assert!(
            html.contains(
                "<p style=\"margin: 0 0 16px;\">Hi,</p>\n                    <p style=\"margin: 0 0 16px;\">Thanks for using &lt;Acme&gt;.</p>"
            ),
            "{html}"
        );
        assert!(html.contains(">Acme Inc, 1 Main St</td>"), "{html}");
        assert!(code
            .render_text(&brand)
            .starts_with("Hi,\n\nThanks for using <Acme>.\n\n"));

        let reset = EmailTemplate::PasswordReset {
            user_name: None,
            reset_url: "https://id.acme.example/r".into(),
            expires_in_hours: 1,
        };
        let html = reset.render_html(&brand);
        assert!(
            html.contains("color: #ffffff; background-color: #0b1f4d;"),
            "{html}"
        );
        assert!(
            html.contains(r#"class="lx-link" style="color: #0b1f4d;"#),
            "no link colour given: the primary colour, which reads on white"
        );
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
        let html = reset.render_html(&brand);
        assert!(html.contains("color: #1a1a22; background-color: #fde68a;"));
        assert!(
            html.contains(r#"class="lx-link" style="color: #0c1240;"#),
            "a pale colour is not used for text: {html}"
        );
        assert!(html.contains(r#"<span class="lx-text" style="#));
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
            link_color: "#fff\" onmouseover=\"alert(1)".into(),
            primary_color_dark: "red;background:url(javascript:alert(1))".into(),
            on_primary_dark: "\"><script>alert(1)</script>".into(),
            link_color_dark: "}</style><script>alert(1)</script>".into(),
            font_stack: "x;background:url(javascript:alert(1))\"><script>alert(1)</script>".into(),
            heading_font_stack: "y;background:url(javascript:alert(1))\" onload=\"x, '</style><script>alert(1)</script>"
                .into(),
            radius_px: 255,
            logo_url: Some(EVIL_URL.into()),
            texts,
        };
        let valid_colour_bad_label = super::EmailLook {
            primary_color: "#0B1F4D".into(),
            on_primary: "\"><script>alert(1)</script>".into(),
            font_stack: "Avenir\" onload=\"x, 'Segoe UI'".into(),
            heading_font_stack: "Charter\" onload=\"x, Georgia".into(),
            logo_url: Some("\"><img src=x onerror=1>".into()),
            ..super::EmailLook::default()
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
                    "onload=",
                    "</style><script",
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
            ..super::EmailLook::default()
        };
        let brand = EmailBrand {
            look: Some(&look),
            ..brand
        };
        let html = local.render_html(&brand);
        assert!(
            html.contains("color: #ffffff; background-color: #0b1f4d;"),
            "the fill normalised, the label worked out from it: {html}"
        );
        assert!(html.contains(r#"<img src="http://localhost:3005/branding/assets/a.png""#));
    }

    /// One mail of every kind with ordinary values: every link on the hosted pages' origin, every
    /// code six digits.
    fn every_kind_benign() -> Vec<EmailTemplate> {
        use super::CertificateKind;
        let name = || Some("Asha".to_string());
        let url = |path: &str| format!("https://id.example.test/{path}");
        vec![
            EmailTemplate::Verification {
                user_name: name(),
                verification_url: url("verify-email?token=v1"),
                expires_in_hours: 24,
            },
            EmailTemplate::PasswordReset {
                user_name: name(),
                reset_url: url("password/reset/r1"),
                expires_in_hours: 1,
            },
            EmailTemplate::LoginNotification {
                user_name: name(),
                ip_address: "203.0.113.5".into(),
                user_agent: "Firefox on macOS".into(),
                timestamp: "27 Nov 2026, 09:00 UTC".into(),
                location: Some("Pune".into()),
            },
            EmailTemplate::PasswordChanged {
                user_name: name(),
                timestamp: "27 Nov 2026".into(),
            },
            EmailTemplate::TwoFactorEnabled {
                user_name: name(),
                method: "an authenticator app".into(),
            },
            EmailTemplate::TwoFactorDisabled { user_name: name() },
            EmailTemplate::AccountDeletionScheduled {
                user_name: name(),
                deletion_date: "4 Dec 2026".into(),
                cancel_url: url("account/deletion/cancel/c1"),
            },
            EmailTemplate::Welcome { user_name: name() },
            EmailTemplate::EmailChange {
                old_email: "old@example.com".into(),
                verify_url: url("email-change/e1"),
            },
            EmailTemplate::AccountRecovery {
                account_email: "asha@example.com".into(),
                recovery_url: url("recover/a1"),
            },
            EmailTemplate::OrganizationInvitation {
                org_name: "Apollo".into(),
                inviter_name: "Ravi".into(),
                accept_url: url("invite/i1"),
                expires_in_hours: 168,
            },
            EmailTemplate::UserInvitation {
                user_name: name(),
                set_password_url: url("password/reset/u1"),
                expires_in_days: 7,
            },
            EmailTemplate::EmailOtp {
                user_name: name(),
                otp_code: "482913".into(),
                expires_in_minutes: 10,
            },
            EmailTemplate::AccountLinkCode {
                user_name: name(),
                otp_code: "482914".into(),
                expires_in_minutes: 10,
            },
            EmailTemplate::SetupLinkCode {
                otp_code: "482915".into(),
                expires_in_minutes: 10,
            },
            EmailTemplate::SetupLinkInvite {
                org_name: "Apollo".into(),
                link_url: url("org-setup/s1"),
                expires_on: "8 Dec 2026".into(),
                allows: vec!["Add and verify the organization's domains".into()],
            },
            EmailTemplate::SecurityNotice {
                user_name: name(),
                headline: "A passkey was added".into(),
                detail: "It can sign in to your account.".into(),
            },
            EmailTemplate::SsoChangeRequested {
                user_name: name(),
                org_name: "Apollo".into(),
                changes: vec!["client_secret: changed".into()],
            },
            EmailTemplate::SsoCertificateExpiring {
                user_name: name(),
                org_name: "Apollo".into(),
                expires_on: "30 Nov 2026".into(),
                days_left: Some(3),
                kind: CertificateKind::Idp,
            },
            EmailTemplate::MagicLink {
                user_name: name(),
                link: url("magic/m1"),
                expires_in_minutes: 15,
            },
            EmailTemplate::MagicLinkSignUp {
                link: url("magic/m2"),
                expires_in_minutes: 15,
            },
            EmailTemplate::AccountDeletionCode {
                user_name: name(),
                code: "482916".into(),
                expires_in_minutes: 10,
            },
            EmailTemplate::ErasureNotice {
                user_name: name(),
                scheduled_for: "29 Nov 2026, 12:00 UTC".into(),
                cancel_hint: "Sign in to keep it.".into(),
            },
            EmailTemplate::TestMessage,
        ]
    }

    /// A branded look as `branding_runtime::email_look` builds it: a teal accent's scales, a
    /// humanist font and the pill factor (which the cap turns into 12px).
    fn teal_look() -> super::EmailLook {
        use crate::branding::color::{generate, BrandScales, Rgb, Scheme};
        let teal = Rgb(0x0f, 0x76, 0x6e);
        let scales = BrandScales {
            light: generate(Scheme::Light, teal, None),
            dark: generate(Scheme::Dark, teal, None),
        };
        super::EmailLook::from_scales(
            &scales,
            "Seravek, 'Gill Sans Nova', Ubuntu, Calibri, sans-serif",
            "Seravek, 'Gill Sans Nova', Ubuntu, Calibri, sans-serif",
            4.0,
            None,
            std::collections::BTreeMap::new(),
        )
    }

    /// Every `#rgb`/`#rrggbb` in `html`, lower case (an entity such as `&#39;` is not one).
    fn colours_in(html: &str) -> Vec<String> {
        let bytes = html.as_bytes();
        let mut out = Vec::new();
        for (i, _) in html.match_indices('#') {
            if i > 0 && bytes[i - 1] == b'&' {
                continue;
            }
            let run = html[i + 1..]
                .bytes()
                .take_while(u8::is_ascii_hexdigit)
                .count();
            if run == 3 || run == 6 {
                out.push(html[i..=i + run].to_ascii_lowercase());
            }
        }
        out
    }

    /// The look's six colours, lower case (all of them `#rrggbb`).
    fn look_colours(l: &super::EmailLook) -> Vec<String> {
        [
            &l.primary_color,
            &l.on_primary,
            &l.link_color,
            &l.primary_color_dark,
            &l.on_primary_dark,
            &l.link_color_dark,
        ]
        .iter()
        .map(|c| c.to_ascii_lowercase())
        .collect()
    }

    /// Every rendered mail: each kind, in English, and the translated ones in Hindi.
    fn every_rendering(brand: &EmailBrand<'_>) -> Vec<(String, String, String)> {
        let mut out = Vec::new();
        for t in every_kind_benign() {
            for locale in ["en", "hi"] {
                if locale != "en" && !crate::email_i18n::is_localized(&t) {
                    continue;
                }
                out.push((
                    format!("{} ({locale})", t.kind()),
                    t.render_html_in(brand, locale),
                    t.render_text_in(brand, locale),
                ));
            }
        }
        out
    }

    /// The default look is Lullaby's own: `from_scales` of the default scales gives the same
    /// colours, and a mail with no look carries them.
    #[test]
    fn the_default_look_is_lullabys_own_scales() {
        let own = super::EmailLook::from_scales(
            &crate::branding::color::default_scales(),
            "Instrument Sans",
            crate::branding::Font::Default.display_stack(),
            1.5,
            None,
            std::collections::BTreeMap::new(),
        );
        assert_eq!(super::Palette::of(&own), super::Palette::lullaby());
        // The look carries the accent's steps; the mail turns them into the web's navy and cream button.
        assert_eq!(
            look_colours(&own),
            ["#2b3fd0", "#ffffff", "#324bc2", "#8fa2ff", "#1a1a22", "#b6c4fd"]
        );
        let pal = super::Palette::lullaby();
        assert_eq!(
            [
                &pal.button,
                &pal.on_button,
                &pal.button_dark,
                &pal.on_button_dark
            ],
            ["#0c1240", "#fbf3e0", "#fbf3e0", "#070b24"]
        );
        // The neutrals are grey steps 12, 11, 6 and 1 of the default scales (the card is the web's paper white).
        let scales = crate::branding::color::default_scales();
        for (neutral, step) in [
            (super::neutral::INK, &scales.light.gray.solid[11]),
            (super::neutral::MUTED, &scales.light.gray.solid[10]),
            (super::neutral::HAIRLINE, &scales.light.gray.solid[5]),
            (super::neutral::PAGE, &scales.light.gray.solid[0]),
            (super::neutral::INK_DARK, &scales.dark.gray.solid[11]),
            (super::neutral::MUTED_DARK, &scales.dark.gray.solid[10]),
            (super::neutral::HAIRLINE_DARK, &scales.dark.gray.solid[5]),
            (super::neutral::PAGE_DARK, &scales.dark.gray.solid[0]),
        ] {
            assert_eq!(neutral, step);
        }
        let html = EmailTemplate::MagicLink {
            user_name: None,
            link: "https://id.example.test/magic/m1".into(),
            expires_in_minutes: 15,
        }
        .render_html(&B);
        assert!(
            html.contains("font-family: 'Instrument Sans', -apple-system,"),
            "{html}"
        );
        assert!(html.contains("border-radius: 12px;"), "{html}");
        // The button: navy, a cream label, and a 1px edge (the label 40% over the fill).
        assert!(
            html.contains("color: #fbf3e0; background-color: #0c1240; border: 1px solid #6c6c80;"),
            "{html}"
        );
        assert!(html.contains("bgcolor=\"#0c1240\""), "{html}");
        assert!(
            html.contains("background-color: #fffdf7;"),
            "the paper white card: {html}"
        );
        // Dark mode: cream, an ink label and its own edge.
        assert!(
            html.contains(
                "background-color: #fbf3e0 !important; border-color: #999695 !important;"
            ) && html.contains(".lx-btn { color: #070b24 !important; }"),
            "{html}"
        );
        // The product name is a book serif at 500. The web-only Fraunces cut is not named: no mail client can load it.
        assert!(
            html.contains(
                "font-family: 'Iowan Old Style', 'Palatino Linotype', Palatino, Georgia, 'Times New Roman', serif; font-size: 20px; font-weight: 500;"
            ),
            "{html}"
        );
        // A look built by hand with no heading stack draws the name in the text stack, as before.
        let hand = super::EmailLook {
            font_stack: "Avenir".into(),
            ..super::EmailLook::default()
        };
        let brand = EmailBrand {
            product_name: "Acme",
            base_url: "https://id.acme.example",
            look: Some(&hand),
        };
        let html = EmailTemplate::Welcome { user_name: None }.render_html(&brand);
        assert!(
            html.contains("font-family: Avenir, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; font-size: 20px; font-weight: 500;"),
            "{html}"
        );
    }

    /// A brand's own accent keeps its button and label (with an edge mixed from them); a brand that set only the
    /// dark colour counts as having its own accent in both modes; the default accent in both themes is navy and cream
    /// whatever label the look names.
    #[test]
    fn the_button_is_navy_only_without_an_accent_of_its_own() {
        use super::{EmailLook, Palette};
        let default = |dark: &str| EmailLook {
            primary_color: "#2b3fd0".into(),
            on_primary: "#ffffff".into(),
            primary_color_dark: dark.into(),
            on_primary_dark: "#1a1a22".into(),
            ..EmailLook::default()
        };
        let pal = Palette::of(&default("#8fa2ff"));
        assert_eq!(
            (pal.button.as_str(), pal.on_button.as_str()),
            ("#0c1240", "#fbf3e0")
        );
        assert_eq!(
            (pal.button_dark.as_str(), pal.on_button_dark.as_str()),
            ("#fbf3e0", "#070b24")
        );
        // Only the dark colour is the brand's: its own accent in both modes, light included.
        let dark_only = Palette::of(&default("#ffaa00"));
        assert_eq!(dark_only.button, "#2b3fd0");
        assert_eq!(dark_only.button_dark, "#ffaa00");
        // Only the light colour is the brand's.
        let light_only = Palette::of(&EmailLook {
            primary_color: "#0f766e".into(),
            primary_color_dark: "#8fa2ff".into(),
            ..default("#8fa2ff")
        });
        assert_eq!(light_only.button, "#0f766e");
        assert_eq!(light_only.button_dark, "#8fa2ff");
        // The edge is the label 40% over the fill.
        assert_eq!(light_only.button_border, "#6fada8");
        assert_eq!(pal.button_border, "#6c6c80");
    }

    /// `from_scales` takes accent steps 9 (with its label) and 11, light and dark, and turns the
    /// radius factor into px, capped at 12.
    #[test]
    fn from_scales_takes_steps_9_and_11_and_caps_the_radius() {
        use crate::branding::color::{generate, BrandScales, Rgb, Scheme};
        let teal = Rgb(0x0f, 0x76, 0x6e);
        let scales = BrandScales {
            light: generate(Scheme::Light, teal, None),
            dark: generate(Scheme::Dark, teal, None),
        };
        let look = super::EmailLook::from_scales(
            &scales,
            "Avenir",
            "Avenir Next, serif",
            1.0,
            Some("https://id.example.test/logo.png".into()),
            std::collections::BTreeMap::new(),
        );
        assert_eq!(look.primary_color, scales.light.accent.solid[8]);
        assert_eq!(look.on_primary, scales.light.on_solid);
        assert_eq!(look.link_color, scales.light.accent.solid[10]);
        assert_eq!(look.primary_color_dark, scales.dark.accent.solid[8]);
        assert_eq!(look.on_primary_dark, scales.dark.on_solid);
        assert_eq!(look.link_color_dark, scales.dark.accent.solid[10]);
        assert_eq!(look.font_stack, "Avenir");
        assert_eq!(look.radius_px, 12, "radius step 3 at the default factor");
        assert_eq!(
            look.logo_url.as_deref(),
            Some("https://id.example.test/logo.png")
        );
        for (factor, px) in [
            (0.0, 0),
            (0.34, 4),
            (0.58, 7),
            (1.0, 12),
            (1.17, 12),
            (4.0, 12),
            (1e9, 12),
            (-2.0, 0),
            (f64::NAN, 12),
            (f64::INFINITY, 12),
        ] {
            assert_eq!(super::radius_px(factor), px, "{factor}");
        }
    }

    /// No mail carries a colour that is not the look's or one of the fixed neutrals: every kind,
    /// in every language, with Lullaby's look and with a branded one. `#0071E3`, `#666`, `#999`
    /// and named colours are gone.
    #[test]
    fn every_colour_in_every_mail_is_the_looks_or_a_neutral() {
        let teal = teal_look();
        assert_eq!(teal.primary_color, teal.primary_color.to_ascii_lowercase());
        let lullaby = super::EmailLook::from_scales(
            &crate::branding::color::default_scales(),
            "",
            "",
            1.5,
            None,
            std::collections::BTreeMap::new(),
        );
        // The button's edge is the label 40% over the fill, solid hex: the brand's, or Lullaby's navy and cream.
        let edges = |l: &super::EmailLook| {
            let pal = super::Palette::of(l);
            let mut own = look_colours(l);
            own.extend([pal.button_border.clone(), pal.button_border_dark.clone()]);
            own
        };
        let mut lullaby_allowed = look_colours(&lullaby);
        let pal = super::Palette::lullaby();
        lullaby_allowed.extend([
            pal.button,
            pal.on_button,
            pal.button_dark,
            pal.on_button_dark,
            pal.button_border,
            pal.button_border_dark,
        ]);
        for (look, allowed) in [(None, lullaby_allowed), (Some(&teal), edges(&teal))] {
            let brand = EmailBrand {
                product_name: "Acme",
                base_url: "https://id.example.test",
                look,
            };
            for (what, html, _) in every_rendering(&brand) {
                for c in colours_in(&html) {
                    assert!(
                        allowed.contains(&c) || super::neutral::ALL.contains(&c.as_str()),
                        "{what}: {c} is neither the look's nor a neutral"
                    );
                }
                for named in [": white", ": black", ": red", ": blue", "#0071e3"] {
                    assert!(
                        !html.to_ascii_lowercase().contains(named),
                        "{what}: {named}"
                    );
                }
            }
        }
        // The branded mail uses the brand: its button, label and link, light and dark.
        let brand = EmailBrand {
            product_name: "Acme",
            base_url: "https://id.example.test",
            look: Some(&teal),
        };
        let html = EmailTemplate::MagicLink {
            user_name: None,
            link: "https://id.example.test/magic/m1".into(),
            expires_in_minutes: 15,
        }
        .render_html(&brand);
        for c in look_colours(&teal) {
            assert!(html.contains(&c), "{c} missing:\n{html}");
        }
    }

    /// Every mail has an HTML part and a text part, and the text carries every link and code
    /// the HTML does.
    #[test]
    fn every_mail_has_a_text_part_with_the_htmls_code_and_links() {
        let look = teal_look();
        for look in [None, Some(&look)] {
            let brand = EmailBrand {
                product_name: "Acme",
                base_url: "https://id.example.test",
                look,
            };
            for (what, html, text) in every_rendering(&brand) {
                assert!(
                    html.starts_with("<!DOCTYPE html>") && html.contains("</html>"),
                    "{what}"
                );
                assert!(!text.trim().is_empty(), "{what}: no text part");
                let mut carried = Vec::new();
                for part in html.split("href=\"").skip(1) {
                    let href = part.split('"').next().unwrap_or_default();
                    if href != "#" {
                        carried.push(href.replace("&amp;", "&"));
                    }
                }
                for part in html.split(r#"class="lx-code""#).skip(1) {
                    let code = part
                        .split_once('>')
                        .and_then(|(_, rest)| rest.split('<').next())
                        .unwrap_or_default();
                    carried.push(code.to_string());
                }
                for value in carried {
                    assert!(!value.is_empty(), "{what}");
                    assert!(
                        text.contains(&value),
                        "{what}: the text lacks {value}:\n{text}"
                    );
                }
            }
        }
    }

    /// Every button label is a verb in sentence case: a capital first letter, no other capital
    /// word, no "Please", no "...".
    #[test]
    fn every_button_label_is_in_sentence_case() {
        let mut labels = std::collections::BTreeSet::new();
        for (what, html, _) in every_rendering(&B) {
            for part in html.split(r#"class="lx-btn" "#).skip(1) {
                let label = part
                    .split_once('>')
                    .and_then(|(_, rest)| rest.split("</a>").next())
                    .unwrap_or_default()
                    .to_string();
                let mut words = label.split_whitespace();
                let first = words.next().unwrap_or_default();
                assert!(
                    !first.starts_with(|c: char| c.is_lowercase()),
                    "{what}: {label:?}"
                );
                for w in words {
                    assert!(
                        !w.starts_with(char::is_uppercase) || w == "Lullaby",
                        "{what}: {label:?} is not sentence case"
                    );
                }
                assert!(
                    !label.to_lowercase().contains("please") && !label.contains("..."),
                    "{what}: {label:?}"
                );
                labels.insert(label);
            }
        }
        for expected in [
            "Verify email",
            "Reset password",
            "Secure my account",
            "Cancel deletion",
            "Confirm email change",
            "Recover account",
            "Accept invitation",
            "Set my password",
            "Open the setup page",
            "Sign in",
            "Create my account",
            "साइन इन करें",
        ] {
            assert!(
                labels.contains(expected),
                "{expected} missing from {labels:?}"
            );
        }
    }

    /// No corner is rounder than 12px, whatever radius the look asks for.
    #[test]
    fn no_corner_is_rounder_than_12px() {
        let round = super::EmailLook {
            radius_px: 200,
            ..teal_look()
        };
        for look in [None, Some(&round)] {
            let brand = EmailBrand {
                product_name: "Acme",
                base_url: "https://id.example.test",
                look,
            };
            for (what, html, _) in every_rendering(&brand) {
                for part in html.split("border-radius: ").skip(1) {
                    let px: u32 = part
                        .split("px")
                        .next()
                        .and_then(|n| n.parse().ok())
                        .unwrap_or_else(|| panic!("{what}: border-radius: {part:.20}"));
                    assert!(px <= 12, "{what}: {px}px");
                }
            }
        }
    }

    /// One layout: a 600px table, the dark-mode block (and Outlook's hooks) naming the dark
    /// twins, the light values inline, the neutral page, no `<div>`.
    #[test]
    fn one_table_layout_with_a_dark_mode_block() {
        let teal = teal_look();
        let brand = EmailBrand {
            product_name: "Acme",
            base_url: "https://id.example.test",
            look: Some(&teal),
        };
        let pal = super::Palette::of(&teal);
        for (what, html, _) in every_rendering(&brand) {
            assert!(
                html.contains(r#"role="presentation" width="600""#),
                "{what}"
            );
            assert!(html.contains("max-width: 600px;"), "{what}");
            assert!(!html.contains("<div"), "{what}");
            assert!(html.contains(r#"<meta name="color-scheme" content="light dark">"#));
            let (css, inline) = html.split_once("</style>").expect("a style block");
            assert!(
                css.contains("@media (prefers-color-scheme: dark)"),
                "{what}"
            );
            assert!(css.contains("[data-ogsc] .lx-text") && css.contains("[data-ogsb] .lx-page"));
            for dark in [
                pal.button_dark.as_str(),
                pal.on_button_dark.as_str(),
                pal.link_dark.as_str(),
                super::neutral::INK_DARK,
                super::neutral::MUTED_DARK,
                super::neutral::PAGE_DARK,
                super::neutral::CARD_DARK,
                super::neutral::HAIRLINE_DARK,
            ] {
                assert!(css.contains(dark), "{what}: {dark} not in the dark block");
            }
            // The inline styles are the light values, for clients without media queries (a
            // brand's dark step 9 may be its light one: then it is both).
            let light = [&pal.button, &pal.on_button, &pal.link];
            for dark in [&pal.button_dark, &pal.link_dark] {
                if !light.contains(&dark) {
                    assert!(!inline.contains(dark.as_str()), "{what}: {dark} inline");
                }
            }
            for dark in [
                super::neutral::INK_DARK,
                super::neutral::MUTED_DARK,
                super::neutral::PAGE_DARK,
                super::neutral::CARD_DARK,
                super::neutral::HAIRLINE_DARK,
            ] {
                // The default button's label is the cream the dark ink is too.
                if !light.contains(&&dark.to_string()) {
                    assert!(!inline.contains(dark), "{what}: {dark} inline");
                }
            }
            assert!(
                inline.contains("background-color: #f8f6f1;"),
                "{what}: the page"
            );
            assert!(
                inline.contains("background-color: #fffdf7;"),
                "{what}: the card"
            );
        }
    }

    /// The footer, and every muted text, reach 4.5:1 on the card and on the page, light and dark.
    #[test]
    fn the_footer_reaches_4_5_to_1() {
        use super::neutral::*;
        use crate::branding::color::{contrast, Rgb};
        let rgb = |h: &str| Rgb::parse(h).unwrap();
        for (text, backgrounds) in [
            (MUTED, [CARD, PAGE]),
            (INK, [CARD, PAGE]),
            (MUTED_DARK, [CARD_DARK, PAGE_DARK]),
            (INK_DARK, [CARD_DARK, PAGE_DARK]),
        ] {
            for bg in backgrounds {
                let ratio = contrast(rgb(text), rgb(bg));
                assert!(ratio >= 4.5, "{text} on {bg}: {ratio:.2}");
            }
        }
        let html = EmailTemplate::TestMessage.render_html(&B);
        let footer = html
            .split(r#"class="lx-muted lx-footer""#)
            .nth(1)
            .expect("a footer");
        assert!(footer.contains(&format!("color: {MUTED};")), "{footer}");
        assert!(footer.contains("This email was sent by Lullaby"));
    }

    /// A font stack keeps its names, quoted where they need it, drops anything that could leave
    /// the attribute, and gains system fallbacks before its generic family.
    #[test]
    fn font_stacks_keep_names_and_gain_system_fallbacks() {
        use super::font_family;
        assert_eq!(
            font_family("Instrument Sans"),
            "'Instrument Sans', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif"
        );
        // The default brand's stack: its names are kept, its system faces are not repeated.
        assert_eq!(
            font_family(crate::branding::Font::Default.stack()),
            "'Instrument Sans Variable', 'Instrument Sans', ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif"
        );
        assert_eq!(
            font_family("Charter, 'Bitstream Charter', Georgia, serif"),
            "Charter, 'Bitstream Charter', Georgia, 'Times New Roman', serif"
        );
        assert_eq!(
            font_family("x;background:url(a), \"Inter\""),
            "Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif"
        );
        assert!(font_family("\"><script>").starts_with("'Instrument Sans', "));
        assert!(font_family("").starts_with("'Instrument Sans', "));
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

    /// A branded deployment's mail wears the brand's corners, font and dark colours (the look `email_look` builds
    /// from the resolved brand).
    #[test]
    fn a_branded_mail_gets_the_brands_corners_font_and_dark_colours() {
        use crate::branding::{
            BrandLook, BrandSettings, BrandingConfig, Corners, Font, ResolvedBrand,
        };
        let settings = BrandSettings {
            look: BrandLook {
                primary_color: Some("#0f766e".into()),
                corners: Some(Corners::Subtle),
                font: Some(Font::Serif),
                ..BrandLook::default()
            },
            ..Default::default()
        };
        let b = ResolvedBrand::resolve(
            &BrandingConfig::default(),
            Some(&settings),
            None,
            std::collections::BTreeMap::new(),
        );
        let look = super::EmailLook::from_scales(
            &b.scales,
            &b.font_stack,
            b.font.display_stack(),
            b.corners.radius_factor(),
            None,
            std::collections::BTreeMap::new(),
        );
        let brand = EmailBrand {
            product_name: "Acme",
            base_url: "https://id.acme.example",
            look: Some(&look),
        };
        let html = EmailTemplate::EmailOtp {
            user_name: None,
            otp_code: "123456".into(),
            expires_in_minutes: 10,
        }
        .render_html(&brand);
        assert!(
            html.contains("border-radius: 7px"),
            "subtle corners: {html}"
        );
        assert!(html.contains("Charter"), "the brand's serif stack: {html}");
        assert!(html.contains("prefers-color-scheme: dark"), "{html}");
        let dark_fill = &b.scales.dark.accent.solid[8];
        assert!(
            html.contains(dark_fill.as_str()),
            "dark step 9 {dark_fill}: {html}"
        );
        assert!(html.contains("#0f766e"), "light step 9: {html}");
    }
}
