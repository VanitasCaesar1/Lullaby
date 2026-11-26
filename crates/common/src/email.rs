use serde::{Deserialize, Serialize};

/// Email configuration (Resend provider)
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct EmailConfig {
    /// Provider name (currently only "resend")
    #[serde(default = "default_email_provider")]
    pub provider: String,
    /// Resend API key (override via RESEND_API_KEY or RESEND_API env)
    #[serde(default)]
    pub api_key: String,
    /// From email address
    #[serde(default = "default_from_email")]
    pub from_email: String,
    /// From name
    #[serde(default = "default_from_name")]
    pub from_name: String,
    /// Base URL for links in emails (e.g. verification links)
    #[serde(default = "default_base_url")]
    pub base_url: String,
    /// Resend API origin (override via RESEND_API_BASE). Only changed for
    /// local testing against a mail catcher.
    #[serde(default = "default_api_base")]
    pub api_base: String,
}

fn default_email_provider() -> String {
    "resend".to_string()
}
fn default_from_email() -> String {
    "noreply@treatoapp.com".to_string()
}
fn default_from_name() -> String {
    "Treato ID".to_string()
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
            provider: default_email_provider(),
            api_key: String::new(),
            from_email: default_from_email(),
            from_name: default_from_name(),
            base_url: default_base_url(),
            api_base: default_api_base(),
        }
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
    /// The code that opens an organization's IT setup link (enterprise SSO phase D): sent to the
    /// contact the link names, who has no Treato account, so there is no name to greet.
    SetupLinkCode {
        otp_code: String,
        expires_in_minutes: u32,
    },
    /// The invitation to an organization's IT contact (enterprise SSO phase D): the link, when it
    /// ends and what it allows. The issuer is "an owner of <org name>", never a name or an address.
    SetupLinkInvite {
        org_name: String,
        link_url: String,
        expires_on: String,
        /// What the link allows, as sentences ("Add and verify the organization's domains").
        allows: Vec<String>,
    },
    /// A security event on an account or an organization (enterprise SSO design §A.11): what
    /// happened and what to do, in fixed text chosen by the server (`headline`, `detail`); never
    /// an address, a code or a value the IdP sent.
    SecurityNotice {
        user_name: Option<String>,
        headline: String,
        detail: String,
    },
    /// An owner is asked to approve a change to the organization's single sign-on (enterprise SSO
    /// design, Phase B, B3a). `changes` are fixed-format lines, one per field that differs:
    /// non-secret values as they are, a secret only as "changed". Never a secret value.
    SsoChangeRequested {
        user_name: Option<String>,
        org_name: String,
        changes: Vec<String>,
    },
    /// The identity provider's signing certificate of an organization runs out soon, or has
    /// (enterprise SSO design, Phase B, B8). `days_left` is `None` once it has expired.
    SsoCertificateExpiring {
        user_name: Option<String>,
        org_name: String,
        /// The expiry date as people read it (`30 Nov 2026`).
        expires_on: String,
        days_left: Option<i64>,
        /// Whose certificate: the identity provider's (phase B) or Treato ID's own for the
        /// connection (the SP key's, phase C).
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
    /// Code that confirms an account-deletion request or its cancellation,
    /// for accounts without a verified phone.
    AccountDeletionCode {
        user_name: Option<String>,
        code: String,
        /// "Treato Health" or "your Treato account"
        what: String,
        cancelling: bool,
        expires_in_minutes: u32,
    },
    /// 48-hour notice that an account unused for a long time will be erased (DPDP Rules 2025
    /// Rule 8). Signing in or contacting us cancels it. `scheduled_for` is a ready-to-print
    /// date and time; `cancel_hint` says how to keep the account.
    ErasureNotice {
        user_name: Option<String>,
        scheduled_for: String,
        cancel_hint: String,
    },
}

/// A new random one-time token: 256 bits from the OS CSPRNG, base64url without padding
/// (43 characters). Used for magic links; store only its hash.
pub fn generate_one_time_token() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes)
}

/// Escape text for HTML element content and double-quoted attributes.
/// What the IdP certificate notice says next to the advice (B8).
const SSO_CERTIFICATE_ADVICE: &str = "When it runs out, nobody can sign in through your organization's single sign-on. Ask whoever runs your identity provider for the new certificate, then add it to the connection in Treato and have an owner approve the change.";

/// Whose certificate a notice is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertificateKind {
    /// The identity provider's signing certificate.
    Idp,
    /// The certificate of Treato ID's service-provider key for the connection.
    Sp,
}

/// What an owner does about a service-provider certificate that is running out.
const SP_CERTIFICATE_ADVICE: &str = "When it runs out, signed requests and encrypted assertions stop working for the connection. Open the connection's SAML settings in Treato, publish a new key, give the new metadata to whoever runs your identity provider, and then switch to the new key.";

/// The first line of the IdP certificate notice: when the certificate runs out, or that it has.
fn sso_certificate_headline(
    org_name: &str,
    expires_on: &str,
    days_left: Option<i64>,
    kind: CertificateKind,
) -> String {
    if kind == CertificateKind::Sp {
        return match days_left {
            None => format!(
                "The service certificate Treato ID uses for the single sign-on of {org_name} ran out on {expires_on}."
            ),
            Some(1) => format!(
                "The service certificate Treato ID uses for the single sign-on of {org_name} runs out tomorrow, {expires_on}."
            ),
            Some(n) => format!(
                "The service certificate Treato ID uses for the single sign-on of {org_name} runs out in {n} days, on {expires_on}."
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

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

impl EmailTemplate {
    pub fn subject(&self) -> &'static str {
        match self {
            Self::Verification { .. } => "Verify your email address",
            Self::PasswordReset { .. } => "Reset your password",
            Self::LoginNotification { .. } => "New login to your account",
            Self::PasswordChanged { .. } => "Your password was changed",
            Self::TwoFactorEnabled { .. } => "Two-factor authentication enabled",
            Self::TwoFactorDisabled { .. } => "Two-factor authentication disabled",
            Self::AccountDeletionScheduled { .. } => "Account deletion scheduled",
            Self::Welcome { .. } => "Welcome to Treato ID",
            Self::EmailChange { .. } => "Confirm your new email address",
            Self::AccountRecovery { .. } => "Account recovery request",
            Self::OrganizationInvitation { .. } => "You have been invited to join an organization",
            Self::UserInvitation { .. } => "You have been invited to Treato",
            Self::EmailOtp { .. } => "Your Treato login code",
            Self::AccountLinkCode { .. } => "Your code to link your Treato account",
            Self::SetupLinkCode { .. } => "Your code to open the setup link",
            Self::SetupLinkInvite { .. } => "Set up single sign-on for an organization",
            Self::SecurityNotice { .. } => "A security change on your Treato account",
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
            Self::MagicLink { .. } => "Your Treato sign-in link",
            Self::MagicLinkSignUp { .. } => "Finish creating your Treato account",
            Self::AccountDeletionCode {
                cancelling: false, ..
            } => "Your code to delete your Treato data",
            Self::AccountDeletionCode {
                cancelling: true, ..
            } => "Your code to cancel deletion",
            Self::ErasureNotice { .. } => "Your Treato account will be erased in 48 hours",
        }
    }

    pub fn render_html(&self) -> String {
        let body = match self {
            Self::Verification {
                user_name,
                verification_url,
                expires_in_hours,
            } => {
                let greeting = user_name
                    .as_ref()
                    .map(|n| format!("Hi {},", n))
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
                    .map(|n| format!("Hi {},", n))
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
                    .map(|n| format!("Hi {},", n))
                    .unwrap_or_else(|| "Hi,".to_string());
                let loc = location.as_ref().map(|l| format!("<tr><td style=\"padding: 8px 16px; color: #666;\">Location:</td><td style=\"padding: 8px 16px; font-weight: 500;\">{l}</td></tr>")).unwrap_or_default();
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>We detected a new sign-in to your Treato account:</p>
                    <table style="margin: 20px 0; border-collapse: collapse; width: 100%; background: #f9fafb; border-radius: 8px;">
                        <tr><td style="padding: 8px 16px; color: #666;">Time:</td><td style="padding: 8px 16px; font-weight: 500;">{timestamp}</td></tr>
                        <tr><td style="padding: 8px 16px; color: #666;">Device:</td><td style="padding: 8px 16px; font-weight: 500;">{user_agent}</td></tr>
                        <tr><td style="padding: 8px 16px; color: #666;">IP Address:</td><td style="padding: 8px 16px; font-weight: 500;">{ip_address}</td></tr>
                        {loc}
                    </table>
                    <p>If this was you, no action is needed.</p>
                    <p><strong>If you don't recognize this sign-in</strong>, secure your account immediately:</p>
                    <p style="text-align: center; margin: 24px 0;">
                        <a href="https://id.treatoapp.com/account/security" style="background-color: #DC2626; color: white; padding: 12px 24px; text-decoration: none; border-radius: 6px; display: inline-block; font-weight: 600;">Secure My Account</a>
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
                    .map(|n| format!("Hi {},", n))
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
                    .map(|n| format!("Hi {},", n))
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
                    .map(|n| format!("Hi {},", n))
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
                    .map(|n| format!("Hi {},", n))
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
                    .map(|n| format!("Hi {},", n))
                    .unwrap_or_else(|| "Hi,".to_string());
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>Welcome to Treato ID! Your account has been created successfully.</p>
                    <p>Treato ID provides secure access to the entire Treato healthcare ecosystem.</p>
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
                    <p>A request was made to change the email on the Treato ID account using <strong>{old_email}</strong> to this address.</p>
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
                    <p>A recovery request was made for the Treato ID account <strong>{account_email}</strong>.</p>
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
                // Names are chosen by other users: escape them before they reach HTML.
                let org_name = escape_html(org_name);
                let inviter_name = escape_html(inviter_name);
                let accept_url = escape_html(accept_url);
                format!(
                    r#"
                    <p>Hi,</p>
                    <p><strong>{inviter_name}</strong> invited you to join <strong>{org_name}</strong> on Treato.</p>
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
                    .map(|n| format!("Hi {},", escape_html(n)))
                    .unwrap_or_else(|| "Hi,".to_string());
                let link = escape_html(set_password_url);
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>An administrator created a Treato account for this email address. Choose a password to start using it.</p>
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
                    .map(|n| format!("Hi {},", n))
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
                    .map(|n| format!("Hi {},", escape_html(n)))
                    .unwrap_or_else(|| "Hi,".to_string());
                let otp_code = escape_html(otp_code);
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>Your code to link your Treato account to your organization's sign-in is:</p>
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
                let (org_name, link_url, expires_on) = (
                    escape_html(org_name),
                    escape_html(link_url),
                    escape_html(expires_on),
                );
                let items: String = allows
                    .iter()
                    .map(|a| format!("<li>{}</li>", escape_html(a)))
                    .collect();
                format!(
                    r#"
                    <p>Hi,</p>
                    <p>An owner of <strong>{org_name}</strong> asked you to set up the organization's single sign-on with Treato.</p>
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
                let otp_code = escape_html(otp_code);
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
                    .map(|n| format!("Hi {},", escape_html(n)))
                    .unwrap_or_else(|| "Hi,".to_string());
                let (headline, detail) = (escape_html(headline), escape_html(detail));
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p><strong>{headline}</strong></p>
                    <p>{detail}</p>
                    <p>If this was you, no action is needed. If it was not, sign in to your Treato account and review your security settings, or contact your organization's administrators.</p>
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
                    .map(|n| format!("Hi {},", escape_html(n)))
                    .unwrap_or_else(|| "Hi,".to_string());
                let org_name = escape_html(org_name);
                let items: String = changes
                    .iter()
                    .map(|c| format!("<li>{}</li>", escape_html(c)))
                    .collect();
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p><strong>A change to the single sign-on of {org_name} is waiting for an owner's approval.</strong></p>
                    <ul>{items}</ul>
                    <p>Nothing changes until an owner approves it. Sign in to Treato and open the organization's single sign-on page to review it with your passkey or authenticator app. If you did not expect this, do not approve it and check who administers the organization.</p>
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
                    .map(|n| format!("Hi {},", escape_html(n)))
                    .unwrap_or_else(|| "Hi,".to_string());
                let headline = sso_certificate_headline(
                    &escape_html(org_name),
                    &escape_html(expires_on),
                    *days_left,
                    *kind,
                );
                let advice = match kind {
                    CertificateKind::Idp => SSO_CERTIFICATE_ADVICE,
                    CertificateKind::Sp => SP_CERTIFICATE_ADVICE,
                };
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
                    .map(|n| format!("Hi {},", escape_html(n)))
                    .unwrap_or_else(|| "Hi,".to_string());
                let link = escape_html(link);
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>Use the button below to sign in to Treato. No password needed.</p>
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
                let link = escape_html(link);
                format!(
                    r#"
                    <p>Hi,</p>
                    <p>Someone asked to sign in to Treato with this email address, and there is no account for it yet. Use the button below to create one.</p>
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
                what,
                cancelling,
                expires_in_minutes,
            } => {
                let greeting = user_name
                    .as_ref()
                    .map(|n| format!("Hi {},", n))
                    .unwrap_or_else(|| "Hi,".to_string());
                let purpose = if *cancelling {
                    format!("Use this code to cancel the deletion of {what} and keep it:")
                } else {
                    format!("Use this code to confirm that you want to delete {what}:")
                };
                let warning = if *cancelling {
                    String::new()
                } else {
                    "<p><strong>If you didn't ask to delete anything, don't share this code.</strong> Someone may be signed in to your account; change your password.</p>".to_string()
                };
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>{purpose}</p>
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
                    .map(|n| format!("Hi {},", escape_html(n)))
                    .unwrap_or_else(|| "Hi,".to_string());
                let scheduled_for = escape_html(scheduled_for);
                let cancel_hint = escape_html(cancel_hint);
                format!(
                    r#"
                    <p>{greeting}</p>
                    <p>You have not used your Treato account for a long time. We keep personal data only while it is needed, so we will erase this account and its data on <strong>{scheduled_for}</strong>.</p>
                    <p>If you want to keep it, do nothing more than use it: signing in, or contacting us, cancels the erasure. {cancel_hint}</p>
                    <p>Once erased, the account cannot be recovered. If you no longer want it, you don't need to do anything.</p>
                "#
                )
            }
        };

        format!(
            r#"<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"></head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.6; color: #333; max-width: 600px; margin: 0 auto; padding: 20px;">
    <div style="text-align: center; margin-bottom: 30px;">
        <h1 style="color: #0071E3; font-size: 24px; margin: 0;">Treato ID</h1>
    </div>
    <div style="background: #fff; border: 1px solid #e5e5e5; border-radius: 8px; padding: 30px;">
        {body}
    </div>
    <div style="text-align: center; margin-top: 30px; color: #999; font-size: 12px;">
        <p>This email was sent by Treato ID</p>
        <p>© 2025 Treato. All rights reserved.</p>
    </div>
</body>
</html>"#
        )
    }

    pub fn render_text(&self) -> String {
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
                format!("{g}\n\nNew sign-in detected:\nTime: {timestamp}\nDevice: {user_agent}\nIP: {ip_address}{loc}\n\nIf this wasn't you, secure your account: https://id.treatoapp.com/account/security")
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
                format!("{g}\n\nWelcome to Treato ID!")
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
                format!("{inviter_name} invited you to join {org_name} on Treato.\n\nAccept: {accept_url}\n\nExpires in {expires_in_hours} hours. Sign in with this email address to accept it.")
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
                format!("{g}\n\nAn administrator created a Treato account for this email address. Choose a password: {set_password_url}\n\nThe link expires in {expires_in_days} days and works once. If you were not expecting this, ignore this email.")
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
                format!("{g}\n\nYour code to link your Treato account to your organization's sign-in: {otp_code}\n\nExpires in {expires_in_minutes} minutes. If you did not try to sign in through your organization, do not share this code.")
            }
            Self::SetupLinkInvite {
                org_name,
                link_url,
                expires_on,
                allows,
            } => {
                let items: String = allows.iter().map(|a| format!("- {a}\n")).collect();
                format!(
                    "Hi,\n\nAn owner of {org_name} asked you to set up the organization's single sign-on with Treato.\n\nOpen the setup page: {link_url}\n\nWith this link you can:\n{items}\nNothing you enter goes live until an owner of {org_name} approves it. We will send a code to this address when you open the link. The link works until {expires_on}.\n\nIf you did not expect this, ignore this email; the link does nothing without the code."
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
                format!("{g}\n\n{headline}\n\n{detail}\n\nIf this was you, no action is needed. If it was not, sign in to your Treato account and review your security settings, or contact your organization's administrators.")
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
                format!("{g}\n\nA change to the single sign-on of {org_name} is waiting for an owner's approval:\n\n{lines}\nNothing changes until an owner approves it. Sign in to Treato and open the organization's single sign-on page to review it with your passkey or authenticator app. If you did not expect this, do not approve it and check who administers the organization.")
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
                let headline = sso_certificate_headline(org_name, expires_on, *days_left, *kind);
                let advice = match kind {
                    CertificateKind::Idp => SSO_CERTIFICATE_ADVICE,
                    CertificateKind::Sp => SP_CERTIFICATE_ADVICE,
                };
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
                format!("{g}\n\nSign in to Treato: {link}\n\nExpires in {expires_in_minutes} minutes and works once. If you didn't request it, ignore this email. Don't forward it: anyone with the link can sign in.")
            }
            Self::MagicLinkSignUp {
                link,
                expires_in_minutes,
            } => {
                format!("Hi,\n\nSomeone asked to sign in to Treato with this email address and there is no account for it yet. Create one: {link}\n\nExpires in {expires_in_minutes} minutes and works once. If it wasn't you, ignore this email. Don't forward it: anyone with the link can use it.")
            }
            Self::AccountDeletionCode {
                user_name,
                code,
                what,
                cancelling,
                expires_in_minutes,
            } => {
                let g = user_name
                    .as_ref()
                    .map(|n| format!("Hi {},", n))
                    .unwrap_or_else(|| "Hi,".to_string());
                if *cancelling {
                    format!("{g}\n\nYour code to cancel the deletion of {what}: {code}\n\nExpires in {expires_in_minutes} minutes.")
                } else {
                    format!("{g}\n\nYour code to delete {what}: {code}\n\nExpires in {expires_in_minutes} minutes. If you didn't ask to delete anything, don't share this code and change your password.")
                }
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
                format!("{g}\n\nYou have not used your Treato account for a long time. We keep personal data only while it is needed, so we will erase this account and its data on {scheduled_for}.\n\nTo keep it, sign in or contact us before then; either cancels the erasure. {cancel_hint}\n\nOnce erased, the account cannot be recovered. If you no longer want it, you don't need to do anything.")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::EmailTemplate;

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
        assert_eq!(t.subject(), "You have been invited to Treato");
        for out in [t.render_html(), t.render_text()] {
            assert!(out.contains("https://auth.example.test/password/reset/tok"));
            assert!(out.contains("7 days"));
        }
        assert!(!t.render_html().contains("<b>Asha"));
    }

    #[test]
    fn organization_invitation_carries_names_link_and_expiry() {
        let t = invitation("City Clinic", "Dr Rao");
        assert_eq!(t.subject(), "You have been invited to join an organization");
        for out in [t.render_html(), t.render_text()] {
            assert!(out.contains("City Clinic"));
            assert!(out.contains("Dr Rao"));
            assert!(out.contains("https://auth.example.test/invite/abc123"));
            assert!(out.contains("168 hours"));
        }
    }

    #[test]
    fn organization_invitation_escapes_names_in_html() {
        let t = invitation("<script>alert(1)</script>", "A & \"B\"");
        let html = t.render_html();
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("A &amp; &quot;B&quot;"));
    }

    #[test]
    fn setup_link_invite_names_the_org_not_the_issuer_and_escapes_every_value() {
        let t = EmailTemplate::SetupLinkInvite {
            org_name: "Apollo <script>x</script>".to_string(),
            link_url: "https://id.example.test/org-setup#t=tsl_abc".to_string(),
            expires_on: "8 Nov 2026".to_string(),
            allows: vec![
                "Add <b>domains</b>".to_string(),
                "Set up single sign-on".to_string(),
            ],
        };
        assert_eq!(t.subject(), "Set up single sign-on for an organization");
        for out in [t.render_html(), t.render_text()] {
            assert!(out.contains("org-setup#t=tsl_abc"));
            assert!(out.contains("8 Nov 2026"));
            assert!(out.contains("owner of Apollo"));
            assert!(out.contains("approves it"));
        }
        let html = t.render_html();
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
        assert_eq!(t.subject(), "Your code to open the setup link");
        for out in [t.render_html(), t.render_text()] {
            assert!(out.contains("482913"));
            assert!(out.contains("10 minutes"));
            assert!(out.contains("setup link"));
        }
        assert_ne!(
            t.subject(),
            EmailTemplate::AccountLinkCode {
                user_name: None,
                otp_code: String::new(),
                expires_in_minutes: 1
            }
            .subject()
        );
    }

    #[test]
    fn account_link_code_carries_the_code_and_expiry_and_escapes_the_name() {
        let t = EmailTemplate::AccountLinkCode {
            user_name: Some("<b>Asha</b>".to_string()),
            otp_code: "482913".to_string(),
            expires_in_minutes: 10,
        };
        assert_eq!(t.subject(), "Your code to link your Treato account");
        for out in [t.render_html(), t.render_text()] {
            assert!(out.contains("482913"));
            assert!(out.contains("10 minutes"));
        }
        assert!(!t.render_html().contains("<b>Asha"));
        // It is not the sign-in mail.
        assert_ne!(
            t.subject(),
            EmailTemplate::EmailOtp {
                user_name: None,
                otp_code: "482913".to_string(),
                expires_in_minutes: 10,
            }
            .subject()
        );
    }

    #[test]
    fn security_notice_says_what_happened_and_escapes_the_name() {
        let t = EmailTemplate::SecurityNotice {
            user_name: Some("<b>Asha</b>".to_string()),
            headline: "Your account was linked to Apollo's sign-in".to_string(),
            detail: "A passkey proved the account.".to_string(),
        };
        assert_eq!(t.subject(), "A security change on your Treato account");
        for out in [t.render_html(), t.render_text()] {
            assert!(out.contains("linked to Apollo"));
            assert!(out.contains("A passkey proved the account."));
        }
        assert!(!t.render_html().contains("<b>Asha"));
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
            t.subject(),
            "Approve a change to your organization's single sign-on"
        );
        for out in [t.render_html(), t.render_text()] {
            assert!(out.contains("client_secret: changed"));
            assert!(out.contains("waiting for an owner's approval"));
        }
        let html = t.render_html();
        assert!(!html.contains("<script>") && !html.contains("<b>Asha") && !html.contains("<i>"));
    }

    #[test]
    fn magic_link_carries_link_and_expiry_and_escapes_the_name() {
        let t = EmailTemplate::MagicLink {
            user_name: Some("<b>Asha</b>".to_string()),
            link: "https://auth.example.test/magic/tok_en-1".to_string(),
            expires_in_minutes: 15,
        };
        assert_eq!(t.subject(), "Your Treato sign-in link");
        for out in [t.render_html(), t.render_text()] {
            assert!(out.contains("https://auth.example.test/magic/tok_en-1"));
            assert!(out.contains("15 minutes"));
        }
        assert!(!t.render_html().contains("<b>Asha"));

        let up = EmailTemplate::MagicLinkSignUp {
            link: "https://auth.example.test/magic/tok_en-2".to_string(),
            expires_in_minutes: 15,
        };
        assert_eq!(up.subject(), "Finish creating your Treato account");
        assert!(up.render_html().contains("magic/tok_en-2"));
        assert!(up.render_text().contains("magic/tok_en-2"));
    }

    #[test]
    fn erasure_notice_carries_date_and_hint_and_escapes_the_name() {
        let t = EmailTemplate::ErasureNotice {
            user_name: Some("<b>Asha</b>".to_string()),
            scheduled_for: "23 October 2026, 12:00 UTC".to_string(),
            cancel_hint: "Sign in at https://auth.example.test to keep it.".to_string(),
        };
        assert_eq!(
            t.subject(),
            "Your Treato account will be erased in 48 hours"
        );
        for out in [t.render_html(), t.render_text()] {
            assert!(out.contains("23 October 2026, 12:00 UTC"));
            assert!(out.contains("https://auth.example.test"));
            assert!(out.contains("cannot be recovered"));
        }
        assert!(!t.render_html().contains("<b>Asha"));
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
