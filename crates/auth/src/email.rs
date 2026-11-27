//! Email service over a configurable provider (`[email] provider`, or the provider saved in the
//! console, which wins: `lullaby_common::messaging`).
//!
//! - `smtp`: any SMTP server (STARTTLS or TLS; plaintext only to a loopback mail catcher).
//! - `resend`: Resend's HTTP API.
//! - `webhook`: a signed JSON POST to a mailer of your own (same signing as the SMS webhook).
//! - `log`: development only; the mail goes to the log. Refused in production by the config check.
//!
//! Every mail names `[branding] product_name` and links to `[email] base_url`. The provider can be
//! replaced while the service runs ([`EmailService::reconfigure`]): a send takes the provider of the
//! moment it starts and keeps it to the end, so a change never splits one mail across two. Every
//! attempt's outcome goes to the [`DeliveryObserver`], if one is attached.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use lettre::message::{Mailbox, MultiPart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use lullaby_common::email::{EmailProviderKind, SmtpSecurity};
use lullaby_common::messaging::{Channel, DeliveryFailure, FailureClass};
use lullaby_common::redact::redact;
use lullaby_common::{EmailBrand, EmailConfig, EmailLook, EmailTemplate, Error, Result};
use reqwest::Client;
use serde::Serialize;
use tracing::{debug, error, info, warn};

use crate::delivery::DeliveryObserver;
use crate::sms_provider::SmsError;

/// How long one send may take.
const SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// Domain of the placeholder address `User::new_with_phone` generates for an
/// account that has no real email (`phone_<digits>@lullaby.local`). Nothing can
/// be delivered there.
const PLACEHOLDER_EMAIL_DOMAIN: &str = "@lullaby.local";

/// Whether `address` is a generated placeholder (case-insensitive, ignoring
/// surrounding whitespace) rather than a deliverable mailbox.
pub fn is_placeholder_address(address: &str) -> bool {
    address
        .trim()
        .to_ascii_lowercase()
        .ends_with(PLACEHOLDER_EMAIL_DOMAIN)
}

/// How mail leaves the service.
enum Transport {
    /// No provider: sends are skipped.
    Off,
    Resend,
    Smtp(Box<AsyncSmtpTransport<Tokio1Executor>>),
    Webhook,
    Log,
    /// A provider was chosen but could not be set up (the reason); every send fails.
    Unusable(String),
}

/// One provider setup: the config it was built from and its transport.
struct Active {
    config: EmailConfig,
    transport: Transport,
}

impl Active {
    fn new(config: EmailConfig) -> Self {
        let transport = match config.effective_provider() {
            None => Transport::Off,
            Some(EmailProviderKind::Resend) => Transport::Resend,
            Some(EmailProviderKind::Webhook) => Transport::Webhook,
            Some(EmailProviderKind::Log) => Transport::Log,
            Some(EmailProviderKind::Smtp) => {
                smtp_transport(&config).unwrap_or_else(Transport::Unusable)
            }
        };
        Self { config, transport }
    }

    fn provider_name(&self) -> Option<&'static str> {
        self.config
            .effective_provider()
            .map(EmailProviderKind::as_str)
    }
}

/// Email service
pub struct EmailService {
    /// The product name and look every mail carries; replaced when the brand changes
    /// ([`EmailService::set_brand`]).
    brand: RwLock<Arc<MailBrand>>,
    active: RwLock<Arc<Active>>,
    client: Client,
    observer: Option<Arc<dyn DeliveryObserver>>,
}

/// The brand a mail is rendered with.
#[derive(Debug, Clone, Default)]
struct MailBrand {
    product_name: String,
    look: Option<EmailLook>,
}

/// Why a send did not go out: the request itself was not sendable (not recorded as a delivery),
/// or the provider failed.
enum SendError {
    Invalid(Error),
    Failed(DeliveryFailure),
}

fn recovery_cancel_url(base_url: &str, token: &str) -> String {
    format!(
        "{}/recover/cancel?token={}",
        base_url.trim_end_matches('/'),
        token,
    )
}

fn password_reset_url(base_url: &str, token: &str) -> String {
    format!(
        "{}/password/reset/{}",
        base_url.trim_end_matches('/'),
        token,
    )
}

/// `"Name" <address>` for a provider that takes the From header as one string. The name is a
/// quoted string (RFC 5322) without control characters, so a `<`, `>`, `,` or `"` in a product
/// name can neither add an address nor change the sender's.
fn from_header(name: &str, address: &str) -> String {
    let quoted = lullaby_common::html::header_text(name)
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    format!("\"{quoted}\" <{address}>")
}

/// Whether `to` can be a recipient at all: never with a control character (a CR or LF would
/// start another header with a provider that writes the address into one).
fn sendable_recipient(to: &str) -> bool {
    !to.trim().is_empty() && !to.chars().any(char::is_control)
}

#[derive(Serialize)]
struct ResendRequest<'a> {
    from: &'a str,
    to: Vec<&'a str>,
    subject: &'a str,
    html: &'a str,
    text: &'a str,
}

/// The JSON a mail webhook receives.
#[derive(Serialize)]
struct WebhookEmail<'a> {
    /// Always `email`.
    r#type: &'static str,
    /// Which message (`EmailTemplate::kind`): a mailer can pick its own template by it.
    kind: &'static str,
    to: &'a str,
    from_email: &'a str,
    from_name: &'a str,
    subject: &'a str,
    html: &'a str,
    text: &'a str,
}

/// One rendered mail.
struct Rendered<'a> {
    to: &'a str,
    kind: &'static str,
    subject: String,
    html: String,
    text: String,
}

fn smtp_transport(config: &EmailConfig) -> std::result::Result<Transport, String> {
    let smtp = &config.smtp;
    let host = smtp.host.trim();
    let builder = match smtp.security {
        SmtpSecurity::Starttls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host)
            .map_err(|e| format!("SMTP setup failed: {e}"))?,
        SmtpSecurity::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(host)
            .map_err(|e| format!("SMTP setup failed: {e}"))?,
        // Plaintext: the config check allows it only to a loopback host.
        SmtpSecurity::None => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host),
    };
    let mut builder = builder
        .port(smtp.effective_port())
        .timeout(Some(SEND_TIMEOUT));
    if !smtp.username.is_empty() {
        builder = builder.credentials(Credentials::new(
            smtp.username.clone(),
            smtp.password.clone(),
        ));
    }
    Ok(Transport::Smtp(Box::new(builder.build())))
}

fn webhook_failure(e: SmsError) -> DeliveryFailure {
    match e {
        SmsError::NotConfigured => DeliveryFailure::new(
            FailureClass::Misconfigured,
            "email webhook failed: not configured",
        ),
        SmsError::Rejected(why) => DeliveryFailure::new(
            FailureClass::Rejected,
            format!("email webhook failed: {why}"),
        ),
        SmsError::Unavailable(why) => DeliveryFailure::new(
            FailureClass::Unavailable,
            format!("email webhook failed: {why}"),
        ),
    }
}

impl EmailService {
    /// The service for `config` (checked first by `EmailConfig::problems`). `product_name` is
    /// `[branding] product_name`: the sender name unless `from_name` is set, and the name in
    /// every template.
    pub fn new(config: EmailConfig, product_name: &str) -> Self {
        let client = Client::builder()
            .timeout(SEND_TIMEOUT)
            .build()
            .unwrap_or_default();
        Self {
            brand: RwLock::new(Arc::new(MailBrand {
                product_name: product_name.to_string(),
                look: None,
            })),
            active: RwLock::new(Arc::new(Active::new(config))),
            client,
            observer: None,
        }
    }

    /// Tell `observer` the outcome of every delivery attempt.
    pub fn with_observer(mut self, observer: Arc<dyn DeliveryObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// The provider setup in use now. A poisoned lock still holds a whole setup (a swap is one
    /// assignment), so it is used as it is.
    fn current(&self) -> Arc<Active> {
        match self.active.read() {
            Ok(guard) => Arc::clone(&guard),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    /// The brand in use now.
    fn brand(&self) -> Arc<MailBrand> {
        match self.brand.read() {
            Ok(guard) => Arc::clone(&guard),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    /// Render every mail from now on with `product_name` (also the sender name unless
    /// `from_name` is set) and `look` (colour, logo, changed words).
    pub fn set_brand(&self, product_name: &str, look: Option<EmailLook>) {
        let next = Arc::new(MailBrand {
            product_name: product_name.to_string(),
            look,
        });
        match self.brand.write() {
            Ok(mut guard) => *guard = next,
            Err(poisoned) => *poisoned.into_inner() = next,
        }
    }

    /// The product name mails carry now.
    pub fn product_name(&self) -> String {
        self.brand().product_name.clone()
    }

    /// Why `config`'s provider could not be set up (an SMTP host the client refuses), if so.
    pub fn setup_error_of(config: &EmailConfig) -> Option<String> {
        match Active::new(config.clone()).transport {
            Transport::Unusable(reason) => Some(reason),
            _ => None,
        }
    }

    /// Send through `config` from now on (checked first by `EmailConfig::problems`). A provider
    /// that cannot be set up is refused and the one in use is kept.
    pub fn reconfigure(&self, config: EmailConfig) -> std::result::Result<(), String> {
        let next = Active::new(config);
        if let Transport::Unusable(reason) = &next.transport {
            return Err(reason.clone());
        }
        let next = Arc::new(next);
        match self.active.write() {
            Ok(mut guard) => *guard = next,
            Err(poisoned) => *poisoned.into_inner() = next,
        }
        Ok(())
    }

    /// Why the chosen provider cannot send, if it cannot (boot refuses then).
    pub fn setup_error(&self) -> Option<String> {
        match &self.current().transport {
            Transport::Unusable(reason) => Some(reason.clone()),
            _ => None,
        }
    }

    /// The provider's config name, for the boot log (`None` when email is off).
    pub fn provider_name(&self) -> Option<&'static str> {
        self.current().provider_name()
    }

    /// The page that cancels a recovery of the account (`POST /recovery/hold/cancel` with the
    /// token): the "this was not me" link of the recovery notices.
    pub fn recovery_cancel_url(&self, token: &str) -> String {
        recovery_cancel_url(&self.current().config.base_url, token)
    }

    /// Whether email sending is enabled (a provider is set)
    pub fn is_enabled(&self) -> bool {
        !matches!(self.current().transport, Transport::Off)
    }

    /// The sender's display name, without control characters: it goes into the From header.
    fn sender_name(&self, config: &EmailConfig) -> String {
        let name = config
            .from_name
            .as_deref()
            .filter(|n| !n.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| self.product_name());
        lullaby_common::html::header_text(&name)
    }

    fn observe(
        &self,
        provider: Option<&'static str>,
        outcome: std::result::Result<(), &DeliveryFailure>,
    ) {
        if let (Some(observer), Some(provider)) = (&self.observer, provider) {
            observer.record(Channel::Email, provider, outcome);
        }
    }

    /// Send an email using a template through the configured provider
    pub async fn send(
        &self,
        to_email: &str,
        to_name: Option<&str>,
        template: EmailTemplate,
    ) -> Result<()> {
        self.send_in(to_email, to_name, template, lullaby_common::i18n::FALLBACK)
            .await
    }

    /// [`Self::send`] in `locale` (`lullaby_common::email_i18n`: the sign-in emails have Hindi
    /// and Spanish text; any other email, or language, is English).
    pub async fn send_in(
        &self,
        to_email: &str,
        _to_name: Option<&str>,
        template: EmailTemplate,
        locale: &str,
    ) -> Result<()> {
        let active = self.current();
        let mail_brand = self.brand();
        let brand = EmailBrand {
            product_name: &mail_brand.product_name,
            base_url: &active.config.base_url,
            look: mail_brand.look.as_ref(),
        };
        let subject = template.subject_in(&brand, locale);
        // A phone-only account's placeholder address is not a mailbox: sending would bounce
        // and leak the account's phone digits to the provider. Not an error for the caller.
        if is_placeholder_address(to_email) {
            debug!(
                template = %subject,
                to = %redact(to_email),
                "Email skipped (placeholder address)"
            );
            return Ok(());
        }

        if matches!(active.transport, Transport::Off) {
            info!(
                template = %subject,
                to = %redact(to_email),
                "Email skipped (no email provider configured)"
            );
            return Ok(());
        }

        // A template layer that overrides subject and body per kind goes here, by `kind`.
        let mail = Rendered {
            to: to_email,
            kind: template.kind(),
            html: template.render_html_in(&brand, locale),
            text: template.render_text_in(&brand, locale),
            subject,
        };
        match self.deliver(&active, &mail).await {
            Ok(()) => {
                self.observe(active.provider_name(), Ok(()));
                Ok(())
            }
            Err(SendError::Invalid(e)) => Err(e),
            Err(SendError::Failed(failure)) => {
                self.observe(active.provider_name(), Err(&failure));
                Err(Error::Internal(failure.detail))
            }
        }
    }

    /// Send the console's test message to `to` through the provider in use, and say which one
    /// that was. Recorded like any delivery.
    pub async fn send_test(&self, to: &str) -> std::result::Result<&'static str, DeliveryFailure> {
        let active = self.current();
        let Some(provider) = active.provider_name() else {
            return Err(DeliveryFailure::new(
                FailureClass::Misconfigured,
                "No email provider is configured",
            ));
        };
        let mail_brand = self.brand();
        let brand = EmailBrand {
            product_name: &mail_brand.product_name,
            base_url: &active.config.base_url,
            look: mail_brand.look.as_ref(),
        };
        let template = EmailTemplate::TestMessage;
        let mail = Rendered {
            to,
            kind: template.kind(),
            subject: template.subject(&brand),
            html: template.render_html(&brand),
            text: template.render_text(&brand),
        };
        match self.deliver(&active, &mail).await {
            Ok(()) => {
                self.observe(Some(provider), Ok(()));
                Ok(provider)
            }
            Err(SendError::Invalid(_)) => Err(DeliveryFailure::new(
                FailureClass::Rejected,
                "not a deliverable email address",
            )),
            Err(SendError::Failed(failure)) => {
                self.observe(Some(provider), Err(&failure));
                Err(failure)
            }
        }
    }

    async fn deliver(
        &self,
        active: &Active,
        mail: &Rendered<'_>,
    ) -> std::result::Result<(), SendError> {
        if !sendable_recipient(mail.to) {
            return Err(SendError::Invalid(Error::Validation(
                "not a deliverable email address".into(),
            )));
        }
        match &active.transport {
            Transport::Off => Ok(()),
            Transport::Resend => self
                .send_resend(&active.config, mail)
                .await
                .map_err(SendError::Failed),
            Transport::Smtp(smtp) => self.send_smtp(&active.config, smtp, mail).await,
            Transport::Webhook => self
                .send_webhook(&active.config, mail)
                .await
                .map_err(SendError::Failed),
            Transport::Log => {
                warn!(
                    to = %redact(mail.to),
                    subject = %mail.subject,
                    "Email not delivered (log provider, development only):\n{}",
                    mail.text
                );
                Ok(())
            }
            Transport::Unusable(reason) => {
                error!(reason = %reason, "Email provider unusable");
                Err(SendError::Failed(DeliveryFailure::new(
                    FailureClass::Misconfigured,
                    "email provider unusable",
                )))
            }
        }
    }

    async fn send_resend(
        &self,
        config: &EmailConfig,
        mail: &Rendered<'_>,
    ) -> std::result::Result<(), DeliveryFailure> {
        let from = from_header(&self.sender_name(config), config.from_email.trim());
        let body = ResendRequest {
            from: &from,
            to: vec![mail.to],
            subject: &mail.subject,
            html: &mail.html,
            text: &mail.text,
        };

        let resp = self
            .client
            .post(format!("{}/emails", config.api_base.trim_end_matches('/')))
            .header("Authorization", format!("Bearer {}", config.api_key))
            .json(&body)
            .send()
            .await
            .map_err(|e| {
                DeliveryFailure::new(
                    FailureClass::Unavailable,
                    format!("Resend request failed: {}", e.without_url()),
                )
            })?;

        let status = resp.status();
        if status.is_success() {
            info!(
                to = %redact(mail.to),
                subject = %mail.subject,
                "Email sent via Resend"
            );
            Ok(())
        } else {
            // The error body can echo the recipient address, so keep only
            // Resend's machine-readable error name.
            let err_body = resp.text().await.unwrap_or_default();
            let error_name = serde_json::from_str::<serde_json::Value>(&err_body)
                .ok()
                .and_then(|v| v.get("name").and_then(|n| n.as_str().map(str::to_owned)))
                .unwrap_or_else(|| "unknown".to_owned());
            error!(
                to = %redact(mail.to),
                status = %status,
                error_name = %error_name,
                "Resend API error"
            );
            let class = if status.is_server_error() || status.as_u16() == 429 {
                FailureClass::Unavailable
            } else {
                FailureClass::Rejected
            };
            Err(DeliveryFailure::new(
                class,
                format!("Resend returned {status} ({error_name})"),
            ))
        }
    }

    /// The SMTP message: plain text and HTML alternatives.
    fn smtp_message(
        &self,
        config: &EmailConfig,
        mail: &Rendered<'_>,
    ) -> std::result::Result<Message, SendError> {
        let from_address = config.from_email.trim().parse().map_err(|_| {
            SendError::Failed(DeliveryFailure::new(
                FailureClass::Misconfigured,
                "email.from_email is not a valid address",
            ))
        })?;
        let to_address = mail.to.trim().parse().map_err(|_| {
            SendError::Invalid(Error::Validation("not a deliverable email address".into()))
        })?;
        Message::builder()
            .from(Mailbox::new(Some(self.sender_name(config)), from_address))
            .to(Mailbox::new(None, to_address))
            .subject(mail.subject.clone())
            .multipart(MultiPart::alternative_plain_html(
                mail.text.clone(),
                mail.html.clone(),
            ))
            .map_err(|e| {
                SendError::Invalid(Error::Internal(format!("could not build the message: {e}")))
            })
    }

    async fn send_smtp(
        &self,
        config: &EmailConfig,
        smtp: &AsyncSmtpTransport<Tokio1Executor>,
        mail: &Rendered<'_>,
    ) -> std::result::Result<(), SendError> {
        let message = self.smtp_message(config, mail)?;
        match smtp.send(message).await {
            Ok(_) => {
                info!(to = %redact(mail.to), subject = %mail.subject, "Email sent via SMTP");
                Ok(())
            }
            Err(e) => {
                // A server's reply can echo the recipient; keep only its status code.
                let code = e.status().map(|c| c.to_string()).unwrap_or_default();
                error!(
                    to = %redact(mail.to),
                    smtp_code = %code,
                    permanent = e.is_permanent(),
                    "SMTP send failed"
                );
                let class = if e.is_permanent() {
                    FailureClass::Rejected
                } else {
                    FailureClass::Unavailable
                };
                Err(SendError::Failed(DeliveryFailure::new(
                    class,
                    format!("SMTP send failed ({code})"),
                )))
            }
        }
    }

    async fn send_webhook(
        &self,
        config: &EmailConfig,
        mail: &Rendered<'_>,
    ) -> std::result::Result<(), DeliveryFailure> {
        let body = serde_json::to_vec(&WebhookEmail {
            r#type: "email",
            kind: mail.kind,
            to: mail.to,
            from_email: config.from_email.trim(),
            from_name: &self.sender_name(config),
            subject: &mail.subject,
            html: &mail.html,
            text: &mail.text,
        })
        .map_err(|e| {
            DeliveryFailure::new(
                FailureClass::Misconfigured,
                format!("could not encode the mail: {e}"),
            )
        })?;
        crate::sms_provider::post_signed(&self.client, &config.webhook, body)
            .await
            .map_err(|e| {
                error!(to = %redact(mail.to), error = %e, "Email webhook failed");
                webhook_failure(e)
            })?;
        info!(to = %redact(mail.to), subject = %mail.subject, "Email handed to the webhook");
        Ok(())
    }

    /// Send verification email
    pub async fn send_verification(
        &self,
        to_email: &str,
        user_name: Option<&str>,
        token: &str,
    ) -> Result<()> {
        let verification_url = format!(
            "{}/verify-email?token={}",
            self.current().config.base_url.trim_end_matches('/'),
            token
        );
        let template = EmailTemplate::Verification {
            user_name: user_name.map(String::from),
            verification_url,
            expires_in_hours: 24,
        };
        self.send(to_email, user_name, template).await
    }

    /// Send password reset email
    pub async fn send_password_reset(
        &self,
        to_email: &str,
        user_name: Option<&str>,
        token: &str,
    ) -> Result<()> {
        let reset_url = password_reset_url(&self.current().config.base_url, token);
        let template = EmailTemplate::PasswordReset {
            user_name: user_name.map(String::from),
            reset_url,
            expires_in_hours: 1,
        };
        self.send(to_email, user_name, template).await
    }

    /// Send the invitation to a new account an administrator created: a link, good for
    /// `expires_in_days`, where the person chooses a password. `token` is the one-time
    /// password-reset token created for it.
    pub async fn send_user_invitation(
        &self,
        to_email: &str,
        user_name: Option<&str>,
        token: &str,
        expires_in_days: u32,
    ) -> Result<()> {
        let template = EmailTemplate::UserInvitation {
            user_name: user_name.map(String::from),
            set_password_url: password_reset_url(&self.current().config.base_url, token),
            expires_in_days,
        };
        self.send(to_email, user_name, template).await
    }

    /// Send login notification email with device info and location
    pub async fn send_login_notification(
        &self,
        to_email: &str,
        user_name: Option<&str>,
        ip_address: &str,
        device: &str,
        location: Option<&str>,
    ) -> Result<()> {
        let template = EmailTemplate::LoginNotification {
            user_name: user_name.map(String::from),
            ip_address: ip_address.to_string(),
            user_agent: device.to_string(),
            timestamp: chrono::Utc::now()
                .format("%Y-%m-%d %H:%M:%S UTC")
                .to_string(),
            location: location.map(String::from),
        };
        self.send(to_email, user_name, template).await
    }

    /// Send password changed notification
    pub async fn send_password_changed(
        &self,
        to_email: &str,
        user_name: Option<&str>,
    ) -> Result<()> {
        let template = EmailTemplate::PasswordChanged {
            user_name: user_name.map(String::from),
            timestamp: chrono::Utc::now()
                .format("%Y-%m-%d %H:%M:%S UTC")
                .to_string(),
        };
        self.send(to_email, user_name, template).await
    }

    /// Send 2FA enabled notification
    pub async fn send_2fa_enabled(
        &self,
        to_email: &str,
        user_name: Option<&str>,
        method: &str,
    ) -> Result<()> {
        let template = EmailTemplate::TwoFactorEnabled {
            user_name: user_name.map(String::from),
            method: method.to_string(),
        };
        self.send(to_email, user_name, template).await
    }

    /// Send 2FA disabled notification
    pub async fn send_2fa_disabled(&self, to_email: &str, user_name: Option<&str>) -> Result<()> {
        let template = EmailTemplate::TwoFactorDisabled {
            user_name: user_name.map(String::from),
        };
        self.send(to_email, user_name, template).await
    }

    /// Send welcome email
    pub async fn send_welcome(&self, to_email: &str, user_name: Option<&str>) -> Result<()> {
        let template = EmailTemplate::Welcome {
            user_name: user_name.map(String::from),
        };
        self.send(to_email, user_name, template).await
    }

    /// Send email change verification to the new email address
    pub async fn send_email_change_verification(
        &self,
        new_email: &str,
        verify_url: &str,
        old_email: &str,
    ) -> Result<()> {
        let template = EmailTemplate::EmailChange {
            old_email: old_email.to_string(),
            verify_url: verify_url.to_string(),
        };
        self.send(new_email, None, template).await
    }

    /// Send a security notice to one of an account's own
    /// addresses: `headline` and `detail` are fixed texts the server chose, never a value an IdP
    /// sent. Never call it with an address on the organization's verified domains: the
    /// organization's IdP administrators can read that mailbox.
    pub async fn send_security_notice(
        &self,
        to_email: &str,
        user_name: Option<&str>,
        headline: &str,
        detail: &str,
    ) -> Result<()> {
        let template = EmailTemplate::SecurityNotice {
            user_name: user_name.map(String::from),
            headline: headline.to_string(),
            detail: detail.to_string(),
        };
        self.send(to_email, user_name, template).await
    }

    /// [`Self::send_security_notice`] to an owner of `org_name`, about the organization (a
    /// pause of its link proofs, an owner's break-glass sign-in).
    pub async fn send_owner_security_notice(
        &self,
        to_email: &str,
        user_name: Option<&str>,
        org_name: &str,
        headline: &str,
        detail: &str,
    ) -> Result<()> {
        let detail = format!("Organization: {org_name}. {detail}");
        self.send_security_notice(to_email, user_name, headline, &detail)
            .await
    }

    /// Ask an owner of `org_name` to approve a change to the organization's single sign-on.
    /// `changes` are fixed-format lines (a secret only as "changed"). Unlike a security notice it
    /// also goes to an address on the organization's own domain: the request waits in the banner
    /// either way, and an owner whose only address is the organization's must still hear of it.
    pub async fn send_owner_change_notice(
        &self,
        to_email: &str,
        user_name: Option<&str>,
        org_name: &str,
        changes: Vec<String>,
    ) -> Result<()> {
        let template = EmailTemplate::SsoChangeRequested {
            user_name: user_name.map(String::from),
            org_name: org_name.to_string(),
            changes,
        };
        self.send(to_email, user_name, template).await
    }

    /// Tell an owner of `org_name` that its IdP signing certificate runs out on `expires_on`
    /// (`days_left`), or has (`None`). Like the approval request it
    /// also goes to an address on the organization's own domain.
    pub async fn send_sso_certificate_notice(
        &self,
        to_email: &str,
        user_name: Option<&str>,
        org_name: &str,
        expires_on: &str,
        days_left: Option<i64>,
        kind: lullaby_common::email::CertificateKind,
    ) -> Result<()> {
        let template = EmailTemplate::SsoCertificateExpiring {
            user_name: user_name.map(String::from),
            org_name: org_name.to_string(),
            expires_on: expires_on.to_string(),
            days_left,
            kind,
        };
        self.send(to_email, user_name, template).await
    }

    /// Send account recovery email to the recovery address
    pub async fn send_account_recovery(
        &self,
        recovery_email: &str,
        recovery_url: &str,
        account_email: &str,
    ) -> Result<()> {
        let template = EmailTemplate::AccountRecovery {
            account_email: account_email.to_string(),
            recovery_url: recovery_url.to_string(),
        };
        self.send(recovery_email, None, template).await
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{is_placeholder_address, password_reset_url, EmailService};
    use lullaby_common::{EmailConfig, EmailTemplate};

    /// A service that is "configured" but whose provider is unreachable: a send that reaches
    /// the network fails, one that is skipped returns `Ok`.
    fn unreachable_service() -> EmailService {
        EmailService::new(
            EmailConfig {
                api_key: "test-key".to_string(),
                api_base: "http://127.0.0.1:1".to_string(),
                ..EmailConfig::default()
            },
            "Lullaby",
        )
    }

    #[test]
    fn placeholder_addresses_are_recognised() {
        assert!(is_placeholder_address("phone_919876543210@lullaby.local"));
        assert!(is_placeholder_address("  Phone_1@LULLABY.LOCAL "));
        assert!(!is_placeholder_address("someone@lullaby.test"));
        assert!(!is_placeholder_address("a@lullaby.local.example.com"));
    }

    #[tokio::test]
    async fn send_skips_a_placeholder_address_without_an_error() {
        let svc = unreachable_service();
        // Real address: reaches the (unreachable) provider and fails.
        assert!(svc
            .send_welcome("real@example.invalid", None)
            .await
            .is_err());
        // Placeholder: skipped, Ok, no network.
        assert!(svc
            .send_password_changed("phone_919876543210@lullaby.local", None)
            .await
            .is_ok());
    }

    #[test]
    fn password_reset_link_matches_the_spa_route() {
        assert_eq!(
            password_reset_url("https://auth.lullaby.test/", "abc123"),
            "https://auth.lullaby.test/password/reset/abc123",
        );
    }

    #[test]
    fn test_email_templates() {
        let template = EmailTemplate::Verification {
            user_name: Some("John".to_string()),
            verification_url: "https://example.com/verify?token=abc123".to_string(),
            expires_in_hours: 24,
        };

        let brand = lullaby_common::EmailBrand {
            product_name: "Lullaby",
            base_url: "https://id.example.test",
            look: None,
        };
        assert_eq!(template.subject(&brand), "Verify your email address");
        assert!(template.render_html(&brand).contains("John"));
        assert!(template.render_html(&brand).contains("abc123"));
        assert!(template.render_text(&brand).contains("John"));
    }

    use lullaby_common::email::{EmailProviderKind, SmtpConfig, SmtpSecurity};
    use lullaby_common::EmailLook;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    /// A minimal SMTP server on 127.0.0.1 (no TLS, no auth) that keeps each message's DATA and
    /// refuses any recipient whose address contains `reject`, echoing the address as real
    /// servers do.
    async fn smtp_stub() -> (u16, Arc<Mutex<Vec<String>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mails: Arc<Mutex<Vec<String>>> = Arc::default();
        let kept = Arc::clone(&mails);
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let mails = Arc::clone(&kept);
                tokio::spawn(async move {
                    let (r, mut w) = sock.into_split();
                    let mut lines = BufReader::new(r).lines();
                    let _ = w.write_all(b"220 stub ESMTP\r\n").await;
                    let (mut in_data, mut data) = (false, String::new());
                    while let Ok(Some(line)) = lines.next_line().await {
                        if in_data {
                            if line == "." {
                                in_data = false;
                                mails.lock().unwrap().push(std::mem::take(&mut data));
                                let _ = w.write_all(b"250 2.0.0 queued\r\n").await;
                            } else {
                                data.push_str(&line);
                                data.push('\n');
                            }
                            continue;
                        }
                        let upper = line.to_ascii_uppercase();
                        let reply = if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                            "250-stub\r\n250 8BITMIME\r\n".to_string()
                        } else if upper.starts_with("RCPT") && line.contains("reject") {
                            format!("550 5.1.1 {} no such user\r\n", &line[8..])
                        } else if upper.starts_with("DATA") {
                            in_data = true;
                            "354 go ahead\r\n".to_string()
                        } else if upper.starts_with("QUIT") {
                            let _ = w.write_all(b"221 bye\r\n").await;
                            break;
                        } else {
                            "250 OK\r\n".to_string()
                        };
                        let _ = w.write_all(reply.as_bytes()).await;
                    }
                });
            }
        });
        (port, mails)
    }

    fn smtp_service(port: u16) -> EmailService {
        EmailService::new(
            EmailConfig {
                provider: Some(EmailProviderKind::Smtp),
                from_email: "id@example.com".into(),
                base_url: "https://login.acme.example".into(),
                smtp: SmtpConfig {
                    host: "127.0.0.1".into(),
                    port: Some(port),
                    security: SmtpSecurity::None,
                    ..SmtpConfig::default()
                },
                ..EmailConfig::default()
            },
            "Acme ID",
        )
    }

    #[tokio::test]
    async fn smtp_sends_a_branded_two_part_mail() {
        let (port, mails) = smtp_stub().await;
        let svc = smtp_service(port);
        assert!(svc.is_enabled());
        assert_eq!(svc.provider_name(), Some("smtp"));
        assert!(svc.setup_error().is_none());
        svc.send_password_reset("person@example.com", Some("Asha"), "tok123")
            .await
            .unwrap();
        let mail = mails.lock().unwrap()[0].clone();
        assert!(
            mail.contains("From: \"Acme ID\" <id@example.com>"),
            "{mail}"
        );
        assert!(mail.contains("To: person@example.com"), "{mail}");
        assert!(mail.contains("Subject: Reset your password"), "{mail}");
        assert!(mail.contains("multipart/alternative"), "{mail}");
        assert!(
            mail.contains("text/plain") && mail.contains("text/html"),
            "{mail}"
        );
        assert!(
            mail.contains("https://login.acme.example/password/reset/tok123"),
            "{mail}"
        );
    }

    /// A product name, a changed subject or a person's name with a line break in it never
    /// adds a header to the message, and markup in the person's name is escaped in the HTML.
    #[tokio::test]
    async fn no_value_adds_a_header_or_markup_to_an_smtp_mail() {
        let (port, mails) = smtp_stub().await;
        let svc = smtp_service(port);
        let mut texts = std::collections::BTreeMap::new();
        texts.insert(
            "email.welcome.subject".to_string(),
            "Hi\r\nBcc: subject@evil.example".to_string(),
        );
        svc.set_brand(
            "Acme\r\nBcc: name@evil.example",
            Some(EmailLook {
                texts,
                ..EmailLook::default()
            }),
        );
        svc.send_welcome(
            "person@example.com",
            Some("<script>alert(1)</script>\r\nBcc: user@evil.example"),
        )
        .await
        .unwrap();
        let mail = mails.lock().unwrap()[0].clone();
        // The message's own headers end at the first empty line; the plain-text part may say
        // anything, it is not a header.
        let headers = mail.split("\n\n").next().unwrap_or_default();
        assert!(
            !headers
                .lines()
                .any(|l| l.to_ascii_lowercase().starts_with("bcc:")),
            "{headers}"
        );
        let html = mail.split("text/html").nth(1).unwrap_or_default();
        assert!(
            !html.contains("<script>") && html.contains("&lt;script&gt;"),
            "{html}"
        );
        // A recipient with a line break is refused before any provider sees it.
        let err = svc
            .send_welcome("person@example.com\r\nBcc: x@evil.example", None)
            .await;
        assert!(err.is_err());
        assert_eq!(mails.lock().unwrap().len(), 1);
    }

    #[test]
    fn the_resend_from_header_quotes_the_name() {
        assert_eq!(
            super::from_header("Acme ID", "id@example.com"),
            "\"Acme ID\" <id@example.com>"
        );
        assert_eq!(
            super::from_header("Evil <ceo@bank.example>, \"x\\\r\nBcc: y", "id@example.com"),
            "\"Evil <ceo@bank.example>, \\\"x\\\\  Bcc: y\" <id@example.com>"
        );
        assert!(!super::sendable_recipient("a@b.example\nBcc: c@d"));
        assert!(super::sendable_recipient("a@b.example"));
    }

    #[tokio::test]
    async fn an_smtp_refusal_is_an_error_without_the_address() {
        let (port, _) = smtp_stub().await;
        let err = smtp_service(port)
            .send_welcome("reject-me@example.com", None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("550"), "{err}");
        assert!(!err.contains("reject-me"), "{err}");
    }

    #[tokio::test]
    async fn the_webhook_gets_signed_json_with_the_rendered_mail() {
        let (base, inbox) =
            crate::sms_provider::tests::stub(axum::http::StatusCode::ACCEPTED).await;
        let secret = "y".repeat(32);
        let svc = EmailService::new(
            EmailConfig {
                provider: Some(EmailProviderKind::Webhook),
                from_email: "id@example.com".into(),
                from_name: Some("Acme Accounts".into()),
                webhook: lullaby_common::sms::MessageWebhookConfig {
                    url: format!("{base}/mail"),
                    secret: secret.clone(),
                },
                ..EmailConfig::default()
            },
            "Acme ID",
        );
        svc.send_welcome("person@example.com", None).await.unwrap();
        let got = inbox.lock().unwrap()[0].clone();
        assert_eq!(got.path, "/mail");
        let json: serde_json::Value = serde_json::from_slice(&got.body).unwrap();
        assert_eq!(json["type"], "email");
        assert_eq!(json["kind"], "welcome");
        assert_eq!(json["to"], "person@example.com");
        assert_eq!(json["from_email"], "id@example.com");
        assert_eq!(json["from_name"], "Acme Accounts");
        assert_eq!(json["subject"], "Welcome to Acme ID");
        assert!(json["text"]
            .as_str()
            .unwrap()
            .contains("Welcome to Acme ID!"));
        assert!(json["html"].as_str().unwrap().contains("Acme ID"));
        let id = got.headers["webhook-id"].to_str().unwrap();
        let ts: i64 = got.headers["webhook-timestamp"]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        let sig = got.headers["webhook-signature"].to_str().unwrap();
        assert!(crate::webhook::verify_v1(&secret, id, ts, &got.body, sig));
    }

    #[tokio::test]
    async fn the_log_provider_sends_nothing_and_no_provider_skips() {
        let log = EmailService::new(
            EmailConfig {
                provider: Some(EmailProviderKind::Log),
                ..EmailConfig::default()
            },
            "Acme",
        );
        assert!(log.is_enabled());
        assert!(log.send_welcome("person@example.com", None).await.is_ok());
        let off = EmailService::new(EmailConfig::default(), "Acme");
        assert!(!off.is_enabled());
        assert_eq!(off.provider_name(), None);
        assert!(off.send_welcome("person@example.com", None).await.is_ok());
    }

    /// Records what the service reports.
    #[derive(Default)]
    pub(crate) struct Seen(pub(crate) Mutex<Vec<(String, &'static str, Option<String>)>>);

    impl crate::delivery::DeliveryObserver for Seen {
        fn record(
            &self,
            channel: lullaby_common::messaging::Channel,
            provider: &'static str,
            outcome: std::result::Result<(), &lullaby_common::messaging::DeliveryFailure>,
        ) {
            self.0.lock().unwrap().push((
                channel.as_str().to_string(),
                provider,
                outcome.err().map(|f| f.class.as_str().to_string()),
            ));
        }
    }

    #[tokio::test]
    async fn a_new_provider_takes_over_without_a_restart_and_every_attempt_is_reported() {
        let (base, inbox) =
            crate::sms_provider::tests::stub(axum::http::StatusCode::ACCEPTED).await;
        let seen = Arc::new(Seen::default());
        let svc = EmailService::new(EmailConfig::default(), "Acme ID").with_observer(seen.clone());
        assert!(!svc.is_enabled());
        assert!(
            svc.send_test("person@example.com").await.is_err(),
            "no provider"
        );

        let webhook = EmailConfig {
            provider: Some(EmailProviderKind::Webhook),
            from_email: "id@example.com".into(),
            webhook: lullaby_common::sms::MessageWebhookConfig {
                url: format!("{base}/mail"),
                secret: "z".repeat(32),
            },
            ..EmailConfig::default()
        };
        svc.reconfigure(webhook).unwrap();
        assert_eq!(svc.provider_name(), Some("webhook"));
        assert_eq!(svc.send_test("admin@example.com").await, Ok("webhook"));
        let got = inbox.lock().unwrap()[0].clone();
        let json: serde_json::Value = serde_json::from_slice(&got.body).unwrap();
        assert_eq!(json["kind"], "test");
        assert_eq!(json["subject"], "Test email from Acme ID");

        // A provider that refuses: reported as rejected, the reason without the address.
        let (refusing, _) =
            crate::sms_provider::tests::stub(axum::http::StatusCode::UNPROCESSABLE_ENTITY).await;
        svc.reconfigure(EmailConfig {
            provider: Some(EmailProviderKind::Webhook),
            from_email: "id@example.com".into(),
            webhook: lullaby_common::sms::MessageWebhookConfig {
                url: format!("{refusing}/mail"),
                secret: "z".repeat(32),
            },
            ..EmailConfig::default()
        })
        .unwrap();
        let err = svc
            .send_welcome("person@example.com", None)
            .await
            .unwrap_err();
        assert!(!err.to_string().contains("person@"), "{err}");
        assert_eq!(
            *seen.0.lock().unwrap(),
            vec![
                ("email".to_string(), "webhook", None),
                ("email".to_string(), "webhook", Some("rejected".to_string())),
            ]
        );

        // Back to none: skipped, nothing reported.
        svc.reconfigure(EmailConfig::default()).unwrap();
        assert!(!svc.is_enabled());
        assert!(svc.send_welcome("person@example.com", None).await.is_ok());
        assert_eq!(seen.0.lock().unwrap().len(), 2);
    }
}
