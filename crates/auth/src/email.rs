//! Email service using Resend HTTP API
//!
//! Sends transactional emails (verification, password reset, login notifications)
//! via the Resend API (`https://api.resend.com/emails`).

use reqwest::Client;
use serde::Serialize;
use std::time::Duration;
use tracing::{debug, error, info};
use treato_common::{EmailConfig, EmailTemplate, Error, Result};

/// Domain of the placeholder address `User::new_with_phone` generates for an
/// account that has no real email (`phone_<digits>@treato.local`). Nothing can
/// be delivered there.
const PLACEHOLDER_EMAIL_DOMAIN: &str = "@treato.local";

/// Whether `address` is a generated placeholder (case-insensitive, ignoring
/// surrounding whitespace) rather than a deliverable mailbox.
pub fn is_placeholder_address(address: &str) -> bool {
    address
        .trim()
        .to_ascii_lowercase()
        .ends_with(PLACEHOLDER_EMAIL_DOMAIN)
}

/// Email service backed by Resend
pub struct EmailService {
    config: EmailConfig,
    client: Client,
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

#[derive(Serialize)]
struct ResendRequest<'a> {
    from: String,
    to: Vec<&'a str>,
    subject: &'a str,
    html: String,
    text: String,
}

impl EmailService {
    pub fn new(config: EmailConfig) -> Self {
        let client = Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("Failed to create HTTP client for email");

        Self { config, client }
    }

    /// The page that cancels a recovery of the account (`POST /recovery/hold/cancel` with the
    /// token): the "this was not me" link of the recovery notices.
    pub fn recovery_cancel_url(&self, token: &str) -> String {
        recovery_cancel_url(&self.config.base_url, token)
    }

    /// Whether email sending is enabled (API key present)
    pub fn is_enabled(&self) -> bool {
        !self.config.api_key.is_empty()
    }

    /// Send an email using a template via Resend API
    pub async fn send(
        &self,
        to_email: &str,
        _to_name: Option<&str>,
        template: EmailTemplate,
    ) -> Result<()> {
        // A phone-only account's placeholder address is not a mailbox: sending would bounce
        // and leak the account's phone digits to the provider. Not an error for the caller.
        if is_placeholder_address(to_email) {
            debug!(
                template = template.subject(),
                to = %treato_common::redact::redact(to_email),
                "Email skipped (placeholder address)"
            );
            return Ok(());
        }

        if !self.is_enabled() {
            info!(
                template = template.subject(),
                to = %treato_common::redact::redact(to_email),
                "Email skipped (Resend not configured)"
            );
            return Ok(());
        }

        let from = format!("{} <{}>", self.config.from_name, self.config.from_email);
        let body = ResendRequest {
            from,
            to: vec![to_email],
            subject: template.subject(),
            html: template.render_html(),
            text: template.render_text(),
        };

        let resp = self
            .client
            .post(format!(
                "{}/emails",
                self.config.api_base.trim_end_matches('/')
            ))
            .header("Authorization", format!("Bearer {}", self.config.api_key))
            .json(&body)
            .send()
            .await
            .map_err(|e| Error::Internal(format!("Resend request failed: {e}")))?;

        let status = resp.status();
        if status.is_success() {
            info!(
                to = %treato_common::redact::redact(to_email),
                subject = template.subject(),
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
                to = %treato_common::redact::redact(to_email),
                status = %status,
                error_name = %error_name,
                "Resend API error"
            );
            Err(Error::Internal(format!(
                "Resend returned {status} ({error_name})"
            )))
        }
    }

    /// Send verification email
    pub async fn send_verification(
        &self,
        to_email: &str,
        user_name: Option<&str>,
        token: &str,
    ) -> Result<()> {
        let verification_url = format!("{}/verify-email?token={}", self.config.base_url, token);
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
        let reset_url = password_reset_url(&self.config.base_url, token);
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
            set_password_url: password_reset_url(&self.config.base_url, token),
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

    /// Send a security notice (enterprise SSO design §A.11) to one of an account's own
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
    /// (`days_left`), or has (`None`) (enterprise SSO design B8). Like the approval request it
    /// also goes to an address on the organization's own domain.
    pub async fn send_sso_certificate_notice(
        &self,
        to_email: &str,
        user_name: Option<&str>,
        org_name: &str,
        expires_on: &str,
        days_left: Option<i64>,
        kind: treato_common::email::CertificateKind,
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
mod tests {
    use super::{is_placeholder_address, password_reset_url, EmailService};
    use treato_common::{EmailConfig, EmailTemplate};

    /// A service that is "configured" but whose provider is unreachable: a send that reaches
    /// the network fails, one that is skipped returns `Ok`.
    fn unreachable_service() -> EmailService {
        EmailService::new(EmailConfig {
            api_key: "test-key".to_string(),
            api_base: "http://127.0.0.1:1".to_string(),
            ..EmailConfig::default()
        })
    }

    #[test]
    fn placeholder_addresses_are_recognised() {
        assert!(is_placeholder_address("phone_919876543210@treato.local"));
        assert!(is_placeholder_address("  Phone_1@TREATO.LOCAL "));
        assert!(!is_placeholder_address("someone@treatoapp.com"));
        assert!(!is_placeholder_address("a@treato.local.example.com"));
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
            .send_password_changed("phone_919876543210@treato.local", None)
            .await
            .is_ok());
    }

    #[test]
    fn password_reset_link_matches_the_spa_route() {
        assert_eq!(
            password_reset_url("https://auth.treatoapp.com/", "abc123"),
            "https://auth.treatoapp.com/password/reset/abc123",
        );
    }

    #[test]
    fn test_email_templates() {
        let template = EmailTemplate::Verification {
            user_name: Some("John".to_string()),
            verification_url: "https://example.com/verify?token=abc123".to_string(),
            expires_in_hours: 24,
        };

        assert_eq!(template.subject(), "Verify your email address");
        assert!(template.render_html().contains("John"));
        assert!(template.render_html().contains("abc123"));
        assert!(template.render_text().contains("John"));
    }
}
