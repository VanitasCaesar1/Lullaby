//! SMS delivery providers: send one text, nothing else.
//!
//! With these the service makes the code itself, keeps only its hash, and checks it
//! (`sms.rs`); the provider only delivers the text. Message Central is different (it makes and
//! checks the code) and lives in `message_central.rs`. Which one runs is `[sms] provider`.
//!
//! - [`TwilioSender`]: Twilio's Messages API, account SID and auth token, plain HTTPS.
//! - [`WebhookSender`]: a signed JSON POST to a gateway of your own (any SMS vendor, or one that
//!   needs registered templates and wants only the code).
//! - [`LogSender`]: development only; writes the text to the log. Refused in production by
//!   the config check.

use std::time::Duration;

use async_trait::async_trait;
use lullaby_common::redact::redact;
use lullaby_common::sms::{MessageWebhookConfig, TwilioConfig};
use reqwest::Client;
use serde::Serialize;
use tracing::{info, warn};
use uuid::Uuid;

/// How long one delivery request may take.
const SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// Why a text was not handed to the provider.
#[derive(Debug, thiserror::Error)]
pub enum SmsError {
    #[error("SMS provider not configured")]
    NotConfigured,
    /// The provider refused this message (bad number, account problem). Retrying will not help.
    #[error("SMS provider refused the message: {0}")]
    Rejected(String),
    /// The provider could not be reached or failed (network, 5xx).
    #[error("SMS provider unavailable: {0}")]
    Unavailable(String),
}

/// One text to deliver.
#[derive(Debug, Clone, Copy)]
pub struct SmsMessage<'a> {
    /// E.164 recipient.
    pub to: &'a str,
    /// The full text.
    pub body: &'a str,
    /// The code in the text, for gateways that fill their own registered template.
    pub code: &'a str,
    /// What the code is for (`login`, `register`, `verify`, `password_reset`, `recovery`).
    pub purpose: &'a str,
    /// Seconds the code lives.
    pub expires_in_secs: u64,
}

/// Delivers a text.
#[async_trait]
pub trait SmsSender: Send + Sync {
    /// The provider's config name (`twilio`, `webhook`, `log`), for logs.
    fn name(&self) -> &'static str;
    async fn send(&self, message: &SmsMessage<'_>) -> Result<(), SmsError>;
}

fn http_client() -> Client {
    Client::builder()
        .timeout(SEND_TIMEOUT)
        .build()
        .unwrap_or_default()
}

/// Twilio's Messages API (`POST /2010-04-01/Accounts/{sid}/Messages.json`, basic auth).
pub struct TwilioSender {
    config: TwilioConfig,
    client: Client,
}

impl TwilioSender {
    pub fn new(config: TwilioConfig) -> Self {
        Self {
            config,
            client: http_client(),
        }
    }

    /// The Messages endpoint for the account. The SID is a path segment, so it is escaped.
    fn endpoint(&self) -> Result<url::Url, SmsError> {
        let mut url =
            url::Url::parse(self.config.api_base.trim()).map_err(|_| SmsError::NotConfigured)?;
        url.path_segments_mut()
            .map_err(|_| SmsError::NotConfigured)?
            .pop_if_empty()
            .extend([
                "2010-04-01",
                "Accounts",
                self.config.account_sid.trim(),
                "Messages.json",
            ]);
        Ok(url)
    }

    /// The form fields of a message: `To`, `Body`, and `From` or `MessagingServiceSid`.
    fn form<'a>(&'a self, message: &SmsMessage<'a>) -> Vec<(&'static str, &'a str)> {
        let mut form = vec![("To", message.to), ("Body", message.body)];
        let service = self.config.messaging_service_sid.trim();
        if service.is_empty() {
            form.push(("From", self.config.from.trim()));
        } else {
            form.push(("MessagingServiceSid", service));
        }
        form
    }
}

#[async_trait]
impl SmsSender for TwilioSender {
    fn name(&self) -> &'static str {
        "twilio"
    }

    async fn send(&self, message: &SmsMessage<'_>) -> Result<(), SmsError> {
        if self.config.account_sid.is_empty() || self.config.auth_token.is_empty() {
            return Err(SmsError::NotConfigured);
        }
        let resp = self
            .client
            .post(self.endpoint()?)
            .basic_auth(
                self.config.account_sid.trim(),
                Some(self.config.auth_token.trim()),
            )
            .form(&self.form(message))
            .send()
            .await
            .map_err(|e| SmsError::Unavailable(e.without_url().to_string()))?;
        let status = resp.status();
        if status.is_success() {
            info!(to = %redact(message.to), purpose = message.purpose, "SMS handed to Twilio");
            return Ok(());
        }
        // Twilio's error body names the number in `message`; keep only its numeric code.
        let code = resp
            .json::<serde_json::Value>()
            .await
            .ok()
            .and_then(|v| v.get("code").and_then(serde_json::Value::as_i64))
            .unwrap_or_default();
        warn!(to = %redact(message.to), status = %status, twilio_code = code, "Twilio refused the SMS");
        if status.is_server_error() || status.as_u16() == 429 {
            Err(SmsError::Unavailable(format!("Twilio {status} ({code})")))
        } else {
            Err(SmsError::Rejected(format!("Twilio {status} ({code})")))
        }
    }
}

/// The JSON a delivery webhook receives.
#[derive(Debug, Serialize)]
struct WebhookSms<'a> {
    /// Always `sms`.
    r#type: &'static str,
    to: &'a str,
    body: &'a str,
    code: &'a str,
    purpose: &'a str,
    expires_in_secs: u64,
}

/// POST `body` to `config.url`, signed as Standard Webhooks does: `webhook-id`,
/// `webhook-timestamp`, and `webhook-signature: v1,<base64 hmac_sha256(secret,
/// "{id}.{timestamp}.{body}")>`. Any 2xx is delivered; 5xx, 429 and network errors are
/// [`SmsError::Unavailable`], other answers [`SmsError::Rejected`]. Shared with the email webhook.
pub(crate) async fn post_signed(
    client: &Client,
    config: &MessageWebhookConfig,
    body: Vec<u8>,
) -> Result<(), SmsError> {
    if config.url.is_empty() || config.secret.is_empty() {
        return Err(SmsError::NotConfigured);
    }
    let id = format!("msg_{}", Uuid::new_v4().simple());
    let timestamp = chrono::Utc::now().timestamp();
    let signature = crate::webhook::sign_v1(config.secret.trim(), &id, timestamp, &body)
        .ok_or(SmsError::NotConfigured)?;
    let resp = client
        .post(config.url.trim())
        .header("content-type", "application/json")
        .header("webhook-id", &id)
        .header("webhook-timestamp", timestamp.to_string())
        .header("webhook-signature", signature)
        .body(body)
        .send()
        .await
        // The URL can carry a token in its path or query: never in an error.
        .map_err(|e| SmsError::Unavailable(e.without_url().to_string()))?;
    let status = resp.status();
    if status.is_success() {
        Ok(())
    } else if status.is_server_error() || status.as_u16() == 429 {
        Err(SmsError::Unavailable(format!("webhook answered {status}")))
    } else {
        Err(SmsError::Rejected(format!("webhook answered {status}")))
    }
}

/// A signed JSON POST to a gateway of your own.
pub struct WebhookSender {
    config: MessageWebhookConfig,
    client: Client,
}

impl WebhookSender {
    pub fn new(config: MessageWebhookConfig) -> Self {
        Self {
            config,
            client: http_client(),
        }
    }
}

#[async_trait]
impl SmsSender for WebhookSender {
    fn name(&self) -> &'static str {
        "webhook"
    }

    async fn send(&self, message: &SmsMessage<'_>) -> Result<(), SmsError> {
        let body = serde_json::to_vec(&WebhookSms {
            r#type: "sms",
            to: message.to,
            body: message.body,
            code: message.code,
            purpose: message.purpose,
            expires_in_secs: message.expires_in_secs,
        })
        .map_err(|e| SmsError::Rejected(e.to_string()))?;
        post_signed(&self.client, &self.config, body).await?;
        info!(to = %redact(message.to), purpose = message.purpose, "SMS handed to the webhook");
        Ok(())
    }
}

/// Development only: writes the text (with its code) to the log and delivers nothing. The
/// config check refuses it on the production deployment and flags it on any public bind.
pub struct LogSender;

#[async_trait]
impl SmsSender for LogSender {
    fn name(&self) -> &'static str {
        "log"
    }

    async fn send(&self, message: &SmsMessage<'_>) -> Result<(), SmsError> {
        warn!(
            to = %redact(message.to),
            purpose = message.purpose,
            "SMS not delivered (log provider, development only): {}",
            message.body
        );
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use axum::body::Bytes;
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use axum::Router;
    use std::sync::{Arc, Mutex};

    /// One request a stub received.
    #[derive(Debug, Clone)]
    pub(crate) struct Received {
        pub path: String,
        pub headers: HeaderMap,
        pub body: Vec<u8>,
    }

    pub(crate) type Inbox = Arc<Mutex<Vec<Received>>>;

    /// A stand-in HTTP server on 127.0.0.1 that records every POST and answers `status`.
    pub(crate) async fn stub(status: StatusCode) -> (String, Inbox) {
        let inbox: Inbox = Arc::default();
        let app = Router::new()
            .route(
                "/*path",
                post(
                    move |State(inbox): State<Inbox>,
                          uri: axum::http::Uri,
                          headers: HeaderMap,
                          body: Bytes| async move {
                        inbox.lock().unwrap().push(Received {
                            path: uri.path().to_string(),
                            headers,
                            body: body.to_vec(),
                        });
                        (status, "{\"code\": 21211, \"message\": \"bad +15550000\"}")
                    },
                ),
            )
            .with_state(Arc::clone(&inbox));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (base, inbox)
    }

    const MESSAGE: SmsMessage<'static> = SmsMessage {
        to: "+14155552671",
        body: "123456 is your Lullaby verification code.",
        code: "123456",
        purpose: "login",
        expires_in_secs: 300,
    };

    fn twilio(base: &str, service: &str) -> TwilioSender {
        TwilioSender::new(TwilioConfig {
            account_sid: "AC123".into(),
            auth_token: "tok".into(),
            from: if service.is_empty() {
                "+14155550100".into()
            } else {
                String::new()
            },
            messaging_service_sid: service.into(),
            api_base: base.into(),
        })
    }

    fn form_of(body: &[u8]) -> Vec<(String, String)> {
        url::form_urlencoded::parse(body).into_owned().collect()
    }

    #[tokio::test]
    async fn twilio_posts_the_message_form_with_basic_auth() {
        let (base, inbox) = stub(StatusCode::CREATED).await;
        twilio(&base, "").send(&MESSAGE).await.unwrap();
        let got = inbox.lock().unwrap()[0].clone();
        assert_eq!(got.path, "/2010-04-01/Accounts/AC123/Messages.json");
        // Basic base64("AC123:tok")
        assert_eq!(got.headers["authorization"], "Basic QUMxMjM6dG9r");
        assert_eq!(
            form_of(&got.body),
            vec![
                ("To".to_string(), "+14155552671".to_string()),
                ("Body".to_string(), MESSAGE.body.to_string()),
                ("From".to_string(), "+14155550100".to_string()),
            ]
        );

        twilio(&base, "MG9").send(&MESSAGE).await.unwrap();
        let got = inbox.lock().unwrap()[1].clone();
        assert!(form_of(&got.body).contains(&("MessagingServiceSid".into(), "MG9".into())));
        assert!(!form_of(&got.body).iter().any(|(k, _)| k == "From"));
    }

    #[tokio::test]
    async fn twilio_errors_say_whether_a_retry_can_help() {
        let (base, _) = stub(StatusCode::BAD_REQUEST).await;
        let err = twilio(&base, "").send(&MESSAGE).await.unwrap_err();
        assert!(matches!(err, SmsError::Rejected(_)), "{err}");
        assert!(err.to_string().contains("21211"));
        assert!(
            !err.to_string().contains("+1555"),
            "no number from the body: {err}"
        );

        let (base, _) = stub(StatusCode::SERVICE_UNAVAILABLE).await;
        let err = twilio(&base, "").send(&MESSAGE).await.unwrap_err();
        assert!(matches!(err, SmsError::Unavailable(_)), "{err}");

        // Nothing listens on port 9.
        let err = twilio("http://127.0.0.1:9", "")
            .send(&MESSAGE)
            .await
            .unwrap_err();
        assert!(matches!(err, SmsError::Unavailable(_)), "{err}");

        let mut unconfigured = twilio(&base, "");
        unconfigured.config.auth_token.clear();
        assert!(matches!(
            unconfigured.send(&MESSAGE).await,
            Err(SmsError::NotConfigured)
        ));
    }

    #[tokio::test]
    async fn the_webhook_posts_signed_json() {
        let (base, inbox) = stub(StatusCode::NO_CONTENT).await;
        let secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw".to_string();
        let sender = WebhookSender::new(MessageWebhookConfig {
            url: format!("{base}/sms"),
            secret: secret.clone(),
        });
        sender.send(&MESSAGE).await.unwrap();
        let got = inbox.lock().unwrap()[0].clone();
        assert_eq!(got.path, "/sms");
        let json: serde_json::Value = serde_json::from_slice(&got.body).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "type": "sms",
                "to": "+14155552671",
                "body": MESSAGE.body,
                "code": "123456",
                "purpose": "login",
                "expires_in_secs": 300,
            })
        );
        let id = got.headers["webhook-id"].to_str().unwrap();
        let ts: i64 = got.headers["webhook-timestamp"]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        let sig = got.headers["webhook-signature"].to_str().unwrap();
        assert!(crate::webhook::verify_v1(&secret, id, ts, &got.body, sig));
        assert!(!crate::webhook::verify_v1(
            "whsec_other",
            id,
            ts,
            &got.body,
            sig
        ));
    }

    #[tokio::test]
    async fn a_webhook_that_refuses_is_an_error() {
        let (base, _) = stub(StatusCode::UNPROCESSABLE_ENTITY).await;
        let sender = WebhookSender::new(MessageWebhookConfig {
            url: format!("{base}/sms"),
            secret: "x".repeat(32),
        });
        assert!(matches!(
            sender.send(&MESSAGE).await,
            Err(SmsError::Rejected(_))
        ));
        let (base, _) = stub(StatusCode::BAD_GATEWAY).await;
        let sender = WebhookSender::new(MessageWebhookConfig {
            url: format!("{base}/sms"),
            secret: "x".repeat(32),
        });
        assert!(matches!(
            sender.send(&MESSAGE).await,
            Err(SmsError::Unavailable(_))
        ));
    }

    #[tokio::test]
    async fn the_log_provider_delivers_nothing_and_succeeds() {
        assert!(LogSender.send(&MESSAGE).await.is_ok());
        assert_eq!(LogSender.name(), "log");
    }
}
