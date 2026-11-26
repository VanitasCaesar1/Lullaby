//! Message Central SMS OTP client
//!
//! Direct HTTP integration with Message Central API for sending and
//! verifying OTPs. Mirrors the proven pattern from backendgo's
//! `utils/messagecentral/client.go`.

use base64::Engine;
use reqwest::Client;
use serde::Deserialize;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tracing::{error, info, warn};

const AUTH_URL: &str = "https://cpaas.messagecentral.com/auth/v1/authentication/token";
const SEND_OTP_URL: &str = "https://cpaas.messagecentral.com/verification/v3/send";
const VALIDATE_OTP_URL: &str = "https://cpaas.messagecentral.com/verification/v3/validateOtp";

/// Cached auth token with expiry
struct CachedToken {
    token: String,
    expires_at: Instant,
}

/// SMS delivery channel
#[derive(Debug, Clone, Copy)]
pub enum Channel {
    Sms,
}

impl Channel {
    fn as_flow_type(&self) -> &'static str {
        match self {
            Self::Sms => "SMS",
        }
    }
}

/// Error type for Message Central operations
#[derive(Debug, thiserror::Error)]
pub enum McError {
    #[error("Message Central not configured")]
    NotConfigured,
    #[error("Failed to get auth token: {0}")]
    AuthFailed(String),
    #[error("Failed to send OTP: {0}")]
    SendFailed(String),
    #[error("Failed to validate OTP: {0}")]
    ValidateFailed(String),
    #[error("HTTP request failed: {0}")]
    HttpError(#[from] reqwest::Error),
}

/// Message Central HTTP client with token caching
pub struct MessageCentralClient {
    customer_id: String,
    password: String,
    http_client: Client,
    token: Arc<RwLock<Option<CachedToken>>>,
    configured: bool,
}

impl MessageCentralClient {
    /// Create a new client. If customer_id or password is empty, the client
    /// is marked as not configured and all operations return `McError::NotConfigured`.
    pub fn new(customer_id: &str, password: &str) -> Self {
        let configured = !customer_id.is_empty() && !password.is_empty();
        let http_client = Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("Failed to create HTTP client");

        Self {
            customer_id: customer_id.to_string(),
            password: password.to_string(),
            http_client,
            token: Arc::new(RwLock::new(None)),
            configured,
        }
    }

    pub fn is_configured(&self) -> bool {
        self.configured
    }

    /// Get or refresh the auth token (cached for 23 hours).
    async fn get_token(&self) -> Result<String, McError> {
        if !self.configured {
            return Err(McError::NotConfigured);
        }

        // Check cache (read lock)
        {
            let guard = self.token.read().await;
            if let Some(ref cached) = *guard {
                if Instant::now() < cached.expires_at {
                    return Ok(cached.token.clone());
                }
            }
        }

        // Refresh (write lock)
        let mut guard = self.token.write().await;
        // Double-check after acquiring write lock
        if let Some(ref cached) = *guard {
            if Instant::now() < cached.expires_at {
                return Ok(cached.token.clone());
            }
        }

        let encoded_password = base64::engine::general_purpose::STANDARD.encode(&self.password);

        let resp = self
            .http_client
            .get(AUTH_URL)
            .query(&[
                ("customerId", self.customer_id.as_str()),
                ("key", encoded_password.as_str()),
                ("scope", "NEW"),
                ("country", "91"),
            ])
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| McError::AuthFailed(e.to_string()))?;

        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();

        #[derive(Deserialize)]
        struct TokenResponse {
            #[serde(default)]
            token: String,
        }

        let result: TokenResponse = serde_json::from_str(&body)
            .map_err(|e| McError::AuthFailed(format!("parse error: {e}")))?;

        if result.token.is_empty() {
            return Err(McError::AuthFailed(format!("empty token, status={status}")));
        }

        info!("Message Central token refreshed");

        *guard = Some(CachedToken {
            token: result.token.clone(),
            expires_at: Instant::now() + Duration::from_secs(23 * 3600),
        });

        Ok(result.token)
    }

    /// Pre-warm the auth token on startup.
    pub async fn warmup(&self) {
        if !self.configured {
            return;
        }
        match self.get_token().await {
            Ok(_) => info!("Message Central token pre-warmed"),
            Err(e) => error!("Failed to pre-warm Message Central token: {e}"),
        }
    }

    /// Send OTP to a phone number via Message Central.
    ///
    /// Returns the verification ID needed for the validate call.
    ///
    /// # Errors
    /// Returns `McError::NotConfigured` if credentials are missing,
    /// `McError::SendFailed` if the API rejects the request after retries.
    pub async fn send_otp(
        &self,
        phone: &str,
        channel: Channel,
        otp_length: u32,
        otp_expiry_secs: u64,
    ) -> Result<String, McError> {
        if !self.configured {
            return Err(McError::NotConfigured);
        }

        let token = self.get_token().await?;
        let (clean_phone, country_code) = normalize_phone(phone);

        let otp_length = otp_length.to_string();
        let otp_expiry = otp_expiry_secs.to_string();
        let query = [
            ("countryCode", country_code.as_str()),
            ("customerId", self.customer_id.as_str()),
            ("flowType", channel.as_flow_type()),
            ("mobileNumber", clean_phone.as_str()),
            ("otpLength", otp_length.as_str()),
            ("otpExpiry", otp_expiry.as_str()),
        ];

        // Retry up to 3 times with exponential backoff
        let mut last_err = String::new();
        for attempt in 0u32..3 {
            if attempt > 0 {
                let backoff = Duration::from_secs(1 << attempt);
                info!(
                    attempt = attempt + 1,
                    backoff_ms = backoff.as_millis(),
                    "Retrying OTP send"
                );
                tokio::time::sleep(backoff).await;
            }

            let resp = match self
                .http_client
                .post(SEND_OTP_URL)
                .query(&query)
                .header("authToken", &token)
                .header("Accept", "application/json")
                .send()
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    last_err = e.to_string();
                    continue;
                }
            };

            let body = resp.text().await.unwrap_or_default();

            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct SendResponse {
                // Message Central sends `null` for these on some errors.
                #[serde(default)]
                response_code: Option<i32>,
                #[serde(default)]
                message: Option<String>,
                #[serde(default)]
                verification_id: Option<String>,
                #[serde(default)]
                data: Option<SendData>,
            }

            #[derive(Deserialize, Default)]
            #[serde(rename_all = "camelCase")]
            struct SendData {
                #[serde(default)]
                verification_id: Option<String>,
            }

            let result: SendResponse = serde_json::from_str(&body)
                .map_err(|e| McError::SendFailed(format!("parse error: {e}")))?;

            let response_code = result.response_code.unwrap_or_default();
            let message = result.message.unwrap_or_default();

            // 200 = success, 506 = already sent (still valid)
            if response_code == 200 || response_code == 506 {
                let vid = result
                    .data
                    .and_then(|d| d.verification_id)
                    .filter(|v| !v.is_empty())
                    .or(result.verification_id)
                    .unwrap_or_default();
                // Without an id the code can never be validated — don't
                // pretend the send worked.
                if vid.is_empty() {
                    return Err(McError::SendFailed(format!(
                        "no verificationId in response (code: {response_code})"
                    )));
                }
                info!(phone_ref = %treato_common::redact::redact(&clean_phone), channel = ?channel, response_code, "OTP sent via Message Central");
                return Ok(vid);
            }

            // Client errors (4xx) and provider rejections with no code — don't retry
            if response_code == 0 || (400..500).contains(&response_code) {
                return Err(McError::SendFailed(format!(
                    "{message} (code: {response_code})"
                )));
            }

            last_err = format!("{message} (code: {response_code})");
        }

        Err(McError::SendFailed(format!(
            "failed after 3 attempts: {last_err}"
        )))
    }

    /// Validate an OTP code against Message Central.
    ///
    /// # Errors
    /// Returns `McError::NotConfigured` if credentials are missing,
    /// `McError::ValidateFailed` on API errors.
    pub async fn validate_otp(
        &self,
        verification_id: &str,
        phone: &str,
        code: &str,
    ) -> Result<bool, McError> {
        if !self.configured {
            return Err(McError::NotConfigured);
        }

        let token = self.get_token().await?;
        let (clean_phone, country_code) = normalize_phone(phone);

        let resp = self
            .http_client
            .get(VALIDATE_OTP_URL)
            .query(&[
                ("countryCode", country_code.as_str()),
                ("mobileNumber", clean_phone.as_str()),
                ("verificationId", verification_id),
                ("customerId", self.customer_id.as_str()),
                ("code", code),
            ])
            .header("authToken", &token)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| McError::ValidateFailed(e.to_string()))?;

        let body = resp.text().await.unwrap_or_default();

        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct ValidateResponse {
            #[serde(default)]
            response_code: Option<i32>,
            #[serde(default)]
            data: Option<ValidateData>,
        }

        #[derive(Deserialize, Default)]
        #[serde(rename_all = "camelCase")]
        struct ValidateData {
            #[serde(default)]
            verification_status: Option<String>,
        }

        let result: ValidateResponse = serde_json::from_str(&body)
            .map_err(|e| McError::ValidateFailed(format!("parse error: {e}")))?;

        let response_code = result.response_code.unwrap_or_default();
        let status = result
            .data
            .and_then(|d| d.verification_status)
            .unwrap_or_default()
            .trim()
            .to_uppercase();
        let verified = response_code == 200 && status == "VERIFICATION_COMPLETED";

        if verified {
            info!(phone_ref = %treato_common::redact::redact(&clean_phone), "OTP verified via Message Central");
        } else {
            warn!(
                phone_ref = %treato_common::redact::redact(&clean_phone),
                status = %status,
                response_code,
                "OTP validation failed"
            );
        }

        Ok(verified)
    }
}

// ─── Phone normalization helpers ────────────────────────────────────────────

/// Normalize a phone number: strip the country code prefix and return
/// (last_10_digits, country_code). Defaults to country code "91" (India).
fn normalize_phone(phone: &str) -> (String, String) {
    let digits: String = phone.chars().filter(|c| c.is_ascii_digit()).collect();

    if digits.len() > 10 {
        let country_code = &digits[..digits.len() - 10];
        let local = &digits[digits.len() - 10..];
        (local.to_string(), country_code.to_string())
    } else {
        (digits, "91".to_string())
    }
}
