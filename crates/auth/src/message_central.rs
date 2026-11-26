//! Message Central SMS OTP adapter (`[sms] provider = "message_central"`).
//!
//! Message Central's verification API makes, sends and checks the code itself: the service only
//! keeps the verification id it returns. Every other SMS provider just delivers a text
//! (`sms_provider.rs`). Numbers are E.164; the recipient's country calling code is read from the
//! number, never assumed.

use base64::Engine;
use lullaby_common::sms::MessageCentralConfig;
use reqwest::Client;
use serde::Deserialize;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tracing::{error, info, warn};

const AUTH_PATH: &str = "/auth/v1/authentication/token";
const SEND_OTP_PATH: &str = "/verification/v3/send";
const VALIDATE_OTP_PATH: &str = "/verification/v3/validateOtp";

/// Cached auth token with expiry
struct CachedToken {
    token: String,
    expires_at: Instant,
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
    #[error("Not an E.164 phone number")]
    InvalidNumber,
    #[error("HTTP request failed: {0}")]
    HttpError(#[from] reqwest::Error),
}

/// Message Central HTTP client with token caching
pub struct MessageCentralClient {
    customer_id: String,
    password: String,
    /// The account's country calling code, sent with the token request.
    account_country: String,
    api_base: String,
    http_client: Client,
    token: Arc<RwLock<Option<CachedToken>>>,
    configured: bool,
}

impl MessageCentralClient {
    /// Create a new client. If customer_id or password is empty, the client
    /// is marked as not configured and all operations return `McError::NotConfigured`.
    pub fn new(config: &MessageCentralConfig) -> Self {
        let configured = !config.customer_id.is_empty() && !config.password.is_empty();
        let http_client = Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_default();

        Self {
            customer_id: config.customer_id.clone(),
            password: config.password.clone(),
            account_country: config.account_country.trim().to_string(),
            api_base: config.api_base.trim_end_matches('/').to_string(),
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
            .get(format!("{}{AUTH_PATH}", self.api_base))
            .query(&[
                ("customerId", self.customer_id.as_str()),
                ("key", encoded_password.as_str()),
                ("scope", "NEW"),
                ("country", self.account_country.as_str()),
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
        otp_length: u32,
        otp_expiry_secs: u64,
    ) -> Result<String, McError> {
        if !self.configured {
            return Err(McError::NotConfigured);
        }

        let (country_code, clean_phone) = split_e164(phone).ok_or(McError::InvalidNumber)?;
        let token = self.get_token().await?;

        let otp_length = otp_length.to_string();
        let otp_expiry = otp_expiry_secs.to_string();
        let query = [
            ("countryCode", country_code),
            ("customerId", self.customer_id.as_str()),
            ("flowType", "SMS"),
            ("mobileNumber", clean_phone),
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
                .post(format!("{}{SEND_OTP_PATH}", self.api_base))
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
                info!(phone_ref = %lullaby_common::redact::redact(clean_phone), response_code, "OTP sent via Message Central");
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

        let (country_code, clean_phone) = split_e164(phone).ok_or(McError::InvalidNumber)?;
        let token = self.get_token().await?;

        let resp = self
            .http_client
            .get(format!("{}{VALIDATE_OTP_PATH}", self.api_base))
            .query(&[
                ("countryCode", country_code),
                ("mobileNumber", clean_phone),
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
            info!(phone_ref = %lullaby_common::redact::redact(clean_phone), "OTP verified via Message Central");
        } else {
            warn!(
                phone_ref = %lullaby_common::redact::redact(clean_phone),
                status = %status,
                response_code,
                "OTP validation failed"
            );
        }

        Ok(verified)
    }
}

// ─── Phone numbers ──────────────────────────────────────────────────────────

/// Two-digit country calling codes (ITU-T E.164 assignments). Every other code starting with 2-9
/// is three digits; `1` and `7` are the only one-digit codes. Codes are prefix-free, so the
/// first digits of an E.164 number decide its code.
const TWO_DIGIT_CODES: &[&str] = &[
    "20", "27", "30", "31", "32", "33", "34", "36", "39", "40", "41", "43", "44", "45", "46", "47",
    "48", "49", "51", "52", "53", "54", "55", "56", "57", "58", "60", "61", "62", "63", "64", "65",
    "66", "81", "82", "84", "86", "90", "91", "92", "93", "94", "95", "98",
];

/// Split an E.164 number (`+` and digits) into its country calling code and national number,
/// the two fields Message Central asks for. `None` for anything else: no country is assumed.
fn split_e164(phone: &str) -> Option<(&str, &str)> {
    let digits = phone.strip_prefix('+')?;
    if !lullaby_common::sms::is_e164(phone) {
        return None;
    }
    let len = match digits.as_bytes().first()? {
        b'1' | b'7' => 1,
        _ if TWO_DIGIT_CODES.iter().any(|c| digits.starts_with(c)) => 2,
        _ => 3,
    };
    let (code, national) = digits.split_at(len);
    (!national.is_empty()).then_some((code, national))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::{Query, State};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[test]
    fn the_country_comes_from_the_number() {
        assert_eq!(split_e164("+14155552671"), Some(("1", "4155552671")));
        assert_eq!(split_e164("+79161234567"), Some(("7", "9161234567")));
        assert_eq!(split_e164("+447911123456"), Some(("44", "7911123456")));
        assert_eq!(split_e164("+919876543210"), Some(("91", "9876543210")));
        assert_eq!(split_e164("+353851234567"), Some(("353", "851234567")));
        assert_eq!(split_e164("+971501234567"), Some(("971", "501234567")));
        // No country is assumed for a number without one.
        assert_eq!(split_e164("9876543210"), None);
        assert_eq!(split_e164("+91 98765 43210"), None);
    }

    type Seen = Arc<Mutex<Vec<(String, HashMap<String, String>)>>>;

    /// A stand-in for Message Central on 127.0.0.1 that records each call's path and query.
    async fn stub() -> (String, Seen) {
        let seen: Seen = Arc::default();
        let record = |path: &'static str| {
            move |State(seen): State<Seen>, Query(q): Query<HashMap<String, String>>| async move {
                seen.lock().unwrap().push((path.to_string(), q));
                match path {
                    "token" => Json(serde_json::json!({ "token": "tok" })),
                    "send" => Json(serde_json::json!({
                        "responseCode": 200, "data": { "verificationId": "v-1" }
                    })),
                    _ => Json(serde_json::json!({
                        "responseCode": 200,
                        "data": { "verificationStatus": "VERIFICATION_COMPLETED" }
                    })),
                }
            }
        };
        let app = Router::new()
            .route(AUTH_PATH, get(record("token")))
            .route(SEND_OTP_PATH, post(record("send")))
            .route(VALIDATE_OTP_PATH, get(record("validate")))
            .with_state(Arc::clone(&seen));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (base, seen)
    }

    #[tokio::test]
    async fn requests_carry_the_account_country_and_the_recipients_own_code() {
        let (base, seen) = stub().await;
        let client = MessageCentralClient::new(&MessageCentralConfig {
            customer_id: "C-1".into(),
            password: "pw".into(),
            account_country: "44".into(),
            api_base: base,
        });
        let id = client.send_otp("+14155552671", 6, 300).await.unwrap();
        assert_eq!(id, "v-1");
        assert!(client
            .validate_otp(&id, "+14155552671", "123456")
            .await
            .unwrap());
        // A number with no country is refused before any request.
        assert!(matches!(
            client.send_otp("4155552671", 6, 300).await,
            Err(McError::InvalidNumber)
        ));

        let calls = seen.lock().unwrap().clone();
        let names: Vec<&str> = calls.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(names, ["token", "send", "validate"], "the token is cached");
        assert_eq!(calls[0].1["country"], "44");
        assert_eq!(calls[0].1["customerId"], "C-1");
        assert_eq!(calls[1].1["countryCode"], "1");
        assert_eq!(calls[1].1["mobileNumber"], "4155552671");
        assert_eq!(calls[1].1["otpLength"], "6");
        assert_eq!(calls[2].1["verificationId"], "v-1");
        assert_eq!(calls[2].1["code"], "123456");
    }
}
