//! SMS/OTP types for phone authentication
//!
//! Treato ID integrates directly with Message Central for SMS OTP.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// SMS provider configuration
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SmsConfig {
    /// Whether SMS auth is enabled
    #[serde(default)]
    pub enabled: bool,
    /// Provider name (currently only "message_central")
    #[serde(default = "default_provider")]
    pub provider: String,
    /// Message Central customer ID (override via MESSAGE_CENTRAL_CUSTOMER_ID env)
    #[serde(default)]
    pub customer_id: String,
    /// Message Central password (override via MESSAGE_CENTRAL_PASSWORD env)
    #[serde(default)]
    pub password: String,
    /// Message Central email (override via MESSAGE_CENTRAL_EMAIL env)
    #[serde(default)]
    pub email: String,
    /// OTP code length (default 6)
    #[serde(default = "default_otp_length")]
    pub otp_length: u32,
    /// OTP expiry in seconds (default 300 = 5 minutes)
    #[serde(default = "default_otp_expiry")]
    pub otp_expiry_secs: u64,
    /// Default country code for phone normalization (default "91" for India)
    #[serde(default = "default_country_code")]
    pub default_country_code: String,
}

fn default_provider() -> String {
    "message_central".to_string()
}
fn default_otp_length() -> u32 {
    6
}
fn default_otp_expiry() -> u64 {
    300
}
fn default_country_code() -> String {
    "91".to_string()
}

impl Default for SmsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: default_provider(),
            customer_id: String::new(),
            password: String::new(),
            email: String::new(),
            otp_length: 6,
            otp_expiry_secs: 300,
            default_country_code: "91".to_string(),
        }
    }
}

// Keep the old name as a type alias for backward compatibility during migration.
// Config files that use `[sms]` with the old fields will still deserialize into
// SmsConfig because all fields have defaults.
pub type SmsWebhookConfig = SmsConfig;

/// SMS channel for OTP delivery
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum SmsChannel {
    #[default]
    Sms,
}

impl SmsChannel {
    pub fn as_flow_type(&self) -> &'static str {
        match self {
            Self::Sms => "SMS",
        }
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

/// Pending OTP request (stored temporarily)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingOtp {
    pub request_id: Uuid,
    pub phone: String,
    pub action: OtpAction,
    /// Message Central verification ID (needed for validate call)
    pub verification_id: String,
    pub created_at: String,
    pub expires_at: String,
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

// Legacy types kept for compilation compatibility — these were used by the old
// webhook-based SmsService. They can be removed once all references are cleaned up.

/// Request sent to webhook to initiate OTP (legacy — unused)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendOtpRequest {
    pub request_id: Uuid,
    pub phone: String,
    pub action: OtpAction,
    pub timestamp: String,
}

/// Response from send OTP webhook (legacy — unused)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendOtpResponse {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference_id: Option<String>,
}

/// Request sent to webhook to verify OTP (legacy — unused)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyOtpRequest {
    pub request_id: Uuid,
    pub phone: String,
    pub otp: String,
    pub timestamp: String,
}

/// Response from verify OTP webhook (legacy — unused)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyOtpResponse {
    pub verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<OtpError>,
}

/// OTP verification error codes
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtpError {
    Expired,
    Invalid,
    TooManyAttempts,
    NotFound,
    ProviderError,
}
