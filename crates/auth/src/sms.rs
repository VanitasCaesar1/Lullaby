//! SMS OTP service: one code flow over a configurable provider (`[sms] provider`).
//!
//! Two models, chosen by the provider:
//! - **The provider checks the code** (Message Central): it makes and sends the code and returns
//!   a verification id; a guess is checked by asking the provider.
//! - **The service checks the code** (Twilio, webhook, log): the service makes a random code,
//!   stores only its hash (bound to the request id), hands the text to the provider, and checks
//!   a guess against the hash in constant time.
//!
//! Either way the pending request lives in Dragonfly/Redis (via `CacheStore`) for multi-replica
//! safety, wrong guesses are capped per code, and a code verifies only for its purpose. The
//! public API (`send_otp`, `verify_otp`) is used by the phone handlers in
//! `crates/api/src/handlers/`.

use crate::email_otp::stored_code;
use crate::message_central::{McError, MessageCentralClient};
use crate::sms_provider::{LogSender, SmsMessage, SmsSender, TwilioSender, WebhookSender};
use lullaby_common::{OtpAction, PendingOtp, SmsConfig, SmsProviderKind};
use lullaby_storage::CacheStore;
use rand::Rng;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tracing::{error, info, warn};

/// Redis key prefix for pending SMS OTPs
const SMS_OTP_PREFIX: &str = "sms_otp:";
/// Redis key prefix for phone→request_id reverse lookup
const SMS_OTP_PHONE_PREFIX: &str = "sms_otp_phone:";

/// Error string returned when pending-OTP storage (cache) is unusable.
pub const OTP_STORAGE_UNAVAILABLE: &str = "OTP storage unavailable";

/// Wrong-code attempts allowed per sent OTP before it is burned.
const MAX_VERIFY_ATTEMPTS: u64 = 5;
/// Redis key prefix for per-request wrong-attempt counters
const SMS_OTP_ATTEMPTS_PREFIX: &str = "sms_otp_attempts:";

/// Count one guess (`INCR` + `EXPIRE`) and return the running total. A counter that cannot be
/// written is `OTP_STORAGE_UNAVAILABLE`: an uncounted guess is never let through, or the
/// five-guess cap would vanish whenever the cache blips.
async fn record_attempt(cache: &CacheStore, key: &str, ttl_secs: u64) -> Result<u64, String> {
    match cache.incr_with_ttl(key, ttl_secs).await {
        Ok(Some(count)) => Ok(count),
        Ok(None) => {
            error!("OTP cache unavailable; SMS attempt count not recorded");
            Err(OTP_STORAGE_UNAVAILABLE.to_string())
        }
        Err(e) => {
            error!("SMS OTP attempt count write failed: {e}");
            Err(OTP_STORAGE_UNAVAILABLE.to_string())
        }
    }
}

fn pending_key(request_id: &str) -> String {
    format!("{SMS_OTP_PREFIX}{request_id}")
}

fn phone_key(phone: &str) -> String {
    format!("{SMS_OTP_PHONE_PREFIX}{phone}")
}

/// Write one pending-OTP key with `ttl_secs`. A cache that cannot take it is
/// `OTP_STORAGE_UNAVAILABLE`.
async fn store(cache: &CacheStore, key: &str, value: &str, ttl_secs: u64) -> Result<(), String> {
    match cache.set(key, value, ttl_secs).await {
        Ok(true) => Ok(()),
        Ok(false) => {
            error!("OTP cache unavailable (no connection) — pending OTP not stored");
            Err(OTP_STORAGE_UNAVAILABLE.to_string())
        }
        Err(e) => {
            error!("OTP cache write failed: {e}");
            Err(OTP_STORAGE_UNAVAILABLE.to_string())
        }
    }
}

/// Write the pending request itself (found by its request id).
async fn store_record(
    cache: &CacheStore,
    pending: &PendingOtp,
    ttl_secs: u64,
) -> Result<(), String> {
    let json =
        serde_json::to_string(pending).map_err(|e| format!("Failed to serialize OTP: {e}"))?;
    store(
        cache,
        &pending_key(&pending.request_id.to_string()),
        &json,
        ttl_secs,
    )
    .await
}

/// Point the phone at the request (`/otp/verify` finds a code by phone alone).
async fn store_pointer(
    cache: &CacheStore,
    pending: &PendingOtp,
    ttl_secs: u64,
) -> Result<(), String> {
    store(
        cache,
        &phone_key(&pending.phone),
        &pending.request_id.to_string(),
        ttl_secs,
    )
    .await
}

/// Who makes and checks codes.
enum Backend {
    /// The provider makes, sends and checks the code (Message Central).
    ProviderVerified(MessageCentralClient),
    /// The service makes and checks the code; the provider delivers the text.
    Delivery(Box<dyn SmsSender>),
}

/// A random code of `len` digits from the OS CSPRNG (leading zeros kept).
fn new_code(len: u32) -> String {
    let len = len.clamp(4, 10);
    let n: u64 = rand::rngs::OsRng.gen_range(0..10u64.pow(len));
    format!("{n:0width$}", width = len as usize)
}

/// The text of a code message: `{code}`, `{product}` and `{minutes}` filled in, in one pass (a
/// product name that looks like a placeholder is not expanded again).
fn render_message(template: &str, code: &str, product: &str, ttl_secs: u64) -> String {
    let minutes = ttl_secs.div_ceil(60).max(1).to_string();
    let mut out = String::with_capacity(template.len() + 16);
    let mut rest = template;
    while let Some(at) = rest.find('{') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let (value, len) = if rest.starts_with("{code}") {
            (code, "{code}".len())
        } else if rest.starts_with("{product}") {
            (product, "{product}".len())
        } else if rest.starts_with("{minutes}") {
            (minutes.as_str(), "{minutes}".len())
        } else {
            ("{", 1)
        };
        out.push_str(value);
        rest = &rest[len..];
    }
    out.push_str(rest);
    out
}

/// SMS OTP service
pub struct SmsService {
    config: SmsConfig,
    backend: Option<Backend>,
    product_name: String,
    cache: Option<Arc<CacheStore>>,
}

impl SmsService {
    /// The service for `config` (checked first by `SmsConfig::problems`). Off, or with no
    /// provider, it is disabled. `product_name` goes into the text of each code.
    pub fn new(config: SmsConfig, product_name: &str) -> Self {
        let backend = match (config.enabled, config.provider) {
            (true, Some(SmsProviderKind::MessageCentral)) => Some(Backend::ProviderVerified(
                MessageCentralClient::new(&config.message_central),
            )),
            (true, Some(SmsProviderKind::Twilio)) => Some(Backend::Delivery(Box::new(
                TwilioSender::new(config.twilio.clone()),
            ))),
            (true, Some(SmsProviderKind::Webhook)) => Some(Backend::Delivery(Box::new(
                WebhookSender::new(config.webhook.clone()),
            ))),
            (true, Some(SmsProviderKind::Log)) => Some(Backend::Delivery(Box::new(LogSender))),
            _ => None,
        };
        Self {
            config,
            backend,
            product_name: product_name.to_string(),
            cache: None,
        }
    }

    /// The provider's config name, for the boot log (`None` when SMS is off).
    pub fn provider_name(&self) -> Option<&'static str> {
        match self.backend.as_ref()? {
            Backend::ProviderVerified(_) => Some("message_central"),
            Backend::Delivery(sender) => Some(sender.name()),
        }
    }

    /// Attach a cache store for Redis-backed OTP storage.
    /// Must be called before `send_otp`/`verify_otp` for multi-replica safety.
    pub fn with_cache(mut self, cache: Arc<CacheStore>) -> Self {
        self.cache = Some(cache);
        self
    }

    /// Whether SMS auth is enabled (a provider is set up)
    pub fn is_enabled(&self) -> bool {
        match &self.backend {
            Some(Backend::ProviderVerified(mc)) => mc.is_configured(),
            Some(Backend::Delivery(_)) => true,
            None => false,
        }
    }

    /// Pre-warm the provider on startup (Message Central's auth token).
    pub async fn warmup(&self) {
        if let Some(Backend::ProviderVerified(mc)) = &self.backend {
            mc.warmup().await;
        }
    }

    /// Send an OTP to the given phone number.
    ///
    /// Returns a `PendingOtp` containing the `request_id` the caller should
    /// pass back when verifying.
    pub async fn send_otp(
        &self,
        phone: &str,
        action: OtpAction,
        ttl_secs: u64,
    ) -> Result<PendingOtp, String> {
        let Some(backend) = self.backend.as_ref().filter(|_| self.is_enabled()) else {
            return Err("SMS authentication is not enabled".to_string());
        };
        let cache = self
            .cache
            .as_ref()
            .ok_or_else(|| OTP_STORAGE_UNAVAILABLE.to_string())?;

        let pending = match backend {
            Backend::ProviderVerified(mc) => {
                let verification_id = mc
                    .send_otp(phone, self.config.otp_length, self.config.otp_expiry_secs)
                    .await
                    .map_err(|e| match e {
                        McError::NotConfigured => "SMS provider not configured".to_string(),
                        other => format!("Failed to send OTP: {other}"),
                    })?;
                let pending = PendingOtp::new(phone.to_string(), action, verification_id, ttl_secs);
                // The SMS is already out, so a failed write means the user can never
                // verify — surface it instead of reporting success.
                store_record(cache, &pending, ttl_secs).await?;
                store_pointer(cache, &pending, ttl_secs).await?;
                pending
            }
            Backend::Delivery(sender) => {
                let code = new_code(self.config.otp_length);
                let mut pending =
                    PendingOtp::new(phone.to_string(), action, String::new(), ttl_secs);
                pending.verification_id = stored_code(pending.request_id, &code);
                // Stored before it is sent: a code that went out is always checkable.
                store_record(cache, &pending, ttl_secs).await?;
                let body =
                    render_message(&self.config.message, &code, &self.product_name, ttl_secs);
                let message = SmsMessage {
                    to: phone,
                    body: &body,
                    code: &code,
                    purpose: action.as_str(),
                    expires_in_secs: ttl_secs,
                };
                if let Err(e) = sender.send(&message).await {
                    // Not delivered: drop the request so it cannot be found by phone.
                    let _ = cache
                        .delete(&pending_key(&pending.request_id.to_string()))
                        .await;
                    let _ = cache.delete(&phone_key(phone)).await;
                    return Err(format!("Failed to send OTP: {e}"));
                }
                pending
            }
        };

        info!(action = ?action, "OTP send requested");

        Ok(pending)
    }

    /// Verify an OTP code for a previously sent request.
    ///
    /// `purposes` lists the `OtpAction`s the caller accepts. A code sent for another purpose
    /// answers as if it did not exist and is not counted, so a sign-in code cannot reset a
    /// password or attach a phone, and the other way round.
    pub async fn verify_otp(
        &self,
        request_id: &str,
        phone: &str,
        otp: &str,
        purposes: &[OtpAction],
    ) -> Result<bool, String> {
        let Some(backend) = self.backend.as_ref().filter(|_| self.is_enabled()) else {
            return Err("SMS authentication is not enabled".to_string());
        };

        // Only digits of the configured length ever reach the provider.
        if otp.len() != self.config.otp_length as usize || !otp.bytes().all(|b| b.is_ascii_digit())
        {
            return Err("Invalid OTP code".to_string());
        }

        // Look up pending request from Redis
        let key = format!("{}{}", SMS_OTP_PREFIX, request_id);
        let pending: PendingOtp = if let Some(ref cache) = self.cache {
            let json = cache
                .get(&key)
                .await
                .map_err(|e| format!("Cache error: {e}"))?
                .ok_or_else(|| "OTP request not found or expired".to_string())?;
            serde_json::from_str(&json).map_err(|e| format!("Failed to deserialize OTP: {e}"))?
        } else {
            return Err("OTP storage not available".to_string());
        };

        if pending.is_expired() {
            if let Some(ref cache) = self.cache {
                let _ = cache.delete(&key).await;
            }
            return Err("OTP has expired".to_string());
        }

        if pending.phone != phone {
            return Err("Phone number mismatch".to_string());
        }

        if !purposes.contains(&pending.action) {
            warn!(action = ?pending.action, "OTP presented for another purpose");
            return Err("OTP request not found or expired".to_string());
        }

        // Cap wrong guesses per sent code; the counter dies with the OTP.
        let attempts_key = format!("{}{}", SMS_OTP_ATTEMPTS_PREFIX, request_id);
        let Some(cache) = self.cache.as_ref() else {
            return Err(OTP_STORAGE_UNAVAILABLE.to_string());
        };
        let attempt = record_attempt(cache, &attempts_key, pending.remaining_secs()).await?;
        if attempt > MAX_VERIFY_ATTEMPTS {
            if let Some(ref cache) = self.cache {
                let _ = cache.delete(&key).await;
                let _ = cache
                    .delete(&format!("{}{}", SMS_OTP_PHONE_PREFIX, phone))
                    .await;
            }
            warn!("OTP burned after too many wrong attempts");
            return Err("Too many attempts. Request a new code.".to_string());
        }

        let verified = match backend {
            Backend::ProviderVerified(mc) => mc
                .validate_otp(&pending.verification_id, phone, otp)
                .await
                .map_err(|e| format!("OTP validation failed: {e}"))?,
            Backend::Delivery(_) => bool::from(
                stored_code(pending.request_id, otp)
                    .as_bytes()
                    .ct_eq(pending.verification_id.as_bytes()),
            ),
        };

        if verified {
            // Remove from Redis on successful verification
            if let Some(ref cache) = self.cache {
                let _ = cache.delete(&key).await;
                let phone_key = format!("{}{}", SMS_OTP_PHONE_PREFIX, phone);
                let _ = cache.delete(&phone_key).await;
                let _ = cache.delete(&attempts_key).await;
            }
            info!("OTP verified successfully");
        }

        Ok(verified)
    }

    /// Get a pending OTP by request ID
    pub async fn get_pending(&self, request_id: &str) -> Option<PendingOtp> {
        let key = format!("{}{}", SMS_OTP_PREFIX, request_id);
        if let Some(ref cache) = self.cache {
            cache
                .get(&key)
                .await
                .ok()
                .flatten()
                .and_then(|json| serde_json::from_str(&json).ok())
        } else {
            None
        }
    }

    /// Remove expired pending OTPs — no-op when using Redis (TTL handles expiry).
    pub async fn cleanup_expired(&self) {
        // Redis TTL handles expiry automatically — nothing to do.
    }

    /// Find the most recent non-expired pending OTP for a phone number.
    /// Used by the unified `/otp/verify` endpoint which doesn't require `request_id`.
    pub async fn find_pending_by_phone(&self, phone: &str) -> Option<PendingOtp> {
        let phone_key = format!("{}{}", SMS_OTP_PHONE_PREFIX, phone);
        if let Some(ref cache) = self.cache {
            let request_id = cache.get(&phone_key).await.ok().flatten()?;
            let key = format!("{}{}", SMS_OTP_PREFIX, request_id);
            let json = cache.get(&key).await.ok().flatten()?;
            let pending: PendingOtp = serde_json::from_str(&json).ok()?;
            if pending.is_expired() {
                None
            } else {
                Some(pending)
            }
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lullaby_common::CacheConfig;

    #[test]
    fn codes_have_the_configured_length_and_keep_leading_zeros() {
        for len in [4, 6, 8, 10] {
            for _ in 0..50 {
                let code = new_code(len);
                assert_eq!(code.len(), len as usize);
                assert!(code.bytes().all(|b| b.is_ascii_digit()));
            }
        }
    }

    #[test]
    fn the_message_names_the_product_and_the_lifetime() {
        assert_eq!(
            render_message(
                lullaby_common::sms::DEFAULT_SMS_MESSAGE,
                "012345",
                "Acme",
                300
            ),
            "012345 is your Acme verification code. It expires in 5 minutes."
        );
        // A product name that looks like a placeholder is not expanded again.
        assert_eq!(
            render_message("{product}: {code}", "1234", "{code}", 61),
            "{code}: 1234"
        );
    }

    #[test]
    fn the_provider_follows_the_config_and_off_means_off() {
        let mut config = SmsConfig::default();
        assert!(!SmsService::new(config.clone(), "Acme").is_enabled());
        config.provider = Some(SmsProviderKind::Log);
        assert!(
            !SmsService::new(config.clone(), "Acme").is_enabled(),
            "not enabled"
        );
        config.enabled = true;
        let svc = SmsService::new(config.clone(), "Acme");
        assert!(svc.is_enabled());
        assert_eq!(svc.provider_name(), Some("log"));
        config.provider = Some(SmsProviderKind::MessageCentral);
        let svc = SmsService::new(config, "Acme");
        assert!(!svc.is_enabled(), "no Message Central credentials");
    }

    #[tokio::test]
    async fn uncounted_guess_is_refused() {
        // A disconnected cache answers `incr_with_ttl` with `Ok(None)`. The guess was not
        // counted, so it must not reach the provider.
        let cache = CacheStore::connect(&CacheConfig {
            enabled: false,
            ..CacheConfig::default()
        })
        .await;
        assert_eq!(
            record_attempt(&cache, "sms_otp_attempts:test", 60)
                .await
                .unwrap_err(),
            OTP_STORAGE_UNAVAILABLE
        );
    }
}
