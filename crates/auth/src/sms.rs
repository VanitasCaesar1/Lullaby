//! SMS OTP service backed by Message Central
//!
//! Wraps `MessageCentralClient` and manages pending OTP state in
//! Dragonfly/Redis (via `CacheStore`) for multi-replica safety.
//! Falls back to in-memory storage when cache is unavailable.
//!
//! The public API (`send_otp`, `verify_otp`) is consumed by the phone
//! authentication handlers in `crates/api/src/handlers/phone.rs`.

use crate::message_central::{Channel, McError, MessageCentralClient};
use std::sync::Arc;
use tracing::{error, info, warn};
use treato_common::{OtpAction, PendingOtp, SmsConfig};
use treato_storage::CacheStore;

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

/// SMS OTP service
pub struct SmsService {
    config: SmsConfig,
    mc: MessageCentralClient,
    cache: Option<Arc<CacheStore>>,
}

impl SmsService {
    pub fn new(config: SmsConfig) -> Self {
        let mc = MessageCentralClient::new(&config.customer_id, &config.password);

        Self {
            config,
            mc,
            cache: None,
        }
    }

    /// Attach a cache store for Redis-backed OTP storage.
    /// Must be called before `send_otp`/`verify_otp` for multi-replica safety.
    pub fn with_cache(mut self, cache: Arc<CacheStore>) -> Self {
        self.cache = Some(cache);
        self
    }

    /// Whether SMS auth is enabled (credentials present)
    pub fn is_enabled(&self) -> bool {
        self.config.enabled && self.mc.is_configured()
    }

    /// Pre-warm the Message Central auth token on startup
    pub async fn warmup(&self) {
        self.mc.warmup().await;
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
        self.send_otp_with_channel(phone, action, ttl_secs, None)
            .await
    }

    /// Send an OTP via SMS, the only supported phone OTP channel.
    /// If `channel` is `None`, defaults to SMS.
    pub async fn send_otp_with_channel(
        &self,
        phone: &str,
        action: OtpAction,
        ttl_secs: u64,
        channel: Option<Channel>,
    ) -> Result<PendingOtp, String> {
        if !self.is_enabled() {
            return Err("SMS authentication is not enabled".to_string());
        }

        let ch = channel.unwrap_or(Channel::Sms);

        let verification_id = self
            .mc
            .send_otp(
                phone,
                ch,
                self.config.otp_length,
                self.config.otp_expiry_secs,
            )
            .await
            .map_err(|e| match e {
                McError::NotConfigured => "SMS provider not configured".to_string(),
                other => format!("Failed to send OTP: {other}"),
            })?;

        let pending = PendingOtp::new(phone.to_string(), action, verification_id, ttl_secs);

        // Store pending OTP in Redis (with TTL) for multi-replica safety.
        // The SMS is already out, so a failed write means the user can never
        // verify — surface it instead of reporting success.
        let key = format!("{}{}", SMS_OTP_PREFIX, pending.request_id);
        let phone_key = format!("{}{}", SMS_OTP_PHONE_PREFIX, phone);
        let json =
            serde_json::to_string(&pending).map_err(|e| format!("Failed to serialize OTP: {e}"))?;

        let cache = self
            .cache
            .as_ref()
            .ok_or_else(|| OTP_STORAGE_UNAVAILABLE.to_string())?;
        for (k, v) in [(&key, json), (&phone_key, pending.request_id.to_string())] {
            match cache.set(k, &v, ttl_secs).await {
                Ok(true) => {}
                Ok(false) => {
                    error!("OTP cache unavailable (no connection) — pending OTP not stored");
                    return Err(OTP_STORAGE_UNAVAILABLE.to_string());
                }
                Err(e) => {
                    error!("OTP cache write failed: {e}");
                    return Err(OTP_STORAGE_UNAVAILABLE.to_string());
                }
            }
        }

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
        if !self.is_enabled() {
            return Err("SMS authentication is not enabled".to_string());
        }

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

        // Validate via Message Central
        let verified = self
            .mc
            .validate_otp(&pending.verification_id, phone, otp)
            .await
            .map_err(|e| format!("OTP validation failed: {e}"))?;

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
    use treato_common::CacheConfig;

    #[tokio::test]
    async fn uncounted_guess_is_refused() {
        // A disconnected cache answers `incr_with_ttl` with `Ok(None)`. The guess was not
        // counted, so it must not reach Message Central.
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
