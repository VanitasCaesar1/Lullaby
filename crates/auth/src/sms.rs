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

use crate::delivery::DeliveryObserver;
use crate::email_otp::stored_code;
use crate::message_central::{McError, MessageCentralClient};
use crate::sms_provider::{
    LogSender, SmsError, SmsMessage, SmsSender, TwilioSender, WebhookSender,
};
use lullaby_common::messaging::{Channel, DeliveryFailure, FailureClass};
use lullaby_common::{OtpAction, PendingOtp, SmsConfig, SmsProviderKind};
use lullaby_storage::CacheStore;
use rand::Rng;
use std::sync::{Arc, RwLock};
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

/// One provider setup: the config it was built from and its backend.
struct Active {
    config: SmsConfig,
    backend: Option<Backend>,
}

impl Active {
    fn new(config: SmsConfig) -> Self {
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
        Self { config, backend }
    }

    fn provider_name(&self) -> Option<&'static str> {
        match self.backend.as_ref()? {
            Backend::ProviderVerified(_) => Some("message_central"),
            Backend::Delivery(sender) => Some(sender.name()),
        }
    }

    fn is_enabled(&self) -> bool {
        match &self.backend {
            Some(Backend::ProviderVerified(mc)) => mc.is_configured(),
            Some(Backend::Delivery(_)) => true,
            None => false,
        }
    }
}

fn mc_failure(e: &McError) -> DeliveryFailure {
    let class = match e {
        McError::NotConfigured => FailureClass::Misconfigured,
        McError::HttpError(_) => FailureClass::Unavailable,
        McError::InvalidNumber
        | McError::AuthFailed(_)
        | McError::SendFailed(_)
        | McError::ValidateFailed(_) => FailureClass::Rejected,
    };
    // Message Central's errors carry no number; keep the variant's text only.
    DeliveryFailure::new(class, format!("Message Central: {e}"))
}

fn sender_failure(e: &SmsError) -> DeliveryFailure {
    let class = match e {
        SmsError::NotConfigured => FailureClass::Misconfigured,
        SmsError::Rejected(_) => FailureClass::Rejected,
        SmsError::Unavailable(_) => FailureClass::Unavailable,
    };
    DeliveryFailure::new(class, e.to_string())
}

/// What [`SmsService::verify_otp_checked`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtpCheck {
    /// The code was right.
    pub verified: bool,
    /// It was right and it was test mode's fixed code.
    pub test_mode: bool,
}

/// SMS OTP service. The provider can be replaced while the service runs
/// ([`SmsService::reconfigure`]): a send or a check takes the provider of the moment it starts.
pub struct SmsService {
    active: RwLock<Arc<Active>>,
    /// The name in each code's text; replaced when the brand changes
    /// ([`SmsService::set_product_name`]).
    product_name: RwLock<String>,
    cache: Option<Arc<CacheStore>>,
    observer: Option<Arc<dyn DeliveryObserver>>,
    /// `[test_mode]`: fixed sign-in and sign-up codes for matching numbers, never sent; a
    /// re-authentication code too when its caller opts in ([`Self::send_otp_with_test_mode`]).
    test_mode: Option<Arc<lullaby_common::config::TestModeConfig>>,
}

impl SmsService {
    /// The service for `config` (checked first by `SmsConfig::problems`). Off, or with no
    /// provider, it is disabled. `product_name` goes into the text of each code.
    pub fn new(config: SmsConfig, product_name: &str) -> Self {
        Self {
            active: RwLock::new(Arc::new(Active::new(config))),
            product_name: RwLock::new(product_name.to_string()),
            cache: None,
            observer: None,
            test_mode: None,
        }
    }

    /// Turn on test mode (`[test_mode]`; the caller has refused it on production): a sign-in or
    /// sign-up code for a matching number is the fixed code, made and checked here; no provider
    /// (Message Central, the webhook or any other) is asked to send or check it.
    pub fn with_test_mode(mut self, test_mode: lullaby_common::config::TestModeConfig) -> Self {
        self.test_mode = test_mode.is_enabled().then(|| Arc::new(test_mode));
        self
    }

    /// The fixed test-mode code `phone` gets for `action` without asking, if any: sign-in and
    /// sign-up only. Any other code is real unless its caller opts in
    /// ([`Self::send_otp_with_test_mode`]).
    pub fn test_mode_code(&self, phone: &str, action: OtpAction) -> Option<String> {
        if !matches!(action, OtpAction::Login | OtpAction::Register) {
            return None;
        }
        self.pattern_code(phone)
    }

    /// Whether `phone` matches a test-mode pattern (test mode on), whatever the purpose.
    pub fn in_test_mode(&self, phone: &str) -> bool {
        self.pattern_code(phone).is_some()
    }

    fn pattern_code(&self, phone: &str) -> Option<String> {
        self.test_mode
            .as_ref()?
            .code_for_phone(phone)
            .map(str::to_string)
    }

    /// The product name each code's text carries now.
    pub fn product_name(&self) -> String {
        match self.product_name.read() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        }
    }

    /// Name `product_name` in every code's text from now on (the brand changed).
    pub fn set_product_name(&self, product_name: &str) {
        match self.product_name.write() {
            Ok(mut g) => *g = product_name.to_string(),
            Err(p) => *p.into_inner() = product_name.to_string(),
        }
    }

    /// Tell `observer` the outcome of every delivery attempt.
    pub fn with_observer(mut self, observer: Arc<dyn DeliveryObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    fn current(&self) -> Arc<Active> {
        match self.active.read() {
            Ok(guard) => Arc::clone(&guard),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    /// Send through `config` from now on (checked first by `SmsConfig::problems`). Codes already
    /// sent stay checkable when the model does not change (the service keeps their hashes);
    /// a code that Message Central made cannot be checked by another provider, and the reverse.
    pub fn reconfigure(&self, config: SmsConfig) {
        let next = Arc::new(Active::new(config));
        match self.active.write() {
            Ok(mut guard) => *guard = next,
            Err(poisoned) => *poisoned.into_inner() = next,
        }
    }

    fn observe(&self, provider: &'static str, outcome: Result<(), &DeliveryFailure>) {
        if let Some(observer) = &self.observer {
            observer.record(Channel::Sms, provider, outcome);
        }
    }

    /// The provider's config name, for the boot log (`None` when SMS is off).
    pub fn provider_name(&self) -> Option<&'static str> {
        self.current().provider_name()
    }

    /// Attach a cache store for Redis-backed OTP storage.
    /// Must be called before `send_otp`/`verify_otp` for multi-replica safety.
    pub fn with_cache(mut self, cache: Arc<CacheStore>) -> Self {
        self.cache = Some(cache);
        self
    }

    /// Whether SMS auth is enabled (a provider is set up)
    pub fn is_enabled(&self) -> bool {
        self.current().is_enabled()
    }

    /// Pre-warm the provider on startup (Message Central's auth token).
    pub async fn warmup(&self) {
        if let Some(Backend::ProviderVerified(mc)) = &self.current().backend {
            mc.warmup().await;
        }
    }

    /// Send the console's test message to `to` (E.164) through the provider in use, and say which
    /// one that was. A delivery provider gets a fixed text with no code (`purpose` `test`);
    /// Message Central sends one of its own codes, which is never checked. Recorded like any
    /// delivery.
    pub async fn send_test(&self, to: &str) -> Result<&'static str, DeliveryFailure> {
        let active = self.current();
        let (Some(provider), Some(backend)) = (
            active.provider_name().filter(|_| active.is_enabled()),
            active.backend.as_ref(),
        ) else {
            return Err(DeliveryFailure::new(
                FailureClass::Misconfigured,
                "No SMS provider is configured",
            ));
        };
        let outcome = match backend {
            Backend::ProviderVerified(mc) => mc
                .send_otp(to, active.config.otp_length, active.config.otp_expiry_secs)
                .await
                .map(|_| ())
                .map_err(|e| mc_failure(&e)),
            Backend::Delivery(sender) => {
                let body = format!(
                    "Test message from {}: SMS delivery works. No action is needed.",
                    self.product_name()
                );
                sender
                    .send(&SmsMessage {
                        to,
                        body: &body,
                        code: "",
                        purpose: "test",
                        expires_in_secs: 0,
                    })
                    .await
                    .map_err(|e| sender_failure(&e))
            }
        };
        match outcome {
            Ok(()) => {
                self.observe(provider, Ok(()));
                Ok(provider)
            }
            Err(failure) => {
                self.observe(provider, Err(&failure));
                Err(failure)
            }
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
        let test_mode = matches!(action, OtpAction::Login | OtpAction::Register);
        self.send_otp_with_test_mode(phone, action, ttl_secs, test_mode)
            .await
    }

    /// [`Self::send_otp`], with the caller deciding whether test mode may give a matching number
    /// the fixed code (`test_mode`). Re-authentication callers opt in only for an account the
    /// fixed code could sign in to on its own; a merge's donor code never does.
    pub async fn send_otp_with_test_mode(
        &self,
        phone: &str,
        action: OtpAction,
        ttl_secs: u64,
        test_mode: bool,
    ) -> Result<PendingOtp, String> {
        if let Some(code) = test_mode.then(|| self.pattern_code(phone)).flatten() {
            // Test mode: the fixed code, kept here as a hash like any code this service makes;
            // nothing is sent and the provider never sees it (it works with SMS off, too).
            let cache = self
                .cache
                .as_ref()
                .ok_or_else(|| OTP_STORAGE_UNAVAILABLE.to_string())?;
            let mut pending = PendingOtp::new(phone.to_string(), action, String::new(), ttl_secs);
            pending.verification_id = stored_code(pending.request_id, &code);
            pending.test_mode = true;
            store_record(cache, &pending, ttl_secs).await?;
            store_pointer(cache, &pending, ttl_secs).await?;
            warn!(action = ?action, "Test-mode SMS code issued; nothing sent");
            return Ok(pending);
        }
        let active = self.current();
        let Some(backend) = active.backend.as_ref().filter(|_| active.is_enabled()) else {
            return Err("SMS authentication is not enabled".to_string());
        };
        let provider = active.provider_name().unwrap_or("none");
        let config = &active.config;
        let cache = self
            .cache
            .as_ref()
            .ok_or_else(|| OTP_STORAGE_UNAVAILABLE.to_string())?;

        let pending = match backend {
            Backend::ProviderVerified(mc) => {
                let verification_id = match mc
                    .send_otp(phone, config.otp_length, config.otp_expiry_secs)
                    .await
                {
                    Ok(id) => {
                        self.observe(provider, Ok(()));
                        id
                    }
                    Err(e) => {
                        self.observe(provider, Err(&mc_failure(&e)));
                        return Err(match e {
                            McError::NotConfigured => "SMS provider not configured".to_string(),
                            other => format!("Failed to send OTP: {other}"),
                        });
                    }
                };
                let pending = PendingOtp::new(phone.to_string(), action, verification_id, ttl_secs);
                // The SMS is already out, so a failed write means the user can never
                // verify — surface it instead of reporting success.
                store_record(cache, &pending, ttl_secs).await?;
                store_pointer(cache, &pending, ttl_secs).await?;
                pending
            }
            Backend::Delivery(sender) => {
                let code = new_code(config.otp_length);
                let mut pending =
                    PendingOtp::new(phone.to_string(), action, String::new(), ttl_secs);
                pending.verification_id = stored_code(pending.request_id, &code);
                // Stored before it is sent: a code that went out is always checkable.
                store_record(cache, &pending, ttl_secs).await?;
                let body = render_message(&config.message, &code, &self.product_name(), ttl_secs);
                let message = SmsMessage {
                    to: phone,
                    body: &body,
                    code: &code,
                    purpose: action.as_str(),
                    expires_in_secs: ttl_secs,
                };
                if let Err(e) = sender.send(&message).await {
                    self.observe(provider, Err(&sender_failure(&e)));
                    // Not delivered: drop the request so it cannot be found by phone.
                    let _ = cache
                        .delete(&pending_key(&pending.request_id.to_string()))
                        .await;
                    let _ = cache.delete(&phone_key(phone)).await;
                    return Err(format!("Failed to send OTP: {e}"));
                }
                self.observe(provider, Ok(()));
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
        self.verify_otp_checked(request_id, phone, otp, purposes)
            .await
            .map(|v| v.verified)
    }

    /// [`Self::verify_otp`], also saying whether the code was test mode's fixed code, so a
    /// caller audits what really happened.
    pub async fn verify_otp_checked(
        &self,
        request_id: &str,
        phone: &str,
        otp: &str,
        purposes: &[OtpAction],
    ) -> Result<OtpCheck, String> {
        let active = self.current();
        let backend = active.backend.as_ref().filter(|_| active.is_enabled());
        // A number in test mode is checked here whatever the provider; anything else needs one.
        let test_number = self.in_test_mode(phone);
        if backend.is_none() && !test_number {
            return Err("SMS authentication is not enabled".to_string());
        }

        // Only digits of the configured length ever reach the provider (a test code is six).
        let length = if test_number {
            6
        } else {
            active.config.otp_length as usize
        };
        if otp.len() != length || !otp.bytes().all(|b| b.is_ascii_digit()) {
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
            // Test mode: the fixed code's hash, checked here; the provider never sees it. A record
            // made while test mode covered the number is void once it no longer does (test mode
            // turned off over the same store), so a fixed code can't outlive the setting.
            _ if pending.test_mode => {
                if !test_number {
                    warn!(
                        "Test-mode SMS code presented after test mode stopped covering the number"
                    );
                    return Err("OTP request not found or expired".to_string());
                }
                bool::from(
                    stored_code(pending.request_id, otp)
                        .as_bytes()
                        .ct_eq(pending.verification_id.as_bytes()),
                )
            }
            None => return Err("SMS authentication is not enabled".to_string()),
            Some(Backend::ProviderVerified(mc)) => mc
                .validate_otp(&pending.verification_id, phone, otp)
                .await
                .map_err(|e| format!("OTP validation failed: {e}"))?,
            Some(Backend::Delivery(_)) => bool::from(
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

        Ok(OtpCheck {
            verified,
            test_mode: verified && pending.test_mode,
        })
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

    /// Without asking, test mode gives the fixed code to sign-in and sign-up codes only; any other
    /// code (a re-authentication code included) is real unless its caller opts in.
    #[test]
    fn test_mode_gives_sign_in_and_sign_up_the_fixed_code_and_the_rest_only_on_request() {
        let svc = SmsService::new(SmsConfig::default(), "Acme").with_test_mode(
            lullaby_common::config::TestModeConfig {
                identifiers: vec!["+9100000*".into()],
                code: Some("424242".into()),
                ..Default::default()
            },
        );
        for action in [OtpAction::Login, OtpAction::Register] {
            assert_eq!(
                svc.test_mode_code("+910000012345", action).as_deref(),
                Some("424242"),
                "{action:?}"
            );
        }
        for action in [
            OtpAction::Verify,
            OtpAction::PasswordReset,
            OtpAction::Recovery,
        ] {
            assert_eq!(
                svc.test_mode_code("+910000012345", action),
                None,
                "{action:?}"
            );
        }
        assert!(svc.in_test_mode("+910000012345"));
        assert!(!svc.in_test_mode("+919876543210"));
        assert!(!SmsService::new(SmsConfig::default(), "Acme").in_test_mode("+910000012345"));
    }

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

    #[tokio::test]
    async fn a_new_provider_takes_over_and_the_test_message_carries_no_code() {
        let (base, inbox) =
            crate::sms_provider::tests::stub(axum::http::StatusCode::NO_CONTENT).await;
        let seen = Arc::new(crate::email::tests::Seen::default());
        let svc = SmsService::new(SmsConfig::default(), "Acme").with_observer(seen.clone());
        assert!(!svc.is_enabled());
        assert!(svc.send_test("+14155552671").await.is_err());

        svc.reconfigure(SmsConfig {
            enabled: true,
            provider: Some(SmsProviderKind::Webhook),
            webhook: lullaby_common::sms::MessageWebhookConfig {
                url: format!("{base}/sms"),
                secret: "w".repeat(32),
            },
            ..SmsConfig::default()
        });
        assert!(svc.is_enabled());
        assert_eq!(svc.provider_name(), Some("webhook"));
        assert_eq!(svc.send_test("+14155552671").await, Ok("webhook"));
        let got = inbox.lock().unwrap()[0].clone();
        let json: serde_json::Value = serde_json::from_slice(&got.body).unwrap();
        assert_eq!(json["purpose"], "test");
        assert_eq!(json["code"], "");
        assert!(json["body"].as_str().unwrap().contains("Acme"));
        assert_eq!(
            *seen.0.lock().unwrap(),
            vec![("sms".to_string(), "webhook", None)]
        );

        svc.reconfigure(SmsConfig::default());
        assert!(!svc.is_enabled());
    }
}
