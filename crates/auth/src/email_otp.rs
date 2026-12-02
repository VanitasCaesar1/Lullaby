//! Email OTP service
//!
//! Generates 6-digit OTP codes, stores them in Dragonfly/Redis (via `CacheStore`)
//! for multi-replica safety, and sends through `EmailService` (the configured email provider).
//!
//! Every code has a [`EmailOtpPurpose`]. A code only verifies for
//! the purpose it was sent for, so a code mailed to confirm an SSO link cannot sign anyone in at
//! `/email/otp/verify`, and a sign-in code cannot recover an account. A code of another purpose
//! answers as if it did not exist and is not counted, as the SMS service does.

use crate::EmailService;
use lullaby_common::EmailTemplate;
use lullaby_storage::CacheStore;
use std::sync::Arc;
use tracing::{error, info, warn};
use uuid::Uuid;

/// Redis key prefix for pending email OTPs
const EMAIL_OTP_PREFIX: &str = "email_otp:";
/// Redis key prefix for email→request_id reverse lookup. The full key is
/// `email_otp_email:<purpose>:<address>`.
const EMAIL_OTP_EMAIL_PREFIX: &str = "email_otp_email:";
/// Redis key prefix for per-request wrong-attempt counters. The counter is an
/// atomic `INCR` with TTL, never part of the JSON record, so concurrent guesses
/// cannot race past the limit.
const EMAIL_OTP_ATTEMPTS_PREFIX: &str = "email_otp:attempts:";

/// Error string returned when pending-OTP storage (cache) is unusable.
///
/// Same value as the SMS path so handlers can map both the same way.
pub const OTP_STORAGE_UNAVAILABLE: &str = "OTP storage unavailable";

/// What an email code is for. Each code verifies only for the purpose it was sent for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmailOtpPurpose {
    /// `POST /email/otp/*`: sign in with a code.
    SignIn,
    /// Email-first sign-up (`register_email`).
    SignUp,
    /// Re-authentication for a sensitive change (`reauth`).
    Reauth,
    /// One rung of account recovery (`recovery_ladder`).
    Recovery,
    /// The first-link proof of an SSO sign-in.
    SsoLink,
    /// The donor-ownership code of an account merge (`merge`), bound to one merge.
    Merge,
    /// Opening, or confirming a fresh state in, an organization's IT setup link. The
    /// address is the link's contact, who has no account.
    SetupLink,
}

impl EmailOtpPurpose {
    /// The value stored with the code and in the per-address key.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SignIn => "sign_in",
            Self::SignUp => "sign_up",
            Self::Reauth => "reauth",
            Self::Recovery => "recovery",
            Self::SsoLink => "sso_link",
            Self::SetupLink => "setup_link",
            Self::Merge => "merge",
        }
    }

    /// The mail for a code of this purpose (the per-purpose subject and wording). The five
    /// purposes that existed before purposes keep the mail they always sent.
    fn template(
        self,
        user_name: Option<&str>,
        otp_code: String,
        expires_in_minutes: u32,
    ) -> EmailTemplate {
        let user_name = user_name.map(String::from);
        match self {
            Self::SignIn | Self::SignUp | Self::Reauth | Self::Recovery | Self::Merge => {
                EmailTemplate::EmailOtp {
                    user_name,
                    otp_code,
                    expires_in_minutes,
                }
            }
            Self::SsoLink => EmailTemplate::AccountLinkCode {
                user_name,
                otp_code,
                expires_in_minutes,
            },
            Self::SetupLink => EmailTemplate::SetupLinkCode {
                otp_code,
                expires_in_minutes,
            },
        }
    }
}

/// The reverse-lookup key of the code pending for `email` and `purpose`.
fn pointer_key(purpose: EmailOtpPurpose, email: &str) -> String {
    format!(
        "{}{}:{}",
        EMAIL_OTP_EMAIL_PREFIX,
        purpose.as_str(),
        email.to_lowercase()
    )
}

/// A pending email OTP request (serialized to Redis)
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PendingEmailOtp {
    pub request_id: Uuid,
    pub email: String,
    /// `sha256:<hex>` of `request_id:code` (see [`stored_code`]). Records written before the
    /// code was hashed hold the plain code and still verify until they expire.
    pub code: String,
    /// Unused: wrong guesses are counted atomically under
    /// `email_otp:attempts:<request_id>`. Kept so existing records still parse.
    pub attempts: u32,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    /// [`EmailOtpPurpose::as_str`]. A record written before purposes existed has none (empty),
    /// matches no purpose and so verifies for nothing: its ten minutes run out and the person asks
    /// for a new code.
    #[serde(default)]
    pub purpose: String,
    /// The code is test mode's fixed code. It verifies only while test mode still covers the
    /// address ([`EmailOtpService::verify_otp_checked`]).
    #[serde(default)]
    pub test_mode: bool,
}

/// What is stored for `code`: a hash bound to the request, so a cache dump reveals no code.
pub fn stored_code(request_id: Uuid, code: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(format!("{request_id}:{code}").as_bytes());
    format!("sha256:{}", hex::encode(digest))
}

impl PendingEmailOtp {
    pub fn is_expired(&self) -> bool {
        chrono::Utc::now() > self.expires_at
    }
}

/// Email OTP service — generates codes, stores in Redis, sends via Resend
pub struct EmailOtpService {
    email_service: Arc<EmailService>,
    cache: Option<Arc<CacheStore>>,
    otp_length: u32,
    otp_expiry_secs: u64,
    max_attempts: u32,
    /// `[test_mode]`: fixed sign-in and sign-up codes for matching addresses, never mailed; a
    /// re-authentication code too when its caller opts in ([`Self::send_otp_with_test_mode`]).
    test_mode: Option<Arc<lullaby_common::config::TestModeConfig>>,
}

impl EmailOtpService {
    pub fn new(email_service: Arc<EmailService>, otp_expiry_secs: u64) -> Self {
        Self {
            email_service,
            cache: None,
            otp_length: 6,
            otp_expiry_secs,
            max_attempts: 5,
            test_mode: None,
        }
    }

    /// Turn on test mode (`[test_mode]`; the caller has refused it on production): a sign-in or
    /// sign-up code for a matching address is the fixed code and is not sent.
    pub fn with_test_mode(mut self, test_mode: lullaby_common::config::TestModeConfig) -> Self {
        self.test_mode = test_mode.is_enabled().then(|| Arc::new(test_mode));
        self
    }

    /// The fixed test-mode code `email` gets for `purpose` without asking, if any: sign-in and
    /// sign-up only. Any other code is real unless its caller opts in
    /// ([`Self::send_otp_with_test_mode`]).
    pub fn test_mode_code(&self, email: &str, purpose: EmailOtpPurpose) -> Option<String> {
        if !matches!(purpose, EmailOtpPurpose::SignIn | EmailOtpPurpose::SignUp) {
            return None;
        }
        self.pattern_code(email)
    }

    /// Whether `email` matches a test-mode pattern (test mode on), whatever the purpose.
    pub fn in_test_mode(&self, email: &str) -> bool {
        self.pattern_code(email).is_some()
    }

    fn pattern_code(&self, email: &str) -> Option<String> {
        self.test_mode
            .as_ref()
            .and_then(|t| t.code_for(email))
            .map(str::to_string)
    }

    /// Attach a cache store for Redis-backed OTP storage.
    pub fn with_cache(mut self, cache: Arc<CacheStore>) -> Self {
        self.cache = Some(cache);
        self
    }

    /// Whether email OTP is available (Resend configured)
    pub fn is_enabled(&self) -> bool {
        self.email_service.is_enabled()
    }

    /// Generate a random numeric OTP code
    fn generate_code(&self) -> String {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        let max = 10u32.pow(self.otp_length);
        let code: u32 = rng.gen_range(0..max);
        format!("{:0>width$}", code, width = self.otp_length as usize)
    }

    /// Send an OTP to the given email address.
    ///
    /// Returns the `request_id` on success.
    pub async fn send_otp(
        &self,
        email: &str,
        user_name: Option<&str>,
        purpose: EmailOtpPurpose,
    ) -> Result<Uuid, String> {
        self.send_otp_in(email, user_name, purpose, lullaby_common::i18n::FALLBACK)
            .await
    }

    /// [`Self::send_otp`], with the caller deciding whether test mode may give a matching address
    /// the fixed code (`test_mode`). Re-authentication callers opt in only for an account the
    /// fixed code could sign in to on its own.
    pub async fn send_otp_with_test_mode(
        &self,
        email: &str,
        user_name: Option<&str>,
        purpose: EmailOtpPurpose,
        test_mode: bool,
    ) -> Result<Uuid, String> {
        let fixed = test_mode.then(|| self.pattern_code(email)).flatten();
        self.send_otp_fixed(
            email,
            user_name,
            purpose,
            lullaby_common::i18n::FALLBACK,
            fixed,
        )
        .await
    }

    /// [`Self::send_otp`] with the email in `locale` (`lullaby_common::i18n`).
    pub async fn send_otp_in(
        &self,
        email: &str,
        user_name: Option<&str>,
        purpose: EmailOtpPurpose,
        locale: &str,
    ) -> Result<Uuid, String> {
        let fixed = self.test_mode_code(email, purpose);
        self.send_otp_fixed(email, user_name, purpose, locale, fixed)
            .await
    }

    async fn send_otp_fixed(
        &self,
        email: &str,
        user_name: Option<&str>,
        purpose: EmailOtpPurpose,
        locale: &str,
        fixed: Option<String>,
    ) -> Result<Uuid, String> {
        if !self.is_enabled() && fixed.is_none() {
            return Err("Email OTP is not configured (Resend API key missing)".to_string());
        }

        let code = fixed.clone().unwrap_or_else(|| self.generate_code());
        let request_id = Uuid::new_v4();
        let now = chrono::Utc::now();
        let expires_at = now + chrono::Duration::seconds(self.otp_expiry_secs as i64);
        let expires_in_minutes = (self.otp_expiry_secs / 60).max(1) as u32;

        let pending = PendingEmailOtp {
            request_id,
            email: email.to_lowercase(),
            code: stored_code(request_id, &code),
            attempts: 0,
            created_at: now,
            expires_at,
            purpose: purpose.as_str().to_string(),
            test_mode: fixed.is_some(),
        };

        // Store the pending record BEFORE sending, so a cache outage sends
        // nothing instead of mailing a code that can never verify. A missing
        // cache is an error, not a silent skip.
        let key = format!("{}{}", EMAIL_OTP_PREFIX, request_id);
        let email_key = pointer_key(purpose, email);
        let json =
            serde_json::to_string(&pending).map_err(|e| format!("Failed to serialize OTP: {e}"))?;

        let cache = self
            .cache
            .as_ref()
            .ok_or_else(|| OTP_STORAGE_UNAVAILABLE.to_string())?;
        for (k, v) in [(&key, json), (&email_key, request_id.to_string())] {
            match cache.set(k, &v, self.otp_expiry_secs).await {
                Ok(true) => {}
                Ok(false) => {
                    error!("OTP cache unavailable (no connection) — pending email OTP not stored");
                    // A first key may already be stored; it expires with its TTL
                    // and the code was never sent, so leaving it is harmless.
                    return Err(OTP_STORAGE_UNAVAILABLE.to_string());
                }
                Err(e) => {
                    error!("OTP cache write failed: {e}");
                    return Err(OTP_STORAGE_UNAVAILABLE.to_string());
                }
            }
        }

        if fixed.is_some() {
            info!("Email OTP issued in test mode; nothing sent");
            return Ok(request_id);
        }

        // Send email via Resend
        let template = purpose.template(user_name, code, expires_in_minutes);

        if let Err(e) = self
            .email_service
            .send_in(email, user_name, template, locale)
            .await
        {
            error!("Failed to send email OTP: {}", e);
            // Best-effort cleanup: the error is returned either way, and the
            // keys expire by TTL if the delete fails (the code was never sent).
            let _ = cache.delete(&key).await;
            let _ = cache.delete(&email_key).await;
            return Err("Failed to send verification code".to_string());
        }

        info!("Email OTP sent");

        Ok(request_id)
    }

    /// Verify an OTP code sent for `purpose`.
    ///
    /// Returns `true` if the code is valid. A code sent for another purpose answers as if it did
    /// not exist (`OTP request not found or expired`) and is neither counted nor consumed.
    pub async fn verify_otp(
        &self,
        request_id: &str,
        email: &str,
        code: &str,
        purpose: EmailOtpPurpose,
    ) -> Result<bool, String> {
        self.verify_otp_checked(request_id, email, code, purpose)
            .await
            .map(|v| v.verified)
    }

    /// [`Self::verify_otp`], also saying whether the code was test mode's fixed code, so a
    /// caller audits what really happened.
    pub async fn verify_otp_checked(
        &self,
        request_id: &str,
        email: &str,
        code: &str,
        purpose: EmailOtpPurpose,
    ) -> Result<crate::sms::OtpCheck, String> {
        let key = format!("{}{}", EMAIL_OTP_PREFIX, request_id);

        let cache = self.usable_cache().await?;

        let json = cache
            .get(&key)
            .await
            .map_err(|e| {
                error!("OTP cache read failed: {e}");
                OTP_STORAGE_UNAVAILABLE.to_string()
            })?
            .ok_or_else(|| "OTP request not found or expired".to_string())?;

        let pending: PendingEmailOtp =
            serde_json::from_str(&json).map_err(|e| format!("Failed to deserialize OTP: {e}"))?;

        if pending.purpose != purpose.as_str() {
            return Err("OTP request not found or expired".to_string());
        }

        if pending.is_expired() {
            // Best-effort: we fail either way and the TTL removes the key.
            let _ = cache.delete(&key).await;
            return Err("OTP has expired".to_string());
        }

        if pending.email != email.to_lowercase() {
            return Err("Email mismatch".to_string());
        }

        // A fixed code is void once test mode no longer covers the address (test mode turned off
        // over the same store), so it can't outlive the setting.
        if pending.test_mode && !self.in_test_mode(&pending.email) {
            warn!("Test-mode email code presented after test mode stopped covering the address");
            return Err("OTP request not found or expired".to_string());
        }

        // Count this guess atomically before looking at the code. A failed
        // counter write is an error: attempt limiting must never silently stop.
        let ttl = (pending.expires_at - chrono::Utc::now())
            .num_seconds()
            .max(1) as u64;
        let attempts_key = format!("{}{}", EMAIL_OTP_ATTEMPTS_PREFIX, request_id);
        if self.record_attempt(cache, &attempts_key, ttl).await? == Attempt::Exhausted {
            // Burn the code. Best-effort: we fail either way, the counter
            // keeps rejecting, and the TTL removes the keys.
            let _ = cache.delete(&key).await;
            let _ = cache.delete(&pointer_key(purpose, &pending.email)).await;
            warn!("Email OTP burned after too many wrong attempts");
            return Err("Too many attempts. Request a new code.".to_string());
        }

        // Constant-time comparison to prevent timing attacks
        let valid = if pending.code.starts_with("sha256:") {
            constant_time_eq(
                stored_code(pending.request_id, code).as_bytes(),
                pending.code.as_bytes(),
            )
        } else {
            constant_time_eq(code.as_bytes(), pending.code.as_bytes())
        };

        if valid {
            // Single use: the code must be gone before we report success. If
            // the delete fails, fail closed rather than leave a replayable code.
            match cache.delete(&key).await {
                Ok(true) => {}
                Ok(false) => {
                    // Gone already (concurrent verify) or no connection; either
                    // way this request must not also succeed.
                    error!("Email OTP could not be consumed — failing verification");
                    return Err(OTP_STORAGE_UNAVAILABLE.to_string());
                }
                Err(e) => {
                    error!("Email OTP delete failed — failing verification: {e}");
                    return Err(OTP_STORAGE_UNAVAILABLE.to_string());
                }
            }
            // Best-effort: the reverse lookup is useless once the main record
            // is gone, and it expires with its TTL.
            let _ = cache.delete(&pointer_key(purpose, email)).await;
            let _ = cache.delete(&attempts_key).await;
            info!("Email OTP verified");
        }

        Ok(crate::sms::OtpCheck {
            verified: valid,
            test_mode: valid && pending.test_mode,
        })
    }

    /// The attached cache, or `OTP_STORAGE_UNAVAILABLE` when there is none or
    /// it has no connection. `CacheStore::get` reports a disconnected cache as
    /// "not found", which callers must not mistake for a wrong or expired code.
    async fn usable_cache(&self) -> Result<&Arc<CacheStore>, String> {
        match self.cache.as_ref() {
            Some(cache) if cache.is_available().await => Ok(cache),
            _ => Err(OTP_STORAGE_UNAVAILABLE.to_string()),
        }
    }

    /// Atomically count one guess (`INCR` + `EXPIRE`) and say whether the
    /// request is still within its allowance. A counter that cannot be
    /// written is `OTP_STORAGE_UNAVAILABLE`, never ignored.
    async fn record_attempt(
        &self,
        cache: &CacheStore,
        attempts_key: &str,
        ttl_secs: u64,
    ) -> Result<Attempt, String> {
        match cache.incr_with_ttl(attempts_key, ttl_secs).await {
            Ok(Some(count)) => Ok(attempt_for(count, self.max_attempts)),
            Ok(None) => {
                error!("OTP cache unavailable — attempt count not recorded");
                Err(OTP_STORAGE_UNAVAILABLE.to_string())
            }
            Err(e) => {
                error!("OTP attempt count write failed: {e}");
                Err(OTP_STORAGE_UNAVAILABLE.to_string())
            }
        }
    }

    /// Find the most recent non-expired pending OTP for an email and `purpose`.
    ///
    /// `Ok(None)` means there is none; a storage outage is
    /// `Err(OTP_STORAGE_UNAVAILABLE)` so callers can answer 503, not "no code".
    pub async fn find_pending_by_email(
        &self,
        email: &str,
        purpose: EmailOtpPurpose,
    ) -> Result<Option<PendingEmailOtp>, String> {
        let email_key = pointer_key(purpose, email);
        let cache = self.usable_cache().await?;
        let read = |e: lullaby_common::Error| {
            error!("OTP cache read failed: {e}");
            OTP_STORAGE_UNAVAILABLE.to_string()
        };
        let Some(request_id) = cache.get(&email_key).await.map_err(read)? else {
            return Ok(None);
        };
        let key = format!("{}{}", EMAIL_OTP_PREFIX, request_id);
        let Some(json) = cache.get(&key).await.map_err(read)? else {
            return Ok(None);
        };
        Ok(serde_json::from_str::<PendingEmailOtp>(&json)
            .ok()
            .filter(|pending| !pending.is_expired() && pending.purpose == purpose.as_str()))
    }

    /// Remove expired pending OTPs — no-op when using Redis (TTL handles expiry).
    pub async fn cleanup_expired(&self) {
        // Redis TTL handles expiry automatically — nothing to do.
    }
}

/// Whether a guess is still within the allowance.
#[derive(Debug, PartialEq, Eq)]
enum Attempt {
    Allowed,
    Exhausted,
}

/// `count` is the value after counting this guess, so `max_attempts` guesses
/// are allowed and the next one burns the code.
fn attempt_for(count: u64, max_attempts: u32) -> Attempt {
    if count > u64::from(max_attempts) {
        Attempt::Exhausted
    } else {
        Attempt::Allowed
    }
}

/// Constant-time byte comparison
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {

    /// Without asking, test mode gives the fixed code to sign-in and sign-up codes only; any other
    /// code (a re-authentication code included) is real unless its caller opts in.
    #[test]
    fn test_mode_gives_sign_in_and_sign_up_the_fixed_code_and_the_rest_only_on_request() {
        let svc = EmailOtpService::new(enabled_email_service(), 600).with_test_mode(
            lullaby_common::config::TestModeConfig {
                identifiers: vec!["*+qa@example.invalid".into()],
                code: Some("424242".into()),
                ..Default::default()
            },
        );
        for purpose in [EmailOtpPurpose::SignIn, EmailOtpPurpose::SignUp] {
            assert_eq!(
                svc.test_mode_code("a+qa@example.invalid", purpose)
                    .as_deref(),
                Some("424242"),
                "{purpose:?}"
            );
        }
        for purpose in [
            EmailOtpPurpose::Reauth,
            EmailOtpPurpose::Recovery,
            EmailOtpPurpose::SsoLink,
            EmailOtpPurpose::Merge,
        ] {
            assert_eq!(
                svc.test_mode_code("a+qa@example.invalid", purpose),
                None,
                "{purpose:?}"
            );
        }
        assert!(svc.in_test_mode("A+QA@example.invalid"));
        assert!(!svc.in_test_mode("a@example.invalid"));
    }

    /// A re-authentication code a caller opted into is the fixed code, never mailed, and says so
    /// when checked; once test mode no longer covers the address (turned off over the same
    /// store), that record verifies for nothing. Skipped unless `LULLABY_TEST_REDIS_URL` names a
    /// local Redis.
    #[tokio::test]
    async fn redis_an_opted_in_fixed_code_is_reported_and_void_once_test_mode_stops() {
        let Some(cache) = test_redis().await else {
            return; // skipped: LULLABY_TEST_REDIS_URL unset
        };
        let test_mode = lullaby_common::config::TestModeConfig {
            identifiers: vec!["*+qa@example.invalid".into()],
            code: Some("424242".into()),
            ..Default::default()
        };
        let on = EmailOtpService::new(enabled_email_service(), 600)
            .with_cache(cache.clone())
            .with_test_mode(test_mode);
        let off = EmailOtpService::new(enabled_email_service(), 600).with_cache(cache.clone());
        let email = format!("reauth-{}+qa@example.invalid", Uuid::new_v4().simple());

        // Not opted in: a real code, which this provider (nothing listens) can't send.
        assert!(on
            .send_otp_with_test_mode(&email, None, EmailOtpPurpose::Reauth, false)
            .await
            .is_err());

        let id = on
            .send_otp_with_test_mode(&email, None, EmailOtpPurpose::Reauth, true)
            .await
            .unwrap()
            .to_string();
        let err = off
            .verify_otp_checked(&id, &email, "424242", EmailOtpPurpose::Reauth)
            .await
            .unwrap_err();
        assert!(err.contains("not found"), "{err}");
        let check = on
            .verify_otp_checked(&id, &email, "424242", EmailOtpPurpose::Reauth)
            .await
            .unwrap();
        assert!(check.verified && check.test_mode, "{check:?}");
    }

    use super::*;
    use lullaby_common::{CacheConfig, EmailConfig};

    /// An *enabled* email service (non-empty key) pointed at a closed local
    /// port, so a regression that sends before storing fails with the email
    /// error below instead of reaching Resend.
    fn enabled_email_service() -> Arc<EmailService> {
        Arc::new(EmailService::new(
            EmailConfig {
                api_key: "test-key".to_string(),
                api_base: "http://127.0.0.1:9".to_string(),
                ..EmailConfig::default()
            },
            "Lullaby",
        ))
    }

    async fn disconnected_cache() -> Arc<CacheStore> {
        Arc::new(
            CacheStore::connect(&CacheConfig {
                enabled: false,
                ..CacheConfig::default()
            })
            .await,
        )
    }

    #[tokio::test]
    async fn send_otp_fails_when_cache_is_disconnected() {
        let svc = EmailOtpService::new(enabled_email_service(), 600)
            .with_cache(disconnected_cache().await);
        let err = svc
            .send_otp("a@example.com", None, EmailOtpPurpose::SignIn)
            .await
            .unwrap_err();
        // The storage error (not "Failed to send verification code") proves
        // the cache write happened, and failed, before any email was attempted.
        assert_eq!(err, OTP_STORAGE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn send_otp_fails_when_no_cache_is_attached() {
        let svc = EmailOtpService::new(enabled_email_service(), 600);
        let err = svc
            .send_otp("a@example.com", None, EmailOtpPurpose::SignIn)
            .await
            .unwrap_err();
        assert_eq!(err, OTP_STORAGE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn send_otp_still_reports_unconfigured_email_first() {
        let svc = EmailOtpService::new(
            Arc::new(EmailService::new(EmailConfig::default(), "Lullaby")),
            600,
        );
        let err = svc
            .send_otp("a@example.com", None, EmailOtpPurpose::SignIn)
            .await
            .unwrap_err();
        assert_ne!(err, OTP_STORAGE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn verify_otp_fails_closed_without_usable_cache() {
        let no_cache = EmailOtpService::new(enabled_email_service(), 600);
        assert!(no_cache
            .verify_otp(
                &Uuid::new_v4().to_string(),
                "a@example.com",
                "123456",
                EmailOtpPurpose::SignIn,
            )
            .await
            .is_err());

        let disconnected = EmailOtpService::new(enabled_email_service(), 600)
            .with_cache(disconnected_cache().await);
        assert!(disconnected
            .verify_otp(
                &Uuid::new_v4().to_string(),
                "a@example.com",
                "123456",
                EmailOtpPurpose::SignIn,
            )
            .await
            .is_err());
    }

    #[test]
    fn five_wrong_guesses_are_allowed_and_the_sixth_burns() {
        for count in 1..=5 {
            assert_eq!(attempt_for(count, 5), Attempt::Allowed, "guess {count}");
        }
        assert_eq!(attempt_for(6, 5), Attempt::Exhausted);
        assert_eq!(attempt_for(7, 5), Attempt::Exhausted);
    }

    #[tokio::test]
    async fn counter_write_failure_is_the_storage_error() {
        // A disconnected cache answers `incr_with_ttl` with `Ok(None)`: the
        // guess was not counted, so it must not be treated as allowed.
        let cache = disconnected_cache().await;
        let svc = EmailOtpService::new(enabled_email_service(), 600).with_cache(cache.clone());
        let err = svc
            .record_attempt(&cache, "email_otp:attempts:test", 60)
            .await
            .unwrap_err();
        assert_eq!(err, OTP_STORAGE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn verify_and_find_report_storage_outage_not_missing_code() {
        let id = Uuid::new_v4().to_string();
        let no_cache = EmailOtpService::new(enabled_email_service(), 600);
        let disconnected = EmailOtpService::new(enabled_email_service(), 600)
            .with_cache(disconnected_cache().await);
        for svc in [&no_cache, &disconnected] {
            assert_eq!(
                svc.verify_otp(&id, "a@example.com", "123456", EmailOtpPurpose::SignIn)
                    .await
                    .unwrap_err(),
                OTP_STORAGE_UNAVAILABLE
            );
            assert_eq!(
                svc.find_pending_by_email("a@example.com", EmailOtpPurpose::SignIn)
                    .await
                    .unwrap_err(),
                OTP_STORAGE_UNAVAILABLE
            );
        }
    }

    /// Real cache for the tests below. They are skipped (return early) unless
    /// `LULLABY_TEST_REDIS_URL` names a local Redis/Dragonfly, e.g.
    /// `redis://127.0.0.1:6390`. `CacheStore::connect` prefers
    /// `DRAGONFLY_URL`/`REDIS_URL`, so refuse to run if those point elsewhere.
    async fn test_redis() -> Option<Arc<CacheStore>> {
        let url = std::env::var("LULLABY_TEST_REDIS_URL")
            .ok()
            .filter(|u| !u.is_empty())?;
        assert!(
            url.contains("127.0.0.1") || url.contains("localhost"),
            "LULLABY_TEST_REDIS_URL must be a local Redis; refusing '{url}'"
        );
        for var in ["DRAGONFLY_URL", "REDIS_URL"] {
            if let Ok(other) = std::env::var(var) {
                assert!(
                    other.is_empty() || other == url,
                    "{var} is set and would override LULLABY_TEST_REDIS_URL; unset it"
                );
            }
        }
        let cache = CacheStore::connect(&CacheConfig {
            enabled: true,
            url,
            ..CacheConfig::default()
        })
        .await;
        assert!(cache.is_available().await, "test Redis is not reachable");
        Some(Arc::new(cache))
    }

    async fn store_pending(
        cache: &CacheStore,
        email: &str,
        code: &str,
        purpose: EmailOtpPurpose,
    ) -> String {
        let now = chrono::Utc::now();
        let request_id = Uuid::new_v4();
        let pending = PendingEmailOtp {
            request_id,
            email: email.to_string(),
            code: stored_code(request_id, code),
            attempts: 0,
            created_at: now,
            expires_at: now + chrono::Duration::seconds(600),
            purpose: purpose.as_str().to_string(),
            test_mode: false,
        };
        let key = format!("{}{}", EMAIL_OTP_PREFIX, pending.request_id);
        let json = serde_json::to_string(&pending).unwrap();
        assert!(cache.set(&key, &json, 600).await.unwrap());
        pending.request_id.to_string()
    }

    #[test]
    fn the_stored_code_is_a_hash_bound_to_its_request() {
        let id = Uuid::new_v4();
        let stored = stored_code(id, "123456");
        assert!(stored.starts_with("sha256:"));
        assert!(!stored.contains("123456"));
        assert_ne!(stored, stored_code(Uuid::new_v4(), "123456"));
        assert_eq!(stored, stored_code(id, "123456"));
    }

    #[tokio::test]
    async fn a_code_stored_before_hashing_still_verifies_once() {
        let Some(cache) = test_redis().await else {
            return; // skipped: LULLABY_TEST_REDIS_URL unset
        };
        let svc = EmailOtpService::new(enabled_email_service(), 600).with_cache(cache.clone());
        let email = format!("legacy-{}@example.invalid", Uuid::new_v4());
        let now = chrono::Utc::now();
        let pending = PendingEmailOtp {
            request_id: Uuid::new_v4(),
            email: email.clone(),
            code: "654321".into(),
            attempts: 0,
            created_at: now,
            expires_at: now + chrono::Duration::seconds(600),
            purpose: "sign_in".to_string(),
            test_mode: false,
        };
        let key = format!("{}{}", EMAIL_OTP_PREFIX, pending.request_id);
        assert!(cache
            .set(&key, &serde_json::to_string(&pending).unwrap(), 600)
            .await
            .unwrap());
        let id = pending.request_id.to_string();
        assert!(svc
            .verify_otp(&id, &email, "654321", EmailOtpPurpose::SignIn)
            .await
            .unwrap());
        assert!(!svc
            .verify_otp(&id, &email, "654321", EmailOtpPurpose::SignIn)
            .await
            .unwrap_or(false));
    }

    #[tokio::test]
    async fn redis_five_wrong_guesses_then_the_code_is_burned() {
        let Some(cache) = test_redis().await else {
            return; // skipped: LULLABY_TEST_REDIS_URL unset
        };
        let svc = EmailOtpService::new(enabled_email_service(), 600).with_cache(cache.clone());
        let email = format!("burn-{}@example.invalid", Uuid::new_v4());
        let id = store_pending(&cache, &email, "123456", EmailOtpPurpose::SignIn).await;

        for guess in 1..=5 {
            assert!(
                !svc.verify_otp(&id, &email, "000000", EmailOtpPurpose::SignIn)
                    .await
                    .unwrap(),
                "{guess}"
            );
        }
        // Even the right code is refused once the limit is exceeded.
        let err = svc
            .verify_otp(&id, &email, "123456", EmailOtpPurpose::SignIn)
            .await
            .unwrap_err();
        assert!(err.contains("Too many attempts"), "{err}");
        let err = svc
            .verify_otp(&id, &email, "123456", EmailOtpPurpose::SignIn)
            .await
            .unwrap_err();
        assert!(err.contains("not found"), "{err}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn redis_concurrent_wrong_guesses_cannot_exceed_the_limit() {
        let Some(cache) = test_redis().await else {
            return; // skipped: LULLABY_TEST_REDIS_URL unset
        };
        let svc =
            Arc::new(EmailOtpService::new(enabled_email_service(), 600).with_cache(cache.clone()));
        let email = format!("race-{}@example.invalid", Uuid::new_v4());
        let id = store_pending(&cache, &email, "123456", EmailOtpPurpose::SignIn).await;

        let mut tasks = Vec::new();
        for _ in 0..30 {
            let (svc, id, email) = (svc.clone(), id.clone(), email.clone());
            tasks.push(tokio::spawn(async move {
                svc.verify_otp(&id, &email, "000000", EmailOtpPurpose::SignIn)
                    .await
            }));
        }
        let mut counted_wrong = 0;
        for task in tasks {
            // A guess that found the record already burned is "not found".
            if let Ok(false) = task.await.unwrap() {
                counted_wrong += 1;
            }
        }
        assert_eq!(
            counted_wrong, 5,
            "exactly max_attempts guesses may be evaluated"
        );
    }

    #[test]
    fn every_purpose_has_its_own_name_and_key() {
        let all = [
            EmailOtpPurpose::SignIn,
            EmailOtpPurpose::SignUp,
            EmailOtpPurpose::Reauth,
            EmailOtpPurpose::Recovery,
            EmailOtpPurpose::SsoLink,
        ];
        let mut names: Vec<_> = all.iter().map(|p| p.as_str()).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), all.len());
        let mut keys: Vec<_> = all
            .iter()
            .map(|p| pointer_key(*p, "A@Example.com"))
            .collect();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), all.len(), "one pointer per address and purpose");
        assert_eq!(
            pointer_key(EmailOtpPurpose::SsoLink, "A@Example.com"),
            "email_otp_email:sso_link:a@example.com"
        );
    }

    /// Only the sign-in mail is the "sign-in code" mail; the SSO link code has its own.
    #[test]
    fn the_sso_link_code_has_its_own_mail() {
        let brand = lullaby_common::EmailBrand {
            product_name: "Lullaby",
            base_url: "https://id.example.test",
            look: None,
        };
        let subject = |p: EmailOtpPurpose| p.template(None, "123456".into(), 10).subject(&brand);
        for p in [
            EmailOtpPurpose::SignIn,
            EmailOtpPurpose::SignUp,
            EmailOtpPurpose::Reauth,
            EmailOtpPurpose::Recovery,
        ] {
            assert_eq!(subject(p), "Your Lullaby sign-in code", "{p:?}");
        }
        assert_ne!(
            subject(EmailOtpPurpose::SsoLink),
            "Your Lullaby sign-in code"
        );
    }

    /// A code verifies only for its purpose. A code of another purpose answers as if it did not
    /// exist, is not counted against the guess limit, and is not consumed: the right purpose
    /// still verifies it afterwards. Skipped unless `LULLABY_TEST_REDIS_URL` names a local Redis.
    #[tokio::test]
    async fn redis_a_code_verifies_only_for_its_purpose() {
        let Some(cache) = test_redis().await else {
            return; // skipped: LULLABY_TEST_REDIS_URL unset
        };
        let svc = EmailOtpService::new(enabled_email_service(), 600).with_cache(cache.clone());
        let email = format!("purpose-{}@example.invalid", Uuid::new_v4());
        let id = store_pending(&cache, &email, "123456", EmailOtpPurpose::SsoLink).await;

        // Wrong purposes, more times than the guess limit allows, with the right code.
        for _ in 0..10 {
            for wrong in [
                EmailOtpPurpose::SignIn,
                EmailOtpPurpose::SignUp,
                EmailOtpPurpose::Reauth,
                EmailOtpPurpose::Recovery,
            ] {
                let err = svc
                    .verify_otp(&id, &email, "123456", wrong)
                    .await
                    .unwrap_err();
                assert!(err.contains("not found"), "{wrong:?}: {err}");
            }
        }
        // Still there, never counted, and it verifies once for its own purpose.
        assert!(svc
            .verify_otp(&id, &email, "123456", EmailOtpPurpose::SsoLink)
            .await
            .unwrap());
        let err = svc
            .verify_otp(&id, &email, "123456", EmailOtpPurpose::SsoLink)
            .await
            .unwrap_err();
        assert!(err.contains("not found"), "{err}");
    }

    /// A record written before purposes existed has none and verifies for nothing.
    #[tokio::test]
    async fn redis_a_code_with_no_purpose_verifies_for_none() {
        let Some(cache) = test_redis().await else {
            return; // skipped: LULLABY_TEST_REDIS_URL unset
        };
        let svc = EmailOtpService::new(enabled_email_service(), 600).with_cache(cache.clone());
        let email = format!("nopurpose-{}@example.invalid", Uuid::new_v4());
        let request_id = Uuid::new_v4();
        let now = chrono::Utc::now();
        // As an older build wrote it: no `purpose` field at all.
        let old = serde_json::json!({
            "request_id": request_id,
            "email": email,
            "code": stored_code(request_id, "123456"),
            "attempts": 0,
            "created_at": now,
            "expires_at": now + chrono::Duration::seconds(600),
        });
        let key = format!("{}{}", EMAIL_OTP_PREFIX, request_id);
        assert!(cache.set(&key, &old.to_string(), 600).await.unwrap());
        for p in [EmailOtpPurpose::SignIn, EmailOtpPurpose::SsoLink] {
            let err = svc
                .verify_otp(&request_id.to_string(), &email, "123456", p)
                .await
                .unwrap_err();
            assert!(err.contains("not found"), "{p:?}: {err}");
        }
    }

    /// The per-address lookup is per purpose: a pending sign-in code is not found as an SSO link
    /// code, and the other way round.
    #[tokio::test]
    async fn redis_find_pending_is_per_purpose() {
        let Some(cache) = test_redis().await else {
            return; // skipped: LULLABY_TEST_REDIS_URL unset
        };
        let svc = EmailOtpService::new(enabled_email_service(), 600).with_cache(cache.clone());
        let email = format!("find-{}@example.invalid", Uuid::new_v4());
        let id = store_pending(&cache, &email, "123456", EmailOtpPurpose::SsoLink).await;
        assert!(cache
            .set(&pointer_key(EmailOtpPurpose::SsoLink, &email), &id, 600)
            .await
            .unwrap());
        assert!(svc
            .find_pending_by_email(&email, EmailOtpPurpose::SignIn)
            .await
            .unwrap()
            .is_none());
        let found = svc
            .find_pending_by_email(&email, EmailOtpPurpose::SsoLink)
            .await
            .unwrap()
            .expect("the SSO link code");
        assert_eq!(found.request_id.to_string(), id);
        // A pointer that names a record of another purpose finds nothing either.
        assert!(cache
            .set(&pointer_key(EmailOtpPurpose::SignIn, &email), &id, 600)
            .await
            .unwrap());
        assert!(svc
            .find_pending_by_email(&email, EmailOtpPurpose::SignIn)
            .await
            .unwrap()
            .is_none());
    }
}
