//! `sign_in_experience`: the single row (id = 1) holding sign-in methods, sign-up, social,
//! MFA policy, passkey sign-in, password policy and captcha.
//!
//! # Cache
//!
//! `get()` is on the hot path (`/identify`, `/password/policy`, the public read), so the row
//! is cached in-process for [`CACHE_TTL`] (30 s). The cache lives on [`crate::Storage`] (an
//! `Arc` shared by every `SignInExperienceStore` it hands out), not on the store, because
//! stores are built per call.
//!
//! * A miss is filled while holding the write lock, so concurrent callers make one query and
//!   an `update` cannot be overtaken by a stale fill.
//! * `update` writes the row and then replaces the cache with the new value, under the same lock.
//! * The cache is per process. After an admin change, other instances serve the previous row
//!   for up to 30 s. That is the accepted staleness window.

use std::sync::Arc;
use std::time::{Duration, Instant};

use lullaby_common::{Error, Result, SignInExperience};
use sqlx::PgPool;
use tokio::sync::RwLock;
use uuid::Uuid;

/// How long a cached row is served before it is read again.
pub const CACHE_TTL: Duration = Duration::from_secs(30);

pub(crate) type SignInExperienceCache = Arc<RwLock<Option<(Instant, SignInExperience)>>>;

pub struct SignInExperienceStore {
    pool: PgPool,
    cache: SignInExperienceCache,
}

#[derive(sqlx::FromRow)]
struct Row {
    sign_in: serde_json::Value,
    sign_up: serde_json::Value,
    social: serde_json::Value,
    mfa: serde_json::Value,
    passkey_sign_in: bool,
    password_policy: serde_json::Value,
    captcha: serde_json::Value,
    show_sso_button: Option<bool>,
    stale_phone_days: Option<i16>,
}

fn decode<T: serde::de::DeserializeOwned>(v: serde_json::Value, column: &str) -> Result<T> {
    serde_json::from_value(v)
        .map_err(|e| Error::Storage(format!("sign_in_experience.{column} is malformed: {e}")))
}

impl TryFrom<Row> for SignInExperience {
    type Error = Error;

    fn try_from(r: Row) -> Result<Self> {
        Ok(SignInExperience {
            sign_in: decode(r.sign_in, "sign_in")?,
            sign_up: decode(r.sign_up, "sign_up")?,
            social: decode(r.social, "social")?,
            mfa: decode(r.mfa, "mfa")?,
            passkey_sign_in: r.passkey_sign_in,
            password_policy: decode(r.password_policy, "password_policy")?,
            captcha: decode(r.captcha, "captcha")?,
            show_sso_button: r.show_sso_button,
            // A value the column can hold but the setting can't (negative) reads as off.
            stale_phone_days: r.stale_phone_days.and_then(|d| u16::try_from(d).ok()),
        })
    }
}

fn encode<T: serde::Serialize>(v: &T) -> Result<serde_json::Value> {
    serde_json::to_value(v).map_err(|e| Error::Storage(format!("Failed to encode value: {e}")))
}

impl SignInExperienceStore {
    pub(crate) fn new(pool: PgPool, cache: SignInExperienceCache) -> Self {
        Self { pool, cache }
    }

    /// The current sign-in experience, from the cache when it is under 30 s old.
    pub async fn get(&self) -> Result<SignInExperience> {
        if let Some((at, value)) = self.cache.read().await.as_ref() {
            if at.elapsed() < CACHE_TTL {
                return Ok(value.clone());
            }
        }
        let mut guard = self.cache.write().await;
        // Another task may have filled the cache while this one waited for the lock.
        if let Some((at, value)) = guard.as_ref() {
            if at.elapsed() < CACHE_TTL {
                return Ok(value.clone());
            }
        }
        let value = self.fetch().await?;
        *guard = Some((Instant::now(), value.clone()));
        Ok(value)
    }

    async fn fetch(&self) -> Result<SignInExperience> {
        let row = sqlx::query_as::<_, Row>(
            "SELECT sign_in, sign_up, social, mfa, passkey_sign_in, password_policy, captcha, \
                    show_sso_button, stale_phone_days \
             FROM sign_in_experience WHERE id = $1",
        )
        .bind(1_i16)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to read sign_in_experience: {e}")))?
        .ok_or_else(|| Error::Storage("sign_in_experience row is missing".to_string()))?;
        row.try_into()
    }

    /// Replace the row. The caller validates first (`SignInExperience::validate`).
    /// `updated_by` is the admin user id.
    pub async fn update(&self, value: &SignInExperience, updated_by: Option<Uuid>) -> Result<()> {
        let sign_in = encode(&value.sign_in)?;
        let sign_up = encode(&value.sign_up)?;
        let social = encode(&value.social)?;
        let mfa = encode(&value.mfa)?;
        let password_policy = encode(&value.password_policy)?;
        let captcha = encode(&value.captcha)?;

        let mut guard = self.cache.write().await;
        // Upsert so a deleted row heals instead of silently updating nothing.
        let result = sqlx::query(
            "INSERT INTO sign_in_experience \
                 (id, sign_in, sign_up, social, mfa, passkey_sign_in, password_policy, captcha, \
                  updated_at, updated_by, show_sso_button, stale_phone_days) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW(), $9, $10, $11) \
             ON CONFLICT (id) DO UPDATE SET \
                 sign_in = EXCLUDED.sign_in, sign_up = EXCLUDED.sign_up, \
                 social = EXCLUDED.social, mfa = EXCLUDED.mfa, \
                 passkey_sign_in = EXCLUDED.passkey_sign_in, \
                 password_policy = EXCLUDED.password_policy, captcha = EXCLUDED.captcha, \
                 updated_at = NOW(), updated_by = EXCLUDED.updated_by, \
                 show_sso_button = EXCLUDED.show_sso_button, \
                 stale_phone_days = EXCLUDED.stale_phone_days",
        )
        .bind(1_i16)
        .bind(sign_in)
        .bind(sign_up)
        .bind(social)
        .bind(mfa)
        .bind(value.passkey_sign_in)
        .bind(password_policy)
        .bind(captcha)
        .bind(updated_by)
        .bind(value.show_sso_button)
        .bind(value.stale_phone_days.and_then(|d| i16::try_from(d).ok()))
        .execute(&self.pool)
        .await;
        match result {
            Ok(_) => {
                *guard = Some((Instant::now(), value.clone()));
                Ok(())
            }
            Err(e) => {
                // The write may or may not have landed; do not keep serving the old value.
                *guard = None;
                Err(Error::Storage(format!(
                    "Failed to update sign_in_experience: {e}"
                )))
            }
        }
    }

    /// Drop the cached row so the next `get()` reads the database.
    pub async fn invalidate(&self) {
        *self.cache.write().await = None;
    }
}
