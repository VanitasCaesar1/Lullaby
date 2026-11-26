//! One-time tokens (migration 029): magic-link sign-in.
//!
//! A token is 256 random bits shown once, in the emailed link. Only its SHA-256 (hex,
//! computed by Postgres `sha256()`, so this crate needs no hashing dependency) is stored.
//! `consume` is one atomic `UPDATE ... RETURNING`: of N concurrent callers with the same
//! token exactly one gets the row.

use std::time::Duration;

use chrono::{DateTime, Utc};
use lullaby_common::email::generate_one_time_token;
use lullaby_common::{Error, Result};
use sqlx::PgPool;
use uuid::Uuid;

/// SHA-256 hex of the text bind `$1`, computed by Postgres.
const TOKEN_HASH_SQL: &str = "encode(sha256(convert_to($1, 'UTF8')), 'hex')";

/// What a token lets its holder do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OneTimeTokenPurpose {
    /// The address belonged to an account when the link was sent.
    SignIn,
    /// No account existed; opening the link creates one.
    SignUp,
}

impl OneTimeTokenPurpose {
    fn as_str(self) -> &'static str {
        match self {
            Self::SignIn => "sign_in",
            Self::SignUp => "sign_up",
        }
    }

    fn parse(s: &str) -> Result<Self> {
        match s {
            "sign_in" => Ok(Self::SignIn),
            "sign_up" => Ok(Self::SignUp),
            _ => Err(Error::Storage("Unknown one-time token purpose".to_string())),
        }
    }
}

/// A consumed token row. The token itself is not here: it is not stored.
#[derive(Debug, Clone)]
pub struct OneTimeToken {
    pub id: Uuid,
    pub email: String,
    pub purpose: OneTimeTokenPurpose,
    pub client_id: Option<String>,
    pub app_source: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
    pub request_ip_hash: Option<String>,
}

/// What `create` needs to know about the link being issued.
#[derive(Debug, Clone, Copy)]
pub struct NewOneTimeToken<'a> {
    /// Lower-cased address the link is sent to.
    pub email: &'a str,
    pub purpose: OneTimeTokenPurpose,
    pub client_id: Option<&'a str>,
    pub app_source: Option<&'a str>,
    /// Requesting IP; stored only as a salted hash (salt: the email) for abuse review.
    pub request_ip: Option<&'a str>,
    pub ttl: Duration,
}

pub struct OneTimeTokenStore {
    pool: PgPool,
}

impl OneTimeTokenStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Issue a token. Returns the plaintext once (43 base64url characters); only its SHA-256
    /// is stored. Expiry is `now() + ttl` on the database clock, the same clock `consume`
    /// compares against.
    pub async fn create(&self, new: NewOneTimeToken<'_>) -> Result<String> {
        let token = generate_one_time_token();
        sqlx::query(&format!(
            "INSERT INTO one_time_tokens \
             (id, token_hash, email, purpose, client_id, app_source, created_at, expires_at, \
              request_ip_hash) \
             VALUES ($2, {TOKEN_HASH_SQL}, $3, $4, $5, $6, NOW(), \
                     NOW() + make_interval(secs => $7), \
                     CASE WHEN $8::text IS NULL THEN NULL \
                          ELSE encode(sha256(convert_to($8 || ':' || $3, 'UTF8')), 'hex') END)"
        ))
        .bind(&token)
        .bind(Uuid::new_v4())
        .bind(new.email)
        .bind(new.purpose.as_str())
        .bind(new.client_id)
        .bind(new.app_source)
        .bind(new.ttl.as_secs_f64())
        .bind(new.request_ip)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to store one-time token: {e}")))?;
        Ok(token)
    }

    /// Atomically consume a token (single use).
    ///
    /// Returns `None` when the token is unknown, already consumed or expired; of N concurrent
    /// calls exactly one gets `Some`. Expired rows are left for `cleanup_expired`.
    pub async fn consume(&self, token: &str) -> Result<Option<OneTimeToken>> {
        let row = sqlx::query_as::<_, TokenRow>(&format!(
            "UPDATE one_time_tokens SET consumed_at = NOW() \
             WHERE token_hash = {TOKEN_HASH_SQL} AND consumed_at IS NULL AND expires_at > NOW() \
             RETURNING id, email, purpose, client_id, app_source, created_at, expires_at, \
                       consumed_at, request_ip_hash"
        ))
        .bind(token)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to consume one-time token: {e}")))?;
        row.map(TryInto::try_into).transpose()
    }

    /// Tokens issued to `email` within the last `window`, consumed or not.
    pub async fn recent_count(&self, email: &str, window: Duration) -> Result<i64> {
        let (n,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM one_time_tokens \
             WHERE email = $1 AND created_at > NOW() - make_interval(secs => $2)",
        )
        .bind(email)
        .bind(window.as_secs_f64())
        .fetch_one(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to count one-time tokens: {e}")))?;
        Ok(n)
    }

    /// Delete tokens that expired more than a day ago (the day keeps recent rows for
    /// `recent_count` and abuse review). Returns the number removed.
    pub async fn cleanup_expired(&self) -> Result<u64> {
        let r =
            sqlx::query("DELETE FROM one_time_tokens WHERE expires_at < NOW() - INTERVAL '1 day'")
                .execute(&self.pool)
                .await
                .map_err(|e| Error::Storage(format!("Failed to clean up one-time tokens: {e}")))?;
        Ok(r.rows_affected())
    }
}

#[derive(sqlx::FromRow)]
struct TokenRow {
    id: Uuid,
    email: String,
    purpose: String,
    client_id: Option<String>,
    app_source: Option<String>,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    consumed_at: Option<DateTime<Utc>>,
    request_ip_hash: Option<String>,
}

impl TryFrom<TokenRow> for OneTimeToken {
    type Error = Error;

    fn try_from(r: TokenRow) -> Result<Self> {
        Ok(Self {
            id: r.id,
            email: r.email,
            purpose: OneTimeTokenPurpose::parse(&r.purpose)?,
            client_id: r.client_id,
            app_source: r.app_source,
            created_at: r.created_at,
            expires_at: r.expires_at,
            consumed_at: r.consumed_at,
            request_ip_hash: r.request_ip_hash,
        })
    }
}
