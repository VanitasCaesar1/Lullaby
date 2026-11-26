//! Email verification and password reset token storage

use lullaby_common::{sha256_hex, EmailVerificationToken, Error, PasswordResetToken, Result};
use sqlx::PgPool;
use uuid::Uuid;

pub struct VerificationStore {
    pool: PgPool,
}

impl VerificationStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    // ==================== Email Verification ====================
    //
    // `email_verifications.token` holds the SHA-256 hash of the token (migration 104). Each method
    // takes the token the person holds, hashes it here, and returns it back in `token`.

    /// Create an email verification token
    pub async fn create_email_verification(&self, token: &EmailVerificationToken) -> Result<()> {
        sqlx::query(
            "INSERT INTO email_verifications (token, user_id, email, created_at, expires_at, used) \
             VALUES ($1,$2,$3,$4,$5,$6)",
        )
        .bind(sha256_hex(&token.token))
        .bind(token.user_id)
        .bind(&token.email)
        .bind(token.created_at)
        .bind(token.expires_at)
        .bind(token.used)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to store email verification: {}", e)))?;
        tracing::debug!(user_id = %token.user_id, "Email verification token created");
        Ok(())
    }

    /// Get email verification token
    pub async fn get_email_verification(
        &self,
        token: &str,
    ) -> Result<Option<EmailVerificationToken>> {
        let row = sqlx::query_as::<_, EmailVerifyRow>(
            "SELECT token, user_id, email, created_at, expires_at, used \
             FROM email_verifications WHERE token = $1",
        )
        .bind(sha256_hex(token))
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get email verification: {}", e)))?;
        Ok(row.map(|r| r.with_token(token)))
    }

    /// Atomically claim an email verification token (single use).
    ///
    /// Returns `None` when the token is missing, already used or expired; of N
    /// concurrent calls exactly one gets `Some`. The returned token reflects the
    /// post-claim row (`used == true`), so callers must not re-check `is_valid()`.
    pub async fn use_email_verification(
        &self,
        token: &str,
    ) -> Result<Option<EmailVerificationToken>> {
        let row = sqlx::query_as::<_, EmailVerifyRow>(
            "UPDATE email_verifications SET used = TRUE \
             WHERE token = $1 AND used = FALSE AND expires_at > NOW() \
             RETURNING token, user_id, email, created_at, expires_at, used",
        )
        .bind(sha256_hex(token))
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to use email verification: {}", e)))?;
        Ok(row.map(|r| r.with_token(token)))
    }

    /// Delete all verification tokens for a user
    pub async fn delete_user_verifications(&self, user_id: Uuid) -> Result<()> {
        sqlx::query("DELETE FROM email_verifications WHERE user_id = $1")
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to delete user verifications: {}", e)))?;
        Ok(())
    }

    // ==================== Password Reset ====================

    /// Create a password reset token
    pub async fn create_password_reset(&self, token: &PasswordResetToken) -> Result<()> {
        sqlx::query(
            "INSERT INTO password_resets (token_hash, user_id, email, created_at, expires_at, used, ip_address, user_agent) \
             VALUES (encode(sha256(convert_to($1, 'UTF8')), 'hex'),$2,$3,$4,$5,$6,$7,$8)",
        )
        .bind(&token.token)
        .bind(token.user_id)
        .bind(&token.email)
        .bind(token.created_at)
        .bind(token.expires_at)
        .bind(token.used)
        .bind(&token.ip_address)
        .bind(&token.user_agent)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to store password reset: {}", e)))?;
        tracing::debug!(user_id = %token.user_id, "Password reset token created");
        Ok(())
    }

    /// Get password reset token
    pub async fn get_password_reset(&self, token: &str) -> Result<Option<PasswordResetToken>> {
        let row = sqlx::query_as::<_, PasswordResetRow>(&format!(
            "SELECT {RESET_COLUMNS} FROM password_resets WHERE token_hash = {RESET_HASH_SQL}"
        ))
        .bind(token)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get password reset: {}", e)))?;
        Ok(row.map(|r| r.with_token(token)))
    }

    /// Atomically claim a password reset token (single use).
    ///
    /// Returns `None` when the token is missing, already used or expired; of N
    /// concurrent calls exactly one gets `Some`. The returned token reflects the
    /// post-claim row (`used == true`), so callers must not re-check `is_valid()`.
    pub async fn use_password_reset(&self, token: &str) -> Result<Option<PasswordResetToken>> {
        let row = sqlx::query_as::<_, PasswordResetRow>(&format!(
            "UPDATE password_resets SET used = TRUE \
             WHERE token_hash = {RESET_HASH_SQL} AND used = FALSE AND expires_at > NOW() \
             RETURNING {RESET_COLUMNS}"
        ))
        .bind(token)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to use password reset: {}", e)))?;
        Ok(row.map(|r| r.with_token(token)))
    }

    /// Invalidate all password reset tokens for a user
    pub async fn invalidate_user_resets(&self, user_id: Uuid) -> Result<()> {
        sqlx::query("UPDATE password_resets SET used = TRUE WHERE user_id = $1 AND used = FALSE")
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to invalidate user resets: {}", e)))?;
        Ok(())
    }

    /// Delete expired/used email verifications and password resets
    pub async fn cleanup_expired(&self) -> Result<usize> {
        let now = chrono::Utc::now();
        let r1 =
            sqlx::query("DELETE FROM email_verifications WHERE expires_at < $1 OR used = TRUE")
                .bind(now)
                .execute(&self.pool)
                .await
                .map_err(|e| {
                    Error::Storage(format!("Failed to cleanup email verifications: {}", e))
                })?;

        let r2 = sqlx::query("DELETE FROM password_resets WHERE expires_at < $1 OR used = TRUE")
            .bind(now)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to cleanup password resets: {}", e)))?;

        Ok((r1.rows_affected() + r2.rows_affected()) as usize)
    }
}

// ── Row mappings ────────────────────────────────────────────────────

#[derive(sqlx::FromRow)]
struct EmailVerifyRow {
    token: String,
    user_id: Uuid,
    email: String,
    created_at: chrono::DateTime<chrono::Utc>,
    expires_at: chrono::DateTime<chrono::Utc>,
    used: bool,
}

impl EmailVerifyRow {
    /// The row as a token, carrying the token the caller presented (the row has only its hash).
    fn with_token(self, presented: &str) -> EmailVerificationToken {
        let mut token = EmailVerificationToken::from(self);
        token.token = presented.to_string();
        token
    }
}

impl From<EmailVerifyRow> for EmailVerificationToken {
    fn from(r: EmailVerifyRow) -> Self {
        EmailVerificationToken {
            token: r.token,
            user_id: r.user_id,
            email: r.email,
            created_at: r.created_at,
            expires_at: r.expires_at,
            used: r.used,
        }
    }
}

#[derive(sqlx::FromRow)]
struct PasswordResetRow {
    user_id: Uuid,
    email: String,
    created_at: chrono::DateTime<chrono::Utc>,
    expires_at: chrono::DateTime<chrono::Utc>,
    used: bool,
    ip_address: Option<String>,
    user_agent: Option<String>,
}

/// Hash of the token bound as `$1`, as stored in `password_resets.token_hash` (migration 045;
/// the same hash as `one_time_tokens`). Only the hash is stored; the token itself is only in
/// the email.
const RESET_HASH_SQL: &str = "encode(sha256(convert_to($1, 'UTF8')), 'hex')";

/// Every `password_resets` column [`PasswordResetRow`] reads.
const RESET_COLUMNS: &str = "user_id, email, created_at, expires_at, used, ip_address, user_agent";

impl PasswordResetRow {
    /// The row as a token, carrying the token the caller presented (the row has only its hash).
    fn with_token(self, token: &str) -> PasswordResetToken {
        PasswordResetToken {
            token: token.to_string(),
            user_id: self.user_id,
            email: self.email,
            created_at: self.created_at,
            expires_at: self.expires_at,
            used: self.used,
            ip_address: self.ip_address,
            user_agent: self.user_agent,
        }
    }
}
