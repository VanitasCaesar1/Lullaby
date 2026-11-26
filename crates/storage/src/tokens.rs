use lullaby_common::{Error, Result, TokenInfo, TokenType};
use sqlx::PgPool;
use uuid::Uuid;

pub struct TokenStore {
    pool: PgPool,
}

impl TokenStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn create(&self, token: &TokenInfo) -> Result<()> {
        sqlx::query(
            "INSERT INTO tokens (token_hash, token_type, client_id, user_id, scopes, created_at, expires_at, revoked) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8)"
        )
        .bind(&token.token_hash)
        .bind(match token.token_type { TokenType::Access => "access", TokenType::Refresh => "refresh" })
        .bind(&token.client_id).bind(token.user_id)
        .bind(serde_json::to_value(&token.scopes).unwrap_or_default())
        .bind(token.created_at).bind(token.expires_at).bind(token.revoked)
        .execute(&self.pool).await
        .map_err(|e| Error::Storage(format!("Failed to store token: {}", e)))?;
        Ok(())
    }

    pub async fn get(&self, token_hash: &str) -> Result<Option<TokenInfo>> {
        let row = sqlx::query_as::<_, TokenRow>("SELECT * FROM tokens WHERE token_hash = $1")
            .bind(token_hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to get token: {}", e)))?;
        Ok(row.map(|r| r.into()))
    }

    pub async fn get_by_user(&self, user_id: Uuid) -> Result<Vec<TokenInfo>> {
        let rows = sqlx::query_as::<_, TokenRow>(
            "SELECT * FROM tokens WHERE user_id = $1 ORDER BY created_at DESC LIMIT 100",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get user tokens: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.into()).collect())
    }

    pub async fn revoke(&self, token_hash: &str) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE tokens SET revoked = TRUE WHERE token_hash = $1 AND revoked = FALSE",
        )
        .bind(token_hash)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to revoke token: {}", e)))?;
        if result.rows_affected() > 0 {
            tracing::info!(
                token_ref = %lullaby_common::redact::hash_prefix(token_hash),
                "Token revoked"
            );
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Whether the token with this hash has a record that is revoked: the one revocation check
    /// every consumer of an access token runs (`AppState::verify_bearer`). A token with no record
    /// is not revoked. One primary-key read of one column.
    pub async fn is_revoked(&self, token_hash: &str) -> Result<bool> {
        let revoked: Option<bool> =
            sqlx::query_scalar("SELECT revoked FROM tokens WHERE token_hash = $1")
                .bind(token_hash)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| Error::Storage(format!("Failed to read token revocation: {}", e)))?;
        Ok(revoked.unwrap_or(false))
    }

    /// Record `token` as revoked: insert it with `revoked = TRUE`, or revoke the record already
    /// there. For an access token that was issued without a record (a direct sign-in), so that
    /// revoking it (`POST /token/revoke`) reaches the same check as a recorded one. `true` when a
    /// row was written, `false` when the record was already revoked.
    pub async fn record_revoked(&self, token: &TokenInfo) -> Result<bool> {
        let result = sqlx::query(
            "INSERT INTO tokens (token_hash, token_type, client_id, user_id, scopes, created_at, expires_at, revoked) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, TRUE) \
             ON CONFLICT (token_hash) DO UPDATE SET revoked = TRUE WHERE tokens.revoked = FALSE",
        )
        .bind(&token.token_hash)
        .bind(match token.token_type {
            TokenType::Access => "access",
            TokenType::Refresh => "refresh",
        })
        .bind(&token.client_id)
        .bind(token.user_id)
        .bind(serde_json::to_value(&token.scopes).unwrap_or_default())
        .bind(token.created_at)
        .bind(token.expires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to record a revoked token: {}", e)))?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn revoke_by_user_and_client(&self, user_id: Uuid, client_id: &str) -> Result<u32> {
        let result = sqlx::query(
            "UPDATE tokens SET revoked = TRUE WHERE user_id = $1 AND client_id = $2 AND revoked = FALSE"
        )
        .bind(user_id).bind(client_id).execute(&self.pool).await
        .map_err(|e| Error::Storage(format!("Failed to revoke tokens: {}", e)))?;
        Ok(result.rows_affected() as u32)
    }

    /// Revoke every unrevoked token of `user_id` in one statement and return how many
    /// rows changed. Unlike `get_by_user` this is not capped at 100 rows, so a bulk
    /// revoke cannot leave older live tokens behind.
    pub async fn revoke_all_for_user(&self, user_id: Uuid) -> Result<u64> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| Error::Storage(format!("Failed to revoke user tokens: {}", e)))?;
        self.revoke_all_for_user_in(&mut conn, user_id).await
    }

    /// [`Self::revoke_all_for_user`] on the caller's connection.
    pub async fn revoke_all_for_user_in(
        &self,
        conn: &mut sqlx::PgConnection,
        user_id: Uuid,
    ) -> Result<u64> {
        let result =
            sqlx::query("UPDATE tokens SET revoked = TRUE WHERE user_id = $1 AND revoked = FALSE")
                .bind(user_id)
                .execute(&mut *conn)
                .await
                .map_err(|e| Error::Storage(format!("Failed to revoke user tokens: {}", e)))?;
        Ok(result.rows_affected())
    }

    pub async fn delete(&self, token_hash: &str) -> Result<()> {
        sqlx::query("DELETE FROM tokens WHERE token_hash = $1")
            .bind(token_hash)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to delete token: {}", e)))?;
        Ok(())
    }

    /// Delete tokens that expired before the given timestamp. A revoked token is kept until it
    /// expires: its record is what refuses it ([`Self::is_revoked`]).
    pub async fn cleanup_expired(&self, before: chrono::DateTime<chrono::Utc>) -> Result<usize> {
        let result = sqlx::query("DELETE FROM tokens WHERE expires_at < $1")
            .bind(before)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to cleanup tokens: {}", e)))?;
        Ok(result.rows_affected() as usize)
    }
}

#[derive(sqlx::FromRow)]
struct TokenRow {
    token_hash: String,
    token_type: String,
    client_id: String,
    user_id: Uuid,
    scopes: serde_json::Value,
    created_at: chrono::DateTime<chrono::Utc>,
    expires_at: chrono::DateTime<chrono::Utc>,
    revoked: bool,
}

impl From<TokenRow> for TokenInfo {
    fn from(r: TokenRow) -> Self {
        TokenInfo {
            token_hash: r.token_hash,
            token_type: if r.token_type == "refresh" {
                TokenType::Refresh
            } else {
                TokenType::Access
            },
            client_id: r.client_id,
            user_id: r.user_id,
            scopes: serde_json::from_value(r.scopes).unwrap_or_default(),
            created_at: r.created_at,
            expires_at: r.expires_at,
            revoked: r.revoked,
        }
    }
}
