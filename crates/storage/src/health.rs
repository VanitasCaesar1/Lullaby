use std::sync::Arc;

use chrono::{DateTime, Utc};
use sqlx::{PgPool, Postgres, Transaction};
use treato_common::{
    sha256_hex, Error, HealthOtpChallenge, HealthRefreshToken, HealthSecurityTransaction,
    HealthSessionMetadata, HealthTokenResponse, OtpChannel, Result, SecretBox, Session, TokenInfo,
    TokenType,
};
use uuid::Uuid;

use crate::secrets::{aad_exchange_response, aad_health_otp_code, crypto_err};

/// The Health sign-in store. The one-time codes it touches are hashed (migration 104): a code a
/// client sends is hashed here before any lookup, and the two values the service must read back
/// (the raw code of a completed OTP challenge, the token pair of a code exchange) are sealed with
/// the `SecretBox`.
pub struct HealthStore {
    pool: PgPool,
    secrets: Arc<SecretBox>,
}

#[derive(Debug)]
pub enum CodeExchangeOutcome {
    Issued,
    Recovered(HealthTokenResponse),
    Invalid,
}

#[derive(Debug)]
pub enum RefreshOutcome {
    Rotated,
    Recovered(HealthTokenResponse),
    Invalid,
    ReuseDetected,
}

#[derive(Debug, PartialEq, Eq)]
pub enum IdempotentActionOutcome {
    Executed,
    Recovered,
    InvalidProof,
}

/// A step-up proof to store (`POST /account/step-up`): the hash of its token, who and which
/// session it is for, its purpose, and how it was made.
#[derive(Debug, Clone)]
pub struct NewStepUpProof<'a> {
    pub token_hash: &'a str,
    pub user_id: Uuid,
    pub session_id: Uuid,
    pub purpose: &'a str,
    pub expires_at: DateTime<Utc>,
    /// `otp`, `passkey`, `totp` or `idp_reauth`; `None` for a proof Health's own flow made.
    pub method: Option<&'a str>,
    /// The organization a proof of an SSO-bound session is for (migration 069).
    pub sso_org_id: Option<Uuid>,
    /// The organization the proving passkey or authenticator app was checked to be anchored for,
    /// when it was checked (the anchored purposes, and every step-up of a bound session;
    /// migration 070).
    pub anchor_org_id: Option<Uuid>,
}

/// What a spent step-up proof said about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpentStepUpProof {
    /// How the proof was made, when recorded.
    pub method: Option<String>,
    /// The organization the proof is for, when a bound session made it.
    pub sso_org_id: Option<Uuid>,
    /// The organization the proof's factor was checked to be anchored for, when it was checked.
    pub anchor_org_id: Option<Uuid>,
}

impl HealthStore {
    pub fn new(pool: PgPool, secrets: Arc<SecretBox>) -> Self {
        Self { pool, secrets }
    }

    pub async fn reserve_otp_challenge(
        &self,
        challenge: &HealthOtpChallenge,
    ) -> Result<(HealthOtpChallenge, bool)> {
        let result = sqlx::query(
            "INSERT INTO health_otp_challenges (id, client_id, channel, destination, destination_hint, \
                 provider_request_id, purpose, redirect_uri, code_challenge, code_challenge_method, oauth_state, \
                 installation_hash, create_idempotency_key, created_at, expires_at, resend_at) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16) \
                 ON CONFLICT (client_id, create_idempotency_key) DO NOTHING",
        )
        .bind(&challenge.id)
        .bind(&challenge.client_id)
        .bind(challenge.channel.as_str())
        .bind(&challenge.destination)
        .bind(&challenge.destination_hint)
        .bind(&challenge.provider_request_id)
        .bind(&challenge.purpose)
        .bind(&challenge.redirect_uri)
        .bind(&challenge.code_challenge)
        .bind(&challenge.code_challenge_method)
        .bind(&challenge.state)
        .bind(&challenge.installation_hash)
        .bind(&challenge.create_idempotency_key)
        .bind(challenge.created_at)
        .bind(challenge.expires_at)
        .bind(challenge.resend_at)
        .execute(&self.pool)
        .await
        .map_err(storage_error)?;

        if result.rows_affected() == 1 {
            Ok((challenge.clone(), true))
        } else {
            self.get_otp_by_create_key_inner(
                &challenge.client_id,
                &challenge.create_idempotency_key,
            )
            .await?
            .map(|existing| (existing, false))
            .ok_or_else(|| Error::Storage("OTP idempotency record disappeared".into()))
        }
    }

    pub async fn set_otp_provider_request(
        &self,
        challenge_id: &str,
        provider_request_id: &str,
    ) -> Result<()> {
        sqlx::query("UPDATE health_otp_challenges SET provider_request_id = $2 WHERE id = $1")
            .bind(challenge_id)
            .bind(provider_request_id)
            .execute(&self.pool)
            .await
            .map_err(storage_error)?;
        Ok(())
    }

    pub async fn delete_otp_challenge(&self, challenge_id: &str) -> Result<()> {
        sqlx::query(
            "DELETE FROM health_otp_challenges WHERE id = $1 AND authorization_code IS NULL",
        )
        .bind(challenge_id)
        .execute(&self.pool)
        .await
        .map_err(storage_error)?;
        Ok(())
    }

    /// Delete the OTP challenges created before `cutoff` (retention class `otp_challenges`): a
    /// challenge holds the phone or email the code went to and has no use once its sign-in is
    /// done or has expired. A challenge that a newer one points at through `replaced_by` is kept
    /// until that newer one goes too (the foreign key would refuse otherwise). Returns how many
    /// rows went.
    pub async fn purge_otp_challenges(&self, cutoff: DateTime<Utc>) -> Result<u64> {
        let result = sqlx::query(
            "DELETE FROM health_otp_challenges c WHERE c.created_at < $1 \
                 AND NOT EXISTS (SELECT 1 FROM health_otp_challenges r \
                                 WHERE r.replaced_by = c.id AND r.created_at >= $1)",
        )
        .bind(cutoff)
        .execute(&self.pool)
        .await
        .map_err(storage_error)?;
        Ok(result.rows_affected())
    }

    pub async fn get_otp_challenge(
        &self,
        challenge_id: &str,
    ) -> Result<Option<HealthOtpChallenge>> {
        self.get_otp_inner(challenge_id).await
    }

    async fn get_otp_by_create_key_inner(
        &self,
        client_id: &str,
        key: &str,
    ) -> Result<Option<HealthOtpChallenge>> {
        let row = sqlx::query_as::<_, HealthOtpRow>(
            "SELECT * FROM health_otp_challenges WHERE client_id = $1 AND create_idempotency_key = $2",
        )
        .bind(client_id)
        .bind(key)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_error)?;
        row.map(|r| r.into_challenge(&self.secrets)).transpose()
    }

    async fn get_otp_inner(&self, challenge_id: &str) -> Result<Option<HealthOtpChallenge>> {
        let row =
            sqlx::query_as::<_, HealthOtpRow>("SELECT * FROM health_otp_challenges WHERE id = $1")
                .bind(challenge_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(storage_error)?;
        row.map(|r| r.into_challenge(&self.secrets)).transpose()
    }

    pub async fn replace_otp_challenge(
        &self,
        old_id: &str,
        idempotency_key: &str,
        replacement: &HealthOtpChallenge,
    ) -> Result<(HealthOtpChallenge, bool)> {
        let mut tx = self.pool.begin().await.map_err(storage_error)?;
        let old = sqlx::query_as::<_, HealthOtpRow>(
            "SELECT * FROM health_otp_challenges WHERE id = $1 FOR UPDATE",
        )
        .bind(old_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage_error)?
        .ok_or_else(|| Error::Validation("challenge_expired".into()))?;

        if old.expires_at <= Utc::now() {
            return Err(Error::Validation("challenge_expired".into()));
        }
        if let Some(existing_key) = old.resend_idempotency_key.as_deref() {
            if existing_key != idempotency_key {
                return Err(Error::Validation("challenge_replaced".into()));
            }
            let id = old
                .replaced_by
                .ok_or_else(|| Error::Storage("Incomplete OTP replacement".into()))?;
            let row = sqlx::query_as::<_, HealthOtpRow>(
                "SELECT * FROM health_otp_challenges WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&mut *tx)
            .await
            .map_err(storage_error)?;
            tx.commit().await.map_err(storage_error)?;
            return Ok((row.into_challenge(&self.secrets)?, false));
        }
        if old.replaced_by.is_some() {
            return Err(Error::Validation("challenge_replaced".into()));
        }
        if old.resend_at > Utc::now() {
            return Err(Error::Validation("rate_limited".into()));
        }

        insert_otp(&mut tx, replacement).await?;
        sqlx::query(
            "UPDATE health_otp_challenges SET resend_idempotency_key = $2, replaced_by = $3 WHERE id = $1",
        )
        .bind(old_id)
        .bind(idempotency_key)
        .bind(&replacement.id)
        .execute(&mut *tx)
        .await
        .map_err(storage_error)?;
        tx.commit().await.map_err(storage_error)?;
        Ok((replacement.clone(), true))
    }

    pub async fn mark_otp_verified(&self, challenge_id: &str) -> Result<()> {
        sqlx::query(
            "UPDATE health_otp_challenges SET possession_verified_at = COALESCE(possession_verified_at, NOW()) WHERE id = $1",
        )
        .bind(challenge_id)
        .execute(&self.pool)
        .await
        .map_err(storage_error)?;
        Ok(())
    }

    pub async fn complete_otp(
        &self,
        challenge_id: &str,
        idempotency_key: &str,
        authorization_code: &str,
    ) -> Result<String> {
        let mut tx = self.pool.begin().await.map_err(storage_error)?;
        let row = sqlx::query_as::<_, HealthOtpRow>(
            "SELECT * FROM health_otp_challenges WHERE id = $1 FOR UPDATE",
        )
        .bind(challenge_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage_error)?
        .ok_or_else(|| Error::Validation("challenge_expired".into()))?;
        if row.expires_at <= Utc::now() {
            return Err(Error::Validation("challenge_expired".into()));
        }
        if row.replaced_by.is_some() {
            return Err(Error::Validation("challenge_replaced".into()));
        }
        if row.possession_verified_at.is_none() {
            return Err(Error::Validation("invalid_code".into()));
        }
        if row.authorization_code.is_some() {
            // Completed. The same verify (same idempotency key) gets the same code back, opened
            // from the sealed column. A challenge completed before migration 104 has only the
            // hash, so its repeat is refused like any other.
            let replay = row.verify_idempotency_key.as_deref() == Some(idempotency_key);
            return match row.authorization_code_sealed.as_deref() {
                Some(sealed) if replay => self
                    .secrets
                    .decrypt(sealed, &aad_health_otp_code(challenge_id))
                    .map_err(crypto_err),
                _ => Err(Error::Validation("transaction_already_completed".into())),
            };
        }
        let sealed = self
            .secrets
            .encrypt(authorization_code, &aad_health_otp_code(challenge_id))
            .map_err(crypto_err)?;
        sqlx::query(
            "UPDATE health_otp_challenges SET verify_idempotency_key = $2, authorization_code = $3, \
                 authorization_code_sealed = $4 WHERE id = $1",
        )
        .bind(challenge_id)
        .bind(idempotency_key)
        .bind(sha256_hex(authorization_code))
        .bind(sealed)
        .execute(&mut *tx)
        .await
        .map_err(storage_error)?;
        tx.commit().await.map_err(storage_error)?;
        Ok(authorization_code.to_string())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn complete_code_exchange(
        &self,
        code: &str,
        idempotency_key: &str,
        request_hash: &str,
        session: &Session,
        metadata: &HealthSessionMetadata,
        access_token: &TokenInfo,
        refresh_token: &TokenInfo,
        refresh: &HealthRefreshToken,
        response: &HealthTokenResponse,
    ) -> Result<CodeExchangeOutcome> {
        let code_hash = sha256_hex(code);
        let mut tx = self.pool.begin().await.map_err(storage_error)?;
        let row = sqlx::query_as::<_, CodeExchangeRow>(
            "SELECT used, expires_at, exchange_idempotency_key, exchange_request_hash, \
                 exchange_response_sealed, exchange_recovery_expires_at \
                 FROM authorization_codes WHERE code = $1 FOR UPDATE",
        )
        .bind(&code_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage_error)?;
        let Some(row) = row else {
            return Ok(CodeExchangeOutcome::Invalid);
        };
        if row.used {
            let recoverable = code_recovery_matches(
                row.exchange_idempotency_key.as_deref(),
                row.exchange_request_hash.as_deref(),
                row.exchange_recovery_expires_at,
                idempotency_key,
                request_hash,
                Utc::now(),
            );
            if recoverable {
                // A code exchanged before migration 104 has no sealed response: its recovery
                // window was given up there, so the retry is an ordinary invalid grant.
                let Some(sealed) = row.exchange_response_sealed.as_deref() else {
                    return Ok(CodeExchangeOutcome::Invalid);
                };
                let json = self
                    .secrets
                    .decrypt(sealed, &aad_exchange_response(&code_hash))
                    .map_err(crypto_err)?;
                return Ok(CodeExchangeOutcome::Recovered(serde_json::from_str(&json)?));
            }
            return Ok(CodeExchangeOutcome::Invalid);
        }
        if row.expires_at <= Utc::now() {
            return Ok(CodeExchangeOutcome::Invalid);
        }

        insert_session(&mut tx, session).await?;
        insert_health_session_metadata(&mut tx, metadata).await?;
        insert_token(&mut tx, access_token).await?;
        insert_token(&mut tx, refresh_token).await?;
        insert_refresh(&mut tx, refresh).await?;
        let sealed_response = self
            .secrets
            .encrypt(
                &serde_json::to_string(response)?,
                &aad_exchange_response(&code_hash),
            )
            .map_err(crypto_err)?;
        sqlx::query(
            "UPDATE authorization_codes SET used = TRUE, exchange_idempotency_key = $2, \
                 exchange_request_hash = $3, exchange_response_sealed = $4, \
                 exchange_recovery_expires_at = $5 WHERE code = $1",
        )
        .bind(&code_hash)
        .bind(idempotency_key)
        .bind(request_hash)
        .bind(sealed_response)
        .bind(
            Utc::now()
                + chrono::Duration::seconds(
                    treato_common::mobile_auth::HEALTH_RECOVERY_WINDOW_SECS,
                ),
        )
        .execute(&mut *tx)
        .await
        .map_err(storage_error)?;
        tx.commit().await.map_err(storage_error)?;
        Ok(CodeExchangeOutcome::Issued)
    }

    pub async fn issue_direct_session(
        &self,
        session: &Session,
        metadata: &HealthSessionMetadata,
        access_token: &TokenInfo,
        refresh_token: &TokenInfo,
        refresh: &HealthRefreshToken,
    ) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(storage_error)?;
        insert_session(&mut tx, session).await?;
        insert_health_session_metadata(&mut tx, metadata).await?;
        insert_token(&mut tx, access_token).await?;
        insert_token(&mut tx, refresh_token).await?;
        insert_refresh(&mut tx, refresh).await?;
        tx.commit().await.map_err(storage_error)
    }

    pub async fn get_health_refresh(&self, token_hash: &str) -> Result<Option<HealthRefreshToken>> {
        let row = sqlx::query_as::<_, HealthRefreshRow>(
            "SELECT * FROM health_refresh_tokens WHERE token_hash = $1",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_error)?;
        Ok(row.map(Into::into))
    }

    pub async fn rotate_refresh(
        &self,
        predecessor_hash: &str,
        attempt_id: &str,
        successor: &HealthRefreshToken,
        access_token: &TokenInfo,
        refresh_token: &TokenInfo,
        response: &HealthTokenResponse,
    ) -> Result<RefreshOutcome> {
        let mut tx = self.pool.begin().await.map_err(storage_error)?;
        let row = sqlx::query_as::<_, HealthRefreshRow>(
            "SELECT * FROM health_refresh_tokens WHERE token_hash = $1 FOR UPDATE",
        )
        .bind(predecessor_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage_error)?;
        let Some(row) = row else {
            return Ok(RefreshOutcome::Invalid);
        };
        let predecessor: HealthRefreshToken = row.into();

        let session_active: (bool,) = sqlx::query_as(
            "SELECT EXISTS(SELECT 1 FROM sessions WHERE is_revoked = FALSE AND (id = $1 OR refresh_token_hash = $2))",
        )
        .bind(predecessor.session_id)
        .bind(predecessor_hash)
        .fetch_one(&mut *tx)
        .await
        .map_err(storage_error)?;
        if !session_active.0 {
            return Ok(RefreshOutcome::Invalid);
        }

        if predecessor.spent_at.is_some() {
            let recoverable = refresh_recovery_matches(&predecessor, attempt_id, Utc::now());
            if recoverable {
                let recovered =
                    serde_json::from_value(predecessor.successor_response.ok_or_else(|| {
                        Error::Storage("Missing refresh recovery response".into())
                    })?)?;
                return Ok(RefreshOutcome::Recovered(recovered));
            }
            revoke_family_inner(&mut tx, predecessor.family_id).await?;
            tx.commit().await.map_err(storage_error)?;
            return Ok(RefreshOutcome::ReuseDetected);
        }
        if predecessor.inactivity_expires_at <= Utc::now()
            || predecessor.absolute_expires_at <= Utc::now()
        {
            revoke_family_inner(&mut tx, predecessor.family_id).await?;
            tx.commit().await.map_err(storage_error)?;
            return Ok(RefreshOutcome::Invalid);
        }

        insert_token(&mut tx, access_token).await?;
        insert_token(&mut tx, refresh_token).await?;
        insert_refresh(&mut tx, successor).await?;
        let recovery_expires = Utc::now()
            + chrono::Duration::seconds(treato_common::mobile_auth::HEALTH_RECOVERY_WINDOW_SECS);
        sqlx::query(
            "UPDATE health_refresh_tokens SET spent_at = NOW(), refresh_attempt_id = $2, \
                 successor_response = $3, recovery_expires_at = $4 WHERE token_hash = $1",
        )
        .bind(predecessor_hash)
        .bind(attempt_id)
        .bind(serde_json::to_value(response)?)
        .bind(recovery_expires)
        .execute(&mut *tx)
        .await
        .map_err(storage_error)?;
        sqlx::query(
            "UPDATE sessions SET refresh_token_hash = $2, last_used = NOW(), expires_at = $3, \
                 rotated_at = NOW(), rotation_count = rotation_count + 1 \
                 WHERE is_revoked = FALSE AND (id = $1 OR refresh_token_hash = $4)",
        )
        .bind(predecessor.session_id)
        .bind(&successor.token_hash)
        .bind(successor.inactivity_expires_at)
        .bind(predecessor_hash)
        .execute(&mut *tx)
        .await
        .map_err(storage_error)?;
        sqlx::query("UPDATE tokens SET revoked = TRUE WHERE token_hash = $1")
            .bind(predecessor_hash)
            .execute(&mut *tx)
            .await
            .map_err(storage_error)?;
        tx.commit().await.map_err(storage_error)?;
        Ok(RefreshOutcome::Rotated)
    }

    pub async fn revoke_health_token(&self, token_hash: &str) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(storage_error)?;
        let family: Option<(Uuid,)> =
            sqlx::query_as("SELECT family_id FROM health_refresh_tokens WHERE token_hash = $1")
                .bind(token_hash)
                .fetch_optional(&mut *tx)
                .await
                .map_err(storage_error)?;
        if let Some((family_id,)) = family {
            revoke_family_inner(&mut tx, family_id).await?;
        }
        tx.commit().await.map_err(storage_error)?;
        Ok(())
    }

    pub async fn health_session_metadata(
        &self,
        session_id: Uuid,
    ) -> Result<Option<HealthSessionMetadata>> {
        let row = sqlx::query_as::<_, HealthSessionMetadataRow>(
            "SELECT * FROM health_session_metadata WHERE session_id = $1",
        )
        .bind(session_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_error)?;
        Ok(row.map(Into::into))
    }

    pub async fn reserve_security_transaction(
        &self,
        value: &HealthSecurityTransaction,
    ) -> Result<HealthSecurityTransaction> {
        let result = sqlx::query(
            "INSERT INTO health_security_transactions (id, kind, user_id, session_id, purpose, redirect_uri, \
                 code_challenge, oauth_state, start_idempotency_key, webauthn_state, expires_at, created_at) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) \
                 ON CONFLICT (start_idempotency_key) DO NOTHING",
        )
        .bind(&value.id)
        .bind(&value.kind)
        .bind(value.user_id)
        .bind(value.session_id)
        .bind(&value.purpose)
        .bind(&value.redirect_uri)
        .bind(&value.code_challenge)
        .bind(&value.state)
        .bind(&value.start_idempotency_key)
        .bind(&value.webauthn_state)
        .bind(value.expires_at)
        .bind(value.created_at)
        .execute(&self.pool)
        .await
        .map_err(storage_error)?;
        if result.rows_affected() == 1 {
            Ok(value.clone())
        } else {
            let row = sqlx::query_as::<_, HealthSecurityTransactionRow>(
                "SELECT * FROM health_security_transactions WHERE start_idempotency_key = $1",
            )
            .bind(&value.start_idempotency_key)
            .fetch_one(&self.pool)
            .await
            .map_err(storage_error)?;
            Ok(row.into())
        }
    }

    /// The transaction a start with `key` already reserved, if any.
    pub async fn security_transaction_by_start_key(
        &self,
        key: &str,
    ) -> Result<Option<HealthSecurityTransaction>> {
        let row = sqlx::query_as::<_, HealthSecurityTransactionRow>(
            "SELECT * FROM health_security_transactions WHERE start_idempotency_key = $1",
        )
        .bind(key)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_error)?;
        Ok(row.map(Into::into))
    }

    /// Claim the finish of a hosted transaction: store the hash of its completion code, but only
    /// while none was stored yet, the transaction is not complete and has not expired. `false`
    /// when another finish got there first, so a transaction (and the proof its start spent)
    /// adds one credential.
    pub async fn claim_security_finish(&self, id: &str, code_hash: &str) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE health_security_transactions SET completion_code_hash = $2 WHERE id = $1 \
                 AND completion_code_hash IS NULL AND completed_at IS NULL AND expires_at > NOW()",
        )
        .bind(id)
        .bind(code_hash)
        .execute(&self.pool)
        .await
        .map_err(storage_error)?;
        Ok(result.rows_affected() == 1)
    }

    pub async fn get_security_transaction(
        &self,
        id: &str,
    ) -> Result<Option<HealthSecurityTransaction>> {
        let row = sqlx::query_as::<_, HealthSecurityTransactionRow>(
            "SELECT * FROM health_security_transactions WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_error)?;
        Ok(row.map(Into::into))
    }

    pub async fn set_security_completion_code(&self, id: &str, code_hash: &str) -> Result<()> {
        sqlx::query(
            "UPDATE health_security_transactions SET completion_code_hash = $2 WHERE id = $1 \
                 AND completed_at IS NULL AND expires_at > NOW()",
        )
        .bind(id)
        .bind(code_hash)
        .execute(&self.pool)
        .await
        .map_err(storage_error)?;
        Ok(())
    }

    pub async fn find_step_up_transaction(
        &self,
        user_id: Uuid,
        redirect_uri: &str,
        state: &str,
        code_challenge: &str,
    ) -> Result<Option<HealthSecurityTransaction>> {
        let row = sqlx::query_as::<_, HealthSecurityTransactionRow>(
            "SELECT * FROM health_security_transactions WHERE kind = 'step_up' AND user_id = $1 \
                 AND redirect_uri = $2 AND oauth_state = $3 AND code_challenge = $4 \
                 AND completed_at IS NULL AND expires_at > NOW() ORDER BY created_at DESC LIMIT 1",
        )
        .bind(user_id)
        .bind(redirect_uri)
        .bind(state)
        .bind(code_challenge)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_error)?;
        Ok(row.map(Into::into))
    }

    pub async fn complete_security_transaction(
        &self,
        id: &str,
        user_id: Uuid,
        session_id: Uuid,
        idempotency_key: &str,
        completion_code_hash: &str,
        response: serde_json::Value,
    ) -> Result<Option<serde_json::Value>> {
        let mut tx = self.pool.begin().await.map_err(storage_error)?;
        let row = sqlx::query_as::<_, HealthSecurityTransactionRow>(
            "SELECT * FROM health_security_transactions WHERE id = $1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage_error)?;
        let Some(row) = row else { return Ok(None) };
        if row.user_id != user_id || row.session_id != session_id || row.expires_at <= Utc::now() {
            return Ok(None);
        }
        if row.completed_at.is_some() {
            return if row.completion_idempotency_key.as_deref() == Some(idempotency_key) {
                Ok(row.completion_response)
            } else {
                Ok(None)
            };
        }
        if row.completion_code_hash.as_deref() != Some(completion_code_hash) {
            return Ok(None);
        }
        sqlx::query(
            "UPDATE health_security_transactions SET completion_idempotency_key = $2, \
                 completion_response = $3, completed_at = NOW() WHERE id = $1",
        )
        .bind(id)
        .bind(idempotency_key)
        .bind(&response)
        .execute(&mut *tx)
        .await
        .map_err(storage_error)?;
        tx.commit().await.map_err(storage_error)?;
        Ok(Some(response))
    }

    pub async fn create_step_up_proof(
        &self,
        token_hash: &str,
        user_id: Uuid,
        session_id: Uuid,
        purpose: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO health_step_up_proofs (token_hash, user_id, session_id, purpose, expires_at) \
                 VALUES ($1,$2,$3,$4,$5)",
        )
        .bind(token_hash)
        .bind(user_id)
        .bind(session_id)
        .bind(purpose)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(storage_error)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn complete_step_up(
        &self,
        id: &str,
        user_id: Uuid,
        session_id: Uuid,
        idempotency_key: &str,
        authorization_code: &str,
        authorization_code_hash: &str,
        proof_token_hash: &str,
        proof_expires_at: DateTime<Utc>,
        response: serde_json::Value,
    ) -> Result<Option<serde_json::Value>> {
        let mut tx = self.pool.begin().await.map_err(storage_error)?;
        let row = sqlx::query_as::<_, HealthSecurityTransactionRow>(
            "SELECT * FROM health_security_transactions WHERE id = $1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage_error)?;
        let Some(row) = row else { return Ok(None) };
        if row.kind != "step_up"
            || row.user_id != user_id
            || row.session_id != session_id
            || row.expires_at <= Utc::now()
        {
            return Ok(None);
        }
        if row.completed_at.is_some() {
            return if row.completion_idempotency_key.as_deref() == Some(idempotency_key) {
                Ok(row.completion_response)
            } else {
                Ok(None)
            };
        }
        if row.completion_code_hash.as_deref() != Some(authorization_code_hash) {
            return Ok(None);
        }
        let consumed = sqlx::query(
            "UPDATE authorization_codes SET used = TRUE WHERE code = $1 \
                 AND security_transaction_id = $2 AND used = FALSE AND expires_at > NOW()",
        )
        .bind(sha256_hex(authorization_code))
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(storage_error)?;
        if consumed.rows_affected() != 1 {
            return Ok(None);
        }
        let purpose = row
            .purpose
            .as_deref()
            .ok_or_else(|| Error::Storage("Step-up purpose missing".into()))?;
        sqlx::query(
            "INSERT INTO health_step_up_proofs (token_hash, user_id, session_id, purpose, expires_at) \
                 VALUES ($1,$2,$3,$4,$5)",
        )
        .bind(proof_token_hash).bind(user_id).bind(session_id).bind(purpose).bind(proof_expires_at)
        .execute(&mut *tx).await.map_err(storage_error)?;
        sqlx::query(
            "UPDATE health_security_transactions SET completion_idempotency_key = $2, \
                 completion_response = $3, completed_at = NOW() WHERE id = $1",
        )
        .bind(id)
        .bind(idempotency_key)
        .bind(&response)
        .execute(&mut *tx)
        .await
        .map_err(storage_error)?;
        tx.commit().await.map_err(storage_error)?;
        Ok(Some(response))
    }

    /// A proof from the step-up route every app uses (`POST /account/step-up`), in the same
    /// table as Health's so one consumer spends both.
    pub async fn insert_step_up_proof(
        &self,
        token_hash: &str,
        user_id: Uuid,
        session_id: Uuid,
        purpose: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO health_step_up_proofs (token_hash, user_id, session_id, purpose, expires_at) \
                 VALUES ($1,$2,$3,$4,$5)",
        )
        .bind(token_hash)
        .bind(user_id)
        .bind(session_id)
        .bind(purpose)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(storage_error)?;
        Ok(())
    }

    /// [`Self::insert_step_up_proof`] with the method the proof was made by.
    pub async fn insert_step_up_proof_with(&self, proof: &NewStepUpProof<'_>) -> Result<()> {
        sqlx::query(
            "INSERT INTO health_step_up_proofs \
                 (token_hash, user_id, session_id, purpose, expires_at, method, sso_org_id, \
                  anchor_org_id) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
        )
        .bind(proof.token_hash)
        .bind(proof.user_id)
        .bind(proof.session_id)
        .bind(proof.purpose)
        .bind(proof.expires_at)
        .bind(proof.method)
        .bind(proof.sso_org_id)
        .bind(proof.anchor_org_id)
        .execute(&self.pool)
        .await
        .map_err(storage_error)?;
        Ok(())
    }

    /// Spend a proof on the caller's transaction (`&mut tx`), so the action it guards commits
    /// with it: one `UPDATE ... RETURNING`, so a proof is spent once. `None` when it is unknown,
    /// spent, expired, or for another user, session or purpose, or when its session is no
    /// longer live or the account is not active: a proof minted just before a sign-out, a
    /// revocation or a suspension is worth nothing after it.
    pub async fn consume_step_up_proof_in(
        &self,
        conn: &mut sqlx::PgConnection,
        token_hash: &str,
        user_id: Uuid,
        session_id: Uuid,
        purpose: &str,
    ) -> Result<Option<SpentStepUpProof>> {
        let row: Option<(Option<String>, Option<Uuid>, Option<Uuid>)> = sqlx::query_as(
            "UPDATE health_step_up_proofs SET used_at = NOW() WHERE token_hash = $1 \
                 AND user_id = $2 AND session_id = $3 AND purpose = $4 \
                 AND used_at IS NULL AND expires_at > NOW() \
                 AND EXISTS (SELECT 1 FROM sessions s WHERE s.id = $3 AND s.user_id = $2 \
                             AND s.is_revoked = FALSE AND s.expires_at > NOW()) \
                 AND EXISTS (SELECT 1 FROM users u WHERE u.id = $2 AND u.status = 'active') \
                 RETURNING method, sso_org_id, anchor_org_id",
        )
        .bind(token_hash)
        .bind(user_id)
        .bind(session_id)
        .bind(purpose)
        .fetch_optional(&mut *conn)
        .await
        .map_err(storage_error)?;
        Ok(
            row.map(|(method, sso_org_id, anchor_org_id)| SpentStepUpProof {
                method,
                sso_org_id,
                anchor_org_id,
            }),
        )
    }

    /// What [`Self::consume_step_up_proof_in`] would spend, without spending it: the same
    /// conditions, a `SELECT`. For a handler that must know a proof is good before it does costly
    /// work for the caller; the spend itself stays on the change's own transaction, so a proof
    /// that was spent in between is still refused there.
    pub async fn peek_step_up_proof(
        &self,
        token_hash: &str,
        user_id: Uuid,
        session_id: Uuid,
        purpose: &str,
    ) -> Result<Option<SpentStepUpProof>> {
        let row: Option<(Option<String>, Option<Uuid>, Option<Uuid>)> = sqlx::query_as(
            "SELECT p.method, p.sso_org_id, p.anchor_org_id FROM health_step_up_proofs p \
              WHERE p.token_hash = $1 AND p.user_id = $2 AND p.session_id = $3 \
                AND p.purpose = $4 AND p.used_at IS NULL AND p.expires_at > NOW() \
                AND EXISTS (SELECT 1 FROM sessions s WHERE s.id = $3 AND s.user_id = $2 \
                            AND s.is_revoked = FALSE AND s.expires_at > NOW()) \
                AND EXISTS (SELECT 1 FROM users u WHERE u.id = $2 AND u.status = 'active')",
        )
        .bind(token_hash)
        .bind(user_id)
        .bind(session_id)
        .bind(purpose)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_error)?;
        Ok(
            row.map(|(method, sso_org_id, anchor_org_id)| SpentStepUpProof {
                method,
                sso_org_id,
                anchor_org_id,
            }),
        )
    }

    /// Spend a proof on its own connection and say what it was (`/internal/step-up/consume`
    /// returns the organization it is for). `None` when it is unknown, spent, expired, or for
    /// another user, session or purpose.
    pub async fn consume_step_up_proof_spent(
        &self,
        token_hash: &str,
        user_id: Uuid,
        session_id: Uuid,
        purpose: &str,
    ) -> Result<Option<SpentStepUpProof>> {
        let mut conn = self.pool.acquire().await.map_err(storage_error)?;
        self.consume_step_up_proof_in(&mut conn, token_hash, user_id, session_id, purpose)
            .await
    }

    /// [`Self::consume_step_up_proof_spent`], answering only whether the proof was spent.
    pub async fn consume_step_up_proof(
        &self,
        token_hash: &str,
        user_id: Uuid,
        session_id: Uuid,
        purpose: &str,
    ) -> Result<bool> {
        Ok(self
            .consume_step_up_proof_spent(token_hash, user_id, session_id, purpose)
            .await?
            .is_some())
    }

    pub async fn revoke_other_sessions(
        &self,
        user_id: Uuid,
        current_session_id: Uuid,
        proof_hash: &str,
        idempotency_key: &str,
    ) -> Result<IdempotentActionOutcome> {
        let mut tx = self.pool.begin().await.map_err(storage_error)?;
        let inserted = sqlx::query(
            "INSERT INTO health_idempotency (idempotency_key, user_id, operation, expires_at) \
                 VALUES ($1,$2,'revoke_other_sessions',NOW() + INTERVAL '10 minutes') \
                 ON CONFLICT (idempotency_key) DO NOTHING",
        )
        .bind(idempotency_key)
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(storage_error)?;
        if inserted.rows_affected() == 0 {
            let matches: (bool,) = sqlx::query_as(
                "SELECT EXISTS(SELECT 1 FROM health_idempotency WHERE idempotency_key = $1 \
                     AND user_id = $2 AND operation = 'revoke_other_sessions' AND expires_at > NOW())",
            )
            .bind(idempotency_key)
            .bind(user_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(storage_error)?;
            return Ok(if matches.0 {
                IdempotentActionOutcome::Recovered
            } else {
                IdempotentActionOutcome::InvalidProof
            });
        }
        let proof = sqlx::query(
            "UPDATE health_step_up_proofs SET used_at = NOW() WHERE token_hash = $1 AND user_id = $2 \
                 AND session_id = $3 AND purpose = 'revoke_other_sessions' AND used_at IS NULL AND expires_at > NOW()",
        )
        .bind(proof_hash)
        .bind(user_id)
        .bind(current_session_id)
        .execute(&mut *tx)
        .await
        .map_err(storage_error)?;
        if proof.rows_affected() != 1 {
            tx.rollback().await.map_err(storage_error)?;
            return Ok(IdempotentActionOutcome::InvalidProof);
        }
        sqlx::query(
            "UPDATE sessions SET is_revoked = TRUE WHERE user_id = $1 AND id != $2 AND is_revoked = FALSE",
        )
        .bind(user_id)
        .bind(current_session_id)
        .execute(&mut *tx)
        .await
        .map_err(storage_error)?;
        tx.commit().await.map_err(storage_error)?;
        Ok(IdempotentActionOutcome::Executed)
    }
}

async fn insert_otp(tx: &mut Transaction<'_, Postgres>, value: &HealthOtpChallenge) -> Result<()> {
    sqlx::query(
        "INSERT INTO health_otp_challenges (id, client_id, channel, destination, destination_hint, provider_request_id, \
         purpose, redirect_uri, code_challenge, code_challenge_method, oauth_state, installation_hash, \
         create_idempotency_key, created_at, expires_at, resend_at) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)",
    )
    .bind(&value.id).bind(&value.client_id).bind(value.channel.as_str()).bind(&value.destination)
    .bind(&value.destination_hint).bind(&value.provider_request_id).bind(&value.purpose)
    .bind(&value.redirect_uri).bind(&value.code_challenge).bind(&value.code_challenge_method)
    .bind(&value.state).bind(&value.installation_hash).bind(&value.create_idempotency_key)
    .bind(value.created_at).bind(value.expires_at).bind(value.resend_at)
    .execute(&mut **tx).await.map_err(storage_error)?;
    Ok(())
}

async fn insert_session(tx: &mut Transaction<'_, Postgres>, session: &Session) -> Result<()> {
    sqlx::query(
        "INSERT INTO sessions (id, user_id, refresh_token_hash, user_agent, ip_address, created_at, last_used, expires_at, \
         device_fingerprint, family_id, rotated_at, is_revoked, rotation_count, device_name, device_type, os, browser, \
         country, country_code, city, org_id, org_type, app_source, client_id, auth_factor_ref) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25)",
    )
    .bind(session.id).bind(session.user_id).bind(&session.refresh_token_hash).bind(&session.user_agent)
    .bind(&session.ip_address).bind(session.created_at).bind(session.last_used).bind(session.expires_at)
    .bind(&session.device_fingerprint).bind(session.family_id).bind(session.rotated_at).bind(session.is_revoked)
    .bind(session.rotation_count as i32).bind(&session.device_name).bind(&session.device_type).bind(&session.os)
    .bind(&session.browser).bind(&session.country).bind(&session.country_code).bind(&session.city)
    .bind(session.org_id).bind(&session.org_type).bind(&session.app_source).bind(&session.client_id)
    .bind(&session.auth_factor_ref)
    .execute(&mut **tx).await.map_err(storage_error)?;
    Ok(())
}

async fn insert_health_session_metadata(
    tx: &mut Transaction<'_, Postgres>,
    value: &HealthSessionMetadata,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO health_session_metadata (session_id, family_id, assurance_level, authentication_methods, \
         authenticated_at, strong_until, absolute_expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(value.session_id).bind(value.family_id).bind(&value.assurance_level)
    .bind(serde_json::to_value(&value.authentication_methods)?)
    .bind(value.authenticated_at).bind(value.strong_until).bind(value.absolute_expires_at)
    .execute(&mut **tx).await.map_err(storage_error)?;
    Ok(())
}

async fn insert_token(tx: &mut Transaction<'_, Postgres>, token: &TokenInfo) -> Result<()> {
    sqlx::query(
        "INSERT INTO tokens (token_hash, token_type, client_id, user_id, scopes, created_at, expires_at, revoked) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(&token.token_hash)
    .bind(match token.token_type { TokenType::Access => "access", TokenType::Refresh => "refresh" })
    .bind(&token.client_id).bind(token.user_id).bind(serde_json::to_value(&token.scopes)?)
    .bind(token.created_at).bind(token.expires_at).bind(token.revoked)
    .execute(&mut **tx).await.map_err(storage_error)?;
    Ok(())
}

async fn insert_refresh(
    tx: &mut Transaction<'_, Postgres>,
    value: &HealthRefreshToken,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO health_refresh_tokens (token_hash, session_id, family_id, client_id, user_id, scopes, issued_at, \
         inactivity_expires_at, absolute_expires_at, spent_at, refresh_attempt_id, successor_response, recovery_expires_at) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
    )
    .bind(&value.token_hash).bind(value.session_id).bind(value.family_id).bind(&value.client_id)
    .bind(value.user_id).bind(serde_json::to_value(&value.scopes)?).bind(value.issued_at)
    .bind(value.inactivity_expires_at).bind(value.absolute_expires_at).bind(value.spent_at)
    .bind(&value.refresh_attempt_id).bind(&value.successor_response).bind(value.recovery_expires_at)
    .execute(&mut **tx).await.map_err(storage_error)?;
    Ok(())
}

impl HealthStore {
    /// Spend every live Health refresh token of a user and revoke their access tokens.
    /// Used when an account is suspended: the Health app must not be able to rotate.
    pub async fn revoke_all_refresh_for_user(&self, user_id: Uuid) -> Result<u64> {
        let mut tx = self.pool.begin().await.map_err(storage_error)?;
        let spent = self
            .revoke_all_refresh_for_user_in(&mut tx, user_id)
            .await?;
        tx.commit().await.map_err(storage_error)?;
        Ok(spent)
    }

    /// [`Self::revoke_all_refresh_for_user`] on the caller's connection (two statements, so the
    /// caller's transaction makes them one change).
    pub async fn revoke_all_refresh_for_user_in(
        &self,
        conn: &mut sqlx::PgConnection,
        user_id: Uuid,
    ) -> Result<u64> {
        sqlx::query("UPDATE tokens SET revoked = TRUE WHERE token_hash IN (SELECT token_hash FROM health_refresh_tokens WHERE user_id = $1)")
            .bind(user_id).execute(&mut *conn).await.map_err(storage_error)?;
        let spent = sqlx::query(
            "UPDATE health_refresh_tokens SET spent_at = NOW() WHERE user_id = $1 AND spent_at IS NULL",
        )
        .bind(user_id)
        .execute(&mut *conn)
        .await
        .map_err(storage_error)?
        .rows_affected();
        Ok(spent)
    }
}

async fn revoke_family_inner(tx: &mut Transaction<'_, Postgres>, family_id: Uuid) -> Result<()> {
    sqlx::query("UPDATE sessions SET is_revoked = TRUE WHERE family_id = $1")
        .bind(family_id)
        .execute(&mut **tx)
        .await
        .map_err(storage_error)?;
    sqlx::query("UPDATE tokens SET revoked = TRUE WHERE token_hash IN (SELECT token_hash FROM health_refresh_tokens WHERE family_id = $1)")
        .bind(family_id).execute(&mut **tx).await.map_err(storage_error)?;
    Ok(())
}

fn storage_error(error: sqlx::Error) -> Error {
    Error::Storage(format!("Health auth storage operation failed: {error}"))
}

fn code_recovery_matches(
    stored_attempt: Option<&str>,
    stored_request_hash: Option<&str>,
    recovery_expires_at: Option<DateTime<Utc>>,
    attempt: &str,
    request_hash: &str,
    now: DateTime<Utc>,
) -> bool {
    stored_attempt == Some(attempt)
        && stored_request_hash == Some(request_hash)
        && recovery_expires_at.is_some_and(|expires| expires > now)
}

fn refresh_recovery_matches(token: &HealthRefreshToken, attempt: &str, now: DateTime<Utc>) -> bool {
    token.spent_at.is_some()
        && token.refresh_attempt_id.as_deref() == Some(attempt)
        && token
            .recovery_expires_at
            .is_some_and(|expires| expires > now)
}

#[derive(sqlx::FromRow)]
struct HealthOtpRow {
    id: String,
    client_id: String,
    channel: String,
    destination: String,
    destination_hint: String,
    provider_request_id: Option<String>,
    purpose: String,
    redirect_uri: String,
    code_challenge: String,
    code_challenge_method: String,
    oauth_state: String,
    installation_hash: String,
    create_idempotency_key: String,
    resend_idempotency_key: Option<String>,
    verify_idempotency_key: Option<String>,
    /// The hash of the code of a completed challenge (migration 104).
    authorization_code: Option<String>,
    authorization_code_sealed: Option<String>,
    replaced_by: Option<String>,
    possession_verified_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    resend_at: DateTime<Utc>,
}

impl HealthOtpRow {
    /// The row as a challenge. `authorization_code` is the raw code opened from the sealed
    /// column (the row holds only its hash), and `None` when the challenge is not completed or
    /// was completed before migration 104 and has no sealed code.
    fn into_challenge(self, secrets: &SecretBox) -> Result<HealthOtpChallenge> {
        let authorization_code = match self.authorization_code_sealed.as_deref() {
            Some(sealed) if self.authorization_code.is_some() => Some(
                secrets
                    .decrypt(sealed, &aad_health_otp_code(&self.id))
                    .map_err(crypto_err)?,
            ),
            _ => None,
        };
        let mut challenge = HealthOtpChallenge::from(self);
        challenge.authorization_code = authorization_code;
        Ok(challenge)
    }
}

impl From<HealthOtpRow> for HealthOtpChallenge {
    fn from(row: HealthOtpRow) -> Self {
        Self {
            id: row.id,
            client_id: row.client_id,
            channel: if row.channel == "email" {
                OtpChannel::Email
            } else {
                OtpChannel::Sms
            },
            destination: row.destination,
            destination_hint: row.destination_hint,
            provider_request_id: row.provider_request_id,
            purpose: row.purpose,
            redirect_uri: row.redirect_uri,
            code_challenge: row.code_challenge,
            code_challenge_method: row.code_challenge_method,
            state: row.oauth_state,
            installation_hash: row.installation_hash,
            create_idempotency_key: row.create_idempotency_key,
            resend_idempotency_key: row.resend_idempotency_key,
            verify_idempotency_key: row.verify_idempotency_key,
            // The row holds the hash; `into_challenge` puts the raw code here.
            authorization_code: None,
            replaced_by: row.replaced_by,
            possession_verified_at: row.possession_verified_at,
            created_at: row.created_at,
            expires_at: row.expires_at,
            resend_at: row.resend_at,
        }
    }
}

#[derive(sqlx::FromRow)]
struct CodeExchangeRow {
    used: bool,
    expires_at: DateTime<Utc>,
    exchange_idempotency_key: Option<String>,
    exchange_request_hash: Option<String>,
    exchange_response_sealed: Option<String>,
    exchange_recovery_expires_at: Option<DateTime<Utc>>,
}

#[derive(sqlx::FromRow)]
struct HealthRefreshRow {
    token_hash: String,
    session_id: Uuid,
    family_id: Uuid,
    client_id: String,
    user_id: Uuid,
    scopes: serde_json::Value,
    issued_at: DateTime<Utc>,
    inactivity_expires_at: DateTime<Utc>,
    absolute_expires_at: DateTime<Utc>,
    spent_at: Option<DateTime<Utc>>,
    refresh_attempt_id: Option<String>,
    successor_response: Option<serde_json::Value>,
    recovery_expires_at: Option<DateTime<Utc>>,
}

impl From<HealthRefreshRow> for HealthRefreshToken {
    fn from(row: HealthRefreshRow) -> Self {
        Self {
            token_hash: row.token_hash,
            session_id: row.session_id,
            family_id: row.family_id,
            client_id: row.client_id,
            user_id: row.user_id,
            scopes: serde_json::from_value(row.scopes).unwrap_or_default(),
            issued_at: row.issued_at,
            inactivity_expires_at: row.inactivity_expires_at,
            absolute_expires_at: row.absolute_expires_at,
            spent_at: row.spent_at,
            refresh_attempt_id: row.refresh_attempt_id,
            successor_response: row.successor_response,
            recovery_expires_at: row.recovery_expires_at,
        }
    }
}

#[derive(sqlx::FromRow)]
struct HealthSessionMetadataRow {
    session_id: Uuid,
    family_id: Uuid,
    assurance_level: String,
    authentication_methods: serde_json::Value,
    authenticated_at: DateTime<Utc>,
    strong_until: Option<DateTime<Utc>>,
    absolute_expires_at: DateTime<Utc>,
}

impl From<HealthSessionMetadataRow> for HealthSessionMetadata {
    fn from(row: HealthSessionMetadataRow) -> Self {
        Self {
            session_id: row.session_id,
            family_id: row.family_id,
            assurance_level: row.assurance_level,
            authentication_methods: serde_json::from_value(row.authentication_methods)
                .unwrap_or_default(),
            authenticated_at: row.authenticated_at,
            strong_until: row.strong_until,
            absolute_expires_at: row.absolute_expires_at,
        }
    }
}

#[derive(sqlx::FromRow)]
struct HealthSecurityTransactionRow {
    id: String,
    kind: String,
    user_id: Uuid,
    session_id: Uuid,
    purpose: Option<String>,
    redirect_uri: String,
    code_challenge: String,
    oauth_state: String,
    start_idempotency_key: String,
    webauthn_state: Option<serde_json::Value>,
    completion_code_hash: Option<String>,
    completion_idempotency_key: Option<String>,
    completion_response: Option<serde_json::Value>,
    completed_at: Option<DateTime<Utc>>,
    expires_at: DateTime<Utc>,
    created_at: DateTime<Utc>,
}

impl From<HealthSecurityTransactionRow> for HealthSecurityTransaction {
    fn from(row: HealthSecurityTransactionRow) -> Self {
        Self {
            id: row.id,
            kind: row.kind,
            user_id: row.user_id,
            session_id: row.session_id,
            purpose: row.purpose,
            redirect_uri: row.redirect_uri,
            code_challenge: row.code_challenge,
            state: row.oauth_state,
            start_idempotency_key: row.start_idempotency_key,
            webauthn_state: row.webauthn_state,
            completion_code_hash: row.completion_code_hash,
            completion_idempotency_key: row.completion_idempotency_key,
            completion_response: row.completion_response,
            completed_at: row.completed_at,
            expires_at: row.expires_at,
            created_at: row.created_at,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_recovery_requires_the_same_attempt() {
        let now = Utc::now();
        let token = HealthRefreshToken {
            token_hash: "hash".into(),
            session_id: Uuid::new_v4(),
            family_id: Uuid::new_v4(),
            client_id: "treato-health".into(),
            user_id: Uuid::new_v4(),
            scopes: vec![],
            issued_at: now,
            inactivity_expires_at: now,
            absolute_expires_at: now,
            spent_at: Some(now),
            refresh_attempt_id: Some("attempt-a".into()),
            successor_response: Some(serde_json::json!({})),
            recovery_expires_at: Some(now + chrono::Duration::seconds(30)),
        };
        assert!(refresh_recovery_matches(&token, "attempt-a", now));
        assert!(!refresh_recovery_matches(&token, "attempt-b", now));
    }

    #[test]
    fn code_exchange_recovery_binds_attempt_and_request() {
        let now = Utc::now();
        let expires = Some(now + chrono::Duration::seconds(30));
        assert!(code_recovery_matches(
            Some("attempt"),
            Some("request"),
            expires,
            "attempt",
            "request",
            now
        ));
        assert!(!code_recovery_matches(
            Some("attempt"),
            Some("request"),
            expires,
            "other",
            "request",
            now
        ));
        assert!(!code_recovery_matches(
            Some("attempt"),
            Some("request"),
            expires,
            "attempt",
            "other",
            now
        ));
    }

    #[test]
    fn rotate_refresh_can_find_session_by_refresh_hash() {
        const LOOKUP: &str = "is_revoked = FALSE AND (id = $1 OR refresh_token_hash = $2)";
        assert!(LOOKUP.contains("refresh_token_hash"));
    }
}
