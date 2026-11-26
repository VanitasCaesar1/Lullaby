use chrono::{DateTime, Utc};
use lullaby_common::{Error, Result};
use sqlx::PgPool;
use uuid::Uuid;

const MAX_ATTEMPTS: i16 = 5;

/// The proof stays valid only while the account still owns what proved it:
/// the same verified phone for SMS, the same verified email for email codes,
/// a password for password re-entry. `{p}` is the challenge alias and `{a}`
/// the users alias. A password is proven by a non-empty password_hash, the
/// same rule as `User::has_password`; the `users.has_password` column is
/// never written anywhere and must not be consulted.
fn contact_still_bound(p: &str, a: &str) -> String {
    format!(
        "(({p}.channel='sms' AND {a}.phone={p}.phone_e164 AND {a}.phone_verified=TRUE) OR \
          ({p}.channel='email' AND lower({a}.email)={p}.email AND {a}.email_verified=TRUE) OR \
          ({p}.channel='password' AND {a}.password_hash<>''))"
    )
}

/// Password re-entries allowed per user in 15 minutes, right or wrong.
const MAX_PASSWORD_ATTEMPTS: i64 = 5;

const CHALLENGE_COLUMNS: &str =
    "id,user_id,session_id,scope,action,channel,phone_e164,email,code_hash,provider_request_id,expires_at,delivery_state";

/// Where a deletion code is sent.
#[derive(Debug, Clone)]
pub enum DeletionOtpDestination {
    /// Verified phone; the SMS provider holds the code.
    Sms { phone_e164: String },
    /// Verified email (lower-case); this service holds a salted hash of the code.
    Email { email: String, code_hash: String },
}

impl DeletionOtpDestination {
    pub fn channel(&self) -> &'static str {
        match self {
            Self::Sms { .. } => "sms",
            Self::Email { .. } => "email",
        }
    }
}

#[derive(Debug, Clone)]
pub struct DeletionOtpChallenge {
    pub id: Uuid,
    pub user_id: Uuid,
    pub session_id: Uuid,
    pub scope: String,
    pub action: String,
    pub channel: String,
    pub phone_e164: Option<String>,
    pub email: Option<String>,
    pub code_hash: Option<String>,
    pub provider_request_id: Option<String>,
    pub expires_at: DateTime<Utc>,
    pub delivery_state: String,
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum OtpReservation {
    Reserved(Uuid),
    Existing(DeletionOtpChallenge),
    RateLimited,
    InProgress,
    RestartWithNewKey,
    Conflict,
}

pub struct AccountDeletionStore {
    pool: PgPool,
}

impl AccountDeletionStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Reserves an idempotent send slot and enforces shared, race-safe limits.
    /// Delivery happens after commit, so a lost HTTP response can safely
    /// retry with the same key without sending a second message.
    /// `destination_hash` (stored in `phone_hash`) is the hash of the phone or
    /// email and drives the per-destination rate limit.
    #[allow(clippy::too_many_arguments)]
    pub async fn reserve_otp_challenge(
        &self,
        id: Uuid,
        user_id: Uuid,
        session_id: Uuid,
        scope: &str,
        action: &str,
        destination: &DeletionOtpDestination,
        destination_hash: &str,
        idempotency_key_hash: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<OtpReservation> {
        let mut tx = self.pool.begin().await.map_err(storage_error)?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(format!("deletion-otp-user:{user_id}"))
            .execute(&mut *tx)
            .await
            .map_err(storage_error)?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(format!("deletion-otp-phone:{destination_hash}"))
            .execute(&mut *tx)
            .await
            .map_err(storage_error)?;

        if let Some(existing) = sqlx::query_as::<_, DeletionOtpChallengeRow>(&format!(
            "SELECT {CHALLENGE_COLUMNS} \
                 FROM account_deletion_otp_challenges WHERE user_id=$1 AND idempotency_key_hash=$2"
        ))
        .bind(user_id)
        .bind(idempotency_key_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage_error)?
        {
            tx.commit().await.map_err(storage_error)?;
            let existing: DeletionOtpChallenge = existing.into();
            if existing.session_id != session_id
                || existing.scope != scope
                || existing.action != action
                || existing.channel != destination.channel()
            {
                return Ok(OtpReservation::Conflict);
            }
            return Ok(match existing.delivery_state.as_str() {
                "sent" if existing.expires_at > Utc::now() => OtpReservation::Existing(existing),
                "sending" if existing.expires_at > Utc::now() => OtpReservation::InProgress,
                _ => OtpReservation::RestartWithNewKey,
            });
        }

        let limited: (bool,) = sqlx::query_as(
            "SELECT \
                    EXISTS(SELECT 1 FROM account_deletion_otp_challenges WHERE user_id=$1 AND created_at > NOW()-INTERVAL '60 seconds') OR \
                    (SELECT COUNT(*) FROM account_deletion_otp_challenges WHERE user_id=$1 AND created_at > NOW()-INTERVAL '15 minutes') >= 5 OR \
                    (SELECT COUNT(*) FROM account_deletion_otp_challenges WHERE phone_hash=$2 AND created_at > NOW()-INTERVAL '15 minutes') >= 5",
        )
        .bind(user_id).bind(destination_hash).fetch_one(&mut *tx).await.map_err(storage_error)?;
        if limited.0 {
            tx.commit().await.map_err(storage_error)?;
            return Ok(OtpReservation::RateLimited);
        }

        let (phone_e164, email, code_hash) = match destination {
            DeletionOtpDestination::Sms { phone_e164 } => (Some(phone_e164.as_str()), None, None),
            DeletionOtpDestination::Email { email, code_hash } => {
                (None, Some(email.as_str()), Some(code_hash.as_str()))
            }
        };
        sqlx::query(
            "INSERT INTO account_deletion_otp_challenges \
                 (id,user_id,session_id,scope,action,channel,phone_e164,email,code_hash,phone_hash,idempotency_key_hash,delivery_state,expires_at) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'sending',$12)",
        )
        .bind(id).bind(user_id).bind(session_id).bind(scope).bind(action).bind(destination.channel())
        .bind(phone_e164).bind(email).bind(code_hash)
        .bind(destination_hash).bind(idempotency_key_hash).bind(expires_at)
        .execute(&mut *tx).await.map_err(storage_error)?;
        tx.commit().await.map_err(storage_error)?;
        Ok(OtpReservation::Reserved(id))
    }

    pub async fn finish_otp_delivery(
        &self,
        id: Uuid,
        provider_request_id: Option<&str>,
    ) -> Result<bool> {
        let state = if provider_request_id.is_some() {
            "sent"
        } else {
            "failed"
        };
        let result = sqlx::query(
            "UPDATE account_deletion_otp_challenges SET delivery_state=$2,provider_request_id=$3 \
                 WHERE id=$1 AND delivery_state='sending' AND expires_at > NOW()",
        )
        .bind(id)
        .bind(state)
        .bind(provider_request_id)
        .execute(&self.pool)
        .await
        .map_err(storage_error)?;
        Ok(result.rows_affected() == 1)
    }

    /// Atomically spends one verification attempt before calling the provider.
    /// This bounds guesses across replicas, including concurrent requests.
    pub async fn begin_otp_verification(
        &self,
        id: Uuid,
        user_id: Uuid,
        session_id: Uuid,
    ) -> Result<Option<DeletionOtpChallenge>> {
        let mut tx = self.pool.begin().await.map_err(storage_error)?;
        let row = sqlx::query_as::<_, DeletionOtpChallengeRow>(&format!(
            "UPDATE account_deletion_otp_challenges AS proof SET attempt_count=attempt_count+1 \
                 FROM sessions AS session, users AS account \
                 WHERE proof.id=$1 AND proof.user_id=$2 AND proof.session_id=$3 \
                   AND proof.delivery_state='sent' AND proof.verified_at IS NULL \
                   AND proof.proof_hash IS NULL AND proof.expires_at > NOW() AND proof.attempt_count < $4 \
                   AND session.id=proof.session_id AND session.user_id=proof.user_id \
                   AND session.is_revoked=FALSE AND session.expires_at > NOW() \
                   AND account.id=proof.user_id AND account.status='active' AND {} \
                 RETURNING proof.id,proof.user_id,proof.session_id,proof.scope,proof.action,proof.channel, \
                           proof.phone_e164,proof.email,proof.code_hash, \
                           proof.provider_request_id,proof.expires_at,proof.delivery_state",
            contact_still_bound("proof", "account")
        ))
        .bind(id).bind(user_id).bind(session_id).bind(MAX_ATTEMPTS)
        .fetch_optional(&mut *tx).await.map_err(storage_error)?;
        tx.commit().await.map_err(storage_error)?;
        Ok(row.map(Into::into))
    }

    pub async fn issue_proof(
        &self,
        id: Uuid,
        user_id: Uuid,
        session_id: Uuid,
        proof_hash: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<bool> {
        let result = sqlx::query(&format!(
            "UPDATE account_deletion_otp_challenges AS challenge \
                 SET verified_at=NOW(),proof_hash=$4,proof_expires_at=$5 \
                 WHERE challenge.id=$1 AND challenge.user_id=$2 AND challenge.session_id=$3 \
                 AND challenge.verified_at IS NULL AND challenge.proof_hash IS NULL \
                 AND challenge.delivery_state='sent' AND challenge.expires_at > NOW() \
                 AND EXISTS (SELECT 1 FROM users AS account WHERE account.id=challenge.user_id \
                             AND account.status='active' AND {})",
            contact_still_bound("challenge", "account")
        ))
        .bind(id)
        .bind(user_id)
        .bind(session_id)
        .bind(proof_hash)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(storage_error)?;
        Ok(result.rows_affected() == 1)
    }

    /// Records one password re-entry attempt and returns its id, or None when
    /// the user has used up the 15-minute allowance. The caller checks the
    /// password, then calls `issue_proof` on success.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_password_attempt(
        &self,
        id: Uuid,
        user_id: Uuid,
        session_id: Uuid,
        scope: &str,
        action: &str,
        destination_hash: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<Option<Uuid>> {
        let mut tx = self.pool.begin().await.map_err(storage_error)?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(format!("deletion-otp-user:{user_id}"))
            .execute(&mut *tx)
            .await
            .map_err(storage_error)?;
        let (used,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM account_deletion_otp_challenges \
                 WHERE user_id=$1 AND channel='password' AND created_at > NOW()-INTERVAL '15 minutes'",
        )
        .bind(user_id).fetch_one(&mut *tx).await.map_err(storage_error)?;
        if used >= MAX_PASSWORD_ATTEMPTS {
            tx.commit().await.map_err(storage_error)?;
            return Ok(None);
        }
        sqlx::query(
            "INSERT INTO account_deletion_otp_challenges \
                 (id,user_id,session_id,scope,action,channel,phone_hash,idempotency_key_hash,delivery_state,attempt_count,expires_at) \
                 VALUES ($1,$2,$3,$4,$5,'password',$6,$7,'sent',1,$8)",
        )
        .bind(id).bind(user_id).bind(session_id).bind(scope).bind(action)
        .bind(destination_hash).bind(format!("password:{id}")).bind(expires_at)
        .execute(&mut *tx).await.map_err(storage_error)?;
        tx.commit().await.map_err(storage_error)?;
        Ok(Some(id))
    }

    /// Drop contact and provider metadata after the idempotency/rate window.
    pub async fn cleanup_expired_otp_challenges(&self) -> Result<usize> {
        let result = sqlx::query(
            "DELETE FROM account_deletion_otp_challenges \
                 WHERE created_at < NOW() - INTERVAL '15 minutes' \
                   AND (proof_expires_at IS NULL OR proof_expires_at <= NOW())",
        )
        .execute(&self.pool)
        .await
        .map_err(storage_error)?;
        Ok(result.rows_affected() as usize)
    }

    pub async fn consume_proof(
        &self,
        proof_hash: &str,
        user_id: Uuid,
        session_id: Uuid,
        scope: &str,
        action: &str,
    ) -> Result<bool> {
        let result = sqlx::query(&format!(
            "UPDATE account_deletion_otp_challenges AS proof SET proof_used_at=NOW() \
                 FROM sessions AS session JOIN users AS account ON account.id=session.user_id \
                 WHERE proof.proof_hash=$1 AND proof.user_id=$2 AND proof.session_id=$3 \
                 AND proof.scope=$4 AND proof.action=$5 AND proof.verified_at IS NOT NULL \
                 AND proof.proof_used_at IS NULL AND proof.proof_expires_at > NOW() \
                 AND session.id=proof.session_id AND session.user_id=proof.user_id \
                 AND session.is_revoked=FALSE AND session.expires_at > NOW() \
                 AND account.status='active' AND {}",
            contact_still_bound("proof", "account")
        ))
        .bind(proof_hash)
        .bind(user_id)
        .bind(session_id)
        .bind(scope)
        .bind(action)
        .execute(&self.pool)
        .await
        .map_err(storage_error)?;
        Ok(result.rows_affected() == 1)
    }
}

#[derive(sqlx::FromRow)]
struct DeletionOtpChallengeRow {
    id: Uuid,
    user_id: Uuid,
    session_id: Uuid,
    scope: String,
    action: String,
    channel: String,
    phone_e164: Option<String>,
    email: Option<String>,
    code_hash: Option<String>,
    provider_request_id: Option<String>,
    expires_at: DateTime<Utc>,
    delivery_state: String,
}

impl From<DeletionOtpChallengeRow> for DeletionOtpChallenge {
    fn from(row: DeletionOtpChallengeRow) -> Self {
        Self {
            id: row.id,
            user_id: row.user_id,
            session_id: row.session_id,
            scope: row.scope,
            action: row.action,
            channel: row.channel,
            phone_e164: row.phone_e164,
            email: row.email,
            code_hash: row.code_hash,
            provider_request_id: row.provider_request_id,
            expires_at: row.expires_at,
            delivery_state: row.delivery_state,
        }
    }
}

fn storage_error(_error: sqlx::Error) -> Error {
    // SQL errors may contain key values or statement data; return only a stable,
    // sanitized storage diagnostic to callers and logs.
    Error::Storage("Account deletion OTP storage failure".to_string())
}
