use lullaby_common::{Error, RecoveryAttempt, RecoveryContact, Result};
use sqlx::PgPool;
use uuid::Uuid;

pub struct RecoveryStore {
    pool: PgPool,
}

#[derive(sqlx::FromRow)]
struct RecoveryContactRow {
    id: Uuid,
    user_id: Uuid,
    contact_user_id: Option<Uuid>,
    contact_phone: String,
    contact_name: String,
    relationship: String,
    is_active: bool,
    created_at: chrono::DateTime<chrono::Utc>,
}

impl From<RecoveryContactRow> for RecoveryContact {
    fn from(r: RecoveryContactRow) -> Self {
        Self {
            id: r.id,
            user_id: r.user_id,
            contact_user_id: r.contact_user_id,
            contact_phone: r.contact_phone,
            contact_name: r.contact_name,
            relationship: r.relationship,
            is_active: r.is_active,
            created_at: r.created_at,
        }
    }
}

#[derive(sqlx::FromRow)]
struct RecoveryAttemptRow {
    id: Uuid,
    user_id: Uuid,
    method: String,
    status: String,
    cooling_until: Option<chrono::DateTime<chrono::Utc>>,
    verification_data: Option<serde_json::Value>,
    reviewed_by: Option<Uuid>,
    review_notes: Option<String>,
    ip_address: Option<String>,
    user_agent: Option<String>,
    created_at: chrono::DateTime<chrono::Utc>,
    resolved_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl From<RecoveryAttemptRow> for RecoveryAttempt {
    fn from(r: RecoveryAttemptRow) -> Self {
        Self {
            id: r.id,
            user_id: r.user_id,
            method: r.method,
            status: r.status,
            cooling_until: r.cooling_until,
            verification_data: r.verification_data,
            reviewed_by: r.reviewed_by,
            review_notes: r.review_notes,
            ip_address: r.ip_address,
            user_agent: r.user_agent,
            created_at: r.created_at,
            resolved_at: r.resolved_at,
        }
    }
}

impl RecoveryStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    // ── Recovery Contacts ──

    /// List active recovery contacts for a user (max 3).
    pub async fn list_contacts(&self, user_id: Uuid) -> Result<Vec<RecoveryContact>> {
        let rows = sqlx::query_as::<_, RecoveryContactRow>(
            "SELECT * FROM recovery_contacts WHERE user_id = $1 AND is_active = TRUE ORDER BY created_at ASC"
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("list recovery contacts: {e}")))?;
        Ok(rows.into_iter().map(RecoveryContact::from).collect())
    }

    /// Add a recovery contact (max 3 per user, enforced in app layer).
    pub async fn add_contact(&self, contact: &RecoveryContact) -> Result<()> {
        sqlx::query(
            "INSERT INTO recovery_contacts (id, user_id, contact_user_id, contact_phone, contact_name, relationship, is_active, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"
        )
        .bind(contact.id)
        .bind(contact.user_id)
        .bind(contact.contact_user_id)
        .bind(&contact.contact_phone)
        .bind(&contact.contact_name)
        .bind(&contact.relationship)
        .bind(contact.is_active)
        .bind(contact.created_at)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("add recovery contact: {e}")))?;
        Ok(())
    }

    /// Remove (deactivate) a recovery contact.
    pub async fn remove_contact(&self, id: Uuid, user_id: Uuid) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE recovery_contacts SET is_active = FALSE WHERE id = $1 AND user_id = $2",
        )
        .bind(id)
        .bind(user_id)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("remove recovery contact: {e}")))?;
        Ok(result.rows_affected() > 0)
    }

    /// Count active recovery contacts for a user.
    pub async fn count_contacts(&self, user_id: Uuid) -> Result<i64> {
        let row: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM recovery_contacts WHERE user_id = $1 AND is_active = TRUE",
        )
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("count recovery contacts: {e}")))?;
        Ok(row.0)
    }

    // ── Recovery Attempts ──

    /// Create a recovery attempt.
    pub async fn create_attempt(&self, attempt: &RecoveryAttempt) -> Result<()> {
        sqlx::query(
            "INSERT INTO recovery_attempts (id, user_id, method, status, cooling_until, verification_data, ip_address, user_agent, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)"
        )
        .bind(attempt.id)
        .bind(attempt.user_id)
        .bind(&attempt.method)
        .bind(&attempt.status)
        .bind(attempt.cooling_until)
        .bind(&attempt.verification_data)
        .bind(&attempt.ip_address)
        .bind(&attempt.user_agent)
        .bind(attempt.created_at)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("create recovery attempt: {e}")))?;
        Ok(())
    }

    /// Get a recovery attempt by ID.
    pub async fn get_attempt(&self, id: Uuid) -> Result<Option<RecoveryAttempt>> {
        let row = sqlx::query_as::<_, RecoveryAttemptRow>(
            "SELECT * FROM recovery_attempts WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("get recovery attempt: {e}")))?;
        Ok(row.map(RecoveryAttempt::from))
    }

    /// Resolve a recovery attempt (approve/deny).
    pub async fn resolve_attempt(
        &self,
        id: Uuid,
        status: &str,
        reviewed_by: Option<Uuid>,
        notes: Option<&str>,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE recovery_attempts SET status = $1, reviewed_by = $2, review_notes = $3, resolved_at = NOW() WHERE id = $4"
        )
        .bind(status)
        .bind(reviewed_by)
        .bind(notes)
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("resolve recovery attempt: {e}")))?;
        Ok(())
    }

    /// List pending recovery attempts for a user.
    pub async fn list_pending_attempts(&self, user_id: Uuid) -> Result<Vec<RecoveryAttempt>> {
        let rows = sqlx::query_as::<_, RecoveryAttemptRow>(
            "SELECT * FROM recovery_attempts WHERE user_id = $1 AND status = 'pending' ORDER BY created_at DESC"
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("list pending attempts: {e}")))?;
        Ok(rows.into_iter().map(RecoveryAttempt::from).collect())
    }

    // ── Recovery ladder (migration 046) ──

    /// Start a ladder attempt for `user_id`; it and its reset token end after `ttl`.
    pub async fn start_ladder(
        &self,
        user_id: Uuid,
        ip_address: Option<&str>,
        user_agent: Option<&str>,
        ttl: chrono::Duration,
    ) -> Result<Uuid> {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO recovery_attempts (id, user_id, method, status, verification_data, \
                 ip_address, user_agent, expires_at) \
             VALUES ($1, $2, 'ladder', 'pending', '{}'::jsonb, $3, $4, NOW() + $5)",
        )
        .bind(id)
        .bind(user_id)
        .bind(ip_address)
        .bind(user_agent)
        .bind(ttl)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("start recovery ladder: {e}")))?;
        Ok(id)
    }

    /// A ladder attempt that is still open: not expired, no reset token issued yet.
    pub async fn open_ladder(&self, id: Uuid) -> Result<Option<LadderAttempt>> {
        sqlx::query_as::<_, LadderAttempt>(
            "SELECT id, user_id, proofs, verification_data FROM recovery_attempts \
             WHERE id = $1 AND method = 'ladder' AND status = 'pending' AND expires_at > NOW()",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("get recovery ladder: {e}")))
    }

    /// Remember the code request sent for `rung`, replacing an earlier one.
    pub async fn set_ladder_code(&self, id: Uuid, rung: &str, request_id: &str) -> Result<()> {
        sqlx::query(
            "UPDATE recovery_attempts \
             SET verification_data = COALESCE(verification_data, '{}'::jsonb) || jsonb_build_object($2::text, $3::text) \
             WHERE id = $1 AND method = 'ladder' AND status = 'pending'",
        )
        .bind(id)
        .bind(rung)
        .bind(request_id)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("store recovery code request: {e}")))?;
        Ok(())
    }

    /// Record `rung` as proven and return every rung proven so far. `None` when the attempt
    /// is no longer open.
    pub async fn add_ladder_proof(&self, id: Uuid, rung: &str) -> Result<Option<Vec<String>>> {
        let row: Option<(Vec<String>,)> = sqlx::query_as(
            "UPDATE recovery_attempts \
             SET proofs = CASE WHEN $2 = ANY(proofs) THEN proofs ELSE array_append(proofs, $2) END, \
                 verification_data = verification_data - $2 \
             WHERE id = $1 AND method = 'ladder' AND status = 'pending' AND expires_at > NOW() \
             RETURNING proofs",
        )
        .bind(id)
        .bind(rung)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("record recovery proof: {e}")))?;
        Ok(row.map(|r| r.0))
    }

    /// Close the proving step and store the hash of the token that sets the new password.
    /// `false` when the attempt was no longer open (a concurrent request closed it).
    pub async fn issue_ladder_reset(&self, id: Uuid, token: &str) -> Result<bool> {
        let done = sqlx::query(
            "UPDATE recovery_attempts \
             SET status = 'approved', resolved_at = NOW(), \
                 reset_token_hash = encode(sha256(convert_to($2, 'UTF8')), 'hex') \
             WHERE id = $1 AND method = 'ladder' AND status = 'pending' AND expires_at > NOW()",
        )
        .bind(id)
        .bind(token)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("issue recovery reset: {e}")))?;
        Ok(done.rows_affected() == 1)
    }

    /// Spend a reset token once: the user it recovers and the rungs proven for it, or `None`
    /// when it is unknown, spent or expired.
    pub async fn consume_ladder_reset(&self, token: &str) -> Result<Option<(Uuid, Vec<String>)>> {
        sqlx::query_as(
            "UPDATE recovery_attempts SET status = 'completed', consumed_at = NOW() \
             WHERE reset_token_hash = encode(sha256(convert_to($1, 'UTF8')), 'hex') \
               AND method = 'ladder' AND status = 'approved' AND consumed_at IS NULL \
               AND expires_at > NOW() \
             RETURNING user_id, proofs",
        )
        .bind(token)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("use recovery reset: {e}")))
    }

    // ── Factor-removal hold (migration 101) ──

    /// Place a hold on removing `user_id`'s second factors until `execute_after`. One active hold
    /// per user: when one exists it is kept (a second recovery does not push the date out) and
    /// returned with `created = false`.
    pub async fn place_factor_hold(
        &self,
        user_id: Uuid,
        execute_after: chrono::DateTime<chrono::Utc>,
    ) -> Result<FactorHold> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("place factor hold: {e}"));
        let inserted: Option<FactorHold> = sqlx::query_as(
            "INSERT INTO recovery_factor_holds (id, user_id, execute_after) VALUES ($1, $2, $3) \
             ON CONFLICT (user_id) WHERE cancelled_at IS NULL AND executed_at IS NULL DO NOTHING \
             RETURNING id, user_id, created_at, execute_after, TRUE AS created",
        )
        .bind(Uuid::new_v4())
        .bind(user_id)
        .bind(execute_after)
        .fetch_optional(&self.pool)
        .await
        .map_err(ctx)?;
        if let Some(hold) = inserted {
            return Ok(hold);
        }
        sqlx::query_as(
            "SELECT id, user_id, created_at, execute_after, FALSE AS created \
             FROM recovery_factor_holds \
             WHERE user_id = $1 AND cancelled_at IS NULL AND executed_at IS NULL",
        )
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(ctx)
    }

    /// The active hold of `user_id`, if any.
    pub async fn active_factor_hold(&self, user_id: Uuid) -> Result<Option<FactorHold>> {
        sqlx::query_as(
            "SELECT id, user_id, created_at, execute_after, FALSE AS created \
             FROM recovery_factor_holds \
             WHERE user_id = $1 AND cancelled_at IS NULL AND executed_at IS NULL",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("read factor hold: {e}")))
    }

    /// Holds whose time has come at `now`; with `only_user`, that account's alone (the worker
    /// passes `None`).
    pub async fn due_factor_holds(
        &self,
        now: chrono::DateTime<chrono::Utc>,
        limit: i64,
        only_user: Option<Uuid>,
    ) -> Result<Vec<FactorHold>> {
        sqlx::query_as(
            "SELECT id, user_id, created_at, execute_after, FALSE AS created \
             FROM recovery_factor_holds \
             WHERE cancelled_at IS NULL AND executed_at IS NULL AND execute_after <= $1 \
               AND ($3::uuid IS NULL OR user_id = $3) \
             ORDER BY execute_after ASC LIMIT $2",
        )
        .bind(now)
        .bind(limit)
        .bind(only_user)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("list due factor holds: {e}")))
    }

    /// Store the hash of a "this was not me" token for `user_id`, good for `ttl`.
    pub async fn issue_cancel_token(
        &self,
        user_id: Uuid,
        token: &str,
        ttl: chrono::Duration,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO recovery_cancel_tokens (token_hash, user_id, expires_at) \
             VALUES (encode(sha256(convert_to($2, 'UTF8')), 'hex'), $1, NOW() + $3)",
        )
        .bind(user_id)
        .bind(token)
        .bind(ttl)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("issue recovery cancel token: {e}")))?;
        Ok(())
    }

    /// Cancel a user's recovery by one of its tokens: the user it was for, or `None` when the
    /// token is unknown or expired. See [`Self::cancel_recovery`].
    pub async fn cancel_recovery_by_token(&self, token: &str) -> Result<Option<RecoveryCancelled>> {
        let user: Option<(Uuid,)> = sqlx::query_as(
            "SELECT user_id FROM recovery_cancel_tokens \
             WHERE token_hash = encode(sha256(convert_to($1, 'UTF8')), 'hex') \
               AND expires_at > NOW()",
        )
        .bind(token)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("read recovery cancel token: {e}")))?;
        let Some((user_id,)) = user else {
            return Ok(None);
        };
        let done = self.cancel_recovery(user_id, "cancel_link").await?;
        Ok(Some(done))
    }

    /// Cancel everything a recovery has open for `user_id`: the active hold, the attempts that
    /// have not completed (no further rung, no unspent reset token) and the cancel tokens.
    /// Cheap when nothing is open: it runs on every authenticator code and passkey sign-in.
    pub async fn cancel_recovery(&self, user_id: Uuid, reason: &str) -> Result<RecoveryCancelled> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("cancel recovery: {e}"));
        let open: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM recovery_factor_holds \
                            WHERE user_id = $1 AND cancelled_at IS NULL AND executed_at IS NULL) \
                 OR EXISTS (SELECT 1 FROM recovery_cancel_tokens WHERE user_id = $1)",
        )
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(ctx)?;
        if !open {
            return Ok(RecoveryCancelled {
                user_id,
                holds: 0,
                attempts: 0,
            });
        }
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        let holds = sqlx::query(
            "UPDATE recovery_factor_holds SET cancelled_at = NOW(), cancel_reason = $2 \
             WHERE user_id = $1 AND cancelled_at IS NULL AND executed_at IS NULL",
        )
        .bind(user_id)
        .bind(reason)
        .execute(&mut *tx)
        .await
        .map_err(ctx)?
        .rows_affected();
        let attempts = sqlx::query(
            "UPDATE recovery_attempts SET status = 'cancelled', resolved_at = NOW() \
             WHERE user_id = $1 AND method = 'ladder' AND consumed_at IS NULL \
               AND status IN ('pending', 'approved')",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(ctx)?
        .rows_affected();
        sqlx::query("DELETE FROM recovery_cancel_tokens WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(ctx)?;
        tx.commit().await.map_err(ctx)?;
        Ok(RecoveryCancelled {
            user_id,
            holds,
            attempts,
        })
    }

    /// [`Self::cancel_recovery`] for the owner of passkey `passkey_id`, which has just signed in.
    pub async fn cancel_recovery_for_passkey(
        &self,
        passkey_id: Uuid,
        reason: &str,
    ) -> Result<Option<RecoveryCancelled>> {
        let owner: Option<(Uuid,)> = sqlx::query_as("SELECT user_id FROM passkeys WHERE id = $1")
            .bind(passkey_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("read passkey owner: {e}")))?;
        match owner {
            Some((user_id,)) => Ok(Some(self.cancel_recovery(user_id, reason).await?)),
            None => Ok(None),
        }
    }
}

/// An open recovery-ladder attempt.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct LadderAttempt {
    pub id: Uuid,
    pub user_id: Uuid,
    /// Rungs already proven.
    pub proofs: Vec<String>,
    /// Pending code request id per rung.
    pub verification_data: Option<serde_json::Value>,
}

impl LadderAttempt {
    /// The code request id sent for `rung`, if one is pending.
    pub fn code_request(&self, rung: &str) -> Option<&str> {
        self.verification_data.as_ref()?.get(rung)?.as_str()
    }
}

/// A hold on removing an account's second factors (`recovery_factor_holds`).
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct FactorHold {
    pub id: Uuid,
    pub user_id: Uuid,
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// When the factors may be removed.
    pub execute_after: chrono::DateTime<chrono::Utc>,
    /// `place_factor_hold` only: whether this call made the hold (false: one was already active).
    pub created: bool,
}

/// What [`RecoveryStore::cancel_recovery`] closed for `user_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryCancelled {
    pub user_id: Uuid,
    /// Active holds cancelled.
    pub holds: u64,
    /// Open recovery attempts cancelled.
    pub attempts: u64,
}
