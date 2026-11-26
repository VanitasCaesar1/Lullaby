//! Account lockout + known IPs + impersonation log storage

use lullaby_common::{AccountLockout, Error, ImpersonationLog, Result, UserKnownIp};
use sqlx::PgPool;
use uuid::Uuid;

pub struct LockoutStore {
    pool: PgPool,
}

/// What `record_failure` stored.
#[derive(Debug, Clone)]
pub struct RecordedFailure {
    /// The row as it stands after this failure.
    pub lockout: AccountLockout,
    /// True when this failure began a new lockout level (the count is a positive multiple of
    /// the maximum). The caller fires `Identifier.Lockout` on it.
    pub began_lockout: bool,
}

impl LockoutStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    // ── Account Lockout ─────────────────────────────────────────

    pub async fn get(&self, user_id: Uuid) -> Result<Option<AccountLockout>> {
        let row =
            sqlx::query_as::<_, LockoutRow>("SELECT * FROM account_lockouts WHERE user_id = $1")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| Error::Storage(format!("Failed to get lockout: {}", e)))?;
        Ok(row.map(|r| r.into()))
    }

    /// The lockout rows of `user_ids` (an account with no failures on record has none), for the
    /// console's user list: whether each is locked is `AccountLockout::is_locked`.
    pub async fn locked_among(
        &self,
        user_ids: &[Uuid],
    ) -> Result<std::collections::HashMap<Uuid, AccountLockout>> {
        if user_ids.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        let rows = sqlx::query_as::<_, LockoutRow>(
            "SELECT user_id, consecutive_lockouts, last_lockout_at, last_failed_at, \
             total_failed_attempts FROM account_lockouts WHERE user_id = ANY($1)",
        )
        .bind(user_ids)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get lockouts: {}", e)))?;
        Ok(rows
            .into_iter()
            .map(|r| (r.user_id, AccountLockout::from(r)))
            .collect())
    }

    /// Records one failed credential check, in one statement.
    ///
    /// `ON CONFLICT DO UPDATE` row-locks the existing row and every right-hand side reads the old
    /// row, so concurrent failures serialise and the level is computed from the true count. A
    /// failure more than 24 hours after the last one restarts the whole row (count 1, level 0, no
    /// lockout time), so failures spread over months never add up to a lock. `max_attempts` of 0
    /// never locks.
    pub async fn record_failure(
        &self,
        user_id: Uuid,
        max_attempts: u32,
    ) -> Result<RecordedFailure> {
        let max = i32::try_from(max_attempts).unwrap_or(i32::MAX);
        let row = sqlx::query_as::<_, LockoutRow>(RECORD_FAILURE_SQL)
            .bind(user_id)
            .bind(max)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to record failure: {}", e)))?;

        let lockout: AccountLockout = row.into();
        // The returned row is the new one, so a count that is a positive multiple of the
        // maximum means this very failure began a level.
        let began_lockout = max > 0
            && lockout.total_failed_attempts > 0
            && lockout.total_failed_attempts % max == 0;
        Ok(RecordedFailure {
            lockout,
            began_lockout,
        })
    }

    pub async fn reset(&self, user_id: Uuid) -> Result<()> {
        sqlx::query("DELETE FROM account_lockouts WHERE user_id = $1")
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to reset lockout: {}", e)))?;
        Ok(())
    }

    // ── Known IPs ───────────────────────────────────────────────

    pub async fn get_known_ips(&self, user_id: Uuid) -> Result<Vec<UserKnownIp>> {
        let rows = sqlx::query_as::<_, KnownIpRow>(
            "SELECT * FROM user_known_ips WHERE user_id = $1 ORDER BY last_seen DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get known IPs: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.into()).collect())
    }

    /// Record an IP login. Returns true if this is a NEW (previously unseen) IP.
    pub async fn record_ip_login(&self, user_id: Uuid, ip: &str, ua: Option<&str>) -> Result<bool> {
        let result = sqlx::query(
            "INSERT INTO user_known_ips (user_id, ip_address, user_agent) \
             VALUES ($1, $2, $3) \
             ON CONFLICT (user_id, ip_address) DO UPDATE SET \
               last_seen = NOW(), \
               login_count = user_known_ips.login_count + 1, \
               user_agent = COALESCE($3, user_known_ips.user_agent)",
        )
        .bind(user_id)
        .bind(ip)
        .bind(ua)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to record IP: {}", e)))?;

        // rows_affected = 1 for INSERT (new), 1 for UPDATE (existing)
        // We need to check if it was an insert or update
        // Use a separate check: if login_count == 1, it's new
        let count: Option<(i32,)> = sqlx::query_as(
            "SELECT login_count FROM user_known_ips WHERE user_id = $1 AND ip_address = $2",
        )
        .bind(user_id)
        .bind(ip)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to check IP: {}", e)))?;

        let _ = result;
        Ok(count.map(|(c,)| c == 1).unwrap_or(true))
    }

    pub async fn trust_ip(&self, user_id: Uuid, ip: &str) -> Result<()> {
        sqlx::query(
            "UPDATE user_known_ips SET is_trusted = TRUE WHERE user_id = $1 AND ip_address = $2",
        )
        .bind(user_id)
        .bind(ip)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to trust IP: {}", e)))?;
        Ok(())
    }

    // ── Impersonation Sessions ───────────────────────────────────

    pub async fn create_impersonation_session(&self, log: &ImpersonationLog) -> Result<()> {
        sqlx::query(
            "INSERT INTO impersonation_sessions (id, impersonator_id, target_user_id, reason, \
             created_at, expires_at, ip_address, user_agent, access_token_jti) \
             VALUES ($1,$2,$3,$4,$5,$6,$7::inet,$8,$9)",
        )
        .bind(log.id)
        .bind(log.admin_id)
        .bind(log.target_user_id)
        .bind(&log.reason)
        .bind(log.started_at)
        .bind(log.expires_at)
        .bind(log.ip_address.as_deref().unwrap_or("0.0.0.0"))
        .bind(log.user_agent.as_deref().unwrap_or("unknown"))
        .bind(log.access_token_jti)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to create impersonation session: {}", e)))?;
        Ok(())
    }

    pub async fn end_impersonation_session(
        &self,
        session_id: Uuid,
        end_reason: &str,
    ) -> Result<Option<ImpersonationLog>> {
        let row = sqlx::query_as::<_, ImpersonationRow>(
            "UPDATE impersonation_sessions SET ended_at = NOW(), end_reason = $2 \
             WHERE id = $1 AND ended_at IS NULL \
             RETURNING id, impersonator_id, target_user_id, reason, \
             created_at, expires_at, ended_at, end_reason, \
             ip_address::text, user_agent, access_token_jti",
        )
        .bind(session_id)
        .bind(end_reason)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to end impersonation session: {}", e)))?;
        Ok(row.map(|r| r.into()))
    }

    pub async fn get_active_impersonation_sessions(&self) -> Result<Vec<ImpersonationLog>> {
        let rows = sqlx::query_as::<_, ImpersonationRow>(
            "SELECT id, impersonator_id, target_user_id, reason, \
             created_at, expires_at, ended_at, end_reason, \
             ip_address::text, user_agent, access_token_jti \
             FROM impersonation_sessions \
             WHERE ended_at IS NULL AND expires_at > NOW() \
             ORDER BY created_at DESC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get active sessions: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.into()).collect())
    }

    pub async fn get_impersonation_session(
        &self,
        session_id: Uuid,
    ) -> Result<Option<ImpersonationLog>> {
        let row = sqlx::query_as::<_, ImpersonationRow>(
            "SELECT id, impersonator_id, target_user_id, reason, \
             created_at, expires_at, ended_at, end_reason, \
             ip_address::text, user_agent, access_token_jti \
             FROM impersonation_sessions WHERE id = $1",
        )
        .bind(session_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get impersonation session: {}", e)))?;
        Ok(row.map(|r| r.into()))
    }

    /// Legacy: also write to impersonation_logs if that table exists (backward compat)
    pub async fn log_impersonation(&self, log: &ImpersonationLog) -> Result<()> {
        // Write to the new impersonation_sessions table
        self.create_impersonation_session(log).await
    }

    pub async fn get_impersonation_logs(&self, limit: usize) -> Result<Vec<ImpersonationLog>> {
        let rows = sqlx::query_as::<_, ImpersonationRow>(
            "SELECT id, impersonator_id, target_user_id, reason, \
             created_at, expires_at, ended_at, end_reason, \
             ip_address::text, user_agent, access_token_jti \
             FROM impersonation_sessions ORDER BY created_at DESC LIMIT $1",
        )
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get impersonation logs: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.into()).collect())
    }

    /// The latest impersonation sessions with the admin's and the target's current email
    /// (`None` once an account is gone).
    pub async fn get_impersonation_logs_with_emails(
        &self,
        limit: usize,
    ) -> Result<Vec<ImpersonationLogWithEmails>> {
        let rows = sqlx::query_as::<_, ImpersonationEmailRow>(
            "SELECT s.id, s.impersonator_id, s.target_user_id, s.reason, \
             s.created_at, s.expires_at, s.ended_at, s.end_reason, \
             s.ip_address::text AS ip_address, s.user_agent, s.access_token_jti, \
             a.email AS admin_email, t.email AS target_email \
             FROM impersonation_sessions s \
             LEFT JOIN users a ON a.id = s.impersonator_id \
             LEFT JOIN users t ON t.id = s.target_user_id \
             ORDER BY s.created_at DESC, s.id LIMIT $1",
        )
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get impersonation logs: {}", e)))?;
        Ok(rows
            .into_iter()
            .map(|r| ImpersonationLogWithEmails {
                admin_email: r.admin_email,
                target_email: r.target_email,
                log: r.row.into(),
            })
            .collect())
    }

    pub async fn count_recent_impersonations(&self, admin_id: Uuid, hours: i64) -> Result<i64> {
        let row: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM impersonation_sessions \
             WHERE impersonator_id = $1 AND created_at > NOW() - $2::interval",
        )
        .bind(admin_id)
        .bind(format!("{} hours", hours))
        .fetch_one(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to count impersonations: {}", e)))?;
        Ok(row.0)
    }
}

/// `$1` user id, `$2` max attempts. "The new count" is repeated in each column because every
/// right-hand side of `DO UPDATE SET` reads the old row. `NULLIF($2, 0)` makes a maximum of 0
/// never lock (and never divide by zero).
const RECORD_FAILURE_SQL: &str = "\
INSERT INTO account_lockouts (user_id, total_failed_attempts, last_failed_at) \
VALUES ($1, 1, NOW()) \
ON CONFLICT (user_id) DO UPDATE SET \
  total_failed_attempts = CASE WHEN account_lockouts.last_failed_at < NOW() - INTERVAL '24 hours' \
      THEN 1 ELSE account_lockouts.total_failed_attempts + 1 END, \
  consecutive_lockouts = CASE WHEN account_lockouts.last_failed_at < NOW() - INTERVAL '24 hours' \
      THEN 0 ELSE account_lockouts.consecutive_lockouts END \
    + CASE WHEN (CASE WHEN account_lockouts.last_failed_at < NOW() - INTERVAL '24 hours' \
        THEN 1 ELSE account_lockouts.total_failed_attempts + 1 END) % NULLIF($2, 0) = 0 \
      THEN 1 ELSE 0 END, \
  last_lockout_at = CASE WHEN (CASE WHEN account_lockouts.last_failed_at < NOW() - INTERVAL '24 hours' \
        THEN 1 ELSE account_lockouts.total_failed_attempts + 1 END) % NULLIF($2, 0) = 0 \
      THEN NOW() \
    WHEN account_lockouts.last_failed_at < NOW() - INTERVAL '24 hours' THEN NULL \
    ELSE account_lockouts.last_lockout_at END, \
  last_failed_at = NOW() \
RETURNING user_id, consecutive_lockouts, last_lockout_at, last_failed_at, total_failed_attempts";

// ── Row types ───────────────────────────────────────────────────

#[derive(sqlx::FromRow)]
struct LockoutRow {
    user_id: Uuid,
    consecutive_lockouts: i32,
    last_lockout_at: Option<chrono::DateTime<chrono::Utc>>,
    last_failed_at: Option<chrono::DateTime<chrono::Utc>>,
    total_failed_attempts: i32,
}

impl From<LockoutRow> for AccountLockout {
    fn from(r: LockoutRow) -> Self {
        AccountLockout {
            user_id: r.user_id,
            consecutive_lockouts: r.consecutive_lockouts,
            last_lockout_at: r.last_lockout_at,
            last_failed_at: r.last_failed_at,
            total_failed_attempts: r.total_failed_attempts,
        }
    }
}

#[derive(sqlx::FromRow)]
struct KnownIpRow {
    id: Uuid,
    user_id: Uuid,
    ip_address: String,
    first_seen: chrono::DateTime<chrono::Utc>,
    last_seen: chrono::DateTime<chrono::Utc>,
    login_count: i32,
    is_trusted: bool,
    user_agent: Option<String>,
    country: Option<String>,
    city: Option<String>,
}

impl From<KnownIpRow> for UserKnownIp {
    fn from(r: KnownIpRow) -> Self {
        UserKnownIp {
            id: r.id,
            user_id: r.user_id,
            ip_address: r.ip_address,
            first_seen: r.first_seen,
            last_seen: r.last_seen,
            login_count: r.login_count,
            is_trusted: r.is_trusted,
            user_agent: r.user_agent,
            country: r.country,
            city: r.city,
        }
    }
}

/// An impersonation session with both parties' emails.
#[derive(Debug, Clone)]
pub struct ImpersonationLogWithEmails {
    pub log: ImpersonationLog,
    pub admin_email: Option<String>,
    pub target_email: Option<String>,
}

#[derive(sqlx::FromRow)]
struct ImpersonationEmailRow {
    #[sqlx(flatten)]
    row: ImpersonationRow,
    admin_email: Option<String>,
    target_email: Option<String>,
}

#[derive(sqlx::FromRow)]
struct ImpersonationRow {
    id: Uuid,
    impersonator_id: Uuid,
    target_user_id: Uuid,
    reason: Option<String>,
    created_at: chrono::DateTime<chrono::Utc>,
    expires_at: chrono::DateTime<chrono::Utc>,
    ended_at: Option<chrono::DateTime<chrono::Utc>>,
    end_reason: Option<String>,
    ip_address: Option<String>,
    user_agent: Option<String>,
    access_token_jti: Option<Uuid>,
}

impl From<ImpersonationRow> for ImpersonationLog {
    fn from(r: ImpersonationRow) -> Self {
        ImpersonationLog {
            id: r.id,
            admin_id: r.impersonator_id,
            target_user_id: r.target_user_id,
            reason: r.reason,
            started_at: r.created_at,
            expires_at: r.expires_at,
            ip_address: r.ip_address,
            user_agent: r.user_agent,
            ended_at: r.ended_at,
            end_reason: r.end_reason,
            access_token_jti: r.access_token_jti,
        }
    }
}
