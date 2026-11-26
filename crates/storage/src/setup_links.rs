//! Setup links and their portal sessions (enterprise SSO phase D, D3; migration 084).
//!
//! A setup link is a bearer credential to one organization's SSO configuration, held by an
//! outside person. This store keeps only what must outlive a request: the SHA-256 of the token
//! (never the token), the contact's address (scrubbed by retention), the intents, the expiry and
//! revocation, and the counters of the progressive lock. A portal session is its own row with
//! the SHA-256 of a 256-bit cookie secret.
//!
//! `issue_in` and `revoke_in` take the caller's connection so the handler can spend the owner's
//! step-up proof on the same transaction: a refused or conflicting change leaves the proof unspent.

use chrono::{DateTime, Utc};
use lullaby_common::Error;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

/// Portal sessions one link may hold; the oldest is deleted when a fourth is made.
pub const MAX_SESSIONS_PER_LINK: i64 = 3;
/// A session ends after this long without a request.
pub const SESSION_IDLE_SECS: i64 = 30 * 60;
/// A session ends this long after it began, whatever it does.
pub const SESSION_ABSOLUTE_SECS: i64 = 8 * 3600;
/// Domains one link may add in its lifetime, whether or not it deletes them again.
pub const DOMAINS_PER_LINK: i32 = 10;
/// Wrong codes before a link locks.
pub const WRONG_CODES_PER_LOCK: i32 = 10;

const LINK_COLUMNS: &str = "id, organization_id, contact_email, contact_scrubbed_at, intents, \
     issued_by, issued_by_power, created_at, expires_at, revoked_at, revoked_by, revoked_reason, \
     failed_codes, lock_count, locked_until, last_verified_at, completed_at";

const SESSION_COLUMNS: &str = "id, link_id, created_at, last_used_at, expires_at, fresh_until";

/// One `setup_links` row. The token hash is deliberately not here.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct SetupLink {
    pub id: Uuid,
    pub organization_id: Uuid,
    /// `None` once the retention scrub has run.
    pub contact_email: Option<String>,
    pub contact_scrubbed_at: Option<DateTime<Utc>>,
    pub intents: Vec<String>,
    pub issued_by: Uuid,
    /// `owner` or `platform_admin`.
    pub issued_by_power: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoked_by: Option<Uuid>,
    /// `revoked`, `replaced`, `completed` or `expired`.
    pub revoked_reason: Option<String>,
    pub failed_codes: i32,
    pub lock_count: i32,
    pub locked_until: Option<DateTime<Utc>>,
    pub last_verified_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
}

impl SetupLink {
    /// Usable now: not revoked and not past its expiry.
    pub fn is_live(&self, now: DateTime<Utc>) -> bool {
        self.revoked_at.is_none() && self.expires_at > now
    }

    /// Locked against new sign-ins now.
    pub fn is_locked(&self, now: DateTime<Utc>) -> bool {
        self.locked_until.is_some_and(|until| until > now)
    }

    pub fn has_intent(&self, intent: &str) -> bool {
        self.intents.iter().any(|i| i == intent)
    }
}

/// One `setup_link_sessions` row. The secret hash is deliberately not here.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct SetupLinkSession {
    pub id: Uuid,
    pub link_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub last_used_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    /// Set by a verified fresh code; the portal treats the session as fresh until then.
    pub fresh_until: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuedByPower {
    Owner,
    PlatformAdmin,
}

impl IssuedByPower {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::PlatformAdmin => "platform_admin",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeReason {
    Revoked,
    Replaced,
    Completed,
    Expired,
}

impl RevokeReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Revoked => "revoked",
            Self::Replaced => "replaced",
            Self::Completed => "completed",
            Self::Expired => "expired",
        }
    }
}

/// What `issue_in` stores. `days` becomes `expires_at` in SQL (`NOW() + days`).
#[derive(Debug, Clone)]
pub struct NewSetupLink<'a> {
    pub organization_id: Uuid,
    /// SHA-256 hex of the token.
    pub token_hash: &'a str,
    /// Lower case and already cleaned by the caller.
    pub contact_email: &'a str,
    /// Sorted and de-duplicated by the caller (a `CHECK` cannot hold a subquery).
    pub intents: Vec<String>,
    pub issued_by: Uuid,
    pub power: IssuedByPower,
    pub days: i32,
}

#[derive(Debug, thiserror::Error)]
pub enum IssueError {
    /// Another issue for the organization committed first (the active-link index).
    #[error("another setup link was issued for the organization at the same time")]
    Conflict,
    #[error("no such organization")]
    OrganizationNotFound,
    #[error(transparent)]
    Storage(#[from] Error),
}

/// A lock that a wrong code started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrongCode {
    /// When the lock ends.
    pub locked_until: Option<DateTime<Utc>>,
    /// True for the one call that crossed the threshold (it alerts, exactly once).
    pub started_lock: bool,
}

fn storage_err(what: &'static str) -> impl FnOnce(sqlx::Error) -> Error {
    move |e| Error::Storage(format!("Failed to {what}: {e}"))
}

pub struct SetupLinkStore {
    pool: PgPool,
}

impl SetupLinkStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Issue a link on the caller's transaction: revoke the organization's previous link (reason
    /// `replaced`, even one already expired), set `enterprise_started_at` if unset (so a domain the
    /// contact verifies is approval-class, and anchoring is measured from now), and insert.
    /// `expires_at` is computed in SQL, in the statement that defaults `created_at`.
    pub async fn issue_in(
        &self,
        conn: &mut PgConnection,
        new: &NewSetupLink<'_>,
    ) -> Result<SetupLink, IssueError> {
        let started = sqlx::query(
            "UPDATE organizations SET enterprise_started_at = COALESCE(enterprise_started_at, NOW()) \
              WHERE id = $1",
        )
        .bind(new.organization_id)
        .execute(&mut *conn)
        .await
        .map_err(storage_err("start the enterprise clock"))?;
        if started.rows_affected() == 0 {
            return Err(IssueError::OrganizationNotFound);
        }
        sqlx::query(
            "DELETE FROM setup_link_sessions WHERE link_id IN \
               (SELECT id FROM setup_links WHERE organization_id = $1 AND revoked_at IS NULL)",
        )
        .bind(new.organization_id)
        .execute(&mut *conn)
        .await
        .map_err(storage_err("end the previous link's sessions"))?;
        sqlx::query(
            "UPDATE setup_links SET revoked_at = NOW(), revoked_by = $2, revoked_reason = 'replaced' \
              WHERE organization_id = $1 AND revoked_at IS NULL",
        )
        .bind(new.organization_id)
        .bind(new.issued_by)
        .execute(&mut *conn)
        .await
        .map_err(storage_err("replace the previous setup link"))?;
        let inserted = sqlx::query_as::<_, SetupLink>(&format!(
            "INSERT INTO setup_links \
                 (organization_id, token_hash, contact_email, intents, issued_by, issued_by_power, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, NOW() + make_interval(days => $7)) \
             RETURNING {LINK_COLUMNS}"
        ))
        .bind(new.organization_id)
        .bind(new.token_hash)
        .bind(new.contact_email)
        .bind(&new.intents)
        .bind(new.issued_by)
        .bind(new.power.as_str())
        .bind(new.days)
        .fetch_one(&mut *conn)
        .await;
        match inserted {
            Ok(link) => Ok(link),
            Err(sqlx::Error::Database(db)) if db.constraint() == Some("uq_setup_links_active") => {
                Err(IssueError::Conflict)
            }
            Err(e) => Err(IssueError::Storage(Error::Storage(format!(
                "Failed to issue the setup link: {e}"
            )))),
        }
    }

    /// Revoke the organization's active link on the caller's transaction. `None` when there is none.
    pub async fn revoke_in(
        &self,
        conn: &mut PgConnection,
        organization_id: Uuid,
        revoked_by: Option<Uuid>,
        reason: RevokeReason,
    ) -> Result<Option<SetupLink>, Error> {
        let link = sqlx::query_as::<_, SetupLink>(&format!(
            "UPDATE setup_links SET revoked_at = NOW(), revoked_by = $2, revoked_reason = $3 \
              WHERE organization_id = $1 AND revoked_at IS NULL \
          RETURNING {LINK_COLUMNS}"
        ))
        .bind(organization_id)
        .bind(revoked_by)
        .bind(reason.as_str())
        .fetch_optional(&mut *conn)
        .await
        .map_err(storage_err("revoke the setup link"))?;
        if let Some(link) = &link {
            sqlx::query("DELETE FROM setup_link_sessions WHERE link_id = $1")
                .bind(link.id)
                .execute(&mut *conn)
                .await
                .map_err(storage_err("end the setup link's sessions"))?;
        }
        Ok(link)
    }

    /// The contact finished: revoke the link as `completed`, stamp `completed_at` and end its
    /// sessions, in one transaction. `None` when the link is no longer active.
    pub async fn complete(&self, link_id: Uuid) -> Result<Option<SetupLink>, Error> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(storage_err("begin completing the setup link"))?;
        let link = sqlx::query_as::<_, SetupLink>(&format!(
            "UPDATE setup_links SET revoked_at = NOW(), revoked_reason = 'completed', \
                    completed_at = NOW() \
              WHERE id = $1 AND revoked_at IS NULL AND expires_at > NOW() \
          RETURNING {LINK_COLUMNS}"
        ))
        .bind(link_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage_err("complete the setup link"))?;
        if link.is_some() {
            sqlx::query("DELETE FROM setup_link_sessions WHERE link_id = $1")
                .bind(link_id)
                .execute(&mut *tx)
                .await
                .map_err(storage_err("end the setup link's sessions"))?;
        }
        tx.commit()
            .await
            .map_err(storage_err("commit completing the setup link"))?;
        Ok(link)
    }

    /// Revoke every link past its expiry that nobody revoked (reason `expired`) and end their
    /// sessions, so the one-active-link index frees the organizations. Returns the links; one
    /// statement, so two replicas running it at once expire each link once.
    pub async fn expire_due(&self) -> Result<Vec<SetupLink>, Error> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(storage_err("begin expiring setup links"))?;
        let links = sqlx::query_as::<_, SetupLink>(&format!(
            "UPDATE setup_links SET revoked_at = NOW(), revoked_reason = 'expired' \
              WHERE revoked_at IS NULL AND expires_at <= NOW() \
          RETURNING {LINK_COLUMNS}"
        ))
        .fetch_all(&mut *tx)
        .await
        .map_err(storage_err("expire setup links"))?;
        if !links.is_empty() {
            let ids: Vec<Uuid> = links.iter().map(|l| l.id).collect();
            sqlx::query("DELETE FROM setup_link_sessions WHERE link_id = ANY($1)")
                .bind(&ids)
                .execute(&mut *tx)
                .await
                .map_err(storage_err("end the expired links' sessions"))?;
        }
        tx.commit()
            .await
            .map_err(storage_err("commit expiring setup links"))?;
        Ok(links)
    }

    /// Scrub `email` (any case) from every row that holds it, on request (a rights request by a
    /// contact who has no account). Returns how many rows held it.
    pub async fn scrub_contact(&self, email: &str) -> Result<u64, Error> {
        let r = sqlx::query(
            "UPDATE setup_links SET contact_email = NULL, contact_scrubbed_at = NOW() \
              WHERE lower(contact_email) = lower($1)",
        )
        .bind(email.trim())
        .execute(&self.pool)
        .await
        .map_err(storage_err("scrub a setup link contact"))?;
        Ok(r.rows_affected())
    }

    /// The organization's link with no `revoked_at` (it may be past its expiry).
    pub async fn active_for_org(&self, organization_id: Uuid) -> Result<Option<SetupLink>, Error> {
        sqlx::query_as::<_, SetupLink>(&format!(
            "SELECT {LINK_COLUMNS} FROM setup_links \
              WHERE organization_id = $1 AND revoked_at IS NULL"
        ))
        .bind(organization_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_err("read the setup link"))
    }

    pub async fn get(&self, id: Uuid) -> Result<Option<SetupLink>, Error> {
        sqlx::query_as::<_, SetupLink>(&format!(
            "SELECT {LINK_COLUMNS} FROM setup_links WHERE id = $1"
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_err("read the setup link"))
    }

    /// The link whose token hashes to `token_hash`, in any state.
    pub async fn find_by_hash(&self, token_hash: &str) -> Result<Option<SetupLink>, Error> {
        sqlx::query_as::<_, SetupLink>(&format!(
            "SELECT {LINK_COLUMNS} FROM setup_links WHERE token_hash = $1"
        ))
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_err("find the setup link"))
    }

    /// Count a guess **before** it is checked, in one statement, so guesses that are in flight
    /// when a lock lands cannot all be checked: only the first [`WRONG_CODES_PER_LOCK`] are
    /// admitted per window, whatever their answers turn out to be. `false`: the link is locked
    /// (or gone) or has used its guesses, and nothing was counted. An admitted guess that was
    /// not a wrong code (the code was already spent, or the cache failed) is given back with
    /// [`Self::refund_guess`]; a right one resets the count in [`Self::record_success`].
    pub async fn count_guess(&self, link_id: Uuid) -> Result<bool, Error> {
        let counted: Option<i32> = sqlx::query_scalar(
            "UPDATE setup_links SET failed_codes = failed_codes + 1 \
              WHERE id = $1 AND failed_codes < $2 \
                AND (locked_until IS NULL OR locked_until <= NOW()) \
          RETURNING failed_codes",
        )
        .bind(link_id)
        .bind(WRONG_CODES_PER_LOCK)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_err("count a setup code guess"))?;
        Ok(counted.is_some())
    }

    /// Give back a guess that [`Self::count_guess`] admitted and that turned out to be nothing to
    /// count (never below zero).
    pub async fn refund_guess(&self, link_id: Uuid) -> Result<(), Error> {
        sqlx::query(
            "UPDATE setup_links SET failed_codes = GREATEST(failed_codes - 1, 0) WHERE id = $1",
        )
        .bind(link_id)
        .execute(&self.pool)
        .await
        .map_err(storage_err("give back a setup code guess"))?;
        Ok(())
    }

    /// A counted guess was wrong: lock the link once the counted guesses have used the cap. The
    /// counter restarts and the lock lasts 1 hour (the first lock), 6 hours (the second) or 24
    /// hours (from the third), by `lock_count` before the increment. `Some` for the one call that
    /// started the lock (it alerts, exactly once); `None` when no lock was started by this call.
    pub async fn lock_if_spent(&self, link_id: Uuid) -> Result<Option<WrongCode>, Error> {
        let locked: Option<Option<DateTime<Utc>>> = sqlx::query_scalar(
            "UPDATE setup_links SET failed_codes = 0, lock_count = lock_count + 1, \
                 locked_until = NOW() + \
                     (CASE lock_count WHEN 0 THEN INTERVAL '1 hour' \
                                      WHEN 1 THEN INTERVAL '6 hours' \
                                      ELSE INTERVAL '24 hours' END) \
              WHERE id = $1 AND failed_codes >= $2 \
                AND (locked_until IS NULL OR locked_until <= NOW()) \
          RETURNING locked_until",
        )
        .bind(link_id)
        .bind(WRONG_CODES_PER_LOCK)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_err("lock a setup link"))?;
        Ok(locked.map(|locked_until| WrongCode {
            locked_until,
            started_lock: true,
        }))
    }

    /// A correct code: reset the counters and note the time.
    pub async fn record_success(&self, link_id: Uuid) -> Result<(), Error> {
        sqlx::query(
            "UPDATE setup_links SET failed_codes = 0, lock_count = 0, last_verified_at = NOW() \
              WHERE id = $1",
        )
        .bind(link_id)
        .execute(&self.pool)
        .await
        .map_err(storage_err("record a verified setup code"))?;
        Ok(())
    }

    /// Start a portal session for the link, keeping at most [`MAX_SESSIONS_PER_LINK`] (the oldest
    /// others are deleted).
    pub async fn create_session(
        &self,
        link_id: Uuid,
        secret_hash: &str,
    ) -> Result<SetupLinkSession, Error> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(storage_err("begin the portal session"))?;
        // Lock the link row so two simultaneous verifies evict consistently.
        sqlx::query("SELECT id FROM setup_links WHERE id = $1 FOR UPDATE")
            .bind(link_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(storage_err("lock the setup link"))?;
        let session = sqlx::query_as::<_, SetupLinkSession>(&format!(
            "INSERT INTO setup_link_sessions (link_id, secret_hash, expires_at) \
             VALUES ($1, $2, NOW() + make_interval(secs => $3)) \
             RETURNING {SESSION_COLUMNS}"
        ))
        .bind(link_id)
        .bind(secret_hash)
        .bind(SESSION_ABSOLUTE_SECS as f64)
        .fetch_one(&mut *tx)
        .await
        .map_err(storage_err("create the portal session"))?;
        sqlx::query(
            "DELETE FROM setup_link_sessions WHERE link_id = $1 AND id NOT IN \
               (SELECT id FROM setup_link_sessions WHERE link_id = $1 \
                 ORDER BY created_at DESC, id DESC LIMIT $2)",
        )
        .bind(link_id)
        .bind(MAX_SESSIONS_PER_LINK)
        .execute(&mut *tx)
        .await
        .map_err(storage_err("evict the oldest portal session"))?;
        tx.commit()
            .await
            .map_err(storage_err("commit the portal session"))?;
        Ok(session)
    }

    /// The session with this secret hash, if it is inside its idle and absolute limits, with its
    /// link as it stands now (the caller decides what a revoked or expired link means).
    pub async fn find_session(
        &self,
        secret_hash: &str,
    ) -> Result<Option<(SetupLinkSession, SetupLink)>, Error> {
        let session = sqlx::query_as::<_, SetupLinkSession>(&format!(
            "SELECT {SESSION_COLUMNS} FROM setup_link_sessions \
              WHERE secret_hash = $1 AND expires_at > NOW() \
                AND last_used_at > NOW() - make_interval(secs => $2)"
        ))
        .bind(secret_hash)
        .bind(SESSION_IDLE_SECS as f64)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_err("read the portal session"))?;
        let Some(session) = session else {
            return Ok(None);
        };
        Ok(self.get(session.link_id).await?.map(|link| (session, link)))
    }

    pub async fn touch_session(&self, session_id: Uuid) -> Result<(), Error> {
        sqlx::query("UPDATE setup_link_sessions SET last_used_at = NOW() WHERE id = $1")
            .bind(session_id)
            .execute(&self.pool)
            .await
            .map_err(storage_err("touch the portal session"))?;
        Ok(())
    }

    /// Mark the session fresh for `secs` seconds (a verified fresh code); returns the deadline.
    pub async fn set_fresh(
        &self,
        session_id: Uuid,
        secs: i64,
    ) -> Result<Option<DateTime<Utc>>, Error> {
        sqlx::query_scalar(
            "UPDATE setup_link_sessions SET fresh_until = NOW() + make_interval(secs => $2) \
              WHERE id = $1 RETURNING fresh_until",
        )
        .bind(session_id)
        .bind(secs as f64)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage_err("mark the portal session fresh"))
    }

    pub async fn delete_session(&self, session_id: Uuid) -> Result<(), Error> {
        sqlx::query("DELETE FROM setup_link_sessions WHERE id = $1")
            .bind(session_id)
            .execute(&self.pool)
            .await
            .map_err(storage_err("end the portal session"))?;
        Ok(())
    }
}
