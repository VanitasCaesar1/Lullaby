//! Erasure of inactive accounts with notice and proof (migration 034,
//! docs/compliance/obligations.md section 1 "Retention and erasure", DPDP Rules 2025 Rule 8).
//!
//! Life of a job:
//!
//! 1. The retention worker finds active accounts whose last activity is older than the
//!    `inactive_accounts` retention class (`inactive_candidates`) and, for each one with a
//!    verified email, `create_job`: a row in `erasure_jobs` scheduled [`NOTICE_HOURS`] out, and
//!    `users.erasure_pending = TRUE`.
//! 2. The worker emails the notice and calls `mark_notified`. A job that was never notified is
//!    never executed (`due_jobs` and `execute` both require `notified_at`).
//! 3. Any sign-in, or any authenticated request by the person (`cancel_pending_erasure`, run by
//!    the auth middleware only while `erasure_pending` is set), cancels the job. `execute`
//!    re-checks under row locks that the account has not been used since the job was created.
//! 4. When the job is due (`scheduled_for` reached and [`NOTICE_HOURS`] since `notified_at`),
//!    `execute` deletes the person's rows, turns the `users` row into a tombstone (status
//!    `deleted`, every personal column cleared, so a stale token or restored backup cannot
//!    resurrect the account) and stores a proof in `erasure_jobs.proof`:
//!    `{user_id, executed_at, tables: {name: rows_deleted}, tombstone_id, hash}`, where `hash`
//!    is the hex SHA-256 of the canonical JSON of the proof without `hash` (sorted keys, no
//!    whitespace). The caller writes the `User.Deleted` audit event.
//!
//! Erasure on request (migration 037, docs/INTERNAL_ERASURE.md): the person (or staff) asked,
//! through backendgo and the machine client `treato-backend`. `erase_on_request` creates a job
//! with `reason` `user_request` or `admin` and a caller-chosen `idempotency_key`, and runs it
//! through the same `run_job` as step 4, in one transaction, with no notice and no activity
//! check. The same key, or an already erased user, returns the stored proof. The proof is the
//! same, whichever way the job was made.
//!
//! Besides the rows of [`ERASED_TABLES`], `execute` cleans five places that are not keyed by
//! `user_id` alone, and counts each in the proof under its table name
//! ([`ERASURE_EXTRA_TABLES`]):
//!
//! - `health_otp_challenges`: the Health sign-in challenges that ended in one of the person's
//!   authorization codes (they hold the phone or email the code went to) are deleted. Done
//!   before the codes are, since the codes are the only link. The backend's old purge worker
//!   did this too; the first version of this store did not.
//! - `account_merges`: `donor_snapshot` (a whole `users` row) is set to NULL for every merge
//!   the person took part in, as donor or survivor; the merge row stays as the audit trail.
//! - `one_time_tokens`: the magic-link tokens issued to the person's email are deleted.
//! - `rights_requests`: `details` (free text the person wrote) becomes `{}`; the request row
//!   stays as evidence of the SLA.
//! - `scim_users` (enterprise SSO phase E): the person's directory rows, and rows that carry
//!   their address without holding the account, are soft-deleted and emptied (`user_name`
//!   becomes `erased-<id>`; the address, names, external id, document and account reference go);
//!   they leave their groups.
//! - `consents`: `evidence` (hashed request metadata) becomes `{}`; the consent row stays as
//!   evidence of what was agreed and when. The column is NOT NULL and read as a JSON value, so
//!   "emptied" is `{}`, as in `rights_requests.details`.
//!
//! The counts are rows changed or deleted, so a second look finds nothing left to count.
//!
//! Kept on purpose: `audit_logs`, `login_attempts` (Rule 8(3): logs for at least one year; the
//! retention worker prunes them on their own schedule), the `consents` and `rights_requests`
//! rows themselves (evidence), and the references other tables hold to the tombstone id.
//! Tombstones are removed `deleted_account_tombstone` days after the job ran
//! (`purge_tombstones`); a tombstone an `account_merges` row still references is kept (foreign
//! key) and counted as blocked.

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde::Serialize;
use serde_json::{json, Value};
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use treato_common::{Error, Result};
use uuid::Uuid;

/// Hours between the notice and the erasure (Rule 8).
pub const NOTICE_HOURS: i64 = 48;

/// Tables holding a person's rows, with the column that names the person. Order matters:
/// `credential_changes` references `user_credentials`. Deleted by `execute`, counted in the
/// proof. Not listed: the five tables of [`ERASURE_EXTRA_TABLES`] (cleaned, not deleted), and
/// kept on purpose (see the module docs) `audit_logs`, `login_attempts`, `impersonation_*`,
/// `identity_redirects`.
pub const ERASED_TABLES: &[(&str, &str)] = &[
    ("credential_changes", "user_id"),
    ("recovery_attempts", "user_id"),
    ("recovery_contacts", "user_id"),
    ("user_credentials", "user_id"),
    ("sessions", "user_id"),
    ("tokens", "user_id"),
    ("authorization_codes", "user_id"),
    ("device_codes", "user_id"),
    ("email_verifications", "user_id"),
    ("password_resets", "user_id"),
    ("account_lockouts", "user_id"),
    ("user_known_ips", "user_id"),
    ("user_global_roles", "user_id"),
    ("user_consents", "user_id"),
    ("social_accounts", "user_id"),
    ("sso_links", "user_id"),
    ("sso_link_pending", "user_id"),
    ("sso_idp_sessions", "user_id"),
    ("passkeys", "user_id"),
    ("group_members", "user_id"),
    ("organization_member_roles", "user_id"),
    // Custom roles (migration 095): the holder rows; the roles are the organization's, not the
    // person's, and stay.
    ("organization_member_custom_roles", "user_id"),
    ("organization_members", "user_id"),
    ("health_refresh_tokens", "user_id"),
    ("health_security_transactions", "user_id"),
    ("health_step_up_proofs", "user_id"),
    ("health_idempotency", "user_id"),
    ("account_deletion_otp_challenges", "user_id"),
    // Claim tickets of a placeholder (migration 110): bound to its number.
    ("identity_claim_tickets", "user_id"),
    ("user_metadata", "user_id"),
    ("user_suspensions", "user_id"),
    ("user_invitations", "user_id"),
];

/// Tables `execute` cleans without deleting the person's row (see the module docs); each is a
/// key of `proof.tables`.
pub const ERASURE_EXTRA_TABLES: &[&str] = &[
    "health_otp_challenges",
    "account_merges",
    "one_time_tokens",
    "rights_requests",
    "consents",
    "scim_users",
];

// ---------------------------------------------------------------------------------------------
// Pure rules (take the clock as an argument so tests can fake it)
// ---------------------------------------------------------------------------------------------

/// The moment before which an account's last activity makes it inactive; `None` when `days`
/// is 0 (inactive-account erasure is off).
pub fn inactive_cutoff(now: DateTime<Utc>, days: u32) -> Option<DateTime<Utc>> {
    (days > 0).then(|| now - Duration::days(days as i64))
}

/// Last sign-in, or the day the account was created when it never signed in.
pub fn last_activity(
    last_login: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
) -> DateTime<Utc> {
    last_login.unwrap_or(created_at)
}

/// True when the account's last activity is strictly older than `days` days before `now`.
pub fn is_inactive(
    last_login: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    now: DateTime<Utc>,
    days: u32,
) -> bool {
    inactive_cutoff(now, days).is_some_and(|cutoff| last_activity(last_login, created_at) < cutoff)
}

/// When a job created at `now` is due.
pub fn scheduled_for(now: DateTime<Utc>) -> DateTime<Utc> {
    now + Duration::hours(NOTICE_HOURS)
}

/// An account the worker may schedule for erasure.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct InactiveCandidate {
    pub user_id: Uuid,
    pub email: String,
    pub email_verified: bool,
    pub name: Option<String>,
    pub last_login: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Result of [`select_inactive`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Selection<'a> {
    /// Inactive and reachable: schedule and notify.
    pub notify: Vec<&'a InactiveCandidate>,
    /// Inactive but with no verified email, so no notice can be sent; never scheduled.
    pub unreachable: usize,
}

/// Of `candidates`, the ones inactive at `now` after `days` days, split by whether a notice
/// can be emailed. Applies the same rule as the SQL in `inactive_candidates` (defence against
/// a cutoff computed on another clock).
pub fn select_inactive(
    candidates: &[InactiveCandidate],
    now: DateTime<Utc>,
    days: u32,
) -> Selection<'_> {
    let mut out = Selection::default();
    for c in candidates {
        if !is_inactive(c.last_login, c.created_at, now, days) {
            continue;
        }
        if c.email_verified && !c.email.trim().is_empty() {
            out.notify.push(c);
        } else {
            out.unreachable += 1;
        }
    }
    out
}

/// Canonical JSON: object keys sorted at every level, no whitespace. What the proof hash covers.
pub fn canonical_json(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .map(|k| {
                    format!(
                        "{}:{}",
                        Value::String(k.clone()),
                        canonical_json(&map[k.as_str()])
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", parts.join(","))
        }
        other => other.to_string(),
    }
}

/// The proof of an execution, without its hash.
pub fn proof_body(
    user_id: Uuid,
    executed_at: DateTime<Utc>,
    tables: &BTreeMap<String, i64>,
    tombstone_id: Uuid,
) -> Value {
    json!({
        "user_id": user_id,
        "executed_at": executed_at.to_rfc3339_opts(SecondsFormat::Micros, true),
        "tables": tables,
        "tombstone_id": tombstone_id,
    })
}

// ---------------------------------------------------------------------------------------------
// Rows
// ---------------------------------------------------------------------------------------------

/// A row of `erasure_jobs`.
#[derive(Debug, Clone, PartialEq, Serialize, sqlx::FromRow)]
pub struct ErasureJob {
    pub id: Uuid,
    pub user_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub scheduled_for: DateTime<Utc>,
    pub notified_at: Option<DateTime<Utc>>,
    pub cancelled_at: Option<DateTime<Utc>>,
    pub cancelled_reason: Option<String>,
    pub executed_at: Option<DateTime<Utc>>,
    pub proof: Option<Value>,
}

const JOB_COLUMNS: &str = "id, user_id, created_at, scheduled_for, notified_at, cancelled_at, \
    cancelled_reason, executed_at, proof";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Pending,
    Executed,
    Cancelled,
}

impl JobStatus {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(Self::Pending),
            "executed" => Some(Self::Executed),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }

    fn predicate(self) -> &'static str {
        match self {
            Self::Pending => "executed_at IS NULL AND cancelled_at IS NULL",
            Self::Executed => "executed_at IS NOT NULL",
            Self::Cancelled => "cancelled_at IS NOT NULL",
        }
    }
}

impl ErasureJob {
    pub fn status(&self) -> JobStatus {
        if self.executed_at.is_some() {
            JobStatus::Executed
        } else if self.cancelled_at.is_some() {
            JobStatus::Cancelled
        } else {
            JobStatus::Pending
        }
    }

    /// Open, notified at least [`NOTICE_HOURS`] ago, and `scheduled_for` reached.
    pub fn is_due(&self, now: DateTime<Utc>) -> bool {
        self.status() == JobStatus::Pending
            && self.scheduled_for <= now
            && self
                .notified_at
                .is_some_and(|n| n + Duration::hours(NOTICE_HOURS) <= now)
    }
}

/// What `execute` did.
#[derive(Debug, Clone, PartialEq)]
pub enum ExecuteOutcome {
    /// The account was erased; the proof is stored on the job.
    Executed { proof: Value },
    /// The job was cancelled instead (the account is used again, gone, or not eligible).
    Cancelled { reason: &'static str },
    /// Not yet due (not notified, or the notice period has not passed).
    NotDue,
    /// No such job, or it was already executed or cancelled.
    Finished,
}

/// Why an erasure runs. Stored in `erasure_jobs.reason` (migration 037).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErasureReason {
    /// The retention worker: inactive account, 48-hour notice, cancelled by any activity.
    Inactivity,
    /// The person asked (through the backend): no notice.
    UserRequest,
    /// Staff asked: no notice.
    Admin,
}

impl ErasureReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inactivity => "inactivity",
            Self::UserRequest => "user_request",
            Self::Admin => "admin",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "inactivity" => Some(Self::Inactivity),
            "user_request" => Some(Self::UserRequest),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }
}

/// An executed erasure: the job and its stored proof.
#[derive(Debug, Clone, PartialEq)]
pub struct ExecutedErasure {
    pub job_id: Uuid,
    pub user_id: Uuid,
    pub reason: ErasureReason,
    pub executed_at: DateTime<Utc>,
    pub proof: Value,
}

impl ExecutedErasure {
    /// `proof.hash`, the value the `User.Deleted` audit event carries.
    pub fn proof_hash(&self) -> Option<&str> {
        self.proof.get("hash").and_then(Value::as_str)
    }
}

const EXECUTED_COLUMNS: &str = "id, user_id, reason, executed_at, proof";

#[derive(sqlx::FromRow)]
struct ExecutedRow {
    id: Uuid,
    user_id: Uuid,
    reason: String,
    executed_at: DateTime<Utc>,
    proof: Option<Value>,
}

impl TryFrom<ExecutedRow> for ExecutedErasure {
    type Error = Error;

    fn try_from(row: ExecutedRow) -> Result<Self> {
        let reason = ErasureReason::parse(&row.reason)
            .ok_or_else(|| Error::Storage("Erasure storage failure (unknown reason)".into()))?;
        let proof = row
            .proof
            .ok_or_else(|| Error::Storage("Erasure storage failure (no proof)".into()))?;
        Ok(Self {
            job_id: row.id,
            user_id: row.user_id,
            reason,
            executed_at: row.executed_at,
            proof,
        })
    }
}

/// What `erase_on_request` did.
#[derive(Debug, Clone, PartialEq)]
pub enum RequestOutcome {
    /// Erased now; the proof is stored on the new job.
    Erased(ExecutedErasure),
    /// The same key, or the user, was erased before: the stored proof, nothing changed.
    AlreadyErased(ExecutedErasure),
    /// No such user and no erasure on record.
    NotFound,
    /// The account cannot be erased now (`admin_account`, `organization_owner`); nothing changed.
    NotEligible { reason: &'static str },
    /// The key was already used for another user.
    KeyConflict,
}

pub struct ErasureStore {
    pool: PgPool,
}

impl ErasureStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    // ---- selection and scheduling ----------------------------------------------------------

    /// Active, plain `user`-role accounts with a verified email whose last activity (sign-in,
    /// else creation, and any session use) is before `cutoff`, that own no organization, have
    /// no open job, and had no job cancelled since `cutoff` (an administrator's cancel buys a
    /// full inactivity period). Oldest first.
    pub async fn inactive_candidates(
        &self,
        cutoff: DateTime<Utc>,
        limit: i64,
    ) -> Result<Vec<InactiveCandidate>> {
        sqlx::query_as::<_, InactiveCandidate>(&format!(
            "SELECT u.id AS user_id, u.email, u.email_verified, u.name, u.last_login, u.created_at \
             FROM users u WHERE u.email_verified = TRUE AND {ELIGIBLE} \
             ORDER BY COALESCE(u.last_login, u.created_at) LIMIT $2"
        ))
        .bind(cutoff)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to list inactive accounts: {e}")))
    }

    /// How many accounts are inactive by the same rule but have no verified email, so they
    /// cannot be given notice and are not scheduled.
    pub async fn count_unreachable(&self, cutoff: DateTime<Utc>) -> Result<i64> {
        let (n,): (i64,) = sqlx::query_as(&format!(
            "SELECT COUNT(*) FROM users u WHERE u.email_verified = FALSE AND {ELIGIBLE}"
        ))
        .bind(cutoff)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to count unreachable accounts: {e}")))?;
        Ok(n)
    }

    /// Open a job for `user_id`, due at `scheduled_for(now)`, and set `erasure_pending`.
    /// `None` when the user already has an open job or is not an active account.
    pub async fn create_job(
        &self,
        user_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<Option<ErasureJob>> {
        let mut tx = self.begin().await?;
        let job = sqlx::query_as::<_, ErasureJob>(&format!(
            "INSERT INTO erasure_jobs (id, user_id, created_at, scheduled_for) \
             VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING RETURNING {JOB_COLUMNS}"
        ))
        .bind(Uuid::new_v4())
        .bind(user_id)
        .bind(now)
        .bind(scheduled_for(now))
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage("create erasure job"))?;
        let Some(job) = job else {
            return Ok(None);
        };
        let flagged = sqlx::query(
            "UPDATE users SET erasure_pending = TRUE WHERE id = $1 AND status = 'active'",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(storage("flag user"))?;
        if flagged.rows_affected() == 0 {
            // Dropping `tx` rolls the insert back.
            return Ok(None);
        }
        tx.commit().await.map_err(storage("commit erasure job"))?;
        Ok(Some(job))
    }

    /// Record that the notice went out at `now`. False when the job is no longer open or was
    /// already notified.
    pub async fn mark_notified(&self, job_id: Uuid, now: DateTime<Utc>) -> Result<bool> {
        let r = sqlx::query(
            "UPDATE erasure_jobs SET notified_at = $2 \
             WHERE id = $1 AND notified_at IS NULL AND executed_at IS NULL AND cancelled_at IS NULL",
        )
        .bind(job_id)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(storage("mark notified"))?;
        Ok(r.rows_affected() == 1)
    }

    /// Open jobs whose notice has not gone out (a send failed), oldest first.
    pub async fn unnotified_jobs(&self, limit: i64) -> Result<Vec<ErasureJob>> {
        sqlx::query_as::<_, ErasureJob>(&format!(
            "SELECT {JOB_COLUMNS} FROM erasure_jobs \
             WHERE notified_at IS NULL AND executed_at IS NULL AND cancelled_at IS NULL \
             ORDER BY created_at LIMIT $1"
        ))
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(storage("list unnotified jobs"))
    }

    /// Open, notified jobs whose notice period is over at `now`, oldest first.
    pub async fn due_jobs(&self, now: DateTime<Utc>, limit: i64) -> Result<Vec<ErasureJob>> {
        sqlx::query_as::<_, ErasureJob>(&format!(
            "SELECT {JOB_COLUMNS} FROM erasure_jobs \
             WHERE executed_at IS NULL AND cancelled_at IS NULL AND notified_at IS NOT NULL \
               AND scheduled_for <= $1 AND notified_at <= $1 - make_interval(hours => {NOTICE_HOURS}) \
             ORDER BY scheduled_for LIMIT $2"
        ))
        .bind(now)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(storage("list due jobs"))
    }

    // ---- cancelling ------------------------------------------------------------------------

    /// The person was active: cancel their open job and clear the flag, in one statement.
    /// Returns the ids of the jobs cancelled (empty, and no write, when there was none). The
    /// auth middleware calls this only while `users.erasure_pending` is set.
    pub async fn cancel_pending_erasure(&self, user_id: Uuid) -> Result<Vec<Uuid>> {
        let rows: Vec<(Uuid,)> = sqlx::query_as(
            "WITH j AS (UPDATE erasure_jobs SET cancelled_at = NOW(), cancelled_reason = 'user_activity' \
                 WHERE user_id = $1 AND executed_at IS NULL AND cancelled_at IS NULL RETURNING id), \
                 u AS (UPDATE users SET erasure_pending = FALSE WHERE id = $1 AND erasure_pending) \
             SELECT id FROM j",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(storage("cancel pending erasure"))?;
        Ok(rows.into_iter().map(|(id,)| id).collect())
    }

    /// Cancel one open job (an administrator's decision) and clear the user's flag. `None`
    /// when the job is not open.
    pub async fn cancel_job(&self, job_id: Uuid, reason: &str) -> Result<Option<ErasureJob>> {
        let mut tx = self.begin().await?;
        let job = sqlx::query_as::<_, ErasureJob>(&format!(
            "UPDATE erasure_jobs SET cancelled_at = NOW(), cancelled_reason = $2 \
             WHERE id = $1 AND executed_at IS NULL AND cancelled_at IS NULL RETURNING {JOB_COLUMNS}"
        ))
        .bind(job_id)
        .bind(reason)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage("cancel erasure job"))?;
        let Some(job) = job else {
            return Ok(None);
        };
        sqlx::query("UPDATE users SET erasure_pending = FALSE WHERE id = $1")
            .bind(job.user_id)
            .execute(&mut *tx)
            .await
            .map_err(storage("clear erasure flag"))?;
        tx.commit().await.map_err(storage("commit cancel"))?;
        Ok(Some(job))
    }

    // ---- reading ---------------------------------------------------------------------------

    pub async fn get(&self, job_id: Uuid) -> Result<Option<ErasureJob>> {
        sqlx::query_as::<_, ErasureJob>(&format!(
            "SELECT {JOB_COLUMNS} FROM erasure_jobs WHERE id = $1"
        ))
        .bind(job_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage("read erasure job"))
    }

    /// Jobs, newest first, optionally of one status.
    pub async fn list(
        &self,
        status: Option<JobStatus>,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<ErasureJob>> {
        let filter = status
            .map(|s| format!("WHERE {}", s.predicate()))
            .unwrap_or_default();
        sqlx::query_as::<_, ErasureJob>(&format!(
            "SELECT {JOB_COLUMNS} FROM erasure_jobs {filter} \
             ORDER BY created_at DESC, id LIMIT $1 OFFSET $2"
        ))
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await
        .map_err(storage("list erasure jobs"))
    }

    // ---- executing -------------------------------------------------------------------------

    /// Run an inactivity job `job_id` at `now`, in one transaction: [`run_job`](Self::run_job)
    /// with [`ErasureReason::Inactivity`]. The retention worker calls this.
    pub async fn execute(&self, job_id: Uuid, now: DateTime<Utc>) -> Result<ExecuteOutcome> {
        self.execute_as(job_id, now, ErasureReason::Inactivity)
            .await
    }

    /// Run job `job_id` at `now` in one transaction, as `reason` says (see `run_job`).
    pub async fn execute_as(
        &self,
        job_id: Uuid,
        now: DateTime<Utc>,
        reason: ErasureReason,
    ) -> Result<ExecuteOutcome> {
        let mut tx = self.begin().await?;
        let outcome = self.run_job(&mut tx, job_id, now, reason).await?;
        tx.commit().await.map_err(storage("commit erasure"))?;
        Ok(outcome)
    }

    /// The one erasure path, inside the caller's transaction. Locks the job, then the user (the
    /// same order as `cancel_pending_erasure`), and re-checks everything:
    ///
    /// - already executed, cancelled or unknown: `Finished`;
    /// - for [`ErasureReason::Inactivity`] only: not due (not notified, or the 48-hour notice has
    ///   not passed): `NotDue`; the person has signed in since the job was created, or lost the
    ///   flag: the job is cancelled with reason `activity`. A request from the person
    ///   (`UserRequest`, `Admin`) needs neither the notice nor the flag;
    /// - the user is gone, an administrator, or owns an organization: the job is cancelled with
    ///   reason `user_missing`, `not_eligible`. A tombstone is `already_deleted` for the
    ///   inactivity worker; a request may clean up a tombstone that has no proof (an account
    ///   the old purge worker half-erased), and a suspended account may be erased on request;
    /// - otherwise the person's rows are deleted ([`ERASED_TABLES`]), the extra places of
    ///   [`ERASURE_EXTRA_TABLES`] are cleaned, the `users` row becomes a tombstone, and the
    ///   proof is stored.
    ///
    /// The caller commits (a `Cancelled` outcome has written the cancel) or drops the transaction.
    async fn run_job(
        &self,
        tx: &mut Transaction<'static, Postgres>,
        job_id: Uuid,
        now: DateTime<Utc>,
        reason: ErasureReason,
    ) -> Result<ExecuteOutcome> {
        let job = sqlx::query_as::<_, ErasureJob>(&format!(
            "SELECT {JOB_COLUMNS} FROM erasure_jobs WHERE id = $1 FOR UPDATE"
        ))
        .bind(job_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(storage("lock erasure job"))?;
        let Some(job) = job else {
            return Ok(ExecuteOutcome::Finished);
        };
        match job.status() {
            JobStatus::Pending => {}
            _ => return Ok(ExecuteOutcome::Finished),
        }
        if reason == ErasureReason::Inactivity && !job.is_due(now) {
            return Ok(ExecuteOutcome::NotDue);
        }

        let user: Option<LockedUser> = sqlx::query_as(
            "SELECT status, role, last_login, created_at, erasure_pending, \
                        EXISTS (SELECT 1 FROM organizations o WHERE o.owner_id = users.id) \
                 FROM users WHERE id = $1 FOR UPDATE",
        )
        .bind(job.user_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(storage("lock user"))?;
        if let Some(cancel) = cancel_reason(reason, user.as_ref(), &job) {
            sqlx::query(
                "UPDATE erasure_jobs SET cancelled_at = $2, cancelled_reason = $3 WHERE id = $1",
            )
            .bind(job.id)
            .bind(now)
            .bind(cancel)
            .execute(&mut **tx)
            .await
            .map_err(storage("cancel erasure job"))?;
            sqlx::query("UPDATE users SET erasure_pending = FALSE WHERE id = $1")
                .bind(job.user_id)
                .execute(&mut **tx)
                .await
                .map_err(storage("clear erasure flag"))?;
            return Ok(ExecuteOutcome::Cancelled { reason: cancel });
        }

        let mut tables = BTreeMap::new();
        // Before the codes go: they are the only link from a challenge to the person.
        let challenges = Self::erase_otp_challenges(tx, job.user_id).await?;
        tables.insert("health_otp_challenges".to_string(), challenges as i64);
        for (table, column) in ERASED_TABLES {
            // Both names come from the constant above, never from input.
            let r = sqlx::query(&format!("DELETE FROM {table} WHERE {column} = $1"))
                .bind(job.user_id)
                .execute(&mut **tx)
                .await
                .map_err(storage("erase rows"))?;
            tables.insert((*table).to_string(), r.rows_affected() as i64);
        }
        self.clean_extra_places(tx, job.user_id, &mut tables)
            .await?;
        // The tombstone: same id, nothing personal, status `deleted` (login, refresh and the
        // auth middleware all refuse such an account).
        sqlx::query(
            "UPDATE users SET status = 'deleted', email = $2, email_verified = FALSE, \
                 phone = NULL, phone_verified = FALSE, password_hash = '', name = NULL, \
                 avatar_url = NULL, totp_secret = NULL, totp_enabled = FALSE, \
                 backup_codes = '[]'::jsonb, webauthn_credentials = '[]'::jsonb, \
                 password_history = '[]'::jsonb, recovery_email = NULL, \
                 recovery_email_verified = FALSE, locked_until = NULL, failed_login_attempts = 0, \
                 must_reset_password = FALSE, guardian_user_id = NULL, erasure_pending = FALSE, \
                 has_password = FALSE, passkey_count = 0, placeholder_phone = NULL, \
                 registered_by = NULL, updated_at = $3 WHERE id = $1",
        )
        .bind(job.user_id)
        .bind(format!("erased+{}@erased.invalid", job.user_id))
        .bind(now)
        .execute(&mut **tx)
        .await
        .map_err(storage("write tombstone"))?;

        let mut proof = proof_body(job.user_id, now, &tables, job.user_id);
        let hash = sha256_hex(tx, &canonical_json(&proof)).await?;
        if let Value::Object(map) = &mut proof {
            map.insert("hash".to_string(), Value::String(hash));
        }
        sqlx::query("UPDATE erasure_jobs SET executed_at = $2, proof = $3 WHERE id = $1")
            .bind(job.id)
            .bind(now)
            .bind(&proof)
            .execute(&mut **tx)
            .await
            .map_err(storage("store proof"))?;
        Ok(ExecuteOutcome::Executed { proof })
    }

    /// Erase `user_id` because the person (or staff) asked, now, with no notice: one
    /// transaction that creates a job (`reason`, `idempotency_key`) and runs it through the same
    /// [`run_job`](Self::run_job) as the inactivity worker. Idempotent: the same key, or a user
    /// already erased, returns the stored proof ([`RequestOutcome::AlreadyErased`]) and changes
    /// nothing. An open inactivity job of the user is cancelled (`superseded`) first.
    ///
    /// Lock order is the same as `run_job` (job, then user), so this cannot deadlock with the
    /// worker or the auth middleware. A refusal (`NotEligible`) rolls everything back, so the
    /// key stays unused and the caller may retry once the cause is gone.
    pub async fn erase_on_request(
        &self,
        user_id: Uuid,
        reason: ErasureReason,
        idempotency_key: &str,
        now: DateTime<Utc>,
    ) -> Result<RequestOutcome> {
        if reason == ErasureReason::Inactivity {
            return Err(Error::Validation(
                "erase_on_request: reason must be a request".to_string(),
            ));
        }
        let mut tx = self.begin().await?;
        // Job first, then user: the order `run_job` and the middleware use.
        sqlx::query(
            "SELECT id FROM erasure_jobs WHERE user_id = $1 \
             AND executed_at IS NULL AND cancelled_at IS NULL FOR UPDATE",
        )
        .bind(user_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(storage("lock open job"))?;
        // Serializes two requests for the same user; the row may be absent (tombstone purged).
        sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(storage("lock user"))?;

        if let Some(done) = Self::executed_by_key(&mut tx, idempotency_key).await? {
            return Ok(if done.user_id == user_id {
                RequestOutcome::AlreadyErased(done)
            } else {
                RequestOutcome::KeyConflict
            });
        }
        if let Some(done) = Self::executed_for(&mut tx, user_id).await? {
            return Ok(RequestOutcome::AlreadyErased(done));
        }

        sqlx::query(
            "UPDATE erasure_jobs SET cancelled_at = $2, cancelled_reason = 'superseded' \
             WHERE user_id = $1 AND executed_at IS NULL AND cancelled_at IS NULL",
        )
        .bind(user_id)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(storage("cancel open job"))?;
        let job_id = Uuid::new_v4();
        let inserted = sqlx::query(
            "INSERT INTO erasure_jobs (id, user_id, created_at, scheduled_for, notified_at, \
                 reason, idempotency_key) VALUES ($1, $2, $3, $3, $3, $4, $5) \
             ON CONFLICT DO NOTHING",
        )
        .bind(job_id)
        .bind(user_id)
        .bind(now)
        .bind(reason.as_str())
        .bind(idempotency_key)
        .execute(&mut *tx)
        .await
        .map_err(storage("create request job"))?;
        if inserted.rows_affected() == 0 {
            // The key was taken between the check and the insert (cannot happen under the user
            // lock unless the key belongs to another user's job).
            return Ok(RequestOutcome::KeyConflict);
        }

        match self.run_job(&mut tx, job_id, now, reason).await? {
            ExecuteOutcome::Executed { proof } => {
                tx.commit().await.map_err(storage("commit erasure"))?;
                Ok(RequestOutcome::Erased(ExecutedErasure {
                    job_id,
                    user_id,
                    reason,
                    executed_at: now,
                    proof,
                }))
            }
            ExecuteOutcome::Cancelled {
                reason: "user_missing",
            } => Ok(RequestOutcome::NotFound),
            ExecuteOutcome::Cancelled { reason } => Ok(RequestOutcome::NotEligible { reason }),
            ExecuteOutcome::NotDue | ExecuteOutcome::Finished => Err(Error::Storage(
                "Erasure storage failure (request job not runnable)".to_string(),
            )),
        }
    }

    /// The executed erasure of `user_id` (the most recent), if any: what `GET
    /// /internal/users/:id/erasure` returns.
    pub async fn executed_for_user(&self, user_id: Uuid) -> Result<Option<ExecutedErasure>> {
        let mut conn = self.pool.acquire().await.map_err(storage("acquire"))?;
        Self::executed_for(&mut conn, user_id).await
    }

    async fn executed_for(
        conn: &mut PgConnection,
        user_id: Uuid,
    ) -> Result<Option<ExecutedErasure>> {
        let row: Option<ExecutedRow> = sqlx::query_as(&format!(
            "SELECT {EXECUTED_COLUMNS} FROM erasure_jobs \
             WHERE user_id = $1 AND executed_at IS NOT NULL ORDER BY executed_at DESC LIMIT 1"
        ))
        .bind(user_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(storage("read executed erasure"))?;
        row.map(ExecutedErasure::try_from).transpose()
    }

    async fn executed_by_key(
        conn: &mut PgConnection,
        key: &str,
    ) -> Result<Option<ExecutedErasure>> {
        let row: Option<ExecutedRow> = sqlx::query_as(&format!(
            "SELECT {EXECUTED_COLUMNS} FROM erasure_jobs \
             WHERE idempotency_key = $1 AND executed_at IS NOT NULL"
        ))
        .bind(key)
        .fetch_optional(&mut *conn)
        .await
        .map_err(storage("read erasure by key"))?;
        row.map(ExecutedErasure::try_from).transpose()
    }

    /// Delete the Health OTP challenges tied to the person's authorization codes. Challenges
    /// point at their successor (`replaced_by`, a foreign key), so those links are cut first.
    async fn erase_otp_challenges(
        tx: &mut Transaction<'static, Postgres>,
        user_id: Uuid,
    ) -> Result<u64> {
        const OWN: &str = "authorization_code IN \
            (SELECT code FROM authorization_codes WHERE user_id = $1)";
        sqlx::query(&format!(
            "UPDATE health_otp_challenges SET replaced_by = NULL \
             WHERE replaced_by IN (SELECT id FROM health_otp_challenges WHERE {OWN})"
        ))
        .bind(user_id)
        .execute(&mut **tx)
        .await
        .map_err(storage("unlink otp challenges"))?;
        let r = sqlx::query(&format!("DELETE FROM health_otp_challenges WHERE {OWN}"))
            .bind(user_id)
            .execute(&mut **tx)
            .await
            .map_err(storage("erase otp challenges"))?;
        Ok(r.rows_affected())
    }

    /// The other places of [`ERASURE_EXTRA_TABLES`], inside `execute`'s transaction and before
    /// the tombstone replaces the email (the tokens are found by it). The user row is locked.
    async fn clean_extra_places(
        &self,
        tx: &mut Transaction<'static, Postgres>,
        user_id: Uuid,
        tables: &mut BTreeMap<String, i64>,
    ) -> Result<()> {
        let snapshots = crate::merges::null_snapshots_for_user(tx, user_id).await?;
        tables.insert("account_merges".to_string(), snapshots as i64);

        let (email,): (String,) = sqlx::query_as("SELECT email FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(storage("read email"))?;
        let tokens = sqlx::query("DELETE FROM one_time_tokens WHERE lower(email) = lower($1)")
            .bind(&email)
            .execute(&mut **tx)
            .await
            .map_err(storage("erase one-time tokens"))?;
        tables.insert("one_time_tokens".to_string(), tokens.rows_affected() as i64);

        let requests = sqlx::query(
            "UPDATE rights_requests SET details = '{}'::jsonb \
             WHERE user_id = $1 AND details <> '{}'::jsonb",
        )
        .bind(user_id)
        .execute(&mut **tx)
        .await
        .map_err(storage("clear rights request details"))?;
        tables.insert(
            "rights_requests".to_string(),
            requests.rows_affected() as i64,
        );

        let consents = sqlx::query(
            "UPDATE consents SET evidence = '{}'::jsonb \
             WHERE user_id = $1 AND evidence <> '{}'::jsonb",
        )
        .bind(user_id)
        .execute(&mut **tx)
        .await
        .map_err(storage("clear consent evidence"))?;
        tables.insert("consents".to_string(), consents.rows_affected() as i64);

        // Directory users (enterprise SSO phase E): the person's own rows, and the rows that carry
        // their address without holding their account (a pending link), are soft-deleted with
        // every identifying column emptied; they leave their groups. The retention class
        // `scim_deleted_resources` removes the shells later.
        let scrubbed: Vec<Uuid> = sqlx::query_scalar(
            "UPDATE scim_users SET user_name = 'erased-' || id::text, work_email = NULL, \
                    display_name = NULL, external_id = NULL, user_id = NULL, active = FALSE, \
                    link_state = 'unlinked', resource = '{}'::jsonb, \
                    deactivated_at = COALESCE(deactivated_at, NOW()), \
                    deleted_at = COALESCE(deleted_at, NOW()), updated_at = NOW() \
              WHERE (user_id = $1 OR (user_id IS NULL AND work_email = lower($2))) \
                AND user_name NOT LIKE 'erased-%' \
          RETURNING id",
        )
        .bind(user_id)
        .bind(&email)
        .fetch_all(&mut **tx)
        .await
        .map_err(storage("scrub directory users"))?;
        if !scrubbed.is_empty() {
            sqlx::query("DELETE FROM scim_group_members WHERE scim_user_id = ANY($1)")
                .bind(&scrubbed)
                .execute(&mut **tx)
                .await
                .map_err(storage("remove scrubbed users from groups"))?;
        }
        tables.insert("scim_users".to_string(), scrubbed.len() as i64);
        Ok(())
    }

    /// True when `proof.hash` is the SHA-256 of the canonical proof without it.
    pub async fn verify_proof(&self, proof: &Value) -> Result<bool> {
        let Value::Object(map) = proof else {
            return Ok(false);
        };
        let Some(Value::String(claimed)) = map.get("hash") else {
            return Ok(false);
        };
        let mut body = map.clone();
        body.remove("hash");
        let mut tx = self.begin().await?;
        let actual = sha256_hex(&mut tx, &canonical_json(&Value::Object(body))).await?;
        Ok(&actual == claimed)
    }

    // ---- tombstones ------------------------------------------------------------------------

    /// Delete the tombstones of jobs executed before `cutoff`. A tombstone another table still
    /// references (a foreign key without cascade) is kept and counted as blocked. Returns
    /// `(purged, blocked)`.
    pub async fn purge_tombstones(&self, cutoff: DateTime<Utc>, limit: i64) -> Result<(u64, u64)> {
        let ids: Vec<(Uuid,)> = sqlx::query_as(
            "SELECT j.user_id FROM erasure_jobs j JOIN users u ON u.id = j.user_id \
             WHERE j.executed_at < $1 AND u.status = 'deleted' ORDER BY j.executed_at LIMIT $2",
        )
        .bind(cutoff)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(storage("list tombstones"))?;
        let (mut purged, mut blocked) = (0, 0);
        for (id,) in ids {
            match sqlx::query("DELETE FROM users WHERE id = $1 AND status = 'deleted'")
                .bind(id)
                .execute(&self.pool)
                .await
            {
                Ok(r) => purged += r.rows_affected(),
                Err(_) => blocked += 1,
            }
        }
        Ok((purged, blocked))
    }

    async fn begin(&self) -> Result<Transaction<'static, Postgres>> {
        self.pool.begin().await.map_err(storage("begin"))
    }
}

/// `status, role, last_login, created_at, erasure_pending, owns_organization` of the locked user.
type LockedUser = (
    String,
    String,
    Option<DateTime<Utc>>,
    DateTime<Utc>,
    bool,
    bool,
);

/// Candidate filter shared by `inactive_candidates` and `count_unreachable`; `$1` is the cutoff.
const ELIGIBLE: &str = "u.status = 'active' AND u.role = 'user' AND u.erasure_pending = FALSE \
    AND COALESCE(u.last_login, u.created_at) < $1 \
    AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.user_id = u.id AND s.last_used >= $1) \
    AND NOT EXISTS (SELECT 1 FROM organizations o WHERE o.owner_id = u.id) \
    AND NOT EXISTS (SELECT 1 FROM erasure_jobs j WHERE j.user_id = u.id \
        AND ((j.executed_at IS NULL AND j.cancelled_at IS NULL) OR j.cancelled_at >= $1))";

/// Why `run_job` cancels instead of erasing, or `None` to go ahead. Pure, so the rules are
/// testable without a database. Inactivity keeps the original reasons (`user_missing`,
/// `already_deleted`, `not_eligible`, `activity`); a request refuses only what would strand
/// other people: an administrator account or the owner of an organization.
fn cancel_reason(
    reason: ErasureReason,
    user: Option<&LockedUser>,
    job: &ErasureJob,
) -> Option<&'static str> {
    let Some((status, role, last_login, created_at, pending, owns_org)) = user else {
        return Some("user_missing");
    };
    match reason {
        ErasureReason::Inactivity => {
            if status == "deleted" {
                Some("already_deleted")
            } else if status != "active" || role != "user" || *owns_org {
                Some("not_eligible")
            } else if !*pending || last_activity(*last_login, *created_at) > job.created_at {
                Some("activity")
            } else {
                None
            }
        }
        ErasureReason::UserRequest | ErasureReason::Admin => {
            if role != "user" {
                Some("admin_account")
            } else if *owns_org {
                Some("organization_owner")
            } else {
                None
            }
        }
    }
}

async fn sha256_hex(tx: &mut Transaction<'static, Postgres>, text: &str) -> Result<String> {
    let (hash,): (String,) = sqlx::query_as("SELECT encode(sha256($1::bytea), 'hex')")
        .bind(text.as_bytes())
        .fetch_one(&mut **tx)
        .await
        .map_err(storage("hash proof"))?;
    Ok(hash)
}

/// SQL errors may carry key values; keep only the step that failed.
fn storage(what: &'static str) -> impl Fn(sqlx::Error) -> Error {
    move |e| {
        tracing::debug!(error = %e, step = what, "erasure storage error");
        Error::Storage(format!("Erasure storage failure ({what})"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn t(y: i32, m: u32, d: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, m, d, 12, 0, 0).unwrap()
    }

    fn candidate(
        last_login: Option<DateTime<Utc>>,
        created_at: DateTime<Utc>,
        verified: bool,
    ) -> InactiveCandidate {
        InactiveCandidate {
            user_id: Uuid::new_v4(),
            email: if verified { "a@example.invalid" } else { "" }.to_string(),
            email_verified: verified,
            name: None,
            last_login,
            created_at,
        }
    }

    #[test]
    fn cutoff_and_inactivity_follow_the_fake_clock() {
        let now = t(2026, 10, 21);
        assert_eq!(inactive_cutoff(now, 0), None);
        assert_eq!(inactive_cutoff(now, 730), Some(now - Duration::days(730)));
        // Never signed in: created_at counts.
        assert!(is_inactive(None, t(2024, 1, 1), now, 730));
        assert!(!is_inactive(None, t(2025, 6, 1), now, 730));
        // Last sign-in wins over creation.
        assert!(!is_inactive(Some(t(2026, 9, 1)), t(2020, 1, 1), now, 730));
        // Exactly on the cutoff is not yet inactive; a second before is.
        let edge = now - Duration::days(730);
        assert!(!is_inactive(Some(edge), t(2020, 1, 1), now, 730));
        assert!(is_inactive(
            Some(edge - Duration::seconds(1)),
            t(2020, 1, 1),
            now,
            730
        ));
        // Class set to 0 (off): nobody is inactive.
        assert!(!is_inactive(None, t(2000, 1, 1), now, 0));
    }

    #[test]
    fn selection_splits_reachable_from_unreachable_and_drops_active() {
        let now = t(2026, 10, 21);
        let old_ok = candidate(Some(t(2024, 5, 1)), t(2023, 1, 1), true);
        let old_never_signed_in = candidate(None, t(2023, 1, 1), true);
        let old_no_email = candidate(Some(t(2024, 5, 1)), t(2023, 1, 1), false);
        let recent = candidate(Some(t(2026, 10, 1)), t(2023, 1, 1), true);
        let all = [
            old_ok.clone(),
            old_never_signed_in.clone(),
            old_no_email,
            recent,
        ];
        let sel = select_inactive(&all, now, 730);
        assert_eq!(sel.notify, vec![&all[0], &all[1]]);
        assert_eq!(sel.unreachable, 1);
        let off = select_inactive(&all, now, 0);
        assert!(off.notify.is_empty() && off.unreachable == 0);
    }

    #[test]
    fn jobs_are_scheduled_48_hours_out_and_due_after_notice() {
        let now = t(2026, 10, 21);
        assert_eq!(scheduled_for(now), now + Duration::hours(48));
        let mut job = ErasureJob {
            id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            created_at: now,
            scheduled_for: scheduled_for(now),
            notified_at: None,
            cancelled_at: None,
            cancelled_reason: None,
            executed_at: None,
            proof: None,
        };
        assert_eq!(job.status(), JobStatus::Pending);
        // Never notified: never due, however late.
        assert!(!job.is_due(now + Duration::days(30)));
        job.notified_at = Some(now + Duration::hours(1));
        // scheduled_for passed but the notice is younger than 48 hours.
        assert!(!job.is_due(now + Duration::hours(48)));
        assert!(!job.is_due(now + Duration::hours(48) + Duration::minutes(59)));
        assert!(job.is_due(now + Duration::hours(49)));
        job.cancelled_at = Some(now);
        assert_eq!(job.status(), JobStatus::Cancelled);
        assert!(!job.is_due(now + Duration::days(30)));
    }

    #[test]
    fn canonical_json_sorts_keys_at_every_level() {
        let a = json!({"b": 1, "a": {"z": [3, {"y": 1, "x": 2}], "c": "s"}});
        let b = json!({"a": {"c": "s", "z": [3, {"x": 2, "y": 1}]}, "b": 1});
        assert_eq!(canonical_json(&a), canonical_json(&b));
        assert_eq!(
            canonical_json(&a),
            r#"{"a":{"c":"s","z":[3,{"x":2,"y":1}]},"b":1}"#
        );
    }

    #[test]
    fn proof_body_has_the_documented_shape() {
        let (user, tomb) = (Uuid::new_v4(), Uuid::new_v4());
        let tables = BTreeMap::from([("sessions".to_string(), 2_i64)]);
        let p = proof_body(user, t(2026, 10, 21), &tables, tomb);
        assert_eq!(p["user_id"], json!(user));
        assert_eq!(p["tombstone_id"], json!(tomb));
        assert_eq!(p["tables"]["sessions"], 2);
        assert_eq!(p["executed_at"], "2026-10-21T12:00:00.000000Z");
        assert!(p.get("hash").is_none());
    }

    fn job(created_at: DateTime<Utc>) -> ErasureJob {
        ErasureJob {
            id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            created_at,
            scheduled_for: scheduled_for(created_at),
            notified_at: None,
            cancelled_at: None,
            cancelled_reason: None,
            executed_at: None,
            proof: None,
        }
    }

    fn locked(status: &str, role: &str, pending: bool, owns_org: bool) -> LockedUser {
        (
            status.to_string(),
            role.to_string(),
            Some(t(2024, 1, 1)),
            t(2023, 1, 1),
            pending,
            owns_org,
        )
    }

    #[test]
    fn inactivity_keeps_its_cancel_reasons() {
        let j = job(t(2026, 10, 1));
        let r = ErasureReason::Inactivity;
        assert_eq!(cancel_reason(r, None, &j), Some("user_missing"));
        let ok = locked("active", "user", true, false);
        assert_eq!(cancel_reason(r, Some(&ok), &j), None);
        assert_eq!(
            cancel_reason(r, Some(&locked("deleted", "user", true, false)), &j),
            Some("already_deleted")
        );
        for u in [
            locked("suspended", "user", true, false),
            locked("active", "admin", true, false),
            locked("active", "user", true, true),
        ] {
            assert_eq!(cancel_reason(r, Some(&u), &j), Some("not_eligible"));
        }
        assert_eq!(
            cancel_reason(r, Some(&locked("active", "user", false, false)), &j),
            Some("activity")
        );
        let mut active = locked("active", "user", true, false);
        active.2 = Some(t(2026, 10, 2));
        assert_eq!(cancel_reason(r, Some(&active), &j), Some("activity"));
    }

    #[test]
    fn a_request_needs_no_flag_and_refuses_only_admins_and_org_owners() {
        let j = job(t(2026, 10, 1));
        for r in [ErasureReason::UserRequest, ErasureReason::Admin] {
            assert_eq!(cancel_reason(r, None, &j), Some("user_missing"));
            // Recent sign-in, no flag, suspended, or a tombstone with no proof: all go ahead.
            let mut recent = locked("active", "user", false, false);
            recent.2 = Some(t(2026, 10, 20));
            for u in [
                recent,
                locked("suspended", "user", false, false),
                locked("deleted", "user", false, false),
            ] {
                assert_eq!(cancel_reason(r, Some(&u), &j), None);
            }
            assert_eq!(
                cancel_reason(r, Some(&locked("active", "super_admin", false, false)), &j),
                Some("admin_account")
            );
            assert_eq!(
                cancel_reason(r, Some(&locked("active", "user", false, true)), &j),
                Some("organization_owner")
            );
        }
    }

    /// A console `support` or `read_only` account is not erasable until it is demoted
    /// (console team roles design A.7): the filter is `role != 'user'`, so any console role
    /// counts as an administrator account.
    #[test]
    fn a_support_or_read_only_account_is_refused_like_an_admin_one() {
        let j = job(t(2026, 10, 1));
        for role in ["read_only", "support", "admin", "super_admin"] {
            for r in [ErasureReason::UserRequest, ErasureReason::Admin] {
                assert_eq!(
                    cancel_reason(r, Some(&locked("active", role, false, false)), &j),
                    Some("admin_account"),
                    "{role}"
                );
            }
            assert_eq!(
                cancel_reason(
                    ErasureReason::Inactivity,
                    Some(&locked("active", role, true, false)),
                    &j
                ),
                Some("not_eligible"),
                "{role}"
            );
        }
    }

    #[test]
    fn reasons_round_trip() {
        for r in [
            ErasureReason::Inactivity,
            ErasureReason::UserRequest,
            ErasureReason::Admin,
        ] {
            assert_eq!(ErasureReason::parse(r.as_str()), Some(r));
        }
        assert_eq!(ErasureReason::parse("other"), None);
    }

    #[test]
    fn status_filter_parses() {
        assert_eq!(JobStatus::parse("pending"), Some(JobStatus::Pending));
        assert_eq!(JobStatus::parse("executed"), Some(JobStatus::Executed));
        assert_eq!(JobStatus::parse("cancelled"), Some(JobStatus::Cancelled));
        assert_eq!(JobStatus::parse("all"), None);
    }
}
