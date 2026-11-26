//! Retention schedule as data (migration 034, docs/compliance/obligations.md section 1).
//!
//! One row per data class in `retention_policies`: how many days that class is kept, why, and
//! who last changed it. The retention worker reads the table on every run
//! (`RetentionStore::schedule`); the `[retention]` config section is only the fallback for a
//! class that has no row (an empty table after a bad restore, or a class added by a newer
//! build). `0` means "keep forever", as it did in the config.
//!
//! DPDP Rules 2025 Rule 8(3): personal data, traffic data and logs are kept at least one year.
//! `audit_log` and `login_history` therefore cannot be set to 1..364 days. The guard runs in
//! [`validate_days`] (the admin endpoint and `set`), in [`RetentionSchedule::from_policies`]
//! (a value that slipped into the table is raised to 365 before the worker deletes anything),
//! and as a CHECK constraint in the migration.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::PgPool;
use treato_common::config::RetentionConfig;
use treato_common::{Error, Result};
use uuid::Uuid;

/// `retention_policies.data_class` values. The set is closed: `set` refuses any other class.
pub mod class {
    pub const LOGIN_HISTORY: &str = "login_history";
    pub const AUDIT_LOG: &str = "audit_log";
    pub const EXPIRED_SESSIONS: &str = "expired_sessions";
    pub const TEMP_DATA: &str = "temp_data";
    pub const WEBHOOK_DELIVERIES: &str = "webhook_deliveries";
    pub const ONE_TIME_TOKENS: &str = "one_time_tokens";
    pub const INACTIVE_ACCOUNTS: &str = "inactive_accounts";
    pub const DELETED_ACCOUNT_TOMBSTONE: &str = "deleted_account_tombstone";
    /// Migration 034: `account_merges.donor_snapshot`.
    pub const MERGE_SNAPSHOTS: &str = "merge_snapshots";
    /// Migration 034: closed `organization_invitations`.
    pub const INVITATIONS: &str = "invitations";
    /// Migration 034: `health_otp_challenges`.
    pub const OTP_CHALLENGES: &str = "otp_challenges";
    /// Migration 043: expired `health_idempotency` keys.
    pub const IDEMPOTENCY_KEYS: &str = "idempotency_keys";
    /// Migration 043: closed `recovery_attempts`.
    pub const RECOVERY_ATTEMPTS: &str = "recovery_attempts";
    /// Migration 043: stale `user_known_ips`.
    pub const KNOWN_IPS: &str = "known_ips";
    /// Migration 087: the contact address of an ended setup link.
    pub const SETUP_LINKS: &str = "setup_links";
    /// Migration 094: soft-deleted directory users and groups (SCIM tombstones).
    pub const SCIM_DELETED_RESOURCES: &str = "scim_deleted_resources";
    /// Migration 094: the owner's list of failed directory requests.
    pub const SCIM_REQUEST_ERRORS: &str = "scim_request_errors";

    /// Every class, in the order the admin list shows them.
    pub const ALL: [&str; 17] = [
        LOGIN_HISTORY,
        AUDIT_LOG,
        EXPIRED_SESSIONS,
        TEMP_DATA,
        WEBHOOK_DELIVERIES,
        ONE_TIME_TOKENS,
        INACTIVE_ACCOUNTS,
        DELETED_ACCOUNT_TOMBSTONE,
        MERGE_SNAPSHOTS,
        INVITATIONS,
        OTP_CHALLENGES,
        IDEMPOTENCY_KEYS,
        RECOVERY_ATTEMPTS,
        KNOWN_IPS,
        SETUP_LINKS,
        SCIM_DELETED_RESOURCES,
        SCIM_REQUEST_ERRORS,
    ];
}

/// Rule 8(3): logs and traffic data are kept at least this many days.
pub const MIN_LOG_RETENTION_DAYS: u32 = 365;
/// Largest value a policy may hold (100 years; a bigger number is a typo).
pub const MAX_RETAIN_DAYS: u32 = 36_500;
/// Default for `inactive_accounts` when no row and no config exist: two years.
pub const DEFAULT_INACTIVE_ACCOUNT_DAYS: u32 = 730;
/// Default for `deleted_account_tombstone`.
pub const DEFAULT_TOMBSTONE_DAYS: u32 = 365;
/// Default for `merge_snapshots`.
pub const DEFAULT_MERGE_SNAPSHOT_DAYS: u32 = 90;
/// Default for `invitations`.
pub const DEFAULT_INVITATION_DAYS: u32 = 90;
/// Default for `otp_challenges`.
pub const DEFAULT_OTP_CHALLENGE_DAYS: u32 = 1;
/// Default for `idempotency_keys`.
pub const DEFAULT_IDEMPOTENCY_KEY_DAYS: u32 = 1;
/// Default for `recovery_attempts`.
pub const DEFAULT_RECOVERY_ATTEMPT_DAYS: u32 = 365;
/// Default for `known_ips`.
pub const DEFAULT_KNOWN_IP_DAYS: u32 = 365;
/// Default for `setup_links`: the contact address goes 30 days after the link ended.
pub const DEFAULT_SETUP_LINK_DAYS: u32 = 30;
/// Default for `scim_deleted_resources`.
pub const DEFAULT_SCIM_DELETED_DAYS: u32 = 30;
/// Default for `scim_request_errors`.
pub const DEFAULT_SCIM_ERROR_DAYS: u32 = 30;

const MAX_BASIS_LEN: usize = 500;
const MAX_NOTES_LEN: usize = 1_000;

/// True for the classes Rule 8(3) puts a one-year floor under.
pub fn is_guarded(data_class: &str) -> bool {
    matches!(data_class, class::AUDIT_LOG | class::LOGIN_HISTORY)
}

/// Check a value for `data_class`: the class must be known, the value at most
/// [`MAX_RETAIN_DAYS`], and a guarded class must be 0 (forever) or at least 365.
pub fn validate_days(data_class: &str, days: i64) -> Result<()> {
    if !class::ALL.contains(&data_class) {
        return Err(Error::Validation(format!(
            "unknown data class; expected one of: {}",
            class::ALL.join(", ")
        )));
    }
    if !(0..=MAX_RETAIN_DAYS as i64).contains(&days) {
        return Err(Error::Validation(format!(
            "retain_days must be between 0 and {MAX_RETAIN_DAYS} (0 keeps the data forever)"
        )));
    }
    if is_guarded(data_class) && days != 0 && days < MIN_LOG_RETENTION_DAYS as i64 {
        return Err(Error::Validation(format!(
            "{data_class} must be kept at least {MIN_LOG_RETENTION_DAYS} days (DPDP Rules 2025 Rule 8(3)); use 0 to keep it forever"
        )));
    }
    Ok(())
}

/// Raise a guarded class below the one-year floor to the floor. `0` (forever) stays.
fn guarded(data_class: &str, days: u32) -> u32 {
    if is_guarded(data_class) && days != 0 {
        days.max(MIN_LOG_RETENTION_DAYS)
    } else {
        days
    }
}

/// A row of `retention_policies`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, sqlx::FromRow)]
pub struct RetentionPolicy {
    pub data_class: String,
    pub retain_days: i32,
    pub legal_basis: String,
    pub notes: Option<String>,
    pub updated_at: DateTime<Utc>,
    pub updated_by: Option<Uuid>,
}

const POLICY_COLUMNS: &str = "data_class, retain_days, legal_basis, notes, updated_at, updated_by";

/// What the retention worker acts on in one run: days per class, `0` = keep forever. Built by
/// [`RetentionSchedule::resolve`] from the table with the config as fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionSchedule {
    pub login_history: u32,
    pub audit_log: u32,
    pub expired_sessions: u32,
    pub temp_data: u32,
    pub webhook_deliveries: u32,
    pub one_time_tokens: u32,
    pub inactive_accounts: u32,
    pub deleted_account_tombstone: u32,
    pub merge_snapshots: u32,
    pub invitations: u32,
    pub otp_challenges: u32,
    pub idempotency_keys: u32,
    pub recovery_attempts: u32,
    pub known_ips: u32,
    pub setup_links: u32,
    pub scim_deleted_resources: u32,
    pub scim_request_errors: u32,
}

impl RetentionSchedule {
    /// The schedule the `[retention]` config describes, with the one-year floor applied (the
    /// config default for `login_history` is still 90) and the two classes the config does not
    /// know at their defaults.
    pub fn from_config(config: &RetentionConfig) -> Self {
        Self {
            login_history: guarded(class::LOGIN_HISTORY, config.login_history_days),
            audit_log: guarded(class::AUDIT_LOG, config.audit_log_days),
            expired_sessions: config.expired_session_days,
            temp_data: config.temp_data_days,
            webhook_deliveries: config.webhook_delivery_days,
            one_time_tokens: 1,
            inactive_accounts: DEFAULT_INACTIVE_ACCOUNT_DAYS,
            deleted_account_tombstone: DEFAULT_TOMBSTONE_DAYS,
            merge_snapshots: DEFAULT_MERGE_SNAPSHOT_DAYS,
            invitations: DEFAULT_INVITATION_DAYS,
            otp_challenges: DEFAULT_OTP_CHALLENGE_DAYS,
            idempotency_keys: DEFAULT_IDEMPOTENCY_KEY_DAYS,
            recovery_attempts: DEFAULT_RECOVERY_ATTEMPT_DAYS,
            known_ips: DEFAULT_KNOWN_IP_DAYS,
            setup_links: DEFAULT_SETUP_LINK_DAYS,
            scim_deleted_resources: DEFAULT_SCIM_DELETED_DAYS,
            scim_request_errors: DEFAULT_SCIM_ERROR_DAYS,
        }
    }

    /// `policies` over `fallback`: a class with a row takes the row's value, any other class
    /// keeps the fallback. The one-year floor is applied to the result either way.
    pub fn from_policies(policies: &[RetentionPolicy], fallback: Self) -> Self {
        let mut out = fallback;
        for p in policies {
            let days = u32::try_from(p.retain_days).unwrap_or(0);
            let days = guarded(&p.data_class, days);
            match p.data_class.as_str() {
                class::LOGIN_HISTORY => out.login_history = days,
                class::AUDIT_LOG => out.audit_log = days,
                class::EXPIRED_SESSIONS => out.expired_sessions = days,
                class::TEMP_DATA => out.temp_data = days,
                class::WEBHOOK_DELIVERIES => out.webhook_deliveries = days,
                class::ONE_TIME_TOKENS => out.one_time_tokens = days,
                class::INACTIVE_ACCOUNTS => out.inactive_accounts = days,
                class::DELETED_ACCOUNT_TOMBSTONE => out.deleted_account_tombstone = days,
                class::MERGE_SNAPSHOTS => out.merge_snapshots = days,
                class::INVITATIONS => out.invitations = days,
                class::OTP_CHALLENGES => out.otp_challenges = days,
                class::IDEMPOTENCY_KEYS => out.idempotency_keys = days,
                class::RECOVERY_ATTEMPTS => out.recovery_attempts = days,
                class::KNOWN_IPS => out.known_ips = days,
                class::SETUP_LINKS => out.setup_links = days,
                class::SCIM_DELETED_RESOURCES => out.scim_deleted_resources = days,
                class::SCIM_REQUEST_ERRORS => out.scim_request_errors = days,
                _ => {}
            }
        }
        out
    }

    /// Days for one class, `None` for an unknown class.
    pub fn days(&self, data_class: &str) -> Option<u32> {
        Some(match data_class {
            class::LOGIN_HISTORY => self.login_history,
            class::AUDIT_LOG => self.audit_log,
            class::EXPIRED_SESSIONS => self.expired_sessions,
            class::TEMP_DATA => self.temp_data,
            class::WEBHOOK_DELIVERIES => self.webhook_deliveries,
            class::ONE_TIME_TOKENS => self.one_time_tokens,
            class::INACTIVE_ACCOUNTS => self.inactive_accounts,
            class::DELETED_ACCOUNT_TOMBSTONE => self.deleted_account_tombstone,
            class::MERGE_SNAPSHOTS => self.merge_snapshots,
            class::INVITATIONS => self.invitations,
            class::OTP_CHALLENGES => self.otp_challenges,
            class::IDEMPOTENCY_KEYS => self.idempotency_keys,
            class::RECOVERY_ATTEMPTS => self.recovery_attempts,
            class::KNOWN_IPS => self.known_ips,
            class::SETUP_LINKS => self.setup_links,
            class::SCIM_DELETED_RESOURCES => self.scim_deleted_resources,
            class::SCIM_REQUEST_ERRORS => self.scim_request_errors,
            _ => return None,
        })
    }

    /// The moment before which data of a class that is kept `days` days is expired, or `None`
    /// when `days` is 0 (keep forever).
    pub fn cutoff(now: DateTime<Utc>, days: u32) -> Option<DateTime<Utc>> {
        (days > 0).then(|| now - chrono::Duration::days(days as i64))
    }
}

pub struct RetentionStore {
    pool: PgPool,
}

impl RetentionStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Every policy, in the order of [`class::ALL`] (classes with no row are absent).
    pub async fn get_all(&self) -> Result<Vec<RetentionPolicy>> {
        let mut rows = sqlx::query_as::<_, RetentionPolicy>(&format!(
            "SELECT {POLICY_COLUMNS} FROM retention_policies"
        ))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to read retention policies: {e}")))?;
        rows.sort_by_key(|p| {
            class::ALL
                .iter()
                .position(|c| *c == p.data_class)
                .unwrap_or(usize::MAX)
        });
        Ok(rows)
    }

    pub async fn get(&self, data_class: &str) -> Result<Option<RetentionPolicy>> {
        sqlx::query_as::<_, RetentionPolicy>(&format!(
            "SELECT {POLICY_COLUMNS} FROM retention_policies WHERE data_class = $1"
        ))
        .bind(data_class)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to read retention policy: {e}")))
    }

    /// Create or replace the policy of `data_class`. Fails with `Error::Validation` for an
    /// unknown class, a value out of range, a guarded class below 365 days, an empty or
    /// over-long legal basis, or over-long notes.
    pub async fn set(
        &self,
        data_class: &str,
        retain_days: i64,
        legal_basis: &str,
        notes: Option<&str>,
        updated_by: Option<Uuid>,
    ) -> Result<RetentionPolicy> {
        validate_days(data_class, retain_days)?;
        let basis = legal_basis.trim();
        if basis.is_empty() || basis.len() > MAX_BASIS_LEN {
            return Err(Error::Validation(format!(
                "legal_basis is required and at most {MAX_BASIS_LEN} characters"
            )));
        }
        let notes = notes.map(str::trim).filter(|n| !n.is_empty());
        if notes.is_some_and(|n| n.len() > MAX_NOTES_LEN) {
            return Err(Error::Validation(format!(
                "notes are at most {MAX_NOTES_LEN} characters"
            )));
        }
        sqlx::query_as::<_, RetentionPolicy>(&format!(
            "INSERT INTO retention_policies (data_class, retain_days, legal_basis, notes, updated_at, updated_by) \
             VALUES ($1, $2, $3, $4, NOW(), $5) \
             ON CONFLICT (data_class) DO UPDATE SET retain_days = EXCLUDED.retain_days, \
                 legal_basis = EXCLUDED.legal_basis, notes = EXCLUDED.notes, \
                 updated_at = EXCLUDED.updated_at, updated_by = EXCLUDED.updated_by \
             RETURNING {POLICY_COLUMNS}"
        ))
        .bind(data_class)
        .bind(retain_days as i32)
        .bind(basis)
        .bind(notes)
        .bind(updated_by)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to store retention policy: {e}")))
    }

    /// The schedule for this run: the table over `config` (see [`RetentionSchedule`]). An
    /// unreadable table is an error, never a silent fallback to shorter retention.
    pub async fn schedule(&self, config: &RetentionConfig) -> Result<RetentionSchedule> {
        let policies = self.get_all().await?;
        Ok(RetentionSchedule::from_policies(
            &policies,
            RetentionSchedule::from_config(config),
        ))
    }

    /// The oldest moment the audit log is still kept (`now` minus the `audit_log` class's days),
    /// or `None` when the log is kept forever. The event feed and the log-stream worker treat a
    /// position older than this as expired: the rows before it may already be gone.
    pub async fn audit_floor(
        &self,
        config: &RetentionConfig,
        now: DateTime<Utc>,
    ) -> Result<Option<DateTime<Utc>>> {
        let schedule = self.schedule(config).await?;
        Ok(RetentionSchedule::cutoff(now, schedule.audit_log))
    }

    /// Delete Health idempotency keys that expired before `cutoff` (`idempotency_keys`).
    pub async fn purge_idempotency_keys(&self, cutoff: DateTime<Utc>) -> Result<u64> {
        let r = sqlx::query("DELETE FROM health_idempotency WHERE expires_at < $1")
            .bind(cutoff)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to purge idempotency keys: {e}")))?;
        Ok(r.rows_affected())
    }

    /// Delete closed recovery attempts resolved (or, never resolved, created) before `cutoff`
    /// (`recovery_attempts`). Pending attempts stay.
    pub async fn purge_recovery_attempts(&self, cutoff: DateTime<Utc>) -> Result<u64> {
        let r = sqlx::query(
            "DELETE FROM recovery_attempts \
             WHERE status <> 'pending' AND COALESCE(resolved_at, created_at) < $1",
        )
        .bind(cutoff)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to purge recovery attempts: {e}")))?;
        Ok(r.rows_affected())
    }

    /// Forget sign-in addresses last seen before `cutoff` (`known_ips`).
    pub async fn purge_known_ips(&self, cutoff: DateTime<Utc>) -> Result<u64> {
        let r = sqlx::query("DELETE FROM user_known_ips WHERE last_seen < $1")
            .bind(cutoff)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to purge known IPs: {e}")))?;
        Ok(r.rows_affected())
    }

    /// Scrub the contact address of every setup link that ended before `cutoff` (`setup_links`):
    /// `contact_email` becomes `NULL` and `contact_scrubbed_at` is stamped; the row stays.
    pub async fn purge_setup_link_contacts(&self, cutoff: DateTime<Utc>) -> Result<u64> {
        let r = sqlx::query(
            "UPDATE setup_links SET contact_email = NULL, contact_scrubbed_at = NOW() \
              WHERE contact_email IS NOT NULL AND revoked_at IS NOT NULL AND revoked_at < $1",
        )
        .bind(cutoff)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to scrub setup link contacts: {e}")))?;
        Ok(r.rows_affected())
    }

    /// Delete the directory users and groups the IdP deleted before `cutoff`
    /// (`scim_deleted_resources`); their member rows and queue rows go with them. Returns the rows
    /// removed.
    pub async fn purge_scim_deleted_resources(&self, cutoff: DateTime<Utc>) -> Result<u64> {
        let users =
            sqlx::query("DELETE FROM scim_users WHERE deleted_at IS NOT NULL AND deleted_at < $1")
                .bind(cutoff)
                .execute(&self.pool)
                .await
                .map_err(|e| {
                    Error::Storage(format!("Failed to purge deleted directory users: {e}"))
                })?;
        let groups =
            sqlx::query("DELETE FROM scim_groups WHERE deleted_at IS NOT NULL AND deleted_at < $1")
                .bind(cutoff)
                .execute(&self.pool)
                .await
                .map_err(|e| {
                    Error::Storage(format!("Failed to purge deleted directory groups: {e}"))
                })?;
        Ok(users.rows_affected() + groups.rows_affected())
    }

    /// Delete the failed-request records of directories older than `cutoff`
    /// (`scim_request_errors`).
    pub async fn purge_scim_request_errors(&self, cutoff: DateTime<Utc>) -> Result<u64> {
        let r = sqlx::query("DELETE FROM scim_request_errors WHERE at < $1")
            .bind(cutoff)
            .execute(&self.pool)
            .await
            .map_err(|e| {
                Error::Storage(format!("Failed to purge directory request errors: {e}"))
            })?;
        Ok(r.rows_affected())
    }

    /// Delete magic-link tokens that expired more than `days` days ago.
    pub async fn purge_one_time_tokens(&self, days: u32) -> Result<u64> {
        let r = sqlx::query(
            "DELETE FROM one_time_tokens WHERE expires_at < NOW() - make_interval(days => $1)",
        )
        .bind(days as i32)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to clean up one-time tokens: {e}")))?;
        Ok(r.rows_affected())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(class: &str, days: i32) -> RetentionPolicy {
        RetentionPolicy {
            data_class: class.to_string(),
            retain_days: days,
            legal_basis: "test".to_string(),
            notes: None,
            updated_at: Utc::now(),
            updated_by: None,
        }
    }

    #[test]
    fn guard_rejects_short_log_retention_only() {
        for c in [class::AUDIT_LOG, class::LOGIN_HISTORY] {
            assert!(validate_days(c, 364).is_err(), "{c} 364");
            assert!(validate_days(c, 1).is_err(), "{c} 1");
            assert!(validate_days(c, -1).is_err(), "{c} -1");
            assert!(validate_days(c, 365).is_ok(), "{c} 365");
            assert!(validate_days(c, 0).is_ok(), "{c} forever");
        }
        assert!(validate_days(class::TEMP_DATA, 1).is_ok());
        assert!(validate_days(class::TEMP_DATA, 36_501).is_err());
        assert!(validate_days("nonsense", 10).is_err());
    }

    #[test]
    fn config_fallback_applies_the_one_year_floor() {
        let schedule = RetentionSchedule::from_config(&RetentionConfig::default());
        assert_eq!(schedule.login_history, 365, "config default is 90");
        assert_eq!(schedule.audit_log, 365);
        assert_eq!(schedule.expired_sessions, 30);
        assert_eq!(schedule.inactive_accounts, 730);
        assert_eq!(schedule.deleted_account_tombstone, 365);
        assert_eq!(schedule.merge_snapshots, 90);
        assert_eq!(schedule.invitations, 90);
        assert_eq!(schedule.otp_challenges, 1);
    }

    #[test]
    fn contact_data_classes_are_known_unguarded_and_overridable() {
        for c in [
            class::MERGE_SNAPSHOTS,
            class::INVITATIONS,
            class::OTP_CHALLENGES,
            class::IDEMPOTENCY_KEYS,
            class::RECOVERY_ATTEMPTS,
            class::KNOWN_IPS,
            class::SETUP_LINKS,
            class::SCIM_DELETED_RESOURCES,
            class::SCIM_REQUEST_ERRORS,
        ] {
            assert!(class::ALL.contains(&c), "{c}");
            assert!(!is_guarded(c), "{c} has no one-year floor");
            assert!(validate_days(c, 1).is_ok(), "{c} 1");
            assert!(validate_days(c, 0).is_ok(), "{c} forever");
            assert!(validate_days(c, 36_501).is_err(), "{c} over the maximum");
        }
        let fallback = RetentionSchedule::from_config(&RetentionConfig::default());
        let s = RetentionSchedule::from_policies(
            &[
                policy(class::MERGE_SNAPSHOTS, 30),
                policy(class::INVITATIONS, 0),
                policy(class::OTP_CHALLENGES, 3),
            ],
            fallback,
        );
        assert_eq!(s.days(class::MERGE_SNAPSHOTS), Some(30));
        assert_eq!(s.days(class::INVITATIONS), Some(0));
        assert_eq!(s.days(class::OTP_CHALLENGES), Some(3));
    }

    #[test]
    fn the_class_is_known_unguarded_and_overridable_and_all_has_seventeen() {
        assert_eq!(class::ALL.len(), 17);
        assert_eq!(class::ALL[14], class::SETUP_LINKS);
        assert_eq!(class::ALL[15], class::SCIM_DELETED_RESOURCES);
        assert_eq!(class::ALL[16], class::SCIM_REQUEST_ERRORS);
        let unique: std::collections::BTreeSet<_> = class::ALL.iter().collect();
        assert_eq!(unique.len(), 17, "no class twice");
        assert!(!is_guarded(class::SETUP_LINKS));
        assert!(validate_days(class::SETUP_LINKS, 0).is_ok());
        assert!(validate_days(class::SETUP_LINKS, 7).is_ok());
        assert!(validate_days(class::SETUP_LINKS, 36_501).is_err());
        let fallback = RetentionSchedule::from_config(&RetentionConfig::default());
        let s = RetentionSchedule::from_policies(&[policy(class::SETUP_LINKS, 10)], fallback);
        assert_eq!(s.days(class::SETUP_LINKS), Some(10));
        assert_eq!(s.setup_links, 10);
    }

    #[test]
    fn a_missing_policy_row_falls_back_to_thirty_days() {
        let fallback = RetentionSchedule::from_config(&RetentionConfig::default());
        assert_eq!(fallback.setup_links, 30);
        assert_eq!(DEFAULT_SETUP_LINK_DAYS, 30);
        let s = RetentionSchedule::from_policies(&[policy(class::KNOWN_IPS, 5)], fallback);
        assert_eq!(s.days(class::SETUP_LINKS), Some(30), "no row: the default");
    }

    #[test]
    fn rows_override_the_fallback_and_missing_classes_keep_it() {
        let fallback = RetentionSchedule::from_config(&RetentionConfig::default());
        let policies = [
            policy(class::EXPIRED_SESSIONS, 7),
            policy(class::INACTIVE_ACCOUNTS, 0),
            // A value that bypassed the guard is raised, not obeyed.
            policy(class::AUDIT_LOG, 10),
            policy("unknown_class", 5),
        ];
        let s = RetentionSchedule::from_policies(&policies, fallback);
        assert_eq!(s.expired_sessions, 7);
        assert_eq!(s.inactive_accounts, 0);
        assert_eq!(s.audit_log, 365);
        assert_eq!(s.temp_data, fallback.temp_data);
        assert_eq!(s.days(class::EXPIRED_SESSIONS), Some(7));
        assert_eq!(s.days("unknown_class"), None);
        assert_eq!(
            RetentionSchedule::from_policies(&[], fallback),
            fallback,
            "an empty table is the config"
        );
    }

    #[test]
    fn cutoff_is_none_for_forever() {
        let now = Utc::now();
        assert_eq!(RetentionSchedule::cutoff(now, 0), None);
        assert_eq!(
            RetentionSchedule::cutoff(now, 2),
            Some(now - chrono::Duration::days(2))
        );
    }
}
