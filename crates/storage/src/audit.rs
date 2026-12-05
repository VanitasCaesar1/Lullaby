//! Audit log and login history storage

use chrono::{DateTime, SecondsFormat, Utc};
use lullaby_common::audit::{
    key as audit_key, stamp_event_type, AuditContext, AuditEvent, StoredAuditEvent,
    EVENT_TYPE_CONFIGURATION,
};
use lullaby_common::webhook::HookEvent;
use lullaby_common::{
    AuditAction, AuditLog, Error, LoginAttempt, LoginFailureReason, LoginMethod, Result,
    TwoFactorMethod,
};
use serde::Serialize;
use serde_json::Value;
use sqlx::{PgConnection, PgPool, Postgres, QueryBuilder};
use uuid::Uuid;

/// `audit_logs.action` of events that do not come from an `AuditLog`. The legacy readers
/// (`get_user_audit_logs`, `list`) skip these rows: `AuditAction` has no variant for them.
pub const V2_ACTION: &str = "v2_event";
/// Longest an audit write waits for the chain head before failing (see `record_event`), unless
/// [`AuditStore::with_chain_lock_timeout_secs`] says otherwise.
pub const DEFAULT_CHAIN_LOCK_TIMEOUT_SECS: u64 = 5;
const DEFAULT_PAGE: usize = 50;
const MAX_PAGE: usize = 500;
/// Largest `export_events` result.
pub const MAX_EXPORT: usize = 10_000;
/// `verify_chain` stops after this many rows and says so in the report.
pub const MAX_VERIFY_ROWS: u64 = 2_000_000;
const VERIFY_BATCH: i64 = 1_000;
const FEED_DEFAULT_PAGE: usize = 50;
const FEED_MAX_PAGE: usize = 100;
/// How far past its start one feed call reads.
const FEED_WINDOW: chrono::Duration = chrono::Duration::days(1);
/// The columns of a stored event, in `EventRow` order.
const EVENT_SELECT: &str = "SELECT id, COALESCE(key, 'Legacy.' || action) AS key, timestamp, \
     user_id, action, actor, targets, context, organization_id, result, error, metadata, \
     details, encode(hash, 'hex') AS hash, encode(prev_hash, 'hex') AS prev_hash";
const LEGACY_BATCH: i64 = 500;
/// `maintenance_runs.name` of [`AuditStore::redact_legacy_audit_details`].
pub const REDACT_LEGACY_DETAILS_RUN: &str = "redact_legacy_audit_details";

/// What [`AuditStore::redact_legacy_audit_details`] did.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct LegacyRedaction {
    /// True when an earlier run had finished: nothing was read or written.
    pub already_done: bool,
    /// Unchained rows with an `@` or a `+` in `details` that were looked at.
    pub scanned: u64,
    /// Rows whose `details` changed.
    pub redacted: u64,
    /// Chained rows (`hash IS NOT NULL`) with an `@` or a `+` in `details`, left alone.
    pub chained_skipped: u64,
}

pub const EMAIL_PLACEHOLDER: &str = "<email>";
pub const PHONE_PLACEHOLDER: &str = "<phone>";

fn is_email_local(b: u8) -> bool {
    // Bytes of 0x80 and above are parts of multi-byte characters: an internationalised local
    // part is redacted whole rather than left half visible.
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-') || b >= 0x80
}

fn is_email_domain(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

/// Length of the domain at the start of `run` (the characters after an `@`), or `None` when it
/// is not one: at least two labels, none empty, the last starting with two or more letters.
/// Trailing dots and hyphens (sentence punctuation) are not part of it.
fn email_domain_len(run: &[u8]) -> Option<usize> {
    let cut = run.windows(2).position(|w| w == b"..").unwrap_or(run.len());
    let mut d = &run[..cut];
    while let [rest @ .., b'.' | b'-'] = d {
        d = rest;
    }
    if d.first() == Some(&b'.') {
        return None;
    }
    let last_dot = d.iter().rposition(|&b| b == b'.')?;
    let letters = d[last_dot + 1..]
        .iter()
        .take_while(|b| b.is_ascii_alphabetic())
        .count();
    (letters >= 2).then_some(last_dot + 1 + letters)
}

/// Replace every e-mail address in `text` with `<email>`. An address is
/// `[A-Za-z0-9._%+-]+@label(.label)*.tld` with an ASCII domain whose tld has at least two
/// letters; the local part may also hold non-ASCII characters. Other text is copied unchanged.
/// Idempotent.
pub fn redact_emails(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let (mut copied, mut i) = (0, 0);
    while i < bytes.len() {
        if bytes[i] != b'@' {
            i += 1;
            continue;
        }
        let mut start = i;
        while start > copied && is_email_local(bytes[start - 1]) {
            start -= 1;
        }
        let domain_start = i + 1;
        let mut domain_end = domain_start;
        while domain_end < bytes.len() && is_email_domain(bytes[domain_end]) {
            domain_end += 1;
        }
        match email_domain_len(&bytes[domain_start..domain_end]) {
            Some(len) if start < i => {
                out.push_str(&text[copied..start]);
                out.push_str(EMAIL_PLACEHOLDER);
                copied = domain_start + len;
                i = copied;
            }
            _ => i += 1,
        }
    }
    out.push_str(&text[copied..]);
    out
}

/// Replace every E.164 phone number in `text` (`+`, a non-zero digit, then 7 to 14 more digits,
/// as a whole run of digits) with `<phone>`. A longer run of digits is not a phone number and is
/// left alone. Idempotent.
pub fn redact_phones(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let (mut copied, mut i) = (0, 0);
    while i < bytes.len() {
        if bytes[i] != b'+' {
            i += 1;
            continue;
        }
        let digits = bytes[i + 1..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if (8..=15).contains(&digits) && bytes[i + 1] != b'0' {
            out.push_str(&text[copied..i]);
            out.push_str(PHONE_PLACEHOLDER);
            copied = i + 1 + digits;
            i = copied;
        } else {
            i += 1;
        }
    }
    out.push_str(&text[copied..]);
    out
}

/// E-mail addresses first (an address may contain `+digits`), then phone numbers.
pub fn redact_pii(text: &str) -> String {
    redact_phones(&redact_emails(text))
}

/// A hook an audit row fires, held until the transaction that wrote the row commits
/// ([`AuditStore::record_event_in`], [`AuditStore::dispatch_pending`]).
#[derive(Debug, Clone)]
pub struct PendingHook {
    hook: HookEvent,
    event: AuditEvent,
    created_at: DateTime<Utc>,
}

pub struct AuditStore {
    pool: PgPool,
    /// Told about events that fire a hook, after their row commits. `None` (the `new`
    /// default): no hooks.
    hooks: Option<std::sync::Arc<dyn crate::webhooks::HookDispatcher>>,
    /// Seconds an audit write waits for the chain head (see `record_event`).
    chain_lock_timeout_secs: u64,
}

/// The newest successful sign-in of a user (`AuditStore::last_successful`).
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct LastSuccessfulLogin {
    pub created_at: DateTime<Utc>,
    /// ISO country code from GeoIP; `None` when it was not known.
    pub country_code: Option<String>,
    pub ip: String,
}

/// Aggregated login statistics for the last 24 hours (used by Prometheus metrics)
pub struct LoginStats24h {
    pub success: u64,
    pub failed: u64,
    pub by_method: Vec<(String, u64)>,
    pub by_failure_reason: Vec<(String, u64)>,
    pub by_app_source: Vec<(String, u64)>,
}

impl AuditStore {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            hooks: None,
            chain_lock_timeout_secs: DEFAULT_CHAIN_LOCK_TIMEOUT_SECS,
        }
    }

    /// How long a write waits for the chain head before it fails (default
    /// [`DEFAULT_CHAIN_LOCK_TIMEOUT_SECS`]). The test harness raises it: every test of one
    /// database writes through the same head row, over a link of ~30 ms a round trip.
    pub fn with_chain_lock_timeout_secs(mut self, secs: u64) -> Self {
        self.chain_lock_timeout_secs = secs.max(1);
        self
    }

    /// Report hook-firing events to `hooks` after they are stored (`Storage::audit` does).
    pub fn with_hooks(
        mut self,
        hooks: std::sync::Arc<dyn crate::webhooks::HookDispatcher>,
    ) -> Self {
        self.hooks = Some(hooks);
        self
    }

    // ==================== Login Attempts ====================

    /// Record a login attempt
    pub async fn record_login(&self, attempt: &LoginAttempt) -> Result<()> {
        sqlx::query(
            "INSERT INTO login_attempts (id, user_id, email, success, failure_reason, \
                 ip_address, user_agent, country, city, timestamp, two_factor_used, \
                 login_method, client_id, app_source, country_code, device_key) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)",
        )
        .bind(attempt.id)
        .bind(attempt.user_id)
        .bind(&attempt.email)
        .bind(attempt.success)
        .bind(attempt.failure_reason.map(failure_reason_to_str))
        .bind(&attempt.ip_address)
        .bind(&attempt.user_agent)
        .bind(&attempt.country)
        .bind(&attempt.city)
        .bind(attempt.timestamp)
        .bind(attempt.two_factor_used.map(tfa_to_str))
        .bind(attempt.login_method.map(login_method_to_str))
        .bind(&attempt.client_id)
        .bind(&attempt.app_source)
        .bind(&attempt.country_code)
        .bind(&attempt.device_key)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to store login attempt: {}", e)))?;
        Ok(())
    }

    /// Distinct, non-empty country codes of the user's successful sign-ins at or after `since`.
    /// Rows with no code (no GeoIP at the time, or written without one) are left out.
    pub async fn successful_countries_since(
        &self,
        user_id: Uuid,
        since: DateTime<Utc>,
    ) -> Result<Vec<String>> {
        sqlx::query_scalar(
            "SELECT DISTINCT country_code FROM login_attempts \
             WHERE user_id = $1 AND success = TRUE AND timestamp >= $2 \
               AND country_code IS NOT NULL AND country_code <> ''",
        )
        .bind(user_id)
        .bind(since)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to read login countries: {}", e)))
    }

    /// The user's most recent successful sign-in, if any.
    pub async fn last_successful(&self, user_id: Uuid) -> Result<Option<LastSuccessfulLogin>> {
        sqlx::query_as::<_, LastSuccessfulLogin>(
            "SELECT timestamp AS created_at, country_code, ip_address AS ip \
             FROM login_attempts WHERE user_id = $1 AND success = TRUE \
             ORDER BY timestamp DESC LIMIT 1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to read last login: {}", e)))
    }

    /// Get login history for a user (most recent first)
    pub async fn get_user_login_history(
        &self,
        user_id: Uuid,
        limit: usize,
    ) -> Result<Vec<LoginAttempt>> {
        let rows = sqlx::query_as::<_, LoginAttemptRow>(
            "SELECT * FROM login_attempts WHERE user_id = $1 ORDER BY timestamp DESC LIMIT $2",
        )
        .bind(user_id)
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get login history: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.into()).collect())
    }

    /// One page of a user's sign-in attempts, newest first, older than `before` when given.
    pub async fn get_user_login_history_page(
        &self,
        user_id: Uuid,
        before: Option<DateTime<Utc>>,
        limit: usize,
    ) -> Result<Vec<LoginAttempt>> {
        let rows = sqlx::query_as::<_, LoginAttemptRow>(
            "SELECT * FROM login_attempts WHERE user_id = $1 \
                 AND ($2::timestamptz IS NULL OR timestamp < $2) \
                 ORDER BY timestamp DESC LIMIT $3",
        )
        .bind(user_id)
        .bind(before)
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get login history: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.into()).collect())
    }

    // ==================== Audit Logs ====================

    /// Record an audit log entry. Delegates to `record_event`, so every legacy call is keyed
    /// (`AuditAction::key`) and hash-chained.
    pub async fn record_audit(&self, log: &AuditLog) -> Result<()> {
        self.record_event(&AuditEvent::from(log)).await
    }

    /// Append `event` to the audit log and the tamper-evident chain.
    ///
    /// In one transaction: lock the single `audit_chain_head` row, read the previous hash, set
    /// `timestamp = max(event.timestamp, head.timestamp + 1 microsecond)` (so `(timestamp, id)`
    /// order is chain order), compute `hash = sha256(prev_hash || canonical_json(row))` in the
    /// database (`sha256()`; no hashing crate is needed here), insert the row and move the head.
    /// Writers serialize on the head row only and wait at most the chain lock timeout (5 s by default).
    ///
    /// The brief asked for `FOR UPDATE SKIP LOCKED`; that returns no row while another writer
    /// holds the head, which would force a retry loop around every audit write. A plain
    /// `FOR UPDATE` blocks until the head is free, which is the same serialization.
    pub async fn record_event(&self, event: &AuditEvent) -> Result<()> {
        let ctx = |what: &'static str| {
            move |e: sqlx::Error| {
                Error::Storage(format!("Failed to store audit event ({what}): {e}"))
            }
        };
        let mut tx = self.pool.begin().await.map_err(ctx("begin"))?;
        let pending = self.record_event_in(&mut tx, event).await?;
        tx.commit().await.map_err(ctx("commit"))?;
        // The one place hook events are emitted for a self-contained write: after the commit, so
        // a hook never announces a row that rolled back. A failing dispatcher cannot fail the
        // audit write.
        if let Some(pending) = pending {
            self.dispatch_pending(pending).await;
        }
        Ok(())
    }

    /// [`Self::record_event`] on the caller's transaction, for a change that must be atomic with
    /// its audit row (a directory deactivation). It locks the single `audit_chain_head` row until
    /// the caller commits, and its `SET LOCAL lock_timeout` lasts to the end of that transaction,
    /// so call it **as the last statement before the commit**.
    ///
    /// It never dispatches a hook. When the key fires one it returns it as a [`PendingHook`], and
    /// the caller hands that to [`Self::dispatch_pending`] after its own commit; a rollback drops
    /// it, so a hook never announces a row that was not stored.
    pub async fn record_event_in(
        &self,
        conn: &mut PgConnection,
        event: &AuditEvent,
    ) -> Result<Option<PendingHook>> {
        if !audit_key::is_valid(&event.key) {
            return Err(Error::Validation("invalid audit key".to_string()));
        }
        let ctx = |what: &'static str| {
            move |e: sqlx::Error| {
                Error::Storage(format!("Failed to store audit event ({what}): {e}"))
            }
        };
        let mut row = NewRow::from_event(event)?;

        sqlx::query(&format!(
            "SET LOCAL lock_timeout = '{}s'",
            self.chain_lock_timeout_secs
        ))
        .execute(&mut *conn)
        .await
        .map_err(ctx("lock timeout"))?;
        let head: (Option<Vec<u8>>, Option<DateTime<Utc>>) = sqlx::query_as(
            "SELECT last_hash, last_timestamp FROM audit_chain_head WHERE id = TRUE FOR UPDATE",
        )
        .fetch_one(&mut *conn)
        .await
        .map_err(ctx("chain head"))?;
        let (prev_hash, last_ts) = head;

        if let Some(last) = last_ts {
            let floor = last + chrono::Duration::microseconds(1);
            if row.timestamp < floor {
                row.timestamp = floor;
            }
        }
        let mut buf = prev_hash.clone().unwrap_or_default();
        buf.extend_from_slice(row.chain_payload().as_bytes());
        let (hash,): (Vec<u8>,) = sqlx::query_as("SELECT sha256($1::bytea)")
            .bind(&buf)
            .fetch_one(&mut *conn)
            .await
            .map_err(ctx("hash"))?;

        sqlx::query(
            "INSERT INTO audit_logs (id, user_id, action, ip_address, user_agent, details, \
                 timestamp, key, actor, targets, context, organization_id, result, error, \
                 metadata, prev_hash, hash) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)",
        )
        .bind(row.id)
        .bind(row.user_id)
        .bind(&row.action)
        .bind(&row.ip_address)
        .bind(&row.user_agent)
        .bind(&row.details)
        .bind(row.timestamp)
        .bind(&row.key)
        .bind(&row.actor)
        .bind(&row.targets)
        .bind(&row.context)
        .bind(row.organization_id)
        .bind(&row.result)
        .bind(&row.error)
        .bind(&row.metadata)
        .bind(&prev_hash)
        .bind(&hash)
        .execute(&mut *conn)
        .await
        .map_err(ctx("insert"))?;

        sqlx::query(
            "UPDATE audit_chain_head SET last_hash = $1, last_timestamp = $2, last_id = $3 \
                 WHERE id = TRUE",
        )
        .bind(&hash)
        .bind(row.timestamp)
        .bind(row.id)
        .execute(&mut *conn)
        .await
        .map_err(ctx("move head"))?;
        Ok(HookEvent::for_audit_key(&row.key)
            .filter(|hook| hook.fires_for(event.result))
            .map(|hook| PendingHook {
                hook,
                event: event.clone(),
                created_at: row.timestamp,
            }))
    }

    /// Tell the hook dispatcher about a row [`Self::record_event_in`] stored, after the caller's
    /// transaction committed. Without a dispatcher this does nothing.
    pub async fn dispatch_pending(&self, pending: PendingHook) {
        if let Some(hooks) = &self.hooks {
            hooks
                .dispatch(pending.hook, &pending.event, pending.created_at)
                .await;
        }
    }

    /// Get audit logs for a user (most recent first). Legacy shape: v2-only events are skipped.
    pub async fn get_user_audit_logs(&self, user_id: Uuid, limit: usize) -> Result<Vec<AuditLog>> {
        let rows = sqlx::query_as::<_, AuditLogRow>(
            "SELECT id, user_id, action, ip_address, user_agent, details, timestamp \
                 FROM audit_logs WHERE user_id = $1 AND action <> $3 \
                 ORDER BY timestamp DESC LIMIT $2",
        )
        .bind(user_id)
        .bind(limit as i64)
        .bind(V2_ACTION)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get audit logs: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.into()).collect())
    }

    /// One page of a user's audit log, newest first, older than `before` when given.
    pub async fn get_user_audit_logs_page(
        &self,
        user_id: Uuid,
        before: Option<DateTime<Utc>>,
        limit: usize,
    ) -> Result<Vec<AuditLog>> {
        let rows = sqlx::query_as::<_, AuditLogRow>(
            "SELECT id, user_id, action, ip_address, user_agent, details, timestamp \
                 FROM audit_logs WHERE user_id = $1 AND action <> $3 \
                 AND ($4::timestamptz IS NULL OR timestamp < $4) \
                 ORDER BY timestamp DESC LIMIT $2",
        )
        .bind(user_id)
        .bind(limit as i64)
        .bind(V2_ACTION)
        .bind(before)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get audit logs: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.into()).collect())
    }

    /// List all audit logs (most recent first, up to limit). Legacy shape: v2-only events are
    /// skipped; use `list_events` for those.
    pub async fn list(&self, limit: usize) -> Result<Vec<AuditLog>> {
        let rows = sqlx::query_as::<_, AuditLogRow>(
            "SELECT id, user_id, action, ip_address, user_agent, details, timestamp \
                 FROM audit_logs WHERE action <> $2 ORDER BY timestamp DESC LIMIT $1",
        )
        .bind(limit as i64)
        .bind(V2_ACTION)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to list audit logs: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.into()).collect())
    }

    /// One page of the legacy audit log as a security feed, newest first, with the account's
    /// email and a severity (`warning` for failures, locks and suspensions, `critical` for
    /// deletions and impersonation, otherwise `info`), and the number of matches in total.
    /// `user_id` limits it to one account, `severity` to one class.
    pub async fn security_events_page(
        &self,
        user_id: Option<Uuid>,
        severity: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<(Vec<SecurityEventRow>, usize)> {
        const EVENTS: &str = "WITH ev AS (\
            SELECT a.id, a.user_id, a.action, a.ip_address, a.user_agent, a.details, \
                   a.timestamp, u.email AS user_email, \
                   CASE WHEN a.action LIKE '%failed%' OR a.action LIKE '%locked%' \
                             OR a.action LIKE '%suspended%' THEN 'warning' \
                        WHEN a.action LIKE '%deleted%' OR a.action LIKE '%impersonat%' \
                             THEN 'critical' \
                        ELSE 'info' END AS severity \
            FROM audit_logs a LEFT JOIN users u ON u.id = a.user_id \
            WHERE a.action <> $1 AND ($2::uuid IS NULL OR a.user_id = $2)) ";
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to list security events: {}", e));
        let total: (i64,) = sqlx::query_as(&format!(
            "{EVENTS}SELECT COUNT(*) FROM ev WHERE ($3::text IS NULL OR severity = $3)"
        ))
        .bind(V2_ACTION)
        .bind(user_id)
        .bind(severity)
        .fetch_one(&self.pool)
        .await
        .map_err(ctx)?;
        let rows = sqlx::query_as::<_, SecurityEventDbRow>(&format!(
            "{EVENTS}SELECT id, user_id, action, ip_address, user_agent, details, timestamp, \
                    user_email, severity \
             FROM ev WHERE ($3::text IS NULL OR severity = $3) \
             ORDER BY timestamp DESC, id LIMIT $4 OFFSET $5"
        ))
        .bind(V2_ACTION)
        .bind(user_id)
        .bind(severity)
        .bind(limit as i64)
        .bind(offset as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(ctx)?;
        let events = rows
            .into_iter()
            .map(|r| SecurityEventRow {
                log: r.log.into(),
                user_email: r.user_email,
                severity: r.severity,
            })
            .collect();
        Ok((events, total.0.max(0) as usize))
    }

    /// Sign-in attempts since `since`: `(successful, failed)`, counted in the database.
    pub async fn login_counts_since(&self, since: DateTime<Utc>) -> Result<(usize, usize)> {
        let row: (i64, i64) = sqlx::query_as(
            "SELECT COUNT(*) FILTER (WHERE success), COUNT(*) FILTER (WHERE NOT success) \
             FROM login_attempts WHERE timestamp >= $1",
        )
        .bind(since)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to count login attempts: {}", e)))?;
        Ok((row.0.max(0) as usize, row.1.max(0) as usize))
    }

    // ==================== Audit events (v2) ====================

    /// One page of events, newest first, filtered and keyset-paginated on `(timestamp, id)`.
    pub async fn list_events(&self, filter: &AuditEventFilter) -> Result<AuditEventPage> {
        let limit = if filter.limit == 0 {
            DEFAULT_PAGE
        } else {
            filter.limit.min(MAX_PAGE)
        };
        let mut rows = self.fetch_events(filter, limit + 1).await?;
        let next_cursor = if rows.len() > limit {
            rows.truncate(limit);
            rows.last().map(|e| encode_cursor(e.timestamp, e.id))
        } else {
            None
        };
        Ok(AuditEventPage {
            events: rows,
            next_cursor,
        })
    }

    /// Up to `MAX_EXPORT` events matching `filter` (its `limit` is capped there; 0 means the
    /// cap), newest first, for CSV or JSON export. Same filter and order as `list_events`.
    pub async fn export_events(&self, filter: &AuditEventFilter) -> Result<Vec<StoredAuditEvent>> {
        let limit = if filter.limit == 0 {
            MAX_EXPORT
        } else {
            filter.limit.min(MAX_EXPORT)
        };
        self.fetch_events(filter, limit).await
    }

    async fn fetch_events(
        &self,
        filter: &AuditEventFilter,
        limit: usize,
    ) -> Result<Vec<StoredAuditEvent>> {
        let mut qb: QueryBuilder<Postgres> =
            QueryBuilder::new(format!("{EVENT_SELECT} FROM audit_logs WHERE TRUE"));
        if let Some(prefix) = &filter.key_prefix {
            if !audit_key::is_valid_prefix(prefix) {
                return Err(Error::Validation("invalid key prefix".to_string()));
            }
            qb.push(" AND key LIKE ").push_bind(format!("{prefix}%"));
        }
        if let Some(kind) = &filter.event_type {
            if kind != EVENT_TYPE_CONFIGURATION {
                return Err(Error::Validation("invalid event type".to_string()));
            }
            let keys: Vec<String> = audit_key::CONFIGURATION
                .iter()
                .map(|k| (*k).to_string())
                .collect();
            qb.push(" AND (metadata->>'type' = ")
                .push_bind(EVENT_TYPE_CONFIGURATION)
                .push(" OR key = ANY(")
                .push_bind(keys)
                .push("))");
        }
        if let Some(actor) = &filter.actor_id {
            qb.push(" AND actor->>'id' = ").push_bind(actor.clone());
        }
        if let Some(target) = &filter.target_id {
            qb.push(" AND targets @> jsonb_build_array(jsonb_build_object('id', ")
                .push_bind(target.clone())
                .push("::text))");
        }
        if let Some(org) = filter.organization_id {
            qb.push(" AND organization_id = ").push_bind(org);
        }
        if let Some(since) = filter.since {
            qb.push(" AND timestamp >= ").push_bind(since);
        }
        if let Some(until) = filter.until {
            qb.push(" AND timestamp < ").push_bind(until);
        }
        if let Some(cursor) = &filter.cursor {
            let (ts, id) = decode_cursor(cursor)
                .ok_or_else(|| Error::Validation("invalid cursor".to_string()))?;
            qb.push(" AND (timestamp, id) < (")
                .push_bind(ts)
                .push(", ")
                .push_bind(id)
                .push(")");
        }
        qb.push(" ORDER BY timestamp DESC, id DESC LIMIT ")
            .push_bind(i64::try_from(limit).unwrap_or(i64::MAX));
        let rows = qb
            .build_query_as::<EventRow>()
            .fetch_all(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to list audit events: {}", e)))?;
        Ok(rows.into_iter().map(StoredAuditEvent::from).collect())
    }

    // ==================== Events feed ====================

    /// One page of the event feed: the events after a position, oldest first, in chain order.
    ///
    /// The order is `(timestamp, id)` ascending on `idx_audit_ts_id`. `record_event` sets every
    /// row's timestamp above the chain head's under the head's `FOR UPDATE` lock and moves the
    /// head in the same transaction, so commits are serialized and each new row sorts after every
    /// row committed before it: a reader that has seen position P has seen every row that will
    /// ever sort before P, and a rolled-back write leaves nothing. A position-only cursor
    /// (`c1.<timestamp µs>.<uuid>`, no secret) therefore cannot skip a committed row.
    ///
    /// Where it starts: after `filter.cursor`; else at the first row with `timestamp >=
    /// filter.range_start`; else at the oldest retained row (both is an error). The query reads
    /// only `timestamp <= start + 1 day`, so a poller on a rare event moves through quiet days a
    /// window at a time instead of rescanning them: when the page is not full and the window end
    /// is at or before the chain head's `last_timestamp`, `next_cursor` is the window end (the
    /// largest uuid at that timestamp, so every row there counts as read). The head and the rows
    /// are read in one `REPEATABLE READ` snapshot, so a row that commits meanwhile is above a head
    /// the window end was compared with. `next_cursor` is always present: the last event's
    /// position, the window end, the cursor that was sent when nothing moved, or the head.
    ///
    /// Only rows whose key is in `filter.keys` are returned (rows with no key never are), a row
    /// with `result = error` only when its key is also in `filter.error_ok_keys`, and with
    /// `filter.organization_id` set only that organization's. `limit` is 50 when 0 and at most 100.
    pub async fn events_after(
        &self,
        filter: &EventsAfterFilter,
        limit: usize,
    ) -> Result<EventsFeedPage> {
        if filter.cursor.is_some() && filter.range_start.is_some() {
            return Err(Error::Validation(
                "cursor and range_start are mutually exclusive".to_string(),
            ));
        }
        if filter
            .keys
            .iter()
            .chain(&filter.error_ok_keys)
            .any(|k| !audit_key::is_valid(k))
        {
            return Err(Error::Validation("invalid audit key".to_string()));
        }
        let after = match &filter.cursor {
            Some(c) => Some(
                decode_feed_cursor(c)
                    .ok_or_else(|| Error::Validation("invalid cursor".to_string()))?,
            ),
            None => None,
        };
        let limit = if limit == 0 {
            FEED_DEFAULT_PAGE
        } else {
            limit.min(FEED_MAX_PAGE)
        };
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to read the event feed: {e}"));
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(ctx)?;
        let head_ts: Option<DateTime<Utc>> =
            sqlx::query_scalar("SELECT last_timestamp FROM audit_chain_head WHERE id = TRUE")
                .fetch_optional(&mut *tx)
                .await
                .map_err(ctx)?
                .flatten();
        let oldest: Option<DateTime<Utc>> =
            sqlx::query_scalar("SELECT min(timestamp) FROM audit_logs")
                .fetch_one(&mut *tx)
                .await
                .map_err(ctx)?;
        // Where the window starts: the position sent or the requested time, never before the
        // oldest retained row (an old or empty position would otherwise walk day by day).
        let sent_ts = after.map(|(ts, _)| ts).or(filter.range_start);
        let window_start = match (sent_ts, oldest) {
            (Some(sent), Some(oldest)) => Some(sent.max(oldest)),
            (None, Some(oldest)) => Some(oldest),
            (_, None) => None,
        };
        let window_end = window_start.and_then(|t| t.checked_add_signed(FEED_WINDOW));

        let mut events: Vec<StoredAuditEvent> = Vec::new();
        if let Some(window_end) = window_end {
            let mut qb: QueryBuilder<Postgres> =
                QueryBuilder::new(format!("{EVENT_SELECT} FROM audit_logs WHERE key = ANY("));
            qb.push_bind(filter.keys.clone())
                .push(") AND (result IS DISTINCT FROM 'error' OR key = ANY(")
                .push_bind(filter.error_ok_keys.clone())
                .push("))");
            if let Some(org) = filter.organization_id {
                qb.push(" AND organization_id = ").push_bind(org);
            }
            if let Some((ts, id)) = after {
                qb.push(" AND (timestamp, id) > (")
                    .push_bind(ts)
                    .push(", ")
                    .push_bind(id)
                    .push(")");
            } else if let Some(from) = filter.range_start {
                qb.push(" AND timestamp >= ").push_bind(from);
            }
            qb.push(" AND timestamp <= ")
                .push_bind(window_end)
                .push(" ORDER BY timestamp, id LIMIT ")
                .push_bind(i64::try_from(limit + 1).unwrap_or(i64::MAX));
            let rows = qb
                .build_query_as::<EventRow>()
                .fetch_all(&mut *tx)
                .await
                .map_err(ctx)?;
            events = rows.into_iter().map(StoredAuditEvent::from).collect();
        }
        tx.commit().await.map_err(ctx)?;

        let last_position = |events: &[StoredAuditEvent]| {
            events.last().map(|e| encode_feed_cursor(e.timestamp, e.id))
        };
        let (next_cursor, has_more) = if events.len() > limit {
            events.truncate(limit);
            (last_position(&events), true)
        } else if let Some((end, head)) = window_end.zip(head_ts).filter(|(end, head)| end <= head)
        {
            (Some(encode_feed_cursor(end, Uuid::max())), end < head)
        } else {
            (last_position(&events), false)
        };
        let next_cursor = next_cursor
            .or_else(|| filter.cursor.clone())
            .unwrap_or_else(|| match head_ts {
                Some(head) => encode_feed_cursor(head, Uuid::max()),
                None => encode_feed_cursor(DateTime::UNIX_EPOCH, Uuid::nil()),
            });
        Ok(EventsFeedPage {
            events,
            next_cursor,
            has_more,
        })
    }

    /// One stored event by id, or `None` (never written, or deleted by retention).
    pub async fn event_by_id(pool: &PgPool, id: Uuid) -> Result<Option<StoredAuditEvent>> {
        let row =
            sqlx::query_as::<_, EventRow>(&format!("{EVENT_SELECT} FROM audit_logs WHERE id = $1"))
                .bind(id)
                .fetch_optional(pool)
                .await
                .map_err(|e| Error::Storage(format!("Failed to read an audit event: {e}")))?;
        Ok(row.map(StoredAuditEvent::from))
    }

    /// The feed position just before the oldest retained row: its timestamp and the nil uuid, so
    /// a read after it starts at that row (every row's id sorts above the nil uuid). `None` when
    /// the log is empty. A log-stream worker whose checkpoint is older than the retention floor
    /// skips forward to this.
    pub async fn oldest_feed_position(&self) -> Result<Option<(DateTime<Utc>, Uuid)>> {
        let oldest: Option<DateTime<Utc>> =
            sqlx::query_scalar("SELECT min(timestamp) FROM audit_logs")
                .fetch_one(&self.pool)
                .await
                .map_err(|e| Error::Storage(format!("Failed to read the oldest audit row: {e}")))?;
        Ok(oldest.map(|t| (t, Uuid::nil())))
    }

    /// Walk the chained rows with `from <= timestamp < to` in `(timestamp, id)` order and
    /// check each row's hash and its link to the row before it. Rows without a hash predate
    /// the chain and are counted, not checked. The first chained row of the window is not
    /// linked to anything before it (retention deletes the oldest rows). When the window
    /// reaches the newest chained row, that row's hash must equal the chain head, which
    /// catches a deleted tail.
    ///
    /// Runs in one read-only `REPEATABLE READ` transaction, so a writer committing meanwhile
    /// cannot produce a false break.
    pub async fn verify_chain(
        &self,
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
    ) -> Result<ChainReport> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to verify audit chain: {}", e));
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(ctx)?;

        let mut report = ChainReport::default();
        let mut cursor: Option<(DateTime<Utc>, Uuid)> = None;
        let mut prev_seen: Option<Vec<u8>> = None;
        let mut last_chained: Option<(DateTime<Utc>, Uuid, Vec<u8>)> = None;

        'walk: loop {
            let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
                "SELECT id, user_id, action, key, timestamp, actor, targets, context, \
                     organization_id, result, error, metadata, ip_address, user_agent, details, \
                     prev_hash, hash FROM audit_logs WHERE TRUE",
            );
            if let Some(from) = from {
                qb.push(" AND timestamp >= ").push_bind(from);
            }
            if let Some(to) = to {
                qb.push(" AND timestamp < ").push_bind(to);
            }
            if let Some((ts, id)) = cursor {
                qb.push(" AND (timestamp, id) > (")
                    .push_bind(ts)
                    .push(", ")
                    .push_bind(id)
                    .push(")");
            }
            qb.push(" ORDER BY timestamp, id LIMIT ")
                .push_bind(VERIFY_BATCH);
            let rows: Vec<ChainRow> = qb
                .build_query_as::<ChainRow>()
                .fetch_all(&mut *tx)
                .await
                .map_err(ctx)?;
            if rows.is_empty() {
                break;
            }
            cursor = rows.last().map(|r| (r.timestamp, r.id));

            // Hash the batch in the database: one round trip for up to VERIFY_BATCH rows.
            let mut inputs: Vec<Vec<u8>> = Vec::with_capacity(rows.len());
            for r in &rows {
                let mut buf = r.prev_hash.clone().unwrap_or_default();
                buf.extend_from_slice(r.chain_payload().as_bytes());
                inputs.push(buf);
            }
            let expected: Vec<(Vec<u8>,)> = sqlx::query_as(
                "SELECT sha256(t.b) FROM unnest($1::bytea[]) WITH ORDINALITY AS t(b, n) ORDER BY t.n",
            )
            .bind(&inputs)
            .fetch_all(&mut *tx)
            .await
            .map_err(ctx)?;

            for (r, (want,)) in rows.iter().zip(expected) {
                let Some(stored) = &r.hash else {
                    report.unchained += 1;
                    continue;
                };
                if report.checked >= MAX_VERIFY_ROWS {
                    report.truncated = true;
                    break 'walk;
                }
                let reason = if *stored != want {
                    Some("hash_mismatch")
                } else if prev_seen.is_some() && r.prev_hash != prev_seen {
                    Some("chain_broken")
                } else {
                    None
                };
                if let Some(reason) = reason {
                    report.first_break = Some(ChainBreak {
                        id: r.id,
                        timestamp: r.timestamp,
                        reason: reason.to_string(),
                    });
                    break 'walk;
                }
                report.checked += 1;
                if report.first_hash.is_none() {
                    report.first_hash = Some(to_hex(stored));
                }
                prev_seen = Some(stored.clone());
                last_chained = Some((r.timestamp, r.id, stored.clone()));
            }
        }

        if report.first_break.is_none() && !report.truncated {
            if let Some((ts, id, hash)) = &last_chained {
                let newer: (bool,) = sqlx::query_as(
                    "SELECT EXISTS (SELECT 1 FROM audit_logs WHERE hash IS NOT NULL \
                         AND (timestamp, id) > ($1, $2))",
                )
                .bind(ts)
                .bind(id)
                .fetch_one(&mut *tx)
                .await
                .map_err(ctx)?;
                if !newer.0 {
                    let head: (Option<Vec<u8>>,) =
                        sqlx::query_as("SELECT last_hash FROM audit_chain_head WHERE id = TRUE")
                            .fetch_one(&mut *tx)
                            .await
                            .map_err(ctx)?;
                    let matches = head.0.as_deref() == Some(hash.as_slice());
                    report.head_matches = Some(matches);
                    if !matches {
                        report.first_break = Some(ChainBreak {
                            id: *id,
                            timestamp: *ts,
                            reason: "head_mismatch".to_string(),
                        });
                    }
                }
            }
        }
        if let Some((_, _, h)) = &last_chained {
            report.last_hash = Some(to_hex(h));
        }
        report.ok = report.first_break.is_none() && !report.truncated;
        tx.rollback().await.map_err(ctx)?;
        Ok(report)
    }

    // ==================== Rate Limiting ====================
    // Uses temp_data table for sliding window rate limits

    /// Check and increment rate limit for an IP address
    pub async fn check_ip_rate_limit(
        &self,
        ip: &str,
        window_secs: u64,
        max_attempts: u32,
    ) -> Result<(bool, u32)> {
        self.check_rate_limit(&format!("rate_limit:ip:{}", ip), window_secs, max_attempts)
            .await
    }

    /// Check and increment rate limit for an email
    pub async fn check_email_rate_limit(
        &self,
        email: &str,
        window_secs: u64,
        max_attempts: u32,
    ) -> Result<(bool, u32)> {
        self.check_rate_limit(
            &format!("rate_limit:email:{}", email.to_lowercase()),
            window_secs,
            max_attempts,
        )
        .await
    }

    /// One attempt against a sliding window of `window_secs`: allowed while fewer than
    /// `max_attempts` fall in it. Denied attempts are recorded too, so a caller that keeps
    /// guessing keeps the window full; only the newest `max_attempts` timestamps are kept.
    ///
    /// Atomic: the row of `key` is locked (`FOR UPDATE`) from the read to the write, so parallel
    /// callers are counted one after another and exactly `max_attempts` of them get through. The
    /// row is created empty first (`ON CONFLICT DO NOTHING`) so there is always a row to lock.
    /// The count returned is the attempts in the window including this one, and stops at
    /// `max_attempts + 1` (only the newest `max_attempts` stamps are kept).
    async fn check_rate_limit(
        &self,
        key: &str,
        window_secs: u64,
        max_attempts: u32,
    ) -> Result<(bool, u32)> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to count rate limit: {}", e));
        let now = chrono::Utc::now().timestamp();
        let window_start = now - window_secs as i64;
        // Store with TTL = window_secs * 2 (generous expiry)
        let expires_at = now + (window_secs as i64 * 2);

        let mut tx = self.pool.begin().await.map_err(ctx)?;
        sqlx::query(
            "INSERT INTO temp_data (key, value, expires_at) VALUES ($1, '[]', $2) \
                 ON CONFLICT (key) DO NOTHING",
        )
        .bind(key)
        .bind(expires_at)
        .execute(&mut *tx)
        .await
        .map_err(ctx)?;
        let existing: Option<(String,)> =
            sqlx::query_as("SELECT value FROM temp_data WHERE key = $1 FOR UPDATE")
                .bind(key)
                .fetch_optional(&mut *tx)
                .await
                .map_err(ctx)?;

        let mut attempts: Vec<i64> = existing
            .and_then(|r| serde_json::from_str(&r.0).ok())
            .unwrap_or_default();
        // Remove old attempts outside the window
        attempts.retain(|&t| t > window_start);

        let current_count = u32::try_from(attempts.len()).unwrap_or(u32::MAX);
        let is_allowed = current_count < max_attempts;
        // Record this attempt, keeping only the newest `max_attempts` timestamps: a full window
        // stays full (the oldest of them decides when it frees up) and a caller that keeps
        // guessing cannot make the row grow.
        attempts.push(now);
        let keep = max_attempts.max(1) as usize;
        if attempts.len() > keep {
            attempts.drain(..attempts.len() - keep);
        }

        let value = serde_json::to_string(&attempts).unwrap_or_default();
        // An upsert, not an update: a cleanup that removed the row after the lock was taken must
        // not lose the attempt.
        sqlx::query(
            "INSERT INTO temp_data (key, value, expires_at) VALUES ($1, $2, $3) \
                 ON CONFLICT (key) DO UPDATE SET value = $2, expires_at = $3",
        )
        .bind(key)
        .bind(&value)
        .bind(expires_at)
        .execute(&mut *tx)
        .await
        .map_err(ctx)?;
        tx.commit().await.map_err(ctx)?;

        Ok((is_allowed, current_count.saturating_add(1)))
    }

    /// Reset rate limit for an IP
    pub async fn reset_ip_rate_limit(&self, ip: &str) -> Result<()> {
        self.delete_rate_limit(&format!("rate_limit:ip:{}", ip))
            .await
    }

    /// Reset rate limit for an email
    pub async fn reset_email_rate_limit(&self, email: &str) -> Result<()> {
        self.delete_rate_limit(&format!("rate_limit:email:{}", email.to_lowercase()))
            .await
    }

    async fn delete_rate_limit(&self, key: &str) -> Result<()> {
        sqlx::query("DELETE FROM temp_data WHERE key = $1")
            .bind(key)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to reset rate limit: {}", e)))?;
        Ok(())
    }

    /// Delete old audit log entries before the given timestamp
    pub async fn cleanup_old_audit_logs(
        &self,
        before: chrono::DateTime<chrono::Utc>,
    ) -> Result<usize> {
        let result = sqlx::query("DELETE FROM audit_logs WHERE timestamp < $1")
            .bind(before)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to cleanup audit logs: {}", e)))?;
        Ok(result.rows_affected() as usize)
    }

    /// Delete old login attempt entries before the given timestamp
    pub async fn cleanup_old_login_attempts(
        &self,
        before: chrono::DateTime<chrono::Utc>,
    ) -> Result<usize> {
        let result = sqlx::query("DELETE FROM login_attempts WHERE timestamp < $1")
            .bind(before)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to cleanup login attempts: {}", e)))?;
        Ok(result.rows_affected() as usize)
    }

    /// One-off, idempotent: rewrite `audit_logs.details` of the legacy rows so that e-mail
    /// addresses become `<email>` and E.164 phone numbers `<phone>` (`site/content/docs/operations/privacy.mdx`,
    /// "Audit log").
    ///
    /// Only rows with `hash IS NULL` are touched: they predate the hash chain, so rewriting them
    /// cannot break it. A chained row is never rewritten, whatever it holds (the update itself
    /// repeats the `hash IS NULL` test and the old text, so a row chained or edited since it was
    /// read is skipped). The rows are found by the cheap SQL test "has an `@` or a `+`" and
    /// rewritten by [`redact_pii`], the one place the patterns live; a legacy row is therefore
    /// rewritten whether its key is `Legacy.*` or one of the mapped keys. Rows that need no
    /// change are not written.
    ///
    /// Runs once: the first completed run stores a row in `maintenance_runs`
    /// ([`REDACT_LEGACY_DETAILS_RUN`]) and later calls return at once with `already_done`.
    /// Two instances starting together may both run; the work is idempotent. Nothing here logs
    /// the text it rewrites.
    pub async fn redact_legacy_audit_details(&self) -> Result<LegacyRedaction> {
        let ctx =
            |e: sqlx::Error| Error::Storage(format!("Failed to redact legacy audit details: {e}"));
        let done: Option<(String,)> =
            sqlx::query_as("SELECT name FROM maintenance_runs WHERE name = $1")
                .bind(REDACT_LEGACY_DETAILS_RUN)
                .fetch_optional(&self.pool)
                .await
                .map_err(ctx)?;
        if done.is_some() {
            return Ok(LegacyRedaction {
                already_done: true,
                ..LegacyRedaction::default()
            });
        }

        let mut report = LegacyRedaction::default();
        let mut after = Uuid::nil();
        loop {
            let rows: Vec<(Uuid, String)> = sqlx::query_as(
                "SELECT id, details FROM audit_logs \
                 WHERE hash IS NULL AND details IS NOT NULL \
                   AND (details LIKE '%@%' OR details LIKE '%+%') AND id > $1 \
                 ORDER BY id LIMIT $2",
            )
            .bind(after)
            .bind(LEGACY_BATCH)
            .fetch_all(&self.pool)
            .await
            .map_err(ctx)?;
            let Some((last, _)) = rows.last() else { break };
            after = *last;
            for (id, details) in &rows {
                report.scanned += 1;
                let clean = redact_pii(details);
                if clean == *details {
                    continue;
                }
                let r = sqlx::query(
                    "UPDATE audit_logs SET details = $2 \
                     WHERE id = $1 AND hash IS NULL AND details = $3",
                )
                .bind(id)
                .bind(&clean)
                .bind(details)
                .execute(&self.pool)
                .await
                .map_err(ctx)?;
                report.redacted += r.rows_affected();
            }
        }
        let (chained,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM audit_logs \
             WHERE hash IS NOT NULL AND details IS NOT NULL \
               AND (details LIKE '%@%' OR details LIKE '%+%')",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(ctx)?;
        report.chained_skipped = chained.max(0) as u64;

        sqlx::query(
            "INSERT INTO maintenance_runs (name, result) VALUES ($1, $2) \
             ON CONFLICT (name) DO NOTHING",
        )
        .bind(REDACT_LEGACY_DETAILS_RUN)
        .bind(serde_json::json!({
            "scanned": report.scanned,
            "redacted": report.redacted,
            "chained_skipped": report.chained_skipped,
        }))
        .execute(&self.pool)
        .await
        .map_err(ctx)?;
        Ok(report)
    }

    /// Aggregate login stats for the last 24 hours (for Prometheus metrics)
    pub async fn login_stats_24h(&self) -> Result<LoginStats24h> {
        let since = chrono::Utc::now() - chrono::Duration::hours(24);

        // Success/failure counts
        let row: (i64, i64) = sqlx::query_as(
            "SELECT COALESCE(SUM(CASE WHEN success THEN 1 ELSE 0 END), 0),
                        COALESCE(SUM(CASE WHEN NOT success THEN 1 ELSE 0 END), 0)
                 FROM login_attempts WHERE timestamp >= $1",
        )
        .bind(since)
        .fetch_one(&self.pool)
        .await
        .unwrap_or((0, 0));

        let success = row.0 as u64;
        let failed = row.1 as u64;

        // By login method
        let method_rows: Vec<(Option<String>, i64)> = sqlx::query_as(
            "SELECT login_method, COUNT(*) FROM login_attempts
                 WHERE timestamp >= $1 AND success = true
                 GROUP BY login_method",
        )
        .bind(since)
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();

        let by_method: Vec<(String, u64)> = method_rows
            .into_iter()
            .map(|(m, c)| (m.unwrap_or_else(|| "unknown".to_string()), c as u64))
            .collect();

        // By failure reason
        let reason_rows: Vec<(Option<String>, i64)> = sqlx::query_as(
            "SELECT failure_reason, COUNT(*) FROM login_attempts
                 WHERE timestamp >= $1 AND success = false AND failure_reason IS NOT NULL
                 GROUP BY failure_reason",
        )
        .bind(since)
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();

        let by_failure_reason: Vec<(String, u64)> = reason_rows
            .into_iter()
            .map(|(r, c)| (r.unwrap_or_else(|| "unknown".to_string()), c as u64))
            .collect();

        // By app source
        let app_rows: Vec<(Option<String>, i64)> = sqlx::query_as(
            "SELECT app_source, COUNT(*) FROM login_attempts
                 WHERE timestamp >= $1 AND success = true AND app_source IS NOT NULL
                 GROUP BY app_source",
        )
        .bind(since)
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();

        let by_app_source: Vec<(String, u64)> = app_rows
            .into_iter()
            .map(|(a, c)| (a.unwrap_or_else(|| "unknown".to_string()), c as u64))
            .collect();

        Ok(LoginStats24h {
            success,
            failed,
            by_method,
            by_failure_reason,
            by_app_source,
        })
    }
}

// ── Audit events v2: filter, page, chain report, hashing ────────────

/// Filter for `list_events` and `export_events`. All fields optional; set ones are ANDed.
#[derive(Debug, Clone, Default)]
pub struct AuditEventFilter {
    /// Literal key prefix (`Organization.`, `User.Mfa`); dotted CamelCase only.
    pub key_prefix: Option<String>,
    /// `actor.id`
    pub actor_id: Option<String>,
    /// Any element of `targets` with this `id`
    pub target_id: Option<String>,
    /// Event type: `configuration` (a settings write: `metadata.type`, or a key of
    /// `audit_key::CONFIGURATION` for a row written before the stamp). Anything else is refused.
    pub event_type: Option<String>,
    pub organization_id: Option<Uuid>,
    /// `timestamp >= since`
    pub since: Option<DateTime<Utc>>,
    /// `timestamp < until`
    pub until: Option<DateTime<Utc>>,
    /// The `next_cursor` of the previous page
    pub cursor: Option<String>,
    /// Page size: 0 means 50, at most 500.
    pub limit: usize,
}

/// The filter and the start of one `AuditStore::events_after` call.
#[derive(Debug, Clone, Default)]
pub struct EventsAfterFilter {
    /// Audit keys to return (the hook events' keys); no other row is returned.
    pub keys: Vec<String>,
    /// The subset of `keys` whose rows are also returned when `result = error`.
    pub error_ok_keys: Vec<String>,
    /// Only this organization's events.
    pub organization_id: Option<Uuid>,
    /// A `next_cursor` of an earlier page. Exclusive with `range_start`.
    pub cursor: Option<String>,
    /// Start at the first row with `timestamp >=` this. Exclusive with `cursor`.
    pub range_start: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct EventsFeedPage {
    pub events: Vec<StoredAuditEvent>,
    /// Always present: persist it after every page.
    pub next_cursor: String,
    pub has_more: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditEventPage {
    pub events: Vec<StoredAuditEvent>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ChainBreak {
    pub id: Uuid,
    pub timestamp: DateTime<Utc>,
    /// `hash_mismatch` (row content changed), `chain_broken` (a row is missing or reordered)
    /// or `head_mismatch` (rows after the last one seen were deleted).
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct ChainReport {
    pub ok: bool,
    /// Chained rows verified before any break.
    pub checked: u64,
    /// Rows in the window with no hash (written before the chain existed); not verified.
    pub unchained: u64,
    pub first_break: Option<ChainBreak>,
    /// Some(true/false) when the window reached the newest chained row and was compared with
    /// the chain head; None when it did not.
    pub head_matches: Option<bool>,
    pub first_hash: Option<String>,
    pub last_hash: Option<String>,
    /// The walk stopped at `MAX_VERIFY_ROWS`; narrow the window.
    pub truncated: bool,
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// The feed cursor: `c1.<timestamp µs>.<uuid>`. The prefix versions the format.
pub fn encode_feed_cursor(ts: DateTime<Utc>, id: Uuid) -> String {
    format!("c1.{}.{}", ts.timestamp_micros(), id)
}

/// The position a feed cursor names, or `None` when it is not one.
pub fn decode_feed_cursor(cursor: &str) -> Option<(DateTime<Utc>, Uuid)> {
    let mut parts = cursor.split('.');
    let (version, micros, id) = (parts.next()?, parts.next()?, parts.next()?);
    if version != "c1" || parts.next().is_some() {
        return None;
    }
    let ts = DateTime::from_timestamp_micros(micros.parse().ok()?)?;
    Some((ts, Uuid::parse_str(id).ok()?))
}

fn encode_cursor(ts: DateTime<Utc>, id: Uuid) -> String {
    format!("{}_{}", ts.timestamp_micros(), id)
}

fn decode_cursor(cursor: &str) -> Option<(DateTime<Utc>, Uuid)> {
    let (micros, id) = cursor.split_once('_')?;
    let ts = DateTime::from_timestamp_micros(micros.parse().ok()?)?;
    Some((ts, Uuid::parse_str(id).ok()?))
}

/// JSON with object keys sorted at every level and no whitespace: the byte string that is
/// hashed. Numbers and strings use `serde_json`'s own rendering.
fn canonical_json(v: &Value, out: &mut String) {
    match v {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(k.clone()).to_string());
                out.push(':');
                if let Some(child) = map.get(k) {
                    canonical_json(child, out);
                }
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical_json(item, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// The row as it will be stored. `chain_payload` is the same function the verifier applies to
/// the row it reads back, so what is hashed is exactly what is stored.
struct NewRow {
    id: Uuid,
    user_id: Uuid,
    action: String,
    key: String,
    timestamp: DateTime<Utc>,
    actor: Option<Value>,
    targets: Option<Value>,
    context: Option<Value>,
    organization_id: Option<Uuid>,
    result: Option<String>,
    error: Option<String>,
    metadata: Option<Value>,
    ip_address: String,
    user_agent: String,
    details: Option<String>,
}

impl NewRow {
    fn from_event(e: &AuditEvent) -> Result<Self> {
        let context: &AuditContext = &e.context;
        Ok(NewRow {
            id: e.id,
            user_id: e.resolved_user_id(),
            action: e.action.map(action_to_str).unwrap_or(V2_ACTION).to_string(),
            key: e.key.clone(),
            // PostgreSQL keeps microseconds; hash what it will keep.
            timestamp: DateTime::from_timestamp_micros(e.timestamp.timestamp_micros())
                .unwrap_or(e.timestamp),
            actor: e.actor.as_ref().map(serde_json::to_value).transpose()?,
            targets: if e.targets.is_empty() {
                None
            } else {
                Some(serde_json::to_value(&e.targets)?)
            },
            context: if context.is_empty() {
                None
            } else {
                Some(serde_json::to_value(context)?)
            },
            organization_id: e.organization_id,
            result: e.result.map(|r| r.as_str().to_string()),
            error: e.error.clone(),
            // A settings write is stamped `metadata.type = "configuration"` here, before the
            // hash, so every writer gets it and the chain covers it.
            metadata: stamp_event_type(&e.key, e.metadata.clone()),
            ip_address: context.ip.clone().unwrap_or_default(),
            user_agent: context.user_agent.clone().unwrap_or_default(),
            details: e.details.clone(),
        })
    }

    fn chain_payload(&self) -> String {
        chain_payload(&PayloadFields {
            id: self.id,
            user_id: self.user_id,
            action: &self.action,
            key: &self.key,
            timestamp: self.timestamp,
            actor: self.actor.as_ref(),
            targets: self.targets.as_ref(),
            context: self.context.as_ref(),
            organization_id: self.organization_id,
            result: self.result.as_deref(),
            error: self.error.as_deref(),
            metadata: self.metadata.as_ref(),
            ip_address: &self.ip_address,
            user_agent: &self.user_agent,
            details: self.details.as_deref(),
        })
    }
}

struct PayloadFields<'a> {
    id: Uuid,
    user_id: Uuid,
    action: &'a str,
    key: &'a str,
    timestamp: DateTime<Utc>,
    actor: Option<&'a Value>,
    targets: Option<&'a Value>,
    context: Option<&'a Value>,
    organization_id: Option<Uuid>,
    result: Option<&'a str>,
    error: Option<&'a str>,
    metadata: Option<&'a Value>,
    ip_address: &'a str,
    user_agent: &'a str,
    details: Option<&'a str>,
}

/// `canonical_json` of the row without `hash` and `prev_hash`; the hash input is
/// `prev_hash || this`.
fn chain_payload(f: &PayloadFields<'_>) -> String {
    let opt = |v: Option<&Value>| v.cloned().unwrap_or(Value::Null);
    let mut m = serde_json::Map::new();
    m.insert("id".into(), Value::String(f.id.to_string()));
    m.insert("user_id".into(), Value::String(f.user_id.to_string()));
    m.insert("action".into(), Value::String(f.action.to_string()));
    m.insert("key".into(), Value::String(f.key.to_string()));
    m.insert(
        "timestamp".into(),
        Value::String(f.timestamp.to_rfc3339_opts(SecondsFormat::Micros, true)),
    );
    m.insert("actor".into(), opt(f.actor));
    m.insert("targets".into(), opt(f.targets));
    m.insert("context".into(), opt(f.context));
    m.insert(
        "organization_id".into(),
        f.organization_id
            .map_or(Value::Null, |o| Value::String(o.to_string())),
    );
    m.insert(
        "result".into(),
        f.result
            .map_or(Value::Null, |s| Value::String(s.to_string())),
    );
    m.insert(
        "error".into(),
        f.error
            .map_or(Value::Null, |s| Value::String(s.to_string())),
    );
    m.insert("metadata".into(), opt(f.metadata));
    m.insert("ip_address".into(), Value::String(f.ip_address.to_string()));
    m.insert("user_agent".into(), Value::String(f.user_agent.to_string()));
    m.insert(
        "details".into(),
        f.details
            .map_or(Value::Null, |s| Value::String(s.to_string())),
    );
    let mut out = String::new();
    canonical_json(&Value::Object(m), &mut out);
    out
}

#[derive(sqlx::FromRow)]
struct ChainRow {
    id: Uuid,
    user_id: Uuid,
    action: String,
    key: Option<String>,
    timestamp: DateTime<Utc>,
    actor: Option<Value>,
    targets: Option<Value>,
    context: Option<Value>,
    organization_id: Option<Uuid>,
    result: Option<String>,
    error: Option<String>,
    metadata: Option<Value>,
    ip_address: String,
    user_agent: String,
    details: Option<String>,
    prev_hash: Option<Vec<u8>>,
    hash: Option<Vec<u8>>,
}

impl ChainRow {
    fn chain_payload(&self) -> String {
        chain_payload(&PayloadFields {
            id: self.id,
            user_id: self.user_id,
            action: &self.action,
            key: self.key.as_deref().unwrap_or(""),
            timestamp: self.timestamp,
            actor: self.actor.as_ref(),
            targets: self.targets.as_ref(),
            context: self.context.as_ref(),
            organization_id: self.organization_id,
            result: self.result.as_deref(),
            error: self.error.as_deref(),
            metadata: self.metadata.as_ref(),
            ip_address: &self.ip_address,
            user_agent: &self.user_agent,
            details: self.details.as_deref(),
        })
    }
}

#[derive(sqlx::FromRow)]
struct EventRow {
    id: Uuid,
    key: String,
    timestamp: DateTime<Utc>,
    user_id: Uuid,
    action: String,
    actor: Option<Value>,
    targets: Option<Value>,
    context: Option<Value>,
    organization_id: Option<Uuid>,
    result: Option<String>,
    error: Option<String>,
    metadata: Option<Value>,
    details: Option<String>,
    hash: Option<String>,
    prev_hash: Option<String>,
}

impl From<EventRow> for StoredAuditEvent {
    fn from(r: EventRow) -> Self {
        StoredAuditEvent {
            id: r.id,
            key: r.key,
            timestamp: r.timestamp,
            user_id: r.user_id,
            action: r.action,
            actor: r.actor.and_then(|v| serde_json::from_value(v).ok()),
            targets: r
                .targets
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default(),
            context: r
                .context
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default(),
            organization_id: r.organization_id,
            result: r.result,
            error: r.error,
            metadata: r.metadata,
            details: r.details,
            hash: r.hash,
            prev_hash: r.prev_hash,
        }
    }
}

// ── Row mappings ────────────────────────────────────────────────────

#[derive(sqlx::FromRow)]
struct LoginAttemptRow {
    id: Uuid,
    user_id: Option<Uuid>,
    email: String,
    success: bool,
    failure_reason: Option<String>,
    ip_address: String,
    user_agent: String,
    country: Option<String>,
    city: Option<String>,
    timestamp: chrono::DateTime<chrono::Utc>,
    two_factor_used: Option<String>,
    login_method: Option<String>,
    client_id: Option<String>,
    app_source: Option<String>,
    country_code: Option<String>,
    device_key: Option<String>,
}

impl From<LoginAttemptRow> for LoginAttempt {
    fn from(r: LoginAttemptRow) -> Self {
        LoginAttempt {
            id: r.id,
            user_id: r.user_id,
            email: r.email,
            success: r.success,
            failure_reason: r.failure_reason.as_deref().map(str_to_failure_reason),
            ip_address: r.ip_address,
            user_agent: r.user_agent,
            country: r.country,
            city: r.city,
            country_code: r.country_code,
            timestamp: r.timestamp,
            two_factor_used: r.two_factor_used.as_deref().map(str_to_tfa),
            login_method: r.login_method.as_deref().map(str_to_login_method),
            client_id: r.client_id,
            app_source: r.app_source,
            device_key: r.device_key,
        }
    }
}

/// One row of [`AuditStore::security_events_page`].
#[derive(Debug, Clone)]
pub struct SecurityEventRow {
    pub log: AuditLog,
    pub user_email: Option<String>,
    /// `info`, `warning` or `critical`.
    pub severity: String,
}

#[derive(sqlx::FromRow)]
struct SecurityEventDbRow {
    #[sqlx(flatten)]
    log: AuditLogRow,
    user_email: Option<String>,
    severity: String,
}

#[derive(sqlx::FromRow)]
struct AuditLogRow {
    id: Uuid,
    user_id: Uuid,
    action: String,
    ip_address: String,
    user_agent: String,
    details: Option<String>,
    timestamp: chrono::DateTime<chrono::Utc>,
}

impl From<AuditLogRow> for AuditLog {
    fn from(r: AuditLogRow) -> Self {
        AuditLog {
            id: r.id,
            user_id: r.user_id,
            action: str_to_action(&r.action),
            ip_address: r.ip_address,
            user_agent: r.user_agent,
            details: r.details,
            timestamp: r.timestamp,
        }
    }
}

// ── String conversions ──────────────────────────────────────────────

fn failure_reason_to_str(r: LoginFailureReason) -> &'static str {
    match r {
        LoginFailureReason::InvalidCredentials => "invalid_credentials",
        LoginFailureReason::AccountLocked => "account_locked",
        LoginFailureReason::AccountSuspended => "account_suspended",
        LoginFailureReason::TwoFactorRequired => "two_factor_required",
        LoginFailureReason::TwoFactorFailed => "two_factor_failed",
        LoginFailureReason::RateLimited => "rate_limited",
        LoginFailureReason::InvalidClient => "invalid_client",
        LoginFailureReason::StalePhone => "stale_phone",
    }
}

fn str_to_failure_reason(s: &str) -> LoginFailureReason {
    match s {
        "invalid_credentials" => LoginFailureReason::InvalidCredentials,
        "account_locked" => LoginFailureReason::AccountLocked,
        "account_suspended" => LoginFailureReason::AccountSuspended,
        "two_factor_required" => LoginFailureReason::TwoFactorRequired,
        "two_factor_failed" => LoginFailureReason::TwoFactorFailed,
        "rate_limited" => LoginFailureReason::RateLimited,
        "invalid_client" => LoginFailureReason::InvalidClient,
        "stale_phone" => LoginFailureReason::StalePhone,
        _ => LoginFailureReason::InvalidCredentials,
    }
}

fn tfa_to_str(m: TwoFactorMethod) -> &'static str {
    match m {
        TwoFactorMethod::Totp => "totp",
        TwoFactorMethod::WebAuthn => "webauthn",
        TwoFactorMethod::BackupCode => "backup_code",
    }
}

fn str_to_tfa(s: &str) -> TwoFactorMethod {
    match s {
        "totp" => TwoFactorMethod::Totp,
        "webauthn" => TwoFactorMethod::WebAuthn,
        "backup_code" => TwoFactorMethod::BackupCode,
        _ => TwoFactorMethod::Totp,
    }
}

pub fn action_to_str(a: AuditAction) -> &'static str {
    match a {
        AuditAction::Login => "login",
        AuditAction::LoginFailed => "login_failed",
        AuditAction::Logout => "logout",
        AuditAction::LogoutAll => "logout_all",
        AuditAction::PasswordChanged => "password_changed",
        AuditAction::PasswordResetRequested => "password_reset_requested",
        AuditAction::PasswordResetCompleted => "password_reset_completed",
        AuditAction::AccountCreated => "account_created",
        AuditAction::AccountDeleted => "account_deleted",
        AuditAction::AccountSuspended => "account_suspended",
        AuditAction::AccountReactivated => "account_reactivated",
        AuditAction::AccountMergeInitiated => "account_merge_initiated",
        AuditAction::AccountMergeCompleted => "account_merge_completed",
        AuditAction::EmailVerificationSent => "email_verification_sent",
        AuditAction::EmailVerified => "email_verified",
        AuditAction::OtpVerified => "otp_verified",
        AuditAction::OtpFailed => "otp_failed",
        AuditAction::TotpEnabled => "totp_enabled",
        AuditAction::TotpDisabled => "totp_disabled",
        AuditAction::PasskeyAdded => "passkey_added",
        AuditAction::PasskeyRemoved => "passkey_removed",
        AuditAction::BackupCodesRegenerated => "backup_codes_regenerated",
        AuditAction::BackupCodeUsed => "backup_code_used",
        AuditAction::MfaFailed => "mfa_failed",
        AuditAction::ProfileUpdated => "profile_updated",
        AuditAction::EmailChanged => "email_changed",
        AuditAction::PhoneChanged => "phone_changed",
        AuditAction::AvatarChanged => "avatar_changed",
        AuditAction::SessionRevoked => "session_revoked",
        AuditAction::AppRevoked => "app_revoked",
        AuditAction::TokenIssued => "token_issued",
        AuditAction::TokenRevoked => "token_revoked",
        AuditAction::ConsentGranted => "consent_granted",
        AuditAction::OAuthClientCreated => "oauth_client_created",
        AuditAction::OAuthClientDeleted => "oauth_client_deleted",
        AuditAction::OAuthClientSecretRotated => "oauth_client_secret_rotated",
        AuditAction::OAuthClientDynamicRegistered => "oauth_client_dynamic_registered",
        AuditAction::DeviceTrusted => "device_trusted",
        AuditAction::DeviceRemoved => "device_removed",
        AuditAction::DeviceAuthorized => "device_authorized",
        AuditAction::ApiKeyCreated => "api_key_created",
        AuditAction::ApiKeyRevoked => "api_key_revoked",
        AuditAction::OrgSwitched => "org_switched",
        AuditAction::GroupCreated => "group_created",
        AuditAction::GroupDeleted => "group_deleted",
        AuditAction::GroupMemberAdded => "group_member_added",
        AuditAction::GroupMemberRemoved => "group_member_removed",
        AuditAction::OrganizationChildCreated => "organization_child_created",
        AuditAction::OrganizationMemberRolesChanged => "organization_member_roles_changed",
        AuditAction::OrganizationInvitationCreated => "organization_invitation_created",
        AuditAction::OrganizationInvitationAccepted => "organization_invitation_accepted",
        AuditAction::OrganizationInvitationRevoked => "organization_invitation_revoked",
        AuditAction::OrganizationJitChanged => "organization_jit_changed",
        AuditAction::DataExported => "data_exported",
        AuditAction::RoleChanged => "role_changed",
        AuditAction::SignInExperienceUpdated => "sign_in_experience_updated",
        AuditAction::OrganizationMfaRequiredChanged => "organization_mfa_required_changed",
        AuditAction::AdminUserViewed => "admin_user_viewed",
        AuditAction::AdminImpersonation => "admin_impersonation",
        AuditAction::SuspiciousLogin => "suspicious_login",
    }
}

pub fn str_to_action(s: &str) -> AuditAction {
    match s {
        "login" => AuditAction::Login,
        "login_failed" => AuditAction::LoginFailed,
        "logout" => AuditAction::Logout,
        "logout_all" => AuditAction::LogoutAll,
        "password_changed" => AuditAction::PasswordChanged,
        "password_reset_requested" => AuditAction::PasswordResetRequested,
        "password_reset_completed" => AuditAction::PasswordResetCompleted,
        "account_created" => AuditAction::AccountCreated,
        "account_deleted" => AuditAction::AccountDeleted,
        "account_suspended" => AuditAction::AccountSuspended,
        "account_reactivated" => AuditAction::AccountReactivated,
        "account_merge_initiated" => AuditAction::AccountMergeInitiated,
        "account_merge_completed" => AuditAction::AccountMergeCompleted,
        "email_verification_sent" => AuditAction::EmailVerificationSent,
        "email_verified" => AuditAction::EmailVerified,
        "otp_verified" => AuditAction::OtpVerified,
        "otp_failed" => AuditAction::OtpFailed,
        "totp_enabled" => AuditAction::TotpEnabled,
        "totp_disabled" => AuditAction::TotpDisabled,
        "passkey_added" => AuditAction::PasskeyAdded,
        "passkey_removed" => AuditAction::PasskeyRemoved,
        "backup_codes_regenerated" => AuditAction::BackupCodesRegenerated,
        "backup_code_used" => AuditAction::BackupCodeUsed,
        "mfa_failed" => AuditAction::MfaFailed,
        "profile_updated" => AuditAction::ProfileUpdated,
        "email_changed" => AuditAction::EmailChanged,
        "phone_changed" => AuditAction::PhoneChanged,
        "avatar_changed" => AuditAction::AvatarChanged,
        "session_revoked" => AuditAction::SessionRevoked,
        "app_revoked" => AuditAction::AppRevoked,
        "token_issued" => AuditAction::TokenIssued,
        "token_revoked" => AuditAction::TokenRevoked,
        "consent_granted" => AuditAction::ConsentGranted,
        "oauth_client_created" => AuditAction::OAuthClientCreated,
        "oauth_client_deleted" => AuditAction::OAuthClientDeleted,
        "oauth_client_secret_rotated" => AuditAction::OAuthClientSecretRotated,
        "oauth_client_dynamic_registered" => AuditAction::OAuthClientDynamicRegistered,
        "device_trusted" => AuditAction::DeviceTrusted,
        "device_removed" => AuditAction::DeviceRemoved,
        "device_authorized" => AuditAction::DeviceAuthorized,
        "api_key_created" => AuditAction::ApiKeyCreated,
        "api_key_revoked" => AuditAction::ApiKeyRevoked,
        "org_switched" => AuditAction::OrgSwitched,
        "group_created" => AuditAction::GroupCreated,
        "group_deleted" => AuditAction::GroupDeleted,
        "group_member_added" => AuditAction::GroupMemberAdded,
        "group_member_removed" => AuditAction::GroupMemberRemoved,
        "organization_child_created" => AuditAction::OrganizationChildCreated,
        "organization_member_roles_changed" => AuditAction::OrganizationMemberRolesChanged,
        "organization_invitation_created" => AuditAction::OrganizationInvitationCreated,
        "organization_invitation_accepted" => AuditAction::OrganizationInvitationAccepted,
        "organization_invitation_revoked" => AuditAction::OrganizationInvitationRevoked,
        "organization_jit_changed" => AuditAction::OrganizationJitChanged,
        "data_exported" => AuditAction::DataExported,
        "role_changed" => AuditAction::RoleChanged,
        "sign_in_experience_updated" => AuditAction::SignInExperienceUpdated,
        "organization_mfa_required_changed" => AuditAction::OrganizationMfaRequiredChanged,
        "admin_user_viewed" => AuditAction::AdminUserViewed,
        "admin_impersonation" => AuditAction::AdminImpersonation,
        "suspicious_login" => AuditAction::SuspiciousLogin,
        _ => AuditAction::Login,
    }
}

fn login_method_to_str(m: LoginMethod) -> &'static str {
    match m {
        LoginMethod::Password => "password",
        LoginMethod::PhoneOtp => "phone_otp",
        LoginMethod::EmailOtp => "email_otp",
        LoginMethod::MagicLink => "magic_link",
        LoginMethod::Passkey => "passkey",
        LoginMethod::Sso => "sso",
        LoginMethod::Ldap => "ldap",
        LoginMethod::DeviceCode => "device_code",
        LoginMethod::Impersonation => "impersonation",
    }
}

fn str_to_login_method(s: &str) -> LoginMethod {
    match s {
        "password" => LoginMethod::Password,
        "phone_otp" => LoginMethod::PhoneOtp,
        "email_otp" => LoginMethod::EmailOtp,
        "magic_link" => LoginMethod::MagicLink,
        "passkey" => LoginMethod::Passkey,
        "sso" => LoginMethod::Sso,
        "ldap" => LoginMethod::Ldap,
        "device_code" => LoginMethod::DeviceCode,
        "impersonation" => LoginMethod::Impersonation,
        _ => LoginMethod::Password,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn canon(v: &Value) -> String {
        let mut out = String::new();
        canonical_json(v, &mut out);
        out
    }

    #[test]
    fn canonical_json_sorts_keys_at_every_level_and_has_no_whitespace() {
        let a = json!({"b": 1, "a": {"z": [3, {"y": null, "x": "q\"uote"}], "c": true}});
        let b = json!({"a": {"c": true, "z": [3, {"x": "q\"uote", "y": null}]}, "b": 1});
        assert_eq!(canon(&a), canon(&b));
        assert_eq!(
            canon(&a),
            r#"{"a":{"c":true,"z":[3,{"x":"q\"uote","y":null}]},"b":1}"#
        );
    }

    #[test]
    fn payload_changes_with_every_field_and_ignores_key_order() {
        let id = Uuid::nil();
        let ts = DateTime::from_timestamp_micros(1_700_000_000_123_456).unwrap();
        let ctx_a = json!({"ip": "1.1.1.1", "user_agent": "ua"});
        let ctx_b = json!({"user_agent": "ua", "ip": "1.1.1.1"});
        let base = |context: &Value, details: Option<&str>, key: &str| {
            chain_payload(&PayloadFields {
                id,
                user_id: id,
                action: "v2_event",
                key,
                timestamp: ts,
                actor: None,
                targets: None,
                context: Some(context),
                organization_id: None,
                result: None,
                error: None,
                metadata: None,
                ip_address: "1.1.1.1",
                user_agent: "ua",
                details,
            })
        };
        assert_eq!(base(&ctx_a, None, "A.B"), base(&ctx_b, None, "A.B"));
        assert_ne!(base(&ctx_a, None, "A.B"), base(&ctx_a, Some("x"), "A.B"));
        assert_ne!(base(&ctx_a, None, "A.B"), base(&ctx_a, None, "A.C"));
        assert!(base(&ctx_a, None, "A.B").contains("2023-11-14T22:13:20.123456Z"));
    }

    #[test]
    fn cursor_round_trips_and_rejects_garbage() {
        let ts = DateTime::from_timestamp_micros(1_700_000_000_123_456).unwrap();
        let id = Uuid::new_v4();
        assert_eq!(decode_cursor(&encode_cursor(ts, id)), Some((ts, id)));
        for bad in [
            "",
            "x",
            "12_notauuid",
            "abc_00000000-0000-0000-0000-000000000000",
        ] {
            assert_eq!(decode_cursor(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn emails_are_replaced_and_the_rest_is_kept() {
        for (input, want) in [
            ("no pii here", "no pii here"),
            ("", ""),
            ("a@b.co", "<email>"),
            (
                "Account suspended: Asha+test_1@acme-mail.example.in by admin",
                "Account suspended: <email> by admin",
            ),
            ("mail a@b.com, c@d.org.", "mail <email>, <email>."),
            ("(x@y.io)", "(<email>)"),
            ("UPPER@EXAMPLE.COM", "<email>"),
            ("a@b.com-x", "<email>-x"),
            // Not addresses.
            ("@handle", "@handle"),
            ("user@", "user@"),
            ("user@localhost", "user@localhost"),
            ("user@host.c", "user@host.c"),
            ("a@.com", "a@.com"),
            ("price @ 5 and 3 @ home", "price @ 5 and 3 @ home"),
            // Multi-byte text around an address.
            ("नमस्ते a@b.com धन्यवाद", "नमस्ते <email> धन्यवाद"),
            ("é@b.com", "<email>"),
        ] {
            assert_eq!(redact_emails(input), want, "input {input:?}");
        }
    }

    #[test]
    fn phones_are_replaced_only_in_e164_form() {
        for (input, want) in [
            ("called +919876543210 today", "called <phone> today"),
            ("+14155552671", "<phone>"),
            ("+1 415 555 2671", "+1 415 555 2671"),
            ("+9198765432", "<phone>"),
            ("+1234567", "+1234567"),
            ("+0123456789", "+0123456789"),
            ("+1234567890123456", "+1234567890123456"),
            ("+123456789012345", "<phone>"),
            ("a+b", "a+b"),
            ("a+b=c", "a+b=c"),
            ("two +919876543210,+14155552671", "two <phone>,<phone>"),
            ("100+200", "100+200"),
        ] {
            assert_eq!(redact_phones(input), want, "input {input:?}");
        }
    }

    #[test]
    fn redact_pii_is_idempotent_and_handles_a_plus_inside_an_address() {
        let text = "suspended a+919876543210@example.com (phone +919876543210)";
        let once = redact_pii(text);
        assert_eq!(once, "suspended <email> (phone <phone>)");
        assert_eq!(redact_pii(&once), once);
        assert_eq!(redact_pii("plain text"), "plain text");
    }

    #[test]
    fn hex_encoding() {
        assert_eq!(to_hex(&[0x00, 0xab, 0xff]), "00abff");
    }

    #[test]
    fn row_from_event_truncates_to_microseconds_and_keeps_legacy_columns() {
        let log = AuditLog::new(Uuid::new_v4(), AuditAction::Login)
            .with_request_info("9.9.9.9", "agent")
            .with_details("d");
        let row = NewRow::from_event(&AuditEvent::from(&log)).unwrap();
        assert_eq!(row.action, "login");
        assert_eq!(row.key, "Interaction.SignIn.Submit");
        assert_eq!(row.ip_address, "9.9.9.9");
        assert_eq!(row.details.as_deref(), Some("d"));
        assert_eq!(row.timestamp.timestamp_subsec_nanos() % 1_000, 0);
        let v2 = NewRow::from_event(&AuditEvent::new("A.B")).unwrap();
        assert_eq!((v2.action.as_str(), v2.user_id), (V2_ACTION, Uuid::nil()));
        assert!(v2.context.is_none() && v2.targets.is_none() && v2.actor.is_none());
    }

    #[test]
    fn login_method_wire_names_round_trip() {
        let all = [
            LoginMethod::Password,
            LoginMethod::PhoneOtp,
            LoginMethod::EmailOtp,
            LoginMethod::MagicLink,
            LoginMethod::Passkey,
            LoginMethod::Sso,
            LoginMethod::Ldap,
            LoginMethod::DeviceCode,
            LoginMethod::Impersonation,
        ];
        for m in all {
            let wire = login_method_to_str(m);
            assert_eq!(str_to_login_method(wire), m, "{wire}");
            assert_eq!(serde_json::to_value(m).unwrap(), json!(wire), "{wire}");
        }
        assert_eq!(login_method_to_str(LoginMethod::MagicLink), "magic_link");
        assert_eq!(
            serde_json::from_value::<LoginMethod>(json!("magic_link")).unwrap(),
            LoginMethod::MagicLink
        );
    }
}
