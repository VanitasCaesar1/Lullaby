//! Log streams (Wave 4, E3a; design Item 4; migration 082): the audit log pushed to a customer's
//! Datadog, Splunk or HTTPS endpoint by one pull worker.
//!
//! A stream keeps its own checkpoint, `(cursor_timestamp, cursor_id)`, in the audit chain's
//! `(timestamp, id)` order. The worker leases a due stream (`claim`), reads the events after the
//! checkpoint, sends them, and moves the checkpoint only on a 2xx, by compare-and-swap on the old
//! pair (`checkpoint`): delivery is at least once and in order. A failure (`record_failure`) sets
//! the next attempt and, on the fifth in a row, `failing` (reported once, as `became_failing`);
//! the first success after that is `recovered`. A stream is only ever off when an administrator
//! disables it, so a failing one keeps being retried.
//!
//! `secret` is sealed with the store's `SecretBox` (`log_stream_secret:<id>`). The value this
//! store hands out for lists and gets has no secret at all; only [`ClaimedStream`] (from `claim`,
//! `claim_due` and `get_with_secret`) holds it, and its `Debug` leaves it out.

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use lullaby_common::audit::key as audit_key;
use lullaby_common::{Error, Result, SecretBox};
use sqlx::PgPool;
use uuid::Uuid;

use crate::secrets::{aad_log_stream_secret, crypto_err};

/// The sink kinds a stream may have.
pub const KINDS: [&str; 3] = ["datadog", "splunk_hec", "https"];
/// The most key prefixes one stream may filter by.
pub const MAX_KEY_PREFIXES: usize = 20;
/// The longest error text kept on a stream (the column's check).
pub const MAX_ERROR_CHARS: usize = 500;
/// Seconds before a stream whose pass ended without a failure is due again.
pub const IDLE_RETRY_SECS: f64 = 2.0;
/// The longest endpoint kept.
pub const MAX_ENDPOINT_CHARS: usize = 2048;

/// A stream as lists and gets return it: everything but the secret.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct LogStream {
    pub id: Uuid,
    pub kind: String,
    pub name: String,
    pub endpoint: String,
    pub settings: serde_json::Value,
    pub key_prefixes: Vec<String>,
    /// `active`, `failing` or `disabled`.
    pub status: String,
    pub cursor_timestamp: DateTime<Utc>,
    pub cursor_id: Uuid,
    pub lease_until: Option<DateTime<Utc>>,
    pub next_attempt_at: DateTime<Utc>,
    pub consecutive_failures: i32,
    pub last_success_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub created_by: Uuid,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// A stream with its secret opened, for sending. Never returned to a client.
#[derive(Clone)]
pub struct ClaimedStream {
    pub stream: LogStream,
    pub secret: String,
    /// The token of the lease `claim` took; `release`, `checkpoint` and `record_failure` need it.
    /// Nil when the stream was only read (`get_with_secret`): no call accepts that.
    pub lease_token: Uuid,
}

impl std::fmt::Debug for ClaimedStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClaimedStream")
            .field("id", &self.stream.id)
            .field("kind", &self.stream.kind)
            .finish_non_exhaustive()
    }
}

#[derive(sqlx::FromRow)]
struct ClaimRow {
    #[sqlx(flatten)]
    stream: LogStream,
    secret: String,
    lease_token: Option<Uuid>,
}

/// What `create` stores. `secret` is the plaintext; the store seals it.
pub struct NewLogStream<'a> {
    pub id: Uuid,
    pub kind: &'a str,
    pub name: &'a str,
    pub endpoint: &'a str,
    pub secret: &'a str,
    pub settings: serde_json::Value,
    pub key_prefixes: &'a [String],
    pub created_by: Uuid,
}

/// What `update` changes: only the fields that are `Some`. `status` is `active` or `disabled`
/// (`failing` is the worker's alone); setting `active` starts the failure count over and makes the
/// stream due at once. A new `secret` is sealed here.
#[derive(Debug, Default)]
pub struct UpdateLogStream<'a> {
    pub name: Option<&'a str>,
    pub endpoint: Option<&'a str>,
    pub secret: Option<&'a str>,
    pub settings: Option<serde_json::Value>,
    pub key_prefixes: Option<&'a [String]>,
    pub status: Option<&'a str>,
}

/// What a checkpoint did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointOutcome {
    /// The checkpoint was where the caller said and moved.
    pub applied: bool,
    /// The stream was `failing` and this success made it `active` again.
    pub recovered: bool,
}

/// What a recorded failure did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailureOutcome {
    pub consecutive_failures: i32,
    /// This failure was the one that made the stream `failing`.
    pub became_failing: bool,
}

const COLUMNS: &str =
    "id, kind, name, endpoint, settings, key_prefixes, status, cursor_timestamp, \
     cursor_id, lease_until, next_attempt_at, consecutive_failures, last_success_at, last_error, \
     created_by, created_at, updated_at";

fn db(what: &'static str) -> impl FnOnce(sqlx::Error) -> Error {
    move |e| Error::Storage(format!("Failed to {what}: {e}"))
}

/// Check the parts of a stream the store enforces; the routes check the endpoint's safety.
pub fn validate(
    kind: &str,
    name: &str,
    endpoint: &str,
    settings: &serde_json::Value,
    key_prefixes: &[String],
) -> Result<()> {
    if !KINDS.contains(&kind) {
        return Err(Error::Validation("unknown stream kind".to_string()));
    }
    let name_chars = name.trim().chars().count();
    if name_chars == 0 || name.chars().count() > 100 {
        return Err(Error::Validation("name is 1 to 100 characters".to_string()));
    }
    if endpoint.is_empty() || endpoint.chars().count() > MAX_ENDPOINT_CHARS {
        return Err(Error::Validation("endpoint is not valid".to_string()));
    }
    if !settings.is_object() {
        return Err(Error::Validation("settings must be an object".to_string()));
    }
    if key_prefixes.len() > MAX_KEY_PREFIXES
        || key_prefixes.iter().any(|p| !audit_key::is_valid_prefix(p))
    {
        return Err(Error::Validation(
            "key_prefixes are dotted CamelCase prefixes, at most 20".to_string(),
        ));
    }
    Ok(())
}

pub struct LogStreamStore {
    pool: PgPool,
    secrets: Arc<SecretBox>,
}

impl LogStreamStore {
    pub fn new(pool: PgPool, secrets: Arc<SecretBox>) -> Self {
        Self { pool, secrets }
    }

    fn claimed(&self, row: ClaimRow) -> Result<ClaimedStream> {
        let secret = self
            .secrets
            .decrypt(&row.secret, &aad_log_stream_secret(row.stream.id))
            .map_err(crypto_err)?;
        Ok(ClaimedStream {
            stream: row.stream,
            secret,
            lease_token: row.lease_token.unwrap_or_else(Uuid::nil),
        })
    }

    /// Create a stream that starts at the audit chain's head: it sends events written from now
    /// on, not the history. The secret is sealed here.
    pub async fn create(&self, new: &NewLogStream<'_>) -> Result<LogStream> {
        validate(
            new.kind,
            new.name,
            new.endpoint,
            &new.settings,
            new.key_prefixes,
        )?;
        let sealed = self
            .secrets
            .encrypt(new.secret, &aad_log_stream_secret(new.id))
            .map_err(crypto_err)?;
        sqlx::query_as(&format!(
            "INSERT INTO log_streams (id, kind, name, endpoint, secret, settings, key_prefixes, \
                                      cursor_timestamp, cursor_id, created_by) \
             SELECT $1, $2, $3, $4, $5, $6, $7, COALESCE(h.last_timestamp, NOW()), \
                    COALESCE(h.last_id, '00000000-0000-0000-0000-000000000000'::uuid), $8 \
             FROM (SELECT 1) one LEFT JOIN audit_chain_head h ON h.id = TRUE \
             RETURNING {COLUMNS}"
        ))
        .bind(new.id)
        .bind(new.kind)
        .bind(new.name.trim())
        .bind(new.endpoint)
        .bind(&sealed)
        .bind(&new.settings)
        .bind(new.key_prefixes)
        .bind(new.created_by)
        .fetch_one(&self.pool)
        .await
        .map_err(db("create a log stream"))
    }

    pub async fn get(&self, id: Uuid) -> Result<Option<LogStream>> {
        sqlx::query_as(&format!("SELECT {COLUMNS} FROM log_streams WHERE id = $1"))
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db("read a log stream"))
    }

    /// The stream with its secret opened (for the `test` route). Never serialize the result.
    pub async fn get_with_secret(&self, id: Uuid) -> Result<Option<ClaimedStream>> {
        let row: Option<ClaimRow> = sqlx::query_as(&format!(
            "SELECT {COLUMNS}, secret, NULL::uuid AS lease_token FROM log_streams WHERE id = $1"
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db("read a log stream"))?;
        row.map(|r| self.claimed(r)).transpose()
    }

    /// Every stream, oldest first.
    pub async fn list(&self) -> Result<Vec<LogStream>> {
        sqlx::query_as(&format!(
            "SELECT {COLUMNS} FROM log_streams ORDER BY created_at, id"
        ))
        .fetch_all(&self.pool)
        .await
        .map_err(db("list log streams"))
    }

    /// Change the fields of `patch` that are set; `None` when the stream does not exist. The new
    /// values are checked against the stream's own kind by [`validate`]; the routes check the
    /// endpoint's safety.
    pub async fn update(&self, id: Uuid, patch: &UpdateLogStream<'_>) -> Result<Option<LogStream>> {
        let Some(current) = self.get(id).await? else {
            return Ok(None);
        };
        let name = patch.name.unwrap_or(&current.name);
        let endpoint = patch.endpoint.unwrap_or(&current.endpoint);
        let settings = patch.settings.as_ref().unwrap_or(&current.settings);
        let prefixes = patch.key_prefixes.unwrap_or(&current.key_prefixes);
        validate(&current.kind, name, endpoint, settings, prefixes)?;
        if let Some(status) = patch.status {
            if status != "active" && status != "disabled" {
                return Err(Error::Validation(
                    "status is active or disabled".to_string(),
                ));
            }
        }
        let sealed = match patch.secret {
            Some(secret) => Some(
                self.secrets
                    .encrypt(secret, &aad_log_stream_secret(id))
                    .map_err(crypto_err)?,
            ),
            None => None,
        };
        sqlx::query_as(&format!(
            "UPDATE log_streams SET name = $2, endpoint = $3, settings = $4, key_prefixes = $5, \
                    secret = COALESCE($6, secret), \
                    status = COALESCE($7, status), \
                    consecutive_failures = CASE WHEN $7 = 'active' THEN 0 ELSE consecutive_failures END, \
                    last_error = CASE WHEN $7 = 'active' THEN NULL ELSE last_error END, \
                    next_attempt_at = CASE WHEN $7 = 'active' THEN NOW() ELSE next_attempt_at END, \
                    updated_at = NOW() \
             WHERE id = $1 RETURNING {COLUMNS}"
        ))
        .bind(id)
        .bind(name.trim())
        .bind(endpoint)
        .bind(settings)
        .bind(prefixes)
        .bind(sealed)
        .bind(patch.status)
        .fetch_optional(&self.pool)
        .await
        .map_err(db("update a log stream"))
    }

    /// Delete a stream. True when it existed.
    pub async fn delete(&self, id: Uuid) -> Result<bool> {
        let done = sqlx::query("DELETE FROM log_streams WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(db("delete a log stream"))?;
        Ok(done.rows_affected() > 0)
    }

    /// Lease stream `id` for `lease_secs` seconds when it is not disabled, is due and no live
    /// lease holds it. One statement, so two callers never both get it.
    pub async fn claim(&self, id: Uuid, lease_secs: i64) -> Result<Option<ClaimedStream>> {
        let row: Option<ClaimRow> = sqlx::query_as(&format!(
            "UPDATE log_streams SET lease_until = NOW() + make_interval(secs => $2), \
                    lease_token = gen_random_uuid() \
             WHERE id = $1 AND status <> 'disabled' AND next_attempt_at <= NOW() \
               AND (lease_until IS NULL OR lease_until < NOW()) \
             RETURNING {COLUMNS}, secret, lease_token"
        ))
        .bind(id)
        .bind(lease_secs as f64)
        .fetch_optional(&self.pool)
        .await
        .map_err(db("lease a log stream"))?;
        row.map(|r| self.claimed(r)).transpose()
    }

    /// Lease the stream that has been due longest, if any. `only` limits the choice to those ids
    /// (the tests use it; the worker passes `None`) and `skip` leaves out the ids a pass has
    /// already served, so one pass serves a stream at most once.
    pub async fn claim_due(
        &self,
        lease_secs: i64,
        only: Option<&[Uuid]>,
        skip: &[Uuid],
    ) -> Result<Option<ClaimedStream>> {
        let row: Option<ClaimRow> = sqlx::query_as(&format!(
            "UPDATE log_streams SET lease_until = NOW() + make_interval(secs => $1), \
                    lease_token = gen_random_uuid() \
             WHERE id = (SELECT id FROM log_streams \
                         WHERE status <> 'disabled' AND next_attempt_at <= NOW() \
                           AND (lease_until IS NULL OR lease_until < NOW()) \
                           AND ($2::uuid[] IS NULL OR id = ANY($2)) \
                           AND NOT (id = ANY($3)) \
                         ORDER BY next_attempt_at, id LIMIT 1 FOR UPDATE SKIP LOCKED) \
             RETURNING {COLUMNS}, secret, lease_token"
        ))
        .bind(lease_secs as f64)
        .bind(only)
        .bind(skip)
        .fetch_optional(&self.pool)
        .await
        .map_err(db("lease the next log stream"))?;
        row.map(|r| self.claimed(r)).transpose()
    }

    /// Give the lease back. The stream is next due [`IDLE_RETRY_SECS`] from now (never earlier
    /// than it already was), so a pass that found nothing to send does not make it due again at
    /// once and the worker does not spin on it. Only the holder of `lease_token` can release: a
    /// pass whose lease ran out and was taken over changes nothing. True when it released.
    pub async fn release(&self, id: Uuid, lease_token: Uuid) -> Result<bool> {
        let done = sqlx::query(
            "UPDATE log_streams SET lease_until = NULL, lease_token = NULL, \
                    next_attempt_at = GREATEST(next_attempt_at, NOW() + make_interval(secs => $3)) \
             WHERE id = $1 AND lease_token = $2",
        )
        .bind(id)
        .bind(lease_token)
        .bind(IDLE_RETRY_SECS)
        .execute(&self.pool)
        .await
        .map_err(db("release a log stream"))?;
        Ok(done.rows_affected() > 0)
    }

    /// Move the checkpoint from `from` to `to` after a successful send, only if it still is at
    /// `from`. Resets the failure count, records the success and, for a `failing` stream, makes
    /// it `active` again (`recovered`). `keep_lease_secs` is `Some` when the worker has more
    /// pages to send: the lease is then renewed for that many seconds from now (a pass of many
    /// pages never outlives it) and the stream is due again at once; with `None` the lease is
    /// released and the stream is next due [`IDLE_RETRY_SECS`] from now. Only the holder of
    /// `lease_token` can move the checkpoint (`applied` is false for anyone else).
    pub async fn checkpoint(
        &self,
        id: Uuid,
        lease_token: Uuid,
        from: (DateTime<Utc>, Uuid),
        to: (DateTime<Utc>, Uuid),
        keep_lease_secs: Option<i64>,
    ) -> Result<CheckpointOutcome> {
        let row: Option<(bool,)> = sqlx::query_as(
            "WITH prev AS (SELECT status FROM log_streams WHERE id = $1 FOR UPDATE) \
             UPDATE log_streams l SET cursor_timestamp = $4, cursor_id = $5, \
                    consecutive_failures = 0, last_error = NULL, last_success_at = NOW(), \
                    status = CASE WHEN l.status = 'failing' THEN 'active' ELSE l.status END, \
                    lease_until = CASE WHEN $6::float8 IS NOT NULL \
                                       THEN NOW() + make_interval(secs => $6) END, \
                    lease_token = CASE WHEN $6::float8 IS NOT NULL THEN l.lease_token END, \
                    next_attempt_at = CASE WHEN $6::float8 IS NOT NULL THEN NOW() \
                                      ELSE NOW() + make_interval(secs => $7) END, \
                    updated_at = NOW() \
             FROM prev \
             WHERE l.id = $1 AND l.cursor_timestamp = $2 AND l.cursor_id = $3 \
               AND l.lease_token = $8 \
             RETURNING (prev.status = 'failing')",
        )
        .bind(id)
        .bind(from.0)
        .bind(from.1)
        .bind(to.0)
        .bind(to.1)
        .bind(keep_lease_secs.map(|s| s as f64))
        .bind(IDLE_RETRY_SECS)
        .bind(lease_token)
        .fetch_optional(&self.pool)
        .await
        .map_err(db("move a log stream checkpoint"))?;
        Ok(CheckpointOutcome {
            applied: row.is_some(),
            recovered: row.is_some_and(|r| r.0),
        })
    }

    /// Move the checkpoint forward past rows the audit log no longer holds, only if it still is
    /// at `from`. Not a delivery: no success is recorded, the lease stays. True when it moved.
    pub async fn skip_to(
        &self,
        id: Uuid,
        from: (DateTime<Utc>, Uuid),
        to: (DateTime<Utc>, Uuid),
    ) -> Result<bool> {
        let done = sqlx::query(
            "UPDATE log_streams SET cursor_timestamp = $4, cursor_id = $5, updated_at = NOW() \
             WHERE id = $1 AND cursor_timestamp = $2 AND cursor_id = $3",
        )
        .bind(id)
        .bind(from.0)
        .bind(from.1)
        .bind(to.0)
        .bind(to.1)
        .execute(&self.pool)
        .await
        .map_err(db("skip a log stream forward"))?;
        Ok(done.rows_affected() > 0)
    }

    /// Record a failed send: one more consecutive failure, the error text (cut to 500
    /// characters; it must name no URL query and no secret), the next attempt `retry_in` from
    /// now, and the lease released. The fifth failure in a row makes an `active` stream
    /// `failing` (`became_failing`, true once). `None` when the stream is gone or `lease_token`
    /// is not the token of the lease it holds now (a pass that lost its lease records nothing).
    pub async fn record_failure(
        &self,
        id: Uuid,
        lease_token: Uuid,
        error: &str,
        retry_in: Duration,
    ) -> Result<Option<FailureOutcome>> {
        let text: String = error.chars().take(MAX_ERROR_CHARS).collect();
        let row: Option<(i32, bool)> = sqlx::query_as(
            "WITH prev AS (SELECT status, consecutive_failures FROM log_streams \
                           WHERE id = $1 FOR UPDATE) \
             UPDATE log_streams l SET consecutive_failures = prev.consecutive_failures + 1, \
                    last_error = $2, next_attempt_at = NOW() + make_interval(secs => $3), \
                    lease_until = NULL, lease_token = NULL, updated_at = NOW(), \
                    status = CASE WHEN l.status = 'active' \
                                   AND prev.consecutive_failures + 1 >= $4 \
                                  THEN 'failing' ELSE l.status END \
             FROM prev WHERE l.id = $1 AND l.lease_token = $5 \
             RETURNING l.consecutive_failures, (prev.status = 'active' AND l.status = 'failing')",
        )
        .bind(id)
        .bind(&text)
        .bind(retry_in.num_milliseconds() as f64 / 1000.0)
        .bind(lullaby_common::webhook::STREAM_FAILING_AFTER)
        .bind(lease_token)
        .fetch_optional(&self.pool)
        .await
        .map_err(db("record a log stream failure"))?;
        Ok(
            row.map(|(consecutive_failures, became_failing)| FailureOutcome {
                consecutive_failures,
                became_failing,
            }),
        )
    }
}
