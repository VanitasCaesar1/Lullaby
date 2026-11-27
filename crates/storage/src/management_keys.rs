//! Management keys: bearer credentials for the admin API (migration 004).
//!
//! A key acts as the console account that created it, capped at the Admin role and at its
//! scopes (`lullaby_api::management_keys`). The table keeps the SHA-256 digest of the secret (32
//! raw bytes), a four-character hint and the lookup id; the secret cannot be recovered. Creation
//! takes an advisory lock so the live-key limit holds under concurrent creates. A key is live
//! while it is not revoked and has not expired.

use chrono::{DateTime, Utc};
use lullaby_common::Error;
use sqlx::PgPool;
use uuid::Uuid;

/// Live keys a deployment may hold.
pub const MAX_LIVE_MANAGEMENT_KEYS: i64 = 50;

/// A key without its digest: what lists and audit show.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ManagementKey {
    pub id: String,
    pub name: String,
    pub secret_hint: String,
    pub scopes: Vec<String>,
    pub created_by: Uuid,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoked_by: Option<Uuid>,
}

impl ManagementKey {
    /// Usable now: not revoked, not expired.
    pub fn is_live(&self, now: DateTime<Utc>) -> bool {
        self.revoked_at.is_none() && self.expires_at > now
    }
}

/// What verification reads: the key and its digest.
#[derive(Clone, sqlx::FromRow)]
pub struct ManagementKeyForVerify {
    pub id: String,
    pub name: String,
    pub secret_hash: Vec<u8>,
    pub scopes: Vec<String>,
    pub created_by: Uuid,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

impl std::fmt::Debug for ManagementKeyForVerify {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManagementKeyForVerify")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl ManagementKeyForVerify {
    /// Usable now: not revoked, not expired.
    pub fn is_usable(&self, now: DateTime<Utc>) -> bool {
        self.revoked_at.is_none() && self.expires_at > now
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CreateManagementKeyError {
    #[error("the deployment already holds the most live management keys")]
    LimitReached,
    /// The id is taken (a random 128-bit id: only a bug or a replay).
    #[error("id already in use")]
    Duplicate,
    #[error(transparent)]
    Storage(#[from] Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeManagementKeyOutcome {
    Revoked,
    /// Revoked before; nothing changed.
    AlreadyRevoked,
    NotFound,
}

/// What `create` stores.
pub struct NewManagementKey<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub secret_hash: [u8; 32],
    pub secret_hint: &'a str,
    pub scopes: &'a [String],
    pub created_by: Uuid,
    pub expires_at: DateTime<Utc>,
}

const COLUMNS: &str = "id, name, secret_hint, scopes, created_by, created_at, expires_at, \
                       last_used_at, revoked_at, revoked_by";

fn storage(what: &'static str) -> impl Fn(sqlx::Error) -> Error {
    move |e| Error::Storage(format!("Failed to {what}: {e}"))
}

pub struct ManagementKeyStore {
    pool: PgPool,
}

impl ManagementKeyStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Create a key. Refused with `LimitReached` at [`MAX_LIVE_MANAGEMENT_KEYS`] live keys.
    pub async fn create(
        &self,
        new: NewManagementKey<'_>,
    ) -> Result<ManagementKey, CreateManagementKeyError> {
        let ctx = storage("create a management key");
        let mut tx = self.pool.begin().await.map_err(&ctx)?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('management_keys', 0))")
            .execute(&mut *tx)
            .await
            .map_err(&ctx)?;
        let live: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM management_keys \
             WHERE revoked_at IS NULL AND expires_at > NOW()",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(&ctx)?;
        if live >= MAX_LIVE_MANAGEMENT_KEYS {
            return Err(CreateManagementKeyError::LimitReached);
        }
        let inserted = sqlx::query_as(&format!(
            "INSERT INTO management_keys (id, name, secret_hash, secret_hint, scopes, created_by, \
                 expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7) \
             RETURNING {COLUMNS}"
        ))
        .bind(new.id)
        .bind(new.name)
        .bind(&new.secret_hash[..])
        .bind(new.secret_hint)
        .bind(new.scopes)
        .bind(new.created_by)
        .bind(new.expires_at)
        .fetch_one(&mut *tx)
        .await;
        let key = match inserted {
            Ok(key) => key,
            Err(sqlx::Error::Database(db)) if db.is_unique_violation() => {
                return Err(CreateManagementKeyError::Duplicate)
            }
            Err(e) => return Err(CreateManagementKeyError::Storage(ctx(e))),
        };
        tx.commit().await.map_err(&ctx)?;
        Ok(key)
    }

    /// Every key, newest first, revoked and expired ones included.
    pub async fn list(&self) -> Result<Vec<ManagementKey>, Error> {
        sqlx::query_as(&format!(
            "SELECT {COLUMNS} FROM management_keys ORDER BY created_at DESC, id LIMIT 500"
        ))
        .fetch_all(&self.pool)
        .await
        .map_err(storage("list management keys"))
    }

    pub async fn get(&self, id: &str) -> Result<Option<ManagementKey>, Error> {
        sqlx::query_as(&format!(
            "SELECT {COLUMNS} FROM management_keys WHERE id = $1"
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage("read a management key"))
    }

    /// Revoke a key. Atomic: of several revokers one gets `Revoked`.
    pub async fn revoke(&self, id: &str, by: Uuid) -> Result<RevokeManagementKeyOutcome, Error> {
        let done = sqlx::query(
            "UPDATE management_keys SET revoked_at = NOW(), revoked_by = $2 \
             WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(id)
        .bind(by)
        .execute(&self.pool)
        .await
        .map_err(storage("revoke a management key"))?;
        if done.rows_affected() > 0 {
            return Ok(RevokeManagementKeyOutcome::Revoked);
        }
        Ok(if self.get(id).await?.is_some() {
            RevokeManagementKeyOutcome::AlreadyRevoked
        } else {
            RevokeManagementKeyOutcome::NotFound
        })
    }

    /// The key behind a lookup id, with its digest. `None` for an unknown id.
    pub async fn find_for_verify(&self, id: &str) -> Result<Option<ManagementKeyForVerify>, Error> {
        sqlx::query_as(
            "SELECT id, name, secret_hash, scopes, created_by, expires_at, revoked_at \
             FROM management_keys WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage("look up a management key"))
    }

    /// Record a use, at most once a minute per key. True when this call wrote.
    pub async fn touch(&self, id: &str) -> Result<bool, Error> {
        let done = sqlx::query(
            "UPDATE management_keys SET last_used_at = NOW() WHERE id = $1 \
             AND (last_used_at IS NULL OR last_used_at < NOW() - INTERVAL '1 minute')",
        )
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(storage("record a management key use"))?;
        Ok(done.rows_affected() > 0)
    }
}
