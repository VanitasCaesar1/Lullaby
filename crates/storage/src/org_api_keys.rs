//! Organization API keys (Wave 4 item 3, commit M1; migration 080).
//!
//! A key belongs to one organization and is never personal. The table keeps the SHA-256 digest of
//! the secret (32 raw bytes), a four-character hint and the lookup id; the secret is not here and
//! cannot be recovered. Creation takes a per-organization advisory lock so the live-key limit
//! holds under concurrent creates, and checks the scopes against the registry in the same
//! transaction. A key is live while it is not revoked and has not expired.

use chrono::{DateTime, Utc};
use lullaby_common::Error;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

/// Live keys an organization may hold.
pub const MAX_LIVE_KEYS_PER_ORG: i64 = 25;

/// A key without its digest: what lists and audit show.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct OrgApiKey {
    pub id: String,
    pub organization_id: Uuid,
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

/// What verification reads: the key, its digest and the status of its organization.
#[derive(Clone, sqlx::FromRow)]
pub struct KeyForVerify {
    pub id: String,
    pub organization_id: Uuid,
    pub name: String,
    pub secret_hash: Vec<u8>,
    pub scopes: Vec<String>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    /// `organizations.status` (`active`, `suspended`, `archived`).
    pub organization_status: String,
}

impl std::fmt::Debug for KeyForVerify {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyForVerify")
            .field("id", &self.id)
            .field("organization_id", &self.organization_id)
            .finish_non_exhaustive()
    }
}

impl KeyForVerify {
    /// Usable now: not revoked, not expired, organization active.
    pub fn is_usable(&self, now: DateTime<Utc>) -> bool {
        self.revoked_at.is_none() && self.expires_at > now && self.organization_status == "active"
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CreateKeyError {
    #[error("the organization already holds the most live keys")]
    LimitReached,
    /// Scopes that are not registered, or are retired.
    #[error("unregistered scopes")]
    UnknownScopes(Vec<String>),
    #[error("no such organization")]
    OrganizationNotFound,
    /// The id is taken (a random 128-bit id: only a bug or a replay).
    #[error("id already in use")]
    Duplicate,
    #[error(transparent)]
    Storage(#[from] Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeOutcome {
    Revoked,
    /// Revoked before; nothing changed.
    AlreadyRevoked,
    /// No such key in that organization.
    NotFound,
}

/// What `create` stores.
pub struct NewOrgApiKey<'a> {
    pub id: &'a str,
    pub organization_id: Uuid,
    pub name: &'a str,
    pub secret_hash: [u8; 32],
    pub secret_hint: &'a str,
    pub scopes: &'a [String],
    pub created_by: Uuid,
    pub expires_at: DateTime<Utc>,
}

const COLUMNS: &str = "id, organization_id, name, secret_hint, scopes, created_by, created_at, \
                       expires_at, last_used_at, revoked_at, revoked_by";

fn storage(what: &'static str) -> impl Fn(sqlx::Error) -> Error {
    move |e| Error::Storage(format!("Failed to {what}: {e}"))
}

pub struct OrgApiKeyStore {
    pool: PgPool,
}

impl OrgApiKeyStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Create a key. Refused with `LimitReached` at 25 live keys, `UnknownScopes` for a scope
    /// that is not in the registry or is retired, `OrganizationNotFound` for an unknown
    /// organization.
    pub async fn create(&self, new: NewOrgApiKey<'_>) -> Result<OrgApiKey, CreateKeyError> {
        let ctx = storage("create an API key");
        let mut tx = self.pool.begin().await.map_err(&ctx)?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(format!("org_credentials:{}", new.organization_id))
            .execute(&mut *tx)
            .await
            .map_err(&ctx)?;
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM organizations WHERE id = $1)")
                .bind(new.organization_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(&ctx)?;
        if !exists {
            return Err(CreateKeyError::OrganizationNotFound);
        }
        let active = crate::developer_scopes::active_among(&mut *tx, new.scopes).await?;
        let unknown = crate::developer_scopes::unregistered(new.scopes, &active);
        if !unknown.is_empty() {
            return Err(CreateKeyError::UnknownScopes(unknown));
        }
        let live: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM org_api_keys \
             WHERE organization_id = $1 AND revoked_at IS NULL AND expires_at > NOW()",
        )
        .bind(new.organization_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(&ctx)?;
        if live >= MAX_LIVE_KEYS_PER_ORG {
            return Err(CreateKeyError::LimitReached);
        }
        let inserted = sqlx::query_as(&format!(
            "INSERT INTO org_api_keys (id, organization_id, name, secret_hash, secret_hint, \
                 scopes, created_by, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
             RETURNING {COLUMNS}"
        ))
        .bind(new.id)
        .bind(new.organization_id)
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
                return Err(CreateKeyError::Duplicate)
            }
            Err(e) => return Err(CreateKeyError::Storage(ctx(e))),
        };
        tx.commit().await.map_err(&ctx)?;
        Ok(key)
    }

    /// Live keys of an organization (not revoked, not expired): a read, for a check before a
    /// create spends anything. `create` still checks under its lock.
    pub async fn live_count(&self, organization_id: Uuid) -> Result<i64, Error> {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM org_api_keys \
             WHERE organization_id = $1 AND revoked_at IS NULL AND expires_at > NOW()",
        )
        .bind(organization_id)
        .fetch_one(&self.pool)
        .await
        .map_err(storage("count API keys"))
    }

    /// Every key of an organization, newest first, revoked and expired ones included (the caller
    /// decides what to show).
    pub async fn list(&self, organization_id: Uuid) -> Result<Vec<OrgApiKey>, Error> {
        sqlx::query_as(&format!(
            "SELECT {COLUMNS} FROM org_api_keys WHERE organization_id = $1 \
             ORDER BY created_at DESC, id"
        ))
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await
        .map_err(storage("list API keys"))
    }

    /// One key of an organization.
    pub async fn get(&self, organization_id: Uuid, id: &str) -> Result<Option<OrgApiKey>, Error> {
        sqlx::query_as(&format!(
            "SELECT {COLUMNS} FROM org_api_keys WHERE organization_id = $1 AND id = $2"
        ))
        .bind(organization_id)
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage("read an API key"))
    }

    /// Revoke a key of an organization. Atomic: of several revokers one gets `Revoked`.
    pub async fn revoke(
        &self,
        organization_id: Uuid,
        id: &str,
        by: Uuid,
    ) -> Result<RevokeOutcome, Error> {
        let done = sqlx::query(
            "UPDATE org_api_keys SET revoked_at = NOW(), revoked_by = $3 \
             WHERE organization_id = $1 AND id = $2 AND revoked_at IS NULL",
        )
        .bind(organization_id)
        .bind(id)
        .bind(by)
        .execute(&self.pool)
        .await
        .map_err(storage("revoke an API key"))?;
        if done.rows_affected() > 0 {
            return Ok(RevokeOutcome::Revoked);
        }
        Ok(if self.get(organization_id, id).await?.is_some() {
            RevokeOutcome::AlreadyRevoked
        } else {
            RevokeOutcome::NotFound
        })
    }

    /// The key behind a lookup id, for verification, with its digest and its organization's
    /// status. `None` for an unknown id.
    pub async fn find_for_verify(&self, id: &str) -> Result<Option<KeyForVerify>, Error> {
        sqlx::query_as(
            "SELECT k.id, k.organization_id, k.name, k.secret_hash, k.scopes, k.expires_at, \
                    k.revoked_at, o.status AS organization_status \
             FROM org_api_keys k JOIN organizations o ON o.id = k.organization_id \
             WHERE k.id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage("look up an API key"))
    }

    /// Record a use, at most once a minute per key. True when this call wrote.
    pub async fn touch(&self, id: &str) -> Result<bool, Error> {
        let done = sqlx::query(
            "UPDATE org_api_keys SET last_used_at = NOW() WHERE id = $1 \
             AND (last_used_at IS NULL OR last_used_at < NOW() - INTERVAL '1 minute')",
        )
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(storage("record an API key use"))?;
        Ok(done.rows_affected() > 0)
    }
}

/// Revoke every live key of an organization, in the caller's transaction (archiving an
/// organization). Returns how many were revoked.
pub async fn revoke_all_for_org_in(
    conn: &mut PgConnection,
    organization_id: Uuid,
    by: Uuid,
) -> Result<u64, Error> {
    let done = sqlx::query(
        "UPDATE org_api_keys SET revoked_at = NOW(), revoked_by = $2 \
         WHERE organization_id = $1 AND revoked_at IS NULL",
    )
    .bind(organization_id)
    .bind(by)
    .execute(conn)
    .await
    .map_err(storage("revoke the keys of an organization"))?;
    Ok(done.rows_affected())
}
