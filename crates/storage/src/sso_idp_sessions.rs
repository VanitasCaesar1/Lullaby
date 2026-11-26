//! Which Lullaby sessions an IdP identity has (enterprise SSO phase C, C7; migration 089).
//!
//! One row per `(organization, user, name_id_hash)`: written when an SSO sign-in's session is
//! created, deleted by the logout it enables. The hash is a keyed hash of the NameID computed by
//! the caller (`protection::ProtectionKey::idp_session_key`); this store never sees a NameID.
//! There is no foreign key to `sessions` (see the migration for why).

use chrono::{DateTime, Utc};
use lullaby_common::{Error, Result};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::sessions::SessionStore;

/// What a logout did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ended {
    /// The users whose rows were deleted.
    pub users: Vec<Uuid>,
    /// Live sessions bound to the organization that were revoked.
    pub sessions: u64,
}

pub struct SsoIdpSessionStore {
    pool: PgPool,
}

impl SsoIdpSessionStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Record that `user_id` signed in to `organization_id` as the identity `name_id_hash`, on the
    /// caller's transaction. A person who signs in again keeps one row and the later expiry.
    pub async fn upsert_in(
        &self,
        conn: &mut PgConnection,
        organization_id: Uuid,
        user_id: Uuid,
        name_id_hash: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO sso_idp_sessions (organization_id, user_id, name_id_hash, expires_at) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (organization_id, user_id, name_id_hash) \
             DO UPDATE SET expires_at = GREATEST(sso_idp_sessions.expires_at, EXCLUDED.expires_at)",
        )
        .bind(organization_id)
        .bind(user_id)
        .bind(name_id_hash)
        .bind(expires_at)
        .execute(&mut *conn)
        .await
        .map_err(|e| Error::Storage(format!("Failed to record an IdP session: {e}")))?;
        Ok(())
    }

    /// End every session of the identity in the organization, on the caller's transaction: delete
    /// its rows, and revoke the sessions of each of those users that are bound to this
    /// organization (only this one: another organization's sessions and the user's unbound
    /// sessions are never touched). No row is `Ended::default()`.
    pub async fn end_in(
        &self,
        conn: &mut PgConnection,
        organization_id: Uuid,
        name_id_hash: &str,
    ) -> Result<Ended> {
        let mut users: Vec<Uuid> = sqlx::query_scalar(
            "DELETE FROM sso_idp_sessions WHERE organization_id = $1 AND name_id_hash = $2 \
             RETURNING user_id",
        )
        .bind(organization_id)
        .bind(name_id_hash)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| Error::Storage(format!("Failed to read IdP sessions: {e}")))?;
        users.sort();
        users.dedup();
        let mut sessions = 0;
        for user in &users {
            sessions += SessionStore::end_bound_in(conn, *user, &[organization_id]).await?;
        }
        Ok(Ended { users, sessions })
    }

    /// Delete the rows that expired before `cutoff` (the retention worker's expired-sessions step).
    pub async fn cleanup_expired(&self, cutoff: DateTime<Utc>) -> Result<u64> {
        let result = sqlx::query("DELETE FROM sso_idp_sessions WHERE expires_at < $1")
            .bind(cutoff)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to clean IdP sessions: {e}")))?;
        Ok(result.rows_affected())
    }

    /// Rows of one organization (tests and the console's counts).
    pub async fn count_for_org(&self, organization_id: Uuid) -> Result<i64> {
        sqlx::query_scalar("SELECT COUNT(*) FROM sso_idp_sessions WHERE organization_id = $1")
            .bind(organization_id)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to count IdP sessions: {e}")))
    }
}
