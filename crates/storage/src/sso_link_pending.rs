//! The pending first-link proof of an SSO sign-in (enterprise SSO design §A.11, migration 068;
//! commit A13). The callback leaves one when the subject has no link and an existing account
//! holds the address; the person's proof turns it into a link and a session.
//!
//! Only hashes of the two secrets are stored (the URL-fragment secret and the `HttpOnly` cookie's
//! token). The consume is one `DELETE ... RETURNING`, so of two concurrent proofs of one pending
//! link exactly one gets the row.

use chrono::{DateTime, Utc};
use lullaby_common::{Error, Result};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::Initiated;

/// How long a pending link lives (§A.11).
pub const PENDING_TTL_SECS: i64 = 600;
/// Failed proofs one pending link allows.
pub const MAX_PENDING_ATTEMPTS: i32 = 5;

/// One `sso_link_pending` row.
#[derive(Debug, Clone, PartialEq)]
pub struct SsoLinkPending {
    /// SHA-256 (hex) of the secret in the URL fragment.
    pub id_hash: String,
    /// SHA-256 (hex) of the token in the `lullaby_sso_handoff` cookie.
    pub browser_hash: String,
    pub organization_id: Uuid,
    /// The account the person must prove they hold.
    pub user_id: Uuid,
    pub idp_key: String,
    pub subject: String,
    pub name_id_format: Option<String>,
    /// `["sso"]` or `["sso","idp_mfa"]`: what the IdP proved.
    pub amr: Vec<String>,
    pub initiated: Initiated,
    pub flow_id: Option<String>,
    /// `{"name", "groups", "external_id", "idp_session_hash"}`: never the address, the IdP's
    /// raw attributes or the NameID (the hash is keyed; absent for OIDC and for rows from before
    /// phase C).
    pub identity: serde_json::Value,
    /// The e-mail code requested for this link, if any.
    pub otp_request_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub attempts: i32,
    pub expires_at: DateTime<Utc>,
}

type Row = (
    String,
    String,
    Uuid,
    Uuid,
    String,
    String,
    Option<String>,
    Vec<String>,
    String,
    Option<String>,
    serde_json::Value,
    Option<Uuid>,
    DateTime<Utc>,
    i32,
    DateTime<Utc>,
);

const COLUMNS: &str = "id_hash, browser_hash, organization_id, user_id, idp_key, subject, \
                       name_id_format, amr, initiated, flow_id, identity, otp_request_id, \
                       created_at, attempts, expires_at";

fn pending_of(row: Row) -> SsoLinkPending {
    let (
        id_hash,
        browser_hash,
        organization_id,
        user_id,
        idp_key,
        subject,
        name_id_format,
        amr,
        initiated,
        flow_id,
        identity,
        otp_request_id,
        created_at,
        attempts,
        expires_at,
    ) = row;
    SsoLinkPending {
        id_hash,
        browser_hash,
        organization_id,
        user_id,
        idp_key,
        subject,
        name_id_format,
        amr,
        // The column is constrained to the two values; anything else reads as the stricter one.
        initiated: if initiated == "sp" {
            Initiated::Sp
        } else {
            Initiated::Idp
        },
        flow_id,
        identity,
        otp_request_id,
        created_at,
        attempts,
        expires_at,
    }
}

pub struct SsoLinkPendingStore {
    pool: PgPool,
}

impl SsoLinkPendingStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Store a pending link, and drop the ones that have expired.
    pub async fn insert(&self, pending: &SsoLinkPending) -> Result<()> {
        let storage = |what: &str, e: sqlx::Error| Error::Storage(format!("{what}: {e}"));
        sqlx::query("DELETE FROM sso_link_pending WHERE expires_at < NOW()")
            .execute(&self.pool)
            .await
            .map_err(|e| storage("Failed to clean pending SSO links", e))?;
        sqlx::query(
            "INSERT INTO sso_link_pending \
                 (id_hash, browser_hash, organization_id, user_id, idp_key, subject, \
                  name_id_format, amr, initiated, flow_id, identity, otp_request_id, \
                  created_at, attempts, expires_at) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)",
        )
        .bind(&pending.id_hash)
        .bind(&pending.browser_hash)
        .bind(pending.organization_id)
        .bind(pending.user_id)
        .bind(&pending.idp_key)
        .bind(&pending.subject)
        .bind(&pending.name_id_format)
        .bind(&pending.amr)
        .bind(pending.initiated.as_str())
        .bind(&pending.flow_id)
        .bind(&pending.identity)
        .bind(pending.otp_request_id)
        .bind(pending.created_at)
        .bind(pending.attempts)
        .bind(pending.expires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| storage("Failed to insert pending SSO link", e))?;
        Ok(())
    }

    /// The live (unexpired) pending link with this hash.
    pub async fn get(&self, id_hash: &str) -> Result<Option<SsoLinkPending>> {
        let row: Option<Row> = sqlx::query_as(&format!(
            "SELECT {COLUMNS} FROM sso_link_pending WHERE id_hash = $1 AND expires_at > NOW()"
        ))
        .bind(id_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to read pending SSO link: {e}")))?;
        Ok(row.map(pending_of))
    }

    /// Remember the e-mail code sent for this link. `false` when the link is gone.
    pub async fn set_otp_request(&self, id_hash: &str, request_id: Uuid) -> Result<bool> {
        let done = sqlx::query(
            "UPDATE sso_link_pending SET otp_request_id = $2 \
              WHERE id_hash = $1 AND expires_at > NOW()",
        )
        .bind(id_hash)
        .bind(request_id)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to store the code request: {e}")))?;
        Ok(done.rows_affected() == 1)
    }

    /// Count one failed proof, atomically: the new count, or `None` when the link is gone.
    pub async fn record_failure(&self, id_hash: &str) -> Result<Option<i32>> {
        sqlx::query_scalar(
            "UPDATE sso_link_pending SET attempts = attempts + 1 \
              WHERE id_hash = $1 AND expires_at > NOW() RETURNING attempts",
        )
        .bind(id_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to count the failed proof: {e}")))
    }

    /// Take the pending link exactly once, on the caller's transaction: one
    /// `DELETE ... RETURNING`, so of two proofs racing on one link one gets the row.
    pub async fn consume_in(
        &self,
        conn: &mut PgConnection,
        id_hash: &str,
    ) -> Result<Option<SsoLinkPending>> {
        let row: Option<Row> = sqlx::query_as(&format!(
            "DELETE FROM sso_link_pending WHERE id_hash = $1 AND expires_at > NOW() \
             RETURNING {COLUMNS}"
        ))
        .bind(id_hash)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| Error::Storage(format!("Failed to consume pending SSO link: {e}")))?;
        Ok(row.map(pending_of))
    }
}
