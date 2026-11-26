//! The one-time handoff a finished SSO sign-in leaves for the browser (enterprise SSO design
//! §A.1, migration 066; commit A8). Only hashes are stored: the secret travels in the page's URL
//! fragment, the browser token in an `HttpOnly` cookie.

use chrono::{DateTime, Utc};
use lullaby_common::{Error, Result};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

/// Who began the sign-in (`sso_handoffs.initiated`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Initiated {
    /// This service redirected the browser to the IdP.
    Sp,
    /// The IdP posted an unsolicited response.
    Idp,
}

impl Initiated {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sp => "sp",
            Self::Idp => "idp",
        }
    }

    fn parse(s: &str) -> Self {
        // The column is constrained to the two values; anything else reads as the stricter one.
        if s == "sp" {
            Self::Sp
        } else {
            Self::Idp
        }
    }
}

/// One `sso_handoffs` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsoHandoff {
    /// SHA-256 (hex) of the secret in the URL fragment.
    pub handoff_hash: String,
    /// SHA-256 (hex) of the token in the `lullaby_sso_handoff` cookie.
    pub browser_hash: String,
    /// The session the sign-in made (bound to the organization).
    pub session_id: Uuid,
    pub initiated: Initiated,
    /// The hosted page's id of the sign-in it started; `None` when the IdP started it.
    pub flow_id: Option<String>,
    pub expires_at: DateTime<Utc>,
}

type HandoffRow = (String, String, Uuid, String, Option<String>, DateTime<Utc>);

fn handoff_of(row: HandoffRow) -> SsoHandoff {
    let (handoff_hash, browser_hash, session_id, initiated, flow_id, expires_at) = row;
    SsoHandoff {
        handoff_hash,
        browser_hash,
        session_id,
        initiated: Initiated::parse(&initiated),
        flow_id,
        expires_at,
    }
}

pub struct SsoHandoffStore {
    pool: PgPool,
}

impl SsoHandoffStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Insert a handoff on the caller's connection or transaction (`&mut tx`), so it exists
    /// exactly when the session it points at does.
    pub async fn insert_in(&self, conn: &mut PgConnection, handoff: &SsoHandoff) -> Result<()> {
        sqlx::query(
            "INSERT INTO sso_handoffs \
                 (handoff_hash, browser_hash, session_id, initiated, flow_id, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&handoff.handoff_hash)
        .bind(&handoff.browser_hash)
        .bind(handoff.session_id)
        .bind(handoff.initiated.as_str())
        .bind(&handoff.flow_id)
        .bind(handoff.expires_at)
        .execute(&mut *conn)
        .await
        .map_err(|e| Error::Storage(format!("Failed to insert SSO handoff: {e}")))?;
        Ok(())
    }

    /// Take a handoff exactly once, on the caller's transaction: one `DELETE ... RETURNING`, so
    /// of two callers racing on the same secret one gets the row. An expired handoff is not
    /// returned (and stays for the session's deletion to remove).
    pub async fn consume_in(
        &self,
        conn: &mut PgConnection,
        handoff_hash: &str,
    ) -> Result<Option<SsoHandoff>> {
        let row: Option<HandoffRow> = sqlx::query_as(
            "DELETE FROM sso_handoffs WHERE handoff_hash = $1 AND expires_at > NOW() \
             RETURNING handoff_hash, browser_hash, session_id, initiated, flow_id, expires_at",
        )
        .bind(handoff_hash)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| Error::Storage(format!("Failed to consume SSO handoff: {e}")))?;
        Ok(row.map(handoff_of))
    }

    /// Read a handoff without taking it (tests, and the audit of what a callback made).
    pub async fn get(&self, handoff_hash: &str) -> Result<Option<SsoHandoff>> {
        let row: Option<HandoffRow> = sqlx::query_as(
            "SELECT handoff_hash, browser_hash, session_id, initiated, flow_id, expires_at \
               FROM sso_handoffs WHERE handoff_hash = $1",
        )
        .bind(handoff_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to read SSO handoff: {e}")))?;
        Ok(row.map(handoff_of))
    }
}
