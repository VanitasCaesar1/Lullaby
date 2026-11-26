//! Which certificate-expiry notices went out (enterprise SSO design, Phase B, commit B8;
//! migration 076): one row per (organization, certificate, threshold).

use lullaby_common::{Error, Result};
use sqlx::PgPool;
use uuid::Uuid;

pub struct SsoCertNoticeStore {
    pool: PgPool,
}

impl SsoCertNoticeStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Claim the notice of `threshold_days` for the certificate: `true` for the one caller that
    /// inserted the row (it sends), `false` when it was already claimed.
    pub async fn claim(
        &self,
        org_id: Uuid,
        cert_sha256: &str,
        threshold_days: i32,
    ) -> Result<bool> {
        let claimed: Option<i32> = sqlx::query_scalar(
            "INSERT INTO sso_cert_notices (organization_id, cert_sha256, threshold_days) \
             VALUES ($1, $2, $3) ON CONFLICT DO NOTHING RETURNING threshold_days",
        )
        .bind(org_id)
        .bind(cert_sha256)
        .bind(threshold_days)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to claim a certificate notice: {e}")))?;
        Ok(claimed.is_some())
    }

    /// Give a claim back after its notice could not be sent, so the next run tries again.
    pub async fn release(
        &self,
        org_id: Uuid,
        cert_sha256: &str,
        threshold_days: i32,
    ) -> Result<()> {
        sqlx::query(
            "DELETE FROM sso_cert_notices \
              WHERE organization_id = $1 AND cert_sha256 = $2 AND threshold_days = $3",
        )
        .bind(org_id)
        .bind(cert_sha256)
        .bind(threshold_days)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to release a certificate notice: {e}")))?;
        Ok(())
    }

    /// The ids of active organizations whose live connection is SAML.
    pub async fn saml_organizations(&self) -> Result<Vec<Uuid>> {
        sqlx::query_scalar(
            "SELECT id FROM organizations \
              WHERE status = 'active' AND sso_config->>'type' = 'saml' ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to list SAML organizations: {e}")))
    }
}
