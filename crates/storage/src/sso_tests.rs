//! Results of test sign-ins of an organization's SSO connection (enterprise SSO design, Phase B,
//! commit B2; migration 072).
//!
//! A test is an IdP round trip that signs nobody in. Its result names what was tested (`draft` or
//! `live`) and at which version, so "tested in 30 days" means a `verified` result of the live
//! version, run against the draft before approval or against the live connection after. `result`
//! is the masked report an administrator may read: never an address, a subject or a token. An
//! organization keeps its 20 newest results; the oldest go when a new one is stored.

use chrono::{DateTime, Utc};
use lullaby_common::{Error, Result};
use sqlx::PgPool;
use uuid::Uuid;

/// Results kept per organization.
pub const KEEP_PER_ORG: i64 = 20;

/// One `sso_test_results` row.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SsoTestResult {
    pub id: Uuid,
    pub organization_id: Uuid,
    /// `draft` or `live`.
    pub target: String,
    pub version: i64,
    pub actor_id: Option<Uuid>,
    /// The setup link that started the test (migration 086); `actor_id` is `NULL` then.
    pub setup_link_id: Option<Uuid>,
    /// `verified` or `failed`.
    pub status: String,
    /// Why it failed (a short code); `None` for a verified test.
    pub reason: Option<String>,
    pub idp_mfa: Option<bool>,
    pub result: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

/// A result to store.
#[derive(Debug, Clone)]
pub struct NewSsoTestResult {
    pub organization_id: Uuid,
    pub target: String,
    pub version: i64,
    pub actor_id: Option<Uuid>,
    pub setup_link_id: Option<Uuid>,
    pub verified: bool,
    pub reason: Option<String>,
    pub idp_mfa: Option<bool>,
    pub result: serde_json::Value,
}

const COLUMNS: &str = "id, organization_id, target, version, actor_id, setup_link_id, status, \
                       reason, idp_mfa, result, created_at";

pub struct SsoTestStore {
    pool: PgPool,
}

impl SsoTestStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Store a result and drop the organization's results beyond the newest [`KEEP_PER_ORG`], in
    /// one transaction. Returns the new row's id.
    pub async fn insert(&self, new: &NewSsoTestResult) -> Result<Uuid> {
        let ctx =
            |e: sqlx::Error| Error::Storage(format!("Failed to store an SSO test result: {e}"));
        let id = Uuid::new_v4();
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        sqlx::query(
            "INSERT INTO sso_test_results \
                 (id, organization_id, target, version, actor_id, setup_link_id, status, reason, \
                  idp_mfa, result) \
             VALUES ($1, $2, $3, $4, $5, $10, $6, $7, $8, $9)",
        )
        .bind(id)
        .bind(new.organization_id)
        .bind(&new.target)
        .bind(new.version)
        .bind(new.actor_id)
        .bind(if new.verified { "verified" } else { "failed" })
        .bind(&new.reason)
        .bind(new.idp_mfa)
        .bind(&new.result)
        .bind(new.setup_link_id)
        .execute(&mut *tx)
        .await
        .map_err(ctx)?;
        sqlx::query(
            "DELETE FROM sso_test_results WHERE organization_id = $1 AND id IN ( \
                 SELECT id FROM sso_test_results WHERE organization_id = $1 \
                 ORDER BY created_at DESC, id DESC OFFSET $2)",
        )
        .bind(new.organization_id)
        .bind(KEEP_PER_ORG)
        .execute(&mut *tx)
        .await
        .map_err(ctx)?;
        tx.commit().await.map_err(ctx)?;
        Ok(id)
    }

    /// The newest results of the organization, newest first.
    pub async fn list(&self, org_id: Uuid, limit: i64) -> Result<Vec<SsoTestResult>> {
        sqlx::query_as(&format!(
            "SELECT {COLUMNS} FROM sso_test_results WHERE organization_id = $1 \
             ORDER BY created_at DESC, id DESC LIMIT $2"
        ))
        .bind(org_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to list SSO test results: {e}")))
    }

    /// The newest results a setup link started, newest first. The portal shows these and no others.
    pub async fn list_for_link(
        &self,
        org_id: Uuid,
        link_id: Uuid,
        limit: i64,
    ) -> Result<Vec<SsoTestResult>> {
        sqlx::query_as(&format!(
            "SELECT {COLUMNS} FROM sso_test_results \
              WHERE organization_id = $1 AND setup_link_id = $2 \
              ORDER BY created_at DESC, id DESC LIMIT $3"
        ))
        .bind(org_id)
        .bind(link_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to list SSO test results: {e}")))
    }

    /// When the newest `verified` result of `version` was stored, at any target. The live version
    /// is "tested" through it (a test of the draft that became that version counts).
    pub async fn last_verified_at(
        &self,
        org_id: Uuid,
        version: i64,
    ) -> Result<Option<DateTime<Utc>>> {
        sqlx::query_scalar(
            "SELECT MAX(created_at) FROM sso_test_results \
             WHERE organization_id = $1 AND version = $2 AND status = 'verified'",
        )
        .bind(org_id)
        .bind(version)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to read the SSO test time: {e}")))
    }

    /// When the newest `verified` result of `version` in which the IdP said more than one factor
    /// was used (`idp_mfa`) was stored, at any target (B6: the proof that turning on the
    /// organization's MFA requirement locks nobody out).
    pub async fn last_idp_mfa_at(
        &self,
        org_id: Uuid,
        version: i64,
    ) -> Result<Option<DateTime<Utc>>> {
        sqlx::query_scalar(
            "SELECT MAX(created_at) FROM sso_test_results \
             WHERE organization_id = $1 AND version = $2 AND status = 'verified' \
               AND idp_mfa IS TRUE",
        )
        .bind(org_id)
        .bind(version)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to read the SSO MFA test time: {e}")))
    }
}
