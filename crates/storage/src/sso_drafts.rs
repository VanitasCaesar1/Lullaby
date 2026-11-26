//! Drafts of an organization's SSO connection (enterprise SSO design, Phase B, commit B1;
//! migration 071).
//!
//! `organizations.sso_config` is the live connection. Configure and metadata refresh write a
//! draft here instead, and only an approval (`OrganizationStore::publish_draft_in`) copies it
//! live. One draft per organization; its `version` comes from `organizations.sso_version_seq`,
//! which every draft write bumps, so a version never repeats (not after a discard, not after the
//! connection is removed). The secret keys inside `config` are sealed with the associated data
//! `sso_config_draft:<organization id>`, so a sealed draft opens nowhere else.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use lullaby_common::{Error, Result, SecretBox, SsoConfig};
use sqlx::PgPool;
use uuid::Uuid;

use crate::secrets::{aad_sso_config_draft, crypto_err};

/// One `sso_config_drafts` row, its secrets opened.
#[derive(Debug, Clone)]
pub struct SsoDraft {
    pub organization_id: Uuid,
    /// The ETag of the draft.
    pub version: i64,
    /// `organizations.sso_config_version` when the draft was started: the live version it was
    /// written against.
    pub base_version: i64,
    pub config: SsoConfig,
    pub created_by: Option<Uuid>,
    pub updated_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// `editing` until [`SsoDraftStore::submit`]; any later write returns it to `editing`.
    pub status: DraftStatus,
    pub submitted_by: Option<Uuid>,
    pub submitted_at: Option<DateTime<Utc>>,
    /// The setup link that last saved (or submitted) the draft, when one did (migration 086). A
    /// link has no user, so the user columns above stay `NULL` for its writes; an owner's or
    /// admin's save clears this.
    pub via_setup_link: Option<Uuid>,
}

/// Where a draft is on its way to approval (migration 073).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DraftStatus {
    Editing,
    Submitted,
}

impl DraftStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Editing => "editing",
            Self::Submitted => "submitted",
        }
    }

    fn from_db(value: &str) -> Self {
        if value == "submitted" {
            Self::Submitted
        } else {
            Self::Editing
        }
    }
}

/// What a submit did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitOutcome {
    /// Frozen at this version, now `submitted` (also when it already was).
    Submitted,
    /// There is a draft, at another version.
    Stale,
    NoDraft,
}

/// What a draft write did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaveOutcome {
    /// Written; this is the new version.
    Saved(i64),
    /// The draft is not at the version the caller read (or there is one and the caller read
    /// none, or the reverse). Nothing was written.
    Stale,
    /// No such organization.
    NoOrganization,
}

/// What a discard did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscardOutcome {
    Deleted,
    /// There is a draft, at another version.
    Stale,
    NoDraft,
    /// The draft is at that version but is `submitted`: [`SsoDraftStore::discard_editing`] leaves
    /// it for the owners.
    NotEditing,
}

#[derive(sqlx::FromRow)]
struct DraftRow {
    organization_id: Uuid,
    version: i64,
    base_version: i64,
    config: serde_json::Value,
    created_by: Option<Uuid>,
    updated_by: Option<Uuid>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    status: String,
    submitted_by: Option<Uuid>,
    submitted_at: Option<DateTime<Utc>>,
    via_setup_link: Option<Uuid>,
}

pub struct SsoDraftStore {
    pool: PgPool,
    secrets: Arc<SecretBox>,
}

impl SsoDraftStore {
    pub fn new(pool: PgPool, secrets: Arc<SecretBox>) -> Self {
        Self { pool, secrets }
    }

    fn draft(&self, row: DraftRow) -> Result<SsoDraft> {
        let mut doc = row.config;
        self.secrets
            .open_json(&mut doc, &aad_sso_config_draft(row.organization_id))
            .map_err(crypto_err)?;
        let config: SsoConfig = serde_json::from_value(doc)
            .map_err(|_| Error::Storage("A stored SSO draft cannot be read".to_string()))?;
        Ok(SsoDraft {
            organization_id: row.organization_id,
            version: row.version,
            base_version: row.base_version,
            config,
            created_by: row.created_by,
            updated_by: row.updated_by,
            created_at: row.created_at,
            updated_at: row.updated_at,
            status: DraftStatus::from_db(&row.status),
            submitted_by: row.submitted_by,
            submitted_at: row.submitted_at,
            via_setup_link: row.via_setup_link,
        })
    }

    /// The organization's draft, if it has one.
    pub async fn get(&self, org_id: Uuid) -> Result<Option<SsoDraft>> {
        let row: Option<DraftRow> = sqlx::query_as(
            "SELECT organization_id, version, base_version, config, created_by, updated_by, \
                    created_at, updated_at, status, submitted_by, submitted_at, via_setup_link \
             FROM sso_config_drafts WHERE organization_id = $1",
        )
        .bind(org_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to read the SSO draft: {e}")))?;
        row.map(|r| self.draft(r)).transpose()
    }

    /// Write the draft. `expected` is the version the caller read (`None`: it read no draft).
    /// `actor` is the user who writes it; `None` for a setup link, whose id is not a user's, so
    /// `created_by` and `updated_by` stay `NULL`.
    /// One transaction: the organization row is bumped first (`sso_version_seq`, and
    /// `enterprise_started_at` on the first write), which also locks it, so two writers serialise
    /// and the loser sees the winner's version and gets [`SaveOutcome::Stale`].
    pub async fn save(
        &self,
        org_id: Uuid,
        expected: Option<i64>,
        config: &SsoConfig,
        actor: Option<Uuid>,
    ) -> Result<SaveOutcome> {
        self.save_via(org_id, expected, config, actor, None).await
    }

    /// As [`Self::save`], for a write that may come through a setup link: `via_link` is stored in
    /// `via_setup_link` (and `None`, an owner's or admin's save, clears it).
    pub async fn save_via(
        &self,
        org_id: Uuid,
        expected: Option<i64>,
        config: &SsoConfig,
        actor: Option<Uuid>,
        via_link: Option<Uuid>,
    ) -> Result<SaveOutcome> {
        let ctx = |what: &'static str| {
            move |e: sqlx::Error| Error::Storage(format!("Failed to {what}: {e}"))
        };
        let mut doc = serde_json::to_value(config)
            .map_err(|_| Error::Storage("An SSO draft cannot be stored".to_string()))?;
        self.secrets
            .seal_json(&mut doc, &aad_sso_config_draft(org_id))
            .map_err(crypto_err)?;

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(ctx("begin the draft write"))?;
        let bumped: Option<(i64, i64)> = sqlx::query_as(
            "UPDATE organizations \
                SET sso_version_seq = sso_version_seq + 1, \
                    enterprise_started_at = COALESCE(enterprise_started_at, NOW()) \
              WHERE id = $1 \
          RETURNING sso_version_seq, sso_config_version",
        )
        .bind(org_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ctx("bump the SSO version"))?;
        let Some((version, live_version)) = bumped else {
            return Ok(SaveOutcome::NoOrganization);
        };
        let current: Option<i64> = sqlx::query_scalar(
            "SELECT version FROM sso_config_drafts WHERE organization_id = $1 FOR UPDATE",
        )
        .bind(org_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ctx("read the SSO draft version"))?;
        if current != expected {
            // Dropping the transaction takes the bump back with it.
            return Ok(SaveOutcome::Stale);
        }
        // `base_version` and `created_*` keep the values of the first write.
        sqlx::query(
            "INSERT INTO sso_config_drafts \
                 (organization_id, version, base_version, config, created_by, updated_by, \
                  via_setup_link) \
             VALUES ($1, $2, $3, $4, $5, $5, $6) \
             ON CONFLICT (organization_id) DO UPDATE \
                SET version = EXCLUDED.version, config = EXCLUDED.config, \
                    updated_by = EXCLUDED.updated_by, updated_at = NOW(), \
                    status = 'editing', submitted_by = NULL, submitted_at = NULL, \
                    via_setup_link = EXCLUDED.via_setup_link",
        )
        .bind(org_id)
        .bind(version)
        .bind(live_version)
        .bind(&doc)
        .bind(actor)
        .bind(via_link)
        .execute(&mut *tx)
        .await
        .map_err(ctx("write the SSO draft"))?;
        tx.commit().await.map_err(ctx("commit the SSO draft"))?;
        Ok(SaveOutcome::Saved(version))
    }

    /// Freeze the draft at `expected` for approval. Submitting a draft that is already submitted
    /// at that version changes nothing (`submitted_by` and `submitted_at` keep the first).
    pub async fn submit(
        &self,
        org_id: Uuid,
        expected: i64,
        actor: Option<Uuid>,
    ) -> Result<SubmitOutcome> {
        self.submit_via(org_id, expected, actor, None).await
    }

    /// As [`Self::submit`], for a submit that may come through a setup link: `via_link` is kept in
    /// `via_setup_link` (a submit by a person leaves it as it is).
    pub async fn submit_via(
        &self,
        org_id: Uuid,
        expected: i64,
        actor: Option<Uuid>,
        via_link: Option<Uuid>,
    ) -> Result<SubmitOutcome> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to submit the SSO draft: {e}"));
        let done = sqlx::query(
            "UPDATE sso_config_drafts \
                SET status = 'submitted', \
                    submitted_by = COALESCE(submitted_by, $3), \
                    submitted_at = COALESCE(submitted_at, NOW()), \
                    via_setup_link = COALESCE($4, via_setup_link) \
              WHERE organization_id = $1 AND version = $2",
        )
        .bind(org_id)
        .bind(expected)
        .bind(actor)
        .bind(via_link)
        .execute(&self.pool)
        .await
        .map_err(ctx)?;
        if done.rows_affected() > 0 {
            return Ok(SubmitOutcome::Submitted);
        }
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM sso_config_drafts WHERE organization_id = $1)",
        )
        .bind(org_id)
        .fetch_one(&self.pool)
        .await
        .map_err(ctx)?;
        Ok(if exists {
            SubmitOutcome::Stale
        } else {
            SubmitOutcome::NoDraft
        })
    }

    /// Delete the draft if it is at `expected`.
    pub async fn discard(&self, org_id: Uuid, expected: i64) -> Result<DiscardOutcome> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to discard the SSO draft: {e}"));
        let done = sqlx::query(
            "DELETE FROM sso_config_drafts WHERE organization_id = $1 AND version = $2",
        )
        .bind(org_id)
        .bind(expected)
        .execute(&self.pool)
        .await
        .map_err(ctx)?;
        if done.rows_affected() > 0 {
            return Ok(DiscardOutcome::Deleted);
        }
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM sso_config_drafts WHERE organization_id = $1)",
        )
        .bind(org_id)
        .fetch_one(&self.pool)
        .await
        .map_err(ctx)?;
        Ok(if exists {
            DiscardOutcome::Stale
        } else {
            DiscardOutcome::NoDraft
        })
    }

    /// Delete the draft if it is at `expected` **and still `editing`**: a setup link may discard
    /// its own unfinished work, never a draft already submitted to the owners.
    pub async fn discard_editing(&self, org_id: Uuid, expected: i64) -> Result<DiscardOutcome> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to discard the SSO draft: {e}"));
        let done = sqlx::query(
            "DELETE FROM sso_config_drafts \
              WHERE organization_id = $1 AND version = $2 AND status = 'editing'",
        )
        .bind(org_id)
        .bind(expected)
        .execute(&self.pool)
        .await
        .map_err(ctx)?;
        if done.rows_affected() > 0 {
            return Ok(DiscardOutcome::Deleted);
        }
        let at: Option<i64> =
            sqlx::query_scalar("SELECT version FROM sso_config_drafts WHERE organization_id = $1")
                .bind(org_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(ctx)?;
        Ok(match at {
            None => DiscardOutcome::NoDraft,
            Some(v) if v == expected => DiscardOutcome::NotEditing,
            Some(_) => DiscardOutcome::Stale,
        })
    }

    /// The draft's sealed `config` exactly as stored. For tests and diagnostics.
    pub async fn raw_config(&self, org_id: Uuid) -> Result<Option<serde_json::Value>> {
        sqlx::query_scalar("SELECT config FROM sso_config_drafts WHERE organization_id = $1")
            .bind(org_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to read the raw SSO draft: {e}")))
    }
}
