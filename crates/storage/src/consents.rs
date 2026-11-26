//! DPDP consent records (migration 033): versioned notices, per-purpose consents with
//! withdrawal, and the minor flag on `users`.
//!
//! Not the OAuth consent store (`consent.rs`, `user_consents`): that records which scopes a
//! person granted an app; this records what they agreed to in a notice. The root re-export is
//! `DpdpConsentStore`.
//!
//! Rules kept here, so no caller can skip them:
//! - a grant is checked against the notice (same purpose, not retired) and against the user: a
//!   minor needs a guardian, and the guardian is stored on the consent;
//! - a grant of the same notice twice is one record (`GrantOutcome::AlreadyGranted`);
//! - withdrawal sets `withdrawn_at` on the active rows and nothing else changes: the history
//!   stays;
//! - a new notice version retires the older ones in one transaction, serialized per purpose.

use chrono::{DateTime, Utc};
use lullaby_common::consent::{Consent, ConsentChannel, ConsentNotice, DEFAULT_LANGUAGE};
use lullaby_common::{Error, Result};
use sqlx::PgPool;
use uuid::Uuid;

/// `Error::Validation` text when a minor has no guardian to consent.
pub const GUARDIAN_REQUIRED: &str = "a guardian is required to consent for a minor";
/// `Error::Validation` text when the notice is unknown, retired, or for another purpose.
pub const NOTICE_NOT_CURRENT: &str = "the notice is not the current one for this purpose";

const NOTICE_COLUMNS: &str =
    "id, purpose, version, language, title, body_url, body_hash, published_at, retired_at";

/// Consent columns plus the notice's version and language, selected from `consents c LEFT JOIN
/// consent_notices n ON n.id = c.notice_id`.
const CONSENT_COLUMNS: &str = "c.id, c.user_id, c.purpose, c.notice_id, \
    n.version AS notice_version, n.language AS notice_language, c.granted_at, c.withdrawn_at, \
    c.channel, c.evidence, c.guardian_user_id";

/// A notice to publish.
#[derive(Debug, Clone)]
pub struct NewNotice {
    pub purpose: String,
    /// `None`: the next version. `Some(latest)`: add a translation to the current version.
    /// `Some(latest + 1)`: the same as `None`.
    pub version: Option<i32>,
    pub language: String,
    pub title: Option<String>,
    pub body_url: String,
    /// SHA-256 of the notice text as published.
    pub body_hash: Vec<u8>,
}

/// A consent to record.
#[derive(Debug, Clone)]
pub struct NewConsent {
    pub user_id: Uuid,
    pub purpose: String,
    pub notice_id: Uuid,
    pub channel: ConsentChannel,
    /// Request id and hashes of the IP and user agent; never raw values.
    pub evidence: serde_json::Value,
    /// The guardian consenting for a minor. When `None`, the user's own `guardian_user_id` is
    /// used if the user is a minor.
    pub guardian_user_id: Option<Uuid>,
}

/// What `grant` did.
#[derive(Debug, Clone, PartialEq)]
pub enum GrantOutcome {
    /// A new consent row.
    Granted(Consent),
    /// An active consent for this notice already existed; nothing was written.
    AlreadyGranted(Consent),
}

impl GrantOutcome {
    pub fn into_consent(self) -> Consent {
        match self {
            Self::Granted(c) | Self::AlreadyGranted(c) => c,
        }
    }
}

pub struct ConsentStore {
    pool: PgPool,
}

impl ConsentStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    // ── Notices ─────────────────────────────────────────────────────────

    /// Publish a notice.
    ///
    /// A purpose's versions are numbered 1, 2, ... across all languages. Publishing starts a
    /// new version (and retires every older notice of the purpose, in every language) unless
    /// `version` names the current one, which adds a translation. A new version must start
    /// with the default language, because that is the fallback every other language resolves
    /// to; its translations follow. Serialized per purpose.
    ///
    /// Errors with `Error::Validation` for a version that is neither the current nor the next,
    /// a new version in another language than the default, or a translation that already
    /// exists.
    pub async fn publish_notice(&self, new: &NewNotice) -> Result<ConsentNotice> {
        let ctx = |what: &'static str| {
            move |e: sqlx::Error| Error::Storage(format!("Failed to publish notice ({what}): {e}"))
        };
        let mut tx = self.pool.begin().await.map_err(ctx("begin"))?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(format!("consent_notice:{}", new.purpose))
            .execute(&mut *tx)
            .await
            .map_err(ctx("lock"))?;
        let latest: i32 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(version), 0) FROM consent_notices WHERE purpose = $1",
        )
        .bind(&new.purpose)
        .fetch_one(&mut *tx)
        .await
        .map_err(ctx("latest"))?;

        let version = new.version.unwrap_or(latest + 1);
        let starts_new_version = version == latest + 1;
        if !starts_new_version && (version != latest || latest < 1) {
            return Err(Error::Validation(
                "version must be the current version or the next one".to_string(),
            ));
        }
        if starts_new_version {
            if new.language != DEFAULT_LANGUAGE {
                return Err(Error::Validation(format!(
                    "a new version starts with a notice in {DEFAULT_LANGUAGE}"
                )));
            }
            sqlx::query(
                "UPDATE consent_notices SET retired_at = NOW() \
                 WHERE purpose = $1 AND retired_at IS NULL",
            )
            .bind(&new.purpose)
            .execute(&mut *tx)
            .await
            .map_err(ctx("retire"))?;
        }

        let inserted = sqlx::query_as::<_, NoticeRow>(&format!(
            "INSERT INTO consent_notices \
             (id, purpose, version, language, title, body_url, body_hash, published_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, NOW()) RETURNING {NOTICE_COLUMNS}"
        ))
        .bind(Uuid::new_v4())
        .bind(&new.purpose)
        .bind(version)
        .bind(&new.language)
        .bind(&new.title)
        .bind(&new.body_url)
        .bind(&new.body_hash)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| match &e {
            sqlx::Error::Database(db) if db.code().as_deref() == Some("23505") => {
                Error::Validation("a notice for this version and language already exists".into())
            }
            _ => ctx("insert")(e),
        })?;
        tx.commit().await.map_err(ctx("commit"))?;
        Ok(inserted.into())
    }

    /// The notice a person should be shown for `purpose` in `language`: the live one in that
    /// language, else the live one in the default language, else `None`.
    pub async fn current_notice(
        &self,
        purpose: &str,
        language: &str,
    ) -> Result<Option<ConsentNotice>> {
        let row = sqlx::query_as::<_, NoticeRow>(&format!(
            "SELECT {NOTICE_COLUMNS} FROM consent_notices \
             WHERE purpose = $1 AND retired_at IS NULL AND language IN ($2, $3) \
             ORDER BY (language = $2) DESC LIMIT 1"
        ))
        .bind(purpose)
        .bind(language)
        .bind(DEFAULT_LANGUAGE)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to read current notice: {e}")))?;
        Ok(row.map(Into::into))
    }

    /// The current notice of every purpose, resolved as in [`Self::current_notice`], ordered
    /// by purpose.
    pub async fn current_notices(&self, language: &str) -> Result<Vec<ConsentNotice>> {
        let rows = sqlx::query_as::<_, NoticeRow>(&format!(
            "SELECT DISTINCT ON (purpose) {NOTICE_COLUMNS} FROM consent_notices \
             WHERE retired_at IS NULL AND language IN ($1, $2) \
             ORDER BY purpose, (language = $1) DESC"
        ))
        .bind(language)
        .bind(DEFAULT_LANGUAGE)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to list current notices: {e}")))?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    /// Every notice, retired ones included, newest version first, for staff.
    pub async fn list_notices(&self, purpose: Option<&str>) -> Result<Vec<ConsentNotice>> {
        let rows = sqlx::query_as::<_, NoticeRow>(&format!(
            "SELECT {NOTICE_COLUMNS} FROM consent_notices \
             WHERE ($1::text IS NULL OR purpose = $1) \
             ORDER BY purpose, version DESC, language"
        ))
        .bind(purpose)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to list notices: {e}")))?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    // ── Consents ────────────────────────────────────────────────────────

    /// Record a consent. Idempotent per user, purpose and notice while it is active.
    ///
    /// Errors: `Error::UserNotFound`; `Error::Validation(GUARDIAN_REQUIRED)` for a minor with
    /// no guardian; `Error::Validation(NOTICE_NOT_CURRENT)` for a notice that is unknown,
    /// retired, or for another purpose.
    pub async fn grant(&self, new: &NewConsent) -> Result<GrantOutcome> {
        let ctx = |what: &'static str| {
            move |e: sqlx::Error| Error::Storage(format!("Failed to grant consent ({what}): {e}"))
        };
        let mut tx = self.pool.begin().await.map_err(ctx("begin"))?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(format!("consent:{}:{}", new.user_id, new.purpose))
            .execute(&mut *tx)
            .await
            .map_err(ctx("lock"))?;

        let user: Option<(bool, Option<Uuid>)> =
            sqlx::query_as("SELECT is_minor, guardian_user_id FROM users WHERE id = $1")
                .bind(new.user_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(ctx("user"))?;
        let (is_minor, user_guardian) = user.ok_or(Error::UserNotFound)?;
        let guardian = if is_minor {
            let g = new.guardian_user_id.or(user_guardian);
            Some(g.ok_or_else(|| Error::Validation(GUARDIAN_REQUIRED.to_string()))?)
        } else {
            new.guardian_user_id
        };

        let current: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM consent_notices \
             WHERE id = $1 AND purpose = $2 AND retired_at IS NULL)",
        )
        .bind(new.notice_id)
        .bind(&new.purpose)
        .fetch_one(&mut *tx)
        .await
        .map_err(ctx("notice"))?;
        if !current {
            return Err(Error::Validation(NOTICE_NOT_CURRENT.to_string()));
        }

        let existing = sqlx::query_as::<_, ConsentRow>(&format!(
            "SELECT {CONSENT_COLUMNS} FROM consents c \
             LEFT JOIN consent_notices n ON n.id = c.notice_id \
             WHERE c.user_id = $1 AND c.purpose = $2 AND c.notice_id = $3 \
               AND c.withdrawn_at IS NULL \
             ORDER BY c.granted_at DESC LIMIT 1"
        ))
        .bind(new.user_id)
        .bind(&new.purpose)
        .bind(new.notice_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ctx("existing"))?;
        if let Some(row) = existing {
            return Ok(GrantOutcome::AlreadyGranted(row.try_into()?));
        }

        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO consents \
             (id, user_id, purpose, notice_id, granted_at, channel, evidence, guardian_user_id) \
             VALUES ($1, $2, $3, $4, NOW(), $5, $6, $7)",
        )
        .bind(id)
        .bind(new.user_id)
        .bind(&new.purpose)
        .bind(new.notice_id)
        .bind(new.channel.as_str())
        .bind(&new.evidence)
        .bind(guardian)
        .execute(&mut *tx)
        .await
        .map_err(ctx("insert"))?;
        let row = sqlx::query_as::<_, ConsentRow>(&format!(
            "SELECT {CONSENT_COLUMNS} FROM consents c \
             LEFT JOIN consent_notices n ON n.id = c.notice_id WHERE c.id = $1"
        ))
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(ctx("read back"))?;
        tx.commit().await.map_err(ctx("commit"))?;
        Ok(GrantOutcome::Granted(row.try_into()?))
    }

    /// Withdraw every active consent of `user_id` for `purpose` (one `UPDATE`). Returns the
    /// rows withdrawn; empty when there was nothing to withdraw.
    pub async fn withdraw(&self, user_id: Uuid, purpose: &str) -> Result<Vec<Consent>> {
        let rows = sqlx::query_as::<_, ConsentRow>(&format!(
            "WITH c AS (UPDATE consents SET withdrawn_at = NOW() \
                WHERE user_id = $1 AND purpose = $2 AND withdrawn_at IS NULL \
                RETURNING id, user_id, purpose, notice_id, granted_at, withdrawn_at, channel, \
                          evidence, guardian_user_id) \
             SELECT {CONSENT_COLUMNS} FROM c LEFT JOIN consent_notices n ON n.id = c.notice_id \
             ORDER BY c.granted_at DESC, c.id"
        ))
        .bind(user_id)
        .bind(purpose)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to withdraw consent: {e}")))?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    /// Every consent of a user, newest grant first, withdrawn ones included.
    pub async fn list_for_user(&self, user_id: Uuid) -> Result<Vec<Consent>> {
        let rows = sqlx::query_as::<_, ConsentRow>(&format!(
            "SELECT {CONSENT_COLUMNS} FROM consents c \
             LEFT JOIN consent_notices n ON n.id = c.notice_id \
             WHERE c.user_id = $1 ORDER BY c.granted_at DESC, c.id"
        ))
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to list consents: {e}")))?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    /// True when the user has an active (not withdrawn) consent for `purpose`.
    pub async fn is_granted(&self, user_id: Uuid, purpose: &str) -> Result<bool> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM consents \
             WHERE user_id = $1 AND purpose = $2 AND withdrawn_at IS NULL)",
        )
        .bind(user_id)
        .bind(purpose)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to check consent: {e}")))
    }

    // ── Minor flag ──────────────────────────────────────────────────────

    /// Set `users.is_minor` and `users.guardian_user_id`. Returns false when the user does not
    /// exist. Only this method writes the two columns, so a profile update cannot undo them.
    pub async fn set_minor(
        &self,
        user_id: Uuid,
        is_minor: bool,
        guardian_user_id: Option<Uuid>,
    ) -> Result<bool> {
        let updated = sqlx::query(
            "UPDATE users SET is_minor = $2, guardian_user_id = $3, updated_at = NOW() \
             WHERE id = $1",
        )
        .bind(user_id)
        .bind(is_minor)
        .bind(guardian_user_id)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to set minor flag: {e}")))?;
        Ok(updated.rows_affected() == 1)
    }
}

#[derive(sqlx::FromRow)]
struct NoticeRow {
    id: Uuid,
    purpose: String,
    version: i32,
    language: String,
    title: Option<String>,
    body_url: String,
    body_hash: Vec<u8>,
    published_at: DateTime<Utc>,
    retired_at: Option<DateTime<Utc>>,
}

impl From<NoticeRow> for ConsentNotice {
    fn from(r: NoticeRow) -> Self {
        Self {
            id: r.id,
            purpose: r.purpose,
            version: r.version,
            language: r.language,
            title: r.title,
            body_url: r.body_url,
            body_hash: r.body_hash,
            published_at: r.published_at,
            retired_at: r.retired_at,
        }
    }
}

#[derive(sqlx::FromRow)]
struct ConsentRow {
    id: Uuid,
    user_id: Uuid,
    purpose: String,
    notice_id: Option<Uuid>,
    notice_version: Option<i32>,
    notice_language: Option<String>,
    granted_at: DateTime<Utc>,
    withdrawn_at: Option<DateTime<Utc>>,
    channel: String,
    evidence: serde_json::Value,
    guardian_user_id: Option<Uuid>,
}

impl TryFrom<ConsentRow> for Consent {
    type Error = Error;

    fn try_from(r: ConsentRow) -> Result<Self> {
        let channel = ConsentChannel::parse(&r.channel)
            .ok_or_else(|| Error::Storage("Unknown consent channel".to_string()))?;
        Ok(Self {
            id: r.id,
            user_id: r.user_id,
            purpose: r.purpose,
            notice_id: r.notice_id,
            notice_version: r.notice_version,
            notice_language: r.notice_language,
            granted_at: r.granted_at,
            withdrawn_at: r.withdrawn_at,
            channel,
            evidence: r.evidence,
            guardian_user_id: r.guardian_user_id,
        })
    }
}
