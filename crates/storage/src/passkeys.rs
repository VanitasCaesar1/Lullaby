//! Passkeys: one row per registered WebAuthn credential (`passkeys` table).
//!
//! The serialized webauthn-rs `Passkey` lives in the `passkey` JSONB column; the
//! credential id, verification and backup flags are lifted into columns so they
//! can be indexed and queried without parsing JSON. This crate does not depend
//! on webauthn-rs, so the `Passkey` travels as `serde_json::Value` and the API
//! crate converts to and from `StoredPasskey`.

use chrono::{DateTime, Utc};
use lullaby_common::factor::{EnrolmentRecord, PasskeyProvenance};
use lullaby_common::{Error, Result};
use sqlx::PgPool;
use uuid::Uuid;

/// Named columns, in the order `StoredPasskeyRow` reads them.
const COLUMNS: &str = "id, user_id, credential_id, name, passkey, aaguid, user_verified, \
     backup_eligible, backup_state, transports, platform, created_at, last_used_at, \
     enrolled_sso_org_id";

/// A passkey row as stored.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct StoredPasskeyRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub credential_id: Vec<u8>,
    pub name: String,
    /// Serialized webauthn-rs `Passkey`.
    pub passkey: serde_json::Value,
    pub aaguid: Option<Vec<u8>>,
    pub user_verified: bool,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub transports: Option<serde_json::Value>,
    pub platform: Option<String>,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    /// The organization binding of the session that enrolled it: a passkey
    /// enrolled in an SSO-bound session cannot sign anyone in (`passkey_login`).
    pub enrolled_sso_org_id: Option<Uuid>,
}

/// A passkey to insert. `user_id` is passed separately to `PasskeyStore::insert`.
#[derive(Debug, Clone)]
pub struct NewPasskey {
    pub id: Uuid,
    pub credential_id: Vec<u8>,
    pub name: String,
    pub passkey: serde_json::Value,
    pub aaguid: Option<Vec<u8>>,
    pub user_verified: bool,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub transports: Option<serde_json::Value>,
    pub platform: Option<String>,
    /// When it was enrolled. `None` (every enrolment) is the database's `NOW()` at full
    /// precision, the clock `organizations.enterprise_started_at` is written with, so the
    /// anchoring rule "enrolled strictly before the enterprise start" compares like with like;
    /// `Some` writes a known time (tests, fixtures).
    pub created_at: Option<DateTime<Utc>>,
    /// How the passkey was enrolled, for the anchoring rules of design
    /// §A.9. `EnrolmentRecord::default()` records nothing: not anchored after the org's
    /// enterprise start.
    pub enrolment: EnrolmentRecord,
}

/// The answer of [`PasskeyStore::insert_checked`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyInsert {
    Added,
    /// A passkey with this credential id already exists: nothing written.
    Duplicate,
    /// The registration started with no proof and the account has a factor now: nothing written.
    FactorAppeared,
}

pub struct PasskeyStore {
    pool: PgPool,
}

impl PasskeyStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// All passkeys of a user, oldest first.
    pub async fn list_for_user(&self, user_id: Uuid) -> Result<Vec<StoredPasskeyRow>> {
        let sql = format!(
            "SELECT {COLUMNS} FROM passkeys WHERE user_id = $1 ORDER BY created_at ASC, id ASC"
        );
        sqlx::query_as::<_, StoredPasskeyRow>(&sql)
            .bind(user_id)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to list passkeys: {}", e)))
    }

    /// Look a passkey up by its raw credential id (discoverable login).
    pub async fn get_by_credential_id(
        &self,
        credential_id: &[u8],
    ) -> Result<Option<StoredPasskeyRow>> {
        let sql = format!("SELECT {COLUMNS} FROM passkeys WHERE credential_id = $1");
        sqlx::query_as::<_, StoredPasskeyRow>(&sql)
            .bind(credential_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to get passkey: {}", e)))
    }

    /// Insert a passkey. Returns `false` (and stores nothing) when a passkey with
    /// the same credential id already exists. A pending authenticator secret is dropped in the
    /// same transaction: it was set up before this passkey and proves nothing beside it.
    pub async fn insert(&self, user_id: Uuid, passkey: &NewPasskey) -> Result<bool> {
        Ok(matches!(
            self.insert_checked(user_id, passkey, true).await?,
            PasskeyInsert::Added
        ))
    }

    /// [`Self::insert`] for a registration that started without a `factor_enrol` proof
    /// (`proof_spent = false`): refused, with nothing written, when the account has a passkey or
    /// the authenticator app on now. The user row is locked while this is decided, so a factor
    /// that appeared since the start cannot be raced past.
    pub async fn insert_checked(
        &self,
        user_id: Uuid,
        passkey: &NewPasskey,
        proof_spent: bool,
    ) -> Result<PasskeyInsert> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to insert passkey: {}", e));
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        let factor: Option<(bool, bool)> = sqlx::query_as(
            "SELECT totp_enabled, \
                 EXISTS (SELECT 1 FROM passkeys WHERE user_id = users.id) \
             FROM users WHERE id = $1 FOR UPDATE",
        )
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ctx)?;
        if let Some((totp, passkeys)) = factor {
            if !proof_spent && (totp || passkeys) {
                return Ok(PasskeyInsert::FactorAppeared);
            }
        }
        let result = sqlx::query(
            "INSERT INTO passkeys (id, user_id, credential_id, name, passkey, aaguid, \
                 user_verified, backup_eligible, backup_state, transports, platform, \
                 created_at, last_used_at, enrolled_amr, enrolled_sso_org_id, \
                 enrolled_via_factor, enrolled_via_enrol_token) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, COALESCE($12, NOW()), NULL, \
                 $13, $14, $15, $16) \
             ON CONFLICT (credential_id) DO NOTHING",
        )
        .bind(passkey.id)
        .bind(user_id)
        .bind(&passkey.credential_id)
        .bind(&passkey.name)
        .bind(&passkey.passkey)
        .bind(&passkey.aaguid)
        .bind(passkey.user_verified)
        .bind(passkey.backup_eligible)
        .bind(passkey.backup_state)
        .bind(&passkey.transports)
        .bind(&passkey.platform)
        .bind(passkey.created_at)
        .bind(passkey.enrolment.amr.as_deref())
        .bind(passkey.enrolment.sso_org_id)
        .bind(&passkey.enrolment.via_factor)
        .bind(passkey.enrolment.via_enrol_token)
        .execute(&mut *tx)
        .await
        .map_err(ctx)?;
        if result.rows_affected() != 1 {
            return Ok(PasskeyInsert::Duplicate);
        }
        sqlx::query(
            "UPDATE users SET totp_secret = NULL, totp_pending_at = NULL, \
                 totp_pending_proven = FALSE, updated_at = NOW() \
             WHERE id = $1 AND NOT totp_enabled AND totp_secret IS NOT NULL",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(ctx)?;
        tx.commit().await.map_err(ctx)?;
        Ok(PasskeyInsert::Added)
    }

    /// Every passkey of `user_id` with how it was enrolled, for the anchoring rules.
    pub async fn provenance_for_user(&self, user_id: Uuid) -> Result<Vec<PasskeyProvenance>> {
        #[allow(clippy::type_complexity)]
        let rows: Vec<(
            Uuid,
            Vec<u8>,
            DateTime<Utc>,
            Option<Vec<String>>,
            Option<Uuid>,
            Option<String>,
            bool,
        )> = sqlx::query_as(
            "SELECT id, credential_id, created_at, enrolled_amr, enrolled_sso_org_id, \
                 enrolled_via_factor, enrolled_via_enrol_token \
             FROM passkeys WHERE user_id = $1 ORDER BY created_at ASC, id ASC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to read passkey provenance: {}", e)))?;
        Ok(rows
            .into_iter()
            .map(
                |(id, credential_id, created_at, amr, sso_org_id, via_factor, via_enrol_token)| {
                    PasskeyProvenance {
                        id,
                        credential_id_hex: credential_id
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect(),
                        created_at,
                        record: EnrolmentRecord {
                            amr,
                            sso_org_id,
                            via_factor,
                            via_enrol_token,
                        },
                    }
                },
            )
            .collect())
    }

    /// Persist the outcome of a successful assertion: the updated `Passkey`
    /// (counter), its backup flags, and `last_used_at`. The stored JSON is only
    /// replaced when the counter does not go backwards, so a slow concurrent
    /// login cannot roll a newer counter back. Returns whether the row exists.
    pub async fn update_after_auth(
        &self,
        id: Uuid,
        passkey: &serde_json::Value,
        backup_eligible: bool,
        backup_state: bool,
        last_used_at: DateTime<Utc>,
    ) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE passkeys SET \
                 passkey = CASE \
                     WHEN COALESCE((passkey->'cred'->>'counter')::bigint, 0) \
                          <= COALESCE(($2::jsonb->'cred'->>'counter')::bigint, 0) \
                     THEN $2::jsonb ELSE passkey END, \
                 backup_eligible = $3, backup_state = $4, last_used_at = $5 \
             WHERE id = $1",
        )
        .bind(id)
        .bind(passkey)
        .bind(backup_eligible)
        .bind(backup_state)
        .bind(last_used_at)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to update passkey: {}", e)))?;
        Ok(result.rows_affected() == 1)
    }

    /// Rename a passkey owned by `user_id`. Returns whether a row matched.
    pub async fn rename(&self, user_id: Uuid, id: Uuid, name: &str) -> Result<bool> {
        let result = sqlx::query("UPDATE passkeys SET name = $3 WHERE id = $1 AND user_id = $2")
            .bind(id)
            .bind(user_id)
            .bind(name)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to rename passkey: {}", e)))?;
        Ok(result.rows_affected() == 1)
    }

    /// Delete a passkey owned by `user_id`. Returns whether a row was deleted.
    pub async fn delete(&self, user_id: Uuid, id: Uuid) -> Result<bool> {
        let result = sqlx::query("DELETE FROM passkeys WHERE id = $1 AND user_id = $2")
            .bind(id)
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to delete passkey: {}", e)))?;
        Ok(result.rows_affected() == 1)
    }

    pub async fn count_for_user(&self, user_id: Uuid) -> Result<usize> {
        let row: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM passkeys WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to count passkeys: {}", e)))?;
        Ok(usize::try_from(row.0).unwrap_or(0))
    }
}
