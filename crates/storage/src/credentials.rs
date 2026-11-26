use crate::sso_links::SsoLinkStore;
use lullaby_common::factor::{AttachProof, PhoneAttachment, PhoneProvenance};
use lullaby_common::{Credential, CredentialChange, CredentialType, Error, Result, UserStatus};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

/// An account that an e-mail address belongs to ([`CredentialStore::find_accounts_by_email`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountMatch {
    pub user_id: Uuid,
    pub status: UserStatus,
    /// Some source (the credential or `users.email_verified`) says the address is verified.
    pub verified: bool,
    /// Found through an attached `email` credential.
    pub via_credential: bool,
    /// Found through the legacy `users.email`.
    pub via_legacy_email: bool,
}

/// What [`CredentialStore::move_to_user`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MovedCredentials {
    /// Credentials moved to the survivor.
    pub moved: i32,
    /// Organizations whose SSO links of the donor were deleted because an address left it.
    pub unlinked_organizations: Vec<Uuid>,
}

pub struct CredentialStore {
    pool: PgPool,
}

#[derive(sqlx::FromRow)]
struct CredentialRow {
    id: Uuid,
    user_id: Uuid,
    credential_type: String,
    identifier: String,
    identifier_normalized: String,
    is_verified: bool,
    verified_at: Option<chrono::DateTime<chrono::Utc>>,
    is_primary: bool,
    metadata: serde_json::Value,
    created_at: chrono::DateTime<chrono::Utc>,
    updated_at: chrono::DateTime<chrono::Utc>,
    detached_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl From<CredentialRow> for Credential {
    fn from(r: CredentialRow) -> Self {
        Self {
            id: r.id,
            user_id: r.user_id,
            credential_type: r.credential_type.parse().unwrap_or(CredentialType::Phone),
            identifier: r.identifier,
            identifier_normalized: r.identifier_normalized,
            is_verified: r.is_verified,
            verified_at: r.verified_at,
            is_primary: r.is_primary,
            metadata: r.metadata,
            created_at: r.created_at,
            updated_at: r.updated_at,
            detached_at: r.detached_at,
        }
    }
}

#[derive(sqlx::FromRow)]
struct ChangeRow {
    id: Uuid,
    user_id: Uuid,
    credential_id: Option<Uuid>,
    change_type: String,
    old_value: Option<String>,
    new_value: Option<String>,
    reason: Option<String>,
    performed_by: Option<Uuid>,
    ip_address: Option<String>,
    user_agent: Option<String>,
    created_at: chrono::DateTime<chrono::Utc>,
}

impl From<ChangeRow> for CredentialChange {
    fn from(r: ChangeRow) -> Self {
        Self {
            id: r.id,
            user_id: r.user_id,
            credential_id: r.credential_id,
            change_type: r.change_type,
            old_value: r.old_value,
            new_value: r.new_value,
            reason: r.reason,
            performed_by: r.performed_by,
            ip_address: r.ip_address,
            user_agent: r.user_agent,
            created_at: r.created_at,
        }
    }
}

impl CredentialStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Create a new credential.
    pub async fn create(&self, cred: &Credential) -> Result<()> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| Error::Storage(format!("create credential: {e}")))?;
        self.create_in(&mut conn, cred).await
    }

    /// [`Self::create`] for a phone, with how it was proved (migration 067): one statement, so
    /// the row never exists without it. Without an attachment the proof stays NULL, which never
    /// anchors.
    pub async fn create_phone(
        &self,
        cred: &Credential,
        attachment: &PhoneAttachment,
    ) -> Result<()> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| Error::Storage(format!("create credential: {e}")))?;
        self.insert(&mut conn, cred, Some(attachment)).await
    }

    /// [`Self::create`] on the caller's connection or transaction (`&mut tx`).
    pub async fn create_in(&self, conn: &mut PgConnection, cred: &Credential) -> Result<()> {
        self.insert(conn, cred, None).await
    }

    async fn insert(
        &self,
        conn: &mut PgConnection,
        cred: &Credential,
        attachment: Option<&PhoneAttachment>,
    ) -> Result<()> {
        insert_credential(conn, cred, attachment).await
    }

    /// The live (not detached) phone credentials of `user_id` with how each was attached, for
    /// the anchoring rules. A row with no recorded proof has `attachment: None`.
    pub async fn phone_provenance(&self, user_id: Uuid) -> Result<Vec<PhoneProvenance>> {
        #[allow(clippy::type_complexity)]
        let rows: Vec<(
            Uuid,
            bool,
            Option<chrono::DateTime<chrono::Utc>>,
            Option<Vec<String>>,
            Option<Uuid>,
            Option<String>,
            Option<String>,
        )> = sqlx::query_as(
            "SELECT id, is_verified, verified_at, attached_amr, attached_sso_org_id, \
                 attached_proof, attached_via_factor \
             FROM user_credentials \
             WHERE user_id = $1 AND credential_type = 'phone' AND detached_at IS NULL \
             ORDER BY created_at ASC, id ASC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to read phone provenance: {e}")))?;
        Ok(rows
            .into_iter()
            .map(
                |(id, is_verified, verified_at, amr, sso_org_id, proof, via_factor)| {
                    PhoneProvenance {
                        id,
                        is_verified,
                        verified_at,
                        attachment: proof.and_then(|p| p.parse::<AttachProof>().ok()).map(
                            |proof| PhoneAttachment {
                                amr: amr.unwrap_or_default(),
                                sso_org_id,
                                proof,
                                via_factor,
                            },
                        ),
                    }
                },
            )
            .collect())
    }

    /// Every account an e-mail address may belong to, from both places an address is kept: an
    /// attached `email` credential, and the legacy `users.email` (only some creation paths write
    /// a credential). `normalized` is the address as `normalize_email` gives it (lower case).
    /// One row per account, with where it was found and whether any source is verified;
    /// deleted accounts are left out. Ordered by user id.
    pub async fn find_accounts_by_email(&self, normalized: &str) -> Result<Vec<AccountMatch>> {
        let rows: Vec<(Uuid, String, bool, bool, bool)> = sqlx::query_as(
            "SELECT a.user_id, u.status, bool_or(a.verified) AS verified, \
                    bool_or(a.src = 'credential') AS via_credential, \
                    bool_or(a.src = 'legacy') AS via_legacy_email \
             FROM (SELECT user_id, is_verified AS verified, 'credential' AS src \
                     FROM user_credentials \
                    WHERE credential_type = 'email' AND identifier_normalized = $1 \
                      AND detached_at IS NULL \
                   UNION ALL \
                   SELECT id, email_verified, 'legacy' FROM users WHERE lower(email) = $1) a \
             JOIN users u ON u.id = a.user_id \
             WHERE u.status <> 'deleted' \
             GROUP BY a.user_id, u.status \
             ORDER BY a.user_id",
        )
        .bind(normalized)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("find accounts by email: {e}")))?;
        Ok(rows
            .into_iter()
            .map(
                |(user_id, status, verified, via_credential, via_legacy_email)| AccountMatch {
                    user_id,
                    status: crate::users::str_to_status(&status),
                    verified,
                    via_credential,
                    via_legacy_email,
                },
            )
            .collect())
    }

    /// Look up a credential by type + normalized identifier. Several accounts can hold unverified
    /// rows for one identifier beside at most one verified row; the verified row always comes
    /// first, then the oldest (security audit 30 Oct 2026: unordered, an existence check or a
    /// sign-in could get another account's unproven row and miss the owner's).
    pub async fn find_by_identifier(
        &self,
        cred_type: CredentialType,
        identifier_normalized: &str,
    ) -> Result<Option<Credential>> {
        let row = sqlx::query_as::<_, CredentialRow>(
            "SELECT * FROM user_credentials WHERE credential_type = $1 AND identifier_normalized = $2 AND detached_at IS NULL \
               ORDER BY is_verified DESC, created_at ASC LIMIT 1"
        )
        .bind(cred_type.to_string())
        .bind(identifier_normalized)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("find credential: {e}")))?;
        Ok(row.map(Credential::from))
    }

    /// The **verified** active credential for `(type, identifier)`: the one account that proved it
    /// (at most one, by `idx_credentials_unique_active`). Sign-in by a code looks accounts up with
    /// this, never [`Self::find_by_identifier`], which can return another account's unproven
    /// claim to the same identifier (security audit 30 Oct 2026).
    pub async fn find_verified(
        &self,
        cred_type: CredentialType,
        identifier_normalized: &str,
    ) -> Result<Option<Credential>> {
        let row = sqlx::query_as::<_, CredentialRow>(
            "SELECT * FROM user_credentials WHERE credential_type = $1 AND identifier_normalized = $2 \
               AND detached_at IS NULL AND is_verified",
        )
        .bind(cred_type.to_string())
        .bind(identifier_normalized)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("find verified credential: {e}")))?;
        Ok(row.map(Credential::from))
    }

    /// Detach every unproven claim to `(type, identifier)`, except those of `keep` (security
    /// audit 30 Oct 2026): someone just proved the identifier, so another account's unverified
    /// row for it is a claim nobody backed and must never be found by a sign-in. The accounts whose
    /// claims were removed.
    pub async fn release_unproven_claims(
        &self,
        cred_type: CredentialType,
        identifier_normalized: &str,
        keep: Option<Uuid>,
    ) -> Result<Vec<Uuid>> {
        sqlx::query_scalar(
            "UPDATE user_credentials SET detached_at = NOW(), updated_at = NOW() \
              WHERE credential_type = $1 AND identifier_normalized = $2 AND NOT is_verified AND detached_at IS NULL \
                AND ($3::uuid IS NULL OR user_id <> $3) \
            RETURNING user_id",
        )
        .bind(cred_type.to_string())
        .bind(identifier_normalized)
        .bind(keep)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("release unproven claims: {e}")))
    }

    /// List all active credentials for a user.
    pub async fn list_by_user(&self, user_id: Uuid) -> Result<Vec<Credential>> {
        let rows = sqlx::query_as::<_, CredentialRow>(
            "SELECT * FROM user_credentials WHERE user_id = $1 AND detached_at IS NULL ORDER BY is_primary DESC, created_at ASC"
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("list credentials: {e}")))?;
        Ok(rows.into_iter().map(Credential::from).collect())
    }

    /// Mark a credential as verified.
    pub async fn verify(&self, id: Uuid) -> Result<()> {
        sqlx::query(
            "UPDATE user_credentials SET is_verified = TRUE, verified_at = NOW(), updated_at = NOW() WHERE id = $1"
        )
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("verify credential: {e}")))?;
        Ok(())
    }

    /// Soft-detach a credential (phone changed, old number kept for audit). Detaching an e-mail
    /// credential also deletes the account's SSO links in the organizations that verified the
    /// address's domain, except one that manages the account, in the same transaction (design
    /// §A.17). Returns the organizations whose links were deleted (empty for anything else).
    pub async fn detach(&self, id: Uuid) -> Result<Vec<Uuid>> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("detach credential: {e}"));
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        let row: Option<(Uuid, String, String)> = sqlx::query_as(
            "UPDATE user_credentials SET detached_at = NOW(), updated_at = NOW() \
              WHERE id = $1 AND detached_at IS NULL \
          RETURNING user_id, credential_type, identifier_normalized",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ctx)?;
        let mut unlinked = Vec::new();
        if let Some((user_id, kind, address)) = row {
            if kind == "email" {
                unlinked = SsoLinkStore::new(self.pool.clone())
                    .delete_on_email_departure_in(&mut tx, user_id, &[address])
                    .await?;
            }
        }
        tx.commit().await.map_err(ctx)?;
        Ok(unlinked)
    }

    /// Set a credential as primary for its type (unsets others).
    pub async fn set_primary(
        &self,
        user_id: Uuid,
        credential_id: Uuid,
        cred_type: CredentialType,
    ) -> Result<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| Error::Storage(format!("begin tx: {e}")))?;
        // Unset all primaries for this type
        sqlx::query(
            "UPDATE user_credentials SET is_primary = FALSE, updated_at = NOW() WHERE user_id = $1 AND credential_type = $2 AND detached_at IS NULL"
        )
        .bind(user_id)
        .bind(cred_type.to_string())
        .execute(&mut *tx)
        .await
        .map_err(|e| Error::Storage(format!("unset primary: {e}")))?;
        // Set the new primary
        sqlx::query(
            "UPDATE user_credentials SET is_primary = TRUE, updated_at = NOW() WHERE id = $1",
        )
        .bind(credential_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| Error::Storage(format!("set primary: {e}")))?;
        tx.commit()
            .await
            .map_err(|e| Error::Storage(format!("commit: {e}")))?;
        Ok(())
    }

    /// Move all credentials from donor to survivor (merge). The donor's e-mail addresses leave
    /// the donor: its SSO links in the organizations that verified their domains are deleted,
    /// except where the donor is managed by the organization, in the same transaction (design
    /// §A.17).
    pub async fn move_to_user(
        &self,
        from_user_id: Uuid,
        to_user_id: Uuid,
    ) -> Result<MovedCredentials> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("move credentials: {e}"));
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        let moved: Vec<(String, String)> = sqlx::query_as(
            "UPDATE user_credentials SET user_id = $1, updated_at = NOW() \
              WHERE user_id = $2 AND detached_at IS NULL \
          RETURNING credential_type, identifier_normalized",
        )
        .bind(to_user_id)
        .bind(from_user_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(ctx)?;
        let mut addresses: Vec<String> = moved
            .iter()
            .filter(|(kind, _)| kind == "email")
            .map(|(_, address)| address.clone())
            .collect();
        // The legacy `users.email` of the donor is an address that leaves it too, even when no
        // credential row carries it.
        let legacy: Option<String> =
            sqlx::query_scalar("SELECT lower(email) FROM users WHERE id = $1")
                .bind(from_user_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(ctx)?;
        addresses.extend(legacy.filter(|a| !a.is_empty()));
        let unlinked_organizations = SsoLinkStore::new(self.pool.clone())
            .delete_on_email_departure_in(&mut tx, from_user_id, &addresses)
            .await?;
        tx.commit().await.map_err(ctx)?;
        Ok(MovedCredentials {
            moved: moved.len() as i32,
            unlinked_organizations,
        })
    }

    /// Log a credential change.
    pub async fn log_change(&self, change: &CredentialChange) -> Result<()> {
        sqlx::query(
            "INSERT INTO credential_changes (id, user_id, credential_id, change_type, old_value, new_value, reason, performed_by, ip_address, user_agent, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)"
        )
        .bind(change.id)
        .bind(change.user_id)
        .bind(change.credential_id)
        .bind(&change.change_type)
        .bind(&change.old_value)
        .bind(&change.new_value)
        .bind(&change.reason)
        .bind(change.performed_by)
        .bind(&change.ip_address)
        .bind(&change.user_agent)
        .bind(change.created_at)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("log credential change: {e}")))?;
        Ok(())
    }

    /// Get credential change history for a user.
    pub async fn get_changes(&self, user_id: Uuid, limit: i64) -> Result<Vec<CredentialChange>> {
        let rows = sqlx::query_as::<_, ChangeRow>(
            "SELECT * FROM credential_changes WHERE user_id = $1 ORDER BY created_at DESC LIMIT $2",
        )
        .bind(user_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("get changes: {e}")))?;
        Ok(rows.into_iter().map(CredentialChange::from).collect())
    }
}

/// Insert a credential row on the caller's connection or transaction, with the phone's
/// provenance when given (the placeholder claim writes its phone credential in its transaction).
pub(crate) async fn insert_credential(
    conn: &mut PgConnection,
    cred: &Credential,
    attachment: Option<&PhoneAttachment>,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO user_credentials (id, user_id, credential_type, identifier, identifier_normalized, is_verified, verified_at, is_primary, metadata, created_at, updated_at, \
             attached_amr, attached_sso_org_id, attached_proof, attached_via_factor)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)"
    )
    .bind(cred.id)
    .bind(cred.user_id)
    .bind(cred.credential_type.to_string())
    .bind(&cred.identifier)
    .bind(&cred.identifier_normalized)
    .bind(cred.is_verified)
    .bind(cred.verified_at)
    .bind(cred.is_primary)
    .bind(&cred.metadata)
    .bind(cred.created_at)
    .bind(cred.updated_at)
    .bind(attachment.map(|a| a.amr.as_slice()))
    .bind(attachment.and_then(|a| a.sso_org_id))
    .bind(attachment.map(|a| a.proof.as_str()))
    .bind(attachment.and_then(|a| a.via_factor.as_deref()))
    .execute(&mut *conn)
    .await
    .map_err(|e| Error::Storage(format!("create credential: {e}")))?;
    Ok(())
}
