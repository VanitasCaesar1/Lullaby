//! What the admin console keeps beside a user (Wave 2, "Users, end to end"): metadata, the
//! reason for a suspension, the invitation record, targeted profile and factor updates, a
//! user's organization memberships, and a keyset page of users for the CSV export.
//!
//! Tables: `user_metadata` (049), `user_suspensions` (050), `user_invitations` (051). All three
//! hang off `users(id)` with `ON DELETE CASCADE` and are listed in `erasure::ERASED_TABLES`.
//!
//! `private_metadata` is read only by [`UserAdminStore::metadata`], which the admin API calls.
//! Token and userinfo code uses [`UserAdminStore::public_metadata`], which never selects it.

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::{PgConnection, PgPool};
use treato_common::{Error, Result};
use uuid::Uuid;

use crate::sso_links::SsoLinkStore;
use crate::users::{push_user_filter, UserFilter};

/// Both metadata objects of a user. Empty objects when the user has none stored.
#[derive(Debug, Clone, PartialEq)]
pub struct UserMetadata {
    pub public_metadata: Value,
    pub private_metadata: Value,
    pub updated_at: Option<DateTime<Utc>>,
    pub updated_by: Option<Uuid>,
}

impl UserMetadata {
    fn empty() -> Self {
        Self {
            public_metadata: Value::Object(Default::default()),
            private_metadata: Value::Object(Default::default()),
            updated_at: None,
            updated_by: None,
        }
    }
}

/// Why a user is suspended, who said so and when.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Suspension {
    pub reason: String,
    pub set_by: Option<Uuid>,
    pub set_at: DateTime<Utc>,
}

/// The invitation record of an admin-created account.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Invitation {
    pub channel: String,
    pub invited_by: Option<Uuid>,
    pub invited_at: DateTime<Utc>,
    pub last_sent_at: Option<DateTime<Utc>>,
    pub send_count: i32,
}

/// The two contact points of a user that carry a verified flag and a sign-in credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Contact {
    Email,
    Phone,
}

impl Contact {
    fn credential_type(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Phone => "phone",
        }
    }
}

/// One organization a user belongs to, for the user page.
#[derive(Debug, Clone)]
pub struct UserMembership {
    pub organization_id: Uuid,
    pub name: String,
    pub slug: String,
    pub kind: String,
    /// `organizations.status`.
    pub org_status: String,
    /// `organization_members.status`: `active`, `invited` or `suspended`.
    pub status: String,
    pub roles: Vec<String>,
    pub joined_at: DateTime<Utc>,
}

/// An identity from an outside provider linked to a user (`social_accounts`): Google, Apple or
/// an upstream OIDC provider. The provider's own subject and the raw claims are not exposed.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct LinkedIdentity {
    pub provider: String,
    pub email: Option<String>,
    pub name: Option<String>,
    pub linked_at: DateTime<Utc>,
}

/// A user as the CSV export carries it. No hash, secret, token or metadata.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ExportRow {
    pub id: Uuid,
    pub email: String,
    pub email_verified: bool,
    pub phone: Option<String>,
    pub phone_verified: bool,
    pub name: Option<String>,
    pub status: String,
    pub role: String,
    pub has_2fa: bool,
    pub created_at: DateTime<Utc>,
    pub last_login: Option<DateTime<Utc>>,
}

/// Where the next export page starts: after this `(created_at, id)`.
pub type ExportCursor = (DateTime<Utc>, Uuid);

pub struct UserAdminStore {
    pool: PgPool,
}

fn storage(what: &'static str) -> impl Fn(sqlx::Error) -> Error {
    move |e| Error::Storage(format!("Failed to {what}: {e}"))
}

impl UserAdminStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    // ---- metadata ---------------------------------------------------------------------

    /// Both objects, for the admin API only.
    pub async fn metadata(&self, user_id: Uuid) -> Result<UserMetadata> {
        let row: Option<(Value, Value, DateTime<Utc>, Option<Uuid>)> = sqlx::query_as(
            "SELECT public_metadata, private_metadata, updated_at, updated_by \
             FROM user_metadata WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage("read user metadata"))?;
        Ok(row.map_or_else(UserMetadata::empty, |r| UserMetadata {
            public_metadata: r.0,
            private_metadata: r.1,
            updated_at: Some(r.2),
            updated_by: r.3,
        }))
    }

    /// Only the public object, or `None` when it is empty. The query does not select
    /// `private_metadata`, so no caller of this can leak it.
    pub async fn public_metadata(&self, user_id: Uuid) -> Result<Option<Value>> {
        let row: Option<(Value,)> = sqlx::query_as(
            "SELECT public_metadata FROM user_metadata \
             WHERE user_id = $1 AND public_metadata <> '{}'::jsonb",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage("read public metadata"))?;
        Ok(row.map(|r| r.0))
    }

    /// Replace the given objects (`None` keeps what is stored) and return both. One statement.
    pub async fn set_metadata(
        &self,
        user_id: Uuid,
        public: Option<&Value>,
        private: Option<&Value>,
        updated_by: Uuid,
    ) -> Result<UserMetadata> {
        let row: (Value, Value, DateTime<Utc>, Option<Uuid>) = sqlx::query_as(
            "INSERT INTO user_metadata (user_id, public_metadata, private_metadata, updated_by) \
             VALUES ($1, COALESCE($2::jsonb, '{}'::jsonb), COALESCE($3::jsonb, '{}'::jsonb), $4) \
             ON CONFLICT (user_id) DO UPDATE SET \
                 public_metadata = COALESCE($2::jsonb, user_metadata.public_metadata), \
                 private_metadata = COALESCE($3::jsonb, user_metadata.private_metadata), \
                 updated_at = NOW(), updated_by = $4 \
             RETURNING public_metadata, private_metadata, updated_at, updated_by",
        )
        .bind(user_id)
        .bind(public)
        .bind(private)
        .bind(updated_by)
        .fetch_one(&self.pool)
        .await
        .map_err(storage("write user metadata"))?;
        Ok(UserMetadata {
            public_metadata: row.0,
            private_metadata: row.1,
            updated_at: Some(row.2),
            updated_by: row.3,
        })
    }

    // ---- suspension reason ------------------------------------------------------------

    pub async fn suspension(&self, user_id: Uuid) -> Result<Option<Suspension>> {
        sqlx::query_as::<_, Suspension>(
            "SELECT reason, set_by, set_at FROM user_suspensions WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage("read suspension"))
    }

    /// Store (or replace) the reason a user is suspended by an administrator. An administrator
    /// wins: a directory row (`source = 'directory'`) is relabelled `admin` and loses its
    /// organization, so the directory can no longer lift it.
    pub async fn set_suspension(&self, user_id: Uuid, reason: &str, set_by: Uuid) -> Result<()> {
        sqlx::query(
            "INSERT INTO user_suspensions (user_id, reason, set_by, source, org_id) \
             VALUES ($1, $2, $3, 'admin', NULL) \
             ON CONFLICT (user_id) DO UPDATE SET reason = $2, set_by = $3, set_at = NOW(), \
                 source = 'admin', org_id = NULL",
        )
        .bind(user_id)
        .bind(reason)
        .bind(set_by)
        .execute(&self.pool)
        .await
        .map_err(storage("write suspension"))?;
        Ok(())
    }

    /// Suspend an account because an organization's directory deactivated its person, on the
    /// caller's transaction. It writes only when the account is active (the user row is locked
    /// first, so an administrator's suspension cannot interleave), and its row is
    /// `INSERT ... ON CONFLICT DO NOTHING`: an administrator's row (or another organization's) is
    /// never relabelled. Returns whether this call suspended the account.
    pub async fn suspend_for_directory_in(
        &self,
        conn: &mut PgConnection,
        user_id: Uuid,
        org_id: Uuid,
        reason: &str,
    ) -> Result<bool> {
        let status: Option<String> =
            sqlx::query_scalar("SELECT status FROM users WHERE id = $1 FOR UPDATE")
                .bind(user_id)
                .fetch_optional(&mut *conn)
                .await
                .map_err(storage("lock the account"))?;
        if status.as_deref() != Some("active") {
            return Ok(false);
        }
        // The account is active, so any row left is stale (an administrator's reactivation that
        // failed to clear it); drop it, then insert without ever overwriting a live one.
        sqlx::query("DELETE FROM user_suspensions WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *conn)
            .await
            .map_err(storage("clear a stale suspension"))?;
        sqlx::query(
            "INSERT INTO user_suspensions (user_id, reason, set_by, source, org_id) \
             VALUES ($1, $2, NULL, 'directory', $3) ON CONFLICT (user_id) DO NOTHING",
        )
        .bind(user_id)
        .bind(reason)
        .bind(org_id)
        .execute(&mut *conn)
        .await
        .map_err(storage("write the directory suspension"))?;
        sqlx::query("UPDATE users SET status = 'suspended', updated_at = NOW() WHERE id = $1")
            .bind(user_id)
            .execute(&mut *conn)
            .await
            .map_err(storage("suspend the account"))?;
        Ok(true)
    }

    /// Lift the suspension this organization's directory made, on the caller's transaction:
    /// `DELETE ... WHERE source = 'directory' AND org_id = $org RETURNING`, and the account
    /// becomes active only when a row came back. A suspended account with no row counts as
    /// administrator-suspended and is never lifted. Returns whether the account was reactivated.
    pub async fn lift_directory_suspension_in(
        &self,
        conn: &mut PgConnection,
        user_id: Uuid,
        org_id: Uuid,
    ) -> Result<bool> {
        sqlx::query("SELECT 1 FROM users WHERE id = $1 FOR UPDATE")
            .bind(user_id)
            .execute(&mut *conn)
            .await
            .map_err(storage("lock the account"))?;
        let lifted: Option<Uuid> = sqlx::query_scalar(
            "DELETE FROM user_suspensions \
              WHERE user_id = $1 AND source = 'directory' AND org_id = $2 RETURNING user_id",
        )
        .bind(user_id)
        .bind(org_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(storage("lift the directory suspension"))?;
        if lifted.is_none() {
            return Ok(false);
        }
        sqlx::query(
            "UPDATE users SET status = 'active', updated_at = NOW() \
              WHERE id = $1 AND status = 'suspended'",
        )
        .bind(user_id)
        .execute(&mut *conn)
        .await
        .map_err(storage("reactivate the account"))?;
        Ok(true)
    }

    pub async fn clear_suspension(&self, user_id: Uuid) -> Result<()> {
        sqlx::query("DELETE FROM user_suspensions WHERE user_id = $1")
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(storage("clear suspension"))?;
        Ok(())
    }

    // ---- invitations ------------------------------------------------------------------

    pub async fn invitation(&self, user_id: Uuid) -> Result<Option<Invitation>> {
        sqlx::query_as::<_, Invitation>(
            "SELECT channel, invited_by, invited_at, last_sent_at, send_count \
             FROM user_invitations WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage("read invitation"))
    }

    /// Record an invitation, or a re-send of it. `sent` is whether a message went out now.
    pub async fn record_invitation(
        &self,
        user_id: Uuid,
        channel: &str,
        invited_by: Uuid,
        sent: bool,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO user_invitations (user_id, channel, invited_by, last_sent_at, send_count) \
             VALUES ($1, $2, $3, CASE WHEN $4 THEN NOW() END, CASE WHEN $4 THEN 1 ELSE 0 END) \
             ON CONFLICT (user_id) DO UPDATE SET channel = $2, \
                 last_sent_at = CASE WHEN $4 THEN NOW() ELSE user_invitations.last_sent_at END, \
                 send_count = user_invitations.send_count + CASE WHEN $4 THEN 1 ELSE 0 END",
        )
        .bind(user_id)
        .bind(channel)
        .bind(invited_by)
        .bind(sent)
        .execute(&self.pool)
        .await
        .map_err(storage("record invitation"))?;
        Ok(())
    }

    // ---- targeted user updates --------------------------------------------------------

    /// Set (or clear, with `None`) the display name. `false` when the user does not exist.
    pub async fn set_name(&self, user_id: Uuid, name: Option<&str>) -> Result<bool> {
        let result = sqlx::query("UPDATE users SET name = $2, updated_at = NOW() WHERE id = $1")
            .bind(user_id)
            .bind(name)
            .execute(&self.pool)
            .await
            .map_err(storage("update name"))?;
        Ok(result.rows_affected() == 1)
    }

    /// Change an email or phone. The new value starts unverified and the old sign-in
    /// credential is detached, in one transaction. `value` is stored as given (callers
    /// normalize); `None` clears a phone (an email cannot be cleared). `Ok(false)` when the
    /// user does not exist; `Error::UserAlreadyExists` when the value is someone else's.
    pub async fn change_contact(
        &self,
        user_id: Uuid,
        contact: Contact,
        value: Option<&str>,
    ) -> Result<bool> {
        Ok(self
            .change_contact_unlinking(user_id, contact, value)
            .await?
            .is_some())
    }

    /// [`Self::change_contact`] that also says which organizations' SSO links were deleted:
    /// the old e-mail addresses leave the account, so its links in the organizations that
    /// verified their domains go with them (except one that manages the account), in the same
    /// transaction (design §A.17). `None` when the user does not exist; the list is empty for a
    /// phone change.
    pub async fn change_contact_unlinking(
        &self,
        user_id: Uuid,
        contact: Contact,
        value: Option<&str>,
    ) -> Result<Option<Vec<Uuid>>> {
        let mut tx = self.pool.begin().await.map_err(storage("begin"))?;
        refuse_unclaimed_placeholder(&mut tx, user_id).await?;
        // The addresses the account holds now (the legacy one and the live credentials), read
        // before they are replaced; the new value stays.
        let mut departing: Vec<String> = Vec::new();
        if matches!(contact, Contact::Email) {
            departing = sqlx::query_scalar(
                "SELECT lower(email) FROM users WHERE id = $1 \
                 UNION \
                 SELECT identifier_normalized FROM user_credentials \
                  WHERE user_id = $1 AND credential_type = 'email' AND detached_at IS NULL",
            )
            .bind(user_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(storage("read old addresses"))?;
            let new = value.map(|v| v.trim().to_lowercase());
            departing.retain(|a| !a.is_empty() && Some(a) != new.as_ref());
        }
        let sql = match contact {
            Contact::Email => {
                "UPDATE users SET email = $2, email_verified = FALSE, updated_at = NOW() \
                 WHERE id = $1"
            }
            Contact::Phone => {
                "UPDATE users SET phone = $2, phone_verified = FALSE, updated_at = NOW() \
                 WHERE id = $1"
            }
        };
        let result = sqlx::query(sql)
            .bind(user_id)
            .bind(value)
            .execute(&mut *tx)
            .await
            .map_err(unique_or_storage("change contact"))?;
        if result.rows_affected() != 1 {
            return Ok(None);
        }
        replace_credential(&mut tx, user_id, contact, value, false).await?;
        let unlinked = SsoLinkStore::new(self.pool.clone())
            .delete_on_email_departure_in(&mut tx, user_id, &departing)
            .await?;
        tx.commit().await.map_err(storage("commit"))?;
        Ok(Some(unlinked))
    }

    /// Give a new account its sign-in credential for `contact`.
    pub async fn add_contact_credential(
        &self,
        user_id: Uuid,
        contact: Contact,
        value: &str,
        verified: bool,
    ) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(storage("begin"))?;
        replace_credential(&mut tx, user_id, contact, Some(value), verified).await?;
        tx.commit().await.map_err(storage("commit"))?;
        Ok(())
    }

    /// Mark an email or phone verified or unverified, on the user and on its credential, in
    /// one transaction. `Error::UserAlreadyExists` when another account already holds the same
    /// value verified (the credential index allows one verified owner).
    pub async fn set_contact_verified(
        &self,
        user_id: Uuid,
        contact: Contact,
        verified: bool,
    ) -> Result<bool> {
        let mut tx = self.pool.begin().await.map_err(storage("begin"))?;
        let found = self
            .set_contact_verified_in(&mut tx, user_id, contact, verified)
            .await?;
        if found {
            tx.commit().await.map_err(storage("commit"))?;
        }
        Ok(found)
    }

    /// [`Self::set_contact_verified`] on the caller's transaction (the caller commits or rolls
    /// back). `Ok(false)` when there is no such user; `Error::UserAlreadyExists` when another
    /// account holds the same value verified.
    pub async fn set_contact_verified_in(
        &self,
        tx: &mut PgConnection,
        user_id: Uuid,
        contact: Contact,
        verified: bool,
    ) -> Result<bool> {
        refuse_unclaimed_placeholder(tx, user_id).await?;
        let sql = match contact {
            Contact::Email => {
                "UPDATE users SET email_verified = $2, updated_at = NOW() WHERE id = $1"
            }
            Contact::Phone => {
                "UPDATE users SET phone_verified = $2, updated_at = NOW() WHERE id = $1"
            }
        };
        let result = sqlx::query(sql)
            .bind(user_id)
            .bind(verified)
            .execute(&mut *tx)
            .await
            .map_err(storage("update verification"))?;
        if result.rows_affected() != 1 {
            return Ok(false);
        }
        sqlx::query(
            "UPDATE user_credentials SET is_verified = $3, \
                 verified_at = CASE WHEN $3 THEN COALESCE(verified_at, NOW()) END, \
                 updated_at = NOW() \
             WHERE user_id = $1 AND credential_type = $2 AND detached_at IS NULL",
        )
        .bind(user_id)
        .bind(contact.credential_type())
        .bind(verified)
        .execute(&mut *tx)
        .await
        .map_err(unique_or_storage("update credential verification"))?;
        Ok(true)
    }

    /// Turn the authenticator app off and drop the backup codes that go with it. `true` when
    /// there was something to remove.
    pub async fn clear_totp(&self, user_id: Uuid) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE users SET totp_enabled = FALSE, totp_secret = NULL, \
                 backup_codes = '[]'::jsonb, totp_last_step = NULL, updated_at = NOW() \
             WHERE id = $1 AND (totp_enabled OR totp_secret IS NOT NULL)",
        )
        .bind(user_id)
        .execute(&self.pool)
        .await
        .map_err(storage("remove authenticator app"))?;
        Ok(result.rows_affected() == 1)
    }

    // ---- reads for the user page ------------------------------------------------------

    /// Every organization the user has a membership in, newest first.
    pub async fn memberships(&self, user_id: Uuid) -> Result<Vec<UserMembership>> {
        type Row = (
            Uuid,
            String,
            String,
            String,
            String,
            String,
            Vec<String>,
            DateTime<Utc>,
        );
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT o.id, o.name, o.slug, o.kind, o.status, om.status, \
                 COALESCE((SELECT array_agg(r.name ORDER BY r.name) \
                     FROM organization_member_roles mr JOIN roles r ON r.id = mr.role_id \
                     WHERE mr.organization_id = om.organization_id AND mr.user_id = om.user_id), \
                     ARRAY[]::TEXT[]), \
                 om.joined_at \
             FROM organization_members om JOIN organizations o ON o.id = om.organization_id \
             WHERE om.user_id = $1 ORDER BY om.joined_at DESC, o.id LIMIT 200",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(storage("list memberships"))?;
        Ok(rows
            .into_iter()
            .map(|r| UserMembership {
                organization_id: r.0,
                name: r.1,
                slug: r.2,
                kind: r.3,
                org_status: r.4,
                status: r.5,
                roles: r.6,
                joined_at: r.7,
            })
            .collect())
    }

    /// The outside identities linked to the user, oldest first.
    pub async fn linked_identities(&self, user_id: Uuid) -> Result<Vec<LinkedIdentity>> {
        sqlx::query_as::<_, LinkedIdentity>(
            "SELECT provider, email, name, created_at AS linked_at FROM social_accounts \
             WHERE user_id = $1 ORDER BY created_at, id",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(storage("list linked identities"))
    }

    // ---- export -----------------------------------------------------------------------

    /// One keyset page of users matching `filter`, oldest first, after `cursor`. The rows
    /// carry no secret; see [`ExportRow`].
    pub async fn export_page(
        &self,
        filter: &UserFilter,
        cursor: Option<ExportCursor>,
        limit: usize,
    ) -> Result<Vec<ExportRow>> {
        let mut qb = sqlx::QueryBuilder::new(
            "SELECT id, email, email_verified, phone, phone_verified, name, status, role, \
             (totp_enabled OR EXISTS (SELECT 1 FROM passkeys p WHERE p.user_id = users.id)) \
                 AS has_2fa, created_at, last_login FROM users",
        );
        push_user_filter(&mut qb, filter);
        if let Some((created_at, id)) = cursor {
            qb.push(" AND (created_at, id) > (")
                .push_bind(created_at)
                .push(", ")
                .push_bind(id)
                .push(")");
        }
        qb.push(" ORDER BY created_at, id LIMIT ")
            .push_bind(i64::try_from(limit).unwrap_or(500));
        qb.build_query_as::<ExportRow>()
            .fetch_all(&self.pool)
            .await
            .map_err(storage("export users"))
    }
}

fn unique_or_storage(what: &'static str) -> impl Fn(sqlx::Error) -> Error {
    move |e| {
        if let sqlx::Error::Database(ref db) = e {
            if db.code().as_deref() == Some("23505") {
                return Error::UserAlreadyExists;
            }
        }
        Error::Storage(format!("Failed to {what}: {e}"))
    }
}

/// Detach the user's active credentials of this kind and, with a `value`, add it as the
/// primary one.
async fn replace_credential(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    contact: Contact,
    value: Option<&str>,
    verified: bool,
) -> Result<()> {
    sqlx::query(
        "UPDATE user_credentials SET detached_at = NOW(), updated_at = NOW() \
         WHERE user_id = $1 AND credential_type = $2 AND detached_at IS NULL",
    )
    .bind(user_id)
    .bind(contact.credential_type())
    .execute(&mut **tx)
    .await
    .map_err(storage("detach credential"))?;
    let Some(value) = value else {
        return Ok(());
    };
    let normalized = match contact {
        Contact::Email => value.trim().to_lowercase(),
        Contact::Phone => value.to_string(),
    };
    sqlx::query(
        // A phone the console sets was proved by nobody: `attached_proof = 'none'` (migration 067,
        // design §A.9), so it never anchors.
        "INSERT INTO user_credentials (id, user_id, credential_type, identifier, \
             identifier_normalized, is_verified, verified_at, is_primary, attached_proof) \
         VALUES ($1, $2, $3, $4, $5, $6, CASE WHEN $6 THEN NOW() END, TRUE, \
             CASE WHEN $3 = 'phone' THEN 'none' END)",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(contact.credential_type())
    .bind(value)
    .bind(normalized)
    .bind(verified)
    .execute(&mut **tx)
    .await
    .map_err(unique_or_storage("add credential"))?;
    Ok(())
}

/// `Error::UnclaimedPlaceholder` when `user_id` is a placeholder a clinic registered that nobody
/// has claimed (migration 110), with the row locked for the caller's transaction: its email and
/// phone are not edited by hand. A missing row passes (the caller answers not found).
async fn refuse_unclaimed_placeholder(conn: &mut PgConnection, user_id: Uuid) -> Result<()> {
    let unclaimed: Option<bool> = sqlx::query_scalar(
        "SELECT registered_by IS NOT NULL AND claimed_at IS NULL FROM users WHERE id = $1 FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(storage("read placeholder state"))?;
    if unclaimed == Some(true) {
        return Err(Error::UnclaimedPlaceholder);
    }
    Ok(())
}
