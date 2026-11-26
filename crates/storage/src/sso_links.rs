//! SSO links: subject S at IdP key K is account A in organization O (enterprise SSO design §A.4,
//! migration 065). Sign-in finds the account by link, not by address. A link implies no seat.

use chrono::{DateTime, Utc};
use lullaby_common::{Error, Result};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

/// How a link came to exist (`sso_links.linked_via`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkedVia {
    /// The holder proved the account with a passkey or authenticator app.
    Proof,
    /// The holder proved the account with an e-mail code.
    EmailCode,
    /// The sign-in created the account.
    Provisioned,
    /// A directory (SCIM) user was linked to the account.
    Directory,
    /// Copied from the membership's SSO identity by migration 065.
    Migrated,
    /// Carried over to a new IdP key by an IdP change.
    Carried,
}

impl LinkedVia {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Proof => "proof",
            Self::EmailCode => "email_code",
            Self::Provisioned => "provisioned",
            Self::Directory => "directory",
            Self::Migrated => "migrated",
            Self::Carried => "carried",
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "proof" => Self::Proof,
            "email_code" => Self::EmailCode,
            "provisioned" => Self::Provisioned,
            "directory" => Self::Directory,
            "carried" => Self::Carried,
            _ => Self::Migrated,
        }
    }
}

/// Who a link belongs to, for carrying links over to a new IdP key (design Phase B, B4). The
/// first that applies, in this order: `Owner` (the organization's `owner_id` or an Owner seat in
/// it), `Admin` (an Admin seat in it), `Privileged` (a privileged account through anything else:
/// another organization, a global role, a console role), `Migrated` (copied by migration 065),
/// `Other`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkClass {
    Owner,
    Admin,
    Privileged,
    Migrated,
    Other,
}

impl LinkClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Privileged => "privileged",
            Self::Migrated => "migrated",
            Self::Other => "other",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "owner" => Self::Owner,
            "admin" => Self::Admin,
            "privileged" => Self::Privileged,
            "migrated" => Self::Migrated,
            "other" => Self::Other,
            _ => return None,
        })
    }
}

/// Links counted by [`LinkClass`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinkClassCounts {
    pub owner: i64,
    pub admin: i64,
    pub privileged: i64,
    pub migrated: i64,
    pub other: i64,
}

impl LinkClassCounts {
    pub fn total(&self) -> i64 {
        self.owner + self.admin + self.privileged + self.migrated + self.other
    }

    fn from_rows(rows: Vec<(String, i64)>) -> Self {
        let mut counts = Self::default();
        for (class, n) in rows {
            match LinkClass::parse(&class) {
                Some(LinkClass::Owner) => counts.owner += n,
                Some(LinkClass::Admin) => counts.admin += n,
                Some(LinkClass::Privileged) => counts.privileged += n,
                Some(LinkClass::Migrated) => counts.migrated += n,
                Some(LinkClass::Other) | None => counts.other += n,
            }
        }
        counts
    }
}

/// The links of organization `$1` under IdP key `$2`, each with its [`LinkClass`] (`class`).
fn classified_links_sql() -> String {
    let seat = |role: &str| {
        format!(
            "(EXISTS (SELECT 1 FROM organization_members m \
                       WHERE m.organization_id = l.organization_id AND m.user_id = l.user_id \
                         AND m.role = '{role}') \
              OR EXISTS (SELECT 1 FROM organization_member_roles mr \
                           JOIN roles r ON r.id = mr.role_id \
                          WHERE mr.organization_id = l.organization_id \
                            AND mr.user_id = l.user_id AND r.name = '{role}'))"
        )
    };
    format!(
        "SELECT l.organization_id, l.subject, l.name_id_format, l.user_id, \
                CASE \
                  WHEN EXISTS (SELECT 1 FROM organizations o \
                                WHERE o.id = l.organization_id AND o.owner_id = l.user_id) \
                    OR {owner} THEN 'owner' \
                  WHEN {admin} THEN 'admin' \
                  WHEN {privileged} THEN 'privileged' \
                  WHEN l.linked_via = 'migrated' THEN 'migrated' \
                  ELSE 'other' \
                END AS class \
           FROM sso_links l \
          WHERE l.organization_id = $1 AND l.idp_key = $2",
        owner = seat("owner"),
        admin = seat("admin"),
        privileged = crate::organizations::privileged_account_sql("l.user_id"),
    )
}

/// One `sso_links` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsoLink {
    pub organization_id: Uuid,
    /// `saml|<idp entity id>|attr:<attribute>`, `saml|<idp entity id>|nameid` or
    /// `oidc|<issuer>|<client id>`.
    pub idp_key: String,
    pub subject: String,
    /// The NameID format, set only when `subject` is a SAML NameID.
    pub name_id_format: Option<String>,
    pub user_id: Uuid,
    pub linked_at: DateTime<Utc>,
    pub linked_via: LinkedVia,
}

type LinkRow = (
    Uuid,
    String,
    String,
    Option<String>,
    Uuid,
    DateTime<Utc>,
    String,
);

fn link_of(row: LinkRow) -> SsoLink {
    let (organization_id, idp_key, subject, name_id_format, user_id, linked_at, linked_via) = row;
    SsoLink {
        organization_id,
        idp_key,
        subject,
        name_id_format,
        user_id,
        linked_at,
        linked_via: LinkedVia::parse(&linked_via),
    }
}

/// One of an account's own links, for the Security page: the organization and how the link came
/// to be. Never the IdP key or the subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsoLinkListing {
    pub organization_id: Uuid,
    pub organization_name: String,
    pub linked_at: DateTime<Utc>,
    pub linked_via: LinkedVia,
}

/// The domain of `address` as the sign-in reads it (lower case, punycode, no trailing dot), or
/// `None` when it has none that parses.
fn address_domain(address: &str) -> Option<String> {
    let (_, domain) = address.trim().rsplit_once('@')?;
    let domain = domain.trim().trim_end_matches('.').to_lowercase();
    idna::domain_to_ascii_strict(&domain)
        .ok()
        .filter(|d| !d.is_empty())
}

pub struct SsoLinkStore {
    pool: PgPool,
}

impl SsoLinkStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The link for `(organization, idp_key, subject)`, if any.
    pub async fn get(
        &self,
        organization_id: Uuid,
        idp_key: &str,
        subject: &str,
    ) -> Result<Option<SsoLink>> {
        let row: Option<LinkRow> = sqlx::query_as(
            "SELECT organization_id, idp_key, subject, name_id_format, user_id, linked_at, \
                    linked_via \
               FROM sso_links \
              WHERE organization_id = $1 AND idp_key = $2 AND subject = $3",
        )
        .bind(organization_id)
        .bind(idp_key)
        .bind(subject)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to read SSO link: {e}")))?;
        Ok(row.map(link_of))
    }

    /// Insert a link on the caller's connection or transaction (`&mut tx`). A second link for
    /// the same subject, or for the same account at the same IdP key, is a storage error: the
    /// caller decided there was none.
    pub async fn insert_in(&self, conn: &mut PgConnection, link: &SsoLink) -> Result<()> {
        sqlx::query(
            "INSERT INTO sso_links \
                 (organization_id, idp_key, subject, name_id_format, user_id, linked_at, linked_via) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(link.organization_id)
        .bind(&link.idp_key)
        .bind(&link.subject)
        .bind(&link.name_id_format)
        .bind(link.user_id)
        .bind(link.linked_at)
        .bind(link.linked_via.as_str())
        .execute(&mut *conn)
        .await
        .map_err(|e| Error::Storage(format!("Failed to insert SSO link: {e}")))?;
        Ok(())
    }

    /// Store the link a proof just made, on the caller's transaction (`&mut tx`): the account
    /// holds this subject at this IdP key from now on. Any other subject the account had at the
    /// same IdP key is removed first (one subject per account per IdP key, so the proof of the
    /// account moves it to the person who proved it). A link that already names this subject
    /// for this account is left as it is (a NameID the IdP reassigned: the proof keeps the link).
    ///
    /// `false` when the subject is linked to another account (somebody linked it since the
    /// pending link was made): the caller rolls the transaction back and the person starts over.
    pub async fn link_after_proof_in(
        &self,
        conn: &mut PgConnection,
        link: &SsoLink,
    ) -> Result<bool> {
        sqlx::query(
            "DELETE FROM sso_links \
              WHERE organization_id = $1 AND idp_key = $2 AND user_id = $3 AND subject <> $4",
        )
        .bind(link.organization_id)
        .bind(&link.idp_key)
        .bind(link.user_id)
        .bind(&link.subject)
        .execute(&mut *conn)
        .await
        .map_err(|e| Error::Storage(format!("Failed to replace the SSO link: {e}")))?;
        sqlx::query(
            "INSERT INTO sso_links \
                 (organization_id, idp_key, subject, name_id_format, user_id, linked_at, linked_via) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (organization_id, idp_key, subject) DO NOTHING",
        )
        .bind(link.organization_id)
        .bind(&link.idp_key)
        .bind(&link.subject)
        .bind(&link.name_id_format)
        .bind(link.user_id)
        .bind(link.linked_at)
        .bind(link.linked_via.as_str())
        .execute(&mut *conn)
        .await
        .map_err(|e| Error::Storage(format!("Failed to insert SSO link: {e}")))?;
        let holder: Option<Uuid> = sqlx::query_scalar(
            "SELECT user_id FROM sso_links \
              WHERE organization_id = $1 AND idp_key = $2 AND subject = $3",
        )
        .bind(link.organization_id)
        .bind(&link.idp_key)
        .bind(&link.subject)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| Error::Storage(format!("Failed to read SSO link: {e}")))?;
        Ok(holder == Some(link.user_id))
    }

    /// The account's links with their organizations, newest first. `only_org` limits the answer to
    /// one organization (the view of a session bound to it).
    pub async fn list_for_user(
        &self,
        user_id: Uuid,
        only_org: Option<Uuid>,
    ) -> Result<Vec<SsoLinkListing>> {
        let rows: Vec<(Uuid, String, DateTime<Utc>, String)> = sqlx::query_as(
            "SELECT l.organization_id, o.name, l.linked_at, l.linked_via \
               FROM sso_links l JOIN organizations o ON o.id = l.organization_id \
              WHERE l.user_id = $1 AND ($2::uuid IS NULL OR l.organization_id = $2) \
              ORDER BY l.linked_at DESC, l.organization_id",
        )
        .bind(user_id)
        .bind(only_org)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to list SSO links: {e}")))?;
        Ok(rows
            .into_iter()
            .map(
                |(organization_id, organization_name, linked_at, via)| SsoLinkListing {
                    organization_id,
                    organization_name,
                    linked_at,
                    linked_via: LinkedVia::parse(&via),
                },
            )
            .collect())
    }

    /// Delete the account's links in one organization and end its sessions bound to that
    /// organization, on the caller's transaction. The number of links deleted (0 or 1 per IdP key).
    pub async fn delete_for_user_org_in(
        &self,
        conn: &mut PgConnection,
        user_id: Uuid,
        organization_id: Uuid,
    ) -> Result<u64> {
        let result =
            sqlx::query("DELETE FROM sso_links WHERE user_id = $1 AND organization_id = $2")
                .bind(user_id)
                .bind(organization_id)
                .execute(&mut *conn)
                .await
                .map_err(|e| Error::Storage(format!("Failed to delete SSO links: {e}")))?;
        if result.rows_affected() > 0 {
            crate::sessions::SessionStore::end_bound_in(conn, user_id, &[organization_id]).await?;
        }
        Ok(result.rows_affected())
    }

    /// Whether the account holds any SSO link in this organization (whatever its IdP key).
    pub async fn has_link_in_org(&self, organization_id: Uuid, user_id: Uuid) -> Result<bool> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM sso_links WHERE organization_id = $1 AND user_id = $2)",
        )
        .bind(organization_id)
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to read SSO links: {e}")))
    }

    /// End the account's live sessions that signed in through this organization's IdP
    /// (`sso_org_id`) or are bound to it (`org_id`), on the caller's transaction. A directory
    /// deactivation uses this; [`Self::delete_for_user_org_in`] ends only the first kind, because
    /// removing a link leaves a session bound to the organization alone. Returns how many ended.
    pub async fn end_org_sessions_in(
        &self,
        conn: &mut PgConnection,
        user_id: Uuid,
        organization_id: Uuid,
    ) -> Result<u64> {
        let r = sqlx::query(
            "UPDATE sessions SET is_revoked = TRUE \
              WHERE user_id = $1 AND (sso_org_id = $2 OR org_id = $2) AND NOT is_revoked",
        )
        .bind(user_id)
        .bind(organization_id)
        .execute(&mut *conn)
        .await
        .map_err(|e| Error::Storage(format!("Failed to end an organization's sessions: {e}")))?;
        Ok(r.rows_affected())
    }

    /// Whether `user_id` holds a link under `idp_key` in `organization_id` (B5a: the owner who
    /// enforces SSO must be able to sign in through it).
    pub async fn has_link(
        &self,
        organization_id: Uuid,
        idp_key: &str,
        user_id: Uuid,
    ) -> Result<bool> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM sso_links \
                             WHERE organization_id = $1 AND idp_key = $2 AND user_id = $3)",
        )
        .bind(organization_id)
        .bind(idp_key)
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to read SSO links: {e}")))
    }

    /// The links of `organization_id` under `idp_key`, counted by [`LinkClass`] (B4: what a key
    /// change left dormant).
    pub async fn counts_by_class(
        &self,
        organization_id: Uuid,
        idp_key: &str,
    ) -> Result<LinkClassCounts> {
        let rows: Vec<(String, i64)> = sqlx::query_as(&format!(
            "SELECT class, COUNT(*) FROM ({}) c GROUP BY class",
            classified_links_sql()
        ))
        .bind(organization_id)
        .bind(idp_key)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to count SSO links: {e}")))?;
        Ok(LinkClassCounts::from_rows(rows))
    }

    /// Copy the links of `classes` from `old_idp_key` to `new_idp_key` (`linked_via = 'carried'`),
    /// on the caller's transaction. A link whose subject or account is already linked under the
    /// new key is skipped. The originals stay. What was copied, by class.
    pub async fn carry_over_in(
        &self,
        conn: &mut PgConnection,
        organization_id: Uuid,
        old_idp_key: &str,
        new_idp_key: &str,
        classes: &[LinkClass],
    ) -> Result<LinkClassCounts> {
        let classes: Vec<&str> = classes.iter().map(|c| c.as_str()).collect();
        let rows: Vec<(String, i64)> = sqlx::query_as(&format!(
            "WITH c AS ({}), \
                  ins AS (INSERT INTO sso_links \
                              (organization_id, idp_key, subject, name_id_format, user_id, linked_via) \
                          SELECT organization_id, $3, subject, name_id_format, user_id, 'carried' \
                            FROM c WHERE class = ANY($4) \
                          ON CONFLICT DO NOTHING \
                          RETURNING user_id) \
             SELECT c.class, COUNT(*) FROM ins JOIN c ON c.user_id = ins.user_id GROUP BY c.class",
            classified_links_sql()
        ))
        .bind(organization_id)
        .bind(old_idp_key)
        .bind(new_idp_key)
        .bind(&classes)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| Error::Storage(format!("Failed to carry SSO links over: {e}")))?;
        Ok(LinkClassCounts::from_rows(rows))
    }

    /// A domain of `organization_id` was removed (design Phase B, B3b): delete the links of the
    /// accounts that have an e-mail address on it, except those the organization manages, and end
    /// those accounts' sessions bound to the organization. On the caller's transaction. The
    /// accounts whose links were deleted, for the alert.
    pub async fn delete_for_domain_in(
        &self,
        conn: &mut PgConnection,
        organization_id: Uuid,
        domain: &str,
    ) -> Result<Vec<Uuid>> {
        let domain = domain.trim().to_lowercase();
        let mut users: Vec<Uuid> = sqlx::query_scalar(
            "DELETE FROM sso_links l \
              WHERE l.organization_id = $1 \
                AND NOT EXISTS (SELECT 1 FROM users u \
                                 WHERE u.id = l.user_id AND u.managed_by_org_id = $1) \
                AND (EXISTS (SELECT 1 FROM users u \
                              WHERE u.id = l.user_id AND lower(split_part(u.email, '@', 2)) = $2) \
                  OR EXISTS (SELECT 1 FROM user_credentials c \
                              WHERE c.user_id = l.user_id AND c.credential_type = 'email' \
                                AND c.detached_at IS NULL \
                                AND lower(split_part(c.identifier, '@', 2)) = $2)) \
          RETURNING l.user_id",
        )
        .bind(organization_id)
        .bind(&domain)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| Error::Storage(format!("Failed to delete SSO links: {e}")))?;
        users.sort();
        users.dedup();
        for user in &users {
            crate::sessions::SessionStore::end_bound_in(conn, *user, &[organization_id]).await?;
        }
        Ok(users)
    }

    /// An e-mail address left the account (changed, detached, merged away, set by the console):
    /// delete the account's links in every organization that has verified the address's domain
    /// (design §A.17), except an organization that manages the account, and end the account's
    /// sessions bound to those organizations. On the caller's transaction, so the departure and
    /// the deletion commit together. The organizations whose links were deleted, for the alert.
    ///
    /// `addresses` are the addresses that left; one on no verified domain deletes nothing.
    pub async fn delete_on_email_departure_in(
        &self,
        conn: &mut PgConnection,
        user_id: Uuid,
        addresses: &[String],
    ) -> Result<Vec<Uuid>> {
        let mut domains: Vec<String> = addresses.iter().filter_map(|a| address_domain(a)).collect();
        domains.sort();
        domains.dedup();
        if domains.is_empty() {
            return Ok(Vec::new());
        }
        let mut orgs: Vec<Uuid> = sqlx::query_scalar(
            "DELETE FROM sso_links l \
              WHERE l.user_id = $1 \
                AND l.organization_id IN (SELECT d.organization_id FROM domain_verifications d \
                                           WHERE d.verified AND lower(d.domain) = ANY($2)) \
                AND NOT EXISTS (SELECT 1 FROM users u \
                                 WHERE u.id = $1 AND u.managed_by_org_id = l.organization_id) \
          RETURNING l.organization_id",
        )
        .bind(user_id)
        .bind(&domains)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| Error::Storage(format!("Failed to delete SSO links: {e}")))?;
        orgs.sort();
        orgs.dedup();
        if !orgs.is_empty() {
            crate::sessions::SessionStore::end_bound_in(conn, user_id, &orgs).await?;
        }
        Ok(orgs)
    }
}
