use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use lullaby_common::{
    generate_invitation_token, DomainVerification, Error, InvitationStatus, InviteeKind,
    MemberRole, MemberStatus, Organization, OrganizationInvitation, OrganizationKind,
    OrganizationMember, OrganizationRole, OrganizationScope, OrganizationStatus, Result, SecretBox,
    SsoConfig, SsoLoginState, VerificationMethod,
};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::org_custom_roles::{AdminRoles, RoleError};
use crate::secrets::{aad_sso_config, crypto_err};
use crate::sso_drafts::SsoDraft;

/// Columns of `organizations` read into `OrgRow`.
const ORG_COLUMNS: &str = "id, name, slug, domains, sso_config, settings, created_at, updated_at, \
     owner_id, is_mfa_required, kind, parent_id, path, custom_data, branding, status";

/// Same, qualified with the alias `o`.
const ORG_COLUMNS_O: &str = "o.id, o.name, o.slug, o.domains, o.sso_config, o.settings, \
     o.created_at, o.updated_at, o.owner_id, o.is_mfa_required, o.kind, o.parent_id, o.path, \
     o.custom_data, o.branding, o.status";

/// Members with their organization role names. Role names come from
/// `organization_member_roles`; `legacy_roles` is the older `roles` array, used by the row
/// mapping only when the new table has nothing for the member. `custom_roles`
/// is shown beside the names and is never merged into them.
const MEMBER_SELECT: &str = "SELECT om.id, om.organization_id, om.user_id, om.role, \
     om.roles AS legacy_roles, om.sso_identity, om.joined_at, om.last_sso_login, om.status, \
     om.invited_by, \
     COALESCE((SELECT array_agg(r.name ORDER BY r.name) FROM organization_member_roles mr \
         JOIN roles r ON r.id = mr.role_id \
         WHERE mr.organization_id = om.organization_id AND mr.user_id = om.user_id), \
         ARRAY[]::TEXT[]) AS role_names, \
     COALESCE((SELECT jsonb_agg(jsonb_build_object('id', cr.id, 'slug', cr.slug, \
                                                   'display_name', cr.display_name) \
                                ORDER BY cr.slug) \
         FROM organization_member_custom_roles h \
         JOIN organization_custom_roles cr \
           ON cr.organization_id = h.organization_id AND cr.id = h.custom_role_id \
         WHERE h.organization_id = om.organization_id AND h.user_id = om.user_id), \
         '[]'::jsonb) AS custom_roles \
     FROM organization_members om";

const INVITATION_COLUMNS: &str = "id, organization_id, inviter_id, invitee_identifier, \
     invitee_kind, role_ids, custom_role_ids, \
     CASE WHEN status = 'pending' AND expires_at <= NOW() THEN 'expired' ELSE status END AS status, \
     created_at, updated_at, expires_at, accepted_user_id, invitee_user_id";

/// The `roles.org_type` of the role template every organization uses, whatever its kind.
pub const ORG_TEMPLATE: &str = "organization";
/// [`ORG_TEMPLATE`] as an SQL literal, for queries that compare `roles.org_type` with it.
pub(crate) const ORG_TEMPLATE_SQL: &str = "'organization'";

/// Deepest allowed nesting: a root is depth 0.
pub const MAX_ORG_DEPTH: usize = 8;

/// SHA-256 hex of a text parameter, computed by Postgres (`sha256(bytea)`, PostgreSQL 11+).
const SHA256_HEX_SQL: &str = "encode(sha256(convert_to($1, 'UTF8')), 'hex')";

fn is_unique_violation(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .and_then(|d| d.code())
        .is_some_and(|c| c == "23505")
}

/// One organization in the platform admin list.
#[derive(Debug, Clone)]
pub struct OrganizationSummary {
    pub id: Uuid,
    pub name: String,
    pub slug: String,
    pub kind: OrganizationKind,
    /// Active members.
    pub member_count: usize,
    pub has_sso: bool,
    /// Domains the organization has verified.
    pub domains: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub status: OrganizationStatus,
    /// When it was archived; `None` unless `status` is archived.
    pub archived_at: Option<DateTime<Utc>>,
}

#[derive(sqlx::FromRow)]
struct OrganizationSummaryRow {
    id: Uuid,
    name: String,
    slug: String,
    kind: String,
    created_at: DateTime<Utc>,
    has_sso: bool,
    member_count: i64,
    domains: Vec<String>,
    status: String,
    archived_at: Option<DateTime<Utc>>,
}

/// Result of `mark_domain_verified`.
#[derive(Debug)]
pub enum DomainVerifyResult {
    /// This call verified the row.
    Verified(DomainVerification),
    /// The row was already verified (a concurrent call or an earlier one).
    AlreadyVerified(DomainVerification),
    /// Another verified row holds the domain.
    ClaimedElsewhere,
    NotFound,
}

/// Where a domain row is on its way to governing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainApproval {
    /// Set when an owner approved the row, or the verification did for an organization with no
    /// enterprise start. A verified row governs only once this is set.
    pub approved_at: Option<DateTime<Utc>>,
    pub approved_by: Option<Uuid>,
    /// Whether `settings.enforce_sso` applies to the domain.
    pub enforced: bool,
}

/// A domain row with its approval.
#[derive(Debug, Clone)]
pub struct DomainRow {
    pub verification: DomainVerification,
    pub approval: DomainApproval,
}

/// The organization an approved domain governs, and whether SSO is enforced on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovedDomainOwner {
    pub organization_id: Uuid,
    pub enforced: bool,
}

/// What `approve_domain_in` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApproveDomain {
    Approved,
    AlreadyApproved,
    NotVerified,
    NotFound,
}

const DOMAIN_COLUMNS: &str = "id, organization_id, domain, verification_method, \
     verification_token, verified, verified_at, created_at";

async fn fetch_domain_row(
    conn: &mut PgConnection,
    id: Uuid,
) -> std::result::Result<DomainVerification, sqlx::Error> {
    let row = sqlx::query_as::<_, DomainVerifyRow>(&format!(
        "SELECT {DOMAIN_COLUMNS} FROM domain_verifications WHERE id = $1"
    ))
    .bind(id)
    .fetch_one(conn)
    .await?;
    Ok(row.into())
}

/// Result of `create_invitation`.
#[derive(Debug)]
pub enum InvitationCreate {
    /// The invitation and its plaintext token. The token is not stored and cannot be read again.
    Created(Box<CreatedInvitation>),
    /// The invitee already has a pending, unexpired invitation to this organization.
    AlreadyPending,
}

#[derive(Debug)]
pub struct CreatedInvitation {
    pub invitation: OrganizationInvitation,
    pub token: String,
}

/// One membership as listed in token claims (`OrganizationStore::user_tenants`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserTenant {
    pub organization_id: Uuid,
    pub kind: OrganizationKind,
    pub slug: String,
    /// Organization role names, sorted.
    pub roles: Vec<String>,
    /// Effective scope names (own and inherited), sorted.
    pub scopes: Vec<String>,
}

/// Display name and contact of a member, from `users`. Raw values: the caller masks them
/// before they leave the service.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct MemberContact {
    pub user_id: Uuid,
    pub name: Option<String>,
    pub email: String,
    pub phone: Option<String>,
}

/// Input of `create_invitation`.
pub struct NewInvitation {
    pub organization_id: Uuid,
    pub inviter_id: Uuid,
    /// Normalized by the caller: lowercase email, or E.164 phone.
    pub identifier: String,
    pub kind: InviteeKind,
    pub role_ids: Vec<Uuid>,
    pub ttl: Duration,
    /// The account the inviter named, when they named one instead of an address.
    pub invitee_user_id: Option<Uuid>,
}

/// Result of `accept_invitation`.
#[derive(Debug)]
pub enum AcceptOutcome {
    /// The invitation is spent, the user is an active member holding its roles.
    Accepted(OrganizationInvitation),
    /// No pending, unexpired invitation to an active organization matches the token and
    /// identifier (an archived organization accepts nobody; the invitation stays pending).
    Unavailable,
    /// The user is a suspended member; the invitation stays pending.
    MemberSuspended,
}

/// Result of `transfer_ownership`.
#[derive(Debug, PartialEq, Eq)]
pub enum TransferOutcome {
    Transferred,
    NotFound,
    /// `from` is not the organization's owner (it changed while the request ran).
    NotOwner,
    /// The new owner is not an active member.
    TargetNotActiveMember,
}

/// Result of `remove_member_unless_owner`.
#[derive(Debug, PartialEq, Eq)]
pub enum RemoveOutcome {
    Removed,
    NotMember,
    /// The user is the organization's owner; ownership has to move first.
    IsOwner,
}

/// Result of `update_profile_and_settings`.
#[derive(Debug, PartialEq, Eq)]
pub enum ProfileUpdate {
    Updated,
    /// The slug would change while the organization has an SSO connection or a draft of one.
    SlugLocked,
    NotFound,
}

/// `organizations.sso_config_version` and friends.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct SsoVersions {
    /// The version of the draft last approved; 0 for a connection that existed before B1.
    pub config_version: i64,
    /// The last version handed to a draft; the next draft write is one more.
    pub version_seq: i64,
    pub approved_at: Option<DateTime<Utc>>,
    pub approved_by: Option<Uuid>,
}

/// Result of `archive_organization`.
#[derive(Debug, PartialEq, Eq)]
pub enum ArchiveOutcome {
    /// This call archived it.
    Archived,
    /// It was archived already; nothing changed.
    AlreadyArchived,
    NotFound,
    /// A child organization is not archived yet.
    HasLiveChildren,
}

/// Result of `restore_organization`.
#[derive(Debug, PartialEq, Eq)]
pub enum RestoreOutcome {
    /// This call restored it.
    Restored,
    /// It was active already; nothing changed.
    AlreadyActive,
    NotFound,
    /// Its status is neither archived nor active (suspended): not a restore.
    NotArchived,
    /// Its parent organization is archived; restore the parent first.
    ParentArchived,
}

/// Who archived an organization and when (`organizations.archived_at`, `archived_by`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveInfo {
    pub archived_at: Option<DateTime<Utc>>,
    pub archived_by: Option<Uuid>,
}

/// Which organizations a platform list shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OrganizationListing {
    /// Everything that is not archived.
    #[default]
    Live,
    Archived,
    All,
}

/// Result of `rotate_invitation`.
#[derive(Debug)]
pub enum RotateOutcome {
    /// The invitation has a new token and expiry; the plaintext token is in the result.
    Rotated(Box<CreatedInvitation>),
    /// No such invitation in this organization, or it is accepted or revoked.
    Closed,
    /// It was sent again less than the minimum interval ago.
    TooSoon,
    /// Reviving an expired invitation would duplicate a pending one for the same invitee.
    AlreadyPending,
}

/// Order of the platform organization list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OrganizationSort {
    #[default]
    Newest,
    Oldest,
    Name,
    Members,
}

/// Filters of the platform organization list.
#[derive(Debug, Clone, Copy, Default)]
pub struct OrganizationSearch<'a> {
    /// Case-insensitive substring of the name or slug.
    pub q: Option<&'a str>,
    pub kind: Option<OrganizationKind>,
    pub sort: OrganizationSort,
    /// Archived organizations are left out unless asked for.
    pub listing: OrganizationListing,
}

/// Organizations and everything under them. Secret-looking keys inside `sso_config`
/// (`lullaby_common::crypto::SSO_SECRET_KEYS`, e.g. `client_secret`) are encrypted with the
/// store's [`SecretBox`] whenever the document is written, and decrypted when an organization
/// is read; callers only see plaintext.
/// The SQL behind every statement that turns a member's roles into scope names: one row
/// `(organization_id, user_id, scope)` per scope a member holds in an organization through a
/// template role or a custom role, with the status and ancestor rules left to
/// the caller. One definition, so `user_tenants` (the token's `tenants[].scopes`),
/// `effective_scopes` (`active_org.permissions`, `require_manage`) and `direct_scopes`
/// (`require_credential_admin`) cannot disagree about what a custom role grants. Used as a
/// subquery: `FROM (<this>) ms`.
pub(crate) fn member_role_scopes_sql() -> &'static str {
    "SELECT mr.organization_id, mr.user_id, s.name AS scope \
       FROM organization_member_roles mr \
       JOIN organization_role_scopes rs ON rs.org_role_id = mr.role_id \
       JOIN organization_scopes s ON s.id = rs.scope_id \
     UNION \
     SELECT h.organization_id, h.user_id, s.name AS scope \
       FROM organization_member_custom_roles h \
       JOIN organization_custom_role_scopes crs ON crs.custom_role_id = h.custom_role_id \
       JOIN organization_scopes s ON s.id = crs.scope_id"
}

/// The SQL condition behind [`OrganizationStore::is_privileged_account`], for the account in
/// `user` (a bind parameter or a column). One definition, so the link classes of a key change
/// and the e-mail-code refusal agree on who is privileged. A custom role that holds an
/// administrative scope ([`crate::org_custom_roles::ADMIN_SCOPE_NAMES`]) counts like the `admin`
/// seat: its holder has no `admin` role name, and would otherwise escape every restriction that
/// is decided by role names.
pub(crate) fn privileged_account_sql(user: &str) -> String {
    let admin_scopes = crate::org_custom_roles::ADMIN_SCOPE_NAMES
        .iter()
        .map(|s| format!("'{s}'"))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "(EXISTS (SELECT 1 FROM organizations WHERE owner_id = {user}) \
          OR EXISTS (SELECT 1 FROM organization_members \
                      WHERE user_id = {user} AND role IN ('owner', 'admin')) \
          OR EXISTS (SELECT 1 FROM organization_member_roles mr \
                       JOIN roles r ON r.id = mr.role_id \
                      WHERE mr.user_id = {user} AND r.name IN ('owner', 'admin')) \
          OR EXISTS (SELECT 1 FROM organization_member_custom_roles h \
                       JOIN organization_custom_role_scopes crs ON crs.custom_role_id = h.custom_role_id \
                       JOIN organization_scopes s ON s.id = crs.scope_id \
                      WHERE h.user_id = {user} AND s.name IN ({admin_scopes})) \
          OR EXISTS (SELECT 1 FROM user_global_roles WHERE user_id = {user}) \
          OR EXISTS (SELECT 1 FROM users WHERE id = {user} AND role <> 'user'))"
    )
}

pub struct OrganizationStore {
    pool: PgPool,
    secrets: Arc<SecretBox>,
}

impl OrganizationStore {
    pub fn new(pool: PgPool, secrets: Arc<SecretBox>) -> Self {
        Self { pool, secrets }
    }

    fn org(&self, row: OrgRow) -> Result<Organization> {
        row.into_organization(&self.secrets)
    }

    fn orgs(&self, rows: Vec<OrgRow>) -> Result<Vec<Organization>> {
        rows.into_iter().map(|r| self.org(r)).collect()
    }

    // ==================== Organization CRUD ====================

    pub async fn create_organization(&self, org: &Organization) -> Result<()> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| Error::Storage(format!("Failed to create organization: {}", e)))?;
        insert_organization(&mut conn, &self.secrets, org).await
    }

    pub async fn get_organization(&self, id: Uuid) -> Result<Option<Organization>> {
        let sql = format!("SELECT {ORG_COLUMNS} FROM organizations WHERE id = $1");
        let row = sqlx::query_as::<_, OrgRow>(&sql)
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to get organization: {}", e)))?;
        row.map(|r| self.org(r)).transpose()
    }

    /// Names of the given organizations, for labelling lists. Ids that do not exist are absent.
    pub async fn names(&self, ids: &[Uuid]) -> Result<std::collections::HashMap<Uuid, String>> {
        if ids.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        let rows: Vec<(Uuid, String)> =
            sqlx::query_as("SELECT id, name FROM organizations WHERE id = ANY($1)")
                .bind(ids)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| Error::Storage(format!("Failed to read organization names: {}", e)))?;
        Ok(rows.into_iter().collect())
    }

    /// Set the per-organization MFA requirement. Returns false when the organization does not
    /// exist.
    pub async fn set_mfa_required(&self, org_id: Uuid, required: bool) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE organizations SET is_mfa_required = $2, updated_at = NOW() WHERE id = $1",
        )
        .bind(org_id)
        .bind(required)
        .execute(&self.pool)
        .await
        .map_err(|e| {
            Error::Storage(format!("Failed to set organization MFA requirement: {}", e))
        })?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn get_organization_by_slug(&self, slug: &str) -> Result<Option<Organization>> {
        let sql = format!("SELECT {ORG_COLUMNS} FROM organizations WHERE slug = $1");
        let row = sqlx::query_as::<_, OrgRow>(&sql)
            .bind(slug)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to get organization by slug: {}", e)))?;
        row.map(|r| self.org(r)).transpose()
    }

    /// When `org_id` first saved an SSO configuration, or `None` when it never has (or does not
    /// exist).
    pub async fn enterprise_started_at(
        &self,
        org_id: Uuid,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>> {
        let started: Option<Option<chrono::DateTime<chrono::Utc>>> =
            sqlx::query_scalar("SELECT enterprise_started_at FROM organizations WHERE id = $1")
                .bind(org_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| {
                    Error::Storage(format!("Failed to read the enterprise start: {}", e))
                })?;
        Ok(started.flatten())
    }

    /// When the baseline schema was created (`_sqlx_migrations.installed_on` of version 1): the
    /// moment a factor without an enrolment time counts as enrolled. `None`
    /// when the table has no such row (a database not built by the migrator).
    pub async fn schema_installed_on(&self) -> Result<Option<chrono::DateTime<chrono::Utc>>> {
        sqlx::query_scalar("SELECT installed_on FROM _sqlx_migrations WHERE version = 1")
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to read the schema install time: {}", e)))
    }

    /// Whether `user_id` is a privileged account (Terms): the `owner_id`
    /// of any organization, the holder of an Owner or Admin seat in any organization (any seat
    /// status, legacy role or template role), the holder of any global role, or an account with a
    /// console role (`users.role` other than `user`). Such an account never links by e-mail code.
    pub async fn is_privileged_account(&self, user_id: Uuid) -> Result<bool> {
        sqlx::query_scalar(&format!("SELECT {}", privileged_account_sql("$1")))
            .bind(user_id)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to check for a privileged account: {}", e)))
    }

    pub async fn get_organization_by_domain(&self, domain: &str) -> Result<Option<Organization>> {
        let sql = format!(
            "SELECT {ORG_COLUMNS_O} FROM organizations o \
                 JOIN org_domains d ON d.organization_id = o.id \
                 WHERE d.domain = $1"
        );
        let row = sqlx::query_as::<_, OrgRow>(&sql)
            .bind(domain)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to get org by domain: {}", e)))?;
        row.map(|r| self.org(r)).transpose()
    }

    pub async fn update_organization(&self, org: &Organization) -> Result<()> {
        let sso_config = seal_sso_config(&self.secrets, org)?;
        sqlx::query(
            // `enterprise_started_at` is set, once, by the statement that first saves an SSO
            // configuration: the anchoring rules measure against it.
            "UPDATE organizations SET name=$2, slug=$3, domains=$4, sso_config=$5, \
                 settings=$6, updated_at=$7, owner_id=$8, \
                 enterprise_started_at = COALESCE(enterprise_started_at, \
                     CASE WHEN $5::jsonb IS NOT NULL AND $5::jsonb <> 'null'::jsonb \
                          THEN NOW() END) \
             WHERE id=$1",
        )
        .bind(org.id)
        .bind(&org.name)
        .bind(&org.slug)
        .bind(serde_json::to_value(&org.domains).unwrap_or_default())
        .bind(sso_config)
        .bind(serde_json::to_value(&org.settings).unwrap_or_default())
        .bind(org.updated_at)
        .bind(org.owner_id)
        .execute(&self.pool)
        .await
        .map_err(|e| {
            if is_unique_violation(&e) {
                Error::Validation("Slug already taken".to_string())
            } else {
                Error::Storage(format!("Failed to update organization: {}", e))
            }
        })?;

        // Rebuild domain mappings
        sqlx::query("DELETE FROM org_domains WHERE organization_id = $1")
            .bind(org.id)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to clear org domains: {}", e)))?;

        for domain in &org.domains {
            let _ = sqlx::query(
                "INSERT INTO org_domains (domain, organization_id) VALUES ($1, $2) \
                     ON CONFLICT (domain) DO UPDATE SET organization_id = $2",
            )
            .bind(domain)
            .bind(org.id)
            .execute(&self.pool)
            .await;
        }
        Ok(())
    }

    /// Write the name, slug and settings of an organization and nothing else:
    /// `update_organization` writes the whole row, `sso_config` included, so a stale
    /// read-modify-write through it would undo an approval made in between. A new slug is
    /// refused (`SlugLocked`) in the same statement while the organization has a live SSO
    /// connection or a draft of one: the IdP holds URLs built from the slug.
    pub async fn update_profile_and_settings(
        &self,
        org_id: Uuid,
        name: &str,
        slug: &str,
        settings: &lullaby_common::OrganizationSettings,
        updated_at: DateTime<Utc>,
    ) -> Result<ProfileUpdate> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(|e| Error::Storage(format!("Failed to update organization: {}", e)))?;
        self.update_profile_and_settings_in(&mut conn, org_id, name, slug, settings, updated_at)
            .await
    }

    /// [`Self::update_profile_and_settings`] on the caller's connection or transaction: the
    /// legacy `PUT` spends a policy proof in the same transaction.
    pub async fn update_profile_and_settings_in(
        &self,
        conn: &mut PgConnection,
        org_id: Uuid,
        name: &str,
        slug: &str,
        settings: &lullaby_common::OrganizationSettings,
        updated_at: DateTime<Utc>,
    ) -> Result<ProfileUpdate> {
        let done = sqlx::query(
            "UPDATE organizations SET name = $2, slug = $3, settings = $4, updated_at = $5 \
             WHERE id = $1 AND (slug = $3 OR ( \
                   (sso_config IS NULL OR sso_config = 'null'::jsonb) \
               AND NOT EXISTS (SELECT 1 FROM sso_config_drafts d \
                                WHERE d.organization_id = organizations.id)))",
        )
        .bind(org_id)
        .bind(name)
        .bind(slug)
        .bind(serde_json::to_value(settings).unwrap_or_default())
        .bind(updated_at)
        .execute(&mut *conn)
        .await
        .map_err(|e| {
            if is_unique_violation(&e) {
                Error::Validation("Slug already taken".to_string())
            } else {
                Error::Storage(format!("Failed to update organization: {}", e))
            }
        })?;
        if done.rows_affected() > 0 {
            return Ok(ProfileUpdate::Updated);
        }
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM organizations WHERE id = $1)")
                .bind(org_id)
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| Error::Storage(format!("Failed to update organization: {}", e)))?;
        Ok(if exists {
            ProfileUpdate::SlugLocked
        } else {
            ProfileUpdate::NotFound
        })
    }

    /// The versions of the SSO connection, or `None` for an unknown organization.
    pub async fn sso_versions(&self, org_id: Uuid) -> Result<Option<SsoVersions>> {
        sqlx::query_as(
            "SELECT sso_config_version AS config_version, sso_version_seq AS version_seq, \
                    sso_approved_at AS approved_at, sso_approved_by AS approved_by \
             FROM organizations WHERE id = $1",
        )
        .bind(org_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to read the SSO versions: {}", e)))
    }

    /// Make `draft` the live connection, in the caller's transaction: set `sso_config` (its
    /// secrets re-sealed under the live associated data), `sso_config_version` to the draft's
    /// version and the approval, and delete the draft. `Ok(false)` when the draft is no longer
    /// the one in the table (a newer write, a discard) or the live version moved since the draft
    /// was started: the caller drops the transaction and answers `409 draft_changed`.
    pub async fn publish_draft_in(
        &self,
        conn: &mut PgConnection,
        draft: &SsoDraft,
        approved_by: Uuid,
    ) -> Result<bool> {
        let ctx =
            |e: sqlx::Error| Error::Storage(format!("Failed to publish the SSO draft: {}", e));
        let sealed = seal_config(
            &self.secrets,
            &draft.config,
            &aad_sso_config(draft.organization_id),
        )?
        .ok_or_else(|| Error::Storage("An SSO draft cannot be published".to_string()))?;
        let done = sqlx::query(
            "UPDATE organizations SET sso_config = $2, sso_config_version = $3, \
                    sso_approved_at = NOW(), sso_approved_by = $4, updated_at = NOW() \
             WHERE id = $1 AND sso_config_version = $5",
        )
        .bind(draft.organization_id)
        .bind(sealed)
        .bind(draft.version)
        .bind(approved_by)
        .bind(draft.base_version)
        .execute(&mut *conn)
        .await
        .map_err(ctx)?;
        if done.rows_affected() == 0 {
            return Ok(false);
        }
        let gone = sqlx::query(
            "DELETE FROM sso_config_drafts WHERE organization_id = $1 AND version = $2",
        )
        .bind(draft.organization_id)
        .bind(draft.version)
        .execute(&mut *conn)
        .await
        .map_err(ctx)?;
        Ok(gone.rows_affected() > 0)
    }

    /// Remove the live SSO connection and any draft, in the caller's transaction. The versions
    /// stay (they never repeat); links stay dormant under their IdP key. Test results are kept.
    pub async fn remove_live_in(&self, conn: &mut PgConnection, org_id: Uuid) -> Result<()> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to remove SSO: {}", e));
        sqlx::query("UPDATE organizations SET sso_config = NULL, updated_at = NOW() WHERE id = $1")
            .bind(org_id)
            .execute(&mut *conn)
            .await
            .map_err(ctx)?;
        sqlx::query("DELETE FROM sso_config_drafts WHERE organization_id = $1")
            .bind(org_id)
            .execute(&mut *conn)
            .await
            .map_err(ctx)?;
        // An open key change can no longer be carried over.
        crate::sso_key_changes::close_open_in(conn, org_id, "removed").await?;
        Ok(())
    }

    /// Hard-delete an organization and, by cascade, its members, roles, invitations, domains
    /// and SSO configuration. No request handler calls this: the API archives
    /// (`archive_organization`) because the apps an organization signs in to may keep records
    /// that point at it.
    /// It remains for test cleanup and for an operator's deliberate purge.
    pub async fn delete_organization(&self, id: Uuid) -> Result<()> {
        // Cascading deletes handle org_domains, members, domain_verifications
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to delete organization: {}", e)))?;
        Ok(())
    }

    /// Archive an organization: `status = 'archived'`, with when and by whom. Nothing is
    /// deleted: members, roles, invitations, domains and SSO stay as they are, and the
    /// existing trigger removes the OpenFGA seats (an archived organization holds none). The
    /// organization row is locked, so a child created or restored at the same moment either
    /// lands first (and blocks this) or waits (`create_child` and `restore_organization` take
    /// the parent `FOR SHARE`). Archiving an archived organization changes nothing.
    pub async fn archive_organization(&self, id: Uuid, by: Uuid) -> Result<ArchiveOutcome> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to archive organization: {}", e));
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        let status: Option<(String,)> =
            sqlx::query_as("SELECT status FROM organizations WHERE id = $1 FOR UPDATE")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(ctx)?;
        let Some((status,)) = status else {
            return Ok(ArchiveOutcome::NotFound);
        };
        if OrganizationStatus::from_db(&status) == OrganizationStatus::Archived {
            return Ok(ArchiveOutcome::AlreadyArchived);
        }
        let live_child: (bool,) = sqlx::query_as(
            "SELECT EXISTS (SELECT 1 FROM organizations WHERE parent_id = $1 AND status <> 'archived')",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(ctx)?;
        if live_child.0 {
            return Ok(ArchiveOutcome::HasLiveChildren);
        }
        sqlx::query(
            "UPDATE organizations SET status = 'archived', archived_at = NOW(), \
                 archived_by = $2, updated_at = NOW() WHERE id = $1",
        )
        .bind(id)
        .bind(by)
        .execute(&mut *tx)
        .await
        .map_err(ctx)?;
        // An archived organization keeps no standing credential: its API keys are revoked and
        // its machine apps disabled with their credentials, in this transaction. Restoring the
        // organization does not bring them back.
        crate::org_api_keys::revoke_all_for_org_in(&mut tx, id, by).await?;
        crate::machine_apps::disable_all_for_org_in(&mut tx, id).await?;
        tx.commit().await.map_err(ctx)?;
        Ok(ArchiveOutcome::Archived)
    }

    /// Restore an archived organization to `active`. Members and roles were never touched, so
    /// they are back as they were; the trigger marks every seat dirty and the sync writes the
    /// tuples again. Refused while the parent organization is archived.
    pub async fn restore_organization(&self, id: Uuid) -> Result<RestoreOutcome> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to restore organization: {}", e));
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        let row: Option<(String, Option<Uuid>)> =
            sqlx::query_as("SELECT status, parent_id FROM organizations WHERE id = $1 FOR UPDATE")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(ctx)?;
        let Some((status, parent_id)) = row else {
            return Ok(RestoreOutcome::NotFound);
        };
        match OrganizationStatus::from_db(&status) {
            OrganizationStatus::Active => return Ok(RestoreOutcome::AlreadyActive),
            OrganizationStatus::Suspended => return Ok(RestoreOutcome::NotArchived),
            OrganizationStatus::Archived => {}
        }
        if let Some(parent_id) = parent_id {
            let parent: Option<(String,)> =
                sqlx::query_as("SELECT status FROM organizations WHERE id = $1 FOR SHARE")
                    .bind(parent_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(ctx)?;
            if parent
                .is_some_and(|(s,)| OrganizationStatus::from_db(&s) == OrganizationStatus::Archived)
            {
                return Ok(RestoreOutcome::ParentArchived);
            }
        }
        sqlx::query(
            "UPDATE organizations SET status = 'active', archived_at = NULL, archived_by = NULL, \
                 updated_at = NOW() WHERE id = $1",
        )
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(ctx)?;
        tx.commit().await.map_err(ctx)?;
        Ok(RestoreOutcome::Restored)
    }

    /// When and by whom the organization was archived; `None` when it does not exist.
    pub async fn archive_info(&self, id: Uuid) -> Result<Option<ArchiveInfo>> {
        let row: Option<(Option<DateTime<Utc>>, Option<Uuid>)> =
            sqlx::query_as("SELECT archived_at, archived_by FROM organizations WHERE id = $1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| Error::Storage(format!("Failed to read archive info: {}", e)))?;
        Ok(row.map(|(archived_at, archived_by)| ArchiveInfo {
            archived_at,
            archived_by,
        }))
    }

    pub async fn list_organizations(&self) -> Result<Vec<Organization>> {
        let sql = format!("SELECT {ORG_COLUMNS} FROM organizations ORDER BY created_at");
        let rows = sqlx::query_as::<_, OrgRow>(&sql)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to list organizations: {}", e)))?;
        self.orgs(rows)
    }

    /// One page of every organization (platform admin view), newest first, with its active
    /// member count, whether SSO is configured, and its verified domains; and the number of
    /// matches in total. `q` matches name or slug as a case-insensitive substring.
    pub async fn list_organization_summaries(
        &self,
        q: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<(Vec<OrganizationSummary>, usize)> {
        let search = OrganizationSearch {
            q,
            ..Default::default()
        };
        self.search_organizations(&search, limit, offset).await
    }

    /// `list_organization_summaries` with a kind filter and a sort order.
    pub async fn search_organizations(
        &self,
        search: &OrganizationSearch<'_>,
        limit: usize,
        offset: usize,
    ) -> Result<(Vec<OrganizationSummary>, usize)> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to list organizations: {}", e));
        let pattern = search.q.map(str::trim).filter(|q| !q.is_empty()).map(|q| {
            let escaped = q
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            format!("%{escaped}%")
        });
        let kind = search.kind.map(OrganizationKind::as_str);
        // 0 = not archived, 1 = archived only, 2 = all.
        let listing: i32 = match search.listing {
            OrganizationListing::Live => 0,
            OrganizationListing::Archived => 1,
            OrganizationListing::All => 2,
        };
        // Fixed fragments only: the sort order is never built from input.
        let order = match search.sort {
            OrganizationSort::Newest => "o.created_at DESC, o.id",
            OrganizationSort::Oldest => "o.created_at ASC, o.id",
            OrganizationSort::Name => "LOWER(o.name) ASC, o.id",
            OrganizationSort::Members => "member_count DESC, o.created_at DESC, o.id",
        };
        let total: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM organizations o \
             WHERE ($1::text IS NULL OR o.name ILIKE $1 ESCAPE '\\' OR o.slug ILIKE $1 ESCAPE '\\') \
             AND ($2::text IS NULL OR o.kind = $2) \
             AND ($3 = 2 OR (o.status = 'archived') = ($3 = 1))",
        )
        .bind(&pattern)
        .bind(kind)
        .bind(listing)
        .fetch_one(&self.pool)
        .await
        .map_err(ctx)?;
        let sql = format!(
            "SELECT o.id, o.name, o.slug, o.kind, o.created_at, o.status, o.archived_at, \
                 (o.sso_config IS NOT NULL AND o.sso_config <> 'null'::jsonb) AS has_sso, \
                 (SELECT COUNT(*) FROM organization_members m \
                     WHERE m.organization_id = o.id AND m.status = 'active') AS member_count, \
                 COALESCE((SELECT array_agg(d.domain ORDER BY d.domain) \
                     FROM domain_verifications d \
                     WHERE d.organization_id = o.id AND d.verified), ARRAY[]::TEXT[]) AS domains \
             FROM organizations o \
             WHERE ($1::text IS NULL OR o.name ILIKE $1 ESCAPE '\\' OR o.slug ILIKE $1 ESCAPE '\\') \
             AND ($2::text IS NULL OR o.kind = $2) \
             AND ($5 = 2 OR (o.status = 'archived') = ($5 = 1)) \
             ORDER BY {order} LIMIT $3 OFFSET $4"
        );
        let rows = sqlx::query_as::<_, OrganizationSummaryRow>(&sql)
            .bind(&pattern)
            .bind(kind)
            .bind(limit as i64)
            .bind(offset as i64)
            .bind(listing)
            .fetch_all(&self.pool)
            .await
            .map_err(ctx)?;
        let summaries = rows
            .into_iter()
            .map(|r| OrganizationSummary {
                id: r.id,
                name: r.name,
                slug: r.slug,
                kind: OrganizationKind::parse(&r.kind).unwrap_or_default(),
                member_count: r.member_count.max(0) as usize,
                has_sso: r.has_sso,
                domains: r.domains,
                created_at: r.created_at,
                status: OrganizationStatus::from_db(&r.status),
                archived_at: r.archived_at,
            })
            .collect();
        Ok((summaries, total.0.max(0) as usize))
    }

    /// True when another organization has this one as its parent. `parent_id` is
    /// `ON DELETE RESTRICT`, so such an organization cannot be deleted.
    pub async fn has_children(&self, org_id: Uuid) -> Result<bool> {
        let row: (bool,) =
            sqlx::query_as("SELECT EXISTS (SELECT 1 FROM organizations WHERE parent_id = $1)")
                .bind(org_id)
                .fetch_one(&self.pool)
                .await
                .map_err(|e| Error::Storage(format!("Failed to check children: {}", e)))?;
        Ok(row.0)
    }

    /// Replace the public (`custom_data`) and/or private metadata of an organization. `None`
    /// leaves that object as it is. False when the organization does not exist.
    pub async fn set_metadata(
        &self,
        org_id: Uuid,
        public: Option<&serde_json::Value>,
        private: Option<&serde_json::Value>,
    ) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE organizations SET custom_data = COALESCE($2, custom_data), \
                 private_metadata = COALESCE($3, private_metadata), updated_at = NOW() \
                 WHERE id = $1",
        )
        .bind(org_id)
        .bind(public)
        .bind(private)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to set organization metadata: {}", e)))?;
        Ok(result.rows_affected() > 0)
    }

    /// Only the public metadata object (`custom_data`), for JWT templates. The
    /// query selects that one column and never `private_metadata`, so no caller of this can leak
    /// it into a token (as `UserAdminStore::public_metadata` does for users). `None` when the
    /// organization does not exist.
    pub async fn public_metadata(&self, org_id: Uuid) -> Result<Option<serde_json::Value>> {
        let row: Option<(serde_json::Value,)> =
            sqlx::query_as("SELECT custom_data FROM organizations WHERE id = $1")
                .bind(org_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| {
                    Error::Storage(format!(
                        "Failed to read organization public metadata: {}",
                        e
                    ))
                })?;
        Ok(row.map(|r| r.0))
    }

    /// The private metadata object. Never part of `Organization`: only the platform admin
    /// handlers read it.
    pub async fn private_metadata(&self, org_id: Uuid) -> Result<Option<serde_json::Value>> {
        let row: Option<(serde_json::Value,)> =
            sqlx::query_as("SELECT private_metadata FROM organizations WHERE id = $1")
                .bind(org_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| {
                    Error::Storage(format!("Failed to read organization metadata: {}", e))
                })?;
        Ok(row.map(|r| r.0))
    }

    /// Move ownership from `from` to `to`, one transaction with the organization row locked.
    /// `to` gets the owner role and `organizations.owner_id`; `from` keeps a membership with
    /// the admin role where the organization's template has one.
    pub async fn transfer_ownership(
        &self,
        org_id: Uuid,
        from: Uuid,
        to: Uuid,
    ) -> Result<TransferOutcome> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to transfer ownership: {}", e));
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        let owner: Option<(Uuid,)> =
            sqlx::query_as("SELECT owner_id FROM organizations WHERE id = $1 FOR UPDATE")
                .bind(org_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(ctx)?;
        let Some((owner_id,)) = owner else {
            return Ok(TransferOutcome::NotFound);
        };
        if owner_id != from {
            return Ok(TransferOutcome::NotOwner);
        }
        let target: Option<(String,)> = sqlx::query_as(
            "SELECT status FROM organization_members \
                 WHERE organization_id = $1 AND user_id = $2 FOR UPDATE",
        )
        .bind(org_id)
        .bind(to)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ctx)?;
        let active = target.is_some_and(|(s,)| MemberStatus::from_db(&s) == MemberStatus::Active);
        if !active {
            return Ok(TransferOutcome::TargetNotActiveMember);
        }
        sqlx::query("UPDATE organizations SET owner_id = $2, updated_at = NOW() WHERE id = $1")
            .bind(org_id)
            .bind(to)
            .execute(&mut *tx)
            .await
            .map_err(ctx)?;
        mirror_legacy_role(&mut tx, org_id, to, MemberRole::Owner).await?;
        mirror_legacy_role(&mut tx, org_id, from, MemberRole::Admin).await?;
        sync_legacy_member_columns(&mut tx, org_id, to).await?;
        sync_legacy_member_columns(&mut tx, org_id, from).await?;
        // The former owner is no longer exempt from the directory: the SCIM triggers
        // (`owner_id` changed, `owner` row dropped) queue them for the worker in this transaction.
        tx.commit().await.map_err(ctx)?;
        Ok(TransferOutcome::Transferred)
    }

    /// Remove a membership unless the user owns the organization, in one statement: a
    /// transfer that lands between a check and the delete cannot leave an orphaned owner.
    pub async fn remove_member_unless_owner(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<RemoveOutcome> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to remove member: {}", e));
        let removed = sqlx::query(
            "DELETE FROM organization_members om \
                 WHERE om.organization_id = $1 AND om.user_id = $2 \
                 AND NOT EXISTS (SELECT 1 FROM organizations o \
                     WHERE o.id = om.organization_id AND o.owner_id = om.user_id)",
        )
        .bind(org_id)
        .bind(user_id)
        .execute(&self.pool)
        .await
        .map_err(ctx)?;
        if removed.rows_affected() > 0 {
            return Ok(RemoveOutcome::Removed);
        }
        let is_member: (bool,) = sqlx::query_as(
            "SELECT EXISTS (SELECT 1 FROM organization_members \
                 WHERE organization_id = $1 AND user_id = $2)",
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(ctx)?;
        Ok(if is_member.0 {
            RemoveOutcome::IsOwner
        } else {
            RemoveOutcome::NotMember
        })
    }

    // ==================== Organization Members ====================

    pub async fn add_member(&self, member: &OrganizationMember) -> Result<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| Error::Storage(format!("Failed to add member: {}", e)))?;
        self.add_member_in(&mut tx, member).await?;
        tx.commit()
            .await
            .map_err(|e| Error::Storage(format!("Failed to add member: {}", e)))?;
        Ok(())
    }

    /// [`Self::add_member`] on the caller's transaction (`&mut tx`): the seat and its legacy
    /// role mirror are written there, and commit with it.
    pub async fn add_member_in(
        &self,
        conn: &mut PgConnection,
        member: &OrganizationMember,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO organization_members (id, organization_id, user_id, role, \
                 sso_identity, joined_at, last_sso_login, status, invited_by) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
        )
        .bind(member.id)
        .bind(member.organization_id)
        .bind(member.user_id)
        .bind(role_to_str(member.role))
        .bind(
            member
                .sso_identity
                .as_ref()
                .and_then(|s| serde_json::to_value(s).ok()),
        )
        .bind(member.joined_at)
        .bind(member.last_sso_login)
        .bind(member.status.as_str())
        .bind(member.invited_by)
        .execute(&mut *conn)
        .await
        .map_err(|e| Error::Storage(format!("Failed to add member: {}", e)))?;
        mirror_legacy_role(conn, member.organization_id, member.user_id, member.role).await
    }

    pub async fn get_member(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<Option<OrganizationMember>> {
        let sql = format!("{MEMBER_SELECT} WHERE om.organization_id = $1 AND om.user_id = $2");
        let row = sqlx::query_as::<_, MemberRow>(&sql)
            .bind(org_id)
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to get member: {}", e)))?;
        Ok(row.map(|r| r.into()))
    }

    /// The member of `org_id` whose linked SSO identity of `provider` ("saml" or "oidc") has
    /// this `external_id`: a user who already signed in through the organization's IdP.
    pub async fn get_member_by_sso_external_id(
        &self,
        org_id: Uuid,
        provider: &str,
        external_id: &str,
    ) -> Result<Option<OrganizationMember>> {
        let sql = format!(
            "{MEMBER_SELECT} WHERE om.organization_id = $1 \
                 AND om.sso_identity->>'provider_type' = $2 \
                 AND om.sso_identity->>'external_id' = $3"
        );
        let row = sqlx::query_as::<_, MemberRow>(&sql)
            .bind(org_id)
            .bind(provider)
            .bind(external_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to get member by SSO identity: {}", e)))?;
        Ok(row.map(|r| r.into()))
    }

    pub async fn update_member(&self, member: &OrganizationMember) -> Result<()> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| Error::Storage(format!("Failed to update member: {}", e)))?;
        self.update_member_in(&mut tx, member).await?;
        tx.commit()
            .await
            .map_err(|e| Error::Storage(format!("Failed to update member: {}", e)))?;
        Ok(())
    }

    /// [`Self::update_member`] on the caller's transaction (`&mut tx`).
    ///
    /// The `owner` and `admin` role rows are rewritten only when the stored legacy `role` text
    /// changes (a console promotion or demotion). An SSO sign-in writes the seat back unchanged;
    /// rewriting the rows then would turn a directory-granted admin into a manual one and queue
    /// a seat change at every sign-in.
    pub async fn update_member_in(
        &self,
        conn: &mut PgConnection,
        member: &OrganizationMember,
    ) -> Result<()> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to update member: {}", e));
        let previous: Option<(String,)> = sqlx::query_as(
            "SELECT role FROM organization_members \
              WHERE organization_id = $1 AND user_id = $2 FOR UPDATE",
        )
        .bind(member.organization_id)
        .bind(member.user_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(ctx)?;
        sqlx::query(
            "UPDATE organization_members SET role=$3, sso_identity=$4, last_sso_login=$5 \
                 WHERE organization_id=$1 AND user_id=$2",
        )
        .bind(member.organization_id)
        .bind(member.user_id)
        .bind(role_to_str(member.role))
        .bind(
            member
                .sso_identity
                .as_ref()
                .and_then(|s| serde_json::to_value(s).ok()),
        )
        .bind(member.last_sso_login)
        .execute(&mut *conn)
        .await
        .map_err(ctx)?;
        match previous {
            Some((role,)) if role != role_to_str(member.role) => {
                mirror_legacy_role(conn, member.organization_id, member.user_id, member.role).await
            }
            _ => Ok(()),
        }
    }

    pub async fn remove_member(&self, org_id: Uuid, user_id: Uuid) -> Result<()> {
        // organization_member_roles rows go with the membership (ON DELETE CASCADE).
        sqlx::query("DELETE FROM organization_members WHERE organization_id = $1 AND user_id = $2")
            .bind(org_id)
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to remove member: {}", e)))?;
        Ok(())
    }

    pub async fn list_organization_members(&self, org_id: Uuid) -> Result<Vec<OrganizationMember>> {
        let sql = format!("{MEMBER_SELECT} WHERE om.organization_id = $1 ORDER BY om.joined_at");
        let rows = sqlx::query_as::<_, MemberRow>(&sql)
            .bind(org_id)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to list members: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.into()).collect())
    }

    /// Name, email and phone of every member of `org_id`, one query (join on `users`).
    pub async fn list_member_contacts(&self, org_id: Uuid) -> Result<Vec<MemberContact>> {
        sqlx::query_as::<_, MemberContact>(
            "SELECT om.user_id, u.name, u.email, u.phone \
             FROM organization_members om JOIN users u ON u.id = om.user_id \
             WHERE om.organization_id = $1",
        )
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to list member contacts: {}", e)))
    }

    /// The organizations the user belongs to, in any member status. Archived organizations are
    /// left out: an archived organization is not a membership.
    pub async fn get_user_organizations(&self, user_id: Uuid) -> Result<Vec<Uuid>> {
        let rows: Vec<(Uuid,)> = sqlx::query_as(
            "SELECT om.organization_id FROM organization_members om \
                 JOIN organizations o ON o.id = om.organization_id \
                 WHERE om.user_id = $1 AND o.status <> 'archived'",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get user orgs: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.0).collect())
    }

    // ==================== Domain Verification ====================

    pub async fn create_domain_verification(&self, v: &DomainVerification) -> Result<()> {
        self.create_domain_verification_via(v, None).await
    }

    /// As [`Self::create_domain_verification`], remembering the setup link that added the row
    /// (`None` for an owner, an admin or a seed). Only that link may delete the row, and only
    /// while it is unverified ([`Self::delete_unverified_domain_in`]).
    pub async fn create_domain_verification_via(
        &self,
        v: &DomainVerification,
        via_link: Option<Uuid>,
    ) -> Result<()> {
        sqlx::query(
            // A row inserted already verified is approved and enforced (seeds and tests; the API
            // inserts unverified rows and `mark_domain_verified` approves them).
            "INSERT INTO domain_verifications (id, organization_id, domain, \
                 verification_method, verification_token, verified, verified_at, created_at, \
                 approved_at, enforced, added_via_link) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8, \
                         CASE WHEN $6 THEN COALESCE($7, NOW()) END, $6, $9)",
        )
        .bind(v.id)
        .bind(v.organization_id)
        .bind(&v.domain)
        .bind(verification_method_to_str(&v.verification_method))
        .bind(&v.verification_token)
        .bind(v.verified)
        .bind(v.verified_at)
        .bind(v.created_at)
        .bind(via_link)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to create domain verification: {}", e)))?;
        Ok(())
    }

    /// The setup link that added each domain row of the organization that one added, by row id.
    pub async fn domain_links(
        &self,
        org_id: Uuid,
    ) -> Result<std::collections::HashMap<Uuid, Uuid>> {
        let rows: Vec<(Uuid, Uuid)> = sqlx::query_as(
            "SELECT id, added_via_link FROM domain_verifications \
              WHERE organization_id = $1 AND added_via_link IS NOT NULL",
        )
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to read domain links: {}", e)))?;
        Ok(rows.into_iter().collect())
    }

    /// As [`Self::create_domain_verification_via`] for a setup link, within the link's lifetime
    /// allowance: the link's `domains_added` is raised by one, only while it is below `cap`, in
    /// the same transaction as the insert (the row lock on the link serialises parallel adds, and
    /// a deleted domain does not give the allowance back). `false`: the allowance is used up and
    /// nothing was inserted. A failed insert (a duplicate) rolls the count back with it.
    pub async fn create_domain_verification_for_link(
        &self,
        v: &DomainVerification,
        link_id: Uuid,
        cap: i32,
    ) -> Result<bool> {
        let ctx =
            |e: sqlx::Error| Error::Storage(format!("Failed to add the link's domain: {}", e));
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        let counted: Option<i32> = sqlx::query_scalar(
            "UPDATE setup_links SET domains_added = domains_added + 1 \
              WHERE id = $1 AND domains_added < $2 RETURNING domains_added",
        )
        .bind(link_id)
        .bind(cap)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ctx)?;
        if counted.is_none() {
            return Ok(false);
        }
        sqlx::query(
            "INSERT INTO domain_verifications (id, organization_id, domain, \
                 verification_method, verification_token, verified, verified_at, created_at, \
                 added_via_link) \
                 VALUES ($1,$2,$3,$4,$5,false,NULL,$6,$7)",
        )
        .bind(v.id)
        .bind(v.organization_id)
        .bind(&v.domain)
        .bind(verification_method_to_str(&v.verification_method))
        .bind(&v.verification_token)
        .bind(v.created_at)
        .bind(link_id)
        .execute(&mut *tx)
        .await
        .map_err(ctx)?;
        tx.commit().await.map_err(ctx)?;
        Ok(true)
    }

    /// How many domain rows `link_id` added (a link may add ten).
    pub async fn count_domains_added_via_link(&self, link_id: Uuid) -> Result<i64> {
        sqlx::query_scalar("SELECT COUNT(*) FROM domain_verifications WHERE added_via_link = $1")
            .bind(link_id)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to count the link's domains: {}", e)))
    }

    /// Delete a domain row, and the organization's auto-join entry for it, but only a row that
    /// `link_id` added and that is still unverified. `None` when the row is not such a row.
    pub async fn delete_unverified_domain_in(
        &self,
        conn: &mut PgConnection,
        org_id: Uuid,
        domain_id: Uuid,
        link_id: Uuid,
    ) -> Result<Option<String>> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to remove the domain: {}", e));
        let gone: Option<String> = sqlx::query_scalar(
            "DELETE FROM domain_verifications \
              WHERE id = $1 AND organization_id = $2 AND added_via_link = $3 AND NOT verified \
          RETURNING lower(domain)",
        )
        .bind(domain_id)
        .bind(org_id)
        .bind(link_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(ctx)?;
        if let Some(domain) = &gone {
            sqlx::query(
                "DELETE FROM organization_jit_domains \
                  WHERE organization_id = $1 AND email_domain = $2",
            )
            .bind(org_id)
            .bind(domain)
            .execute(&mut *conn)
            .await
            .map_err(ctx)?;
        }
        Ok(gone)
    }

    pub async fn get_domain_verification(&self, id: Uuid) -> Result<Option<DomainVerification>> {
        let row = sqlx::query_as::<_, DomainVerifyRow>(
            "SELECT * FROM domain_verifications WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get domain verification: {}", e)))?;
        Ok(row.map(|r| r.into()))
    }

    pub async fn get_domain_verification_by_domain(
        &self,
        org_id: Uuid,
        domain: &str,
    ) -> Result<Option<DomainVerification>> {
        let row = sqlx::query_as::<_, DomainVerifyRow>(
            "SELECT * FROM domain_verifications WHERE organization_id = $1 AND domain = $2",
        )
        .bind(org_id)
        .bind(domain)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get domain verification: {}", e)))?;
        Ok(row.map(|r| r.into()))
    }

    pub async fn update_domain_verification(&self, v: &DomainVerification) -> Result<()> {
        sqlx::query(
            "UPDATE domain_verifications SET verification_method=$2, verification_token=$3, \
                 verified=$4, verified_at=$5 WHERE id=$1",
        )
        .bind(v.id)
        .bind(verification_method_to_str(&v.verification_method))
        .bind(&v.verification_token)
        .bind(v.verified)
        .bind(v.verified_at)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to update domain verification: {}", e)))?;
        Ok(())
    }

    pub async fn list_domain_verifications(&self, org_id: Uuid) -> Result<Vec<DomainVerification>> {
        let rows = sqlx::query_as::<_, DomainVerifyRow>(
            "SELECT * FROM domain_verifications WHERE organization_id = $1 ORDER BY created_at",
        )
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to list domain verifications: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.into()).collect())
    }

    /// The organization that has verified `domain`, if any (case-insensitive).
    pub async fn verified_domain_owner(&self, domain: &str) -> Result<Option<Uuid>> {
        let row: Option<(Uuid,)> = sqlx::query_as(
            "SELECT organization_id FROM domain_verifications \
                 WHERE lower(domain) = lower($1) AND verified LIMIT 1",
        )
        .bind(domain.trim())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to look up verified domain: {}", e)))?;
        Ok(row.map(|r| r.0))
    }

    /// The organization whose SSO an address on `domain` signs in with: the one that has verified
    /// the domain **and** had it approved, and whether SSO is enforced on it. The claim
    /// check at `add_domain` keeps the broader [`Self::verified_domain_owner`].
    pub async fn approved_domain_owner(&self, domain: &str) -> Result<Option<ApprovedDomainOwner>> {
        let row: Option<(Uuid, bool)> = sqlx::query_as(
            "SELECT organization_id, enforced FROM domain_verifications \
                 WHERE lower(domain) = lower($1) AND verified AND approved_at IS NOT NULL LIMIT 1",
        )
        .bind(domain.trim())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to look up approved domain: {}", e)))?;
        Ok(row.map(|(organization_id, enforced)| ApprovedDomainOwner {
            organization_id,
            enforced,
        }))
    }

    /// The organization's verified **and approved** domains, lower case.
    pub async fn approved_domains(&self, org_id: Uuid) -> Result<Vec<String>> {
        sqlx::query_scalar(
            "SELECT lower(domain) FROM domain_verifications \
              WHERE organization_id = $1 AND verified AND approved_at IS NOT NULL \
              ORDER BY created_at",
        )
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to list approved domains: {}", e)))
    }

    /// The organization's domain rows with their approval, oldest first.
    pub async fn list_domain_rows(&self, org_id: Uuid) -> Result<Vec<DomainRow>> {
        #[derive(sqlx::FromRow)]
        struct Row {
            #[sqlx(flatten)]
            base: DomainVerifyRow,
            approved_at: Option<DateTime<Utc>>,
            approved_by: Option<Uuid>,
            enforced: bool,
        }
        let rows: Vec<Row> = sqlx::query_as(&format!(
            "SELECT {DOMAIN_COLUMNS}, approved_at, approved_by, enforced \
               FROM domain_verifications WHERE organization_id = $1 ORDER BY created_at"
        ))
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to list domain verifications: {}", e)))?;
        Ok(rows
            .into_iter()
            .map(|r| DomainRow {
                verification: r.base.into(),
                approval: DomainApproval {
                    approved_at: r.approved_at,
                    approved_by: r.approved_by,
                    enforced: r.enforced,
                },
            })
            .collect())
    }

    /// Approve a verified domain of `org_id`, on the caller's transaction (the proof is spent in
    /// the same one). Changes nothing for a row already approved.
    pub async fn approve_domain_in(
        &self,
        conn: &mut PgConnection,
        org_id: Uuid,
        domain_id: Uuid,
        approved_by: Uuid,
    ) -> Result<ApproveDomain> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to approve the domain: {}", e));
        let row: Option<(bool, bool)> = sqlx::query_as(
            "SELECT verified, approved_at IS NOT NULL FROM domain_verifications \
              WHERE id = $1 AND organization_id = $2 FOR UPDATE",
        )
        .bind(domain_id)
        .bind(org_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(ctx)?;
        Ok(match row {
            None => ApproveDomain::NotFound,
            Some((false, _)) => ApproveDomain::NotVerified,
            Some((true, true)) => ApproveDomain::AlreadyApproved,
            Some((true, false)) => {
                sqlx::query(
                    "UPDATE domain_verifications SET approved_at = NOW(), approved_by = $2 \
                      WHERE id = $1",
                )
                .bind(domain_id)
                .bind(approved_by)
                .execute(&mut *conn)
                .await
                .map_err(ctx)?;
                ApproveDomain::Approved
            }
        })
    }

    /// Lock the organization's row on the caller's transaction and read what the policy route
    /// changes: its settings and MFA requirement. `None` when there is no such row.
    pub async fn lock_policy_in(
        &self,
        conn: &mut PgConnection,
        org_id: Uuid,
    ) -> Result<Option<(lullaby_common::OrganizationSettings, bool)>> {
        let row: Option<(serde_json::Value, bool)> = sqlx::query_as(
            "SELECT settings, is_mfa_required FROM organizations WHERE id = $1 FOR UPDATE",
        )
        .bind(org_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| Error::Storage(format!("Failed to lock the organization policy: {}", e)))?;
        Ok(row.map(|(settings, mfa)| (serde_json::from_value(settings).unwrap_or_default(), mfa)))
    }

    /// Write the organization's sign-in policy on the caller's transaction: its settings,
    /// its MFA requirement, and which of its approved domains `enforce_sso` applies to
    /// (`enforced_domains`, lower case; every other approved domain is unenforced).
    pub async fn write_policy_in(
        &self,
        conn: &mut PgConnection,
        org_id: Uuid,
        settings: &lullaby_common::OrganizationSettings,
        mfa_required: bool,
        enforced_domains: &[String],
    ) -> Result<()> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to write the policy: {}", e));
        sqlx::query(
            "UPDATE organizations SET settings = $2, is_mfa_required = $3, updated_at = NOW() \
              WHERE id = $1",
        )
        .bind(org_id)
        .bind(serde_json::to_value(settings).unwrap_or_default())
        .bind(mfa_required)
        .execute(&mut *conn)
        .await
        .map_err(ctx)?;
        sqlx::query(
            "UPDATE domain_verifications SET enforced = (lower(domain) = ANY($2)) \
              WHERE organization_id = $1 AND verified AND approved_at IS NOT NULL",
        )
        .bind(org_id)
        .bind(enforced_domains)
        .execute(&mut *conn)
        .await
        .map_err(ctx)?;
        Ok(())
    }

    /// Active accounts with an address (the account's e-mail or a live e-mail credential) on any
    /// of `domains` (lower case): `(id, privileged, staff)`, where `privileged` is
    /// [`Self::is_privileged_account`] and `staff` is a platform role (a global role or a console
    /// role). What the enforcement dialog counts.
    pub async fn accounts_on_domains(&self, domains: &[String]) -> Result<Vec<(Uuid, bool, bool)>> {
        if domains.is_empty() {
            return Ok(Vec::new());
        }
        sqlx::query_as(&format!(
            "SELECT u.id, {privileged}, \
                    (u.role <> 'user' \
                     OR EXISTS (SELECT 1 FROM user_global_roles g WHERE g.user_id = u.id)) \
               FROM users u \
              WHERE u.status = 'active' \
                AND (lower(split_part(u.email, '@', 2)) = ANY($1) \
                  OR EXISTS (SELECT 1 FROM user_credentials c \
                              WHERE c.user_id = u.id AND c.credential_type = 'email' \
                                AND c.detached_at IS NULL \
                                AND lower(split_part(c.identifier, '@', 2)) = ANY($1)))",
            privileged = privileged_account_sql("u.id"),
        ))
        .bind(domains)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to list accounts on the domains: {}", e)))
    }

    /// Set whether `settings.enforce_sso` applies to an approved domain. Nothing in the API
    /// calls it until the policy route; seeds and tests do. `false` when no approved row has
    /// this id.
    pub async fn set_domain_enforced(&self, domain_id: Uuid, enforced: bool) -> Result<bool> {
        let done = sqlx::query(
            "UPDATE domain_verifications SET enforced = $2 \
              WHERE id = $1 AND verified AND approved_at IS NOT NULL",
        )
        .bind(domain_id)
        .bind(enforced)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to set domain enforcement: {}", e)))?;
        Ok(done.rows_affected() == 1)
    }

    /// Delete a domain row of `org_id` and the organization's auto-join entry for it, on the
    /// caller's transaction. The row as it was (with its approval), or `None` when there is no such
    /// row. Links are the caller's business (`SsoLinkStore::delete_for_domain_in`).
    pub async fn remove_domain_in(
        &self,
        conn: &mut PgConnection,
        org_id: Uuid,
        domain_id: Uuid,
    ) -> Result<Option<(String, bool)>> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to remove the domain: {}", e));
        let gone: Option<(String, bool)> = sqlx::query_as(
            "DELETE FROM domain_verifications WHERE id = $1 AND organization_id = $2 \
          RETURNING lower(domain), approved_at IS NOT NULL",
        )
        .bind(domain_id)
        .bind(org_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(ctx)?;
        if let Some((domain, _)) = &gone {
            sqlx::query(
                "DELETE FROM organization_jit_domains \
                  WHERE organization_id = $1 AND email_domain = $2",
            )
            .bind(org_id)
            .bind(domain)
            .execute(&mut *conn)
            .await
            .map_err(ctx)?;
        }
        Ok(gone)
    }

    /// Mark a domain verification row verified, in one transaction.
    ///
    /// The row is locked first (two clicks on Verify serialize), then every other verified row
    /// for the same domain is looked for; the partial unique index on verified domains arbitrates
    /// two organizations that get here at the same moment (the loser gets `ClaimedElsewhere`).
    /// The organization's auto-join entry for the domain, if it has one, becomes verified too.
    pub async fn mark_domain_verified(&self, id: Uuid) -> Result<DomainVerifyResult> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to verify domain: {}", e));
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        let row: Option<(Uuid, String, bool)> = sqlx::query_as(
            "SELECT organization_id, domain, verified FROM domain_verifications \
                 WHERE id = $1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ctx)?;
        let Some((org_id, domain, verified)) = row else {
            return Ok(DomainVerifyResult::NotFound);
        };
        if verified {
            let existing = fetch_domain_row(&mut tx, id).await.map_err(ctx)?;
            return Ok(DomainVerifyResult::AlreadyVerified(existing));
        }
        let rival: Option<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM domain_verifications \
                 WHERE lower(domain) = lower($1) AND verified AND id <> $2 \
                 LIMIT 1 FOR UPDATE",
        )
        .bind(&domain)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ctx)?;
        if rival.is_some() {
            return Ok(DomainVerifyResult::ClaimedElsewhere);
        }
        let updated = sqlx::query(
            "UPDATE domain_verifications SET verified = TRUE, verified_at = now() \
                 WHERE id = $1 AND NOT verified",
        )
        .bind(id)
        .execute(&mut *tx)
        .await;
        match updated {
            Ok(_) => {}
            Err(e) if is_unique_violation(&e) => return Ok(DomainVerifyResult::ClaimedElsewhere),
            Err(e) => return Err(ctx(e)),
        }
        // QB1: an organization that has not started enterprise SSO (most of them) has its
        // domain approved by the verification itself; from the first draft, an owner approves.
        sqlx::query(
            "UPDATE domain_verifications SET approved_at = NOW(), approved_by = NULL \
              WHERE id = $1 AND approved_at IS NULL \
                AND EXISTS (SELECT 1 FROM organizations o \
                             WHERE o.id = $2 AND o.enterprise_started_at IS NULL)",
        )
        .bind(id)
        .bind(org_id)
        .execute(&mut *tx)
        .await
        .map_err(ctx)?;
        let jit = sqlx::query(
            "UPDATE organization_jit_domains SET verified = TRUE \
                 WHERE organization_id = $1 AND email_domain = lower($2)",
        )
        .bind(org_id)
        .bind(&domain)
        .execute(&mut *tx)
        .await;
        match jit {
            Ok(_) => {}
            Err(e) if is_unique_violation(&e) => return Ok(DomainVerifyResult::ClaimedElsewhere),
            Err(e) => return Err(ctx(e)),
        }
        let done = fetch_domain_row(&mut tx, id).await.map_err(ctx)?;
        tx.commit().await.map_err(ctx)?;
        Ok(DomainVerifyResult::Verified(done))
    }

    // ==================== SSO Login State ====================

    pub async fn save_sso_state(&self, state: &SsoLoginState) -> Result<()> {
        sqlx::query(
            "INSERT INTO sso_login_states (id, organization_id, redirect_uri, client_id, \
                 pkce_verifier, nonce, created_at, expires_at, request_id, browser_token_hash, \
                 flow_id, reauth_session_id, reauth_purpose, test_target, test_version, \
                 test_actor_id, test_setup_link_id) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)",
        )
        .bind(&state.id)
        .bind(state.organization_id)
        .bind(&state.redirect_uri)
        .bind(&state.client_id)
        .bind(&state.pkce_verifier)
        .bind(&state.nonce)
        .bind(state.created_at)
        .bind(state.expires_at)
        .bind(&state.request_id)
        .bind(&state.browser_token_hash)
        .bind(&state.flow_id)
        .bind(state.reauth_session_id)
        .bind(&state.reauth_purpose)
        .bind(&state.test_target)
        .bind(state.test_version)
        .bind(state.test_actor_id)
        .bind(state.test_setup_link_id)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to save SSO state: {}", e)))?;
        Ok(())
    }

    /// Take a login state exactly once: one `DELETE ... RETURNING`, so of two callers racing on
    /// the same state only one gets it. An expired state is not returned (and is gone).
    pub async fn consume_sso_state(&self, state_id: &str) -> Result<Option<SsoLoginState>> {
        let row = sqlx::query_as::<_, SsoStateRow>(
            "DELETE FROM sso_login_states WHERE id = $1 AND expires_at > NOW() \
                 RETURNING id, organization_id, redirect_uri, client_id, pkce_verifier, nonce, \
                 created_at, expires_at, request_id, browser_token_hash, flow_id, \
                 reauth_session_id, reauth_purpose, test_target, test_version, test_actor_id, \
                 test_setup_link_id",
        )
        .bind(state_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to consume SSO state: {}", e)))?;
        Ok(row.map(|r| r.into()))
    }

    /// Read a state without taking it. The sign-in itself only ever uses `consume_sso_state`;
    /// this is for tests that need the nonce or request ID of a state they started.
    pub async fn get_sso_state(&self, state_id: &str) -> Result<Option<SsoLoginState>> {
        let row = sqlx::query_as::<_, SsoStateRow>(
            "SELECT id, organization_id, redirect_uri, client_id, pkce_verifier, nonce, \
                 created_at, expires_at, request_id, browser_token_hash, flow_id, \
                 reauth_session_id, reauth_purpose, test_target, test_version, test_actor_id, \
                 test_setup_link_id \
                 FROM sso_login_states WHERE id = $1",
        )
        .bind(state_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get SSO state: {}", e)))?;
        Ok(row.map(|r| r.into()))
    }

    pub async fn cleanup_expired_sso_states(&self) -> Result<u32> {
        let result = sqlx::query("DELETE FROM sso_login_states WHERE expires_at < NOW()")
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to cleanup SSO states: {}", e)))?;
        Ok(result.rows_affected() as u32)
    }
}

// ==================== Organizations v2 ====================

impl OrganizationStore {
    // ---- Hierarchy ----

    /// Create `child` under `parent_id`. The store sets `parent_id` and `path` (whatever the
    /// caller put there is ignored) and enforces `MAX_ORG_DEPTH`. Returns the stored
    /// organization. `Error::Validation` when the parent is missing or not active, the tree
    /// would be too deep, or the slug is taken.
    pub async fn create_child(
        &self,
        parent_id: Uuid,
        child: &Organization,
    ) -> Result<Organization> {
        let ctx =
            |e: sqlx::Error| Error::Storage(format!("Failed to create child organization: {}", e));
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        // FOR SHARE: the parent cannot be deleted or archived while the child is inserted.
        let parent: Option<(String, String)> =
            sqlx::query_as("SELECT path, status FROM organizations WHERE id = $1 FOR SHARE")
                .bind(parent_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(ctx)?;
        let (parent_path, parent_status) =
            parent.ok_or_else(|| Error::Validation("Parent organization not found".to_string()))?;
        if OrganizationStatus::from_db(&parent_status) != OrganizationStatus::Active {
            return Err(Error::Validation(
                "Parent organization is not active".to_string(),
            ));
        }
        // A root has depth 0; the child is one deeper than the parent.
        let depth = parent_path.matches('/').count() + 1;
        if depth > MAX_ORG_DEPTH {
            return Err(Error::Validation(
                "Organization hierarchy is too deep".to_string(),
            ));
        }
        let mut stored = child.clone();
        stored.parent_id = Some(parent_id);
        stored.path = format!("{parent_path}{parent_id}/");
        insert_organization(&mut tx, &self.secrets, &stored).await?;
        tx.commit().await.map_err(ctx)?;
        Ok(stored)
    }

    /// Ancestors of `org_id`, root first, excluding the organization itself.
    pub async fn ancestors(&self, org_id: Uuid) -> Result<Vec<Organization>> {
        let Some(org) = self.get_organization(org_id).await? else {
            return Ok(Vec::new());
        };
        let ids: Vec<Uuid> = org
            .path
            .split('/')
            .filter_map(|p| Uuid::parse_str(p).ok())
            .collect();
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let sql = format!(
            "SELECT {ORG_COLUMNS} FROM organizations WHERE id = ANY($1) ORDER BY length(path)"
        );
        let rows = sqlx::query_as::<_, OrgRow>(&sql)
            .bind(&ids)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to list ancestors: {}", e)))?;
        self.orgs(rows)
    }

    /// Every organization below `org_id` (children, grandchildren, ...), excluding itself,
    /// ordered by path then creation time.
    pub async fn descendants(&self, org_id: Uuid) -> Result<Vec<Organization>> {
        let Some(org) = self.get_organization(org_id).await? else {
            return Ok(Vec::new());
        };
        let pattern = format!("{}{}/%", org.path, org.id);
        let sql = format!(
            "SELECT {ORG_COLUMNS} FROM organizations WHERE path LIKE $1 ORDER BY path, created_at"
        );
        let rows = sqlx::query_as::<_, OrgRow>(&sql)
            .bind(pattern)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to list descendants: {}", e)))?;
        self.orgs(rows)
    }

    // ---- Roles and scopes ----

    /// The organization permission vocabulary.
    pub async fn list_scopes(&self) -> Result<Vec<OrganizationScope>> {
        let rows = sqlx::query_as::<_, ScopeRow>(
            "SELECT id, name, description, created_at FROM organization_scopes ORDER BY name",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to list organization scopes: {}", e)))?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    /// Template roles. `org_type` limits the list to one template (`organization`, or one an
    /// operator added).
    pub async fn list_template_roles(
        &self,
        org_type: Option<&str>,
    ) -> Result<Vec<OrganizationRole>> {
        let rows = sqlx::query_as::<_, RoleRow>(
            "SELECT id, name, display_name, org_type FROM roles \
                 WHERE org_type IS NOT NULL AND ($1::TEXT IS NULL OR org_type = $1) \
                 ORDER BY org_type, name",
        )
        .bind(org_type)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to list roles: {}", e)))?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    /// The `roles.org_type` template the organization uses, `None` if it is missing.
    pub async fn template_for_org(&self, org_id: Uuid) -> Result<Option<String>> {
        let sql = format!("SELECT {ORG_TEMPLATE_SQL} FROM organizations o WHERE o.id = $1");
        let row: Option<(String,)> = sqlx::query_as(&sql)
            .bind(org_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| {
                Error::Storage(format!("Failed to resolve organization template: {}", e))
            })?;
        Ok(row.map(|r| r.0))
    }

    /// Resolve role names to template roles for `org_id`: the organization's own template
    /// first, any other template when the name only exists there. Names that match nothing
    /// are left out; compare lengths to detect them.
    pub async fn resolve_role_names(
        &self,
        org_id: Uuid,
        names: &[String],
    ) -> Result<Vec<OrganizationRole>> {
        let sql = format!(
            "SELECT DISTINCT ON (r.name) r.id, r.name, r.display_name, r.org_type \
                 FROM roles r JOIN organizations o ON o.id = $1 \
                 WHERE r.org_type IS NOT NULL AND r.name = ANY($2) \
                 ORDER BY r.name, (r.org_type = {ORG_TEMPLATE_SQL}) DESC"
        );
        let rows = sqlx::query_as::<_, RoleRow>(&sql)
            .bind(org_id)
            .bind(names)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to resolve roles: {}", e)))?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    /// Template roles by id. Ids that are not template roles are left out.
    pub async fn roles_by_ids(&self, ids: &[Uuid]) -> Result<Vec<OrganizationRole>> {
        let rows = sqlx::query_as::<_, RoleRow>(
            "SELECT id, name, display_name, org_type FROM roles \
                 WHERE id = ANY($1) AND org_type IS NOT NULL ORDER BY name",
        )
        .bind(ids)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to load roles: {}", e)))?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    /// Distinct scope names granted by a set of roles.
    pub async fn scopes_for_roles(&self, role_ids: &[Uuid]) -> Result<Vec<String>> {
        let rows: Vec<(String,)> = sqlx::query_as(
            "SELECT DISTINCT s.name FROM organization_role_scopes rs \
                 JOIN organization_scopes s ON s.id = rs.scope_id \
                 WHERE rs.org_role_id = ANY($1) ORDER BY s.name",
        )
        .bind(role_ids)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to load role scopes: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.0).collect())
    }

    /// Scopes per role for a list of roles: `(role_id, scope_name)`.
    pub async fn role_scope_pairs(&self, role_ids: &[Uuid]) -> Result<Vec<(Uuid, String)>> {
        sqlx::query_as(
            "SELECT rs.org_role_id, s.name FROM organization_role_scopes rs \
                 JOIN organization_scopes s ON s.id = rs.scope_id \
                 WHERE rs.org_role_id = ANY($1) ORDER BY s.name",
        )
        .bind(role_ids)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to load role scopes: {}", e)))
    }

    // ---- Member roles ----

    /// Bring the legacy `role` and `roles` columns of one seat in line with its role rows, on the
    /// caller's connection (the directory worker writes `idp` rows, then calls this).
    pub async fn sync_legacy_member_columns_in(
        &self,
        conn: &mut PgConnection,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<()> {
        sync_legacy_member_columns(conn, org_id, user_id).await
    }

    /// Replace the member's template roles with `role_ids` (at least one, all template roles)
    /// and bring the legacy `role` and `roles` columns, which token claims read, in line. The
    /// member's custom roles are left as they are. One transaction; the member row is locked.
    /// `Error::Validation` when the user is not a member or a role id is unknown.
    pub async fn set_member_roles(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        role_ids: &[Uuid],
        granted_by: Option<Uuid>,
    ) -> Result<()> {
        if role_ids.is_empty() {
            return Err(Error::Validation(
                "At least one role is required".to_string(),
            ));
        }
        self.write_member_roles(org_id, user_id, role_ids, None, granted_by)
            .await
            .map_err(|e| match e {
                RoleError::Storage(e) => e,
                other => Error::Validation(other.to_string()),
            })
    }

    /// Replace both sets of the member's roles: the template roles `role_ids` and the custom
    /// roles `custom_role_ids` (each must be a role of `org_id`, else `NotFound`; the whole call
    /// rolls back). Either set may be empty, not both (`RolesRequired`): a member may hold only
    /// custom roles, and then the legacy `role` text is `member` and no role name is listed.
    /// One transaction under the member row lock.
    pub async fn set_member_role_sets(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        role_ids: &[Uuid],
        custom_role_ids: &[Uuid],
        granted_by: Option<Uuid>,
        admin: AdminRoles,
    ) -> std::result::Result<(), RoleError> {
        if role_ids.is_empty() && custom_role_ids.is_empty() {
            return Err(RoleError::RolesRequired);
        }
        self.write_member_roles(
            org_id,
            user_id,
            role_ids,
            Some((custom_role_ids, admin)),
            granted_by,
        )
        .await
    }

    /// The writer behind both: `custom` `None` leaves the custom roles alone.
    async fn write_member_roles(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        role_ids: &[Uuid],
        custom: Option<(&[Uuid], AdminRoles)>,
        granted_by: Option<Uuid>,
    ) -> std::result::Result<(), RoleError> {
        let ctx = |e: sqlx::Error| {
            RoleError::Storage(Error::Storage(format!("Failed to set member roles: {}", e)))
        };
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        let member: Option<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM organization_members WHERE organization_id = $1 AND user_id = $2 \
                 FOR UPDATE",
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ctx)?;
        if member.is_none() {
            return Err(RoleError::NotAMember);
        }
        let ids = checked_role_ids(&mut tx, role_ids).await?;
        sqlx::query(
            "DELETE FROM organization_member_roles \
                 WHERE organization_id = $1 AND user_id = $2 AND role_id <> ALL($3)",
        )
        .bind(org_id)
        .bind(user_id)
        .bind(&ids)
        .execute(&mut *tx)
        .await
        .map_err(ctx)?;
        sqlx::query(
            &format!(
                "INSERT INTO organization_member_roles (organization_id, user_id, role_id, granted_by) \
                 SELECT $1, $2, r, $4 FROM unnest($3::uuid[]) AS r {MANUAL_ROLE_CONFLICT}"
            ),
        )
        .bind(org_id)
        .bind(user_id)
        .bind(&ids)
        .bind(granted_by)
        .execute(&mut *tx)
        .await
        .map_err(ctx)?;
        if let Some((custom, admin)) = custom {
            crate::org_custom_roles::CustomRoleStore::set_member_roles_in(
                &mut tx, org_id, user_id, custom, granted_by, admin,
            )
            .await?;
        }
        sync_legacy_member_columns(&mut tx, org_id, user_id).await?;
        tx.commit().await.map_err(ctx)?;
        Ok(())
    }

    /// The member's organization roles, by name.
    pub async fn list_member_roles(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<Vec<OrganizationRole>> {
        let rows = sqlx::query_as::<_, RoleRow>(
            "SELECT r.id, r.name, r.display_name, r.org_type FROM organization_member_roles mr \
                 JOIN roles r ON r.id = mr.role_id \
                 WHERE mr.organization_id = $1 AND mr.user_id = $2 ORDER BY r.name",
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to list member roles: {}", e)))?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    /// Scope names the user holds in the organization through their roles, including those
    /// inherited from every ancestor organization: the union of the user's scopes on `org_id`
    /// and on each organization above it. An admin of an organization therefore holds, on each
    /// of its departments and teams, whatever the admin role grants on the organization, write scopes
    /// included; a membership on a child grants nothing on its parent. Only `active` members
    /// have any; non-members and suspended members (per organization) contribute nothing.
    pub async fn effective_scopes(&self, org_id: Uuid, user_id: Uuid) -> Result<Vec<String>> {
        let sql = format!(
            "SELECT DISTINCT ms.scope FROM organization_members om \
                 JOIN ({scopes}) ms \
                     ON ms.organization_id = om.organization_id AND ms.user_id = om.user_id \
                 WHERE om.user_id = $2 AND om.status = 'active' AND om.organization_id IN ( \
                     SELECT $1::uuid \
                     UNION \
                     SELECT unnest(string_to_array(rtrim(path, '/'), '/'))::uuid \
                         FROM organizations WHERE id = $1 AND path <> '') \
                 ORDER BY ms.scope",
            scopes = member_role_scopes_sql(),
        );
        let rows: Vec<(String,)> = sqlx::query_as(&sql)
            .bind(org_id)
            .bind(user_id)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to resolve effective scopes: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.0).collect())
    }

    /// Scope names the user holds in `org_id` itself through their own active seat: no
    /// ancestor organization contributes, unlike [`Self::effective_scopes`]. Managing the
    /// organization's API keys and machine apps checks this, so an administrator of a parent
    /// organization cannot create or see a child's credentials. Sorted and distinct; empty for a
    /// non-member and for a seat that is not `active`.
    pub async fn direct_scopes(&self, org_id: Uuid, user_id: Uuid) -> Result<Vec<String>> {
        let sql = format!(
            "SELECT DISTINCT ms.scope FROM organization_members om \
                 JOIN ({scopes}) ms \
                     ON ms.organization_id = om.organization_id AND ms.user_id = om.user_id \
                 WHERE om.organization_id = $1 AND om.user_id = $2 AND om.status = 'active' \
                 ORDER BY ms.scope",
            scopes = member_role_scopes_sql(),
        );
        let rows: Vec<(String,)> = sqlx::query_as(&sql)
            .bind(org_id)
            .bind(user_id)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to resolve direct scopes: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.0).collect())
    }

    /// True when the user is an active member of `org_id` or of any organization above it.
    pub async fn is_active_member_in_tree(&self, org_id: Uuid, user_id: Uuid) -> Result<bool> {
        let row: (bool,) = sqlx::query_as(
            "SELECT EXISTS (SELECT 1 FROM organization_members om \
                 WHERE om.user_id = $2 AND om.status = 'active' AND om.organization_id IN ( \
                     SELECT $1::uuid \
                     UNION \
                     SELECT unnest(string_to_array(rtrim(path, '/'), '/'))::uuid \
                         FROM organizations WHERE id = $1 AND path <> ''))",
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to check membership: {}", e)))?;
        Ok(row.0)
    }

    /// The user's active memberships in active organizations, oldest membership first, at most
    /// `limit` of them, with role names (from `organization_member_roles`) and effective scopes
    /// (own and inherited, the same set `effective_scopes` returns for that organization). The
    /// flag is true when more memberships exist than `limit`.
    pub async fn user_tenants(
        &self,
        user_id: Uuid,
        limit: usize,
    ) -> Result<(Vec<UserTenant>, bool)> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to list user tenants: {}", e));
        let fetch = i64::try_from(limit).unwrap_or(i64::MAX).saturating_add(1);
        let rows: Vec<(Uuid, String, String, String, Vec<String>)> = sqlx::query_as(
            "SELECT o.id, o.kind, o.slug, o.path, \
                 COALESCE((SELECT array_agg(r.name ORDER BY r.name) \
                     FROM organization_member_roles mr JOIN roles r ON r.id = mr.role_id \
                     WHERE mr.organization_id = om.organization_id AND mr.user_id = om.user_id), \
                     ARRAY[]::TEXT[]) \
                 FROM organization_members om JOIN organizations o ON o.id = om.organization_id \
                 WHERE om.user_id = $1 AND om.status = 'active' AND o.status = 'active' \
                 ORDER BY om.joined_at, o.id LIMIT $2",
        )
        .bind(user_id)
        .bind(fetch)
        .fetch_all(&self.pool)
        .await
        .map_err(ctx)?;
        let truncated = rows.len() > limit;

        // Scopes the user holds directly, per organization (all active memberships, not only
        // the ones returned: an ancestor may be beyond the limit).
        let direct_sql = format!(
            "SELECT DISTINCT om.organization_id, ms.scope FROM organization_members om \
                 JOIN ({scopes}) ms \
                     ON ms.organization_id = om.organization_id AND ms.user_id = om.user_id \
                 WHERE om.user_id = $1 AND om.status = 'active'",
            scopes = member_role_scopes_sql(),
        );
        let direct: Vec<(Uuid, String)> = sqlx::query_as(&direct_sql)
            .bind(user_id)
            .fetch_all(&self.pool)
            .await
            .map_err(ctx)?;
        let mut by_org: std::collections::HashMap<Uuid, Vec<&str>> =
            std::collections::HashMap::new();
        for (org, scope) in &direct {
            by_org.entry(*org).or_default().push(scope.as_str());
        }

        let tenants = rows
            .into_iter()
            .take(limit)
            .filter_map(|(id, kind, slug, path, roles)| {
                let mut scopes: Vec<String> = std::iter::once(id)
                    .chain(path.split('/').filter_map(|p| Uuid::parse_str(p).ok()))
                    .filter_map(|org| by_org.get(&org))
                    .flatten()
                    .map(|s| s.to_string())
                    .collect();
                scopes.sort();
                scopes.dedup();
                Some(UserTenant {
                    organization_id: id,
                    kind: OrganizationKind::parse(&kind)?,
                    slug,
                    roles,
                    scopes,
                })
            })
            .collect();
        Ok((tenants, truncated))
    }

    // ---- Invitations ----

    /// Whether any active organization has single sign-on configured (the hosted page's "Sign in
    /// with SSO" button, when it is automatic).
    pub async fn any_sso_configured(&self) -> Result<bool> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM organizations WHERE sso_config IS NOT NULL \
             AND sso_config <> 'null'::jsonb AND status = 'active')",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to check for SSO: {}", e)))
    }

    /// The organization a pending, unexpired invitation is for, by its token (for the brand of
    /// the invitation page). `None` for an unknown, spent or expired token.
    pub async fn pending_invitation_organization(&self, token: &str) -> Result<Option<Uuid>> {
        let sql = format!(
            "SELECT organization_id FROM organization_invitations \
             WHERE token_hash = {SHA256_HEX_SQL} AND status = 'pending' AND expires_at > NOW()"
        );
        let row: Option<(Uuid,)> = sqlx::query_as(&sql)
            .bind(token)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to read an invitation: {}", e)))?;
        Ok(row.map(|r| r.0))
    }

    /// The colour scales generated from an organization's branding when it was saved.
    pub async fn branding_scales(&self, org_id: Uuid) -> Result<Option<serde_json::Value>> {
        let v: Option<Option<serde_json::Value>> =
            sqlx::query_scalar("SELECT branding_scales FROM organizations WHERE id = $1")
                .bind(org_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| {
                    Error::Storage(format!(
                        "Failed to read an organization's brand scales: {}",
                        e
                    ))
                })?;
        Ok(v.flatten())
    }

    /// Keep the scales generated from an organization's branding (`NULL` clears them).
    pub async fn set_branding_scales(
        &self,
        org_id: Uuid,
        scales: Option<&serde_json::Value>,
    ) -> Result<()> {
        sqlx::query("UPDATE organizations SET branding_scales = $2 WHERE id = $1")
            .bind(org_id)
            .bind(scales)
            .execute(&self.pool)
            .await
            .map_err(|e| {
                Error::Storage(format!(
                    "Failed to save an organization's brand scales: {}",
                    e
                ))
            })?;
        Ok(())
    }

    /// Replace an organization's branding (`organizations.branding`, a JSON object the caller has
    /// checked). False when there is no such organization.
    pub async fn set_branding(&self, org_id: Uuid, branding: &serde_json::Value) -> Result<bool> {
        let done =
            sqlx::query("UPDATE organizations SET branding = $2, updated_at = NOW() WHERE id = $1")
                .bind(org_id)
                .bind(branding)
                .execute(&self.pool)
                .await
                .map_err(|e| {
                    Error::Storage(format!("Failed to save an organization's branding: {}", e))
                })?;
        Ok(done.rows_affected() > 0)
    }

    /// SHA-256 hex of an invitation token, as stored in `token_hash`.
    pub async fn invitation_token_hash(&self, token: &str) -> Result<String> {
        let sql = format!("SELECT {SHA256_HEX_SQL}");
        let row: (String,) = sqlx::query_as(&sql)
            .bind(token)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to hash invitation token: {}", e)))?;
        Ok(row.0)
    }

    /// Create a pending invitation. Only the SHA-256 of the token is stored; the plaintext is
    /// in the result and nowhere else. A pending invitation past its expiry for the same
    /// invitee is marked expired first, so it does not block a new one.
    pub async fn create_invitation(&self, new: &NewInvitation) -> Result<InvitationCreate> {
        if new.role_ids.is_empty() {
            return Err(Error::Validation(
                "At least one role is required".to_string(),
            ));
        }
        self.create_invitation_with_custom(new, &[]).await
    }

    /// [`Self::create_invitation`] that may also name custom roles of the organization
    /// (`custom_role_ids`, each a role of `new.organization_id`, else `Error::Validation`). At
    /// least one role of either kind is required.
    pub async fn create_invitation_with_custom(
        &self,
        new: &NewInvitation,
        custom_role_ids: &[Uuid],
    ) -> Result<InvitationCreate> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to create invitation: {}", e));
        if new.role_ids.is_empty() && custom_role_ids.is_empty() {
            return Err(Error::Validation(
                "At least one role is required".to_string(),
            ));
        }
        let token = generate_invitation_token();
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        let role_ids = checked_role_ids(&mut tx, &new.role_ids).await?;
        let mut custom_ids = custom_role_ids.to_vec();
        custom_ids.sort();
        custom_ids.dedup();
        let found: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM organization_custom_roles \
              WHERE organization_id = $1 AND id = ANY($2)",
        )
        .bind(new.organization_id)
        .bind(&custom_ids)
        .fetch_one(&mut *tx)
        .await
        .map_err(ctx)?;
        if found as usize != custom_ids.len() {
            return Err(Error::Validation("Unknown organization role".to_string()));
        }
        sqlx::query(
            "UPDATE organization_invitations SET status = 'expired', updated_at = NOW() \
                 WHERE organization_id = $1 AND invitee_identifier = $2 \
                 AND status = 'pending' AND expires_at <= NOW()",
        )
        .bind(new.organization_id)
        .bind(&new.identifier)
        .execute(&mut *tx)
        .await
        .map_err(ctx)?;
        let expires_at = Utc::now() + new.ttl;
        let sql = format!(
            "INSERT INTO organization_invitations (organization_id, inviter_id, \
                 invitee_identifier, invitee_kind, role_ids, token_hash, expires_at, \
                 invitee_user_id, custom_role_ids) \
                 VALUES ($2, $3, $4, $5, $6, {SHA256_HEX_SQL}, $7, $8, $9) \
                 ON CONFLICT (organization_id, invitee_identifier) WHERE status = 'pending' \
                 DO NOTHING RETURNING {INVITATION_COLUMNS}"
        );
        let row = sqlx::query_as::<_, InvitationRow>(&sql)
            .bind(&token)
            .bind(new.organization_id)
            .bind(new.inviter_id)
            .bind(&new.identifier)
            .bind(new.kind.as_str())
            .bind(&role_ids)
            .bind(expires_at)
            .bind(new.invitee_user_id)
            .bind(&custom_ids)
            .fetch_optional(&mut *tx)
            .await
            .map_err(ctx)?;
        tx.commit().await.map_err(ctx)?;
        Ok(match row {
            Some(r) => InvitationCreate::Created(Box::new(CreatedInvitation {
                invitation: r.into(),
                token,
            })),
            None => InvitationCreate::AlreadyPending,
        })
    }

    /// Look an invitation up by the SHA-256 hex of its token. A pending row past its expiry
    /// reads as `expired`.
    pub async fn get_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<OrganizationInvitation>> {
        let sql = format!(
            "SELECT {INVITATION_COLUMNS} FROM organization_invitations WHERE token_hash = $1"
        );
        let row = sqlx::query_as::<_, InvitationRow>(&sql)
            .bind(token_hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to get invitation: {}", e)))?;
        Ok(row.map(Into::into))
    }

    /// Spend an invitation for `user_id`. The invitation flips to `accepted` in one
    /// `UPDATE ... WHERE status = 'pending' AND expires_at > NOW() AND invitee_identifier = $3
    /// RETURNING`, so two concurrent accepts cannot both win; the membership and its roles are
    /// written in the same transaction. A user who is already a member keeps their status
    /// (an `invited` member becomes `active`) and gains the invitation's roles; a suspended
    /// member is refused and the invitation stays pending.
    pub async fn accept_invitation(
        &self,
        token_hash: &str,
        user_id: Uuid,
        identifier: &str,
    ) -> Result<AcceptOutcome> {
        Ok(self
            .accept_invitation_detailed(token_hash, user_id, identifier)
            .await?
            .0)
    }

    /// [`Self::accept_invitation`], also returning the slugs of the invitation's custom roles
    /// that were **not** given because they hold an administrative scope now. A role that was
    /// deleted, or is not a role of the invitation's organization, is skipped without a trace.
    /// A role can gain an administrative scope after the invitation was written, and nobody with
    /// owner authority is present at accept, so that power is never handed over here: the owner
    /// assigns it afterwards (the slugs go to the audit event).
    pub async fn accept_invitation_detailed(
        &self,
        token_hash: &str,
        user_id: Uuid,
        identifier: &str,
    ) -> Result<(AcceptOutcome, Vec<String>)> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to accept invitation: {}", e));
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        let sql = format!(
            "UPDATE organization_invitations SET status = 'accepted', accepted_user_id = $2, \
                 updated_at = NOW() \
                 WHERE token_hash = $1 AND invitee_identifier = $3 AND status = 'pending' \
                 AND expires_at > NOW() \
                 AND EXISTS (SELECT 1 FROM organizations o \
                     WHERE o.id = organization_id AND o.status = 'active') \
                 RETURNING {INVITATION_COLUMNS}"
        );
        let Some(row) = sqlx::query_as::<_, InvitationRow>(&sql)
            .bind(token_hash)
            .bind(user_id)
            .bind(identifier)
            .fetch_optional(&mut *tx)
            .await
            .map_err(ctx)?
        else {
            return Ok((AcceptOutcome::Unavailable, Vec::new()));
        };
        let invitation: OrganizationInvitation = row.into();

        let inserted: Option<(Uuid,)> = sqlx::query_as(
            "INSERT INTO organization_members (organization_id, user_id, role, status, invited_by) \
                 VALUES ($1, $2, 'member', 'active', $3) \
                 ON CONFLICT (organization_id, user_id) DO NOTHING RETURNING id",
        )
        .bind(invitation.organization_id)
        .bind(user_id)
        .bind(invitation.inviter_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ctx)?;
        if inserted.is_none() {
            let existing: (String,) = sqlx::query_as(
                "SELECT status FROM organization_members \
                     WHERE organization_id = $1 AND user_id = $2 FOR UPDATE",
            )
            .bind(invitation.organization_id)
            .bind(user_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(ctx)?;
            match MemberStatus::from_db(&existing.0) {
                MemberStatus::Active => {}
                MemberStatus::Invited => {
                    sqlx::query(
                        "UPDATE organization_members SET status = 'active' \
                             WHERE organization_id = $1 AND user_id = $2",
                    )
                    .bind(invitation.organization_id)
                    .bind(user_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(ctx)?;
                }
                MemberStatus::Suspended => return Ok((AcceptOutcome::MemberSuspended, Vec::new())),
            }
        }
        // Roles deleted since the invitation was made are skipped, not an error.
        sqlx::query(
            &format!(
                "INSERT INTO organization_member_roles (organization_id, user_id, role_id, granted_by) \
                 SELECT $1, $2, r.id, $4 FROM roles r \
                 WHERE r.id = ANY($3) AND r.org_type IS NOT NULL {MANUAL_ROLE_CONFLICT}"
            ),
        )
        .bind(invitation.organization_id)
        .bind(user_id)
        .bind(&invitation.role_ids)
        .bind(invitation.inviter_id)
        .execute(&mut *tx)
        .await
        .map_err(ctx)?;
        // Custom roles: only those of this organization that still exist and hold no
        // administrative scope now. The ones held back for that reason are named.
        let admin_scopes: Vec<String> = crate::org_custom_roles::ADMIN_SCOPE_NAMES
            .iter()
            .map(|s| s.to_string())
            .collect();
        // Locked `FOR SHARE` first, in id order: an edit of one of these roles waits for this
        // accept, and an edit that is already in flight is waited for, so the two statements
        // below read its scopes as committed and never hand over a role that became
        // administrative while the accept was deciding.
        sqlx::query(
            "SELECT id FROM organization_custom_roles \
              WHERE organization_id = $1 AND id = ANY($2) ORDER BY id FOR SHARE",
        )
        .bind(invitation.organization_id)
        .bind(&invitation.custom_role_ids)
        .fetch_all(&mut *tx)
        .await
        .map_err(ctx)?;
        let skipped: Vec<String> = sqlx::query_scalar(
            "SELECT cr.slug FROM organization_custom_roles cr \
              WHERE cr.organization_id = $1 AND cr.id = ANY($2) \
                AND EXISTS (SELECT 1 FROM organization_custom_role_scopes crs \
                              JOIN organization_scopes s ON s.id = crs.scope_id \
                             WHERE crs.custom_role_id = cr.id AND s.name = ANY($3)) \
              ORDER BY cr.slug",
        )
        .bind(invitation.organization_id)
        .bind(&invitation.custom_role_ids)
        .bind(&admin_scopes)
        .fetch_all(&mut *tx)
        .await
        .map_err(ctx)?;
        sqlx::query(
            "INSERT INTO organization_member_custom_roles \
                 (organization_id, user_id, custom_role_id, granted_by) \
             SELECT $1, $2, cr.id, $4 FROM organization_custom_roles cr \
              WHERE cr.organization_id = $1 AND cr.id = ANY($3) \
                AND NOT EXISTS (SELECT 1 FROM organization_custom_role_scopes crs \
                                  JOIN organization_scopes s ON s.id = crs.scope_id \
                                 WHERE crs.custom_role_id = cr.id AND s.name = ANY($5)) \
             ON CONFLICT DO NOTHING",
        )
        .bind(invitation.organization_id)
        .bind(user_id)
        .bind(&invitation.custom_role_ids)
        .bind(invitation.inviter_id)
        .bind(&admin_scopes)
        .execute(&mut *tx)
        .await
        .map_err(ctx)?;
        sync_legacy_member_columns(&mut tx, invitation.organization_id, user_id).await?;
        tx.commit().await.map_err(ctx)?;
        Ok((AcceptOutcome::Accepted(invitation), skipped))
    }

    /// Send an invitation again: a new token (the old link stops working; only the hash is
    /// stored, so the old token cannot be shown again), a new expiry, and `pending` again for
    /// an expired one. Refused when it was sent less than `min_interval_secs` ago. One
    /// `UPDATE ... RETURNING`, so two concurrent resends cannot both win.
    pub async fn rotate_invitation(
        &self,
        org_id: Uuid,
        invitation_id: Uuid,
        ttl: Duration,
        min_interval_secs: i64,
    ) -> Result<RotateOutcome> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to resend invitation: {}", e));
        let token = generate_invitation_token();
        let sql = format!(
            "UPDATE organization_invitations SET token_hash = {SHA256_HEX_SQL}, \
                 status = 'pending', expires_at = $4, updated_at = NOW() \
                 WHERE id = $2 AND organization_id = $3 AND status IN ('pending', 'expired') \
                 AND updated_at <= NOW() - make_interval(secs => $5) \
                 RETURNING {INVITATION_COLUMNS}"
        );
        let updated = sqlx::query_as::<_, InvitationRow>(&sql)
            .bind(&token)
            .bind(invitation_id)
            .bind(org_id)
            .bind(Utc::now() + ttl)
            .bind(min_interval_secs as f64)
            .fetch_optional(&self.pool)
            .await;
        match updated {
            Ok(Some(row)) => Ok(RotateOutcome::Rotated(Box::new(CreatedInvitation {
                invitation: row.into(),
                token,
            }))),
            Err(e) if is_unique_violation(&e) => Ok(RotateOutcome::AlreadyPending),
            Err(e) => Err(ctx(e)),
            Ok(None) => {
                let state: Option<(String,)> = sqlx::query_as(
                    "SELECT status FROM organization_invitations \
                         WHERE id = $1 AND organization_id = $2",
                )
                .bind(invitation_id)
                .bind(org_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(ctx)?;
                Ok(match state {
                    Some((s,)) if matches!(s.as_str(), "pending" | "expired") => {
                        RotateOutcome::TooSoon
                    }
                    _ => RotateOutcome::Closed,
                })
            }
        }
    }

    /// Revoke a pending invitation of the organization. False when there is no such pending
    /// invitation (unknown id, other organization, already accepted, expired or revoked).
    pub async fn revoke_invitation(&self, org_id: Uuid, invitation_id: Uuid) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE organization_invitations SET status = 'revoked', updated_at = NOW() \
                 WHERE id = $1 AND organization_id = $2 AND status = 'pending' \
                 AND expires_at > NOW()",
        )
        .bind(invitation_id)
        .bind(org_id)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to revoke invitation: {}", e)))?;
        Ok(result.rows_affected() > 0)
    }

    /// The organization's invitations, newest first. Pending rows past expiry read as expired.
    pub async fn list_invitations(&self, org_id: Uuid) -> Result<Vec<OrganizationInvitation>> {
        let sql = format!(
            "SELECT {INVITATION_COLUMNS} FROM organization_invitations \
                 WHERE organization_id = $1 ORDER BY created_at DESC"
        );
        let rows = sqlx::query_as::<_, InvitationRow>(&sql)
            .bind(org_id)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to list invitations: {}", e)))?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    /// Mark every pending invitation past its expiry as expired. Returns how many. Accepting
    /// already checks `expires_at`, so this only tidies the status column; nothing schedules it
    /// yet.
    pub async fn expire_due(&self) -> Result<u64> {
        let result = sqlx::query(
            "UPDATE organization_invitations SET status = 'expired', updated_at = NOW() \
                 WHERE status = 'pending' AND expires_at <= NOW()",
        )
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to expire invitations: {}", e)))?;
        Ok(result.rows_affected())
    }

    /// Delete the invitations that closed before `cutoff` (retention class `invitations`): the
    /// invitee's email or phone is kept no longer than that. Closed means accepted, expired or
    /// revoked, dated by `updated_at` (when the status last changed), or still `pending` but
    /// past `expires_at` (nothing flips those to `expired` on a schedule, and they can no
    /// longer be accepted). A pending invitation that is still valid is never deleted.
    /// Returns how many rows went.
    pub async fn purge_closed_invitations(&self, cutoff: DateTime<Utc>) -> Result<u64> {
        let result = sqlx::query(
            "DELETE FROM organization_invitations \
                 WHERE (status IN ('accepted', 'expired', 'revoked') AND updated_at < $1) \
                    OR (status = 'pending' AND expires_at < $1)",
        )
        .bind(cutoff)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to prune invitations: {}", e)))?;
        Ok(result.rows_affected())
    }

    // ---- Just-in-time joining ----

    /// Replace the organization's auto-join email domains. A domain is stored `verified` only
    /// when `domain_verifications` holds a verified row for this organization; unverified
    /// domains are kept but never match. `Error::Validation` when another organization has
    /// already verified one of the domains.
    pub async fn set_jit_domains(&self, org_id: Uuid, domains: &[String]) -> Result<()> {
        let ctx =
            |e: sqlx::Error| Error::Storage(format!("Failed to set auto-join domains: {}", e));
        let mut domains: Vec<String> = domains.iter().map(|d| d.trim().to_lowercase()).collect();
        domains.sort();
        domains.dedup();
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        sqlx::query(
            "DELETE FROM organization_jit_domains \
                 WHERE organization_id = $1 AND email_domain <> ALL($2)",
        )
        .bind(org_id)
        .bind(&domains)
        .execute(&mut *tx)
        .await
        .map_err(ctx)?;
        sqlx::query(
            "INSERT INTO organization_jit_domains (organization_id, email_domain, verified) \
                 SELECT $1, d, EXISTS (SELECT 1 FROM domain_verifications dv \
                     WHERE dv.organization_id = $1 AND lower(dv.domain) = d AND dv.verified) \
                 FROM unnest($2::text[]) AS d \
                 ON CONFLICT (organization_id, email_domain) \
                 DO UPDATE SET verified = EXCLUDED.verified",
        )
        .bind(org_id)
        .bind(&domains)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            if is_unique_violation(&e) {
                Error::Validation("Domain is already verified by another organization".to_string())
            } else {
                ctx(e)
            }
        })?;
        tx.commit().await.map_err(ctx)?;
        Ok(())
    }

    /// The organization's auto-join domains with their verified flag.
    pub async fn jit_domains(&self, org_id: Uuid) -> Result<Vec<(String, bool)>> {
        sqlx::query_as(
            "SELECT email_domain, verified FROM organization_jit_domains \
                 WHERE organization_id = $1 ORDER BY email_domain",
        )
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to list auto-join domains: {}", e)))
    }

    /// The active organization that has verified `domain` for auto-join, if any.
    pub async fn jit_org_for_email_domain(&self, domain: &str) -> Result<Option<Uuid>> {
        let row: Option<(Uuid,)> = sqlx::query_as(
            "SELECT jd.organization_id FROM organization_jit_domains jd \
                 JOIN organizations o ON o.id = jd.organization_id \
                 WHERE jd.email_domain = lower($1) AND jd.verified AND o.status = 'active' \
                   AND EXISTS (SELECT 1 FROM domain_verifications dv \
                                WHERE dv.organization_id = jd.organization_id \
                                  AND lower(dv.domain) = jd.email_domain \
                                  AND dv.verified AND dv.approved_at IS NOT NULL)",
        )
        .bind(domain.trim())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to look up auto-join domain: {}", e)))?;
        Ok(row.map(|r| r.0))
    }

    /// Replace the roles auto-joined members receive. Empty clears them.
    pub async fn set_jit_roles(&self, org_id: Uuid, role_ids: &[Uuid]) -> Result<()> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to set auto-join roles: {}", e));
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        let ids = checked_role_ids(&mut tx, role_ids).await?;
        sqlx::query(
            "DELETE FROM organization_jit_roles WHERE organization_id = $1 AND role_id <> ALL($2)",
        )
        .bind(org_id)
        .bind(&ids)
        .execute(&mut *tx)
        .await
        .map_err(ctx)?;
        sqlx::query(
            "INSERT INTO organization_jit_roles (organization_id, role_id) \
                 SELECT $1, r FROM unnest($2::uuid[]) AS r ON CONFLICT DO NOTHING",
        )
        .bind(org_id)
        .bind(&ids)
        .execute(&mut *tx)
        .await
        .map_err(ctx)?;
        tx.commit().await.map_err(ctx)?;
        Ok(())
    }

    /// The roles auto-joined members receive.
    pub async fn jit_roles(&self, org_id: Uuid) -> Result<Vec<OrganizationRole>> {
        let rows = sqlx::query_as::<_, RoleRow>(
            "SELECT r.id, r.name, r.display_name, r.org_type FROM organization_jit_roles jr \
                 JOIN roles r ON r.id = jr.role_id WHERE jr.organization_id = $1 ORDER BY r.name",
        )
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to list auto-join roles: {}", e)))?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    /// Add `user_id` to `org_id` as an active member holding the organization's auto-join
    /// roles, unless they already have a membership of any status (a suspended member is not
    /// re-admitted, a removed one is added again). Roles that carry any of `deny_scopes` are
    /// left out even if configured. One transaction. Returns the role names granted when the
    /// user joined, `None` when they were already a member.
    pub async fn join_via_jit(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        deny_scopes: &[String],
    ) -> Result<Option<Vec<String>>> {
        let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to auto-join member: {}", e));
        let mut tx = self.pool.begin().await.map_err(ctx)?;
        let inserted: Option<(Uuid,)> = sqlx::query_as(
            "INSERT INTO organization_members (organization_id, user_id, role, status) \
                 VALUES ($1, $2, 'member', 'active') \
                 ON CONFLICT (organization_id, user_id) DO NOTHING RETURNING id",
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ctx)?;
        if inserted.is_none() {
            return Ok(None);
        }
        let granted: Vec<(String,)> = sqlx::query_as(
            "INSERT INTO organization_member_roles (organization_id, user_id, role_id) \
                 SELECT $1, $2, r.id FROM organization_jit_roles jr JOIN roles r ON r.id = jr.role_id \
                 WHERE jr.organization_id = $1 AND r.org_type IS NOT NULL \
                 AND NOT EXISTS (SELECT 1 FROM organization_role_scopes rs \
                     JOIN organization_scopes s ON s.id = rs.scope_id \
                     WHERE rs.org_role_id = r.id AND s.name = ANY($3)) \
                 ON CONFLICT DO NOTHING \
                 RETURNING (SELECT name FROM roles WHERE id = role_id)",
        )
        .bind(org_id)
        .bind(user_id)
        .bind(deny_scopes)
        .fetch_all(&mut *tx)
        .await
        .map_err(ctx)?;
        sync_legacy_member_columns(&mut tx, org_id, user_id).await?;
        tx.commit().await.map_err(ctx)?;
        let mut names: Vec<String> = granted.into_iter().map(|r| r.0).collect();
        names.sort();
        Ok(Some(names))
    }
}

// ── Row mappings ────────────────────────────────────────────────────

#[derive(sqlx::FromRow)]
struct OrgRow {
    id: Uuid,
    name: String,
    slug: String,
    domains: serde_json::Value,
    sso_config: Option<serde_json::Value>,
    settings: serde_json::Value,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    owner_id: Uuid,
    is_mfa_required: bool,
    kind: String,
    parent_id: Option<Uuid>,
    path: String,
    custom_data: serde_json::Value,
    branding: serde_json::Value,
    status: String,
}

impl OrgRow {
    /// Build the `Organization`, decrypting the secrets inside `sso_config`. An `sso_config`
    /// that cannot be decrypted is an error, not `None`: a caller that read an organization and
    /// wrote it back would otherwise erase the stored configuration.
    fn into_organization(self, secrets: &SecretBox) -> Result<Organization> {
        let sso_config = match self.sso_config {
            Some(mut doc) => {
                secrets
                    .open_json(&mut doc, &aad_sso_config(self.id))
                    .map_err(crypto_err)?;
                serde_json::from_value(doc).ok()
            }
            None => None,
        };
        Ok(Organization {
            id: self.id,
            name: self.name,
            slug: self.slug,
            domains: serde_json::from_value(self.domains).unwrap_or_default(),
            sso_config,
            settings: serde_json::from_value(self.settings).unwrap_or_default(),
            created_at: self.created_at,
            updated_at: self.updated_at,
            owner_id: self.owner_id,
            is_mfa_required: self.is_mfa_required,
            kind: OrganizationKind::parse(&self.kind).unwrap_or_default(),
            parent_id: self.parent_id,
            path: self.path,
            custom_data: self.custom_data,
            branding: self.branding,
            status: OrganizationStatus::from_db(&self.status),
        })
    }
}

/// The `sso_config` column value for `org`: its JSON with the secret keys encrypted.
fn seal_sso_config(secrets: &SecretBox, org: &Organization) -> Result<Option<serde_json::Value>> {
    let Some(config) = org.sso_config.as_ref() else {
        return Ok(None);
    };
    seal_config(secrets, config, &aad_sso_config(org.id))
}

/// `config` as JSON with its secret keys encrypted under `aad_prefix`; `None` for a
/// configuration that cannot be serialised.
fn seal_config(
    secrets: &SecretBox,
    config: &SsoConfig,
    aad_prefix: &str,
) -> Result<Option<serde_json::Value>> {
    let Ok(mut doc) = serde_json::to_value(config) else {
        return Ok(None);
    };
    secrets
        .seal_json(&mut doc, aad_prefix)
        .map_err(crypto_err)?;
    Ok(Some(doc))
}

#[derive(sqlx::FromRow)]
struct MemberRow {
    id: Uuid,
    organization_id: Uuid,
    user_id: Uuid,
    role: String,
    legacy_roles: serde_json::Value,
    sso_identity: Option<serde_json::Value>,
    joined_at: DateTime<Utc>,
    last_sso_login: Option<DateTime<Utc>>,
    status: String,
    invited_by: Option<Uuid>,
    role_names: Vec<String>,
    custom_roles: serde_json::Value,
}

impl From<MemberRow> for OrganizationMember {
    fn from(r: MemberRow) -> Self {
        // organization_member_roles is the source; the older array only fills in for members
        // the new table has no rows for.
        let roles = if r.role_names.is_empty() {
            serde_json::from_value::<Vec<String>>(r.legacy_roles).unwrap_or_default()
        } else {
            r.role_names
        };
        OrganizationMember {
            id: r.id,
            organization_id: r.organization_id,
            user_id: r.user_id,
            role: str_to_role(&r.role),
            sso_identity: r.sso_identity.and_then(|v| serde_json::from_value(v).ok()),
            joined_at: r.joined_at,
            last_sso_login: r.last_sso_login,
            status: MemberStatus::from_db(&r.status),
            invited_by: r.invited_by,
            roles,
            custom_roles: serde_json::from_value(r.custom_roles).unwrap_or_default(),
        }
    }
}

#[derive(sqlx::FromRow)]
struct InvitationRow {
    id: Uuid,
    organization_id: Uuid,
    inviter_id: Uuid,
    invitee_identifier: String,
    invitee_kind: String,
    role_ids: Vec<Uuid>,
    custom_role_ids: Vec<Uuid>,
    status: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    accepted_user_id: Option<Uuid>,
    invitee_user_id: Option<Uuid>,
}

impl From<InvitationRow> for OrganizationInvitation {
    fn from(r: InvitationRow) -> Self {
        OrganizationInvitation {
            id: r.id,
            organization_id: r.organization_id,
            inviter_id: r.inviter_id,
            invitee_identifier: r.invitee_identifier,
            invitee_kind: InviteeKind::from_db(&r.invitee_kind),
            role_ids: r.role_ids,
            custom_role_ids: r.custom_role_ids,
            status: InvitationStatus::from_db(&r.status),
            created_at: r.created_at,
            updated_at: r.updated_at,
            expires_at: r.expires_at,
            accepted_user_id: r.accepted_user_id,
            invitee_user_id: r.invitee_user_id,
        }
    }
}

#[derive(sqlx::FromRow)]
struct RoleRow {
    id: Uuid,
    name: String,
    display_name: String,
    org_type: String,
}

impl From<RoleRow> for OrganizationRole {
    fn from(r: RoleRow) -> Self {
        OrganizationRole {
            id: r.id,
            name: r.name,
            display_name: r.display_name,
            org_type: r.org_type,
        }
    }
}

#[derive(sqlx::FromRow)]
struct ScopeRow {
    id: Uuid,
    name: String,
    description: String,
    created_at: DateTime<Utc>,
}

impl From<ScopeRow> for OrganizationScope {
    fn from(r: ScopeRow) -> Self {
        OrganizationScope {
            id: r.id,
            name: r.name,
            description: r.description,
            created_at: r.created_at,
        }
    }
}

#[derive(sqlx::FromRow)]
struct DomainVerifyRow {
    id: Uuid,
    organization_id: Uuid,
    domain: String,
    verification_method: String,
    verification_token: String,
    verified: bool,
    verified_at: Option<chrono::DateTime<chrono::Utc>>,
    created_at: chrono::DateTime<chrono::Utc>,
}

impl From<DomainVerifyRow> for DomainVerification {
    fn from(r: DomainVerifyRow) -> Self {
        DomainVerification {
            id: r.id,
            organization_id: r.organization_id,
            domain: r.domain,
            verification_method: str_to_verification_method(&r.verification_method),
            verification_token: r.verification_token,
            verified: r.verified,
            verified_at: r.verified_at,
            created_at: r.created_at,
        }
    }
}

#[derive(sqlx::FromRow)]
struct SsoStateRow {
    id: String,
    organization_id: Uuid,
    redirect_uri: Option<String>,
    client_id: Option<String>,
    pkce_verifier: Option<String>,
    nonce: Option<String>,
    created_at: chrono::DateTime<chrono::Utc>,
    expires_at: chrono::DateTime<chrono::Utc>,
    request_id: Option<String>,
    browser_token_hash: Option<String>,
    flow_id: Option<String>,
    reauth_session_id: Option<Uuid>,
    reauth_purpose: Option<String>,
    test_target: Option<String>,
    test_version: Option<i64>,
    test_actor_id: Option<Uuid>,
    test_setup_link_id: Option<Uuid>,
}

impl From<SsoStateRow> for SsoLoginState {
    fn from(r: SsoStateRow) -> Self {
        SsoLoginState {
            id: r.id,
            organization_id: r.organization_id,
            redirect_uri: r.redirect_uri,
            client_id: r.client_id,
            pkce_verifier: r.pkce_verifier,
            nonce: r.nonce,
            request_id: r.request_id,
            browser_token_hash: r.browser_token_hash,
            flow_id: r.flow_id,
            reauth_session_id: r.reauth_session_id,
            reauth_purpose: r.reauth_purpose,
            test_target: r.test_target,
            test_version: r.test_version,
            test_actor_id: r.test_actor_id,
            test_setup_link_id: r.test_setup_link_id,
            created_at: r.created_at,
            expires_at: r.expires_at,
        }
    }
}

// ── Shared statements ───────────────────────────────────────────────

/// Insert an organization row (kind, hierarchy columns and all) and its domain mappings.
async fn insert_organization(
    conn: &mut PgConnection,
    secrets: &SecretBox,
    org: &Organization,
) -> Result<()> {
    let sso_config = seal_sso_config(secrets, org)?;
    sqlx::query(
        "INSERT INTO organizations (id, name, slug, domains, sso_config, settings, \
             created_at, updated_at, owner_id, kind, parent_id, path, custom_data, branding, \
             status, enterprise_started_at) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15, \
                 CASE WHEN $5::jsonb IS NOT NULL AND $5::jsonb <> 'null'::jsonb THEN NOW() END)",
    )
    .bind(org.id)
    .bind(&org.name)
    .bind(&org.slug)
    .bind(serde_json::to_value(&org.domains).unwrap_or_default())
    .bind(sso_config)
    .bind(serde_json::to_value(&org.settings).unwrap_or_default())
    .bind(org.created_at)
    .bind(org.updated_at)
    .bind(org.owner_id)
    .bind(org.kind.as_str())
    .bind(org.parent_id)
    .bind(&org.path)
    .bind(&org.custom_data)
    .bind(&org.branding)
    .bind(org.status.as_str())
    .execute(&mut *conn)
    .await
    .map_err(|e| {
        if is_unique_violation(&e) {
            Error::Validation("Slug already taken".to_string())
        } else {
            Error::Storage(format!("Failed to create organization: {}", e))
        }
    })?;

    // Insert domain mappings
    for domain in &org.domains {
        let _ = sqlx::query(
            "INSERT INTO org_domains (domain, organization_id) VALUES ($1, $2) \
                 ON CONFLICT (domain) DO UPDATE SET organization_id = $2",
        )
        .bind(domain)
        .bind(org.id)
        .execute(&mut *conn)
        .await;
    }
    Ok(())
}

/// The tail of every insert into `organization_member_roles` that a person wrote (the console,
/// an invitation, the operator's backend, an ownership transfer). A role row has one provenance: a `manual`
/// write upgrades an `idp` row to `manual` and touches nothing else, so a write that changes
/// nothing fires no `authz_outbox` trigger (the trigger fires on any `UPDATE`).
pub(crate) const MANUAL_ROLE_CONFLICT: &str = "ON CONFLICT (organization_id, user_id, role_id) \
     DO UPDATE SET granted_via = 'manual' \
     WHERE organization_member_roles.granted_via <> 'manual'";

/// Keep the `owner` and `admin` rows of `organization_member_roles` in step with the legacy
/// one-role text column. Other roles the member holds are left alone. The legacy `roles`
/// array (read by the token claims) is not touched here.
async fn mirror_legacy_role(
    conn: &mut PgConnection,
    org_id: Uuid,
    user_id: Uuid,
    role: MemberRole,
) -> Result<()> {
    let ctx = |e: sqlx::Error| Error::Storage(format!("Failed to sync member roles: {}", e));
    sqlx::query(
        "DELETE FROM organization_member_roles mr USING roles r \
             WHERE mr.role_id = r.id AND mr.organization_id = $1 AND mr.user_id = $2 \
             AND r.name IN ('owner', 'admin')",
    )
    .bind(org_id)
    .bind(user_id)
    .execute(&mut *conn)
    .await
    .map_err(ctx)?;
    if matches!(role, MemberRole::Owner | MemberRole::Admin) {
        let sql = format!(
            "INSERT INTO organization_member_roles (organization_id, user_id, role_id) \
                 SELECT $1, $2, r.id FROM roles r JOIN organizations o ON o.id = $1 \
                 WHERE r.name = $3 AND r.org_type = {ORG_TEMPLATE_SQL} \
                 {MANUAL_ROLE_CONFLICT}"
        );
        sqlx::query(&sql)
            .bind(org_id)
            .bind(user_id)
            .bind(role_to_str(role))
            .execute(&mut *conn)
            .await
            .map_err(ctx)?;
    }
    Ok(())
}

/// Check that every id is a template role (`roles.org_type` set). Returns the ids sorted and
/// de-duplicated.
async fn checked_role_ids(conn: &mut PgConnection, ids: &[Uuid]) -> Result<Vec<Uuid>> {
    let mut ids = ids.to_vec();
    ids.sort();
    ids.dedup();
    let found: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM roles WHERE id = ANY($1) AND org_type IS NOT NULL")
            .bind(&ids)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| Error::Storage(format!("Failed to check roles: {}", e)))?;
    if found.0 as usize != ids.len() {
        return Err(Error::Validation("Unknown organization role".to_string()));
    }
    Ok(ids)
}

/// Write the legacy `role` text and `roles` array of a membership from its
/// `organization_member_roles` rows, so token claims (which read the array) follow. The array
/// lists owner, then admin, then the rest alphabetically; `role` is owner, admin or member.
pub(crate) async fn sync_legacy_member_columns(
    conn: &mut PgConnection,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<()> {
    sqlx::query(
        "UPDATE organization_members om SET \
             roles = COALESCE((SELECT jsonb_agg(x.name ORDER BY x.rank, x.name) FROM ( \
                 SELECT r.name, CASE r.name WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END AS rank \
                 FROM organization_member_roles mr JOIN roles r ON r.id = mr.role_id \
                 WHERE mr.organization_id = om.organization_id AND mr.user_id = om.user_id) x), \
                 '[]'::jsonb), \
             role = CASE \
                 WHEN EXISTS (SELECT 1 FROM organization_member_roles mr JOIN roles r ON r.id = mr.role_id \
                     WHERE mr.organization_id = om.organization_id AND mr.user_id = om.user_id \
                     AND r.name = 'owner') THEN 'owner' \
                 WHEN EXISTS (SELECT 1 FROM organization_member_roles mr JOIN roles r ON r.id = mr.role_id \
                     WHERE mr.organization_id = om.organization_id AND mr.user_id = om.user_id \
                     AND r.name = 'admin') THEN 'admin' \
                 ELSE 'member' END \
             WHERE om.organization_id = $1 AND om.user_id = $2",
    )
    .bind(org_id)
    .bind(user_id)
    .execute(&mut *conn)
    .await
    .map_err(|e| Error::Storage(format!("Failed to sync member roles: {}", e)))?;
    Ok(())
}

// ── String conversions ──────────────────────────────────────────────

fn role_to_str(r: MemberRole) -> &'static str {
    match r {
        MemberRole::Owner => "owner",
        MemberRole::Admin => "admin",
        MemberRole::Member => "member",
    }
}

fn str_to_role(s: &str) -> MemberRole {
    match s {
        "owner" => MemberRole::Owner,
        "admin" => MemberRole::Admin,
        _ => MemberRole::Member,
    }
}

fn verification_method_to_str(m: &VerificationMethod) -> &'static str {
    match m {
        VerificationMethod::DnsText => "dns_text",
        VerificationMethod::DnsCname => "dns_cname",
        VerificationMethod::HttpFile => "http_file",
    }
}

fn str_to_verification_method(s: &str) -> VerificationMethod {
    match s {
        "dns_text" => VerificationMethod::DnsText,
        "dns_cname" => VerificationMethod::DnsCname,
        "http_file" => VerificationMethod::HttpFile,
        _ => VerificationMethod::DnsText,
    }
}
