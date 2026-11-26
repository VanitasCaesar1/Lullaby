//! Custom roles per organization (design `console-team-roles-and-custom-roles.md`, Part B, row
//! OR1; migration 095).
//!
//! A custom role is a named bundle of scopes from the `organization_scopes` registry that one
//! organization defines for itself. It lives in its own three tables, never in `roles`, so no
//! query that reads template roles (`roles.org_type IS NOT NULL`) can return one, and the
//! composite foreign key of `organization_member_custom_roles` lets only a member of an
//! organization hold that organization's roles.
//!
//! This store owns the rules that depend on database state and must hold under concurrency:
//! the vocabulary (a scope must be held by at least one template role of the organization's own
//! template), the 20-role cap (counted after locking the organization row), slug uniqueness,
//! the optimistic `version`, and refusing to delete a held role. Who may do what (the editor's
//! own scopes, role authority, the step-up proof) is the handler's, because it needs the
//! caller. A custom role is a bundle of scopes and nothing else: it is never a seat.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool};
use treato_common::Error;
use uuid::Uuid;

use crate::organizations::ORG_TEMPLATE_SQL;

/// Custom roles one organization may have.
pub const MAX_CUSTOM_ROLES_PER_ORG: usize = 20;
/// Scopes one custom role may carry. The registry is smaller; the bound is the contract.
pub const MAX_SCOPES_PER_ROLE: usize = 12;

/// Administrative scopes: whoever holds one manages the organization, hands out power or spends
/// its money. A role that carries one needs role authority and a step-up proof to write or give,
/// is never granted by an automatic path, and makes its holder a privileged account. The one
/// list: the handlers' `ADMIN_SCOPES` is this array, and the SQL that classifies accounts reads
/// it too.
pub const ADMIN_SCOPE_NAMES: [&str; 4] = [
    "org:members:write",
    "org:settings:write",
    "org:billing:write",
    // Standing credentials (Wave 4): API keys and machine apps.
    "org:credentials:write",
];

/// Slugs no custom role may take: every template role name, so a custom role can never read as
/// an `owner`, `admin`, `doctor` or any other template role. A slug may not start with `custom`
/// either (the wire name is `custom:<slug>`).
pub const RESERVED_SLUGS: [&str; 13] = [
    "owner",
    "admin",
    "doctor",
    "nurse",
    "receptionist",
    "lab_tech",
    "pharmacist",
    "staff",
    "viewer",
    "billing",
    "campaign_manager",
    "analyst",
    "billing_admin",
];

/// A custom role with its scopes and how many members hold it.
#[derive(Debug, Clone, PartialEq)]
pub struct CustomRole {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub slug: String,
    pub display_name: String,
    pub description: Option<String>,
    pub version: i64,
    /// Scope names, sorted.
    pub scopes: Vec<String>,
    /// Members holding the role, whatever their status.
    pub member_count: i64,
    pub created_by: Option<Uuid>,
    pub updated_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// A step-up proof for the store to spend **in the transaction of the write it guards**, after
/// every check that can still refuse the write and just before the commit: a refusal (a taken
/// slug, a full organization, a held role, a stale version) rolls the spend back with the rest,
/// so the caller's proof is used up by a change that happened and by nothing else.
#[derive(Debug, Clone, Copy)]
pub struct ProofSpend<'a> {
    /// `false` when the console step-up guard is off: nothing is spent.
    pub required: bool,
    /// Hash of the proof the request carried, `None` when it carried none.
    pub token_hash: Option<&'a str>,
    pub user_id: Uuid,
    /// The session the caller's token is bound to, `None` when it names none.
    pub session_id: Option<Uuid>,
    pub purpose: &'a str,
}

impl ProofSpend<'_> {
    async fn spend_in(&self, pool: &PgPool, conn: &mut PgConnection) -> Result<(), RoleError> {
        if !self.required {
            return Ok(());
        }
        let (Some(hash), Some(session)) = (self.token_hash, self.session_id) else {
            return Err(RoleError::StepUpRequired);
        };
        // Spending a proof reads no sealed column, so no master keys are needed here.
        let spent = crate::health::HealthStore::new(
            pool.clone(),
            std::sync::Arc::new(treato_common::SecretBox::disabled()),
        )
        .consume_step_up_proof_in(conn, hash, self.user_id, session, self.purpose)
        .await?;
        if spent.is_none() {
            return Err(RoleError::StepUpRequired);
        }
        tracing::info!(user_id = %self.user_id, purpose = self.purpose, "step-up proof spent");
        Ok(())
    }
}

/// Whether a write that gives or takes away custom roles may touch one that holds an
/// administrative scope (`ADMIN_SCOPE_NAMES`). The caller decides that from a read taken before
/// the write, so the store asks again under a lock on the roles themselves (`FOR SHARE`, which an
/// edit of the role's scopes conflicts with): a role that became administrative in between is
/// `AdministrativeRole` unless the caller had role authority and a proof for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminRoles {
    /// The caller passed role authority and a proof for an administrative change.
    Allow,
    /// The caller did not, because by their read no role in the change was administrative.
    Refuse,
}

/// What a member's role list shows of a custom role.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct CustomRoleRef {
    pub id: Uuid,
    pub slug: String,
    pub display_name: String,
}

#[derive(Debug, Clone, Copy)]
pub struct NewCustomRole<'a> {
    pub organization_id: Uuid,
    pub slug: &'a str,
    pub display_name: &'a str,
    pub description: Option<&'a str>,
    pub scopes: &'a [String],
    pub actor: Option<Uuid>,
}

/// A partial update: `None` leaves a field alone. `description: Some(None)` clears it.
#[derive(Debug, Clone, Copy, Default)]
pub struct UpdateCustomRole<'a> {
    pub display_name: Option<&'a str>,
    pub description: Option<Option<&'a str>>,
    pub scopes: Option<&'a [String]>,
    pub actor: Option<Uuid>,
}

/// An update's result: the role as saved and the scope names it gained and lost.
#[derive(Debug, Clone, PartialEq)]
pub struct RoleChange {
    pub role: CustomRole,
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum RoleError {
    /// Not 2 to 40 characters of lower-case letters, digits and single hyphens.
    #[error("invalid slug")]
    InvalidSlug,
    /// A template role name, or a slug starting with `custom`.
    #[error("reserved slug")]
    ReservedSlug,
    #[error("invalid display name or description")]
    InvalidName,
    /// A scope that is not in the organization's vocabulary.
    #[error("scope {0} is not available to this organization")]
    InvalidScope(String),
    #[error("a role needs at least one scope")]
    NoScopes,
    #[error("a role may carry at most {MAX_SCOPES_PER_ROLE} scopes")]
    TooManyScopes,
    #[error("slug already used in this organization")]
    SlugTaken,
    #[error("the organization has {MAX_CUSTOM_ROLES_PER_ORG} custom roles already")]
    RoleLimit,
    #[error("no such organization")]
    OrganizationNotFound,
    /// No such role in this organization (a role of another organization is the same answer).
    #[error("no such role")]
    NotFound,
    #[error("not a member of this organization")]
    NotAMember,
    /// A member keeps at least one role, of either kind.
    #[error("at least one role is required")]
    RolesRequired,
    /// The role is not at the version the caller saw.
    #[error("the role changed since it was read")]
    VersionMismatch { current: i64 },
    /// Members hold the role.
    #[error("the role is held by {count} member(s)")]
    InUse { count: i64 },
    /// A role in the change holds an administrative scope and the caller was not cleared for one
    /// (see [`AdminRoles`]).
    #[error("an administrative role needs role authority")]
    AdministrativeRole,
    /// The step-up proof the write needs is missing or cannot be spent (see [`ProofSpend`]).
    #[error("a step-up proof is required")]
    StepUpRequired,
    #[error(transparent)]
    Storage(#[from] Error),
}

fn db(what: &'static str) -> impl Fn(sqlx::Error) -> RoleError {
    move |e| RoleError::Storage(Error::Storage(format!("Failed to {what}: {e}")))
}

fn sql_state(e: &sqlx::Error) -> Option<String> {
    e.as_database_error()
        .and_then(|d| d.code())
        .map(|c| c.to_string())
}

/// Check a slug, display name and description against the rules the migration's checks also
/// enforce, plus the reserved names the checks cannot.
pub fn validate_fields(
    slug: &str,
    display_name: &str,
    description: Option<&str>,
) -> Result<(), RoleError> {
    let len = slug.chars().count();
    let shaped = (2..=40).contains(&len)
        && slug
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !slug.starts_with('-')
        && !slug.ends_with('-')
        && !slug.contains("--");
    if !shaped {
        return Err(RoleError::InvalidSlug);
    }
    if slug.starts_with("custom") || RESERVED_SLUGS.contains(&slug) {
        return Err(RoleError::ReservedSlug);
    }
    validate_text(display_name, description)
}

fn validate_text(display_name: &str, description: Option<&str>) -> Result<(), RoleError> {
    if !(1..=60).contains(&display_name.chars().count()) {
        return Err(RoleError::InvalidName);
    }
    if description.is_some_and(|d| d.chars().count() > 300) {
        return Err(RoleError::InvalidName);
    }
    Ok(())
}

/// Sorted, de-duplicated scope names within the 1 to 12 bound.
fn normalise_scopes(scopes: &[String]) -> Result<Vec<String>, RoleError> {
    let mut names = scopes.to_vec();
    names.sort();
    names.dedup();
    if names.is_empty() {
        return Err(RoleError::NoScopes);
    }
    if names.len() > MAX_SCOPES_PER_ROLE {
        return Err(RoleError::TooManyScopes);
    }
    Ok(names)
}

const ROLE_SELECT: &str = "SELECT cr.id, cr.organization_id, cr.slug, cr.display_name, \
     cr.description, cr.version, cr.created_by, cr.updated_by, cr.created_at, cr.updated_at, \
     COALESCE((SELECT array_agg(s.name ORDER BY s.name) \
         FROM organization_custom_role_scopes crs \
         JOIN organization_scopes s ON s.id = crs.scope_id \
         WHERE crs.custom_role_id = cr.id), ARRAY[]::TEXT[]) AS scopes, \
     (SELECT COUNT(*) FROM organization_member_custom_roles h \
         WHERE h.custom_role_id = cr.id) AS member_count \
     FROM organization_custom_roles cr";

#[derive(sqlx::FromRow)]
struct RoleRow {
    id: Uuid,
    organization_id: Uuid,
    slug: String,
    display_name: String,
    description: Option<String>,
    version: i64,
    created_by: Option<Uuid>,
    updated_by: Option<Uuid>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    scopes: Vec<String>,
    member_count: i64,
}

impl From<RoleRow> for CustomRole {
    fn from(r: RoleRow) -> Self {
        Self {
            id: r.id,
            organization_id: r.organization_id,
            slug: r.slug,
            display_name: r.display_name,
            description: r.description,
            version: r.version,
            scopes: r.scopes,
            member_count: r.member_count,
            created_by: r.created_by,
            updated_by: r.updated_by,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

async fn load_in(
    conn: &mut PgConnection,
    org_id: Uuid,
    role_id: Uuid,
) -> Result<Option<CustomRole>, RoleError> {
    let sql = format!("{ROLE_SELECT} WHERE cr.organization_id = $1 AND cr.id = $2");
    let row = sqlx::query_as::<_, RoleRow>(&sql)
        .bind(org_id)
        .bind(role_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(db("load a custom role"))?;
    Ok(row.map(Into::into))
}

/// Lock the organization row (so concurrent creates and deletes of its roles take turns).
async fn lock_org(conn: &mut PgConnection, org_id: Uuid) -> Result<(), RoleError> {
    let found: Option<(Uuid,)> =
        sqlx::query_as("SELECT id FROM organizations WHERE id = $1 FOR NO KEY UPDATE")
            .bind(org_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(db("lock the organization"))?;
    found.map(|_| ()).ok_or(RoleError::OrganizationNotFound)
}

/// The ids of `names` when every one is in the organization's vocabulary, else the first name
/// that is not.
async fn scope_ids(
    conn: &mut PgConnection,
    org_id: Uuid,
    names: &[String],
) -> Result<Vec<(Uuid, String)>, RoleError> {
    let sql = format!(
        "SELECT DISTINCT s.id, s.name FROM organizations o \
           JOIN roles r ON r.org_type = {ORG_TEMPLATE_SQL} \
           JOIN organization_role_scopes rs ON rs.org_role_id = r.id \
           JOIN organization_scopes s ON s.id = rs.scope_id \
          WHERE o.id = $1 AND s.name = ANY($2)"
    );
    let found: Vec<(Uuid, String)> = sqlx::query_as(&sql)
        .bind(org_id)
        .bind(names)
        .fetch_all(&mut *conn)
        .await
        .map_err(db("check the scope vocabulary"))?;
    if let Some(missing) = names.iter().find(|n| !found.iter().any(|(_, f)| f == *n)) {
        return Err(RoleError::InvalidScope(missing.clone()));
    }
    Ok(found)
}

pub struct CustomRoleStore {
    pool: PgPool,
}

impl CustomRoleStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The scope names a custom role of this organization may carry: those held by at least one
    /// template role of the organization's own template (`company` organizations use
    /// `advertiser_org`, the rest `clinic`). Sorted; empty for an unknown organization.
    pub async fn vocabulary(&self, org_id: Uuid) -> Result<Vec<String>, RoleError> {
        let sql = format!(
            "SELECT DISTINCT s.name FROM organizations o \
               JOIN roles r ON r.org_type = {ORG_TEMPLATE_SQL} \
               JOIN organization_role_scopes rs ON rs.org_role_id = r.id \
               JOIN organization_scopes s ON s.id = rs.scope_id \
              WHERE o.id = $1 ORDER BY s.name"
        );
        sqlx::query_scalar(&sql)
            .bind(org_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db("read the scope vocabulary"))
    }

    /// Create a role. One transaction: the organization row is locked, the roles it has are
    /// counted (so two concurrent creates cannot make 21), the scopes are checked against the
    /// vocabulary, then the role and its scopes are written.
    pub async fn create(&self, new: &NewCustomRole<'_>) -> Result<CustomRole, RoleError> {
        self.create_spending(new, None).await
    }

    /// [`Self::create`], spending `proof` in the same transaction after the last check.
    pub async fn create_spending(
        &self,
        new: &NewCustomRole<'_>,
        proof: Option<&ProofSpend<'_>>,
    ) -> Result<CustomRole, RoleError> {
        validate_fields(new.slug, new.display_name, new.description)?;
        let scopes = normalise_scopes(new.scopes)?;
        let mut tx = self.pool.begin().await.map_err(db("start a transaction"))?;
        lock_org(&mut tx, new.organization_id).await?;
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM organization_custom_roles WHERE organization_id = $1",
        )
        .bind(new.organization_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db("count custom roles"))?;
        if count as usize >= MAX_CUSTOM_ROLES_PER_ORG {
            return Err(RoleError::RoleLimit);
        }
        let ids = scope_ids(&mut tx, new.organization_id, &scopes).await?;
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO organization_custom_roles \
                 (organization_id, slug, display_name, description, created_by, updated_by) \
             VALUES ($1, $2, $3, $4, $5, $5) RETURNING id",
        )
        .bind(new.organization_id)
        .bind(new.slug)
        .bind(new.display_name)
        .bind(new.description)
        .bind(new.actor)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| {
            if sql_state(&e).as_deref() == Some("23505") {
                RoleError::SlugTaken
            } else {
                db("create a custom role")(e)
            }
        })?;
        let scope_ids: Vec<Uuid> = ids.iter().map(|(id, _)| *id).collect();
        sqlx::query(
            "INSERT INTO organization_custom_role_scopes (custom_role_id, scope_id) \
             SELECT $1, s FROM unnest($2::uuid[]) AS s",
        )
        .bind(id)
        .bind(&scope_ids)
        .execute(&mut *tx)
        .await
        .map_err(db("write the role's scopes"))?;
        let role = load_in(&mut tx, new.organization_id, id)
            .await?
            .ok_or(RoleError::NotFound)?;
        if let Some(proof) = proof {
            proof.spend_in(&self.pool, &mut tx).await?;
        }
        tx.commit().await.map_err(db("commit a custom role"))?;
        Ok(role)
    }

    /// Change a role, only when it is still at `expected_version`. A change of scopes bumps
    /// `users.authz_version` of every holder in the same transaction, so a gateway knows their
    /// tokens' scopes are stale; a rename alone does not.
    pub async fn update(
        &self,
        org_id: Uuid,
        role_id: Uuid,
        expected_version: i64,
        change: &UpdateCustomRole<'_>,
    ) -> Result<RoleChange, RoleError> {
        self.update_spending(org_id, role_id, expected_version, change, None)
            .await
    }

    /// [`Self::update`], spending `proof` in the same transaction after the last check.
    pub async fn update_spending(
        &self,
        org_id: Uuid,
        role_id: Uuid,
        expected_version: i64,
        change: &UpdateCustomRole<'_>,
        proof: Option<&ProofSpend<'_>>,
    ) -> Result<RoleChange, RoleError> {
        if let Some(name) = change.display_name {
            validate_text(name, None)?;
        }
        if let Some(Some(d)) = change.description {
            validate_text("x", Some(d))?;
        }
        let wanted = change.scopes.map(normalise_scopes).transpose()?;
        let mut tx = self.pool.begin().await.map_err(db("start a transaction"))?;
        let current: Option<i64> = sqlx::query_scalar(
            "SELECT version FROM organization_custom_roles \
              WHERE organization_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(org_id)
        .bind(role_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db("lock a custom role"))?;
        let Some(current) = current else {
            return Err(RoleError::NotFound);
        };
        if current != expected_version {
            return Err(RoleError::VersionMismatch { current });
        }
        let before: Vec<String> = sqlx::query_scalar(
            "SELECT s.name FROM organization_custom_role_scopes crs \
               JOIN organization_scopes s ON s.id = crs.scope_id \
              WHERE crs.custom_role_id = $1 ORDER BY s.name",
        )
        .bind(role_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(db("read the role's scopes"))?;
        let (mut added, mut removed) = (Vec::new(), Vec::new());
        if let Some(wanted) = &wanted {
            let ids = scope_ids(&mut tx, org_id, wanted).await?;
            added = wanted
                .iter()
                .filter(|n| !before.contains(n))
                .cloned()
                .collect();
            removed = before
                .iter()
                .filter(|n| !wanted.contains(n))
                .cloned()
                .collect();
            let keep: Vec<Uuid> = ids.iter().map(|(id, _)| *id).collect();
            sqlx::query(
                "DELETE FROM organization_custom_role_scopes \
                  WHERE custom_role_id = $1 AND scope_id <> ALL($2)",
            )
            .bind(role_id)
            .bind(&keep)
            .execute(&mut *tx)
            .await
            .map_err(db("remove the role's scopes"))?;
            sqlx::query(
                "INSERT INTO organization_custom_role_scopes (custom_role_id, scope_id) \
                 SELECT $1, s FROM unnest($2::uuid[]) AS s ON CONFLICT DO NOTHING",
            )
            .bind(role_id)
            .bind(&keep)
            .execute(&mut *tx)
            .await
            .map_err(db("add the role's scopes"))?;
        }
        sqlx::query(
            "UPDATE organization_custom_roles SET \
                 display_name = COALESCE($3, display_name), \
                 description = CASE WHEN $4 THEN $5 ELSE description END, \
                 version = version + 1, updated_by = $6, updated_at = NOW() \
              WHERE organization_id = $1 AND id = $2",
        )
        .bind(org_id)
        .bind(role_id)
        .bind(change.display_name)
        .bind(change.description.is_some())
        .bind(change.description.flatten())
        .bind(change.actor)
        .execute(&mut *tx)
        .await
        .map_err(db("update a custom role"))?;
        if !added.is_empty() || !removed.is_empty() {
            sqlx::query(
                "UPDATE users SET authz_version = authz_version + 1 WHERE id IN ( \
                     SELECT user_id FROM organization_member_custom_roles \
                      WHERE custom_role_id = $1)",
            )
            .bind(role_id)
            .execute(&mut *tx)
            .await
            .map_err(db("mark the holders' tokens stale"))?;
        }
        let role = load_in(&mut tx, org_id, role_id)
            .await?
            .ok_or(RoleError::NotFound)?;
        if let Some(proof) = proof {
            proof.spend_in(&self.pool, &mut tx).await?;
        }
        tx.commit().await.map_err(db("commit a custom role"))?;
        Ok(RoleChange {
            role,
            added,
            removed,
        })
    }

    /// Delete a role nobody holds; returns it as it was. `InUse` with the holder count when
    /// members hold it (counted in this transaction after locking the organization row; the
    /// holder foreign key refuses a holder that slips in anyway). With `expected_version` the
    /// role must still be at that version once locked (`VersionMismatch`), so a caller who
    /// decided who may delete it from a read of the role is not answered from a role that has
    /// changed since (an edit that made it administrative).
    pub async fn delete(
        &self,
        org_id: Uuid,
        role_id: Uuid,
        expected_version: Option<i64>,
    ) -> Result<CustomRole, RoleError> {
        self.delete_spending(org_id, role_id, expected_version, None)
            .await
    }

    /// [`Self::delete`], spending `proof` in the same transaction after the last check.
    pub async fn delete_spending(
        &self,
        org_id: Uuid,
        role_id: Uuid,
        expected_version: Option<i64>,
        proof: Option<&ProofSpend<'_>>,
    ) -> Result<CustomRole, RoleError> {
        let mut tx = self.pool.begin().await.map_err(db("start a transaction"))?;
        lock_org(&mut tx, org_id).await?;
        sqlx::query(
            "SELECT id FROM organization_custom_roles \
              WHERE organization_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(org_id)
        .bind(role_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db("lock a custom role"))?;
        let role = load_in(&mut tx, org_id, role_id)
            .await?
            .ok_or(RoleError::NotFound)?;
        if expected_version.is_some_and(|v| v != role.version) {
            return Err(RoleError::VersionMismatch {
                current: role.version,
            });
        }
        if role.member_count > 0 {
            return Err(RoleError::InUse {
                count: role.member_count,
            });
        }
        sqlx::query("DELETE FROM organization_custom_roles WHERE organization_id = $1 AND id = $2")
            .bind(org_id)
            .bind(role_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                if sql_state(&e).as_deref() == Some("23503") {
                    RoleError::InUse { count: 1 }
                } else {
                    db("delete a custom role")(e)
                }
            })?;
        if let Some(proof) = proof {
            proof.spend_in(&self.pool, &mut tx).await?;
        }
        tx.commit()
            .await
            .map_err(db("commit a custom role delete"))?;
        Ok(role)
    }

    /// One role of the organization. A role of another organization is `None`.
    pub async fn get(&self, org_id: Uuid, role_id: Uuid) -> Result<Option<CustomRole>, RoleError> {
        let mut conn = self.pool.acquire().await.map_err(db("get a connection"))?;
        load_in(&mut conn, org_id, role_id).await
    }

    /// The organization's roles, by slug.
    pub async fn list(&self, org_id: Uuid) -> Result<Vec<CustomRole>, RoleError> {
        let sql = format!("{ROLE_SELECT} WHERE cr.organization_id = $1 ORDER BY cr.slug");
        let rows = sqlx::query_as::<_, RoleRow>(&sql)
            .bind(org_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db("list custom roles"))?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    /// The listed roles of the organization (ids of other organizations are left out).
    pub async fn get_many(&self, org_id: Uuid, ids: &[Uuid]) -> Result<Vec<CustomRole>, RoleError> {
        let sql = format!(
            "{ROLE_SELECT} WHERE cr.organization_id = $1 AND cr.id = ANY($2) ORDER BY cr.slug"
        );
        let rows = sqlx::query_as::<_, RoleRow>(&sql)
            .bind(org_id)
            .bind(ids)
            .fetch_all(&self.pool)
            .await
            .map_err(db("load custom roles"))?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    /// Distinct scope names of the listed custom roles of the organization (the sibling of
    /// `OrganizationStore::scopes_for_roles`, which takes template ids). Ids of other
    /// organizations contribute nothing.
    pub async fn scopes_for_roles(
        &self,
        org_id: Uuid,
        ids: &[Uuid],
    ) -> Result<Vec<String>, RoleError> {
        sqlx::query_scalar(
            "SELECT DISTINCT s.name FROM organization_custom_roles cr \
               JOIN organization_custom_role_scopes crs ON crs.custom_role_id = cr.id \
               JOIN organization_scopes s ON s.id = crs.scope_id \
              WHERE cr.organization_id = $1 AND cr.id = ANY($2) ORDER BY s.name",
        )
        .bind(org_id)
        .bind(ids)
        .fetch_all(&self.pool)
        .await
        .map_err(db("load custom role scopes"))
    }

    /// The custom roles a member holds in the organization, by slug.
    pub async fn member_roles(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<Vec<CustomRoleRef>, RoleError> {
        sqlx::query_as(
            "SELECT cr.id, cr.slug, cr.display_name FROM organization_member_custom_roles h \
               JOIN organization_custom_roles cr \
                 ON cr.organization_id = h.organization_id AND cr.id = h.custom_role_id \
              WHERE h.organization_id = $1 AND h.user_id = $2 ORDER BY cr.slug",
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db("list a member's custom roles"))
    }

    /// Whether the member holds a custom role with an administrative scope in the organization.
    pub async fn holds_administrative(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<bool, RoleError> {
        let names: Vec<String> = ADMIN_SCOPE_NAMES.iter().map(|s| s.to_string()).collect();
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM organization_member_custom_roles h \
                              JOIN organization_custom_role_scopes crs \
                                ON crs.custom_role_id = h.custom_role_id \
                              JOIN organization_scopes s ON s.id = crs.scope_id \
                             WHERE h.organization_id = $1 AND h.user_id = $2 \
                               AND s.name = ANY($3))",
        )
        .bind(org_id)
        .bind(user_id)
        .bind(&names)
        .fetch_one(&self.pool)
        .await
        .map_err(db("check a member's custom roles"))
    }

    /// Make the member's custom roles exactly `ids`, in the caller's transaction (which holds
    /// the member row lock). Every id must be a role of `org_id`, else `NotFound`; a missing
    /// membership is `NotAMember`. An empty list removes them all.
    ///
    /// The roles being given or taken away are locked `FOR SHARE` first (in id order), so an edit
    /// of one waits for this write and this write sees the edit once it is committed; with
    /// [`AdminRoles::Refuse`] a role that holds an administrative scope then is
    /// `AdministrativeRole`, whatever the caller read before. The lock also keeps a role from
    /// being deleted under the insert.
    pub async fn set_member_roles_in(
        conn: &mut PgConnection,
        org_id: Uuid,
        user_id: Uuid,
        ids: &[Uuid],
        granted_by: Option<Uuid>,
        admin: AdminRoles,
    ) -> Result<(), RoleError> {
        let mut ids = ids.to_vec();
        ids.sort();
        ids.dedup();
        let held: Vec<Uuid> = sqlx::query_scalar(
            "SELECT custom_role_id FROM organization_member_custom_roles \
              WHERE organization_id = $1 AND user_id = $2",
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(db("read the member's custom roles"))?;
        let mut touched = ids.clone();
        touched.extend(held.iter().copied());
        touched.sort();
        touched.dedup();
        let locked: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM organization_custom_roles \
              WHERE organization_id = $1 AND id = ANY($2) ORDER BY id FOR SHARE",
        )
        .bind(org_id)
        .bind(&touched)
        .fetch_all(&mut *conn)
        .await
        .map_err(db("lock custom roles"))?;
        if ids.iter().any(|id| !locked.contains(id)) {
            return Err(RoleError::NotFound);
        }
        if admin == AdminRoles::Refuse {
            let changed: Vec<Uuid> = touched
                .iter()
                .filter(|id| ids.contains(id) != held.contains(id))
                .copied()
                .collect();
            let names: Vec<String> = ADMIN_SCOPE_NAMES.iter().map(|s| s.to_string()).collect();
            let administrative: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM organization_custom_role_scopes crs \
                                  JOIN organization_scopes s ON s.id = crs.scope_id \
                                 WHERE crs.custom_role_id = ANY($1) AND s.name = ANY($2))",
            )
            .bind(&changed)
            .bind(&names)
            .fetch_one(&mut *conn)
            .await
            .map_err(db("check custom roles for administrative scopes"))?;
            if administrative {
                return Err(RoleError::AdministrativeRole);
            }
        }
        sqlx::query(
            "DELETE FROM organization_member_custom_roles \
              WHERE organization_id = $1 AND user_id = $2 AND custom_role_id <> ALL($3)",
        )
        .bind(org_id)
        .bind(user_id)
        .bind(&ids)
        .execute(&mut *conn)
        .await
        .map_err(db("remove custom roles"))?;
        sqlx::query(
            "INSERT INTO organization_member_custom_roles \
                 (organization_id, user_id, custom_role_id, granted_by) \
             SELECT $1, $2, r, $4 FROM unnest($3::uuid[]) AS r ON CONFLICT DO NOTHING",
        )
        .bind(org_id)
        .bind(user_id)
        .bind(&ids)
        .bind(granted_by)
        .execute(&mut *conn)
        .await
        .map_err(|e| {
            if sql_state(&e).as_deref() == Some("23503") {
                RoleError::NotAMember
            } else {
                db("give custom roles")(e)
            }
        })?;
        Ok(())
    }

    /// [`Self::set_member_roles_in`] in its own transaction, with the member row locked, and no
    /// question asked about administrative roles ([`AdminRoles::Allow`]): for the callers that
    /// have decided that themselves.
    pub async fn set_member_roles(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        ids: &[Uuid],
        granted_by: Option<Uuid>,
    ) -> Result<(), RoleError> {
        let mut tx = self.pool.begin().await.map_err(db("start a transaction"))?;
        let member: Option<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM organization_members WHERE organization_id = $1 AND user_id = $2 \
             FOR UPDATE",
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db("lock the member"))?;
        if member.is_none() {
            return Err(RoleError::NotAMember);
        }
        Self::set_member_roles_in(&mut tx, org_id, user_id, ids, granted_by, AdminRoles::Allow)
            .await?;
        tx.commit().await.map_err(db("commit custom roles"))?;
        Ok(())
    }
}
