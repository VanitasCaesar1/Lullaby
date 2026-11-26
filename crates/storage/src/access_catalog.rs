//! The access catalog: which global roles, organization scopes and organization template roles
//! exist, and which scopes each template role holds. An operator manages it through the console
//! (`/admin/global-roles`, `/admin/organization-scopes`, `/admin/organization-roles`); before
//! this store it took SQL.
//!
//! What it holds
//!   global roles      `roles` rows with `org_type IS NULL`: names apps read from the token's
//!                     `global_roles` claim. Granted by machine clients through the directory
//!                     (`global_roles:write`).
//!   org scopes        `organization_scopes`: the permission vocabulary of organizations.
//!   template roles    `roles` rows of the one template every organization uses
//!                     ([`ORG_TEMPLATE`]), with their scopes in `organization_role_scopes`. An
//!                     organization's custom roles may carry only scopes a template role holds.
//!
//! Rules this store owns (they depend on database state and must hold under concurrency)
//!   - Built-in rows (`roles.is_system`, the five built-in scopes) are never deleted or renamed;
//!     Lullaby's own code checks them by name. Their text may change.
//!   - `owner` always holds every built-in scope, so an organization can always be managed.
//!   - Nothing in use is deleted: a global role somebody holds, a template role a member holds
//!     (or that an auto-join rule, a directory group mapping or a pending invitation names), a
//!     scope a custom role carries. The caller takes the uses away first.
//!   - A scope a custom role carries keeps at least one template role holding it.
//!   - An administrative scope is never added to a template role that a directory group
//!     mapping or a pending invitation hands out: those were checked against the role's scopes
//!     when they were made.
//!
//! Every write takes one transaction-scoped advisory lock ([`CATALOG_LOCK`]), so writes to the
//! catalog are serialized (caps, uniqueness of a global role's name, which `UNIQUE (name,
//! org_type)` cannot give for `NULL`). A write that changes what a template role grants bumps
//! `users.authz_version` of every holder in the same transaction.

use chrono::{DateTime, Utc};
use lullaby_common::Error;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::org_custom_roles::ADMIN_SCOPE_NAMES;
use crate::organizations::ORG_TEMPLATE;

/// The advisory lock every catalog write takes (`pg_advisory_xact_lock`).
const CATALOG_LOCK: i64 = 0x6c75_6c6c_6162_7901;

/// The organization scopes Lullaby's own routes check. Never deleted; `owner` always holds them.
pub const BUILT_IN_SCOPES: [&str; 5] = [
    "org:members:read",
    "org:members:write",
    "org:settings:write",
    "org:billing:write",
    "org:credentials:write",
];

/// Scope names starting with this belong to Lullaby; an operator's scopes use their own prefix.
pub const RESERVED_SCOPE_PREFIX: &str = "org:";

/// The template role that owns an organization.
pub const OWNER_ROLE: &str = "owner";

/// Most global roles, template roles and organization scopes the catalog keeps. Every name may
/// end up in a token, so the lists stay short.
pub const MAX_GLOBAL_ROLES: i64 = 100;
pub const MAX_TEMPLATE_ROLES: i64 = 50;
pub const MAX_ORG_SCOPES: i64 = 200;
/// Scopes one template role may hold.
pub const MAX_SCOPES_PER_ROLE: usize = 50;
pub const MAX_DISPLAY_NAME_CHARS: usize = 60;
pub const MAX_DESCRIPTION_CHARS: usize = 300;

/// A role name: 2 to 40 characters, a lowercase letter first, then lowercase letters, digits,
/// `_` or `-`. A template role may not start with `custom` (custom roles are `custom:<slug>`).
pub fn is_valid_role_name(name: &str) -> bool {
    let mut chars = name.chars();
    (2..=40).contains(&name.len())
        && chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

/// A display name: 1 to 60 characters, not blank, no control characters.
pub fn is_valid_display_name(text: &str) -> bool {
    !text.trim().is_empty()
        && text.chars().count() <= MAX_DISPLAY_NAME_CHARS
        && !text.chars().any(char::is_control)
}

/// A description: up to 300 characters, no control characters.
pub fn is_valid_description(text: &str) -> bool {
    text.chars().count() <= MAX_DESCRIPTION_CHARS && !text.chars().any(char::is_control)
}

#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct GlobalRole {
    pub name: String,
    pub display_name: String,
    pub description: Option<String>,
    /// Seeded with Lullaby (`roles.is_system`); never deleted.
    pub built_in: bool,
    /// Accounts holding it.
    pub holders: i64,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct TemplateRole {
    pub id: Uuid,
    pub name: String,
    pub display_name: String,
    pub description: Option<String>,
    pub built_in: bool,
    /// Scope names, sorted.
    pub scopes: Vec<String>,
    /// Seats holding it, in every organization.
    pub holders: i64,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct OrgScope {
    pub name: String,
    pub description: String,
    pub built_in: bool,
    /// Template roles holding it, sorted.
    pub roles: Vec<String>,
    /// Custom roles (of any organization) carrying it.
    pub custom_roles: i64,
    pub created_at: DateTime<Utc>,
}

/// A partial update: `None` leaves a field alone; `description: Some(None)` clears it.
#[derive(Debug, Clone, Copy, Default)]
pub struct RoleChange<'a> {
    pub display_name: Option<&'a str>,
    pub description: Option<Option<&'a str>>,
    /// The whole new scope set (template roles only).
    pub scopes: Option<&'a [String]>,
}

/// What an update of a template role did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateRoleUpdate {
    pub role: TemplateRole,
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

/// What a deleted scope was taken from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeDeleted {
    /// Template roles that held it.
    pub roles: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum CatalogError {
    #[error("invalid name")]
    InvalidName,
    /// A name only Lullaby may use (`custom...` roles, `org:` scopes).
    #[error("reserved name")]
    ReservedName,
    #[error("invalid display name")]
    InvalidDisplayName,
    #[error("invalid description")]
    InvalidDescription,
    #[error("already exists")]
    Exists,
    #[error("not found")]
    NotFound,
    /// Built in: it may not be deleted.
    #[error("built in")]
    BuiltIn,
    /// The catalog holds the most it may of this kind.
    #[error("the catalog is full")]
    Full,
    #[error("unknown scope {0}")]
    UnknownScope(String),
    #[error("too many scopes")]
    TooManyScopes,
    /// `owner` must keep this built-in scope.
    #[error("the owner role must hold {0}")]
    OwnerScopeRequired(String),
    /// Somebody holds the role, or something hands it out.
    #[error("in use")]
    RoleInUse {
        /// Accounts (global role) or seats (template role) holding it.
        holders: i64,
        /// Auto-join rules, directory group mappings and pending invitations naming it.
        references: i64,
    },
    /// Custom roles carry the scope, and the change would leave it with no template role (or
    /// delete it).
    #[error("scope {scope} is carried by {custom_roles} custom role(s)")]
    ScopeInUse { scope: String, custom_roles: i64 },
    /// An administrative scope added to a role a directory group or a pending invitation hands out.
    #[error("the role is handed out by a directory group or a pending invitation")]
    RoleDelegated,
    #[error(transparent)]
    Storage(#[from] Error),
}

fn db(what: &'static str) -> impl Fn(sqlx::Error) -> CatalogError {
    move |e| CatalogError::Storage(Error::Storage(format!("Failed to {what}: {e}")))
}

fn is_unique_violation(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(d) if d.is_unique_violation())
}

fn check_texts(display_name: Option<&str>, description: Option<&str>) -> Result<(), CatalogError> {
    if display_name.is_some_and(|d| !is_valid_display_name(d)) {
        return Err(CatalogError::InvalidDisplayName);
    }
    if description.is_some_and(|d| !is_valid_description(d)) {
        return Err(CatalogError::InvalidDescription);
    }
    Ok(())
}

/// An empty description is stored as none.
fn description_value(description: Option<&str>) -> Option<String> {
    description
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .map(str::to_string)
}

async fn lock(conn: &mut PgConnection) -> Result<(), CatalogError> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(CATALOG_LOCK)
        .execute(&mut *conn)
        .await
        .map_err(db("lock the access catalog"))?;
    Ok(())
}

const GLOBAL_ROLE_SELECT: &str = "SELECT r.name, r.display_name, r.description, \
     r.is_system AS built_in, \
     (SELECT COUNT(*) FROM user_global_roles g WHERE g.role_id = r.id) AS holders, r.created_at \
     FROM roles r WHERE r.org_type IS NULL";

const TEMPLATE_ROLE_SELECT: &str = "SELECT r.id, r.name, r.display_name, r.description, \
     r.is_system AS built_in, \
     COALESCE((SELECT array_agg(s.name ORDER BY s.name) FROM organization_role_scopes rs \
         JOIN organization_scopes s ON s.id = rs.scope_id WHERE rs.org_role_id = r.id), \
         ARRAY[]::TEXT[]) AS scopes, \
     (SELECT COUNT(*) FROM organization_member_roles mr WHERE mr.role_id = r.id) AS holders, \
     r.created_at \
     FROM roles r WHERE r.org_type = $1";

const SCOPE_SELECT: &str = "SELECT s.name, s.description, s.name = ANY($1) AS built_in, \
     COALESCE((SELECT array_agg(r.name ORDER BY r.name) FROM organization_role_scopes rs \
         JOIN roles r ON r.id = rs.org_role_id \
         WHERE rs.scope_id = s.id AND r.org_type = $2), ARRAY[]::TEXT[]) AS roles, \
     (SELECT COUNT(*) FROM organization_custom_role_scopes cs WHERE cs.scope_id = s.id) \
         AS custom_roles, \
     s.created_at \
     FROM organization_scopes s";

fn built_in_scopes() -> Vec<String> {
    BUILT_IN_SCOPES.iter().map(|s| s.to_string()).collect()
}

pub struct AccessCatalogStore {
    pool: PgPool,
}

impl AccessCatalogStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    // ── Global roles ────────────────────────────────────────────────────────

    pub async fn list_global_roles(&self) -> Result<Vec<GlobalRole>, CatalogError> {
        sqlx::query_as(&format!("{GLOBAL_ROLE_SELECT} ORDER BY r.name"))
            .fetch_all(&self.pool)
            .await
            .map_err(db("list global roles"))
    }

    async fn global_role_in(
        conn: &mut PgConnection,
        name: &str,
    ) -> Result<Option<GlobalRole>, CatalogError> {
        sqlx::query_as(&format!("{GLOBAL_ROLE_SELECT} AND r.name = $1"))
            .bind(name)
            .fetch_optional(&mut *conn)
            .await
            .map_err(db("read a global role"))
    }

    pub async fn create_global_role(
        &self,
        name: &str,
        display_name: &str,
        description: Option<&str>,
    ) -> Result<GlobalRole, CatalogError> {
        if !is_valid_role_name(name) {
            return Err(CatalogError::InvalidName);
        }
        check_texts(Some(display_name), description)?;
        let mut tx = self.pool.begin().await.map_err(db("begin"))?;
        lock(&mut tx).await?;
        if Self::global_role_in(&mut tx, name).await?.is_some() {
            return Err(CatalogError::Exists);
        }
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM roles WHERE org_type IS NULL")
            .fetch_one(&mut *tx)
            .await
            .map_err(db("count global roles"))?;
        if count >= MAX_GLOBAL_ROLES {
            return Err(CatalogError::Full);
        }
        sqlx::query(
            "INSERT INTO roles (name, display_name, description, org_type, is_default, is_system) \
             VALUES ($1, $2, $3, NULL, FALSE, FALSE)",
        )
        .bind(name)
        .bind(display_name.trim())
        .bind(description_value(description))
        .execute(&mut *tx)
        .await
        .map_err(db("create a global role"))?;
        let role = Self::global_role_in(&mut tx, name)
            .await?
            .ok_or(CatalogError::NotFound)?;
        tx.commit().await.map_err(db("commit a global role"))?;
        Ok(role)
    }

    /// Change a global role's display name or description (the name is what tokens carry and
    /// never changes).
    pub async fn update_global_role(
        &self,
        name: &str,
        change: &RoleChange<'_>,
    ) -> Result<GlobalRole, CatalogError> {
        check_texts(change.display_name, change.description.flatten())?;
        let mut tx = self.pool.begin().await.map_err(db("begin"))?;
        lock(&mut tx).await?;
        let updated = sqlx::query(
            "UPDATE roles SET display_name = COALESCE($2, display_name), \
                 description = CASE WHEN $3 THEN $4 ELSE description END \
             WHERE org_type IS NULL AND name = $1",
        )
        .bind(name)
        .bind(change.display_name.map(str::trim))
        .bind(change.description.is_some())
        .bind(description_value(change.description.flatten()))
        .execute(&mut *tx)
        .await
        .map_err(db("update a global role"))?
        .rows_affected();
        if updated == 0 {
            return Err(CatalogError::NotFound);
        }
        let role = Self::global_role_in(&mut tx, name)
            .await?
            .ok_or(CatalogError::NotFound)?;
        tx.commit().await.map_err(db("commit a global role"))?;
        Ok(role)
    }

    /// Delete a global role nobody holds. A built-in role is never deleted; a held one is
    /// refused with the number of holders (revoke it first, `PUT /internal/users/:id/global-roles`).
    pub async fn delete_global_role(&self, name: &str) -> Result<(), CatalogError> {
        let mut tx = self.pool.begin().await.map_err(db("begin"))?;
        lock(&mut tx).await?;
        // `FOR UPDATE` conflicts with the key-share lock a new grant's foreign key takes, so a
        // grant racing this delete either lands first (and is counted) or fails after it.
        let row: Option<(Uuid, bool)> = sqlx::query_as(
            "SELECT id, is_system FROM roles WHERE org_type IS NULL AND name = $1 FOR UPDATE",
        )
        .bind(name)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db("read a global role"))?;
        let Some((id, built_in)) = row else {
            return Err(CatalogError::NotFound);
        };
        if built_in {
            return Err(CatalogError::BuiltIn);
        }
        let holders: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM user_global_roles WHERE role_id = $1")
                .bind(id)
                .fetch_one(&mut *tx)
                .await
                .map_err(db("count a global role's holders"))?;
        if holders > 0 {
            return Err(CatalogError::RoleInUse {
                holders,
                references: 0,
            });
        }
        sqlx::query("DELETE FROM roles WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(db("delete a global role"))?;
        tx.commit().await.map_err(db("commit a global role"))?;
        Ok(())
    }

    // ── Organization scopes ─────────────────────────────────────────────────

    pub async fn list_scopes(&self) -> Result<Vec<OrgScope>, CatalogError> {
        sqlx::query_as(&format!("{SCOPE_SELECT} ORDER BY s.name"))
            .bind(built_in_scopes())
            .bind(ORG_TEMPLATE)
            .fetch_all(&self.pool)
            .await
            .map_err(db("list organization scopes"))
    }

    async fn scope_in(
        conn: &mut PgConnection,
        name: &str,
    ) -> Result<Option<OrgScope>, CatalogError> {
        sqlx::query_as(&format!("{SCOPE_SELECT} WHERE s.name = $3"))
            .bind(built_in_scopes())
            .bind(ORG_TEMPLATE)
            .bind(name)
            .fetch_optional(&mut *conn)
            .await
            .map_err(db("read an organization scope"))
    }

    /// Add a scope to the vocabulary. It grants nothing until a template role holds it.
    pub async fn create_scope(
        &self,
        name: &str,
        description: &str,
    ) -> Result<OrgScope, CatalogError> {
        if !crate::developer_scopes::is_valid_name(name) {
            return Err(CatalogError::InvalidName);
        }
        if name.starts_with(RESERVED_SCOPE_PREFIX) {
            return Err(CatalogError::ReservedName);
        }
        check_texts(None, Some(description))?;
        let mut tx = self.pool.begin().await.map_err(db("begin"))?;
        lock(&mut tx).await?;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM organization_scopes")
            .fetch_one(&mut *tx)
            .await
            .map_err(db("count organization scopes"))?;
        if count >= MAX_ORG_SCOPES {
            return Err(CatalogError::Full);
        }
        match sqlx::query("INSERT INTO organization_scopes (name, description) VALUES ($1, $2)")
            .bind(name)
            .bind(description.trim())
            .execute(&mut *tx)
            .await
        {
            Ok(_) => {}
            Err(e) if is_unique_violation(&e) => return Err(CatalogError::Exists),
            Err(e) => return Err(db("create an organization scope")(e)),
        }
        let scope = Self::scope_in(&mut tx, name)
            .await?
            .ok_or(CatalogError::NotFound)?;
        tx.commit()
            .await
            .map_err(db("commit an organization scope"))?;
        Ok(scope)
    }

    pub async fn update_scope(
        &self,
        name: &str,
        description: &str,
    ) -> Result<OrgScope, CatalogError> {
        check_texts(None, Some(description))?;
        let mut tx = self.pool.begin().await.map_err(db("begin"))?;
        lock(&mut tx).await?;
        let updated =
            sqlx::query("UPDATE organization_scopes SET description = $2 WHERE name = $1")
                .bind(name)
                .bind(description.trim())
                .execute(&mut *tx)
                .await
                .map_err(db("update an organization scope"))?
                .rows_affected();
        if updated == 0 {
            return Err(CatalogError::NotFound);
        }
        let scope = Self::scope_in(&mut tx, name)
            .await?
            .ok_or(CatalogError::NotFound)?;
        tx.commit()
            .await
            .map_err(db("commit an organization scope"))?;
        Ok(scope)
    }

    /// Delete a scope no custom role carries. Template roles that hold it lose it (named in the
    /// result), and their holders' tokens are marked stale. A built-in scope is never deleted.
    pub async fn delete_scope(&self, name: &str) -> Result<ScopeDeleted, CatalogError> {
        if BUILT_IN_SCOPES.contains(&name) {
            return Err(CatalogError::BuiltIn);
        }
        let mut tx = self.pool.begin().await.map_err(db("begin"))?;
        lock(&mut tx).await?;
        // `FOR UPDATE` conflicts with the key-share lock a custom role's new scope row takes.
        let id: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM organization_scopes WHERE name = $1 FOR UPDATE")
                .bind(name)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db("read an organization scope"))?;
        let Some(id) = id else {
            return Err(CatalogError::NotFound);
        };
        let custom_roles: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM organization_custom_role_scopes WHERE scope_id = $1",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db("count a scope's custom roles"))?;
        if custom_roles > 0 {
            return Err(CatalogError::ScopeInUse {
                scope: name.to_string(),
                custom_roles,
            });
        }
        let holders: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT r.id, r.name FROM organization_role_scopes rs \
               JOIN roles r ON r.id = rs.org_role_id \
              WHERE rs.scope_id = $1 ORDER BY r.name",
        )
        .bind(id)
        .fetch_all(&mut *tx)
        .await
        .map_err(db("read a scope's roles"))?;
        let role_ids: Vec<Uuid> = holders.iter().map(|(id, _)| *id).collect();
        mark_holders_stale(&mut tx, &role_ids).await?;
        sqlx::query("DELETE FROM organization_scopes WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(db("delete an organization scope"))?;
        tx.commit()
            .await
            .map_err(db("commit an organization scope"))?;
        Ok(ScopeDeleted {
            roles: holders.into_iter().map(|(_, name)| name).collect(),
        })
    }

    // ── Template roles ──────────────────────────────────────────────────────

    pub async fn list_template_roles(&self) -> Result<Vec<TemplateRole>, CatalogError> {
        sqlx::query_as(&format!(
            "{TEMPLATE_ROLE_SELECT} ORDER BY CASE r.name WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 \
             WHEN 'member' THEN 2 ELSE 3 END, r.name"
        ))
        .bind(ORG_TEMPLATE)
        .fetch_all(&self.pool)
        .await
        .map_err(db("list template roles"))
    }

    async fn template_role_in(
        conn: &mut PgConnection,
        name: &str,
    ) -> Result<Option<TemplateRole>, CatalogError> {
        sqlx::query_as(&format!("{TEMPLATE_ROLE_SELECT} AND r.name = $2"))
            .bind(ORG_TEMPLATE)
            .bind(name)
            .fetch_optional(&mut *conn)
            .await
            .map_err(db("read a template role"))
    }

    /// Add a role to the template every organization uses.
    pub async fn create_template_role(
        &self,
        name: &str,
        display_name: &str,
        description: Option<&str>,
        scopes: &[String],
    ) -> Result<TemplateRole, CatalogError> {
        if !is_valid_role_name(name) {
            return Err(CatalogError::InvalidName);
        }
        if name.starts_with("custom") {
            return Err(CatalogError::ReservedName);
        }
        check_texts(Some(display_name), description)?;
        let mut tx = self.pool.begin().await.map_err(db("begin"))?;
        lock(&mut tx).await?;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM roles WHERE org_type = $1")
            .bind(ORG_TEMPLATE)
            .fetch_one(&mut *tx)
            .await
            .map_err(db("count template roles"))?;
        if count >= MAX_TEMPLATE_ROLES {
            return Err(CatalogError::Full);
        }
        let scope_ids = resolve_scopes(&mut tx, scopes).await?;
        let id: Uuid = match sqlx::query_scalar(
            "INSERT INTO roles (name, display_name, description, org_type, is_default, is_system) \
             VALUES ($1, $2, $3, $4, FALSE, FALSE) RETURNING id",
        )
        .bind(name)
        .bind(display_name.trim())
        .bind(description_value(description))
        .bind(ORG_TEMPLATE)
        .fetch_one(&mut *tx)
        .await
        {
            Ok(id) => id,
            Err(e) if is_unique_violation(&e) => return Err(CatalogError::Exists),
            Err(e) => return Err(db("create a template role")(e)),
        };
        sqlx::query(
            "INSERT INTO organization_role_scopes (org_role_id, scope_id) \
             SELECT $1, unnest($2::uuid[])",
        )
        .bind(id)
        .bind(&scope_ids)
        .execute(&mut *tx)
        .await
        .map_err(db("give a template role its scopes"))?;
        let role = Self::template_role_in(&mut tx, name)
            .await?
            .ok_or(CatalogError::NotFound)?;
        tx.commit().await.map_err(db("commit a template role"))?;
        Ok(role)
    }

    /// Change a template role's text and, with `scopes`, replace the scopes it holds.
    pub async fn update_template_role(
        &self,
        name: &str,
        change: &RoleChange<'_>,
    ) -> Result<TemplateRoleUpdate, CatalogError> {
        check_texts(change.display_name, change.description.flatten())?;
        let mut tx = self.pool.begin().await.map_err(db("begin"))?;
        lock(&mut tx).await?;
        let id: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM roles WHERE org_type = $1 AND name = $2 FOR UPDATE")
                .bind(ORG_TEMPLATE)
                .bind(name)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db("read a template role"))?;
        let Some(id) = id else {
            return Err(CatalogError::NotFound);
        };
        sqlx::query(
            "UPDATE roles SET display_name = COALESCE($2, display_name), \
                 description = CASE WHEN $3 THEN $4 ELSE description END \
             WHERE id = $1",
        )
        .bind(id)
        .bind(change.display_name.map(str::trim))
        .bind(change.description.is_some())
        .bind(description_value(change.description.flatten()))
        .execute(&mut *tx)
        .await
        .map_err(db("update a template role"))?;
        let (mut added, mut removed) = (Vec::new(), Vec::new());
        if let Some(scopes) = change.scopes {
            let wanted = resolve_scopes(&mut tx, scopes).await?;
            if name == OWNER_ROLE {
                if let Some(missing) = BUILT_IN_SCOPES
                    .iter()
                    .find(|b| !scopes.iter().any(|s| s == *b))
                {
                    return Err(CatalogError::OwnerScopeRequired(missing.to_string()));
                }
            }
            let held: Vec<(Uuid, String)> = sqlx::query_as(
                "SELECT s.id, s.name FROM organization_role_scopes rs \
                   JOIN organization_scopes s ON s.id = rs.scope_id \
                  WHERE rs.org_role_id = $1 ORDER BY s.name",
            )
            .bind(id)
            .fetch_all(&mut *tx)
            .await
            .map_err(db("read a template role's scopes"))?;
            let gone: Vec<Uuid> = held
                .iter()
                .filter(|(sid, _)| !wanted.contains(sid))
                .map(|(sid, _)| *sid)
                .collect();
            let new: Vec<Uuid> = wanted
                .iter()
                .filter(|sid| !held.iter().any(|(h, _)| h == *sid))
                .copied()
                .collect();
            removed = held
                .iter()
                .filter(|(sid, _)| gone.contains(sid))
                .map(|(_, n)| n.clone())
                .collect();
            added = scopes
                .iter()
                .filter(|s| !held.iter().any(|(_, n)| n == *s))
                .cloned()
                .collect();
            added.sort();
            added.dedup();
            if added
                .iter()
                .any(|s| ADMIN_SCOPE_NAMES.contains(&s.as_str()))
                && name != OWNER_ROLE
                && is_delegated(&mut tx, id).await?
            {
                return Err(CatalogError::RoleDelegated);
            }
            keep_custom_role_vocabulary(&mut tx, &[id], &gone).await?;
            sqlx::query(
                "DELETE FROM organization_role_scopes WHERE org_role_id = $1 AND scope_id = ANY($2)",
            )
            .bind(id)
            .bind(&gone)
            .execute(&mut *tx)
            .await
            .map_err(db("take scopes from a template role"))?;
            sqlx::query(
                "INSERT INTO organization_role_scopes (org_role_id, scope_id) \
                 SELECT $1, unnest($2::uuid[]) ON CONFLICT DO NOTHING",
            )
            .bind(id)
            .bind(&new)
            .execute(&mut *tx)
            .await
            .map_err(db("give a template role scopes"))?;
            if !gone.is_empty() || !new.is_empty() {
                mark_holders_stale(&mut tx, &[id]).await?;
            }
        }
        let role = Self::template_role_in(&mut tx, name)
            .await?
            .ok_or(CatalogError::NotFound)?;
        tx.commit().await.map_err(db("commit a template role"))?;
        Ok(TemplateRoleUpdate {
            role,
            added,
            removed,
        })
    }

    /// Delete a template role nothing uses. `owner`, `admin` and `member` are built in and never
    /// deleted. Refused while a seat holds it or an auto-join rule, a directory group mapping
    /// or a pending invitation names it, and when it is the last template role holding a scope
    /// a custom role carries.
    pub async fn delete_template_role(&self, name: &str) -> Result<TemplateRole, CatalogError> {
        let mut tx = self.pool.begin().await.map_err(db("begin"))?;
        lock(&mut tx).await?;
        // `FOR UPDATE` conflicts with the key-share lock of a new seat, auto-join or group row.
        let row: Option<(Uuid, bool)> = sqlx::query_as(
            "SELECT id, is_system FROM roles WHERE org_type = $1 AND name = $2 FOR UPDATE",
        )
        .bind(ORG_TEMPLATE)
        .bind(name)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db("read a template role"))?;
        let Some((id, built_in)) = row else {
            return Err(CatalogError::NotFound);
        };
        if built_in || [OWNER_ROLE, "admin", "member"].contains(&name) {
            return Err(CatalogError::BuiltIn);
        }
        let (holders, references): (i64, i64) = sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM organization_member_roles WHERE role_id = $1), \
                    (SELECT COUNT(*) FROM organization_jit_roles WHERE role_id = $1) \
                  + (SELECT COUNT(*) FROM org_idp_group_roles WHERE role_id = $1) \
                  + (SELECT COUNT(*) FROM organization_invitations \
                      WHERE status = 'pending' AND expires_at > NOW() AND $1 = ANY(role_ids))",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db("count a template role's uses"))?;
        if holders > 0 || references > 0 {
            return Err(CatalogError::RoleInUse {
                holders,
                references,
            });
        }
        let role = Self::template_role_in(&mut tx, name)
            .await?
            .ok_or(CatalogError::NotFound)?;
        let held: Vec<Uuid> = sqlx::query_scalar(
            "SELECT scope_id FROM organization_role_scopes WHERE org_role_id = $1",
        )
        .bind(id)
        .fetch_all(&mut *tx)
        .await
        .map_err(db("read a template role's scopes"))?;
        keep_custom_role_vocabulary(&mut tx, &[id], &held).await?;
        sqlx::query("DELETE FROM roles WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(db("delete a template role"))?;
        tx.commit().await.map_err(db("commit a template role"))?;
        Ok(role)
    }
}

/// The ids of `names`, every one an organization scope, at most [`MAX_SCOPES_PER_ROLE`].
async fn resolve_scopes(
    conn: &mut PgConnection,
    names: &[String],
) -> Result<Vec<Uuid>, CatalogError> {
    let mut names = names.to_vec();
    names.sort();
    names.dedup();
    if names.len() > MAX_SCOPES_PER_ROLE {
        return Err(CatalogError::TooManyScopes);
    }
    let found: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id, name FROM organization_scopes WHERE name = ANY($1)")
            .bind(&names)
            .fetch_all(&mut *conn)
            .await
            .map_err(db("resolve organization scopes"))?;
    if let Some(missing) = names.iter().find(|n| !found.iter().any(|(_, f)| f == *n)) {
        return Err(CatalogError::UnknownScope(missing.clone()));
    }
    Ok(found.into_iter().map(|(id, _)| id).collect())
}

/// Refuse when taking `scope_ids` from the template roles `role_ids` would leave a scope that a
/// custom role carries with no template role holding it. The scope rows are locked first
/// (`FOR UPDATE` conflicts with the key-share lock of a custom role's new scope row, and the
/// custom role store reads the vocabulary `FOR SHARE`), so no custom role takes one up meanwhile.
async fn keep_custom_role_vocabulary(
    conn: &mut PgConnection,
    role_ids: &[Uuid],
    scope_ids: &[Uuid],
) -> Result<(), CatalogError> {
    if scope_ids.is_empty() {
        return Ok(());
    }
    sqlx::query("SELECT id FROM organization_scopes WHERE id = ANY($1) ORDER BY id FOR UPDATE")
        .bind(scope_ids)
        .execute(&mut *conn)
        .await
        .map_err(db("lock organization scopes"))?;
    let orphaned: Option<(String, i64)> = sqlx::query_as(
        "SELECT s.name, (SELECT COUNT(*) FROM organization_custom_role_scopes cs \
                          WHERE cs.scope_id = s.id) AS carried \
           FROM organization_scopes s \
          WHERE s.id = ANY($1) \
            AND EXISTS (SELECT 1 FROM organization_custom_role_scopes cs WHERE cs.scope_id = s.id) \
            AND NOT EXISTS (SELECT 1 FROM organization_role_scopes rs \
                              JOIN roles r ON r.id = rs.org_role_id \
                             WHERE rs.scope_id = s.id AND r.org_type = $3 \
                               AND NOT (r.id = ANY($2))) \
          ORDER BY s.name LIMIT 1",
    )
    .bind(scope_ids)
    .bind(role_ids)
    .bind(ORG_TEMPLATE)
    .fetch_optional(&mut *conn)
    .await
    .map_err(db("check the custom roles' vocabulary"))?;
    match orphaned {
        Some((scope, custom_roles)) => Err(CatalogError::ScopeInUse {
            scope,
            custom_roles,
        }),
        None => Ok(()),
    }
}

/// Whether a directory group mapping or a live pending invitation hands out the role.
async fn is_delegated(conn: &mut PgConnection, role_id: Uuid) -> Result<bool, CatalogError> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM org_idp_group_roles WHERE role_id = $1) \
             OR EXISTS (SELECT 1 FROM organization_invitations \
                         WHERE status = 'pending' AND expires_at > NOW() \
                           AND $1 = ANY(role_ids))",
    )
    .bind(role_id)
    .fetch_one(&mut *conn)
    .await
    .map_err(db("check a template role's delegations"))
}

/// Bump `users.authz_version` of every seat holder of the roles: what their tokens say about
/// scopes is stale.
async fn mark_holders_stale(
    conn: &mut PgConnection,
    role_ids: &[Uuid],
) -> Result<(), CatalogError> {
    if role_ids.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "UPDATE users SET authz_version = authz_version + 1 WHERE id IN ( \
             SELECT user_id FROM organization_member_roles WHERE role_id = ANY($1))",
    )
    .bind(role_ids)
    .execute(&mut *conn)
    .await
    .map_err(db("mark the holders' tokens stale"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_names_are_checked() {
        for good in ["editor", "billing_admin", "ops-lead", "r2"] {
            assert!(is_valid_role_name(good), "{good}");
        }
        for bad in [
            "",
            "e",
            "Editor",
            "1st",
            "_x",
            "a b",
            "a:b",
            &"x".repeat(41),
        ] {
            assert!(!is_valid_role_name(bad), "{bad}");
        }
    }

    #[test]
    fn texts_are_checked() {
        assert!(is_valid_display_name("Editor"));
        assert!(!is_valid_display_name("  "));
        assert!(!is_valid_display_name("a\nb"));
        assert!(!is_valid_display_name(&"x".repeat(61)));
        assert!(is_valid_description(""));
        assert!(!is_valid_description(&"x".repeat(301)));
    }

    #[test]
    fn the_built_in_scopes_are_lullabys_own_and_include_every_administrative_one() {
        for scope in BUILT_IN_SCOPES {
            assert!(scope.starts_with(RESERVED_SCOPE_PREFIX), "{scope}");
        }
        for scope in ADMIN_SCOPE_NAMES {
            assert!(BUILT_IN_SCOPES.contains(&scope), "{scope}");
        }
    }
}
