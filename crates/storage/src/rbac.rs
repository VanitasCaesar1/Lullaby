use lullaby_common::{Error, Result};
use sqlx::PgPool;
use uuid::Uuid;

/// RBAC storage — queries permissions, roles, and user_global_roles tables.
pub struct RbacStore {
    pool: PgPool,
}

/// A user's resolved org membership: their primary role name and the organization's kind.
pub struct OrgMembership {
    pub role: String,
    /// The organization's kind (`organizations.kind`), carried as `active_org.org_type`.
    pub org_type: String,
}

impl RbacStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Get a user's global role names (e.g. ["admin"]).
    /// Joins user_global_roles → roles to return role names.
    pub async fn get_global_roles(&self, user_id: Uuid) -> Result<Vec<String>> {
        let rows: Vec<(String,)> = sqlx::query_as(
            "SELECT r.name FROM user_global_roles ugr \
             JOIN roles r ON r.id = ugr.role_id \
             WHERE ugr.user_id = $1 AND r.org_type IS NULL",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get global roles: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.0).collect())
    }

    /// Resolve all permission names for a set of role names within an org type.
    /// Used to build the permissions array in JWT active_org claims.
    pub async fn get_permissions_for_role(
        &self,
        role_name: &str,
        org_type: &str,
    ) -> Result<Vec<String>> {
        let rows: Vec<(String,)> = sqlx::query_as(
            "SELECT DISTINCT p.name FROM role_permissions rp \
             JOIN permissions p ON p.id = rp.permission_id \
             JOIN roles r ON r.id = rp.role_id \
             WHERE r.name = $1 AND r.org_type = $2",
        )
        .bind(role_name)
        .bind(org_type)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get permissions for role: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.0).collect())
    }

    /// Get a user's membership info for a specific organization. An organization that is not
    /// active (archived, suspended) gives `None`: it cannot be switched into, and its role and
    /// permissions never reach a token.
    /// Returns the user's primary role name (the first of the `organization_members.roles`
    /// JSONB array, else the legacy TEXT `role`) and the organization's kind.
    pub async fn get_org_membership(
        &self,
        user_id: Uuid,
        org_id: Uuid,
    ) -> Result<Option<OrgMembership>> {
        let row: Option<(String, Option<serde_json::Value>, String)> = sqlx::query_as(
            "SELECT om.role, om.roles, o.kind FROM organization_members om \
             JOIN organizations o ON o.id = om.organization_id AND o.status = 'active' \
             WHERE om.organization_id = $1 AND om.user_id = $2",
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get org membership: {}", e)))?;

        let Some((legacy_role, roles_json, kind)) = row else {
            return Ok(None);
        };

        let primary_role = roles_json
            .and_then(|v| v.as_array().cloned())
            .and_then(|arr| arr.first().and_then(|v| v.as_str().map(String::from)))
            .unwrap_or(legacy_role);

        Ok(Some(OrgMembership {
            role: primary_role,
            org_type: kind,
        }))
    }

    /// Resolve all permissions for a user within an organization.
    /// Reads the user's roles from organization_members.roles JSONB,
    /// then unions all permissions from those roles.
    pub async fn resolve_org_permissions(
        &self,
        user_id: Uuid,
        org_id: Uuid,
    ) -> Result<Vec<String>> {
        let rows: Vec<(String,)> = sqlx::query_as(
            "SELECT DISTINCT p.name \
             FROM organization_members om \
             CROSS JOIN LATERAL jsonb_array_elements_text(om.roles) AS member_role(role_name) \
             JOIN roles r ON r.name = member_role.role_name AND r.org_type IS NOT NULL \
             JOIN role_permissions rp ON rp.role_id = r.id \
             JOIN permissions p ON p.id = rp.permission_id \
             WHERE om.organization_id = $1 AND om.user_id = $2",
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to resolve org permissions: {}", e)))?;
        Ok(rows.into_iter().map(|r| r.0).collect())
    }

    /// Assign a global role to a user. Idempotent (ON CONFLICT DO NOTHING).
    pub async fn assign_global_role(
        &self,
        user_id: Uuid,
        role_name: &str,
        granted_by: Option<Uuid>,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO user_global_roles (user_id, role_id, granted_by) \
             SELECT $1, r.id, $3 FROM roles r \
             WHERE r.name = $2 AND r.org_type IS NULL \
             ON CONFLICT (user_id, role_id) DO NOTHING",
        )
        .bind(user_id)
        .bind(role_name)
        .bind(granted_by)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to assign global role: {}", e)))?;
        Ok(())
    }
}
