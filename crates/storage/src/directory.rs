//! Directory writes made on behalf of the backend (plan W4.2, §7.3 machine-client routes).
//!
//! backendgo hands its clinic seats and its doctor and creator roles to Treato ID at the W6.2
//! cut-over. Each call states the whole seat (or the roles to add and remove), runs in one
//! transaction, and repeating it changes nothing: no row is touched when the tables already
//! hold that state, so the `authz_outbox` triggers stay quiet and `users.authz_version` does
//! not move.

use sqlx::PgPool;
use treato_common::{Error, MemberRole, Result};
use uuid::Uuid;

use crate::organizations::{sync_legacy_member_columns, MANUAL_ROLE_CONFLICT, ORG_TEMPLATE_SQL};

fn db(e: sqlx::Error) -> Error {
    Error::Storage(format!("directory: {e}"))
}

/// What [`DirectoryStore::put_seat`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum SeatPut {
    /// The seat now matches; `changed` is false when it already did.
    Applied {
        changed: bool,
    },
    NoSuchOrganization,
    NoSuchUser,
    /// A template role name the organization's template does not have. `owner` and `admin`
    /// are not template roles here: they come from the seat's `role`.
    UnknownTemplateRole(String),
    /// `role: owner` for somebody who is not an owner, while the organization's directory decides
    /// seats (or will on resume): the owners are the people it may not touch, and a co-owner made
    /// here would not come from the owner's own console.
    DirectoryAuthoritativeOwner,
}

/// What [`DirectoryStore::change_global_roles`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum GlobalRolesChange {
    /// The user's platform roles after the change, sorted.
    Applied {
        roles: Vec<String>,
        changed: bool,
    },
    NoSuchUser,
    UnknownRole(String),
}

/// One membership as the directory holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Membership {
    pub organization_id: Uuid,
    pub kind: String,
    /// `owner`, `admin` or `member`.
    pub role: String,
    /// `active`, `invited` or `suspended`.
    pub status: String,
    /// Template role names other than `owner` and `admin`, sorted.
    pub template_roles: Vec<String>,
}

pub struct DirectoryStore {
    pool: PgPool,
}

impl DirectoryStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Make the user's seat in the organization exactly `role` plus `template_roles`: add the
    /// membership (status `active`) when it is missing, then replace its `manual` organization
    /// roles. A role row the SCIM directory wrote (`granted_via = 'idp'`) is left alone unless this
    /// call asks for that very role, which makes it `manual`; repeating a call changes nothing.
    /// An existing membership keeps its status, so a seat suspended in Treato ID stays
    /// suspended. A `member` with no template roles holds the least seat (`staff`).
    pub async fn put_seat(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        role: MemberRole,
        template_roles: &[String],
    ) -> Result<SeatPut> {
        let mut names = template_roles.to_vec();
        names.sort();
        names.dedup();
        if let Some(name) = names.iter().find(|n| *n == "owner" || *n == "admin") {
            return Ok(SeatPut::UnknownTemplateRole(name.clone()));
        }

        let mut tx = self.pool.begin().await.map_err(db)?;
        let template: Option<String> = sqlx::query_scalar(&format!(
            "SELECT {ORG_TEMPLATE_SQL} FROM organizations o WHERE o.id = $1 FOR SHARE"
        ))
        .bind(org_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        let Some(template) = template else {
            return Ok(SeatPut::NoSuchOrganization);
        };
        let user: Option<i32> = sqlx::query_scalar("SELECT 1 FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
        if user.is_none() {
            return Ok(SeatPut::NoSuchUser);
        }

        let mut wanted = names.clone();
        match role {
            MemberRole::Owner => wanted.push("owner".to_string()),
            MemberRole::Admin => wanted.push("admin".to_string()),
            MemberRole::Member => {}
        }
        let found: Vec<(Uuid, String)> =
            sqlx::query_as("SELECT id, name FROM roles WHERE org_type = $1 AND name = ANY($2)")
                .bind(&template)
                .bind(&wanted)
                .fetch_all(&mut *tx)
                .await
                .map_err(db)?;
        if let Some(missing) = wanted.iter().find(|n| !found.iter().any(|(_, f)| f == *n)) {
            if missing == "owner" || missing == "admin" {
                return Err(Error::Storage(format!(
                    "directory: template {template} has no {missing} role"
                )));
            }
            return Ok(SeatPut::UnknownTemplateRole(missing.clone()));
        }
        let ids: Vec<Uuid> = found.iter().map(|(id, _)| *id).collect();

        let added = sqlx::query(
            "INSERT INTO organization_members (id, organization_id, user_id, role, joined_at, status) \
             VALUES ($1, $2, $3, 'member', NOW(), 'active') \
             ON CONFLICT (organization_id, user_id) DO NOTHING",
        )
        .bind(Uuid::new_v4())
        .bind(org_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(db)?
        .rows_affected();
        // Concurrent calls for one seat take turns, so the role set is one caller's whole.
        sqlx::query(
            "SELECT 1 FROM organization_members WHERE organization_id = $1 AND user_id = $2 \
             FOR UPDATE",
        )
        .bind(org_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        // Whether they are exempt from the directory before the write. Dropping an `owner` row
        // ends that, and the trigger of migration 099 queues them for the worker.
        let was_exempt = crate::scim::is_exempt_in(&mut tx, org_id, user_id).await?;
        if role == MemberRole::Owner
            && !was_exempt
            && crate::scim::directory_decides_seats_in(&mut tx, org_id).await?
        {
            // Dropping `tx` rolls back the seat inserted above.
            return Ok(SeatPut::DirectoryAuthoritativeOwner);
        }
        let removed = sqlx::query(
            "DELETE FROM organization_member_roles \
             WHERE organization_id = $1 AND user_id = $2 AND role_id <> ALL($3) \
             AND granted_via = 'manual'",
        )
        .bind(org_id)
        .bind(user_id)
        .bind(&ids)
        .execute(&mut *tx)
        .await
        .map_err(db)?
        .rows_affected();
        let granted = sqlx::query(&format!(
            "INSERT INTO organization_member_roles (organization_id, user_id, role_id) \
                 SELECT $1, $2, r FROM unnest($3::uuid[]) AS r {MANUAL_ROLE_CONFLICT}"
        ))
        .bind(org_id)
        .bind(user_id)
        .bind(&ids)
        .execute(&mut *tx)
        .await
        .map_err(db)?
        .rows_affected();
        // Q-R6: backendgo cannot grant administrative power through a seat write, so it must not
        // be unable to take it away. The member's custom roles that hold an administrative scope
        // go in this transaction; the other custom roles (an organization's own additions, which
        // the directory never knew about) stay.
        let admin_scopes: Vec<String> = crate::org_custom_roles::ADMIN_SCOPE_NAMES
            .iter()
            .map(|s| s.to_string())
            .collect();
        let admin_custom = sqlx::query(
            "DELETE FROM organization_member_custom_roles h \
              WHERE h.organization_id = $1 AND h.user_id = $2 \
                AND EXISTS (SELECT 1 FROM organization_custom_role_scopes crs \
                              JOIN organization_scopes s ON s.id = crs.scope_id \
                             WHERE crs.custom_role_id = h.custom_role_id AND s.name = ANY($3))",
        )
        .bind(org_id)
        .bind(user_id)
        .bind(&admin_scopes)
        .execute(&mut *tx)
        .await
        .map_err(db)?
        .rows_affected();
        let removed = removed + admin_custom;
        // Rows the directory wrote (`idp`) stay, so the seat may hold roles even when this call
        // asked for none.
        let holds_roles: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM organization_member_roles \
              WHERE organization_id = $1 AND user_id = $2)",
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        if !holds_roles {
            // The legacy columns as `add_member` leaves a plain member.
            sqlx::query(
                "UPDATE organization_members SET role = 'member', roles = '[\"member\"]'::jsonb \
                 WHERE organization_id = $1 AND user_id = $2 \
                 AND (role <> 'member' OR roles <> '[\"member\"]'::jsonb)",
            )
            .bind(org_id)
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        } else {
            sync_legacy_member_columns(&mut tx, org_id, user_id).await?;
        }
        tx.commit().await.map_err(db)?;
        Ok(SeatPut::Applied {
            changed: added + removed + granted > 0,
        })
    }

    /// Remove the membership and its organization roles. False when there was none.
    pub async fn remove_seat(&self, org_id: Uuid, user_id: Uuid) -> Result<bool> {
        let n = sqlx::query(
            "DELETE FROM organization_members WHERE organization_id = $1 AND user_id = $2",
        )
        .bind(org_id)
        .bind(user_id)
        .execute(&self.pool)
        .await
        .map_err(db)?
        .rows_affected();
        Ok(n > 0)
    }

    /// Grant `add` and revoke `remove` (platform role names, `roles.org_type IS NULL`) in one
    /// transaction. The caller decides which names it may touch.
    pub async fn change_global_roles(
        &self,
        user_id: Uuid,
        add: &[String],
        remove: &[String],
        granted_by: Option<Uuid>,
    ) -> Result<GlobalRolesChange> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        let user: Option<i32> = sqlx::query_scalar("SELECT 1 FROM users WHERE id = $1 FOR SHARE")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
        if user.is_none() {
            return Ok(GlobalRolesChange::NoSuchUser);
        }
        let names: Vec<String> = add.iter().chain(remove).cloned().collect();
        let known: Vec<String> =
            sqlx::query_scalar("SELECT name FROM roles WHERE org_type IS NULL AND name = ANY($1)")
                .bind(&names)
                .fetch_all(&mut *tx)
                .await
                .map_err(db)?;
        if let Some(unknown) = names.iter().find(|n| !known.contains(n)) {
            return Ok(GlobalRolesChange::UnknownRole(unknown.clone()));
        }
        let granted = sqlx::query(
            "INSERT INTO user_global_roles (user_id, role_id, granted_by) \
             SELECT $1, r.id, $3 FROM roles r WHERE r.org_type IS NULL AND r.name = ANY($2) \
             ON CONFLICT (user_id, role_id) DO NOTHING",
        )
        .bind(user_id)
        .bind(add)
        .bind(granted_by)
        .execute(&mut *tx)
        .await
        .map_err(db)?
        .rows_affected();
        let revoked = sqlx::query(
            "DELETE FROM user_global_roles g USING roles r \
             WHERE g.role_id = r.id AND g.user_id = $1 AND r.org_type IS NULL AND r.name = ANY($2)",
        )
        .bind(user_id)
        .bind(remove)
        .execute(&mut *tx)
        .await
        .map_err(db)?
        .rows_affected();
        let roles: Vec<String> = sqlx::query_scalar(
            "SELECT r.name FROM user_global_roles g JOIN roles r ON r.id = g.role_id \
             WHERE g.user_id = $1 AND r.org_type IS NULL ORDER BY r.name",
        )
        .bind(user_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(GlobalRolesChange::Applied {
            roles,
            changed: granted + revoked > 0,
        })
    }

    /// Every membership of the user in an organization that is not archived, any member
    /// status, oldest first. An archived organization holds no seat, so it is not a membership.
    pub async fn memberships(&self, user_id: Uuid) -> Result<Vec<Membership>> {
        let rows: Vec<(Uuid, String, String, String, Vec<String>)> = sqlx::query_as(
            "SELECT o.id, o.kind, om.role, om.status, \
                 COALESCE((SELECT array_agg(r.name ORDER BY r.name) \
                     FROM organization_member_roles mr JOIN roles r ON r.id = mr.role_id \
                     WHERE mr.organization_id = om.organization_id AND mr.user_id = om.user_id \
                     AND r.name NOT IN ('owner', 'admin')), ARRAY[]::TEXT[]) \
             FROM organization_members om JOIN organizations o ON o.id = om.organization_id \
             WHERE om.user_id = $1 AND o.status <> 'archived' ORDER BY om.joined_at, o.id",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        Ok(rows
            .into_iter()
            .map(
                |(organization_id, kind, role, status, template_roles)| Membership {
                    organization_id,
                    kind,
                    role,
                    status,
                    template_roles,
                },
            )
            .collect())
    }
}
