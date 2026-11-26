use lullaby_common::{Error, Group, GroupMember, GroupRole, Result};
use sqlx::PgPool;
use uuid::Uuid;

pub struct GroupStore {
    pool: PgPool,
}

impl GroupStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn create(&self, group: &Group) -> Result<()> {
        sqlx::query(
            "INSERT INTO groups (id, name, description, avatar_url, created_at, updated_at, created_by) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7)"
        )
        .bind(group.id).bind(&group.name).bind(&group.description)
        .bind(&group.avatar_url).bind(group.created_at).bind(group.updated_at)
        .bind(group.created_by)
        .execute(&self.pool).await
        .map_err(|e| Error::Storage(format!("Failed to create group: {}", e)))?;
        Ok(())
    }

    pub async fn get(&self, id: Uuid) -> Result<Option<Group>> {
        sqlx::query_as::<_, GroupRow>("SELECT * FROM groups WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to get group: {}", e)))
            .map(|r| r.map(Into::into))
    }

    pub async fn list_by_user(&self, user_id: Uuid) -> Result<Vec<Group>> {
        let rows = sqlx::query_as::<_, GroupRow>(
            "SELECT g.* FROM groups g \
                 JOIN group_members gm ON g.id = gm.group_id \
                 WHERE gm.user_id = $1 ORDER BY g.name",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to list user groups: {}", e)))?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    pub async fn update(&self, group: &Group) -> Result<()> {
        sqlx::query(
            "UPDATE groups SET name=$2, description=$3, avatar_url=$4, updated_at=$5 WHERE id=$1",
        )
        .bind(group.id)
        .bind(&group.name)
        .bind(&group.description)
        .bind(&group.avatar_url)
        .bind(group.updated_at)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to update group: {}", e)))?;
        Ok(())
    }

    pub async fn delete(&self, id: Uuid) -> Result<()> {
        sqlx::query("DELETE FROM groups WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to delete group: {}", e)))?;
        Ok(())
    }

    /// Number of groups (admin dashboard).
    pub async fn count(&self) -> Result<usize> {
        let row: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM groups")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to count groups: {}", e)))?;
        Ok(row.0.max(0) as usize)
    }

    // ── Members ─────────────────────────────────────────────

    pub async fn add_member(&self, member: &GroupMember) -> Result<()> {
        sqlx::query(
            "INSERT INTO group_members (id, group_id, user_id, role, joined_at) \
                 VALUES ($1,$2,$3,$4,$5)",
        )
        .bind(member.id)
        .bind(member.group_id)
        .bind(member.user_id)
        .bind(member.role.as_str())
        .bind(member.joined_at)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to add group member: {}", e)))?;
        Ok(())
    }

    pub async fn get_member(&self, group_id: Uuid, user_id: Uuid) -> Result<Option<GroupMember>> {
        sqlx::query_as::<_, GroupMemberRow>(
            "SELECT * FROM group_members WHERE group_id = $1 AND user_id = $2",
        )
        .bind(group_id)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to get group member: {}", e)))
        .map(|r| r.map(Into::into))
    }

    pub async fn list_members(&self, group_id: Uuid) -> Result<Vec<GroupMember>> {
        let rows = sqlx::query_as::<_, GroupMemberRow>(
            "SELECT * FROM group_members WHERE group_id = $1 ORDER BY joined_at",
        )
        .bind(group_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::Storage(format!("Failed to list group members: {}", e)))?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    pub async fn update_member_role(
        &self,
        group_id: Uuid,
        user_id: Uuid,
        role: GroupRole,
    ) -> Result<()> {
        sqlx::query("UPDATE group_members SET role = $3 WHERE group_id = $1 AND user_id = $2")
            .bind(group_id)
            .bind(user_id)
            .bind(role.as_str())
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to update member role: {}", e)))?;
        Ok(())
    }

    pub async fn remove_member(&self, group_id: Uuid, user_id: Uuid) -> Result<()> {
        sqlx::query("DELETE FROM group_members WHERE group_id = $1 AND user_id = $2")
            .bind(group_id)
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to remove group member: {}", e)))?;
        Ok(())
    }
}

#[derive(sqlx::FromRow)]
struct GroupRow {
    id: Uuid,
    name: String,
    description: Option<String>,
    avatar_url: Option<String>,
    created_at: chrono::DateTime<chrono::Utc>,
    updated_at: chrono::DateTime<chrono::Utc>,
    created_by: Uuid,
}

impl From<GroupRow> for Group {
    fn from(r: GroupRow) -> Self {
        Group {
            id: r.id,
            name: r.name,
            description: r.description,
            avatar_url: r.avatar_url,
            created_at: r.created_at,
            updated_at: r.updated_at,
            created_by: r.created_by,
        }
    }
}

#[derive(sqlx::FromRow)]
struct GroupMemberRow {
    id: Uuid,
    group_id: Uuid,
    user_id: Uuid,
    role: String,
    joined_at: chrono::DateTime<chrono::Utc>,
}

impl From<GroupMemberRow> for GroupMember {
    fn from(r: GroupMemberRow) -> Self {
        GroupMember {
            id: r.id,
            group_id: r.group_id,
            user_id: r.user_id,
            role: GroupRole::from_str(&r.role),
            joined_at: r.joined_at,
        }
    }
}
