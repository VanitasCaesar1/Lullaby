use axum::{
    extract::{Extension, Path, State},
    http::StatusCode,
    Json,
};
use lullaby_common::{Group, GroupMember, GroupRole};
use serde::Deserialize;
use uuid::Uuid;

use crate::error::{ApiError, ErrorCode};
use crate::AppState;

#[derive(Deserialize)]
pub struct CreateGroupRequest {
    pub name: String,
    pub description: Option<String>,
}

#[derive(Deserialize)]
pub struct UpdateGroupRequest {
    pub name: Option<String>,
    pub description: Option<String>,
}

#[derive(Deserialize)]
pub struct AddMemberRequest {
    pub user_id: Uuid,
    pub role: Option<String>,
}

#[derive(Deserialize)]
pub struct UpdateMemberRoleRequest {
    pub role: String,
}

/// POST /groups
pub async fn create_group(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Json(req): Json<CreateGroupRequest>,
) -> Result<(StatusCode, Json<Group>), ApiError> {
    let now = chrono::Utc::now();
    let group = Group {
        id: Uuid::new_v4(),
        name: req.name,
        description: req.description,
        avatar_url: None,
        created_at: now,
        updated_at: now,
        created_by: user_id,
    };

    state.storage.groups().create(&group).await.map_err(|e| {
        tracing::error!("Failed to create group: {}", e);
        ApiError::internal()
    })?;

    // Add creator as owner
    let member = GroupMember {
        id: Uuid::new_v4(),
        group_id: group.id,
        user_id,
        role: GroupRole::Owner,
        joined_at: now,
    };
    let _ = state.storage.groups().add_member(&member).await;

    // Audit: group created
    let audit = lullaby_common::AuditLog::new(user_id, lullaby_common::AuditAction::GroupCreated)
        .with_details(&format!("group_id={}, name={}", group.id, group.name));
    let _ = state.storage.audit().record_audit(&audit).await;

    Ok((StatusCode::CREATED, Json(group)))
}

/// GET /groups
pub async fn list_groups(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
) -> Result<Json<Vec<Group>>, ApiError> {
    let groups = state
        .storage
        .groups()
        .list_by_user(user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to list groups: {}", e);
            ApiError::internal()
        })?;
    Ok(Json(groups))
}

/// GET /groups/:group_id
pub async fn get_group(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path(group_id): Path<Uuid>,
) -> Result<Json<Group>, ApiError> {
    // Verify membership
    state
        .storage
        .groups()
        .get_member(group_id, user_id)
        .await
        .map_err(|_| ApiError::internal())?
        .ok_or_else(|| {
            ApiError::from_code(ErrorCode::NotAGroupMember, "Not a member of this group")
        })?;

    let group = state
        .storage
        .groups()
        .get(group_id)
        .await
        .map_err(|_| ApiError::internal())?
        .ok_or_else(|| ApiError::from_code(ErrorCode::GroupNotFound, "Group not found"))?;
    Ok(Json(group))
}

/// PUT /groups/:group_id
pub async fn update_group(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path(group_id): Path<Uuid>,
    Json(req): Json<UpdateGroupRequest>,
) -> Result<Json<Group>, ApiError> {
    let member = state
        .storage
        .groups()
        .get_member(group_id, user_id)
        .await
        .map_err(|_| ApiError::internal())?
        .ok_or_else(|| ApiError::from_code(ErrorCode::NotAGroupMember, "Not a member"))?;
    if !member.role.can_manage_members() {
        return Err(ApiError::from_code(
            ErrorCode::InsufficientGroupRole,
            "Insufficient permissions",
        ));
    }

    let mut group = state
        .storage
        .groups()
        .get(group_id)
        .await
        .map_err(|_| ApiError::internal())?
        .ok_or_else(|| ApiError::from_code(ErrorCode::GroupNotFound, "Group not found"))?;

    if let Some(name) = req.name {
        group.name = name;
    }
    if let Some(desc) = req.description {
        group.description = Some(desc);
    }
    group.updated_at = chrono::Utc::now();

    state
        .storage
        .groups()
        .update(&group)
        .await
        .map_err(|_| ApiError::internal())?;
    Ok(Json(group))
}

/// DELETE /groups/:group_id
pub async fn delete_group(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path(group_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let member = state
        .storage
        .groups()
        .get_member(group_id, user_id)
        .await
        .map_err(|_| ApiError::internal())?
        .ok_or_else(|| ApiError::from_code(ErrorCode::NotAGroupMember, "Not a member"))?;
    if !member.role.can_delete_group() {
        return Err(ApiError::from_code(
            ErrorCode::GroupOwnerRequired,
            "Only the owner can delete a group",
        ));
    }
    state
        .storage
        .groups()
        .delete(group_id)
        .await
        .map_err(|_| ApiError::internal())?;

    // Audit: group deleted
    let audit = lullaby_common::AuditLog::new(user_id, lullaby_common::AuditAction::GroupDeleted)
        .with_details(&format!("group_id={}", group_id));
    let _ = state.storage.audit().record_audit(&audit).await;

    Ok(StatusCode::NO_CONTENT)
}

/// POST /groups/:group_id/members
pub async fn add_group_member(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path(group_id): Path<Uuid>,
    Json(req): Json<AddMemberRequest>,
) -> Result<(StatusCode, Json<GroupMember>), ApiError> {
    let caller = state
        .storage
        .groups()
        .get_member(group_id, user_id)
        .await
        .map_err(|_| ApiError::internal())?
        .ok_or_else(|| ApiError::from_code(ErrorCode::NotAGroupMember, "Not a member"))?;
    if !caller.role.can_manage_members() {
        return Err(ApiError::from_code(
            ErrorCode::InsufficientGroupRole,
            "Insufficient permissions",
        ));
    }

    let role = req
        .role
        .as_deref()
        .map(GroupRole::from_str)
        .unwrap_or(GroupRole::Member);
    let member = GroupMember {
        id: Uuid::new_v4(),
        group_id,
        user_id: req.user_id,
        role,
        joined_at: chrono::Utc::now(),
    };
    state
        .storage
        .groups()
        .add_member(&member)
        .await
        .map_err(|e| {
            tracing::error!("Failed to add member: {}", e);
            ApiError::internal()
        })?;

    // Audit: group member added
    let audit =
        lullaby_common::AuditLog::new(user_id, lullaby_common::AuditAction::GroupMemberAdded)
            .with_details(&format!(
                "group_id={}, member_user_id={}",
                group_id, req.user_id
            ));
    let _ = state.storage.audit().record_audit(&audit).await;

    Ok((StatusCode::CREATED, Json(member)))
}

/// GET /groups/:group_id/members
pub async fn list_group_members(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path(group_id): Path<Uuid>,
) -> Result<Json<Vec<GroupMember>>, ApiError> {
    // Verify membership
    state
        .storage
        .groups()
        .get_member(group_id, user_id)
        .await
        .map_err(|_| ApiError::internal())?
        .ok_or_else(|| ApiError::from_code(ErrorCode::NotAGroupMember, "Not a member"))?;

    let members = state
        .storage
        .groups()
        .list_members(group_id)
        .await
        .map_err(|_| ApiError::internal())?;
    Ok(Json(members))
}

/// PUT /groups/:group_id/members/:member_user_id
pub async fn update_group_member_role(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path((group_id, member_user_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<UpdateMemberRoleRequest>,
) -> Result<StatusCode, ApiError> {
    let caller = state
        .storage
        .groups()
        .get_member(group_id, user_id)
        .await
        .map_err(|_| ApiError::internal())?
        .ok_or_else(|| ApiError::from_code(ErrorCode::NotAGroupMember, "Not a member"))?;
    if !caller.role.can_manage_members() {
        return Err(ApiError::from_code(
            ErrorCode::InsufficientGroupRole,
            "Insufficient permissions",
        ));
    }

    let role = GroupRole::from_str(&req.role);
    state
        .storage
        .groups()
        .update_member_role(group_id, member_user_id, role)
        .await
        .map_err(|_| ApiError::internal())?;
    Ok(StatusCode::OK)
}

/// DELETE /groups/:group_id/members/:member_user_id
pub async fn remove_group_member(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path((group_id, member_user_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let caller = state
        .storage
        .groups()
        .get_member(group_id, user_id)
        .await
        .map_err(|_| ApiError::internal())?
        .ok_or_else(|| ApiError::from_code(ErrorCode::NotAGroupMember, "Not a member"))?;
    if !caller.role.can_manage_members() && user_id != member_user_id {
        return Err(ApiError::from_code(
            ErrorCode::InsufficientGroupRole,
            "Insufficient permissions",
        ));
    }

    state
        .storage
        .groups()
        .remove_member(group_id, member_user_id)
        .await
        .map_err(|_| ApiError::internal())?;

    // Audit: group member removed
    let audit =
        lullaby_common::AuditLog::new(user_id, lullaby_common::AuditAction::GroupMemberRemoved)
            .with_details(&format!(
                "group_id={}, member_user_id={}",
                group_id, member_user_id
            ));
    let _ = state.storage.audit().record_audit(&audit).await;

    Ok(StatusCode::NO_CONTENT)
}
