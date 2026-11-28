use axum::{
    extract::{Extension, Path, State},
    http::StatusCode,
    Json,
};
use lullaby_common::{Group, GroupMember, GroupRole};
use serde::Deserialize;
use uuid::Uuid;

use crate::error::LegacyErrorResponse as ErrorResponse;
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
) -> Result<(StatusCode, Json<Group>), (StatusCode, Json<ErrorResponse>)> {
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
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "Failed to create group".into(),
            }),
        )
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
) -> Result<Json<Vec<Group>>, (StatusCode, Json<ErrorResponse>)> {
    let groups = state
        .storage
        .groups()
        .list_by_user(user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to list groups: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to list groups".into(),
                }),
            )
        })?;
    Ok(Json(groups))
}

/// GET /groups/:group_id
pub async fn get_group(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path(group_id): Path<Uuid>,
) -> Result<Json<Group>, (StatusCode, Json<ErrorResponse>)> {
    // Verify membership
    state
        .storage
        .groups()
        .get_member(group_id, user_id)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".into(),
                }),
            )
        })?
        .ok_or_else(|| {
            (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "Not a member of this group".into(),
                }),
            )
        })?;

    let group = state
        .storage
        .groups()
        .get(group_id)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".into(),
                }),
            )
        })?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "Group not found".into(),
                }),
            )
        })?;
    Ok(Json(group))
}

/// PUT /groups/:group_id
pub async fn update_group(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path(group_id): Path<Uuid>,
    Json(req): Json<UpdateGroupRequest>,
) -> Result<Json<Group>, (StatusCode, Json<ErrorResponse>)> {
    let member = state
        .storage
        .groups()
        .get_member(group_id, user_id)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".into(),
                }),
            )
        })?
        .ok_or_else(|| {
            (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "Not a member".into(),
                }),
            )
        })?;
    if !member.role.can_manage_members() {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "Insufficient permissions".into(),
            }),
        ));
    }

    let mut group = state
        .storage
        .groups()
        .get(group_id)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".into(),
                }),
            )
        })?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "Group not found".into(),
                }),
            )
        })?;

    if let Some(name) = req.name {
        group.name = name;
    }
    if let Some(desc) = req.description {
        group.description = Some(desc);
    }
    group.updated_at = chrono::Utc::now();

    state.storage.groups().update(&group).await.map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "Failed to update group".into(),
            }),
        )
    })?;
    Ok(Json(group))
}

/// DELETE /groups/:group_id
pub async fn delete_group(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path(group_id): Path<Uuid>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    let member = state
        .storage
        .groups()
        .get_member(group_id, user_id)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".into(),
                }),
            )
        })?
        .ok_or_else(|| {
            (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "Not a member".into(),
                }),
            )
        })?;
    if !member.role.can_delete_group() {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "Only the owner can delete a group".into(),
            }),
        ));
    }
    state.storage.groups().delete(group_id).await.map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "Failed to delete group".into(),
            }),
        )
    })?;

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
) -> Result<(StatusCode, Json<GroupMember>), (StatusCode, Json<ErrorResponse>)> {
    let caller = state
        .storage
        .groups()
        .get_member(group_id, user_id)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".into(),
                }),
            )
        })?
        .ok_or_else(|| {
            (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "Not a member".into(),
                }),
            )
        })?;
    if !caller.role.can_manage_members() {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "Insufficient permissions".into(),
            }),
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
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to add member".into(),
                }),
            )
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
) -> Result<Json<Vec<GroupMember>>, (StatusCode, Json<ErrorResponse>)> {
    // Verify membership
    state
        .storage
        .groups()
        .get_member(group_id, user_id)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".into(),
                }),
            )
        })?
        .ok_or_else(|| {
            (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "Not a member".into(),
                }),
            )
        })?;

    let members = state
        .storage
        .groups()
        .list_members(group_id)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to list members".into(),
                }),
            )
        })?;
    Ok(Json(members))
}

/// PUT /groups/:group_id/members/:member_user_id
pub async fn update_group_member_role(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path((group_id, member_user_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<UpdateMemberRoleRequest>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    let caller = state
        .storage
        .groups()
        .get_member(group_id, user_id)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".into(),
                }),
            )
        })?
        .ok_or_else(|| {
            (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "Not a member".into(),
                }),
            )
        })?;
    if !caller.role.can_manage_members() {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "Insufficient permissions".into(),
            }),
        ));
    }

    let role = GroupRole::from_str(&req.role);
    state
        .storage
        .groups()
        .update_member_role(group_id, member_user_id, role)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to update role".into(),
                }),
            )
        })?;
    Ok(StatusCode::OK)
}

/// DELETE /groups/:group_id/members/:member_user_id
pub async fn remove_group_member(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path((group_id, member_user_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    let caller = state
        .storage
        .groups()
        .get_member(group_id, user_id)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".into(),
                }),
            )
        })?
        .ok_or_else(|| {
            (
                StatusCode::FORBIDDEN,
                Json(ErrorResponse {
                    error: "Not a member".into(),
                }),
            )
        })?;
    if !caller.role.can_manage_members() && user_id != member_user_id {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "Insufficient permissions".into(),
            }),
        ));
    }

    state
        .storage
        .groups()
        .remove_member(group_id, member_user_id)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to remove member".into(),
                }),
            )
        })?;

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
