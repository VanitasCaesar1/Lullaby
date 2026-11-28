//! Organizations, end to end: the platform admin view of one
//! organization, its public and private metadata, leaving an organization and moving
//! ownership. The member, invitation and edit routes live next to the ones they extend
//! (`sso.rs`, `organizations.rs`).
//!
//! - `GET /admin/organizations/:org_id` and `PUT /admin/organizations/:org_id/metadata` sit
//!   behind `admin_middleware`: platform admins only.
//! - `POST /organizations/:org_id/leave` is for the caller themselves; the owner is refused
//!   until ownership has moved.
//! - `POST /organizations/:org_id/transfer-ownership` is for the owner or a platform admin.
//!
//! Every write records an audit event with the actor. Events carry ids and field names only,
//! never an email address, a phone number or metadata values.

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use lullaby_common::audit::{key as audit_key, AuditActor, AuditEvent, AuditTarget};
use lullaby_common::InvitationStatus;
use lullaby_storage::organizations::{RemoveOutcome, RestoreOutcome, TransferOutcome};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::organizations::{json_object_ok, load_active_org, load_org};
use super::sso::is_platform_admin;
use crate::error::{ApiError, ErrorCode};
use crate::AppState;

/// Record an organization event with the request context, and the actor as `admin` when the
/// caller acts by platform-admin power (`console_audit::org_route_event`).
async fn audit(state: &AppState, event: AuditEvent) {
    let event = super::console_audit::org_route_event(state, event).await;
    if let Err(e) = state.storage.audit().record_event(&event).await {
        tracing::error!(error = %e, "Failed to write organization audit event");
    }
}

fn membership_event(actor: Uuid, org_id: Uuid, metadata: serde_json::Value) -> AuditEvent {
    AuditEvent::new(audit_key::ORGANIZATION_MEMBERSHIP_UPDATED)
        .actor(AuditActor::user(actor))
        .target(AuditTarget::new("organization", org_id))
        .org(org_id)
        .metadata(metadata)
}

// ============================================================================
// Platform admin: one organization
// ============================================================================

#[derive(Debug, Serialize)]
pub struct OwnerView {
    pub user_id: Uuid,
    pub name: Option<String>,
    pub email: String,
}

#[derive(Debug, Serialize)]
pub struct AdminOrganizationDetail {
    pub id: Uuid,
    pub name: String,
    pub slug: String,
    pub kind: String,
    pub status: String,
    /// When and by whom it was archived (archived organizations only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived_by: Option<Uuid>,
    pub parent_id: Option<Uuid>,
    pub created_at: String,
    pub updated_at: String,
    pub is_mfa_required: bool,
    pub has_sso: bool,
    pub settings: lullaby_common::OrganizationSettings,
    pub owner: Option<OwnerView>,
    /// Active, invited and suspended members.
    pub member_count: usize,
    pub pending_invitations: usize,
    /// Readable by members and apps with the organization.
    pub public_metadata: serde_json::Value,
    /// Server and platform admins only; never in an organization response or a token.
    pub private_metadata: serde_json::Value,
}

/// GET /admin/organizations/:org_id
pub async fn admin_get_organization(
    State(state): State<AppState>,
    Extension(_admin_id): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
) -> Result<Json<AdminOrganizationDetail>, ApiError> {
    let store = state.storage.organizations();
    let org = load_org(&state, org_id).await?;
    let private_metadata = store
        .private_metadata(org_id)
        .await?
        .unwrap_or_else(|| serde_json::json!({}));
    let owner = state
        .storage
        .users()
        .get(org.owner_id)
        .await?
        .map(|u| OwnerView {
            user_id: u.id,
            name: u.name.filter(|n| !n.trim().is_empty()),
            email: u.email,
        });
    let member_count = store.list_organization_members(org_id).await?.len();
    let pending_invitations = store
        .list_invitations(org_id)
        .await?
        .iter()
        .filter(|i| i.status == InvitationStatus::Pending)
        .count();
    let has_sso = org.has_sso();
    let archive = store.archive_info(org_id).await?;
    Ok(Json(AdminOrganizationDetail {
        id: org.id,
        name: org.name,
        slug: org.slug,
        kind: org.kind.as_str().to_string(),
        status: org.status.as_str().to_string(),
        archived_at: archive
            .as_ref()
            .and_then(|a| a.archived_at)
            .map(|t| t.to_rfc3339()),
        archived_by: archive.and_then(|a| a.archived_by),
        parent_id: org.parent_id,
        created_at: org.created_at.to_rfc3339(),
        updated_at: org.updated_at.to_rfc3339(),
        is_mfa_required: org.is_mfa_required,
        has_sso,
        settings: org.settings,
        owner,
        member_count,
        pending_invitations,
        public_metadata: org.custom_data,
        private_metadata,
    }))
}

#[derive(Debug, Deserialize)]
pub struct SetMetadataRequest {
    /// Replaces the public metadata when present.
    pub public_metadata: Option<serde_json::Value>,
    /// Replaces the private metadata when present.
    pub private_metadata: Option<serde_json::Value>,
}

#[derive(Debug, Serialize)]
pub struct MetadataResponse {
    pub public_metadata: serde_json::Value,
    pub private_metadata: serde_json::Value,
}

/// PUT /admin/organizations/:org_id/metadata
///
/// Each object that is present replaces the stored one. Both must be JSON objects of at most
/// 16 KiB. The audit event records which objects changed, not their contents.
pub async fn admin_set_organization_metadata(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
    Json(req): Json<SetMetadataRequest>,
) -> Result<Json<MetadataResponse>, ApiError> {
    if req.public_metadata.is_none() && req.private_metadata.is_none() {
        return Err(ApiError::from_code(
            ErrorCode::MetadataRequired,
            "Send public_metadata, private_metadata or both",
        ));
    }
    for value in [&req.public_metadata, &req.private_metadata]
        .into_iter()
        .flatten()
    {
        if !json_object_ok(value) {
            return Err(ApiError::from_code(
                ErrorCode::InvalidMetadata,
                "Metadata must be a JSON object of at most 16 KiB",
            ));
        }
    }
    let store = state.storage.organizations();
    if !store
        .set_metadata(
            org_id,
            req.public_metadata.as_ref(),
            req.private_metadata.as_ref(),
        )
        .await?
    {
        return Err(ApiError::from_code(
            ErrorCode::OrganizationNotFound,
            "Organization not found",
        ));
    }
    audit(
        &state,
        AuditEvent::new(audit_key::ORGANIZATION_METADATA_UPDATED)
            .actor(AuditActor::admin(admin_id))
            .target(AuditTarget::new("organization", org_id))
            .org(org_id)
            .metadata(serde_json::json!({
                "public": req.public_metadata.is_some(),
                "private": req.private_metadata.is_some(),
            })),
    )
    .await;
    let org = load_org(&state, org_id).await?;
    let private_metadata = store
        .private_metadata(org_id)
        .await?
        .unwrap_or_else(|| serde_json::json!({}));
    Ok(Json(MetadataResponse {
        public_metadata: org.custom_data,
        private_metadata,
    }))
}

// ============================================================================
// Restoring an archived organization
// ============================================================================

#[derive(Debug, Serialize)]
pub struct RestoreOrganizationResponse {
    pub id: Uuid,
    pub status: &'static str,
}

/// POST /admin/organizations/:org_id/restore
///
/// Platform admins only (`admin_middleware`), with a step-up proof for `console_org_restore`
/// (a layer in `routes.rs`). An archived organization becomes `active` again. Members and
/// their roles were never changed by the archive, so they are back as they were, and the seat
/// trigger queues every seat for the OpenFGA sync. Refused with 409 `parent_archived` while
/// the parent organization is archived; 409 `organization_not_archived` for a suspended one.
/// An organization that is active already answers 200 and writes no audit event.
pub async fn admin_restore_organization(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: axum::http::HeaderMap,
    Path(org_id): Path<Uuid>,
) -> Result<Json<RestoreOrganizationResponse>, ApiError> {
    let org = load_org(&state, org_id).await?;
    match state
        .storage
        .organizations()
        .restore_organization(org_id)
        .await?
    {
        RestoreOutcome::Restored => {}
        RestoreOutcome::AlreadyActive => {
            return Ok(Json(RestoreOrganizationResponse {
                id: org_id,
                status: "active",
            }))
        }
        RestoreOutcome::NotFound => {
            return Err(ApiError::from_code(
                ErrorCode::OrganizationNotFound,
                "Organization not found",
            ))
        }
        RestoreOutcome::NotArchived => {
            return Err(ApiError::from_code(
                ErrorCode::OrganizationNotArchived,
                "Only an archived organization can be restored",
            ))
        }
        RestoreOutcome::ParentArchived => {
            return Err(ApiError::from_code(
                ErrorCode::ParentArchived,
                "Restore the parent organization first",
            ))
        }
    }
    let event = AuditEvent::new(audit_key::ORGANIZATION_RESTORED)
        .actor(AuditActor::admin(admin_id))
        .target(AuditTarget::new("organization", org_id).named(org.name))
        .org(org_id)
        .metadata(serde_json::json!({ "kind": org.kind.as_str() }));
    super::console_audit::record(&state, super::console_audit::with_request(event, &headers)).await;
    Ok(Json(RestoreOrganizationResponse {
        id: org_id,
        status: "active",
    }))
}

// ============================================================================
// Leaving and ownership
// ============================================================================

fn owner_must_transfer() -> ApiError {
    ApiError::from_code(
        ErrorCode::OwnerMustTransfer,
        "The owner cannot leave. Transfer ownership to another member first.",
    )
}

/// POST /organizations/:org_id/leave
///
/// The caller leaves the organization. 404 when they are not a member; 409 `owner_must_transfer`
/// for the owner. Their account and their other memberships are untouched.
pub async fn leave_organization(
    State(state): State<AppState>,
    Extension(caller): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    // An archived organization takes no member writes; the membership waits for a restore.
    load_active_org(&state, org_id).await?;
    match state
        .storage
        .organizations()
        .remove_member_unless_owner(org_id, caller)
        .await?
    {
        RemoveOutcome::Removed => {}
        RemoveOutcome::IsOwner => return Err(owner_must_transfer()),
        RemoveOutcome::NotMember => {
            return Err(ApiError::from_code(
                ErrorCode::MembershipNotFound,
                "You are not a member of this organization",
            ))
        }
    }
    audit(
        &state,
        membership_event(
            caller,
            org_id,
            serde_json::json!({ "change": "member_left", "user_id": caller }),
        ),
    )
    .await;
    tracing::info!(user_id = %caller, org_id = %org_id, "Member left organization");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
pub struct TransferOwnershipRequest {
    pub user_id: Uuid,
}

#[derive(Debug, Serialize)]
pub struct TransferOwnershipResponse {
    pub organization_id: Uuid,
    pub owner_id: Uuid,
}

/// POST /organizations/:org_id/transfer-ownership
///
/// Only the owner or a platform admin. The new owner must be an active member; the previous
/// owner stays a member with the admin role (where the organization's template has one).
pub async fn transfer_organization_ownership(
    State(state): State<AppState>,
    Extension(caller): Extension<Uuid>,
    step_up: super::console_guard::StepUp,
    Path(org_id): Path<Uuid>,
    Json(req): Json<TransferOwnershipRequest>,
) -> Result<Json<TransferOwnershipResponse>, ApiError> {
    let org = load_active_org(&state, org_id).await?;
    if org.owner_id != caller && !is_platform_admin(&state, caller).await? {
        return Err(ApiError::from_code(
            ErrorCode::OwnerRequired,
            "Only the owner can transfer ownership",
        ));
    }
    // Every transfer needs a proof: the owner's from the account pages, a platform admin's from
    // the console. A refused caller (above) spends none.
    step_up
        .require(&state, super::console_guard::ConsolePurpose::OrgTransfer)
        .await?;
    if req.user_id == org.owner_id {
        return Err(ApiError::from_code(
            ErrorCode::AlreadyTheOwner,
            "That member already owns the organization",
        ));
    }
    match state
        .storage
        .organizations()
        .transfer_ownership(org_id, org.owner_id, req.user_id)
        .await?
    {
        TransferOutcome::Transferred => {}
        TransferOutcome::NotFound => {
            return Err(ApiError::from_code(
                ErrorCode::OrganizationNotFound,
                "Organization not found",
            ))
        }
        TransferOutcome::NotOwner => {
            return Err(ApiError::from_code(
                ErrorCode::OwnershipChanged,
                "Ownership changed while this request ran. Reload and try again.",
            ))
        }
        TransferOutcome::TargetNotActiveMember => {
            return Err(ApiError::from_code(
                ErrorCode::TargetNotActiveMember,
                "The new owner must be an active member of the organization",
            ))
        }
    }
    audit(
        &state,
        membership_event(
            caller,
            org_id,
            serde_json::json!({
                "change": "ownership_transferred",
                "user_id": req.user_id,
                "previous_owner_id": org.owner_id,
            }),
        ),
    )
    .await;
    tracing::info!(user_id = %caller, org_id = %org_id, new_owner_id = %req.user_id, "Organization ownership transferred");
    Ok(Json(TransferOwnershipResponse {
        organization_id: org_id,
        owner_id: req.user_id,
    }))
}
