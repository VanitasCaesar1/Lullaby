use axum::{extract::State, http::StatusCode, Extension, Json};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::AppState;
use lullaby_common::RecoveryContact;

// ── Request/Response types ──

#[derive(Deserialize, utoipa::ToSchema)]
pub struct AddRecoveryContactRequest {
    pub contact_phone: String,
    pub contact_name: String,
    pub relationship: String,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct RecoveryContactResponse {
    pub id: String,
    pub contact_phone: String,
    pub contact_name: String,
    pub relationship: String,
    pub is_active: bool,
    pub created_at: String,
}

impl From<RecoveryContact> for RecoveryContactResponse {
    fn from(c: RecoveryContact) -> Self {
        Self {
            id: c.id.to_string(),
            contact_phone: c.contact_phone,
            contact_name: c.contact_name,
            relationship: c.relationship,
            is_active: c.is_active,
            created_at: c.created_at.to_rfc3339(),
        }
    }
}

#[derive(Serialize)]
pub struct ErrorResponse {
    pub error: String,
}

// ── Handlers ──

/// List recovery contacts for the authenticated user (max 3).
#[utoipa::path(
    get,
    path = "/recovery/contacts",
    tag = "Recovery",
    operation_id = "list_recovery_contacts",
    responses(
        (status = 200, description = "Up to three contacts", body = Vec<RecoveryContactResponse>),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ApiErrorPlain)
    ),
    security(("bearer" = []))
)]
pub async fn list_recovery_contacts(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
) -> Result<Json<Vec<RecoveryContactResponse>>, (StatusCode, Json<ErrorResponse>)> {
    let contacts = state
        .storage
        .recovery()
        .list_contacts(user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to list recovery contacts: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".into(),
                }),
            )
        })?;

    Ok(Json(
        contacts
            .into_iter()
            .map(RecoveryContactResponse::from)
            .collect(),
    ))
}

/// Add a recovery contact (max 3 per user).
#[utoipa::path(
    post,
    path = "/recovery/contacts",
    tag = "Recovery",
    operation_id = "add_recovery_contact",
    request_body = AddRecoveryContactRequest,
    responses(
        (status = 201, description = "Created", body = RecoveryContactResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ApiErrorPlain),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody),
        (status = 409, description = "Conflict", body = crate::openapi::ApiErrorPlain),
        (status = 500, description = "Server error", body = crate::openapi::ApiErrorPlain)
    ),
    security(("bearer" = []))
)]
pub async fn add_recovery_contact(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Json(req): Json<AddRecoveryContactRequest>,
) -> Result<(StatusCode, Json<RecoveryContactResponse>), (StatusCode, Json<ErrorResponse>)> {
    if req.contact_phone.is_empty() || req.contact_name.is_empty() || req.relationship.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "contact_phone, contact_name, and relationship are required".into(),
            }),
        ));
    }

    // Enforce max 3 contacts
    let count = state
        .storage
        .recovery()
        .count_contacts(user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to count recovery contacts: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".into(),
                }),
            )
        })?;

    if count >= 3 {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Maximum 3 recovery contacts allowed".into(),
            }),
        ));
    }

    // Optionally resolve contact_user_id if the phone belongs to an existing user
    let contact_user_id = state
        .storage
        .credentials()
        .find_by_identifier(
            lullaby_common::CredentialType::Phone,
            req.contact_phone.trim(),
        )
        .await
        .ok()
        .flatten()
        .map(|c| c.user_id);

    let now = Utc::now();
    let contact = RecoveryContact {
        id: Uuid::new_v4(),
        user_id,
        contact_user_id,
        contact_phone: req.contact_phone,
        contact_name: req.contact_name,
        relationship: req.relationship,
        is_active: true,
        created_at: now,
    };

    state
        .storage
        .recovery()
        .add_contact(&contact)
        .await
        .map_err(|e| {
            tracing::error!("Failed to add recovery contact: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to add contact".into(),
                }),
            )
        })?;

    Ok((
        StatusCode::CREATED,
        Json(RecoveryContactResponse::from(contact)),
    ))
}

/// Remove (deactivate) a recovery contact.
#[utoipa::path(
    delete,
    path = "/recovery/contacts/{id}",
    tag = "Recovery",
    params(("id" = uuid::Uuid, Path, description = "The contact id")),
    operation_id = "remove_recovery_contact",
    responses(
        (status = 204, description = "Removed", body = ()),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody),
        (status = 404, description = "Not found", body = crate::openapi::ApiErrorPlain),
        (status = 500, description = "Server error", body = crate::openapi::ApiErrorPlain)
    ),
    security(("bearer" = []))
)]
pub async fn remove_recovery_contact(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    axum::extract::Path(contact_id): axum::extract::Path<Uuid>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    let removed = state
        .storage
        .recovery()
        .remove_contact(contact_id, user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to remove recovery contact: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to remove contact".into(),
                }),
            )
        })?;

    if !removed {
        return Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "Contact not found".into(),
            }),
        ));
    }

    Ok(StatusCode::NO_CONTENT)
}

// ── Helpers ──
