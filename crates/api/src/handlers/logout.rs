use axum::{extract::State, Json};
use lullaby_core::JwtService;
use serde::{Deserialize, Serialize};

use crate::AppState;

use crate::error::ApiError;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct LogoutRequest {
    pub refresh_token: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct LogoutResponse {
    pub message: String,
}

#[utoipa::path(
    post,
    path = "/logout",
    tag = "Sign in",
    operation_id = "logout",
    request_body = LogoutRequest,
    responses(
        (status = 200, description = "Success", body = LogoutResponse),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody),
        (status = 500, description = "Server error", body = crate::openapi::ErrorBody)
    )
)]
pub async fn logout(
    State(state): State<AppState>,
    Json(req): Json<LogoutRequest>,
) -> Result<Json<LogoutResponse>, ApiError> {
    let refresh_token_hash = JwtService::hash_refresh_token(&req.refresh_token);

    // Find and delete the session by refresh token hash
    match state
        .storage
        .sessions()
        .get_by_refresh_hash(&refresh_token_hash)
        .await
    {
        Ok(Some(session)) => {
            let user_id = session.user_id;
            let session_id = session.id;
            let _ = state.storage.sessions().delete(session_id).await;

            // Audit: record logout
            let audit = lullaby_common::AuditLog::new(user_id, lullaby_common::AuditAction::Logout)
                .with_details(&format!("session_id: {}", session_id));
            let _ = state.storage.audit().record_audit(&audit).await;

            tracing::info!(user_id = %user_id, session_id = %session_id, "User logged out");
        }
        _ => {
            tracing::info!(token_hash = %refresh_token_hash, "Logout requested (session not found)");
        }
    }

    Ok(Json(LogoutResponse {
        message: "Logged out successfully".to_string(),
    }))
}

#[allow(dead_code)]
/// Logout with user context (from auth middleware)
pub async fn logout_with_user(
    State(state): State<AppState>,
    user_id: uuid::Uuid,
    Json(req): Json<LogoutRequest>,
) -> Result<Json<LogoutResponse>, ApiError> {
    let refresh_token_hash = JwtService::hash_refresh_token(&req.refresh_token);

    // Find the session for this user with matching refresh token
    let sessions = state
        .storage
        .sessions()
        .get_by_user(user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to get sessions: {}", e);
            ApiError::internal()
        })?;

    for session in sessions {
        // H5: Use constant-time comparison to prevent timing side-channel attacks
        let session_hash_bytes = session.refresh_token_hash.as_bytes();
        let provided_hash_bytes = refresh_token_hash.as_bytes();
        let is_match = if session_hash_bytes.len() == provided_hash_bytes.len() {
            let mut diff: u8 = 0;
            for (a, b) in session_hash_bytes.iter().zip(provided_hash_bytes.iter()) {
                diff |= a ^ b;
            }
            diff == 0
        } else {
            false
        };

        if is_match {
            state
                .storage
                .sessions()
                .delete(session.id)
                .await
                .map_err(|e| {
                    tracing::error!("Failed to delete session: {}", e);
                    ApiError::internal()
                })?;

            tracing::info!(user_id = %user_id, session_id = %session.id, "User logged out");

            // Audit: record logout
            let audit = lullaby_common::AuditLog::new(user_id, lullaby_common::AuditAction::Logout)
                .with_details(&format!("session_id: {}", session.id));
            let _ = state.storage.audit().record_audit(&audit).await;

            break;
        }
    }

    Ok(Json(LogoutResponse {
        message: "Logged out successfully".to_string(),
    }))
}
