//! Passkey promotion check
//!
//! GET /passkey/promote — Check if user should be prompted to register a passkey.
//! Returns whether to show the promotion and how many times it's been shown.

use axum::{extract::State, http::StatusCode, Extension, Json};
use serde::Serialize;
use uuid::Uuid;

use crate::error::LegacyErrorResponse as ErrorResponse;
use crate::AppState;

#[derive(Debug, Serialize)]
pub struct PasskeyPromoteResponse {
    /// Whether to show the passkey promotion prompt
    pub should_promote: bool,
    /// Whether the user already has a passkey
    pub has_passkey: bool,
    /// Number of registered passkeys
    pub passkey_count: usize,
}

/// Check if user should be prompted to register a passkey.
///
/// GET /passkey/promote
///
/// Logic:
/// - If user already has a passkey → don't promote
/// - If user has no passkey → promote
/// - Client tracks show count locally (max 3 prompts)
pub async fn passkey_promote(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
) -> Result<Json<PasskeyPromoteResponse>, (StatusCode, Json<ErrorResponse>)> {
    let user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to get user: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".to_string(),
                }),
            )
        })?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "User not found".to_string(),
                }),
            )
        })?;

    let has_passkey = user.has_passkeys();
    let passkey_count = user.webauthn_credentials.len();

    Ok(Json(PasskeyPromoteResponse {
        should_promote: !has_passkey,
        has_passkey,
        passkey_count,
    }))
}
