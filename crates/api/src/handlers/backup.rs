use axum::{extract::State, http::StatusCode, Extension, Json};
use serde::{Deserialize, Serialize};
use treato_auth_core::{generate_backup_codes, hash_backup_code, verify_backup_code};
use uuid::Uuid;

use crate::{error::ApiError, AppState};

use super::register::ErrorResponse;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct BackupCodeVerifyRequest {
    pub code: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct BackupCodesResponse {
    pub codes: Vec<String>,
    pub count: usize,
}

/// POST /2fa/backup/verify - Verify and consume a backup code
#[utoipa::path(
    post,
    path = "/2fa/backup/verify",
    tag = "Two-factor",
    operation_id = "backup_verify",
    request_body = BackupCodeVerifyRequest,
    responses(
        (status = 200, description = "The backup code was valid and is now spent", body = crate::openapi::BackupVerifyResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ApiErrorPlain),
        (status = 401, description = "Invalid backup code", body = crate::openapi::ApiErrorPlain),
        (status = 404, description = "Not found", body = crate::openapi::ApiErrorPlain),
        (status = 500, description = "Server error", body = crate::openapi::ApiErrorPlain)
    ),
    security(("bearer" = []))
)]
pub async fn backup_verify(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Json(req): Json<BackupCodeVerifyRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    let mut user = state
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

    if user.backup_codes.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "No backup codes available".to_string(),
            }),
        ));
    }

    // Find and consume the backup code
    let idx = verify_backup_code(&req.code, &user.backup_codes).ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "Invalid backup code".to_string(),
            }),
        )
    })?;

    // Spend the code in one locked rewrite: of two requests presenting it at once, one wins.
    let stored_hash = user.backup_codes.remove(idx);
    let spent = state
        .storage
        .users()
        .consume_backup_code(user_id, &stored_hash)
        .await
        .map_err(|e| {
            tracing::error!("Failed to consume backup code: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to consume backup code".to_string(),
                }),
            )
        })?;
    if !spent {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "Invalid backup code".to_string(),
            }),
        ));
    }

    tracing::info!(
        user_id = %user_id,
        remaining = user.backup_codes.len(),
        "Backup code used"
    );

    // Audit: backup code used
    let audit = treato_common::AuditLog::new(user_id, treato_common::AuditAction::BackupCodeUsed)
        .with_details(&format!("remaining={}", user.backup_codes.len()));
    let _ = state.storage.audit().record_audit(&audit).await;

    Ok(Json(serde_json::json!({
        "valid": true,
        "remaining": user.backup_codes.len()
    })))
}

/// Body of `POST /2fa/backup/regenerate`: the current authenticator code or an unused backup
/// code, unless the request carries an `mfa_change` step-up proof (`X-Treato-Step-Up`). The body
/// may be left out when a proof is sent.
#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
pub struct BackupRegenerateRequest {
    /// A current TOTP code or an unused backup code.
    #[serde(default)]
    pub code: Option<String>,
}

/// POST /2fa/backup/regenerate - Generate new backup codes (invalidates old ones)
///
/// Needs re-authentication, or a stolen access token could replace the account's backup codes
/// and keep a way in: an `mfa_change` step-up proof (`POST /account/step-up`, sent in
/// `X-Treato-Step-Up`) or a current authenticator code / unused backup code in the body. A
/// proof that is sent is the answer, even beside a code. Without either: `403 step_up_required`
/// with `purpose: mfa_change`; a wrong code is `401`.
#[utoipa::path(
    post,
    path = "/2fa/backup/regenerate",
    tag = "Two-factor",
    operation_id = "backup_regenerate",
    request_body = Option<BackupRegenerateRequest>,
    responses(
        (status = 200, description = "Success", body = BackupCodesResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ApiErrorPlain),
        (status = 401, description = "Wrong code", body = crate::openapi::ApiErrorPlain),
        (status = 403, description = "No code and no `mfa_change` step-up proof (`error: step_up_required`, `purpose: mfa_change`)", body = crate::openapi::ApiErrorPlain),
        (status = 404, description = "Not found", body = crate::openapi::ApiErrorPlain),
        (status = 429, description = "Too many code attempts", body = crate::openapi::ApiErrorPlain),
        (status = 500, description = "Server error", body = crate::openapi::ApiErrorPlain),
        (status = 401, response = crate::openapi::EmptyRefusal)
    ),
    security(("bearer" = []))
)]
pub async fn backup_regenerate(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    headers: axum::http::HeaderMap,
    claims: Option<Extension<treato_auth_core::Claims>>,
    body: Option<Json<BackupRegenerateRequest>>,
) -> Result<Json<BackupCodesResponse>, ApiError> {
    let mut user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(ApiError::internal_from)?
        .ok_or_else(|| ApiError::not_found("user_not_found", "User not found"))?;

    // Must have 2FA enabled to regenerate backup codes
    if !user.has_2fa_enabled() {
        return Err(ApiError::bad_request(
            "two_factor_not_enabled",
            "2FA not enabled",
        ));
    }

    super::totp::require_mfa_change(
        &state,
        &headers,
        claims.as_ref().map(|Extension(c)| c),
        &mut user,
        body.and_then(|Json(b)| b.code).as_deref(),
    )
    .await?;

    // Generate new backup codes
    let backup_codes = generate_backup_codes(10);
    let hashed_codes: Vec<String> = backup_codes.iter().map(|c| hash_backup_code(c)).collect();

    let replaced = state
        .storage
        .users()
        .replace_backup_codes(user_id, &hashed_codes)
        .await
        .map_err(ApiError::internal_from)?;
    if !replaced {
        return Err(ApiError::bad_request(
            "two_factor_not_enabled",
            "2FA not enabled",
        ));
    }

    tracing::info!(user_id = %user_id, "Backup codes regenerated");

    // Audit: backup codes regenerated
    let audit =
        treato_common::AuditLog::new(user_id, treato_common::AuditAction::BackupCodesRegenerated)
            .with_details("10 new codes generated, old codes invalidated");
    let _ = state.storage.audit().record_audit(&audit).await;

    Ok(Json(BackupCodesResponse {
        codes: backup_codes,
        count: 10,
    }))
}

/// GET /2fa/backup/count - Get remaining backup codes count
#[utoipa::path(
    get,
    path = "/2fa/backup/count",
    tag = "Two-factor",
    operation_id = "backup_count",
    responses(
        (status = 200, description = "Backup codes left", body = crate::openapi::CountResponse),
        (status = 404, description = "Not found", body = crate::openapi::ApiErrorPlain),
        (status = 500, description = "Server error", body = crate::openapi::ApiErrorPlain)
    ),
    security(("bearer" = []))
)]
pub async fn backup_count(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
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

    Ok(Json(serde_json::json!({
        "count": user.backup_codes.len()
    })))
}
