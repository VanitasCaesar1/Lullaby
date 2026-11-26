//! Email verification handlers

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use chrono::Utc;
use lullaby_common::{AuditAction, AuditLog, EmailVerificationToken};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::AppState;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct SendVerificationRequest {
    /// Accepted only for older clients that echo the account's own address. Any other value is
    /// refused: changing the address goes through `POST /account/email/change`.
    pub email: Option<String>,
}

const USE_EMAIL_CHANGE_FLOW: &str =
    "To use a different email address, start from the email change flow";
const VERIFY_LINK_INVALID: &str = "This verification link is invalid or has expired";

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SendVerificationResponse {
    pub message: String,
    pub email: String,
    pub expires_in_hours: u32,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct VerifyEmailResponse {
    pub message: String,
    pub email: String,
    pub verified_at: String,
}

/// Plain `{"error": ...}` body, the shape the other account handlers use.
fn email_err(status: StatusCode, message: &str) -> (StatusCode, Json<serde_json::Value>) {
    (status, Json(serde_json::json!({ "error": message })))
}

/// POST /email/verify/send - Send verification email (authenticated)
///
/// Verifies the account's current email only; the address is never taken from the body.
#[utoipa::path(
    post,
    path = "/email/verify/send",
    tag = "Account",
    operation_id = "send_verification",
    request_body = SendVerificationRequest,
    responses(
        (status = 200, description = "Success", body = SendVerificationResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ApiErrorPlain),
        (status = 404, description = "Not found", body = crate::openapi::ApiErrorPlain),
        (status = 409, description = "Conflict", body = crate::openapi::ApiErrorPlain),
        (status = 500, description = "Server error", body = crate::openapi::ApiErrorPlain),
        (status = 401, response = crate::openapi::EmptyRefusal)
    ),
    security(("bearer" = []))
)]
pub async fn send_verification(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Json(req): Json<SendVerificationRequest>,
) -> Result<Json<SendVerificationResponse>, (StatusCode, Json<serde_json::Value>)> {
    let user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(|e| {
            tracing::error!(user_id = %user_id, error = %e, "Failed to load user for email verification");
            email_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?
        .ok_or_else(|| email_err(StatusCode::NOT_FOUND, "User not found"))?;

    // The body may only repeat the current address; anything else is an address change.
    if let Some(requested) = req.email.as_deref() {
        if !requested.trim().eq_ignore_ascii_case(&user.email) {
            return Err(email_err(StatusCode::BAD_REQUEST, USE_EMAIL_CHANGE_FLOW));
        }
    }

    let email = user.email.clone();

    if user.email_verified {
        return Err(email_err(
            StatusCode::CONFLICT,
            "This email address is already verified",
        ));
    }

    let _ = state
        .storage
        .verification()
        .delete_user_verifications(user_id)
        .await;

    let token = EmailVerificationToken::new(user_id, &email);

    state
        .storage
        .verification()
        .create_email_verification(&token)
        .await
        .map_err(|e| {
            tracing::error!(user_id = %user_id, error = %e, "Failed to store email verification");
            email_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?;

    let audit = AuditLog::new(user_id, AuditAction::EmailVerificationSent)
        .with_details("Verification email sent to the current address");
    let _ = state.storage.audit().record_audit(&audit).await;

    // Send the actual verification email
    let _ = state
        .email_service
        .send_verification(&email, user.name.as_deref(), &token.token)
        .await;

    tracing::info!(user_id = %user_id, "Email verification sent");

    Ok(Json(SendVerificationResponse {
        message: "Verification email sent".to_string(),
        email,
        expires_in_hours: 24,
    }))
}

/// POST /email/verify/:token - Verify email with token (public)
///
/// Marks the user's current email verified. The token is consumed first and atomically; a token
/// issued for any other address (for example before an email change) verifies nothing and
/// never changes `users.email`.
#[utoipa::path(
    post,
    path = "/email/verify/{token}",
    tag = "Account",
    operation_id = "verify_email",
    params(("token" = String, Path)),
    responses(
        (status = 200, description = "Success", body = VerifyEmailResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ApiErrorPlain),
        (status = 404, description = "Not found", body = crate::openapi::ApiErrorPlain),
        (status = 500, description = "Server error", body = crate::openapi::ApiErrorPlain),
        (status = 429, response = crate::openapi::EmptyRefusal)
    )
)]
pub async fn verify_email(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(token): Path<String>,
) -> Result<Json<VerifyEmailResponse>, (StatusCode, Json<serde_json::Value>)> {
    let verification = state
        .storage
        .verification()
        .use_email_verification(&token)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Failed to consume email verification token");
            email_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?
        .ok_or_else(|| email_err(StatusCode::NOT_FOUND, VERIFY_LINK_INVALID))?;
    // `use_email_verification` claims the token atomically and only returns a
    // token that was unused and unexpired, so no further validity check here
    // (the returned row is already marked `used`).

    let mut user = state
        .storage
        .users()
        .get(verification.user_id)
        .await
        .map_err(|e| {
            tracing::error!(user_id = %verification.user_id, error = %e, "Failed to load user for email verification");
            email_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?
        .ok_or_else(|| email_err(StatusCode::NOT_FOUND, VERIFY_LINK_INVALID))?;

    // The token is already spent. It counts for the address the account has now, or for an e-mail
    // credential the account added (`POST /credentials`), which it verifies and nothing else.
    if !verification.email.eq_ignore_ascii_case(&user.email) {
        return verify_added_email(&state, &headers, &user, &verification.email).await;
    }

    user.email_verified = true;
    user.updated_at = Utc::now();

    state.storage.users().update(&user).await.map_err(|e| {
        tracing::error!(user_id = %user.id, error = %e, "Failed to mark email verified");
        email_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
    })?;

    // Keep the credential row of the same address in step with the column.
    if let Err(e) = verify_credential_row(&state, user.id, &user.email).await {
        tracing::error!(user_id = %user.id, error = %e, "Could not mark the email credential verified");
    }

    let audit = AuditLog::new(user.id, AuditAction::EmailVerified).with_details("Email verified");
    let _ = state.storage.audit().record_audit(&audit).await;

    tracing::info!(user_id = %user.id, "Email verified");

    Ok(Json(VerifyEmailResponse {
        message: "Email verified successfully".to_string(),
        email: user.email,
        verified_at: Utc::now().to_rfc3339(),
    }))
}

/// Mark `user_id`'s active, unverified e-mail credential for `address` verified. Whether one
/// existed is not an error.
async fn verify_credential_row(
    state: &AppState,
    user_id: Uuid,
    address: &str,
) -> lullaby_common::Result<bool> {
    let wanted = address.trim().to_lowercase();
    let credentials = state.storage.credentials();
    let own = credentials
        .list_by_user(user_id)
        .await?
        .into_iter()
        .find(|c| {
            c.credential_type == lullaby_common::CredentialType::Email
                && c.identifier_normalized == wanted
        });
    match own {
        Some(cred) if !cred.is_verified => {
            credentials.verify(cred.id).await?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// The token named an address that is not `users.email`: it verifies the account's own e-mail
/// credential for that address, and never touches `users.email`. Any other address (one the
/// account no longer has, or never had) is the same invalid link as before. The address must not
/// be proved by someone else already, and other accounts' unproven claims to it are released.
async fn verify_added_email(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    user: &lullaby_common::User,
    address: &str,
) -> Result<Json<VerifyEmailResponse>, (StatusCode, Json<serde_json::Value>)> {
    let invalid = || email_err(StatusCode::BAD_REQUEST, VERIFY_LINK_INVALID);
    let normalized = address.trim().to_lowercase();
    let internal = |e: lullaby_common::Error| {
        tracing::error!(user_id = %user.id, error = %e, "Failed to verify an added email credential");
        email_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
    };

    let held = state
        .storage
        .credentials()
        .list_by_user(user.id)
        .await
        .map_err(internal)?
        .into_iter()
        .any(|c| {
            c.credential_type == lullaby_common::CredentialType::Email
                && c.identifier_normalized == normalized
        });
    if !held {
        tracing::warn!(user_id = %user.id, "Email verification token does not match the current email");
        return Err(invalid());
    }
    if let Some(proved) = state
        .storage
        .credentials()
        .find_verified(lullaby_common::CredentialType::Email, &normalized)
        .await
        .map_err(internal)?
    {
        if proved.user_id != user.id {
            return Err(email_err(
                StatusCode::CONFLICT,
                "That email address is already in use",
            ));
        }
    }
    verify_credential_row(state, user.id, &normalized)
        .await
        .map_err(internal)?;
    super::proven_identifier::release_unproven_claims(
        state,
        headers,
        lullaby_common::CredentialType::Email,
        &normalized,
        user.id,
    )
    .await
    .map_err(internal)?;

    let audit = AuditLog::new(user.id, AuditAction::EmailVerified)
        .with_details("Added email address verified");
    let _ = state.storage.audit().record_audit(&audit).await;
    tracing::info!(user_id = %user.id, "Added email credential verified");

    Ok(Json(VerifyEmailResponse {
        message: "Email verified successfully".to_string(),
        email: normalized,
        verified_at: Utc::now().to_rfc3339(),
    }))
}

/// POST /email/resend - Resend verification email (authenticated)
pub async fn resend_verification(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
) -> Result<Json<SendVerificationResponse>, StatusCode> {
    let user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;

    if user.email_verified {
        return Err(StatusCode::CONFLICT);
    }

    let (allowed, _count) = state
        .storage
        .audit()
        .check_email_rate_limit(&format!("verify:{}", user.email), 3600, 3)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    if !allowed {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }

    let _ = state
        .storage
        .verification()
        .delete_user_verifications(user_id)
        .await;

    let token = EmailVerificationToken::new(user_id, &user.email);

    state
        .storage
        .verification()
        .create_email_verification(&token)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let audit = AuditLog::new(user_id, AuditAction::EmailVerificationSent)
        .with_details("Verification email resent");
    let _ = state.storage.audit().record_audit(&audit).await;

    // Send the actual verification email
    let email = user.email.clone();
    let _ = state
        .email_service
        .send_verification(&email, user.name.as_deref(), &token.token)
        .await;

    tracing::info!(user_id = %user_id, "Email verification resent");

    Ok(Json(SendVerificationResponse {
        message: "Verification email resent".to_string(),
        email,
        expires_in_hours: 24,
    }))
}
