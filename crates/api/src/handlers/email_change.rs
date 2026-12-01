//! Email change flow: verify the new email before switching.
//!
//! Re-auth rules (the proof is `reauth::require_reauth`, shared with the other account changes):
//! - password account: `password`;
//! - passwordless account: `request_id` + `otp` from `POST /account/email/change/otp`, a code
//!   sent to the account's verified email (preferred) or, when it has no verified email, its
//!   verified phone;
//! - an account with none of these gets a clear error (set a password, or verify an email or a
//!   phone number).
//!
//! OTP helper: `POST /account/email/change/otp` (authenticated) sends that code and returns
//! `{ request_id, phone_hint, channel, destination_hint, message }`. `phone_hint` is the older
//! name of `destination_hint` and holds the masked destination on either channel (a masked
//! email for an email code). The code is bound to the user, the channel and the address it was
//! sent to, has purpose `reauth` (a sign-in code cannot be replayed here), is attempt-capped and
//! spent once; sends are rate-limited (see `reauth.rs`).

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use chrono::Utc;
use lullaby_common::{AuditAction, AuditLog, Credential, CredentialType};
use lullaby_core::Claims;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::AppState;

use super::reauth::{self, ReauthChannel, ReauthProof};
use super::register::ErrorResponse;
use crate::error::ApiError;

const EMAIL_CHANGE_PREFIX: &str = "email_change:";
const EMAIL_CHANGE_TTL: u64 = 3600; // 1 hour
/// A caller with no password and no verified email or phone has nothing to prove with.
const NO_PROOF: &str =
    "Set a password or verify an email address or phone number to change your email";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EmailChangeRequest {
    pub user_id: Uuid,
    pub old_email: String,
    pub new_email: String,
    pub created_at: i64,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct RequestEmailChangeBody {
    #[serde(default)]
    pub new_email: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    /// Required when the user has a password set.
    #[serde(default)]
    pub password: Option<String>,
    /// From `POST /account/email/change/otp`; required for a passwordless account.
    #[serde(default)]
    pub request_id: Option<String>,
    /// The code sent to the account's verified email (or phone); required for a passwordless
    /// account.
    #[serde(default)]
    pub otp: Option<String>,
}

impl RequestEmailChangeBody {
    fn resolved_email(&self) -> Option<String> {
        self.new_email
            .as_ref()
            .or(self.email.as_ref())
            .map(|e| e.trim().to_lowercase())
            .filter(|e| !e.is_empty())
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct EmailChangeResponse {
    pub message: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct EmailChangeOtpResponse {
    pub request_id: String,
    /// The masked destination, e.g. `••••••3210` for a phone or `a••••@example.com` for an email.
    /// The older name of `destination_hint`, kept for existing apps.
    pub phone_hint: String,
    /// Where the code went: `email` (preferred) or `sms`.
    pub channel: ReauthChannel,
    /// The masked destination, same as `phone_hint`.
    pub destination_hint: String,
    pub message: String,
}

fn err(status: StatusCode, message: impl Into<String>) -> (StatusCode, Json<ErrorResponse>) {
    (
        status,
        Json(ErrorResponse {
            error: message.into(),
        }),
    )
}

fn looks_like_email(email: &str) -> bool {
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    !local.is_empty() && domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.')
}

/// POST /account/email/change/otp — Send a re-auth code to the caller's verified email, else
/// verified phone.
#[utoipa::path(
    post,
    path = "/account/email/change/otp",
    tag = "Account",
    operation_id = "send_email_change_otp",
    responses(
        (status = 200, description = "Success", body = EmailChangeOtpResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ApiErrorPlain),
        (status = 404, description = "Not found", body = crate::openapi::ApiErrorPlain),
        (status = 429, description = "Too many codes requested", body = crate::openapi::ApiErrorPlain),
        (status = 500, description = "Server error", body = crate::openapi::ApiErrorPlain),
        (status = 503, description = "Unavailable", body = crate::openapi::ApiErrorPlain),
        (status = 401, response = crate::openapi::EmptyRefusal)
    ),
    security(("bearer" = []))
)]
pub async fn send_email_change_otp(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
) -> Result<Json<EmailChangeOtpResponse>, ApiError> {
    let user = state
        .storage
        .users()
        .get(user_id)
        .await?
        .ok_or_else(|| ApiError::not_found("user_not_found", "User not found"))?;
    let user = super::ensure_user_active(user)?;

    if user.has_password() {
        return Err(ApiError::bad_request(
            "reauth_password_account",
            "This account uses a password. Enter your password to change email.",
        ));
    }
    if !reauth::can_reauth(&user) {
        return Err(ApiError::bad_request("reauth_unavailable", NO_PROOF));
    }

    let sent = reauth::send_code_email_first(&state, &user).await?;
    Ok(Json(EmailChangeOtpResponse {
        request_id: sent.request_id,
        phone_hint: sent.destination_hint.clone(),
        channel: sent.channel,
        destination_hint: sent.destination_hint,
        message: sent.message,
    }))
}

/// POST /account/email/change — Request email change (sends verification to new email).
#[utoipa::path(
    post,
    path = "/account/email/change",
    tag = "Account",
    operation_id = "request_email_change",
    request_body = RequestEmailChangeBody,
    responses(
        (status = 200, description = "Success", body = EmailChangeResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ApiErrorPlain),
        (status = 401, description = "Unauthorized", body = crate::openapi::ApiErrorPlain),
        (status = 404, description = "Not found", body = crate::openapi::ApiErrorPlain),
        (status = 409, description = "Conflict", body = crate::openapi::ApiErrorPlain),
        (status = 500, description = "Server error", body = crate::openapi::ApiErrorPlain)
    ),
    security(("bearer" = []))
)]
pub async fn request_email_change(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Json(req): Json<RequestEmailChangeBody>,
) -> Result<Json<EmailChangeResponse>, (StatusCode, Json<ErrorResponse>)> {
    let new_email = req
        .resolved_email()
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "Enter a valid email address"))?;

    if !looks_like_email(&new_email) {
        return Err(err(StatusCode::BAD_REQUEST, "Enter a valid email address"));
    }

    let user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to get user for email change: {}", e);
            err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "User not found"))?;

    // Same address — nothing to do.
    if !user.is_phone_only()
        && !user.email.is_empty()
        && user.email.eq_ignore_ascii_case(&new_email)
    {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "That is already your current email address",
        ));
    }

    // Proof it is the owner: the password, or the code from `send_email_change_otp`.
    if !reauth::can_reauth(&user) {
        return Err(err(StatusCode::BAD_REQUEST, NO_PROOF));
    }
    let proof = ReauthProof {
        password: req.password.clone(),
        request_id: req.request_id.clone(),
        otp: req.otp.clone(),
    };
    reauth::require_reauth(&state, &user, &proof)
        .await
        .map_err(|e| err(e.status(), e.message()))?;

    if let Ok(Some(other)) = state.storage.users().get_by_email(&new_email).await {
        if other.id != user_id {
            return Err(err(
                StatusCode::CONFLICT,
                "That email address is already in use",
            ));
        }
    }

    let token = generate_token();
    let change_data = EmailChangeRequest {
        user_id,
        old_email: user.email.clone(),
        new_email: new_email.clone(),
        created_at: Utc::now().timestamp(),
    };

    let key = format!("{}{}", EMAIL_CHANGE_PREFIX, token);
    let json = serde_json::to_string(&change_data).map_err(|e| {
        tracing::error!("Failed to serialize email change data: {}", e);
        err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
    })?;

    state
        .storage
        .sessions()
        .store_temp(&key, &json, EMAIL_CHANGE_TTL)
        .await
        .map_err(|e| {
            tracing::error!("Failed to store email change token: {}", e);
            err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?;

    let verify_url = format!("{}/email-change?token={}", state.config.jwt.issuer, token);
    if let Err(e) = state
        .email_service
        .send_email_change_verification(&new_email, &verify_url, &user.email)
        .await
    {
        tracing::error!(
            user_id = %user_id,
            new_email = %new_email,
            "Failed to send email-change verification: {}",
            e
        );
        let _ = state.storage.sessions().delete_temp(&key).await;
        return Err(err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not send the confirmation email. Please try again.",
        ));
    }

    tracing::info!(
        user_id = %user_id,
        new_email = %new_email,
        "Email change requested"
    );

    Ok(Json(EmailChangeResponse {
        message: "Confirmation email sent. Open the link in that inbox to finish.".to_string(),
    }))
}

/// POST /account/email/change/:token — Confirm email change
///
/// The link belongs to the account that asked for it: another signed-in account gets the same
/// "invalid" answer as an unknown token and does not spend the link. The token is then consumed
/// with one `DELETE ... RETURNING`, so a link works once even when opened twice at the same
/// moment. The change ends every other session; the caller's own (its `sid`) stays.
#[utoipa::path(
    post,
    path = "/account/email/change/{token}",
    tag = "Account",
    operation_id = "confirm_email_change",
    params(("token" = String, Path)),
    responses(
        (status = 200, description = "Success", body = EmailChangeResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ApiErrorPlain),
        (status = 404, description = "Not found", body = crate::openapi::ApiErrorPlain),
        (status = 409, description = "Conflict", body = crate::openapi::ApiErrorPlain),
        (status = 500, description = "Server error", body = crate::openapi::ApiErrorPlain),
        (status = 401, response = crate::openapi::EmptyRefusal)
    ),
    security(("bearer" = []))
)]
pub async fn confirm_email_change(
    State(state): State<AppState>,
    Extension(caller_id): Extension<Uuid>,
    claims: Option<Extension<Claims>>,
    headers: axum::http::HeaderMap,
    Path(token): Path<String>,
) -> Result<Json<EmailChangeResponse>, (StatusCode, Json<ErrorResponse>)> {
    let key = format!("{}{}", EMAIL_CHANGE_PREFIX, token);
    let invalid = || {
        err(
            StatusCode::BAD_REQUEST,
            "This confirmation link is invalid or has expired",
        )
    };

    // Peek first so a stranger holding someone else's link cannot burn it.
    let peeked = state
        .storage
        .sessions()
        .get_temp(&key)
        .await
        .map_err(|e| {
            tracing::error!("Failed to load email change token: {}", e);
            err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?
        .ok_or_else(invalid)?;
    let peeked: EmailChangeRequest = serde_json::from_str(&peeked).map_err(|e| {
        tracing::error!("Failed to parse email change data: {}", e);
        err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
    })?;
    if peeked.user_id != caller_id {
        return Err(invalid());
    }

    // Atomic single use. A concurrent confirm that lost the race ends here.
    let data_str = state
        .storage
        .sessions()
        .consume_temp(&key)
        .await
        .map_err(|e| {
            tracing::error!("Failed to consume email change token: {}", e);
            err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?
        .ok_or_else(invalid)?;
    let change_data: EmailChangeRequest = serde_json::from_str(&data_str).map_err(|e| {
        tracing::error!("Failed to parse email change data: {}", e);
        err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
    })?;
    if change_data.user_id != caller_id {
        return Err(invalid());
    }

    if let Ok(Some(other)) = state
        .storage
        .users()
        .get_by_email(&change_data.new_email)
        .await
    {
        if other.id != change_data.user_id {
            return Err(err(
                StatusCode::CONFLICT,
                "That email address is already in use",
            ));
        }
    }

    let mut user = state
        .storage
        .users()
        .get(change_data.user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to get user on email confirm: {}", e);
            err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "User not found"))?;

    // The request named the address it was made from. If the account has moved on since, the
    // link is stale.
    if !user.email.eq_ignore_ascii_case(&change_data.old_email) {
        return Err(invalid());
    }

    // The old address leaves the account, so its SSO links on that address's domain go first:
    // a failure here leaves the address unchanged, never the link behind it.
    // Done before the update so the address cannot change while a link survives it.
    let unlinked = unlink_departing_address(&state, user.id, &change_data.old_email)
        .await
        .map_err(|e| {
            tracing::error!(user_id = %user.id, error = %e, "Could not delete SSO links on email change");
            err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
        })?;

    user.email = change_data.new_email.clone();
    user.email_verified = true;
    user.updated_at = Utc::now();

    state.storage.users().update(&user).await.map_err(|e| {
        tracing::error!("Failed to update email: {}", e);
        err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
    })?;

    // Keep the credential row in step with `users.email`: the old address stops being a sign-in
    // identifier, the new one is verified and primary.
    sync_email_credential(&state, &user).await;
    super::security_alert::raise_links_deleted(
        &state,
        &headers,
        user.id,
        &unlinked,
        "email_change",
        true,
    )
    .await;

    // Everyone else was signed in against the old address: end those sessions, keep the caller's.
    let keep = super::account::caller_session_id(claims.as_ref().map(|Extension(c)| c));
    if let Err(e) = super::account::revoke_other_sessions(&state, user.id, keep).await {
        tracing::error!(user_id = %user.id, error = %e, "Could not revoke other sessions after email change");
    }

    let audit = AuditLog::new(change_data.user_id, AuditAction::EmailChanged)
        .with_details("Email address changed");
    let _ = state.storage.audit().record_audit(&audit).await;

    // The old address is told: if someone else changed it, it is the owner's only way to hear in
    // time, and after this every notice goes to the new address.
    if let Err(e) = state
        .email_service
        .send_security_notice(
            &change_data.old_email,
            user.name.as_deref(),
            "Your email address was changed",
            "The email address on your account was changed to another one. If this wasn't you, \
             recover your account now from the sign-in page (\"Can't get the code?\") and tell the \
             app you use.",
        )
        .await
    {
        tracing::warn!(user_id = %user.id, error = %e, "Old-address notice not sent");
    }

    tracing::info!(user_id = %change_data.user_id, "Email changed successfully");

    Ok(Json(EmailChangeResponse {
        message: "Email address updated successfully".to_string(),
    }))
}

/// Delete the SSO links of `user_id` that `old_address` supported, in their own transaction.
/// The organizations whose links were deleted. (The credential detach that follows deletes none
/// more; this covers an account whose address is only in `users.email`.)
async fn unlink_departing_address(
    state: &AppState,
    user_id: Uuid,
    old_address: &str,
) -> lullaby_common::Result<Vec<Uuid>> {
    let mut tx = state.storage.begin().await?;
    let unlinked = state
        .storage
        .sso_links()
        .delete_on_email_departure_in(&mut tx, user_id, &[old_address.to_string()])
        .await?;
    tx.commit()
        .await
        .map_err(|e| lullaby_common::Error::Storage(format!("commit: {e}")))?;
    Ok(unlinked)
}

/// Point the user's email credential row at their new address: detach the active email
/// credentials, then add the new address as a verified primary one. Failures are logged; the
/// `users` row is the source of truth for the address and was already updated.
async fn sync_email_credential(state: &AppState, user: &lullaby_common::User) {
    let credentials = state.storage.credentials();
    match credentials.list_by_user(user.id).await {
        Ok(existing) => {
            for cred in existing
                .iter()
                .filter(|c| c.credential_type == CredentialType::Email)
            {
                if let Err(e) = credentials.detach(cred.id).await {
                    tracing::error!(user_id = %user.id, error = %e, "Could not detach old email credential");
                }
            }
        }
        Err(e) => {
            tracing::error!(user_id = %user.id, error = %e, "Could not list credentials on email change");
        }
    }

    let now = Utc::now();
    let new_cred = Credential {
        id: Uuid::new_v4(),
        user_id: user.id,
        credential_type: CredentialType::Email,
        identifier: user.email.clone(),
        identifier_normalized: user.email.trim().to_lowercase(),
        is_verified: true,
        verified_at: Some(now),
        is_primary: true,
        metadata: serde_json::json!({}),
        created_at: now,
        updated_at: now,
        detached_at: None,
    };
    if let Err(e) = credentials.create(&new_cred).await {
        tracing::error!(user_id = %user.id, error = %e, "Could not create new email credential");
    }
}

fn generate_token() -> String {
    use rand::rngs::OsRng;
    let bytes: [u8; 32] = rand::Rng::gen(&mut OsRng);
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}
