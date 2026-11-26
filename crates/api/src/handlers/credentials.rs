use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::AppState;
use treato_common::{Credential, CredentialChange, CredentialType};

use super::login::{extract_ip, extract_ua};

// ── Request/Response types ──

#[derive(Deserialize)]
pub struct AddCredentialRequest {
    pub credential_type: String,
    pub identifier: String,
}

#[derive(Serialize)]
pub struct CredentialResponse {
    pub id: String,
    pub credential_type: String,
    pub identifier: String,
    pub is_verified: bool,
    pub is_primary: bool,
    pub created_at: String,
}

impl From<Credential> for CredentialResponse {
    fn from(c: Credential) -> Self {
        Self {
            id: c.id.to_string(),
            credential_type: c.credential_type.to_string(),
            identifier: c.identifier,
            is_verified: c.is_verified,
            is_primary: c.is_primary,
            created_at: c.created_at.to_rfc3339(),
        }
    }
}

#[derive(Serialize)]
pub struct ErrorResponse {
    pub error: String,
}

// ── Handlers ──

/// List all credentials for the authenticated user.
pub async fn list_credentials(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
) -> Result<Json<Vec<CredentialResponse>>, (StatusCode, Json<ErrorResponse>)> {
    let creds = state
        .storage
        .credentials()
        .list_by_user(user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to list credentials: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".into(),
                }),
            )
        })?;

    Ok(Json(
        creds.into_iter().map(CredentialResponse::from).collect(),
    ))
}

/// Add a new credential (phone or email) to the current identity.
pub async fn add_credential(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    claims: Option<Extension<treato_auth_core::Claims>>,
    headers: HeaderMap,
    Json(req): Json<AddCredentialRequest>,
) -> Result<Json<CredentialResponse>, (StatusCode, Json<ErrorResponse>)> {
    let ip = extract_ip(&headers);
    let ua = extract_ua(&headers);

    let cred_type: CredentialType = req.credential_type.parse().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Invalid credential type".into(),
            }),
        )
    })?;

    // Only phone and email can be added via this endpoint
    if !matches!(cred_type, CredentialType::Phone | CredentialType::Email) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Only phone and email credentials can be added".into(),
            }),
        ));
    }

    let normalized = normalize_identifier(cred_type, &req.identifier);

    // An e-mail credential starts unverified and is proved by the link mailed to it. Refuse
    // what cannot receive mail, and a flood of mails, before anything is created.
    let mut email_to_verify = None;
    if cred_type == CredentialType::Email {
        if !looks_like_email(&normalized) {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: "Enter a valid email address".into(),
                }),
            ));
        }
        let user = state
            .storage
            .users()
            .get(user_id)
            .await
            .map_err(|e| {
                tracing::error!("Failed to load user for new email credential: {}", e);
                internal("Internal error")
            })?
            .ok_or_else(|| {
                (
                    StatusCode::NOT_FOUND,
                    Json(ErrorResponse {
                        error: "User not found".into(),
                    }),
                )
            })?;
        // The address the account already proved needs no second proof.
        let already_proved = user.email_verified
            && !user.is_phone_only()
            && user.email.trim().eq_ignore_ascii_case(&normalized);
        if !already_proved {
            for (key, window, max) in [
                (format!("verify:{normalized}"), 3600, 3),
                (format!("credential_verify:{user_id}"), 3600, 10),
            ] {
                let (allowed, _) = state
                    .storage
                    .audit()
                    .check_email_rate_limit(&key, window, max)
                    .await
                    .map_err(|e| {
                        tracing::error!("Email verification rate limit check failed: {}", e);
                        internal("Internal error")
                    })?;
                if !allowed {
                    return Err((
                        StatusCode::TOO_MANY_REQUESTS,
                        Json(ErrorResponse {
                            error: "Too many verification emails. Please wait and try again."
                                .into(),
                        }),
                    ));
                }
            }
            email_to_verify = Some(user.name.clone());
        }
    }
    let proved_already = cred_type == CredentialType::Email && email_to_verify.is_none();

    // Check if this identifier is already taken by another user
    if let Ok(Some(existing)) = state
        .storage
        .credentials()
        .find_by_identifier(cred_type, &normalized)
        .await
    {
        if existing.user_id != user_id && existing.is_verified {
            return Err((
                StatusCode::CONFLICT,
                Json(ErrorResponse {
                    error: "This identifier is already linked to another account".into(),
                }),
            ));
        }
    }

    let now = Utc::now();
    let cred = Credential {
        id: Uuid::new_v4(),
        user_id,
        credential_type: cred_type,
        identifier: req.identifier.clone(),
        identifier_normalized: normalized.clone(),
        is_verified: proved_already,
        verified_at: proved_already.then_some(now),
        is_primary: false,
        metadata: serde_json::json!({}),
        created_at: now,
        updated_at: now,
        detached_at: None,
    };

    // A phone added here proves nothing, so it is recorded as such (`none`, with the session's
    // `amr` and binding): it can never anchor, and verifying it later by a code sign-in does not
    // change that (design §A.9). An email has no provenance columns.
    let created = match cred_type {
        CredentialType::Phone => {
            let attachment = super::factor_anchor::phone_attachment(
                &state,
                claims.as_ref().map(|Extension(c)| c),
                treato_common::factor::AttachProof::None,
            )
            .await;
            state
                .storage
                .credentials()
                .create_phone(&cred, &attachment)
                .await
        }
        _ => state.storage.credentials().create(&cred).await,
    };
    created.map_err(|e| {
        tracing::error!("Failed to create credential: {}", e);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "Failed to add credential".into(),
            }),
        )
    })?;

    // M11: newly added credentials are unverified until the person proves ownership.
    match cred_type {
        CredentialType::Email => {
            if let Some(user_name) = email_to_verify {
                // The same link flow as `/email/verify/send` (`POST /email/verify/:token` ends
                // it), for this address. A failed send leaves no credential nobody can prove.
                if let Err(e) =
                    send_email_credential_verification(&state, user_id, &normalized, user_name)
                        .await
                {
                    tracing::error!(user_id = %user_id, error = %e, "Could not send verification for new email credential");
                    if let Err(e) = state.storage.credentials().detach(cred.id).await {
                        tracing::error!(user_id = %user_id, error = %e, "Could not roll back unverified email credential");
                    }
                    return Err(internal(
                        "Could not send the verification email. Please try again.",
                    ));
                }
                tracing::info!(user_id = %user_id, "Verification sent for new email credential");
            }
        }
        CredentialType::Phone => {
            // Phone credentials require OTP verification via /phone/otp/request + /phone/otp/verify
            tracing::info!(user_id = %user_id, "New phone credential added; requires OTP verification");
        }
        _ => {}
    }

    // Log the change
    let change = CredentialChange {
        id: Uuid::new_v4(),
        user_id,
        credential_id: Some(cred.id),
        change_type: "added".into(),
        old_value: None,
        new_value: Some(req.identifier),
        reason: Some("user_initiated".into()),
        performed_by: None,
        ip_address: Some(ip),
        user_agent: Some(ua),
        created_at: now,
    };
    let _ = state.storage.credentials().log_change(&change).await;

    Ok(Json(CredentialResponse::from(cred)))
}

/// Detach (soft-delete) a credential.
pub async fn detach_credential(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    headers: HeaderMap,
    axum::extract::Path(credential_id): axum::extract::Path<Uuid>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    let ip = extract_ip(&headers);
    let ua = extract_ua(&headers);

    // Verify the credential belongs to this user
    let creds = state
        .storage
        .credentials()
        .list_by_user(user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to list credentials: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".into(),
                }),
            )
        })?;

    let cred = creds
        .iter()
        .find(|c| c.id == credential_id)
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "Credential not found".into(),
                }),
            )
        })?;

    // Must keep at least one verified credential
    let verified_count = creds.iter().filter(|c| c.is_verified).count();
    if cred.is_verified && verified_count <= 1 {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Cannot remove your only verified credential".into(),
            }),
        ));
    }

    let unlinked = state
        .storage
        .credentials()
        .detach(credential_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to detach credential: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to detach credential".into(),
                }),
            )
        })?;

    // Log the change
    let change = CredentialChange {
        id: Uuid::new_v4(),
        user_id,
        credential_id: Some(credential_id),
        change_type: "detached".into(),
        old_value: Some(cred.identifier.clone()),
        new_value: None,
        reason: Some("user_initiated".into()),
        performed_by: None,
        ip_address: Some(ip),
        user_agent: Some(ua),
        created_at: Utc::now(),
    };
    let _ = state.storage.credentials().log_change(&change).await;
    // An e-mail address left the account: the SSO links on its domain went with it (design §A.17).
    super::security_alert::raise_links_deleted(
        &state,
        &headers,
        user_id,
        &unlinked,
        "email_detach",
        true,
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

/// Set a credential as primary for its type.
pub async fn set_primary_credential(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    axum::extract::Path(credential_id): axum::extract::Path<Uuid>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    let creds = state
        .storage
        .credentials()
        .list_by_user(user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to list credentials: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".into(),
                }),
            )
        })?;

    let cred = creds
        .iter()
        .find(|c| c.id == credential_id)
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "Credential not found".into(),
                }),
            )
        })?;

    if !cred.is_verified {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Only verified credentials can be set as primary".into(),
            }),
        ));
    }

    state
        .storage
        .credentials()
        .set_primary(user_id, credential_id, cred.credential_type)
        .await
        .map_err(|e| {
            tracing::error!("Failed to set primary: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to set primary".into(),
                }),
            )
        })?;

    Ok(StatusCode::NO_CONTENT)
}

/// Get the account security score.
#[utoipa::path(
    get,
    path = "/security-score",
    tag = "Account",
    operation_id = "security_score",
    responses(
        (status = 200, description = "Success", body = SecurityScoreResponse),
        (status = 500, description = "Server error", body = crate::openapi::ApiErrorPlain),
        (status = 401, response = crate::openapi::EmptyRefusal)
    ),
    security(("bearer" = []))
)]
pub async fn security_score(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
) -> Result<Json<SecurityScoreResponse>, (StatusCode, Json<ErrorResponse>)> {
    let creds = state
        .storage
        .credentials()
        .list_by_user(user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to list credentials: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".into(),
                }),
            )
        })?;

    let has_phone = creds
        .iter()
        .any(|c| c.credential_type == CredentialType::Phone && c.is_verified);
    let has_email = creds
        .iter()
        .any(|c| c.credential_type == CredentialType::Email && c.is_verified);
    let has_passkey = creds
        .iter()
        .any(|c| c.credential_type == CredentialType::Passkey && c.is_verified);

    let mut score = 0;
    if has_phone {
        score += 25;
    }
    if has_email {
        score += 25;
    }
    if has_passkey {
        score += 25;
    }

    // Check recovery contacts
    let has_recovery = state
        .storage
        .recovery()
        .count_contacts(user_id)
        .await
        .map(|c| c > 0)
        .unwrap_or(false);
    if has_recovery {
        score += 25;
    }

    let recommendations = build_recommendations(has_phone, has_email, has_passkey, has_recovery);

    Ok(Json(SecurityScoreResponse {
        score,
        recommendations,
    }))
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct SecurityScoreResponse {
    pub score: u32,
    pub recommendations: Vec<String>,
}

// ── Helpers ──

fn internal(message: &str) -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(ErrorResponse {
            error: message.into(),
        }),
    )
}

fn looks_like_email(email: &str) -> bool {
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !email.chars().any(char::is_whitespace)
}

/// Store a 24 hour verification token for `address` (one of the account's e-mail credentials) and
/// mail the link. Other pending tokens of the account stay: the primary address may be waiting
/// for its own.
async fn send_email_credential_verification(
    state: &AppState,
    user_id: Uuid,
    address: &str,
    user_name: Option<String>,
) -> treato_common::Result<()> {
    let token = treato_common::EmailVerificationToken::new(user_id, address);
    state
        .storage
        .verification()
        .create_email_verification(&token)
        .await?;
    state
        .email_service
        .send_verification(address, user_name.as_deref(), &token.token)
        .await
}

fn normalize_identifier(cred_type: CredentialType, identifier: &str) -> String {
    match cred_type {
        CredentialType::Email => identifier.to_lowercase().trim().to_string(),
        CredentialType::Phone => identifier.trim().to_string(),
        _ => identifier.to_string(),
    }
}

fn build_recommendations(
    has_phone: bool,
    has_email: bool,
    has_passkey: bool,
    has_recovery: bool,
) -> Vec<String> {
    let mut recs = Vec::new();
    if !has_phone {
        recs.push("Add a phone number for OTP login".into());
    }
    if !has_email {
        recs.push("Add an email for account recovery".into());
    }
    if !has_passkey {
        recs.push("Register a passkey for instant, secure login".into());
    }
    if !has_recovery {
        recs.push("Add a recovery contact in case you lose access".into());
    }
    recs
}
