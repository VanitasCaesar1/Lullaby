use axum::{extract::State, http::StatusCode, Json};
use serde::{Deserialize, Serialize};
use treato_auth_core::JwtService;
use treato_common::SessionLifetime;
use treato_storage::{RefreshRotation, RefreshRotationOutcome};

use crate::AppState;

use super::register::ErrorResponse;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RefreshResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub session_id: String,
}

fn is_mobile_refresh_client(client_id: Option<&str>) -> bool {
    matches!(
        client_id,
        Some("treato-mobile")
            | Some("treato-clinic-mobile")
            | Some("treato-admin-mobile")
            | Some("treato-clinic-desktop")
    )
}

fn internal_error() -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(ErrorResponse {
            error: "Internal error".to_string(),
        }),
    )
}

fn unauthorized(msg: &str) -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::UNAUTHORIZED,
        Json(ErrorResponse {
            error: msg.to_string(),
        }),
    )
}

/// POST /refresh — Rotate refresh token and issue new access token.
///
/// The refresh token is claimed first, atomically, by
/// `SessionStore::rotate_refresh` (one transaction, row lock, spent-token
/// record):
/// - Each rotating-client refresh token can only be used once
/// - Reuse of a spent token revokes the whole token family
///   (all sessions sharing the `family_id`)
/// - This detects token theft: if attacker and user both try to refresh,
///   the second attempt triggers family revocation
///
/// Because the claim happens before the user lookup and access-token mint, a
/// failure after the claim (DB error, signing error) leaves the old token
/// spent; the client must re-authenticate. Non-rotating (mobile) clients are
/// unaffected: their token is unchanged.
#[utoipa::path(
    post,
    path = "/refresh",
    tag = "Tokens",
    operation_id = "refresh",
    request_body = RefreshRequest,
    responses(
        (status = 200, description = "Success", body = RefreshResponse),
        (status = 403, description = "Forbidden", body = crate::openapi::ApiErrorPlain),
        (status = 500, description = "Server error", body = crate::openapi::ApiErrorPlain),
        (status = 429, response = crate::openapi::EmptyRefusal),
        (status = 401, description = "Unauthorized", body = crate::openapi::ApiErrorPlain)
    )
)]
pub async fn refresh(
    State(state): State<AppState>,
    Json(req): Json<RefreshRequest>,
) -> Result<Json<RefreshResponse>, (StatusCode, Json<ErrorResponse>)> {
    let refresh_token_hash = JwtService::hash_refresh_token(&req.refresh_token);

    let new_refresh_token = state.jwt_service.create_refresh_token();
    let rotation = RefreshRotation {
        new_refresh_hash: JwtService::hash_refresh_token(&new_refresh_token),
        lifetime: SessionLifetime::for_client,
        is_non_rotating_client: is_mobile_refresh_client,
    };

    let outcome = state
        .storage
        .sessions()
        .rotate_refresh(&refresh_token_hash, rotation)
        .await
        .map_err(|e| {
            tracing::error!("Failed to rotate refresh token: {}", e);
            internal_error()
        })?;

    let (session, rotated) = match outcome {
        RefreshRotationOutcome::Rotated(session) => (session, true),
        RefreshRotationOutcome::Extended(session) => (session, false),
        RefreshRotationOutcome::Invalid => return Err(unauthorized("Invalid refresh token")),
        RefreshRotationOutcome::ReuseDetected {
            session_id,
            family_id,
        } => {
            // A spent token was replayed — the whole family has been revoked.
            tracing::warn!(
                session_id = %session_id,
                family_id = ?family_id,
                "Spent refresh token replayed — token family revoked"
            );
            return Err(unauthorized("Invalid refresh token"));
        }
        RefreshRotationOutcome::Revoked { session_id } => {
            tracing::warn!(
                session_id = %session_id,
                "Revoked session used for refresh — possible token replay"
            );
            return Err(unauthorized("Session has been revoked"));
        }
        RefreshRotationOutcome::Expired => return Err(unauthorized("Session expired")),
    };

    // Get user
    let user = state
        .storage
        .users()
        .get(session.user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to get user: {}", e);
            internal_error()
        })?
        .ok_or_else(|| unauthorized("User not found"))?;

    // The canonical deletion worker retains a tombstone so a stale session
    // cannot turn into a newly minted JWT even if revocation was delayed or
    // a token row was restored from backup.
    if user.status.is_retired() {
        let mut revoked = session.clone();
        revoked.is_revoked = true;
        if let Err(e) = state.storage.sessions().update(&revoked).await {
            tracing::error!(session_id = %session.id, "Failed to revoke session of deleted user: {}", e);
        }
        return Err(unauthorized("Account is unavailable"));
    }

    // A suspended account gets no new access token. Same refusal as the auth middleware
    // (`403 account_suspended`); the suspension itself revokes the sessions.
    if user.status == treato_common::UserStatus::Suspended {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: super::ACCOUNT_SUSPENDED.to_string(),
            }),
        ));
    }

    // Issue new tokens with full claims
    let phone_ref = user.phone.as_deref();

    // Resolve RBAC claims — preserve org context from session (Gap 7)
    let treato_claims = super::claims::build_treato_claims_for_session(
        &state,
        &crate::handlers::claims::ClaimsRequest::new(
            user.id,
            &crate::sso_binding::SessionBinding::of_session(&session),
        )
        .org(session.org_id, session.org_type.as_deref())
        .client(session.client_id.as_deref()),
    )
    .await;

    // The new access token keeps how the session was signed in (`amr`, `acr`, `auth_time`).
    let new_access_token = state
        .jwt_service
        .create_access_token_with_rbac_for_session_and_assurance(
            user.id,
            user.token_email(),
            user.name.as_deref(),
            phone_ref,
            if user.phone.is_some() {
                Some(user.phone_verified)
            } else {
                None
            },
            treato_claims,
            session.client_id.as_deref(),
            session.id,
            session.assurance.acr.as_deref(),
            &session.assurance.amr,
            session.assurance.auth_time_secs(),
        )
        .map_err(|e| {
            tracing::error!("Failed to create access token: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to refresh session".to_string(),
                }),
            )
        })?;

    let refresh_token = if rotated {
        tracing::debug!(
            user_id = %user.id,
            session_id = %session.id,
            "Token refreshed (web — rotation)"
        );
        new_refresh_token
    } else {
        tracing::info!(
            user_id = %user.id,
            session_id = %session.id,
            "Token refreshed (mobile — no rotation, session extended)"
        );
        // Non-rotating client keeps the refresh token it already has
        req.refresh_token.clone()
    };

    Ok(Json(RefreshResponse {
        access_token: new_access_token,
        refresh_token,
        token_type: "Bearer".to_string(),
        expires_in: state.config.jwt.access_token_ttl_secs,
        session_id: session.id.to_string(),
    }))
}

#[cfg(test)]
mod tests {
    use super::is_mobile_refresh_client;

    #[test]
    fn treato_health_does_not_use_legacy_mobile_refresh_policy() {
        assert!(!is_mobile_refresh_client(Some("treato-health")));
    }
}
