use axum::{extract::State, http::StatusCode};
use serde::Deserialize;
use treato_auth_core::JwtService;

use crate::AppState;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[allow(dead_code)]
pub struct RevokeRequest {
    pub token: String,
    pub token_type_hint: Option<String>,
    pub client_id: Option<String>,
}

/// POST /oauth/revoke - the same revocation as `POST /token/revoke` (RFC 7009), answered with an
/// empty JSON object for clients that expect a body.
#[utoipa::path(
    post,
    path = "/oauth/revoke",
    tag = "OAuth",
    operation_id = "oauth_revoke",
    request_body(content = RevokeRequest, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "Always an empty object, whether or not the token existed", body = crate::openapi::EmptyObject),
        (status = 429, response = crate::openapi::EmptyRefusal)
    )
)]
pub async fn oauth_revoke(
    State(state): State<AppState>,
    axum::Form(req): axum::Form<RevokeRequest>,
) -> axum::Json<serde_json::Value> {
    revoke_token(&state, &req.token).await;
    axum::Json(serde_json::json!({}))
}

/// POST /token/revoke - Token revocation endpoint (RFC 7009)
#[utoipa::path(
    post,
    path = "/token/revoke",
    tag = "OAuth",
    operation_id = "revoke",
    request_body(content = RevokeRequest, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "Always 200, whether or not the token existed"),
        (status = 429, response = crate::openapi::EmptyRefusal)
    )
)]
pub async fn revoke(
    State(state): State<AppState>,
    axum::Form(req): axum::Form<RevokeRequest>,
) -> StatusCode {
    revoke_token(&state, &req.token).await;
    // Always return 200 OK per RFC 7009
    StatusCode::OK
}

/// End whatever `token` is: the session whose refresh token it is, and the stored OAuth token.
/// Failures are logged, never reported: RFC 7009 answers 200 either way.
async fn revoke_token(state: &AppState, token: &str) {
    let token_hash = JwtService::hash_refresh_token(token);

    // Direct mobile logins store refresh tokens on the session row rather than
    // in the OAuth token table. RFC 7009 still applies to both storage models.
    match state
        .storage
        .sessions()
        .get_by_refresh_hash(&token_hash)
        .await
    {
        Ok(Some(session)) => {
            if let Err(e) = state.storage.sessions().delete(session.id).await {
                tracing::error!(session_id = %session.id, "Failed to revoke session: {}", e);
            } else {
                let audit = treato_common::AuditLog::new(
                    session.user_id,
                    treato_common::AuditAction::TokenRevoked,
                )
                .with_details(&format!("session_id: {}", session.id));
                let _ = state.storage.audit().record_audit(&audit).await;
                tracing::info!(session_id = %session.id, user_id = %session.user_id, "Session revoked");
            }
        }
        Ok(None) => {}
        Err(e) => tracing::error!("Failed to find session for revocation: {}", e),
    }

    // OAuth/OIDC flows store refresh tokens in the token table.
    match state.storage.tokens().revoke(&token_hash).await {
        Ok(true) => {
            tracing::info!(token_hash = %token_hash, "Token revoked");
            // Audit: record token revocation (try to get user_id from token info)
            if let Ok(Some(info)) = state.storage.tokens().get(&token_hash).await {
                let audit = treato_common::AuditLog::new(
                    info.user_id,
                    treato_common::AuditAction::TokenRevoked,
                )
                .with_details(&format!("client_id: {}", info.client_id));
                let _ = state.storage.audit().record_audit(&audit).await;
            }
        }
        Ok(false) => {
            // Token not found - that's OK per RFC 7009
            tracing::debug!(token_hash = %token_hash, "Token not found for revocation");
        }
        Err(e) => {
            tracing::error!("Failed to revoke token: {}", e);
            // Per RFC 7009, we should still return 200 even on errors
        }
    }
}
