use axum::{extract::State, http::StatusCode};
use lullaby_core::JwtService;
use serde::Deserialize;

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
        (status = 429, description = "Refused", body = crate::openapi::ErrorBody)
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
        (status = 429, description = "Refused", body = crate::openapi::ErrorBody)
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

/// End whatever `token` is. Failures are logged, never reported: RFC 7009 answers 200 either way.
///
/// - A refresh token: its session is deleted (and its record revoked), which ends every access
///   token minted under that session (RFC 7009 §2.1: the access tokens of the same grant).
/// - An access token: only that token. Its record is revoked, or, for an access token issued
///   without one (a direct sign-in), a revoked record is written for it until it expires. Every
///   route then refuses it (`AppState::verify_bearer`). Its session, its refresh token and the
///   session's other access tokens are untouched (RFC 7009 lets a server also revoke the refresh
///   token; Lullaby does not, so an app can drop one access token and refresh).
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
                let audit = lullaby_common::AuditLog::new(
                    session.user_id,
                    lullaby_common::AuditAction::TokenRevoked,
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
                let audit = lullaby_common::AuditLog::new(
                    info.user_id,
                    lullaby_common::AuditAction::TokenRevoked,
                )
                .with_details(&format!("client_id: {}", info.client_id));
                let _ = state.storage.audit().record_audit(&audit).await;
            }
        }
        Ok(false) => record_revoked_access_token(state, token, &token_hash).await,
        Err(e) => {
            tracing::error!("Failed to revoke token: {}", e);
            // Per RFC 7009, we should still return 200 even on errors
        }
    }
}

/// An access token with no live record (issued by a direct sign-in, not the OAuth flows): when it
/// is one of ours and unexpired, write a revoked record for it, so the one revocation check every
/// route runs refuses it. Anything else (an unknown string, an expired or foreign token, a token
/// whose record is already revoked) changes nothing.
async fn record_revoked_access_token(state: &AppState, token: &str, token_hash: &str) {
    let Ok(claims) = state.verify_bearer_signature(token).await else {
        tracing::debug!("Token not found for revocation");
        return;
    };
    let Ok(user_id) = uuid::Uuid::parse_str(&claims.sub) else {
        return;
    };
    let (Some(created_at), Some(expires_at)) = (
        chrono::DateTime::from_timestamp(claims.iat, 0),
        chrono::DateTime::from_timestamp(claims.exp, 0),
    ) else {
        return;
    };
    let client_id = claims
        .aud
        .as_ref()
        .and_then(|aud| aud.first().cloned())
        .unwrap_or_default();
    let record = lullaby_common::TokenInfo {
        token_hash: token_hash.to_string(),
        token_type: lullaby_common::TokenType::Access,
        client_id: client_id.clone(),
        user_id,
        scopes: claims
            .scope
            .as_deref()
            .map(|s| s.split_whitespace().map(str::to_string).collect())
            .unwrap_or_default(),
        created_at,
        expires_at,
        revoked: true,
    };
    match state.storage.tokens().record_revoked(&record).await {
        Ok(true) => {
            let audit =
                lullaby_common::AuditLog::new(user_id, lullaby_common::AuditAction::TokenRevoked)
                    .with_details(&format!("client_id: {}", client_id));
            let _ = state.storage.audit().record_audit(&audit).await;
            tracing::info!(user_id = %user_id, "Access token revoked");
        }
        Ok(false) => {}
        Err(e) => tracing::error!("Failed to record a revoked access token: {}", e),
    }
}
