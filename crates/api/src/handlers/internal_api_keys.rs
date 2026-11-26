//! `POST /internal/api-keys/verify` (Wave 4, M3b; design Item 3, "Verification"): the backend asks
//! whether an organization's API key is good. Behind `service_middleware` with the scope
//! `api_keys:verify` (the `treato-backend` client holds it) and its own rate-limit bucket,
//! `apikeys:<address>` (600 a minute), apart from the strict 30 a minute the step-up and erasure
//! routes share.
//!
//! Body `{key}` (never a URL). The answer is `200 {valid: true, key_id, name, organization_id,
//! scopes, expires_at}` or `200 {valid: false}`. Every reason for `false` is the same body: a key
//! of another marker or shape, an unknown id, a wrong secret, an expired or revoked key, a key of
//! an organization that is not active. The lookup runs on a well-formed key of this deployment
//! only; the digest comparison runs against the stored digest or, for an unknown id, a dummy, in
//! constant time, so neither the time nor the answer says whether an id exists. A storage failure
//! is `503`, never `valid: false`. `scopes` is the key's scopes minus any the registry has
//! retired. `last_used_at` moves at most once a minute. A resource server may cache a positive
//! answer for at most 60 seconds (every response already carries `Cache-Control: no-store` from the global layer).
//!
//! Nothing here logs a key, a secret or a digest; a log line names at most the key's id.

use axum::{
    extract::rejection::JsonRejection,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;
use treato_auth_core::api_key::{self, SecretKind};

use crate::error::ApiError;
use crate::AppState;

/// Longest key the route looks at. A real key is 80 characters; anything longer is not one.
const MAX_KEY_CHARS: usize = 200;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct VerifyRequest {
    /// The whole key, as the organization holds it (`tsk_<live|dev>_<id>.<secret>`).
    pub key: String,
}

/// The answer: `valid: false` alone for every refusal, the key's facts when it is good.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)]
pub struct VerifyResponse {
    pub valid: bool,
    pub key_id: Option<String>,
    pub name: Option<String>,
    pub organization_id: Option<uuid::Uuid>,
    pub scopes: Option<Vec<String>>,
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// The one body of every negative answer.
fn invalid() -> Response {
    (StatusCode::OK, Json(json!({ "valid": false }))).into_response()
}

fn unavailable(what: &str, e: impl std::fmt::Display) -> ApiError {
    tracing::error!(error = %e, step = what, "API key verification failed closed");
    ApiError::coded(
        StatusCode::SERVICE_UNAVAILABLE,
        "service_unavailable",
        "Temporarily unavailable",
    )
}

/// POST /internal/api-keys/verify: is this organization API key good?
#[utoipa::path(
    post,
    path = "/internal/api-keys/verify",
    tag = "Internal",
    operation_id = "verify_api_key",
    request_body = VerifyRequest,
    responses(
        (status = 200, description = "`valid: true` with the key's facts, or `valid: false`", body = VerifyResponse),
        (status = 400, description = "Bad body", body = crate::openapi::ApiErrorCoded),
        (status = 503, description = "Unavailable (never `valid: false`)", body = crate::openapi::ApiErrorCoded),
        (status = 401, response = crate::openapi::EmptyRefusal),
        (status = 403, response = crate::openapi::EmptyRefusal),
        (status = 429, response = crate::openapi::EmptyRefusal)
    ),
    security(("bearer" = []))
)]
pub async fn verify(
    State(state): State<AppState>,
    body: Result<Json<VerifyRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let Json(request) = body.map_err(|_| {
        ApiError::coded(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "The request body is not valid",
        )
    })?;
    let marker = state.config.deployment.key_marker();
    let parsed = if request.key.chars().count() > MAX_KEY_CHARS {
        None
    } else {
        api_key::parse(SecretKind::ApiKey, marker, &request.key).ok()
    };
    // Not a key of this deployment: nothing to look up, and the same answer as any other refusal.
    let Some(parsed) = parsed else {
        return Ok(invalid());
    };

    let found = state
        .storage
        .org_api_keys()
        .find_for_verify(&parsed.id)
        .await
        .map_err(|e| unavailable("key lookup", e))?;
    let stored: &[u8] = found
        .as_ref()
        .map(|k| k.secret_hash.as_slice())
        .unwrap_or(api_key::dummy_hash());
    let matches = api_key::digests_match(stored, &parsed.secret_hash);
    let Some(key) = found.filter(|k| matches && k.is_usable(Utc::now())) else {
        return Ok(invalid());
    };

    // What the key may do now: its scopes minus what the registry retired since.
    let scopes = state
        .storage
        .developer_scopes()
        .active_among(&key.scopes)
        .await
        .map_err(|e| unavailable("scope registry", e))?;
    if let Err(e) = state.storage.org_api_keys().touch(&key.id).await {
        tracing::warn!(key_id = %key.id, error = %e, "Failed to record an API key use");
    }
    Ok((
        StatusCode::OK,
        Json(json!({
            "valid": true,
            "key_id": key.id,
            "name": key.name,
            "organization_id": key.organization_id,
            "scopes": scopes,
            "expires_at": key.expires_at,
        })),
    )
        .into_response())
}
