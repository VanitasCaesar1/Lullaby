//! Pushed Authorization Requests (RFC 9126)
//! Client pushes authorization parameters to the server first,
//! gets back a request_uri to use in the authorization redirect.

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use chrono::{Duration, Utc};
use lullaby_core::JwtService;
use serde::{Deserialize, Serialize};

use crate::error::ErrorCode;
use crate::AppState;

const PAR_PREFIX: &str = "par:";
const PAR_TTL: u64 = 60; // 60 seconds — short-lived per spec
const PAR_URN_PREFIX: &str = "urn:ietf:params:oauth:request_uri:";

#[derive(Debug, Deserialize)]
pub struct PushedAuthRequest {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub response_type: String,
    pub redirect_uri: String,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub prompt: Option<String>,
    pub organization: Option<String>,
    pub ui_locales: Option<String>,
    pub login_hint: Option<String>,
    pub screen_hint: Option<String>,
    /// A signed request object: refused, as on `/authorize`.
    pub request: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct PushedAuthResponse {
    pub request_uri: String,
    pub expires_in: u64,
}

#[derive(Debug, Serialize)]
pub struct ParError {
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
}

/// POST /par — Pushed Authorization Request endpoint (RFC 9126)
pub async fn pushed_authorization_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::Form(req): axum::Form<PushedAuthRequest>,
) -> Result<(StatusCode, Json<PushedAuthResponse>), (StatusCode, Json<ParError>)> {
    // Validate client
    let client = state
        .storage
        .clients()
        .get(&req.client_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "PAR: failed to load client");
            par_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None)
        })?
        .ok_or_else(|| {
            par_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                Some("Unknown client"),
            )
        })?;

    // Validate client secret for confidential clients
    if let Some(ref secret_hash) = client.secret_hash {
        let basic_secret = extract_basic_secret(&headers);
        let provided = req
            .client_secret
            .as_deref()
            .or(basic_secret.as_deref())
            .ok_or_else(|| {
                par_error(
                    StatusCode::UNAUTHORIZED,
                    "invalid_client",
                    Some("client_secret required"),
                )
            })?;

        let hash = JwtService::hash_refresh_token(provided);
        // H10: Use constant-time comparison to prevent timing side-channel attacks
        let hash_bytes = hash.as_bytes();
        let stored_bytes = secret_hash.as_bytes();
        let is_match = if hash_bytes.len() == stored_bytes.len() {
            let mut diff: u8 = 0;
            for (a, b) in hash_bytes.iter().zip(stored_bytes.iter()) {
                diff |= a ^ b;
            }
            diff == 0
        } else {
            false
        };
        if !is_match {
            return Err(par_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                Some("Invalid credentials"),
            ));
        }
    }

    // Validate redirect_uri
    if !client.is_redirect_uri_valid(&req.redirect_uri) {
        return Err(par_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("Invalid redirect_uri"),
        ));
    }

    // Validate response_type
    if req.response_type != "code" {
        return Err(par_error(
            StatusCode::BAD_REQUEST,
            "unsupported_response_type",
            Some("Only 'code' is supported"),
        ));
    }

    // A request object is refused here as `/authorize` refuses it.
    if req.request.is_some() {
        return Err(par_error(
            StatusCode::BAD_REQUEST,
            ErrorCode::RequestNotSupported.as_str(),
            Some("Signed request objects (the request parameter) are not supported"),
        ));
    }

    // Generate request_uri
    let request_id = generate_request_id();
    let request_uri = format!("{}{}", PAR_URN_PREFIX, request_id);

    // Store the PAR data
    let par_data = serde_json::json!({
        "client_id": req.client_id,
        "response_type": req.response_type,
        "redirect_uri": req.redirect_uri,
        "scope": req.scope,
        "state": req.state,
        "nonce": req.nonce,
        "code_challenge": req.code_challenge,
        "code_challenge_method": req.code_challenge_method,
        "prompt": req.prompt,
        "organization": req.organization,
        "ui_locales": req.ui_locales,
        "login_hint": req.login_hint,
        "screen_hint": req.screen_hint,
        "created_at": Utc::now().to_rfc3339(),
        "expires_at": (Utc::now() + Duration::seconds(PAR_TTL as i64)).to_rfc3339(),
    });

    let key = format!("{}{}", PAR_PREFIX, request_id);
    state
        .storage
        .sessions()
        .store_temp(&key, &par_data.to_string(), PAR_TTL)
        .await
        .map_err(|e| {
            tracing::error!(client_id = %req.client_id, error = %e, "Failed to store PAR request");
            par_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                Some("Internal error"),
            )
        })?;

    tracing::info!(client_id = %req.client_id, "PAR created (RFC 9126)");

    Ok((
        StatusCode::CREATED,
        Json(PushedAuthResponse {
            request_uri,
            expires_in: PAR_TTL,
        }),
    ))
}

/// Resolve a PAR request_uri — called internally by the authorize endpoint
pub async fn resolve_par(
    storage: &lullaby_storage::Storage,
    request_uri: &str,
) -> Option<serde_json::Value> {
    let request_id = request_uri.strip_prefix(PAR_URN_PREFIX)?;
    let key = format!("{}{}", PAR_PREFIX, request_id);
    let data_str = storage.sessions().get_temp(&key).await.ok()??;

    // Consume the PAR (one-time use)
    let _ = storage.sessions().delete_temp(&key).await;

    serde_json::from_str(&data_str).ok()
}

fn generate_request_id() -> String {
    use rand::rngs::OsRng;
    use rand::Rng;
    let bytes: [u8; 16] = OsRng.gen();
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn extract_basic_secret(headers: &HeaderMap) -> Option<String> {
    let auth = headers.get("authorization")?.to_str().ok()?;
    if !auth.starts_with("Basic ") {
        return None;
    }
    let decoded = String::from_utf8(base64_decode(&auth[6..]).ok()?).ok()?;
    let (_, secret) = decoded.split_once(':')?;
    Some(secret.to_string())
}

/// Standard base64, padded or not (the shared lenient decoder, as in `token.rs`).
fn base64_decode(input: &str) -> Result<Vec<u8>, ()> {
    lullaby_common::b64::decode_standard_lenient(input).map_err(|_| ())
}

fn par_error(status: StatusCode, error: &str, desc: Option<&str>) -> (StatusCode, Json<ParError>) {
    (
        status,
        Json(ParError {
            error: error.to_string(),
            error_description: desc.map(String::from),
        }),
    )
}
