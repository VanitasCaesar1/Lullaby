//! OAuth client authentication for endpoints that require a confidential
//! client (e.g. RFC 7662 token introspection).
//!
//! Credentials are read from the HTTP Basic `Authorization` header first and
//! otherwise from the request body, mirroring `extract_client_credentials` in
//! `token.rs`.

use axum::http::{header::AUTHORIZATION, HeaderMap};
use subtle::ConstantTimeEq;
use treato_auth_core::JwtService;
use treato_common::OAuthClient;

use crate::AppState;

/// Why a client failed to authenticate.
#[derive(Debug, PartialEq, Eq)]
pub enum ClientAuthError {
    /// No client identifier was presented in the header or the body.
    MissingCredentials,
    /// Unknown client, public client, missing secret, or wrong secret.
    InvalidClient,
    /// The client store failed; this is a server fault, not a caller fault.
    /// The string is the raw storage error for logging only. Callers must map
    /// this variant to a fixed 5xx and never put the text in a response body.
    Storage(String),
}

/// Extract `(client_id, client_secret)` from a Basic header, falling back to
/// the body fields. Returns `None` when no client identifier is present.
pub fn client_credentials(
    headers: &HeaderMap,
    body_client_id: Option<&str>,
    body_client_secret: Option<&str>,
) -> Option<(String, Option<String>)> {
    if let Some(credentials) = basic_credentials(headers) {
        return Some(credentials);
    }

    let client_id = body_client_id?;
    Some((client_id.to_string(), body_client_secret.map(String::from)))
}

/// Parse `Authorization: Basic base64(id:secret)`. Malformed headers are
/// ignored so that the body fallback still applies, as in `token.rs`.
fn basic_credentials(headers: &HeaderMap) -> Option<(String, Option<String>)> {
    let auth = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let encoded = auth.strip_prefix("Basic ")?;
    // Accept padded and unpadded base64, as the token endpoint does.
    let decoded = treato_common::b64::decode_standard_lenient(encoded).ok()?;
    let decoded = String::from_utf8(decoded).ok()?;
    let (id, secret) = decoded.split_once(':')?;
    Some((id.to_string(), Some(secret.to_string())))
}

/// Authenticate a confidential client. Public clients (no stored secret hash)
/// are rejected.
pub async fn authenticate_confidential_client(
    state: &AppState,
    headers: &HeaderMap,
    body_client_id: Option<&str>,
    body_client_secret: Option<&str>,
) -> Result<OAuthClient, ClientAuthError> {
    let (client_id, client_secret) =
        client_credentials(headers, body_client_id, body_client_secret)
            .ok_or(ClientAuthError::MissingCredentials)?;

    let client = state
        .storage
        .clients()
        .get(&client_id)
        .await
        .map_err(|e| ClientAuthError::Storage(e.to_string()))?
        .ok_or(ClientAuthError::InvalidClient)?;

    let secret_hash = client
        .secret_hash
        .as_deref()
        .ok_or(ClientAuthError::InvalidClient)?;
    let presented = client_secret.ok_or(ClientAuthError::InvalidClient)?;

    let presented_hash = JwtService::hash_refresh_token(&presented);
    let matches: bool = presented_hash
        .as_bytes()
        .ct_eq(secret_hash.as_bytes())
        .into();
    if !matches {
        return Err(ClientAuthError::InvalidClient);
    }

    Ok(client)
}
