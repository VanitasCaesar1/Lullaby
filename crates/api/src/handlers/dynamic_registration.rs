//! Dynamic Client Registration (RFC 7591)
//! Allows clients to register themselves programmatically.

use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use chrono::Utc;
use lullaby_common::redirect_uri::RedirectClass;
use lullaby_common::{ClientType, OAuthClient};
use lullaby_core::JwtService;
use serde::{Deserialize, Serialize};

use crate::error::ApiError;
use crate::AppState;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct DynamicRegistrationRequest {
    /// Redirect URIs (required for authorization_code grant)
    pub redirect_uris: Option<Vec<String>>,
    /// Human-readable client name
    pub client_name: Option<String>,
    /// Client URI (homepage)
    pub client_uri: Option<String>,
    /// Logo URI
    pub logo_uri: Option<String>,
    /// Terms of service URI
    pub tos_uri: Option<String>,
    /// Privacy policy URI
    pub policy_uri: Option<String>,
    /// Requested scopes
    pub scope: Option<String>,
    /// Grant types (authorization_code, client_credentials, refresh_token)
    #[serde(default)]
    pub grant_types: Vec<String>,
    /// Response types (code, token)
    #[serde(default)]
    pub response_types: Vec<String>,
    /// Token endpoint auth method
    pub token_endpoint_auth_method: Option<String>,
    /// OpenID Connect Dynamic Registration §2: `web` (default) or `native`. A native app may
    /// register loopback http and private-use scheme redirect URIs and gets an installed app's
    /// session lifetime.
    pub application_type: Option<String>,
    /// OpenID Connect RP-Initiated Logout §3.1: where `/oauth/end-session` may send the browser
    /// after signing out. Checked like `redirect_uris`.
    pub post_logout_redirect_uris: Option<Vec<String>>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct DynamicRegistrationResponse {
    pub client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret_expires_at: Option<i64>,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    pub token_endpoint_auth_method: String,
    pub application_type: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub post_logout_redirect_uris: Vec<String>,
    pub scope: String,
    pub client_id_issued_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logo_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tos_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_uri: Option<String>,
}

/// RFC 7591 §3.2.2: `400 {"error": "invalid_client_metadata", "error_description": ...}`.
fn invalid_client_metadata(description: String) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "error": "invalid_client_metadata",
            "error_description": description,
        })),
    )
        .into_response()
}

/// RFC 7591 §3.2.2: `400 {"error": "invalid_redirect_uri", "error_description": ...}`.
fn invalid_redirect_uri(description: String) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "error": "invalid_redirect_uri",
            "error_description": description,
        })),
    )
        .into_response()
}

/// The registration's redirect URIs, checked as RFC 7591 §2 and RFC 8252 ask
/// ([`lullaby_common::redirect_uri::validate`]): required when the client uses a redirect-based
/// grant (`authorization_code`, the default, or `implicit`), and each one allowed for its class.
fn checked_redirect_uris(
    state: &AppState,
    uris: Option<Vec<String>>,
    grant_types: &[String],
    class: RedirectClass,
) -> Result<Vec<String>, String> {
    let uris = uris.unwrap_or_default();
    let redirect_grant = grant_types
        .iter()
        .any(|g| g == "authorization_code" || g == "implicit");
    if redirect_grant && uris.is_empty() {
        return Err("redirect_uris is required for the authorization_code grant".to_string());
    }
    lullaby_common::redirect_uri::validate_all(
        &uris,
        class,
        crate::branding_runtime::is_development(state),
    )?;
    Ok(uris)
}

/// A display address of the request (`logo_uri`, `policy_uri`, `tos_uri`, `client_uri`): absent
/// or blank is none; otherwise (else the refusal's description) it must be an address a page may link to or load
/// ([`crate::branding_runtime::display_url_ok`]), and an absolute one: an uploaded asset's path
/// is the console's to choose, not a registrant's.
fn display_uri(
    state: &AppState,
    field: &str,
    value: Option<String>,
) -> Result<Option<String>, String> {
    let Some(value) = value
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
    else {
        return Ok(None);
    };
    let absolute = lullaby_common::html::is_safe_display_url(
        &value,
        &state.config.email.base_url,
        crate::branding_runtime::is_development(state),
    );
    if !absolute {
        return Err(format!(
            "{field} must be an https URL without credentials, spaces or control characters"
        ));
    }
    Ok(Some(value))
}

/// POST /clients/register — RFC 7591 Dynamic Client Registration
#[utoipa::path(
    post,
    path = "/clients/register",
    tag = "applications",
    request_body = DynamicRegistrationRequest,
    responses(
        (status = 201, description = "Registered (RFC 7591 §3.2.1)", body = DynamicRegistrationResponse),
        (status = 400, description = "invalid_redirect_uri or invalid_client_metadata (RFC 7591 §3.2.2)", body = crate::openapi::OAuthError),
    ),
    security(("management_key" = []))
)]
pub async fn dynamic_register_client(
    State(state): State<AppState>,
    axum::Extension(admin_id): axum::Extension<uuid::Uuid>,
    headers: axum::http::HeaderMap,
    Json(req): Json<DynamicRegistrationRequest>,
) -> Result<(StatusCode, Json<DynamicRegistrationResponse>), Response> {
    let logo_uri =
        display_uri(&state, "logo_uri", req.logo_uri).map_err(invalid_client_metadata)?;
    let policy_uri =
        display_uri(&state, "policy_uri", req.policy_uri).map_err(invalid_client_metadata)?;
    let tos_uri = display_uri(&state, "tos_uri", req.tos_uri).map_err(invalid_client_metadata)?;
    let client_uri =
        display_uri(&state, "client_uri", req.client_uri).map_err(invalid_client_metadata)?;
    let client_name = req
        .client_name
        .unwrap_or_else(|| "Unnamed Client".to_string());

    // Determine auth method and client type
    let auth_method = req
        .token_endpoint_auth_method
        .unwrap_or_else(|| "client_secret_basic".to_string());

    let is_public = auth_method == "none";
    let native = match req.application_type.as_deref().map(str::trim) {
        None | Some("") | Some("web") => false,
        Some("native") => true,
        Some(_) => {
            return Err(invalid_client_metadata(
                "application_type must be web or native".to_string(),
            ))
        }
    };
    let grant_types = if req.grant_types.is_empty() {
        vec!["authorization_code".to_string()]
    } else {
        req.grant_types.clone()
    };
    let class = if native || is_public {
        RedirectClass::Native
    } else {
        RedirectClass::Web
    };
    let redirect_uris = checked_redirect_uris(&state, req.redirect_uris, &grant_types, class)
        .map_err(invalid_redirect_uri)?;
    let post_logout_redirect_uris = req.post_logout_redirect_uris.unwrap_or_default();
    lullaby_common::redirect_uri::validate_all(
        &post_logout_redirect_uris,
        class,
        crate::branding_runtime::is_development(&state),
    )
    .map_err(|e| {
        invalid_redirect_uri(e.replacen("redirect_uris", "post_logout_redirect_uris", 1))
    })?;

    // Parse scopes
    let scopes: Vec<String> = req
        .scope
        .unwrap_or_else(|| "openid profile email".to_string())
        .split_whitespace()
        .map(String::from)
        .collect();

    // Generate client_id
    let client_id = format!("dyn_{}", generate_id());

    // Generate secret for confidential clients
    let (secret_plain, secret_hash) = if !is_public {
        let secret = generate_secret();
        let hash = JwtService::hash_refresh_token(&secret);
        (Some(secret), Some(hash))
    } else {
        (None, None)
    };

    let response_types = if req.response_types.is_empty() {
        vec!["code".to_string()]
    } else {
        req.response_types.clone()
    };

    let mut client = OAuthClient::new(
        client_id.clone(),
        client_name.clone(),
        redirect_uris.clone(),
        scopes.clone(),
    );
    client.logo_url = logo_uri.clone();
    client.privacy_policy_url = policy_uri.clone();
    client.terms_url = tos_uri.clone();
    client.description = client_uri;
    client.created_at = Utc::now();
    client.native = native;
    client.post_logout_redirect_uris = post_logout_redirect_uris.clone();

    if let Some(hash) = secret_hash {
        client.secret_hash = Some(hash);
        client.client_type = ClientType::Confidential;
    }

    state
        .storage
        .clients()
        .upsert(&client)
        .await
        .map_err(|e| ApiError::from(e).into_response())?;

    state.jwt_service.add_expected_audience(&client.id);
    tracing::info!(client_id = %client_id, "Dynamic client registered (RFC 7591)");

    // Audit: dynamic client registered
    super::console_audit::record(
        &state,
        super::console_audit::admin_event(
            admin_id,
            &headers,
            lullaby_common::AuditAction::OAuthClientDynamicRegistered,
        )
        .target(lullaby_common::audit::AuditTarget::new(
            "application",
            &client_id,
        ))
        .details(&format!("client_id={}, name={}", client_id, client_name)),
    )
    .await;

    Ok((
        StatusCode::CREATED,
        Json(DynamicRegistrationResponse {
            client_id,
            client_secret: secret_plain,
            client_secret_expires_at: Some(0), // 0 = never expires
            client_name,
            redirect_uris,
            grant_types,
            response_types,
            token_endpoint_auth_method: auth_method,
            application_type: if native { "native" } else { "web" }.to_string(),
            post_logout_redirect_uris,
            scope: scopes.join(" "),
            client_id_issued_at: Utc::now().timestamp(),
            logo_uri,
            tos_uri,
            policy_uri,
        }),
    ))
}

fn generate_id() -> String {
    use rand::rngs::OsRng;
    use rand::Rng;
    let bytes: [u8; 12] = OsRng.gen();
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn generate_secret() -> String {
    use rand::rngs::OsRng;
    use rand::Rng;
    let bytes: [u8; 32] = OsRng.gen();
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{
        http::{Method, StatusCode},
        routing::post,
        Router,
    };
    use lullaby_common::config::DatabaseConfig;
    use lullaby_storage::Storage;

    use super::dynamic_register_client;
    use crate::test_support::{request_json, test_state, TestResponse};

    /// Storage pointed at a closed port: every query fails with a driver error
    /// that names the host, user and database.
    fn unreachable_storage() -> Arc<Storage> {
        let lazy = DatabaseConfig {
            max_connections: 1,
            acquire_timeout_secs: 2,
            ..Default::default()
        };
        Arc::new(
            Storage::connect_lazy(
                "postgres://lullaby:s3cret@127.0.0.1:1/lullaby_test_none",
                &lazy,
            )
            .expect("lazy storage"),
        )
    }

    fn assert_redacted(res: &TestResponse) {
        assert_eq!(res.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(res.content_type().starts_with("application/json"));
        assert_eq!(
            res.json(),
            serde_json::json!({ "error": "internal_error", "message": "Internal error" })
        );
        let text = res.text().to_lowercase();
        for leak in [
            "sql",
            "database",
            "connect",
            "127.0.0.1",
            "s3cret",
            "lullaby_test",
        ] {
            assert!(!text.contains(leak), "body leaked {leak:?}: {text}");
        }
    }

    #[tokio::test]
    async fn storage_failure_is_a_redacted_500() {
        let mut state = test_state().await;
        state.storage = unreachable_storage();
        let app = Router::new()
            .route("/clients/register", post(dynamic_register_client))
            .layer(axum::Extension(uuid::Uuid::new_v4())) // the admin middleware sets it
            .with_state(state);

        let res = request_json(
            &app,
            Method::POST,
            "/clients/register",
            &serde_json::json!({
                "client_name": "Test",
                "redirect_uris": ["https://example.com/cb"],
            }),
        )
        .await;
        assert_redacted(&res);
    }
}
