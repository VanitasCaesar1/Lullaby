use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use lullaby_common::audit::{key, AuditActor, AuditEvent, AuditTarget};
use lullaby_common::{ClientType, OAuthClient};
use lullaby_core::JwtService;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::AppState;

use crate::error::LegacyErrorResponse as ErrorResponse;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CreateClientRequest {
    pub client_id: String,
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub scopes: Vec<String>,
    pub client_type: Option<String>,
    pub logo_url: Option<String>,
    pub description: Option<String>,
    pub privacy_policy_url: Option<String>,
    pub terms_url: Option<String>,
    pub first_party: Option<bool>,
    #[serde(flatten)]
    pub sessions: ClientSessionSettings,
}

/// The session settings of a client, optional in a create or update body: absent keeps the
/// stored value (on create, the default: browser class, rotating refresh tokens, five sessions).
#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
pub struct ClientSessionSettings {
    /// Sessions last as an installed app's (30 days idle, 90 in all) instead of a browser's.
    pub native: Option<bool>,
    /// Issue a new refresh token on every refresh (`false`: one token for the session's life).
    pub rotate_refresh_tokens: Option<bool>,
    /// Live sessions per person for this client, 1 to 100; the oldest is ended to make room.
    pub max_sessions_per_user: Option<i32>,
    /// An email code sent for this client may create the account (no password).
    pub passwordless_sign_up: Option<bool>,
    /// Where `GET /oauth/end-session` may send the browser after signing out (checked like
    /// `redirect_uris`).
    pub post_logout_redirect_uris: Option<Vec<String>>,
}

const MAX_SESSIONS_PER_USER_LIMIT: i32 = 100;

impl ClientSessionSettings {
    /// Apply the settings present to `client`, refusing a cap outside 1 to 100.
    fn apply(&self, client: &mut OAuthClient) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
        if let Some(max) = self.max_sessions_per_user {
            if !(1..=MAX_SESSIONS_PER_USER_LIMIT).contains(&max) {
                return Err(client_error(
                    StatusCode::BAD_REQUEST,
                    "max_sessions_per_user must be 1 to 100",
                ));
            }
            client.max_sessions_per_user = max;
        }
        if let Some(native) = self.native {
            client.native = native;
        }
        if let Some(rotate) = self.rotate_refresh_tokens {
            client.rotate_refresh_tokens = rotate;
        }
        if let Some(on) = self.passwordless_sign_up {
            client.passwordless_sign_up = on;
        }
        if let Some(uris) = &self.post_logout_redirect_uris {
            client.post_logout_redirect_uris = uris.iter().map(|u| u.trim().to_string()).collect();
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct CreateClientResponse {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub scopes: Vec<String>,
    pub client_type: String,
    pub logo_url: Option<String>,
    pub description: Option<String>,
    pub privacy_policy_url: Option<String>,
    pub terms_url: Option<String>,
    pub first_party: bool,
    pub native: bool,
    pub rotate_refresh_tokens: bool,
    pub max_sessions_per_user: i32,
    pub passwordless_sign_up: bool,
    pub post_logout_redirect_uris: Vec<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ClientInfo {
    pub client_id: String,
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub scopes: Vec<String>,
    pub client_type: String,
    pub created_at: String,
    pub logo_url: Option<String>,
    pub description: Option<String>,
    pub privacy_policy_url: Option<String>,
    pub terms_url: Option<String>,
    pub first_party: bool,
    pub native: bool,
    pub rotate_refresh_tokens: bool,
    pub max_sessions_per_user: i32,
    pub passwordless_sign_up: bool,
    pub post_logout_redirect_uris: Vec<String>,
}

impl ClientInfo {
    /// The client as the console sees it. A stored logo, privacy or terms address the display
    /// rule refuses (saved before the check) is left out, as on every other page.
    fn of(state: &AppState, client: OAuthClient) -> Self {
        let served =
            |field, value| crate::branding_runtime::served_url(state, &client.id, field, value);
        let logo_url = served("logo_url", client.logo_url.clone());
        let privacy_policy_url = served("privacy_policy_url", client.privacy_policy_url.clone());
        let terms_url = served("terms_url", client.terms_url.clone());
        Self {
            client_type: match client.client_type {
                ClientType::Public => "public".to_string(),
                ClientType::Confidential => "confidential".to_string(),
            },
            client_id: client.id,
            name: client.name,
            redirect_uris: client.redirect_uris,
            scopes: client.scopes,
            created_at: client.created_at.to_rfc3339(),
            logo_url,
            description: client.description,
            privacy_policy_url,
            terms_url,
            first_party: client.first_party,
            native: client.native,
            rotate_refresh_tokens: client.rotate_refresh_tokens,
            max_sessions_per_user: client.max_sessions_per_user,
            passwordless_sign_up: client.passwordless_sign_up,
            post_logout_redirect_uris: client.post_logout_redirect_uris,
        }
    }
}

/// POST /clients - Register a new OAuth client
#[utoipa::path(
    post,
    path = "/clients",
    tag = "applications",
    request_body = CreateClientRequest,
    responses(
        (status = 200, description = "The client; a confidential client's secret is shown this once", body = CreateClientResponse),
        (status = 400, description = "A refused field, e.g. `redirect_uris[0] has a fragment (#)`", body = crate::openapi::ApiErrorPlain),
        (status = 403, description = "step_up_required (a first-party client), insufficient_scope, management_key_not_allowed"),
        (status = 409, description = "The id exists", body = crate::openapi::ApiErrorPlain),
    ),
    security(("management_key" = []))
)]
pub async fn create_client(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: axum::http::HeaderMap,
    step_up: super::console_guard::StepUp,
    Json(req): Json<CreateClientRequest>,
) -> Result<Json<CreateClientResponse>, (StatusCode, Json<ErrorResponse>)> {
    // A first-party client skips consent and may sign people in directly: creating one needs a
    // proof. Spent first, so a refused caller learns nothing about which ids exist.
    if req.first_party == Some(true) {
        step_up
            .require(&state, super::console_guard::ConsolePurpose::ClientChange)
            .await
            .map_err(|e| {
                (
                    e.status(),
                    Json(ErrorResponse {
                        error: e.message().to_string(),
                    }),
                )
            })?;
    }
    // `m2m_` ids and `lullaby-api` belong to organizations' machine apps and their tokens.
    if lullaby_common::oauth::is_reserved_client_id(&req.client_id) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "That client id is reserved".to_string(),
            }),
        ));
    }
    // Check if client already exists
    if state
        .storage
        .clients()
        .get(&req.client_id)
        .await
        .ok()
        .flatten()
        .is_some()
    {
        return Err((
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: "Client ID already exists".to_string(),
            }),
        ));
    }

    let logo_url = optional_url(&state, &req.logo_url, "logo_url")?;
    let privacy_policy_url = optional_url(&state, &req.privacy_policy_url, "privacy_policy_url")?;
    let terms_url = optional_url(&state, &req.terms_url, "terms_url")?;

    let client_type = match req.client_type.as_deref() {
        Some("confidential") => ClientType::Confidential,
        _ => ClientType::Public,
    };

    let mut client = OAuthClient::new(
        req.client_id.clone(),
        req.name.clone(),
        req.redirect_uris.clone(),
        req.scopes.clone(),
    );
    client.logo_url = logo_url;
    client.description = req.description.clone();
    client.privacy_policy_url = privacy_policy_url;
    client.terms_url = terms_url;
    client.first_party = req.first_party.unwrap_or(false);
    req.sessions.apply(&mut client)?;

    // Generate secret for confidential clients
    let client_secret = if client_type == ClientType::Confidential {
        let secret = state.jwt_service.create_refresh_token(); // Reuse random token generation
        let secret_hash = JwtService::hash_refresh_token(&secret);
        client = client.with_secret(secret_hash);
        Some(secret)
    } else {
        None
    };
    check_redirect_uris(&state, &client)?;

    state.storage.clients().upsert(&client).await.map_err(|e| {
        tracing::error!("Failed to create client: {}", e);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "Failed to create client".to_string(),
            }),
        )
    })?;

    state.jwt_service.add_expected_audience(&client.id);
    tracing::info!(client_id = %req.client_id, "OAuth client created");

    // Audit: OAuth client created, by the admin who made the call
    super::console_audit::record(
        &state,
        super::console_audit::admin_event(
            admin_id,
            &headers,
            lullaby_common::AuditAction::OAuthClientCreated,
        )
        .target(AuditTarget::new("application", &req.client_id))
        .details(&format!("client_id={}, name={}", req.client_id, req.name)),
    )
    .await;

    Ok(Json(CreateClientResponse {
        client_id: client.id,
        client_secret,
        name: client.name,
        redirect_uris: client.redirect_uris,
        scopes: client.scopes,
        client_type: match client.client_type {
            ClientType::Public => "public".to_string(),
            ClientType::Confidential => "confidential".to_string(),
        },
        logo_url: client.logo_url,
        description: client.description,
        privacy_policy_url: client.privacy_policy_url,
        terms_url: client.terms_url,
        first_party: client.first_party,
        native: client.native,
        rotate_refresh_tokens: client.rotate_refresh_tokens,
        max_sessions_per_user: client.max_sessions_per_user,
        passwordless_sign_up: client.passwordless_sign_up,
        post_logout_redirect_uris: client.post_logout_redirect_uris,
    }))
}

/// GET /clients - List all OAuth clients
#[utoipa::path(
    get,
    path = "/clients",
    tag = "applications",
    responses((status = 200, description = "Every client", body = Vec<ClientInfo>)),
    security(("management_key" = []))
)]
pub async fn list_clients(
    State(state): State<AppState>,
) -> Result<Json<Vec<ClientInfo>>, (StatusCode, Json<ErrorResponse>)> {
    let clients = state.storage.clients().list().await.map_err(|e| {
        tracing::error!("Failed to list clients: {}", e);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "Failed to list clients".to_string(),
            }),
        )
    })?;

    let client_infos: Vec<ClientInfo> = clients
        .into_iter()
        .map(|c| ClientInfo::of(&state, c))
        .collect();

    Ok(Json(client_infos))
}

/// GET /clients/:client_id - Get a specific OAuth client
#[utoipa::path(
    get,
    path = "/clients/{client_id}",
    tag = "applications",
    params(("client_id" = String, Path)),
    responses(
        (status = 200, description = "The client", body = ClientInfo),
        (status = 404, description = "No such client", body = crate::openapi::ApiErrorPlain),
    ),
    security(("management_key" = []))
)]
pub async fn get_client(
    State(state): State<AppState>,
    Path(client_id): Path<String>,
) -> Result<Json<ClientInfo>, (StatusCode, Json<ErrorResponse>)> {
    let client = state
        .storage
        .clients()
        .get(&client_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to get client: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to get client".to_string(),
                }),
            )
        })?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "Client not found".to_string(),
                }),
            )
        })?;

    Ok(Json(ClientInfo::of(&state, client)))
}

/// Body of `PUT /clients/:client_id`: the editable fields of `POST /clients`, without the id.
/// `client_type` cannot change (a public client has no secret and a confidential one must keep
/// its own); sending the stored value is fine.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct UpdateClientRequest {
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub scopes: Vec<String>,
    pub client_type: Option<String>,
    pub logo_url: Option<String>,
    pub description: Option<String>,
    pub privacy_policy_url: Option<String>,
    pub terms_url: Option<String>,
    pub first_party: Option<bool>,
    #[serde(flatten)]
    pub sessions: ClientSessionSettings,
}

fn client_error(status: StatusCode, msg: &str) -> (StatusCode, Json<ErrorResponse>) {
    (
        status,
        Json(ErrorResponse {
            error: msg.to_string(),
        }),
    )
}

/// The client's redirect URIs (and post-logout redirect URIs) checked against the rules for its kind
/// ([`lullaby_common::redirect_uri::validate`]): a 400 naming the first refused one.
fn check_redirect_uris(
    state: &AppState,
    client: &OAuthClient,
) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    let development = crate::branding_runtime::is_development(state);
    lullaby_common::redirect_uri::validate_all(
        &client.redirect_uris,
        client.redirect_class(),
        development,
    )
    .map_err(|msg| client_error(StatusCode::BAD_REQUEST, &msg))?;
    lullaby_common::redirect_uri::validate_all(
        &client.post_logout_redirect_uris,
        client.redirect_class(),
        development,
    )
    .map_err(|msg| {
        client_error(
            StatusCode::BAD_REQUEST,
            &msg.replacen("redirect_uris", "post_logout_redirect_uris", 1),
        )
    })
}

/// An optional link or image field (`logo_url`, `privacy_policy_url`, `terms_url`): absent or
/// empty clears it; otherwise it must be an address a page may show
/// ([`crate::branding_runtime::display_url_ok`]: https, this deployment's own origin, an uploaded
/// brand asset, or http on loopback on a development deployment).
fn optional_url(
    state: &AppState,
    v: &Option<String>,
    what: &str,
) -> Result<Option<String>, (StatusCode, Json<ErrorResponse>)> {
    match v.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
        None => Ok(None),
        Some(u) if crate::branding_runtime::display_url_ok(state, u) => Ok(Some(u.to_string())),
        Some(_) => Err(client_error(
            StatusCode::BAD_REQUEST,
            &format!(
                "{what} must be an https URL (or an uploaded asset) without credentials, spaces or control characters"
            ),
        )),
    }
}

/// PUT /clients/:client_id - Replace an OAuth client's editable fields
#[utoipa::path(
    put,
    path = "/clients/{client_id}",
    tag = "applications",
    params(("client_id" = String, Path)),
    request_body = UpdateClientRequest,
    responses(
        (status = 200, description = "The client as stored", body = ClientInfo),
        (status = 400, description = "A refused field", body = crate::openapi::ApiErrorPlain),
        (status = 403, description = "step_up_required (console), insufficient_scope (key)"),
        (status = 404, description = "No such client", body = crate::openapi::ApiErrorPlain),
    ),
    security(("management_key" = []))
)]
///
/// Keeps the id, the secret, the creation time and the branding and token settings the console
/// does not send. The change is audited with the acting admin.
pub async fn update_client(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: axum::http::HeaderMap,
    Path(client_id): Path<String>,
    Json(req): Json<UpdateClientRequest>,
) -> Result<Json<ClientInfo>, (StatusCode, Json<ErrorResponse>)> {
    let mut client = state
        .storage
        .clients()
        .get(&client_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to get client: {}", e);
            client_error(StatusCode::INTERNAL_SERVER_ERROR, "Failed to get client")
        })?
        .ok_or_else(|| client_error(StatusCode::NOT_FOUND, "Client not found"))?;

    let name = req.name.trim();
    if name.is_empty() || name.chars().count() > 200 {
        return Err(client_error(
            StatusCode::BAD_REQUEST,
            "name must be 1 to 200 characters",
        ));
    }
    if req.scopes.len() > 100
        || req
            .scopes
            .iter()
            .any(|s| s.is_empty() || s.contains(char::is_whitespace))
    {
        return Err(client_error(
            StatusCode::BAD_REQUEST,
            "scopes must be non-empty names without spaces",
        ));
    }
    let stored_type = match client.client_type {
        ClientType::Public => "public",
        ClientType::Confidential => "confidential",
    };
    if req.client_type.as_deref().is_some_and(|t| t != stored_type) {
        return Err(client_error(
            StatusCode::BAD_REQUEST,
            "client_type cannot be changed; create a new client instead",
        ));
    }
    let logo_url = optional_url(&state, &req.logo_url, "logo_url")?;
    let privacy_policy_url = optional_url(&state, &req.privacy_policy_url, "privacy_policy_url")?;
    let terms_url = optional_url(&state, &req.terms_url, "terms_url")?;

    client.name = name.to_string();
    client.redirect_uris = req.redirect_uris;
    client.scopes = req.scopes;
    client.logo_url = logo_url;
    client.description = req
        .description
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty());
    client.privacy_policy_url = privacy_policy_url;
    client.terms_url = terms_url;
    if let Some(first_party) = req.first_party {
        client.first_party = first_party;
    }
    req.sessions.apply(&mut client)?;
    check_redirect_uris(&state, &client)?;

    state.storage.clients().upsert(&client).await.map_err(|e| {
        tracing::error!("Failed to update client: {}", e);
        client_error(StatusCode::INTERNAL_SERVER_ERROR, "Failed to update client")
    })?;
    tracing::info!(client_id = %client_id, admin_id = %admin_id, "OAuth client updated");

    let event = AuditEvent::new(key::APPLICATION_UPDATED)
        .actor(AuditActor::admin(admin_id))
        .target(AuditTarget::new("application", &client_id))
        .metadata(serde_json::json!({ "client_id": client_id }));
    super::console_audit::record(&state, super::console_audit::with_request(event, &headers)).await;

    Ok(Json(ClientInfo::of(&state, client)))
}

/// DELETE /clients/:client_id - Delete an OAuth client
#[utoipa::path(
    delete,
    path = "/clients/{client_id}",
    tag = "applications",
    params(("client_id" = String, Path)),
    responses(
        (status = 204, description = "Deleted"),
        (status = 403, description = "step_up_required (console), insufficient_scope (key)"),
    ),
    security(("management_key" = []))
)]
pub async fn delete_client(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: axum::http::HeaderMap,
    Path(client_id): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    state
        .storage
        .clients()
        .delete(&client_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to delete client: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to delete client".to_string(),
                }),
            )
        })?;

    // Audit: OAuth client deleted, by the admin who made the call
    super::console_audit::record(
        &state,
        super::console_audit::admin_event(
            admin_id,
            &headers,
            lullaby_common::AuditAction::OAuthClientDeleted,
        )
        .target(AuditTarget::new("application", &client_id))
        .details(&format!("client_id={}", client_id)),
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}
/// POST /admin/clients/:client_id/rotate-secret - Rotate client secret (admin only)
///
/// Generates a new secret, hashes it, updates the DB, and returns the plaintext once.
/// The old secret is immediately invalidated.
#[utoipa::path(
    post,
    path = "/admin/clients/{client_id}/rotate-secret",
    tag = "applications",
    params(("client_id" = String, Path)),
    responses(
        (status = 200, description = "The new secret, shown this once", body = RotateSecretResponse),
        (status = 400, description = "A public client has no secret", body = crate::openapi::ApiErrorPlain),
        (status = 404, description = "No such client", body = crate::openapi::ApiErrorPlain),
    ),
    security(("management_key" = []))
)]
pub async fn rotate_client_secret(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: axum::http::HeaderMap,
    Path(client_id): Path<String>,
) -> Result<Json<RotateSecretResponse>, (StatusCode, Json<ErrorResponse>)> {
    // Get existing client
    let mut client = state
        .storage
        .clients()
        .get(&client_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to get client: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to get client".to_string(),
                }),
            )
        })?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "Client not found".to_string(),
                }),
            )
        })?;

    // Only confidential clients have secrets
    if client.client_type != ClientType::Confidential {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Public clients do not have secrets".to_string(),
            }),
        ));
    }

    // Generate new secret
    let new_secret = state.jwt_service.create_refresh_token();
    let new_hash = JwtService::hash_refresh_token(&new_secret);

    // Update the client with new hash
    client.secret_hash = Some(new_hash);
    state.storage.clients().upsert(&client).await.map_err(|e| {
        tracing::error!("Failed to rotate client secret: {}", e);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "Failed to rotate secret".to_string(),
            }),
        )
    })?;

    tracing::info!(client_id = %client_id, "Client secret rotated");

    // Audit: OAuth client secret rotated
    super::console_audit::record(
        &state,
        super::console_audit::admin_event(
            admin_id,
            &headers,
            lullaby_common::AuditAction::OAuthClientSecretRotated,
        )
        .target(AuditTarget::new("application", &client_id))
        .details(&format!("client_id={}", client_id)),
    )
    .await;

    Ok(Json(RotateSecretResponse {
        client_id,
        client_secret: new_secret,
        message: "Secret rotated. Copy the new secret now — it won't be shown again.".to_string(),
    }))
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RotateSecretResponse {
    pub client_id: String,
    pub client_secret: String,
    pub message: String,
}
