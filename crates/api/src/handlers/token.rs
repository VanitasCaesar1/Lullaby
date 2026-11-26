use axum::{
    extract::State,
    http::{header::AUTHORIZATION, HeaderMap, StatusCode},
    Json,
};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use treato_auth_core::{verify_pkce, JwtService, TreatoClaims};
use treato_common::{
    mobile_auth::{
        valid_idempotency_key, HEALTH_ACCESS_TTL_SECS, HEALTH_CLIENT_ID,
        HEALTH_REFRESH_ABSOLUTE_SECS, HEALTH_REFRESH_INACTIVITY_SECS,
    },
    HealthRefreshToken, HealthSessionMetadata, HealthTokenResponse,
};
use treato_common::{oauth::scopes, IdTokenClaims, Session, TokenInfo, TokenType};

use crate::sso_binding::SessionBinding;
use crate::AppState;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct TokenRequest {
    pub grant_type: String,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub code_verifier: Option<String>,
    pub refresh_token: Option<String>,
    pub scope: Option<String>,
    // Device authorization grant (RFC 8628)
    pub device_code: Option<String>,
    // Token Exchange (RFC 8693) fields
    pub subject_token: Option<String>,
    pub subject_token_type: Option<String>,
    pub actor_token: Option<String>,
    pub actor_token_type: Option<String>,
    pub resource: Option<String>,
    pub audience: Option<String>,
    pub requested_token_type: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_inactivity_expires_in: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_absolute_expires_at: Option<chrono::DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_family_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct TokenErrorResponse {
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
}

fn app_source_for_client_id(client_id: &str) -> Option<&'static str> {
    match client_id {
        "treato-mobile" => Some("mobile"),
        "treato-health" => Some("health"),
        "treato-clinic-mobile" => Some("clinic-mobile"),
        "treato-clinic-desktop" => Some("clinic-desktop"),
        "treato-admin-mobile" => Some("admin-mobile"),
        "treato-website" => Some("website"),
        "treato-clinic" => Some("clinic"),
        "treato-watch" => Some("watch"),
        "treato-ads" => Some("ads"),
        "treato-admin" => Some("admin"),
        "liken" => Some("liken"),
        _ => None,
    }
}

/// Liken (TRE-163) is a native app like Treato Health and shares Treato Health's token
/// contract, but its refresh runs through the generic OAuth refresh below. Its refresh answer
/// must keep Treato Health's exact shape: no `id_token`, and `refresh_family_id` present.
/// Liken's TestFlight builds 2 and 3 parse the answer strictly and failed every refresh on the
/// extra `id_token` (DEV, 14 Nov 2026).
const LIKEN_CLIENT_ID: &str = "liken";

fn refreshes_with_health_shape(client_id: &str) -> bool {
    client_id == LIKEN_CLIENT_ID
}

fn is_first_party_client_id(client_id: &str) -> bool {
    matches!(
        client_id,
        "treato-mobile"
            | "treato-clinic-mobile"
            | "treato-admin-mobile"
            | "treato-clinic-desktop"
            | "treato-clinic"
            | "treato-website"
            | "treato-watch"
            | "treato-ads"
            | "treato-admin"
    )
}

/// POST /token - Token endpoint
#[utoipa::path(
    post,
    path = "/token",
    tag = "OAuth",
    operation_id = "token",
    request_body(content = TokenRequest, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "Success", body = TokenResponse),
        (status = 400, description = "Bad request", body = crate::openapi::OAuthError),
        (status = 429, response = crate::openapi::EmptyRefusal)
    )
)]
pub async fn token(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::Form(req): axum::Form<TokenRequest>,
) -> Result<Json<TokenResponse>, (StatusCode, Json<TokenErrorResponse>)> {
    let health_code = match req.code.as_deref() {
        Some(code) if req.grant_type == "authorization_code" => state
            .storage
            .codes()
            .get(code)
            .await
            .ok()
            .flatten()
            .is_some_and(|stored| stored.client_id == HEALTH_CLIENT_ID),
        _ => false,
    };
    if uses_health_token_path(&req.grant_type, req.client_id.as_deref(), health_code) {
        return handle_health_token(&state, &headers, &req).await;
    }
    match req.grant_type.as_str() {
        "authorization_code" => handle_authorization_code(&state, &headers, &req).await,
        "refresh_token" => handle_refresh_token(&state, &headers, &req).await,
        "client_credentials" => handle_client_credentials(&state, &headers, &req).await,
        super::device::DEVICE_CODE_GRANT => {
            // RFC 8628: the device grant is redeemed at the token endpoint.
            let (Some(device_code), Some(client_id)) =
                (req.device_code.as_deref(), req.client_id.as_deref())
            else {
                return Err(token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    Some("device_code and client_id are required"),
                ));
            };
            super::device::redeem_device_code(&state, device_code, client_id)
                .await
                .map_err(|(status, err)| {
                    token_error(status, &err.0.error, err.0.error_description.as_deref())
                })
        }
        "urn:ietf:params:oauth:grant-type:token-exchange" => {
            // RFC 8693 Token Exchange
            let exchange_req = super::token_exchange::TokenExchangeRequest {
                grant_type: req.grant_type.clone(),
                subject_token: req.subject_token.clone().unwrap_or_default(),
                subject_token_type: req.subject_token_type.clone().unwrap_or_default(),
                actor_token: req.actor_token.clone(),
                actor_token_type: req.actor_token_type.clone(),
                resource: req.resource.clone(),
                audience: req.audience.clone(),
                scope: req.scope.clone(),
                requested_token_type: req.requested_token_type.clone(),
                client_id: req.client_id.clone(),
                client_secret: req.client_secret.clone(),
            };
            match super::token_exchange::handle_token_exchange(&state, &headers, &exchange_req)
                .await
            {
                Ok(resp) => Ok(Json(TokenResponse {
                    access_token: resp.0.access_token.clone(),
                    token_type: resp.0.token_type.clone(),
                    expires_in: resp.0.expires_in,
                    refresh_token: resp.0.refresh_token.clone(),
                    id_token: None,
                    scope: resp.0.scope.clone(),
                    refresh_inactivity_expires_in: None,
                    refresh_absolute_expires_at: None,
                    session_id: None,
                    refresh_family_id: None,
                })),
                Err((status, err_json)) => Err(token_error(
                    status,
                    &err_json.0.error,
                    err_json.0.error_description.as_deref(),
                )),
            }
        }
        _ => Err(token_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            Some("Grant type not supported"),
        )),
    }
}

pub(crate) fn uses_health_token_path(
    grant_type: &str,
    client_id: Option<&str>,
    health_code: bool,
) -> bool {
    health_code || (client_id == Some(HEALTH_CLIENT_ID) && grant_type == "refresh_token")
}

async fn handle_authorization_code(
    state: &AppState,
    headers: &HeaderMap,
    req: &TokenRequest,
) -> Result<Json<TokenResponse>, (StatusCode, Json<TokenErrorResponse>)> {
    // Get code
    let code = req.code.as_ref().ok_or_else(|| {
        token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("code is required"),
        )
    })?;

    // Consume authorization code (one-time use)
    let auth_code = state
        .storage
        .codes()
        .consume(code)
        .await
        .map_err(|e| {
            tracing::error!("Failed to consume code: {}", e);
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                Some("Internal error"),
            )
        })?
        .ok_or_else(|| {
            token_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                Some("Invalid or expired authorization code"),
            )
        })?;

    // Validate client
    let (client_id, client_secret) = extract_client_credentials(headers, req)?;

    if client_id != auth_code.client_id {
        return Err(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            Some("client_id mismatch"),
        ));
    }

    let client = state
        .storage
        .clients()
        .get(&client_id)
        .await
        .map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                Some("Internal error"),
            )
        })?
        .ok_or_else(|| {
            token_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                Some("Unknown client"),
            )
        })?;

    // Validate client secret for confidential clients
    if let Some(ref secret_hash) = client.secret_hash {
        let provided_secret = client_secret.ok_or_else(|| {
            token_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                Some("client_secret required"),
            )
        })?;

        let provided_hash = JwtService::hash_refresh_token(&provided_secret);
        if provided_hash
            .as_bytes()
            .ct_eq(secret_hash.as_bytes())
            .unwrap_u8()
            != 1
        {
            return Err(token_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                Some("Invalid client credentials"),
            ));
        }
    }

    // The code's redirect_uri must still be registered for the client. Codes
    // are only minted for registered URIs, so this is defence in depth against
    // any code that carries one that is not (or no longer is).
    if !client.is_redirect_uri_valid(&auth_code.redirect_uri) {
        return Err(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            Some("redirect_uri is not registered for this client"),
        ));
    }

    // Validate redirect_uri
    let redirect_uri = req.redirect_uri.as_ref().ok_or_else(|| {
        token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("redirect_uri is required"),
        )
    })?;

    if *redirect_uri != auth_code.redirect_uri {
        return Err(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            Some("redirect_uri mismatch"),
        ));
    }

    // Validate PKCE
    // Public clients (no secret_hash) MUST use PKCE — enforce it
    let is_public_client = client.secret_hash.is_none();
    if let (Some(ref challenge), Some(ref method)) =
        (&auth_code.code_challenge, &auth_code.code_challenge_method)
    {
        let verifier = req.code_verifier.as_ref().ok_or_else(|| {
            token_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Some("code_verifier is required"),
            )
        })?;

        let valid = verify_pkce(verifier, challenge, method).map_err(|_| {
            token_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                Some("PKCE verification failed"),
            )
        })?;

        if !valid {
            return Err(token_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                Some("PKCE verification failed"),
            ));
        }
    } else if is_public_client {
        // Public client without PKCE challenge — reject
        return Err(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("Public clients must use PKCE (code_challenge required)"),
        ));
    } else if req.code_verifier.is_some() && auth_code.code_challenge.is_none() {
        // NC6 FIX: PKCE downgrade attack mitigation (RFC 9700 §4.8.2).
        // A code_verifier was sent at the token endpoint, but no code_challenge was
        // stored with the authorization code. This means an attacker stripped the
        // code_challenge from the authorization request on their device, got a code
        // without PKCE binding, and the victim's client is now trying to use its
        // code_verifier against that unbound code. Reject this.
        return Err(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("code_verifier present but no code_challenge was in the authorization request"),
        ));
    }

    // Get user
    let user = state
        .storage
        .users()
        .get(auth_code.user_id)
        .await
        .map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                Some("Internal error"),
            )
        })?
        .ok_or_else(|| {
            token_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                Some("User not found"),
            )
        })?;

    // Generate tokens with full claims
    let phone_ref = user.phone.as_deref();

    // Resolve RBAC claims (global roles + org permissions if applicable)
    let session_id = uuid::Uuid::new_v4();
    // A code from an SSO sign-in carries its binding: the session it starts is bound to the
    // same org, and its claims are the bound claims.
    let binding = SessionBinding::for_new_session(session_id, auth_code.sso_org_id);
    let treato_claims = resolve_rbac_claims(state, user.id, &binding, None, None, &client_id).await;
    // The new session records how the code's session was signed in (and its binding); every
    // token minted from it, now and at refresh, carries that assurance.
    let assurance = auth_code.session_assurance();

    let access_token = state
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
            Some(&client_id),
            session_id,
            assurance.acr.as_deref(),
            &assurance.amr,
            assurance.auth_time_secs(),
        )
        .map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                Some("Failed to create token"),
            )
        })?;

    // Store access token info for introspection
    let access_token_hash = JwtService::hash_refresh_token(&access_token);
    let now = Utc::now();
    let access_token_info = TokenInfo {
        token_hash: access_token_hash.clone(),
        token_type: TokenType::Access,
        client_id: client_id.clone(),
        user_id: user.id,
        scopes: auth_code.scopes.clone(),
        created_at: now,
        expires_at: now + Duration::seconds(state.config.jwt.access_token_ttl_secs as i64),
        revoked: false,
    };
    let _ = state.storage.tokens().create(&access_token_info).await;

    // Generate refresh token if offline_access scope requested
    let refresh_token = if auth_code
        .scopes
        .contains(&scopes::OFFLINE_ACCESS.to_string())
    {
        let token = state.jwt_service.create_refresh_token();
        let token_hash = JwtService::hash_refresh_token(&token);

        // Derive app_source from client_id for per-app session limits
        let app_source = app_source_for_client_id(&client_id);

        // Enforce per-app session limits (FIFO eviction) before creating new session
        if let Some(source) = app_source {
            super::login::enforce_session_limit_for_app(state, user.id, source).await;
        }

        // Create session with app_source and client_id
        let ua_str = headers
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let ip_str = super::login::extract_ip(headers);
        let dn = headers.get("x-device-name").and_then(|v| v.to_str().ok());
        let dos = headers.get("x-device-os").and_then(|v| v.to_str().ok());
        let device = treato_storage::device_info_from_headers(ua_str, dn, dos);
        let geo = state.geoip.lookup(&ip_str);

        let mut session = Session::new(
            user.id,
            token_hash.clone(),
            super::login::session_expiry_for_client(Some(&client_id)),
        )
        .with_metadata(
            if ua_str.is_empty() {
                None
            } else {
                Some(ua_str.to_string())
            },
            if ip_str == "unknown" {
                None
            } else {
                Some(ip_str.to_string())
            },
        )
        .with_app_source(app_source.map(|s| s.to_string()), Some(client_id.clone()))
        .with_device_info(
            device.device_name,
            device.device_type,
            device.os,
            device.browser,
        )
        .with_geo_info(
            geo.as_ref().and_then(|g| g.country.clone()),
            geo.as_ref().and_then(|g| g.country_code.clone()),
            geo.as_ref().and_then(|g| g.city.clone()),
        )
        .with_assurance(assurance.clone());
        session.id = session_id;
        session.sso_org_id = auth_code.sso_org_id;
        state
            .storage
            .sessions()
            .create(&session)
            .await
            .map_err(|_| {
                token_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    Some("Failed to create session"),
                )
            })?;

        // Store refresh token info
        let refresh_token_info = TokenInfo {
            token_hash,
            token_type: TokenType::Refresh,
            client_id: client_id.clone(),
            user_id: user.id,
            scopes: auth_code.scopes.clone(),
            created_at: now,
            expires_at: state.jwt_service.refresh_token_expiry(),
            revoked: false,
        };
        let _ = state.storage.tokens().create(&refresh_token_info).await;

        Some(token)
    } else {
        // Persist a short-lived session for the access token so fresh
        // verification can bind to a live subject session even without
        // offline_access. Its random refresh secret is never returned/stored.
        let internal_refresh = state.jwt_service.create_refresh_token();
        let app_source = app_source_for_client_id(&client_id);
        if let Some(source) = app_source {
            super::login::enforce_session_limit_for_app(state, user.id, source).await;
        }
        let ua = headers
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let ip = super::login::extract_ip(headers);
        let mut session = Session::new(
            user.id,
            JwtService::hash_refresh_token(&internal_refresh),
            Utc::now() + Duration::seconds(state.config.jwt.access_token_ttl_secs as i64),
        )
        .with_app_source(app_source.map(str::to_string), Some(client_id.clone()))
        .with_assurance(assurance.clone());
        session.id = session_id;
        session.sso_org_id = auth_code.sso_org_id;
        session.user_agent = (!ua.is_empty()).then(|| ua.to_string());
        session.ip_address = (ip != "unknown").then_some(ip);
        state
            .storage
            .sessions()
            .create(&session)
            .await
            .map_err(|_| {
                token_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    Some("Failed to create session"),
                )
            })?;
        None
    };

    // Generate ID token if openid scope requested
    let id_token = if auth_code.scopes.contains(&scopes::OPENID.to_string()) {
        let at_hash = treato_auth_core::keys::compute_at_hash(&access_token);

        let claims = IdTokenClaims {
            iss: state.config.jwt.issuer.clone(),
            sub: user.id.to_string(),
            aud: client_id.clone(),
            exp: (now + Duration::seconds(state.config.jwt.access_token_ttl_secs as i64))
                .timestamp(),
            iat: now.timestamp(),
            // When the session was signed in, not now; a code that recorded no sign-in time
            // (minted with no session) was minted right after it.
            auth_time: assurance
                .auth_time_secs()
                .or(Some(auth_code.created_at.timestamp())),
            amr: assurance.amr.clone(),
            acr: assurance.acr.clone(),
            nonce: auth_code.nonce.clone(),
            at_hash: Some(at_hash),
            name: if auth_code.scopes.contains(&scopes::PROFILE.to_string()) {
                user.name.clone()
            } else {
                None
            },
            picture: if auth_code.scopes.contains(&scopes::PROFILE.to_string()) {
                user.avatar_url.clone()
            } else {
                None
            },
            email: if auth_code.scopes.contains(&scopes::EMAIL.to_string()) {
                Some(user.email.clone())
            } else {
                None
            },
            email_verified: if auth_code.scopes.contains(&scopes::EMAIL.to_string()) {
                Some(user.email_verified)
            } else {
                None
            },
        };

        let token = state.key_ring.sign_claims(&claims).map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                Some("Failed to create ID token"),
            )
        })?;

        Some(token)
    } else {
        None
    };

    tracing::info!(
        user_id = %user.id,
        client_id = %client_id,
        "Tokens issued via authorization_code"
    );

    // Audit: record token issuance
    let audit = treato_common::AuditLog::new(user.id, treato_common::AuditAction::TokenIssued)
        .with_details(&format!(
            "grant: authorization_code, client_id: {}",
            client_id
        ));
    let _ = state.storage.audit().record_audit(&audit).await;

    Ok(Json(TokenResponse {
        access_token,
        token_type: "Bearer".to_string(),
        expires_in: state.config.jwt.access_token_ttl_secs,
        refresh_token,
        id_token,
        scope: Some(auth_code.scopes.join(" ")),
        refresh_inactivity_expires_in: None,
        refresh_absolute_expires_at: None,
        session_id: Some(session_id.to_string()),
        refresh_family_id: None,
    }))
}

async fn handle_client_credentials(
    state: &AppState,
    headers: &HeaderMap,
    req: &TokenRequest,
) -> Result<Json<TokenResponse>, (StatusCode, Json<TokenErrorResponse>)> {
    let (client_id, client_secret) = extract_client_credentials(headers, req)?;

    // An organization's machine app (`m2m_<hex>`, a reserved prefix: never a row of
    // `oauth_clients`) has its own credentials, counter and token.
    if client_id
        .to_ascii_lowercase()
        .starts_with(treato_common::oauth::MACHINE_APP_CLIENT_PREFIX)
    {
        return super::org_m2m::grant(state, headers, req, &client_id, client_secret.as_deref())
            .await;
    }

    let client = state
        .storage
        .clients()
        .get(&client_id)
        .await
        .map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                Some("Internal error"),
            )
        })?
        .ok_or_else(|| {
            token_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                Some("Unknown client"),
            )
        })?;

    // Client credentials grant requires a confidential client
    let secret_hash = client.secret_hash.as_ref().ok_or_else(|| {
        token_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            Some("client_credentials grant requires a confidential client"),
        )
    })?;

    let provided_secret = client_secret.ok_or_else(|| {
        token_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            Some("client_secret required"),
        )
    })?;

    let provided_hash = JwtService::hash_refresh_token(&provided_secret);
    if provided_hash
        .as_bytes()
        .ct_eq(secret_hash.as_bytes())
        .unwrap_u8()
        != 1
    {
        return Err(token_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            Some("Invalid client credentials"),
        ));
    }

    // Determine scopes — use requested scopes or fall back to client's allowed scopes
    let scopes_list: Vec<String> = if let Some(ref scope_str) = req.scope {
        let requested: Vec<String> = scope_str.split_whitespace().map(String::from).collect();
        if !client.are_scopes_valid(&requested) {
            return Err(token_error(
                StatusCode::BAD_REQUEST,
                "invalid_scope",
                Some("Requested scope exceeds client's allowed scopes"),
            ));
        }
        requested
    } else {
        client.scopes.clone()
    };

    // Generate access token — no user, so we use a nil UUID and client_id as subject.
    // A machine client (see `middleware::is_machine_client`) gets a token whose `aud` is its own
    // client id, and its scopes are recorded with the token: `service_middleware` reads them
    // from there. Other clients keep the issuer audience they always had.
    let machine = crate::middleware::is_machine_client(&client);
    let now = Utc::now();
    let access_token = state
        .jwt_service
        .create_access_token_with_rbac(
            uuid::Uuid::nil(),
            &client_id,
            Some(&client.name),
            None,
            None,
            None,
            machine.then_some(client_id.as_str()),
        )
        .map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                Some("Failed to create token"),
            )
        })?;

    // Store token info for introspection
    let access_token_hash = JwtService::hash_refresh_token(&access_token);
    let access_token_info = TokenInfo {
        token_hash: access_token_hash,
        token_type: TokenType::Access,
        client_id: client_id.clone(),
        user_id: uuid::Uuid::nil(),
        scopes: scopes_list.clone(),
        created_at: now,
        expires_at: now + Duration::seconds(state.config.jwt.access_token_ttl_secs as i64),
        revoked: false,
    };
    let stored = state.storage.tokens().create(&access_token_info).await;
    if machine {
        // The record is what carries the scopes; a token without it would be useless, and
        // handing it out would hide the failure from the caller.
        if let Err(e) = stored {
            tracing::error!(client_id = %client_id, error = %e, "Failed to record machine token");
            return Err(token_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "server_error",
                Some("Temporarily unavailable"),
            ));
        }
    }

    tracing::info!(client_id = %client_id, "Token issued via client_credentials");

    Ok(Json(TokenResponse {
        access_token,
        token_type: "Bearer".to_string(),
        expires_in: state.config.jwt.access_token_ttl_secs,
        refresh_token: None, // No refresh tokens for client_credentials
        id_token: None,      // No ID token — no user
        scope: Some(scopes_list.join(" ")),
        refresh_inactivity_expires_in: None,
        refresh_absolute_expires_at: None,
        session_id: None,
        refresh_family_id: None,
    }))
}

async fn handle_refresh_token(
    state: &AppState,
    headers: &HeaderMap,
    req: &TokenRequest,
) -> Result<Json<TokenResponse>, (StatusCode, Json<TokenErrorResponse>)> {
    let refresh_token = req.refresh_token.as_ref().ok_or_else(|| {
        token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("refresh_token is required"),
        )
    })?;

    let (client_id, client_secret) = extract_client_credentials(headers, req)?;

    // Validate client secret for confidential clients
    let client = state
        .storage
        .clients()
        .get(&client_id)
        .await
        .map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                Some("Internal error"),
            )
        })?
        .ok_or_else(|| {
            token_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                Some("Unknown client"),
            )
        })?;

    if let Some(ref secret_hash) = client.secret_hash {
        let provided_secret = client_secret.ok_or_else(|| {
            token_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                Some("client_secret required"),
            )
        })?;

        let provided_hash = JwtService::hash_refresh_token(&provided_secret);
        if provided_hash
            .as_bytes()
            .ct_eq(secret_hash.as_bytes())
            .unwrap_u8()
            != 1
        {
            return Err(token_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                Some("Invalid client credentials"),
            ));
        }
    }

    let refresh_token_hash = JwtService::hash_refresh_token(refresh_token);

    // Find session by refresh token hash (direct lookup, matches refresh.rs pattern)
    let mut session = state
        .storage
        .sessions()
        .get_by_refresh_hash(&refresh_token_hash)
        .await
        .map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                Some("Internal error"),
            )
        })?
        .ok_or_else(|| {
            token_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                Some("Invalid refresh token"),
            )
        })?;

    // Replay detection: if session is revoked, the family was compromised
    if session.is_revoked {
        tracing::warn!(
            session_id = %session.id,
            user_id = %session.user_id,
            family_id = ?session.family_id,
            "Revoked session used in token endpoint — possible replay"
        );
        return Err(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            Some("Refresh token has been revoked"),
        ));
    }

    // Idle and absolute lifetime for the client that created the session (D5).
    let lifetime = treato_common::SessionLifetime::for_client(session.client_id.as_deref());
    let refreshed_at = Utc::now();
    let Some(new_expires_at) = session.refreshed_expiry(refreshed_at, lifetime) else {
        let _ = state.storage.sessions().delete(session.id).await;
        return Err(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            Some("Refresh token expired"),
        ));
    };
    let absolute_deadline = session.absolute_deadline(lifetime);

    // Validate client_id matches the token info (if we have token info)
    if let Ok(Some(token_info)) = state.storage.tokens().get(&refresh_token_hash).await {
        if token_info.client_id != client_id {
            return Err(token_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                Some("client_id mismatch"),
            ));
        }
    }

    // Get user
    let user = state
        .storage
        .users()
        .get(session.user_id)
        .await
        .map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                Some("Internal error"),
            )
        })?
        .ok_or_else(|| {
            token_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                Some("User not found"),
            )
        })?;
    // A suspended or deleted account gets no new access token (same refusal as the
    // auth middleware); the suspension itself revokes the sessions.
    let user = super::ensure_user_active(user)
        .map_err(|e| token_error(e.status(), super::ACCOUNT_SUSPENDED, None))?;

    // Generate new access token with full claims
    let phone_ref = user.phone.as_deref();

    // Resolve RBAC claims — preserve org context from session (Gap 7)
    let session_org_id = session.org_id;
    let session_org_type = session.org_type.as_deref();
    let binding = SessionBinding::of_session(&session);
    let treato_claims = resolve_rbac_claims(
        state,
        user.id,
        &binding,
        session_org_id,
        session_org_type,
        &client_id,
    )
    .await;

    // The refreshed token keeps how the session was signed in.
    let access_token = state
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
            Some(&client_id),
            session.id,
            session.assurance.acr.as_deref(),
            &session.assurance.amr,
            session.assurance.auth_time_secs(),
        )
        .map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                Some("Failed to create token"),
            )
        })?;

    // Store new access token info — get scopes from token store if available
    let now = Utc::now();
    let token_scopes = state
        .storage
        .tokens()
        .get(&refresh_token_hash)
        .await
        .ok()
        .flatten()
        .map(|ti| ti.scopes)
        .unwrap_or_else(|| {
            vec![
                "openid".to_string(),
                "profile".to_string(),
                "email".to_string(),
                "offline_access".to_string(),
            ]
        });

    let access_token_hash = JwtService::hash_refresh_token(&access_token);
    let access_token_info = TokenInfo {
        token_hash: access_token_hash,
        token_type: TokenType::Access,
        client_id: client_id.clone(),
        user_id: user.id,
        scopes: token_scopes.clone(),
        created_at: now,
        expires_at: now + Duration::seconds(state.config.jwt.access_token_ttl_secs as i64),
        revoked: false,
    };
    let _ = state.storage.tokens().create(&access_token_info).await;

    // Generate new ID token if openid scope (never for a client on Treato Health's shape).
    let health_shape = refreshes_with_health_shape(&client_id);
    let id_token = if !health_shape && token_scopes.contains(&scopes::OPENID.to_string()) {
        let at_hash = treato_auth_core::keys::compute_at_hash(&access_token);

        let claims = IdTokenClaims {
            iss: state.config.jwt.issuer.clone(),
            sub: user.id.to_string(),
            aud: client_id.clone(),
            exp: (now + Duration::seconds(state.config.jwt.access_token_ttl_secs as i64))
                .timestamp(),
            iat: now.timestamp(),
            auth_time: session.assurance.auth_time_secs(),
            amr: session.assurance.amr.clone(),
            acr: session.assurance.acr.clone(),
            nonce: None,
            at_hash: Some(at_hash),
            name: if token_scopes.contains(&scopes::PROFILE.to_string()) {
                user.name.clone()
            } else {
                None
            },
            picture: if token_scopes.contains(&scopes::PROFILE.to_string()) {
                user.avatar_url.clone()
            } else {
                None
            },
            email: if token_scopes.contains(&scopes::EMAIL.to_string()) {
                Some(user.email.clone())
            } else {
                None
            },
            email_verified: if token_scopes.contains(&scopes::EMAIL.to_string()) {
                Some(user.email_verified)
            } else {
                None
            },
        };

        state.key_ring.sign_claims(&claims).ok()
    } else {
        None
    };

    // ── Refresh token handling: rotate for third-party, extend for first-party ──
    // First-party clients (mobile + BFF web apps) use non-rotating refresh tokens.
    // BFF apps store tokens in encrypted httpOnly cookies server-side — rotation adds
    // no security benefit but causes random logouts due to race conditions and lost cookies.
    // Only third-party public clients need rotation (tokens exposed to user's device).
    let is_first_party = is_first_party_client_id(&client_id);

    let (response_refresh_token, response_scope) = if is_first_party {
        // ── NON-ROTATING (mobile) ──
        // Keep the same refresh token hash, just extend the session
        session.last_used = now;
        session.expires_at = new_expires_at;
        let _ = state.storage.sessions().update(&session).await;

        tracing::info!(
            user_id = %user.id,
            client_id = %client_id,
            "Tokens refreshed (first party — no rotation, session extended)"
        );

        // Don't send a new refresh_token — client keeps the existing one
        (None, Some(token_scopes.join(" ")))
    } else {
        // ── ROTATING (web BFF) ──
        let new_refresh_token = state.jwt_service.create_refresh_token();
        let new_refresh_hash = JwtService::hash_refresh_token(&new_refresh_token);

        session.refresh_token_hash = new_refresh_hash.clone();
        session.rotated_at = Some(now);
        session.last_used = now;
        session.rotation_count += 1;
        session.expires_at = new_expires_at;
        let _ = state.storage.sessions().update(&session).await;

        // Store new refresh token info
        let new_refresh_info = TokenInfo {
            token_hash: new_refresh_hash,
            token_type: TokenType::Refresh,
            client_id: client_id.clone(),
            user_id: user.id,
            scopes: token_scopes.clone(),
            created_at: now,
            expires_at: new_expires_at,
            revoked: false,
        };
        let _ = state.storage.tokens().create(&new_refresh_info).await;

        // Revoke old refresh token info
        if let Ok(Some(mut old_info)) = state.storage.tokens().get(&refresh_token_hash).await {
            old_info.revoked = true;
            let _ = state.storage.tokens().create(&old_info).await;
        }

        tracing::info!(
            user_id = %user.id,
            client_id = %client_id,
            "Tokens refreshed (web — refresh token rotated)"
        );

        (Some(new_refresh_token), Some(token_scopes.join(" ")))
    };

    // Audit: record token refresh
    let audit = treato_common::AuditLog::new(user.id, treato_common::AuditAction::TokenIssued)
        .with_details(&format!(
            "grant: refresh_token, client_id: {}, rotated: {}",
            client_id, !is_first_party
        ));
    let _ = state.storage.audit().record_audit(&audit).await;

    Ok(Json(TokenResponse {
        access_token,
        token_type: "Bearer".to_string(),
        expires_in: state.config.jwt.access_token_ttl_secs,
        refresh_token: response_refresh_token,
        id_token,
        scope: response_scope,
        refresh_inactivity_expires_in: Some(
            (new_expires_at - refreshed_at).num_seconds().max(0) as u64
        ),
        refresh_absolute_expires_at: Some(absolute_deadline),
        session_id: Some(session.id.to_string()),
        // Sign-in gives every native session a family; a legacy session without one is its
        // own family.
        refresh_family_id: health_shape
            .then(|| session.family_id.unwrap_or(session.id).to_string()),
    }))
}

async fn handle_health_token(
    state: &AppState,
    headers: &HeaderMap,
    req: &TokenRequest,
) -> Result<Json<TokenResponse>, (StatusCode, Json<TokenErrorResponse>)> {
    let attempt_id = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .filter(|value| valid_idempotency_key(value))
        .ok_or_else(|| {
            token_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Some("Idempotency-Key is required"),
            )
        })?;

    let response = match req.grant_type.as_str() {
        "authorization_code" => exchange_health_code(state, req, attempt_id).await?,
        "refresh_token" => rotate_health_refresh(state, req, attempt_id).await?,
        _ => unreachable!(),
    };
    Ok(Json(health_token_response(response)))
}

async fn exchange_health_code(
    state: &AppState,
    req: &TokenRequest,
    attempt_id: &str,
) -> Result<HealthTokenResponse, (StatusCode, Json<TokenErrorResponse>)> {
    let code = req.code.as_deref().ok_or_else(|| {
        token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("code is required"),
        )
    })?;
    let redirect_uri = req.redirect_uri.as_deref().ok_or_else(|| {
        token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("redirect_uri is required"),
        )
    })?;
    let verifier = req.code_verifier.as_deref().ok_or_else(|| {
        token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("code_verifier is required"),
        )
    })?;
    if req.client_secret.is_some() {
        return Err(token_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            Some("Public clients must not authenticate with a secret"),
        ));
    }
    if req.client_id.as_deref() != Some(HEALTH_CLIENT_ID) {
        return Err(token_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            None,
        ));
    }

    let auth_code = state
        .storage
        .codes()
        .get(code)
        .await
        .map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "temporarily_unavailable",
                None,
            )
        })?
        .ok_or_else(|| token_error(StatusCode::UNAUTHORIZED, "invalid_grant", None))?;
    if auth_code.client_id != HEALTH_CLIENT_ID
        || auth_code.redirect_uri != redirect_uri
        || auth_code.expires_at <= Utc::now()
        || auth_code.security_transaction_id.is_some()
        || auth_code.code_challenge_method.as_deref() != Some("S256")
        || !verify_pkce(
            verifier,
            auth_code.code_challenge.as_deref().unwrap_or(""),
            "S256",
        )
        .unwrap_or(false)
    {
        return Err(token_error(StatusCode::UNAUTHORIZED, "invalid_grant", None));
    }
    // Treato Health does not take SSO (design §A.8): a code that carries an organization binding
    // is refused whatever minted it. The code is left to expire, as for any other invalid code.
    if auth_code.sso_org_id.is_some() {
        return Err(token_error(
            StatusCode::FORBIDDEN,
            "sso_not_for_health",
            Some("Treato Health does not support single sign-on"),
        ));
    }
    // The code's redirect_uri must be registered for the Health client.
    let health_client = state
        .storage
        .clients()
        .get(HEALTH_CLIENT_ID)
        .await
        .map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "temporarily_unavailable",
                None,
            )
        })?
        .ok_or_else(|| token_error(StatusCode::UNAUTHORIZED, "invalid_client", None))?;
    if !health_client.is_redirect_uri_valid(&auth_code.redirect_uri) {
        return Err(token_error(StatusCode::UNAUTHORIZED, "invalid_grant", None));
    }
    let user = state
        .storage
        .users()
        .get(auth_code.user_id)
        .await
        .map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "temporarily_unavailable",
                None,
            )
        })?
        .ok_or_else(|| token_error(StatusCode::UNAUTHORIZED, "invalid_grant", None))?;

    let now = Utc::now();
    let absolute_expires_at = now + Duration::seconds(HEALTH_REFRESH_ABSOLUTE_SECS);
    let inactivity_expires_at = now + Duration::seconds(HEALTH_REFRESH_INACTIVITY_SECS);
    let family_id = uuid::Uuid::new_v4();
    let method = auth_code
        .authentication_method
        .clone()
        .unwrap_or_else(|| "password".into());
    let assurance = auth_code
        .assurance_level
        .clone()
        .unwrap_or_else(|| "baseline".into());
    let strong_until = (assurance == "strong").then_some(now + Duration::minutes(5));
    let methods = vec![method];
    let refresh = state.jwt_service.create_refresh_token();
    let refresh_hash = JwtService::hash_refresh_token(&refresh);
    let session = Session::new(user.id, refresh_hash.clone(), inactivity_expires_at)
        .with_family(family_id)
        .with_app_source(Some("health".into()), Some(HEALTH_CLIENT_ID.into()));
    let session_id = session.id;
    let access = state
        .jwt_service
        .create_health_access_token(user.id, session_id, &assurance, &methods, now)
        .map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "temporarily_unavailable",
                None,
            )
        })?;
    let metadata = HealthSessionMetadata {
        session_id,
        family_id,
        assurance_level: assurance,
        authentication_methods: methods,
        authenticated_at: now,
        strong_until,
        absolute_expires_at,
    };
    let token_scopes = vec!["health.session".to_string()];
    let access_info = TokenInfo {
        token_hash: JwtService::hash_refresh_token(&access),
        token_type: TokenType::Access,
        client_id: HEALTH_CLIENT_ID.into(),
        user_id: user.id,
        scopes: token_scopes.clone(),
        created_at: now,
        expires_at: now + Duration::seconds(HEALTH_ACCESS_TTL_SECS as i64),
        revoked: false,
    };
    let refresh_info = TokenInfo {
        token_hash: refresh_hash.clone(),
        token_type: TokenType::Refresh,
        client_id: HEALTH_CLIENT_ID.into(),
        user_id: user.id,
        scopes: token_scopes.clone(),
        created_at: now,
        expires_at: absolute_expires_at,
        revoked: false,
    };
    let refresh_record = HealthRefreshToken {
        token_hash: refresh_hash,
        session_id,
        family_id,
        client_id: HEALTH_CLIENT_ID.into(),
        user_id: user.id,
        scopes: token_scopes,
        issued_at: now,
        inactivity_expires_at,
        absolute_expires_at,
        spent_at: None,
        refresh_attempt_id: None,
        successor_response: None,
        recovery_expires_at: None,
    };
    let response = HealthTokenResponse {
        token_type: "Bearer".into(),
        access_token: access,
        expires_in: HEALTH_ACCESS_TTL_SECS,
        refresh_token: refresh,
        refresh_inactivity_expires_in: HEALTH_REFRESH_INACTIVITY_SECS as u64,
        refresh_absolute_expires_at: absolute_expires_at,
        scope: "health.session".into(),
        session_id: session_id.to_string(),
        refresh_family_id: family_id.to_string(),
    };
    let request_hash = JwtService::hash_refresh_token(&format!(
        "{}\0{}\0{}\0{}",
        HEALTH_CLIENT_ID, code, redirect_uri, verifier,
    ));
    match state
        .storage
        .health()
        .complete_code_exchange(
            code,
            attempt_id,
            &request_hash,
            &session,
            &metadata,
            &access_info,
            &refresh_info,
            &refresh_record,
            &response,
        )
        .await
        .map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "temporarily_unavailable",
                None,
            )
        })? {
        treato_storage::CodeExchangeOutcome::Issued => Ok(response),
        treato_storage::CodeExchangeOutcome::Recovered(response) => Ok(response),
        treato_storage::CodeExchangeOutcome::Invalid => {
            Err(token_error(StatusCode::UNAUTHORIZED, "invalid_grant", None))
        }
    }
}

async fn rotate_health_refresh(
    state: &AppState,
    req: &TokenRequest,
    attempt_id: &str,
) -> Result<HealthTokenResponse, (StatusCode, Json<TokenErrorResponse>)> {
    if req.client_secret.is_some() {
        return Err(token_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            None,
        ));
    }
    let raw = req.refresh_token.as_deref().ok_or_else(|| {
        token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("refresh_token is required"),
        )
    })?;
    let predecessor_hash = JwtService::hash_refresh_token(raw);
    let predecessor = state
        .storage
        .health()
        .get_health_refresh(&predecessor_hash)
        .await
        .map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "temporarily_unavailable",
                None,
            )
        })?
        .ok_or_else(|| token_error(StatusCode::UNAUTHORIZED, "invalid_grant", None))?;
    if predecessor.client_id != HEALTH_CLIENT_ID {
        return Err(token_error(StatusCode::UNAUTHORIZED, "invalid_grant", None));
    }
    let metadata = state
        .storage
        .health()
        .health_session_metadata(predecessor.session_id)
        .await
        .map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "temporarily_unavailable",
                None,
            )
        })?
        .ok_or_else(|| token_error(StatusCode::UNAUTHORIZED, "invalid_grant", None))?;
    let user = state
        .storage
        .users()
        .get(predecessor.user_id)
        .await
        .map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "temporarily_unavailable",
                None,
            )
        })?
        .ok_or_else(|| token_error(StatusCode::UNAUTHORIZED, "invalid_grant", None))?;
    // A suspended or deleted account cannot rotate a Health refresh token.
    let user = super::ensure_user_active(user)
        .map_err(|e| token_error(e.status(), super::ACCOUNT_SUSPENDED, None))?;
    let now = Utc::now();
    let inactivity_expires_at = std::cmp::min(
        now + Duration::seconds(HEALTH_REFRESH_INACTIVITY_SECS),
        predecessor.absolute_expires_at,
    );
    let access = state
        .jwt_service
        .create_health_access_token(
            user.id,
            predecessor.session_id,
            &metadata.assurance_level,
            &metadata.authentication_methods,
            metadata.authenticated_at,
        )
        .map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "temporarily_unavailable",
                None,
            )
        })?;
    let refresh = state.jwt_service.create_refresh_token();
    let successor_hash = JwtService::hash_refresh_token(&refresh);
    let successor = HealthRefreshToken {
        token_hash: successor_hash.clone(),
        session_id: predecessor.session_id,
        family_id: predecessor.family_id,
        client_id: HEALTH_CLIENT_ID.into(),
        user_id: user.id,
        scopes: predecessor.scopes.clone(),
        issued_at: now,
        inactivity_expires_at,
        absolute_expires_at: predecessor.absolute_expires_at,
        spent_at: None,
        refresh_attempt_id: None,
        successor_response: None,
        recovery_expires_at: None,
    };
    let access_info = TokenInfo {
        token_hash: JwtService::hash_refresh_token(&access),
        token_type: TokenType::Access,
        client_id: HEALTH_CLIENT_ID.into(),
        user_id: user.id,
        scopes: predecessor.scopes.clone(),
        created_at: now,
        expires_at: now + Duration::seconds(HEALTH_ACCESS_TTL_SECS as i64),
        revoked: false,
    };
    let refresh_info = TokenInfo {
        token_hash: successor_hash,
        token_type: TokenType::Refresh,
        client_id: HEALTH_CLIENT_ID.into(),
        user_id: user.id,
        scopes: predecessor.scopes,
        created_at: now,
        expires_at: predecessor.absolute_expires_at,
        revoked: false,
    };
    let response = HealthTokenResponse {
        token_type: "Bearer".into(),
        access_token: access,
        expires_in: HEALTH_ACCESS_TTL_SECS,
        refresh_token: refresh,
        refresh_inactivity_expires_in: (inactivity_expires_at - now).num_seconds().max(0) as u64,
        refresh_absolute_expires_at: predecessor.absolute_expires_at,
        scope: "health.session".into(),
        session_id: predecessor.session_id.to_string(),
        refresh_family_id: predecessor.family_id.to_string(),
    };
    match state
        .storage
        .health()
        .rotate_refresh(
            &predecessor_hash,
            attempt_id,
            &successor,
            &access_info,
            &refresh_info,
            &response,
        )
        .await
        .map_err(|_| {
            token_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "temporarily_unavailable",
                None,
            )
        })? {
        treato_storage::RefreshOutcome::Rotated => Ok(response),
        treato_storage::RefreshOutcome::Recovered(response) => Ok(response),
        treato_storage::RefreshOutcome::Invalid | treato_storage::RefreshOutcome::ReuseDetected => {
            Err(token_error(StatusCode::UNAUTHORIZED, "invalid_grant", None))
        }
    }
}

fn health_token_response(value: HealthTokenResponse) -> TokenResponse {
    TokenResponse {
        access_token: value.access_token,
        token_type: value.token_type,
        expires_in: value.expires_in,
        refresh_token: Some(value.refresh_token),
        id_token: None,
        scope: Some(value.scope),
        refresh_inactivity_expires_in: Some(value.refresh_inactivity_expires_in),
        refresh_absolute_expires_at: Some(value.refresh_absolute_expires_at),
        session_id: Some(value.session_id),
        refresh_family_id: Some(value.refresh_family_id),
    }
}

fn extract_client_credentials(
    headers: &HeaderMap,
    req: &TokenRequest,
) -> Result<(String, Option<String>), (StatusCode, Json<TokenErrorResponse>)> {
    // Try Basic auth header first
    if let Some(auth) = headers.get(AUTHORIZATION) {
        if let Ok(auth_str) = auth.to_str() {
            if let Some(encoded) = auth_str.strip_prefix("Basic ") {
                if let Ok(decoded) = base64_decode(encoded) {
                    if let Ok(decoded_str) = String::from_utf8(decoded) {
                        if let Some((id, secret)) = decoded_str.split_once(':') {
                            return Ok((id.to_string(), Some(secret.to_string())));
                        }
                    }
                }
            }
        }
    }

    // Fall back to request body
    let client_id = req.client_id.clone().ok_or_else(|| {
        token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("client_id is required"),
        )
    })?;

    Ok((client_id, req.client_secret.clone()))
}

pub(super) fn token_error(
    status: StatusCode,
    error: &str,
    description: Option<&str>,
) -> (StatusCode, Json<TokenErrorResponse>) {
    (
        status,
        Json(TokenErrorResponse {
            error: error.to_string(),
            error_description: description.map(String::from),
        }),
    )
}

/// Resolve RBAC claims for a user: global roles, tenants and, with an org context, its
/// permissions, plus the client's JWT template claims. One implementation for every login path:
/// `super::claims`.
async fn resolve_rbac_claims(
    state: &AppState,
    user_id: uuid::Uuid,
    binding: &SessionBinding,
    org_id: Option<uuid::Uuid>,
    org_type_hint: Option<&str>,
    client_id: &str,
) -> Option<TreatoClaims> {
    super::claims::build_treato_claims_for_session(
        state,
        &super::claims::ClaimsRequest::new(user_id, binding)
            .org(org_id, org_type_hint)
            .client(Some(client_id)),
    )
    .await
}

/// Standard base64, padded or not (the shared lenient decoder).
fn base64_decode(input: &str) -> Result<Vec<u8>, ()> {
    treato_common::b64::decode_standard_lenient(input).map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::{
        app_source_for_client_id, extract_client_credentials, is_first_party_client_id,
        refreshes_with_health_shape, uses_health_token_path, TokenRequest,
    };
    use axum::http::{header::AUTHORIZATION, HeaderMap, HeaderValue};

    #[test]
    fn only_liken_refreshes_with_treato_health_shape() {
        assert!(refreshes_with_health_shape("liken"));
        for other in [
            "treato-health",
            "treato-mobile",
            "treato-clinic-mobile",
            "treato-website",
            "treato-clinic",
            "Liken",
            "",
        ] {
            assert!(!refreshes_with_health_shape(other), "{other}");
        }
    }

    #[test]
    fn liken_keeps_its_app_source_and_is_not_a_first_party_bff_client() {
        assert_eq!(app_source_for_client_id("liken"), Some("liken"));
        assert_eq!(app_source_for_client_id("treato-health"), Some("health"));
        assert_eq!(app_source_for_client_id("unknown"), None);
        assert!(!is_first_party_client_id("liken"));
    }

    fn empty_request() -> TokenRequest {
        serde_json::from_value(serde_json::json!({"grant_type": "client_credentials"}))
            .expect("a request with only a grant type")
    }

    /// Characterization (‡, Wave 4 K1): the Basic-auth decoder accepts padded and unpadded
    /// base64, as the hand-written one did. Ids of every length mod 3 cover all three padding
    /// shapes.
    #[test]
    fn basic_auth_unpadded_still_accepted() {
        use base64::Engine;
        for id in [
            "a",
            "ab",
            "abc",
            "abcd",
            "treato-backend",
            "m2m_0123456789abcdef",
        ] {
            let raw = format!("{id}:s3cret/with+chars=");
            for engine in [
                base64::engine::general_purpose::STANDARD,
                base64::engine::general_purpose::STANDARD_NO_PAD,
            ] {
                let mut headers = HeaderMap::new();
                headers.insert(
                    AUTHORIZATION,
                    HeaderValue::from_str(&format!("Basic {}", engine.encode(&raw))).unwrap(),
                );
                let (got_id, got_secret) =
                    extract_client_credentials(&headers, &empty_request()).expect("credentials");
                assert_eq!(got_id, id);
                assert_eq!(got_secret.as_deref(), Some("s3cret/with+chars="));
            }
        }
        // Not base64 at all: ignored, so the (missing) body client id is what fails.
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Basic !!!not-base64!!!"),
        );
        assert!(extract_client_credentials(&headers, &empty_request()).is_err());
    }

    #[test]
    fn treato_health_uses_first_party_token_refresh_policy() {
        assert_eq!(app_source_for_client_id("treato-health"), Some("health"));
        assert!(!is_first_party_client_id("treato-health"));
        assert!(uses_health_token_path(
            "refresh_token",
            Some("treato-health"),
            false,
        ));
        assert!(!uses_health_token_path(
            "refresh_token",
            Some("treato-mobile"),
            false,
        ));
    }
}
