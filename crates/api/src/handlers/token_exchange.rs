#![allow(dead_code)]
//! Token Exchange (RFC 8693)
//! Allows exchanging one token for another — used for service-to-service
//! delegation, impersonation, and cross-domain identity propagation.

use axum::{
    http::{HeaderMap, StatusCode},
    Json,
};
use chrono::{Duration, Utc};
use lullaby_common::{TokenInfo, TokenType};
use lullaby_core::JwtService;
use serde::{Deserialize, Serialize};

use crate::sso_binding::SessionBinding;
use crate::AppState;

const GRANT_TYPE_TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const TOKEN_TYPE_ACCESS: &str = "urn:ietf:params:oauth:token-type:access_token";
const TOKEN_TYPE_REFRESH: &str = "urn:ietf:params:oauth:token-type:refresh_token";
const TOKEN_TYPE_ID: &str = "urn:ietf:params:oauth:token-type:id_token";
const TOKEN_TYPE_JWT: &str = "urn:ietf:params:oauth:token-type:jwt";

#[derive(Debug, Deserialize)]
pub struct TokenExchangeRequest {
    pub grant_type: String,
    pub subject_token: String,
    pub subject_token_type: String,
    #[serde(default)]
    pub actor_token: Option<String>,
    #[serde(default)]
    pub actor_token_type: Option<String>,
    #[serde(default)]
    pub resource: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub requested_token_type: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct TokenExchangeResponse {
    pub access_token: String,
    pub issued_token_type: String,
    pub token_type: String,
    pub expires_in: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ExchangeError {
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
}

/// Handle token exchange grant type — called from the /token endpoint
pub async fn handle_token_exchange(
    state: &AppState,
    _headers: &HeaderMap,
    req: &TokenExchangeRequest,
) -> Result<Json<TokenExchangeResponse>, (StatusCode, Json<ExchangeError>)> {
    // Validate grant type
    if req.grant_type != GRANT_TYPE_TOKEN_EXCHANGE {
        return Err(exchange_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            Some("Expected token-exchange grant type"),
        ));
    }

    // Authenticate the requesting client
    let client_id = req.client_id.as_ref().ok_or_else(|| {
        exchange_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("client_id required"),
        )
    })?;

    let client = state
        .storage
        .clients()
        .get(client_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Token exchange: failed to load client");
            exchange_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None)
        })?
        .ok_or_else(|| {
            exchange_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                Some("Unknown client"),
            )
        })?;

    // Validate client secret for confidential clients
    if let Some(ref secret_hash) = client.secret_hash {
        let provided = req.client_secret.as_ref().ok_or_else(|| {
            exchange_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                Some("client_secret required"),
            )
        })?;
        let hash = JwtService::hash_refresh_token(provided);
        if hash != *secret_hash {
            return Err(exchange_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                Some("Invalid credentials"),
            ));
        }
    }

    // Validate subject_token_type
    match req.subject_token_type.as_str() {
        TOKEN_TYPE_ACCESS | TOKEN_TYPE_JWT => {}
        _ => {
            return Err(exchange_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Some("subject_token_type must be access_token or jwt"),
            ))
        }
    }

    // Resolve the subject token — find the user it belongs to
    let subject_hash = JwtService::hash_refresh_token(&req.subject_token);
    let subject_info = state
        .storage
        .tokens()
        .get(&subject_hash)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Token exchange: failed to load subject token");
            exchange_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None)
        })?;

    // If not found in token store, try to decode as JWT
    let (user_id, subject_claims) = if let Some(ref info) = subject_info {
        if !info.is_active() {
            return Err(exchange_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                Some("Subject token is expired or revoked"),
            ));
        }
        // The store record names the user (and was found active just above); the token's own
        // claims name its session.
        (
            info.user_id,
            state.verify_bearer_signature(&req.subject_token).await.ok(),
        )
    } else {
        // Try decoding as a JWT access token. It has no record (read just above), so it was
        // never revoked: the signature and claims are the whole check.
        let claims = state
            .verify_bearer_signature(&req.subject_token)
            .await
            .map_err(|e| {
                tracing::warn!(error = %e, "Token exchange: subject token rejected");
                exchange_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    Some("Invalid subject token"),
                )
            })?;
        // An impersonation token is read-only for the administrator holding it; exchanging it
        // would mint an ordinary token for the target user.
        if super::impersonate::is_impersonation(&claims) {
            return Err(exchange_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                Some("Impersonation tokens cannot be exchanged"),
            ));
        }
        let user_id = claims.sub.parse::<uuid::Uuid>().map_err(|_| {
            exchange_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                Some("Invalid subject in token"),
            )
        })?;
        (user_id, Some(claims))
    };

    // Get the user. A nil subject (a machine token), an unknown or deleted account and a
    // suspended account are all refused; the lookup is the shared `require_active_user`.
    let user = super::require_active_user(state, user_id)
        .await
        .map_err(|e| match e.status() {
            StatusCode::FORBIDDEN => {
                exchange_error(StatusCode::FORBIDDEN, super::ACCOUNT_SUSPENDED, None)
            }
            StatusCode::UNAUTHORIZED => exchange_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                Some("User not found"),
            ),
            _ => exchange_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None),
        })?;

    // The subject token must belong to a live session that is not SSO-bound: an exchanged token
    // has no session of its own, so a bound one would shed its binding.
    let subject_session = subject_session_id(state, subject_claims.as_ref(), user.id).await?;

    // Determine requested scopes
    let scopes: Vec<String> = req
        .scope
        .as_ref()
        .map(|s| s.split_whitespace().map(String::from).collect())
        .unwrap_or_else(|| {
            subject_info
                .as_ref()
                .map(|i| i.scopes.clone())
                .unwrap_or_else(|| vec!["openid".to_string(), "profile".to_string()])
        });

    // Validate scopes against client
    if !client.are_scopes_valid(&scopes) {
        return Err(exchange_error(
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            Some("Requested scopes exceed client allowance"),
        ));
    }

    let requested_type = req
        .requested_token_type
        .as_deref()
        .unwrap_or(TOKEN_TYPE_ACCESS);

    // Issue new token with full claims
    let phone_ref = user.phone.as_deref();

    // Resolve RBAC claims
    let lullaby_claims = super::claims::build_lullaby_claims_for_session(
        state,
        &crate::handlers::claims::ClaimsRequest::new(
            user.id,
            &SessionBinding::unbound(subject_session),
        )
        .client(Some(client_id)),
    )
    .await;

    let now = Utc::now();
    let access_token = state
        .jwt_service
        .create_access_token_with_rbac(
            user.id,
            user.token_email(),
            user.name.as_deref(),
            phone_ref,
            Some(user.phone_verified),
            lullaby_claims,
            Some(client_id),
        )
        .map_err(|e| {
            tracing::error!(error = %e, "Token exchange: access token creation failed");
            exchange_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                Some("Token creation failed"),
            )
        })?;

    // Store token info
    let token_hash = JwtService::hash_refresh_token(&access_token);
    let token_info = TokenInfo {
        token_hash,
        token_type: TokenType::Access,
        client_id: client_id.clone(),
        user_id: user.id,
        scopes: scopes.clone(),
        created_at: now,
        expires_at: now + Duration::seconds(state.config.jwt.access_token_ttl_secs as i64),
        revoked: false,
    };
    let _ = state.storage.tokens().create(&token_info).await;

    tracing::info!(
        user_id = %user.id,
        client_id = %client_id,
        "Token exchanged (RFC 8693)"
    );

    Ok(Json(TokenExchangeResponse {
        access_token,
        issued_token_type: requested_type.to_string(),
        token_type: "Bearer".to_string(),
        expires_in: state.config.jwt.access_token_ttl_secs,
        scope: Some(scopes.join(" ")),
        refresh_token: None,
    }))
}

/// The id of the live, unbound session the subject token belongs to. `403 sso_session_org_bound`
/// for a token with no `sid` and for one whose session is bound; `400 invalid_grant` for a
/// session that is missing, foreign, revoked or expired.
async fn subject_session_id(
    state: &AppState,
    claims: Option<&lullaby_core::Claims>,
    user_id: uuid::Uuid,
) -> Result<uuid::Uuid, (StatusCode, Json<ExchangeError>)> {
    let bound = || {
        exchange_error(
            StatusCode::FORBIDDEN,
            crate::sso_binding::SSO_SESSION_ORG_BOUND,
            Some("The subject token has no session, or its session is signed in through an organization"),
        )
    };
    let session_id = claims
        .and_then(|c| c.sid.as_deref())
        .and_then(|sid| uuid::Uuid::parse_str(sid).ok())
        .ok_or_else(bound)?;
    let session = state
        .storage
        .sessions()
        .get(session_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Token exchange: failed to load the subject session");
            exchange_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None)
        })?
        .filter(|s| s.user_id == user_id && !s.is_revoked && !s.is_expired())
        .ok_or_else(|| {
            exchange_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                Some("Subject token session is not active"),
            )
        })?;
    if session.sso_org_id.is_some() {
        return Err(bound());
    }
    Ok(session.id)
}

fn exchange_error(
    status: StatusCode,
    error: &str,
    desc: Option<&str>,
) -> (StatusCode, Json<ExchangeError>) {
    (
        status,
        Json(ExchangeError {
            error: error.to_string(),
            error_description: desc.map(String::from),
        }),
    )
}

#[cfg(test)]
pub(crate) mod tests {
    //! Token exchange refuses a suspended subject, a deleted one and a machine token. Every
    //! test needs a user or a machine client, so each returns at once when
    //! `LULLABY_TEST_DATABASE_URL` is unset.

    use axum::{
        body::Body,
        http::{header, Method, Request, StatusCode},
        Router,
    };
    use lullaby_common::{OAuthClient, UserRole, UserStatus};
    use uuid::Uuid;

    use crate::handlers::subject_tests::machine_token;
    use crate::middleware::suspension_tests::{make_user, unbound_token};
    use crate::test_support::{app_for, send, test_database_url, test_state, TestResponse};
    use crate::AppState;

    pub(crate) async fn public_client(state: &AppState) -> String {
        let id = format!("test-exchange-{}", Uuid::new_v4());
        let client = OAuthClient::new(
            id.clone(),
            "Exchange test".to_string(),
            Vec::new(),
            vec!["openid".to_string(), "profile".to_string()],
        );
        state.storage.clients().upsert(&client).await.unwrap();
        id
    }

    pub(crate) async fn exchange(
        app: &Router,
        client_id: &str,
        subject_token: &str,
    ) -> TestResponse {
        let body = format!(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange\
             &subject_token={subject_token}\
             &subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token\
             &client_id={client_id}"
        );
        let req = Request::builder()
            .method(Method::POST)
            .uri("/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .expect("valid request");
        send(app, req).await
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn exchange_refuses_a_suspended_subject_a_deleted_one_and_a_machine_token() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let client_id = public_client(&state).await;

        // Control: an active subject is exchanged as before.
        let active = make_user(&state, UserStatus::Active, UserRole::User).await;
        let (token, _) = crate::middleware::suspension_tests::session_token(&state, &active).await;
        let res = exchange(&app, &client_id, &token).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());

        let suspended = make_user(&state, UserStatus::Suspended, UserRole::User).await;
        let res = exchange(&app, &client_id, &unbound_token(&state, &suspended)).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
        assert_eq!(res.json()["error"], "account_suspended");

        let deleted = make_user(&state, UserStatus::Deleted, UserRole::User).await;
        let res = exchange(&app, &client_id, &unbound_token(&state, &deleted)).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
        assert_eq!(res.json()["error"], "invalid_grant");

        // A machine token is found in the token store with the nil user.
        let machine = machine_token(&state, &app).await;
        let res = exchange(&app, &client_id, &machine).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
        assert_eq!(res.json()["error"], "invalid_grant");
    }
}

#[cfg(test)]
mod impersonation_tests {
    //! An impersonation token is not exchanged for an ordinary token of its target. DB-backed:
    //! returns at once when `LULLABY_TEST_DATABASE_URL` is unset.

    use axum::http::StatusCode;
    use lullaby_common::{UserRole, UserStatus};

    use super::tests::{exchange, public_client};
    use crate::handlers::impersonate::tests::start_impersonation;
    use crate::middleware::suspension_tests::make_user;
    use crate::test_support::{app_for, test_database_url, test_state};

    #[tokio::test(flavor = "multi_thread")]
    async fn an_impersonation_token_is_not_exchanged() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let client_id = public_client(&state).await;
        let admin = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
        let target = make_user(&state, UserStatus::Active, UserRole::User).await;
        let (token, _) = start_impersonation(&state, &app, &admin, &target).await;

        let res = exchange(&app, &client_id, &token).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
        assert_eq!(res.json()["error"], "invalid_grant");
    }
}
