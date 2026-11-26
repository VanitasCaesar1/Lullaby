use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use treato_auth_core::JwtService;

use super::client_auth::{authenticate_confidential_client, ClientAuthError};
use crate::AppState;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[allow(dead_code)]
pub struct IntrospectRequest {
    pub token: String,
    pub token_type_hint: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct IntrospectResponse {
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

fn inactive() -> Json<IntrospectResponse> {
    Json(IntrospectResponse {
        active: false,
        scope: None,
        client_id: None,
        username: None,
        token_type: None,
        exp: None,
        iat: None,
        sub: None,
        aud: None,
        iss: None,
        email: None,
        name: None,
    })
}

/// 401 for any failed client authentication (RFC 6749 §5.2 shape).
fn invalid_client() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Basic realm=\"treato\"")],
        Json(serde_json::json!({ "error": "invalid_client" })),
    )
        .into_response()
}

/// POST /token/introspect - Token introspection endpoint (RFC 7662).
/// The caller must authenticate as a confidential client (RFC 7662 §2.1).
#[utoipa::path(
    post,
    path = "/token/introspect",
    tag = "OAuth",
    operation_id = "introspect",
    request_body(content = IntrospectRequest, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "Success", body = IntrospectResponse),
        (status = 401, response = crate::openapi::EmptyRefusal),
        (status = 500, response = crate::openapi::EmptyRefusal),
        (status = 429, response = crate::openapi::EmptyRefusal)
    )
)]
pub async fn introspect(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::Form(req): axum::Form<IntrospectRequest>,
) -> Result<Json<IntrospectResponse>, Response> {
    match authenticate_confidential_client(
        &state,
        &headers,
        req.client_id.as_deref(),
        req.client_secret.as_deref(),
    )
    .await
    {
        Ok(_) => {}
        Err(ClientAuthError::Storage(e)) => {
            tracing::error!("Failed to load client for introspection: {}", e);
            return Err(StatusCode::INTERNAL_SERVER_ERROR.into_response());
        }
        Err(ClientAuthError::MissingCredentials | ClientAuthError::InvalidClient) => {
            return Err(invalid_client());
        }
    }

    let token_hash = JwtService::hash_refresh_token(&req.token);

    let token_info = match state.storage.tokens().get(&token_hash).await {
        Ok(Some(info)) => info,
        Ok(None) => return Ok(inactive()),
        Err(e) => {
            tracing::error!("Failed to get token: {}", e);
            return Err(StatusCode::INTERNAL_SERVER_ERROR.into_response());
        }
    };

    if !token_info.is_active() {
        return Ok(inactive());
    }

    let user = state
        .storage
        .users()
        .get(token_info.user_id)
        .await
        .ok()
        .flatten();
    let username = user.as_ref().map(|u| u.email.clone());
    let email = user.as_ref().map(|u| u.email.clone());
    let name = user.as_ref().and_then(|u| u.name.clone());

    // An organization machine app's token (`m2m_` client id): the subject, audience and issuer
    // it carries (design D10), not the nil UUID and the plain issuer a machine client has.
    if token_info
        .client_id
        .starts_with(treato_common::oauth::MACHINE_APP_CLIENT_PREFIX)
    {
        // The record alone is not enough: the app must still be enabled and its organization
        // active. Disabling an app also revokes its tokens, but a suspended organization changes
        // no token row, so the app's standing is read here every time.
        match state
            .storage
            .machine_apps()
            .standing(&token_info.client_id)
            .await
        {
            Ok(Some(standing)) if standing.is_in_good_standing() => {}
            Ok(_) => return Ok(inactive()),
            Err(e) => {
                tracing::error!("Failed to read the standing of a machine app: {}", e);
                return Err(StatusCode::INTERNAL_SERVER_ERROR.into_response());
            }
        }
        return Ok(Json(IntrospectResponse {
            active: true,
            scope: Some(token_info.scopes.join(" ")),
            client_id: Some(token_info.client_id.clone()),
            username: None,
            token_type: Some("access_token".to_string()),
            exp: Some(token_info.expires_at.timestamp()),
            iat: Some(token_info.created_at.timestamp()),
            sub: Some(format!("m2m:{}", token_info.client_id)),
            aud: Some(treato_auth_core::jwt::M2M_AUDIENCE.to_string()),
            iss: Some(treato_auth_core::jwt::m2m_issuer(&state.config.jwt.issuer)),
            email: None,
            name: None,
        }));
    }

    let token_type_str = match token_info.token_type {
        treato_common::TokenType::Access => "access_token",
        treato_common::TokenType::Refresh => "refresh_token",
    };

    Ok(Json(IntrospectResponse {
        active: true,
        scope: Some(token_info.scopes.join(" ")),
        client_id: Some(token_info.client_id),
        username,
        token_type: Some(token_type_str.to_string()),
        exp: Some(token_info.expires_at.timestamp()),
        iat: Some(token_info.created_at.timestamp()),
        sub: Some(token_info.user_id.to_string()),
        aud: None,
        iss: Some(state.config.jwt.issuer.clone()),
        email,
        name,
    }))
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{header, Method, Request, StatusCode},
    };
    use base64::Engine;
    use treato_auth_core::JwtService;
    use treato_common::{ClientType, OAuthClient};
    use uuid::Uuid;

    use crate::test_support::{app_for, send, test_database_url, test_state, TestResponse};

    const FORM: &str = "application/x-www-form-urlencoded";

    fn form_request(body: &str, basic: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri("/token/introspect")
            .header(header::CONTENT_TYPE, FORM);
        if let Some(basic) = basic {
            builder = builder.header(header::AUTHORIZATION, format!("Basic {basic}"));
        }
        builder
            .body(Body::from(body.to_string()))
            .expect("valid request")
    }

    fn basic(id: &str, secret: &str) -> String {
        base64::engine::general_purpose::STANDARD.encode(format!("{id}:{secret}"))
    }

    fn assert_invalid_client(resp: &TestResponse) {
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp.headers
                .get(header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok()),
            Some("Basic realm=\"treato\"")
        );
        assert!(resp.content_type().starts_with("application/json"));
        assert_eq!(
            resp.json(),
            serde_json::json!({ "error": "invalid_client" })
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn introspect_without_credentials_is_401_without_database() {
        // Lazy pool, no env var: any storage call would fail, so a 401 here
        // proves the credential check runs first.
        let app = app_for(test_state().await).await;
        let resp = send(&app, form_request("token=abc", None)).await;
        assert_invalid_client(&resp);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn introspect_with_malformed_basic_and_no_body_client_is_401() {
        let app = app_for(test_state().await).await;
        let req = Request::builder()
            .method(Method::POST)
            .uri("/token/introspect")
            .header(header::CONTENT_TYPE, FORM)
            .header(header::AUTHORIZATION, "Basic !!!not-base64!!!")
            .body(Body::from("token=abc"))
            .expect("valid request");
        let resp = send(&app, req).await;
        assert_invalid_client(&resp);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn introspect_client_authentication_rules() {
        let Some(_) = test_database_url() else {
            return;
        };
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let store = state.storage.clients();

        let confidential_id = format!("introspect-test-conf-{}", Uuid::new_v4());
        let public_id = format!("introspect-test-pub-{}", Uuid::new_v4());
        let secret = "s3cret-introspect-test";

        let mut confidential = OAuthClient::new(
            confidential_id.clone(),
            "Introspect test confidential".to_string(),
            Vec::new(),
            Vec::new(),
        );
        confidential.client_type = ClientType::Confidential;
        confidential.secret_hash = Some(JwtService::hash_refresh_token(secret));
        store
            .upsert(&confidential)
            .await
            .expect("upsert confidential client");

        let public = OAuthClient::new(
            public_id.clone(),
            "Introspect test public".to_string(),
            Vec::new(),
            Vec::new(),
        );
        store.upsert(&public).await.expect("upsert public client");

        let token = format!("introspect-test-token-{}", Uuid::new_v4());
        let token_form = format!("token={}", urlencoding::encode(&token));

        // Collect every response before cleanup so the clients are removed
        // even when an assertion below fails.
        let public_resp = send(
            &app,
            form_request(
                &format!(
                    "{token_form}&client_id={}&client_secret=",
                    urlencoding::encode(&public_id)
                ),
                None,
            ),
        )
        .await;
        let public_basic_resp = send(
            &app,
            form_request(&token_form, Some(&basic(&public_id, secret))),
        )
        .await;
        let wrong_secret_resp = send(
            &app,
            form_request(
                &format!(
                    "{token_form}&client_id={}&client_secret=wrong-secret",
                    urlencoding::encode(&confidential_id)
                ),
                None,
            ),
        )
        .await;
        let basic_resp = send(
            &app,
            form_request(&token_form, Some(&basic(&confidential_id, secret))),
        )
        .await;
        let body_resp = send(
            &app,
            form_request(
                &format!(
                    "{token_form}&client_id={}&client_secret={}",
                    urlencoding::encode(&confidential_id),
                    urlencoding::encode(secret)
                ),
                None,
            ),
        )
        .await;

        // Clean up: ClientStore::delete removes the rows by their random ids.
        let cleanup = [store.delete(&confidential_id), store.delete(&public_id)];

        for result in cleanup {
            result.await.expect("delete introspect test client");
        }

        assert_invalid_client(&public_resp);
        assert_invalid_client(&public_basic_resp);
        assert_invalid_client(&wrong_secret_resp);

        assert_eq!(basic_resp.status, StatusCode::OK);
        assert_eq!(basic_resp.json(), serde_json::json!({ "active": false }));

        assert_eq!(body_resp.status, StatusCode::OK);
        assert_eq!(body_resp.json(), serde_json::json!({ "active": false }));
    }
}
