use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use lullaby_core::JwtService;
use serde::{Deserialize, Serialize};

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
        [(header::WWW_AUTHENTICATE, "Basic realm=\"lullaby\"")],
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
        (status = 401, description = "Refused", body = crate::openapi::ErrorBody),
        (status = 500, description = "Refused", body = crate::openapi::ErrorBody),
        (status = 429, description = "Refused", body = crate::openapi::ErrorBody)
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

    // An organization machine app's token (`m2m_` client id): the subject, audience and issuer
    // it carries, not the nil UUID and the plain issuer a machine client has.
    if token_info
        .client_id
        .starts_with(lullaby_common::oauth::MACHINE_APP_CLIENT_PREFIX)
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
            aud: Some(lullaby_core::jwt::M2M_AUDIENCE.to_string()),
            iss: Some(lullaby_core::jwt::m2m_issuer(&state.config.jwt.issuer)),
            email: None,
            name: None,
        }));
    }

    let token_type_str = match token_info.token_type {
        lullaby_common::TokenType::Access => "access_token",
        lullaby_common::TokenType::Refresh => "refresh_token",
    };

    // A machine client's own token (client credentials) has no person behind it.
    if token_info.user_id.is_nil() {
        return Ok(Json(IntrospectResponse {
            active: true,
            scope: Some(token_info.scopes.join(" ")),
            client_id: Some(token_info.client_id),
            username: None,
            token_type: Some(token_type_str.to_string()),
            exp: Some(token_info.expires_at.timestamp()),
            iat: Some(token_info.created_at.timestamp()),
            sub: Some(token_info.user_id.to_string()),
            aud: None,
            iss: Some(state.config.jwt.issuer.clone()),
            email: None,
            name: None,
        }));
    }

    // A person's token is active only while what it was issued under is: the record is not
    // revoked when its session is (signing out, a revoked device, a suspension), so the session
    // and the account are checked here the same way the bearer routes check them.
    let user = match person_token_standing(&state, &req.token, &token_info).await {
        Ok(Some(user)) => user,
        Ok(None) => return Ok(inactive()),
        Err(status) => return Err(status.into_response()),
    };

    Ok(Json(IntrospectResponse {
        active: true,
        scope: Some(token_info.scopes.join(" ")),
        client_id: Some(token_info.client_id),
        username: Some(user.email.clone()),
        token_type: Some(token_type_str.to_string()),
        exp: Some(token_info.expires_at.timestamp()),
        iat: Some(token_info.created_at.timestamp()),
        sub: Some(token_info.user_id.to_string()),
        aud: None,
        iss: Some(state.config.jwt.issuer.clone()),
        email: Some(user.email),
        name: user.name,
    }))
}

/// The account behind a person's stored, unrevoked, unexpired token when the token is still
/// live, `None` when it is not.
///
/// - An access token: its signature and claims verify, its subject is the record's user, and
///   [`crate::middleware::token_standing`] passes it (account not deleted or suspended; its
///   session, if it names one, the user's and neither revoked nor expired).
/// - A refresh token: the session it refreshes is the user's and neither revoked nor expired,
///   which is what the refresh grant needs, and the account is active.
///
/// `Err` only when a lookup failed.
async fn person_token_standing(
    state: &AppState,
    token: &str,
    token_info: &lullaby_common::TokenInfo,
) -> Result<Option<lullaby_common::User>, StatusCode> {
    use crate::middleware::{token_standing, TokenStanding};
    match token_info.token_type {
        lullaby_common::TokenType::Access => {
            // The record was read and found active by the caller: the signature and claims only.
            let Ok(claims) = state.verify_bearer_signature(token).await else {
                return Ok(None);
            };
            if claims.sub != token_info.user_id.to_string() {
                return Ok(None);
            }
            match token_standing(state, &claims, token_info.user_id).await {
                Ok(TokenStanding::Live(user, _)) => Ok(Some(*user)),
                Ok(TokenStanding::Suspended) => Ok(None),
                Err(e) if e.status() == StatusCode::UNAUTHORIZED => Ok(None),
                Err(e) => Err(e.status()),
            }
        }
        lullaby_common::TokenType::Refresh => {
            let session = state
                .storage
                .sessions()
                .get_by_refresh_hash(&token_info.token_hash)
                .await
                .map_err(|e| {
                    tracing::error!("Failed to load the session of a refresh token: {}", e);
                    StatusCode::INTERNAL_SERVER_ERROR
                })?;
            let live = session.is_some_and(|s| {
                s.user_id == token_info.user_id && !s.is_revoked && !s.is_expired()
            });
            if !live {
                return Ok(None);
            }
            let user = state
                .storage
                .users()
                .get(token_info.user_id)
                .await
                .map_err(|e| {
                    tracing::error!("Failed to load the user of a refresh token: {}", e);
                    StatusCode::INTERNAL_SERVER_ERROR
                })?;
            Ok(user.filter(|u| u.status == lullaby_common::UserStatus::Active))
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{header, Method, Request, StatusCode},
    };
    use base64::Engine;
    use lullaby_common::{ClientType, OAuthClient};
    use lullaby_core::JwtService;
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
            Some("Basic realm=\"lullaby\"")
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

    /// A person's access and refresh tokens introspect as active only while their session is
    /// live and their account is active: the stored records are not revoked when the session is
    /// revoked or the account suspended, so introspection checks both.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_persons_token_is_inactive_once_its_session_or_account_is_not() {
        use crate::middleware::suspension_tests::make_user;
        use lullaby_common::{Session, TokenInfo, TokenType, UserRole, UserStatus};

        let Some(_) = test_database_url() else {
            return;
        };
        let state = test_state().await;
        let app = app_for(state.clone()).await;

        let client_id = format!("introspect-test-standing-{}", Uuid::new_v4());
        let secret = "s3cret-introspect-standing";
        let mut client = OAuthClient::new(
            client_id.clone(),
            "Introspect standing test".to_string(),
            Vec::new(),
            Vec::new(),
        );
        client.client_type = ClientType::Confidential;
        client.secret_hash = Some(JwtService::hash_refresh_token(secret));
        state.storage.clients().upsert(&client).await.unwrap();
        let auth = basic(&client_id, secret);

        // A user, a session with its refresh token, an access token bound to it, and the
        // records the token endpoint stores for both.
        let user = make_user(&state, UserStatus::Active, UserRole::User).await;
        let refresh = format!("introspect-refresh-{}", Uuid::new_v4());
        let session = Session::new(
            user.id,
            JwtService::hash_refresh_token(&refresh),
            chrono::Utc::now() + chrono::Duration::hours(1),
        );
        state.storage.sessions().create(&session).await.unwrap();
        let access = state
            .jwt_service
            .create_access_token_with_session(
                user.id,
                &user.email,
                None,
                None,
                None,
                None,
                None,
                session.id,
            )
            .unwrap();
        for (token, token_type) in [(&access, TokenType::Access), (&refresh, TokenType::Refresh)] {
            let record = TokenInfo {
                token_hash: JwtService::hash_refresh_token(token),
                token_type,
                client_id: client_id.clone(),
                user_id: user.id,
                scopes: vec!["openid".to_string()],
                created_at: chrono::Utc::now(),
                expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
                revoked: false,
            };
            state.storage.tokens().create(&record).await.unwrap();
        }

        let active = |token: &str| {
            let app = app.clone();
            let body = format!("token={}", urlencoding::encode(token));
            let auth = auth.clone();
            async move {
                let resp = send(&app, form_request(&body, Some(&auth))).await;
                assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
                resp.json()["active"]
                    .as_bool()
                    .expect("active is a boolean")
            }
        };

        assert!(active(&access).await, "live access token");
        assert!(active(&refresh).await, "live refresh token");

        // Suspended: both inactive; reinstated: both active again.
        state
            .storage
            .users()
            .set_status(user.id, UserStatus::Suspended)
            .await
            .unwrap();
        assert!(
            !active(&access).await,
            "access token of a suspended account"
        );
        assert!(
            !active(&refresh).await,
            "refresh token of a suspended account"
        );
        state
            .storage
            .users()
            .set_status(user.id, UserStatus::Active)
            .await
            .unwrap();
        assert!(active(&access).await);
        assert!(active(&refresh).await);

        // The session revoked: both inactive although their records were never revoked.
        assert!(state
            .storage
            .sessions()
            .revoke_session(session.id)
            .await
            .unwrap());
        let inactive_access = active(&access).await;
        let inactive_refresh = active(&refresh).await;

        state.storage.clients().delete(&client_id).await.unwrap();
        assert!(!inactive_access, "access token of a revoked session");
        assert!(!inactive_refresh, "refresh token of a revoked session");
    }
}
