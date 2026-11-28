//! Personal API keys: NOT AVAILABLE, and not planned. Keys belong to organizations
//! (`handlers/org_credentials.rs`; product decision): a key owned by a person
//! would outlive their seat. Nothing here accepts a key as a credential, so one created here
//! would authenticate nothing while the page said it was a working key. The feature says so:
//!
//! - `POST /account/api-keys` is refused with `501 {"error": "api_keys_not_available", "message": ...}` and creates nothing.
//! - `GET /account/api-keys` still lists keys made before this change, each marked
//!   `"usable": false`, with a top-level `"usable": false` and a `"message"`.
//! - `DELETE /account/api-keys/:id` still works, so old keys can be cleaned up.

use axum::{extract::State, http::StatusCode, Extension, Json};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ApiError, ErrorCode};
use crate::AppState;

const API_KEY_PREFIX: &str = "apikey:";

/// What every refusal and the list say about the feature.
pub const API_KEYS_UNAVAILABLE: &str =
    "Personal API keys are not available. API keys belong to an organization: an owner or admin can create one under the organization's Developers settings.";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiKey {
    pub id: String,
    pub name: String,
    pub key_hash: String,
    pub user_id: Uuid,
    pub scopes: Vec<String>,
    pub created_at: String,
    pub last_used: Option<String>,
    pub expires_at: Option<String>,
    pub revoked: bool,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ApiKeyListItem {
    pub id: String,
    /// Always `false`: no key authenticates anything yet.
    pub usable: bool,
    pub name: String,
    pub key_prefix: String,
    pub scopes: Vec<String>,
    pub created_at: String,
    pub last_used: Option<String>,
    pub expires_at: Option<String>,
}

/// POST /account/api-keys — refused: keys cannot authenticate anything yet.
///
/// Nothing is stored and no key is generated. `501`, so a client cannot mistake it for a
/// problem with the request.
#[utoipa::path(
    post,
    path = "/account/api-keys",
    tag = "Account",
    operation_id = "create_api_key",
    responses(
        (status = 501, description = "Personal API keys are not available (`api_keys_not_available`); organization keys are made in the console", body = crate::openapi::ErrorBody),
        (status = 401, body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn create_api_key(
    Extension(user_id): Extension<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    tracing::info!(user_id = %user_id, "API key creation refused: not available yet");
    Err(ApiError::from_code(
        ErrorCode::ApiKeysNotAvailable,
        API_KEYS_UNAVAILABLE,
    ))
}

/// GET /account/api-keys — List user's API keys
#[utoipa::path(
    get,
    path = "/account/api-keys",
    tag = "Account",
    operation_id = "list_api_keys",
    responses(
        (status = 200, description = "Success", body = crate::openapi::ApiKeysList),
        (status = 401, body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn list_api_keys(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let key_ids = get_user_key_ids(&state, user_id).await;
    let mut keys = Vec::new();

    for kid in &key_ids {
        let storage_key = format!("{}{}", API_KEY_PREFIX, kid);
        if let Ok(Some(data)) = state.storage.sessions().get_temp(&storage_key).await {
            if let Ok(api_key) = serde_json::from_str::<ApiKey>(&data) {
                if !api_key.revoked {
                    keys.push(ApiKeyListItem {
                        id: api_key.id,
                        usable: false,
                        name: api_key.name,
                        key_prefix: "sk_lullaby_...".to_string(),
                        scopes: api_key.scopes,
                        created_at: api_key.created_at,
                        last_used: api_key.last_used,
                        expires_at: api_key.expires_at,
                    });
                }
            }
        }
    }

    Ok(Json(serde_json::json!({
        "api_keys": keys,
        "usable": false,
        "message": API_KEYS_UNAVAILABLE,
    })))
}

/// DELETE /account/api-keys/:id — Revoke an API key
#[utoipa::path(
    delete,
    path = "/account/api-keys/{id}",
    tag = "Account",
    operation_id = "revoke_api_key",
    params(("id" = String, Path)),
    responses(
        (status = 204, description = "Success"),
        (status = 403, description = "Forbidden", body = crate::openapi::ErrorBody),
        (status = 404, description = "Not found", body = crate::openapi::ErrorBody),
        (status = 401, body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn revoke_api_key(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    axum::extract::Path(key_id): axum::extract::Path<String>,
) -> Result<StatusCode, ApiError> {
    let storage_key = format!("{}{}", API_KEY_PREFIX, key_id);
    let data = state
        .storage
        .sessions()
        .get_temp(&storage_key)
        .await?
        .ok_or(ApiError::from_code(
            ErrorCode::ApiKeyNotFound,
            "API key not found",
        ))?;

    let mut api_key: ApiKey = serde_json::from_str(&data)?;

    if api_key.user_id != user_id {
        return Err(ApiError::from_code(
            ErrorCode::NotYourApiKey,
            "Not your API key",
        ));
    }

    api_key.revoked = true;
    let updated = serde_json::to_string(&api_key)?;
    let _ = state
        .storage
        .sessions()
        .store_temp(&storage_key, &updated, 0)
        .await;

    tracing::info!(user_id = %user_id, key_id = %key_id, "API key revoked");

    // Audit: API key revoked
    let audit = lullaby_common::AuditLog::new(user_id, lullaby_common::AuditAction::ApiKeyRevoked)
        .with_details(&format!("key_id={}", key_id));
    let _ = state.storage.audit().record_audit(&audit).await;

    Ok(StatusCode::NO_CONTENT)
}

async fn get_user_key_ids(state: &AppState, user_id: Uuid) -> Vec<String> {
    let user_key = format!("apikeys_user:{}", user_id);
    state
        .storage
        .sessions()
        .get_temp(&user_key)
        .await
        .ok()
        .flatten()
        .and_then(|data| serde_json::from_str::<Vec<String>>(&data).ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    //! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`.

    use axum::http::{Method, StatusCode};
    use chrono::Utc;
    use lullaby_common::UserRole;
    use serde_json::json;
    use uuid::Uuid;

    use super::*;
    use crate::handlers::sign_in_experience::tests::{authed, user_with_token};
    use crate::test_support::{app_for, test_database_url, test_state};

    #[tokio::test(flavor = "multi_thread")]
    async fn creating_a_key_is_refused_and_stores_nothing() {
        // DB-backed. Before this the call returned a key that authenticated nothing.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (user, token) = user_with_token(&state, UserRole::User).await;

        let res = authed(
            &app,
            Method::POST,
            "/account/api-keys",
            &token,
            Some(&json!({"name": "ci", "expires_in_days": 30})),
        )
        .await;
        assert_eq!(res.status, StatusCode::NOT_IMPLEMENTED, "{}", res.text());
        let body = res.json();
        assert_eq!(body["error"], json!("api_keys_not_available"));
        assert_eq!(body["message"], json!(API_KEYS_UNAVAILABLE));
        assert!(body.get("key").is_none(), "no key is issued: {body}");

        let res = authed(&app, Method::GET, "/account/api-keys", &token, None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let body = res.json();
        assert_eq!(body["api_keys"], json!([]), "nothing was stored");
        assert_eq!(body["usable"], json!(false));
        assert_eq!(body["message"], json!(API_KEYS_UNAVAILABLE));
        let _ = state.storage.users().delete(user.id).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_old_key_is_listed_as_unusable_can_be_revoked_and_authenticates_nothing() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (user, token) = user_with_token(&state, UserRole::User).await;

        // A key made by the old code.
        let raw_key = format!("sk_lullaby_{}", Uuid::new_v4().simple());
        let key_id = format!("legacy{}", &Uuid::new_v4().simple().to_string()[..8]);
        let key = ApiKey {
            id: key_id.clone(),
            name: "legacy".into(),
            key_hash: lullaby_core::JwtService::hash_refresh_token(&raw_key),
            user_id: user.id,
            scopes: vec!["read".into()],
            created_at: Utc::now().to_rfc3339(),
            last_used: None,
            expires_at: None,
            revoked: false,
        };
        let sessions = state.storage.sessions();
        sessions
            .store_temp(
                &format!("{API_KEY_PREFIX}{key_id}"),
                &serde_json::to_string(&key).unwrap(),
                0,
            )
            .await
            .unwrap();
        sessions
            .store_temp(
                &format!("apikeys_user:{}", user.id),
                &serde_json::to_string(&[&key_id]).unwrap(),
                0,
            )
            .await
            .unwrap();

        let res = authed(&app, Method::GET, "/account/api-keys", &token, None).await;
        let body = res.json();
        assert_eq!(body["api_keys"][0]["id"], json!(key_id), "{body}");
        assert_eq!(body["api_keys"][0]["usable"], json!(false), "{body}");

        // The key is not a credential anywhere.
        let res = authed(&app, Method::GET, "/account/api-keys", &raw_key, None).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
        let res = authed(&app, Method::GET, "/profile", &raw_key, None).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());

        // It can still be cleaned up, and only by its owner.
        let (other, other_token) = user_with_token(&state, UserRole::User).await;
        let res = authed(
            &app,
            Method::DELETE,
            &format!("/account/api-keys/{key_id}"),
            &other_token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
        let res = authed(
            &app,
            Method::DELETE,
            &format!("/account/api-keys/{key_id}"),
            &token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
        let res = authed(&app, Method::GET, "/account/api-keys", &token, None).await;
        assert_eq!(res.json()["api_keys"], json!([]));
        for id in [user.id, other.id] {
            let _ = state.storage.users().delete(id).await;
        }
    }
}
