use axum::{extract::State, http::StatusCode, Extension, Json};
use lullaby_common::{oauth::scopes, UserInfoResponse};
use uuid::Uuid;

use crate::AppState;

use crate::error::LegacyErrorResponse as ErrorResponse;

/// GET /userinfo - OIDC UserInfo endpoint
pub async fn userinfo(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(token_scopes): Extension<Vec<String>>,
) -> Result<Json<UserInfoResponse>, (StatusCode, Json<ErrorResponse>)> {
    let user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(|e| {
            tracing::error!("Failed to get user: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".to_string(),
                }),
            )
        })?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "User not found".to_string(),
                }),
            )
        })?;

    let mut response = UserInfoResponse {
        sub: user.id.to_string(),
        name: None,
        picture: None,
        email: None,
        email_verified: None,
    };

    // Include profile claims if scope granted
    if token_scopes.contains(&scopes::PROFILE.to_string()) {
        response.name = user.name;
        response.picture = user.avatar_url;
    }

    // Include email claims if scope granted
    if token_scopes.contains(&scopes::EMAIL.to_string()) {
        response.email = Some(user.email);
        response.email_verified = Some(user.email_verified);
    }

    Ok(Json(response))
}
