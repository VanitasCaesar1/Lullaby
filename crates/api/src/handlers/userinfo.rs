use axum::{extract::State, Extension, Json};
use lullaby_common::{oauth::scopes, UserInfoResponse};
use uuid::Uuid;

use crate::error::{ApiError, ErrorCode};
use crate::AppState;

/// GET /userinfo - OIDC UserInfo endpoint
pub async fn userinfo(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(token_scopes): Extension<Vec<String>>,
) -> Result<Json<UserInfoResponse>, ApiError> {
    let user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(ApiError::internal_from)?
        .ok_or_else(|| ApiError::from_code(ErrorCode::UserNotFound, "User not found"))?;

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
