use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use serde::Serialize;

use super::register::ErrorResponse;
use crate::AppState;

#[derive(Serialize)]
pub struct ClientBranding {
    pub client_id: String,
    pub name: String,
    pub logo_url: Option<String>,
    pub primary_color: Option<String>,
    pub background_color: Option<String>,
    pub accent_color: Option<String>,
    pub custom_css_url: Option<String>,
    pub favicon_url: Option<String>,
    pub login_message: Option<String>,
}

/// GET /clients/:client_id/branding - Public endpoint for login page theming
pub async fn get_client_branding(
    State(state): State<AppState>,
    Path(client_id): Path<String>,
) -> Result<Json<ClientBranding>, (StatusCode, Json<ErrorResponse>)> {
    let client = state
        .storage
        .clients()
        .get(&client_id)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".into(),
                }),
            )
        })?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "Client not found".into(),
                }),
            )
        })?;

    Ok(Json(ClientBranding {
        client_id: client.id,
        name: client.name,
        logo_url: client.logo_url,
        primary_color: client.primary_color,
        background_color: client.background_color,
        accent_color: client.accent_color,
        custom_css_url: client.custom_css_url,
        favicon_url: client.favicon_url,
        login_message: client.login_message,
    }))
}
