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
    /// The app's own privacy policy and terms, which the hosted sign-in links to when set.
    pub privacy_policy_url: Option<String>,
    pub terms_url: Option<String>,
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
        privacy_policy_url: client.privacy_policy_url,
        terms_url: client.terms_url,
    }))
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use uuid::Uuid;

    use crate::test_http::get;
    use crate::test_support::{app_for, test_database_url, test_state};

    #[tokio::test(flavor = "multi_thread")]
    async fn the_public_branding_carries_the_apps_look_and_its_legal_links() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let id = format!("branding-{}", Uuid::new_v4());
        let mut client = lullaby_common::OAuthClient::new(
            id.clone(),
            "Acme Notes".to_string(),
            vec!["https://notes.example.invalid/cb".to_string()],
            vec!["openid".to_string()],
        );
        client.logo_url = Some("https://notes.example.invalid/logo.svg".to_string());
        client.primary_color = Some("#0f766e".to_string());
        client.login_message = Some("Welcome back".to_string());
        client.privacy_policy_url = Some("https://notes.example.invalid/privacy".to_string());
        client.terms_url = Some("https://notes.example.invalid/terms".to_string());
        state.storage.clients().upsert(&client).await.unwrap();

        let res = get(&app, &format!("/clients/{id}/branding")).await;
        assert_eq!(res.status, StatusCode::OK);
        let body = res.json();
        assert_eq!(body["name"], "Acme Notes");
        assert_eq!(body["logo_url"], "https://notes.example.invalid/logo.svg");
        assert_eq!(body["primary_color"], "#0f766e");
        assert_eq!(body["login_message"], "Welcome back");
        assert_eq!(
            body["privacy_policy_url"],
            "https://notes.example.invalid/privacy"
        );
        assert_eq!(body["terms_url"], "https://notes.example.invalid/terms");
        assert!(
            body.get("secret_hash").is_none(),
            "no secret material is public"
        );

        let res = get(&app, "/clients/no-such-client/branding").await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);

        state.storage.clients().delete(&id).await.unwrap();
    }
}
