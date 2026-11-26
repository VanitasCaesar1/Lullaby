//! Which deployment this is (Wave 4, item 6). `GET /admin/environment` tells the console whether
//! it is DEV or production and where the other one is, so the header can say so and link across.
//!
//! The two deployments are separate processes with separate databases; nothing here switches
//! between them. The name and the peer come from `DEPLOYMENT_NAME` and `PEER_CONSOLE_URL`
//! (`lullaby_common::config::DeploymentConfig`), never from the database.

use axum::{extract::State, Extension, Json};
use serde::Serialize;
use uuid::Uuid;

use crate::AppState;

#[derive(Debug, Serialize)]
pub struct EnvironmentPeer {
    /// The other deployment's name.
    pub name: &'static str,
    /// Its console, as configured.
    pub url: String,
}

#[derive(Debug, Serialize)]
pub struct EnvironmentResponse {
    /// `development` or `production`; a process with no `DEPLOYMENT_NAME` (a loopback run)
    /// reads `development`, as its key marker does.
    pub name: &'static str,
    pub issuer: String,
    pub version: &'static str,
    /// `null` when `PEER_CONSOLE_URL` is not set.
    pub peer: Option<EnvironmentPeer>,
}

/// GET /admin/environment
pub async fn environment(
    State(state): State<AppState>,
    Extension(_admin): Extension<Uuid>,
) -> Json<EnvironmentResponse> {
    let deployment = &state.config.deployment;
    let name = deployment.effective_name();
    Json(EnvironmentResponse {
        name: name.as_str(),
        issuer: state.config.jwt.issuer.clone(),
        version: env!("CARGO_PKG_VERSION"),
        peer: deployment
            .peer_console_url
            .clone()
            .map(|url| EnvironmentPeer {
                name: name.peer().as_str(),
                url,
            }),
    })
}

#[cfg(test)]
mod tests {
    use axum::http::{Method, StatusCode};
    use lullaby_common::config::{DeploymentConfig, DeploymentName};
    use lullaby_common::UserRole;
    use serde_json::json;

    use crate::handlers::sign_in_experience::tests::{authed, user_with_token};
    use crate::test_support::{app_for, request, test_database_url, test_state_with};

    #[tokio::test(flavor = "multi_thread")]
    async fn environment_route_shape() {
        // DB-backed: the admin middleware reads the role from the database.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state_with(|c| {
            c.deployment = DeploymentConfig {
                name: Some(DeploymentName::Production),
                peer_console_url: Some("https://devauth.example.com".into()),
                signing_key_revoke_enabled: false,
            };
            c.jwt.issuer = "https://auth.example.com".into();
        })
        .await;
        let app = app_for(state.clone()).await;
        let (_plain, plain_token) = user_with_token(&state, UserRole::User).await;
        let (_admin, token) = user_with_token(&state, UserRole::Admin).await;

        // Not public, not for a plain account.
        let res = request(&app, Method::GET, "/admin/environment").await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED);
        let res = authed(&app, Method::GET, "/admin/environment", &plain_token, None).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);

        let res = authed(&app, Method::GET, "/admin/environment", &token, None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert_eq!(
            res.json(),
            json!({
                "name": "production",
                "issuer": "https://auth.example.com",
                "version": env!("CARGO_PKG_VERSION"),
                "peer": {"name": "development", "url": "https://devauth.example.com"},
            })
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn environment_route_without_a_name_reads_development_and_no_peer() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state_with(|_| {}).await;
        let app = app_for(state.clone()).await;
        let (_admin, token) = user_with_token(&state, UserRole::Admin).await;
        let res = authed(&app, Method::GET, "/admin/environment", &token, None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let body = res.json();
        assert_eq!(body["name"], "development");
        assert_eq!(body["peer"], json!(null));
    }
}
