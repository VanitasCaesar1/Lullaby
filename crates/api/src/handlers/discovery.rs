use axum::{extract::State, http::header, response::IntoResponse, Json};
use lullaby_common::{Jwks, OpenIdConfiguration};

use crate::AppState;

/// RFC 8414 authorization server metadata. Every capability list is taken from
/// the OIDC discovery document so the two can never disagree; only the
/// endpoint paths differ (`/oauth/*` aliases).
#[derive(serde::Serialize)]
pub struct OAuthAuthorizationServerMetadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    revocation_endpoint: String,
    introspection_endpoint: String,
    pushed_authorization_request_endpoint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_authorization_endpoint: Option<String>,
    scopes_supported: Vec<String>,
    response_types_supported: Vec<String>,
    response_modes_supported: Vec<String>,
    grant_types_supported: Vec<String>,
    code_challenge_methods_supported: Vec<String>,
    token_endpoint_auth_methods_supported: Vec<String>,
}

impl OAuthAuthorizationServerMetadata {
    pub fn new(issuer: &str) -> Self {
        let issuer = issuer.trim_end_matches('/');
        let oidc = OpenIdConfiguration::new(issuer);
        Self {
            issuer: issuer.to_string(),
            authorization_endpoint: format!("{issuer}/oauth/authorize"),
            token_endpoint: format!("{issuer}/oauth/token"),
            jwks_uri: oidc.jwks_uri,
            revocation_endpoint: format!("{issuer}/oauth/revoke"),
            introspection_endpoint: oidc.introspection_endpoint,
            pushed_authorization_request_endpoint: oidc.pushed_authorization_request_endpoint,
            device_authorization_endpoint: oidc.device_authorization_endpoint,
            scopes_supported: oidc.scopes_supported,
            response_types_supported: oidc.response_types_supported,
            response_modes_supported: oidc.response_modes_supported,
            grant_types_supported: oidc.grant_types_supported,
            code_challenge_methods_supported: oidc.code_challenge_methods_supported,
            token_endpoint_auth_methods_supported: oidc.token_endpoint_auth_methods_supported,
        }
    }
}

/// GET /.well-known/oauth-authorization-server - RFC 8414 metadata
pub async fn oauth_authorization_server(
    State(state): State<AppState>,
) -> Json<OAuthAuthorizationServerMetadata> {
    Json(OAuthAuthorizationServerMetadata::new(
        &state.config.jwt.issuer,
    ))
}

/// GET /.well-known/openid-configuration - OIDC Discovery endpoint
pub async fn openid_configuration(State(state): State<AppState>) -> Json<OpenIdConfiguration> {
    Json(OpenIdConfiguration::new(&state.config.jwt.issuer))
}

/// GET /.well-known/jwks.json - JSON Web Key Set endpoint. Cacheable for a minute: verifiers poll
/// it, and a new key is published 30 minutes before it signs. `security_headers_middleware` keeps
/// a `public` Cache-Control (every other response is `no-store`).
pub async fn jwks(State(state): State<AppState>) -> impl IntoResponse {
    (
        [(header::CACHE_CONTROL, "public, max-age=60")],
        Json::<Jwks>(state.key_ring.jwks()),
    )
}

#[cfg(test)]
mod tests {
    use axum::http::Method;

    use crate::test_support::{request, test_app};

    /// Both well-known documents must agree with each other and with the
    /// handlers: the token endpoint accepts Basic and POST client secrets and
    /// public clients, `/authorize` only issues codes, and only S256 PKCE.
    #[tokio::test]
    async fn well_known_documents_agree_and_match_handlers() {
        let app = test_app().await;
        let oidc = request(&app, Method::GET, "/.well-known/openid-configuration").await;
        assert_eq!(oidc.status, 200);
        let oidc = oidc.json();
        let oauth = request(&app, Method::GET, "/.well-known/oauth-authorization-server").await;
        assert_eq!(oauth.status, 200);
        let oauth = oauth.json();

        for key in [
            "scopes_supported",
            "response_types_supported",
            "response_modes_supported",
            "grant_types_supported",
            "code_challenge_methods_supported",
            "token_endpoint_auth_methods_supported",
            "jwks_uri",
            "introspection_endpoint",
            "pushed_authorization_request_endpoint",
            "device_authorization_endpoint",
        ] {
            assert_eq!(oidc[key], oauth[key], "{key} differs between documents");
        }
        assert_eq!(
            oauth["token_endpoint_auth_methods_supported"],
            serde_json::json!(["client_secret_basic", "client_secret_post", "none"])
        );
        assert_eq!(
            oauth["response_types_supported"],
            serde_json::json!(["code"])
        );
        assert_eq!(
            oauth["code_challenge_methods_supported"],
            serde_json::json!(["S256"])
        );
        let issuer = oidc["issuer"].as_str().unwrap();
        assert_eq!(oauth["token_endpoint"], format!("{issuer}/oauth/token"));
        assert_eq!(oidc["token_endpoint"], format!("{issuer}/token"));
    }
}
