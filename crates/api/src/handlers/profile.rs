use axum::{extract::State, http::StatusCode, Extension, Json};
use lullaby_core::jwt::{LullabyActiveOrg, LullabyTenant};
use lullaby_core::Claims;
use serde::Serialize;
use uuid::Uuid;

use crate::middleware::Credential;
use crate::sso_binding::SessionBinding;
use crate::AppState;

use crate::error::LegacyErrorResponse as ErrorResponse;

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct LinkedSocialSummary {
    pub provider: String,
    pub email: Option<String>,
    pub linked_at: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ProfileResponse {
    pub id: String,
    pub email: String,
    pub email_verified: bool,
    pub name: Option<String>,
    pub avatar_url: Option<String>,
    pub created_at: String,
    pub phone: Option<String>,
    pub phone_verified: bool,
    /// Whether the account has a password set (for password login).
    pub password_set: bool,
    pub has_totp: bool,
    pub has_passkeys: bool,
    pub passkey_count: usize,
    pub recovery_email: Option<String>,
    pub recovery_email_verified: bool,
    pub security_alerts: SecurityAlertsResponse,
    pub role: String,
    /// Linked social providers (Google / Apple), if any.
    pub linked_social: Vec<LinkedSocialSummary>,
    /// Active organization memberships (at most 20), the objects of the access token's
    /// `lullaby.tenants`. Only on a browser-session request, which has no token to read them
    /// from; absent otherwise and when the user has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenants: Option<Vec<LullabyTenant>>,
    /// True when `tenants` leaves memberships out. Browser-session requests only.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub tenants_truncated: bool,
    /// The organization the session switched to (`POST /switch-org`), if still a member of.
    /// Browser-session requests only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_org: Option<LullabyActiveOrg>,
    /// The app an IdP-initiated sign-in belongs to ("Open <name>", design §A.1 step 6), on the
    /// profile of a session bound to an organization whose SAML connection names one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sso_app: Option<SsoApp>,
}

/// The configured client of an organization's IdP-initiated sign-in: its name, and the origin
/// of its first redirect URI, which is where "Open <name>" goes.
#[derive(Debug, Serialize, PartialEq, Eq, utoipa::ToSchema)]
pub struct SsoApp {
    pub name: String,
    pub url: String,
}

/// The app a bound session's organization sends its people to, if its connection names one.
/// `None` when the connection has none, the client is gone or has no redirect URI that is an
/// http(s) address: the link is left out, never guessed.
async fn sso_app(state: &AppState, org_id: Uuid) -> Option<SsoApp> {
    let org = state
        .storage
        .organizations()
        .get_organization(org_id)
        .await
        .ok()??;
    let Some(lullaby_common::SsoConfig::Saml(config)) = &org.sso_config else {
        return None;
    };
    let client = state
        .storage
        .clients()
        .get(config.idp_initiated_client_id.as_deref()?)
        .await
        .ok()??;
    let url = origin_of(client.redirect_uris.first()?)?;
    Some(SsoApp {
        name: client.name,
        url,
    })
}

/// `scheme://host[:port]` of an http or https address, nothing else.
fn origin_of(address: &str) -> Option<String> {
    let url = reqwest::Url::parse(address).ok()?;
    matches!(url.scheme(), "http" | "https").then(|| url.origin().ascii_serialization())
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SecurityAlertsResponse {
    pub new_device_login: bool,
    pub password_changed: bool,
    pub two_factor_changed: bool,
    pub new_app_authorized: bool,
}

#[utoipa::path(
    get,
    path = "/profile",
    tag = "Account",
    operation_id = "get_profile",
    responses(
        (status = 200, description = "Success", body = ProfileResponse),
        (status = 404, description = "Not found", body = crate::openapi::ApiErrorPlain),
        (status = 500, description = "Server error", body = crate::openapi::ApiErrorPlain),
        (status = 401, response = crate::openapi::EmptyRefusal)
    ),
    security(("bearer" = []))
)]
pub async fn get_profile(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    credential: Option<Extension<Credential>>,
    claims: Option<Extension<Claims>>,
    Extension(binding): Extension<SessionBinding>,
) -> Result<Json<ProfileResponse>, (StatusCode, Json<ErrorResponse>)> {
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

    let linked_social = state
        .storage
        .social()
        .list_by_user(user_id)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|a| LinkedSocialSummary {
            provider: a.provider.as_str().to_string(),
            email: a.email,
            linked_at: a.created_at.to_rfc3339(),
        })
        .collect();

    // A browser session has no access token to read tenants and the active organization from.
    let (tenants, tenants_truncated, active_org) = if binding.is_bound()
        || credential.is_some_and(|Extension(c)| c == Credential::BrowserSession)
    {
        let org = claims
            .as_ref()
            .and_then(|Extension(c)| c.org_id.as_deref())
            .and_then(|id| Uuid::parse_str(id).ok());
        match super::claims::build_lullaby_claims_for_session(
            &state,
            &crate::handlers::claims::ClaimsRequest::new(user_id, &binding).org(org, None),
        )
        .await
        {
            Some(c) => (c.tenants, c.tenants_truncated, c.active_org),
            None => (None, false, None),
        }
    } else {
        (None, false, None)
    };

    let profile = ProfileResponse {
        id: user.id.to_string(),
        email: user.email.clone(),
        email_verified: user.email_verified,
        name: user.name.clone(),
        avatar_url: user.avatar_url.clone(),
        created_at: user.created_at.to_rfc3339(),
        phone: user.phone.clone(),
        phone_verified: user.phone_verified,
        password_set: user.has_password(),
        has_totp: user.totp_enabled,
        has_passkeys: !user.webauthn_credentials.is_empty(),
        passkey_count: user.webauthn_credentials.len(),
        recovery_email: user.recovery_email.clone(),
        recovery_email_verified: user.recovery_email_verified,
        security_alerts: SecurityAlertsResponse {
            new_device_login: user.security_alerts.new_device_login,
            password_changed: user.security_alerts.password_changed,
            two_factor_changed: user.security_alerts.two_factor_changed,
            new_app_authorized: user.security_alerts.new_app_authorized,
        },
        role: user.role.wire().to_string(),
        linked_social,
        tenants,
        tenants_truncated,
        active_org,
        sso_app: None,
    };
    Ok(Json(match binding.sso_org_id {
        Some(org_id) => ProfileResponse {
            sso_app: sso_app(&state, org_id).await,
            ..redact_for_bound(profile)
        },
        None => profile,
    }))
}

/// What a session bound to an organization's IdP sees of the person: the name, the
/// email that signed in, and its own organization (the tenants were already narrowed to it by
/// the claims wrapper). Nothing that belongs to the person outside that organization: no
/// phone, recovery email, linked social account, factor, alert setting, console role or other
/// organization. The fields stay on the wire, empty, so a client that reads them keeps working.
fn redact_for_bound(p: ProfileResponse) -> ProfileResponse {
    ProfileResponse {
        id: p.id,
        email: p.email,
        email_verified: p.email_verified,
        name: p.name,
        avatar_url: None,
        created_at: p.created_at,
        phone: None,
        phone_verified: false,
        password_set: false,
        has_totp: false,
        has_passkeys: false,
        passkey_count: 0,
        recovery_email: None,
        recovery_email_verified: false,
        security_alerts: SecurityAlertsResponse {
            new_device_login: false,
            password_changed: false,
            two_factor_changed: false,
            new_app_authorized: false,
        },
        role: "user".to_string(),
        linked_social: Vec::new(),
        tenants: p.tenants,
        tenants_truncated: false,
        active_org: p.active_org,
        sso_app: None,
    }
}

#[cfg(test)]
mod tests {
    use super::origin_of;

    #[test]
    fn the_app_link_is_the_origin_of_an_http_or_https_address_and_nothing_else() {
        for (address, origin) in [
            (
                "https://console.lullaby.test/auth/callback?x=1#y",
                "https://console.lullaby.test",
            ),
            (
                "https://app.example.test:8443/cb",
                "https://app.example.test:8443",
            ),
            ("http://localhost:3010/callback", "http://localhost:3010"),
            ("HTTPS://Acme.Example/cb", "https://acme.example"),
        ] {
            assert_eq!(origin_of(address).as_deref(), Some(origin), "{address}");
        }
        for address in [
            "javascript:alert(1)",
            "data:text/html,x",
            "ftp://files.example/x",
            "exampleapp://open/cb",
            "com.example.app:/callback",
            "/relative",
            "",
        ] {
            assert_eq!(origin_of(address), None, "{address}");
        }
    }
}
