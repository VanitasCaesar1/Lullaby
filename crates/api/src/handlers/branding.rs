//! The brand, publicly: what a sign-in page looks like and the files it uses.
//!
//! - `GET /branding?client_id=` the resolved brand of the deployment, or of an app (its own
//!   branding over the deployment's); the language from `ui_locales` or `Accept-Language` picks
//!   the text overrides.
//! - `GET /clients/:client_id/branding` the older per-app answer, now from the same resolution.
//! - `GET /branding/custom.css`, `GET /branding/apps/:client_id/custom.css` the custom
//!   stylesheets (checked when saved, see `branding::css`).
//! - `GET /branding/assets/:file` an uploaded file (`<sha256>.<ext>`), cached for good: its
//!   address is its content.

use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode, Uri},
    response::{IntoResponse, Response},
    Json,
};
use lullaby_common::branding::{css_version, ResolvedBrand};
use serde::{Deserialize, Serialize};

use crate::error::{ApiError, ErrorCode};
use crate::AppState;

/// The older answer of `GET /clients/:client_id/branding`.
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
    /// The whole resolved brand (what `GET /branding?client_id=` answers).
    pub brand: ResolvedBrand,
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct BrandingQuery {
    /// The app whose branding to use; unknown or absent: the deployment's.
    pub client_id: Option<String>,
    /// An organization (id or slug) whose branding goes on top, for an organization-scoped
    /// sign-in; unknown, archived or absent: none.
    pub organization: Option<String>,
    /// Space-separated language tags, best first (as in OpenID Connect); else `Accept-Language`.
    /// Read from the address by `brand_page::wanted_of`; here for the document.
    #[allow(dead_code)]
    pub ui_locales: Option<String>,
}

/// GET /branding
#[utoipa::path(
    get,
    path = "/branding",
    tag = "Branding",
    operation_id = "get_branding",
    params(BrandingQuery),
    responses(
        (status = 200, description = "The brand a hosted page uses", body = ResolvedBrand),
        (status = 429, description = "Refused", body = crate::openapi::ErrorBody),
        (status = 500, description = "Refused", body = crate::openapi::ErrorBody)
    )
)]
pub async fn get_branding(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
    Query(q): Query<BrandingQuery>,
) -> Result<Json<ResolvedBrand>, ApiError> {
    let wanted = crate::brand_page::wanted_of(&uri, &headers);
    let brand = crate::branding_runtime::resolve_for(
        &state,
        q.client_id.as_deref(),
        q.organization.as_deref(),
        &wanted,
    )
    .await?;
    Ok(Json(brand))
}

/// GET /clients/:client_id/branding - Public endpoint for login page theming
pub async fn get_client_branding(
    State(state): State<AppState>,
    Path(client_id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Json<ClientBranding>, ApiError> {
    let internal = || ApiError::internal();
    let exists = state
        .storage
        .clients()
        .get(&client_id)
        .await
        .map_err(|_| internal())?
        .is_some();
    if !exists {
        return Err(ApiError::from_code(
            ErrorCode::ClientNotFound,
            "Client not found",
        ));
    }
    let wanted = crate::brand_page::wanted_of(&uri, &headers);
    let brand = crate::branding_runtime::resolve(&state, Some(&client_id), &wanted)
        .await
        .map_err(|_| internal())?;
    let external_css = brand
        .custom_css_urls
        .iter()
        .find(|u| u.starts_with("https://"))
        .cloned();
    Ok(Json(ClientBranding {
        client_id,
        name: brand.display_name.clone(),
        logo_url: brand.logo_url.clone(),
        primary_color: Some(brand.colors.primary.clone()),
        background_color: brand.colors.background.clone(),
        accent_color: brand.colors.accent.clone(),
        custom_css_url: external_css,
        favicon_url: brand.icon_url.clone(),
        login_message: brand.login_message.clone(),
        privacy_policy_url: brand.privacy_url.clone(),
        terms_url: brand.terms_url.clone(),
        brand,
    }))
}

/// A stylesheet answer: `text/css`, cached for a year when the address carries the sheet's
/// current version, else for a minute.
fn stylesheet(css: Option<String>, uri: &Uri) -> Response {
    let Some(css) = css.filter(|c| !c.trim().is_empty()) else {
        return (StatusCode::NOT_FOUND, "").into_response();
    };
    let current = uri
        .query()
        .and_then(|q| q.strip_prefix("v="))
        .is_some_and(|v| v == css_version(&css));
    let cache = if current {
        "public, max-age=31536000, immutable"
    } else {
        "public, max-age=60"
    };
    // The operator's sheet sits in its own cascade layer, after Lullaby's (web/src/index.css declares the order), so
    // it wins where it means to and the page's own rules hold everywhere else. @font-face and @keyframes work inside
    // a layer; the sheet's own @layer blocks nest under it.
    let mut resp = Response::new(Body::from(format!("@layer lullaby-tenant {{\n{css}\n}}\n")));
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/css; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    resp
}

/// GET /branding/custom.css
pub async fn deployment_css(State(state): State<AppState>, uri: Uri) -> Response {
    let css = state.brand.deployment().settings.look.custom_css.clone();
    if let Some(css) = &css {
        crate::deprecation::note_css_served(
            lullaby_common::deprecation::Registry::embedded(),
            css,
            "deployment",
        );
    }
    stylesheet(css, &uri)
}

/// GET /branding/apps/:client_id/custom.css
pub async fn app_css(
    State(state): State<AppState>,
    Path(client_id): Path<String>,
    uri: Uri,
) -> Result<Response, ApiError> {
    let row = state.storage.branding().client(&client_id).await?;
    let css = row.and_then(|r| r.settings.look.custom_css);
    if let Some(css) = &css {
        // The row exists, so `client_id` is a registered app: a bounded label.
        crate::deprecation::note_css_served(
            lullaby_common::deprecation::Registry::embedded(),
            css,
            &client_id,
        );
    }
    Ok(stylesheet(css, &uri))
}

/// GET /branding/assets/:file
pub async fn asset(
    State(state): State<AppState>,
    Path(file): Path<String>,
) -> Result<Response, ApiError> {
    let not_found = || ApiError::from_code(ErrorCode::AssetNotFound, "No such file");
    let path = format!("/branding/assets/{file}");
    if !lullaby_common::branding::css::is_asset_path(&path) {
        return Err(not_found());
    }
    let (id, ext) = file.split_once('.').ok_or_else(not_found)?;
    let (meta, bytes) = state
        .storage
        .branding()
        .asset(id)
        .await?
        .ok_or_else(not_found)?;
    if meta.extension != ext {
        return Err(not_found());
    }
    let mut resp = Response::new(Body::from(bytes));
    let h = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&meta.content_type) {
        h.insert(header::CONTENT_TYPE, v);
    }
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    // Opened on its own, a file can run nothing and load nothing (an SVG's script, were one ever
    // let through), and other sites may embed it (a mail client shows the logo).
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; sandbox"),
    );
    h.insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("cross-origin"),
    );
    Ok(resp)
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
        assert_eq!(body["brand"]["colors"]["primary"], "#0f766e");
        assert!(
            body.get("secret_hash").is_none(),
            "no secret material is public"
        );

        let res = get(&app, &format!("/branding?client_id={id}")).await;
        assert_eq!(res.status, StatusCode::OK);
        assert_eq!(res.json()["display_name"], "Acme Notes");
        assert_eq!(res.json()["client_id"], id.as_str());

        let res = get(&app, "/clients/no-such-client/branding").await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);
        let res = get(&app, "/branding?client_id=no-such-client").await;
        assert_eq!(
            res.status,
            StatusCode::OK,
            "an unknown app gets the deployment's brand"
        );
        assert!(res.json().get("client_id").is_none());

        state.storage.clients().delete(&id).await.unwrap();
    }
}
