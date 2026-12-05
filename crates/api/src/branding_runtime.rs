//! The brand in use: the deployment's layer cached in memory, apps' layers read per page, and the
//! product name pushed to everything that writes it (emails, SMS, the passkey prompt).
//!
//! [`apply`] reads the deployment row and hands the result to the running services. It runs at
//! boot, after every console write on the instance that made it, and on every instance when
//! [`spawn_refresh`]'s poll sees the row's version move, so a change reaches every instance
//! within [`POLL_EVERY`]. The hosted pages' HTML is built per request from the cached layer
//! (`brand_page`), so it changes with it.

use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use lullaby_common::branding::texts::{effective_texts, texts_for_locale, Texts};
use lullaby_common::branding::{
    css, is_https_url, AppLayer, AppMetadata, BrandLook, BrandSettings, OrgLayer, ResolvedBrand,
};
use lullaby_common::{EmailLook, OAuthClient};
use lullaby_storage::branding::StoredBrand;

use crate::AppState;

/// How often each instance checks whether the deployment's branding changed.
pub const POLL_EVERY: Duration = Duration::from_secs(10);

/// The deployment brand of this instance.
pub struct BrandRuntime {
    deployment: RwLock<Arc<StoredBrand>>,
    version: Mutex<Option<i64>>,
    /// Serialises [`apply`]: a poll and a write never interleave.
    applying: tokio::sync::Mutex<()>,
}

impl Default for BrandRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl BrandRuntime {
    /// Nothing read yet: config's `[branding]` only.
    pub fn new() -> Self {
        Self {
            deployment: RwLock::new(Arc::new(StoredBrand::default())),
            version: Mutex::new(None),
            applying: tokio::sync::Mutex::new(()),
        }
    }

    /// The deployment's stored layer as the last [`apply`] left it.
    pub fn deployment(&self) -> Arc<StoredBrand> {
        match self.deployment.read() {
            Ok(g) => Arc::clone(&g),
            Err(p) => Arc::clone(&p.into_inner()),
        }
    }

    fn set(&self, stored: StoredBrand) {
        let version = stored.version;
        let next = Arc::new(stored);
        match self.deployment.write() {
            Ok(mut g) => *g = next,
            Err(p) => *p.into_inner() = next,
        }
        match self.version.lock() {
            Ok(mut g) => *g = Some(version),
            Err(p) => *p.into_inner() = Some(version),
        }
    }

    fn version(&self) -> Option<i64> {
        match self.version.lock() {
            Ok(g) => *g,
            Err(p) => *p.into_inner(),
        }
    }
}

/// Whether this is a development deployment (`DEPLOYMENT_NAME` unset or `development`), where an
/// app's links and images may also be plain `http` on loopback.
pub fn is_development(state: &AppState) -> bool {
    state.config.deployment.effective_name() == lullaby_common::config::DeploymentName::Development
}

/// Whether `raw` may be an app's or a brand's link or image on this deployment: https, the
/// deployment's own origin, an uploaded asset, or (development only) http on loopback. The one
/// rule for saving these addresses and for serving them
/// ([`lullaby_common::html::is_safe_display_page_url`]).
pub fn display_url_ok(state: &AppState, raw: &str) -> bool {
    lullaby_common::html::is_safe_display_page_url(
        raw,
        &state.config.email.base_url,
        is_development(state),
    )
}

/// `value` when [`display_url_ok`] allows it. A refused value (saved before the check, or
/// written around the API) is dropped and logged by field and client, never by value.
pub fn served_url(
    state: &AppState,
    client_id: &str,
    field: &'static str,
    value: Option<String>,
) -> Option<String> {
    let value = value.filter(|v| !v.trim().is_empty())?;
    if display_url_ok(state, &value) {
        return Some(value);
    }
    tracing::warn!(client_id, field, "stored app address refused; not served");
    None
}

/// What an app's registration says about its look. A link or image [`display_url_ok`] refuses is
/// left out, so the layer below shows through (the older columns were never checked).
pub fn metadata_of(state: &AppState, client: &OAuthClient) -> AppMetadata {
    let checked = |v: &Option<String>| {
        v.as_ref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && display_url_ok(state, s))
    };
    let colour = |v: &Option<String>| {
        v.as_deref()
            .and_then(lullaby_common::branding::color::normalize_hex)
    };
    AppMetadata {
        client_id: client.id.clone(),
        name: client.name.clone(),
        look: BrandLook {
            logo_url: checked(&client.logo_url),
            icon_url: checked(&client.favicon_url),
            primary_color: colour(&client.primary_color),
            background_color: colour(&client.background_color),
            accent_color: colour(&client.accent_color),
            login_message: client
                .login_message
                .as_ref()
                .map(|m| m.trim().chars().take(280).collect::<String>())
                .filter(|m| !m.is_empty() && !m.contains(['<', '>'])),
            privacy_url: checked(&client.privacy_policy_url),
            terms_url: checked(&client.terms_url),
            ..BrandLook::default()
        },
        custom_css_url: client
            .custom_css_url
            .as_ref()
            .filter(|u| is_https_url(u))
            .cloned(),
    }
}

/// The brand of a page: the deployment's, and the app's when `client_id` names one (an unknown
/// id is the deployment's brand). `wanted` are the languages the browser asks for.
pub async fn resolve(
    state: &AppState,
    client_id: Option<&str>,
    wanted: &[String],
) -> lullaby_common::Result<ResolvedBrand> {
    let deployment = state.brand.deployment();
    let app = app_layer(state, client_id).await?;
    Ok(resolve_with(state, &deployment, app.as_ref(), wanted))
}

/// The brand of an organization-scoped page: the deployment's, the app's when `client_id` names
/// one, and on top the organization's when `organization` (an id or a slug) names an active one.
pub async fn resolve_for(
    state: &AppState,
    client_id: Option<&str>,
    organization: Option<&str>,
    wanted: &[String],
) -> lullaby_common::Result<ResolvedBrand> {
    let org = match organization {
        Some(o) => org_layer(state, o).await?,
        None => None,
    };
    let Some(org) = org else {
        return resolve(state, client_id, wanted).await;
    };
    let deployment = state.brand.deployment();
    let app = app_layer(state, client_id).await?;
    Ok(resolve_layers_with(
        state,
        &deployment,
        app.as_ref(),
        Some(&org),
        wanted,
    ))
}

/// The branding layer of the organization `key` names (a UUID or a slug), if it is active.
pub async fn org_layer(state: &AppState, key: &str) -> lullaby_common::Result<Option<OrgLayer>> {
    let key = key.trim();
    if key.is_empty() || key.len() > 64 {
        return Ok(None);
    }
    let store = state.storage.organizations();
    let org = match uuid::Uuid::parse_str(key) {
        Ok(id) => store.get_organization(id).await?,
        Err(_)
            if key
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') =>
        {
            store.get_organization_by_slug(key).await?
        }
        Err(_) => None,
    };
    let Some(o) = org.filter(|o| o.status == lullaby_common::OrganizationStatus::Active) else {
        return Ok(None);
    };
    let mut settings = org_settings(&o.branding);
    settings.scales = store
        .branding_scales(o.id)
        .await?
        .and_then(|v| serde_json::from_value(v).ok());
    Ok(Some(OrgLayer {
        organization_id: o.id.to_string(),
        slug: o.slug.clone(),
        settings,
        name: o.name,
    }))
}

/// The organization's stored branding (`organizations.branding`) as settings: only the
/// organization's fields, and nothing from a value that is not an object of them.
pub fn org_settings(raw: &serde_json::Value) -> BrandSettings {
    let parsed: BrandSettings = serde_json::from_value(raw.clone()).unwrap_or_default();
    BrandSettings {
        product_name: parsed.product_name,
        look: parsed.look.organization_part(),
        ..BrandSettings::default()
    }
}

async fn app_layer(
    state: &AppState,
    client_id: Option<&str>,
) -> lullaby_common::Result<Option<AppLayer>> {
    Ok(
        match client_id.filter(|id| !id.is_empty() && id.len() <= 255) {
            Some(id) => match state.storage.clients().get(id).await? {
                Some(client) => Some(AppLayer {
                    metadata: metadata_of(state, &client),
                    settings: state
                        .storage
                        .branding()
                        .client(id)
                        .await?
                        .map(|r| r.settings),
                }),
                None => None,
            },
            None => None,
        },
    )
}

/// [`resolve_with`] with an organization's layer on top.
pub fn resolve_layers_with(
    state: &AppState,
    deployment: &StoredBrand,
    app: Option<&AppLayer>,
    org: Option<&OrgLayer>,
    wanted: &[String],
) -> ResolvedBrand {
    let locale = lullaby_common::i18n::pick(wanted, &state.config.branding.default_locale);
    let mut brand = ResolvedBrand::resolve_layers(
        &state.config.branding,
        Some(&deployment.settings),
        app,
        org,
        texts_for_locale(&deployment.texts, locale, wanted),
    );
    brand.locale = locale.to_string();
    let dropped = brand.retain_urls(|u| display_url_ok(state, u));
    if !dropped.is_empty() {
        tracing::warn!(
            client_id = brand.client_id.as_deref().unwrap_or(""),
            organization_id = brand.organization_id.as_deref().unwrap_or(""),
            fields = ?dropped,
            "stored brand addresses refused; not served"
        );
    }
    brand
}

/// [`resolve`] from layers already read.
pub fn resolve_with(
    state: &AppState,
    deployment: &StoredBrand,
    app: Option<&AppLayer>,
    wanted: &[String],
) -> ResolvedBrand {
    resolve_layers_with(state, deployment, app, None, wanted)
}

/// The deployment's product name now: the console's, else `[branding]`.
pub fn product_name(state: &AppState) -> String {
    resolve_with(state, &state.brand.deployment(), None, &[]).product_name
}

/// An address mail clients can load: an https URL as it is, an uploaded asset under the public
/// origin of the hosted pages.
fn absolute(url: &str, base_url: &str) -> Option<String> {
    if is_https_url(url) {
        return Some(url.to_string());
    }
    let base = base_url.trim_end_matches('/');
    (css::is_asset_path(url) && !base.is_empty()).then(|| format!("{base}{url}"))
}

/// How mails look for the deployment's brand.
pub fn email_look(state: &AppState, brand: &ResolvedBrand, texts: &Texts) -> EmailLook {
    EmailLook::from_scales(
        &brand.scales,
        &brand.font_stack,
        brand.font.display_stack(),
        brand.corners.radius_factor(),
        brand
            .logo_url
            .as_deref()
            .and_then(|u| absolute(u, &state.config.email.base_url)),
        effective_texts(texts, &[]),
    )
}

/// Read the deployment's branding and hand it to the services. An error is a read that failed:
/// nothing is changed then.
pub async fn apply(state: &AppState) -> lullaby_common::Result<()> {
    let _one_at_a_time = state.brand.applying.lock().await;
    let stored = state.storage.branding().deployment().await?;
    let brand = resolve_with(state, &stored, None, &[]);
    state.email_service.set_brand(
        &brand.product_name,
        Some(email_look(state, &brand, &stored.texts)),
    );
    state.sms_service.set_product_name(&brand.product_name);
    if state.config.webauthn.rp_name_follows_brand {
        if let Err(e) = state.webauthn.set_rp_name(&brand.product_name) {
            tracing::error!(error = %e, "Passkey name could not follow the brand; keeping the one in use");
        }
    }
    state.brand.set(stored);
    Ok(())
}

/// [`apply`] when the row's version moved since the last one. Errors are logged.
pub async fn apply_if_changed(state: &AppState) {
    let now = match state.storage.branding().deployment_version().await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "Branding: could not read the version");
            return;
        }
    };
    if state.brand.version() == Some(now) {
        return;
    }
    if let Err(e) = apply(state).await {
        tracing::warn!(error = %e, "Branding: reload failed; keeping the brand in use");
    } else {
        tracing::info!("Branding reloaded");
    }
}

/// Poll the version every [`POLL_EVERY`] until `shutdown` turns true.
pub fn spawn_refresh(
    state: AppState,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(POLL_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = tick.tick() => apply_if_changed(&state).await,
            }
        }
    })
}
