//! An organization's branding: its logos, icon, colours, the line above the card, its support
//! link and the name its sign-in shows (`lullaby_common::branding::ORG_LOOK_FIELDS`), stored in
//! `organizations.branding`. On an organization-scoped sign-in (the `organization` parameter on
//! `/authorize` and the hosted pages, an `/invite/<token>` page, the organization's SSO) it goes
//! on top of the app's and the deployment's (site/content/docs/operations/branding.mdx).
//!
//! - Console (`admin_middleware`, Admin): `GET`, `PUT {settings}` and `DELETE`
//!   `/admin/organizations/:org_id/branding`. `PUT` and `DELETE` spend a
//!   `console_branding_change` proof.
//! - Account center (`auth_middleware`): the same on `/organizations/:org_id/branding`, for a
//!   member holding `org:settings:write` on the organization (or a platform admin by console
//!   power).
//!
//! Audit: `Branding.Organization.Updated` (the changed field names, never values) and
//! `Branding.Organization.Reset`.

use axum::{
    extract::{rejection::JsonRejection, Path, State},
    http::HeaderMap,
    Extension, Json,
};
use chrono::{DateTime, Utc};
use lullaby_common::audit::{key as audit_key, AuditActor, AuditEvent, AuditTarget};
use lullaby_common::branding::{
    contrast_warnings, BrandProblem, BrandSettings, ContrastWarning, OrgLayer, ResolvedBrand,
    ORG_LOOK_FIELDS,
};
use lullaby_common::OrganizationStatus;
use serde::Serialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::branding_admin::{check_assets_exist, invalid, object, parse_settings};
use crate::branding_runtime;
use crate::error::{ApiError, ErrorCode};
use crate::AppState;

/// What the console and the account center show for an organization's branding.
#[derive(Debug, Serialize)]
pub struct OrgBrandingView {
    pub organization_id: Uuid,
    pub organization_name: String,
    /// What the organization set (only its fields).
    pub settings: BrandSettings,
    /// The fields an organization may set.
    pub fields: &'static [&'static str],
    /// The deployment's brand underneath (what an unset field shows).
    pub inherited: ResolvedBrand,
    /// The brand of a sign-in for this organization with no app.
    pub resolved: ResolvedBrand,
    pub warnings: Vec<ContrastWarning>,
    pub updated_at: DateTime<Utc>,
}

fn not_found() -> ApiError {
    ApiError::from_code(ErrorCode::OrganizationNotFound, "Organization not found")
}

async fn view(state: &AppState, org_id: Uuid) -> Result<OrgBrandingView, ApiError> {
    let org = state
        .storage
        .organizations()
        .get_organization(org_id)
        .await?
        .ok_or_else(not_found)?;
    let settings = branding_runtime::org_settings(&org.branding);
    let deployment = state.brand.deployment();
    let inherited = branding_runtime::resolve_with(state, &deployment, None, &[]);
    let layer = OrgLayer {
        organization_id: org.id.to_string(),
        slug: org.slug.clone(),
        name: org.name.clone(),
        settings: settings.clone(),
    };
    let resolved =
        branding_runtime::resolve_layers_with(state, &deployment, None, Some(&layer), &[]);
    Ok(OrgBrandingView {
        organization_id: org.id,
        organization_name: org.name,
        settings,
        fields: ORG_LOOK_FIELDS,
        warnings: contrast_warnings(&resolved),
        inherited,
        resolved,
        updated_at: org.updated_at,
    })
}

/// The `settings` of a save body, holding only the organization's fields (and `product_name`,
/// the name its sign-in shows), each valid.
async fn checked_settings(
    state: &AppState,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<BrandSettings, ApiError> {
    let obj = object(body, &["settings"])?;
    let raw = obj.get("settings");
    if let Some(fields) = raw.and_then(Value::as_object) {
        let foreign: Vec<BrandProblem> = fields
            .keys()
            .filter(|k| k.as_str() != "product_name" && !ORG_LOOK_FIELDS.contains(&k.as_str()))
            .map(|k| BrandProblem {
                field: k.clone(),
                message: "An organization's branding cannot set this".into(),
            })
            .collect();
        if !foreign.is_empty() {
            return Err(invalid(foreign));
        }
    }
    let settings = parse_settings(raw, true).map_err(invalid)?;
    check_assets_exist(state, &settings.look).await?;
    Ok(BrandSettings {
        product_name: settings.product_name.filter(|n| !n.is_empty()),
        look: settings.look.organization_part(),
        ..Default::default()
    })
}

/// Save `settings` as the organization's branding and audit it.
async fn save(
    state: &AppState,
    headers: &HeaderMap,
    actor: AuditActor,
    org_id: Uuid,
    settings: BrandSettings,
) -> Result<OrgBrandingView, ApiError> {
    let store = state.storage.organizations();
    let org = store
        .get_organization(org_id)
        .await?
        .filter(|o| o.status != OrganizationStatus::Archived)
        .ok_or_else(not_found)?;
    let before = branding_runtime::org_settings(&org.branding);
    let layer = OrgLayer {
        organization_id: org.id.to_string(),
        slug: org.slug.clone(),
        name: org.name.clone(),
        settings: settings.clone(),
    };
    let resolved = branding_runtime::resolve_layers_with(
        state,
        &state.brand.deployment(),
        None,
        Some(&layer),
        &[],
    );
    let mut settings = settings;
    super::branding_admin::prepare_layer(&mut settings, &resolved, None)?;
    let value = serde_json::to_value(&settings).map_err(ApiError::internal_from)?;
    if !store.set_branding(org_id, &value).await? {
        return Err(not_found());
    }
    let scales = serde_json::to_value(&settings.scales).map_err(ApiError::internal_from)?;
    store
        .set_branding_scales(org_id, Some(&scales).filter(|v| !v.is_null()))
        .await?;
    let mut changed: Vec<&str> = settings.look.changed_fields(&before.look);
    if settings.product_name != before.product_name {
        changed.insert(0, "product_name");
    }
    record(
        state,
        headers,
        actor,
        audit_key::BRANDING_ORGANIZATION_UPDATED,
        org_id,
        json!({ "organization_id": org_id, "changed": changed }),
    )
    .await;
    view(state, org_id).await
}

async fn reset(
    state: &AppState,
    headers: &HeaderMap,
    actor: AuditActor,
    org_id: Uuid,
) -> Result<OrgBrandingView, ApiError> {
    let store = state.storage.organizations();
    store
        .get_organization(org_id)
        .await?
        .ok_or_else(not_found)?;
    if !store.set_branding(org_id, &json!({})).await? {
        return Err(not_found());
    }
    store.set_branding_scales(org_id, None).await?;
    record(
        state,
        headers,
        actor,
        audit_key::BRANDING_ORGANIZATION_RESET,
        org_id,
        json!({ "organization_id": org_id }),
    )
    .await;
    view(state, org_id).await
}

async fn record(
    state: &AppState,
    headers: &HeaderMap,
    actor: AuditActor,
    key: &str,
    org_id: Uuid,
    metadata: Value,
) {
    let mut event = AuditEvent::new(key)
        .actor(actor)
        .target(AuditTarget::new("organization", org_id.to_string()))
        .metadata(metadata);
    event.organization_id = Some(org_id);
    super::console_audit::record(state, super::console_audit::with_request(event, headers)).await;
}

// ---- console ----

/// GET /admin/organizations/:org_id/branding
pub async fn admin_get_org_branding(
    State(state): State<AppState>,
    Path(org_id): Path<Uuid>,
) -> Result<Json<OrgBrandingView>, ApiError> {
    Ok(Json(view(&state, org_id).await?))
}

/// PUT /admin/organizations/:org_id/branding
pub async fn admin_save_org_branding(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
    headers: HeaderMap,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Json<OrgBrandingView>, ApiError> {
    let settings = checked_settings(&state, body).await?;
    let done = save(&state, &headers, AuditActor::admin(admin), org_id, settings).await?;
    tracing::info!(user_id = %admin, organization_id = %org_id, "Organization branding saved");
    Ok(Json(done))
}

/// DELETE /admin/organizations/:org_id/branding
pub async fn admin_reset_org_branding(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Json<OrgBrandingView>, ApiError> {
    Ok(Json(
        reset(&state, &headers, AuditActor::admin(admin), org_id).await?,
    ))
}

// ---- account center ----

/// GET /organizations/:org_id/branding
pub async fn get_org_branding(
    State(state): State<AppState>,
    Extension(caller): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
) -> Result<Json<OrgBrandingView>, ApiError> {
    super::organizations::require_settings_write(&state, caller, org_id).await?;
    Ok(Json(view(&state, org_id).await?))
}

/// PUT /organizations/:org_id/branding
pub async fn save_org_branding(
    State(state): State<AppState>,
    Extension(caller): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
    headers: HeaderMap,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Json<OrgBrandingView>, ApiError> {
    super::organizations::require_settings_write(&state, caller, org_id).await?;
    let settings = checked_settings(&state, body).await?;
    let actor = actor_for(&state, caller).await;
    let done = save(&state, &headers, actor, org_id, settings).await?;
    tracing::info!(user_id = %caller, organization_id = %org_id, "Organization branding saved");
    Ok(Json(done))
}

/// DELETE /organizations/:org_id/branding
pub async fn reset_org_branding(
    State(state): State<AppState>,
    Extension(caller): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Json<OrgBrandingView>, ApiError> {
    super::organizations::require_settings_write(&state, caller, org_id).await?;
    let actor = actor_for(&state, caller).await;
    Ok(Json(reset(&state, &headers, actor, org_id).await?))
}

/// The audit actor of an account-center call: `admin` when the caller acts by platform-admin
/// power, else the member (`user`).
async fn actor_for(state: &AppState, caller: Uuid) -> AuditActor {
    let event = super::console_audit::org_route_event(
        state,
        AuditEvent::new(audit_key::BRANDING_ORGANIZATION_UPDATED).actor(AuditActor::user(caller)),
    )
    .await;
    event.actor.unwrap_or_else(|| AuditActor::user(caller))
}
