//! The access catalog, for platform administrators: which global roles, organization scopes and
//! organization template roles exist (`lullaby_storage::access_catalog` holds the rules). Behind
//! `admin_middleware` (the browser session); reading needs the console Read-only role, every write
//! the Admin role and a `console_access_catalog_change` step-up proof, spent by a layer in
//! `routes.rs`. Every write is audited (`AccessCatalog.*`).
//!
//! Global roles (names apps read from the token's `global_roles`):
//! - `GET    /admin/global-roles`
//! - `POST   /admin/global-roles` `{name, display_name?, description?}`
//! - `PUT    /admin/global-roles/:name` `{display_name?, description?}` (the name never changes)
//! - `DELETE /admin/global-roles/:name`: `409 built_in` for a seeded role, `409 role_in_use`
//!   (with `holders`) while an account holds it. Revoking is the caller's step: deleting never
//!   takes a role from anyone.
//!
//! Organization scopes (the permission vocabulary of organizations):
//! - `GET    /admin/organization-scopes`
//! - `POST   /admin/organization-scopes` `{name, description?}`; `org:` names are Lullaby's own
//! - `PUT    /admin/organization-scopes/:name` `{description}`
//! - `DELETE /admin/organization-scopes/:name`: `409 built_in` for Lullaby's five, `409
//!   scope_in_use` while a custom role carries it. Template roles that hold it lose it.
//!
//! Organization roles (the template every organization uses, whatever its kind):
//! - `GET    /admin/organization-roles`
//! - `POST   /admin/organization-roles` `{name, display_name, description?, scopes}`
//! - `PUT    /admin/organization-roles/:name` `{display_name?, description?, scopes?}`; `scopes`
//!   replaces the whole set. `owner` keeps every built-in scope (`409 owner_scope_required`).
//! - `DELETE /admin/organization-roles/:name`: `409 built_in` for owner, admin and member, `409
//!   role_in_use` (with `holders` and `references`) while a seat holds it or an auto-join rule,
//!   a directory group mapping or a pending invitation names it.

use axum::{
    extract::{rejection::JsonRejection, Path, State},
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use lullaby_common::audit::{key as audit_key, AuditActor, AuditEvent, AuditTarget};
use lullaby_storage::access_catalog::{
    CatalogError, GlobalRole, OrgScope, RoleChange, TemplateRole,
};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use super::console_audit;
use crate::error::ApiError;
use crate::AppState;

fn coded(status: StatusCode, code: &'static str, message: &str) -> ApiError {
    ApiError::coded(status, code, message)
}

fn invalid_request() -> ApiError {
    coded(
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "The request body is not valid",
    )
}

/// What a store refusal means to the caller. `kind` is `role` or `scope`, for the not-found and
/// name messages.
fn refusal(e: CatalogError, kind: &'static str) -> ApiError {
    use StatusCode as S;
    let scope = kind == "scope";
    match e {
        CatalogError::InvalidName if scope => coded(
            S::BAD_REQUEST,
            "invalid_scope_name",
            "A scope name is lowercase words joined by colons, like projects:write",
        ),
        CatalogError::InvalidName => coded(
            S::BAD_REQUEST,
            "invalid_role_name",
            "A role name is 2 to 40 lowercase letters, digits, - or _, starting with a letter",
        ),
        CatalogError::ReservedName if scope => coded(
            S::BAD_REQUEST,
            "reserved_name",
            "Scope names starting with org: are reserved",
        ),
        CatalogError::ReservedName => coded(
            S::BAD_REQUEST,
            "reserved_name",
            "Role names starting with custom are reserved",
        ),
        CatalogError::InvalidDisplayName => coded(
            S::BAD_REQUEST,
            "invalid_display_name",
            "A display name is 1 to 60 characters",
        ),
        CatalogError::InvalidDescription => coded(
            S::BAD_REQUEST,
            "invalid_description",
            "A description is at most 300 characters on one line",
        ),
        CatalogError::Exists if scope => {
            coded(S::CONFLICT, "scope_exists", "That scope exists already")
        }
        CatalogError::Exists => coded(S::CONFLICT, "role_exists", "That role exists already"),
        CatalogError::NotFound if scope => {
            coded(S::NOT_FOUND, "scope_not_found", "No such scope")
        }
        CatalogError::NotFound => coded(S::NOT_FOUND, "role_not_found", "No such role"),
        CatalogError::BuiltIn => coded(
            S::CONFLICT,
            "built_in",
            "Built-in roles and scopes cannot be deleted",
        ),
        CatalogError::Full => coded(
            S::CONFLICT,
            "catalog_full",
            "The most roles or scopes of this kind are defined already",
        ),
        CatalogError::UnknownScope(name) => {
            coded(S::BAD_REQUEST, "unknown_scope", "No such scope").with_field("scope", name)
        }
        CatalogError::TooManyScopes => coded(
            S::BAD_REQUEST,
            "too_many_scopes",
            "A role holds at most 50 scopes",
        ),
        CatalogError::OwnerScopeRequired(name) => coded(
            S::CONFLICT,
            "owner_scope_required",
            "The owner role always holds every built-in scope",
        )
        .with_field("scope", name),
        CatalogError::RoleInUse {
            holders,
            references,
        } => coded(
            S::CONFLICT,
            "role_in_use",
            "The role is still held or handed out; take it away first",
        )
        .with_field("holders", holders)
        .with_field("references", references),
        CatalogError::ScopeInUse {
            scope,
            custom_roles,
        } => coded(
            S::CONFLICT,
            "scope_in_use",
            "Custom roles carry this scope; they need it to stay on a template role",
        )
        .with_field("scope", scope)
        .with_field("custom_roles", custom_roles),
        CatalogError::RoleDelegated => coded(
            S::CONFLICT,
            "role_delegated",
            "A directory group or a pending invitation hands out this role, so it cannot gain an administrative scope",
        ),
        CatalogError::Storage(e) => ApiError::internal_from(e),
    }
}

fn global_role_view(r: &GlobalRole) -> serde_json::Value {
    json!({
        "name": r.name,
        "display_name": r.display_name,
        "description": r.description,
        "built_in": r.built_in,
        "holders": r.holders,
        "created_at": r.created_at,
    })
}

fn template_role_view(r: &TemplateRole) -> serde_json::Value {
    json!({
        "name": r.name,
        "display_name": r.display_name,
        "description": r.description,
        "built_in": r.built_in,
        "scopes": r.scopes,
        "holders": r.holders,
        "created_at": r.created_at,
    })
}

fn scope_view(s: &OrgScope) -> serde_json::Value {
    json!({
        "name": s.name,
        "description": s.description,
        "built_in": s.built_in,
        "roles": s.roles,
        "custom_roles": s.custom_roles,
        "created_at": s.created_at,
    })
}

async fn audit(
    state: &AppState,
    headers: &HeaderMap,
    admin: Uuid,
    key: &str,
    target: (&str, &str),
    metadata: serde_json::Value,
) {
    let event = AuditEvent::new(key)
        .actor(AuditActor::admin(admin))
        .target(AuditTarget::new(target.0, target.1))
        .metadata(metadata);
    console_audit::record(state, console_audit::with_request(event, headers)).await;
}

/// `description` as sent: absent leaves it alone, `null` or `""` clears it.
fn description_change(raw: &Option<Option<String>>) -> Option<Option<&str>> {
    raw.as_ref().map(|d| d.as_deref())
}

/// Distinguishes an absent field from an explicit `null`.
fn some_option<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

fn changed_fields(display_name: bool, description: bool, scopes: bool) -> Vec<&'static str> {
    [
        (display_name, "display_name"),
        (description, "description"),
        (scopes, "scopes"),
    ]
    .into_iter()
    .filter(|(on, _)| *on)
    .map(|(_, name)| name)
    .collect()
}

// ── Global roles ────────────────────────────────────────────────────────────

/// GET /admin/global-roles
pub async fn list_global_roles(
    State(state): State<AppState>,
    Extension(_admin): Extension<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let roles = state
        .storage
        .access_catalog()
        .list_global_roles()
        .await
        .map_err(|e| refusal(e, "role"))?;
    let roles: Vec<_> = roles.iter().map(global_role_view).collect();
    Ok(Json(json!({ "roles": roles })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateGlobalRole {
    pub name: String,
    pub display_name: Option<String>,
    pub description: Option<String>,
}

/// POST /admin/global-roles
pub async fn create_global_role(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    parsed: Result<Json<CreateGlobalRole>, JsonRejection>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let Json(body) = parsed.map_err(|_| invalid_request())?;
    let display_name = body.display_name.as_deref().unwrap_or(&body.name);
    let role = state
        .storage
        .access_catalog()
        .create_global_role(&body.name, display_name, body.description.as_deref())
        .await
        .map_err(|e| refusal(e, "role"))?;
    audit(
        &state,
        &headers,
        admin,
        audit_key::ACCESS_CATALOG_GLOBAL_ROLE_CREATED,
        ("global_role", &role.name),
        json!({ "display_name": role.display_name }),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "role": global_role_view(&role) })),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateRole {
    pub display_name: Option<String>,
    #[serde(default, deserialize_with = "some_option")]
    pub description: Option<Option<String>>,
    /// Template roles only.
    pub scopes: Option<Vec<String>>,
}

/// PUT /admin/global-roles/:name
pub async fn update_global_role(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    Path(name): Path<String>,
    parsed: Result<Json<UpdateRole>, JsonRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Json(body) = parsed.map_err(|_| invalid_request())?;
    if body.scopes.is_some() || (body.display_name.is_none() && body.description.is_none()) {
        return Err(invalid_request());
    }
    let change = RoleChange {
        display_name: body.display_name.as_deref(),
        description: description_change(&body.description),
        scopes: None,
    };
    let role = state
        .storage
        .access_catalog()
        .update_global_role(&name, &change)
        .await
        .map_err(|e| refusal(e, "role"))?;
    audit(
        &state,
        &headers,
        admin,
        audit_key::ACCESS_CATALOG_GLOBAL_ROLE_UPDATED,
        ("global_role", &role.name),
        json!({ "changed": changed_fields(body.display_name.is_some(), body.description.is_some(), false) }),
    )
    .await;
    Ok(Json(json!({ "role": global_role_view(&role) })))
}

/// DELETE /admin/global-roles/:name
pub async fn delete_global_role(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    state
        .storage
        .access_catalog()
        .delete_global_role(&name)
        .await
        .map_err(|e| refusal(e, "role"))?;
    audit(
        &state,
        &headers,
        admin,
        audit_key::ACCESS_CATALOG_GLOBAL_ROLE_DELETED,
        ("global_role", &name),
        json!({}),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

// ── Organization scopes ─────────────────────────────────────────────────────

/// GET /admin/organization-scopes
pub async fn list_scopes(
    State(state): State<AppState>,
    Extension(_admin): Extension<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let scopes = state
        .storage
        .access_catalog()
        .list_scopes()
        .await
        .map_err(|e| refusal(e, "scope"))?;
    let scopes: Vec<_> = scopes.iter().map(scope_view).collect();
    Ok(Json(json!({ "scopes": scopes })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateScope {
    pub name: String,
    #[serde(default)]
    pub description: String,
}

/// POST /admin/organization-scopes
pub async fn create_scope(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    parsed: Result<Json<CreateScope>, JsonRejection>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let Json(body) = parsed.map_err(|_| invalid_request())?;
    let scope = state
        .storage
        .access_catalog()
        .create_scope(&body.name, &body.description)
        .await
        .map_err(|e| refusal(e, "scope"))?;
    audit(
        &state,
        &headers,
        admin,
        audit_key::ACCESS_CATALOG_SCOPE_CREATED,
        ("organization_scope", &scope.name),
        json!({}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "scope": scope_view(&scope) })),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateScope {
    pub description: String,
}

/// PUT /admin/organization-scopes/:name
pub async fn update_scope(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    Path(name): Path<String>,
    parsed: Result<Json<UpdateScope>, JsonRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Json(body) = parsed.map_err(|_| invalid_request())?;
    let scope = state
        .storage
        .access_catalog()
        .update_scope(&name, &body.description)
        .await
        .map_err(|e| refusal(e, "scope"))?;
    audit(
        &state,
        &headers,
        admin,
        audit_key::ACCESS_CATALOG_SCOPE_UPDATED,
        ("organization_scope", &scope.name),
        json!({ "changed": ["description"] }),
    )
    .await;
    Ok(Json(json!({ "scope": scope_view(&scope) })))
}

/// DELETE /admin/organization-scopes/:name
pub async fn delete_scope(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    let deleted = state
        .storage
        .access_catalog()
        .delete_scope(&name)
        .await
        .map_err(|e| refusal(e, "scope"))?;
    audit(
        &state,
        &headers,
        admin,
        audit_key::ACCESS_CATALOG_SCOPE_DELETED,
        ("organization_scope", &name),
        json!({ "roles": deleted.roles }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

// ── Organization template roles ─────────────────────────────────────────────

/// GET /admin/organization-roles
pub async fn list_template_roles(
    State(state): State<AppState>,
    Extension(_admin): Extension<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let roles = state
        .storage
        .access_catalog()
        .list_template_roles()
        .await
        .map_err(|e| refusal(e, "role"))?;
    let roles: Vec<_> = roles.iter().map(template_role_view).collect();
    Ok(Json(json!({ "roles": roles })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateTemplateRole {
    pub name: String,
    pub display_name: String,
    pub description: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
}

/// POST /admin/organization-roles
pub async fn create_template_role(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    parsed: Result<Json<CreateTemplateRole>, JsonRejection>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let Json(body) = parsed.map_err(|_| invalid_request())?;
    let role = state
        .storage
        .access_catalog()
        .create_template_role(
            &body.name,
            &body.display_name,
            body.description.as_deref(),
            &body.scopes,
        )
        .await
        .map_err(|e| refusal(e, "role"))?;
    audit(
        &state,
        &headers,
        admin,
        audit_key::ACCESS_CATALOG_TEMPLATE_ROLE_CREATED,
        ("template_role", &role.name),
        json!({ "scopes": role.scopes }),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "role": template_role_view(&role) })),
    ))
}

/// PUT /admin/organization-roles/:name
pub async fn update_template_role(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    Path(name): Path<String>,
    parsed: Result<Json<UpdateRole>, JsonRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Json(body) = parsed.map_err(|_| invalid_request())?;
    if body.display_name.is_none() && body.description.is_none() && body.scopes.is_none() {
        return Err(invalid_request());
    }
    let change = RoleChange {
        display_name: body.display_name.as_deref(),
        description: description_change(&body.description),
        scopes: body.scopes.as_deref(),
    };
    let update = state
        .storage
        .access_catalog()
        .update_template_role(&name, &change)
        .await
        .map_err(|e| refusal(e, "role"))?;
    audit(
        &state,
        &headers,
        admin,
        audit_key::ACCESS_CATALOG_TEMPLATE_ROLE_UPDATED,
        ("template_role", &update.role.name),
        json!({
            "changed": changed_fields(
                body.display_name.is_some(),
                body.description.is_some(),
                body.scopes.is_some(),
            ),
            "added": update.added,
            "removed": update.removed,
        }),
    )
    .await;
    Ok(Json(json!({
        "role": template_role_view(&update.role),
        "added": update.added,
        "removed": update.removed,
    })))
}

/// DELETE /admin/organization-roles/:name
pub async fn delete_template_role(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    let role = state
        .storage
        .access_catalog()
        .delete_template_role(&name)
        .await
        .map_err(|e| refusal(e, "role"))?;
    audit(
        &state,
        &headers,
        admin,
        audit_key::ACCESS_CATALOG_TEMPLATE_ROLE_DELETED,
        ("template_role", &name),
        json!({ "scopes": role.scopes }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}
