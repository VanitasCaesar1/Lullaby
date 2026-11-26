//! The developer scope registry, for platform administrators (Wave 4, M2; design Item 3).
//! Behind `admin_middleware` (the browser session, console Admin role).
//!
//! - `GET    /admin/developer-scopes`: every scope, retired ones included.
//! - `POST   /admin/developer-scopes` `{name, description?}`: register one. `409 scope_exists`,
//!   `400 invalid_scope_name`.
//! - `PUT    /admin/developer-scopes/:name` `{description?, retired?}`: change the description,
//!   retire (`retired: true`) or restore (`false`).
//! - `DELETE /admin/developer-scopes/:name`: retire. A scope is never removed: credentials that
//!   hold it keep the name, and a use intersects with the non-retired scopes.
//!
//! Registering a scope grants nothing by itself: it only widens what an organization's seat
//! holder may put on a new key or app. It is still a write to platform configuration, so every
//! write needs a `console_developer_scope_change` step-up proof (W9.1: a re-authentication for
//! every console write), spent by a layer in `routes.rs`. Every write is audited.

use axum::{
    extract::{rejection::JsonRejection, Path, State},
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use lullaby_common::audit::{key as audit_key, AuditActor, AuditEvent, AuditTarget};
use lullaby_storage::developer_scopes::{
    is_valid_name, DeveloperScope, ScopeError, MAX_DESCRIPTION_CHARS,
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

fn not_found() -> ApiError {
    coded(
        StatusCode::NOT_FOUND,
        "scope_not_found",
        "No such developer scope",
    )
}

fn view(s: &DeveloperScope) -> serde_json::Value {
    json!({
        "name": s.name,
        "description": s.description,
        "created_by": s.created_by,
        "created_at": s.created_at,
        "retired_at": s.retired_at,
    })
}

fn valid_description(raw: &str) -> Result<(), ApiError> {
    if raw.chars().count() > MAX_DESCRIPTION_CHARS || raw.chars().any(char::is_control) {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_description",
            "The description is too long",
        ));
    }
    Ok(())
}

async fn audit(
    state: &AppState,
    headers: &HeaderMap,
    admin: Uuid,
    key: &str,
    name: &str,
    metadata: serde_json::Value,
) {
    let event = AuditEvent::new(key)
        .actor(AuditActor::admin(admin))
        .target(AuditTarget::new("developer_scope", name))
        .metadata(metadata);
    console_audit::record(state, console_audit::with_request(event, headers)).await;
}

/// GET /admin/developer-scopes
pub async fn list(
    State(state): State<AppState>,
    Extension(_admin): Extension<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let scopes = state.storage.developer_scopes().list(true).await?;
    let scopes: Vec<serde_json::Value> = scopes.iter().map(view).collect();
    Ok(Json(json!({ "scopes": scopes })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateBody {
    pub name: String,
    #[serde(default)]
    pub description: String,
}

/// POST /admin/developer-scopes
pub async fn create(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    parsed: Result<Json<CreateBody>, JsonRejection>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let Json(request) = parsed.map_err(|_| invalid_request())?;
    if !is_valid_name(&request.name) {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_scope_name",
            "A scope name is lowercase words joined by colons, like events:read",
        ));
    }
    valid_description(&request.description)?;
    let scope = state
        .storage
        .developer_scopes()
        .create(&request.name, &request.description, admin)
        .await
        .map_err(|e| match e {
            ScopeError::Exists => coded(
                StatusCode::CONFLICT,
                "scope_exists",
                "That scope is registered already",
            ),
            ScopeError::InvalidName => coded(
                StatusCode::BAD_REQUEST,
                "invalid_scope_name",
                "A scope name is lowercase words joined by colons, like events:read",
            ),
            ScopeError::Storage(e) => ApiError::internal_from(e),
        })?;
    audit(
        &state,
        &headers,
        admin,
        audit_key::DEVELOPER_SCOPE_CREATED,
        &scope.name,
        json!({}),
    )
    .await;
    Ok((StatusCode::CREATED, Json(json!({ "scope": view(&scope) }))))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateBody {
    pub description: Option<String>,
    pub retired: Option<bool>,
}

/// PUT /admin/developer-scopes/:name
pub async fn update(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    Path(name): Path<String>,
    parsed: Result<Json<UpdateBody>, JsonRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Json(request) = parsed.map_err(|_| invalid_request())?;
    if request.description.is_none() && request.retired.is_none() {
        return Err(invalid_request());
    }
    if let Some(description) = &request.description {
        valid_description(description)?;
    }
    let scope = state
        .storage
        .developer_scopes()
        .update(&name, request.description.as_deref(), request.retired)
        .await?
        .ok_or_else(not_found)?;
    let mut changed = Vec::new();
    if request.description.is_some() {
        changed.push("description");
    }
    if request.retired.is_some() {
        changed.push("retired");
    }
    audit(
        &state,
        &headers,
        admin,
        audit_key::DEVELOPER_SCOPE_UPDATED,
        &scope.name,
        json!({ "changed": changed, "retired": scope.retired_at.is_some() }),
    )
    .await;
    Ok(Json(json!({ "scope": view(&scope) })))
}

/// DELETE /admin/developer-scopes/:name: retire.
pub async fn retire(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    let scope = state
        .storage
        .developer_scopes()
        .update(&name, None, Some(true))
        .await?
        .ok_or_else(not_found)?;
    audit(
        &state,
        &headers,
        admin,
        audit_key::DEVELOPER_SCOPE_UPDATED,
        &scope.name,
        json!({ "changed": ["retired"], "retired": true }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}
