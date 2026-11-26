//! JWT template console routes (Wave 4, T3; design Item 2, "Routes"). All four are under
//! `/admin` (`admin_middleware`, the browser session, console Admin role), so they are
//! rate limited with the other console routes.
//!
//! - `GET    /admin/clients/:client_id/jwt-template`: the saved template and its `version` (0 when
//!   there is none), and the limits the console enforces on its own form.
//! - `PUT    /admin/clients/:client_id/jwt-template` `{claims, expected_version}`: create (0) or
//!   replace (the version read) the template. Step-up `ClientChange`, the same proof as changing
//!   the client. `409 template_version_mismatch` (with `current_version`) when it changed since.
//! - `DELETE /admin/clients/:client_id/jwt-template[?expected_version=n]`: same proof.
//! - `POST   /admin/clients/:client_id/jwt-template/preview` `{user_id, org_id?, claims?}`: renders
//!   the draft `claims`, or the saved template when none is sent, for that person (and the
//!   organization when they are an active member) exactly as a token would carry it, and saves
//!   nothing. It reads the person's public metadata, so each successful call is audited
//!   (`JwtTemplate.Previewed`, ids only).
//!
//! Errors are coded: `template_invalid` (400, with `field` and `reason`), `template_too_large`
//! (400), `template_version_mismatch` (409), `template_not_found`, `client_not_found`,
//! `user_not_found` (404). Neither an answer nor an audit event carries a claim value, and none
//! echoes what was sent.

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use chrono::{DateTime, Utc};
use lullaby_common::audit::{key as audit_key, AuditActor, AuditEvent, AuditTarget};
use lullaby_common::jwt_template::{
    JwtTemplate, TemplateError, MAX_CLAIMS, MAX_CUSTOM_BYTES, MAX_DOCUMENT_BYTES,
    MAX_LITERAL_CHARS, MAX_RESOLVED_BYTES,
};
use lullaby_storage::jwt_templates::{DeleteOutcome, SaveError, StoredTemplate};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use super::claims::preview_template;
use super::console_audit;
use crate::error::ApiError;
use crate::AppState;

fn coded(status: StatusCode, code: &'static str, message: &str) -> ApiError {
    ApiError::coded(status, code, message)
}

fn mismatch(current: Option<i32>) -> ApiError {
    coded(
        StatusCode::CONFLICT,
        "template_version_mismatch",
        "The template changed since you read it; read it again and retry",
    )
    .with_field("current_version", current.unwrap_or(0))
}

fn invalid(error: TemplateError) -> ApiError {
    match error {
        TemplateError::TooLarge { .. } => coded(
            StatusCode::BAD_REQUEST,
            "template_too_large",
            "The template is over 4 KiB",
        )
        .with_field("max_bytes", MAX_DOCUMENT_BYTES),
        TemplateError::Invalid { field, reason } => coded(
            StatusCode::BAD_REQUEST,
            "template_invalid",
            "The template is not valid",
        )
        .with_field("field", field)
        .with_field("reason", reason),
    }
}

/// The client must exist: a template belongs to one.
async fn require_client(state: &AppState, client_id: &str) -> Result<(), ApiError> {
    match state.storage.clients().get(client_id).await {
        Ok(Some(_)) => Ok(()),
        Ok(None) => {
            Err(ApiError::not_found("client_not_found", "No such application").into_coded())
        }
        Err(e) => Err(ApiError::internal_from(e)),
    }
}

#[derive(Debug, Serialize)]
pub struct Limits {
    pub max_claims: usize,
    pub max_document_bytes: usize,
    pub max_literal_chars: usize,
    pub max_resolved_bytes: usize,
    pub max_custom_bytes: usize,
}

#[derive(Debug, Serialize)]
pub struct TemplateView {
    pub client_id: String,
    /// 0 when the application has no template; send it back as `expected_version`.
    pub version: i32,
    /// `{"claims": {...}}`, or `null` when there is none.
    pub template: Option<Value>,
    pub updated_by: Option<Uuid>,
    pub updated_at: Option<DateTime<Utc>>,
    pub limits: Limits,
}

fn limits() -> Limits {
    Limits {
        max_claims: MAX_CLAIMS,
        max_document_bytes: MAX_DOCUMENT_BYTES,
        max_literal_chars: MAX_LITERAL_CHARS,
        max_resolved_bytes: MAX_RESOLVED_BYTES,
        max_custom_bytes: MAX_CUSTOM_BYTES,
    }
}

fn view(client_id: &str, stored: Option<StoredTemplate>) -> TemplateView {
    match stored {
        Some(t) => TemplateView {
            client_id: client_id.to_string(),
            version: t.version,
            template: Some(json!({ "claims": t.claims })),
            updated_by: t.updated_by,
            updated_at: Some(t.updated_at),
            limits: limits(),
        },
        None => TemplateView {
            client_id: client_id.to_string(),
            version: 0,
            template: None,
            updated_by: None,
            updated_at: None,
            limits: limits(),
        },
    }
}

/// GET /admin/clients/:client_id/jwt-template
pub async fn get_template(
    State(state): State<AppState>,
    Extension(_admin): Extension<Uuid>,
    Path(client_id): Path<String>,
) -> Result<Json<TemplateView>, ApiError> {
    require_client(&state, &client_id).await?;
    let stored = state.storage.jwt_templates().get(&client_id).await?;
    Ok(Json(view(&client_id, stored)))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutBody {
    pub claims: Value,
    /// 0 to create, else the `version` that was read.
    pub expected_version: i32,
}

fn event(key: &str, admin: Uuid, client_id: &str, metadata: Value) -> AuditEvent {
    AuditEvent::new(key)
        .actor(AuditActor::admin(admin))
        .target(AuditTarget::new("client", client_id))
        .metadata(metadata)
}

/// PUT /admin/clients/:client_id/jwt-template
pub async fn put_template(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    Path(client_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<PutBody>,
) -> Result<Json<TemplateView>, ApiError> {
    require_client(&state, &client_id).await?;
    if body.expected_version < 0 {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "template_invalid",
            "expected_version is 0 or the version that was read",
        )
        .with_field("field", "expected_version")
        .with_field("reason", "invalid_value"));
    }
    // What is stored is the model's own normal form, not the text that was sent.
    let template = JwtTemplate::parse(&json!({ "claims": body.claims })).map_err(invalid)?;
    let saved = match state
        .storage
        .jwt_templates()
        .save(
            &client_id,
            &template.to_stored(),
            body.expected_version,
            Some(admin),
        )
        .await
    {
        Ok(saved) => saved,
        Err(SaveError::VersionMismatch { current }) => return Err(mismatch(current)),
        Err(SaveError::ClientNotFound) => {
            return Err(ApiError::not_found("client_not_found", "No such application").into_coded())
        }
        Err(SaveError::TooLarge) => return Err(invalid(TemplateError::TooLarge { bytes: 0 })),
        Err(SaveError::Storage(e)) => return Err(ApiError::internal_from(e)),
    };
    console_audit::record(
        &state,
        console_audit::with_request(
            event(
                audit_key::JWT_TEMPLATE_UPDATED,
                admin,
                &client_id,
                json!({ "version": saved.version, "claim_count": template.claims.len() }),
            ),
            &headers,
        ),
    )
    .await;
    tracing::info!(user_id = %admin, client_id = %client_id, version = saved.version, "JWT template saved");
    Ok(Json(view(&client_id, Some(saved))))
}

#[derive(Debug, Deserialize)]
pub struct DeleteQuery {
    pub expected_version: Option<i32>,
}

/// DELETE /admin/clients/:client_id/jwt-template
pub async fn delete_template(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    Path(client_id): Path<String>,
    Query(query): Query<DeleteQuery>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    require_client(&state, &client_id).await?;
    let store = state.storage.jwt_templates();
    // The version that is about to go, for the audit event.
    let current = store.get(&client_id).await?.map(|t| t.version);
    match store.delete(&client_id, query.expected_version).await? {
        DeleteOutcome::Deleted => {}
        DeleteOutcome::NotFound => {
            return Err(coded(
                StatusCode::NOT_FOUND,
                "template_not_found",
                "This application has no template",
            ))
        }
        DeleteOutcome::VersionMismatch => return Err(mismatch(current)),
    }
    console_audit::record(
        &state,
        console_audit::with_request(
            event(
                audit_key::JWT_TEMPLATE_DELETED,
                admin,
                &client_id,
                json!({ "version": current }),
            ),
            &headers,
        ),
    )
    .await;
    tracing::info!(user_id = %admin, client_id = %client_id, "JWT template deleted");
    Ok(Json(json!({ "deleted": true })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreviewBody {
    pub user_id: Uuid,
    pub org_id: Option<Uuid>,
    /// A draft to render instead of the saved template.
    pub claims: Option<Value>,
}

#[derive(Debug, Serialize)]
pub struct PreviewResponse {
    /// `draft` (the `claims` sent) or `saved`.
    pub template: &'static str,
    /// What the token's `lullaby.custom` would be; `null` when nothing renders or it was dropped.
    pub custom: Option<serde_json::Map<String, Value>>,
    /// The block was over 1,024 bytes or did not fit the token's size budget for this person.
    pub custom_truncated: bool,
    /// The person is an active member of `org_id`, so the `org` and `membership` sources read it.
    pub active_org: bool,
}

/// POST /admin/clients/:client_id/jwt-template/preview
pub async fn preview(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    Path(client_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<PreviewBody>,
) -> Result<Json<PreviewResponse>, ApiError> {
    require_client(&state, &client_id).await?;
    let (template, which) = match &body.claims {
        Some(claims) => (
            JwtTemplate::parse(&json!({ "claims": claims })).map_err(invalid)?,
            "draft",
        ),
        None => {
            let stored = state
                .storage
                .jwt_templates()
                .get(&client_id)
                .await?
                .ok_or_else(|| {
                    coded(
                        StatusCode::NOT_FOUND,
                        "template_not_found",
                        "This application has no template and no draft was sent",
                    )
                })?;
            // The same re-validation a mint does: a row written around the model is not rendered.
            let template = JwtTemplate::from_stored(&stored.claims).map_err(invalid)?;
            (template, "saved")
        }
    };
    if state.storage.users().get(body.user_id).await?.is_none() {
        return Err(ApiError::not_found("user_not_found", "No such user").into_coded());
    }
    let shown = preview_template(&state, body.user_id, body.org_id, &template).await;
    console_audit::record(
        &state,
        console_audit::with_request(
            event(
                audit_key::JWT_TEMPLATE_PREVIEWED,
                admin,
                &client_id,
                json!({ "draft": which == "draft", "org_id": body.org_id }),
            )
            .target(AuditTarget::new("user", body.user_id)),
            &headers,
        ),
    )
    .await;
    Ok(Json(PreviewResponse {
        template: which,
        custom: shown.custom,
        custom_truncated: shown.custom_truncated,
        active_org: shown.active_org,
    }))
}
