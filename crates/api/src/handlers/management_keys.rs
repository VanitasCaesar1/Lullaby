//! `/admin/management-keys`: the Owner's console page for the admin API's bearer credentials
//! (site/content/docs/operations/management-api.mdx, `crate::management_keys` for how a key is checked).
//!
//! - `GET` lists every key (never a secret: the id, a display form and the last four).
//! - `POST {name, scopes, expires_in_days}` creates one and returns its secret once. It spends a
//!   step-up proof (`console_management_key_change`).
//! - `DELETE /:id` revokes one at once.
//!
//! Only a browser session reaches these routes: a key can never mint or revoke a key.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use chrono::{DateTime, Duration, Utc};
use lullaby_common::audit::{key as audit_key, AuditActor, AuditEvent, AuditTarget};
use lullaby_core::api_key::{self, SecretKind};
use lullaby_storage::management_keys::{
    CreateManagementKeyError, ManagementKey, NewManagementKey, RevokeManagementKeyOutcome,
    MAX_LIVE_MANAGEMENT_KEYS,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use super::console_guard::{ConsolePurpose, StepUp};
use crate::error::{ApiError, ErrorCode};
use crate::management_keys::{is_scope, SCOPES};
use crate::AppState;

/// A key lives 90 days unless the request asks otherwise; at most a year.
const DEFAULT_DAYS: i64 = 90;
const MAX_DAYS: i64 = 365;
/// Characters of the id kept in the display form.
const DISPLAY_ID_CHARS: usize = 6;

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ManagementKeyView {
    /// The lookup id inside the secret (not secret).
    pub id: String,
    /// `lsa_<marker>_<first six of the id>…<last four of the secret>`.
    pub display: String,
    pub name: String,
    pub scopes: Vec<String>,
    /// `active`, `expired` or `revoked`.
    pub status: &'static str,
    pub created_by: Uuid,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoked_by: Option<Uuid>,
}

fn view(state: &AppState, k: ManagementKey) -> ManagementKeyView {
    let short: String = k.id.chars().take(DISPLAY_ID_CHARS).collect();
    let status = if k.revoked_at.is_some() {
        "revoked"
    } else if k.expires_at <= Utc::now() {
        "expired"
    } else {
        "active"
    };
    ManagementKeyView {
        display: format!(
            "{}{}_{short}…{}",
            SecretKind::ManagementKey.prefix(),
            state.config.deployment.key_marker(),
            k.secret_hint
        ),
        status,
        id: k.id,
        name: k.name,
        scopes: k.scopes,
        created_by: k.created_by,
        created_at: k.created_at,
        expires_at: k.expires_at,
        last_used_at: k.last_used_at,
        revoked_at: k.revoked_at,
        revoked_by: k.revoked_by,
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ManagementScopeView {
    pub scope: &'static str,
    pub description: &'static str,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ManagementKeyList {
    pub keys: Vec<ManagementKeyView>,
    /// Every scope a key may hold, with what it allows.
    pub scopes: Vec<ManagementScopeView>,
}

/// `GET /admin/management-keys`
#[utoipa::path(
    get,
    path = "/admin/management-keys",
    tag = "management",
    responses((status = 200, description = "Every management key, newest first, and the scopes a key may hold", body = ManagementKeyList)),
)]
pub async fn list_management_keys(
    State(state): State<AppState>,
) -> Result<Json<ManagementKeyList>, ApiError> {
    let keys = state.storage.management_keys().list().await?;
    Ok(Json(ManagementKeyList {
        keys: keys.into_iter().map(|k| view(&state, k)).collect(),
        scopes: SCOPES
            .iter()
            .map(|(scope, description)| ManagementScopeView { scope, description })
            .collect(),
    }))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CreateManagementKey {
    /// 1 to 100 characters, for people: what the key is for.
    pub name: String,
    /// One or more of the management scopes.
    pub scopes: Vec<String>,
    /// 1 to 365; default 90.
    pub expires_in_days: Option<i64>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct CreatedManagementKey {
    /// The secret, shown this once: `lsa_<live|dev>_<id>.<secret>`.
    pub key: String,
    pub management_key: ManagementKeyView,
}

fn bad(code: ErrorCode, message: &str) -> ApiError {
    ApiError::from_code(code, message)
}

/// `POST /admin/management-keys`
#[utoipa::path(
    post,
    path = "/admin/management-keys",
    tag = "management",
    request_body = CreateManagementKey,
    responses(
        (status = 201, description = "The key and its secret, shown once", body = CreatedManagementKey),
        (status = 400, description = "invalid_name, invalid_scopes or invalid_expiry"),
        (status = 403, description = "step_up_required"),
        (status = 409, description = "management_key_limit: 50 live keys"),
    ),
)]
pub async fn create_management_key(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: HeaderMap,
    step_up: StepUp,
    Json(req): Json<CreateManagementKey>,
) -> Result<(StatusCode, Json<CreatedManagementKey>), ApiError> {
    let name = req.name.trim();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Err(bad(
            ErrorCode::InvalidName,
            "name must be 1 to 100 characters",
        ));
    }
    let mut scopes: Vec<String> = Vec::new();
    for scope in &req.scopes {
        if !is_scope(scope) {
            return Err(bad(
                ErrorCode::InvalidScopes,
                "scopes must be management scopes (see GET /admin/management-keys)",
            ));
        }
        if !scopes.contains(scope) {
            scopes.push(scope.clone());
        }
    }
    if scopes.is_empty() {
        return Err(bad(
            ErrorCode::InvalidScopes,
            "a key needs at least one scope",
        ));
    }
    let days = req.expires_in_days.unwrap_or(DEFAULT_DAYS);
    if !(1..=MAX_DAYS).contains(&days) {
        return Err(bad(
            ErrorCode::InvalidExpiry,
            "expires_in_days must be 1 to 365",
        ));
    }
    if state
        .storage
        .management_keys()
        .list()
        .await?
        .iter()
        .filter(|k| k.is_live(Utc::now()))
        .count() as i64
        >= MAX_LIVE_MANAGEMENT_KEYS
    {
        return Err(limit());
    }
    // Everything that can refuse comes first, so a refused create leaves the proof usable.
    step_up
        .require(&state, ConsolePurpose::ManagementKeyChange)
        .await?;

    let secret = api_key::generate(
        SecretKind::ManagementKey,
        state.config.deployment.key_marker(),
    );
    let key = state
        .storage
        .management_keys()
        .create(NewManagementKey {
            id: &secret.id,
            name,
            secret_hash: secret.secret_hash,
            secret_hint: &secret.hint,
            scopes: &scopes,
            created_by: admin_id,
            expires_at: Utc::now() + Duration::days(days),
        })
        .await
        .map_err(|e| match e {
            CreateManagementKeyError::LimitReached => limit(),
            CreateManagementKeyError::Duplicate => {
                ApiError::internal_from("management key id collision")
            }
            CreateManagementKeyError::Storage(e) => ApiError::from(e),
        })?;
    let event = AuditEvent::new(audit_key::MANAGEMENT_KEY_CREATED)
        .actor(AuditActor::admin(admin_id))
        .target(AuditTarget::new("management_key", &key.id))
        .metadata(json!({
            "management_key_id": key.id,
            "name": key.name,
            "scopes": key.scopes,
            "expires_at": key.expires_at,
        }));
    super::console_audit::record(&state, super::console_audit::with_request(event, &headers)).await;
    tracing::info!(admin_id = %admin_id, key_id = %key.id, "Management key created");
    Ok((
        StatusCode::CREATED,
        Json(CreatedManagementKey {
            key: secret.value,
            management_key: view(&state, key),
        }),
    ))
}

fn limit() -> ApiError {
    ApiError::from_code(
        ErrorCode::ManagementKeyLimit,
        format!("At most {MAX_LIVE_MANAGEMENT_KEYS} live management keys; revoke one first"),
    )
}

/// `DELETE /admin/management-keys/:id`
#[utoipa::path(
    delete,
    path = "/admin/management-keys/{id}",
    tag = "management",
    params(("id" = String, Path, description = "The key's id")),
    responses(
        (status = 204, description = "Revoked (or already revoked)"),
        (status = 404, description = "management_key_not_found"),
    ),
)]
pub async fn revoke_management_key(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    match state
        .storage
        .management_keys()
        .revoke(&id, admin_id)
        .await?
    {
        RevokeManagementKeyOutcome::Revoked => {
            let event = AuditEvent::new(audit_key::MANAGEMENT_KEY_REVOKED)
                .actor(AuditActor::admin(admin_id))
                .target(AuditTarget::new("management_key", &id))
                .metadata(json!({ "management_key_id": id }));
            super::console_audit::record(
                &state,
                super::console_audit::with_request(event, &headers),
            )
            .await;
            tracing::info!(admin_id = %admin_id, key_id = %id, "Management key revoked");
            Ok(StatusCode::NO_CONTENT)
        }
        RevokeManagementKeyOutcome::AlreadyRevoked => Ok(StatusCode::NO_CONTENT),
        RevokeManagementKeyOutcome::NotFound => Err(ApiError::from_code(
            ErrorCode::ManagementKeyNotFound,
            "Management key not found",
        )),
    }
}
