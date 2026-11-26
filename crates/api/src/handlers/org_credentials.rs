//! An organization's API keys and machine apps (Wave 4, M2; design Item 3). Every route is behind
//! `auth_middleware`, declared `Refuse` for a session bound to an organization's IdP
//! (`route_policy.rs`, T15), and checked by [`require_credential_admin`]: an active seat held
//! directly in the organization with `org:credentials:write` (not inherited from a parent), or a
//! platform administrator, who may list, revoke and disable but never create.
//!
//! API keys (`lsk_<live|dev>_<id>.<secret>`):
//! - `GET    /organizations/:org_id/api-keys`: every key, newest first, with a short display
//!   (marker, the first 6 characters of the id, the last 4 of the secret) and a status.
//! - `POST   /organizations/:org_id/api-keys` `{name, scopes, expires_in_days?}`: `201 {key,
//!   api_key}`. The only answer that ever carries `key`. Expiry is required: 1 to 365 days,
//!   default 90. Step-up `org_credential_create`.
//! - `DELETE /organizations/:org_id/api-keys/:key_id`: revoke. `204`, again for a key revoked
//!   already; `404` for another organization's.
//! - `GET    /organizations/:org_id/developer/scopes`: the registry's non-retired scopes.
//!
//! Machine apps (`m2m_<hex>`, credentials `lsm_<live|dev>_<id>.<secret>`):
//! - `GET /organizations/:org_id/machine-apps`: apps with their credentials (hints only).
//! - `POST /organizations/:org_id/machine-apps` `{name, scopes}`: step-up. `201 {machine_app}`.
//! - `PATCH /organizations/:org_id/machine-apps/:client_id` `{name?, scopes?, disabled?}`:
//!   disabling revokes the credentials; widening the scopes or re-enabling needs a proof.
//! - `DELETE /organizations/:org_id/machine-apps/:client_id`: disable and revoke. `204`.
//! - `POST /organizations/:org_id/machine-apps/:client_id/credentials` `{expires_in_days?}`: step-up;
//!   1 to 730 days, default 365; at most two live. `201 {secret, credential}`; the one time the
//!   secret appears.
//! - `DELETE /organizations/:org_id/machine-apps/:client_id/credentials/:credential_id`: `204`.
//!
//! Creation counts against its own budget (`org_credentials:<org_id>`, 20 an hour), apart from
//! invitations. Errors are coded. A secret is never logged, audited or listed, and an audit event
//! carries ids, names, scopes and dates only.

use axum::{
    extract::{rejection::JsonRejection, Path, State},
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use chrono::{DateTime, Duration, Utc};
use lullaby_common::audit::{key as audit_key, AuditActor, AuditEvent, AuditTarget};
use lullaby_core::api_key::{self, NewSecret, SecretKind};
use lullaby_core::Claims;
use lullaby_storage::machine_apps::{
    AddCredentialError, CreateAppError, MachineApp, MachineCredential, NewMachineApp,
    NewMachineCredential, UpdateAppError,
};
use lullaby_storage::org_api_keys::{CreateKeyError, NewOrgApiKey, OrgApiKey, RevokeOutcome};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use super::console_audit;
use super::organizations::{load_active_org, load_org, require_credential_admin, CredentialAccess};
use crate::error::ApiError;
use crate::AppState;

/// The step-up purpose of creating a key, an app or a credential.
pub const PURPOSE: &str = "org_credential_create";
const MAX_KEY_DAYS: i64 = 365;
const DEFAULT_KEY_DAYS: i64 = 90;
const MAX_CREDENTIAL_DAYS: i64 = 730;
const DEFAULT_CREDENTIAL_DAYS: i64 = 365;
const MAX_NAME_CHARS: usize = 100;
const MAX_SCOPES: usize = 20;
/// Creations one organization may make an hour.
const CREATIONS_PER_ORG_PER_HOUR: u32 = 20;
const CREATION_WINDOW_SECS: u64 = 3600;
/// Characters of the lookup id a display shows.
const DISPLAY_ID_CHARS: usize = 6;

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

fn body<T>(parsed: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    parsed.map(|Json(b)| b).map_err(|_| invalid_request())
}

// ---------------------------------------------------------------------------------------------
// Checks shared by the routes
// ---------------------------------------------------------------------------------------------

/// The organization, whatever its status; `404 organization_not_found` (coded).
async fn existing_org(state: &AppState, org_id: Uuid) -> Result<(), ApiError> {
    load_org(state, org_id)
        .await
        .map(|_| ())
        .map_err(ApiError::into_coded)
}

/// An active organization: `409 organization_archived` or `organization_not_active` (coded).
async fn active_org(state: &AppState, org_id: Uuid) -> Result<(), ApiError> {
    load_active_org(state, org_id)
        .await
        .map(|_| ())
        .map_err(ApiError::into_coded)
}

/// Only a seat creates; a platform administrator is refused.
fn require_seat(access: CredentialAccess) -> Result<(), ApiError> {
    match access {
        CredentialAccess::Seat => Ok(()),
        CredentialAccess::Platform => Err(coded(
            StatusCode::FORBIDDEN,
            "seat_required",
            "Only a seat holder of the organization can create credentials",
        )),
    }
}

fn valid_name(raw: &str) -> Result<String, ApiError> {
    let name = raw.trim();
    if name.is_empty()
        || name.chars().count() > MAX_NAME_CHARS
        || name.chars().any(char::is_control)
    {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_name",
            "The name must be 1 to 100 characters",
        ));
    }
    Ok(name.to_string())
}

/// 1 to 20 distinct, well-formed scope names, in the order given. Whether they are registered is
/// the store's check, in the transaction that writes.
fn valid_scopes(raw: &[String]) -> Result<Vec<String>, ApiError> {
    let mut seen = std::collections::HashSet::new();
    let scopes: Vec<String> = raw
        .iter()
        .filter(|s| seen.insert(s.as_str()))
        .cloned()
        .collect();
    if scopes.is_empty()
        || scopes.len() > MAX_SCOPES
        || !scopes
            .iter()
            .all(|s| lullaby_storage::developer_scopes::is_valid_name(s))
    {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_scopes",
            "Give 1 to 20 scopes",
        ));
    }
    Ok(scopes)
}

fn unknown_scopes(names: Vec<String>) -> ApiError {
    coded(
        StatusCode::BAD_REQUEST,
        "unknown_scope",
        "A scope is not registered or has been retired",
    )
    .with_field("scopes", names)
}

fn expiry(days: Option<i64>, default: i64, max: i64) -> Result<DateTime<Utc>, ApiError> {
    let days = days.unwrap_or(default);
    if !(1..=max).contains(&days) {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_expiry",
            "The expiry is out of range",
        )
        .with_field("max_days", max));
    }
    Ok(Utc::now() + Duration::days(days))
}

/// Every scope is registered and not retired. A read, so a refusal comes before a proof is spent;
/// the store checks again in the transaction that writes.
async fn check_registry(state: &AppState, scopes: &[String]) -> Result<(), ApiError> {
    let active = state
        .storage
        .developer_scopes()
        .active_among(scopes)
        .await?;
    let unknown: Vec<String> = scopes
        .iter()
        .filter(|s| !active.contains(s))
        .cloned()
        .collect();
    if unknown.is_empty() {
        Ok(())
    } else {
        Err(unknown_scopes(unknown))
    }
}

fn key_limit() -> ApiError {
    coded(
        StatusCode::CONFLICT,
        "api_key_limit_reached",
        "This organization already has the most live API keys. Revoke one first.",
    )
}

fn app_limit() -> ApiError {
    coded(
        StatusCode::CONFLICT,
        "machine_app_limit_reached",
        "This organization already has the most machine apps. Disable one first.",
    )
}

fn credential_limit() -> ApiError {
    coded(
        StatusCode::CONFLICT,
        "credential_limit_reached",
        "This app already has two live credentials. Revoke one first.",
    )
}

/// Spend the proof for [`PURPOSE`]: `403 step_up_required` without a usable one. A no-op when the
/// console step-up switch is off.
async fn spend_proof(
    state: &AppState,
    headers: &HeaderMap,
    user_id: Uuid,
    claims: &Claims,
) -> Result<(), ApiError> {
    super::console_guard::spend_purpose(state, headers, user_id, claims, PURPOSE).await
}

/// Count one creation against the organization's budget; `429` when it is spent.
async fn take_creation_budget(state: &AppState, org_id: Uuid) -> Result<(), ApiError> {
    let (allowed, _) = state
        .storage
        .audit()
        .check_email_rate_limit(
            &format!("org_credentials:{org_id}"),
            CREATION_WINDOW_SECS,
            CREATIONS_PER_ORG_PER_HOUR,
        )
        .await?;
    if allowed {
        Ok(())
    } else {
        Err(coded(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many credentials were created for this organization. Try again later.",
        ))
    }
}

/// Write an audit event for a change that is already committed: a failed write is logged and does
/// not turn into an error that would suggest the change did not happen.
async fn audit(state: &AppState, headers: &HeaderMap, event: AuditEvent) {
    let event =
        console_audit::with_request(console_audit::org_route_event(state, event).await, headers);
    if let Err(e) = state.storage.audit().record_event(&event).await {
        tracing::error!(error = %e, "Failed to write a credential audit event");
    }
}

fn event(
    key: &str,
    actor: Uuid,
    kind: &str,
    id: &str,
    org_id: Uuid,
    metadata: serde_json::Value,
) -> AuditEvent {
    AuditEvent::new(key)
        .actor(AuditActor::user(actor))
        .target(AuditTarget::new(kind, id))
        .org(org_id)
        .metadata(metadata)
}

fn internal(e: impl std::fmt::Display) -> ApiError {
    ApiError::internal_from(e)
}

// ---------------------------------------------------------------------------------------------
// Views
// ---------------------------------------------------------------------------------------------

/// `active`, `revoked` or `expired`.
fn status(revoked_at: Option<DateTime<Utc>>, expires_at: DateTime<Utc>) -> &'static str {
    if revoked_at.is_some() {
        "revoked"
    } else if expires_at <= Utc::now() {
        "expired"
    } else {
        "active"
    }
}

/// What a list shows of a secret: prefix, marker, the first characters of the lookup id and the
/// last four of the secret. Never more.
fn display(kind: SecretKind, marker: &str, id: &str, hint: &str) -> String {
    let id: String = id.chars().take(DISPLAY_ID_CHARS).collect();
    format!("{}{marker}_{id}…{hint}", kind.prefix())
}

#[derive(Debug, Serialize)]
pub struct KeyView {
    pub id: String,
    pub display: String,
    pub name: String,
    pub scopes: Vec<String>,
    pub status: &'static str,
    pub created_by: Uuid,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoked_by: Option<Uuid>,
}

fn key_view(state: &AppState, k: OrgApiKey) -> KeyView {
    KeyView {
        display: display(
            SecretKind::ApiKey,
            state.config.deployment.key_marker(),
            &k.id,
            &k.secret_hint,
        ),
        status: status(k.revoked_at, k.expires_at),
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

#[derive(Debug, Serialize)]
pub struct CredentialView {
    pub id: String,
    pub display: String,
    pub hint: String,
    pub status: &'static str,
    pub created_by: Uuid,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

fn credential_view(state: &AppState, c: MachineCredential) -> CredentialView {
    CredentialView {
        display: display(
            SecretKind::MachineSecret,
            state.config.deployment.key_marker(),
            &c.id,
            &c.hint,
        ),
        status: status(c.revoked_at, c.expires_at),
        id: c.id,
        hint: c.hint,
        created_by: c.created_by,
        created_at: c.created_at,
        expires_at: c.expires_at,
        last_used_at: c.last_used_at,
        revoked_at: c.revoked_at,
    }
}

#[derive(Debug, Serialize)]
pub struct AppView {
    pub client_id: String,
    pub name: String,
    pub scopes: Vec<String>,
    pub created_by: Uuid,
    pub created_at: DateTime<Utc>,
    pub disabled_at: Option<DateTime<Utc>>,
    pub credentials: Vec<CredentialView>,
}

fn app_view(state: &AppState, app: MachineApp, credentials: Vec<MachineCredential>) -> AppView {
    AppView {
        client_id: app.client_id,
        name: app.name,
        scopes: app.scopes,
        created_by: app.created_by,
        created_at: app.created_at,
        disabled_at: app.disabled_at,
        credentials: credentials
            .into_iter()
            .map(|c| credential_view(state, c))
            .collect(),
    }
}

// ---------------------------------------------------------------------------------------------
// API keys
// ---------------------------------------------------------------------------------------------

/// `GET /organizations/:org_id/api-keys`
pub async fn list_api_keys(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_credential_admin(&state, user_id, org_id).await?;
    existing_org(&state, org_id).await?;
    let keys = state.storage.org_api_keys().list(org_id).await?;
    let keys: Vec<KeyView> = keys.into_iter().map(|k| key_view(&state, k)).collect();
    Ok(Json(json!({ "api_keys": keys })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateKeyBody {
    pub name: String,
    pub scopes: Vec<String>,
    pub expires_in_days: Option<i64>,
}

/// `POST /organizations/:org_id/api-keys`
pub async fn create_api_key(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
    parsed: Result<Json<CreateKeyBody>, JsonRejection>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_seat(require_credential_admin(&state, user_id, org_id).await?)?;
    active_org(&state, org_id).await?;
    let request = body(parsed)?;
    let name = valid_name(&request.name)?;
    let scopes = valid_scopes(&request.scopes)?;
    let expires_at = expiry(request.expires_in_days, DEFAULT_KEY_DAYS, MAX_KEY_DAYS)?;
    // Everything that can still refuse comes before the proof is spent, so a refused create leaves
    // it usable: the registry, the cap, the hourly budget. (The store checks the first two again
    // under its lock.)
    check_registry(&state, &scopes).await?;
    if state.storage.org_api_keys().live_count(org_id).await?
        >= lullaby_storage::org_api_keys::MAX_LIVE_KEYS_PER_ORG
    {
        return Err(key_limit());
    }
    take_creation_budget(&state, org_id).await?;
    spend_proof(&state, &headers, user_id, &claims).await?;

    let secret: NewSecret =
        api_key::generate(SecretKind::ApiKey, state.config.deployment.key_marker());
    let key = state
        .storage
        .org_api_keys()
        .create(NewOrgApiKey {
            id: &secret.id,
            organization_id: org_id,
            name: &name,
            secret_hash: secret.secret_hash,
            secret_hint: &secret.hint,
            scopes: &scopes,
            created_by: user_id,
            expires_at,
        })
        .await
        .map_err(|e| match e {
            CreateKeyError::LimitReached => key_limit(),
            CreateKeyError::UnknownScopes(names) => unknown_scopes(names),
            CreateKeyError::OrganizationNotFound => {
                ApiError::not_found("organization_not_found", "Organization not found").into_coded()
            }
            CreateKeyError::Duplicate => internal("API key id collision"),
            CreateKeyError::Storage(e) => internal(e),
        })?;
    audit(
        &state,
        &headers,
        event(
            audit_key::API_KEY_CREATED,
            user_id,
            "api_key",
            &key.id,
            org_id,
            json!({ "id": key.id, "name": key.name, "scopes": key.scopes, "expires_at": key.expires_at }),
        ),
    )
    .await;
    tracing::info!(user_id = %user_id, organization_id = %org_id, key_id = %key.id, "API key created");
    Ok((
        StatusCode::CREATED,
        Json(json!({ "key": secret.value, "api_key": key_view(&state, key) })),
    ))
}

/// `DELETE /organizations/:org_id/api-keys/:key_id`
pub async fn revoke_api_key(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    headers: HeaderMap,
    Path((org_id, key_id)): Path<(Uuid, String)>,
) -> Result<StatusCode, ApiError> {
    require_credential_admin(&state, user_id, org_id).await?;
    existing_org(&state, org_id).await?;
    let existing = state.storage.org_api_keys().get(org_id, &key_id).await?;
    match state
        .storage
        .org_api_keys()
        .revoke(org_id, &key_id, user_id)
        .await?
    {
        RevokeOutcome::Revoked => {
            let (name, scopes) = existing.map(|k| (k.name, k.scopes)).unwrap_or_default();
            audit(
                &state,
                &headers,
                event(
                    audit_key::API_KEY_REVOKED,
                    user_id,
                    "api_key",
                    &key_id,
                    org_id,
                    json!({ "id": key_id, "name": name, "scopes": scopes }),
                ),
            )
            .await;
            tracing::info!(user_id = %user_id, organization_id = %org_id, key_id = %key_id, "API key revoked");
            Ok(StatusCode::NO_CONTENT)
        }
        RevokeOutcome::AlreadyRevoked => Ok(StatusCode::NO_CONTENT),
        RevokeOutcome::NotFound => Err(coded(
            StatusCode::NOT_FOUND,
            "api_key_not_found",
            "No such API key",
        )),
    }
}

/// `GET /organizations/:org_id/developer/scopes`
pub async fn list_developer_scopes(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_credential_admin(&state, user_id, org_id).await?;
    existing_org(&state, org_id).await?;
    let scopes = state.storage.developer_scopes().list(false).await?;
    let scopes: Vec<serde_json::Value> = scopes
        .into_iter()
        .map(|s| json!({ "name": s.name, "description": s.description }))
        .collect();
    Ok(Json(json!({ "scopes": scopes })))
}

// ---------------------------------------------------------------------------------------------
// Machine apps
// ---------------------------------------------------------------------------------------------

fn app_not_found() -> ApiError {
    coded(
        StatusCode::NOT_FOUND,
        "machine_app_not_found",
        "No such machine app",
    )
}

/// `GET /organizations/:org_id/machine-apps`
pub async fn list_machine_apps(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_credential_admin(&state, user_id, org_id).await?;
    existing_org(&state, org_id).await?;
    let store = state.storage.machine_apps();
    let mut apps = Vec::new();
    for app in store.list_apps(org_id).await? {
        let credentials = store.list_credentials(org_id, &app.client_id).await?;
        apps.push(app_view(&state, app, credentials));
    }
    Ok(Json(json!({ "machine_apps": apps })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateAppBody {
    pub name: String,
    pub scopes: Vec<String>,
}

/// `POST /organizations/:org_id/machine-apps`
pub async fn create_machine_app(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
    parsed: Result<Json<CreateAppBody>, JsonRejection>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_seat(require_credential_admin(&state, user_id, org_id).await?)?;
    active_org(&state, org_id).await?;
    let request = body(parsed)?;
    let name = valid_name(&request.name)?;
    let scopes = valid_scopes(&request.scopes)?;
    check_registry(&state, &scopes).await?;
    if state.storage.machine_apps().enabled_count(org_id).await?
        >= lullaby_storage::machine_apps::MAX_APPS_PER_ORG
    {
        return Err(app_limit());
    }
    take_creation_budget(&state, org_id).await?;
    spend_proof(&state, &headers, user_id, &claims).await?;

    let client_id = api_key::new_machine_client_id();
    let app = state
        .storage
        .machine_apps()
        .create_app(NewMachineApp {
            client_id: &client_id,
            organization_id: org_id,
            name: &name,
            scopes: &scopes,
            created_by: user_id,
        })
        .await
        .map_err(|e| match e {
            CreateAppError::LimitReached => app_limit(),
            CreateAppError::UnknownScopes(names) => unknown_scopes(names),
            CreateAppError::OrganizationNotFound => {
                ApiError::not_found("organization_not_found", "Organization not found").into_coded()
            }
            CreateAppError::Duplicate => internal("machine app id collision"),
            CreateAppError::Storage(e) => internal(e),
        })?;
    audit(
        &state,
        &headers,
        event(
            audit_key::MACHINE_APP_CREATED,
            user_id,
            "machine_app",
            &app.client_id,
            org_id,
            json!({ "name": app.name, "scopes": app.scopes }),
        ),
    )
    .await;
    tracing::info!(user_id = %user_id, organization_id = %org_id, client_id = %app.client_id, "Machine app created");
    Ok((
        StatusCode::CREATED,
        Json(json!({ "machine_app": app_view(&state, app, Vec::new()) })),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchAppBody {
    pub name: Option<String>,
    pub scopes: Option<Vec<String>>,
    pub disabled: Option<bool>,
}

/// `PATCH /organizations/:org_id/machine-apps/:client_id`
///
/// A platform administrator may only disable. A seat holder may rename, narrow, disable without
/// a proof; widening the scopes or enabling a disabled app is standing access again and needs the
/// proof of a creation.
pub async fn patch_machine_app(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Path((org_id, client_id)): Path<(Uuid, String)>,
    parsed: Result<Json<PatchAppBody>, JsonRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let access = require_credential_admin(&state, user_id, org_id).await?;
    let request = body(parsed)?;
    if request.name.is_none() && request.scopes.is_none() && request.disabled.is_none() {
        return Err(invalid_request());
    }
    let only_disable =
        request.name.is_none() && request.scopes.is_none() && request.disabled == Some(true);
    if !only_disable {
        require_seat(access)?;
    }
    // A disable works on an archived organization too (nothing is left to harm); anything else
    // needs an active one.
    if only_disable {
        existing_org(&state, org_id).await?;
    } else {
        active_org(&state, org_id).await?;
    }
    let name = request.name.as_deref().map(valid_name).transpose()?;
    let scopes = request.scopes.as_deref().map(valid_scopes).transpose()?;
    let store = state.storage.machine_apps();
    let current = store
        .get_app(org_id, &client_id)
        .await?
        .ok_or_else(app_not_found)?;
    let widens = scopes
        .as_ref()
        .is_some_and(|new| new.iter().any(|s| !current.scopes.contains(s)));
    let enables = request.disabled == Some(false) && current.disabled_at.is_some();
    if widens || enables {
        if let Some(scopes) = scopes.as_deref() {
            check_registry(&state, scopes).await?;
        }
        if enables
            && store.enabled_count(org_id).await? >= lullaby_storage::machine_apps::MAX_APPS_PER_ORG
        {
            return Err(app_limit());
        }
        take_creation_budget(&state, org_id).await?;
        spend_proof(&state, &headers, user_id, &claims).await?;
    }
    let live_credentials = if request.disabled == Some(true) && current.disabled_at.is_none() {
        store
            .list_credentials(org_id, &client_id)
            .await?
            .iter()
            .filter(|c| c.revoked_at.is_none())
            .count()
    } else {
        0
    };
    let updated = store
        .update_app(
            org_id,
            &client_id,
            name.as_deref(),
            scopes.as_deref(),
            request.disabled,
        )
        .await
        .map_err(|e| match e {
            UpdateAppError::NotFound => app_not_found(),
            UpdateAppError::LimitReached => app_limit(),
            UpdateAppError::UnknownScopes(names) => unknown_scopes(names),
            UpdateAppError::Storage(e) => internal(e),
        })?;

    let mut changed = Vec::new();
    if name.as_deref().is_some_and(|n| n != current.name) {
        changed.push("name");
    }
    if scopes.as_ref().is_some_and(|s| *s != current.scopes) {
        changed.push("scopes");
    }
    if enables {
        changed.push("enabled");
    }
    if !changed.is_empty() {
        audit(
            &state,
            &headers,
            event(
                audit_key::MACHINE_APP_UPDATED,
                user_id,
                "machine_app",
                &client_id,
                org_id,
                json!({ "changed": changed, "scopes": updated.scopes }),
            ),
        )
        .await;
    }
    if request.disabled == Some(true) && current.disabled_at.is_none() {
        audit(
            &state,
            &headers,
            event(
                audit_key::MACHINE_APP_DISABLED,
                user_id,
                "machine_app",
                &client_id,
                org_id,
                json!({ "credentials_revoked": live_credentials }),
            ),
        )
        .await;
    }
    let credentials = store.list_credentials(org_id, &client_id).await?;
    Ok(Json(
        json!({ "machine_app": app_view(&state, updated, credentials) }),
    ))
}

/// `DELETE /organizations/:org_id/machine-apps/:client_id`: disable the app and revoke every
/// credential. `204`, again for an app disabled already. The row stays, for the audit trail.
pub async fn delete_machine_app(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    headers: HeaderMap,
    Path((org_id, client_id)): Path<(Uuid, String)>,
) -> Result<StatusCode, ApiError> {
    require_credential_admin(&state, user_id, org_id).await?;
    existing_org(&state, org_id).await?;
    let store = state.storage.machine_apps();
    let current = store
        .get_app(org_id, &client_id)
        .await?
        .ok_or_else(app_not_found)?;
    if current.disabled_at.is_some() {
        return Ok(StatusCode::NO_CONTENT);
    }
    let live_credentials = store
        .list_credentials(org_id, &client_id)
        .await?
        .iter()
        .filter(|c| c.revoked_at.is_none())
        .count();
    if !store.disable_app(org_id, &client_id).await? {
        return Err(app_not_found());
    }
    audit(
        &state,
        &headers,
        event(
            audit_key::MACHINE_APP_DISABLED,
            user_id,
            "machine_app",
            &client_id,
            org_id,
            json!({ "credentials_revoked": live_credentials, "via": "delete" }),
        ),
    )
    .await;
    tracing::info!(user_id = %user_id, organization_id = %org_id, client_id = %client_id, "Machine app disabled");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateCredentialBody {
    pub expires_in_days: Option<i64>,
}

/// `POST /organizations/:org_id/machine-apps/:client_id/credentials`
pub async fn create_machine_credential(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Path((org_id, client_id)): Path<(Uuid, String)>,
    parsed: Result<Json<CreateCredentialBody>, JsonRejection>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_seat(require_credential_admin(&state, user_id, org_id).await?)?;
    active_org(&state, org_id).await?;
    let request = body(parsed)?;
    let expires_at = expiry(
        request.expires_in_days,
        DEFAULT_CREDENTIAL_DAYS,
        MAX_CREDENTIAL_DAYS,
    )?;
    let store = state.storage.machine_apps();
    let app = store
        .get_app(org_id, &client_id)
        .await?
        .ok_or_else(app_not_found)?;
    if app.disabled_at.is_some() {
        return Err(coded(
            StatusCode::CONFLICT,
            "machine_app_disabled",
            "This machine app is disabled",
        ));
    }
    if store.live_credential_count(&client_id).await?
        >= lullaby_storage::machine_apps::MAX_LIVE_CREDENTIALS_PER_APP
    {
        return Err(credential_limit());
    }
    take_creation_budget(&state, org_id).await?;
    spend_proof(&state, &headers, user_id, &claims).await?;

    let secret = api_key::generate(
        SecretKind::MachineSecret,
        state.config.deployment.key_marker(),
    );
    let credential = store
        .add_credential(
            org_id,
            &client_id,
            NewMachineCredential {
                id: &secret.id,
                secret_hash: secret.secret_hash,
                hint: &secret.hint,
                created_by: user_id,
                expires_at,
            },
        )
        .await
        .map_err(|e| match e {
            AddCredentialError::AppNotFound => app_not_found(),
            AddCredentialError::AppDisabled => coded(
                StatusCode::CONFLICT,
                "machine_app_disabled",
                "This machine app is disabled",
            ),
            AddCredentialError::LimitReached => credential_limit(),
            AddCredentialError::Duplicate => internal("machine credential id collision"),
            AddCredentialError::Storage(e) => internal(e),
        })?;
    audit(
        &state,
        &headers,
        event(
            audit_key::MACHINE_APP_CREDENTIAL_CREATED,
            user_id,
            "machine_app",
            &client_id,
            org_id,
            json!({ "credential_id": credential.id, "expires_at": credential.expires_at }),
        ),
    )
    .await;
    tracing::info!(user_id = %user_id, organization_id = %org_id, client_id = %client_id, credential_id = %credential.id, "Machine credential created");
    Ok((
        StatusCode::CREATED,
        Json(json!({ "secret": secret.value, "credential": credential_view(&state, credential) })),
    ))
}

/// `DELETE /organizations/:org_id/machine-apps/:client_id/credentials/:credential_id`
pub async fn revoke_machine_credential(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    headers: HeaderMap,
    Path((org_id, client_id, credential_id)): Path<(Uuid, String, String)>,
) -> Result<StatusCode, ApiError> {
    require_credential_admin(&state, user_id, org_id).await?;
    existing_org(&state, org_id).await?;
    if !state
        .storage
        .machine_apps()
        .revoke_credential(org_id, &client_id, &credential_id)
        .await?
    {
        return Err(coded(
            StatusCode::NOT_FOUND,
            "credential_not_found",
            "No such live credential",
        ));
    }
    audit(
        &state,
        &headers,
        event(
            audit_key::MACHINE_APP_CREDENTIAL_REVOKED,
            user_id,
            "machine_app",
            &client_id,
            org_id,
            json!({ "credential_id": credential_id }),
        ),
    )
    .await;
    tracing::info!(user_id = %user_id, organization_id = %org_id, client_id = %client_id, credential_id = %credential_id, "Machine credential revoked");
    Ok(StatusCode::NO_CONTENT)
}
