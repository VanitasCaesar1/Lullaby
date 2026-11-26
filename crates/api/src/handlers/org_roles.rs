//! Custom roles per organization (design `console-team-roles-and-custom-roles.md`, Part B, row
//! OR3; migration 095). A custom role is a named bundle of scopes from the existing registry
//! that one organization defines for itself. It reaches tokens as scopes and nothing else: it is
//! never an `owner` or `admin` seat, never a relation in OpenFGA and never a name in the `roles`
//! claim.
//!
//! Routes (behind `auth_middleware`, declared `Refuse` for a session bound to an IdP, errors
//! coded; reads of the roles are `GET /organizations/:org_id/scopes`, which lists them):
//!
//! - `POST   /organizations/:org_id/roles {slug, display_name, description?, scopes}`: `201`.
//! - `PUT    /organizations/:org_id/roles/:role_id` (`If-Match: <version>`; `428` without it,
//!   `412` when stale) `{display_name?, description?, scopes?}`: the changed role.
//! - `DELETE /organizations/:org_id/roles/:role_id`: `204`; `409 role_in_use {count}`.
//!
//! The rules, in the order they answer:
//!
//! 1. Who: `org:settings:write` on the organization, or a platform admin by console power
//!    (`403 insufficient_organization_scope`). A role of another organization, or none, is
//!    `404 role_not_found`, never "forbidden", so ids do not leak.
//! 2. No escalation: the caller holds every scope the role has now **and** every scope it will
//!    have (taking one away from a role carrying a scope you lack is as much a change to it as
//!    adding one), unless a platform admin acts by console power (`403
//!    cannot_grant_unheld_scope`).
//! 3. Administrative scopes (`ADMIN_SCOPES`) in the role before or after the edit, or when it is
//!    created or deleted: role authority (the owner, a co-owner or a platform admin, `403
//!    owner_required`) and a `console_org_role_change` proof from all of them
//!    ([`check_role_authority`]). A role without them needs no proof. The proof is looked at
//!    first and spent by the store in the transaction of the write, after its last check, so a
//!    refused write leaves it unspent.
//! 4. The vocabulary, slug, limits and version are the store's
//!    ([`lullaby_storage::org_custom_roles`]).
//!
//! Audit: `Organization.Role.Created`, `.Updated` and `.Deleted` carry the slug, the scope names
//! gained and lost and the holder count, never a person; when an administrative scope is
//! involved `Organization.Role.AdminChanged` is raised in addition and e-mailed to the owners
//! with fixed text, every time.

use axum::{
    extract::{rejection::JsonRejection, Path, State},
    http::{header, HeaderMap, StatusCode},
    Extension, Json,
};
use lullaby_common::audit::{key as audit_key, AuditActor, AuditEvent, AuditTarget};
use lullaby_storage::org_custom_roles::{CustomRole, NewCustomRole, UpdateCustomRole};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use super::console_audit;
use super::console_guard::{ConsolePurpose, StepUp, TransactionProof};
use super::organizations::{
    check_role_authority, load_active_org, require_settings_write, Access, ADMIN_SCOPES,
};
use super::security_alert::{Alert, AlertKind, Scope};
use crate::error::ApiError;
use crate::AppState;

const MAX_JSON_BYTES_HINT: &str = "The request body is not valid";

fn coded(status: StatusCode, code: &'static str, message: &str) -> ApiError {
    ApiError::coded(status, code, message)
}

fn invalid_request() -> ApiError {
    coded(
        StatusCode::BAD_REQUEST,
        "invalid_request",
        MAX_JSON_BYTES_HINT,
    )
}

fn body<T>(parsed: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    parsed.map(|Json(b)| b).map_err(|_| invalid_request())
}

/// A custom role as the API shows it. `name` is the wire name, `custom:<slug>`; it is never a
/// template role name and never appears in the `roles` claim.
#[derive(Debug, Clone, Serialize)]
pub struct RoleView {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub display_name: String,
    pub description: Option<String>,
    pub scopes: Vec<String>,
    pub member_count: i64,
    pub version: i64,
}

impl From<CustomRole> for RoleView {
    fn from(r: CustomRole) -> Self {
        Self {
            id: r.id,
            name: format!("custom:{}", r.slug),
            slug: r.slug,
            display_name: r.display_name,
            description: r.description,
            scopes: r.scopes,
            member_count: r.member_count,
            version: r.version,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRoleRequest {
    pub slug: String,
    pub display_name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub scopes: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateRoleRequest {
    #[serde(default)]
    pub display_name: Option<String>,
    /// An empty string clears the description.
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
}

fn administrative(scopes: &[String]) -> Vec<String> {
    scopes
        .iter()
        .filter(|s| ADMIN_SCOPES.contains(&s.as_str()))
        .cloned()
        .collect()
}

/// The caller holds every scope in `scopes`, unless they act by console power.
fn ensure_holds(access: &Access, scopes: &[String]) -> Result<(), ApiError> {
    if access.holds_all(scopes) {
        Ok(())
    } else {
        Err(coded(
            StatusCode::FORBIDDEN,
            "cannot_grant_unheld_scope",
            "You cannot write a role with permissions you do not hold",
        ))
    }
}

/// Every scope is one this organization's roles may carry, before anything about the caller is
/// asked: an unknown name is the request's fault (`400 invalid_scope`), not an escalation.
async fn check_vocabulary(
    state: &AppState,
    org_id: Uuid,
    scopes: &[String],
) -> Result<(), ApiError> {
    let vocabulary = state.storage.custom_roles().vocabulary(org_id).await?;
    match scopes.iter().find(|s| !vocabulary.contains(s)) {
        Some(name) => {
            Err(lullaby_storage::org_custom_roles::RoleError::InvalidScope(name.clone()).into())
        }
        None => Ok(()),
    }
}

/// The caller's access, as a coded answer.
async fn settings_access(state: &AppState, caller: Uuid, org_id: Uuid) -> Result<Access, ApiError> {
    require_settings_write(state, caller, org_id)
        .await
        .map_err(ApiError::into_coded)
}

async fn active_org(
    state: &AppState,
    org_id: Uuid,
) -> Result<lullaby_common::Organization, ApiError> {
    load_active_org(state, org_id)
        .await
        .map_err(ApiError::into_coded)
}

/// The version `If-Match` names (`3`, `"3"` or `W/"3"`): `428` when the header is missing, `400`
/// when it is not a version.
fn if_match(headers: &HeaderMap) -> Result<i64, ApiError> {
    let raw = headers
        .get(header::IF_MATCH)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            coded(
                StatusCode::PRECONDITION_REQUIRED,
                "precondition_required",
                "Send the role's version in If-Match",
            )
        })?;
    raw.trim()
        .trim_start_matches("W/")
        .trim_matches('"')
        .parse::<i64>()
        .map_err(|_| invalid_request())
}

/// An administrative change needs role authority and a proof. The authority is decided now and
/// the proof only looked at (`403 step_up_required` if it would be refused): the store spends it
/// in the transaction of the write, after its last check, so a `409`, a `412` or a bad field
/// leaves the owner's proof unspent.
async fn administrative_proof(
    state: &AppState,
    caller: Uuid,
    org: &lullaby_common::Organization,
    step_up: &StepUp,
) -> Result<TransactionProof, ApiError> {
    check_role_authority(state, caller, org, step_up)
        .await
        .map_err(ApiError::into_coded)?;
    Ok(step_up.for_transaction(state, ConsolePurpose::OrgRoleChange))
}

/// Record an audit event for a change that is already committed: a failed write is logged and
/// does not turn into an error that would suggest the change did not happen.
async fn audit(state: &AppState, headers: &HeaderMap, event: AuditEvent) {
    let event =
        console_audit::with_request(console_audit::org_route_event(state, event).await, headers);
    if let Err(e) = state.storage.audit().record_event(&event).await {
        tracing::error!(error = %e, "Failed to write a custom role audit event");
    }
}

fn role_event(
    key: &str,
    actor: Uuid,
    org_id: Uuid,
    role_id: Uuid,
    metadata: serde_json::Value,
) -> AuditEvent {
    AuditEvent::new(key)
        .actor(AuditActor::user(actor))
        .target(AuditTarget::new("organization_role", role_id.to_string()))
        .org(org_id)
        .metadata(metadata)
}

/// Raise the owners' alert for a change that involves an administrative scope.
async fn alert_owners(
    state: &AppState,
    headers: &HeaderMap,
    org: &lullaby_common::Organization,
    caller: Uuid,
    slug: &str,
    change: &'static str,
) {
    super::security_alert::raise(
        state,
        headers,
        Alert {
            kind: AlertKind::OrgRoleAdminChanged,
            scope: Scope::Org(org),
            user_id: Some(caller),
            method: None,
            email: true,
            extra: Some(json!({ "slug": slug, "change": change })),
            actor: Some(AuditActor::user(caller)),
        },
    )
    .await;
}

/// `POST /organizations/:org_id/roles`
pub async fn create_role(
    State(state): State<AppState>,
    Extension(caller): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
    headers: HeaderMap,
    step_up: StepUp,
    req: Result<Json<CreateRoleRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<RoleView>), ApiError> {
    let req = body(req)?;
    let description = req.description.as_deref().filter(|d| !d.trim().is_empty());
    // Shape first, so a typo never spends a step-up proof.
    lullaby_storage::org_custom_roles::validate_fields(
        req.slug.trim(),
        req.display_name.trim(),
        description,
    )?;
    let access = settings_access(&state, caller, org_id).await?;
    let org = active_org(&state, org_id).await?;
    check_vocabulary(&state, org_id, &req.scopes).await?;
    // The scopes the role would carry are the caller's to hold, and the administrative ones are
    // the owners' to write.
    ensure_holds(&access, &req.scopes)?;
    let admin = administrative(&req.scopes);
    let proof = if admin.is_empty() {
        None
    } else {
        Some(administrative_proof(&state, caller, &org, &step_up).await?)
    };
    let role = state
        .storage
        .custom_roles()
        .create_spending(
            &NewCustomRole {
                organization_id: org_id,
                slug: req.slug.trim(),
                display_name: req.display_name.trim(),
                description,
                scopes: &req.scopes,
                actor: Some(caller),
            },
            proof.as_ref().map(|p| p.as_spend()).as_ref(),
        )
        .await?;
    audit(
        &state,
        &headers,
        role_event(
            audit_key::ORGANIZATION_ROLE_CREATED,
            caller,
            org_id,
            role.id,
            json!({ "slug": role.slug, "added": role.scopes, "member_count": 0 }),
        ),
    )
    .await;
    if !admin.is_empty() {
        alert_owners(&state, &headers, &org, caller, &role.slug, "created").await;
    }
    tracing::info!(user_id = %caller, org_id = %org_id, role_id = %role.id, "Custom role created");
    Ok((StatusCode::CREATED, Json(role.into())))
}

/// `PUT /organizations/:org_id/roles/:role_id`
pub async fn update_role(
    State(state): State<AppState>,
    Extension(caller): Extension<Uuid>,
    Path((org_id, role_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    step_up: StepUp,
    req: Result<Json<UpdateRoleRequest>, JsonRejection>,
) -> Result<Json<RoleView>, ApiError> {
    let req = body(req)?;
    let version = if_match(&headers)?;
    let access = settings_access(&state, caller, org_id).await?;
    let org = active_org(&state, org_id).await?;
    let store = state.storage.custom_roles();
    let current = store.get(org_id, role_id).await?.ok_or(ApiError::from(
        lullaby_storage::org_custom_roles::RoleError::NotFound,
    ))?;
    // The version first: everything below decides from `current`, and the store writes only if
    // the role is still at the version the caller named, so `current` is the role being
    // written. A caller who names a version the role is not at yet (the next one, while an
    // owner is making the role administrative) is refused before anything else is asked.
    if current.version != version {
        return Err(
            lullaby_storage::org_custom_roles::RoleError::VersionMismatch {
                current: current.version,
            }
            .into(),
        );
    }
    // The role as it is and as it will be: both must be the caller's to hold, and either one
    // carrying an administrative scope makes this an owner's change.
    let mut touched = current.scopes.clone();
    if let Some(new) = &req.scopes {
        check_vocabulary(&state, org_id, new).await?;
        touched.extend(new.iter().cloned());
    }
    ensure_holds(&access, &touched)?;
    let proof = if administrative(&touched).is_empty() {
        None
    } else {
        Some(administrative_proof(&state, caller, &org, &step_up).await?)
    };
    let description = req.description.as_deref().map(|d| {
        let d = d.trim();
        (!d.is_empty()).then_some(d)
    });
    let change = store
        .update_spending(
            org_id,
            role_id,
            version,
            &UpdateCustomRole {
                display_name: req.display_name.as_deref().map(str::trim),
                description,
                scopes: req.scopes.as_deref(),
                actor: Some(caller),
            },
            proof.as_ref().map(|p| p.as_spend()).as_ref(),
        )
        .await?;
    audit(
        &state,
        &headers,
        role_event(
            audit_key::ORGANIZATION_ROLE_UPDATED,
            caller,
            org_id,
            role_id,
            json!({
                "slug": change.role.slug,
                "added": change.added,
                "removed": change.removed,
                "member_count": change.role.member_count,
            }),
        ),
    )
    .await;
    if !administrative(&change.added).is_empty() || !administrative(&change.removed).is_empty() {
        alert_owners(&state, &headers, &org, caller, &change.role.slug, "updated").await;
    }
    tracing::info!(user_id = %caller, org_id = %org_id, role_id = %role_id, "Custom role updated");
    Ok(Json(change.role.into()))
}

/// `DELETE /organizations/:org_id/roles/:role_id`
pub async fn delete_role(
    State(state): State<AppState>,
    Extension(caller): Extension<Uuid>,
    Path((org_id, role_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    step_up: StepUp,
) -> Result<StatusCode, ApiError> {
    let access = settings_access(&state, caller, org_id).await?;
    let org = active_org(&state, org_id).await?;
    let store = state.storage.custom_roles();
    let current = store.get(org_id, role_id).await?.ok_or(ApiError::from(
        lullaby_storage::org_custom_roles::RoleError::NotFound,
    ))?;
    // Taking a role away is a change to it as much as giving it out.
    ensure_holds(&access, &current.scopes)?;
    let admin = administrative(&current.scopes);
    let proof = if admin.is_empty() {
        None
    } else {
        Some(administrative_proof(&state, caller, &org, &step_up).await?)
    };
    // The store deletes only if the role is still at the version this decision was made on: an
    // edit that made it administrative between the read and the lock is a `412`, not a delete
    // with no authority.
    let gone = store
        .delete_spending(
            org_id,
            role_id,
            Some(current.version),
            proof.as_ref().map(|p| p.as_spend()).as_ref(),
        )
        .await?;
    audit(
        &state,
        &headers,
        role_event(
            audit_key::ORGANIZATION_ROLE_DELETED,
            caller,
            org_id,
            role_id,
            json!({ "slug": gone.slug, "removed": gone.scopes, "member_count": 0 }),
        ),
    )
    .await;
    if !admin.is_empty() {
        alert_owners(&state, &headers, &org, caller, &gone.slug, "deleted").await;
    }
    tracing::info!(user_id = %caller, org_id = %org_id, role_id = %role_id, "Custom role deleted");
    Ok(StatusCode::NO_CONTENT)
}
