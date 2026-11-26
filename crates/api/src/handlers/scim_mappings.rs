//! Group-to-role mappings (enterprise SSO phase E, E8): which role an IdP group gives.
//!
//! - `GET /organizations/:org_id/directory/mappings` (owners, admins and platform admins).
//! - `PUT .../directory/mappings {group_id, role_id, grants_admin}` and
//!   `DELETE .../directory/mappings/:mapping_id`: an owner or platform admin with an anchored
//!   `scim_group_map` proof, spent on the change's transaction.
//!
//! The cores ([`create_mapping`], [`delete_mapping`]) take phase D's [`MemberActor`], which a
//! setup-link actor cannot become: a mapping decides who becomes an administrator, and only a
//! person of the organization may decide that.
//!
//! **What may be mapped** (review fix B3): the role must belong to the organization's own template
//! (a role an operator added under another template is refused); `owner` is never mappable, with
//! or without `grants_admin`; a role carrying any `ADMIN_SCOPES` scope needs `grants_admin`, and `grants_admin`
//! allows exactly the template `admin` role. `ADMIN_SCOPES` now includes `org:credentials:write`, so
//! a group mapped with `grants_admin` also lets its people create API keys and machine apps; that is
//! accepted (admin means admin) and said in `docs/src/advanced/scim.md`.
//!
//! A mapping is keyed by the group's external id, else its own id, and targets only this
//! organization. A mapping change clears the dry run and queues every person in the group.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use lullaby_common::Organization;
use lullaby_core::Claims;
use lullaby_storage::scim::{GroupMapping, ScimDirectory};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::organizations::ADMIN_SCOPES;
use super::security_alert::{Alert, AlertKind, Scope};
use super::sso_approval::{require_owner, session_of};
use super::sso_draft::{Actor, MemberActor};
use crate::error::ApiError;
use crate::AppState;

/// The proof purpose of making or deleting a mapping.
pub(super) const MAP_PURPOSE: &str = "scim_group_map";

/// What a mapping request names.
#[derive(Debug, Clone, Deserialize)]
pub struct MappingRequest {
    pub group_id: Uuid,
    pub role_id: Uuid,
    #[serde(default)]
    pub grants_admin: bool,
}

fn refuse(code: &'static str, message: &'static str) -> ApiError {
    ApiError::coded(StatusCode::BAD_REQUEST, code, message)
}

/// The rules of what may be mapped, over the role as read.
pub(crate) fn check_role(
    role: &lullaby_storage::scim::MappingRole,
    grants_admin: bool,
) -> Result<(), ApiError> {
    if role.name == "owner" {
        return Err(refuse(
            "owner_mapping_not_allowed",
            "A directory group can never make someone an owner",
        ));
    }
    if !role.in_template {
        return Err(refuse(
            "invalid_role",
            "That role does not belong to this organization's roles",
        ));
    }
    let administrative = role
        .scopes
        .iter()
        .any(|s| ADMIN_SCOPES.contains(&s.as_str()));
    if administrative && !grants_admin {
        return Err(refuse(
            "administrative_role_not_allowed",
            "A group can give an administrative role only when it is marked as granting administration",
        ));
    }
    if grants_admin && role.name != "admin" {
        return Err(refuse(
            "invalid_grants_admin",
            "Only the administrator role can be given through a group that grants administration",
        ));
    }
    Ok(())
}

/// What a mapping core did, for [`announce`].
pub(crate) struct Changed {
    change: &'static str,
    grants_admin: bool,
}

/// Make a mapping on the caller's transaction (idempotent). The group must be a live group of this
/// directory; a mapping change clears the dry run and queues the group's people.
pub(crate) async fn create_mapping(
    state: &AppState,
    conn: &mut lullaby_storage::PgConnection,
    actor: MemberActor,
    org: &Organization,
    directory: &ScimDirectory,
    request: &MappingRequest,
) -> Result<(GroupMapping, Changed), ApiError> {
    let scim = state.storage.scim();
    let group = scim
        .group(directory.id, request.group_id)
        .await?
        .filter(|g| g.deleted_at.is_none())
        .ok_or_else(|| {
            ApiError::coded(
                StatusCode::NOT_FOUND,
                "group_not_found",
                "No such group in this directory",
            )
        })?;
    let role = scim
        .role_for_mapping(org.id, request.role_id)
        .await?
        .ok_or_else(|| refuse("invalid_role", "Unknown role"))?;
    check_role(&role, request.grants_admin)?;
    let key = group
        .external_id
        .clone()
        .unwrap_or_else(|| group.id.to_string());
    let mapping = scim
        .upsert_mapping_in(
            conn,
            org.id,
            &key,
            role.id,
            request.grants_admin,
            Some(actor.id()),
        )
        .await?;
    scim.clear_dry_run_in(conn, directory.id).await?;
    for user in scim
        .users_in_groups_keyed_in(conn, directory.id, &key)
        .await?
    {
        scim.enqueue_in(conn, directory.id, user).await?;
    }
    Ok((
        mapping,
        Changed {
            change: "created",
            grants_admin: request.grants_admin,
        },
    ))
}

/// Delete a mapping by id on the caller's transaction; the people in its group are queued.
pub(crate) async fn delete_mapping(
    state: &AppState,
    conn: &mut lullaby_storage::PgConnection,
    _actor: MemberActor,
    org: &Organization,
    directory: &ScimDirectory,
    mapping_id: Uuid,
) -> Result<Changed, ApiError> {
    let scim = state.storage.scim();
    let (key, grants_admin) = scim
        .delete_mapping_in(conn, org.id, mapping_id)
        .await?
        .ok_or_else(|| {
            ApiError::coded(
                StatusCode::NOT_FOUND,
                "mapping_not_found",
                "No such mapping",
            )
        })?;
    scim.clear_dry_run_in(conn, directory.id).await?;
    for user in scim
        .users_in_groups_keyed_in(conn, directory.id, &key)
        .await?
    {
        scim.enqueue_in(conn, directory.id, user).await?;
    }
    Ok(Changed {
        change: "deleted",
        grants_admin,
    })
}

/// After the commit: the audit event and the owners' alert.
async fn announce(
    state: &AppState,
    headers: &HeaderMap,
    org: &Organization,
    actor: MemberActor,
    method: Option<&str>,
    changed: Changed,
) {
    super::security_alert::raise(
        state,
        headers,
        Alert {
            kind: AlertKind::DirectoryMappingChanged,
            scope: Scope::Org(org),
            user_id: Some(actor.id()),
            method,
            email: true,
            extra: Some(json!({ "change": changed.change, "grants_admin": changed.grants_admin })),
            actor: Some(Actor::from(actor).audit()),
        },
    )
    .await;
}

fn view(m: &GroupMapping) -> Value {
    json!({
        "id": m.id,
        "group_key": m.group_key,
        "role_id": m.role_id,
        "role": m.role_name,
        "grants_admin": m.grants_admin,
    })
}

async fn directory_of(state: &AppState, org_id: Uuid) -> Result<ScimDirectory, ApiError> {
    state
        .storage
        .scim()
        .directory_for_org(org_id)
        .await?
        .ok_or_else(|| {
            ApiError::coded(
                StatusCode::NOT_FOUND,
                "directory_not_found",
                "This organization has no directory",
            )
        })
}

/// `GET /organizations/:org_id/directory/mappings`.
pub async fn list_mappings(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    super::scim_admin::require_enabled(&state)?;
    super::sso::require_org_admin(&state, user_id, org_id).await?;
    directory_of(&state, org_id).await?;
    let mappings = state.storage.scim().mappings(org_id).await?;
    Ok(Json(
        json!({ "mappings": mappings.iter().map(view).collect::<Vec<_>>() }),
    ))
}

/// `PUT /organizations/:org_id/directory/mappings`.
pub async fn put_mapping(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
    Json(request): Json<MappingRequest>,
) -> Result<Response, ApiError> {
    super::scim_admin::require_enabled(&state)?;
    crate::sso_binding::refuse_current_if_bound()?;
    let org = super::scim_admin::org_of(&state, org_id).await?;
    let actor = require_owner(&state, user_id, &org).await?;
    let session_id = session_of(&claims)?;
    let directory = directory_of(&state, org_id).await?;
    let mut tx = state.storage.begin().await?;
    let spent = super::step_up::spend_account_proof_for_org_in(
        &state,
        &mut tx,
        &headers,
        user_id,
        session_id,
        MAP_PURPOSE,
        org_id,
    )
    .await?;
    let (mapping, changed) =
        create_mapping(&state, &mut tx, actor, &org, &directory, &request).await?;
    tx.commit().await.map_err(ApiError::internal_from)?;
    announce(
        &state,
        &headers,
        &org,
        actor,
        spent.method.as_deref(),
        changed,
    )
    .await;
    Ok((StatusCode::OK, Json(view(&mapping))).into_response())
}

/// `DELETE /organizations/:org_id/directory/mappings/:mapping_id`.
pub async fn delete_mapping_route(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Path((org_id, mapping_id)): Path<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    super::scim_admin::require_enabled(&state)?;
    crate::sso_binding::refuse_current_if_bound()?;
    let org = super::scim_admin::org_of(&state, org_id).await?;
    let actor = require_owner(&state, user_id, &org).await?;
    let session_id = session_of(&claims)?;
    let directory = directory_of(&state, org_id).await?;
    let mut tx = state.storage.begin().await?;
    let spent = super::step_up::spend_account_proof_for_org_in(
        &state,
        &mut tx,
        &headers,
        user_id,
        session_id,
        MAP_PURPOSE,
        org_id,
    )
    .await?;
    let changed = delete_mapping(&state, &mut tx, actor, &org, &directory, mapping_id).await?;
    tx.commit().await.map_err(ApiError::internal_from)?;
    announce(
        &state,
        &headers,
        &org,
        actor,
        spent.method.as_deref(),
        changed,
    )
    .await;
    Ok(StatusCode::NO_CONTENT.into_response())
}
